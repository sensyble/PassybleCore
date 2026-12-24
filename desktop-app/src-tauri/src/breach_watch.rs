//! Automatic breach checks ("Check saved passwords for breaches automatically", Password health and
//! Settings > More security; off until the user turns it on).
//!
//! A thread of its own checks while a vault is unlocked: the first request 10 minutes after the
//! unlock, then one request every 2 seconds at most and never more than 300 in an hour, each through
//! `Vault::breach_watch_check_next` (one Have I Been Pwned range request; only the first 5
//! characters of a password's SHA-1 leave the PC). A password is checked again after a week, or
//! when it changes. It never counts as activity for the auto-lock.
//!
//! What the checks find is told once per item and password: the windows get `breach-alert`
//! (`{ title, text, count, item_ids }`, a toast whose button opens Password health) and the system
//! shows a notification without the item's name (notify.rs). Several finds at once are one grouped
//! notice. Only what the user could really see counts as told; the rest is told again after the
//! next start. A dot on Password health stays until it was open (`breach_watch_read`).
//!
//! The setting and the state live in each vault file on this PC only (pass-core
//! `breach_watch.rs`): the home vault's switch decides, and the open shared vaults whose
//! passwords the user may see follow it.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

use crate::commands::{app_state, blocking};
use crate::i18n::{tr, trn};
use crate::state::VAULT_LOCKED;

type Res<T> = Result<T, String>;

/// The first request waits this long after an unlock.
pub(crate) const FIRST_AFTER_UNLOCK: Duration = Duration::from_secs(10 * 60);
/// At least this long between two requests.
pub(crate) const BETWEEN_REQUESTS: Duration = Duration::from_secs(2);
/// At most this many requests in any hour.
pub(crate) const MAX_PER_HOUR: usize = 300;
const HOUR: Duration = Duration::from_secs(60 * 60);
/// Longest sleep: a lock, an unlock or the switch is noticed within this.
const POLL: Duration = Duration::from_secs(15);
/// While checking, the vault is saved at least this often (and when a pass ends).
const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);

/// What the timer does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing to do (locked, switched off, nothing due soon): look again later.
    Idle,
    /// Wait this long, then look again.
    Wait(Duration),
    /// Send one request now.
    Check,
}

/// The timer's pure part: when the vault was unlocked and when requests went out.
#[derive(Debug, Default)]
pub(crate) struct Pacer {
    /// The unlocked vault (its address) and when this timer first saw it unlocked.
    unlocked: Option<(usize, Instant)>,
    /// Requests of the last hour, oldest first.
    sent: VecDeque<Instant>,
}

impl Pacer {
    /// Notes which vault is unlocked now (`None`: locked). A new unlock starts the 10 minutes again.
    pub(crate) fn observe(&mut self, now: Instant, vault: Option<usize>) {
        match (vault, self.unlocked) {
            (None, _) => self.unlocked = None,
            (Some(v), Some((seen, _))) if v == seen => {}
            (Some(v), _) => self.unlocked = Some((v, now)),
        }
    }

    /// The next step at `now`. `due_in`: how long until a password is due (zero: one is due now;
    /// `None`: none, or the checks are off).
    pub(crate) fn next(&mut self, now: Instant, due_in: Option<Duration>) -> Step {
        let Some((_, since)) = self.unlocked else {
            return Step::Idle;
        };
        let Some(due_in) = due_in else {
            return Step::Idle;
        };
        while self
            .sent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= HOUR)
        {
            self.sent.pop_front();
        }
        let mut wait = (since + FIRST_AFTER_UNLOCK).saturating_duration_since(now);
        if let Some(last) = self.sent.back() {
            wait = wait.max((*last + BETWEEN_REQUESTS).saturating_duration_since(now));
        }
        if self.sent.len() >= MAX_PER_HOUR {
            if let Some(oldest) = self.sent.front() {
                wait = wait.max((*oldest + HOUR).saturating_duration_since(now));
            }
        }
        wait = wait.max(due_in);
        if wait.is_zero() {
            Step::Check
        } else {
            Step::Wait(wait)
        }
    }

    /// A request went out at `now`.
    pub(crate) fn sent(&mut self, now: Instant) {
        self.sent.push_back(now);
    }
}

/// The notice for `titles` (items whose password was just found): one names the item, several are
/// counted. `(title, text)`.
pub(crate) fn alert_text(titles: &[String]) -> (String, String) {
    let text = match titles {
        [one] => tr!("breach.alert_one", title = one),
        many => trn!("breach.alert_many", many.len()),
    };
    (tr!("breach.alert_title"), text)
}

/// The open vaults whose passwords the user may see (the home vault first).
fn watched(agent: &pass_agent::Agent) -> Vec<Arc<pass_core::Vault>> {
    agent
        .open_vaults()
        .into_iter()
        .filter(|(r, _)| r.can_reveal && r.kind != pass_agent::VaultKind::Emergency)
        .map(|(_, v)| v)
        .collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// What the windows were told since the start, by item and check: a notification that couldn't be shown leaves the
/// find untold in the vault, and it must not come back with every request.
#[derive(Debug, Default)]
pub(crate) struct Told(HashSet<(String, i64)>);

impl Told {
    /// Notes `alerts` and says whether any of them is new.
    pub(crate) fn note(&mut self, alerts: &[pass_core::breach_watch::BreachAlert]) -> bool {
        let mut new = false;
        for a in alerts {
            new |= self.0.insert((a.item_id.clone(), a.checked_at));
        }
        new
    }
}

/// Starts the timer thread (once, at startup).
pub fn start(app: &AppHandle) {
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("breach-watch".into())
        .spawn(move || {
            let mut pacer = Pacer::default();
            let mut told = Told::default();
            let mut last_save = Instant::now();
            let mut unsaved = false;
            loop {
                let step = tick(&app, &mut pacer, &mut told, &mut last_save, &mut unsaved);
                let wait = match step {
                    Step::Check => Duration::ZERO,
                    Step::Wait(d) => d.min(POLL),
                    Step::Idle => POLL,
                };
                if !wait.is_zero() {
                    std::thread::sleep(wait);
                }
            }
        });
}

/// One look: what is due, one request if it is time, and the notices for what was found.
fn tick(
    app: &AppHandle,
    pacer: &mut Pacer,
    told: &mut Told,
    last_save: &mut Instant,
    unsaved: &mut bool,
) -> Step {
    let Some(agent) = app_state(app).agent() else {
        return Step::Idle;
    };
    let now = Instant::now();
    // `peek_vault`: never activity for the auto-lock.
    let home = agent.peek_vault();
    pacer.observe(now, home.as_ref().map(|v| Arc::as_ptr(v) as usize));
    let Some(home) = home else {
        *unsaved = false;
        return Step::Idle;
    };
    if agent.update_required() {
        return Step::Idle;
    }
    let enabled = home.breach_watch_enabled();
    let vaults = watched(&agent);
    for v in &vaults {
        if v.breach_watch_enabled() != enabled && v.can_edit() {
            v.set_breach_watch_enabled(enabled);
        }
    }
    let ms = now_ms();
    let next_due = vaults
        .iter()
        .filter_map(|v| v.breach_watch_next_due(ms).map(|due| (due, v.clone())))
        .min_by_key(|(due, _)| *due);
    let due_in = next_due
        .as_ref()
        .map(|(due, _)| Duration::from_millis(due.saturating_sub(ms).max(0) as u64));
    let step = pacer.next(now, if enabled { due_in } else { None });
    if step != Step::Check {
        if *unsaved && step == Step::Idle || *unsaved && last_save.elapsed() >= SAVE_EVERY {
            agent.save_soon();
            *unsaved = false;
            *last_save = Instant::now();
        }
        return step;
    }
    let Some((_, vault)) = next_due else {
        return Step::Idle;
    };
    pacer.sent(now);
    #[cfg(feature = "webdav")]
    if let Err(e) = vault.breach_watch_check_next(ms) {
        crate::applog::plog!("breach watch: a check failed (tried again in an hour): {e}");
    }
    #[cfg(not(feature = "webdav"))]
    let _ = &vault;
    *unsaved = true;
    notify_new(app, &agent, told);
    if last_save.elapsed() >= SAVE_EVERY {
        agent.save_soon();
        *unsaved = false;
        *last_save = Instant::now();
    }
    Step::Check
}

/// Tells about passwords found and not told yet. They count as told once the user could see it.
fn notify_new(app: &AppHandle, agent: &pass_agent::Agent, told: &mut Told) {
    let mut titles = Vec::new();
    let mut ids = Vec::new();
    let mut found = Vec::new();
    for vault in watched(agent) {
        let alerts = vault.breach_watch_alerts();
        if !told.note(&alerts) {
            continue;
        }
        let items: Vec<String> = alerts.iter().map(|a| a.item_id.clone()).collect();
        titles.extend(alerts.into_iter().map(|a| a.title));
        ids.extend(items.clone());
        found.push((vault, items));
    }
    if titles.is_empty() {
        return;
    }
    let (title, text) = alert_text(&titles);
    let _ = app.emit(
        "breach-alert",
        json!({ "title": title, "text": text, "count": titles.len(), "item_ids": ids }),
    );
    if crate::notify::tell_now(app, crate::notify::breach(titles.len())) {
        for (vault, items) in found {
            vault.breach_watch_mark_notified(items);
        }
    }
    agent.save_soon();
}

/// `{ enabled, unread, found: [{ id, title, count, checked_at }] }` for Password health, its dot and Settings.
pub(crate) fn status_json(agent: &pass_agent::Agent, home: &pass_core::Vault) -> Value {
    let vaults = watched(agent);
    let unread: usize = vaults.iter().map(|v| v.breach_watch_unread()).sum();
    let found: Vec<Value> = vaults
        .iter()
        .flat_map(|v| v.breach_watch_found())
        .map(|a| json!({ "id": a.item_id, "title": a.title, "count": a.count, "checked_at": a.checked_at }))
        .collect();
    json!({ "enabled": home.breach_watch_enabled(), "unread": unread, "found": found })
}

#[tauri::command]
pub async fn breach_watch_status(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let agent = state.require_agent()?;
        let home = agent.peek_vault().ok_or_else(|| VAULT_LOCKED.to_string())?;
        Ok(status_json(&agent, &home))
    })
    .await
}

/// Password health shows what the checks found: the dot goes, and nothing of it is told any more.
#[tauri::command]
pub async fn breach_watch_read(app: AppHandle) -> Res<()> {
    blocking(move || {
        let state = app_state(&app);
        let agent = state.require_agent()?;
        agent.peek_vault().ok_or_else(|| VAULT_LOCKED.to_string())?;
        let mut changed = false;
        for v in watched(&agent) {
            changed |= v.breach_watch_mark_read();
        }
        if changed {
            agent.save_soon();
        }
        Ok(())
    })
    .await
}

/// Turns the automatic checks on or off on this PC (every open vault the user may see), and saves.
#[tauri::command]
pub async fn breach_watch_set(app: AppHandle, enabled: bool) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let agent = state.require_agent()?;
        let home = agent.vault().ok_or_else(|| VAULT_LOCKED.to_string())?;
        home.set_breach_watch_enabled(enabled);
        for v in watched(&agent) {
            if v.can_edit() {
                v.set_breach_watch_enabled(enabled);
            }
        }
        agent.save().map_err(crate::commands::pass_err)?;
        Ok(status_json(&agent, &home))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn alert(item: &str, checked_at: i64) -> pass_core::breach_watch::BreachAlert {
        pass_core::breach_watch::BreachAlert {
            item_id: item.into(),
            title: "Bank".into(),
            count: 3,
            checked_at,
        }
    }

    /// A find that no notification could show stays untold in the vault, but the windows hear of it once per check.
    #[test]
    fn an_untold_find_is_not_repeated_with_every_request() {
        let mut told = Told::default();
        assert!(!told.note(&[]));
        assert!(told.note(&[alert("a", 1)]));
        assert!(!told.note(&[alert("a", 1)]));
        assert!(told.note(&[alert("a", 1), alert("b", 1)]));
        assert!(told.note(&[alert("a", 2)]), "found again a week later");
    }

    /// Told means seen: marked only after the notification was shown.
    #[test]
    fn a_find_counts_as_told_only_when_it_could_be_seen() {
        let code = include_str!("breach_watch.rs");
        let body = &code[code.find("fn notify_new(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let shown = body.find("if crate::notify::tell_now(").unwrap();
        assert_eq!(body.matches("breach_watch_mark_notified").count(), 1);
        assert!(body.find("breach_watch_mark_notified").unwrap() > shown);
    }

    #[test]
    fn nothing_while_locked_or_off() {
        let mut p = Pacer::default();
        let t0 = Instant::now();
        assert_eq!(p.next(t0, Some(Duration::ZERO)), Step::Idle);
        p.observe(t0, Some(1));
        assert_eq!(p.next(t0 + secs(3600), None), Step::Idle);
    }

    #[test]
    fn the_first_request_waits_ten_minutes_after_the_unlock() {
        let mut p = Pacer::default();
        let t0 = Instant::now();
        p.observe(t0, Some(1));
        assert_eq!(p.next(t0, Some(Duration::ZERO)), Step::Wait(FIRST_AFTER_UNLOCK));
        assert_eq!(p.next(t0 + secs(599), Some(Duration::ZERO)), Step::Wait(secs(1)));
        assert_eq!(p.next(t0 + secs(600), Some(Duration::ZERO)), Step::Check);
        // The same vault seen again keeps its unlock time; a lock and unlock starts over.
        p.observe(t0 + secs(700), Some(1));
        assert_eq!(p.next(t0 + secs(700), Some(Duration::ZERO)), Step::Check);
        p.observe(t0 + secs(701), None);
        p.observe(t0 + secs(702), Some(2));
        assert_eq!(
            p.next(t0 + secs(702), Some(Duration::ZERO)),
            Step::Wait(FIRST_AFTER_UNLOCK)
        );
    }

    #[test]
    fn requests_are_two_seconds_apart_and_300_an_hour() {
        let mut p = Pacer::default();
        let t0 = Instant::now();
        p.observe(t0, Some(1));
        let mut t = t0 + FIRST_AFTER_UNLOCK;
        let mut sent = 0;
        // Run an hour and a bit, checking whenever allowed.
        while t < t0 + FIRST_AFTER_UNLOCK + HOUR {
            match p.next(t, Some(Duration::ZERO)) {
                Step::Check => {
                    p.sent(t);
                    sent += 1;
                    assert!(
                        matches!(p.next(t, Some(Duration::ZERO)), Step::Wait(d) if d >= BETWEEN_REQUESTS)
                    );
                    t += Duration::from_millis(500);
                }
                Step::Wait(d) => t += d,
                Step::Idle => unreachable!(),
            }
        }
        assert_eq!(sent, MAX_PER_HOUR);
        // The hour's first request ages out, then one more goes.
        let first = t0 + FIRST_AFTER_UNLOCK;
        assert_eq!(p.next(first + HOUR, Some(Duration::ZERO)), Step::Check);
    }

    #[test]
    fn a_password_due_later_waits_for_it() {
        let mut p = Pacer::default();
        let t0 = Instant::now();
        p.observe(t0, Some(1));
        assert_eq!(
            p.next(t0 + secs(3600), Some(secs(90))),
            Step::Wait(secs(90))
        );
    }

    #[test]
    fn one_alert_names_the_item_several_are_counted() {
        let (title, one) = alert_text(&["GitHub".to_string()]);
        assert_eq!(title, "A saved password was found in a data breach");
        assert_eq!(
            one,
            "The password for GitHub appeared in a data breach. Change it soon."
        );
        let (_, many) = alert_text(&["A".to_string(), "B".to_string(), "C".to_string()]);
        assert_eq!(
            many,
            "The passwords for 3 items appeared in data breaches. Change them soon."
        );
    }
}
