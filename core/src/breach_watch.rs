//! Automatic breach alerts: which saved login passwords to check against Have I Been Pwned next,
//! what the checks found, and which finds still need a notification.
//!
//! The apps drive it from a timer while the vault is unlocked:
//! 1. [`Vault::breach_watch_plan`] lists the range requests that are due (none while the per-device
//!    setting [`Vault::breach_watch_enabled`] is off, which it is until the user turns it on).
//! 2. For each, the app sends `GET https://api.pwnedpasswords.com/range/<prefix>` with
//!    `Add-Padding: true` (or calls [`Vault::breach_watch_check_next`], which does it all in
//!    builds with a network stack) and hands the answer to [`Vault::breach_watch_record`], or an
//!    error to [`Vault::breach_watch_record_error`]. Only the 5-character SHA-1 prefix leaves the
//!    device.
//! 3. [`Vault::breach_watch_alerts`] lists the passwords found and not yet notified: one
//!    notification for one, one grouped notification for several. Then
//!    [`Vault::breach_watch_mark_notified`].
//! 4. [`Vault::breach_watch_next_due`] says when to wake up next.
//!
//! A password is due when it was never checked, when it changed since its last check, or when its
//! last check is more than [`BREACH_RECHECK_MS`] old. After an error its checks wait
//! [`BREACH_RETRY_MS`]; an error never alerts. Each item and password alerts once.
//!
//! The state is this device's only: it lives in the local vault file, sealed with the vault key
//! (`VaultFile::breach_watch`), never in the copy other devices get, an export or a backup. It
//! holds no password and no plain hash of one: each entry is keyed by an HMAC-SHA256 of the item
//! id and password, under a key from HKDF-SHA256(vault key, `pass/breach-watch/v1`) made with
//! the state. The key is kept in the sealed state, so a later new vault key (a password change)
//! doesn't make every password look new and alert again.

use std::collections::{BTreeMap, HashMap, HashSet};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::i18n::tr;
use crate::model::{Item, ItemKind};
use crate::vault::Vault;
use crate::{PassError, Result};

/// A checked password is checked again after a week.
pub const BREACH_RECHECK_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// After a failed check, the password's next try waits an hour.
pub const BREACH_RETRY_MS: i64 = 60 * 60 * 1000;

/// HKDF info for the state's HMAC key.
const KEY_INFO: &[u8] = b"pass/breach-watch/v1";
/// Bytes of the HMAC kept as an entry's key.
const MAC_LEN: usize = 16;

/// One HIBP range request: `GET https://api.pwnedpasswords.com/range/<prefix>`. Every due login
/// whose password hash starts with the prefix is answered by the same request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BreachCheck {
    /// The first 5 characters of the uppercase hex SHA-1 of the password(s).
    pub prefix: String,
    /// The logins this request checks.
    pub item_ids: Vec<String>,
}

/// A login whose current password was found in a data breach.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BreachAlert {
    pub item_id: String,
    pub title: String,
    /// How often HIBP has seen the password.
    pub count: u64,
    /// When it was found (Unix ms).
    pub checked_at: i64,
}

/// The HMAC key, zeroed when dropped. Never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct StateKey(String);

impl Drop for StateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateKey(..)")
    }
}

/// What is known about one item's current password.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    /// Last successful check (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checked_at: Option<i64>,
    /// Times HIBP has seen the password at that check; 0: not found.
    #[serde(default, skip_serializing_if = "is_zero")]
    count: u64,
    /// The user was told about this item and password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    notified: bool,
    /// The user opened Password health with this item in it (desktop: the dot until then).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    read: bool,
    /// Last failed check (Unix ms), for the backoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failed_at: Option<i64>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// This device's breach-watch state for one vault (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BreachWatchState {
    /// "Check saved passwords for breaches automatically" on this device. Off by default.
    #[serde(default)]
    enabled: bool,
    /// The HMAC key (base64url), HKDF-SHA256 of the vault key when the state was made.
    key: StateKey,
    /// By base64url HMAC of item id and password.
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
}

impl BreachWatchState {
    pub(crate) fn new(vault_key: &[u8]) -> Self {
        let mut okm = [0u8; 32];
        hkdf::Hkdf::<Sha256>::new(None, vault_key)
            .expand(KEY_INFO, &mut okm)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        let key = StateKey(crate::b64url_encode(okm.to_vec()));
        okm.zeroize();
        Self {
            enabled: false,
            key,
            entries: BTreeMap::new(),
        }
    }

    fn mac(&self, item_id: &str, password: &str) -> String {
        let mut key = crate::b64url_decode(self.key.0.clone()).unwrap_or_default();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("any key length");
        key.zeroize();
        mac.update(item_id.as_bytes());
        mac.update(&[0]);
        mac.update(password.as_bytes());
        crate::b64url_encode(mac.finalize().into_bytes()[..MAC_LEN].to_vec())
    }
}

/// A login with a password, as the planner sees it.
struct Login<'a> {
    item: &'a Item,
    mac: String,
}

impl Login<'_> {
    fn prefix(&self) -> String {
        crate::health::hibp_prefix(self.item.password.clone()).prefix
    }

    fn suffix(&self) -> String {
        crate::health::hibp_prefix(self.item.password.clone()).suffix
    }
}

fn logins<'a>(
    state: &BreachWatchState,
    items: &mut dyn Iterator<Item = &'a Item>,
) -> Vec<Login<'a>> {
    items
        .filter(|i| i.kind == ItemKind::Login && !i.password.is_empty())
        .map(|item| Login {
            mac: state.mac(&item.id, &item.password),
            item,
        })
        .collect()
}

/// When this entry's password is next due (Unix ms); `now` if it is due now.
fn due_at(entry: Option<&Entry>, now: i64) -> i64 {
    let Some(entry) = entry else { return now };
    let mut at = match entry.checked_at {
        // A check "in the future" (the clock went back): due again.
        Some(checked) if checked <= now => checked.saturating_add(BREACH_RECHECK_MS),
        _ => now,
    };
    if let Some(failed) = entry.failed_at.filter(|&f| f <= now) {
        at = at.max(failed.saturating_add(BREACH_RETRY_MS));
    }
    at.max(now)
}

fn is_due(entry: Option<&Entry>, now: i64) -> bool {
    due_at(entry, now) <= now
}

/// Drops entries of passwords no login has any more (changed, deleted, trashed).
fn prune(state: &mut BreachWatchState, logins: &[Login]) {
    let live: HashSet<&str> = logins.iter().map(|l| l.mac.as_str()).collect();
    state.entries.retain(|mac, _| live.contains(mac.as_str()));
}

/// The due range requests, at most `max`: never-checked passwords first, then the longest
/// unchecked. Logins sharing a hash prefix share a request.
fn plan(state: &BreachWatchState, logins: &[Login], now: i64, max: usize) -> Vec<BreachCheck> {
    let mut due: Vec<(&Login, Option<i64>)> = logins
        .iter()
        .map(|l| (l, state.entries.get(&l.mac)))
        .filter(|(_, e)| is_due(*e, now))
        .map(|(l, e)| (l, e.and_then(|e| e.checked_at)))
        .collect();
    // `None` (never checked) sorts first.
    due.sort_by(|(a, at), (b, bt)| at.cmp(bt).then_with(|| a.item.id.cmp(&b.item.id)));
    let mut checks: Vec<BreachCheck> = Vec::new();
    let mut by_prefix: HashMap<String, usize> = HashMap::new();
    for (login, _) in due {
        let prefix = login.prefix();
        match by_prefix.get(&prefix) {
            Some(&i) => checks[i].item_ids.push(login.item.id.clone()),
            None if checks.len() < max => {
                by_prefix.insert(prefix.clone(), checks.len());
                checks.push(BreachCheck {
                    prefix,
                    item_ids: vec![login.item.id.clone()],
                });
            }
            None => {}
        }
    }
    checks
}

/// Whether `body` reads as a HIBP range answer (`SUFFIX:COUNT` lines with 35-character hex
/// suffixes), not an empty page or a captive portal's.
fn is_range_answer(body: &str) -> bool {
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut any = false;
    lines.all(|line| {
        any = true;
        line.split_once(':').is_some_and(|(suffix, count)| {
            suffix.len() == 35
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                && count.trim().parse::<u64>().is_ok()
        })
    }) && any
}

fn is_prefix(prefix: &str) -> bool {
    prefix.len() == 5 && prefix.bytes().all(|b| b.is_ascii_hexdigit())
}

fn bad_answer() -> PassError {
    PassError::Network(tr!(
        "net.unexpected_answer",
        action = tr!("action.breach_check")
    ))
}

/// Stores a range answer for every login with this prefix. Returns how many logins now wait for
/// a notification that didn't before.
fn record(state: &mut BreachWatchState, logins: &[Login], prefix: &str, body: &str, now: i64) -> u32 {
    let mut new_alerts = 0;
    for login in logins {
        if !login.prefix().eq_ignore_ascii_case(prefix) {
            continue;
        }
        let count = crate::health::hibp_match(body.to_string(), login.suffix());
        let entry = state.entries.entry(login.mac.clone()).or_default();
        let was_pending = entry.count > 0 && !entry.notified;
        entry.checked_at = Some(now);
        entry.count = count;
        entry.failed_at = None;
        if count > 0 && !entry.notified && !was_pending {
            new_alerts += 1;
        }
    }
    new_alerts
}

fn record_error(state: &mut BreachWatchState, logins: &[Login], prefix: &str, now: i64) {
    for login in logins {
        if login.prefix().eq_ignore_ascii_case(prefix) {
            state.entries.entry(login.mac.clone()).or_default().failed_at = Some(now);
        }
    }
}

/// Logins whose current password was found, with `pending` only those not notified yet, by title.
fn found(state: &BreachWatchState, logins: &[Login], pending: bool) -> Vec<BreachAlert> {
    let mut out: Vec<BreachAlert> = logins
        .iter()
        .filter_map(|l| {
            let e = state.entries.get(&l.mac)?;
            (e.count > 0 && !(pending && e.notified)).then(|| BreachAlert {
                item_id: l.item.id.clone(),
                title: l.item.title.clone(),
                count: e.count,
                checked_at: e.checked_at.unwrap_or_default(),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.item_id.cmp(&b.item_id))
    });
    out
}

impl Vault {
    /// Runs `f` over this vault's breach-watch state (made on first use) and its live logins.
    fn breach_watch<R>(&self, f: impl FnOnce(&mut BreachWatchState, &[Login]) -> R) -> R {
        self.with_breach_watch(|slot, vault_key, items| {
            let state = slot.get_or_insert_with(|| BreachWatchState::new(vault_key));
            let logins = logins(state, items);
            f(state, &logins)
        })
    }

    /// Reads the state without making one.
    fn breach_watch_read_state<R>(
        &self,
        f: impl FnOnce(&BreachWatchState, &[Login]) -> R,
    ) -> Option<R> {
        self.with_breach_watch(|slot, _, items| {
            let state = slot.as_ref()?;
            let logins = logins(state, items);
            Some(f(state, &logins))
        })
    }
}

impl Vault {
    /// How many passwords found by the automatic checks the user hasn't looked at yet, told about or not. 0 while the
    /// checks are off.
    pub fn breach_watch_unread(&self) -> usize {
        self.breach_watch_read_state(|s, logins| {
            let unread = |l: &&Login| s.entries.get(&l.mac).is_some_and(|e| e.count > 0 && !e.read);
            if s.enabled {
                logins.iter().filter(unread).count()
            } else {
                0
            }
        })
        .unwrap_or(0)
    }

    /// The user looked at everything found so far, so there is nothing left to tell either. `true`: something was
    /// still unread (or not told), so the vault is worth saving.
    pub fn breach_watch_mark_read(&self) -> bool {
        let open = |e: &Entry| e.count > 0 && !(e.read && e.notified);
        // Nothing found: no state is made for a vault that has none.
        if self.breach_watch_read_state(|s, _| s.entries.values().any(open)) != Some(true) {
            return false;
        }
        self.breach_watch(|s, _| {
            for entry in s.entries.values_mut().filter(|e| open(e)) {
                entry.read = true;
                entry.notified = true;
            }
        });
        true
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// "Check saved passwords for breaches automatically" on this device: off until the user
    /// turns it on. Kept in this device's vault file only.
    pub fn breach_watch_enabled(&self) -> bool {
        self.breach_watch_read_state(|s, _| s.enabled).unwrap_or(false)
    }

    /// Turns automatic breach checks on or off on this device. Turning them off keeps what was
    /// found, so turning them on again doesn't alert twice.
    pub fn set_breach_watch_enabled(&self, enabled: bool) {
        self.breach_watch(|s, logins| {
            s.enabled = enabled;
            prune(s, logins);
        });
    }

    /// The range requests due at `now_ms`, at most `max_requests`: passwords never checked
    /// first, then the ones checked longest ago. Empty while automatic checks are off.
    pub fn breach_watch_plan(&self, now_ms: i64, max_requests: u32) -> Vec<BreachCheck> {
        self.breach_watch_read_state(|s, logins| {
            if s.enabled {
                plan(s, logins, now_ms, max_requests as usize)
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default()
    }

    /// Stores the answer to the range request for `prefix` (the body of
    /// `GET https://api.pwnedpasswords.com/range/<prefix>`): every login whose password hash
    /// starts with it counts as checked at `now_ms`. Returns how many logins now wait for an alert
    /// ([`Vault::breach_watch_alerts`]) that didn't before. An answer that isn't a range answer
    /// counts as an error (the backoff starts) and returns `Network`.
    pub fn breach_watch_record(
        &self,
        prefix: String,
        range_response: String,
        now_ms: i64,
    ) -> Result<u32> {
        if !is_prefix(&prefix) {
            return Err(PassError::InvalidInput(tr!("error.internal")));
        }
        if !is_range_answer(&range_response) {
            self.breach_watch_record_error(prefix, now_ms);
            return Err(bad_answer());
        }
        Ok(self.breach_watch(|s, logins| {
            prune(s, logins);
            record(s, logins, &prefix, &range_response, now_ms)
        }))
    }

    /// The range request for `prefix` failed (no network, an error status): its logins wait
    /// [`BREACH_RETRY_MS`] before the next try. Never alerts.
    pub fn breach_watch_record_error(&self, prefix: String, now_ms: i64) {
        if !is_prefix(&prefix) {
            return;
        }
        self.breach_watch(|s, logins| {
            prune(s, logins);
            record_error(s, logins, &prefix, now_ms);
        });
    }

    /// Logins whose current password was found in a breach and that the user wasn't told about
    /// yet, by title. Show one notification for one, a grouped one for several; then
    /// [`Vault::breach_watch_mark_notified`]. Empty while automatic checks are off.
    pub fn breach_watch_alerts(&self) -> Vec<BreachAlert> {
        self.breach_watch_read_state(|s, logins| {
            if s.enabled {
                found(s, logins, true)
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default()
    }

    /// The user was told about these logins' current passwords: they never alert again (a new
    /// password does).
    pub fn breach_watch_mark_notified(&self, item_ids: Vec<String>) {
        let ids: HashSet<String> = item_ids.into_iter().collect();
        self.breach_watch(|s, logins| {
            prune(s, logins);
            for login in logins.iter().filter(|l| ids.contains(&l.item.id)) {
                if let Some(entry) = s.entries.get_mut(&login.mac) {
                    entry.notified |= entry.count > 0;
                }
            }
        });
    }

    /// Every login whose current password the automatic checks found in a breach, notified or
    /// not, by title (for Password health).
    pub fn breach_watch_found(&self) -> Vec<BreachAlert> {
        self.breach_watch_read_state(|s, logins| found(s, logins, false))
            .unwrap_or_default()
    }

    /// When the next check is due (Unix ms; `now_ms` if one is due now), for the app's timer.
    /// `None` while automatic checks are off or without logins with a password.
    pub fn breach_watch_next_due(&self, now_ms: i64) -> Option<i64> {
        self.breach_watch_read_state(|s, logins| {
            if !s.enabled {
                return None;
            }
            logins
                .iter()
                .map(|l| due_at(s.entries.get(&l.mac), now_ms))
                .min()
        })
        .flatten()
    }
}

#[cfg(feature = "webdav")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Vault {
    /// Sends the next due range request and records its answer, for a desktop timer (one call per
    /// tick). Blocking: call it off the UI thread; the vault isn't locked while it waits.
    /// `None` when nothing is due (or checks are off), otherwise how many logins now wait for an
    /// alert. A failed request is recorded (the backoff starts) and returned as the error.
    pub fn breach_watch_check_next(&self, now_ms: i64) -> Result<Option<u32>> {
        let Some(check) = self.breach_watch_plan(now_ms, 1).into_iter().next() else {
            return Ok(None);
        };
        match crate::health::hibp_range(&check.prefix) {
            Ok(body) => self.breach_watch_record(check.prefix, body, now_ms).map(Some),
            Err(e) => {
                self.breach_watch_record_error(check.prefix, now_ms);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
#[path = "breach_watch_tests.rs"]
mod tests;
