//! Windows Hello starts by itself, once, when the person brings a locked Passyble window to the front (Alt+Tab, a click
//! on it, its taskbar button), as it does when they open it (`popups::open_main`, startup.rs).
//!
//! Focus also comes back without the person asking for anything: after the Windows lock screen, sleep, the Hello dialog
//! (a cancel would start the next prompt), a file dialog or a popup of Passyble's own, or because Passyble itself
//! brought the window up. [`Front`] keeps what is needed to tell these apart and decides; it is plain data, so the tests
//! cover each case.
//!
//! The focus events arrive on the UI thread. There [`Front`]'s own lock is all that is taken, held for a few
//! assignments and never while calling a window or the agent; the rest ([`ask`]) runs on a thread.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager};

use crate::platform::Away;
use crate::state::{lock, AppState};

/// A focus loss shorter than this is the webview and its window passing the focus on, not the person leaving.
const LEFT_FOR: Duration = Duration::from_millis(300);
/// How long the focus may take to come back once a dialog or popup of Passyble's own closed, or Passyble brought its
/// window up.
const OWN_SETTLE: Duration = Duration::from_secs(3);
/// A lock this recent is what the person was just doing (Lock in the tray, a shortcut), so the focus that returns
/// after it isn't a wish to unlock again.
const LOCK_SETTLE: Duration = Duration::from_secs(3);
/// How long after the lock screen, a user switch or sleep the returning focus is Windows' doing.
const BACK_SETTLE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lock {
    Open,
    /// Since when; `None`: since the start of Passyble.
    Locked(Option<Instant>),
}

#[derive(Debug)]
struct Front {
    /// The main window has the focus.
    focused: bool,
    /// When it lost it; `None` before the first time.
    left: Option<Instant>,
    vault: Lock,
    /// Another window of Passyble's has the focus (its label).
    popup: Option<String>,
    /// Windows Hello prompts and file dialogs open now.
    dialogs: u32,
    /// When the last of those, or a popup, closed.
    own_closed: Option<Instant>,
    /// When Passyble itself last brought the main window up.
    shown: Option<Instant>,
    /// What keeps the person away from the desktop now (one flag per [`Away`]).
    away: [bool; 3],
    back: Option<Instant>,
}

fn within(at: Option<Instant>, now: Instant, limit: Duration) -> bool {
    at.is_some_and(|at| now.saturating_duration_since(at) < limit)
}

impl Front {
    const fn new() -> Front {
        Front {
            focused: false,
            left: None,
            vault: Lock::Locked(None),
            popup: None,
            dialogs: 0,
            own_closed: None,
            shown: None,
            away: [false; 3],
            back: None,
        }
    }

    /// The main window gained or lost the focus. `true`: the person brought it to the front while the vault was already
    /// locked, so its unlock screen may start Windows Hello, once for this gain.
    fn main_focus(&mut self, focused: bool, now: Instant) -> bool {
        if focused == self.focused {
            return false;
        }
        self.focused = focused;
        if !focused {
            self.left = Some(now);
            return false;
        }
        let was_away = self
            .left
            .is_some_and(|at| now.saturating_duration_since(at) >= LEFT_FOR);
        let locked_before = match self.vault {
            Lock::Open => false,
            Lock::Locked(since) => !within(since, now, LOCK_SETTLE),
        };
        let from_own = self.popup.is_some()
            || self.dialogs > 0
            || within(self.own_closed, now, OWN_SETTLE)
            || within(self.shown, now, OWN_SETTLE);
        let from_system = self.away.contains(&true) || within(self.back, now, BACK_SETTLE);
        was_away && locked_before && !from_own && !from_system
    }

    fn popup_focus(&mut self, label: &str, focused: bool, now: Instant) {
        if focused {
            self.popup = Some(label.to_string());
        } else {
            self.popup_closed(label, now);
        }
    }

    fn popup_closed(&mut self, label: &str, now: Instant) {
        if self.popup.as_deref() == Some(label) {
            self.popup = None;
            self.own_closed = Some(now);
        }
    }

    fn vault_lock(&mut self, locked: bool, now: Instant) {
        self.vault = if locked {
            Lock::Locked(Some(now))
        } else {
            Lock::Open
        };
    }

    fn system(&mut self, what: Away, gone: bool, now: Instant) {
        self.away[what as usize] = gone;
        if !gone {
            self.back = Some(now);
        }
    }

    fn dialog_closed(&mut self, now: Instant) {
        self.dialogs = self.dialogs.saturating_sub(1);
        self.own_closed = Some(now);
    }
}

static FRONT: Mutex<Front> = Mutex::new(Front::new());

/// `WindowEvent::Focused` of window `label`, on the UI thread.
pub fn window_focused(app: &AppHandle, label: &str, focused: bool) {
    let now = Instant::now();
    if label != "main" {
        lock(&FRONT).popup_focus(label, focused, now);
        return;
    }
    let start = lock(&FRONT).main_focus(focused, now);
    if start {
        ask(app);
    }
}

/// The agent has the last word on "locked", and asking it can wait for the disk: never on the UI thread.
fn ask(app: &AppHandle) {
    let app = app.clone();
    let spawned = std::thread::Builder::new()
        .name("pass-front".into())
        .spawn(move || {
            let locked = app
                .try_state::<Arc<AppState>>()
                .and_then(|state| state.agent())
                .is_some_and(|agent| agent.is_locked());
            let still = {
                let front = lock(&FRONT);
                front.focused && front.vault != Lock::Open
            };
            if locked && still {
                crate::popups::grant_auto_hello(&app);
            }
        });
    if let Err(e) = spawned {
        crate::applog::plog!("window: no thread to offer Windows Hello: {e}");
    }
}

pub fn lock_changed(locked: bool) {
    lock(&FRONT).vault_lock(locked, Instant::now());
}

/// Whether the person has the main window in front of them now: it has the focus, and they are at the desktop.
pub fn person_looks() -> bool {
    let front = lock(&FRONT);
    front.focused && !front.away.contains(&true)
}

/// Passyble brings the main window up itself, or the person opened it, which gives its own grant.
pub fn main_shown() {
    lock(&FRONT).shown = Some(Instant::now());
}

/// A window of Passyble's own is hidden (its focus event may come late or not at all).
pub fn hidden(label: &str) {
    lock(&FRONT).popup_closed(label, Instant::now());
}

/// The lock screen, a user switch or sleep begins (`gone`) or ends.
pub fn system(what: Away, gone: bool) {
    lock(&FRONT).system(what, gone, Instant::now());
}

/// Held while a Windows Hello prompt or a file dialog is open.
pub struct OwnDialog(());

pub fn own_dialog() -> OwnDialog {
    lock(&FRONT).dialogs += 1;
    OwnDialog(())
}

impl Drop for OwnDialog {
    fn drop(&mut self) {
        lock(&FRONT).dialog_closed(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    /// The main window lost the focus to another app a minute ago, with the vault locked since before that.
    fn behind(now: Instant) -> Front {
        let mut front = Front::new();
        front.main_focus(true, now);
        front.main_focus(false, now);
        front
    }

    #[test]
    fn bringing_a_locked_window_to_the_front_asks_once_per_gain() {
        let t = Instant::now();
        let mut front = behind(t);
        assert!(front.main_focus(true, t + 60 * SEC));
        assert!(!front.main_focus(true, t + 61 * SEC), "the same gain reported again");
        front.main_focus(false, t + 62 * SEC);
        assert!(front.main_focus(true, t + 70 * SEC), "the next gain");
    }

    #[test]
    fn restoring_a_minimized_window_counts_and_its_first_focus_does_not() {
        let t = Instant::now();
        let mut front = Front::new();
        assert!(!front.main_focus(true, t), "opened: that has its own grant");
        front.main_focus(false, t + SEC);
        assert!(front.main_focus(true, t + 5 * SEC));
    }

    #[test]
    fn an_open_vault_asks_nothing() {
        let t = Instant::now();
        let mut front = behind(t);
        front.vault_lock(false, t);
        assert!(!front.main_focus(true, t + 60 * SEC));
    }

    #[test]
    fn a_lock_while_the_window_has_the_focus_asks_nothing_until_it_is_left() {
        let t = Instant::now();
        let mut front = behind(t);
        front.vault_lock(false, t);
        front.main_focus(true, t + 10 * SEC);
        front.vault_lock(true, t + 20 * SEC);
        assert!(!front.main_focus(true, t + 21 * SEC));
        // The webview hands the focus around, then Lock from the tray's menu returns it.
        front.main_focus(false, t + 30 * SEC);
        assert!(!front.main_focus(true, t + 30 * SEC + Duration::from_millis(100)));
        front.main_focus(false, t + 40 * SEC);
        assert!(front.main_focus(true, t + 50 * SEC));
    }

    #[test]
    fn the_focus_that_returns_right_after_a_lock_asks_nothing() {
        let t = Instant::now();
        let mut front = behind(t);
        front.vault_lock(true, t + 10 * SEC);
        assert!(!front.main_focus(true, t + 11 * SEC));
    }

    #[test]
    fn coming_back_from_the_lock_screen_a_user_switch_or_sleep_asks_nothing() {
        let t = Instant::now();
        for what in [Away::Locked, Away::Disconnected, Away::Asleep] {
            // The focus returns before Windows says the person is back.
            let mut front = behind(t);
            front.system(what, true, t + SEC);
            assert!(!front.main_focus(true, t + 3600 * SEC), "{what:?}");
            // And after.
            let mut front = behind(t);
            front.system(what, true, t + SEC);
            front.system(what, false, t + 3600 * SEC);
            assert!(!front.main_focus(true, t + 3605 * SEC), "{what:?}");
            // Later it is the person again.
            front.main_focus(false, t + 3606 * SEC);
            assert!(front.main_focus(true, t + 3620 * SEC), "{what:?}");
        }
    }

    #[test]
    fn a_resume_to_the_lock_screen_is_not_back_yet() {
        let t = Instant::now();
        let mut front = behind(t);
        front.system(Away::Asleep, true, t + SEC);
        front.system(Away::Locked, true, t + 2 * SEC);
        front.system(Away::Asleep, false, t + 100 * SEC);
        assert!(!front.main_focus(true, t + 200 * SEC));
    }

    #[test]
    fn the_hello_or_file_dialog_closing_asks_nothing() {
        let t = Instant::now();
        let mut front = behind(t);
        front.dialogs = 1;
        assert!(!front.main_focus(true, t + 10 * SEC), "still open");
        front.main_focus(false, t + 11 * SEC);
        front.dialog_closed(t + 20 * SEC);
        assert!(!front.main_focus(true, t + 21 * SEC), "cancelled a moment ago");
        front.main_focus(false, t + 22 * SEC);
        assert!(front.main_focus(true, t + 30 * SEC), "left and brought back later");
    }

    #[test]
    fn a_popup_of_its_own_asks_nothing_whichever_event_comes_first() {
        let t = Instant::now();
        let mut front = behind(t);
        front.popup_focus("prompt", true, t + SEC);
        assert!(!front.main_focus(true, t + 10 * SEC), "the popup's loss comes later");
        let mut front = behind(t);
        front.popup_focus("prompt", true, t + SEC);
        front.popup_focus("prompt", false, t + 10 * SEC);
        assert!(!front.main_focus(true, t + 10 * SEC));
        // Hidden without a focus event: it doesn't count as open for ever.
        let mut front = behind(t);
        front.popup_focus("quickaccess", true, t + SEC);
        front.popup_closed("quickaccess", t + 2 * SEC);
        assert!(front.main_focus(true, t + 60 * SEC));
    }

    #[test]
    fn a_window_passyble_brings_up_itself_asks_nothing() {
        let t = Instant::now();
        let mut front = behind(t);
        front.shown = Some(t + 60 * SEC);
        assert!(!front.main_focus(true, t + 61 * SEC));
    }

    /// Every file dialog says it is open, so its close isn't taken for the person coming back.
    #[test]
    fn every_file_dialog_is_marked() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dialogs = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("front.rs") {
                continue;
            }
            let code = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            let opened = code.matches(".blocking_pick_file").count() + code.matches(".blocking_save_file").count();
            let marked = code.matches("let _open = crate::front::own_dialog();\n").count();
            assert_eq!(opened, marked, "{}", path.display());
            dialogs += opened;
        }
        assert!(dialogs >= 14, "{dialogs}");
    }
}
