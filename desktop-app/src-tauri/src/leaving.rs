//! Quit and the window's X while a window holds changes that aren't saved. Only the main window knows whether it
//! does, so Quit asks it first; a window that doesn't answer (its page hangs) never keeps Passyble from ending.

use std::sync::Mutex;
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager};

use crate::state::lock;
use crate::{popups, tray};

/// How long Quit waits for the window to say whether anything is unsaved.
const ANSWER: Duration = Duration::from_secs(2);

/// The question Quit put to the window, until it is answered or its time is up.
#[derive(Default)]
struct Question {
    last: u64,
    open: Option<u64>,
}

impl Question {
    fn ask(&mut self) -> u64 {
        self.last += 1;
        self.open = Some(self.last);
        self.last
    }

    fn answered(&mut self) {
        self.open = None;
    }

    /// Whether question `id` still waits; it is over then.
    fn time_is_up(&mut self, id: u64) -> bool {
        let waits = self.open == Some(id);
        if waits {
            self.open = None;
        }
        waits
    }
}

static QUESTION: Mutex<Question> = Mutex::new(Question { last: 0, open: None });

/// Quit from the tray or the menu bar. Locked, no window holds anything: it ends at once.
pub fn quit(app: &AppHandle) {
    let unlocked = app
        .state::<std::sync::Arc<crate::state::AppState>>()
        .agent()
        .is_some_and(|a| !a.is_locked());
    if !unlocked || app.get_webview_window("main").is_none() {
        tray::quit_now(app);
        return;
    }
    let id = lock(&QUESTION).ask();
    let handle = app.clone();
    let asked = std::thread::Builder::new()
        .name("pass-quit-ask".into())
        .spawn(move || {
            crate::webview_memory::wake(&handle, "main");
            let _ = handle.emit_to("main", "quit-asked", ());
            std::thread::sleep(ANSWER);
            if lock(&QUESTION).time_is_up(id) {
                crate::applog::plog!("quit: the window did not answer, ending anyway");
                tray::quit_now(&handle);
            }
        });
    if asked.is_err() {
        tray::quit_now(app);
    }
}

/// The main window's answer to `quit-asked`: `ask`: it has unsaved changes and asks the user now, so it comes to the
/// front; else Passyble ends (nothing unsaved, or the user chose to discard it).
#[tauri::command]
pub fn quit_answer(app: AppHandle, ask: bool) {
    lock(&QUESTION).answered();
    if ask {
        popups::open_main(&app);
    } else {
        tray::quit_now(&app);
    }
}

/// The main window was closed with unsaved changes: they stay in it, and the user is told so.
#[tauri::command]
pub fn unsaved_kept(app: AppHandle) {
    crate::notify::tell(&app, crate::notify::unsaved_kept());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_window_ends_the_wait_and_an_answer_stops_it() {
        let mut q = Question::default();
        let first = q.ask();
        assert!(q.time_is_up(first), "no answer: Quit goes on");
        assert!(!q.time_is_up(first), "once");
        let second = q.ask();
        q.answered();
        assert!(!q.time_is_up(second), "the user is being asked: no timer ends it");
        let third = q.ask();
        assert!(!q.time_is_up(second), "an older question's timer never ends a newer one");
        assert!(q.time_is_up(third));
    }

    /// Every Quit asks: the tray's and the menu bar's.
    #[test]
    fn every_quit_asks_the_window_first() {
        let tray = include_str!("tray.rs");
        assert!(tray.contains(r#""quit" => crate::leaving::quit(app)"#));
        let menu = include_str!("app_menu.rs");
        assert!(menu.contains("Some(Route::Quit) => crate::leaving::quit(app)"));
        assert!(!menu.contains("quit_now"));
    }

    /// Only a Quit the user chose keeps the browser's connector from starting Passyble again (`quit_note`): not an
    /// update, a restart or the end of the Windows session, which end in `lock_before_exit` without it.
    #[test]
    fn only_quit_leaves_the_note_and_every_start_takes_it_away() {
        let tray = include_str!("tray.rs");
        let body = &tray[tray.find("pub fn quit_now(").unwrap()..];
        let body = &body[..body.find("\n}\n").or_else(|| body.find("\r\n}\r\n")).unwrap()];
        assert!(body.contains("quit_note::leave()"));
        assert!(body.contains(r#"notify("app_quit""#));
        let note = ["quit_note", "::leave"].concat();
        assert_eq!(tray.matches(&note).count(), 1);
        for (name, source) in [
            ("main.rs", include_str!("main.rs")),
            ("updates.rs", include_str!("updates.rs")),
            ("commands.rs", include_str!("commands.rs")),
            ("app_menu.rs", include_str!("app_menu.rs")),
            ("start_problems.rs", include_str!("start_problems.rs")),
        ] {
            assert!(!source.contains(&note), "{name}");
        }
        let main = include_str!("main.rs");
        let clear = main.find("quit_note::clear()").unwrap();
        let single = main.find("tauri_plugin_single_instance::init").unwrap();
        let agent = main.find("state.ensure_agent(&handle)").unwrap();
        assert!(single < clear && clear < agent, "the running copy, before it answers the browser");
    }
}
