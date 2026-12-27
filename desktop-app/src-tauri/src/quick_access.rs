//! Quick access (global shortcut, `Ctrl+Shift+Space` by default; shortcuts.rs): a small search window over every
//! vault. It searches with the `search` command and copies with `copy_field`, so the secrets never pass
//! through its webview and a copy is cleared after 45 s like any other (clipboard.rs). Like every Passyble window it
//! is kept out of screenshots and screen sharing (popups.rs).
//!
//! Soft-locked, it opens at once with the kept list (no secrets in it) and asks to unlock only for a password, a
//! 2FA code or opening an item ([`quick_access_unlock`]); a username is copied right away. Only with no list to show (locked completely, or "Keep list
//! visible when locked" off) does it ask first. The unlock is auto-type's: Windows Hello when it is on, else the master
//! password in the main window. It closes when it loses the focus.

use std::sync::Arc;
use std::thread;

use serde_json::json;
use tauri::{AppHandle, Emitter, Manager};

use crate::popups;
use crate::state::AppState;

pub fn open(app: &AppHandle) {
    let app = app.clone();
    let _ = thread::Builder::new()
        .name("pass-quick-access".into())
        .spawn(move || {
            let state = app.state::<Arc<AppState>>().inner().clone();
            let Some(agent) = state.agent() else {
                // No vault yet: the main window has the onboarding.
                popups::show_main(&app);
                return;
            };
            if asks_first(agent.is_locked(), agent.is_soft_locked())
                && !pass_agent::Ui::request_unlock(state.ui.as_ref())
            {
                return;
            }
            let closed = crate::vaults::closed_count(&state.settings(), &agent);
            crate::webview_memory::wake(&app, "quickaccess");
            let _ = app.emit_to("quickaccess", "quickaccess", json!({ "closed_vaults": closed }));
            popups::show_quick_access(&app);
        });
}

/// Whether the window can't open without an unlock: there is no list to show.
fn asks_first(locked: bool, soft_locked: bool) -> bool {
    locked && !soft_locked
}

/// What a locked item was picked for, as `copy_field` names it, or "open".
fn known_use(what: &str) -> bool {
    matches!(what, "password" | "username" | "totp" | "open")
}

/// Uses item `id` of a locked list: unlocks first, then copies `what` or opens the item, so it is one key press for the
/// user. The window is hidden meanwhile (it stays on top of others, also of the unlock prompt) and comes back to say
/// how a copy went. An unlock the user cancels ends it without a word.
#[tauri::command]
pub fn quick_access_unlock(app: AppHandle, id: String, what: String) -> Result<(), String> {
    if !known_use(&what) {
        return Err(crate::errors::internal("item field", &what));
    }
    popups::hide(&app, "quickaccess");
    thread::Builder::new()
        .name("pass-quick-access-use".into())
        .spawn(move || {
            let state = app.state::<Arc<AppState>>();
            // The user just picked an item: a Cancel moments ago was for something else.
            state.ui.forget_hello_cancel();
            if !pass_agent::Ui::request_unlock(state.ui.as_ref()) {
                return;
            }
            if what == "open" {
                return quick_access_open(app.clone(), id);
            }
            let answer = match crate::commands::copy_field(state.clone(), id, what.clone()) {
                Ok(()) => json!({ "copied": what }),
                Err(e) => json!({ "error": e }),
            };
            crate::webview_memory::wake(&app, "quickaccess");
            let _ = app.emit_to("quickaccess", "quickaccess", answer);
            popups::show_quick_access(&app);
        })
        .map(|_| ())
        .map_err(|e| crate::errors::internal("quick access", e))
}

#[tauri::command]
pub fn quick_access_open(app: AppHandle, id: String) {
    popups::hide(&app, "quickaccess");
    crate::webview_memory::wake(&app, "main");
    let _ = app.emit_to("main", "show-item", json!({ "id": id }));
    popups::open_main(&app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_vault_without_a_list_asks_before_the_window_opens() {
        assert!(!asks_first(false, false), "unlocked");
        assert!(!asks_first(true, true), "locked, the list is kept");
        assert!(asks_first(true, false), "locked completely");
    }

    #[test]
    fn a_locked_item_can_be_copied_from_or_opened_and_nothing_else() {
        for what in ["password", "username", "totp", "open"] {
            assert!(known_use(what), "{what}");
        }
        for what in ["", "card_number", "notes"] {
            assert!(!known_use(what), "{what}");
        }
    }
}
