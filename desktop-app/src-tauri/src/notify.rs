//! System notifications (Windows, macOS, Linux): what happens while nobody looks at the main window. They can show on
//! a lock screen and to anyone near it, so their text never has an item, a website, a vault or a person in it; the
//! window says those in its own message. A click opens the page it is about.

use std::sync::Arc;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use crate::i18n::{tr, trn};
use crate::state::AppState;
use crate::{front, platform, popups, tray};

/// What a click opens in the main window. Locked, the page comes after the unlock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Page {
    Main,
    Health,
    Teams,
    Account,
    /// The support request with this reference, or all of them.
    Support(Option<String>),
}

impl Page {
    /// The main window's event for the page (main.js, support.js).
    fn event(&self) -> Option<(&'static str, Value)> {
        match self {
            Self::Main => None,
            Self::Health => Some(("show-health", json!({}))),
            Self::Teams => Some(("show-teams", json!({ "section": "" }))),
            Self::Account => Some(("show-account", json!({}))),
            Self::Support(reference) => Some(("show-support", json!({ "reference": reference }))),
        }
    }

    fn open(&self, app: &AppHandle) {
        crate::webview_memory::wake(app, "main");
        if let Some((event, payload)) = self.event() {
            let _ = app.emit_to("main", event, payload);
        }
        popups::open_main(app);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    /// A newer note of the same kind takes the older one's place.
    tag: &'static str,
    text: String,
    page: Page,
}

fn note(tag: &'static str, text: String, page: Page) -> Note {
    Note { tag, text, page }
}

/// `count` passwords were found in data breaches.
pub fn breach(count: usize) -> Note {
    note("breach", trn!("notify.breach", count), Page::Health)
}

/// The check started in Password health ended. `text` has a number at most.
pub fn breach_check(text: String) -> Note {
    note("breach-check", text, Page::Health)
}

/// Shared vaults or members changed; the window names them.
pub fn teams() -> Note {
    note("teams", tr!("notify.teams"), Page::Teams)
}

/// The account key's reset (`text` names no one).
pub fn account_key(text: String) -> Note {
    note("account-key", text, Page::Account)
}

/// Support replied to these requests.
pub fn support(references: &[String]) -> Note {
    let one = match references {
        [one] => Some(one.clone()),
        _ => None,
    };
    note("support", tr!("notify.support"), Page::Support(one))
}

pub fn sync(report: &pass_agent::SyncReport) -> Note {
    let text = if report.failed.is_empty() && report.waiting.is_empty() {
        tr!("sync.done")
    } else {
        tr!("notify.sync_failed")
    };
    note("sync", text, Page::Main)
}

pub fn generated(text: String) -> Note {
    note("generated", text, Page::Main)
}

/// What auto-type did or why it stopped.
pub fn autotype(text: String) -> Note {
    note("autotype", text, Page::Main)
}

pub fn unsaved_kept() -> Note {
    note("unsaved", tr!("tray.unsaved_kept"), Page::Main)
}

/// Shows `note` unless the user looks at the main window, where the caller's own message is. Never waits.
pub fn tell(app: &AppHandle, note: Note) {
    let handle = app.clone();
    let _ = std::thread::Builder::new()
        .name("pass-notify".into())
        .spawn(move || {
            tell_now(&handle, note);
        });
}

/// [`tell`], and whether the user could see it: the system took the notification, or the main window is in front of
/// them. Else the tray's tooltip says it. The first notification on a Mac waits for the user's permission, so never
/// call this on the UI thread.
pub fn tell_now(app: &AppHandle, note: Note) -> bool {
    if front::person_looks() && popups::main_on_screen(app) {
        return true;
    }
    if app.state::<Arc<AppState>>().settings().notifications {
        let handle = app.clone();
        let page = note.page.clone();
        let on_click = move || {
            let page = page.clone();
            let app = handle.clone();
            let _ = handle.run_on_main_thread(move || page.open(&app));
        };
        match platform::notify(&note.text, note.tag, Box::new(on_click)) {
            Ok(()) => return true,
            Err(e) => crate::applog::plog!("notification ({}) not shown: {e}", note.tag),
        }
    }
    tray::notice(app, &note.text);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything the notes are made from here is a number, a fixed text or a text the test below looks at.
    #[test]
    fn a_note_names_no_item_site_vault_or_person() {
        let failed = pass_agent::SyncReport {
            failed: vec![pass_agent::SyncFailure {
                vault: "Contoso family".into(),
                reason: "nas.contoso.example refused".into(),
            }],
            ..Default::default()
        };
        assert_eq!(sync(&failed).text, tr!("notify.sync_failed"));
        assert_eq!(sync(&Default::default()).text, tr!("sync.done"));
        let reply = support(&["PB-1234".into()]);
        assert!(!reply.text.contains("PB-1234"));
        assert_eq!(reply.page, Page::Support(Some("PB-1234".into())));
        assert_eq!(support(&["A".into(), "B".into()]).page, Page::Support(None));
        assert!(breach(3).text.contains('3'));
        for text in [
            breach(1).text,
            breach(3).text,
            teams().text,
            unsaved_kept().text,
        ] {
            assert!(!text.contains('{'), "{text}");
        }
    }

    /// Auto-type's texts with an item or an error in them go to the window only.
    #[test]
    fn only_neutral_texts_leave_the_window() {
        let breach_watch = include_str!("breach_watch.rs");
        assert!(breach_watch.contains("notify::breach(titles.len())"));
        let teams = include_str!("teams_vaults.rs");
        assert!(teams.contains("notify::tell(app, crate::notify::teams())"));
        let tray = include_str!("tray.rs");
        assert!(tray.contains("notify::sync(&report)"));
    }

    #[test]
    fn every_page_has_a_listener_and_a_tag_windows_takes() {
        let main = include_str!("../../ui/main.js");
        let support_js = include_str!("../../ui/views/support.js");
        for page in [
            Page::Health,
            Page::Teams,
            Page::Account,
            Page::Support(None),
        ] {
            let (event, _) = page.event().unwrap();
            let listener = format!("listen(\"{event}\"");
            assert!(
                main.contains(&listener) || support_js.contains(&listener),
                "{event}"
            );
        }
        assert_eq!(Page::Main.event(), None);
        for note in [
            breach(1),
            breach_check(String::new()),
            teams(),
            account_key(String::new()),
            support(&[]),
            sync(&Default::default()),
            generated(String::new()),
            autotype(String::new()),
            unsaved_kept(),
        ] {
            assert!(note.tag.len() <= 16 && !note.tag.is_empty(), "{}", note.tag);
        }
    }
}
