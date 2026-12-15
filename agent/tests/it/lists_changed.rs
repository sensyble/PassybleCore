//! The extension hears of every change to the open vaults at once (`Ui::lists_changed`, which the
//! desktop app sends on as the `vault_changed` event), so its open menus and lists never show an
//! edit late: edits saved from a window or the extension, a file a sync client replaced. A use of
//! a login or a save with nothing new is no change, and nothing is told while locked.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pass_agent::{Agent, AgentConfig, CardFillRequest, Consent, CrossFillRequest};
use pass_agent::{PasskeyChoice, Ui};
use pass_core::{Item, Vault};
use serde_json::json;

const PASSWORD: &str = "master";

#[derive(Default)]
struct CountingUi {
    told: AtomicUsize,
}

impl CountingUi {
    fn told(&self) -> usize {
        self.told.load(Ordering::SeqCst)
    }
}

impl Ui for CountingUi {
    fn request_unlock(&self) -> bool {
        false
    }
    fn confirm_passkey_create(&self, _: &str, _: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _: &str, _: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _: &str, _: &str) {}
    fn notify_lock_state(&self, _: bool) {}
    fn copy_to_clipboard(&self, _: &str) -> bool {
        false
    }
    fn confirm_cross_fill(&self, _: &CrossFillRequest) -> Option<bool> {
        None
    }
    fn confirm_card_fill(&self, _: &CardFillRequest) -> Option<bool> {
        None
    }
    fn lists_changed(&self) {
        self.told.fetch_add(1, Ordering::SeqCst);
    }
}

fn setup() -> (tempfile::TempDir, Arc<Agent>, Arc<CountingUi>, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pass.vault");
    let ui = Arc::new(CountingUi::default());
    let agent = Agent::new(
        AgentConfig::new(path.clone(), "laptop".into(), Duration::from_secs(900)),
        ui.clone(),
    );
    agent.create_vault(PASSWORD).unwrap();
    (dir, agent, ui, path)
}

fn add(vault: &Vault, title: &str) -> Item {
    vault
        .upsert(Item {
            title: title.into(),
            username: "me@example.com".into(),
            password: "pw".into(),
            urls: vec!["https://example.com".into()],
            ..Default::default()
        })
        .unwrap()
}

/// Another device's copy, as a sync client puts it in place: the file on disk plus `title`.
fn phone_copy(path: &Path, title: &str) -> Vec<u8> {
    let phone =
        Vault::unlock(std::fs::read(path).unwrap(), PASSWORD.into(), "phone".into()).unwrap();
    add(&phone, title);
    phone.serialize().unwrap()
}

/// The app's edit window saves through the agent: the extension is told once per change, not
/// again for a save with nothing new.
#[test]
fn an_edit_saved_in_the_app_is_told_once() {
    let (_dir, agent, ui, _path) = setup();
    let vault = agent.vault().unwrap();
    let base = ui.told();

    let mut item = add(&vault, "Example");
    agent.save().unwrap();
    assert_eq!(ui.told(), base + 1, "a new login");
    agent.save().unwrap();
    assert_eq!(ui.told(), base + 1, "nothing new to tell");

    item.username = "edited@example.com".into();
    vault.upsert(item).unwrap();
    agent.save().unwrap();
    assert_eq!(ui.told(), base + 2, "an edited username");
}

/// The extension's own editor (`logins.update`) is told too, so a second browser or an open menu
/// on another page sees the edit.
#[test]
fn an_edit_from_the_extension_is_told() {
    let (_dir, agent, ui, _path) = setup();
    let item = add(&agent.vault().unwrap(), "Example");
    agent.save().unwrap();
    let base = ui.told();

    agent
        .handle(
            "logins.update",
            json!({ "url": "https://example.com/login", "id": item.id, "fields": { "username": "new@example.com" } }),
        )
        .unwrap();
    assert_eq!(ui.told(), base + 1);
}

/// Filling a login counts its use, which reorders nothing the user edited: not told.
#[test]
fn a_use_is_not_a_change() {
    let (_dir, agent, ui, _path) = setup();
    let item = add(&agent.vault().unwrap(), "Example");
    agent.save().unwrap();
    let base = ui.told();

    agent.vault().unwrap().record_use(item.id.clone(), 1_000).unwrap();
    agent.save().unwrap();
    assert_eq!(ui.told(), base);
}

/// A sync client (OneDrive, Dropbox) replaced the file with another device's copy: told once the
/// agent merged it, and not again for the same file.
#[test]
fn a_replaced_file_is_told_when_merged() {
    let (_dir, agent, ui, path) = setup();
    add(&agent.vault().unwrap(), "Example");
    agent.save().unwrap();
    let base = ui.told();

    let copy = phone_copy(&path, "From phone");
    // A different modification time than the agent's own write, as a sync client gives it.
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(&path, copy).unwrap();
    agent.reload_if_changed().unwrap();
    assert_eq!(ui.told(), base + 1);
    agent.reload_if_changed().unwrap();
    assert_eq!(ui.told(), base + 1, "the same file again");
}

/// Locked, there is no list to change (`lock_state` tells the extension that).
#[test]
fn nothing_is_told_while_locked() {
    let (_dir, agent, ui, _path) = setup();
    add(&agent.vault().unwrap(), "Example");
    agent.save().unwrap();
    agent.lock();
    let base = ui.told();

    agent.save().unwrap();
    agent.reload_if_changed().unwrap();
    assert_eq!(ui.told(), base);
}
