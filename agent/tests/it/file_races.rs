//! Saves of the vault file racing other writers on the same PC: a sync client (OneDrive, Dropbox,
//! Syncthing) that puts another device's copy in place while the agent saves, a save that fails
//! while a second unlock replaces the vault in memory. Each test is a fixed interleaving.
#![cfg(feature = "native")]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_agent::store::{FileStore, Replaced, Stamp, VaultStore};
use pass_agent::{Agent, AgentConfig, AgentHost, CardFillRequest, Consent, CrossFillRequest};
use pass_agent::{PasskeyChoice, Ui};
use pass_core::{Item, Vault};

const PASSWORD: &str = "master";

struct NoUi;

impl Ui for NoUi {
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
}

/// The real file store, with a sync client that puts `intruders` in place (one per call) right
/// after the agent has read and merged the file and before its write lands: the moment a lost
/// update would happen.
#[derive(Default)]
struct RacingStore {
    intruders: Mutex<Vec<Vec<u8>>>,
    /// Put a copy in before every write, forever (a file that keeps changing).
    always: Mutex<Option<Vec<u8>>>,
    /// Put a copy in once, right after the next read (while an unlock checks the password).
    after_read: Mutex<Option<Vec<u8>>>,
}

impl RacingStore {
    fn intrude(&self, path: &Path) {
        let next = self.intruders.lock().unwrap().pop();
        let next = next.or_else(|| self.always.lock().unwrap().clone());
        if let Some(bytes) = next {
            // A different modification time than the agent's last write, as a sync client gives
            // the copy it downloads.
            std::thread::sleep(Duration::from_millis(20));
            std::fs::write(path, bytes).unwrap();
        }
    }
}

impl VaultStore for RacingStore {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let bytes = FileStore.read(path);
        if let Some(copy) = self.after_read.lock().unwrap().take() {
            std::thread::sleep(Duration::from_millis(20));
            std::fs::write(path, copy).unwrap();
        }
        bytes
    }
    fn exists(&self, path: &Path) -> bool {
        FileStore.exists(path)
    }
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        FileStore.write(path, bytes)
    }
    fn replace(&self, path: &Path, bytes: &[u8], expected: Option<Stamp>) -> io::Result<Replaced> {
        self.intrude(path);
        FileStore.replace(path, bytes, expected)
    }
    fn stamp(&self, path: &Path) -> Option<Stamp> {
        FileStore.stamp(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        FileStore.remove(path)
    }
    fn siblings(&self, path: &Path) -> Vec<PathBuf> {
        FileStore.siblings(path)
    }
}

fn agent_with(store: Arc<dyn VaultStore>) -> (tempfile::TempDir, Arc<Agent>, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pass.vault");
    let agent = Agent::with_host(
        AgentConfig::new(path.clone(), "laptop".into(), Duration::from_secs(900)),
        Arc::new(NoUi),
        AgentHost {
            timers: pass_agent::Timers::Thread,
            ..AgentHost::hosted(store)
        },
    );
    (dir, agent, path)
}

fn titles_in(path: &Path) -> Vec<String> {
    let mut titles: Vec<String> =
        Vault::unlock(std::fs::read(path).unwrap(), PASSWORD.into(), "x".into())
            .unwrap()
            .items()
            .into_iter()
            .map(|i| i.title)
            .collect();
    titles.sort();
    titles
}

fn add(vault: &Vault, title: &str) {
    vault
        .upsert(Item {
            title: title.into(),
            password: "pw".into(),
            ..Default::default()
        })
        .unwrap();
}

/// Another device's copy, as a sync client puts it in place: the file on disk plus `title`.
fn phone_copy(path: &Path, title: &str) -> Vec<u8> {
    let phone = Vault::unlock(std::fs::read(path).unwrap(), PASSWORD.into(), "phone".into()).unwrap();
    add(&phone, title);
    phone.serialize().unwrap()
}

/// The agent merged the file and encrypted its own edit; before its rename, OneDrive puts in the
/// phone's copy. The save must see the file changed, merge the copy and write both, or the
/// phone's item is lost.
#[test]
fn a_copy_put_in_place_during_a_save_is_merged_not_overwritten() {
    let store = Arc::new(RacingStore::default());
    let (_dir, agent, path) = agent_with(store.clone());
    agent.create_vault(PASSWORD).unwrap();

    store.intruders.lock().unwrap().push(phone_copy(&path, "From phone"));
    add(&agent.vault().unwrap(), "From laptop");
    agent.save().unwrap();

    assert_eq!(titles_in(&path), ["From laptop", "From phone"]);
    // Nothing is left to save, and the file isn't read again for nothing.
    agent.save().unwrap();
    assert_eq!(titles_in(&path), ["From laptop", "From phone"]);
}

/// The same race while locking (the save runs under the state lock).
#[test]
fn a_copy_put_in_place_while_locking_is_merged_not_overwritten() {
    let store = Arc::new(RacingStore::default());
    let (_dir, agent, path) = agent_with(store.clone());
    agent.create_vault(PASSWORD).unwrap();

    store.intruders.lock().unwrap().push(phone_copy(&path, "From phone"));
    add(&agent.vault().unwrap(), "From laptop");
    agent.save_and_lock().unwrap();
    assert!(agent.is_locked());
    assert_eq!(titles_in(&path), ["From laptop", "From phone"]);
}

/// A file that changes before every write: the save gives up for now without overwriting it,
/// keeps the edit in memory, and writes everything once the file holds still. Locking in that
/// state keeps a copy beside the file instead of dropping the edit.
#[test]
fn a_file_that_keeps_changing_is_never_overwritten_unread() {
    let store = Arc::new(RacingStore::default());
    let (dir, agent, path) = agent_with(store.clone());
    agent.create_vault(PASSWORD).unwrap();

    *store.always.lock().unwrap() = Some(phone_copy(&path, "From phone"));
    add(&agent.vault().unwrap(), "From laptop");
    assert!(agent.save().is_err(), "gives up while the file keeps changing");
    assert_eq!(titles_in(&path), ["From phone"], "the other copy is untouched");

    *store.always.lock().unwrap() = None;
    agent.save().unwrap();
    assert_eq!(titles_in(&path), ["From laptop", "From phone"]);

    // Changing forever while locking: the edit goes to a copy the next unlock merges.
    *store.always.lock().unwrap() = Some(phone_copy(&path, "Second phone item"));
    add(&agent.vault().unwrap(), "Second laptop item");
    agent.save_and_lock().unwrap();
    *store.always.lock().unwrap() = None;
    let stashes = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("pass-unsaved-"))
        .count();
    assert_eq!(stashes, 1);
    agent.unlock(PASSWORD).unwrap();
    agent.save().unwrap();
    assert_eq!(
        titles_in(&path),
        ["From laptop", "From phone", "Second laptop item", "Second phone item"]
    );
}

/// A copy put in place while the master password is checked (after the unlock read the file,
/// before it finished) is merged by the next save, not mistaken for the file that was read.
#[test]
fn a_copy_put_in_place_during_unlock_is_merged() {
    let store = Arc::new(RacingStore::default());
    let (_dir, agent, path) = agent_with(store.clone());
    agent.create_vault(PASSWORD).unwrap();
    agent.save_and_lock().unwrap();

    *store.after_read.lock().unwrap() = Some(phone_copy(&path, "From phone"));
    agent.unlock(PASSWORD).unwrap();
    add(&agent.vault().unwrap(), "From laptop");
    agent.save().unwrap();
    assert_eq!(titles_in(&path), ["From laptop", "From phone"]);
}

/// A save that failed (a sync client held the file) leaves the edit only in memory; a second
/// unlock while unlocked (Windows Hello after a refresh, a repeated request) must not replace
/// that vault with the older file and drop the edit.
#[test]
fn unlocking_again_keeps_edits_that_were_not_saved() {
    let (dir, agent, path) = agent_with(Arc::new(FileStore));
    agent.create_vault(PASSWORD).unwrap();
    add(&agent.vault().unwrap(), "Unsaved");
    {
        // A folder where the temporary file goes makes the write fail.
        let blocker = path.with_extension("vault.tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(agent.save().is_err());
        std::fs::remove_dir(&blocker).unwrap();
    }
    assert!(titles_in(&path).is_empty(), "not in the file yet");

    agent.unlock(PASSWORD).unwrap();
    let titles: Vec<String> = agent.vault().unwrap().items().into_iter().map(|i| i.title).collect();
    assert_eq!(titles, ["Unsaved"]);
    assert_eq!(titles_in(&path), ["Unsaved"], "and written by the unlock's save");
    drop(dir);
}

/// A file store whose reads wait for the test: OneDrive or iCloud fetching a file it only kept in
/// the cloud, or a network drive that hangs.
#[derive(Default)]
struct SlowStore {
    /// While set, a read says it started and waits here.
    gate: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

impl VaultStore for SlowStore {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let gate = self.gate.lock().unwrap().take();
        if let Some((started, go)) = gate {
            started.send(()).unwrap();
            go.recv_timeout(Duration::from_secs(20)).unwrap();
        }
        FileStore.read(path)
    }
    fn exists(&self, path: &Path) -> bool {
        FileStore.exists(path)
    }
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        FileStore.write(path, bytes)
    }
    fn replace(&self, path: &Path, bytes: &[u8], expected: Option<Stamp>) -> io::Result<Replaced> {
        FileStore.replace(path, bytes, expected)
    }
    fn stamp(&self, path: &Path) -> Option<Stamp> {
        FileStore.stamp(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        FileStore.remove(path)
    }
    fn siblings(&self, path: &Path) -> Vec<PathBuf> {
        FileStore.siblings(path)
    }
}

/// The app's window asks `is_locked`, the list and the shared vaults all the time. While the vault
/// file takes seconds to read (a request, a save), those must answer at once: the window froze
/// when they waited for the disk.
#[test]
fn a_slow_vault_file_never_holds_up_the_window() {
    let store = Arc::new(SlowStore::default());
    let (_dir, agent, path) = agent_with(store.clone());
    agent.create_vault(PASSWORD).unwrap();
    add(&agent.vault().unwrap(), "From laptop");
    agent.save().unwrap();

    for save in [false, true] {
        let title = if save { "Second" } else { "First" };
        let copy = phone_copy(&path, title);
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&path, copy).unwrap();
        let (started, reading) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        *store.gate.lock().unwrap() = Some((started, wait));
        let worker = std::thread::spawn({
            let agent = agent.clone();
            move || {
                if save {
                    agent.save()
                } else {
                    agent.reload_if_changed()
                }
            }
        });
        reading.recv_timeout(Duration::from_secs(20)).unwrap();

        // On a thread of its own, so a blocked call fails the test instead of hanging it.
        let (answered, answer) = std::sync::mpsc::channel();
        std::thread::spawn({
            let agent = agent.clone();
            move || {
                assert!(!agent.is_locked());
                assert!(!agent.summaries().unwrap().is_empty());
                agent.linked_status();
                agent.open_vaults();
                agent.note_activity();
                agent.tick();
                // Another request doesn't wait for the same file either.
                agent.reload_if_changed().unwrap();
                answered.send(()).unwrap();
            }
        });
        let prompt = answer.recv_timeout(Duration::from_secs(5));
        go.send(()).unwrap();
        assert!(prompt.is_ok(), "waited for the disk (save: {save})");
        worker.join().unwrap().unwrap();
        let titles: Vec<String> = agent.vault().unwrap().items().into_iter().map(|i| i.title).collect();
        assert!(titles.contains(&title.to_string()), "{titles:?}");
    }
}

/// The user confirmed an edit while the vault locked (Win+L during the prompt). The edit's own
/// save writes it, whether the vault is still locked or was unlocked again.
#[test]
fn an_edit_that_lands_after_the_lock_is_saved() {
    let (_dir, agent, path) = agent_with(Arc::new(FileStore));
    agent.create_vault(PASSWORD).unwrap();
    let held = agent.vault().unwrap();
    agent.save_and_lock().unwrap();
    add(&held, "Late");
    agent.save().unwrap();
    assert!(agent.is_locked(), "saving doesn't unlock");
    assert_eq!(titles_in(&path), ["Late"]);

    agent.unlock(PASSWORD).unwrap();
    add(&agent.vault().unwrap(), "Newer");
    add(&held, "Later");
    agent.save().unwrap();
    let mut open: Vec<String> = agent.vault().unwrap().items().into_iter().map(|i| i.title).collect();
    open.sort();
    assert_eq!(open, ["Late", "Later", "Newer"]);
    assert_eq!(titles_in(&path), ["Late", "Later", "Newer"]);
}

/// A vault removed from this device after it locked doesn't come back through a late edit.
#[test]
fn a_late_edit_never_brings_back_a_removed_vault() {
    let (_dir, agent, path) = agent_with(Arc::new(FileStore));
    agent.create_vault(PASSWORD).unwrap();
    let held = agent.vault().unwrap();
    agent.save_and_lock().unwrap();
    std::fs::remove_file(&path).unwrap();
    add(&held, "Late");
    agent.save().unwrap();
    assert!(!path.exists());
}

/// The drive with the vault was unplugged with edits not saved yet: the auto-lock keeps them in
/// the app's own folder, and the next unlock puts them back.
#[test]
fn edits_survive_a_lock_while_the_vaults_drive_is_gone() {
    let (dir, own) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let drive = dir.path().join("usb");
    std::fs::create_dir(&drive).unwrap();
    let path = drive.join("pass.vault");
    let mut config = AgentConfig::new(path.clone(), "laptop".into(), Duration::from_secs(900));
    config.old_key_dir = Some(own.path().join("copies"));
    let agent = Agent::with_host(
        config,
        Arc::new(NoUi),
        AgentHost::hosted(Arc::new(FileStore)),
    );
    agent.create_vault(PASSWORD).unwrap();
    let away = dir.path().join("away");
    std::fs::rename(&drive, &away).unwrap();
    // Nothing can be written at its path until it is back.
    std::fs::write(&drive, b"").unwrap();
    add(&agent.vault().unwrap(), "On the train");
    agent.save_and_lock().unwrap();

    std::fs::remove_file(&drive).unwrap();
    std::fs::rename(&away, &drive).unwrap();
    agent.unlock(PASSWORD).unwrap();
    assert_eq!(titles_in(&path), ["On the train"]);
    let left = std::fs::read_dir(own.path().join("copies")).unwrap().count();
    assert_eq!(left, 0, "the copy is gone once merged");
}

/// A [`Ui`] that changes the vault while the user is asked, as a sync or a window would.
struct ChangedWhileAsked(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Ui for ChangedWhileAsked {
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
    fn verify_user(&self, _: &pass_agent::Reason) -> pass_agent::Verification {
        let change = self.0.lock().unwrap().take();
        if let Some(change) = change {
            change();
        }
        pass_agent::Verification::Verified
    }
}

/// The extension's editor changes the title; while Windows Hello waits, the phone's new password
/// for the same login syncs in. Saving the title must not bring the old password back.
#[test]
fn an_edit_confirmed_late_keeps_what_changed_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let ui = Arc::new(ChangedWhileAsked(Mutex::new(None)));
    let agent = Agent::with_host(
        AgentConfig::new(dir.path().join("pass.vault"), "laptop".into(), Duration::from_secs(900)),
        ui.clone(),
        AgentHost::hosted(Arc::new(FileStore)),
    );
    agent.create_vault(PASSWORD).unwrap();
    let vault = agent.vault().unwrap();
    let item = vault
        .upsert(Item {
            title: "Old title".into(),
            password: "old".into(),
            urls: vec!["https://example.com".into()],
            ..Default::default()
        })
        .unwrap();
    let id = item.id.clone();
    *ui.0.lock().unwrap() = Some(Box::new({
        let (vault, item) = (vault.clone(), item.clone());
        move || {
            vault
                .upsert(Item {
                    password: "from phone".into(),
                    ..item
                })
                .unwrap();
        }
    }));
    agent
        .handle(
            "logins.update",
            serde_json::json!({
                "url": "https://example.com/", "id": id, "fields": { "title": "New title" },
            }),
        )
        .unwrap();
    let now = vault.get(id).unwrap();
    assert_eq!((now.title.as_str(), now.password.as_str()), ("New title", "from phone"));
}
