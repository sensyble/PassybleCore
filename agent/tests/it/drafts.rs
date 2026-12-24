//! Unsaved edits and recently generated passwords: when the agent writes their file, what stops a
//! lock (nothing) and what the extension may do. Demo passwords only.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_agent::clock::ManualClock;
use pass_agent::store::{MemoryStore, Stamp, VaultStore};
use pass_agent::{
    Agent, AgentConfig, AgentHost, Consent, LinkedVaultConfig, LockKind, PasskeyChoice, Timers, Ui,
};
use pass_core::{
    DraftInput, GeneratedSource, Item, ItemKind, KdfParams, MemberRole, PassError, SharedKind,
    UserKeyset, Vault,
};
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";
const AUTO_LOCK: Duration = Duration::from_secs(15 * 60);
const HOUR: Duration = Duration::from_secs(60 * 60);

struct CopyUi;

impl Ui for CopyUi {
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
        true
    }
}

/// A store whose drafts file can't be read or written while told so.
#[derive(Default)]
struct DraftStore {
    files: MemoryStore,
    fail_read: AtomicBool,
    fail_write: AtomicBool,
    /// Every write and removal, in order.
    log: Mutex<Vec<PathBuf>>,
    fail_vault: AtomicBool,
}

impl DraftStore {
    fn check(&self, path: &Path, fail: &AtomicBool) -> io::Result<()> {
        if fail.load(Ordering::SeqCst) && path.starts_with("drafts") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "in use"));
        }
        Ok(())
    }
}

/// The id in the vault file `name`, which its drafts file is named after.
fn id_of(store: &DraftStore, name: &str) -> String {
    let file: Value = serde_json::from_slice(&store.files.get(&vault_path(name)).unwrap()).unwrap();
    file["vault_id"].as_str().unwrap().to_string()
}

impl VaultStore for DraftStore {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.check(path, &self.fail_read)?;
        self.files.read(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.files.exists(path)
    }
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.check(path, &self.fail_write)?;
        if self.fail_vault.load(Ordering::SeqCst) && path.starts_with("vaults") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "in use"));
        }
        self.log.lock().unwrap().push(path.into());
        self.files.write(path, bytes)
    }
    fn stamp(&self, path: &Path) -> Option<Stamp> {
        self.files.stamp(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        self.check(path, &self.fail_write)?;
        self.log.lock().unwrap().push(path.into());
        self.files.remove(path)
    }
    fn siblings(&self, path: &Path) -> Vec<PathBuf> {
        self.files.siblings(path)
    }
}

struct Setup {
    agent: Arc<Agent>,
    store: Arc<DraftStore>,
    clock: Arc<ManualClock>,
}

fn vault_path(name: &str) -> PathBuf {
    PathBuf::from("vaults").join(format!("{name}.vault"))
}


fn config(name: &str) -> AgentConfig {
    let mut config = AgentConfig::new(vault_path(name), "laptop".into(), AUTO_LOCK);
    config.drafts = Some("drafts".into());
    config
}

fn demo_vault() -> Vec<u8> {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let vault = Vault::create_with_kdf(PASSWORD, "laptop", kdf).unwrap();
    vault.serialize().unwrap()
}

/// A locked agent over the vaults "one" and "two", with "one" chosen.
fn setup() -> Setup {
    let store = Arc::new(DraftStore::default());
    store.files.put(&vault_path("one"), demo_vault());
    store.files.put(&vault_path("two"), demo_vault());
    let clock = Arc::new(ManualClock::at_system_time());
    let agent = Agent::with_host(
        config("one"),
        Arc::new(CopyUi),
        AgentHost {
            store: store.clone(),
            clock: clock.clone(),
            timers: Timers::Host,
        },
    );
    Setup {
        agent,
        store,
        clock,
    }
}

fn unlocked() -> Setup {
    let s = setup();
    s.agent.unlock(PASSWORD).unwrap();
    s
}

impl Setup {
    /// The place of vault `name`'s drafts file.
    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from("drafts").join(format!("{}.bin", id_of(&self.store, name)))
    }

    fn aside(&self, name: &str) -> PathBuf {
        PathBuf::from("drafts").join(format!("{}.bin.damaged", id_of(&self.store, name)))
    }

    fn file(&self) -> Option<Vec<u8>> {
        self.store.files.get(&self.path("one"))
    }

    fn set_aside(&self) -> Option<Vec<u8>> {
        self.store.files.get(&self.aside("one"))
    }

    /// Another vault's file comes to vault one's place, as when the app's list entry is pointed at it.
    fn swap_vaults(&self) {
        let (one, two) = (vault_path("one"), vault_path("two"));
        let files = &self.store.files;
        let (a, b) = (files.get(&one).unwrap(), files.get(&two).unwrap());
        files.put(&one, b);
        files.put(&two, a);
    }

    fn relock(&self) {
        self.agent.lock_as(LockKind::Full);
        self.agent.unlock(PASSWORD).unwrap();
    }

    /// The passwords recorded, newest first.
    fn generated(&self) -> Vec<String> {
        let list = self.agent.generated_list().unwrap();
        list.iter()
            .map(|(g, _)| self.agent.generated_password(&g.id).unwrap().to_string())
            .collect()
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let line = json!({ "id": 1, "method": method, "params": params }).to_string();
        serde_json::from_str(&self.agent.handle_line(&line)).unwrap()
    }

    fn generate(&self, params: Value) -> String {
        let r = self.call("generate", params);
        r["result"]["password"].as_str().unwrap().to_string()
    }
}

fn new_login(password: &str) -> DraftInput {
    DraftInput {
        id: String::new(),
        vault_id: String::new(),
        item_id: String::new(),
        kind: "login".into(),
        title: "Shop".into(),
        base_updated_at: 0,
        base_json: "{}".into(),
        mine_json: json!({ "password": password }).to_string(),
    }
}

#[test]
fn a_draft_is_on_disk_before_the_call_answers_and_survives_a_lock() {
    let s = unlocked();
    assert_eq!(s.file(), None, "nothing to keep, no file");
    let id = s.agent.draft_put(new_login("typed-pass-1")).unwrap().unwrap();
    let file = s.file().expect("written at once");
    let text = String::from_utf8(file).unwrap();
    assert!(!text.contains("typed-pass-1") && !text.contains("Shop"));

    s.agent.lock_as(LockKind::Full);
    assert!(matches!(s.agent.drafts(), Err(PassError::InvalidPassword)));
    assert!(matches!(s.agent.draft_open(&id), Err(PassError::InvalidPassword)));
    assert!(matches!(
        s.agent.draft_put(new_login("x")),
        Err(PassError::InvalidPassword)
    ));
    assert!(matches!(
        s.agent.generated_list(),
        Err(PassError::InvalidPassword)
    ));

    s.agent.unlock(PASSWORD).unwrap();
    let drafts = s.agent.drafts().unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!((drafts[0].id.as_str(), drafts[0].title.as_str()), (id.as_str(), "Shop"));
    let draft = s.agent.draft_open(&id).unwrap();
    assert!(draft.mine_json.contains("typed-pass-1"));

    // Saved or discarded: gone, and with nothing left so is the file.
    s.agent.draft_discard(&id).unwrap();
    assert_eq!(s.file(), None);
    assert!(matches!(s.agent.draft_open(&id), Err(PassError::NotFound(_))));
}

#[test]
fn nothing_is_written_without_a_change() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.store.log.lock().unwrap().clear();
    s.agent.drafts().unwrap();
    s.agent.generated_list().unwrap();
    s.relock();
    let log = s.store.log.lock().unwrap().clone();
    assert!(!log.contains(&s.path("one")), "{log:?}");
}

#[test]
fn a_file_that_cant_be_written_never_stops_a_lock() {
    for lock in [0, 1] {
        let s = unlocked();
        s.store.fail_write.store(true, Ordering::SeqCst);
        // Kept in memory: the editor goes on.
        assert!(s.agent.draft_put(new_login("typed-pass-1")).unwrap().is_some());
        assert_eq!(s.agent.drafts().unwrap().len(), 1);
        if lock == 0 {
            s.agent.save_and_lock_as(LockKind::Full).unwrap();
        } else {
            s.agent.lock_as(LockKind::Full);
        }
        assert!(s.agent.is_locked());
        assert_eq!(s.file(), None);
    }
}

#[test]
fn a_failed_write_is_made_up_for_by_the_lock() {
    for lock in [0, 1, 2] {
        let s = unlocked();
        s.store.fail_write.store(true, Ordering::SeqCst);
        s.agent.draft_put(new_login("typed-pass-1")).unwrap();
        s.store.fail_write.store(false, Ordering::SeqCst);
        match lock {
            0 => s.agent.save_and_lock_as(LockKind::Full).unwrap(),
            1 => s.agent.lock_as(LockKind::Full),
            _ => assert!(s.agent.reconfigure(config("two"))),
        }
        assert!(s.file().is_some(), "{lock}");
        s.agent.reconfigure(config("one"));
        s.agent.unlock(PASSWORD).unwrap();
        assert_eq!(s.agent.drafts().unwrap().len(), 1, "{lock}");
    }
}

#[test]
fn a_damaged_file_is_set_aside_and_the_unlock_goes_on() {
    let s = setup();
    s.store.files.put(&s.path("one"), b"not a drafts file".to_vec());
    s.agent.unlock(PASSWORD).unwrap();
    assert!(!s.agent.is_locked());
    assert_eq!(s.file(), None);
    assert_eq!(s.set_aside().unwrap(), b"not a drafts file");
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.relock();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    assert!(s.set_aside().is_some(), "still not readable, still there");
    s.agent.forget_drafts(&id_of(&s.store, "one"));
    assert_eq!((s.file(), s.set_aside()), (None, None));

    // "Clear" takes it along, also when only it exists.
    s.store.files.put(&s.aside("one"), b"not a drafts file".to_vec());
    s.agent.generated_clear().unwrap();
    assert_eq!(s.set_aside(), None);
    s.store.files.put(&s.aside("one"), b"not a drafts file".to_vec());
    s.agent.lock_as(LockKind::Full);
    s.agent.forget_drafts(&id_of(&s.store, "one"));
    assert_eq!(s.set_aside(), None);
}

#[test]
fn a_file_set_aside_comes_back_with_its_key() {
    let s = unlocked();
    let old_vault = s.store.files.get(&vault_path("one")).unwrap();
    let vault = s.agent.vault().unwrap();
    vault.change_master_password("another demo password".into()).unwrap();
    s.agent.save().unwrap();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.lock_as(LockKind::Full);
    // A sync client brings the older vault file back.
    let new_vault = s.store.files.get(&vault_path("one")).unwrap();
    s.store.files.put(&vault_path("one"), old_vault);
    s.agent.unlock(PASSWORD).unwrap();
    assert!(s.agent.drafts().unwrap().is_empty());
    assert!(s.set_aside().is_some());
    s.agent.draft_put(DraftInput { title: "Other".into(), ..new_login("typed-pass-2") }).unwrap();
    s.agent.lock_as(LockKind::Full);

    s.store.files.put(&vault_path("one"), new_vault);
    s.agent.unlock("another demo password").unwrap();
    let mut titles: Vec<String> = s.agent.drafts().unwrap().into_iter().map(|d| d.title).collect();
    titles.sort();
    assert_eq!(titles, ["Other", "Shop"]);
    assert_eq!(s.set_aside(), None, "taken over and written");
    s.agent.lock_as(LockKind::Full);
    s.agent.unlock("another demo password").unwrap();
    assert_eq!(s.agent.drafts().unwrap().len(), 2);
}

#[test]
fn a_file_is_its_vaults_whatever_the_entry_points_at() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.lock_as(LockKind::Full);
    let file = s.file().unwrap();
    s.agent.generated_used("Gen-for-one", GeneratedSource::Tray, None);
    s.swap_vaults();
    s.agent.unlock(PASSWORD).unwrap();
    assert!(s.agent.drafts().unwrap().is_empty());
    assert!(s.generated().is_empty(), "what waited was generated for another vault");
    assert_eq!((s.file(), s.set_aside()), (None, None));
    assert_eq!(s.store.files.get(&s.path("two")), Some(file.clone()), "untouched");
    s.agent.lock_as(LockKind::Full);

    // Even a file under the wrong name isn't damaged: it goes to where its vault looks for it.
    let theirs = s.path("two");
    s.store.files.delete(&theirs);
    s.store.files.put(&s.path("one"), file);
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!((s.file(), s.set_aside()), (None, None));
    s.agent.lock_as(LockKind::Full);
    s.swap_vaults();
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    assert_eq!((s.file().is_some(), s.set_aside()), (true, None));

    // Another path: nothing that waits goes along, also when only the path changes.
    s.agent.lock_as(LockKind::Full);
    s.agent.generated_used("Gen-for-one", GeneratedSource::Tray, None);
    s.agent.reconfigure(config("two"));
    s.agent.reconfigure(config("one"));
    s.agent.unlock(PASSWORD).unwrap();
    assert!(s.generated().is_empty());
}

#[test]
fn a_failed_save_of_a_new_master_password_leaves_the_drafts_readable() {
    // By the change itself, by the next draft, by a lock.
    for step in [0, 1, 2] {
        let s = unlocked();
        s.agent.draft_put(new_login("typed-pass-1")).unwrap();
        s.store.fail_vault.store(true, Ordering::SeqCst);
        let vault = s.agent.vault().unwrap();
        vault.change_master_password("another demo password".into()).unwrap();
        assert!(s.agent.save().is_err());
        if step > 0 {
            let d = DraftInput { title: "Two".into(), ..new_login("typed-pass-2") };
            s.agent.draft_put(d).unwrap();
            s.agent.generated_list().unwrap();
        }
        if step == 2 {
            let _ = s.agent.save_and_lock_as(LockKind::Full);
        }
        // The app is killed here. The vault file has the old password.
        let again = Setup {
            agent: Agent::with_host(
                config("one"),
                Arc::new(CopyUi),
                AgentHost {
                    store: s.store.clone(),
                    clock: s.clock.clone(),
                    timers: Timers::Host,
                },
            ),
            store: s.store.clone(),
            clock: s.clock.clone(),
        };
        s.store.fail_vault.store(false, Ordering::SeqCst);
        again.agent.unlock(PASSWORD).unwrap();
        assert_eq!(again.agent.drafts().unwrap().len(), 1 + usize::from(step > 0), "{step}");
        assert_eq!(again.set_aside(), None, "{step}");
    }
}

#[test]
fn a_save_that_works_at_last_seals_the_drafts_with_the_new_key() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.store.fail_vault.store(true, Ordering::SeqCst);
    let vault = s.agent.vault().unwrap();
    vault.change_master_password("another demo password".into()).unwrap();
    assert!(s.agent.save().is_err());
    let before = s.file();
    s.store.fail_vault.store(false, Ordering::SeqCst);
    s.agent.save().unwrap();
    assert_ne!(s.file(), before);
    s.agent.lock_as(LockKind::Full);
    s.store.log.lock().unwrap().clear();
    s.agent.unlock("another demo password").unwrap();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    let log = s.store.log.lock().unwrap().clone();
    assert!(!log.contains(&s.path("one")), "had the new key already");
}

#[test]
fn a_file_that_cant_be_read_now_is_not_replaced() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.lock_as(LockKind::Full);
    let before = s.file();
    s.store.fail_read.store(true, Ordering::SeqCst);
    s.agent.unlock(PASSWORD).unwrap();
    s.agent.generated_used("Gen-pass-1", GeneratedSource::Tray, None);
    assert_eq!(s.file(), before, "not overwritten unread");
    // Readable again: both are there.
    s.store.fail_read.store(false, Ordering::SeqCst);
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    assert_eq!(s.generated(), ["Gen-pass-1"]);
    s.relock();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    assert_eq!(s.generated(), ["Gen-pass-1"]);
}

#[test]
fn a_new_master_password_seals_the_file_again() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    let under_old = s.file().unwrap();
    let vault = s.agent.vault().unwrap();
    vault.change_master_password("another demo password".into()).unwrap();
    s.agent.save().unwrap();
    let under_new = s.file().unwrap();
    assert_ne!(under_old, under_new, "sealed again with the save");

    // A copy still under the old key (the app ended before): read, and sealed again by the unlock.
    s.agent.lock_as(LockKind::Full);
    s.store.files.put(&s.path("one"), under_old.clone());
    s.agent.unlock("another demo password").unwrap();
    let after = s.file().unwrap();
    assert_ne!(after, under_old, "no copy under the old key stays");
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
}

#[test]
fn each_vault_has_its_own_file() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    let late = s.agent.vault().unwrap();
    assert!(s.agent.reconfigure(config("two")));
    // What is generated now waits for vault two only.
    s.agent.generated_used("Gen-pass-2", GeneratedSource::Tray, None);
    s.agent.unlock(PASSWORD).unwrap();
    assert!(s.agent.drafts().unwrap().is_empty());
    assert_eq!(s.generated(), ["Gen-pass-2"]);
    s.agent.generated_used("Gen-pass-3", GeneratedSource::Tray, None);
    s.agent.lock_as(LockKind::Full);
    s.agent.generated_used("Gen-pass-4", GeneratedSource::Tray, None);
    assert!(!s.agent.reconfigure(config("one")), "was locked");
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    assert!(s.generated().is_empty(), "what waited for vault two isn't vault one's");

    // An edit that ends after its vault was left goes nowhere.
    let before = s.file();
    late.draft_put(late.clone(), new_login("typed-pass-2")).unwrap();
    s.agent.flush_drafts();
    assert_eq!(s.file(), before);
}

#[test]
fn passwords_generated_while_locked_wait_for_the_unlock() {
    let s = setup();
    for i in 0..7 {
        assert!(s.agent.generated_used(&format!("Gen-{i}"), GeneratedSource::Shortcut, None));
    }
    assert!(s.agent.generated_used("Gen-4", GeneratedSource::Shortcut, None));
    assert!(!s.agent.generated_used("123456", GeneratedSource::Shortcut, None));
    assert_eq!(s.file(), None, "in memory only");
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(s.generated(), ["Gen-4", "Gen-6", "Gen-5", "Gen-3", "Gen-2"]);
    assert!(s.file().is_some());

    // Not after 12 hours, and once only.
    s.agent.generated_clear().unwrap();
    assert_eq!(s.file(), None);
    s.agent.lock_as(LockKind::Full);
    s.agent.generated_used("Gen-old", GeneratedSource::Shortcut, None);
    s.clock.advance(11 * HOUR);
    s.agent.generated_used("Gen-new", GeneratedSource::Shortcut, None);
    s.clock.advance(HOUR);
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(s.generated(), ["Gen-new"]);
    s.agent.generated_clear().unwrap();
    s.relock();
    assert!(s.generated().is_empty());
}

#[test]
fn what_the_extension_leaves_waiting_pushes_out_only_its_own() {
    let s = setup();
    s.agent.generated_used("Gen-tray", GeneratedSource::Tray, None);
    s.agent.generated_used("Gen-both", GeneratedSource::Shortcut, None);
    s.agent.generated_used("Gen-both", GeneratedSource::Page, Some("a.example"));
    for i in 0..9 {
        s.agent.generated_used(&format!("Page-{i}"), GeneratedSource::Page, Some("b.example"));
    }
    s.agent.unlock(PASSWORD).unwrap();
    let list = s.agent.generated_list().unwrap();
    assert_eq!(list.iter().filter(|(g, _)| g.source.is_extension()).count(), 5);
    let app: Vec<_> = list.iter().filter(|(g, _)| !g.source.is_extension()).collect();
    assert_eq!(app.len(), 2);
    assert_eq!((app[0].0.source, app[0].0.site.as_str()), (GeneratedSource::Shortcut, "a.example"));
    assert_eq!(s.generated().last().unwrap(), "Gen-tray");
}

#[test]
fn forgetting_wipes_the_file_the_memory_and_what_waits() {
    let s = unlocked();
    let one = id_of(&s.store, "one");
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.forget_drafts(&id_of(&s.store, "two"));
    assert!(s.file().is_some(), "not this vault's");
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    s.agent.forget_drafts(&one);
    assert_eq!(s.file(), None);
    assert!(s.agent.drafts().unwrap().is_empty());
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.lock_as(LockKind::Full);
    s.agent.generated_used("Gen-pass-1", GeneratedSource::Tray, None);
    s.agent.forget_drafts(&one);
    assert_eq!(s.file(), None);
    s.agent.unlock(PASSWORD).unwrap();
    assert!(s.agent.drafts().unwrap().is_empty());
    assert!(s.generated().is_empty());
    assert_eq!(s.file(), None);
}

#[test]
fn an_entry_says_which_item_has_the_password() {
    let s = unlocked();
    s.agent.generated_used("Gen-pass-1", GeneratedSource::Generator, None);
    s.agent.generated_used("Gen-pass-2", GeneratedSource::Generator, None);
    let item = Item {
        kind: ItemKind::Login,
        title: "Shop".into(),
        password: "Gen-pass-1".into(),
        ..Default::default()
    };
    let item = s.agent.vault().unwrap().upsert(item).unwrap();
    let list = s.agent.generated_list().unwrap();
    assert_eq!(list.len(), 2);
    assert!(list[0].1.is_none());
    let saved = list[1].1.as_ref().unwrap();
    assert_eq!((saved.item_id.as_str(), saved.title.as_str()), (item.id.as_str(), "Shop"));
    s.agent.generated_delete(&list[1].0.id).unwrap();
    assert_eq!(s.generated(), ["Gen-pass-2"]);
    s.relock();
    assert_eq!(s.generated(), ["Gen-pass-2"]);
}

/// Two shared vaults of Alice's, Bob (this account) in `role`; both open.
fn with_shared(s: &Setup, role: MemberRole) -> Vec<(LinkedVaultConfig, String, String)> {
    let home = s.agent.vault().unwrap();
    let bob = home.ensure_user_keyset("acc_bob").unwrap().public_keys();
    s.agent.save().unwrap();
    let alice = UserKeyset::generate("acc_alice").unwrap();
    let verifying = Vault::unlock(demo_vault(), PASSWORD.into(), "alice".into()).unwrap();
    verifying
        .pin_contact(bob.clone(), pass_core::PERSONAL_SCOPE, &bob.fingerprint())
        .unwrap();
    let mut out = Vec::new();
    for name in ["eng", "ops"] {
        let vault =
            Vault::create_shared(&alice, SharedKind::Org, Some("org_acme".into()), "alice").unwrap();
        vault.add_member(bob.clone(), role, None, &verifying).unwrap();
        let item = Item {
            kind: ItemKind::Login,
            title: "Deploy".into(),
            password: "shared-secret-1".into(),
            ..Default::default()
        };
        let item = vault.upsert(item).unwrap();
        let path = PathBuf::from("shared").join(format!("{name}.vault"));
        s.store.files.put(&path, vault.serialize().unwrap());
        let config = LinkedVaultConfig::local(&format!("o-acme/{name}"), name, "acc_bob", path);
        out.push((config, vault.vault_id(), item.id));
    }
    s.agent
        .set_linked_vaults(out.iter().map(|(c, _, _)| c.clone()).collect());
    out
}

fn shared_edit(vault_id: &str, item_id: &str) -> DraftInput {
    DraftInput {
        vault_id: vault_id.into(),
        item_id: item_id.into(),
        ..new_login("typed-pass-1")
    }
}

#[test]
fn a_shared_vaults_drafts_go_only_when_it_is_left() {
    let s = unlocked();
    let shared = with_shared(&s, MemberRole::Edit);
    for (_, vault_id, item_id) in &shared {
        s.agent.draft_put(shared_edit(vault_id, item_id)).unwrap();
    }
    assert_eq!(s.agent.drafts().unwrap().len(), 2);

    // Not listed now (signed out, offline at the start): the drafts wait.
    s.agent.set_linked_vaults(Vec::new());
    assert!(s.agent.drafts().unwrap().is_empty());
    s.relock();
    s.agent
        .set_linked_vaults(shared.iter().map(|(c, _, _)| c.clone()).collect());
    let drafts = s.agent.drafts().unwrap();
    assert_eq!(drafts.len(), 2);
    assert_eq!(drafts[0].item_title, "Deploy");

    s.agent.remove_shared(&shared[0].0.key, false);
    s.agent
        .set_linked_vaults(shared.iter().map(|(c, _, _)| c.clone()).collect());
    assert_eq!(s.agent.drafts().unwrap().len(), 2, "its file stayed");
    s.agent.remove_shared(&shared[0].0.key, true);
    s.relock();
    let drafts = s.agent.drafts().unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].vault_id, shared[1].1);
}

#[test]
fn a_shared_vault_taken_away_while_locked_loses_its_drafts_at_the_unlock() {
    let s = unlocked();
    let shared = with_shared(&s, MemberRole::Edit);
    let configs = |of: &[usize]| of.iter().map(|i| shared[*i].0.clone()).collect::<Vec<_>>();
    let fill = || {
        for d in s.agent.drafts().unwrap() {
            s.agent.draft_discard(&d.id).unwrap();
        }
        for (_, vault_id, item_id) in &shared {
            s.agent.draft_put(shared_edit(vault_id, item_id)).unwrap();
        }
        s.agent.draft_put(new_login("typed-pass-1")).unwrap();
        s.agent.lock_as(LockKind::Full);
    };
    let left = || {
        s.agent.set_linked_vaults(configs(&[0, 1]));
        s.agent.drafts().unwrap().len()
    };
    // Left on this device while it is locked.
    fill();
    let file = s.store.files.get(&shared[1].0.path).unwrap();
    s.agent.remove_shared(&shared[1].0.key, true);
    s.store.files.put(&shared[1].0.path, file);
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(left(), 2);

    // The service no longer names the second one.
    fill();
    s.agent.set_linked_vaults(configs(&[0]));
    s.agent.drafts_drop_vaults(vec![shared[1].1.clone()]);
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(left(), 2);
    // The same while unlocked.
    fill();
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(left(), 3);
    s.agent.set_linked_vaults(configs(&[0]));
    s.agent.drafts_drop_vaults(vec![shared[1].1.clone()]);
    assert_eq!(left(), 2);

    // The ids are known while locked too, but not that of a vault that was never here.
    let unknown = LinkedVaultConfig::local("o-acme/new", "new", "acc_bob", "shared/new.vault".into());
    s.agent.lock_as(LockKind::Full);
    s.agent.set_linked_vaults(vec![shared[0].0.clone(), unknown]);
    let ids: Vec<_> = s.agent.linked_ids().into_iter().map(|(c, id)| (c.key, id)).collect();
    assert_eq!(ids, [(shared[0].0.key.clone(), shared[0].1.clone())]);
}

#[test]
fn a_vault_opened_to_use_only_takes_no_drafts() {
    for role in [MemberRole::View, MemberRole::Fill] {
        let s = unlocked();
        let shared = with_shared(&s, role);
        let r = s.agent.draft_put(shared_edit(&shared[0].1, &shared[0].2));
        assert!(matches!(r, Err(PassError::InvalidInput(_))), "{role:?}");
        // And no hint that a generated password is one of its secrets.
        s.agent.generated_used("shared-secret-1", GeneratedSource::Tray, None);
        let list = s.agent.generated_list().unwrap();
        assert_eq!(list[0].1.is_some(), role == MemberRole::View, "{role:?}");
    }
}

#[test]
fn the_extension_records_what_it_copied_or_filled_and_reads_nothing() {
    let s = unlocked();
    let features = s.call("status", json!({}))["result"]["features"].clone();
    assert!(features.as_array().unwrap().contains(&json!("generate.used")));
    let shown = s.generate(json!({}));
    let copied = s.generate(json!({}));
    let filled = s.generate(json!({}));
    let r = s.call(
        "generate.copy",
        json!({ "password": copied, "url": "https://shop.example/join?token=abc" }),
    );
    assert_eq!(r["result"], json!({ "copied": true }));
    let r = s.call(
        "generate.used",
        json!({ "password": filled, "url": "https://bank.example:8443/new" }),
    );
    assert_eq!(r["result"], json!({ "recorded": true }));
    assert_eq!(s.generated(), [filled, copied], "not the one only shown");
    assert!(!s.generated().contains(&shown));
    let list = s.agent.generated_list().unwrap();
    let made: Vec<_> = list.iter().map(|(g, _)| (g.source, g.site.as_str())).collect();
    assert_eq!(
        made,
        [
            (GeneratedSource::Page, "bank.example"),
            (GeneratedSource::Extension, "shop.example")
        ]
    );

    // Nothing it made up, and no PIN, whatever it says.
    let r = s.call("generate.used", json!({ "password": "made-up-pass-1" }));
    assert_eq!(r["error"]["code"], "not_found");
    for length in [6, 12] {
        let pin = s.generate(json!({ "mode": "pin", "length": length }));
        let r = s.call("generate.used", json!({ "password": pin }));
        assert_eq!(r["result"], json!({ "recorded": false }));
        let r = s.call("generate.copy", json!({ "password": pin }));
        assert_eq!(r["result"], json!({ "copied": true }));
    }
    assert_eq!(s.generated().len(), 2);

    // An address that isn't a page's leaves no trace of itself.
    let other = s.generate(json!({}));
    s.call("generate.used", json!({ "password": other, "url": "file:///C:/Users/demo/x.html" }));
    assert_eq!(s.agent.generated_list().unwrap()[0].0.site, "");

    for _ in 0..40 {
        s.call("generate.used", json!({ "password": other }));
    }
    let r = s.call("generate.used", json!({ "password": other }));
    assert_eq!(r["error"]["code"], "rate_limited");
}

/// Every method the agent answers, from the code that tells them apart.
fn protocol_methods() -> Vec<String> {
    [
        include_str!("../../src/protocol.rs"),
        include_str!("../../src/protocol/ai.rs"),
        include_str!("../../src/protocol/cli.rs"),
    ]
    .iter()
    .flat_map(|source| source.lines())
    .filter_map(|line| line.trim().strip_prefix('"')?.split_once("\" =>"))
    .map(|(method, _)| method.to_string())
    .collect()
}

#[test]
fn no_method_reads_a_draft_or_a_recorded_password() {
    let s = unlocked();
    let filled = s.generate(json!({}));
    s.call("generate.used", json!({ "password": filled }));
    s.agent.generated_used("Gen-pass-1", GeneratedSource::Tray, None);
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    let draft = s.agent.drafts().unwrap()[0].id.clone();
    let entry = s.agent.generated_list().unwrap()[0].0.id.clone();
    let methods = protocol_methods();
    for known in ["status", "items.get", "items.reveal", "sync.now", "ai.reveal", "cli.get"] {
        assert!(methods.iter().any(|m| m == known), "{known} not found in the code");
    }
    assert!(methods.len() > 70, "{}", methods.len());
    for method in &methods {
        assert!(!method.contains("draft") && !method.starts_with("generated"), "{method}");
        for id in [&draft, &entry] {
            if s.agent.is_locked() {
                s.agent.unlock(PASSWORD).unwrap();
            }
            let answer = s.call(method, json!({ "id": id, "query": "", "url": "https://a.example" }));
            let answer = answer.to_string();
            for secret in [filled.as_str(), "Gen-pass-1", "typed-pass-1"] {
                assert!(!answer.contains(secret), "{method}");
            }
        }
    }
}

#[test]
fn the_extension_can_record_while_locked() {
    let s = setup();
    let filled = s.generate(json!({}));
    let r = s.call("generate.used", json!({ "password": filled, "url": "https://a.example" }));
    assert_eq!(r["result"], json!({ "recorded": true }));
    s.agent.unlock(PASSWORD).unwrap();
    assert_eq!(s.generated(), [filled]);
    assert_eq!(s.agent.generated_list().unwrap()[0].0.site, "a.example");
}
