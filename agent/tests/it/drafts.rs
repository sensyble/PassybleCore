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
}

impl DraftStore {
    fn check(&self, path: &Path, fail: &AtomicBool) -> io::Result<()> {
        if fail.load(Ordering::SeqCst) && path.starts_with("drafts") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "in use"));
        }
        Ok(())
    }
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

fn drafts_path(name: &str) -> PathBuf {
    PathBuf::from("drafts").join(format!("{name}.bin"))
}

fn config(name: &str) -> AgentConfig {
    let mut config = AgentConfig::new(vault_path(name), "laptop".into(), AUTO_LOCK);
    config.drafts = Some(drafts_path(name));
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
    fn file(&self) -> Option<Vec<u8>> {
        self.store.files.get(&drafts_path("one"))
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
    assert!(!log.contains(&drafts_path("one")), "{log:?}");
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
    s.store.files.put(&drafts_path("one"), b"not a drafts file".to_vec());
    s.agent.unlock(PASSWORD).unwrap();
    assert!(!s.agent.is_locked());
    assert_eq!(s.file(), None);
    let aside = PathBuf::from("drafts").join("one.bin.damaged");
    assert_eq!(s.store.files.get(&aside).unwrap(), b"not a drafts file");
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.relock();
    assert_eq!(s.agent.drafts().unwrap().len(), 1);
    s.agent.forget_drafts();
    assert_eq!((s.file(), s.store.files.get(&aside)), (None, None));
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
    s.store.files.put(&drafts_path("one"), under_old.clone());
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
fn forgetting_wipes_the_file_the_memory_and_what_waits() {
    let s = unlocked();
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.forget_drafts();
    assert_eq!(s.file(), None);
    assert!(s.agent.drafts().unwrap().is_empty());
    s.agent.draft_put(new_login("typed-pass-1")).unwrap();
    s.agent.lock_as(LockKind::Full);
    s.agent.generated_used("Gen-pass-1", GeneratedSource::Tray, None);
    s.agent.forget_drafts();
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

    for method in ["generated.list", "generated.password", "drafts.list", "draft.open"] {
        let r = s.call(method, json!({ "id": list[0].0.id }));
        assert!(r["error"].is_object(), "{method}: {r}");
    }
    for _ in 0..40 {
        s.call("generate.used", json!({ "password": other }));
    }
    let r = s.call("generate.used", json!({ "password": other }));
    assert_eq!(r["error"]["code"], "rate_limited");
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
