//! The extension hears of every change to the open vaults at once (`Ui::lists_changed`, which the
//! desktop app sends on as the `vault_changed` event), so its open menus and lists never show an
//! edit late: edits saved from a window or the extension, a file a sync client replaced. A use of
//! a login or a save with nothing new is no change, and nothing is told while locked.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::{mpsc, Mutex, OnceLock};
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

/// `items.version`: only when an item last changed, for a view or an editor that is open on it.
#[test]
fn an_open_item_asks_only_for_its_version() {
    let (_dir, agent, _ui, _path) = setup();
    let vault = agent.vault().unwrap();
    let item = add(&vault, "Example");
    let ask = || agent.handle("items.version", json!({ "id": item.id }));
    assert_eq!(ask().unwrap(), json!({ "updated_at": item.updated_at }));
    std::thread::sleep(Duration::from_millis(5));
    let edited = vault
        .upsert(Item {
            notes: "new".into(),
            ..item.clone()
        })
        .unwrap();
    assert!(edited.updated_at > item.updated_at);
    assert_eq!(ask().unwrap(), json!({ "updated_at": edited.updated_at }));
    vault.delete(item.id.clone()).unwrap();
    assert_eq!(ask().unwrap_err().code.as_str(), "not_found");
    agent.lock();
    assert_eq!(ask().unwrap_err().code.as_str(), "locked");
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

/// The desktop app as far as notices go: `lists_changed` goes to the connected browsers (ui.rs), and
/// `vault_changed` to the windows (here a channel).
#[cfg(any(windows, target_os = "linux"))]
#[derive(Default)]
struct AppUi {
    server: OnceLock<Arc<pass_agent::ipc::Server>>,
    windows: Mutex<Option<mpsc::Sender<std::time::Instant>>>,
}

#[cfg(any(windows, target_os = "linux"))]
impl Ui for AppUi {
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
    fn vault_changed(&self) {
        if let Some(windows) = &*self.windows.lock().unwrap() {
            let _ = windows.send(std::time::Instant::now());
        }
    }
    fn lists_changed(&self) {
        if let Some(server) = self.server.get() {
            server.notify("vault_changed", json!({}));
        }
    }
}

/// The real agent over the real pipe, as the extension's host has it: how long after a finished save
/// the browser has the notice and then the new list, and how long after the extension's edit the
/// app's windows are told. Prints the times (`--nocapture`).
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_change_is_on_the_other_side_at_once() {
    use interprocess::local_socket::traits::Stream as _;
    use std::io::{BufRead, BufReader, Write};
    use std::time::Instant;

    const ROUNDS: usize = 20;
    let _env = crate::ipc_env_lock();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    std::env::set_var("USERNAME", format!("pass-live-{}", std::process::id()));
    #[cfg(unix)]
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());

    let ui = Arc::new(AppUi::default());
    let (told, windows) = mpsc::channel();
    *ui.windows.lock().unwrap() = Some(told);
    let agent = Agent::new(
        AgentConfig::new(dir.path().join("pass.vault"), "laptop".into(), Duration::from_secs(900)),
        ui.clone(),
    );
    agent.create_vault(PASSWORD).unwrap();
    let vault = agent.vault().unwrap();
    for n in 0..500 {
        add(&vault, &format!("Login {n}"));
    }
    agent.save().unwrap();
    let server = pass_agent::ipc::Server::start(agent.clone()).unwrap();
    assert!(ui.server.set(server).is_ok());

    let (recv, mut send) = pass_agent::ipc::connect().unwrap().split();
    let mut lines = BufReader::new(recv).lines();
    let mut read = move || -> serde_json::Value {
        serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap()
    };
    let mut ask = move |method: &str, params: serde_json::Value| {
        let line = json!({ "id": 7, "method": method, "params": params });
        send.write_all(format!("{line}\n").as_bytes()).unwrap();
    };
    ask("status", json!({}));
    assert_eq!(read()["result"]["locked"], false);

    let median = |times: &mut Vec<Duration>| {
        times.sort();
        (times[times.len() / 2], times[times.len() - 1])
    };
    let (mut notices, mut lists, mut edits) = (Vec::new(), Vec::new(), Vec::new());
    for n in 0..ROUNDS {
        let title = format!("Added in the app {n}");
        let item = add(&vault, &title);
        agent.save().unwrap();
        let saved = Instant::now();
        assert_eq!(read(), json!({ "event": "vault_changed", "data": {} }));
        notices.push(saved.elapsed());
        ask("logins.search", json!({ "query": title }));
        let answer = read();
        lists.push(saved.elapsed());
        assert_eq!(answer["result"]["items"][0]["title"], title, "{answer}");

        while windows.try_recv().is_ok() {}
        let sent = Instant::now();
        ask(
            "logins.update",
            json!({ "url": "https://example.com/login", "id": item.id, "fields": { "username": format!("new{n}@example.com") } }),
        );
        edits.push(windows.recv_timeout(Duration::from_secs(10)).unwrap() - sent);
        // Its answer and its notice, in either order.
        let both = [read(), read()];
        assert!(both.iter().any(|l| l["event"] == "vault_changed"), "{both:?}");
        assert!(both.iter().any(|l| l["result"].is_object()), "{both:?}");
    }
    let (notice, notice_max) = median(&mut notices);
    let (list, list_max) = median(&mut lists);
    let (edit, edit_max) = median(&mut edits);
    println!("app saved to notice in the browser: median {notice:?}, longest {notice_max:?}");
    println!("app saved to the new list in the browser: median {list:?}, longest {list_max:?}");
    println!("edit sent by the browser to the windows told (with the save): median {edit:?}, longest {edit_max:?}");
    let limit = Duration::from_millis(300);
    assert!(notice < limit && list < limit && edit < limit);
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
