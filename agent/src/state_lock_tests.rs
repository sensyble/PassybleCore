//! `Agent::state` is free whenever the agent does slow work, checked from outside: the store, the
//! sealer, the app and the server ask `is_locked` from another thread (what the window does) on
//! every call, and must get their answer at once. `pass_core::host_lock` checks the same from the
//! inside in every other test, with the vaults' own locks (a merge) included.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::Duration;

use pass_core::{Item, Vault};

use crate::kept_list::Sealer;
use crate::store::{FileStore, Replaced, Stamp, VaultStore};
use crate::{Agent, AgentConfig, AgentHost, Consent, PasskeyChoice, Ui};

const PASSWORD: &str = "master";

/// Which work was seen, and which of it kept the agent from answering.
#[derive(Default)]
struct Probe {
    agent: Mutex<Weak<Agent>>,
    seen: Mutex<Vec<&'static str>>,
    stuck: Mutex<Vec<&'static str>>,
}

impl Probe {
    fn ask(&self, work: &'static str) {
        let Some(agent) = self.agent.lock().unwrap().upgrade() else {
            return;
        };
        let (answer, answered) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = answer.send(agent.is_locked());
        });
        self.seen.lock().unwrap().push(work);
        // It is a few memory reads; the limit only has to outlast a busy build machine.
        if answered.recv_timeout(Duration::from_secs(5)).is_err() {
            self.stuck.lock().unwrap().push(work);
        }
    }
}

struct Store(Arc<Probe>);

impl VaultStore for Store {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.ask("read");
        FileStore.read(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.0.ask("exists");
        FileStore.exists(path)
    }
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.0.ask("write");
        FileStore.write(path, bytes)
    }
    fn replace(&self, path: &Path, bytes: &[u8], expected: Option<Stamp>) -> io::Result<Replaced> {
        self.0.ask("replace");
        FileStore.replace(path, bytes, expected)
    }
    fn stamp(&self, path: &Path) -> Option<Stamp> {
        self.0.ask("stamp");
        FileStore.stamp(path)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        self.0.ask("remove");
        FileStore.remove(path)
    }
    fn siblings(&self, path: &Path) -> Vec<PathBuf> {
        self.0.ask("siblings");
        FileStore.siblings(path)
    }
}

struct Seals(Arc<Probe>);

impl Sealer for Seals {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.ask("seal");
        Some(plain.iter().map(|b| b ^ 0x5a).collect())
    }
    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        self.0.ask("open");
        Some(sealed.iter().map(|b| b ^ 0x5a).collect())
    }
}

struct App(Arc<Probe>);

impl Ui for App {
    fn request_unlock(&self) -> bool {
        self.0.ask("request_unlock");
        false
    }
    fn confirm_passkey_create(&self, _: &str, _: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _: &str, _: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _: &str, _: &str) {}
    fn notify_lock_state(&self, _: bool) {
        self.0.ask("notify_lock_state");
    }
    fn lists_changed(&self) {
        self.0.ask("lists_changed");
    }
}

/// A WebDAV server with one file, asking on every request.
fn server(probe: Arc<Probe>, file: Vec<u8>) -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/dav/me/home", listener.local_addr().unwrap());
    let stored = Arc::new(Mutex::new(file));
    let kept = stored.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                let Some((name, value)) = header.trim().split_once(':') else {
                    break;
                };
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (status, answer) = match line.split(' ').next() {
                Some("GET") => {
                    probe.ask("download");
                    (200, kept.lock().unwrap().clone())
                }
                Some("PUT") => {
                    probe.ask("upload");
                    *kept.lock().unwrap() = body;
                    (201, Vec::new())
                }
                _ => (404, Vec::new()),
            };
            write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            )
            .unwrap();
            stream.write_all(&answer).unwrap();
        }
    });
    (url, stored)
}

fn login(title: &str) -> Item {
    Item {
        title: title.into(),
        password: "pw".into(),
        urls: vec!["https://github.com".into()],
        ..Default::default()
    }
}

fn titles(vault: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = vault.items().into_iter().map(|i| i.title).collect();
    titles.sort();
    titles
}

#[test]
fn the_window_gets_its_answer_during_all_slow_work() {
    let probe = Arc::new(Probe::default());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pass.vault");
    let home = Vault::create(PASSWORD.into(), "laptop".into()).unwrap();
    home.upsert(login("GitHub")).unwrap();
    let file = home.serialize().unwrap();
    std::fs::write(&path, &file).unwrap();
    // The phone added something, so the sync downloads, merges and uploads.
    let phone = Vault::unlock(file, PASSWORD.into(), "phone".into()).unwrap();
    phone.upsert(login("From the phone")).unwrap();
    let (url, stored) = server(probe.clone(), phone.serialize().unwrap());

    let mut config = AgentConfig::new(path.clone(), "laptop".into(), Duration::from_secs(900));
    config.kept_list = Some(dir.path().join("kept").join("v1.bin"));
    config.webdav = Some(pass_core::WebDavConfig {
        url,
        username: "me".into(),
        password: "demo".into(),
        pins: Vec::new(),
    });
    let agent = Agent::with_host(
        config,
        Arc::new(App(probe.clone())),
        AgentHost::hosted(Arc::new(Store(probe.clone()))),
    );
    agent.set_kept_sealer(Some(Arc::new(Seals(probe.clone()))));
    *probe.agent.lock().unwrap() = Arc::downgrade(&agent);

    let request = |method: &str| {
        agent.handle_line(&format!(r#"{{"id":1,"method":"{method}","params":{{}}}}"#));
    };
    agent.restore_kept_list();
    agent.unlock(PASSWORD).unwrap();
    let vault = agent.vault().unwrap();
    vault.upsert(login("From here")).unwrap();
    agent.save().unwrap();
    // A sync client puts the phone's copy beside a change that isn't saved yet.
    vault.upsert(login("Not saved yet")).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    phone.upsert(login("By folder")).unwrap();
    std::fs::write(&path, phone.serialize().unwrap()).unwrap();
    agent.save().unwrap();
    assert!(agent.sync().unwrap().unwrap().uploaded);
    request("status");
    request("items.list");
    vault.upsert(login("Late")).unwrap();
    agent.save_and_lock_as(crate::LockKind::Soft).unwrap();
    request("status");
    request("items.list");
    agent.unlock(PASSWORD).unwrap();
    let mut all = vec![
        "By folder",
        "From here",
        "From the phone",
        "GitHub",
        "Late",
        "Not saved yet",
    ];
    assert_eq!(titles(&agent.vault().unwrap()), all);
    agent.lock_as(crate::LockKind::Full);
    let synced = stored.lock().unwrap().clone();
    let synced = Vault::unlock(synced, PASSWORD.into(), "x".into()).unwrap();
    all.retain(|title| *title != "Late");
    assert_eq!(titles(&synced), all);

    assert_eq!(*probe.stuck.lock().unwrap(), Vec::<&str>::new());
    let seen = probe.seen.lock().unwrap();
    for work in [
        "read",
        "stamp",
        "replace",
        "siblings",
        "seal",
        "notify_lock_state",
        "download",
        "upload",
    ] {
        assert!(seen.contains(&work), "{work} never happened: {seen:?}");
    }
}

/// The same with the guard inside: slow work under `state` is caught whatever the timing.
#[cfg(debug_assertions)]
#[test]
fn slow_work_under_the_state_lock_panics_in_debug_builds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pass.vault");
    let agent = Agent::with_host(
        AgentConfig::new(path, "laptop".into(), Duration::from_secs(900)),
        Arc::new(App(Arc::default())),
        AgentHost::hosted(Arc::new(FileStore)),
    );
    agent.create_vault(PASSWORD).unwrap();
    let vault = agent.vault().unwrap();
    for work in ["disk", "app", "vault"] {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            agent.with_state_held(|| match work {
                "disk" => {
                    agent.vault_exists();
                }
                "app" => agent.ui.notify_lock_state(true),
                _ => {
                    vault.items();
                }
            })
        }));
        assert!(caught.is_err(), "{work}");
    }
    assert!(!agent.is_locked(), "usable afterwards");
}
