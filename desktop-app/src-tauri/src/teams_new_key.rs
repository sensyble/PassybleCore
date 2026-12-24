//! Finishing a shared vault's key change: someone lost access, so the vault needs a key they never had. That is three
//! steps, and each can fail on its own: the new key is made and saved here, the vault with it is uploaded, and the
//! account service is told, which then stops asking (`needs_rotation`).
//!
//! [`NewKey::finish`] works out which steps are missing from this device's copy and the server's, so running it again
//! never makes a second key for nothing and never skips the upload. The service is told only after the server's file was
//! read back: it has this device's members list and key, and nobody in it who has no access.

use std::sync::Arc;

use pass_agent::{Agent, LinkedVaultConfig};
use pass_core::{PassError, SharedInfo, Vault};

use crate::commands::pass_err;
use crate::i18n::tr;

type Res<T> = Result<T, String>;

pub struct NewKey<'a> {
    pub agent: &'a Agent,
    pub vault_id: &'a str,
    /// Of its [`LinkedVaultConfig`].
    pub key: &'a str,
    /// Whether this account may be in the vault.
    pub allowed: &'a dyn Fn(&str) -> bool,
    /// The key made here for this vault and not reported yet ([`SharedInfo::key_epoch`]), kept across restarts: the
    /// only thing that tells an uploaded new key from the old one once both copies are the same.
    pub made: &'a dyn Fn() -> Option<u64>,
    pub remember: &'a dyn Fn(Option<u64>) -> Res<()>,
    /// Tells the account service.
    pub report: &'a dyn Fn() -> Res<()>,
}

/// The same members list and key. How far each copy could be traced back may differ.
fn same_list(a: &SharedInfo, b: &SharedInfo) -> bool {
    let mut b = b.clone();
    b.anchored = a.anchored;
    *a == b
}

impl NewKey<'_> {
    /// `just_made`: the change to the members list right before this made a new key.
    pub fn finish(&self, just_made: bool) -> Res<()> {
        let vault = self
            .agent
            .shared_vault(self.vault_id)
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        if !just_made && !self.made_here(&vault)? {
            vault.rotate_shared_key().map_err(pass_err)?;
        }
        self.agent.save_shared(self.vault_id).map_err(pass_err)?;
        let made = info(&vault)?.key_epoch;
        if (self.made)() != Some(made) {
            (self.remember)(Some(made))?;
        }
        if !self.held(&vault)? {
            self.agent.sync_shared(self.key).map_err(pass_err)?;
            if !self.held(&vault)? {
                return Err(tr!("errors.teams_new_key_not_there"));
            }
        }
        // Another manager's list can win over ours in the exchange, and with it their older key.
        if info(&vault)?.key_epoch < made {
            return Err(tr!("errors.teams_new_key_not_there"));
        }
        if !info(&vault)?.members.iter().all(|m| (self.allowed)(&m.account)) {
            return Err(tr!("errors.teams_new_key_not_there"));
        }
        (self.report)()?;
        (self.remember)(None)
    }

    /// Only the last step, for a key made here before: tells the service once its server has the key and nobody in the
    /// list is without access. Never makes a key and never changes the list. Whether it told the service.
    pub fn tell(&self) -> Res<bool> {
        let Some(made) = (self.made)() else {
            return Ok(false);
        };
        let vault = self
            .agent
            .shared_vault(self.vault_id)
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let now = info(&vault)?;
        let all_allowed = now.members.iter().all(|m| (self.allowed)(&m.account));
        if now.key_epoch < made || !all_allowed || !self.held(&vault)? {
            return Ok(false);
        }
        (self.report)()?;
        (self.remember)(None)?;
        Ok(true)
    }

    /// Whether this device's key is already the new one: the server doesn't have it yet, or it was made here for this.
    fn made_here(&self, vault: &Vault) -> Res<bool> {
        let mut server = self.on_server()?;
        let newer_there = |s: &SharedInfo| -> Res<bool> { Ok(s.key_epoch > info(vault)?.key_epoch) };
        if server.as_ref().map_or(Ok(false), newer_there)? {
            // Another manager was here meanwhile. A key made on top of the older list would lose against theirs.
            self.agent.sync_shared(self.key).map_err(pass_err)?;
            server = self.on_server()?;
        }
        let local = info(vault)?.key_epoch;
        Ok(match server {
            // Never uploaded: nobody else has any key of it.
            None => true,
            Some(s) => local > s.key_epoch || (self.made)() == Some(local),
        })
    }

    fn held(&self, vault: &Vault) -> Res<bool> {
        let local = info(vault)?;
        Ok(self.on_server()?.is_some_and(|s| same_list(&local, &s)))
    }

    /// The members list of the file the server has now, checked like any vault file; `None`: it has none. Read from
    /// the server every time and kept nowhere.
    fn on_server(&self) -> Res<Option<SharedInfo>> {
        let config = self
            .agent
            .linked_configs()
            .into_iter()
            .find(|c| c.key == self.key)
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let LinkedVaultConfig { account, webdav, .. } = config;
        let webdav = webdav.ok_or_else(|| tr!("errors.teams_new_key_not_there"))?;
        let home = self
            .agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        let keyset = home
            .user_keyset(&account)
            .map_err(pass_err)?
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let bytes = match pass_core::webdav_download(webdav) {
            Ok(bytes) => bytes,
            Err(PassError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(pass_err(e)),
        };
        // Without the trust record, which knows this device's newer list and would refuse an older file here. The
        // answer counts only when it equals this device's own list ([`same_list`]), or as "not there yet".
        let vault: Arc<Vault> =
            Vault::open_shared(&bytes, &keyset, None, "read-back").map_err(pass_err)?;
        info(&vault).map(Some)
    }
}

fn info(vault: &Vault) -> Res<SharedInfo> {
    vault
        .shared_info()
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use pass_agent::{AgentConfig, Consent, PasskeyChoice, Ui};
    use pass_core::{MemberRole, SharedKind, UserKeyset};

    use super::*;

    struct NoUi;

    impl Ui for NoUi {
        fn request_unlock(&self) -> bool {
            false
        }
        fn confirm_passkey_create(&self, _rp_id: &str, _user_name: &str) -> Consent {
            Consent::Deny
        }
        fn choose_passkey(&self, _rp_id: &str, _options: &[PasskeyChoice]) -> Option<usize> {
            None
        }
        fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
        fn notify_lock_state(&self, _locked: bool) {}
    }

    /// A file server with one shared vault, which can refuse uploads or lose them after a "stored".
    #[derive(Default)]
    struct Files {
        stored: Mutex<Option<Vec<u8>>>,
        refuse_uploads: AtomicBool,
        lose_uploads: AtomicBool,
        refuse_reads: AtomicBool,
        /// Another device's upload that arrives just before the next one.
        swap_in_on_upload: Mutex<Option<Vec<u8>>>,
    }

    const PATH: &str = "/dav/acme/eng";

    fn serve(files: Arc<Files>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}{PATH}", listener.local_addr().unwrap());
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
                    let Some((name, value)) = header.split_once(':') else {
                        break;
                    };
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                if line.starts_with("PUT") {
                    if let Some(other) = files.swap_in_on_upload.lock().unwrap().take() {
                        *files.stored.lock().unwrap() = Some(other);
                        let _ = stream.write_all(b"HTTP/1.1 412 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    }
                }
                let on = |flag: &AtomicBool| flag.load(Ordering::SeqCst);
                let (status, answer) = match line.split(' ').collect::<Vec<_>>()[..] {
                    ["GET", PATH, ..] if on(&files.refuse_reads) => (500, Vec::new()),
                    ["GET", PATH, ..] => match files.stored.lock().unwrap().clone() {
                        Some(file) => (200, file),
                        None => (404, Vec::new()),
                    },
                    ["PUT", PATH, ..] if on(&files.refuse_uploads) => (500, Vec::new()),
                    ["PUT", PATH, ..] => {
                        if !on(&files.lose_uploads) {
                            *files.stored.lock().unwrap() = Some(body);
                        }
                        (201, Vec::new())
                    }
                    _ => (404, Vec::new()),
                };
                let length = answer.len();
                let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&answer);
            }
        });
        url
    }

    /// Alice's device with a Team vault she manages, and its file server.
    struct Team {
        dir: PathBuf,
        agent: Arc<Agent>,
        files: Arc<Files>,
        vault: Arc<Vault>,
        id: String,
        made: Cell<Option<u64>>,
        reports: RefCell<Vec<u64>>,
        refuse_report: Cell<bool>,
    }

    impl Drop for Team {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const KEY: &str = "acme/eng";

    impl Team {
        fn new() -> Team {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nr = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("pass-new-key-test-{}-{nr}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let agent = Agent::new(
                AgentConfig::new(dir.join("pass.vault"), "laptop".into(), Duration::from_secs(900)),
                Arc::new(NoUi),
            );
            agent.create_vault("demo master").unwrap();
            let home = agent.peek_vault().unwrap();
            let alice = home.ensure_user_keyset("acc_alice").unwrap();
            let vault = Vault::create_shared(&alice, SharedKind::Org, Some("acme".into()), "laptop").unwrap();
            let files = Arc::new(Files::default());
            let config = LinkedVaultConfig {
                webdav: Some(pass_core::WebDavConfig {
                    url: serve(files.clone()),
                    username: "alice".into(),
                    password: "demo".into(),
                    pins: Vec::new(),
                }),
                writable: true,
                org: Some("acme".into()),
                ..LinkedVaultConfig::local(KEY, "Engineering", "acc_alice", dir.join("eng.vault"))
            };
            agent.add_shared(config, vault.clone()).unwrap();
            Team {
                dir,
                agent,
                files,
                id: vault.vault_id(),
                vault,
                made: Cell::new(None),
                reports: RefCell::default(),
                refuse_report: Cell::new(false),
            }
        }

        fn add(&self, account: &str) {
            let keys = UserKeyset::generate(account).unwrap().public_keys();
            let home = self.agent.peek_vault().unwrap();
            crate::contact_pins::tests::pin(&home, &keys);
            self.vault.add_member(keys, MemberRole::Edit, None, &home).unwrap();
            self.agent.save_shared(&self.id).unwrap();
        }

        fn with_bob() -> Team {
            let team = Team::new();
            team.add("acc_bob");
            team.agent.sync_shared(KEY).unwrap();
            team
        }

        fn finish(&self, just_made: bool) -> Res<()> {
            NewKey {
                agent: &self.agent,
                vault_id: &self.id,
                key: KEY,
                allowed: &|a| a != "acc_bob",
                made: &|| self.made.get(),
                remember: &|made| {
                    self.made.set(made);
                    Ok(())
                },
                report: &|| {
                    if self.refuse_report.get() {
                        return Err("offline".into());
                    }
                    self.reports.borrow_mut().push(self.server().key_epoch);
                    Ok(())
                },
            }
            .finish(just_made)
        }

        fn key(&self) -> u64 {
            self.vault.shared_info().unwrap().key_epoch
        }

        fn server(&self) -> SharedInfo {
            let home = self.agent.peek_vault().unwrap();
            let alice = home.user_keyset("acc_alice").unwrap().unwrap();
            let file = self.files.stored.lock().unwrap().clone().unwrap();
            let vault = Vault::open_shared(&file, &alice, None, "test").unwrap();
            vault.shared_info().unwrap()
        }

        /// The vault as the same account's other device changed it meanwhile: list changes without a new key, enough
        /// of them to win over one change here.
        fn other_managers_file(&self) -> Vec<u8> {
            let home = self.agent.peek_vault().unwrap();
            let alice = home.user_keyset("acc_alice").unwrap().unwrap();
            let file = self.files.stored.lock().unwrap().clone().unwrap();
            let other = Vault::open_shared(&file, &alice, None, "phone").unwrap();
            for account in ["acc_carol", "acc_dan"] {
                let keys = UserKeyset::generate(account).unwrap().public_keys();
                crate::contact_pins::tests::pin(&home, &keys);
                other.add_member(keys, MemberRole::View, None, &home).unwrap();
            }
            other.serialize().unwrap()
        }

        fn assert_done(&self, key: u64) {
            assert_eq!(self.key(), key, "no other key");
            assert_eq!(*self.reports.borrow(), [key], "told once, with that key on the server");
            assert!(self.server().members.iter().all(|m| m.account == "acc_alice"));
            assert_eq!(self.made.get(), None);
        }
    }

    #[test]
    fn a_key_never_made_is_made_uploaded_and_reported() {
        // Bob lost access at the service and was never in the list: the case the Team bug of 0.1.4 left behind.
        let team = Team::new();
        team.agent.sync_shared(KEY).unwrap();
        let old = team.key();
        team.finish(false).unwrap();
        team.assert_done(old + 1);
    }

    #[test]
    fn making_the_key_fails_while_the_server_cannot_be_read() {
        let team = Team::new();
        team.agent.sync_shared(KEY).unwrap();
        let old = team.key();
        team.files.refuse_reads.store(true, Ordering::SeqCst);
        assert!(team.finish(false).is_err());
        assert_eq!(team.key(), old, "not known whether one is needed");
        assert!(team.reports.borrow().is_empty());
        team.files.refuse_reads.store(false, Ordering::SeqCst);
        team.finish(false).unwrap();
        team.assert_done(old + 1);
    }

    #[test]
    fn a_key_saved_but_not_uploaded_is_uploaded_not_made_again() {
        let team = Team::with_bob();
        let old = team.key();
        team.files.refuse_uploads.store(true, Ordering::SeqCst);
        team.vault.remove_member("acc_bob").unwrap();
        assert!(team.finish(true).is_err());
        // Again while the server still refuses: no key on top of the key.
        assert!(team.finish(false).is_err());
        assert_eq!(team.key(), old + 1);
        assert_eq!(team.server().key_epoch, old);
        assert!(team.reports.borrow().is_empty());
        // A restart that lost the note about the key changes nothing: the server's copy tells.
        team.made.set(None);
        team.files.refuse_uploads.store(false, Ordering::SeqCst);
        team.finish(false).unwrap();
        team.assert_done(old + 1);
    }

    #[test]
    fn an_upload_the_server_did_not_keep_is_not_reported() {
        let team = Team::with_bob();
        let old = team.key();
        team.files.lose_uploads.store(true, Ordering::SeqCst);
        team.vault.remove_member("acc_bob").unwrap();
        assert!(team.finish(true).is_err());
        assert!(team.reports.borrow().is_empty());
        assert!(team.server().members.iter().any(|m| m.account == "acc_bob"));
        // The app thinks it uploaded: only reading the server's file says otherwise.
        team.files.lose_uploads.store(false, Ordering::SeqCst);
        team.finish(false).unwrap();
        team.assert_done(old + 1);
    }

    #[test]
    fn a_key_uploaded_but_not_reported_is_only_reported() {
        let team = Team::with_bob();
        let old = team.key();
        team.refuse_report.set(true);
        team.vault.remove_member("acc_bob").unwrap();
        assert!(team.finish(true).is_err());
        assert_eq!(team.server().key_epoch, old + 1);
        let file = team.files.stored.lock().unwrap().clone();
        assert!(team.finish(false).is_err(), "still not told");
        team.refuse_report.set(false);
        team.finish(false).unwrap();
        assert_eq!(*team.files.stored.lock().unwrap(), file, "nothing uploaded again");
        team.assert_done(old + 1);
    }

    /// Two managers at once: the server got another list first, which wins and has no new key.
    #[test]
    fn a_new_key_that_lost_to_another_managers_list_is_not_reported() {
        let team = Team::new();
        team.agent.sync_shared(KEY).unwrap();
        let old = team.key();
        team.files.swap_in_on_upload.lock().unwrap().replace(team.other_managers_file());
        let first = team.finish(false);
        assert_eq!(first.is_ok(), team.server().key_epoch > old, "{first:?}");
        assert_eq!(team.reports.borrow().len(), usize::from(first.is_ok()));
        if first.is_err() {
            team.finish(false).unwrap();
        }
        assert!(team.server().key_epoch > old);
        assert_eq!(team.reports.borrow().len(), 1);
    }

    /// Core refuses before it changes anything, and its words reach the person whichever flag it was.
    #[test]
    fn a_change_the_server_would_refuse_is_told_and_changes_nothing() {
        let refused = |limit: fn(&Vault)| {
            let team = Team::with_bob();
            let old = team.key();
            limit(&team.vault);
            let told = team.finish(false).unwrap_err();
            assert_eq!(team.vault.remove_member("acc_bob").map_err(pass_err).unwrap_err(), told);
            assert_eq!(team.key(), old);
            assert!(team.vault.shared_info().unwrap().members.iter().any(|m| m.account == "acc_bob"));
            assert!(team.reports.borrow().is_empty());
            told
        };
        assert_eq!(
            refused(|v| v.set_upload_allowed(false)),
            "This shared vault can't be uploaded right now, so who has access stays as it is. Nobody was added or removed."
        );
        assert_eq!(
            refused(|v| v.set_members_allowed(false)),
            "The server says you don't manage this shared vault, so who has access stays as it is. Nobody was added or removed."
        );
    }

    #[test]
    fn someone_without_access_in_the_servers_file_is_never_reported() {
        let team = Team::with_bob();
        assert!(team.finish(false).is_err(), "acc_bob is still in it");
        assert!(team.reports.borrow().is_empty());
    }

    /// A new vault whose people were added here while the server took no uploads.
    #[test]
    fn a_new_vaults_people_are_uploaded_at_the_next_sync() {
        let team = Team::new();
        team.files.refuse_uploads.store(true, Ordering::SeqCst);
        assert!(team.agent.sync_shared(KEY).is_err());
        team.add("acc_bob");
        assert!(team.agent.sync_shared(KEY).is_err());
        assert!(team.agent.linked_sync_pending(), "the scheduler sees it");
        team.files.refuse_uploads.store(false, Ordering::SeqCst);
        for (key, result) in team.agent.sync_linked() {
            assert_eq!(key, KEY);
            assert!(result.unwrap().unwrap().uploaded);
        }
        assert!(team.server().members.iter().any(|m| m.account == "acc_bob"));
        assert!(!team.agent.linked_sync_pending());
    }
}
