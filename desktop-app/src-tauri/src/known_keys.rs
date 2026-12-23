//! The quantum-resistant sharing keys this PC has seen for other people. A server hands out everyone's keys, so it could
//! leave that part out of an answer, as if the person still used an older Passyble, and a new shared vault would start
//! without it. [`strongest`] puts it back: a person's X-Wing key is signed with the signing key that their fingerprint
//! covers, so the copy kept here is as good as the server's.
//!
//! Public keys only. `known-keys.jsonl`: one set of keys a line, only ever added to, the last line for a person counts.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pass_core::PublicKeys;

pub struct KnownKeys {
    path: PathBuf,
    /// By account and fingerprint: new keys of a person never inherit anything from the old ones.
    keys: HashMap<(String, String), PublicKeys>,
}

fn key_of(keys: &PublicKeys) -> (String, String) {
    (keys.account.clone(), pass_core::public_keys_fingerprint(keys.clone()))
}

impl KnownKeys {
    pub fn load(path: &Path) -> KnownKeys {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        KnownKeys {
            path: path.to_path_buf(),
            keys: text
                .lines()
                .filter_map(|line| serde_json::from_str::<PublicKeys>(line).ok())
                .map(|keys| (key_of(&keys), keys))
                .collect(),
        }
    }

    /// `keys` as a server gave them, or the same person's same keys with the quantum-resistant part seen before.
    pub fn strongest(&mut self, keys: PublicKeys) -> PublicKeys {
        let key = key_of(&keys);
        let known = self.keys.get(&key);
        if !keys.has_kem() {
            return known.filter(|k| k.has_kem()).cloned().unwrap_or(keys);
        }
        if known != Some(&keys) {
            self.keep(&keys);
            self.keys.insert(key, keys.clone());
        }
        keys
    }

    /// The keys for a member of a vault whose signed list has the fingerprint `listed`: `given` by the server when they
    /// are those keys with their quantum-resistant part, else the ones seen before for exactly that fingerprint. A
    /// server can leave a person out or answer with other keys, and must not hold an upgrade back that way.
    pub fn listed(&self, account: &str, listed: &str, given: Option<PublicKeys>) -> Option<PublicKeys> {
        let fits = |k: &PublicKeys| k.account == account && k.has_kem() && k.verify().is_ok() && key_of(k).1 == listed;
        match given {
            Some(keys) if fits(&keys) => Some(keys),
            given => self
                .keys
                .get(&(account.to_string(), listed.to_string()))
                .filter(|k| fits(k))
                .cloned()
                .or(given),
        }
    }

    fn keep(&self, keys: &PublicKeys) {
        let write = || -> std::io::Result<()> {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
            // The line break first: a line cut off by a crash then spoils only itself.
            file.write_all(format!("\n{}", keys.to_json()).as_bytes())
        };
        if let Err(e) = write() {
            crate::applog::plog!("sharing keys: not kept on this PC: {e}");
        }
    }
}

fn with_known<T>(f: impl FnOnce(&mut KnownKeys) -> T) -> T {
    static KNOWN: Mutex<Option<KnownKeys>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(|p| p.into_inner());
    f(known.get_or_insert_with(|| KnownKeys::load(&crate::settings::local_dir().join("known-keys.jsonl"))))
}

/// [`KnownKeys::strongest`] with this PC's file. For every answer of a server with someone's keys.
pub fn strongest(keys: PublicKeys) -> PublicKeys {
    with_known(|known| known.strongest(keys))
}

/// [`KnownKeys::listed`] with this PC's file.
pub fn listed(account: &str, listed: &str, given: Option<PublicKeys>) -> Option<PublicKeys> {
    with_known(|known| known.listed(account, listed, given))
}

#[cfg(test)]
mod tests {
    use pass_core::{MemberChange, MemberRole, SharedKind, UserKeyset, Vault};

    use super::*;

    struct File(PathBuf);

    impl File {
        fn new(name: &str) -> File {
            let dir = std::env::temp_dir().join(format!("pass-known-keys-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            File(dir.join("known-keys.jsonl"))
        }

        fn load(&self) -> KnownKeys {
            KnownKeys::load(&self.0)
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn classic(keys: &PublicKeys) -> PublicKeys {
        PublicKeys { kem_pub: None, sig2: None, ..keys.clone() }
    }

    fn vault_with(alice: &UserKeyset, bob: PublicKeys) -> bool {
        let home = crate::contact_pins::tests::home();
        crate::contact_pins::tests::pin(&home, &bob);
        let vault = Vault::create_shared_for(alice, SharedKind::Org, None, "pc", vec![bob.clone()]).unwrap();
        let add = MemberChange::Add { keys: bob, role: MemberRole::Edit, group: None };
        vault.change_members_pinned(vec![add], &home).unwrap();
        vault.shared_info().unwrap().quantum_resistant
    }

    #[test]
    fn a_server_that_leaves_out_the_quantum_resistant_key_changes_nothing() {
        let file = File::new("strip");
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap().public_keys();
        assert_eq!(file.load().strongest(bob.clone()), bob);
        // Later, and after a restart: left out, or damaged so that it doesn't count.
        let mut damaged = bob.clone();
        damaged.sig2 = Some(bob.sig.clone());
        for answer in [classic(&bob), damaged] {
            assert!(!answer.has_kem() && answer.verify().is_ok());
            let keys = file.load().strongest(answer);
            assert_eq!(keys, bob);
            assert!(vault_with(&alice, keys), "the new vault is quantum-resistant");
        }
    }

    #[test]
    fn someone_on_an_older_passyble_is_still_added() {
        let file = File::new("older");
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap().public_keys();
        let old = classic(&bob);
        assert_eq!(file.load().strongest(old.clone()), old);
        assert!(!vault_with(&alice, old));
        // New keys (a new fingerprint to compare) don't get the old ones' part.
        file.load().strongest(bob);
        let new = classic(&UserKeyset::generate("acc_bob").unwrap().public_keys());
        assert_eq!(file.load().strongest(new.clone()), new);
    }

    #[test]
    fn a_server_that_leaves_someone_out_or_gives_other_keys_holds_no_upgrade_back() {
        let file = File::new("listed");
        let bob = UserKeyset::generate("acc_bob").unwrap().public_keys();
        let listed = bob.fingerprint();
        // Never seen: nothing to put in their place.
        assert_eq!(file.load().listed("acc_bob", &listed, None), None);
        file.load().strongest(bob.clone());
        let other = UserKeyset::generate("acc_bob").unwrap().public_keys();
        let eve = UserKeyset::generate("acc_eve").unwrap().public_keys();
        for given in [None, Some(classic(&bob)), Some(other.clone()), Some(eve), Some(bob.clone())] {
            assert_eq!(file.load().listed("acc_bob", &listed, given), Some(bob.clone()));
        }
        // Only for the keys in the signed list: neither another person nor new keys get them.
        assert_eq!(file.load().listed("acc_eve", &listed, None), None);
        assert_eq!(file.load().listed("acc_bob", &other.fingerprint(), None), None);
    }

    #[test]
    fn a_line_cut_off_spoils_only_itself() {
        let file = File::new("cut");
        let people = ["acc_bob", "acc_carol"].map(|a| UserKeyset::generate(a).unwrap().public_keys());
        file.load().strongest(people[0].clone());
        let mut out = std::fs::OpenOptions::new().append(true).open(&file.0).unwrap();
        out.write_all(b"\n{\"account\":\"acc_").unwrap();
        file.load().strongest(people[1].clone());
        for keys in &people {
            assert_eq!(&file.load().strongest(classic(keys)), keys);
        }
    }
}
