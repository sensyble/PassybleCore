//! Quantum-resistant shared vaults (file version 5, docs/ARCHITECTURE.md §15.17) on the desktop:
//! the status line of a shared vault's page, the automatic upgrade once every member has updated,
//! waiting members given access again once they have, and "Upgrade now".
//!
//! The core decides everything ([`Vault::pq_status`], [`Vault::pq_maintain`],
//! [`Vault::pq_upgrade_now`]); this module only fetches the members' published keys from the vault's
//! backend (one request per member who isn't quantum-ready yet) and uploads what changed.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pass_agent::{Agent, LinkedVaultConfig};
use pass_core::{MemberRole, PublicKeys, QuantumStatus, Vault};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::commands::{blocking, pass_err};
use crate::teams_vaults::{agent_of, listed_keys, open_shared, save_and_upload};

type Res<T> = Result<T, String>;

/// How often the automatic check asks the account service for one vault's members' keys.
const CHECK_EVERY: Duration = Duration::from_secs(15 * 60);

/// When each vault's members' keys were last fetched by the automatic check (this session).
static CHECKED: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);

fn checked() -> MutexGuard<'static, Option<HashMap<String, Instant>>> {
    CHECKED.lock().unwrap_or_else(|p| p.into_inner())
}

/// The members whose published keys matter now: before the upgrade everyone but this account
/// (all need X-Wing keys), after it the members still waiting for access.
pub fn accounts_to_check(info: &pass_core::SharedInfo) -> Vec<String> {
    info.members
        .iter()
        .filter(|m| m.account != info.account)
        .filter(|m| !info.quantum_resistant || m.waiting)
        .map(|m| m.account.clone())
        .collect()
}

/// Their keys as the vault's backend hands them out. Someone whose keys can't be fetched counts as
/// not updated; the core checks every key against the signed members list.
pub fn directory(app: &AppHandle, config: &LinkedVaultConfig, vault: &Vault) -> Vec<PublicKeys> {
    let Some(info) = vault.shared_info() else {
        return Vec::new();
    };
    let to_check = accounts_to_check(&info);
    info.members
        .iter()
        .filter(|m| to_check.contains(&m.account))
        .filter_map(|m| listed_keys(app, config, &m.account, &m.fingerprint))
        .collect()
}

/// Members who can't open a shared vault since its list changed on this device, for the person who manages it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NoAccess {
    pub vault_id: String,
    pub vault: String,
    pub accounts: Vec<String>,
}

/// The members, other than this account, the current key isn't wrapped for (right after a change; before one the core
/// also counts those who would lose access by it).
pub fn without_access(vault: &Vault) -> Vec<String> {
    let Some(info) = vault.shared_info() else { return Vec::new() };
    info.members.iter().filter(|m| m.waiting && m.account != info.account).map(|m| m.account.clone()).collect()
}

/// A change to a shared vault's list, or a new key, made on this device. A list by a test build of 0.2 has X-Wing keys
/// their members didn't sign; the next list can't keep those, and its members lose access with it. So everybody gets
/// their signed key from the backend before the change ([`ListChange::before`]) and, whoever is left out then, right
/// after it ([`ListChange::after`]), which names those who still can't open the vault.
pub struct ListChange {
    published: Vec<PublicKeys>,
    epoch: Option<u64>,
}

impl ListChange {
    /// `published`: the keys the backend has for [`accounts_to_check`], fetched only if somebody waits.
    pub fn before(agent: &Agent, vault: &Vault, published: impl FnOnce() -> Vec<PublicKeys>) -> ListChange {
        let info = vault.shared_info();
        let needed = info.is_some_and(|i| i.role == MemberRole::Manage && i.quantum_resistant && !accounts_to_check(&i).is_empty());
        let published = if needed { published() } else { Vec::new() };
        match vault.pq_maintain(published.clone()) {
            Ok(true) => {
                let _ = agent.save_shared(&vault.vault_id());
            }
            Ok(false) => {}
            Err(e) => crate::applog::plog!("teams: signed keys before a change failed: {e}"),
        }
        ListChange { published, epoch: vault.shared_info().map(|i| i.epoch) }
    }

    /// [`ListChange::before`] with the vault's own backend.
    pub fn start(app: &AppHandle, agent: &Agent, vault: &Vault, key: &str) -> ListChange {
        Self::before(agent, vault, || {
            let config = agent.linked_configs().into_iter().find(|c| c.key == key);
            config.map(|c| directory(app, &c, vault)).unwrap_or_default()
        })
    }

    /// For a list that is there already, a vault just taken over.
    pub fn made(vault: &Vault, published: impl FnOnce() -> Vec<PublicKeys>) -> ListChange {
        let published = if without_access(vault).is_empty() { Vec::new() } else { published() };
        ListChange { published, epoch: None }
    }

    /// After the change, whether its upload worked or not: the members who can't open the vault now.
    pub fn after(self, agent: &Agent, vault: &Vault, key: &str) -> Vec<String> {
        if vault.shared_info().map(|i| i.epoch) == self.epoch || without_access(vault).is_empty() {
            return Vec::new();
        }
        if let Ok(true) = vault.pq_maintain(self.published) {
            if let Err(e) = save_and_upload(agent, &vault.vault_id(), key) {
                crate::applog::plog!("teams: upload after giving members access again failed: {e}");
            }
        }
        let left = without_access(vault);
        if !left.is_empty() {
            check_soon(&vault.vault_id());
        }
        left
    }
}

/// The next refresh asks for this vault's members' keys, however short ago the last one did.
pub fn check_soon(vault_id: &str) {
    if let Some(checked) = checked().as_mut() {
        checked.remove(vault_id);
    }
}

/// `shared_vault_info().pq` for the page: [`QuantumStatus`] plus `known` (whether `behind` was
/// checked against the backend, a manager's view only).
pub fn status_json(status: Option<QuantumStatus>, known: bool) -> Value {
    match status {
        Some(s) => {
            let behind = if s.quantum_resistant || known {
                s.behind
            } else {
                Vec::new()
            };
            json!({
                "quantum_resistant": s.quantum_resistant,
                "behind": behind,
                "can_upgrade": s.can_upgrade && known,
                "can_grant": s.can_grant,
                "known": known || s.quantum_resistant,
            })
        }
        None => Value::Null,
    }
}

/// The status for a shared vault's page. A manager's app fetches the keys, and when every member
/// has updated (or a waiting one has), upgrades or gives access right away and uploads.
pub fn page_status(
    app: &AppHandle,
    agent: &Agent,
    vault: &Vault,
    config: &LinkedVaultConfig,
) -> Value {
    let manages = vault.shared_role() == Some(MemberRole::Manage);
    if !manages || crate::app_versions::blocked() {
        return status_json(vault.pq_status(Vec::new()), false);
    }
    let dir = directory(app, config, vault);
    if let Ok(true) = vault.pq_maintain(dir.clone()) {
        if let Err(e) = save_and_upload(agent, &vault.vault_id(), &config.key) {
            crate::applog::plog!("teams: upload after the quantum-resistance upgrade failed: {e}");
        }
        checked().get_or_insert_with(HashMap::new).insert(vault.vault_id(), Instant::now());
    }
    status_json(vault.pq_status(dir), true)
}

/// After a sync of the shared vaults: in every open vault this account manages that isn't fully
/// quantum-resistant, asks the backend for the keys of the members who aren't ready (at most every
/// [`CHECK_EVERY`] per vault) and lets the core upgrade it or give waiting members access. Uploads
/// what changed. Best effort: failures are logged and retried at a later refresh.
pub fn maintain_all(app: &AppHandle, agent: &Agent) {
    // Read-only until the app is updated: no list changes, as no sync.
    if crate::app_versions::blocked() {
        return;
    }
    for (vault_ref, _) in agent.open_vaults() {
        let Some(vault) = agent.shared_vault(&vault_ref.id) else {
            continue;
        };
        let Some(info) = vault.shared_info() else {
            continue;
        };
        if info.role != MemberRole::Manage || accounts_to_check(&info).is_empty() {
            continue;
        }
        let due = checked()
            .get_or_insert_with(HashMap::new)
            .get(&vault_ref.id)
            .is_none_or(|at| at.elapsed() >= CHECK_EVERY);
        if !due {
            continue;
        }
        checked()
            .get_or_insert_with(HashMap::new)
            .insert(vault_ref.id.clone(), Instant::now());
        let Ok((vault, config, _)) = open_shared(agent, &vault_ref.id) else {
            continue;
        };
        let dir = directory(app, &config, &vault);
        match vault.pq_maintain(dir) {
            Ok(true) => {
                if let Err(e) = save_and_upload(agent, &vault_ref.id, &config.key) {
                    crate::applog::plog!("teams: upload after the quantum-resistance upgrade of {} failed: {e}", config.key);
                }
            }
            Ok(false) => {}
            Err(e) => crate::applog::plog!("teams: quantum-resistance upgrade of {} failed: {e}", config.key),
        }
    }
}

/// "Upgrade now" on a shared vault's page (a manager): quantum-resistant at once; members on older
/// apps lose access until they update. Uploads, then answers the page's new `pq` status.
#[tauri::command]
pub async fn shared_vault_pq_upgrade(app: AppHandle, vault_id: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (vault, config, _) = open_shared(&agent, &vault_id)?;
        let dir = directory(&app, &config, &vault);
        vault.pq_upgrade_now(dir.clone()).map_err(pass_err)?;
        save_and_upload(&agent, &vault_id, &config.key)?;
        Ok(json!({ "pq": status_json(vault.pq_status(dir), true) }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass_core::{SharedKind, UserKeyset};

    fn home_of(me: &UserKeyset, pinned: &[&UserKeyset]) -> std::sync::Arc<Vault> {
        let kdf = pass_core::KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            ..Default::default()
        };
        let home = Vault::create_with_kdf("demo master", "home", kdf).unwrap();
        home.store_user_keyset(me).unwrap();
        for p in pinned {
            let k = p.public_keys();
            home.pin_contact(k.clone(), pass_core::PERSONAL_SCOPE, &k.fingerprint())
                .unwrap();
        }
        home
    }

    #[test]
    fn only_members_who_are_not_ready_are_looked_up() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let home = home_of(&alice, &[&bob]);
        let vault = Vault::create_shared(&alice, SharedKind::Org, None, "d").unwrap();
        vault
            .add_member(bob.public_keys(), MemberRole::Edit, None, &home)
            .unwrap();
        // A quantum-resistant vault with nobody waiting: nothing to fetch.
        let info = vault.shared_info().unwrap();
        assert!(info.quantum_resistant);
        assert!(accounts_to_check(&info).is_empty());
        let status = status_json(vault.pq_status(Vec::new()), true);
        assert_eq!(status["quantum_resistant"], true);
        assert_eq!(status["behind"], json!([]));
    }

    /// Keys as a Passyble before 0.2 published them: no X-Wing key.
    fn published_by_0_1(k: &UserKeyset) -> PublicKeys {
        let mut keys = k.public_keys();
        keys.kem_pub = None;
        keys.sig2 = None;
        keys
    }

    #[test]
    fn a_new_vault_with_someone_on_an_older_passyble_starts_classic_and_names_them() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let victor = UserKeyset::generate("acc_victor").unwrap();
        let old_victor = published_by_0_1(&victor);
        let home = home_of(&alice, &[&bob, &victor]);
        let first = vec![bob.public_keys(), old_victor.clone()];
        let vault = Vault::create_shared_for(&alice, SharedKind::Org, None, "d", first).unwrap();
        vault
            .change_members_pinned(
                vec![
                    pass_core::MemberChange::Add {
                        keys: bob.public_keys(),
                        role: MemberRole::Edit,
                        group: None,
                    },
                    pass_core::MemberChange::Add {
                        keys: old_victor.clone(),
                        role: MemberRole::View,
                        group: None,
                    },
                ],
                &home,
            )
            .unwrap();
        let info = vault.shared_info().unwrap();
        assert!(!info.quantum_resistant);
        // Before the upgrade every other member's keys are looked up.
        assert_eq!(accounts_to_check(&info), ["acc_bob", "acc_victor"]);
        // The page: "acc_victor uses an older Passyble. This vault becomes quantum-resistant when
        // they update", with "Upgrade now".
        let dir = vec![bob.public_keys(), old_victor];
        assert!(!vault.pq_maintain(dir.clone()).unwrap());
        let status = status_json(vault.pq_status(dir), true);
        assert_eq!(status["quantum_resistant"], false);
        assert_eq!(status["behind"], json!(["acc_victor"]));
        assert_eq!(status["can_upgrade"], true);
        // Victor updated: the next check makes it quantum-resistant.
        let dir = vec![bob.public_keys(), victor.public_keys()];
        assert!(vault.pq_maintain(dir.clone()).unwrap());
        let status = status_json(vault.pq_status(dir), true);
        assert_eq!(status["quantum_resistant"], true);
        assert_eq!(status["behind"], json!([]));
        // Everyone on 0.2: quantum-resistant from the start.
        let vault =
            Vault::create_shared_for(&alice, SharedKind::Org, None, "d", vec![bob.public_keys()])
                .unwrap();
        assert!(vault.shared_info().unwrap().quantum_resistant);
    }

    struct NoUi;

    impl pass_agent::Ui for NoUi {
        fn request_unlock(&self) -> bool {
            false
        }
        fn confirm_passkey_create(&self, _rp_id: &str, _user_name: &str) -> pass_agent::Consent {
            pass_agent::Consent::Deny
        }
        fn choose_passkey(&self, _rp_id: &str, _options: &[pass_agent::PasskeyChoice]) -> Option<usize> {
            None
        }
        fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
        fn notify_lock_state(&self, _locked: bool) {}
    }

    #[test]
    fn a_change_gives_signed_keys_first_and_names_who_is_left_without_access() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let victor = UserKeyset::generate("acc_victor").unwrap();
        let home = home_of(&alice, &[&bob, &victor]);
        let config = pass_agent::AgentConfig::new("unused.vault".into(), "d".into(), CHECK_EVERY);
        let agent = Agent::new(config, std::sync::Arc::new(NoUi));
        let vault = Vault::create_shared_for(&alice, SharedKind::Org, None, "d", vec![published_by_0_1(&victor)]).unwrap();
        for (keys, role) in [(bob.public_keys(), MemberRole::Edit), (published_by_0_1(&victor), MemberRole::View)] {
            vault.add_member(keys, role, None, &home).unwrap();
        }
        // A classic vault: nobody can lose access this way, and nothing is fetched.
        let change = ListChange::before(&agent, &vault, || panic!("not needed"));
        vault.set_member_role("acc_bob", MemberRole::View).unwrap();
        assert!(change.after(&agent, &vault, "k").is_empty());

        vault.pq_upgrade_now(vec![bob.public_keys()]).unwrap();
        // Nothing changed: nothing is said.
        let change = ListChange::before(&agent, &vault, Vec::new);
        assert!(change.after(&agent, &vault, "k").is_empty());
        // Victor hasn't published keys the core takes.
        checked().get_or_insert_with(HashMap::new).insert(vault.vault_id(), Instant::now());
        let change = ListChange::before(&agent, &vault, || vec![published_by_0_1(&victor)]);
        vault.set_member_role("acc_bob", MemberRole::Edit).unwrap();
        assert_eq!(change.after(&agent, &vault, "k"), ["acc_victor"]);
        // The next refresh looks again, however short ago the last one did.
        assert!(!checked().as_ref().unwrap().contains_key(&vault.vault_id()));
        // Now he has: he gets access before the change.
        let change = ListChange::before(&agent, &vault, || vec![victor.public_keys()]);
        assert!(without_access(&vault).is_empty());
        vault.rotate_shared_key().unwrap();
        assert!(change.after(&agent, &vault, "k").is_empty());
        assert!(without_access(&vault).is_empty());
    }

    #[test]
    fn the_page_status_hides_names_it_could_not_check() {
        let status = QuantumStatus {
            quantum_resistant: false,
            behind: vec!["acc_bob".into()],
            can_upgrade: true,
            can_grant: false,
        };
        let member = status_json(Some(status.clone()), false);
        assert_eq!(member["behind"], json!([]));
        assert_eq!(member["can_upgrade"], false);
        assert_eq!(member["known"], false);
        let manager = status_json(Some(status), true);
        assert_eq!(manager["behind"], json!(["acc_bob"]));
        assert_eq!(manager["can_upgrade"], true);
        // Waiting members of a quantum-resistant vault are in the list itself: always shown.
        let waiting = status_json(
            Some(QuantumStatus {
                quantum_resistant: true,
                behind: vec!["acc_victor".into()],
                can_upgrade: false,
                can_grant: false,
            }),
            false,
        );
        assert_eq!(waiting["behind"], json!(["acc_victor"]));
        assert_eq!(waiting["known"], true);
        assert_eq!(status_json(None, true), Value::Null);
    }
}
