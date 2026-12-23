//! A shared vault somebody lost access to without its managers doing it: they left the Team or were removed from it, an
//! admin or the directory took them out, or they left the vault with an older Passyble. The signed members list still has
//! them then, and the vault still has the key they know.
//!
//! Every manager of the vault sees that and can put it right with one click ([`shared_vault_new_key`]), which takes
//! exactly the people out whom the dialog named, makes a new key and tells the service. What the service says never does
//! that by itself: it only decides what is shown. Nobody is added here and no role changes.
//!
//! The account service asks for a new key (`needs_rotation`) until it hears of one. A self-hosted server doesn't ask, so
//! there the question comes up while its access list lacks somebody who is in the signed one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use pass_agent::{Agent, LinkedVaultConfig};
use pass_core::{MemberChange, MemberRole, SharedInfo, Vault};
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::account::with_api;
use crate::commands::{blocking, pass_err};
use crate::i18n::tr;
use crate::teams::{self, Backend};
use crate::teams_admin::{self as admin, new_key_made, remember_new_key};
use crate::teams_new_key::NewKey;
use crate::teams_pq::ListChange;
use crate::teams_vaults::{agent_of, backend_of, manages, open_shared};

type Res<T> = Result<T, String>;

/// Who may use a vault this account manages, by the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Access {
    allowed: BTreeSet<String>,
    /// `None`: a self-hosted server, which never asks for a new key.
    asks: Option<bool>,
    /// The Team and the service's id of the vault, to tell it.
    told_as: Option<(String, String)>,
}

impl Access {
    /// From the account service's entry of the vault. `None`: it can't be used. Then nothing is known, which must never
    /// count as "nobody has access"; a list without this account as a manager can't be right either.
    pub(crate) fn of_entry(org: &str, entry: &Value, me: &str) -> Option<Access> {
        let roles = admin::roles_of(entry).ok()?;
        if !admin::may_report(entry) || roles.get(me) != Some(&MemberRole::Manage) {
            return None;
        }
        Some(Access {
            allowed: roles.into_keys().collect(),
            asks: Some(admin::needs_new_key(entry)),
            told_as: Some((org.to_string(), admin::service_id(entry).ok()?)),
        })
    }

    /// From a self-hosted server's access list (`members`; the owner isn't among them).
    pub(crate) fn of_server(answer: &Value, me: &str) -> Option<Access> {
        let owner = answer.get("owner")?.as_str()?;
        let mut allowed = BTreeSet::from([owner.to_string()]);
        let mut manager = owner == me;
        for m in answer.get("members")?.as_array()? {
            let user = m.get("user")?.as_str()?;
            manager |= user == me && m.get("role").and_then(Value::as_str) == Some("manage");
            allowed.insert(user.to_string());
        }
        manager.then_some(Access { allowed, asks: None, told_as: None })
    }

    pub(crate) fn allows(&self, account: &str) -> bool {
        self.allowed.contains(account)
    }
}

/// Whether the vault needs a new key, and the people in its list who go with it: those the service gives no access.
/// `made`: the key made here that the service wasn't told about. With everybody gone who has to go, only that is left,
/// and nobody is asked again for it ([`look`]).
pub(crate) fn due(info: &SharedInfo, access: &Access, made: Option<u64>) -> Option<Vec<String>> {
    if info.role != MemberRole::Manage || info.old_copy || !access.allows(&info.account) {
        return None;
    }
    let out: Vec<String> =
        info.members.iter().map(|m| m.account.clone()).filter(|a| !access.allows(a)).collect();
    if !access.asks.unwrap_or(!out.is_empty()) || (out.is_empty() && made.is_some_and(|m| info.key_epoch >= m)) {
        return None;
    }
    Some(out)
}

/// The click. `named`: the people the dialog said will be taken out. `Some`: others would go too by now, so nothing
/// happened and the person has to be asked again.
pub(crate) fn make(k: &NewKey<'_>, access: &Access, named: &[String]) -> Res<Option<Vec<String>>> {
    let vault = k.agent.shared_vault(k.vault_id).ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    let info = vault.shared_info().ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    let Some(out) = due(&info, access, (k.made)()) else {
        // Another manager was here meanwhile, or only the service has to hear of it.
        return k.tell().map(|_| None);
    };
    if out.iter().any(|a| !named.contains(a)) {
        return Ok(Some(out));
    }
    let removed = !out.is_empty();
    if removed {
        let changes = out.into_iter().map(|account| MemberChange::Remove { account }).collect();
        vault.change_members(changes).map_err(pass_err)?;
        // Kept whatever happens to the upload.
        k.agent.save_shared(k.vault_id).map_err(pass_err)?;
    }
    k.finish(removed).map(|()| None)
}

/// What the services said at the last refresh, by vault id.
static KNOWN: Mutex<BTreeMap<String, Access>> = Mutex::new(BTreeMap::new());

fn known() -> MutexGuard<'static, BTreeMap<String, Access>> {
    KNOWN.lock().unwrap_or_else(|p| p.into_inner())
}

fn org_of(config: &LinkedVaultConfig, info: &SharedInfo) -> Option<String> {
    config.org.clone().or_else(|| info.org.clone())
}

/// Asks the vault's own service. `Err`: no answer, or none that can be used.
fn ask(app: &AppHandle, config: &LinkedVaultConfig, info: &SharedInfo) -> Res<Access> {
    let unusable = || tr!("errors.teams_unexpected_answer");
    match backend_of(app, config).ok_or_else(|| tr!("errors.teams_sign_in_first"))? {
        b @ Backend::Server { .. } => {
            let answer = b.api().members(&config.key).map_err(|e| e.message())?;
            Access::of_server(&answer, &info.account).ok_or_else(unusable)
        }
        Backend::Cloud { .. } => {
            let org = org_of(config, info).ok_or_else(unusable)?;
            let entries = admin::registry(app, &org)?;
            let entry = entry_of(&entries, info).ok_or_else(unusable)?;
            Access::of_entry(&org, entry, &info.account).ok_or_else(unusable)
        }
    }
}

fn entry_of<'a>(entries: &'a [Value], info: &SharedInfo) -> Option<&'a Value> {
    entries.iter().find(|e| e.get("vault_id").and_then(Value::as_str) == Some(info.vault_id.as_str()))
}

fn with_new_key<T>(app: &AppHandle, agent: &Agent, (vault_id, key): (&str, &str), access: &Access, f: impl FnOnce(&NewKey<'_>) -> T) -> T {
    f(&NewKey {
        agent,
        vault_id,
        key,
        allowed: &|account| access.allows(account),
        made: &|| new_key_made(app, vault_id),
        remember: &|made| remember_new_key(app, vault_id, made),
        report: &|| match &access.told_as {
            Some((org, id)) => with_api(app, |api, _| api.rotated(org, id)).map(|_| ()),
            None => Ok(()),
        },
    })
}

/// After a refresh synced the shared vaults: reads who has access to the ones this account manages. The one thing it
/// does is telling a service about a key that was made here before and that it couldn't be told about then.
pub fn look(app: &AppHandle, agent: &Agent) {
    if crate::app_versions::blocked() || agent.is_locked() {
        return;
    }
    let mut entries: BTreeMap<String, Option<Vec<Value>>> = BTreeMap::new();
    let mut now = BTreeMap::new();
    for config in agent.linked_configs() {
        let status = agent.linked_status().into_iter().find(|s| s.key == config.key);
        let Some(vault) = status.and_then(|s| agent.shared_vault(&s.vault?.id)) else {
            continue;
        };
        let Some(info) = vault.shared_info().filter(|i| manages(&config, i)) else {
            continue;
        };
        let answered = match backend_of(app, &config) {
            Some(Backend::Cloud { .. }) => org_of(&config, &info).and_then(|org| {
                // One question for all vaults of a Team.
                let all = entries.entry(org.clone()).or_insert_with(|| admin::registry(app, &org).ok());
                all.as_ref().map(|all| entry_of(all, &info).and_then(|e| Access::of_entry(&org, e, &info.account)))
            }),
            Some(b @ Backend::Server { .. }) => {
                b.api().members(&config.key).ok().map(|answer| Access::of_server(&answer, &info.account))
            }
            None => None,
        };
        let id = info.vault_id.clone();
        let Some(answer) = answered else {
            // No answer: what it said last still counts.
            if let Some(before) = known().get(&id).cloned() {
                now.insert(id, before);
            }
            continue;
        };
        let Some(mut access) = answer else {
            continue;
        };
        if access.asks == Some(false) {
            let _ = remember_new_key(app, &id, None);
        } else {
            match with_new_key(app, agent, (&id, &config.key), &access, |k| k.tell()) {
                Ok(true) => access.asks = access.asks.map(|_| false),
                Ok(false) => {}
                Err(e) => crate::applog::plog!("teams: the service wasn't told about a new key: {e}"),
            }
        }
        now.insert(id, access);
    }
    *known() = now;
}

/// This device replaced the key after a manager left by themselves: the one the service waits for.
pub fn made_after_leave(app: &AppHandle, agent: &Agent, vault_id: &str) {
    if let Some(info) = agent.shared_vault(vault_id).and_then(|v| v.shared_info()) {
        let _ = remember_new_key(app, vault_id, Some(info.key_epoch));
    }
}

/// [`due`] by what the service said last, for a vault as it is now. `None` as well where this account can't change it.
pub fn needed(app: &AppHandle, config: &LinkedVaultConfig, info: &SharedInfo) -> Option<Vec<String>> {
    if !manages(config, info) {
        return None;
    }
    let access = known().get(&info.vault_id).cloned()?;
    due(info, &access, new_key_made(app, &info.vault_id))
}

/// `shared_vault_info().new_key`: `{ gone: [{ account, name }] }`, the people a new key takes out of the list, or null.
/// The service is asked again where it wanted one at the last refresh, so that nobody is named who has access by now.
pub fn page_json(app: &AppHandle, vault: &Vault, config: &LinkedVaultConfig) -> Value {
    let Some(info) = vault.shared_info() else {
        return Value::Null;
    };
    if needed(app, config, &info).is_some() {
        if let Ok(access) = ask(app, config, &info) {
            known().insert(info.vault_id.clone(), access);
        }
    }
    needed(app, config, &info).map_or(Value::Null, |gone| json!({ "gone": named(app, &gone) }))
}

fn named(app: &AppHandle, accounts: &[String]) -> Vec<Value> {
    let name = |a: &String| crate::teams_handover::known_name(app, a);
    accounts.iter().map(|a| json!({ "account": a, "name": name(a) })).collect()
}

/// "New key" on a shared vault's page. `gone`: the accounts the dialog named. Answers `{ ask: [{ account, name }] }`
/// without having done anything when others would be taken out too, else `{ no_access }`.
#[tauri::command]
pub async fn shared_vault_new_key(app: AppHandle, vault_id: String, gone: Vec<String>) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (_, config, _) = open_shared(&agent, &vault_id)?;
        let _still = crate::teams_handover::hold();
        // On top of what the others did meanwhile. Offline nothing changes.
        agent.sync_shared(&config.key).map_err(pass_err)?;
        let (vault, config, vault_ref) = open_shared(&agent, &vault_id)?;
        let info = vault.shared_info().ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        if !manages(&config, &info) {
            return Err(tr!("admin.new_key_nothing"));
        }
        if let Some(org) = org_of(&config, &info) {
            admin::vaults_changeable(&app, &org)?;
        }
        let access = ask(&app, &config, &info)?;
        known().insert(vault_id.clone(), access.clone());
        let change = ListChange::start(&app, &agent, &vault, &config.key);
        let done = with_new_key(&app, &agent, (&vault_id, &config.key), &access, |k| make(k, &access, &gone));
        let no_access = admin::left_without(&agent, &vault, &config.key, change);
        if matches!(done, Ok(None)) {
            // It was told, so it doesn't ask any more.
            if let Some(a) = known().get_mut(&vault_id) {
                a.asks = a.asks.map(|_| false);
            }
        }
        // A handover may have waited for this.
        crate::teams_handover::keep_soon(&app);
        teams::emit_changed(&app);
        Ok(match done? {
            Some(ask) => json!({ "ask": named(&app, &ask) }),
            None => json!({ "vault": vault_ref.name, "no_access": no_access.map(|n| n.accounts).unwrap_or_default() }),
        })
    })
    .await
}

#[cfg(test)]
#[path = "teams_key_due_tests.rs"]
mod tests;
