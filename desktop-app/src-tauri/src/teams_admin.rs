//! Teams and Family: the admin and family manager commands.
//!
//! The account service keeps who is in the organisation, the departments and who may open which
//! shared vault; the app does the cryptography it can't. Only people whose keys are pinned in this
//! user's home vault (`contact_pins.rs`) are added or re-keyed in shared vaults
//! (`Vault::change_members_pinned`, signed by this manager); the service's "confirmed" flag counts for
//! nothing, and everyone else comes back as `needs_compare`. Removing someone rotates the key of every
//! vault they could open. While the Team requires a second password this PC doesn't have yet, nothing
//! that changes members or access runs here (`password_mode.rs`).

use std::collections::BTreeMap;
use std::sync::Arc;

use pass_agent::Agent;
use pass_core::{MemberChange, MemberRole, PublicKeys, SharedKind, Vault};
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::account::with_api;
use crate::commands::{app_state, blocking, pass_err};
use crate::contact_pins::{self, ToCompare};
use crate::i18n::tr;
use crate::teams;
use crate::teams_new_key::NewKey;
use crate::teams_pq::{ListChange, NoAccess};
use crate::teams_vaults::{key_of_path, parse_role, save_and_upload, shared_path};

type Res<T> = Result<T, String>;

fn agent_of(app: &AppHandle) -> Res<Arc<Agent>> {
    let agent = app_state(app).require_agent()?;
    if agent.is_locked() {
        return Err(tr!("errors.teams_unlock_first"));
    }
    Ok(agent)
}

fn is_admin(app: &AppHandle, org: &str) -> Res<teams::CachedOrg> {
    let cached = teams::cached_org(app, org).ok_or_else(|| tr!("errors.teams_not_in_org"))?;
    if cached.role != "owner" && cached.role != "admin" {
        return Err(tr!("errors.teams_not_admin"));
    }
    Ok(cached)
}

pub(crate) fn vaults_changeable(app: &AppHandle, org: &str) -> Res<()> {
    match crate::password_mode::rule(app).read_only_refusal(Some(org)) {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

fn rank(role: MemberRole) -> u8 {
    match role {
        MemberRole::Manage => 4,
        MemberRole::Edit => 3,
        MemberRole::View => 2,
        MemberRole::Fill => 1,
    }
}

fn role_of(v: &Value) -> Option<MemberRole> {
    parse_role(v.get("role")?.as_str()?).ok()
}

/// The role `account` (in `departments`) gets from a vault's `access` grants: the highest of the
/// grants naming the account, one of its departments, or everyone.
pub fn effective_role(
    account: &str,
    departments: &[String],
    access: &[Value],
) -> Option<MemberRole> {
    access
        .iter()
        .filter(|g| {
            g.get("account").and_then(Value::as_str) == Some(account)
                || g.get("department")
                    .and_then(Value::as_str)
                    .is_some_and(|d| departments.iter().any(|x| x == d))
                || g.get("everyone").and_then(Value::as_bool) == Some(true)
        })
        .filter_map(role_of)
        .max_by_key(|r| rank(*r))
}

pub fn departments_of(members: &Value, account: &str) -> Vec<String> {
    members
        .get("members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|m| m.get("account_id").and_then(Value::as_str) == Some(account))
        .and_then(|m| m.get("departments"))
        .and_then(Value::as_array)
        .map(|d| {
            d.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .or_else(|| x.get("id").and_then(Value::as_str).map(str::to_string))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The changes that bring `account` in a vault's members list in line with `role` and `keys`:
/// added, its role set, its keys replaced (a rotation), or removed (no role: a rotation).
pub fn changes_for(
    info: &pass_core::SharedInfo,
    keys: Option<&PublicKeys>,
    account: &str,
    role: Option<MemberRole>,
) -> Vec<MemberChange> {
    let current = info.members.iter().find(|m| m.account == account);
    // A quantum-resistant vault takes new keys only with an X-Wing key: someone still on an
    // older Passyble is added (or re-keyed) once they update and publish one.
    let keys = keys.filter(|k| !info.quantum_resistant || pass_core::public_keys_has_kem((*k).clone()));
    match (current, role, keys) {
        (None, Some(role), Some(keys)) => vec![MemberChange::Add {
            keys: keys.clone(),
            role,
            group: None,
        }],
        (Some(m), Some(role), keys) => {
            let mut out = Vec::new();
            if let Some(keys) = keys {
                let fingerprint = pass_core::public_keys_fingerprint(keys.clone());
                if fingerprint != m.fingerprint {
                    out.push(MemberChange::ReplaceKeys { keys: keys.clone() });
                }
            }
            if m.role != role {
                out.push(MemberChange::SetRole {
                    account: account.to_string(),
                    role,
                });
            }
            out
        }
        (Some(_), None, _) if account != info.account => vec![MemberChange::Remove {
            account: account.to_string(),
        }],
        _ => Vec::new(),
    }
}

/// The registered shared vaults of `org` this user can see.
pub(crate) fn registry(app: &AppHandle, org: &str) -> Res<Vec<Value>> {
    with_api(app, |api, _| api.vaults(org))
}

fn entry_of<'a>(vaults: &'a [Value], vault_id: &str) -> Res<&'a Value> {
    vaults
        .iter()
        .find(|v| v.get("vault_id").and_then(Value::as_str) == Some(vault_id))
        .ok_or_else(|| tr!("errors.teams_vault_gone"))
}

/// The service's own id (`shv_...`) of an entry: its routes find a vault by it, not by `vault_id`.
pub(crate) fn service_id(entry: &Value) -> Res<String> {
    entry
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| tr!("errors.teams_unexpected_answer"))
}

/// The service's id of the open vault `vault_id` of `org`.
pub(crate) fn service_vault_id(app: &AppHandle, org: &str, vault_id: &str) -> Res<String> {
    service_id(entry_of(&registry(app, org)?, vault_id)?)
}

/// Everyone who may open the vault, with their role, as the service works it out from the grants,
/// the departments and who is a member. An error when the access list or the people are missing or
/// unreadable: that must never count as "nobody has access".
pub(crate) fn roles_of(entry: &Value) -> Res<BTreeMap<String, MemberRole>> {
    let unreadable = || tr!("errors.teams_unexpected_answer");
    entry
        .get("access")
        .and_then(Value::as_array)
        .ok_or_else(unreadable)?;
    entry
        .get("people")
        .and_then(Value::as_array)
        .ok_or_else(unreadable)?
        .iter()
        .map(|p| {
            let account = p.get("account_id").and_then(Value::as_str)?;
            Some((account.to_string(), role_of(p)?))
        })
        .collect::<Option<_>>()
        .ok_or_else(unreadable)
}

fn access_of(entry: &Value) -> &[Value] {
    entry
        .get("access")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The service says outright that this user doesn't manage the vault (it then sends no access list).
fn managed_by_others(entry: &Value) -> bool {
    let role = entry.get("role").and_then(Value::as_str);
    role.is_some_and(|r| r != "manage")
        && entry.get("access").is_none_or(Value::is_null)
        && entry.get("grants").is_none_or(Value::is_null)
}

/// The changes that bring `accounts` in a vault's members list in line with its registry entry.
fn wanted_changes(
    info: &pass_core::SharedInfo,
    entry: &Value,
    accounts: &[(String, Option<PublicKeys>)],
) -> Res<Vec<MemberChange>> {
    let roles = roles_of(entry)?;
    Ok(accounts
        .iter()
        .flat_map(|(account, keys)| {
            changes_for(info, keys.as_ref(), account, roles.get(account).copied())
        })
        .collect())
}

/// The service asks for a new key for this vault: someone lost access since the last one it was told about.
pub(crate) fn needs_new_key(entry: &Value) -> bool {
    entry.get("needs_rotation").and_then(Value::as_bool) == Some(true)
}

/// Whether this account may tell the service about the vault's new key: only a manager of the vault. An admin who isn't
/// one leaves that to them.
pub(crate) fn may_report(entry: &Value) -> bool {
    entry.get("role").and_then(Value::as_str) == Some("manage")
}

pub(crate) fn new_key_made(app: &AppHandle, vault_id: &str) -> Option<u64> {
    let teams = app_state(app).settings().teams?;
    teams.new_keys.get(vault_id).copied()
}

pub(crate) fn remember_new_key(app: &AppHandle, vault_id: &str, made: Option<u64>) -> Res<()> {
    if new_key_made(app, vault_id) == made {
        return Ok(());
    }
    app_state(app).update_settings(|s| {
        let keys = &mut s.teams.get_or_insert_with(Default::default).new_keys;
        match made {
            Some(key) => keys.insert(vault_id.to_string(), key),
            None => keys.remove(vault_id),
        };
        Ok(())
    })
}

/// Brings a vault whose people lost access to its new key: whatever of making, uploading and reporting it is missing
/// ([`NewKey::finish`]). `gone`: people out of the vault whom `entry`, read before that, may still list.
fn finish_new_key(
    app: &AppHandle,
    agent: &Agent,
    org: &str,
    entry: &Value,
    (vault_id, key): (&str, &str),
    gone: &[String],
    just_made: bool,
) -> Res<()> {
    let id = service_id(entry)?;
    let roles = roles_of(entry)?;
    NewKey {
        agent,
        vault_id,
        key,
        allowed: &|account| roles.contains_key(account) && !gone.iter().any(|g| g == account),
        made: &|| new_key_made(app, vault_id),
        remember: &|made| remember_new_key(app, vault_id, made),
        report: &|| with_api(app, |api, _| api.rotated(org, &id)).map(|_| ()),
    }
    .finish(just_made)
}

/// What is left to do for a vault besides its member changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    Nothing,
    /// Changes made here before never reached the server.
    Upload,
    /// The service still waits for its new key ([`finish_new_key`]).
    NewKey,
}

fn left_for(entry: &Value, unsent: bool) -> Left {
    if needs_new_key(entry) && may_report(entry) {
        Left::NewKey
    } else if unsent {
        Left::Upload
    } else {
        Left::Nothing
    }
}

struct Planned {
    vault: Arc<Vault>,
    vault_id: String,
    entry: Value,
    key: String,
    changes: Vec<MemberChange>,
    left: Left,
}

/// What [`apply_access`] will do, read and checked for every vault before the first one changes. With `only_vault`
/// also what an earlier try left unfinished there.
/// With no `accounts` it only checks that the service's answer can be used.
fn plan_access(
    app: &AppHandle,
    agent: &Agent,
    home: &Vault,
    org: &str,
    accounts: &[(String, Option<PublicKeys>)],
    only_vault: Option<&str>,
) -> Res<(Vec<Planned>, Vec<ToCompare>)> {
    let mut plan = Vec::new();
    let mut to_compare = Vec::new();
    for entry in registry(app, org)? {
        let Some(vault_id) = entry.get("vault_id").and_then(Value::as_str) else {
            continue;
        };
        if only_vault.is_some_and(|v| v != vault_id) {
            continue;
        }
        let Some(vault) = agent.shared_vault(vault_id) else {
            continue;
        };
        let Some(info) = vault.shared_info() else {
            continue;
        };
        if info.role != MemberRole::Manage || managed_by_others(&entry) {
            continue;
        }
        let changes = wanted_changes(&info, &entry, accounts)?;
        let (changes, left_out) = contact_pins::split_pinned(home, &info, changes);
        contact_pins::merge(&mut to_compare, left_out);
        if !needs_new_key(&entry) {
            remember_new_key(app, vault_id, None)?;
        }
        let left = match only_vault {
            Some(_) => left_for(&entry, vault.sync_pending()),
            None => Left::Nothing,
        };
        if changes.is_empty() && left == Left::Nothing {
            continue;
        }
        plan.push(Planned {
            vault_id: vault_id.to_string(),
            key: linked_key(agent, vault_id)?,
            vault,
            changes,
            left,
            entry: entry.clone(),
        });
    }
    Ok((plan, to_compare))
}

fn linked_key(agent: &Agent, vault_id: &str) -> Res<String> {
    agent
        .linked_status()
        .into_iter()
        .find(|s| s.vault.as_ref().is_some_and(|r| r.id == vault_id))
        .map(|s| s.key)
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))
}

/// Applies the registry's access of every open vault of `org` this user manages to `accounts`: role
/// changes and removals, and the adds and key replacements whose keys are pinned in the home vault
/// ([`contact_pins::split_pinned`]). Saves and uploads each changed vault. Returns the number of vaults
/// changed and the people left out until this user compared their keys. Nothing changes when the
/// service's answer can't be read; a vault that fails doesn't stop the others, and running it again for
/// that vault (`only_vault`) does what is left: a new key not made, not uploaded or not reported, or an upload.
fn apply_access(
    app: &AppHandle,
    agent: &Agent,
    org: &str,
    accounts: &[(String, Option<PublicKeys>)],
    only_vault: Option<&str>,
) -> Res<Applied> {
    let home = agent
        .peek_vault()
        .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
    let (plan, to_compare) = plan_access(app, agent, &home, org, accounts, only_vault)?;
    let mut changed = 0;
    let mut failed = None;
    let mut no_access = Vec::new();
    for p in plan {
        let (vault, key) = (p.vault.clone(), p.key.clone());
        let change = ListChange::start(app, agent, &vault, &key);
        match apply_planned(app, agent, org, &home, p) {
            Ok(()) => changed += 1,
            Err(e) => failed = failed.or(Some(e)),
        }
        no_access.extend(left_without(agent, &vault, &key, change));
    }
    crate::teams_handover::keep_soon(app);
    match failed {
        Some(e) => Err(e),
        None => Ok(Applied { changed, to_compare, no_access }),
    }
}

/// What [`apply_access`] did.
struct Applied {
    changed: usize,
    to_compare: Vec<ToCompare>,
    no_access: Vec<NoAccess>,
}

/// Who can't open the vault since `change`; also kept as a notice on the Teams page.
pub(crate) fn left_without(agent: &Agent, vault: &Vault, key: &str, change: ListChange) -> Option<NoAccess> {
    let accounts = change.after(agent, vault, key);
    if accounts.is_empty() {
        return None;
    }
    let vault_id = vault.vault_id();
    let name = agent.open_vaults().into_iter().find(|(r, _)| r.id == vault_id).map(|(r, _)| r.name);
    let n = NoAccess { vault: name.unwrap_or_default(), vault_id, accounts };
    teams::note_no_access(&n);
    Some(n)
}

fn apply_planned(app: &AppHandle, agent: &Agent, org: &str, home: &Vault, p: Planned) -> Res<()> {
    let removes = p
        .changes
        .iter()
        .any(|c| matches!(c, MemberChange::Remove { .. }));
    let new_key = removes
        || p.changes
            .iter()
            .any(|c| matches!(c, MemberChange::ReplaceKeys { .. }));
    if !p.changes.is_empty() {
        p.vault
            .change_members_pinned(p.changes, home)
            .map_err(pass_err)?;
        // Kept whatever happens to the upload.
        agent.save_shared(&p.vault_id).map_err(pass_err)?;
    }
    if p.left == Left::NewKey || (removes && may_report(&p.entry)) {
        let vault = (p.vault_id.as_str(), p.key.as_str());
        finish_new_key(app, agent, org, &p.entry, vault, &[], new_key)
    } else {
        save_and_upload(agent, &p.vault_id, &p.key)
    }
}

/// Stops before anything changes when the service's vault list can't be read.
fn check_registry(app: &AppHandle, agent: &Agent, org: &str) -> Res<()> {
    let home = agent
        .peek_vault()
        .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
    plan_access(app, agent, &home, org, &[], None).map(|_| ())
}

fn verified_keys(app: &AppHandle, org: &str, account: &str, fingerprint: &str) -> Res<PublicKeys> {
    let stored = with_api(app, |api, _| api.keys_of(org, account))?;
    stored
        .keys
        .verify()
        .map_err(|_| tr!("errors.teams_bad_keys"))?;
    if stored.keys.account != account {
        return Err(tr!("errors.teams_bad_keys"));
    }
    let norm = |f: &str| -> String {
        f.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect()
    };
    let actual = pass_core::public_keys_fingerprint(stored.keys.clone());
    if norm(&actual) != norm(fingerprint) {
        return Err(tr!("errors.teams_fingerprint_mismatch"));
    }
    Ok(crate::known_keys::strongest(stored.keys))
}

#[tauri::command]
pub async fn org_overview(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        let cached = teams::cached_org(&app, &org).ok_or_else(|| tr!("errors.teams_not_in_org"))?;
        let mut overview = with_api(&app, |api, _| api.overview(&org))?;
        overview["org"] = json!({
            "id": cached.id, "kind": cached.kind, "name": cached.name, "role": cached.role,
        });
        let agent = app_state(&app).agent();
        overview["at_risk"] = json!(agent.map(|a| crate::teams_pq::at_risk(&a, &org)).unwrap_or_default());
        Ok(overview)
    })
    .await
}

/// The service's members list with `pin` (`pinned`, `not_verified`, `changed`) and `pinned_fingerprint`
/// for each member, so the window offers to compare where the service's "confirmed" isn't enough.
#[tauri::command]
pub async fn org_members(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        let mut answer = with_api(&app, |api, _| api.members(&org))?;
        if let Some(home) = app_state(&app).agent().and_then(|a| a.peek_vault()) {
            mark_pins(&home, &mut answer);
            crate::teams_handover::learn_names(&app, &answer);
        }
        Ok(answer)
    })
    .await
}

fn mark_pins(home: &Vault, answer: &mut Value) {
    let Some(members) = answer.get_mut("members").and_then(Value::as_array_mut) else {
        return;
    };
    for m in members {
        let account = m.get("account_id").and_then(Value::as_str).map(str::to_string);
        let fingerprint = m
            .pointer("/keys/fingerprint")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let (Some(account), Some(fingerprint)) = (account, fingerprint) {
            let (pin, pinned) = contact_pins::member_pin(home, &account, &fingerprint);
            m["pin"] = json!(pin);
            if let Some(pinned) = pinned {
                m["pinned_fingerprint"] = json!(pinned);
            }
        }
    }
}

#[tauri::command]
pub async fn org_invite(
    app: AppHandle,
    org: String,
    email: String,
    role: String,
    departments: Vec<String>,
) -> Res<Value> {
    blocking(move || {
        let cached = is_admin(&app, &org)?;
        let email = email.trim().to_string();
        if !email.contains('@') || email.len() > 254 {
            return Err(tr!("errors.teams_bad_email"));
        }
        if role != "member" && role != "admin" {
            return Err(tr!("errors.teams_bad_role"));
        }
        let team = cached.kind == "team";
        // The service reads departments by name.
        let names = if departments.is_empty() {
            Vec::new()
        } else {
            department_names(&with_api(&app, |api, _| api.departments(&org))?, &departments)?
        };
        let answer = with_api(&app, |api, _| {
            api.invite(&org, &email, &role, &names, team)
        })?;
        match not_invited(&answer) {
            Some(reason) => Err(reason),
            None => Ok(answer),
        }
    })
    .await
}

fn department_names(departments: &Value, ids: &[String]) -> Res<Vec<String>> {
    let text = |d: &Value, name: &str| d.get(name).and_then(Value::as_str).map(str::to_string);
    ids.iter()
        .map(|id| {
            departments
                .as_array()
                .into_iter()
                .flatten()
                .find(|d| text(d, "id").as_ref() == Some(id))
                .and_then(|d| text(d, "name"))
                .ok_or_else(|| tr!("errors.teams_unexpected_answer"))
        })
        .collect()
}

/// Why an invitation sent as a one-line file wasn't: the service answers `invited: 0` and says why in the
/// row, not with an error.
fn not_invited(answer: &Value) -> Option<String> {
    if answer.get("invited").and_then(Value::as_u64) != Some(0) {
        return None;
    }
    let state = answer.pointer("/preview/rows/0/state").and_then(Value::as_str);
    Some(match state {
        Some("exists") => tr!("admin.csv_state_exists"),
        Some("invited") => tr!("admin.csv_state_invited"),
        Some("invalid_email") => tr!("errors.teams_bad_email"),
        Some("unknown_department") => tr!("admin.csv_state_no_department"),
        other => crate::errors::logged(
            tr!("errors.our_service_refused"),
            "teams: not invited",
            other.unwrap_or("no reason"),
        ),
    })
}

#[tauri::command]
pub async fn org_invite_csv(app: AppHandle, org: String, csv: String, dry_run: bool) -> Res<Value> {
    blocking(move || {
        is_admin(&app, &org)?;
        if csv.len() > 48 * 1024 {
            return Err(tr!("errors.teams_csv_too_large"));
        }
        with_api(&app, |api, _| api.bulk_invite(&org, &csv, dry_run))
    })
    .await
}

#[tauri::command]
pub async fn org_invite_resend(app: AppHandle, org: String, invite_id: String) -> Res<Value> {
    blocking(move || {
        with_api(&app, |api, _| api.resend_invite(&org, &invite_id)).map(|_| json!({}))
    })
    .await
}

#[tauri::command]
pub async fn org_invite_cancel(app: AppHandle, org: String, invite_id: String) -> Res<Value> {
    blocking(move || {
        with_api(&app, |api, _| api.cancel_invite(&org, &invite_id)).map(|_| json!({}))
    })
    .await
}

/// Confirms a person's keys after the admin compared the fingerprint: they are pinned in this user's
/// home vault, the service records it, and the person is added (or updated) in every shared vault of
/// the organisation they should be in and this user manages. `{ vaults_updated, needs_compare, no_access }`;
/// `no_access` here and in the other answers: the members a change left without access ([`NoAccess`]).
#[tauri::command]
pub async fn org_confirm(
    app: AppHandle,
    org: String,
    account_id: String,
    fingerprint: String,
) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        check_registry(&app, &agent, &org)?;
        let keys = verified_keys(&app, &org, &account_id, &fingerprint)?;
        let home = agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        home.pin_contact(keys.clone(), pass_core::PERSONAL_SCOPE, &fingerprint)
            .map_err(pass_err)?;
        agent.save().map_err(pass_err)?;
        let actual = pass_core::public_keys_fingerprint(keys.clone());
        with_api(&app, |api, _| api.confirm(&org, &account_id, &actual))?;
        let done = apply_access(
            &app,
            &agent,
            &org,
            &[(account_id.clone(), Some(keys))],
            None,
        )?;
        teams::emit_changed(&app);
        Ok(json!({ "vaults_updated": done.changed, "needs_compare": done.to_compare, "no_access": done.no_access }))
    })
    .await
}

/// `member`: the `member_id` of `org_members` (the service looks members up by it, not by account).
#[tauri::command]
pub async fn org_set_role(
    app: AppHandle,
    org: String,
    member: String,
    role: String,
) -> Res<Value> {
    blocking(move || {
        is_admin(&app, &org)?;
        if !matches!(role.as_str(), "member" | "admin") {
            return Err(tr!("errors.teams_bad_role"));
        }
        with_api(&app, |api, _| api.set_role(&org, &member, &role)).map(|_| json!({}))
    })
    .await
}

/// Removes someone from the organisation (to a successor if given): every shared vault they could
/// open and this user manages gets a new key, and those vaults' logins are listed so their passwords
/// can be changed. `member`: the `member_id` of `org_members`; `account_id`: the same person's account.
#[tauri::command]
pub async fn org_offboard(
    app: AppHandle,
    org: String,
    member: String,
    account_id: String,
    transfer_to: Option<String>,
    accept_unmanaged: Option<bool>,
) -> Res<Value> {
    blocking(move || {
        let cached = is_admin(&app, &org)?;
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        let vaults = registry(&app, &org)?;
        let answer = with_api(&app, |api, _| {
            api.offboard(&org, &member, transfer_to.as_deref(), accept_unmanaged == Some(true))
        })?;
        // From here the person is out at the service and this can't be run again: one vault that
        // fails must neither stop the others nor go unseen.
        let mut done = Vec::new();
        let mut failed = Vec::new();
        let mut rotated = Vec::new();
        let mut change_passwords = Vec::new();
        let mut no_access = Vec::new();
        for (vault_ref, vault) in agent.open_vaults() {
            let Some(info) = vault.shared_info() else {
                continue;
            };
            if info.org.as_deref() != Some(org.as_str()) {
                continue;
            }
            let entry = entry_of(&vaults, &vault_ref.id).ok();
            let listed = info.members.iter().any(|m| m.account == account_id);
            if !listed && !entry.is_some_and(|e| wants_rotation(&answer, e)) {
                continue;
            }
            // Someone who never got the vault's key saw nothing in it.
            for item in vault.summaries().into_iter().filter(|_| listed) {
                if item.trashed_at.is_none() && item.kind == pass_core::ItemKind::Login {
                    change_passwords.push(json!({
                        "vault": vault_ref.name, "vault_id": vault_ref.id, "item_id": item.id,
                        "title": item.title, "username": item.username,
                    }));
                }
            }
            if info.role != MemberRole::Manage {
                continue;
            }
            let result = linked_key(&agent, &vault_ref.id).and_then(|key| {
                let change = ListChange::start(&app, &agent, &vault, &key);
                let done = (|| {
                    let out = out_of_list(&info.members.iter().map(|m| m.account.as_str()).collect::<Vec<_>>(), &info.account, &account_id, entry);
                    for account in &out {
                        vault.remove_member(account).map_err(pass_err)?;
                    }
                    if !out.is_empty() {
                        agent.save_shared(&vault_ref.id).map_err(pass_err)?;
                    }
                    match entry.filter(|e| may_report(e)) {
                        Some(e) => {
                            let gone = [account_id.clone()];
                            let vault = (vault_ref.id.as_str(), key.as_str());
                            finish_new_key(&app, &agent, &org, e, vault, &gone, !out.is_empty())
                        }
                        None => {
                            if out.is_empty() {
                                vault.rotate_shared_key().map_err(pass_err)?;
                            }
                            save_and_upload(&agent, &vault_ref.id, &key)
                        }
                    }
                })();
                no_access.extend(left_without(&agent, &vault, &key, change));
                done
            });
            match result {
                Ok(()) => rotated.push(vault_ref.name.clone()),
                Err(e) => failed.push(not_applied(&vault_ref.id, &vault_ref.name, &e)),
            }
            done.push(vault_ref.id.clone());
        }
        let mut needs_compare = Vec::new();
        if let Some(to) = transfer_to.filter(|t| !t.trim().is_empty()) {
            let keys = service_keys(&app, &org, &to);
            match apply_access(&app, &agent, &org, &[(to, keys)], None) {
                Ok(done) => {
                    needs_compare = done.to_compare;
                    no_access.extend(done.no_access);
                }
                Err(e) => failed.push(not_applied("", &cached.name, &e)),
            }
        }
        // What only this person managed isn't waiting for another manager: it has a new one, or none.
        let to_owner = labels_of(&answer, "to_owner", &vaults);
        let unmanaged = labels_of(&answer, "unmanaged", &vaults);
        let mut waiting = still_to_rotate(&answer, &vaults, &done);
        waiting.retain(|v| !to_owner.contains(v) && !unmanaged.contains(v));
        teams::emit_changed(&app);
        crate::teams_vaults::refresh_soon(&app);
        Ok(json!({
            "to_owner": to_owner,
            "unmanaged": unmanaged,
            "rotated": rotated,
            "failed": failed,
            "waiting": waiting,
            "needs_compare": needs_compare,
            "no_access": no_access,
            "change_passwords": change_passwords,
            "transfers": answer.get("transfers").cloned().unwrap_or(json!([])),
            "service": answer,
        }))
    })
    .await
}

/// Who leaves the signed list when `account` is taken out of the Team or Family: them, and whoever the service gives no
/// access any more (`entry`), such as somebody who left by themselves a moment ago. The new key must not reach those
/// either, and [`NewKey::finish`] reports none while they are listed. An answer without this manager (`me`) says nothing
/// about the others.
fn out_of_list(listed: &[&str], me: &str, account: &str, entry: Option<&Value>) -> Vec<String> {
    let roles = entry.filter(|e| may_report(e)).and_then(|e| roles_of(e).ok()).filter(|r| r.contains_key(me));
    let out = |a: &str| a == account || roles.as_ref().is_some_and(|r| !r.contains_key(a));
    listed.iter().filter(|a| out(a)).map(|a| a.to_string()).collect()
}

/// A change to a shared vault that didn't go through: `{ vault, vault_id, error }` for the window, and a
/// notice on the Teams page so it is seen after the dialog closed too.
fn not_applied(vault_id: &str, name: &str, error: &str) -> Value {
    teams::cache().notices.push(json!({
        "vault_id": vault_id, "name": name, "reapplied": [], "dropped": [error],
        "rotated_after_leave": false, "summary": format!("{name}: {error}"),
    }));
    json!({ "vault": name, "vault_id": vault_id, "error": error })
}

/// Whether the answer to an offboarding lists the vault among those that need a new key (`rotate`).
fn wants_rotation(answer: &Value, entry: &Value) -> bool {
    let id = entry.get("id").and_then(Value::as_str);
    answer
        .get("rotate")
        .and_then(Value::as_array)
        .is_some_and(|r| r.iter().any(|x| x.is_string() && x.as_str() == id))
}

/// The names of the vaults an offboarding's answer lists by id under `name`.
fn labels_of(answer: &Value, name: &str, vaults: &[Value]) -> Vec<String> {
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let ids = answer.get(name).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    ids.map(|id| {
        let entry = vaults.iter().find(|v| text(v, "id").as_deref() == Some(id));
        entry.and_then(|v| text(v, "label")).unwrap_or_else(|| id.to_string())
    })
    .collect()
}

/// The names of the vaults that need a new key after an offboarding and didn't get one from this
/// device: not open here, or managed by someone else, who still has to.
fn still_to_rotate(answer: &Value, vaults: &[Value], done: &[String]) -> Vec<String> {
    let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
    vaults
        .iter()
        .filter(|v| wants_rotation(answer, v))
        .filter(|v| !text(v, "vault_id").is_some_and(|id| done.contains(&id)))
        .filter_map(|v| text(v, "label"))
        .collect()
}

/// Whether this account can leave the vault alone, checked before it signs itself off the members
/// list: only with access given to it directly and in no other way, and while another manager remains. The service refuses
/// everything else (`bad_state`, `no_manager`), and would do it after the new list is on the server. `overview` is
/// `org_overview`'s answer, whose `departments` are the caller's own; what can't be read there is an error. `signed`: the
/// managers in the signed members list. Only who is one there and at the service can go on managing the vault.
pub(crate) fn may_leave(overview: &Value, vault_id: &str, me: &str, signed: &[&str]) -> Res<()> {
    let vaults = overview.get("vaults").and_then(Value::as_array);
    let entry = entry_of(vaults.map(Vec::as_slice).unwrap_or_default(), vault_id)?;
    let roles = roles_of(entry)?;
    let departments = overview
        .get("departments")
        .and_then(Value::as_array)
        .ok_or_else(|| tr!("errors.teams_unexpected_answer"))?;
    let own = |d: &str| departments.iter().any(|x| x.get("id").and_then(Value::as_str) == Some(d));
    let directly = access_of(entry).iter().any(|g| g.get("account").and_then(Value::as_str) == Some(me));
    let through_others = access_of(entry).iter().any(|g| {
        g.get("everyone").and_then(Value::as_bool) == Some(true)
            || g.get("department").and_then(Value::as_str).is_some_and(own)
    });
    if through_others || !directly || !roles.contains_key(me) {
        return Err(tr!("errors.teams_leave_ask_manager"));
    }
    if !roles.iter().any(|(a, r)| a != me && *r == MemberRole::Manage && signed.contains(&a.as_str())) {
        return Err(tr!("errors.teams_last_manager"));
    }
    Ok(())
}

#[tauri::command]
pub async fn org_departments(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || with_api(&app, |api, _| api.departments(&org))).await
}

#[tauri::command]
pub async fn org_department_create(app: AppHandle, org: String, name: String) -> Res<Value> {
    blocking(move || {
        let name = name.trim().to_string();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(tr!("errors.teams_bad_label"));
        }
        with_api(&app, |api, _| api.create_department(&org, &name))
    })
    .await
}

#[tauri::command]
pub async fn org_department_rename(
    app: AppHandle,
    org: String,
    id: String,
    name: String,
) -> Res<Value> {
    blocking(move || {
        let name = name.trim().to_string();
        if name.is_empty() || name.chars().count() > 80 {
            return Err(tr!("errors.teams_bad_label"));
        }
        with_api(&app, |api, _| api.rename_department(&org, &id, &name))
    })
    .await
}

/// Deletes a department: its people lose what only the department gave them, and those vaults get a
/// new key.
#[tauri::command]
pub async fn org_department_delete(app: AppHandle, org: String, id: String) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        check_registry(&app, &agent, &org)?;
        let people: Vec<(String, Option<PublicKeys>)> =
            people_in(&with_api(&app, |api, _| api.departments(&org))?, &id)
                .into_iter()
                .map(|account| (account, None))
                .collect();
        with_api(&app, |api, _| api.delete_department(&org, &id))?;
        let done = apply_access(&app, &agent, &org, &people, None)?;
        Ok(json!({ "no_access": done.no_access }))
    })
    .await
}

fn people_in(departments: &Value, id: &str) -> Vec<String> {
    departments
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d.get("id").and_then(Value::as_str) == Some(id))
        .filter_map(|d| d.get("members").and_then(Value::as_array))
        .flatten()
        .filter_map(|a| a.as_str().map(str::to_string))
        .collect()
}

/// Adds someone to a department (or takes them out): the vaults the department reaches follow
/// when this user pinned the person's keys. `{ needs_compare }`: left out until compared.
#[tauri::command]
pub async fn org_department_member(
    app: AppHandle,
    org: String,
    id: String,
    account_id: String,
    add: bool,
) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        check_registry(&app, &agent, &org)?;
        with_api(&app, |api, _| {
            api.department_member(&org, &id, &account_id, add)
        })?;
        let keys = service_keys(&app, &org, &account_id);
        let done = apply_access(&app, &agent, &org, &[(account_id.clone(), keys)], None)?;
        Ok(json!({ "needs_compare": done.to_compare, "no_access": done.no_access }))
    })
    .await
}

/// The keys the service hands out for `account` in `org`, if they verify and name that account.
/// Not trusted: [`apply_access`] wraps only to keys pinned here.
fn service_keys(app: &AppHandle, org: &str, account: &str) -> Option<PublicKeys> {
    with_api(app, |api, _| api.keys_of(org, account))
        .ok()
        .map(|k| k.keys)
        .filter(|k| k.verify().is_ok() && k.account == account)
        .map(crate::known_keys::strongest)
}

/// The accounts of an `org_members` answer an access change looks at: the ones the service says
/// are confirmed, and the ones `pinned` says this user compared. The service's word only puts
/// someone on the list; access needs a pin ([`apply_access`]).
fn candidates(members: &Value, pinned: impl Fn(&str) -> bool) -> Vec<String> {
    members
        .get("members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let account = m.get("account_id").and_then(Value::as_str)?;
            let confirmed = m.pointer("/keys/confirmed").and_then(Value::as_bool) == Some(true);
            (confirmed || pinned(account)).then(|| account.to_string())
        })
        .collect()
}

/// The people of `members` (from `org_members`) an access change looks at, with their keys.
fn org_people(
    app: &AppHandle,
    agent: &Agent,
    org: &str,
    members: &Value,
) -> Vec<(String, Option<PublicKeys>)> {
    let home = agent.peek_vault();
    let pinned = |account: &str| {
        home.as_ref()
            .is_some_and(|h| h.contact_pin(account, pass_core::PERSONAL_SCOPE).is_some())
    };
    candidates(members, pinned)
        .into_iter()
        .map(|account| {
            let keys = service_keys(app, org, &account);
            (account, keys)
        })
        .collect()
}

/// The keys of the people a new vault with `access` gives access to right away (`people` from
/// [`org_people`], `members` the service's members list), this user (`me`) left out. The vault is
/// quantum-resistant from the start only if every one of them has an X-Wing key
/// ([`Vault::create_shared_for`]); with someone on an older Passyble it starts classic and
/// becomes quantum-resistant once they update (teams_pq).
pub fn first_members(
    me: &str,
    members: &Value,
    people: &[(String, Option<PublicKeys>)],
    access: &[Value],
) -> Vec<PublicKeys> {
    people
        .iter()
        .filter(|(account, _)| account != me)
        .filter(|(account, _)| {
            effective_role(account, &departments_of(members, account), access).is_some()
        })
        .filter_map(|(_, keys)| keys.clone())
        .collect()
}

#[tauri::command]
pub async fn org_vault_create(
    app: AppHandle,
    org: String,
    label: String,
    access: Vec<Value>,
) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        let label = label.trim().to_string();
        if label.is_empty() || label.chars().count() > 80 {
            return Err(tr!("errors.teams_bad_label"));
        }
        let backend =
            teams::cloud_backend(&app).ok_or_else(|| tr!("errors.teams_direct_needs_cloud"))?;
        let home = agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        let keyset = home
            .ensure_user_keyset(backend.account_id())
            .map_err(pass_err)?;
        let device = app_state(&app).settings().device_id;
        let listed = with_api(&app, |api, _| api.members(&org))?;
        let people = org_people(&app, &agent, &org, &listed);
        let first = first_members(backend.account_id(), &listed, &people, &access);
        let vault =
            Vault::create_shared_for(&keyset, SharedKind::Org, Some(org.clone()), &device, first)
                .map_err(pass_err)?;
        let mut access = access;
        if !access
            .iter()
            .any(|g| g.get("account").and_then(Value::as_str) == Some(backend.account_id()))
        {
            access.push(json!({ "account": backend.account_id(), "role": "manage" }));
        }
        let registered = with_api(&app, |api, _| {
            api.register_vault(&org, &vault.vault_id(), &label, "department", &access)
        })?;
        let path = registered
            .get("vault_path")
            .and_then(Value::as_str)
            .ok_or_else(|| tr!("errors.teams_unexpected_answer"))?
            .to_string();
        let key = key_of_path(&path);
        let (user, token) = backend.credentials();
        let config = pass_agent::LinkedVaultConfig {
            path: shared_path(backend.base(), &key),
            name: label.clone(),
            account: backend.account_id().to_string(),
            webdav: Some(pass_core::WebDavConfig {
                url: format!("{}{path}", backend.base()),
                username: user.to_string(),
                password: token.to_string(),
                pins: Vec::new(),
            }),
            writable: true,
            manage: true,
            org: Some(org.clone()),
            key: key.clone(),
        };
        agent.add_shared(config, vault.clone()).map_err(pass_err)?;
        // The vault exists by now, here and at the service. An upload that fails doesn't keep its people out of it
        // here: they go along with the next one ([`apply_access`] tries again, then every sync).
        let _ = save_and_upload(&agent, &vault.vault_id(), &key);
        let mut failed = Vec::new();
        let needs_compare =
            match apply_access(&app, &agent, &org, &people, Some(&vault.vault_id())) {
                Ok(done) => done.to_compare,
                Err(e) => {
                    failed.push(not_applied(&vault.vault_id(), &label, &e));
                    Vec::new()
                }
            };
        let vault_ref = agent
            .open_vaults()
            .into_iter()
            .find(|(r, _)| r.id == vault.vault_id())
            .map(|(r, _)| r);
        teams::emit_changed(&app);
        Ok(json!({ "vault": vault_ref, "needs_compare": needs_compare, "failed": failed }))
    })
    .await
}

/// `access_version`: of the list the person changed, as the page got it. The registry read here is
/// newer, so its version would always match and refuse nothing.
#[tauri::command]
pub async fn org_vault_access(
    app: AppHandle,
    org: String,
    vault_id: String,
    access: Vec<Value>,
    access_version: Option<String>,
) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let agent = agent_of(&app)?;
        let vaults = registry(&app, &org)?;
        let entry = entry_of(&vaults, &vault_id)?;
        // `access` replaces the whole list, so it must come from a list that could be read.
        roles_of(entry)?;
        let service_id = service_id(entry)?;
        let members = with_api(&app, |api, _| api.members(&org))?;
        with_api(&app, |api, _| {
            api.set_access(&org, &service_id, &access, access_version.as_deref())
        })?;
        // The list another manager may have signed meanwhile: compared with an older one, a change that list undid
        // would look done already.
        if let Ok(key) = linked_key(&agent, &vault_id) {
            let _ = agent.sync_shared(&key);
        }
        let mut people = org_people(&app, &agent, &org, &members);
        if let Some(info) = agent.shared_vault(&vault_id).and_then(|v| v.shared_info()) {
            for m in info.members {
                if !people.iter().any(|(a, _)| *a == m.account) {
                    people.push((m.account, None));
                }
            }
        }
        let done = apply_access(&app, &agent, &org, &people, Some(&vault_id))?;
        teams::emit_changed(&app);
        Ok(json!({ "vaults_updated": done.changed, "needs_compare": done.to_compare, "no_access": done.no_access }))
    })
    .await
}

#[tauri::command]
pub async fn org_vault_delete(app: AppHandle, org: String, vault_id: String) -> Res<Value> {
    blocking(move || {
        vaults_changeable(&app, &org)?;
        let service_id = service_vault_id(&app, &org, &vault_id)?;
        with_api(&app, |api, _| api.delete_vault(&org, &service_id))?;
        if let Ok(agent) = agent_of(&app) {
            if let Some(status) = agent
                .linked_status()
                .into_iter()
                .find(|s| s.vault.as_ref().is_some_and(|r| r.id == vault_id))
            {
                crate::vault_files::remove_shared(&agent, &status.key);
            }
        }
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn org_leave(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        let cached = teams::cached_org(&app, &org).ok_or_else(|| tr!("errors.teams_not_in_org"))?;
        if cached.role == "owner" {
            return Err(tr!("errors.teams_owner_cannot_leave"));
        }
        with_api(&app, |api, _| api.leave_org(&org))?;
        crate::teams_vaults::refresh_soon(&app);
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn org_transfer_owner(app: AppHandle, org: String, account_id: String) -> Res<Value> {
    blocking(move || {
        let cached = teams::cached_org(&app, &org).ok_or_else(|| tr!("errors.teams_not_in_org"))?;
        if cached.role != "owner" {
            return Err(tr!("errors.teams_not_owner"));
        }
        with_api(&app, |api, _| api.transfer_owner(&org, &account_id))?;
        crate::teams_vaults::refresh_soon(&app);
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn org_policies(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || with_api(&app, |api, _| api.policies(&org))).await
}

#[tauri::command]
pub async fn org_policies_set(app: AppHandle, org: String, change: Value) -> Res<Value> {
    blocking(move || {
        is_admin(&app, &org)?;
        let answer = with_api(&app, |api, _| api.set_policies(&org, &change))?;
        crate::teams_vaults::refresh_soon(&app);
        Ok(answer)
    })
    .await
}

/// A Team member's own password mode (`mode`: `choice`, `second_password`, `one_password`; none:
/// the team's rule). `member`: the `member_id` of `org_members`. `{ mode, effective }`.
#[tauri::command]
pub async fn org_member_password_mode(
    app: AppHandle,
    org: String,
    member: String,
    mode: Option<String>,
) -> Res<Value> {
    blocking(move || {
        let cached = is_admin(&app, &org)?;
        if cached.kind != "team" {
            return Err(tr!("password_mode.team_only"));
        }
        let mode = mode.filter(|m| !m.is_empty());
        if mode
            .as_deref()
            .is_some_and(|m| crate::password_mode::Mode::parse(Some(m)).as_str() != m)
        {
            return Err(tr!("password_mode.bad_mode"));
        }
        let answer = with_api(&app, |api, _| {
            api.set_member_password_mode(&org, &member, mode.as_deref())
        })?;
        crate::teams_vaults::refresh_soon(&app);
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub async fn org_activity(app: AppHandle, org: String, before: Option<i64>) -> Res<Value> {
    blocking(move || {
        let mut answer = with_api(&app, |api, _| api.activity(&org, 100, before))?;
        // Names only: without them the events still show.
        let labels: Vec<(String, String)> = registry(&app, &org)
            .unwrap_or_default()
            .iter()
            .filter_map(|v| {
                let text = |name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
                Some((text("id")?, text("label")?))
            })
            .collect();
        crate::teams_api::answers::name_vaults(&mut answer, &labels);
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub fn org_billing_open(app: AppHandle, org: String) -> Res<Value> {
    let base = crate::account::base_url(&app_state(&app).settings());
    let kind = teams::cached_org(&app, &org)
        .map(|o| o.kind)
        .unwrap_or_default();
    let url = if kind == "family" {
        format!("{base}/family")
    } else {
        format!("{base}/org/{}", crate::teams_api::segment(&org))
    };
    crate::platform::open_browser(&url)?;
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(account: &str) -> (pass_core::UserKeyset, PublicKeys) {
        let k = pass_core::UserKeyset::generate(account).unwrap();
        let p = k.public_keys();
        (k, p)
    }

    #[test]
    fn the_highest_grant_wins() {
        let access = vec![
            json!({ "department": "dep_eng", "role": "view" }),
            json!({ "account": "acc_bob", "role": "edit" }),
            json!({ "everyone": true, "role": "fill" }),
        ];
        let eng = vec!["dep_eng".to_string()];
        assert_eq!(
            effective_role("acc_bob", &[], &access),
            Some(MemberRole::Edit)
        );
        assert_eq!(
            effective_role("acc_dan", &eng, &access),
            Some(MemberRole::View)
        );
        assert_eq!(
            effective_role("acc_eve", &[], &access),
            Some(MemberRole::Fill)
        );
        assert_eq!(effective_role("acc_eve", &[], &access[..2]), None);
    }

    #[test]
    fn a_new_vault_counts_the_people_its_access_lets_in() {
        let members = json!({ "members": [
            { "account_id": "acc_bob", "departments": ["dep_eng"] },
            { "account_id": "acc_carol", "departments": ["dep_ops"] },
            { "account_id": "acc_victor", "departments": ["dep_eng"] },
        ] });
        let (alice, alice_keys) = keys("acc_alice");
        let (_, bob) = keys("acc_bob");
        let (_, carol) = keys("acc_carol");
        let (_, mut victor) = keys("acc_victor");
        // Victor still on an older Passyble: no X-Wing key published.
        victor.kem_pub = None;
        victor.sig2 = None;
        let people = vec![
            ("acc_alice".to_string(), Some(alice_keys)),
            ("acc_bob".to_string(), Some(bob.clone())),
            ("acc_carol".to_string(), Some(carol)),
            ("acc_victor".to_string(), Some(victor)),
            ("acc_dan".to_string(), None),
        ];
        let eng = vec![json!({ "department": "dep_eng", "role": "edit" })];
        let first = first_members("acc_alice", &members, &people, &eng);
        let accounts: Vec<&str> = first.iter().map(|k| k.account.as_str()).collect();
        assert_eq!(accounts, ["acc_bob", "acc_victor"]);
        // Victor among them: the vault starts classic, so he can be added.
        let vault =
            Vault::create_shared_for(&alice, SharedKind::Org, None, "alice", first).unwrap();
        assert!(!vault.shared_info().unwrap().quantum_resistant);
        // Only Bob: quantum-resistant from the start.
        let bob_only = vec![json!({ "account": "acc_bob", "role": "view" })];
        let first = first_members("acc_alice", &members, &people, &bob_only);
        assert_eq!(first, [bob]);
        let vault =
            Vault::create_shared_for(&alice, SharedKind::Org, None, "alice", first).unwrap();
        assert!(vault.shared_info().unwrap().quantum_resistant);
    }

    use crate::teams_api::{answers, tests::VAULTS};

    /// The service's vault list as the app gets it, for the vault Alice manages with Bob in it.
    fn entries() -> Vec<Value> {
        answers::vaults(serde_json::from_str(VAULTS).unwrap()).unwrap()
    }

    fn vault_with_bob() -> (pass_core::SharedInfo, PublicKeys) {
        let (alice, _) = keys("acc_alice");
        let (_, bob) = keys("acc_bob");
        let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
        let home = crate::contact_pins::tests::home();
        crate::contact_pins::tests::pin(&home, &bob);
        let add = changes_for(
            &vault.shared_info().unwrap(),
            Some(&bob),
            "acc_bob",
            Some(MemberRole::Edit),
        );
        (vault.change_members_pinned(add, &home).unwrap(), bob)
    }

    /// 0.1.4 read `access`, the service sends `grants`: everyone counted as having no access, so
    /// confirming someone or adding them to a department took them out of the vault.
    #[test]
    fn a_member_with_access_stays_in_the_vault() {
        let (info, bob) = vault_with_bob();
        let entries = entries();
        let someone = |a: &str, k: Option<&PublicKeys>| vec![(a.to_string(), k.cloned())];
        let bobs = someone("acc_bob", Some(&bob));
        assert!(wanted_changes(&info, &entries[0], &bobs).unwrap().is_empty());
        let without_keys = someone("acc_bob", None);
        assert!(wanted_changes(&info, &entries[0], &without_keys).unwrap().is_empty());
        // Taken out only when the service's readable list no longer has them.
        let mut gone = entries[0].clone();
        gone["people"].as_array_mut().unwrap().remove(1);
        assert!(matches!(
            &wanted_changes(&info, &gone, &bobs).unwrap()[..],
            [MemberChange::Remove { account }] if account == "acc_bob"
        ));
        // Someone new gets the role the service worked out for them.
        let (_, carol) = keys("acc_carol");
        let mut more = entries[0].clone();
        more["people"].as_array_mut().unwrap().push(json!({ "account_id": "acc_carol", "role": "view" }));
        assert!(matches!(
            &wanted_changes(&info, &more, &someone("acc_carol", Some(&carol))).unwrap()[..],
            [MemberChange::Add { role: MemberRole::View, .. }]
        ));
    }

    #[test]
    fn an_unreadable_access_list_changes_nothing() {
        let (info, bob) = vault_with_bob();
        let bobs = vec![("acc_bob".to_string(), Some(bob))];
        let raw: Value = serde_json::from_str(VAULTS).unwrap();
        let spoil: [fn(&mut Value); 5] = [
            |v| v["grants"] = Value::Null,
            |v| drop(v.as_object_mut().unwrap().remove("grants")),
            |v| v["grants"][0]["role"] = json!("owner"),
            |v| drop(v.as_object_mut().unwrap().remove("people")),
            |v| v["people"][1]["role"] = Value::Null,
        ];
        for (i, f) in spoil.iter().enumerate() {
            let mut answer = raw.clone();
            f(&mut answer["vaults"][0]);
            let entry = &answers::vaults(answer).unwrap()[0];
            assert!(!managed_by_others(entry), "case {i}");
            assert!(wanted_changes(&info, entry, &bobs).is_err(), "case {i}");
        }
        // A vault the service says this user only views is left alone, without an error.
        assert!(managed_by_others(&entries()[1]));
    }

    #[test]
    fn vaults_are_found_by_file_id_and_named_by_the_services_id() {
        let entries = entries();
        assert_eq!(service_id(entry_of(&entries, "3f1c").unwrap()).unwrap(), "shv_eng");
        assert!(entry_of(&entries, "shv_eng").is_err());
        assert!(entry_of(&entries, "none").is_err());
    }

    #[test]
    fn offboarding_names_the_vaults_that_still_need_a_new_key() {
        let entries = entries();
        let answer = json!({ "offboarding": "off_1", "email": "eve@example.com",
            "rotate": ["shv_eng", "shv_ops"], "transfers": [["shv_eng", "manage"]] });
        assert_eq!(still_to_rotate(&answer, &entries, &["3f1c".into()]), ["Ops"]);
        assert_eq!(still_to_rotate(&answer, &entries, &[]), ["Engineering", "Ops"]);
        assert!(still_to_rotate(&json!({}), &entries, &[]).is_empty());
        assert!(!wants_rotation(&json!({ "rotate": [null] }), &json!({})));
    }

    #[test]
    fn somebody_who_left_a_moment_ago_goes_out_of_the_list_with_the_one_taken_out() {
        let listed = ["acc_me", "acc_bob", "acc_cat", "acc_eve"];
        // Cat left by herself: the service's people don't have her any more, the signed list still has.
        let entry = |role: &str| json!({ "role": role, "access": [], "people": [
            { "account_id": "acc_me", "role": "manage" }, { "account_id": "acc_bob", "role": "edit" }, { "account_id": "acc_eve", "role": "view" } ] });
        assert_eq!(out_of_list(&listed, "acc_me", "acc_bob", Some(&entry("manage"))), ["acc_bob", "acc_cat"]);
        // Without a list that counts, only the one taken out.
        assert_eq!(out_of_list(&listed, "acc_me", "acc_bob", Some(&json!({ "role": "manage" }))), ["acc_bob"]);
        assert_eq!(out_of_list(&listed, "acc_me", "acc_bob", Some(&entry("view"))), ["acc_bob"]);
        assert_eq!(out_of_list(&listed, "acc_me", "acc_bob", None), ["acc_bob"]);
        // An answer that leaves out the manager who asks is no list to go by: nobody else goes, least of all they.
        let others = json!({ "role": "manage", "access": [], "people": [{ "account_id": "acc_eve", "role": "view" }] });
        assert_eq!(out_of_list(&listed, "acc_me", "acc_bob", Some(&others)), ["acc_bob"]);
        assert!(out_of_list(&["acc_me"], "acc_me", "acc_bob", None).is_empty());
    }

    #[test]
    fn a_vault_left_unfinished_is_finished_by_its_manager() {
        let mut entry = entries()[0].clone();
        assert_eq!(left_for(&entry, false), Left::NewKey);
        entry["needs_rotation"] = json!(false);
        assert_eq!(left_for(&entry, true), Left::Upload);
        assert_eq!(left_for(&entry, false), Left::Nothing);
        // An admin who doesn't manage it can't tell the service, so makes no key either.
        entry["needs_rotation"] = json!(true);
        entry["role"] = Value::Null;
        assert_eq!(left_for(&entry, false), Left::Nothing);
    }

    #[test]
    fn a_manager_leaves_only_what_was_given_to_them() {
        const BOTH: [&str; 2] = ["acc_me", "acc_bob"];
        let grants = |list: Value| {
            let answer = json!({ "departments": [ { "id": "dep_eng", "name": "Eng", "members": [] } ],
                "vaults": [ { "id": "shv_1", "vault_id": "v1", "role": "manage", "grants": list,
                    "people": [ { "account_id": "acc_me", "role": "manage" },
                                { "account_id": "acc_bob", "role": "manage" } ] } ] });
            answers::overview(answer).unwrap()
        };
        let direct = json!([ { "account": "acc_me", "role": "manage" }, { "account": "acc_bob", "role": "manage" } ]);
        assert!(may_leave(&grants(direct), "v1", "acc_me", &BOTH).is_ok());
        for through in [json!({ "everyone": true, "role": "view" }), json!({ "department": "dep_eng", "role": "view" })] {
            let list = json!([ { "account": "acc_me", "role": "manage" }, through.clone() ]);
            assert_eq!(may_leave(&grants(list), "v1", "acc_me", &BOTH).unwrap_err(), "Ask a manager of this vault to remove you");
            assert!(may_leave(&grants(json!([through])), "v1", "acc_me", &BOTH).is_err(), "only that way");
        }
        let other = json!([ { "account": "acc_me", "role": "manage" }, { "department": "dep_ops", "role": "view" } ]);
        let mut alone = grants(other);
        assert!(may_leave(&alone, "v1", "acc_me", &BOTH).is_ok());
        alone["vaults"][0]["people"].as_array_mut().unwrap().pop();
        assert!(may_leave(&alone, "v1", "acc_me", &BOTH).is_err(), "the last manager stays");
        assert!(may_leave(&grants(Value::Null), "v1", "acc_me", &BOTH).is_err());
        // Another manager on paper only: the signed list doesn't have them as one, so nobody could change it any more.
        let direct = json!([ { "account": "acc_me", "role": "manage" }, { "account": "acc_bob", "role": "manage" } ]);
        for signed in [&["acc_me"][..], &["acc_me", "acc_carol"][..]] {
            assert!(may_leave(&grants(direct.clone()), "v1", "acc_me", signed).is_err());
        }
        // What can't be read counts as a reason not to start.
        let mut unread = grants(direct.clone());
        unread["departments"] = Value::Null;
        assert!(may_leave(&unread, "v1", "acc_me", &BOTH).is_err());
        assert!(may_leave(&grants(json!([ { "account": "acc_me", "role": "manage" }, { "group": "new" } ])), "v1", "acc_me", &BOTH).is_err());
        assert!(may_leave(&grants(direct), "v2", "acc_me", &BOTH).is_err());
    }

    /// The members list as the service sends it: the admin is warned when someone's keys are not
    /// the ones they compared, and confirmed people are candidates.
    #[test]
    fn changed_keys_are_seen_in_the_services_members_answer() {
        let home = crate::contact_pins::tests::home();
        let (_, bob) = keys("acc_bob");
        crate::contact_pins::tests::pin(&home, &bob);
        let (_, other) = keys("acc_bob");
        let answer = |fingerprint: String| {
            answers::members(json!({ "members": [
                { "member_id": "gm_2", "account_id": "acc_bob", "email": "bob@example.com",
                  "role": "member", "status": "active", "keys": "confirmed",
                  "fingerprint": fingerprint, "departments": [] } ] }))
            .unwrap()
        };
        let mut same = answer(pass_core::public_keys_fingerprint(bob));
        mark_pins(&home, &mut same);
        assert_eq!(same["members"][0]["pin"], "pinned");
        assert_eq!(candidates(&same, |_| false), ["acc_bob"]);
        let mut swapped = answer(pass_core::public_keys_fingerprint(other));
        mark_pins(&home, &mut swapped);
        assert_eq!(swapped["members"][0]["pin"], "changed");
    }

    #[test]
    fn an_invitation_names_departments_and_says_when_nothing_was_sent() {
        let list = json!([ { "id": "dep_a", "name": "Sales", "members": [] } ]);
        assert_eq!(department_names(&list, &["dep_a".into()]).unwrap(), ["Sales"]);
        assert!(department_names(&list, &["dep_gone".into()]).is_err());
        let answer = |problem: Value, invited: u32| {
            answers::bulk_invite(json!({ "invited": invited, "preview": { "rows": [
                { "line": 1, "input": "bob@example.com", "invite": null, "problem": problem } ] } }))
        };
        assert_eq!(
            not_invited(&answer(json!("already_member"), 0)),
            Some(tr!("admin.csv_state_exists"))
        );
        assert_eq!(
            not_invited(&answer(json!("unknown_department"), 0)),
            Some(tr!("admin.csv_state_no_department"))
        );
        assert!(not_invited(&answer(Value::Null, 1)).is_none());
        assert!(not_invited(&json!({ "member_id": "gm_1", "email": "x@example.com" })).is_none());
    }

    #[test]
    fn a_deleted_departments_people_are_found() {
        let list = json!([ { "id": "dep_a", "members": ["acc_x"] }, { "id": "dep_b", "members": ["acc_y", "acc_z"] } ]);
        assert_eq!(people_in(&list, "dep_b"), ["acc_y", "acc_z"]);
        assert!(people_in(&list, "dep_c").is_empty());
    }

    #[test]
    fn departments_are_read_from_the_members_answer() {
        let members = json!({ "members": [
            { "account_id": "acc_bob", "departments": ["dep_a", { "id": "dep_b" }] },
        ] });
        assert_eq!(departments_of(&members, "acc_bob"), ["dep_a", "dep_b"]);
        assert!(departments_of(&members, "acc_x").is_empty());
    }

    #[test]
    fn member_changes_follow_the_access() {
        let (alice, _) = keys("acc_alice");
        let (_, bob) = keys("acc_bob");
        let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
        let info = vault.shared_info().unwrap();
        let add = changes_for(&info, Some(&bob), "acc_bob", Some(MemberRole::View));
        assert!(matches!(
            &add[..],
            [MemberChange::Add {
                role: MemberRole::View,
                ..
            }]
        ));
        let home = crate::contact_pins::tests::home();
        crate::contact_pins::tests::pin(&home, &bob);
        let info = vault.change_members_pinned(add, &home).unwrap();
        assert!(changes_for(&info, Some(&bob), "acc_bob", Some(MemberRole::View)).is_empty());
        assert!(matches!(
            &changes_for(&info, Some(&bob), "acc_bob", Some(MemberRole::Edit))[..],
            [MemberChange::SetRole { .. }]
        ));
        let (_, bob2) = keys("acc_bob");
        assert!(matches!(
            &changes_for(&info, Some(&bob2), "acc_bob", Some(MemberRole::View))[..],
            [MemberChange::ReplaceKeys { .. }]
        ));
        assert!(matches!(
            &changes_for(&info, None, "acc_bob", None)[..],
            [MemberChange::Remove { .. }]
        ));
        assert!(changes_for(&info, None, "acc_alice", None).is_empty());
    }

    fn plan(
        home: &Vault,
        info: &pass_core::SharedInfo,
        people: &[(&str, &PublicKeys)],
        role: MemberRole,
    ) -> (Vec<MemberChange>, Vec<ToCompare>) {
        let mut changes = Vec::new();
        for (account, keys) in people {
            changes.extend(changes_for(info, Some(keys), account, Some(role)));
        }
        contact_pins::split_pinned(home, info, changes)
    }

    /// A breached account service marks an account it controls "confirmed" in the members list:
    /// it becomes a candidate, but the admin never compared its keys, so it is not added; it comes
    /// back to the window to compare.
    #[test]
    fn attack_the_service_adds_a_confirmed_member() {
        let members = json!({ "members": [
            { "account_id": "acc_bob", "keys": { "confirmed": true } },
            { "account_id": "acc_mallory", "keys": { "confirmed": true } },
            { "account_id": "acc_carol", "keys": { "confirmed": false } },
            { "account_id": "acc_dan" },
        ] });
        // Bob and Mallory because the service says so; Dan because the admin pinned him.
        let listed = candidates(&members, |a| a == "acc_dan");
        assert_eq!(listed, ["acc_bob", "acc_mallory", "acc_dan"]);

        let (alice, _) = keys("acc_alice");
        let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
        let home = crate::contact_pins::tests::home();
        let (_, bob) = keys("acc_bob");
        let (_, mallory) = keys("acc_mallory");
        crate::contact_pins::tests::pin(&home, &bob);
        let info = vault.shared_info().unwrap();
        let (apply, compare) = plan(
            &home,
            &info,
            &[("acc_bob", &bob), ("acc_mallory", &mallory)],
            MemberRole::Edit,
        );
        assert_eq!(apply.len(), 1);
        assert_eq!(compare.len(), 1);
        assert_eq!(compare[0].account, "acc_mallory");
        assert_eq!(compare[0].status, contact_pins::NOT_VERIFIED);
        let info = vault.change_members_pinned(apply, &home).unwrap();
        let accounts: Vec<&str> = info.members.iter().map(|m| m.account.as_str()).collect();
        assert_eq!(accounts, ["acc_alice", "acc_bob"]);
    }

    /// A breached service hands out its own keys under a pinned member's account: the vault
    /// would re-key Bob to them (`ReplaceKeys`); that change is left out and shown as changed,
    /// while Bob's role change still goes ahead with his real keys.
    #[test]
    fn attack_the_service_swaps_a_pinned_members_keys() {
        let (alice, _) = keys("acc_alice");
        let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
        let home = crate::contact_pins::tests::home();
        let (_, bob) = keys("acc_bob");
        crate::contact_pins::tests::pin(&home, &bob);
        let info = vault.shared_info().unwrap();
        let (apply, _) = plan(&home, &info, &[("acc_bob", &bob)], MemberRole::View);
        let info = vault.change_members_pinned(apply, &home).unwrap();
        let key_epoch = info.key_epoch;

        let (_, fake) = keys("acc_bob");
        let (apply, compare) = plan(&home, &info, &[("acc_bob", &fake)], MemberRole::Edit);
        assert!(matches!(&apply[..], [MemberChange::SetRole { .. }]));
        assert_eq!(compare.len(), 1);
        assert_eq!(compare[0].status, contact_pins::CHANGED);
        assert_eq!(
            compare[0].pinned_fingerprint.as_deref(),
            Some(pass_core::public_keys_fingerprint(bob.clone()).as_str())
        );
        let info = vault.change_members_pinned(apply, &home).unwrap();
        let in_vault = info.members.iter().find(|m| m.account == "acc_bob").unwrap();
        assert_eq!(in_vault.role, MemberRole::Edit);
        assert_eq!(in_vault.fingerprint, pass_core::public_keys_fingerprint(bob));
        // No rotation to the fake keys happened.
        assert_eq!(info.key_epoch, key_epoch);
    }

    #[test]
    fn member_rows_carry_what_the_pins_say() {
        let home = crate::contact_pins::tests::home();
        let (_, bob) = keys("acc_bob");
        let (_, carol) = keys("acc_carol");
        crate::contact_pins::tests::pin(&home, &bob);
        let (_, fake_bob) = keys("acc_bob");
        let mut answer = json!({ "members": [
            { "account_id": "acc_bob", "keys": { "fingerprint": pass_core::public_keys_fingerprint(bob.clone()), "confirmed": true } },
            { "account_id": "acc_carol", "keys": { "fingerprint": pass_core::public_keys_fingerprint(carol), "confirmed": true } },
            { "account_id": "acc_eve" },
        ] });
        mark_pins(&home, &mut answer);
        assert_eq!(answer["members"][0]["pin"], "pinned");
        assert_eq!(answer["members"][1]["pin"], "not_verified");
        assert!(answer["members"][2].get("pin").is_none());
        answer["members"][0]["keys"]["fingerprint"] =
            json!(pass_core::public_keys_fingerprint(fake_bob));
        mark_pins(&home, &mut answer);
        assert_eq!(answer["members"][0]["pin"], "changed");
        assert_eq!(
            answer["members"][0]["pinned_fingerprint"],
            json!(pass_core::public_keys_fingerprint(bob))
        );
    }
}
