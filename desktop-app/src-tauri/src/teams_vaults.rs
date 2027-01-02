//! Teams and Family: the shared vaults beside the home vault (docs/PROTOCOL.md §2, "Linked
//! vaults"), and the member commands of the Teams and Family screen.
//!
//! **Linking** ([`refresh`]): after an unlock, a sign-in and on "Refresh", for every backend
//! (`teams.rs` [`Backend`]) the app reads `whoami` `vaults[]`, makes sure the home vault holds this
//! account's keyset and that its public keys are published, hands the agent the list of shared vaults
//! ([`pass_agent::LinkedVaultConfig`], local copy in `%LOCALAPPDATA%\Pass\shared\<hash>.vault`) and
//! lets the agent sync them (ETag, download-only for view and fill members).
//!
//! **Roles** are the agent's (`VaultRef::can_edit`, `can_reveal`); the item commands refuse edits in
//! vaults the user can't change and never hand out a fill-only member's password. A Team's password
//! mode (`password_mode.rs`) can make its vaults read-only here and turns sharing into them off.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pass_agent::{Agent, KeptFile, LinkedNotice, LinkedStatus, LinkedVaultConfig, VaultRef};
use pass_core::{MemberChange, MemberRole, PassError, PublicKeys, SharedInfo, SharedKind, Vault};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};

use crate::commands::{app_state, blocking, pass_err};
use crate::contact_pins::{self, ToCompare};
use crate::i18n::tr;
use crate::teams::{self, cache, Backend};
use crate::teams_api::{ApiError, WhoamiVault};

type Res<T> = Result<T, String>;

static REFRESHING: Mutex<()> = Mutex::new(());

/// The fingerprints whose keys this session published, per backend (`<kind>:<base>`), so a
/// refresh doesn't upload the same keys again.
static PUBLISHED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// The emergency access vaults opened in this session (view or full access, one per granted vault
/// of an owner), kept in memory only.
static EMERGENCY: Mutex<Vec<(String, Arc<Vault>)>> = Mutex::new(Vec::new());

fn guard<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn api_err(e: ApiError) -> String {
    e.message()
}

/// `%LOCALAPPDATA%\Pass\shared\<first 32 hex of SHA-256(backend | key)>.vault`: the local copy
/// of a shared vault, apart for each backend (the same `<owner>/<vault>` can exist on two).
pub fn shared_path(backend_base: &str, key: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{}|{key}", backend_base.trim_end_matches('/')).as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    crate::settings::local_dir()
        .join("shared")
        .join(format!("{}.vault", &hex[..32]))
}

pub fn key_of_path(path: &str) -> String {
    path.trim_start_matches('/')
        .trim_start_matches("dav/")
        .trim_end_matches(".vault")
        .to_string()
}

fn vault_key(v: &WhoamiVault) -> String {
    if v.vault.is_empty() {
        key_of_path(&v.path)
    } else {
        v.vault.clone()
    }
}

pub fn configs_for(
    backend: &Backend,
    vaults: &[WhoamiVault],
    labels: &dyn Fn(&str) -> Option<String>,
) -> Vec<LinkedVaultConfig> {
    vaults
        .iter()
        .filter(|v| v.shared && !v.path.is_empty())
        .map(|v| {
            let key = vault_key(v);
            let name = labels(&key)
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| teams::vault_name(&key));
            let (user, token) = backend.credentials();
            LinkedVaultConfig {
                path: shared_path(backend.base(), &key),
                name,
                account: backend.account_id().to_string(),
                webdav: Some(pass_core::WebDavConfig {
                    url: format!("{}{}", backend.base(), v.path),
                    username: user.to_string(),
                    password: token.to_string(),
                    pins: backend.pins().to_vec(),
                }),
                // A manager or editor uploads; the server refuses viewers' and fill members' copies.
                writable: v.writable,
                manage: v.manage,
                org: None,
                key,
            }
        })
        .collect()
}

fn label_of(key: &str) -> Option<String> {
    let c = cache();
    c.labels
        .iter()
        .find(|(k, _, _)| k == key)
        .map(|(_, label, _)| label.clone())
}

fn org_of(key: &str) -> Option<String> {
    cache()
        .labels
        .iter()
        .find(|(k, _, _)| k == key)
        .and_then(|(_, _, org)| org.clone())
}

fn backends(app: &AppHandle) -> Vec<Backend> {
    let mut out = Vec::new();
    if let Some(b) = teams::server_backend(app) {
        out.push(b);
    }
    if let Some(b) = teams::cloud_backend(app) {
        out.push(b);
    }
    out
}

/// The Passyble Cloud device of the signed-in account, made once when the account is in an
/// organisation (its token goes to Credential Manager, never to settings.json).
fn ensure_cloud_device(app: &AppHandle) -> Option<Backend> {
    cloud_device(app).ok()
}

pub(crate) fn cloud_device(app: &AppHandle) -> Res<Backend> {
    if let Some(b) = teams::cloud_backend(app) {
        if let Backend::Cloud { account, .. } = &b {
            let seen = app_state(app).settings().teams.and_then(|t| t.cloud_shared);
            cache().restore_cloud_shared(seen.as_ref(), account);
        }
        return Ok(b);
    }
    let account = crate::account::signed_in(app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
    // A device that waits for one of the account's other devices to approve it (§16.5) gets no
    // token yet: the Teams screen shows the waiting card.
    let answer = crate::account::with_api(app, |api, _| {
        match api.cloud_device_or_approval(&crate::account::device_name()) {
            Ok(device) => Ok(Ok(device)),
            Err(Ok(approval)) => Ok(Err(approval)),
            Err(Err(e)) => Err(e),
        }
    })?;
    let device = match answer {
        Ok(device) => {
            cache().device_waiting = None;
            device
        }
        Err(approval) => {
            cache().device_waiting = Some(approval);
            return Err(tr!("errors.account_vault_approval"));
        }
    };
    if device.token.is_empty() || device.server_url.is_empty() {
        return Err(tr!("errors.account_vault_no_cloud"));
    }
    let held: Vec<Value> = device
        .shared
        .iter()
        .filter(|s| s.held)
        .map(|s| json!({ "name": s.label, "reason": s.hold_reason }))
        .collect();
    cache().held = held.clone();
    crate::account::store()
        .set(
            &crate::account::cloud_token_name(&account.id),
            &device.token,
        )
        .map_err(|e| crate::errors::internal("cloud device token", e))?;
    let labels: Vec<(String, String, Option<String>)> = device
        .shared
        .iter()
        .filter_map(|s| {
            let key = key_of_path(s.vault_path.as_deref()?);
            Some((key, s.label.clone(), s.org.clone()))
        })
        .collect();
    {
        let mut c = cache();
        c.labels.retain(|(k, _, _)| !labels.iter().any(|(key, _, _)| key == k));
        c.labels.extend(labels.iter().cloned());
    }
    let seen = teams::CloudSharedSeen {
        account: account.id.clone(),
        vaults: labels
            .into_iter()
            .map(|(key, label, org)| teams::CloudSharedLabel { key, label, org })
            .collect(),
        held,
    };
    let state = app_state(app);
    let _ = state.update_settings(|s| {
        if let Some(a) = s.passyble_account.as_mut() {
            a.cloud = Some(crate::account::CloudDeviceSettings {
                server_url: device.server_url.clone(),
                user: device.user.clone(),
                device_id: device.device_id.clone(),
            });
        }
        s.teams.get_or_insert_with(Default::default).cloud_shared = Some(seen);
        Ok(())
    });
    teams::cloud_backend(app).ok_or_else(|| tr!("errors.account_vault_no_cloud"))
}

/// The names of the Teams' and Families' shared vaults as the service has them now: the Cloud device was told only
/// those there were when it was made, so a vault made, given or renamed later would show as `v-...`.
fn learn_labels(app: &AppHandle, orgs: &[crate::teams_api::OrgSummary]) {
    let mut learned: Vec<(String, String, Option<String>)> = Vec::new();
    for org in orgs {
        let Ok(vaults) = crate::account::with_api(app, |api, _| api.vaults(&org.id)) else {
            continue;
        };
        let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_string);
        learned.extend(vaults.iter().filter_map(|v| {
            let label = text(v, "label").filter(|l| !l.trim().is_empty())?;
            Some((key_of_path(&text(v, "vault_path")?), label, Some(org.id.clone())))
        }));
    }
    let labels = {
        let mut c = cache();
        let before = c.labels.clone();
        c.labels.retain(|(k, _, _)| !learned.iter().any(|(key, _, _)| key == k));
        c.labels.extend(learned);
        c.labels.sort();
        if c.labels == before {
            return;
        }
        c.labels.clone()
    };
    let _ = app_state(app).update_settings(|s| {
        if let Some(seen) = s.teams.as_mut().and_then(|t| t.cloud_shared.as_mut()) {
            let keep = |(key, label, org): (String, String, Option<String>)| teams::CloudSharedLabel { key, label, org };
            seen.vaults = labels.into_iter().map(keep).collect();
        }
        Ok(())
    });
}

/// Whether the account (`there`: the fingerprint of the sharing keys it has) shares with the keys of another
/// vault of this person. They are replaced only on "Set up sharing": the account then loses every shared vault, on
/// all its devices, until a manager confirms the new keys.
fn keys_of_another_vault(there: Option<&str>, mine: &str) -> bool {
    let plain = |f: &str| -> String { f.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect() };
    there.is_some_and(|f| !f.is_empty() && plain(f) != plain(mine))
}

/// The refresh's own publishing: as [`publish_keys`], unless the account has the keys of another vault, or didn't
/// say (`None`) which it has.
fn publish_own_keys(app: &AppHandle, agent: &Agent, backend: &Backend, there: Option<Option<&str>>) -> Res<()> {
    let cloud = matches!(backend, Backend::Cloud { .. });
    let Some(there) = there.or((!cloud).then_some(None)) else {
        return Ok(());
    };
    let mine = agent
        .peek_vault()
        .and_then(|home| home.user_keyset(backend.account_id()).ok().flatten())
        .map(|k| k.fingerprint());
    // A vault without keys of its own yet would make new ones: also others than the account has.
    if cloud && keys_of_another_vault(there, mine.as_deref().unwrap_or_default()) {
        let tag = format!("{}:{}:", backend.kind(), backend.base());
        guard(&PUBLISHED).retain(|t| !t.starts_with(&tag));
        cache().other_keys = true;
        return Ok(());
    }
    if cloud {
        cache().other_keys = false;
    }
    publish_keys(app, agent, backend).map(|_| ())
}

/// The sharing keys of the signed-in account, also without a Team, a Family or a plan of its own: whoever names it as
/// a trusted contact needs them. Those of another vault of this person stay.
pub(crate) fn publish_account_keys(app: &AppHandle) -> Res<()> {
    let me = crate::account::signed_in(app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
    let agent = agent_of(app)?;
    let home = agent.peek_vault().ok_or_else(|| tr!("errors.teams_unlock_first"))?;
    let there = fingerprint_there(&crate::account::with_api(app, |api, _| api.orgs())?);
    let mine = home.user_keyset(&me.id).map_err(pass_err)?.map(|k| k.fingerprint());
    if keys_of_another_vault(there.as_deref(), mine.as_deref().unwrap_or_default()) {
        return Ok(());
    }
    let keys = home.publish_keys_for(&me.id).map_err(pass_err)?;
    if home.is_dirty() {
        agent.save().map_err(pass_err)?;
    }
    crate::account::with_api(app, |api, _| api.publish(&keys, there.is_some())).map(|_| ())
}

fn fingerprint_there(orgs: &crate::teams_api::Orgs) -> Option<String> {
    orgs.sharing_keys.as_ref()?.get("fingerprint")?.as_str().map(str::to_string)
}

fn publish_keys(app: &AppHandle, agent: &Agent, backend: &Backend) -> Res<String> {
    let home = agent
        .peek_vault()
        .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
    let keys = home
        .publish_keys_for(backend.account_id())
        .map_err(pass_err)?;
    if home.is_dirty() {
        agent.save().map_err(pass_err)?;
    }
    let fingerprint = pass_core::public_keys_fingerprint(keys.clone());
    let tag = format!("{}:{}:{fingerprint}", backend.kind(), backend.base());
    // The fingerprint doesn't cover the quantum-resistant part: `sig2` does.
    let full = format!("{tag}:{}", keys.sig2.as_deref().unwrap_or_default());
    if guard(&PUBLISHED).contains(&full) {
        return Ok(fingerprint);
    }
    let classic_there = guard(&PUBLISHED).contains(&tag);
    let everything = match backend {
        Backend::Server { .. } => backend.api().publish(&keys, classic_there).map_err(api_err)?,
        Backend::Cloud { .. } => {
            crate::account::with_api(app, |api, _| api.publish(&keys, classic_there))?
        }
    };
    guard(&PUBLISHED).insert(if everything { full } else { tag });
    Ok(fingerprint)
}

/// Reads the services, links the shared vaults to the agent and syncs them. Works locked too.
pub fn refresh(app: &AppHandle) -> Res<Value> {
    let _one = guard(&REFRESHING);
    let state = app_state(app);
    let agent = state.agent();
    let signed_in = crate::account::signed_in(app).is_some();
    let mut hints: Vec<Value> = Vec::new();
    let mut last_error: Option<String> = None;
    let mut sharing_keys: Option<String> = None;
    let orgs = if signed_in {
        match crate::account::with_api(app, |api, _| api.orgs()) {
            Ok(orgs) => {
                sharing_keys = fingerprint_there(&orgs);
                Some(orgs.organisations)
            }
            Err(e) => {
                last_error = Some(e);
                None
            }
        }
    } else {
        None
    };
    if orgs.as_ref().is_some_and(|o| !o.is_empty()) {
        ensure_cloud_device(app);
        learn_labels(app, orgs.as_deref().unwrap_or_default());
    }
    if orgs.is_some() {
        crate::account_vaults::renew_sign_in(app);
        // Also without a Team or Family yet: that is who gets invited.
        if let Ok(invites) = crate::account::with_api(app, |api, _| api.my_invites()) {
            let list = invites
                .get("invites")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            cache().invites = list;
        }
    }
    let mut configs: Vec<LinkedVaultConfig> = Vec::new();
    let mut seen_keys: Vec<String> = Vec::new();
    let mut notifications = teams::Notifications::default();
    let mut whoamis = Vec::new();
    let mut confirm_ids: Vec<String> = Vec::new();
    let mut since: Option<i64> = None;
    let mut unanswered = false;
    let home = state.settings().active_vault;
    let linked_before = agent.as_ref().map(|a| a.linked_ids()).unwrap_or_default();
    let mut answers: Vec<crate::teams_drafts::Answer> = Vec::new();
    for backend in backends(app) {
        let api = backend.api();
        let whoami = match api.whoami() {
            Ok(w) => w,
            Err(e) => {
                // The account or this device is gone from the backend: its vaults go as before.
                let gone = matches!(e, ApiError::Refused { status: 401 | 403 | 404, .. });
                last_error = Some(e.message());
                if gone {
                    continue;
                }
                unanswered = true;
                // Offline or down: the vaults already linked from this backend stay open
                // (they are not "removed", nor closed until the backend answers again).
                if let Some(agent) = agent.as_ref() {
                    let prefix = format!("{}/", backend.base().trim_end_matches('/'));
                    for c in agent.linked_configs() {
                        if c.webdav.as_ref().is_some_and(|w| w.url.starts_with(&prefix)) {
                            seen_keys.push(c.key.clone());
                            configs.push(c);
                        }
                    }
                }
                continue;
            }
        };
        hints.extend(whoami.policies.iter().map(|p| p.policy.clone()));
        let shared: Vec<WhoamiVault> = whoami.vaults.iter().filter(|v| v.shared).cloned().collect();
        if let (Some(agent), false) = (agent.as_ref(), shared.is_empty() && orgs.is_none()) {
            if !agent.is_locked() {
                if let Err(e) = publish_own_keys(app, agent, &backend, orgs.as_ref().map(|_| sharing_keys.as_deref())) {
                    last_error = Some(e);
                }
            }
        }
        let own_labels = state.settings().teams.map(|t| t.labels).unwrap_or_default();
        let labels = |key: &str| own_labels.get(key).cloned().or_else(|| label_of(key));
        let mut list = configs_for(&backend, &whoami.vaults, &labels);
        if crate::teams_drafts::names_all(&backend, orgs.as_deref(), !cache().held.is_empty()) {
            let keys = shared.iter().map(vault_key).collect();
            answers.push(crate::teams_drafts::Answer::new(&backend, keys));
        }
        for c in &mut list {
            c.org = org_of(&c.key);
            seen_keys.push(c.key.clone());
        }
        configs.extend(list);
        if let Backend::Server { .. } = backend {
            let previous = state
                .settings()
                .teams
                .map(|t| t.notifications_since)
                .unwrap_or(0);
            if let Ok(n) = api.notifications(previous) {
                since = Some(n.now);
                confirm_ids.extend(n.confirm.iter().map(|c| {
                    format!(
                        "{}|{}|{}",
                        c.get("vault").and_then(Value::as_str).unwrap_or_default(),
                        c.get("user").and_then(Value::as_str).unwrap_or_default(),
                        c.get("fingerprint")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                    )
                }));
                notifications.absorb(teams::from_server(&n));
            }
        }
        whoamis.push((backend, whoami));
    }
    if unanswered {
        // A backend that didn't answer: the policy seen last holds (going offline never relaxes
        // it), and the shared vaults seen before aren't reported as removed.
        let previous = state.settings().teams.unwrap_or_default();
        if let Some(p) = previous
            .policy
            .as_deref()
            .and_then(|p| serde_json::from_str::<Value>(p).ok())
        {
            hints.push(p);
        }
        for key in previous.seen_vaults {
            if !seen_keys.contains(&key) {
                seen_keys.push(key);
            }
        }
    }
    teams::remember(app, orgs.as_deref(), &hints);
    let rule = crate::password_mode::rule(app);
    if let Some(agent) = agent.as_ref() {
        // Twice: the vaults opened by the list tell which Team they belong to.
        rule.limit_writes(agent, &mut configs);
        agent.set_linked_vaults(configs.clone());
        if rule.limit_writes(agent, &mut configs) {
            agent.set_linked_vaults(configs.clone());
        }
        if !agent.is_locked() {
            for (key, result) in agent.sync_linked() {
                if let Err(e) = result {
                    crate::applog::plog!("teams: sync of {key} failed: {e}");
                }
            }
            keep_refusals(&mut configs, &agent.linked_configs());
            if rule.limit_writes(agent, &mut configs) {
                agent.set_linked_vaults(configs.clone());
            }
            // Quantum-resistant shared vaults (version 5) once every member has updated, too.
            let told = settled(app, agent, agent.take_linked_notices());
            keep(agent, told);
            crate::teams_key_due::look(app, agent);
            // After the last thing that changes a members list by itself: a handover follows one list.
            crate::teams_handover::run(app, agent);
        }
        crate::teams_drafts::drop_gone(&state, agent, home.as_deref(), &answers, linked_before);
    }
    let names: Vec<(String, String)> = configs
        .iter()
        .map(|c| (c.key.clone(), c.name.clone()))
        .collect();
    let name_of = |key: &str| {
        names
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, n)| n.clone())
            // A vault that is gone has no entry any more, and its name is known still.
            .or_else(|| label_of(key))
            .unwrap_or_else(|| teams::vault_name(key))
    };
    let texts = teams::note_seen(app, &seen_keys, &name_of, &confirm_ids, since);
    for text in &texts {
        let _ = app.emit("toast", text);
    }
    if !texts.is_empty() {
        crate::notify::tell(app, crate::notify::teams());
    }
    {
        let mut c = cache();
        c.whoami = whoamis;
        if !notifications.is_empty() {
            c.notifications.absorb(notifications);
        }
        c.last_error = last_error;
        c.refreshed_ms = Some(now_ms());
    }
    crate::password_mode::report(app);
    teams::emit_changed(app);
    crate::tray::teams_visible(app, overview_visible(app));
    Ok(overview(app))
}

pub fn refresh_soon(app: &AppHandle) {
    if crate::account::signed_in(app).is_none() && teams::server_backend(app).is_none() {
        return;
    }
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("pass-teams-refresh".into())
        .spawn(move || {
            if let Err(e) = refresh(&app) {
                crate::applog::plog!("teams: refresh failed: {e}");
            }
        });
}

/// Vaults whose key couldn't be changed after a manager left (`MembersNotice::key_change_failed`), and those that wait for a
/// manager's app (`members_manager_only`): their revision then, and when to try again without another edit. Such a vault
/// always counts as not synced.
static HELD: Mutex<BTreeMap<String, (u64, Instant)>> = Mutex::new(BTreeMap::new());
const HOLD: Duration = Duration::from_secs(5 * 60);

pub fn sync_pending(app: &AppHandle) {
    let Some(agent) = app_state(app).agent() else {
        return;
    };
    if agent.is_locked() || !worth_a_sync(&guard(&HELD), &agent.linked_pending(), Instant::now()) {
        return;
    }
    let _ = agent.sync_linked();
    after_sync(app, &agent);
}

fn worth_a_sync(held: &BTreeMap<String, (u64, Instant)>, pending: &[(String, u64)], now: Instant) -> bool {
    pending.iter().any(|(id, revision)| held.get(id).is_none_or(|(r, until)| r != revision || now >= *until))
}

/// After a sync of the shared vaults outside [`refresh`].
pub fn after_sync(app: &AppHandle, agent: &Agent) {
    hold_waiting(&mut guard(&HELD), &agent.linked_status(), &agent.linked_pending(), Instant::now());
    let notices = agent.take_linked_notices();
    keep(agent, if notices.is_empty() { Vec::new() } else { settled(app, agent, notices) });
    teams::emit_changed(app);
}

fn hold_waiting(held: &mut BTreeMap<String, (u64, Instant)>, status: &[LinkedStatus], pending: &[(String, u64)], now: Instant) {
    let waits = |s: &&LinkedStatus| s.error.as_ref().is_some_and(|e| e.code == "members_manager_only");
    let waiting: BTreeSet<&str> = status.iter().filter(waits).filter_map(|s| Some(s.vault.as_ref()?.id.as_str())).collect();
    for (id, revision) in pending.iter().filter(|(id, _)| waiting.contains(id.as_str())) {
        held.insert(id.clone(), (*revision, now + HOLD));
    }
}

/// What the agent learned in a sync after `whoami` was asked: the server took no members list from this account
/// ([`LinkedVaultConfig::manage`]). That counts until `whoami` is asked again.
fn keep_refusals(configs: &mut [LinkedVaultConfig], now: &[LinkedVaultConfig]) {
    for c in configs {
        c.manage &= now.iter().all(|n| n.key != c.key || n.manage);
    }
}

/// Keeps for the Teams page what opens and syncs did to members lists by themselves, and the files they kept.
fn keep(agent: &Agent, mut told: Vec<Value>) {
    told.extend(agent.take_kept_files().iter().map(kept_file_json));
    if told.is_empty() && cache().notices.is_empty() {
        return;
    }
    let open = agent.open_vaults();
    let epochs = open.iter().filter_map(|(r, v)| Some((r.id.clone(), v.shared_info()?.key_epoch))).collect();
    keep_notices(&mut cache().notices, told, &epochs);
}

/// The notice for a local copy whose changes couldn't be added to the vault.
fn kept_file_json(f: &KeptFile) -> Value {
    let mut n = teams::notice_json(&f.vault_id, &f.name, &Default::default());
    n["kept_file"] = json!(true);
    n["summary"] = json!(tr!("teams.notice_kept_file", vault = f.name));
    n
}

fn settled(app: &AppHandle, agent: &Agent, notices: Vec<LinkedNotice>) -> Vec<Value> {
    // On a self-hosted server an account is its user name.
    let user_name = |account: &str| (!account.starts_with("acc_")).then(|| account.to_string());
    let known = |account: &str| crate::teams_handover::known_name(app, account).or_else(|| user_name(account));
    for n in notices.iter().filter(|n| n.notice.rotated_after_leave) {
        crate::teams_key_due::made_after_leave(app, agent, &n.vault_id);
    }
    settle_notices(agent, notices, || crate::teams_pq::maintain_all(app, agent), known)
}

/// The notices in words. First `maintain` ([`crate::teams_pq::maintain_all`]) gives members access again whose keys are
/// published, so nobody is named who has it back a moment later. `known`: the name of someone who left.
pub(crate) fn settle_notices(
    agent: &Agent,
    mut notices: Vec<LinkedNotice>,
    maintain: impl FnOnce(),
    known: impl Fn(&str) -> Option<String>,
) -> Vec<Value> {
    for n in &notices {
        crate::teams_pq::check_soon(&n.vault_id);
    }
    maintain();
    // What that did is told along with it.
    notices.extend(agent.take_linked_notices());
    let mut told = Vec::new();
    for LinkedNotice { vault_id, name, mut notice } in notices {
        let vault = agent.shared_vault(&vault_id);
        if let Some(vault) = &vault {
            let out = crate::teams_pq::without_access(vault);
            notice.lost_access.retain(|a| out.contains(a));
        }
        let mut told_as = teams::notice_json(&vault_id, &name, &notice);
        let info = vault.as_ref().and_then(|v| v.shared_info());
        // Another manager may have removed them too.
        if let Some(left) = told_as["not_removed"].as_array_mut() {
            left.retain(|a| info.iter().flat_map(|i| &i.members).any(|m| *a == m.account.as_str()));
        }
        let info = info.filter(|_| notice.key_change_failed);
        if let (Some(vault), Some(info)) = (vault, info) {
            guard(&HELD).insert(vault_id.clone(), (vault.revision(), Instant::now() + HOLD));
            told_as["key_epoch"] = json!(info.key_epoch);
            // Usually whoever signed the list and is no longer in it.
            let left = Some(&info.signed_by).filter(|a| info.members.iter().all(|m| m.account != **a));
            told_as["left_account"] = json!(left);
            told_as["left"] = json!(left.and_then(|a| known(a)));
        }
        told.push(told_as);
    }
    told
}

/// Adds `told` to the notices `kept`. That a key couldn't be changed is said once per vault, and no longer once the vault
/// has another key, whoever made it (`epochs`: those of the open vaults).
fn keep_notices(kept: &mut Vec<Value>, told: Vec<Value>, epochs: &BTreeMap<String, u64>) {
    let id = |n: &Value| n["vault_id"].as_str().unwrap_or_default().to_string();
    let failed = |n: &Value| n["key_change_failed"] == true;
    for n in told {
        if failed(&n) {
            settle_failed(kept, |old| id(old) == id(&n));
        }
        kept.push(n);
    }
    settle_failed(kept, |n| epochs.get(&id(n)).is_some_and(|now| n["key_epoch"].as_u64().is_some_and(|then| *now > then)));
}

/// Takes "the key couldn't be changed" out of the notices `settled` picks, and a notice that said nothing else with it.
fn settle_failed(kept: &mut Vec<Value>, settled: impl Fn(&Value) -> bool) {
    let nothing = |v: &Value| v.as_array().is_none_or(Vec::is_empty);
    kept.retain_mut(|n| {
        if n["key_change_failed"] != true || !settled(n) {
            return true;
        }
        n["key_change_failed"] = json!(false);
        n["rotated_after_leave"] == true || n["own_key_change_undone"] == true || !["reapplied", "dropped", "no_access"].iter().all(|k| nothing(&n[*k]))
    });
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn overview_visible(app: &AppHandle) -> bool {
    let signed_in = crate::account::signed_in(app).is_some();
    let orgs = app_state(app)
        .settings()
        .teams
        .map(|t| t.orgs.len())
        .unwrap_or(0);
    let shared = app_state(app)
        .agent()
        .map(|a| a.linked_configs().len())
        .unwrap_or(0);
    let invites = cache().invites.len();
    teams::visible(signed_in, orgs + invites, shared)
}

fn role_str(role: Option<MemberRole>) -> Value {
    role.map(|r| json!(r.as_str())).unwrap_or(Value::Null)
}

/// The role shown as this account's own: where the server takes no members list from it, a signed manager reads as
/// what it can still do there. For showing only, nothing is decided by it.
pub(crate) fn shown_role(manage: bool, writable: bool, role: MemberRole) -> MemberRole {
    match role {
        MemberRole::Manage if !manage && writable => MemberRole::Edit,
        MemberRole::Manage if !manage => MemberRole::View,
        role => role,
    }
}

/// [`shown_role`] in the vault of `config`.
fn role_here(config: Option<&LinkedVaultConfig>, role: MemberRole) -> MemberRole {
    config.map_or(role, |c| shown_role(c.manage, c.writable, role))
}

pub fn overview(app: &AppHandle) -> Value {
    let state = app_state(app);
    let agent = state.agent();
    // An open or a sync by itself may have kept a file since the last look.
    if let Some(agent) = agent.as_ref().filter(|a| !a.is_locked()) {
        keep(agent, Vec::new());
    }
    let account = crate::account::signed_in(app);
    let backend = backends(app).into_iter().next();
    let vaults: Vec<Value> = agent
        .as_ref()
        .map(|a| {
            let configs = a.linked_configs();
            a.linked_status()
                .into_iter()
                .map(|s| {
                    let info = s
                        .vault
                        .as_ref()
                        .and_then(|r| a.shared_vault(&r.id))
                        .and_then(|v| v.shared_info());
                    let mut v = serde_json::to_value(&s).unwrap_or(Value::Null);
                    v["members_count"] = json!(info.as_ref().map(|i| i.members.len()));
                    v["my_role"] = role_str(s.vault.as_ref().and_then(|r| r.role));
                    let config = configs.iter().find(|c| c.key == s.key);
                    let role = s.vault.as_ref().and_then(|r| r.role);
                    v["shown_role"] = role_str(role.map(|role| role_here(config, role)));
                    v["old_copy"] = json!(only_older(&s, info.as_ref()));
                    // Changes made here that the others don't have yet.
                    let pending = s.vault.as_ref().and_then(|r| a.shared_vault(&r.id));
                    v["pending"] = json!(pending.is_some_and(|v| v.sync_pending()));
                    v["kind"] = json!(s.vault.as_ref().map(|r| r.kind));
                    v["key_needed"] =
                        json!(config.zip(info.as_ref()).is_some_and(|(c, i)| crate::teams_key_due::needed(app, c, i).is_some()));
                    v["anchored"] = json!(info.as_ref().map(|i| i.anchored));
                    v["signer"] = json!(info.as_ref().map(|i| i.signed_by.clone()));
                    v["signer_fingerprint"] =
                        json!(info.as_ref().and_then(|i| i.signer_fingerprint.clone()));
                    let signer = s
                        .vault
                        .as_ref()
                        .and_then(|r| Some((a.peek_vault()?, a.shared_vault(&r.id)?)))
                        .and_then(|(home, shared)| home.shared_signer_status(&shared));
                    put_signer_status(&mut v, signer.as_ref());
                    v
                })
                .collect()
        })
        .unwrap_or_default();
    let keys = agent
        .as_ref()
        .and_then(|a| a.peek_vault())
        .zip(backend.as_ref())
        .and_then(|(home, b)| home.user_keyset(b.account_id()).ok().flatten().zip(Some(b)))
        .map(|(keyset, b)| {
            let fingerprint = keyset.fingerprint();
            let tag = format!("{}:{}:{fingerprint}", b.kind(), b.base());
            let published = guard(&PUBLISHED).iter().any(|t| t.starts_with(&tag));
            json!({ "fingerprint": fingerprint, "published": published })
        });
    // "Set up sharing" then replaces the keys of that other vault.
    let keys = if cache().other_keys {
        Some(json!({ "fingerprint": keys.as_ref().map(|k| k["fingerprint"].clone()), "published": false, "elsewhere": true }))
    } else {
        keys
    };
    let policy = teams::effective_policy(app);
    let direct_org = state
        .settings()
        .teams
        .and_then(|t| t.orgs.first().map(|o| o.id.clone()));
    let password_policy = crate::password_mode::overview_json(
        app,
        &crate::password_mode::rule(app),
        direct_org.as_deref(),
    );
    let handover = crate::teams_handover::overview_json(app);
    // Before the cache is locked below: the violations read it too, and waiting for a lock this thread holds never
    // ends.
    let policy = json!({
        "effective": policy.as_ref().map(teams::policy_json),
        "violations": policy.as_ref().map(|p| teams::violations(app, p)).unwrap_or_default(),
    });
    let orgs = teams::cached_orgs(app);
    let visible = overview_visible(app);
    let c = cache();
    json!({
        "handover": handover,
        "visible": visible,
        "backend": backend.as_ref().map(|b| b.kind()),
        "account_id": backend.as_ref().map(|b| b.account_id().to_string()),
        "account": account.as_ref().map(|a| json!({ "id": a.id, "email": a.email })),
        "keys": keys,
        "vaults": vaults,
        "invites": c.invites,
        "notifications": c.notifications,
        "notices": c.notices,
        "orgs": orgs,
        "policy": policy,
        "password_policy": password_policy,
        "last_error": c.last_error,
        "refreshed_at": c.refreshed_ms,
        "device_waiting": c.device_waiting,
        "held": c.held,
        "locked": agent.as_ref().map(|a| a.is_locked()).unwrap_or(true),
    })
}

/// Whether all this device was offered of a shared vault is an older copy (`teams_old_copy.rs`), open to read or not.
/// One that is open as usual is newer than what the server has.
fn only_older(s: &LinkedStatus, info: Option<&SharedInfo>) -> bool {
    s.error.as_ref().is_some_and(|e| e.code == "rollback") && info.is_none_or(|i| i.old_copy)
}

/// `signer_status` (`pinned`, `not_verified`, `changed`; none for a signer no longer in the
/// list) and `signer_pinned_fingerprint` (changed) of a shared vault row: whether the manager who
/// signed its members list is someone this user verified. A changed one is a loud warning.
fn put_signer_status(v: &mut Value, status: Option<&pass_core::PinStatus>) {
    let (words, pinned) = match status {
        Some(s) => {
            let (w, p) = contact_pins::status_words(s);
            (Some(w), p)
        }
        None => (None, None),
    };
    v["signer_status"] = json!(words);
    v["signer_pinned_fingerprint"] = json!(pinned);
}

/// A person's keys from the backend a shared vault lives on (Passyble Cloud's key directory of
/// the vault's organisation, or the self-hosted server's), verified. Not trusted on their own:
/// callers check them against a fingerprint the user compared.
pub(crate) fn backend_keys(
    app: &AppHandle,
    config: &LinkedVaultConfig,
    org: Option<&str>,
    account: &str,
) -> Res<pass_core::PublicKeys> {
    let keys = match backend_of(app, config) {
        Some(b @ Backend::Server { .. }) => b.api().user_keys(account).map_err(api_err)?.keys,
        _ => {
            let org = config
                .org
                .as_deref()
                .or(org)
                .ok_or_else(|| tr!("errors.teams_bad_keys"))?;
            crate::account::with_api(app, |api, _| api.keys_of(org, account))?.keys
        }
    };
    keys.verify().map_err(|_| tr!("errors.teams_bad_keys"))?;
    if keys.account != account {
        return Err(tr!("errors.teams_bad_keys"));
    }
    Ok(crate::known_keys::strongest(keys))
}

/// The keys of a member whose fingerprint the vault's signed list has as `listed`. The list vouches for them, so what the
/// backend leaves out (the person, or the quantum-resistant part) or answers with other keys comes from what this PC has
/// seen.
pub(crate) fn listed_keys(
    app: &AppHandle,
    config: &LinkedVaultConfig,
    account: &str,
    listed: &str,
) -> Option<pass_core::PublicKeys> {
    crate::known_keys::listed(account, listed, backend_keys(app, config, None, account).ok())
}

pub(crate) fn agent_of(app: &AppHandle) -> Res<Arc<Agent>> {
    let agent = app_state(app).require_agent()?;
    if agent.is_locked() {
        return Err(tr!("errors.teams_unlock_first"));
    }
    Ok(agent)
}

pub(crate) fn open_shared(agent: &Agent, vault_id: &str) -> Res<(Arc<Vault>, LinkedVaultConfig, VaultRef)> {
    let vault = agent
        .shared_vault(vault_id)
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    let (vault_ref, _) = agent
        .open_vaults()
        .into_iter()
        .find(|(r, _)| r.id == vault_id)
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    let status = agent
        .linked_status()
        .into_iter()
        .find(|s| s.vault.as_ref().is_some_and(|r| r.id == vault_id))
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    let config = agent
        .linked_configs()
        .into_iter()
        .find(|c| c.key == status.key)
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
    Ok((vault, config, vault_ref))
}

/// Whether this account may change who has access: by the signed list, and as far as the server is concerned.
pub(crate) fn manages(config: &LinkedVaultConfig, info: &SharedInfo) -> bool {
    config.manage && !info.old_copy && info.role == MemberRole::Manage
}

pub(crate) fn backend_of(app: &AppHandle, config: &LinkedVaultConfig) -> Option<Backend> {
    let url = config.webdav.as_ref()?.url.clone();
    backends(app)
        .into_iter()
        .find(|b| url.starts_with(b.base()))
}

/// Saves a changed shared vault and uploads it right away (members changes must reach the
/// others); an upload that fails is retried by the scheduler.
pub fn save_and_upload(agent: &Agent, vault_id: &str, key: &str) -> Res<()> {
    agent.save_shared(vault_id).map_err(pass_err)?;
    if let Err(e) = agent.sync_shared(key) {
        return Err(pass_err(e));
    }
    Ok(())
}

/// The list without this account, which manages the vault, goes to the server. An error means that the vault is as
/// before, here and there: nobody may be told that this account left.
pub(crate) fn upload_leave(agent: &Agent, key: &str) -> Res<()> {
    match agent.leave_shared(key) {
        Ok(true) => Ok(()),
        Ok(false) => Err(tr!("errors.teams_new_key_not_there")),
        Err(e) => Err(pass_err(e)),
    }
}

#[tauri::command]
pub async fn teams_overview(app: AppHandle) -> Res<Value> {
    blocking(move || Ok(overview(&app))).await
}

#[tauri::command]
pub async fn teams_refresh(app: AppHandle) -> Res<Value> {
    blocking(move || refresh(&app)).await
}

#[tauri::command]
pub async fn teams_publish_keys(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        guard(&PUBLISHED).clear();
        let mut fingerprint = None;
        for backend in backends(&app) {
            fingerprint = Some(publish_keys(&app, &agent, &backend)?);
        }
        let fingerprint = fingerprint.ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        cache().other_keys = false;
        teams::emit_changed(&app);
        Ok(json!({ "fingerprint": fingerprint, "published": true }))
    })
    .await
}

#[tauri::command]
pub async fn teams_invite_answer(
    app: AppHandle,
    org: String,
    invite_id: String,
    accept: bool,
) -> Res<Value> {
    blocking(move || {
        let _ = org;
        crate::account::with_api(&app, |api, _| api.answer_invite(&invite_id, accept))?;
        cache().invites.retain(|i| {
            i.get("invite_id").and_then(Value::as_str) != Some(invite_id.as_str())
                && i.get("id").and_then(Value::as_str) != Some(invite_id.as_str())
        });
        refresh_soon(&app);
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn shared_vault_info(app: AppHandle, vault_id: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (vault, config, vault_ref) = open_shared(&agent, &vault_id)?;
        let info = vault
            .shared_info()
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let can_manage = manages(&config, &info);
        let pending = if can_manage {
            backend_of(&app, &config)
                .and_then(|b| match &b {
                    Backend::Server { .. } => b.api().confirmations(&config.key).ok(),
                    Backend::Cloud { .. } => None,
                })
                .and_then(|v| v.get("pending").cloned())
                .unwrap_or_else(|| json!([]))
        } else {
            json!([])
        };
        let mut answer = json!({
            "vault": vault_ref,
            "pending": pending,
            "can_manage": can_manage,
            "key": config.key,
        });
        let signer = agent
            .peek_vault()
            .and_then(|home| home.shared_signer_status(&vault));
        put_signer_status(&mut answer, signer.as_ref());
        answer["pq"] = crate::teams_pq::page_status(&app, &agent, &vault, &config);
        answer["new_key"] = crate::teams_key_due::page_json(&app, &vault, &config);
        // That may have given somebody access.
        answer["info"] = serde_json::to_value(vault.shared_info()).unwrap_or(Value::Null);
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub async fn shared_vault_rename(app: AppHandle, vault_id: String, label: String) -> Res<Value> {
    blocking(move || {
        let label = label.trim().to_string();
        if label.chars().count() > 80 || label.chars().any(char::is_control) {
            return Err(tr!("errors.teams_bad_label"));
        }
        let agent = agent_of(&app)?;
        let (vault, config, _) = open_shared(&agent, &vault_id)?;
        // The name on this device changes even when the service can't be told; the person hears that the others
        // don't see it.
        let mut told = Ok(());
        let manages = vault.shared_info().is_some_and(|i| manages(&config, &i));
        if let Some(org) = config.org.clone().filter(|_| manages) {
            let may_tell = crate::password_mode::rule(&app)
                .read_only_refusal(Some(&org))
                .is_none();
            if may_tell && !label.is_empty() {
                told = crate::teams_admin::service_vault_id(&app, &org, &vault_id)
                    .and_then(|id| {
                        crate::account::with_api(&app, |api, _| {
                            api.rename_vault(&org, &id, &label)
                        })
                    })
                    .map(|_| ());
            }
        }
        let state = app_state(&app);
        state.update_settings(|s| {
            let t = s.teams.get_or_insert_with(Default::default);
            if label.is_empty() {
                t.labels.remove(&config.key);
            } else {
                t.labels.insert(config.key.clone(), label.clone());
            }
            Ok(())
        })?;
        let mut configs = agent.linked_configs();
        for c in &mut configs {
            if c.key == config.key && !label.is_empty() {
                c.name = label.clone();
            }
        }
        agent.set_linked_vaults(configs);
        teams::emit_changed(&app);
        told.map(|()| json!({}))
            .map_err(|reason| tr!("errors.teams_renamed_here_only", reason = crate::errors::sentence(&reason)))
    })
    .await
}

/// Leaves a shared vault: a manager (while another manager remains) signs a list without
/// themselves and uploads it; anyone else leaves through the server's members API. The local
/// copy goes either way.
#[tauri::command]
pub async fn shared_vault_leave(app: AppHandle, vault_id: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (vault, config, _) = open_shared(&agent, &vault_id)?;
        let info = vault
            .shared_info()
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        // The others have to get a new key when a manager goes, and nothing can be changed in an older copy: Core says so.
        if info.old_copy && info.role == MemberRole::Manage {
            vault.leave_shared().map_err(pass_err)?;
        }
        // Signed as a manager, but not one for the server: left as any other member does.
        let manages = manages(&config, &info);
        let managers: Vec<&str> = info
            .members
            .iter()
            .filter(|m| m.role == MemberRole::Manage)
            .map(|m| m.account.as_str())
            .collect();
        let mut no_access = Vec::new();
        // Passyble Cloud: asked before the members list changes, so a refusal changes nothing.
        let mut at_service = None;
        let backend = backend_of(&app, &config);
        let org = config.org.as_deref().or(info.org.as_deref());
        // Nobody could be told after the list without this account is on the server.
        if manages && !matches!((&backend, org), (Some(Backend::Server { .. }), _) | (Some(Backend::Cloud { .. }), Some(_))) {
            return Err(tr!("errors.teams_sign_in_first"));
        }
        if let (Some(b @ Backend::Cloud { .. }), Some(org)) = (&backend, org) {
            if manages {
                let overview = crate::account::with_api(&app, |api, _| api.overview(org))?;
                crate::teams_admin::may_leave(&overview, &vault_id, b.account_id(), &managers)?;
            }
            at_service = Some(crate::teams_admin::service_vault_id(&app, org, &vault_id)?);
        }
        if manages {
            if managers.len() < 2 {
                return Err(tr!("errors.teams_last_manager"));
            }
            let org = info.org.clone().or_else(|| config.org.clone());
            if let Some(reason) = crate::password_mode::rule(&app).read_only_refusal(org.as_deref())
            {
                return Err(reason);
            }
            if config.webdav.is_none() {
                return Err(tr!("errors.teams_sign_in_first"));
            }
            let change = crate::teams_pq::ListChange::start(&app, &agent, &vault, &config.key);
            upload_leave(&agent, &config.key)?;
            // This account can't help them any more, but may tell the ones who stay.
            let left = agent.shared_vault(&vault_id).unwrap_or(vault);
            no_access = change.after(&agent, &left, &config.key);
        }
        match backend {
            Some(b @ Backend::Server { .. }) => {
                b.api()
                    .remove_member(&config.key, b.account_id())
                    .map_err(api_err)?;
            }
            // Passyble Cloud: a vault given directly is left through the service (one through a
            // department or everyone can't be left alone: `bad_state`).
            Some(Backend::Cloud { .. }) => match config.org.as_deref().or(info.org.as_deref()) {
                Some(org) => {
                    let id = at_service.ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
                    crate::account::with_api(&app, |api, _| api.leave_vault(org, &id))?;
                }
                None if !manages => {
                    return Err(tr!("errors.teams_leave_ask_manager"));
                }
                None => {}
            },
            None if !manages => {
                return Err(tr!("errors.teams_leave_ask_manager"));
            }
            None => {}
        }
        crate::vault_files::remove_shared(&agent, &config.key);
        teams::emit_changed(&app);
        Ok(json!({ "no_access": no_access }))
    })
    .await
}

/// The user compared the manager's fingerprint of a members list this device couldn't check and
/// trusts it: the home vault forgets what it remembered and the vault opens again as on a first open.
#[tauri::command]
pub async fn shared_trust_confirm(app: AppHandle, vault_id: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let home = agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        home.forget_share_trust(&vault_id).map_err(pass_err)?;
        agent.save().map_err(pass_err)?;
        // Opening again happens when the list is set (closed vaults are opened).
        let configs = agent.linked_configs();
        agent.set_linked_vaults(Vec::new());
        agent.set_linked_vaults(configs);
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

/// The user compared the fingerprint of the manager who signed a shared vault's members list: their
/// keys are pinned in the home vault, so the vault shows them as verified and a later key change
/// warns. The keys come from the vault's backend and must be the ones that signed the list.
#[tauri::command]
pub async fn shared_signer_pin(app: AppHandle, vault_id: String, fingerprint: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (vault, config, _) = open_shared(&agent, &vault_id)?;
        let info = vault
            .shared_info()
            .ok_or_else(|| tr!("errors.teams_vault_not_open"))?;
        let signed_with = info
            .signer_fingerprint
            .clone()
            .ok_or_else(|| tr!("errors.teams_bad_keys"))?;
        let keys = backend_keys(&app, &config, info.org.as_deref(), &info.signed_by)?;
        if !contact_pins::same_fingerprint(
            &pass_core::public_keys_fingerprint(keys.clone()),
            &signed_with,
        ) {
            return Err(tr!("errors.teams_bad_keys"));
        }
        let home = agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        home.pin_contact(keys, pass_core::PERSONAL_SCOPE, &fingerprint)
            .map_err(pass_err)?;
        agent.save().map_err(pass_err)?;
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

/// Moves or copies an item into another open vault (`mode`: `move` or `copy`); never into a Team's
/// vault this account can't share into (`password_mode.rs`).
#[tauri::command]
pub async fn item_share(
    app: AppHandle,
    item_id: String,
    target_vault_id: String,
    mode: String,
) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let remove = share_mode(&app, &agent, &target_vault_id, &mode)?;
        let source = agent.vault_of_item(&item_id).map(|(r, _)| r.id);
        let item = agent
            .transfer_item(&item_id, &target_vault_id, remove)
            .map_err(item_err)?;
        let target = vault_ref_of(&agent, &target_vault_id);
        upload_changed(&agent, target_vault_id, source.into_iter().collect());
        Ok(json!({ "item_id": item.id, "vault": target }))
    })
    .await
}

/// [`item_share`] for several items, under the same rules for each. One that can't go doesn't stop the others:
/// `{ done, failed: [{ title, reason }], vault }`. Items already in the target vault are left alone.
#[tauri::command]
pub async fn items_share(
    app: AppHandle,
    item_ids: Vec<String>,
    target_vault_id: String,
    mode: String,
) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let remove = share_mode(&app, &agent, &target_vault_id, &mode)?;
        let mut sources = Vec::new();
        let (done, failed) = share_each(&item_ids, |id| {
            let held = agent.vault_of_item(id);
            let title = held
                .as_ref()
                .and_then(|(_, v)| v.get(id.to_string()))
                .map(|i| i.title)
                .unwrap_or_default();
            let source = held.map(|(r, _)| r.id);
            if source.as_ref() == Some(&target_vault_id) {
                return Ok(false);
            }
            agent
                .transfer_item(id, &target_vault_id, remove)
                .map_err(|e| (title, item_err(e)))?;
            sources.extend(source);
            Ok(true)
        });
        let target = vault_ref_of(&agent, &target_vault_id);
        if done > 0 {
            upload_changed(&agent, target_vault_id, sources);
        }
        Ok(json!({ "done": done, "failed": failed, "vault": target }))
    })
    .await
}

/// Runs `share` for each id: how many went (`Ok(true)`), and the title and reason of each that didn't.
fn share_each(
    ids: &[String],
    mut share: impl FnMut(&str) -> Result<bool, (String, String)>,
) -> (usize, Vec<Value>) {
    let mut done = 0;
    let mut failed = Vec::new();
    for id in ids {
        match share(id) {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err((title, reason)) => failed.push(json!({ "title": title, "reason": reason })),
        }
    }
    (done, failed)
}

/// Whether `mode` takes the item out of its vault; an error for a target this account can't share into.
fn share_mode(app: &AppHandle, agent: &Agent, target_vault_id: &str, mode: &str) -> Res<bool> {
    let remove = match mode {
        "move" => true,
        "copy" => false,
        _ => return Err(tr!("errors.teams_bad_mode")),
    };
    if let Some(org) = crate::password_mode::vault_org(agent, target_vault_id) {
        if let Some(reason) = crate::password_mode::rule(app).share_refusal(&org) {
            return Err(reason);
        }
    }
    Ok(remove)
}

/// Uploads the shared vaults a move or copy changed, in the background: it is saved already.
fn upload_changed(agent: &Arc<Agent>, target: String, sources: Vec<String>) {
    let keys: Vec<String> = agent
        .linked_status()
        .into_iter()
        .filter(|s| {
            s.vault
                .as_ref()
                .is_some_and(|r| r.id == target || sources.contains(&r.id))
        })
        .map(|s| s.key)
        .collect();
    let a = agent.clone();
    std::thread::spawn(move || {
        for key in keys {
            let _ = a.sync_shared(&key);
        }
    });
}

fn item_err(e: PassError) -> String {
    let words = match &e {
        PassError::InvalidInput(t) => t.clone(),
        _ => String::new(),
    };
    if pass_core::core_message_is(words.clone(), "share.fill_only".into()) {
        return tr!("errors.teams_fill_only");
    }
    if pass_core::core_message_is(words, "share.read_only".into()) {
        return tr!("errors.teams_read_only");
    }
    pass_err(e)
}

/// Starts a direct share with one person: a new shared vault of kind `direct`, registered with the
/// account service, with the person added in `role` and the chosen items copied in. Compare first,
/// then wrap: unless this user pinned their keys before, nothing is made and the answer is
/// `{ needs_compare }` (`changed` when the keys differ from those compared before). Called again with
/// `fingerprint` the keys are pinned and the share is made.
#[tauri::command]
pub async fn direct_share_start(
    app: AppHandle,
    person: String,
    role: String,
    item_ids: Vec<String>,
    fingerprint: Option<String>,
) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let role = parse_role(&role)?;
        let person = person.trim().to_string();
        if person.is_empty() || person.len() > 320 {
            return Err(tr!("errors.teams_bad_person"));
        }
        let orgs = app_state(&app)
            .settings()
            .teams
            .map(|t| t.orgs)
            .unwrap_or_default();
        // No Passyble Cloud organisation, but a self-hosted Passyble Server that lets accounts
        // create vaults: the vault is made there.
        if orgs.is_empty() {
            if let Some(server) = teams::server_backend(&app) {
                let label = tr!("teams_rs.direct_label", person = person);
                let compared: Vec<(String, String)> = fingerprint
                    .iter()
                    .map(|f| (person.clone(), f.clone()))
                    .collect();
                let vault = match create_server_vault(
                    &app,
                    &agent,
                    &server,
                    &label,
                    "direct",
                    &[(person.clone(), role)],
                    &compared,
                )? {
                    Made::Vault(vault) => vault,
                    Made::Compare(list) => return Ok(json!({ "needs_compare": list.first() })),
                };
                for id in &item_ids {
                    agent
                        .transfer_item(id, &vault.vault_id(), false)
                        .map_err(item_err)?;
                }
                let key = key_of_vault(&agent, &vault.vault_id())?;
                save_and_upload(&agent, &vault.vault_id(), &key)?;
                teams::emit_changed(&app);
                return Ok(json!({
                    "vault": vault_ref_of(&agent, &vault.vault_id()),
                    "waiting_for_confirmation": true,
                }));
            }
        }
        let backend =
            ensure_cloud_device(&app).ok_or_else(|| tr!("errors.teams_direct_needs_cloud"))?;
        let org = orgs
            .first()
            .ok_or_else(|| tr!("errors.teams_direct_needs_cloud"))?
            .id
            .clone();
        if !pass_core::policy_allows_share(teams::effective_policy(&app), true) {
            return Err(pass_core::policy_blocked_message(
                pass_core::PolicyBlock::SharingOutside,
            ));
        }
        if let Some(reason) = crate::password_mode::rule(&app).share_refusal(&org) {
            return Err(reason);
        }
        let mut keys = crate::account::with_api(&app, |api, _| api.keys_of(&org, &person))?;
        keys.keys
            .verify()
            .map_err(|_| tr!("errors.teams_bad_keys"))?;
        keys.keys = crate::known_keys::strongest(keys.keys);
        let home = agent
            .peek_vault()
            .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
        let mut pinned = false;
        let compare = contact_pins::check(&home, &keys.keys, fingerprint.as_deref(), &mut pinned)?;
        if pinned {
            agent.save().map_err(pass_err)?;
        }
        if let Some(mut c) = compare {
            c.person = Some(person.clone()).filter(|p| *p != c.account);
            return Ok(json!({ "needs_compare": c }));
        }
        let keyset = home
            .ensure_user_keyset(backend.account_id())
            .map_err(pass_err)?;
        let device = app_state(&app).settings().device_id;
        // Quantum-resistant unless the person still uses an older Passyble: then it starts
        // classic and becomes quantum-resistant once they update (teams_pq).
        let vault = Vault::create_shared_for(
            &keyset,
            SharedKind::Direct,
            Some(org.clone()),
            &device,
            vec![keys.keys.clone()],
        )
        .map_err(pass_err)?;
        vault
            .add_member(keys.keys.clone(), role, None, &home)
            .map_err(pass_err)?;
        let label = tr!("teams_rs.direct_label", person = person);
        let registered = crate::account::with_api(&app, |api, _| {
            api.register_vault(
                &org,
                &vault.vault_id(),
                &label,
                "direct",
                &[json!({ "account": keys.keys.account, "role": role.as_str() })],
            )
        })?;
        let path = registered
            .get("vault_path")
            .and_then(Value::as_str)
            .ok_or_else(|| tr!("errors.teams_unexpected_answer"))?
            .to_string();
        let key = key_of_path(&path);
        let (user, token) = backend.credentials();
        let config = LinkedVaultConfig {
            path: shared_path(backend.base(), &key),
            name: label,
            account: backend.account_id().to_string(),
            webdav: Some(pass_core::WebDavConfig {
                url: format!("{}{path}", backend.base()),
                username: user.to_string(),
                password: token.to_string(),
                pins: Vec::new(),
            }),
            writable: true,
            manage: true,
            org: Some(org),
            key: key.clone(),
        };
        agent.add_shared(config, vault.clone()).map_err(pass_err)?;
        for id in &item_ids {
            agent
                .transfer_item(id, &vault.vault_id(), false)
                .map_err(item_err)?;
        }
        save_and_upload(&agent, &vault.vault_id(), &key)?;
        let vault_ref = agent
            .open_vaults()
            .into_iter()
            .find(|(r, _)| r.id == vault.vault_id())
            .map(|(r, _)| r);
        teams::emit_changed(&app);
        let org = vault.shared_info().and_then(|i| i.org).and_then(|org| teams::cached_org(&app, &org));
        Ok(json!({ "vault": vault_ref, "waiting_for_confirmation": true, "org": org }))
    })
    .await
}

fn key_of_vault(agent: &Agent, vault_id: &str) -> Res<String> {
    agent
        .linked_status()
        .into_iter()
        .find(|s| s.vault.as_ref().is_some_and(|r| r.id == vault_id))
        .map(|s| s.key)
        .ok_or_else(|| tr!("errors.teams_vault_not_open"))
}

/// A vault name for a self-hosted server from a label: lowercase letters, digits and `-`, at most
/// 64 characters, with a short random part so two vaults of the same label don't clash.
pub fn server_vault_name(label: &str) -> String {
    let mut slug: String = label
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug: String = slug.trim_matches('-').chars().take(52).collect();
    let slug = slug.trim_end_matches('-').to_string();
    let tail = uuid::Uuid::new_v4().simple().to_string();
    let base = if slug.is_empty() {
        "shared".to_string()
    } else {
        slug
    };
    format!("{base}-{}", &tail[..8])
}

enum Made {
    Vault(Arc<Vault>),
    Compare(Vec<ToCompare>),
}

/// Makes a shared vault on a self-hosted Passyble Server (`POST /api/v1/vaults`): the server's entry
/// with `members`, the vault file with them in its members list, its local copy and the agent's list
/// entry. Compare first, then wrap: `compared` holds the fingerprints the user just compared (per user
/// name), pinned in the home vault first; while any member's keys aren't pinned nothing is made and
/// they come back as [`Made::Compare`].
fn create_server_vault(
    app: &AppHandle,
    agent: &Agent,
    server: &Backend,
    label: &str,
    kind: &str,
    members: &[(String, MemberRole)],
    compared: &[(String, String)],
) -> Res<Made> {
    let api = server.api();
    let features = api.features().map_err(api_err)?;
    if features.get("create_vault").and_then(Value::as_bool) != Some(true) {
        return Err(tr!("errors.teams_server_no_create"));
    }
    let home = agent
        .peek_vault()
        .ok_or_else(|| tr!("errors.teams_unlock_first"))?;
    let keyset = home
        .ensure_user_keyset(server.account_id())
        .map_err(pass_err)?;
    let mut changes = Vec::new();
    let mut to_compare = Vec::new();
    let mut pinned = false;
    for (user, role) in members {
        let mut stored = api.user_keys(user).map_err(api_err)?;
        stored
            .keys
            .verify()
            .map_err(|_| tr!("errors.teams_bad_keys"))?;
        stored.keys = crate::known_keys::strongest(stored.keys);
        let typed = compared
            .iter()
            .find(|(u, _)| u == user)
            .map(|(_, f)| f.as_str());
        if let Some(mut c) = contact_pins::check(&home, &stored.keys, typed, &mut pinned)? {
            c.person = Some(user.clone());
            to_compare.push(c);
        }
        changes.push(MemberChange::Add {
            keys: stored.keys,
            role: *role,
            group: None,
        });
    }
    if pinned {
        agent.save().map_err(pass_err)?;
    }
    if !to_compare.is_empty() {
        return Ok(Made::Compare(to_compare));
    }
    let name = server_vault_name(label);
    let listed: Vec<Value> = members
        .iter()
        .map(|(user, role)| json!({ "user": user, "role": role.as_str() }))
        .collect();
    api.create_vault(&name, kind, &listed).map_err(api_err)?;
    let device = app_state(app).settings().device_id;
    let shared_kind = if kind == "direct" {
        SharedKind::Direct
    } else {
        SharedKind::Org
    };
    // Quantum-resistant unless someone added still uses an older Passyble (teams_pq).
    let first: Vec<PublicKeys> = changes
        .iter()
        .filter_map(|c| match c {
            MemberChange::Add { keys, .. } => Some(keys.clone()),
            _ => None,
        })
        .collect();
    let vault =
        Vault::create_shared_for(&keyset, shared_kind, None, &device, first).map_err(pass_err)?;
    if !changes.is_empty() {
        vault
            .change_members_pinned(changes, &home)
            .map_err(pass_err)?;
    }
    let key = format!("{}/{name}", server.account_id());
    let (user, token) = server.credentials();
    let config = LinkedVaultConfig {
        path: shared_path(server.base(), &key),
        name: label.to_string(),
        account: server.account_id().to_string(),
        webdav: Some(pass_core::WebDavConfig {
            url: format!("{}/dav/{key}.vault", server.base().trim_end_matches('/')),
            username: user.to_string(),
            password: token.to_string(),
            pins: server.pins().to_vec(),
        }),
        writable: true,
        manage: true,
        org: None,
        key: key.clone(),
    };
    agent.add_shared(config, vault.clone()).map_err(pass_err)?;
    app_state(app).update_settings(|s| {
        s.teams
            .get_or_insert_with(Default::default)
            .labels
            .insert(key.clone(), label.to_string());
        Ok(())
    })?;
    Ok(Made::Vault(vault))
}

fn vault_ref_of(agent: &Agent, vault_id: &str) -> Option<VaultRef> {
    agent
        .open_vaults()
        .into_iter()
        .find(|(r, _)| r.id == vault_id)
        .map(|(r, _)| r)
}

#[tauri::command]
pub async fn server_vault_features(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let Some(server) = teams::server_backend(&app) else {
            return Ok(json!({ "available": false }));
        };
        let features = server.api().features().map_err(api_err)?;
        Ok(json!({
            "available": features.get("create_vault").and_then(Value::as_bool) == Some(true),
            "max_owned_vaults": features.get("max_owned_vaults"),
        }))
    })
    .await
}

/// A new shared vault on the active vault's self-hosted Passyble Server, with `members`
/// (`[{ user, role, fingerprint? }]`), uploaded. Answers `{ needs_compare }` (nothing made) while a
/// member's keys aren't pinned; call again with each compared `fingerprint`.
#[tauri::command]
pub async fn server_vault_create(app: AppHandle, label: String, members: Vec<Value>) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let label = label.trim().to_string();
        if label.is_empty() || label.chars().count() > 80 || label.chars().any(char::is_control) {
            return Err(tr!("errors.teams_bad_label"));
        }
        let server =
            teams::server_backend(&app).ok_or_else(|| tr!("errors.teams_server_no_create"))?;
        let mut list = Vec::new();
        let mut compared = Vec::new();
        for m in &members {
            let user = m
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            if user.is_empty() {
                continue;
            }
            let role = parse_role(m.get("role").and_then(Value::as_str).unwrap_or("edit"))?;
            if let Some(f) = m.get("fingerprint").and_then(Value::as_str) {
                compared.push((user.clone(), f.to_string()));
            }
            list.push((user, role));
        }
        let vault = match create_server_vault(
            &app,
            &agent,
            &server,
            &label,
            "department",
            &list,
            &compared,
        )? {
            Made::Vault(vault) => vault,
            Made::Compare(list) => return Ok(json!({ "needs_compare": list })),
        };
        let key = key_of_vault(&agent, &vault.vault_id())?;
        save_and_upload(&agent, &vault.vault_id(), &key)?;
        teams::emit_changed(&app);
        Ok(json!({ "vault": vault_ref_of(&agent, &vault.vault_id()) }))
    })
    .await
}

/// Deletes a shared vault this account owns on its self-hosted Passyble Server, for everyone
/// (the server moves the file aside, where its admin can still recover it).
#[tauri::command]
pub async fn server_vault_delete(app: AppHandle, vault_id: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let (_, config, _) = open_shared(&agent, &vault_id)?;
        let server = backend_of(&app, &config)
            .filter(|b| matches!(b, Backend::Server { .. }))
            .ok_or_else(|| tr!("errors.teams_not_allowed"))?;
        if config.key.split('/').next() != Some(server.account_id()) {
            return Err(tr!("errors.teams_not_allowed"));
        }
        server.api().delete_vault(&config.key).map_err(api_err)?;
        crate::vault_files::remove_shared(&agent, &config.key);
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn device_approvals(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let mut answer = crate::account::with_api(&app, |api, _| api.device_approvals())?;
        if let Some(map) = answer.as_object_mut() {
            map.insert(
                "waiting".into(),
                cache().device_waiting.clone().unwrap_or(Value::Null),
            );
        }
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub async fn device_approval_answer(app: AppHandle, id: String, approve: bool) -> Res<Value> {
    blocking(move || {
        crate::account::with_api(&app, |api, _| {
            if approve {
                api.device_approve(&id)
            } else {
                api.device_deny(&id)
            }
        })?;
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

/// This device waits for approval and no other device is at hand: the e-mail fallback (a link;
/// every device can still deny it for 24 hours). A refresh then tries again.
#[tauri::command]
pub async fn device_approval_email(app: AppHandle) -> Res<Value> {
    blocking(move || {
        crate::account::with_api(&app, |api, _| api.device_approval_email())?;
        Ok(json!({}))
    })
    .await
}

pub fn parse_role(role: &str) -> Res<MemberRole> {
    match role {
        "manage" => Ok(MemberRole::Manage),
        "edit" => Ok(MemberRole::Edit),
        "view" => Ok(MemberRole::View),
        "fill" => Ok(MemberRole::Fill),
        _ => Err(tr!("errors.teams_bad_role")),
    }
}

#[tauri::command]
pub fn vault_items_vaults(app: AppHandle) -> Value {
    json!(app_state(&app).agent().map(|a| open_rows(&a)).unwrap_or_default())
}

/// The open vaults for the pages that let the user choose one, each with the role to show ([`shown_role`]).
pub(crate) fn open_rows(agent: &Agent) -> Vec<Value> {
    let configs = agent.linked_configs();
    let status = agent.linked_status();
    let config = |id: &str| {
        let key = &status.iter().find(|s| s.vault.as_ref().is_some_and(|r| r.id == id))?.key;
        configs.iter().find(|c| c.key == *key)
    };
    let row = |r: VaultRef| {
        let mut v = json!(r);
        v["shown_role"] = role_str(r.role.map(|role| role_here(config(&r.id), role)));
        v
    };
    agent.open_vaults().into_iter().map(|(r, _)| row(r)).collect()
}

/// Shows an opened emergency access vault in the vault view beside the others, until the next
/// lock (memory only): read-only with view access; with full access too, but its items can be
/// copied into the user's own vault.
pub fn add_emergency_vault(app: &AppHandle, owner: &str, vault: Arc<Vault>) -> Res<()> {
    let agent = app_state(app).require_agent()?;
    let name = tr!("teams_rs.emergency_label", owner = owner);
    agent
        .add_session_vault(&name, vault.clone())
        .map_err(pass_err)?;
    {
        let mut opened = guard(&EMERGENCY);
        let id = vault.vault_id();
        opened.retain(|(_, v)| v.vault_id() != id);
        opened.push((owner.to_string(), vault));
    }
    teams::emit_changed(app);
    let _ = app.emit("vault-changed", ());
    Ok(())
}

/// The vault locked: the emergency access vaults opened in this session go with it (the agent
/// drops its session vaults at a lock too), so nothing of the owner's vaults stays in memory.
pub fn forget_emergency() {
    guard(&EMERGENCY).clear();
}

pub fn emergency_vault(vault_id: &str) -> Option<(String, Arc<Vault>)> {
    guard(&EMERGENCY).iter().find(|(_, v)| v.vault_id() == vault_id).cloned()
}

#[tauri::command]
pub fn emergency_items(_app: AppHandle) -> Value {
    match guard(&EMERGENCY).last() {
        Some((owner, vault)) => {
            let items: Vec<Value> = vault
                .summaries()
                .into_iter()
                .map(|s| json!({ "id": s.id, "title": s.title, "username": s.username, "domain": s.domain }))
                .collect();
            json!({ "owner": owner, "vault_id": vault.vault_id(), "read_only": vault.is_read_only(), "items": items })
        }
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_computer_never_replaces_the_sharing_keys_by_itself() {
        // The account has the keys of the vault on the other computer.
        assert!(keys_of_another_vault(Some("MR445-FBAWF-9QRYQ"), "EMSS8-W83SE-2B7TW"));
        // This home vault has no keys yet: new ones would be others too.
        assert!(keys_of_another_vault(Some("MR445-FBAWF-9QRYQ"), ""));
        // Its own, however they are written, and none there yet: published as before.
        assert!(!keys_of_another_vault(Some("mr445 fbawf 9qryq"), "MR445-FBAWF-9QRYQ"));
        assert!(!keys_of_another_vault(None, "MR445-FBAWF-9QRYQ"));
        assert!(!keys_of_another_vault(Some(""), ""));
    }

    #[test]
    fn one_item_that_cannot_go_is_named_and_the_others_still_go() {
        let ids: Vec<String> = ["a", "there", "b", "c"].map(String::from).to_vec();
        let mut asked = Vec::new();
        let (done, failed) = share_each(&ids, |id| {
            asked.push(id.to_string());
            match id {
                "there" => Ok(false),
                "b" => Err(("Bank".into(), "Read only".into())),
                _ => Ok(true),
            }
        });
        assert_eq!(asked, ids);
        assert_eq!(done, 2);
        assert_eq!(failed, [json!({ "title": "Bank", "reason": "Read only" })]);
    }

    fn backend() -> Backend {
        Backend::Server {
            base: "https://pass.example.com".into(),
            user: "bob".into(),
            token: "pst_demo".into(),
            pins: vec!["sha256:demo".into()],
        }
    }

    fn whoami_vault(vault: &str, shared: bool, role: &str, writable: bool) -> WhoamiVault {
        WhoamiVault {
            vault: vault.into(),
            path: format!("/dav/{vault}.vault"),
            owner: vault.split('/').next().unwrap().into(),
            role: role.into(),
            shared,
            writable,
            manage: true,
            ..Default::default()
        }
    }

    /// Everybody in a Team or Family has a policy, and its violations read the cache: asked for while this thread held
    /// it, they never came, and neither did anything else of Teams and Family until a restart.
    #[test]
    fn the_overview_asks_nothing_while_it_holds_the_cache() {
        let source = include_str!("teams_vaults.rs").replace("\r\n", "\n");
        let body = source.split("pub fn overview(app: &AppHandle) -> Value {").nth(1).unwrap();
        let body = body.split("\n}\n").next().unwrap();
        let held = body.split("let c = cache();").nth(1).unwrap();
        assert!(!held.contains("(app") && !held.contains("cache("), "{held}");
    }

    #[test]
    fn whether_the_server_takes_members_lists_comes_from_whoami() {
        let vault = |more: &str| -> WhoamiVault {
            let text = format!(r#"{{"vault":"acme/eng","path":"/dav/acme/eng.vault","owner":"acme","role":"manage","shared":true,"writable":true{more}}}"#);
            serde_json::from_str(&text).unwrap()
        };
        // Services before 0.2.0 don't say.
        let answers = [vault(""), vault(r#","manage":true"#), vault(r#","manage":false"#)];
        let manage = |v: &WhoamiVault| configs_for(&backend(), std::slice::from_ref(v), &|_: &str| None)[0].manage;
        assert_eq!(answers.iter().map(manage).collect::<Vec<_>>(), [true, true, false]);
    }

    #[test]
    fn only_a_signed_manager_reads_as_less_where_the_server_refuses_members_lists() {
        use MemberRole::{Edit, Fill, Manage, View};
        assert_eq!(shown_role(true, true, Manage), Manage);
        assert_eq!(shown_role(false, true, Manage), Edit);
        assert_eq!(shown_role(false, false, Manage), View);
        for role in [Edit, View, Fill] {
            assert_eq!(shown_role(false, true, role), role);
        }
    }

    #[test]
    fn a_refusal_during_the_sync_outlives_the_lists_made_before_it() {
        let asked = configs_for(&backend(), &[whoami_vault("acme/eng", true, "manage", true), whoami_vault("acme/ops", true, "manage", true)], &|_: &str| None);
        let mut now = asked.clone();
        now[0].manage = false;
        let mut configs = asked.clone();
        keep_refusals(&mut configs, &now);
        assert_eq!(configs.iter().map(|c| c.manage).collect::<Vec<_>>(), [false, true]);
        // The next whoami counts, whatever was before.
        assert!(asked[0].manage);
    }

    #[test]
    fn a_kept_file_is_a_notice_of_its_own() {
        let file = KeptFile { vault_id: "v1".into(), name: "Engineering".into(), path: PathBuf::from("eng.kept") };
        let n = kept_file_json(&file);
        assert_eq!(n["kept_file"], true);
        assert_eq!(n["summary"], "Some changes made on this PC couldn't be added to Engineering. A copy was kept.");
        assert!(!n.to_string().contains("eng.kept"), "{n}");
        // A key that could be changed by now takes nothing of it away.
        let mut kept = Vec::new();
        keep_notices(&mut kept, vec![n.clone()], &BTreeMap::from([("v1".to_string(), 9)]));
        assert_eq!(kept, [n]);
    }

    fn status(code: Option<&str>) -> LinkedStatus {
        LinkedStatus {
            key: "acme/eng".into(),
            name: "Engineering".into(),
            org: None,
            vault: None,
            open: false,
            items: 0,
            error: code.map(|c| pass_agent::LinkedError { code: c.into(), message: String::new() }),
            last_sync_ms: None,
            writable: true,
        }
    }

    #[test]
    fn a_vault_that_waits_for_a_manager_isnt_tried_every_few_seconds() {
        let now = Instant::now();
        let vault = VaultRef {
            id: "v1".into(),
            name: "Engineering".into(),
            home: false,
            kind: pass_agent::VaultKind::Org,
            role: Some(MemberRole::Edit),
            can_edit: true,
            can_reveal: true,
        };
        let row = |code| LinkedStatus { vault: Some(vault.clone()), ..status(Some(code)) };
        let pending = [("v1".to_string(), 4)];
        let mut held = BTreeMap::new();
        hold_waiting(&mut held, &[row("network")], &pending, now);
        assert!(worth_a_sync(&held, &pending, now), "offline is over any moment");
        hold_waiting(&mut held, &[row("members_manager_only")], &pending, now);
        assert!(!worth_a_sync(&held, &pending, now));
        assert!(worth_a_sync(&held, &[("v1".to_string(), 5)], now));
        assert!(worth_a_sync(&held, &pending, now + HOLD));
    }

    #[test]
    fn an_older_copy_is_offered_only_while_nothing_newer_is_open() {
        let keyset = pass_core::UserKeyset::generate("acc_max").unwrap();
        let open = Vault::create_shared(&keyset, SharedKind::Org, None, "d").unwrap().shared_info().unwrap();
        let old = SharedInfo { old_copy: true, ..open.clone() };
        assert!(only_older(&status(Some("rollback")), None));
        assert!(only_older(&status(Some("rollback")), Some(&old)));
        assert!(!only_older(&status(Some("rollback")), Some(&open)));
        assert!(!only_older(&status(Some("untrusted")), None));
        assert!(!only_older(&status(None), Some(&open)));
        // Who may change the members of it.
        let mut config = configs_for(&backend(), &[whoami_vault("acme/eng", true, "manage", true)], &|_: &str| None).remove(0);
        assert!(manages(&config, &open) && !manages(&config, &old));
        config.manage = false;
        assert!(!manages(&config, &open));
    }

    #[test]
    fn whoami_vaults_become_linked_vaults() {
        let vaults = [
            whoami_vault("bob/personal", false, "owner", true),
            whoami_vault("acme/eng", true, "edit", true),
            whoami_vault("acme/support", true, "view", false),
        ];
        let labels = |key: &str| (key == "acme/eng").then(|| "Engineering".to_string());
        let configs = configs_for(&backend(), &vaults, &labels);
        assert_eq!(configs.len(), 2, "the personal vault is no linked vault");
        assert_eq!(configs[0].key, "acme/eng");
        assert_eq!(configs[0].name, "Engineering");
        assert_eq!(configs[1].name, "support");
        assert_eq!(configs[0].account, "bob");
        assert!(configs[0].writable && !configs[1].writable);
        let webdav = configs[0].webdav.as_ref().unwrap();
        assert_eq!(webdav.url, "https://pass.example.com/dav/acme/eng.vault");
        assert_eq!(webdav.username, "bob");
        assert_eq!(webdav.pins, ["sha256:demo"]);
        assert_ne!(configs[0].path, configs[1].path);
        assert!(configs[0].path.to_string_lossy().ends_with(".vault"));
    }

    #[test]
    fn local_copies_are_apart_per_backend() {
        assert_ne!(
            shared_path("https://a.example", "acme/eng"),
            shared_path("https://b.example", "acme/eng")
        );
        assert_eq!(
            shared_path("https://a.example/", "acme/eng"),
            shared_path("https://a.example", "acme/eng")
        );
        assert_eq!(key_of_path("/dav/o-acme/v-eng.vault"), "o-acme/v-eng");
    }

    #[test]
    fn a_key_that_could_not_be_changed_is_told_until_the_vault_has_another() {
        let failed = |epoch: u64| {
            json!({ "vault_id": "v1", "name": "Ops", "reapplied": [], "dropped": [], "no_access": [], "rotated_after_leave": false,
                "key_change_failed": true, "key_epoch": epoch })
        };
        let at = |epoch: u64| BTreeMap::from([("v1".to_string(), epoch)]);
        let mut kept = Vec::new();
        keep_notices(&mut kept, vec![failed(2)], &at(2));
        // Every save tries again and fails again.
        keep_notices(&mut kept, vec![failed(2)], &at(2));
        assert_eq!(kept, [failed(2)]);
        // A closed vault says nothing.
        keep_notices(&mut kept, Vec::new(), &BTreeMap::new());
        assert_eq!(kept.len(), 1);
        // Another manager's device made the key.
        let mut more = failed(2);
        more["dropped"] = json!(["Remove carol"]);
        keep_notices(&mut kept, vec![more], &at(3));
        assert_eq!(kept.len(), 1, "what else it said stays");
        assert_eq!((&kept[0]["key_change_failed"], &kept[0]["dropped"]), (&json!(false), &json!(["Remove carol"])));
    }

    #[test]
    fn a_failed_key_change_does_not_sync_all_the_time() {
        let now = Instant::now();
        let pending = |revision| vec![("v1".to_string(), revision)];
        let held = BTreeMap::from([("v1".to_string(), (4, now + HOLD))]);
        assert!(worth_a_sync(&BTreeMap::new(), &pending(4), now));
        assert!(!worth_a_sync(&held, &pending(4), now));
        assert!(worth_a_sync(&held, &pending(5), now), "an edit goes up at once");
        assert!(worth_a_sync(&held, &pending(4), now + HOLD));
        assert!(!worth_a_sync(&held, &[], now + HOLD));
    }

    #[test]
    fn roles_parse() {
        assert_eq!(parse_role("fill").unwrap(), MemberRole::Fill);
        assert!(parse_role("owner").is_err());
    }

    #[test]
    fn a_vault_row_says_whether_its_signer_is_verified() {
        let mut v = json!({});
        put_signer_status(&mut v, Some(&pass_core::PinStatus::Pinned));
        assert_eq!(v["signer_status"], "pinned");
        assert!(v["signer_pinned_fingerprint"].is_null());
        put_signer_status(
            &mut v,
            Some(&pass_core::PinStatus::Changed {
                pinned_fingerprint: "7K3QD".into(),
            }),
        );
        assert_eq!(v["signer_status"], "changed");
        assert_eq!(v["signer_pinned_fingerprint"], "7K3QD");
        put_signer_status(&mut v, None);
        assert!(v["signer_status"].is_null());
    }

    /// A breached service hands the member a vault whose members list is signed by keys it made
    /// under the manager's account: the member pinned the manager's real keys, so the vault shows
    /// as changed (the loud warning), not as shared by the manager.
    #[test]
    fn attack_a_list_signed_with_swapped_manager_keys_shows_changed() {
        use pass_core::{PinStatus, UserKeyset};
        let home = contact_pins::tests::home();
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let real = Vault::create_shared(&alice, SharedKind::Direct, None, "alice").unwrap();
        assert_eq!(home.shared_signer_status(&real), Some(PinStatus::NotPinned));
        contact_pins::tests::pin(&home, &alice.public_keys());
        assert_eq!(home.shared_signer_status(&real), Some(PinStatus::Pinned));
        let fake = UserKeyset::generate("acc_alice").unwrap();
        let planted = Vault::create_shared(&fake, SharedKind::Direct, None, "alice").unwrap();
        assert_eq!(
            home.shared_signer_status(&planted),
            Some(PinStatus::Changed {
                pinned_fingerprint: alice.fingerprint()
            })
        );
    }

    /// Direct share, compare first: a recipient nobody compared gets nothing wrapped; the
    /// fingerprint the user compared pins them, and only then the vault takes them.
    #[test]
    fn a_direct_share_wraps_only_after_the_compare() {
        use pass_core::UserKeyset;
        let home = contact_pins::tests::home();
        let me = home.ensure_user_keyset("acc_me").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap().public_keys();
        let vault = Vault::create_shared(&me, SharedKind::Direct, None, "me").unwrap();
        let mut pinned = false;
        let c = contact_pins::check(&home, &bob, None, &mut pinned)
            .unwrap()
            .unwrap();
        assert_eq!(c.status, contact_pins::NOT_VERIFIED);
        assert!(vault
            .add_member(bob.clone(), MemberRole::Edit, None, &home)
            .is_err());
        let fp = pass_core::public_keys_fingerprint(bob.clone());
        assert!(contact_pins::check(&home, &bob, Some(&fp), &mut pinned)
            .unwrap()
            .is_none());
        assert!(pinned);
        vault
            .add_member(bob, MemberRole::Edit, None, &home)
            .unwrap();
        // The service later offers other keys for Bob: changed, never wrapped.
        let swapped = UserKeyset::generate("acc_bob").unwrap().public_keys();
        let c = contact_pins::check(&home, &swapped, None, &mut pinned)
            .unwrap()
            .unwrap();
        assert_eq!(c.status, contact_pins::CHANGED);
        let other = Vault::create_shared(&me, SharedKind::Direct, None, "me").unwrap();
        assert!(other
            .add_member(swapped, MemberRole::Edit, None, &home)
            .is_err());
    }
}
