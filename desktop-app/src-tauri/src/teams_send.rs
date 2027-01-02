//! Secure send, emergency access and admin-assisted recovery (docs/ARCHITECTURE.md §15.12, §15.13,
//! §16) on the Passyble account. The cryptography is the core's; the service stores only what it
//! must (the sealed send without its key, the grant and its release secret, the recovery key and
//! enrolments). The routes are in `teams_api.rs`.
//!
//! * **Secure send**: sealed here (`send_seal`, at most 10 MiB, 30 days); the key stays in the link's
//!   fragment, never sent to the service.
//! * **Emergency access**: the grant goes to the service with its release secret, which the service
//!   hands to the contact only after the wait and if the owner didn't refuse.
//! * **Admin-assisted recovery** (Teams, opt-in): enrolment wraps the home vault key to the
//!   organisation's recovery key; a request keeps its one-time secret in Credential Manager until an
//!   admin approves it.

use pass_core::{EmergencyAccess, OrgKind, PublicKeys, SendContent, SendKind, SendOptions};
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::account::with_api;
use crate::commands::{
    after_password_unlock, app_state, blocking, check_new_master_password, pass_err,
};
use crate::i18n::tr;

type Res<T> = Result<T, String>;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn send_base(app: &AppHandle, answer: &Value) -> String {
    answer
        .get("link_base")
        .and_then(Value::as_str)
        .filter(|b| b.starts_with("https://"))
        .map(|b| b.trim_end_matches('/').to_string())
        .unwrap_or_else(|| {
            format!(
                "{}/send",
                crate::account::base_url(&app_state(app).settings())
            )
        })
}

fn send_content(text: Option<String>, file_path: Option<String>) -> Res<SendContent> {
    if let Some(path) = file_path.filter(|p| !p.trim().is_empty()) {
        let path = std::path::PathBuf::from(path);
        let size = std::fs::metadata(&path)
            .map_err(crate::errors::file_not_read)?
            .len();
        if size > pass_core::SEND_MAX_BYTES {
            return Err(tr!("errors.send_too_large"));
        }
        let data = std::fs::read(&path).map_err(crate::errors::file_not_read)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return Ok(SendContent {
            kind: SendKind::File,
            name,
            mime: "application/octet-stream".into(),
            data,
        });
    }
    let text = text.unwrap_or_default();
    if text.trim().is_empty() {
        return Err(tr!("errors.send_empty"));
    }
    Ok(SendContent {
        kind: SendKind::Text,
        name: String::new(),
        mime: "text/plain; charset=utf-8".into(),
        data: text.into_bytes(),
    })
}

pub fn send_options(
    now: i64,
    expires_days: u32,
    max_views: u32,
    password: Option<String>,
) -> SendOptions {
    let days = expires_days.clamp(1, pass_core::SEND_MAX_DAYS);
    SendOptions {
        expires_at: now + i64::from(days) * DAY_MS,
        max_views: max_views.min(1000),
        password: password.filter(|p| !p.is_empty()),
    }
}

/// Seals a text or file and stores it. The link carries the key in its fragment; the service never
/// sees the key.
#[tauri::command]
pub async fn send_create(
    app: AppHandle,
    text: Option<String>,
    file_path: Option<String>,
    expires_days: u32,
    max_views: u32,
    password: Option<String>,
    item_id: Option<String>,
    attachment_id: Option<String>,
) -> Res<Value> {
    blocking(move || {
        // "Send this file" from an item's files: the file itself, never a path from the window.
        let content = match (item_id, attachment_id) {
            (Some(item), Some(file)) => crate::attachments::send_content(&app, &item, &file)?,
            _ => send_content(text, file_path)?,
        };
        let options = send_options(now_ms(), expires_days, max_views, password);
        let expires_at = options.expires_at;
        let views = options.max_views;
        let sealed = pass_core::send_seal(content, options).map_err(pass_err)?;
        let answer = with_api(&app, |api, _| api.send_create(&sealed))?;
        let id = answer
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| tr!("errors.teams_unexpected_answer"))?
            .to_string();
        let link = pass_core::send_link(&send_base(&app, &answer), &id, &sealed.key).map_err(pass_err)?;
        Ok(json!({
            "id": id, "link": link,
            "expires_at": answer.get("expires_at").cloned().unwrap_or(json!(expires_at)),
            "max_views": views,
            "views_left": answer.get("views_left").cloned().unwrap_or(if views == 0 { Value::Null } else { json!(views) }),
        }))
    })
    .await
}

#[tauri::command]
pub async fn send_list(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let answer = with_api(&app, |api, _| api.send_list())?;
        Ok(answer.get("sends").cloned().unwrap_or(answer))
    })
    .await
}

#[tauri::command]
pub async fn send_revoke(app: AppHandle, id: String) -> Res<Value> {
    blocking(move || with_api(&app, |api, _| api.send_revoke(&id)).map(|_| json!({}))).await
}

#[tauri::command]
pub async fn send_pick_file(app: AppHandle) -> Res<Option<String>> {
    use tauri::Manager;
    use tauri_plugin_dialog::DialogExt;
    blocking(move || {
        let _open = crate::front::own_dialog();
        let mut dialog = app.dialog().file().set_title(tr!("dialog.send_file_title"));
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        Ok(dialog
            .blocking_pick_file()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.to_string_lossy().into_owned()))
    })
    .await
}

#[tauri::command]
pub async fn emergency_status(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let answer = with_api(&app, |api, _| api.emergency())?;
        publish_contact_keys(&app, &answer);
        let rows = |key: &str| {
            Value::Array(
                answer
                    .get(key)
                    .and_then(Value::as_array)
                    .map(|rows| rows.iter().map(emergency_row).collect())
                    .unwrap_or_default(),
            )
        };
        Ok(json!({
            "allowed": answer.get("allowed").cloned().unwrap_or(Value::Null),
            "contacts": rows("as_owner"),
            "as_contact": rows("as_contact"),
            "pending": emergency_pending(&app),
        }))
    })
    .await
}

/// Whether an owner waits for the keys of this account (`answer`: `GET /v1/emergency`): named as a trusted contact,
/// and the service has none for it, or none that are quantum-resistant.
pub fn contact_keys_due(answer: &Value) -> bool {
    let rows = answer.get("as_contact").and_then(Value::as_array);
    rows.is_some_and(|rows| {
        rows.iter().any(|r| {
            r.get("contact_kem").and_then(Value::as_bool) == Some(false)
                && matches!(r.get("status").and_then(Value::as_str), Some("accepted" | "ready"))
        })
    })
}

/// A contact who accepted on the website, or whose app couldn't publish the keys then.
fn publish_contact_keys(app: &AppHandle, answer: &Value) {
    if contact_keys_due(answer) {
        if let Err(e) = crate::teams_vaults::publish_account_keys(app) {
            crate::applog::plog!("emergency access: the contact's keys were not published: {e}");
        }
    }
}

/// One emergency contact row as the screen reads it (`released` shows as `available`). Times stay as
/// the service sends them (Unix milliseconds).
pub fn emergency_row(row: &Value) -> Value {
    let mut out = row.clone();
    let Some(map) = out.as_object_mut() else {
        return out;
    };
    let text = |k: &str| row.get(k).and_then(Value::as_str).map(str::to_string);
    if !map.contains_key("grant_id") {
        if let Some(id) = row.get("id").cloned() {
            map.insert("grant_id".into(), id);
        }
    }
    if let Some(status) = text("status") {
        let state = if status == "released" {
            "available".to_string()
        } else {
            status
        };
        map.insert("state".into(), json!(state));
    }
    for (field, email) in [("contact", "contact_email"), ("owner", "owner_email")] {
        if let Some(v) = text(email).or_else(|| text(field)) {
            map.insert(field.into(), json!(v));
        }
    }
    out
}

#[tauri::command]
pub async fn emergency_add(
    app: AppHandle,
    contact: String,
    access: String,
    wait_hours: u32,
) -> Res<Value> {
    blocking(move || {
        let email = contact.trim().to_string();
        if !email.contains('@') || email.len() > 254 {
            return Err(tr!("errors.teams_bad_email"));
        }
        let access = if access == "full" { "full" } else { "view" };
        let wait = wait_hours.clamp(1, pass_core::EMERGENCY_MAX_WAIT_HOURS);
        with_api(&app, |api, _| api.emergency_invite(&email, access, wait))
    })
    .await
}

#[tauri::command]
pub async fn emergency_accept(app: AppHandle, token: String) -> Res<Value> {
    blocking(move || {
        let answer = with_api(&app, |api, _| api.emergency_accept(token.trim()))?;
        // The owner needs this account's keys to grant anything; the next look at the page tries again.
        if let Err(e) = crate::teams_vaults::publish_account_keys(&app) {
            crate::applog::plog!("emergency access: the contact's keys were not published: {e}");
        }
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub async fn emergency_contact_keys(app: AppHandle, id: String) -> Res<Value> {
    blocking(move || {
        let stored = with_api(&app, |api, _| api.emergency_keys(&id))?;
        stored
            .keys
            .verify()
            .map_err(|_| tr!("errors.teams_bad_keys"))?;
        Ok(json!({ "fingerprint": stored.keys.fingerprint(), "account": stored.keys.account }))
    })
    .await
}

type GrantTarget = (std::sync::Arc<pass_core::Vault>, Option<String>, String);

type Released = (String, pass_core::EmergencyGrant, zeroize::Zeroizing<String>, bool);

/// The vaults one emergency access record covers: every vault linked to the account on this PC, plus
/// the open personal vault when it is linked, or when it has a separate password and the owner
/// ticked it (`include_open`).
fn grant_targets(
    app: &AppHandle,
    account: &str,
    include_open: bool,
    password: Option<&str>,
) -> Res<Vec<GrantTarget>> {
    let state = app_state(app);
    let settings = state.settings();
    let mut out = Vec::new();
    let active = settings.active().cloned();
    let open = state
        .agent()
        .filter(|a| !a.is_locked())
        .and_then(|a| a.peek_vault())
        .filter(|v| !v.is_shared());
    let mut open_id = None;
    if let (Some(vault), Some(entry)) = (open, active.as_ref()) {
        let linked = vault.account_link().is_some_and(|l| l.account == account);
        if linked || include_open {
            open_id = Some(vault.vault_id());
            out.push((vault, cloud_name(entry), entry.path.to_string_lossy().into_owned()));
        }
    }
    let linked = crate::account_keys::reset::local_vaults(&state, account);
    let others: Vec<_> = linked
        .iter()
        .filter(|v| active.as_ref().is_none_or(|a| a.id != v.id))
        .collect();
    if others.is_empty() {
        return Ok(out);
    }
    let ak = crate::account_keys::key_now(app, account, password)?;
    for v in others.into_iter().filter(|v| v.ak_id == ak.ak_id()) {
        let Ok(bytes) = std::fs::read(&v.path) else { continue };
        let Ok(vault) = pass_core::Vault::unlock_with_account_key(bytes, &ak, settings.device_id.clone()) else {
            continue;
        };
        if open_id.as_deref() == Some(vault.vault_id().as_str()) {
            continue;
        }
        let entry = settings.vault(&v.id);
        out.push((vault, entry.and_then(cloud_name), v.path.to_string_lossy().into_owned()));
    }
    Ok(out)
}

/// A vault's name on Passyble Cloud (`personal` or a `v-` name); `None` for a vault kept elsewhere.
pub fn cloud_name(entry: &crate::settings::VaultEntry) -> Option<String> {
    let w = entry.webdav.as_ref().filter(|w| w.is_pass_server())?;
    let last = w.url.trim_end_matches('/').rsplit('/').next()?;
    let stem = last.strip_suffix(".vault")?;
    (stem == "personal" || stem.starts_with("v-")).then(|| stem.to_string())
}

fn keep_grant(account: &str, record: &str, grant: &pass_core::EmergencyGrant, path: &str) {
    let kept = crate::account_keys::device::KeptGrant {
        record: record.to_string(),
        vault_id: grant.vault_id.clone(),
        grant: serde_json::to_value(grant).unwrap_or_default(),
        path: path.to_string(),
    };
    let _ = crate::account_keys::device::update(account, |c| {
        c.emergency.retain(|k| !(k.record == kept.record && k.vault_id == kept.vault_id));
        c.emergency.push(kept);
    });
}

/// Whether this PC or the service saw a quantum-resistant key for the contact of emergency record
/// `record` (`row`: the record as the service lists it): then no classic grant is made for them.
pub fn kem_seen(cache: &crate::account_keys::device::Cache, record: &str, row: Option<&Value>) -> bool {
    cache.emergency_kem.iter().any(|r| r == record)
        || cache
            .emergency
            .iter()
            .any(|k| k.record == record && k.grant.get("v").and_then(Value::as_u64) == Some(2))
        || row.is_some_and(|r| {
            r.get("contact_kem").and_then(Value::as_bool) == Some(true)
                || r.get("quantum_vault_ids")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
        })
}

/// Remembers that `record`'s contact has a quantum-resistant key.
fn note_kem(account: &str, record: &str) {
    let _ = crate::account_keys::device::update(account, |c| {
        if !c.emergency_kem.iter().any(|r| r == record) {
            c.emergency_kem.push(record.to_string());
        }
    });
}

/// Whether `row`'s grant for `vault_id` is classic while the contact has a quantum-resistant key:
/// the next open of the vault grants it again (version 2) and the service drops the classic one.
pub fn grant_upgrade_due(row: &Value, vault_id: &str, kept: Option<&pass_core::EmergencyGrant>) -> bool {
    if row.get("contact_kem").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    if let Some(g) = kept {
        return !g.is_quantum_resistant();
    }
    let has = |k: &str| {
        row.get(k)
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(vault_id)))
    };
    has("vault_ids") && !has("quantum_vault_ids")
}

fn same_fingerprint(a: &str, b: &str) -> bool {
    let norm = |f: &str| -> String {
        f.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect()
    };
    !a.is_empty() && norm(a) == norm(b)
}

/// After the owner compared `fingerprint`: one core grant per covered vault, with its release secret,
/// to the service. The account key is needed for linked vaults that aren't open (`password`, else
/// `account_password_needed`).
#[tauri::command]
pub async fn emergency_grant(
    app: AppHandle,
    id: String,
    fingerprint: String,
    access: String,
    wait_hours: u32,
    include_open: Option<bool>,
    password: Option<String>,
) -> Res<Value> {
    let password = password.map(zeroize::Zeroizing::new);
    blocking(move || {
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let stored = with_api(&app, |api, _| api.emergency_keys(&id))?;
        let keys = stored.keys;
        keys.verify().map_err(|_| tr!("errors.teams_bad_keys"))?;
        if !same_fingerprint(&keys.fingerprint(), &fingerprint) {
            return Err(tr!("errors.teams_fingerprint_mismatch"));
        }
        let access = match access.as_str() {
            "full" => EmergencyAccess::Full,
            _ => EmergencyAccess::View,
        };
        let wait = wait_hours.clamp(1, pass_core::EMERGENCY_MAX_WAIT_HOURS);
        if keys.has_kem() {
            note_kem(&me.id, &id);
        }
        let row = with_api(&app, |api, _| api.emergency())
            .ok()
            .and_then(|a| a.get("as_owner").and_then(Value::as_array).cloned())
            .and_then(|rows| rows.into_iter().find(|r| r.get("id").and_then(Value::as_str) == Some(id.as_str())));
        let seen = kem_seen(&crate::account_keys::device::load(&me.id), &id, row.as_ref());
        let targets = grant_targets(&app, &me.id, include_open.unwrap_or(true), password.as_deref().map(|p| p.as_str()))?;
        if targets.is_empty() {
            return Err(tr!("emergency.no_vault_open"));
        }
        let mut granted = 0;
        for (vault, cloud, path) in &targets {
            let created = vault
                .emergency_grant_checked(&me.id, keys.clone(), access, wait, seen)
                .map_err(pass_err)?;
            with_api(&app, |api, _| api.emergency_grant(&id, &created, cloud.as_deref()))?;
            keep_grant(&me.id, &id, &created.grant, path);
            granted += 1;
        }
        crate::account_keys::device::update(&me.id, |c| c.emergency_pending = false)?;
        Ok(json!({ "grant_id": id, "vaults": granted }))
    })
    .await
}

/// What the next open of `vault` does for one of the owner's records: `Renew` when the record covers
/// the vault and its grant is missing or stale, `Keep` otherwise.
#[derive(Debug, PartialEq, Eq)]
pub enum GrantStep {
    Keep,
    Renew,
}

/// `upgrade`: the grant is classic and the contact now has a quantum-resistant key
/// ([`grant_upgrade_due`]).
pub fn grant_step(linked: bool, granted: bool, kept_current: Option<bool>, upgrade: bool) -> GrantStep {
    if !linked && !granted {
        return GrantStep::Keep;
    }
    if upgrade {
        return GrantStep::Renew;
    }
    match kept_current {
        Some(true) => GrantStep::Keep,
        Some(false) => GrantStep::Renew,
        // No grant made here: renew only a vault the record doesn't cover yet.
        None if granted => GrantStep::Keep,
        None => GrantStep::Renew,
    }
}

/// After a vault opened: renews missing or stale emergency grants and drops grants of vaults that are
/// gone. In the background; a renewal the service refuses (it wants a fresh sign-in) is left for
/// Emergency access ("Update now", `emergency_pending`).
pub fn renew_soon(app: &AppHandle) {
    let app = app.clone();
    let _ = std::thread::Builder::new()
        .name("pass-emergency-renew".into())
        .spawn(move || {
            if let Err(e) = renew(&app) {
                crate::applog::plog!("emergency access: grants not renewed: {e}");
            }
            if let Err(e) = recovery_reenroll(&app) {
                crate::applog::plog!("admin recovery: not enrolled again: {e}");
            }
        });
}

#[tauri::command]
pub async fn emergency_renew_now(app: AppHandle) -> Res<Value> {
    blocking(move || {
        renew(&app)?;
        if emergency_pending(&app) {
            return Err("reauth_required".into());
        }
        Ok(json!({}))
    })
    .await
}

fn emergency_pending(app: &AppHandle) -> bool {
    crate::account::signed_in(app).is_some_and(|me| crate::account_keys::device::load(&me.id).emergency_pending)
}

fn file_vault_id(path: &std::path::Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Head {
        vault_id: String,
    }
    serde_json::from_slice::<Head>(&std::fs::read(path).ok()?).ok().map(|h| h.vault_id)
}

fn renew(app: &AppHandle) -> Res<()> {
    use crate::account_keys::device::{self, KeptGrant};
    let Some(me) = crate::account::signed_in(app) else {
        return Ok(());
    };
    let state = app_state(app);
    let Some(vault) = state
        .agent()
        .filter(|a| !a.is_locked())
        .and_then(|a| a.peek_vault())
        .filter(|v| !v.is_shared() && !v.is_read_only())
    else {
        return Ok(());
    };
    let answer = with_api(app, |api, _| api.emergency())?;
    publish_contact_keys(app, &answer);
    let rows: Vec<Value> = answer
        .get("as_owner")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let vault_id = vault.vault_id();
    let linked = vault.account_link().is_some_and(|l| l.account == me.id);
    let settings = state.settings();
    let path = settings
        .active()
        .map(|e| e.path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cloud = settings.active().and_then(cloud_name);
    // The vaults of the list, by the vault id their files name (a moved file keeps its id).
    let listed: Vec<String> = settings.vaults.iter().filter_map(|v| file_vault_id(&v.path)).collect();
    let cache = device::load(&me.id);
    let mut added: Vec<KeptGrant> = Vec::new();
    let mut dropped: Vec<(String, String)> = Vec::new();
    let mut pending = false;
    let mut noted: Vec<String> = Vec::new();
    for row in rows.iter().filter(|r| r.get("status").and_then(Value::as_str) == Some("ready")) {
        let Some(record) = row.get("id").and_then(Value::as_str) else { continue };
        let granted_ids: Vec<&str> = row
            .get("vault_ids")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mine: Vec<&KeptGrant> = cache.emergency.iter().filter(|k| k.record == record).collect();
        // Vaults this PC granted that are gone from it (no vault of the list has their id, and the
        // file they had is gone too): their grants go.
        for k in &mine {
            let gone = k.vault_id != vault_id
                && !listed.contains(&k.vault_id)
                && !k.path.is_empty()
                && !std::path::Path::new(&k.path).exists();
            if gone && with_api(app, |api, _| api.emergency_grant_remove(record, &k.vault_id)).is_ok() {
                dropped.push((record.to_string(), k.vault_id.clone()));
            }
        }
        let parsed = |k: &KeptGrant| serde_json::from_value::<pass_core::EmergencyGrant>(k.grant.clone()).ok();
        let kept = mine.iter().find(|k| k.vault_id == vault_id).and_then(|k| parsed(k));
        let current = kept.as_ref().map(|g| vault.emergency_grant_current(g.clone()));
        let upgrade = grant_upgrade_due(row, &vault_id, kept.as_ref());
        if grant_step(linked, granted_ids.contains(&vault_id.as_str()), current, upgrade) == GrantStep::Keep {
            continue;
        }
        // The contact the owner confirmed: the fingerprint of any grant of this record made here.
        let Some(confirmed) = mine.iter().filter_map(|k| parsed(k)).map(|g| g.contact_fingerprint).next() else {
            // Set up on another device: that device (or a new setup here) grants it.
            crate::applog::plog!("emergency access: a record set up elsewhere was not renewed here");
            continue;
        };
        let Ok(stored) = with_api(app, |api, _| api.emergency_keys(record)) else { continue };
        if stored.keys.verify().is_err() || !same_fingerprint(&stored.keys.fingerprint(), &confirmed) {
            // The contact's keys changed: the owner confirms them again before any new grant.
            crate::applog::plog!("emergency access: the contact's keys changed; not renewed");
            continue;
        }
        let access = if row.get("access").and_then(Value::as_str) == Some("full") {
            EmergencyAccess::Full
        } else {
            EmergencyAccess::View
        };
        let wait = row
            .get("wait_hours")
            .and_then(Value::as_u64)
            .map(|w| w as u32)
            .unwrap_or(168)
            .clamp(1, pass_core::EMERGENCY_MAX_WAIT_HOURS);
        if stored.keys.has_kem() && !noted.iter().any(|r| r == record) {
            noted.push(record.to_string());
        }
        let seen = noted.iter().any(|r| r == record) || kem_seen(&cache, record, Some(row));
        let created = match vault.emergency_grant_checked(&me.id, stored.keys, access, wait, seen) {
            Ok(c) => c,
            Err(e) => {
                // A contact whose quantum-resistant key went missing: the grant stays as it is.
                crate::applog::plog!("emergency access: not renewed: {e}");
                continue;
            }
        };
        match with_api(app, |api, _| api.emergency_grant(record, &created, cloud.as_deref())) {
            Ok(_) => added.push(KeptGrant {
                record: record.to_string(),
                vault_id: vault_id.clone(),
                grant: serde_json::to_value(&created.grant).unwrap_or_default(),
                path: path.clone(),
            }),
            Err(_) => pending = true,
        }
    }
    device::update(&me.id, |c| {
        c.emergency.retain(|k| !dropped.iter().any(|(r, v)| *r == k.record && *v == k.vault_id));
        for a in &added {
            c.emergency.retain(|k| !(k.record == a.record && k.vault_id == a.vault_id));
            c.emergency.push(a.clone());
        }
        // This vault's file now (it may have moved since it was granted).
        for k in c.emergency.iter_mut().filter(|k| k.vault_id == vault_id) {
            k.path = path.clone();
        }
        c.emergency_pending = pending;
        for r in &noted {
            if !c.emergency_kem.contains(r) {
                c.emergency_kem.push(r.clone());
            }
        }
    })?;
    Ok(())
}

#[tauri::command]
pub async fn emergency_remove(app: AppHandle, grant_id: String) -> Res<Value> {
    blocking(move || with_api(&app, |api, _| api.emergency_remove(&grant_id)).map(|_| json!({})))
        .await
}

#[tauri::command]
pub async fn emergency_request(app: AppHandle, grant_id: String) -> Res<Value> {
    blocking(move || with_api(&app, |api, _| api.emergency_request(&grant_id)).map(|_| json!({})))
        .await
}

#[tauri::command]
pub async fn emergency_answer(app: AppHandle, grant_id: String, approve: bool) -> Res<Value> {
    blocking(move || {
        with_api(&app, |api, _| api.emergency_answer(&grant_id, approve)).map(|_| json!({}))
    })
    .await
}

/// The released grants of a record: `grants` (one per vault), else the single grant older services
/// send. `(vault_id, grant, release_secret, on_cloud)`.
fn released_grants(release: &Value) -> Res<Vec<Released>> {
    let one = |g: &Value, secret: Option<&Value>, cloud: bool| -> Option<Released> {
        let grant: pass_core::EmergencyGrant = serde_json::from_value(g.clone()).ok()?;
        let secret = zeroize::Zeroizing::new(secret?.as_str()?.to_string());
        Some((grant.vault_id.clone(), grant, secret, cloud))
    };
    let mut out = Vec::new();
    if let Some(list) = release.get("grants").and_then(Value::as_array).filter(|l| !l.is_empty()) {
        for g in list {
            let cloud = g.get("download").is_some_and(|d| !d.is_null());
            if let Some(x) = g.get("grant").and_then(|grant| one(grant, g.get("release_secret"), cloud)) {
                out.push(x);
            }
        }
    } else if let Some(x) = release.get("grant").and_then(|g| one(g, release.get("release_secret"), true)) {
        out.push(x);
    }
    if out.is_empty() {
        return Err(tr!("errors.emergency_not_released"));
    }
    Ok(out)
}

/// As a contact, once released: opens every granted Passyble Cloud vault of the owner, memory only
/// (gone at the next lock). View access is read-only; full may edit, copy out or keep it
/// ([`emergency_keep`]). Vaults kept elsewhere open from a handed-over copy ([`emergency_open_file`]).
#[tauri::command]
pub async fn emergency_open(app: AppHandle, grant_id: String) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let home = state.vault()?;
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let release = with_api(&app, |api, _| api.emergency_release(&grant_id))?;
        let grants = released_grants(&release)?;
        let keyset = home
            .user_keyset(&me.id)
            .map_err(pass_err)?
            .ok_or_else(|| tr!("errors.teams_keys_missing"))?;
        let several = release.get("grants").and_then(Value::as_array).is_some_and(|g| !g.is_empty());
        let mut opened = 0;
        let mut opened_ids: Vec<String> = Vec::new();
        let mut read_only = true;
        let mut elsewhere = 0;
        let mut last_error = None;
        for (vault_id, grant, secret, on_cloud) in grants {
            if !on_cloud {
                elsewhere += 1;
                continue;
            }
            let file = if several {
                with_api(&app, |api, _| api.emergency_vault_of(&grant_id, &vault_id))
            } else {
                with_api(&app, |api, _| api.emergency_vault(&grant_id))
            };
            let file = match file {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            match pass_core::Vault::open_emergency(file, grant.clone(), &secret, &keyset, &state.settings().device_id) {
                Ok(vault) => {
                    read_only &= vault.is_read_only();
                    let owner = release
                        .pointer("/vault/owner")
                        .and_then(Value::as_str)
                        .unwrap_or(&grant.owner)
                        .to_string();
                    opened_ids.push(vault.vault_id());
                    crate::teams_vaults::add_emergency_vault(&app, &owner, vault)?;
                    opened += 1;
                }
                Err(e) => last_error = Some(pass_err(e)),
            }
        }
        if opened == 0 && elsewhere == 0 {
            return Err(last_error.unwrap_or_else(|| tr!("errors.emergency_not_released")));
        }
        Ok(json!({ "opened": opened, "vault_ids": opened_ids, "read_only": read_only, "elsewhere": elsewhere }))
    })
    .await
}

#[tauri::command]
pub async fn emergency_open_file(app: AppHandle, grant_id: String) -> Res<Value> {
    use tauri::Manager;
    use tauri_plugin_dialog::DialogExt;
    blocking(move || {
        let state = app_state(&app);
        let home = state.vault()?;
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let _open = crate::front::own_dialog();
        let mut dialog = app.dialog().file().set_title(tr!("emergency.open_copy_title")).add_filter("Passyble", &["vault"]);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_pick_file().and_then(|p| p.into_path().ok()) else {
            return Ok(json!({ "opened": 0 }));
        };
        let file = std::fs::read(&path).map_err(crate::errors::file_not_read)?;
        let release = with_api(&app, |api, _| api.emergency_release(&grant_id))?;
        let keyset = home
            .user_keyset(&me.id)
            .map_err(pass_err)?
            .ok_or_else(|| tr!("errors.teams_keys_missing"))?;
        let mut last = tr!("emergency.copy_not_granted");
        for (_, grant, secret, _) in released_grants(&release)? {
            match pass_core::Vault::open_emergency(file.clone(), grant.clone(), &secret, &keyset, &state.settings().device_id) {
                Ok(vault) => {
                    let read_only = vault.is_read_only();
                    let id = vault.vault_id();
                    crate::teams_vaults::add_emergency_vault(&app, &grant.owner, vault)?;
                    return Ok(json!({ "opened": 1, "vault_ids": [id], "read_only": read_only }));
                }
                Err(pass_core::PassError::InvalidInput(_)) => {}
                Err(e) => last = pass_err(e),
            }
        }
        Err(last)
    })
    .await
}

/// As a contact with full access: keeps an opened vault of the owner as a vault of the contact's own,
/// linked to the contact's Passyble password. The owner's account key is never involved; the
/// contact's own key must be open (`password`, else `account_password_needed`).
#[tauri::command]
pub async fn emergency_keep(app: AppHandle, vault_id: String, password: Option<String>) -> Res<Value> {
    use tauri::Manager;
    use tauri_plugin_dialog::DialogExt;
    let password = password.map(zeroize::Zeroizing::new);
    blocking(move || {
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let (owner, vault) = crate::teams_vaults::emergency_vault(&vault_id).ok_or_else(|| tr!("errors.emergency_not_released"))?;
        if vault.is_read_only() {
            return Err(tr!("emergency.keep_view_only"));
        }
        let ak = crate::account_keys::key_now(&app, &me.id, password.as_deref().map(|p| p.as_str()))?;
        let _open = crate::front::own_dialog();
        let mut dialog = app
            .dialog()
            .file()
            .set_title(tr!("emergency.keep_title"))
            .set_file_name(format!("{}.vault", tr!("emergency.keep_file_name", owner = owner)))
            .add_filter("Passyble", &["vault"]);
        if let Some(main) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&main);
        }
        let Some(path) = dialog.blocking_save_file().and_then(|p| p.into_path().ok()) else {
            return Ok(json!({ "kept": false }));
        };
        let path = crate::commands::normalize_vault_path(&path.to_string_lossy())?;
        vault.link_to_account(&ak).map_err(pass_err)?;
        if let Some(copy) = crate::account_keys::device::load(&me.id).recovery {
            let _ = vault.set_account_recovery(copy.rec_id, copy.wrap);
        }
        crate::vaults::write_vault_file(&path, &vault)?;
        let name = tr!("teams_rs.emergency_label", owner = owner);
        let (agent, id) = crate::commands::prepare_agent(&app, path, Some(name), None)?;
        agent.unlock_with_account_key(&ak).map_err(pass_err)?;
        let state = app_state(&app);
        state.update_settings(|s| {
            if let Some(v) = s.vaults.iter_mut().find(|v| v.id == id) {
                v.linked_account = Some(me.id.clone());
            }
            Ok(())
        })?;
        crate::vaults::mark_opened(&state, &id);
        Ok(json!({ "kept": true, "id": id }))
    })
    .await
}

fn is_team(app: &AppHandle, org: &str) -> Res<()> {
    match crate::teams::cached_org(app, org) {
        Some(o) if o.kind == "team" => Ok(()),
        Some(_) => Err(tr!("errors.admin_recovery_teams_only")),
        None => Err(tr!("errors.teams_not_in_org")),
    }
}

/// A Team, or a Family (a Family member opts in to admin recovery of the account key).
fn is_team_or_family(app: &AppHandle, org: &str) -> Res<()> {
    match crate::teams::cached_org(app, org) {
        Some(o) if o.kind == "team" || o.kind == "family" => Ok(()),
        Some(_) => Err(tr!("errors.admin_recovery_teams_only")),
        None => Err(tr!("errors.teams_not_in_org")),
    }
}

pub(crate) fn org_keys(app: &AppHandle, org: &str, account: &str) -> Res<PublicKeys> {
    let stored = with_api(app, |api, _| api.keys_of(org, account))?;
    stored
        .keys
        .verify()
        .map_err(|_| tr!("errors.teams_bad_keys"))?;
    if stored.keys.account != account {
        return Err(tr!("errors.teams_bad_keys"));
    }
    Ok(crate::known_keys::strongest(stored.keys))
}

fn recovery_key(
    app: &AppHandle,
    org: &str,
    info: &Value,
) -> Res<(pass_core::OrgRecoveryKey, PublicKeys)> {
    let key: pass_core::OrgRecoveryKey =
        serde_json::from_value(info.get("key").cloned().unwrap_or_default())
            .map_err(|_| tr!("errors.admin_recovery_not_offered"))?;
    let creator = org_keys(app, org, &key.created_by)?;
    Ok((key, creator))
}

#[tauri::command]
pub async fn admin_recovery_status(app: AppHandle) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let enrolled = state
            .quiet_vault()
            .map(|v| v.admin_recovery_enrollments())
            .unwrap_or_default();
        let orgs = state.settings().teams.map(|t| t.orgs).unwrap_or_default();
        let mut out = Vec::new();
        for org in orgs.iter().filter(|o| o.kind == "team") {
            let mine = enrolled.iter().find(|e| e.org == org.id);
            let info = with_api(&app, |api, _| api.recovery(&org.id)).unwrap_or_default();
            let (quantum, upgrade_pending) = quantum_enrollment(&info);
            out.push(json!({
                "org": org.id, "name": org.name,
                "quantum": quantum,
                "upgrade_pending": mine.is_some() && upgrade_pending,
                "enrolled": mine.is_some(),
                "enrolled_at": mine.map(|e| e.enrolled_at),
                "available": info.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                    && info.get("key").is_some_and(|k| !k.is_null()),
                "requests": info.get("requests").cloned().unwrap_or(json!([])),
            }));
        }
        let log = state
            .quiet_vault()
            .map(|v| v.admin_recovery_log())
            .unwrap_or_default();
        Ok(json!({ "orgs": out, "log": serde_json::to_value(log).unwrap_or_default() }))
    })
    .await
}

/// Opts the home vault in to the Team's admin-assisted recovery. Compare first: the admin who
/// made the Team's recovery key must be pinned in the home vault; until then the answer is `{
/// needs_compare }` with their fingerprint, and nothing is wrapped. Called again with
/// `fingerprint` (what the member compared with that admin) they are pinned, then enrolled.
#[tauri::command]
pub async fn admin_recovery_enroll(
    app: AppHandle,
    org: String,
    fingerprint: Option<String>,
) -> Res<Value> {
    blocking(move || {
        is_team(&app, &org)?;
        let state = app_state(&app);
        let vault = state.vault()?;
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let info = with_api(&app, |api, _| api.recovery(&org))?;
        let (key, creator) = recovery_key(&app, &org, &info)?;
        let mut pinned = false;
        let compare =
            crate::contact_pins::check(&vault, &creator, fingerprint.as_deref(), &mut pinned)?;
        if pinned {
            state.require_agent()?.save().map_err(pass_err)?;
        }
        if let Some(c) = compare {
            return Ok(json!({ "needs_compare": c }));
        }
        let enrollment = vault
            .admin_recovery_enroll(key, creator, &me.id, OrgKind::Team)
            .map_err(pass_err)?;
        with_api(&app, |api, _| api.recovery_enroll(&org, &enrollment))?;
        state.require_agent()?.save().map_err(pass_err)?;
        Ok(json!({}))
    })
    .await
}

#[tauri::command]
pub async fn admin_recovery_withdraw(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        let vault = state.vault()?;
        vault.admin_recovery_withdraw(&org).map_err(pass_err)?;
        state.require_agent()?.save().map_err(pass_err)?;
        // The vault no longer holds the wrap; the service's copy goes too (best effort).
        if with_api(&app, |api, _| api.recovery_withdraw(&org)).is_err() {
            crate::applog::plog!("admin recovery: the withdrawal was not sent to the service");
        }
        Ok(json!({}))
    })
    .await
}

/// `Pass/AdminRecovery/<request id>`: the request's one-time secret until it is used.
pub(crate) fn secret_name(request_id: &str) -> String {
    format!(
        "Pass/AdminRecovery/{}",
        crate::teams_api::segment(request_id)
    )
}

/// Forgot the master password (works locked): asks the Team's admins to approve a recovery of the
/// active vault. The one-time secret stays on this PC. `code` is the request's comparison code
/// ([`pass_core::recovery_request_code`], from the request made here, never from the service), which
/// the member reads out to an admin on a call; the admin types it to approve.
#[tauri::command]
pub async fn admin_recovery_request(
    app: AppHandle,
    org: String,
    account: Option<String>,
) -> Res<Value> {
    blocking(move || {
        is_team(&app, &org)?;
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let account = account.filter(|a| !a.trim().is_empty()).unwrap_or(me.id);
        let info = with_api(&app, |api, _| api.recovery(&org))?;
        let vault_id = info
            .pointer("/enrollment/vault_id")
            .and_then(Value::as_str)
            .ok_or_else(|| tr!("errors.admin_recovery_not_enrolled"))?
            .to_string();
        let request =
            pass_core::admin_recovery_request(&org, &account, &vault_id).map_err(pass_err)?;
        crate::account::store().set(&secret_name(&request.request.request_id), &request.secret)?;
        if let Err(e) = with_api(&app, |api, _| api.recovery_request(&org, &request.request)) {
            crate::account::store().delete(&secret_name(&request.request.request_id));
            return Err(e);
        }
        let code = pass_core::recovery_request_code(request.request.clone()).map_err(pass_err)?;
        Ok(json!({ "request_id": request.request.request_id, "code": code }))
    })
    .await
}

#[tauri::command]
pub async fn admin_recovery_finish(
    app: AppHandle,
    org: String,
    request_id: String,
    new_password: String,
) -> Res<Value> {
    blocking(move || {
        let state = app_state(&app);
        check_new_master_password(&state, &new_password, &[], true)?;
        crate::teams::check_master_password(&app, &new_password)?;
        let status = with_api(&app, |api, _| {
            api.recovery_request_status(&org, &request_id)
        })?;
        let approval: pass_core::RecoveryApproval =
            match status.get("approval").filter(|a| !a.is_null()) {
                Some(a) => serde_json::from_value(a.clone())
                    .map_err(|_| tr!("errors.teams_unexpected_answer"))?,
                None => return Err(tr!("errors.admin_recovery_waiting")),
            };
        let approver = org_keys(&app, &org, &approval.approved_by)?;
        let secret = crate::account::store()
            .get(&secret_name(&request_id))
            .ok_or_else(|| tr!("errors.admin_recovery_other_pc"))?;
        let agent = state.require_agent()?;
        let id = crate::vaults::active_id(&state)?;
        let path = agent.config().vault_path;
        let bytes = std::fs::read(&path)
            .map_err(|e| crate::errors::logged(tr!("errors.vault_not_read"), "read vault", e))?;
        let vault = pass_core::Vault::unlock_with_admin_recovery(
            bytes,
            approval.clone(),
            &secret,
            approver.clone(),
            &state.settings().device_id,
        )
        .map_err(pass_err)?;
        // The new password gives the vault a new key: the enrolment just used, the recovery code and the
        // emergency grants held the old one.
        let before = crate::password_change::before(&vault);
        vault
            .change_master_password(new_password.clone())
            .map_err(pass_err)?;
        let file = vault.serialize().map_err(pass_err)?;
        // Temp file, flush, rename: a crash or a full disk never leaves half a vault.
        pass_agent::store::write_file_atomically(&path, &file)
            .map_err(crate::errors::file_not_saved)?;
        agent
            .unlock_with_key(vault.export_vault_key())
            .map_err(pass_err)?;
        crate::account::store().delete(&secret_name(&request_id));
        if with_api(&app, |api, _| api.recovery_complete(&org, &request_id)).is_err() {
            crate::applog::plog!("admin recovery: the completion was not sent to the service");
        }
        crate::teams::note_master_password(&new_password);
        let mut result = after_password_unlock(&state, &agent, &id);
        let _ = crate::background::sync_now(&app);
        crate::password_change::after_change(&app, &agent, &id, &before, &mut result);
        result["unlocked"] = json!(true);
        result["approved_by"] = json!(approval.approved_by);
        result["approver_fingerprint"] = json!(approver.fingerprint());
        Ok(result)
    })
    .await
}

/// The recovery key an enrolment names (`key_id`): the organisation's current key (`info.key`), or
/// the classic key a quantum-resistant one replaces (`info.previous_key`), which the service keeps
/// until every member enrolled again. Else the current key (the core then says the enrolment is
/// stale).
pub fn key_for_enrollment(info: &Value, key_id: &str) -> Option<pass_core::OrgRecoveryKey> {
    let keys: Vec<pass_core::OrgRecoveryKey> = ["key", "previous_key"]
        .iter()
        .filter_map(|k| info.get(*k).filter(|v| !v.is_null()))
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    let first = keys.first().cloned();
    keys.into_iter().find(|k| k.key_id == key_id).or(first)
}

/// From an organisation's recovery overview: whether its key is quantum-resistant, and whether
/// this member's enrolment still names the key it replaces (enrolled again at the next unlock).
pub fn quantum_enrollment(info: &Value) -> (bool, bool) {
    let quantum = info.get("quantum_resistant").and_then(Value::as_bool) == Some(true);
    let stale = info
        .get("enrollment")
        .filter(|e| !e.is_null())
        .is_some_and(|e| e.get("current").and_then(Value::as_bool) == Some(false));
    (quantum, quantum && stale)
}

/// What an admin sees about the organisation's recovery key: `state` is `none` (no key), `classic`
/// (a service that doesn't report it, or a key holder left), `waiting` (`admins`: who still has to
/// update Passyble), `ready` (every admin updated: an admin's app makes the quantum-resistant key)
/// or `quantum` (with `upgrade`: how many members enrolled again, while the old key is kept).
pub fn recovery_quantum_row(info: &Value) -> Value {
    let Some(key) = info.get("key").filter(|k| !k.is_null()) else {
        return json!({ "state": "none" });
    };
    let quantum = info
        .get("quantum_resistant")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| key.get("v").and_then(Value::as_u64) == Some(2));
    if quantum {
        return json!({ "state": "quantum", "upgrade": info.get("upgrade").cloned().unwrap_or(Value::Null) });
    }
    let Some(without) = info.get("admins_without_kem").and_then(Value::as_array) else {
        return json!({ "state": "classic" });
    };
    if info.get("key_holders_left").and_then(Value::as_bool) == Some(true) {
        return json!({ "state": "classic" });
    }
    if !without.is_empty() {
        let admins: Vec<Value> = without
            .iter()
            .filter_map(|a| a.get("email").or_else(|| a.get("account")).cloned())
            .collect();
        return json!({ "state": "waiting", "admins": admins });
    }
    json!({ "state": "ready" })
}

/// The quantum-resistant status of `org`'s recovery key for its admins ([`recovery_quantum_row`]).
/// Once every admin updated, the first admin's app that holds the key makes the quantum-resistant
/// one: in the background when it can (`upgrade` unset: a refusal leaves `ready`), or with `upgrade`
/// (after a fresh sign-in, `reauth_required` otherwise). Every other admin must be compared first:
/// `{ needs_compare }` until then, and `fingerprint` pins the first one not compared yet.
#[tauri::command]
pub async fn org_admin_recovery_quantum(
    app: AppHandle,
    org: String,
    upgrade: Option<bool>,
    fingerprint: Option<String>,
) -> Res<Value> {
    blocking(move || {
        is_team_or_family(&app, &org)?;
        let info = with_api(&app, |api, _| api.recovery(&org))?;
        let row = recovery_quantum_row(&info);
        if row["state"] != "ready" {
            return Ok(row);
        }
        match upgrade_recovery_key(&app, &org, &info, fingerprint.as_deref()) {
            Ok(r) => Ok(r),
            Err(e) if upgrade != Some(true) && e != "reauth_required" => {
                crate::applog::plog!("admin recovery: the quantum-resistant key wasn't made: {e}");
                Ok(row)
            }
            Err(e) if upgrade != Some(true) => {
                let _ = e;
                Ok(row)
            }
            Err(e) => Err(e),
        }
    })
    .await
}

fn upgrade_recovery_key(app: &AppHandle, org: &str, info: &Value, fingerprint: Option<&str>) -> Res<Value> {
    let me = crate::account::signed_in(app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
    let key: pass_core::OrgRecoveryKey = serde_json::from_value(info.get("key").cloned().unwrap_or_default())
        .map_err(|_| tr!("errors.admin_recovery_not_offered"))?;
    if !key.wraps.iter().any(|w| w.admin == me.id) {
        // An admin who holds the key finishes it.
        return Ok(json!({ "state": "ready", "holder": false }));
    }
    let state = app_state(app);
    let home = state.vault()?;
    let keyset = home
        .user_keyset(&me.id)
        .map_err(pass_err)?
        .ok_or_else(|| tr!("errors.teams_keys_missing"))?;
    let mut admins = Vec::new();
    for w in key.wraps.iter().filter(|w| w.admin != me.id) {
        admins.push(org_keys(app, org, &w.admin)?);
    }
    let mut everyone = admins.clone();
    everyone.push(keyset.public_keys());
    if !pass_core::org_recovery_upgrade_ready(key.clone(), everyone.clone()) {
        let waiting: Vec<String> = everyone.iter().filter(|k| !k.has_kem()).map(|k| k.account.clone()).collect();
        return Ok(json!({ "state": "waiting", "admins": waiting }));
    }
    let mut pinned = false;
    let mut compared = fingerprint;
    for admin in &admins {
        let unpinned = crate::contact_pins::to_compare(admin, &crate::contact_pins::status_of(&home, admin)).is_some();
        if !unpinned {
            continue;
        }
        if let Some(c) = crate::contact_pins::check(&home, admin, compared.take(), &mut pinned)? {
            if pinned {
                state.require_agent()?.save().map_err(pass_err)?;
            }
            return Ok(json!({ "state": "ready", "needs_compare": [c] }));
        }
    }
    if pinned {
        state.require_agent()?.save().map_err(pass_err)?;
    }
    let kind = match crate::teams::cached_org(app, org) {
        Some(o) if o.kind == "family" => OrgKind::Family,
        _ => OrgKind::Team,
    };
    let new_key = pass_core::org_recovery_create(&keyset, org, kind, admins, &home).map_err(pass_err)?;
    if !pass_core::org_recovery_quantum_resistant(new_key.clone()) {
        return Err(tr!("errors.teams_unexpected_answer"));
    }
    let sent = with_api(app, |api, _| {
        Ok(api.recovery_put_key(org, &new_key).map_err(|e| (e.code().to_string(), e.message())))
    })?;
    match sent {
        Ok(_) => Ok(json!({ "state": "quantum", "upgraded": true })),
        Err((code, _)) if code == "reauth_required" => Err("reauth_required".into()),
        Err((_, message)) => Err(message),
    }
}

/// After an unlock: enrols again, in the background, every enrolment that still names the classic
/// key a quantum-resistant one replaced (the home vault's, or the account key's when it is in memory),
/// with the same admin the member compared before. Signed with the account key when it is here, so
/// no fresh sign-in is needed. An admin not compared, or a step refused, leaves "Turn on again".
fn recovery_reenroll(app: &AppHandle) -> Res<()> {
    let Some(me) = crate::account::signed_in(app) else {
        return Ok(());
    };
    let state = app_state(app);
    let Ok(home) = state.quiet_vault() else {
        return Ok(());
    };
    if home.is_shared() || home.is_read_only() {
        return Ok(());
    }
    let orgs = state.settings().teams.map(|t| t.orgs).unwrap_or_default();
    for org in orgs.iter().filter(|o| o.kind == "team" || o.kind == "family") {
        let Ok(info) = with_api(app, |api, _| api.recovery(&org.id)) else { continue };
        if quantum_enrollment(&info) != (true, true)
            || info.pointer("/enrollment/locked_at").is_some_and(|l| !l.is_null())
        {
            continue;
        }
        let vault_id = info.pointer("/enrollment/vault_id").and_then(Value::as_str).unwrap_or_default().to_string();
        let Ok((key, creator)) = recovery_key(app, &org.id, &info) else { continue };
        if crate::contact_pins::to_compare(&creator, &crate::contact_pins::status_of(&home, &creator)).is_some() {
            continue;
        }
        let kind = if org.kind == "family" { OrgKind::Family } else { OrgKind::Team };
        let ak = crate::account_keys::held_now(app, &me.id);
        let enrollment = if let Some(ak_id) = vault_id.strip_prefix("ak:") {
            let Some(ak) = ak.as_ref().filter(|a| a.ak_id() == ak_id) else { continue };
            ak.admin_recovery_enroll(key, creator, kind, &home).map_err(pass_err)?
        } else {
            if home.vault_id() != vault_id {
                continue;
            }
            let e = home.admin_recovery_enroll(key, creator, &me.id, kind).map_err(pass_err)?;
            state.require_agent()?.save().map_err(pass_err)?;
            e
        };
        let sent = match &ak {
            Some(ak) => with_api(app, |api, _| {
                crate::account_keys::api::signed(
                    api,
                    ak,
                    "PUT",
                    &format!("/orgs/{}/recovery/enrollment", crate::teams_api::segment(&org.id)),
                    &json!({ "enrollment": serde_json::to_value(&enrollment).unwrap_or_default() }),
                )
            }),
            None => with_api(app, |api, _| api.recovery_enroll(&org.id, &enrollment)),
        };
        if let Err(e) = sent {
            crate::applog::plog!("admin recovery: an enrolment wasn't sent again: {e}");
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn org_admin_recovery_requests(app: AppHandle, org: String) -> Res<Value> {
    blocking(move || {
        is_team_or_family(&app, &org)?;
        let answer = with_api(&app, |api, _| api.recovery(&org))?;
        Ok(answer.get("pending").cloned().unwrap_or(json!([])))
    })
    .await
}

/// Approves the waiting request `pending` by `admin`, with `code`: what the member read out from their
/// screen. The core checks it against the request it approves, so a request whose key the service
/// swapped is refused (`recovery.code_mismatch`). The code is never worked out for the admin.
fn approve_pending(
    key: pass_core::OrgRecoveryKey,
    admin: &pass_core::UserKeyset,
    pending: &Value,
    code: &str,
) -> Res<pass_core::RecoveryApproval> {
    if code.trim().is_empty() {
        return Err(tr!("errors.admin_recovery_code_needed"));
    }
    let request: pass_core::RecoveryRequestPublic =
        serde_json::from_value(pending.get("request").cloned().unwrap_or_default())
            .map_err(|_| tr!("errors.teams_unexpected_answer"))?;
    let enrollment: pass_core::RecoveryEnrollment =
        serde_json::from_value(pending.get("enrollment").cloned().unwrap_or_default())
            .map_err(|_| tr!("errors.teams_unexpected_answer"))?;
    pass_core::admin_recovery_approve(key, admin, enrollment, request, code).map_err(pass_err)
}

#[tauri::command]
pub async fn org_admin_recovery_approve(
    app: AppHandle,
    org: String,
    request_id: String,
    approve: Option<bool>,
    code: Option<String>,
) -> Res<Value> {
    blocking(move || {
        is_team_or_family(&app, &org)?;
        if approve == Some(false) {
            with_api(&app, |api, _| api.recovery_deny(&org, &request_id))?;
            return Ok(json!({}));
        }
        let state = app_state(&app);
        let home = state.vault()?;
        let me =
            crate::account::signed_in(&app).ok_or_else(|| tr!("errors.teams_sign_in_first"))?;
        let keyset = home
            .user_keyset(&me.id)
            .map_err(pass_err)?
            .ok_or_else(|| tr!("errors.teams_keys_missing"))?;
        let info = with_api(&app, |api, _| api.recovery(&org))?;
        let pending = info
            .get("pending")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|p| p.get("id").and_then(Value::as_str) == Some(request_id.as_str()))
            })
            .cloned()
            .ok_or_else(|| tr!("errors.item_not_found"))?;
        // The key the member's enrolment names: the current one, or the classic key a
        // quantum-resistant one is replacing while members enrol again.
        let key_id = pending
            .pointer("/enrollment/key_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key = key_for_enrollment(&info, key_id)
            .ok_or_else(|| tr!("errors.admin_recovery_not_offered"))?;
        let approval = approve_pending(key, &keyset, &pending, code.as_deref().unwrap_or(""))?;
        with_api(&app, |api, _| {
            api.recovery_approve(&org, &request_id, &approval)
        })?;
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_trusted_contact_outside_a_family_publishes_keys_once_named() {
        let answer = |status: &str, kem: Value| json!({ "as_owner": [], "as_contact": [{ "id": "emc_1", "status": status, "contact_kem": kem }] });
        assert!(contact_keys_due(&answer("accepted", json!(false))));
        assert!(contact_keys_due(&answer("ready", json!(false))), "a classic key: the quantum-resistant part is missing");
        assert!(!contact_keys_due(&answer("accepted", json!(true))));
        assert!(!contact_keys_due(&answer("invited", json!(false))), "not accepted yet");
        assert!(!contact_keys_due(&answer("accepted", Value::Null)), "a service that doesn't say");
        assert!(!contact_keys_due(&json!({ "as_owner": [{ "status": "accepted", "contact_kem": false }], "as_contact": [] })));
    }

    #[test]
    fn emergency_rows_keep_the_services_millisecond_times() {
        let row = json!({
            "id": "em_1", "status": "requested", "owner_email": "owner@example.com",
            "contact_email": "contact@example.com", "wait_hours": 48,
            "requested_at": 1_700_000_000_000_i64, "release_at": 1_700_172_800_000_i64,
        });
        let out = emergency_row(&row);
        assert_eq!(out["release_at"], 1_700_172_800_000_i64);
        assert_eq!(out["requested_at"], 1_700_000_000_000_i64);
        assert!(out.get("available_at").is_none());
        assert_eq!(out["grant_id"], "em_1");
        assert_eq!(out["state"], "requested");
        assert_eq!(emergency_row(&json!({ "status": "released" }))["state"], "available");
    }

    use super::*;

    /// A Team with a recovery key by Alice, and Mia's account key enrolled with it (Mia compared
    /// Alice's fingerprint). Demo keys only.
    fn recovery_org() -> (
        pass_core::UserKeyset,
        pass_core::OrgRecoveryKey,
        std::sync::Arc<pass_core::AccountKey>,
        pass_core::RecoveryEnrollment,
    ) {
        let alice = pass_core::UserKeyset::generate("acc_alice").unwrap();
        let admins_home = crate::contact_pins::tests::home();
        let key =
            pass_core::org_recovery_create(&alice, "org_acme", OrgKind::Team, vec![], &admins_home)
                .unwrap();
        let mia_home = crate::contact_pins::tests::home();
        crate::contact_pins::tests::pin(&mia_home, &alice.public_keys());
        let ak = pass_core::AccountKey::generate("acc_mia".into()).unwrap();
        let enrollment = ak
            .admin_recovery_enroll(key.clone(), alice.public_keys(), OrgKind::Team, &mia_home)
            .unwrap();
        (alice, key, ak, enrollment)
    }

    fn pending_of(request: &pass_core::RecoveryRequestPublic, e: &pass_core::RecoveryEnrollment) -> Value {
        json!({ "id": request.request_id, "request": request, "enrollment": e })
    }

    #[test]
    fn the_admin_approves_with_the_code_the_member_reads_out() {
        let (alice, key, ak, enrollment) = recovery_org();
        let req =
            pass_core::admin_recovery_request("org_acme", "acc_mia", &enrollment.vault_id).unwrap();
        let code = pass_core::recovery_request_code(req.request.clone()).unwrap();
        let pending = pending_of(&req.request, &enrollment);
        // No code, or another one: nothing is approved.
        assert!(approve_pending(key.clone(), &alice, &pending, "  ").is_err());
        assert!(approve_pending(key.clone(), &alice, &pending, "AAAA-BBBB-CCCC-DDDD").is_err());
        // The code as read out (case and dashes don't matter): approved, and Mia opens it.
        let typed = code.replace('-', " ").to_lowercase();
        let approval = approve_pending(key, &alice, &pending, &typed).unwrap();
        let opened =
            pass_core::account_key_from_admin_recovery(approval, req.secret.to_string(), alice.public_keys())
                .unwrap();
        assert_eq!(opened.ak_id(), ak.ak_id());
    }

    /// A breached service swaps the one-time key in Mia's request for its own before the admin
    /// sees it: the code Mia reads out doesn't match the request the admin would approve, so
    /// nothing is sealed to the service's key.
    #[test]
    fn attack_a_swapped_request_key_is_not_approved() {
        let (alice, key, _ak, enrollment) = recovery_org();
        let mine =
            pass_core::admin_recovery_request("org_acme", "acc_mia", &enrollment.vault_id).unwrap();
        let read_out = pass_core::recovery_request_code(mine.request.clone()).unwrap();
        let theirs =
            pass_core::admin_recovery_request("org_acme", "acc_mia", &enrollment.vault_id).unwrap();
        let mut swapped = mine.request.clone();
        swapped.enc_pub = theirs.request.enc_pub.clone();
        let err = approve_pending(key.clone(), &alice, &pending_of(&swapped, &enrollment), &read_out)
            .unwrap_err();
        let core = pass_core::admin_recovery_approve(key, &alice, enrollment, swapped, &read_out)
            .unwrap_err();
        match &core {
            pass_core::PassError::Crypto(m) => {
                assert!(pass_core::core_message_is(m.clone(), "recovery.code_mismatch".into()))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(err, pass_err(core));
    }

    #[test]
    fn a_vault_open_renews_missing_and_stale_grants_only() {
        // A linked vault the record doesn't cover yet (linked later): granted.
        assert_eq!(grant_step(true, false, None, false), GrantStep::Renew);
        // Covered, and the grant made here still holds its key: nothing to do.
        assert_eq!(grant_step(true, true, Some(true), false), GrantStep::Keep);
        // A new vault key (a separate password, a rotation): renewed.
        assert_eq!(grant_step(true, true, Some(false), false), GrantStep::Renew);
        assert_eq!(grant_step(false, true, Some(false), false), GrantStep::Renew);
        // Covered by a grant another device made: left as it is.
        assert_eq!(grant_step(true, true, None, false), GrantStep::Keep);
        // A separate-password vault the owner didn't tick: never granted by itself.
        assert_eq!(grant_step(false, false, None, false), GrantStep::Keep);
        // A classic grant for a contact who now has a quantum-resistant key: granted again.
        assert_eq!(grant_step(true, true, Some(true), true), GrantStep::Renew);
        assert_eq!(grant_step(false, true, None, true), GrantStep::Renew);
        assert_eq!(grant_step(false, false, None, true), GrantStep::Keep);
        assert!(same_fingerprint("ab-cd 12", "ABCD12"));
        assert!(!same_fingerprint("", ""));
    }

    fn grant_v(v: u32) -> pass_core::EmergencyGrant {
        serde_json::from_value(json!({
            "grant_id": "g", "vault_id": "v1", "owner": "acc_o", "contact": "acc_c",
            "contact_fingerprint": "F", "access": "view", "wait_hours": 1, "created_at": 1,
            "key_check": "k", "blob": "b", "v": v,
        }))
        .unwrap()
    }

    #[test]
    fn classic_grants_are_made_again_once_the_contact_has_a_quantum_resistant_key() {
        let row = json!({ "id": "em_1", "vault_ids": ["v1", "v2"], "quantum_vault_ids": ["v2"], "contact_kem": true });
        // Made here: the kept grant says it.
        assert!(grant_upgrade_due(&row, "v1", Some(&grant_v(1))));
        assert!(!grant_upgrade_due(&row, "v1", Some(&grant_v(2))));
        // Made elsewhere: the service's list says it.
        assert!(grant_upgrade_due(&row, "v1", None));
        assert!(!grant_upgrade_due(&row, "v2", None));
        assert!(!grant_upgrade_due(&row, "v3", None));
        // The contact hasn't updated (or an older service): nothing to do.
        let old = json!({ "id": "em_1", "vault_ids": ["v1"], "contact_kem": false });
        assert!(!grant_upgrade_due(&old, "v1", Some(&grant_v(1))));
        assert!(!grant_upgrade_due(&json!({ "vault_ids": ["v1"] }), "v1", None));
    }

    #[test]
    fn a_contact_seen_with_a_quantum_resistant_key_is_remembered() {
        use crate::account_keys::device::{Cache, KeptGrant};
        let mut cache = Cache::default();
        assert!(!kem_seen(&cache, "em_1", None));
        assert!(!kem_seen(&cache, "em_1", Some(&json!({ "contact_kem": false, "quantum_vault_ids": [] }))));
        // The service's list.
        assert!(kem_seen(&cache, "em_1", Some(&json!({ "contact_kem": true }))));
        assert!(kem_seen(&cache, "em_1", Some(&json!({ "quantum_vault_ids": ["v1"] }))));
        // A quantum-resistant grant this PC made, even if the service now says otherwise.
        cache.emergency.push(KeptGrant {
            record: "em_1".into(),
            vault_id: "v1".into(),
            grant: serde_json::to_value(grant_v(2)).unwrap(),
            path: String::new(),
        });
        assert!(kem_seen(&cache, "em_1", Some(&json!({ "contact_kem": false }))));
        assert!(!kem_seen(&cache, "em_2", None));
        // Noted from the contact's keys.
        cache.emergency_kem.push("em_2".into());
        assert!(kem_seen(&cache, "em_2", None));
        // And the core refuses the classic grant then.
        let carol = pass_core::UserKeyset::generate("acc_carol").unwrap();
        let mut stripped = carol.public_keys();
        stripped.kem_pub = None;
        stripped.sig2 = None;
        let home = crate::contact_pins::tests::home();
        assert!(home
            .emergency_grant_checked("acc_olivia", stripped.clone(), EmergencyAccess::View, 24, true)
            .is_err());
        let classic = home.emergency_grant_checked("acc_olivia", stripped, EmergencyAccess::View, 24, false).unwrap();
        assert!(!classic.grant.is_quantum_resistant());
        let quantum = home.emergency_grant("acc_olivia", carol.public_keys(), EmergencyAccess::View, 24).unwrap();
        assert!(quantum.grant.is_quantum_resistant());
        assert!(serde_json::to_value(&quantum.grant).unwrap()["v"] == 2);
    }

    #[test]
    fn admins_see_where_the_quantum_resistant_recovery_key_stands() {
        assert_eq!(recovery_quantum_row(&json!({ "key": null }))["state"], "none");
        let classic = json!({ "org": "o", "key_id": "k1" });
        // An older service that doesn't report the admins' keys: nothing is upgraded.
        assert_eq!(recovery_quantum_row(&json!({ "key": classic }))["state"], "classic");
        let waiting = recovery_quantum_row(&json!({
            "key": classic, "quantum_resistant": false, "key_holders_left": false,
            "admins_without_kem": [{ "account": "acc_bob", "email": "bob@example.com" }],
        }));
        assert_eq!(waiting["state"], "waiting");
        assert_eq!(waiting["admins"], json!(["bob@example.com"]));
        let ready = json!({ "key": classic, "quantum_resistant": false, "key_holders_left": false, "admins_without_kem": [] });
        assert_eq!(recovery_quantum_row(&ready)["state"], "ready");
        let left = json!({ "key": classic, "quantum_resistant": false, "key_holders_left": true, "admins_without_kem": [] });
        assert_eq!(recovery_quantum_row(&left)["state"], "classic");
        let upgrade = json!({ "from_key_id": "k1", "to_key_id": "k2", "re_enrolled": 3, "waiting": 2, "locked_waiting": 0 });
        let quantum = recovery_quantum_row(&json!({ "key": { "key_id": "k2", "v": 2 }, "quantum_resistant": true, "upgrade": upgrade }));
        assert_eq!(quantum["state"], "quantum");
        assert_eq!(quantum["upgrade"]["waiting"], 2);
        // The member's side.
        let info = json!({ "quantum_resistant": true, "enrollment": { "key_id": "k1", "current": false } });
        assert_eq!(quantum_enrollment(&info), (true, true));
        let info = json!({ "quantum_resistant": true, "enrollment": { "key_id": "k2", "current": true } });
        assert_eq!(quantum_enrollment(&info), (true, false));
        assert_eq!(quantum_enrollment(&json!({ "enrollment": { "current": false } })), (false, false));
    }

    #[test]
    fn an_old_enrolment_is_approved_with_the_key_it_names_during_the_upgrade() {
        // The key Mia enrolled with, then a new one (what an upgrade or a new admin makes).
        let (alice, first, ak, old) = recovery_org();
        let home = crate::contact_pins::tests::home();
        let quantum =
            pass_core::org_recovery_create(&alice, "org_acme", OrgKind::Team, vec![], &home).unwrap();
        assert!(pass_core::org_recovery_quantum_resistant(quantum.clone()));
        let info = json!({ "key": quantum, "previous_key": first });
        assert_eq!(key_for_enrollment(&info, &old.key_id).unwrap().key_id, old.key_id);
        assert_eq!(key_for_enrollment(&info, &quantum.key_id).unwrap().key_id, quantum.key_id);
        assert_eq!(key_for_enrollment(&info, "other").unwrap().key_id, quantum.key_id);
        assert!(key_for_enrollment(&json!({ "key": null }), "x").is_none());
        let req = pass_core::admin_recovery_request("org_acme", "acc_mia", &old.vault_id).unwrap();
        let code = pass_core::recovery_request_code(req.request.clone()).unwrap();
        let key = key_for_enrollment(&info, &old.key_id).unwrap();
        let approval = approve_pending(key, &alice, &pending_of(&req.request, &old), &code).unwrap();
        assert!(pass_core::recovery_approval_quantum_resistant(approval.clone()));
        let opened =
            pass_core::account_key_from_admin_recovery(approval, req.secret.to_string(), alice.public_keys())
                .unwrap();
        assert_eq!(opened.ak_id(), ak.ak_id());
    }

    #[test]
    fn a_grant_names_the_vaults_passyble_cloud_file() {
        let entry = |url: &str, pins: bool| crate::settings::VaultEntry {
            webdav: Some(crate::settings::WebDavSettings {
                url: url.into(),
                username: "acc".into(),
                pins: if pins { vec!["sha256:x".into()] } else { Vec::new() },
                server_device: None,
            }),
            ..Default::default()
        };
        assert_eq!(cloud_name(&entry("https://cloud.example/dav/u1/personal.vault", true)).as_deref(), Some("personal"));
        assert_eq!(cloud_name(&entry("https://cloud.example/dav/u1/v-abc.vault", true)).as_deref(), Some("v-abc"));
        assert_eq!(cloud_name(&entry("https://cloud.example/dav/u1/other.vault", true)), None);
        assert_eq!(cloud_name(&entry("https://dav.example/files/personal.vault", false)), None, "plain WebDAV is no Cloud");
        assert_eq!(cloud_name(&crate::settings::VaultEntry::default()), None);
    }

    #[test]
    fn released_grants_read_every_vault_or_the_single_grant() {
        let grant = |v: &str| {
            serde_json::to_value(pass_core::EmergencyGrant {
                grant_id: format!("g-{v}"),
                vault_id: v.into(),
                owner: "acc_o".into(),
                contact: "acc_c".into(),
                contact_fingerprint: "F".into(),
                access: EmergencyAccess::View,
                wait_hours: 1,
                created_at: 1,
                key_check: "k".into(),
                blob: "b".into(),
                v: 1,
            })
            .unwrap()
        };
        let release = json!({ "grants": [
            { "vault_id": "v1", "grant": grant("v1"), "release_secret": "s1", "download": "/x" },
            { "vault_id": "v2", "grant": grant("v2"), "release_secret": "s2", "download": null },
        ] });
        let list = released_grants(&release).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].0, "v2");
        assert!(list[0].3 && !list[1].3, "only the first is on Passyble Cloud");
        // An older service: the single grant.
        let old = json!({ "grant": grant("v9"), "release_secret": "s9" });
        assert_eq!(released_grants(&old).unwrap()[0].0, "v9");
        assert!(released_grants(&json!({})).is_err());
    }

    #[test]
    fn send_options_are_clamped() {
        let o = send_options(1000, 90, 5000, Some(String::new()));
        assert_eq!(o.expires_at, 1000 + 30 * DAY_MS);
        assert_eq!(o.max_views, 1000);
        assert_eq!(o.password, None);
        let o = send_options(0, 0, 0, Some("pw".into()));
        assert_eq!(o.expires_at, DAY_MS);
        assert_eq!(o.max_views, 0);
        assert!(o.password.is_some());
    }

    #[test]
    fn an_empty_text_is_not_sent() {
        assert!(send_content(Some("  ".into()), None).is_err());
        let c = send_content(Some("hello".into()), None).unwrap();
        assert_eq!(c.kind, SendKind::Text);
        assert_eq!(c.data, b"hello");
    }

    #[test]
    fn a_sealed_send_opens_with_the_key_from_its_link() {
        let sealed = pass_core::send_seal(
            send_content(Some("the wifi password".into()), None).unwrap(),
            send_options(now_ms(), 1, 1, None),
        )
        .unwrap();
        let link =
            pass_core::send_link("https://account.example.com/s", "snd_1", &sealed.key).unwrap();
        let parsed = pass_core::send_parse_link(&link).unwrap();
        assert_eq!(parsed.send_id, "snd_1");
        let opened = pass_core::send_open(
            sealed.ciphertext.clone(),
            sealed.meta.clone(),
            parsed.key,
            None,
        )
        .unwrap();
        assert_eq!(opened.data, b"the wifi password");
        // The key travels in the fragment only, never in what the service gets.
        assert!(!sealed.meta.contains(&sealed.key));
    }
}
