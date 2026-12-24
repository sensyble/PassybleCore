//! The browser vault's own editor for every kind but logins (notes, cards, identities, SSH keys, API
//! credentials, bank accounts, passports, driver's licenses, Wi-Fi networks, software licenses,
//! crypto wallets) and its automatic breach checks. The extension reads every kind through
//! `items.list`, `items.get` and `items.reveal` ([`BrowserHost::handle`]); these add what the
//! protocol leaves to each app's own UI: reading an item whole to edit it, saving it, moving it to
//! the trash, and the breach-watch state, which the extension drives with its own timer and `fetch`.

use pass_agent::{ErrorCode, RpcError};
use pass_core::{Item, ItemKind, PassError, Vault};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::host::{no_vault, BrowserHost, HostResult};

/// The kinds this editor makes and changes, in the order the extension's type picker lists them.
/// Logins have their own ([`crate::edit`]).
pub const TYPED_KINDS: [ItemKind; 11] = [
    ItemKind::Note,
    ItemKind::Card,
    ItemKind::Identity,
    ItemKind::SshKey,
    ItemKind::ApiCredential,
    ItemKind::BankAccount,
    ItemKind::Passport,
    ItemKind::DriverLicence,
    ItemKind::Wifi,
    ItemKind::SoftwareLicence,
    ItemKind::CryptoWallet,
];

/// Most range requests one [`BrowserHost::breach_watch_plan`] call lists.
const MAX_PLAN: u32 = 50;

fn rpc(code: ErrorCode, message: impl Into<String>) -> RpcError {
    RpcError::new(code, message)
}

fn invalid(message: impl Into<String>) -> RpcError {
    rpc(ErrorCode::InvalidParams, message)
}

/// The kind named `name` (`note`, `ssh_key`...); `None` for logins and unknown names.
pub fn typed_kind(name: &str) -> Option<ItemKind> {
    TYPED_KINDS.iter().copied().find(|k| k.as_str() == name)
}

/// What [`BrowserHost::typed_save`] takes. `data` holds the kind's own fields (pass-core's
/// nested object: `{"ssid", "security", "hidden"}` for a Wi-Fi network); keys it leaves out keep
/// their value, so fields an editor doesn't show (an SSH key's fingerprint, a newer app's keys)
/// survive an edit.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TypedEdit {
    /// The item to change; missing or empty: a new item.
    #[serde(default)]
    id: Option<String>,
    kind: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    urls: Option<Vec<String>>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    data: Option<Map<String, Value>>,
    /// The passphrase of a pasted, encrypted SSH private key (never stored).
    #[serde(default)]
    passphrase: Option<String>,
}

fn to_json<T: Serialize + Default + Clone>(data: &Option<T>) -> Map<String, Value> {
    match serde_json::to_value(data.clone().unwrap_or_default()) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn from_json<T: DeserializeOwned>(map: Map<String, Value>) -> Result<T, RpcError> {
    serde_json::from_value(Value::Object(map)).map_err(|e| invalid(e.to_string()))
}

/// The item's own object of its kind as JSON (`{}` when it has none).
fn nested_json(item: &Item) -> Map<String, Value> {
    match item.kind {
        ItemKind::Card => to_json(&item.card),
        ItemKind::Identity => to_json(&item.identity),
        ItemKind::SshKey => to_json(&item.ssh_key),
        ItemKind::ApiCredential => to_json(&item.api),
        ItemKind::BankAccount => to_json(&item.bank),
        ItemKind::Passport => to_json(&item.passport),
        ItemKind::DriverLicence => to_json(&item.driver_licence),
        ItemKind::Wifi => to_json(&item.wifi),
        ItemKind::SoftwareLicence => to_json(&item.licence),
        ItemKind::CryptoWallet => to_json(&item.wallet),
        _ => Map::new(),
    }
}

/// Sets the item's own object from `map` (its fields; other keys are ignored).
fn set_nested(item: &mut Item, map: Map<String, Value>) -> Result<(), RpcError> {
    match item.kind {
        // A title and its text: nothing of its own.
        ItemKind::Note => {}
        ItemKind::Card => item.card = Some(from_json(map)?),
        ItemKind::Identity => item.identity = Some(from_json(map)?),
        ItemKind::SshKey => item.ssh_key = Some(from_json(map)?),
        ItemKind::ApiCredential => item.api = Some(from_json(map)?),
        ItemKind::BankAccount => item.bank = Some(from_json(map)?),
        ItemKind::Passport => item.passport = Some(from_json(map)?),
        ItemKind::DriverLicence => item.driver_licence = Some(from_json(map)?),
        ItemKind::Wifi => item.wifi = Some(from_json(map)?),
        ItemKind::SoftwareLicence => item.licence = Some(from_json(map)?),
        ItemKind::CryptoWallet => item.wallet = Some(from_json(map)?),
        _ => return Err(invalid("not a typed item")),
    }
    Ok(())
}

/// The field that names an item saved without a title, as the desktop app does.
fn title_from(item: &Item) -> String {
    let text = match item.kind {
        ItemKind::Identity => item.identity.as_ref().map(|i| i.full_name()),
        ItemKind::SshKey => item.ssh_key.as_ref().map(|k| k.comment.clone()),
        ItemKind::BankAccount => item.bank.as_ref().map(|b| b.bank_name.clone()),
        ItemKind::Passport => item.passport.as_ref().map(|d| d.full_name.clone()),
        ItemKind::DriverLicence => item
            .driver_licence
            .as_ref()
            .map(|d| d.document.full_name.clone()),
        ItemKind::Wifi => item.wifi.as_ref().map(|w| w.ssid.clone()),
        ItemKind::SoftwareLicence => item.licence.as_ref().map(|l| l.product.clone()),
        _ => None,
    };
    text.unwrap_or_default().trim().to_string()
}

/// A card with a number or a brand: the vault names it ("Visa •••• 1234").
fn titled_by_vault(item: &Item) -> bool {
    item.kind == ItemKind::Card
        && item
            .card
            .as_ref()
            .is_some_and(|c| c.number.chars().any(|ch| ch.is_ascii_digit()) || !c.brand.is_empty())
}

/// Reads a pasted SSH private key into the item: stored decrypted, in OpenSSH format, with its
/// public key, fingerprint and type. The comment typed in the editor wins over the key's own.
fn read_ssh_key(item: &mut Item, passphrase: Option<&str>) -> Result<(), RpcError> {
    let Some(key) = item.ssh_key.as_mut() else {
        return Ok(());
    };
    let text = Zeroizing::new(key.private_key.trim().to_string());
    if text.is_empty() {
        key.public_key.clear();
        key.fingerprint.clear();
        key.key_type.clear();
        return Ok(());
    }
    let read =
        pass_core::ssh::ssh_key_data_from_private(text.as_str(), passphrase.map(str::to_string))
            .map_err(|e| invalid(format!("ssh_key: {}", e.code())))?;
    key.private_key = read.private_key.clone();
    key.public_key = read.public_key.clone();
    key.fingerprint = read.fingerprint.clone();
    key.key_type = read.key_type.clone();
    if key.comment.trim().is_empty() {
        key.comment = read.comment.clone();
    }
    Ok(())
}

fn alerts_json(alerts: Vec<pass_core::breach_watch::BreachAlert>) -> Value {
    Value::Array(
        alerts
            .into_iter()
            .map(|a| {
                json!({
                    "item_id": a.item_id, "title": a.title, "count": a.count,
                    "checked_at": a.checked_at,
                })
            })
            .collect(),
    )
}

impl BrowserHost {
    /// The unlocked vault, as a use of it.
    pub(crate) fn used_vault(&self) -> Result<Arc<Vault>, RpcError> {
        if !self.has_vault() {
            return Err(no_vault());
        }
        self.agent()
            .vault()
            .ok_or_else(|| rpc(ErrorCode::Locked, "Vault is locked"))
    }

    /// The unlocked vault without counting as a use (the breach checks run on their own).
    pub(crate) fn quiet_vault(&self) -> Result<Arc<Vault>, RpcError> {
        if !self.has_vault() {
            return Err(no_vault());
        }
        self.agent()
            .peek_vault()
            .ok_or_else(|| rpc(ErrorCode::Locked, "Vault is locked"))
    }

    /// Showing an item's secrets, changing or deleting it: with "Confirm it's you before each fill" on, only a
    /// request with a grant ([`BrowserHost::verify_password`]) may, as for `items.get`.
    pub(crate) fn check_grant(&self, grant: Option<&str>) -> Result<(), RpcError> {
        let verified = grant.is_some_and(|token| self.redeem_grant(token));
        if verified || !self.ui().verify_each_fill() {
            return Ok(());
        }
        Err(rpc(
            ErrorCode::VerificationRequired,
            "Confirm it's you for this item",
        ))
    }

    /// Typed item `id` whole, secrets included, for the extension's editor: `{ "id", "kind",
    /// "title", "notes", "username", "password", "urls", "favorite", "attachments" (how many
    /// files), "data" (the kind's own fields) }`. `not_found` for an item that isn't live or isn't
    /// of a typed kind.
    pub fn typed_item(&self, id: &str, grant: Option<&str>) -> HostResult {
        let vault = self.used_vault()?;
        let item = vault
            .get(id.to_string())
            .filter(|i| TYPED_KINDS.contains(&i.kind))
            .ok_or_else(|| rpc(ErrorCode::NotFound, "no such item"))?;
        self.check_grant(grant)?;
        Ok(json!({
            "id": item.id, "kind": item.kind.as_str(), "title": item.title, "notes": item.notes,
            "username": item.username, "password": item.password, "urls": item.urls,
            "favorite": item.favorite, "attachments": item.attachments.len(),
            "data": nested_json(&item),
        }))
    }

    /// Adds or changes a typed item ([`TypedEdit`] as JSON) and saves: `{ "id", "kind", "title" }`.
    /// An item's kind never changes (`invalid_params`). A title left empty comes from the kind's
    /// naming field (a Wi-Fi network's name...), else `invalid_params` "title". An SSH key's
    /// private key is read when it changed (`invalid_params` "ssh_key: needs_passphrase",
    /// "wrong_passphrase", "invalid" or "unsupported_type"). Everything else of the item (custom
    /// fields, tags, attachments, keys a newer app added) stays as it was.
    pub fn typed_save(&self, edit: &str, grant: Option<&str>) -> HostResult {
        let edit: TypedEdit = serde_json::from_str(edit).map_err(|e| invalid(e.to_string()))?;
        let passphrase = edit.passphrase.clone().map(Zeroizing::new);
        let kind = typed_kind(&edit.kind).ok_or_else(|| invalid("not a typed kind"))?;
        let vault = self.used_vault()?;
        let id = edit.id.as_deref().map(str::trim).unwrap_or_default();
        let prev = if id.is_empty() {
            None
        } else {
            let prev = vault
                .get(id.to_string())
                .ok_or_else(|| rpc(ErrorCode::NotFound, "no such item"))?;
            if prev.kind != kind {
                return Err(invalid("the type of an item can't change"));
            }
            Some(prev)
        };
        self.check_grant(grant)?;
        let mut item = prev.clone().unwrap_or_else(|| Item {
            kind,
            ..Default::default()
        });
        if let Some(title) = edit.title {
            item.title = title.trim().to_string();
        }
        if let Some(notes) = edit.notes {
            item.notes = notes;
        }
        if let Some(username) = edit.username {
            item.username = username.trim().to_string();
        }
        if let Some(password) = edit.password {
            item.password = password;
        }
        if let Some(urls) = edit.urls {
            item.urls = urls
                .into_iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
        }
        if let Some(favorite) = edit.favorite {
            item.favorite = favorite;
        }
        let mut data = nested_json(&item);
        if let Some(changes) = edit.data {
            data.extend(changes);
        }
        set_nested(&mut item, data)?;
        if kind == ItemKind::SshKey {
            let before = prev.as_ref().and_then(|p| p.ssh_key.as_ref());
            let now = item.ssh_key.as_ref();
            let changed =
                before.map(|k| k.private_key.as_str()) != now.map(|k| k.private_key.as_str());
            let unread = now.is_some_and(|k| !k.private_key.is_empty() && k.public_key.is_empty());
            if changed || unread {
                read_ssh_key(&mut item, passphrase.as_deref().map(String::as_str))?;
            }
        }
        if item.title.is_empty() {
            item.title = title_from(&item);
        }
        if item.title.is_empty() && !titled_by_vault(&item) {
            return Err(invalid("title"));
        }
        let saved = vault.upsert(item).map_err(RpcError::from)?;
        self.edited()?;
        Ok(json!({ "id": saved.id, "kind": saved.kind.as_str(), "title": saved.title }))
    }

    /// Moves typed item `id` to the trash and saves: `{ "deleted": true }`. `verification_required`
    /// without a grant when each use is confirmed, as for a login.
    pub fn typed_delete(&self, id: &str, grant: Option<&str>) -> HostResult {
        let vault = self.used_vault()?;
        vault
            .get(id.to_string())
            .filter(|i| TYPED_KINDS.contains(&i.kind))
            .ok_or_else(|| rpc(ErrorCode::NotFound, "no such item"))?;
        self.check_grant(grant)?;
        vault.delete(id.to_string()).map_err(RpcError::from)?;
        self.edited()?;
        Ok(json!({ "deleted": true }))
    }

    /// Saved, and the extension told the vault changed.
    pub(crate) fn edited(&self) -> Result<(), RpcError> {
        self.agent().save()?;
        pass_agent::Ui::vault_changed(self.ui().as_ref());
        Ok(())
    }

    /// The breach-watch state is this device's only: saved, but nothing for the other devices.
    fn breach_saved(&self) -> Result<(), RpcError> {
        self.agent().save().map_err(RpcError::from)
    }

    /// `{ "enabled" }`: "Check saved passwords for breaches automatically" in this browser's
    /// vault file (off until turned on).
    pub fn breach_watch_enabled(&self) -> HostResult {
        Ok(json!({ "enabled": self.quiet_vault()?.breach_watch_enabled() }))
    }

    /// Turns the automatic checks on or off and saves: `{ "enabled" }`.
    pub fn set_breach_watch_enabled(&self, enabled: bool) -> HostResult {
        let vault = self.quiet_vault()?;
        if vault.breach_watch_enabled() != enabled {
            vault.set_breach_watch_enabled(enabled);
            self.breach_saved()?;
        }
        Ok(json!({ "enabled": enabled }))
    }

    /// The range requests due at `now_ms`, at most `max` (capped at 50): `{ "checks": [{ "prefix",
    /// "item_ids" }] }`. Send `GET https://api.pwnedpasswords.com/range/<prefix>` with
    /// `Add-Padding: true` for each. Empty while the checks are off.
    pub fn breach_watch_plan(&self, now_ms: f64, max: u32) -> HostResult {
        let checks = self
            .quiet_vault()?
            .breach_watch_plan(now_ms as i64, max.clamp(1, MAX_PLAN));
        let checks: Vec<Value> = checks
            .into_iter()
            .map(|c| json!({ "prefix": c.prefix, "item_ids": c.item_ids }))
            .collect();
        Ok(json!({ "checks": checks }))
    }

    /// Stores the body of the range answer for `prefix` and saves: `{ "new_alerts" }` (logins
    /// that now wait for a notification). A body that isn't a range answer counts as an error
    /// (`internal`, the backoff starts).
    pub fn breach_watch_record(&self, prefix: &str, body: &str, now_ms: f64) -> HostResult {
        let vault = self.quiet_vault()?;
        let result = vault.breach_watch_record(prefix.to_string(), body.to_string(), now_ms as i64);
        self.breach_saved()?;
        match result {
            Ok(new_alerts) => Ok(json!({ "new_alerts": new_alerts })),
            Err(PassError::InvalidInput(_)) => Err(invalid("bad prefix")),
            Err(e) => Err(rpc(ErrorCode::Internal, e.to_string())),
        }
    }

    /// The range request for `prefix` failed: its logins wait an hour. Saves; `{}`.
    pub fn breach_watch_record_error(&self, prefix: &str, now_ms: f64) -> HostResult {
        self.quiet_vault()?
            .breach_watch_record_error(prefix.to_string(), now_ms as i64);
        self.breach_saved()?;
        Ok(json!({}))
    }

    /// `{ "alerts": [{ "item_id", "title", "count", "checked_at" }] }`: logins found and not
    /// notified yet, by title.
    pub fn breach_watch_alerts(&self) -> HostResult {
        Ok(json!({ "alerts": alerts_json(self.quiet_vault()?.breach_watch_alerts()) }))
    }

    /// The user was notified about these logins (`ids`: a JSON array of item ids). Saves; `{}`.
    pub fn breach_watch_mark_notified(&self, ids: &str) -> HostResult {
        let ids: Vec<String> = serde_json::from_str(ids).map_err(|e| invalid(e.to_string()))?;
        self.quiet_vault()?.breach_watch_mark_notified(ids);
        self.breach_saved()?;
        Ok(json!({}))
    }

    /// `{ "found": [...] }`: every login whose current password the checks found, notified or
    /// not (the alerts' shape).
    pub fn breach_watch_found(&self) -> HostResult {
        Ok(json!({ "found": alerts_json(self.quiet_vault()?.breach_watch_found()) }))
    }

    /// `{ "next_due": ms | null }`: when the next check is due (`null` while off or without
    /// logins with a password).
    pub fn breach_watch_next_due(&self, now_ms: f64) -> HostResult {
        Ok(json!({ "next_due": self.quiet_vault()?.breach_watch_next_due(now_ms as i64) }))
    }
}

/// `[{ "name", "value", "secret" }]` of an item given as JSON (pass-core `item_named_fields`):
/// `wifi.ssid`, `bank.iban`... An item that doesn't read gives `invalid_params`.
pub fn item_named_fields_json(item: &str) -> HostResult {
    let item: Item = serde_json::from_str(item).map_err(|e| invalid(e.to_string()))?;
    let fields: Vec<Value> = pass_core::item_named_fields(&item)
        .into_iter()
        .map(|f| json!({ "name": f.name, "value": f.value, "secret": f.secret }))
        .collect();
    Ok(Value::Array(fields))
}

/// `{ "size", "rows": ["1010…"] }`: the QR code of `text`, a row per string, `1` dark (draw a
/// quiet zone of 4 around it). `invalid_params` for a text too long for a QR code.
pub fn qr_matrix_json(text: &str) -> HostResult {
    let qr =
        pass_core::qr_matrix(text.to_string()).ok_or_else(|| invalid("too long for a QR code"))?;
    let size = qr.size as usize;
    let rows: Vec<String> = qr
        .modules
        .chunks(size.max(1))
        .map(|row| {
            row.iter()
                .map(|&dark| if dark { '1' } else { '0' })
                .collect()
        })
        .collect();
    Ok(json!({ "size": qr.size, "rows": rows }))
}
