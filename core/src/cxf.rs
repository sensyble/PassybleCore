//! The FIDO Alliance Credential Exchange Format (CXF), version 1.0 (Proposed Standard of
//! 2025-08-14 with the errata of 2026-03-09): passkeys and everything else moved between
//! password managers, by file or by the systems' own exchange (Android's credential provider
//! events, iOS' `ASCredentialImportManager`), which hand the CXF JSON to and from the core.
//!
//! Import: [`cxf_import`] (or [`crate::import_parse`], which detects CXF) reads the JSON header,
//! a single account as iOS hands one over, or a ZIP holding the JSON, and goes through the usual
//! import preview, duplicate detection and commit. Export: [`cxf_export`] writes CXF 1.0 JSON,
//! only where the organisation's policy allows plain exports.
//!
//! Mapping (CXF credential type to Passyble): `basic-auth`, `passkey` and `totp` of one item
//! become one login; `note` the notes; `credit-card` a card; `address` and `person-name` an
//! identity; `ssh-key`, `api-key`, `wifi`, `passport` and `drivers-license` the matching kinds;
//! `identity-document` a passport; `custom-fields` and `generated-password` custom fields.
//! Bank accounts, software licences and crypto wallets have no CXF type and are exported as
//! custom fields. Passkeys are ES256 only (others are reported); a passkey's PRF secret travels
//! as `hmacCredentials`.

mod openssh;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::encoding::{b64url_decode, b64url_encode, base32_decode, base32_encode};
use crate::i18n::tr;
use crate::import::{
    brand_id, build_otpauth, epoch_to_ms, invalid, parse_expiry, short_error, Collector, Draft,
    ImportBatch, ImportFormat, ImportSkip,
};
use crate::model::{
    AndroidApp, ApiCredentialData, CardData, CustomField, DriverLicenceData, FieldKind, IdDocument,
    Item, ItemKind, Passkey, SshKeyData, WifiData,
};
use crate::policy::OrgPolicy;
use crate::vault::Vault;
use crate::{PassError, Result};

use openssh::{SshKey, SshKeyError};

/// The CXF version written, and the newest major version read.
pub const CXF_VERSION_MAJOR: u32 = 1;
pub const CXF_VERSION_MINOR: u32 = 0;
/// The exporter's relying party id and name in the header.
const EXPORTER_RP_ID: &str = "passyble.com";
const EXPORTER_NAME: &str = "Passyble";

/// Reads a CXF document (the JSON header, a single account, or a ZIP holding the JSON) for the
/// usual import preview and commit ([`ImportBatch::preview`], [`ImportBatch::commit_with`]).
/// Entries that can't be imported (a passkey that isn't ES256, a file) are in the preview's
/// `skipped` with the reason.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cxf_import(data: Vec<u8>) -> Result<Arc<ImportBatch>> {
    crate::import::import_parse(data, "credentials.cxf.json".into(), Some(ImportFormat::Cxf))
}

/// A CXF export. `json` holds every secret in readable form.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CxfExport {
    /// The CXF 1.0 header with one account.
    pub json: String,
    /// Items written.
    pub items: u32,
    /// What was left out, and why (a passkey with a sign-in counter, an SSH key protected with a
    /// passphrase, attached files).
    pub skipped: Vec<ImportSkip>,
}

impl std::fmt::Debug for CxfExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CxfExport")
            .field("items", &self.items)
            .field("skipped", &self.skipped)
            .finish_non_exhaustive()
    }
}

/// Writes the vault's live items (only `ids`, when given) as CXF 1.0 JSON, unencrypted, with
/// passkey private keys. `policy` is the organisation policy over this vault (`None` for a
/// personal vault): refused with `InvalidInput` when it forbids exports, and for a fill-only
/// member, exactly like the other plain exports.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cxf_export(
    vault: Arc<Vault>,
    ids: Option<Vec<String>>,
    policy: Option<OrgPolicy>,
) -> Result<CxfExport> {
    if !crate::policy::policy_allows_export(policy) {
        return Err(PassError::InvalidInput(tr!("policy.export_blocked")));
    }
    if !vault.can_reveal_secrets() {
        return Err(PassError::InvalidInput(tr!("share.fill_only")));
    }
    let mut items = vault.items();
    if let Some(ids) = ids {
        let wanted: HashSet<String> = ids.into_iter().collect();
        items.retain(|i| wanted.contains(&i.id));
    }
    let account_id = crate::crypto::random_bytes::<16>();
    Ok(export_items(&items, crate::now_ms(), &account_id))
}

// ---- Import ---------------------------------------------------------------------------------

/// Whether `v` is a CXF header (detection of [`crate::import::parse_import`]).
pub(crate) fn is_header(v: &Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    o.get("accounts").is_some_and(Value::is_array)
        && (o.get("exporterRpId").is_some_and(Value::is_string)
            || o.get("version")
                .and_then(|v| v.get("major"))
                .is_some_and(Value::is_u64))
}

/// Reads a CXF header, or one account on its own.
pub(crate) fn parse(v: &Value, c: &mut Collector) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| invalid(tr!("import.cxf.unreadable")))?;
    let accounts: Vec<&Value> = if obj.get("accounts").is_some_and(Value::is_array) {
        check_version(v)?;
        arr(v, "accounts").iter().collect()
    } else if obj.get("items").is_some_and(Value::is_array) {
        vec![v]
    } else {
        return Err(invalid(tr!("import.cxf.unreadable")));
    };
    for account in accounts {
        parse_account(account, c);
    }
    Ok(())
}

fn check_version(v: &Value) -> Result<()> {
    let version = v.get("version");
    let major = version.and_then(|x| x.get("major")).and_then(Value::as_u64);
    let minor = version
        .and_then(|x| x.get("minor"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    match major {
        Some(m) if m > CXF_VERSION_MAJOR as u64 => Err(invalid(tr!(
            "import.cxf.newer_version",
            version = format!("{m}.{minor}")
        ))),
        _ => Ok(()),
    }
}

fn parse_account(account: &Value, c: &mut Collector) {
    let account_id = s(account, "id");
    let mut tags_of: HashMap<String, Vec<String>> = HashMap::new();
    for collection in arr(account, "collections") {
        collection_tags(collection, account_id, &mut tags_of, 0);
    }
    for item in arr(account, "items") {
        parse_item(item, &tags_of, c);
    }
}

/// Collection titles become tags of the items they list.
fn collection_tags(
    collection: &Value,
    account_id: &str,
    tags_of: &mut HashMap<String, Vec<String>>,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let title = s(collection, "title").trim();
    if !title.is_empty() {
        for linked in arr(collection, "items") {
            let other_account = s(linked, "account");
            if !other_account.is_empty() && other_account != account_id {
                continue;
            }
            let id = s(linked, "item");
            if !id.is_empty() {
                tags_of
                    .entry(id.to_string())
                    .or_default()
                    .push(title.to_string());
            }
        }
    }
    for sub in arr(collection, "subCollections") {
        collection_tags(sub, account_id, tags_of, depth + 1);
    }
}

/// One Passyble item made from (part of) a CXF item.
struct Unit {
    item: Item,
    has_address: bool,
    has_name: bool,
}

fn parse_item(v: &Value, tags_of: &HashMap<String, Vec<String>>, c: &mut Collector) {
    let title = s(v, "title").trim().to_string();
    let label = c.label(&title);
    let created_at = epoch_to_ms(v.get("creationAt").and_then(Value::as_i64).unwrap_or(0));
    let updated_at = epoch_to_ms(v.get("modifiedAt").and_then(Value::as_i64).unwrap_or(0));
    let scope = v.get("scope");
    let urls: Vec<String> = scope
        .map(|sc| strs(sc, "urls"))
        .unwrap_or_default()
        .into_iter()
        .filter(|u| !u.trim().is_empty())
        .collect();
    let apps: Vec<AndroidApp> = scope
        .map(|sc| {
            arr(sc, "androidApps")
                .iter()
                .filter_map(android_app)
                .collect()
        })
        .unwrap_or_default();
    let mut tags = strs(v, "tags");
    if let Some(more) = tags_of.get(s(v, "id")) {
        tags.extend(more.iter().cloned());
    }
    let base = Item {
        title: title.clone(),
        favorite: v.get("favorite").and_then(Value::as_bool).unwrap_or(false),
        created_at,
        updated_at,
        tags,
        ..Default::default()
    };
    let mut units: Vec<Unit> = Vec::new();
    let new_unit = |units: &mut Vec<Unit>, kind: ItemKind| -> usize {
        let mut item = base.clone();
        item.kind = kind;
        units.push(Unit {
            item,
            has_address: false,
            has_name: false,
        });
        units.len() - 1
    };
    let mut login: Option<usize> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut fields: Vec<CustomField> = Vec::new();
    let mut reported = false;
    let mut files: Vec<(crate::model::AttachmentRef, Vec<u8>)> = Vec::new();

    for cred in arr(v, "credentials") {
        let kind = s(cred, "type");
        match kind {
            "basic-auth" => {
                let i = *login.get_or_insert_with(|| new_unit(&mut units, ItemKind::Login));
                let (user, password) = (ef(cred, "username"), ef(cred, "password"));
                let item = &mut units[i].item;
                if item.username.is_empty() && item.password.is_empty() {
                    item.username = user;
                    item.password = password;
                } else {
                    push_field(
                        &mut item.fields,
                        tr!("import.field.username"),
                        user,
                        FieldKind::Text,
                    );
                    push_field(
                        &mut item.fields,
                        tr!("import.cxf.field.password"),
                        password,
                        FieldKind::Hidden,
                    );
                }
            }
            "passkey" => match import_passkey(cred, created_at) {
                Ok(pk) => {
                    let i = *login.get_or_insert_with(|| new_unit(&mut units, ItemKind::Login));
                    units[i].item.passkeys.push(pk);
                }
                Err(reason) => {
                    reported = true;
                    c.skip(
                        tr!(
                            "cxf.passkey_entry",
                            entry = label.clone(),
                            site = s(cred, "rpId").trim().to_string()
                        ),
                        reason,
                    );
                }
            },
            "totp" => match totp_uri(cred) {
                Ok(uri) => {
                    let i = *login.get_or_insert_with(|| new_unit(&mut units, ItemKind::Login));
                    let item = &mut units[i].item;
                    if item.totp.is_none() {
                        item.totp = Some(uri);
                    } else {
                        c.warn(tr!(
                            "import.totp_not_imported",
                            entry = label.clone(),
                            reason = tr!("import.cxf.second_totp")
                        ));
                    }
                }
                Err(reason) => {
                    reported = true;
                    c.warn(tr!(
                        "import.totp_not_imported",
                        entry = label.clone(),
                        reason = reason
                    ));
                }
            },
            "note" => notes.push(ef(cred, "content")),
            "credit-card" => {
                let i = new_unit(&mut units, ItemKind::Card);
                let item = &mut units[i].item;
                let number = ef(cred, "number");
                let (expiry_month, expiry_year) = parse_expiry(&ef(cred, "expiryDate"));
                let card_type = ef(cred, "cardType");
                let brand = if card_type.trim().is_empty() {
                    crate::card_brand(number.clone())
                } else {
                    brand_id(&card_type)
                };
                item.card = Some(CardData {
                    cardholder_name: ef(cred, "fullName"),
                    number,
                    expiry_month,
                    expiry_year,
                    security_code: ef(cred, "verificationNumber"),
                    pin: ef(cred, "pin"),
                    brand,
                });
                push_field(
                    &mut item.fields,
                    tr!("import.cxf.field.valid_from"),
                    ef(cred, "validFrom"),
                    FieldKind::Text,
                );
            }
            "address" => {
                let i = match units
                    .iter()
                    .position(|u| u.item.kind == ItemKind::Identity && !u.has_address)
                {
                    Some(i) => i,
                    None => new_unit(&mut units, ItemKind::Identity),
                };
                units[i].has_address = true;
                let id = units[i].item.identity.get_or_insert_with(Default::default);
                let street = ef(cred, "streetAddress");
                let mut lines = street.lines().map(str::trim).filter(|l| !l.is_empty());
                id.address1 = lines.next().unwrap_or_default().to_string();
                id.address2 = lines.next().unwrap_or_default().to_string();
                id.address3 = lines.collect::<Vec<_>>().join(", ");
                id.postal_code = ef(cred, "postalCode");
                id.city = ef(cred, "city");
                id.region = ef(cred, "territory");
                id.country = ef(cred, "country");
                id.phone = ef(cred, "tel");
            }
            "person-name" => {
                let i = match units
                    .iter()
                    .position(|u| u.item.kind == ItemKind::Identity && !u.has_name)
                {
                    Some(i) => i,
                    None => new_unit(&mut units, ItemKind::Identity),
                };
                units[i].has_name = true;
                let unit = &mut units[i];
                let id = unit.item.identity.get_or_insert_with(Default::default);
                id.honorific = ef(cred, "title");
                id.first_name = ef(cred, "given");
                id.middle_name = ef(cred, "given2");
                id.last_name = [
                    ef(cred, "surnamePrefix"),
                    ef(cred, "surname"),
                    ef(cred, "surname2"),
                ]
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
                let item_fields = &mut unit.item.fields;
                push_field(
                    item_fields,
                    tr!("import.cxf.field.nickname"),
                    ef(cred, "givenInformal"),
                    FieldKind::Text,
                );
                push_field(
                    item_fields,
                    tr!("import.cxf.field.qualifications"),
                    ef(cred, "credentials"),
                    FieldKind::Text,
                );
                push_field(
                    item_fields,
                    tr!("import.cxf.field.name_suffix"),
                    ef(cred, "generation"),
                    FieldKind::Text,
                );
            }
            "ssh-key" => match import_ssh_key(cred) {
                Ok((data, kept)) => {
                    if kept {
                        c.warn(tr!("import.cxf.ssh_key_kept", entry = label.clone()));
                    }
                    let i = new_unit(&mut units, ItemKind::SshKey);
                    let item = &mut units[i].item;
                    item.ssh_key = Some(data);
                    for (key, name) in [
                        ("creationDate", tr!("import.cxf.field.key_created")),
                        ("expiryDate", tr!("import.cxf.field.key_expires")),
                        ("keyGenerationSource", tr!("import.cxf.field.key_source")),
                    ] {
                        push_field(&mut item.fields, name, ef(cred, key), FieldKind::Text);
                    }
                }
                Err(reason) => {
                    reported = true;
                    c.skip(label.clone(), reason);
                }
            },
            "api-key" => {
                let i = new_unit(&mut units, ItemKind::ApiCredential);
                let item = &mut units[i].item;
                item.username = ef(cred, "username");
                item.password = ef(cred, "key");
                let url = ef(cred, "url");
                if !url.trim().is_empty() {
                    item.urls.push(url.trim().to_string());
                }
                item.api = Some(ApiCredentialData {
                    credential_type: ef(cred, "keyType"),
                    valid_from: ef(cred, "validFrom"),
                    expires: ef(cred, "expiryDate"),
                });
            }
            "wifi" => {
                let i = new_unit(&mut units, ItemKind::Wifi);
                let item = &mut units[i].item;
                item.password = ef(cred, "passphrase");
                item.wifi = Some(WifiData {
                    ssid: ef(cred, "ssid"),
                    security: wifi_security_in(&ef(cred, "networkSecurityType")),
                    hidden: ef(cred, "hidden").trim().eq_ignore_ascii_case("true"),
                });
            }
            "passport" => {
                let i = new_unit(&mut units, ItemKind::Passport);
                let item = &mut units[i].item;
                let mut doc = id_document(cred);
                doc.number = ef(cred, "passportNumber");
                item.passport = Some(doc);
                push_field(
                    &mut item.fields,
                    tr!("import.cxf.field.passport_type"),
                    ef(cred, "passportType"),
                    FieldKind::Text,
                );
                push_field(
                    &mut item.fields,
                    tr!("import.cxf.field.national_id"),
                    ef(cred, "nationalIdentificationNumber"),
                    FieldKind::Text,
                );
            }
            "identity-document" => {
                let i = new_unit(&mut units, ItemKind::Passport);
                let item = &mut units[i].item;
                let mut doc = id_document(cred);
                doc.number = ef(cred, "documentNumber");
                item.passport = Some(doc);
                push_field(
                    &mut item.fields,
                    tr!("import.cxf.field.id_number"),
                    ef(cred, "identificationNumber"),
                    FieldKind::Text,
                );
            }
            "drivers-license" => {
                let i = new_unit(&mut units, ItemKind::DriverLicence);
                let mut document = id_document(cred);
                document.number = ef(cred, "licenseNumber");
                document.issuing_country = ef(cred, "country");
                units[i].item.driver_licence = Some(DriverLicenceData {
                    document,
                    licence_class: ef(cred, "licenseClass"),
                    region: ef(cred, "territory"),
                });
            }
            "custom-fields" => {
                let group = s(cred, "label").trim();
                for f in arr(cred, "fields") {
                    let value = scalar(f.get("value"));
                    let name = match s(f, "label").trim() {
                        "" if !group.is_empty() => group.to_string(),
                        "" => tr!("import.cxf.field.unnamed"),
                        l => l.to_string(),
                    };
                    let kind = match s(f, "fieldType") {
                        "concealed-string" => FieldKind::Hidden,
                        _ if is_web_address(&value) => FieldKind::Url,
                        _ => FieldKind::Text,
                    };
                    push_field(&mut fields, name, value, kind);
                }
            }
            "generated-password" => push_field(
                &mut fields,
                tr!("import.cxf.field.generated_password"),
                s(cred, "password").to_string(),
                FieldKind::Hidden,
            ),
            "file" => {
                let name = s(cred, "name").trim();
                let entry = if name.is_empty() {
                    label.clone()
                } else {
                    format!("{label}: {name}")
                };
                // The bytes come only with a ZIP export (`documents/<id>`): a JSON file alone has
                // none, and the file is reported. Exporting writes no `file` credentials for the
                // same reason (see `export_item`).
                match c.documents.get(s(cred, "id")) {
                    None => {
                        reported = true;
                        c.skip(entry, tr!("import.cxf.skip.file"));
                    }
                    Some(bytes) => match seal_document(cred, name, bytes, files.len()) {
                        Some(sealed) => files.push(sealed),
                        None => {
                            reported = true;
                            c.skip(entry, tr!("import.cxf.skip.file_bad"));
                        }
                    },
                }
            }
            // A link to another item: nothing to keep.
            "item-reference" => {}
            other => {
                reported = true;
                c.warn(tr!(
                    "import.cxf.unknown_credential",
                    entry = label.clone(),
                    kind = other.chars().take(40).collect::<String>()
                ));
            }
        }
    }

    let notes = notes
        .into_iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    // Websites no field names already (Passyble's own export of a software licence does both).
    let sites: Vec<String> = urls
        .iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !fields.iter().any(|f| f.value.trim() == u))
        .collect();
    if units.is_empty() {
        let bare = notes.is_empty() && fields.is_empty() && files.is_empty();
        let placed = !sites.is_empty() || !apps.is_empty();
        if bare && (reported || !placed) {
            if !reported {
                c.skip(label, tr!("import.skip.empty_entry"));
            }
            return;
        }
        if placed {
            // A login that has only its website so far (with notes, perhaps).
            login = Some(new_unit(&mut units, ItemKind::Login));
        } else {
            new_unit(&mut units, ItemKind::Note);
        }
    }
    // The scope's websites and apps belong to the login (or to an API credential without one).
    let site_unit = login.or_else(|| {
        units
            .iter()
            .position(|u| u.item.kind == ItemKind::ApiCredential)
    });
    if let Some(i) = site_unit {
        let item = &mut units[i].item;
        for url in &urls {
            if !item.urls.iter().any(|u| u.eq_ignore_ascii_case(url.trim())) {
                item.urls.push(url.trim().to_string());
            }
        }
        item.android_apps = apps;
    } else {
        for url in sites {
            push_field(&mut fields, tr!("import.field.website"), url, FieldKind::Url);
        }
    }
    let first = &mut units[0].item;
    first.notes = notes;
    first.fields.extend(fields);
    for (n, unit) in units.into_iter().enumerate() {
        let before = c.items.len();
        finish(unit.item, c);
        // The files go with the first item.
        if n == 0 && c.items.len() > before {
            for (attachment, blob) in files.drain(..) {
                c.blobs.push((attachment.id.clone(), blob));
                if let Some(item) = c.items.last_mut() {
                    item.attachments.push(attachment);
                }
            }
        }
    }
}

/// Hands an item to the collector: logins, notes, cards and identities through its usual clean-up
/// ([`Collector::add`]), the newer kinds as they are.
fn finish(item: Item, c: &mut Collector) {
    match item.kind {
        ItemKind::Login | ItemKind::Note | ItemKind::Card | ItemKind::Identity => {
            let before = c.items.len();
            let apps = item.android_apps.clone();
            c.add(Draft {
                kind: item.kind,
                title: item.title,
                username: item.username,
                email: String::new(),
                password: item.password,
                urls: item.urls,
                totp: item.totp.unwrap_or_default(),
                notes: item.notes,
                fields: item.fields,
                tags: item.tags,
                card: item.card,
                identity: item.identity,
                favorite: item.favorite,
                passkeys: item.passkeys,
                created_at: item.created_at,
                updated_at: item.updated_at,
            });
            if c.items.len() > before {
                if let Some(added) = c.items.last_mut() {
                    added.android_apps = apps;
                }
            }
        }
        _ => {
            let mut item = item;
            item.notes = item.notes.trim().to_string();
            item.fields.retain(|f| !f.value.trim().is_empty());
            item.tags = crate::model::normalize_tags(&item.tags);
            if item.title.trim().is_empty() {
                item.title = default_title(&item);
            }
            c.push_item(item);
        }
    }
}

/// A title for a typed item that has none: what names it best, else the kind's name.
fn default_title(item: &Item) -> String {
    let named = match item.kind {
        ItemKind::Wifi => item.wifi.as_ref().map(|w| w.ssid.clone()),
        ItemKind::Passport => item.passport.as_ref().map(|p| p.full_name.clone()),
        ItemKind::DriverLicence => item
            .driver_licence
            .as_ref()
            .map(|d| d.document.full_name.clone()),
        ItemKind::SshKey => item.ssh_key.as_ref().map(|k| k.comment.clone()),
        ItemKind::ApiCredential => item
            .urls
            .iter()
            .find_map(|u| crate::registrable_domain(u.clone())),
        _ => None,
    };
    match named.filter(|n| !n.trim().is_empty()) {
        Some(n) => n.trim().to_string(),
        None => match item.kind {
            ItemKind::SshKey => tr!("kind.ssh_key"),
            ItemKind::ApiCredential => tr!("kind.api_credential"),
            ItemKind::Passport => tr!("kind.passport"),
            ItemKind::DriverLicence => tr!("kind.driver_licence"),
            ItemKind::Wifi => tr!("kind.wifi"),
            _ => tr!("import.title.note"),
        },
    }
}

fn push_field(fields: &mut Vec<CustomField>, name: String, value: String, kind: FieldKind) {
    if !value.trim().is_empty() {
        fields.push(CustomField { name, value, kind });
    }
}

fn is_web_address(v: &str) -> bool {
    let v = v.trim();
    crate::import::starts_with_ci(v, "https://") || crate::import::starts_with_ci(v, "http://")
}

/// The fields `passport`, `identity-document` and `drivers-license` share.
fn id_document(cred: &Value) -> IdDocument {
    IdDocument {
        number: String::new(),
        full_name: ef(cred, "fullName"),
        nationality: ef(cred, "nationality"),
        issuing_country: ef(cred, "issuingCountry"),
        issuing_authority: ef(cred, "issuingAuthority"),
        birth_date: ef(cred, "birthDate"),
        birth_place: ef(cred, "birthPlace"),
        sex: ef(cred, "sex"),
        issued_on: ef(cred, "issueDate"),
        expires_on: ef(cred, "expiryDate"),
    }
}

fn android_app(v: &Value) -> Option<AndroidApp> {
    let package = s(v, "bundleId").trim();
    if package.is_empty() {
        return None;
    }
    let cert_sha256 = v
        .get("certificate")
        .filter(|c| s(c, "hashAlg").eq_ignore_ascii_case("sha256"))
        .and_then(|c| b64url_decode(s(c, "fingerprint").to_string()).ok())
        .filter(|d| d.len() == 32)
        .map(|d| crate::encoding::hex(&d));
    Some(AndroidApp {
        package: package.to_string(),
        cert_sha256,
        never_show: false,
    })
}

/// A `totp` credential as an `otpauth://` link.
fn totp_uri(cred: &Value) -> std::result::Result<String, String> {
    let algorithm = match s(cred, "algorithm").trim().to_ascii_lowercase().as_str() {
        "" | "sha1" => "SHA1",
        "sha256" => "SHA256",
        "sha512" => "SHA512",
        other => {
            return Err(tr!(
                "import.cxf.totp_algorithm",
                algorithm = other.chars().take(20).collect::<String>()
            ))
        }
    };
    let secret: String = s(cred, "secret")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect::<String>()
        .to_ascii_uppercase();
    let bytes = base32_decode(&secret).map_err(|e| short_error(&e))?;
    let number = |key: &str, default: u64| {
        cred.get(key)
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
            .unwrap_or(default) as u32
    };
    Ok(build_otpauth(
        s(cred, "issuer").trim(),
        s(cred, "username").trim(),
        &bytes,
        algorithm,
        number("digits", 6),
        number("period", 30),
    ))
}

/// A `passkey` credential: ES256 keys only. The reason is for the user.
fn import_passkey(cred: &Value, created_at: i64) -> std::result::Result<Passkey, String> {
    let rp_id = s(cred, "rpId").trim().to_ascii_lowercase();
    if rp_id.is_empty() {
        return Err(tr!("import.passkey.no_relying_party"));
    }
    let credential_id = b64url_decode(s(cred, "credentialId").to_string())
        .ok()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| tr!("import.passkey.bad_credential_id"))?;
    let user_handle = b64url_decode(s(cred, "userHandle").to_string())
        .map_err(|_| tr!("import.passkey.bad_user_handle"))?;
    let key = zeroize::Zeroizing::new(
        b64url_decode(s(cred, "key").to_string())
            .ok()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| tr!("import.passkey.no_private_key"))?,
    );
    let signing = SigningKey::from_pkcs8_der(&key).map_err(|_| match SshKey::from_pkcs8(&key) {
        // Readable, but not P-256: Ed25519, RSA, another curve.
        Ok(_) | Err(SshKeyError::Unsupported) => tr!("import.passkey.unsupported_key"),
        Err(_) => tr!("import.passkey.unusable_key"),
    })?;
    // Without attributes or a public key, so the PRF secret can be added like a new passkey's.
    let clean = signing
        .to_pkcs8_der()
        .map_err(|_| tr!("import.passkey.unusable_key"))?
        .as_bytes()
        .to_vec();
    let private_key_pkcs8 = match prf_secret_in(cred) {
        Some(secret) => crate::prf::pkcs8_with_prf_secret(&clean, &secret)
            .ok_or_else(|| tr!("import.passkey.unusable_key"))?,
        None => clean,
    };
    Ok(Passkey {
        credential_id,
        rp_id,
        rp_name: None,
        user_handle,
        user_name: s(cred, "username").to_string(),
        user_display_name: s(cred, "userDisplayName").to_string(),
        private_key_pkcs8,
        sign_count: 0,
        discoverable: true,
        created_at,
    })
}

/// The passkey's PRF secret from `fido2Extensions.hmacCredentials`. Passyble keeps one secret
/// and answers PRF requests only after user verification, so `credWithUV` is the one kept.
fn prf_secret_in(cred: &Value) -> Option<zeroize::Zeroizing<[u8; crate::prf::PRF_LEN]>> {
    let hmac = cred.get("fido2Extensions")?.get("hmacCredentials")?;
    let algorithm = s(hmac, "algorithm");
    if !(algorithm.is_empty() || algorithm.eq_ignore_ascii_case("hmac-sha256")) {
        return None;
    }
    let bytes = zeroize::Zeroizing::new(b64url_decode(s(hmac, "credWithUV").to_string()).ok()?);
    let secret: [u8; crate::prf::PRF_LEN] = bytes.as_slice().try_into().ok()?;
    Some(zeroize::Zeroizing::new(secret))
}

/// An `ssh-key` credential in Passyble's form. `true` when the key could not be converted to the
/// OpenSSH form and is kept as the PKCS#8 it came as.
///
/// `crate::ssh` reads PKCS#8 for ed25519 and P-256 and fills the public key, fingerprint and key
/// type. An RSA PKCS#8 key is first written as OpenSSH text by [`openssh`] (`crate::ssh` has no
/// RSA PKCS#8 reader), then read by `crate::ssh` like the others.
pub(crate) fn import_ssh_key(cred: &Value) -> std::result::Result<(SshKeyData, bool), String> {
    let bad = || tr!("import.cxf.skip.ssh_key");
    let der = zeroize::Zeroizing::new(
        b64url_decode(s(cred, "privateKey").to_string())
            .ok()
            .filter(|k| !k.is_empty())
            .ok_or_else(bad)?,
    );
    let comment = s(cred, "keyComment").trim().to_string();
    let with_comment = |data: SshKeyData| {
        if comment.is_empty() {
            Ok(data)
        } else {
            crate::ssh::ssh_key_set_comment(data, &comment)
        }
    };
    let pem = openssh::pkcs8_pem(&der);
    match crate::ssh::ssh_key_data_from_private(&pem, None) {
        Ok(data) => return with_comment(data).map(|d| (d, false)).map_err(|_| bad()),
        Err(crate::ssh::SshKeyError::Invalid { .. }) => {}
        Err(_) => return Err(bad()),
    }
    match SshKey::from_pkcs8(&der) {
        Ok(key @ SshKey::Rsa { .. }) => {
            let text = key.rsa_to_openssh(&comment).map_err(|_| bad())?;
            crate::ssh::ssh_key_data_from_private(&text, None)
                .map(|d| (d, false))
                .map_err(|_| bad())
        }
        Ok(_) => Err(bad()),
        Err(SshKeyError::Unsupported) => Ok((
            SshKeyData {
                private_key: pem.to_string(),
                key_type: s(cred, "keyType").trim().to_string(),
                comment,
                ..Default::default()
            },
            true,
        )),
        Err(_) => Err(bad()),
    }
}

/// A `file` credential's bytes as an attachment: checked against `decryptedSize` and
/// `integrityHash` (base64url of the SHA-256) when the export gives them, within the file limits
/// ([`crate::attachments::MAX_FILE_BYTES`], [`crate::attachments::MAX_ITEM_FILES`] with `have`
/// already read). `None` when any check fails.
fn seal_document(
    cred: &Value,
    name: &str,
    bytes: &[u8],
    have: usize,
) -> Option<(crate::model::AttachmentRef, Vec<u8>)> {
    use sha2::{Digest, Sha256};
    if have >= crate::attachments::MAX_ITEM_FILES {
        return None;
    }
    if let Some(size) = cred.get("decryptedSize").and_then(Value::as_u64) {
        if size != bytes.len() as u64 {
            return None;
        }
    }
    let hash = s(cred, "integrityHash");
    if !hash.is_empty() && b64url_decode(hash.to_string()).ok()? != Sha256::digest(bytes).as_slice()
    {
        return None;
    }
    crate::attachments::prepare_file(name, mime_of(name), bytes).ok()
}

/// The media type for the usual file extensions, `""` for the rest.
fn mime_of(name: &str) -> &'static str {
    match name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") => "text/plain",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("json") => "application/json",
        Some("zip") => "application/zip",
        _ => "",
    }
}

/// CXF's `networkSecurityType` as [`crate::model::WIFI_SECURITY`].
fn wifi_security_in(v: &str) -> String {
    let v = v.trim().to_ascii_lowercase();
    let v = v.strip_suffix("-personal").unwrap_or(&v);
    match v {
        "unsecured" | "none" | "open" => "none".into(),
        "wpa3" | "wpa2" | "wpa" | "wep" => v.to_string(),
        _ => String::new(),
    }
}

/// [`crate::model::WIFI_SECURITY`] as CXF's `networkSecurityType`.
fn wifi_security_out(v: &str) -> &'static str {
    match v {
        "wpa3" => "wpa3-personal",
        "wpa2" => "wpa2-personal",
        "wpa" => "wpa-personal",
        "wep" => "wep",
        "none" => "unsecured",
        _ => "",
    }
}

// ---- JSON helpers ---------------------------------------------------------------------------

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    arr(v, key)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn scalar(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// The value of an `EditableField` member (a bare value is accepted too).
fn ef(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Object(o)) => scalar(o.get("value")),
        other => scalar(other),
    }
}

// ---- Export ---------------------------------------------------------------------------------

/// The CXF header for `items`.
pub(crate) fn export_items(items: &[Item], now_ms: i64, account_id: &[u8]) -> CxfExport {
    let mut skipped = Vec::new();
    let exported: Vec<Value> = items
        .iter()
        .map(|item| export_item(item, &mut skipped))
        .collect();
    let header = json!({
        "version": {"major": CXF_VERSION_MAJOR, "minor": CXF_VERSION_MINOR},
        "exporterRpId": EXPORTER_RP_ID,
        "exporterDisplayName": EXPORTER_NAME,
        "timestamp": now_ms.max(0) / 1000,
        "accounts": [{
            "id": b64url_encode(account_id.to_vec()),
            "username": "",
            "email": "",
            "collections": [],
            "items": exported,
        }],
    });
    CxfExport {
        json: serde_json::to_string_pretty(&header).unwrap_or_default(),
        items: items.len() as u32,
        skipped,
    }
}

/// An `EditableField`.
fn field(field_type: &str, value: &str) -> Value {
    json!({"fieldType": field_type, "value": value})
}

/// Adds an `EditableField` member when `value` is set.
fn put(obj: &mut Map<String, Value>, key: &str, field_type: &str, value: &str) {
    if !value.trim().is_empty() {
        obj.insert(key.into(), field(field_type, value));
    }
}

fn credential(kind: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), kind.into());
    m
}

fn is_date(v: &str) -> bool {
    let b = v.trim().as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn date_type(v: &str) -> &'static str {
    if is_date(v) {
        "date"
    } else {
        "string"
    }
}

/// ISO 3166-1 alpha-2 when it is one, else plain text.
fn country_type(v: &str) -> &'static str {
    let v = v.trim();
    if v.len() == 2 && v.chars().all(|c| c.is_ascii_alphabetic()) {
        "country-code"
    } else {
        "string"
    }
}

/// ISO 3166-2 (`US-CA`) when it is one, else plain text.
fn subdivision_type(v: &str) -> &'static str {
    let v = v.trim();
    match v.split_once('-') {
        Some((country, sub))
            if country.len() == 2
                && country.chars().all(|c| c.is_ascii_alphabetic())
                && (1..=3).contains(&sub.len())
                && sub.chars().all(|c| c.is_ascii_alphanumeric()) =>
        {
            "subdivision-code"
        }
        _ => "string",
    }
}

/// An item id as CXF's opaque id (at most 64 bytes).
fn cxf_id(id: &str) -> String {
    match uuid::Uuid::parse_str(id) {
        Ok(u) => b64url_encode(u.as_bytes().to_vec()),
        Err(_) if !id.is_empty() && id.len() <= 64 => b64url_encode(id.as_bytes().to_vec()),
        Err(_) => b64url_encode(crate::sha256(id.as_bytes().to_vec())),
    }
}

fn custom_fields(fields: Vec<(String, String, bool)>) -> Option<Value> {
    let fields: Vec<Value> = fields
        .into_iter()
        .filter(|(_, v, _)| !v.trim().is_empty())
        .map(|(label, value, secret)| {
            let field_type = if secret {
                "concealed-string"
            } else if is_date(&value) {
                "date"
            } else {
                "string"
            };
            json!({"fieldType": field_type, "value": value, "label": label})
        })
        .collect();
    (!fields.is_empty()).then(|| json!({"type": "custom-fields", "fields": fields}))
}

fn export_item(item: &Item, skipped: &mut Vec<ImportSkip>) -> Value {
    let title = item.title.trim();
    let entry = if title.is_empty() {
        tr!("import.title.note")
    } else {
        title.chars().take(80).collect()
    };
    let mut creds: Vec<Value> = Vec::new();
    // Fields of the item that CXF has no member for, in English like the CSV export.
    let mut extra: Vec<(String, String, bool)> = Vec::new();
    match item.kind {
        ItemKind::Login => {
            if !item.username.is_empty() || !item.password.is_empty() {
                let mut c = credential("basic-auth");
                put(&mut c, "username", "string", &item.username);
                put(&mut c, "password", "concealed-string", &item.password);
                creds.push(c.into());
            }
            if let Some(cfg) = item
                .totp
                .as_deref()
                .and_then(|t| crate::totp_parse(t.to_string()).ok())
            {
                let mut c = credential("totp");
                c.insert("secret".into(), base32_encode(&cfg.secret).into());
                c.insert("period".into(), cfg.period.into());
                c.insert("digits".into(), cfg.digits.into());
                c.insert(
                    "algorithm".into(),
                    match cfg.algorithm {
                        crate::TotpAlgorithm::Sha1 => "sha1",
                        crate::TotpAlgorithm::Sha256 => "sha256",
                        crate::TotpAlgorithm::Sha512 => "sha512",
                    }
                    .into(),
                );
                if let Some(account) = cfg.account.filter(|a| !a.is_empty()) {
                    c.insert("username".into(), account.into());
                }
                if let Some(issuer) = cfg.issuer.filter(|i| !i.is_empty()) {
                    c.insert("issuer".into(), issuer.into());
                }
                creds.push(c.into());
            }
            for pk in &item.passkeys {
                match export_passkey(pk) {
                    Ok(c) => creds.push(c),
                    Err(reason) => skipped.push(ImportSkip {
                        entry: tr!(
                            "cxf.passkey_entry",
                            entry = entry.clone(),
                            site = pk.rp_id.clone()
                        ),
                        reason,
                    }),
                }
            }
        }
        ItemKind::Card => {
            if let Some(card) = &item.card {
                let mut c = credential("credit-card");
                put(&mut c, "number", "concealed-string", &card.number);
                put(&mut c, "fullName", "string", &card.cardholder_name);
                put(
                    &mut c,
                    "cardType",
                    "string",
                    &crate::card_brand_name(card.brand.clone()),
                );
                put(
                    &mut c,
                    "verificationNumber",
                    "concealed-string",
                    &card.security_code,
                );
                put(&mut c, "pin", "concealed-string", &card.pin);
                if card.expiry_year > 0 && (1..=12).contains(&card.expiry_month) {
                    let ym = format!("{:04}-{:02}", card.expiry_year, card.expiry_month);
                    put(&mut c, "expiryDate", "year-month", &ym);
                }
                creds.push(c.into());
            }
        }
        ItemKind::Identity => {
            if let Some(id) = &item.identity {
                let mut name = credential("person-name");
                put(&mut name, "title", "string", &id.honorific);
                put(&mut name, "given", "string", &id.first_name);
                put(&mut name, "given2", "string", &id.middle_name);
                put(&mut name, "surname", "string", &id.last_name);
                if name.len() > 1 {
                    creds.push(name.into());
                }
                let street = [&id.address1, &id.address2, &id.address3]
                    .iter()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut address = credential("address");
                put(&mut address, "streetAddress", "string", &street);
                put(&mut address, "postalCode", "string", &id.postal_code);
                put(&mut address, "city", "string", &id.city);
                put(
                    &mut address,
                    "territory",
                    subdivision_type(&id.region),
                    &id.region,
                );
                put(
                    &mut address,
                    "country",
                    country_type(&id.country),
                    &id.country,
                );
                put(&mut address, "tel", "string", &id.phone);
                if address.len() > 1 {
                    creds.push(address.into());
                }
                extra.push(("Email".into(), id.email.clone(), false));
                extra.push(("Company".into(), id.company.clone(), false));
                extra.push(("Birth date".into(), id.birth_date.clone(), false));
            }
        }
        ItemKind::SshKey => {
            if let Some(k) = &item.ssh_key {
                match SshKey::from_text(&k.private_key)
                    .and_then(|key| Ok((key.algorithm(), key.to_pkcs8()?)))
                {
                    Ok((algorithm, der)) => {
                        let mut c = credential("ssh-key");
                        c.insert("keyType".into(), algorithm.into());
                        c.insert("privateKey".into(), b64url_encode(der.to_vec()).into());
                        if !k.comment.trim().is_empty() {
                            c.insert("keyComment".into(), k.comment.trim().into());
                        }
                        creds.push(c.into());
                    }
                    Err(_) => skipped.push(ImportSkip {
                        entry: entry.clone(),
                        reason: tr!("export.cxf.skip.ssh_key"),
                    }),
                }
            }
        }
        ItemKind::ApiCredential => {
            let mut c = credential("api-key");
            put(&mut c, "key", "concealed-string", &item.password);
            put(&mut c, "username", "string", &item.username);
            put(
                &mut c,
                "url",
                "string",
                item.urls.first().map(String::as_str).unwrap_or(""),
            );
            if let Some(api) = &item.api {
                put(&mut c, "keyType", "string", &api.credential_type);
                put(
                    &mut c,
                    "validFrom",
                    date_type(&api.valid_from),
                    &api.valid_from,
                );
                put(&mut c, "expiryDate", date_type(&api.expires), &api.expires);
            }
            creds.push(c.into());
        }
        ItemKind::Wifi => {
            let mut c = credential("wifi");
            let wifi = item.wifi.clone().unwrap_or_default();
            put(&mut c, "ssid", "string", &wifi.ssid);
            put(
                &mut c,
                "networkSecurityType",
                "wifi-network-security-type",
                wifi_security_out(&wifi.security),
            );
            put(&mut c, "passphrase", "concealed-string", &item.password);
            if wifi.hidden {
                put(&mut c, "hidden", "boolean", "true");
            }
            creds.push(c.into());
        }
        ItemKind::Passport => {
            if let Some(doc) = &item.passport {
                let mut c = credential("passport");
                put_document(&mut c, doc);
                put(&mut c, "passportNumber", "string", &doc.number);
                creds.push(c.into());
            }
        }
        ItemKind::DriverLicence => {
            if let Some(dl) = &item.driver_licence {
                let doc = &dl.document;
                let mut c = credential("drivers-license");
                put(&mut c, "fullName", "string", &doc.full_name);
                put(
                    &mut c,
                    "birthDate",
                    date_type(&doc.birth_date),
                    &doc.birth_date,
                );
                put(
                    &mut c,
                    "issueDate",
                    date_type(&doc.issued_on),
                    &doc.issued_on,
                );
                put(
                    &mut c,
                    "expiryDate",
                    date_type(&doc.expires_on),
                    &doc.expires_on,
                );
                put(&mut c, "issuingAuthority", "string", &doc.issuing_authority);
                put(
                    &mut c,
                    "territory",
                    subdivision_type(&dl.region),
                    &dl.region,
                );
                put(
                    &mut c,
                    "country",
                    country_type(&doc.issuing_country),
                    &doc.issuing_country,
                );
                put(&mut c, "licenseNumber", "string", &doc.number);
                put(&mut c, "licenseClass", "string", &dl.licence_class);
                creds.push(c.into());
                extra.push(("Nationality".into(), doc.nationality.clone(), false));
                extra.push(("Birth place".into(), doc.birth_place.clone(), false));
                extra.push(("Sex".into(), doc.sex.clone(), false));
            }
        }
        ItemKind::BankAccount | ItemKind::SoftwareLicence | ItemKind::CryptoWallet => {
            for f in crate::fields::item_named_fields(item) {
                extra.push((
                    crate::fields::english_label(&f.name).to_string(),
                    f.value,
                    f.secret,
                ));
            }
            extra.push(("Email".into(), item.username.clone(), false));
            extra.push(("Password".into(), item.password.clone(), true));
            for url in &item.urls {
                extra.push(("Website".into(), url.clone(), false));
            }
        }
        ItemKind::Note => {}
    }
    if !item.notes.trim().is_empty() {
        let mut c = credential("note");
        c.insert("content".into(), field("string", &item.notes));
        creds.push(c.into());
    }
    extra.extend(
        item.fields
            .iter()
            .map(|f| (f.name.clone(), f.value.clone(), f.kind == FieldKind::Hidden)),
    );
    if let Some(c) = custom_fields(extra) {
        creds.push(c);
    }
    if !item.attachments.is_empty() {
        // A `file` credential needs the bytes (`documents/<id>`, `decryptedSize`, `integrityHash`),
        // and `cxf_export` writes JSON only: a credential without them would be a broken link
        // in the importing app, so the files are reported instead.
        skipped.push(ImportSkip {
            entry: entry.clone(),
            reason: tr!("export.cxf.skip.files"),
        });
    }

    let mut out = Map::new();
    out.insert("id".into(), cxf_id(&item.id).into());
    if item.created_at > 0 {
        out.insert("creationAt".into(), (item.created_at / 1000).into());
    }
    if item.updated_at > 0 {
        out.insert("modifiedAt".into(), (item.updated_at / 1000).into());
    }
    out.insert("title".into(), item.title.clone().into());
    if item.favorite {
        out.insert("favorite".into(), true.into());
    }
    let site_urls: Vec<&String> = match item.kind {
        ItemKind::Login | ItemKind::ApiCredential | ItemKind::SoftwareLicence => {
            item.urls.iter().collect()
        }
        _ => Vec::new(),
    };
    if !site_urls.is_empty() || !item.android_apps.is_empty() {
        let apps: Vec<Value> = item
            .android_apps
            .iter()
            .map(|a| {
                let mut app = json!({"bundleId": a.package});
                let hex: String = a
                    .cert_sha256
                    .as_deref()
                    .unwrap_or_default()
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .collect();
                if let Some(bytes) = hex_decode(&hex).filter(|b| b.len() == 32) {
                    app["certificate"] =
                        json!({"fingerprint": b64url_encode(bytes), "hashAlg": "sha256"});
                }
                app
            })
            .collect();
        out.insert(
            "scope".into(),
            json!({"urls": site_urls, "androidApps": apps}),
        );
    }
    out.insert("credentials".into(), creds.into());
    if !item.tags.is_empty() {
        out.insert("tags".into(), item.tags.clone().into());
    }
    out.into()
}

fn put_document(c: &mut Map<String, Value>, doc: &IdDocument) {
    put(
        c,
        "issuingCountry",
        country_type(&doc.issuing_country),
        &doc.issuing_country,
    );
    put(c, "nationality", "string", &doc.nationality);
    put(c, "fullName", "string", &doc.full_name);
    put(c, "birthDate", date_type(&doc.birth_date), &doc.birth_date);
    put(c, "birthPlace", "string", &doc.birth_place);
    put(c, "sex", "string", &doc.sex);
    put(c, "issueDate", date_type(&doc.issued_on), &doc.issued_on);
    put(c, "expiryDate", date_type(&doc.expires_on), &doc.expires_on);
    put(c, "issuingAuthority", "string", &doc.issuing_authority);
}

/// A passkey in CXF form. Refused (with the reason) when it has counted sign-ins: CXF 1.0
/// requires leaving those out, as the importer would start again from zero.
fn export_passkey(pk: &Passkey) -> std::result::Result<Value, String> {
    if pk.sign_count != 0 {
        return Err(tr!("export.cxf.skip.counter"));
    }
    let signing = SigningKey::from_pkcs8_der(&pk.private_key_pkcs8)
        .map_err(|_| tr!("import.passkey.unusable_key"))?;
    // Plain PKCS#8: the PRF secret goes in `hmacCredentials`, not as Passyble's attribute.
    let der = signing
        .to_pkcs8_der()
        .map_err(|_| tr!("import.passkey.unusable_key"))?;
    let mut c = credential("passkey");
    c.insert(
        "credentialId".into(),
        b64url_encode(pk.credential_id.clone()).into(),
    );
    c.insert("rpId".into(), pk.rp_id.clone().into());
    c.insert("username".into(), pk.user_name.clone().into());
    c.insert(
        "userDisplayName".into(),
        pk.user_display_name.clone().into(),
    );
    c.insert(
        "userHandle".into(),
        b64url_encode(pk.user_handle.clone()).into(),
    );
    c.insert("key".into(), b64url_encode(der.as_bytes().to_vec()).into());
    if let Some(secret) = crate::prf::pkcs8_prf_secret(&pk.private_key_pkcs8) {
        let secret = zeroize::Zeroizing::new(secret);
        let encoded = b64url_encode(secret.to_vec());
        c.insert(
            "fido2Extensions".into(),
            json!({"hmacCredentials": {
                "algorithm": "hmac-sha256",
                "credWithUV": encoded,
                "credWithoutUV": encoded,
            }}),
        );
    }
    Ok(c.into())
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}
