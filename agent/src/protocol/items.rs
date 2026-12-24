//! Every kind but logins in the extension popup: `items.list`, `items.get` and `items.reveal`.
//!
//! Logins keep their own requests (a login is read only from a page it belongs to). The list
//! carries titles and each item's public line (`ItemSummary::detail`); an item's fields leave the
//! vault only through `items.get`, verified like a note; its secrets (a password, a card number,
//! a private key, an IBAN...) only through `items.reveal`, verified again, one field at a time.

use std::time::Duration;

use pass_core::{item_named_fields, summaries_suggested, Item, ItemKind, ItemSummary};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{fill_only, vault_json, vaults_json, ErrorCode, RpcError, RpcResult};
use crate::{Agent, Reason};

const MAX_QUERY: usize = 128;
const MAX_FIELD: usize = 64;
const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 200;
const LISTS_PER_MINUTE: usize = 120;
const OPENS_PER_MINUTE: usize = 30;
const REVEALS_PER_MINUTE: usize = 30;
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListParams {
    /// Words the title or public line must hold (any order, case ignored); none: every item.
    #[serde(default)]
    query: Option<String>,
    /// The kinds to list (`note`, `card`, `identity`, `ssh_key`, `api_credential`,
    /// `bank_account`, `passport`, `driver_licence`, `wifi`, `software_licence`,
    /// `crypto_wallet`); none or empty: all of them. Never `login`.
    #[serde(default)]
    kinds: Option<Vec<String>>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GetParams {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevealParams {
    id: String,
    /// A field name from `items.get` (`password`, `bank.iban`, `ssh_key.private_key`...).
    field: String,
    /// The app copies the value itself (cleared after 45 s, out of clipboard history) and the
    /// answer has none.
    #[serde(default)]
    copy: bool,
}

fn rate_limited() -> RpcError {
    RpcError::new(
        ErrorCode::RateLimited,
        "Too many requests. Wait a minute and try again",
    )
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(ErrorCode::InvalidParams, message)
}

fn no_item() -> RpcError {
    RpcError::new(ErrorCode::NotFound, "no such item")
}

/// One field of an item as `items.get` names it.
pub(crate) struct ItemField {
    pub name: String,
    pub value: String,
    pub secret: bool,
}

/// The fields of a kind other than login, in display order, each with a value: `username` and
/// `password` (the key id and secret of an API credential, a Wi-Fi or wallet password...), a
/// card's `card.*`, an identity's `identity.*`, then the typed kinds' named fields
/// ([`pass_core::item_named_fields`]: `wifi.ssid`, `bank.iban`...). Websites and notes are not
/// fields (`items.get` has them apart). `secret`: shown only through `items.reveal`.
pub(crate) fn item_fields(item: &Item) -> Vec<ItemField> {
    let mut out = Vec::new();
    let mut push = |name: &str, value: &str, secret: bool| {
        if !value.is_empty() {
            out.push(ItemField {
                name: name.to_string(),
                value: value.to_string(),
                secret,
            });
        }
    };
    push("username", &item.username, false);
    push("password", &item.password, true);
    if let Some(c) = &item.card {
        push("card.cardholder_name", &c.cardholder_name, false);
        push("card.number", &c.number, true);
        let expiry = match (c.expiry_month, c.expiry_year) {
            (0, 0) => String::new(),
            (m, 0) => format!("{m:02}"),
            (0, y) => y.to_string(),
            (m, y) => format!("{m:02}/{y}"),
        };
        push("card.expiry", &expiry, false);
        push("card.security_code", &c.security_code, true);
        push("card.pin", &c.pin, true);
    }
    if let Some(i) = &item.identity {
        for (name, value) in [
            ("honorific", &i.honorific),
            ("first_name", &i.first_name),
            ("middle_name", &i.middle_name),
            ("last_name", &i.last_name),
            ("email", &i.email),
            ("phone", &i.phone),
            ("address1", &i.address1),
            ("address2", &i.address2),
            ("address3", &i.address3),
            ("city", &i.city),
            ("region", &i.region),
            ("postal_code", &i.postal_code),
            ("country", &i.country),
            ("company", &i.company),
            ("birth_date", &i.birth_date),
        ] {
            push(&format!("identity.{name}"), value.trim(), false);
        }
    }
    for f in item_named_fields(item) {
        push(&f.name, &f.value, f.secret);
    }
    out
}

/// The public line of a list row: a typed item's [`ItemSummary::detail`], a card's `•••• 1234`, an
/// identity's name.
fn detail(s: &ItemSummary) -> String {
    if !s.detail.is_empty() {
        return s.detail.clone();
    }
    if let Some(card) = &s.card {
        if !card.last4.is_empty() {
            return format!("•••• {}", card.last4);
        }
    }
    s.identity
        .as_ref()
        .map(|i| i.full_name.clone())
        .unwrap_or_default()
}

fn row_json(s: &ItemSummary) -> Value {
    json!({
        "id": s.id, "kind": s.kind.as_str(), "title": s.title, "detail": detail(s),
        "favorite": s.favorite, "updated": s.updated_at, "attachments": s.attachment_count,
    })
}

/// The kinds `items.list` lists for `wanted` (none or empty: every kind but login).
fn listed_kinds(wanted: Option<Vec<String>>) -> Result<Vec<ItemKind>, RpcError> {
    let wanted = wanted.unwrap_or_default();
    if wanted.is_empty() {
        return Ok(ItemKind::ALL
            .into_iter()
            .filter(|k| *k != ItemKind::Login)
            .collect());
    }
    wanted
        .iter()
        .map(|name| {
            let name = name.trim().to_ascii_lowercase();
            ItemKind::ALL
                .into_iter()
                .find(|k| *k != ItemKind::Login && k.as_str() == name)
                .ok_or_else(|| invalid(format!("unknown kind \"{name}\"")))
        })
        .collect()
}

impl Agent {
    /// `items.list`: the items of every open vault other than logins, in suggestion order, with
    /// their kind and public line, never a field. Not activity.
    pub(super) fn rpc_items_list(&self, p: ListParams) -> RpcResult {
        let kinds = listed_kinds(p.kinds)?;
        let query = p.query.unwrap_or_default().trim().to_lowercase();
        if query.chars().count() > MAX_QUERY {
            return Err(invalid("query is too long"));
        }
        let listed = self.listed_all()?;
        if !self.within_rate("items_list", LISTS_PER_MINUTE, MINUTE) {
            return Err(rate_limited());
        }
        let words: Vec<&str> = query.split_whitespace().collect();
        let limit = p.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
        let found: Vec<ItemSummary> = listed
            .all()
            .into_iter()
            .filter(|i| kinds.contains(&i.kind) && i.trashed_at.is_none())
            .filter(|i| {
                let text = format!("{} {}", i.title, detail(i)).to_lowercase();
                words.iter().all(|w| text.contains(w))
            })
            .collect();
        let found = summaries_suggested(found);
        let truncated = found.len() > limit;
        let shown = &found[..found.len().min(limit)];
        let items: Vec<Value> = shown
            .iter()
            .map(|s| {
                let mut row = row_json(s);
                row["vault_id"] = json!(listed.ref_of(&s.id).map(|r| r.id.clone()));
                row
            })
            .collect();
        let vaults = vaults_json(&listed.table(shown.iter().map(|s| s.id.as_str())));
        Ok(json!({
            "items": items, "truncated": truncated, "locked": listed.locked, "vaults": vaults,
        }))
    }

    /// The live item `id` of a kind other than login, from an open vault whose items this user
    /// may see; `locked` while soft-locked.
    fn shown_item(&self, id: &str) -> Result<(crate::VaultRef, Item), RpcError> {
        let opened = self.opened_or_locked()?;
        let (vault_ref, vault) = opened.holding(id).cloned().ok_or_else(no_item)?;
        let item = vault
            .get(id.to_string())
            .filter(|i| !i.is_trashed() && i.kind != ItemKind::Login)
            .ok_or_else(no_item)?;
        // A fill-only member's items are never shown or copied.
        if !vault_ref.can_reveal {
            return Err(fill_only());
        }
        Ok((vault_ref, item))
    }

    /// `items.version`: when an item of any kind was last changed, and nothing else of it. An open
    /// view or editor asks after `vault_changed` whether what it shows is still the current one.
    pub(super) fn rpc_items_version(&self, p: GetParams) -> RpcResult {
        let item = self
            .opened_or_locked()?
            .holding(&p.id)
            .and_then(|(_, vault)| vault.get(p.id.clone()))
            .filter(|i| !i.is_trashed())
            .ok_or_else(no_item)?;
        Ok(json!({ "updated_at": item.updated_at }))
    }

    /// `items.get`: an item's fields, verified every time. Secret fields come without a value
    /// (`items.reveal` has it).
    pub(super) fn rpc_items_get(&self, p: GetParams) -> RpcResult {
        let (vault_ref, item) = self.shown_item(&p.id)?;
        if !self.within_rate("items_get", OPENS_PER_MINUTE, MINUTE) {
            return Err(rate_limited());
        }
        self.verified(Reason::ShowItem {
            title: item.title.clone(),
        })?;
        self.record_use(&item.id);
        let fields: Vec<Value> = item_fields(&item)
            .into_iter()
            .map(|f| {
                if f.secret {
                    json!({ "name": f.name, "secret": true })
                } else {
                    json!({ "name": f.name, "value": f.value, "secret": false })
                }
            })
            .collect();
        let attachments: Vec<Value> = item
            .attachments
            .iter()
            .map(|a| {
                json!({
                    "id": a.id, "name": a.name, "mime": a.mime, "size": a.size,
                    "created": a.created_at,
                })
            })
            .collect();
        Ok(json!({
            "id": item.id, "kind": item.kind.as_str(), "title": item.title,
            "detail": pass_core::item_detail(&item), "urls": item.urls, "notes": item.notes,
            "fields": fields, "attachments": attachments, "favorite": item.favorite,
            "updated": item.updated_at, "vault": vault_json(&vault_ref),
        }))
    }

    /// `items.reveal`: one field's value (a secret one too), verified every time. With `copy`
    /// the app copies it instead and the answer has no value.
    pub(super) fn rpc_items_reveal(&self, p: RevealParams) -> RpcResult {
        let name = p.field.trim();
        if name.is_empty() || name.chars().count() > MAX_FIELD {
            return Err(invalid("unknown field"));
        }
        let (_, item) = self.shown_item(&p.id)?;
        if !self.within_rate("items_reveal", REVEALS_PER_MINUTE, MINUTE) {
            return Err(rate_limited());
        }
        let field = item_fields(&item)
            .into_iter()
            .find(|f| f.name == name)
            .ok_or_else(|| RpcError::new(ErrorCode::NotFound, "this item has no such field"))?;
        let title = item.title.clone();
        self.verified(if p.copy {
            Reason::CopyFromItem { title }
        } else {
            Reason::ShowItem { title }
        })?;
        self.record_use(&item.id);
        if p.copy {
            if !self.ui.copy_to_clipboard(&field.value) {
                return Err(RpcError::new(
                    ErrorCode::NotSupported,
                    "this Passyble app can't copy to the clipboard",
                ));
            }
            return Ok(json!({ "copied": true }));
        }
        Ok(json!({ "name": field.name, "value": field.value }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass_core::{BankAccountData, CardData, WifiData};

    #[test]
    fn fields_name_secrets() {
        let item = Item {
            kind: ItemKind::BankAccount,
            username: "u".into(),
            bank: Some(BankAccountData {
                bank_name: "Demo Bank".into(),
                iban: "DE00 0000".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let fields: Vec<(String, bool)> = item_fields(&item)
            .into_iter()
            .map(|f| (f.name, f.secret))
            .collect();
        assert_eq!(
            fields,
            [
                ("username".to_string(), false),
                ("bank.bank_name".to_string(), false),
                ("bank.iban".to_string(), true),
            ]
        );
        let card = Item {
            kind: ItemKind::Card,
            card: Some(CardData {
                number: "4111".into(),
                expiry_month: 3,
                expiry_year: 2031,
                ..Default::default()
            }),
            ..Default::default()
        };
        let names: Vec<String> = item_fields(&card).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["card.number", "card.expiry"]);
        let wifi = Item {
            kind: ItemKind::Wifi,
            password: "pw".into(),
            wifi: Some(WifiData {
                ssid: "Home".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let names: Vec<(String, bool)> = item_fields(&wifi)
            .into_iter()
            .map(|f| (f.name, f.secret))
            .collect();
        assert_eq!(
            names,
            [("password".to_string(), true), ("wifi.ssid".to_string(), false)]
        );
    }

    #[test]
    fn kinds_to_list() {
        assert_eq!(listed_kinds(None).unwrap().len(), 11);
        assert_eq!(
            listed_kinds(Some(vec!["WIFI".into(), "note".into()])).unwrap(),
            [ItemKind::Wifi, ItemKind::Note]
        );
        assert!(listed_kinds(Some(vec!["login".into()])).is_err());
        assert!(listed_kinds(Some(vec!["spaceship".into()])).is_err());
    }
}
