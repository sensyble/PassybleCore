//! The fields of a typed item (an SSH key, a bank account, a Wi-Fi network...) by name, such as
//! `wifi.ssid` or `bank.iban`: one list for AI tools, the command-line tool, exports and the caps
//! of `limits.rs`, so every place names them alike and treats the same ones as secret.

use crate::model::Item;

/// One field of an item's nested object ([`item_named_fields`]).
#[derive(Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct NamedField {
    /// `<nested key>.<field>`: `ssh_key.private_key`, `bank.iban`, `driver_licence.number`...
    pub name: String,
    pub value: String,
    /// Masked until revealed, never in summaries, search, logs or a fill-only member's view:
    /// a private key, an account number, an IBAN, a PIN, a licence key, a recovery phrase.
    pub secret: bool,
}

impl std::fmt::Debug for NamedField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("NamedField");
        d.field("name", &self.name).field("secret", &self.secret);
        if !self.secret {
            d.field("value", &self.value);
        }
        d.finish_non_exhaustive()
    }
}

/// The fields of `item`'s nested object that have a value, in display order (a flag such as
/// `wifi.hidden` as `true` when set). The item's own `username`, `password`, `urls` and `notes`,
/// which typed kinds reuse, are not repeated here. Empty for a login, a note, a card and an
/// identity (their callers have their own names for those).
pub fn item_named_fields(item: &Item) -> Vec<NamedField> {
    let mut out = Vec::new();
    let mut push = |name: &str, value: &str, secret: bool| {
        if !value.is_empty() {
            out.push(NamedField {
                name: name.to_string(),
                value: value.to_string(),
                secret,
            });
        }
    };
    let flag = |b: bool| if b { "true" } else { "" };
    if let Some(k) = &item.ssh_key {
        push("ssh_key.private_key", &k.private_key, true);
        push("ssh_key.public_key", &k.public_key, false);
        push("ssh_key.fingerprint", &k.fingerprint, false);
        push("ssh_key.key_type", &k.key_type, false);
        push("ssh_key.comment", &k.comment, false);
        push("ssh_key.agent", flag(k.agent), false);
    }
    if let Some(a) = &item.api {
        push("api.credential_type", &a.credential_type, false);
        push("api.valid_from", &a.valid_from, false);
        push("api.expires", &a.expires, false);
    }
    if let Some(b) = &item.bank {
        push("bank.bank_name", &b.bank_name, false);
        push("bank.holder", &b.holder, false);
        push("bank.account_type", &b.account_type, false);
        push("bank.account_number", &b.account_number, true);
        push("bank.routing_number", &b.routing_number, false);
        push("bank.iban", &b.iban, true);
        push("bank.bic", &b.bic, false);
        push("bank.branch", &b.branch, false);
        push("bank.pin", &b.pin, true);
    }
    let mut document = |prefix: &str, d: &crate::model::IdDocument| {
        for (field, value) in [
            ("number", &d.number),
            ("full_name", &d.full_name),
            ("nationality", &d.nationality),
            ("issuing_country", &d.issuing_country),
            ("issuing_authority", &d.issuing_authority),
            ("birth_date", &d.birth_date),
            ("birth_place", &d.birth_place),
            ("sex", &d.sex),
            ("issued_on", &d.issued_on),
            ("expires_on", &d.expires_on),
        ] {
            push(&format!("{prefix}.{field}"), value, false);
        }
    };
    if let Some(p) = &item.passport {
        document("passport", p);
    }
    if let Some(l) = &item.driver_licence {
        document("driver_licence", &l.document);
        push("driver_licence.licence_class", &l.licence_class, false);
        push("driver_licence.region", &l.region, false);
    }
    if let Some(w) = &item.wifi {
        push("wifi.ssid", &w.ssid, false);
        push("wifi.security", &w.security, false);
        push("wifi.hidden", flag(w.hidden), false);
    }
    if let Some(l) = &item.licence {
        push("licence.product", &l.product, false);
        push("licence.version", &l.version, false);
        push("licence.license_key", &l.license_key, true);
        push("licence.licensed_to", &l.licensed_to, false);
        push("licence.company", &l.company, false);
        push("licence.order_number", &l.order_number, false);
        push("licence.purchase_date", &l.purchase_date, false);
        push("licence.expires", &l.expires, false);
    }
    if let Some(w) = &item.wallet {
        push("wallet.wallet_type", &w.wallet_type, false);
        push("wallet.recovery_phrase", &w.recovery_phrase, true);
        push("wallet.address", &w.address, false);
        push("wallet.network", &w.network, false);
        push("wallet.derivation_path", &w.derivation_path, false);
    }
    out
}

/// The text field `name` of [`item_named_fields`], to fill in; its nested object is made when
/// missing. `None` for a name that isn't one, and for the switches (`wifi.hidden`,
/// `ssh_key.agent`).
pub(crate) fn named_slot<'a>(item: &'a mut Item, name: &str) -> Option<&'a mut String> {
    let (nested, field) = name.split_once('.')?;
    let document = |d: &'a mut crate::model::IdDocument| {
        Some(match field {
            "number" => &mut d.number,
            "full_name" => &mut d.full_name,
            "nationality" => &mut d.nationality,
            "issuing_country" => &mut d.issuing_country,
            "issuing_authority" => &mut d.issuing_authority,
            "birth_date" => &mut d.birth_date,
            "birth_place" => &mut d.birth_place,
            "sex" => &mut d.sex,
            "issued_on" => &mut d.issued_on,
            "expires_on" => &mut d.expires_on,
            _ => return None,
        })
    };
    Some(match nested {
        "ssh_key" => {
            let k = item.ssh_key.get_or_insert_with(Default::default);
            match field {
                "private_key" => &mut k.private_key,
                "public_key" => &mut k.public_key,
                "fingerprint" => &mut k.fingerprint,
                "key_type" => &mut k.key_type,
                "comment" => &mut k.comment,
                _ => return None,
            }
        }
        "api" => {
            let a = item.api.get_or_insert_with(Default::default);
            match field {
                "credential_type" => &mut a.credential_type,
                "valid_from" => &mut a.valid_from,
                "expires" => &mut a.expires,
                _ => return None,
            }
        }
        "bank" => {
            let b = item.bank.get_or_insert_with(Default::default);
            match field {
                "bank_name" => &mut b.bank_name,
                "holder" => &mut b.holder,
                "account_type" => &mut b.account_type,
                "account_number" => &mut b.account_number,
                "routing_number" => &mut b.routing_number,
                "iban" => &mut b.iban,
                "bic" => &mut b.bic,
                "branch" => &mut b.branch,
                "pin" => &mut b.pin,
                _ => return None,
            }
        }
        "passport" => return document(item.passport.get_or_insert_with(Default::default)),
        "driver_licence" => {
            let l = item.driver_licence.get_or_insert_with(Default::default);
            match field {
                "licence_class" => &mut l.licence_class,
                "region" => &mut l.region,
                _ => return document(&mut l.document),
            }
        }
        "wifi" => {
            let w = item.wifi.get_or_insert_with(Default::default);
            match field {
                "ssid" => &mut w.ssid,
                "security" => &mut w.security,
                _ => return None,
            }
        }
        "licence" => {
            let l = item.licence.get_or_insert_with(Default::default);
            match field {
                "product" => &mut l.product,
                "version" => &mut l.version,
                "license_key" => &mut l.license_key,
                "licensed_to" => &mut l.licensed_to,
                "company" => &mut l.company,
                "order_number" => &mut l.order_number,
                "purchase_date" => &mut l.purchase_date,
                "expires" => &mut l.expires,
                _ => return None,
            }
        }
        "wallet" => {
            let w = item.wallet.get_or_insert_with(Default::default);
            match field {
                "wallet_type" => &mut w.wallet_type,
                "recovery_phrase" => &mut w.recovery_phrase,
                "address" => &mut w.address,
                "network" => &mut w.network,
                "derivation_path" => &mut w.derivation_path,
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// [`item_named_fields`] for the apps (UniFFI passes the item by value).
#[cfg_attr(feature = "uniffi", uniffi::export(name = "item_named_fields"))]
pub fn item_named_fields_of(item: Item) -> Vec<NamedField> {
    item_named_fields(&item)
}

/// The English name of named field `name` for files other apps read (the CSV export): "Network
/// name" for `wifi.ssid`. The field's own name for one this list doesn't have.
pub(crate) fn english_label(name: &str) -> &str {
    let field = name.split_once('.').map_or(name, |(_, f)| f);
    match (name, field) {
        ("ssh_key.private_key", _) => "Private key",
        ("ssh_key.public_key", _) => "Public key",
        ("ssh_key.fingerprint", _) => "Fingerprint",
        ("ssh_key.key_type", _) => "Key type",
        ("ssh_key.comment", _) => "Comment",
        ("ssh_key.agent", _) => "SSH agent",
        ("api.credential_type", _) => "Credential type",
        ("api.valid_from", _) => "Valid from",
        ("api.expires", _) | ("licence.expires", _) => "Expires",
        ("bank.bank_name", _) => "Bank name",
        ("bank.holder", _) => "Account holder",
        ("bank.account_type", _) => "Account type",
        ("bank.account_number", _) => "Account number",
        ("bank.routing_number", _) => "Routing number",
        ("bank.iban", _) => "IBAN",
        ("bank.bic", _) => "BIC",
        ("bank.branch", _) => "Branch",
        ("bank.pin", _) => "PIN",
        (_, "number") => "Number",
        (_, "full_name") => "Full name",
        (_, "nationality") => "Nationality",
        (_, "issuing_country") => "Issuing country",
        (_, "issuing_authority") => "Issuing authority",
        (_, "birth_date") => "Birth date",
        (_, "birth_place") => "Birth place",
        (_, "sex") => "Sex",
        (_, "issued_on") => "Issued on",
        (_, "expires_on") => "Expires on",
        (_, "licence_class") => "Licence class",
        (_, "region") => "Region",
        ("wifi.ssid", _) => "Network name",
        ("wifi.security", _) => "Security",
        ("wifi.hidden", _) => "Hidden network",
        ("licence.product", _) => "Product",
        ("licence.version", _) => "Version",
        ("licence.license_key", _) => "License key",
        ("licence.licensed_to", _) => "Licensed to",
        ("licence.company", _) => "Company",
        ("licence.order_number", _) => "Order number",
        ("licence.purchase_date", _) => "Purchase date",
        ("wallet.wallet_type", _) => "Wallet type",
        ("wallet.recovery_phrase", _) => "Recovery phrase",
        ("wallet.address", _) => "Address",
        ("wallet.network", _) => "Network",
        ("wallet.derivation_path", _) => "Derivation path",
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        BankAccountData, DriverLicenceData, IdDocument, ItemKind, SshKeyData, WifiData,
    };

    #[test]
    fn named_fields_of_typed_items() {
        let wifi = Item {
            kind: ItemKind::Wifi,
            password: "pw".into(),
            wifi: Some(WifiData {
                ssid: "Home".into(),
                security: "wpa2".into(),
                hidden: true,
            }),
            ..Default::default()
        };
        let named = item_named_fields(&wifi);
        let pairs: Vec<(&str, &str, bool)> = named
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str(), f.secret))
            .collect();
        assert_eq!(
            pairs,
            [
                ("wifi.ssid", "Home", false),
                ("wifi.security", "wpa2", false),
                ("wifi.hidden", "true", false),
            ]
        );

        let bank = Item {
            kind: ItemKind::BankAccount,
            bank: Some(BankAccountData {
                bank_name: "Demo Bank".into(),
                account_number: "12345678".into(),
                iban: "DE00 1234".into(),
                pin: "0000".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let secrets: Vec<String> = item_named_fields(&bank)
            .into_iter()
            .filter(|f| f.secret)
            .map(|f| f.name)
            .collect();
        assert_eq!(secrets, ["bank.account_number", "bank.iban", "bank.pin"]);

        let licence = Item {
            kind: ItemKind::DriverLicence,
            driver_licence: Some(DriverLicenceData {
                document: IdDocument {
                    number: "D123".into(),
                    ..Default::default()
                },
                licence_class: "B".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let names: Vec<String> = item_named_fields(&licence).into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["driver_licence.number", "driver_licence.licence_class"]);

        let key = Item {
            kind: ItemKind::SshKey,
            ssh_key: Some(SshKeyData {
                private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let named = item_named_fields(&key);
        assert!(named[0].secret);
        assert!(!format!("{named:?}").contains("BEGIN"), "{named:?}");
        assert!(item_named_fields(&Item::default()).is_empty());
        assert_eq!(english_label("wifi.ssid"), "Network name");
        assert_eq!(english_label("passport.number"), "Number");
    }
}
