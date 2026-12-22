//! Maps the item types of other password managers to Passyble's own kinds. An importer hands over
//! an entry's values with the names the export gives them ([`Raw`]); [`place`] puts each into the
//! field it belongs to and keeps every other one as a custom field, so nothing is dropped. A value
//! the export marks as hidden never lands in a field that is shown.

use serde_json::Value;

use super::apply::alnum;
use super::{brand_id, parse_expiry, starts_with_ci, Collector, Draft};
use crate::i18n::tr;
use crate::limits::{MAX_FIELD_NAME_CHARS, MAX_FIELD_VALUE_CHARS, MAX_ITEM_FIELDS};
use crate::model::{CardData, CustomField, FieldKind, IdentityData, Item, ItemKind, SshKeyData};

/// One value of an entry.
#[derive(Clone, Default)]
pub(crate) struct Raw {
    /// The export's own name for it (`bankName`, `expiry_date`), if it has one.
    pub key: String,
    /// The name people see; the custom field's name when no field fits.
    pub label: String,
    pub value: String,
    /// `None` when the export doesn't say: a name such as "PIN" then makes it hidden.
    pub kind: Option<FieldKind>,
}

impl Raw {
    pub fn new(key: &str, label: &str, value: impl Into<String>, kind: Option<FieldKind>) -> Self {
        let label = label.trim();
        Raw {
            key: key.to_string(),
            label: if label.is_empty() {
                spoken(key)
            } else {
                label.to_string()
            },
            value: value.into(),
            kind,
        }
    }

    fn is(&self, alias: &str) -> bool {
        alnum(&self.key) == alias || alnum(&self.label) == alias
    }

    pub fn field_kind(&self) -> FieldKind {
        self.kind.unwrap_or_else(|| {
            let v = self.value.trim();
            if is_secret_name(&self.label) || is_secret_name(&self.key) {
                FieldKind::Hidden
            } else if starts_with_ci(v, "https://") || starts_with_ci(v, "http://") {
                FieldKind::Url
            } else {
                FieldKind::Text
            }
        })
    }
}

/// `nationalIdentificationNumber` or `issue_date` as words: "National identification number".
fn spoken(key: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    for c in key.chars() {
        if c == '_' || c == '-' {
            out.push(' ');
            lower = false;
        } else if c.is_uppercase() && lower {
            out.push(' ');
            out.extend(c.to_lowercase());
            lower = false;
        } else {
            lower = c.is_lowercase() || c.is_ascii_digit();
            out.push(c);
        }
    }
    let mut chars = out.trim().chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A name whose value is best hidden, for exports that don't mark hidden values.
pub(crate) fn is_secret_name(name: &str) -> bool {
    let n = alnum(name);
    n == "pin"
        || name
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| w == "pin")
        || ["ssn", "cvv", "cvv2", "cvc", "cvc2", "seed"].contains(&n.as_str())
        || [
            "password",
            "passphrase",
            "passcode",
            "secret",
            "token",
            "privatekey",
            "apikey",
            "licensekey",
            "licencekey",
            "productkey",
            "recoveryphrase",
            "recoverycode",
            "seedphrase",
            "mnemonic",
            "securitycode",
            "socialsecurity",
            "nationalid",
            "taxnumber",
            "taxid",
        ]
        .iter()
        .any(|part| n.contains(part))
}

/// The kind another app's name for an item type means (`bankAccount`, `travel.passport`,
/// "Driver's License", "Wi-Fi Password"); `None` for one Passyble has no kind for.
pub(crate) fn kind_named(name: &str) -> Option<ItemKind> {
    let n = alnum(name);
    let has = |part: &str| n.contains(part);
    Some(match n.as_str() {
        "login" | "password" => ItemKind::Login,
        "note" | "securenote" | "text" => ItemKind::Note,
        "card" | "creditcard" | "debitcard" | "paymentcard" => ItemKind::Card,
        "identity" | "address" | "personalinfo" => ItemKind::Identity,
        "api" | "apikey" | "apicredential" | "apicredentials" | "apitoken" => {
            ItemKind::ApiCredential
        }
        _ if has("sshkey") => ItemKind::SshKey,
        _ if has("passport") => ItemKind::Passport,
        _ if has("driver") || has("driving") => ItemKind::DriverLicence,
        _ if has("bankaccount") || n == "bank" => ItemKind::BankAccount,
        _ if has("wifi") || has("wirelessrouter") || has("wirelessnetwork") => ItemKind::Wifi,
        _ if has("software") => ItemKind::SoftwareLicence,
        _ if has("wallet") => ItemKind::CryptoWallet,
        _ => return None,
    })
}

/// The ids [`brand_id`] gives a brand Passyble knows.
const CARD_BRANDS: [&str; 9] = [
    "visa",
    "mastercard",
    "amex",
    "discover",
    "diners",
    "jcb",
    "unionpay",
    "maestro",
    "mir",
];

type Slots = &'static [(&'static str, &'static [&'static str])];

const EXPIRES: &[&str] = &[
    "expires",
    "expireson",
    "expirydate",
    "expirationdate",
    "expiry",
    "expiration",
    "validuntil",
    "validto",
    "dateofexpiry",
];

const CARD: Slots = &[
    (
        "card.cardholder_name",
        &[
            "cardholdername",
            "cardholder",
            "nameoncard",
            "ccname",
            "accountholder",
            "holder",
        ],
    ),
    (
        "card.number",
        &["cardnumber", "ccnumber", "ccnum", "number"],
    ),
    (
        "card.security_code",
        &[
            "securitycode",
            "cvc",
            "cvv",
            "cvv2",
            "cccvc",
            "verificationnumber",
        ],
    ),
    ("card.pin", &["pin", "ccpin"]),
    ("card.brand", &["cardtype", "cctype", "brand", "type"]),
    (
        "card.expiry",
        &[
            "expirydate",
            "expirationdate",
            "ccexpiry",
            "expiry",
            "expires",
            "expiration",
        ],
    ),
];

const IDENTITY: Slots = &[
    ("identity.honorific", &["title", "salutation", "honorific"]),
    ("identity.first_name", &["firstname", "givenname"]),
    ("identity.middle_name", &["middlename", "initial"]),
    ("identity.last_name", &["lastname", "surname", "familyname"]),
    ("identity.email", &["email", "emailaddress"]),
    (
        "identity.phone",
        &["phone", "phonenumber", "mobilephone", "mobile", "telephone"],
    ),
    (
        "identity.address1",
        &[
            "address1",
            "addressline1",
            "streetaddress",
            "street",
            "address",
        ],
    ),
    ("identity.address2", &["address2", "addressline2"]),
    ("identity.address3", &["address3", "addressline3"]),
    ("identity.city", &["city", "citytown", "town"]),
    (
        "identity.region",
        &["state", "stateprovince", "province", "region", "county"],
    ),
    (
        "identity.postal_code",
        &["postalcode", "zippostalcode", "zipcode", "zip", "postcode"],
    ),
    ("identity.country", &["country"]),
    (
        "identity.company",
        &["company", "organization", "organisation"],
    ),
    (
        "identity.birth_date",
        &["birthdate", "birthday", "dateofbirth"],
    ),
];

const API: Slots = &[
    (
        "username",
        &["username", "keyid", "accesskeyid", "clientid", "apikeyid"],
    ),
    (
        "password",
        &[
            "credential",
            "apikey",
            "apitoken",
            "apisecret",
            "secretaccesskey",
            "secretkey",
            "clientsecret",
            "accesstoken",
            "token",
            "secret",
            "key",
            "password",
        ],
    ),
    (
        "url",
        &[
            "hostname", "host", "endpoint", "apiurl", "baseurl", "url", "website",
        ],
    ),
    (
        "api.credential_type",
        &["credentialtype", "tokentype", "type"],
    ),
    ("api.valid_from", &["validfrom"]),
    ("api.expires", EXPIRES),
];

const BANK: Slots = &[
    (
        "bank.bank_name",
        &["bankname", "bank", "issuingbank", "institution"],
    ),
    (
        "bank.holder",
        &[
            "accountholder",
            "nameonaccount",
            "accountholdername",
            "owner",
            "holder",
        ],
    ),
    ("bank.account_type", &["accounttype", "type"]),
    ("bank.account_number", &["accountnumber", "accountno"]),
    (
        "bank.routing_number",
        &[
            "routingnumber",
            "routingno",
            "abaroutingnumber",
            "sortcode",
            "ifsccode",
            "ifsc",
            "bsb",
            "bankcode",
            "transitnumber",
        ],
    ),
    ("bank.iban", &["iban", "ibannumber"]),
    (
        "bank.bic",
        &[
            "bic",
            "swift",
            "swiftcode",
            "biccode",
            "bicswift",
            "swiftbic",
        ],
    ),
    ("bank.branch", &["branch", "branchname", "branchnumber"]),
    ("bank.pin", &["pin", "telephonepin"]),
];

const PASSPORT: Slots = &[
    (
        "passport.number",
        &["passportnumber", "passportno", "documentnumber", "number"],
    ),
    ("passport.full_name", &["fullname", "name"]),
    ("passport.nationality", &["nationality", "citizenship"]),
    (
        "passport.issuing_country",
        &["issuingcountry", "countryofissue", "country"],
    ),
    (
        "passport.issuing_authority",
        &["issuingauthority", "authority", "issuedby", "placeofissue"],
    ),
    (
        "passport.birth_date",
        &["birthdate", "dateofbirth", "birthday"],
    ),
    ("passport.birth_place", &["birthplace", "placeofbirth"]),
    ("passport.sex", &["sex", "gender"]),
    (
        "passport.issued_on",
        &[
            "issuedate",
            "issueddate",
            "issuedon",
            "dateofissue",
            "issued",
        ],
    ),
    ("passport.expires_on", EXPIRES),
];

const DRIVER: Slots = &[
    (
        "driver_licence.number",
        &[
            "licensenumber",
            "licencenumber",
            "licenseno",
            "licenceno",
            "driverslicensenumber",
            "driverlicensenumber",
            "driverslicencenumber",
            "drivinglicencenumber",
            "number",
        ],
    ),
    ("driver_licence.full_name", &["fullname", "name"]),
    ("driver_licence.nationality", &["nationality"]),
    (
        "driver_licence.issuing_country",
        &["issuingcountry", "countryofissue", "country"],
    ),
    (
        "driver_licence.issuing_authority",
        &["issuingauthority", "authority", "issuedby", "placeofissue"],
    ),
    (
        "driver_licence.birth_date",
        &["birthdate", "dateofbirth", "birthday"],
    ),
    (
        "driver_licence.birth_place",
        &["birthplace", "placeofbirth"],
    ),
    ("driver_licence.sex", &["sex", "gender"]),
    (
        "driver_licence.issued_on",
        &[
            "issuedate",
            "issueddate",
            "issuedon",
            "dateofissue",
            "issued",
        ],
    ),
    ("driver_licence.expires_on", EXPIRES),
    (
        "driver_licence.licence_class",
        &["licenseclass", "licenceclass", "vehicleclass", "class"],
    ),
    (
        "driver_licence.region",
        &[
            "issuingstate",
            "stateofissue",
            "state",
            "province",
            "region",
        ],
    ),
];

const WIFI: Slots = &[
    (
        "wifi.ssid",
        &["ssid", "networkname", "wirelessnetworkname", "network"],
    ),
    (
        "password",
        &[
            "wirelesspassword",
            "wirelessnetworkpassword",
            "networkpassword",
            "wifipassword",
            "password",
            "passphrase",
        ],
    ),
    (
        "wifi.security",
        &[
            "wirelesssecurity",
            "securitytype",
            "security",
            "authentication",
            "encryption",
            "encryptiontype",
        ],
    ),
    ("wifi.hidden", &["hiddennetwork", "hiddenssid", "hidden"]),
];

const SOFTWARE: Slots = &[
    ("licence.product", &["productname", "product", "software"]),
    ("licence.version", &["productversion", "version"]),
    (
        "licence.license_key",
        &[
            "regcode",
            "licensekey",
            "licencekey",
            "productkey",
            "activationkey",
            "activationcode",
            "registrationcode",
            "serialnumber",
            "serial",
            "key",
        ],
    ),
    (
        "licence.licensed_to",
        &[
            "regname",
            "licensedto",
            "licensee",
            "registeredto",
            "registeredname",
        ],
    ),
    ("licence.company", &["company", "registeredcompany"]),
    (
        "licence.order_number",
        &["ordernumber", "orderno", "orderid"],
    ),
    (
        "licence.purchase_date",
        &["orderdate", "purchasedate", "purchasedon", "dateofpurchase"],
    ),
    ("licence.expires", EXPIRES),
    ("username", &["regemail", "registeredemail", "email"]),
    (
        "url",
        &[
            "downloadlink",
            "downloadpage",
            "downloadurl",
            "website",
            "url",
        ],
    ),
];

const WALLET: Slots = &[
    ("wallet.wallet_type", &["wallettype", "wallet", "type"]),
    (
        "wallet.recovery_phrase",
        &[
            "recoveryphrase",
            "secretrecoveryphrase",
            "seedphrase",
            "recoveryseed",
            "seedwords",
            "seed",
            "mnemonicphrase",
            "mnemonic",
        ],
    ),
    (
        "wallet.address",
        &[
            "walletaddress",
            "publicaddress",
            "receivingaddress",
            "address",
        ],
    ),
    (
        "wallet.network",
        &["network", "blockchain", "coin", "currency"],
    ),
    ("wallet.derivation_path", &["derivationpath"]),
    ("password", &["walletpassword", "password"]),
];

fn slots(kind: ItemKind) -> Slots {
    match kind {
        ItemKind::Card => CARD,
        ItemKind::Identity => IDENTITY,
        ItemKind::ApiCredential => API,
        ItemKind::BankAccount => BANK,
        ItemKind::Passport => PASSPORT,
        ItemKind::DriverLicence => DRIVER,
        ItemKind::Wifi => WIFI,
        ItemKind::SoftwareLicence => SOFTWARE,
        ItemKind::CryptoWallet => WALLET,
        // An SSH key is read, not copied ([`ssh_key`]).
        ItemKind::Login | ItemKind::Note | ItemKind::SshKey => &[],
    }
}

/// Fields a value the export hides may go to: masked in Passyble too.
fn is_secret_slot(slot: &str) -> bool {
    matches!(
        slot,
        "password"
            | "card.number"
            | "card.security_code"
            | "card.pin"
            | "bank.account_number"
            | "bank.iban"
            | "bank.pin"
            | "licence.license_key"
            | "wallet.recovery_phrase"
    )
}

/// Makes `d` an item of `kind` with `raws`: each into the first empty field it is an alias of,
/// every other one into a custom field (in the export's order).
pub(crate) fn place(d: &mut Draft, kind: ItemKind, mut raws: Vec<Raw>) {
    d.kind = kind;
    raws.retain(|r| {
        !r.value
            .trim_matches(|c: char| c.is_whitespace() || c == ',')
            .is_empty()
    });
    join_name(kind, &mut raws);
    for (slot, aliases) in slots(kind) {
        let found = aliases.iter().find_map(|alias| {
            raws.iter().position(|r| {
                r.is(alias)
                    && (is_secret_slot(slot) || r.kind != Some(FieldKind::Hidden))
                    && put(d, slot, r.value.trim())
            })
        });
        if let Some(i) = found {
            raws.remove(i);
        }
    }
    if let Some(bank) = d.typed.bank.as_mut() {
        // Exports with one column for either (Dashlane).
        if bank.iban.is_empty() && is_iban(&bank.account_number) {
            bank.iban = std::mem::take(&mut bank.account_number);
        }
        if bank.bic.is_empty() && is_bic(&bank.routing_number) {
            bank.bic = std::mem::take(&mut bank.routing_number);
        }
    }
    for r in raws {
        let kind = r.field_kind();
        d.field(&r.label, r.value.trim(), kind);
    }
}

/// `raws` as custom fields of `d`, whatever its kind.
pub(crate) fn place_fields(d: &mut Draft, raws: Vec<Raw>) {
    for r in raws {
        let kind = r.field_kind();
        d.field(&r.label, r.value.trim(), kind);
    }
}

/// [`place`] for any kind: an SSH key is read from its private key ([`ssh_key`]).
pub(crate) fn place_any(
    d: &mut Draft,
    kind: ItemKind,
    mut raws: Vec<Raw>,
    label: &str,
    c: &mut Collector,
) {
    if kind != ItemKind::SshKey {
        return place(d, kind, raws);
    }
    let mut take = |pick: &dyn Fn(&Raw) -> bool| {
        let at = raws
            .iter()
            .position(|r| !r.value.trim().is_empty() && pick(r));
        at.map(|i| raws.remove(i).value).unwrap_or_default()
    };
    let private = take(&|r| r.is("privatekey") || r.value.contains("PRIVATE KEY-----"));
    let public = take(&|r| r.is("publickey"));
    let passphrase = take(&|r| r.is("passphrase") || r.is("password"));
    ssh_key(d, &private, &public, Some(&passphrase), label, c);
    if !passphrase.is_empty() {
        d.field(
            &tr!("import.field.passphrase"),
            &passphrase,
            FieldKind::Hidden,
        );
    }
    let kind = d.kind;
    place(d, kind, raws);
}

/// The parts of a name as one, for the documents (Bitwarden, Enpass); a full name as its parts,
/// for an identity.
fn join_name(kind: ItemKind, raws: &mut Vec<Raw>) {
    let at = |raws: &[Raw], aliases: &[&str]| {
        raws.iter()
            .position(|r| r.kind != Some(FieldKind::Hidden) && aliases.iter().any(|a| r.is(a)))
    };
    match kind {
        ItemKind::Passport | ItemKind::DriverLicence
            if at(raws, &["fullname", "name"]).is_none() =>
        {
            let mut name: Vec<String> = Vec::new();
            for part in [
                &["firstname", "givenname", "givennames"][..],
                &["middlename"],
                &["lastname", "surname", "familyname"],
            ] {
                if let Some(i) = at(raws, part) {
                    name.push(raws.remove(i).value.trim().to_string());
                }
            }
            if !name.is_empty() {
                raws.insert(0, Raw::new("fullname", "", name.join(" "), None));
            }
        }
        ItemKind::Identity
            if at(raws, &["firstname", "givenname"]).is_none()
                && at(raws, &["lastname", "surname", "familyname"]).is_none() =>
        {
            if let Some(i) = at(raws, &["fullname"]) {
                let full = raws.remove(i).value;
                let (first, last) = full.trim().rsplit_once(' ').unwrap_or((full.trim(), ""));
                raws.insert(0, Raw::new("firstname", "", first, None));
                raws.insert(1, Raw::new("lastname", "", last, None));
                raws.retain(|r| !r.value.is_empty());
            }
        }
        _ => {}
    }
}

/// `value` into the empty field `slot`; `false` when the field is taken or can't hold it.
fn put(d: &mut Draft, slot: &str, value: &str) -> bool {
    if value.chars().count() > crate::limits::MAX_TYPED_FIELD_CHARS {
        return false;
    }
    let value = match slot {
        "username" => {
            let free = d.username.trim().is_empty();
            if free {
                d.username = value.to_string();
            }
            return free;
        }
        "password" => {
            let free = d.password.is_empty();
            if free {
                d.password = value.to_string();
            }
            return free;
        }
        "url" => {
            let free = d.urls.iter().all(|u| u.trim().is_empty());
            if free {
                d.urls.push(value.to_string());
            }
            return free;
        }
        "wifi.hidden" => {
            let yes = matches!(value.to_ascii_lowercase().as_str(), "true" | "yes" | "1");
            if yes {
                d.typed.wifi.get_or_insert_default().hidden = true;
            }
            return yes || matches!(value.to_ascii_lowercase().as_str(), "false" | "no" | "0");
        }
        "wifi.security" => match wifi_security(value) {
            Some(s) => s.to_string(),
            None => return false,
        },
        "card.expiry" => {
            let (month, year) = parse_expiry(value);
            let card = d.card.get_or_insert_with(CardData::default);
            if month == 0 || year == 0 || card.expiry_year != 0 {
                return false;
            }
            card.expiry_month = month;
            card.expiry_year = year;
            return true;
        }
        "card.brand" => {
            let brand = brand_id(value);
            if !CARD_BRANDS.contains(&brand.as_str()) {
                return false;
            }
            brand
        }
        _ if slot.ends_with("_date")
            || slot.ends_with("_on")
            || slot.ends_with(".expires")
            || slot.ends_with(".valid_from") =>
        {
            date(value)
        }
        _ => value.to_string(),
    };
    let target = match slot.split_once('.') {
        Some(("card", _)) => card_slot(d.card.get_or_insert_with(CardData::default), slot),
        Some(("identity", _)) => {
            identity_slot(d.identity.get_or_insert_with(IdentityData::default), slot)
        }
        _ => crate::fields::named_slot(&mut d.typed, slot),
    };
    match target {
        Some(field) if field.trim().is_empty() => {
            *field = value;
            true
        }
        _ => false,
    }
}

/// The text field `card.<name>` of a card.
pub(crate) fn card_slot<'a>(card: &'a mut CardData, slot: &str) -> Option<&'a mut String> {
    Some(match slot {
        "card.cardholder_name" => &mut card.cardholder_name,
        "card.number" => &mut card.number,
        "card.security_code" => &mut card.security_code,
        "card.pin" => &mut card.pin,
        "card.brand" => &mut card.brand,
        _ => return None,
    })
}

/// The text field `identity.<name>` of an identity.
pub(crate) fn identity_slot<'a>(id: &'a mut IdentityData, slot: &str) -> Option<&'a mut String> {
    Some(match slot {
        "identity.honorific" => &mut id.honorific,
        "identity.first_name" => &mut id.first_name,
        "identity.middle_name" => &mut id.middle_name,
        "identity.last_name" => &mut id.last_name,
        "identity.email" => &mut id.email,
        "identity.phone" => &mut id.phone,
        "identity.address1" => &mut id.address1,
        "identity.address2" => &mut id.address2,
        "identity.address3" => &mut id.address3,
        "identity.city" => &mut id.city,
        "identity.region" => &mut id.region,
        "identity.postal_code" => &mut id.postal_code,
        "identity.country" => &mut id.country,
        "identity.company" => &mut id.company,
        "identity.birth_date" => &mut id.birth_date,
        _ => return None,
    })
}

/// The kind the custom fields of an entry without a type say it is, by a name only that kind has.
pub(crate) fn guess(fields: &[CustomField]) -> Option<ItemKind> {
    let names: Vec<String> = fields
        .iter()
        .filter(|f| !f.value.trim().is_empty())
        .map(|f| alnum(&f.name))
        .collect();
    let any = |list: &[&str]| names.iter().any(|n| list.contains(&n.as_str()));
    let slot =
        |table: Slots, slot: &str| table.iter().any(|(s, aliases)| *s == slot && any(aliases));
    Some(
        if any(&["iban", "ibannumber"])
            || slot(BANK, "bank.account_number")
                && (slot(BANK, "bank.routing_number")
                    || slot(BANK, "bank.bic")
                    || slot(BANK, "bank.bank_name"))
        {
            ItemKind::BankAccount
        } else if any(&["passportnumber", "passportno"]) {
            ItemKind::Passport
        } else if any(&[
            "licenseclass",
            "licenceclass",
            "driverslicensenumber",
            "driverlicensenumber",
            "driverslicencenumber",
            "drivinglicencenumber",
        ]) {
            ItemKind::DriverLicence
        } else if any(&["ssid", "networkname", "wirelessnetworkname"]) {
            ItemKind::Wifi
        } else if any(&["licensekey", "licencekey", "productkey"]) {
            ItemKind::SoftwareLicence
        } else if any(&[
            "recoveryphrase",
            "secretrecoveryphrase",
            "seedphrase",
            "mnemonic",
            "walletaddress",
        ]) {
            ItemKind::CryptoWallet
        } else if any(&[
            "apikey",
            "apisecret",
            "apitoken",
            "secretaccesskey",
            "clientsecret",
        ]) {
            ItemKind::ApiCredential
        } else {
            return None;
        },
    )
}

/// Gives an entry of an app without item types (or with a custom one) its kind, when [`guess`]
/// knows it and nothing says it is a login: a website, 2FA, a passkey or a password the kind has no
/// field for.
pub(crate) fn recognise(d: &mut Draft) {
    let Some(kind) = guess(&d.fields) else {
        return;
    };
    let holds_password = matches!(
        kind,
        ItemKind::Wifi | ItemKind::CryptoWallet | ItemKind::ApiCredential
    );
    let holds_urls = matches!(kind, ItemKind::SoftwareLicence | ItemKind::ApiCredential);
    if !matches!(d.kind, ItemKind::Login | ItemKind::Note)
        || !d.passkeys.is_empty()
        || !d.totp.trim().is_empty()
        || !(d.password.is_empty() || holds_password)
        || !(holds_urls || d.urls.iter().all(|u| u.trim().is_empty()))
    {
        return;
    }
    let raws = std::mem::take(&mut d.fields)
        .into_iter()
        .map(|f| Raw::new("", &f.name, f.value, Some(f.kind)))
        .collect();
    place(d, kind, raws);
}

/// Every value inside `v` (an object or list of an item type this version doesn't know), named by
/// its key.
pub(crate) fn flatten(v: &Value) -> Vec<Raw> {
    fn walk(key: &str, v: &Value, depth: usize, out: &mut Vec<Raw>) {
        if depth > 8 || out.len() >= 1000 {
            return;
        }
        match v {
            Value::Object(o) => {
                // A CXF editable field: its value, named by its label or the member it is in.
                if let (Some(value), Some(field_type)) =
                    (o.get("value"), o.get("fieldType").and_then(Value::as_str))
                {
                    let label = o.get("label").and_then(Value::as_str).unwrap_or_default();
                    let kind = (field_type == "concealed-string").then_some(FieldKind::Hidden);
                    let mut inner = Vec::new();
                    walk(key, value, depth + 1, &mut inner);
                    for r in inner {
                        out.push(Raw::new(key, label, r.value, kind.or(r.kind)));
                    }
                    return;
                }
                for (k, v) in o {
                    walk(k, v, depth + 1, out);
                }
            }
            Value::Array(list) => {
                for v in list {
                    walk(key, v, depth + 1, out);
                }
            }
            Value::String(s) if !s.trim().is_empty() => {
                out.push(Raw::new(key, "", s.as_str(), None))
            }
            Value::Number(n) => out.push(Raw::new(key, "", n.to_string(), None)),
            Value::Bool(b) => out.push(Raw::new(key, "", b.to_string(), None)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk("", v, 0, &mut out);
    out
}

/// A date as Passyble writes it: `2030-06-05` for `2030-06-05T00:00:00Z` and LastPass's
/// `June,5,2030`; anything else as it is (`05/06/2030` could be either month).
pub(crate) fn date(v: &str) -> String {
    let v = v.trim();
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    if let Some((day, time)) = v.split_once(['T', ' ']) {
        let parts: Vec<&str> = day.split('-').collect();
        if parts.len() == 3
            && digits(parts[0], 4)
            && digits(parts[1], 2)
            && digits(parts[2], 2)
            && time.contains(':')
        {
            return day.to_string();
        }
    }
    let parts: Vec<&str> = v.split(',').map(str::trim).collect();
    if let [month, day, year] = parts[..] {
        let (m, y) = parse_expiry(&format!("{month} {year}"));
        if m > 0 && y > 0 && !month.starts_with(|c: char| c.is_ascii_digit()) {
            return match day.parse::<u32>() {
                Ok(d) if (1..=31).contains(&d) => format!("{y:04}-{m:02}-{d:02}"),
                _ => format!("{y:04}-{m:02}"),
            };
        }
    }
    v.to_string()
}

/// A Wi-Fi security as [`crate::model::WIFI_SECURITY`], from the names apps use ("WPA2 Personal",
/// `wpa2p`, `nosec`). `None` for one Passyble has no value for, such as the enterprise types.
pub(crate) fn wifi_security(v: &str) -> Option<&'static str> {
    let n = alnum(v);
    if n.contains("enterprise")
        || n.contains("eap")
        || matches!(n.as_str(), "wpae" | "wpa2e" | "wpa3e")
    {
        return None;
    }
    match n.as_str() {
        "none" | "open" | "nosec" | "nopass" | "unsecured" | "nosecurity" => return Some("none"),
        _ => {}
    }
    ["wpa3", "wpa2", "wpa", "wep"]
        .into_iter()
        .find(|s| n.contains(s))
}

/// Whether `v` is an IBAN (its check digits hold).
fn is_iban(v: &str) -> bool {
    let v: String = v
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    let b = v.as_bytes();
    if !(15..=34).contains(&b.len())
        || !b.iter().all(u8::is_ascii_alphanumeric)
        || !b[..2].iter().all(u8::is_ascii_alphabetic)
        || !b[2..4].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let sum = b[4..].iter().chain(&b[..4]).fold(0u32, |acc, &c| {
        if c.is_ascii_digit() {
            (acc * 10 + u32::from(c - b'0')) % 97
        } else {
            (acc * 100 + u32::from(c - b'A') + 10) % 97
        }
    });
    sum == 1
}

/// Whether `v` has the shape of a BIC: four letters, a country, then three to six more.
fn is_bic(v: &str) -> bool {
    let b = v.trim().as_bytes();
    matches!(b.len(), 8 | 11)
        && b[..6].iter().all(u8::is_ascii_alphabetic)
        && b[6..].iter().all(u8::is_ascii_alphanumeric)
}

/// Makes `d` an SSH key from a private key as another app exports it: OpenSSH, SEC1 or PKCS#8
/// text. A key that can't be read (damaged, or its passphrase isn't known) is kept as it is in a
/// hidden field of a note, with a warning.
pub(crate) fn ssh_key(
    d: &mut Draft,
    private: &str,
    public: &str,
    passphrase: Option<&str>,
    label: &str,
    c: &mut Collector,
) {
    match read_ssh_key(private, passphrase) {
        Ok(data) => {
            d.kind = ItemKind::SshKey;
            d.typed.ssh_key = Some(data);
        }
        Err(reason) => {
            d.kind = ItemKind::Note;
            if !private.trim().is_empty() {
                c.warn(tr!(
                    "import.ssh_key_as_note",
                    entry = label,
                    reason = reason
                ));
            }
            d.field(&tr!("import.field.private_key"), private, FieldKind::Hidden);
            d.field(&tr!("import.field.public_key"), public, FieldKind::Text);
        }
    }
}

/// The error is for the user.
pub(crate) fn read_ssh_key(
    text: &str,
    passphrase: Option<&str>,
) -> std::result::Result<SshKeyData, String> {
    let passphrase = passphrase.filter(|p| !p.is_empty()).map(str::to_string);
    let error = match crate::ssh::ssh_key_data_from_private(text, passphrase) {
        Ok(data) => return Ok(data),
        Err(e) => e,
    };
    // An RSA key as PKCS#8 (1Password): only the CXF import reads that.
    let der = text
        .split_once("-----BEGIN PRIVATE KEY-----")
        .and_then(|(_, rest)| rest.split_once("-----END PRIVATE KEY-----"))
        .map(|(body, _)| body.split_whitespace().collect::<String>())
        .and_then(|body| crate::encoding::b64_decode(&body).ok());
    if let Some(der) = der {
        let cred = serde_json::json!({ "privateKey": crate::encoding::b64url_encode(der) });
        return crate::cxf::import_ssh_key(&cred).map(|(data, _)| data);
    }
    Err(match error {
        crate::ssh::SshKeyError::Invalid { .. } => tr!("import.cxf.skip.ssh_key"),
        e => e.to_string(),
    })
}

/// Custom fields within the caps of an item, so a long value can't make the whole entry fail: one
/// over the length is split into numbered parts, and fields over the count go to the notes, shown
/// ones first (hidden ones only when there are too many of them alone).
pub(crate) fn fit_fields(fields: &mut Vec<CustomField>, notes: &mut String) {
    let too_long = |f: &CustomField| {
        f.value.chars().count() > MAX_FIELD_VALUE_CHARS
            || f.name.chars().count() > MAX_FIELD_NAME_CHARS
    };
    if fields.iter().any(too_long) {
        for f in std::mem::take(fields) {
            if !too_long(&f) {
                fields.push(f);
                continue;
            }
            let chars: Vec<char> = f.value.chars().collect();
            let parts: Vec<&[char]> = chars.chunks(MAX_FIELD_VALUE_CHARS).collect();
            let name: String = f.name.chars().take(MAX_FIELD_NAME_CHARS - 20).collect();
            for (n, part) in parts.iter().enumerate() {
                fields.push(CustomField {
                    name: if parts.len() == 1 {
                        name.clone()
                    } else {
                        format!("{name} ({}/{})", n + 1, parts.len())
                    },
                    value: part.iter().collect(),
                    kind: f.kind,
                });
            }
        }
    }
    while fields.len() > MAX_ITEM_FIELDS {
        let Some(at) = fields.iter().rposition(|f| f.kind != FieldKind::Hidden) else {
            break;
        };
        let f = fields.remove(at);
        super::merge::append_notes(notes, &format!("{}: {}", f.name, f.value));
    }
}

/// The name people see for a field of a card, an identity or a typed kind (`bank.bic`), in the
/// core's language.
pub(crate) fn slot_label(slot: &str) -> String {
    let field = slot.split_once('.').map_or(slot, |(_, f)| f);
    match (slot, field) {
        ("card.number", _) => tr!("import.field.card_number"),
        ("wallet.address", _) => tr!("import.field.wallet_address"),
        ("licence.version", _) => tr!("import.field.version"),
        ("driver_licence.number", _) => tr!("import.field.license_number"),
        ("driver_licence.region", _) | ("identity.region", _) => tr!("import.field.state"),
        (_, "number") => tr!("import.field.passport_number"),
        (_, "cardholder_name") => tr!("import.field.cardholder"),
        (_, "security_code") => tr!("import.field.security_code"),
        (_, "expiry" | "expires" | "expires_on") => tr!("import.cxf.field.key_expires"),
        (_, "honorific") => tr!("import.field.title"),
        (_, "first_name") => tr!("import.field.first_name"),
        (_, "middle_name") => tr!("import.field.middle_name"),
        (_, "last_name") => tr!("import.field.last_name"),
        (_, "email") => tr!("import.field.email"),
        (_, "phone") => tr!("import.field.phone"),
        (_, "address1" | "address2" | "address3") => tr!("import.field.address"),
        (_, "city") => tr!("import.field.city"),
        (_, "postal_code") => tr!("import.field.postal_code"),
        (_, "country") => tr!("import.field.country"),
        (_, "company") => tr!("import.field.company"),
        (_, "birth_date") => tr!("import.field.birth_date"),
        (_, "birth_place") => tr!("import.field.place_of_birth"),
        (_, "credential_type") => tr!("import.field.credential_type"),
        (_, "valid_from") => tr!("import.cxf.field.valid_from"),
        (_, "bank_name") => tr!("import.field.bank"),
        (_, "holder") => tr!("import.field.account_holder"),
        (_, "account_type") => tr!("import.field.account_type"),
        (_, "account_number") => tr!("import.field.account_number"),
        (_, "routing_number") => tr!("import.field.routing_number"),
        (_, "branch") => tr!("import.field.branch"),
        (_, "full_name") => tr!("import.field.full_name"),
        (_, "nationality") => tr!("import.field.nationality"),
        (_, "issuing_country") => tr!("import.field.issuing_country"),
        (_, "issuing_authority") => tr!("import.field.issuing_authority"),
        (_, "sex") => tr!("import.field.gender"),
        (_, "issued_on") => tr!("import.field.issued_on"),
        (_, "licence_class") => tr!("import.field.licence_class"),
        (_, "ssid") => tr!("import.field.network_name"),
        (_, "security") => tr!("import.field.security"),
        (_, "product") => tr!("import.field.product"),
        (_, "license_key") => tr!("import.field.license_key"),
        (_, "licensed_to") => tr!("import.field.licensed_to"),
        (_, "order_number") => tr!("import.field.order_number"),
        (_, "purchase_date") => tr!("import.field.purchase_date"),
        (_, "wallet_type") => tr!("import.field.wallet_type"),
        (_, "recovery_phrase") => tr!("import.field.recovery_phrase"),
        (_, "network") => tr!("import.field.network"),
        (_, "derivation_path") => tr!("import.field.derivation_path"),
        (_, "private_key") => tr!("import.field.private_key"),
        (_, "public_key") => tr!("import.field.public_key"),
        // `bank.iban`, `bank.bic`, `bank.pin`, `card.pin`: the same in every language.
        _ => field.to_uppercase(),
    }
}

/// Whether the typed data of `a` and `b` names two different things: a field both have with
/// another value. Letter case, spaces and punctuation don't count; an SSH key goes by its
/// fingerprint.
pub(crate) fn typed_clash(a: &Item, b: &Item) -> bool {
    let theirs = crate::fields::item_named_fields(b);
    crate::fields::item_named_fields(a).iter().any(|f| {
        !matches!(
            f.name.as_str(),
            "ssh_key.private_key" | "ssh_key.public_key" | "ssh_key.comment" | "ssh_key.key_type"
        ) && theirs.iter().any(|t| {
            t.name == f.name
                && if f.name == "wifi.ssid" {
                    t.value != f.value
                } else {
                    alnum(&t.value) != alnum(&f.value)
                }
        })
    })
}

/// What makes a typed item the one it is: the account, document or key, not its title. `None` when
/// it isn't filled in.
pub(crate) fn typed_key(item: &Item) -> Option<String> {
    let first = |values: &[&str]| values.iter().map(|v| alnum(v)).find(|v| !v.is_empty());
    match item.kind {
        ItemKind::SshKey => item.ssh_key.as_ref().and_then(|k| {
            [&k.fingerprint, &k.public_key, &k.private_key]
                .into_iter()
                .find(|v| !v.trim().is_empty())
                .cloned()
        }),
        ItemKind::ApiCredential => Some(item.password.clone()).filter(|p| !p.is_empty()),
        ItemKind::BankAccount => item
            .bank
            .as_ref()
            .and_then(|b| first(&[&b.iban, &b.account_number])),
        ItemKind::Passport => item.passport.as_ref().and_then(|p| first(&[&p.number])),
        ItemKind::DriverLicence => item
            .driver_licence
            .as_ref()
            .and_then(|l| first(&[&l.document.number])),
        ItemKind::Wifi => item
            .wifi
            .as_ref()
            .map(|w| w.ssid.clone())
            .filter(|s| !s.is_empty()),
        ItemKind::SoftwareLicence => item.licence.as_ref().and_then(|l| first(&[&l.license_key])),
        ItemKind::CryptoWallet => item
            .wallet
            .as_ref()
            .and_then(|w| first(&[&w.recovery_phrase, &w.address])),
        _ => None,
    }
}

/// A title for a typed item that has none: what names it best, else the kind's name.
pub(crate) fn default_title(item: &Item) -> String {
    let named = match item.kind {
        ItemKind::SshKey => item.ssh_key.as_ref().map(|k| k.comment.clone()),
        ItemKind::BankAccount => item.bank.as_ref().map(|b| b.bank_name.clone()),
        ItemKind::Passport => item.passport.as_ref().map(|p| p.full_name.clone()),
        ItemKind::DriverLicence => item
            .driver_licence
            .as_ref()
            .map(|d| d.document.full_name.clone()),
        ItemKind::Wifi => item.wifi.as_ref().map(|w| w.ssid.clone()),
        ItemKind::SoftwareLicence => item.licence.as_ref().map(|l| l.product.clone()),
        _ => None,
    };
    named
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| crate::item_kind_label(item.kind))
}
