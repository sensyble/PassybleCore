//! The item types of other password managers, per importer: each arrives as Passyble's own kind,
//! what has no field is a custom field, hidden values stay hidden, and an unknown type is a note.
//! Fixtures are hand-written from each format's documented structure; all values are made up.

use std::io::{Cursor, Write};

use serde_json::json;

use super::typed::{date, wifi_security};
use super::*;

/// The IBAN registry's own example.
const IBAN: &str = "DE89370400440532013000";

fn parse(data: &str, name: &str) -> ImportReport {
    parse_import(data.as_bytes(), name, None).expect("parses")
}

fn find<'a>(r: &'a ImportReport, title: &str) -> &'a Item {
    let titles: Vec<&str> = r.items.iter().map(|i| i.title.as_str()).collect();
    r.items
        .iter()
        .find(|i| i.title == title)
        .unwrap_or_else(|| panic!("no item {title} in {titles:?}"))
}

/// The value and kind of custom field `name`.
fn field<'a>(item: &'a Item, name: &str) -> (&'a str, FieldKind) {
    let f = item
        .fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no field {name} in {:?}", item.fields));
    (f.value.as_str(), f.kind)
}

fn names(item: &Item) -> Vec<&str> {
    item.fields.iter().map(|f| f.name.as_str()).collect()
}

/// Every one of `values` is somewhere in the import.
fn nothing_lost(r: &ImportReport, values: &[&str]) {
    let all = serde_json::to_string(&r.items).unwrap();
    for v in values {
        assert!(all.contains(v), "{v} was dropped");
    }
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, content) in files {
        w.start_file(*name, options).unwrap();
        w.write_all(content).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn ssh_key() -> crate::SshKeyData {
    crate::ssh::ssh_key_generate(crate::ssh::SshKeyAlgorithm::Ed25519, "ann@pc").unwrap()
}

// ---- Bitwarden ------------------------------------------------------------------------------

#[test]
fn bitwarden_types() {
    let key = ssh_key();
    let data = json!({"encrypted": false, "items": [
        {"type": 5, "name": "Server", "sshKey": {"privateKey": key.private_key.clone(),
            "publicKey": key.public_key.clone(), "keyFingerprint": key.fingerprint.clone()}},
        {"type": 5, "name": "Broken key", "sshKey": {"privateKey": "nonsense", "publicKey": "ssh-x"}},
        {"type": 6, "name": "Checking", "notes": "joint",
         "fields": [{"name": "Card PIN", "value": "7788", "type": 1}],
         "bankAccount": {"bankName": "Big Bank", "nameOnAccount": "Ann Bee", "accountType": "checking",
            "accountNumber": "123456789", "routingNumber": "021000021", "branchNumber": "12", "pin": "9911",
            "swiftCode": "BIGBUS33", "iban": IBAN, "bankContactPhone": "555-0100"}},
        {"type": 7, "name": "Licence", "driversLicense": {"firstName": "Ann", "middleName": "C", "lastName": "Bee",
            "dateOfBirth": "1990-02-03", "licenseNumber": "D1234", "issuingCountry": "US", "issuingState": "CA",
            "issueDate": "2020-01-01", "expirationDate": "2030-01-01", "issuingAuthority": "DMV",
            "licenseClass": "C"}},
        {"type": 8, "name": "Passport", "passport": {"surname": "Bee", "givenName": "Ann", "dateOfBirth": "1990-02-03",
            "sex": "F", "birthPlace": "Austin", "nationality": "US", "issuingCountry": "US",
            "passportNumber": "P555", "passportType": "P", "nationalIdentificationNumber": "N-777",
            "issuingAuthority": "State", "issueDate": "2021-01-01", "expirationDate": "2031-01-01"}},
        {"type": 42, "name": "Later", "boatLicence": {"boatName": "Swan", "pin": "2468"}},
    ]});
    let r = parse(&data.to_string(), "bw.json");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);

    let server = find(&r, "Server");
    assert_eq!(server.kind, ItemKind::SshKey);
    assert_eq!(
        server.ssh_key.as_ref().unwrap().fingerprint,
        key.fingerprint
    );
    assert!(server.fields.is_empty(), "{:?}", server.fields);
    let broken = find(&r, "Broken key");
    assert_eq!(broken.kind, ItemKind::Note);
    assert_eq!(
        field(broken, "Private key"),
        ("nonsense", FieldKind::Hidden)
    );
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(r.warnings[0].contains("Broken key"));

    let checking = find(&r, "Checking");
    assert_eq!(
        (checking.kind, checking.notes.as_str()),
        (ItemKind::BankAccount, "joint")
    );
    let bank = checking.bank.as_ref().unwrap();
    assert_eq!(
        [
            &bank.bank_name,
            &bank.holder,
            &bank.account_type,
            &bank.account_number,
            &bank.routing_number,
            &bank.iban,
            &bank.bic,
            &bank.branch,
            &bank.pin
        ],
        [
            "Big Bank",
            "Ann Bee",
            "checking",
            "123456789",
            "021000021",
            IBAN,
            "BIGBUS33",
            "12",
            "9911"
        ]
    );
    assert_eq!(
        field(checking, "Bank contact phone"),
        ("555-0100", FieldKind::Text)
    );
    assert_eq!(field(checking, "Card PIN"), ("7788", FieldKind::Hidden));
    assert_eq!(checking.fields.len(), 2);

    let licence = find(&r, "Licence");
    assert_eq!(licence.kind, ItemKind::DriverLicence);
    let l = licence.driver_licence.as_ref().unwrap();
    assert_eq!(
        [
            &l.document.number,
            &l.document.full_name,
            &l.document.birth_date,
            &l.document.issuing_country,
            &l.document.issuing_authority,
            &l.document.issued_on,
            &l.document.expires_on,
            &l.licence_class,
            &l.region
        ],
        [
            "D1234",
            "Ann C Bee",
            "1990-02-03",
            "US",
            "DMV",
            "2020-01-01",
            "2030-01-01",
            "C",
            "CA"
        ]
    );
    assert!(licence.fields.is_empty(), "{:?}", licence.fields);

    let passport = find(&r, "Passport");
    assert_eq!(passport.kind, ItemKind::Passport);
    let p = passport.passport.as_ref().unwrap();
    assert_eq!(
        [
            &p.number,
            &p.full_name,
            &p.nationality,
            &p.birth_place,
            &p.sex,
            &p.expires_on
        ],
        ["P555", "Ann Bee", "US", "Austin", "F", "2031-01-01"]
    );
    assert_eq!(field(passport, "Passport type"), ("P", FieldKind::Text));
    assert_eq!(
        field(passport, "National identification number"),
        ("N-777", FieldKind::Hidden)
    );

    // A type from a version still to come.
    let later = find(&r, "Later");
    assert_eq!(later.kind, ItemKind::Note);
    assert_eq!(field(later, "Boat name"), ("Swan", FieldKind::Text));
    assert_eq!(field(later, "Pin"), ("2468", FieldKind::Hidden));
}

#[test]
fn bitwarden_csv_rows_of_other_types() {
    let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
               ,,card,Visa,the blue one,\"PIN: 1234\",0,,,,\n\
               ,,sshKey,Only a name,,,0,,,,\n";
    let r = parse(csv, "bitwarden.csv");
    let visa = find(&r, "Visa");
    assert_eq!(
        (visa.kind, visa.notes.as_str()),
        (ItemKind::Note, "the blue one")
    );
    assert_eq!(field(visa, "PIN"), ("1234", FieldKind::Hidden));
    assert_eq!(r.skipped.len(), 1, "nothing but a name");
}

// ---- 1Password ------------------------------------------------------------------------------

fn onepux(items: serde_json::Value, files: &[(&str, &[u8])]) -> ImportReport {
    let data = json!({"accounts": [{"attrs": {}, "vaults": [{"attrs": {"name": "Personal"}, "items": items}]}]});
    let data = data.to_string();
    let mut all: Vec<(&str, &[u8])> = vec![("export.data", data.as_bytes())];
    all.extend_from_slice(files);
    parse_import(&zip(&all), "x.1pux", None).unwrap()
}

fn onepux_item(category: &str, title: &str, fields: serde_json::Value) -> serde_json::Value {
    json!({"uuid": title, "state": "active", "categoryUuid": category, "overview": {"title": title},
        "details": {"sections": [{"title": "", "fields": fields}]}})
}

#[test]
fn onepassword_types() {
    let r = onepux(
        json!([
            onepux_item(
                "100",
                "Editor",
                json!([
                {"title": "version", "id": "product_version", "value": {"string": "4"}},
                {"title": "license key", "id": "reg_code", "value": {"concealed": "AAAA-BBBB"}},
                {"title": "licensed to", "id": "reg_name", "value": {"string": "Ann"}},
                {"title": "registered email", "id": "reg_email", "value": {"email": {"email_address": "ann@example.com"}}},
                {"title": "order number", "id": "order_number", "value": {"string": "O-1"}},
                {"title": "purchase date", "id": "order_date", "value": {"date": 1577836800}},
                {"title": "retail price", "id": "retail_price", "value": {"string": "49"}}])
            ),
            onepux_item(
                "101",
                "Bank",
                json!([
                {"title": "bank name", "id": "bankName", "value": {"string": "Big Bank"}},
                {"title": "name on account", "id": "owner", "value": {"string": "Ann Bee"}},
                {"title": "type", "id": "accountType", "value": {"menu": "savings"}},
                {"title": "routing number", "id": "routingNo", "value": {"string": "021000021"}},
                {"title": "account number", "id": "accountNo", "value": {"string": "123456789"}},
                {"title": "SWIFT", "id": "swift", "value": {"string": "BIGBUS33"}},
                {"title": "IBAN", "id": "iban", "value": {"string": IBAN}},
                {"title": "PIN", "id": "telephonePin", "value": {"concealed": "9911"}},
                {"title": "phone", "id": "branchPhone", "value": {"phone": "555-0100"}}])
            ),
            onepux_item(
                "103",
                "Licence",
                json!([
                {"title": "full name", "id": "fullname", "value": {"string": "Ann Bee"}},
                {"title": "date of birth", "id": "birthdate", "value": {"date": 631152000}},
                {"title": "number", "id": "number", "value": {"string": "D1234"}},
                {"title": "license class", "id": "class", "value": {"string": "C"}},
                {"title": "state", "id": "state", "value": {"string": "CA"}},
                {"title": "country", "id": "country", "value": {"string": "US"}},
                {"title": "expiry date", "id": "expiry_date", "value": {"monthYear": 203001}},
                {"title": "height", "id": "height", "value": {"string": "170"}}])
            ),
            onepux_item(
                "106",
                "Passport",
                json!([
                {"title": "type", "id": "type", "value": {"string": "P"}},
                {"title": "issuing country", "id": "issuing_country", "value": {"string": "US"}},
                {"title": "number", "id": "number", "value": {"string": "P555"}},
                {"title": "full name", "id": "fullname", "value": {"string": "Ann Bee"}},
                {"title": "sex", "id": "sex", "value": {"gender": "female"}},
                {"title": "expiry date", "id": "expiry_date", "value": {"date": 1893456000}}])
            ),
            onepux_item(
                "109",
                "Router",
                json!([
                {"title": "base station name", "id": "name", "value": {"string": "attic"}},
                {"title": "base station password", "id": "password", "value": {"concealed": "router-pw"}},
                {"title": "network name", "id": "network_name", "value": {"string": "Home net"}},
                {"title": "wireless security", "id": "wireless_security", "value": {"menu": "wpa2p"}},
                {"title": "wireless network password", "id": "wireless_password", "value": {"concealed": "wifi-pw"}}])
            ),
            onepux_item(
                "112",
                "API",
                json!([
                {"title": "username", "id": "username", "value": {"string": "svc"}},
                {"title": "credential", "id": "credential", "value": {"concealed": "tok-1"}},
                {"title": "type", "id": "type", "value": {"menu": "bearer"}},
                {"title": "expires", "id": "expires", "value": {"date": 1893456000}},
                {"title": "hostname", "id": "hostname", "value": {"string": "api.example.com"}},
                {"title": "filename", "id": "filename", "value": {"string": "key.json"}}])
            ),
            onepux_item(
                "115",
                "Coins",
                json!([
                {"title": "recovery phrase", "id": "recoveryPhrase", "value": {"concealed": "one two three"}},
                {"title": "wallet address", "id": "walletAddress", "value": {"string": "bc1qdemo"}},
                {"title": "password", "id": "password", "value": {"concealed": "wallet-pw"}},
                {"title": "exchange", "id": "exchange", "value": {"string": "none"}}])
            ),
            onepux_item(
                "999",
                "Later",
                json!([
                {"title": "code", "id": "x", "value": {"concealed": "secret-x"}}])
            ),
        ]),
        &[],
    );
    assert!(
        r.skipped.is_empty() && r.warnings.is_empty(),
        "{:?} {:?}",
        r.skipped,
        r.warnings
    );

    let editor = find(&r, "Editor");
    assert_eq!(
        (editor.kind, editor.username.as_str()),
        (ItemKind::SoftwareLicence, "ann@example.com")
    );
    let l = editor.licence.as_ref().unwrap();
    assert_eq!(
        [
            &l.version,
            &l.license_key,
            &l.licensed_to,
            &l.order_number,
            &l.purchase_date
        ],
        ["4", "AAAA-BBBB", "Ann", "O-1", "2020-01-01"]
    );
    assert_eq!(names(editor), ["retail price"]);

    let bank = find(&r, "Bank");
    assert_eq!(bank.kind, ItemKind::BankAccount);
    let b = bank.bank.as_ref().unwrap();
    assert_eq!(
        [
            &b.bank_name,
            &b.holder,
            &b.account_type,
            &b.routing_number,
            &b.account_number,
            &b.bic,
            &b.iban,
            &b.pin
        ],
        [
            "Big Bank",
            "Ann Bee",
            "savings",
            "021000021",
            "123456789",
            "BIGBUS33",
            IBAN,
            "9911"
        ]
    );
    assert_eq!(names(bank), ["phone"]);

    let licence = find(&r, "Licence").driver_licence.as_ref().unwrap();
    assert_eq!(
        [
            &licence.document.full_name,
            &licence.document.birth_date,
            &licence.document.number,
            &licence.licence_class,
            &licence.region,
            &licence.document.issuing_country,
            &licence.document.expires_on
        ],
        ["Ann Bee", "1990-01-01", "D1234", "C", "CA", "US", "2030-01"]
    );
    assert_eq!(names(find(&r, "Licence")), ["height"]);

    let passport = find(&r, "Passport").passport.as_ref().unwrap();
    assert_eq!(
        [
            &passport.number,
            &passport.full_name,
            &passport.sex,
            &passport.issuing_country,
            &passport.expires_on
        ],
        ["P555", "Ann Bee", "female", "US", "2030-01-01"]
    );
    assert_eq!(names(find(&r, "Passport")), ["type"]);

    let router = find(&r, "Router");
    let w = router.wifi.as_ref().unwrap();
    assert_eq!(
        (router.kind, router.password.as_str()),
        (ItemKind::Wifi, "wifi-pw")
    );
    assert_eq!((w.ssid.as_str(), w.security.as_str()), ("Home net", "wpa2"));
    assert_eq!(
        field(router, "base station password"),
        ("router-pw", FieldKind::Hidden)
    );

    let api = find(&r, "API");
    assert_eq!(
        (
            api.kind,
            api.username.as_str(),
            api.password.as_str(),
            api.urls.len()
        ),
        (ItemKind::ApiCredential, "svc", "tok-1", 1)
    );
    let a = api.api.as_ref().unwrap();
    assert_eq!(
        (a.credential_type.as_str(), a.expires.as_str()),
        ("bearer", "2030-01-01")
    );
    assert_eq!(names(api), ["filename"]);

    let coins = find(&r, "Coins");
    let w = coins.wallet.as_ref().unwrap();
    assert_eq!(
        (coins.kind, coins.password.as_str()),
        (ItemKind::CryptoWallet, "wallet-pw")
    );
    assert_eq!(
        (w.recovery_phrase.as_str(), w.address.as_str()),
        ("one two three", "bc1qdemo")
    );
    assert_eq!(names(coins), ["exchange"]);

    let later = find(&r, "Later");
    assert_eq!(later.kind, ItemKind::Note);
    assert_eq!(field(later, "code"), ("secret-x", FieldKind::Hidden));
}

/// A value 1Password hides never lands in a field Passyble shows.
#[test]
fn a_hidden_value_stays_hidden() {
    let r = onepux(
        json!([onepux_item(
            "106",
            "Passport",
            json!([
            {"title": "number", "id": "number", "value": {"concealed": "P555"}}])
        )]),
        &[],
    );
    let passport = find(&r, "Passport");
    assert_eq!(passport.kind, ItemKind::Passport);
    assert!(passport
        .passport
        .as_ref()
        .is_none_or(|p| p.number.is_empty()));
    assert_eq!(field(passport, "number"), ("P555", FieldKind::Hidden));
}

#[test]
fn onepassword_files_and_documents() {
    let r = onepux(
        json!([
            {"uuid": "d", "state": "active", "categoryUuid": "006", "overview": {"title": "Scan"},
             "details": {"notesPlain": "old one", "documentAttributes":
                {"fileName": "scan.pdf", "documentId": "doc1", "decryptedSize": 4}}},
            onepux_item("001", "Site", json!([
                {"title": "codes", "id": "f", "value": {"file": {"fileName": "codes.txt", "documentId": "doc2", "decryptedSize": 5}}},
                {"title": "lost", "id": "g", "value": {"file": {"fileName": "lost.txt", "documentId": "doc3", "decryptedSize": 5}}}])),
        ]),
        &[
            ("files/doc1__scan.pdf", b"%PDF"),
            ("files/doc2__codes.txt", b"12345"),
        ],
    );
    let scan = find(&r, "Scan");
    assert_eq!(
        (scan.kind, scan.notes.as_str()),
        (ItemKind::Note, "old one")
    );
    assert_eq!(
        (scan.attachments[0].name.as_str(), scan.attachments[0].size),
        ("scan.pdf", 4)
    );
    let site = find(&r, "Site");
    assert_eq!(site.kind, ItemKind::Login);
    assert_eq!(site.attachments.len(), 1);
    let (file, blob) = r
        .files
        .iter()
        .find(|(id, _)| *id == site.attachments[0].id)
        .unwrap();
    let vault = Vault::create("pw".into(), "dev".into()).unwrap();
    let saved = vault.upsert(site.clone()).unwrap();
    let plain = vault
        .attachment_open(saved.id, file.clone(), blob.clone())
        .unwrap();
    assert_eq!(&plain[..], b"12345");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(r.warnings[0].contains("Site: lost.txt"), "{:?}", r.warnings);
}

#[test]
fn onepassword_csv_types() {
    let csv = format!(
        "Title,Type,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes,IBAN,Bank name\n\
         Site,Login,ann,pw,,false,false,,,,\n\
         Money,Bank Account,,,,false,false,,joint,{IBAN},Big Bank\n"
    );
    let r = parse(&csv, "1Password.csv");
    assert_eq!(r.format, ImportFormat::OnePasswordCsv);
    let money = find(&r, "Money");
    assert_eq!(
        (money.kind, money.notes.as_str()),
        (ItemKind::BankAccount, "joint")
    );
    let b = money.bank.as_ref().unwrap();
    assert_eq!((b.iban.as_str(), b.bank_name.as_str()), (IBAN, "Big Bank"));
    assert_eq!(find(&r, "Site").kind, ItemKind::Login);
    nothing_lost(&r, &["ann", "pw", IBAN]);
}

// ---- LastPass -------------------------------------------------------------------------------

#[test]
fn lastpass_note_types() {
    let key = ssh_key();
    let note = |title: &str, body: &str| {
        format!(
            "http://sn,,,,\"{}\",{title},,0\n",
            body.replace('"', "\"\"")
        )
    };
    let csv = "url,username,password,totp,extra,name,grouping,fav\n".to_string()
        + &note("Bank", &format!("NoteType:Bank Account\nLanguage:en-US\nBank Name:Big Bank\nAccount Type:checking\nRouting Number:021000021\nAccount Number:123456789\nSWIFT Code:BIGBUS33\nIBAN Number:{IBAN}\nPin:9911\nBranch Address:1 Main\nBranch Phone:555-0100\nNotes:joint"))
        + &note("Licence", "NoteType:Driver's License\nNumber:D1234\nExpiration Date:January,1,2030\nLicense Class:C\nName:Ann Bee\nAddress:1 Main\nState:CA\nCountry:US\nDate of Birth:February,3,1990\nSex:F\nNotes:")
        + &note("Passport", "NoteType:Passport\nType:P\nName:Ann Bee\nCountry:US\nNumber:P555\nSex:F\nNationality:US\nIssuing Authority:State\nDate of Birth:February,3,1990\nIssued Date:,\nExpiration Date:March,4,2031\nNotes:")
        + &note("Key", &format!("NoteType:SSH Key\nBit Strength:256\nFormat:ed25519\nPassphrase:\nPrivate Key:{}\nPublic Key:{}\nHostname:db1\nNotes:prod", key.private_key.trim_end(), key.public_key))
        + &note("Editor", "NoteType:Software License\nLicense Key:AAAA-BBBB\nLicensee:Ann\nVersion:4\nPublisher:Acme\nNotes:")
        + &note("Net", "NoteType:Wi-Fi Password\nSSID:Home net\nPassword:wifi-pw\nConnection Type:Infrastructure\nAuthentication:WPA2-Personal\nNotes:")
        + &note("Gym", "NoteType:Membership\nMembership Number:M-1\nPassword:gym-pw\nNotes:third floor")
        + &note("Plain", "NoteType is only a word here");
    let r = parse(&csv, "lastpass.csv");
    assert!(
        r.skipped.is_empty() && r.warnings.is_empty(),
        "{:?} {:?}",
        r.skipped,
        r.warnings
    );

    let bank = find(&r, "Bank");
    assert_eq!(
        (bank.kind, bank.notes.as_str()),
        (ItemKind::BankAccount, "joint")
    );
    let b = bank.bank.as_ref().unwrap();
    assert_eq!(
        [
            &b.bank_name,
            &b.account_type,
            &b.routing_number,
            &b.account_number,
            &b.bic,
            &b.iban,
            &b.pin
        ],
        [
            "Big Bank",
            "checking",
            "021000021",
            "123456789",
            "BIGBUS33",
            IBAN,
            "9911"
        ]
    );
    assert_eq!(names(bank), ["Branch Address", "Branch Phone"]);

    let licence = find(&r, "Licence");
    assert_eq!(licence.kind, ItemKind::DriverLicence);
    let l = licence.driver_licence.as_ref().unwrap();
    assert_eq!(
        [
            &l.document.number,
            &l.document.full_name,
            &l.document.birth_date,
            &l.document.expires_on,
            &l.licence_class,
            &l.region
        ],
        ["D1234", "Ann Bee", "1990-02-03", "2030-01-01", "C", "CA"]
    );
    assert_eq!(names(licence), ["Address"]);

    let passport = find(&r, "Passport");
    let p = passport.passport.as_ref().unwrap();
    assert_eq!(
        [
            &p.number,
            &p.nationality,
            &p.issuing_country,
            &p.issuing_authority,
            &p.issued_on,
            &p.expires_on
        ],
        ["P555", "US", "US", "State", "", "2031-03-04"]
    );
    assert_eq!(names(passport), ["Type"]);

    let k = find(&r, "Key");
    assert_eq!((k.kind, k.notes.as_str()), (ItemKind::SshKey, "prod"));
    assert_eq!(k.ssh_key.as_ref().unwrap().fingerprint, key.fingerprint);
    assert_eq!(names(k), ["Bit Strength", "Format", "Hostname"]);

    let editor = find(&r, "Editor");
    let l = editor.licence.as_ref().unwrap();
    assert_eq!(
        (
            l.license_key.as_str(),
            l.licensed_to.as_str(),
            l.version.as_str()
        ),
        ("AAAA-BBBB", "Ann", "4")
    );
    assert_eq!(names(editor), ["Publisher"]);

    let net = find(&r, "Net");
    assert_eq!(
        (net.kind, net.password.as_str()),
        (ItemKind::Wifi, "wifi-pw")
    );
    let w = net.wifi.as_ref().unwrap();
    assert_eq!((w.ssid.as_str(), w.security.as_str()), ("Home net", "wpa2"));

    let gym = find(&r, "Gym");
    assert_eq!(
        (gym.kind, gym.notes.as_str()),
        (ItemKind::Note, "third floor")
    );
    assert_eq!(field(gym, "NoteType").0, "Membership");
    assert_eq!(field(gym, "Password"), ("gym-pw", FieldKind::Hidden));
    assert_eq!(find(&r, "Plain").notes, "NoteType is only a word here");
}

// ---- Dashlane -------------------------------------------------------------------------------

#[test]
fn dashlane_ids() {
    let ids = "type,number,name,issue_date,expiration_date,place_of_issue,state\n\
               passport,P555,Ann Bee,2021-01-01,2031-01-01,Austin,\n\
               license,D1234,Ann Bee,2020-01-01,2030-01-01,,CA\n\
               card,ID-9,Ann Bee,2020-01-01,2030-01-01,,\n\
               social_security,123-45-6789,Ann Bee,,,,\n\
               tax_number,T-1,,,,,\n\
               boat,B-1,Ann Bee,,,,\n";
    let credentials = "username,username2,username3,title,password,note,url,category,otpUrl\nann,,,Site,pw,,https://a.example,,\n";
    let data = zip(&[
        ("credentials.csv", credentials.as_bytes()),
        ("ids.csv", ids.as_bytes()),
    ]);
    let r = parse_import(&data, "dashlane.zip", None).unwrap();
    assert_eq!(r.format, ImportFormat::DashlaneCsv);
    assert!(
        r.skipped.is_empty() && r.warnings.is_empty(),
        "{:?} {:?}",
        r.skipped,
        r.warnings
    );
    assert_eq!(r.items.len(), 7);

    let p = r
        .items
        .iter()
        .find(|i| i.kind == ItemKind::Passport)
        .unwrap();
    let d = p.passport.as_ref().unwrap();
    assert_eq!(
        [
            &d.number,
            &d.full_name,
            &d.issued_on,
            &d.expires_on,
            &d.issuing_authority
        ],
        ["P555", "Ann Bee", "2021-01-01", "2031-01-01", "Austin"]
    );
    let l = r
        .items
        .iter()
        .find(|i| i.kind == ItemKind::DriverLicence)
        .unwrap();
    let d = l.driver_licence.as_ref().unwrap();
    assert_eq!(
        (d.document.number.as_str(), d.region.as_str()),
        ("D1234", "CA")
    );
    for (title, number) in [("ID card", "ID-9"), ("Tax number", "T-1")] {
        let note = find(&r, title);
        assert_eq!(note.kind, ItemKind::Note);
        assert_eq!(field(note, "Number"), (number, FieldKind::Hidden));
    }
    let boat = r
        .items
        .iter()
        .find(|i| i.fields.iter().any(|f| f.value == "B-1"))
        .unwrap();
    assert_eq!((boat.kind, field(boat, "Type").0), (ItemKind::Note, "boat"));
    nothing_lost(&r, &["123-45-6789"]);
}

#[test]
fn dashlane_bank_accounts() {
    let csv = format!(
        "type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,note,name\n\
         bank,Checking,Ann,,,,,021000021,123456789,US,Big Bank,joint,\n\
         bank,Giro,Ann,,,,,COBADEFF,{IBAN},DE,Bank,,\n"
    );
    let r = parse(&csv, "payments.csv");
    let checking = find(&r, "Checking");
    assert_eq!(
        (checking.kind, checking.notes.as_str()),
        (ItemKind::BankAccount, "joint")
    );
    let b = checking.bank.as_ref().unwrap();
    assert_eq!(
        [
            &b.bank_name,
            &b.holder,
            &b.routing_number,
            &b.account_number
        ],
        ["Big Bank", "Ann", "021000021", "123456789"]
    );
    assert_eq!(field(checking, "Country"), ("US", FieldKind::Text));
    // One column for either: an IBAN and a BIC by their shape.
    let b = find(&r, "Giro").bank.as_ref().unwrap();
    assert_eq!(
        [&b.iban, &b.bic, &b.account_number, &b.routing_number],
        [IBAN, "COBADEFF", "", ""]
    );
}

// ---- Proton Pass ----------------------------------------------------------------------------

#[test]
fn proton_types() {
    let key = ssh_key();
    let item = |name: &str, kind: &str, content: serde_json::Value, extra: serde_json::Value| {
        json!({"itemId": name, "state": 1, "data": {"metadata": {"name": name, "note": "n"}, "type": kind,
            "extraFields": extra, "content": content}})
    };
    let data = json!({"version": "1.30.0", "encrypted": false, "vaults": {"s": {"name": "Personal", "items": [
        item("Key", "sshKey", json!({"privateKey": key.private_key.clone(), "publicKey": key.public_key.clone(), "sections": []}), json!([])),
        item("Net", "wifi", json!({"ssid": "Home net", "password": "wifi-pw", "security": 3, "sections": [
            {"sectionName": "Router", "sectionFields": [{"fieldName": "admin", "type": "hidden", "data": {"content": "adm-pw"}}]}]}), json!([])),
        item("Pass", "custom", json!({"sections": [{"sectionName": "", "sectionFields": [
            {"fieldName": "Passport number", "type": "text", "data": {"content": "P555"}},
            {"fieldName": "Expiry date", "type": "timestamp", "data": {"timestamp": "2031-01-01T00:00:00.000Z"}}]}]}),
            json!([{"fieldName": "Nationality", "type": "text", "data": {"content": "US"}}])),
        item("Club", "custom", json!({"sections": []}), json!([
            {"fieldName": "Member", "type": "text", "data": {"content": "M-1"}},
            {"fieldName": "Code", "type": "totp", "data": {"totpUri": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}}])),
        item("Later", "boat", json!({"boatName": "Swan", "pin": "2468"}), json!([])),
    ]}}});
    let r = parse(&data.to_string(), "data.json");
    assert!(
        r.skipped.is_empty() && r.warnings.is_empty(),
        "{:?} {:?}",
        r.skipped,
        r.warnings
    );
    assert_eq!(
        find(&r, "Key").ssh_key.as_ref().unwrap().fingerprint,
        key.fingerprint
    );
    let net = find(&r, "Net");
    assert_eq!(
        (net.kind, net.password.as_str(), net.notes.as_str()),
        (ItemKind::Wifi, "wifi-pw", "n")
    );
    let w = net.wifi.as_ref().unwrap();
    assert_eq!((w.ssid.as_str(), w.security.as_str()), ("Home net", "wpa3"));
    assert_eq!(field(net, "admin"), ("adm-pw", FieldKind::Hidden));
    let pass = find(&r, "Pass");
    assert_eq!(pass.kind, ItemKind::Passport);
    let p = pass.passport.as_ref().unwrap();
    assert_eq!(
        [&p.number, &p.nationality, &p.expires_on],
        ["P555", "US", "2031-01-01"]
    );
    let club = find(&r, "Club");
    assert_eq!(
        (club.kind, field(club, "Member").0),
        (ItemKind::Note, "M-1")
    );
    assert_eq!(field(club, "Code").1, FieldKind::Hidden);
    let later = find(&r, "Later");
    assert_eq!(later.kind, ItemKind::Note);
    assert_eq!(field(later, "Pin"), ("2468", FieldKind::Hidden));
}

#[test]
fn proton_csv_types() {
    let cell = |v: serde_json::Value| v.to_string().replace('"', "\"\"");
    let csv = format!(
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
         creditCard,Visa,,,,,\"{}\",,1700000000,1700000000,Personal\n\
         wifi,Net,,,,,\"{}\",,1700000000,1700000000,Personal\n",
        cell(
            json!({"cardholderName": "Ann", "number": "4111111111111111", "verificationNumber": "321",
            "expirationDate": "2030-05", "pin": "4242", "note": "blue"})
        ),
        cell(json!({"ssid": "Home net", "password": "wifi-pw", "security": 2, "note": ""})),
    );
    let r = parse(&csv, "proton.csv");
    assert_eq!(r.format, ImportFormat::ProtonPassCsv);
    let visa = find(&r, "Visa");
    assert_eq!((visa.kind, visa.notes.as_str()), (ItemKind::Card, "blue"));
    let c = visa.card.as_ref().unwrap();
    assert_eq!(
        (
            c.number.as_str(),
            c.security_code.as_str(),
            c.pin.as_str(),
            c.expiry_month,
            c.expiry_year
        ),
        ("4111111111111111", "321", "4242", 5, 2030)
    );
    let net = find(&r, "Net");
    assert_eq!(
        (net.kind, net.password.as_str()),
        (ItemKind::Wifi, "wifi-pw")
    );
}

// ---- Enpass ---------------------------------------------------------------------------------

#[test]
fn enpass_types() {
    let f = |label: &str, kind: &str, value: &str, sensitive: u8| json!({"label": label, "type": kind, "value": value, "sensitive": sensitive, "deleted": 0, "order": 1, "uid": 1});
    let item = |title: &str, template: &str, category: &str, fields: serde_json::Value| {
        json!({"uuid": title, "title": title, "subtitle": "", "note": "n", "favorite": 0, "trashed": 0, "archived": 0,
            "template_type": template, "category": category, "updated_at": 1700000000, "folders": ["f1"], "fields": fields})
    };
    let mut site = item(
        "Site",
        "login.default",
        "login",
        json!([
            f("Username", "username", "ann", 0),
            f("E-mail", "email", "ann@example.com", 0),
            f("Password", "password", "pw", 1),
            f("Website", "url", "https://a.example", 0),
            f("One-time code", "totp", "JBSWY3DPEHPK3PXP", 1),
            f("ADDITIONAL DETAILS", "section", "", 0),
            f("Security answer", "text", "Rex", 1),
            f("Phone", "phone", "", 0)
        ]),
    );
    site["attachments"] = json!([{"name": "a.txt", "kind": "text/plain", "data": crate::encoding::b64_encode(b"hello")}]);
    let mut gone = item("Gone", "login.default", "login", json!([]));
    gone["trashed"] = json!(1);
    let data = json!({"folders": [{"uuid": "f1", "title": "Home", "parent_uuid": ""}], "items": [
        site,
        item("Visa", "creditcard.default", "creditcard", json!([
            f("Cardholder", "ccName", "Ann", 0), f("Type", "ccType", "Visa", 0), f("Number", "ccNumber", "4111111111111111", 1),
            f("CVC", "ccCvc", "321", 1), f("PIN", "ccPin", "4242", 1), f("Expiry date", "ccExpiry", "05/30", 0),
            f("Issuing bank", "ccBankname", "Big Bank", 0)])),
        item("Passport", "travel.passport", "travel", json!([
            f("Number", "text", "P555", 0), f("Full name", "text", "Ann Bee", 0), f("Expiry date", "date", "2031-01-01", 0),
            f("Type", "text", "P", 0)])),
        item("Licence", "license.driving", "license", json!([
            f("Number", "text", "D1234", 0), f("Name", "text", "Ann Bee", 0), f("Class", "text", "C", 0)])),
        item("Club", "misc.club", "misc", json!([f("Member", "text", "M-1", 0)])),
        gone,
    ]});
    let r = parse(&data.to_string(), "enpass.json");
    assert_eq!(r.format, ImportFormat::Enpass);
    assert_eq!(r.skipped.len(), 1, "{:?}", r.skipped);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let site = find(&r, "Site");
    assert_eq!(
        (site.kind, site.username.as_str(), site.password.as_str()),
        (ItemKind::Login, "ann", "pw")
    );
    assert_eq!((site.urls.len(), site.has_totp()), (1, true));
    assert_eq!(
        (site.tags.as_slice(), site.notes.as_str()),
        (&["Home".to_string()][..], "n")
    );
    assert_eq!(field(site, "Security answer"), ("Rex", FieldKind::Hidden));
    assert_eq!(site.attachments[0].name, "a.txt");
    nothing_lost(&r, &["ann@example.com"]);

    let visa = find(&r, "Visa");
    assert_eq!(visa.kind, ItemKind::Card);
    let c = visa.card.as_ref().unwrap();
    assert_eq!(
        (
            c.cardholder_name.as_str(),
            c.number.as_str(),
            c.security_code.as_str(),
            c.pin.as_str(),
            c.brand.as_str(),
            c.expiry_month,
            c.expiry_year
        ),
        ("Ann", "4111111111111111", "321", "4242", "visa", 5, 2030)
    );
    assert_eq!(names(visa), ["Issuing bank"]);

    let p = find(&r, "Passport").passport.as_ref().unwrap();
    assert_eq!(
        [&p.number, &p.full_name, &p.expires_on],
        ["P555", "Ann Bee", "2031-01-01"]
    );
    assert_eq!(names(find(&r, "Passport")), ["Type"]);
    let l = find(&r, "Licence").driver_licence.as_ref().unwrap();
    assert_eq!(
        [&l.document.number, &l.document.full_name, &l.licence_class],
        ["D1234", "Ann Bee", "C"]
    );
    let club = find(&r, "Club");
    assert_eq!(
        (club.kind, field(club, "Member").0),
        (ItemKind::Note, "M-1")
    );
}

// ---- NordPass -------------------------------------------------------------------------------

#[test]
fn nordpass_types() {
    let head = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields";
    let csv = format!(
        "{head}\n\
         Site,https://a.example,\"[\"\"https://b.example\"\"]\",ann,pw,,,,,,,,Home,,,,,,,,,password,\"[{{\"\"type\"\":\"\"hidden\"\",\"\"label\"\":\"\"Answer\"\",\"\"value\"\":\"\"Rex\"\"}}]\"\n\
         Visa,,,,,blue,Ann,4111111111111111,321,4242,05/30,73301,,,,,,,,,,credit_card,\n\
         Me,,,,,,,,,,,73301,,Ann Bee,555-0100,ann@example.com,1 Main,,Austin,US,TX,identity,\n\
         Door,,,,,4321,,,,,,,,,,,,,,,,note,\n\
         Home,,,,,,,,,,,,,,,,,,,,,folder,\n\
         Later,,,,,,,,,,,,,,,,1 Quay,,,,,boat,\n"
    );
    let r = parse(&csv, "nordpass.csv");
    assert_eq!(r.format, ImportFormat::NordpassCsv);
    assert!(
        r.skipped.is_empty() && r.warnings.is_empty(),
        "{:?} {:?}",
        r.skipped,
        r.warnings
    );
    assert_eq!(r.items.len(), 5, "a folder is no entry");

    let site = find(&r, "Site");
    assert_eq!(
        (site.kind, site.username.as_str(), site.password.as_str()),
        (ItemKind::Login, "ann", "pw")
    );
    assert_eq!(site.urls, ["https://a.example", "https://b.example"]);
    assert_eq!(site.tags, ["Home"]);
    assert_eq!(field(site, "Answer"), ("Rex", FieldKind::Hidden));

    let visa = find(&r, "Visa");
    assert_eq!((visa.kind, visa.notes.as_str()), (ItemKind::Card, "blue"));
    let c = visa.card.as_ref().unwrap();
    assert_eq!(
        (
            c.cardholder_name.as_str(),
            c.number.as_str(),
            c.security_code.as_str(),
            c.pin.as_str(),
            c.expiry_month,
            c.expiry_year
        ),
        ("Ann", "4111111111111111", "321", "4242", 5, 2030)
    );
    nothing_lost(&r, &["73301"]);

    let me = find(&r, "Me");
    assert_eq!(me.kind, ItemKind::Identity);
    let id = me.identity.as_ref().unwrap();
    assert_eq!(
        [
            &id.first_name,
            &id.last_name,
            &id.phone,
            &id.email,
            &id.address1,
            &id.city,
            &id.region,
            &id.postal_code,
            &id.country
        ],
        [
            "Ann",
            "Bee",
            "555-0100",
            "ann@example.com",
            "1 Main",
            "Austin",
            "TX",
            "73301",
            "US"
        ]
    );
    assert_eq!(
        (find(&r, "Door").kind, find(&r, "Door").notes.as_str()),
        (ItemKind::Note, "4321")
    );
    assert_eq!(find(&r, "Later").kind, ItemKind::Note);
    nothing_lost(&r, &["1 Quay"]);
}

// ---- Shared pieces --------------------------------------------------------------------------

/// A long value can't make an entry fail: it is split, and nothing of it is lost.
#[test]
fn values_over_the_caps_are_split() {
    let long = "x".repeat(12_000);
    let mut fields: Vec<_> = (0..120)
        .map(|n| json!({"name": format!("f{n}"), "value": format!("v{n}."), "type": 0}))
        .collect();
    fields.push(json!({"name": "blob", "value": long, "type": 1}));
    let data = json!({"encrypted": false, "items": [{"type": 2, "name": "Big", "fields": fields}]});
    let r = parse(&data.to_string(), "bw.json");
    let big = find(&r, "Big");
    crate::limits::check_item(big, None).unwrap();
    let parts: String = big
        .fields
        .iter()
        .filter(|f| f.name.starts_with("blob ("))
        .inspect(|f| assert_eq!(f.kind, FieldKind::Hidden))
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(parts.len(), 12_000);
    let kept = format!(
        "{} {}",
        big.notes,
        serde_json::to_string(&big.fields).unwrap()
    );
    for n in 0..120 {
        assert!(kept.contains(&format!("v{n}.")), "v{n}");
    }
}

/// The same document in two apps: one entry, with what each of them knew. Another document with
/// the same title stays apart.
#[test]
fn typed_items_match_by_what_they_are() {
    let vault = Vault::create("pw".into(), "dev".into()).unwrap();
    let have = vault
        .upsert(Item {
            kind: ItemKind::BankAccount,
            title: "Bank".into(),
            bank: Some(crate::BankAccountData {
                iban: "DE89 3704 0044 0532 0130 00".into(),
                holder: "Ann".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    let data = json!({"encrypted": false, "items": [
        {"type": 6, "name": "Bank", "bankAccount": {"iban": IBAN, "bankName": "Big Bank"}},
        {"type": 6, "name": "Bank", "bankAccount": {"accountNumber": "999", "bankName": "Small Bank"}},
    ]});
    let batch = import_parse(data.to_string().into_bytes(), "bw.json".into(), None).unwrap();
    let result = batch.commit(vault.clone()).unwrap();
    assert_eq!((result.added, result.merged), (1, 1), "{result:?}");
    let merged = vault.get(have.id).unwrap().unwrap().bank.unwrap();
    assert_eq!(
        (merged.holder.as_str(), merged.bank_name.as_str()),
        ("Ann", "Big Bank")
    );
    assert!(vault
        .items()
        .iter()
        .any(|i| i.bank.as_ref().is_some_and(|b| b.account_number == "999")));
}

#[test]
fn dates_and_securities_of_other_apps() {
    assert_eq!(date("2030-06-05T00:00:00.000Z"), "2030-06-05");
    assert_eq!(date("June,5,2030"), "2030-06-05");
    assert_eq!(date("June,,2030"), "2030-06");
    assert_eq!(date("05/06/2030"), "05/06/2030", "which is the month?");
    for (name, ours) in [
        ("WPA2 Personal", Some("wpa2")),
        ("wpa3p", Some("wpa3")),
        ("WEP", Some("wep")),
        ("nosec", Some("none")),
        ("WPA2 Enterprise", None),
        ("something", None),
    ] {
        assert_eq!(wifi_security(name), ours, "{name}");
    }
}
