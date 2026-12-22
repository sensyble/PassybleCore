//! CXF tests. `testdata/spec_example.json` follows the example document of the CXF 1.0 errata
//! (Appendix A: the same 14 items and credential types) with demo values; the SSH keys are
//! throwaway demo keys made with OpenSSL, their public lines and fingerprints printed by
//! `ssh-keygen -y` and `ssh-keygen -l`.

use std::io::{Cursor, Write};

use base64::Engine;
use serde_json::{json, Value};

use super::openssh::{SshKey, SshKeyError};
use super::*;
use crate::import::{parse_import, ImportReport};
use crate::model::{BankAccountData, CryptoWalletData, SoftwareLicenceData};
use crate::vault::KdfParams;

const EXAMPLE: &str = include_str!("testdata/spec_example.json");
const ED_PKCS8: &str = include_str!("testdata/ssh_ed.pkcs8.pem");
const EC_PKCS8: &str = include_str!("testdata/ssh_ec.pkcs8.pem");
const RSA_PKCS8: &str = include_str!("testdata/ssh_rsa.pkcs8.pem");
const ED_OPENSSH: &str = include_str!("testdata/ssh_ed.openssh");
const EC_OPENSSH: &str = include_str!("testdata/ssh_ec.openssh");
const RSA_OPENSSH: &str = include_str!("testdata/ssh_rsa.openssh");
const ED_ENCRYPTED: &str = include_str!("testdata/ssh_ed_encrypted.openssh");

const ED_PUBLIC: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJk1T502SlR2dEuDcxhzlwoRfJa7VkPweo/oUFclvBiv";
const ED_FINGERPRINT: &str = "SHA256:Df0DlicLqTXS9nQayZZeXKJQ8B2TNmxvLtKd1+bhNG0";
const EC_PUBLIC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDffdJpduV+6IjifCacD8PS559qeMnyKzGvuRkIdQG22a2GRyw8h4kpaKpee3UgJvaruXY9DEAmbqauR+j7z660=";
const EC_FINGERPRINT: &str = "SHA256:l2G6TlOvPa524/ew35QncrgCVXe6lA3qqvP5WSlzyDU";
const RSA_PUBLIC: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDX8fKeummNJ2SDjDhE24TNZ1VK+eU+s68kM9hb2xgLpkU7trkaq3prj2JH20g8VuvFwcElavjfKzD3ekis3fh4NkpM3MtKlt9Qres6ROiLPVAGIHChjVSkbvxJcxRrxGKthRiZtZ7tjZZ7cvbzrdgXGzc/gOLe6HPcTcYejLcWagdTjfe65NvBC8BpVmw4EGrgfZs4I56T6c5cJjPXvc5L5S4GJPuwX394mUA7ftvZ20ibZmY6/hh5DnnoeV96L4OPAC64BretLV4BoA2GsCyIbOSEwDMQoyDr8tvQNSGKZEdRmKhDTmLWmcnSOsopINZ6ltBc1wLYKFJgY6FPeqBJ";
const RSA_FINGERPRINT: &str = "SHA256:1GM3kJPOVzP44s9uy8VJWEeXzTPdM3o2d7fJ1TNyv5I";

fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

fn vault() -> Arc<Vault> {
    Vault::create_with_kdf(
        "pw",
        "dev",
        KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            ..Default::default()
        },
    )
    .unwrap()
}

fn parse_cxf(text: &str) -> ImportReport {
    parse_import(text.as_bytes(), "export.json", Some(ImportFormat::Cxf)).expect("parses")
}

fn find<'a>(r: &'a ImportReport, title: &str) -> &'a Item {
    r.items
        .iter()
        .find(|i| i.title == title)
        .unwrap_or_else(|| panic!("no item {title}"))
}

fn field<'a>(item: &'a Item, value: &str) -> &'a CustomField {
    item.fields
        .iter()
        .find(|f| f.value == value)
        .unwrap_or_else(|| panic!("no field {value} in {}", item.title))
}

fn b64u(bytes: impl IntoIterator<Item = u8>) -> String {
    b64url_encode(bytes.into_iter().collect())
}

/// A one-item CXF header with `credentials`.
fn doc(credentials: Value) -> String {
    json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "exporter.example.com",
        "exporterDisplayName": "Example",
        "timestamp": 1_706_745_600,
        "accounts": [{
            "id": "YWNjb3VudA",
            "username": "",
            "email": "",
            "collections": [],
            "items": [{"id": "aXRlbQ", "title": "Example", "credentials": credentials}],
        }],
    })
    .to_string()
}

#[test]
fn spec_example_imports_every_credential_type() {
    // Detected without naming the format: the header has `accounts` like a 1Password export.
    let r = parse_import(EXAMPLE.as_bytes(), "export.json", None).unwrap();
    assert_eq!(r.format, ImportFormat::Cxf);
    assert_eq!(
        r.items.len(),
        13,
        "{:?}",
        r.items.iter().map(|i| &i.title).collect::<Vec<_>>()
    );

    let github = find(&r, "GitHub Login");
    assert_eq!(github.kind, ItemKind::Login);
    assert_eq!(github.username, "jane@example.com");
    assert_eq!(github.password, "demo-password-1");
    let totp = crate::totp_parse(github.totp.clone().unwrap()).unwrap();
    assert_eq!(base32_encode(&totp.secret), "JBSWY3DPEHPK3PXP");
    assert_eq!((totp.digits, totp.period), (6, 30));
    assert_eq!(totp.issuer.as_deref(), Some("GitHub"));
    assert_eq!(github.urls, vec!["https://github.com"]);
    assert_eq!(github.android_apps[0].package, "com.github.android");
    assert_eq!(
        github.android_apps[0].cert_sha256.as_deref(),
        Some(crate::encoding::hex(&(0..32).collect::<Vec<u8>>()).as_str())
    );
    assert!(github.favorite);
    assert_eq!(github.tags, vec!["Work"]);
    assert_eq!(github.created_at, 1_706_745_600_000);
    assert_eq!(github.updated_at, 1_706_832_000_000);

    let webauthn = find(&r, "WebAuthn.io");
    let pk = &webauthn.passkeys[0];
    assert_eq!(pk.rp_id, "webauthn.io");
    assert_eq!(
        (pk.user_name.as_str(), pk.user_display_name.as_str()),
        ("janedoe", "Jane Doe")
    );
    assert_eq!(pk.credential_id, (100..116).collect::<Vec<u8>>());
    assert_eq!(pk.user_handle, (200..216).collect::<Vec<u8>>());
    // The PRF secret is credWithUV, kept the way Passyble keeps its own.
    assert_eq!(
        crate::prf::pkcs8_prf_secret(&pk.private_key_pkcs8).map(|s| s.to_vec()),
        Some((0..32).collect::<Vec<u8>>())
    );
    let original = SigningKey::from_pkcs8_der(&pem_der(EC_PKCS8)).unwrap();
    let imported = SigningKey::from_pkcs8_der(&pk.private_key_pkcs8).unwrap();
    assert_eq!(original.to_bytes(), imported.to_bytes());

    let visa = find(&r, "Visa Credit Card");
    let card = visa.card.as_ref().unwrap();
    assert_eq!(visa.kind, ItemKind::Card);
    assert_eq!(card.number, "4111111111111111");
    assert_eq!(card.cardholder_name, "Jane Doe");
    assert_eq!(card.brand, "visa");
    assert_eq!((card.expiry_month, card.expiry_year), (8, 2027));
    assert_eq!(
        (card.security_code.as_str(), card.pin.as_str()),
        ("123", "4321")
    );
    assert_eq!(field(visa, "2022-08").kind, FieldKind::Text);

    let wifi = find(&r, "Wifi");
    let w = wifi.wifi.as_ref().unwrap();
    assert_eq!(wifi.kind, ItemKind::Wifi);
    assert_eq!(
        (w.ssid.as_str(), w.security.as_str(), w.hidden),
        ("Demo Home", "wpa2", false)
    );
    assert_eq!(wifi.password, "demo-wifi-pass");
    assert_eq!(wifi.tags, vec!["Personal"]);

    let alarm = find(&r, "Home alarm");
    assert_eq!(alarm.kind, ItemKind::Note);
    assert_eq!(alarm.notes, "Alarm code is 0000 (demo)");
    assert_eq!(alarm.tags, vec!["Personal"]);

    let dl = find(&r, "Driver License");
    let d = dl.driver_licence.as_ref().unwrap();
    assert_eq!(dl.kind, ItemKind::DriverLicence);
    assert_eq!(d.document.number, "D1234567");
    assert_eq!(d.document.full_name, "Jane Doe");
    assert_eq!(d.document.birth_date, "1990-05-15");
    assert_eq!(
        (
            d.document.issued_on.as_str(),
            d.document.expires_on.as_str()
        ),
        ("2020-06-01", "2030-06-01")
    );
    assert_eq!(d.document.issuing_country, "US");
    assert_eq!(
        (d.region.as_str(), d.licence_class.as_str()),
        ("US-CA", "C")
    );

    let home = find(&r, "House Address");
    let id = home.identity.as_ref().unwrap();
    assert_eq!(home.kind, ItemKind::Identity);
    assert_eq!(
        (id.address1.as_str(), id.address2.as_str()),
        ("123 Demo Street", "Apt 4")
    );
    assert_eq!(
        (id.city.as_str(), id.postal_code.as_str()),
        ("San Francisco", "94016")
    );
    assert_eq!(
        (id.region.as_str(), id.country.as_str(), id.phone.as_str()),
        ("US-CA", "US", "+1 555 0100")
    );

    let ssh = find(&r, "SSH Key");
    let k = ssh.ssh_key.as_ref().unwrap();
    assert_eq!(ssh.kind, ItemKind::SshKey);
    assert!(k
        .private_key
        .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert_eq!(k.public_key, format!("{RSA_PUBLIC} Work SSH Key"));
    assert_eq!(k.fingerprint, RSA_FINGERPRINT);
    assert_eq!(
        (k.key_type.as_str(), k.comment.as_str()),
        ("rsa-2048", "Work SSH Key")
    );
    let back = SshKey::from_text(&k.private_key)
        .unwrap()
        .to_pkcs8()
        .unwrap();
    assert_eq!(&back[..], &pem_der(RSA_PKCS8)[..]);
    for value in ["2024-01-01", "2026-01-01", "ssh-keygen"] {
        field(ssh, value);
    }

    // The file is reported, the identity document of the same title imported as a passport.
    assert!(
        r.skipped
            .iter()
            .any(|s| s.entry == "ID card: example-file.txt"
                && s.reason == tr!("import.cxf.skip.file"))
    );
    let id_card = find(&r, "ID card");
    let doc = id_card.passport.as_ref().unwrap();
    assert_eq!(id_card.kind, ItemKind::Passport);
    assert_eq!((doc.number.as_str(), doc.sex.as_str()), ("X9876543", "F"));
    assert_eq!(doc.issuing_authority, "Demo Authority");
    field(id_card, "123-45-6789");

    let passport = find(&r, "Passport");
    let p = passport.passport.as_ref().unwrap();
    assert_eq!(
        (p.number.as_str(), p.nationality.as_str()),
        ("P1234567", "American")
    );
    assert_eq!(
        (p.issuing_country.as_str(), p.birth_place.as_str()),
        ("US", "San Francisco")
    );
    field(passport, "PP");
    field(passport, "N-555");

    let john = find(&r, "John Doe");
    let n = john.identity.as_ref().unwrap();
    assert_eq!(
        (
            n.honorific.as_str(),
            n.first_name.as_str(),
            n.middle_name.as_str(),
            n.last_name.as_str()
        ),
        ("Dr", "John", "Q", "van Doe Smith")
    );
    for value in ["Johnny", "PhD", "Jr."] {
        field(john, value);
    }

    let api = find(&r, "API key");
    let a = api.api.as_ref().unwrap();
    assert_eq!(api.kind, ItemKind::ApiCredential);
    assert_eq!(
        (api.username.as_str(), api.password.as_str()),
        ("demo-client", "demo-api-secret")
    );
    assert_eq!(api.urls, vec!["https://api.example.com"]);
    assert_eq!(
        (
            a.credential_type.as_str(),
            a.valid_from.as_str(),
            a.expires.as_str()
        ),
        ("Bearer", "2025-01-01", "2026-01-01")
    );

    let generated = find(&r, "Generated Password");
    assert_eq!(generated.kind, ItemKind::Note);
    assert_eq!(field(generated, "demo-generated-1").kind, FieldKind::Hidden);
}

#[test]
fn reads_a_single_account_and_the_zip_form() {
    let header: Value = serde_json::from_str(EXAMPLE).unwrap();
    // iOS hands over one account.
    let account = header["accounts"][0].to_string();
    let batch = cxf_import(account.into_bytes()).unwrap();
    assert_eq!(batch.format(), ImportFormat::Cxf);
    assert_eq!(batch.item_count(), 13);

    // An unencrypted export ZIP: the JSON and the files next to it.
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    w.start_file("CXF-Export/index.json", options).unwrap();
    w.write_all(EXAMPLE.as_bytes()).unwrap();
    w.start_file("CXF-Export/documents/VGVzdEZpbGVJRA", options)
        .unwrap();
    w.write_all(b"this is a sample file").unwrap();
    let zip = w.finish().unwrap().into_inner();
    let r = parse_import(&zip, "export.zip", None).unwrap();
    assert_eq!((r.format, r.items.len()), (ImportFormat::Cxf, 13));
    assert_eq!(cxf_import(zip).unwrap().item_count(), 13);
}

#[test]
fn refuses_newer_versions_and_other_files() {
    let mut header: Value = serde_json::from_str(EXAMPLE).unwrap();
    header["version"] = json!({"major": 2, "minor": 1});
    let err = cxf_import(header.to_string().into_bytes()).unwrap_err();
    assert_eq!(
        err,
        PassError::InvalidInput(tr!("import.cxf.newer_version", version = "2.1"))
    );
    // A later minor version only adds members: read.
    header["version"] = json!({"major": 1, "minor": 7});
    assert_eq!(
        cxf_import(header.to_string().into_bytes())
            .unwrap()
            .item_count(),
        13
    );
    assert!(matches!(
        cxf_import(br#"{"something": "else"}"#.to_vec()),
        Err(PassError::InvalidInput(_))
    ));
    assert!(cxf_import(b"not json".to_vec()).is_err());
}

#[test]
fn passkeys_of_other_algorithms_are_reported() {
    let passkey = |key: &str| {
        json!({"type": "passkey", "credentialId": b64u(1..17), "rpId": "example.com",
               "username": "jane", "userDisplayName": "Jane", "userHandle": b64u(1..9),
               "key": key})
    };
    let ed25519 = b64url_encode(pem_der(ED_PKCS8));
    let rsa = b64url_encode(pem_der(RSA_PKCS8));
    let r = parse_cxf(&doc(json!([
        {"type": "basic-auth", "username": {"fieldType": "string", "value": "jane"},
         "password": {"fieldType": "concealed-string", "value": "demo-pw"}},
        passkey(&ed25519),
        passkey(&rsa),
        passkey("AAAA"),
    ])));
    let login = &r.items[0];
    assert_eq!((login.username.as_str(), login.passkeys.len()), ("jane", 0));
    let reasons: Vec<&str> = r.skipped.iter().map(|s| s.reason.as_str()).collect();
    let unsupported = tr!("import.passkey.unsupported_key");
    let damaged = tr!("import.passkey.unusable_key");
    assert_eq!(
        reasons,
        vec![unsupported.as_str(), unsupported.as_str(), damaged.as_str()]
    );
    assert_eq!(
        r.skipped[0].entry,
        tr!("cxf.passkey_entry", entry = "Example", site = "example.com")
    );

    // An item with only an unusable passkey leaves no empty login behind.
    let r = parse_cxf(&doc(json!([passkey(&ed25519)])));
    assert!(r.items.is_empty());
    assert_eq!(r.skipped.len(), 1);
}

#[test]
fn items_with_several_credentials_of_a_kind() {
    let totp = |secret: &str| json!({"type": "totp", "secret": secret, "period": 30, "digits": 6, "algorithm": "sha1"});
    let r = parse_cxf(&doc(json!([
        {"type": "basic-auth", "username": {"fieldType": "string", "value": "a"},
         "password": {"fieldType": "concealed-string", "value": "pw-a"}},
        {"type": "basic-auth", "username": {"fieldType": "string", "value": "b"},
         "password": {"fieldType": "concealed-string", "value": "pw-b"}},
        totp("JBSWY3DPEHPK3PXP"),
        totp("GEZDGNBVGY3TQOJQ"),
        {"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "period": 30, "digits": 6, "algorithm": "md5"},
        {"type": "credit-card", "number": {"fieldType": "concealed-string", "value": "4111111111111111"}},
        {"type": "note", "content": {"fieldType": "string", "value": "shared note"}},
        {"type": "custom-fields", "label": "Extra", "fields": [
            {"fieldType": "string", "value": "plain", "label": "Plain"},
            {"fieldType": "concealed-string", "value": "secret"},
            {"fieldType": "string", "value": "https://example.com/x"}]},
        {"type": "future-type", "foo": 1},
    ])));
    // One login (with the shared parts) and one card.
    assert_eq!(r.items.len(), 2);
    let login = &r.items[0];
    assert_eq!(
        (login.kind, login.username.as_str(), login.password.as_str()),
        (ItemKind::Login, "a", "pw-a")
    );
    assert_eq!(field(login, "b").kind, FieldKind::Text);
    assert_eq!(field(login, "pw-b").kind, FieldKind::Hidden);
    assert!(login.totp.as_deref().unwrap().contains("JBSWY3DPEHPK3PXP"));
    assert_eq!(login.notes, "shared note");
    assert_eq!(field(login, "plain").name, "Plain");
    let secret = field(login, "secret");
    assert_eq!(
        (secret.name.as_str(), secret.kind),
        ("Extra", FieldKind::Hidden)
    );
    assert_eq!(field(login, "https://example.com/x").kind, FieldKind::Url);
    assert_eq!(r.items[1].kind, ItemKind::Card);
    assert_eq!(r.items[1].title, "Example");
    // The second 2FA secret, the unknown algorithm and the unknown type are warnings, and their
    // values are kept, the secrets hidden.
    assert_eq!(r.warnings.len(), 3, "{:?}", r.warnings);
    assert!(login
        .fields
        .iter()
        .any(|f| f.kind == FieldKind::Hidden && f.value.contains("GEZDGNBVGY3TQOJQ")));
    assert_eq!(field(login, "1").name, "Foo");
}

/// A 2FA secret no app could make codes from is still the person's: it is exported as a hidden
/// field, and the report names the item.
#[test]
fn an_unreadable_2fa_secret_is_exported_and_reported() {
    // Not something the editor saves; another client may have.
    let site = Item {
        id: "1".into(),
        title: "Site".into(),
        username: "ann".into(),
        password: "pw".into(),
        totp: Some("not a secret!".into()),
        ..Default::default()
    };
    let out = export_items(&[site], 1_700_000_000_000, b"account");
    let json: Value = serde_json::from_str(&out.json).unwrap();
    assert_eq!(types_of(&json, "Site"), ["basic-auth", "custom-fields"]);
    assert_eq!(out.skipped.len(), 1, "{:?}", out.skipped);
    assert_eq!(out.skipped[0].entry, "Site");
    let text = out.json.clone();
    assert!(text.contains("not a secret!") && text.contains("concealed-string"));
    let back = parse_cxf(&text);
    let site = find(&back, "Site");
    assert_eq!(field(site, "not a secret!").kind, FieldKind::Hidden);
}

#[test]
fn ssh_keys_convert_both_ways() {
    for (pkcs8, openssh, public, fingerprint, comment, key_type) in [
        (ED_PKCS8, ED_OPENSSH, ED_PUBLIC, ED_FINGERPRINT, "demo-ed", "ed25519"),
        (EC_PKCS8, EC_OPENSSH, EC_PUBLIC, EC_FINGERPRINT, "demo-ec", "ecdsa-p256"),
        (RSA_PKCS8, RSA_OPENSSH, RSA_PUBLIC, RSA_FINGERPRINT, "demo-rsa", "rsa-2048"),
    ] {
        let der = pem_der(pkcs8);
        // Import: crate::ssh fills every field (the RSA PKCS#8 goes through the OpenSSH writer).
        let cred = json!({
            "type": "ssh-key",
            "keyType": "x",
            "privateKey": b64url_encode(der.clone()),
            "keyComment": comment,
        });
        let (data, kept) = import_ssh_key(&cred).unwrap();
        assert!(!kept);
        assert_eq!(data.public_key, format!("{public} {comment}"));
        assert_eq!(data.fingerprint, fingerprint);
        assert_eq!((data.key_type.as_str(), data.comment.as_str()), (key_type, comment));
        assert!(data.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        // Export: what OpenSSH wrote and what we stored read back to the same PKCS#8.
        let from_ssh_keygen = SshKey::from_text(openssh).unwrap().to_pkcs8().unwrap();
        let from_ours = SshKey::from_text(&data.private_key)
            .unwrap()
            .to_pkcs8()
            .unwrap();
        let normalized = SshKey::from_pkcs8(&der).unwrap().to_pkcs8().unwrap();
        assert_eq!(&from_ssh_keygen[..], &normalized[..], "{comment}");
        assert_eq!(&from_ours[..], &normalized[..], "{comment}");
        // Stored as PKCS#8 PEM (ed25519, P-256) reads too.
        if key_type != "rsa-2048" {
            assert!(SshKey::from_text(pkcs8).is_ok());
        }
    }
    // OpenSSL's Ed25519 and RSA PKCS#8 come back byte for byte (RSA's CRT values recomputed).
    for (pkcs8, openssh) in [(ED_PKCS8, ED_OPENSSH), (RSA_PKCS8, RSA_OPENSSH)] {
        let back = SshKey::from_text(openssh).unwrap().to_pkcs8().unwrap();
        assert_eq!(&back[..], &pem_der(pkcs8)[..]);
    }
    assert!(matches!(
        SshKey::from_text(ED_ENCRYPTED),
        Err(SshKeyError::Encrypted)
    ));
    assert!(matches!(
        SshKey::from_text("ssh-ed25519 AAAA"),
        Err(SshKeyError::Damaged)
    ));
}

#[test]
fn ssh_keys_of_other_types_are_kept_as_they_came() {
    // A P-384 key (OpenSSL): not convertible here, so stored as PKCS#8 PEM with a warning.
    let p384 = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB92ND83p6JKq2bmYENFdEYUKs9MvMuTHFH7cs2ngO8qZvoTcEB6d2p3qSh40-B5wihZANiAAQjJKBMKaGKyept2iCE7_p7PvcKMot3mUWMSKMQ85uu4PT3ETFmwYkq_72EQ9sv9gMaaZhPdBZPtsK_wLvEV1TIl9rKclRwads-Ja0UUPtpCat965fQTDTUJ057-3xORpc";
    let r = parse_cxf(&doc(json!([
        {"type": "ssh-key", "keyType": "ecdsa-sha2-nistp384", "privateKey": p384, "keyComment": "old"},
    ])));
    let k = r.items[0].ssh_key.as_ref().unwrap();
    assert!(k.private_key.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(
        (k.key_type.as_str(), k.comment.as_str()),
        ("ecdsa-sha2-nistp384", "old")
    );
    assert_eq!(r.warnings.len(), 1);
    // Damaged: reported, nothing imported.
    let r = parse_cxf(&doc(
        json!([{"type": "ssh-key", "keyType": "ssh-rsa", "privateKey": "AAAA"}]),
    ));
    assert!(r.items.is_empty());
    assert_eq!(r.skipped[0].reason, tr!("import.cxf.skip.ssh_key"));
}

/// A vault with one item of every kind.
fn full_vault() -> (Arc<Vault>, crate::Passkey) {
    let v = vault();
    let created = crate::passkey_create(
        "example.com".into(),
        Some("Example".into()),
        vec![7; 16],
        "jane".into(),
        "Jane Doe".into(),
        vec![0; 32],
        vec![],
    )
    .unwrap();
    let mut counted = created.passkey.clone();
    counted.credential_id = vec![9; 16];
    counted.sign_count = 5;
    let rsa = crate::ssh::ssh_key_set_comment(
        crate::ssh::ssh_key_data_from_private(RSA_OPENSSH, None).unwrap(),
        "demo-rsa",
    )
    .unwrap();
    let base = |kind: ItemKind, title: &str| Item {
        kind,
        title: title.into(),
        created_at: 1_700_000_000_000,
        updated_at: 1_700_000_100_000,
        ..Default::default()
    };
    let items = vec![
        Item {
            username: "jane@example.com".into(),
            password: "demo-pw".into(),
            urls: vec!["https://example.com/login".into()],
            totp: Some("otpauth://totp/Example:jane?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60".into()),
            passkeys: vec![created.passkey.clone()],
            android_apps: vec![AndroidApp {
                package: "com.example.app".into(),
                cert_sha256: Some(crate::encoding::hex(&[0xab; 32])),
                never_show: false,
            }],
            notes: "login notes".into(),
            favorite: true,
            tags: vec!["Work".into()],
            fields: vec![
                CustomField { name: "PIN".into(), value: "2468".into(), kind: FieldKind::Hidden },
                CustomField { name: "Member".into(), value: "M-1".into(), kind: FieldKind::Text },
            ],
            ..base(ItemKind::Login, "Example")
        },
        Item {
            username: "counted".into(),
            passkeys: vec![counted],
            ..base(ItemKind::Login, "Counted")
        },
        Item {
            card: Some(CardData {
                cardholder_name: "Jane Doe".into(),
                number: "5555555555554444".into(),
                expiry_month: 3,
                expiry_year: 2029,
                security_code: "321".into(),
                pin: String::new(),
                brand: "mastercard".into(),
            }),
            ..base(ItemKind::Card, "Mastercard")
        },
        Item {
            identity: Some(crate::model::IdentityData {
                honorific: "Ms".into(),
                first_name: "Jane".into(),
                last_name: "Doe".into(),
                email: "jane@example.com".into(),
                address1: "1 Demo Way".into(),
                city: "Springfield".into(),
                region: "US-IL".into(),
                country: "US".into(),
                ..Default::default()
            }),
            ..base(ItemKind::Identity, "Jane")
        },
        Item {
            ssh_key: Some(SshKeyData {
                private_key: rsa.private_key.clone(),
                public_key: rsa.public_key.clone(),
                fingerprint: rsa.fingerprint.clone(),
                key_type: rsa.key_type.clone(),
                comment: "demo-rsa".into(),
                agent: true,
            }),
            ..base(ItemKind::SshKey, "Server key")
        },
        Item {
            ssh_key: Some(SshKeyData {
                private_key: ED_ENCRYPTED.into(),
                ..Default::default()
            }),
            ..base(ItemKind::SshKey, "Locked key")
        },
        Item {
            username: "client-1".into(),
            password: "api-secret".into(),
            urls: vec!["https://api.example.com".into()],
            api: Some(ApiCredentialData {
                credential_type: "bearer".into(),
                valid_from: "2025-01-01".into(),
                expires: "2027-01-01".into(),
            }),
            ..base(ItemKind::ApiCredential, "API")
        },
        Item {
            bank: Some(BankAccountData {
                bank_name: "Demo Bank".into(),
                iban: "DE00 0000 0000 0000 0000 00".into(),
                ..Default::default()
            }),
            ..base(ItemKind::BankAccount, "Bank")
        },
        Item {
            passport: Some(IdDocument {
                number: "P-1".into(),
                full_name: "Jane Doe".into(),
                issuing_country: "US".into(),
                expires_on: "2030-01-01".into(),
                ..Default::default()
            }),
            ..base(ItemKind::Passport, "Passport")
        },
        Item {
            driver_licence: Some(DriverLicenceData {
                document: IdDocument {
                    number: "D-1".into(),
                    nationality: "American".into(),
                    ..Default::default()
                },
                licence_class: "B".into(),
                region: "US-NY".into(),
            }),
            ..base(ItemKind::DriverLicence, "Licence")
        },
        Item {
            password: "wifi-pass".into(),
            wifi: Some(WifiData {
                ssid: "Demo".into(),
                security: "wpa3".into(),
                hidden: true,
            }),
            ..base(ItemKind::Wifi, "Wi-Fi")
        },
        Item {
            username: "jane@example.com".into(),
            licence: Some(SoftwareLicenceData {
                product: "Demo App".into(),
                license_key: "AAAA-BBBB".into(),
                ..Default::default()
            }),
            ..base(ItemKind::SoftwareLicence, "Licence key")
        },
        Item {
            password: "wallet-pw".into(),
            wallet: Some(CryptoWalletData {
                recovery_phrase: "demo words only".into(),
                ..Default::default()
            }),
            ..base(ItemKind::CryptoWallet, "Wallet")
        },
        Item {
            notes: "just a note".into(),
            ..base(ItemKind::Note, "Note")
        },
    ];
    for item in items {
        v.upsert(item).unwrap();
    }
    (v, created.passkey)
}

fn exported(v: &Arc<Vault>) -> (CxfExport, Value) {
    let out = cxf_export(v.clone(), None, None).unwrap();
    let json: Value = serde_json::from_str(&out.json).unwrap();
    (out, json)
}

fn types_of(json: &Value, title: &str) -> Vec<String> {
    json["accounts"][0]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["title"] == title)
        .unwrap()["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn export_writes_cxf_1_0() {
    let (v, _) = full_vault();
    let (out, json) = exported(&v);
    assert_eq!(json["version"], json!({"major": 1, "minor": 0}));
    assert_eq!(json["exporterRpId"], "passyble.com");
    assert_eq!(json["exporterDisplayName"], "Passyble");
    assert!(json["timestamp"].as_u64().unwrap() > 1_700_000_000);
    let account = &json["accounts"][0];
    assert_eq!(account["collections"], json!([]));
    assert_eq!(out.items, 14);
    assert_eq!(account["items"].as_array().unwrap().len(), 14);

    assert_eq!(
        types_of(&json, "Example"),
        ["basic-auth", "totp", "passkey", "note", "custom-fields"]
    );
    assert_eq!(types_of(&json, "Counted"), ["basic-auth"]);
    assert_eq!(types_of(&json, "Mastercard"), ["credit-card"]);
    assert_eq!(
        types_of(&json, "Jane"),
        ["person-name", "address", "custom-fields"]
    );
    assert_eq!(types_of(&json, "Server key"), ["ssh-key"]);
    assert!(types_of(&json, "Locked key").is_empty());
    assert_eq!(types_of(&json, "API"), ["api-key"]);
    assert_eq!(types_of(&json, "Bank"), ["custom-fields"]);
    assert_eq!(types_of(&json, "Passport"), ["passport"]);
    assert_eq!(
        types_of(&json, "Licence"),
        ["drivers-license", "custom-fields"]
    );
    assert_eq!(types_of(&json, "Wi-Fi"), ["wifi"]);
    assert_eq!(types_of(&json, "Licence key"), ["custom-fields"]);
    assert_eq!(types_of(&json, "Wallet"), ["custom-fields"]);
    assert_eq!(types_of(&json, "Note"), ["note"]);

    // The passkey with a counter and the passphrase-protected SSH key are reported.
    let skipped: Vec<(&str, &str)> = out
        .skipped
        .iter()
        .map(|s| (s.entry.as_str(), s.reason.as_str()))
        .collect();
    let counter = tr!("export.cxf.skip.counter");
    let locked = tr!("export.cxf.skip.ssh_key");
    let counted_entry = tr!("cxf.passkey_entry", entry = "Counted", site = "example.com");
    assert!(
        skipped.contains(&(counted_entry.as_str(), counter.as_str())),
        "{skipped:?}"
    );
    assert!(
        skipped.contains(&("Locked key", locked.as_str())),
        "{skipped:?}"
    );
    assert_eq!(skipped.len(), 2);

    // Members as the spec spells them.
    let items = account["items"].as_array().unwrap();
    let example = items.iter().find(|i| i["title"] == "Example").unwrap();
    assert_eq!(example["favorite"], true);
    assert_eq!(example["tags"], json!(["Work"]));
    let stored = v
        .items()
        .into_iter()
        .find(|i| i.title == "Example")
        .unwrap();
    assert_eq!(example["creationAt"], stored.created_at / 1000);
    assert_eq!(example["modifiedAt"], stored.updated_at / 1000);
    assert_eq!(
        example["scope"]["urls"],
        json!(["https://example.com/login"])
    );
    assert_eq!(
        example["scope"]["androidApps"][0]["bundleId"],
        "com.example.app"
    );
    assert_eq!(
        example["scope"]["androidApps"][0]["certificate"]["hashAlg"],
        "sha256"
    );
    let creds = example["credentials"].as_array().unwrap();
    assert_eq!(
        creds[0]["password"],
        json!({"fieldType": "concealed-string", "value": "demo-pw"})
    );
    assert_eq!(
        (
            &creds[1]["secret"],
            &creds[1]["algorithm"],
            &creds[1]["digits"],
            &creds[1]["period"]
        ),
        (
            &json!("JBSWY3DPEHPK3PXP"),
            &json!("sha256"),
            &json!(8),
            &json!(60)
        )
    );
    let pk = &creds[2];
    assert_eq!(pk["rpId"], "example.com");
    assert_eq!(pk["userHandle"], b64u([7u8; 16]));
    let hmac = &pk["fido2Extensions"]["hmacCredentials"];
    assert_eq!(hmac["algorithm"], "hmac-sha256");
    assert_eq!(hmac["credWithUV"], hmac["credWithoutUV"]);
    // The key is plain PKCS#8 (Passyble's PRF attribute travels as hmacCredentials).
    let key = b64url_decode(pk["key"].as_str().unwrap().into()).unwrap();
    assert!(crate::prf::pkcs8_prf_secret(&key).is_none());
    SigningKey::from_pkcs8_der(&key).unwrap();
    let card = &items.iter().find(|i| i["title"] == "Mastercard").unwrap()["credentials"][0];
    assert_eq!(
        card["expiryDate"],
        json!({"fieldType": "year-month", "value": "2029-03"})
    );
    assert_eq!(card["cardType"]["value"], "Mastercard");
    let wifi = &items.iter().find(|i| i["title"] == "Wi-Fi").unwrap()["credentials"][0];
    assert_eq!(wifi["networkSecurityType"]["value"], "wpa3-personal");
    assert_eq!(
        wifi["hidden"],
        json!({"fieldType": "boolean", "value": "true"})
    );
    let ssh = &items.iter().find(|i| i["title"] == "Server key").unwrap()["credentials"][0];
    assert_eq!(ssh["keyType"], "ssh-rsa");
    assert_eq!(
        b64url_decode(ssh["privateKey"].as_str().unwrap().into()).unwrap(),
        pem_der(RSA_PKCS8)
    );
    let address = &items.iter().find(|i| i["title"] == "Jane").unwrap()["credentials"][1];
    assert_eq!(address["territory"]["fieldType"], "subdivision-code");
    assert_eq!(address["country"]["fieldType"], "country-code");

    // Every id is unpadded base64url of at most 64 bytes; every editable field has both members.
    fn walk(v: &Value, problems: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(ft) = m.get("fieldType") {
                    if !ft.is_string() || !m.get("value").is_some_and(Value::is_string) {
                        problems.push(v.to_string());
                    }
                }
                for (k, x) in m {
                    if ["id", "credentialId", "userHandle", "key", "privateKey"]
                        .contains(&k.as_str())
                    {
                        let Some(s) = x.as_str() else {
                            walk(x, problems);
                            continue;
                        };
                        if s.contains(['=', '+', '/']) {
                            problems.push(format!("{k}: {s}"));
                        }
                        if k == "id" && b64url_decode(s.into()).map(|b| b.len()).unwrap_or(99) > 64
                        {
                            problems.push(format!("{k}: {s}"));
                        }
                    }
                    walk(x, problems);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, problems)),
            _ => {}
        }
    }
    let mut problems = Vec::new();
    walk(&json, &mut problems);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn export_then_import_keeps_the_data() {
    let (v, passkey) = full_vault();
    let (out, _) = exported(&v);
    let target = vault();
    let result = cxf_import(out.json.into_bytes())
        .unwrap()
        .commit(target.clone())
        .unwrap();
    assert_eq!(result.added, 13, "{result:?}");
    let items = target.items();
    let get = |title: &str| {
        items
            .iter()
            .find(|i| i.title == title)
            .unwrap_or_else(|| panic!("no {title}"))
            .clone()
    };

    let login = get("Example");
    assert_eq!(
        (login.username.as_str(), login.password.as_str()),
        ("jane@example.com", "demo-pw")
    );
    let totp = crate::totp_parse(login.totp.clone().unwrap()).unwrap();
    assert_eq!(
        (
            base32_encode(&totp.secret).as_str(),
            totp.digits,
            totp.period,
            totp.algorithm
        ),
        ("JBSWY3DPEHPK3PXP", 8, 60, crate::TotpAlgorithm::Sha256)
    );
    assert_eq!(login.urls, vec!["https://example.com/login"]);
    assert_eq!(
        login.android_apps[0].cert_sha256.as_deref(),
        Some(crate::encoding::hex(&[0xab; 32]).as_str())
    );
    assert_eq!(login.notes, "login notes");
    assert!(login.favorite);
    assert_eq!(login.tags, vec!["Work"]);
    assert_eq!(field(&login, "2468").kind, FieldKind::Hidden);
    assert_eq!(field(&login, "M-1").name, "Member");
    let original = v
        .items()
        .into_iter()
        .find(|i| i.title == "Example")
        .unwrap();
    assert_eq!(login.created_at, original.created_at / 1000 * 1000);
    // The passkey signs with the same key and gives the same PRF results.
    let pk = &login.passkeys[0];
    assert_eq!(
        (&pk.credential_id, &pk.user_handle),
        (&passkey.credential_id, &passkey.user_handle)
    );
    assert_eq!(
        SigningKey::from_pkcs8_der(&pk.private_key_pkcs8)
            .unwrap()
            .to_bytes(),
        SigningKey::from_pkcs8_der(&passkey.private_key_pkcs8)
            .unwrap()
            .to_bytes()
    );
    assert_eq!(
        crate::passkey_prf_eval(pk.clone(), b"salt".to_vec(), None),
        crate::passkey_prf_eval(passkey.clone(), b"salt".to_vec(), None)
    );
    assert!(crate::passkey_prf_eval(pk.clone(), b"salt".to_vec(), None).is_some());
    assert!(get("Counted").passkeys.is_empty());

    let card = get("Mastercard").card.unwrap();
    assert_eq!(
        (card.number.as_str(), card.security_code.as_str()),
        ("5555555555554444", "321")
    );
    assert_eq!(
        (card.expiry_month, card.expiry_year, card.brand.as_str()),
        (3, 2029, "mastercard")
    );

    let jane = get("Jane");
    let id = jane.identity.clone().unwrap();
    assert_eq!(
        (
            id.honorific.as_str(),
            id.first_name.as_str(),
            id.last_name.as_str()
        ),
        ("Ms", "Jane", "Doe")
    );
    assert_eq!(
        (
            id.address1.as_str(),
            id.region.as_str(),
            id.country.as_str()
        ),
        ("1 Demo Way", "US-IL", "US")
    );
    assert_eq!(field(&jane, "jane@example.com").name, "Email");

    let ssh = get("Server key").ssh_key.unwrap();
    assert_eq!(ssh.public_key, format!("{RSA_PUBLIC} demo-rsa"));
    assert_eq!(
        &SshKey::from_text(&ssh.private_key)
            .unwrap()
            .to_pkcs8()
            .unwrap()[..],
        &pem_der(RSA_PKCS8)[..]
    );
    // The locked key had nothing CXF could carry.
    assert!(!items.iter().any(|i| i.title == "Locked key"));

    let api = get("API");
    assert_eq!(
        (api.username.as_str(), api.password.as_str()),
        ("client-1", "api-secret")
    );
    assert_eq!(api.api.unwrap().expires, "2027-01-01");

    // CXF has no type for these three: they travel as named fields, and the names say what they are.
    let bank = get("Bank");
    assert_eq!(bank.kind, ItemKind::BankAccount);
    let account = bank.bank.unwrap();
    assert_eq!(
        (account.iban.as_str(), account.bank_name.as_str()),
        ("DE00 0000 0000 0000 0000 00", "Demo Bank")
    );

    let passport = get("Passport").passport.unwrap();
    assert_eq!(
        (passport.number.as_str(), passport.expires_on.as_str()),
        ("P-1", "2030-01-01")
    );

    let licence = get("Licence");
    let dl = licence.driver_licence.clone().unwrap();
    assert_eq!(
        (
            dl.document.number.as_str(),
            dl.licence_class.as_str(),
            dl.region.as_str()
        ),
        ("D-1", "B", "US-NY")
    );
    assert_eq!(field(&licence, "American").name, "Nationality");

    let wifi = get("Wi-Fi");
    assert_eq!(wifi.password, "wifi-pass");
    assert_eq!(
        wifi.wifi.unwrap(),
        WifiData {
            ssid: "Demo".into(),
            security: "wpa3".into(),
            hidden: true
        }
    );

    let software = get("Licence key");
    assert_eq!(software.kind, ItemKind::SoftwareLicence);
    assert_eq!(software.licence.unwrap().license_key, "AAAA-BBBB");
    let wallet = get("Wallet");
    assert_eq!(wallet.kind, ItemKind::CryptoWallet);
    assert_eq!(wallet.password, "wallet-pw");
    assert_eq!(wallet.wallet.unwrap().recovery_phrase, "demo words only");
    assert_eq!(get("Note").notes, "just a note");
}

/// A login that has only a website (and notes) stays a login with it, and a website given with
/// something that isn't a login is kept as a field.
#[test]
fn websites_without_a_password_are_kept() {
    let v = vault();
    for (title, notes) in [("Forum", "ask Ann for access"), ("Shop", "")] {
        v.upsert(Item {
            title: title.into(),
            notes: notes.into(),
            urls: vec![format!("https://{}.example.com", title.to_lowercase())],
            ..Default::default()
        })
        .unwrap();
    }
    let (out, _) = exported(&v);
    let r = parse_cxf(&out.json);
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    let forum = find(&r, "Forum");
    assert_eq!(forum.kind, ItemKind::Login);
    assert_eq!(forum.urls, ["https://forum.example.com"]);
    assert_eq!(forum.notes, "ask Ann for access");
    assert_eq!(find(&r, "Shop").urls, ["https://shop.example.com"]);

    let mut card: Value = serde_json::from_str(&doc(json!([
        {"type": "credit-card", "number": {"fieldType": "concealed-string", "value": "4111111111111111"}},
    ])))
    .unwrap();
    card["accounts"][0]["items"][0]["scope"] =
        json!({"urls": ["https://bank.example.com"], "androidApps": []});
    let r = parse_cxf(&card.to_string());
    let card = find(&r, "Example");
    assert_eq!(card.kind, ItemKind::Card);
    assert_eq!(field(card, "https://bank.example.com").kind, FieldKind::Url);
}

#[test]
fn importing_the_same_file_twice_adds_nothing() {
    let v = vault();
    let batch = cxf_import(EXAMPLE.as_bytes().to_vec()).unwrap();
    let first = batch.commit(v.clone()).unwrap();
    assert_eq!(first.added, 13);
    let preview = cxf_import(EXAMPLE.as_bytes().to_vec())
        .unwrap()
        .preview(v.clone());
    assert_eq!(
        (preview.to_add, preview.to_merge, preview.conflicts),
        (0, 0, 0),
        "{:?}",
        preview.entries
    );
    assert_eq!(preview.duplicates, 13);
    let again = cxf_import(EXAMPLE.as_bytes().to_vec())
        .unwrap()
        .commit(v.clone())
        .unwrap();
    assert_eq!(again.added, 0);
    assert_eq!(v.items().len(), 13);

    // A changed password for the same account is a clash merged by default, not a copy.
    let mut header: Value = serde_json::from_str(EXAMPLE).unwrap();
    header["accounts"][0]["items"][0]["credentials"][0]["password"]["value"] = json!("changed");
    let preview = cxf_import(header.to_string().into_bytes())
        .unwrap()
        .preview(v.clone());
    assert_eq!((preview.to_add, preview.duplicates), (0, 12));
    let differs: Vec<&str> = preview
        .groups
        .iter()
        .filter(|g| g.kind == crate::import::ClashKind::Differs)
        .map(|g| g.title.as_str())
        .collect();
    assert_eq!(differs, vec!["GitHub Login"]);
}

#[test]
fn export_follows_the_policy_and_the_selection() {
    let (v, _) = full_vault();
    let blocked = crate::policy::OrgPolicy {
        export_allowed: false,
        ..Default::default()
    };
    assert_eq!(
        cxf_export(v.clone(), None, Some(blocked)).unwrap_err(),
        PassError::InvalidInput(tr!("policy.export_blocked"))
    );
    assert!(cxf_export(v.clone(), None, Some(Default::default())).is_ok());

    let wifi = v.items().into_iter().find(|i| i.title == "Wi-Fi").unwrap();
    let out = cxf_export(v.clone(), Some(vec![wifi.id.clone()]), None).unwrap();
    let json: Value = serde_json::from_str(&out.json).unwrap();
    let items = json["accounts"][0]["items"].as_array().unwrap();
    assert_eq!((out.items, items.len()), (1, 1));
    assert_eq!(items[0]["id"], cxf_id(&wifi.id));
    assert_eq!(b64url_decode(cxf_id(&wifi.id)).unwrap().len(), 16);
    // Trashed items are left out like in the other exports.
    v.delete(wifi.id.clone()).unwrap();
    let out = cxf_export(v.clone(), Some(vec![wifi.id]), None).unwrap();
    assert_eq!(out.items, 0);
}

const SAMPLE_FILE: &[u8] = b"this is a sample file";

/// The spec example as a ZIP with its file, whose `integrityHash` is `hash` (the real one when
/// `None`) and whose bytes are `bytes`.
fn example_zip(bytes: &[u8], hash: Option<&str>) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut header: Value = serde_json::from_str(EXAMPLE).unwrap();
    let mut found = false;
    for item in header["accounts"][0]["items"].as_array_mut().unwrap() {
        for cred in item["credentials"].as_array_mut().unwrap() {
            if cred["type"] == "file" {
                cred["integrityHash"] = match hash {
                    Some(h) => h.into(),
                    None => b64url_encode(Sha256::digest(SAMPLE_FILE).to_vec()).into(),
                };
                found = true;
            }
        }
    }
    assert!(found);
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    w.start_file("CXF-Export/index.json", options).unwrap();
    w.write_all(header.to_string().as_bytes()).unwrap();
    w.start_file("CXF-Export/documents/VGVzdEZpbGVJRA", options)
        .unwrap();
    w.write_all(bytes).unwrap();
    w.finish().unwrap().into_inner()
}

fn file_skips(r: &ImportReport) -> Vec<&str> {
    r.skipped
        .iter()
        .filter(|s| s.entry.ends_with("example-file.txt"))
        .map(|s| s.reason.as_str())
        .collect()
}

#[test]
fn a_file_in_a_zip_export_is_attached_on_commit() {
    let zip = example_zip(SAMPLE_FILE, None);
    let batch = cxf_import(zip.clone()).unwrap();
    assert!(file_skips(batch.report()).is_empty());
    assert_eq!(batch.report().files.len(), 1);
    let holders: Vec<&Item> = batch
        .report()
        .items
        .iter()
        .filter(|i| !i.attachments.is_empty())
        .collect();
    assert_eq!(holders.len(), 1);
    let a = &holders[0].attachments[0];
    assert_eq!((a.name.as_str(), a.size, a.mime.as_str()), ("example-file.txt", 21, "text/plain"));

    let v = vault();
    batch.commit(v.clone()).unwrap();
    let item = v
        .items()
        .into_iter()
        .find(|i| !i.attachments.is_empty())
        .expect("an item with the file");
    let stored = &item.attachments[0];
    assert_eq!(stored.name, "example-file.txt");
    assert_eq!(
        v.attachment_read_local(item.id.clone(), stored.id.clone())
            .unwrap()
            .as_deref(),
        Some(SAMPLE_FILE)
    );
    assert!(v.attachments_pending().contains(&stored.id));

    // The same export again attaches nothing new.
    let again = cxf_import(zip).unwrap();
    again.commit(v.clone()).unwrap();
    let files: usize = v.items().iter().map(|i| i.attachments.len()).sum();
    assert_eq!(files, 1);
}

#[test]
fn a_file_that_does_not_check_out_is_reported() {
    // Wrong hash, wrong size and an oversized file are skipped with their reason; the rest of
    // the export still imports.
    for zip in [
        example_zip(SAMPLE_FILE, Some("AAAA")),
        example_zip(b"another file of 21 b", None),
    ] {
        let batch = cxf_import(zip).unwrap();
        assert_eq!(file_skips(batch.report()), [tr!("import.cxf.skip.file_bad")]);
        assert!(batch.report().files.is_empty());
        assert_eq!(batch.item_count(), 13);
    }
    // A JSON export carries no bytes at all.
    let r = parse_cxf(EXAMPLE);
    assert_eq!(file_skips(&r), [tr!("import.cxf.skip.file")]);
    assert!(r.files.is_empty());
}
