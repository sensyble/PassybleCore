//! `Vault::change_password`: checked password changes, with and without replacing the vault key.

use pass_core::*;
use std::sync::Arc;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn item(title: &str) -> Item {
    Item {
        title: title.into(),
        password: "pw".into(),
        ..Default::default()
    }
}

fn titles(v: &Arc<Vault>) -> Vec<String> {
    let mut t: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    t.sort();
    t
}

#[test]
fn checks_the_old_password_and_replaces_the_key() {
    let laptop = Vault::create_with_kdf("admin chose this", "laptop", fast_kdf()).unwrap();
    laptop.upsert(item("GitHub")).unwrap();
    let key = laptop.export_vault_key();
    assert_eq!(
        laptop
            .change_password("wrong".into(), "mine now".into())
            .unwrap_err(),
        PassError::InvalidPassword
    );
    assert!(matches!(
        laptop.change_password("admin chose this".into(), String::new()),
        Err(PassError::InvalidInput(_))
    ));
    laptop
        .change_password("admin chose this".into(), "mine now".into())
        .unwrap();
    // A new vault key with every password change.
    assert_ne!(laptop.export_vault_key(), key);
    let file = laptop.serialize().unwrap();
    assert_eq!(
        Vault::unlock(file.clone(), "admin chose this".into(), "x".into()).unwrap_err(),
        PassError::InvalidPassword
    );
    let again = Vault::unlock(file.clone(), "mine now".into(), "x".into()).unwrap();
    assert_eq!(titles(&again), ["GitHub"]);
    // The old key opens nothing: the apps store the new one for Windows Hello / biometrics.
    assert!(Vault::unlock_with_key(file.clone(), key, "x".into()).is_err());
    assert!(Vault::unlock_with_key(file, laptop.export_vault_key(), "x".into()).is_ok());
}

/// The attack a new key per password change prevents: a server (or a Drive revision, a backup)
/// keeps a copy from before the change and serves it, and the attacker cracks the old, weaker
/// password. That copy shows only what it held then; its key opens nothing written after the
/// change.
#[test]
fn an_old_copy_cracked_with_the_old_password_reads_nothing_written_later() {
    let laptop = Vault::create_with_kdf("summer2019", "laptop", fast_kdf()).unwrap();
    laptop.upsert(item("Old login")).unwrap();
    let kept_by_server = laptop.serialize().unwrap();
    laptop
        .change_password("summer2019".into(), "a much longer passphrase now".into())
        .unwrap();
    laptop.upsert(item("New bank")).unwrap();
    let current = laptop.serialize().unwrap();
    // The attacker opens the old copy with the cracked old password and takes its key.
    let cracked = Vault::unlock(kept_by_server, "summer2019".into(), "x".into()).unwrap();
    assert_eq!(titles(&cracked), ["Old login"]);
    let old_key = cracked.export_vault_key();
    // Neither the old password nor the old key opens the current file.
    assert_eq!(
        Vault::unlock(current.clone(), "summer2019".into(), "x".into()).unwrap_err(),
        PassError::InvalidPassword
    );
    assert!(Vault::unlock_with_key(current.clone(), old_key, "x".into()).is_err());
    // Merging the current file into the cracked copy fails too: nothing new leaks through it.
    assert!(cracked.merge_remote(current).is_err());
    assert_eq!(titles(&cracked), ["Old login"]);
}

/// The same old copy, cracked with the old password, used to write: the attacker adds a website to
/// the bank login and adds an item, and the file's host serves that copy. The old key no longer
/// changes anything the vault has: the bank login keeps its websites and its newer password, so the
/// password is never offered on the attacker's site. What the copy holds that the vault lacks is
/// only kept as conflict copies for the user to look at.
#[test]
fn an_old_copy_cracked_with_the_old_password_writes_nothing_into_the_vault() {
    let laptop = Vault::create_with_kdf("summer2019", "laptop", fast_kdf()).unwrap();
    let bank = laptop
        .upsert(Item {
            title: "Bank".into(),
            username: "kim".into(),
            password: "real-1".into(),
            urls: vec!["https://bank.example".into()],
            ..Default::default()
        })
        .unwrap();
    laptop.upsert(item("Mail")).unwrap();
    let kept_by_server = laptop.serialize().unwrap();
    laptop
        .change_password("summer2019".into(), "a much longer passphrase now".into())
        .unwrap();
    // The user changes the bank password after the master password change.
    let mut b = laptop.get(bank.id.clone()).unwrap();
    b.password = "real-2-after-rotation".into();
    laptop.upsert(b).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    // The attacker cracks the old copy, adds a website to the bank login, deletes Mail and adds
    // an item.
    let cracked = Vault::unlock(kept_by_server, "summer2019".into(), "x".into()).unwrap();
    let mut evil = cracked.get(bank.id.clone()).unwrap();
    evil.urls.push("https://evil.example".into());
    cracked.upsert(evil).unwrap();
    let mail = cracked.items().into_iter().find(|i| i.title == "Mail").unwrap();
    cracked.delete(mail.id).unwrap();
    cracked
        .upsert(Item {
            title: "Injected".into(),
            ..Default::default()
        })
        .unwrap();
    // The host serves that file; the laptop merges it.
    laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    let merged = laptop.get(bank.id.clone()).unwrap();
    assert_eq!(merged.urls, ["https://bank.example"]);
    assert_eq!(merged.password, "real-2-after-rotation");
    assert!(
        !laptop
            .find_for_url("https://evil.example/login".into())
            .iter()
            .any(|i| i.password == "real-2-after-rotation"),
        "the current bank password is offered on the attacker's site"
    );
    assert_eq!(
        titles(&laptop),
        ["Bank", "Bank (conflict)", "Injected (conflict)", "Mail"]
    );
    // Merging the same copy again adds nothing more.
    let again = laptop.merge_remote(cracked.serialize().unwrap()).unwrap();
    assert_eq!(again.added, 0);
    // The next sync uploads the laptop's copy over the attacker's.
    let reopened = Vault::unlock(
        laptop.serialize().unwrap(),
        "a much longer passphrase now".into(),
        "y".into(),
    )
    .unwrap();
    assert_eq!(reopened.get(bank.id).unwrap().urls, ["https://bank.example"]);
}

/// A device that kept editing on the old key after the password was changed elsewhere unlocks the
/// server's copy with the new password and merges its own file in with `merge_local_copy`: its
/// edits land as they are. Through `merge_remote` (a file anyone could have written) they are kept
/// as conflict copies instead, so nothing is lost either way.
#[test]
fn a_device_merges_its_own_old_key_edits_after_a_password_change_elsewhere() {
    let laptop = Vault::create_with_kdf("old one", "laptop", fast_kdf()).unwrap();
    let github = laptop.upsert(item("GitHub")).unwrap();
    let phone_file = laptop.serialize().unwrap();
    let phone = Vault::unlock(phone_file, "old one".into(), "phone".into()).unwrap();
    laptop
        .change_password("old one".into(), "new one".into())
        .unwrap();
    let server = laptop.serialize().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    // The phone, offline, still on the old key.
    let mut g = phone.get(github.id.clone()).unwrap();
    g.username = "kim@phone".into();
    phone.upsert(g).unwrap();
    phone.upsert(item("Netflix")).unwrap();
    let phone_own = phone.serialize().unwrap();

    let trusted = Vault::unlock(server.clone(), "new one".into(), "phone".into()).unwrap();
    trusted.merge_local_copy(phone_own.clone()).unwrap();
    assert_eq!(titles(&trusted), ["GitHub", "Netflix"]);
    assert_eq!(trusted.get(github.id.clone()).unwrap().username, "kim@phone");

    let untrusted = Vault::unlock(server, "new one".into(), "phone".into()).unwrap();
    untrusted.merge_remote(phone_own).unwrap();
    assert_eq!(
        titles(&untrusted),
        ["GitHub", "GitHub (conflict)", "Netflix (conflict)"]
    );
    assert_eq!(untrusted.get(github.id).unwrap().username, "");
}

/// Vaults saved before key retirements were recorded (no `retired_keys` in the file) still open
/// and still merge copies on an older key; the key counts as retired when the header last changed.
#[test]
fn a_vault_saved_before_key_retirements_were_recorded_still_merges_old_copies() {
    let laptop = Vault::create_with_kdf("old one", "laptop", fast_kdf()).unwrap();
    laptop.upsert(item("GitHub")).unwrap();
    let phone = Vault::unlock(laptop.serialize().unwrap(), "old one".into(), "phone".into()).unwrap();
    phone.upsert(item("Bank")).unwrap();
    laptop
        .change_password("old one".into(), "new one".into())
        .unwrap();
    let mut file: serde_json::Value = serde_json::from_slice(&laptop.serialize().unwrap()).unwrap();
    assert!(file.get("retired_keys").is_some());
    file.as_object_mut().unwrap().remove("retired_keys");
    let legacy = serde_json::to_vec(&file).unwrap();
    let reopened = Vault::unlock(legacy, "new one".into(), "y".into()).unwrap();
    assert_eq!(reopened.merge_remote(phone.serialize().unwrap()).unwrap().added, 1);
    assert_eq!(titles(&reopened), ["Bank", "GitHub"]);
    // Saved again, it records the retirement.
    let saved: serde_json::Value =
        serde_json::from_slice(&reopened.serialize().unwrap()).unwrap();
    assert!(saved.get("retired_keys").is_some());
}

#[test]
fn rotating_the_key_re_encrypts_and_still_merges_old_copies() {
    let laptop = Vault::create_with_kdf("admin chose this", "laptop", fast_kdf()).unwrap();
    laptop.upsert(item("GitHub")).unwrap();
    let old_file = laptop.serialize().unwrap();
    // A phone opened the vault before the change and edits offline.
    let phone = Vault::unlock(old_file.clone(), "admin chose this".into(), "phone".into()).unwrap();
    phone.upsert(item("Bank")).unwrap();
    let old_key = laptop.export_vault_key();

    laptop
        .change_password("admin chose this".into(), "mine now".into())
        .unwrap();
    assert_ne!(laptop.export_vault_key(), old_key);
    let new_file = laptop.serialize().unwrap();
    // Every item was re-encrypted: no ciphertext of the old file survives.
    let old_json: serde_json::Value = serde_json::from_slice(&old_file).unwrap();
    let new_json = String::from_utf8(new_file.clone()).unwrap();
    for record in old_json["items"].as_array().unwrap() {
        assert!(!new_json.contains(record["ct"].as_str().unwrap()));
    }
    // The old password and the old key open nothing.
    assert_eq!(
        Vault::unlock(new_file.clone(), "admin chose this".into(), "x".into()).unwrap_err(),
        PassError::InvalidPassword
    );
    assert!(Vault::unlock_with_key(new_file.clone(), old_key, "x".into()).is_err());

    // The phone's old-key copy merges into the rotated vault (its items are re-encrypted)...
    let stats = laptop.merge_remote(phone.serialize().unwrap()).unwrap();
    assert_eq!(stats.added, 1);
    assert_eq!(titles(&laptop), ["Bank", "GitHub"]);
    // ...and the old header never replaces the new one, whatever its timestamp.
    let merged = laptop.serialize().unwrap();
    let reopened = Vault::unlock(merged.clone(), "mine now".into(), "y".into()).unwrap();
    assert_eq!(titles(&reopened), ["Bank", "GitHub"]);
    // A device that opens the rotated file later can still merge old copies (the old key is
    // stored in the file, sealed with the new one).
    assert_eq!(reopened.merge_remote(old_file.clone()).unwrap().added, 0);
    // The phone, still on the old key, can't merge the new file: it must unlock with the new
    // password.
    assert!(matches!(
        phone.merge_remote(merged.clone()),
        Err(PassError::Crypto(_))
    ));

    // A second rotation keeps the whole chain.
    reopened
        .change_password("mine now".into(), "third one".into())
        .unwrap();
    let third = Vault::unlock(
        reopened.serialize().unwrap(),
        "third one".into(),
        "z".into(),
    )
    .unwrap();
    third.merge_remote(old_file).unwrap();
    third.merge_remote(merged).unwrap();
    assert_eq!(titles(&third), ["Bank", "GitHub"]);
}

#[test]
fn an_unlocked_device_can_adopt_a_password_set_elsewhere() {
    // E.g. the password was reset on the server and no device knows the old one any more, but
    // this one is still unlocked (Windows Hello): it re-wraps the vault without the old password.
    let pc = Vault::create_with_kdf("forgotten", "pc", fast_kdf()).unwrap();
    pc.upsert(item("Mail")).unwrap();
    pc.change_master_password("new from reset".into()).unwrap();
    let v = Vault::unlock(pc.serialize().unwrap(), "new from reset".into(), "x".into()).unwrap();
    assert_eq!(titles(&v), ["Mail"]);
}
