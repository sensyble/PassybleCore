//! Drafts and recently generated passwords: the file, the limits and who may keep what. Demo data
//! only.

use super::*;
use crate::drafts::{
    draft_merge, DRAFT_KEEP_MS, GENERATED_KEEP_MS, MAX_DRAFTS, MAX_DRAFTS_FILE_BYTES, MAX_GENERATED,
    MAX_GENERATED_EXTENSION,
};
use crate::vault::KdfParams;
use crate::{AccountKey, CustomField, Item, ItemKind, MemberChange, SharedKind, UserKeyset, WifiData};
use serde_json::{json, Value};

const NOW: i64 = 1_790_000_000_000;
const DAY: i64 = 24 * 60 * 60 * 1000;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn home() -> Arc<Vault> {
    Vault::create_with_kdf("demo master", "laptop", fast_kdf()).unwrap()
}

fn login(title: &str, password: &str) -> Item {
    Item {
        title: title.into(),
        password: password.into(),
        ..Default::default()
    }
}

fn input(vault: &Vault, item: Option<&Item>, base: Value, mine: Value) -> DraftInput {
    DraftInput {
        id: String::new(),
        vault_id: vault.vault_id(),
        item_id: item.map(|i| i.id.clone()).unwrap_or_default(),
        kind: "login".into(),
        title: mine["title"].as_str().unwrap_or_default().into(),
        base_updated_at: item.map_or(0, |i| i.updated_at),
        base_json: base.to_string(),
        mine_json: mine.to_string(),
    }
}

fn new_draft(v: &Vault, title: &str) -> DraftInput {
    input(v, None, json!({}), json!({ "title": title }))
}

/// Stores what the vault has to store, like a host whose write worked.
fn store(v: &Vault, now: i64) -> Vec<u8> {
    let file = v.drafts_file_at(now).unwrap().expect("something to store");
    v.drafts_stored(file.mark);
    file.bytes
}

/// The app is used every day from `from` to `to`, so the clock is believed.
fn daily(v: &Vault, from: i64, to: i64) {
    for now in (from..to).step_by(DAY as usize) {
        v.generated_list_at(now);
    }
}

fn passwords(v: &Vault) -> Vec<String> {
    let list = v.generated_list_at(NOW);
    list.into_iter()
        .map(|g| v.lock().drafts.generated.iter().find(|s| s.id == g.id).unwrap().password.clone())
        .collect()
}

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn is_err(r: Result<impl std::fmt::Debug>, key: &str) -> bool {
    let e = r.expect_err(key);
    crate::core_message_is(
        match e {
            PassError::InvalidInput(t) | PassError::NotFound(t) => t,
            other => panic!("{other:?}"),
        },
        key.into(),
    )
}

#[test]
fn a_draft_and_a_password_survive_the_lock() {
    let v = home();
    assert!(v.drafts_load_at(None, NOW));
    let item = v.upsert(login("Router", "old-pass")).unwrap();
    v.serialize().unwrap();
    let revision = v.revision();
    let form = json!({ "title": "Router", "password": "old-pass", "notes": "n", "totp": "SECRETSEED",
        "card": { "number": "4111", "pin": "1" } });
    let mut now = form.clone();
    now["password"] = json!("new-pass");
    now["card"]["pin"] = json!("2");
    let id = v
        .draft_put_at(&v, input(&v, Some(&item), form, now), NOW)
        .unwrap()
        .unwrap();
    assert!(v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW));
    let file = store(&v, NOW);
    // Not the vault's business: nothing to save, no new version.
    assert!(!v.is_dirty());
    assert_eq!(v.revision(), revision);
    assert!(v.drafts_file_at(NOW).unwrap().is_none(), "stored already");

    let again = Vault::unlock(v.serialize().unwrap(), "demo master".into(), "laptop".into()).unwrap();
    assert!(again.drafts_load_at(Some(file.clone()), NOW));
    assert!(again.drafts_file_at(NOW).unwrap().is_none(), "nothing changed");
    let list = again.drafts_of_at(&again, NOW);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].id.as_str(), list[0].item_title.as_str()), (id.as_str(), "Router"));
    assert!(!list[0].base_changed);
    let draft = again.draft_open_at(&again, &id, NOW).unwrap();
    assert_eq!(value(&draft.base_json), json!({ "password": "old-pass", "card": { "pin": "1" } }));
    assert_eq!(value(&draft.mine_json), json!({ "password": "new-pass", "card": { "pin": "2" } }));
    assert_eq!(passwords(&again), ["Gen-pass-1"]);

    // Sealed: no value and no title in the file, and an untouched secret isn't even inside.
    let text = String::from_utf8(file).unwrap();
    for secret in ["new-pass", "old-pass", "Gen-pass-1", "Router", "SECRETSEED"] {
        assert!(!text.contains(secret));
    }
    let inner = again.lock();
    assert!(inner.drafts.drafts.iter().all(|d| !d.base.contains("SECRETSEED") && !d.mine.contains("SECRETSEED")));
    drop(inner);
    assert!(!format!("{draft:?}").contains("new-pass"));

    again.draft_discard(id.clone());
    again.draft_discard("unknown".into());
    assert!(is_err(again.draft_open_at(&again, &id, NOW), "drafts.gone"));
    again.generated_clear();
    let empty = again.drafts_file_at(NOW).unwrap().unwrap();
    assert!(empty.bytes.is_empty(), "nothing left: the file goes");
    again.drafts_stored(empty.mark);
    assert!(again.drafts_file_at(NOW).unwrap().is_none());
}

#[test]
fn the_file_format_and_its_key_stay() {
    // HKDF-SHA256 of 00 01 .. 1f with "pass/drafts-key/v1", computed outside this code.
    let vk: Vec<u8> = (0..32).collect();
    let key: [u8; 32] = [
        0x12, 0x61, 0x18, 0x99, 0x9f, 0xfe, 0xf2, 0xdd, 0x94, 0x55, 0x7b, 0x50, 0xe3, 0x9b, 0x60, 0xe9,
        0x0b, 0xfa, 0x88, 0x76, 0xdd, 0x9a, 0x18, 0x25, 0x33, 0xa3, 0x13, 0x95, 0x49, 0xc1, 0x92, 0xfb,
    ];
    let v = home();
    v.lock().vk = crate::vault::key_from_vec(&vk).unwrap();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Page, "shop.example", NOW);
    let file = value(&String::from_utf8(store(&v, NOW)).unwrap());
    assert_eq!(file["format"], "passyble-drafts");
    assert_eq!(file["version"], 1);
    let part = |k: &str| crate::encoding::b64_decode(file[k].as_str().unwrap()).unwrap();
    let aad = format!("pass/drafts/v1:{}", v.vault_id());
    let plain = crate::crypto::open(&key, &part("nonce"), &part("ct"), aad.as_bytes()).unwrap();
    let plain: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(plain["generated"][0]["password"], "Gen-pass-1");
    assert_eq!(plain["generated"][0]["source"], "page");
}

#[test]
fn a_file_that_is_not_this_vaults_is_set_aside_and_nothing_is_lost() {
    let v = home();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    let file = store(&v, NOW);
    let good = value(&String::from_utf8(file.clone()).unwrap());
    let change = |f: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        f(&mut bad);
        bad.to_string().into_bytes()
    };
    let other = home();
    let flipped = {
        let mut ct = crate::encoding::b64_decode(good["ct"].as_str().unwrap()).unwrap();
        ct[3] ^= 1;
        crate::encoding::b64_encode(&ct)
    };
    let bad = [
        Vec::new(),
        b"{".to_vec(),
        file[..file.len() / 2].to_vec(),
        change(&|f| f["ct"] = json!(flipped)),
        change(&|f| f["nonce"] = json!("AAAA")),
        change(&|f| f["version"] = json!(2)),
        change(&|f| f["format"] = json!("passyble-kept-list")),
        change(&|f| f["vault_id"] = json!(other.vault_id())),
        [file.clone(), vec![b' '; MAX_DRAFTS_FILE_BYTES]].concat(),
    ];
    for (i, bad) in bad.into_iter().enumerate() {
        assert!(!v.drafts_load_at(Some(bad), NOW), "case {i}");
        // What was in memory is still there, and is written again.
        assert_eq!(passwords(&v), ["Gen-pass-1"], "case {i}");
        assert!(v.drafts_file_at(NOW).unwrap().is_some(), "case {i}");
    }
    // Another vault, whatever id the file claims; the same id under another key.
    assert!(!other.drafts_load_at(Some(file.clone()), NOW));
    let renamed = change(&|f| f["vault_id"] = json!(other.vault_id()));
    assert!(!other.drafts_load_at(Some(renamed.clone()), NOW));
    other.lock().vk = v.lock().vk.clone();
    assert!(!other.drafts_load_at(Some(renamed), NOW), "the vault id is sealed in");
    assert!(v.drafts_load_at(Some(file), NOW));
}

#[test]
fn an_unread_file_is_never_replaced() {
    let v = home();
    v.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", NOW);
    assert!(v.drafts_file_at(NOW).unwrap().is_none(), "nobody read the file yet");
    let before = home();
    before.lock().vk = v.lock().vk.clone();
    before.lock().vault_id = v.vault_id();
    before.drafts_load_at(None, NOW);
    before.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW - 5);
    let file = store(&before, NOW);
    // Read late: the file's entries and the new one.
    assert!(v.drafts_load_at(Some(file), NOW));
    assert_eq!(passwords(&v), ["Gen-pass-2", "Gen-pass-1"]);
    assert!(v.drafts_file_at(NOW).unwrap().is_some());
}

#[test]
fn a_failed_write_is_offered_again_and_a_change_meanwhile_is_not_lost() {
    let v = home();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    let first = v.drafts_file_at(NOW).unwrap().unwrap();
    assert!(v.drafts_file_at(NOW).unwrap().is_some(), "never stored");
    v.drafts_stored(first.mark);
    assert!(v.drafts_file_at(NOW).unwrap().is_some(), "an old mark says nothing");
    let second = v.drafts_file_at(NOW).unwrap().unwrap();
    v.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", NOW);
    v.drafts_stored(second.mark);
    assert!(v.drafts_file_at(NOW).unwrap().is_some(), "changed after the bytes were made");
}

#[test]
fn a_new_master_password_seals_the_file_again() {
    let v = home();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    let old_file = store(&v, NOW);
    let old_copy = Vault::unlock(v.serialize().unwrap(), "demo master".into(), "x".into()).unwrap();
    v.change_password("demo master".into(), "another demo".into()).unwrap();
    v.drafts_vault_saved(v.serialize().unwrap());
    let changed = store(&v, NOW);
    assert!(!old_copy.drafts_load_at(Some(changed.clone()), NOW), "the old key opens nothing new");

    // Changed on another device: this one still has the old file.
    let vault_file = v.serialize().unwrap();
    let here = Vault::unlock(vault_file.clone(), "another demo".into(), "phone".into()).unwrap();
    assert!(here.drafts_load_at(Some(old_file.clone()), NOW));
    assert_eq!(passwords(&here), ["Gen-pass-1"]);
    let resealed = here.drafts_file_at(NOW).unwrap().expect("sealed again at once");
    here.drafts_stored(resealed.mark);
    assert!(here.drafts_file_at(NOW).unwrap().is_none());
    assert!(!old_copy.drafts_load_at(Some(resealed.bytes.clone()), NOW));
    // Twice changed: still one of the vault's keys.
    v.change_password("another demo".into(), "third demo".into()).unwrap();
    let third = Vault::unlock(v.serialize().unwrap(), "third demo".into(), "x".into()).unwrap();
    assert!(third.drafts_load_at(Some(old_file), NOW));

    // The password changed between the bytes and their storing: they are not current.
    let w = home();
    w.drafts_load_at(None, NOW);
    w.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    let bytes = w.drafts_file_at(NOW).unwrap().unwrap();
    w.change_password("demo master".into(), "another demo".into()).unwrap();
    w.drafts_vault_saved(w.serialize().unwrap());
    w.drafts_stored(bytes.mark);
    assert!(w.drafts_file_at(NOW).unwrap().is_some());
}

#[test]
fn linking_to_an_account_keeps_the_file_readable() {
    let v = home();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    let file = store(&v, NOW);
    let ak = AccountKey::generate("acc_mia".into()).unwrap();
    v.link_to_account(&ak).unwrap();
    assert!(v.drafts_file_at(NOW).unwrap().is_none(), "the vault key is the same");
    let linked = Vault::unlock_with_account_key(v.serialize().unwrap(), &ak, "x".into()).unwrap();
    assert!(linked.drafts_load_at(Some(file), NOW));
    v.unlink_from_account("another demo".into()).unwrap();
    v.drafts_vault_saved(v.serialize().unwrap());
    assert!(v.drafts_file_at(NOW).unwrap().is_some(), "unlinking makes a new key");
}

#[test]
fn drafts_have_limits() {
    let v = home();
    v.drafts_load_at(None, NOW);
    for i in 0..MAX_DRAFTS + 3 {
        v.draft_put_at(&v, new_draft(&v, &format!("New {i}")), NOW + i as i64).unwrap();
    }
    let list = v.drafts_of_at(&v, NOW + 20);
    assert_eq!(list.len(), MAX_DRAFTS);
    assert_eq!(list[0].title, format!("New {}", MAX_DRAFTS + 2), "newest first");
    assert_eq!(list.last().unwrap().title, "New 3");

    let big = "x".repeat(crate::drafts::MAX_DRAFT_BYTES);
    assert!(is_err(v.draft_put_at(&v, new_draft(&v, &big), NOW), "drafts.too_large"));
    for bad in ["", "[]", "nonsense", "null"] {
        let mut d = new_draft(&v, "x");
        d.mine_json = bad.into();
        assert!(is_err(v.draft_put_at(&v, d, NOW), "drafts.invalid"));
    }

    // Seven days after its last change; a new change starts them again.
    let v = home();
    v.drafts_load_at(None, NOW);
    let id = v.draft_put_at(&v, new_draft(&v, "One"), NOW).unwrap().unwrap();
    let mut again = new_draft(&v, "One more");
    again.id = id.clone();
    let half = NOW + DRAFT_KEEP_MS / 2;
    daily(&v, NOW, half);
    assert_eq!(v.draft_put_at(&v, again, half).unwrap(), Some(id.clone()), "the same draft");
    store(&v, half);
    daily(&v, half, half + DRAFT_KEEP_MS);
    assert_eq!(v.drafts_of_at(&v, half + DRAFT_KEEP_MS - 1).len(), 1);
    let gone = v.drafts_file_at(half + DRAFT_KEEP_MS).unwrap().unwrap();
    assert!(gone.bytes.is_empty(), "the file goes with its last entry");
}

const APP: usize = MAX_GENERATED - MAX_GENERATED_EXTENSION;

#[test]
fn the_extension_and_the_app_push_out_only_their_own() {
    let v = home();
    v.drafts_load_at(None, NOW);
    let mut now = NOW;
    let mut add = |what: &str, source, n: usize| {
        for i in 0..n {
            now += 1;
            assert!(v.generated_record_at(&format!("{what}-{i}"), source, "", now));
        }
    };
    let count = |extension: bool| {
        let list = v.generated_list_at(NOW + 1000);
        list.iter().filter(|g| g.source.is_extension() == extension).count()
    };
    add("Tray", GeneratedSource::Tray, 3);
    add("Copied", GeneratedSource::Extension, 60);
    add("Filled", GeneratedSource::Page, 60);
    assert_eq!((count(false), count(true)), (3, MAX_GENERATED_EXTENSION));
    // One the app used isn't the extension's to push out, even when it uses the same one.
    add("Tray", GeneratedSource::Page, 1);
    add("Filled", GeneratedSource::Page, 60);
    assert!(passwords(&v).contains(&"Tray-0".to_string()));
    add("Tray", GeneratedSource::Shortcut, 60);
    assert_eq!((count(false), count(true)), (APP, MAX_GENERATED_EXTENSION));
    assert_eq!(v.generated_list_at(NOW + 1000).len(), MAX_GENERATED);
}

#[test]
fn generated_passwords_have_limits() {
    let v = home();
    v.drafts_load_at(None, NOW);
    for no in ["", "0", "1234", "123456789012", &"x".repeat(1025)] {
        assert!(!v.generated_record_at(no, GeneratedSource::Generator, "", NOW));
    }
    assert!(v.generated_record_at("1234567890123", GeneratedSource::Generator, "", NOW));
    assert!(v.generated_record_at("12a4", GeneratedSource::Generator, "", NOW));
    v.generated_clear();
    for i in 0..MAX_GENERATED + 2 {
        assert!(v.generated_record_at(&format!("Gen-{i}"), GeneratedSource::Tray, "", NOW + i as i64));
    }
    let late = NOW + MAX_GENERATED as i64 + 1;
    let list = v.generated_list_at(late);
    assert_eq!(list.len(), APP, "the rest is the extension's");
    assert_eq!(list[0].at, late);

    // The same one again: one entry, on top, with the site it once had.
    assert!(v.generated_record_at("Gen-40", GeneratedSource::Page, "shop.example", late + 1));
    assert_eq!(v.generated_list_at(late + 1)[0].source, GeneratedSource::Tray, "still the app's");
    assert!(v.generated_record_at("Gen-40", GeneratedSource::Generator, "", late + 2));
    let list = v.generated_list_at(late + 2);
    assert_eq!(list.len(), APP);
    assert_eq!((list[0].at, list[0].source, list[0].site.as_str(), list[0].length),
        (late + 2, GeneratedSource::Generator, "shop.example", 6));

    v.generated_delete(list[0].id.clone());
    assert_eq!(v.generated_list_at(late + 2).len(), APP - 1);
    daily(&v, NOW, NOW + GENERATED_KEEP_MS);
    // The oldest two are Gen-22 and Gen-23.
    assert_eq!(v.generated_list_at(NOW + 23 + GENERATED_KEEP_MS).len(), APP - 3);
    assert!(v.generated_list_at(late + GENERATED_KEEP_MS).is_empty());
}

/// A vault with a draft and a password made at NOW, and its file.
fn with_both() -> (Arc<Vault>, Vec<u8>) {
    let v = home();
    v.drafts_load_at(None, NOW);
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW);
    v.draft_put_at(&v, new_draft(&v, "x"), NOW).unwrap();
    let file = store(&v, NOW);
    (v, file)
}

/// How many drafts and passwords an unlock at `now` finds, and the file it leaves.
fn unlock_at(v: &Arc<Vault>, file: Vec<u8>, now: i64) -> ((usize, usize), Vec<u8>) {
    v.drafts_reset();
    assert!(v.drafts_load_at(Some(file.clone()), now));
    let found = (v.drafts_of_at(v, now).len(), v.generated_list_at(now).len());
    let left = v.drafts_file_at(now).unwrap().map(|f| {
        v.drafts_stored(f.mark);
        f.bytes
    });
    (found, left.unwrap_or(file))
}

#[test]
fn a_clock_far_ahead_deletes_nothing_until_another_day_agrees() {
    let (v, file) = with_both();
    // Wrong once, then right again.
    let (found, after) = unlock_at(&v, file.clone(), NOW + 400 * DAY);
    assert_eq!(found, (1, 1));
    let (found, after) = unlock_at(&v, after, NOW + 400 * DAY + DAY / 2);
    assert_eq!(found, (1, 1), "the same day says nothing new");
    let (found, _) = unlock_at(&v, after, NOW + DAY);
    assert_eq!(found, (1, 1));
    assert_eq!(v.generated_list_at(NOW + DAY)[0].at, NOW);

    // Really that much later: the next day they go.
    let (_, after) = unlock_at(&v, file.clone(), NOW + 40 * DAY);
    let (found, after) = unlock_at(&v, after, NOW + 41 * DAY);
    assert_eq!(found, (0, 0));
    assert!(after.is_empty());

    // The app is opened every 40 days: the second time counts, however late.
    let (found, after) = unlock_at(&v, file.clone(), NOW + 40 * DAY);
    assert_eq!(found, (1, 1));
    let (found, _) = unlock_at(&v, after, NOW + 80 * DAY);
    assert_eq!(found, (0, 0));

    // Two odd times that say different things don't agree.
    let (_, after) = unlock_at(&v, file, NOW - 2000 * DAY);
    let (found, _) = unlock_at(&v, after, NOW + 100 * DAY);
    assert_eq!(found, (1, 1));
}

#[test]
fn a_clock_behind_lowers_no_time_and_deletes_nothing() {
    let (v, file) = with_both();
    let before = NOW - 400 * DAY;
    let (found, after) = unlock_at(&v, file, before);
    assert_eq!(found, (1, 1));
    assert_eq!(v.generated_list_at(before)[0].at, NOW);
    // What is made meanwhile isn't older than what was there.
    v.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", before);
    v.draft_put_at(&v, new_draft(&v, "y"), before).unwrap();
    assert!(v.generated_list_at(before).iter().all(|g| g.at == NOW));
    let after = v.drafts_file_at(before).unwrap().map_or(after, |f| f.bytes);
    let (found, _) = unlock_at(&v, after, NOW + DAY / 24);
    assert_eq!(found, (2, 2));
}

#[test]
fn a_clock_that_was_ahead_keeps_nothing_for_ever() {
    let (v, _) = with_both();
    let ahead = NOW + 10 * GENERATED_KEEP_MS;
    v.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", ahead);
    v.draft_put_at(&v, new_draft(&v, "y"), ahead).unwrap();
    assert_eq!(v.generated_list_at(NOW + 1)[0].at, NOW + 1);
    daily(&v, NOW, NOW + DRAFT_KEEP_MS + DAY);
    assert!(v.drafts_of_at(&v, NOW + DRAFT_KEEP_MS + 1).is_empty());
    daily(&v, NOW + DRAFT_KEEP_MS, NOW + GENERATED_KEEP_MS + DAY);
    assert!(v.generated_list_at(NOW + GENERATED_KEEP_MS + 1).is_empty());
}

#[test]
fn drafts_wait_for_a_vault_file_with_the_new_key() {
    let (v, _) = with_both();
    let old_copy = Vault::unlock(v.serialize().unwrap(), "demo master".into(), "x".into()).unwrap();
    let old_file = v.serialize().unwrap();
    v.change_password("demo master".into(), "another demo".into()).unwrap();
    v.drafts_vault_saved(old_file);
    // The vault file couldn't be stored: what the drafts are sealed with is still the key it has.
    v.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", NOW + 1);
    let file = store(&v, NOW + 1);
    assert!(old_copy.drafts_load_at(Some(file), NOW + 1));
    assert_eq!(passwords(&old_copy), ["Gen-pass-2", "Gen-pass-1"]);
    assert!(v.drafts_file_at(NOW + 1).unwrap().is_none());
    v.drafts_vault_saved(home().serialize().unwrap());
    assert!(v.drafts_file_at(NOW + 1).unwrap().is_none(), "another vault's file says nothing");
    // Stored at last.
    let new_file = v.serialize().unwrap();
    v.drafts_vault_saved(new_file.clone());
    let file = store(&v, NOW + 1);
    assert!(!old_copy.drafts_load_at(Some(file.clone()), NOW + 1));
    let again = Vault::unlock(new_file, "another demo".into(), "x".into()).unwrap();
    assert!(again.drafts_load_at(Some(file), NOW + 1));
}

#[test]
fn a_file_set_aside_is_read_when_its_key_is_there() {
    // An older copy of the vault doesn't know the key yet.
    let (v, _) = with_both();
    let old = Vault::unlock(v.serialize().unwrap(), "demo master".into(), "x".into()).unwrap();
    v.change_password("demo master".into(), "another demo".into()).unwrap();
    v.drafts_vault_saved(v.serialize().unwrap());
    let aside = store(&v, NOW);
    assert!(!old.drafts_load_at(Some(aside.clone()), NOW));
    assert!(!old.drafts_recover_at(&aside, NOW));

    let new = Vault::unlock(v.serialize().unwrap(), "another demo".into(), "x".into()).unwrap();
    new.drafts_load_at(None, NOW + 5);
    new.generated_record_at("Gen-pass-2", GeneratedSource::Tray, "", NOW + 5);
    new.generated_record_at("Gen-pass-0", GeneratedSource::Tray, "", NOW - 5);
    store(&new, NOW + 5);
    assert!(new.drafts_recover_at(&aside, NOW + 5));
    assert_eq!(passwords(&new), ["Gen-pass-2", "Gen-pass-1", "Gen-pass-0"], "by time");
    assert_eq!(new.drafts_of_at(&new, NOW + 5).len(), 1);
    assert!(new.drafts_file_at(NOW + 5).unwrap().is_some());
    store(&new, NOW + 5);
    // Again: nothing twice.
    assert!(new.drafts_recover_at(&aside, NOW + 5));
    assert!(new.drafts_file_at(NOW + 5).unwrap().is_none());
    assert_eq!(crate::drafts_file_vault(&aside), Some(v.vault_id()));
    assert_eq!(crate::drafts_file_vault(b"{}"), None);
}

#[test]
fn a_new_items_draft_moves_with_the_vault_it_is_to_be_saved_in() {
    let (boss, _, item) = shared();
    let v = home();
    v.drafts_load(None);
    let id = v.draft_put(v.clone(), new_draft(&v, "Mine")).unwrap().unwrap();
    let moved = DraftInput { id: id.clone(), ..new_draft(&boss, "Mine") };
    assert_eq!(v.draft_put(boss.clone(), moved).unwrap(), Some(id.clone()));
    assert!(v.drafts_of(v.clone()).is_empty(), "no copy stays behind");
    assert_eq!(v.drafts_of(boss.clone()).len(), 1);
    assert_eq!(v.lock().drafts.drafts.len(), 1);
    // The id of a new item's draft never takes over an existing item's, nor the other way round.
    let of_item = input(&boss, Some(&item), json!({}), json!({ "title": "t" }));
    let other = v.draft_put(boss.clone(), DraftInput { id: id.clone(), ..of_item }).unwrap().unwrap();
    assert_ne!(other, id);
    let fresh = DraftInput { id: other.clone(), ..new_draft(&v, "New") };
    assert_ne!(v.draft_put(v.clone(), fresh).unwrap(), Some(other));
    assert_eq!(v.lock().drafts.drafts.len(), 3);
}

#[test]
fn the_file_never_gets_too_large_to_be_read() {
    let v = home();
    v.drafts_load_at(None, NOW);
    // Backslashes, which JSON doubles once in the form and once more in the file.
    let big = "\\".repeat(crate::drafts::MAX_DRAFT_BYTES / 2 - 100);
    for i in 0..MAX_DRAFTS {
        let mut d = new_draft(&v, &format!("New {i}"));
        d.mine_json = json!({ "notes": big }).to_string();
        v.draft_put_at(&v, d, NOW + i as i64).unwrap();
    }
    v.generated_record_at("Gen-pass-1", GeneratedSource::Tray, "", NOW + 20);
    let file = store(&v, NOW + 20);
    assert!(file.len() <= MAX_DRAFTS_FILE_BYTES);
    assert!(file.len() > MAX_DRAFTS_FILE_BYTES * 3 / 4, "no more goes than has to");
    let left = v.drafts_of_at(&v, NOW + 20);
    assert!(left.len() < MAX_DRAFTS && left[0].title == format!("New {}", MAX_DRAFTS - 1));
    v.drafts_reset();
    assert!(v.drafts_load_at(Some(file), NOW + 20));
    assert_eq!(v.drafts_of_at(&v, NOW + 20), left);
    assert_eq!(passwords(&v), ["Gen-pass-1"]);
}

#[test]
fn an_older_copy_of_the_vault_deletes_no_draft() {
    let v = home();
    v.drafts_load(None);
    let older = v.serialize().unwrap();
    let item = v.upsert(login("Router", "a")).unwrap();
    let edit = input(&v, Some(&item), json!({ "password": "a" }), json!({ "password": "b" }));
    let id = v.draft_put(v.clone(), edit).unwrap().unwrap();
    let file = v.drafts_file().unwrap().unwrap().bytes;
    let old = Vault::unlock(older, "demo master".into(), "x".into()).unwrap();
    assert!(old.drafts_load(Some(file)));
    assert!(old.drafts_of(old.clone()).is_empty(), "not known here");
    assert!(is_err(old.draft_open(old.clone(), id.clone()), "drafts.gone"));
    assert!(old.drafts_file().unwrap().is_none(), "and still in the file");
    old.merge_remote(v.serialize().unwrap()).unwrap();
    assert_eq!(old.drafts_of(old.clone())[0].id, id);
}

#[test]
fn one_password_is_revealed_at_a_time() {
    let v = home();
    v.drafts_load(None);
    assert!(v.generated_record("Gen-pass-1".into(), GeneratedSource::Tray, "a.example".into()));
    let list = v.generated_list();
    assert!(!format!("{list:?}").contains("Gen-pass"));
    assert_eq!(v.generated_password(list[0].id.clone()).unwrap(), "Gen-pass-1");
    assert!(is_err(v.generated_password("other".into()), "drafts.gone"));
}

#[test]
fn a_draft_follows_its_item() {
    let v = home();
    v.drafts_load(None);
    let item = v.upsert(login("Router", "a")).unwrap();
    let put = |mine: &str| {
        let d = input(&v, Some(&item), json!({ "password": "a" }), json!({ "password": mine }));
        v.draft_put(v.clone(), d)
    };
    let id = put("b").unwrap().unwrap();
    assert_eq!(put("c").unwrap(), Some(id.clone()), "one draft per item");
    assert_eq!(v.drafts_of(v.clone()).len(), 1);

    // Changed meanwhile: said so, and the draft goes over nothing by itself.
    let mut newer = v.get(item.id.clone()).unwrap();
    newer.password = "z".into();
    v.upsert(newer).unwrap();
    assert!(v.drafts_of(v.clone())[0].base_changed);

    // In the trash it waits; deleted for good it goes.
    v.delete(item.id.clone()).unwrap();
    assert!(v.drafts_of(v.clone()).is_empty());
    assert!(is_err(v.draft_open(v.clone(), id.clone()), "drafts.gone"));
    assert!(is_err(put("d"), "vault.no_item"));
    v.restore(item.id.clone()).unwrap();
    assert_eq!(v.drafts_of(v.clone()).len(), 1);

    // Back to what was loaded: no draft.
    assert_eq!(put("a").unwrap(), None);
    assert!(v.drafts_of(v.clone()).is_empty());
    put("b").unwrap();
    v.delete_permanently(item.id.clone()).unwrap();
    assert!(v.drafts_of(v.clone()).is_empty());
    assert!(v.lock().drafts.drafts.is_empty(), "deleted, not only hidden");
}

/// A shared vault with one login, opened by its manager, an editor, a viewer and a fill-only
/// member.
fn shared() -> (Arc<Vault>, [Arc<Vault>; 3], Item) {
    let boss = UserKeyset::generate("acc_boss").unwrap();
    let staff = ["acc_ed", "acc_vi", "acc_fi"].map(|a| UserKeyset::generate(a).unwrap());
    let vault = Vault::create_shared_for(
        &boss,
        SharedKind::Org,
        Some("org_acme".into()),
        "boss",
        staff.iter().map(|k| k.public_keys()).collect(),
    )
    .unwrap();
    let roles = [MemberRole::Edit, MemberRole::View, MemberRole::Fill];
    vault
        .change_members_unchecked(
            staff
                .iter()
                .zip(roles)
                .map(|(k, role)| MemberChange::Add {
                    keys: k.public_keys(),
                    role,
                    group: None,
                })
                .collect(),
        )
        .unwrap();
    let item = vault.upsert(login("Router", "Gen-shared")).unwrap();
    let file = vault.serialize().unwrap();
    let open = staff.map(|k| Vault::open_shared(&file, &k, None, "dev").unwrap());
    (vault, open, item)
}

#[test]
fn a_draft_in_a_shared_vault_needs_the_right_to_edit_and_to_see() {
    let (boss, [editor, viewer, filler], item) = shared();
    let v = home();
    v.drafts_load(None);
    let draft = |to: &Arc<Vault>, item: Option<&Item>| {
        let d = input(to, item, json!({}), json!({ "password": "mine" }));
        v.draft_put(to.clone(), d)
    };
    assert!(is_err(draft(&viewer, Some(&item)), "share.read_only"));
    assert!(draft(&filler, Some(&item)).is_err());
    assert!(draft(&filler, None).is_err());
    assert!(v.lock().drafts.drafts.is_empty());
    // The vault handed in must be the one the draft names.
    let d = input(&editor, Some(&item), json!({}), json!({ "password": "mine" }));
    assert!(is_err(v.draft_put(v.clone(), d), "drafts.invalid"));

    let id = draft(&editor, Some(&item)).unwrap().unwrap();
    draft(&editor, None).unwrap().unwrap();
    assert_eq!(v.drafts_of(editor.clone()).len(), 2);
    assert!(v.drafts_of(v.clone()).is_empty(), "not the home vault's");
    assert!(is_err(v.draft_open(v.clone(), id.clone()), "drafts.gone"));
    assert!(v.draft_open(editor.clone(), id.clone()).is_ok());

    // The right to edit is taken away: the drafts are deleted.
    boss.change_members(vec![MemberChange::SetRole {
        account: "acc_ed".into(),
        role: MemberRole::Fill,
    }])
    .unwrap();
    editor.merge_remote(boss.serialize().unwrap()).unwrap();
    assert!(!editor.can_edit());
    assert!(is_err(v.draft_open(editor.clone(), id), "drafts.gone"));
    assert!(v.lock().drafts.drafts.is_empty());
}

#[test]
fn drafts_go_with_their_shared_vault() {
    let (boss, _, item) = shared();
    let v = home();
    v.drafts_load(None);
    let fill = || {
        v.draft_put(boss.clone(), input(&boss, Some(&item), json!({}), json!({ "a": 1 }))).unwrap();
        v.draft_put(v.clone(), new_draft(&v, "Mine")).unwrap();
    };
    let vaults = || {
        let inner = v.lock();
        inner.drafts.drafts.iter().map(|d| d.vault_id.clone()).collect::<Vec<_>>()
    };
    fill();
    v.drafts_keep_vaults(vec![boss.vault_id()]);
    assert_eq!(vaults(), [v.vault_id(), boss.vault_id()]);
    v.drafts_keep_vaults(vec!["other".into()]);
    assert_eq!(vaults(), [v.vault_id()], "the home vault's always stay");
    fill();
    v.drafts_drop_vault(boss.vault_id());
    assert!(vaults().iter().all(|id| *id == v.vault_id()));
}

#[test]
fn only_a_home_vault_keeps_them() {
    let (boss, _, _) = shared();
    assert!(!boss.generated_record("Gen-pass-1".into(), GeneratedSource::Tray, String::new()));
    assert!(is_err(boss.draft_put(boss.clone(), new_draft(&boss, "x")), "drafts.not_home"));
    assert!(is_err(boss.drafts_file(), "drafts.not_home"));
    let seen = home();
    seen.lock().read_only = true;
    assert!(is_err(seen.draft_put(seen.clone(), new_draft(&seen, "x")), "drafts.not_home"));
    // Opened for viewing, it can't say that this account lost a right.
    let v = home();
    v.draft_put(v.clone(), new_draft(&v, "x")).unwrap();
    v.lock().read_only = true;
    assert!(v.drafts_of(v.clone()).is_empty());
    assert_eq!(v.lock().drafts.drafts.len(), 1);
}

#[test]
fn saved_passwords_are_found_where_they_are() {
    let v = home();
    v.drafts_load(None);
    for p in ["Gen-login", "Gen-old", "Gen-field", "Gen-wifi", "Gen-trash", "Gen-shared", "Gen-none"] {
        v.generated_record(p.into(), GeneratedSource::Generator, String::new());
    }
    let mut was = v.upsert(login("Was", "Gen-old")).unwrap();
    was.password = "Gen-login".into();
    let now = v.upsert(was).unwrap();
    let field = v
        .upsert(Item {
            fields: vec![CustomField {
                name: "Key".into(),
                value: "Gen-field".into(),
                kind: Default::default(),
            }],
            ..login("Field", "")
        })
        .unwrap();
    let wifi = v
        .upsert(Item {
            kind: ItemKind::Wifi,
            password: "Gen-wifi".into(),
            wifi: Some(WifiData::default()),
            ..login("Net", "")
        })
        .unwrap();
    let trash = v.upsert(login("Trash", "Gen-trash")).unwrap();
    v.delete(trash.id).unwrap();
    let find = |vault: &Arc<Vault>| {
        let list = v.generated_list();
        let mut found: Vec<(String, String)> = v
            .generated_saved(vault.clone())
            .into_iter()
            .map(|s| {
                assert!(list.iter().any(|g| g.id == s.id));
                assert_eq!(s.vault_id, vault.vault_id());
                (v.generated_password(s.id).unwrap(), s.item_id)
            })
            .collect();
        found.sort();
        found
    };
    let want = [
        ("Gen-field".to_string(), field.id),
        ("Gen-login".to_string(), now.id.clone()),
        ("Gen-old".to_string(), now.id),
        ("Gen-wifi".to_string(), wifi.id),
    ];
    assert_eq!(find(&v), want);
    let (boss, [_, viewer, filler], item) = shared();
    assert_eq!(find(&boss), [("Gen-shared".to_string(), item.id.clone())]);
    assert_eq!(find(&viewer).len(), 1);
    assert!(find(&filler).is_empty(), "a fill-only vault's passwords are not looked up");
}

#[test]
fn a_draft_goes_on_todays_form_without_covering_anything_newer() {
    let v = home();
    v.drafts_load(None);
    let base = json!({ "title": "T", "password": "a", "notes": "n", "tags": ["x"], "totp": "s",
        "card": { "number": "1", "pin": "1", "brand": "b" }, "identity": null });
    let mine = json!({ "title": "T2", "password": "mine", "notes": "n", "tags": ["x", "y"],
        "card": { "number": "2", "pin": "2", "brand": "b" }, "identity": { "email": "e" } });
    let id = v.draft_put(v.clone(), input(&v, None, base, mine)).unwrap().unwrap();
    let draft = v.draft_open(v.clone(), id).unwrap();
    // Today: the password, the number and the notes are newer, the tags are the draft's already.
    let today = json!({ "title": "T", "password": "newer", "notes": "newer", "tags": ["x", "y"], "totp": "s",
        "card": { "number": "9", "pin": "1", "brand": "b" }, "identity": null, "updated_at": 5 });
    let merged = draft_merge(draft.clone(), today.to_string()).unwrap();
    assert_eq!(value(&merged.item_json), json!({ "title": "T2", "password": "newer", "notes": "newer",
        "tags": ["x", "y"], "card": { "number": "9", "pin": "2", "brand": "b" },
        "identity": { "email": "e" }, "updated_at": 5 }));
    let mut conflicts = merged.conflicts;
    conflicts.sort();
    assert_eq!(conflicts, ["card.number", "password"]);
    // The card is gone today: the draft's card doesn't come back by itself.
    let merged = draft_merge(draft.clone(), json!({ "card": null }).to_string()).unwrap();
    assert_eq!(value(&merged.item_json)["card"], Value::Null);
    assert!(merged.conflicts.contains(&"card".to_string()));
    assert!(is_err(draft_merge(draft, "[]".into()), "drafts.invalid"));
}

#[test]
fn the_json_forms_are_what_the_apps_send_and_get() {
    let v = home();
    v.drafts_load(None);
    let sent = json!({ "id": "", "vault_id": "", "item_id": "", "kind": "login", "title": "T",
        "base_updated_at": 0, "base": {}, "mine": { "password": "p" } });
    let id = v.draft_put(v.clone(), DraftInput::from_json(sent).unwrap()).unwrap().unwrap();
    let draft = v.draft_open(v.clone(), id.clone()).unwrap();
    let got = draft.to_json();
    assert_eq!(got["summary"]["id"], json!(id));
    assert_eq!(got["summary"]["vault_id"], json!(v.vault_id()));
    assert_eq!((&got["base"], &got["mine"]), (&json!({}), &json!({ "password": "p" })));
    assert!(Draft::from_json(got).unwrap() == draft);
    for bad in [json!({ "kind": "login", "mine": [] }), json!({ "kind": "login" }), json!(null)] {
        assert!(is_err(DraftInput::from_json(bad), "drafts.invalid"));
    }
    v.generated_record("Gen-pass-1".into(), GeneratedSource::Shortcut, "a.example".into());
    let g = &v.generated_list()[0];
    assert_eq!(g.to_json(None), json!({ "id": g.id, "at": g.at, "length": 10, "source": "shortcut",
        "site": "a.example", "saved_in": null }));
}

#[test]
fn empty_parts_are_no_edit_and_no_conflict() {
    let v = home();
    v.drafts_load(None);
    let put = |id: &str, mine: Value| {
        let sent = json!({ "id": id, "kind": "login", "base": {}, "mine": mine });
        v.draft_put(v.clone(), DraftInput::from_json(sent).unwrap()).unwrap()
    };
    // A new form nobody typed in.
    let empty = json!({ "title": "", "urls": [], "notes": null, "card": { "number": "", "pin": "" } });
    assert_eq!(put("", empty.clone()), None);
    let mut typed = empty.clone();
    typed["password"] = json!("typed-pass-1");
    typed["favorite"] = json!(false);
    let id = put("", typed).unwrap();
    let draft = v.draft_open(v.clone(), id.clone()).unwrap();
    assert_eq!(value(&draft.mine_json), json!({ "password": "typed-pass-1", "favorite": false }));

    // Into an empty form, where the part is an empty text.
    let form = json!({ "title": "", "password": "", "favorite": true });
    let merged = draft_merge(draft, form.to_string()).unwrap();
    assert_eq!(value(&merged.item_json)["password"], "typed-pass-1");
    assert_eq!(merged.conflicts, ["favorite"]);

    // Emptied again: nothing is left to keep.
    assert_eq!(put(&id, empty), None);
    assert!(v.drafts_of(v.clone()).is_empty());
    // An emptied value of an existing form is an edit.
    let sent = json!({ "kind": "login", "base": { "notes": "n" }, "mine": { "notes": "" } });
    assert!(v.draft_put(v.clone(), DraftInput::from_json(sent).unwrap()).unwrap().is_some());
}

#[test]
fn a_reset_forgets_everything() {
    let v = home();
    v.drafts_load(None);
    v.generated_record("Gen-pass-1".into(), GeneratedSource::Tray, String::new());
    v.draft_put(v.clone(), new_draft(&v, "x")).unwrap();
    let file = v.drafts_file().unwrap().unwrap();
    v.drafts_reset();
    v.drafts_stored(file.mark);
    assert!(v.generated_list().is_empty() && v.drafts_of(v.clone()).is_empty());
    assert!(v.drafts_file().unwrap().is_none());
}
