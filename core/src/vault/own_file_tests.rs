//! Edits that never left this device, in a file of a shared vault that no longer opens there: they go
//! into the copy from the server, and nothing of a file that isn't proven to be this device's own does.
//! Demo accounts only.

use super::kem_sig_tests::{bytes, keys, login, open, Team, CAROL, MALLORY};
use super::leave_tests::{epochs, role_of, teams};
use super::*;
use crate::vault::UnsentEdits;
use serde_json::Value;

const PC: &str = "carol-pc";

fn on_pc(file: &[u8], who: &UserKeyset) -> Arc<Vault> {
    Vault::open_shared(file, who, None, PC).unwrap()
}

/// The server's file of `v`, which knows that the server has it.
fn uploaded(v: &Vault) -> Vec<u8> {
    let (file, fingerprint) = v.snapshot().unwrap();
    v.set_sync_state(crate::vault::SyncState {
        url: "demo".into(),
        etag: None,
        fingerprint,
        bytes: None,
    });
    file
}

fn titles(v: &Vault) -> Vec<String> {
    let mut all: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    all.sort();
    all
}

fn item(v: &Vault, title: &str) -> Item {
    let mut all = v.items().into_iter();
    all.find(|i| i.title == title).unwrap()
}

/// Later than anything written so far.
fn later() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}

fn edit(v: &Vault, title: &str, change: impl FnOnce(&mut Item)) {
    later();
    let mut item = item(v, title);
    change(&mut item);
    v.upsert(item).unwrap();
}

fn delete(v: &Vault, title: &str) {
    later();
    v.delete_permanently(item(v, title).id).unwrap();
}

/// The vault with a few more logins as Carol's device has it, synced.
fn carols(t: &Team) -> Arc<Vault> {
    for title in ["Gone", "Old", "Switch"] {
        t.vault.upsert(login(title)).unwrap();
    }
    let carol = on_pc(&uploaded(&t.vault), &t.carol);
    uploaded(&carol);
    carol
}

/// Another members list, with or without a new key.
fn new_list(t: &Team, new_key: bool) {
    if new_key {
        t.vault.remove_member(MALLORY).unwrap();
    } else {
        t.vault.set_member_role(MALLORY, MemberRole::Edit).unwrap();
    }
}

fn members(v: &Vault) -> (u64, u64) {
    epochs(v)
}

#[test]
fn an_edit_a_new_item_and_a_deletion_go_into_the_copy_from_the_server() {
    for new_key in [false, true] {
        for t in teams() {
            let carol = carols(&t);
            edit(&carol, "Router", |i| i.password = "carols-new-pass".into());
            carol.upsert(login("New")).unwrap();
            delete(&carol, "Old");
            let own = bytes(&carol);

            edit(&t.vault, "Switch", |i| i.username = "alice".into());
            delete(&t.vault, "Gone");
            let key_before = members(&t.vault).1;
            new_list(&t, new_key);
            assert_eq!(members(&t.vault).1 > key_before, new_key);
            let server = uploaded(&t.vault);

            let fresh = on_pc(&server, &t.carol);
            let before = members(&fresh);
            assert_eq!(fresh.take_unsent_edits(own.clone()), UnsentEdits::Taken);
            assert!(fresh.is_dirty());
            assert_eq!(titles(&fresh), ["New", "Router", "Switch"]);
            assert_eq!(item(&fresh, "Router").password, "carols-new-pass");
            assert_eq!(item(&fresh, "Switch").username, "alice");
            // The members list and the keys are the server's.
            assert_eq!(members(&fresh), before);
            assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::None);

            // Everybody gets them, on the current key.
            t.vault.merge_remote(uploaded(&fresh)).unwrap();
            assert_eq!(titles(&t.vault), ["New", "Router", "Switch"]);
            assert_eq!(item(&t.vault, "Router").password, "carols-new-pass");
            if new_key {
                assert!(open(&bytes(&fresh), &t.mallory).is_err());
            }
        }
    }
}

/// What others did to the same item since then wins or is joined, exactly as if this device had just
/// synced: an item changed here without having seen its deletion comes back in both.
#[test]
fn the_usual_rules_decide_item_by_item() {
    for t in teams() {
        let carol = carols(&t);
        edit(&carol, "Router", |i| i.password = "carols".into());
        edit(&carol, "Gone", |i| i.notes = "carols".into());
        delete(&carol, "Old");
        let own = bytes(&carol);

        edit(&t.vault, "Router", |i| i.username = "alice".into());
        delete(&t.vault, "Gone");
        edit(&t.vault, "Old", |i| i.notes = "still used".into());
        let synced = on_pc(&own, &t.carol);
        synced.merge_remote(uploaded(&t.vault)).unwrap();
        new_list(&t, true);

        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::Taken);
        assert_eq!(titles(&fresh), ["Gone", "Old", "Router", "Switch"]);
        let all = |v: &Vault| {
            let items = v.items().into_iter();
            items.map(|i| (i.id.clone(), i)).collect::<BTreeMap<_, _>>()
        };
        assert_eq!(all(&fresh), all(&synced));
        let router = item(&fresh, "Router");
        assert_eq!(
            (router.password.as_str(), router.username.as_str()),
            ("carols", "alice")
        );
    }
}

/// An edit this device merged with somebody else's before it could upload is under a merge's name.
#[test]
fn an_edit_joined_with_another_is_still_the_users() {
    for t in teams() {
        let carol = carols(&t);
        edit(&carol, "Router", |i| i.password = "carols".into());
        edit(&t.vault, "Router", |i| i.username = "alice".into());
        carol.merge_remote(uploaded(&t.vault)).unwrap();
        let own = bytes(&carol);
        new_list(&t, true);

        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::Taken);
        assert_eq!(item(&fresh, "Router").password, "carols");
    }
}

/// Both changed the notes, and Alice's are only in the conflict copy this device made of it.
#[test]
fn a_conflict_copy_made_here_comes_along() {
    for t in teams() {
        let carol = carols(&t);
        edit(&t.vault, "Router", |i| i.notes = "alices".into());
        edit(&carol, "Router", |i| i.notes = "carols".into());
        carol.merge_remote(uploaded(&t.vault)).unwrap();
        let expected = titles(&carol);
        assert_eq!(expected.len(), 5);
        let own = bytes(&carol);
        new_list(&t, true);

        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::Taken);
        assert_eq!(titles(&fresh), expected);
        assert_eq!(item(&fresh, "Router").notes, "carols");
    }
}

#[test]
fn a_file_without_unsent_edits_brings_nothing() {
    for t in teams() {
        let carol = carols(&t);
        let old = bytes(&carol);
        edit(&t.vault, "Router", |i| i.password = "alices".into());
        t.vault.upsert(login("Alice's")).unwrap();
        delete(&t.vault, "Gone");
        carol.merge_remote(uploaded(&t.vault)).unwrap();
        // Without a mark that the server has it.
        let merged = bytes(&carol);
        let server = uploaded(&t.vault);
        new_list(&t, true);

        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        let before = titles(&fresh);
        for own in [old, merged.clone(), server] {
            assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::None);
        }
        assert_eq!(titles(&fresh), before);
        assert!(!fresh.is_dirty());

        // What others wrote is never taken, also when this copy lacks it.
        let older = on_pc(&bytes(&team_vault_without(&t, "Alice's")), &t.carol);
        assert_eq!(older.take_unsent_edits(merged), UnsentEdits::None);
        assert!(!titles(&older).contains(&"Alice's".to_string()));
    }
}

/// Carol's own versions that the copy from the server has, had, or doesn't need.
#[test]
fn edits_that_arrived_are_not_taken_again() {
    for t in teams() {
        let carol = carols(&t);
        edit(&carol, "Router", |i| i.password = "carols".into());
        let own = bytes(&carol);
        // Alice went on from it.
        t.vault.merge_remote(uploaded(&carol)).unwrap();
        edit(&t.vault, "Router", |i| i.username = "alice".into());
        carol.upsert(login("Mine")).unwrap();
        t.vault.merge_remote(uploaded(&carol)).unwrap();
        let synced = bytes(&carol);
        new_list(&t, true);
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::None);
        assert!(!fresh.is_dirty());

        // Everything in the file was on the server once, and one of Carol's isn't any more.
        let fresh = on_pc(&bytes(&team_vault_without(&t, "Mine")), &t.carol);
        assert_eq!(fresh.take_unsent_edits(synced), UnsentEdits::None);
        assert!(!titles(&fresh).contains(&"Mine".to_string()));

        // A deletion of what isn't there.
        let fresh = on_pc(&bytes(&team_vault_without(&t, "Old")), &t.carol);
        delete(&carol, "Old");
        assert_eq!(fresh.take_unsent_edits(bytes(&carol)), UnsentEdits::None);
        assert!(!fresh.is_dirty());
    }
}

/// `t`'s vault as a server that has no trace of the item `title` would send it.
fn team_vault_without(t: &Team, title: &str) -> Arc<Vault> {
    let mut file: Value = serde_json::from_slice(&bytes(&t.vault)).unwrap();
    let id = item(&t.vault, title).id;
    let items = file["items"].as_array_mut().unwrap();
    items.retain(|i| i["id"] != id.as_str());
    open(&serde_json::to_vec(&file).unwrap(), &t.alice).unwrap()
}

/// Mallory was removed and still has the old key: whatever they put in place of Carol's file, nothing
/// of it gets in.
#[test]
fn a_swapped_file_brings_nothing_in() {
    for t in teams() {
        let carol = carols(&t);
        let mallory = Vault::open_shared(&uploaded(&t.vault), &t.mallory, None, PC).unwrap();
        edit(&carol, "Switch", |i| i.password = "carols".into());
        let own = bytes(&carol);
        new_list(&t, true);
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        let before = bytes(&fresh);

        edit(&mallory, "Router", |i| i.password = "mallorys".into());
        mallory.upsert(login("Planted")).unwrap();
        delete(&mallory, "Old");
        let theirs = bytes(&mallory);
        assert_eq!(
            fresh.take_unsent_edits(theirs.clone()),
            UnsentEdits::Unproven
        );

        let json = |file: &[u8]| serde_json::from_slice::<Value>(file).unwrap();
        let to_bytes = |v: &Value| serde_json::to_vec(v).unwrap();
        // Carol's own list and signature, with Mallory's items.
        let mut swapped = json(&own);
        swapped["items"] = json(&theirs)["items"].clone();
        assert_eq!(
            fresh.take_unsent_edits(to_bytes(&swapped)),
            UnsentEdits::Unproven
        );
        // One of Carol's put back.
        let mut fewer = json(&own);
        fewer["items"].as_array_mut().unwrap().remove(0);
        let lost = fresh.take_unsent_edits(to_bytes(&fewer));
        assert!(matches!(lost, UnsentEdits::None | UnsentEdits::Unproven));
        // Without the signature, as an app up to 0.1.4 writes it.
        let mut unsigned = json(&own);
        unsigned
            .as_object_mut()
            .unwrap()
            .remove("local_list")
            .unwrap();
        assert_eq!(
            fresh.take_unsent_edits(to_bytes(&unsigned)),
            UnsentEdits::Unproven
        );
        // Of another device, or another vault.
        let phone = Vault::open_shared(&own, &t.carol, None, "carol-phone").unwrap();
        edit(&phone, "Router", |i| i.password = "phone".into());
        assert_eq!(
            fresh.take_unsent_edits(bytes(&phone)),
            UnsentEdits::Unproven
        );
        let other = Vault::create_shared(&t.carol, SharedKind::Org, None, PC).unwrap();
        other.upsert(login("Other")).unwrap();
        assert_eq!(
            fresh.take_unsent_edits(bytes(&other)),
            UnsentEdits::Unproven
        );
        // For other keys of hers.
        let new_keys = keys(CAROL);
        let hers = Vault::create_shared(&new_keys, SharedKind::Org, None, PC).unwrap();
        let mut foreign = json(&own);
        foreign["members"] = json(&bytes(&hers))["members"].clone();
        assert!(fresh.take_unsent_edits(to_bytes(&foreign)).keep_file());

        assert!(!fresh.is_dirty());
        assert_eq!(json(&bytes(&fresh))["items"], json(&before)["items"]);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::Taken);
    }
}

/// Neither file has anything unsent. That says nothing about this vault: it lacks all of the first one, and the
/// second only has its id.
#[test]
fn a_synced_file_of_another_vault_is_kept() {
    for t in teams() {
        let carol = carols(&t);
        let own = bytes(&carol);
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(own.clone()), UnsentEdits::None);

        let other = Vault::create_shared(&t.carol, SharedKind::Org, None, PC).unwrap();
        other.upsert(login("Other")).unwrap();
        uploaded(&other);
        assert_eq!(
            fresh.take_unsent_edits(bytes(&other)),
            UnsentEdits::Unproven
        );

        let id = fresh.vault_id();
        let genesis = crate::share::members::sign_genesis(&id, &t.carol, 1, "org", None).unwrap();
        let mut same_id: Value = serde_json::from_slice(&own).unwrap();
        same_id["genesis"] = serde_json::to_value(genesis).unwrap();
        // Also with items that aren't here at all.
        for items in [None, Some(&other)] {
            if let Some(other) = items {
                let other: Value = serde_json::from_slice(&bytes(other)).unwrap();
                same_id["items"] = other["items"].clone();
            }
            let file = serde_json::to_vec(&same_id).unwrap();
            assert_eq!(fresh.take_unsent_edits(file), UnsentEdits::Unproven);
        }
        // Or without saying which vault it is of.
        same_id.as_object_mut().unwrap().remove("genesis").unwrap();
        same_id["items"] = Value::Array(Vec::new());
        let file = serde_json::to_vec(&same_id).unwrap();
        assert!(fresh.take_unsent_edits(file).keep_file());
        assert!(!fresh.is_dirty());
    }
}

#[test]
fn a_damaged_file_changes_nothing() {
    for t in teams() {
        let carol = carols(&t);
        edit(&carol, "Router", |i| i.password = "carols".into());
        edit(&carol, "Switch", |i| i.password = "carols".into());
        let own = bytes(&carol);
        new_list(&t, true);
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(fresh.take_unsent_edits(Vec::new()), UnsentEdits::Unreadable);
        assert_eq!(
            fresh.take_unsent_edits(own[..own.len() / 2].to_vec()),
            UnsentEdits::Unreadable
        );
        let mut damaged: Value = serde_json::from_slice(&own).unwrap();
        for record in damaged["items"].as_array_mut().unwrap() {
            if record["id"] == item(&carol, "Switch").id.as_str() {
                record["ct"] = "AAAA".into();
            }
        }
        let damaged = serde_json::to_vec(&damaged).unwrap();
        assert_eq!(fresh.take_unsent_edits(damaged), UnsentEdits::Unreadable);
        assert!(!fresh.is_dirty());
        assert_ne!(item(&fresh, "Router").password, "carols");
    }
}

/// Carol may only see the vault now: her edits stay in her file until she may change it again.
#[test]
fn who_may_not_edit_any_more_puts_nothing_in() {
    for t in teams() {
        let carol = carols(&t);
        let synced = bytes(&carol);
        carol.upsert(login("New")).unwrap();
        let own = bytes(&carol);
        t.vault.set_member_role(CAROL, MemberRole::View).unwrap();
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(
            fresh.take_unsent_edits(own.clone()),
            UnsentEdits::NotAllowed
        );
        assert!(!titles(&fresh).contains(&"New".to_string()));
        assert_eq!(fresh.take_unsent_edits(synced), UnsentEdits::None);

        t.vault.set_member_role(CAROL, MemberRole::Edit).unwrap();
        let fresh = on_pc(&uploaded(&t.vault), &t.carol);
        assert_eq!(role_of(&fresh, CAROL), MemberRole::Edit);
        assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::Taken);
        assert!(titles(&fresh).contains(&"New".to_string()));
    }
}

/// An attachment that waits for upload still goes up, also when the item is on the server already.
#[test]
fn attachments_that_wait_for_upload_come_along() {
    for item_uploaded in [false, true] {
        for t in teams() {
            let carol = carols(&t);
            let id = item(&carol, "Router").id;
            let file = b"demo".to_vec();
            carol
                .attachment_add(id, "a.txt".into(), String::new(), file)
                .unwrap();
            let waiting = carol.attachments_pending();
            assert_eq!(waiting.len(), 1);
            if item_uploaded {
                t.vault.merge_remote(uploaded(&carol)).unwrap();
            }
            let own = bytes(&carol);
            new_list(&t, true);
            let fresh = on_pc(&uploaded(&t.vault), &t.carol);
            assert!(fresh.attachments_pending().is_empty());
            assert!(!fresh.is_dirty());
            assert_eq!(fresh.take_unsent_edits(own.clone()), UnsentEdits::Taken);
            assert!(fresh.is_dirty());
            assert_eq!(fresh.attachments_pending(), waiting);
            assert_eq!(fresh.take_unsent_edits(own), UnsentEdits::None);

            // Uploaded, but the vault file never followed: it is looked after as before.
            carol.files_state(|s| {
                s.local.pending.clear();
                s.local.sent.insert(waiting[0].clone(), 1);
            });
            carol.upsert(login("New")).unwrap();
            let fresh = on_pc(&uploaded(&t.vault), &t.carol);
            assert_eq!(fresh.take_unsent_edits(bytes(&carol)), UnsentEdits::Taken);
            fresh.files_state(|s| {
                assert!(s.local.pending.is_empty());
                assert_eq!(s.local.sent.get(&waiting[0]), Some(&1));
            });
        }
    }
}
