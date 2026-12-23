//! An older copy of a shared vault, when the user's devices remember a list nobody has: it opens to read,
//! says how it differs, and a manager can make a new list from it that everybody follows. Demo accounts
//! only.

use super::kem_sig_tests::{
    bytes, err_is, keys, login, members_of, open, relisted, sent, team_of, Team, ALICE, CAROL,
    MALLORY,
};
use super::leave_tests::{add_bob, epochs, home_of, open_with_home, role, role_of, teams, BOB};
use super::*;
use crate::share::PinStatus;
use crate::vault::{CanConfirm, OldCopyPreview};

/// Alice's home vault after a released version: it remembers a list with a new key that no other device
/// ever got (`change` made it), and so refuses the file every device has, which is returned with it.
fn locked_out(t: &Team, change: impl FnOnce(&Vault)) -> (Arc<Vault>, Vec<u8>) {
    let file = sent(&t.vault);
    let home = home_of(t);
    let lost = open_with_home(file.clone(), &home).unwrap();
    change(&lost);
    sent(&lost);
    home.remember_trust_of(&lost).unwrap();
    assert!(err_is(
        open_with_home(file.clone(), &home),
        "share.members_rollback"
    ));
    (home, file)
}

fn new_key(v: &Vault) {
    v.rotate_shared_key().unwrap();
}

fn preview(home: &Vault, file: &[u8]) -> OldCopyPreview {
    home.old_copy_preview(file.to_vec(), ALICE).unwrap()
}

fn open_old(home: &Vault, file: &[u8]) -> Arc<Vault> {
    Vault::open_old_copy(file.to_vec(), home, ALICE, "pc").unwrap()
}

/// The record without who manages the vault, as apps up to 0.1.4 write it.
fn as_released(home: &Vault, vault_id: &str) {
    let mut trust = home.stored_share_trust(vault_id).unwrap();
    trust.managers = None;
    home.put_setting(&setting_key(TRUST_SETTING, vault_id), Some(trust.to_json()))
        .unwrap();
}

#[test]
fn an_older_copy_says_how_it_differs() {
    for t in teams() {
        let (home, file) = locked_out(&t, |v| {
            v.set_member_role(CAROL, MemberRole::View).unwrap();
            v.rotate_shared_key().unwrap();
        });
        let kept = bytes(&home).len();
        let p = preview(&home, &file);
        let (epoch, key_epoch) = epochs(&t.vault);
        assert_eq!((p.epoch, p.key_epoch), (epoch, key_epoch));
        assert_eq!(p.remembered_epoch, epoch + 2);
        assert_eq!(p.remembered_key_epoch, key_epoch + 1);
        assert_eq!(p.lists_behind, Some(2));
        assert!(p.accepted_before && p.key_replaced_since);
        assert_eq!(p.quantum_resistant, p.remembered_quantum_resistant);
        assert_eq!(
            (p.role, p.can_confirm),
            (MemberRole::Manage, CanConfirm::Yes)
        );
        assert_eq!(p.members, t.vault.shared_info().unwrap().members);
        assert_eq!(p.signed_by, ALICE);
        assert_eq!(p.signer_status, PinStatus::Pinned, "her own keys");
        assert_eq!(
            p.signer_fingerprint,
            t.vault.shared_info().unwrap().signer_fingerprint
        );
        let pins: Vec<_> = p.pins.iter().map(|p| (&*p.account, &p.status)).collect();
        assert_eq!(
            pins,
            [
                (ALICE, &PinStatus::Pinned),
                (CAROL, &PinStatus::NotPinned),
                (MALLORY, &PinStatus::NotPinned)
            ]
        );
        assert_eq!(p.changes, [role(CAROL, MemberRole::View)]);
        assert_eq!(bytes(&home).len(), kept);

        // Only the role changed: nobody left with a key.
        let (home, file) = locked_out(&t, |v| {
            v.set_member_role(CAROL, MemberRole::View).unwrap();
        });
        assert!(!preview(&home, &file).key_replaced_since);
    }
}

#[test]
fn an_older_copy_is_only_for_reading() {
    for t in teams() {
        let (home, file) = locked_out(&t, |v| {
            v.remove_member(CAROL).unwrap();
        });
        let id = t.vault.vault_id();
        let kept = || {
            (
                home.stored_share_trust(&id),
                home.stored_pending_members(&id),
            )
        };
        let before = kept();
        let v = open_old(&home, &file);
        assert!(v.is_old_copy() && v.shared_info().unwrap().old_copy);
        assert_eq!(v.items().len(), 1);
        assert_eq!(v.items()[0].password, "Router-demo-pass");
        let item = v.items()[0].id.clone();

        let refused = |r: Result<()>| assert!(err_is(r, "share.old_copy"));
        refused(v.serialize().map(drop));
        refused(v.save_snapshot().map(drop));
        refused(v.snapshot().map(drop));
        refused(v.upload_copy().map(drop));
        refused(v.merge_remote(file.clone()).map(drop));
        refused(v.upsert(login("Printer")).map(drop));
        refused(v.delete(item.clone()));
        refused(v.delete_permanently(item.clone()));
        refused(v.move_item_to(&item, &home).map(drop));
        refused(
            home.copy_item_to(&home.upsert(login("Own")).unwrap().id, &v)
                .map(drop),
        );
        refused(v.set_member_role(CAROL, MemberRole::View).map(drop));
        refused(v.remove_member(CAROL).map(drop));
        refused(v.rotate_shared_key().map(drop));
        refused(v.pq_upgrade_now(Vec::new()).map(drop));
        refused(v.leave_shared());
        refused(v.refuse_old_copy());
        refused(v.handover_create(keys(BOB).public_keys(), &home).map(drop));
        assert!(!v.can_edit());
        assert!(!v.pq_maintain(vec![t.carol.public_keys()]).unwrap());
        let status = v.pq_status(vec![t.carol.public_keys()]).unwrap();
        assert!(!status.can_upgrade && !status.can_grant);
        v.set_upload_allowed(true);
        assert!(!v.is_dirty() && !v.sync_pending() && !v.usage_sync_pending());
        assert!(v.take_members_notice().is_none());
        assert!(v.share_trust().is_none());
        assert!(!home.remember_trust_of(&v).unwrap());
        assert_eq!(kept(), before);
        assert_eq!(epochs(&v), epochs(&t.vault));
        // Reading it is fine, also into the home vault.
        assert!(v.copy_item_to(&item, &home).is_ok());
    }
}

/// Another manager's next list ends it, for managers and for everybody else.
#[test]
fn it_heals_with_the_next_list() {
    for t in teams() {
        let bob = add_bob(&t);
        let (home, file) = locked_out(&t, new_key);
        open_old(&home, &file);
        let bob = open(&file, &bob).unwrap();
        for _ in 0..2 {
            bob.rotate_shared_key().unwrap();
        }
        let next = sent(&bob);
        assert!(err_is(
            home.old_copy_preview(next.clone(), ALICE),
            "share.old_copy_not_needed"
        ));
        let v = open_with_home(next, &home).unwrap();
        assert!(!v.is_old_copy() && v.can_edit());
        assert_eq!(epochs(&v), epochs(&bob));
    }
}

#[test]
fn a_manager_makes_it_the_current_vault_with_a_new_key() {
    for t in teams() {
        let bob = add_bob(&t);
        let carol = open(&sent(&t.vault), &t.carol).unwrap();
        let (home, file) = locked_out(&t, |v| {
            for _ in 0..3 {
                v.rotate_shared_key().unwrap();
            }
        });
        let phone = {
            let key = home.export_vault_key();
            Vault::unlock_with_key(bytes(&home), key, "phone".into()).unwrap()
        };
        let p = preview(&home, &file);
        let v = open_old(&home, &file);
        let directory = || {
            [&bob, &t.carol, &t.mallory]
                .map(UserKeyset::public_keys)
                .to_vec()
        };
        // The user has to have been told that items may be false.
        let confirm = |items| v.confirm_old_copy(&home, &p.confirm, items, vec![], directory());
        assert!(err_is(confirm(false), "share.old_copy_items"));
        assert!(v.is_old_copy());
        let info = confirm(true).unwrap();
        assert!(!v.is_old_copy() && !info.old_copy && v.can_edit());
        assert!(v.is_dirty() && v.sync_pending());
        assert!(info.epoch > p.epoch);
        assert_eq!(info.key_epoch, p.remembered_key_epoch + 1);
        assert_eq!(info.members.len(), p.members.len());
        assert_ne!(v.export_vault_key(), t.vault.export_vault_key());
        assert!(err_is(confirm(true), "share.old_copy_not_needed"));

        // Stored and started again before the upload: it is this device's own file.
        let own = bytes(&v);
        home.remember_trust_of(&v).unwrap();
        let id = v.vault_id();
        let remembered = |home: &Vault| home.stored_share_trust(&id).unwrap().epoch();
        assert_eq!(remembered(&home), p.remembered_epoch);
        let v = open_with_home(own, &home).unwrap();
        assert_eq!(epochs(&v), (info.epoch, info.key_epoch));
        v.upsert(login("Printer")).unwrap();
        let next = sent(&v);
        home.remember_trust_of(&v).unwrap();
        assert_eq!(home.stored_share_trust(&id), v.share_trust());

        // Every device follows: the user's phone, which was locked out too, and the others.
        let on_phone = Vault::open_shared_with_home(next.clone(), &phone, ALICE, "phone");
        assert_eq!(on_phone.unwrap().items().len(), 2);
        carol.merge_remote(next.clone()).unwrap();
        let bob = open(&file, &bob).unwrap();
        bob.merge_remote(next).unwrap();
        for v in [&carol, &bob] {
            assert_eq!(epochs(v), (info.epoch, info.key_epoch));
            assert_eq!(v.items().len(), 2);
        }
        // The old copy is a rollback again.
        assert!(err_is(
            open_with_home(file, &home),
            "share.members_rollback"
        ));
    }
}

/// Edits that only this device has, made before it was locked out of its own copy: confirming that copy
/// takes them along, and nothing goes up before.
#[test]
fn edits_nobody_got_are_in_the_new_vault() {
    for t in teams() {
        let carol = open(&sent(&t.vault), &t.carol).unwrap();
        let file = sent(&t.vault);
        let home = home_of(&t);
        let own = open_with_home(file.clone(), &home).unwrap();
        own.upsert(login("Only here")).unwrap();
        let mut router = own.items().into_iter().find(|i| i.title == "Router");
        router.as_mut().unwrap().password = "changed here".into();
        own.upsert(router.unwrap()).unwrap();
        let own = bytes(&own);
        // The record is ahead by a list with a new key that nobody has.
        let lost = open_with_home(file.clone(), &home).unwrap();
        lost.rotate_shared_key().unwrap();
        sent(&lost);
        home.remember_trust_of(&lost).unwrap();
        assert!(err_is(
            open_with_home(own.clone(), &home),
            "share.members_rollback"
        ));

        let edited = |v: &Vault| {
            let password = |title: &str| {
                let item = v.items().into_iter().find(|i| i.title == title);
                item.map(|i| i.password)
            };
            password("Only here").is_some() && password("Router").as_deref() == Some("changed here")
        };
        let p = preview(&home, &own);
        let v = open_old(&home, &own);
        assert!(edited(&v) && v.is_old_copy());
        // Neither to the server nor into the file here.
        assert!(err_is(v.upload_copy(), "share.old_copy"));
        assert!(err_is(v.save_snapshot().map(drop), "share.old_copy"));
        // The download doesn't have them.
        assert!(!edited(&open_old(&home, &file)));

        v.confirm_old_copy(&home, &p.confirm, true, vec![], vec![])
            .unwrap();
        assert!(edited(&v) && v.is_dirty() && v.sync_pending());
        let v = open_with_home(bytes(&v), &home).unwrap();
        // The first sync merges what the server still has.
        v.merge_remote(file).unwrap();
        assert!(edited(&v));
        carol.merge_remote(sent(&v)).unwrap();
        assert!(edited(&carol));
    }
}

#[test]
fn a_removal_nobody_got_is_made_with_it() {
    for t in teams() {
        let bob = add_bob(&t);
        let (home, file) = locked_out(&t, |v| {
            v.remove_member(MALLORY).unwrap();
            v.set_member_role(CAROL, MemberRole::View).unwrap();
        });
        let p = preview(&home, &file);
        let removal = MemberChange::Remove {
            account: MALLORY.into(),
        };
        assert_eq!(p.changes, [removal.clone(), role(CAROL, MemberRole::View)]);
        assert!(p.members.iter().any(|m| m.account == MALLORY));
        let v = open_old(&home, &file);
        // Bob was struck out while looking at the list. A change to Carol isn't made if she is, too.
        let strike = vec![BOB.to_string(), CAROL.to_string(), BOB.to_string()];
        let info = v
            .confirm_old_copy(&home, &p.confirm, true, strike, Vec::new())
            .unwrap();
        let left: Vec<_> = info.members.iter().map(|m| m.account.as_str()).collect();
        assert_eq!(left, [ALICE]);
        assert_eq!(v.take_members_notice().unwrap().reapplied, [removal]);
        let next = sent(&v);
        for who in [&bob, &t.carol, &t.mallory] {
            assert!(err_is(open(&next, who), "share.not_a_member"));
        }
        // The home vault still has the changes until somebody else confirms the list.
        home.remember_trust_of(&v).unwrap();
        let again = open_with_home(bytes(&v), &home).unwrap();
        assert!(!again.lock().change_due());

        // Without striking anybody out.
        let v = open_old(&locked_out_again(&home, &file), &file);
        assert!(v.is_old_copy());
    }
}

/// `home` as it is now also refuses `file`.
fn locked_out_again(home: &Arc<Vault>, file: &[u8]) -> Arc<Vault> {
    assert!(err_is(
        open_with_home(file.to_vec(), home),
        "share.members_rollback"
    ));
    home.clone()
}

#[test]
fn wrong_answers_change_nothing() {
    for t in teams() {
        let (home, file) = locked_out(&t, new_key);
        let p = preview(&home, &file);
        let v = open_old(&home, &file);
        let confirm = |text: &str, remove: &[&str]| {
            let remove = remove.iter().map(|a| a.to_string()).collect();
            v.confirm_old_copy(&home, text, true, remove, Vec::new())
        };
        assert!(err_is(confirm("", &[]), "share.old_copy_changed"));
        assert!(err_is(confirm(&p.confirm, &[ALICE]), "share.not_yourself"));
        assert!(err_is(confirm(&p.confirm, &[BOB]), "share.no_member"));
        // Another device remembers something newer by now.
        let phone = open_with_home(file.clone(), &home_of(&t)).unwrap();
        for _ in 0..2 {
            phone.rotate_shared_key().unwrap();
        }
        sent(&phone);
        assert!(home.remember_trust_of(&phone).unwrap());
        assert!(err_is(confirm(&p.confirm, &[]), "share.old_copy_changed"));
        assert!(v.is_old_copy());
        assert_eq!(epochs(&v), epochs(&t.vault));
        assert!(err_is(v.serialize(), "share.old_copy"));
        let p = preview(&home, &file);
        assert!(confirm(&p.confirm, &[]).is_ok());

        // An ordinary vault has nothing to confirm.
        let plain = open(&file, &t.alice).unwrap();
        let r = plain.confirm_old_copy(&home, &p.confirm, true, vec![], vec![]);
        assert!(err_is(r, "share.old_copy_not_needed"));
    }
}

/// Mallory made Alice a viewer since. An old copy, where she still manages the vault, doesn't give the
/// role back.
#[test]
fn a_manager_who_no_longer_is_one_cannot_confirm() {
    for t in teams() {
        let old = sent(&t.vault);
        let home = home_of(&t);
        open_with_home(old.clone(), &home).unwrap();
        let mallory = open(&old, &t.mallory).unwrap();
        mallory.set_member_role(ALICE, MemberRole::View).unwrap();
        open_with_home(sent(&mallory), &home).unwrap();
        let p = preview(&home, &old);
        assert_eq!(
            (p.role, p.can_confirm),
            (MemberRole::Manage, CanConfirm::No)
        );
        let v = open_old(&home, &old);
        let confirm =
            |p: &OldCopyPreview| v.confirm_old_copy(&home, &p.confirm, true, vec![], vec![]);
        assert!(err_is(confirm(&p), "share.not_manager"));
        assert!(v.is_old_copy());

        // A record by a released app doesn't say. The app does.
        as_released(&home, &v.vault_id());
        let p = preview(&home, &old);
        assert_eq!(p.can_confirm, CanConfirm::Unknown);
        assert!(confirm(&p).is_ok());

        // Carol never managed it.
        let home = home_of(&t);
        home.store_user_keyset(&t.carol).unwrap();
        let opened = Vault::open_shared_with_home(sent(&mallory), &home, CAROL, "pc");
        opened.unwrap();
        let p = home.old_copy_preview(old.clone(), CAROL).unwrap();
        assert_eq!((p.role, p.can_confirm), (MemberRole::Edit, CanConfirm::No));
        let v = Vault::open_old_copy(old, &home, CAROL, "pc").unwrap();
        let r = v.confirm_old_copy(&home, &p.confirm, true, vec![], vec![]);
        assert!(err_is(r, "share.not_manager"));
    }
}

#[test]
fn only_an_older_list_tied_to_what_is_known_opens() {
    for t in teams() {
        let (home, file) = locked_out(&t, new_key);
        // Nothing is remembered: an ordinary first open.
        let fresh = home_of(&t).old_copy_preview(file.clone(), ALICE);
        assert!(err_is(fresh, "share.old_copy_not_needed"));

        // The same people's other vault, given this one's id by whoever keeps the files.
        let other = team_of([t.alice.clone(), t.mallory.clone(), t.carol.clone()]);
        let mut json: serde_json::Value = serde_json::from_slice(&sent(&other.vault)).unwrap();
        json["vault_id"] = t.vault.vault_id().into();
        let foreign = serde_json::to_vec(&json).unwrap();
        for file in [&foreign, &sent(&other.vault)] {
            let r = home.old_copy_preview(file.clone(), ALICE);
            assert!(r.is_err());
            assert!(Vault::open_old_copy(file.clone(), &home, ALICE, "pc").is_err());
        }

        // Carol, who edits, signs a list herself.
        let carol = open(&file, &t.carol).unwrap();
        let forged = relisted(&carol, &t.carol, |entries, _, _| {
            entries.retain(|e| e.account != MALLORY);
        });
        let r = home.old_copy_preview(forged, ALICE);
        assert!(err_is(r, "share.members_invalid"));

        // Mallory made Alice a manager and left, in one list: that has its own question.
        let mallory = open(&file, &t.mallory).unwrap();
        mallory.set_member_role(ALICE, MemberRole::View).unwrap();
        let taken = relisted(&mallory, &t.mallory, |entries, _, _| {
            entries.retain(|e| e.account != MALLORY);
            let alice = entries.iter_mut().find(|e| e.account == ALICE).unwrap();
            alice.role = MemberRole::Manage.as_str().into();
        });
        let r = home.old_copy_preview(taken, ALICE);
        assert!(err_is(r, "share.members_rollback"));

        // A branch she never accepted, by a manager: it opens, and the app can tell.
        let mallory = open(&file, &t.mallory).unwrap();
        mallory.set_member_role(CAROL, MemberRole::View).unwrap();
        let p = preview(&home, &sent(&mallory));
        assert!(!p.accepted_before && p.lists_behind.is_none());
        assert_eq!(p.signed_by, MALLORY);
        assert_eq!(p.signer_status, PinStatus::NotPinned);
    }
}

/// The vault was quantum-resistant already, the copy is from before.
#[test]
fn a_classic_copy_of_a_quantum_resistant_vault_is_upgraded_again() {
    let (alice, carol) = (keys(ALICE), keys(CAROL));
    let old = [&alice, &keys(MALLORY), &carol].map(UserKeyset::without_kem_seeds);
    let mut t = team_of(old);
    t.alice = alice;
    let directory = || vec![carol.public_keys()];
    let (home, file) = locked_out(&t, |v| {
        v.pq_upgrade_now(directory()).unwrap();
    });
    let p = preview(&home, &file);
    assert!(!p.quantum_resistant && p.remembered_quantum_resistant && p.key_replaced_since);
    let v = open_old(&home, &file);
    let info = v
        .confirm_old_copy(&home, &p.confirm, true, vec![], directory())
        .unwrap();
    assert!(info.quantum_resistant);
    let waiting = info.members.iter().filter(|m| m.waiting);
    assert!(waiting.map(|m| m.account.as_str()).eq([MALLORY]));
    assert_eq!(v.take_members_notice().unwrap().lost_access, [MALLORY]);
    let next = sent(&v);
    home.remember_trust_of(&v).unwrap();
    assert!(open(&next, &carol).is_ok());
    assert_eq!(home.stored_share_trust(&v.vault_id()), v.share_trust());
    assert_eq!(role_of(&v, CAROL), MemberRole::Edit);
    assert!(members_of(&next).is_pq());
}
