//! A manager who left never keeps the vault key: also not when the first device that sees the leave
//! applies a change of its own again, and not in vaults where a released version already did that and
//! kept the key. Demo accounts only.

use super::kem_sig_tests::{
    bytes, err_is, keys, login, members_of, open, relisted, team, team_of, waiting, Team, ALICE,
    CAROL, MALLORY,
};
use super::*;
use serde_json::Value;

pub(super) const BOB: &str = "acc_bob";

pub(super) fn role(account: &str, role: MemberRole) -> MemberChange {
    MemberChange::SetRole {
        account: account.into(),
        role,
    }
}

/// [`team`], quantum-resistant and as before 0.2.
pub(super) fn teams() -> [Team; 2] {
    let old = |account: &str| keys(account).without_kem_seeds();
    [team(), team_of([old(ALICE), old(MALLORY), old(CAROL)])]
}

/// Bob, a third manager of `t`'s vault.
pub(super) fn add_bob(t: &Team) -> UserKeyset {
    let bob = keys(BOB);
    t.vault
        .add_member_unchecked(bob.public_keys(), MemberRole::Manage, None)
        .unwrap();
    bob
}

/// Mallory's copy of `file` after they left with it, on their own.
pub(super) fn mallory_left(t: &Team, file: &[u8]) -> Arc<Vault> {
    let mallory = open(file, &t.mallory).unwrap();
    mallory.leave_shared().unwrap();
    mallory
}

pub(super) fn epochs(v: &Vault) -> (u64, u64) {
    let info = v.shared_info().unwrap();
    (info.epoch, info.key_epoch)
}

pub(super) fn role_of(v: &Vault, account: &str) -> MemberRole {
    let info = v.shared_info().unwrap();
    let mut members = info.members.into_iter();
    members.find(|m| m.account == account).unwrap().role
}

#[test]
fn a_change_applied_again_after_a_leave_comes_with_a_new_key() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let alice = open(&base, &t.alice).unwrap();
        let mallory = mallory_left(&t, &base);
        alice.set_member_role(CAROL, MemberRole::View).unwrap();
        let (epoch, key_epoch) = epochs(&mallory);
        alice.merge_remote(bytes(&mallory)).unwrap();

        // Both in one list.
        let notice = alice.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::View)]);
        assert!(notice.dropped.is_empty() && notice.rotated_after_leave);
        assert_eq!(epochs(&alice), (epoch + 1, key_epoch + 1));
        assert_eq!(role_of(&alice, CAROL), MemberRole::View);
        assert_ne!(alice.export_vault_key(), mallory.export_vault_key());

        // What is added now is closed to Mallory, whoever hands them the file.
        alice.upsert(login("Printer")).unwrap();
        let file = bytes(&alice);
        assert!(check_key(&parse_file(&file).unwrap(), &mallory.lock().vk).is_err());
        assert!(err_is(open(&file, &t.mallory), "share.not_a_member"));

        // Everybody else follows, and no other manager changes the key again.
        for who in [&bob, &t.carol] {
            let copy = open(&base, who).unwrap();
            copy.merge_remote(file.clone()).unwrap();
            for v in [copy, open(&file, who).unwrap()] {
                assert_eq!(v.export_vault_key(), alice.export_vault_key());
                assert_eq!(epochs(&v), epochs(&alice));
                assert!(v.take_members_notice().is_none());
                assert_eq!(v.items().len(), 2);
            }
        }
    }
}

#[test]
fn the_key_changes_although_the_lost_change_cannot_be_applied_again() {
    for t in teams() {
        // Alice and Mallory, the only managers, both leave. Mallory's list wins, with a later key.
        let base = bytes(&t.vault);
        let alice = open(&base, &t.alice).unwrap();
        alice.leave_shared().unwrap();
        let mallory = open(&base, &t.mallory).unwrap();
        mallory.rotate_shared_key().unwrap();
        mallory.leave_shared().unwrap();
        let (epoch, key_epoch) = epochs(&mallory);
        alice.merge_remote(bytes(&mallory)).unwrap();
        let notice = alice.take_members_notice().unwrap();
        assert!(notice.reapplied.is_empty() && notice.rotated_after_leave);
        let leave = MemberChange::Remove {
            account: ALICE.into(),
        };
        assert_eq!(notice.dropped, [leave], "a vault keeps a manager");
        assert_eq!(epochs(&alice), (epoch + 1, key_epoch + 1));
        assert_ne!(alice.export_vault_key(), mallory.export_vault_key());
    }
}

/// Alice's home vault with her keyset.
pub(super) fn home_of(t: &Team) -> Arc<Vault> {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let home = Vault::create_with_kdf("demo master", "alice", kdf).unwrap();
    home.store_user_keyset(&t.alice).unwrap();
    home
}

pub(super) fn open_with_home(file: Vec<u8>, home: &Vault) -> Result<Arc<Vault>> {
    Vault::open_shared_with_home(file, home, ALICE, "alice")
}

#[test]
fn a_change_lost_to_a_leave_before_a_restart_comes_back_with_a_new_key() {
    for t in teams() {
        let base = bytes(&t.vault);
        let home = home_of(&t);
        let alice = open_with_home(base.clone(), &home).unwrap();
        alice.set_member_role(CAROL, MemberRole::View).unwrap();
        home.remember_trust_of(&alice).unwrap();
        // The app found Mallory's file in place of its own when it started again.
        let mallory = mallory_left(&t, &base);
        let alice = open_with_home(bytes(&mallory), &home).unwrap();
        bytes(&alice);
        let notice = alice.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::View)]);
        assert!(notice.rotated_after_leave);
        let (epoch, key_epoch) = epochs(&mallory);
        assert_eq!(epochs(&alice), (epoch + 1, key_epoch + 1));
    }
}

/// Somebody who is gone made Alice a manager: she is asked before anything happens, whatever changes
/// of hers wait.
#[test]
fn nothing_is_applied_again_or_rotated_before_the_user_said_yes() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let home = home_of(&t);
        let alice = open_with_home(base.clone(), &home).unwrap();
        alice.set_member_role(CAROL, MemberRole::View).unwrap();
        home.remember_trust_of(&alice).unwrap();
        // Mallory demotes Alice, then makes her a manager again and leaves, in one list.
        let mallory = open(&base, &t.mallory).unwrap();
        mallory.rotate_shared_key().unwrap();
        mallory.set_member_role(ALICE, MemberRole::View).unwrap();
        let file = relisted(&mallory, &t.mallory, |entries, _, _| {
            entries.retain(|e| e.account != MALLORY);
            let alice = entries.iter_mut().find(|e| e.account == ALICE).unwrap();
            alice.role = MemberRole::Manage.as_str().into();
        });
        let before = (epochs(&alice), alice.export_vault_key());
        let merged = alice.merge_remote(file.clone()).map(|_| ());
        assert!(err_is(merged, "share.handover_not_confirmed"));
        assert_eq!((epochs(&alice), alice.export_vault_key()), before);
        assert!(alice.take_members_notice().is_none());
        assert_eq!(alice.lock().shared.as_ref().unwrap().pending.len(), 1);
        let opened = open_with_home(file.clone(), &home);
        assert!(err_is(opened, "share.handover_not_confirmed"));

        // Bob managed it before. His device makes the new key without a question, and Alice, whom a
        // manager who is still there vouches for by now, follows with her change.
        let bob = open(&file, &bob).unwrap();
        assert!(bob.take_members_notice().unwrap().rotated_after_leave);
        alice.merge_remote(bytes(&bob)).unwrap();
        let notice = alice.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::View)]);
        assert!(!notice.rotated_after_leave, "Bob's device did that");
        assert_eq!(alice.export_vault_key(), bob.export_vault_key());
    }
}

/// What a released version made of a change it applied again after Mallory left: Alice's list on top
/// of Mallory's, with Mallory's key. The file, and Mallory's copy.
pub(super) fn kept_the_key(t: &Team, base: &[u8]) -> (Vec<u8>, Arc<Vault>) {
    let mallory = mallory_left(t, base);
    let carol = open(&bytes(&mallory), &t.carol).unwrap();
    let file = relisted(&carol, &t.alice, |entries, _, _| {
        let carol = entries.iter_mut().find(|e| e.account == CAROL).unwrap();
        carol.role = MemberRole::View.as_str().into();
    });
    (file, mallory)
}

#[test]
fn a_vault_that_kept_the_key_of_somebody_who_left_gets_a_new_one_once() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let (file, mallory) = kept_the_key(&t, &base);
        let left_key = mallory.export_vault_key();
        // Carol doesn't manage it: her device changes nothing.
        let carol = open(&file, &t.carol).unwrap();
        assert_eq!(carol.export_vault_key(), left_key);
        assert!(carol.take_members_notice().is_none());

        // Alice's device knows this list already; Bob's sees it for the first time, by an open and by
        // a merge. Each makes one new key.
        let home = home_of(&t);
        home.remember_trust_of(&carol).unwrap();
        let alice = open_with_home(file.clone(), &home).unwrap();
        bytes(&alice);
        let bob_v = open(&base, &bob).unwrap();
        bob_v.merge_remote(file.clone()).unwrap();
        let managers = [alice, bob_v, open(&file, &bob).unwrap()];
        for v in &managers {
            assert!(v.take_members_notice().unwrap().rotated_after_leave);
            let (epoch, key_epoch) = epochs(&carol);
            assert_eq!(epochs(v), (epoch + 1, key_epoch + 1));
            assert_ne!(v.export_vault_key(), left_key);
        }
        // They settle on one of the keys, and nobody makes another.
        for _ in 0..2 {
            for from in &managers {
                for to in &managers {
                    to.merge_remote(bytes(from)).unwrap();
                }
            }
        }
        let settled = managers[0].export_vault_key();
        let last = bytes(&managers[0]);
        let reopened = open(&last, &bob).unwrap();
        for v in managers.iter().chain([&reopened]) {
            assert_eq!(v.export_vault_key(), settled);
            assert_eq!(epochs(v), (epochs(&carol).0 + 1, epochs(&carol).1 + 1));
            assert!(v.take_members_notice().is_none());
        }
        // Alice's change of long ago, on top of it, needs no new key.
        let info = managers[0]
            .set_member_role(CAROL, MemberRole::Edit)
            .unwrap();
        assert_eq!(info.key_epoch, epochs(&reopened).1);
        carol.merge_remote(bytes(&managers[0])).unwrap();
        assert_eq!(carol.export_vault_key(), settled);
    }
}

/// The change that kept the key is still unconfirmed when the repair is made on the next start: it
/// isn't taken for confirmed by the list this very device puts on top.
#[test]
fn an_unconfirmed_change_survives_the_repair() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let (file, mallory) = kept_the_key(&t, &base);
        let home = home_of(&t);
        let change = vec![role(CAROL, MemberRole::View)];
        // Alice's device as the released version left it.
        let alice = open(&file, &t.carol).unwrap();
        {
            let mut inner = alice.lock();
            let shared = inner.shared.as_mut().unwrap();
            let digest = shared.path.last().unwrap().digest.clone();
            shared.pending.push((digest, change.clone()));
        }
        home.remember_trust_of(&alice).unwrap();
        let alice = open_with_home(file, &home).unwrap();
        bytes(&alice);
        assert!(alice.take_members_notice().unwrap().rotated_after_leave);
        assert_eq!(alice.lock().shared.as_ref().unwrap().pending.len(), 1);
        // Bob had only Mallory's list, and his next ones win.
        let bob = open(&bytes(&mallory), &bob).unwrap();
        bob.rotate_shared_key().unwrap();
        alice.merge_remote(bytes(&bob)).unwrap();
        let notice = alice.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, change);
        assert!(!notice.rotated_after_leave, "Bob's device did that");
        assert_eq!(role_of(&alice, CAROL), MemberRole::View);
    }
}

#[test]
fn a_new_key_is_made_only_for_somebody_who_left_with_the_current_one() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let opens_quietly = |file: &[u8], why: &str| {
            let v = open(file, &bob).unwrap();
            assert!(v.take_members_notice().is_none(), "{why}");
            assert_eq!(members_of(file), members_of(&bytes(&v)), "{why}");
        };

        // The key was changed since.
        let (file, _) = kept_the_key(&t, &base);
        let alice = open(&file, &t.alice).unwrap();
        alice.set_member_role(CAROL, MemberRole::Fill).unwrap();
        opens_quietly(&bytes(&alice), "changed since");

        // Mallory only stopped managing it. They may have the key.
        let mallory = open(&base, &t.mallory).unwrap();
        mallory.set_member_role(MALLORY, MemberRole::View).unwrap();
        opens_quietly(&bytes(&mallory), "still a member");

        // Mallory left and was added again, with the key they had.
        let (file, _) = kept_the_key(&t, &base);
        let carol = open(&file, &t.carol).unwrap();
        let entry = members_of(&base).entry(MALLORY).unwrap().clone();
        let (pq, key_epoch) = (members_of(&file).is_pq(), epochs(&carol).1);
        let back = relisted(&carol, &t.alice, |entries, id, key| {
            let mut entry = entry.clone();
            entry.role = MemberRole::Edit.as_str().into();
            entry.wrapped_key = Some(if pq {
                wrap_member_key_pq(&entry, id, key_epoch, key).unwrap()
            } else {
                let enc = key_bytes(&entry.enc_pub).unwrap();
                wrap_member_key_classic(&enc, id, MALLORY, key_epoch, key).unwrap()
            });
            entries.push(entry);
            entries.sort_by(|a, b| a.account.cmp(&b.account));
        });
        assert!(open(&back, &t.mallory).is_ok());
        opens_quietly(&back, "back again");
    }
}

/// The certificates before the current one aren't covered by its signature, only named by it. Somebody
/// who can write the file can't make up a leave with them.
#[test]
fn a_made_up_leave_in_the_file_changes_nothing() {
    for t in teams() {
        let bob = add_bob(&t);
        t.vault.rotate_shared_key().unwrap();
        t.vault.set_member_role(CAROL, MemberRole::View).unwrap();
        t.vault.set_member_role(CAROL, MemberRole::Edit).unwrap();
        let file = bytes(&t.vault);
        let seen = open(&file, &bob).unwrap();
        let trust = seen.share_trust().unwrap();
        // A leave from another vault of the same people, and this vault's own list under a stranger.
        let foreign = {
            let other = team();
            let left = mallory_left(&other, &bytes(&other.vault));
            serde_json::to_value(&members_of(&bytes(&left)).cert).unwrap()
        };
        for (i, foreign) in [None, Some(foreign)].into_iter().enumerate() {
            let mut json: Value = serde_json::from_slice(&file).unwrap();
            let chain = json["members"]["chain"].as_array_mut().unwrap();
            assert!(chain.len() > 2);
            match foreign {
                Some(cert) => chain[0] = cert,
                None => chain[0]["signed_by"] = "acc_nobody".into(),
            }
            let forged = serde_json::to_vec(&json).unwrap();
            // The device knows the current list, so what is behind it isn't checked again.
            let v = Vault::open_shared(&forged, &bob, Some(&trust), "bob").unwrap();
            assert!(v.take_members_notice().is_none(), "{i}");
            assert_eq!(epochs(&v), epochs(&seen), "{i}");
            seen.merge_remote(forged).unwrap();
            assert!(seen.take_members_notice().is_none(), "{i}");
        }
        assert!(waiting(&seen.shared_info().unwrap()).is_empty());
    }
}
