//! What a device finds to do about the members list when it opens a shared vault, and what the home
//! vault remembers of it: opening only marks it, everything written has it, and no list is remembered
//! that exists nowhere but in this process. Demo accounts only.

use super::kem_sig_tests::{
    by_a_test_build, bytes, err_is, keys, login, members_of, open, relisted, team, team_of,
    waiting, ALICE, CAROL, MALLORY,
};
use super::leave_tests::{
    add_bob, epochs, home_of, kept_the_key, mallory_left, open_with_home, role, role_of, teams, BOB,
};
use super::*;
use crate::share::keys::self_signature_message;
use std::sync::mpsc;
use std::time::Duration;

/// Runs `f` on another thread and fails if it isn't done in time: a vault's lock taken twice on one
/// thread, or two vaults' locks in opposite orders, waits forever. Everything that uses a vault goes in
/// `f`, what prepares it too.
fn in_time(what: &str, f: impl FnOnce() + Send + 'static) {
    // Long, for a PC that is busy or on battery.
    within(Duration::from_secs(300), what, f);
}

fn within(limit: Duration, what: &str, f: impl FnOnce() + Send + 'static) {
    let (done, wait) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        f();
        let _ = done.send(());
    });
    // A panic in `f` drops `done`, which ends the wait too.
    if wait.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
        panic!("{what} waits for a lock forever");
    }
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// The same user's home vault on another device.
fn synced(home: &Vault) -> Arc<Vault> {
    let key = home.export_vault_key();
    Vault::unlock_with_key(bytes(home), key, "phone".into()).unwrap()
}

fn remembered(home: &Vault, shared: &Vault) -> u64 {
    home.stored_share_trust(&shared.vault_id()).unwrap().epoch()
}

/// The server has the file with this fingerprint now.
fn uploaded(v: &Vault, fingerprint: &str) {
    v.set_sync_state(crate::vault::SyncState {
        url: "demo".into(),
        etag: None,
        fingerprint: fingerprint.into(),
        bytes: None,
    });
}

fn opens_with(file: &[u8], v: &Vault) -> bool {
    check_key(&parse_file(file).unwrap(), &v.lock().vk).is_ok()
}

#[test]
fn opening_and_closing_leaves_the_vault_open_for_every_device() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let (kept, _) = kept_the_key(&t, &base);
        for file in [bytes(&mallory_left(&t, &base)), kept] {
            let home = home_of(&t);
            open_with_home(base.clone(), &home).unwrap();
            let as_filed = open(&file, &t.carol).unwrap();
            for _ in 0..3 {
                for home in [&home, &synced(&home)] {
                    let v = open_with_home(file.clone(), home).unwrap();
                    // To be written, but the same as the file so far.
                    assert!(v.is_dirty() && v.sync_pending());
                    assert_eq!(epochs(&v), epochs(&as_filed));
                    assert_eq!(v.export_vault_key(), as_filed.export_vault_key());
                    assert!(v.take_members_notice().is_none());
                    assert_eq!(remembered(home, &v), epochs(&as_filed).0);
                }
            }

            // Another manager's device does it first. Alice's follows and has nothing left to do.
            let bobs = bytes(&open(&file, &bob).unwrap());
            let v = open_with_home(bobs.clone(), &synced(&home)).unwrap();
            assert!(!v.is_dirty() && v.take_members_notice().is_none());

            // Alice's own, once it is stored: every device of hers takes it, and none goes back.
            let v = open_with_home(file.clone(), &home).unwrap();
            let stored = bytes(&v);
            home.remember_trust_of(&v).unwrap();
            let phone = synced(&home);
            let again = open_with_home(stored, &phone).unwrap();
            assert!(!again.is_dirty() && again.take_members_notice().is_none());
            assert_eq!(epochs(&again), epochs(&v));
            assert_eq!(epochs(&v).1, epochs(&as_filed).1 + 1);
            for home in [&home, &phone] {
                let old = open_with_home(file.clone(), home);
                assert!(err_is(old, "share.members_rollback"));
            }
        }
    }
}

/// Every way a file leaves the vault.
#[test]
fn nothing_is_written_with_a_key_somebody_who_left_has() {
    in_time("a save", written_with_a_new_key);
}

fn written_with_a_new_key() {
    type Written = (Arc<Vault>, Vec<u8>);
    let ways: [fn(Arc<Vault>) -> Written; 4] = [
        |v| {
            let file = v.serialize().unwrap();
            (v, file)
        },
        |v| {
            let file = v.save_snapshot().unwrap().bytes;
            (v, file)
        },
        |v| {
            let file = v.snapshot().unwrap().0;
            (v, file)
        },
        |v| {
            assert!(v.pq_maintain(Vec::new()).unwrap());
            assert!(!v.pq_maintain(Vec::new()).unwrap(), "once");
            let file = v.serialize().unwrap();
            (v, file)
        },
    ];
    for t in teams() {
        let base = bytes(&t.vault);
        let mallory = mallory_left(&t, &base);
        let file = bytes(&mallory);
        for (i, write) in ways.iter().enumerate() {
            let home = home_of(&t);
            let v = open_with_home(file.clone(), &home).unwrap();
            // A sync sees that there is something to send, whatever the server has.
            assert!(v.remote_is_behind(&parse_file(&file).unwrap()));
            let fingerprint = v.lock().fingerprint();
            assert!(v.differs_from(&fingerprint));
            uploaded(&v, &fingerprint);
            assert!(v.sync_pending());
            v.upsert(login("Printer")).unwrap();
            let (v, written) = write(v);
            assert!(!opens_with(&written, &mallory), "{i}");
            assert!(v.take_members_notice().unwrap().rotated_after_leave);
            let (epoch, key_epoch) = epochs(&mallory);
            assert_eq!(epochs(&v), (epoch + 1, key_epoch + 1), "{i}: once");
            let fingerprint = v.lock().fingerprint();
            assert!(!v.differs_from(&fingerprint));
            // It opens again as it is, also when nothing about it was remembered.
            let again = open_with_home(written.clone(), &home).unwrap();
            assert!(!again.is_dirty(), "{i}");
            assert_eq!(again.items().len(), 2, "{i}");
            assert_eq!(bytes(&again).len(), written.len(), "{i}");
            assert_eq!(epochs(&again), epochs(&v), "{i}");
        }
    }
}

/// The change that is due is made in the middle of a call that has the vault's lock. No such call may
/// come back to the vault, or to the home vault, for it: the app would freeze on a save.
#[test]
fn no_call_waits_for_itself_while_a_change_is_due() {
    // Longer than each call has, so the message names the call where it can.
    within(Duration::from_secs(900), "a save", calls_with_a_change_due);
}

fn calls_with_a_change_due() {
    type Call = fn(&Arc<Vault>, &Arc<Vault>, &[u8]);
    let calls: [(&str, Call); 18] = [
        ("serialize", |v, _, _| drop(v.serialize().unwrap())),
        ("save_snapshot", |v, _, _| {
            let snapshot = v.save_snapshot().unwrap();
            v.mark_saved(snapshot.generation);
        }),
        ("snapshot", |v, _, _| {
            let (_, fingerprint) = v.snapshot().unwrap();
            uploaded(v, &fingerprint);
        }),
        ("sync_pending", |v, _, _| assert!(v.sync_pending())),
        ("differs_from", |v, _, _| assert!(v.differs_from("demo"))),
        ("remote_is_behind", |v, _, file| {
            assert!(v.remote_is_behind(&parse_file(file).unwrap()))
        }),
        ("merge_remote", |v, _, file| {
            v.merge_remote(file.to_vec()).unwrap();
        }),
        ("shared_info", |v, _, _| drop(v.shared_info().unwrap())),
        ("take_members_notice", |v, _, _| {
            v.take_members_notice();
        }),
        ("pq_status", |v, _, _| {
            v.pq_status(Vec::new()).unwrap();
        }),
        ("pq_maintain", |v, _, _| {
            assert!(v.pq_maintain(Vec::new()).unwrap())
        }),
        ("pq_upgrade_now", |v, _, _| {
            // Refused in a classic vault whose manager has no X-Wing key.
            let _ = v.pq_upgrade_now(Vec::new());
        }),
        ("rotate_shared_key", |v, _, _| {
            v.rotate_shared_key().unwrap();
        }),
        ("set_member_role", |v, _, _| {
            v.set_member_role(CAROL, MemberRole::View).unwrap();
        }),
        ("sync_group", |v, home, _| {
            assert!(v.sync_group("g", Vec::new(), home).unwrap().is_none())
        }),
        ("leave_shared", |v, _, _| {
            // Refused: Alice is the last manager.
            assert!(v.leave_shared().is_err());
        }),
        ("handover_create", |v, home, _| {
            // Refused: no Team here, or no choice.
            assert!(v.handover_create(keys(BOB).public_keys(), home).is_err());
        }),
        ("copy_item_to", |v, home, _| {
            let id = v.items()[0].id.clone();
            v.copy_item_to(&id, home).unwrap();
            home.copy_item_to(&home.items()[0].id, v).unwrap();
        }),
    ];
    for t in teams() {
        let file = bytes(&mallory_left(&t, &bytes(&t.vault)));
        for (what, call) in calls {
            let (home, file) = (home_of(&t), file.clone());
            in_time(what, move || {
                let v = open_with_home(file.clone(), &home).unwrap();
                assert!(v.lock().change_due());
                call(&v, &home, &file);
                home.remember_trust_of(&v).unwrap();
                bytes(&v);
                assert!(!v.lock().change_due());
                home.remember_trust_of(&v).unwrap();
            });
        }

        // The same vaults from two threads, as a save and a sync at the same time.
        let (home, file) = (home_of(&t), file.clone());
        in_time("a save during a sync", move || {
            let v = open_with_home(file.clone(), &home).unwrap();
            let (v, home, file) = (&v, &home, &file);
            std::thread::scope(|s| {
                s.spawn(move || {
                    for _ in 0..20 {
                        v.save_snapshot().unwrap();
                        home.remember_trust_of(v).unwrap();
                        home.serialize().unwrap();
                    }
                });
                s.spawn(move || {
                    for _ in 0..20 {
                        v.merge_remote(file.clone()).unwrap();
                        home.remember_trust_of(v).unwrap();
                        open_with_home(v.serialize().unwrap(), home).unwrap();
                    }
                });
            });
        });
    }
}

#[test]
fn two_managers_who_both_opened_it_settle_on_one_key() {
    for t in teams() {
        let bob = add_bob(&t);
        let bobs_home =
            Vault::create_with_kdf("demo master", "bob", home_of(&t).lock().kdf.clone());
        let bobs_home = bobs_home.unwrap();
        bobs_home.store_user_keyset(&bob).unwrap();
        let base = bytes(&t.vault);
        let file = bytes(&mallory_left(&t, &base));
        let alices_home = home_of(&t);
        let alice = open_with_home(file.clone(), &alices_home).unwrap();
        let bob = Vault::open_shared_with_home(file, &bobs_home, BOB, "bob").unwrap();
        for _ in 0..2 {
            alice.merge_remote(bytes(&bob)).unwrap();
            bob.merge_remote(bytes(&alice)).unwrap();
        }
        assert_eq!(alice.export_vault_key(), bob.export_vault_key());
        assert_eq!(epochs(&alice), epochs(&bob));
        let last = bytes(&alice);
        for (v, home, who) in [(&alice, &alices_home, ALICE), (&bob, &bobs_home, BOB)] {
            home.remember_trust_of(v).unwrap();
            let again = Vault::open_shared_with_home(last.clone(), home, who, "again").unwrap();
            assert!(!again.is_dirty());
        }
    }
}

/// A list is remembered from the moment it is stored somewhere, whichever way, and not before.
#[test]
fn only_a_stored_list_is_remembered() {
    let ways: [fn(&Vault); 4] = [
        |v| {
            v.serialize().unwrap();
        },
        |v| {
            let snapshot = v.save_snapshot().unwrap();
            v.mark_saved(snapshot.generation);
        },
        |v| {
            let (_, fingerprint) = v.snapshot().unwrap();
            uploaded(v, &fingerprint);
        },
        |v| {
            // Another copy that has it.
            let file = v.snapshot().unwrap().0;
            v.merge_remote(file).unwrap();
        },
    ];
    for t in teams() {
        for (i, store) in ways.iter().enumerate() {
            let base = bytes(&t.vault);
            let home = home_of(&t);
            let v = open_with_home(base.clone(), &home).unwrap();
            let epoch = epochs(&v).0;
            for change in 1..=2 {
                v.rotate_shared_key().unwrap();
                home.remember_trust_of(&v).unwrap();
                assert_eq!(remembered(&home, &v), epoch + change - 1, "{i}");
                // Made for storing, but that isn't done yet.
                v.save_snapshot().unwrap();
                v.snapshot().unwrap();
                v.mark_saved(u64::MAX);
                uploaded(&v, "what another device uploaded");
                home.remember_trust_of(&v).unwrap();
                assert_eq!(remembered(&home, &v), epoch + change - 1, "{i}");
                store(&v);
                home.remember_trust_of(&v).unwrap();
                assert_eq!(remembered(&home, &v), epoch + change, "{i}");
            }
        }

        // What was stored counts, not what changed while it was being stored.
        let home = home_of(&t);
        let v = open_with_home(bytes(&t.vault), &home).unwrap();
        let epoch = epochs(&v).0;
        v.rotate_shared_key().unwrap();
        let snapshot = v.save_snapshot().unwrap();
        v.rotate_shared_key().unwrap();
        v.mark_saved(snapshot.generation);
        home.remember_trust_of(&v).unwrap();
        assert_eq!(
            (epochs(&v).0, remembered(&home, &v)),
            (epoch + 2, epoch + 1)
        );
        assert!(open_with_home(snapshot.bytes, &synced(&home)).is_ok());

        // A slow write that ends after a later one doesn't take it back.
        let slow = v.save_snapshot().unwrap();
        v.rotate_shared_key().unwrap();
        bytes(&v);
        v.mark_saved(slow.generation);
        assert_eq!(v.share_trust().unwrap().epoch(), epochs(&v).0);
    }
}

/// A member change whose list was never stored isn't lost, and doesn't lock anybody out either.
#[test]
fn a_change_that_was_never_stored_comes_back_until_it_is() {
    for t in teams() {
        let base = bytes(&t.vault);
        let home = home_of(&t);
        let v = open_with_home(base.clone(), &home).unwrap();
        v.set_member_role(CAROL, MemberRole::View).unwrap();
        home.remember_trust_of(&v).unwrap();
        for _ in 0..3 {
            // The app ends before it could store the vault, again and again.
            let v = open_with_home(base.clone(), &home).unwrap();
            assert!(v.is_dirty());
            assert_eq!(role_of(&v, CAROL), MemberRole::Edit);
            home.remember_trust_of(&v).unwrap();
        }
        let v = open_with_home(base.clone(), &home).unwrap();
        let file = bytes(&v);
        assert_eq!(role_of(&v, CAROL), MemberRole::View);
        let notice = v.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::View)]);
        home.remember_trust_of(&v).unwrap();
        // The list that has it is stored now, but nobody else confirmed it: it may still lose.
        let again = open_with_home(file, &home).unwrap();
        assert!(!again.is_dirty());
        assert_eq!(again.lock().shared.as_ref().unwrap().pending.len(), 1);

        // The user asks for the same while it is still due.
        let home = home_of(&t);
        let v = open_with_home(base.clone(), &home).unwrap();
        v.remove_member(CAROL).unwrap();
        home.remember_trust_of(&v).unwrap();
        let v = open_with_home(base, &home).unwrap();
        let info = v.remove_member(CAROL).unwrap();
        assert!(info.members.iter().all(|m| m.account != CAROL));
        assert_eq!(info.key_epoch, 2, "removed once");
    }
}

/// Two changes: the first one's list was stored, the second's wasn't. Both stay unconfirmed: if
/// somebody else builds on the first, that one is confirmed and the second is made again; if a
/// concurrent list wins, both are.
#[test]
fn a_change_that_was_never_stored_outlives_the_one_before_it() {
    for t in teams() {
        let bob = add_bob(&t);
        let home = home_of(&t);
        let base = bytes(&t.vault);
        let v = open_with_home(base.clone(), &home).unwrap();
        v.set_member_role(MALLORY, MemberRole::Edit).unwrap();
        let first = bytes(&v);
        v.set_member_role(CAROL, MemberRole::View).unwrap();
        home.remember_trust_of(&v).unwrap();
        let v = open_with_home(first.clone(), &home).unwrap();
        assert!(v.lock().change_due());
        home.remember_trust_of(&v).unwrap();

        let second = role(CAROL, MemberRole::View);
        let both = vec![role(MALLORY, MemberRole::Edit), second.clone()];
        for (file, again) in [(&first, vec![second]), (&base, both)] {
            let bob = open(file, &bob).unwrap();
            bob.rotate_shared_key().unwrap();
            let v = open_with_home(bytes(&bob), &synced(&home)).unwrap();
            bytes(&v);
            assert_eq!(role_of(&v, MALLORY), MemberRole::Edit);
            assert_eq!(role_of(&v, CAROL), MemberRole::View);
            let mut reapplied = v.take_members_notice().unwrap().reapplied;
            // The one that was due already comes first.
            reapplied.sort_by_key(|c| *c == role(CAROL, MemberRole::View));
            assert_eq!(reapplied, again);
        }
    }
}

#[test]
fn a_vault_taken_over_is_remembered_once_it_is_stored() {
    for t in teams() {
        let home = home_of(&t);
        home.store_user_keyset(&t.carol).unwrap();
        let file = relisted(&t.vault, &t.mallory, |entries, _, _| {
            entries.retain(|e| e.account != MALLORY && e.account != ALICE);
            entries[0].role = MemberRole::Manage.as_str().into();
        });
        let asked = home.takeover_preview(file.clone(), CAROL, None).unwrap();
        let take = || Vault::open_takeover(file.clone(), &home, CAROL, "pc", &asked.confirm);
        // The first try is lost.
        let v = take().unwrap();
        home.remember_trust_of(&v).unwrap();
        assert_eq!(remembered(&home, &v), epochs(&v).0 - 1);
        let v = take().unwrap();
        let stored = bytes(&v);
        home.remember_trust_of(&v).unwrap();
        assert_eq!(remembered(&home, &v), epochs(&v).0);
        assert!(Vault::open_shared_with_home(stored, &synced(&home), CAROL, "phone").is_ok());
    }
}

/// The home vault as earlier builds could leave it: it remembers a new key's list that nobody stored.
/// Nothing in it says so, or what the list was, and it looks just like a server that serves an old
/// file, so the check stays. The way out is the one for every list a device can't check.
#[test]
fn a_remembered_list_nobody_has_is_still_a_rollback() {
    for t in teams() {
        let bob = add_bob(&t);
        let base = bytes(&t.vault);
        let file = bytes(&mallory_left(&t, &base));
        let home = home_of(&t);
        let lost = open_with_home(file.clone(), &home).unwrap();
        bytes(&lost);
        home.remember_trust_of(&lost).unwrap();
        let (home, phone) = (synced(&home), synced(&home));
        for home in [&home, &phone] {
            let opened = open_with_home(file.clone(), home);
            assert!(err_is(opened, "share.members_rollback"));
        }
        // It ends by itself with the next lists of another manager.
        let bob = open(&file, &bob).unwrap();
        bob.set_member_role(CAROL, MemberRole::View).unwrap();
        assert!(open_with_home(bytes(&bob), &home).is_ok());
        // Or after the user confirmed the list with somebody.
        phone.forget_share_trust(&lost.vault_id()).unwrap();
        let v = open_with_home(file, &phone).unwrap();
        let stored = bytes(&v);
        phone.remember_trust_of(&v).unwrap();
        assert!(open_with_home(stored, &phone).is_ok());
    }
}

#[test]
fn a_key_that_could_not_be_changed_is_reported_and_tried_again() {
    for t in teams() {
        let mallory = mallory_left(&t, &bytes(&t.vault));
        let v = open_with_home(bytes(&mallory), &home_of(&t)).unwrap();
        // Keys that can't sign for Alice.
        let own = std::mem::replace(&mut v.lock().shared.as_mut().unwrap().keyset, keys(ALICE));
        v.upsert(login("Printer")).unwrap();
        assert!(!v.pq_maintain(Vec::new()).unwrap());
        assert!(v.serialize().is_ok(), "what the user added isn't lost");
        let notice = v.take_members_notice().unwrap();
        assert!(notice.key_change_failed && !notice.rotated_after_leave);
        assert!(v.sync_pending(), "still to be done");

        v.serialize().unwrap();
        v.lock().shared.as_mut().unwrap().keyset = own;
        assert!(!opens_with(&v.serialize().unwrap(), &mallory));
        let notice = v.take_members_notice().unwrap();
        assert!(notice.rotated_after_leave && !notice.key_change_failed);
    }
}

/// Mallory lists a key for Carol that nothing can be wrapped for, and leaves: that would keep the
/// others on the key Mallory has.
#[test]
fn an_unusable_key_of_one_member_does_not_keep_the_old_key() {
    let [_, t] = teams();
    let bob = add_bob(&t);
    let file = relisted(&t.vault, &t.mallory, |entries, _, _| {
        entries.retain(|e| e.account != MALLORY);
        let carol = entries.iter_mut().find(|e| e.account == CAROL).unwrap();
        carol.enc_pub = b64_encode(&[0; 32]);
    });
    let alice = open_with_home(file, &home_of(&t)).unwrap();
    assert_eq!(waiting(&alice.shared_info().unwrap()), [CAROL]);
    let changed = bytes(&alice);
    assert!(alice.take_members_notice().unwrap().rotated_after_leave);
    assert!(!opens_with(&changed, &t.vault));
    let info = alice.shared_info().unwrap();
    assert_eq!(waiting(&info), [CAROL]);
    assert!(info.members.iter().all(|m| !m.unsigned_key));
    let bob = open(&changed, &bob).unwrap();
    assert_eq!(bob.export_vault_key(), alice.export_vault_key());
    // Her own keys again.
    let keys_of = |keys| vec![MemberChange::ReplaceKeys { keys }];
    let info = bob
        .change_members_unchecked(keys_of(t.carol.public_keys()))
        .unwrap();
    assert!(waiting(&info).is_empty());
    assert!(open(&bytes(&bob), &t.carol).is_ok());

    // A manager is told when they add such a key themselves.
    let mut useless = t.carol.public_keys();
    useless.enc_pub = b64_encode(&[0; 32]);
    let sig_pub = key_bytes(&useless.sig_pub).unwrap();
    let message = self_signature_message(CAROL, &[0; 32], &sig_pub, useless.created_at);
    useless.sig = t.carol.sign(&message);
    assert!(useless.verify().is_ok());
    let before = members_of(&bytes(&bob));
    assert!(bob.change_members_unchecked(keys_of(useless)).is_err());
    assert_eq!(members_of(&bytes(&bob)), before);
}

/// With the published keys at hand, the new key and the signed keys come in one list, and nobody is
/// left out for a moment.
#[test]
fn the_new_key_takes_the_published_keys_along() {
    let t = team();
    let unsigned = by_a_test_build(&t.vault, &t.alice);
    let mallory = open(&unsigned, &t.mallory).unwrap();
    let file = relisted(&mallory, &t.mallory, |entries, _, _| {
        entries.retain(|e| e.account != MALLORY);
        for e in entries {
            e.kem_sig = None;
        }
    });
    let alice = open_with_home(file, &home_of(&t)).unwrap();
    let before = epochs(&alice);
    assert!(alice.pq_maintain(vec![t.carol.public_keys()]).unwrap());
    assert_eq!(epochs(&alice), (before.0 + 1, before.1 + 1));
    let notice = alice.take_members_notice().unwrap();
    assert!(notice.rotated_after_leave && notice.lost_access.is_empty());
    assert!(waiting(&alice.shared_info().unwrap()).is_empty());
    assert!(open(&bytes(&alice), &t.carol).is_ok());
}

/// The same when the vault becomes quantum-resistant with it.
#[test]
fn the_new_key_and_the_upgrade_come_in_one_list() {
    let (alice, carol) = (keys(ALICE), keys(CAROL));
    let mut t = team_of([
        alice.without_kem_seeds(),
        keys(MALLORY).without_kem_seeds(),
        carol.without_kem_seeds(),
    ]);
    let file = bytes(&mallory_left(&t, &bytes(&t.vault)));
    // Everybody who is left has updated Passyble since.
    t.alice = alice;
    let alice = open_with_home(file, &home_of(&t)).unwrap();
    assert!(!alice.shared_info().unwrap().quantum_resistant);
    let before = epochs(&alice);
    assert!(alice.pq_maintain(vec![carol.public_keys()]).unwrap());
    let info = alice.shared_info().unwrap();
    assert!(info.quantum_resistant && waiting(&info).is_empty());
    assert_eq!(epochs(&alice), (before.0 + 1, before.1 + 1));
    assert!(alice.take_members_notice().unwrap().rotated_after_leave);
    assert!(open(&bytes(&alice), &carol).is_ok());
}
