//! The server takes a changed members list only from those who manage the vault there. A device whose
//! account no longer does makes none, and one that already has gives it up for the server's, but only if
//! that one no longer has the account as a manager. Demo accounts only.

use super::kem_sig_tests::{
    bytes, err_is, keys, login, members_of, open, relisted, sent, team_of, waiting, Team, ALICE,
    CAROL, MALLORY,
};
use super::leave_tests::{
    add_bob, epochs, home_of, mallory_left, open_with_home, role, role_of, teams, BOB,
};
use super::*;

const REFUSED: &str = "server.members_manager_only";
const NOT_ALLOWED: &str = "share.members_not_allowed";

fn remove(account: &str) -> MemberChange {
    MemberChange::Remove {
        account: account.into(),
    }
}

fn has(v: &Vault, account: &str) -> bool {
    let info = v.shared_info().unwrap();
    info.members.iter().any(|m| m.account == account)
}

fn titles(v: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    titles.sort();
    titles
}

/// Whether the server takes `new` over `stored` from somebody who doesn't manage the vault.
fn server_takes(stored: &[u8], new: &[u8]) -> bool {
    let list = |file: &[u8]| {
        let mut file: serde_json::Value = serde_json::from_slice(file).unwrap();
        ["version", "genesis", "members"].map(|k| file[k].take().to_string())
    };
    list(stored) == list(new)
}

/// The members list `v` has, and no other.
fn has_list_of(v: &Vault, file: &[u8]) -> bool {
    v.lock().shared.as_ref().unwrap().members == members_of(file)
}

/// The user is Alice, on her PC. Bob manages the vault too, and what he sends is on the server.
struct Scene {
    t: Team,
    bob_keys: UserKeyset,
    base: Vec<u8>,
    home: Arc<Vault>,
    alice: Arc<Vault>,
    bob: Arc<Vault>,
}

fn scene(t: Team) -> Scene {
    let bob_keys = add_bob(&t);
    let base = sent(&t.vault);
    let home = home_of(&t);
    Scene {
        alice: open_with_home(base.clone(), &home).unwrap(),
        bob: open(&base, &bob_keys).unwrap(),
        t,
        bob_keys,
        base,
        home,
    }
}

impl Scene {
    /// Bob makes Alice an editor and adds an item.
    fn demoted(&self) -> Vec<u8> {
        self.bob.set_member_role(ALICE, MemberRole::Edit).unwrap();
        self.bob.upsert(login("From Bob")).unwrap();
        sent(&self.bob)
    }

    /// The same right after the first list, whatever Bob has done since.
    fn demoted_at_first(&self) -> Vec<u8> {
        let bob = open(&self.base, &self.bob_keys).unwrap();
        bob.set_member_role(ALICE, MemberRole::Edit).unwrap();
        sent(&bob)
    }

    /// Alice removes Carol, which the server never gets, and has edits before and after it.
    fn removes_carol(&self) {
        self.alice.upsert(login("Before")).unwrap();
        self.alice.remove_member(CAROL).unwrap();
        self.alice.upsert(login("After")).unwrap();
    }

    /// `alice` has gone back to the list in `server`, everybody in it reads all of `expected` in what she
    /// uploads now, and the server takes that.
    fn went_back(&self, alice: &Vault, server: &[u8], expected: &[&str]) {
        assert!(has_list_of(alice, server));
        assert_eq!(titles(alice), expected);
        let file = sent(alice);
        assert!(server_takes(server, &file));
        for who in [&self.t.carol, &self.bob_keys, &self.t.mallory] {
            assert_eq!(titles(&open(&file, who).unwrap()), expected);
        }
        self.bob.merge_remote(file).unwrap();
        assert_eq!(titles(&self.bob), expected);
    }
}

/// Alice removes Carol while Bob makes Alice an editor. The server refuses her list, so nobody would ever
/// see her edits.
#[test]
fn a_former_managers_device_goes_back_to_the_servers_list() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        s.home.remember_trust_of(&s.alice).unwrap();
        let server = s.demoted();
        // Nobody has said yet that the server won't have it.
        s.alice.merge_remote(server.clone()).unwrap();
        assert!(!has(&s.alice, CAROL) && !s.alice.looks_again());
        assert!(!server_takes(&server, &s.alice.snapshot().unwrap().0));

        s.alice.set_members_allowed(false);
        assert!(s.alice.looks_again() && s.alice.has_refused_list());
        assert!(err_is(s.alice.upload_copy(), REFUSED));
        bytes(&s.alice);
        s.alice.merge_remote(server.clone()).unwrap();
        assert!(!s.alice.looks_again() && !s.alice.has_refused_list());
        assert_eq!(role_of(&s.alice, ALICE), MemberRole::Edit);
        assert_eq!(s.alice.export_vault_key(), s.bob.export_vault_key());
        // She reads that Carol still has the vault.
        let notice = s.alice.take_members_notice().unwrap();
        assert_eq!(notice.dropped, [remove(CAROL)]);
        assert!(notice.reapplied.is_empty() && !notice.key_change_failed);
        let all = ["After", "Before", "From Bob", "Router"];
        s.went_back(&s.alice, &server, &all);

        // Her next edits get there, and so do Bob's.
        s.alice.upsert(login("Later")).unwrap();
        s.bob.merge_remote(sent(&s.alice)).unwrap();
        assert!(titles(&s.bob).contains(&"Later".to_string()));
        s.bob.upsert(login("Bob again")).unwrap();
        s.alice.merge_remote(sent(&s.bob)).unwrap();
        assert!(titles(&s.alice).contains(&"Bob again".to_string()));

        // After a restart nothing of it is left to do or to say.
        s.home.remember_trust_of(&s.alice).unwrap();
        assert_eq!(
            s.home.stored_share_trust(&s.alice.vault_id()),
            s.bob.share_trust()
        );
        let again = open_with_home(bytes(&s.alice), &s.home).unwrap();
        assert!(has(&again, CAROL) && !again.lock().change_waits());
        assert!(again.take_members_notice().is_none());
        assert_eq!(titles(&again), titles(&s.alice));
    }
}

/// The app is closed between the refusal and the next download, with or without the home vault stored.
#[test]
fn a_restart_in_between_changes_nothing() {
    for (i, t) in teams().into_iter().chain(teams()).enumerate() {
        let s = scene(t);
        s.removes_carol();
        let server = s.demoted();
        if i < 2 {
            s.home.remember_trust_of(&s.alice).unwrap();
        }
        let alice = open_with_home(bytes(&s.alice), &s.home).unwrap();
        alice.set_members_allowed(false);
        assert!(alice.looks_again() && !has(&alice, CAROL));
        alice.merge_remote(server.clone()).unwrap();
        assert_eq!(
            alice.take_members_notice().unwrap().dropped,
            [remove(CAROL)]
        );
        s.went_back(&alice, &server, &["After", "Before", "From Bob", "Router"]);
        // Closed before anything of that was stored: the same again.
        let alice = open_with_home(bytes(&s.alice), &s.home).unwrap();
        alice.set_members_allowed(false);
        alice.merge_remote(server.clone()).unwrap();
        assert!(has_list_of(&alice, &server));
        assert_eq!(
            alice.take_members_notice().unwrap().dropped,
            [remove(CAROL)]
        );
    }
}

/// A server could say anything. As long as a manager's list has Alice as a manager, she gives up nothing,
/// and nothing she adds is written with a key Carol has.
#[test]
fn a_list_with_the_account_as_manager_changes_nothing() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        s.alice.set_members_allowed(false);
        let own = epochs(&s.alice);
        let key = s.alice.export_vault_key();
        s.bob.set_member_role(MALLORY, MemberRole::View).unwrap();
        for server in [s.base.clone(), sent(&s.bob)] {
            s.alice.merge_remote(server).unwrap();
            assert_eq!(
                (epochs(&s.alice), s.alice.export_vault_key()),
                (own, key.clone())
            );
            assert!(!has(&s.alice, CAROL) && s.alice.has_refused_list());
            // Once is enough until there is another list.
            assert!(!s.alice.looks_again());
            assert!(err_is(s.alice.upload_copy(), REFUSED));
            assert!(s.alice.take_members_notice().is_none());
        }
        assert_eq!(titles(&s.alice), ["After", "Before", "Router"]);
        assert!(err_is(
            s.alice.set_member_role(MALLORY, MemberRole::Fill),
            NOT_ALLOWED
        ));

        // The next manager's list settles it.
        let own = bytes(&s.alice);
        let server = s.demoted();
        s.alice.merge_remote(server.clone()).unwrap();
        assert_eq!(
            s.alice.take_members_notice().unwrap().dropped,
            [remove(CAROL)]
        );
        s.went_back(
            &s.alice,
            &server,
            &["After", "Before", "From Bob", "Router"],
        );

        // Or she manages the vault again, and her list goes up as it is.
        let alice = open_with_home(own, &home_of(&s.t)).unwrap();
        alice.set_members_allowed(false);
        assert!(alice.has_refused_list());
        alice.set_members_allowed(true);
        assert!(!alice.has_refused_list() && !alice.looks_again());
        alice.merge_remote(s.base.clone()).unwrap();
        assert!(!has(&open(&sent(&alice), &s.bob_keys).unwrap(), CAROL));
    }
}

/// The server has had Alice's list, and is behind it now (restored from a backup).
#[test]
fn a_list_the_server_had_is_never_given_up() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        let server = s.demoted();
        // Her PC stops between the two writes: the home vault knows of the upload, her file doesn't.
        let before = bytes(&s.alice);
        sent(&s.alice);
        s.home.remember_trust_of(&s.alice).unwrap();
        let restarted = open_with_home(before.clone(), &s.home).unwrap();
        let control = open_with_home(before, &home_of(&s.t)).unwrap();
        for v in [&s.alice, &restarted, &control] {
            v.set_members_allowed(false);
            v.merge_remote(server.clone()).unwrap();
        }
        for v in [&s.alice, &restarted] {
            assert!(!has(v, CAROL) && !v.has_refused_list());
            assert!(v.take_members_notice().is_none());
            assert_eq!(titles(v), ["After", "Before", "Router"]);
        }
        // Without that record nothing says so.
        assert!(has_list_of(&control, &server));
    }
}

/// Alice's phone uploaded a list that her PC knows only from the synced record. The server is behind that
/// one now, so its list doesn't count on the PC either.
#[test]
fn a_list_from_another_device_counts_as_had_by_the_server() {
    for t in teams() {
        let s = scene(t);
        let base = s.base.clone();
        let phone = Vault::open_shared_with_home(base, &s.home, ALICE, "phone").unwrap();
        let server = s.demoted();
        phone.rotate_shared_key().unwrap();
        s.alice.remove_member(CAROL).unwrap();
        s.alice.remove_member(MALLORY).unwrap();
        let own = bytes(&s.alice);
        sent(&phone);
        s.home.remember_trust_of(&phone).unwrap();
        let known = phone.share_trust();

        let alice = open_with_home(own.clone(), &s.home).unwrap();
        assert_eq!(alice.share_trust(), known);
        alice.set_members_allowed(false);
        alice.merge_remote(server.clone()).unwrap();
        assert!(!has(&alice, CAROL) && !has(&alice, MALLORY) && alice.has_refused_list());
        assert!(alice.take_members_notice().is_none());
        assert_eq!(s.home.stored_share_trust(&alice.vault_id()), known);
        // A manager's list after the phone's does.
        s.bob.merge_remote(sent(&phone)).unwrap();
        s.bob.set_member_role(ALICE, MemberRole::Edit).unwrap();
        let server = sent(&s.bob);
        alice.merge_remote(server.clone()).unwrap();
        assert!(has_list_of(&alice, &server));
        assert_eq!(
            alice.take_members_notice().unwrap().dropped,
            [remove(CAROL), remove(MALLORY)]
        );
        // Without the record the older one would have.
        let alice = open_with_home(own, &home_of(&s.t)).unwrap();
        alice.set_members_allowed(false);
        alice.merge_remote(s.demoted_at_first()).unwrap();
        assert!(has(&alice, CAROL));
    }
}

/// Of three lists the server never had, the one in the middle is somebody else's: all three stay.
#[test]
fn a_list_somebody_else_signed_is_not_given_up() {
    for t in teams() {
        for others in [true, false] {
            let s = scene(team_like(&t));
            let server = s.demoted();
            let known = s.alice.lock().shared.as_ref().unwrap().path.clone();
            let v = &s.alice;
            v.remove_member(CAROL).unwrap();
            if others {
                let mallory = open(&bytes(v), &s.t.mallory).unwrap();
                mallory.set_member_role(BOB, MemberRole::View).unwrap();
                v.merge_remote(bytes(&mallory)).unwrap();
                let id = v.vault_id();
                let mut inner = v.lock();
                inner.shared.as_mut().unwrap().only_published(&id, known);
            } else {
                v.set_member_role(BOB, MemberRole::View).unwrap();
            }
            v.set_member_role(MALLORY, MemberRole::Edit).unwrap();
            v.upsert(login("Mine")).unwrap();
            let own = bytes(v);
            v.set_members_allowed(false);
            v.merge_remote(server.clone()).unwrap();
            if others {
                assert!(has_list_of(v, &own) && v.has_refused_list());
                assert!(v.take_members_notice().is_none());
                assert_eq!(titles(v), ["Mine", "Router"]);
            } else {
                assert!(has_list_of(v, &server));
                assert_eq!(v.take_members_notice().unwrap().dropped.len(), 3);
                assert_eq!(titles(v), ["From Bob", "Mine", "Router"]);
            }
        }
    }
}

/// A new team, quantum-resistant or not as `t`.
fn team_like(t: &Team) -> Team {
    let [pq, classic] = teams();
    if t.vault.shared_info().unwrap().quantum_resistant {
        pq
    } else {
        classic
    }
}

/// Vaults in which Alice's app has something to do: the file, and the published keys it is given.
fn with_something_due() -> Vec<(Team, UserKeyset, Vec<u8>, Vec<PublicKeys>)> {
    let mut all = Vec::new();
    // Mallory left with the key.
    for t in teams() {
        let bob = add_bob(&t);
        let file = bytes(&mallory_left(&t, &sent(&t.vault)));
        all.push((t, bob, file, Vec::new()));
    }
    // Everybody has published X-Wing keys, or Carol is the last one to.
    for carol_waits in [false, true] {
        let new = [ALICE, MALLORY, CAROL].map(keys);
        let mut t = team_of(new.clone().map(|k| k.without_kem_seeds()));
        let bob = add_bob(&t);
        [t.alice, t.mallory, t.carol] = new;
        let mut file = sent(&t.vault);
        let others = [&t.mallory, &t.carol, &bob];
        let directory = others.map(|k| k.public_keys()).to_vec();
        if carol_waits {
            let v = open(&file, &t.alice).unwrap();
            let mut some = directory.clone();
            some.retain(|k| k.account != CAROL);
            assert_eq!(waiting(&v.pq_upgrade_now(some).unwrap()), [CAROL]);
            file = sent(&v);
        }
        all.push((t, bob, file, directory));
    }
    all
}

/// The account service has made Alice an editor, but no manager has signed that yet. Her app does nothing
/// by itself that the server would refuse, and everything is still due afterwards. If somebody who left has
/// the key, her edits wait for Bob's.
#[test]
fn nothing_is_made_that_the_server_would_refuse() {
    for (t, _, file, directory) in with_something_due() {
        let home = home_of(&t);
        let v = open_with_home(file.clone(), &home).unwrap();
        v.set_members_allowed(false);
        let before = v.shared_info().unwrap();
        v.upsert(login("Printer")).unwrap();
        for _ in 0..2 {
            bytes(&v);
            assert!(!v.pq_maintain(directory.clone()).unwrap());
            let status = v.pq_status(directory.clone()).unwrap();
            assert!(!status.can_grant && !status.can_upgrade);
            // Whatever the app says about uploads.
            v.set_upload_allowed(false);
            v.set_upload_allowed(true);
            assert!(!v.lock().change_due());
            if before.key_change_due {
                assert!(err_is(v.upload_copy(), REFUSED));
            } else {
                assert!(server_takes(&file, &sent(&v)));
            }
            v.merge_remote(file.clone()).unwrap();
            home.remember_trust_of(&v).unwrap();
        }
        assert!(err_is(v.rotate_shared_key(), NOT_ALLOWED));
        assert!(err_is(v.remove_member(CAROL), NOT_ALLOWED));
        assert!(err_is(v.leave_shared(), NOT_ALLOWED));
        if !before.quantum_resistant {
            assert!(err_is(v.pq_upgrade_now(directory.clone()), NOT_ALLOWED));
        }
        assert_eq!(v.shared_info().unwrap(), before);
        assert!(v.take_members_notice().is_none());
        assert_eq!(v.sync_pending(), before.key_change_due);

        // A manager on the server again.
        v.set_members_allowed(true);
        assert_eq!(v.lock().change_due(), before.key_change_due);
        assert_eq!(v.sync_pending(), before.key_change_due);
        assert!(v.pq_maintain(directory).unwrap());
        let info = v.shared_info().unwrap();
        assert!(!info.key_change_due && waiting(&info).is_empty());
    }
}

/// The same with an app that didn't know: the list it made by itself gives way too.
#[test]
fn a_list_made_by_the_app_itself_gives_way() {
    for (t, bob, file, directory) in with_something_due() {
        let left = open_with_home(file.clone(), &home_of(&t)).unwrap();
        left.set_upload_allowed(false);
        let due = left.shared_info().unwrap().key_change_due;
        let server = relisted(&left, &bob, |entries, _, _| {
            let alice = entries.iter_mut().find(|e| e.account == ALICE).unwrap();
            alice.role = MemberRole::Edit.as_str().into();
        });
        for told in [false, true] {
            let v = open_with_home(file.clone(), &home_of(&t)).unwrap();
            assert!(v.pq_maintain(directory.clone()).unwrap());
            v.upsert(login("Mine")).unwrap();
            if told {
                let notice = v.take_members_notice().unwrap_or_default();
                assert_eq!(notice.rotated_after_leave, due);
            }
            let v = if told {
                open_with_home(bytes(&v), &home_of(&t)).unwrap()
            } else {
                v
            };
            v.set_members_allowed(false);
            v.merge_remote(server.clone()).unwrap();
            assert!(has_list_of(&v, &server));
            assert_eq!(titles(&v), ["Mine", "Router"]);
            assert!(server_takes(&server, &sent(&v)));
            assert_eq!(titles(&open(&sent(&v), &bob).unwrap()), ["Mine", "Router"]);
            // The key the one who left has is in use again: the user reads that, and nothing else.
            let expected = MembersNotice {
                key_change_failed: due,
                ..Default::default()
            };
            assert_eq!(v.take_members_notice().unwrap_or_default(), expected);
        }
    }
}

/// A change of Alice's that lost to another manager's list waits for the server to take it.
#[test]
fn a_lost_change_waits_or_is_dropped() {
    for t in teams() {
        let s = scene(t);
        s.alice.set_member_role(CAROL, MemberRole::View).unwrap();
        s.alice.set_members_allowed(false);
        s.bob.rotate_shared_key().unwrap();
        let server = sent(&s.bob);
        s.alice.merge_remote(server.clone()).unwrap();
        let own = bytes(&s.alice);
        assert!(has_list_of(&s.alice, &server) && s.alice.lock().change_waits());
        assert!(server_takes(&server, &sent(&s.alice)));
        assert!(s.alice.take_members_notice().is_none());

        // Dropped at once when she no longer manages the vault, although no list may be made.
        let demoted = s.demoted();
        s.alice.merge_remote(demoted.clone()).unwrap();
        let notice = s.alice.take_members_notice().unwrap();
        assert_eq!(notice.dropped, [role(CAROL, MemberRole::View)]);
        assert!(!s.alice.lock().change_waits());

        // Made again once the server takes it.
        let alice = open_with_home(own, &s.home).unwrap();
        alice.set_members_allowed(false);
        bytes(&alice);
        assert!(!alice.is_dirty());
        alice.set_members_allowed(true);
        assert!(alice.is_dirty() && alice.sync_pending());
        sent(&alice);
        let notice = alice.take_members_notice().unwrap();
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::View)]);
        // Before she reads that, it is undone.
        let alice = open_with_home(bytes(&s.alice), &s.home).unwrap();
        assert!(alice.take_members_notice().is_none());
    }
}

/// What was applied again and then given up is only told as dropped.
#[test]
fn a_change_applied_again_and_given_up_is_told_once() {
    for t in teams() {
        let s = scene(t);
        s.alice.remove_member(CAROL).unwrap();
        s.bob.rotate_shared_key().unwrap();
        s.bob.rotate_shared_key().unwrap();
        s.alice.merge_remote(sent(&s.bob)).unwrap();
        assert!(!has(&s.alice, CAROL));
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(s.demoted()).unwrap();
        let notice = s.alice.take_members_notice().unwrap();
        assert_eq!(notice.dropped, [remove(CAROL)]);
        assert!(notice.reapplied.is_empty());
    }
}

/// Two lists without a new key against one: the key stays, the list goes.
#[test]
fn lists_without_a_new_key_give_way_too() {
    for t in teams() {
        let s = scene(t);
        s.alice.set_member_role(CAROL, MemberRole::View).unwrap();
        s.alice.set_member_role(MALLORY, MemberRole::View).unwrap();
        s.alice.upsert(login("Mine")).unwrap();
        let key = s.alice.export_vault_key();
        let server = s.demoted();
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(server.clone()).unwrap();
        assert_eq!(s.alice.export_vault_key(), key);
        assert_eq!(s.alice.take_members_notice().unwrap().dropped.len(), 2);
        s.went_back(&s.alice, &server, &["From Bob", "Mine", "Router"]);
    }
}

#[test]
fn a_manager_again_changes_members_again() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(s.demoted()).unwrap();
        s.alice.take_members_notice().unwrap();
        s.bob.set_member_role(ALICE, MemberRole::Manage).unwrap();
        s.alice.merge_remote(sent(&s.bob)).unwrap();
        // The app hears it from the server a little later.
        assert!(err_is(s.alice.remove_member(CAROL), NOT_ALLOWED));
        assert!(has(&s.alice, CAROL), "nothing comes back by itself");
        s.alice.set_members_allowed(true);
        s.alice.remove_member(CAROL).unwrap();
        let file = sent(&s.alice);
        assert!(err_is(open(&file, &s.t.carol), "share.not_a_member"));
        s.bob.merge_remote(file).unwrap();
        assert!(!has(&s.bob, CAROL));
        assert_eq!(s.bob.export_vault_key(), s.alice.export_vault_key());

        // A core that heard only the server's refusal, not from the app.
        let s = scene(team_like(&s.t));
        s.removes_carol();
        assert!(s.alice.note_members_refused());
        assert!(err_is(s.alice.rotate_shared_key(), NOT_ALLOWED));
        s.alice.merge_remote(s.demoted()).unwrap();
        s.bob.set_member_role(ALICE, MemberRole::Manage).unwrap();
        s.alice.merge_remote(sent(&s.bob)).unwrap();
        s.alice.remove_member(CAROL).unwrap();
        // Or the app hears of both changes on the server.
        assert!(s.alice.note_members_refused());
        s.alice.set_members_allowed(false);
        assert!(s.alice.has_refused_list());
        s.alice.set_members_allowed(true);
        assert!(!s.alice.has_refused_list());
        // Or the server took the refused list after all.
        assert!(s.alice.note_members_refused());
        assert!(s.alice.has_refused_list());
        sent(&s.alice);
        assert!(!s.alice.has_refused_list());
        s.alice.rotate_shared_key().unwrap();
    }
}

/// Alice's PC and phone have each made a list of their own.
#[test]
fn two_devices_of_one_account_both_go_back() {
    for t in teams() {
        let s = scene(t);
        let base = s.base.clone();
        let phone_home = home_of(&s.t);
        let phone = Vault::open_shared_with_home(base, &phone_home, ALICE, "phone").unwrap();
        s.removes_carol();
        phone.rotate_shared_key().unwrap();
        phone.remove_member(MALLORY).unwrap();
        phone.upsert(login("On the phone")).unwrap();
        let mut server = s.demoted();
        for v in [&s.alice, &phone] {
            v.set_members_allowed(false);
            v.merge_remote(server.clone()).unwrap();
            let file = sent(v);
            assert!(server_takes(&server, &file));
            server = file;
        }
        let dropped = |v: &Vault| v.take_members_notice().unwrap().dropped;
        assert_eq!(dropped(&s.alice), [remove(CAROL)]);
        assert_eq!(dropped(&phone), [remove(MALLORY)]);
        s.alice.merge_remote(server.clone()).unwrap();
        let all = ["After", "Before", "From Bob", "On the phone", "Router"];
        for v in [&s.alice, &phone] {
            s.went_back(v, &server, &all);
        }
        for (home, v) in [(&s.home, &s.alice), (&phone_home, &phone)] {
            home.remember_trust_of(v).unwrap();
        }
        let vault_id = phone.vault_id();
        let trust = s.home.stored_share_trust(&vault_id);
        assert_eq!(trust, phone_home.stored_share_trust(&vault_id));
    }
}

/// An edit that lands in the closed copy of the vault, which still has the list that was given up.
#[test]
fn a_late_edit_in_a_closed_copy_is_kept() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        let closed = open_with_home(bytes(&s.alice), &s.home).unwrap();
        let server = s.demoted();
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(server.clone()).unwrap();
        s.alice.take_members_notice().unwrap();
        closed.upsert(login("Late")).unwrap();
        s.alice.merge_remote(bytes(&closed)).unwrap();
        // Not to the server like this. The next sync sees to it.
        assert!(s.alice.looks_again() && err_is(s.alice.upload_copy(), REFUSED));
        // Another late save in between doesn't stop it.
        s.alice.merge_remote(bytes(&closed)).unwrap();
        assert!(s.alice.looks_again());
        s.alice.merge_remote(server.clone()).unwrap();
        assert!(!s.alice.looks_again());
        s.went_back(
            &s.alice,
            &server,
            &["After", "Before", "From Bob", "Late", "Router"],
        );
    }
}

/// More lists of its own than a device remembers the way of.
#[test]
fn many_lists_give_way_as_well() {
    let [_, t] = teams();
    let s = scene(t);
    let server = s.demoted();
    for i in 0..70 {
        let to = [MemberRole::View, MemberRole::Edit][i % 2];
        s.alice.set_member_role(CAROL, to).unwrap();
    }
    s.alice.set_member_role(CAROL, MemberRole::View).unwrap();
    s.alice.merge_remote(server.clone()).unwrap();
    assert!(!has_list_of(&s.alice, &server));
    s.alice.set_members_allowed(false);
    s.alice.merge_remote(server.clone()).unwrap();
    let dropped = s.alice.take_members_notice().unwrap().dropped;
    assert_eq!(dropped, [role(CAROL, MemberRole::View)]);
    s.went_back(&s.alice, &server, &["From Bob", "Router"]);
}

/// The server's list doesn't have the account at all: as with any newer one, nothing changes here.
#[test]
fn removed_from_the_vault_meanwhile() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        s.alice.rotate_shared_key().unwrap();
        s.bob.remove_member(ALICE).unwrap();
        let server = sent(&s.bob);
        let merged = s.alice.merge_remote(server.clone());
        assert!(err_is(merged, "vault.different_key"));
        s.alice.set_members_allowed(false);
        assert!(err_is(s.alice.merge_remote(server), "share.removed"));
        assert!(!has(&s.alice, CAROL));
        assert_eq!(titles(&s.alice), ["After", "Before", "Router"]);
    }
}

/// An older copy can't be made the current one by somebody the server takes no list from.
#[test]
fn an_older_copy_is_not_confirmed_either() {
    for t in teams() {
        let s = scene(t);
        s.alice.rotate_shared_key().unwrap();
        sent(&s.alice);
        s.home.remember_trust_of(&s.alice).unwrap();
        let old = s.home.old_copy_preview(s.base.clone(), ALICE).unwrap();
        let v = Vault::open_old_copy(s.base.clone(), &s.home, ALICE, "pc").unwrap();
        let confirm = |v: &Vault| v.confirm_old_copy(&s.home, &old.confirm, true, vec![], vec![]);
        v.set_members_allowed(false);
        assert!(err_is(confirm(&v), NOT_ALLOWED));
        assert!(v.is_old_copy() && !v.looks_again());
        v.set_members_allowed(true);
        assert!(!confirm(&v).unwrap().old_copy);
    }
}

/// Whether `who` can still read a file.
fn reads(file: &[u8], who: &UserKeyset) -> bool {
    open(file, who).is_ok()
}

/// The two ways a server says that this account may not change the members.
fn say_no(v: &Vault, once: bool) {
    if once {
        // Its answer to an upload with the same list.
        assert!(!v.note_members_refused());
    } else {
        v.set_members_allowed(false);
    }
    assert!(!v.members_allowed());
}

/// Mallory left with their own list and has its key. The server, working with them, says that Alice may not
/// change the members, so that she doesn't replace it. Bob manages the vault too: nothing she adds goes up
/// until he has, or she may.
#[test]
fn a_server_gets_nothing_new_under_the_key_of_a_manager_who_left() {
    for once in [false, true] {
        for t in teams() {
            let bob_keys = add_bob(&t);
            let server = bytes(&mallory_left(&t, &sent(&t.vault)));
            let home = home_of(&t);
            let alice = open_with_home(server.clone(), &home).unwrap();
            say_no(&alice, once);
            alice.upsert(login("Secret")).unwrap();
            // Also after a restart, and when the server shows its file again.
            let own = bytes(&alice);
            let restarted = open_with_home(own.clone(), &home).unwrap();
            say_no(&restarted, once);
            for v in [&alice, &restarted] {
                for _ in 0..2 {
                    assert!(err_is(v.upload_copy(), REFUSED));
                    assert!(v.sync_pending() && v.shared_info().unwrap().key_change_due);
                    v.merge_remote(server.clone()).unwrap();
                }
                assert!(v.take_members_notice().is_none());
            }

            // Bob's app replaces the key.
            let bob = open(&server, &bob_keys).unwrap();
            let new = sent(&bob);
            assert!(!reads(&new, &t.mallory));
            alice.merge_remote(new.clone()).unwrap();
            let file = sent(&alice);
            assert!(server_takes(&new, &file) && !reads(&file, &t.mallory));
            assert_eq!(
                titles(&open(&file, &bob_keys).unwrap()),
                ["Router", "Secret"]
            );

            // Or the server gives her the role back.
            restarted.set_members_allowed(false);
            restarted.set_members_allowed(true);
            let file = sent(&restarted);
            assert!(!reads(&file, &t.mallory));
            assert_eq!(
                titles(&open(&file, &bob_keys).unwrap()),
                ["Router", "Secret"]
            );
        }
    }
}

/// The company's directory took the role from the only manager in the signed list: nobody could end a wait.
/// Her edits go up, and she reads once for each key that somebody who left has it.
#[test]
fn the_only_managers_edits_go_up_and_she_is_told_once() {
    let told = |v: &Vault| {
        let failed = v.take_members_notice().map(|n| n.key_change_failed);
        assert!(v.shared_info().unwrap().key_change_due);
        failed
    };
    for t in teams() {
        let server = bytes(&mallory_left(&t, &sent(&t.vault)));
        let home = home_of(&t);
        let alice = open_with_home(server.clone(), &home).unwrap();
        alice.set_members_allowed(false);
        assert_eq!(told(&alice), None);
        // Until the app has asked for the notice nobody has read it: it comes again after a restart. Then
        // that is stored, also if nothing else changed.
        let mut unchanged = open_with_home(server.clone(), &home).unwrap();
        for taken in [false, false, true, true] {
            unchanged.set_members_allowed(false);
            unchanged.upload_copy().unwrap();
            unchanged.upload_copy().unwrap();
            unchanged.mark_saved(unchanged.save_snapshot().unwrap().generation);
            assert!(!unchanged.is_dirty());
            if taken {
                let first = told(&unchanged).is_some();
                assert_eq!(unchanged.is_dirty(), first);
                assert_eq!(told(&unchanged), None);
            }
            unchanged = open_with_home(bytes(&unchanged), &home).unwrap();
        }
        assert_eq!(
            unchanged
                .lock()
                .shared
                .as_ref()
                .unwrap()
                .notes
                .told_key
                .as_ref(),
            Some(&members_of(&server).cert.vk_commitment)
        );
        alice.upsert(login("Mine")).unwrap();
        bytes(&alice);
        assert_eq!(told(&alice), None, "nothing has gone up");
        let file = sent(&alice);
        assert!(server_takes(&server, &file));
        assert_eq!(titles(&open(&file, &t.carol).unwrap()), ["Mine", "Router"]);
        assert_eq!(told(&alice), Some(true));
        assert!(alice.is_dirty());
        alice.upsert(login("Next")).unwrap();
        sent(&alice);
        assert_eq!(told(&alice), None);

        let restarted = open_with_home(bytes(&alice), &home).unwrap();
        restarted.set_members_allowed(false);
        restarted.upsert(login("Last")).unwrap();
        let file = sent(&restarted);
        assert!(server_takes(&server, &file));
        assert_eq!(told(&restarted), None);

        // She may again: the key is replaced. When the next manager leaves with one, she is told again.
        restarted.set_members_allowed(true);
        assert!(!reads(&sent(&restarted), &t.mallory));
        assert!(restarted.take_members_notice().unwrap().rotated_after_leave);
        let bob = keys(BOB);
        restarted
            .add_member_unchecked(bob.public_keys(), MemberRole::Manage, None)
            .unwrap();
        let left = open(&sent(&restarted), &bob).unwrap();
        left.leave_shared().unwrap();
        restarted.set_members_allowed(false);
        restarted.merge_remote(bytes(&left)).unwrap();
        restarted.upsert(login("After Bob")).unwrap();
        sent(&restarted);
        assert_eq!(told(&restarted), Some(true));
    }
}

/// Alice's phone replaced the key before the app on her PC asked for the notice. That says nothing about the new
/// key, which the next one who leaves has.
#[test]
fn a_late_notice_about_an_old_key_counts_for_that_one_only() {
    for t in teams() {
        let server = bytes(&mallory_left(&t, &sent(&t.vault)));
        let alice = open_with_home(server.clone(), &home_of(&t)).unwrap();
        alice.set_members_allowed(false);
        sent(&alice);
        let phone = open(&server, &t.alice).unwrap();
        alice.merge_remote(sent(&phone)).unwrap();
        assert!(!alice.shared_info().unwrap().key_change_due);
        assert!(alice.take_members_notice().unwrap().key_change_failed);
        let told = alice.lock().shared.as_ref().unwrap().notes.told_key.clone();
        assert_eq!(told, None);
    }
}

/// Bob is a manager in the list, but has no access yet: he can't replace the key.
#[test]
fn a_manager_without_access_ends_no_wait() {
    let new = [ALICE, MALLORY, CAROL].map(keys);
    let mut t = team_of(new.clone().map(|k| k.without_kem_seeds()));
    add_bob(&t);
    [t.alice, t.mallory, t.carol] = new;
    let v = open(&sent(&t.vault), &t.alice).unwrap();
    let directory = [&t.mallory, &t.carol].map(|k| k.public_keys()).to_vec();
    assert_eq!(waiting(&v.pq_upgrade_now(directory).unwrap()), [BOB]);
    let server = bytes(&mallory_left(&t, &sent(&v)));
    let alice = open_with_home(server.clone(), &home_of(&t)).unwrap();
    alice.set_members_allowed(false);
    alice.upsert(login("Mine")).unwrap();
    assert!(server_takes(&server, &sent(&alice)));
}

/// Mallory and Bob both left, each without knowing of the other. One list won, and still has the other
/// one in it as a manager, who won't come back to sign.
#[test]
fn a_manager_whose_leave_lost_ends_no_wait() {
    for t in teams() {
        let bob_keys = add_bob(&t);
        let base = sent(&t.vault);
        let mallorys = bytes(&mallory_left(&t, &base));
        let bob = open(&base, &bob_keys).unwrap();
        bob.leave_shared().unwrap();
        let bobs = bytes(&bob);
        let home = home_of(&t);
        for files in [[&mallorys, &bobs], [&bobs, &mallorys]] {
            let alice = open_with_home(files[0].clone(), &home_of(&t)).unwrap();
            alice.set_members_allowed(false);
            alice.upsert(login("Mine")).unwrap();
            assert!(err_is(alice.upload_copy(), REFUSED));
            alice.merge_remote(files[1].clone()).unwrap();
            alice.upload_copy().unwrap();
            let restarted = open_with_home(bytes(&alice), &home).unwrap();
            restarted.set_members_allowed(false);
            restarted.upload_copy().unwrap();
        }
    }
}

/// The same when a third manager changes the list before they leave too, unless they had let the other one in
/// again.
#[test]
fn a_leave_that_lost_counts_as_long_as_they_stay_in_the_list() {
    for t in teams() {
        let bob_keys = add_bob(&t);
        t.vault.set_member_role(CAROL, MemberRole::Manage).unwrap();
        let base = sent(&t.vault);
        let mallorys = bytes(&mallory_left(&t, &base));
        let bob = open(&base, &bob_keys).unwrap();
        bob.leave_shared().unwrap();
        for came_back in [false, true] {
            let alice = open_with_home(mallorys.clone(), &home_of(&t)).unwrap();
            alice.set_members_allowed(false);
            alice.merge_remote(bytes(&bob)).unwrap();
            alice.upsert(login("Mine")).unwrap();
            assert!(err_is(alice.upload_copy(), REFUSED), "Carol could sign");

            let carol = open(&bytes(&alice), &t.carol).unwrap();
            let (who, again) = if has(&carol, BOB) {
                (BOB, &bob_keys)
            } else {
                (MALLORY, &t.mallory)
            };
            if came_back {
                carol.remove_member(who).unwrap();
                carol
                    .add_member_unchecked(again.public_keys(), MemberRole::Manage, None)
                    .unwrap();
            }
            carol.leave_shared().unwrap();
            alice.merge_remote(bytes(&carol)).unwrap();
            assert!(alice.shared_info().unwrap().key_change_due);
            alice.upsert(login("More")).unwrap();
            assert_eq!(alice.upload_copy().is_err(), came_back);
        }
    }
}

/// Bob left once with a list that lost, was let in again and manages the vault. The server shows that old
/// list to Alice: he can still sign.
#[test]
fn an_old_leave_of_somebody_who_came_back_doesnt_count() {
    for t in teams() {
        let bob_keys = add_bob(&t);
        let base = sent(&t.vault);
        let bob = open(&base, &bob_keys).unwrap();
        bob.leave_shared().unwrap();
        let old = bytes(&bob);
        t.vault.remove_member(BOB).unwrap();
        t.vault
            .add_member_unchecked(bob_keys.public_keys(), MemberRole::Manage, None)
            .unwrap();
        let server = bytes(&mallory_left(&t, &sent(&t.vault)));
        let alice = open_with_home(server, &home_of(&t)).unwrap();
        alice.set_members_allowed(false);
        alice.upsert(login("Mine")).unwrap();
        assert!(err_is(alice.upload_copy(), REFUSED));
        alice.merge_remote(old).unwrap();
        assert!(alice
            .lock()
            .shared
            .as_ref()
            .unwrap()
            .notes
            .leaving
            .is_empty());
        assert!(err_is(alice.upload_copy(), REFUSED));
    }
}

/// Bob made Alice an editor and then a manager again. A server that shows only the first of the two lists
/// gets her PC to undo a removal, unless another device of hers has seen the second one.
#[test]
fn a_role_given_back_is_known_from_the_users_other_devices() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        let old = s.demoted();
        s.bob.set_member_role(ALICE, MemberRole::Manage).unwrap();
        let phone_home = home_of(&s.t);
        let phone = Vault::open_shared_with_home(sent(&s.bob), &phone_home, ALICE, "phone");
        phone_home.remember_trust_of(&phone.unwrap()).unwrap();
        let unaware = open_with_home(bytes(&s.alice), &home_of(&s.t)).unwrap();

        phone_home.recall_trust_of(&s.alice);
        for v in [&unaware, &s.alice] {
            v.set_members_allowed(false);
            v.merge_remote(old.clone()).unwrap();
        }
        assert!(has(&unaware, CAROL));
        assert!(!has(&s.alice, CAROL) && s.alice.has_refused_list());
        assert!(err_is(s.alice.upload_copy(), REFUSED));

        // Without a list of its own a device goes on as before.
        let editor = open_with_home(s.base.clone(), &home_of(&s.t)).unwrap();
        phone_home.recall_trust_of(&editor);
        editor.set_members_allowed(false);
        assert!(!editor.has_refused_list());
        assert!(server_takes(&s.base, &sent(&editor)));

        // A record of another vault under the same id says nothing.
        let foreign = open_with_home(s.base.clone(), &home_of(&s.t)).unwrap();
        let mut trust = phone_home.stored_share_trust(&foreign.vault_id()).unwrap();
        trust.genesis = "other".into();
        let wrong = home_of(&s.t);
        wrong.remember_share_trust(&trust).unwrap();
        let before = foreign.share_trust();
        wrong.recall_trust_of(&foreign);
        assert_eq!(foreign.share_trust(), before);
    }
}

/// Alice asked for a new key, and her device had to give it up.
#[test]
fn a_new_key_the_user_asked_for_isnt_given_up_in_silence() {
    for restart in [false, true] {
        for t in teams() {
            let pq = t.vault.shared_info().unwrap().quantum_resistant;
            for upgrade in [false, true] {
                if upgrade && pq {
                    continue;
                }
                let s = if upgrade {
                    // She has published X-Wing keys since.
                    let new = [ALICE, MALLORY, CAROL].map(keys);
                    let mut t = team_of(new.clone().map(|k| k.without_kem_seeds()));
                    [t.alice, t.mallory, t.carol] = new;
                    scene(t)
                } else {
                    scene(team_like(&t))
                };
                if upgrade {
                    s.alice.pq_upgrade_now(Vec::new()).unwrap();
                } else {
                    s.alice.rotate_shared_key().unwrap();
                }
                let server = s.demoted();
                let alice = if restart {
                    open_with_home(bytes(&s.alice), &s.home).unwrap()
                } else {
                    s.alice.clone()
                };
                alice.set_members_allowed(false);
                assert!(alice.take_members_notice().is_none());
                alice.merge_remote(server.clone()).unwrap();
                assert!(has_list_of(&alice, &server));
                let expected = MembersNotice {
                    own_key_change_undone: true,
                    ..Default::default()
                };
                assert_eq!(alice.take_members_notice(), Some(expected));
                alice.merge_remote(server).unwrap();
                assert!(alice.take_members_notice().is_none());
            }
        }
    }
    // One the server took isn't given up, and what comes after it is.
    for t in teams() {
        let s = scene(t);
        s.alice.rotate_shared_key().unwrap();
        let taken = sent(&s.alice);
        s.bob.merge_remote(taken).unwrap();
        s.alice.remove_member(CAROL).unwrap();
        let server = s.demoted();
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(server).unwrap();
        let notice = s.alice.take_members_notice().unwrap();
        assert_eq!(notice.dropped, [remove(CAROL)]);
        assert!(!notice.own_key_change_undone);
    }
}

/// A list that doesn't verify can't settle anything: it isn't downloaded again and again for that.
#[test]
fn a_list_that_doesnt_verify_is_looked_at_once() {
    for t in teams() {
        let s = scene(t);
        s.removes_carol();
        s.alice.set_members_allowed(false);
        assert!(s.alice.looks_again());
        let own = members_of(&bytes(&s.alice));
        let mut server: serde_json::Value = serde_json::from_slice(&s.demoted()).unwrap();
        server["members"]["cert"]["epoch"] = 99.into();
        let server = serde_json::to_vec(&server).unwrap();
        s.alice.merge_remote(server).unwrap();
        assert!(!s.alice.looks_again() && s.alice.has_refused_list());
        assert!(s.alice.lock().shared.as_ref().unwrap().members == own);
    }
}

fn leaving(v: &Vault) -> Vec<String> {
    v.lock().shared.as_ref().unwrap().notes.leaving.clone()
}

/// Only a manager who left with a list that lost counts as gone: not one whose other change lost, and not one
/// who was let in again right after.
#[test]
fn a_manager_who_is_still_in_the_list_can_sign() {
    for t in teams() {
        let bob_keys = add_bob(&t);
        let base = sent(&t.vault);
        let bob = open(&base, &bob_keys).unwrap();
        bob.set_member_role(CAROL, MemberRole::View).unwrap();
        let bobs = bytes(&bob);
        t.vault.rotate_shared_key().unwrap();
        let alices = sent(&t.vault);
        for files in [[&alices, &bobs], [&bobs, &alices]] {
            let carol = open(files[0], &t.carol).unwrap();
            carol.merge_remote(files[1].clone()).unwrap();
            assert!(leaving(&carol).is_empty());
        }

        // Bob leaves, and the next list has him again.
        let bob = open(&alices, &bob_keys).unwrap();
        bob.leave_shared().unwrap();
        let left = bytes(&bob);
        let carol = open(&left, &t.carol).unwrap();
        let entry = members_of(&alices).entry(BOB).unwrap().clone();
        let again = relisted(&carol, &t.alice, |entries, _, _| entries.push(entry));
        assert!(has(&open(&again, &t.alice).unwrap(), BOB));
        carol.merge_remote(again).unwrap();
        assert!(has(&carol, BOB) && leaving(&carol).is_empty());
    }
}

/// A new key the user asked for lost to a newer one of somebody else: the vault has a new key all the same.
#[test]
fn a_new_key_that_lost_to_a_newer_one_is_not_given_up() {
    for t in teams() {
        let s = scene(t);
        s.alice.rotate_shared_key().unwrap();
        s.bob.rotate_shared_key().unwrap();
        s.bob.rotate_shared_key().unwrap();
        s.alice.merge_remote(sent(&s.bob)).unwrap();
        assert_eq!(s.alice.export_vault_key(), s.bob.export_vault_key());
        assert!(s.alice.take_members_notice().is_none());
        s.alice.remove_member(CAROL).unwrap();
        let server = s.demoted();
        s.alice.set_members_allowed(false);
        s.alice.merge_remote(server).unwrap();
        let notice = s.alice.take_members_notice().unwrap();
        assert_eq!(notice.dropped, [remove(CAROL)]);
        assert!(!notice.own_key_change_undone);
    }
}

/// Alice's new key was given up, and she read that somebody who left still has the old one. Later she is the
/// only manager, and still may not change the members: that is no news.
#[test]
fn what_was_said_of_a_key_when_its_change_was_given_up_isnt_said_again() {
    for t in teams() {
        let bob_keys = add_bob(&t);
        let server = bytes(&mallory_left(&t, &sent(&t.vault)));
        let alice = open_with_home(server.clone(), &home_of(&t)).unwrap();
        assert!(alice.pq_maintain(Vec::new()).unwrap());
        let role_in = |entries: &mut Vec<MemberFile>, who: &str, role: MemberRole| {
            let entry = entries.iter_mut().find(|e| e.account == who).unwrap();
            entry.role = role.as_str().into();
        };
        // Bob's app didn't replace the key either.
        let other = open_with_home(server.clone(), &home_of(&t)).unwrap();
        other.set_upload_allowed(false);
        let demoted = relisted(&other, &bob_keys, |entries, _, _| {
            role_in(entries, ALICE, MemberRole::Edit)
        });
        alice.set_members_allowed(false);
        alice.take_members_notice();
        alice.merge_remote(demoted.clone()).unwrap();
        assert!(has_list_of(&alice, &demoted));
        assert!(alice.take_members_notice().unwrap().key_change_failed);

        let other = open_with_home(demoted.clone(), &home_of(&t)).unwrap();
        other.set_upload_allowed(false);
        let alone = relisted(&other, &bob_keys, |entries, _, _| {
            role_in(entries, ALICE, MemberRole::Manage);
            role_in(entries, BOB, MemberRole::Edit);
        });
        alice.merge_remote(alone.clone()).unwrap();
        alice.upsert(login("Mine")).unwrap();
        assert!(server_takes(&alone, &sent(&alice)));
        assert!(alice.shared_info().unwrap().key_change_due);
        assert!(alice.take_members_notice().is_none());
    }
}
