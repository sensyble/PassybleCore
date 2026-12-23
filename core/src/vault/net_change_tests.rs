//! Member changes that lost to a concurrent list count per person, by what they come to in the end:
//! whoever was added and removed again stays out. Demo accounts only.

use super::kem_sig_tests::{bytes, keys, members_of, open, sent, ALICE, CAROL, MALLORY};
use super::leave_tests::{add_bob, home_of, open_with_home, role, role_of, teams, BOB};
use super::*;

const DAN: &str = "acc_dan";

fn add(who: &UserKeyset, role: MemberRole) -> MemberChange {
    MemberChange::Add {
        keys: who.public_keys(),
        role,
        group: None,
    }
}

fn remove(account: &str) -> MemberChange {
    MemberChange::Remove {
        account: account.into(),
    }
}

/// Makes `changes` on Alice's device, each in its own list. None of them gets out before Bob's lists,
/// made meanwhile with `bobs`, win. With `restart` Alice's device starts again in between. Alice's
/// vault afterwards, and what it told her.
fn lose(
    changes: &[MemberChange],
    bobs: &[MemberChange],
    pq: bool,
    restart: bool,
) -> (Arc<Vault>, MembersNotice) {
    let t = teams().into_iter().nth(usize::from(!pq)).unwrap();
    let bob = add_bob(&t);
    let base = sent(&t.vault);
    let home = home_of(&t);
    let mut alice = open_with_home(base.clone(), &home).unwrap();
    for change in changes {
        alice
            .change_members_unchecked(vec![change.clone()])
            .unwrap();
    }
    let bob = open(&base, &bob).unwrap();
    for change in bobs {
        bob.change_members_unchecked(vec![change.clone()]).unwrap();
    }
    while bob.shared_info().unwrap().key_epoch <= alice.shared_info().unwrap().key_epoch {
        bob.rotate_shared_key().unwrap();
    }
    if restart {
        let own = bytes(&alice);
        home.remember_trust_of(&alice).unwrap();
        alice = open_with_home(own, &home).unwrap();
    }
    alice.merge_remote(sent(&bob)).unwrap();
    let written = bytes(&alice);
    assert_eq!(
        members_of(&written).cert,
        alice.lock().shared.as_ref().unwrap().members.cert
    );
    let notice = alice.take_members_notice().unwrap_or_default();
    assert!(!alice.lock().change_due());
    (alice, notice)
}

fn has(v: &Vault, account: &str) -> bool {
    let info = v.shared_info().unwrap();
    info.members.iter().any(|m| m.account == account)
}

#[test]
fn somebody_added_and_removed_again_stays_out() {
    let dan = keys(DAN);
    for (pq, restart) in [(true, false), (true, true), (false, false), (false, true)] {
        let made = [add(&dan, MemberRole::View), remove(DAN)];
        let (v, notice) = lose(&made, &[], pq, restart);
        assert!(!has(&v, DAN));
        assert_eq!(notice, MembersNotice::default(), "nothing is left to do");

        // Bob added Dan too: Alice removes him, and that is what she reads.
        let (v, notice) = lose(&made, &[add(&dan, MemberRole::Edit)], pq, restart);
        assert!(!has(&v, DAN));
        assert_eq!(notice.reapplied, [remove(DAN)]);
        assert!(notice.dropped.is_empty());
    }
}

#[test]
fn the_last_role_counts() {
    let dan = keys(DAN);
    for (pq, restart) in [(true, false), (true, true), (false, false), (false, true)] {
        // Changed, and changed back.
        let made = [role(CAROL, MemberRole::View), role(CAROL, MemberRole::Edit)];
        let (v, notice) = lose(&made, &[], pq, restart);
        assert_eq!(role_of(&v, CAROL), MemberRole::Edit);
        assert_eq!(notice, MembersNotice::default());
        // Bob changed it meanwhile. Hers comes again.
        let (v, notice) = lose(&made, &[role(CAROL, MemberRole::Fill)], pq, restart);
        assert_eq!(role_of(&v, CAROL), MemberRole::Edit);
        assert_eq!(notice.reapplied, [role(CAROL, MemberRole::Edit)]);

        let made = [add(&dan, MemberRole::View), role(DAN, MemberRole::Edit)];
        let (v, notice) = lose(&made, &[], pq, restart);
        assert_eq!(role_of(&v, DAN), MemberRole::Edit);
        assert_eq!(notice.reapplied, [add(&dan, MemberRole::Edit)]);
        // Bob added him too. Only the role she chose afterwards is hers to insist on.
        let bobs = [add(&dan, MemberRole::Fill)];
        let (v, notice) = lose(&made, &bobs, pq, restart);
        assert_eq!(role_of(&v, DAN), MemberRole::Edit);
        assert_eq!(notice.reapplied, [role(DAN, MemberRole::Edit)]);
        let (v, notice) = lose(&made[..1], &bobs, pq, restart);
        assert_eq!(role_of(&v, DAN), MemberRole::Fill);
        assert_eq!(notice, MembersNotice::default());
    }
}

#[test]
fn somebody_removed_and_added_again_comes_back_unless_another_removed_them() {
    for (pq, restart) in [(true, false), (true, true), (false, false), (false, true)] {
        // With new keys.
        let back = keys(MALLORY);
        let made = [remove(MALLORY), add(&back, MemberRole::View)];
        let (v, notice) = lose(&made, &[], pq, restart);
        assert_eq!(role_of(&v, MALLORY), MemberRole::View);
        assert_eq!(notice.reapplied, made);
        let list = members_of(&bytes(&v));
        assert_eq!(
            list.entry(MALLORY).unwrap().sig_pub,
            back.public_keys().sig_pub
        );

        let (v, notice) = lose(&made, &[remove(MALLORY)], pq, restart);
        assert!(!has(&v, MALLORY));
        assert_eq!(notice.dropped, made[1..]);
        assert!(notice.reapplied.is_empty());

        // Out for good.
        let made = [made[0].clone(), made[1].clone(), remove(MALLORY)];
        let (v, notice) = lose(&made, &[], pq, restart);
        assert!(!has(&v, MALLORY));
        assert_eq!(notice.reapplied, made[..1]);
        let (v, notice) = lose(&made, &made[..1], pq, restart);
        assert!(!has(&v, MALLORY));
        assert_eq!(notice, MembersNotice::default());

        // A change to somebody Bob removed brings nobody back.
        let made = [role(CAROL, MemberRole::View)];
        let (v, notice) = lose(&made, &[remove(CAROL)], pq, restart);
        assert!(!has(&v, CAROL));
        assert_eq!(notice.dropped, made);
    }
}

/// One change that can't be made any more keeps no other from being made, and the new key comes with the
/// first list.
#[test]
fn a_change_that_fails_keeps_nobody_else_in() {
    for t in teams() {
        let v = open_with_home(sent(&t.vault), &home_of(&t)).unwrap();
        let mut broken = keys(DAN).public_keys();
        broken.sig = String::new();
        let bad = MemberChange::Add {
            keys: broken,
            role: MemberRole::View,
            group: None,
        };
        let own = vec![bad.clone(), role(MALLORY, MemberRole::View), remove(CAROL)];
        let before = v.shared_info().unwrap();
        let mut inner = v.lock();
        let result = inner.make_again(own, Vec::new(), true, PqPlan::default());
        drop(inner);
        let (made, failed) = result.unwrap();
        assert_eq!(made, [remove(CAROL), role(MALLORY, MemberRole::View)]);
        assert_eq!(failed, [bad.clone()]);
        let after = v.shared_info().unwrap();
        assert!(!has(&v, CAROL) && !has(&v, DAN));
        assert_eq!(after.key_epoch, before.key_epoch + 1);
        assert_eq!(after.epoch, before.epoch + 2);

        // Nothing works: the new key all the same.
        let mut inner = v.lock();
        let result = inner.make_again(vec![bad.clone()], Vec::new(), true, PqPlan::default());
        drop(inner);
        assert_eq!(result.unwrap(), (Vec::new(), vec![bad]));
        assert_eq!(v.shared_info().unwrap().key_epoch, after.key_epoch + 1);
    }
}

/// Two managers add, remove, change and add again the same few people, on devices that merge in any
/// order and start again in between. Both end with the same list, and nobody is in it whom everyone who
/// decided about them removed last.
#[test]
fn nobody_whose_last_change_was_a_removal_is_in_the_list() {
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
        }
    }
    let pool: Vec<UserKeyset> = (0..3).map(|i| keys(&format!("acc_extra{i}"))).collect();
    let mut out = 0;
    for seed in 1..=60u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let t = teams().into_iter().nth((seed % 2) as usize).unwrap();
        let bob = add_bob(&t);
        let base = sent(&t.vault);
        let homes = [home_of(&t), {
            let home = home_of(&t);
            home.store_user_keyset(&bob).unwrap();
            home
        }];
        let start = |d: usize, file: Vec<u8>| {
            Vault::open_shared_with_home(file, &homes[d], [ALICE, BOB][d], "pc").unwrap()
        };
        let mut devices = [start(0, base.clone()), start(1, base)];
        // Per person: whether each manager's own last change removed them.
        let mut last: BTreeMap<&str, [Option<bool>; 2]> = BTreeMap::new();
        for _ in 0..18 {
            let d = rng.below(2) as usize;
            let v = devices[d].clone();
            let who = &pool[rng.below(3) as usize];
            let account = who.account();
            match rng.below(6) {
                0 => {
                    let from = devices[1 - d].clone();
                    v.merge_remote(sent(&from)).unwrap();
                }
                1 => {
                    let own = bytes(&v);
                    homes[d].remember_trust_of(&v).unwrap();
                    devices[d] = start(d, own);
                }
                2 if has(&v, account) => {
                    let to = [MemberRole::View, MemberRole::Edit][rng.below(2) as usize];
                    v.set_member_role(account, to).unwrap();
                }
                _ if has(&v, account) => {
                    v.remove_member(account).unwrap();
                    last.entry(account).or_default()[d] = Some(true);
                }
                _ => {
                    v.add_member_unchecked(who.public_keys(), MemberRole::View, None)
                        .unwrap();
                    last.entry(account).or_default()[d] = Some(false);
                }
            }
        }
        for _ in 0..4 {
            for d in 0..2 {
                devices[d].merge_remote(sent(&devices[1 - d])).unwrap();
            }
        }
        let info = devices[0].shared_info().unwrap();
        let bobs = devices[1].shared_info().unwrap();
        assert_eq!(info.members, bobs.members, "seed {seed}");
        assert_eq!(info.epoch, bobs.epoch, "seed {seed}");
        for (account, by) in &last {
            if by.iter().flatten().all(|removed| *removed) {
                assert!(!has(&devices[0], account), "seed {seed}: {account}");
                out += 1;
            }
        }
    }
    assert!(out > 20, "the rule was tried: {out}");
}
