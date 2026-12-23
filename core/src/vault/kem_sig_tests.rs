//! The members' own signatures over the X-Wing keys in a shared vault's list (file version 5): a
//! manager can't put in a key of their own, lists by the 0.2 test builds (file version 4, without the
//! signatures) stay readable and are repaired, and those builds stop at the new version. Also that a
//! change in two lists is made whole or not at all. Demo accounts only.

use super::*;
use crate::share::members::{entries_digest, wrap_member_key_unchecked, KemSig, MemberWrap};
use crate::vault::{VERSION_SHARED_PQ, VERSION_SHARED_PQ_UNSIGNED};
use serde_json::Value;

pub(super) const ALICE: &str = "acc_alice";
pub(super) const CAROL: &str = "acc_carol";
pub(super) const MALLORY: &str = "acc_mallory";

pub(super) fn keys(account: &str) -> UserKeyset {
    UserKeyset::generate(account).unwrap()
}

pub(super) fn login(title: &str) -> Item {
    Item {
        title: title.into(),
        password: format!("{title}-demo-pass"),
        ..Default::default()
    }
}

pub(super) fn bytes(v: &Vault) -> Vec<u8> {
    v.serialize().unwrap()
}

/// The server has `v`'s file now, this one.
pub(super) fn sent(v: &Vault) -> Vec<u8> {
    let (file, fingerprint) = v.snapshot().unwrap();
    v.set_sync_state(crate::vault::SyncState {
        url: "demo".into(),
        etag: None,
        fingerprint,
        bytes: None,
    });
    file
}

pub(super) fn members_of(file: &[u8]) -> MembersFile {
    parse_file(file).unwrap().members.unwrap()
}

fn version_of(file: &[u8]) -> u64 {
    let v: Value = serde_json::from_slice(file).unwrap();
    v["version"].as_u64().unwrap()
}

pub(super) fn err_is(r: Result<impl std::fmt::Debug>, key: &str) -> bool {
    let text = match r {
        Err(
            PassError::Crypto(t)
            | PassError::Conflict(t)
            | PassError::InvalidInput(t)
            | PassError::NotFound(t)
            | PassError::Corrupt(t)
            | PassError::Network(t),
        ) => t,
        other => panic!("expected {key}, got {other:?}"),
    };
    let is = crate::i18n::core_message_is(text.clone(), key.to_string());
    if !is {
        eprintln!("expected {key}, got {text:?}");
    }
    is
}

pub(super) fn open(file: &[u8], who: &UserKeyset) -> Result<Arc<Vault>> {
    Vault::open_shared(file, who, None, "device")
}

/// Alice made the vault, Mallory manages it too, Carol edits.
pub(super) struct Team {
    pub alice: UserKeyset,
    pub mallory: UserKeyset,
    pub carol: UserKeyset,
    pub vault: Arc<Vault>,
}

pub(super) fn team() -> Team {
    team_of([keys(ALICE), keys(MALLORY), keys(CAROL)])
}

pub(super) fn team_of([alice, mallory, carol]: [UserKeyset; 3]) -> Team {
    let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
    let add = |k: &UserKeyset, role| MemberChange::Add {
        keys: k.public_keys(),
        role,
        group: None,
    };
    vault
        .change_members_unchecked(vec![
            add(&mallory, MemberRole::Manage),
            add(&carol, MemberRole::Edit),
        ])
        .unwrap();
    vault.upsert(login("Router")).unwrap();
    Team {
        alice,
        mallory,
        carol,
        vault,
    }
}

/// The file of `vault` with the next list signed by `signer`, its entries changed by `edit` (which
/// also gets the vault id and the vault key).
pub(super) fn relisted(
    vault: &Vault,
    signer: &UserKeyset,
    edit: impl FnOnce(&mut Vec<MemberFile>, &str, &Key),
) -> Vec<u8> {
    let file = bytes(vault);
    let inner = vault.lock();
    let shared = inner.shared.as_ref().unwrap();
    let mut entries = shared.members.entries.clone();
    edit(&mut entries, &inner.vault_id, &inner.vk);
    let list = sign_members(
        &inner.vault_id,
        &shared.genesis_digest,
        signer,
        Some(&shared.members),
        entries,
        shared.members.cert.key_epoch,
        &inner.vk,
        shared.members.is_pq(),
    )
    .unwrap();
    let mut json: Value = serde_json::from_slice(&file).unwrap();
    json["version"] = Value::from(crate::vault::shared_version(&list));
    json["members"] = serde_json::to_value(&list).unwrap();
    serde_json::to_vec(&json).unwrap()
}

pub(super) fn unsign(entries: &mut [MemberFile]) {
    for e in entries {
        e.kem_sig = None;
    }
}

/// As the first test builds of 0.2 wrote it.
pub(super) fn by_a_test_build(vault: &Vault, signer: &UserKeyset) -> Vec<u8> {
    relisted(vault, signer, |entries, _, _| unsign(entries))
}

pub(super) fn waiting(info: &SharedInfo) -> Vec<&str> {
    let waiting = info.members.iter().filter(|m| m.waiting);
    waiting.map(|m| m.account.as_str()).collect()
}

/// Those of [`waiting`] who can still open the vault.
fn unsigned(info: &SharedInfo) -> Vec<&str> {
    let unsigned = info.members.iter().filter(|m| m.unsigned_key);
    unsigned.map(|m| m.account.as_str()).collect()
}

/// Whether `who` can open any of the wraps in `list`, under any member's name.
fn opens_a_wrap(who: &UserKeyset, vault_id: &str, list: &MembersFile) -> bool {
    list.entries.iter().any(|e| {
        let as_member = who.with_account(&e.account).unwrap();
        e.wrapped_key.as_ref().is_some_and(|w| {
            unwrap_member_key(&as_member, w, vault_id, list.cert.key_epoch, true).is_some()
        })
    })
}

#[test]
fn a_manager_cannot_list_their_own_x_wing_key_for_somebody_else() {
    let t = team();
    let before = t.vault.shared_info().unwrap();
    // An X-Wing key Mallory has the seed for, next to Carol's real, pinned keys.
    let evil = keys(CAROL);
    let published = evil.public_keys();
    let own = KemSig {
        created_at: published.created_at,
        sig2: published.sig2.clone().unwrap(),
    };
    let swap = |entries: &mut Vec<MemberFile>, vault_id: &str, vk: &Key, sig: Option<KemSig>| {
        let e = entries.iter_mut().find(|e| e.account == CAROL).unwrap();
        e.kem_pub = published.kem_pub.clone();
        e.kem_sig = sig;
        let kem = evil.kem_pub().unwrap();
        e.wrapped_key = Some(wrap_member_key_unchecked(
            kem.as_slice(),
            vault_id,
            CAROL,
            1,
            vk,
        ));
    };
    let carols = members_of(&bytes(&t.vault))
        .entry(CAROL)
        .unwrap()
        .kem_sig
        .clone();
    assert!(carols.is_some());
    // With Carol's signature (of her own key), with Mallory's, or with none beside the others'.
    for sig in [carols, Some(own), None] {
        let file = relisted(&t.vault, &t.mallory, |e, id, vk| swap(e, id, vk, sig));
        assert!(err_is(open(&file, &t.alice), "share.members_invalid"));
        t.vault.merge_remote(file).unwrap();
        assert_eq!(t.vault.shared_info().unwrap(), before);
    }

    // As a test build's list, without any signature, it reads. Mallory has the key as of now anyway.
    let file = relisted(&t.vault, &t.mallory, |entries, id, vk| {
        swap(entries, id, vk, None);
        unsign(entries);
    });
    let id = t.vault.vault_id();
    assert!(opens_a_wrap(&evil, &id, &members_of(&file)));
    let alice = open(&file, &t.alice).unwrap();
    assert_eq!(waiting(&alice.shared_info().unwrap()), [CAROL, MALLORY]);

    // But not the next one: once Mallory is removed, nothing is wrapped for that key.
    let info = alice.remove_member(MALLORY).unwrap();
    assert_eq!(waiting(&info), [CAROL], "Alice's app is told");
    let after = bytes(&alice);
    let list = members_of(&after);
    let carol = list.entry(CAROL).unwrap();
    assert!(carol.wrapped_key.is_none() && carol.kem_pub.is_none());
    assert!(!opens_a_wrap(&evil, &id, &list));
    assert!(err_is(open(&after, &t.carol), "share.waiting_update"));
    // Carol gets it as soon as Alice's app sees the keys she published.
    assert!(
        alice
            .pq_status(vec![t.carol.public_keys()])
            .unwrap()
            .can_grant
    );
    assert!(alice.pq_maintain(vec![t.carol.public_keys()]).unwrap());
    let after = bytes(&alice);
    assert!(open(&after, &t.carol).is_ok());
    assert!(!opens_a_wrap(&evil, &id, &members_of(&after)));

    // Seeing them first, she never loses it. The service can't pass Mallory's key off as hers.
    let alice = open(&file, &t.alice).unwrap();
    let mut mixed = t.carol.public_keys();
    mixed.kem_pub = published.kem_pub.clone();
    mixed.sig2 = published.sig2.clone();
    for wrong in [mixed, published.clone()] {
        let directory = vec![wrong, t.mallory.public_keys()];
        assert!(!alice.pq_maintain(directory).unwrap());
    }
    let directory = vec![t.carol.public_keys(), t.mallory.public_keys()];
    let planted = alice.export_vault_key();
    assert!(alice.pq_maintain(directory).unwrap());
    // Whoever has the seed of the planted key has the old vault key, which opens nothing new.
    assert_ne!(alice.export_vault_key(), planted);
    assert!(!opens_a_wrap(&evil, &id, &members_of(&bytes(&alice))));
    assert!(waiting(&alice.remove_member(MALLORY).unwrap()).is_empty());
    let after = bytes(&alice);
    assert!(open(&after, &t.carol).is_ok());
    assert!(!opens_a_wrap(&evil, &id, &members_of(&after)));
}

#[test]
fn published_keys_repair_a_test_builds_list_and_nobody_loses_access() {
    let t = team();
    assert_eq!(version_of(&bytes(&t.vault)), 5);
    let file = by_a_test_build(&t.vault, &t.alice);
    assert_eq!(version_of(&file), 4);
    for who in [&t.alice, &t.mallory, &t.carol] {
        assert!(open(&file, who).is_ok(), "it stays readable");
    }
    // Written as it is until a manager changes it.
    let alice = open(&file, &t.alice).unwrap();
    alice.upsert(login("Printer")).unwrap();
    assert_eq!(version_of(&bytes(&alice)), 4);

    let info = alice.shared_info().unwrap();
    assert!(info.quantum_resistant);
    // The apps fetch the published keys of those who wait.
    assert_eq!(waiting(&info), [CAROL, MALLORY]);
    assert_eq!(unsigned(&info), [CAROL, MALLORY], "with access so far");
    let status = alice.pq_status(Vec::new()).unwrap();
    assert_eq!(status.behind, [CAROL, MALLORY]);
    assert!(!status.can_grant);
    // Not while it would shut somebody out.
    let some = vec![t.carol.public_keys()];
    assert!(!alice.pq_status(some.clone()).unwrap().can_grant);
    assert!(!alice.pq_maintain(some).unwrap());
    assert_eq!(alice.shared_info().unwrap(), info);
    // Nor by somebody who doesn't manage it.
    let all = vec![
        t.alice.public_keys(),
        t.carol.public_keys(),
        t.mallory.public_keys(),
    ];
    let carol = open(&file, &t.carol).unwrap();
    assert!(!carol.pq_maintain(all.clone()).unwrap());

    assert!(alice.pq_status(all.clone()).unwrap().can_grant);
    assert!(alice.pq_maintain(all.clone()).unwrap());
    let after = alice.shared_info().unwrap();
    assert_eq!(
        (after.epoch, after.key_epoch),
        (info.epoch + 1, info.key_epoch + 1),
        "one list, with a new key"
    );
    assert!(waiting(&after).is_empty() && unsigned(&after).is_empty());
    assert!(alice.pq_status(all.clone()).unwrap().behind.is_empty());
    let repaired = bytes(&alice);
    assert_eq!(version_of(&repaired), 5);
    assert!(members_of(&repaired)
        .entries
        .iter()
        .all(|e| e.signed_kem().is_some()));
    for who in [&t.alice, &t.mallory, &t.carol] {
        assert!(open(&repaired, who).is_ok());
    }
    assert!(!alice.pq_maintain(all).unwrap(), "once is enough");
    assert_eq!(alice.shared_info().unwrap(), after);
    // Carol's open copy follows.
    carol.merge_remote(repaired).unwrap();
    assert!(waiting(&carol.shared_info().unwrap()).is_empty());
    assert_eq!(carol.export_vault_key(), alice.export_vault_key());
}

#[test]
fn without_the_published_keys_the_next_change_makes_them_wait_and_says_so() {
    let t = team();
    let file = by_a_test_build(&t.vault, &t.alice);
    let alice = open(&file, &t.alice).unwrap();
    // A change that changes nothing leaves everybody alone.
    let before = alice.shared_info().unwrap();
    assert_eq!(
        alice.set_member_role(CAROL, MemberRole::Edit).unwrap(),
        before
    );
    // Alice can't leave the vault to a manager nobody could wrap the new key for.
    assert!(err_is(alice.leave_shared(), "share.last_manager"));
    assert_eq!(alice.shared_info().unwrap(), before);

    let info = alice.set_member_role(CAROL, MemberRole::View).unwrap();
    assert_eq!(waiting(&info), [CAROL, MALLORY]);
    assert!(unsigned(&info).is_empty(), "now without access");
    assert_eq!(info.key_epoch, before.key_epoch + 1);
    let changed = bytes(&alice);
    assert_eq!(version_of(&changed), 5);
    for e in &members_of(&changed).entries {
        assert_eq!(e.wrapped_key.is_some(), e.account == ALICE);
        assert_eq!(e.kem_pub.is_some(), e.signed_kem().is_some());
    }
    assert!(err_is(open(&changed, &t.carol), "share.waiting_update"));
    let all = vec![t.carol.public_keys(), t.mallory.public_keys()];
    assert!(alice.pq_maintain(all).unwrap());
    assert!(open(&bytes(&alice), &t.carol).is_ok());
}

#[test]
fn a_new_key_after_a_manager_left_is_not_wrapped_for_unsigned_keys() {
    let t = team();
    // Mallory leaves with a list as a test build writes it.
    let file = relisted(&t.vault, &t.mallory, |entries, _, _| {
        entries.retain(|e| e.account != MALLORY);
        unsign(entries);
    });
    let alice = open(&file, &t.alice).unwrap();
    let notice = alice.take_members_notice().unwrap();
    assert!(notice.rotated_after_leave);
    assert_eq!(notice.lost_access, [CAROL]);
    assert_eq!(waiting(&alice.shared_info().unwrap()), [CAROL]);
    assert_eq!(alice.pq_status(Vec::new()).unwrap().behind, [CAROL]);
    assert!(alice.pq_maintain(vec![t.carol.public_keys()]).unwrap());
    assert!(open(&bytes(&alice), &t.carol).is_ok());

    // Nobody is named who has it back by the time the app asks.
    let alice = open(&file, &t.alice).unwrap();
    assert!(alice.pq_maintain(vec![t.carol.public_keys()]).unwrap());
    let notice = alice.take_members_notice().unwrap();
    assert!(notice.rotated_after_leave && notice.lost_access.is_empty());

    // Nor anybody who had no access before.
    let file = relisted(&t.vault, &t.mallory, |entries, _, _| {
        entries.retain(|e| e.account != MALLORY);
        let carol = entries.iter_mut().find(|e| e.account == CAROL).unwrap();
        (carol.kem_pub, carol.kem_sig, carol.wrapped_key) = (None, None, None);
    });
    let alice = open(&file, &t.alice).unwrap();
    assert_eq!(waiting(&alice.shared_info().unwrap()), [CAROL]);
    let notice = alice.take_members_notice().unwrap();
    assert!(notice.rotated_after_leave && notice.lost_access.is_empty());
}

#[test]
fn a_signature_counts_for_exactly_one_entry() {
    let t = team();
    let list = members_of(&bytes(&t.vault));
    let good = list.entry(CAROL).unwrap().clone();
    assert_eq!(
        good.signed_kem().as_deref(),
        t.carol.kem_pub().map(|k| k.as_slice())
    );
    let (id, vk) = (t.vault.vault_id(), crypto::random_key());
    assert!(wrap_member_key_pq(&good, &id, 1, &vk).is_ok());
    let other = keys(CAROL).public_keys();
    let edits: [fn(&mut MemberFile, &PublicKeys); 7] = [
        |e, _| e.account = "acc_dan".into(),
        |e, o| e.enc_pub = o.enc_pub.clone(),
        |e, o| e.sig_pub = o.sig_pub.clone(),
        |e, o| e.kem_pub = o.kem_pub.clone(),
        |e, _| e.kem_sig.as_mut().unwrap().created_at += 1,
        |e, o| e.kem_sig.as_mut().unwrap().sig2 = o.sig2.clone().unwrap(),
        |e, _| e.kem_sig = None,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut e = good.clone();
        edit(&mut e, &other);
        assert!(e.signed_kem().is_none(), "edit {i}");
        assert!(
            err_is(wrap_member_key_pq(&e, &id, 1, &vk), "share.bad_keys"),
            "edit {i}"
        );
    }
}

#[test]
fn a_new_x_wing_key_the_member_signed_is_accepted() {
    let mut t = team();
    t.carol.add_kem_seed();
    let keys = t.carol.public_keys();
    t.vault
        .change_members_unchecked(vec![MemberChange::ReplaceKeys { keys: keys.clone() }])
        .unwrap();
    let file = bytes(&t.vault);
    assert_eq!(
        members_of(&file).entry(CAROL).unwrap().kem_pub,
        keys.kem_pub
    );
    assert!(open(&file, &t.carol).is_ok());
}

/// The reader of the first 0.2 test builds: file versions up to 4, and entries without `kem_sig`,
/// which they drop. `Err`: the key of the error.
fn test_build_reads(file: &[u8]) -> std::result::Result<(), &'static str> {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Entry {
        account: String,
        role: String,
        enc_pub: String,
        sig_pub: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kem_pub: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wrapped_key: Option<MemberWrap>,
        added_by: String,
        added_at: i64,
    }
    let json: Value = serde_json::from_slice(file).unwrap();
    if json["version"].as_u64().unwrap() > 4 {
        // Before anything else: a sync that can't read the file uploads nothing over it.
        return Err("vault.unsupported_version");
    }
    let entries: Vec<Entry> = serde_json::from_value(json["members"]["entries"].clone()).unwrap();
    let mut h = Sha256::new();
    h.update(b"pass/members-entries/v2:");
    h.update(serde_json::to_vec(&entries).unwrap());
    if b64_encode(&h.finalize()) != json["members"]["cert"]["entries_digest"].as_str().unwrap() {
        return Err("share.members_invalid");
    }
    Ok(())
}

#[test]
fn a_test_build_stops_at_a_list_with_signatures() {
    let t = team();
    let signed = bytes(&t.vault);
    let old = by_a_test_build(&t.vault, &t.alice);
    assert_eq!(test_build_reads(&old), Ok(()));
    assert_eq!(test_build_reads(&signed), Err("vault.unsupported_version"));
    // The version says exactly which kind of list is inside. Relabelled, it is no vault here, and the
    // test build finds the list broken.
    let relabelled = |file: &[u8], version: u32| {
        let mut json: Value = serde_json::from_slice(file).unwrap();
        json["version"] = Value::from(version);
        serde_json::to_vec(&json).unwrap()
    };
    let lure = relabelled(&signed, VERSION_SHARED_PQ_UNSIGNED);
    assert_eq!(test_build_reads(&lure), Err("share.members_invalid"));
    assert!(err_is(open(&lure, &t.carol), "vault.not_a_vault"));
    let as_new = relabelled(&old, VERSION_SHARED_PQ);
    assert!(err_is(open(&as_new, &t.carol), "vault.not_a_vault"));
    // The signatures are part of what the manager signed.
    let mut list = members_of(&signed);
    list.entries[0].kem_sig.as_mut().unwrap().created_at += 1;
    assert_ne!(
        entries_digest(&list.entries, true).unwrap(),
        list.cert.entries_digest
    );
}

/// What a change of the list may change in the vault.
fn state(v: &Vault) -> impl PartialEq + std::fmt::Debug {
    let inner = v.lock();
    let shared = inner.shared.as_ref().unwrap();
    (
        shared.members.clone(),
        shared.path.clone(),
        shared.pending.len(),
        inner.vk.as_slice().to_vec(),
        inner.previous_keys.len(),
        (inner.header_updated_at, inner.revision, inner.dirty),
    )
}

#[test]
fn a_change_in_two_lists_is_made_whole_or_not_at_all() {
    let old = |account: &str| keys(account).without_kem_seeds();
    let (alice, bob, dan) = (old(ALICE), old("acc_bob"), old("acc_dan"));
    let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
    let add = |k: &UserKeyset| MemberChange::Add {
        keys: k.public_keys(),
        role: MemberRole::Edit,
        group: None,
    };
    vault
        .change_members_unchecked(vec![add(&bob), add(&dan)])
        .unwrap();
    vault.upsert(login("Router")).unwrap();
    let promote_and_leave = vec![
        MemberChange::SetRole {
            account: "acc_bob".into(),
            role: MemberRole::Manage,
        },
        MemberChange::Remove {
            account: ALICE.into(),
        },
    ];

    // Nothing can be wrapped for the key listed for Dan. That doesn't keep Alice, or the others, on the
    // old vault key: Dan alone goes without.
    let file = {
        let mut json: Value = serde_json::from_slice(&bytes(&vault)).unwrap();
        let inner = vault.lock();
        let shared = inner.shared.as_ref().unwrap();
        let mut entries = shared.members.entries.clone();
        let dan = entries.iter_mut().find(|e| e.account == "acc_dan").unwrap();
        dan.enc_pub = b64_encode(&[0u8; 32]);
        let list = sign_members(
            &inner.vault_id,
            &shared.genesis_digest,
            &alice,
            Some(&shared.members),
            entries,
            1,
            &inner.vk,
            false,
        )
        .unwrap();
        json["members"] = serde_json::to_value(&list).unwrap();
        serde_json::to_vec(&json).unwrap()
    };
    let broken = open(&file, &alice).unwrap();
    assert_eq!(waiting(&broken.shared_info().unwrap()), ["acc_dan"]);
    // One change of several that isn't possible: none is made.
    let before = state(&broken);
    let mut with_nobody = promote_and_leave.clone();
    with_nobody.push(MemberChange::Remove {
        account: "acc_nobody".into(),
    });
    assert!(broken.change_members(with_nobody).is_err());
    assert!(state(&broken) == before, "Bob isn't a manager either");
    let info = broken.change_members(promote_and_leave.clone()).unwrap();
    assert_eq!(waiting(&info), ["acc_dan"]);
    let opened = open(&bytes(&broken), &bob).unwrap();
    assert_eq!(opened.shared_role(), Some(MemberRole::Manage));

    // Made whole, also when both lists need a new key.
    let mut changes = promote_and_leave;
    changes.push(MemberChange::Remove {
        account: "acc_dan".into(),
    });
    let first_key = vault.lock().vk.clone();
    vault.change_members(changes).unwrap();
    let info = vault.shared_info().unwrap();
    assert_eq!((info.epoch, info.key_epoch), (4, 3));
    let file = bytes(&vault);
    let opened = open(&file, &bob).unwrap();
    assert_eq!(opened.shared_role(), Some(MemberRole::Manage));
    assert_eq!(opened.items()[0].title, "Router");
    let parsed = parse_file(&file).unwrap();
    let earlier = open_previous_keys(&parsed, &vault.lock().vk).unwrap();
    assert_eq!(earlier.len(), 2, "the first list's key too");
    assert!(earlier
        .iter()
        .any(|(k, _)| k.as_slice() == first_key.as_slice()));
}

/// How long a version 5 list with the most members takes, next to the same list without the members'
/// signatures (version 4). Prints; run it as the other benchmarks (docs/TESTING.md, section 6).
#[test]
#[ignore]
fn perf_bench_a_thousand_members() {
    use std::time::Instant;
    let alice = keys(ALICE);
    let vault = Vault::create_shared(&alice, SharedKind::Org, None, "alice").unwrap();
    let others: Vec<UserKeyset> = (1..crate::share::members::MAX_MEMBERS)
        .map(|i| keys(&format!("acc_{i:04}")))
        .collect();
    let add = |k: &UserKeyset| MemberChange::Add {
        keys: k.public_keys(),
        role: MemberRole::Edit,
        group: None,
    };
    let time = |what: &str, f: &mut dyn FnMut()| {
        let start = Instant::now();
        f();
        println!("{what}: {:.1} ms", start.elapsed().as_secs_f64() * 1000.0);
    };
    time("add 999 members in one change", &mut || {
        let changes = others.iter().map(add).collect();
        vault.change_members_unchecked(changes).unwrap();
    });
    vault.upsert(login("Router")).unwrap();
    let file = bytes(&vault);
    println!("file: {} KB", file.len() / 1024);
    let unsigned = by_a_test_build(&vault, &alice);
    assert_eq!((version_of(&file), version_of(&unsigned)), (5, 4));
    for _ in 0..3 {
        time("open, version 5", &mut || {
            let _ = open(&file, &others[0]).unwrap();
        });
        time("open, version 4", &mut || {
            let _ = open(&unsigned, &others[0]).unwrap();
        });
    }
    let member = open(&file, &others[0]).unwrap();
    time("merge the same list", &mut || {
        let _ = vault.merge_remote(file.clone()).unwrap();
    });
    for role in [MemberRole::View, MemberRole::Fill] {
        time("change one role", &mut || {
            let _ = vault.set_member_role("acc_0002", role).unwrap();
        });
    }
    let changed = bytes(&vault);
    time("merge that change", &mut || {
        let _ = member.merge_remote(changed.clone()).unwrap();
    });
    time("remove one member (new key)", &mut || {
        let _ = vault.remove_member("acc_0003").unwrap();
    });
    time("save after it", &mut || {
        let _ = bytes(&vault);
    });
}
