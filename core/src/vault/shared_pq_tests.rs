//! Quantum-resistant shared vaults (file version 4): the upgrade from version 2, members on older
//! apps, rollback and downgrade refusal, X-Wing-only wraps and concurrent changes. Demo accounts
//! and passwords only.

use super::*;
use crate::share::members::{entries_digest, wrap_member_key_classic, MemberWrap, MembersFile};
use crate::vault::{decrypt_records, key_from_vec, FORMAT, VERSION_SHARED, VERSION_SHARED_PQ};
use crate::{Item, MemberChange, MemberRole, SharedKind, WrapSuite};
use serde_json::Value;

/// A person who updates Passyble: the same keys before (0.1, no X-Wing seed) and after.
struct Person {
    old: UserKeyset,
    new: UserKeyset,
}

impl Person {
    fn new(account: &str) -> Person {
        let new = UserKeyset::generate(account).unwrap();
        Person {
            old: new.without_kem_seeds(),
            new,
        }
    }

    /// What the account service hands out once they updated (with `kem_pub`).
    fn updated(&self) -> PublicKeys {
        self.new.public_keys()
    }
}

fn login(title: &str) -> Item {
    Item {
        title: title.into(),
        username: "kim".into(),
        password: format!("{title}-demo-pass"),
        ..Default::default()
    }
}

fn bytes(v: &Vault) -> Vec<u8> {
    v.serialize().unwrap()
}

fn json(v: &Vault) -> Value {
    serde_json::from_slice(&bytes(v)).unwrap()
}

fn to_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn members_of(file: &[u8]) -> MembersFile {
    parse_file(file).unwrap().members.unwrap()
}

fn titles(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    t.sort();
    t
}

fn err_is(r: Result<impl std::fmt::Debug>, key: &str) -> bool {
    match r {
        Err(e) => {
            let text = match &e {
                PassError::Crypto(t)
                | PassError::Conflict(t)
                | PassError::InvalidInput(t)
                | PassError::NotFound(t)
                | PassError::Corrupt(t) => t.clone(),
                other => format!("{other:?}"),
            };
            crate::i18n::core_message_is(text, key.to_string())
        }
        Ok(v) => panic!("expected {key}, got {v:?}"),
    }
}

/// A vault made in 0.1 (file version 2): Alice manages, Bob edits, Victor views; all three
/// still on 0.1 keys. Returns the people and the file.
struct Legacy {
    alice: Person,
    bob: Person,
    victor: Person,
    file: Vec<u8>,
}

fn legacy() -> Legacy {
    let alice = Person::new("acc_alice");
    let bob = Person::new("acc_bob");
    let victor = Person::new("acc_victor");
    let vault = Vault::create_shared(&alice.old, SharedKind::Org, Some("org_acme".into()), "a1")
        .unwrap();
    vault
        .change_members_unchecked(vec![
            MemberChange::Add {
                keys: bob.old.public_keys(),
                role: MemberRole::Edit,
                group: None,
            },
            MemberChange::Add {
                keys: victor.old.public_keys(),
                role: MemberRole::View,
                group: None,
            },
        ])
        .unwrap();
    vault.upsert(login("Router")).unwrap();
    vault.upsert(login("Printer")).unwrap();
    let file = bytes(&vault);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED);
    Legacy {
        alice,
        bob,
        victor,
        file,
    }
}

/// Every entry of a version 4 list: an X-Wing key and an X-Wing wrap, or neither (waiting).
fn assert_xwing_only(m: &MembersFile) {
    assert!(m.is_pq());
    for e in &m.entries {
        match (&e.kem_pub, &e.wrapped_key) {
            (Some(kem), Some(w)) => {
                assert_eq!(b64_decode_len(kem), 1216);
                assert_eq!(w.v, Some(1));
                assert_eq!(w.suite, Some(WrapSuite::Xwing));
                assert_eq!(b64_decode_len(&w.enc), 1120);
            }
            (None, None) => {}
            other => panic!("mixed entry {other:?}"),
        }
    }
}

fn b64_decode_len(s: &str) -> usize {
    crate::encoding::b64_decode(s).unwrap().len()
}

#[test]
fn a_new_shared_vault_is_quantum_resistant_from_the_start() {
    let alice = Person::new("acc_alice");
    let bob = Person::new("acc_bob");
    let v = Vault::create_shared(&alice.new, SharedKind::Direct, None, "a1").unwrap();
    v.add_member_unchecked(bob.updated(), MemberRole::Edit, None)
        .unwrap();
    let file = bytes(&v);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED_PQ);
    assert_xwing_only(&members_of(&file));
    assert!(v.shared_info().unwrap().quantum_resistant);
    let opened = Vault::open_shared(&file, &bob.new, None, "b1").unwrap();
    assert!(opened.shared_info().unwrap().quantum_resistant);
    // Bob's 0.1 keys (no X-Wing seed) don't open it.
    assert!(err_is(
        Vault::open_shared(&file, &bob.old, None, "b0"),
        "share.waiting_update"
    ));
    // A creator still on 0.1 keys makes a version 2 vault, as before.
    let old = Vault::create_shared(&alice.old, SharedKind::Org, None, "a0").unwrap();
    assert_eq!(parse_file(&bytes(&old)).unwrap().version, VERSION_SHARED);
    assert!(!old.shared_info().unwrap().quantum_resistant);
}

#[test]
fn the_vault_upgrades_on_its_own_once_every_member_has_updated() {
    let l = legacy();
    // Alice updated: her app opens the version 2 file with her new keyset.
    let alice = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    let before = alice.shared_info().unwrap();
    assert!(!before.quantum_resistant);

    // Bob updated, Victor not yet: nothing happens, and the status names Victor.
    let partial = vec![l.bob.updated(), l.victor.old.public_keys()];
    let status = alice.pq_status(partial.clone()).unwrap();
    assert!(!status.quantum_resistant);
    assert_eq!(status.behind, ["acc_victor"]);
    assert!(status.can_upgrade);
    assert!(!alice.pq_maintain(partial).unwrap());
    assert_eq!(alice.shared_info().unwrap(), before);
    // Keys the service swapped (Mallory's kem_pub under Victor's name) don't count either.
    let mut swapped = l.victor.old.public_keys();
    let mallory = UserKeyset::generate("acc_victor").unwrap().public_keys();
    swapped.kem_pub = mallory.kem_pub.clone();
    swapped.sig2 = mallory.sig2.clone();
    assert!(!alice
        .pq_maintain(vec![l.bob.updated(), swapped, mallory])
        .unwrap());

    // Victor updated too: the next sync upgrades the vault.
    let all = vec![l.bob.updated(), l.victor.updated()];
    assert!(alice.pq_status(all.clone()).unwrap().behind.is_empty());
    assert!(alice.pq_maintain(all.clone()).unwrap());
    // Once is enough.
    assert!(!alice.pq_maintain(all.clone()).unwrap());
    let info = alice.shared_info().unwrap();
    assert!(info.quantum_resistant);
    assert_eq!(info.key_epoch, before.key_epoch + 1);
    assert_eq!(info.epoch, before.epoch + 1);
    assert!(info.members.iter().all(|m| !m.waiting));
    let status = alice.pq_status(all).unwrap();
    assert!(status.quantum_resistant && status.behind.is_empty() && !status.can_upgrade);

    let file = bytes(&alice);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED_PQ);
    assert_xwing_only(&members_of(&file));
    for p in [&l.bob, &l.victor] {
        let v = Vault::open_shared(&file, &p.new, None, "x").unwrap();
        assert_eq!(titles(&v), ["Printer", "Router"]);
    }
    // A member who isn't a manager never upgrades anything.
    let bob = Vault::open_shared(&l.file, &l.bob.new, None, "b1").unwrap();
    let everyone = vec![l.alice.updated(), l.victor.updated()];
    assert!(!bob.pq_maintain(everyone.clone()).unwrap());
    assert!(!bob.pq_status(everyone).unwrap().can_upgrade);
    assert!(err_is(bob.pq_upgrade_now(Vec::new()), "share.not_manager"));
}

#[test]
fn upgrade_now_leaves_members_on_older_apps_waiting_until_they_update() {
    let l = legacy();
    let alice = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    // Victor is still on 0.1.
    let directory = vec![l.bob.updated(), l.victor.old.public_keys()];
    let info = alice.pq_upgrade_now(directory.clone()).unwrap();
    assert!(info.quantum_resistant);
    let victor_info = info.members.iter().find(|m| m.account == "acc_victor").unwrap();
    assert!(victor_info.waiting);
    assert_eq!(victor_info.role, MemberRole::View);
    let status = alice.pq_status(directory.clone()).unwrap();
    assert_eq!(status.behind, ["acc_victor"]);
    assert!(!status.can_grant);
    assert!(!alice.pq_maintain(directory).unwrap());

    let file = bytes(&alice);
    let m = members_of(&file);
    assert_xwing_only(&m);
    // No classic wrap stays in the file, not even for Victor.
    let victor = m.entry("acc_victor").unwrap();
    assert!(victor.wrapped_key.is_none() && victor.kem_pub.is_none());
    // Victor can't open it, neither with the 0.1 keys nor right after updating.
    assert!(err_is(
        Vault::open_shared(&file, &l.victor.old, None, "v0"),
        "share.waiting_update"
    ));
    assert!(err_is(
        Vault::open_shared(&file, &l.victor.new, None, "v1"),
        "share.waiting_update"
    ));
    // Bob can.
    assert!(Vault::open_shared(&file, &l.bob.new, None, "b1").is_ok());

    // Victor updated and published: Alice's next sync gives him the current key (no rotation).
    let key_epoch = info.key_epoch;
    let directory = vec![l.bob.updated(), l.victor.updated()];
    assert!(alice.pq_status(directory.clone()).unwrap().can_grant);
    assert!(alice.pq_maintain(directory.clone()).unwrap());
    assert!(!alice.pq_maintain(directory).unwrap());
    let info = alice.shared_info().unwrap();
    assert_eq!(info.key_epoch, key_epoch);
    assert!(info.members.iter().all(|m| !m.waiting));
    let file = bytes(&alice);
    assert_xwing_only(&members_of(&file));
    let v = Vault::open_shared(&file, &l.victor.new, None, "v1").unwrap();
    assert_eq!(titles(&v), ["Printer", "Router"]);
    // Upgrading again changes nothing.
    let again = alice.pq_upgrade_now(Vec::new()).unwrap();
    assert_eq!(again, alice.shared_info().unwrap());
}

#[test]
fn a_manager_needs_post_quantum_keys_to_upgrade() {
    let l = legacy();
    let alice = Vault::open_shared(&l.file, &l.alice.old, None, "a0").unwrap();
    let all = vec![l.bob.updated(), l.victor.updated()];
    assert!(!alice.pq_maintain(all.clone()).unwrap());
    assert!(!alice.pq_status(all.clone()).unwrap().can_upgrade);
    assert!(err_is(alice.pq_upgrade_now(all), "share.pq_keys_missing"));
}

/// Clients up to 0.1.4: read the whole file into their structure (members with a required
/// `{enc, ct}` wrap), else only `format` and `version`; versions other than 1, 2 and 3 are
/// "made by a newer version of Passyble". Their sync stops at that error before any upload.
fn released_0_1_4_parse(file: &[u8]) -> std::result::Result<(), &'static str> {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Wrap {
        enc: String,
        ct: String,
    }
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Entry {
        account: String,
        role: String,
        enc_pub: String,
        sig_pub: String,
        wrapped_key: Wrap,
        added_by: String,
        added_at: i64,
    }
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Members {
        entries: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct File {
        format: String,
        version: u32,
        members: Option<Members>,
    }
    #[derive(serde::Deserialize)]
    struct Probe {
        format: String,
        version: u32,
    }
    let check = |format: &str, version: u32| {
        if format != FORMAT {
            return Err("vault.not_a_vault");
        }
        if version != 1 && version != 2 && version != 3 {
            return Err("vault.unsupported_version");
        }
        Ok(())
    };
    match serde_json::from_slice::<File>(file) {
        Ok(f) => check(&f.format, f.version),
        Err(_) => {
            let p: Probe = serde_json::from_slice(file).map_err(|_| "vault.not_a_vault")?;
            check(&p.format, p.version)?;
            Err("vault.not_a_vault")
        }
    }
}

#[test]
fn passyble_0_1_4_says_a_version_4_vault_needs_a_newer_passyble() {
    let l = legacy();
    assert_eq!(released_0_1_4_parse(&l.file), Ok(()));
    let alice = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    // With a waiting member (an entry without a wrap, which 0.1.4 can't even read) and without.
    alice
        .pq_upgrade_now(vec![l.bob.updated(), l.victor.old.public_keys()])
        .unwrap();
    let waiting = bytes(&alice);
    alice
        .pq_maintain(vec![l.bob.updated(), l.victor.updated()])
        .unwrap();
    let full = bytes(&alice);
    for file in [&waiting, &full] {
        assert_eq!(
            released_0_1_4_parse(file),
            Err("vault.unsupported_version")
        );
    }
    // This version reads both, and reports a later version than 5 the same way.
    assert!(parse_file(&waiting).is_ok() && parse_file(&full).is_ok());
    let later = serde_json::json!({ "format": "pass-vault", "version": 6, "vault_id": "x" });
    assert!(err_is(parse_file(&to_bytes(&later)), "vault.unsupported_version"));
    // A file relabelled to the other shared version is no vault: version 2 with a v2 list (to
    // lure older readers) or version 4 with a v1 list.
    let mut relabelled: Value = serde_json::from_slice(&full).unwrap();
    relabelled["version"] = Value::from(2);
    assert!(err_is(parse_file(&to_bytes(&relabelled)), "vault.not_a_vault"));
    let mut relabelled: Value = serde_json::from_slice(&l.file).unwrap();
    relabelled["version"] = Value::from(4);
    assert!(err_is(parse_file(&to_bytes(&relabelled)), "vault.not_a_vault"));
}

#[test]
fn a_classic_copy_is_refused_once_a_quantum_resistant_one_was_seen() {
    let l = legacy();
    // Bob's devices opened the version 2 vault: the trust record holds its list.
    let bob_v2 = Vault::open_shared(&l.file, &l.bob.new, None, "b1").unwrap();
    let trust_v2 = bob_v2.share_trust().unwrap();
    assert!(!trust_v2.quantum_resistant_seen());

    let alice = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    assert!(alice
        .pq_maintain(vec![l.bob.updated(), l.victor.updated()])
        .unwrap());
    let v4 = bytes(&alice);
    let bob = Vault::open_shared(&v4, &l.bob.new, Some(&trust_v2), "b1").unwrap();
    let trust = bob.share_trust().unwrap();
    assert!(trust.quantum_resistant_seen());
    // An older trust record parses the new one (unknown fields ignored) and vice versa.
    let as_json: Value = serde_json::from_str(&trust.to_json()).unwrap();
    assert_eq!(as_json["path"].as_array().unwrap().last().unwrap()["pq"], true);
    assert!(ShareTrust::from_json(&trust_v2.to_json()).is_ok());

    // The host serves the version 2 copy again: refused as a rollback.
    assert!(err_is(
        Vault::open_shared(&l.file, &l.bob.new, Some(&trust), "b1"),
        "share.members_rollback"
    ));
    // Even a classic list made later (a manager on an older app removing Victor twice, so its
    // key and list epochs are both ahead of the upgrade's) is refused...
    let carol = Person::new("acc_carol");
    let old_alice = Vault::open_shared(&l.file, &l.alice.old, None, "a0").unwrap();
    old_alice
        .change_members_unchecked(vec![MemberChange::Add {
            keys: carol.old.public_keys(),
            role: MemberRole::Manage,
            group: None,
        }])
        .unwrap();
    old_alice.remove_member("acc_victor").unwrap();
    old_alice.rotate_shared_key().unwrap();
    let classic_later = bytes(&old_alice);
    let theirs = members_of(&classic_later);
    let ours = members_of(&v4);
    assert!(!theirs.is_pq());
    assert!(theirs.cert.key_epoch > ours.cert.key_epoch && theirs.cert.epoch > ours.cert.epoch);
    assert!(err_is(
        Vault::open_shared(&classic_later, &l.bob.new, Some(&trust), "b1"),
        "share.members_rollback"
    ));
    // ... and loses every merge: the quantum-resistant list stays, nothing classic comes in.
    let info = alice.shared_info().unwrap();
    alice.merge_remote(classic_later.clone()).unwrap();
    assert_eq!(alice.shared_info().unwrap(), info);
    assert_eq!(parse_file(&bytes(&alice)).unwrap().version, VERSION_SHARED_PQ);
    // A device still on version 2 that merges both, in either order, ends on version 4.
    let x = Vault::open_shared(&l.file, &l.bob.new, None, "b2").unwrap();
    x.merge_remote(classic_later.clone()).unwrap();
    x.merge_remote(v4.clone()).unwrap();
    let y = Vault::open_shared(&l.file, &l.bob.new, None, "b3").unwrap();
    y.merge_remote(v4.clone()).unwrap();
    y.merge_remote(classic_later).unwrap();
    for v in [&x, &y] {
        assert!(v.shared_info().unwrap().quantum_resistant);
        assert_eq!(members_of(&bytes(v)).cert, ours.cert);
    }
}

#[test]
fn version_4_lists_take_x_wing_wraps_only() {
    let alice = Person::new("acc_alice");
    let bob = Person::new("acc_bob");
    let v = Vault::create_shared(&alice.new, SharedKind::Org, None, "a1").unwrap();
    v.add_member_unchecked(bob.updated(), MemberRole::Edit, None)
        .unwrap();
    let file = json(&v);
    let vault_id = file["vault_id"].as_str().unwrap().to_string();
    let genesis: GenesisFile = serde_json::from_value(file["genesis"].clone()).unwrap();
    let gd = verify_genesis(&vault_id, &genesis).unwrap();
    let current: MembersFile = serde_json::from_value(file["members"].clone()).unwrap();
    let vk = key_from_vec(&v.export_vault_key()).unwrap();

    // Alice herself signs a version 4 list with a classic wrap for Bob (as `{enc, ct}` or as
    // a hybrid wrap of the X25519 suite): every reader refuses the list.
    let classic =
        wrap_member_key_classic(bob.new.enc_pub(), &vault_id, "acc_bob", 1, &vk).unwrap();
    let tagged = MemberWrap {
        v: Some(1),
        suite: Some(WrapSuite::X25519),
        ..classic.clone()
    };
    for wrap in [classic, tagged] {
        let mut entries = current.entries.clone();
        entries
            .iter_mut()
            .find(|e| e.account == "acc_bob")
            .unwrap()
            .wrapped_key = Some(wrap.clone());
        let signed = sign_members(
            &vault_id,
            &gd,
            &alice.new,
            Some(&current),
            entries,
            current.cert.key_epoch,
            &vk,
            true,
        )
        .unwrap();
        let mut doctored = file.clone();
        doctored["members"] = serde_json::to_value(&signed).unwrap();
        assert!(err_is(
            Vault::open_shared(&to_bytes(&doctored), &bob.new, None, "b1"),
            "share.members_invalid"
        ));
        let before = v.shared_info().unwrap();
        v.merge_remote(to_bytes(&doctored)).unwrap();
        assert_eq!(v.shared_info().unwrap(), before);
        // And such a wrap never opens as a version 4 member key, even though it is Bob's.
        assert!(
            crate::share::members::unwrap_member_key(&bob.new, &wrap, &vault_id, 1, true)
                .is_none()
        );
    }
    // A v2 list can't follow itself back to v1: signing one on top is refused.
    assert!(sign_members(
        &vault_id,
        &gd,
        &alice.new,
        Some(&current),
        current.entries.clone(),
        1,
        &vk,
        false
    )
    .is_err());
    // An entry with an X-Wing key but no wrap, or a broken key, is refused as well.
    let mut bad = file.clone();
    let m = &mut bad["members"]["entries"].as_array_mut().unwrap()[1];
    m["kem_pub"] = Value::String(crate::encoding::b64_encode(&[1u8; 32]));
    let doctored: MembersFile = serde_json::from_value(bad["members"].clone()).unwrap();
    assert!(verify_members(&vault_id, &genesis, &gd, &doctored, &[]).is_err());
    // Recomputing the digest doesn't help the host either.
    let mut redigested = doctored.clone();
    redigested.cert.entries_digest = entries_digest(&redigested.entries, true).unwrap();
    assert!(verify_members(&vault_id, &genesis, &gd, &redigested, &[]).is_err());
}

#[test]
fn adding_someone_to_a_version_4_vault_needs_their_post_quantum_keys() {
    let alice = Person::new("acc_alice");
    let dan = Person::new("acc_dan");
    let erin = Person::new("acc_erin");
    let v = Vault::create_shared(&alice.new, SharedKind::Org, None, "a1").unwrap();
    // Dan still on 0.1: refused with "ask them to update".
    assert!(err_is(
        v.add_member_unchecked(dan.old.public_keys(), MemberRole::Edit, None),
        "share.needs_update"
    ));
    // Keys whose kem_pub isn't signed (sig2 missing) count as 0.1 keys.
    let mut unsigned = dan.updated();
    unsigned.sig2 = None;
    assert!(err_is(
        v.add_member_unchecked(unsigned, MemberRole::Edit, None),
        "share.needs_update"
    ));
    v.add_member_unchecked(dan.updated(), MemberRole::Edit, None)
        .unwrap();
    assert_xwing_only(&members_of(&bytes(&v)));
    assert!(Vault::open_shared(&bytes(&v), &dan.new, None, "d1").is_ok());
    // A key replacement needs them too.
    assert!(err_is(
        v.change_members_unchecked(vec![MemberChange::ReplaceKeys {
            keys: Person::new("acc_dan").old.public_keys()
        }]),
        "share.needs_update"
    ));
    // A group sync adds those who updated and leaves the others for a later sync.
    let synced = v
        .lock()
        .shared
        .as_ref()
        .map(|s| s.members.entries.len())
        .unwrap();
    let home = Vault::create_with_kdf(
        "demo master",
        "home",
        KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
            ..Default::default()
        },
    )
    .unwrap();
    home.store_user_keyset(&alice.new).unwrap();
    let frank = Person::new("acc_frank");
    for p in [&erin, &frank] {
        let k = p.updated();
        home.pin_contact(k.clone(), crate::PERSONAL_SCOPE, &k.fingerprint())
            .unwrap();
    }
    let info = v
        .sync_group(
            "grp_ops",
            vec![
                crate::GroupMember {
                    keys: erin.updated(),
                    role: MemberRole::View,
                },
                crate::GroupMember {
                    keys: frank.old.public_keys(),
                    role: MemberRole::View,
                },
            ],
            &home,
        )
        .unwrap()
        .unwrap();
    assert_eq!(info.members.len(), synced + 1);
    assert!(info.members.iter().any(|m| m.account == "acc_erin"));
    assert!(!info.members.iter().any(|m| m.account == "acc_frank"));
    // A version 2 vault still takes 0.1 keys.
    let l = legacy();
    let old = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    assert!(old
        .add_member_unchecked(dan.old.public_keys(), MemberRole::Edit, None)
        .is_ok());
}

#[test]
fn two_managers_upgrading_at_once_end_on_the_same_list_with_every_item() {
    let l = legacy();
    let carol = Person::new("acc_carol");
    let alice0 = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    alice0
        .change_members_unchecked(vec![MemberChange::Add {
            keys: carol.old.public_keys(),
            role: MemberRole::Manage,
            group: None,
        }])
        .unwrap();
    let base = bytes(&alice0);
    let a = Vault::open_shared(&base, &l.alice.new, None, "a1").unwrap();
    let c = Vault::open_shared(&base, &carol.new, None, "c1").unwrap();
    let directory = vec![
        l.alice.updated(),
        l.bob.updated(),
        l.victor.updated(),
        carol.updated(),
    ];
    assert!(a.pq_maintain(directory.clone()).unwrap());
    assert!(c.pq_maintain(directory).unwrap());
    a.upsert(login("Alarm")).unwrap();
    c.upsert(login("Camera")).unwrap();
    // Sync both ways a few times, like two devices would.
    for _ in 0..3 {
        a.merge_remote(bytes(&c)).unwrap();
        c.merge_remote(bytes(&a)).unwrap();
    }
    let (fa, fc) = (bytes(&a), bytes(&c));
    assert_eq!(members_of(&fa).cert, members_of(&fc).cert);
    assert_xwing_only(&members_of(&fa));
    let want = ["Alarm", "Camera", "Printer", "Router"];
    assert_eq!(titles(&a), want);
    assert_eq!(titles(&c), want);
    // Bob reads it all from either copy.
    for f in [&fa, &fc] {
        assert_eq!(titles(&Vault::open_shared(f, &l.bob.new, None, "b1").unwrap()), want);
    }
}

#[test]
fn a_member_added_during_the_upgrade_is_added_again_or_reported() {
    let l = legacy();
    let carol = Person::new("acc_carol");
    let dan = Person::new("acc_dan");
    let erin = Person::new("acc_erin");
    let alice0 = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    alice0
        .change_members_unchecked(vec![MemberChange::Add {
            keys: carol.old.public_keys(),
            role: MemberRole::Manage,
            group: None,
        }])
        .unwrap();
    let base = bytes(&alice0);
    let a = Vault::open_shared(&base, &l.alice.new, None, "a1").unwrap();
    let c = Vault::open_shared(&base, &carol.new, None, "c1").unwrap();
    // Carol adds Dan (updated) and Erin (on 0.1) to the version 2 list while Alice upgrades.
    c.change_members_unchecked(vec![
        MemberChange::Add {
            keys: dan.updated(),
            role: MemberRole::Edit,
            group: None,
        },
        MemberChange::Add {
            keys: erin.old.public_keys(),
            role: MemberRole::View,
            group: None,
        },
    ])
    .unwrap();
    assert!(a
        .pq_maintain(vec![
            l.bob.updated(),
            l.victor.updated(),
            carol.updated()
        ])
        .unwrap());
    // The upgrade wins. Carol's device adds Dan again on top of it, and reports Erin as dropped:
    // a version 4 list takes nobody without post-quantum keys.
    c.merge_remote(bytes(&a)).unwrap();
    let notice = c.take_members_notice().unwrap();
    let account = |ch: &MemberChange| match ch {
        MemberChange::Add { keys, .. } => keys.account.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(notice.reapplied.iter().map(account).collect::<Vec<_>>(), ["acc_dan"]);
    assert_eq!(notice.dropped.iter().map(account).collect::<Vec<_>>(), ["acc_erin"]);
    assert!(c.shared_info().unwrap().quantum_resistant);
    a.merge_remote(bytes(&c)).unwrap();
    let fa = bytes(&a);
    assert_xwing_only(&members_of(&fa));
    assert!(Vault::open_shared(&fa, &dan.new, None, "d1").is_ok());
    assert!(members_of(&fa).entry("acc_erin").is_none());

    // The other way round: Alice's device merges Carol's list first. The upgrade still wins
    // (a version 4 list beats every version 2 list), so Dan waits for Carol's device.
    let a = Vault::open_shared(&base, &l.alice.new, None, "a2").unwrap();
    let c = Vault::open_shared(&base, &carol.new, None, "c2").unwrap();
    c.change_members_unchecked(vec![MemberChange::Remove {
        account: "acc_victor".into(),
    }])
    .unwrap();
    assert!(a
        .pq_maintain(vec![
            l.bob.updated(),
            l.victor.updated(),
            carol.updated()
        ])
        .unwrap());
    let upgraded = members_of(&bytes(&a)).cert;
    a.merge_remote(bytes(&c)).unwrap();
    assert_eq!(members_of(&bytes(&a)).cert, upgraded);
    // Carol's removal of Victor is applied again by her device, with a new key.
    c.merge_remote(bytes(&a)).unwrap();
    let notice = c.take_members_notice().unwrap();
    assert_eq!(notice.reapplied.len(), 1);
    a.merge_remote(bytes(&c)).unwrap();
    let fa = bytes(&a);
    let m = members_of(&fa);
    assert_xwing_only(&m);
    assert!(m.entry("acc_victor").is_none());
    assert!(m.cert.key_epoch > upgraded.key_epoch);
    assert!(err_is(
        Vault::open_shared(&fa, &l.victor.new, None, "v1"),
        "share.not_a_member"
    ));
}

#[test]
fn the_upgrade_re_encrypts_everything_and_old_copies_still_merge() {
    let l = legacy();
    let alice = Vault::open_shared(&l.file, &l.alice.new, None, "a1").unwrap();
    let old_vk = key_from_vec(&alice.export_vault_key()).unwrap();
    // Bob, still on the version 2 copy, edits offline.
    let bob = Vault::open_shared(&l.file, &l.bob.new, None, "b1").unwrap();
    bob.upsert(login("Badge")).unwrap();

    assert!(alice
        .pq_maintain(vec![l.bob.updated(), l.victor.updated()])
        .unwrap());
    let new_vk = key_from_vec(&alice.export_vault_key()).unwrap();
    assert_ne!(new_vk.as_slice(), old_vk.as_slice());
    let file = bytes(&alice);
    let parsed = parse_file(&file).unwrap();
    // Every record and the key check are sealed with the new key; the old one opens nothing...
    assert!(check_key(&parsed, &new_vk).is_ok());
    assert!(check_key(&parsed, &old_vk).is_err());
    let records = decrypt_records(&parsed.vault_id, &new_vk, parsed.items.clone()).unwrap();
    assert_eq!(records.len(), 2);
    assert!(decrypt_records(&parsed.vault_id, &old_vk, parsed.items.clone()).is_err());
    // ... but is kept as an earlier key, sealed with the new one.
    let earlier = open_previous_keys(&parsed, &new_vk).unwrap();
    assert!(earlier.iter().any(|(k, _)| k.as_slice() == old_vk.as_slice()));

    // The old version 2 file still merges into the upgraded vault: nothing changes.
    let info = alice.shared_info().unwrap();
    let stats = alice.merge_remote(l.file.clone()).unwrap();
    assert_eq!(stats.added, 0);
    assert_eq!(alice.shared_info().unwrap(), info);
    // Bob's copy adopts the version 4 list and keeps his offline edit, re-encrypted.
    bob.merge_remote(file).unwrap();
    assert!(bob.shared_info().unwrap().quantum_resistant);
    let bob_file = bytes(&bob);
    assert!(check_key(&parse_file(&bob_file).unwrap(), &new_vk).is_ok());
    alice.merge_remote(bob_file).unwrap();
    assert_eq!(titles(&alice), ["Badge", "Printer", "Router"]);
    // A copy Bob made on the old key after that (his edits sealed with it) adds nothing.
    let stale = Vault::open_shared(&l.file, &l.bob.new, None, "b9").unwrap();
    stale.upsert(login("Stale")).unwrap();
    alice.merge_remote(bytes(&stale)).unwrap();
    assert!(!titles(&alice).contains(&"Stale".to_string()));
}

#[test]
fn each_member_adds_about_3_kb_to_a_version_4_file() {
    // The same eleven members in a version 2 and a version 4 file.
    let people: Vec<Person> = (0..10).map(|i| Person::new(&format!("acc_p{i:02}"))).collect();
    let alice = Person::new("acc_alice");
    let size = |pq: bool| {
        let me = if pq { &alice.new } else { &alice.old };
        let v = Vault::create_shared(me, SharedKind::Org, None, "a1").unwrap();
        v.change_members_unchecked(
            people
                .iter()
                .map(|p| MemberChange::Add {
                    keys: if pq { p.updated() } else { p.old.public_keys() },
                    role: MemberRole::Edit,
                    group: None,
                })
                .collect(),
        )
        .unwrap();
        // As uploaded: this device's own file also has the changes nobody else confirmed yet.
        v.snapshot().unwrap().0.len()
    };
    let per_member = (size(true) - size(false)) / 11;
    assert!(
        (2900..3400).contains(&per_member),
        "{per_member} bytes per member"
    );
}

/// A home vault for `me` with `people`'s keys pinned (compared with them).
fn home_pinning(me: &UserKeyset, people: &[PublicKeys]) -> Arc<Vault> {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let home = Vault::create_with_kdf("demo master", "home", kdf).unwrap();
    home.store_user_keyset(me).unwrap();
    for k in people {
        home.pin_contact(k.clone(), crate::PERSONAL_SCOPE, &k.fingerprint())
            .unwrap();
    }
    home
}

#[test]
fn a_new_vault_for_people_who_all_updated_is_version_4() {
    let alice = Person::new("acc_alice");
    let bob = Person::new("acc_bob");
    let carol = Person::new("acc_carol");
    // Alice's own keys in the list change nothing.
    let people = vec![alice.updated(), bob.updated(), carol.updated()];
    let v = Vault::create_shared_for(&alice.new, SharedKind::Org, None, "a1", people).unwrap();
    assert!(v.shared_info().unwrap().quantum_resistant);
    for (p, role) in [(&bob, MemberRole::Edit), (&carol, MemberRole::View)] {
        v.add_member_unchecked(p.updated(), role, None).unwrap();
    }
    let file = bytes(&v);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED_PQ);
    assert_xwing_only(&members_of(&file));
    for p in [&bob, &carol] {
        assert!(Vault::open_shared(&file, &p.new, None, "x").is_ok());
    }
    // Nobody named: as create_shared.
    let v = Vault::create_shared_for(&alice.new, SharedKind::Direct, None, "a1", Vec::new())
        .unwrap();
    assert!(v.shared_info().unwrap().quantum_resistant);
}

#[test]
fn a_new_vault_with_someone_on_an_older_passyble_starts_classic_then_upgrades_on_its_own() {
    let alice = Person::new("acc_alice");
    let bob = Person::new("acc_bob");
    let victor = Person::new("acc_victor");
    let people = vec![bob.updated(), victor.old.public_keys()];
    let v = Vault::create_shared_for(&alice.new, SharedKind::Org, None, "a1", people).unwrap();
    assert!(!v.shared_info().unwrap().quantum_resistant);
    v.add_member_unchecked(bob.updated(), MemberRole::Edit, None)
        .unwrap();
    v.add_member_unchecked(victor.old.public_keys(), MemberRole::View, None)
        .unwrap();
    v.upsert(login("Router")).unwrap();
    let file = bytes(&v);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED);
    // Classic wraps only, for everyone (Alice's X-Wing key isn't in a version 2 list).
    let m = members_of(&file);
    assert!(!m.is_pq());
    assert!(m.entries.iter().all(|e| e.kem_pub.is_none()
        && e.wrapped_key.as_ref().is_some_and(|w| w.suite.is_none())));
    // Victor, still on 0.1, opens it; so does Bob.
    assert_eq!(titles(&Vault::open_shared(&file, &victor.old, None, "v0").unwrap()), ["Router"]);
    assert!(Vault::open_shared(&file, &bob.new, None, "b1").is_ok());

    // The page names Victor and offers "Upgrade now"; nothing happens on its own yet.
    let partial = vec![bob.updated(), victor.old.public_keys()];
    let status = v.pq_status(partial.clone()).unwrap();
    assert!(!status.quantum_resistant);
    assert_eq!(status.behind, ["acc_victor"]);
    assert!(status.can_upgrade);
    assert!(!v.pq_maintain(partial).unwrap());

    // Victor updated and published his X-Wing key: the next sync makes it version 4.
    let key_epoch = v.shared_info().unwrap().key_epoch;
    let all = vec![bob.updated(), victor.updated()];
    assert!(v.pq_maintain(all.clone()).unwrap());
    assert!(!v.pq_maintain(all).unwrap());
    let info = v.shared_info().unwrap();
    assert!(info.quantum_resistant);
    assert_eq!(info.key_epoch, key_epoch + 1);
    assert!(info.members.iter().all(|m| !m.waiting));
    let file = bytes(&v);
    assert_eq!(parse_file(&file).unwrap().version, VERSION_SHARED_PQ);
    assert_xwing_only(&members_of(&file));
    for p in [&bob, &victor] {
        assert_eq!(titles(&Vault::open_shared(&file, &p.new, None, "x").unwrap()), ["Router"]);
    }

    // It never goes back: someone else on 0.1 is asked to update.
    let dan = Person::new("acc_dan");
    assert!(err_is(
        v.add_member_unchecked(dan.old.public_keys(), MemberRole::Edit, None),
        "share.needs_update"
    ));
    assert!(v.shared_info().unwrap().quantum_resistant);
}

#[test]
fn upgrade_now_is_offered_for_a_new_classic_vault() {
    let alice = Person::new("acc_alice");
    let victor = Person::new("acc_victor");
    let v = Vault::create_shared_for(
        &alice.new,
        SharedKind::Direct,
        None,
        "a1",
        vec![victor.old.public_keys()],
    )
    .unwrap();
    v.add_member_unchecked(victor.old.public_keys(), MemberRole::Edit, None)
        .unwrap();
    let directory = vec![victor.old.public_keys()];
    assert!(v.pq_status(directory.clone()).unwrap().can_upgrade);
    let info = v.pq_upgrade_now(directory).unwrap();
    assert!(info.quantum_resistant);
    assert!(info.members.iter().find(|m| m.account == "acc_victor").unwrap().waiting);
    assert!(err_is(
        Vault::open_shared(&bytes(&v), &victor.old, None, "v0"),
        "share.waiting_update"
    ));
    // Back once he has updated.
    assert!(v.pq_maintain(vec![victor.updated()]).unwrap());
    assert!(Vault::open_shared(&bytes(&v), &victor.new, None, "v1").is_ok());
}

#[test]
fn a_group_sync_adds_people_on_older_apps_to_a_classic_vault_only() {
    let alice = Person::new("acc_alice");
    let erin = Person::new("acc_erin");
    let frank = Person::new("acc_frank");
    let home = home_pinning(&alice.new, &[erin.updated(), frank.old.public_keys()]);
    let group = || {
        vec![
            crate::GroupMember {
                keys: erin.updated(),
                role: MemberRole::View,
            },
            crate::GroupMember {
                keys: frank.old.public_keys(),
                role: MemberRole::Edit,
            },
        ]
    };
    let accounts = |info: &crate::SharedInfo| -> Vec<String> {
        info.members.iter().map(|m| m.account.clone()).collect()
    };
    // Classic (Frank was among the first members): both are added, with classic wraps.
    let classic = Vault::create_shared_for(
        &alice.new,
        SharedKind::Org,
        None,
        "a1",
        vec![erin.updated(), frank.old.public_keys()],
    )
    .unwrap();
    let info = classic.sync_group("grp_ops", group(), &home).unwrap().unwrap();
    assert!(!info.quantum_resistant);
    assert_eq!(accounts(&info), ["acc_alice", "acc_erin", "acc_frank"]);
    assert!(Vault::open_shared(&bytes(&classic), &frank.old, None, "f0").is_ok());
    // Version 4: Frank waits outside until he updates; a later sync adds him.
    let pq = Vault::create_shared_for(&alice.new, SharedKind::Org, None, "a1", vec![erin.updated()])
        .unwrap();
    let info = pq.sync_group("grp_ops", group(), &home).unwrap().unwrap();
    assert!(info.quantum_resistant);
    assert_eq!(accounts(&info), ["acc_alice", "acc_erin"]);
    assert!(pq.sync_group("grp_ops", group(), &home).unwrap().is_none());
    let home = home_pinning(&alice.new, &[erin.updated(), frank.updated()]);
    let updated = vec![
        crate::GroupMember {
            keys: erin.updated(),
            role: MemberRole::View,
        },
        crate::GroupMember {
            keys: frank.updated(),
            role: MemberRole::Edit,
        },
    ];
    let info = pq.sync_group("grp_ops", updated, &home).unwrap().unwrap();
    assert_eq!(accounts(&info), ["acc_alice", "acc_erin", "acc_frank"]);
    assert_xwing_only(&members_of(&bytes(&pq)));
}
