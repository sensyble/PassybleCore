//! The sealed handover of a shared vault: Mia manages a Team's vault alone, Olga owns the Team, Ed
//! edits and Vic views. Who may make one, who may open one, and the ways around a refusal. Demo
//! accounts and passwords only.

use super::*;
use crate::share::members::{unwrap_member_key, MemberWrap};
use crate::share::UserKeyset;
use crate::vault::{check_key, VaultFile};
use crate::{Item, KdfParams, MemberChange, SharedKind};
use serde_json::Value;

const ORG: &str = "grp_acme";
const MIA: &str = "acc_mia";
const OLGA: &str = "acc_olga";
const ED: &str = "acc_ed";
const VIC: &str = "acc_vic";

fn keys(account: &str) -> UserKeyset {
    UserKeyset::generate(account).unwrap()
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

fn json(file: &[u8]) -> Value {
    serde_json::from_slice(file).unwrap()
}

fn to_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn parsed(file: &[u8]) -> VaultFile {
    parse_file(file).unwrap()
}

fn titles(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v.items().into_iter().map(|i| i.title).collect();
    t.sort();
    t
}

/// The text of `r`'s error; panics on `Ok`.
fn error_of(r: Result<impl std::fmt::Debug>) -> PassError {
    match r {
        Err(e) => e,
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}

fn err_is(r: Result<impl std::fmt::Debug>, key: &str) -> bool {
    let text = match error_of(r) {
        PassError::Crypto(t)
        | PassError::Conflict(t)
        | PassError::InvalidInput(t)
        | PassError::NotFound(t)
        | PassError::Corrupt(t) => t,
        other => format!("{other:?}"),
    };
    let is = crate::i18n::core_message_is(text.clone(), key.to_string());
    if !is {
        eprintln!("expected {key}, got {text:?}");
    }
    is
}

fn home_of(me: &UserKeyset, pinned: &[&UserKeyset]) -> Arc<Vault> {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let home = Vault::create_with_kdf("demo master", "home", kdf).unwrap();
    home.store_user_keyset(me).unwrap();
    for p in pinned {
        pin(&home, p);
    }
    home
}

fn pin(home: &Vault, who: &UserKeyset) {
    let keys = who.public_keys();
    home.pin_contact(keys.clone(), PERSONAL_SCOPE, &keys.fingerprint())
        .unwrap();
}

fn choice(decision: HandoverDecision, owner: &UserKeyset) -> HandoverChoice {
    HandoverChoice {
        choice: decision,
        owner: owner.account().to_string(),
        owner_fingerprint: owner.fingerprint(),
        at: 1_766_000_000_000,
    }
}

fn allow(home: &Vault, owner: &UserKeyset) {
    home.set_handover_choice(ORG, choice(HandoverDecision::Allow, owner))
        .unwrap();
}

struct Team {
    mia: UserKeyset,
    olga: UserKeyset,
    ed: UserKeyset,
    vic: UserKeyset,
    /// Mia's: Olga pinned and allowed.
    mia_home: Arc<Vault>,
    olga_home: Arc<Vault>,
    vault: Arc<Vault>,
}

/// `pq`: a version 4 vault; else version 2, since Vic is still on Passyble 0.1. `owner_role`: Olga's
/// role in the vault before, through a department; `None`: she isn't in it.
fn team_with(pq: bool, owner_role: Option<MemberRole>) -> Team {
    let (mia, olga, ed) = (keys(MIA), keys(OLGA), keys(ED));
    let vic = if pq {
        keys(VIC)
    } else {
        keys(VIC).without_kem_seeds()
    };
    let vault = Vault::create_shared_for(
        &mia,
        SharedKind::Org,
        Some(ORG.into()),
        "mia-laptop",
        vec![ed.public_keys(), vic.public_keys()],
    )
    .unwrap();
    let add = |k: &UserKeyset, role, group: Option<&str>| MemberChange::Add {
        keys: k.public_keys(),
        role,
        group: group.map(str::to_string),
    };
    let mut changes = vec![
        add(&ed, MemberRole::Edit, None),
        add(&vic, MemberRole::View, None),
    ];
    if let Some(role) = owner_role {
        changes.push(add(&olga, role, Some("grp_office")));
    }
    vault.change_members_unchecked(changes).unwrap();
    vault.upsert(login("Router")).unwrap();
    assert_eq!(vault.shared_info().unwrap().quantum_resistant, pq);
    let mia_home = home_of(&mia, &[&olga]);
    allow(&mia_home, &olga);
    Team {
        olga_home: home_of(&olga, &[]),
        mia,
        olga,
        ed,
        vic,
        mia_home,
        vault,
    }
}

fn team() -> Team {
    team_with(true, None)
}

impl Team {
    fn create(&self) -> Result<VaultHandoverCreated> {
        self.vault
            .handover_create(self.olga.public_keys(), &self.mia_home)
    }

    fn open(&self, file: &[u8], made: &VaultHandoverCreated) -> Result<Arc<Vault>> {
        self.open_as(file, &made.handover, &made.release_secret, &self.olga_home)
    }

    fn open_as(
        &self,
        file: &[u8],
        h: &VaultHandover,
        secret: &str,
        home: &Vault,
    ) -> Result<Arc<Vault>> {
        Vault::open_handover(file.to_vec(), h.clone(), secret, home, OLGA, "olga-pc")
    }
}

// Opening after the departure.

#[test]
fn the_owner_takes_over_with_a_new_key() {
    for pq in [true, false] {
        for owner_role in [None, Some(MemberRole::View), Some(MemberRole::Edit)] {
            let t = team_with(pq, owner_role);
            let file = bytes(&t.vault);
            let before = t.vault.shared_info().unwrap();
            let made = t.create().unwrap();
            assert!(
                !t.vault.is_dirty(),
                "making one changes nothing in the vault"
            );
            assert_eq!(t.vault.shared_info().unwrap(), before);
            assert!(t.vault.handover_current(made.handover.clone()));
            let size = serde_json::to_vec(&made.handover).unwrap().len();
            assert!(size <= 16 * 1024, "{size} bytes, the service takes 16 KB");

            let olga = t.open(&file, &made).unwrap();
            assert_eq!(titles(&olga), ["Router"]);
            let info = olga.shared_info().unwrap();
            assert_eq!(info.role, MemberRole::Manage);
            assert_eq!(info.quantum_resistant, pq);
            assert_eq!(info.signed_by, OLGA);
            assert_eq!(info.epoch, before.epoch + 2, "Mia's list, then Olga's");
            assert_eq!(info.key_epoch, before.key_epoch + 1);
            assert!(info.anchored);
            let members: Vec<(&str, MemberRole, Option<&str>)> = info
                .members
                .iter()
                .map(|m| (m.account.as_str(), m.role, m.group.as_deref()))
                .collect();
            assert_eq!(
                members,
                [
                    (ED, MemberRole::Edit, None),
                    (OLGA, MemberRole::Manage, None),
                    (VIC, MemberRole::View, None),
                ]
            );
            assert!(olga.take_members_notice().unwrap().rotated_after_leave);
            assert!(olga.is_dirty(), "to be saved and uploaded");

            // The key Mia knows doesn't open the new file, and she isn't in it.
            let after = bytes(&olga);
            assert!(check_key(&parsed(&after), &t.vault.lock().vk).is_err());
            assert!(err_is(
                Vault::open_shared(&after, &t.mia, None, "mia"),
                "share.not_a_member"
            ));
            assert!(err_is(t.vault.merge_remote(after.clone()), "share.removed"));

            // Olga really manages: she signs a list the others accept.
            olga.set_member_role(VIC, MemberRole::Edit).unwrap();
            let vic = Vault::open_shared(&bytes(&olga), &t.vic, None, "vic").unwrap();
            assert_eq!(vic.shared_role(), Some(MemberRole::Edit));
            assert_eq!(titles(&vic), ["Router"]);
        }
    }
}

#[test]
fn an_owner_whose_listed_keys_are_old_gets_it_for_the_keys_mia_compared() {
    let mut t = team_with(true, Some(MemberRole::View));
    // Olga set up new keys; Mia compared them, but the vault still lists the old ones.
    t.olga = keys(OLGA);
    t.olga_home = home_of(&t.olga, &[]);
    pin(&t.mia_home, &t.olga);
    allow(&t.mia_home, &t.olga);
    let made = t.create().unwrap();
    let olga = t.open(&bytes(&t.vault), &made).unwrap();
    assert_eq!(olga.shared_role(), Some(MemberRole::Manage));
}

#[test]
fn members_devices_follow_the_new_list_through_the_ordinary_path() {
    for pq in [true, false] {
        let t = team_with(pq, None);
        let file = bytes(&t.vault);
        let ed_home = home_of(&t.ed, &[]);
        // Ed's copy from before, and what his devices remember about it.
        let ed = Vault::open_shared_with_home(file.clone(), &ed_home, ED, "ed-pc").unwrap();
        let trust = ed.share_trust().unwrap();
        // Vic's device last saw an older list than the handover follows.
        t.vault.set_member_role(VIC, MemberRole::Edit).unwrap();
        let file = bytes(&t.vault);
        let made = t.create().unwrap();
        let olga = t.open(&file, &made).unwrap();
        let after = bytes(&olga);

        // Opening it afresh, with and without what he remembers.
        for trust in [None, Some(&trust)] {
            let again = Vault::open_shared(&after, &t.ed, trust, "ed-phone").unwrap();
            assert_eq!(again.shared_role(), Some(MemberRole::Edit));
            assert_eq!(titles(&again), ["Router"]);
        }
        // His open copy, with an edit he hasn't uploaded, follows it and keeps the edit.
        ed.upsert(login("Printer")).unwrap();
        ed.merge_remote(after).unwrap();
        assert_eq!(ed.shared_info().unwrap().signed_by, OLGA);
        assert!(ed_home.remember_trust_of(&ed).unwrap());
        olga.merge_remote(bytes(&ed)).unwrap();
        assert_eq!(titles(&olga), ["Printer", "Router"]);
    }
}

/// The names of every field in `v`, for comparing two files' shapes.
fn shape(v: &Value, at: &str, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::Object(map) => {
            for (k, v) in map {
                shape(v, &format!("{at}.{k}"), out);
            }
        }
        Value::Array(list) => {
            for v in list {
                shape(v, &format!("{at}[]"), out);
            }
        }
        _ => {
            out.insert(at.to_string());
        }
    }
}

#[test]
fn the_new_file_has_no_field_an_ordinary_change_of_manager_would_not_write() {
    for pq in [true, false] {
        // The ordinary way: Mia makes Olga manager and leaves, Olga's device makes a new key.
        let t = team_with(pq, None);
        t.vault
            .add_member_unchecked(t.olga.public_keys(), MemberRole::Manage, None)
            .unwrap();
        t.vault.leave_shared().unwrap();
        let ordinary = Vault::open_shared(&bytes(&t.vault), &t.olga, None, "olga-pc").unwrap();
        let t = team_with(pq, None);
        let made = t.create().unwrap();
        let handed = t.open(&bytes(&t.vault), &made).unwrap();
        let shape_of = |v: &Vault| {
            let file = json(&bytes(v));
            let mut out = std::collections::BTreeSet::new();
            shape(&file["members"], "members", &mut out);
            shape(&file["genesis"], "genesis", &mut out);
            (file["version"].clone(), out)
        };
        assert_eq!(shape_of(&handed), shape_of(&ordinary));
    }
}

#[test]
fn a_vault_with_a_long_history_is_handed_over() {
    let t = team_with(false, None);
    let ed_before = Vault::open_shared(&bytes(&t.vault), &t.ed, None, "ed").unwrap();
    for i in 0..MAX_CHAIN + 3 {
        let role = [MemberRole::Edit, MemberRole::View][i % 2];
        t.vault.set_member_role(VIC, role).unwrap();
        if i == 10 {
            ed_before.merge_remote(bytes(&t.vault)).unwrap();
        }
    }
    let made = t.create().unwrap();
    let olga = t.open(&bytes(&t.vault), &made).unwrap();
    assert_eq!(
        parsed(&bytes(&olga)).members.unwrap().chain.len(),
        MAX_CHAIN
    );
    ed_before.merge_remote(bytes(&olga)).unwrap();
    assert_eq!(ed_before.shared_info().unwrap().signed_by, OLGA);
}

#[test]
fn a_second_device_or_a_repeat_opens_the_finished_vault() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let first = t.open(&file, &made).unwrap();
    // The upload met a newer version (Ed's edit): nothing was remembered, so the owner's app
    // downloads again and starts over, and the edit is there.
    assert!(t.olga_home.stored_share_trust(&first.vault_id()).is_none());
    let ed = Vault::open_shared(&file, &t.ed, None, "ed").unwrap();
    ed.upsert(login("Printer")).unwrap();
    let first = t.open(&bytes(&ed), &made).unwrap();
    assert_eq!(titles(&first), ["Printer", "Router"]);
    t.olga_home.remember_trust_of(&first).unwrap();

    // Olga's phone got the same handover and comes second: not stale, and no second new key.
    let uploaded = bytes(&first);
    for home in [&t.olga_home, &home_of(&t.olga, &[])] {
        let second = t
            .open_as(&uploaded, &made.handover, &made.release_secret, home)
            .unwrap();
        assert_eq!(second.shared_info(), first.shared_info());
        assert!(second.take_members_notice().is_none());
    }
    // Also after Olga changed the list again.
    first.remove_member(VIC).unwrap();
    assert!(t.open(&bytes(&first), &made).is_ok());
}

// The refusals.

/// `r` failed with `key`, and Mia's vault is as it was.
fn refused(t: &Team, r: Result<VaultHandoverCreated>, key: &str) -> bool {
    let info = t.vault.shared_info().unwrap();
    err_is(r, key) && info.epoch == 2 && info.key_epoch == 1
}

#[test]
fn nothing_is_made_without_the_members_own_allow() {
    for pq in [true, false] {
        let t = team_with(pq, None);
        let olga = t.olga.public_keys();
        let stranger = keys("acc_nina");
        let not_allowed = "share.handover_not_allowed";

        // Never asked: Olga is pinned, but there is no choice.
        let home = home_of(&t.mia, &[&t.olga, &stranger]);
        assert!(home.handover_choice(ORG).is_none());
        let with = |home: &Vault| t.vault.handover_create(olga.clone(), home);
        assert!(refused(&t, with(&home), not_allowed));

        // Refused.
        home.set_handover_choice(ORG, choice(HandoverDecision::Refuse, &t.olga))
            .unwrap();
        assert!(refused(&t, with(&home), not_allowed));

        // Allowed, for another owner: neither the new owner nor the old one named by the service.
        allow(&home, &stranger);
        assert!(refused(&t, with(&home), not_allowed));

        // Allowed for Olga, but with other keys than hers now.
        let mut other_keys = choice(HandoverDecision::Allow, &t.olga);
        other_keys.owner_fingerprint = stranger.fingerprint();
        home.set_handover_choice(ORG, other_keys).unwrap();
        assert!(refused(&t, with(&home), not_allowed));

        // Allowed in another Team.
        let home = home_of(&t.mia, &[&t.olga]);
        home.set_handover_choice("grp_other", choice(HandoverDecision::Allow, &t.olga))
            .unwrap();
        assert!(refused(&t, with(&home), not_allowed));

        // Allowed, then refused; and a choice taken away.
        allow(&home, &t.olga);
        assert!(with(&home).is_ok());
        home.set_handover_choice(ORG, choice(HandoverDecision::Refuse, &t.olga))
            .unwrap();
        assert!(refused(&t, with(&home), not_allowed));
        home.put_setting(&setting_key(CHOICE_SETTING, ORG), None)
            .unwrap();
        assert!(refused(&t, with(&home), not_allowed));

        // The right record for Olga allows again: the refusals above were about the choice.
        allow(&home, &t.olga);
        assert!(with(&home).is_ok());
    }
}

#[test]
fn a_choice_that_is_not_fully_understood_allows_nothing() {
    let t = team();
    let good = serde_json::to_value(choice(HandoverDecision::Allow, &t.olga)).unwrap();
    assert_eq!(good["choice"], "allow");
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        v.to_string()
    };
    for raw in [
        String::new(),
        "allow".into(),
        "true".into(),
        "{}".into(),
        edit(&|v| v["choice"] = "Allow".into()),
        edit(&|v| v["choice"] = "maybe".into()),
        edit(&|v| v["choice"] = true.into()),
        edit(&|v| v["except"] = serde_json::json!(["vault-1"])),
        edit(&|v| {
            v.as_object_mut().unwrap().remove("owner");
        }),
        edit(&|v| {
            v.as_object_mut().unwrap().remove("owner_fingerprint");
        }),
        edit(&|v| v["owner_fingerprint"] = "".into()),
    ] {
        t.mia_home
            .put_setting(&setting_key(CHOICE_SETTING, ORG), Some(raw.clone()))
            .unwrap();
        assert!(
            refused(&t, t.create(), "share.handover_not_allowed"),
            "{raw}"
        );
    }
}

#[test]
fn the_choice_counts_only_in_the_members_own_home_vault() {
    let t = team();
    let olga = t.olga.public_keys();
    // Somebody else's vault with an "allow" in it, the owner's own included.
    for other in [&t.ed, &t.olga] {
        let home = home_of(other, &[&t.olga]);
        allow(&home, &t.olga);
        assert!(refused(
            &t,
            t.vault.handover_create(olga.clone(), &home),
            "share.no_keyset"
        ));
    }
    // A keyset under Mia's account id that isn't hers.
    let home = home_of(&keys(MIA), &[&t.olga]);
    allow(&home, &t.olga);
    assert!(refused(
        &t,
        t.vault.handover_create(olga.clone(), &home),
        "share.no_keyset"
    ));
    // A shared vault, which others can write, holds no choice and counts for none.
    assert!(err_is(
        t.vault
            .set_handover_choice(ORG, choice(HandoverDecision::Allow, &t.olga)),
        "share.keys_in_shared"
    ));
    let json = serde_json::to_string(&choice(HandoverDecision::Allow, &t.olga)).unwrap();
    t.vault
        .put_setting(&setting_key(CHOICE_SETTING, ORG), Some(json))
        .unwrap();
    assert!(t.vault.handover_choice(ORG).is_none());
    assert!(refused(
        &t,
        t.vault.handover_create(olga.clone(), &t.vault),
        "share.keys_in_shared"
    ));
    // Someone who may only look at Mia's home vault (emergency access) prepares nothing.
    t.mia_home.lock().read_only = true;
    assert!(refused(&t, t.create(), "emergency.view_only"));
    assert!(err_is(
        t.mia_home
            .set_handover_choice(ORG, choice(HandoverDecision::Allow, &t.olga)),
        "emergency.view_only"
    ));
}

#[test]
fn the_owners_keys_must_be_the_ones_the_member_compared() {
    let t = team();
    let olga = t.olga.public_keys();
    // Allowed, but never compared: no trust on first use.
    let home = home_of(&t.mia, &[]);
    allow(&home, &t.olga);
    assert!(refused(
        &t,
        t.vault.handover_create(olga.clone(), &home),
        "share.keys_not_verified"
    ));
    // A breached service offers its own keys for Olga, and the choice was made for those.
    let fake = keys(OLGA);
    allow(&t.mia_home, &fake);
    assert!(refused(
        &t,
        t.vault.handover_create(fake.public_keys(), &t.mia_home),
        "share.keys_changed"
    ));
    // Olga's keys with a signature that doesn't verify.
    allow(&t.mia_home, &t.olga);
    let mut broken = olga.clone();
    broken.sig = fake.public_keys().sig;
    assert!(refused(
        &t,
        t.vault.handover_create(broken, &t.mia_home),
        "share.bad_keys"
    ));
    // Unpinned again.
    t.mia_home.unpin_contact(OLGA, PERSONAL_SCOPE).unwrap();
    assert!(refused(&t, t.create(), "share.keys_not_verified"));
}

#[test]
fn only_the_one_manager_of_a_teams_vault_makes_one() {
    let t = team();
    let file = bytes(&t.vault);
    // Ed and Vic, whatever their own home vaults say.
    for (who, account) in [(&t.ed, ED), (&t.vic, VIC)] {
        let home = home_of(who, &[&t.olga]);
        allow(&home, &t.olga);
        let copy = Vault::open_shared_with_home(file.clone(), &home, account, "pc").unwrap();
        assert!(err_is(
            copy.handover_create(t.olga.public_keys(), &home),
            "share.not_manager"
        ));
    }
    // To herself, also under another account id of hers.
    for me in [t.mia.clone(), t.mia.with_account("mia@server").unwrap()] {
        allow(&t.mia_home, &me);
        assert!(refused(
            &t,
            t.vault.handover_create(me.public_keys(), &t.mia_home),
            "share.handover_to_self"
        ));
    }
    allow(&t.mia_home, &t.olga);
    // Another manager is there, Olga herself included.
    t.vault.set_member_role(ED, MemberRole::Manage).unwrap();
    assert!(err_is(t.create(), "share.handover_other_manager"));
    let t = team_with(true, Some(MemberRole::Manage));
    assert!(err_is(t.create(), "share.handover_other_manager"));
    // A personal vault, and a shared vault outside a Team.
    assert!(err_is(
        t.mia_home
            .handover_create(t.olga.public_keys(), &t.mia_home),
        "share.not_shared"
    ));
    let no_team = Vault::create_shared(&t.mia, SharedKind::Direct, None, "mia").unwrap();
    assert!(err_is(
        no_team.handover_create(t.olga.public_keys(), &t.mia_home),
        "share.handover_no_team"
    ));
}

#[test]
fn a_quantum_resistant_vault_is_never_wrapped_for_classic_keys() {
    let t = team();
    let old = t.olga.without_kem_seeds();
    assert!(refused(
        &t,
        t.vault.handover_create(old.public_keys(), &t.mia_home),
        "share.needs_update"
    ));
    // The service strips or swaps the key: the same.
    let mut swapped = t.olga.public_keys();
    swapped.kem_pub = keys(OLGA).public_keys().kem_pub;
    assert!(refused(
        &t,
        t.vault.handover_create(swapped, &t.mia_home),
        "share.needs_update"
    ));
    // In a classic vault an owner on 0.1 is fine.
    let mut t = team_with(false, None);
    t.olga = old;
    t.mia_home = home_of(&t.mia, &[&t.olga]);
    allow(&t.mia_home, &t.olga);
    t.olga_home = home_of(&t.olga, &[]);
    let made = t.create().unwrap();
    assert!(t.open(&bytes(&t.vault), &made).is_ok());
}

// What doesn't open.

#[test]
fn it_opens_only_with_its_secret_and_the_owners_keys() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let other = t.create().unwrap();
    assert_ne!(made.release_secret, other.release_secret);
    let h = &made.handover;
    let invalid = "share.handover_invalid";
    // Before the release: no secret, a guess, another handover's.
    for secret in ["", "x", &b64_encode(&[7u8; 32]), &other.release_secret] {
        assert!(err_is(t.open_as(&file, h, secret, &t.olga_home), invalid));
    }
    // Someone with the secret and other keys: under Olga's account id, or as themselves.
    let fake_home = home_of(&keys(OLGA), &[]);
    assert!(err_is(
        t.open_as(&file, h, &made.release_secret, &fake_home),
        "share.keys_mismatch"
    ));
    let ed_home = home_of(&t.ed, &[]);
    assert!(err_is(
        Vault::open_handover(
            file.clone(),
            h.clone(),
            &made.release_secret,
            &ed_home,
            ED,
            "ed"
        ),
        invalid
    ));
    assert!(err_is(
        Vault::open_handover(
            file.clone(),
            h.clone(),
            &made.release_secret,
            &ed_home,
            OLGA,
            "e"
        ),
        "share.no_keyset"
    ));
    // A device that hasn't synced Olga's X-Wing seed yet can try again later.
    let behind = home_of(&t.olga.without_kem_seeds(), &[]);
    assert!(err_is(
        t.open_as(&file, h, &made.release_secret, &behind),
        "share.pq_keys_missing"
    ));
    // Nothing above changed the owner's home vault, and the real thing still opens.
    assert!(t.olga_home.stored_share_trust(&h.vault_id).is_none());
    assert!(t.open(&file, &made).is_ok());
}

#[test]
fn every_field_is_protected() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let other = t.create().unwrap();
    let good = serde_json::to_value(&made.handover).unwrap();
    let fields: Vec<String> = good.as_object().unwrap().keys().cloned().collect();
    assert_eq!(fields.len(), 12);
    for field in &fields {
        let mut bad = good.clone();
        bad[field] = match (field.as_str(), &good[field]) {
            ("blob", Value::String(s)) => {
                let mut blob = b64_decode(s).unwrap();
                let last = blob.len() - 1;
                blob[last] ^= 1;
                b64_encode(&blob).into()
            }
            ("to", _) => ED.into(),
            (_, Value::String(s)) => format!("{s}x").into(),
            (_, n) => (n.as_i64().unwrap() + 1).into(),
        };
        let bad: VaultHandover = serde_json::from_value(bad).unwrap();
        let r = t.open_as(&file, &bad, &made.release_secret, &t.olga_home);
        let expected = match field.as_str() {
            "v" => "vault.unsupported_version",
            _ => "share.handover_invalid",
        };
        assert!(err_is(r, expected), "{field}");
    }
    // The blob of another handover of the same vault, with either secret.
    let mut mixed = made.handover.clone();
    mixed.blob = other.handover.blob.clone();
    for secret in [&made.release_secret, &other.release_secret] {
        assert!(err_is(
            t.open_as(&file, &mixed, secret, &t.olga_home),
            "share.handover_invalid"
        ));
    }
    // Cut short.
    for blob in ["", "AAAA", &made.handover.blob[..64]] {
        let mut cut = made.handover.clone();
        cut.blob = blob.into();
        assert!(err_is(
            t.open_as(&file, &cut, &made.release_secret, &t.olga_home),
            "share.handover_invalid"
        ));
    }
}

/// The service knows the release secret, so it can seal a blob of its own. The member's signature
/// is what it can't make.
#[test]
fn the_service_cannot_make_or_change_one_with_the_secret_it_keeps() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let contents = || handover::open(&made.handover, &made.release_secret).unwrap();
    let reseal = |h: VaultHandover, c: HandoverContents| handover::seal(h, &c).unwrap();
    let opens = |m: &VaultHandoverCreated| t.open(&file, m);
    // Resealed as it was, it opens: the failures below are about what was changed.
    assert!(opens(&reseal(made.handover.clone(), contents())).is_ok());

    // Another sender, Team, list, key or time of the list than the ones it holds.
    let edits: [fn(&mut VaultHandover); 5] = [
        |h| h.from = "acc_ed".into(),
        |h| h.from = h.to.clone(),
        |h| h.org = "grp_other".into(),
        |h| h.base_epoch += 1,
        |h| h.key_epoch += 1,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut h = made.handover.clone();
        edit(&mut h);
        assert!(
            err_is(opens(&reseal(h, contents())), "share.handover_invalid"),
            "{i}"
        );
    }

    // Another list: signed by someone who manages nothing, by nobody, or with a changed entry.
    let base = parsed(&file).members.unwrap();
    let digest = |c: &CertFile| {
        let genesis = t
            .vault
            .lock()
            .shared
            .as_ref()
            .unwrap()
            .genesis_digest
            .clone();
        cert_digest(&made.handover.vault_id, &genesis, c).unwrap()
    };
    assert_eq!(digest(&base.cert), made.handover.base_digest);
    let mut c = contents();
    c.cert.signed_by = ED.into();
    assert!(err_is(
        opens(&reseal(made.handover.clone(), c)),
        "share.handover_invalid"
    ));
    let mut c = contents();
    c.cert.sig = base.cert.sig.clone();
    assert!(err_is(
        opens(&reseal(made.handover.clone(), c)),
        "share.handover_invalid"
    ));
    let changes: [fn(&mut MemberFile); 5] = [
        |e| e.role = "edit".into(),
        |e| e.group = Some("grp_office".into()),
        |e| e.added_by = "acc_ed".into(),
        |e| e.sig_pub = e.enc_pub.clone(),
        |e| {
            e.wrapped_key = Some(MemberWrap {
                ct: String::new(),
                ..e.wrapped_key.clone().unwrap()
            })
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut c = contents();
        change(&mut c.entry);
        assert!(
            err_is(
                opens(&reseal(made.handover.clone(), c)),
                "share.handover_invalid"
            ),
            "{i}"
        );
    }
    // Ed, an editor with the vault key, signs himself an owner's list and addresses it to Olga.
    let (genesis_digest, vk) = {
        let inner = t.vault.lock();
        let shared = inner.shared.as_ref().unwrap();
        (shared.genesis_digest.clone(), inner.vk.clone())
    };
    let ed_signs = sign_members(
        &made.handover.vault_id,
        &genesis_digest,
        &t.ed,
        Some(&base),
        vec![contents().entry],
        1,
        &vk,
        true,
    );
    let mut c = contents();
    c.cert = ed_signs.unwrap().cert;
    assert!(err_is(
        opens(&reseal(made.handover.clone(), c)),
        "share.handover_invalid"
    ));
}

#[test]
fn a_doctored_file_opens_nothing() {
    let t = team();
    let made = t.create().unwrap();
    let file = bytes(&t.vault);
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut v = json(&file);
        edit(&mut v);
        t.open(&to_bytes(&v), &made)
    };
    // Mia dropped from the list the handover follows.
    let r = with(&|v| {
        v["members"]["entries"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["account"] != MIA);
    });
    assert!(err_is(r, "share.members_invalid"));
    // The chain cut, so the list no longer reaches the vault's creation.
    let r = with(&|v| {
        v["members"].as_object_mut().unwrap().remove("chain");
    });
    assert!(err_is(r, "share.members_invalid"));
    // Another vault of Mia's, and her home vault.
    let other = team();
    assert!(err_is(
        t.open(&bytes(&other.vault), &made),
        "emergency.wrong_vault"
    ));
    assert!(err_is(
        t.open(&bytes(&t.mia_home), &made),
        "emergency.wrong_vault"
    ));
    let mut same_id = json(&bytes(&t.mia_home));
    same_id["vault_id"] = made.handover.vault_id.clone().into();
    assert!(err_is(
        t.open(&to_bytes(&same_id), &made),
        "share.not_shared"
    ));
    assert!(t.open(b"not a vault", &made).is_err());
    // Another vault made under the same id, once Olga's devices know the real one.
    let t2 = team_with(true, Some(MemberRole::View));
    let file2 = bytes(&t2.vault);
    let made2 = t2.create().unwrap();
    Vault::open_shared_with_home(file2.clone(), &t2.olga_home, OLGA, "olga").unwrap();
    let mut fake = json(&file2);
    fake["genesis"] = json(&file)["genesis"].clone();
    assert!(t2.open(&to_bytes(&fake), &made2).is_err());
    assert!(t2.open(&file2, &made2).is_ok());
}

// Stale handovers.

#[test]
fn any_later_list_or_key_makes_it_stale() {
    type Change = fn(&Team);
    let changes: [(&str, Change); 7] = [
        ("someone added", |t| {
            t.vault
                .add_member_unchecked(keys("acc_dan").public_keys(), MemberRole::View, None)
                .map(drop)
                .unwrap()
        }),
        ("a role", |t| {
            t.vault
                .set_member_role(ED, MemberRole::View)
                .map(drop)
                .unwrap()
        }),
        ("a second manager", |t| {
            t.vault
                .set_member_role(ED, MemberRole::Manage)
                .map(drop)
                .unwrap()
        }),
        ("a group", |t| {
            let change = MemberChange::SetGroup {
                account: ED.into(),
                group: Some("grp_eng".into()),
            };
            t.vault.change_members(vec![change]).map(drop).unwrap()
        }),
        ("someone removed", |t| {
            t.vault.remove_member(ED).map(drop).unwrap()
        }),
        ("new keys of a member", |t| {
            let change = MemberChange::ReplaceKeys {
                keys: keys(ED).public_keys(),
            };
            t.vault
                .change_members_unchecked(vec![change])
                .map(drop)
                .unwrap()
        }),
        ("a new vault key", |t| {
            t.vault.rotate_shared_key().map(drop).unwrap()
        }),
    ];
    for (what, change) in changes {
        let t = team();
        let old = bytes(&t.vault);
        let made = t.create().unwrap();
        // Items don't matter.
        t.vault.upsert(login("Printer")).unwrap();
        assert!(t.vault.handover_current(made.handover.clone()));
        change(&t);
        assert!(!t.vault.handover_current(made.handover.clone()), "{what}");
        let new = bytes(&t.vault);
        assert!(
            err_is(t.open(&new, &made), "share.handover_stale"),
            "{what}"
        );
        assert_eq!(bytes(&t.vault), new);
        // A new handover follows the new list; with the file from before it, the download is what
        // is old, not the handover.
        if what != "a second manager" {
            let again = t.create().unwrap();
            assert!(
                err_is(t.open(&old, &again), "share.members_rollback"),
                "{what}"
            );
            assert!(t.open(&new, &again).is_ok(), "{what}");
        }
    }
    // The upgrade to a quantum-resistant vault.
    let t = team_with(false, None);
    let made = t.create().unwrap();
    t.vault
        .pq_upgrade_now(vec![t.ed.public_keys(), t.olga.public_keys()])
        .unwrap();
    assert!(!t.vault.handover_current(made.handover.clone()));
    assert!(err_is(
        t.open(&bytes(&t.vault), &made),
        "share.handover_stale"
    ));
}

#[test]
fn it_is_current_only_for_its_vault_and_its_member() {
    let t = team();
    let h = t.create().unwrap().handover;
    assert!(!team().vault.handover_current(h.clone()));
    assert!(!t.mia_home.handover_current(h.clone()));
    let ed = Vault::open_shared(&bytes(&t.vault), &t.ed, None, "ed").unwrap();
    assert!(!ed.handover_current(h.clone()));
    let mut later = h.clone();
    later.v = 2;
    assert!(!t.vault.handover_current(later));
    // Mia's other device sees it as current too.
    let phone = Vault::open_shared(&bytes(&t.vault), &t.mia, None, "mia-phone").unwrap();
    assert!(phone.handover_current(h));
}

#[test]
fn after_a_withdrawal_and_a_new_key_a_kept_copy_is_worthless() {
    let t = team();
    let made = t.create().unwrap();
    t.mia_home
        .set_handover_choice(ORG, choice(HandoverDecision::Refuse, &t.olga))
        .unwrap();
    t.vault.rotate_shared_key().unwrap();
    t.vault.upsert(login("Secret-plan")).unwrap();
    let file = bytes(&t.vault);
    assert!(err_is(t.open(&file, &made), "share.handover_stale"));
    assert!(err_is(t.create(), "share.handover_not_allowed"));
    // Even taken apart by hand, the key in it opens nothing written since.
    let kept = handover::open(&made.handover, &made.release_secret).unwrap();
    let wrap = kept.entry.wrapped_key.unwrap();
    let old_key = unwrap_member_key(&t.olga, &wrap, &made.handover.vault_id, 1, true).unwrap();
    assert!(check_key(&parsed(&file), &old_key).is_err());
}

/// The limit HANDOVER-DESIGN.md accepts: the wait is the service's promise. A service that puts the
/// list into the file early shows on Mia's next sync, and her copy stays as it is.
#[test]
fn an_early_use_shows_on_the_members_device() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let contents = handover::open(&made.handover, &made.release_secret).unwrap();
    let base = parsed(&file).members.unwrap();
    let next = next_list(&made.handover, &contents, &base, Some(ORG)).unwrap();
    let mut early = json(&file);
    early["members"] = serde_json::to_value(&next).unwrap();
    let before = t.vault.shared_info();
    assert!(err_is(
        t.vault.merge_remote(to_bytes(&early)),
        "share.removed"
    ));
    assert_eq!(t.vault.shared_info(), before);
    // The owner's app still makes a new key when it opens such a file.
    let olga = t.open(&to_bytes(&early), &made).unwrap();
    assert_eq!(olga.shared_info().unwrap().key_epoch, 2);
}

/// The other side of that limit, as for any manager who was removed: a service that kept the file from
/// before a withdrawal, together with the owner, can continue from the old list, and the other
/// members' apps follow the longer branch. The members list's order decides that, not the handover;
/// the honest service serves neither the old file nor a withdrawn handover.
#[test]
fn known_limit_the_service_and_the_owner_together_can_branch_from_the_old_list() {
    let t = team();
    let old = bytes(&t.vault);
    let made = t.create().unwrap();
    let ed = Vault::open_shared(&old, &t.ed, None, "ed").unwrap();
    t.vault.rotate_shared_key().unwrap();
    ed.merge_remote(bytes(&t.vault)).unwrap();
    assert_eq!(ed.shared_info().unwrap().signed_by, MIA);
    let branch = t.open(&old, &made).unwrap();
    ed.merge_remote(bytes(&branch)).unwrap();
    assert_eq!(ed.shared_info().unwrap().signed_by, OLGA);
    // Mia's own device doesn't follow, and says so.
    assert!(err_is(
        t.vault.merge_remote(bytes(&branch)),
        "share.removed"
    ));
}

// The choice.

#[test]
fn the_later_choice_wins_on_both_devices() {
    let t = team();
    let laptop = home_of(&t.mia, &[&t.olga]);
    let phone = Vault::unlock(bytes(&laptop), "demo master".into(), "phone".into()).unwrap();
    let pause = || std::thread::sleep(std::time::Duration::from_millis(3));
    let decision = |v: &Vault| v.handover_choice(ORG).map(|c| c.choice);
    let sync = || {
        laptop.merge_remote(bytes(&phone)).unwrap();
        phone.merge_remote(bytes(&laptop)).unwrap();
    };
    allow(&laptop, &t.olga);
    pause();
    phone
        .set_handover_choice(ORG, choice(HandoverDecision::Refuse, &t.olga))
        .unwrap();
    // Before the sync each device knows only its own.
    assert_eq!(decision(&laptop), Some(HandoverDecision::Allow));
    sync();
    for v in [&laptop, &phone] {
        assert_eq!(decision(v), Some(HandoverDecision::Refuse));
        assert!(refused(
            &t,
            t.vault.handover_create(t.olga.public_keys(), v),
            "share.handover_not_allowed"
        ));
    }
    pause();
    allow(&phone, &t.olga);
    sync();
    for v in [&laptop, &phone] {
        assert_eq!(
            v.handover_choice(ORG),
            Some(choice(HandoverDecision::Allow, &t.olga))
        );
        assert!(t.vault.handover_create(t.olga.public_keys(), v).is_ok());
    }
    // It survives a save, and isn't readable in the file.
    let file = bytes(&laptop);
    assert!(!String::from_utf8(file.clone()).unwrap().contains(OLGA));
    let again = Vault::unlock(file, "demo master".into(), "tablet".into()).unwrap();
    assert_eq!(decision(&again), Some(HandoverDecision::Allow));
}

#[test]
fn a_choice_is_checked_before_it_is_kept() {
    let t = team();
    let home = home_of(&t.mia, &[]);
    let set = |org: &str, f: &dyn Fn(&mut HandoverChoice)| {
        let mut c = choice(HandoverDecision::Allow, &t.olga);
        f(&mut c);
        home.set_handover_choice(org, c)
    };
    assert!(err_is(set("", &|_| ()), "share.bad_org"));
    assert!(err_is(set(ORG, &|c| c.owner.clear()), "share.bad_account"));
    assert!(err_is(
        set(ORG, &|c| c.owner_fingerprint.clear()),
        "share.fingerprint_mismatch"
    ));
    assert!(home.handover_choice(ORG).is_none());
    // A refusal needs no fingerprint: the owner may have no keys yet.
    set(ORG, &|c| {
        c.choice = HandoverDecision::Refuse;
        c.owner_fingerprint.clear();
    })
    .unwrap();
    assert_eq!(
        home.handover_choice(ORG).unwrap().choice,
        HandoverDecision::Refuse
    );
}

// Secrets.

#[test]
fn no_secret_shows_in_debug_output_or_errors() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let vk = b64_encode(t.vault.lock().vk.as_slice());
    let mut texts = vec![format!("{made:?}"), format!("{:?}", made.handover)];
    let wrong_home = home_of(&keys(OLGA), &[]);
    t.vault.set_member_role(VIC, MemberRole::Edit).unwrap();
    for e in [
        error_of(t.open_as(&file, &made.handover, &made.release_secret, &wrong_home)),
        error_of(t.open(&bytes(&t.vault), &made)),
        error_of(t.open(b"{}", &made)),
    ] {
        texts.push(format!("{e:?} {e}"));
    }
    for text in texts {
        assert!(!text.contains(&made.release_secret));
        assert!(!text.contains(&vk));
    }
    // The stored part doesn't carry the secret either, nor the vault key.
    let stored = serde_json::to_string(&made.handover).unwrap();
    assert!(!stored.contains(&made.release_secret) && !stored.contains(&vk));
}
