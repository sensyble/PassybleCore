//! The sealed handover of a shared vault: Mia manages a Team's vault alone, Olga owns the Team, Ed
//! edits and Vic views. Who may make one, who may open one, and the ways around a refusal. Demo
//! accounts and passwords only.

use super::*;
use crate::encoding::b64_encode;
use crate::share::members::cert_ref;
use crate::share::members::{unwrap_member_key, MemberWrap, MAX_CHAIN, MAX_PATH};
use crate::share::{PinStatus, UserKeyset};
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

/// The server has what `v` has.
fn uploaded(v: &Vault) -> Vec<u8> {
    let (file, mark) = v.upload_copy().unwrap();
    v.mark_uploaded(&mark);
    file
}

/// The same home vault on the user's other device, which has what was uploaded of it.
fn synced(home: &Vault) -> Arc<Vault> {
    let key = home.export_vault_key();
    Vault::unlock_with_key(home.snapshot().unwrap().0, key, "phone".into()).unwrap()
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
    fn create(&self) -> Result<Arc<VaultHandoverCreated>> {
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
        let asked = home.handover_preview(file.to_vec(), h.clone(), secret.into(), OLGA, None)?;
        Vault::open_handover(
            file.to_vec(),
            h.clone(),
            secret.into(),
            home,
            OLGA,
            "olga-pc",
            &asked.confirm,
        )
    }

    fn preview(&self, file: &[u8], made: &VaultHandoverCreated) -> Result<HandoverPreview> {
        self.olga_home.handover_preview(
            file.to_vec(),
            made.handover(),
            made.release_secret(),
            OLGA,
            None,
        )
    }

    /// What is inside `made`.
    fn contents(&self, made: &VaultHandoverCreated) -> HandoverContents {
        handover::open(&made.handover, &made.release_secret).unwrap()
    }

    fn genesis_digest(&self) -> String {
        let inner = self.vault.lock();
        inner.shared.as_ref().unwrap().genesis_digest.clone()
    }

    /// `n` changes of the list, one after the other.
    fn change_list(&self, n: usize) {
        for _ in 0..n {
            let info = self.vault.shared_info().unwrap();
            let ed = info.members.iter().find(|m| m.account == ED).unwrap();
            let role = match ed.role {
                MemberRole::Edit => MemberRole::View,
                _ => MemberRole::Edit,
            };
            self.vault.set_member_role(ED, role).unwrap();
        }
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
fn refused(t: &Team, r: Result<Arc<VaultHandoverCreated>>, key: &str) -> bool {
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

        // Allowed for the same keys under another account id.
        let mut other_id = choice(HandoverDecision::Allow, &t.olga);
        other_id.owner = "acc_olga2".into();
        home.set_handover_choice(ORG, other_id).unwrap();
        assert!(refused(&t, with(&home), not_allowed));

        // Allowed, then refused; and a choice taken away.
        allow(&home, &t.olga);
        assert!(with(&home).is_ok());
        home.set_handover_choice(ORG, choice(HandoverDecision::Refuse, &t.olga))
            .unwrap();
        assert!(refused(&t, with(&home), not_allowed));
        home.put_setting(&setting_key(ALLOW_SETTING, ORG), None)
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
    let key = setting_key(ALLOW_SETTING, ORG);
    let good: Value = serde_json::from_str(&t.mia_home.setting(&key).unwrap()).unwrap();
    assert_eq!(good["replaces"], serde_json::json!([]));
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
        edit(&|v| v["choice"] = "allow".into()),
        edit(&|v| v["replaces"] = true.into()),
        edit(&|v| {
            v.as_object_mut().unwrap().remove("replaces");
        }),
        edit(&|v| v["except"] = serde_json::json!(["vault-1"])),
        edit(&|v| {
            v.as_object_mut().unwrap().remove("owner");
        }),
        edit(&|v| {
            v.as_object_mut().unwrap().remove("owner_fingerprint");
        }),
        edit(&|v| v["owner_fingerprint"] = "".into()),
    ] {
        t.mia_home.put_setting(&key, Some(raw.clone())).unwrap();
        assert!(
            refused(&t, t.create(), "share.handover_not_allowed"),
            "{raw}"
        );
    }
    t.mia_home
        .put_setting(&key, Some(good.to_string()))
        .unwrap();
    assert!(t.create().is_ok());
    // A refusal counts however little of it is understood, and also when it was removed.
    for (id, raw) in [("a", Some("?")), ("b", Some("{}")), ("c", None)] {
        let t = team();
        let key = format!("{}.{id}", setting_key(REFUSAL_SETTING, ORG));
        t.mia_home.put_setting(&key, Some("x".into())).unwrap();
        t.mia_home
            .put_setting(&key, raw.map(str::to_string))
            .unwrap();
        let read = t.mia_home.handover_choice(ORG).unwrap();
        assert_eq!(read.choice, HandoverDecision::Refuse, "{id}");
        assert!(refused(&t, t.create(), "share.handover_not_allowed"));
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
    let key = setting_key(ALLOW_SETTING, ORG);
    t.vault.put_setting(&key, t.mia_home.setting(&key)).unwrap();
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
            made.release_secret(),
            &ed_home,
            ED,
            "ed",
            ""
        ),
        invalid
    ));
    assert!(err_is(
        Vault::open_handover(
            file.clone(),
            h.clone(),
            made.release_secret(),
            &ed_home,
            OLGA,
            "e",
            ""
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
        let before = t.vault.lock_fingerprint_for_tests();
        assert!(
            err_is(t.open(&new, &made), "share.handover_stale"),
            "{what}"
        );
        assert_eq!(t.vault.lock_fingerprint_for_tests(), before);
        // A new handover follows the new list; with the file from before it, the download is what
        // is old, not the handover.
        if what != "a second manager" {
            let again = t.create().unwrap();
            assert!(
                err_is(t.open(&old, &again), "share.handover_other_list"),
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
    let h = t.create().unwrap().handover();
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

/// The other side of that limit, as for any manager who was removed: a service that kept the handover
/// and the file from before a change can offer the pair to the owner's honest app, and the other
/// members' apps follow that branch. The members list's order decides that, not the handover. Who
/// would get the new key is in the question the owner's app asks first.
#[test]
fn known_limit_an_old_file_with_its_handover_opens_if_the_owner_says_yes() {
    let t = team();
    // Mia removes Vic, and the service keeps what was before.
    let (old, made) = (bytes(&t.vault), t.create().unwrap());
    t.vault.remove_member(VIC).unwrap();
    let asked = t.preview(&old, &made).unwrap();
    assert!(asked.members.iter().any(|m| m.account == VIC));
    assert_eq!(asked.not_seen, [ED, VIC]);
    let branch = t.open(&old, &made).unwrap();
    assert!(Vault::open_shared(&bytes(&branch), &t.vic, None, "vic").is_ok());
    // Not if one of Olga's devices saw the list without Vic, which the server has by then.
    uploaded(&t.vault);
    t.olga_home.remember_trust_of(&t.vault).unwrap();
    assert!(err_is(t.preview(&old, &made), "share.members_rollback"));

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
fn a_choice_reaches_the_other_device() {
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
        assert!(!text.contains(made.release_secret.as_str()));
        assert!(!text.contains(&vk));
    }
    // The stored part doesn't carry the secret either, nor the vault key.
    let stored = serde_json::to_string(&made.handover).unwrap();
    assert!(!stored.contains(made.release_secret.as_str()) && !stored.contains(&vk));
}

// Which list the file has.

/// A list `by` signs himself after `epoch - 1` earlier ones that never were, with `chain` behind it.
fn invented(t: &Team, by: &UserKeyset, epoch: u64, chain: Vec<CertFile>) -> MembersFile {
    let (vault_id, vk) = {
        let inner = t.vault.lock();
        (inner.vault_id.clone(), inner.vk.clone())
    };
    let mut before = parsed(&bytes(&t.vault)).members.unwrap();
    let mut entries = before.entries.clone();
    for e in &mut entries {
        e.role = if e.account == by.account() {
            "manage".into()
        } else {
            "edit".into()
        };
    }
    before.cert.epoch = epoch - 1;
    let digest = t.genesis_digest();
    let mut list =
        sign_members(&vault_id, &digest, by, Some(&before), entries, 1, &vk, true).unwrap();
    list.chain = chain;
    list
}

fn with_members(file: &[u8], members: &MembersFile) -> Vec<u8> {
    let mut v = json(file);
    v["members"] = serde_json::to_value(members).unwrap();
    to_bytes(&v)
}

/// Ed is an editor and has the vault key, and the file's host has the file. Neither may end the
/// handover for good by making a list up.
#[test]
fn an_invented_list_does_not_make_it_stale() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let base = parsed(&file).members.unwrap().cert;
    let taken = t.contents(&made).cert;
    // Bare, and with real certificates behind it that it doesn't follow.
    for chain in [vec![], vec![base.clone()], vec![taken.clone(), base]] {
        for epoch in [100, 5_000_000] {
            let fake = with_members(&file, &invented(&t, &t.ed, epoch, chain.clone()));
            // As a first open it passes, as any list this far on: that is why it proves nothing.
            assert!(Vault::open_shared(&fake, &t.ed, None, "x").is_ok());
            assert!(err_is(t.open(&fake, &made), "share.handover_overtaken"));
        }
    }
    // The real file still opens.
    assert!(t.open(&file, &made).is_ok());
}

#[test]
fn another_branch_does_not_make_it_stale() {
    let t = team();
    let phone = Vault::open_shared(&bytes(&t.vault), &t.mia, None, "phone").unwrap();
    // Mia's laptop and phone each change the list without the other's change.
    t.vault.set_member_role(VIC, MemberRole::Edit).unwrap();
    let made = t.create().unwrap();
    phone.set_member_role(ED, MemberRole::View).unwrap();
    let as_new = bytes(&phone);
    phone.set_member_role(ED, MemberRole::Fill).unwrap();
    let newer = bytes(&phone);
    phone.rotate_shared_key().unwrap();
    // Of two lists made at the same time either may win; the later ones win over the handover's.
    let digest_of = |file: &[u8]| {
        let cert = parsed(file).members.unwrap().cert;
        cert_digest(&made.handover.vault_id, &t.genesis_digest(), &cert).unwrap()
    };
    let tie = match digest_of(&as_new) < made.handover.base_digest {
        true => "share.handover_other_list",
        false => "share.handover_overtaken",
    };
    assert!(err_is(t.open(&as_new, &made), tie));
    for file in [newer, bytes(&phone)] {
        assert!(err_is(t.open(&file, &made), "share.handover_overtaken"));
    }
    assert!(t.open(&bytes(&t.vault), &made).is_ok());
}

#[test]
fn certificates_the_list_does_not_follow_say_nothing_about_it() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    // The host writes the handover's own certificate into the chain: not taken over yet.
    let stuffed = |file: &[u8]| {
        let mut members = parsed(file).members.unwrap();
        members.chain.push(t.contents(&made).cert);
        with_members(file, &members)
    };
    assert!(!t.preview(&stuffed(&file), &made).unwrap().finished);
    let olga = t.open(&stuffed(&file), &made).unwrap();
    assert_eq!(olga.shared_info().unwrap().signed_by, OLGA);
    // Nor does it hide that the list changed.
    t.vault.set_member_role(ED, MemberRole::View).unwrap();
    let r = t.open(&stuffed(&bytes(&t.vault)), &made);
    assert!(err_is(r, "share.handover_stale"));
}

/// Damage in the rest of the file is about the download, not about the handover.
#[test]
fn a_damaged_file_does_not_make_it_invalid() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let other = json(&bytes(&team().vault));
    for part in ["key_check", "items"] {
        let mut v = json(&file);
        v[part] = other[part].clone();
        let e = error_of(t.open(&to_bytes(&v), &made));
        for last in ["share.handover_invalid", "share.handover_stale"] {
            let is = crate::i18n::core_message_is(e.to_string(), last.to_string());
            assert!(!is, "{part}: {e}");
        }
    }
    assert!(t.open(&file, &made).is_ok());
}

#[test]
fn a_remembered_newer_list_stops_an_old_file() {
    let t = team_with(true, Some(MemberRole::View));
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    // Olga's devices saw the list after the next change; the host serves the file from before.
    t.vault.set_member_role(ED, MemberRole::View).unwrap();
    Vault::open_shared_with_home(bytes(&t.vault), &t.olga_home, OLGA, "olga").unwrap();
    assert!(err_is(t.open(&file, &made), "share.members_rollback"));
    assert!(err_is(
        t.open(&bytes(&t.vault), &made),
        "share.handover_stale"
    ));
}

#[test]
fn an_owner_64_changes_behind_opens_it_and_one_further_behind_confirms_first() {
    for behind in [MAX_CHAIN - 1, MAX_CHAIN, MAX_CHAIN + 1] {
        let t = team_with(true, Some(MemberRole::View));
        Vault::open_shared_with_home(bytes(&t.vault), &t.olga_home, OLGA, "olga").unwrap();
        let id = t.vault.vault_id();
        let remembered = t.olga_home.stored_share_trust(&id);
        t.change_list(behind);
        let made = t.create().unwrap();
        let file = bytes(&t.vault);
        if behind <= MAX_CHAIN {
            let olga = t.open(&file, &made).unwrap();
            assert!(olga.shared_info().unwrap().anchored);
        } else {
            // Not final. As for any member: confirm with the person who signed, then start over.
            assert!(err_is(t.open(&file, &made), "share.members_unverified"));
            t.olga_home.forget_share_trust(&id).unwrap();
            let olga = t.open(&file, &made).unwrap();
            assert!(!olga.shared_info().unwrap().anchored, "on first use");
            continue;
        }
        assert_eq!(t.olga_home.stored_share_trust(&id), remembered);
    }
}

#[test]
fn stale_is_said_only_as_far_back_as_the_verified_lists_go() {
    let t = team();
    let made = t.create().unwrap();
    // The verified path holds the current list too.
    t.change_list(MAX_PATH - 1);
    assert!(err_is(
        t.open(&bytes(&t.vault), &made),
        "share.handover_stale"
    ));
    t.change_list(1);
    assert!(err_is(
        t.open(&bytes(&t.vault), &made),
        "share.handover_overtaken"
    ));
}

/// The host leaves out the older end of the list. Olga's devices know the list itself, so that proves
/// nothing against it, and must not count against the handover either.
#[test]
fn a_cut_chain_does_not_end_it_for_an_owner_who_knows_the_list() {
    let t = team_with(true, Some(MemberRole::View));
    let file = bytes(&t.vault);
    Vault::open_shared_with_home(file.clone(), &t.olga_home, OLGA, "olga").unwrap();
    let made = t.create().unwrap();
    let mut members = parsed(&file).members.unwrap();
    members.chain.clear();
    assert!(t.open(&with_members(&file, &members), &made).is_ok());
}

/// The new list's chain is one certificate shorter at its old end than the file's. Here that end is a
/// list signed by a manager who left with it, which on its own proves nothing.
#[test]
fn a_manager_who_left_long_ago_does_not_spoil_it() {
    let t = team();
    let nina = keys("acc_nina");
    let add = |k: &UserKeyset, role| MemberChange::Add {
        keys: k.public_keys(),
        role,
        group: None,
    };
    let people = vec![t.mia.public_keys(), t.ed.public_keys()];
    let vault =
        Vault::create_shared_for(&nina, SharedKind::Org, Some(ORG.into()), "nina", people).unwrap();
    vault
        .change_members_unchecked(vec![
            add(&t.mia, MemberRole::Manage),
            add(&t.ed, MemberRole::Edit),
        ])
        .unwrap();
    vault.leave_shared().unwrap();
    let left = vault.shared_info().unwrap().epoch;
    let vault = Vault::open_shared(&bytes(&vault), &t.mia, None, "mia").unwrap();
    let t = Team { vault, ..t };
    // The next list's chain ends exactly there.
    let now = t.vault.shared_info().unwrap().epoch;
    t.change_list((left + MAX_CHAIN as u64 - 1 - now) as usize);
    let made = t.create().unwrap();
    let file = bytes(&t.vault);
    let base = parsed(&file).members.unwrap();
    let next = next_list(&made.handover, &t.contents(&made), &base, Some(ORG)).unwrap();
    // It isn't kept there: a released app couldn't open the file for the first time.
    assert_eq!(next.chain.last().unwrap().epoch, left + 1);
    let olga = t.open(&file, &made).unwrap();
    assert!(Vault::open_shared(&bytes(&olga), &t.ed, None, "ed").is_ok());
}

/// What a consistent handover says twice has to match, each on its own.
#[test]
fn every_fact_of_the_next_list_is_checked() {
    type Parts = (VaultHandover, HandoverContents, MembersFile);
    let t = team();
    let made = t.create().unwrap();
    let parts = || -> Parts {
        let base = parsed(&bytes(&t.vault)).members.unwrap();
        (made.handover(), t.contents(&made), base)
    };
    let (h, c, base) = parts();
    assert!(next_list(&h, &c, &base, Some(ORG)).is_ok());
    assert!(err_is(
        next_list(&h, &c, &base, Some("grp_other")).map(drop),
        "share.handover_invalid"
    ));
    let changes: [(&str, fn(&mut Parts)); 12] = [
        ("sender is receiver", |(h, c, base)| {
            h.from = h.to.clone();
            c.cert.signed_by = h.to.clone();
            base.cert.managers[0].account = h.to.clone();
        }),
        ("base epoch", |(h, _, _)| h.base_epoch += 1),
        ("key epoch", |(h, _, _)| h.key_epoch += 1),
        ("signed key epoch", |(_, c, _)| c.cert.key_epoch += 1),
        ("key", |(_, c, _)| c.cert.vk_commitment.push('x')),
        ("format", |(_, c, _)| c.cert.v = None),
        ("previous list", |(_, c, _)| c.cert.prev = None),
        ("signer", |(_, c, _)| c.cert.signed_by = ED.into()),
        ("second manager before", |(_, _, base)| {
            let mut ed = base.cert.managers[0].clone();
            ed.account = ED.into();
            base.cert.managers.push(ed);
        }),
        ("second manager after", |(_, c, _)| {
            let mut ed = c.cert.managers[0].clone();
            ed.account = ED.into();
            c.cert.managers.push(ed);
        }),
        ("entry", |(_, c, _)| c.entry.account = ED.into()),
        ("role", |(_, c, _)| c.entry.role = "edit".into()),
    ];
    for (what, change) in changes {
        let mut p = parts();
        change(&mut p);
        let r = next_list(&p.0, &p.1, &p.2, Some(ORG)).map(drop);
        assert!(r.is_err(), "{what}");
    }
}

#[test]
fn sealing_looks_at_the_managers_and_its_own_signature_again() {
    // Another manager came in while the choice and the keys were checked.
    let t = team();
    t.vault.set_member_role(ED, MemberRole::Manage).unwrap();
    assert!(err_is(
        t.vault.seal_handover(&t.olga.public_keys()),
        "share.handover_other_manager"
    ));
    // A signature the other members' apps would refuse never leaves the device.
    let t = team();
    t.vault.lock().shared.as_mut().unwrap().keyset = keys(MIA);
    assert!(err_is(
        t.vault.seal_handover(&t.olga.public_keys()),
        "error.internal"
    ));
}

/// Gives `t` a vault whose list has a key for Vic that nothing can be wrapped for: its file.
fn vault_with_an_unusable_key(t: &mut Team) -> Vec<u8> {
    let file = bytes(&t.vault);
    let base = parsed(&file).members.unwrap();
    let mut entries = base.entries.clone();
    let vic = entries.iter_mut().find(|e| e.account == VIC).unwrap();
    vic.enc_pub = b64_encode(&[0u8; 32]);
    let (vault_id, vk) = {
        let inner = t.vault.lock();
        (inner.vault_id.clone(), inner.vk.clone())
    };
    let digest = t.genesis_digest();
    let list = sign_members(
        &vault_id,
        &digest,
        &t.mia,
        Some(&base),
        entries,
        1,
        &vk,
        false,
    )
    .unwrap();
    let file = with_members(&file, &list);
    t.vault = Vault::open_shared(&file, &t.mia, None, "mia").unwrap();
    file
}

/// `v` has a key Mia doesn't have, and only Vic goes without it.
fn new_key_without_vic(v: &Vault, t: &Team) {
    assert_ne!(v.export_vault_key(), t.vault.export_vault_key());
    let members = v.shared_info().unwrap().members;
    let waiting = members.iter().filter(|m| m.waiting);
    assert_eq!(waiting.map(|m| &m.account).collect::<Vec<_>>(), [VIC]);
}

#[test]
fn an_unusable_key_in_the_list_does_not_stop_the_handover() {
    let mut t = team_with(false, None);
    let file = vault_with_an_unusable_key(&mut t);
    let made = t.create().unwrap();
    new_key_without_vic(&t.open(&file, &made).unwrap(), &t);
}

#[test]
fn a_vault_that_got_no_new_key_is_not_handed_out() {
    for pq in [true, false] {
        let t = team_with(pq, Some(MemberRole::View));
        let left = left_in_one_list(&t, &bytes(&t.vault));
        let open = || {
            let file = parsed(&left);
            Vault::open_shared_parsed(file, &t.olga, None, "olga", true).unwrap()
        };
        // Keys that can't sign for Olga.
        let broken = open();
        broken.lock().shared.as_mut().unwrap().keyset = keys(OLGA);
        assert!(err_is(with_new_key(broken, &t.olga_home), "error.internal"));
        assert!(with_new_key(open(), &t.olga_home).is_ok());
    }
}

// The question before it.

fn pins(pins: &[MemberPin]) -> Vec<(&str, PinStatus)> {
    pins.iter()
        .map(|p| (p.account.as_str(), p.status.clone()))
        .collect()
}

#[test]
fn the_owner_is_told_who_sent_it_and_who_will_have_the_vault() {
    let t = team_with(true, Some(MemberRole::View));
    let olga_copy = Vault::open_shared(&bytes(&t.vault), &t.olga, None, "olga").unwrap();
    // Since Olga's copy: Dan is new and Vic has other keys.
    let dan = keys("acc_dan");
    t.vault
        .change_members_unchecked(vec![
            MemberChange::Add {
                keys: dan.public_keys(),
                role: MemberRole::Edit,
                group: None,
            },
            MemberChange::ReplaceKeys {
                keys: keys(VIC).public_keys(),
            },
        ])
        .unwrap();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let ask = |copy: Option<&Arc<Vault>>| {
        t.olga_home
            .handover_preview(
                file.clone(),
                made.handover(),
                made.release_secret(),
                OLGA,
                copy.cloned(),
            )
            .unwrap()
    };
    let home_before = t.olga_home.lock_fingerprint_for_tests();
    let asked = ask(Some(&olga_copy));
    assert_eq!(t.olga_home.lock_fingerprint_for_tests(), home_before);
    assert_eq!(asked.from, MIA);
    assert_eq!(asked.from_fingerprint, Some(t.mia.fingerprint()));
    assert_eq!(asked.from_status, Some(PinStatus::NotPinned));
    assert!(!asked.finished);
    let members: Vec<(&str, MemberRole)> = asked
        .members
        .iter()
        .map(|m| (m.account.as_str(), m.role))
        .collect();
    assert_eq!(
        members,
        [
            ("acc_dan", MemberRole::Edit),
            (ED, MemberRole::Edit),
            (OLGA, MemberRole::Manage),
            (VIC, MemberRole::View),
        ]
    );
    assert_eq!(asked.not_seen, ["acc_dan", VIC]);
    // Without a copy, or with one of another vault, nobody was seen.
    for copy in [None, Some(&team().vault), Some(&t.olga_home)] {
        assert_eq!(ask(copy).not_seen, ["acc_dan", ED, VIC]);
    }
    // Only Olga's own keys count as compared. Vic's are others than the ones she did compare.
    assert_eq!(
        pins(&asked.pins),
        [
            ("acc_dan", PinStatus::NotPinned),
            (ED, PinStatus::NotPinned),
            (OLGA, PinStatus::Pinned),
            (VIC, PinStatus::NotPinned),
        ]
    );
    pin(&t.olga_home, &t.vic);
    pin(&t.olga_home, &dan);
    let changed = PinStatus::Changed {
        pinned_fingerprint: t.vic.fingerprint(),
    };
    assert_eq!(
        pins(&ask(None).pins),
        [
            ("acc_dan", PinStatus::Pinned),
            (ED, PinStatus::NotPinned),
            (OLGA, PinStatus::Pinned),
            (VIC, changed),
        ]
    );
    pin(&t.olga_home, &t.mia);
    assert_eq!(ask(None).from_status, Some(PinStatus::Pinned));
    t.olga_home.unpin_contact(MIA, PERSONAL_SCOPE).unwrap();
    assert!(t
        .olga_home
        .stored_share_trust(&t.vault.vault_id())
        .is_none());

    // What opens is exactly what was shown.
    let olga = t.open(&file, &made).unwrap();
    let shown: Vec<&str> = asked.members.iter().map(|m| m.account.as_str()).collect();
    let info = olga.shared_info().unwrap();
    let has: Vec<&str> = info.members.iter().map(|m| m.account.as_str()).collect();
    assert_eq!(has, shown);
}

#[test]
fn nothing_opens_without_the_answer_to_that_question() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    let open = |file: &[u8], confirmed: &str| {
        Vault::open_handover(
            file.to_vec(),
            made.handover(),
            made.release_secret(),
            &t.olga_home,
            OLGA,
            "olga-pc",
            confirmed,
        )
    };
    let asked = t.preview(&file, &made).unwrap();
    // The answer to another handover's question, or none.
    t.vault.set_member_role(ED, MemberRole::View).unwrap();
    let later = t
        .preview(&bytes(&t.vault), &t.create().unwrap())
        .unwrap()
        .confirm;
    assert_ne!(later, asked.confirm);
    for wrong in ["", &made.handover.base_digest, &later] {
        assert!(err_is(open(&file, wrong), "share.handover_other_list"));
    }
    // An edit in between doesn't ask again.
    let ed = Vault::open_shared(&file, &t.ed, None, "ed").unwrap();
    ed.upsert(login("Printer")).unwrap();
    let edited = bytes(&ed);
    assert_eq!(t.preview(&edited, &made).unwrap(), asked);
    let first = open(&edited, &asked.confirm).unwrap();

    // The host put the list into the file itself: the question is still open.
    let base = parsed(&file).members.unwrap();
    let next = next_list(&made.handover, &t.contents(&made), &base, Some(ORG)).unwrap();
    let early = with_members(&file, &next);
    let again = t.preview(&early, &made).unwrap();
    assert_eq!((again.finished, &again.confirm), (false, &asked.confirm));
    assert_eq!((again.members, again.from_status), (asked.members, None));
    assert!(err_is(open(&early, ""), "share.handover_other_list"));

    // Once one of Olga's devices took it over there is nothing to ask.
    let done = t.preview(&bytes(&first), &made).unwrap();
    assert!(done.finished);
    assert!(open(&bytes(&first), &done.confirm).is_ok());
}

// Two devices that didn't know of each other's choice.

/// Mia's home vault on two devices, in step.
fn two_devices(t: &Team) -> [Arc<Vault>; 2] {
    let laptop = home_of(&t.mia, &[&t.olga]);
    let phone = Vault::unlock(bytes(&laptop), "demo master".into(), "phone".into()).unwrap();
    [laptop, phone]
}

fn sync(a: &Vault, b: &Vault) {
    a.merge_remote(bytes(b)).unwrap();
    b.merge_remote(bytes(a)).unwrap();
    a.merge_remote(bytes(b)).unwrap();
}

fn refuse(home: &Vault, owner: &UserKeyset) {
    home.set_handover_choice(ORG, choice(HandoverDecision::Refuse, owner))
        .unwrap();
}

#[test]
fn a_refusal_wins_over_an_allow_that_did_not_know_of_it() {
    let t = team();
    let allowed = |home: &Vault| {
        let made = t.vault.handover_create(t.olga.public_keys(), home);
        assert_eq!(
            made.is_ok(),
            home.handover_choice(ORG).map(|c| c.choice) == Some(HandoverDecision::Allow)
        );
        made.is_ok()
    };
    // The phone's clock is an hour ahead, so by the clocks its "allow" is always the later one.
    let ahead = |v: &Vault| v.lock().last_ts = now_ms() + 3_600_000;
    for refused_before in [false, true] {
        let [laptop, phone] = two_devices(&t);
        if refused_before {
            refuse(&laptop, &t.olga);
            sync(&laptop, &phone);
        }
        ahead(&phone);
        allow(&phone, &t.olga);
        assert!(allowed(&phone));
        refuse(&laptop, &t.olga);
        sync(&laptop, &phone);
        assert!(!allowed(&laptop) && !allowed(&phone));
        // Now that both know, an "allow" on either counts, and a later refusal again.
        allow(&laptop, &t.olga);
        sync(&laptop, &phone);
        assert!(allowed(&laptop) && allowed(&phone));
        refuse(&phone, &t.olga);
        sync(&laptop, &phone);
        assert!(!allowed(&laptop) && !allowed(&phone));
    }

    // Two refusals, and an "allow" that knew only one of them.
    let [laptop, phone] = two_devices(&t);
    refuse(&laptop, &t.olga);
    refuse(&phone, &t.olga);
    ahead(&laptop);
    allow(&laptop, &t.olga);
    sync(&laptop, &phone);
    assert!(!allowed(&laptop) && !allowed(&phone));

    // Two that both allow agree.
    let [laptop, phone] = two_devices(&t);
    allow(&laptop, &t.olga);
    allow(&phone, &t.olga);
    sync(&laptop, &phone);
    assert!(allowed(&laptop) && allowed(&phone));
}

#[test]
fn an_old_copy_of_the_home_vault_does_not_bring_an_allow_back() {
    let t = team();
    let [laptop, phone] = two_devices(&t);
    allow(&laptop, &t.olga);
    let backup = bytes(&laptop);
    refuse(&laptop, &t.olga);
    sync(&laptop, &phone);
    let restored = Vault::unlock(backup, "demo master".into(), "restored".into()).unwrap();
    // On its own it can't know: the service's own record of the refusal is the other lock.
    assert!(restored.handover_choice(ORG).unwrap().choice == HandoverDecision::Allow);
    restored.lock().last_ts = now_ms() + 3_600_000;
    restored.upsert(login("Later")).unwrap();
    sync(&restored, &phone);
    for v in [&restored, &phone] {
        assert_eq!(
            v.handover_choice(ORG).unwrap().choice,
            HandoverDecision::Refuse
        );
    }
}

/// An app that knows only "the later version of a setting wins" keeps every refusal too.
#[test]
fn refusals_are_settings_of_their_own() {
    let t = team();
    let home = home_of(&t.mia, &[]);
    refuse(&home, &t.olga);
    refuse(&home, &t.olga);
    allow(&home, &t.olga);
    let prefix = setting_key(REFUSAL_SETTING, ORG);
    let keys = home.setting_keys(&prefix);
    assert_eq!(keys.len(), 2);
    for k in &keys {
        assert_eq!(k.len(), crate::settings::MAX_KEY_LEN);
        assert!(crate::settings::valid_key(k));
    }
    // Another Team's refusals are its own.
    home.set_handover_choice("grp_other", choice(HandoverDecision::Refuse, &t.olga))
        .unwrap();
    assert_eq!(
        home.handover_choice(ORG).unwrap().choice,
        HandoverDecision::Allow
    );
}

/// The service has the release secret, so it can put the signed list into a matching old file itself and
/// serve that as an ordinary shared vault. No way in but the question.
#[test]
fn a_list_put_into_the_file_opens_only_through_the_question() {
    for pq in [true, false] {
        for owner_role in [None, Some(MemberRole::View), Some(MemberRole::Edit)] {
            let t = team_with(pq, owner_role);
            let file = bytes(&t.vault);
            let olga_copy = owner_role.map(|_| {
                Vault::open_shared_with_home(file.clone(), &t.olga_home, OLGA, "olga").unwrap()
            });
            let id = t.vault.vault_id();
            let remembered = t.olga_home.stored_share_trust(&id);
            let made = t.create().unwrap();
            let base = parsed(&file).members.unwrap();
            let next = next_list(&made.handover, &t.contents(&made), &base, Some(ORG)).unwrap();
            let early = with_members(&file, &next);

            let not_confirmed = "share.handover_not_confirmed";
            let ordinary = |file: &[u8]| {
                Vault::open_shared_with_home(file.to_vec(), &t.olga_home, OLGA, "olga")
            };
            assert!(err_is(ordinary(&early), not_confirmed));
            assert!(err_is(
                Vault::open_shared(&early, &t.olga, None, "olga"),
                not_confirmed
            ));
            assert_eq!(t.olga_home.stored_share_trust(&id), remembered);
            // Nor by a sync of the copy she has.
            if let Some(copy) = &olga_copy {
                let before = (copy.shared_info(), copy.export_vault_key());
                assert!(err_is(copy.merge_remote(early.clone()), not_confirmed));
                assert_eq!((copy.shared_info(), copy.export_vault_key()), before);
                assert!(copy.take_members_notice().is_none());
            }
            // For the others it is an ordinary list, and they make no key.
            let ed = Vault::open_shared(&early, &t.ed, None, "ed").unwrap();
            assert_eq!(ed.shared_info().unwrap().signed_by, MIA);
            // The list before left out, or another one in its place: still not.
            let knowing = home_of(&t.olga, &[]);
            knowing.remember_trust_of(&ed).unwrap();
            for chain in [vec![], vec![next.cert.clone()]] {
                let mut other = next.clone();
                other.chain = chain;
                let file = with_members(&file, &other);
                let r = Vault::open_shared_with_home(file, &knowing, OLGA, "olga");
                assert!(err_is(r, not_confirmed));
            }

            // Through the question it opens, and is an ordinary vault from then on.
            assert!(!t.preview(&early, &made).unwrap().finished);
            let taken = t.open(&early, &made).unwrap();
            assert!(ordinary(&bytes(&taken)).is_ok());
            if let Some(copy) = &olga_copy {
                copy.merge_remote(bytes(&taken)).unwrap();
                assert_eq!(copy.shared_role(), Some(MemberRole::Manage));
            }
        }
    }
}

#[test]
fn the_sender_shown_is_the_one_who_signed() {
    let t = team();
    let file = bytes(&t.vault);
    let made = t.create().unwrap();
    // The service names Ed as the sender, in a handover it sealed again.
    let mut h = made.handover();
    h.from = ED.into();
    let false_name = handover::seal(h, &t.contents(&made)).unwrap();
    let base = parsed(&file).members.unwrap();
    let next = next_list(&made.handover, &t.contents(&made), &base, Some(ORG)).unwrap();
    let installed = with_members(&file, &next);
    let finished = bytes(&t.open(&file, &made).unwrap());
    for file in [file, installed, finished] {
        assert_eq!(t.preview(&file, &made).unwrap().from, MIA);
        assert!(err_is(
            t.preview(&file, &false_name),
            "share.handover_invalid"
        ));
    }
}

fn new_password(home: &Vault) {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    home.change_master_password_with_kdf("new demo master", kdf)
        .unwrap();
}

fn is_allowed(home: &Vault) -> bool {
    home.handover_choice(ORG).map(|c| c.choice) == Some(HandoverDecision::Allow)
}

/// The phone is offline while the laptop changes the master password, which gives the home vault a new
/// key. What the phone's copy has then counts for nothing, except a refusal.
#[test]
fn a_refusal_survives_a_new_master_password_on_another_device() {
    let t = team();
    let [laptop, phone] = two_devices(&t);
    allow(&laptop, &t.olga);
    sync(&laptop, &phone);
    refuse(&phone, &t.olga);
    phone
        .put_setting("email", Some("x@y.example".into()))
        .unwrap();
    new_password(&laptop);
    assert!(is_allowed(&laptop));
    laptop.merge_remote(bytes(&phone)).unwrap();
    let read = laptop.handover_choice(ORG).unwrap();
    assert_eq!(read, choice(HandoverDecision::Refuse, &t.olga));
    assert!(laptop.setting("email").is_none());
    // Once: the same copy again changes nothing, and she can allow again.
    let after = laptop.lock_fingerprint_for_tests();
    laptop.merge_remote(bytes(&phone)).unwrap();
    assert_eq!(laptop.lock_fingerprint_for_tests(), after);
    allow(&laptop, &t.olga);
    laptop.merge_remote(bytes(&phone)).unwrap();
    assert!(is_allowed(&laptop));

    // An "allow" on the old key is worth nothing.
    let [laptop, phone] = two_devices(&t);
    phone.lock().last_ts = now_ms() + 3_600_000;
    allow(&phone, &t.olga);
    new_password(&laptop);
    laptop.merge_remote(bytes(&phone)).unwrap();
    assert!(laptop.handover_choice(ORG).is_none());
}

/// Whoever kept the old key can make refusals up: they deny, no more, and don't pile up.
#[test]
fn made_up_refusals_neither_fill_the_vault_nor_keep_a_real_one_out() {
    let t = team();
    let [laptop, phone] = two_devices(&t);
    allow(&laptop, &t.olga);
    let old = bytes(&laptop);
    let copy = || Vault::unlock(old.clone(), "demo master".into(), "copy".into()).unwrap();
    drop(phone);
    new_password(&laptop);
    let count = || laptop.setting_keys(REFUSAL_SETTING).len();
    let key = |org: &str, i: usize| format!("{REFUSAL_SETTING}{}.{i:016x}", team_of(org));

    let forged = copy();
    for i in 0..MAX_OLD_KEY_REFUSALS + 40 {
        forged
            .put_setting(&key("grp_other", i), Some("y".repeat(5000)))
            .unwrap();
    }
    for odd in ["handover.no.v1.x", "handover.no.v1.x.1"] {
        forged.put_setting(odd, Some("y".into())).unwrap();
    }
    laptop.merge_remote(bytes(&forged)).unwrap();
    assert_eq!(count(), MAX_OLD_KEY_REFUSALS);
    assert_eq!(laptop.setting(&key("grp_other", 0)).unwrap(), "{}");
    assert!(is_allowed(&laptop), "another Team's");

    let real = copy();
    refuse(&real, &t.olga);
    laptop.merge_remote(bytes(&real)).unwrap();
    assert!(!is_allowed(&laptop));
    let more = copy();
    for i in 0..40 {
        more.put_setting(&key(ORG, i), Some("{}".into())).unwrap();
    }
    laptop.merge_remote(bytes(&more)).unwrap();
    assert_eq!(count(), MAX_OLD_KEY_REFUSALS + 1);
    allow(&laptop, &t.olga);
    assert!(is_allowed(&laptop));
}

/// Olga took the vault over once, made Ed its manager and stopped managing it. Later Ed seals a handover
/// to her, and the service puts that list into the file and offers the first handover with it.
#[test]
fn a_used_handover_does_not_answer_for_a_later_one() {
    for (pq, stays) in [(true, true), (true, false), (false, true), (false, false)] {
        let t = team_with(pq, None);
        let first = t.create().unwrap();
        let olga = t.open(&bytes(&t.vault), &first).unwrap();
        olga.set_member_role(ED, MemberRole::Manage).unwrap();
        if stays {
            olga.set_member_role(OLGA, MemberRole::View).unwrap();
        } else {
            olga.leave_shared().unwrap();
        }
        let ed = Vault::open_shared(&bytes(&olga), &t.ed, None, "ed").unwrap();
        let file = bytes(&ed);
        // Without a later handover the first one is simply done.
        if stays {
            assert!(t.preview(&file, &first).unwrap().finished);
            let again = t.open(&file, &first).unwrap();
            assert_eq!(again.shared_role(), Some(MemberRole::View));
        }

        let ed_home = home_of(&t.ed, &[&t.olga]);
        allow(&ed_home, &t.olga);
        let second = ed.handover_create(t.olga.public_keys(), &ed_home).unwrap();
        let base = parsed(&file).members.unwrap();
        let contents = t.contents(&second);
        let next = next_list(&second.handover, &contents, &base, Some(ORG)).unwrap();
        let early = with_members(&file, &next);

        let not_confirmed = "share.handover_not_confirmed";
        assert!(err_is(t.preview(&early, &first), not_confirmed));
        let confirm = t.preview(&early, &second).unwrap().confirm;
        assert!(err_is(
            Vault::open_handover(
                early.clone(),
                first.handover(),
                first.release_secret(),
                &t.olga_home,
                OLGA,
                "olga-pc",
                &confirm,
            ),
            not_confirmed
        ));
        // The one that goes with it asks, and then it opens.
        assert!(!t.preview(&early, &second).unwrap().finished);
        let taken = t.open(&early, &second).unwrap();
        let taken_file = bytes(&taken);
        assert_eq!(taken.shared_role(), Some(MemberRole::Manage));
        // From then on both are done.
        for made in [&first, &second] {
            assert!(t.preview(&taken_file, made).unwrap().finished);
            assert!(t.open(&taken_file, made).is_ok());
        }
    }
}

/// The server doesn't know yet that Olga manages the vault, and refuses the file with the handover's list.
/// The old list, without her as a manager, doesn't undo the handover.
#[test]
fn a_handover_waits_for_the_server_to_know_the_new_manager() {
    for (pq, role) in [
        (true, None),
        (true, Some(MemberRole::Edit)),
        (false, None),
        (false, Some(MemberRole::View)),
    ] {
        let t = team_with(pq, role);
        let file = uploaded(&t.vault);
        let made = t.create().unwrap();
        let v = t.open(&file, &made).unwrap();
        v.upsert(login("Olga's")).unwrap();
        let before = v.shared_info();
        v.set_members_allowed(false);
        assert!(v.upload_copy().is_err());
        v.merge_remote(file).unwrap();
        assert_eq!(v.shared_info(), before);
        assert_eq!(v.shared_role(), Some(MemberRole::Manage));
        assert!(v.take_members_notice().is_none_or(|n| n.dropped.is_empty()));
        v.set_members_allowed(true);
        let ed = Vault::open_shared(&uploaded(&v), &t.ed, None, "ed").unwrap();
        assert!(titles(&ed).contains(&"Olga's".to_string()));

        // Nor does somebody seal one whom the server takes no list from.
        t.vault.set_members_allowed(false);
        assert!(err_is(t.create(), "share.members_not_allowed"));
    }
}

/// The owner's app remembers the vault before it is uploaded, and the upload fails. What is remembered is the
/// list the server has: the handover can be used again, here and on the owner's other device.
#[test]
fn a_handover_whose_upload_failed_can_be_used_again() {
    for (pq, role, stored) in [
        (true, None, true),
        (true, Some(MemberRole::View), false),
        (false, None, false),
        (false, Some(MemberRole::View), true),
    ] {
        let t = team_with(pq, role);
        let file = uploaded(&t.vault);
        let made = t.create().unwrap();
        let first = t.open(&file, &made).unwrap();
        if stored {
            bytes(&first);
        }
        t.olga_home.remember_trust_of(&first).unwrap();
        let on_server = t.vault.share_trust();
        assert!(on_server.is_some());
        assert_eq!(t.olga_home.stored_share_trust(&first.vault_id()), on_server);

        // Neither the restarted app nor a second try is stopped by it.
        let own = bytes(&first);
        let again =
            Vault::open_shared_with_home(own.clone(), &t.olga_home, OLGA, "olga-pc").unwrap();
        assert_eq!(again.shared_info(), first.shared_info());
        assert_eq!(again.share_trust(), on_server);
        // Opened with the handover, its own file says the same.
        let finished = t.open(&own, &made).unwrap();
        assert_eq!(finished.share_trust(), on_server);
        assert!(!t.preview(&file, &made).unwrap().finished);
        assert!(t.open(&file, &made).is_ok());
        let phone = synced(&t.olga_home);
        let secret = made.release_secret();
        let second = t.open_as(&file, &made.handover, &secret, &phone).unwrap();
        assert_eq!(second.shared_role(), Some(MemberRole::Manage));

        // Once it is uploaded, that is the list to remember.
        let finished = uploaded(&second);
        phone.remember_trust_of(&second).unwrap();
        assert_eq!(
            phone.stored_share_trust(&first.vault_id()),
            second.share_trust()
        );
        assert_ne!(second.share_trust(), on_server);
        assert!(err_is(
            t.open_as(&file, &made.handover, &secret, &phone),
            "share.members_rollback"
        ));
        // And the first device goes on with what the other one did.
        assert!(t.open(&finished, &made).is_ok());
        again.merge_remote(finished).unwrap();
        t.olga_home.remember_trust_of(&again).unwrap();
        let ed = Vault::open_shared(&uploaded(&again), &t.ed, None, "ed").unwrap();
        ed.merge_remote(uploaded(&second)).unwrap();
        assert_eq!(titles(&ed), ["Router"]);
    }
}

// The same question without a handover.

/// `file` with the list in which Mia makes Olga the manager and is gone.
fn left_in_one_list(t: &Team, file: &[u8]) -> Vec<u8> {
    let made = t.create().unwrap();
    let base = parsed(file).members.unwrap();
    let next = next_list(&made.handover, &t.contents(&made), &base, Some(ORG)).unwrap();
    with_members(file, &next)
}

fn ask(t: &Team, file: &[u8]) -> Result<TakeoverPreview> {
    t.olga_home.takeover_preview(file.to_vec(), OLGA, None)
}

fn take(t: &Team, file: &[u8], confirmed: &str) -> Result<Arc<Vault>> {
    Vault::open_takeover(file.to_vec(), &t.olga_home, OLGA, "olga-pc", confirmed)
}

#[test]
fn without_a_handover_it_opens_after_the_same_question() {
    for pq in [true, false] {
        let t = team_with(pq, Some(MemberRole::View));
        let file = bytes(&t.vault);
        let copy = Vault::open_shared_with_home(file.clone(), &t.olga_home, OLGA, "olga").unwrap();
        let left = left_in_one_list(&t, &file);
        let id = copy.vault_id();
        let remembered = t.olga_home.stored_share_trust(&id);
        let home_before = t.olga_home.lock_fingerprint_for_tests();

        let asked = ask(&t, &left).unwrap();
        assert_eq!(asked.signed_by, MIA);
        assert_eq!(asked.signer_status, PinStatus::NotPinned);
        let members: Vec<(&str, MemberRole)> = asked
            .members
            .iter()
            .map(|m| (m.account.as_str(), m.role))
            .collect();
        assert_eq!(
            members,
            [
                (ED, MemberRole::Edit),
                (OLGA, MemberRole::Manage),
                (VIC, MemberRole::View),
            ]
        );
        assert_eq!(asked.not_seen, [ED, VIC]);
        assert_eq!(
            pins(&asked.pins),
            [
                (ED, PinStatus::NotPinned),
                (OLGA, PinStatus::Pinned),
                (VIC, PinStatus::NotPinned),
            ]
        );
        let with_copy = t
            .olga_home
            .takeover_preview(left.clone(), OLGA, Some(copy.clone()))
            .unwrap();
        assert!(with_copy.not_seen.is_empty());
        // Another vault with the same people says nothing about who is in this one.
        let org = Some(ORG.to_string());
        let other = Vault::create_shared_for(
            &t.mia,
            SharedKind::Org,
            org,
            "mia",
            vec![t.ed.public_keys(), t.vic.public_keys()],
        )
        .unwrap();
        for who in [&t.ed, &t.vic] {
            other
                .add_member_unchecked(who.public_keys(), MemberRole::Edit, None)
                .unwrap();
        }
        let with_other = t
            .olga_home
            .takeover_preview(left.clone(), OLGA, Some(other))
            .unwrap();
        assert_eq!(with_other.not_seen, [ED, VIC]);

        // Only the answer to this very question.
        for wrong in ["", "x", &parsed(&left).members.unwrap().cert.prev.unwrap()] {
            assert!(err_is(take(&t, &left, wrong), "share.takeover_changed"));
        }
        assert_eq!(t.olga_home.lock_fingerprint_for_tests(), home_before);
        assert_eq!(t.olga_home.stored_share_trust(&id), remembered);

        let taken = take(&t, &left, &asked.confirm).unwrap();
        let info = taken.shared_info().unwrap();
        assert_eq!(info.role, MemberRole::Manage);
        assert_eq!(info.signed_by, OLGA);
        assert_eq!(titles(&taken), ["Router"]);
        assert!(taken.take_members_notice().unwrap().rotated_after_leave);
        let after = bytes(&taken);
        assert!(check_key(&parsed(&after), &t.vault.lock().vk).is_err());
        // An ordinary vault from then on, and nothing more to ask.
        assert!(err_is(ask(&t, &after), "share.takeover_not_needed"));
        assert!(err_is(
            take(&t, &after, &asked.confirm),
            "share.takeover_not_needed"
        ));
        copy.merge_remote(after.clone()).unwrap();
        assert!(Vault::open_shared(&after, &t.ed, None, "ed").is_ok());
        uploaded(&taken);
        t.olga_home.remember_trust_of(&taken).unwrap();
        // The old one can't be offered again.
        assert!(err_is(ask(&t, &left), "share.members_rollback"));
        assert!(err_is(
            take(&t, &left, &asked.confirm),
            "share.members_rollback"
        ));
    }
}

/// As with a handover: the list that is remembered before the upload is the one that was downloaded.
#[test]
fn a_takeover_whose_upload_failed_can_be_done_again() {
    for (pq, stored) in [(true, true), (true, false), (false, true), (false, false)] {
        let t = team_with(pq, Some(MemberRole::View));
        let left = left_in_one_list(&t, &uploaded(&t.vault));
        let confirm = ask(&t, &left).unwrap().confirm;
        let first = take(&t, &left, &confirm).unwrap();
        if stored {
            bytes(&first);
        }
        t.olga_home.remember_trust_of(&first).unwrap();
        let trust = t.olga_home.stored_share_trust(&first.vault_id()).unwrap();
        assert_eq!(trust.path.last().unwrap().digest, confirm);

        let own = bytes(&first);
        let again = Vault::open_shared_with_home(own, &t.olga_home, OLGA, "olga-pc").unwrap();
        assert_eq!(again.shared_info(), first.shared_info());
        assert_eq!(ask(&t, &left).unwrap().confirm, confirm);
        assert!(take(&t, &left, &confirm).is_ok());
        let phone = synced(&t.olga_home);
        let asked = phone.takeover_preview(left.clone(), OLGA, None).unwrap();
        let second =
            Vault::open_takeover(left.clone(), &phone, OLGA, "phone", &asked.confirm).unwrap();
        uploaded(&second);
        phone.remember_trust_of(&second).unwrap();
        assert!(err_is(
            phone.takeover_preview(left, OLGA, None),
            "share.members_rollback"
        ));
    }
}

#[test]
fn who_signed_it_is_compared_with_the_pin() {
    let t = team();
    let left = left_in_one_list(&t, &bytes(&t.vault));
    pin(&t.olga_home, &t.mia);
    assert_eq!(ask(&t, &left).unwrap().signer_status, PinStatus::Pinned);
    let other = keys(MIA);
    pin(&t.olga_home, &other);
    assert_eq!(
        ask(&t, &left).unwrap().signer_status,
        PinStatus::Changed {
            pinned_fingerprint: other.fingerprint()
        }
    );
}

#[test]
fn only_a_list_like_that_is_asked_about() {
    let t = team_with(true, Some(MemberRole::View));
    let file = bytes(&t.vault);
    let not_needed = "share.takeover_not_needed";
    // An ordinary vault, one she isn't in, and an ordinary leave.
    assert!(err_is(ask(&t, &file), not_needed));
    assert!(err_is(ask(&t, &bytes(&team().vault)), not_needed));
    let two = team_with(true, Some(MemberRole::Manage));
    two.vault.leave_shared().unwrap();
    assert!(err_is(ask(&two, &bytes(&two.vault)), not_needed));
    // For Ed the list is an ordinary one.
    let left = left_in_one_list(&t, &file);
    let ed_home = home_of(&t.ed, &[]);
    assert!(err_is(
        ed_home.takeover_preview(left.clone(), ED, None),
        not_needed
    ));

    // Not when the file wouldn't open anyway.
    let new_keys = home_of(&keys(OLGA), &[]);
    assert!(err_is(
        new_keys.takeover_preview(left.clone(), OLGA, None),
        "share.keys_mismatch"
    ));

    // A signature that isn't Mia's.
    let list = parsed(&left).members.unwrap();
    let mut forged = list.clone();
    forged.cert.sig = forged.chain[0].sig.clone();
    assert!(err_is(
        ask(&t, &with_members(&file, &forged)),
        "share.members_invalid"
    ));
}

/// The list before is where Mia's key is. A device that knows the current list accepts it without that
/// one, and that is not enough here.
#[test]
fn without_the_list_before_nothing_is_asked_or_opened() {
    let t = team();
    let file = bytes(&t.vault);
    let left = left_in_one_list(&t, &file);
    let confirm = ask(&t, &left).unwrap().confirm;
    let list = parsed(&left).members.unwrap();
    let mut bare = list.clone();
    bare.chain.clear();
    let bare = with_members(&file, &bare);
    let (vault_id, genesis) = (t.vault.vault_id(), t.genesis_digest());
    let knows = ShareTrust {
        path: vec![cert_ref(&vault_id, &genesis, &list.cert).unwrap()],
        vault_id,
        genesis,
        managers: None,
    };
    for known in [false, true] {
        if known {
            t.olga_home.remember_share_trust(&knows).unwrap();
        }
        assert!(err_is(ask(&t, &bare), "share.members_invalid"));
        assert!(err_is(take(&t, &bare, &confirm), "share.members_invalid"));
    }
    // It is in the file, but nothing Olga's devices accepted vouches for it.
    assert!(err_is(ask(&t, &left), "share.members_invalid"));
}

#[test]
fn an_unusable_key_in_the_list_does_not_stop_a_takeover() {
    let mut t = team_with(false, None);
    let file = vault_with_an_unusable_key(&mut t);
    let left = left_in_one_list(&t, &file);
    let confirm = ask(&t, &left).unwrap().confirm;
    new_key_without_vic(&take(&t, &left, &confirm).unwrap(), &t);
}

// The X-Wing keys in the list, and how far back it can be checked.

/// `file` with Mia's next list, its entries changed by `edit`.
fn relisted(t: &Team, file: &[u8], edit: impl FnOnce(&mut Vec<MemberFile>)) -> Vec<u8> {
    let base = parsed(file).members.unwrap();
    let mut entries = base.entries.clone();
    edit(&mut entries);
    let digest = t.genesis_digest();
    let inner = t.vault.lock();
    let list = sign_members(
        &inner.vault_id,
        &digest,
        &t.mia,
        Some(&base),
        entries,
        base.cert.key_epoch,
        &inner.vk,
        true,
    )
    .unwrap();
    let mut v = json(&with_members(file, &list));
    v["version"] = Value::from(crate::vault::shared_version(&list));
    to_bytes(&v)
}

#[test]
fn another_x_wing_key_is_shown_as_not_seen() {
    let mut t = team_with(true, Some(MemberRole::View));
    let olga = t.olga.clone();
    let copy_of = |file: &[u8]| Vault::open_shared(file, &olga, None, "olga").unwrap();
    let not_seen = |t: &Team, copy: &Arc<Vault>| {
        let file = bytes(&t.vault);
        let made = t.create().unwrap();
        let (h, secret, copy) = (made.handover(), made.release_secret(), Some(copy.clone()));
        let handover = t
            .olga_home
            .handover_preview(file.clone(), h, secret, OLGA, copy.clone())
            .unwrap();
        let takeover = t
            .olga_home
            .takeover_preview(left_in_one_list(t, &file), OLGA, copy)
            .unwrap();
        assert_eq!(handover.not_seen, takeover.not_seen);
        handover.not_seen
    };
    let copy = copy_of(&bytes(&t.vault));
    assert!(not_seen(&t, &copy).is_empty());
    // Ed's own new X-Wing key: fine, but the owner hears of it.
    t.ed.add_kem_seed();
    let keys = t.ed.public_keys();
    t.vault
        .change_members_unchecked(vec![MemberChange::ReplaceKeys { keys }])
        .unwrap();
    assert_eq!(not_seen(&t, &copy), [ED]);
    assert!(not_seen(&t, &copy_of(&bytes(&t.vault))).is_empty());

    // Everybody's first one, after an upgrade, is no news; nor is somebody who waits for theirs.
    let mut t = team_with(false, Some(MemberRole::View));
    let olga = t.olga.clone();
    let classic = Vault::open_shared(&bytes(&t.vault), &olga, None, "olga").unwrap();
    assert!(!classic.shared_info().unwrap().quantum_resistant);
    t.vault
        .pq_upgrade_now(vec![t.ed.public_keys(), t.olga.public_keys()])
        .unwrap();
    assert!(not_seen(&t, &classic).is_empty());
    // Unless they didn't sign it.
    let file = relisted(&t, &bytes(&t.vault), |entries| {
        for e in entries {
            e.kem_sig = None;
        }
    });
    t.vault = Vault::open_shared(&file, &t.mia, None, "mia").unwrap();
    let list = parsed(&file).members.unwrap();
    let shown = shown_members(
        &t.olga_home,
        &list,
        &t.vault.vault_id(),
        &t.genesis_digest(),
        OLGA,
        Some(classic),
    );
    assert_eq!(shown.not_seen, [ED, MIA]);
}

#[test]
fn a_test_builds_list_is_handed_over_and_the_owner_sees_who_waits() {
    for by_handover in [true, false] {
        let mut t = team();
        let file = relisted(&t, &bytes(&t.vault), |entries| {
            for e in entries {
                e.kem_sig = None;
            }
        });
        assert_eq!(json(&file)["version"], 4);
        t.vault = Vault::open_shared(&file, &t.mia, None, "mia").unwrap();
        let waiting = |members: &[MemberInfo]| -> Vec<String> {
            let waiting = members.iter().filter(|m| m.waiting);
            waiting.map(|m| m.account.clone()).collect()
        };
        let olga = if by_handover {
            let made = t.create().unwrap();
            let asked = t.preview(&file, &made).unwrap();
            assert_eq!(waiting(&asked.members), [ED, VIC]);
            t.open(&file, &made).unwrap()
        } else {
            let mut left = json(&left_in_one_list(&t, &file));
            left["version"] = Value::from(5);
            let left = to_bytes(&left);
            let asked = ask(&t, &left).unwrap();
            assert_eq!(waiting(&asked.members), [ED, VIC]);
            take(&t, &left, &asked.confirm).unwrap()
        };
        assert_eq!(waiting(&olga.shared_info().unwrap().members), [ED, VIC]);
        let directory = vec![t.ed.public_keys(), t.vic.public_keys()];
        assert!(olga.pq_maintain(directory).unwrap());
        for who in [&t.ed, &t.vic] {
            assert!(Vault::open_shared(&bytes(&olga), who, None, "x").is_ok());
        }
    }
}

#[test]
fn a_history_that_cannot_be_checked_fully_is_marked() {
    for (changes, remembers, anchored) in [
        (0, false, true),
        (MAX_CHAIN + 2, false, false),
        (MAX_CHAIN + 2, true, true),
    ] {
        let t = team_with(true, Some(MemberRole::View));
        t.change_list(changes / 2);
        if remembers {
            let file = bytes(&t.vault);
            Vault::open_shared_with_home(file, &t.olga_home, OLGA, "olga").unwrap();
        }
        t.change_list(changes - changes / 2);
        let file = bytes(&t.vault);
        let made = t.create().unwrap();
        assert_eq!(t.preview(&file, &made).unwrap().anchored, anchored);
        let left = left_in_one_list(&t, &file);
        assert_eq!(ask(&t, &left).unwrap().anchored, anchored);
    }
}

/// Ed managed the vault with Mia and left with the key, so Mia's next save makes another. A handover
/// made before that would be stale from the start.
#[test]
fn no_handover_while_the_vault_needs_a_new_key() {
    for pq in [true, false] {
        let t = team_with(pq, None);
        allow(&t.mia_home, &t.olga);
        t.vault.set_member_role(ED, MemberRole::Manage).unwrap();
        let eds = Vault::open_shared(&bytes(&t.vault), &t.ed, None, "ed").unwrap();
        eds.leave_shared().unwrap();
        let mia = Vault::open_shared_with_home(bytes(&eds), &t.mia_home, MIA, "mia").unwrap();
        let create = || mia.handover_create(t.olga.public_keys(), &t.mia_home);
        assert!(err_is(create(), "share.handover_sync_first"));
        assert!(mia.pq_maintain(Vec::new()).unwrap());
        let made = create().unwrap();
        assert!(mia.handover_current(made.handover.clone()));
        bytes(&mia);
        assert!(mia.handover_current(made.handover.clone()));
    }
}
