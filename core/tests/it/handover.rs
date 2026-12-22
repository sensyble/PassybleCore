//! The sealed handover through the public API, as the apps and the account service use it: the
//! service keeps JSON and a secret, and hands both to the owner when the member is gone. Demo
//! accounts and passwords only.

use pass_core::*;
use std::sync::Arc;

fn home(device: &str) -> Arc<Vault> {
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    Vault::create_with_kdf("demo master password", device, kdf).unwrap()
}

#[test]
fn a_removed_members_vault_goes_to_the_owner_only_if_the_member_allowed_it() {
    let (mia_home, olga_home) = (home("mia-laptop"), home("olga-pc"));
    let mia = mia_home.ensure_user_keyset("acc_mia").unwrap();
    let olga_home_keys = olga_home.ensure_user_keyset("acc_olga").unwrap();
    let olga = PublicKeys::from_json(&olga_home_keys.public_keys().to_json()).unwrap();
    let vault =
        Vault::create_shared(&mia, SharedKind::Org, Some("grp_acme".into()), "mia-laptop").unwrap();
    vault
        .upsert(Item {
            title: "Router".into(),
            password: "router-demo-pass".into(),
            ..Default::default()
        })
        .unwrap();
    let uploaded = vault.serialize().unwrap();

    // Never asked, then compared but not allowed: nothing can be made.
    assert!(vault.handover_create(olga.clone(), &mia_home).is_err());
    mia_home
        .pin_contact(olga.clone(), PERSONAL_SCOPE, &olga.fingerprint())
        .unwrap();
    assert!(vault.handover_create(olga.clone(), &mia_home).is_err());

    mia_home
        .set_handover_choice(
            "grp_acme",
            HandoverChoice {
                choice: HandoverDecision::Allow,
                owner: olga.account.clone(),
                owner_fingerprint: olga.fingerprint(),
                at: 1_766_000_000_000,
            },
        )
        .unwrap();
    let made = vault.handover_create(olga, &mia_home).unwrap();
    let handover = made.handover();

    // What the service stores and gives back.
    let stored = serde_json::to_string(&handover).unwrap();
    let released: VaultHandover = serde_json::from_str(&stored).unwrap();
    assert_eq!(released, handover);
    // Olga's app asks her first.
    let asked = olga_home
        .handover_preview(
            uploaded.clone(),
            released.clone(),
            made.release_secret(),
            "acc_olga",
            None,
        )
        .unwrap();
    assert_eq!(asked.from, "acc_mia");
    assert_eq!(asked.members.len(), 1);
    assert_eq!(asked.pins[0].account, "acc_olga");
    assert_eq!(asked.pins[0].status, PinStatus::Pinned);
    let taken = Vault::open_handover(
        uploaded,
        released,
        made.release_secret(),
        &olga_home,
        "acc_olga",
        "olga-pc",
        &asked.confirm,
    )
    .unwrap();
    assert_eq!(taken.shared_role(), Some(MemberRole::Manage));
    assert_eq!(taken.items()[0].password, "router-demo-pass");
    olga_home.remember_trust_of(&taken).unwrap();

    // From now on it opens as any shared vault, and Mia is out.
    let after = taken.serialize().unwrap();
    assert!(
        Vault::open_shared_with_home(after.clone(), &olga_home, "acc_olga", "olga-phone").is_ok()
    );
    assert!(matches!(
        olga_home.takeover_preview(after.clone(), "acc_olga", None),
        Err(PassError::Conflict(_))
    ));
    assert!(Vault::open_takeover(after.clone(), &olga_home, "acc_olga", "olga-pc", "").is_err());
    assert!(Vault::open_shared_with_home(after, &mia_home, "acc_mia", "mia-laptop").is_err());
}
