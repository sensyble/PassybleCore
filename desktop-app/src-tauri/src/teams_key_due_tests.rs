//! Who a new key takes out of a members list, by what a service answers. The click itself, with a file server and an
//! account service, is in `teams_handover_tests.rs`. Demo accounts only.

use pass_core::{SharedKind, UserKeyset};

use super::*;

const ME: &str = "acc_alice";

fn list_of(others: &[(&str, MemberRole)]) -> SharedInfo {
    let me = UserKeyset::generate(ME).unwrap();
    let kdf = pass_core::KdfParams { m_kib: 64, t: 1, p: 1, ..Default::default() };
    let home = Vault::create_with_kdf("demo master", "home", kdf).unwrap();
    home.store_user_keyset(&me).unwrap();
    let vault = Vault::create_shared(&me, SharedKind::Org, Some("acme".into()), "pc").unwrap();
    for (account, role) in others {
        let keys = UserKeyset::generate(account).unwrap().public_keys();
        crate::contact_pins::tests::pin(&home, &keys);
        vault.add_member(keys, *role, None, &home).unwrap();
    }
    vault.shared_info().unwrap()
}

fn entry(asks: bool, people: Value) -> Value {
    json!({ "id": "shv_1", "vault_id": "v", "role": "manage", "needs_rotation": asks, "access": [], "people": people })
}

fn person(account: &str, role: &str) -> Value {
    json!({ "account_id": account, "role": role })
}

#[test]
fn only_who_the_service_gives_no_access_goes() {
    let info = list_of(&[("acc_bob", MemberRole::Manage), ("acc_carol", MemberRole::Edit)]);
    let of = |asks, people| Access::of_entry("acme", &entry(asks, people), ME).unwrap();
    // Dan has access and isn't in the list yet, and Carol has another role: neither is this click's business.
    let without_bob = json!([person(ME, "manage"), person("acc_carol", "view"), person("acc_dan", "edit")]);
    assert_eq!(due(&info, &of(true, without_bob.clone()), None), Some(vec!["acc_bob".to_string()]));
    // It isn't asked for: nothing is shown, whoever is missing.
    assert_eq!(due(&info, &of(false, without_bob.clone()), None), None);
    // Everybody who had to go is out already, and only the service has to hear of the new key.
    let all = json!([person(ME, "manage"), person("acc_bob", "manage"), person("acc_carol", "edit")]);
    assert_eq!(due(&info, &of(true, all.clone()), None), Some(vec![]));
    assert_eq!(due(&info, &of(true, all.clone()), Some(info.key_epoch)), None);
    assert_eq!(due(&info, &of(true, all), Some(info.key_epoch + 1)), Some(vec![]), "another list won over that key");
    assert!(due(&info, &of(true, without_bob), Some(info.key_epoch)).is_some(), "somebody else has to go since");
}

#[test]
fn a_list_that_cannot_be_right_is_not_used() {
    let of = |entry: &Value| Access::of_entry("acme", entry, ME);
    for people in [json!([]), Value::Null, json!([person("acc_bob", "manage")]), json!([person(ME, "edit")]), json!([person(ME, "manage"), { "role": "edit" }])] {
        assert_eq!(of(&entry(true, people.clone())), None, "{people}");
    }
    let mut not_mine = entry(true, json!([person(ME, "manage")]));
    not_mine["role"] = json!("edit");
    assert_eq!(of(&not_mine), None);
}

#[test]
fn only_a_manager_of_the_open_vault_is_asked() {
    let access = Access::of_entry("acme", &entry(true, json!([person(ME, "manage")])), ME).unwrap();
    let info = list_of(&[("acc_bob", MemberRole::Edit)]);
    assert!(due(&info, &access, None).is_some());
    assert_eq!(due(&SharedInfo { old_copy: true, ..info.clone() }, &access, None), None);
    assert_eq!(due(&SharedInfo { role: MemberRole::Edit, ..info.clone() }, &access, None), None);
    assert_eq!(due(&SharedInfo { account: "acc_eve".into(), ..info }, &access, None), None, "another account's answer");
}

/// It never asks for a key, but a manager gets its access list.
#[test]
fn a_self_hosted_server_is_compared_by_its_access_list() {
    let answer = |members: Value| json!({ "owner": "olga", "your_role": "manage", "members": members });
    let both = json!([{ "user": ME, "role": "manage" }, { "user": "acc_bob", "role": "edit" }]);
    let info = list_of(&[("olga", MemberRole::Manage), ("acc_bob", MemberRole::Edit)]);
    assert_eq!(due(&info, &Access::of_server(&answer(both), ME).unwrap(), None), None);
    let access = Access::of_server(&answer(json!([{ "user": ME, "role": "manage" }])), ME).unwrap();
    assert_eq!(due(&info, &access, None), Some(vec!["acc_bob".to_string()]));
    assert!(Access::of_server(&answer(json!([])), "olga").is_some(), "the owner isn't among the members");
    for members in [json!([]), Value::Null, json!([{ "user": ME, "role": "edit" }]), json!([{ "user": ME, "role": "manage" }, {}])] {
        assert_eq!(Access::of_server(&answer(members.clone()), ME), None, "{members}");
    }
}
