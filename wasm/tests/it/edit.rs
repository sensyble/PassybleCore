//! The popup's editor for any login, notes, cards and identities, and the trash (`src/edit.rs`,
//! `src/typed.rs`): what a second copy of the vault gets, and what the settings and rights refuse.

use std::sync::Arc;
use std::time::Duration;

use pass_agent::clock::ManualClock;
use pass_core::{Item, MemberRole, PublicKeys, SharedKind, UserKeyset, Vault, TRASH_RETENTION_MS};
use pass_wasm::teams::SharedVault;
use pass_wasm::{BrowserConfig, BrowserHost, HostResult};
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";
const PAGE: &str = "https://example.com/login";

fn device(name: &str) -> (BrowserHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::at_system_time());
    let config: BrowserConfig = serde_json::from_value(json!({ "device_id": name })).unwrap();
    (
        BrowserHost::with_clock(config, clock.clone()).unwrap(),
        clock,
    )
}

fn host() -> BrowserHost {
    let (host, _) = device("edit-test");
    host.create(PASSWORD).unwrap();
    host.take_save();
    host
}

/// The same vault on another device.
fn copy_of(host: &BrowserHost) -> BrowserHost {
    let (other, _) = device("other-device");
    other.load(host.export().unwrap()).unwrap();
    other.unlock(PASSWORD).unwrap();
    other
}

/// Both devices synced: each merges the other's file.
fn sync(a: &BrowserHost, b: &BrowserHost) {
    for (to, from) in [(a, b), (b, a), (a, b)] {
        to.agent()
            .peek_vault()
            .unwrap()
            .merge_remote(from.export().unwrap())
            .unwrap();
    }
}

fn code(result: HostResult) -> String {
    result
        .map(|r| format!("(no error) {r}"))
        .unwrap_or_else(|e| e.code.as_str().to_string())
}

fn add(host: &BrowserHost, item: Item) -> String {
    let id = host.agent().vault().unwrap().upsert(item).unwrap().id;
    host.agent().save().unwrap();
    host.take_save();
    id
}

fn login(title: &str, urls: &[&str]) -> Item {
    Item {
        title: title.into(),
        username: "octo".into(),
        password: "demo-pass-1".into(),
        urls: urls.iter().map(|u| u.to_string()).collect(),
        ..Default::default()
    }
}

fn trash_ids(trash: &Value) -> Vec<String> {
    let items = trash["items"].as_array().unwrap();
    items
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_string())
        .collect()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_login_of_any_site_or_none_is_edited_and_the_change_reaches_the_other_device() {
    let host = host();
    let mut router = login("Router", &[]);
    router.totp = Some("JBSWY3DPEHPK3PXP".into());
    router.tags = vec!["home".into()];
    let id = add(&host, router);
    let other = copy_of(&host);

    let item = host.login_item(&id, None).unwrap();
    assert_eq!(item["password"], "demo-pass-1");
    assert_eq!(item["read_only"], false);
    assert!(item["totp"]["code"].is_string());
    assert!(
        !item.to_string().contains("JBSWY3DPEHPK3PXP"),
        "never the 2FA secret"
    );
    assert!(host.login_code(&id, None).unwrap()["remaining_secs"].is_number());
    // Only "Show QR code" hands the secret out.
    assert!(host.login_totp_qr(&id, None).unwrap()["text"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/Router:"));
    let plain = add(&host, login("No code", &[]));
    assert_eq!(code(host.login_totp_qr(&plain, None)), "not_found");

    let fields = json!({ "title": "Attic router", "password": "demo-pass-2",
                         "urls": ["router.example"] });
    host.login_save(&id, &fields.to_string(), None).unwrap();
    assert!(host.take_save().is_some(), "saved");

    sync(&host, &other);
    let there = other.login_item(&id, None).unwrap();
    assert_eq!(there["title"], "Attic router");
    assert_eq!(there["password"], "demo-pass-2");
    assert_eq!(there["urls"], json!(["https://router.example"]));
    let stored = other.agent().vault().unwrap().get(id.clone()).unwrap();
    assert_eq!(stored.username, "octo", "a field not sent stays");
    assert_eq!(
        stored.tags,
        ["home"],
        "and so does what the editor has no field for"
    );
    assert_eq!(stored.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));

    // The fields are checked as for a page's edit.
    for bad in [
        json!({ "urls": ["javascript:alert(1)"] }),
        json!({ "title": "two\nlines" }),
        json!({ "tags": ["x"] }),
    ] {
        let answer = code(host.login_save(&id, &bad.to_string(), None));
        assert_eq!(answer, "invalid_params", "{bad}");
    }
    assert!(host.totp_preview("JBSW Y3DP EHPK 3PXP").unwrap()["code"].is_string());
    assert_eq!(code(host.totp_preview("not base32!")), "invalid_params");

    // A page's request stays bound to its site.
    for (method, params) in [
        ("logins.get_for_edit", json!({ "url": PAGE, "id": id })),
        (
            "logins.update",
            json!({ "url": PAGE, "id": id, "fields": { "title": "x" } }),
        ),
        ("logins.delete", json!({ "url": PAGE, "id": id })),
    ] {
        let line = json!({ "id": 1, "method": method, "params": params }).to_string();
        let answer: Value = serde_json::from_str(&host.handle(&line)).unwrap();
        assert_eq!(answer["error"]["code"], "url_mismatch", "{method}");
    }
    // And none of the editor's calls is a method.
    for method in [
        "login_item",
        "getLogin",
        "any_login_update",
        "trash",
        "trash.list",
    ] {
        let line = json!({ "id": 1, "method": method, "params": { "id": id } }).to_string();
        let answer: Value = serde_json::from_str(&host.handle(&line)).unwrap();
        assert_eq!(answer["error"]["code"], "invalid_params", "{method}");
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_deleted_login_waits_in_the_trash_and_its_restore_reaches_the_other_device() {
    let host = host();
    let id = add(&host, login("GitHub", &["https://github.com"]));
    let other = copy_of(&host);

    assert_eq!(host.login_delete(&id, None).unwrap()["deleted"], true);
    assert!(host.take_save().is_some());
    assert_eq!(code(host.login_item(&id, None)), "not_found");
    sync(&host, &other);

    // The other device sees it in the trash too, without its secrets, and brings it back.
    let trash = other.trash().unwrap();
    assert_eq!(trash["retention_ms"], TRASH_RETENTION_MS);
    let row = &trash["items"][0];
    assert_eq!(row["title"], "GitHub");
    assert_eq!(row["detail"], "octo");
    assert_eq!(
        row["purge_at"].as_i64().unwrap() - row["trashed_at"].as_i64().unwrap(),
        TRASH_RETENTION_MS
    );
    assert!(!trash.to_string().contains("demo-pass-1"));
    assert_eq!(other.trash_restore(&id).unwrap()["title"], "GitHub");
    assert!(other.take_save().is_some());
    sync(&host, &other);
    for device in [&host, &other] {
        let item = device.login_item(&id, None).unwrap();
        assert_eq!(item["password"], "demo-pass-1");
        assert!(trash_ids(&device.trash().unwrap()).is_empty());
    }

    // Deleted for good: gone on both, and only from the trash.
    assert_eq!(code(host.trash_purge(&id, None)), "not_found");
    host.login_delete(&id, None).unwrap();
    assert_eq!(host.trash_purge(&id, None).unwrap()["purged"], true);
    sync(&host, &other);
    for device in [&host, &other] {
        assert!(trash_ids(&device.trash().unwrap()).is_empty());
        assert_eq!(code(device.trash_restore(&id)), "not_found");
        assert_eq!(code(device.login_item(&id, None)), "not_found");
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn with_each_use_confirmed_a_login_is_shown_once_per_grant_and_then_saved_without_another() {
    let (host, clock) = device("edit-test");
    host.create(PASSWORD).unwrap();
    let id = add(&host, login("Router", &[]));
    host.set_options(r#"{"verify_each_fill": true}"#).unwrap();
    let grant = || {
        let answer = host.verify_password(PASSWORD).unwrap();
        answer["grant"].as_str().unwrap().to_string()
    };
    let edit = json!({ "username": "root" }).to_string();
    assert_eq!(code(host.login_item(&id, None)), "verification_required");
    assert_eq!(code(host.login_code(&id, None)), "verification_required");
    assert_eq!(code(host.login_totp_qr(&id, None)), "verification_required");
    assert_eq!(
        code(host.login_save(&id, &edit, None)),
        "verification_required"
    );
    assert_eq!(code(host.login_delete(&id, None)), "verification_required");

    let once = grant();
    assert_eq!(
        host.login_item(&id, Some(&once)).unwrap()["title"],
        "Router"
    );
    assert_eq!(
        code(host.login_item(&id, Some(&once))),
        "verification_required"
    );
    // The editor just opened with a check: its Save doesn't ask again, a while later it does.
    host.login_save(&id, &edit, None).unwrap();
    clock.advance(Duration::from_secs(3600));
    host.unlock(PASSWORD).unwrap();
    assert_eq!(code(host.login_delete(&id, None)), "verification_required");
    host.login_delete(&id, Some(&grant())).unwrap();

    // The trash says no secret, so it needs no check.
    assert_eq!(trash_ids(&host.trash().unwrap()), std::slice::from_ref(&id));
    host.lock(true).unwrap();
    assert_eq!(code(host.trash()), "locked");
    assert_eq!(code(host.trash_restore(&id)), "locked");
    assert_eq!(code(host.login_item(&id, None)), "locked");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn with_each_use_confirmed_every_kind_is_deleted_only_with_a_grant() {
    let host = host();
    let made: Vec<String> = [
        json!({ "kind": "note", "title": "Door", "notes": "4711" }),
        json!({ "kind": "card", "title": "Visa" }),
        json!({ "kind": "identity", "title": "Ann" }),
    ]
    .iter()
    .map(|edit| {
        let saved = host.typed_save(&edit.to_string(), None).unwrap();
        saved["id"].as_str().unwrap().to_string()
    })
    .collect();
    host.set_options(r#"{"verify_each_fill": true}"#).unwrap();
    let grant = || {
        let answer = host.verify_password(PASSWORD).unwrap();
        answer["grant"].as_str().unwrap().to_string()
    };
    for id in &made {
        assert_eq!(code(host.typed_delete(id, None)), "verification_required");
        assert!(trash_ids(&host.trash().unwrap()).is_empty());
        let once = grant();
        host.typed_delete(id, Some(&once)).unwrap();
        // For good: a check of its own. Putting it back needs none.
        assert_eq!(
            code(host.trash_purge(id, Some(&once))),
            "verification_required"
        );
        host.trash_restore(id).unwrap();
        host.typed_delete(id, Some(&grant())).unwrap();
        assert_eq!(code(host.trash_purge(id, None)), "verification_required");
        host.trash_purge(id, Some(&grant())).unwrap();
        assert!(trash_ids(&host.trash().unwrap()).is_empty());
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn notes_cards_and_identities_are_made_and_changed_with_the_same_editor() {
    let host = host();
    let save = |edit: Value| host.typed_save(&edit.to_string(), None);
    let note = save(json!({ "kind": "note", "title": "Door", "notes": "4711" })).unwrap();
    let card = save(json!({ "kind": "card", "title": "",
        "data": { "cardholder_name": "Ann Demo", "number": "4111 1111 1111 1111",
                  "expiry_month": 4, "expiry_year": 31, "security_code": "123", "pin": "" } }))
    .unwrap();
    let identity = save(json!({ "kind": "identity", "title": "",
        "data": { "first_name": "Ann", "last_name": "Demo", "city": "Springfield" } }))
    .unwrap();
    assert!(card["title"].as_str().unwrap().contains("1111"), "{card}");
    assert_eq!(identity["title"], "Ann Demo");
    for edit in [
        json!({ "kind": "note", "notes": "no title" }),
        json!({ "kind": "card", "data": { "cardholder_name": "Ann" } }),
    ] {
        assert_eq!(save(edit).unwrap_err().message, "title");
    }

    let other = copy_of(&host);
    let id = |made: &Value| made["id"].as_str().unwrap().to_string();
    save(json!({ "id": id(&note), "kind": "note", "notes": "4712" })).unwrap();
    save(json!({ "id": id(&card), "kind": "card", "data": { "expiry_year": 2033 } })).unwrap();
    host.typed_delete(&id(&identity), None).unwrap();
    sync(&host, &other);

    assert_eq!(other.typed_item(&id(&note), None).unwrap()["notes"], "4712");
    let there = other.typed_item(&id(&card), None).unwrap();
    assert_eq!(there["data"]["expiry_year"], 2033);
    assert_eq!(there["data"]["expiry_month"], 4);
    assert_eq!(there["data"]["number"], "4111111111111111");
    assert_eq!(there["data"]["security_code"], "123");
    let trash = other.trash().unwrap();
    assert_eq!(trash["items"][0]["kind"], "identity");
    assert_eq!(trash["items"][0]["detail"], "Ann Demo");
    other.trash_restore(&id(&identity)).unwrap();
    sync(&host, &other);
    assert_eq!(
        host.typed_item(&id(&identity), None).unwrap()["data"]["city"],
        "Springfield"
    );
    // A login has its own editor.
    let login = add(&host, login("GitHub", &["https://github.com"]));
    assert_eq!(code(host.typed_item(&login, None)), "not_found");
    assert_eq!(code(host.login_item(&id(&note), None)), "not_found");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_save_that_may_only_add_leaves_the_sites_login_alone() {
    let host = host();
    let id = add(&host, login("GitHub", &["https://github.com"]));
    let save = |username: &str| -> Value {
        let params = json!({ "url": "https://github.com/login", "username": username, "password": "demo-new-1", "only_new": true });
        let line = json!({ "id": 1, "method": "logins.save", "params": params }).to_string();
        serde_json::from_str(&host.handle(&line)).unwrap()
    };
    assert_eq!(save("OCTO")["error"]["code"], "already_exists");
    assert_eq!(
        host.login_item(&id, None).unwrap()["password"],
        "demo-pass-1"
    );
    assert_ne!(save("kim")["result"]["id"], json!(id));
}

/// Bob's browser with Alice's vault open, in which he has `role`.
fn shared_with(host: &BrowserHost, role: MemberRole) -> (Arc<Vault>, SharedVault, String) {
    let made = host.ensure_keyset("acc_bob").unwrap();
    let bob: PublicKeys = serde_json::from_value(made["public_keys"].clone()).unwrap();
    let alice = UserKeyset::generate("acc_alice").unwrap();
    let team = Vault::create_shared(&alice, SharedKind::Org, Some("org_demo".into()), "a").unwrap();
    let kdf = pass_core::KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let alice_home = Vault::create_with_kdf("demo master", "alice-home", kdf).unwrap();
    alice_home
        .pin_contact(bob.clone(), pass_core::PERSONAL_SCOPE, &bob.fingerprint())
        .unwrap();
    team.add_member(bob, role, None, &alice_home).unwrap();
    let id = team.upsert(login("Router", &[])).unwrap().id;
    let gone = team.upsert(login("Old router", &[])).unwrap().id;
    team.delete(gone.clone()).unwrap();
    let shared = host
        .open_shared(team.serialize().unwrap(), "acc_bob")
        .unwrap();
    shared.delete(&id).ok();
    (team, shared, gone)
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn the_trash_of_a_shared_vault_is_the_editors() {
    let host = host();
    let (team, shared, gone) = shared_with(&host, MemberRole::Edit);
    assert_eq!(trash_ids(&shared.trash().unwrap()).len(), 2);
    shared.trash_restore(&gone).unwrap();
    team.merge_remote(shared.save().unwrap()).unwrap();
    assert_eq!(team.get(gone.clone()).unwrap().title, "Old router");
    shared.delete(&gone).unwrap();
    shared.trash_purge(&gone).unwrap();
    team.merge_remote(shared.save().unwrap()).unwrap();
    assert!(!team.trashed_items().iter().any(|i| i.id == gone));

    for role in [MemberRole::View, MemberRole::Fill] {
        let host = self::host();
        let (_, shared, gone) = shared_with(&host, role);
        assert!(shared.trash_restore(&gone).is_err());
        assert!(shared.trash_purge(&gone).is_err());
        assert_eq!(trash_ids(&shared.trash().unwrap()), [gone]);
    }
}
