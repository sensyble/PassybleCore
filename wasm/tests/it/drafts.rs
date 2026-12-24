//! Unsaved edits and recently generated passwords of [`BrowserHost`] (`src/drafts.rs`), stored by
//! the extension beside the vault file. Demo passwords only.

use pass_core::{Item, KdfParams, MemberRole, PublicKeys, SharedKind, UserKeyset, Vault};
use pass_wasm::{drafts, BrowserHost, HostResult};
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";

fn new_host() -> BrowserHost {
    BrowserHost::from_json(r#"{"device_id":"drafts-test"}"#).unwrap()
}

/// An unlocked host and its vault file.
fn created() -> (BrowserHost, Vec<u8>) {
    let host = new_host();
    host.create(PASSWORD).unwrap();
    let file = host.take_save().unwrap();
    (host, file)
}

fn code(result: HostResult) -> String {
    let answer: Value = serde_json::from_str(&pass_wasm::envelope(result)).unwrap();
    answer["error"]["code"].as_str().unwrap_or("(no error)").to_string()
}

fn call(host: &BrowserHost, method: &str, params: Value) -> Value {
    let line = json!({ "id": 1, "method": method, "params": params }).to_string();
    let answer: Value = serde_json::from_str(&host.handle(&line)).unwrap();
    assert!(answer.get("error").is_none(), "{method}: {answer}");
    answer["result"].clone()
}

fn new_login(password: &str) -> String {
    json!({ "kind": "login", "title": "Shop", "mine": { "password": password } }).to_string()
}

fn count(answer: HostResult, key: &str) -> usize {
    answer.unwrap()[key].as_array().unwrap().len()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn drafts_go_through_the_extensions_storage() {
    let (host, vault) = created();
    assert!(host.take_drafts().is_none(), "nothing to store");
    let id = host.draft_put(&new_login("typed-pass-1"), None).unwrap()["id"].clone();
    let id = id.as_str().unwrap();
    let stored = host.take_drafts().expect("a file to store");
    assert!(host.take_drafts().is_none(), "once");
    assert!(host.take_save().is_none(), "not a change of the vault");
    assert!(!String::from_utf8(stored.clone()).unwrap().contains("typed-pass-1"));
    host.lock(false);
    assert_eq!(code(host.drafts(None)), "locked");
    assert_eq!(code(host.generated_list()), "locked");

    // The browser starts again.
    let again = new_host();
    again.load(vault).unwrap();
    again.load_drafts(stored.clone()).unwrap();
    again.unlock(PASSWORD).unwrap();
    assert_eq!(code(again.load_drafts(stored)), "invalid_state");
    let listed = again.drafts(None).unwrap();
    assert_eq!(listed["drafts"][0]["id"], id);
    assert_eq!(listed["drafts"][0]["title"], "Shop");
    let draft = again.draft_open(id, None).unwrap();
    assert_eq!(draft["mine"], json!({ "password": "typed-pass-1" }));
    let current = json!({ "title": "Shop", "password": "" });
    let merged = drafts::draft_merge(&draft.to_string(), &current.to_string()).unwrap();
    assert_eq!(merged["item"]["password"], "typed-pass-1");
    assert_eq!(merged["conflicts"], json!([]));

    again.draft_discard(id).unwrap();
    assert_eq!(again.take_drafts(), Some(Vec::new()), "delete the stored one");
    assert_eq!(code(again.draft_open(id, None)), "not_found");
    assert_eq!(code(again.draft_put("{}", None)), "invalid_params");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn another_vaults_drafts_are_not_taken_over() {
    let (host, vault) = created();
    host.draft_put(&new_login("typed-pass-1"), None).unwrap();
    let stored = host.take_drafts().unwrap();
    host.lock(false);

    // A newer copy of the same vault keeps them.
    host.load(vault).unwrap();
    host.unlock(PASSWORD).unwrap();
    assert_eq!(count(host.drafts(None), "drafts"), 1);
    host.lock(false);

    // Another vault never sees them, even handed in by mistake.
    let (_, other) = created();
    host.load(other).unwrap();
    host.unlock(PASSWORD).unwrap();
    assert_eq!(count(host.drafts(None), "drafts"), 0);
    host.lock(false);
    host.load_drafts(stored).unwrap();
    host.unlock(PASSWORD).unwrap();
    assert!(!host.agent().is_locked());
    assert_eq!(count(host.drafts(None), "drafts"), 0);
    assert_eq!(host.take_drafts(), Some(Vec::new()), "the unreadable one goes");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_generated_password_that_was_copied_is_kept() {
    let (host, _) = created();
    let password = call(&host, "generate", json!({}))["password"].as_str().unwrap().to_string();
    assert_eq!(count(host.generated_list(), "generated"), 0, "only shown");
    let r = call(
        &host,
        "generate.used",
        json!({ "password": password, "url": "https://shop.example/join" }),
    );
    assert_eq!(r["recorded"], true);
    assert!(host.take_drafts().is_some());
    let entry = host.generated_list().unwrap()["generated"][0].clone();
    assert_eq!((&entry["source"], &entry["site"]), (&json!("page"), &json!("shop.example")));
    assert_eq!(entry["saved_in"], Value::Null);
    assert!(!entry.to_string().contains(&password));
    let id = entry["id"].as_str().unwrap();
    assert_eq!(host.generated_password(id, None).unwrap()["password"], password.as_str());

    // "Confirm it's you before each fill" counts here as for an item's password.
    host.ui().set_verify_each_fill(true);
    assert_eq!(code(host.generated_password(id, None)), "verification_required");
    assert_eq!(code(host.generated_password(id, Some("made up"))), "verification_required");
    let grant = host.verify_password(PASSWORD).unwrap()["grant"].clone();
    let shown = host.generated_password(id, grant.as_str()).unwrap();
    assert_eq!(shown["password"], password.as_str());
    host.ui().set_verify_each_fill(false);

    call(
        &host,
        "logins.save",
        json!({ "url": "https://shop.example", "username": "octo", "password": password }),
    );
    let entry = host.generated_list().unwrap()["generated"][0].clone();
    assert!(entry["saved_in"]["item_id"].is_string(), "{entry}");
    assert_eq!(count(host.generated_saved(None), "saved"), 1);
    host.generated_delete(id).unwrap();
    assert_eq!(count(host.generated_list(), "generated"), 0);
    host.generated_clear().unwrap();
    assert_eq!(host.take_drafts(), Some(Vec::new()));
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_shared_vaults_draft_goes_through_the_open_vault() {
    let (host, _) = created();
    let made = host.ensure_keyset("acc_bob").unwrap();
    let bob: PublicKeys = serde_json::from_value(made["public_keys"].clone()).unwrap();
    let alice = UserKeyset::generate("acc_alice").unwrap();
    let kdf = KdfParams { m_kib: 64, t: 1, p: 1, ..Default::default() };
    let alice_home = Vault::create_with_kdf("demo master", "alice-home", kdf).unwrap();
    alice_home
        .pin_contact(bob.clone(), pass_core::PERSONAL_SCOPE, &bob.fingerprint())
        .unwrap();
    let team = Vault::create_shared(&alice, SharedKind::Org, Some("org_acme".into()), "a").unwrap();
    team.add_member(bob, MemberRole::Edit, None, &alice_home).unwrap();
    let item = team.upsert(Item { title: "Router".into(), ..Default::default() }).unwrap();
    let shared = host.open_shared(team.serialize().unwrap(), "acc_bob").unwrap();

    let edit = json!({ "vault_id": team.vault_id(), "item_id": item.id, "kind": "login",
        "title": "Router", "base_updated_at": item.updated_at,
        "base": { "password": "" }, "mine": { "password": "typed-pass-1" } })
    .to_string();
    assert_eq!(code(host.draft_put(&edit, None)), "invalid_params", "not in that vault");
    let id = host.draft_put(&edit, Some(&shared)).unwrap()["id"].clone();
    assert_eq!(count(host.drafts(None), "drafts"), 0);
    let listed = host.drafts(Some(&shared)).unwrap();
    assert_eq!(listed["drafts"][0]["item_title"], "Router");
    assert_eq!(listed["drafts"][0]["base_changed"], false);
    let id = id.as_str().unwrap();
    assert_eq!(code(host.draft_open(id, None)), "not_found");
    let draft = host.draft_open(id, Some(&shared)).unwrap();
    assert_eq!(draft["mine"]["password"], "typed-pass-1");

    host.drafts_keep_vaults(&json!([team.vault_id()]).to_string()).unwrap();
    assert_eq!(count(host.drafts(Some(&shared)), "drafts"), 1);
    host.drafts_keep_vaults("[]").unwrap();
    assert_eq!(count(host.drafts(Some(&shared)), "drafts"), 0);
}
