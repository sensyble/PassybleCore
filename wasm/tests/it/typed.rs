//! The typed kinds' editor and the breach-watch calls of [`BrowserHost`] (`src/typed.rs`).

use std::sync::Arc;
use std::time::Duration;

use pass_agent::clock::ManualClock;
use pass_core::{AttachmentRef, Item, ItemKind};
use pass_wasm::{BrowserConfig, BrowserHost};
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";
const URL: &str = "https://github.com/login";

fn host() -> (BrowserHost, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::at_system_time());
    let config: BrowserConfig =
        serde_json::from_value(json!({ "device_id": "typed-test" })).unwrap();
    let host = BrowserHost::with_clock(config, clock.clone()).unwrap();
    host.create(PASSWORD).unwrap();
    host.take_save();
    (host, clock)
}

fn envelope(result: pass_wasm::HostResult) -> Value {
    serde_json::from_str(&pass_wasm::envelope(result)).unwrap()
}

fn code(result: pass_wasm::HostResult) -> String {
    envelope(result)["error"]["code"]
        .as_str()
        .unwrap_or("(no error)")
        .to_string()
}

fn message(result: pass_wasm::HostResult) -> String {
    envelope(result)["error"]["message"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn call(host: &BrowserHost, method: &str, params: Value) -> Value {
    let line = json!({ "id": 1, "method": method, "params": params }).to_string();
    let answer: Value = serde_json::from_str(&host.handle(&line)).unwrap();
    assert!(answer.get("error").is_none(), "{method}: {answer}");
    answer["result"].clone()
}

fn save(host: &BrowserHost, edit: Value) -> Value {
    host.typed_save(&edit.to_string(), None).unwrap()
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_wifi_network_is_made_read_and_changed_through_the_editor() {
    let (host, _) = host();
    let made = save(
        &host,
        json!({ "kind": "wifi", "title": "", "password": "pa;ss",
                "data": { "ssid": "Home", "security": "wpa2" } }),
    );
    let id = made["id"].as_str().unwrap().to_string();
    assert_eq!(made["kind"], "wifi");
    assert_eq!(made["title"], "Home", "named from the network");
    assert!(host.take_save().is_some(), "saved at once");

    let item = host.typed_item(&id, None).unwrap();
    assert_eq!(item["password"], "pa;ss");
    assert_eq!(item["data"]["ssid"], "Home");
    assert_eq!(item["data"]["security"], "wpa2");
    assert_eq!(item["attachments"], 0);

    // The protocol lists and opens it too, the password masked.
    let listed = call(&host, "items.list", json!({ "kinds": ["wifi"] }));
    assert_eq!(listed["items"][0]["detail"], "Home");
    let got = call(&host, "items.get", json!({ "id": id }));
    let password = got["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "password")
        .unwrap()
        .clone();
    assert_eq!(password["secret"], true);
    assert!(password.get("value").is_none());

    // Only the fields sent change.
    save(
        &host,
        json!({ "id": id, "kind": "wifi", "data": { "hidden": true } }),
    );
    let item = host.typed_item(&id, None).unwrap();
    assert_eq!(item["data"]["ssid"], "Home");
    assert_eq!(item["data"]["hidden"], true);
    assert_eq!(item["password"], "pa;ss");

    // The kind is fixed.
    let other = json!({ "id": id, "kind": "bank_account" }).to_string();
    assert_eq!(
        message(host.typed_save(&other, None)),
        "the type of an item can't change"
    );
    let login = json!({ "kind": "login", "title": "x" }).to_string();
    assert_eq!(code(host.typed_save(&login, None)), "invalid_params");

    assert_eq!(host.typed_delete(&id, None).unwrap()["deleted"], true);
    assert_eq!(code(host.typed_item(&id, None)), "not_found");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn an_edit_keeps_what_the_editor_does_not_show() {
    let (host, _) = host();
    let vault = host.agent().vault().unwrap();
    let mut extra = std::collections::HashMap::new();
    extra.insert("future_key".to_string(), "{\"a\":1}".to_string());
    let stored = vault
        .upsert(Item {
            kind: ItemKind::BankAccount,
            title: "Savings".into(),
            tags: vec!["family".into()],
            bank: Some(pass_core::BankAccountData {
                bank_name: "Demo Bank".into(),
                account_number: "12345678".into(),
                ..Default::default()
            }),
            attachments: vec![AttachmentRef {
                id: "0123456789abcdef0123456789abcdef".into(),
                name: "statement.pdf".into(),
                mime: "application/pdf".into(),
                size: 10,
                key: vec![7; 32],
                created_at: 1,
            }],
            extra,
            ..Default::default()
        })
        .unwrap();
    let id = stored.id.clone();
    assert_eq!(host.typed_item(&id, None).unwrap()["attachments"], 1);
    save(
        &host,
        json!({ "id": id, "kind": "bank_account", "title": "Main", "data": { "iban": "DE00 1234" } }),
    );
    let after = vault.get(id).unwrap();
    assert_eq!(after.title, "Main");
    assert_eq!(after.tags, ["family"]);
    assert_eq!(after.attachments.len(), 1);
    assert_eq!(
        after.extra.get("future_key").map(String::as_str),
        Some("{\"a\":1}")
    );
    let bank = after.bank.unwrap();
    assert_eq!(bank.account_number, "12345678");
    assert_eq!(bank.iban, "DE00 1234");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_title_is_needed_unless_a_field_names_the_item() {
    let (host, _) = host();
    let edit = json!({ "kind": "api_credential", "title": " ", "password": "s3cret" }).to_string();
    assert_eq!(message(host.typed_save(&edit, None)), "title");
    let edit = json!({ "kind": "passport", "data": { "full_name": "Alex Doe", "number": "X1" } });
    assert_eq!(save(&host, edit)["title"], "Alex Doe");
    let edit = json!({ "kind": "wifi", "data": { "hidden": "yes" } }).to_string();
    assert_eq!(code(host.typed_save(&edit, None)), "invalid_params");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_pasted_ssh_key_is_read_into_its_public_key_and_fingerprint() {
    let (host, _) = host();
    let key = pass_core::ssh::ssh_key_generate(Default::default(), "alex@laptop").unwrap();
    let made = save(
        &host,
        json!({ "kind": "ssh_key", "data": { "private_key": key.private_key, "comment": "" } }),
    );
    assert_eq!(made["title"], "alex@laptop");
    let item = host.typed_item(made["id"].as_str().unwrap(), None).unwrap();
    assert_eq!(item["data"]["public_key"], key.public_key.as_str());
    assert_eq!(item["data"]["fingerprint"], key.fingerprint.as_str());
    assert_eq!(item["data"]["key_type"], "ed25519");

    let edit = json!({ "kind": "ssh_key", "title": "Bad", "data": { "private_key": "not a key" } });
    assert_eq!(
        message(host.typed_save(&edit.to_string(), None)),
        "ssh_key: invalid"
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn with_each_use_confirmed_the_editor_needs_a_grant() {
    let (host, _) = host();
    let id = save(&host, json!({ "kind": "wifi", "data": { "ssid": "Cafe" } }))["id"]
        .as_str()
        .unwrap()
        .to_string();
    host.set_options(r#"{"verify_each_fill": true}"#).unwrap();
    assert_eq!(code(host.typed_item(&id, None)), "verification_required");
    let edit = json!({ "id": id, "kind": "wifi", "password": "x" }).to_string();
    assert_eq!(code(host.typed_save(&edit, None)), "verification_required");
    let grant = host.verify_password(PASSWORD).unwrap()["grant"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        host.typed_item(&id, Some(&grant)).unwrap()["data"]["ssid"],
        "Cafe"
    );
    // A grant is used once.
    assert_eq!(
        code(host.typed_item(&id, Some(&grant))),
        "verification_required"
    );
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn breach_watch_plans_records_alerts_and_never_counts_as_a_use() {
    let (host, clock) = host();
    let login = call(
        &host,
        "logins.save",
        json!({ "url": URL, "username": "octo", "password": "hunter2-Long-enough" }),
    )["id"]
        .as_str()
        .unwrap()
        .to_string();
    host.take_save();
    assert_eq!(
        host.breach_watch_enabled().unwrap()["enabled"],
        false,
        "off by default"
    );
    let now = 1_800_000_000_000.0;
    assert_eq!(
        host.breach_watch_plan(now, 10).unwrap()["checks"],
        json!([])
    );
    assert_eq!(
        host.breach_watch_next_due(now).unwrap()["next_due"],
        Value::Null
    );

    host.set_breach_watch_enabled(true).unwrap();
    assert!(
        host.take_save().is_some(),
        "the setting is saved in the vault file"
    );
    let query = pass_core::hibp_prefix("hunter2-Long-enough".into());
    let checks = host.breach_watch_plan(now, 10).unwrap()["checks"].clone();
    assert_eq!(
        checks,
        json!([{ "prefix": query.prefix, "item_ids": [login] }])
    );
    assert_eq!(
        host.breach_watch_next_due(now).unwrap()["next_due"],
        json!(now as i64)
    );

    // The checks run on their own: the auto-lock keeps counting.
    clock.advance(Duration::from_secs(60));
    let idle = host.idle();
    let body = format!(
        "{}:42\r\n0000000000000000000000000000000000A:0",
        query.suffix
    );
    assert_eq!(
        host.breach_watch_record(&query.prefix, &body, now).unwrap()["new_alerts"],
        1
    );
    assert!(host.take_save().is_some());
    assert!(host.idle() >= idle, "not a use of the vault");

    let alerts = host.breach_watch_alerts().unwrap()["alerts"].clone();
    assert_eq!(alerts[0]["item_id"], login.as_str());
    assert_eq!(alerts[0]["count"], 42);
    host.breach_watch_mark_notified(&json!([login]).to_string())
        .unwrap();
    assert_eq!(host.breach_watch_alerts().unwrap()["alerts"], json!([]));
    assert_eq!(
        host.breach_watch_found().unwrap()["found"][0]["item_id"],
        login.as_str()
    );
    assert_eq!(
        host.breach_watch_plan(now, 10).unwrap()["checks"],
        json!([]),
        "checked"
    );

    // An error waits an hour and never alerts.
    assert_eq!(
        code(host.breach_watch_record(&query.prefix, "<html>", now)),
        "internal"
    );
    host.breach_watch_record_error(&query.prefix, now).unwrap();
    assert_eq!(
        code(host.breach_watch_record("nope", "", now)),
        "invalid_params"
    );

    host.lock(true).unwrap();
    assert_eq!(code(host.breach_watch_plan(now, 10)), "locked");
    assert_eq!(code(host.typed_item(&login, None)), "locked");
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn named_fields_and_qr_modules_need_no_vault() {
    let item = json!({ "kind": "wifi", "title": "Home", "password": "pw",
                       "wifi": { "ssid": "Home", "security": "wpa2" } });
    let fields = pass_wasm::typed::item_named_fields_json(&item.to_string()).unwrap();
    assert!(fields
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["name"] == "wifi.ssid" && f["value"] == "Home" && f["secret"] == false));
    let qr = pass_wasm::typed::qr_matrix_json("WIFI:T:WPA;S:Home;P:pw;;").unwrap();
    let size = qr["size"].as_u64().unwrap() as usize;
    assert!(size >= 21);
    let rows = qr["rows"].as_array().unwrap();
    assert_eq!(rows.len(), size);
    assert!(rows.iter().all(|r| r.as_str().unwrap().len() == size));
    assert_eq!(
        pass_core::wifi_qr_text("Home", "p;w", "wpa3", true),
        r"WIFI:T:WPA;S:Home;P:p\;w;H:true;;"
    );
}
