//! What the extension opens in the app's own window: any item (`app.show_item` without a page) and
//! the empty form for a new one (`app.new_item`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_agent::{Agent, AgentConfig, Consent, LockKind, PasskeyChoice, Ui};
use pass_core::{Item, ItemKind};
use serde_json::{json, Value};

#[derive(Default)]
struct Window {
    /// `Ui::host_features`: what this app announces.
    features: &'static [&'static str],
    /// Whether it has a form to open (`Ui::new_item`).
    form: bool,
    shown: Mutex<Vec<String>>,
    forms: Mutex<usize>,
}

impl Ui for Window {
    fn request_unlock(&self) -> bool {
        false
    }
    fn confirm_passkey_create(&self, _rp_id: &str, _user: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _rp_id: &str, _options: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
    fn notify_lock_state(&self, _locked: bool) {}
    fn host_features(&self) -> &'static [&'static str] {
        self.features
    }
    fn show_item(&self, item_id: &str) -> bool {
        self.shown.lock().unwrap().push(item_id.into());
        true
    }
    fn new_item(&self) -> bool {
        *self.forms.lock().unwrap() += usize::from(self.form);
        self.form
    }
}

const DESKTOP: &[&str] = &["app.show_item.any", "app.new_item"];

fn setup(ui: Arc<Window>) -> (tempfile::TempDir, Arc<Agent>) {
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::new(
        AgentConfig::new(
            dir.path().join("pass.vault"),
            "laptop".into(),
            Duration::from_secs(900),
        ),
        ui,
    );
    agent.create_vault("master").unwrap();
    (dir, agent)
}

fn call(agent: &Agent, method: &str, params: Value) -> Value {
    let line = json!({ "id": 1, "method": method, "params": params }).to_string();
    serde_json::from_str(&agent.handle_line(&line)).unwrap()
}

fn code(answer: &Value) -> &str {
    answer["error"]["code"].as_str().unwrap_or("(no error)")
}

fn add(agent: &Agent, kind: ItemKind, title: &str) -> String {
    let item = Item {
        kind,
        title: title.into(),
        ..Default::default()
    };
    agent.vault().unwrap().upsert(item).unwrap().id
}

#[test]
fn an_item_of_no_page_opens_in_the_app_and_the_answer_says_nothing_about_it() {
    let ui = Arc::new(Window {
        features: DESKTOP,
        form: true,
        ..Default::default()
    });
    let (_dir, agent) = setup(ui.clone());
    let note = add(&agent, ItemKind::Note, "Door code");
    let login = add(&agent, ItemKind::Login, "Router");

    let features = call(&agent, "status", json!({}))["result"]["features"].clone();
    for feature in DESKTOP {
        assert!(features.as_array().unwrap().contains(&json!(feature)));
    }
    for id in [&note, &login] {
        let answer = call(&agent, "app.show_item", json!({ "url": "", "id": id }));
        assert_eq!(answer["result"], json!({ "shown": true }));
    }
    assert_eq!(*ui.shown.lock().unwrap(), [note.clone(), login.clone()]);

    // With a page the login still has to belong to it, and a file or a browser page is a page.
    for url in ["https://example.com/", "chrome://newtab/", " "] {
        let answer = call(&agent, "app.show_item", json!({ "url": url, "id": login }));
        assert_eq!(code(&answer), "url_mismatch", "{url}");
    }
    // The page can't simply be left out.
    let answer = call(&agent, "app.show_item", json!({ "id": login }));
    assert_eq!(code(&answer), "invalid_params");

    // An item in the trash or unknown isn't shown; a soft lock still shows, a full lock doesn't.
    agent.vault().unwrap().delete(note.clone()).unwrap();
    let show = |id: &str| call(&agent, "app.show_item", json!({ "url": "", "id": id }));
    assert_eq!(code(&show(&note)), "not_found");
    assert_eq!(code(&show("nope")), "not_found");
    agent.save_and_lock_as(LockKind::Soft).unwrap();
    assert_eq!(show(&login)["result"]["shown"], true);
    agent.unlock("master").unwrap();
    agent.save_and_lock_as(LockKind::Full).unwrap();
    assert_eq!(code(&show(&login)), "locked");
}

#[test]
fn the_empty_form_opens_and_takes_no_values_from_outside() {
    let ui = Arc::new(Window {
        features: DESKTOP,
        form: true,
        ..Default::default()
    });
    let (_dir, agent) = setup(ui.clone());
    let answer = call(&agent, "app.new_item", json!({}));
    assert_eq!(answer["result"], json!({ "shown": true }));
    for params in [
        json!({ "title": "Bank" }),
        json!({ "url": "https://example.com/" }),
        json!({ "fields": {} }),
    ] {
        let answer = call(&agent, "app.new_item", params.clone());
        assert_eq!(code(&answer), "invalid_params", "{params}");
    }
    assert_eq!(*ui.forms.lock().unwrap(), 1);

    // An app that is too old to change the vault doesn't open a form it can't save.
    agent.set_update_required(true);
    let answer = call(&agent, "app.new_item", json!({}));
    assert_eq!(code(&answer), "update_required");
    agent.set_update_required(false);
    agent.save_and_lock_as(LockKind::Full).unwrap();
    assert_eq!(code(&call(&agent, "app.new_item", json!({}))), "locked");
    assert_eq!(*ui.forms.lock().unwrap(), 1);
}

#[test]
fn an_app_without_these_windows_announces_nothing_and_shows_nothing() {
    let ui = Arc::new(Window::default());
    let (_dir, agent) = setup(ui.clone());
    let note = add(&agent, ItemKind::Note, "Door code");
    let features = call(&agent, "status", json!({}))["result"]["features"].clone();
    for feature in DESKTOP {
        assert!(!features.as_array().unwrap().contains(&json!(feature)));
    }
    let answer = call(&agent, "app.show_item", json!({ "url": "", "id": note }));
    assert_eq!(code(&answer), "url_mismatch");
    assert!(ui.shown.lock().unwrap().is_empty());
    let answer = call(&agent, "app.new_item", json!({}));
    assert_eq!(code(&answer), "not_supported");
}
