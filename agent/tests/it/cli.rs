//! The `cli.*` requests of the `passyble` command-line tool, at the agent: which connections may
//! send them, grants per terminal session (until the lock or 10 idle minutes), what is never let
//! out (fill-only members, a policy that keeps a vault's data in the app, read-only mode), and
//! `cli.add`. Demo items and passwords only.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_agent::clock::ManualClock;
use pass_agent::{
    Agent, AgentConfig, AgentHost, CliAction, CliCaller, CliDecision, CliRequest, Consent,
    LinkedVaultConfig, PasskeyChoice, Timers, Ui, VaultRef,
};
use pass_core::{Item, ItemKind, MemberRole, SharedKind, UserKeyset, Vault};
use serde_json::{json, Value};

struct TestUi {
    answer: Mutex<Option<CliDecision>>,
    prompts: Mutex<Vec<CliRequest>>,
    /// `ai_allows_vault` for shared vaults (the organisation's export policy in the app).
    shared_allowed: AtomicBool,
}

impl Default for TestUi {
    fn default() -> Self {
        TestUi {
            answer: Mutex::new(Some(CliDecision::AllowTerminalUntilLock)),
            prompts: Mutex::default(),
            shared_allowed: AtomicBool::new(true),
        }
    }
}

impl Ui for TestUi {
    fn request_unlock(&self) -> bool {
        false
    }
    fn confirm_passkey_create(&self, _rp_id: &str, _user_name: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _rp_id: &str, _options: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
    fn notify_lock_state(&self, _locked: bool) {}
    fn confirm_cli(&self, request: &CliRequest) -> Option<CliDecision> {
        self.prompts.lock().unwrap().push(request.clone());
        *self.answer.lock().unwrap()
    }
    fn ai_allows_vault(&self, _vault: &VaultRef) -> bool {
        self.shared_allowed.load(Ordering::SeqCst)
    }
}

fn terminal(session: &str) -> CliCaller {
    CliCaller {
        pid: Some(4242),
        session: session.into(),
        program: "pwsh.exe".into(),
        terminal: "WindowsTerminal.exe".into(),
    }
}

fn cli(agent: &Agent, caller: &CliCaller, method: &str, params: Value) -> Value {
    let line = json!({ "id": 1, "method": method, "params": params }).to_string();
    serde_json::from_str(&agent.handle_cli_line(&line, caller)).unwrap()
}

fn login(title: &str, password: &str) -> Item {
    Item {
        kind: ItemKind::Login,
        title: title.into(),
        username: "deploy-bot".into(),
        password: password.into(),
        urls: vec!["https://deploy.example.com".into()],
        totp: Some("JBSWY3DPEHPK3PXP".into()),
        ..Default::default()
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    ui: Arc<TestUi>,
    clock: Arc<ManualClock>,
    agent: Arc<Agent>,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let ui = Arc::new(TestUi::default());
    let clock = Arc::new(ManualClock::at_system_time());
    let agent = Agent::with_host(
        AgentConfig::new(
            dir.path().join("pass.vault"),
            "laptop".into(),
            Duration::from_secs(3600),
        ),
        ui.clone(),
        AgentHost {
            store: Arc::new(pass_agent::store::FileStore),
            clock: clock.clone(),
            timers: Timers::Thread,
        },
    );
    agent.create_vault("master").unwrap();
    agent
        .vault()
        .unwrap()
        .upsert(login("Mine", "my-own-pass"))
        .unwrap();
    Setup {
        _dir: dir,
        ui,
        clock,
        agent,
    }
}

#[test]
fn a_grant_covers_its_terminal_until_the_lock_or_ten_idle_minutes() {
    let t = setup();
    let one = terminal("100:1");
    let r = cli(&t.agent, &one, "cli.get", json!({ "item": "Mine" }));
    assert_eq!(r["result"]["fields"][0]["value"], "my-own-pass", "{r}");
    let prompts = t.ui.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].action, CliAction::Get);
    assert_eq!(prompts[0].item.as_deref(), Some("Mine"));
    assert_eq!(prompts[0].program, "pwsh.exe");
    assert_eq!(prompts[0].terminal, "WindowsTerminal.exe");
    assert!(prompts[0].verify && prompts[0].can_remember);

    // Same terminal: no prompt. Another terminal (or the same shell id started again): asked.
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 1);
    cli(&t.agent, &terminal("100:2"), "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 2);
    assert!(
        !t.ui.prompts.lock().unwrap()[1].verify,
        "confirmed once per unlock"
    );
    let status = cli(&t.agent, &one, "cli.status", json!({}));
    assert_eq!(status["result"]["allowed"], true);
    assert_eq!(t.agent.cli_grants().len(), 2);

    // Used within 10 minutes, it lives on; 10 idle minutes end it.
    t.clock.advance(Duration::from_secs(9 * 60));
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 2);
    t.clock.advance(Duration::from_secs(8 * 60));
    assert_eq!(
        t.agent.cli_grants().len(),
        1,
        "the other terminal idled out"
    );
    t.clock.advance(Duration::from_secs(60));
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 2);
    t.clock.advance(Duration::from_secs(10 * 60));
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 3);

    // Revoked from the Developer page, and every lock ends all of them.
    assert!(t.agent.cli_revoke("100:1"));
    assert!(t.agent.cli_grants().is_empty());
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.agent.cli_grants().len(), 1);
    t.agent.lock();
    assert!(t.agent.cli_grants().is_empty());
    t.agent.unlock("master").unwrap();
    cli(&t.agent, &one, "cli.list", json!({}));
    let prompts = t.ui.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 5);
    assert!(
        prompts[4].verify,
        "the first yes after an unlock is confirmed again"
    );
}

#[test]
fn an_unknown_terminal_is_asked_every_time_and_allow_once_remembers_nothing() {
    let t = setup();
    let unknown = terminal("");
    for n in 1..=2 {
        let r = cli(&t.agent, &unknown, "cli.get", json!({ "item": "Mine" }));
        assert!(r["result"].is_object(), "{r}");
        let prompts = t.ui.prompts.lock().unwrap().clone();
        assert_eq!(prompts.len(), n);
        assert!(!prompts[n - 1].can_remember);
    }
    assert!(t.agent.cli_grants().is_empty());
    *t.ui.answer.lock().unwrap() = Some(CliDecision::AllowOnce);
    let one = terminal("7:7");
    cli(&t.agent, &one, "cli.list", json!({}));
    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 4);
    assert!(t.agent.cli_grants().is_empty());
}

#[test]
fn denied_locked_and_a_ui_without_the_prompt() {
    let t = setup();
    *t.ui.answer.lock().unwrap() = Some(CliDecision::Deny);
    let one = terminal("1:1");
    let r = cli(&t.agent, &one, "cli.get", json!({ "item": "Mine" }));
    assert_eq!(r["error"]["code"], "cancelled", "{r}");
    assert!(t.agent.cli_grants().is_empty());
    *t.ui.answer.lock().unwrap() = None;
    let r = cli(&t.agent, &terminal("2:2"), "cli.list", json!({}));
    assert_eq!(r["error"]["code"], "not_supported", "{r}");
    t.agent.lock();
    let r = cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(r["error"]["code"], "locked", "{r}");
    // Status and generate need no vault and no approval.
    let r = cli(&t.agent, &one, "cli.status", json!({}));
    assert_eq!(r["result"]["locked"], true);
    let r = cli(
        &t.agent,
        &one,
        "cli.generate",
        json!({ "mode": "pin", "length": 8 }),
    );
    assert_eq!(r["result"]["value"].as_str().unwrap().len(), 8);
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 2);
}

#[test]
fn requests_do_not_count_as_activity() {
    let t = setup();
    let before = t.agent.idle_for();
    t.clock.advance(Duration::from_secs(120));
    let one = terminal("1:1");
    cli(&t.agent, &one, "cli.get", json!({ "item": "Mine" }));
    cli(&t.agent, &one, "cli.list", json!({}));
    assert!(t.agent.idle_for() >= before + Duration::from_secs(120));
}

#[test]
fn only_cli_methods_and_add_always_asks() {
    let t = setup();
    let one = terminal("1:1");
    let r = cli(&t.agent, &one, "status", json!({}));
    assert_eq!(r["error"]["code"], "invalid_params");
    let r = cli(&t.agent, &one, "ai.list", json!({}));
    assert_eq!(r["error"]["code"], "invalid_params");
    let line = json!({ "id": 1, "method": "cli.status", "params": {} }).to_string();
    let r: Value = serde_json::from_str(&t.agent.handle_line(&line)).unwrap();
    assert_eq!(
        r["error"]["code"], "invalid_params",
        "the browser protocol has no cli.*"
    );
    let r: Value = serde_json::from_str(&t.agent.handle_ai_line(&line)).unwrap();
    assert_eq!(
        r["error"]["code"], "invalid_params",
        "nor has the AI protocol"
    );

    cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 1);
    let r = cli(
        &t.agent,
        &one,
        "cli.add",
        json!({ "item": { "kind": "login", "title": "Added", "url": "added.example",
            "generate": { "length": 30 } } }),
    );
    assert_eq!(r["result"]["generated"], true, "{r}");
    let prompts = t.ui.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 2);
    assert_eq!(prompts[1].action, CliAction::Add);
    assert!(!prompts[1].can_remember);
    let id = r["result"]["id"].as_str().unwrap().to_string();
    let added = t.agent.peek_vault().unwrap().get(id).unwrap();
    assert_eq!(added.password.chars().count(), 30);
    assert_eq!(added.urls, ["https://added.example"]);

    // Only logins; never a password and a generated one at once; bad input asks nothing.
    for item in [
        json!({ "kind": "note", "title": "N" }),
        json!({ "kind": "login", "title": "" }),
        json!({ "kind": "login", "title": "X", "password": "a", "generate": {} }),
        json!({ "kind": "login", "title": "X", "url": "http://exa mple" }),
    ] {
        let r = cli(&t.agent, &one, "cli.add", json!({ "item": item }));
        assert_eq!(r["error"]["code"], "invalid_params", "{item}: {r}");
    }
    assert_eq!(t.ui.prompts.lock().unwrap().len(), 2);
    let r = cli(&t.agent, &one, "cli.list", json!({ "kind": "spaceship" }));
    assert_eq!(r["error"]["code"], "invalid_params", "{r}");
}

#[test]
fn read_only_mode_lists_and_lets_nothing_out() {
    let t = setup();
    let one = terminal("1:1");
    t.agent.set_update_required(true);
    let r = cli(&t.agent, &one, "cli.list", json!({}));
    assert_eq!(r["result"]["items"][0]["title"], "Mine", "{r}");
    for (method, params) in [
        ("cli.get", json!({ "item": "Mine" })),
        ("cli.totp", json!({ "item": "Mine" })),
        (
            "cli.add",
            json!({ "item": { "kind": "login", "title": "X" } }),
        ),
    ] {
        let r = cli(&t.agent, &one, method, params);
        assert_eq!(r["error"]["code"], "update_required", "{method}: {r}");
    }
}

#[test]
fn at_most_sixty_requests_a_minute() {
    let t = setup();
    let one = terminal("1:1");
    for _ in 0..pass_agent::CLI_REQUESTS_PER_MINUTE {
        assert!(cli(&t.agent, &one, "cli.status", json!({}))["result"].is_object());
    }
    let r = cli(&t.agent, &one, "cli.status", json!({}));
    assert_eq!(r["error"]["code"], "rate_limited");
    t.clock.advance(Duration::from_secs(61));
    assert!(cli(&t.agent, &one, "cli.status", json!({}))["result"].is_object());
}

const BOB: &str = "acc_bob";

fn home_verifying(keys: &pass_core::PublicKeys) -> Arc<Vault> {
    let kdf = pass_core::KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let home = Vault::create_with_kdf("demo master", "alice-home", kdf).unwrap();
    home.pin_contact(keys.clone(), pass_core::PERSONAL_SCOPE, &keys.fingerprint())
        .unwrap();
    home
}

/// Alice's shared vault with Bob in `role` and one login.
fn shared_file(alice: &UserKeyset, bob: &UserKeyset, role: MemberRole, title: &str, path: &Path) {
    let vault =
        Vault::create_shared(alice, SharedKind::Org, Some("org_acme".into()), "alice").unwrap();
    let bob_keys = bob.public_keys();
    vault
        .add_member(bob_keys.clone(), role, None, &home_verifying(&bob_keys))
        .unwrap();
    vault
        .upsert(login(title, &format!("{title}-secret")))
        .unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vault.serialize().unwrap()).unwrap();
}

fn with_shared(t: &Setup) {
    let home = t.agent.vault().unwrap();
    let bob = home.ensure_user_keyset(BOB).unwrap();
    t.agent.save().unwrap();
    let alice = UserKeyset::generate("acc_alice").unwrap();
    let path = |k: &str| -> PathBuf { t._dir.path().join("shared").join(format!("{k}.vault")) };
    shared_file(&alice, &bob, MemberRole::Edit, "Eng", &path("eng"));
    shared_file(&alice, &bob, MemberRole::Fill, "Deploy", &path("deploy"));
    t.agent.set_linked_vaults(
        ["eng", "deploy"]
            .iter()
            .map(|k| LinkedVaultConfig::local(&format!("o-acme/{k}"), k, BOB, path(k)))
            .collect(),
    );
    assert_eq!(t.agent.open_vaults().len(), 3, "the shared vaults are open");
}

#[test]
fn shared_vaults_follow_the_members_rights_and_the_policy() {
    let t = setup();
    with_shared(&t);
    let one = terminal("1:1");
    let r = cli(&t.agent, &one, "cli.list", json!({}));
    let titles: Vec<&str> = r["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles.len(), 3, "{r}");
    let r = cli(&t.agent, &one, "cli.list", json!({ "vault": "eng" }));
    assert_eq!(r["result"]["items"][0]["vault"], "eng", "{r}");
    assert_eq!(r["result"]["items"].as_array().unwrap().len(), 1);

    let r = cli(&t.agent, &one, "cli.get", json!({ "item": "Eng" }));
    assert_eq!(r["result"]["fields"][0]["value"], "Eng-secret", "{r}");
    // A fill-only member gets the username, never the password or the code.
    let r = cli(
        &t.agent,
        &one,
        "cli.get",
        json!({ "item": "Deploy", "fields": ["username"] }),
    );
    assert_eq!(r["result"]["fields"][0]["value"], "deploy-bot", "{r}");
    for (method, params) in [
        ("cli.get", json!({ "item": "Deploy" })),
        ("cli.get", json!({ "item": "Deploy", "fields": ["totp"] })),
        ("cli.totp", json!({ "item": "Deploy" })),
    ] {
        let r = cli(&t.agent, &one, method, params);
        assert_eq!(r["error"]["code"], "fill_only", "{method}: {r}");
    }

    // The organization keeps its vaults' data in Passyble: listed, but no secret leaves.
    t.ui.shared_allowed.store(false, Ordering::SeqCst);
    let r = cli(&t.agent, &one, "cli.get", json!({ "item": "Eng" }));
    assert_eq!(r["error"]["code"], "read_only", "{r}");
    let r = cli(&t.agent, &one, "cli.get", json!({ "item": "Mine" }));
    assert_eq!(
        r["result"]["fields"][0]["value"], "my-own-pass",
        "the home vault is the user's own"
    );
    let r = cli(
        &t.agent,
        &one,
        "cli.get",
        json!({ "item": "Eng", "fields": ["website"] }),
    );
    assert_eq!(
        r["result"]["fields"][0]["value"], "https://deploy.example.com",
        "{r}"
    );

    // Adding to a vault by name; a fill-only member's vault takes nothing.
    let r = cli(
        &t.agent,
        &one,
        "cli.add",
        json!({ "item": { "kind": "login", "title": "Team tool", "password": "demo" }, "vault": "eng" }),
    );
    assert_eq!(r["result"]["vault"], "eng", "{r}");
    let r = cli(
        &t.agent,
        &one,
        "cli.add",
        json!({ "item": { "kind": "login", "title": "No", "password": "demo" }, "vault": "deploy" }),
    );
    assert_eq!(r["error"]["code"], "read_only", "{r}");
    let r = cli(
        &t.agent,
        &one,
        "cli.add",
        json!({ "item": { "kind": "login", "title": "No", "password": "demo" }, "vault": "nowhere" }),
    );
    assert_eq!(r["error"]["code"], "not_found", "{r}");
}

/// A server started for the app: the command-line tool's executable may send `cli.*` only, any
/// other allowed client may not send `cli.*`. Here the test binary itself plays each in turn.
#[cfg(any(windows, target_os = "linux"))]
#[test]
fn ipc_roles_keep_cli_requests_to_the_tool() {
    use interprocess::local_socket::traits::Stream as _;
    use pass_agent::ipc::Role;
    use std::io::{BufRead, BufReader, Write};

    let _env = crate::ipc_env_lock();

    let me = std::env::current_exe().unwrap();
    let t = setup();
    let ask = |method: &str| -> Value {
        let (recv, mut send) = pass_agent::ipc::connect().unwrap().split();
        send.write_all(
            format!("{}\n", json!({ "id": 9, "method": method, "params": {} })).as_bytes(),
        )
        .unwrap();
        let line = BufReader::new(recv).lines().next().unwrap().unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let runtime = tempfile::tempdir().unwrap();
    let name = |role: &str| {
        #[cfg(windows)]
        std::env::set_var(
            "USERNAME",
            format!("pass-cli-roles-{role}-{}", std::process::id()),
        );
        #[cfg(unix)]
        {
            let dir = runtime.path().join(role);
            std::fs::create_dir_all(&dir).unwrap();
            std::env::set_var("XDG_RUNTIME_DIR", dir);
        }
    };

    name("cli");
    let _cli = pass_agent::ipc::Server::start_restricted_with(
        t.agent.clone(),
        vec![(me.clone(), Role::Cli)],
    )
    .unwrap();
    assert_eq!(ask("cli.status")["result"]["locked"], false);
    assert_eq!(ask("status")["error"]["code"], "invalid_params");
    assert_eq!(ask("ai.status")["error"]["code"], "invalid_params");
    // The tool's terminal session came from this process: approved, then remembered.
    let r = ask("cli.list");
    assert!(r["result"]["items"].is_array(), "{r}");
    let prompts = t.ui.prompts.lock().unwrap().clone();
    assert_eq!(prompts.len(), 1);
    let session = pass_agent::process::terminal_session(std::process::id());
    assert!(!session.key.is_empty());
    assert_eq!(prompts[0].program, session.program);
    assert_eq!(t.agent.cli_grants()[0].session, session.key);

    name("browser");
    let _browser = pass_agent::ipc::Server::start_restricted_with(
        t.agent.clone(),
        vec![(me.clone(), Role::Browser)],
    )
    .unwrap();
    assert_eq!(ask("status")["result"]["locked"], false);
    assert_eq!(ask("cli.status")["error"]["code"], "invalid_params");

    name("ai");
    let _ai = pass_agent::ipc::Server::start_restricted_with(
        t.agent.clone(),
        vec![(me.clone(), Role::Ai)],
    )
    .unwrap();
    assert_eq!(ask("ai.status")["result"]["locked"], false);
    assert_eq!(ask("cli.status")["error"]["code"], "invalid_params");

    name("nobody");
    let other = me.with_file_name("not-passyble.exe");
    let _none =
        pass_agent::ipc::Server::start_restricted_with(t.agent.clone(), vec![(other, Role::Cli)])
            .unwrap();
    let (recv, mut send) = pass_agent::ipc::connect().unwrap().split();
    let _ = send.write_all(b"{\"id\":1,\"method\":\"cli.status\"}\n");
    let mut line = String::new();
    let _ = BufReader::new(recv).read_line(&mut line);
    assert!(
        line.is_empty(),
        "a program not on the list gets no answer: {line}"
    );
    drop(runtime);
}
