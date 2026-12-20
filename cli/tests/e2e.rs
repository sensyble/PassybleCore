//! The command-line tool end to end: its arguments through `passyble_cli::run`, over the agent's
//! real pipe (or unix socket) to a desktop agent with a test vault and a fake `Ui` that answers
//! the approval prompt. The terminal session is this test process's parent, so every call here
//! comes from one terminal. Demo items and passwords only.
//!
//! The agent's pipe is named after the user: this test renames the user (Windows `USERNAME`) or
//! moves the socket (`XDG_RUNTIME_DIR`), so it never meets a running Passyble.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::process::Command;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use pass_agent::{
    Agent, AgentConfig, CliAction, CliDecision, CliRequest, Consent, PasskeyChoice, Ui,
};
use pass_core::{CustomField, FieldKind, Item, ItemKind, WifiData};
use passyble_cli::{call_over, run, CallError, Link};
use serde_json::{json, Value};

const GITHUB_PASSWORD: &str = "gh-demo-Pa55 word";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

#[derive(Default)]
struct TestUi {
    agent: Mutex<Option<Weak<Agent>>>,
    /// `request_unlock` unlocks only while this is set.
    unlock_allowed: Mutex<bool>,
    answers: Mutex<VecDeque<CliDecision>>,
    prompts: Mutex<Vec<CliRequest>>,
}

impl Ui for TestUi {
    fn request_unlock(&self) -> bool {
        if !*self.unlock_allowed.lock().unwrap() {
            return false;
        }
        let agent = self.agent.lock().unwrap().as_ref().and_then(Weak::upgrade);
        agent.is_some_and(|a| a.unlock("master").is_ok())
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
        Some(
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(CliDecision::Deny),
        )
    }
}

/// The agent's pipe without the server check (the test agent isn't `Pass.exe`).
struct TestLink;

impl Link for TestLink {
    fn call(&self, method: &str, params: Value) -> Result<Value, CallError> {
        let mut stream =
            pass_agent::ipc::connect().map_err(|e| CallError::Unreachable(e.to_string()))?;
        call_over(&mut stream, method, params)
    }
}

struct Out {
    code: u8,
    out: String,
    err: String,
}

fn cli(args: &[&str]) -> Out {
    cli_with(args, b"")
}

fn cli_with(args: &[&str], stdin: &[u8]) -> Out {
    let args: Vec<OsString> = std::iter::once("passyble")
        .chain(args.iter().copied())
        .map(OsString::from)
        .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(args, &TestLink, &mut &stdin[..], false, &mut out, &mut err);
    Out {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

fn login(title: &str, username: &str, password: &str) -> Item {
    Item {
        kind: ItemKind::Login,
        title: title.into(),
        username: username.into(),
        password: password.into(),
        urls: vec![format!(
            "https://{}.example",
            title.to_lowercase().replace(' ', "")
        )],
        ..Default::default()
    }
}

#[test]
fn cli_end_to_end() {
    let runtime = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    std::env::set_var(
        "USERNAME",
        format!("passyble-cli-test-{}", std::process::id()),
    );
    #[cfg(unix)]
    std::env::set_var("XDG_RUNTIME_DIR", runtime.path());

    let dir = tempfile::tempdir().unwrap();
    let ui = Arc::new(TestUi::default());
    let agent = Agent::new(
        AgentConfig::new(
            dir.path().join("pass.vault"),
            "laptop".into(),
            Duration::from_secs(900),
        ),
        ui.clone(),
    );
    *ui.agent.lock().unwrap() = Some(Arc::downgrade(&agent));
    agent.create_vault("master").unwrap();
    let vault = agent.vault().unwrap();
    let mut github = login("GitHub", "octo-ann", GITHUB_PASSWORD);
    github.totp = Some(TOTP_SECRET.into());
    github.fields.push(CustomField {
        name: "Recovery code".into(),
        value: "rc-1234".into(),
        kind: FieldKind::Hidden,
    });
    let github = vault.upsert(github).unwrap();
    let twin_a = vault.upsert(login("Twin", "first", "twin-a")).unwrap();
    let twin_b = vault.upsert(login("Twin", "second", "twin-b")).unwrap();
    vault
        .upsert(Item {
            kind: ItemKind::Wifi,
            title: "Home Wi-Fi".into(),
            password: "wifi-demo-pass".into(),
            wifi: Some(WifiData {
                ssid: "Home-5G".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    agent.save().unwrap();
    drop(vault);
    agent.lock();
    let _server = pass_agent::ipc::Server::start(agent.clone()).unwrap();

    // Status needs no approval; while locked it exits 3.
    let r = cli(&["status"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.out.contains("locked"), "{}", r.out);

    // Locked, and the user doesn't unlock: exit 3, nothing asked.
    let r = cli(&["list"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("locked"), "{}", r.err);
    assert!(ui.prompts.lock().unwrap().is_empty());

    // Unlocked on request; the first request asks, with Windows Hello after the yes.
    *ui.unlock_allowed.lock().unwrap() = true;
    ui.answers
        .lock()
        .unwrap()
        .push_back(CliDecision::AllowTerminalUntilLock);
    let r = cli(&["list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("GitHub") && r.out.contains("octo-ann"),
        "{}",
        r.out
    );
    assert!(r.out.contains("Home Wi-Fi"), "{}", r.out);
    assert!(!r.out.contains(GITHUB_PASSWORD));
    {
        let prompts = ui.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].action, CliAction::List);
        assert!(prompts[0].verify && prompts[0].can_remember);
        assert!(!prompts[0].program.is_empty(), "{:?}", prompts[0]);
    }
    assert!(!agent.is_locked());
    assert_eq!(agent.cli_grants().len(), 1);

    // The grant covers the next requests from this terminal: no more prompts.
    let r = cli(&["get", "github"]);
    assert_eq!(
        (r.code, r.out.as_str()),
        (0, format!("{GITHUB_PASSWORD}\n").as_str()),
        "{}",
        r.err
    );
    let r = cli(&[
        "get",
        "GitHub",
        "--field",
        "username",
        "-f",
        "Recovery code",
        "-f",
        "website",
    ]);
    assert_eq!(
        r.out, "octo-ann\nrc-1234\nhttps://github.example\n",
        "{}",
        r.err
    );
    let r = cli(&["get", "Home Wi-Fi", "--field", "wifi.ssid"]);
    assert_eq!(r.out, "Home-5G\n", "{}", r.err);
    let r = cli(&["get", &github.id, "--json"]);
    let answer: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(answer["title"], "GitHub");
    assert_eq!(
        answer["fields"][0],
        json!({ "name": "password", "value": GITHUB_PASSWORD })
    );
    let r = cli(&["totp", "GitHub"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let code = r.out.trim();
    assert!(
        code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()),
        "{code}"
    );
    let r = cli(&["--json", "list", "--kind", "wifi"]);
    let listed: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert_eq!(listed["items"][0]["title"], "Home Wi-Fi");
    assert_eq!(ui.prompts.lock().unwrap().len(), 1);

    // Ambiguous and missing names: exit 4, the candidates with their ids.
    let r = cli(&["get", "twin"]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(
        r.err.contains(&twin_a.id) && r.err.contains(&twin_b.id),
        "{}",
        r.err
    );
    assert!(r.out.is_empty());
    let r = cli(&["get", &twin_b.id]);
    assert_eq!(r.out, "twin-b\n");
    let r = cli(&["--json", "get", "Twin"]);
    assert_eq!(r.code, 4);
    let error: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(error["error"]["code"], "ambiguous");
    assert_eq!(
        error["error"]["data"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let r = cli(&["get", "Nothing like it"]);
    assert_eq!(r.code, 4);
    assert!(r.err.contains("passyble list"), "{}", r.err);
    let r = cli(&["get", "GitHub", "--field", "pin"]);
    assert_eq!(r.code, 4);
    assert!(r.err.contains("username"), "{}", r.err);

    // Generate asks nothing and touches no item.
    let r = cli(&["generate", "--length", "24"]);
    assert_eq!((r.code, r.out.trim().chars().count()), (0, 24));
    let r = cli(&["generate", "--pin"]);
    assert!(
        r.out.trim().chars().all(|c| c.is_ascii_digit()),
        "{}",
        r.out
    );

    // Add asks every time, even with the grant: once allowed, once denied.
    ui.answers.lock().unwrap().push_back(CliDecision::AllowOnce);
    let r = cli_with(
        &[
            "add",
            "login",
            "--title",
            "New Site",
            "--username",
            "me",
            "--url",
            "new.example",
            "--password-stdin",
        ],
        b"piped-demo-pass\n",
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let id = r.out.trim().to_string();
    let added = agent.peek_vault().unwrap().get(id.clone()).unwrap();
    assert_eq!(added.password, "piped-demo-pass");
    assert_eq!(added.urls, ["https://new.example"]);
    {
        let prompts = ui.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2);
        assert_eq!(prompts[1].action, CliAction::Add);
        assert_eq!(prompts[1].item.as_deref(), Some("New Site"));
        assert!(!prompts[1].can_remember && !prompts[1].verify);
    }
    let r = cli(&[
        "--json",
        "add",
        "login",
        "--title",
        "Generated",
        "--generate",
    ]);
    assert_eq!(r.code, 3, "{}", r.out);
    assert!(agent
        .peek_vault()
        .unwrap()
        .usable_items()
        .iter()
        .all(|i| i.title != "Generated"));
    // Reads still go through on the grant.
    assert_eq!(cli(&["get", "New Site"]).out, "piped-demo-pass\n");

    // Lock ends the grant; the next request asks again, and a Deny exits 3.
    let r = cli(&["lock"]);
    assert_eq!(r.code, 0);
    assert!(agent.is_locked());
    assert!(agent.cli_grants().is_empty());
    let r = cli(&["get", "GitHub"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.err.contains("Denied"), "{}", r.err);
    assert!(r.out.is_empty());
    assert_eq!(ui.prompts.lock().unwrap().len(), 4);
    assert!(
        ui.prompts.lock().unwrap()[3].verify,
        "first yes after the unlock again"
    );
    // Three denials in two minutes (the generated login's, this one and the next): refused
    // without asking.
    assert_eq!(cli(&["get", "GitHub"]).code, 3);
    assert_eq!(ui.prompts.lock().unwrap().len(), 5);
    let r = cli(&["get", "GitHub"]);
    assert_eq!(r.code, 3);
    assert!(r.err.contains("several times"), "{}", r.err);
    assert_eq!(ui.prompts.lock().unwrap().len(), 5);

    // At most 60 requests a minute.
    let mut limited = None;
    for n in 0..80 {
        let r = cli(&["status"]);
        if r.code == 1 {
            limited = Some((n, r.err));
            break;
        }
    }
    let (n, err) = limited.expect("rate limited");
    assert!(n < 60, "{n}");
    assert!(err.contains("Too many requests"), "{err}");
    drop(runtime);
}

/// The real binary: help, version, usage errors, and a clean error when no Passyble is there (it
/// only talks to the Passyble app installed with it).
#[test]
fn the_binary_runs_without_passyble() {
    let runtime = tempfile::tempdir().unwrap();
    let passyble = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_passyble"))
            .args(args)
            .env(
                "USERNAME",
                format!("passyble-cli-nobody-{}", std::process::id()),
            )
            .env("XDG_RUNTIME_DIR", runtime.path())
            .output()
            .unwrap()
    };
    let help = passyble(&["--help"]);
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    for command in ["status", "list", "get", "totp", "add", "generate", "lock"] {
        assert!(text.contains(command), "{command} in {text}");
    }
    assert!(!text.contains(char::from_u32(0x2014).unwrap()), "no long dash in the help");
    let version = passyble(&["--version"]);
    assert!(String::from_utf8(version.stdout)
        .unwrap()
        .starts_with("passyble "));
    assert_eq!(passyble(&["frobnicate"]).status.code(), Some(2));
    assert_eq!(passyble(&["get"]).status.code(), Some(2));

    let status = passyble(&["status"]);
    assert_eq!(status.status.code(), Some(1));
    let err = String::from_utf8(status.stderr).unwrap();
    assert!(err.contains("Passyble isn't running"), "{err}");
    let json = passyble(&["--json", "get", "GitHub"]);
    assert_eq!(json.status.code(), Some(1));
    let out: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(out["error"]["code"], "unreachable");
    drop(runtime);
}
