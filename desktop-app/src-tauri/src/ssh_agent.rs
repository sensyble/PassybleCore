//! Settings → For developers → SSH agent: Passyble answers `ssh`, `git` and `ssh-keygen -Y sign` with the SSH keys
//! marked "Use with SSH agent" (`pass_agent::ssh`, docs/SSH_AGENT.md). Off by default; the switch starts and stops
//! it at once.
//!
//! Where it listens:
//! - Windows: `\\.\pipe\openssh-ssh-agent`, Windows OpenSSH's own pipe, when it is free (the owner's choice: `ssh`
//!   and `git` with Windows OpenSSH then work with no setup), else `\\.\pipe\passyble-ssh-agent`. While the
//!   "OpenSSH Authentication Agent" service runs it holds the first; the page says so and how to stop it. Passyble
//!   only reads the service's state. Git for Windows' own ssh can't use pipes: `core.sshCommand` points it at
//!   Windows OpenSSH.
//! - macOS: `~/.passyble/ssh-agent.sock`. Linux: `$XDG_RUNTIME_DIR/passyble/ssh-agent.sock`. Both 0600 in a 0700
//!   folder; `SSH_AUTH_SOCK` or `IdentityAgent` in `~/.ssh/config` points clients at it.
//!
//! Also the approval prompt's data (`Ui::confirm_ssh_sign`, "ssh-sign" in prompt.js) and how its answer reads.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pass_agent::ssh::server::{listen, SshAddress, SshServer};
use pass_agent::{Agent, SshDecision, SshSignRequest};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, State};

use crate::i18n::tr;
use crate::state::{lock, AppState};

type Res<T> = Result<T, String>;
type AppState_<'a> = State<'a, Arc<AppState>>;

/// Windows OpenSSH's agent pipe (`\\.\pipe\openssh-ssh-agent`), taken when free.
pub const OPENSSH_PIPE: &str = "openssh-ssh-agent";
/// Passyble's own pipe when Windows' agent service holds the other.
pub const PASSYBLE_PIPE: &str = "passyble-ssh-agent";
/// The "OpenSSH Authentication Agent" service.
pub const OPENSSH_SERVICE: &str = "ssh-agent";
/// The socket's file name on macOS and Linux.
pub const SOCKET_FILE: &str = "ssh-agent.sock";

struct Running {
    server: SshServer,
    /// Windows: the OpenSSH pipe was taken, so Passyble's own is used.
    default_held: bool,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);
/// Why the last start failed, for the page.
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Where the agent listens, in the order tried.
pub fn addresses() -> Vec<SshAddress> {
    if cfg!(windows) {
        vec![
            SshAddress::Pipe(OPENSSH_PIPE.into()),
            SshAddress::Pipe(PASSYBLE_PIPE.into()),
        ]
    } else {
        socket_path().map(SshAddress::Socket).into_iter().collect()
    }
}

/// `~/.passyble/ssh-agent.sock` on macOS; `$XDG_RUNTIME_DIR/passyble/ssh-agent.sock` on Linux (`~/.passyble` without
/// a runtime folder).
fn socket_path() -> Option<PathBuf> {
    socket_path_from(
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        dirs::home_dir(),
        cfg!(target_os = "macos"),
    )
}

fn socket_path_from(runtime: Option<PathBuf>, home: Option<PathBuf>, mac: bool) -> Option<PathBuf> {
    let runtime = runtime.filter(|r| !mac && r.is_absolute());
    match runtime {
        Some(dir) => Some(dir.join("passyble").join(SOCKET_FILE)),
        None => home.map(|h| h.join(".passyble").join(SOCKET_FILE)),
    }
}

/// Starts the agent's listener if the setting is on, the app has an agent and it isn't running yet.
pub fn start_if_enabled(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    if !state.settings().ssh_agent {
        return;
    }
    if let Some(agent) = state.agent() {
        let _ = start(agent);
    }
}

/// Called once the app's agent exists (`AppState::ensure_agent`).
pub fn agent_ready(app: &AppHandle, agent: &Arc<Agent>) {
    if app.state::<Arc<AppState>>().settings().ssh_agent {
        let _ = start(agent.clone());
    }
}

fn start(agent: Arc<Agent>) -> Res<()> {
    let mut running = lock(&RUNNING);
    if running.is_some() {
        return Ok(());
    }
    let mut first_error = None;
    for (i, address) in addresses().into_iter().enumerate() {
        match listen(agent.clone(), address) {
            Ok(server) => {
                crate::applog::plog!("ssh agent: listening at {}", server.address().display());
                *running = Some(Running {
                    server,
                    default_held: i > 0,
                });
                *lock(&LAST_ERROR) = None;
                return Ok(());
            }
            Err(e) => {
                crate::applog::plog!("ssh agent: can't listen: {e}");
                first_error.get_or_insert(e);
            }
        }
    }
    let message = match first_error {
        Some(e) => tr!("ssh.start_failed", error = e.to_string()),
        None => tr!("ssh.start_failed", error = "no address"),
    };
    *lock(&LAST_ERROR) = Some(message.clone());
    Err(message)
}

/// Stops the listener (if running); the pipe or socket is freed.
pub fn stop() {
    if let Some(running) = lock(&RUNNING).take() {
        crate::applog::plog!("ssh agent: stopped");
        running.server.stop();
    }
}

/// Whether Windows' "OpenSSH Authentication Agent" service runs (`None`: not installed, or not Windows).
fn service_running() -> Option<bool> {
    #[cfg(windows)]
    {
        pass_windows::process::service_running(OPENSSH_SERVICE)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// The name of the process that started `pid` (`git.exe` for the `ssh.exe` it runs), for the prompt.
pub fn parent_name(pid: u32) -> Option<String> {
    #[cfg(windows)]
    {
        pass_windows::process::parent(pid).map(|(_, name)| name)
    }
    #[cfg(target_os = "macos")]
    {
        let all = pass_macos::process::all();
        let parent = all.iter().find(|(p, _, _)| *p == pid)?.1;
        all.into_iter()
            .find(|(p, _, _)| *p == parent && parent != 0 && parent != pid)
            .map(|(_, _, name)| name)
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // `pid (comm) state ppid ...`: the name may hold spaces and parentheses, so read after the last `)`.
        let ppid: u32 = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()?;
        if ppid == 0 || ppid == pid {
            return None;
        }
        let comm = std::fs::read_to_string(format!("/proc/{ppid}/comm")).ok()?;
        Some(comm.trim().to_string()).filter(|c| !c.is_empty())
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// The setup lines for `address`: `SSH_AUTH_SOCK` for the shell, `IdentityAgent` for `~/.ssh/config`, and on
/// Windows the Git for Windows `core.sshCommand` line.
pub fn setup_snippets(address: &str, windows: bool) -> Value {
    let quoted = address.replace('"', "\\\"");
    let env = if windows {
        format!("[Environment]::SetEnvironmentVariable(\"SSH_AUTH_SOCK\", \"{quoted}\", \"User\")")
    } else {
        format!("export SSH_AUTH_SOCK=\"{quoted}\"")
    };
    // ssh_config reads `\\` as one backslash (Windows OpenSSH 9.5 turns `"\\.\pipe\x"` into `\.\pipe\x`), so
    // a pipe's backslashes are doubled there.
    let config = format!(
        "Host *\n    IdentityAgent \"{}\"",
        address.replace('\\', "\\\\").replace('"', "\\\"")
    );
    json!({
        "env": env,
        "config": config,
        "git": if windows { Some("git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe") } else { None },
    })
}

/// Everything the Developer page shows about the SSH agent.
pub fn status(state: &AppState) -> Value {
    let enabled = state.settings().ssh_agent;
    let running = lock(&RUNNING);
    let address = running.as_ref().map(|r| r.server.address().display());
    let default_held = running.as_ref().is_some_and(|r| r.default_held);
    let fallback = addresses().last().map(SshAddress::display).unwrap_or_default();
    let agent = state.agent();
    let grants = agent.as_ref().map(|a| a.ssh_grants()).unwrap_or_default();
    let locked = agent.as_ref().is_none_or(|a| a.is_locked());
    let keys = agent
        .as_ref()
        .filter(|_| !locked)
        .map(|a| offered_count(&a.open_vaults()))
        .unwrap_or(0);
    let windows = cfg!(windows);
    json!({
        "enabled": enabled,
        "running": running.is_some(),
        "address": address,
        "default_address": addresses().first().map(SshAddress::display),
        "default_held": default_held,
        "service_running": service_running(),
        "windows": windows,
        "error": if enabled && running.is_none() { lock(&LAST_ERROR).clone() } else { None },
        "setup": setup_snippets(address.as_deref().unwrap_or(&fallback), windows),
        "uses_default": windows && address.is_some() && !default_held,
        "grants": grants,
        "locked": locked,
        "keys": keys,
        "max_keys": pass_agent::ssh::MAX_KEYS,
    })
}

/// SSH keys marked for the agent in the open vaults (as the page counts them; the agent offers at most
/// [`pass_agent::ssh::MAX_KEYS`] of those it can sign with).
fn offered_count(vaults: &[(pass_agent::VaultRef, Arc<pass_core::Vault>)]) -> usize {
    vaults
        .iter()
        .filter(|(r, _)| r.home || (r.can_reveal && r.kind != pass_agent::VaultKind::Emergency))
        .flat_map(|(_, v)| v.usable_items())
        .filter(|i| {
            i.ssh_key
                .as_ref()
                .is_some_and(|k| k.agent && pass_core::ssh::ssh_can_sign(&k.key_type))
        })
        .count()
}

#[tauri::command]
pub fn ssh_agent_state(state: AppState_<'_>) -> Res<Value> {
    Ok(status(&state))
}

/// The switch: saves the setting and starts or stops the agent at once. A start that fails (pipe or socket taken)
/// leaves the setting on; the page shows why.
#[tauri::command]
pub fn ssh_agent_set(app: AppHandle, state: AppState_<'_>, enabled: bool) -> Res<Value> {
    state.update_settings(|s| {
        s.ssh_agent = enabled;
        Ok(())
    })?;
    if enabled {
        start_if_enabled(&app);
    } else {
        stop();
    }
    Ok(status(&state))
}

/// Turns the agent off and on again, for after the user stopped Windows' agent service: the OpenSSH pipe is tried
/// first again.
#[tauri::command]
pub fn ssh_agent_restart(app: AppHandle, state: AppState_<'_>) -> Res<Value> {
    stop();
    start_if_enabled(&app);
    Ok(status(&state))
}

#[tauri::command]
pub fn ssh_agent_revoke(state: AppState_<'_>, fingerprint: String, program_key: String) -> Res<bool> {
    Ok(state
        .agent()
        .is_some_and(|a| a.ssh_revoke(&fingerprint, &program_key)))
}

/// Copies a setup line (`address`, `env`, `config`, `git`); nothing secret.
#[tauri::command]
pub fn ssh_agent_copy(state: AppState_<'_>, what: String) -> Res<()> {
    let status = status(&state);
    let text = match what.as_str() {
        "address" => status["address"].as_str().map(str::to_string),
        _ => status["setup"][what.as_str()].as_str().map(str::to_string),
    }
    .ok_or_else(|| tr!("errors.generic"))?;
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|e| crate::errors::logged(tr!("errors.copy_failed"), "clipboard", e))
}

/// The "ssh-sign" prompt's data: the key, the program (and what started it), the server and user when the client
/// said, whether "Allow this program until locked" is offered.
pub fn sign_prompt_data(request: &SshSignRequest, parent: Option<&str>) -> Value {
    let program = request.client.name();
    json!({
        "key_title": request.key_title,
        "fingerprint": request.fingerprint,
        "algorithm": request.algorithm,
        "vault": request.vault,
        "program": if program.is_empty() { None } else { Some(program) },
        "program_path": if request.client.program.is_empty() { None } else { Some(request.client.program.clone()) },
        "parent": parent,
        "host": request.host,
        "host_key_type": request.host_key_type,
        "forwarded": request.forwarded,
        "user": request.user,
        "namespace": request.namespace,
        "can_remember": request.can_remember,
    })
}

/// The answer to "ssh-sign": `{ decision: "once" | "until_lock" }`; anything else (Deny, closed, timed out) is Deny.
/// "until_lock" without [`SshSignRequest::can_remember`] counts as once.
pub fn sign_decision(answer: Option<&Value>, can_remember: bool) -> SshDecision {
    match answer.and_then(|a| a.get("decision")).and_then(Value::as_str) {
        Some("once") => SshDecision::AllowOnce,
        Some("until_lock") if can_remember => SshDecision::AllowProgramUntilLock,
        Some("until_lock") => SshDecision::AllowOnce,
        _ => SshDecision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass_agent::SshClient;

    #[test]
    fn socket_paths() {
        // Absolute on every OS the tests run on.
        let root = std::env::temp_dir();
        let home = Some(root.join("home"));
        let run = Some(root.join("run"));
        assert_eq!(
            socket_path_from(run.clone(), home.clone(), false),
            Some(root.join("run").join("passyble").join("ssh-agent.sock"))
        );
        // macOS ignores XDG_RUNTIME_DIR; Linux without one (or with a relative one) uses the home folder.
        let in_home = Some(root.join("home").join(".passyble").join("ssh-agent.sock"));
        assert_eq!(socket_path_from(run, home.clone(), true), in_home);
        assert_eq!(socket_path_from(Some(PathBuf::from("relative")), home.clone(), false), in_home);
        assert_eq!(socket_path_from(None, home, false), in_home);
        assert_eq!(socket_path_from(None, None, false), None);
    }

    #[test]
    fn windows_tries_the_openssh_pipe_first() {
        if cfg!(windows) {
            let shown: Vec<String> = addresses().iter().map(SshAddress::display).collect();
            assert_eq!(
                shown,
                [r"\\.\pipe\openssh-ssh-agent", r"\\.\pipe\passyble-ssh-agent"]
            );
        } else {
            assert_eq!(addresses().len(), 1);
        }
    }

    #[test]
    fn setup_lines() {
        let win = setup_snippets(r"\\.\pipe\passyble-ssh-agent", true);
        assert_eq!(
            win["env"],
            r#"[Environment]::SetEnvironmentVariable("SSH_AUTH_SOCK", "\\.\pipe\passyble-ssh-agent", "User")"#
        );
        assert_eq!(win["config"], r#"Host *
    IdentityAgent "\\\\.\\pipe\\passyble-ssh-agent""#);
        assert!(win["git"].as_str().unwrap().contains("core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe"));
        let unix = setup_snippets("/run/user/1000/passyble/ssh-agent.sock", false);
        assert_eq!(unix["env"], "export SSH_AUTH_SOCK=\"/run/user/1000/passyble/ssh-agent.sock\"");
        assert!(unix["git"].is_null());
    }

    fn request(can_remember: bool) -> SshSignRequest {
        SshSignRequest {
            item_id: "i1".into(),
            key_title: "Work laptop".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ssh-ed25519".into(),
            vault: None,
            client: SshClient {
                pid: Some(7),
                program: r"C:\Windows\System32\OpenSSH\ssh.exe".into(),
            },
            host: Some("SHA256:host".into()),
            host_key_type: Some("ssh-ed25519".into()),
            forwarded: false,
            user: Some("git".into()),
            namespace: None,
            verify: true,
            can_remember,
        }
    }

    #[test]
    fn prompt_data_and_answers() {
        let data = sign_prompt_data(&request(true), Some("git.exe"));
        assert_eq!(data["key_title"], "Work laptop");
        assert_eq!(data["fingerprint"], "SHA256:abc");
        assert_eq!(data["parent"], "git.exe");
        assert_eq!(data["host"], "SHA256:host");
        assert_eq!(data["user"], "git");
        assert_eq!(data["can_remember"], true);
        if cfg!(windows) {
            assert_eq!(data["program"], "ssh.exe");
        }
        let unknown = SshSignRequest {
            client: SshClient::default(),
            ..request(false)
        };
        let data = sign_prompt_data(&unknown, None);
        assert!(data["program"].is_null());
        assert!(data["program_path"].is_null());

        let answer = |v: Value| Some(v);
        assert_eq!(sign_decision(answer(json!({ "decision": "once" })).as_ref(), true), SshDecision::AllowOnce);
        assert_eq!(
            sign_decision(answer(json!({ "decision": "until_lock" })).as_ref(), true),
            SshDecision::AllowProgramUntilLock
        );
        assert_eq!(sign_decision(answer(json!({ "decision": "until_lock" })).as_ref(), false), SshDecision::AllowOnce);
        assert_eq!(sign_decision(answer(json!({ "decision": "deny" })).as_ref(), true), SshDecision::Deny);
        assert_eq!(sign_decision(answer(json!({})).as_ref(), true), SshDecision::Deny);
        assert_eq!(sign_decision(None, true), SshDecision::Deny);
    }
}
