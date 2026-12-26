//! Settings > For developers: the `passyble` command-line tool (Core/cli, docs/CLI.md). Where it is installed, whether
//! terminals find it (PATH, or on macOS the /usr/local/bin link), the terminals allowed until Passyble locks (with
//! Revoke), and the approval prompt the agent asks for ([`pass_agent::Ui::confirm_cli`]).
//!
//! Where the tool is: Windows `<install>\bin\passyble.exe` (a folder of its own, added to PATH by the installer,
//! so PATH gets nothing else of Passyble's); macOS `Passyble.app/Contents/MacOS/passyble`, linked from
//! `/usr/local/bin` by the page's "Install command-line tool"; Linux `/usr/bin/passyble` beside `Pass`. The agent
//! accepts `cli.*` requests from exactly that file ([`tool_path`]).
//!
//! `Pass.exe --cli-path add|remove` (Windows, run by the NSIS installer's hooks) adds `<install>\bin` to the user's
//! PATH or takes it out; the MSI sets the system PATH itself (Windows/installer/cli-path.wxs).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pass_agent::{CliAction, CliDecision, CliRequest};
use serde_json::{json, Value};
use tauri::State;

use crate::i18n::tr;
use crate::state::AppState;

type Res<T> = Result<T, String>;
type AppState_<'a> = State<'a, Arc<AppState>>;

pub const TOOL_EXE: &str = if cfg!(windows) { "passyble.exe" } else { "passyble" };

/// The argument the installer's hooks pass to `Pass.exe`.
pub const PATH_ARG: &str = "--cli-path";

/// Where macOS terminals find the tool once the user installed it from the Developer page.
pub const MAC_LINK: &str = "/usr/local/bin/passyble";

/// The tool installed with the app at `exe` (see the module docs).
pub fn tool_path_for(exe: &Path) -> PathBuf {
    if cfg!(windows) {
        exe.with_file_name("bin").join(TOOL_EXE)
    } else {
        exe.with_file_name(TOOL_EXE)
    }
}

/// The tool installed with this app, the only executable the agent takes `cli.*` requests from.
pub fn tool_path() -> Option<PathBuf> {
    std::env::current_exe().ok().map(|exe| tool_path_for(&exe))
}

/// `Pass.exe --cli-path add|remove`: the installer's PATH step. Exits before anything else; `None` without the
/// argument.
pub fn path_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.first().map(String::as_str) != Some(PATH_ARG) {
        return None;
    }
    let action = args.get(1).map(String::as_str).unwrap_or("");
    Some(match path_action(action) {
        Ok(changed) => {
            println!("{}", json!({ "action": action, "changed": changed }));
            0
        }
        Err(e) => {
            eprintln!("{}", json!({ "action": action, "error": e }));
            1
        }
    })
}

#[cfg(windows)]
fn path_action(action: &str) -> Res<bool> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = tool_path_for(&exe)
        .parent()
        .map(Path::to_path_buf)
        .ok_or("no folder")?;
    match action {
        "add" => pass_windows::user_path::add(&dir),
        "remove" => pass_windows::user_path::remove(&dir),
        other => Err(format!("unknown action {other}: use add or remove")),
    }
}

#[cfg(not(windows))]
fn path_action(_action: &str) -> Res<bool> {
    Err("only on Windows".into())
}

/// How terminals find the tool: `path` (Windows: its folder is in PATH; Linux: it is in /usr/bin), `link` (macOS:
/// /usr/local/bin/passyble leads to it), `not_on_path`, `link_missing` or `missing` (no tool beside the app, a
/// build without it).
fn reach(tool: &Path) -> &'static str {
    if !tool.is_file() {
        return "missing";
    }
    #[cfg(windows)]
    {
        let dir = tool.parent().unwrap_or(tool);
        let in_env = std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| same_dir(&d, dir)));
        if in_env || pass_windows::user_path::contains(dir) {
            "path"
        } else {
            "not_on_path"
        }
    }
    #[cfg(target_os = "macos")]
    {
        let linked = std::fs::canonicalize(MAC_LINK)
            .ok()
            .zip(std::fs::canonicalize(tool).ok())
            .is_some_and(|(a, b)| a == b);
        if linked {
            "link"
        } else {
            "link_missing"
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let dir = tool.parent().unwrap_or(tool);
        let in_env = std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| same_dir(&d, dir)));
        if in_env {
            "path"
        } else {
            "not_on_path"
        }
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn same_dir(a: &Path, b: &Path) -> bool {
    let key = |p: &Path| {
        let s = p.to_string_lossy().trim_end_matches(['\\', '/']).replace('/', "\\");
        if cfg!(windows) {
            s.to_lowercase()
        } else {
            s
        }
    };
    key(a) == key(b)
}

/// The usage lines the page shows (nothing secret, and the commands never take a secret as an argument).
pub fn examples() -> Value {
    json!([
        "passyble status",
        "passyble list github",
        "passyble get GitHub",
        "passyble get \"Home Wi-Fi\" --field wifi.ssid",
        "passyble totp GitHub",
        "passyble generate --length 24",
        "passyble add login --title GitHub --username me --url github.com --generate",
        "passyble lock",
    ])
}

/// Everything the Developer page shows about the command-line tool.
pub fn status(state: &AppState) -> Value {
    let tool = tool_path();
    let reach = tool.as_deref().map(reach).unwrap_or("missing");
    let grants = state.agent().map(|a| a.cli_grants()).unwrap_or_default();
    json!({
        "path": tool.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "reach": reach,
        "mac": cfg!(target_os = "macos"),
        "windows": cfg!(windows),
        "link": MAC_LINK,
        // What to add to a shell profile instead of the link (macOS), or of PATH (elsewhere).
        "path_line": tool.as_ref().and_then(|p| p.parent()).map(|d| path_line(&d.to_string_lossy(), cfg!(windows))),
        "examples": examples(),
        "grants": grants,
        "idle_minutes": pass_agent::CLI_GRANT_IDLE.as_secs() / 60,
    })
}

/// The line that puts `dir` on PATH: PowerShell for Windows, a shell profile line elsewhere.
pub fn path_line(dir: &str, windows: bool) -> String {
    if windows {
        let quoted = dir.replace('\'', "''");
        format!("[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';{quoted}', 'User')")
    } else {
        format!("export PATH=\"$PATH:{}\"", dir.replace('"', "\\\""))
    }
}

#[tauri::command]
pub fn cli_tool_state(state: AppState_<'_>) -> Res<Value> {
    Ok(status(&state))
}

#[tauri::command]
pub fn cli_tool_revoke(state: AppState_<'_>, session: String) -> Res<bool> {
    Ok(state.agent().is_some_and(|a| a.cli_revoke(&session)))
}

/// Copies a line the page shows (`path_line`, or `example:<n>`); nothing secret.
#[tauri::command]
pub fn cli_tool_copy(state: AppState_<'_>, what: String) -> Res<()> {
    let status = status(&state);
    let text = match what.split_once(':') {
        Some(("example", n)) => n.parse::<usize>().ok().and_then(|n| status["examples"][n].as_str().map(str::to_string)),
        _ if what == "path_line" => status["path_line"].as_str().map(str::to_string),
        _ if what == "path" => status["path"].as_str().map(str::to_string),
        _ => None,
    }
    .ok_or_else(|| tr!("errors.generic"))?;
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|e| crate::errors::logged(tr!("errors.copy_failed"), "clipboard", e))
}

/// macOS: links /usr/local/bin/passyble to the tool inside the app, with the system's administrator prompt (the
/// folder belongs to root). Elsewhere there is nothing to install: the installer did it.
#[tauri::command]
pub fn cli_tool_install(state: AppState_<'_>) -> Res<Value> {
    #[cfg(target_os = "macos")]
    {
        let tool = tool_path().filter(|t| t.is_file()).ok_or_else(|| tr!("cli.missing"))?;
        let script = mac_link_script(&tool.to_string_lossy());
        let output = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&script)
            .output()
            .map_err(|e| crate::errors::logged(tr!("cli.install_failed"), "cli link", e))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            // -128: the user cancelled the administrator prompt.
            if err.contains("-128") {
                return Ok(status(&state));
            }
            return Err(crate::errors::logged(tr!("cli.install_failed"), "cli link", err.trim()));
        }
    }
    Ok(status(&state))
}

/// The AppleScript that makes the link as administrator: `mkdir -p /usr/local/bin` and `ln -sf`, the tool's path
/// quoted for the shell and for AppleScript.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn mac_link_script(tool: &str) -> String {
    let shell_quoted = format!("'{}'", tool.replace('\'', "'\\''"));
    let command = format!("/bin/mkdir -p /usr/local/bin && /bin/ln -sf {shell_quoted} {MAC_LINK}");
    let applescript = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{applescript}\" with administrator privileges")
}

/// The "cli" prompt's data: the program and its terminal, what it asks, and whether "Allow this terminal until
/// locked" is offered.
pub fn prompt_data(request: &CliRequest) -> Value {
    let text = |s: &str| if s.trim().is_empty() { None } else { Some(s.to_string()) };
    json!({
        "program": text(&request.program),
        "terminal": text(&request.terminal),
        "action": request.action.as_str(),
        "item": request.item,
        "can_remember": request.can_remember,
        "always": request.action == CliAction::Add,
    })
}

/// The answer to "cli": `{ decision: "once" | "until_lock" }`; anything else (Deny, closed, timed out) is Deny.
/// "until_lock" without [`CliRequest::can_remember`] counts as once.
pub fn decision(answer: Option<&Value>, can_remember: bool) -> CliDecision {
    match answer.and_then(|a| a.get("decision")).and_then(Value::as_str) {
        Some("once") => CliDecision::AllowOnce,
        Some("until_lock") if can_remember => CliDecision::AllowTerminalUntilLock,
        Some("until_lock") => CliDecision::AllowOnce,
        _ => CliDecision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(action: CliAction, can_remember: bool) -> CliRequest {
        CliRequest {
            program: "pwsh.exe".into(),
            terminal: "WindowsTerminal.exe".into(),
            action,
            item: Some("GitHub".into()),
            verify: true,
            can_remember,
        }
    }

    #[test]
    fn the_tool_lives_in_its_own_folder_on_windows() {
        if cfg!(windows) {
            assert_eq!(
                tool_path_for(Path::new(r"C:\Users\Ann\AppData\Local\Programs\Passyble\Pass.exe")),
                PathBuf::from(r"C:\Users\Ann\AppData\Local\Programs\Passyble\bin\passyble.exe")
            );
        } else {
            assert_eq!(
                tool_path_for(Path::new("/Applications/Passyble.app/Contents/MacOS/Pass")),
                PathBuf::from("/Applications/Passyble.app/Contents/MacOS/passyble")
            );
            assert_eq!(tool_path_for(Path::new("/usr/bin/Pass")), PathBuf::from("/usr/bin/passyble"));
        }
    }

    #[test]
    fn prompt_answers() {
        assert_eq!(decision(Some(&json!({ "decision": "until_lock" })), true), CliDecision::AllowTerminalUntilLock);
        assert_eq!(decision(Some(&json!({ "decision": "until_lock" })), false), CliDecision::AllowOnce);
        assert_eq!(decision(Some(&json!({ "decision": "once" })), true), CliDecision::AllowOnce);
        assert_eq!(decision(Some(&json!({ "decision": "deny" })), true), CliDecision::Deny);
        assert_eq!(decision(Some(&json!({})), true), CliDecision::Deny);
        assert_eq!(decision(None, true), CliDecision::Deny);
        let data = prompt_data(&request(CliAction::Add, false));
        assert_eq!(data["action"], "add");
        assert_eq!(data["always"], true);
        assert_eq!(data["item"], "GitHub");
        let data = prompt_data(&CliRequest { program: " ".into(), terminal: String::new(), ..request(CliAction::List, true) });
        assert_eq!(data["program"], Value::Null);
        assert_eq!(data["terminal"], Value::Null);
        assert_eq!(data["can_remember"], true);
    }

    #[test]
    fn path_lines_and_mac_link() {
        assert_eq!(
            path_line(r"C:\Users\O'Neil\Programs\Passyble\bin", true),
            r"[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';C:\Users\O''Neil\Programs\Passyble\bin', 'User')"
        );
        assert_eq!(
            path_line("/Applications/Passyble.app/Contents/MacOS", false),
            "export PATH=\"$PATH:/Applications/Passyble.app/Contents/MacOS\""
        );
        assert_eq!(
            mac_link_script("/Applications/My \"Apps\"/Passyble.app/Contents/MacOS/passyble"),
            r#"do shell script "/bin/mkdir -p /usr/local/bin && /bin/ln -sf '/Applications/My \"Apps\"/Passyble.app/Contents/MacOS/passyble' /usr/local/bin/passyble" with administrator privileges"#
        );
        assert_eq!(
            mac_link_script("/Apps/it's/passyble"),
            r#"do shell script "/bin/mkdir -p /usr/local/bin && /bin/ln -sf '/Apps/it'\\''s/passyble' /usr/local/bin/passyble" with administrator privileges"#
        );
        assert!(examples().as_array().unwrap().iter().all(|e| !e.as_str().unwrap().contains("--password ")));
    }

    #[test]
    fn same_folder_ignores_a_trailing_separator() {
        assert!(same_dir(Path::new("/usr/bin/"), Path::new("/usr/bin")));
        assert!(!same_dir(Path::new("/usr/bin2"), Path::new("/usr/bin")));
    }

    /// The NSIS hooks run `Pass.exe --cli-path add` after an install and `remove` before an uninstall (not an
    /// update), and the MSI fragment puts the same folder on the system PATH.
    #[test]
    fn the_installers_put_the_bin_folder_on_path() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Windows/installer");
        let Ok(nsis) = std::fs::read_to_string(root.join("installer-hooks.nsh")) else {
            return; // Not checked out beside Core.
        };
        assert!(nsis.contains(&format!("!define PASS_CLI_PATH_ARG \"{PATH_ARG}\"")));
        assert!(nsis.contains("ExecWait '\"$INSTDIR\\${MAINBINARYNAME}.exe\" ${PASS_CLI_PATH_ARG} ${action}'"));
        assert!(nsis.contains("!define PASS_CLI_DIR \"bin\"") && nsis.contains(&format!("!define PASS_CLI_EXE \"{TOOL_EXE}\"")));
        let post = nsis.split("!macro NSIS_HOOK_POSTINSTALL").nth(1).unwrap().split("!macroend").next().unwrap();
        assert!(post.contains("!insertmacro PASS_CLI_PATH \"add\""));
        let pre_un = nsis.split("!macro NSIS_HOOK_PREUNINSTALL").nth(1).unwrap().split("!macroend").next().unwrap();
        let remove = pre_un.find("!insertmacro PASS_CLI_PATH \"remove\"").expect("remove before the files go");
        assert!(pre_un[..remove].contains("${If} $UpdateMode <> 1"), "updates keep the folder on PATH");
        // The PATH is never read or written by NSIS itself (its strings would cut a long PATH short).
        assert!(!nsis.contains("\"Environment\""), "no NSIS registry access to the environment");
        let wix = std::fs::read_to_string(root.join("cli-path.wxs")).unwrap();
        assert!(wix.contains(r#"Value="[INSTALLDIR]bin""#) && wix.contains(r#"System="yes""#) && wix.contains(r#"Part="last""#));
        let conf = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json")).unwrap();
        assert!(conf.contains("cli-path.wxs") && conf.contains("PassCliPath"));
        let bundle = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.bundle.conf.json")).unwrap();
        assert!(bundle.contains("\"cli/passyble.exe\": \"bin/passyble.exe\""));
    }
}
