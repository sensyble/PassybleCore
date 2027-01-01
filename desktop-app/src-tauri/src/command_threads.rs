//! Which thread a window's command runs on.
//!
//! Tauri runs a plain `#[tauri::command] fn` on the UI thread, the one that draws the windows, answers the tray and
//! the shortcuts, and that every window getter elsewhere waits for. A command that waits there (for a lock, the disk,
//! the clipboard's owner, another process) freezes all of Passyble, and one that waits for a lock whose holder asks for
//! a window's state never ends. So only the commands in [`UI_THREAD`] run there; [`dispatch`] moves the others:
//!
//! * [`ORDERED`]: one thread, in the order the windows sent them, as before: a save, the delete after it and the
//!   list read after that never overlap or overtake each other. The tray's and the shortcuts' Lock go through it too
//!   ([`ordered`]), so a lock never overtakes a save.
//! * [`PROMPTS`]: a second such thread for prompts, popups and Cancel, which must answer while a save waits for a disk.
//! * [`OWN_THREAD`]: reads that don't depend on each other and can take long, and what opens another program.
//!
//! `async` commands are not listed: they only start here and do their work elsewhere. The tests fail for a plain
//! command that is in none of the lists, and for one in [`UI_THREAD`] that takes a lock.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tauri::ipc::Invoke;
use tauri::Wry;

use crate::i18n::tr;
use crate::state::lock;

/// Must run on the UI thread, and never waits: no lock, vault, disk or other process.
pub const UI_THREAD: &[&str] = &[
    // Looks at the keys held and the window in front at this moment, then sends Win+Z.
    "window_snap_layouts",
];

/// Prompts, popups and Cancel, in order.
pub const PROMPTS: &[&str] = &[
    "account_device_request_cancel",
    "account_sign_in_cancel",
    "answer_prompt",
    "cancel_hello_unlock",
    "cancel_unlock",
    "google_sign_in_cancel",
    "health_breach_cancel",
    "hide_window",
    "pending_prompts",
    "perf_painted",
    "qrscan_import",
    "qrscan_review",
    "qrscan_state",
    "quick_access_open",
    "quick_access_unlock",
    "quickpick_choose",
    "quickpick_generate",
    "quickpick_state",
    "quit_answer",
    "server_signin_cancel",
    "take_auto_hello",
    "totp_popup_copy",
    "totp_popup_state",
    "totp_popup_type",
    "unsaved_kept",
];

/// Everything that reads or changes the vault, the settings or a list of its own, in order.
pub const ORDERED: &[&str] = &[
    "accept_quarantined",
    "account_status",
    "ai_tools_clear_log",
    "ai_tools_copy",
    "ai_tools_revoke",
    "ai_tools_state",
    "app_versions_dismiss",
    "app_versions_status",
    "card_info",
    "cli_tool_copy",
    "cli_tool_revoke",
    "cli_tool_state",
    "copy_field",
    "copy_generated",
    "copy_history_password",
    "copy_secret",
    "delete_item",
    "delete_items",
    "dismiss_hello_offer",
    "draft_discard",
    "draft_open",
    "draft_put",
    "drafts_list",
    "emergency_items",
    "extension_copy",
    "generate_email",
    "generate_password",
    "generate_username",
    "generated_clear",
    "generated_copy",
    "generated_delete",
    "generated_list",
    "generated_password",
    "generator_settings",
    "get_item",
    "get_item_for_edit",
    "get_started_show",
    "health_breach_notice",
    "health_breach_status",
    "health_use_https",
    "import_cancel",
    "import_key_file_clear",
    "item_secret",
    "list_items",
    "local_reminder_dismiss",
    "lock",
    "master_password_check",
    "master_password_tip_dismiss",
    "merge_candidates",
    "merge_pair",
    "merge_preview",
    "merge_suggestions",
    "note_input",
    "otpauth_cancel",
    "otpauth_commit",
    "otpauth_handler_claim",
    "otpauth_handler_status",
    "otpauth_pending",
    "otpauth_review",
    "password_check",
    "password_history_entry",
    "policy_status",
    "qrscan_commit",
    "quarantined_version",
    "remove_alias_service",
    "rename_vault",
    "restart_app",
    "restore_item",
    "restore_items",
    "save_item",
    "search",
    "server_pair_take",
    "server_signin_link",
    "set_alias_service",
    "set_default_alias_service",
    "set_email_generator",
    "set_favorites",
    "set_vault_pins",
    "setup_progress",
    "shortcuts_state",
    "site_name_for",
    "site_suggestions",
    "ssh_agent_copy",
    "ssh_agent_restart",
    "ssh_agent_revoke",
    "ssh_agent_set",
    "ssh_agent_state",
    "ssh_key_new",
    "ssh_key_read",
    "status",
    "support_status",
    "teams_notices_dismiss",
    "teams_notifications_seen",
    "totp",
    "totp_check",
    "totp_qr",
    "trash_delete",
    "trash_empty",
    "trash_list",
    "trash_restore",
    "undo_merge",
    "update_status",
    "url_suggests_host_only",
    "vault_items_vaults",
    "vault_pins",
    "vault_tags",
    "wifi_qr",
];

/// Each on a thread of its own: independent reads that can take long (the registry, Windows' package and passkey
/// services, folders in a cloud drive) and whatever opens a browser or another program.
pub const OWN_THREAD: &[&str] = &[
    // macOS: waits for the administrator prompt.
    "cli_tool_install",
    "extension_open_browser",
    "extension_open_store",
    "extension_show",
    "get_settings",
    "health_open_guide",
    "i18n_state",
    "open_item_url",
    "open_log_folder",
    "open_releases_page",
    "open_sensyble_site",
    "org_billing_open",
    "otpauth_handler_open_settings",
    "passkey_provider_open",
    "password_health",
    "reveal_vault",
    "support_diagnostics",
    "support_open_web",
    "update_open_notes",
    "vault_path_synced",
    "vault_suggestions",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `async` commands (they leave the UI thread themselves) and [`UI_THREAD`].
    Here,
    Ordered,
    Prompts,
    Own,
}

pub fn place(command: &str) -> Place {
    if ORDERED.contains(&command) {
        Place::Ordered
    } else if PROMPTS.contains(&command) {
        Place::Prompts
    } else if OWN_THREAD.contains(&command) {
        Place::Own
    } else {
        Place::Here
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// One thread that runs its jobs in the order they came.
struct Lane {
    jobs: mpsc::Sender<(String, Job)>,
    /// What runs now, since when, and whether the log said so ([`stuck`]).
    now: Arc<Mutex<Option<Running>>>,
}

struct Running {
    name: String,
    since: Instant,
    reported: bool,
}

impl Lane {
    fn new(name: &str) -> Lane {
        let (jobs, rx) = mpsc::channel::<(String, Job)>();
        let now = Arc::new(Mutex::new(None));
        let running = now.clone();
        let spawned = thread::Builder::new().name(name.into()).spawn(move || {
            for (name, job) in rx {
                *lock(&running) = Some(Running {
                    name,
                    since: Instant::now(),
                    reported: false,
                });
                // The panic hook logs it (applog.rs); the thread goes on with the next job.
                let _ = catch_unwind(AssertUnwindSafe(job));
                *lock(&running) = None;
            }
        });
        if spawned.is_err() {
            crate::applog::plog!("commands: no {name} thread");
        }
        Lane { jobs, now }
    }

    fn run(&self, name: &str, job: Job) {
        // Without its thread the job still runs, here.
        if let Err(mpsc::SendError((_, job))) = self.jobs.send((name.to_string(), job)) {
            job();
        }
    }

    fn settle(&self, limit: Duration) -> bool {
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move || {
            let _ = tx.send(());
        });
        self.run("settle", job);
        rx.recv_timeout(limit).is_ok()
    }

    /// The job that has run for `limit` or longer, once.
    fn stuck(&self, limit: Duration) -> Option<String> {
        let mut now = lock(&self.now);
        let running = now.as_mut()?;
        if running.reported || running.since.elapsed() < limit {
            return None;
        }
        running.reported = true;
        Some(running.name.clone())
    }
}

static ORDERED_LANE: LazyLock<Lane> = LazyLock::new(|| Lane::new("pass-commands"));
static PROMPTS_LANE: LazyLock<Lane> = LazyLock::new(|| Lane::new("pass-prompt-commands"));

/// Runs `job` behind the windows' vault commands sent so far, never on the UI thread.
pub fn ordered(name: &str, job: impl FnOnce() + Send + 'static) {
    ORDERED_LANE.run(name, Box::new(job));
}

/// Waits (at most `limit`) for the vault commands sent so far, before the app exits. `false`: something still runs.
/// Not from a command: it would wait for itself.
pub fn settle(limit: Duration) -> bool {
    ORDERED_LANE.settle(limit)
}

/// A command that has not ended for `limit`, for the log (ui_watchdog.rs). Each is named once.
pub fn stuck(limit: Duration) -> Option<String> {
    ORDERED_LANE
        .stuck(limit)
        .or_else(|| PROMPTS_LANE.stuck(limit))
}

/// Runs `invoke` on the thread its command belongs to. `false`: no such command (Tauri answers).
pub fn dispatch<F>(handler: &Arc<F>, invoke: Invoke<Wry>) -> bool
where
    F: Fn(Invoke<Wry>) -> bool + Send + Sync + 'static,
{
    let command = invoke.message.command().to_string();
    let place = place(&command);
    if place == Place::Here {
        return handler(invoke);
    }
    let handler = handler.clone();
    let name = command.clone();
    let job: Job = Box::new(move || {
        let answer = invoke.resolver.clone();
        match catch_unwind(AssertUnwindSafe(|| handler(invoke))) {
            Ok(true) => {}
            Ok(false) => answer.reject(format!("Command {command} not found")),
            // Else the window would wait for an answer forever.
            Err(_) => answer.reject(tr!("errors.generic")),
        }
    });
    match place {
        Place::Ordered => ORDERED_LANE.run(&name, job),
        Place::Prompts => PROMPTS_LANE.run(&name, job),
        Place::Here | Place::Own => drop(tauri::async_runtime::spawn_blocking(job)),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Every `#[tauri::command]` in src: its name, and its text when it is a plain `fn` (`None`: `async`).
    fn commands() -> BTreeMap<String, Option<String>> {
        let mut files = Vec::new();
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let mut found = BTreeMap::new();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap().replace('\r', "");
            let mut rest = text.as_str();
            while let Some(at) = rest.find("\n#[tauri::command") {
                rest = &rest[at + 1..];
                let end = rest.find("\n}\n").unwrap_or(rest.len());
                let item = &rest[..end];
                let head = &item[..item.find("fn ").expect("a command is a fn") + 3];
                let name: String = item[head.len()..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let plain = !head.contains("async fn") && !head.contains("command(async");
                found.insert(name, plain.then(|| item.to_string()));
                rest = &rest[end..];
            }
        }
        found
    }

    #[test]
    fn every_plain_command_has_one_place() {
        let commands = commands();
        assert!(commands.len() > 300, "{}", commands.len());
        let lists = [UI_THREAD, PROMPTS, ORDERED, OWN_THREAD];
        let mut wrong = Vec::new();
        for (name, plain) in &commands {
            let listed = lists.iter().filter(|l| l.contains(&name.as_str())).count();
            if listed != usize::from(plain.is_some()) {
                wrong.push(format!(
                    "{name}: {}, in {listed} lists",
                    if plain.is_some() { "plain" } else { "async" }
                ));
            }
        }
        for name in lists.iter().flat_map(|l| l.iter()) {
            if !commands.contains_key(*name) {
                wrong.push(format!("{name}: listed, but no such command"));
            }
        }
        assert!(
            wrong.is_empty(),
            "a plain command runs on the UI thread unless command_threads.rs moves it: put each in \
             exactly one list (async commands in none): {wrong:#?}"
        );
    }

    /// What a command on the UI thread may not touch: anything that can wait.
    const WAITS: &[&str] = &[
        "lock(", "guard(", ".lock()", "AppState", "app_state(", "agent", "vault", "settings", "with_state(",
        "std::fs", "fs::", ".exists()", "Command::new", "open_browser", "Clipboard", "clipboard::", "block_on",
        "recv(", "recv_timeout(", "sleep(", ".join()", "popups::",
    ];

    #[test]
    fn a_command_on_the_ui_thread_never_waits() {
        let commands = commands();
        for name in UI_THREAD {
            let text = commands[*name].as_ref().expect("plain");
            for wait in WAITS {
                assert!(
                    !text.contains(wait),
                    "{name} runs on the UI thread and contains `{wait}`: move it to another list"
                );
            }
        }
        // The check itself finds a lock.
        let lock = commands["totp_popup_state"].as_ref().expect("plain");
        assert!(WAITS.iter().any(|w| lock.contains(w)));
    }

    /// A sync holds the agent's sync lock for as long as the network takes. The windows' vault commands wait for each
    /// other, so one that syncs would hold up every save, search and prompt behind it: such a command is `async`, or
    /// kicks the sync thread.
    #[test]
    fn no_command_in_a_shared_lane_syncs() {
        let commands = commands();
        for name in UI_THREAD.iter().chain(ORDERED).chain(PROMPTS) {
            let text = commands[*name].as_ref().expect("plain");
            for sync in [".sync()", ".sync_gdrive(", ".sync_shared(", ".sync_linked(", ".sync_all(", "sync_now(", "::sync_all("] {
                assert!(!text.contains(sync), "{name} contains `{sync}`");
            }
        }
    }

    #[test]
    fn a_save_a_delete_and_a_read_share_one_thread_and_prompts_another() {
        for command in [
            "save_item", "delete_item", "restore_item", "undo_merge", "lock", "status", "list_items", "search",
            "trash_empty", "copy_secret",
        ] {
            assert_eq!(place(command), Place::Ordered, "{command}");
        }
        for command in ["answer_prompt", "hide_window", "quickpick_choose", "totp_popup_type", "cancel_unlock"] {
            assert_eq!(place(command), Place::Prompts, "{command}");
        }
        assert_eq!(place("unlock"), Place::Here, "async");
        assert_eq!(place("no_such_command"), Place::Here);
    }

    #[test]
    fn a_lane_keeps_the_order_and_survives_a_panic() {
        let lane = Lane::new("test-lane");
        let seen = Arc::new(Mutex::new(Vec::new()));
        for n in 0..50 {
            let seen = seen.clone();
            lane.run(
                "job",
                Box::new(move || {
                    if n == 7 {
                        panic!("job 7");
                    }
                    if n % 10 == 0 {
                        thread::sleep(Duration::from_millis(2));
                    }
                    lock(&seen).push(n);
                }),
            );
        }
        assert!(lane.settle(Duration::from_secs(10)));
        let expected: Vec<i32> = (0..50).filter(|n| *n != 7).collect();
        assert_eq!(*lock(&seen), expected);
    }

    #[test]
    fn a_job_that_never_ends_is_named_once_and_settling_gives_up() {
        let lane = Lane::new("test-stuck-lane");
        let (release, wait) = mpsc::channel::<()>();
        let (started, running) = mpsc::channel::<()>();
        lane.run(
            "save_item",
            Box::new(move || {
                let _ = started.send(());
                let _ = wait.recv();
            }),
        );
        running.recv().unwrap();
        assert_eq!(lane.stuck(Duration::from_secs(60)), None);
        assert_eq!(lane.stuck(Duration::ZERO).as_deref(), Some("save_item"));
        assert_eq!(lane.stuck(Duration::ZERO), None, "said once");
        assert!(!lane.settle(Duration::from_millis(20)));
        drop(release);
        assert!(lane.settle(Duration::from_secs(10)));
        // The settling job answered, but may not have ended yet.
        let asked = Instant::now();
        while lock(&lane.now).is_some() {
            assert!(asked.elapsed() < Duration::from_secs(10), "the lane never came to rest");
            thread::yield_now();
        }
        assert_eq!(lane.stuck(Duration::ZERO), None);
    }
}
