//! What the agent keeps for the `passyble` command-line tool (docs/CLI.md): "Allow this terminal
//! until locked" grants, whether the user confirmed with Windows Hello or Touch ID since the
//! unlock, and recent denials. In memory only, ended by every lock; a grant also ends after
//! [`GRANT_IDLE`] without a request from its terminal. Never a secret.
//!
//! The requests themselves are in `protocol/cli.rs`.

use std::collections::{HashMap, VecDeque};
use std::sync::MutexGuard;
use std::time::Duration;

use serde::Serialize;

use crate::clock::Instant;
use crate::Agent;

/// A terminal's grant ends after this long without a request from it.
pub const GRANT_IDLE: Duration = Duration::from_secs(10 * 60);

/// Denials of one terminal within [`DENIAL_WINDOW`] after which its requests are refused without
/// asking until the window has passed, so a script in a loop can't keep a prompt up.
pub(crate) const MAX_DENIALS: usize = 3;
pub(crate) const DENIAL_WINDOW: Duration = Duration::from_secs(120);

/// Most grants kept; the oldest goes first.
const MAX_GRANTS: usize = 32;

/// The process that runs the command-line tool, as the agent found it from the OS by the pipe's
/// client process id ([`crate::process::terminal_session`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CliCaller {
    /// The tool's process id.
    pub pid: Option<u32>,
    /// What a grant is bound to: the shell's process id and start time. `""` when unknown:
    /// nothing is remembered then and every request asks.
    pub session: String,
    /// The program that started the tool (`pwsh.exe`, `zsh`); `""` if unknown.
    pub program: String,
    /// The terminal program the shell runs in (`WindowsTerminal.exe`, `Code.exe`); `""` if unknown.
    pub terminal: String,
}

impl CliCaller {
    /// The caller with process id `pid` (the client end of the agent's pipe).
    #[cfg(feature = "native")]
    pub fn of_process(pid: Option<u32>) -> CliCaller {
        let Some(pid) = pid else {
            return CliCaller::default();
        };
        let session = crate::process::terminal_session(pid);
        CliCaller {
            pid: Some(pid),
            session: session.key,
            program: session.program,
            terminal: session.terminal,
        }
    }
}

/// What the command-line tool asks to do, as the approval prompt names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CliAction {
    /// `passyble list`: item titles and public details.
    List,
    /// `passyble get`: a field's value.
    Get,
    /// `passyble totp`: a 2FA code.
    Totp,
    /// `passyble add`: a new item. Asked every time.
    Add,
}

impl CliAction {
    pub fn as_str(self) -> &'static str {
        match self {
            CliAction::List => "list",
            CliAction::Get => "get",
            CliAction::Totp => "totp",
            CliAction::Add => "add",
        }
    }
}

/// "Let <program> in <terminal> use Passyble?" ([`crate::Ui::confirm_cli`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CliRequest {
    /// The program that started the tool (`pwsh.exe`); `""` if unknown.
    pub program: String,
    /// The terminal it runs in (`WindowsTerminal.exe`); `""` if unknown.
    pub terminal: String,
    pub action: CliAction,
    /// The item as the command named it (`passyble get github`), or the new item's title for
    /// [`CliAction::Add`]. `None` for a list.
    pub item: Option<String>,
    /// The first approval since the vault was unlocked: the UI confirms the user (Windows Hello,
    /// Touch ID or the master password) after a yes.
    pub verify: bool,
    /// "Allow this terminal until locked" can be offered: the terminal session is known and the
    /// action isn't [`CliAction::Add`].
    pub can_remember: bool,
}

/// The user's answer to [`crate::Ui::confirm_cli`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliDecision {
    /// Refused, closed, not confirmed or not answered within the prompt's time (2 minutes).
    Deny,
    /// This request only.
    AllowOnce,
    /// This request, and later ones from the same terminal session, until the vault locks or the
    /// terminal is idle for [`GRANT_IDLE`].
    AllowTerminalUntilLock,
}

/// "Allow this terminal until locked".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CliGrant {
    /// [`CliCaller::session`].
    pub session: String,
    pub program: String,
    pub terminal: String,
    /// Unix ms.
    pub granted_at: i64,
    /// Unix ms of the last request it allowed.
    pub used_at: i64,
    #[serde(skip)]
    last_used: Instant,
}

#[derive(Default)]
pub(crate) struct CliState {
    grants: Vec<CliGrant>,
    /// Counts [`Agent::cli_forget_grants`]: a prompt answered after a lock grants nothing.
    pub(crate) epoch: u64,
    /// The user confirmed with Windows Hello, Touch ID or the master password for a command-line
    /// request since the last unlock.
    verified: bool,
    denials: HashMap<String, VecDeque<Instant>>,
}

impl Agent {
    pub(crate) fn cli_state(&self) -> MutexGuard<'_, CliState> {
        self.cli.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The "Allow this terminal until locked" grants in effect, oldest first (idle ones dropped).
    pub fn cli_grants(&self) -> Vec<CliGrant> {
        let now = self.now();
        let mut cli = self.cli_state();
        cli.grants
            .retain(|g| now.saturating_duration_since(g.last_used) < GRANT_IDLE);
        cli.grants.clone()
    }

    /// Revokes the grant of terminal session `session`. `false` if there was none.
    pub fn cli_revoke(&self, session: &str) -> bool {
        let mut cli = self.cli_state();
        let before = cli.grants.len();
        cli.grants.retain(|g| g.session != session);
        let changed = before != cli.grants.len();
        drop(cli);
        if changed {
            self.ui.cli_activity();
        }
        changed
    }

    /// Every lock ends the grants and the session's confirmation.
    pub(crate) fn cli_forget_grants(&self) {
        let mut cli = self.cli_state();
        let had = !cli.grants.is_empty();
        cli.grants.clear();
        cli.verified = false;
        cli.epoch += 1;
        drop(cli);
        if had {
            self.ui.cli_activity();
        }
    }

    /// Whether terminal session `session` has a grant that isn't idle; using it keeps it alive.
    pub(crate) fn cli_granted(&self, session: &str) -> bool {
        if session.is_empty() {
            return false;
        }
        let now = self.now();
        let unix = self.unix_ms();
        let mut cli = self.cli_state();
        let before = cli.grants.len();
        cli.grants
            .retain(|g| now.saturating_duration_since(g.last_used) < GRANT_IDLE);
        let expired = before != cli.grants.len();
        let found = match cli.grants.iter_mut().find(|g| g.session == session) {
            Some(grant) => {
                grant.last_used = now;
                grant.used_at = unix;
                true
            }
            None => false,
        };
        drop(cli);
        if expired {
            self.ui.cli_activity();
        }
        found
    }

    pub(crate) fn cli_verified(&self) -> bool {
        self.cli_state().verified
    }

    /// Records a yes: the session counts as confirmed and, with `remember`, `caller`'s terminal is
    /// granted. Nothing when the vault was locked since `epoch` was read; returns whether it was
    /// recorded.
    pub(crate) fn cli_approved(
        &self,
        epoch: u64,
        caller: &crate::CliCaller,
        remember: bool,
    ) -> bool {
        let now = self.now();
        let unix = self.unix_ms();
        let mut cli = self.cli_state();
        if cli.epoch != epoch {
            return false;
        }
        cli.verified = true;
        let added = remember && !caller.session.is_empty();
        if added {
            cli.grants.retain(|g| g.session != caller.session);
            cli.grants.push(CliGrant {
                session: caller.session.clone(),
                program: caller.program.clone(),
                terminal: caller.terminal.clone(),
                granted_at: unix,
                used_at: unix,
                last_used: now,
            });
            while cli.grants.len() > MAX_GRANTS {
                cli.grants.remove(0);
            }
        }
        drop(cli);
        if added {
            self.ui.cli_activity();
        }
        true
    }

    pub(crate) fn cli_note_denial(&self, session: &str) {
        let now = self.now();
        let mut cli = self.cli_state();
        let recent = cli.denials.entry(session.to_string()).or_default();
        recent.push_back(now);
        while recent.len() > MAX_DENIALS {
            recent.pop_front();
        }
    }

    /// Whether `session` was denied [`MAX_DENIALS`] times within [`DENIAL_WINDOW`].
    pub(crate) fn cli_denied_recently(&self, session: &str) -> bool {
        let now = self.now();
        let mut cli = self.cli_state();
        let Some(recent) = cli.denials.get_mut(session) else {
            return false;
        };
        while recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= DENIAL_WINDOW)
        {
            recent.pop_front();
        }
        recent.len() >= MAX_DENIALS
    }
}
