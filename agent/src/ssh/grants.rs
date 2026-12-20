//! What the SSH agent remembers between requests, in memory only and until the next lock:
//! "Allow this program until locked" grants, whether the user confirmed with Windows Hello or
//! Touch ID in this session, and recent denials. Never a key.

use std::collections::{HashMap, VecDeque};
use std::sync::MutexGuard;
use std::time::Duration;

use serde::Serialize;

use crate::clock::Instant;
use crate::Agent;

/// Denials of one program within [`DENIAL_WINDOW`] after which its requests are refused without
/// asking until the window has passed, so a looping client can't keep a prompt up.
pub(crate) const MAX_DENIALS: usize = 3;
pub(crate) const DENIAL_WINDOW: Duration = Duration::from_secs(120);

/// Most grants kept; the oldest goes first.
const MAX_GRANTS: usize = 64;

/// "Allow this program until locked": `program` may sign with the key `fingerprint` without
/// asking until the next lock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SshGrant {
    /// `SHA256:...` of the key.
    pub fingerprint: String,
    pub key_title: String,
    /// The program's path, as the prompt showed it.
    pub program: String,
    /// [`super::SshClient::key`].
    pub program_key: String,
    /// Unix ms.
    pub granted_at: i64,
}

#[derive(Default)]
pub(crate) struct SshState {
    grants: Vec<SshGrant>,
    /// Counts [`Agent::ssh_forget_grants`]: a prompt answered after a lock grants nothing.
    pub(crate) epoch: u64,
    /// The user confirmed with Windows Hello, Touch ID or the master password for an SSH request
    /// since the last unlock.
    verified: bool,
    denials: HashMap<String, VecDeque<Instant>>,
}

impl Agent {
    pub(crate) fn ssh_state(&self) -> MutexGuard<'_, SshState> {
        self.ssh.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The "Allow this program until locked" grants in effect, oldest first.
    pub fn ssh_grants(&self) -> Vec<SshGrant> {
        self.ssh_state().grants.clone()
    }

    /// Revokes the grant of `program_key` for the key `fingerprint`. `false` if there was none.
    pub fn ssh_revoke(&self, fingerprint: &str, program_key: &str) -> bool {
        let mut ssh = self.ssh_state();
        let before = ssh.grants.len();
        ssh.grants
            .retain(|g| !(g.fingerprint == fingerprint && g.program_key == program_key));
        let changed = before != ssh.grants.len();
        drop(ssh);
        if changed {
            self.ui.ssh_activity();
        }
        changed
    }

    /// Every lock ends the grants and the session's confirmation.
    pub(crate) fn ssh_forget_grants(&self) {
        let mut ssh = self.ssh_state();
        let had = !ssh.grants.is_empty();
        ssh.grants.clear();
        ssh.verified = false;
        ssh.epoch += 1;
        drop(ssh);
        if had {
            self.ui.ssh_activity();
        }
    }

    pub(crate) fn ssh_granted(&self, fingerprint: &str, program_key: &str) -> bool {
        !program_key.is_empty()
            && self
                .ssh_state()
                .grants
                .iter()
                .any(|g| g.fingerprint == fingerprint && g.program_key == program_key)
    }

    pub(crate) fn ssh_verified(&self) -> bool {
        self.ssh_state().verified
    }

    /// Records a yes: the session counts as confirmed and `grant`, if any, is added. Nothing
    /// when the vault was locked since `epoch` was read; returns whether it was recorded.
    pub(crate) fn ssh_approved(&self, epoch: u64, grant: Option<SshGrant>) -> bool {
        let mut ssh = self.ssh_state();
        if ssh.epoch != epoch {
            return false;
        }
        ssh.verified = true;
        let added = grant.is_some();
        if let Some(grant) = grant {
            ssh.grants.retain(|g| {
                !(g.fingerprint == grant.fingerprint && g.program_key == grant.program_key)
            });
            ssh.grants.push(grant);
            while ssh.grants.len() > MAX_GRANTS {
                ssh.grants.remove(0);
            }
        }
        drop(ssh);
        if added {
            self.ui.ssh_activity();
        }
        true
    }

    pub(crate) fn ssh_note_denial(&self, program_key: &str) {
        let now = self.now();
        let mut ssh = self.ssh_state();
        let recent = ssh.denials.entry(program_key.to_string()).or_default();
        recent.push_back(now);
        while recent.len() > MAX_DENIALS {
            recent.pop_front();
        }
    }

    /// Whether `program_key` was denied [`MAX_DENIALS`] times within [`DENIAL_WINDOW`].
    pub(crate) fn ssh_denied_recently(&self, program_key: &str) -> bool {
        let now = self.now();
        let mut ssh = self.ssh_state();
        let Some(recent) = ssh.denials.get_mut(program_key) else {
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
