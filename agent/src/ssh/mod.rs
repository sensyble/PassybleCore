//! Passyble's SSH agent: answers `ssh`, `git` and `ssh-keygen -Y sign` with the SSH keys kept in
//! the vault (docs/SSH_AGENT.md). It lists the keys marked "Use with SSH agent" and signs with
//! them after the user's yes ([`crate::Ui::confirm_ssh_sign`]); private keys never leave this
//! process. It never adds, removes or locks keys: those requests fail.
//!
//! [`serve`] runs the protocol over any byte stream; [`server`] (desktop builds) listens on the
//! named pipe or unix socket the app chooses.

pub mod grants;
pub mod keys;
pub mod proto;
#[cfg(feature = "native")]
pub mod server;

use std::io::{Read, Write};
use std::path::Path;

use serde::Serialize;

pub use grants::SshGrant;
pub use keys::MAX_KEYS;
use proto::{Purpose, Request};

use crate::Agent;

/// The program at the other end of a connection, found from the OS by its process id.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SshClient {
    pub pid: Option<u32>,
    /// The program's full path (`C:\Windows\System32\OpenSSH\ssh.exe`); `""` if unknown.
    pub program: String,
}

impl SshClient {
    /// The program's file name (`ssh.exe`), or `""`.
    pub fn name(&self) -> String {
        Path::new(&self.program)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// What a grant is bound to: the program's path (without case on Windows and macOS, whose
    /// file systems ignore it). `""` when unknown: nothing is granted then.
    pub fn key(&self) -> String {
        let path = self.program.trim();
        if cfg!(any(windows, target_os = "macos")) {
            path.to_lowercase()
        } else {
            path.to_string()
        }
    }
}

/// "Let <program> use the SSH key <title>?" ([`crate::Ui::confirm_ssh_sign`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SshSignRequest {
    pub item_id: String,
    pub key_title: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// `ssh-ed25519` or `ecdsa-sha2-nistp256`.
    pub algorithm: String,
    /// The shared vault the key is in (its name); `None` in the home vault.
    pub vault: Option<String>,
    pub client: SshClient,
    /// The server's host key fingerprint (`SHA256:...`), from `session-bind@openssh.com` or the
    /// sign-in data. `None` if the client didn't say (older OpenSSH, `ssh-keygen -Y sign`).
    pub host: Option<String>,
    /// The host key's algorithm (`ssh-ed25519`), with [`SshSignRequest::host`].
    pub host_key_type: Option<String>,
    /// The connection came through agent forwarding (another machine asks).
    pub forwarded: bool,
    /// The user name of an SSH sign-in (`git` for GitHub).
    pub user: Option<String>,
    /// The namespace of an `ssh-keygen -Y sign` signature (`git` for commit signing, `file`).
    pub namespace: Option<String>,
    /// The first approval since the vault was unlocked: the UI confirms the user (Windows Hello,
    /// Touch ID or the master password) after a yes.
    pub verify: bool,
    /// "Allow this program until locked" can be offered (the program is known and the request
    /// isn't a forwarded one).
    pub can_remember: bool,
}

/// The user's answer to [`crate::Ui::confirm_ssh_sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshDecision {
    /// Refused, closed, not confirmed or not answered within the prompt's time (2 minutes).
    Deny,
    /// This signature only.
    AllowOnce,
    /// This one, and later ones of the same program with the same key, until the vault locks.
    AllowProgramUntilLock,
}

/// One connection's state: the program and the servers it said it connects to.
#[derive(Debug, Default)]
pub struct SshSession {
    client: SshClient,
    binds: Vec<proto::SessionBind>,
}

impl SshSession {
    pub fn new(client: SshClient) -> Self {
        SshSession {
            client,
            binds: Vec::new(),
        }
    }

    pub fn client(&self) -> &SshClient {
        &self.client
    }

    /// The server this connection signs in to: the first bound host key (OpenSSH binds the direct
    /// connection first, then each forwarded hop), and whether any hop was forwarded.
    fn destination(&self) -> (Option<&[u8]>, bool) {
        (
            self.binds.first().map(|b| b.host_key.as_slice()),
            self.binds.iter().any(|b| b.forwarding),
        )
    }
}

/// Serves one connection until the client closes it, a message breaks the framing or `stop`
/// says so. Requests are answered in order, one at a time, as the protocol has it.
pub fn serve<S: Read + Write>(
    agent: &Agent,
    mut stream: S,
    client: SshClient,
    stop: &dyn Fn() -> bool,
) {
    let mut session = SshSession::new(client);
    while let Ok(Some(message)) = proto::read_message(&mut stream) {
        let answer = if stop() {
            proto::failure()
        } else {
            agent.ssh_message(&mut session, &message)
        };
        if proto::write_message(&mut stream, &answer).is_err() || stop() {
            break;
        }
    }
}

impl Agent {
    /// Answers one SSH agent message (without its length) on `session`'s connection. Blocks while
    /// the approval prompt or an unlock waits for the user.
    pub fn ssh_message(&self, session: &mut SshSession, message: &[u8]) -> Vec<u8> {
        match proto::parse(message) {
            Ok(Request::Identities) => self.ssh_identities(),
            Ok(Request::Sign { key_blob, data, .. }) => self
                .ssh_sign(session, &key_blob, &data)
                .unwrap_or_else(proto::failure),
            Ok(Request::SessionBind(bind)) => {
                if session.binds.len() >= proto::MAX_BINDS {
                    return proto::failure();
                }
                session.binds.push(bind);
                proto::success()
            }
            Ok(Request::Extension(_)) | Ok(Request::Other(_)) | Err(_) => proto::failure(),
        }
    }

    /// The keys of the unlocked vaults; none while locked (a sign request may ask to unlock).
    fn ssh_identities(&self) -> Vec<u8> {
        let keys = self
            .opened()
            .map(|opened| keys::offered(&opened))
            .unwrap_or_default();
        proto::identities_answer(
            keys.iter()
                .map(|k| (k.signer.public_key_blob(), k.comment())),
        )
    }

    /// The keys offered now; while locked, after asking the user to unlock.
    fn ssh_keys_unlocking(&self) -> Option<Vec<keys::OfferedKey>> {
        if let Some(opened) = self.opened() {
            return Some(keys::offered(&opened));
        }
        if self.ui.request_unlock() {
            return self.opened().map(|opened| keys::offered(&opened));
        }
        None
    }

    fn ssh_sign(&self, session: &SshSession, key_blob: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        // Read-only mode (this app is below the minimum version) signs nothing, as it fills nothing.
        if self.update_required() {
            return None;
        }
        let keys = self.ssh_keys_unlocking()?;
        let key = keys
            .into_iter()
            .find(|k| k.signer.public_key_blob() == key_blob)?;
        let fingerprint = key.signer.fingerprint().to_string();
        let client = session.client().clone();
        let program_key = client.key();
        // A request through agent forwarding comes from another computer, whoever runs it: the grant
        // the user gave the program here never covers it.
        let forwarded = session.destination().1;
        let granted = || !forwarded && self.ssh_granted(&fingerprint, &program_key);
        if !granted() {
            if self.ssh_denied_recently(&program_key) {
                return None;
            }
            let epoch = self.ssh_state().epoch;
            let _slot = self.ssh_prompts.enter()?;
            // The auto-lock waits for the answer (at most a few minutes).
            let _busy = self.busy();
            // A grant may have come while this request waited for the prompt.
            if !granted() {
                let request = self.ssh_request(session, &key, data);
                let decision = self.ui.confirm_ssh_sign(&request)?;
                let grant = match decision {
                    SshDecision::Deny => {
                        self.ssh_note_denial(&program_key);
                        return None;
                    }
                    SshDecision::AllowOnce => None,
                    SshDecision::AllowProgramUntilLock => request.can_remember.then(|| SshGrant {
                        fingerprint: fingerprint.clone(),
                        key_title: key.title.clone(),
                        program: client.program.clone(),
                        program_key: program_key.clone(),
                        granted_at: self.unix_ms(),
                    }),
                };
                if !self.ssh_approved(epoch, grant) {
                    return None;
                }
            }
        }
        // The vault the user approved this for must still be the one open.
        let still_open = self.opened().is_some_and(|opened| {
            opened
                .by_id(&key.vault.id)
                .is_some_and(|(_, v)| std::sync::Arc::ptr_eq(v, &key.vault_file))
        });
        if !still_open {
            return None;
        }
        Some(proto::sign_response(&key.signer.sign(data)))
    }

    fn ssh_request(
        &self,
        session: &SshSession,
        key: &keys::OfferedKey,
        data: &[u8],
    ) -> SshSignRequest {
        let (bound, forwarded) = session.destination();
        let (user, namespace, signed_host) = match proto::purpose(data) {
            Purpose::Login { user, host_key } => (Some(user), None, host_key),
            Purpose::Signature { namespace } => (None, Some(namespace), None),
            Purpose::Other => (None, None, None),
        };
        let host_key = bound.map(<[u8]>::to_vec).or(signed_host);
        let client = session.client().clone();
        SshSignRequest {
            item_id: key.item_id.clone(),
            key_title: key.title.clone(),
            fingerprint: key.signer.fingerprint().to_string(),
            algorithm: key.signer.algorithm().to_string(),
            vault: key.shared_name(),
            can_remember: !forwarded && !client.key().is_empty(),
            client,
            host: host_key.as_deref().map(proto::fingerprint),
            host_key_type: host_key
                .as_deref()
                .and_then(proto::key_algorithm)
                .map(str::to_string),
            forwarded,
            user,
            namespace,
            verify: !self.ssh_verified(),
        }
    }
}
