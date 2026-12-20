//! The keys the SSH agent offers: SSH key items marked "Use with SSH agent" (`SshKeyData::agent`)
//! of a type Passyble can sign with, from the open vaults where the user may see secrets. The
//! private key is loaded into an [`SshSigner`] for the request and dropped (wiped) after it.

use std::sync::Arc;

use pass_core::ssh::{ssh_can_sign, SshSigner};
use pass_core::{ItemKind, Vault};

use crate::agent::Opened;
use crate::{VaultKind, VaultRef};

/// Most keys offered at once. An SSH server counts every key tried against `MaxAuthTries`
/// (6 by default), so more would only make sign-ins fail.
pub const MAX_KEYS: usize = 10;

/// One key the agent offers.
pub(crate) struct OfferedKey {
    pub item_id: String,
    pub title: String,
    pub vault: VaultRef,
    pub vault_file: Arc<Vault>,
    pub signer: SshSigner,
}

impl OfferedKey {
    /// The comment in the identities answer (what `ssh-add -L` prints): the item's title.
    pub fn comment(&self) -> &str {
        if self.title.trim().is_empty() {
            self.signer.comment()
        } else {
            &self.title
        }
    }

    /// The shared vault's name for the prompt; `None` in the home vault.
    pub fn shared_name(&self) -> Option<String> {
        (!self.vault.home).then(|| self.vault.name.clone())
    }
}

/// Whether the SSH agent may use keys of this vault: not a fill-only member's (who may not see
/// secrets) and not one opened through emergency access.
pub(crate) fn vault_allowed(vault: &VaultRef) -> bool {
    vault.home || (vault.can_reveal && vault.kind != VaultKind::Emergency)
}

/// The keys to offer, the home vault's first, each public key once, at most [`MAX_KEYS`].
pub(crate) fn offered(opened: &Opened) -> Vec<OfferedKey> {
    let mut out: Vec<OfferedKey> = Vec::new();
    for (vref, vault) in opened.0.iter().filter(|(r, _)| vault_allowed(r)) {
        for item in vault.usable_items() {
            if out.len() >= MAX_KEYS {
                return out;
            }
            if item.kind != ItemKind::SshKey {
                continue;
            }
            let Some(key) = item.ssh_key.as_ref() else {
                continue;
            };
            if !key.agent || !ssh_can_sign(&key.key_type) {
                continue;
            }
            let Ok(signer) = SshSigner::from_private_key(&key.private_key) else {
                continue;
            };
            if out
                .iter()
                .any(|k| k.signer.public_key_blob() == signer.public_key_blob())
            {
                continue;
            }
            out.push(OfferedKey {
                item_id: item.id.clone(),
                title: item.title.clone(),
                vault: vref.clone(),
                vault_file: vault.clone(),
                signer,
            });
        }
    }
    out
}
