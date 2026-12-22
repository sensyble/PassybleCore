//! The sealed handover of a shared vault: the only manager of a Team's vault signs, in advance, the
//! members list that follows theirs, without themselves and with the Team owner as manager. The
//! account service keeps it with its release secret and gives both to the owner only when the
//! manager departs. The vault side (who may make one, who may open one) is in `vault::handover`.
//!
//! The list is what is sealed, not just the vault key, so the owner becomes a real manager and every
//! member's app accepts the result as an ordinary list. The vault key in it is wrapped for the
//! owner's keys that the member compared, and the list is signed by the member: the service can
//! neither read the vault nor make a handover of its own. The wait until the departure is the
//! service's promise, not the crypto's: the service together with the owner could open it early.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::members::{CertFile, MemberFile};
use super::{MemberInfo, MemberPin, PinStatus, PublicKeys};
use crate::crypto::{self, Key, KEY_LEN, NONCE_LEN};
use crate::encoding::{b64_decode, b64_encode};
use crate::i18n::tr;
use crate::{PassError, Result};

/// [`VaultHandover::v`] of the only format so far.
pub(crate) const HANDOVER_V1: u32 = 1;

/// What a member decided about the shared vaults only they manage. No decision is a state of its
/// own ([`crate::Vault::handover_choice`] is `None`) and has the effect of [`Self::Refuse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum HandoverDecision {
    /// The named owner gets them when the member leaves the Team or is removed.
    Allow,
    /// Nobody gets them.
    Refuse,
}

/// A member's choice for one Team, kept in their home vault. It names one owner with one set of
/// keys: it says nothing about a later owner, or about the same owner with new keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HandoverChoice {
    pub choice: HandoverDecision,
    /// Account id of the Team owner the member was shown.
    pub owner: String,
    /// Fingerprint of that owner's keys; may be empty in a refusal.
    pub owner_fingerprint: String,
    /// When the member chose (Unix ms).
    pub at: i64,
}

impl HandoverChoice {
    /// Whether this allows a handover to exactly the account and keys of `owner`.
    pub(crate) fn allows(&self, owner: &PublicKeys) -> bool {
        let fingerprint = owner.fingerprint();
        self.choice == HandoverDecision::Allow
            && self.owner == owner.account
            && !fingerprint.is_empty()
            && self.owner_fingerprint == fingerprint
    }
}

/// A sealed handover as the account service stores it (JSON). Nothing in it is secret on its own:
/// the blob opens only with the release secret, and the vault key in it only with the owner's
/// private keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct VaultHandover {
    /// The format: 1.
    pub v: u32,
    /// A new UUID for each handover.
    pub handover_id: String,
    pub vault_id: String,
    /// The Team, as the vault's creator named it.
    pub org: String,
    /// The departing member, who signed the list in the blob.
    pub from: String,
    /// The Team owner, and the fingerprint of the keys the member compared.
    pub to: String,
    pub to_fingerprint: String,
    /// Digest of the members list this one follows. With any other list in the file it is stale.
    pub base_digest: String,
    pub base_epoch: u64,
    pub key_epoch: u64,
    pub created_at: i64,
    /// The sealed list, base64 (opaque for the service).
    pub blob: String,
}

/// A new handover and its release secret ([`crate::Vault::handover_create`]). Both go to the account
/// service, which keeps the secret to itself until the member departs.
///
/// An object and not a record: a Kotlin data class would print the secret in `toString()`. The core's
/// copy of the secret is wiped when the object is dropped (in Kotlin: `use` or `close`).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct VaultHandoverCreated {
    pub(crate) handover: VaultHandover,
    pub(crate) release_secret: Zeroizing<String>,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl VaultHandoverCreated {
    /// The part that isn't secret.
    pub fn handover(&self) -> VaultHandover {
        self.handover.clone()
    }

    /// The release secret, base64 (32 random bytes): a copy, for the request to the account service
    /// and nothing else. Never show, log or keep it.
    pub fn release_secret(&self) -> String {
        self.release_secret.to_string()
    }
}

/// Never the release secret in debug output.
impl std::fmt::Debug for VaultHandoverCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultHandoverCreated")
            .field("handover", &self.handover)
            .finish_non_exhaustive()
    }
}

/// What the owner is asked about before anything of a handover is used
/// ([`crate::Vault::handover_preview`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct HandoverPreview {
    /// The member who prepared it.
    pub from: String,
    /// Fingerprint of the keys they signed with, and what the owner's pins say about it. `None` when
    /// the file's list is already the one from the handover, which no longer has their keys.
    pub from_fingerprint: Option<String>,
    pub from_status: Option<PinStatus>,
    /// Everyone who will have the vault, and its new key, afterwards. The owner is one of them.
    pub members: Vec<MemberInfo>,
    /// The accounts in `members`, without the owner's, that the owner's copy of this vault doesn't
    /// have, or has with other keys (another X-Wing key too, though it is their own: they signed it).
    /// Everyone, if there is no such copy.
    pub not_seen: Vec<String>,
    /// What the owner's pins say about each of `members`, in the same order. Only for
    /// [`PinStatus::Pinned`] did the owner compare the keys; the app marks everybody else, and doesn't
    /// rely on a name the account service gives them.
    pub pins: Vec<MemberPin>,
    /// Whether the list is tied to the vault's creation or to a list the owner's devices accepted.
    /// `false`: the vault changed more often than the file can show, and this account never saw it
    /// before. Then nothing in the file proves who managed it earlier; whoever wrote the file could
    /// have made the history up, and name anybody. The app says that it can't be checked fully.
    pub anchored: bool,
    /// One of the owner's devices has already taken the vault over with this handover: go on without
    /// asking. A later list that is itself a takeover nobody was asked about is an error instead
    /// (`share.handover_not_confirmed`).
    pub finished: bool,
    /// Names exactly this list of members, for [`crate::Vault::open_handover`]. The same handover has
    /// the same value after a member changed an item, so an answer stays good for a retry.
    pub confirm: String,
}

/// What the user is asked about before a shared vault is opened whose list made them a manager and was
/// signed by somebody who is no longer in it, without a handover from the account service
/// ([`crate::Vault::takeover_preview`]).
///
/// It is not a handover: nobody confirmed that `signed_by` left the Team, or meant to give the vault
/// away. The app may say that they signed this list and are no longer in it, and nothing more.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct TakeoverPreview {
    /// The former manager who signed the list and is no longer in it.
    pub signed_by: String,
    /// Whether they signed it with the key the user compared. There is no fingerprint to show: the
    /// file has only their signing key left.
    pub signer_status: PinStatus,
    /// As in [`HandoverPreview`]: everyone who will have the vault, and its new key, afterwards.
    pub members: Vec<MemberInfo>,
    pub not_seen: Vec<String>,
    pub pins: Vec<MemberPin>,
    /// As in [`HandoverPreview`]. `false`: `signed_by` too is only what the file says.
    pub anchored: bool,
    /// Names exactly this list, for [`crate::Vault::open_takeover`].
    pub confirm: String,
}

/// What the blob holds: the signed list and the owner's entry. The other entries are the file's own,
/// which the list's signature covers.
#[derive(Serialize, Deserialize)]
pub(crate) struct HandoverContents {
    pub cert: CertFile,
    pub entry: MemberFile,
}

/// The vault's list changed since: final, nobody can bring this handover up to date.
pub(crate) fn stale() -> PassError {
    PassError::Conflict(tr!("share.handover_stale"))
}

/// The file has an earlier list than the one the handover follows, so the right one may still come;
/// or it isn't the list the owner was asked about. Never final.
pub(crate) fn other_list() -> PassError {
    PassError::Conflict(tr!("share.handover_other_list"))
}

/// The file's list ranks after the one the handover follows, without proving that it came from it: a
/// branch that won over it, more changes than the file keeps, or a made-up list. No sync brings the
/// right list back, so the app may offer to give up. Not proof, so not final by itself: a repaired
/// file still opens.
pub(crate) fn overtaken() -> PassError {
    PassError::Conflict(tr!("share.handover_overtaken"))
}

/// Altered, damaged, for someone else or without its secret: final.
pub(crate) fn invalid() -> PassError {
    PassError::Crypto(tr!("share.handover_invalid"))
}

fn internal() -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

/// AAD of the blob: `"pass/vault-handover/v1:"` + JSON of every other field, so the service can't
/// change what the member prepared without the owner noticing.
fn blob_aad(h: &VaultHandover) -> Result<Vec<u8>> {
    let mut aad = b"pass/vault-handover/v1:".to_vec();
    aad.extend(
        serde_json::to_vec(&(
            h.v,
            &h.handover_id,
            &h.vault_id,
            &h.org,
            &h.from,
            &h.to,
            &h.to_fingerprint,
            &h.base_digest,
            h.base_epoch,
            h.key_epoch,
            h.created_at,
        ))
        .map_err(|_| internal())?,
    );
    Ok(aad)
}

/// The blob's key: HKDF-SHA256 of the release secret, salt `"pass/vault-handover-release/v1"`, info
/// the handover id.
fn release_key(secret: &[u8; KEY_LEN], handover_id: &str) -> Key {
    let mut okm = Key::zeroed();
    Hkdf::<Sha256>::new(Some(b"pass/vault-handover-release/v1"), secret)
        .expand(handover_id.as_bytes(), &mut okm[..])
        .expect("32 bytes is a valid length");
    okm
}

/// Seals `contents` into `handover` (its other fields filled in) with a fresh release secret.
pub(crate) fn seal(
    mut handover: VaultHandover,
    contents: &HandoverContents,
) -> Result<VaultHandoverCreated> {
    let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|_| internal())?);
    let secret = Zeroizing::new(crypto::random_bytes::<KEY_LEN>());
    let key = release_key(&secret, &handover.handover_id);
    let (nonce, sealed) = crypto::seal(&key, &plain, &blob_aad(&handover)?)?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    handover.blob = b64_encode(&blob);
    Ok(VaultHandoverCreated {
        handover,
        release_secret: Zeroizing::new(b64_encode(secret.as_slice())),
    })
}

/// Opens the blob with the release secret, which also proves every other field. It proves nothing
/// about who made it (the service knows the secret too): that is the list's signature.
pub(crate) fn open(handover: &VaultHandover, release_secret: &str) -> Result<HandoverContents> {
    if handover.v != HANDOVER_V1 {
        // Not final: the owner updates Passyble and opens it then.
        return Err(PassError::Corrupt(tr!("vault.unsupported_version")));
    }
    let secret = Zeroizing::new(b64_decode(release_secret).unwrap_or_default());
    let secret: &[u8; KEY_LEN] = secret.as_slice().try_into().map_err(|_| invalid())?;
    let blob = b64_decode(&handover.blob).map_err(|_| invalid())?;
    if blob.len() <= NONCE_LEN {
        return Err(invalid());
    }
    let (nonce, sealed) = blob.split_at(NONCE_LEN);
    let key = release_key(secret, &handover.handover_id);
    let plain = crypto::open(&key, nonce, sealed, &blob_aad(handover)?).ok_or_else(invalid)?;
    serde_json::from_slice(&plain).map_err(|_| invalid())
}
