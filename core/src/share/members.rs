//! The members list of a shared vault and its signatures. Each list is signed by a manager of the
//! list before it, back to the vault's creator (the genesis); the file keeps earlier certificates
//! (the chain) so a device that missed changes can check every step. Unknown fields are dropped on
//! parse, so a list from a later format fails to verify instead of being half understood.
//!
//! Two list formats: v1 (file version 2) wraps the vault key with HPKE X25519 for each member;
//! v2 (file version 5, quantum-resistant) carries each member's X-Wing public key with the member's
//! own signature over it ([`KemSig`]) and wraps the vault key with X-Wing only, signed under
//! `pass/members/v2`. A chain only ever goes from v1 to v2, never back.
//!
//! The first test builds of 0.2 wrote v2 lists without those signatures (file version 4). They stay
//! readable, but nobody wraps a key for an X-Wing key its member didn't sign: pins and fingerprints
//! don't cover it, so a manager could have put in one of their own and kept reading after they left.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::keys::{
    hybrid_open, key_bytes, unwrap_vault_key, valid_id, verify_signature, wrap_vault_key,
    HybridWrap, PublicKeys, UserKeyset, WrapSuite, WrappedKey, KEY_BYTES,
};
use super::{xwing, MemberRole};
use crate::crypto::{Key, KEY_LEN};
use crate::encoding::{b64_decode, b64_encode};
use crate::i18n::tr;
use crate::{PassError, Result};

/// `CertFile::v` of a quantum-resistant list (file version 5, or 4 from a test build).
pub(crate) const MEMBERS_V2: u32 = 2;
/// `MemberWrap::v` of an X-Wing wrap (the [`HybridWrap`] format).
const MEMBER_WRAP_V: u32 = 1;

/// Certificates of earlier lists kept in the file.
pub(crate) const MAX_CHAIN: usize = 64;
/// Accepted lists a device remembers ([`super::ShareTrust`]), the newest last.
pub(crate) const MAX_PATH: usize = 64;
/// Members of one shared vault.
pub(crate) const MAX_MEMBERS: usize = 1000;

/// Who made the shared vault: the root of trust for the first members list. Never changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GenesisFile {
    pub created_by: String,
    /// The creator's Ed25519 public key, base64.
    pub sig_pub: String,
    pub created_at: i64,
    /// `"org"` or `"direct"`. Kept as written, so a kind from a later version still verifies;
    /// [`super::SharedKind::parse`] reads an unknown one as `org`.
    pub kind: String,
    /// The organisation the vault belongs to, if any (an id of the account service).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// The creator's signature of [`genesis_message`], base64.
    pub sig: String,
}

/// A member's wrapped vault key. v1 lists: `{"enc", "ct"}`, HPKE X25519 to `enc_pub`
/// ([`wrap_vault_key`]). v2 lists: `{"v": 1, "suite": "xwing", "enc", "ct"}` (a [`HybridWrap`]),
/// X-Wing to `kem_pub` ([`wrap_member_key_pq`]); no other suite is accepted there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemberWrap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<WrapSuite>,
    pub enc: String,
    pub ct: String,
}

impl MemberWrap {
    fn classic(w: WrappedKey) -> MemberWrap {
        MemberWrap {
            v: None,
            suite: None,
            enc: w.enc,
            ct: w.ct,
        }
    }

    fn is_classic(&self) -> bool {
        self.v.is_none() && self.suite.is_none()
    }

    fn is_xwing(&self) -> bool {
        self.v == Some(MEMBER_WRAP_V) && self.suite == Some(WrapSuite::Xwing)
    }
}

/// The member's own signature over the X-Wing key in their entry, copied from the keys they published
/// ([`PublicKeys::sig2`]). It covers the entry's account, `enc_pub`, `sig_pub` and `kem_pub`, and
/// `created_at`, so whoever pinned `sig_pub` knows whose X-Wing key it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KemSig {
    /// [`PublicKeys::created_at`]: part of what is signed.
    pub created_at: i64,
    pub sig2: String,
}

/// An X-Wing key together with its owner's signature: the only form in which one gets into a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignedKem {
    pub kem_pub: String,
    pub sig: KemSig,
}

impl SignedKem {
    /// The X-Wing key of `keys`, if they have one and their signing key vouches for it.
    pub(crate) fn of(keys: &PublicKeys) -> Option<SignedKem> {
        let kem_pub = keys.verified_kem_pub()?;
        Some(SignedKem {
            kem_pub: b64_encode(&kem_pub),
            sig: KemSig {
                created_at: keys.created_at,
                sig2: keys.sig2.clone()?,
            },
        })
    }
}

/// One member of a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemberFile {
    pub account: String,
    /// `manage`, `edit`, `view` or `fill` ([`MemberRole`]); kept as written.
    pub role: String,
    /// X25519 public key (v1: the vault key is wrapped for it), base64.
    pub enc_pub: String,
    /// Ed25519 public key, base64: the member's signatures count only if the member manages.
    pub sig_pub: String,
    /// v2 lists only: the member's X-Wing public key (1216 bytes), base64, which the vault key is
    /// wrapped for. Absent for a member who is waiting for access: they used an older Passyble
    /// when a manager upgraded the vault, and get a wrap once they publish one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_pub: Option<String>,
    /// The member's signature over `kem_pub`. In a v2 list every `kem_pub` has a valid one, or, in a
    /// list from a 0.2 test build, none has ([`MembersFile::kem_signed`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_sig: Option<KemSig>,
    /// The group (a department) the member was added through, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The vault key wrapped for this member ([`MemberWrap`]); always there in a v1 list, absent
    /// in a v2 list exactly when `kem_pub` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_key: Option<MemberWrap>,
    pub added_by: String,
    pub added_at: i64,
}

impl MemberFile {
    pub(crate) fn role(&self) -> MemberRole {
        MemberRole::parse(&self.role)
    }

    /// In a v2 list: listed, but without a wrap until they publish post-quantum keys.
    pub(crate) fn waiting(&self) -> bool {
        self.wrapped_key.is_none()
    }

    /// The member's X-Wing key, if the member signed it for exactly this account and these keys.
    pub(crate) fn signed_kem(&self) -> Option<Vec<u8>> {
        let sig = self.kem_sig.as_ref()?;
        PublicKeys {
            account: self.account.clone(),
            enc_pub: self.enc_pub.clone(),
            sig_pub: self.sig_pub.clone(),
            created_at: sig.created_at,
            // Not looked at: `sig2` covers all of it.
            sig: String::new(),
            kem_pub: self.kem_pub.clone(),
            sig2: Some(sig.sig2.clone()),
        }
        .verified_kem_pub()
    }

    pub(crate) fn set_kem(&mut self, kem: Option<SignedKem>) {
        let (kem_pub, sig) = kem.map(|k| (k.kem_pub, k.sig)).unzip();
        self.kem_pub = kem_pub;
        self.kem_sig = sig;
    }
}

/// Makes everybody without a signed X-Wing key wait for access: no X-Wing key, no wrap. For the
/// entries of a new v2 list; a manager's [`crate::Vault::pq_maintain`] gives them a wrap again once it
/// sees the keys they published.
pub(crate) fn drop_unsigned(entries: &mut [MemberFile]) {
    for e in entries.iter_mut().filter(|e| e.kem_sig.is_none()) {
        e.kem_pub = None;
        e.wrapped_key = None;
    }
}

/// A manager's signing key, as the certificate lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ManagerFile {
    pub account: String,
    pub sig_pub: String,
}

/// The signed part of a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CertFile {
    /// The list format: absent for v1, [`MEMBERS_V2`] for a quantum-resistant list. Covered by the
    /// signature through its domain (`pass/members/v1:` or `pass/members/v2:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u32>,
    /// 1 for the vault's first list, one more with every change.
    pub epoch: u64,
    /// 1 for the vault's first key, one more with every key rotation.
    pub key_epoch: u64,
    /// [`cert_digest`] of the list this one replaces; `None` only at epoch 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// The members with role `manage`, sorted by account: who may sign the next list.
    pub managers: Vec<ManagerFile>,
    /// [`entries_digest`] of the list's entries.
    pub entries_digest: String,
    /// [`vk_commitment`] of the vault key at `key_epoch`: binds the list to the key, so every
    /// member can check that the key wrapped for them is the one the manager signed for.
    pub vk_commitment: String,
    pub signed_by: String,
    /// Ed25519 signature of [`cert_message`] by `signed_by`, base64.
    pub sig: String,
}

/// The members block of a shared vault file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MembersFile {
    pub cert: CertFile,
    /// Sorted by account, one per account.
    pub entries: Vec<MemberFile>,
    /// Certificates of the earlier lists, newest first: `chain[0]` is the one `cert.prev` names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<CertFile>,
}

impl CertFile {
    /// A quantum-resistant (v2) list.
    pub(crate) fn is_pq(&self) -> bool {
        self.v == Some(MEMBERS_V2)
    }

    /// Whether the account that signed this list is one of its managers. Not so when a manager left
    /// with it or handed the vault over.
    fn signer_manages(&self) -> bool {
        self.managers.iter().any(|m| m.account == self.signed_by)
    }

    /// A format this version knows: v1 or v2.
    fn known_format(&self) -> bool {
        self.v.is_none() || self.is_pq()
    }
}

impl MembersFile {
    pub(crate) fn entry(&self, account: &str) -> Option<&MemberFile> {
        self.entries.iter().find(|e| e.account == account)
    }

    /// A quantum-resistant (v2) list: file version 5, or 4 without [`MembersFile::kem_signed`].
    pub(crate) fn is_pq(&self) -> bool {
        self.cert.is_pq()
    }

    /// Whether the X-Wing keys of this v2 list carry their members' signatures: all of them, or the
    /// list doesn't verify. `false`: a list by a 0.2 test build, where nothing shows whose they are.
    pub(crate) fn kem_signed(&self) -> bool {
        self.entries.iter().any(|e| e.kem_sig.is_some())
    }
}

/// Whether `parent`, with the digest `digest`, is the list right before `child`: `child` names it, and
/// the numbers and the format fit (formats only go up: a v1 list never follows a v2 one).
fn follows(child: &CertFile, parent: &CertFile, digest: &str) -> bool {
    child.prev.as_deref() == Some(digest)
        && parent.epoch.checked_add(1) == Some(child.epoch)
        && parent.key_epoch <= child.key_epoch
        && (parent.epoch == 1) == parent.prev.is_none()
        && (child.is_pq() || !parent.is_pq())
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One accepted list, as a device remembers it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct CertRef {
    /// A quantum-resistant (v2) list. Older versions ignore the field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq: bool,
    pub key_epoch: u64,
    pub epoch: u64,
    pub digest: String,
}

impl CertRef {
    /// The order in which concurrent lists win: a quantum-resistant list first (once a vault is
    /// version 4 or 5, no v1 list ever replaces it, whatever its epochs: no downgrade, no rollback to
    /// classic wraps), then a later key (a removal is never undone by a concurrent change that
    /// didn't rotate the key), then the later epoch, then the greater digest, so every device
    /// picks the same one.
    pub(crate) fn order(&self) -> (bool, u64, u64, &str) {
        (self.pq, self.key_epoch, self.epoch, &self.digest)
    }
}

fn internal() -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

fn invalid() -> PassError {
    PassError::Crypto(tr!("share.members_invalid"))
}

fn sha256_b64(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    b64_encode(&h.finalize())
}

/// `"pass/genesis/v1:" + JSON[vault_id, created_by, sig_pub, created_at, kind, org]`.
pub(crate) fn genesis_message(vault_id: &str, g: &GenesisFile) -> Result<Vec<u8>> {
    let mut msg = b"pass/genesis/v1:".to_vec();
    msg.extend(
        serde_json::to_vec(&(
            vault_id,
            &g.created_by,
            &g.sig_pub,
            g.created_at,
            &g.kind,
            &g.org,
        ))
        .map_err(|_| internal())?,
    );
    Ok(msg)
}

/// Checks the genesis signature; returns its digest (part of every list's signed message, so a
/// list can't be moved to another vault made under the same id).
pub(crate) fn verify_genesis(vault_id: &str, g: &GenesisFile) -> Result<String> {
    if !valid_id(&g.created_by)
        || g.kind.is_empty()
        || g.org.as_deref().is_some_and(|o| !valid_id(o))
    {
        return Err(invalid());
    }
    let msg = genesis_message(vault_id, g)?;
    let sig_pub = key_bytes(&g.sig_pub).map_err(|_| invalid())?;
    if !verify_signature(&sig_pub, &msg, &g.sig) {
        return Err(invalid());
    }
    Ok(sha256_b64(&[
        b"pass/genesis-digest/v1:",
        &msg,
        g.sig.as_bytes(),
    ]))
}

/// A new genesis signed by `keyset`.
pub(crate) fn sign_genesis(
    vault_id: &str,
    keyset: &UserKeyset,
    created_at: i64,
    kind: &str,
    org: Option<String>,
) -> Result<GenesisFile> {
    let mut g = GenesisFile {
        created_by: keyset.account().to_string(),
        sig_pub: b64_encode(keyset.sig_pub()),
        created_at,
        kind: kind.to_string(),
        org,
        sig: String::new(),
    };
    g.sig = keyset.sign(&genesis_message(vault_id, &g)?);
    Ok(g)
}

/// `SHA-256("pass/members-entries/v1:" + JSON(entries))`, base64; with `pq` (a v2 list),
/// `"pass/members-entries/v2:"`.
pub(crate) fn entries_digest(entries: &[MemberFile], pq: bool) -> Result<String> {
    let json = serde_json::to_vec(entries).map_err(|_| internal())?;
    let domain: &[u8] = if pq {
        b"pass/members-entries/v2:"
    } else {
        b"pass/members-entries/v1:"
    };
    Ok(sha256_b64(&[domain, &json]))
}

/// HPKE `info` of a member's X-Wing wrap: `"pass/member-vk/v2:" + JSON[vault_id, account,
/// key_epoch]`, binding it to the vault, the member and the key generation like v1's.
fn member_vk_info_v2(vault_id: &str, account: &str, key_epoch: u64) -> Vec<u8> {
    let mut info = b"pass/member-vk/v2:".to_vec();
    info.extend(serde_json::to_vec(&(vault_id, account, key_epoch)).expect("strings and a number"));
    info
}

/// Wraps `vk` for `member` of a v2 list: HPKE base mode with X-Wing (MLKEM768-X25519),
/// HKDF-SHA256 and ChaCha20-Poly1305 to `kem_pub`, empty AAD. `Err` unless the member signed that key
/// ([`MemberFile::signed_kem`]).
pub(crate) fn wrap_member_key_pq(
    member: &MemberFile,
    vault_id: &str,
    key_epoch: u64,
    vk: &Key,
) -> Result<MemberWrap> {
    let kem_pub = member
        .signed_kem()
        .ok_or_else(|| PassError::Crypto(tr!("share.bad_keys")))?;
    seal_member_key(&kem_pub, vault_id, &member.account, key_epoch, vk)
}

/// The wrap of [`wrap_member_key_pq`] for any X-Wing key: what a manager's altered app could make.
#[cfg(test)]
pub(crate) fn wrap_member_key_unchecked(
    kem_pub: &[u8],
    vault_id: &str,
    account: &str,
    key_epoch: u64,
    vk: &Key,
) -> MemberWrap {
    seal_member_key(kem_pub, vault_id, account, key_epoch, vk).unwrap()
}

fn seal_member_key(
    kem_pub: &[u8],
    vault_id: &str,
    account: &str,
    key_epoch: u64,
    vk: &Key,
) -> Result<MemberWrap> {
    let info = member_vk_info_v2(vault_id, account, key_epoch);
    let (enc, ct) = xwing::seal(kem_pub, &info, b"", vk.as_slice())
        .ok_or_else(|| PassError::Crypto(tr!("crypto.encryption_failed")))?;
    Ok(MemberWrap {
        v: Some(MEMBER_WRAP_V),
        suite: Some(WrapSuite::Xwing),
        enc: b64_encode(&enc),
        ct: b64_encode(&ct),
    })
}

/// Wraps `vk` for a member of a v1 list (HPKE X25519 to `enc_pub`).
pub(crate) fn wrap_member_key_classic(
    enc_pub: &[u8; KEY_BYTES],
    vault_id: &str,
    account: &str,
    key_epoch: u64,
    vk: &Key,
) -> Result<MemberWrap> {
    wrap_vault_key(enc_pub, vault_id, account, key_epoch, vk).map(MemberWrap::classic)
}

/// Opens the vault key wrapped for `keyset` in a list of format `pq`: an X-Wing wrap (and nothing
/// else) in a v2 list, an X25519 one in a v1 list. `None` if it doesn't open.
pub(crate) fn unwrap_member_key(
    keyset: &UserKeyset,
    wrap: &MemberWrap,
    vault_id: &str,
    key_epoch: u64,
    pq: bool,
) -> Option<Key> {
    if !pq {
        if !wrap.is_classic() {
            return None;
        }
        let classic = WrappedKey {
            enc: wrap.enc.clone(),
            ct: wrap.ct.clone(),
        };
        return unwrap_vault_key(keyset, &classic, vault_id, key_epoch);
    }
    if !wrap.is_xwing() {
        return None;
    }
    let hybrid = HybridWrap {
        v: MEMBER_WRAP_V,
        suite: WrapSuite::Xwing,
        enc: wrap.enc.clone(),
        ct: wrap.ct.clone(),
    };
    let info = member_vk_info_v2(vault_id, keyset.account(), key_epoch);
    let plain = hybrid_open(keyset, &hybrid, &info, b"")?;
    let key: [u8; KEY_LEN] = plain.as_slice().try_into().ok()?;
    Some(Key::from_array(key))
}

/// `HMAC-SHA256(vk, "pass/vk-commit/v1:" + JSON[vault_id, key_epoch])`, base64.
pub(crate) fn vk_commitment(vk: &Key, vault_id: &str, key_epoch: u64) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(vk.as_slice()).expect("any key length");
    mac.update(b"pass/vk-commit/v1:");
    mac.update(&serde_json::to_vec(&(vault_id, key_epoch)).expect("a string and a number"));
    b64_encode(&mac.finalize().into_bytes())
}

/// `"pass/members/v1:" + JSON[vault_id, genesis_digest, epoch, key_epoch, prev, managers,
/// entries_digest, vk_commitment, signed_by]`; a v2 list the same under `"pass/members/v2:"`.
pub(crate) fn cert_message(vault_id: &str, genesis: &str, c: &CertFile) -> Result<Vec<u8>> {
    if !c.known_format() {
        return Err(invalid());
    }
    let mut msg = if c.is_pq() {
        b"pass/members/v2:".to_vec()
    } else {
        b"pass/members/v1:".to_vec()
    };
    msg.extend(
        serde_json::to_vec(&(
            vault_id,
            genesis,
            c.epoch,
            c.key_epoch,
            &c.prev,
            &c.managers,
            &c.entries_digest,
            &c.vk_commitment,
            &c.signed_by,
        ))
        .map_err(|_| internal())?,
    );
    Ok(msg)
}

/// `SHA-256("pass/members-digest/v1:" + cert_message + sig)`, base64: names one signed list.
pub(crate) fn cert_digest(vault_id: &str, genesis: &str, c: &CertFile) -> Result<String> {
    let msg = cert_message(vault_id, genesis, c)?;
    Ok(sha256_b64(&[
        b"pass/members-digest/v1:",
        &msg,
        c.sig.as_bytes(),
    ]))
}

pub(crate) fn cert_ref(vault_id: &str, genesis: &str, c: &CertFile) -> Result<CertRef> {
    Ok(CertRef {
        pq: c.is_pq(),
        key_epoch: c.key_epoch,
        epoch: c.epoch,
        digest: cert_digest(vault_id, genesis, c)?,
    })
}

/// The managers of `entries`, as a certificate lists them.
fn managers_of(entries: &[MemberFile]) -> Vec<ManagerFile> {
    entries
        .iter()
        .filter(|e| e.role() == MemberRole::Manage)
        .map(|e| ManagerFile {
            account: e.account.clone(),
            sig_pub: e.sig_pub.clone(),
        })
        .collect()
}

/// Checks `c`'s signature by a manager of `authority` (or, with `None`, by the genesis
/// creator). `c` must name `signed_by` among those allowed to sign.
fn signed_by_manager(
    vault_id: &str,
    genesis_digest: &str,
    genesis: &GenesisFile,
    c: &CertFile,
    authority: Option<&[ManagerFile]>,
) -> Result<()> {
    let sig_pub = match authority {
        Some(managers) => managers
            .iter()
            .find(|m| m.account == c.signed_by)
            .map(|m| m.sig_pub.as_str()),
        None => (c.signed_by == genesis.created_by).then_some(genesis.sig_pub.as_str()),
    }
    .ok_or_else(invalid)?;
    let sig_pub = key_bytes(sig_pub).map_err(|_| invalid())?;
    let msg = cert_message(vault_id, genesis_digest, c)?;
    if verify_signature(&sig_pub, &msg, &c.sig) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Structural checks of the current list: entries sorted by account and unique, ids and keys
/// well-formed, the digest and the managers matching the certificate, at least one manager. A v1
/// list has an X25519 wrap for everyone and no X-Wing keys; a v2 list has an X-Wing key and an
/// X-Wing wrap for every member who isn't waiting, nothing classic, and a manager with a wrap. Its
/// X-Wing keys are signed by their members, all of them or (a 0.2 test build's list) none.
fn check_entries(m: &MembersFile) -> Result<()> {
    let entries = &m.entries;
    if entries.is_empty() || entries.len() > MAX_MEMBERS || !m.cert.known_format() {
        return Err(invalid());
    }
    let pq = m.is_pq();
    let kem_signed = m.kem_signed();
    for w in entries.windows(2) {
        if w[0].account >= w[1].account {
            return Err(invalid());
        }
    }
    for e in entries {
        if !valid_id(&e.account)
            || !valid_id(&e.added_by)
            || e.role.is_empty()
            || e.group.as_deref().is_some_and(|g| !valid_id(g))
        {
            return Err(invalid());
        }
        let _: [u8; KEY_BYTES] = key_bytes(&e.enc_pub).map_err(|_| invalid())?;
        let _: [u8; KEY_BYTES] = key_bytes(&e.sig_pub).map_err(|_| invalid())?;
        let wrap_ok = match (pq, &e.kem_pub, &e.kem_sig, &e.wrapped_key) {
            (false, None, None, Some(w)) => w.is_classic(),
            (true, Some(_), Some(_), Some(w)) => w.is_xwing() && e.signed_kem().is_some(),
            (true, Some(kem), None, Some(w)) if !kem_signed => {
                w.is_xwing()
                    && b64_decode(kem)
                        .ok()
                        .is_some_and(|k| xwing::valid_public_key(&k))
            }
            (true, None, None, None) => true,
            _ => false,
        };
        if !wrap_ok {
            return Err(invalid());
        }
    }
    if pq
        && !entries
            .iter()
            .any(|e| e.role() == MemberRole::Manage && !e.waiting())
    {
        return Err(invalid());
    }
    if entries_digest(entries, pq)? != m.cert.entries_digest {
        return Err(invalid());
    }
    let managers = managers_of(entries);
    if managers.is_empty() || managers != m.cert.managers {
        return Err(invalid());
    }
    Ok(())
}

/// Why a list was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rejected {
    /// Broken or not signed by someone allowed to sign it.
    Invalid,
    /// Signed correctly step by step, but none of its certificates is one this device accepted
    /// (too many changes since, another history, or a rollback).
    Unanchored,
}

/// The outcome of [`verify_members`].
#[derive(Debug, Clone)]
pub(crate) struct Verified {
    /// The list itself.
    pub current: CertRef,
    /// The accepted path if this list is adopted: earlier accepted lists, the oldest first, and
    /// this one last (at most [`MAX_PATH`]).
    pub path: Vec<CertRef>,
    /// Whether the list is tied to the genesis or to a list this device accepted before. `false`
    /// means trust on first use: the app shows who signed it.
    pub anchored: bool,
}

/// Verifies a members block.
///
/// `trusted` is the path of lists this device accepted ([`super::ShareTrust`]), the newest
/// last; empty on a first open. With a path, the newest certificate of the block that the path
/// contains is the anchor and every later one must be signed by a manager of the one before. On
/// a first open the oldest certificate in the file is the anchor: checked against the genesis if
/// it is the first list, otherwise taken on first use (signed by one of its own managers).
///
/// Whether the list should replace the one this device has is for the caller to decide with
/// [`CertRef::order`]: this only says whether it is genuine.
pub(crate) fn verify_members(
    vault_id: &str,
    genesis: &GenesisFile,
    genesis_digest: &str,
    m: &MembersFile,
    trusted: &[CertRef],
) -> std::result::Result<Verified, Rejected> {
    check_entries(m).map_err(|_| Rejected::Invalid)?;
    if m.cert.epoch == 0 || m.cert.key_epoch == 0 || (m.cert.epoch == 1) != m.cert.prev.is_none() {
        return Err(Rejected::Invalid);
    }
    // The certificates, newest first, as far back as they link up. A chain entry that doesn't
    // link is ignored with everything older (a damaged or doctored tail can only cost reach).
    let mut certs: Vec<(&CertFile, String)> = Vec::with_capacity(1 + m.chain.len());
    let digest =
        |c: &CertFile| cert_digest(vault_id, genesis_digest, c).map_err(|_| Rejected::Invalid);
    certs.push((&m.cert, digest(&m.cert)?));
    for parent in m.chain.iter().take(MAX_CHAIN) {
        let (child, _) = certs.last().expect("not empty");
        let Ok(d) = digest(parent) else {
            break;
        };
        if !follows(child, parent, &d) {
            break;
        }
        certs.push((parent, d));
    }

    let (anchor, anchored, mut path) = if trusted.is_empty() {
        let mut last = certs.len() - 1;
        let (oldest, _) = certs[last];
        if oldest.epoch == 1 {
            signed_by_manager(vault_id, genesis_digest, genesis, oldest, None)
                .map_err(|_| Rejected::Invalid)?;
            (last, true, Vec::new())
        } else {
            // A writer keeps the last MAX_CHAIN certificates, so a list this young that no longer
            // reaches the genesis had its chain cut, perhaps to hide a step nobody may sign.
            if m.cert.epoch <= MAX_CHAIN as u64 + 1 {
                return Err(Rejected::Invalid);
            }
            // A list its own signer isn't a manager of (they left with it, or handed the vault over)
            // proves nothing without the one before: the next newer one is the anchor. A file that
            // simply ends there is accepted too, so this accepts nothing its writer couldn't have
            // had accepted by leaving the older end out.
            while last > 0 && !certs[last].0.signer_manages() {
                last -= 1;
            }
            let (oldest, _) = certs[last];
            signed_by_manager(
                vault_id,
                genesis_digest,
                genesis,
                oldest,
                Some(&oldest.managers),
            )
            .map_err(|_| Rejected::Invalid)?;
            (last, false, Vec::new())
        }
    } else {
        let found = certs
            .iter()
            .position(|(_, d)| trusted.iter().any(|t| &t.digest == d));
        let Some(i) = found else {
            return Err(Rejected::Unanchored);
        };
        let at = trusted
            .iter()
            .position(|t| t.digest == certs[i].1)
            .expect("found above");
        (i, true, trusted[..at].to_vec())
    };
    // Every step after the anchor: signed by a manager of the list before it.
    for j in (0..anchor).rev() {
        let (child, _) = certs[j];
        let (parent, _) = certs[j + 1];
        signed_by_manager(
            vault_id,
            genesis_digest,
            genesis,
            child,
            Some(&parent.managers),
        )
        .map_err(|_| Rejected::Invalid)?;
    }
    for (c, d) in certs[..=anchor].iter().rev() {
        path.push(CertRef {
            pq: c.is_pq(),
            key_epoch: c.key_epoch,
            epoch: c.epoch,
            digest: d.clone(),
        });
    }
    if path.len() > MAX_PATH {
        path.drain(..path.len() - MAX_PATH);
    }
    Ok(Verified {
        current: path.last().cloned().expect("the list itself"),
        path,
        anchored,
    })
}

/// The chain of the list that follows `prev`: its certificate and those before it, the newest first,
/// at most [`MAX_CHAIN`].
///
/// Once the chain no longer reaches the vault's creation, apps up to 0.1.4 check its oldest
/// certificate on a first open by that list's own managers, and refuse the file if its signer left
/// with it. So such a certificate isn't kept at that end. It costs one step of reach, for a device
/// that last saw exactly that list.
pub(crate) fn chain_after(prev: &MembersFile) -> Vec<CertFile> {
    let mut chain = Vec::with_capacity((prev.chain.len() + 1).min(MAX_CHAIN));
    chain.push(prev.cert.clone());
    chain.extend(prev.chain.iter().take(MAX_CHAIN - 1).cloned());
    // A younger list must reach the creation, and does ([`verify_members`]).
    if prev.cert.epoch > MAX_CHAIN as u64 {
        while chain.len() > 1 && chain.last().is_some_and(|c| !c.signer_manages()) {
            chain.pop();
        }
    }
    chain
}

/// The certificate of the list before `m`, if the file has it: the one `m` names, not just one the
/// file's writer put there.
pub(crate) fn list_before<'a>(
    vault_id: &str,
    genesis_digest: &str,
    m: &'a MembersFile,
) -> Option<&'a CertFile> {
    m.chain.first().filter(|c| {
        cert_digest(vault_id, genesis_digest, c)
            .is_ok_and(|d| m.cert.prev.as_deref() == Some(d.as_str()))
    })
}

/// Whether using `m`, a verified list, would make `account` a manager on the word of someone who is
/// no longer in it and whom `account` didn't manage the vault with: a sealed handover
/// ([`crate::Vault::open_handover`]), or one an app up to 0.1.4 wrote when somebody made `account` a
/// manager and left in one go ([`crate::Vault::open_takeover`]). In an ordinary leave a manager who
/// stays was a manager in the list before. Without that list in the chain it can't be told, which
/// counts as yes.
pub(crate) fn takes_over(
    vault_id: &str,
    genesis_digest: &str,
    m: &MembersFile,
    account: &str,
) -> bool {
    let manages = m
        .entry(account)
        .is_some_and(|e| e.role() == MemberRole::Manage);
    if !manages || m.entry(&m.cert.signed_by).is_some() {
        return false;
    }
    !list_before(vault_id, genesis_digest, m)
        .is_some_and(|c| c.managers.iter().any(|x| x.account == account))
}

/// Whether somebody who is no longer in `m`, a verified list, signed a list for its vault key: they
/// left with that list, so their device has the key, and a removal would have replaced it. Usually
/// that is `m` itself. Or an earlier list, when a manager's device changed the list after the leave
/// and kept the key, as apps up to 0.1.4 can.
///
/// Every list names the one before it by its digest, so the signer of `m`, a manager, vouches for the
/// certificates looked at here. Whoever only writes the file can leave some out, never put one in. A
/// new vault key ends it: no list before that one counts any more. The chain keeps [`MAX_CHAIN`]
/// certificates, so a leave further back isn't found.
pub(crate) fn key_known_outside(vault_id: &str, genesis_digest: &str, m: &MembersFile) -> bool {
    let gone = |c: &CertFile| m.entry(&c.signed_by).is_none();
    let mut child = &m.cert;
    if gone(child) {
        return true;
    }
    for parent in m.chain.iter().take(MAX_CHAIN) {
        if parent.key_epoch != child.key_epoch
            || !cert_digest(vault_id, genesis_digest, parent)
                .is_ok_and(|d| follows(child, parent, &d))
        {
            return false;
        }
        if gone(parent) {
            return true;
        }
        child = parent;
    }
    false
}

/// Signs a new list with `keyset` after `prev` (or the vault's first list without one): sorts
/// the entries, derives the managers and the digests, and keeps `prev`'s certificate in the
/// chain. `pq` makes a v2 (quantum-resistant) list; the entries must then carry X-Wing wraps.
/// The caller checks that `keyset` may sign (a manager of `prev`, or the creator).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_members(
    vault_id: &str,
    genesis_digest: &str,
    keyset: &UserKeyset,
    prev: Option<&MembersFile>,
    mut entries: Vec<MemberFile>,
    key_epoch: u64,
    vk: &Key,
    pq: bool,
) -> Result<MembersFile> {
    if prev.is_some_and(|p| p.is_pq() && !pq) {
        return Err(internal());
    }
    entries.sort_by(|a, b| a.account.cmp(&b.account));
    let (epoch, prev_digest, chain) = match prev {
        Some(p) => (
            p.cert.epoch + 1,
            Some(cert_digest(vault_id, genesis_digest, &p.cert)?),
            chain_after(p),
        ),
        None => (1, None, Vec::new()),
    };
    let mut cert = CertFile {
        v: pq.then_some(MEMBERS_V2),
        epoch,
        key_epoch,
        prev: prev_digest,
        managers: managers_of(&entries),
        entries_digest: entries_digest(&entries, pq)?,
        vk_commitment: vk_commitment(vk, vault_id, key_epoch),
        signed_by: keyset.account().to_string(),
        sig: String::new(),
    };
    cert.sig = keyset.sign(&cert_message(vault_id, genesis_digest, &cert)?);
    Ok(MembersFile {
        cert,
        entries,
        chain,
    })
}

/// [`verify_members`] word for word as in the first public release (0.1), which reads version 2 vaults
/// only: what an app that isn't updated makes of a list written now.
#[cfg(test)]
pub(crate) fn verify_members_as_released(
    vault_id: &str,
    genesis: &GenesisFile,
    genesis_digest: &str,
    m: &MembersFile,
    trusted: &[CertRef],
) -> std::result::Result<Verified, Rejected> {
    check_entries(m).map_err(|_| Rejected::Invalid)?;
    if m.cert.epoch == 0 || m.cert.key_epoch == 0 || (m.cert.epoch == 1) != m.cert.prev.is_none() {
        return Err(Rejected::Invalid);
    }
    // The certificates, newest first, as far back as they link up. A chain entry that doesn't
    // link is ignored with everything older (a damaged or doctored tail can only cost reach).
    let mut certs: Vec<(&CertFile, String)> = Vec::with_capacity(1 + m.chain.len());
    let digest =
        |c: &CertFile| cert_digest(vault_id, genesis_digest, c).map_err(|_| Rejected::Invalid);
    certs.push((&m.cert, digest(&m.cert)?));
    for parent in m.chain.iter().take(MAX_CHAIN) {
        let (child, _) = certs.last().expect("not empty");
        let d = digest(parent)?;
        let links = child.prev.as_deref() == Some(d.as_str())
            && parent.epoch.checked_add(1) == Some(child.epoch)
            && parent.key_epoch <= child.key_epoch
            && (parent.epoch == 1) == parent.prev.is_none();
        if !links {
            break;
        }
        certs.push((parent, d));
    }

    let (anchor, anchored, mut path) = if trusted.is_empty() {
        let last = certs.len() - 1;
        let (oldest, _) = certs[last];
        if oldest.epoch == 1 {
            signed_by_manager(vault_id, genesis_digest, genesis, oldest, None)
                .map_err(|_| Rejected::Invalid)?;
            (last, true, Vec::new())
        } else {
            // A writer keeps the last MAX_CHAIN certificates, so a list this young that no longer
            // reaches the genesis had its chain cut, perhaps to hide a step nobody may sign.
            if m.cert.epoch <= MAX_CHAIN as u64 + 1 {
                return Err(Rejected::Invalid);
            }
            signed_by_manager(
                vault_id,
                genesis_digest,
                genesis,
                oldest,
                Some(&oldest.managers),
            )
            .map_err(|_| Rejected::Invalid)?;
            (last, false, Vec::new())
        }
    } else {
        let found = certs
            .iter()
            .position(|(_, d)| trusted.iter().any(|t| &t.digest == d));
        let Some(i) = found else {
            return Err(Rejected::Unanchored);
        };
        let at = trusted
            .iter()
            .position(|t| t.digest == certs[i].1)
            .expect("found above");
        (i, true, trusted[..at].to_vec())
    };
    // Every step after the anchor: signed by a manager of the list before it.
    for j in (0..anchor).rev() {
        let (child, _) = certs[j];
        let (parent, _) = certs[j + 1];
        signed_by_manager(
            vault_id,
            genesis_digest,
            genesis,
            child,
            Some(&parent.managers),
        )
        .map_err(|_| Rejected::Invalid)?;
    }
    for (c, d) in certs[..=anchor].iter().rev() {
        path.push(CertRef {
            pq: false,
            key_epoch: c.key_epoch,
            epoch: c.epoch,
            digest: d.clone(),
        });
    }
    if path.len() > MAX_PATH {
        path.drain(..path.len() - MAX_PATH);
    }
    Ok(Verified {
        current: path.last().cloned().expect("the list itself"),
        path,
        anchored,
    })
}
