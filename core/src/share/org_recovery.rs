//! Admin-assisted recovery for Teams and Families. A member who opts in wraps their home vault key
//! (or account key, as vault `"ak:" + ak_id`) to the organisation's recovery key, whose private
//! half exists only wrapped for each admin. Any admin can then read that vault: that is what opting
//! in means. To recover, an admin rewraps the key to the member's one-time request key and signs it.
//!
//! Version 2 (Passyble 0.2) is quantum-resistant: the recovery key is an X-Wing key pair (ML-KEM-768
//! + X25519, a 32-byte seed), wrapped to each admin with X-Wing only, and members' enrollments are
//! sealed to it with X-Wing. It is made once every admin published an X-Wing key
//! ([`org_recovery_upgrade_ready`]); until then the classic key stays. Members' apps then enroll
//! again under the new key and the service retires the old one. Requests carry a one-time X-Wing
//! key too (`kem_pub`, committed to by the request id, which the code covers), so an upgraded
//! admin's approval is sealed with X-Wing; an approval from a 0.1 admin is classic.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::keys::{
    all_have_kem, hpke_keypair, hpke_open, hpke_public_of, hpke_seal, hybrid_open, hybrid_seal,
    key_bytes, valid_enc_pub, valid_id, verify_signature, HybridWrap, PublicKeys, UserKeyset,
    WrapSuite, KEY_BYTES,
};
use super::xwing::{self, XWING_PK_LEN, XWING_SEED_LEN};
use crate::crypto::{Key, KEY_LEN};
use crate::encoding::{b64_decode, b64_encode, b64url_encode};
use crate::i18n::tr;
use crate::{now_ms, PassError, Result};

/// [`OrgRecoveryKey::v`] and [`RecoveryApproval::v`] of the classic format (X25519, Passyble 0.1).
pub const ORG_RECOVERY_V1: u32 = 1;
/// [`OrgRecoveryKey::v`] and [`RecoveryApproval::v`] of the quantum-resistant format (X-Wing).
pub const ORG_RECOVERY_V2: u32 = 2;

fn v1() -> u32 {
    ORG_RECOVERY_V1
}

fn is_v1(v: &u32) -> bool {
    *v == ORG_RECOVERY_V1
}

/// The kind of organisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum OrgKind {
    Team,
    Family,
}

/// The recovery private key wrapped for one admin (HPKE to the admin's keyset: X25519 for a
/// version 1 key, X-Wing for version 2, whose `enc` is 1120 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AdminWrap {
    pub admin: String,
    pub enc: String,
    pub ct: String,
}

/// An organisation's recovery key as the account service stores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct OrgRecoveryKey {
    pub org: String,
    /// Names this key pair: base64 of the first 16 bytes of SHA-256(`"pass/org-recovery-id/v1:"`
    /// + public key). A new key pair (after an admin left) has a new id, and members re-enroll.
    pub key_id: String,
    /// X25519 public key (version 1) or X-Wing public key (version 2, 1216 bytes), base64.
    pub recovery_pub: String,
    pub created_by: String,
    pub created_at: i64,
    /// Ed25519 signature by `created_by` of [`key_message`], base64.
    pub sig: String,
    pub wraps: Vec<AdminWrap>,
    /// [`ORG_RECOVERY_V1`] (left out of the JSON, as Passyble 0.1 writes it) or
    /// [`ORG_RECOVERY_V2`] (X-Wing, quantum-resistant).
    #[serde(default = "v1", skip_serializing_if = "is_v1")]
    #[cfg_attr(feature = "uniffi", uniffi(default = 1))]
    pub v: u32,
}

/// A member's opt-in: their home vault key wrapped to the organisation's recovery key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RecoveryEnrollment {
    pub org: String,
    pub key_id: String,
    pub account: String,
    pub vault_id: String,
    pub created_at: i64,
    /// HMAC-SHA256 with the vault key: whether the enrollment still holds the vault's current
    /// key ([`crate::Vault::admin_recovery_enrollment_current`]).
    pub key_check: String,
    pub enc: String,
    pub ct: String,
}

/// The public part of a recovery request, for the account service and the admin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RecoveryRequestPublic {
    pub request_id: String,
    pub org: String,
    pub account: String,
    pub vault_id: String,
    /// The request's one-time X25519 public key, base64.
    pub enc_pub: String,
    pub created_at: i64,
    /// The request's one-time X-Wing public key, base64 (Passyble 0.2; absent from 0.1 requests).
    /// `request_id` is then [`kem_request_id`] of it, so the code the member reads out, which
    /// covers `request_id`, covers this key too, also for an admin's app that ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub kem_pub: Option<String>,
}

/// A recovery request with its one-time private key ([`admin_recovery_request`]). The app keeps
/// `secret` in secure storage until the approval arrives, then deletes it.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RecoveryRequest {
    pub request: RecoveryRequestPublic,
    /// The one-time private keys, base64: the X25519 key (32 bytes), then the X-Wing seed (32
    /// bytes) of a request with `kem_pub`.
    pub secret: String,
}

/// Never the request's private key in debug output.
impl std::fmt::Debug for RecoveryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryRequest")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// An admin's approval: the vault key wrapped to the request key, signed by the admin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RecoveryApproval {
    pub org: String,
    pub key_id: String,
    pub request_id: String,
    pub account: String,
    pub vault_id: String,
    pub request_enc_pub: String,
    pub approved_by: String,
    pub approved_at: i64,
    pub key_check: String,
    pub enc: String,
    pub ct: String,
    /// Ed25519 signature by `approved_by` of [`approval_message`], base64.
    pub sig: String,
    /// [`ORG_RECOVERY_V1`]: sealed to the request's X25519 key (left out of the JSON), or
    /// [`ORG_RECOVERY_V2`]: sealed to its X-Wing key (quantum-resistant).
    #[serde(default = "v1", skip_serializing_if = "is_v1")]
    #[cfg_attr(feature = "uniffi", uniffi(default = 1))]
    pub v: u32,
}

/// One admin-assisted recovery as the member's vault records it ([`crate::Vault::admin_recovery_log`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AdminRecoveryUse {
    pub org: String,
    pub request_id: String,
    pub approved_by: String,
    /// Fingerprint of the approving admin's keys.
    pub approver_fingerprint: String,
    pub approved_at: i64,
    /// When this device completed it.
    pub completed_at: i64,
}

fn internal() -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

fn invalid() -> PassError {
    PassError::Crypto(tr!("recovery.admin_invalid"))
}

/// The `vault_id` of an account key enrollment: `"ak:" + ak_id`.
pub(crate) const ACCOUNT_KEY_PREFIX: &str = "ak:";

fn json_tail(prefix: &[u8], value: &impl Serialize) -> Result<Vec<u8>> {
    let mut out = prefix.to_vec();
    out.extend(serde_json::to_vec(value).map_err(|_| internal())?);
    Ok(out)
}

/// `"pass/org-recovery-id/v1:"` (or `v2:`), and so on: the domain prefix of version `v`.
fn prefix(base: &str, v: u32) -> Result<Vec<u8>> {
    match v {
        ORG_RECOVERY_V1 | ORG_RECOVERY_V2 => Ok(format!("pass/{base}/v{v}:").into_bytes()),
        _ => Err(invalid()),
    }
}

/// [`OrgRecoveryKey::key_id`] of `recovery_pub` (prefix `"pass/org-recovery-id/v1:"`, or `v2:`
/// for an X-Wing key).
fn key_id_of(recovery_pub: &[u8], v: u32) -> Result<String> {
    let mut h = Sha256::new();
    h.update(prefix("org-recovery-id", v)?);
    h.update(recovery_pub);
    Ok(b64_encode(&h.finalize()[..16]))
}

/// `"pass/org-recovery/v1:"` (`v2:` for X-Wing) `+ JSON[org, key_id, recovery_pub, created_by,
/// created_at]`.
fn key_message(k: &OrgRecoveryKey) -> Result<Vec<u8>> {
    json_tail(
        &prefix("org-recovery", k.v)?,
        &(
            &k.org,
            &k.key_id,
            &k.recovery_pub,
            &k.created_by,
            k.created_at,
        ),
    )
}

fn wrap_info(org: &str, key_id: &str, admin: &str, v: u32) -> Result<Vec<u8>> {
    json_tail(&prefix("org-recovery-sk", v)?, &(org, key_id, admin))
}

/// The HPKE `info` of an enrollment under a key of version `v`.
fn enrollment_info(e: &RecoveryEnrollment, v: u32) -> Result<Vec<u8>> {
    if let Some(ak_id) = e.vault_id.strip_prefix(ACCOUNT_KEY_PREFIX) {
        return json_tail(
            &prefix("org-recovery-ak", v)?,
            &(&e.org, &e.key_id, &e.account, ak_id),
        );
    }
    json_tail(
        &prefix("org-recovery-vk", v)?,
        &(&e.org, &e.key_id, &e.account, &e.vault_id),
    )
}

fn grant_info(a: &RecoveryApproval) -> Result<Vec<u8>> {
    json_tail(
        &prefix("org-recovery-grant", a.v)?,
        &(
            &a.org,
            &a.request_id,
            &a.account,
            &a.vault_id,
            &a.approved_by,
            a.approved_at,
        ),
    )
}

/// `"pass/org-recovery-use/v1:"` (`v2:` for X-Wing) `+ JSON[org, key_id, request_id, account, vault_id,
/// request_enc_pub, approved_by, approved_at, key_check, enc, ct]`.
fn approval_message(a: &RecoveryApproval) -> Result<Vec<u8>> {
    json_tail(
        &prefix("org-recovery-use", a.v)?,
        &(
            &a.org,
            &a.key_id,
            &a.request_id,
            &a.account,
            &a.vault_id,
            &a.request_enc_pub,
            &a.approved_by,
            a.approved_at,
            &a.key_check,
            &a.enc,
            &a.ct,
        ),
    )
}

/// `HMAC-SHA256(vk, "pass/org-recovery-check/v1:" + JSON[org, account, vault_id])`, base64.
pub(crate) fn key_check(vk: &Key, org: &str, account: &str, vault_id: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(vk.as_slice()).expect("any key length");
    mac.update(b"pass/org-recovery-check/v1:");
    mac.update(&serde_json::to_vec(&(org, account, vault_id)).expect("strings"));
    b64_encode(&mac.finalize().into_bytes())
}

/// The recovery secret (an X25519 private key for version 1, an X-Wing seed for version 2: 32
/// bytes either way) wrapped for each of `admins`. Version 2 wraps with X-Wing only: an admin
/// without a signed X-Wing key is refused (`InvalidInput`, `recovery.admin_needs_update`).
fn wraps_for(
    sk: &[u8; KEY_BYTES],
    org: &str,
    key_id: &str,
    admins: &[PublicKeys],
    v: u32,
) -> Result<Vec<AdminWrap>> {
    let mut wraps: Vec<AdminWrap> = Vec::with_capacity(admins.len());
    for admin in admins {
        admin.verify()?;
        if wraps.iter().any(|w| w.admin == admin.account) {
            continue;
        }
        let info = wrap_info(org, key_id, &admin.account, v)?;
        let (enc, ct) = if v == ORG_RECOVERY_V2 {
            if !admin.has_kem() {
                return Err(PassError::InvalidInput(tr!(
                    "recovery.admin_needs_update",
                    account = admin.account.as_str()
                )));
            }
            let wrap = hybrid_seal(admin, &info, b"", sk)?;
            if wrap.suite != WrapSuite::Xwing {
                return Err(internal());
            }
            (wrap.enc, wrap.ct)
        } else {
            let (enc, ct) = hpke_seal(&key_bytes(&admin.enc_pub)?, &info, sk)?;
            (b64_encode(&enc), b64_encode(&ct))
        };
        wraps.push(AdminWrap {
            admin: admin.account.clone(),
            enc,
            ct,
        });
    }
    wraps.sort_by(|a, b| a.admin.cmp(&b.admin));
    Ok(wraps)
}

/// Opens the recovery private key with `admin`'s keyset and checks it is the key's.
fn open_recovery_secret(
    key: &OrgRecoveryKey,
    admin: &UserKeyset,
) -> Result<Zeroizing<[u8; KEY_BYTES]>> {
    let wrap = key
        .wraps
        .iter()
        .find(|w| w.admin == admin.account())
        .ok_or_else(|| PassError::InvalidInput(tr!("recovery.admin_not_admin")))?;
    let info = wrap_info(&key.org, &key.key_id, admin.account(), key.v)?;
    let plain = if key.v == ORG_RECOVERY_V2 {
        let hybrid = HybridWrap {
            v: 1,
            suite: WrapSuite::Xwing,
            enc: wrap.enc.clone(),
            ct: wrap.ct.clone(),
        };
        hybrid_open(admin, &hybrid, &info, b"").ok_or_else(invalid)?
    } else {
        let enc = b64_decode(&wrap.enc).map_err(|_| invalid())?;
        let ct = b64_decode(&wrap.ct).map_err(|_| invalid())?;
        hpke_open(admin.enc_secret(), &info, &enc, &ct).ok_or_else(invalid)?
    };
    let mut sk = Zeroizing::new([0u8; KEY_BYTES]);
    if plain.len() != KEY_BYTES {
        return Err(invalid());
    }
    sk.copy_from_slice(&plain);
    let public = recovery_public_of(&sk, key.v)?;
    if b64_encode(&public) != key.recovery_pub {
        return Err(invalid());
    }
    Ok(sk)
}

/// The public key of a recovery secret: X25519 (version 1) or X-Wing (version 2).
fn recovery_public_of(sk: &[u8; KEY_BYTES], v: u32) -> Result<Vec<u8>> {
    match v {
        ORG_RECOVERY_V1 => Ok(hpke_public_of(sk).ok_or_else(invalid)?.to_vec()),
        ORG_RECOVERY_V2 => {
            let seed: &[u8; XWING_SEED_LEN] = sk;
            Ok(xwing::public_key(seed).to_vec())
        }
        _ => Err(invalid()),
    }
}

/// A new recovery key pair for `org`, made by `admin` and wrapped for `admins` (and `admin`).
/// Also replaces the key after an admin left, since they knew the old private key; members then
/// enroll again. Every one of `admins` must be pinned in `home`, the creating admin's home vault.
/// Quantum-resistant (version 2, X-Wing) when every admin, `admin` included, published a signed
/// X-Wing key; classic (version 1) otherwise. To upgrade a classic key, call this when
/// [`org_recovery_upgrade_ready`] says so: the service keeps the old key for the members' old
/// enrollments until they enrolled again.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn org_recovery_create(
    admin: &UserKeyset,
    org: &str,
    kind: OrgKind,
    admins: Vec<PublicKeys>,
    home: &crate::Vault,
) -> Result<OrgRecoveryKey> {
    let _ = kind;
    if !valid_id(org) {
        return Err(PassError::InvalidInput(tr!("share.bad_org")));
    }
    for other in admins.iter().filter(|a| a.account != admin.account()) {
        home.require_pinned(other, super::contacts::PERSONAL_SCOPE)?;
    }
    let mut everyone = vec![admin.public_keys()];
    everyone.extend(admins.into_iter().filter(|a| a.account != admin.account()));
    let v = if all_have_kem(&everyone) {
        ORG_RECOVERY_V2
    } else {
        ORG_RECOVERY_V1
    };
    let (sk, public) = if v == ORG_RECOVERY_V2 {
        let seed = Zeroizing::new(crate::crypto::random_bytes::<XWING_SEED_LEN>());
        let public = xwing::public_key(&seed).to_vec();
        (seed, public)
    } else {
        let (sk, public) = hpke_keypair();
        (sk, public.to_vec())
    };
    let mut key = OrgRecoveryKey {
        org: org.to_string(),
        key_id: key_id_of(&public, v)?,
        recovery_pub: b64_encode(&public),
        created_by: admin.account().to_string(),
        created_at: now_ms(),
        sig: String::new(),
        wraps: Vec::new(),
        v,
    };
    key.sig = admin.sign(&key_message(&key)?);
    key.wraps = wraps_for(&sk, &key.org, &key.key_id, &everyone, v)?;
    Ok(key)
}

/// `key` wrapped also for `new_admins` (pinned in `home`), by an admin who has it. Removing a wrap
/// would not take back what that admin knew: make a new key with [`org_recovery_create`]. A
/// quantum-resistant key is wrapped with X-Wing only: a new admin still on Passyble 0.1 is refused
/// (`InvalidInput`, `recovery.admin_needs_update`) until they update.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn org_recovery_rewrap(
    key: OrgRecoveryKey,
    admin: &UserKeyset,
    new_admins: Vec<PublicKeys>,
    home: &crate::Vault,
) -> Result<OrgRecoveryKey> {
    for other in &new_admins {
        home.require_pinned(other, super::contacts::PERSONAL_SCOPE)?;
    }
    let sk = open_recovery_secret(&key, admin)?;
    let added = wraps_for(&sk, &key.org, &key.key_id, &new_admins, key.v)?;
    let mut key = key;
    for w in added {
        if !key.wraps.iter().any(|k| k.admin == w.admin) {
            key.wraps.push(w);
        }
    }
    key.wraps.sort_by(|a, b| a.admin.cmp(&b.admin));
    Ok(key)
}

/// Checks that `key` was made by `creator` (whose fingerprint the member's app shows): the
/// signature, the key id and the public key. Enrolling also needs `creator` pinned in the
/// member's home vault ([`crate::Vault::admin_recovery_enroll`]).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn org_recovery_verify(key: OrgRecoveryKey, creator: PublicKeys) -> Result<()> {
    verify_key(&key, &creator)
}

fn verify_key(key: &OrgRecoveryKey, creator: &PublicKeys) -> Result<()> {
    creator.verify()?;
    let public = b64_decode(&key.recovery_pub).map_err(|_| invalid())?;
    let valid_public = match key.v {
        ORG_RECOVERY_V1 => <[u8; KEY_BYTES]>::try_from(public.as_slice())
            .is_ok_and(|p| valid_enc_pub(&p)),
        ORG_RECOVERY_V2 => public.len() == XWING_PK_LEN && xwing::valid_public_key(&public),
        _ => false,
    };
    if creator.account != key.created_by
        || !valid_id(&key.org)
        || !valid_public
        || key_id_of(&public, key.v)? != key.key_id
        || !verify_signature(&key_bytes(&creator.sig_pub)?, &key_message(key)?, &key.sig)
    {
        return Err(invalid());
    }
    Ok(())
}

/// Whether `key` is quantum-resistant (version 2, X-Wing).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn org_recovery_quantum_resistant(key: OrgRecoveryKey) -> bool {
    key.v == ORG_RECOVERY_V2
}

/// Whether an admin should replace the classic recovery `key` with a quantum-resistant one now
/// ([`org_recovery_create`] makes it): every one of `admins` (all the organisation's admins and
/// owners, from the account service) published a signed X-Wing key. Until then the apps show
/// the admins a notice naming who still has to update.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn org_recovery_upgrade_ready(key: OrgRecoveryKey, admins: Vec<PublicKeys>) -> bool {
    key.v == ORG_RECOVERY_V1 && !admins.is_empty() && all_have_kem(&admins)
}

/// Whether `approval` was sealed with X-Wing. A classic one comes from an admin still on
/// Passyble 0.1: it opens, and the apps say so.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn recovery_approval_quantum_resistant(approval: RecoveryApproval) -> bool {
    approval.v == ORG_RECOVERY_V2
}

/// A member's enrollment of the vault key `vk` (vault `vault_id`).
pub(crate) fn enroll(
    vk: &Key,
    vault_id: &str,
    account: &str,
    key: &OrgRecoveryKey,
    creator: &PublicKeys,
    kind: OrgKind,
) -> Result<RecoveryEnrollment> {
    let _ = kind;
    if !valid_id(account) {
        return Err(PassError::InvalidInput(tr!("share.bad_account")));
    }
    verify_key(key, creator)?;
    let mut e = RecoveryEnrollment {
        org: key.org.clone(),
        key_id: key.key_id.clone(),
        account: account.to_string(),
        vault_id: vault_id.to_string(),
        created_at: now_ms(),
        key_check: key_check(vk, &key.org, account, vault_id),
        enc: String::new(),
        ct: String::new(),
    };
    let info = enrollment_info(&e, key.v)?;
    let (enc, ct) = if key.v == ORG_RECOVERY_V2 {
        let public = b64_decode(&key.recovery_pub).map_err(|_| invalid())?;
        xwing::seal(&public, &info, b"", vk.as_slice())
            .ok_or_else(|| PassError::Crypto(tr!("crypto.encryption_failed")))?
    } else {
        hpke_seal(&key_bytes(&key.recovery_pub)?, &info, vk.as_slice())?
    };
    e.enc = b64_encode(&enc);
    e.ct = b64_encode(&ct);
    Ok(e)
}

/// The `request_id` of a request with the one-time X-Wing key `kem_pub`: base64url without
/// padding of SHA-256(`"pass/org-recovery-kem/v1:"` + `kem_pub`), 43 characters. The code the
/// member reads out covers the request id, so it covers this key as well.
pub(crate) fn kem_request_id(kem_pub: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"pass/org-recovery-kem/v1:");
    h.update(kem_pub);
    b64url_encode(h.finalize().to_vec())
}

/// A recovery request of `account` for its home vault `vault_id`, with one-time X25519 and X-Wing
/// key pairs. Send `request` to the account service; keep `secret` on the device until the
/// approval comes.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn admin_recovery_request(org: &str, account: &str, vault_id: &str) -> Result<RecoveryRequest> {
    if !valid_id(org) || !valid_id(account) {
        return Err(PassError::InvalidInput(tr!("share.bad_account")));
    }
    let (sk, public) = hpke_keypair();
    let seed = Zeroizing::new(crate::crypto::random_bytes::<XWING_SEED_LEN>());
    let kem_pub = xwing::public_key(&seed);
    let mut secret = Zeroizing::new(Vec::with_capacity(KEY_BYTES + XWING_SEED_LEN));
    secret.extend_from_slice(sk.as_slice());
    secret.extend_from_slice(seed.as_slice());
    Ok(RecoveryRequest {
        request: RecoveryRequestPublic {
            request_id: kem_request_id(kem_pub.as_slice()),
            org: org.to_string(),
            account: account.to_string(),
            vault_id: vault_id.to_string(),
            enc_pub: b64_encode(&public),
            created_at: now_ms(),
            kem_pub: Some(b64_encode(kem_pub.as_slice())),
        },
        secret: b64_encode(&secret),
    })
}

/// The request's X-Wing key, checked against its request id; `None` for a 0.1 request.
fn request_kem_pub(request: &RecoveryRequestPublic) -> Result<Option<Vec<u8>>> {
    let Some(kem_pub) = request.kem_pub.as_deref() else {
        return Ok(None);
    };
    let kem_pub = b64_decode(kem_pub).map_err(|_| PassError::InvalidInput(tr!("share.bad_keys")))?;
    if kem_pub.len() != XWING_PK_LEN
        || !xwing::valid_public_key(&kem_pub)
        || kem_request_id(&kem_pub) != request.request_id
    {
        return Err(PassError::InvalidInput(tr!("recovery.admin_mismatch")));
    }
    Ok(Some(kem_pub))
}

/// Characters of a [`recovery_request_code`]: four groups of four.
const REQUEST_CODE_CHARS: usize = 16;

/// The comparison code the member reads out to the admin on a call: the first 80 bits of
/// SHA-256(`"pass/org-recovery-code/v1:" + JSON[request_id, org, account, vault_id, enc_pub,
/// created_at]`) in Crockford base32, `7K3Q-D2MX-…`. It covers the one-time key, so a service
/// that swapped the key shows the admin another code; 80 bits keep a search for a key that
/// matches the member's code out of reach.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn recovery_request_code(request: RecoveryRequestPublic) -> Result<String> {
    let body = serde_json::to_vec(&(
        &request.request_id,
        &request.org,
        &request.account,
        &request.vault_id,
        &request.enc_pub,
        request.created_at,
    ))
    .map_err(|_| invalid())?;
    let mut h = Sha256::new();
    h.update(b"pass/org-recovery-code/v1:");
    h.update(&body);
    let digest = h.finalize();
    let bit = |i: usize| (digest[i / 8] >> (7 - i % 8)) & 1;
    let mut out = String::with_capacity(REQUEST_CODE_CHARS + 3);
    for c in 0..REQUEST_CODE_CHARS {
        if c > 0 && c % 4 == 0 {
            out.push('-');
        }
        let v = (0..5).fold(0usize, |v, b| (v << 1) | bit(c * 5 + b) as usize);
        out.push(crate::recovery::ALPHABET[v] as char);
    }
    Ok(out)
}

/// An admin approves `request` with `enrollment`: the vault key, opened with the recovery key,
/// wrapped to the request key and signed by `admin`. `code` is what the member read out
/// ([`recovery_request_code`]; dashes, case and look-alikes don't matter); a mismatch is refused
/// (`Crypto`, `recovery.code_mismatch`), since anyone holding the member's account can make a
/// request and a breached service can swap the request's key.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn admin_recovery_approve(
    key: OrgRecoveryKey,
    admin: &UserKeyset,
    enrollment: RecoveryEnrollment,
    request: RecoveryRequestPublic,
    code: &str,
) -> Result<RecoveryApproval> {
    let expected = recovery_request_code(request.clone())?;
    if super::contacts::normalize_fingerprint(code)
        != super::contacts::normalize_fingerprint(&expected)
    {
        return Err(PassError::Crypto(tr!("recovery.code_mismatch")));
    }
    if enrollment.org != key.org || request.org != key.org {
        return Err(PassError::InvalidInput(tr!("recovery.admin_other_org")));
    }
    if enrollment.key_id != key.key_id {
        return Err(PassError::InvalidInput(tr!("recovery.admin_stale")));
    }
    if request.account != enrollment.account || request.vault_id != enrollment.vault_id {
        return Err(PassError::InvalidInput(tr!("recovery.admin_mismatch")));
    }
    let request_pub = key_bytes(&request.enc_pub)?;
    if !valid_enc_pub(&request_pub) {
        return Err(PassError::InvalidInput(tr!("share.bad_keys")));
    }
    let request_kem = request_kem_pub(&request)?;
    let sk = open_recovery_secret(&key, admin)?;
    let info = enrollment_info(&enrollment, key.v)?;
    let enc = b64_decode(&enrollment.enc).map_err(|_| invalid())?;
    let ct = b64_decode(&enrollment.ct).map_err(|_| invalid())?;
    let plain = if key.v == ORG_RECOVERY_V2 {
        let seed: &[u8; XWING_SEED_LEN] = &sk;
        xwing::open(seed, &info, b"", &enc, &ct)
    } else {
        hpke_open(&sk, &info, &enc, &ct)
    }
    .ok_or_else(invalid)?;
    let vk: [u8; KEY_LEN] = plain.as_slice().try_into().map_err(|_| invalid())?;
    let vk = Key::from_array(vk);
    let check = key_check(
        &vk,
        &enrollment.org,
        &enrollment.account,
        &enrollment.vault_id,
    );
    if !crate::crypto::ct_eq(check.as_bytes(), enrollment.key_check.as_bytes()) {
        return Err(invalid());
    }
    let mut a = RecoveryApproval {
        org: key.org.clone(),
        key_id: key.key_id.clone(),
        request_id: request.request_id.clone(),
        account: request.account.clone(),
        vault_id: request.vault_id.clone(),
        request_enc_pub: request.enc_pub.clone(),
        approved_by: admin.account().to_string(),
        approved_at: now_ms(),
        key_check: check,
        enc: String::new(),
        ct: String::new(),
        sig: String::new(),
        v: if request_kem.is_some() {
            ORG_RECOVERY_V2
        } else {
            ORG_RECOVERY_V1
        },
    };
    let (enc, ct) = match &request_kem {
        Some(kem_pub) => xwing::seal(kem_pub, &grant_info(&a)?, b"", vk.as_slice())
            .ok_or_else(|| PassError::Crypto(tr!("crypto.encryption_failed")))?,
        None => hpke_seal(&request_pub, &grant_info(&a)?, vk.as_slice())?,
    };
    a.enc = b64_encode(&enc);
    a.ct = b64_encode(&ct);
    a.sig = admin.sign(&approval_message(&a)?);
    Ok(a)
}

/// The member's side: checks `approval` against the approving admin's keys and opens the vault
/// key with the request's one-time `secret`.
pub(crate) fn open_approval(
    approval: &RecoveryApproval,
    secret: &str,
    approver: &PublicKeys,
) -> Result<Key> {
    approver.verify()?;
    if approver.account != approval.approved_by
        || !verify_signature(
            &key_bytes(&approver.sig_pub)?,
            &approval_message(approval)?,
            &approval.sig,
        )
    {
        return Err(invalid());
    }
    // The X25519 key, then (a 0.2 request) the X-Wing seed.
    let secret = Zeroizing::new(b64_decode(secret).unwrap_or_default());
    let wrong = || PassError::InvalidInput(tr!("recovery.admin_wrong_request"));
    if secret.len() != KEY_BYTES && secret.len() != KEY_BYTES + XWING_SEED_LEN {
        return Err(wrong());
    }
    let x25519: &[u8; KEY_BYTES] = secret[..KEY_BYTES].try_into().map_err(|_| wrong())?;
    let public = hpke_public_of(x25519).ok_or_else(invalid)?;
    if b64_encode(&public) != approval.request_enc_pub {
        return Err(wrong());
    }
    let info = grant_info(approval)?;
    let enc = b64_decode(&approval.enc).map_err(|_| invalid())?;
    let ct = b64_decode(&approval.ct).map_err(|_| invalid())?;
    let plain = match approval.v {
        ORG_RECOVERY_V2 => {
            let seed: &[u8; XWING_SEED_LEN] = secret
                .get(KEY_BYTES..)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(wrong)?;
            xwing::open(seed, &info, b"", &enc, &ct)
        }
        _ => hpke_open(x25519, &info, &enc, &ct),
    }
    .ok_or_else(invalid)?;
    let vk: [u8; KEY_LEN] = plain.as_slice().try_into().map_err(|_| invalid())?;
    let vk = Key::from_array(vk);
    let check = key_check(&vk, &approval.org, &approval.account, &approval.vault_id);
    if !crate::crypto::ct_eq(check.as_bytes(), approval.key_check.as_bytes()) {
        return Err(invalid());
    }
    Ok(vk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test_home_pinning;

    fn code_of(request: &RecoveryRequestPublic) -> String {
        recovery_request_code(request.clone()).unwrap()
    }

    struct Org {
        alice: UserKeyset,
        bob: UserKeyset,
        key: OrgRecoveryKey,
    }

    fn org() -> Org {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let home = test_home_pinning(&[bob.public_keys()]);
        let key = org_recovery_create(
            &alice,
            "org_acme",
            OrgKind::Team,
            vec![bob.public_keys()],
            &home,
        )
        .unwrap();
        Org { alice, bob, key }
    }

    #[test]
    fn a_family_can_set_up_admin_recovery_too() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let home = test_home_pinning(&[]);
        assert!(org_recovery_create(&alice, "org_home", OrgKind::Family, vec![], &home).is_ok());
        let o = org();
        let vk = crate::crypto::random_key();
        assert!(enroll(
            &vk,
            "v",
            "acc_mia",
            &o.key,
            &o.alice.public_keys(),
            OrgKind::Family
        )
        .is_ok());
    }

    #[test]
    fn an_enrolled_member_is_recovered_by_any_admin_and_the_use_is_signed() {
        let o = org();
        assert_eq!(o.key.wraps.len(), 2);
        org_recovery_verify(o.key.clone(), o.alice.public_keys()).unwrap();
        // The member checks the key against the admin who made it, not anyone else.
        assert!(org_recovery_verify(o.key.clone(), o.bob.public_keys()).is_err());
        let vk = crate::crypto::random_key();
        let e = enroll(
            &vk,
            "vault-mia",
            "acc_mia",
            &o.key,
            &o.alice.public_keys(),
            OrgKind::Team,
        )
        .unwrap();
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        assert!(!format!("{req:?}").contains(&req.secret));
        // Bob (another admin) approves.
        let a = admin_recovery_approve(
            o.key.clone(),
            &o.bob,
            e.clone(),
            req.request.clone(),
            &code_of(&req.request),
        )
        .unwrap();
        assert_eq!(a.approved_by, "acc_bob");
        let opened = open_approval(&a, &req.secret, &o.bob.public_keys()).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
        // Signed by Bob: it doesn't check as Alice's, and nothing in it can be changed.
        assert!(open_approval(&a, &req.secret, &o.alice.public_keys()).is_err());
        let mut later = a.clone();
        later.approved_at += 1;
        assert!(open_approval(&later, &req.secret, &o.bob.public_keys()).is_err());
        // Another request's key can't open it.
        let other = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        assert!(open_approval(&a, &other.secret, &o.bob.public_keys()).is_err());
    }

    #[test]
    fn approvals_check_who_asks_and_who_approves() {
        let o = org();
        let vk = crate::crypto::random_key();
        let e = enroll(
            &vk,
            "vault-mia",
            "acc_mia",
            &o.key,
            &o.alice.public_keys(),
            OrgKind::Team,
        )
        .unwrap();
        // A request for someone else's vault, or by someone else, is refused.
        let eve = admin_recovery_request("org_acme", "acc_eve", "vault-mia").unwrap();
        assert!(admin_recovery_approve(
            o.key.clone(),
            &o.alice,
            e.clone(),
            eve.request.clone(),
            &code_of(&eve.request)
        )
        .is_err());
        let other_vault = admin_recovery_request("org_acme", "acc_mia", "vault-x").unwrap();
        assert!(admin_recovery_approve(
            o.key.clone(),
            &o.alice,
            e.clone(),
            other_vault.request.clone(),
            &code_of(&other_vault.request)
        )
        .is_err());
        // Someone who isn't an admin has no wrap.
        let mallory = UserKeyset::generate("acc_mallory").unwrap();
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        assert!(admin_recovery_approve(
            o.key.clone(),
            &mallory,
            e.clone(),
            req.request.clone(),
            &code_of(&req.request)
        )
        .is_err());
        // An enrollment for an older key is stale.
        let home = test_home_pinning(&[]);
        let newer =
            org_recovery_create(&o.alice, "org_acme", OrgKind::Team, vec![], &home).unwrap();
        assert!(admin_recovery_approve(
            newer.clone(),
            &o.alice,
            e.clone(),
            req.request.clone(),
            &code_of(&req.request)
        )
        .is_err());
        // A new admin added with rewrap can approve.
        let carol = UserKeyset::generate("acc_carol").unwrap();
        // Only to admins whose keys the rewrapping admin verified.
        assert!(
            org_recovery_rewrap(o.key.clone(), &o.bob, vec![carol.public_keys()], &home).is_err()
        );
        let bobs_home = test_home_pinning(&[carol.public_keys()]);
        let wider =
            org_recovery_rewrap(o.key.clone(), &o.bob, vec![carol.public_keys()], &bobs_home)
                .unwrap();
        assert_eq!(wider.wraps.len(), 3);
        assert_eq!(wider.sig, o.key.sig);
        assert!(admin_recovery_approve(
            wider,
            &carol,
            e,
            req.request.clone(),
            &code_of(&req.request)
        )
        .is_ok());
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use crate::vault::test_home_pinning;

    /// A breached service publishes a recovery key under an admin keyset it made: the member's
    /// app never pinned that keyset, so nothing is wrapped to it.
    #[test]
    fn a_planted_recovery_key_is_never_enrolled() {
        let real_admin = UserKeyset::generate("acc_alice").unwrap();
        let fake_admin = UserKeyset::generate("acc_alice").unwrap();
        let mia_home = test_home_pinning(&[real_admin.public_keys()]);
        let planted = org_recovery_create(
            &fake_admin,
            "org_acme",
            OrgKind::Team,
            vec![],
            &test_home_pinning(&[]),
        )
        .unwrap();
        // Self-consistent, so the signature check alone would pass.
        org_recovery_verify(planted.clone(), fake_admin.public_keys()).unwrap();
        let err = mia_home
            .admin_recovery_enroll(planted, fake_admin.public_keys(), "acc_mia", OrgKind::Team)
            .unwrap_err();
        assert!(format!("{err:?}").contains("acc_alice"), "{err:?}");
        let ak = crate::AccountKey::generate("acc_mia".into()).unwrap();
        let real = org_recovery_create(
            &real_admin,
            "org_acme",
            OrgKind::Team,
            vec![],
            &test_home_pinning(&[]),
        )
        .unwrap();
        assert!(ak
            .admin_recovery_enroll(
                real.clone(),
                fake_admin.public_keys(),
                OrgKind::Team,
                &mia_home
            )
            .is_err());
        // The admin Mia compared with: enrolled.
        assert!(ak
            .admin_recovery_enroll(real, real_admin.public_keys(), OrgKind::Team, &mia_home)
            .is_ok());
    }

    #[test]
    fn a_recovery_key_is_wrapped_only_to_verified_admins() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let mallory = UserKeyset::generate("acc_mallory").unwrap();
        assert!(org_recovery_create(
            &alice,
            "org_acme",
            OrgKind::Team,
            vec![mallory.public_keys()],
            &test_home_pinning(&[]),
        )
        .is_err());
    }
}

#[cfg(test)]
mod code_tests {
    use super::*;
    use crate::vault::test_home_pinning;

    fn setup() -> (
        UserKeyset,
        OrgRecoveryKey,
        RecoveryEnrollment,
        RecoveryRequest,
    ) {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let home = test_home_pinning(&[]);
        let key = org_recovery_create(&alice, "org_acme", OrgKind::Team, vec![], &home).unwrap();
        let vk = crate::crypto::random_key();
        let e = enroll(
            &vk,
            "vault-mia",
            "acc_mia",
            &key,
            &alice.public_keys(),
            OrgKind::Team,
        )
        .unwrap();
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        (alice, key, e, req)
    }

    #[test]
    fn the_code_is_four_groups_and_names_the_request_key() {
        let (_, _, _, req) = setup();
        let code = recovery_request_code(req.request.clone()).unwrap();
        assert_eq!(code.len(), 19);
        assert_eq!(code.matches('-').count(), 3);
        assert_eq!(code, recovery_request_code(req.request.clone()).unwrap());
        let mut other = req.request.clone();
        other.enc_pub = admin_recovery_request("org_acme", "acc_mia", "vault-mia")
            .unwrap()
            .request
            .enc_pub;
        assert_ne!(code, recovery_request_code(other).unwrap());
    }

    /// The service swaps the request's one-time key for its own: the admin's app shows another
    /// code than the member's phone, and the code the member reads out is refused.
    #[test]
    fn a_swapped_request_key_is_never_approved() {
        let (alice, key, e, req) = setup();
        let members_code = recovery_request_code(req.request.clone()).unwrap();
        let planted = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        let mut swapped = req.request.clone();
        swapped.enc_pub = planted.request.enc_pub.clone();
        assert_ne!(
            recovery_request_code(swapped.clone()).unwrap(),
            members_code
        );
        let err = admin_recovery_approve(key.clone(), &alice, e.clone(), swapped, &members_code)
            .unwrap_err();
        assert!(
            crate::core_message_is(format!("{err}"), "recovery.code_mismatch".into())
                || format!("{err:?}").contains(&crate::i18n::text("recovery.code_mismatch", &[])),
            "{err:?}"
        );
        // No code, a wrong one, or a slip: refused too.
        for wrong in ["", "AAAA-AAAA-AAAA-AAAA"] {
            assert!(admin_recovery_approve(
                key.clone(),
                &alice,
                e.clone(),
                req.request.clone(),
                wrong
            )
            .is_err());
        }
        // The member's code, typed in lower case without dashes: approved, and it opens.
        let typed = members_code.to_lowercase().replace('-', "");
        let approval = admin_recovery_approve(key, &alice, e, req.request.clone(), &typed).unwrap();
        assert!(open_approval(&approval, &req.secret, &alice.public_keys()).is_ok());
    }
}

#[cfg(test)]
mod quantum_tests {
    use super::*;
    use crate::vault::test_home_pinning;

    fn code_of(request: &RecoveryRequestPublic) -> String {
        recovery_request_code(request.clone()).unwrap()
    }

    /// Alice and Bob, admins; `old` says whether Bob is still on Passyble 0.1 (no X-Wing key).
    fn admins(old: bool) -> (UserKeyset, UserKeyset) {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        (alice, if old { bob.without_kem_seeds() } else { bob })
    }

    fn create(alice: &UserKeyset, bob: &UserKeyset) -> OrgRecoveryKey {
        let home = test_home_pinning(&[bob.public_keys()]);
        org_recovery_create(alice, "org_acme", OrgKind::Team, vec![bob.public_keys()], &home).unwrap()
    }

    #[test]
    fn the_key_is_quantum_resistant_only_once_every_admin_updated() {
        // Bob is on 0.1: the classic key stays, without "v" in its JSON (as 0.1 reads it).
        let (alice, old_bob) = admins(true);
        let classic = create(&alice, &old_bob);
        assert_eq!(classic.v, ORG_RECOVERY_V1);
        assert!(!org_recovery_quantum_resistant(classic.clone()));
        assert!(!serde_json::to_string(&classic).unwrap().contains("\"v\""));
        assert_eq!(b64_decode(&classic.recovery_pub).unwrap().len(), KEY_BYTES);
        assert!(!org_recovery_upgrade_ready(
            classic.clone(),
            vec![alice.public_keys(), old_bob.public_keys()]
        ));
        assert!(!org_recovery_upgrade_ready(classic.clone(), vec![]));
        // Bob updates (same identity keys, a new X-Wing seed): ready, and the new key is X-Wing.
        let mut bob = old_bob.clone();
        bob.add_kem_seed();
        assert!(org_recovery_upgrade_ready(
            classic.clone(),
            vec![alice.public_keys(), bob.public_keys()]
        ));
        let key = create(&alice, &bob);
        assert_eq!(key.v, ORG_RECOVERY_V2);
        assert!(org_recovery_quantum_resistant(key.clone()));
        assert_ne!(key.key_id, classic.key_id);
        assert_eq!(b64_decode(&key.recovery_pub).unwrap().len(), XWING_PK_LEN);
        for w in &key.wraps {
            assert_eq!(b64_decode(&w.enc).unwrap().len(), xwing::XWING_CT_LEN);
            assert_eq!(b64_decode(&w.ct).unwrap().len(), KEY_BYTES + 16);
        }
        assert!(!org_recovery_upgrade_ready(key.clone(), vec![alice.public_keys(), bob.public_keys()]));
        org_recovery_verify(key.clone(), alice.public_keys()).unwrap();
        let json = serde_json::to_string(&key).unwrap();
        assert!(json.contains("\"v\":2"));
        assert_eq!(serde_json::from_str::<OrgRecoveryKey>(&json).unwrap(), key);
        // Passed off as a classic key, it doesn't verify.
        let mut as_v1 = key.clone();
        as_v1.v = ORG_RECOVERY_V1;
        assert!(org_recovery_verify(as_v1, alice.public_keys()).is_err());
        // Bob's 0.1 copy of his keyset (X25519 only) can't open his wrap; his updated one can.
        assert!(open_recovery_secret(&key, &old_bob).is_err());
        assert!(open_recovery_secret(&key, &bob).is_ok());
        // A new admin still on 0.1 can't be added to it until they update.
        let carol = UserKeyset::generate("acc_carol").unwrap();
        let old_carol = carol.without_kem_seeds();
        let home = test_home_pinning(&[carol.public_keys()]);
        let err = org_recovery_rewrap(key.clone(), &alice, vec![old_carol.public_keys()], &home)
            .unwrap_err();
        assert!(format!("{err:?}").contains("acc_carol"), "{err:?}");
        let wider = org_recovery_rewrap(key, &alice, vec![carol.public_keys()], &home).unwrap();
        assert_eq!(wider.wraps.len(), 3);
        assert!(open_recovery_secret(&wider, &carol).is_ok());
    }

    #[test]
    fn members_enroll_again_and_old_enrollments_stop_working_with_the_new_key() {
        let (alice, old_bob) = admins(true);
        let classic = create(&alice, &old_bob);
        let vk = crate::crypto::random_key();
        let old = enroll(&vk, "vault-mia", "acc_mia", &classic, &alice.public_keys(), OrgKind::Team).unwrap();
        assert_eq!(b64_decode(&old.enc).unwrap().len(), KEY_BYTES);
        let mut bob = old_bob;
        bob.add_kem_seed();
        let key = create(&alice, &bob);
        // Until Mia's app enrolls again, the old enrollment still works with the old key (the
        // service keeps it during the move), never with the new one.
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        let stale = admin_recovery_approve(key.clone(), &bob, old.clone(), req.request.clone(), &code_of(&req.request));
        assert!(stale.is_err());
        let a = admin_recovery_approve(classic.clone(), &bob, old.clone(), req.request.clone(), &code_of(&req.request)).unwrap();
        assert_eq!(open_approval(&a, &req.secret, &bob.public_keys()).unwrap().as_slice(), vk.as_slice());
        // Mia enrolls again: X-Wing all the way.
        let new = enroll(&vk, "vault-mia", "acc_mia", &key, &alice.public_keys(), OrgKind::Team).unwrap();
        assert_eq!(new.key_id, key.key_id);
        assert_eq!(b64_decode(&new.enc).unwrap().len(), xwing::XWING_CT_LEN);
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        let a = admin_recovery_approve(key.clone(), &bob, new.clone(), req.request.clone(), &code_of(&req.request)).unwrap();
        assert_eq!(a.v, ORG_RECOVERY_V2);
        assert!(recovery_approval_quantum_resistant(a.clone()));
        assert_eq!(open_approval(&a, &req.secret, &bob.public_keys()).unwrap().as_slice(), vk.as_slice());
        // Once the old key is retired the admins' apps no longer have it: the old enrollment
        // opens with nothing they hold.
        assert!(admin_recovery_approve(key, &alice, old, req.request.clone(), &code_of(&req.request)).is_err());
    }

    #[test]
    fn requests_carry_an_x_wing_key_the_code_covers() {
        let (alice, bob) = admins(false);
        let key = create(&alice, &bob);
        let vk = crate::crypto::random_key();
        let e = enroll(&vk, "vault-mia", "acc_mia", &key, &alice.public_keys(), OrgKind::Team).unwrap();
        let req = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        let kem = b64_decode(req.request.kem_pub.as_ref().unwrap()).unwrap();
        assert_eq!(kem.len(), XWING_PK_LEN);
        assert_eq!(req.request.request_id, kem_request_id(&kem));
        assert_eq!(req.request.request_id.len(), 43);
        assert_eq!(b64_decode(&req.secret).unwrap().len(), KEY_BYTES + XWING_SEED_LEN);
        // The service swaps the X-Wing key for its own: the request id no longer matches, so the
        // admin's app refuses; changing the id too changes the code the member reads out.
        let planted = admin_recovery_request("org_acme", "acc_mia", "vault-mia").unwrap();
        let mut swapped = req.request.clone();
        swapped.kem_pub = planted.request.kem_pub.clone();
        assert!(admin_recovery_approve(key.clone(), &bob, e.clone(), swapped, &code_of(&req.request)).is_err());
        let mut swapped_id = req.request.clone();
        swapped_id.kem_pub = planted.request.kem_pub.clone();
        swapped_id.request_id = planted.request.request_id.clone();
        assert!(admin_recovery_approve(key.clone(), &bob, e.clone(), swapped_id, &code_of(&req.request)).is_err());
        // An admin still on 0.1 ignores kem_pub (it isn't in their struct) and seals classic: the
        // same code, and the member's app opens it (and says it wasn't quantum-resistant).
        let mut as_old_admin_sees = req.request.clone();
        as_old_admin_sees.kem_pub = None;
        assert_eq!(code_of(&as_old_admin_sees), code_of(&req.request));
        let classic = admin_recovery_approve(key.clone(), &bob, e.clone(), as_old_admin_sees, &code_of(&req.request)).unwrap();
        assert_eq!(classic.v, ORG_RECOVERY_V1);
        assert!(!serde_json::to_string(&classic).unwrap().contains("\"v\""));
        assert!(!recovery_approval_quantum_resistant(classic.clone()));
        assert_eq!(open_approval(&classic, &req.secret, &bob.public_keys()).unwrap().as_slice(), vk.as_slice());
        // A quantum-resistant approval can't be passed off as classic, and needs the seed.
        let a = admin_recovery_approve(key, &bob, e, req.request.clone(), &code_of(&req.request)).unwrap();
        let mut as_v1 = a.clone();
        as_v1.v = ORG_RECOVERY_V1;
        assert!(open_approval(&as_v1, &req.secret, &bob.public_keys()).is_err());
        let x25519_only = b64_encode(&b64_decode(&req.secret).unwrap()[..KEY_BYTES]);
        assert!(open_approval(&a, &x25519_only, &bob.public_keys()).is_err());
    }

    /// What Passyble 0.1.4 sends: a classic key, a request without kem_pub (a UUID id and a
    /// 32-byte secret) and a classic approval. All of it still works.
    #[test]
    fn a_classic_setup_from_0_1_4_still_works() {
        let (old_alice, old_bob) = (
            UserKeyset::generate("acc_alice").unwrap().without_kem_seeds(),
            UserKeyset::generate("acc_bob").unwrap().without_kem_seeds(),
        );
        let key = create(&old_alice, &old_bob);
        assert_eq!(key.v, ORG_RECOVERY_V1);
        // The JSON 0.1.4 stored at the service, read back.
        let key: OrgRecoveryKey = serde_json::from_str(&serde_json::to_string(&key).unwrap()).unwrap();
        let vk = crate::crypto::random_key();
        let e = enroll(&vk, "vault-mia", "acc_mia", &key, &old_alice.public_keys(), OrgKind::Team).unwrap();
        let (sk, public) = hpke_keypair();
        let request = RecoveryRequestPublic {
            request_id: uuid::Uuid::new_v4().to_string(),
            org: "org_acme".into(),
            account: "acc_mia".into(),
            vault_id: "vault-mia".into(),
            enc_pub: b64_encode(&public),
            created_at: 1,
            kem_pub: None,
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(!json.contains("kem_pub"));
        let a = admin_recovery_approve(key, &old_bob, e, request.clone(), &code_of(&request)).unwrap();
        assert_eq!(a.v, ORG_RECOVERY_V1);
        let opened = open_approval(&a, &b64_encode(sk.as_slice()), &old_bob.public_keys()).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
    }
}
