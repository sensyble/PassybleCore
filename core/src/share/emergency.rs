//! Emergency access: the owner of a personal vault names a trusted contact, who can open the vault
//! after a waiting period during which the owner can refuse. The vault key is sealed with HPKE to
//! the contact, then with a key from a release secret the account service holds until the wait
//! ends, so neither can open it alone. The wait is the service's promise, not the crypto's.
//!
//! Version 2 grants (Passyble 0.2) seal the vault key with X-Wing (ML-KEM-768 + X25519) instead of
//! X25519 when the contact published a quantum-resistant key (`kem_pub`); the outer layer is the
//! same. A grant never goes back to version 1 for a contact whose X-Wing key was seen
//! ([`seal_grant`]'s `kem_seen`), and the service refuses a version 1 grant over a version 2 one.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::keys::{
    hpke_open, hpke_seal, hybrid_open, hybrid_seal, key_bytes, valid_id, HybridWrap, PublicKeys,
    UserKeyset, WrapSuite, KEY_BYTES,
};
use super::xwing::XWING_CT_LEN;
use crate::crypto::{self, Key, KEY_LEN, NONCE_LEN};
use crate::encoding::{b64_decode, b64_encode};
use crate::i18n::tr;
use crate::{PassError, Result};

/// The longest waiting period an owner can choose: 90 days.
pub const EMERGENCY_MAX_WAIT_HOURS: u32 = 90 * 24;

/// [`EmergencyGrant::v`] of a classic grant (X25519, Passyble 0.1).
pub const EMERGENCY_GRANT_V1: u32 = 1;
/// [`EmergencyGrant::v`] of a quantum-resistant grant (X-Wing).
pub const EMERGENCY_GRANT_V2: u32 = 2;

fn v1() -> u32 {
    EMERGENCY_GRANT_V1
}

fn is_v1(v: &u32) -> bool {
    *v == EMERGENCY_GRANT_V1
}

/// What the contact gets once the grant is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum EmergencyAccess {
    /// See and copy everything, change nothing. Enforced by the apps and the server (which
    /// refuses the contact's uploads), not by the crypto: the contact's device holds the vault key.
    View,
    /// Everything the owner can do, including setting a new master password (a takeover).
    Full,
}

impl EmergencyAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            EmergencyAccess::View => "view",
            EmergencyAccess::Full => "full",
        }
    }
}

/// One grant as the account service stores it. Nothing in it is secret on its own: the blob
/// opens only with the contact's private key and the release secret together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EmergencyGrant {
    /// A new UUID for each grant.
    pub grant_id: String,
    pub vault_id: String,
    /// The owner's account id.
    pub owner: String,
    /// The contact's account id.
    pub contact: String,
    /// Fingerprint of the contact's keys the owner confirmed.
    pub contact_fingerprint: String,
    pub access: EmergencyAccess,
    /// How long the service waits after the contact asks, for the owner to refuse (1 hour to
    /// [`EMERGENCY_MAX_WAIT_HOURS`]).
    pub wait_hours: u32,
    pub created_at: i64,
    /// HMAC-SHA256 of the grant with the vault key: tells the owner's app whether the grant
    /// still holds the current key ([`crate::Vault::emergency_grant_current`]), and nobody else
    /// anything.
    pub key_check: String,
    /// The sealed vault key, base64 (opaque for the service).
    pub blob: String,
    /// The format: [`EMERGENCY_GRANT_V1`] (X25519, left out of the JSON, as Passyble 0.1 writes
    /// it) or [`EMERGENCY_GRANT_V2`] (X-Wing, quantum-resistant).
    #[serde(default = "v1", skip_serializing_if = "is_v1")]
    #[cfg_attr(feature = "uniffi", uniffi(default = 1))]
    pub v: u32,
}

impl EmergencyGrant {
    /// Whether the vault key in it is sealed with X-Wing (quantum-resistant).
    pub fn is_quantum_resistant(&self) -> bool {
        self.v == EMERGENCY_GRANT_V2
    }
}

/// [`EmergencyGrant::is_quantum_resistant`] for the bindings.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn emergency_grant_quantum_resistant(grant: EmergencyGrant) -> bool {
    grant.is_quantum_resistant()
}

/// Whether `grant` should be made again as a quantum-resistant grant: it is classic and the
/// contact's keys `contact` now carry a signed X-Wing key. The owner's app then grants again
/// (the service replaces the classic grant and its release secret).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn emergency_grant_needs_upgrade(grant: EmergencyGrant, contact: PublicKeys) -> bool {
    !grant.is_quantum_resistant() && contact.account == grant.contact && contact.has_kem()
}

/// A new grant and its release secret, from [`crate::Vault::emergency_grant`]. Both go to the
/// account service; the secret is the part it must keep to itself until the release.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EmergencyGrantCreated {
    pub grant: EmergencyGrant,
    /// The release secret, base64 (32 random bytes). Never shown and not kept on the owner's
    /// device.
    pub release_secret: String,
}

/// Never the release secret in debug output.
impl std::fmt::Debug for EmergencyGrantCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencyGrantCreated")
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

/// What the HPKE seal holds.
#[derive(Serialize, Deserialize)]
struct Payload {
    v: u32,
    grant_id: String,
    vault_id: String,
    owner: String,
    contact: String,
    access: EmergencyAccess,
    /// The vault key, base64.
    vk: String,
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.vk.zeroize();
    }
}

fn damaged() -> PassError {
    PassError::Crypto(tr!("emergency.damaged"))
}

fn internal() -> PassError {
    PassError::Crypto(tr!("error.internal"))
}

/// `HMAC-SHA256(vk, "pass/emergency-key/v1:" + JSON[grant_id, vault_id])`, base64.
pub(crate) fn key_check(vk: &Key, grant_id: &str, vault_id: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(vk.as_slice()).expect("any key length");
    mac.update(b"pass/emergency-key/v1:");
    mac.update(&serde_json::to_vec(&(grant_id, vault_id)).expect("strings"));
    b64_encode(&mac.finalize().into_bytes())
}

/// HPKE `info` of the inner seal: `"pass/emergency-vk/v1:"` (`v2:` for X-Wing) `+ JSON[grant_id,
/// vault_id, owner, contact]`.
fn vk_info(g: &EmergencyGrant) -> Vec<u8> {
    let mut info = if g.v == EMERGENCY_GRANT_V2 {
        b"pass/emergency-vk/v2:".to_vec()
    } else {
        b"pass/emergency-vk/v1:".to_vec()
    };
    info.extend(
        serde_json::to_vec(&(&g.grant_id, &g.vault_id, &g.owner, &g.contact)).expect("strings"),
    );
    info
}

/// AAD of the outer seal: every field of the grant but the blob, so the service can't change
/// what the owner chose without the contact noticing. The prefix names the version
/// (`"pass/emergency/v1:"` or `v2:`), so a version 2 grant passed off as version 1 doesn't open.
fn blob_aad(g: &EmergencyGrant) -> Result<Vec<u8>> {
    let mut aad = match g.v {
        EMERGENCY_GRANT_V1 => b"pass/emergency/v1:".to_vec(),
        EMERGENCY_GRANT_V2 => b"pass/emergency/v2:".to_vec(),
        _ => return Err(damaged()),
    };
    aad.extend(
        serde_json::to_vec(&(
            &g.grant_id,
            &g.vault_id,
            &g.owner,
            &g.contact,
            &g.contact_fingerprint,
            g.access,
            g.wait_hours,
            g.created_at,
            &g.key_check,
        ))
        .map_err(|_| internal())?,
    );
    Ok(aad)
}

/// The outer key: HKDF-SHA256 of the release secret, salt `"pass/emergency-release/v1"`, info
/// the grant id.
fn release_key(secret: &[u8; KEY_LEN], grant_id: &str) -> Key {
    let mut okm = Key::zeroed();
    Hkdf::<Sha256>::new(Some(b"pass/emergency-release/v1"), secret)
        .expand(grant_id.as_bytes(), &mut okm[..])
        .expect("32 bytes is a valid length");
    okm
}

/// Seals `vk` (the vault `vault_id` of `owner`) for `contact`, with a fresh release secret: a
/// version 2 grant (X-Wing) when the contact's keys carry a signed X-Wing key, else version 1.
/// `kem_seen`: the owner's app saw an X-Wing key for this contact before (a version 2 grant, or
/// published keys with one); then keys without one are refused (`Crypto`,
/// `emergency.kem_downgrade`) instead of making a classic grant, since a breached service could
/// strip the key to get a grant a quantum computer opens.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_grant(
    vk: &Key,
    vault_id: &str,
    owner: &str,
    contact: &PublicKeys,
    access: EmergencyAccess,
    wait_hours: u32,
    now: i64,
    kem_seen: bool,
) -> Result<EmergencyGrantCreated> {
    if !valid_id(owner) {
        return Err(PassError::InvalidInput(tr!("share.bad_account")));
    }
    contact.verify()?;
    if contact.account == owner {
        return Err(PassError::InvalidInput(tr!("emergency.not_yourself")));
    }
    if !(1..=EMERGENCY_MAX_WAIT_HOURS).contains(&wait_hours) {
        return Err(PassError::InvalidInput(tr!(
            "emergency.bad_wait",
            days = EMERGENCY_MAX_WAIT_HOURS / 24
        )));
    }
    let quantum = contact.has_kem();
    if kem_seen && !quantum {
        return Err(PassError::Crypto(tr!(
            "emergency.kem_downgrade",
            account = contact.account.as_str()
        )));
    }
    let v = if quantum {
        EMERGENCY_GRANT_V2
    } else {
        EMERGENCY_GRANT_V1
    };
    let grant_id = uuid::Uuid::new_v4().to_string();
    let mut grant = EmergencyGrant {
        key_check: key_check(vk, &grant_id, vault_id),
        grant_id,
        vault_id: vault_id.to_string(),
        owner: owner.to_string(),
        contact: contact.account.clone(),
        contact_fingerprint: contact.fingerprint(),
        access,
        wait_hours,
        created_at: now,
        blob: String::new(),
        v,
    };
    let payload = Payload {
        v,
        grant_id: grant.grant_id.clone(),
        vault_id: grant.vault_id.clone(),
        owner: grant.owner.clone(),
        contact: grant.contact.clone(),
        access,
        vk: b64_encode(vk.as_slice()),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| internal())?);
    let mut inner = Zeroizing::new(Vec::new());
    if quantum {
        // X-Wing: the 1120-byte encapsulation, then the ciphertext.
        let wrap = hybrid_seal(contact, &vk_info(&grant), b"", &plain)?;
        if wrap.suite != WrapSuite::Xwing {
            return Err(internal());
        }
        inner.extend(b64_decode(&wrap.enc).map_err(|_| internal())?);
        inner.extend(b64_decode(&wrap.ct).map_err(|_| internal())?);
    } else {
        let (encapped, ct) = hpke_seal(&key_bytes(&contact.enc_pub)?, &vk_info(&grant), &plain)?;
        inner.extend(encapped);
        inner.extend_from_slice(&ct);
    }
    let secret = Zeroizing::new(crypto::random_bytes::<KEY_LEN>());
    let outer = release_key(&secret, &grant.grant_id);
    let (nonce, sealed) = crypto::seal(&outer, &inner, &blob_aad(&grant)?)?;
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&sealed);
    grant.blob = b64_encode(&blob);
    Ok(EmergencyGrantCreated {
        grant,
        release_secret: b64_encode(secret.as_slice()),
    })
}

/// Opens a released grant with the contact's keyset: the vault key and the access.
pub(crate) fn open_grant(
    grant: &EmergencyGrant,
    release_secret: &str,
    contact: &UserKeyset,
) -> Result<(Key, EmergencyAccess)> {
    if grant.contact != contact.account() {
        return Err(PassError::InvalidInput(tr!("emergency.not_for_you")));
    }
    let secret = Zeroizing::new(b64_decode(release_secret).unwrap_or_default());
    let secret: &[u8; KEY_LEN] = secret
        .as_slice()
        .try_into()
        .map_err(|_| PassError::Crypto(tr!("emergency.locked")))?;
    let blob = b64_decode(&grant.blob).map_err(|_| damaged())?;
    if blob.len() < NONCE_LEN + KEY_BYTES {
        return Err(damaged());
    }
    let outer = release_key(secret, &grant.grant_id);
    let inner = crypto::open(
        &outer,
        &blob[..NONCE_LEN],
        &blob[NONCE_LEN..],
        &blob_aad(grant)?,
    )
    .ok_or_else(|| PassError::Crypto(tr!("emergency.locked")))?;
    let plain = if grant.v == EMERGENCY_GRANT_V2 {
        if inner.len() < XWING_CT_LEN {
            return Err(damaged());
        }
        let wrap = HybridWrap {
            v: 1,
            suite: WrapSuite::Xwing,
            enc: b64_encode(&inner[..XWING_CT_LEN]),
            ct: b64_encode(&inner[XWING_CT_LEN..]),
        };
        hybrid_open(contact, &wrap, &vk_info(grant), b"").ok_or_else(damaged)?
    } else {
        if inner.len() < KEY_BYTES {
            return Err(damaged());
        }
        hpke_open(
            contact.enc_secret(),
            &vk_info(grant),
            &inner[..KEY_BYTES],
            &inner[KEY_BYTES..],
        )
        .ok_or_else(damaged)?
    };
    let payload: Payload = serde_json::from_slice(&plain).map_err(|_| damaged())?;
    if payload.v != grant.v
        || payload.grant_id != grant.grant_id
        || payload.vault_id != grant.vault_id
        || payload.owner != grant.owner
        || payload.contact != grant.contact
        || payload.access != grant.access
    {
        return Err(damaged());
    }
    let vk = Zeroizing::new(b64_decode(&payload.vk).map_err(|_| damaged())?);
    let vk: [u8; KEY_LEN] = vk.as_slice().try_into().map_err(|_| damaged())?;
    let vk = Key::from_array(vk);
    if !crypto::ct_eq(
        key_check(&vk, &grant.grant_id, &grant.vault_id).as_bytes(),
        grant.key_check.as_bytes(),
    ) {
        return Err(damaged());
    }
    Ok((vk, payload.access))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(access: EmergencyAccess) -> (Key, UserKeyset, EmergencyGrantCreated) {
        let vk = crypto::random_key();
        let contact = UserKeyset::generate("acc_carol").unwrap();
        let made = seal_grant(
            &vk,
            "vault-1",
            "acc_olivia",
            &contact.public_keys(),
            access,
            48,
            1_730_000_000_000,
            false,
        )
        .unwrap();
        (vk, contact, made)
    }

    #[test]
    fn the_contact_opens_a_released_grant_and_nobody_else_does() {
        let (vk, carol, made) = grant(EmergencyAccess::View);
        let (opened, access) = open_grant(&made.grant, &made.release_secret, &carol).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
        assert_eq!(access, EmergencyAccess::View);
        assert_eq!(made.grant.contact_fingerprint, carol.fingerprint());
        assert!(!format!("{made:?}").contains(&made.release_secret));

        // The contact without the release secret (before the release).
        let wrong = b64_encode(&[7u8; 32]);
        assert!(open_grant(&made.grant, &wrong, &carol).is_err());
        assert!(open_grant(&made.grant, "", &carol).is_err());
        // The service with the secret but without the contact's private key: another keyset
        // under the contact's account id can't open the inner seal.
        let impostor = UserKeyset::generate("acc_carol").unwrap();
        assert!(open_grant(&made.grant, &made.release_secret, &impostor).is_err());
        // Another account is told the grant isn't theirs.
        let dave = UserKeyset::generate("acc_dave").unwrap();
        assert!(open_grant(&made.grant, &made.release_secret, &dave).is_err());
    }

    #[test]
    fn the_service_cannot_change_what_the_owner_chose() {
        let (_, carol, made) = grant(EmergencyAccess::View);
        let mut full = made.grant.clone();
        full.access = EmergencyAccess::Full;
        assert!(open_grant(&full, &made.release_secret, &carol).is_err());
        let mut shorter = made.grant.clone();
        shorter.wait_hours = 1;
        assert!(open_grant(&shorter, &made.release_secret, &carol).is_err());
        let mut other_vault = made.grant.clone();
        other_vault.vault_id = "vault-2".into();
        assert!(open_grant(&other_vault, &made.release_secret, &carol).is_err());
        // A blob moved from another grant (same contact) doesn't open under this grant's id.
        let (_, _, second) = grant(EmergencyAccess::Full);
        let mut moved = made.grant.clone();
        moved.blob = second.grant.blob.clone();
        assert!(open_grant(&moved, &second.release_secret, &carol).is_err());
    }

    #[test]
    fn grants_check_their_inputs() {
        let vk = crypto::random_key();
        let olivia = UserKeyset::generate("acc_olivia").unwrap();
        let carol = UserKeyset::generate("acc_carol").unwrap().public_keys();
        let seal = |owner: &str, contact: &PublicKeys, wait: u32| {
            seal_grant(&vk, "v", owner, contact, EmergencyAccess::Full, wait, 0, false)
        };
        assert!(seal("acc_olivia", &olivia.public_keys(), 24).is_err());
        assert!(seal("acc_olivia", &carol, 0).is_err());
        assert!(seal("acc_olivia", &carol, EMERGENCY_MAX_WAIT_HOURS + 1).is_err());
        assert!(seal("bad id", &carol, 24).is_err());
        let mut forged = carol.clone();
        forged.account = "acc_mallory".into();
        assert!(seal("acc_olivia", &forged, 24).is_err());
        assert!(seal("acc_olivia", &carol, EMERGENCY_MAX_WAIT_HOURS).is_ok());
    }

    #[test]
    fn a_contact_with_an_x_wing_key_gets_a_quantum_resistant_grant() {
        let (vk, carol, made) = grant(EmergencyAccess::Full);
        assert_eq!(made.grant.v, EMERGENCY_GRANT_V2);
        assert!(made.grant.is_quantum_resistant());
        let json = serde_json::to_string(&made.grant).unwrap();
        assert!(json.contains("\"v\":2"), "{json}");
        let back: EmergencyGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(back, made.grant);
        let blob = b64_decode(&made.grant.blob).unwrap();
        assert!(blob.len() >= NONCE_LEN + XWING_CT_LEN + 32, "{}", blob.len());
        let (opened, access) = open_grant(&made.grant, &made.release_secret, &carol).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
        assert_eq!(access, EmergencyAccess::Full);
        // The contact's X25519 key alone (a 0.1 copy of the same keyset) can't open it.
        assert!(open_grant(&made.grant, &made.release_secret, &carol.without_kem_seeds()).is_err());
        // The service can't pass it off as a classic grant, or the other way round.
        let mut as_v1 = made.grant.clone();
        as_v1.v = EMERGENCY_GRANT_V1;
        assert!(open_grant(&as_v1, &made.release_secret, &carol).is_err());
        let mut unknown = made.grant.clone();
        unknown.v = 3;
        assert!(open_grant(&unknown, &made.release_secret, &carol).is_err());
    }

    /// What Passyble 0.1.4 makes and opens: a classic grant, without `v` in its JSON.
    #[test]
    fn classic_grants_still_work_until_the_contact_updates() {
        let vk = crypto::random_key();
        let old_carol = UserKeyset::generate("acc_carol").unwrap().without_kem_seeds();
        assert!(!old_carol.public_keys().has_kem());
        let made = seal_grant(&vk, "vault-1", "acc_olivia", &old_carol.public_keys(), EmergencyAccess::View, 24, 0, false)
            .unwrap();
        assert_eq!(made.grant.v, EMERGENCY_GRANT_V1);
        let json = serde_json::to_string(&made.grant).unwrap();
        assert!(!json.contains("\"v\""), "{json}");
        // A 0.1.4 grant from the service, without `v`, reads as version 1 and opens.
        let back: EmergencyGrant = serde_json::from_str(&json).unwrap();
        assert_eq!(back.v, EMERGENCY_GRANT_V1);
        let (opened, _) = open_grant(&back, &made.release_secret, &old_carol).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
        // Once Carol publishes an X-Wing key (same identity keys, new seed), the grant should be
        // made again, and the new one is version 2.
        let mut carol = old_carol.clone();
        carol.add_kem_seed();
        let upgraded = carol.public_keys();
        assert_eq!(upgraded.fingerprint(), old_carol.fingerprint());
        assert!(emergency_grant_needs_upgrade(back.clone(), upgraded.clone()));
        assert!(!emergency_grant_needs_upgrade(back.clone(), old_carol.public_keys()));
        let again = seal_grant(&vk, "vault-1", "acc_olivia", &upgraded, EmergencyAccess::View, 24, 0, true).unwrap();
        assert!(again.grant.is_quantum_resistant());
        assert!(!emergency_grant_needs_upgrade(again.grant.clone(), upgraded));
        assert!(open_grant(&again.grant, &again.release_secret, &carol).is_ok());
        // Carol's other device, still on 0.1, keeps opening the classic grant it got.
        assert!(open_grant(&back, &made.release_secret, &carol).is_ok());
    }

    #[test]
    fn once_an_x_wing_key_was_seen_no_classic_grant_is_made() {
        let vk = crypto::random_key();
        let carol = UserKeyset::generate("acc_carol").unwrap();
        // The service strips Carol's X-Wing key (or serves her 0.1 keys).
        let stripped = carol.without_kem_seeds().public_keys();
        let err = seal_grant(&vk, "v", "acc_olivia", &stripped, EmergencyAccess::Full, 24, 0, true).unwrap_err();
        assert!(format!("{err:?}").contains("acc_carol"), "{err:?}");
        // A kem_pub without a valid sig2 counts as stripped too.
        let mut unsigned = carol.public_keys();
        unsigned.sig2 = None;
        assert!(seal_grant(&vk, "v", "acc_olivia", &unsigned, EmergencyAccess::Full, 24, 0, true).is_err());
        // Never seen: a classic grant for a contact still on 0.1.
        assert!(seal_grant(&vk, "v", "acc_olivia", &stripped, EmergencyAccess::Full, 24, 0, false).is_ok());
    }
}
