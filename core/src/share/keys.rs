//! A user's keyset for shared vaults: an X25519 key pair that vault keys are wrapped for, and an
//! Ed25519 key pair that signs members lists. The private keys live only in the user's home vault;
//! the self-signed public keys go to the account service so managers can add the user to a vault.
//!
//! Since 0.2 a keyset also has X-Wing seeds (post-quantum, [`super::xwing`]): random, never derived
//! from the other keys, kept as an append-only list so a seed two devices made at the same time
//! survives the sync ([`merge_stored`]). The newest seed's public key is published as `kem_pub`
//! under a second self-signature, `sig2`; [`hybrid_seal`] seals to it when it is there.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::xwing;
use crate::crypto::{Key, KEY_LEN};
use crate::encoding::{b64_decode, b64_encode};
use crate::i18n::tr;
use crate::{now_ms, PassError, Result};

/// Bytes of an X25519 or Ed25519 public key, and of either private key.
pub(crate) const KEY_BYTES: usize = 32;

/// Longest account id or group id the core accepts (they come from the account service).
pub(crate) const MAX_ID_LEN: usize = 128;

/// Whether `id` can be an account or group id: 1 to [`MAX_ID_LEN`] bytes, printable ASCII
/// without spaces. Ids go into signed and HPKE-bound strings, so nothing that could be confused
/// for a separator in a log or a UI.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_LEN && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Prefix of the home vault settings that keep a keyset ([`UserKeyset::to_stored`]), one per
/// account id.
pub(crate) const KEYSET_SETTING_PREFIX: &str = "account.keys.v1.";

/// Most X-Wing seeds a keyset keeps (the newest ones). Each new seed is a republish, so this is
/// years of rotations.
const MAX_KEM_SEEDS: usize = 16;

fn bad_keys() -> PassError {
    PassError::InvalidInput(tr!("share.bad_keys"))
}

/// Decodes base64 into a 32-byte key.
pub(crate) fn key_bytes(b64: &str) -> Result<[u8; KEY_BYTES]> {
    let bytes = b64_decode(b64).map_err(|_| bad_keys())?;
    bytes.as_slice().try_into().map_err(|_| bad_keys())
}

/// The message of a public keys' self-signature: `"pass/userkeys/v1:" + account_id + enc_pub +
/// sig_pub + created_at`, the keys as their 32 raw bytes and `created_at` as 8 bytes big-endian.
/// Everything after the account id has a fixed length, so the concatenation is unambiguous.
pub(crate) fn self_signature_message(
    account: &str,
    enc_pub: &[u8; KEY_BYTES],
    sig_pub: &[u8; KEY_BYTES],
    created_at: i64,
) -> Vec<u8> {
    let mut msg = b"pass/userkeys/v1:".to_vec();
    msg.extend_from_slice(account.as_bytes());
    msg.extend_from_slice(enc_pub);
    msg.extend_from_slice(sig_pub);
    msg.extend_from_slice(&created_at.to_be_bytes());
    msg
}

/// The message of the second self-signature, `sig2`, which covers the X-Wing public key too:
/// `"pass/userkeys/v2:" + account_id + enc_pub + sig_pub + kem_pub + created_at` (32, 32 and 1216
/// raw bytes, `created_at` as 8 bytes big-endian). Fixed lengths after the account id again.
fn self_signature_message_v2(
    account: &str,
    enc_pub: &[u8; KEY_BYTES],
    sig_pub: &[u8; KEY_BYTES],
    kem_pub: &[u8],
    created_at: i64,
) -> Vec<u8> {
    let mut msg = b"pass/userkeys/v2:".to_vec();
    msg.extend_from_slice(account.as_bytes());
    msg.extend_from_slice(enc_pub);
    msg.extend_from_slice(sig_pub);
    msg.extend_from_slice(kem_pub);
    msg.extend_from_slice(&created_at.to_be_bytes());
    msg
}

/// Characters in a key fingerprint: six groups of five.
const FP_CHARS: usize = 30;

/// The fingerprint of a pair of public keys, for two people to compare (on the phone, side by
/// side): the first 150 bits of `SHA-256("pass/userkeys-fp/v1:" + enc_pub + sig_pub)` in the
/// recovery code's alphabet (Crockford's base32), six groups of five: `7K3QD-…`.
pub(crate) fn fingerprint(enc_pub: &[u8; KEY_BYTES], sig_pub: &[u8; KEY_BYTES]) -> String {
    let mut h = Sha256::new();
    h.update(b"pass/userkeys-fp/v1:");
    h.update(enc_pub);
    h.update(sig_pub);
    let digest = h.finalize();
    let bit = |i: usize| (digest[i / 8] >> (7 - i % 8)) & 1;
    let mut out = String::with_capacity(FP_CHARS + FP_CHARS / 5);
    for c in 0..FP_CHARS {
        if c > 0 && c % 5 == 0 {
            out.push('-');
        }
        let v = (0..5).fold(0usize, |v, b| (v << 1) | bit(c * 5 + b) as usize);
        out.push(crate::recovery::ALPHABET[v] as char);
    }
    out
}

/// Verifies an Ed25519 signature (strict: no malleable or small-order forms).
pub(crate) fn verify_signature(sig_pub: &[u8; KEY_BYTES], msg: &[u8], sig: &str) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(sig_pub) else {
        return false;
    };
    let Ok(sig) = b64_decode(sig) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    key.verify_strict(msg, &sig).is_ok()
}

/// A user's public keys as the account service hands them out, self-signed for the account id.
/// The service could still hand out a key pair it made itself, so a manager confirms the
/// [`PublicKeys::fingerprint`] with the person before adding them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PublicKeys {
    pub account: String,
    /// X25519 public key, base64.
    pub enc_pub: String,
    /// Ed25519 public key, base64.
    pub sig_pub: String,
    /// When the keyset was made (Unix ms).
    pub created_at: i64,
    /// Ed25519 signature of [`self_signature_message`] with the keyset's signing key, base64.
    pub sig: String,
    /// X-Wing public key (ML-KEM-768 + X25519, 1216 bytes), base64. Absent for keys published by
    /// Passyble 0.1, which ignores it (and `sig2`) when reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub kem_pub: Option<String>,
    /// Ed25519 signature of [`self_signature_message_v2`], base64. A `kem_pub` without a valid
    /// `sig2` is ignored ([`PublicKeys::verified_kem_pub`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub sig2: Option<String>,
}

impl PublicKeys {
    /// Checks the self-signature and the key encodings.
    pub fn verify(&self) -> Result<()> {
        if !valid_id(&self.account) {
            return Err(bad_keys());
        }
        let enc_pub = key_bytes(&self.enc_pub)?;
        let sig_pub = key_bytes(&self.sig_pub)?;
        // A point that isn't on the curve is refused here rather than at the first wrap.
        <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&enc_pub).map_err(|_| bad_keys())?;
        let msg = self_signature_message(&self.account, &enc_pub, &sig_pub, self.created_at);
        if !verify_signature(&sig_pub, &msg, &self.sig) {
            return Err(bad_keys());
        }
        Ok(())
    }

    /// The X-Wing public key, when there is one, it is a valid key and `sig2` verifies for it.
    /// Doesn't check `sig` ([`PublicKeys::verify`] does). The fingerprint doesn't cover
    /// `kem_pub`: the signing key it pins vouches for it through `sig2`.
    pub(crate) fn verified_kem_pub(&self) -> Option<Vec<u8>> {
        let kem_pub = b64_decode(self.kem_pub.as_deref()?).ok()?;
        if !xwing::valid_public_key(&kem_pub) {
            return None;
        }
        let enc_pub = key_bytes(&self.enc_pub).ok()?;
        let sig_pub = key_bytes(&self.sig_pub).ok()?;
        let msg =
            self_signature_message_v2(&self.account, &enc_pub, &sig_pub, &kem_pub, self.created_at);
        verify_signature(&sig_pub, &msg, self.sig2.as_deref()?).then_some(kem_pub)
    }

    /// Whether these keys verify and carry a signed X-Wing key: what a wrap needs to be
    /// quantum-resistant ([`hybrid_seal`]).
    pub fn has_kem(&self) -> bool {
        self.verify().is_ok() && self.verified_kem_pub().is_some()
    }

    /// [`fingerprint`] of these keys; `""` if they don't decode.
    pub fn fingerprint(&self) -> String {
        match (key_bytes(&self.enc_pub), key_bytes(&self.sig_pub)) {
            (Ok(e), Ok(s)) => fingerprint(&e, &s),
            _ => String::new(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("plain strings and numbers")
    }

    pub fn from_json(json: &str) -> Result<PublicKeys> {
        serde_json::from_str(json).map_err(|_| bad_keys())
    }
}

/// [`PublicKeys::verify`] for the bindings: `Ok` when the self-signature and the keys are valid.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn public_keys_verify(keys: PublicKeys) -> Result<()> {
    keys.verify()
}

/// [`PublicKeys::fingerprint`] for the bindings: `7K3QD-…`, `""` for keys that don't decode.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn public_keys_fingerprint(keys: PublicKeys) -> String {
    keys.fingerprint()
}

/// [`PublicKeys::has_kem`] for the bindings: `true` when wraps to these keys can be
/// quantum-resistant (the person runs Passyble 0.2 or later and has published since).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn public_keys_has_kem(keys: PublicKeys) -> bool {
    keys.has_kem()
}

/// Whether every one of `members` [`PublicKeys::has_kem`]: a shared vault (or an organisation's
/// recovery key) switches to X-Wing wraps only then, since a key is only as strong as its weakest
/// wrap. `true` for an empty list.
pub fn all_have_kem(members: &[PublicKeys]) -> bool {
    members.iter().all(PublicKeys::has_kem)
}

/// The stored form of a keyset (the value of the home vault setting). Still `"v": 1` with the
/// X-Wing seeds: Passyble 0.1 refuses any other version and ignores `kem_seeds`.
#[derive(Serialize, Deserialize)]
struct StoredKeyset {
    v: u32,
    account: String,
    created_at: i64,
    enc_sk: String,
    sig_sk: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    kem_seeds: Vec<StoredSeed>,
}

/// An X-Wing seed as stored: when it was made (Unix ms) and the 32 bytes, base64.
#[derive(Serialize, Deserialize)]
struct StoredSeed {
    at: i64,
    seed: String,
}

impl StoredKeyset {
    fn wipe(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.enc_sk);
        zeroize::Zeroize::zeroize(&mut self.sig_sk);
        for s in &mut self.kem_seeds {
            zeroize::Zeroize::zeroize(&mut s.seed);
        }
    }
}

/// One X-Wing private key: a random seed and when it was made. Ordered by time, then by bytes,
/// so every device sorts a merged list the same way.
#[derive(Clone)]
struct KemSeed {
    at: i64,
    seed: Zeroizing<[u8; xwing::XWING_SEED_LEN]>,
}

impl KemSeed {
    fn order(&self) -> (i64, &[u8; xwing::XWING_SEED_LEN]) {
        (self.at, &self.seed)
    }
}

/// `seeds` sorted, without duplicates (the same bytes count once, at their earliest time), cut
/// to the newest [`MAX_KEM_SEEDS`]. A function of the set alone, so merges converge.
fn canonical_seeds(mut seeds: Vec<KemSeed>) -> Vec<KemSeed> {
    seeds.sort_by(|a, b| a.order().cmp(&b.order()));
    let mut out: Vec<KemSeed> = Vec::with_capacity(seeds.len());
    for s in seeds {
        if !out.iter().any(|o| *o.seed == *s.seed) {
            out.push(s);
        }
    }
    let extra = out.len().saturating_sub(MAX_KEM_SEEDS);
    out.drain(..extra);
    out
}

/// A user's keyset with its private keys. Stored only in the home vault's settings
/// ([`crate::Vault::store_user_keyset`]) and wiped from memory on drop. An object in the
/// bindings, so the private keys never cross into Kotlin, Swift or JavaScript.
#[derive(Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct UserKeyset {
    account: String,
    created_at: i64,
    enc_sk: Zeroizing<[u8; KEY_BYTES]>,
    sig_sk: Zeroizing<[u8; KEY_BYTES]>,
    enc_pub: [u8; KEY_BYTES],
    sig_pub: [u8; KEY_BYTES],
    /// X-Wing seeds, oldest first ([`canonical_seeds`]); the last is the current one.
    kem_seeds: Vec<KemSeed>,
    /// The current seed's public key, computed once.
    kem_pub: Option<std::sync::Arc<[u8; xwing::XWING_PK_LEN]>>,
}

/// Never the private keys in debug output.
impl std::fmt::Debug for UserKeyset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKeyset")
            .field("account", &self.account)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl UserKeyset {
    /// A new keyset for `account` from the OS random number generator.
    pub fn generate(account: &str) -> Result<UserKeyset> {
        if !valid_id(account) {
            return Err(PassError::InvalidInput(tr!("share.bad_account")));
        }
        let (sk, _) = X25519HkdfSha256::gen_keypair(&mut rand::rngs::OsRng);
        let mut enc_sk = Zeroizing::new([0u8; KEY_BYTES]);
        enc_sk.copy_from_slice(&Zeroizing::new(sk.to_bytes().to_vec()));
        let sig_sk = Zeroizing::new(crate::crypto::random_bytes::<KEY_BYTES>());
        let created_at = now_ms();
        let seed = KemSeed {
            at: created_at,
            seed: Zeroizing::new(crate::crypto::random_bytes()),
        };
        Self::from_parts(account.to_string(), created_at, enc_sk, sig_sk, vec![seed])
    }

    fn from_parts(
        account: String,
        created_at: i64,
        enc_sk: Zeroizing<[u8; KEY_BYTES]>,
        sig_sk: Zeroizing<[u8; KEY_BYTES]>,
        kem_seeds: Vec<KemSeed>,
    ) -> Result<UserKeyset> {
        let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(enc_sk.as_slice())
            .map_err(|_| bad_keys())?;
        let mut enc_pub = [0u8; KEY_BYTES];
        enc_pub.copy_from_slice(&X25519HkdfSha256::sk_to_pk(&sk).to_bytes());
        let sig_pub = SigningKey::from_bytes(&sig_sk).verifying_key().to_bytes();
        let mut keyset = UserKeyset {
            account,
            created_at,
            enc_sk,
            sig_sk,
            enc_pub,
            sig_pub,
            kem_seeds: Vec::new(),
            kem_pub: None,
        };
        keyset.set_seeds(kem_seeds);
        Ok(keyset)
    }

    fn set_seeds(&mut self, seeds: Vec<KemSeed>) {
        self.kem_seeds = canonical_seeds(seeds);
        let current = self.kem_seeds.last().map(|s| xwing::public_key(&s.seed));
        self.kem_pub = current.map(|pk| std::sync::Arc::new(*pk));
    }

    /// This keyset as Passyble 0.1 made it: no X-Wing seeds. For tests of the upgrade.
    #[cfg(test)]
    pub(crate) fn without_kem_seeds(&self) -> UserKeyset {
        let mut old = self.clone();
        old.set_seeds(Vec::new());
        old
    }

    /// Whether this keyset has an X-Wing seed.
    pub(crate) fn has_kem_seed(&self) -> bool {
        !self.kem_seeds.is_empty()
    }

    /// The current X-Wing public key, if the keyset has a seed.
    pub(crate) fn kem_pub(&self) -> Option<&[u8; xwing::XWING_PK_LEN]> {
        self.kem_pub.as_deref()
    }

    /// Adds a new random X-Wing seed and makes it the current one (an upgrade from 0.1, or a
    /// rotation). Older seeds stay, so what was sealed to them still opens. Store and republish.
    pub(crate) fn add_kem_seed(&mut self) {
        let newest = self.kem_seeds.last().map_or(i64::MIN, |s| s.at);
        let seed = KemSeed {
            at: now_ms().max(newest.saturating_add(1)),
            seed: Zeroizing::new(crate::crypto::random_bytes()),
        };
        let mut seeds = self.kem_seeds.clone();
        seeds.push(seed);
        self.set_seeds(seeds);
    }

    /// Takes in the seeds of `other`, a copy of the same keys (another device's, or the keyset
    /// kept for another account id). Nothing happens if `other` has other keys.
    pub(crate) fn adopt_seeds(&mut self, other: &UserKeyset) {
        if other.enc_pub != self.enc_pub || other.sig_pub != self.sig_pub {
            return;
        }
        let mut seeds = self.kem_seeds.clone();
        seeds.extend(other.kem_seeds.iter().cloned());
        self.set_seeds(seeds);
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub(crate) fn enc_pub(&self) -> &[u8; KEY_BYTES] {
        &self.enc_pub
    }

    pub(crate) fn sig_pub(&self) -> &[u8; KEY_BYTES] {
        &self.sig_pub
    }

    fn signed_for(&self, account: &str) -> PublicKeys {
        let msg = self_signature_message(account, &self.enc_pub, &self.sig_pub, self.created_at);
        let (kem_pub, sig2) = match self.kem_pub() {
            Some(kem_pub) => {
                let msg2 = self_signature_message_v2(
                    account,
                    &self.enc_pub,
                    &self.sig_pub,
                    kem_pub,
                    self.created_at,
                );
                (Some(b64_encode(kem_pub)), Some(self.sign(&msg2)))
            }
            None => (None, None),
        };
        PublicKeys {
            account: account.to_string(),
            enc_pub: b64_encode(&self.enc_pub),
            sig_pub: b64_encode(&self.sig_pub),
            created_at: self.created_at,
            sig: self.sign(&msg),
            kem_pub,
            sig2,
        }
    }

    /// This keyset (the same private keys) under another account id: what opens and signs the
    /// shared vaults of another backend, whose members lists name the person by that id.
    pub(crate) fn with_account(&self, account: &str) -> Result<UserKeyset> {
        if !valid_id(account) {
            return Err(PassError::InvalidInput(tr!("share.bad_account")));
        }
        let mut other = self.clone();
        other.account = account.to_string();
        Ok(other)
    }

    /// The X25519 private key, for opening HPKE seals to it (`share::emergency`,
    /// `share::org_recovery`).
    pub(crate) fn enc_secret(&self) -> &[u8; KEY_BYTES] {
        &self.enc_sk
    }

    /// Ed25519 signature of `msg`, base64.
    pub(crate) fn sign(&self, msg: &[u8]) -> String {
        let key = SigningKey::from_bytes(&self.sig_sk);
        b64_encode(&key.sign(msg).to_bytes())
    }

    /// The stored form (private keys included): a secret.
    pub(crate) fn to_stored(&self) -> Zeroizing<String> {
        let stored = StoredKeyset {
            v: 1,
            account: self.account.clone(),
            created_at: self.created_at,
            enc_sk: b64_encode(self.enc_sk.as_slice()),
            sig_sk: b64_encode(self.sig_sk.as_slice()),
            kem_seeds: self
                .kem_seeds
                .iter()
                .map(|s| StoredSeed {
                    at: s.at,
                    seed: b64_encode(s.seed.as_slice()),
                })
                .collect(),
        };
        let json = Zeroizing::new(serde_json::to_string(&stored).expect("plain strings"));
        let mut stored = stored;
        stored.wipe();
        json
    }

    pub(crate) fn from_stored(json: &str) -> Result<UserKeyset> {
        let mut stored: StoredKeyset = serde_json::from_str(json).map_err(|_| bad_keys())?;
        let parts = (|| {
            if stored.v != 1 || !valid_id(&stored.account) {
                return Err(bad_keys());
            }
            let enc = Zeroizing::new(b64_decode(&stored.enc_sk).map_err(|_| bad_keys())?);
            let sig = Zeroizing::new(b64_decode(&stored.sig_sk).map_err(|_| bad_keys())?);
            let mut enc_sk = Zeroizing::new([0u8; KEY_BYTES]);
            let mut sig_sk = Zeroizing::new([0u8; KEY_BYTES]);
            if enc.len() != KEY_BYTES || sig.len() != KEY_BYTES {
                return Err(bad_keys());
            }
            enc_sk.copy_from_slice(&enc);
            sig_sk.copy_from_slice(&sig);
            let mut seeds = Vec::with_capacity(stored.kem_seeds.len());
            for s in &stored.kem_seeds {
                let bytes = Zeroizing::new(b64_decode(&s.seed).map_err(|_| bad_keys())?);
                let mut seed = Zeroizing::new([0u8; xwing::XWING_SEED_LEN]);
                if bytes.len() != seed.len() {
                    return Err(bad_keys());
                }
                seed.copy_from_slice(&bytes);
                seeds.push(KemSeed { at: s.at, seed });
            }
            Ok((enc_sk, sig_sk, seeds))
        })();
        stored.wipe();
        let (enc_sk, sig_sk, seeds) = parts?;
        Self::from_parts(stored.account, stored.created_at, enc_sk, sig_sk, seeds)
    }
}

/// The merge of two stored copies of one keyset setting ([`crate::settings::VaultSettings::merge`]):
/// `winner` (the later version) with the X-Wing seeds of both, so seeds two devices added at
/// the same time are both kept and every device ends with the same list. `None` when the two
/// aren't the same keys (a replaced keyset: the later version wins as for any setting) or don't
/// parse.
pub(crate) fn merge_stored(winner: &str, other: &str) -> Option<Zeroizing<String>> {
    let mut w = UserKeyset::from_stored(winner).ok()?;
    let o = UserKeyset::from_stored(other).ok()?;
    if w.account != o.account
        || w.created_at != o.created_at
        || w.enc_pub != o.enc_pub
        || w.sig_pub != o.sig_pub
    {
        return None;
    }
    w.adopt_seeds(&o);
    // Even with nothing new: the canonical form, so both sides of a merge store the same text.
    Some(w.to_stored())
}

/// The keyset as the apps use it (UniFFI: `UserKeyset`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl UserKeyset {
    /// A new keyset for `account` (UniFFI constructor). Store it with
    /// [`crate::Vault::store_user_keyset`], or use [`crate::Vault::ensure_user_keyset`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(account: &str) -> Result<std::sync::Arc<UserKeyset>> {
        Self::generate(account).map(std::sync::Arc::new)
    }

    pub fn account_id(&self) -> String {
        self.account.clone()
    }

    pub fn created_at(&self) -> i64 {
        self.created_at
    }

    /// The public half, self-signed for this keyset's account id, for the account service.
    pub fn public_keys(&self) -> PublicKeys {
        self.signed_for(&self.account)
    }

    /// The same public keys self-signed for another account id, so one keyset can be published
    /// under each backend's own id. A signature for one id never verifies for another.
    pub fn public_keys_for(&self, account: &str) -> Result<PublicKeys> {
        if !valid_id(account) {
            return Err(PassError::InvalidInput(tr!("share.bad_account")));
        }
        Ok(self.signed_for(account))
    }

    /// [`fingerprint`] of this keyset's public keys.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.enc_pub, &self.sig_pub)
    }

    /// Whether `published` (what the account service hands out for this account; `None` if
    /// nothing) is out of date: missing, other keys, or not this keyset's current X-Wing key
    /// (none, an older one, or a seed another device added that a sync brought in). Ask after
    /// each sync of the home vault, and publish [`UserKeyset::public_keys`] again when `true`.
    pub fn needs_publish(&self, published: Option<PublicKeys>) -> bool {
        let Some(published) = published else {
            return true;
        };
        if published.verify().is_err()
            || key_bytes(&published.enc_pub).ok() != Some(self.enc_pub)
            || key_bytes(&published.sig_pub).ok() != Some(self.sig_pub)
            || published.created_at != self.created_at
        {
            return true;
        }
        published.verified_kem_pub().as_deref() != self.kem_pub().map(|k| k.as_slice())
    }
}

/// Which KEM a [`HybridWrap`] was sealed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WrapSuite {
    /// HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (RFC 9180):
    /// the 0.1 wraps. Not quantum-resistant.
    X25519,
    /// HPKE base mode, X-Wing (MLKEM768-X25519, 0x647A), HKDF-SHA256, ChaCha20-Poly1305.
    Xwing,
}

/// A secret sealed to one person's keys with [`hybrid_seal`]: the suite, the HPKE encapsulated
/// key and the ciphertext (base64). `{"v":1,"suite":"xwing","enc":"…","ct":"…"}` as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridWrap {
    pub v: u32,
    pub suite: WrapSuite,
    pub enc: String,
    pub ct: String,
}

/// The format version of [`HybridWrap`].
const HYBRID_WRAP_V: u32 = 1;

/// Seals `plaintext` to `recipient` with HPKE base mode, `info` and `aad` bound: X-Wing when the
/// keys carry a signed `kem_pub` ([`PublicKeys::verified_kem_pub`]), X25519 otherwise. The two
/// suites have different HPKE suite ids, so one can't be passed off as the other. Callers that
/// require the post-quantum suite check [`PublicKeys::has_kem`] first, or
/// [`HybridWrap::suite`] when opening. `InvalidInput` when the keys don't verify.
pub fn hybrid_seal(
    recipient: &PublicKeys,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HybridWrap> {
    recipient.verify()?;
    let (suite, enc, ct) = match recipient.verified_kem_pub() {
        Some(kem_pub) => {
            let (enc, ct) = xwing::seal(&kem_pub, info, aad, plaintext)
                .ok_or_else(|| PassError::Crypto(tr!("crypto.encryption_failed")))?;
            (WrapSuite::Xwing, enc, ct)
        }
        None => {
            let (enc, ct) = x25519_seal(&key_bytes(&recipient.enc_pub)?, info, aad, plaintext)?;
            (WrapSuite::X25519, enc, ct)
        }
    };
    Ok(HybridWrap {
        v: HYBRID_WRAP_V,
        suite,
        enc: b64_encode(&enc),
        ct: b64_encode(&ct),
    })
}

/// Opens a [`hybrid_seal`] with `keyset` (each of its X-Wing seeds, newest first, for an X-Wing
/// wrap); `None` if it doesn't open (another person, other `info` or `aad`, damaged, or an
/// unknown version).
pub fn hybrid_open(
    keyset: &UserKeyset,
    wrap: &HybridWrap,
    info: &[u8],
    aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if wrap.v != HYBRID_WRAP_V {
        return None;
    }
    let enc = b64_decode(&wrap.enc).ok()?;
    let ct = b64_decode(&wrap.ct).ok()?;
    match wrap.suite {
        WrapSuite::X25519 => x25519_open(&keyset.enc_sk, info, aad, &enc, &ct),
        WrapSuite::Xwing => keyset
            .kem_seeds
            .iter()
            .rev()
            .find_map(|s| xwing::open(&s.seed, info, aad, &enc, &ct)),
    }
}

/// HPKE base mode with DHKEM(X25519) and `aad` (what [`hpke_seal`] does with an empty one).
fn x25519_seal(
    enc_pub: &[u8; KEY_BYTES],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(enc_pub).map_err(|_| bad_keys())?;
    let (encapped, ct) =
        hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &pk,
            info,
            plain,
            aad,
            &mut rand::rngs::OsRng,
        )
        .map_err(|_| PassError::Crypto(tr!("crypto.encryption_failed")))?;
    Ok((encapped.to_bytes().to_vec(), ct))
}

fn x25519_open(
    enc_sk: &[u8; KEY_BYTES],
    info: &[u8],
    aad: &[u8],
    encapped: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(enc_sk).ok()?;
    let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(encapped).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &encapped,
        info,
        ct,
        aad,
    )
    .ok()
    .map(Zeroizing::new)
}

/// HPKE suite of every seal in this module and its users: base mode, DHKEM(X25519, HKDF-SHA256),
/// HKDF-SHA256, ChaCha20-Poly1305 (RFC 9180).
pub(crate) fn hpke_seal(
    enc_pub: &[u8; KEY_BYTES],
    info: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(enc_pub).map_err(|_| bad_keys())?;
    let (encapped, ct) =
        hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &pk,
            info,
            plain,
            b"",
            &mut rand::rngs::OsRng,
        )
        .map_err(|_| PassError::Crypto(tr!("crypto.encryption_failed")))?;
    Ok((encapped.to_bytes().to_vec(), ct))
}

/// Opens an [`hpke_seal`] with the X25519 private key `enc_sk`; `None` if it doesn't open.
pub(crate) fn hpke_open(
    enc_sk: &[u8; KEY_BYTES],
    info: &[u8],
    encapped: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(enc_sk).ok()?;
    let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(encapped).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &encapped,
        info,
        ct,
        b"",
    )
    .ok()
    .map(Zeroizing::new)
}

/// A fresh X25519 key pair for HPKE: (private, public).
pub(crate) fn hpke_keypair() -> (Zeroizing<[u8; KEY_BYTES]>, [u8; KEY_BYTES]) {
    let (sk, pk) = X25519HkdfSha256::gen_keypair(&mut rand::rngs::OsRng);
    let mut secret = Zeroizing::new([0u8; KEY_BYTES]);
    secret.copy_from_slice(&Zeroizing::new(sk.to_bytes().to_vec()));
    let mut public = [0u8; KEY_BYTES];
    public.copy_from_slice(&pk.to_bytes());
    (secret, public)
}

/// The X25519 public key of `secret`; `None` if it isn't a valid private key.
pub(crate) fn hpke_public_of(secret: &[u8; KEY_BYTES]) -> Option<[u8; KEY_BYTES]> {
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(secret).ok()?;
    let mut public = [0u8; KEY_BYTES];
    public.copy_from_slice(&X25519HkdfSha256::sk_to_pk(&sk).to_bytes());
    Some(public)
}

/// Whether `enc_pub` is a usable X25519 public key.
pub(crate) fn valid_enc_pub(enc_pub: &[u8; KEY_BYTES]) -> bool {
    <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(enc_pub).is_ok()
}

/// A vault key wrapped for one member with HPKE: the encapsulated key and the ciphertext, base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WrappedKey {
    pub enc: String,
    pub ct: String,
}

/// HPKE `info` of a member's wrapped vault key: `"pass/member-vk/v1:" + JSON[vault_id, account,
/// key_epoch]`. It binds the wrap to the vault, the member and the key generation, so a wrapped
/// key can't be moved to another vault, another member's entry or another epoch.
fn member_vk_info(vault_id: &str, account: &str, key_epoch: u64) -> Vec<u8> {
    let mut info = b"pass/member-vk/v1:".to_vec();
    info.extend(serde_json::to_vec(&(vault_id, account, key_epoch)).expect("strings and a number"));
    info
}

/// Whether anything can be sealed to this X25519 public key. A few values (all zeros among them) give
/// the same shared secret with every private key, and HPKE refuses them.
pub(crate) fn usable_enc_pub(enc_pub: &[u8; KEY_BYTES]) -> bool {
    let probe = x25519_dalek::StaticSecret::from([1; KEY_BYTES]);
    let shared = probe.diffie_hellman(&x25519_dalek::PublicKey::from(*enc_pub));
    shared.was_contributory()
}

/// Wraps `vk` for the member whose X25519 public key is `enc_pub` (HPKE base mode,
/// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305; RFC 9180).
pub(crate) fn wrap_vault_key(
    enc_pub: &[u8; KEY_BYTES],
    vault_id: &str,
    account: &str,
    key_epoch: u64,
    vk: &Key,
) -> Result<WrappedKey> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(enc_pub).map_err(|_| bad_keys())?;
    let info = member_vk_info(vault_id, account, key_epoch);
    let (encapped, ct) =
        hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &pk,
            &info,
            vk.as_slice(),
            b"",
            &mut rand::rngs::OsRng,
        )
        .map_err(|_| PassError::Crypto(tr!("crypto.encryption_failed")))?;
    Ok(WrappedKey {
        enc: b64_encode(&encapped.to_bytes()),
        ct: b64_encode(&ct),
    })
}

/// Opens a vault key wrapped for `keyset` with [`wrap_vault_key`]; `None` if it doesn't open (not
/// for this keyset, another vault, member or epoch, or damaged).
pub(crate) fn unwrap_vault_key(
    keyset: &UserKeyset,
    wrapped: &WrappedKey,
    vault_id: &str,
    key_epoch: u64,
) -> Option<Key> {
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(keyset.enc_sk.as_slice()).ok()?;
    let encapped =
        <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&b64_decode(&wrapped.enc).ok()?).ok()?;
    let ct = b64_decode(&wrapped.ct).ok()?;
    let info = member_vk_info(vault_id, &keyset.account, key_epoch);
    let plain = Zeroizing::new(
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &sk,
            &encapped,
            &info,
            &ct,
            b"",
        )
        .ok()?,
    );
    let key: [u8; KEY_LEN] = plain.as_slice().try_into().ok()?;
    Some(Key::from_array(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_verify_and_resist_tampering() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        let public = keys.public_keys();
        public.verify().unwrap();
        assert_eq!(public.fingerprint(), keys.fingerprint());
        let round = PublicKeys::from_json(&public.to_json()).unwrap();
        assert_eq!(round, public);

        // Another account id, another key or another date breaks the self-signature.
        let mut other = public.clone();
        other.account = "acc_mallory".into();
        assert!(other.verify().is_err());
        let mallory = UserKeyset::generate("acc_mallory").unwrap().public_keys();
        let mut swapped = public.clone();
        swapped.enc_pub = mallory.enc_pub.clone();
        assert!(swapped.verify().is_err());
        let mut later = public.clone();
        later.created_at += 1;
        assert!(later.verify().is_err());
    }

    #[test]
    fn one_keyset_is_published_under_each_backends_account_id() {
        let keys = UserKeyset::generate("acc_01JALICE").unwrap();
        let cloud = keys.public_keys();
        let server = keys.public_keys_for("alice").unwrap();
        cloud.verify().unwrap();
        server.verify().unwrap();
        // The same keys, so the same fingerprint, under both ids.
        assert_eq!(cloud.enc_pub, server.enc_pub);
        assert_eq!(cloud.sig_pub, server.sig_pub);
        assert_eq!(cloud.fingerprint(), server.fingerprint());
        // A signature for one id never verifies for the other.
        let mut moved = cloud.clone();
        moved.account = "alice".into();
        assert!(moved.verify().is_err());
        let mut back = server.clone();
        back.account = "acc_01JALICE".into();
        assert!(back.verify().is_err());
        assert_ne!(cloud.sig, server.sig);
        assert!(keys.public_keys_for("with space").is_err());
        // The keyset under the other id signs as that id.
        let as_server = keys.with_account("alice").unwrap();
        assert_eq!(as_server.public_keys(), server);
        assert_eq!(as_server.fingerprint(), keys.fingerprint());
    }

    #[test]
    fn fingerprints_are_six_groups_of_five_in_the_recovery_alphabet() {
        let fp = UserKeyset::generate("acc_alice").unwrap().fingerprint();
        let groups: Vec<&str> = fp.split('-').collect();
        assert_eq!(groups.len(), 6);
        for g in groups {
            assert_eq!(g.len(), 5);
            assert!(g.bytes().all(|b| crate::recovery::ALPHABET.contains(&b)));
        }
        let other = UserKeyset::generate("acc_alice").unwrap().fingerprint();
        assert_ne!(fp, other);
    }

    #[test]
    fn stored_keyset_round_trips() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        let back = UserKeyset::from_stored(&keys.to_stored()).unwrap();
        assert_eq!(back.public_keys(), keys.public_keys());
        assert!(UserKeyset::from_stored("{}").is_err());
        assert!(!format!("{keys:?}").contains(&b64_encode(keys.sig_sk.as_slice())));
    }

    #[test]
    fn wrapped_key_is_bound_to_vault_member_and_epoch() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let vk: Key = crate::crypto::random_key();
        let wrapped = wrap_vault_key(alice.enc_pub(), "vault-1", "acc_alice", 3, &vk).unwrap();
        let opened = unwrap_vault_key(&alice, &wrapped, "vault-1", 3).unwrap();
        assert_eq!(opened.as_slice(), vk.as_slice());
        // Wrong vault id in the HPKE info.
        assert!(unwrap_vault_key(&alice, &wrapped, "vault-2", 3).is_none());
        // Wrong epoch.
        assert!(unwrap_vault_key(&alice, &wrapped, "vault-1", 4).is_none());
        // Another member's key can't open it.
        assert!(unwrap_vault_key(&bob, &wrapped, "vault-1", 3).is_none());
        // Wrapped for Alice's public key but under Bob's name: Bob's entry can't reuse it.
        let for_bob_name = wrap_vault_key(alice.enc_pub(), "vault-1", "acc_bob", 3, &vk).unwrap();
        assert!(unwrap_vault_key(&alice, &for_bob_name, "vault-1", 3).is_none());
    }

    /// A 0.1 keyset: the same keys without X-Wing seeds.
    fn without_seeds(keys: &UserKeyset) -> UserKeyset {
        let mut old = keys.clone();
        old.set_seeds(Vec::new());
        old
    }

    #[test]
    fn v2_public_keys_carry_a_signed_kem_key() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        let public = keys.public_keys();
        public.verify().unwrap();
        assert!(public.has_kem());
        let kem_pub = b64_decode(public.kem_pub.as_ref().unwrap()).unwrap();
        assert_eq!(kem_pub.len(), xwing::XWING_PK_LEN);
        assert_eq!(kem_pub.as_slice(), keys.kem_pub().unwrap().as_slice());
        // The fingerprint stays the 0.1 one (enc_pub and sig_pub only).
        assert_eq!(
            public.fingerprint(),
            without_seeds(&keys).public_keys().fingerprint()
        );

        // Another person's kem_pub under this sig2, or no sig2: the kem key is ignored, the
        // 0.1 part still verifies.
        let mallory = UserKeyset::generate("acc_alice").unwrap().public_keys();
        let mut swapped = public.clone();
        swapped.kem_pub = mallory.kem_pub.clone();
        swapped.verify().unwrap();
        assert!(!swapped.has_kem());
        assert!(swapped.verified_kem_pub().is_none());
        let mut unsigned = public.clone();
        unsigned.sig2 = None;
        assert!(!unsigned.has_kem());
        let mut garbage = public.clone();
        garbage.kem_pub = Some("AAAA".into());
        assert!(!garbage.has_kem());
        // sig2 binds the account id and the date like sig.
        let mut moved = public.clone();
        moved.sig = keys.public_keys_for("acc_bob").unwrap().sig;
        moved.account = "acc_bob".into();
        moved.verify().unwrap();
        assert!(!moved.has_kem());
        let mut later = public.clone();
        later.created_at += 1;
        assert!(!later.has_kem());
        // A sig2 doesn't stand in for sig.
        let mut no_sig = public.clone();
        no_sig.sig = public.sig2.clone().unwrap();
        assert!(no_sig.verify().is_err());
        assert!(!no_sig.has_kem());
        // Per backend id too.
        let server = keys.public_keys_for("alice").unwrap();
        assert!(server.has_kem());
        assert_eq!(server.kem_pub, public.kem_pub);
        assert_ne!(server.sig2, public.sig2);

        // 0.1 keys (no kem_pub) verify as before and have no kem.
        let old = without_seeds(&keys).public_keys();
        old.verify().unwrap();
        assert!(old.kem_pub.is_none() && old.sig2.is_none());
        assert!(!old.has_kem());
        assert!(all_have_kem(&[public.clone()]));
        assert!(!all_have_kem(&[public.clone(), old.clone()]));
        assert!(all_have_kem(&[]));
    }

    /// `PublicKeys` and the stored keyset as Passyble 0.1.4 declares them.
    #[derive(Serialize, Deserialize)]
    struct PublicKeys014 {
        account: String,
        enc_pub: String,
        sig_pub: String,
        created_at: i64,
        sig: String,
    }

    #[derive(Deserialize)]
    struct StoredKeyset014 {
        v: u32,
        account: String,
        created_at: i64,
        enc_sk: String,
        sig_sk: String,
    }

    #[test]
    fn old_clients_read_v2_keys_and_new_clients_read_old_ones() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        let v2 = keys.public_keys();
        // 0.1.4 ignores the new fields and its signature check still passes.
        let seen: PublicKeys014 = serde_json::from_str(&v2.to_json()).unwrap();
        let as_old = PublicKeys {
            account: seen.account,
            enc_pub: seen.enc_pub,
            sig_pub: seen.sig_pub,
            created_at: seen.created_at,
            sig: seen.sig,
            kem_pub: None,
            sig2: None,
        };
        as_old.verify().unwrap();
        assert_eq!(as_old.fingerprint(), v2.fingerprint());
        // 0.1 JSON parses here, and writes back byte for byte (no null fields).
        let old_json = serde_json::to_string(&PublicKeys014 {
            account: as_old.account.clone(),
            enc_pub: as_old.enc_pub.clone(),
            sig_pub: as_old.sig_pub.clone(),
            created_at: as_old.created_at,
            sig: as_old.sig.clone(),
        })
        .unwrap();
        let parsed = PublicKeys::from_json(&old_json).unwrap();
        assert_eq!(parsed, as_old);
        assert_eq!(parsed.to_json(), old_json);
        assert!(v2.to_json().contains("\"kem_pub\"") && v2.to_json().contains("\"sig2\""));

        // The stored keyset keeps "v":1, so 0.1.4 still opens it (and ignores kem_seeds).
        let stored = keys.to_stored();
        let old: StoredKeyset014 = serde_json::from_str(&stored).unwrap();
        assert_eq!(old.v, 1);
        assert_eq!(old.account, "acc_alice");
        assert_eq!(old.created_at, keys.created_at);
        assert_eq!(key_bytes(&old.enc_sk).unwrap(), *keys.enc_sk);
        assert_eq!(key_bytes(&old.sig_sk).unwrap(), *keys.sig_sk);
        assert!(stored.contains("\"kem_seeds\""));
        // A 0.1 stored keyset (no kem_seeds) loads without seeds and writes back unchanged.
        let old_stored = without_seeds(&keys).to_stored();
        assert!(!old_stored.contains("kem_seeds"));
        let back = UserKeyset::from_stored(&old_stored).unwrap();
        assert!(!back.has_kem_seed());
        assert_eq!(*back.to_stored(), *old_stored);
        // Seeds round-trip; a damaged seed is refused like a damaged key.
        let back = UserKeyset::from_stored(&stored).unwrap();
        assert_eq!(back.public_keys(), keys.public_keys());
        let damaged = stored.replace("\"seed\":\"", "\"seed\":\"AA");
        assert!(UserKeyset::from_stored(&damaged).is_err());
        let v2_file = stored.replace("\"v\":1", "\"v\":2");
        assert!(UserKeyset::from_stored(&v2_file).is_err());
    }

    #[test]
    fn kem_seeds_are_random_and_independent_of_the_other_keys() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        let seed = *keys.kem_seeds[0].seed;
        assert_ne!(seed, *keys.enc_sk);
        assert_ne!(seed, *keys.sig_sk);
        assert_ne!(seed, [0u8; 32]);
        // The same 0.1 keys upgraded twice (two devices) get two different seeds: nothing in
        // them comes from enc_sk or sig_sk.
        let old = without_seeds(&keys);
        let mut a = old.clone();
        let mut b = old.clone();
        a.add_kem_seed();
        b.add_kem_seed();
        assert_ne!(*a.kem_seeds[0].seed, *b.kem_seeds[0].seed);
        assert_ne!(a.kem_pub(), b.kem_pub());
        let other = UserKeyset::generate("acc_alice").unwrap();
        assert_ne!(*other.kem_seeds[0].seed, seed);
        // A new seed becomes the current one even with the clock behind the newest.
        let mut c = keys.clone();
        c.kem_seeds[0].at = i64::MAX - 1;
        c.add_kem_seed();
        assert_eq!(c.kem_seeds.len(), 2);
        assert_eq!(c.kem_seeds[1].at, i64::MAX);
        assert_eq!(
            c.kem_pub().unwrap().as_slice(),
            xwing::public_key(&c.kem_seeds[1].seed).as_slice()
        );
        // At most MAX_KEM_SEEDS, the newest kept.
        let mut many = keys.clone();
        for _ in 0..MAX_KEM_SEEDS + 3 {
            many.add_kem_seed();
        }
        assert_eq!(many.kem_seeds.len(), MAX_KEM_SEEDS);
        assert!(many.kem_seeds.iter().all(|s| *s.seed != seed));
    }

    #[test]
    fn seeds_two_devices_add_at_once_are_both_kept() {
        use crate::settings::VaultSettings;
        let key = "account.keys.v1.0123456789abcdef0123456789abcdef";
        let old = without_seeds(&UserKeyset::generate("acc_alice").unwrap());
        let mut base = VaultSettings::default();
        base.set(key, Some(old.to_stored().to_string()), 10, "phone");
        // Both devices upgrade before seeing each other's change.
        let (mut a, mut b) = (old.clone(), old.clone());
        a.add_kem_seed();
        b.add_kem_seed();
        let mut on_a = base.clone();
        on_a.set(key, Some(a.to_stored().to_string()), 20, "laptop");
        let mut on_b = base.clone();
        on_b.set(key, Some(b.to_stored().to_string()), 21, "phone");
        let mut ab = on_a.clone();
        ab.merge(&on_b);
        let mut ba = on_b.clone();
        ba.merge(&on_a);
        assert_eq!(ab, ba);
        let merged = UserKeyset::from_stored(ab.get(key).unwrap()).unwrap();
        assert_eq!(merged.kem_seeds.len(), 2);
        let seeds: Vec<_> = merged.kem_seeds.iter().map(|s| *s.seed).collect();
        assert!(seeds.contains(&a.kem_seeds[0].seed) && seeds.contains(&b.kem_seeds[0].seed));
        // Idempotent, and an old copy without seeds (0.1.4 wrote it later) takes nothing away.
        let mut again = ab.clone();
        again.merge(&ab);
        again.merge(&on_a);
        again.merge(&base);
        assert_eq!(again, ab);
        let mut old_later = base.clone();
        old_later.set(
            key,
            Some(old.to_stored().to_string() + " "),
            30,
            "old-tablet",
        );
        let mut with_old = ab.clone();
        with_old.merge(&old_later);
        let after = UserKeyset::from_stored(with_old.get(key).unwrap()).unwrap();
        assert_eq!(after.kem_seeds.len(), 2);
        // What each device sealed to before the merge opens after it.
        let wrap_a = hybrid_seal(&a.public_keys(), b"i", b"", b"to a").unwrap();
        let wrap_b = hybrid_seal(&b.public_keys(), b"i", b"", b"to b").unwrap();
        assert_eq!(
            hybrid_open(&merged, &wrap_a, b"i", b"").unwrap().as_slice(),
            b"to a"
        );
        assert_eq!(
            hybrid_open(&merged, &wrap_b, b"i", b"").unwrap().as_slice(),
            b"to b"
        );
        // The merged current seed differs from what one of them published: republish.
        assert!(a.needs_publish(Some(b.public_keys())));
        let current = merged.public_keys();
        assert!(!merged.needs_publish(Some(current.clone())));
        assert!(
            merged.needs_publish(Some(a.public_keys()))
                || merged.needs_publish(Some(b.public_keys()))
        );
        // Another keyset under the same setting key (replaced keys): the later version wins.
        let replaced = UserKeyset::generate("acc_alice").unwrap();
        let mut on_c = base.clone();
        on_c.set(key, Some(replaced.to_stored().to_string()), 40, "laptop");
        let mut ac = ab.clone();
        ac.merge(&on_c);
        assert_eq!(ac.get(key), on_c.get(key));
    }

    #[test]
    fn needs_publish_tracks_the_current_key() {
        let keys = UserKeyset::generate("acc_alice").unwrap();
        assert!(keys.needs_publish(None));
        assert!(!keys.needs_publish(Some(keys.public_keys())));
        let old = without_seeds(&keys);
        assert!(keys.needs_publish(Some(old.public_keys())));
        assert!(!old.needs_publish(Some(old.public_keys())));
        let mut rotated = keys.clone();
        rotated.add_kem_seed();
        assert!(rotated.needs_publish(Some(keys.public_keys())));
        let mut unsigned = keys.public_keys();
        unsigned.sig2 = None;
        assert!(keys.needs_publish(Some(unsigned)));
        let other = UserKeyset::generate("acc_alice").unwrap();
        assert!(keys.needs_publish(Some(other.public_keys())));
    }

    #[test]
    fn hybrid_wraps_pick_xwing_when_the_keys_have_it() {
        let alice = UserKeyset::generate("acc_alice").unwrap();
        let bob = UserKeyset::generate("acc_bob").unwrap();
        let wrap = hybrid_seal(&alice.public_keys(), b"pass/test/v1", b"aad", b"secret").unwrap();
        assert_eq!(wrap.suite, WrapSuite::Xwing);
        assert_eq!(b64_decode(&wrap.enc).unwrap().len(), xwing::XWING_CT_LEN);
        let json = serde_json::to_value(&wrap).unwrap();
        assert_eq!(json["suite"], "xwing");
        assert_eq!(json["v"], 1);
        assert_eq!(serde_json::from_value::<HybridWrap>(json).unwrap(), wrap);
        let open =
            |k: &UserKeyset, w: &HybridWrap, info: &[u8], aad: &[u8]| hybrid_open(k, w, info, aad);
        assert_eq!(
            open(&alice, &wrap, b"pass/test/v1", b"aad")
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(open(&bob, &wrap, b"pass/test/v1", b"aad").is_none());
        assert!(open(&alice, &wrap, b"pass/test/v2", b"aad").is_none());
        assert!(open(&alice, &wrap, b"pass/test/v1", b"other").is_none());
        // Tampering: the ciphertext, the encapsulation, the suite tag or the version.
        let mut bad = wrap.clone();
        let mut ct = b64_decode(&bad.ct).unwrap();
        ct[0] ^= 1;
        bad.ct = b64_encode(&ct);
        assert!(open(&alice, &bad, b"pass/test/v1", b"aad").is_none());
        let mut bad = wrap.clone();
        let mut enc = b64_decode(&bad.enc).unwrap();
        enc[100] ^= 1;
        bad.enc = b64_encode(&enc);
        assert!(open(&alice, &bad, b"pass/test/v1", b"aad").is_none());
        let mut bad = wrap.clone();
        bad.suite = WrapSuite::X25519;
        assert!(open(&alice, &bad, b"pass/test/v1", b"aad").is_none());
        let mut bad = wrap.clone();
        bad.v = 2;
        assert!(open(&alice, &bad, b"pass/test/v1", b"aad").is_none());
        assert!(
            serde_json::from_str::<HybridWrap>(r#"{"v":1,"suite":"rsa","enc":"","ct":""}"#)
                .is_err()
        );

        // A person on 0.1 (no kem_pub): the classic suite, opened by the same call.
        let old = without_seeds(&bob);
        let classic = hybrid_seal(&old.public_keys(), b"pass/test/v1", b"aad", b"secret").unwrap();
        assert_eq!(classic.suite, WrapSuite::X25519);
        assert_eq!(serde_json::to_value(&classic).unwrap()["suite"], "x25519");
        assert_eq!(
            open(&bob, &classic, b"pass/test/v1", b"aad")
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert_eq!(
            open(&old, &classic, b"pass/test/v1", b"aad")
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(open(&alice, &classic, b"pass/test/v1", b"aad").is_none());
        assert!(open(&bob, &classic, b"pass/test/v1", b"other").is_none());
        let mut bad = classic.clone();
        bad.suite = WrapSuite::Xwing;
        assert!(open(&bob, &bad, b"pass/test/v1", b"aad").is_none());
        // A forged kem_pub (no valid sig2) is not used: classic suite.
        let mut forged = old.public_keys();
        forged.kem_pub = alice.public_keys().kem_pub;
        forged.sig2 = alice.public_keys().sig2;
        assert_eq!(
            hybrid_seal(&forged, b"i", b"", b"x").unwrap().suite,
            WrapSuite::X25519
        );
        // Keys that don't verify get nothing.
        let mut broken = alice.public_keys();
        broken.created_at += 1;
        assert!(hybrid_seal(&broken, b"i", b"", b"x").is_err());

        // After a rotation the older seed still opens what was sealed to it.
        let mut rotated = alice.clone();
        rotated.add_kem_seed();
        assert_ne!(rotated.public_keys().kem_pub, alice.public_keys().kem_pub);
        assert_eq!(
            open(&rotated, &wrap, b"pass/test/v1", b"aad")
                .unwrap()
                .as_slice(),
            b"secret"
        );
        let fresh = hybrid_seal(&rotated.public_keys(), b"i", b"", b"new").unwrap();
        assert!(open(&alice, &fresh, b"i", b"").is_none());
        assert_eq!(
            open(&rotated, &fresh, b"i", b"").unwrap().as_slice(),
            b"new"
        );
    }

    #[test]
    fn ids_are_checked() {
        assert!(valid_id("acc_01HZY"));
        assert!(!valid_id(""));
        assert!(!valid_id("with space"));
        assert!(!valid_id(&"a".repeat(MAX_ID_LEN + 1)));
        assert!(UserKeyset::generate("bad id").is_err());
    }
}
