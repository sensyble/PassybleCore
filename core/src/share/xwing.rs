//! X-Wing, the hybrid post-quantum KEM of ML-KEM-768 and X25519 (draft-connolly-cfrg-xwing-kem),
//! and HPKE base mode with it (RFC 9180 key schedule; KEM 0x647A "MLKEM768-X25519" of
//! draft-ietf-hpke-pq), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! A wrap stays secret while either ML-KEM-768 or X25519 holds, so ciphertexts recorded today are
//! not opened by a future quantum computer ("harvest now, decrypt later"). The private key is a
//! 32-byte seed; the ML-KEM and X25519 keys are expanded from it with SHAKE256 when needed and
//! wiped after use. ML-KEM is Cryspen's formally verified `libcrux-ml-kem`, SHA-3 its `libcrux-sha3`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768KeyPair, MlKem768PublicKey};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

/// Bytes of an X-Wing private key (a seed).
pub(crate) const XWING_SEED_LEN: usize = 32;
/// Bytes of an X-Wing public key: ML-KEM-768's 1184 and X25519's 32.
pub(crate) const XWING_PK_LEN: usize = 1216;
/// Bytes of an X-Wing ciphertext (HPKE `enc`): ML-KEM-768's 1088 and X25519's 32.
pub(crate) const XWING_CT_LEN: usize = 1120;

const MLKEM_PK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;

/// `XWingLabel`: the six bytes `\./` `/^\`.
const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

/// The ML-KEM key pair and X25519 secret of an X-Wing seed, wiped on drop (libcrux wipes its
/// private key; `StaticSecret` wipes itself).
struct Expanded {
    mlkem: MlKem768KeyPair,
    sk_x: StaticSecret,
    pk_x: [u8; 32],
}

/// `expandDecapsulationKey`: SHAKE256(seed, 96); bytes 0..64 are ML-KEM-768's `d || z`, bytes
/// 64..96 the X25519 secret.
fn expand(seed: &[u8; XWING_SEED_LEN]) -> Expanded {
    let out = Zeroizing::new(libcrux_sha3::shake256::<96>(seed));
    let mut dz = Zeroizing::new([0u8; 64]);
    dz.copy_from_slice(&out[..64]);
    // libcrux wipes its by-value copy; `dz` wipes ours.
    let mlkem = mlkem768::generate_key_pair(*dz);
    let mut sk = Zeroizing::new([0u8; 32]);
    sk.copy_from_slice(&out[64..]);
    let sk_x = StaticSecret::from(*sk);
    let pk_x = XPublic::from(&sk_x).to_bytes();
    Expanded { mlkem, sk_x, pk_x }
}

/// The X-Wing public key of `seed`: `pk_M || pk_X`, 1216 bytes.
pub(crate) fn public_key(seed: &[u8; XWING_SEED_LEN]) -> Box<[u8; XWING_PK_LEN]> {
    let e = expand(seed);
    let mut pk = Box::new([0u8; XWING_PK_LEN]);
    pk[..MLKEM_PK_LEN].copy_from_slice(e.mlkem.pk());
    pk[MLKEM_PK_LEN..].copy_from_slice(&e.pk_x);
    pk
}

/// Whether `pk` is a usable X-Wing public key: 1216 bytes whose ML-KEM part passes FIPS 203's
/// encapsulation key check (every coefficient below q).
pub(crate) fn valid_public_key(pk: &[u8]) -> bool {
    pk.len() == XWING_PK_LEN
        && MlKem768PublicKey::try_from(&pk[..MLKEM_PK_LEN])
            .is_ok_and(|m| mlkem768::validate_public_key(&m))
}

/// The combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
fn combiner(ss_m: &[u8; 32], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(32 * 4 + XWING_LABEL.len()));
    input.extend_from_slice(ss_m);
    input.extend_from_slice(ss_x);
    input.extend_from_slice(ct_x);
    input.extend_from_slice(pk_x);
    input.extend_from_slice(XWING_LABEL);
    Zeroizing::new(libcrux_sha3::sha256(&input))
}

/// `EncapsulateDerand`: `eseed[0..32]` is ML-KEM's encapsulation randomness, `eseed[32..64]` the
/// ephemeral X25519 secret. Returns the shared secret and the 1120-byte ciphertext; `None` for a
/// public key that isn't valid.
pub(crate) fn encapsulate_derand(
    pk: &[u8],
    eseed: &[u8; 64],
) -> Option<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    if !valid_public_key(pk) {
        return None;
    }
    let pk_m = MlKem768PublicKey::try_from(&pk[..MLKEM_PK_LEN]).ok()?;
    let mut pk_x = [0u8; 32];
    pk_x.copy_from_slice(&pk[MLKEM_PK_LEN..]);
    let mut m = Zeroizing::new([0u8; 32]);
    m.copy_from_slice(&eseed[..32]);
    let (ct_m, ss_m) = mlkem768::encapsulate(&pk_m, *m);
    let ss_m = Zeroizing::new(ss_m);
    let mut ek = Zeroizing::new([0u8; 32]);
    ek.copy_from_slice(&eseed[32..]);
    let ek_x = StaticSecret::from(*ek);
    let ct_x = XPublic::from(&ek_x).to_bytes();
    let ss_x = ek_x.diffie_hellman(&XPublic::from(pk_x));
    let ss = combiner(&ss_m, ss_x.as_bytes(), &ct_x, &pk_x);
    let mut ct = Vec::with_capacity(XWING_CT_LEN);
    ct.extend_from_slice(ct_m.as_ref());
    ct.extend_from_slice(&ct_x);
    Some((ss, ct))
}

/// `Encapsulate` with fresh randomness from the OS.
pub(crate) fn encapsulate(pk: &[u8]) -> Option<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let eseed = Zeroizing::new(crate::crypto::random_bytes::<64>());
    encapsulate_derand(pk, &eseed)
}

/// `Decapsulate`: the shared secret of `ct` for `seed`; `None` only for a ciphertext of the wrong
/// length (a damaged one gives ML-KEM's implicit-rejection secret, which then opens nothing).
pub(crate) fn decapsulate(seed: &[u8; XWING_SEED_LEN], ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    if ct.len() != XWING_CT_LEN {
        return None;
    }
    let e = expand(seed);
    let ct_m = MlKem768Ciphertext::try_from(&ct[..MLKEM_CT_LEN]).ok()?;
    let mut ct_x = [0u8; 32];
    ct_x.copy_from_slice(&ct[MLKEM_CT_LEN..]);
    let ss_m = Zeroizing::new(mlkem768::decapsulate(e.mlkem.private_key(), &ct_m));
    let ss_x = e.sk_x.diffie_hellman(&XPublic::from(ct_x));
    Some(combiner(&ss_m, ss_x.as_bytes(), &ct_x, &e.pk_x))
}

// HPKE (RFC 9180) base mode with KEM 0x647A, KDF 0x0001 (HKDF-SHA256), AEAD 0x0003
// (ChaCha20-Poly1305). The KEM's shared secret goes into the key schedule as is.

/// `suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
const SUITE_ID: &[u8; 10] = b"HPKE\x64\x7a\x00\x01\x00\x03";
const MODE_BASE: u8 = 0x00;

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
    let mut labeled = Zeroizing::new(Vec::with_capacity(
        7 + SUITE_ID.len() + label.len() + ikm.len(),
    ));
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    Hkdf::<Sha256>::new(Some(salt), &labeled)
}

fn labeled_expand(prk: &Hkdf<Sha256>, label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut labeled = Vec::with_capacity(2 + 7 + SUITE_ID.len() + label.len() + info.len());
    labeled.extend_from_slice(&(out.len() as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    prk.expand(&labeled, out)
        .expect("HPKE lengths are far below HKDF-SHA256's limit");
}

/// The `extract` half of LabeledExtract as a 32-byte value (psk_id_hash, info_hash).
fn labeled_extract_bytes(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled = Vec::with_capacity(7 + SUITE_ID.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// An HPKE encryption context: the AEAD key, the base nonce and the sequence number (and, for
/// the test vectors, the exporter secret, which Passyble doesn't use). Wiped on drop.
pub(crate) struct Context {
    key: Zeroizing<[u8; 32]>,
    base_nonce: [u8; 12],
    #[cfg(test)]
    exporter: Zeroizing<[u8; 32]>,
    seq: u64,
}

impl Context {
    /// `KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "")`.
    fn new(shared_secret: &[u8; 32], info: &[u8]) -> Context {
        let psk_id_hash = labeled_extract_bytes(b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract_bytes(b"", b"info_hash", info);
        let mut ctx = Vec::with_capacity(65);
        ctx.push(MODE_BASE);
        ctx.extend_from_slice(&psk_id_hash);
        ctx.extend_from_slice(&info_hash);
        let secret = labeled_extract(shared_secret, b"secret", b"");
        let mut key = Zeroizing::new([0u8; 32]);
        let mut base_nonce = [0u8; 12];
        labeled_expand(&secret, b"key", &ctx, key.as_mut_slice());
        labeled_expand(&secret, b"base_nonce", &ctx, &mut base_nonce);
        #[cfg(test)]
        let exporter = {
            let mut exporter = Zeroizing::new([0u8; 32]);
            labeled_expand(&secret, b"exp", &ctx, exporter.as_mut_slice());
            exporter
        };
        Context {
            key,
            base_nonce,
            #[cfg(test)]
            exporter,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.base_nonce;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    pub(crate) fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Option<Vec<u8>> {
        let aead = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(self.key.as_slice()));
        let ct = aead
            .encrypt(
                chacha20poly1305::Nonce::from_slice(&self.nonce()),
                Payload { msg: pt, aad },
            )
            .ok()?;
        self.seq = self.seq.checked_add(1)?;
        Some(ct)
    }

    pub(crate) fn open(&mut self, aad: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let aead = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(self.key.as_slice()));
        let pt = aead
            .decrypt(
                chacha20poly1305::Nonce::from_slice(&self.nonce()),
                Payload { msg: ct, aad },
            )
            .ok()?;
        self.seq = self.seq.checked_add(1)?;
        Some(Zeroizing::new(pt))
    }

    /// `Context.Export(exporter_context, L)`.
    #[cfg(test)]
    pub(crate) fn export(&self, exporter_context: &[u8], out: &mut [u8]) {
        let prk = Hkdf::<Sha256>::from_prk(self.exporter.as_slice()).expect("32-byte PRK");
        labeled_expand(&prk, b"sec", exporter_context, out);
    }

    #[cfg(test)]
    pub(crate) fn parts(&self) -> ([u8; 32], [u8; 12], [u8; 32]) {
        (*self.key, self.base_nonce, *self.exporter)
    }
}

/// `SetupBaseS` with the encapsulation randomness `eseed`: (enc, context). For the test vectors.
#[cfg(test)]
pub(crate) fn setup_sender_derand(
    pk: &[u8],
    info: &[u8],
    eseed: &[u8; 64],
) -> Option<(Vec<u8>, Context)> {
    let (ss, enc) = encapsulate_derand(pk, eseed)?;
    Some((enc, Context::new(&ss, info)))
}

/// `SetupBaseR`: the context for `enc` and the recipient's seed.
pub(crate) fn setup_receiver(
    seed: &[u8; XWING_SEED_LEN],
    enc: &[u8],
    info: &[u8],
) -> Option<Context> {
    let ss = decapsulate(seed, enc)?;
    Some(Context::new(&ss, info))
}

/// Single-shot HPKE seal to the X-Wing public key `pk`: (enc, ciphertext); `None` for a public
/// key that isn't valid.
pub(crate) fn seal(pk: &[u8], info: &[u8], aad: &[u8], pt: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (ss, enc) = encapsulate(pk)?;
    let ct = Context::new(&ss, info).seal(aad, pt)?;
    Some((enc, ct))
}

/// Opens a [`seal`] with the recipient's seed; `None` if it doesn't open.
pub(crate) fn open(
    seed: &[u8; XWING_SEED_LEN],
    info: &[u8],
    aad: &[u8],
    enc: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    setup_receiver(seed, enc, info)?.open(aad, ct)
}

/// HPKE `DeriveKeyPair(ikm)` of draft-ietf-hpke-pq for this KEM: the X-Wing seed
/// `SHAKE256(ikm || "HPKE-v1" || "KEM\x64\x7a" || I2OSP(13, 2) || "DeriveKeyPair" || I2OSP(32, 2))`.
/// Only the test vectors use it: Passyble's seeds come straight from the OS random generator.
#[cfg(test)]
pub(crate) fn derive_key_pair(ikm: &[u8]) -> [u8; XWING_SEED_LEN] {
    let mut labeled = ikm.to_vec();
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(b"KEM\x64\x7a");
    labeled.extend_from_slice(&13u16.to_be_bytes());
    labeled.extend_from_slice(b"DeriveKeyPair");
    labeled.extend_from_slice(&32u16.to_be_bytes());
    libcrux_sha3::shake256::<32>(&labeled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../../tests/xwing_vectors.json");

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::Digest;
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    #[test]
    fn xwing_matches_the_drafts_vectors() {
        let v = vectors();
        let cases = v["xwing"]["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for c in cases {
            let s = |k: &str| c[k].as_str().unwrap();
            let seed: [u8; 32] = arr(s("seed"));
            let pk = public_key(&seed);
            assert_eq!(pk.as_slice(), hex(s("pk")).as_slice());
            assert!(valid_public_key(pk.as_slice()));
            let eseed: [u8; 64] = arr(s("eseed"));
            let (ss, ct) = encapsulate_derand(pk.as_slice(), &eseed).unwrap();
            assert_eq!(ct, hex(s("ct")));
            assert_eq!(ss.as_slice(), hex(s("ss")).as_slice());
            assert_eq!(decapsulate(&seed, &ct).unwrap().as_slice(), ss.as_slice());
        }
    }

    #[test]
    fn mlkem768_matches_nists_acvp_vectors() {
        let v = vectors();
        let m = &v["mlkem768"];
        let keygen = m["keygen"].as_array().unwrap();
        assert_eq!(keygen.len(), 25);
        for t in keygen {
            let mut dz = [0u8; 64];
            dz[..32].copy_from_slice(&hex(t["d"].as_str().unwrap()));
            dz[32..].copy_from_slice(&hex(t["z"].as_str().unwrap()));
            let kp = mlkem768::generate_key_pair(dz);
            assert_eq!(sha256_hex(kp.pk()), t["ek_sha256"].as_str().unwrap());
            assert_eq!(sha256_hex(kp.sk()), t["dk_sha256"].as_str().unwrap());
        }
        let encaps = m["encaps"].as_array().unwrap();
        assert_eq!(encaps.len(), 10);
        for t in encaps {
            let ek =
                MlKem768PublicKey::try_from(hex(t["ek"].as_str().unwrap()).as_slice()).unwrap();
            let (c, k) = mlkem768::encapsulate(&ek, arr(t["m"].as_str().unwrap()));
            assert_eq!(sha256_hex(c.as_ref()), t["c_sha256"].as_str().unwrap());
            assert_eq!(k.as_slice(), hex(t["k"].as_str().unwrap()).as_slice());
        }
        let decaps = m["decaps"].as_array().unwrap();
        assert_eq!(decaps.len(), 10);
        for t in decaps {
            // Half of them have a modified ciphertext: the result is the implicit-rejection key.
            let dk = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::try_from(
                hex(t["dk"].as_str().unwrap()).as_slice(),
            )
            .unwrap();
            let c = MlKem768Ciphertext::try_from(hex(t["c"].as_str().unwrap()).as_slice()).unwrap();
            let k = mlkem768::decapsulate(&dk, &c);
            assert_eq!(k.as_slice(), hex(t["k"].as_str().unwrap()).as_slice());
        }
        let checks = m["ek_check"].as_array().unwrap();
        assert_eq!(checks.len(), 10);
        let mut invalid = 0;
        for t in checks {
            let ek =
                MlKem768PublicKey::try_from(hex(t["ek"].as_str().unwrap()).as_slice()).unwrap();
            let passed = t["passed"].as_bool().unwrap();
            assert_eq!(mlkem768::validate_public_key(&ek), passed);
            // The same check guards X-Wing public keys.
            let mut xpk = ek.as_ref().to_vec();
            xpk.extend_from_slice(&[9u8; 32]);
            assert_eq!(valid_public_key(&xpk), passed);
            invalid += usize::from(!passed);
        }
        assert_eq!(invalid, 5);
    }

    #[test]
    fn hpke_matches_the_hpke_pq_vectors() {
        let v = vectors();
        let cases = v["hpke"]["vectors"].as_array().unwrap();
        assert_eq!(cases.len(), 1);
        let c = &cases[0];
        let s = |k: &str| c[k].as_str().unwrap();
        assert_eq!(
            (
                c["mode"].as_u64(),
                c["kem_id"].as_u64(),
                c["kdf_id"].as_u64(),
                c["aead_id"].as_u64()
            ),
            (Some(0), Some(0x647a), Some(1), Some(3))
        );
        assert_eq!(hex(s("suite_id")), SUITE_ID.to_vec());
        let seed = derive_key_pair(&hex(s("ikmR")));
        assert_eq!(seed.to_vec(), hex(s("skRm")));
        assert_eq!(public_key(&seed).to_vec(), hex(s("pkRm")));
        let info = hex(s("info"));
        let (enc, mut sender) =
            setup_sender_derand(&hex(s("pkRm")), &info, &arr(s("ikmE"))).unwrap();
        assert_eq!(enc, hex(s("enc")));
        assert_eq!(
            decapsulate(&seed, &enc).unwrap().to_vec(),
            hex(s("shared_secret"))
        );
        let mut receiver = setup_receiver(&seed, &enc, &info).unwrap();
        let (key, base_nonce, exporter) = receiver.parts();
        assert_eq!(key.to_vec(), hex(s("key")));
        assert_eq!(base_nonce.to_vec(), hex(s("base_nonce")));
        assert_eq!(exporter.to_vec(), hex(s("exporter_secret")));
        let encryptions = c["encryptions"].as_array().unwrap();
        assert_eq!(encryptions.len(), 10);
        for e in encryptions {
            let (aad, pt) = (
                hex(e["aad"].as_str().unwrap()),
                hex(e["pt"].as_str().unwrap()),
            );
            assert_eq!(sender.nonce().to_vec(), hex(e["nonce"].as_str().unwrap()));
            let ct = sender.seal(&aad, &pt).unwrap();
            assert_eq!(ct, hex(e["ct"].as_str().unwrap()));
            assert_eq!(receiver.open(&aad, &ct).unwrap().to_vec(), pt);
        }
        for x in c["exports"].as_array().unwrap() {
            let mut out = vec![0u8; x["L"].as_u64().unwrap() as usize];
            receiver.export(&hex(x["exporter_context"].as_str().unwrap()), &mut out);
            assert_eq!(out, hex(x["exported_value"].as_str().unwrap()));
        }
    }

    #[test]
    fn seal_round_trips_and_resists_tampering() {
        let seed: [u8; 32] = crate::crypto::random_bytes();
        let pk = public_key(&seed);
        let (enc, ct) = seal(pk.as_slice(), b"info", b"aad", b"vault key").unwrap();
        assert_eq!(enc.len(), XWING_CT_LEN);
        assert_eq!(ct.len(), b"vault key".len() + 16);
        assert_eq!(
            open(&seed, b"info", b"aad", &enc, &ct).unwrap().as_slice(),
            b"vault key"
        );
        // Another info, aad, key, or a flipped bit anywhere opens nothing.
        assert!(open(&seed, b"other", b"aad", &enc, &ct).is_none());
        assert!(open(&seed, b"info", b"other", &enc, &ct).is_none());
        let other: [u8; 32] = crate::crypto::random_bytes();
        assert!(open(&other, b"info", b"aad", &enc, &ct).is_none());
        for i in [0, 500, MLKEM_CT_LEN - 1, MLKEM_CT_LEN, XWING_CT_LEN - 1] {
            let mut bad = enc.clone();
            bad[i] ^= 1;
            assert!(
                open(&seed, b"info", b"aad", &bad, &ct).is_none(),
                "enc byte {i}"
            );
        }
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(open(&seed, b"info", b"aad", &enc, &bad).is_none());
        assert!(open(&seed, b"info", b"aad", &enc[1..], &ct).is_none());
        // A public key of the wrong size or with an out-of-range coefficient is refused.
        assert!(seal(&pk[1..], b"info", b"", b"x").is_none());
        let mut bad_pk = pk.to_vec();
        bad_pk[0] = 0xff;
        bad_pk[1] = 0xff;
        assert!(seal(&bad_pk, b"info", b"", b"x").is_none());
        // Each seal is fresh.
        let (enc2, ct2) = seal(pk.as_slice(), b"info", b"aad", b"vault key").unwrap();
        assert_ne!(enc, enc2);
        assert_ne!(ct, ct2);
    }
}
