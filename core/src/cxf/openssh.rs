//! SSH private keys between the two forms the Credential Exchange Format and Passyble use: CXF
//! carries PKCS#8 DER, Passyble stores the OpenSSH text form (`-----BEGIN OPENSSH PRIVATE KEY-----`).
//! Ed25519, ECDSA P-256 and RSA, unencrypted only. Also the public key line and the `SHA256:`
//! fingerprint, as `ssh-keygen -y` and `ssh-keygen -l` print them.
//!
//! TODO(A3): once `crate::ssh` parses and writes OpenSSH keys, use it here and drop the copy.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// DER contents of the algorithm OIDs.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// A private key in a form both directions share. Secret: zeroized on drop.
pub(crate) enum SshKey {
    Ed25519 {
        seed: Zeroizing<[u8; 32]>,
    },
    P256 {
        scalar: Zeroizing<Vec<u8>>,
    },
    /// Unsigned big-endian integers without leading zeros.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        d: Zeroizing<Vec<u8>>,
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
        iqmp: Zeroizing<Vec<u8>>,
    },
}

/// Why a key can't be converted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SshKeyError {
    /// Protected with a passphrase.
    Encrypted,
    /// Another algorithm or curve.
    Unsupported,
    /// Not readable as the form it claims to be.
    Damaged,
}

/// What Passyble stores for a key ([`crate::model::SshKeyData`]).
pub(crate) struct OpenSshForm {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub fingerprint: String,
    /// `ed25519`, `ecdsa-p256`, `rsa-2048`...
    pub key_type: String,
}

impl SshKey {
    /// The SSH algorithm name: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`.
    pub fn algorithm(&self) -> &'static str {
        match self {
            SshKey::Ed25519 { .. } => "ssh-ed25519",
            SshKey::P256 { .. } => "ecdsa-sha2-nistp256",
            SshKey::Rsa { .. } => "ssh-rsa",
        }
    }

    /// Passyble's [`crate::model::SshKeyData::key_type`].
    pub fn key_type(&self) -> String {
        match self {
            SshKey::Ed25519 { .. } => "ed25519".into(),
            SshKey::P256 { .. } => "ecdsa-p256".into(),
            SshKey::Rsa { n, .. } => format!("rsa-{}", bit_len(n)),
        }
    }

    /// The SSH public key blob.
    pub fn public_blob(&self) -> Result<Vec<u8>, SshKeyError> {
        let mut out = Vec::new();
        match self {
            SshKey::Ed25519 { seed } => {
                let public = ed25519_dalek::SigningKey::from_bytes(seed)
                    .verifying_key()
                    .to_bytes();
                put_string(&mut out, b"ssh-ed25519");
                put_string(&mut out, &public);
            }
            SshKey::P256 { scalar } => {
                put_string(&mut out, b"ecdsa-sha2-nistp256");
                put_string(&mut out, b"nistp256");
                put_string(&mut out, &p256_point(scalar)?);
            }
            SshKey::Rsa { n, e, .. } => {
                put_string(&mut out, b"ssh-rsa");
                put_mpint(&mut out, e);
                put_mpint(&mut out, n);
            }
        }
        Ok(out)
    }

    /// PKCS#8 `PrivateKeyInfo` DER (RFC 5208 / RFC 8410), as CXF's `ssh-key.privateKey` holds it.
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
        match self {
            SshKey::Ed25519 { seed } => {
                let mut inner = Vec::new();
                push_tlv(&mut inner, 0x04, &seed[..]);
                Ok(Zeroizing::new(private_key_info(
                    &algorithm_id(OID_ED25519, None),
                    &inner,
                )))
            }
            SshKey::P256 { scalar } => {
                let key = p256::ecdsa::SigningKey::from_slice(scalar)
                    .map_err(|_| SshKeyError::Damaged)?;
                let der = key.to_pkcs8_der().map_err(|_| SshKeyError::Damaged)?;
                Ok(Zeroizing::new(der.as_bytes().to_vec()))
            }
            SshKey::Rsa {
                n,
                e,
                d,
                p,
                q,
                iqmp,
            } => {
                let dp = Zeroizing::new(big_mod(d, &minus_one(p)));
                let dq = Zeroizing::new(big_mod(d, &minus_one(q)));
                let mut body = Zeroizing::new(Vec::new());
                push_integer(&mut body, &[0]);
                for v in [
                    &n[..],
                    &e[..],
                    &d[..],
                    &p[..],
                    &q[..],
                    &dp[..],
                    &dq[..],
                    &iqmp[..],
                ] {
                    push_integer(&mut body, v);
                }
                let mut rsa = Zeroizing::new(Vec::new());
                push_tlv(&mut rsa, 0x30, &body);
                Ok(Zeroizing::new(private_key_info(
                    &algorithm_id(OID_RSA, Some(&[0x05, 0x00])),
                    &rsa,
                )))
            }
        }
    }

    /// Reads a PKCS#8 `PrivateKeyInfo` (v1 or v2) DER.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, SshKeyError> {
        let (tag, body, rest) = read_tlv(der).ok_or(SshKeyError::Damaged)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(SshKeyError::Damaged);
        }
        let (_version, body) = expect(body, 0x02)?;
        let (alg, body) = expect(body, 0x30)?;
        let (private, _) = expect(body, 0x04)?;
        let (oid, params) = expect(alg, 0x06)?;
        if oid == OID_ED25519 {
            let (seed, _) = expect(private, 0x04)?;
            let seed: [u8; 32] = seed.try_into().map_err(|_| SshKeyError::Damaged)?;
            return Ok(SshKey::Ed25519 {
                seed: Zeroizing::new(seed),
            });
        }
        if oid == OID_EC_PUBLIC_KEY {
            let (curve, _) = expect(params, 0x06)?;
            if curve != OID_P256 {
                return Err(SshKeyError::Unsupported);
            }
            let key =
                p256::ecdsa::SigningKey::from_pkcs8_der(der).map_err(|_| SshKeyError::Damaged)?;
            return Ok(SshKey::P256 {
                scalar: Zeroizing::new(key.to_bytes().to_vec()),
            });
        }
        if oid == OID_RSA {
            return rsa_from_pkcs1(private);
        }
        Err(SshKeyError::Unsupported)
    }

    /// Reads Passyble's stored text: the OpenSSH form, a PKCS#8 PEM (`PRIVATE KEY`) or a PKCS#1
    /// RSA PEM (`RSA PRIVATE KEY`). Encrypted forms are refused.
    pub fn from_text(text: &str) -> Result<Self, SshKeyError> {
        let text = text.trim();
        if text.contains("ENCRYPTED PRIVATE KEY") || text.contains("Proc-Type: 4,ENCRYPTED") {
            return Err(SshKeyError::Encrypted);
        }
        if let Some(body) = pem_body(text, "OPENSSH PRIVATE KEY") {
            return Self::from_openssh(&body);
        }
        if let Some(body) = pem_body(text, "PRIVATE KEY") {
            return Self::from_pkcs8(&body);
        }
        if let Some(body) = pem_body(text, "RSA PRIVATE KEY") {
            return rsa_from_pkcs1(&body);
        }
        Err(SshKeyError::Unsupported)
    }

    /// Reads the binary OpenSSH private key container (one key).
    fn from_openssh(data: &[u8]) -> Result<Self, SshKeyError> {
        let mut r = data
            .strip_prefix(OPENSSH_MAGIC)
            .ok_or(SshKeyError::Damaged)?;
        let cipher = get_string(&mut r)?;
        let _kdf = get_string(&mut r)?;
        let _kdf_options = get_string(&mut r)?;
        if cipher != b"none" {
            return Err(SshKeyError::Encrypted);
        }
        if get_u32(&mut r)? != 1 {
            return Err(SshKeyError::Unsupported);
        }
        let _public = get_string(&mut r)?;
        let mut s = get_string(&mut r)?;
        if get_u32(&mut s)? != get_u32(&mut s)? {
            return Err(SshKeyError::Damaged);
        }
        let algorithm = get_string(&mut s)?;
        match algorithm {
            b"ssh-ed25519" => {
                let _public = get_string(&mut s)?;
                let private = get_string(&mut s)?;
                let seed: [u8; 32] = private
                    .get(..32)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(SshKeyError::Damaged)?;
                Ok(SshKey::Ed25519 {
                    seed: Zeroizing::new(seed),
                })
            }
            b"ecdsa-sha2-nistp256" => {
                if get_string(&mut s)? != b"nistp256" {
                    return Err(SshKeyError::Damaged);
                }
                let _point = get_string(&mut s)?;
                let d = unsigned(get_string(&mut s)?);
                if d.len() > 32 {
                    return Err(SshKeyError::Damaged);
                }
                let mut scalar = Zeroizing::new(vec![0u8; 32 - d.len()]);
                scalar.extend_from_slice(d);
                Ok(SshKey::P256 { scalar })
            }
            b"ssh-rsa" => {
                let mut next = || get_string(&mut s).map(|v| unsigned(v).to_vec());
                let n = next()?;
                let e = next()?;
                let d = Zeroizing::new(next()?);
                let iqmp = Zeroizing::new(next()?);
                let p = Zeroizing::new(next()?);
                let q = Zeroizing::new(next()?);
                Ok(SshKey::Rsa {
                    n,
                    e,
                    d,
                    p,
                    q,
                    iqmp,
                })
            }
            _ => Err(SshKeyError::Unsupported),
        }
    }

    /// The OpenSSH text form with `comment`, plus the public key line and fingerprint.
    pub fn to_openssh(&self, comment: &str) -> Result<OpenSshForm, SshKeyError> {
        let public = self.public_blob()?;
        let mut private = Zeroizing::new(Vec::new());
        let check = crate::crypto::random_bytes::<4>();
        private.extend_from_slice(&check);
        private.extend_from_slice(&check);
        put_string(&mut private, self.algorithm().as_bytes());
        match self {
            SshKey::Ed25519 { seed } => {
                let public_key = ed25519_dalek::SigningKey::from_bytes(seed)
                    .verifying_key()
                    .to_bytes();
                put_string(&mut private, &public_key);
                let mut both = Zeroizing::new(seed.to_vec());
                both.extend_from_slice(&public_key);
                put_string(&mut private, &both);
            }
            SshKey::P256 { scalar } => {
                put_string(&mut private, b"nistp256");
                put_string(&mut private, &p256_point(scalar)?);
                put_mpint(&mut private, scalar);
            }
            SshKey::Rsa {
                n,
                e,
                d,
                p,
                q,
                iqmp,
            } => {
                for v in [&n[..], &e[..], &d[..], &iqmp[..], &p[..], &q[..]] {
                    put_mpint(&mut private, v);
                }
            }
        }
        put_string(&mut private, comment.as_bytes());
        let mut pad = 1u8;
        while private.len() % 8 != 0 {
            private.push(pad);
            pad += 1;
        }
        let mut file = Zeroizing::new(OPENSSH_MAGIC.to_vec());
        put_string(&mut file, b"none");
        put_string(&mut file, b"none");
        put_string(&mut file, b"");
        file.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut file, &public);
        put_string(&mut file, &private);
        let encoded = Zeroizing::new(STANDARD.encode(&file[..]));
        let mut pem = Zeroizing::new(format!("{OPENSSH_BEGIN}\n"));
        for line in encoded.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(line).unwrap_or_default());
            pem.push('\n');
        }
        pem.push_str(OPENSSH_END);
        pem.push('\n');
        let mut public_key = format!("{} {}", self.algorithm(), STANDARD.encode(&public));
        if !comment.trim().is_empty() {
            public_key.push(' ');
            public_key.push_str(comment.trim());
        }
        Ok(OpenSshForm {
            private_key: pem,
            public_key,
            fingerprint: fingerprint(&public),
            key_type: self.key_type(),
        })
    }
}

/// `SHA256:` and the unpadded base64 of the blob's SHA-256, as `ssh-keygen -l` prints it.
pub(crate) fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// The DER of a PKCS#8 key as PEM (`PRIVATE KEY`), for a key kept as it came.
pub(crate) fn pkcs8_pem(der: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

fn pem_body(text: &str, label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = start + text[start..].find(&end)?;
    let body: Zeroizing<String> = Zeroizing::new(
        text[start..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    STANDARD.decode(body.as_bytes()).ok().map(Zeroizing::new)
}

fn rsa_from_pkcs1(der: &[u8]) -> Result<SshKey, SshKeyError> {
    let (tag, body, _) = read_tlv(der).ok_or(SshKeyError::Damaged)?;
    if tag != 0x30 {
        return Err(SshKeyError::Damaged);
    }
    let mut cur = body;
    let mut ints: Vec<Vec<u8>> = Vec::with_capacity(9);
    while ints.len() < 9 {
        let (v, rest) = expect(cur, 0x02)?;
        ints.push(unsigned(v).to_vec());
        cur = rest;
    }
    let mut it = ints.into_iter().skip(1);
    let mut next = || it.next().ok_or(SshKeyError::Damaged);
    let n = next()?;
    let e = next()?;
    let d = Zeroizing::new(next()?);
    let p = Zeroizing::new(next()?);
    let q = Zeroizing::new(next()?);
    let _dp = Zeroizing::new(next()?);
    let _dq = Zeroizing::new(next()?);
    let iqmp = Zeroizing::new(next()?);
    if n.is_empty() || e.is_empty() || p.is_empty() || q.is_empty() {
        return Err(SshKeyError::Damaged);
    }
    Ok(SshKey::Rsa {
        n,
        e,
        d,
        p,
        q,
        iqmp,
    })
}

/// The uncompressed SEC1 point of a P-256 private scalar.
fn p256_point(scalar: &[u8]) -> Result<Vec<u8>, SshKeyError> {
    let key = p256::ecdsa::SigningKey::from_slice(scalar).map_err(|_| SshKeyError::Damaged)?;
    Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
}

fn private_key_info(algorithm: &[u8], private: &[u8]) -> Vec<u8> {
    let mut body = Zeroizing::new(Vec::new());
    push_tlv(&mut body, 0x02, &[0]);
    body.extend_from_slice(algorithm);
    push_tlv(&mut body, 0x04, private);
    let mut out = Vec::new();
    push_tlv(&mut out, 0x30, &body);
    out
}

fn algorithm_id(oid: &[u8], params: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    push_tlv(&mut body, 0x06, oid);
    if let Some(p) = params {
        body.extend_from_slice(p);
    }
    let mut out = Vec::new();
    push_tlv(&mut out, 0x30, &body);
    out
}

// ---- DER ------------------------------------------------------------------------------------

/// One DER TLV: (tag, contents, rest). Single-byte tags, definite lengths up to 4 bytes.
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = match first {
        0..=0x7f => first as usize,
        0x81..=0x84 => {
            let n = (first & 0x7f) as usize;
            if rest.len() < n {
                return None;
            }
            let (bytes, after) = rest.split_at(n);
            rest = after;
            bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize)
        }
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    let (contents, after) = rest.split_at(len);
    Some((tag, contents, after))
}

fn expect(data: &[u8], tag: u8) -> Result<(&[u8], &[u8]), SshKeyError> {
    match read_tlv(data) {
        Some((t, contents, rest)) if t == tag => Ok((contents, rest)),
        _ => Err(SshKeyError::Damaged),
    }
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    out.push(tag);
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
}

/// A DER INTEGER of an unsigned big-endian value.
fn push_integer(out: &mut Vec<u8>, v: &[u8]) {
    let v = unsigned(v);
    let mut contents = Zeroizing::new(Vec::with_capacity(v.len() + 1));
    if v.is_empty() || v[0] & 0x80 != 0 {
        contents.push(0);
    }
    contents.extend_from_slice(v);
    push_tlv(out, 0x02, &contents);
}

// ---- SSH wire format ------------------------------------------------------------------------

fn put_string(out: &mut Vec<u8>, v: &[u8]) {
    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
    out.extend_from_slice(v);
}

/// An SSH `mpint` of an unsigned value.
fn put_mpint(out: &mut Vec<u8>, v: &[u8]) {
    let v = unsigned(v);
    if v.is_empty() {
        put_string(out, &[]);
        return;
    }
    let pad = v[0] & 0x80 != 0;
    out.extend_from_slice(&((v.len() + pad as usize) as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(v);
}

fn get_u32(r: &mut &[u8]) -> Result<u32, SshKeyError> {
    let (head, rest) = r.split_first_chunk::<4>().ok_or(SshKeyError::Damaged)?;
    *r = rest;
    Ok(u32::from_be_bytes(*head))
}

fn get_string<'a>(r: &mut &'a [u8]) -> Result<&'a [u8], SshKeyError> {
    let len = get_u32(r)? as usize;
    if r.len() < len {
        return Err(SshKeyError::Damaged);
    }
    let (v, rest) = r.split_at(len);
    *r = rest;
    Ok(v)
}

// ---- Big integers (only what RSA's CRT exponents need) --------------------------------------

/// Without leading zero bytes.
fn unsigned(v: &[u8]) -> &[u8] {
    let skip = v.iter().take_while(|b| **b == 0).count();
    &v[skip..]
}

fn bit_len(v: &[u8]) -> usize {
    let v = unsigned(v);
    match v.first() {
        Some(b) => v.len() * 8 - b.leading_zeros() as usize,
        None => 0,
    }
}

/// `v - 1` for `v >= 1`.
fn minus_one(v: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(v.to_vec());
    for b in out.iter_mut().rev() {
        if *b == 0 {
            *b = 0xff;
        } else {
            *b -= 1;
            break;
        }
    }
    out
}

/// `a mod m` by binary long division (big-endian, `m` non-zero). Not constant time; used once
/// per exported RSA key.
fn big_mod(a: &[u8], m: &[u8]) -> Vec<u8> {
    let m = unsigned(m);
    if m.is_empty() {
        return Vec::new();
    }
    // r < 2m always fits in len(m) + 1 bytes.
    let width = m.len() + 1;
    let mut modulus = vec![0u8; 1];
    modulus.extend_from_slice(m);
    let mut r = Zeroizing::new(vec![0u8; width]);
    for byte in a {
        for bit in (0..8).rev() {
            // r = r * 2 + bit
            let mut carry = (byte >> bit) & 1;
            for x in r.iter_mut().rev() {
                let next = *x >> 7;
                *x = (*x << 1) | carry;
                carry = next;
            }
            if r[..] >= modulus[..] {
                let mut borrow = 0i16;
                for (x, y) in r.iter_mut().zip(modulus.iter()).rev() {
                    let mut v = *x as i16 - *y as i16 - borrow;
                    borrow = 0;
                    if v < 0 {
                        v += 256;
                        borrow = 1;
                    }
                    *x = v as u8;
                }
            }
        }
    }
    unsigned(&r).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_mod_matches_small_numbers() {
        for (a, m) in [
            (1000u64, 7u64),
            (65_537, 256),
            (255, 255),
            (0, 5),
            (12_345_678, 1),
        ] {
            let got = big_mod(&a.to_be_bytes(), &m.to_be_bytes());
            let mut want = (a % m).to_be_bytes().to_vec();
            want = unsigned(&want).to_vec();
            assert_eq!(got, want, "{a} mod {m}");
        }
        assert_eq!(&minus_one(&[1, 0, 0])[..], &[0, 0xff, 0xff]);
        assert_eq!(bit_len(&[0, 0x80, 0]), 16);
    }
}
