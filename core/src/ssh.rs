//! SSH keys (work package A3): reading OpenSSH and PKCS#8 private keys, the public key line and
//! fingerprint `ssh-keygen -l` shows, new ed25519 and P-256 keys, exports, and signing for
//! Passyble's SSH agent.
//!
//! The vault keeps a key decrypted ([`SshKeyData::private_key`], OpenSSH format): the passphrase
//! of an imported key is asked once, at import. Parsing and the file format come from the
//! `ssh-key` crate without its crypto features; signing is done here with ed25519-dalek 2.2 and
//! p256 0.14, the versions the rest of the core uses. P-384 and P-521 keys are read, shown and
//! exported, but not signed with. RSA keys are kept the same way, as the user's own data, but
//! Passyble uses no RSA: it never generates an RSA key or signs with one, and has no RSA code.
//!
//! Nothing here puts a private key or a passphrase into an error or `Debug` output.

use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{EcdsaCurve, HashAlg, Kdf, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::model::SshKeyData;

/// The longest key text read, far above an RSA 16384 key (about 12,500 characters).
pub const MAX_KEY_TEXT: usize = 64 * 1024;

/// The most bcrypt rounds an encrypted key may ask for. ssh-keygen uses 16 by default; a damaged
/// or hostile file could ask for billions and keep the app busy for hours.
pub const MAX_KDF_ROUNDS: u32 = 1000;

const SSH_ED25519: &str = "ssh-ed25519";
const ECDSA_P256: &str = "ecdsa-sha2-nistp256";
const NISTP256: &str = "nistp256";

/// Why a key couldn't be read, generated or used. Apps show their own text for each case;
/// [`SshKeyError::code`] names it for apps that only get the error as text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum SshKeyError {
    /// The key is encrypted: ask for its passphrase and call again with it.
    #[error("this SSH key is protected by a passphrase")]
    NeedsPassphrase,
    #[error("wrong passphrase for this SSH key")]
    WrongPassphrase,
    /// Not a private key this code reads, or a damaged one. `reason` is fixed English text that
    /// never quotes the input.
    #[error("not an SSH private key Passyble can read: {reason}")]
    Invalid { reason: String },
    /// DSA, security-key (`sk-...`) and other key types.
    #[error("{key_type} SSH keys aren't supported")]
    UnsupportedType { key_type: String },
    /// A key that is stored and shown but not used by the SSH agent (P-384, P-521, RSA). An RSA
    /// key (`key_type` `rsa-<bits>`) never will be: apps suggest an Ed25519 key instead.
    #[error("{}", cannot_sign_text(key_type))]
    UnsupportedForSigning { key_type: String },
}

fn cannot_sign_text(key_type: &str) -> String {
    if ssh_key_is_rsa(key_type) {
        "RSA keys can't be used with Passyble's SSH agent. Generate an Ed25519 key instead".into()
    } else {
        format!("Passyble's SSH agent can't sign with {key_type} keys yet")
    }
}

impl SshKeyError {
    /// A stable name for the case: `needs_passphrase`, `wrong_passphrase`, `invalid`,
    /// `unsupported_type` or `unsupported_for_signing`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NeedsPassphrase => "needs_passphrase",
            Self::WrongPassphrase => "wrong_passphrase",
            Self::Invalid { .. } => "invalid",
            Self::UnsupportedType { .. } => "unsupported_type",
            Self::UnsupportedForSigning { .. } => "unsupported_for_signing",
        }
    }
}

fn invalid(reason: &str) -> SshKeyError {
    SshKeyError::Invalid {
        reason: reason.to_string(),
    }
}

const DAMAGED: &str = "the key is damaged or not in a known format";
const NOT_A_KEY: &str = "paste the whole private key, from its BEGIN line to its END line";
const PUBLIC_ONLY: &str = "this is a public key; paste the private key";
const TOO_LONG: &str = "the text is too long for an SSH key";
const TOO_MANY_ROUNDS: &str =
    "the key asks for too many key derivation rounds; lower them with ssh-keygen -p -a 100";
const OLD_PEM: &str =
    "keys in the old PEM format aren't supported; convert the key with ssh-keygen -p -f <file>";
const ENCRYPTED_PKCS8: &str =
    "encrypted PKCS#8 keys aren't supported; convert the key with ssh-keygen -p -f <file>";
const PKCS8_TYPE: &str = "only ed25519 and P-256 keys are read from PKCS#8";
const SEVERAL_KEYS: &str = "files with more than one key aren't supported";
const UNKNOWN_CIPHER: &str =
    "the key is encrypted in a way Passyble doesn't know; re-encrypt it with ssh-keygen -p -f <file>";

/// The kinds of key [`ssh_key_generate`] makes. Never RSA: Passyble uses no RSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum SshKeyAlgorithm {
    /// The default: short keys, fast, supported by every current SSH server.
    #[default]
    Ed25519,
    /// ECDSA on NIST P-256, for servers that require a NIST curve.
    EcdsaP256,
}

// ---------------------------------------------------------------------------------------------
// SSH wire format (RFC 4251 section 5)

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

/// An unsigned big-endian number as an SSH `mpint`: no leading zero bytes, plus one zero byte
/// when the top bit is set (mpints are signed).
fn put_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let bytes = &bytes[start..];
    if bytes.first().is_some_and(|&b| b & 0x80 != 0) {
        put_u32(out, bytes.len() as u32 + 1);
        out.push(0);
        out.extend_from_slice(bytes);
    } else {
        put_string(out, bytes);
    }
}

/// An ECDSA private scalar as OpenSSH's key files hold it: an mpint of the curve's full size
/// (`bytes`), leading zero bytes kept. ssh-key 0.6 reads only this form.
fn put_fixed_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.first().is_some_and(|&b| b & 0x80 != 0) {
        put_u32(out, bytes.len() as u32 + 1);
        out.push(0);
        out.extend_from_slice(bytes);
    } else {
        put_string(out, bytes);
    }
}

struct WireReader<'a>(&'a [u8]);

impl<'a> WireReader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    /// A non-negative mpint as exactly `N` big-endian bytes.
    fn mpint<const N: usize>(&mut self) -> Option<[u8; N]> {
        let raw = self.string()?;
        if raw.first().is_some_and(|&b| b & 0x80 != 0) {
            return None;
        }
        let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
        let raw = &raw[start..];
        if raw.len() > N {
            return None;
        }
        let mut out = [0u8; N];
        out[N - raw.len()..].copy_from_slice(raw);
        Some(out)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.0.len() {
            return None;
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(head)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------
// Reading keys

/// The text from `-----BEGIN <label>-----` to the end of its END line, if there is one.
fn pem_block<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)?;
    let stop = start + text[start..].find(&end)? + end.len();
    Some(&text[start..stop])
}

/// The DER bytes inside a PEM block.
fn pem_der(block: &str) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
    use base64::Engine as _;
    if block.contains("Proc-Type:") || block.contains("DEK-Info:") {
        return Err(invalid(OLD_PEM));
    }
    let body: Zeroizing<String> = Zeroizing::new(
        block
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect(),
    );
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| invalid(DAMAGED))
}

/// The key type text stored in [`SshKeyData::key_type`]: `ed25519`, `ecdsa-p256`, `ecdsa-p384`,
/// `ecdsa-p521` or `rsa-<bits>`.
fn key_type_of(key: &KeyData) -> Result<String, SshKeyError> {
    if key.is_ed25519() {
        return Ok("ed25519".into());
    }
    if let Some(ecdsa) = key.ecdsa() {
        return Ok(match ecdsa.curve() {
            EcdsaCurve::NistP256 => "ecdsa-p256",
            EcdsaCurve::NistP384 => "ecdsa-p384",
            EcdsaCurve::NistP521 => "ecdsa-p521",
        }
        .into());
    }
    if let Some(rsa) = key.rsa() {
        let n = rsa.n.as_positive_bytes().ok_or_else(|| invalid(DAMAGED))?;
        let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
        return Ok(format!("rsa-{bits}"));
    }
    let name = match key {
        KeyData::Dsa(_) => "DSA".to_string(),
        KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_) => "Security key".to_string(),
        other => other.algorithm().as_str().to_string(),
    };
    Err(SshKeyError::UnsupportedType { key_type: name })
}

/// Checks that the private half of an ed25519 or P-256 key belongs to its public half (a file can
/// carry both, and the agent signs with the private one while the server checks the public one).
fn check_pair(key: &PrivateKey) -> Result<(), SshKeyError> {
    match key.key_data() {
        KeypairData::Ed25519(pair) => {
            let seed = Zeroizing::new(pair.private.to_bytes());
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            if signing.verifying_key().to_bytes() != pair.public.0 {
                return Err(invalid(DAMAGED));
            }
        }
        KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP256 { public, private }) => {
            let signing = p256::ecdsa::SigningKey::from_slice(private.as_slice())
                .map_err(|_| invalid(DAMAGED))?;
            if signing.verifying_key().to_sec1_point(false).as_bytes() != public.as_bytes() {
                return Err(invalid(DAMAGED));
            }
        }
        _ => {}
    }
    Ok(())
}

fn passphrase_of(passphrase: Option<&str>) -> Option<&str> {
    passphrase.filter(|p| !p.is_empty())
}

/// An OpenSSH key (`openssh-key-v1`), decrypted with the passphrase when it is encrypted.
///
/// The file is read here and handed to `ssh-key` as an unencrypted file: ssh-key 0.6 refuses
/// ECDSA private scalars written shorter than the curve size, which OpenSSH does whenever the
/// scalar starts with a zero byte (half of all P-521 keys, 1 in 256 P-256 keys). The scalar is
/// written back at full size, which OpenSSH reads too.
fn load_openssh(block: &str, passphrase: Option<&str>) -> Result<PrivateKey, SshKeyError> {
    let file = pem_der(block)?;
    let damaged = || invalid(DAMAGED);
    let mut reader = WireReader(&file);
    if reader.take(15) != Some(b"openssh-key-v1\0") {
        return Err(damaged());
    }
    let cipher_name = reader.string().ok_or_else(damaged)?;
    let kdf_name = reader.string().ok_or_else(damaged)?;
    let kdf_options = reader.string().ok_or_else(damaged)?;
    if reader.u32() != Some(1) {
        return Err(invalid(SEVERAL_KEYS));
    }
    let public_blob = reader.string().ok_or_else(damaged)?;
    let section = reader.string().ok_or_else(damaged)?;
    let tag = reader.0;
    let public = PublicKey::from_bytes(public_blob).map_err(|_| damaged())?;
    key_type_of(public.key_data())?;

    let encrypted = cipher_name != b"none";
    let plain = if !encrypted {
        if kdf_name != b"none" || !tag.is_empty() {
            return Err(damaged());
        }
        Zeroizing::new(section.to_vec())
    } else {
        if kdf_name != b"bcrypt" {
            return Err(invalid(UNKNOWN_CIPHER));
        }
        let mut options = WireReader(kdf_options);
        let salt = options.string().ok_or_else(damaged)?;
        let rounds = options.u32().ok_or_else(damaged)?;
        if rounds > MAX_KDF_ROUNDS {
            return Err(invalid(TOO_MANY_ROUNDS));
        }
        let cipher = std::str::from_utf8(cipher_name)
            .ok()
            .and_then(|name| ssh_key::Cipher::new(name).ok())
            .ok_or_else(|| invalid(UNKNOWN_CIPHER))?;
        let tag = if cipher.has_tag() {
            Some(<[u8; 16]>::try_from(tag).map_err(|_| damaged())?)
        } else if tag.is_empty() {
            None
        } else {
            return Err(damaged());
        };
        let passphrase = passphrase_of(passphrase).ok_or(SshKeyError::NeedsPassphrase)?;
        let kdf = Kdf::Bcrypt {
            salt: salt.to_vec(),
            rounds,
        };
        let (key, iv) = kdf
            .derive_key_and_iv(cipher, passphrase.as_bytes())
            .map_err(|_| damaged())?;
        let mut buffer = Zeroizing::new(section.to_vec());
        cipher
            .decrypt(&key, &iv, &mut buffer, tag)
            .map_err(|_| SshKeyError::WrongPassphrase)?;
        buffer
    };

    // checkint, checkint, the key, its comment, padding 1, 2, 3...
    let wrong = || {
        if encrypted {
            SshKeyError::WrongPassphrase
        } else {
            invalid(DAMAGED)
        }
    };
    let mut reader = WireReader(&plain);
    let (first, second) = (reader.u32(), reader.u32());
    if first.is_none() || first != second {
        return Err(wrong());
    }
    let algorithm = reader.string().ok_or_else(wrong)?;
    let mut fields = Zeroizing::new(Vec::with_capacity(plain.len()));
    let copy = |reader: &mut WireReader, fields: &mut Vec<u8>, count: usize| {
        for _ in 0..count {
            put_string(fields, reader.string()?);
        }
        Some(())
    };
    match algorithm {
        b"ssh-ed25519" => copy(&mut reader, &mut fields, 2).ok_or_else(wrong)?,
        b"ssh-rsa" => copy(&mut reader, &mut fields, 6).ok_or_else(wrong)?,
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let size = match algorithm {
                b"ecdsa-sha2-nistp256" => 32,
                b"ecdsa-sha2-nistp384" => 48,
                _ => 66,
            };
            copy(&mut reader, &mut fields, 2).ok_or_else(wrong)?;
            let scalar = reader.string().ok_or_else(wrong)?;
            let start = scalar.iter().position(|&b| b != 0).unwrap_or(scalar.len());
            let scalar = &scalar[start..];
            if scalar.len() > size {
                return Err(wrong());
            }
            let mut full = Zeroizing::new(vec![0u8; size]);
            full[size - scalar.len()..].copy_from_slice(scalar);
            put_fixed_mpint(&mut fields, &full);
        }
        _ => return Err(wrong()),
    }
    let comment = reader.string().ok_or_else(wrong)?;
    let padding = reader.0;
    if !padding
        .iter()
        .enumerate()
        .all(|(i, &b)| b as usize == i + 1)
    {
        return Err(wrong());
    }
    openssh_from_parts(public_blob, algorithm, &fields, comment)
}

/// An unencrypted OpenSSH key built from its parts (every key read or made here), read back
/// through `ssh-key`, which checks that the public key in the file matches the private one.
///
/// The check number (which only tells a wrong passphrase apart once a file is encrypted) comes
/// from the public key, so a key always gives the same text, however it was imported: no
/// needless sync changes. Encrypted exports draw a random one.
fn openssh_from_parts(
    public_blob: &[u8],
    algorithm: &[u8],
    private_fields: &[u8],
    comment: &[u8],
) -> Result<PrivateKey, SshKeyError> {
    let mut section = Zeroizing::new(Vec::with_capacity(
        32 + algorithm.len() + private_fields.len() + comment.len(),
    ));
    let check = {
        use sha2::Digest as _;
        let hash = sha2::Sha256::digest(public_blob);
        u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
    };
    put_u32(&mut section, check);
    put_u32(&mut section, check);
    put_string(&mut section, algorithm);
    section.extend_from_slice(private_fields);
    put_string(&mut section, comment);
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad += 1;
    }
    let mut file = Zeroizing::new(Vec::with_capacity(64 + public_blob.len() + section.len()));
    file.extend_from_slice(b"openssh-key-v1\0");
    put_string(&mut file, b"none");
    put_string(&mut file, b"none");
    put_string(&mut file, b"");
    put_u32(&mut file, 1);
    put_string(&mut file, public_blob);
    put_string(&mut file, &section);
    let key = PrivateKey::from_bytes(&file).map_err(|_| invalid(DAMAGED))?;
    check_pair(&key)?;
    Ok(key)
}

fn openssh_from_ed25519(seed: &[u8; 32], comment: &str) -> Result<PrivateKey, SshKeyError> {
    let signing = ed25519_dalek::SigningKey::from_bytes(seed);
    let public = signing.verifying_key().to_bytes();
    let mut blob = Vec::with_capacity(51);
    put_string(&mut blob, SSH_ED25519.as_bytes());
    put_string(&mut blob, &public);
    let mut pair = Zeroizing::new([0u8; 64]);
    pair[..32].copy_from_slice(seed);
    pair[32..].copy_from_slice(&public);
    let mut fields = Zeroizing::new(Vec::with_capacity(104));
    put_string(&mut fields, &public);
    put_string(&mut fields, &pair[..]);
    openssh_from_parts(&blob, SSH_ED25519.as_bytes(), &fields, comment.as_bytes())
}

fn openssh_from_p256(
    signing: &p256::ecdsa::SigningKey,
    comment: &str,
) -> Result<PrivateKey, SshKeyError> {
    let point = signing.verifying_key().to_sec1_point(false);
    let mut blob = Vec::with_capacity(104);
    put_string(&mut blob, ECDSA_P256.as_bytes());
    put_string(&mut blob, NISTP256.as_bytes());
    put_string(&mut blob, point.as_bytes());
    let scalar = Zeroizing::new(<[u8; 32]>::from(signing.to_bytes()));
    let mut fields = Zeroizing::new(Vec::with_capacity(128));
    put_string(&mut fields, NISTP256.as_bytes());
    put_string(&mut fields, point.as_bytes());
    put_fixed_mpint(&mut fields, &scalar[..]);
    openssh_from_parts(&blob, ECDSA_P256.as_bytes(), &fields, comment.as_bytes())
}

/// A PKCS#8 key (`BEGIN PRIVATE KEY`): P-256 or ed25519.
fn load_pkcs8(der: &[u8]) -> Result<PrivateKey, SshKeyError> {
    use p256::pkcs8::DecodePrivateKey as _;
    if let Ok(signing) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
        return openssh_from_p256(&signing, "");
    }
    if let Ok(signing) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
        let seed = Zeroizing::new(signing.to_bytes());
        return openssh_from_ed25519(&seed, "");
    }
    Err(invalid(PKCS8_TYPE))
}

/// Any private key text this module reads, as an unencrypted `ssh-key` key.
fn load_private(text: &str, passphrase: Option<&str>) -> Result<PrivateKey, SshKeyError> {
    if text.len() > MAX_KEY_TEXT {
        return Err(invalid(TOO_LONG));
    }
    if let Some(block) = pem_block(text, "OPENSSH PRIVATE KEY") {
        return load_openssh(block, passphrase);
    }
    if let Some(block) = pem_block(text, "PRIVATE KEY") {
        return load_pkcs8(&pem_der(block)?);
    }
    if let Some(block) = pem_block(text, "EC PRIVATE KEY") {
        let der = pem_der(block)?;
        let secret = p256::SecretKey::from_sec1_der(&der).map_err(|_| invalid(PKCS8_TYPE))?;
        return openssh_from_p256(&p256::ecdsa::SigningKey::from(secret), "");
    }
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Err(invalid(ENCRYPTED_PKCS8));
    }
    if text.contains("-----BEGIN RSA PRIVATE KEY-----")
        || text.contains("-----BEGIN DSA PRIVATE KEY-----")
    {
        return Err(invalid(OLD_PEM));
    }
    let trimmed = text.trim_start();
    if trimmed.starts_with("ssh-") || trimmed.starts_with("ecdsa-") || trimmed.starts_with("sk-") {
        return Err(invalid(PUBLIC_ONLY));
    }
    Err(invalid(NOT_A_KEY))
}

fn data_of(key: &PrivateKey) -> Result<SshKeyData, SshKeyError> {
    let public = key.public_key();
    let key_type = key_type_of(public.key_data())?;
    let private_key = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| invalid(DAMAGED))?;
    Ok(SshKeyData {
        private_key: private_key.as_str().to_string(),
        public_key: public.to_openssh().map_err(|_| invalid(DAMAGED))?,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        key_type,
        comment: key.comment().to_string(),
        agent: false,
    })
}

/// Reads a pasted or imported private key: OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, encrypted or
/// not), PKCS#8 (`BEGIN PRIVATE KEY`, ed25519 or P-256) or SEC1 (`BEGIN EC PRIVATE KEY`, P-256).
/// Text around the key is ignored. An encrypted key without `passphrase` gives
/// [`SshKeyError::NeedsPassphrase`]; ask for it and call again. A passphrase for a key that has
/// none is ignored.
///
/// The result holds the key decrypted, in OpenSSH format, with its public key line, SHA256
/// fingerprint (as `ssh-keygen -l` prints it), type and comment; `agent` is false.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_data_from_private(
    text: &str,
    passphrase: Option<String>,
) -> Result<SshKeyData, SshKeyError> {
    let passphrase = passphrase.map(Zeroizing::new);
    let key = load_private(text, passphrase.as_deref().map(String::as_str))?;
    data_of(&key)
}

/// Whether the text holds a passphrase-encrypted OpenSSH key, to show the passphrase field
/// before the first try.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_is_encrypted(text: &str) -> bool {
    matches!(load_private(text, None), Err(SshKeyError::NeedsPassphrase))
        || text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

/// A new key with the comment (often `user@host`). ed25519 is the default.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_generate(
    algorithm: SshKeyAlgorithm,
    comment: &str,
) -> Result<SshKeyData, SshKeyError> {
    let key = match algorithm {
        SshKeyAlgorithm::Ed25519 => {
            let seed = Zeroizing::new(crate::crypto::random_bytes::<32>());
            openssh_from_ed25519(&seed, comment)?
        }
        SshKeyAlgorithm::EcdsaP256 => {
            openssh_from_p256(&crate::passkey::new_signing_key(), comment)?
        }
    };
    data_of(&key)
}

/// The stored private key as an OpenSSH key file, encrypted with `passphrase` (aes256-ctr,
/// bcrypt-pbkdf with 16 rounds, as ssh-keygen does) unless it is `None` or empty.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_export_private(
    private_key: &str,
    passphrase: Option<String>,
) -> Result<String, SshKeyError> {
    let passphrase = passphrase.map(Zeroizing::new);
    let key = load_private(private_key, None)?;
    let text = match passphrase_of(passphrase.as_deref().map(String::as_str)) {
        Some(passphrase) => key
            .encrypt(&mut rand::rngs::OsRng, passphrase.as_bytes())
            .and_then(|key| key.to_openssh(LineEnding::LF)),
        None => key.to_openssh(LineEnding::LF),
    }
    .map_err(|_| invalid(DAMAGED))?;
    Ok(text.as_str().to_string())
}

/// The public key line (`authorized_keys` format, with the comment) of a stored private key.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_export_public(private_key: &str) -> Result<String, SshKeyError> {
    let key = load_private(private_key, None)?;
    key.public_key().to_openssh().map_err(|_| invalid(DAMAGED))
}

/// The key with a new comment, in both the private key and the public key line. The fingerprint
/// and `agent` stay as they were.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_set_comment(data: SshKeyData, comment: &str) -> Result<SshKeyData, SshKeyError> {
    let mut key = load_private(&data.private_key, None)?;
    key.set_comment(comment);
    let mut out = data_of(&key)?;
    out.agent = data.agent;
    Ok(out)
}

/// The SHA256 fingerprint of a public key line (`ssh-ed25519 AAAA... comment`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_public_key_fingerprint(public_key: &str) -> Result<String, SshKeyError> {
    let key = PublicKey::from_openssh(public_key.trim()).map_err(|_| invalid(DAMAGED))?;
    Ok(key.fingerprint(HashAlg::Sha256).to_string())
}

/// Whether Passyble's SSH agent can sign with keys of this [`SshKeyData::key_type`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_can_sign(key_type: &str) -> bool {
    matches!(key_type, "ed25519" | "ecdsa-p256")
}

/// Whether a [`SshKeyData::key_type`] is RSA (`rsa-<bits>`). Passyble uses no RSA: it never
/// generates an RSA key or signs with one, so apps say so and suggest an Ed25519 key instead.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn ssh_key_is_rsa(key_type: &str) -> bool {
    key_type.starts_with("rsa-")
}

// ---------------------------------------------------------------------------------------------
// Signing (the SSH agent; Rust only)

enum SignerKey {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

/// A key loaded for signing: ed25519 (`ssh-ed25519`) or P-256 (`ecdsa-sha2-nistp256`). The
/// private key is wiped when this is dropped. `Debug` shows the algorithm and fingerprint only.
pub struct SshSigner {
    key: SignerKey,
    public_blob: Vec<u8>,
    comment: String,
    fingerprint: String,
}

impl std::fmt::Debug for SshSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSigner")
            .field("algorithm", &self.algorithm())
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl SshSigner {
    /// Loads a stored key ([`SshKeyData::private_key`]). P-384, P-521 and RSA keys give
    /// [`SshKeyError::UnsupportedForSigning`]: only Ed25519 and P-256 keys are signed with.
    pub fn from_private_key(private_key: &str) -> Result<Self, SshKeyError> {
        let key = load_private(private_key, None)?;
        let public = key.public_key();
        let signer = match key.key_data() {
            KeypairData::Ed25519(pair) => {
                let seed = Zeroizing::new(pair.private.to_bytes());
                SignerKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed))
            }
            KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP256 { private, .. }) => {
                SignerKey::P256(
                    p256::ecdsa::SigningKey::from_slice(private.as_slice())
                        .map_err(|_| invalid(DAMAGED))?,
                )
            }
            _ => {
                return Err(SshKeyError::UnsupportedForSigning {
                    key_type: key_type_of(public.key_data())?,
                })
            }
        };
        Ok(Self {
            key: signer,
            public_blob: public.to_bytes().map_err(|_| invalid(DAMAGED))?,
            comment: key.comment().to_string(),
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        })
    }

    /// `ssh-ed25519` or `ecdsa-sha2-nistp256`.
    pub fn algorithm(&self) -> &'static str {
        match self.key {
            SignerKey::Ed25519(_) => SSH_ED25519,
            SignerKey::P256(_) => ECDSA_P256,
        }
    }

    /// The public key in SSH wire format (the agent's identities answer and `session-bind`).
    pub fn public_key_blob(&self) -> &[u8] {
        &self.public_blob
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// `SHA256:...`.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Signs `data` and returns the signature in SSH wire format: `string algorithm, string
    /// signature`, where an ECDSA signature is `mpint r, mpint s` (SHA-256, RFC 6979 nonces).
    /// The agent's `flags` only matter for RSA, which Passyble never signs with.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        match &self.key {
            SignerKey::Ed25519(key) => {
                let signature = ed25519_dalek::Signer::sign(key, data);
                put_string(&mut out, SSH_ED25519.as_bytes());
                put_string(&mut out, &signature.to_bytes());
            }
            SignerKey::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(data);
                let (r, s) = signature.split_bytes();
                let mut inner = Vec::with_capacity(72);
                put_mpint(&mut inner, &r);
                put_mpint(&mut inner, &s);
                put_string(&mut out, ECDSA_P256.as_bytes());
                put_string(&mut out, &inner);
            }
        }
        out
    }
}

/// Checks an `ssh-ed25519` or `ecdsa-sha2-nistp256` signature in SSH wire format against a
/// public key blob. False for anything else.
pub fn ssh_verify_signature(public_key_blob: &[u8], data: &[u8], signature: &[u8]) -> bool {
    verify(public_key_blob, data, signature).unwrap_or(false)
}

fn verify(public_key_blob: &[u8], data: &[u8], signature: &[u8]) -> Option<bool> {
    let mut key = WireReader(public_key_blob);
    let mut sig = WireReader(signature);
    let algorithm = key.string()?;
    if sig.string()? != algorithm {
        return Some(false);
    }
    let body = sig.string()?;
    if !sig.is_empty() {
        return Some(false);
    }
    match algorithm {
        b"ssh-ed25519" => {
            let public: [u8; 32] = key.string()?.try_into().ok()?;
            if !key.is_empty() {
                return Some(false);
            }
            let public = ed25519_dalek::VerifyingKey::from_bytes(&public).ok()?;
            let body = ed25519_dalek::Signature::from_slice(body).ok()?;
            Some(public.verify_strict(data, &body).is_ok())
        }
        b"ecdsa-sha2-nistp256" => {
            if key.string()? != NISTP256.as_bytes() {
                return Some(false);
            }
            let public = p256::ecdsa::VerifyingKey::from_sec1_bytes(key.string()?).ok()?;
            if !key.is_empty() {
                return Some(false);
            }
            let mut body = WireReader(body);
            let r = body.mpint::<32>()?;
            let s = body.mpint::<32>()?;
            if !body.is_empty() {
                return Some(false);
            }
            let body = p256::ecdsa::Signature::from_scalars(r, s).ok()?;
            Some(public.verify(data, &body).is_ok())
        }
        _ => Some(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    const PASSPHRASE: &str = "correct horse battery";

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("ssh")
    }

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(fixtures().join(name)).unwrap()
    }

    /// The private key file of a fixture: `<name>` or `<name>.pem`.
    fn private_fixture(name: &str) -> String {
        let path = fixtures().join(name);
        if path.exists() {
            fixture(name)
        } else {
            fixture(&format!("{name}.pem"))
        }
    }

    /// `(file, bits, fingerprint, comment, type)` from `ssh-keygen -lf` of every fixture.
    fn expected() -> Vec<(String, usize, String, String, String)> {
        fixture("fingerprints.txt")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let (file, rest) = line.split_once('\t').unwrap();
                let (bits, rest) = rest.split_once(' ').unwrap();
                let (fingerprint, rest) = rest.split_once(' ').unwrap();
                let (comment, kind) = rest.trim_end().rsplit_once(' ').unwrap();
                let comment = if comment == "no comment" { "" } else { comment };
                (
                    file.to_string(),
                    bits.parse().unwrap(),
                    fingerprint.to_string(),
                    comment.to_string(),
                    kind.trim_matches(|c| c == '(' || c == ')').to_string(),
                )
            })
            .collect()
    }

    fn parse(name: &str) -> SshKeyData {
        let passphrase = name.contains("_enc").then(|| PASSPHRASE.to_string());
        ssh_key_data_from_private(&private_fixture(name), passphrase)
            .unwrap_or_else(|err| panic!("{name}: {err}"))
    }

    #[test]
    fn every_fixture_matches_ssh_keygen() {
        let all = expected();
        assert_eq!(all.len(), 13);
        for (file, bits, fingerprint, comment, kind) in all {
            let data = parse(&file);
            assert_eq!(data.fingerprint, fingerprint, "{file}");
            assert_eq!(data.comment, comment, "{file}");
            assert_eq!(
                data.public_key,
                fixture(&format!("{file}.pub")).trim(),
                "{file}"
            );
            let key_type = match kind.as_str() {
                "ED25519" => "ed25519".to_string(),
                "ECDSA" => format!("ecdsa-p{bits}"),
                "RSA" => format!("rsa-{bits}"),
                other => panic!("{other}"),
            };
            assert_eq!(data.key_type, key_type, "{file}");
            assert!(!data.agent);
            assert_eq!(
                ssh_public_key_fingerprint(&data.public_key).unwrap(),
                fingerprint
            );
        }
    }

    #[test]
    fn sec1_key_reads_like_its_pkcs8_twin() {
        let sec1 = parse("p256_sec1");
        let pkcs8 = parse("p256_pkcs8");
        assert_eq!(sec1.key_type, "ecdsa-p256");
        // The same key gives the same stored text, however it came in.
        assert_eq!(sec1, pkcs8);
    }

    #[test]
    fn encrypted_keys_ask_for_the_passphrase() {
        for file in [
            "ed25519_enc",
            "ed25519_enc16",
            "ecdsa256_enc",
            "ecdsa384_enc",
            "ecdsa521_enc",
            "rsa_enc",
        ] {
            let text = fixture(file);
            assert!(ssh_key_is_encrypted(&text), "{file}");
            assert_eq!(
                ssh_key_data_from_private(&text, None),
                Err(SshKeyError::NeedsPassphrase),
                "{file}"
            );
            assert_eq!(
                ssh_key_data_from_private(&text, Some(String::new())),
                Err(SshKeyError::NeedsPassphrase),
                "{file}"
            );
            let wrong = ssh_key_data_from_private(&text, Some("wrong horse".into())).unwrap_err();
            assert_eq!(wrong, SshKeyError::WrongPassphrase, "{file}");
            assert_eq!(wrong.code(), "wrong_passphrase");
            assert!(!wrong.to_string().contains("wrong horse"));

            // Stored decrypted: reads again without the passphrase, same key and comment.
            let data = parse(file);
            assert!(data
                .private_key
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
            assert!(!ssh_key_is_encrypted(&data.private_key));
            let again = ssh_key_data_from_private(&data.private_key, None).unwrap();
            assert_eq!(again, data, "{file}");
        }
        for file in ["ed25519", "rsa", "p256_pkcs8"] {
            assert!(!ssh_key_is_encrypted(&private_fixture(file)), "{file}");
            // A passphrase for a key without one is ignored.
            let with = ssh_key_data_from_private(&private_fixture(file), Some("x".into()));
            assert_eq!(with.unwrap(), parse(file));
        }
    }

    #[test]
    fn crlf_and_surrounding_text_are_accepted() {
        let text = fixture("ed25519").replace('\n', "\r\n");
        let pasted = format!("my key:\r\n  {text}  \r\nthanks");
        assert_eq!(
            ssh_key_data_from_private(&pasted, None).unwrap(),
            parse("ed25519")
        );
    }

    #[test]
    fn bad_input_is_named_without_echoing_it() {
        let public = fixture("ed25519.pub");
        let err = ssh_key_data_from_private(&public, None).unwrap_err();
        assert_eq!(err, invalid(PUBLIC_ONLY));
        assert_eq!(err.code(), "invalid");
        assert_eq!(
            ssh_key_data_from_private("hello", None),
            Err(invalid(NOT_A_KEY))
        );
        assert_eq!(
            ssh_key_data_from_private(&"A".repeat(MAX_KEY_TEXT + 1), None),
            Err(invalid(TOO_LONG))
        );
        assert_eq!(
            ssh_key_data_from_private(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----",
                None
            ),
            Err(invalid(ENCRYPTED_PKCS8))
        );
        assert_eq!(
            ssh_key_data_from_private(
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
                None
            ),
            Err(invalid(OLD_PEM))
        );

        // A damaged body: one character of the base64 changed.
        let text = fixture("ed25519");
        let secret_line = text.lines().nth(3).unwrap().to_string();
        let mut damaged = secret_line.clone().into_bytes();
        damaged[10] = if damaged[10] == b'A' { b'B' } else { b'A' };
        let damaged = text.replace(&secret_line, std::str::from_utf8(&damaged).unwrap());
        let err = ssh_key_data_from_private(&damaged, None).unwrap_err();
        assert!(matches!(err, SshKeyError::Invalid { .. }));
        assert!(!err.to_string().contains(&secret_line[..20]));
        assert!(!format!("{err:?}").contains(&secret_line[..20]));
    }

    /// An encrypted key whose file asks for more bcrypt rounds than [`MAX_KDF_ROUNDS`] is refused
    /// before any work.
    #[test]
    fn too_many_kdf_rounds_are_refused() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let text = fixture("ed25519_enc");
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut bytes = b64.decode(body).unwrap();
        // magic, string cipher, string kdf name, string kdf options (string salt, u32 rounds).
        let mut at = 15;
        for _ in 0..2 {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4 + len;
        }
        at += 4; // kdf options length
        let salt = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4 + salt;
        assert_eq!(u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()), 4);
        bytes[at..at + 4].copy_from_slice(&(MAX_KDF_ROUNDS + 1).to_be_bytes());
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            b64.encode(&bytes)
        );
        assert_eq!(
            ssh_key_data_from_private(&pem, Some(PASSPHRASE.into())),
            Err(invalid(TOO_MANY_ROUNDS))
        );
    }

    #[test]
    fn sign_and_verify_round_trip() {
        for file in [
            "ed25519",
            "ed25519_enc",
            "ecdsa256",
            "ecdsa256_enc",
            "p256_pkcs8",
            "ed25519_pkcs8",
        ] {
            let data = parse(file);
            assert!(ssh_can_sign(&data.key_type));
            let signer = SshSigner::from_private_key(&data.private_key).unwrap();
            assert_eq!(signer.fingerprint(), data.fingerprint);
            assert_eq!(signer.comment(), data.comment);
            let line_blob = {
                use base64::Engine as _;
                let b64 = data.public_key.split(' ').nth(1).unwrap();
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .unwrap()
            };
            assert_eq!(signer.public_key_blob(), line_blob);
            assert!(data.public_key.starts_with(signer.algorithm()));

            let message = b"session id and userauth request";
            let signature = signer.sign(message);
            let mut reader = WireReader(&signature);
            assert_eq!(reader.string().unwrap(), signer.algorithm().as_bytes());
            let body = reader.string().unwrap();
            assert!(reader.is_empty());
            if signer.algorithm() == SSH_ED25519 {
                assert_eq!(body.len(), 64);
            }
            assert!(
                ssh_verify_signature(signer.public_key_blob(), message, &signature),
                "{file}"
            );
            assert!(!ssh_verify_signature(
                signer.public_key_blob(),
                b"other data",
                &signature
            ));
            let mut flipped = signature.clone();
            *flipped.last_mut().unwrap() ^= 1;
            assert!(!ssh_verify_signature(
                signer.public_key_blob(),
                message,
                &flipped
            ));
            let other = SshSigner::from_private_key(&parse("ecdsa256_enc").private_key).unwrap();
            if other.fingerprint() != signer.fingerprint() {
                assert!(!ssh_verify_signature(
                    other.public_key_blob(),
                    message,
                    &signature
                ));
            }
        }
    }

    /// ECDSA signatures checked with p256 directly, apart from this module's verifier, and with
    /// r and s values that need the mpint leading zero.
    #[test]
    fn ecdsa_signature_encoding() {
        let signer = SshSigner::from_private_key(&parse("ecdsa256").private_key).unwrap();
        let public = {
            let mut reader = WireReader(signer.public_key_blob());
            reader.string().unwrap();
            assert_eq!(reader.string().unwrap(), b"nistp256");
            p256::ecdsa::VerifyingKey::from_sec1_bytes(reader.string().unwrap()).unwrap()
        };
        let mut high_bit = 0;
        for i in 0..64u32 {
            let message = i.to_be_bytes();
            let signature = signer.sign(&message);
            let mut outer = WireReader(&signature);
            assert_eq!(outer.string().unwrap(), b"ecdsa-sha2-nistp256");
            let mut inner = WireReader(outer.string().unwrap());
            for _ in 0..2 {
                let raw = inner.string().unwrap();
                assert!(raw.len() <= 33);
                if raw.len() == 33 {
                    assert_eq!(raw[0], 0);
                    assert!(raw[1] & 0x80 != 0);
                    high_bit += 1;
                } else {
                    assert!(raw[0] & 0x80 == 0 && raw[0] != 0);
                }
            }
            let mut outer = WireReader(&signature);
            outer.string().unwrap();
            let mut body = WireReader(outer.string().unwrap());
            let r = body.mpint::<32>().unwrap();
            let s = body.mpint::<32>().unwrap();
            let sig = p256::ecdsa::Signature::from_scalars(r, s).unwrap();
            assert!(public.verify(&message, &sig).is_ok());
        }
        assert!(
            high_bit > 0,
            "no r or s with the top bit set in 64 signatures"
        );
    }

    #[test]
    fn other_types_are_shown_but_not_signed_with() {
        for (file, key_type) in [
            ("ecdsa384", "ecdsa-p384"),
            ("ecdsa521", "ecdsa-p521"),
            ("rsa", "rsa-2048"),
            ("rsa_enc", "rsa-2048"),
        ] {
            let data = parse(file);
            assert!(!ssh_can_sign(&data.key_type));
            let err = SshSigner::from_private_key(&data.private_key).unwrap_err();
            assert_eq!(
                err,
                SshKeyError::UnsupportedForSigning {
                    key_type: key_type.into()
                }
            );
            assert_eq!(err.code(), "unsupported_for_signing");
            // RSA is never used: the text says so and points to Ed25519.
            assert_eq!(ssh_key_is_rsa(key_type), file.starts_with("rsa"));
            if ssh_key_is_rsa(key_type) {
                assert_eq!(
                    err.to_string(),
                    "RSA keys can't be used with Passyble's SSH agent. Generate an Ed25519 key instead"
                );
            } else {
                assert!(err.to_string().ends_with("keys yet"), "{err}");
            }
            // Exported unchanged.
            let exported = ssh_key_export_private(&data.private_key, None).unwrap();
            assert_eq!(ssh_key_data_from_private(&exported, None).unwrap(), data);
            assert_eq!(
                ssh_key_export_public(&data.private_key).unwrap(),
                data.public_key
            );
        }
    }

    #[test]
    fn generate_export_and_read_back() {
        for (algorithm, key_type, prefix) in [
            (SshKeyAlgorithm::Ed25519, "ed25519", "ssh-ed25519 "),
            (
                SshKeyAlgorithm::EcdsaP256,
                "ecdsa-p256",
                "ecdsa-sha2-nistp256 ",
            ),
        ] {
            let data = ssh_key_generate(algorithm, "me@laptop").unwrap();
            assert_eq!(data.key_type, key_type);
            assert_eq!(data.comment, "me@laptop");
            assert!(data.public_key.starts_with(prefix));
            assert!(data.public_key.ends_with(" me@laptop"));
            assert!(data.fingerprint.starts_with("SHA256:"));
            assert_eq!(
                ssh_key_data_from_private(&data.private_key, None).unwrap(),
                data
            );
            assert_ne!(ssh_key_generate(algorithm, "me@laptop").unwrap(), data);

            // Plain export.
            let plain = ssh_key_export_private(&data.private_key, None).unwrap();
            assert_eq!(ssh_key_data_from_private(&plain, None).unwrap(), data);
            let empty = ssh_key_export_private(&data.private_key, Some(String::new())).unwrap();
            assert!(!ssh_key_is_encrypted(&empty));

            // Encrypted export.
            let locked =
                ssh_key_export_private(&data.private_key, Some("export pass".into())).unwrap();
            assert!(locked.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
            assert!(ssh_key_is_encrypted(&locked));
            assert_eq!(
                ssh_key_data_from_private(&locked, None),
                Err(SshKeyError::NeedsPassphrase)
            );
            assert_eq!(
                ssh_key_data_from_private(&locked, Some("nope".into())),
                Err(SshKeyError::WrongPassphrase)
            );
            assert_eq!(
                ssh_key_data_from_private(&locked, Some("export pass".into())).unwrap(),
                data
            );
            assert_eq!(
                ssh_key_export_public(&data.private_key).unwrap(),
                data.public_key
            );
            if let Some(public) = keygen_public_of(&locked, "export pass", key_type) {
                assert_eq!(
                    public,
                    data.public_key
                        .split(' ')
                        .take(2)
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }

            // Signs and verifies.
            let signer = SshSigner::from_private_key(&data.private_key).unwrap();
            let signature = signer.sign(b"data");
            assert!(ssh_verify_signature(
                signer.public_key_blob(),
                b"data",
                &signature
            ));

            // ssh-keygen agrees on the fingerprint.
            if let Some(keygen) = ssh_keygen() {
                let dir = temp_dir(&format!("gen-{key_type}"));
                std::fs::write(dir.join("key.pub"), format!("{}\n", data.public_key)).unwrap();
                let out = Command::new(&keygen)
                    .arg("-lf")
                    .arg(dir.join("key.pub"))
                    .stdin(Stdio::null())
                    .output()
                    .unwrap();
                let text = String::from_utf8_lossy(&out.stdout);
                assert_eq!(
                    text.split(' ').nth(1),
                    Some(data.fingerprint.as_str()),
                    "{text}"
                );
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        assert_eq!(SshKeyAlgorithm::default(), SshKeyAlgorithm::Ed25519);
    }

    #[test]
    fn comment_can_be_changed() {
        let mut data = parse("ecdsa256");
        data.agent = true;
        let renamed = ssh_key_set_comment(data.clone(), "work laptop").unwrap();
        assert_eq!(renamed.comment, "work laptop");
        assert!(renamed.public_key.ends_with(" work laptop"));
        assert_eq!(renamed.fingerprint, data.fingerprint);
        assert!(renamed.agent);
        assert_eq!(
            ssh_key_data_from_private(&renamed.private_key, None)
                .unwrap()
                .comment,
            "work laptop"
        );
        let cleared = ssh_key_set_comment(renamed, "").unwrap();
        assert_eq!(cleared.public_key.split(' ').count(), 2);
    }

    #[test]
    fn debug_output_holds_no_secret() {
        for file in ["ed25519", "ecdsa256"] {
            let data = parse(file);
            let body = data.private_key.lines().nth(2).unwrap();
            let signer = SshSigner::from_private_key(&data.private_key).unwrap();
            for text in [format!("{data:?}"), format!("{signer:?}")] {
                assert!(!text.contains(body), "{text}");
                assert!(!text.contains("PRIVATE KEY"), "{text}");
                assert!(text.contains(&data.fingerprint), "{text}");
            }
        }
    }

    /// An unencrypted OpenSSH key file written the way OpenSSH writes it, mpints without leading
    /// zero bytes.
    fn openssh_pem(public_blob: &[u8], algorithm: &str, fields: &[u8], comment: &str) -> String {
        use base64::Engine as _;
        let mut section = Vec::new();
        put_u32(&mut section, 7);
        put_u32(&mut section, 7);
        put_string(&mut section, algorithm.as_bytes());
        section.extend_from_slice(fields);
        put_string(&mut section, comment.as_bytes());
        let mut pad = 1u8;
        while section.len() % 8 != 0 {
            section.push(pad);
            pad += 1;
        }
        let mut file = b"openssh-key-v1\0".to_vec();
        put_string(&mut file, b"none");
        put_string(&mut file, b"none");
        put_string(&mut file, b"");
        put_u32(&mut file, 1);
        put_string(&mut file, public_blob);
        put_string(&mut file, &section);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&file);
        let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        pem
    }

    /// OpenSSH writes a private scalar that starts with a zero byte shorter than the curve size;
    /// such keys are read, signed with, and exported in a form ssh-keygen reads back.
    #[test]
    fn short_ecdsa_scalars_are_read() {
        let mut scalar = [0u8; 32];
        scalar[2..].copy_from_slice(&[0x5a; 30]);
        let signing = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let mut blob = Vec::new();
        put_string(&mut blob, ECDSA_P256.as_bytes());
        put_string(&mut blob, NISTP256.as_bytes());
        put_string(&mut blob, point.as_bytes());
        let mut fields = Vec::new();
        put_string(&mut fields, NISTP256.as_bytes());
        put_string(&mut fields, point.as_bytes());
        put_mpint(&mut fields, &scalar);
        assert_eq!(fields.len(), 4 + 8 + 4 + 65 + 4 + 30);
        let pem = openssh_pem(&blob, ECDSA_P256, &fields, "short");
        let data = ssh_key_data_from_private(&pem, None).unwrap();
        assert_eq!(data.key_type, "ecdsa-p256");
        let signer = SshSigner::from_private_key(&data.private_key).unwrap();
        assert!(ssh_verify_signature(
            signer.public_key_blob(),
            b"x",
            &signer.sign(b"x")
        ));
        let exported = ssh_key_export_private(&data.private_key, Some("pw".into())).unwrap();
        assert_eq!(
            ssh_key_data_from_private(&exported, Some("pw".into()))
                .unwrap()
                .fingerprint,
            data.fingerprint
        );
        if let Some(public) = keygen_public_of(&exported, "pw", "short") {
            assert_eq!(
                public,
                data.public_key
                    .split(' ')
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
    }

    /// `ssh-keygen -y` of a private key file: its public key without the comment. `None` when
    /// ssh-keygen is missing or refuses the temporary file's permissions.
    fn keygen_public_of(private_key: &str, passphrase: &str, name: &str) -> Option<String> {
        let keygen = ssh_keygen()?;
        let dir = temp_dir(&format!("y-{name}"));
        let path = dir.join("key");
        std::fs::write(&path, private_key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Windows OpenSSH wants a key file only the user can read, like 0600.
        #[cfg(windows)]
        if let Ok(user) = std::env::var("USERNAME") {
            let _ = Command::new("icacls")
                .arg(&path)
                .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let out = Command::new(&keygen)
            .args(["-y", "-P", passphrase, "-f"])
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("ermissions") {
            eprintln!("ssh-keygen refused the temporary file's permissions: skipping");
            return None;
        }
        assert!(out.status.success(), "{stderr}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        Some(
            stdout
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" "),
        )
    }

    fn ssh_keygen() -> Option<PathBuf> {
        let windows = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
        if cfg!(windows) && windows.exists() {
            return Some(windows);
        }
        let probe = Command::new("ssh-keygen")
            .args(["-l", "-f", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if probe.is_ok() {
            Some(PathBuf::from("ssh-keygen"))
        } else {
            eprintln!("ssh-keygen not found: skipping the ssh-keygen checks");
            None
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("passyble-ssh-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The agent's signatures, wrapped as an SSHSIG file (what `ssh-keygen -Y sign` makes through
    /// an agent), verified by `ssh-keygen -Y verify`.
    #[test]
    fn ssh_keygen_verifies_agent_signatures() {
        use base64::Engine as _;
        use sha2::Digest as _;
        let Some(keygen) = ssh_keygen() else { return };
        let namespace = "file";
        let message = b"Passyble SSH agent test message\n";
        for (file, generated) in [
            ("ed25519", None),
            ("ecdsa256", None),
            ("generated-ed25519", Some(SshKeyAlgorithm::Ed25519)),
            ("generated-p256", Some(SshKeyAlgorithm::EcdsaP256)),
        ] {
            let data = match generated {
                Some(algorithm) => ssh_key_generate(algorithm, "demo").unwrap(),
                None => parse(file),
            };
            let signer = SshSigner::from_private_key(&data.private_key).unwrap();
            let hash = sha2::Sha512::digest(message);
            let mut signed = b"SSHSIG".to_vec();
            put_string(&mut signed, namespace.as_bytes());
            put_string(&mut signed, b"");
            put_string(&mut signed, b"sha512");
            put_string(&mut signed, &hash);
            let signature = signer.sign(&signed);

            let mut blob = b"SSHSIG".to_vec();
            put_u32(&mut blob, 1);
            put_string(&mut blob, signer.public_key_blob());
            put_string(&mut blob, namespace.as_bytes());
            put_string(&mut blob, b"");
            put_string(&mut blob, b"sha512");
            put_string(&mut blob, &signature);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
            let mut armored = String::from("-----BEGIN SSH SIGNATURE-----\n");
            for chunk in b64.as_bytes().chunks(70) {
                armored.push_str(std::str::from_utf8(chunk).unwrap());
                armored.push('\n');
            }
            armored.push_str("-----END SSH SIGNATURE-----\n");

            let dir = temp_dir(&format!("sig-{file}"));
            let key_line = data
                .public_key
                .split(' ')
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            std::fs::write(
                dir.join("allowed_signers"),
                format!("demo@passyble.test {key_line}\n"),
            )
            .unwrap();
            std::fs::write(dir.join("message"), message).unwrap();
            std::fs::write(dir.join("message.sig"), &armored).unwrap();
            let verify = |message_file: &str| {
                Command::new(&keygen)
                    .args(["-Y", "verify", "-f"])
                    .arg(dir.join("allowed_signers"))
                    .args(["-I", "demo@passyble.test", "-n", namespace, "-s"])
                    .arg(dir.join("message.sig"))
                    .stdin(std::fs::File::open(dir.join(message_file)).unwrap())
                    .output()
                    .unwrap()
            };
            let out = verify("message");
            assert!(
                out.status.success(),
                "{file}: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::write(dir.join("other"), b"another message\n").unwrap();
            assert!(!verify("other").status.success(), "{file}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
