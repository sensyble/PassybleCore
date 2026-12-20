//! Passphrase-encrypted OpenPGP messages (Proton Pass' `data.pgp`, or a `.pgp` / `.asc` export),
//! decrypted here (feature `import-pgp`) without an OpenPGP library. Only what a password-encrypted
//! export uses is read (RFC 9580):
//!
//! - a v4 SKESK with a v1 SEIPD: AES in CFB mode, checked with the SHA-1 modification detection
//!   code (OpenPGP.js, GopenPGP and GnuPG by default);
//! - a v6 SKESK with a v2 SEIPD: AES with OCB, GCM or EAX, checked chunk by chunk;
//! - the iterated and salted S2K (SHA-1 or SHA-2) or Argon2, the latter bounded before use;
//! - ZIP and ZLIB compression, ASCII armor.
//!
//! Anything else is refused with a clear error: messages encrypted for a public key, data without
//! integrity protection, ciphers other than AES, GnuPG's own OCB packet (v5 SKESK, packet 20) and
//! BZip2. No public-key algorithm is involved, so nothing here uses RSA. Signatures inside a
//! signed and encrypted message are skipped, not checked.

use zeroize::Zeroizing;

use crate::Result;

/// Whether `data` starts like a binary OpenPGP message encrypted with a passphrase (a
/// symmetric-key encrypted session key packet, tag 3, version 4, 5 or 6).
pub(crate) fn is_binary(data: &[u8]) -> bool {
    let Some(&first) = data.first() else {
        return false;
    };
    // New packet format with a one-octet length, or old format (tag 3) with a one- or
    // two-octet length.
    let body = match first {
        0xC3 if data.get(1).is_some_and(|&l| l < 192) => 2,
        0x8C => 2,
        0x8D => 3,
        _ => return false,
    };
    match data.get(body) {
        // v4: version, symmetric algorithm (1..=13), S2K type (0, 1, 3 or 4).
        Some(4) => {
            data.get(body + 1).is_some_and(|a| (1..=13).contains(a))
                && data
                    .get(body + 2)
                    .is_some_and(|t| matches!(t, 0 | 1 | 3 | 4))
        }
        Some(5) | Some(6) => data.get(body + 1).is_some(),
        _ => false,
    }
}

#[cfg(feature = "import-pgp")]
mod imp {
    use std::io::Read;

    use aes::cipher::BlockEncrypt;
    use aes_gcm::aead::consts::{U12, U15};
    use aes_gcm::aead::generic_array::typenum::Unsigned;
    use aes_gcm::aead::generic_array::GenericArray;
    use aes_gcm::aead::{AeadCore, AeadInPlace, KeyInit};
    use base64::Engine;
    use hkdf::Hkdf;
    use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
    use zeroize::Zeroizing;

    use super::super::encrypted::{damaged, too_heavy, unsupported_kdf, Kind};
    use super::super::{invalid, MAX_IMPORT_BYTES};
    use crate::i18n::tr;
    use crate::{PassError, Result};

    /// Most Argon2 S2K memory accepted: 2^20 KiB (1 GiB).
    const MAX_ARGON2_M_ENC: u8 = 20;
    /// Most packets in one packet sequence. An export has a handful.
    const MAX_PACKETS: usize = 256;
    /// Most nested compressed packets.
    const MAX_DEPTH: u8 = 2;
    /// The AES block size, the only one read.
    const BLOCK: usize = 16;
    /// The authentication tag of every AEAD mode read.
    const TAG: usize = 16;

    const TAG_PKESK: u8 = 1;
    const TAG_SIGNATURE: u8 = 2;
    const TAG_SKESK: u8 = 3;
    const TAG_ONE_PASS: u8 = 4;
    const TAG_COMPRESSED: u8 = 8;
    const TAG_SED: u8 = 9;
    const TAG_MARKER: u8 = 10;
    const TAG_LITERAL: u8 = 11;
    const TAG_SEIPD: u8 = 18;
    const TAG_GNUPG_OCB: u8 = 20;
    const TAG_PADDING: u8 = 21;

    fn unreadable() -> PassError {
        invalid(tr!("import.pgp_unreadable"))
    }

    fn unsupported() -> PassError {
        unsupported_kdf(Kind::Pgp)
    }

    fn broken() -> PassError {
        damaged(Kind::Pgp)
    }

    fn too_large() -> PassError {
        invalid(tr!(
            "import.too_large",
            megabytes = MAX_IMPORT_BYTES / (1024 * 1024)
        ))
    }

    // ---- Algorithms ------------------------------------------------------------------------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Cipher {
        Aes128,
        Aes192,
        Aes256,
    }

    impl Cipher {
        pub(super) fn from_id(id: u8) -> Option<Self> {
            match id {
                7 => Some(Self::Aes128),
                8 => Some(Self::Aes192),
                9 => Some(Self::Aes256),
                _ => None,
            }
        }

        pub(super) fn id(self) -> u8 {
            match self {
                Self::Aes128 => 7,
                Self::Aes192 => 8,
                Self::Aes256 => 9,
            }
        }

        pub(super) fn key_len(self) -> usize {
            match self {
                Self::Aes128 => 16,
                Self::Aes192 => 24,
                Self::Aes256 => 32,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Mode {
        Eax,
        Ocb,
        Gcm,
    }

    impl Mode {
        pub(super) fn from_id(id: u8) -> Option<Self> {
            match id {
                1 => Some(Self::Eax),
                2 => Some(Self::Ocb),
                3 => Some(Self::Gcm),
                _ => None,
            }
        }

        pub(super) fn id(self) -> u8 {
            match self {
                Self::Eax => 1,
                Self::Ocb => 2,
                Self::Gcm => 3,
            }
        }

        pub(super) fn nonce_len(self) -> usize {
            match self {
                Self::Eax => 16,
                Self::Ocb => 15,
                Self::Gcm => 12,
            }
        }
    }

    /// AES, for CFB.
    pub(super) enum Block {
        A128(aes::Aes128),
        A192(aes::Aes192),
        A256(aes::Aes256),
    }

    impl Block {
        pub(super) fn new(cipher: Cipher, key: &[u8]) -> Option<Self> {
            Some(match cipher {
                Cipher::Aes128 => Self::A128(aes::Aes128::new_from_slice(key).ok()?),
                Cipher::Aes192 => Self::A192(aes::Aes192::new_from_slice(key).ok()?),
                Cipher::Aes256 => Self::A256(aes::Aes256::new_from_slice(key).ok()?),
            })
        }

        fn encrypt(&self, block: &mut [u8; BLOCK]) {
            let block = GenericArray::from_mut_slice(block);
            match self {
                Self::A128(c) => c.encrypt_block(block),
                Self::A192(c) => c.encrypt_block(block),
                Self::A256(c) => c.encrypt_block(block),
            }
        }
    }

    /// Full-block CFB with an all-zero IV (RFC 9580 section 12.9), decrypting in place.
    pub(super) fn cfb_decrypt(block: &Block, data: &mut [u8]) {
        let mut register = Zeroizing::new([0u8; BLOCK]);
        for chunk in data.chunks_mut(BLOCK) {
            let mut stream = Zeroizing::new(*register);
            block.encrypt(&mut stream);
            register[..chunk.len()].copy_from_slice(chunk);
            for (b, k) in chunk.iter_mut().zip(stream.iter()) {
                *b ^= k;
            }
        }
    }

    /// The opposite of [`cfb_decrypt`], for the tests' messages.
    #[cfg(test)]
    pub(super) fn cfb_encrypt(block: &Block, data: &mut [u8]) {
        let mut register = [0u8; BLOCK];
        for chunk in data.chunks_mut(BLOCK) {
            let mut stream = register;
            block.encrypt(&mut stream);
            for (b, k) in chunk.iter_mut().zip(stream.iter()) {
                *b ^= k;
            }
            register[..chunk.len()].copy_from_slice(chunk);
        }
    }

    type Ocb<C> = ocb3::Ocb3<C, U15>;
    type Aes192Gcm = aes_gcm::AesGcm<aes::Aes192, U12>;

    fn aead_open<A: AeadInPlace + KeyInit>(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> bool {
        if nonce.len() != <A as AeadCore>::NonceSize::USIZE {
            return false;
        }
        let Ok(aead) = A::new_from_slice(key) else {
            return false;
        };
        aead.decrypt_in_place(GenericArray::from_slice(nonce), aad, buf)
            .is_ok()
    }

    /// Checks and removes the tag at the end of `buf` and decrypts the rest in place; `false`
    /// when the tag doesn't match (wrong key, or changed data).
    pub(super) fn open(
        cipher: Cipher,
        mode: Mode,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> bool {
        use aes::{Aes128, Aes192, Aes256};
        match (mode, cipher) {
            (Mode::Eax, Cipher::Aes128) => aead_open::<eax::Eax<Aes128>>(key, nonce, aad, buf),
            (Mode::Eax, Cipher::Aes192) => aead_open::<eax::Eax<Aes192>>(key, nonce, aad, buf),
            (Mode::Eax, Cipher::Aes256) => aead_open::<eax::Eax<Aes256>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes128) => aead_open::<Ocb<Aes128>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes192) => aead_open::<Ocb<Aes192>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes256) => aead_open::<Ocb<Aes256>>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes128) => aead_open::<aes_gcm::Aes128Gcm>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes192) => aead_open::<Aes192Gcm>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes256) => aead_open::<aes_gcm::Aes256Gcm>(key, nonce, aad, buf),
        }
    }

    /// The opposite of [`open`], for the tests' messages.
    #[cfg(test)]
    pub(super) fn seal(
        cipher: Cipher,
        mode: Mode,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) {
        fn go<A: AeadInPlace + KeyInit>(key: &[u8], nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) {
            A::new_from_slice(key)
                .unwrap()
                .encrypt_in_place(GenericArray::from_slice(nonce), aad, buf)
                .unwrap();
        }
        use aes::{Aes128, Aes192, Aes256};
        match (mode, cipher) {
            (Mode::Eax, Cipher::Aes128) => go::<eax::Eax<Aes128>>(key, nonce, aad, buf),
            (Mode::Eax, Cipher::Aes192) => go::<eax::Eax<Aes192>>(key, nonce, aad, buf),
            (Mode::Eax, Cipher::Aes256) => go::<eax::Eax<Aes256>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes128) => go::<Ocb<Aes128>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes192) => go::<Ocb<Aes192>>(key, nonce, aad, buf),
            (Mode::Ocb, Cipher::Aes256) => go::<Ocb<Aes256>>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes128) => go::<aes_gcm::Aes128Gcm>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes192) => go::<Aes192Gcm>(key, nonce, aad, buf),
            (Mode::Gcm, Cipher::Aes256) => go::<aes_gcm::Aes256Gcm>(key, nonce, aad, buf),
        }
    }

    // ---- String-to-key ---------------------------------------------------------------------

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum S2k {
        /// Type 3: the hash algorithm ID, the salt and the number of octets to hash.
        Iterated {
            hash: u8,
            salt: [u8; 8],
            count: usize,
        },
        /// Type 4: Argon2id with `t` passes, `p` lanes and 2^`m` KiB.
        Argon2 { salt: [u8; 16], t: u8, p: u8, m: u8 },
    }

    fn hash_supported(id: u8) -> bool {
        // SHA-1, SHA-256, SHA-384, SHA-512, SHA-224.
        matches!(id, 2 | 8 | 9 | 10 | 11)
    }

    /// The S2K specifier at the start of `b` and its length.
    pub(super) fn parse_s2k(b: &[u8]) -> Result<(S2k, usize)> {
        match b.first() {
            Some(3) => {
                let b = b.get(..11).ok_or_else(unreadable)?;
                if !hash_supported(b[1]) {
                    return Err(unsupported());
                }
                let c = b[10];
                let count = (16usize + usize::from(c & 15)) << (usize::from(c >> 4) + 6);
                Ok((
                    S2k::Iterated {
                        hash: b[1],
                        salt: b[2..10].try_into().map_err(|_| unreadable())?,
                        count,
                    },
                    11,
                ))
            }
            Some(4) => {
                let b = b.get(..20).ok_or_else(unreadable)?;
                Ok((
                    S2k::Argon2 {
                        salt: b[1..17].try_into().map_err(|_| unreadable())?,
                        t: b[17],
                        p: b[18],
                        m: b[19],
                    },
                    20,
                ))
            }
            // Simple and salted S2K (types 0 and 1) are only for keys of high entropy; nothing
            // exports with them. Others are private or unknown.
            Some(_) => Err(unsupported()),
            None => Err(unreadable()),
        }
    }

    /// Refuses Argon2 settings far beyond any app's default before anything is derived.
    fn check_s2k(s2k: &S2k) -> Result<()> {
        if let S2k::Argon2 { t, p, m, .. } = s2k {
            let work = (1u64 << (*m).min(40)).saturating_mul(u64::from(*t));
            if *m > MAX_ARGON2_M_ENC
                || *t > 32
                || *p > 32
                || work > super::super::encrypted::MAX_ARGON2_WORK
            {
                return Err(too_heavy(Kind::Pgp));
            }
            if *t == 0 || *p == 0 || u32::from(*p) * 8 > (1u32 << *m) {
                return Err(unreadable());
            }
        }
        Ok(())
    }

    fn iterated<D: Digest>(
        salt: &[u8; 8],
        password: &[u8],
        count: usize,
        key_len: usize,
    ) -> Zeroizing<Vec<u8>> {
        let mut unit = Zeroizing::new(Vec::with_capacity(salt.len() + password.len()));
        unit.extend_from_slice(salt);
        unit.extend_from_slice(password);
        let total = count.max(unit.len());
        // The salted password repeated to about 4 KiB: the same stream, hashed in fewer calls.
        let copies = (4096 / unit.len()).max(1);
        let mut run = Zeroizing::new(Vec::with_capacity(unit.len() * copies));
        for _ in 0..copies {
            run.extend_from_slice(&unit);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(key_len + 64));
        let mut preload = 0;
        while out.len() < key_len {
            let mut h = D::new();
            for _ in 0..preload {
                h.update([0u8]);
            }
            let mut left = total;
            while left >= run.len() {
                h.update(&run[..]);
                left -= run.len();
            }
            h.update(&run[..left]);
            out.extend_from_slice(&h.finalize());
            preload += 1;
        }
        out.truncate(key_len);
        out
    }

    /// The key of `key_len` octets that `s2k` derives from `password` ([`check_s2k`] first).
    pub(super) fn derive(s2k: &S2k, password: &str, key_len: usize) -> Result<Zeroizing<Vec<u8>>> {
        let pw = password.as_bytes();
        match s2k {
            S2k::Iterated { hash, salt, count } => Ok(match hash {
                2 => iterated::<sha1::Sha1>(salt, pw, *count, key_len),
                8 => iterated::<Sha256>(salt, pw, *count, key_len),
                9 => iterated::<Sha384>(salt, pw, *count, key_len),
                10 => iterated::<Sha512>(salt, pw, *count, key_len),
                11 => iterated::<Sha224>(salt, pw, *count, key_len),
                _ => return Err(unsupported()),
            }),
            S2k::Argon2 { salt, t, p, m } => {
                let params =
                    argon2::Params::new(1u32 << *m, u32::from(*t), u32::from(*p), Some(key_len))
                        .map_err(|_| unreadable())?;
                let mut out = Zeroizing::new(vec![0u8; key_len]);
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(pw, salt, &mut out)
                    .map_err(|_| unreadable())?;
                Ok(out)
            }
        }
    }

    // ---- Packets ---------------------------------------------------------------------------

    pub(super) struct Packet {
        pub(super) tag: u8,
        pub(super) body: Zeroizing<Vec<u8>>,
    }

    fn split(d: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
        (n <= d.len()).then(|| d.split_at(n))
    }

    /// The packet at the start of `data` (either header format, partial lengths joined) and what
    /// follows it. `None` when it is cut short or malformed.
    fn read_packet(data: &[u8]) -> Option<(Packet, &[u8])> {
        let (&first, mut rest) = data.split_first()?;
        if first & 0x80 == 0 {
            return None;
        }
        if first & 0x40 != 0 {
            let tag = first & 0x3f;
            let mut body: Option<Zeroizing<Vec<u8>>> = None;
            loop {
                let (&l0, r) = rest.split_first()?;
                let (len, partial, r) = match l0 {
                    0..=191 => (usize::from(l0), false, r),
                    192..=223 => {
                        let (&l1, r) = r.split_first()?;
                        (
                            ((usize::from(l0) - 192) << 8) + usize::from(l1) + 192,
                            false,
                            r,
                        )
                    }
                    255 => {
                        let (b, r) = split(r, 4)?;
                        (u32::from_be_bytes(b.try_into().ok()?) as usize, false, r)
                    }
                    _ => (1usize << (l0 & 0x1f), true, r),
                };
                let (chunk, r) = split(r, len)?;
                // Sized once, so a decrypted body isn't left behind in freed buffers.
                let b = body.get_or_insert_with(|| {
                    Zeroizing::new(Vec::with_capacity(if partial {
                        len + r.len()
                    } else {
                        len
                    }))
                });
                b.extend_from_slice(chunk);
                rest = r;
                if !partial {
                    return Some((Packet { tag, body: body? }, rest));
                }
            }
        }
        let tag = (first >> 2) & 0x0f;
        let (len, r) = match first & 3 {
            0 => {
                let (&l, r) = rest.split_first()?;
                (usize::from(l), r)
            }
            1 => {
                let (b, r) = split(rest, 2)?;
                (usize::from(u16::from_be_bytes([b[0], b[1]])), r)
            }
            2 => {
                let (b, r) = split(rest, 4)?;
                (u32::from_be_bytes(b.try_into().ok()?) as usize, r)
            }
            // Indeterminate: up to the end.
            _ => (rest.len(), rest),
        };
        let (chunk, r) = split(r, len)?;
        Some((
            Packet {
                tag,
                body: Zeroizing::new(chunk.to_vec()),
            },
            r,
        ))
    }

    fn packets(mut data: &[u8], err: fn() -> PassError) -> Result<Vec<Packet>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            if out.len() >= MAX_PACKETS {
                return Err(err());
            }
            let (p, rest) = read_packet(data).ok_or_else(err)?;
            out.push(p);
            data = rest;
        }
        Ok(out)
    }

    // ---- ASCII armor -----------------------------------------------------------------------

    pub(super) fn dearmor(text: &[u8]) -> Result<Vec<u8>> {
        let text = std::str::from_utf8(text).map_err(|_| unreadable())?;
        let mut lines = text.lines().map(str::trim_end);
        if lines.next() != Some("-----BEGIN PGP MESSAGE-----") {
            // A key, a signature or a clear-signed text.
            return Err(invalid(tr!("import.pgp_not_encrypted")));
        }
        let mut b64 = String::new();
        let mut headers = true;
        let mut ended = false;
        for line in lines {
            if line.starts_with("-----END PGP MESSAGE-----") {
                ended = true;
                break;
            }
            if headers {
                // "Comment: ..." and the like, up to a blank line. Base64 has no colon.
                if line.trim().is_empty() {
                    headers = false;
                    continue;
                }
                if line.contains(':') {
                    continue;
                }
                headers = false;
            }
            // The optional CRC-24 line, which RFC 9580 says not to rely on.
            if line.starts_with('=') && line.len() == 5 {
                continue;
            }
            b64.push_str(line.trim());
        }
        if !ended {
            return Err(unreadable());
        }
        let engine = base64::engine::GeneralPurpose::new(
            &base64::alphabet::STANDARD,
            base64::engine::GeneralPurposeConfig::new()
                .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        );
        engine.decode(b64.as_bytes()).map_err(|_| unreadable())
    }

    // ---- Encrypted session keys --------------------------------------------------------------

    pub(super) enum Skesk<'a> {
        V4 {
            cipher: Cipher,
            s2k: S2k,
            esk: &'a [u8],
        },
        V6 {
            cipher: Cipher,
            mode: Mode,
            s2k: S2k,
            iv: &'a [u8],
            /// The encrypted session key and its tag.
            esk: &'a [u8],
        },
    }

    impl<'a> Skesk<'a> {
        fn s2k(&self) -> &S2k {
            match self {
                Self::V4 { s2k, .. } | Self::V6 { s2k, .. } => s2k,
            }
        }

        fn parse(b: &'a [u8]) -> Result<Self> {
            match b.first() {
                Some(4) => {
                    let id = *b.get(1).ok_or_else(unreadable)?;
                    let cipher = Cipher::from_id(id).ok_or_else(unsupported)?;
                    let (s2k, used) = parse_s2k(&b[2..])?;
                    let esk = &b[2 + used..];
                    // No key (the S2K's key is the session key), or algorithm octet and key.
                    if !esk.is_empty() && !(17..=33).contains(&esk.len()) {
                        return Err(unreadable());
                    }
                    Ok(Self::V4 { cipher, s2k, esk })
                }
                Some(6) => {
                    let (head, rest) = split(b, 5).ok_or_else(unreadable)?;
                    let cipher = Cipher::from_id(head[2]).ok_or_else(unsupported)?;
                    let mode = Mode::from_id(head[3]).ok_or_else(unsupported)?;
                    let s2k_len = usize::from(head[4]);
                    if usize::from(head[1]) != 3 + s2k_len + mode.nonce_len() {
                        return Err(unreadable());
                    }
                    let (s2k_bytes, rest) = split(rest, s2k_len).ok_or_else(unreadable)?;
                    let (s2k, used) = parse_s2k(s2k_bytes)?;
                    if used != s2k_len {
                        return Err(unreadable());
                    }
                    let (iv, esk) = split(rest, mode.nonce_len()).ok_or_else(unreadable)?;
                    if esk.len() != cipher.key_len() + TAG {
                        return Err(unreadable());
                    }
                    Ok(Self::V6 {
                        cipher,
                        mode,
                        s2k,
                        iv,
                        esk,
                    })
                }
                // v5: GnuPG's OCB format (LibrePGP), which RFC 9580 doesn't define.
                Some(5) => Err(unsupported()),
                _ => Err(unreadable()),
            }
        }
    }

    /// The v1 SEIPD's cipher and session key from a v4 SKESK; `None` for a wrong password
    /// (as far as can be told without the data).
    fn session_v4(
        cipher: Cipher,
        s2k: &S2k,
        esk: &[u8],
        password: &str,
    ) -> Result<Option<(Cipher, Zeroizing<Vec<u8>>)>> {
        let key = derive(s2k, password, cipher.key_len())?;
        if esk.is_empty() {
            return Ok(Some((cipher, key)));
        }
        let block = Block::new(cipher, &key).ok_or_else(unreadable)?;
        let mut plain = Zeroizing::new(esk.to_vec());
        cfb_decrypt(&block, &mut plain);
        // A wrong password gives a random algorithm octet.
        match Cipher::from_id(plain[0]) {
            Some(c) if plain.len() == 1 + c.key_len() => {
                Ok(Some((c, Zeroizing::new(plain[1..].to_vec()))))
            }
            _ => Ok(None),
        }
    }

    /// The session key a v6 SKESK holds; `None` when its tag doesn't match (a wrong password).
    fn session_v6(
        cipher: Cipher,
        mode: Mode,
        s2k: &S2k,
        iv: &[u8],
        esk: &[u8],
        password: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let ikm = derive(s2k, password, cipher.key_len())?;
        let info = [0xC0 | TAG_SKESK, 6, cipher.id(), mode.id()];
        let mut kek = Zeroizing::new(vec![0u8; cipher.key_len()]);
        Hkdf::<Sha256>::new(None, &ikm)
            .expand(&info, &mut kek)
            .map_err(|_| unreadable())?;
        let mut buf = Zeroizing::new(esk.to_vec());
        Ok(open(cipher, mode, &kek, iv, &info, &mut buf).then_some(buf))
    }

    // ---- Encrypted data --------------------------------------------------------------------

    /// A v1 SEIPD's packets: `None` when the quick check says the key is wrong, damaged when the
    /// modification detection code doesn't match.
    fn open_v1(cipher: Cipher, key: &[u8], ct: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        const PREFIX: usize = BLOCK + 2;
        // 0xD3, 0x14, then the SHA-1 of everything before it.
        const MDC: usize = 22;
        if ct.len() < PREFIX + MDC {
            return Err(broken());
        }
        let block = Block::new(cipher, key).ok_or_else(unreadable)?;
        let mut plain = Zeroizing::new(ct.to_vec());
        cfb_decrypt(&block, &mut plain);
        if plain[BLOCK - 2..BLOCK] != plain[BLOCK..PREFIX] {
            return Ok(None);
        }
        let n = plain.len();
        let digest = sha1::Sha1::digest(&plain[..n - 20]);
        let marker = plain[n - MDC] == 0xD3 && plain[n - MDC + 1] == 0x14;
        if !(crate::crypto::ct_eq(&digest, &plain[n - 20..]) & marker) {
            return Err(broken());
        }
        Ok(Some(Zeroizing::new(plain[PREFIX..n - MDC].to_vec())))
    }

    pub(super) struct SeipdV2<'a> {
        cipher: Cipher,
        mode: Mode,
        chunk_octet: u8,
        salt: &'a [u8],
        data: &'a [u8],
    }

    impl<'a> SeipdV2<'a> {
        fn parse(body: &'a [u8]) -> Result<Self> {
            let (head, data) = split(body, 4 + 32).ok_or_else(broken)?;
            let cipher = Cipher::from_id(head[1]).ok_or_else(unsupported)?;
            let mode = Mode::from_id(head[2]).ok_or_else(unsupported)?;
            // RFC 9580: readers accept 0..=16 (4 MiB chunks); writers never go above.
            if head[3] > 16 {
                return Err(unsupported());
            }
            Ok(Self {
                cipher,
                mode,
                chunk_octet: head[3],
                salt: &head[4..],
                data,
            })
        }

        fn info(&self) -> [u8; 5] {
            [
                0xC0 | TAG_SEIPD,
                2,
                self.cipher.id(),
                self.mode.id(),
                self.chunk_octet,
            ]
        }

        /// The packets inside, every chunk and the final tag checked.
        fn open(&self, session: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let (cipher, mode) = (self.cipher, self.mode);
            if session.len() != cipher.key_len() {
                return Err(broken());
            }
            let info = self.info();
            let iv_len = mode.nonce_len() - 8;
            let mut okm = Zeroizing::new(vec![0u8; cipher.key_len() + iv_len]);
            Hkdf::<Sha256>::new(Some(self.salt), session)
                .expand(&info, &mut okm)
                .map_err(|_| broken())?;
            let (key, iv) = okm.split_at(cipher.key_len());
            if self.data.len() < TAG {
                return Err(broken());
            }
            let (chunks, final_tag) = self.data.split_at(self.data.len() - TAG);
            let chunk = 1usize << (self.chunk_octet + 6);
            let mut nonce = Zeroizing::new(vec![0u8; mode.nonce_len()]);
            nonce[..iv_len].copy_from_slice(iv);
            let mut out = Zeroizing::new(Vec::with_capacity(chunks.len()));
            let mut index = 0u64;
            for piece in chunks.chunks(chunk + TAG) {
                if piece.len() < TAG {
                    return Err(broken());
                }
                nonce[iv_len..].copy_from_slice(&index.to_be_bytes());
                let mut buf = Zeroizing::new(piece.to_vec());
                if !open(cipher, mode, key, &nonce, &info, &mut buf) {
                    return Err(broken());
                }
                out.extend_from_slice(&buf);
                index += 1;
            }
            // The final tag covers the total length, so dropped chunks are noticed.
            nonce[iv_len..].copy_from_slice(&index.to_be_bytes());
            let mut aad = info.to_vec();
            aad.extend_from_slice(&(out.len() as u64).to_be_bytes());
            let mut buf = final_tag.to_vec();
            if !open(cipher, mode, key, &nonce, &aad, &mut buf) {
                return Err(broken());
            }
            Ok(out)
        }
    }

    // ---- Decrypted packets -----------------------------------------------------------------

    /// Reads at most `limit` + 1 octets, growing the buffer by hand so no copy of the plaintext
    /// is left in a freed allocation.
    fn read_limited(mut r: impl Read, limit: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::with_capacity(64 * 1024));
        let mut buf = Zeroizing::new([0u8; 16 * 1024]);
        loop {
            let n = r.read(&mut buf[..])?;
            if n == 0 {
                return Ok(out);
            }
            if out.capacity() - out.len() < n {
                let mut bigger =
                    Zeroizing::new(Vec::with_capacity((out.capacity() * 2).max(out.len() + n)));
                bigger.extend_from_slice(&out);
                out = bigger;
            }
            out.extend_from_slice(&buf[..n]);
            if out.len() > limit {
                return Ok(out);
            }
        }
    }

    fn decompress(body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (&algo, data) = body.split_first().ok_or_else(broken)?;
        // The literal data may take the whole import limit; its packet header a few octets more.
        let limit = MAX_IMPORT_BYTES + 1024;
        let out = match algo {
            0 => Zeroizing::new(data.to_vec()),
            1 => read_limited(flate2::read::DeflateDecoder::new(data), limit)
                .map_err(|_| broken())?,
            2 => read_limited(flate2::read::ZlibDecoder::new(data), limit).map_err(|_| broken())?,
            // BZip2 and private algorithms.
            _ => return Err(unsupported()),
        };
        if out.len() > limit {
            return Err(too_large());
        }
        Ok(out)
    }

    /// The literal data of a decrypted packet sequence: one literal or compressed packet, with
    /// one-pass signatures, signatures, markers and padding around it skipped.
    fn literal_data(plain: &[u8], depth: u8) -> Result<Zeroizing<Vec<u8>>> {
        let mut found = None;
        for p in packets(plain, broken)? {
            match p.tag {
                TAG_SIGNATURE | TAG_ONE_PASS | TAG_MARKER | TAG_PADDING => {}
                TAG_COMPRESSED | TAG_LITERAL if found.is_none() => found = Some(p),
                _ => return Err(broken()),
            }
        }
        let p = found.ok_or_else(broken)?;
        if p.tag == TAG_COMPRESSED {
            if depth >= MAX_DEPTH {
                return Err(broken());
            }
            return literal_data(&decompress(&p.body)?, depth + 1);
        }
        // Format octet, file name, date, then the data.
        let (_, rest) = split(&p.body, 1).ok_or_else(broken)?;
        let (&name_len, rest) = rest.split_first().ok_or_else(broken)?;
        let (_, rest) = split(rest, usize::from(name_len)).ok_or_else(broken)?;
        let (_, data) = split(rest, 4).ok_or_else(broken)?;
        if data.len() > MAX_IMPORT_BYTES {
            return Err(too_large());
        }
        Ok(Zeroizing::new(data.to_vec()))
    }

    // ---- The message -----------------------------------------------------------------------

    pub(crate) fn decrypt(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let trimmed = data.trim_ascii_start();
        let dearmored;
        let data = if trimmed.starts_with(b"-----BEGIN PGP") {
            dearmored = dearmor(trimmed)?;
            &dearmored[..]
        } else {
            data
        };
        let packets = packets(data, unreadable)?;
        let mut skesks = Vec::new();
        let mut public_key = false;
        let mut container = None;
        for p in &packets {
            match p.tag {
                TAG_MARKER | TAG_PADDING => {}
                TAG_SKESK if container.is_none() => skesks.push(&p.body[..]),
                TAG_PKESK if container.is_none() => public_key = true,
                TAG_SEIPD if container.is_none() => container = Some(&p.body[..]),
                // No integrity protection, or GnuPG's own OCB format.
                TAG_SED | TAG_GNUPG_OCB if container.is_none() => return Err(unsupported()),
                TAG_LITERAL | TAG_COMPRESSED | TAG_ONE_PASS | TAG_SIGNATURE
                    if container.is_none() && skesks.is_empty() && !public_key =>
                {
                    return Err(invalid(tr!("import.pgp_not_encrypted")));
                }
                _ => return Err(unreadable()),
            }
        }
        if skesks.is_empty() {
            return Err(if public_key {
                invalid(tr!("import.pgp_not_password"))
            } else {
                invalid(tr!("import.pgp_not_encrypted"))
            });
        }
        let container = container.ok_or_else(unreadable)?;
        let skesks = skesks
            .into_iter()
            .map(Skesk::parse)
            .collect::<Result<Vec<_>>>()?;
        for s in &skesks {
            check_s2k(s.s2k())?;
        }
        // A v4 SKESK goes with a v1 SEIPD, a v6 one with a v2 SEIPD.
        let version = container.first().copied();
        if !skesks.iter().any(|s| {
            matches!(
                (s, version),
                (Skesk::V4 { .. }, Some(1)) | (Skesk::V6 { .. }, Some(2))
            )
        }) {
            return Err(if matches!(version, Some(1) | Some(2)) {
                unreadable()
            } else {
                unsupported()
            });
        }
        let plain = match container.first() {
            Some(1) => {
                let mut found = None;
                for s in &skesks {
                    let Skesk::V4 { cipher, s2k, esk } = s else {
                        continue;
                    };
                    if let Some((c, key)) = session_v4(*cipher, s2k, esk, password)? {
                        if let Some(plain) = open_v1(c, &key, &container[1..])? {
                            found = Some(plain);
                            break;
                        }
                    }
                }
                found
            }
            Some(2) => {
                let seipd = SeipdV2::parse(container)?;
                let mut found = None;
                for s in &skesks {
                    let Skesk::V6 {
                        cipher,
                        mode,
                        s2k,
                        iv,
                        esk,
                    } = s
                    else {
                        continue;
                    };
                    if let Some(session) = session_v6(*cipher, *mode, s2k, iv, esk, password)? {
                        found = Some(seipd.open(&session)?);
                        break;
                    }
                }
                found
            }
            _ => return Err(unsupported()),
        };
        let plain = plain.ok_or(PassError::InvalidPassword)?;
        literal_data(&plain, 0)
    }
}

/// Decrypts a passphrase-encrypted OpenPGP message (armored or binary): its literal data.
/// `InvalidPassword` for a wrong passphrase.
#[cfg(feature = "import-pgp")]
pub(crate) fn decrypt(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    imp::decrypt(data, password)
}

#[cfg(not(feature = "import-pgp"))]
pub(crate) fn decrypt(_data: &[u8], _password: &str) -> Result<Zeroizing<Vec<u8>>> {
    Err(super::invalid(crate::i18n::tr!("import.encrypted_pgp")))
}

#[cfg(all(test, feature = "import-pgp"))]
#[path = "pgp_tests.rs"]
pub(crate) mod tests;
