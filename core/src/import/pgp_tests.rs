//! The OpenPGP reader against messages made by GnuPG 2.4 (testdata/pgp, demo data only), the
//! sample messages of RFC 9580 (v2 SEIPD with EAX, OCB and GCM; Argon2), and messages built here
//! for what those don't cover (Argon2 within bounds, v2 SEIPD with many chunks). Every message is
//! also tried with a wrong password, changed octets and cut short.

use std::io::Write;

use base64::Engine;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use super::imp::{self, Block, Cipher, Mode};
use crate::i18n::tr;
use crate::import::encrypted::{damaged, too_heavy, unsupported_kdf, Kind};
use crate::import::invalid;
use crate::PassError;

/// SHA-256 of testdata/pgp's plaintexts: a Proton Pass JSON export and 1500 lines of demo text.
const PROTON_SHA256: &str = "4cbb83f23ce68102c51ed4c0745006af1def218ac11f9d7a4a0a9b41e97b4bff";
const BIG_SHA256: &str = "da681da763260832ba3f7310ddea2b872b9ec0c7d6feaa396f1d7a42e056db01";
/// The passphrase of testdata/pgp.
const GNUPG_PW: &str = "demo-pw";

const AES256_ZIP: &[u8] = include_bytes!("testdata/pgp/cfb_aes256_zip.gpg");
const AES128_SHA1_ARMORED: &[u8] = include_bytes!("testdata/pgp/cfb_aes128_sha1_plain.asc");
const AES192_ZLIB: &[u8] = include_bytes!("testdata/pgp/cfb_aes192_zlib.gpg");
const BIG_PARTIAL: &[u8] = include_bytes!("testdata/pgp/cfb_big_partial.gpg");
const GNUPG_OCB: &[u8] = include_bytes!("testdata/pgp/librepgp_ocb.gpg");
const BZIP2: &[u8] = include_bytes!("testdata/pgp/bzip2.gpg");

/// RFC 9580 A.9.5, A.10.5 and A.11.5: "Hello, world!" with the passphrase "password", AES-128.
const RFC_EAX: &str = "-----BEGIN PGP MESSAGE-----

w0AGHgcBCwMIpa5XnR/F2Cv/aSJPkZmTs1Bvo7WaanPP+MXvxfQcV/tU4cImgV14
KPX5LEVOtl6+AKtZhsaObnxV0mkCBwEGn/kOOzIZZPOkKRPI3MZhkyUBUifvt+rq
pJ8EwuZ0F11KPSJu1q/LnKmsEiwUcOEcY9TAqyQcapOK1Iv5mlqZuQu6gyXeYQR1
QCWKt5Wala0FHdqW6xVDHf719eIlXKeCYVRuM5o=
-----END PGP MESSAGE-----
";
const RFC_OCB: &str = "-----BEGIN PGP MESSAGE-----

wz8GHQcCCwMIVqKY0vXjZFP/z8xcEWZO2520JZDX3EawckG2EsOBLP/76gDyNHsl
ZBEj+IeuYNT9YU4IN9gZ02zSaQIHAgYgpmH3MfyaMDK1YjMmAn46XY21dI6+/wsM
WRDQns3WQf+f04VidYA1vEl1TOG/P/+n2tCjuBBPUTPPQqQQCoPu9MobSAGohGv0
K82nyM6dZeIS8wHLzZj9yt5pSod61CRzI/boVw==
-----END PGP MESSAGE-----
";
const RFC_GCM: &str = "-----BEGIN PGP MESSAGE-----

wzwGGgcDCwMI6dOXhbIHAAj/tC58SD70iERXyzcmubPbn/d25fTZpAlS4kRymIUa
v/91Jt8t1VRBdXmneZ/SaQIHAwb8uUSQvLmLvcnRBsYJAmaUD3LontwhtVlrFXax
Ae0Pn/xvxtZbv9JNzQeQlm5tHoWjAFN4TLHYtqBpnvEhVaeyrWJYUxtXZR/Xd3kS
+pXjXZtAIW9ppMJI2yj/QzHxYykHOZ5v+Q==
-----END PGP MESSAGE-----
";
/// RFC 9580 A.12.1-3: v4 SKESK with Argon2 (t = 1, p = 4, m = 2^21 KiB), v1 SEIPD.
const RFC_ARGON2: [&str; 3] = [
    "-----BEGIN PGP MESSAGE-----
Comment: Encrypted using AES with 128-bit key
Comment: Session key: 01FE16BBACFD1E7B78EF3B865187374F

wycEBwScUvg8J/leUNU1RA7N/zE2AQQVnlL8rSLPP5VlQsunlO+ECxHSPgGYGKY+
YJz4u6F+DDlDBOr5NRQXt/KJIf4m4mOlKyC/uqLbpnLJZMnTq3o79GxBTdIdOzhH
XfA3pqV4mTzF
-----END PGP MESSAGE-----
",
    "-----BEGIN PGP MESSAGE-----
Comment: Encrypted using AES with 192-bit key

wy8ECAThTKxHFTRZGKli3KNH4UP4AQQVhzLJ2va3FG8/pmpIPd/H/mdoVS5VBLLw
F9I+AdJ1Sw56PRYiKZjCvHg+2bnq02s33AJJoyBexBI4QKATFRkyez2gldJldRys
LVg77Mwwfgl2n/d572WciAM=
-----END PGP MESSAGE-----
",
    "-----BEGIN PGP MESSAGE-----
Comment: Encrypted using AES with 256-bit key

wzcECQS4eJUgIG/3mcaILEJFpmJ8AQQVnZ9l7KtagdClm9UaQ/Z6M/5roklSGpGu
623YmaXezGj80j4B+Ku1sgTdJo87X1Wrup7l0wJypZls21Uwd67m9koF60eefH/K
95D1usliXOEm8ayQJQmZrjf6K6v9PWwqMQ==
-----END PGP MESSAGE-----
",
];

fn decrypt(data: &[u8], password: &str) -> crate::Result<Vec<u8>> {
    super::decrypt(data, password).map(|p| p.to_vec())
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn unsupported() -> PassError {
    unsupported_kdf(Kind::Pgp)
}

fn broken() -> PassError {
    damaged(Kind::Pgp)
}

fn unreadable() -> PassError {
    invalid(tr!("import.pgp_unreadable"))
}

// ---- Messages built here ------------------------------------------------------------------------

/// The S2K of a message built here.
pub(crate) enum TestS2k {
    /// Iterated and salted SHA-256, 65536 octets (what OpenPGP.js uses).
    Iterated,
    Argon2 {
        t: u8,
        p: u8,
        m: u8,
    },
}

/// Octets that look random enough for salts and prefixes, the same on every run.
fn filler(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| {
            let i = i as u8;
            seed.wrapping_mul(97)
                .wrapping_add(i.wrapping_mul(29))
                .rotate_left(u32::from(i % 7))
                ^ 0x5a
        })
        .collect()
}

fn put_packet(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(0xC0 | tag);
    match body.len() {
        n @ 0..=191 => out.push(n as u8),
        n @ 192..=8383 => {
            let m = n - 192;
            out.push((m >> 8) as u8 + 192);
            out.push(m as u8);
        }
        n => {
            out.push(255);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(body);
}

fn s2k_bytes(s2k: &TestS2k, seed: u8) -> Vec<u8> {
    match s2k {
        TestS2k::Iterated => [vec![3, 8], filler(seed, 8), vec![96]].concat(),
        TestS2k::Argon2 { t, p, m } => [vec![4], filler(seed, 16), vec![*t, *p, *m]].concat(),
    }
}

fn derive(s2k: &[u8], password: &str, len: usize) -> Vec<u8> {
    let (parsed, used) = imp::parse_s2k(s2k).unwrap();
    assert_eq!(used, s2k.len());
    imp::derive(&parsed, password, len).unwrap().to_vec()
}

fn literal(plain: &[u8]) -> Vec<u8> {
    let mut body = vec![b'b', 0, 0, 0, 0, 0];
    body.extend_from_slice(plain);
    let mut out = Vec::new();
    put_packet(&mut out, 11, &body);
    out
}

fn compressed(packets: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(packets).unwrap();
    let mut body = vec![2];
    body.extend(z.finish().unwrap());
    let mut out = Vec::new();
    put_packet(&mut out, 8, &body);
    out
}

fn armor(binary: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(binary);
    let mut out = String::from("-----BEGIN PGP MESSAGE-----\nComment: demo data\n\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    // A CRC-24 line, which the reader skips without checking.
    out.push_str("=AAAA\n-----END PGP MESSAGE-----\n");
    out.into_bytes()
}

/// A v1 SEIPD (AES-256, CFB with the MDC) around `inner` packets, with `session`.
fn seipd_v1(inner: &[u8], session: &[u8]) -> Vec<u8> {
    let mut data = filler(3, 16);
    let check = data[14..16].to_vec();
    data.extend_from_slice(&check);
    data.extend_from_slice(inner);
    data.extend_from_slice(&[0xD3, 0x14]);
    let mdc = sha1::Sha1::digest(&data);
    data.extend_from_slice(&mdc);
    imp::cfb_encrypt(&Block::new(Cipher::Aes256, session).unwrap(), &mut data);
    let mut body = vec![1];
    body.extend(data);
    let mut out = Vec::new();
    put_packet(&mut out, 18, &body);
    out
}

/// A passphrase-encrypted message like OpenPGP.js makes for Proton Pass: a v4 SKESK holding an
/// AES-256 session key, and a v1 SEIPD.
pub(crate) fn seal_v1(
    plain: &[u8],
    password: &str,
    s2k: TestS2k,
    compress: bool,
    armored: bool,
) -> Vec<u8> {
    let s2k = s2k_bytes(&s2k, 1);
    let kek = derive(&s2k, password, 32);
    let session = filler(2, 32);
    let mut esk = vec![9];
    esk.extend_from_slice(&session);
    imp::cfb_encrypt(&Block::new(Cipher::Aes256, &kek).unwrap(), &mut esk);
    let mut skesk = vec![4, 9];
    skesk.extend(s2k);
    skesk.extend(esk);
    let mut inner = literal(plain);
    if compress {
        inner = compressed(&inner);
    }
    let mut out = Vec::new();
    put_packet(&mut out, 3, &skesk);
    out.extend(seipd_v1(&inner, &session));
    if armored {
        armor(&out)
    } else {
        out
    }
}

/// A v6 SKESK and a v2 SEIPD with chunks of 2^(`chunk_octet` + 6) octets. `edit` may change the
/// sealed chunks (the last one is the final tag) before they are put together.
fn seal_v2_with(
    plain: &[u8],
    password: &str,
    cipher: Cipher,
    mode: Mode,
    chunk_octet: u8,
    edit: impl Fn(&mut Vec<Vec<u8>>),
) -> Vec<u8> {
    let key_len = cipher.key_len();
    let s2k = s2k_bytes(&TestS2k::Iterated, 4);
    let ikm = derive(&s2k, password, key_len);
    let info = [0xC3, 6, cipher.id(), mode.id()];
    let mut kek = vec![0u8; key_len];
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(&info, &mut kek)
        .unwrap();
    let iv = filler(5, mode.nonce_len());
    let session = filler(6, key_len);
    let mut esk = session.clone();
    imp::seal(cipher, mode, &kek, &iv, &info, &mut esk);
    let mut skesk = vec![
        6,
        (3 + s2k.len() + iv.len()) as u8,
        cipher.id(),
        mode.id(),
        s2k.len() as u8,
    ];
    skesk.extend(&s2k);
    skesk.extend(&iv);
    skesk.extend(esk);

    let salt = filler(7, 32);
    let sinfo = [0xD2, 2, cipher.id(), mode.id(), chunk_octet];
    let iv_len = mode.nonce_len() - 8;
    let mut okm = vec![0u8; key_len + iv_len];
    Hkdf::<Sha256>::new(Some(&salt), &session)
        .expand(&sinfo, &mut okm)
        .unwrap();
    let (key, iv) = okm.split_at(key_len);
    let nonce = |i: u64| [iv, &i.to_be_bytes()[..]].concat();
    let inner = literal(plain);
    let mut sealed = Vec::new();
    for (i, piece) in inner.chunks(1 << (chunk_octet + 6)).enumerate() {
        let mut buf = piece.to_vec();
        imp::seal(cipher, mode, key, &nonce(i as u64), &sinfo, &mut buf);
        sealed.push(buf);
    }
    let mut aad = sinfo.to_vec();
    aad.extend_from_slice(&(inner.len() as u64).to_be_bytes());
    let mut last = Vec::new();
    imp::seal(
        cipher,
        mode,
        key,
        &nonce(sealed.len() as u64),
        &aad,
        &mut last,
    );
    sealed.push(last);
    edit(&mut sealed);

    let mut body = vec![2, cipher.id(), mode.id(), chunk_octet];
    body.extend(&salt);
    body.extend(sealed.concat());
    let mut out = Vec::new();
    put_packet(&mut out, 3, &skesk);
    put_packet(&mut out, 18, &body);
    out
}

fn seal_v2(plain: &[u8], password: &str, cipher: Cipher, mode: Mode, chunk_octet: u8) -> Vec<u8> {
    seal_v2_with(plain, password, cipher, mode, chunk_octet, |_| {})
}

/// Every single-bit change and every cut of `sealed` fails, and nothing panics.
fn every_change_fails(sealed: &[u8], password: &str) {
    for i in 0..sealed.len() {
        let mut changed = sealed.to_vec();
        changed[i] ^= 0x01;
        assert!(decrypt(&changed, password).is_err(), "octet {i} changed");
    }
    for cut in 0..sealed.len() {
        assert!(decrypt(&sealed[..cut], password).is_err(), "cut at {cut}");
    }
}

// ---- GnuPG --------------------------------------------------------------------------------------

#[test]
fn gnupg_messages() {
    for (name, data, sha) in [
        ("AES-256, SHA-512 S2K, ZIP", AES256_ZIP, PROTON_SHA256),
        (
            "AES-128, SHA-1 S2K, armored, uncompressed",
            AES128_SHA1_ARMORED,
            PROTON_SHA256,
        ),
        ("AES-192, SHA-256 S2K, ZLIB", AES192_ZLIB, PROTON_SHA256),
        ("partial body lengths, 62 KB", BIG_PARTIAL, BIG_SHA256),
    ] {
        let plain = decrypt(data, GNUPG_PW).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(sha256_hex(&plain), sha, "{name}");
        assert_eq!(
            decrypt(data, "demo-pw ").unwrap_err(),
            PassError::InvalidPassword,
            "{name}"
        );
    }
}

#[test]
fn gnupg_messages_changed_or_cut() {
    let data = AES192_ZLIB;
    // In the SEIPD: its first ciphertext block (the quick check may still pass), the middle,
    // the MDC at the end.
    for i in [24, 30, data.len() / 2, data.len() - 22, data.len() - 1] {
        let mut changed = data.to_vec();
        changed[i] ^= 0x20;
        assert!(decrypt(&changed, GNUPG_PW).is_err(), "octet {i}");
    }
    for cut in [1, 14, 15, 40, data.len() / 2, data.len() - 1] {
        assert!(decrypt(&data[..cut], GNUPG_PW).is_err(), "cut at {cut}");
    }
    // Partial body lengths cut inside a part and at a part boundary.
    for cut in [600, BIG_PARTIAL.len() - 30] {
        assert!(
            decrypt(&BIG_PARTIAL[..cut], GNUPG_PW).is_err(),
            "cut at {cut}"
        );
    }
}

#[test]
fn gnupg_ocb_and_bzip2_are_refused() {
    // GnuPG's `--force-ocb` (v5 SKESK, packet 20): not RFC 9580.
    assert_eq!(decrypt(GNUPG_OCB, GNUPG_PW).unwrap_err(), unsupported());
    // BZip2 is only found once decrypted.
    assert_eq!(decrypt(BZIP2, GNUPG_PW).unwrap_err(), unsupported());
    assert_eq!(
        decrypt(BZIP2, "wrong").unwrap_err(),
        PassError::InvalidPassword
    );
}

// ---- RFC 9580 samples ---------------------------------------------------------------------------

#[test]
fn rfc9580_aead_samples() {
    for (name, armored) in [("EAX", RFC_EAX), ("OCB", RFC_OCB), ("GCM", RFC_GCM)] {
        let msg = armored.as_bytes();
        assert_eq!(
            decrypt(msg, "password").unwrap(),
            b"Hello, world!",
            "{name}"
        );
        assert_eq!(
            decrypt(msg, "Password").unwrap_err(),
            PassError::InvalidPassword,
            "{name}"
        );
        let binary = imp::dearmor(msg).unwrap();
        assert_eq!(decrypt(&binary, "password").unwrap(), b"Hello, world!");
        // The session key's tag fails for a changed SKESK; the data's for a changed SEIPD.
        let skesk_len = usize::from(binary[1]) + 2;
        let mut changed = binary.clone();
        changed[skesk_len - 3] ^= 1;
        assert_eq!(
            decrypt(&changed, "password").unwrap_err(),
            PassError::InvalidPassword,
            "{name}"
        );
        for i in [skesk_len + 40, binary.len() - 20, binary.len() - 1] {
            let mut changed = binary.clone();
            changed[i] ^= 1;
            assert_eq!(
                decrypt(&changed, "password").unwrap_err(),
                broken(),
                "{name} {i}"
            );
        }
        for cut in [3, skesk_len, skesk_len + 10, binary.len() - 1] {
            assert!(
                decrypt(&binary[..cut], "password").is_err(),
                "{name} cut {cut}"
            );
        }
    }
}

#[test]
fn rfc9580_argon2_samples_ask_too_much_memory() {
    // 2 GiB of Argon2 memory: refused before anything is derived.
    for armored in RFC_ARGON2 {
        assert_eq!(
            decrypt(armored.as_bytes(), "password").unwrap_err(),
            too_heavy(Kind::Pgp)
        );
    }
}

// ---- Messages built here ------------------------------------------------------------------------

#[test]
fn v1_with_argon2_compressed_and_armored() {
    let plain = b"{\"demo\":\"not a real secret\"}";
    for (s2k, compress, armored) in [
        (TestS2k::Iterated, false, false),
        (TestS2k::Iterated, true, true),
        (TestS2k::Argon2 { t: 1, p: 1, m: 10 }, false, true),
        (TestS2k::Argon2 { t: 2, p: 2, m: 12 }, true, false),
    ] {
        let sealed = seal_v1(plain, "pw", s2k, compress, armored);
        assert_eq!(decrypt(&sealed, "pw").unwrap(), plain);
        assert_eq!(
            decrypt(&sealed, "pw2").unwrap_err(),
            PassError::InvalidPassword
        );
    }
}

#[test]
fn v1_every_change_and_cut_fails() {
    let sealed = seal_v1(b"short demo text", "pw", TestS2k::Iterated, false, false);
    every_change_fails(&sealed, "pw");
}

#[test]
fn v2_many_chunks_every_mode() {
    // 203 octets of packets in 64-octet chunks: four chunks, the last one short.
    let plain: Vec<u8> = (0..194u8).collect();
    for cipher in [Cipher::Aes128, Cipher::Aes192, Cipher::Aes256] {
        for mode in [Mode::Eax, Mode::Ocb, Mode::Gcm] {
            let sealed = seal_v2(&plain, "pw", cipher, mode, 0);
            assert_eq!(
                decrypt(&sealed, "pw").unwrap(),
                plain,
                "{cipher:?} {mode:?}"
            );
            assert_eq!(
                decrypt(&sealed, "pw!").unwrap_err(),
                PassError::InvalidPassword
            );
        }
        // 128 octets of packets: exactly two full chunks. Then one big chunk.
        let exact = vec![7u8; 120];
        let sealed = seal_v2(&exact, "pw", cipher, Mode::Ocb, 0);
        assert_eq!(decrypt(&sealed, "pw").unwrap(), exact);
        let sealed = seal_v2(&exact, "pw", cipher, Mode::Ocb, 16);
        assert_eq!(decrypt(&sealed, "pw").unwrap(), exact);
    }
}

#[test]
fn v2_dropped_swapped_or_missing_chunks_are_damage() {
    let plain: Vec<u8> = (0..194u8).collect();
    let edits: [fn(&mut Vec<Vec<u8>>); 4] = [
        // The last data chunk dropped: the final tag counts the octets.
        |c| {
            let n = c.len();
            c.remove(n - 2);
        },
        |c| c.swap(0, 1),
        // No final tag.
        |c| {
            c.pop();
        },
        // A chunk repeated.
        |c| {
            let first = c[0].clone();
            c.insert(1, first);
        },
    ];
    for edit in edits {
        let sealed = seal_v2_with(&plain, "pw", Cipher::Aes128, Mode::Ocb, 0, edit);
        assert_eq!(decrypt(&sealed, "pw").unwrap_err(), broken());
    }
}

#[test]
fn v2_every_change_and_cut_fails() {
    let sealed = seal_v2(
        &(0..100u8).collect::<Vec<_>>(),
        "pw",
        Cipher::Aes256,
        Mode::Gcm,
        0,
    );
    every_change_fails(&sealed, "pw");
}

#[test]
fn other_messages_get_clear_errors() {
    let inner = literal(b"demo");
    let session = filler(2, 32);

    // Encrypted for a public key: the export has to be made with a passphrase.
    let mut pkesk = Vec::new();
    put_packet(&mut pkesk, 1, &[3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 8, 0xff]);
    pkesk.extend(seipd_v1(&inner, &session));
    assert_eq!(
        decrypt(&pkesk, "pw").unwrap_err(),
        invalid(tr!("import.pgp_not_password"))
    );

    // Not encrypted at all, as binary and armored; a public key block.
    assert_eq!(
        decrypt(&inner, "pw").unwrap_err(),
        invalid(tr!("import.pgp_not_encrypted"))
    );
    assert_eq!(
        decrypt(&armor(&inner), "pw").unwrap_err(),
        invalid(tr!("import.pgp_not_encrypted"))
    );
    let key =
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxjMEZ\n-----END PGP PUBLIC KEY BLOCK-----\n";
    assert_eq!(
        decrypt(key, "pw").unwrap_err(),
        invalid(tr!("import.pgp_not_encrypted"))
    );

    // Without integrity protection (packet 9).
    let v1 = seal_v1(b"demo", "pw", TestS2k::Iterated, false, false);
    let skesk_len = usize::from(v1[1]) + 2;
    let mut sed = v1[..skesk_len].to_vec();
    put_packet(&mut sed, 9, &[0u8; 40]);
    assert_eq!(decrypt(&sed, "pw").unwrap_err(), unsupported());

    // Another cipher in the SKESK (CAST5), simple S2K, an unknown hash.
    for (offset, value) in [(3, 3u8), (4, 0), (5, 1)] {
        let mut changed = v1.clone();
        changed[offset] = value;
        assert_eq!(
            decrypt(&changed, "pw").unwrap_err(),
            unsupported(),
            "{offset}"
        );
    }

    // Armor without its end line, or with broken base64.
    let armored = armor(&v1);
    let text = std::str::from_utf8(&armored).unwrap();
    let no_end = text.replace("-----END PGP MESSAGE-----\n", "");
    assert_eq!(decrypt(no_end.as_bytes(), "pw").unwrap_err(), unreadable());
    let bad = text.replace("Comment: demo data\n\n", "\n*");
    assert_eq!(decrypt(bad.as_bytes(), "pw").unwrap_err(), unreadable());
    // Line endings and the CRC line don't matter.
    let crlf = text.replace('\n', "\r\n");
    assert_eq!(decrypt(crlf.as_bytes(), "pw").unwrap(), b"demo");

    // A v6 SKESK in front of a v1 SEIPD.
    let v2 = seal_v2(b"demo", "pw", Cipher::Aes128, Mode::Ocb, 0);
    let v6_len = usize::from(v2[1]) + 2;
    let mut mixed = v2[..v6_len].to_vec();
    mixed.extend_from_slice(&v1[skesk_len..]);
    assert_eq!(decrypt(&mixed, "pw").unwrap_err(), unreadable());
}

#[test]
fn compressed_data_is_bounded() {
    // A ZLIB bomb: 60 MiB of zeros inside a literal packet, over the import limit once expanded.
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut header = vec![0xCB, 255];
    header.extend_from_slice(&(60u32 << 20).to_be_bytes());
    header.extend_from_slice(&[b'b', 0, 0, 0, 0, 0]);
    z.write_all(&header).unwrap();
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..60 {
        z.write_all(&zeros).unwrap();
    }
    let mut body = vec![2];
    body.extend(z.finish().unwrap());
    let mut packet = Vec::new();
    put_packet(&mut packet, 8, &body);

    let s2k = s2k_bytes(&TestS2k::Iterated, 1);
    let key = derive(&s2k, "pw", 32);
    let mut skesk = vec![4, 9];
    skesk.extend(s2k);
    let mut sealed = Vec::new();
    put_packet(&mut sealed, 3, &skesk);
    sealed.extend(seipd_v1(&packet, &key));
    let err = decrypt(&sealed, "pw").unwrap_err();
    assert_eq!(
        err,
        invalid(tr!(
            "import.too_large",
            megabytes = crate::import::MAX_IMPORT_BYTES / (1024 * 1024)
        ))
    );
}
