//! The SSH agent protocol (draft-miller-ssh-agent): framing, the requests Passyble answers and
//! the answers. Every message is `uint32 length, byte type, contents`; strings are `uint32
//! length, bytes`. Parsing never trusts a length: each one is checked against what is left.

use std::io::{self, Read, Write};

/// Longest message accepted either way (OpenSSH's own agent allows 256 KiB too). A longer one
/// ends the connection.
pub const MAX_MESSAGE: usize = 256 * 1024;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;

/// The extension through which OpenSSH 8.9 and later tell the agent which server a connection
/// goes to (the server's host key) and whether it is a forwarded one.
pub const SESSION_BIND: &str = "session-bind@openssh.com";

/// Most `session-bind@openssh.com` records kept per connection (OpenSSH keeps 16 too); more
/// are refused.
pub const MAX_BINDS: usize = 16;

/// One request from an SSH client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `SSH_AGENTC_REQUEST_IDENTITIES`: list the keys.
    Identities,
    /// `SSH_AGENTC_SIGN_REQUEST`.
    Sign {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        /// `SSH_AGENT_RSA_SHA2_256` (2) and `SSH_AGENT_RSA_SHA2_512` (4) choose an RSA
        /// signature's hash. Ignored: Passyble uses no RSA, and Ed25519 and ECDSA have one hash.
        flags: u32,
    },
    /// `session-bind@openssh.com`.
    SessionBind(SessionBind),
    /// Any other extension (answered with `SSH_AGENT_FAILURE`, as the draft asks).
    Extension(String),
    /// Anything else, including adding, removing and locking keys, which Passyble's agent never
    /// does (its keys live in the vault): `SSH_AGENT_FAILURE`.
    Other(u8),
}

/// `session-bind@openssh.com`: the server's host key, the session id, the server's signature of
/// the session id and whether the connection is forwarded. Only the structure is checked: the
/// host key is shown in the approval prompt and nothing depends on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub signature: Vec<u8>,
    pub forwarding: bool,
}

/// A message that could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reads SSH wire values from a byte slice.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader(bytes)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn byte(&mut self) -> Result<u8, Malformed> {
        let (&b, rest) = self.0.split_first().ok_or(Malformed)?;
        self.0 = rest;
        Ok(b)
    }

    pub fn bool(&mut self) -> Result<bool, Malformed> {
        Ok(self.byte()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32, Malformed> {
        if self.0.len() < 4 {
            return Err(Malformed);
        }
        let (head, rest) = self.0.split_at(4);
        self.0 = rest;
        Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    pub fn string(&mut self) -> Result<&'a [u8], Malformed> {
        let len = self.u32()? as usize;
        if len > self.0.len() {
            return Err(Malformed);
        }
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(s)
    }

    /// A string that must be UTF-8 text.
    pub fn text(&mut self) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.string()?).map_err(|_| Malformed)
    }
}

pub fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

/// Reads one message (its type and contents, without the length). `Ok(None)` at a clean end of
/// the stream; an empty or too long message is `InvalidData`, which ends the connection.
pub fn read_message<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match reader.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ssh agent message empty or too long",
        ));
    }
    let mut message = vec![0u8; len];
    reader.read_exact(&mut message)?;
    Ok(Some(message))
}

/// Writes one message with its length.
pub fn write_message<W: Write>(writer: &mut W, message: &[u8]) -> io::Result<()> {
    let mut framed = Vec::with_capacity(message.len() + 4);
    put_string(&mut framed, message);
    writer.write_all(&framed)?;
    writer.flush()
}

/// Reads a request (a message without its length).
pub fn parse(message: &[u8]) -> Result<Request, Malformed> {
    let mut r = Reader::new(message);
    match r.byte()? {
        REQUEST_IDENTITIES => {
            if !r.is_empty() {
                return Err(Malformed);
            }
            Ok(Request::Identities)
        }
        SIGN_REQUEST => {
            let key_blob = r.string()?.to_vec();
            let data = r.string()?.to_vec();
            let flags = r.u32()?;
            if !r.is_empty() {
                return Err(Malformed);
            }
            Ok(Request::Sign {
                key_blob,
                data,
                flags,
            })
        }
        EXTENSION => {
            let name = r.text()?;
            if name != SESSION_BIND {
                return Ok(Request::Extension(name.to_string()));
            }
            let host_key = r.string()?.to_vec();
            let session_id = r.string()?.to_vec();
            let signature = r.string()?.to_vec();
            let forwarding = r.bool()?;
            if !r.is_empty() || key_algorithm(&host_key).is_none() || session_id.is_empty() {
                return Err(Malformed);
            }
            Ok(Request::SessionBind(SessionBind {
                host_key,
                session_id,
                signature,
                forwarding,
            }))
        }
        other => Ok(Request::Other(other)),
    }
}

/// `SSH_AGENT_FAILURE`.
pub fn failure() -> Vec<u8> {
    vec![FAILURE]
}

/// `SSH_AGENT_SUCCESS`.
pub fn success() -> Vec<u8> {
    vec![SUCCESS]
}

/// `SSH_AGENT_IDENTITIES_ANSWER` with (public key blob, comment) pairs.
pub fn identities_answer<'a>(keys: impl IntoIterator<Item = (&'a [u8], &'a str)>) -> Vec<u8> {
    let keys: Vec<(&[u8], &str)> = keys.into_iter().collect();
    let mut out = vec![IDENTITIES_ANSWER];
    put_u32(&mut out, keys.len() as u32);
    for (blob, comment) in keys {
        put_string(&mut out, blob);
        put_string(&mut out, comment.as_bytes());
    }
    out
}

/// `SSH_AGENT_SIGN_RESPONSE` with a signature in SSH wire format.
pub fn sign_response(signature: &[u8]) -> Vec<u8> {
    let mut out = vec![SIGN_RESPONSE];
    put_string(&mut out, signature);
    out
}

/// The algorithm name a public key blob starts with (`ssh-ed25519`, `ecdsa-sha2-nistp256`), if it
/// looks like one: printable ASCII, 1 to 64 characters, followed by more data.
pub fn key_algorithm(blob: &[u8]) -> Option<&str> {
    let mut r = Reader::new(blob);
    let name = r.string().ok()?;
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.iter().all(|b| b.is_ascii_graphic())
        && !r.is_empty();
    ok.then(|| std::str::from_utf8(name).ok()).flatten()
}

/// The `SHA256:...` fingerprint of a public key blob, as `ssh-keygen -l` prints it.
pub fn fingerprint(blob: &[u8]) -> String {
    let hash = pass_core::sha256(blob.to_vec());
    let b64 = pass_core::b64url_encode(hash)
        .replace('-', "+")
        .replace('_', "/");
    format!("SHA256:{b64}")
}

/// What a client asks to sign, read from the data for the approval prompt. Untrusted: the client
/// says what it likes, so the prompt shows it as the client's claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// An SSH sign-in (`publickey` user authentication) as `user`; OpenSSH 8.9+ includes the
    /// server's host key (`publickey-hostbound-v00@openssh.com`).
    Login {
        user: String,
        host_key: Option<Vec<u8>>,
    },
    /// `ssh-keygen -Y sign` (Git commit signing uses namespace `git`, files `file`).
    Signature { namespace: String },
    /// Anything else.
    Other,
}

/// Longest user name or namespace kept for the prompt.
const MAX_LABEL: usize = 128;

fn label(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL)
        .collect();
    (!clean.trim().is_empty()).then_some(clean)
}

/// Reads what `data` of a sign request is. Never fails: what isn't recognised is
/// [`Purpose::Other`].
pub fn purpose(data: &[u8]) -> Purpose {
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        let mut r = Reader::new(rest);
        return match r.string().ok().and_then(label) {
            Some(namespace) => Purpose::Signature { namespace },
            None => Purpose::Other,
        };
    }
    login(data).unwrap_or(Purpose::Other)
}

/// RFC 4252 section 7: `string session id, byte 50, string user, string service, string
/// "publickey", bool TRUE, string algorithm, string key` (and `string host key` for the
/// host-bound method).
fn login(data: &[u8]) -> Option<Purpose> {
    const USERAUTH_REQUEST: u8 = 50;
    let mut r = Reader::new(data);
    r.string().ok()?;
    if r.byte().ok()? != USERAUTH_REQUEST {
        return None;
    }
    let user = label(r.string().ok()?)?;
    r.string().ok()?;
    let method = r.string().ok()?;
    if !r.bool().ok()? {
        return None;
    }
    r.string().ok()?;
    r.string().ok()?;
    let host_key = match method {
        b"publickey" => None,
        b"publickey-hostbound-v00@openssh.com" => {
            let key = r.string().ok()?;
            key_algorithm(key).map(|_| key.to_vec())
        }
        _ => return None,
    };
    r.is_empty().then_some(Purpose::Login { user, host_key })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, s);
        out
    }

    fn ed25519_blob() -> Vec<u8> {
        let mut blob = string(b"ssh-ed25519");
        blob.extend(string(&[7u8; 32]));
        blob
    }

    #[test]
    fn requests_from_vectors() {
        // `ssh-add -L`: length 1, type 11.
        let mut stream: &[u8] = &[0, 0, 0, 1, 11];
        let message = read_message(&mut stream).unwrap().unwrap();
        assert_eq!(parse(&message), Ok(Request::Identities));
        assert_eq!(read_message(&mut stream).unwrap(), None);

        let mut sign = vec![SIGN_REQUEST];
        sign.extend(string(&ed25519_blob()));
        sign.extend(string(b"to be signed"));
        sign.extend(4u32.to_be_bytes());
        assert_eq!(
            parse(&sign),
            Ok(Request::Sign {
                key_blob: ed25519_blob(),
                data: b"to be signed".to_vec(),
                flags: 4,
            })
        );

        let mut bind = vec![EXTENSION];
        bind.extend(string(SESSION_BIND.as_bytes()));
        bind.extend(string(&ed25519_blob()));
        bind.extend(string(b"session"));
        bind.extend(string(b"signature"));
        bind.push(1);
        assert_eq!(
            parse(&bind),
            Ok(Request::SessionBind(SessionBind {
                host_key: ed25519_blob(),
                session_id: b"session".to_vec(),
                signature: b"signature".to_vec(),
                forwarding: true,
            }))
        );

        let mut query = vec![EXTENSION];
        query.extend(string(b"query"));
        assert_eq!(parse(&query), Ok(Request::Extension("query".into())));

        // Add identity, remove all, lock: not for Passyble's agent.
        for t in [17u8, 19, 22, 23, 25, 200] {
            assert_eq!(parse(&[t, 1, 2, 3]), Ok(Request::Other(t)));
        }
    }

    #[test]
    fn answers_as_bytes() {
        assert_eq!(failure(), [5]);
        assert_eq!(success(), [6]);
        assert_eq!(
            identities_answer([(&b"AB"[..], "c")]),
            [12, 0, 0, 0, 1, 0, 0, 0, 2, b'A', b'B', 0, 0, 0, 1, b'c']
        );
        assert_eq!(identities_answer([]), [12, 0, 0, 0, 0]);
        assert_eq!(sign_response(b"sig"), [14, 0, 0, 0, 3, b's', b'i', b'g']);
        let mut out = Vec::new();
        write_message(&mut out, &[11]).unwrap();
        assert_eq!(out, [0, 0, 0, 1, 11]);
    }

    #[test]
    fn broken_messages_are_refused() {
        let mut sign = vec![SIGN_REQUEST];
        sign.extend(string(&ed25519_blob()));
        sign.extend(string(b"data"));
        sign.extend(0u32.to_be_bytes());
        // Every truncation fails, and so do trailing bytes.
        for cut in 1..sign.len() {
            assert_eq!(parse(&sign[..cut]), Err(Malformed), "cut at {cut}");
        }
        let mut longer = sign.clone();
        longer.push(0);
        assert_eq!(parse(&longer), Err(Malformed));
        assert_eq!(parse(&[]), Err(Malformed));
        assert_eq!(parse(&[11, 0]), Err(Malformed));
        // A string length past the end.
        assert_eq!(
            parse(&[13, 0xff, 0xff, 0xff, 0xff, 1, 2]),
            Err(Malformed)
        );
        // session-bind with a host key that isn't one, or without a session id.
        let bind = |host: &[u8], session: &[u8]| {
            let mut m = vec![EXTENSION];
            m.extend(string(SESSION_BIND.as_bytes()));
            m.extend(string(host));
            m.extend(string(session));
            m.extend(string(b"sig"));
            m.push(0);
            parse(&m)
        };
        assert_eq!(bind(b"", b"s"), Err(Malformed));
        assert_eq!(bind(&string(b"ssh ed25519"), b"s"), Err(Malformed));
        assert_eq!(bind(&ed25519_blob(), b""), Err(Malformed));
        assert!(bind(&ed25519_blob(), b"s").is_ok());
    }

    #[test]
    fn framing_limits() {
        // Empty and too long messages end the connection.
        for len in [0u32, MAX_MESSAGE as u32 + 1, u32::MAX] {
            let mut stream: &[u8] = &len.to_be_bytes();
            let e = read_message(&mut stream).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{len}");
        }
        // The largest allowed message is read.
        let mut big = (MAX_MESSAGE as u32).to_be_bytes().to_vec();
        big.extend(vec![11u8; MAX_MESSAGE]);
        let mut stream: &[u8] = &big;
        assert_eq!(read_message(&mut stream).unwrap().unwrap().len(), MAX_MESSAGE);
        // A stream cut inside the length or the message.
        let mut stream: &[u8] = &[0, 0];
        assert!(read_message(&mut stream).is_err());
        let mut stream: &[u8] = &[0, 0, 0, 5, 11];
        assert!(read_message(&mut stream).is_err());
    }

    /// A tiny deterministic generator: the parsers never panic on any input.
    #[test]
    fn random_bytes_never_panic() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut valid = vec![SIGN_REQUEST];
        valid.extend(string(&ed25519_blob()));
        valid.extend(string(b"data"));
        valid.extend(0u32.to_be_bytes());
        for round in 0..20_000 {
            let len = (next() % 96) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if round % 3 == 0 && !bytes.is_empty() {
                // Start from real requests and flip bytes, so deeper paths are reached.
                bytes = valid.clone();
                let at = (next() as usize) % bytes.len();
                bytes[at] = next() as u8;
            }
            if round % 5 == 0 && !bytes.is_empty() {
                bytes[0] = [11, 13, 27][(next() % 3) as usize];
            }
            let _ = parse(&bytes);
            let _ = purpose(&bytes);
            let _ = key_algorithm(&bytes);
            let mut framed: &[u8] = &bytes;
            let _ = read_message(&mut framed);
        }
    }

    #[test]
    fn what_is_signed() {
        // An SSH sign-in, plain and host-bound.
        let mut data = string(b"session id");
        data.push(50);
        data.extend(string(b"git"));
        data.extend(string(b"ssh-connection"));
        data.extend(string(b"publickey"));
        data.push(1);
        data.extend(string(b"ssh-ed25519"));
        data.extend(string(&ed25519_blob()));
        assert_eq!(
            purpose(&data),
            Purpose::Login {
                user: "git".into(),
                host_key: None
            }
        );
        let mut bound = string(b"session id");
        bound.push(50);
        bound.extend(string(b"alice\x07"));
        bound.extend(string(b"ssh-connection"));
        bound.extend(string(b"publickey-hostbound-v00@openssh.com"));
        bound.push(1);
        bound.extend(string(b"ssh-ed25519"));
        bound.extend(string(&ed25519_blob()));
        bound.extend(string(&ed25519_blob()));
        assert_eq!(
            purpose(&bound),
            Purpose::Login {
                user: "alice".into(),
                host_key: Some(ed25519_blob())
            }
        );
        // ssh-keygen -Y sign -n git.
        let mut sig = b"SSHSIG".to_vec();
        sig.extend(string(b"git"));
        sig.extend(string(b""));
        sig.extend(string(b"sha512"));
        sig.extend(string(&[1u8; 64]));
        assert_eq!(
            purpose(&sig),
            Purpose::Signature {
                namespace: "git".into()
            }
        );
        assert_eq!(purpose(b"random"), Purpose::Other);
        assert_eq!(purpose(&data[..data.len() - 1]), Purpose::Other);
    }

    #[test]
    fn fingerprints_like_ssh_keygen() {
        // The format only; the value is checked against core's (ssh-keygen tested) fingerprint
        // in the key tests.
        let blob = ed25519_blob();
        let fp = fingerprint(&blob);
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.contains('=') && !fp.contains('-') && !fp.contains('_'));
        assert_eq!(fp.len(), "SHA256:".len() + 43);
        assert_eq!(key_algorithm(&blob), Some("ssh-ed25519"));
        assert_eq!(key_algorithm(&string(b"ssh-ed25519")), None);
    }
}
