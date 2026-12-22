//! The SSH agent: which keys it offers (marked for the agent, signable, at most 10, not from a
//! fill-only member's vault, none while locked), signatures that verify, the approval prompt and
//! its grants (cleared at every lock), denials, and the real thing over a test pipe or socket,
//! with Windows OpenSSH's `ssh-add` and `ssh-keygen` when they are installed. Demo keys only.
#![cfg(feature = "native")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_agent::ssh::proto::{self, Reader};
use pass_agent::ssh::server::{listen, SshAddress};
use pass_agent::ssh::{SshClient, SshSession};
use pass_agent::{
    Agent, AgentConfig, Consent, LinkedVaultConfig, PasskeyChoice, SshDecision, SshSignRequest,
    Ui,
};
use pass_core::ssh::{ssh_key_generate, ssh_verify_signature, SshKeyAlgorithm};
use pass_core::{Item, ItemKind, MemberRole, SharedKind, SshKeyData, UserKeyset, Vault};

struct SshUi {
    decision: Mutex<Option<SshDecision>>,
    asked: Mutex<Vec<SshSignRequest>>,
    unlock_asks: AtomicUsize,
    /// What `request_unlock` does: unlock with this password.
    unlock_with: Mutex<Option<(Arc<Agent>, String)>>,
    activity: AtomicUsize,
    no_prompt: AtomicBool,
}

impl Default for SshUi {
    fn default() -> Self {
        SshUi {
            decision: Mutex::new(Some(SshDecision::AllowOnce)),
            asked: Mutex::default(),
            unlock_asks: AtomicUsize::new(0),
            unlock_with: Mutex::default(),
            activity: AtomicUsize::new(0),
            no_prompt: AtomicBool::new(false),
        }
    }
}

impl Ui for SshUi {
    fn request_unlock(&self) -> bool {
        self.unlock_asks.fetch_add(1, Ordering::SeqCst);
        let Some((agent, password)) = self.unlock_with.lock().unwrap().clone() else {
            return false;
        };
        agent.unlock(&password).is_ok()
    }
    fn confirm_passkey_create(&self, _rp_id: &str, _user_name: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _rp_id: &str, _options: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
    fn notify_lock_state(&self, _locked: bool) {}
    fn confirm_ssh_sign(&self, request: &SshSignRequest) -> Option<SshDecision> {
        if self.no_prompt.load(Ordering::SeqCst) {
            return None;
        }
        self.asked.lock().unwrap().push(request.clone());
        *self.decision.lock().unwrap()
    }
    fn ssh_activity(&self) {
        self.activity.fetch_add(1, Ordering::SeqCst);
    }
}

const MASTER: &str = "demo master";

fn setup() -> (tempfile::TempDir, Arc<SshUi>, Arc<Agent>) {
    let dir = tempfile::tempdir().unwrap();
    let ui = Arc::new(SshUi::default());
    let agent = Agent::new(
        AgentConfig::new(
            dir.path().join("pass.vault"),
            "laptop".into(),
            Duration::from_secs(900),
        ),
        ui.clone(),
    );
    agent.create_vault(MASTER).unwrap();
    (dir, ui, agent)
}

fn key_item(title: &str, algorithm: SshKeyAlgorithm, agent: bool) -> Item {
    let mut data = ssh_key_generate(algorithm, &format!("{title}@demo")).unwrap();
    data.agent = agent;
    Item {
        kind: ItemKind::SshKey,
        title: title.into(),
        ssh_key: Some(data),
        ..Default::default()
    }
}

fn add_key(agent: &Agent, title: &str, algorithm: SshKeyAlgorithm, marked: bool) -> Item {
    agent
        .vault()
        .unwrap()
        .upsert(key_item(title, algorithm, marked))
        .unwrap()
}

fn client(program: &str) -> SshClient {
    SshClient {
        pid: Some(4242),
        program: program.into(),
    }
}

fn string(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    proto::put_string(&mut out, s);
    out
}

/// The identities answer as (blob, comment) pairs.
fn identities(agent: &Agent, session: &mut SshSession) -> Vec<(Vec<u8>, String)> {
    let answer = agent.ssh_message(session, &[proto::REQUEST_IDENTITIES]);
    parse_identities(&answer)
}

fn parse_identities(answer: &[u8]) -> Vec<(Vec<u8>, String)> {
    let mut r = Reader::new(answer);
    assert_eq!(r.byte().unwrap(), proto::IDENTITIES_ANSWER);
    let n = r.u32().unwrap();
    let out: Vec<_> = (0..n)
        .map(|_| {
            let blob = r.string().unwrap().to_vec();
            let comment = r.text().unwrap().to_string();
            (blob, comment)
        })
        .collect();
    assert!(r.is_empty());
    out
}

fn sign_message(blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = vec![proto::SIGN_REQUEST];
    m.extend(string(blob));
    m.extend(string(data));
    m.extend(0u32.to_be_bytes());
    m
}

/// Signs `data` with `blob`: the signature, or `None` for SSH_AGENT_FAILURE.
fn sign(agent: &Agent, session: &mut SshSession, blob: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let answer = agent.ssh_message(session, &sign_message(blob, data));
    parse_signature(&answer)
}

fn parse_signature(answer: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(answer);
    match r.byte().unwrap() {
        proto::FAILURE => None,
        proto::SIGN_RESPONSE => {
            let sig = r.string().unwrap().to_vec();
            assert!(r.is_empty());
            Some(sig)
        }
        other => panic!("unexpected answer {other}"),
    }
}

fn blob_of(item: &Item) -> Vec<u8> {
    let key = item.ssh_key.as_ref().unwrap();
    pass_core::ssh::SshSigner::from_private_key(&key.private_key)
        .unwrap()
        .public_key_blob()
        .to_vec()
}

#[test]
fn offers_marked_signable_keys_only_and_none_while_locked() {
    let (_dir, _ui, agent) = setup();
    let ed = add_key(&agent, "Work laptop", SshKeyAlgorithm::Ed25519, true);
    let p256 = add_key(&agent, "Build server", SshKeyAlgorithm::EcdsaP256, true);
    add_key(&agent, "Not for the agent", SshKeyAlgorithm::Ed25519, false);
    // RSA is never used: stored and shown as the user's data, never offered.
    let mut rsa = key_item("Old RSA", SshKeyAlgorithm::Ed25519, true);
    rsa.ssh_key.as_mut().unwrap().key_type = "rsa-4096".into();
    agent.vault().unwrap().upsert(rsa).unwrap();
    // A login is never a key.
    agent
        .vault()
        .unwrap()
        .upsert(Item {
            title: "Login".into(),
            password: "pw".into(),
            ..Default::default()
        })
        .unwrap();

    let mut session = SshSession::new(client("/usr/bin/ssh"));
    let keys = identities(&agent, &mut session);
    let comments: Vec<&str> = keys.iter().map(|(_, c)| c.as_str()).collect();
    // Sorted by title, the item title as the comment.
    assert_eq!(comments, ["Build server", "Work laptop"]);
    assert!(keys.iter().any(|(b, _)| *b == blob_of(&ed)));
    assert!(keys.iter().any(|(b, _)| *b == blob_of(&p256)));
    // The fingerprint the prompt shows is the one core computes (and ssh-keygen prints).
    let signer = pass_core::ssh::SshSigner::from_private_key(
        &ed.ssh_key.as_ref().unwrap().private_key,
    )
    .unwrap();
    assert_eq!(proto::fingerprint(&blob_of(&ed)), signer.fingerprint());
    assert_eq!(signer.fingerprint(), ed.ssh_key.as_ref().unwrap().fingerprint);

    agent.lock();
    assert!(identities(&agent, &mut session).is_empty());
}

#[test]
fn at_most_ten_keys() {
    let (_dir, _ui, agent) = setup();
    for i in 0..13 {
        add_key(&agent, &format!("Key {i:02}"), SshKeyAlgorithm::Ed25519, true);
    }
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    assert_eq!(identities(&agent, &mut session).len(), pass_agent::ssh::MAX_KEYS);
}

#[test]
fn signatures_verify_and_each_once_asks_again() {
    let (_dir, ui, agent) = setup();
    for (title, algorithm) in [
        ("Ed", SshKeyAlgorithm::Ed25519),
        ("P256", SshKeyAlgorithm::EcdsaP256),
    ] {
        let item = add_key(&agent, title, algorithm, true);
        let blob = blob_of(&item);
        let mut session = SshSession::new(client("/usr/bin/ssh"));
        let sig = sign(&agent, &mut session, &blob, b"challenge").expect("signed");
        assert!(ssh_verify_signature(&blob, b"challenge", &sig));
        assert!(!ssh_verify_signature(&blob, b"other", &sig));
        let asked = ui.asked.lock().unwrap().last().cloned().unwrap();
        assert_eq!(asked.key_title, title);
        assert_eq!(asked.item_id, item.id);
        assert_eq!(asked.fingerprint, item.ssh_key.as_ref().unwrap().fingerprint);
        assert_eq!(asked.client.program, "/usr/bin/ssh");
        assert!(asked.can_remember);
        assert_eq!(asked.vault, None);
    }
    let asked = ui.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    // Windows Hello or Touch ID after the first yes of the session only.
    assert!(asked[0].verify);
    assert!(!asked[1].verify);
    assert_eq!(asked[0].algorithm, "ssh-ed25519");
    assert_eq!(asked[1].algorithm, "ecdsa-sha2-nistp256");
    assert!(agent.ssh_grants().is_empty(), "Allow once grants nothing");
}

#[test]
fn allow_until_locked_is_per_program_and_ends_at_the_lock() {
    let (_dir, ui, agent) = setup();
    let item = add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true);
    let blob = blob_of(&item);
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowProgramUntilLock);
    let mut git = SshSession::new(client(r"C:\Program Files\Git\usr\bin\ssh.exe"));
    assert!(sign(&agent, &mut git, &blob, b"one").is_some());
    assert_eq!(ui.asked.lock().unwrap().len(), 1);
    let grants = agent.ssh_grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].key_title, "Ed");
    assert_eq!(grants[0].program, r"C:\Program Files\Git\usr\bin\ssh.exe");
    assert!(ui.activity.load(Ordering::SeqCst) >= 1);

    // The same program, another connection: no prompt.
    *ui.decision.lock().unwrap() = Some(SshDecision::Deny);
    let mut again = SshSession::new(client(r"C:\Program Files\Git\usr\bin\ssh.exe"));
    assert!(sign(&agent, &mut again, &blob, b"two").is_some());
    assert_eq!(ui.asked.lock().unwrap().len(), 1);
    // Another program asks (and is denied here).
    let mut other = SshSession::new(client("/usr/bin/other"));
    assert!(sign(&agent, &mut other, &blob, b"three").is_none());
    assert_eq!(ui.asked.lock().unwrap().len(), 2);

    // A lock ends the grant and the session's confirmation.
    agent.save().unwrap();
    agent.lock();
    assert!(agent.ssh_grants().is_empty());
    agent.unlock(MASTER).unwrap();
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowOnce);
    assert!(sign(&agent, &mut git, &blob, b"four").is_some());
    let asked = ui.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3);
    assert!(asked[2].verify, "the first yes after an unlock confirms the user again");

    // Revoke.
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowProgramUntilLock);
    assert!(sign(&agent, &mut git, &blob, b"five").is_some());
    let grant = agent.ssh_grants().pop().unwrap();
    assert!(agent.ssh_revoke(&grant.fingerprint, &grant.program_key));
    assert!(!agent.ssh_revoke(&grant.fingerprint, &grant.program_key));
    assert!(agent.ssh_grants().is_empty());
}

/// "Allow until locked" is for the program on this computer. A server the user forwarded the agent
/// to asks through the same program, and must not sign in elsewhere without the user noticing.
#[test]
fn a_forwarded_request_asks_every_time() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    let host = blob_of(&key_item("Host", SshKeyAlgorithm::Ed25519, true));
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowProgramUntilLock);
    let mut local = SshSession::new(client("/usr/bin/ssh"));
    assert!(sign(&agent, &mut local, &blob, b"one").is_some());
    assert_eq!(agent.ssh_grants().len(), 1);

    let mut forwarded = SshSession::new(client("/usr/bin/ssh"));
    let mut bind = vec![proto::EXTENSION];
    bind.extend(string(proto::SESSION_BIND.as_bytes()));
    bind.extend(string(&host));
    bind.extend(string(b"session id"));
    bind.extend(string(b"server signature"));
    bind.push(1);
    assert_eq!(agent.ssh_message(&mut forwarded, &bind), [proto::SUCCESS]);
    assert!(sign(&agent, &mut forwarded, &blob, b"two").is_some());
    let asked = ui.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "asked despite the grant");
    assert!(asked[1].forwarded && !asked[1].can_remember);
    *ui.decision.lock().unwrap() = Some(SshDecision::Deny);
    assert!(sign(&agent, &mut forwarded, &blob, b"three").is_none());
    assert_eq!(agent.ssh_grants().len(), 1, "the local program keeps its grant");
}

#[test]
fn an_unknown_program_gets_no_standing_grant() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowProgramUntilLock);
    let mut session = SshSession::new(SshClient::default());
    assert!(sign(&agent, &mut session, &blob, b"x").is_some());
    assert!(!ui.asked.lock().unwrap()[0].can_remember);
    assert!(agent.ssh_grants().is_empty());
}

#[test]
fn denied_refused_and_repeated_denials_stop_asking() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    *ui.decision.lock().unwrap() = Some(SshDecision::Deny);
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    for _ in 0..3 {
        assert!(sign(&agent, &mut session, &blob, b"x").is_none());
    }
    assert_eq!(ui.asked.lock().unwrap().len(), 3);
    // Refused without a prompt for two minutes.
    assert!(sign(&agent, &mut session, &blob, b"x").is_none());
    assert_eq!(ui.asked.lock().unwrap().len(), 3);
    // A denial grants nothing and doesn't count as the session's confirmation.
    assert!(agent.ssh_grants().is_empty());
    *ui.decision.lock().unwrap() = Some(SshDecision::AllowOnce);
    let mut other = SshSession::new(client("/usr/bin/git"));
    assert!(sign(&agent, &mut other, &blob, b"x").is_some());
    assert!(ui.asked.lock().unwrap()[3].verify);
}

#[test]
fn a_ui_without_the_prompt_signs_nothing() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    ui.no_prompt.store(true, Ordering::SeqCst);
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    assert!(sign(&agent, &mut session, &blob, b"x").is_none());
    // Still listed: the prompt decides.
    assert_eq!(identities(&agent, &mut session).len(), 1);
}

#[test]
fn unknown_keys_and_other_requests_fail() {
    let (_dir, ui, agent) = setup();
    let unmarked = blob_of(&add_key(&agent, "Off", SshKeyAlgorithm::Ed25519, false));
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    assert!(sign(&agent, &mut session, &unmarked, b"x").is_none());
    assert!(sign(&agent, &mut session, b"\0\0\0\x0bssh-ed25519", b"x").is_none());
    assert!(ui.asked.lock().unwrap().is_empty());
    // Add, remove, remove all, lock, unlock, extension query, garbage.
    for message in [
        vec![17u8, 0, 0, 0, 0],
        vec![18, 0, 0, 0, 0],
        vec![19],
        vec![22, 0, 0, 0, 1, b'p'],
        vec![23, 0, 0, 0, 1, b'p'],
        [vec![27], string(b"query")].concat(),
        vec![13, 1],
        vec![11, 0],
    ] {
        assert_eq!(agent.ssh_message(&mut session, &message), [proto::FAILURE]);
    }
}

#[test]
fn read_only_mode_signs_nothing() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    agent.set_update_required(true);
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    assert!(sign(&agent, &mut session, &blob, b"x").is_none());
    assert!(ui.asked.lock().unwrap().is_empty());
}

#[test]
fn a_locked_vault_asks_to_unlock_on_a_sign_request() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    agent.save().unwrap();
    agent.lock();
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    // Not unlocked: failure.
    assert!(sign(&agent, &mut session, &blob, b"x").is_none());
    assert_eq!(ui.unlock_asks.load(Ordering::SeqCst), 1);
    // Unlocked by the prompt: signed.
    *ui.unlock_with.lock().unwrap() = Some((agent.clone(), MASTER.into()));
    let sig = sign(&agent, &mut session, &blob, b"x").expect("signed after the unlock");
    assert!(ssh_verify_signature(&blob, b"x", &sig));
    assert_eq!(ui.unlock_asks.load(Ordering::SeqCst), 2);
    *ui.unlock_with.lock().unwrap() = None;
}

#[test]
fn the_prompt_names_the_server_and_user() {
    let (_dir, ui, agent) = setup();
    let blob = blob_of(&add_key(&agent, "Ed", SshKeyAlgorithm::Ed25519, true));
    let host = blob_of(&key_item("Host", SshKeyAlgorithm::Ed25519, true));
    let mut session = SshSession::new(client("/usr/bin/ssh"));

    let mut bind = vec![proto::EXTENSION];
    bind.extend(string(proto::SESSION_BIND.as_bytes()));
    bind.extend(string(&host));
    bind.extend(string(b"session id"));
    bind.extend(string(b"server signature"));
    bind.push(0);
    assert_eq!(agent.ssh_message(&mut session, &bind), [proto::SUCCESS]);
    // A broken bind fails without ending anything.
    assert_eq!(
        agent.ssh_message(&mut session, &bind[..bind.len() - 3]),
        [proto::FAILURE]
    );

    let mut data = string(b"session id");
    data.push(50);
    data.extend(string(b"git"));
    data.extend(string(b"ssh-connection"));
    data.extend(string(b"publickey"));
    data.push(1);
    data.extend(string(b"ssh-ed25519"));
    data.extend(string(&blob));
    assert!(sign(&agent, &mut session, &blob, &data).is_some());
    let asked = ui.asked.lock().unwrap()[0].clone();
    assert_eq!(asked.host.as_deref(), Some(proto::fingerprint(&host).as_str()));
    assert_eq!(asked.host_key_type.as_deref(), Some("ssh-ed25519"));
    assert_eq!(asked.user.as_deref(), Some("git"));
    assert!(!asked.forwarded);
    assert_eq!(asked.namespace, None);

    // ssh-keygen -Y sign -n git, no server.
    let mut sshsig = b"SSHSIG".to_vec();
    sshsig.extend(string(b"git"));
    sshsig.extend(string(b""));
    sshsig.extend(string(b"sha512"));
    sshsig.extend(string(&[1u8; 64]));
    let mut plain = SshSession::new(client("/usr/bin/ssh-keygen"));
    assert!(sign(&agent, &mut plain, &blob, &sshsig).is_some());
    let asked = ui.asked.lock().unwrap()[1].clone();
    assert_eq!(asked.namespace.as_deref(), Some("git"));
    assert_eq!(asked.host, None);
    assert_eq!(asked.user, None);
}

// --- Shared vaults --------------------------------------------------------------------------

const BOB: &str = "acc_bob";

fn home_verifying(keys: &pass_core::PublicKeys) -> Arc<Vault> {
    let kdf = pass_core::KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let home = Vault::create_with_kdf("demo master", "alice-home", kdf).unwrap();
    home.pin_contact(keys.clone(), pass_core::PERSONAL_SCOPE, &keys.fingerprint())
        .unwrap();
    home
}

/// Alice's shared vault with Bob in `role` and one SSH key marked for the agent (returned).
fn shared_file(
    alice: &UserKeyset,
    bob: &UserKeyset,
    role: MemberRole,
    title: &str,
    path: &Path,
) -> Item {
    let vault =
        Vault::create_shared(alice, SharedKind::Org, Some("org_acme".into()), "alice").unwrap();
    let bob_keys = bob.public_keys();
    vault
        .add_member(bob_keys.clone(), role, None, &home_verifying(&bob_keys))
        .unwrap();
    let item = vault
        .upsert(key_item(title, SshKeyAlgorithm::Ed25519, true))
        .unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vault.serialize().unwrap()).unwrap();
    item
}

#[test]
fn a_fill_only_members_keys_are_not_offered() {
    let (dir, ui, agent) = setup();
    let home = agent.vault().unwrap();
    let bob = home.ensure_user_keyset(BOB).unwrap();
    add_key(&agent, "Mine", SshKeyAlgorithm::Ed25519, true);
    agent.save().unwrap();
    let alice = UserKeyset::generate("acc_alice").unwrap();
    let path = |k: &str| -> PathBuf { dir.path().join("shared").join(format!("{k}.vault")) };
    shared_file(&alice, &bob, MemberRole::Edit, "Eng deploy", &path("eng"));
    shared_file(&alice, &bob, MemberRole::View, "Support", &path("support"));
    let fill = shared_file(&alice, &bob, MemberRole::Fill, "Fill only", &path("fill"));
    agent.set_linked_vaults(
        ["eng", "support", "fill"]
            .iter()
            .map(|k| LinkedVaultConfig::local(&format!("o-acme/{k}"), k, BOB, path(k)))
            .collect(),
    );
    assert_eq!(agent.open_vaults().len(), 4);
    let mut session = SshSession::new(client("/usr/bin/ssh"));
    let keys = identities(&agent, &mut session);
    let comments: Vec<&str> = keys.iter().map(|(_, c)| c.as_str()).collect();
    assert_eq!(comments, ["Mine", "Eng deploy", "Support"]);

    // A shared vault's key names its vault in the prompt.
    let eng = keys.iter().find(|(_, c)| c == "Eng deploy").unwrap().0.clone();
    let sig = sign(&agent, &mut session, &eng, b"x").expect("signed");
    assert!(ssh_verify_signature(&eng, b"x", &sig));
    assert_eq!(ui.asked.lock().unwrap()[0].vault.as_deref(), Some("eng"));

    // The fill-only key can't be used even by its blob.
    let asked = ui.asked.lock().unwrap().len();
    assert!(sign(&agent, &mut session, &blob_of(&fill), b"x").is_none());
    assert_eq!(ui.asked.lock().unwrap().len(), asked);
}

// --- Over a pipe or socket -------------------------------------------------------------------

fn test_address(dir: &Path) -> SshAddress {
    if cfg!(windows) {
        SshAddress::Pipe(format!(
            "passyble-ssh-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    } else {
        SshAddress::Socket(dir.join("agent").join("ssh-agent.sock"))
    }
}

fn connect(address: &SshAddress) -> interprocess::local_socket::Stream {
    use interprocess::local_socket::traits::Stream as _;
    use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ToFsName, ToNsName};
    let name = match address {
        SshAddress::Pipe(name) => name.clone().to_ns_name::<GenericNamespaced>().unwrap(),
        SshAddress::Socket(path) => path.clone().to_fs_name::<GenericFilePath>().unwrap(),
    };
    interprocess::local_socket::Stream::connect(name).unwrap()
}

fn request(stream: &mut interprocess::local_socket::Stream, message: &[u8]) -> Vec<u8> {
    proto::write_message(stream, message).unwrap();
    proto::read_message(stream).unwrap().unwrap()
}

#[test]
fn serves_over_a_pipe_or_socket() {
    let (dir, ui, agent) = setup();
    let item = add_key(&agent, "Over the pipe", SshKeyAlgorithm::Ed25519, true);
    let blob = blob_of(&item);
    let address = test_address(dir.path());
    let server = listen(agent.clone(), address.clone()).unwrap();

    let mut stream = connect(&address);
    let keys = parse_identities(&request(&mut stream, &[proto::REQUEST_IDENTITIES]));
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, blob);
    let sig = parse_signature(&request(&mut stream, &sign_message(&blob, b"pipe"))).unwrap();
    assert!(ssh_verify_signature(&blob, b"pipe", &sig));
    // The prompt knows the program at the other end: this test.
    let asked = ui.asked.lock().unwrap()[0].clone();
    assert_eq!(asked.client.pid, Some(std::process::id()));
    let me = std::env::current_exe().unwrap();
    assert_eq!(
        Path::new(&asked.client.program).file_name(),
        me.file_name(),
        "{asked:?}"
    );

    // A second listener on the same address fails (Windows: the pipe is taken).
    assert!(listen(agent.clone(), address.clone()).is_err());

    // A message over the limit ends the connection.
    let mut big = connect(&address);
    use std::io::Write as _;
    big.write_all(&((proto::MAX_MESSAGE as u32) + 1).to_be_bytes())
        .unwrap();
    let mut buf = [0u8; 1];
    use std::io::Read as _;
    assert!(matches!(big.read(&mut buf), Ok(0) | Err(_)));

    // Stopping closes the connections still open and frees the address at once.
    server.stop();
    assert!(matches!(stream.read(&mut buf), Ok(0) | Err(_)));
    let again = listen(agent.clone(), address.clone()).unwrap();
    let mut stream = connect(&address);
    assert_eq!(
        parse_identities(&request(&mut stream, &[proto::REQUEST_IDENTITIES])).len(),
        1
    );
    drop(again);
}

/// Windows' own OpenSSH clients against the agent on a test pipe: `ssh-add -L` lists the key and
/// `ssh-keygen -Y sign` signs with it through the agent, which `ssh-keygen -Y verify` accepts.
/// Skipped when Windows OpenSSH isn't installed. Runs in a temp folder; nothing in ~/.ssh.
#[cfg(windows)]
#[test]
fn windows_openssh_lists_and_signs_through_the_agent() {
    let openssh = PathBuf::from(r"C:\Windows\System32\OpenSSH");
    let (ssh_add, keygen) = (openssh.join("ssh-add.exe"), openssh.join("ssh-keygen.exe"));
    if !ssh_add.is_file() || !keygen.is_file() {
        eprintln!("Windows OpenSSH is not installed: skipped");
        return;
    }
    let (dir, ui, agent) = setup();
    let item = add_key(&agent, "OpenSSH test", SshKeyAlgorithm::Ed25519, true);
    let data: SshKeyData = item.ssh_key.clone().unwrap();
    let address = test_address(dir.path());
    let _server = listen(agent.clone(), address.clone()).unwrap();
    let sock = address.display();
    let run = |program: &Path, args: &[&str], stdin: Option<&Path>| {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .current_dir(dir.path())
            .env("SSH_AUTH_SOCK", &sock)
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path());
        if let Some(input) = stdin {
            cmd.stdin(std::fs::File::open(input).unwrap());
        }
        cmd.output().unwrap()
    };

    let out = run(&ssh_add, &["-L"], None);
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "ssh-add -L: {out:?}");
    let public = data.public_key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    assert!(listed.contains(&public), "{listed}");
    assert!(listed.contains("OpenSSH test"), "{listed}");

    let pub_file = dir.path().join("key.pub");
    std::fs::write(&pub_file, format!("{}\n", data.public_key)).unwrap();
    let message = dir.path().join("message.txt");
    std::fs::write(&message, "signed through Passyble's SSH agent\n").unwrap();
    let out = run(
        &keygen,
        &["-Y", "sign", "-f", "key.pub", "-n", "file", "message.txt"],
        None,
    );
    assert!(out.status.success(), "ssh-keygen -Y sign: {out:?}");
    let asked = ui.asked.lock().unwrap().last().cloned().unwrap();
    assert_eq!(asked.namespace.as_deref(), Some("file"));
    assert!(asked.client.program.to_lowercase().ends_with("ssh-keygen.exe"), "{asked:?}");

    std::fs::write(
        dir.path().join("allowed_signers"),
        format!("demo@example.com {public}\n"),
    )
    .unwrap();
    let out = run(
        &keygen,
        &[
            "-Y",
            "verify",
            "-f",
            "allowed_signers",
            "-I",
            "demo@example.com",
            "-n",
            "file",
            "-s",
            "message.txt.sig",
        ],
        Some(&message),
    );
    assert!(out.status.success(), "ssh-keygen -Y verify: {out:?}");
}
