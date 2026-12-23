//! Vaults that go to the Team owner, against a made-up account service and file server: Mia manages a vault alone, Olga
//! owns the Team, Ed edits. Demo data only; nothing here touches the app's own files.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use base64::Engine as _;
use pass_agent::{AgentConfig, Consent, PasskeyChoice, Ui};
use pass_core::{Item, SharedKind, UserKeyset};

use super::*;

use crate::contact_pins::tests::pin;
use crate::teams_api::{Answer, Request, Transport};
use crate::teams_key_due::{due, make, Access};

const SAMPLES: &str = include_str!("../testdata/handover_api.json");
const ORG: &str = "grp_1";
const PATH: &str = "/dav/acme/eng";
const KEY: &str = "acme/eng";
const SHV: &str = "shv_1";
const MIA: &str = "acc_mia";
const OLGA: &str = "acc_olga";
const ED: &str = "acc_ed";

struct NoUi;

impl Ui for NoUi {
    fn request_unlock(&self) -> bool {
        false
    }
    fn confirm_passkey_create(&self, _rp_id: &str, _user_name: &str) -> Consent {
        Consent::Deny
    }
    fn choose_passkey(&self, _rp_id: &str, _options: &[PasskeyChoice]) -> Option<usize> {
        None
    }
    fn show_totp_popup(&self, _item_id: &str, _title: &str) {}
    fn notify_lock_state(&self, _locked: bool) {}
}

/// The vault's file, with a version like a WebDAV server's.
#[derive(Default)]
struct Files {
    stored: Mutex<Option<Vec<u8>>>,
    version: AtomicU32,
    down: AtomicBool,
    /// Somebody else's uploads, each arriving just before one of ours.
    before_put: Mutex<Vec<Vec<u8>>>,
}

impl Files {
    fn put(&self, bytes: Vec<u8>) {
        self.version.fetch_add(1, Ordering::SeqCst);
        *self.stored.lock().unwrap() = Some(bytes);
    }

    fn bytes(&self) -> Vec<u8> {
        self.stored.lock().unwrap().clone().unwrap()
    }

    fn etag(&self) -> String {
        format!("\"v{}\"", self.version.load(Ordering::SeqCst))
    }
}

fn serve(files: Arc<Files>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}{PATH}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut length = 0;
            let mut only_if = None;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                let Some((name, value)) = header.split_once(':') else { break };
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => length = value.trim().parse().unwrap(),
                    "if-match" => only_if = Some(value.trim().to_string()),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (status, answer) = if files.down.load(Ordering::SeqCst) {
                (503, Vec::new())
            } else if line.starts_with("GET") {
                match files.stored.lock().unwrap().clone() {
                    Some(file) => (200, file),
                    None => (404, Vec::new()),
                }
            } else if line.starts_with("PUT") {
                let other = {
                    let mut waiting = files.before_put.lock().unwrap();
                    (!waiting.is_empty()).then(|| waiting.remove(0))
                };
                if let Some(other) = other {
                    files.put(other);
                }
                if only_if.is_some_and(|t| t != files.etag()) {
                    (412, Vec::new())
                } else {
                    files.put(body);
                    (201, Vec::new())
                }
            } else {
                (404, Vec::new())
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                files.etag(),
                answer.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&answer);
        }
    });
    url
}

/// The account service: one Team, one vault, and the rules of its `handover.rs` this side depends on.
struct Books {
    feature: bool,
    owner: String,
    /// Everybody in the Team.
    people: BTreeSet<String>,
    keys: BTreeMap<String, PublicKeys>,
    vault_id: String,
    roles: BTreeMap<String, String>,
    /// `(allow | refuse, about this owner)`.
    choice: Option<(String, String)>,
    revision: u32,
    managers: Option<(u64, Vec<String>)>,
    prepared: Option<Value>,
    /// `(to, handover, secret)`.
    released: Option<(String, Value, String)>,
    unreadable: bool,
    results: Vec<String>,
    unmanaged: bool,
    account_recovery: bool,
    offline: BTreeSet<String>,
    /// Somebody lost access since the last new key it heard of.
    needs_key: bool,
    /// The next call of `(who, method, end of the path)` fails with this; status 0 is no answer, after doing it.
    fail: Vec<(&'static str, &'static str, u16, &'static str)>,
    log: Vec<String>,
}

struct Service(Mutex<Books>);

fn email(account: &str) -> String {
    format!("{}@example.com", account.trim_start_matches("acc_"))
}

impl Books {
    fn only_manager(&self, who: &str) -> bool {
        let there: Vec<&String> = match &self.managers {
            Some((_, list)) => list.iter().filter(|a| self.people.contains(*a)).collect(),
            None => self.roles.iter().filter(|(_, r)| *r == "manage").map(|(a, _)| a).collect(),
        };
        there == [who]
    }

    fn current_choice(&self) -> &str {
        match &self.choice {
            Some((c, _)) if c == "refuse" => "refuse",
            Some((_, owner)) if *owner == self.owner => "allow",
            _ => "not_chosen",
        }
    }

    fn mine(&self, who: &str) -> Value {
        let owner = json!({
            "account_id": self.owner, "email": email(&self.owner),
            "fingerprint": self.keys.get(&self.owner).map(|k| k.fingerprint()),
        });
        if who == self.owner {
            return json!({ "state": "not_applicable", "revision": null, "owner": owner, "account_recovery": false, "vaults": [] });
        }
        let handover = self.prepared.as_ref().map(|p| {
            json!({ "id": p["handover"]["handover_id"], "base_digest": p["handover"]["base_digest"],
                "sha256": sha256(p["handover"]["blob"].as_str().unwrap()) })
        });
        let vaults = if self.only_manager(who) {
            json!([{ "id": SHV, "vault_id": self.vault_id, "label": "Engineering", "handover": handover }])
        } else {
            json!([])
        };
        json!({ "state": self.current_choice(), "revision": format!("hcr_{}", self.revision), "owner": owner,
            "account_recovery": self.account_recovery, "vaults": vaults })
    }

    fn own(&mut self, account: &str) {
        self.owner = account.to_string();
        self.prepared = None;
        self.revision += 1;
    }

    /// The end of a membership: what `depart` does.
    fn gone(&mut self, who: &str) {
        let sole = self.only_manager(who);
        self.people.remove(who);
        self.needs_key |= self.roles.remove(who).is_some();
        if !sole {
            return;
        }
        match self.prepared.take().filter(|_| self.current_choice() == "allow") {
            Some(p) => {
                self.roles.insert(self.owner.clone(), "manage".into());
                self.released =
                    Some((self.owner.clone(), p["handover"].clone(), p["release_secret"].as_str().unwrap().into()));
            }
            None => self.unmanaged = true,
        }
    }

    fn answer(&mut self, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let no = |status: u16, code: &str| (status, json!({ "error": code, "message": code }));
        if !self.people.contains(who) {
            return if path == "/v1/orgs" { (200, json!({ "organisations": [] })) } else { no(404, "not_found") };
        }
        let base = format!("/v1/orgs/{ORG}");
        let rest = path.strip_prefix(&base).unwrap_or(path);
        match (method, rest) {
            ("GET", "/v1/orgs") => {
                let role = if who == self.owner { "owner" } else { "member" };
                (200, json!({ "organisations": [{ "id": ORG, "kind": "team", "name": "Acme", "role": role }] }))
            }
            ("GET", "") => {
                let mut o = json!({ "vaults": [{ "id": SHV, "vault_id": self.vault_id, "label": "Engineering",
                    "vault_path": PATH, "role": self.roles.get(who), "unmanaged": self.unmanaged }] });
                if self.feature {
                    o["features"] = json!({ "vault_handover": true });
                }
                (200, o)
            }
            ("GET", "/vaults") => {
                let manager = self.roles.get(who).is_some_and(|r| r == "manage");
                let people: Vec<Value> =
                    self.roles.iter().map(|(a, r)| json!({ "account_id": a, "email": email(a), "role": r })).collect();
                (200, json!({ "vaults": [{ "id": SHV, "vault_id": self.vault_id, "label": "Engineering",
                    "vault_path": PATH, "role": self.roles.get(who), "needs_rotation": manager && self.needs_key,
                    "grants": manager.then(|| json!([])), "people": manager.then_some(people) }] }))
            }
            ("GET", "/members") => {
                let list: Vec<Value> = self
                    .people
                    .iter()
                    .map(|a| json!({ "account_id": a, "email": email(a), "role": "member", "status": "active" }))
                    .collect();
                (200, json!({ "members": list }))
            }
            ("GET", _) if rest.starts_with("/keys/") => match self.keys.get(&rest[6..]) {
                Some(keys) => (200, json!({ "keys": keys, "fingerprint": keys.fingerprint() })),
                None => no(404, "keys_missing"),
            },
            _ if !self.feature => no(404, "not_found"),
            ("GET", "/me/handover") => (200, self.mine(who)),
            ("PUT", "/me/handover") if body["choice"] == "refuse" => {
                self.choice = Some(("refuse".into(), self.owner.clone()));
                self.revision += 1;
                self.prepared = None;
                (200, self.mine(who))
            }
            ("PUT", "/me/handover") => {
                if body["owner_id"] != json!(self.owner) {
                    return no(409, "owner_changed");
                }
                if body["replaces"] != json!(format!("hcr_{}", self.revision)) {
                    return no(409, "choice_changed");
                }
                self.choice = Some(("allow".into(), self.owner.clone()));
                self.revision += 1;
                (200, self.mine(who))
            }
            ("PUT", "/vaults/shv_1/handover") => {
                let h = &body["handover"];
                if self.current_choice() != "allow" {
                    return no(409, "choice_changed");
                }
                if h["to"] != json!(self.owner) {
                    return no(409, "owner_changed");
                }
                if !self.only_manager(who) || h["to_fingerprint"] != json!(self.keys[&self.owner].fingerprint()) {
                    return no(409, "bad_state");
                }
                self.prepared = Some(body.clone());
                (200, self.mine(who)["vaults"][0]["handover"].clone())
            }
            ("DELETE", "/vaults/shv_1/handover") => {
                self.prepared = None;
                (204, Value::Null)
            }
            ("PUT", "/vaults/shv_1/managers") => {
                let epoch = body["epoch"].as_u64().unwrap();
                let stored = self.managers.as_ref().map_or(0, |m| m.0);
                if epoch > stored || body["replaces"] == json!(stored) {
                    let list = serde_json::from_value(body["managers"].clone()).unwrap();
                    self.managers = Some((epoch, list));
                }
                let (epoch, list) = self.managers.clone().unwrap();
                (200, json!({ "epoch": epoch, "managers": list }))
            }
            ("GET", "/handovers") => {
                let mine = self.released.as_ref().filter(|(to, _, _)| to == who);
                let id = "7d1e2c44-90ab-4c8e-8f10-2b6a5c3d4e5f";
                let unreadable = json!({ "id": id, "vault": SHV, "vault_id": self.vault_id, "label": "Engineering", "from_email": email(MIA) });
                (200, json!({
                    "handovers": mine.map(|(_, h, secret)| json!({ "id": h["handover_id"], "vault": SHV,
                        "vault_id": self.vault_id, "label": "Engineering", "vault_path": PATH,
                        "from_email": email(h["from"].as_str().unwrap()), "handover": h, "release_secret": secret }))
                        .into_iter().collect::<Vec<_>>(),
                    "unreadable": if self.unreadable { vec![unreadable] } else { vec![] },
                }))
            }
            ("POST", _) if rest.starts_with("/handovers/") => {
                let result = body["result"].as_str().unwrap().to_string();
                if result != "ok" {
                    self.roles.remove(who);
                    self.unmanaged = true;
                }
                self.results.push(result);
                self.released = None;
                self.unreadable = false;
                (204, Value::Null)
            }
            ("POST", "/vaults/shv_1/rotated") => {
                self.needs_key = false;
                (204, Value::Null)
            }
            ("POST", "/leave") => {
                let ready: Vec<Value> = self
                    .prepared
                    .iter()
                    .filter(|_| self.current_choice() == "allow" && self.only_manager(who))
                    .map(|p| p["handover"]["handover_id"].clone())
                    .collect();
                if body["handovers"] != json!(ready) {
                    return no(409, "handover_changed");
                }
                if ready.is_empty() && self.only_manager(who) && body["accept_unmanaged"] != true {
                    return no(409, "vaults_unmanaged");
                }
                self.gone(who);
                (204, Value::Null)
            }
            _ => panic!("no such route: {method} {path}"),
        }
    }
}

impl Transport for Service {
    fn send(&self, request: &Request) -> Result<Answer, ApiError> {
        let who = request.auth.as_ref().unwrap().trim_start_matches("Bearer ").to_string();
        let path = request.url.strip_prefix("https://a").unwrap();
        let body: Value = request.body.as_ref().map_or(Value::Null, |(_, b)| serde_json::from_slice(b).unwrap());
        let mut s = self.0.lock().unwrap();
        if s.offline.contains(&who) {
            return Err(ApiError::Network("offline".into()));
        }
        s.log.push(format!("{who} {} {path} {body}", request.method));
        let failing = s.fail.iter().position(|(m, end, _, _)| *m == request.method && path.ends_with(end));
        let fail = failing.map(|i| s.fail.remove(i));
        if let Some((_, _, status, code)) = fail.filter(|f| f.2 != 0) {
            return Ok(Answer { status, error_code: Some(code.into()), body: String::new() });
        }
        let (status, answer) = s.answer(&who, request.method, path, &body);
        if fail.is_some() {
            return Err(ApiError::Network("timed out".into()));
        }
        let body = if answer.is_null() { String::new() } else { answer.to_string() };
        Ok(Answer { status, error_code: None, body })
    }
}

struct Device {
    dir: PathBuf,
    account: &'static str,
    agent: Arc<Agent>,
    service: Arc<Service>,
    kept: RefCell<Kept>,
    names: RefCell<BTreeMap<String, String>>,
    reports: RefCell<Reports>,
    no_access: RefCell<Vec<NoAccess>>,
    /// The key made here that the service wasn't told about.
    made: std::cell::Cell<Option<u64>>,
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Host for Device {
    fn api<T>(&self, f: impl Fn(&AccountApi<'_>) -> Result<T, ApiError>) -> Result<T, ApiError> {
        f(&AccountApi::new("https://a", self.account, &*self.service))
    }
    fn kept(&self) -> Kept {
        self.kept.borrow().clone()
    }
    fn change(&self, f: impl Fn(&mut Kept)) -> Res<()> {
        f(&mut self.kept.borrow_mut());
        Ok(())
    }
    fn known_name(&self, account: &str) -> Option<String> {
        self.names.borrow().get(account).cloned()
    }
    fn learn_name(&self, account: &str, name: &str) {
        self.names.borrow_mut().insert(account.into(), name.into());
    }
    fn strongest(&self, keys: PublicKeys) -> PublicKeys {
        keys
    }
    fn published(&self, _config: &LinkedVaultConfig, vault: &Vault) -> Vec<PublicKeys> {
        let s = self.service.0.lock().unwrap();
        let wanted = crate::teams_pq::accounts_to_check(&vault.shared_info().unwrap());
        wanted.iter().filter_map(|a| s.keys.get(a).cloned()).collect()
    }
    fn no_access(&self, left: NoAccess) {
        self.no_access.borrow_mut().push(left);
    }
    fn key_made(&self, _vault_id: &str, key_epoch: u64) {
        self.made.set(Some(key_epoch));
    }
}

impl Device {
    fn new(account: &'static str, service: &Arc<Service>) -> Device {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nr = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pass-handover-test-{}-{nr}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = AgentConfig::new(dir.join("pass.vault"), "laptop".into(), Duration::from_secs(900));
        let agent = Agent::new(config, Arc::new(NoUi));
        agent.create_vault("demo master").unwrap();
        let keys = agent.peek_vault().unwrap().ensure_user_keyset(account).unwrap().public_keys();
        service.0.lock().unwrap().keys.insert(account.into(), keys);
        Device {
            dir,
            account,
            agent,
            service: service.clone(),
            kept: RefCell::default(),
            names: RefCell::default(),
            reports: RefCell::default(),
            no_access: RefCell::default(),
            made: Default::default(),
        }
    }

    fn keeper(&self) -> Keeper<'_, Device> {
        Keeper { host: self, agent: &self.agent, account: self.account, device: "laptop" }
    }

    fn home(&self) -> Arc<Vault> {
        self.agent.peek_vault().unwrap()
    }

    fn keyset(&self) -> Arc<UserKeyset> {
        self.home().user_keyset(self.account).unwrap().unwrap()
    }

    fn config(&self, url: &str) -> LinkedVaultConfig {
        LinkedVaultConfig {
            webdav: Some(pass_core::WebDavConfig {
                url: url.into(),
                username: self.account.into(),
                password: "demo".into(),
                pins: Vec::new(),
            }),
            writable: true,
            org: Some(ORG.into()),
            ..LinkedVaultConfig::local(KEY, "Engineering", self.account, self.dir.join("eng.vault"))
        }
    }

    /// What a refresh does: sync, the managers, the member's side.
    fn refresh(&self) -> Option<OrgView> {
        let _ = self.agent.sync_shared(KEY);
        let keeper = self.keeper();
        let overview = self.api(|a| a.overview(ORG)).ok()?;
        if !feature(&overview) {
            return None;
        }
        keeper.report_managers(ORG, &overview, &mut self.reports.borrow_mut());
        keeper.member_side(ORG).unwrap()
    }

    fn receive(&self) -> Receiving {
        let _ = self.agent.sync_shared(KEY);
        self.keeper().receiving_side(&[Team { id: ORG.into(), owner: true }], &[])
    }

    fn vault(&self) -> Arc<Vault> {
        let id = self.service.0.lock().unwrap().vault_id.clone();
        self.agent.shared_vault(&id).unwrap()
    }

    fn accept(&self, q: &Question) -> Res<Taken> {
        self.keeper().accept(&q.key, q.id.as_ref().and(q.org.as_deref()), q.id.as_deref(), &q.confirm)
    }

    fn choice(&self) -> Option<HandoverDecision> {
        self.home().handover_choice(ORG).map(|c| c.choice)
    }
}

struct Acme {
    service: Arc<Service>,
    files: Arc<Files>,
    url: String,
    mia: Device,
    olga: Device,
    ed: UserKeyset,
}

impl Acme {
    /// Mia made the vault, gave Ed access, and compared Olga's fingerprint. Olga isn't in the vault.
    fn new() -> Acme {
        Acme::with(None)
    }

    /// `behind`: a member with a Passyble from before 0.2 when Mia pressed "Upgrade now", who waits for access.
    fn with(behind: Option<PublicKeys>) -> Acme {
        let service = Arc::new(Service(Mutex::new(Books {
            feature: true,
            owner: OLGA.into(),
            people: [MIA, OLGA, ED].map(String::from).into(),
            keys: BTreeMap::new(),
            vault_id: String::new(),
            roles: [(MIA.to_string(), "manage".to_string()), (ED.to_string(), "edit".to_string())].into(),
            choice: None,
            revision: 1,
            managers: None,
            prepared: None,
            released: None,
            unreadable: false,
            results: Vec::new(),
            unmanaged: false,
            account_recovery: false,
            offline: BTreeSet::new(),
            needs_key: false,
            fail: Vec::new(),
            log: Vec::new(),
        })));
        let files = Arc::new(Files::default());
        let url = serve(files.clone());
        let (mia, olga) = (Device::new(MIA, &service), Device::new(OLGA, &service));
        let ed = UserKeyset::generate(ED).unwrap();
        pin(&mia.home(), &ed.public_keys());
        pin(&mia.home(), &olga.keyset().public_keys());
        let first = behind.iter().cloned().collect();
        let vault = Vault::create_shared_for(&mia.keyset(), SharedKind::Org, Some(ORG.into()), "laptop", first).unwrap();
        vault.add_member(ed.public_keys(), MemberRole::Edit, None, &mia.home()).unwrap();
        if let Some(keys) = behind {
            pin(&mia.home(), &keys);
            vault.add_member(keys, MemberRole::View, None, &mia.home()).unwrap();
            vault.pq_upgrade_now(vec![ed.public_keys()]).unwrap();
        }
        vault.upsert(login("Build server")).unwrap();
        {
            let mut s = service.0.lock().unwrap();
            s.vault_id = vault.vault_id();
            s.keys.insert(ED.into(), ed.public_keys());
        }
        mia.agent.add_shared(mia.config(&url), vault).unwrap();
        mia.agent.sync_shared(KEY).unwrap();
        Acme { service, files, url, mia, olga, ed }
    }

    /// With everything ready for Olga.
    fn ready() -> Acme {
        Acme::new().made_ready()
    }

    fn made_ready(self) -> Acme {
        let acme = self;
        let view = acme.mia.refresh().unwrap();
        assert_eq!((view.state, view.vaults[0].status), (State::NotChosen, Ready::Stays));
        let (view, saved) = acme.allow(&view);
        assert!(saved);
        assert_eq!((view.state, view.vaults[0].status), (State::Allow, Ready::Ready));
        assert!(acme.s().prepared.is_some());
        acme
    }

    /// Mia was removed while everything was ready.
    fn released() -> Acme {
        Acme::ready().without_mia()
    }

    fn without_mia(self) -> Acme {
        let acme = self;
        acme.s().gone(MIA);
        acme.olga.agent.set_linked_vaults(vec![acme.olga.config(&acme.url)]);
        acme
    }

    fn s(&self) -> std::sync::MutexGuard<'_, Books> {
        self.service.0.lock().unwrap()
    }

    fn allow(&self, seen: &OrgView) -> (OrgView, bool) {
        let (view, saved) = self.mia.keeper().allow(ORG, &seen.owner_id, seen.revision.as_deref()).unwrap();
        (view.unwrap(), saved)
    }

    fn refuse(&self) -> OrgView {
        self.mia.keeper().refuse(ORG, OLGA, None).unwrap()
    }

    /// The file as Ed's app changes it.
    fn eds_file(&self, title: &str) -> Vec<u8> {
        let vault = Vault::open_shared(&self.files.bytes(), &self.ed, None, "ed").unwrap();
        vault.upsert(login(title)).unwrap();
        vault.serialize().unwrap()
    }

    fn ed_reads(&self) -> Arc<Vault> {
        Vault::open_shared(&self.files.bytes(), &self.ed, None, "ed").unwrap()
    }

    fn key_epoch(&self) -> u64 {
        self.ed_reads().shared_info().unwrap().key_epoch
    }

    fn asked(&self, what: &str) -> usize {
        self.s().log.iter().filter(|l| l.contains(what)).count()
    }

    /// Nobody got the vault, and nothing on its way.
    fn assert_nobody_got_it(&self) {
        let s = self.s();
        assert!(s.prepared.is_none() && s.released.is_none());
        assert!(!s.roles.contains_key(OLGA));
        drop(s);
        assert!(self.ed_reads().shared_info().unwrap().members.iter().all(|m| m.account != OLGA));
    }
}

fn login(title: &str) -> Item {
    Item { title: title.into(), password: "demo".into(), ..Default::default() }
}

fn titles(vault: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = vault.items().into_iter().map(|i| i.title).collect();
    titles.sort();
    titles
}

fn one_question(r: &Receiving) -> &Question {
    assert_eq!(r.questions.len(), 1, "{r:?}");
    &r.questions[0]
}

// ---- What the service says ------------------------------------------------------------------------------------------

#[test]
fn the_services_own_samples_are_understood() {
    let samples: Value = serde_json::from_str(SAMPLES).unwrap();
    let ask = |route: &str| {
        let body = samples["responses"][route].to_string();
        crate::teams_api::tests::Fake::with(vec![(200, body.as_str())])
    };
    let fake = ask("GET /v1/orgs/{group}/me/handover");
    let my = AccountApi::new("https://a", "t", &fake).my_handover(ORG).unwrap();
    assert_eq!((my.state.as_str(), my.vaults.len()), ("allow", 1));
    assert!(my.vaults[0].handover.is_some());
    let fake = ask("GET /v1/orgs/{group}/me/handover (not chosen)");
    let my = AccountApi::new("https://a", "t", &fake).my_handover(ORG).unwrap();
    assert_eq!(decide(&my, None, false), Decided::Ask { new_owner: false });
    assert!(my.account_recovery && my.owner.fingerprint.is_none());
    let fake = ask("GET /v1/orgs/{group}/me/handover (owner)");
    assert_eq!(AccountApi::new("https://a", "t", &fake).my_handover(ORG).unwrap().state, "not_applicable");
    let fake = ask("GET /v1/orgs/{group}/members/{member}/departure");
    let d = AccountApi::new("https://a", "t", &fake).departure(ORG, "gm_1").unwrap();
    assert_eq!((d.to_owner.len(), d.unmanaged.len()), (1, 1));
    let fake = ask("GET /v1/orgs/{group}/handovers");
    let r = AccountApi::new("https://a", "t", &fake).handovers(ORG).unwrap();
    assert_eq!((r.handovers.len(), r.unreadable.len()), (1, 1));
    assert_eq!((r.handovers[0].vault.as_str(), key_of_path(&r.handovers[0].vault_path).as_str()), ("shv_1", "o-demo/v-demo"));
    // The secret isn't in anything that could be logged.
    let secret = samples["responses"]["GET /v1/orgs/{group}/handovers"]["handovers"][0]["release_secret"].as_str().unwrap();
    assert!(!format!("{r:?}").contains(secret));
}

#[test]
fn requests_have_the_services_shapes() {
    let samples: Value = serde_json::from_str(SAMPLES).unwrap();
    let sample = |route: &str| samples["requests"][route].clone();
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let acme = Acme::ready();
    acme.refuse();
    acme.s().gone(MIA);
    let log = acme.s().log.clone();
    let sent = |what: &str| -> Value {
        let line = log.iter().find(|l| l.contains(what)).unwrap_or_else(|| panic!("no {what}"));
        serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap()
    };
    let handover = "PUT /v1/orgs/{group}/vaults/{vault}/handover";
    let made = sent("PUT /v1/orgs/grp_1/vaults/shv_1/handover");
    assert_eq!(keys(&made), keys(&sample(handover)));
    assert_eq!(keys(&made["handover"]), keys(&sample(handover)["handover"]));
    let list = "PUT /v1/orgs/{group}/vaults/{vault}/managers";
    assert_eq!(keys(&sent("/vaults/shv_1/managers")), keys(&sample(list)));
    assert_eq!(keys(&sent("\"choice\":\"allow\"")), keys(&sample("PUT /v1/orgs/{group}/me/handover (allow)")));
    assert_eq!(sent("\"choice\":\"refuse\""), sample("PUT /v1/orgs/{group}/me/handover (refuse)"));
}

// ---- The choice -------------------------------------------------------------------------------------------------------

#[test]
fn what_counts_of_the_home_vaults_choice_and_the_services() {
    let my = |state: &str, handover: bool| MyHandover {
        state: state.into(),
        revision: None,
        owner: crate::teams_api::HandoverOwner { account_id: OLGA.into(), email: String::new(), fingerprint: Some("F".into()) },
        account_recovery: false,
        vaults: vec![MyHandoverVault {
            id: SHV.into(),
            vault_id: "v".into(),
            label: String::new(),
            handover: handover.then(|| crate::teams_api::Prepared { id: "h".into(), base_digest: "d".into(), sha256: "s".into() }),
        }],
    };
    let home = |choice, owner: &str, fp: &str| HandoverChoice { choice, owner: owner.into(), owner_fingerprint: fp.into(), at: 1 };
    let yes = home(HandoverDecision::Allow, OLGA, "F");
    let no = home(HandoverDecision::Refuse, OLGA, "");
    let ask = Decided::Ask { new_owner: false };
    // A service that says "allow" on its own gets nothing.
    assert_eq!(decide(&my("allow", false), None, false), ask);
    assert_eq!(decide(&my("allow", true), None, false), Decided::AllowElsewhere);
    assert_eq!(decide(&my("allow", false), Some(&home(HandoverDecision::Allow, OLGA, "other")), false), ask);
    assert_eq!(decide(&my("allow", false), Some(&yes), false), Decided::Allow);
    // Neither does a home vault alone.
    assert_eq!(decide(&my("not_chosen", false), Some(&yes), false), ask);
    // A refusal on either side wins, unless the person took back one the service had.
    assert_eq!(decide(&my("refuse", false), Some(&yes), true), Decided::Refuse);
    assert_eq!(decide(&my("allow", true), Some(&no), false), Decided::RefuseHere);
    assert_eq!(decide(&my("allow", true), Some(&no), true), Decided::AllowElsewhere);
    assert_eq!(decide(&my("allow", false), Some(&no), true), ask);
    for heard in [false, true] {
        assert_eq!(decide(&my("not_chosen", false), Some(&no), heard), Decided::RefuseHere);
    }
    // Another owner: asked again, but one the service never heard of still counts.
    let old = home(HandoverDecision::Allow, "acc_old", "F");
    assert_eq!(decide(&my("not_chosen", false), Some(&old), false), Decided::Ask { new_owner: true });
    let old = home(HandoverDecision::Refuse, "acc_old", "");
    assert_eq!(decide(&my("not_chosen", false), Some(&old), true), Decided::Ask { new_owner: true });
    assert_eq!(decide(&my("not_chosen", false), Some(&old), false), Decided::RefuseHere);
}

#[test]
fn nothing_is_prepared_before_the_person_chose() {
    let acme = Acme::new();
    for _ in 0..2 {
        let view = acme.mia.refresh().unwrap();
        assert_eq!(view.state, State::NotChosen);
        assert_eq!(view.owner, "olga@example.com");
    }
    // Not even when the service claims they did.
    acme.s().choice = Some(("allow".into(), OLGA.into()));
    assert_eq!(acme.mia.refresh().unwrap().state, State::NotChosen);
    assert_eq!(acme.asked("PUT /v1/orgs/grp_1/vaults/shv_1/handover"), 0);
    acme.s().gone(MIA);
    acme.assert_nobody_got_it();
}

#[test]
fn a_handover_follows_the_vaults_list_and_is_made_only_when_needed() {
    let acme = Acme::ready();
    let first = acme.s().prepared.clone();
    acme.mia.refresh().unwrap();
    assert_eq!(acme.s().prepared, first, "still current");
    let dan = UserKeyset::generate("acc_dan").unwrap().public_keys();
    pin(&acme.mia.home(), &dan);
    acme.mia.vault().add_member(dan, MemberRole::View, None, &acme.mia.home()).unwrap();
    acme.mia.agent.save_shared(&acme.mia.vault().vault_id()).unwrap();
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
    assert_ne!(acme.s().prepared, first, "the list changed");
    // The managers are told once per list.
    assert_eq!(acme.asked("/managers"), 2);
}

#[test]
fn an_owner_never_compared_gets_nothing_and_the_page_says_so() {
    let acme = Acme::new();
    let eve = UserKeyset::generate(OLGA).unwrap().public_keys();
    // The service offers other keys for the owner than the ones Mia compared.
    acme.s().keys.insert(OLGA.into(), eve.clone());
    let seen = acme.mia.refresh().unwrap();
    let (view, saved) = acme.allow(&seen);
    assert!(saved);
    assert_eq!(view.vaults[0].status, Ready::Compare);
    assert!(acme.s().prepared.is_none());
    let c = acme.mia.keeper().compare_owner(ORG).unwrap().unwrap();
    assert_eq!((c.status, c.person.as_deref()), (contact_pins::CHANGED, Some("olga@example.com")));
    // Only the fingerprint that was compared is trusted.
    assert!(acme.mia.keeper().pin_owner(ORG, &acme.olga.keyset().fingerprint()).is_err());
    assert!(acme.s().prepared.is_none());
    let view = acme.mia.keeper().pin_owner(ORG, &eve.fingerprint()).unwrap().unwrap();
    assert_eq!(view.vaults[0].status, Ready::Ready);
    assert_eq!(acme.mia.keeper().compare_owner(ORG).unwrap(), None);
}

#[test]
fn an_allow_counts_only_for_the_choice_and_the_owner_that_were_shown() {
    let acme = Acme::new();
    let seen = acme.mia.refresh().unwrap();
    // Refused on the web while the page was open.
    acme.s().answer(MIA, "PUT", "/v1/orgs/grp_1/me/handover", &json!({ "choice": "refuse" }));
    let (view, saved) = acme.allow(&seen);
    assert!(!saved);
    assert_eq!(view.state, State::Refuse);
    assert_eq!(acme.mia.choice(), Some(HandoverDecision::Refuse));
    // Asked again, with what holds now, they may change their mind.
    let (view, saved) = acme.allow(&view);
    assert!(saved);
    assert_eq!(view.state, State::Allow);
    // The Team got another owner while the page was open.
    acme.s().own(ED);
    let (view, saved) = acme.allow(&view);
    assert!(!saved);
    assert_eq!((view.state, view.new_owner, view.owner.as_str()), (State::NotChosen, true, "ed@example.com"));
    assert!(acme.s().prepared.is_none());
}

#[test]
fn another_owner_gets_nothing_that_was_allowed_for_the_first() {
    let acme = Acme::ready();
    acme.s().own(ED);
    let view = acme.mia.refresh().unwrap();
    assert_eq!((view.state, view.new_owner), (State::NotChosen, true));
    assert_eq!(view.vaults[0].status, Ready::Stays);
    acme.s().gone(MIA);
    assert!(acme.s().unmanaged);
    assert!(acme.s().prepared.is_none() && acme.s().released.is_none());
}

#[test]
fn a_refusal_on_the_web_while_the_app_was_offline_takes_everything_back() {
    let acme = Acme::ready();
    let old_file = acme.files.bytes();
    let old = acme.key_epoch();
    let kept_copy = acme.s().prepared.clone().unwrap();
    acme.s().offline.insert(MIA.into());
    assert!(acme.mia.refresh().is_none());
    acme.s().choice = Some(("refuse".into(), OLGA.into()));
    acme.s().revision += 1;
    acme.s().prepared = None;
    acme.s().offline.clear();
    let view = acme.mia.refresh().unwrap();
    assert_eq!((view.state, view.unsent), (State::Refuse, false));
    assert_eq!(acme.key_epoch(), old + 1, "a new key");
    assert_eq!(acme.mia.choice(), Some(HandoverDecision::Refuse));
    // Once: neither another key nor another record at the next refreshes.
    let at = acme.mia.home().handover_choice(ORG).unwrap().at;
    for _ in 0..2 {
        acme.mia.refresh().unwrap();
    }
    assert_eq!(acme.key_epoch(), old + 1);
    assert_eq!(acme.mia.home().handover_choice(ORG).unwrap().at, at);
    // A copy of the handover the service kept fits only the file from before.
    let h: VaultHandover = serde_json::from_value(kept_copy["handover"].clone()).unwrap();
    let secret = kept_copy["release_secret"].as_str().unwrap().to_string();
    let home = acme.olga.home();
    let e = home.handover_preview(acme.files.bytes(), h.clone(), secret.clone(), OLGA, None).unwrap_err();
    assert!(core_error_is(&e, "share.handover_stale"), "{e:?}");
    assert!(home.handover_preview(old_file, h, secret, OLGA, None).is_ok());
    // The service forgets it: said again, not asked again.
    acme.s().choice = None;
    assert_eq!(acme.mia.refresh().unwrap().state, State::Refuse);
    assert_eq!(acme.s().current_choice(), "refuse");
    acme.s().gone(MIA);
    acme.assert_nobody_got_it();
}

#[test]
fn a_refusal_made_here_without_a_connection_counts_at_once_and_is_sent_later() {
    let acme = Acme::ready();
    acme.s().offline.insert(MIA.into());
    acme.files.down.store(true, Ordering::SeqCst);
    let old = acme.key_epoch();
    let view = acme.refuse();
    assert_eq!((view.state, view.unsent), (State::Refuse, true));
    acme.s().offline.clear();
    // Leaving now would let the service act on the old choice, so the refusal goes first.
    let view = acme.mia.refresh().unwrap();
    assert_eq!((view.state, view.unsent), (State::Refuse, false));
    assert_eq!(acme.s().current_choice(), "refuse");
    assert!(acme.s().prepared.is_none());
    // The new key waits for the file server.
    assert_eq!(acme.mia.kept.borrow().new_keys.len(), 1);
    acme.files.down.store(false, Ordering::SeqCst);
    acme.mia.refresh().unwrap();
    assert_eq!(acme.key_epoch(), old + 1);
    assert!(acme.mia.kept.borrow().new_keys.is_empty());
}

#[test]
fn an_owner_without_new_keys_is_named_as_the_reason() {
    let acme = Acme::ready();
    acme.s().keys.remove(OLGA);
    acme.s().prepared = None;
    // The service has no keys of theirs, so the choice about those keys doesn't hold any more.
    assert_eq!(acme.mia.refresh().unwrap().state, State::NotChosen);
    let seen = acme.mia.refresh().unwrap();
    assert!(acme.mia.keeper().allow(ORG, OLGA, seen.revision.as_deref()).is_err());
}

#[test]
fn a_manager_who_left_the_team_is_taken_out_first_and_one_still_in_it_is_not() {
    let acme = Acme::ready();
    let dan = UserKeyset::generate("acc_dan").unwrap().public_keys();
    pin(&acme.mia.home(), &dan);
    let vault = acme.mia.vault();
    vault.add_member(dan.clone(), MemberRole::Manage, None, &acme.mia.home()).unwrap();
    acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
    acme.s().people.insert("acc_dan".into());
    assert!(acme.mia.refresh().unwrap().vaults.is_empty(), "two managers: nothing to hand over");
    // A service that says nobody else manages it, while the person is still in the Team.
    acme.s().managers = Some((99, vec![MIA.into()]));
    acme.s().prepared = None;
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Retry);
    assert!(vault.shared_info().unwrap().members.iter().any(|m| m.account == "acc_dan"));
    acme.s().people.remove("acc_dan");
    let old = acme.key_epoch();
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
    let info = acme.ed_reads().shared_info().unwrap();
    assert!(info.members.iter().all(|m| m.account != "acc_dan"));
    assert_eq!(info.key_epoch, old + 1);
}

#[test]
fn a_wrong_report_of_the_managers_is_put_right_once_it_was_seen_twice() {
    let acme = Acme::new();
    acme.s().managers = Some((40, vec![ED.into()]));
    acme.mia.refresh().unwrap();
    assert_eq!(acme.s().managers.clone().unwrap().0, 40, "this device may only be behind");
    acme.mia.refresh().unwrap();
    assert_eq!(acme.s().managers.clone().unwrap().1, [MIA.to_string()]);
    acme.mia.refresh().unwrap();
    assert_eq!(acme.asked("/managers"), 2);
}

#[test]
fn what_the_service_kept_is_read_back() {
    let acme = Acme::ready();
    // It answers "stored" but keeps another one.
    acme.s().prepared.as_mut().unwrap()["handover"]["base_digest"] = json!("b3RoZXI=");
    acme.s().fail.push(("PUT", "/vaults/shv_1/handover", 200, ""));
    let view = acme.mia.refresh().unwrap();
    assert_eq!(view.vaults[0].status, Ready::Retry);
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
}

#[test]
fn a_vault_taken_while_its_manager_is_still_there_is_noticed() {
    let acme = Acme::ready();
    let acme_s = acme.s().prepared.clone().unwrap();
    acme.s().released = Some((OLGA.into(), acme_s["handover"].clone(), acme_s["release_secret"].as_str().unwrap().into()));
    acme.olga.agent.set_linked_vaults(vec![acme.olga.config(&acme.url)]);
    let r = acme.olga.receive();
    acme.olga.accept(one_question(&r)).unwrap();
    let _ = acme.mia.agent.sync_shared(KEY);
    let overview = acme.mia.api(|a| a.overview(ORG)).unwrap();
    let early = acme.mia.keeper().early(ORG, &overview);
    assert_eq!(early.len(), 1, "{:?}", acme.mia.agent.linked_status()[0].error);
    assert_eq!(early[0].owner, OLGA);
}

// ---- Leaving ------------------------------------------------------------------------------------------------------------

fn shown(view: &OrgView, goes: bool) -> Shown {
    let ids: Vec<String> = view.vaults.iter().map(|v| v.vault_id.clone()).collect();
    Shown {
        state: json!(view.state).as_str().unwrap().into(),
        owner_id: view.owner_id.clone(),
        to_owner: if goes { ids.clone() } else { Vec::new() },
        stays: if goes { Vec::new() } else { ids },
    }
}

#[test]
fn leaving_hands_over_exactly_what_was_shown() {
    let acme = Acme::ready();
    let view = acme.mia.refresh().unwrap();
    let left = acme.mia.keeper().leave(ORG, &shown(&view, true)).unwrap();
    let to_owner = vec!["Engineering".to_string()];
    assert_eq!(left, Left::Gone { owner: "olga@example.com".into(), to_owner, unmanaged: vec![] });
    assert!(acme.s().released.is_some());
    assert!(acme.mia.agent.linked_configs().is_empty() && !acme.mia.dir.join("eng.vault").exists());
    assert!(acme.mia.kept.borrow().is_empty());
}

#[test]
fn leaving_without_a_manager_needs_that_to_have_been_shown() {
    let acme = Acme::new();
    let view = acme.mia.refresh().unwrap();
    // Said to go to the owner, which it doesn't.
    let left = acme.mia.keeper().leave(ORG, &shown(&view, true)).unwrap();
    assert!(matches!(left, Left::NotReady(_, failed) if failed == ["Engineering"]));
    // Not shown at all.
    let nothing = Shown { to_owner: vec![], ..shown(&view, true) };
    assert!(matches!(acme.mia.keeper().leave(ORG, &nothing).unwrap(), Left::Changed(_)));
    assert!(acme.s().people.contains(MIA));
    let left = acme.mia.keeper().leave(ORG, &shown(&view, false)).unwrap();
    assert!(matches!(left, Left::Gone { unmanaged, .. } if unmanaged == ["Engineering"]));
    acme.assert_nobody_got_it();
}

#[test]
fn a_vault_shown_to_stay_never_goes_to_the_owner() {
    let acme = Acme::ready();
    let view = acme.mia.refresh().unwrap();
    let left = acme.mia.keeper().leave(ORG, &shown(&view, false)).unwrap();
    assert!(matches!(left, Left::Changed(_)));
    assert!(acme.s().people.contains(MIA) && acme.s().released.is_none());
}

#[test]
fn a_leave_that_fails_at_any_step_changes_nothing() {
    let acme = Acme::ready();
    let view = acme.mia.refresh().unwrap();
    let show = shown(&view, true);
    let still_there = |acme: &Acme| {
        assert!(acme.s().people.contains(MIA) && acme.s().released.is_none());
        assert_eq!(acme.mia.agent.linked_configs().len(), 1);
    };
    // The state can't be loaded.
    acme.s().fail.push(("GET", "/me/handover", 500, "internal"));
    assert!(acme.mia.keeper().leave(ORG, &show).is_err());
    still_there(&acme);
    // The vault can't be prepared: no file server, then the service refuses it.
    acme.s().prepared = None;
    acme.files.down.store(true, Ordering::SeqCst);
    assert!(matches!(acme.mia.keeper().leave(ORG, &show).unwrap(), Left::NotReady(..)));
    still_there(&acme);
    acme.files.down.store(false, Ordering::SeqCst);
    acme.s().fail.push(("PUT", "/vaults/shv_1/handover", 409, "bad_state"));
    assert!(matches!(acme.mia.keeper().leave(ORG, &show).unwrap(), Left::NotReady(..)));
    still_there(&acme);
    // The service sees something else than what was prepared.
    acme.s().fail.push(("POST", "/leave", 409, "handover_changed"));
    assert!(matches!(acme.mia.keeper().leave(ORG, &show).unwrap(), Left::Changed(_)));
    still_there(&acme);
    acme.s().fail.push(("POST", "/leave", 503, "internal"));
    assert_eq!(acme.mia.keeper().leave(ORG, &show).unwrap_err(), tr!("errors.handover_leave_nothing_changed"));
    still_there(&acme);
    // Refused on the web meanwhile.
    acme.s().choice = Some(("refuse".into(), OLGA.into()));
    assert!(matches!(acme.mia.keeper().leave(ORG, &show).unwrap(), Left::Changed(v) if v.state == State::Refuse));
    still_there(&acme);
}

#[test]
fn a_leave_without_an_answer_is_looked_up() {
    let acme = Acme::ready();
    let view = acme.mia.refresh().unwrap();
    // Done, but the answer got lost.
    acme.s().fail.push(("POST", "/leave", 0, ""));
    let left = acme.mia.keeper().leave(ORG, &shown(&view, true)).unwrap();
    assert!(matches!(left, Left::Gone { .. }));
    assert!(acme.s().released.is_some() && acme.mia.agent.linked_configs().is_empty());
    // Neither answered: nobody can tell, and the copies stay.
    let acme = Acme::ready();
    let view = acme.mia.refresh().unwrap();
    acme.s().fail.push(("POST", "/leave", 0, ""));
    acme.s().fail.push(("GET", "/v1/orgs", 503, "internal"));
    let left = acme.mia.keeper().leave(ORG, &shown(&view, true));
    assert_eq!(left.unwrap_err(), tr!("errors.handover_leave_unknown"));
    assert_eq!(acme.mia.agent.linked_configs().len(), 1);
}

#[test]
fn a_refusal_the_service_did_not_hear_of_stops_a_leave() {
    let acme = Acme::ready();
    acme.s().offline.insert(MIA.into());
    let view = acme.refuse();
    acme.s().offline.clear();
    acme.s().fail.push(("PUT", "/me/handover", 503, "internal"));
    assert!(acme.mia.keeper().leave(ORG, &shown(&view, false)).is_err());
    assert!(acme.s().people.contains(MIA) && acme.s().released.is_none());
}

// ---- Taking over ----------------------------------------------------------------------------------------------------------

#[test]
fn a_removal_while_the_members_app_is_closed_ends_with_the_owners_yes() {
    let acme = Acme::released();
    let before = acme.files.bytes();
    let old = acme.key_epoch();
    let r = acme.olga.receive();
    let q = one_question(&r).clone();
    assert_eq!((q.kind, q.person.as_str(), q.person_pin), ("handover", "mia@example.com", contact_pins::NOT_VERIFIED));
    assert!(!q.had_copy && q.anchored && !q.confirm.is_empty());
    let olga = q.members.iter().find(|m| m.you).unwrap();
    assert_eq!((olga.role, olga.pin), (MemberRole::Manage, contact_pins::PINNED));
    let ed = q.members.iter().find(|m| m.account == ED).unwrap();
    assert!(ed.new && ed.pin == contact_pins::NOT_VERIFIED && !ed.you);
    assert!(q.members.iter().all(|m| m.account != MIA));
    // Asking changed nothing, however often.
    assert_eq!(one_question(&acme.olga.receive()).confirm, q.confirm);
    assert_eq!(acme.files.bytes(), before);
    assert!(acme.s().results.is_empty());
    assert!(acme.olga.agent.linked_status()[0].vault.is_none());

    let taken = acme.olga.accept(&q).unwrap();
    assert!(matches!(&taken, Taken::Done(e) if e.kind == "installed" && e.label == "Engineering"));
    let info = acme.ed_reads().shared_info().unwrap();
    assert_eq!(managers(&info), [OLGA]);
    assert_eq!(info.key_epoch, old + 1);
    assert_eq!(titles(&acme.olga.vault()), ["Build server"]);
    assert_eq!(acme.s().results, ["ok"]);
    assert_eq!(acme.s().managers.clone().unwrap().1, [OLGA.to_string()]);
    assert_eq!(acme.asked("/rotated"), 1);
    // Ordinary from now on.
    acme.olga.agent.sync_shared(KEY).unwrap();
    assert_eq!(acme.olga.receive(), Receiving::default());
}

/// What only this device needs is in its own file, never in the one everybody downloads.
#[test]
fn the_take_over_uploads_nothing_only_this_device_needs() {
    let acme = Acme::released();
    let q = one_question(&acme.olga.receive()).clone();
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
    let file: Value = serde_json::from_slice(&acme.files.bytes()).unwrap();
    for part in ["local_list", "local_members", "local_files", "breach_watch", "sync"] {
        assert!(file.get(part).is_none_or(Value::is_null), "{part} is on the server");
    }
}

/// A manager leaves one vault: the server has the list without them before anybody is told, or nothing has changed.
#[test]
fn a_leave_is_on_the_server_or_nothing_has_changed() {
    let acme = Acme::new();
    let vault = acme.mia.vault();
    vault.add_member(acme.olga.keyset().public_keys(), MemberRole::Manage, None, &acme.mia.home()).unwrap();
    acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
    acme.mia.agent.sync_shared(KEY).unwrap();
    let before = acme.files.bytes();
    acme.files.down.store(true, Ordering::SeqCst);
    crate::teams_vaults::upload_leave(&acme.mia.agent, KEY).unwrap_err();
    acme.files.down.store(false, Ordering::SeqCst);
    assert_eq!(acme.mia.vault().shared_role(), Some(MemberRole::Manage));
    acme.mia.agent.sync_shared(KEY).unwrap();
    assert_eq!(acme.files.bytes(), before);

    crate::teams_vaults::upload_leave(&acme.mia.agent, KEY).unwrap();
    let info = acme.ed_reads().shared_info().unwrap();
    assert_eq!(managers(&info), [OLGA]);
    assert!(info.key_change_due && info.members.iter().all(|m| m.account != MIA));
}

/// Max manages the vault too, leaves it and stays in the Team. Mia is the only manager then, and their handover needs a
/// signed list without Max: the one Max's app uploaded. (Where it is missing, the vault waits, see
/// `a_manager_who_left_the_team_is_taken_out_first_and_one_still_in_it_is_not`.)
#[test]
fn after_a_manager_left_only_the_vault_its_handover_is_made() {
    const MAX: &str = "acc_max";
    let acme = Acme::new();
    let max = Device::new(MAX, &acme.service);
    acme.s().people.insert(MAX.into());
    let vault = acme.mia.vault();
    let keys = max.keyset().public_keys();
    pin(&acme.mia.home(), &keys);
    vault.add_member(keys, MemberRole::Manage, None, &acme.mia.home()).unwrap();
    acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
    let view = acme.mia.refresh().unwrap();
    assert!(view.vaults.is_empty(), "two managers: nothing to hand over");
    acme.allow(&view);

    max.agent.set_linked_vaults(vec![max.config(&acme.url)]);
    max.agent.sync_shared(KEY).unwrap();
    crate::teams_vaults::upload_leave(&max.agent, KEY).unwrap();
    // The new list, its managers for the service, and the handover may each take a refresh.
    for _ in 0..3 {
        acme.mia.refresh().unwrap();
    }
    assert_eq!(managers(&vault.shared_info().unwrap()), [MIA]);
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
    assert!(acme.s().prepared.is_some());
}

#[test]
fn the_vaults_to_choose_from_show_the_role_that_counts() {
    let acme = Acme::new();
    let shown = |manage: bool| {
        let mut configs = acme.mia.agent.linked_configs();
        configs[0].manage = manage;
        acme.mia.agent.set_linked_vaults(configs);
        let rows = crate::teams_vaults::open_rows(&acme.mia.agent);
        assert!(rows[0]["home"] == json!(true) && rows[0]["shown_role"].is_null());
        assert_eq!(rows[1]["role"], "manage");
        rows[1]["shown_role"].clone()
    };
    assert_eq!((shown(true), shown(false)), (json!("manage"), json!("edit")));
}

/// Dan's keys, and the same as his Passyble from before 0.2 had published them.
fn dan() -> (PublicKeys, PublicKeys) {
    let keys = UserKeyset::generate("acc_dan").unwrap().public_keys();
    let old = PublicKeys { kem_pub: None, sig2: None, ..keys.clone() };
    (keys, old)
}

#[test]
fn a_member_who_waits_is_shown_and_gets_access_with_the_take_over() {
    let (keys, old) = dan();
    let acme = Acme::with(Some(old)).made_ready().without_mia();
    let q = one_question(&acme.olga.receive()).clone();
    assert!(q.members.iter().find(|m| m.account == "acc_dan").unwrap().waiting);
    assert!(!q.members.iter().find(|m| m.account == ED).unwrap().waiting);
    // Dan updated meanwhile.
    acme.s().keys.insert("acc_dan".into(), keys);
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
    let members = acme.ed_reads().shared_info().unwrap().members;
    assert_eq!(members.iter().filter(|m| m.waiting).count(), 0);
    assert!(acme.olga.no_access.borrow().is_empty());
}

#[test]
fn members_a_change_made_by_itself_leaves_without_access_are_named() {
    let (_, old) = dan();
    let acme = Acme::with(Some(old.clone())).made_ready();
    acme.s().keys.insert("acc_dan".into(), old.clone());
    // The new key after a refusal.
    acme.refuse();
    let told = NoAccess { vault_id: acme.s().vault_id.clone(), vault: "Engineering".into(), accounts: vec!["acc_dan".into()] };
    assert_eq!(*acme.mia.no_access.borrow(), [told.clone()]);
    acme.mia.refresh().unwrap();
    assert_eq!(acme.mia.no_access.borrow().len(), 1, "once");

    // A take-over.
    let acme = Acme::with(Some(old)).made_ready().without_mia();
    let q = one_question(&acme.olga.receive()).clone();
    acme.olga.accept(&q).unwrap();
    assert_eq!(acme.olga.no_access.borrow()[0].accounts, told.accounts);
}

/// Nobody is told that Dan can't open the vault when the app gives Dan access a moment later.
#[test]
fn a_notice_names_who_is_without_access_after_the_vaults_were_maintained() {
    let (keys, old) = dan();
    let acme = Acme::with(Some(old));
    let vault = acme.mia.vault();
    let notice = pass_core::MembersNotice { rotated_after_leave: true, lost_access: vec!["acc_dan".into()], ..Default::default() };
    let notices = || vec![pass_agent::LinkedNotice { vault_id: vault.vault_id(), name: "Engineering".into(), notice: notice.clone() }];
    let settle = |maintain: &dyn Fn()| crate::teams_vaults::settle_notices(&acme.mia.agent, notices(), maintain, |_| None);
    // Dan's keys aren't published yet.
    assert_eq!(settle(&|| ())[0]["no_access"], json!(["acc_dan"]));
    let told = settle(&|| assert!(vault.pq_maintain(vec![keys.clone()]).unwrap()));
    assert_eq!(told.len(), 1);
    assert_eq!((&told[0]["no_access"], &told[0]["rotated_after_leave"]), (&json!([]), &json!(true)));
}

#[test]
fn a_removal_that_was_given_up_names_only_who_is_still_in_the_vault() {
    let acme = Acme::new();
    let gone = |a: &str| pass_core::MemberChange::Remove { account: a.into() };
    let notice = pass_core::MembersNotice { dropped: vec![gone(ED), gone("acc_long_gone")], ..Default::default() };
    let notices = vec![pass_agent::LinkedNotice { vault_id: acme.mia.vault().vault_id(), name: "Engineering".into(), notice }];
    let told = crate::teams_vaults::settle_notices(&acme.mia.agent, notices, || (), |_| None);
    assert_eq!(told[0]["not_removed"], json!([ED]));
    assert_eq!(told[0]["dropped"].as_array().unwrap().len(), 2);
}

/// The vault still has a key somebody who left knows: the handover waits for the next sync, and isn't a failure.
#[test]
fn a_vault_with_a_change_to_make_is_handed_over_later() {
    let acme = Acme::new();
    let (home, mia) = (acme.mia.home(), acme.mia.keyset().public_keys());
    // Core looks at the choice first.
    let olga = acme.olga.keyset().public_keys();
    pin(&home, &olga);
    let choice = HandoverChoice { choice: HandoverDecision::Allow, owner: OLGA.into(), owner_fingerprint: olga.fingerprint(), at: 1 };
    home.set_handover_choice(ORG, choice).unwrap();
    let max = UserKeyset::generate("acc_max").unwrap();
    let his = crate::contact_pins::tests::home();
    pin(&his, &mia);
    let vault = Vault::create_shared(&max, SharedKind::Org, Some(ORG.into()), "d").unwrap();
    vault.add_member(mia, MemberRole::Manage, None, &his).unwrap();
    vault.leave_shared().unwrap();
    let opened = Vault::open_shared_with_home(vault.serialize().unwrap(), &home, MIA, "laptop").unwrap();
    assert!(opened.sync_pending());
    let Err(e) = opened.handover_create(olga, &home) else {
        panic!("made with the old key");
    };
    assert!(core_error_is(&e, "share.handover_sync_first"));
    assert_eq!(why_not_made(&e), Some(None));
    assert_eq!(why_not_made(&PassError::InvalidPassword), None);
}

#[test]
fn a_history_too_long_to_check_is_said() {
    let acme = Acme::new();
    let vault = acme.mia.vault();
    for i in 0..70 {
        vault.set_member_role(ED, if i % 2 == 0 { MemberRole::View } else { MemberRole::Edit }).unwrap();
    }
    acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
    let acme = acme.made_ready().without_mia();
    let q = one_question(&acme.olga.receive()).clone();
    assert!(!q.anchored && !q.had_copy);
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
}

#[test]
fn an_answer_counts_only_for_the_list_that_was_shown() {
    let acme = Acme::released();
    let q = one_question(&acme.olga.receive()).clone();
    let wrong = Question { confirm: "c29tZXRoaW5nIGVsc2U=".into(), ..q.clone() };
    let before = acme.files.bytes();
    assert!(matches!(acme.olga.accept(&wrong).unwrap(), Taken::Ask(again) if again.confirm == q.confirm));
    assert_eq!(acme.files.bytes(), before);
    assert!(acme.s().results.is_empty());
}

#[test]
fn an_editors_change_during_the_take_over_survives() {
    let acme = Acme::released();
    let q = one_question(&acme.olga.receive()).clone();
    // Ed saves twice, each time just before Olga's upload: 412, read again, nothing merged and nothing asked again.
    let first = acme.eds_file("From Ed");
    let second = {
        let vault = Vault::open_shared(&first, &acme.ed, None, "ed").unwrap();
        vault.upsert(login("Also from Ed")).unwrap();
        vault.serialize().unwrap()
    };
    *acme.files.before_put.lock().unwrap() = vec![first, second];
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
    let all = ["Also from Ed", "Build server", "From Ed"];
    assert_eq!(titles(&acme.ed_reads()), all);
    assert_eq!(titles(&acme.olga.vault()), all);
}

#[test]
fn a_vault_that_never_stops_changing_is_given_up_for_now() {
    let acme = Acme::released();
    let q = one_question(&acme.olga.receive()).clone();
    *acme.files.before_put.lock().unwrap() = (0..TRIES).map(|_| acme.files.bytes()).collect();
    assert_eq!(acme.olga.accept(&q).unwrap_err(), tr!("errors.handover_busy"));
    assert!(acme.s().results.is_empty() && acme.olga.agent.linked_status()[0].vault.is_none());
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
}

#[test]
fn a_crash_after_the_upload_is_finished_without_asking() {
    let acme = Acme::released();
    let q = one_question(&acme.olga.receive()).clone();
    acme.s().fail.push(("POST", "/rotated", 503, "internal"));
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(_)));
    assert!(acme.s().results.is_empty(), "the service doesn't know yet");
    let r = acme.olga.receive();
    assert!(r.questions.is_empty());
    assert_eq!(r.events.iter().map(|e| e.kind).collect::<Vec<_>>(), ["installed"]);
    assert_eq!(acme.s().results, ["ok"]);
}

#[test]
fn the_owners_own_edits_in_the_vault_survive() {
    let acme = Acme::new();
    // Olga could already edit the vault.
    let vault = acme.mia.vault();
    vault.add_member(acme.olga.keyset().public_keys(), MemberRole::Edit, None, &acme.mia.home()).unwrap();
    acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
    let view = acme.mia.refresh().unwrap();
    assert_eq!(acme.allow(&view).0.vaults[0].status, Ready::Ready);
    pin(&acme.olga.home(), &acme.mia.keyset().public_keys());
    acme.olga.learn_name(MIA, "Mia Demo");
    acme.olga.agent.set_linked_vaults(vec![acme.olga.config(&acme.url)]);
    acme.olga.agent.sync_shared(KEY).unwrap();
    acme.s().gone(MIA);
    acme.olga.vault().upsert(login("From Olga")).unwrap();
    let r = acme.olga.receive();
    let q = one_question(&r);
    assert!(q.had_copy);
    // Compared, so the name is the one this device knew.
    assert_eq!((q.person.as_str(), q.person_pin), ("Mia Demo", contact_pins::PINNED));
    assert!(q.members.iter().all(|m| !m.new));
    acme.olga.vault().upsert(login("Also from Olga")).unwrap();
    assert!(matches!(acme.olga.accept(q).unwrap(), Taken::Done(_)));
    assert_eq!(titles(&acme.ed_reads()), ["Also from Olga", "Build server", "From Olga"]);
    assert_eq!(titles(&acme.olga.vault()), ["Also from Olga", "Build server", "From Olga"]);
    assert_eq!(managers(&acme.olga.vault().shared_info().unwrap()), [OLGA]);
}

#[test]
fn an_outdated_handover_is_reported_and_other_trouble_is_not() {
    let acme = Acme::released();
    // No file server: nothing is said about the handover, and the owner sees that it waits.
    acme.files.down.store(true, Ordering::SeqCst);
    let r = acme.olga.receive();
    assert!(r.questions.is_empty() && !r.stuck[0].give_up);
    assert!(acme.s().results.is_empty());
    acme.files.down.store(false, Ordering::SeqCst);
    // Mia's old phone changed the list after the handover was made.
    let vault = Vault::open_shared(&acme.files.bytes(), &acme.mia.keyset(), None, "phone").unwrap();
    vault.set_member_role(ED, MemberRole::View).unwrap();
    acme.files.put(vault.serialize().unwrap());
    let r = acme.olga.receive();
    assert_eq!(r.events.iter().map(|e| e.kind).collect::<Vec<_>>(), ["ended"]);
    assert_eq!(acme.s().results, ["stale"]);
}

#[test]
fn a_made_up_file_never_ends_a_handover() {
    let acme = Acme::released();
    let good = acme.files.bytes();
    let eve = UserKeyset::generate("acc_eve").unwrap();
    let other = Vault::create_shared(&eve, SharedKind::Org, Some(ORG.into()), "x").unwrap().serialize().unwrap();
    let mut cut = good.clone();
    cut.truncate(good.len() / 2);
    for bad in [b"<html>sign in</html>".to_vec(), Vec::new(), cut, other] {
        acme.files.put(bad);
        let r = acme.olga.receive();
        assert!(r.questions.is_empty() && r.events.is_empty(), "{r:?}");
        assert_eq!(r.stuck.len(), 1);
        assert!(acme.s().results.is_empty(), "only stale and invalid are reported");
    }
    acme.files.put(good);
    one_question(&acme.olga.receive());
}

#[test]
fn only_the_owner_gives_a_stuck_handover_up() {
    let acme = Acme::released();
    acme.s().released = None;
    acme.s().unreadable = true;
    for _ in 0..2 {
        let r = acme.olga.receive();
        assert!(r.questions.is_empty());
        assert!(r.stuck[0].give_up && r.stuck[0].unreadable);
    }
    assert!(acme.s().results.is_empty(), "never by itself");
    let id = acme.olga.receive().stuck[0].id.clone();
    acme.olga.api(|a| a.handover_result(ORG, &id, "dismissed")).unwrap();
    assert_eq!(acme.s().results, ["dismissed"]);
    assert_eq!(acme.olga.receive(), Receiving::default());
}

#[test]
fn a_tampered_handover_opens_nothing() {
    let acme = Acme::released();
    let good = acme.s().released.clone().unwrap();
    for field in ["to_fingerprint", "base_digest", "blob"] {
        acme.s().released = Some(good.clone());
        acme.s().released.as_mut().unwrap().1[field] = json!("ZGVtbw==");
        let r = acme.olga.receive();
        assert!(r.questions.is_empty(), "{field}");
        acme.s().results.clear();
    }
    assert!(acme.olga.agent.linked_status()[0].vault.is_none());
}

/// The vault as somebody who has a handover and its secret can write it, which is the account service: the list Mia signed
/// for it is in the file, and nobody asked Olga. An app up to 0.1.4 writes the same kind of list for a manager who leaves.
fn written_by_the_service(file: &[u8], made: &Value) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use hmac::Mac;
    let b64 = base64::engine::general_purpose::STANDARD;
    let hmac = |key: &[u8], text: &[u8]| {
        let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        mac.update(text);
        mac.finalize().into_bytes()
    };
    let h: VaultHandover = serde_json::from_value(made["handover"].clone()).unwrap();
    let secret = b64.decode(made["release_secret"].as_str().unwrap()).unwrap();
    let id = [h.handover_id.as_bytes(), &[1]].concat();
    let key = hmac(&hmac(b"pass/vault-handover-release/v1", &secret), &id);
    let fields = (
        h.v, &h.handover_id, &h.vault_id, &h.org, &h.from, &h.to, &h.to_fingerprint, &h.base_digest, h.base_epoch,
        h.key_epoch, h.created_at,
    );
    let aad = [b"pass/vault-handover/v1:".to_vec(), serde_json::to_vec(&fields).unwrap()].concat();
    let blob = b64.decode(&h.blob).unwrap();
    let plain = chacha20poly1305::XChaCha20Poly1305::new(&key)
        .decrypt(chacha20poly1305::XNonce::from_slice(&blob[..24]), Payload { msg: &blob[24..], aad: &aad })
        .unwrap();
    let contents: Value = serde_json::from_slice(&plain).unwrap();
    let mut file: Value = serde_json::from_slice(file).unwrap();
    let list = &mut file["members"];
    let mut chain = vec![list["cert"].clone()];
    chain.extend(list["chain"].as_array().into_iter().flatten().cloned());
    let mut entries = list["entries"].as_array().unwrap().clone();
    entries.retain(|e| e["account"] != json!(h.from) && e["account"] != json!(h.to));
    entries.push(contents["entry"].clone());
    entries.sort_by_key(|e| e["account"].as_str().unwrap().to_string());
    *list = json!({ "cert": contents["cert"], "entries": entries, "chain": chain });
    serde_json::to_vec(&file).unwrap()
}

/// The service serves the vault with its owner made manager, but gives no handover: only a list Mia signed counts.
#[test]
fn a_vault_served_without_a_handover_says_only_who_signed_the_list() {
    let acme = Acme::ready();
    let made = acme.s().prepared.clone().unwrap();
    acme.files.put(written_by_the_service(&acme.files.bytes(), &made));
    acme.olga.agent.set_linked_vaults(vec![acme.olga.config(&acme.url)]);
    let r = acme.olga.receive();
    let q = one_question(&r).clone();
    assert_eq!((q.kind, q.id.as_deref(), q.person.as_str()), ("takeover", None, "mia@example.com"));
    let before = acme.files.bytes();
    acme.olga.receive();
    assert_eq!(acme.files.bytes(), before);
    // While the service doesn't answer, a handover may be waiting there: not asked yet.
    let r = acme.olga.keeper().receiving_side(&[], &[ORG.to_string()]);
    assert!(r.questions.is_empty());
    // A member who isn't the owner is asked the same way.
    let r = acme.olga.keeper().receiving_side(&[Team { id: ORG.into(), owner: false }], &[]);
    assert_eq!(one_question(&r).confirm, q.confirm);
    let wrong = Question { confirm: "x".into(), ..q.clone() };
    assert!(matches!(acme.olga.accept(&wrong).unwrap(), Taken::Ask(_)));
    assert!(matches!(acme.olga.accept(&q).unwrap(), Taken::Done(e) if e.kind == "opened"));
    assert_eq!(managers(&acme.ed_reads().shared_info().unwrap()), [OLGA]);
    assert!(acme.s().results.is_empty(), "there was no handover to end");
}

/// The owner is given the role at the service, and nothing else: the vault's own list decides.
#[test]
fn a_role_the_service_hands_out_opens_nothing() {
    let acme = Acme::new();
    acme.mia.refresh().unwrap();
    acme.refuse();
    acme.s().gone(MIA);
    acme.s().roles.insert(OLGA.into(), "manage".into());
    acme.olga.agent.set_linked_vaults(vec![acme.olga.config(&acme.url)]);
    assert_eq!(acme.olga.receive(), Receiving::default());
    assert!(acme.olga.agent.linked_status()[0].vault.is_none());
}

#[test]
fn an_older_service_is_asked_nothing() {
    let acme = Acme::new();
    acme.s().feature = false;
    assert!(acme.mia.refresh().is_none());
    assert_eq!(acme.olga.keeper().receiving_side(&[], &[]), Receiving::default());
    assert_eq!(acme.asked("handover") + acme.asked("/managers"), 0);
    assert!(!feature(&Value::Null) && !feature(&json!({ "features": { "vault_handover": "yes" } })));
}

#[test]
fn notes_of_another_account_are_not_used() {
    let acme = Acme::ready();
    acme.mia.kept.borrow_mut().account = "acc_before".into();
    let old = acme.key_epoch();
    acme.refuse();
    // The handover at the service tells that a key is due, whatever the notes said.
    assert!(acme.key_epoch() > old);
    assert_eq!(acme.mia.kept.borrow().account, MIA);
}

const DAN: &str = "acc_dan";

impl Device {
    fn access(&self) -> Option<Access> {
        let entries = self.api(|a| a.vaults(ORG)).ok()?;
        Access::of_entry(ORG, &entries[0], self.account)
    }

    fn with_new_key<T>(&self, access: &Access, f: impl FnOnce(&NewKey<'_>) -> T) -> T {
        f(&NewKey {
            agent: &self.agent,
            vault_id: &self.vault().vault_id(),
            key: KEY,
            allowed: &|a| access.allows(a),
            made: &|| self.made.get(),
            remember: &|made| {
                self.made.set(made);
                Ok(())
            },
            report: &|| self.api(|a| a.rotated(ORG, SHV)).map(|_| ()).map_err(|e| e.message()),
        })
    }

    /// Whom the vault's page names, `None` without the line.
    fn asked_for(&self) -> Option<Vec<String>> {
        due(&self.vault().shared_info().unwrap(), &self.access()?, self.made.get())
    }

    fn click(&self, named: &[&str]) -> Res<Option<Vec<String>>> {
        self.agent.sync_shared(KEY).map_err(pass_err)?;
        let named: Vec<String> = named.iter().map(|a| a.to_string()).collect();
        let access = self.access().unwrap();
        self.with_new_key(&access, |k| make(k, &access, &named))
    }

    /// What a refresh does about it.
    fn look(&self) -> bool {
        let _ = self.agent.sync_shared(KEY);
        let access = self.access().unwrap();
        self.with_new_key(&access, |k| k.tell()).unwrap_or(false)
    }
}

impl Acme {
    /// Dan managed the vault with Mia and left it with an older Passyble: still in the Team, still in the signed list.
    fn dan_left_the_vault() -> Acme {
        let acme = Acme::new();
        let dan = UserKeyset::generate(DAN).unwrap().public_keys();
        pin(&acme.mia.home(), &dan);
        let vault = acme.mia.vault();
        vault.add_member(dan, MemberRole::Manage, None, &acme.mia.home()).unwrap();
        acme.mia.agent.save_shared(&vault.vault_id()).unwrap();
        acme.mia.agent.sync_shared(KEY).unwrap();
        {
            let mut s = acme.s();
            s.people.insert(DAN.into());
            s.needs_key = true;
        }
        acme
    }

    fn members(&self) -> Vec<String> {
        self.ed_reads().shared_info().unwrap().members.into_iter().map(|m| m.account).collect()
    }
}

#[test]
fn a_new_key_takes_out_who_was_named_and_the_service_is_told() {
    let acme = Acme::dan_left_the_vault();
    // Somebody the service gives access who isn't in the list: not added.
    acme.s().roles.insert("acc_eve".into(), "edit".into());
    let (old, before) = (acme.key_epoch(), acme.members());
    assert_eq!(acme.mia.asked_for(), Some(vec![DAN.to_string()]));
    // The service's word alone changes nothing, however often it is read.
    for _ in 0..3 {
        assert!(!acme.mia.look());
    }
    assert_eq!((acme.key_epoch(), acme.members()), (old, before));
    // The dialog named nobody, or somebody else: asked again, nothing done.
    for named in [&[][..], &[ED][..]] {
        assert_eq!(acme.mia.click(named).unwrap(), Some(vec![DAN.to_string()]));
    }
    assert_eq!((acme.key_epoch(), acme.asked("/rotated")), (old, 0));

    assert_eq!(acme.mia.click(&[DAN]).unwrap(), None);
    assert_eq!(acme.members(), [ED, MIA]);
    assert_eq!((acme.key_epoch(), acme.asked("/rotated")), (old + 1, 1));
    assert_eq!((acme.mia.asked_for(), acme.mia.made.get()), (None, None));
}

/// Named in the dialog, but with access again by the time of the click.
#[test]
fn nobody_with_access_is_taken_out() {
    let acme = Acme::dan_left_the_vault();
    acme.s().roles.insert(DAN.into(), "manage".into());
    let old = acme.key_epoch();
    assert_eq!(acme.mia.click(&[DAN, ED]).unwrap(), None);
    assert_eq!(acme.members(), [DAN, ED, MIA]);
    assert_eq!(acme.key_epoch(), old + 1);
}

#[test]
fn a_service_out_of_reach_after_the_new_key_is_told_later_and_nobody_is_asked_again() {
    let acme = Acme::dan_left_the_vault();
    let old = acme.key_epoch();
    acme.s().fail.push(("POST", "/vaults/shv_1/rotated", 503, "down"));
    assert!(acme.mia.click(&[DAN]).is_err());
    assert_eq!((acme.key_epoch(), acme.members()), (old + 1, vec![ED.to_string(), MIA.to_string()]));
    assert!(acme.s().needs_key);
    assert_eq!(acme.mia.asked_for(), None, "it has its new key");
    assert!(acme.mia.look());
    assert!(!acme.s().needs_key);
    assert_eq!((acme.key_epoch(), acme.mia.made.get()), (old + 1, None), "no second key");
}

#[test]
fn a_new_key_that_did_not_reach_the_server_goes_up_later() {
    let acme = Acme::dan_left_the_vault();
    let old = acme.key_epoch();
    acme.files.down.store(true, Ordering::SeqCst);
    assert!(acme.mia.click(&[DAN]).is_err(), "offline from the start: nothing changes");
    assert!(acme.mia.vault().shared_info().unwrap().members.iter().any(|m| m.account == DAN));
    let access = acme.mia.access().unwrap();
    assert!(acme.mia.with_new_key(&access, |k| make(k, &access, &[DAN.into()])).is_err());
    assert_eq!(acme.mia.asked_for(), None);
    assert!(!acme.mia.look(), "never told before the server has it");
    acme.files.down.store(false, Ordering::SeqCst);
    assert!(acme.mia.look());
    assert_eq!((acme.key_epoch(), acme.members()), (old + 1, vec![ED.to_string(), MIA.to_string()]));
}

/// The service says Mia is the only manager, while the signed list still has Dan, who is in the Team.
#[test]
fn a_handover_that_waits_for_someone_in_the_list_is_freed_by_a_new_key() {
    let acme = Acme::dan_left_the_vault();
    acme.s().managers = Some((99, vec![MIA.into()]));
    let view = acme.mia.refresh().unwrap();
    let (view, _) = acme.allow(&view);
    assert_eq!(view.vaults[0].status, Ready::Retry);
    assert!(acme.s().prepared.is_none());
    assert_eq!(acme.mia.click(&[DAN]).unwrap(), None);
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
    assert!(acme.s().prepared.is_some());
}

/// Dan left the Team: the handover takes them out by itself, and the service hears of that key without a question.
#[test]
fn a_key_made_for_a_handover_is_told_to_the_service() {
    let acme = Acme::dan_left_the_vault();
    acme.s().managers = Some((99, vec![MIA.into()]));
    acme.s().people.remove(DAN);
    let view = acme.mia.refresh().unwrap();
    acme.allow(&view);
    assert_eq!(acme.mia.refresh().unwrap().vaults[0].status, Ready::Ready);
    let key = acme.key_epoch();
    assert_eq!(acme.members(), [ED, MIA]);
    assert_eq!(acme.mia.asked_for(), None);
    assert!(acme.mia.look());
    assert!(!acme.s().needs_key);
    assert_eq!(acme.key_epoch(), key);
}
