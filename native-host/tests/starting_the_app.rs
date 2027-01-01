//! The real host, started as the browser does, beside a stand-in for the desktop app: this test's own executable
//! under the app's name. Who may start the app once the user quit it (`pass_agent::quit_note`), and that the host
//! finds an app started later. Its own user name, so its own pipe and note: never those of a real Passyble here.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use interprocess::local_socket::traits::{ListenerExt, Stream as _};
use interprocess::local_socket::ListenerOptions;
use pass_agent::quit_note;
use serde_json::{json, Value};

const APP: &str = if cfg!(windows) {
    "Pass.exe"
} else if cfg!(any(target_os = "macos", target_os = "linux")) {
    "Pass"
} else {
    "pass-desktop"
};
const HOST: &str = if cfg!(windows) {
    "pass-native-host.exe"
} else {
    "pass-native-host"
};
/// Long enough for "nothing was started" on a busy computer, and how soon an app is found.
const QUIET: Duration = Duration::from_millis(1500);
const SOON: Duration = Duration::from_secs(6);
/// An answer that may have to wait for the app to start.
const STARTING: Duration = Duration::from_secs(20);

type Test = (&'static str, fn(&Install));

fn main() {
    if std::env::args().any(|a| a == "--background") {
        return stand_in_app();
    }
    // Nothing else runs yet: the host and the stand-in inherit these.
    let user = format!("host-test-{}", std::process::id());
    std::env::set_var("USERNAME", &user);
    std::env::set_var("USER", &user);
    let tests: &[Test] = &[
        ("not quit: any request starts the app, as ever", not_quit),
        ("quit: the extension's own requests don't start it", quit_stays_quit),
        ("quit: something the user does starts it", the_user_starts_it),
        ("quit: an older extension can't tell, so it starts it", older_extension),
        ("quit: an app started later is found and told", found_later),
        ("quit: the waiting host ends with its port", ends_with_its_port),
    ];
    for (at, (name, test)) in tests.iter().enumerate() {
        let install = Install::new(at);
        test(&install);
        println!("test {name} ... ok");
    }
    println!("{} tests passed", tests.len());
}

/// What `Pass.exe --background` does here: says that it was started, takes the note away and answers.
fn stand_in_app() {
    let here = std::env::current_exe().unwrap();
    let dir = here.parent().unwrap().to_path_buf();
    quit_note::clear();
    let listener = ListenerOptions::new()
        .name(pass_agent::ipc::socket_name().unwrap())
        .create_sync()
        .unwrap();
    std::fs::write(dir.join("started"), b"").unwrap();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            thread::spawn(move || {
                let (recv, mut send) = conn.split();
                for line in BufReader::new(recv).lines().map_while(Result::ok) {
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let reply = json!({ "id": request["id"], "result": { "from": "app" } });
                    let _ = send.write_all(format!("{reply}\n").as_bytes());
                }
            });
        }
    });
    let until = Instant::now() + Duration::from_secs(40);
    while Instant::now() < until && !dir.join("stop").exists() {
        thread::sleep(Duration::from_millis(50));
    }
}

/// A folder with the host and the stand-in app, as the installer puts them together.
struct Install {
    dir: PathBuf,
}

impl Install {
    fn new(at: usize) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("host-{}-{at}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_pass-native-host"), dir.join(HOST)).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), dir.join(APP)).unwrap();
        quit_note::clear();
        Install { dir }
    }

    fn app_started(&self) -> bool {
        self.dir.join("started").exists()
    }

    fn start_app_by_hand(&self) {
        Command::new(self.dir.join(APP))
            .arg("--background")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
    }

    fn host(&self) -> Browser {
        let mut child = Command::new(self.dir.join(HOST))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, messages) = mpsc::channel();
        thread::spawn(move || {
            let mut len = [0u8; 4];
            while stdout.read_exact(&mut len).is_ok() {
                let mut message = vec![0; u32::from_ne_bytes(len) as usize];
                if stdout.read_exact(&mut message).is_err()
                    || tx.send(serde_json::from_slice(&message).unwrap()).is_err()
                {
                    break;
                }
            }
        });
        Browser {
            stdin: child.stdin.take(),
            child,
            messages,
        }
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("stop"), b"");
        quit_note::clear();
        // The stand-in ends within moments; its file can go then.
        for _ in 0..40 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The browser's side of one host.
struct Browser {
    child: Child,
    stdin: Option<ChildStdin>,
    messages: Receiver<Value>,
}

impl Browser {
    fn send(&mut self, request: Value) {
        let bytes = request.to_string().into_bytes();
        let stdin = self.stdin.as_mut().unwrap();
        stdin
            .write_all(&(bytes.len() as u32).to_ne_bytes())
            .unwrap();
        stdin.write_all(&bytes).unwrap();
        stdin.flush().unwrap();
    }

    fn next(&self, within: Duration) -> Option<Value> {
        self.messages.recv_timeout(within).ok()
    }

    /// Sends a request of the extension's own while the app is gone: the answer says so.
    fn finds_nothing(&mut self, id: u32) {
        self.send(json!({ "id": id, "method": "logins.find", "params": {}, "start_app": false }));
        let reply = self.next(SOON).expect("an answer at once");
        assert_eq!(reply["error"]["code"], "agent_unavailable", "{reply}");
        assert_eq!(reply["id"], id);
    }

    fn answered_by_the_app(&self, id: u32) {
        let reply = self.next(STARTING).expect("an answer");
        assert_eq!(reply, json!({ "id": id, "result": { "from": "app" } }));
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn not_quit(install: &Install) {
    let mut browser = install.host();
    browser.send(json!({ "id": 1, "method": "logins.find", "params": {}, "start_app": false }));
    browser.answered_by_the_app(1);
    assert!(install.app_started());
}

fn quit_stays_quit(install: &Install) {
    quit_note::leave().unwrap();
    let mut browser = install.host();
    for id in 1..=3 {
        browser.finds_nothing(id);
    }
    thread::sleep(QUIET);
    assert!(!install.app_started(), "the app was started again");
    assert!(quit_note::left());
    assert_eq!(browser.next(Duration::ZERO), None);
}

fn the_user_starts_it(install: &Install) {
    quit_note::leave().unwrap();
    let mut browser = install.host();
    browser.finds_nothing(1);
    browser.send(json!({ "id": 2, "method": "unlock", "params": {}, "start_app": true }));
    browser.answered_by_the_app(2);
    assert!(install.app_started());
}

fn older_extension(install: &Install) {
    quit_note::leave().unwrap();
    let mut browser = install.host();
    browser.send(json!({ "id": 1, "method": "status", "params": {} }));
    browser.answered_by_the_app(1);
}

fn found_later(install: &Install) {
    quit_note::leave().unwrap();
    let mut browser = install.host();
    browser.finds_nothing(1);
    install.start_app_by_hand();
    let told = browser.next(SOON).expect("told without asking");
    assert_eq!(told, json!({ "event": "app_running", "data": {} }));
    browser.send(json!({ "id": 2, "method": "status", "params": {}, "start_app": false }));
    browser.answered_by_the_app(2);
}

fn ends_with_its_port(install: &Install) {
    quit_note::leave().unwrap();
    let mut browser = install.host();
    browser.finds_nothing(1);
    browser.stdin = None;
    let until = Instant::now() + SOON;
    while browser.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < until, "the host outlived its port");
        thread::sleep(Duration::from_millis(50));
    }
}
