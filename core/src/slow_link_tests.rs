//! Files and vaults over a slow link: they may take longer than a request with a short answer,
//! and one that stops moving still ends. The limits are shortened ([`crate::net::with_limits`]).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::attachments::webdav::WebDavBlobs;
use crate::attachments::Remote as _;
use crate::net::{with_limits, Limits};
use crate::webdav::{webdav_download, webdav_replace, WebDavConfig};
use crate::{Item, KdfParams, PassError, Vault};

/// A whole request takes longer than `answer`, a pause in it is far shorter than `no_data`.
const SHORT: Limits = Limits {
    answer: Duration::from_millis(1000),
    no_data: Duration::from_millis(3000),
};
const STEPS: usize = 12;
const PAUSE: Duration = Duration::from_millis(150);
const ID: &str = "0123456789abcdef0123456789abcdef";

/// How a connection is served.
#[derive(Clone, Copy, PartialEq)]
enum Pace {
    /// Every body but a tiny one in [`STEPS`] parts with a [`PAUSE`] before each.
    Slow,
    /// The first answer is quick and leaves the connection open, the later ones stop half way.
    StallsLater,
    /// Uploads are not read to the end.
    StopsReading,
}

/// Runs `work` for each part of `total` bytes, slowly.
fn slowly(total: usize, mut work: impl FnMut(usize, usize)) {
    if total < 1_000 {
        // A question about the folder, not a file.
        return work(0, total);
    }
    let step = total.div_ceil(STEPS);
    let mut at = 0;
    while at < total {
        std::thread::sleep(PAUSE);
        let n = step.min(total - at);
        work(at, n);
        at += n;
    }
}

type Files = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

fn serve_one(stream: TcpStream, files: Files, pace: Pace, answered: Arc<Mutex<u32>>) {
    let mut out = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    loop {
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if line.trim().is_empty() {
                break;
            }
            head.push(line.trim().to_string());
        }
        let mut first = head[0].split_whitespace();
        let (method, path) = (first.next().unwrap(), first.next().unwrap().to_string());
        let length = head
            .iter()
            .filter_map(|h| h.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.trim().parse().unwrap());
        let mut body = vec![0; length];
        if pace == Pace::StopsReading && length > 0 {
            std::thread::sleep(Duration::from_secs(60));
            return;
        }
        slowly(length, |at, n| {
            let _ = reader.read_exact(&mut body[at..at + n]);
        });
        let (status, answer) = match method {
            "PUT" => {
                files.lock().unwrap().insert(path, body);
                (201, Vec::new())
            }
            "GET" => match files.lock().unwrap().get(&path) {
                Some(bytes) => (200, bytes.clone()),
                None => (404, Vec::new()),
            },
            "POST" => (200, body),
            "HEAD" => (404, Vec::new()),
            _ => (207, Vec::new()),
        };
        let _ = write!(
            out,
            "HTTP/1.1 {status} X\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n",
            answer.len()
        );
        let stalls = {
            let mut answered = answered.lock().unwrap();
            *answered += 1;
            pace == Pace::StallsLater && *answered > 1
        };
        if stalls {
            let _ = out.write_all(&answer[..answer.len() / 2]);
            std::thread::sleep(Duration::from_secs(60));
            return;
        }
        if pace == Pace::StallsLater {
            let _ = out.write_all(&answer);
            continue;
        }
        slowly(answer.len(), |at, n| {
            let _ = out.write_all(&answer[at..at + n]);
        });
    }
}

fn serve(pace: Pace) -> (WebDavConfig, Files) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let files = Files::default();
    let (stored, answered) = (files.clone(), Arc::default());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (files, answered) = (stored.clone(), Arc::clone(&answered));
            std::thread::spawn(move || serve_one(stream.unwrap(), files, pace, answered));
        }
    });
    let config = WebDavConfig {
        url: format!("http://{addr}/dav/ann/home"),
        username: "me".into(),
        password: "secret".into(),
        pins: Vec::new(),
    };
    (config, files)
}

/// Runs `work` with the short limits; fails when it has no end after 30 seconds.
fn in_time<R: Send + 'static>(work: impl FnOnce() -> R + Send + 'static) -> (R, Duration) {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let result = with_limits(SHORT, work);
        let _ = send.send((result, start.elapsed()));
    });
    receive
        .recv_timeout(Duration::from_secs(30))
        .expect("the request ends")
}

fn blob() -> Vec<u8> {
    (0..10 * 1024 * 1024).map(|i| (i / 7) as u8).collect()
}

#[test]
fn a_10_mb_file_passes_on_a_slow_link() {
    let (config, files) = serve(Pace::Slow);
    let sent = config.clone();
    let (result, took) = in_time(move || WebDavBlobs::new(&sent).put_now(ID, &blob()));
    result.unwrap();
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
    assert!(files.lock().unwrap()[&format!("/dav/ann/home.files/{ID}")] == blob());

    let (got, took) = in_time(move || WebDavBlobs::new(&config).get_now(ID));
    assert!(got.unwrap().unwrap() == blob());
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
}

#[test]
fn a_vault_passes_on_a_slow_link() {
    let (config, _) = serve(Pace::Slow);
    let kdf = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    };
    let vault = Vault::create_with_kdf("pw", "laptop", kdf).unwrap();
    for title in 0..20 {
        let item = Item {
            title: format!("Item {title}"),
            ..Default::default()
        };
        vault.upsert(item).unwrap();
    }
    let to = config.clone();
    let (result, took) = in_time(move || webdav_replace(to, vault));
    result.unwrap();
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
    let (bytes, took) = in_time(move || webdav_download(config));
    Vault::unlock(bytes.unwrap(), "pw".into(), "phone".into()).unwrap();
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
}

#[test]
fn a_download_that_stops_ends_also_after_an_earlier_one() {
    let (config, files) = serve(Pace::StallsLater);
    files
        .lock()
        .unwrap()
        .insert(format!("/dav/ann/home.files/{ID}"), vec![7; 100_000]);
    let ((first, second), took) = in_time(move || {
        let blobs = WebDavBlobs::new(&config);
        (blobs.get_now(ID), blobs.get_now(ID))
    });
    assert_eq!(first.unwrap().unwrap().len(), 100_000);
    let error = second.unwrap_err();
    let PassError::Network(message) = &error else {
        panic!("{error:?}");
    };
    assert!(
        crate::core_message_is(message.clone(), "net.connection_lost".into()),
        "{message}"
    );
    assert!(took >= SHORT.no_data);
}

#[test]
fn an_upload_nobody_reads_ends() {
    let (config, _) = serve(Pace::StopsReading);
    let (result, _) = in_time(move || {
        let blobs = WebDavBlobs::new(&config);
        let sent = blobs.put_now(ID, &blob());
        (sent, blobs.unreachable().is_none())
    });
    assert!(matches!(result.0.unwrap_err().error, PassError::Network(_)));
    assert!(
        result.1,
        "there is a connection: the vault file is still tried"
    );
}

#[cfg(feature = "gdrive")]
#[test]
fn drive_files_pass_on_a_slow_link_and_other_requests_keep_their_limit() {
    use crate::gdrive::blocking::UreqTransport;
    use crate::http::HttpRequest;

    let (config, files) = serve(Pace::Slow);
    files.lock().unwrap().insert("/f?alt=media".into(), blob());
    files
        .lock()
        .unwrap()
        .insert("/list".into(), vec![b' '; 2_000]);
    let base = config.url.trim_end_matches("/dav/ann/home").to_string();
    let request = move |method: &str, path: &str, body: Vec<u8>| HttpRequest {
        method: method.into(),
        url: format!("{base}{path}"),
        headers: Vec::new(),
        body,
    };
    let (upload, download, list) = (
        request("POST", "/upload", blob()),
        request("GET", "/f?alt=media", Vec::new()),
        request("GET", "/list", Vec::new()),
    );
    let ((upload, download, list), _) = in_time(move || {
        let http = UreqTransport::new();
        (
            http.send_now(upload, "upload"),
            http.send_now(download, "download"),
            http.send_now(list, "list"),
        )
    });
    assert!(upload.unwrap().body == blob());
    assert!(download.unwrap().body == blob());
    assert!(list.is_err(), "a short answer has the total limit");
}
