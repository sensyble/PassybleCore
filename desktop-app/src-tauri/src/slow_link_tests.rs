//! Files over a slow link (teams_api.rs): a file to send or a trusted contact's vault may take longer than a request
//! with a short answer, and one that stops moving still ends. As pass-core's own tests, with shortened limits.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::teams_api::{with_limits, AccountApi, ApiError, Limits, UreqTransport};

/// A whole request takes longer than `answer`, a pause in it is far shorter than `no_data`.
const SHORT: Limits = Limits {
    answer: Duration::from_millis(1000),
    no_data: Duration::from_millis(3000),
};
const STEPS: usize = 12;
const PAUSE: Duration = Duration::from_millis(150);

#[derive(Clone, Copy, PartialEq)]
enum Pace {
    /// Bodies come and go in [`STEPS`] parts with a [`PAUSE`] before each.
    Slow,
    /// Answers stop half way.
    Stalls,
    /// Uploads are not read.
    StopsReading,
}

fn slowly(total: usize, mut work: impl FnMut(std::ops::Range<usize>)) {
    let step = total.div_ceil(STEPS).max(1);
    for at in (0..total).step_by(step) {
        std::thread::sleep(PAUSE);
        work(at..total.min(at + step));
    }
}

/// The account service: answers every request with `answer`, and keeps the length of each body.
fn serve(pace: Pace, answer: Vec<u8>) -> (String, Arc<Mutex<Vec<usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let got = Arc::new(Mutex::new(Vec::new()));
    let kept = got.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut out = stream.unwrap();
            let mut reader = BufReader::new(out.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                match line.split_once(':') {
                    Some((name, value)) if name.eq_ignore_ascii_case("content-length") => {
                        length = value.trim().parse().unwrap();
                    }
                    None if line.trim().is_empty() => break,
                    _ => {}
                }
            }
            if pace == Pace::StopsReading {
                std::thread::sleep(Duration::from_secs(60));
            }
            let mut body = vec![0; length];
            slowly(length, |part| {
                let _ = reader.read_exact(&mut body[part]);
            });
            kept.lock().unwrap().push(length);
            let _ = write!(out, "HTTP/1.1 200 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len());
            if pace == Pace::Stalls {
                let _ = out.write_all(&answer[..answer.len() / 2]);
                std::thread::sleep(Duration::from_secs(60));
            }
            slowly(answer.len(), |part| {
                let _ = out.write_all(&answer[part]);
            });
        }
    });
    (base, got)
}

/// Runs `work` with the short limits; fails when it has no end after 30 seconds.
fn in_time<R: Send + 'static>(
    base: String,
    work: impl FnOnce(&AccountApi<'_>) -> R + Send + 'static,
) -> (R, Duration) {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let result = with_limits(SHORT, || work(&AccountApi::new(&base, "token", &UreqTransport)));
        let _ = send.send((result, start.elapsed()));
    });
    receive.recv_timeout(Duration::from_secs(30)).expect("the request ends")
}

fn a_10_mb_send() -> pass_core::SealedSend {
    let options = pass_core::SendOptions {
        expires_at: crate::vaults::now_ms() + 86_400_000,
        max_views: 1,
        password: None,
    };
    let content = pass_core::SendContent {
        kind: pass_core::SendKind::File,
        name: "demo.bin".into(),
        mime: String::new(),
        data: vec![7; 10 * 1024 * 1024],
    };
    pass_core::send_seal(content, options).unwrap()
}

#[test]
fn a_10_mb_send_passes_on_a_slow_link() {
    let (base, got) = serve(Pace::Slow, br#"{"id":"snd_1"}"#.to_vec());
    let sealed = a_10_mb_send();
    let (answer, took) = in_time(base, move |api| api.send_create(&sealed));
    assert_eq!(answer.unwrap()["id"], "snd_1");
    assert!(got.lock().unwrap()[0] > 13_000_000);
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
}

#[test]
fn a_send_nobody_reads_ends() {
    let (base, _) = serve(Pace::StopsReading, Vec::new());
    let sealed = a_10_mb_send();
    let (answer, _) = in_time(base, move |api| api.send_create(&sealed));
    assert!(matches!(answer.unwrap_err(), ApiError::Network(_)));
}

#[test]
fn an_emergency_vault_passes_on_a_slow_link_and_one_that_stops_ends() {
    let vault: Vec<u8> = (0..3_000_000).map(|i| (i / 7) as u8).collect();
    let (base, _) = serve(Pace::Slow, vault.clone());
    let (got, took) = in_time(base, |api| api.emergency_vault("rec_1"));
    assert!(got.unwrap() == vault);
    assert!(took > SHORT.answer, "{took:?}: not a slow link");
    let (base, _) = serve(Pace::Stalls, vault);
    let (got, took) = in_time(base, |api| api.emergency_vault("rec_1"));
    assert!(matches!(got.unwrap_err(), ApiError::Network(_)));
    assert!(took >= SHORT.no_data);
}

#[test]
fn a_small_request_keeps_its_short_limit() {
    let (base, _) = serve(Pace::Slow, vec![b' '; 2_000]);
    let (answer, took) = in_time(base, |api| api.send_list());
    assert!(matches!(answer.unwrap_err(), ApiError::Network(_)));
    assert!(took < SHORT.no_data, "{took:?}");
}
