//! `browntls ocsp`, OCSP stapling in `serve` and the revocation check of
//! `connect`, against `openssl ocsp` where installed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::tls::{Server, ok_to};
use common::{TempDir, fails, ok, run_in, text};

/// A root, a server certificate whose responder is `url`, the same with
/// Must-Staple, and good, revoked and unknown responses for the first.
fn pki(dir: &Path, url: &str) {
    ok(dir, "key generate -a ed25519 -o root.key");
    ok(dir, "key generate -o server.key");
    ok_to(
        dir,
        "root.pem",
        "cert self-signed -k root.key -s CN=Root --ca",
    );
    ok(
        dir,
        "csr create -k server.key -s CN=localhost --san localhost,127.0.0.1 -o server.csr",
    );
    ok_to(
        dir,
        "server.pem",
        &format!(
            "cert issue --csr server.csr --ca-cert root.pem --ca-key root.key --ocsp-url {url}"
        ),
    );
    ok_to(
        dir,
        "staple.pem",
        "cert issue --csr server.csr --ca-cert root.pem --ca-key root.key --must-staple",
    );
    for status in ["good", "revoked", "unknown"] {
        ok(
            dir,
            &format!(
                "ocsp respond --cert server.pem --ca-cert root.pem --ca-key root.key \
                 --status {status} -o {status}.der"
            ),
        );
    }
    ok(
        dir,
        "ocsp respond --cert staple.pem --ca-cert root.pem --ca-key root.key -o staple-good.der",
    );
}

/// Whether an `openssl` binary runs.
fn have_openssl() -> bool {
    Command::new("openssl").arg("version").output().is_ok()
}

#[test]
fn responses_verify_with_their_status() {
    let tmp = TempDir::new("ocsp-check");
    let dir = tmp.dir();
    pki(dir, "http://127.0.0.1:9/");
    let check = "ocsp check --cert server.pem --issuer root.pem";
    let report = text(ok(dir, &format!("{check} good.der --format json")));
    assert!(report.contains("\"status\":\"good\""), "{report}");
    assert!(report.contains("\"signer\":\"the issuer\""), "{report}");
    let err = fails(dir, &format!("{check} revoked.der"), 1);
    assert!(err.contains("revoked"), "{err}");
    let err = fails(dir, &format!("{check} unknown.der"), 1);
    assert!(err.contains("does not know"), "{err}");
    // Not about this certificate, and after the response's lifetime.
    let err = fails(
        dir,
        "ocsp check --cert staple.pem --issuer root.pem good.der",
        1,
    );
    assert!(err.contains("not usable"), "{err}");
    let err = fails(
        dir,
        &format!("{check} good.der --fetched --at 2099-01-01T00:00:00Z"),
        1,
    );
    assert!(err.contains("not usable"), "{err}");
    // A changed signature byte.
    let mut tampered = std::fs::read(dir.join("good.der")).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    std::fs::write(dir.join("tampered.der"), tampered).unwrap();
    let err = fails(dir, &format!("{check} tampered.der"), 1);
    assert!(err.contains("not usable"), "{err}");
    // The certificate shows its responder and Must-Staple.
    let report = text(ok(dir, "cert inspect server.pem"));
    assert!(report.contains("http://127.0.0.1:9/"), "{report}");
    let report = text(ok(dir, "cert inspect staple.pem"));
    assert!(report.contains("Must-Staple: yes"), "{report}");
    let err = fails(
        dir,
        "cert self-signed -k root.key -s CN=x --ocsp-url https://x/",
        2,
    );
    assert!(err.contains("http://"), "{err}");
}

#[test]
fn openssl_reads_requests_and_responses() {
    if !have_openssl() {
        eprintln!("skipped: no openssl");
        return;
    }
    let tmp = TempDir::new("ocsp-openssl");
    let dir = tmp.dir();
    pki(dir, "http://127.0.0.1:9/");
    ok(
        dir,
        "ocsp request --cert server.pem --issuer root.pem -o req.der",
    );
    let status = Command::new("openssl")
        .args([
            "ocsp",
            "-issuer",
            "root.pem",
            "-cert",
            "server.pem",
            "-no_nonce",
            "-reqout",
            "openssl-req.der",
        ])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    assert_eq!(
        std::fs::read(dir.join("req.der")).unwrap(),
        std::fs::read(dir.join("openssl-req.der")).unwrap(),
        "the same SHA-1 request as OpenSSL"
    );
    for (file, expected) in [("good.der", "good"), ("revoked.der", "revoked")] {
        let out = Command::new("openssl")
            .args([
                "ocsp",
                "-respin",
                file,
                "-issuer",
                "root.pem",
                "-cert",
                "server.pem",
                "-CAfile",
                "root.pem",
            ])
            .current_dir(dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Response verify OK"), "{stderr}");
        assert!(
            stdout.contains(&format!("server.pem: {expected}")),
            "{stdout}"
        );
    }
}

#[test]
fn fetch_asks_the_certificates_responder() {
    let tmp = TempDir::new("ocsp-fetch");
    let dir = tmp.dir();
    // The certificate names the responder, so the responder starts first
    // and is given its answer once the response is signed.
    let answer = Arc::new(Mutex::new(Vec::new()));
    let (url, requests) = {
        let answer = Arc::clone(&answer);
        responder(move || answer.lock().unwrap().clone())
    };
    pki(dir, &url);
    *answer.lock().unwrap() = std::fs::read(dir.join("good.der")).unwrap();
    let report = text(ok(
        dir,
        "ocsp fetch --cert server.pem --issuer root.pem --save fetched.der --format json",
    ));
    assert!(report.contains("\"status\":\"good\""), "{report}");
    assert!(report.contains(&url), "{report}");
    assert_eq!(
        std::fs::read(dir.join("fetched.der")).unwrap(),
        std::fs::read(dir.join("good.der")).unwrap()
    );
    ok(
        dir,
        "ocsp request --cert server.pem --issuer root.pem -o req.der",
    );
    assert_eq!(
        requests.lock().unwrap()[0],
        std::fs::read(dir.join("req.der")).unwrap()
    );
    *answer.lock().unwrap() = std::fs::read(dir.join("revoked.der")).unwrap();
    let err = fails(dir, "ocsp fetch --cert server.pem --issuer root.pem", 1);
    assert!(err.contains("revoked"), "{err}");
    let err = fails(dir, "ocsp fetch --cert staple.pem --issuer root.pem", 2);
    assert!(err.contains("no http:// OCSP responder"), "{err}");
}

/// An HTTP responder on loopback answering each request with what
/// `answer` returns then; returns its URL and the request bodies it got.
fn responder(answer: impl Fn() -> Vec<u8> + Send + 'static) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (url, requests, rx) = responder_inner();
    std::thread::spawn(move || {
        for reply in rx {
            let _ = reply.send(answer());
        }
    });
    (url, requests)
}

type Reply = std::sync::mpsc::Sender<Vec<u8>>;
type Requests = Arc<Mutex<Vec<Vec<u8>>>>;

/// A responder that asks a channel for each answer.
fn responder_inner() -> (String, Requests, std::sync::mpsc::Receiver<Reply>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let (tx, rx) = std::sync::mpsc::channel::<Reply>();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            let body = loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                data.extend_from_slice(&buf[..n]);
                let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if data.len() >= end + 4 + len {
                    break Some(data[end + 4..end + 4 + len].to_vec());
                }
            };
            if let Some(body) = body {
                seen.lock().unwrap().push(body);
            }
            let (reply_tx, reply_rx) = std::sync::mpsc::channel();
            if tx.send(reply_tx).is_err() {
                return;
            }
            let answer = reply_rx.recv().unwrap_or_default();
            let head = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\n\
                 Content-Length: {}\r\n\r\n",
                answer.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(&answer);
        }
    });
    (url, requests, rx)
}

#[test]
fn stapled_responses_and_the_revocation_check() {
    let tmp = TempDir::new("ocsp-tls");
    let dir = tmp.dir();
    pki(dir, "http://127.0.0.1:9/");
    let connect = |addr: &str, extra: &str| {
        format!("connect {addr} --server-name localhost --roots root.pem --handshake-only {extra}")
    };
    for version in ["1.3", "1.2"] {
        let server = Server::start(
            dir,
            &format!("--tls-version {version} --ocsp-response good.der"),
        );
        let report = text(ok(
            dir,
            &connect(
                &server.addr,
                &format!("--tls-version {version} --ocsp require"),
            ),
        ));
        assert!(report.contains("Revocation: good"), "{version}: {report}");
        assert_eq!(server.wait(), Some(0));
    }

    // A stapled "revoked" fails in either mode.
    for mode in ["require", "best-effort"] {
        let server = Server::start(dir, "--ocsp-response revoked.der");
        let out = run_in(dir, &connect(&server.addr, &format!("--ocsp {mode}")), b"");
        assert_eq!(out.status.code(), Some(1), "{mode}");
        let _ = server.wait();
    }

    // No staple: refused when required, indeterminate at best effort.
    let server = Server::start(dir, "");
    let out = run_in(dir, &connect(&server.addr, "--ocsp require"), b"");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let _ = server.wait();
    let server = Server::start(dir, "");
    let report = text(ok(dir, &connect(&server.addr, "--ocsp best-effort")));
    assert!(report.contains("Revocation: indeterminate"), "{report}");
    assert_eq!(server.wait(), Some(0));

    // Must-Staple needs the staple even at best effort.
    let line = "--cert staple.pem --key server.key --once";
    let server = Server::spawn(dir, line);
    let out = run_in(dir, &connect(&server.addr, "--ocsp best-effort"), b"");
    assert_eq!(out.status.code(), Some(1));
    let _ = server.wait();
    let server = Server::spawn(dir, &format!("{line} --ocsp-response staple-good.der"));
    let report = text(ok(dir, &connect(&server.addr, "--ocsp best-effort")));
    assert!(report.contains("Revocation: good"), "{report}");
    assert_eq!(server.wait(), Some(0));

    let err = fails(dir, "connect localhost:1 --insecure --ocsp require", 2);
    assert!(err.contains("--ocsp"), "{err}");
    std::fs::write(dir.join("psk.hex"), "00112233445566778899aabbccddeeff\n").unwrap();
    let err = fails(
        dir,
        "connect localhost:1 --ocsp require --psk-identity c --psk-key psk.hex",
        2,
    );
    assert!(err.contains("--ocsp"), "{err}");
    let err = fails(
        dir,
        "serve --cert server.pem --key server.key --ocsp-response root.pem",
        2,
    );
    assert!(err.contains("not an OCSP response"), "{err}");
}

#[test]
fn connect_fetches_a_response_the_server_did_not_staple() {
    let tmp = TempDir::new("ocsp-tls-fetch");
    let dir = tmp.dir();
    let answer = Arc::new(Mutex::new(Vec::new()));
    let (url, requests) = {
        let answer = Arc::clone(&answer);
        responder(move || answer.lock().unwrap().clone())
    };
    pki(dir, &url);
    *answer.lock().unwrap() = std::fs::read(dir.join("good.der")).unwrap();
    let line = |addr: &str| {
        format!(
            "connect {addr} --server-name localhost --roots root.pem --handshake-only \
             --ocsp require --ocsp-fetch"
        )
    };
    let server = Server::start(dir, "");
    let out = run_in(dir, &line(&server.addr), b"");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("Revocation: good"), "{stdout}");
    assert!(
        stderr.contains("fetching an OCSP response from"),
        "{stderr}"
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(server.wait(), Some(0));

    *answer.lock().unwrap() = std::fs::read(dir.join("revoked.der")).unwrap();
    let server = Server::start(dir, "");
    let out = run_in(dir, &line(&server.addr), b"");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let _ = server.wait();
}
