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
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};

fn short_der(tag: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    let mut der = vec![tag, value.len() as u8];
    der.extend_from_slice(value);
    der
}

#[test]
fn fetch_errors_escape_certificate_responder_url() {
    let tmp = TempDir::new("ocsp-fetch-diagnostic");
    let dir = tmp.dir();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
    std::fs::write(dir.join("issuer.pem"), ca_cert.pem()).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let url = b"http://ocsp.invalid/\x1b[2J\x1b[HFORGED STATUS: GOOD";
    let mut access = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    access.extend(short_der(0x86, url));
    let aia = short_der(0x30, &short_der(0x30, &access));
    let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia,
        ));
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    std::fs::write(dir.join("leaf.pem"), leaf.pem()).unwrap();

    let output = run_in(
        dir,
        "ocsp fetch --cert leaf.pem --issuer issuer.pem --save fetched.der",
        b"",
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.contains(&0x1b));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("\\u{1b}[2J\\u{1b}[HFORGED STATUS: GOOD"));
    assert!(error.contains("is not an http:// URL"));
    assert!(!dir.join("fetched.der").exists());

    let error = fails(
        dir,
        "ocsp fetch --cert leaf.pem --issuer issuer.pem --url http://x/\u{202e}spoof",
        2,
    );
    assert!(error.contains("\\u{202e}spoof"));
    assert!(!error.contains('\u{202e}'));
}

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
    // SHA-256 by default (RFC 9919 §3.1.1), SHA-1 on request.
    for (option, digest) in [("", "-sha256"), ("--id-hash sha1", "-sha1")] {
        ok(
            dir,
            &format!(
                "ocsp request --cert server.pem --issuer root.pem {option} -o req.der --force"
            ),
        );
        let status = Command::new("openssl")
            .args([
                "ocsp",
                digest,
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
            "the same {digest} request as OpenSSL"
        );
    }
    for (file, expected) in [("good.der", "good"), ("revoked.der", "revoked")] {
        let out = Command::new("openssl")
            .args([
                "ocsp",
                "-sha256",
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
    // A short URL: the request goes by GET (RFC 9919 §6), with a SHA-256
    // CertID, and without no-cache fields.
    let first = requests.lock().unwrap()[0].clone();
    assert!(first.head.starts_with("get /ocsp/"), "{}", first.head);
    assert!(!first.head.contains("no-cache"), "{}", first.head);
    assert_eq!(first.der, std::fs::read(dir.join("req.der")).unwrap());
    assert!(report.contains("(GET)"), "{report}");
    *answer.lock().unwrap() = std::fs::read(dir.join("revoked.der")).unwrap();
    let err = fails(dir, "ocsp fetch --cert server.pem --issuer root.pem", 1);
    assert!(err.contains("revoked"), "{err}");
    let err = fails(dir, "ocsp fetch --cert staple.pem --issuer root.pem", 2);
    assert!(err.contains("no http:// OCSP responder"), "{err}");
}

#[test]
fn fetch_caches_and_checks_before_asking() {
    let tmp = TempDir::new("ocsp-fetch-cache");
    let dir = tmp.dir();
    let answer = Arc::new(Mutex::new(Vec::new()));
    let (url, requests) = {
        let answer = Arc::clone(&answer);
        responder(move || answer.lock().unwrap().clone())
    };
    pki(dir, &url);
    *answer.lock().unwrap() = std::fs::read(dir.join("good.der")).unwrap();
    // RFC 9919 §7.1: the verified response is kept and answers until its
    // nextUpdate without a new request.
    let line = "ocsp fetch --cert server.pem --issuer root.pem --cache cache";
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::create_dir(dir.join("cache")).unwrap();
        std::fs::set_permissions(dir.join("cache"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    let report = text(ok(dir, line));
    assert!(report.contains("(GET)"), "{report}");
    assert_eq!(requests.lock().unwrap().len(), 1);
    let report = text(ok(dir, line));
    assert!(report.contains("Source: cache"), "{report}");
    assert!(report.contains("Status: good"), "{report}");
    assert_eq!(requests.lock().unwrap().len(), 1);
    // A cached file that no longer verifies is replaced by a fresh answer.
    let cached = std::fs::read_dir(dir.join("cache"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(&cached, b"garbage").unwrap();
    let report = text(ok(dir, line));
    assert!(report.contains("(GET)"), "{report}");
    assert_eq!(requests.lock().unwrap().len(), 2);
    assert_eq!(
        std::fs::read(&cached).unwrap(),
        std::fs::read(dir.join("good.der")).unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"unchanged").unwrap();
        std::fs::remove_file(&cached).unwrap();
        symlink(&victim, &cached).unwrap();
        let report = text(ok(dir, line));
        assert!(report.contains("(GET)"), "{report}");
        assert_eq!(requests.lock().unwrap().len(), 3);
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
        assert!(!cached.is_symlink());
        assert_eq!(
            std::fs::read(&cached).unwrap(),
            std::fs::read(dir.join("good.der")).unwrap()
        );
    }

    // RFC 9919 §4.2: no request for a certificate whose signature does not
    // verify with the issuer's key (another root under the same name)...
    ok(dir, "key generate -a ed25519 -o other.key");
    ok_to(
        dir,
        "other.pem",
        "cert self-signed -k other.key -s CN=Root --ca",
    );
    let err = fails(dir, "ocsp fetch --cert server.pem --issuer other.pem", 2);
    assert!(err.contains("does not verify"), "{err}");
    // ...or for an expired certificate (RFC 9919 Appendix B.2, 2024-2025).
    let rfc = rfc9919_data();
    let err = fails(
        dir,
        &format!("ocsp fetch --cert {rfc}/ee.der --issuer {rfc}/ca.der --url {url}"),
        2,
    );
    assert!(err.contains("expired"), "{err}");
    assert_eq!(requests.lock().unwrap().len(), 2 + usize::from(cfg!(unix)));
}

#[cfg(unix)]
#[test]
fn fetch_refuses_an_attacker_writable_cache_before_http() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new("ocsp-shared-cache");
    let dir = tmp.dir();
    let (url, requests) = responder(Vec::new);
    pki(dir, &url);
    let cache = dir.join("shared");
    std::fs::create_dir(&cache).unwrap();
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o777)).unwrap();
    let error = fails(
        dir,
        "ocsp fetch --cert server.pem --issuer root.pem --cache shared",
        2,
    );
    assert!(error.contains("shared"), "{error}");
    assert!(requests.lock().unwrap().is_empty());
}

/// RFC 9919 §7.2: a stale answer to a GET (as from a cache on the way) is
/// asked once more with `no-cache`, and the fresh answer is used.
#[test]
fn fetch_retries_a_stale_answer_past_caches() {
    let tmp = TempDir::new("ocsp-fetch-stale");
    let dir = tmp.dir();
    let answers = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (url, requests) = {
        let answers = Arc::clone(&answers);
        responder(move || {
            let mut answers = answers.lock().unwrap();
            if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers[0].clone()
            }
        })
    };
    pki(dir, &url);
    // A response whose validity (a day from 2000-01-01) has passed.
    ok(
        dir,
        "ocsp respond --cert server.pem --ca-cert root.pem --ca-key root.key \
         --days 1 --this-update 2000-01-01T00:00:00Z -o stale.der",
    );
    let stale = std::fs::read(dir.join("stale.der")).unwrap();
    let good = std::fs::read(dir.join("good.der")).unwrap();
    *answers.lock().unwrap() = vec![stale.clone(), good];
    let report = text(ok(dir, "ocsp fetch --cert server.pem --issuer root.pem"));
    assert!(report.contains("Status: good"), "{report}");
    let seen = requests.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].head.contains("no-cache"), "{}", seen[0].head);
    assert!(
        seen[1].head.contains("cache-control: no-cache"),
        "{}",
        seen[1].head
    );
    assert!(seen[1].head.starts_with("get "), "{}", seen[1].head);

    // Stale again past the caches: one retry only, and a negative result.
    *answers.lock().unwrap() = vec![stale];
    fails(dir, "ocsp fetch --cert server.pem --issuer root.pem", 1);
    assert_eq!(requests.lock().unwrap().len(), 4);
}

/// The directory of the RFC 9919 Appendix B examples.
fn rfc9919_data() -> String {
    format!(
        "{}/../browntls-pki/tests/data/rfc9919",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// RFC 9919 Appendix B: the request for the example certificate, and the
/// example response, verified with the native provider (P-521 and P-384).
#[test]
fn rfc9919_examples() {
    let tmp = TempDir::new("ocsp-rfc9919");
    let dir = tmp.dir();
    let rfc = rfc9919_data();
    let subject = format!("--cert {rfc}/ee.der --issuer {rfc}/ca.der");
    ok(dir, &format!("ocsp request {subject} -o req.der"));
    assert_eq!(
        std::fs::read(dir.join("req.der")).unwrap(),
        std::fs::read(format!("{rfc}/request.der")).unwrap()
    );
    for policy in ["", "--fetched"] {
        let report = text(ok(
            dir,
            &format!("ocsp check {rfc}/response.der {subject} --at 2024-04-05T00:00:00Z {policy}"),
        ));
        assert!(report.contains("Status: good"), "{report}");
        assert!(report.contains("Signer: a delegated responder"), "{report}");
        assert!(report.contains("Certificate ID hash: Sha256"), "{report}");
    }
    // After nextUpdate (2024-04-10T12:37:47Z) plus the clock skew.
    let err = fails(
        dir,
        &format!("ocsp check {rfc}/response.der {subject} --at 2024-04-10T12:45:00Z"),
        1,
    );
    assert!(err.contains("Expired"), "{err}");
}

/// An HTTP responder on loopback answering each request with what
/// `answer` returns then; returns its URL and the requests it got.
fn responder(answer: impl Fn() -> Vec<u8> + Send + 'static) -> (String, Requests) {
    let (url, requests, rx) = responder_inner();
    std::thread::spawn(move || {
        for reply in rx {
            let _ = reply.send(answer());
        }
    });
    (url, requests)
}

type Reply = std::sync::mpsc::Sender<Vec<u8>>;
type Requests = Arc<Mutex<Vec<Request>>>;

/// A request the responder got.
#[derive(Clone, Debug)]
struct Request {
    /// The request line and header fields, lowercase.
    head: String,
    /// The DER `OCSPRequest`, from the body of a POST or the path of a GET.
    der: Vec<u8>,
}

/// Decodes the request in the path of a GET request line (`GET
/// /ocsp/<url-encoded base64> HTTP/1.0`).
fn der_from_path(head: &str) -> Vec<u8> {
    let path = head.split(' ').nth(1).unwrap();
    let encoded = path.strip_prefix("/ocsp/").unwrap();
    let text = encoded
        .replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=");
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes().filter(|&c| c != b'=') {
        let v = BASE64.iter().position(|&b| b == c).unwrap() as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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
                let original = String::from_utf8_lossy(&data[..end]).into_owned();
                let head = original.to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if data.len() >= end + 4 + len {
                    let der = if head.starts_with("get ") {
                        der_from_path(&original)
                    } else {
                        data[end + 4..end + 4 + len].to_vec()
                    };
                    break Some(Request { head, der });
                }
            };
            if let Some(request) = body {
                seen.lock().unwrap().push(request);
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
