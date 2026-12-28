//! `browntls connect` against `browntls serve` over loopback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::tls::{Server, ok_to, pki};
use common::{TempDir, ok, run_in, text};

#[test]
fn echo_over_tls13_by_default() {
    let tmp = TempDir::new("tls-echo");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem",
        server.addr
    );
    let out = run_in(dir, &line, b"hello over TLS\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"hello over TLS\n");
    assert!(stderr.contains("TLSv1_3"), "{stderr}");
    assert!(stderr.contains("X25519MLKEM768"), "{stderr}");
    assert!(stderr.contains("CN=localhost"), "{stderr}");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");
    assert!(log.contains("TLSv1_3"), "{log}");
    assert!(log.contains("client certificate false"), "{log}");
}

#[test]
fn group_selects_the_pure_ml_kem_groups() {
    let tmp = TempDir::new("tls-groups");
    let dir = tmp.dir();
    pki(dir);
    for group in ["MLKEM512", "MLKEM768", "MLKEM1024"] {
        // The client offers X25519 first: the server, with the pure group
        // alone, asks for it in a HelloRetryRequest.
        let server = Server::start(dir, &format!("--group {}", group.to_lowercase()));
        let line = format!(
            "connect {} --server-name localhost --roots root.pem --group X25519,{group} \
             --handshake-only --format json",
            server.addr
        );
        let report = text(ok(dir, &line));
        assert!(
            report.contains(&format!("\"key_exchange\":\"{group}\"")),
            "{report}"
        );
        let (code, log) = server.finish();
        assert_eq!(code, Some(0), "{log}");
    }
    // Opt-in: a server on the defaults refuses a pure ML-KEM client.
    let server = Server::start(dir, "");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --group MLKEM768 \
         --handshake-only",
        server.addr
    );
    let out = run_in(dir, &line, b"");
    assert!(!out.status.success());
    let (code, log) = server.finish();
    assert_ne!(code, Some(0), "{log}");
    assert!(log.contains("NoKxGroupsInCommon"), "{log}");
}

#[test]
fn handshake_report_tls12_alpn_and_saved_chain() {
    let tmp = TempDir::new("tls-report");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--tls-version 1.2 --alpn h2,http/1.1");
    let line = format!(
        "connect {} --server-name 127.0.0.1 --roots root.pem --tls-version 1.2,1.3 \
         --alpn http/1.1 --handshake-only --format json --save-certs peer.pem",
        server.addr
    );
    let report = text(ok(dir, &line));
    assert!(report.contains("\"protocol\":\"TLSv1_2\""), "{report}");
    assert!(report.contains("\"alpn\":\"http/1.1\""), "{report}");
    assert!(report.contains("TLS_ECDHE_"), "{report}");
    let saved = std::fs::read_to_string(dir.join("peer.pem")).unwrap();
    assert_eq!(saved.matches("BEGIN CERTIFICATE").count(), 1);
    assert_eq!(server.wait(), Some(0));
}

#[test]
fn client_authentication_and_http_reply() {
    let tmp = TempDir::new("tls-client-auth");
    let dir = tmp.dir();
    pki(dir);

    // No client certificate: the server refuses the handshake.
    let server = Server::start(dir, "--client-ca root.pem --reply http");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem",
        server.addr
    );
    let out = run_in(dir, &line, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(!out.status.success());
    assert_eq!(server.wait(), Some(2));

    // With one, the HTTP answer reports it.
    let server = Server::start(dir, "--client-ca root.pem --reply http");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --cert client.pem --key client.key -q",
        server.addr
    );
    let out = run_in(dir, &line, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.starts_with("HTTP/1.1 200 OK\r\n"), "{stdout}");
    assert!(stdout.contains("CN=client (issuer: CN=Root)"), "{stdout}");
    assert!(out.stderr.is_empty(), "-q prints no report");
    assert_eq!(server.wait(), Some(0));

    // Optional client authentication accepts a client without one.
    let server = Server::start(dir, "--client-ca root.pem --client-auth-optional");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem -q",
        server.addr
    );
    let out = run_in(dir, &line, b"ping");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"ping");
    assert_eq!(server.wait(), Some(0));
}

#[test]
fn refused_server_certificates_are_negative() {
    let tmp = TempDir::new("tls-refused");
    let dir = tmp.dir();
    pki(dir);
    for (roots, name) in [("other.pem", "localhost"), ("root.pem", "example.com")] {
        let server = Server::start(dir, "");
        let line = format!(
            "connect {} --server-name {name} --roots {roots} --handshake-only",
            server.addr
        );
        let out = run_in(dir, &line, b"");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{roots} {name}: {stderr}");
        assert!(stderr.contains("invalid peer certificate"), "{stderr}");
        let _ = server.wait();
    }
}

#[test]
fn insecure_skips_the_certificate_check_with_a_warning() {
    let tmp = TempDir::new("tls-insecure");
    let dir = tmp.dir();
    pki(dir);
    // No trust anchor and a name the certificate does not hold.
    let server = Server::start(dir, "");
    let line = format!(
        "connect {} --server-name example.com --insecure --handshake-only \
         --save-certs peer.pem",
        server.addr
    );
    let out = run_in(dir, &line, b"");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("warning: --insecure"), "{stderr}");
    assert!(
        stdout.contains("Server certificate: not verified (--insecure)"),
        "{stdout}"
    );
    assert!(stdout.contains("CN=localhost"), "{stdout}");
    let saved = std::fs::read_to_string(dir.join("peer.pem")).unwrap();
    assert_eq!(saved.matches("BEGIN CERTIFICATE").count(), 1);
    assert_eq!(server.wait(), Some(0));

    // Data mode: the warning is printed even with -q.
    let server = Server::start(dir, "");
    let line = format!("connect {} --insecure -q", server.addr);
    let out = run_in(dir, &line, b"ping");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"ping");
    assert!(stderr.contains("warning: --insecure"), "{stderr}");
    assert_eq!(server.wait(), Some(0));
}

/// Starts `connect` to `addr` with standard input held open.
fn client_with_open_input(dir: &Path, addr: &str) -> Child {
    let line = format!("connect {addr} --server-name localhost --roots root.pem -q");
    Command::new(env!("CARGO_BIN_EXE_browntls"))
        .args(line.split_whitespace())
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Waits up to 20 s for `client` and returns its exit status and standard
/// error.
fn client_result(mut client: Child) -> (Option<i32>, String) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while client.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the client did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = client.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn idle_echo_connections_are_closed() {
    let tmp = TempDir::new("tls-idle-echo");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--idle-timeout 1");
    let started = Instant::now();
    let client = client_with_open_input(dir, &server.addr);
    let (code, log) = server.finish();
    assert_eq!(code, Some(2), "{log}");
    assert!(log.contains("connection idle for too long"), "{log}");
    assert!(started.elapsed() < Duration::from_secs(15));
    // The server gave up without close_notify, which the client reports
    // as possible truncation.
    let (code, stderr) = client_result(client);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("without close_notify"), "{stderr}");
}

#[test]
fn a_trickled_http_request_head_does_not_extend_the_deadline() {
    let tmp = TempDir::new("tls-idle-http");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--reply http --idle-timeout 1");
    let mut client = client_with_open_input(dir, &server.addr);
    let mut input = client.stdin.take().unwrap();
    // A byte every 100 ms keeps each read well inside the idle timeout;
    // the head as a whole still runs out of time.
    let started = Instant::now();
    let trickle = std::thread::spawn(move || {
        for byte in b"GET / HTTP/1.1\r\nX-Slow: "
            .iter()
            .chain([b'a'; 400].iter())
        {
            if input.write_all(&[*byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let (code, log) = server.finish();
    let elapsed = started.elapsed();
    assert_eq!(code, Some(2), "{log}");
    assert!(
        log.contains("no complete HTTP request head in time"),
        "{log}"
    );
    assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
    let (code, stderr) = client_result(client);
    assert_eq!(code, Some(2), "{stderr}");
    trickle.join().unwrap();
}

#[test]
fn http_request_head_has_an_exact_16_kib_limit() {
    let tmp = TempDir::new("tls-http-head-limit");
    let dir = tmp.dir();
    pki(dir);
    for (length, accepted) in [
        (16_383, true),
        (16_384, true),
        (16_385, false),
        (17_408, false),
    ] {
        let server = Server::start(dir, "--reply http");
        let line = format!(
            "connect {} --server-name localhost --roots root.pem -q",
            server.addr
        );
        let mut request = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Padding: ".to_vec();
        request.resize(length - 4, b'a');
        request.extend_from_slice(b"\r\n\r\n");
        let out = run_in(dir, &line, &request);
        let (code, log) = server.finish();
        assert_eq!(
            out.stdout.starts_with(b"HTTP/1.1 200 OK\r\n"),
            accepted,
            "{length}"
        );
        assert_eq!(code, Some(if accepted { 0 } else { 2 }), "{length}: {log}");
        if accepted {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        } else {
            assert!(log.contains("HTTP request head too long"), "{log}");
        }
    }
}

#[test]
fn option_errors() {
    let tmp = TempDir::new("tls-options");
    let dir = tmp.dir();
    pki(dir);
    for (line, message) in [
        (
            "serve --cert server.pem --key server.key --reply stdio",
            "--reply stdio needs --once",
        ),
        ("connect localhost:0 --roots root.pem", "is not HOST[:PORT]"),
        (
            "connect localhost --roots root.pem --alpn ,",
            "must be 1 to 255 bytes",
        ),
        (
            "connect localhost --roots root.pem --insecure",
            "cannot be used with",
        ),
        (
            "serve --cert server.pem --key server.key --idle-timeout 0",
            "--idle-timeout",
        ),
        (
            "connect localhost --roots root.pem --group MLKEM2048",
            "unknown key exchange group",
        ),
        (
            "connect localhost --roots root.pem --group MLKEM768 --compat-groups",
            "cannot be used with",
        ),
    ] {
        let out = run_in(dir, line, b"");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{line}: {stderr}");
        assert!(stderr.contains(message), "{line}: {stderr}");
    }
}

#[test]
fn stdio_relay_closes_cleanly_from_either_side() {
    let tmp = TempDir::new("tls-stdio");
    let dir = tmp.dir();
    pki(dir);

    // The server's input ends first; the client's stays open. The client
    // answers the server's close_notify and exits without waiting for its
    // own input to end.
    let server = Server::start_with_stdin(dir, "--reply stdio", b"from server\n");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem -q",
        server.addr
    );
    let mut client = Command::new(env!("CARGO_BIN_EXE_browntls"))
        .args(line.split_whitespace())
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let held_open = client.stdin.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while client.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the client did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(held_open);
    let out = client.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"from server\n");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");

    // The client's input ends first: the server receives it all and ends
    // on the client's close_notify. The server's input stays open, or its
    // close_notify could reach the client before the client reads its
    // input, and the client would end without sending it.
    let server = Server::start_holding_stdin(dir, "--reply stdio");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem -q",
        server.addr
    );
    let out = run_in(dir, &line, b"from client\n");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (code, stdout, log) = server.finish_with_output();
    assert_eq!(code, Some(0), "{log}");
    assert_eq!(stdout, b"from client\n");
}

#[test]
fn refused_client_certificates_are_negative_on_the_server() {
    let tmp = TempDir::new("tls-refused-client");
    let dir = tmp.dir();
    pki(dir);
    ok(
        dir,
        "csr create -k client.key -s CN=stranger -o stranger.csr",
    );
    ok_to(
        dir,
        "stranger.pem",
        "cert issue --csr stranger.csr --ca-cert other.pem --ca-key other.key --ext-key-usage client",
    );
    let server = Server::start(dir, "--client-ca root.pem");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --cert stranger.pem --key client.key",
        server.addr
    );
    let out = run_in(dir, &line, b"x");
    assert!(!out.status.success());
    let (code, log) = server.finish();
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("invalid peer certificate"), "{log}");
}

#[test]
fn tls12_offers_aead_suites_unless_all_suites() {
    let tmp = TempDir::new("tls-suites");
    let dir = tmp.dir();
    pki(dir);
    // A client with --all-suites still gets an AEAD suite from a TLS 1.2
    // server; OpenSSL, offering only a CBC suite, gets one only from a
    // server with --all-suites.
    let server = Server::start(dir, "--tls-version 1.2");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --tls-version 1.2 --all-suites \
         --handshake-only",
        server.addr
    );
    let report = text(ok(dir, &line));
    assert!(
        report.contains("_GCM_") || report.contains("CHACHA20"),
        "{report}"
    );
    assert_eq!(server.wait(), Some(0));
    let Ok(probe) = Command::new("openssl").arg("version").output() else {
        return;
    };
    if !probe.status.success() {
        return;
    }
    for (extra, accepted) in [("", false), ("--all-suites", true)] {
        let server = Server::start(dir, &format!("--tls-version 1.2 {extra}"));
        let out = Command::new("openssl")
            .args(["s_client", "-connect", &server.addr, "-tls1_2"])
            .args(["-cipher", "ECDHE-ECDSA-AES128-SHA", "-CAfile", "root.pem"])
            .current_dir(dir)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let (code, log) = server.finish();
        assert_eq!(code == Some(0), accepted, "{extra}: {log}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).contains("ECDHE-ECDSA-AES128-SHA"),
            accepted,
            "{extra}"
        );
    }
}
