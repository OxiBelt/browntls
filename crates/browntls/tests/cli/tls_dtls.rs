//! `connect --dtls` and `serve --dtls`: DTLS 1.3 and 1.2 over UDP, with
//! the TLS options that carry over.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::tls::{Server, pki};
use common::{TempDir, fails, ok, run_in, text};

fn connect(addr: &str, extra: &str) -> String {
    format!("connect {addr} --dtls --server-name localhost {extra}")
}

#[test]
fn datagrams_are_echoed_in_both_versions() {
    let tmp = TempDir::new("dtls-echo");
    let dir = tmp.dir();
    pki(dir);
    for (version, name) in [("1.3", "DTLSv1_3"), ("1.2", "DTLSv1_2")] {
        let server = Server::start(dir, &format!("--dtls --tls-version {version}"));
        let out = run_in(
            dir,
            &connect(
                &server.addr,
                &format!("--roots root.pem --tls-version {version} --dtls-linger 3"),
            ),
            b"one datagram",
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{version}: {stderr}");
        assert_eq!(out.stdout, b"one datagram", "{version}: {stderr}");
        assert!(stderr.contains(&format!("Protocol: {name}")), "{stderr}");
        let (status, log) = server.finish();
        assert_eq!(status, Some(0), "{log}");
        assert!(log.contains(name), "{log}");
    }
}

#[test]
fn dtls13_negotiates_a_pure_ml_kem_group() {
    let tmp = TempDir::new("dtls-mlkem");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--dtls --group MLKEM1024");
    let report = text(ok(
        dir,
        &connect(
            &server.addr,
            "--roots root.pem --group MLKEM1024 --handshake-only",
        ),
    ));
    assert!(report.contains("DTLSv1_3"), "{report}");
    assert!(report.contains("MLKEM1024"), "{report}");
    let (status, log) = server.finish();
    assert_eq!(status, Some(0), "{log}");
}

#[test]
fn exporters_key_update_and_client_certificates() {
    let tmp = TempDir::new("dtls-session");
    let dir = tmp.dir();
    pki(dir);
    let export = "--export-label EXPORTER-browntls-test --export-length 24";
    let server = Server::start(
        dir,
        &format!("--dtls --client-ca root.pem --key-update {export}"),
    );
    let report = text(ok(
        dir,
        &connect(
            &server.addr,
            &format!(
                "--roots root.pem --cert client.pem --key client.key \
                 --key-update --handshake-only {export}"
            ),
        ),
    ));
    assert!(report.contains("KeyUpdate: sent"), "{report}");
    let material = report
        .lines()
        .find_map(|l| l.strip_prefix("Exported keying material: "))
        .unwrap();
    assert_eq!(material.len(), 48);
    let (status, log) = server.finish();
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("client certificate true"), "{log}");
    assert!(log.contains(&format!("export {material}")), "{log}");
    assert!(log.contains("KeyUpdate sent"), "{log}");

    // An untrusted server certificate fails as a negative check. The event
    // server reports nothing for a handshake that did not complete, so
    // `--once` serves the next client that completes one.
    let server = Server::start(dir, "--dtls");
    let out = run_in(
        dir,
        &connect(&server.addr, "--roots other.pem --handshake-only"),
        b"",
    );
    assert_eq!(out.status.code(), Some(1));
    ok(
        dir,
        &connect(&server.addr, "--roots root.pem --handshake-only"),
    );
    assert_eq!(server.wait_at_most(Duration::from_secs(20)), Some(0));
}

#[test]
fn raw_keys_and_pre_shared_keys() {
    let tmp = TempDir::new("dtls-keys");
    let dir = tmp.dir();
    pki(dir);
    ok(dir, "key public server.key -o server.pub");
    let server = Server::spawn(dir, "--once --dtls --raw-key server.key");
    let report = text(ok(
        dir,
        &connect(
            &server.addr,
            "--server-public-key server.pub --handshake-only",
        ),
    ));
    assert!(report.contains("Peer raw public key"), "{report}");
    assert_eq!(server.wait(), Some(0));

    std::fs::write(dir.join("psk.hex"), "00112233445566778899aabbccddeeff\n").unwrap();
    let psk = "--psk-identity dtls-client --psk-key psk.hex";
    let server = Server::spawn(dir, &format!("--once --dtls {psk}"));
    let report = text(ok(
        dir,
        &connect(&server.addr, &format!("{psk} --handshake-only")),
    ));
    assert!(report.contains("PSK identity: dtls-client"), "{report}");
    assert_eq!(server.wait(), Some(0));
}

#[test]
fn encrypted_client_hello() {
    let tmp = TempDir::new("dtls-ech");
    let dir = tmp.dir();
    pki(dir);
    ok(
        dir,
        "ech generate --public-name localhost -o key.ech --public-out config.ech",
    );
    let server = Server::start(dir, "--dtls --ech-key key.ech");
    let report = text(ok(
        dir,
        &connect(
            &server.addr,
            "--roots root.pem --ech-config config.ech --handshake-only",
        ),
    ));
    assert!(report.contains("ECH: accepted"), "{report}");
    let (status, log) = server.finish();
    assert_eq!(status, Some(0), "{log}");
    assert!(log.contains("ECH accepted"), "{log}");
}

#[test]
fn server_standard_input_reaches_the_client() {
    let tmp = TempDir::new("dtls-stdio");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start_with_stdin(dir, "--dtls --reply stdio", b"from the server");
    let out = run_in(
        dir,
        &connect(&server.addr, "--roots root.pem -q --dtls-linger 10"),
        b"",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(out.stdout, b"from the server");
    let _ = server.wait();
}

#[test]
fn options_without_dtls_support_are_refused() {
    let tmp = TempDir::new("dtls-options");
    let dir = tmp.dir();
    pki(dir);
    for (line, option) in [
        ("connect localhost:1 --dtls --resume", "--resume"),
        ("connect localhost:1 --dtls --ocsp-fetch", "--ocsp-fetch"),
        (
            "serve --dtls --cert server.pem --key server.key --max-early-data 10",
            "--max-early-data",
        ),
    ] {
        let err = fails(dir, line, 2);
        assert!(err.contains(option), "{line}: {err}");
    }
    let err = fails(
        dir,
        "serve --dtls --cert server.pem --key server.key --reply http --listen 127.0.0.1:0",
        2,
    );
    assert!(err.contains("--reply http"), "{err}");
}
