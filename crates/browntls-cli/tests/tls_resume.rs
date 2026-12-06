//! Session resumption, 0-RTT data and pre-shared keys in `connect` and
//! `serve`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use common::tls::{Server, json_str, pki};
use common::{TempDir, fails, ok, run_in, text};

/// Writes 32-byte keys in hexadecimal: `psk.hex`, `other.hex` and
/// `psk12.hex`, and a short `short.hex`.
fn keys(dir: &Path) {
    for (name, byte) in [
        ("psk.hex", 0x11u8),
        ("other.hex", 0x22),
        ("psk12.hex", 0x33),
    ] {
        let hex: String = (0..32u8).map(|i| format!("{:02x}", i ^ byte)).collect();
        std::fs::write(dir.join(name), format!("{hex}\n")).unwrap();
    }
    std::fs::write(dir.join("short.hex"), "00112233445566778899aabbccddee").unwrap();
    std::fs::write(dir.join("bad.hex"), "zz112233445566778899aabbccddeeff").unwrap();
}

#[test]
fn resumes_tls13_and_tls12_sessions() {
    let tmp = TempDir::new("tls-resume");
    let dir = tmp.dir();
    pki(dir);
    for version in ["1.3", "1.2"] {
        let server = Server::spawn(
            dir,
            &format!("--cert server.pem --key server.key --tls-version {version}"),
        );
        let line = format!(
            "connect {} --server-name localhost --roots root.pem --tls-version {version} \
             --resume --handshake-only --format json",
            server.addr
        );
        let report = text(ok(dir, &line));
        assert_eq!(json_str(&report, "first_handshake"), "Full", "{report}");
        assert_eq!(json_str(&report, "handshake"), "Resumed", "{report}");
        let log = server.stop();
        assert!(log.contains("handshake Full"), "{log}");
        assert!(log.contains("handshake Resumed"), "{log}");
    }
}

#[test]
fn early_data_is_accepted_and_echoed() {
    let tmp = TempDir::new("tls-early");
    let dir = tmp.dir();
    pki(dir);
    std::fs::write(dir.join("early.txt"), b"sent in 0-RTT\n").unwrap();
    let server = Server::spawn(
        dir,
        "--cert server.pem --key server.key --max-early-data 16384",
    );
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --resume --early-data early.txt",
        server.addr
    );
    let out = run_in(dir, &line, b"and after\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"sent in 0-RTT\nand after\n");
    assert!(
        stderr.contains("Early data: accepted (14 bytes)"),
        "{stderr}"
    );
    assert!(stderr.contains("Handshake: Resumed"), "{stderr}");
    let log = server.stop();
    assert!(log.contains("early data 14 bytes"), "{log}");
}

#[test]
fn early_data_the_session_does_not_allow_is_sent_after_the_handshake() {
    let tmp = TempDir::new("tls-early-none");
    let dir = tmp.dir();
    pki(dir);
    std::fs::write(dir.join("early.txt"), b"not 0-RTT").unwrap();
    // The server accepts no early data, so its tickets allow none.
    let server = Server::spawn(dir, "--cert server.pem --key server.key");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --resume --early-data early.txt",
        server.addr
    );
    let out = run_in(dir, &line, b"");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"not 0-RTT");
    assert!(stderr.contains("Early data: not sent"), "{stderr}");
    let log = server.stop();
    assert!(!log.contains("early data"), "{log}");
}

#[test]
fn tls13_external_psk_without_certificates() {
    let tmp = TempDir::new("tls-psk13");
    let dir = tmp.dir();
    keys(dir);
    let server = Server::spawn(dir, "--once --psk-identity client-1 --psk-key psk.hex");
    let line = format!(
        "connect {} --server-name localhost --psk-identity client-1 --psk-key psk.hex",
        server.addr
    );
    let out = run_in(dir, &line, b"over a PSK");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"over a PSK");
    assert!(stderr.contains("PSK identity: client-1"), "{stderr}");
    assert!(stderr.contains("TLSv1_3"), "{stderr}");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");
    assert!(log.contains("PSK client-1"), "{log}");

    // A wrong key or identity fails the handshake on both sides.
    for (identity, key) in [("client-1", "other.hex"), ("client-2", "psk.hex")] {
        let server = Server::spawn(dir, "--once --psk-identity client-1 --psk-key psk.hex");
        let line = format!(
            "connect {} --server-name localhost --psk-identity {identity} --psk-key {key} \
             --handshake-only",
            server.addr
        );
        let out = run_in(dir, &line, b"");
        assert!(!out.status.success(), "{identity} {key}");
        assert_ne!(server.wait(), Some(0), "{identity} {key}");
    }
}

#[test]
fn tls13_psk_with_sha384_and_a_certificate_server() {
    let tmp = TempDir::new("tls-psk13-cert");
    let dir = tmp.dir();
    pki(dir);
    keys(dir);
    // The server has a certificate too: it serves certificate clients and
    // PSK clients.
    let server = Server::spawn(
        dir,
        "--cert server.pem --key server.key --psk-identity c --psk-key psk.hex \
         --psk-hash sha384",
    );
    let line = format!(
        "connect {} --server-name localhost --psk-identity c --psk-key psk.hex \
         --psk-hash sha384 --handshake-only --format json",
        server.addr
    );
    let report = text(ok(dir, &line));
    assert_eq!(json_str(&report, "psk_identity"), "c", "{report}");
    assert!(report.contains("TLS13_AES_256_GCM_SHA384"), "{report}");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --handshake-only",
        server.addr
    );
    let report = text(ok(dir, &line));
    assert!(!report.contains("PSK identity"), "{report}");
    assert!(report.contains("CN=localhost"), "{report}");
    let _ = server.stop();
}

#[test]
fn tls12_psk_suites() {
    let tmp = TempDir::new("tls-psk12");
    let dir = tmp.dir();
    keys(dir);
    let server = Server::spawn(
        dir,
        "--once --tls-version 1.2 --tls12-psk-identity legacy --tls12-psk-key psk12.hex",
    );
    let line = format!(
        "connect {} --server-name localhost --tls-version 1.2 --tls12-psk-identity legacy \
         --tls12-psk-key psk12.hex",
        server.addr
    );
    let out = run_in(dir, &line, b"TLS 1.2 PSK");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"TLS 1.2 PSK");
    assert!(stderr.contains("TLSv1_2"), "{stderr}");
    assert!(stderr.contains("TLS_ECDHE_PSK_WITH_"), "{stderr}");
    assert!(stderr.contains("PSK identity: legacy"), "{stderr}");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");
}

#[test]
fn resumption_and_psk_option_errors() {
    let tmp = TempDir::new("tls-psk-errors");
    let dir = tmp.dir();
    keys(dir);
    for (line, message) in [
        ("connect localhost:1 --early-data x", "--resume"),
        (
            "connect localhost:1 --tls12-psk-identity a --tls12-psk-key psk12.hex",
            "needs --tls-version with 1.2",
        ),
        (
            "connect localhost:1 --psk-identity a --psk-key short.hex",
            "shorter than 128 bits",
        ),
        (
            "connect localhost:1 --psk-identity a --psk-key bad.hex",
            "not a hexadecimal key",
        ),
        ("connect localhost:1 --psk-identity a", "--psk-key"),
        ("serve --listen 127.0.0.1:0", "--cert"),
        (
            "serve --listen 127.0.0.1:0 --tickets 17 --psk-identity a --psk-key psk.hex",
            "--tickets",
        ),
    ] {
        let err = fails(dir, line, 2);
        assert!(err.contains(message), "{line}: {err}");
    }
}

#[test]
fn a_psk_does_not_silently_replace_client_certificates() {
    let tmp = TempDir::new("tls-psk-client-ca");
    let dir = tmp.dir();
    keys(dir);
    pki(dir);
    let err = fails(
        dir,
        "serve --cert server.pem --key server.key --client-ca root.pem \
         --psk-identity c --psk-key psk.hex",
        2,
    );
    assert!(err.contains("--client-ca"), "{err}");
}
