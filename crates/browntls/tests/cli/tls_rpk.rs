//! `connect` and `serve` with raw public keys (RFC 7250) instead of
//! certificates, on one side or both.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::process::{Command, Stdio};

use common::tls::Server;
use common::{TempDir, fails, ok, run_in, text};

/// Server, client and unrelated keys, with their public halves.
fn keys(dir: &Path) {
    ok(dir, "key generate -o server.key --public-out server.pub");
    ok(
        dir,
        "key generate -a ed25519 -o client.key --public-out client.pub",
    );
    ok(dir, "key generate -o other.key --public-out other.pub");
}

fn connect(addr: &str, extra: &str) -> String {
    format!("connect {addr} --server-name localhost --handshake-only {extra}")
}

#[test]
fn server_raw_public_key() {
    let tmp = TempDir::new("rpk-server");
    let dir = tmp.dir();
    keys(dir);
    let fingerprint = text(ok(dir, "key inspect server.pub"));
    let fingerprint = fingerprint
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("SPKI SHA-256: "))
        .unwrap()
        .to_owned();
    for version in ["1.3", "1.2"] {
        let server = Server::spawn(
            dir,
            &format!("--once --raw-key server.key --tls-version {version}"),
        );
        let report = text(ok(
            dir,
            &connect(
                &server.addr,
                &format!("--tls-version {version} --server-public-key server.pub"),
            ),
        ));
        assert!(
            report.contains(&format!(
                "Peer raw public key: ECDSA P-256 (SPKI SHA-256 {fingerprint})"
            )),
            "{version}: {report}"
        );
        assert_eq!(server.wait(), Some(0));
    }

    // Any of several pinned keys, given as public or private key files;
    // the key saved as a public key.
    let server = Server::spawn(dir, "--once --raw-key server.key");
    ok(
        dir,
        &connect(
            &server.addr,
            "--server-public-key other.pub --server-public-key server.key \
             --save-certs saved.pub",
        ),
    );
    assert_eq!(server.wait(), Some(0));
    assert_eq!(
        std::fs::read(dir.join("saved.pub")).unwrap(),
        std::fs::read(dir.join("server.pub")).unwrap()
    );

    // Another key is refused as a failed check.
    let server = Server::spawn(dir, "--once --raw-key server.key");
    let out = run_in(
        dir,
        &connect(&server.addr, "--server-public-key other.pub"),
        b"",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let _ = server.wait();
}

#[test]
fn certificates_and_raw_keys_do_not_mix() {
    let tmp = TempDir::new("rpk-mismatch");
    let dir = tmp.dir();
    common::tls::pki(dir);
    ok(dir, "key public server.key -o server.pub");
    ok(dir, "key public client.key -o client.pub");
    std::fs::write(dir.join("psk.hex"), "00112233445566778899aabbccddeeff\n").unwrap();

    // A client expecting a certificate and a raw key server.
    let server = Server::spawn(dir, "--once --raw-key server.key");
    let out = run_in(dir, &connect(&server.addr, "--roots root.pem"), b"");
    assert_ne!(out.status.code(), Some(0));
    let _ = server.wait();

    // A client expecting a raw key and a certificate server.
    let server = Server::start(dir, "");
    let out = run_in(
        dir,
        &connect(&server.addr, "--server-public-key server.pub"),
        b"",
    );
    assert_ne!(out.status.code(), Some(0));
    let _ = server.wait();

    for (line, conflict) in [
        (
            "connect localhost:1 --roots root.pem --server-public-key server.pub",
            "--roots",
        ),
        (
            "connect localhost:1 --insecure --server-public-key server.pub",
            "--insecure",
        ),
        (
            "connect localhost:1 --raw-key client.key --cert client.pem --key client.key",
            "--cert",
        ),
        (
            "serve --raw-key server.key --cert server.pem --key server.key",
            "--cert",
        ),
        (
            "serve --raw-key server.key --client-ca root.pem --client-public-key client.pub",
            "--client-ca",
        ),
        // A PSK handshake would skip the pinned keys.
        (
            "connect localhost:1 --server-public-key server.pub \
             --psk-identity c --psk-key psk.hex",
            "--psk-identity",
        ),
        (
            "serve --raw-key server.key --client-public-key client.pub \
             --psk-identity c --psk-key psk.hex",
            "--psk-identity",
        ),
    ] {
        let err = fails(dir, line, 2);
        assert!(err.contains(conflict), "{line}: {err}");
    }
}

#[test]
fn mutual_raw_public_keys() {
    let tmp = TempDir::new("rpk-mutual");
    let dir = tmp.dir();
    keys(dir);
    let serve = "--once --raw-key server.key --client-public-key client.pub";
    for version in ["1.3", "1.2"] {
        let server = Server::spawn(dir, &format!("{serve} --tls-version {version}"));
        ok(
            dir,
            &connect(
                &server.addr,
                &format!(
                    "--tls-version {version} --server-public-key server.pub \
                     --raw-key client.key"
                ),
            ),
        );
        let (status, log) = server.finish();
        assert_eq!(status, Some(0), "{log}");
        assert!(log.contains("client certificate true"), "{log}");
    }

    // A client with another key, or none, is turned away.
    for client in ["--raw-key other.key", ""] {
        let server = Server::spawn(dir, serve);
        let _ = run_in(
            dir,
            &connect(
                &server.addr,
                &format!("--server-public-key server.pub {client}"),
            ),
            b"",
        );
        assert_ne!(server.wait(), Some(0), "{client:?}");
    }
}

/// Whether `openssl s_client` can take a raw public key (OpenSSL 3.2 and
/// later).
fn openssl_has_rpk() -> bool {
    Command::new("openssl")
        .args(["s_client", "-help"])
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stderr).contains("enable_server_rpk"))
}

#[test]
fn openssl_accepts_the_served_raw_key() {
    if !openssl_has_rpk() {
        eprintln!("skipped: no openssl with raw public key support");
        return;
    }
    let tmp = TempDir::new("rpk-openssl");
    let dir = tmp.dir();
    keys(dir);
    for version in ["1.3", "1.2"] {
        let server = Server::spawn(
            dir,
            &format!("--once --compat-groups --raw-key server.key --tls-version {version}"),
        );
        let flag = if version == "1.3" {
            "-tls1_3"
        } else {
            "-tls1_2"
        };
        let out = Command::new("openssl")
            .args(["s_client", "-connect", &server.addr, flag])
            .args(["-enable_server_rpk", "-servername", "localhost"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Server raw public key"),
            "{version}: {stdout}"
        );
        let _ = server.wait();
    }
}

/// `connect` against `openssl s_server` presenting its key as a raw public
/// key and asking for the client's: both directions of RFC 7250 with
/// another implementation, in TLS 1.3 and in TLS 1.2, whose Certificate
/// carries the key without a certificate list around it.
#[test]
fn openssl_serves_and_accepts_raw_keys() {
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::time::{Duration, Instant};

    if !openssl_has_rpk() {
        eprintln!("skipped: no openssl with raw public key support");
        return;
    }
    let tmp = TempDir::new("rpk-openssl-server");
    let dir = tmp.dir();
    keys(dir);
    ok(
        dir,
        "cert self-signed -k server.key -s CN=localhost -o server.pem",
    );
    for (version, flag) in [("1.3", "-tls1_3"), ("1.2", "-tls1_2")] {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // `-rev` keeps s_server off its standard input: on Windows the
        // interactive mode reads redirected input before it serves the
        // connection, and blocks there. Its handshake summary goes to
        // standard error.
        let mut child = Command::new("openssl")
            .current_dir(dir)
            .args(["s_server", "-accept", &format!("127.0.0.1:{port}"), flag])
            .args(["-naccept", "1", "-rev", "-cert", "server.pem"])
            .args(["-key", "server.key", "-enable_server_rpk"])
            .args(["-enable_client_rpk", "-verify", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.starts_with("ACCEPT") {
            line.clear();
            assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "s_server ended");
        }
        let out = run_in(
            dir,
            &connect(
                &format!("127.0.0.1:{port}"),
                &format!(
                    "--tls-version {version} --server-public-key server.pub \
                     --raw-key client.key"
                ),
            ),
            b"",
        );
        let report = String::from_utf8_lossy(&out.stdout).into_owned();
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        let mut log = String::new();
        let _ = stdout.read_to_string(&mut log);
        let _ = stderr.read_to_string(&mut log);
        assert!(
            out.status.success(),
            "{version}: {}\n{log}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            report.contains("Peer raw public key: ECDSA P-256"),
            "{version}: {report}"
        );
        assert!(log.contains("Peer used raw public key"), "{version}: {log}");
    }
}
