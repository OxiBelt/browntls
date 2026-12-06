//! `browntls ech` and Encrypted Client Hello (RFC 9849) in `connect` and
//! `serve`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use common::tls::{Server, ok_to, pki};
use common::{TempDir, fails, ok, run_in, text};

/// The test PKI plus a server certificate for the hidden name
/// `secret.example` and the public name `public.example`, and two ECH keys
/// with that public name.
fn setup(dir: &Path) {
    pki(dir);
    ok(
        dir,
        "csr create -k server.key -s CN=secret.example \
         --san secret.example,public.example -o ech.csr",
    );
    ok_to(
        dir,
        "ech.pem",
        "cert issue --csr ech.csr --ca-cert root.pem --ca-key root.key",
    );
    ok(
        dir,
        "ech generate --public-name public.example --config-id 7 -o one.ech \
         --public-out one.pub",
    );
    ok(
        dir,
        "ech generate --public-name public.example --config-id 8 --kem p256 \
         -o two.ech --public-out two.pub",
    );
}

fn serve(dir: &Path, extra: &str) -> Server {
    Server::spawn(
        dir,
        &format!("--once --cert ech.pem --key server.key {extra}"),
    )
}

fn connect(addr: &str, extra: &str) -> String {
    format!(
        "connect {addr} --server-name secret.example --roots root.pem \
         --handshake-only {extra}"
    )
}

#[test]
fn keys_are_generated_inspected_and_published() {
    let tmp = TempDir::new("ech-keys");
    let dir = tmp.dir();
    setup(dir);
    let report = text(ok(dir, "ech inspect one.ech"));
    assert!(report.contains("Private key: yes"), "{report}");
    assert!(report.contains("Config ID: 7"), "{report}");
    assert!(report.contains("DHKEM(X25519, HKDF-SHA256)"), "{report}");
    assert!(report.contains("Public name: public.example"), "{report}");
    let public = text(ok(dir, "ech inspect one.pub"));
    assert!(public.contains("Private key: no"), "{public}");
    let two = text(ok(dir, "ech inspect two.pub --format json"));
    assert!(two.contains("DHKEM(P-256, HKDF-SHA256)"), "{two}");

    // `ech public` gives the same list in each encoding.
    assert_eq!(
        ok(dir, "ech public one.ech"),
        std::fs::read(dir.join("one.pub")).unwrap()
    );
    let base64 = text(ok(dir, "ech public one.ech -e base64"));
    let line = report
        .lines()
        .find_map(|l| l.strip_prefix("Base64: "))
        .unwrap();
    assert_eq!(base64.trim(), line);
    std::fs::write(dir.join("one.b64"), &base64).unwrap();
    ok(dir, "ech public one.b64 -e binary -o one.bin");
    assert_eq!(
        ok(dir, "ech public one.bin"),
        std::fs::read(dir.join("one.pub")).unwrap()
    );

    let err = fails(dir, "ech generate --public-name 192.0.2.1 -o bad.ech", 2);
    assert!(err.contains("public name"), "{err}");
    let err = fails(
        dir,
        "ech generate --public-name public.example -o one.ech",
        2,
    );
    assert!(err.contains("already exists"), "{err}");
    let err = fails(dir, "ech inspect root.pem", 2);
    assert!(err.contains("ECH"), "{err}");
}

#[test]
fn accepted_ech_hides_the_server_name() {
    let tmp = TempDir::new("ech-accepted");
    let dir = tmp.dir();
    setup(dir);
    for config in ["one.pub", "one.b64"] {
        if config == "one.b64" {
            std::fs::write(dir.join(config), ok(dir, "ech public one.ech -e base64")).unwrap();
        }
        let server = serve(dir, "--ech-key one.ech --ech-key two.ech");
        let report = text(ok(
            dir,
            &connect(&server.addr, &format!("--ech-config {config}")),
        ));
        assert!(report.contains("ECH: accepted"), "{report}");
        assert!(report.contains("Protocol: TLSv1_3"), "{report}");
        let (status, log) = server.finish();
        assert_eq!(status, Some(0), "{log}");
        assert!(log.contains("ECH accepted SNI secret.example"), "{log}");
    }

    // The second key works too.
    let server = serve(dir, "--ech-key one.ech --ech-key two.ech");
    let report = text(ok(dir, &connect(&server.addr, "--ech-config two.pub")));
    assert!(report.contains("ECH: accepted"), "{report}");
    assert_eq!(server.wait(), Some(0));

    // ECH is TLS 1.3 only.
    let err = fails(
        dir,
        "connect localhost:1 --roots root.pem --tls-version 1.2 --ech-config one.pub",
        2,
    );
    assert!(err.contains("TLS 1.3"), "{err}");
    let err = fails(
        dir,
        "serve --ech-key one.pub --cert ech.pem --key server.key",
        2,
    );
    assert!(err.contains("private key"), "{err}");
}

#[test]
fn rejected_ech_and_retry_configurations() {
    let tmp = TempDir::new("ech-rejected");
    let dir = tmp.dir();
    setup(dir);

    // The server has only the second key: it rejects the first and sends
    // the second as the retry configuration, authenticated by the
    // certificate for the public name.
    let server = serve(dir, "--ech-key two.ech");
    let out = run_in(
        dir,
        &connect(
            &server.addr,
            "--ech-config one.pub --save-ech-retry retry.pub",
        ),
        b"",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("rejected ECH"), "{stderr}");
    let _ = server.wait();
    assert_eq!(
        std::fs::read(dir.join("retry.pub")).unwrap(),
        std::fs::read(dir.join("two.pub")).unwrap()
    );
    // An existing file is not replaced.
    let server = serve(dir, "--ech-key two.ech");
    let err = fails(
        dir,
        &connect(
            &server.addr,
            "--ech-config one.pub --save-ech-retry one.ech",
        ),
        2,
    );
    assert!(err.contains("already exists"), "{err}");
    let _ = server.wait();

    // With --ech-retry the client connects again with the retry list.
    let server = Server::spawn(dir, "--cert ech.pem --key server.key --ech-key two.ech");
    let report = text(ok(
        dir,
        &connect(&server.addr, "--ech-config one.pub --ech-retry"),
    ));
    assert!(report.contains("ECH: accepted (after retry)"), "{report}");
    let log = server.stop();
    // The client ends the rejected handshake with ech_required.
    assert!(log.contains("EncryptedClientHelloRequired"), "{log}");
    assert!(log.contains("ECH accepted"), "{log}");

    // --ech-retry-config sends other configurations: here the first key's,
    // which the server cannot use, so the retry is rejected too.
    let server = Server::spawn(
        dir,
        "--cert ech.pem --key server.key --ech-key two.ech --ech-retry-config one.pub",
    );
    let out = run_in(
        dir,
        &connect(&server.addr, "--ech-config one.pub --ech-retry"),
        b"",
    );
    assert_eq!(out.status.code(), Some(1));
    let _ = server.stop();
}

#[test]
fn grease_ech() {
    let tmp = TempDir::new("ech-grease");
    let dir = tmp.dir();
    setup(dir);
    for serve_args in ["--ech-key one.ech", ""] {
        let server = serve(dir, serve_args);
        let report = text(ok(dir, &connect(&server.addr, "--ech-grease")));
        assert!(report.contains("ECH: GREASE"), "{serve_args}: {report}");
        assert_eq!(server.wait(), Some(0));
    }
    let err = fails(
        dir,
        "connect localhost:1 --ech-grease --ech-config one.pub",
        2,
    );
    assert!(err.contains("--ech-config"), "{err}");
}
