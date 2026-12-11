//! `browntls csr` and `browntls cert` end to end. Where an `openssl`
//! binary is installed, it checks the results independently.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::process::Command;

use common::{TempDir, fails, ok, text};

/// Runs `openssl` with `args` in `dir` when it is installed; `None` when
/// it is not.
fn openssl(dir: &Path, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    let mut msg = String::from_utf8_lossy(&out.stdout).into_owned();
    msg.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.success(), msg))
}

/// Whether the installed OpenSSL knows ML-DSA (3.5 and later).
fn openssl_has_ml_dsa(dir: &Path) -> bool {
    openssl(dir, &["list", "-signature-algorithms"]).is_some_and(|(_, out)| out.contains("ML-DSA"))
}

#[test]
fn ca_and_leaf_for_every_key_type() {
    let tmp = TempDir::new("chain");
    let dir = tmp.dir();
    ok(dir, "key generate -a ed25519 -o leaf.key");
    ok(
        dir,
        "csr create -k leaf.key -s CN=example.com --san example.com,ip:192.0.2.1 -o leaf.csr",
    );
    let csr = text(ok(dir, "csr inspect leaf.csr"));
    assert!(csr.contains("Signature: valid\n"), "{csr}");
    assert!(
        csr.contains("  - dns:example.com\n  - ip:192.0.2.1\n"),
        "{csr}"
    );

    for alg in [
        "p256",
        "p384",
        "p521",
        "ed25519",
        "ed448",
        "rsa",
        "rsa-pss",
        "ml-dsa-44",
    ] {
        ok(
            dir,
            &format!("key generate -a {alg} --bits 2048 -o ca.key --force"),
        );
        let line =
            format!("cert self-signed -k ca.key -s CN={alg}\\,Root,O=Test --ca --path-len 0");
        std::fs::write(tmp.path("ca.pem"), ok(dir, &line)).unwrap();
        let ca = text(ok(dir, "cert inspect ca.pem"));
        let subject = format!("Subject: CN={alg}\\,Root, O=Test\n");
        assert!(ca.starts_with(&subject), "{ca}");
        assert!(ca.contains("CA: yes\nPath length: 0\n"), "{ca}");
        assert!(ca.contains("Self-signed: yes\n"), "{ca}");

        ok(
            dir,
            "cert issue --csr leaf.csr --ca-cert ca.pem --ca-key ca.key --days 30 -o leaf.pem --force",
        );
        let leaf = text(ok(dir, "cert inspect leaf.pem"));
        assert!(leaf.contains("Issuer: CN="), "{leaf}");
        assert!(leaf.contains("Self-signed: no\n"), "{leaf}");
        assert!(
            leaf.contains("Extended key usage:\n  - serverAuth\n  - clientAuth\n"),
            "{leaf}"
        );

        if alg.starts_with("ml-dsa") && !openssl_has_ml_dsa(dir) {
            continue;
        }
        if let Some((good, msg)) = openssl(dir, &["verify", "-CAfile", "ca.pem", "leaf.pem"]) {
            assert!(good, "{alg}: openssl verify: {msg}");
        }
    }
}

#[test]
fn request_from_and_for_openssl() {
    let tmp = TempDir::new("openssl");
    let dir = tmp.dir();
    ok(dir, "key generate -a p256 -o leaf.key");
    ok(
        dir,
        "csr create -k leaf.key -s CN=a.example,O=Example --san a.example -o a.csr",
    );
    if let Some((good, msg)) = openssl(dir, &["req", "-in", "a.csr", "-noout", "-verify"]) {
        assert!(good, "{msg}");
    }
    // A request made by OpenSSL, issued by browntls.
    let made = openssl(
        dir,
        &[
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-subj",
            "/CN=b.example",
            "-addext",
            "subjectAltName=DNS:b.example",
            "-out",
            "b.csr",
        ],
    );
    if !made.is_some_and(|(good, _)| good) {
        return;
    }
    // A request subject with a control character is refused as --subject
    // would be.
    let control = openssl(
        dir,
        &[
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-subj",
            "/CN=ev\u{1}il",
            "-out",
            "c.csr",
        ],
    );
    ok(dir, "key generate -o ca.key");
    std::fs::write(
        tmp.path("ca.pem"),
        ok(dir, "cert self-signed -k ca.key -s CN=CA --ca"),
    )
    .unwrap();
    ok(
        dir,
        "cert issue --csr b.csr --ca-cert ca.pem --ca-key ca.key -o b.pem",
    );
    if control.is_some_and(|(good, _)| good) {
        let err = fails(
            dir,
            "cert issue --csr c.csr --ca-cert ca.pem --ca-key ca.key",
            2,
        );
        assert!(err.contains("control characters"), "{err}");
    }
    let leaf = text(ok(dir, "cert inspect b.pem --format json"));
    assert!(
        leaf.contains("\"subject_alternative_names\":[\"dns:b.example\"]"),
        "{leaf}"
    );
}

#[test]
fn overrides_and_defaults() {
    let tmp = TempDir::new("defaults");
    let dir = tmp.dir();
    ok(dir, "key generate -o k.pem");
    // A leaf without SANs gets its common name as one.
    std::fs::write(
        tmp.path("s.pem"),
        ok(dir, "cert self-signed -k k.pem -s CN=localhost"),
    )
    .unwrap();
    let report = text(ok(dir, "cert inspect s.pem"));
    assert!(
        report.contains("Subject alternative names:\n  - dns:localhost\n"),
        "{report}"
    );
    assert!(report.contains("CA: no\n"), "{report}");
    // An explicit purpose list replaces the default.
    std::fs::write(
        tmp.path("c.pem"),
        ok(dir, "cert self-signed -k k.pem -s CN=client --san email:a@example.com --ext-key-usage client"),
    )
    .unwrap();
    let report = text(ok(dir, "cert inspect c.pem"));
    assert!(
        report.contains("Extended key usage:\n  - clientAuth\nSubject key ID"),
        "{report}"
    );
    assert!(report.contains("  - email:a@example.com\n"), "{report}");

    // Issuing with --subject and --san replaces what was requested.
    ok(
        dir,
        "csr create -k k.pem -s CN=asked --san asked.example -o r.csr",
    );
    std::fs::write(
        tmp.path("ca.pem"),
        ok(dir, "cert self-signed -k k.pem -s CN=CA --ca"),
    )
    .unwrap();
    let issued = ok(
        dir,
        "cert issue --csr r.csr --ca-cert ca.pem --ca-key k.pem -s CN=given --san given.example",
    );
    std::fs::write(tmp.path("i.pem"), issued).unwrap();
    let report = text(ok(dir, "cert inspect i.pem"));
    assert!(report.starts_with("Subject: CN=given\n"), "{report}");
    assert!(report.contains("  - dns:given.example\n"), "{report}");
    assert!(!report.contains("asked"), "{report}");

    // DER output reads back; --all shows a bundle.
    ok(dir, "cert self-signed -k k.pem -s CN=x --der -o x.der");
    assert!(text(ok(dir, "cert inspect x.der")).starts_with("Subject: CN=x\n"));
    let mut bundle = std::fs::read(tmp.path("s.pem")).unwrap();
    bundle.extend(std::fs::read(tmp.path("c.pem")).unwrap());
    std::fs::write(tmp.path("bundle.pem"), bundle).unwrap();
    let all = text(ok(dir, "cert inspect bundle.pem --all --format json"));
    assert_eq!(all.lines().count(), 2, "{all}");
}

#[test]
fn refusals() {
    let tmp = TempDir::new("refusals");
    let dir = tmp.dir();
    ok(dir, "key generate -o ca.key");
    ok(dir, "key generate -o other.key");
    std::fs::write(
        tmp.path("ca.pem"),
        ok(dir, "cert self-signed -k ca.key -s CN=CA --ca --days 10"),
    )
    .unwrap();
    std::fs::write(
        tmp.path("leaf.pem"),
        ok(dir, "cert self-signed -k other.key -s CN=leaf"),
    )
    .unwrap();
    ok(dir, "csr create -k other.key -s CN=r -o r.csr");

    let err = fails(
        dir,
        "cert issue --csr r.csr --ca-cert ca.pem --ca-key other.key",
        2,
    );
    assert!(err.contains("not the key of"), "{err}");
    let err = fails(
        dir,
        "cert issue --csr r.csr --ca-cert leaf.pem --ca-key other.key",
        2,
    );
    assert!(err.contains("not a CA certificate"), "{err}");
    let err = fails(
        dir,
        "cert issue --csr r.csr --ca-cert ca.pem --ca-key ca.key --days 11",
        2,
    );
    assert!(err.contains("outlive"), "{err}");
    // Without --days the default validity ends with the CA's.
    std::fs::write(
        tmp.path("clamped.pem"),
        ok(
            dir,
            "cert issue --csr r.csr --ca-cert ca.pem --ca-key ca.key",
        ),
    )
    .unwrap();
    let not_after = |cert: &str| {
        let report = text(ok(dir, &format!("cert inspect {cert}")));
        report
            .lines()
            .find(|l| l.starts_with("Not after:"))
            .unwrap()
            .to_owned()
    };
    assert_eq!(not_after("clamped.pem"), not_after("ca.pem"));

    // A CA below one with a path length gets a smaller one.
    std::fs::write(
        tmp.path("root1.pem"),
        ok(
            dir,
            "cert self-signed -k ca.key -s CN=Root1 --ca --path-len 1",
        ),
    )
    .unwrap();
    ok(dir, "csr create -k other.key -s CN=Sub -o sub.csr");
    let err = fails(
        dir,
        "cert issue --csr sub.csr --ca-cert root1.pem --ca-key ca.key --ca --path-len 1",
        2,
    );
    assert!(err.contains("--path-len must be at most 0"), "{err}");
    std::fs::write(
        tmp.path("sub.pem"),
        ok(
            dir,
            "cert issue --csr sub.csr --ca-cert root1.pem --ca-key ca.key --ca",
        ),
    )
    .unwrap();
    let sub = text(ok(dir, "cert inspect sub.pem"));
    assert!(sub.contains("Path length: 0"), "{sub}");
    let err = fails(
        dir,
        "cert issue --csr r.csr --ca-cert sub.pem --ca-key other.key --ca",
        2,
    );
    assert!(err.contains("path length 0"), "{err}");
    fails(dir, "cert self-signed -k ca.key", 2);
    fails(dir, "cert self-signed -k ca.key -s CN=x --days 0", 2);
    fails(dir, "cert self-signed -k ca.key -s CN=x --path-len 1", 2);
    fails(dir, "cert self-signed -k ca.key -s CN=x --san bad..name", 2);
    fails(dir, "csr create -k ca.key", 2);

    // A request whose signature does not verify is refused.
    let pem = text(std::fs::read(tmp.path("r.csr")).unwrap());
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut der = b64_decode(&b64);
    let last = der.len() - 1;
    der[last] ^= 1;
    std::fs::write(tmp.path("bad.der"), &der).unwrap();
    let err = fails(dir, "csr inspect bad.der", 1);
    assert!(err.contains("does not verify"), "{err}");
    let err = fails(
        dir,
        "cert issue --csr bad.der --ca-cert ca.pem --ca-key ca.key",
        2,
    );
    assert!(err.contains("does not verify"), "{err}");
}

/// Base64 decoding for the test (standard alphabet, padding ignored).
fn b64_decode(text: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for c in text.bytes().filter(|&c| c != b'=') {
        let v = alphabet.iter().position(|&a| a == c).unwrap() as u32;
        bits = (bits << 6) | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}
