//! SLH-DSA (FIPS 205, RFC 9909) through the `browntls` command against
//! OpenSSL 3.5 or later: keys, signatures with a context string, requests
//! and certificates in both directions. Only pure SLH-DSA: OpenSSL
//! implements no HashSLH-DSA.
//!
//! `BROWNTLS_OPENSSL` names the `openssl` binary (default: `openssl` on
//! the path). Without one that lists the SLH-DSA algorithms, the tests are
//! skipped with a message; with `BROWNTLS_OPENSSL_INTEROP=require`, a
//! binary that reports version 3.5 or later without them is a failure.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::ffi::OsString;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use common::tls::ok_to;
use common::{TempDir, ok, text};

/// The `browntls` and OpenSSL names of the parameter sets the tests use:
/// SHA2 and SHAKE, small and fast.
const SETS: [(&str, &str); 4] = [
    ("slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f"),
    ("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s"),
    ("slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s"),
    ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f"),
];

/// The OpenSSL binary when it implements SLH-DSA, or `None` after
/// reporting the skip (a failure where the module documentation says so).
fn openssl() -> Option<OsString> {
    let bin = std::env::var_os("BROWNTLS_OPENSSL").unwrap_or_else(|| "openssl".into());
    let output = |args: &[&str]| {
        Command::new(&bin)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let version = output(&["version"]).unwrap_or_default();
    let listed = output(&["list", "-signature-algorithms"]).is_some_and(|names| {
        SETS.iter()
            .all(|(_, name)| names.contains(&format!(" {name} ")))
    });
    let report = |line: String| {
        let _ = writeln!(std::io::stderr(), "{line}");
    };
    if listed {
        report(format!(
            "OpenSSL SLH-DSA CLI cases run with {}",
            version.trim()
        ));
        return Some(bin);
    }
    report(format!(
        "skipping OpenSSL SLH-DSA CLI cases: {:?} does not list SLH-DSA",
        version.trim()
    ));
    let required = std::env::var("BROWNTLS_OPENSSL_INTEROP").is_ok_and(|v| v == "require");
    let at_least_3_5 = version
        .strip_prefix("OpenSSL ")
        .and_then(|v| {
            let mut parts = v.split(['.', ' ']);
            let major: u32 = parts.next()?.parse().ok()?;
            let minor: u32 = parts.next()?.parse().ok()?;
            Some((major, minor) >= (3, 5))
        })
        .unwrap_or(false);
    assert!(!(required && at_least_3_5), "{version} lacks SLH-DSA");
    None
}

/// Runs `openssl` with `args` in `dir` and requires success.
fn openssl_ok(bin: &OsString, dir: &Path, args: &[&str]) {
    let out = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An OpenSSL key in `browntls`: inspection, the public key, signatures
/// with a context string both ways, and a self-signed certificate
/// `openssl verify` accepts.
#[test]
fn openssl_keys_in_browntls() {
    let Some(openssl) = openssl() else {
        return;
    };
    let tmp = TempDir::new("slh-openssl-keys");
    let dir = tmp.dir();
    std::fs::write(dir.join("msg"), b"signed message").unwrap();
    for (_, name) in SETS {
        openssl_ok(
            &openssl,
            dir,
            &["genpkey", "-algorithm", name, "-out", "o.pem"],
        );
        openssl_ok(
            &openssl,
            dir,
            &["pkey", "-in", "o.pem", "-pubout", "-out", "o.pub"],
        );
        openssl_ok(
            &openssl,
            dir,
            &[
                "pkey", "-in", "o.pem", "-pubout", "-outform", "DER", "-out", "o.der",
            ],
        );
        let report = text(ok(dir, "key inspect o.pem"));
        assert!(
            report.contains(&format!("  Algorithm: {name}\n")),
            "{report}"
        );
        ok(dir, "key public o.pem --der -o b.der --force");
        assert_eq!(
            std::fs::read(dir.join("b.der")).unwrap(),
            std::fs::read(dir.join("o.der")).unwrap(),
            "{name}"
        );

        openssl_ok(
            &openssl,
            dir,
            &[
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                "o.pem",
                "-in",
                "msg",
                "-out",
                "o.sig",
                "-pkeyopt",
                "context-string:ctx",
            ],
        );
        ok(dir, "key verify -k o.pub --context ctx -s o.sig msg");
        ok(dir, "key sign -k o.pem --context ctx msg -o b.sig --force");
        openssl_ok(
            &openssl,
            dir,
            &[
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                "o.pub",
                "-in",
                "msg",
                "-sigfile",
                "b.sig",
                "-pkeyopt",
                "context-string:ctx",
            ],
        );

        ok_to(
            dir,
            "ca.pem",
            "cert self-signed -k o.pem -s CN=OpenSSL\\,key --ca",
        );
        openssl_ok(&openssl, dir, &["verify", "-CAfile", "ca.pem", "ca.pem"]);
    }
}

/// `browntls` keys, requests and certificates in OpenSSL: the public key
/// OpenSSL derives, `openssl req -verify` of a request, `openssl verify`
/// of a leaf a `browntls` SLH-DSA CA issued for an OpenSSL request, and a
/// `browntls` request OpenSSL's SLH-DSA CA issues, which `browntls cert
/// verify` accepts.
#[test]
fn browntls_keys_and_certificates_in_openssl() {
    let Some(openssl) = openssl() else {
        return;
    };
    let tmp = TempDir::new("slh-openssl-certs");
    let dir = tmp.dir();
    openssl_ok(
        &openssl,
        dir,
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "leaf.key",
        ],
    );
    openssl_ok(
        &openssl,
        dir,
        &[
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-subj",
            "/CN=leaf.example",
            "-out",
            "leaf.csr",
        ],
    );
    for (alg, name) in SETS {
        ok(dir, &format!("key generate -a {alg} -o b.pem --force"));
        ok(dir, "key public b.pem --der -o b.der --force");
        openssl_ok(
            &openssl,
            dir,
            &[
                "pkey", "-in", "b.pem", "-pubout", "-outform", "DER", "-out", "o.der",
            ],
        );
        assert_eq!(
            std::fs::read(dir.join("b.der")).unwrap(),
            std::fs::read(dir.join("o.der")).unwrap(),
            "{name}"
        );

        // A request, verified and issued by an OpenSSL SLH-DSA CA.
        ok(
            dir,
            "csr create -k b.pem -s CN=b.example --san b.example -o b.csr --force",
        );
        openssl_ok(&openssl, dir, &["req", "-in", "b.csr", "-verify", "-noout"]);
        openssl_ok(
            &openssl,
            dir,
            &["genpkey", "-algorithm", name, "-out", "o.pem"],
        );
        openssl_ok(
            &openssl,
            dir,
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "o.pem",
                "-subj",
                "/CN=OpenSSL CA",
                "-days",
                "2",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
                "-out",
                "o-ca.pem",
            ],
        );
        std::fs::write(
            dir.join("ee.ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             extendedKeyUsage=serverAuth\nsubjectAltName=DNS:b.example\n",
        )
        .unwrap();
        openssl_ok(
            &openssl,
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "b.csr",
                "-CA",
                "o-ca.pem",
                "-CAkey",
                "o.pem",
                "-set_serial",
                "2",
                "-days",
                "2",
                "-extfile",
                "ee.ext",
                "-out",
                "b-leaf.pem",
            ],
        );
        ok(
            dir,
            "cert verify b-leaf.pem --roots o-ca.pem --hostname b.example",
        );

        // A browntls SLH-DSA CA issues for the OpenSSL request.
        ok_to(
            dir,
            "b-ca.pem",
            "cert self-signed -k b.pem -s CN=browntls\\,CA --ca",
        );
        ok(
            dir,
            "cert issue --csr leaf.csr --ca-cert b-ca.pem --ca-key b.pem --days 2 -o leaf.pem --force",
        );
        openssl_ok(
            &openssl,
            dir,
            &["verify", "-CAfile", "b-ca.pem", "leaf.pem"],
        );
    }
}
