//! SLH-DSA (FIPS 205, RFC 9909) and composite ML-DSA (RFC 10073) keys
//! through every command that takes ML-DSA keys: `key`, `csr`, `cert`,
//! `crl`, `ocsp`, and refusal by `connect` and `serve`.
//!
//! SLH-DSA signing at the `s` sets takes long and RSA-4096 key generation
//! takes seconds, so the tests choose: every SLH-DSA algorithm generates,
//! loads, signs and verifies; certificates are made with every `f`
//! algorithm and two `s` ones; every composite algorithm goes through
//! keys, requests and certificates.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use common::tls::{Server, ok_to};
use common::{TempDir, fails, ok, run_in, text};

/// The 12 pure SLH-DSA algorithms, then the 12 HashSLH-DSA ones, in
/// RFC 9909 OID order, with the name `key inspect` reports.
const SLH_DSA: [(&str, &str); 24] = [
    ("slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s"),
    ("slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f"),
    ("slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s"),
    ("slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f"),
    ("slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s"),
    ("slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f"),
    ("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s"),
    ("slh-dsa-shake-128f", "SLH-DSA-SHAKE-128f"),
    ("slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s"),
    ("slh-dsa-shake-192f", "SLH-DSA-SHAKE-192f"),
    ("slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s"),
    ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f"),
    (
        "hash-slh-dsa-sha2-128s-sha256",
        "HashSLH-DSA-SHA2-128s with SHA-256",
    ),
    (
        "hash-slh-dsa-sha2-128f-sha256",
        "HashSLH-DSA-SHA2-128f with SHA-256",
    ),
    (
        "hash-slh-dsa-sha2-192s-sha512",
        "HashSLH-DSA-SHA2-192s with SHA-512",
    ),
    (
        "hash-slh-dsa-sha2-192f-sha512",
        "HashSLH-DSA-SHA2-192f with SHA-512",
    ),
    (
        "hash-slh-dsa-sha2-256s-sha512",
        "HashSLH-DSA-SHA2-256s with SHA-512",
    ),
    (
        "hash-slh-dsa-sha2-256f-sha512",
        "HashSLH-DSA-SHA2-256f with SHA-512",
    ),
    (
        "hash-slh-dsa-shake-128s-shake128",
        "HashSLH-DSA-SHAKE-128s with SHAKE128",
    ),
    (
        "hash-slh-dsa-shake-128f-shake128",
        "HashSLH-DSA-SHAKE-128f with SHAKE128",
    ),
    (
        "hash-slh-dsa-shake-192s-shake256",
        "HashSLH-DSA-SHAKE-192s with SHAKE256",
    ),
    (
        "hash-slh-dsa-shake-192f-shake256",
        "HashSLH-DSA-SHAKE-192f with SHAKE256",
    ),
    (
        "hash-slh-dsa-shake-256s-shake256",
        "HashSLH-DSA-SHAKE-256s with SHAKE256",
    ),
    (
        "hash-slh-dsa-shake-256f-shake256",
        "HashSLH-DSA-SHAKE-256f with SHAKE256",
    ),
];

/// The 18 composite ML-DSA algorithms in RFC 10073 OID order, with the
/// RFC 10073 name (`id-` dropped) that reports use.
const COMPOSITE: [(&str, &str); 18] = [
    ("mldsa44-rsa2048-pss-sha256", "MLDSA44-RSA2048-PSS-SHA256"),
    (
        "mldsa44-rsa2048-pkcs15-sha256",
        "MLDSA44-RSA2048-PKCS15-SHA256",
    ),
    ("mldsa44-ed25519-sha512", "MLDSA44-Ed25519-SHA512"),
    ("mldsa44-ecdsa-p256-sha256", "MLDSA44-ECDSA-P256-SHA256"),
    ("mldsa65-rsa3072-pss-sha512", "MLDSA65-RSA3072-PSS-SHA512"),
    (
        "mldsa65-rsa3072-pkcs15-sha512",
        "MLDSA65-RSA3072-PKCS15-SHA512",
    ),
    ("mldsa65-rsa4096-pss-sha512", "MLDSA65-RSA4096-PSS-SHA512"),
    (
        "mldsa65-rsa4096-pkcs15-sha512",
        "MLDSA65-RSA4096-PKCS15-SHA512",
    ),
    ("mldsa65-ecdsa-p256-sha512", "MLDSA65-ECDSA-P256-SHA512"),
    ("mldsa65-ecdsa-p384-sha512", "MLDSA65-ECDSA-P384-SHA512"),
    (
        "mldsa65-ecdsa-brainpoolp256r1-sha512",
        "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
    ),
    ("mldsa65-ed25519-sha512", "MLDSA65-Ed25519-SHA512"),
    ("mldsa87-ecdsa-p384-sha512", "MLDSA87-ECDSA-P384-SHA512"),
    (
        "mldsa87-ecdsa-brainpoolp384r1-sha512",
        "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
    ),
    ("mldsa87-ed448-shake256", "MLDSA87-Ed448-SHAKE256"),
    ("mldsa87-rsa3072-pss-sha512", "MLDSA87-RSA3072-PSS-SHA512"),
    ("mldsa87-rsa4096-pss-sha512", "MLDSA87-RSA4096-PSS-SHA512"),
    ("mldsa87-ecdsa-p521-sha512", "MLDSA87-ECDSA-P521-SHA512"),
];

/// The RFC 10073 Appendix E vectors, shared with the `browntls-pki` and
/// `browntls-core` tests (see `browntls-pki/tests/data/README.md` for
/// their provenance).
const RFC10073_VECTORS: &str =
    include_str!("../../../browntls-pki/tests/data/rfc10073/testvectors.json");

/// The SHA-256 of [`RFC10073_VECTORS`] that `browntls-pki` records.
const RFC10073_SHA256: &str = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0";

/// The RFC 9909 Appendix C examples, shared with `browntls-crypto`'s
/// tests (see the README next to them for their provenance).
const RFC9909_DIR: &str = "../browntls-crypto/tests/data/rfc9909";

/// The `Algorithm:` line of a key report.
fn algorithm_line(name: &str) -> String {
    format!("  Algorithm: {name}\n")
}

/// The value of the `name: value` line of a text report.
fn field<'a>(report: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}: ");
    report
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name} in {report}"))
}

/// Generates a key of `alg` and checks the key commands on it: PKCS #8
/// PEM, public key export, inspection and signatures with and without a
/// context string.
fn key_round_trip(dir: &Path, alg: &str, name: &str) {
    ok(
        dir,
        &format!("key generate -a {alg} -o k.pem --public-out k.pub --force"),
    );
    let pem = text(std::fs::read(dir.join("k.pem")).unwrap());
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{alg}");
    assert_eq!(
        ok(dir, "key public k.pem"),
        std::fs::read(dir.join("k.pub")).unwrap(),
        "{alg}"
    );
    ok(dir, "key public k.pem --der -o k.der --force");
    let private = text(ok(dir, "key inspect k.pem"));
    assert!(private.starts_with("Private: yes\n"), "{alg}: {private}");
    assert!(private.contains(&algorithm_line(name)), "{alg}: {private}");
    assert!(!private.contains("Bits:"), "{alg}: {private}");
    let public = text(ok(dir, "key inspect k.der"));
    assert_eq!(
        private.split_once('\n').map(|r| r.1),
        public.split_once('\n').map(|r| r.1),
        "{alg}"
    );

    ok(dir, "key sign -k k.pem msg -o k.sig --force");
    ok(dir, "key verify -k k.pub -s k.sig msg");
    fails(dir, "key verify -k k.pub -s k.sig other", 1);
    // The context string is part of the signature.
    ok(dir, "key sign -k k.pem --context ctx msg -o c.sig --force");
    ok(dir, "key verify -k k.der --context ctx -s c.sig msg");
    fails(dir, "key verify -k k.der -s c.sig msg", 1);
    // Hash and padding choices do not apply.
    let err = fails(dir, "key sign -k k.pem --hash sha256 msg", 2);
    assert!(err.contains("does not apply"), "{alg}: {err}");
    let err = fails(dir, "key sign -k k.pem --rsa-padding pss msg", 2);
    assert!(err.contains("does not apply"), "{alg}: {err}");
}

fn messages(dir: &Path) {
    std::fs::write(dir.join("msg"), b"signed message").unwrap();
    std::fs::write(dir.join("other"), b"another message").unwrap();
}

#[test]
fn slh_dsa_keys_every_algorithm() {
    let tmp = TempDir::new("slh-keys");
    let dir = tmp.dir();
    messages(dir);
    for (alg, name) in SLH_DSA {
        key_round_trip(dir, alg, name);
    }
}

#[test]
fn composite_keys_every_algorithm() {
    let tmp = TempDir::new("composite-keys");
    let dir = tmp.dir();
    messages(dir);
    for (alg, name) in COMPOSITE {
        key_round_trip(dir, alg, name);
    }
    // `--bits` is ignored: the RSA size is part of the algorithm. The
    // public key is an ML-DSA-44 key (1312 octets) and a 2048-bit
    // `RSAPublicKey` (270 octets) in a 21-octet `SubjectPublicKeyInfo`
    // frame, whatever `--bits` says.
    for bits in [1, 4096] {
        let line =
            format!("key generate -a mldsa44-rsa2048-pkcs15-sha256 --bits {bits} -o r.pem --force");
        ok(dir, &line);
        assert_eq!(ok(dir, "key public r.pem --der").len(), 21 + 1312 + 270);
    }
}

/// With the key `k.pem` of `name`: a request and its inspection, a
/// self-signed CA certificate, a leaf it issues for an Ed25519 key, the
/// path to it, and a leaf for `k.pem` itself issued by the Ed25519 root
/// `ed-root.pem`.
fn certificates(dir: &Path, name: &str) {
    ok(
        dir,
        "csr create -k k.pem -s CN=pq.example --san pq.example -o k.csr --force",
    );
    let csr = text(ok(dir, "csr inspect k.csr"));
    assert_eq!(field(&csr, "Signature algorithm"), name, "{csr}");
    assert!(csr.contains("Signature: valid\n"), "{csr}");
    assert!(csr.contains(&algorithm_line(name)), "{csr}");

    // A self-signed CA: the default key usage of a CA asserts no
    // encipherment or agreement bit (RFC 9909 §6, RFC 10073 §5.2).
    ok_to(
        dir,
        "ca.pem",
        "cert self-signed -k k.pem -s CN=PQ\\,CA --ca",
    );
    let ca = text(ok(dir, "cert inspect ca.pem"));
    assert_eq!(field(&ca, "Signature algorithm"), name, "{ca}");
    assert!(ca.contains(&algorithm_line(name)), "{ca}");
    assert!(
        ca.contains("Key usage:\n  - digitalSignature\n  - keyCertSign\n  - cRLSign\nSubject"),
        "{ca}"
    );
    assert!(ca.contains("Self-signed: yes\n"), "{ca}");

    // The CA issues for a classical key, and the path verifies.
    ok_to(
        dir,
        "leaf.pem",
        "cert issue --csr ed.csr --ca-cert ca.pem --ca-key k.pem --days 30",
    );
    let leaf = text(ok(dir, "cert inspect leaf.pem"));
    assert_eq!(field(&leaf, "Signature algorithm"), name, "{leaf}");
    ok(
        dir,
        "cert verify leaf.pem --roots ca.pem --hostname ed.example",
    );
    fails(dir, "cert verify leaf.pem --roots ed-root.pem", 1);

    // The key as an end entity: digitalSignature only.
    ok_to(
        dir,
        "pq-leaf.pem",
        "cert issue --csr k.csr --ca-cert ed-root.pem --ca-key ed-root.key",
    );
    let pq_leaf = text(ok(dir, "cert inspect pq-leaf.pem"));
    assert!(pq_leaf.contains(&algorithm_line(name)), "{pq_leaf}");
    assert!(
        pq_leaf.contains("Key usage:\n  - digitalSignature\nExtended"),
        "{pq_leaf}"
    );
    ok(
        dir,
        "cert verify pq-leaf.pem --roots ed-root.pem --hostname pq.example",
    );
}

/// An Ed25519 root `ed-root.pem` and a request `ed.csr` for an Ed25519
/// key.
fn classical_pki(dir: &Path) {
    ok(dir, "key generate -a ed25519 -o ed-root.key");
    ok_to(
        dir,
        "ed-root.pem",
        "cert self-signed -k ed-root.key -s CN=Ed\\,Root --ca",
    );
    ok(dir, "key generate -a ed25519 -o ed.key");
    ok(
        dir,
        "csr create -k ed.key -s CN=ed.example --san ed.example -o ed.csr",
    );
}

#[test]
fn slh_dsa_requests_and_certificates() {
    let tmp = TempDir::new("slh-certs");
    let dir = tmp.dir();
    classical_pki(dir);
    let chosen = SLH_DSA
        .iter()
        .filter(|(alg, _)| alg.ends_with('f') || alg.contains("f-"))
        .chain([&SLH_DSA[0], &SLH_DSA[18]]);
    let mut count = 0;
    for (alg, name) in chosen {
        ok(dir, &format!("key generate -a {alg} -o k.pem --force"));
        certificates(dir, name);
        count += 1;
    }
    assert_eq!(count, 14);
}

#[test]
fn composite_requests_and_certificates() {
    let tmp = TempDir::new("composite-certs");
    let dir = tmp.dir();
    classical_pki(dir);
    for (alg, name) in COMPOSITE {
        ok(dir, &format!("key generate -a {alg} -o k.pem --force"));
        certificates(dir, name);
    }
}

/// An SLH-DSA root, a composite intermediate and a P-256 leaf; CRLs and
/// OCSP responses signed by the SLH-DSA and composite keys.
#[test]
fn chains_crls_and_ocsp() {
    let tmp = TempDir::new("pq-chain");
    let dir = tmp.dir();
    ok(dir, "key generate -a slh-dsa-shake-128f -o root.key");
    ok(dir, "key generate -a mldsa65-ecdsa-p256-sha512 -o int.key");
    ok(dir, "key generate -o leaf.key");
    ok_to(
        dir,
        "root.pem",
        "cert self-signed -k root.key -s CN=SLH\\,Root --ca",
    );
    ok(dir, "csr create -k int.key -s CN=Composite\\,CA -o int.csr");
    ok_to(
        dir,
        "int.pem",
        "cert issue --csr int.csr --ca-cert root.pem --ca-key root.key --ca --days 100",
    );
    ok(
        dir,
        "csr create -k leaf.key -s CN=a.example --san a.example -o leaf.csr",
    );
    ok_to(
        dir,
        "leaf.pem",
        "cert issue --csr leaf.csr --ca-cert int.pem --ca-key int.key --days 30",
    );
    let report = text(ok(
        dir,
        "cert verify leaf.pem --intermediates int.pem --roots root.pem --hostname a.example",
    ));
    assert!(
        report.contains("Path:\n  - CN=a.example\n  - CN=Composite\\,CA\n  - CN=SLH\\,Root\n"),
        "{report}"
    );

    // CRLs signed by each CA key; the leaf is revoked by the composite
    // CA.
    ok(
        dir,
        "crl create --ca-cert root.pem --ca-key root.key -o root.crl",
    );
    ok(
        dir,
        "crl create --ca-cert int.pem --ca-key int.key -o int.crl",
    );
    let crl = text(ok(dir, "crl inspect root.crl --ca-cert root.pem"));
    assert_eq!(field(&crl, "Signature algorithm"), "SLH-DSA-SHAKE-128f");
    assert!(crl.contains("Signature: valid\n"), "{crl}");
    let crl = text(ok(dir, "crl inspect int.crl --ca-cert int.pem"));
    assert_eq!(
        field(&crl, "Signature algorithm"),
        "MLDSA65-ECDSA-P256-SHA512"
    );
    fails(dir, "crl inspect int.crl --ca-cert root.pem", 1);
    let line = "cert verify leaf.pem --intermediates int.pem --roots root.pem \
                --crl root.crl --crl int.crl";
    ok(dir, line);
    ok(
        dir,
        "crl create --ca-cert int.pem --ca-key int.key --revoke-cert leaf.pem -o revoked.crl",
    );
    let line = "cert verify leaf.pem --intermediates int.pem --roots root.pem \
                --crl root.crl --crl revoked.crl";
    let err = fails(dir, line, 1);
    assert!(err.contains("CertRevoked"), "{err}");

    // OCSP responses signed by the composite CA for the leaf, and by the
    // SLH-DSA root for the intermediate.
    ok(
        dir,
        "ocsp respond --cert leaf.pem --ca-cert int.pem --ca-key int.key -o good.der",
    );
    let report = text(ok(
        dir,
        "ocsp check --cert leaf.pem --issuer int.pem good.der",
    ));
    assert!(report.contains("Status: good\n"), "{report}");
    ok(
        dir,
        "ocsp respond --cert int.pem --ca-cert root.pem --ca-key root.key --status revoked -o revoked.der",
    );
    let err = fails(
        dir,
        "ocsp check --cert int.pem --issuer root.pem revoked.der",
        1,
    );
    assert!(err.contains("revoked"), "{err}");
    // A response from the wrong key does not verify.
    fails(
        dir,
        "ocsp check --cert leaf.pem --issuer root.pem good.der",
        1,
    );

    // A CA key of another algorithm than the certificate's is refused.
    let err = fails(
        dir,
        "cert issue --csr leaf.csr --ca-cert int.pem --ca-key root.key",
        2,
    );
    assert!(err.contains("is not the key of --ca-cert"), "{err}");
}

/// SLH-DSA and composite keys cannot authenticate TLS handshakes, but
/// their certificates anchor and sign the chains of keys that can.
#[test]
fn tls_end_entities_and_chains() {
    let tmp = TempDir::new("pq-tls");
    let dir = tmp.dir();
    ok(dir, "key generate -a slh-dsa-sha2-128f -o root.key");
    ok(dir, "key generate -a mldsa44-ed25519-sha512 -o int.key");
    ok(dir, "key generate -o server.key");
    ok_to(
        dir,
        "root.pem",
        "cert self-signed -k root.key -s CN=SLH\\,Root --ca",
    );
    ok(dir, "csr create -k int.key -s CN=Composite\\,CA -o int.csr");
    ok_to(
        dir,
        "int.pem",
        "cert issue --csr int.csr --ca-cert root.pem --ca-key root.key --ca",
    );
    ok(
        dir,
        "csr create -k server.key -s CN=localhost --san localhost -o server.csr",
    );
    ok_to(
        dir,
        "server.pem",
        "cert issue --csr server.csr --ca-cert int.pem --ca-key int.key",
    );
    let mut chain = std::fs::read(dir.join("server.pem")).unwrap();
    chain.extend(std::fs::read(dir.join("int.pem")).unwrap());
    std::fs::write(dir.join("chain.pem"), chain).unwrap();

    // The chain verifies in a handshake with the default provider.
    let server = Server::spawn(dir, "--once --cert chain.pem --key server.key");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem",
        server.addr
    );
    let out = run_in(dir, &line, b"over a post-quantum chain\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, b"over a post-quantum chain\n");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");

    // An SLH-DSA or composite end-entity key is refused before any
    // connection, by both sides and for raw public keys.
    let err = fails(
        dir,
        "serve --listen 127.0.0.1:0 --cert int.pem --key int.key",
        2,
    );
    assert!(
        err.contains("int.key: MLDSA44-Ed25519-SHA512 keys cannot authenticate a TLS handshake"),
        "{err}"
    );
    let err = fails(
        dir,
        "connect 127.0.0.1:9 --roots root.pem --cert root.pem --key root.key",
        2,
    );
    assert!(
        err.contains("SLH-DSA-SHA2-128f keys cannot authenticate a TLS handshake"),
        "{err}"
    );
    assert!(
        err.contains(
            "no standardised TLS signature scheme exists for them and browntls \
             implements none"
        ),
        "{err}"
    );
    let err = fails(dir, "serve --listen 127.0.0.1:0 --raw-key root.key", 2);
    assert!(err.contains("cannot authenticate a TLS handshake"), "{err}");

    // Nor can such a key be pinned as the peer's raw public key, given as
    // a public key or as a private key file, on either side.
    ok(dir, "key public root.key -o root.pub");
    ok(dir, "key public int.key -o int.pub");
    for (pinned, name) in [
        ("root.pub", "SLH-DSA-SHA2-128f"),
        ("int.pub", "MLDSA44-Ed25519-SHA512"),
        ("int.key", "MLDSA44-Ed25519-SHA512"),
    ] {
        let expected = format!("{pinned}: {name} keys cannot authenticate a TLS handshake");
        let line = format!("connect 127.0.0.1:9 --server-public-key {pinned}");
        let err = fails(dir, &line, 2);
        assert!(err.contains(&expected), "{err}");
        let line = format!(
            "serve --listen 127.0.0.1:0 --cert server.pem --key server.key \
             --client-public-key server.key --client-public-key {pinned}"
        );
        let err = fails(dir, &line, 2);
        assert!(err.contains(&expected), "{err}");
    }
}

/// The `"name": "value"` string pairs of a JSON file that holds only
/// objects, arrays and strings without escapes (splitting at quotes gives
/// the strings at odd positions).
fn string_fields(json: &str) -> Vec<(&str, &str)> {
    let parts: Vec<&str> = json.split('"').collect();
    let mut fields = Vec::new();
    let mut i = 1;
    while i + 2 < parts.len() {
        if parts[i + 1].trim() == ":" {
            fields.push((parts[i], parts[i + 2]));
            i += 4;
        } else {
            i += 2;
        }
    }
    fields
}

/// Base64 `text` as a PEM block labelled `label`.
fn pem(label: &str, text: &str) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The RFC 10073 Appendix E certificates verify as their own trust
/// anchors and name their algorithms, and their PKCS #8 keys load, match
/// the certificates and sign.
#[test]
fn rfc10073_vectors() {
    let tmp = TempDir::new("rfc10073");
    let dir = tmp.dir();
    std::fs::write(dir.join("vectors.json"), RFC10073_VECTORS).unwrap();
    let digest = text(ok(dir, "digest vectors.json"));
    assert_eq!(digest, format!("{RFC10073_SHA256}  vectors.json\n"));
    std::fs::write(dir.join("msg"), b"m").unwrap();

    let mut tests: Vec<(String, String, String)> = Vec::new();
    let mut current: Option<(String, String, String)> = None;
    for (name, value) in string_fields(RFC10073_VECTORS) {
        match name {
            "tcId" => {
                tests.extend(current.take());
                current = Some((value.to_owned(), String::new(), String::new()));
            }
            "x5c" => current.as_mut().unwrap().1 = value.to_owned(),
            "sk_pkcs8" => current.as_mut().unwrap().2 = value.to_owned(),
            _ => {}
        }
    }
    tests.extend(current);
    assert_eq!(tests.len(), 21);

    let mut composites = 0;
    for (tc_id, x5c, sk_pkcs8) in &tests {
        std::fs::write(dir.join("v.pem"), pem("CERTIFICATE", x5c)).unwrap();
        std::fs::write(dir.join("v.key"), pem("PRIVATE KEY", sk_pkcs8)).unwrap();
        let name = tc_id.strip_prefix("id-").unwrap();
        // The ML-DSA vectors read "id-ML-DSA-44".
        let report = text(ok(dir, "cert inspect v.pem"));
        assert_eq!(field(&report, "Signature algorithm"), name, "{report}");
        assert!(report.contains(&algorithm_line(name)), "{report}");
        assert!(report.contains("Self-signed: yes\n"), "{report}");
        let line = "cert verify v.pem --roots v.pem --at 2027-01-01T00:00:00Z";
        ok(dir, line);

        let key = text(ok(dir, "key inspect v.key"));
        assert_eq!(
            field(&key, "SPKI SHA-256"),
            field(&report, "SPKI SHA-256"),
            "{tc_id}"
        );
        ok(dir, "key public v.key -o v.pub --force");
        ok(dir, "key sign -k v.key msg -o v.sig --force");
        ok(dir, "key verify -k v.pub -s v.sig msg");
        if COMPOSITE.iter().any(|(_, n)| *n == name) {
            composites += 1;
        }
    }
    assert_eq!(composites, 18);
}

/// The RFC 9909 Appendix C.3 CA certificate verifies and its Appendix C.2
/// key loads, matches it and issues a certificate under it.
#[test]
fn rfc9909_vectors() {
    let tmp = TempDir::new("rfc9909");
    let dir = tmp.dir();
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join(RFC9909_DIR);
    for file in [
        "slh-dsa-sha2-128s-certificate.der",
        "slh-dsa-sha2-128s-private-key.der",
        "slh-dsa-sha2-128s-public-key.der",
    ] {
        std::fs::copy(data.join(file), dir.join(file)).unwrap();
    }
    let report = text(ok(dir, "cert inspect slh-dsa-sha2-128s-certificate.der"));
    assert_eq!(
        field(&report, "Signature algorithm"),
        "SLH-DSA-SHA2-128s",
        "{report}"
    );
    assert!(report.contains("CA: yes\n"), "{report}");
    assert!(
        report.contains("Key usage:\n  - keyCertSign\n  - cRLSign\n"),
        "{report}"
    );
    assert!(report.contains("Self-signed: yes\n"), "{report}");

    let key = text(ok(dir, "key inspect slh-dsa-sha2-128s-private-key.der"));
    let public = text(ok(dir, "key inspect slh-dsa-sha2-128s-public-key.der"));
    assert_eq!(field(&key, "SPKI SHA-256"), field(&report, "SPKI SHA-256"));
    assert_eq!(
        key.split_once('\n').map(|r| r.1),
        public.split_once('\n').map(|r| r.1)
    );
    // The key is written back as the RFC prints it.
    let der = ok(dir, "key public slh-dsa-sha2-128s-private-key.der --der");
    assert_eq!(
        der,
        std::fs::read(dir.join("slh-dsa-sha2-128s-public-key.der")).unwrap()
    );

    // A CA certificate is no end entity; it anchors a leaf it issues.
    let err = fails(
        dir,
        "cert verify slh-dsa-sha2-128s-certificate.der --roots slh-dsa-sha2-128s-certificate.der",
        1,
    );
    assert!(err.contains("CaUsedAsEndEntity"), "{err}");
    ok(dir, "key generate -o leaf.key");
    ok(
        dir,
        "csr create -k leaf.key -s CN=a.example --san a.example -o leaf.csr",
    );
    ok_to(
        dir,
        "leaf.pem",
        "cert issue --csr leaf.csr --ca-cert slh-dsa-sha2-128s-certificate.der \
         --ca-key slh-dsa-sha2-128s-private-key.der --days 30",
    );
    ok(
        dir,
        "cert verify leaf.pem --roots slh-dsa-sha2-128s-certificate.der --hostname a.example",
    );
}

/// `key generate --help` and the completion scripts list every name.
#[test]
fn names_in_help_and_completions() {
    let tmp = TempDir::new("pq-names");
    let dir = tmp.dir();
    let help = text(ok(dir, "key generate --help"));
    let bash = text(ok(dir, "completions bash"));
    for (alg, _) in SLH_DSA.iter().chain(&COMPOSITE) {
        assert!(help.contains(&format!("- {alg}:")), "{alg}");
        assert!(bash.contains(alg), "{alg}");
    }
    let err = fails(dir, "key generate -a slh-dsa-sha2-128x", 2);
    assert!(err.contains("invalid value"), "{err}");
}
