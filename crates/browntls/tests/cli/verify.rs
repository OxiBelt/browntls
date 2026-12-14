//! `browntls cert verify` and `browntls crl` end to end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use common::{TempDir, fails, ok, text};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SerialNumber, date_time_ymd,
};

/// Writes the standard output of `line` to `name` in `dir`.
fn ok_to(dir: &Path, name: &str, line: &str) {
    std::fs::write(dir.join(name), ok(dir, line)).unwrap();
}

/// A root, an intermediate and a leaf for example.com, with keys.
fn pki(dir: &Path) {
    ok(dir, "key generate -a ed25519 -o root.key");
    ok(dir, "key generate -a p384 -o int.key");
    ok(dir, "key generate -o leaf.key");
    ok(dir, "key generate -o client.key");
    ok_to(
        dir,
        "root.pem",
        "cert self-signed -k root.key -s CN=Root --ca --days 3650",
    );
    ok(dir, "csr create -k int.key -s CN=Intermediate -o int.csr");
    ok_to(
        dir,
        "int.pem",
        "cert issue --csr int.csr --ca-cert root.pem --ca-key root.key --ca --path-len 0 --days 1000",
    );
    ok(
        dir,
        "csr create -k leaf.key -s CN=example.com --san example.com,192.0.2.7 -o leaf.csr",
    );
    ok_to(
        dir,
        "leaf.pem",
        "cert issue --csr leaf.csr --ca-cert int.pem --ca-key int.key --days 30",
    );
    ok(dir, "csr create -k client.key -s CN=client -o client.csr");
    ok_to(
        dir,
        "client.pem",
        "cert issue --csr client.csr --ca-cert int.pem --ca-key int.key --ext-key-usage client",
    );
    let mut chain = std::fs::read(dir.join("leaf.pem")).unwrap();
    chain.extend(std::fs::read(dir.join("int.pem")).unwrap());
    std::fs::write(dir.join("chain.pem"), chain).unwrap();
}

#[test]
fn paths_names_and_purposes() {
    let tmp = TempDir::new("verify");
    let dir = tmp.dir();
    pki(dir);

    let report = text(ok(
        dir,
        "cert verify chain.pem --roots root.pem --hostname example.com",
    ));
    assert!(report.starts_with("Status: OK\n"), "{report}");
    assert!(
        report.contains("Path:\n  - CN=example.com\n  - CN=Intermediate\n  - CN=Root\n"),
        "{report}"
    );
    ok(
        dir,
        "cert verify leaf.pem --roots root.pem --intermediates int.pem --hostname 192.0.2.7",
    );

    // Without the intermediate, or with another root, there is no path.
    let err = fails(dir, "cert verify leaf.pem --roots root.pem", 1);
    assert!(err.contains("UnknownIssuer"), "{err}");
    let err = fails(
        dir,
        "cert verify chain.pem --roots int.pem --roots leaf.pem --hostname nope.example",
        1,
    );
    assert!(err.contains("verification failed"), "{err}");
    let err = fails(
        dir,
        "cert verify chain.pem --roots root.pem --hostname www.example.com",
        1,
    );
    assert!(err.contains("CertNotValidForName"), "{err}");

    // A client certificate is no server certificate.
    let err = fails(
        dir,
        "cert verify client.pem --roots root.pem --intermediates int.pem",
        1,
    );
    assert!(
        err.contains("RequiredEkuNotFound") || err.contains("Eku"),
        "{err}"
    );
    ok(
        dir,
        "cert verify client.pem --roots root.pem --intermediates int.pem --purpose client",
    );

    // Validity is checked at the chosen time.
    let err = fails(
        dir,
        "cert verify chain.pem --roots root.pem --at 2100-01-01T00:00:00Z",
        1,
    );
    assert!(err.contains("Expired"), "{err}");
    fails(
        dir,
        "cert verify chain.pem --roots root.pem --at 2026-02-30T00:00:00Z",
        2,
    );

    let json = text(ok(
        dir,
        "cert verify chain.pem --roots root.pem --format json",
    ));
    assert!(
        json.contains("\"path\":[\"CN=example.com\",\"CN=Intermediate\",\"CN=Root\"]"),
        "{json}"
    );
}

#[test]
fn revocation() {
    let tmp = TempDir::new("crl");
    let dir = tmp.dir();
    pki(dir);

    ok(
        dir,
        "crl create --ca-cert int.pem --ca-key int.key --revoke-cert client.pem --revoke 00:0f,0F -o int.crl",
    );
    ok(
        dir,
        "crl create --ca-cert root.pem --ca-key root.key -o root.crl",
    );
    let report = text(ok(dir, "crl inspect int.crl --ca-cert int.pem"));
    assert!(report.starts_with("Issuer: CN=Intermediate\n"), "{report}");
    assert!(report.contains("Signature: valid\n"), "{report}");
    // 00:0f and 0F are the same serial number, listed once.
    assert_eq!(report.matches("Serial: 0F\n").count(), 1, "{report}");
    let err = fails(dir, "crl inspect int.crl --ca-cert root.pem", 1);
    assert!(err.contains("does not verify"), "{err}");

    // The leaf is not listed; with both CRLs the whole chain is covered.
    let report = text(ok(
        dir,
        "cert verify chain.pem --roots root.pem --crl int.crl --crl root.crl",
    ));
    assert!(
        report.contains("Revocation: not revoked (every certificate below"),
        "{report}"
    );
    // Only the intermediate's CRL: the intermediate's status is unknown.
    let err = fails(
        dir,
        "cert verify chain.pem --roots root.pem --crl int.crl",
        1,
    );
    assert!(err.contains("UnknownRevocationStatus"), "{err}");
    ok(
        dir,
        "cert verify chain.pem --roots root.pem --crl int.crl --crl-depth end-entity",
    );
    let report = text(ok(
        dir,
        "cert verify chain.pem --roots root.pem --crl int.crl --allow-unknown-status",
    ));
    assert!(report.contains("(unknown status allowed)"), "{report}");

    // The client certificate is revoked.
    let line = "cert verify client.pem --roots root.pem --intermediates int.pem --purpose client \
                --crl int.crl --crl root.crl";
    let err = fails(dir, line, 1);
    assert!(err.contains("CertRevoked"), "{err}");

    // Refusals: a key that is not the CA's, and bad serial numbers.
    let err = fails(dir, "crl create --ca-cert int.pem --ca-key root.key", 2);
    assert!(err.contains("not the key of"), "{err}");
    fails(
        dir,
        "crl create --ca-cert int.pem --ca-key int.key --revoke 00",
        2,
    );
    fails(
        dir,
        "crl create --ca-cert int.pem --ca-key int.key --revoke xyz",
        2,
    );
    let err = fails(
        dir,
        "crl create --ca-cert root.pem --ca-key root.key --revoke-cert client.pem",
        2,
    );
    assert!(err.contains("not issued by"), "{err}");
    // A key whose certificate does not assert cRLSign (RFC 10007).
    let err = fails(dir, "crl create --ca-cert leaf.pem --ca-key leaf.key", 2);
    assert!(err.contains("cRLSign"), "{err}");

    // OpenSSL agrees, where it is installed.
    let openssl = |args: &[&str]| {
        std::process::Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .ok()
    };
    if let Some(out) = openssl(&["crl", "-in", "int.crl", "-noout", "-CAfile", "int.pem"]) {
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && msg.contains("verify OK"), "{msg}");
    }
}

#[test]
fn crl_revoke_cert_requires_ca_signature() {
    let tmp = TempDir::new("crl-input-signature");
    let dir = tmp.dir();

    let ca_params = || {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Target-CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    };
    let target_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(dir.join("target.key"), target_key.serialize_pem()).unwrap();
    let target_ca = ca_params().self_signed(&target_key).unwrap();
    std::fs::write(dir.join("target.pem"), target_ca.pem()).unwrap();
    let target_issuer = Issuer::new(ca_params(), target_key);

    let attacker_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let attacker_ca = ca_params().self_signed(&attacker_key).unwrap();
    std::fs::write(dir.join("attacker.pem"), attacker_ca.pem()).unwrap();
    let attacker_issuer = Issuer::new(ca_params(), attacker_key);

    let serial = SerialNumber::from_slice(&[0x53, 0xa0, 0x0e, 0x91]);
    let leaf_params = |name: &str, serial: SerialNumber| {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.serial_number = Some(serial);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params
    };
    let victim_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(dir.join("victim.key"), victim_key.serialize_pem()).unwrap();
    let victim = leaf_params("victim.example", serial.clone())
        .signed_by(&victim_key, &target_issuer)
        .unwrap();
    std::fs::write(dir.join("victim.pem"), victim.pem()).unwrap();
    let forged_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let forged = leaf_params("attacker.example", serial)
        .signed_by(&forged_key, &attacker_issuer)
        .unwrap();
    std::fs::write(dir.join("forged.pem"), forged.pem()).unwrap();

    ok(dir, "cert verify victim.pem --roots target.pem");
    ok(dir, "cert verify forged.pem --roots attacker.pem");
    let err = fails(dir, "cert verify forged.pem --roots target.pem", 1);
    assert!(err.contains("InvalidSignatureForPublicKey"), "{err}");
    let command = "crl create --ca-cert target.pem --ca-key target.key";
    let err = fails(
        dir,
        &format!("{command} --revoke-cert forged.pem -o forged.crl"),
        2,
    );
    assert!(
        err.contains("forged.pem") && err.contains("InvalidSignatureForPublicKey"),
        "{err}"
    );
    assert!(!dir.join("forged.crl").exists());

    let mut tampered = victim.der().as_ref().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(dir.join("tampered.der"), tampered).unwrap();
    let err = fails(
        dir,
        &format!("{command} --revoke-cert tampered.der -o tampered.crl"),
        2,
    );
    assert!(err.contains("InvalidSignatureForPublicKey"), "{err}");
    assert!(!dir.join("tampered.crl").exists());

    std::fs::write(
        dir.join("mixed.pem"),
        format!("{}{}", victim.pem(), forged.pem()),
    )
    .unwrap();
    fails(
        dir,
        &format!("{command} --revoke-cert mixed.pem -o mixed.crl"),
        2,
    );
    assert!(!dir.join("mixed.crl").exists());

    ok(
        dir,
        "cert unsigned -k victim.key -s CN=Target-CA -o unsigned.pem",
    );
    let err = fails(
        dir,
        &format!("{command} --revoke-cert unsigned.pem -o unsigned.crl"),
        2,
    );
    assert!(err.contains("UnsupportedSignatureAlgorithm"), "{err}");
    assert!(!dir.join("unsigned.crl").exists());

    let mut expired_params = leaf_params(
        "expired.example",
        SerialNumber::from_slice(&[0x35, 0x10, 0x78, 0x25]),
    );
    expired_params.not_before = date_time_ymd(2010, 1, 1);
    expired_params.not_after = date_time_ymd(2011, 1, 1);
    let expired = expired_params
        .signed_by(&victim_key, &target_issuer)
        .unwrap();
    std::fs::write(dir.join("expired.pem"), expired.pem()).unwrap();
    let err = fails(dir, "cert verify expired.pem --roots target.pem", 1);
    assert!(err.contains("CertExpired"), "{err}");
    ok(
        dir,
        &format!("{command} --revoke-cert victim.pem --revoke-cert expired.pem -o valid.crl"),
    );
    let report = text(ok(dir, "crl inspect valid.crl --ca-cert target.pem"));
    assert!(report.contains("Serial: 53:A0:0E:91"), "{report}");
    assert!(report.contains("Serial: 35:10:78:25"), "{report}");
}

#[test]
fn every_signature_algorithm_verifies() {
    let tmp = TempDir::new("algs");
    let dir = tmp.dir();
    ok(dir, "key generate -o leaf.key");
    ok(dir, "csr create -k leaf.key -s CN=a.example -o leaf.csr");
    let algs = [
        "p256",
        "p384",
        "p521",
        "ed25519",
        "ed448",
        "rsa",
        "rsa-pss",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
    ];
    for alg in algs {
        ok(
            dir,
            &format!("key generate -a {alg} --bits 2048 -o ca.key --force"),
        );
        ok_to(dir, "ca.pem", "cert self-signed -k ca.key -s CN=CA --ca");
        ok_to(
            dir,
            "leaf.pem",
            "cert issue --csr leaf.csr --ca-cert ca.pem --ca-key ca.key",
        );
        ok(
            dir,
            "cert verify leaf.pem --roots ca.pem --hostname a.example",
        );
        ok(
            dir,
            "crl create --ca-cert ca.pem --ca-key ca.key --revoke-cert leaf.pem -o ca.crl --force",
        );
        // RSA keys sign with PSS as well.
        if alg == "rsa" {
            let line = "cert issue --csr leaf.csr --ca-cert ca.pem --ca-key ca.key --rsa-padding pss --hash sha512";
            ok_to(dir, "pss.pem", line);
            ok(dir, "cert verify pss.pem --roots ca.pem");
        }
    }
}

#[test]
fn unsigned_trust_anchor() {
    let tmp = TempDir::new("unsigned");
    let dir = tmp.dir();
    ok(dir, "key generate -a p384 -o root.key");
    ok(dir, "key public root.key -o root.pub");
    ok(dir, "key generate -o leaf.key");
    ok_to(dir, "root.pem", "cert unsigned -k root.pub -s CN=Root --ca");
    ok_to(
        dir,
        "placeholder.pem",
        "cert unsigned -k root.key -s CN=Root --ca --placeholder-issuer",
    );
    for (file, issuer) in [
        ("root.pem", "Issuer: CN=Root\n"),
        ("placeholder.pem", "Issuer: 1.3.6.1.5.5.7.25.1=\n"),
    ] {
        let report = text(ok(dir, &format!("cert inspect {file}")));
        for line in [
            issuer,
            "Signature algorithm: unsigned (RFC 9925)\n",
            "Unsigned: yes\n",
            "Self-signed: no\n",
        ] {
            assert!(report.contains(line), "{line}\n{report}");
        }
        assert!(!report.contains("Authority key ID"), "{report}");
    }

    // The anchor's key issues; the path ends at the unsigned anchor,
    // whose own (empty) signature is never checked.
    ok(
        dir,
        "csr create -k leaf.key -s CN=example.com --san example.com -o leaf.csr",
    );
    ok_to(
        dir,
        "leaf.pem",
        "cert issue --csr leaf.csr --ca-cert root.pem --ca-key root.key",
    );
    for roots in ["root.pem", "placeholder.pem"] {
        let report = text(ok(
            dir,
            &format!("cert verify leaf.pem --roots {roots} --hostname example.com"),
        ));
        assert!(report.contains("CN=Root"), "{report}");
    }

    // An unsigned certificate is never accepted as part of a path: as an
    // end entity whose issuer is the anchor, it fails on its signature.
    ok_to(
        dir,
        "self.pem",
        "cert unsigned -k leaf.key -s CN=Root --san example.com",
    );
    let err = fails(
        dir,
        "cert verify self.pem --roots root.pem --hostname example.com",
        1,
    );
    assert!(err.contains("UnsupportedSignatureAlgorithm"), "{err}");

    // An empty subject is not repeated as the issuer (RFC 9925 §3.2).
    ok_to(
        dir,
        "nameless.pem",
        "cert unsigned -k leaf.key --san example.com",
    );
    let report = text(ok(dir, "cert inspect nameless.pem"));
    assert!(report.contains("Issuer: 1.3.6.1.5.5.7.25.1=\n"), "{report}");

    // A wrong key file is refused before anything is written.
    std::fs::write(dir.join("junk.key"), b"not a key").unwrap();
    fails(dir, "cert unsigned -k junk.key -s CN=x", 2);
}
