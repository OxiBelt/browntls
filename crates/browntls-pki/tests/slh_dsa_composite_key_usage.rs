//! Key usage of SLH-DSA (RFC 9909 §6, pure and HashSLH-DSA) and composite
//! ML-DSA (RFC 10073 §5.2) certificates in path validation: the rule of
//! RFC 9881 §5 for ML-DSA, applied to these keys too. A present `keyUsage`
//! must assert at least one of digitalSignature, nonRepudiation,
//! keyCertSign and cRLSign, and none of keyEncipherment, dataEncipherment,
//! keyAgreement, encipherOnly and decipherOnly; checked for the end entity
//! and intermediates, not for trust anchors. ECDSA certificates with the
//! same bits keep the RFC 5280 behaviour.
//!
//! SLH-DSA keys are SLH-DSA-SHA2-128f (the fast parameter set) and sign as
//! little as possible: an intermediate's end entity is signed once per
//! intermediate key, since its `keyUsage` does not change the end entity.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/composite.rs"]
mod composite;
#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/slh_dsa.rs"]
mod slh_dsa;
#[path = "common/x509_builder.rs"]
mod x509;

use browntls_pki::{
    CertificateDer, Error, KeyUsage, SignatureVerificationAlgorithm, anchor_from_trusted_cert,
};
use common::{ALGS, NOW};
use composite::CompositeKey;
use ml_dsa::{Key, ML_DSA_ALGS, Set};
use slh_dsa::{SLH_DSA_ALGS, Slh, SlhKey};
use x509::{CertSpec, SignKey, ku};

const ALLOWED: [u8; 4] = [
    ku::DIGITAL_SIGNATURE,
    ku::NON_REPUDIATION,
    ku::KEY_CERT_SIGN,
    ku::CRL_SIGN,
];
const FORBIDDEN: [u8; 5] = [
    ku::KEY_ENCIPHERMENT,
    ku::DATA_ENCIPHERMENT,
    ku::KEY_AGREEMENT,
    ku::ENCIPHER_ONLY,
    ku::DECIPHER_ONLY,
];

/// Every single bit, no bit at all, combinations around the rule, all
/// bits, and an absent extension (`None`).
fn cases() -> Vec<Option<Vec<u8>>> {
    let mut cases: Vec<Option<Vec<u8>>> = (0..9).map(|bit| Some(vec![bit])).collect();
    cases.extend(
        [
            vec![],
            ALLOWED.to_vec(),
            vec![ku::KEY_CERT_SIGN, ku::CRL_SIGN],
            vec![ku::DIGITAL_SIGNATURE, ku::KEY_ENCIPHERMENT],
            vec![ku::DIGITAL_SIGNATURE, ku::KEY_AGREEMENT, ku::ENCIPHER_ONLY],
            vec![ku::KEY_CERT_SIGN, ku::CRL_SIGN, ku::KEY_AGREEMENT],
            vec![ku::KEY_CERT_SIGN, ku::DATA_ENCIPHERMENT],
            vec![ku::KEY_CERT_SIGN, ku::ENCIPHER_ONLY],
            vec![ku::KEY_CERT_SIGN, ku::DECIPHER_ONLY],
            vec![ku::NON_REPUDIATION, ku::DECIPHER_ONLY],
            (0..9).collect(),
        ]
        .into_iter()
        .map(Some),
    );
    cases.push(None);
    cases
}

/// RFC 9909 §6 and RFC 10073 §5.2 (the RFC 9881 §5 rule).
fn signature_only_permits(bits: &Option<Vec<u8>>) -> bool {
    bits.as_ref().is_none_or(|bits| {
        bits.iter().any(|b| ALLOWED.contains(b)) && !bits.iter().any(|b| FORBIDDEN.contains(b))
    })
}

/// RFC 5280 §6.1.4 (n): an issuer's `keyUsage`, when present, asserts
/// keyCertSign.
fn issuer_permits(bits: &Option<Vec<u8>>) -> bool {
    bits.as_ref()
        .is_none_or(|bits| bits.contains(&ku::KEY_CERT_SIGN))
}

fn algs() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut algs: Vec<_> = ALGS
        .iter()
        .chain(ML_DSA_ALGS)
        .chain(SLH_DSA_ALGS)
        .copied()
        .collect();
    algs.extend(composite::composite_algs());
    algs
}

fn verify_algs(
    ee: &[u8],
    intermediates: &[Vec<u8>],
    root: &[u8],
    algs: &[&dyn SignatureVerificationAlgorithm],
) -> Result<(), Error> {
    let root = CertificateDer::from(root);
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let ints: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(&c[..]))
        .collect();
    common::verify(
        &CertificateDer::from(ee),
        &ints,
        &anchors,
        algs,
        NOW,
        KeyUsage::server_auth(),
        None,
        None,
    )
}

fn verify(ee: &[u8], intermediates: &[Vec<u8>], root: &[u8]) -> Result<(), Error> {
    verify_algs(ee, intermediates, root, &algs())
}

fn describe(bits: &Option<Vec<u8>>) -> String {
    match bits {
        None => "absent".into(),
        Some(bits) => format!(
            "{:?}",
            bits.iter()
                .map(|&b| ku::NAMES[usize::from(b)])
                .collect::<Vec<_>>()
        ),
    }
}

/// A subject key under test and whether the rule applies to it.
struct Subject {
    key: Box<dyn SignKey>,
    name: &'static str,
    signature_only: bool,
}

/// Pure SLH-DSA, HashSLH-DSA, composite ML-DSA, and ECDSA P-256 as the
/// control.
fn subjects(label: &str) -> Vec<Subject> {
    vec![
        Subject {
            key: Box::new(SlhKey::new(Slh::Sha2_128f, label)),
            name: "SLH-DSA-SHA2-128f",
            signature_only: true,
        },
        Subject {
            key: Box::new(SlhKey::new(Slh::HashSha2_128f, label)),
            name: "HashSLH-DSA-SHA2-128f-SHA256",
            signature_only: true,
        },
        Subject {
            key: Box::new(CompositeKey::mldsa44_p256(label)),
            name: "MLDSA44-ECDSA-P256-SHA256",
            signature_only: true,
        },
        Subject {
            key: Box::new(Key::p256()),
            name: "ECDSA P-256",
            signature_only: false,
        },
    ]
}

#[test]
fn end_entity_key_usage() {
    let root = Key::ml_dsa(Set::MlDsa65, "root");
    let root_cert = CertSpec::ca("root", "root", &root).sign(&root);
    for subject in subjects("ee") {
        for bits in cases() {
            let cert = CertSpec::ee("end entity", "root", subject.key.as_ref())
                .key_usage(bits.as_deref())
                .sign(&root);
            // An ECDSA end entity's key usage is left to the protocol layer.
            let expected = if !subject.signature_only || signature_only_permits(&bits) {
                Ok(())
            } else {
                Err(Error::KeyUsageNotPermittedForPublicKey)
            };
            assert_eq!(
                verify(&cert, &[], &root_cert),
                expected,
                "{} {}",
                subject.name,
                describe(&bits)
            );
        }
    }
}

#[test]
fn intermediate_key_usage() {
    let root = Key::ml_dsa(Set::MlDsa87, "root");
    let root_cert = CertSpec::ca("root", "root", &root).sign(&root);
    let ee = Key::ml_dsa(Set::MlDsa44, "ee");
    for subject in subjects("intermediate") {
        let int_key = subject.key.as_ref();
        // Signed once: the intermediate's keyUsage does not enter it.
        let ee_cert = CertSpec::ee("end entity", "intermediate", &ee).sign(int_key);
        for bits in cases() {
            let int_cert = CertSpec::ca("intermediate", "root", int_key)
                .key_usage(bits.as_deref())
                .sign(&root);
            // The signature-only rule is checked before the issuer's
            // keyCertSign.
            let expected = if subject.signature_only && !signature_only_permits(&bits) {
                Err(Error::KeyUsageNotPermittedForPublicKey)
            } else if !issuer_permits(&bits) {
                Err(Error::IssuerNotCertSigner)
            } else {
                Ok(())
            };
            assert_eq!(
                verify(&ee_cert, &[int_cert], &root_cert),
                expected,
                "{} {}",
                subject.name,
                describe(&bits)
            );
        }
    }
}

#[test]
fn trust_anchor_key_usage_is_not_consulted() {
    // A trust anchor is reduced to its subject, key and name constraints,
    // so its keyUsage, even one RFC 9909 or RFC 10073 forbids, plays no
    // part.
    let ee = Key::ml_dsa(Set::MlDsa44, "ee");
    for subject in subjects("root") {
        let root = subject.key.as_ref();
        let root_cert = CertSpec::ca("root", "root", root)
            .key_usage(Some(&[ku::KEY_AGREEMENT]))
            .sign(root);
        let ee_cert = CertSpec::ee("end entity", "root", &ee).sign(root);
        assert_eq!(
            verify(&ee_cert, &[], &root_cert),
            Ok(()),
            "{}",
            subject.name
        );
    }
}

#[test]
fn key_usage_rule_applies_without_the_algorithms() {
    // The rule depends on the certificate alone, so it is reported even
    // when no SLH-DSA or composite algorithm is supplied, and ranks above
    // an unsupported signature algorithm.
    let root = Key::ml_dsa(Set::MlDsa65, "root");
    let root_cert = CertSpec::ca("root", "root", &root).sign(&root);
    let int_root = SlhKey::new(Slh::HashSha2_128f, "root");
    let int_root_cert = CertSpec::ca("root", "root", &int_root).sign(&root);
    for subject in subjects("ee").into_iter().filter(|s| s.signature_only) {
        let cert = CertSpec::ee("end entity", "root", subject.key.as_ref())
            .key_usage(Some(&[ku::DIGITAL_SIGNATURE, ku::KEY_ENCIPHERMENT]))
            .sign(&root);
        assert_eq!(
            verify_algs(&cert, &[], &root_cert, ALGS),
            Err(Error::KeyUsageNotPermittedForPublicKey),
            "{}",
            subject.name
        );
        // With an allowed keyUsage, the same certificate under an issuer
        // whose algorithm is not supplied is unsupported instead.
        let cert = CertSpec::ee("end entity", "root", subject.key.as_ref()).sign(&int_root);
        assert_eq!(
            verify_algs(&cert, &[], &int_root_cert, ALGS),
            Err(Error::UnsupportedSignatureAlgorithm),
            "{}",
            subject.name
        );
    }
}

#[test]
fn rule_applies_whatever_the_parameters() {
    // A key whose algorithm carries parameters RFC 9909 and RFC 10073
    // forbid matches no verification algorithm, but is still a
    // signature-only key for the keyUsage rule.
    let root = Key::ml_dsa(Set::MlDsa65, "root");
    let root_cert = CertSpec::ca("root", "root", &root).sign(&root);
    for subject in subjects("ee").into_iter().filter(|s| s.signature_only) {
        let key = subject.key.as_ref();
        let null = [key.key_alg().as_bytes(), &[0x05, 0x00]].concat();
        for (bits, expected) in [
            (&[ku::DIGITAL_SIGNATURE][..], Ok(())),
            (
                &[ku::KEY_AGREEMENT],
                Err(Error::KeyUsageNotPermittedForPublicKey),
            ),
        ] {
            let mut spec = CertSpec::ee("end entity", "root", key).key_usage(Some(bits));
            spec.spki = x509::spki(&null, &key.public_key());
            assert_eq!(
                verify(&spec.sign(&root), &[], &root_cert),
                expected,
                "{}",
                subject.name
            );
        }
    }
}
