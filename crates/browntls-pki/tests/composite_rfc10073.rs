//! The RFC 10073 Appendix E test vectors (`tests/data/rfc10073/`, see
//! `tests/data/README.md`): every `x5c` certificate (the eighteen
//! composite ML-DSA ones and the three pure ML-DSA ones) parses with the
//! RFC 10073 or RFC 9881 identifier as its key and signature algorithm,
//! and carries the vector's `pk`. Each self-signature whose components the
//! dev-dependencies verify (fourteen composites: all but brainpool, Ed448
//! and P-521; and the ML-DSA ones) verifies with the test-only composite
//! verifier of `common/composite.rs`, through `SignedData` and as a
//! self-issued trust anchor through path validation, and the vector's
//! signature `s` over `m` verifies too. The other four are checked for
//! parsing and identifiers only: the providers' own tests verify them.
//!
//! `crates/browntls-crypto/tests/data/rfc10073/testvectors.json` is an
//! identical copy (same SHA-256) that the `browntls-crypto` tests use.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/composite.rs"]
mod composite;
#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/x509_builder.rs"]
mod x509;

use browntls_pki::extensions::KeyUsageBit;
use browntls_pki::{
    AlgorithmIdentifier, Cert, CertificateDer, Error, KeyUsage, SignatureVerificationAlgorithm,
    UnixTime, alg_id, anchor_from_trusted_cert,
};
use common::{ALGS, secs};
use ml_dsa::{ML_DSA_ALGS, Set};
use sha2::Digest as _;

const VECTORS: &str = include_str!("data/rfc10073/testvectors.json");

/// SHA-256 of `src/testvectors.json` at lamps-wg/draft-composite-sigs
/// commit f0627ab34acfe1aee0abce4bee91ed2b577eab76 (the RFC's
/// `[TestVectors]`).
const VECTORS_SHA256: &str = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0";

/// 2027-01-01T00:00:00Z, inside the certificates' validity period
/// (2026-01-06 to 2036-01-07).
const TIME: UnixTime = secs(1_798_761_600);

/// Every `tcId` with its identifier, in the file's order.
const IDS: [(&str, AlgorithmIdentifier); 21] = [
    ("id-ML-DSA-44", alg_id::ML_DSA_44),
    ("id-ML-DSA-65", alg_id::ML_DSA_65),
    ("id-ML-DSA-87", alg_id::ML_DSA_87),
    (
        "id-MLDSA44-RSA2048-PSS-SHA256",
        alg_id::MLDSA44_RSA2048_PSS_SHA256,
    ),
    (
        "id-MLDSA44-RSA2048-PKCS15-SHA256",
        alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
    ),
    ("id-MLDSA44-Ed25519-SHA512", alg_id::MLDSA44_ED25519_SHA512),
    (
        "id-MLDSA44-ECDSA-P256-SHA256",
        alg_id::MLDSA44_ECDSA_P256_SHA256,
    ),
    (
        "id-MLDSA65-RSA3072-PSS-SHA512",
        alg_id::MLDSA65_RSA3072_PSS_SHA512,
    ),
    (
        "id-MLDSA65-RSA3072-PKCS15-SHA512",
        alg_id::MLDSA65_RSA3072_PKCS15_SHA512,
    ),
    (
        "id-MLDSA65-RSA4096-PSS-SHA512",
        alg_id::MLDSA65_RSA4096_PSS_SHA512,
    ),
    (
        "id-MLDSA65-RSA4096-PKCS15-SHA512",
        alg_id::MLDSA65_RSA4096_PKCS15_SHA512,
    ),
    (
        "id-MLDSA65-ECDSA-P256-SHA512",
        alg_id::MLDSA65_ECDSA_P256_SHA512,
    ),
    (
        "id-MLDSA65-ECDSA-P384-SHA512",
        alg_id::MLDSA65_ECDSA_P384_SHA512,
    ),
    (
        "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        alg_id::MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
    ),
    ("id-MLDSA65-Ed25519-SHA512", alg_id::MLDSA65_ED25519_SHA512),
    (
        "id-MLDSA87-ECDSA-P384-SHA512",
        alg_id::MLDSA87_ECDSA_P384_SHA512,
    ),
    (
        "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
        alg_id::MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
    ),
    ("id-MLDSA87-Ed448-SHAKE256", alg_id::MLDSA87_ED448_SHAKE256),
    (
        "id-MLDSA87-RSA3072-PSS-SHA512",
        alg_id::MLDSA87_RSA3072_PSS_SHA512,
    ),
    (
        "id-MLDSA87-RSA4096-PSS-SHA512",
        alg_id::MLDSA87_RSA4096_PSS_SHA512,
    ),
    (
        "id-MLDSA87-ECDSA-P521-SHA512",
        alg_id::MLDSA87_ECDSA_P521_SHA512,
    ),
];

/// Standard Base64 with padding (RFC 4648 §4), as the vectors use it.
fn base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = text.as_bytes();
    assert_eq!(text.len() % 4, 0);
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for chunk in text.chunks(4) {
        let mut acc = 0u32;
        let mut pad = 0;
        for &c in chunk {
            acc <<= 6;
            if c == b'=' {
                pad += 1;
            } else {
                assert_eq!(pad, 0, "padding inside the text");
                acc |= ALPHABET.iter().position(|&a| a == c).expect("Base64") as u32;
            }
        }
        out.extend_from_slice(&acc.to_be_bytes()[1..4 - pad]);
    }
    out
}

struct Vector {
    tc_id: String,
    alg: AlgorithmIdentifier,
    pk: Vec<u8>,
    cert: CertificateDer<'static>,
    s: Vec<u8>,
    s_with_context: Vec<u8>,
}

struct Vectors {
    m: Vec<u8>,
    ctx: Vec<u8>,
    tests: Vec<Vector>,
}

fn vectors() -> Vectors {
    let json: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let field = |value: &serde_json::Value, name: &str| base64(value[name].as_str().unwrap());
    let tests = json["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|test| {
            let tc_id = test["tcId"].as_str().unwrap().to_owned();
            let alg = IDS
                .iter()
                .find(|(name, _)| *name == tc_id)
                .unwrap_or_else(|| panic!("unknown tcId {tc_id}"))
                .1;
            Vector {
                alg,
                pk: field(test, "pk"),
                cert: CertificateDer::from(field(test, "x5c")),
                s: field(test, "s"),
                s_with_context: field(test, "sWithContext"),
                tc_id,
            }
        })
        .collect();
    Vectors {
        m: field(&json, "m"),
        ctx: field(&json, "ctx"),
        tests,
    }
}

/// The verification algorithm for an identifier, if the dev-dependencies
/// verify it.
fn verifier(alg: AlgorithmIdentifier) -> Option<&'static dyn SignatureVerificationAlgorithm> {
    if let Some(composite) = composite::by_id(alg.as_bytes()) {
        return Some(composite);
    }
    ML_DSA_ALGS
        .iter()
        .copied()
        .find(|a| a.signature_alg_id() == alg)
}

/// Every classical, ML-DSA and composite test algorithm.
fn all_algs() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut algs: Vec<_> = ALGS.iter().chain(ML_DSA_ALGS).copied().collect();
    algs.extend(composite::composite_algs());
    algs
}

#[test]
fn vector_file_is_the_recorded_one() {
    assert_eq!(
        hex::encode(sha2::Sha256::digest(VECTORS.as_bytes())),
        VECTORS_SHA256
    );
    let v = vectors();
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(
        v.ctx,
        b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
    );
    let names: Vec<&str> = v.tests.iter().map(|t| t.tc_id.as_str()).collect();
    let expected: Vec<&str> = IDS.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, expected);
}

#[test]
fn certificates_parse_with_the_new_identifiers() {
    for v in vectors().tests {
        let cert = Cert::try_from(&v.cert).unwrap_or_else(|e| panic!("{}: {e:?}", v.tc_id));
        // The SPKI: the identifier with absent parameters and the raw `pk`.
        let spki = x509::spki(v.alg.as_bytes(), &v.pk);
        assert_eq!(cert.subject_public_key_info().as_ref(), spki, "{}", v.tc_id);
        // The signature algorithm, in both fields (the parser checks they
        // agree).
        assert_eq!(
            cert.signed_data().algorithm(),
            v.alg.as_bytes(),
            "{}",
            v.tc_id
        );
        // A self-signed end entity named after its algorithm, with
        // keyUsage digitalSignature alone.
        assert_eq!(cert.issuer(), cert.subject(), "{}", v.tc_id);
        let cn = v.tc_id.as_bytes();
        assert!(
            cert.subject().windows(cn.len()).any(|w| w == cn),
            "{}",
            v.tc_id
        );
        assert!(cert.basic_constraints().is_none_or(|bc| !bc.ca));
        let ku = cert.key_usage().unwrap();
        for bit in KeyUsageBit::ALL {
            assert_eq!(
                ku.contains(bit),
                bit == KeyUsageBit::DigitalSignature,
                "{} {bit:?}",
                v.tc_id
            );
        }
        assert!(cert.not_before() <= TIME && TIME <= cert.not_after());
        // The ML-DSA component leads the composite key and signature.
        let set = [
            (alg_id::ML_DSA_44, Set::MlDsa44),
            (alg_id::ML_DSA_65, Set::MlDsa65),
            (alg_id::ML_DSA_87, Set::MlDsa87),
        ];
        let ml_dsa = v.tc_id.split('-').nth(1).unwrap();
        let set = match ml_dsa {
            "ML" => set.iter().find(|(id, _)| *id == v.alg).unwrap().1,
            "MLDSA44" => Set::MlDsa44,
            "MLDSA65" => Set::MlDsa65,
            "MLDSA87" => Set::MlDsa87,
            other => panic!("{other}"),
        };
        assert!(v.pk.len() >= set.public_key_len(), "{}", v.tc_id);
        assert!(v.s.len() >= set.signature_len(), "{}", v.tc_id);
        assert!(
            cert.signed_data().signature().len() >= set.signature_len(),
            "{}",
            v.tc_id
        );
    }
}

#[test]
fn self_signatures_and_sample_signatures_verify() {
    let v = vectors();
    let algs = all_algs();
    let mut verified = 0;
    for t in &v.tests {
        let der = &t.cert;
        let cert = Cert::try_from(der).unwrap();
        let spki = cert.subject_public_key_info();
        let Some(alg) = verifier(t.alg) else {
            // Brainpool, Ed448 and P-521 composites: no test verifier, so
            // the signature is unsupported, not invalid.
            assert!(composite::by_id(t.alg.as_bytes()).is_none());
            assert_eq!(
                cert.signed_data().verify_signature(&algs, &spki),
                Err(Error::UnsupportedSignatureAlgorithm),
                "{}",
                t.tc_id
            );
            continue;
        };
        verified += 1;
        // The self-signature, through `SignedData`...
        assert_eq!(
            cert.signed_data().verify_signature(&[alg], &spki),
            Ok(()),
            "{}",
            t.tc_id
        );
        assert_eq!(cert.signed_data().verify_signature(&algs, &spki), Ok(()));
        // ...and through path validation, as its own trust anchor (which
        // also applies the RFC 10073 §5.2 key usage rule to it).
        let anchor = anchor_from_trusted_cert(der).unwrap();
        assert_eq!(
            common::verify(
                der,
                &[],
                core::slice::from_ref(&anchor),
                &algs,
                TIME,
                KeyUsage::server_auth(),
                None,
                None,
            ),
            Ok(()),
            "{}",
            t.tc_id
        );
        // `s` is over `m` with the empty context, which X.509 uses;
        // `sWithContext` is over `m` with `ctx`, so it fails here.
        assert_eq!(
            alg.verify_signature(&t.pk, &v.m, &t.s),
            Ok(()),
            "{}",
            t.tc_id
        );
        assert!(
            alg.verify_signature(&t.pk, &v.m, &t.s_with_context)
                .is_err()
        );
        // Another message, or a changed component, fails.
        assert!(
            alg.verify_signature(&t.pk, b"another message", &t.s)
                .is_err()
        );
        let mut s = t.s.clone();
        let last = s.len() - 1;
        s[last] ^= 1;
        assert!(
            alg.verify_signature(&t.pk, &v.m, &s).is_err(),
            "{}",
            t.tc_id
        );
        s[last] ^= 1;
        s[0] ^= 1;
        assert!(
            alg.verify_signature(&t.pk, &v.m, &s).is_err(),
            "{}",
            t.tc_id
        );
    }
    assert_eq!(verified, 17);
}

#[test]
fn composite_components_are_bound_together() {
    // A composite signature's components do not verify on their own: the
    // ML-DSA one is over `M'` with the label as context, not over the
    // message, and the composite verifier needs both.
    let v = vectors();
    let t = v
        .tests
        .iter()
        .find(|t| t.alg == alg_id::MLDSA44_ECDSA_P256_SHA256)
        .unwrap();
    let alg = composite::by_id(t.alg.as_bytes()).unwrap();
    let (ml_dsa_pk, p256_pk) = t.pk.split_at(Set::MlDsa44.public_key_len());
    let (ml_dsa_sig, p256_sig) = t.s.split_at(Set::MlDsa44.signature_len());
    assert_eq!(
        ml_dsa::ML_DSA_44.verify_signature(ml_dsa_pk, &v.m, ml_dsa_sig),
        Err(browntls_pki::InvalidSignature)
    );
    assert_eq!(
        common::ECDSA_P256_SHA256.verify_signature(p256_pk, &v.m, p256_sig),
        Err(browntls_pki::InvalidSignature)
    );
    // Over `M'`, the traditional component verifies as plain ECDSA.
    let m_prime = alg.0.message_representative(&v.m);
    assert_eq!(
        common::ECDSA_P256_SHA256.verify_signature(p256_pk, &m_prime, p256_sig),
        Ok(())
    );
    // Swapping in another composite's ML-DSA-44 component breaks it.
    let other = v
        .tests
        .iter()
        .find(|t| t.alg == alg_id::MLDSA44_ED25519_SHA512)
        .unwrap();
    let mixed = [&other.s[..Set::MlDsa44.signature_len()], p256_sig].concat();
    assert!(!alg.verify(&t.pk, &v.m, &mixed));
    // Truncated keys and signatures are invalid, not a panic.
    assert!(!alg.verify(&t.pk[..100], &v.m, &t.s));
    assert!(!alg.verify(&t.pk, &v.m, &t.s[..100]));
    assert!(!alg.verify(&t.pk, &v.m, &t.s[..Set::MlDsa44.signature_len()]));
}

#[test]
fn traditional_keys_of_another_encoding_or_size_are_invalid() {
    // RFC 10073 §4: an ECDSA component key is an uncompressed point. The
    // same P-256 point compressed is refused, even though the `p256` crate
    // decodes it and the component signature verifies under it.
    let v = vectors();
    for (alg_id, set, point_len) in [
        (alg_id::MLDSA44_ECDSA_P256_SHA256, Set::MlDsa44, 65),
        (alg_id::MLDSA65_ECDSA_P384_SHA512, Set::MlDsa65, 97),
    ] {
        let t = v.tests.iter().find(|t| t.alg == alg_id).unwrap();
        let alg = composite::by_id(t.alg.as_bytes()).unwrap();
        let (ml_dsa_pk, point) = t.pk.split_at(set.public_key_len());
        assert_eq!((point.len(), point[0]), (point_len, 0x04), "{}", t.tc_id);
        let coord = (point_len - 1) / 2;
        let y_odd = point[point_len - 1] & 1;
        let compressed = [&[0x02 | y_odd][..], &point[1..=coord]].concat();
        let pk = [ml_dsa_pk, &compressed].concat();
        assert!(alg.verify(&t.pk, &v.m, &t.s), "{}", t.tc_id);
        assert!(!alg.verify(&pk, &v.m, &t.s), "{}", t.tc_id);
        if set == Set::MlDsa44 {
            use p256::ecdsa::signature::Verifier as _;
            let m_prime = alg.0.message_representative(&v.m);
            let sig = &t.s[set.signature_len()..];
            let sig = p256::ecdsa::Signature::from_der(sig).unwrap();
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&compressed).unwrap();
            assert!(vk.verify(&m_prime, &sig).is_ok());
        }
        // An uncompressed point with another leading octet, or cut short.
        let mut pk = t.pk.clone();
        pk[set.public_key_len()] = 0x06 | y_odd;
        assert!(!alg.verify(&pk, &v.m, &t.s), "{}", t.tc_id);
        assert!(!alg.verify(&t.pk[..t.pk.len() - 1], &v.m, &t.s));
    }

    // RFC 10073 §6: an RSA component key has the modulus size its
    // identifier names. A verifier otherwise identical to the
    // `id-MLDSA65-RSA3072-PSS-SHA512` one but expecting another size
    // refuses that vector's 3072-bit key.
    let t = v
        .tests
        .iter()
        .find(|t| t.alg == alg_id::MLDSA65_RSA3072_PSS_SHA512)
        .unwrap();
    let alg = composite::by_id(t.alg.as_bytes()).unwrap();
    assert_eq!(alg.0.rsa_bits, Some(3072));
    assert!(alg.verify(&t.pk, &v.m, &t.s));
    for bits in [2048, 4096] {
        let other = composite::CompositeAlg(composite::Composite {
            rsa_bits: Some(bits),
            ..alg.0
        });
        assert!(!other.verify(&t.pk, &v.m, &t.s), "{bits}");
    }
}
