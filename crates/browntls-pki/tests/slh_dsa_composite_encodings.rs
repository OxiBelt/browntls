//! Wrong SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) encodings in
//! certificates: parameters other than absent, pure SLH-DSA keys with
//! HashSLH-DSA signatures and the reverse, a composite key with another
//! composite's (or plain ML-DSA's) signature algorithm, and the largest
//! signatures within the certificate size cap. Each case asserts the exact
//! error.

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
    Cert, CertificateDer, Der, EndEntityCert, Error, KeyUsage, SignatureVerificationAlgorithm,
    TrustAnchor, alg_id,
};
use common::{ALGS, NOW};
use composite::CompositeKey;
use ml_dsa::{Key, ML_DSA_ALGS, Set};
use slh_dsa::{SLH_DSA_ALGS, Slh, SlhKey};
use x509::{CertSpec, SignKey, name};

fn all_algs() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let mut algs: Vec<_> = ALGS
        .iter()
        .chain(ML_DSA_ALGS)
        .chain(SLH_DSA_ALGS)
        .copied()
        .collect();
    algs.extend(composite::composite_algs());
    algs
}

/// A trust anchor named `root` with the given `SubjectPublicKeyInfo`.
fn anchor(spki_der: &[u8]) -> TrustAnchor<'static> {
    let subject = name("root");
    let offset = match spki_der[1] {
        n if n < 0x80 => 2,
        0x81 => 3,
        _ => 4,
    };
    TrustAnchor {
        subject: Der::from(subject[2..].to_vec()),
        subject_public_key_info: Der::from(spki_der[offset..].to_vec()),
        name_constraints: None,
    }
}

/// Verifies `ee` against an anchor with the `SubjectPublicKeyInfo`
/// `anchor_spki`.
fn verify_under(ee: &[u8], anchor_spki: &[u8]) -> Result<(), Error> {
    common::verify(
        &CertificateDer::from(ee),
        &[],
        &[anchor(anchor_spki)],
        &all_algs(),
        NOW,
        KeyUsage::server_auth(),
        None,
        None,
    )
}

/// Verifies `ee` against the anchor holding `root`'s key.
fn verify(ee: &[u8], root: &dyn SignKey) -> Result<(), Error> {
    verify_under(ee, &x509::spki_of(root))
}

/// A certificate signed by `issuer` whose signature algorithm, in both
/// fields, is `claimed` (`None`: the issuer's own).
fn signed_as(issuer: &dyn SignKey, claimed: Option<&[u8]>) -> Vec<u8> {
    let ee = Key::ml_dsa(Set::MlDsa44, "ee");
    let mut spec = CertSpec::ee("end entity", "root", &ee);
    spec.inner_alg = claimed.map(<[u8]>::to_vec);
    let mut signed = spec.signed(issuer);
    if let Some(claimed) = claimed {
        signed.alg = claimed.to_vec();
    }
    signed.der()
}

/// The issuer keys under test.
fn issuers() -> Vec<(&'static str, Box<dyn SignKey>)> {
    vec![
        ("pure", Box::new(SlhKey::new(Slh::Sha2_128f, "root"))),
        ("hash", Box::new(SlhKey::new(Slh::HashSha2_128f, "root"))),
        ("composite", Box::new(CompositeKey::mldsa44_p256("root"))),
    ]
}

#[test]
fn parameters_must_be_absent() {
    for (label, root) in issuers() {
        let root = root.as_ref();
        let alg = root.sig_alg();
        assert_eq!(verify(&signed_as(root, None), root), Ok(()), "{label}");
        for params in [&[0x05, 0x00][..], &[0x30, 0x00]] {
            let with_params = [alg.as_bytes(), params].concat();
            // In the signature algorithm (both fields agree): unsupported,
            // never verified.
            assert_eq!(
                verify(&signed_as(root, Some(&with_params)), root),
                Err(Error::UnsupportedSignatureAlgorithm),
                "{label}"
            );
            // In the issuer's key algorithm, with a genuine signature.
            let anchor_spki = x509::spki(&with_params, &root.public_key());
            assert_eq!(
                verify_under(&signed_as(root, None), &anchor_spki),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey),
                "{label}"
            );
        }
        // Outer NULL, inner absent: the two fields disagree.
        let ee = Key::ml_dsa(Set::MlDsa44, "ee");
        let mut signed = CertSpec::ee("end entity", "root", &ee).signed(root);
        signed.alg = [alg.as_bytes(), &[0x05, 0x00]].concat();
        assert_eq!(
            verify(&signed.der(), root),
            Err(Error::SignatureAlgorithmMismatch),
            "{label}"
        );
    }
}

#[test]
fn pure_and_hash_slh_dsa_never_cross() {
    // The same SLH-DSA-SHA2-128f key material, labelled pure or
    // HashSLH-DSA (RFC 9909 §8).
    let pure = SlhKey::new(Slh::Sha2_128f, "root");
    let hash = SlhKey::new(Slh::HashSha2_128f, "root");
    assert_eq!(pure.public_key(), hash.public_key());
    for (key, other) in [(&pure, &hash), (&hash, &pure)] {
        // A genuine signature of the other mode, under a key labelled with
        // this mode: no algorithm pairs them.
        assert_eq!(
            verify(&signed_as(other, None), key),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey),
            "{key:?}"
        );
        // A signature made in this mode but labelled with the other mode's
        // identifier: both fields and the key agree, so the other mode's
        // verifier runs, and it rejects the signature.
        let relabelled = signed_as(key, Some(other.sig_alg().as_bytes()));
        assert_eq!(
            verify(&relabelled, other),
            Err(Error::InvalidSignatureForPublicKey),
            "{key:?}"
        );
    }
    // Another parameter set's identifier on the key: unsupported.
    let anchor_spki = x509::spki(alg_id::SLH_DSA_SHA2_128S.as_bytes(), &pure.public_key());
    assert_eq!(
        verify_under(&signed_as(&pure, None), &anchor_spki),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
}

#[test]
fn composite_identifiers_must_match_the_key() {
    let key = CompositeKey::mldsa44_p256("root");
    let ml_dsa44 = Key::ml_dsa(Set::MlDsa44, "root");
    // A genuine composite signature labelled with another composite's
    // identifier, or with the ML-DSA-44 one, under the composite key.
    for claimed in [
        alg_id::MLDSA65_ECDSA_P256_SHA512,
        alg_id::MLDSA44_RSA2048_PSS_SHA256,
        alg_id::MLDSA44_ED25519_SHA512,
        alg_id::ML_DSA_44,
        alg_id::ECDSA_SHA256,
    ] {
        assert_eq!(
            verify(&signed_as(&key, Some(claimed.as_bytes())), &key),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey),
            "{claimed:?}"
        );
    }
    // A plain ML-DSA-44 signature labelled as composite, under an
    // ML-DSA-44 key.
    assert_eq!(
        verify(
            &signed_as(
                &ml_dsa44,
                Some(alg_id::MLDSA44_ECDSA_P256_SHA256.as_bytes())
            ),
            &ml_dsa44
        ),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
    // The composite key relabelled as another composite: its own signature
    // no longer matches it.
    let relabelled = x509::spki(
        alg_id::MLDSA65_ECDSA_P256_SHA512.as_bytes(),
        &key.public_key(),
    );
    assert_eq!(
        verify_under(&signed_as(&key, None), &relabelled),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
    // Both composites share P-256 but not the ML-DSA set: a key of one and
    // a correctly labelled signature of the other never pair.
    let key65 = CompositeKey::mldsa65_p256("root");
    assert_eq!(
        verify(&signed_as(&key65, None), &key),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
    // The composite key's ML-DSA part labelled as an ML-DSA-44 key does
    // not verify a composite signature either.
    let ml_dsa_part = &key.public_key()[..Set::MlDsa44.public_key_len()];
    let anchor_spki = x509::spki(alg_id::ML_DSA_44.as_bytes(), ml_dsa_part);
    assert_eq!(
        verify_under(&signed_as(&key, None), &anchor_spki),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
}

#[test]
fn end_entity_keys_with_parameters_match_no_algorithm() {
    // As an end entity's key, an identifier with parameters is accepted by
    // path validation (the key signs nothing there) but matches no
    // algorithm for a handshake signature.
    let root = Key::ml_dsa(Set::MlDsa65, "root");
    for (label, key) in issuers() {
        let key = key.as_ref();
        let null = [key.key_alg().as_bytes(), &[0x05, 0x00]].concat();
        let mut spec = CertSpec::ee("end entity", "root", key);
        spec.spki = x509::spki(&null, &key.public_key());
        let der = spec.sign(&root);
        assert_eq!(verify(&der, &root), Ok(()), "{label}");
        let der = CertificateDer::from(&der[..]);
        let cert = EndEntityCert::try_from(&der).unwrap();
        let sig = key.sign(b"message");
        for alg in all_algs() {
            assert_eq!(
                cert.verify_signature(alg, b"message", &sig),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey),
                "{label} {alg:?}"
            );
        }
        // Without the parameters, the right algorithm verifies it.
        let der = CertSpec::ee("end entity", "root", key).sign(&root);
        let der = CertificateDer::from(&der[..]);
        let cert = EndEntityCert::try_from(&der).unwrap();
        let verified = all_algs()
            .into_iter()
            .filter(|alg| cert.verify_signature(*alg, b"message", &sig).is_ok())
            .count();
        assert_eq!(verified, 1, "{label}");
    }
}

#[test]
fn largest_signatures_fit_the_certificate_size_cap() {
    // Certificates are parsed with two-octet lengths at most (contents of
    // 65535 octets). The largest SLH-DSA signatures (49856 octets, the
    // "256f" sets) and composite ones fit; the signatures are not checked
    // here.
    let ee = Key::ml_dsa(Set::MlDsa44, "ee");
    for (alg, len) in [
        (alg_id::SLH_DSA_SHA2_256F, 49_856),
        (alg_id::HASH_SLH_DSA_SHAKE_256F_SHAKE256, 49_856),
        (alg_id::MLDSA87_RSA4096_PSS_SHA512, 5_139),
    ] {
        let mut spec = CertSpec::ee("end entity", "root", &ee);
        spec.inner_alg = Some(alg.as_bytes().to_vec());
        let mut signed = spec.signed(&ee);
        signed.alg = alg.as_bytes().to_vec();
        signed.set_signature(&vec![0x5a; len]);
        let der = signed.der();
        let der = CertificateDer::from(&der[..]);
        let cert = Cert::try_from(&der).unwrap();
        assert_eq!(cert.signed_data().signature().len(), len);
        assert_eq!(cert.signed_data().algorithm(), alg.as_bytes());
    }
}
