//! The RFC 9909 Appendix C examples as independent encodings: the
//! SLH-DSA-SHA2-128s public key (C.1) and self-signed certificate (C.3),
//! decoded from the RFC text (`tests/data/rfc9909/`, see
//! `tests/data/README.md`), verified with the RustCrypto `slh-dsa` crate.
//!
//! The certificate is a self-signed v3 CA certificate for
//! "C=FR, L=Paris, O=Bogus SLH-DSA-SHA2-128s CA", valid from
//! 2024-10-16T13:42:12Z to 2034-10-14T13:42:12Z, with subject and authority
//! key identifiers, critical basicConstraints cA TRUE and critical keyUsage
//! keyCertSign and cRLSign. The private key (C.2) is not used here.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/slh_dsa.rs"]
mod slh_dsa;
#[path = "common/x509_builder.rs"]
mod x509;

use browntls_pki::extensions::KeyUsageBit;
use browntls_pki::{
    Cert, CertificateDer, EndEntityCert, Error, KeyUsage, SignatureVerificationAlgorithm,
    SignedData, SubjectPublicKeyInfoDer, UnixTime, alg_id, anchor_from_trusted_cert,
};
use common::{ALGS, secs};
use ml_dsa::{Counted, ML_DSA_ALGS};
use slh_dsa::{SLH_DSA_ALGS, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, Slh, SlhKey};
use x509::{CertSpec, find, flip, tlv};

const CERT: &[u8] = include_bytes!("data/rfc9909/slh-dsa-sha2-128s-certificate.der");
const PUBLIC_KEY: &[u8] = include_bytes!("data/rfc9909/slh-dsa-sha2-128s-public-key.der");

/// The C.1 `BIT STRING` contents as the RFC prints them in hexadecimal.
const RAW_PUBLIC_KEY: &str = "2b8109ec777caa4e1f024ccfcf9497d99180509280f4256af2b07af80289b494";

/// 2026-01-01T00:00:00Z, inside the example's validity period.
const TIME: UnixTime = secs(1_767_225_600);
const NOT_BEFORE: u64 = 1_729_086_132;
const NOT_AFTER: u64 = 2_044_446_132;

fn cert_der() -> CertificateDer<'static> {
    CertificateDer::from(CERT)
}

#[test]
fn certificate_parses_and_carries_the_example_public_key() {
    let der = cert_der();
    let cert = Cert::try_from(&der).unwrap();
    // C.1: the SPKI is `id-slh-dsa-sha2-128s` with absent parameters and
    // the raw 32-octet key.
    assert_eq!(
        cert.subject_public_key_info(),
        SubjectPublicKeyInfoDer::from(PUBLIC_KEY)
    );
    assert_eq!(
        PUBLIC_KEY,
        [
            &[0x30, 0x30][..],
            &tlv(0x30, alg_id::SLH_DSA_SHA2_128S.as_bytes()),
            &[0x03, 0x21, 0x00],
            &hex::decode(RAW_PUBLIC_KEY).unwrap(),
        ]
        .concat()
    );
    // The certificate signature uses the same identifier, in both fields,
    // and is a raw 7856-octet SLH-DSA-SHA2-128s signature.
    let signed = cert.signed_data();
    assert_eq!(signed.algorithm(), alg_id::SLH_DSA_SHA2_128S.as_bytes());
    assert_eq!(signed.signature().len(), Slh::Sha2_128s.signature_len());
    let tbs = signed.message();
    assert_eq!(&tbs[33..44], alg_id::SLH_DSA_SHA2_128S.as_bytes());
    // Self-signed CA, as described above.
    assert_eq!(cert.issuer(), cert.subject());
    assert_eq!(cert.not_before(), secs(NOT_BEFORE));
    assert_eq!(cert.not_after(), secs(NOT_AFTER));
    assert_eq!(
        hex::encode(cert.serial()),
        "438563a26901992c39cfbc40571b5fa3ccc78845"
    );
    assert!(cert.basic_constraints().unwrap().ca);
    let ku = cert.key_usage().unwrap();
    for bit in KeyUsageBit::ALL {
        let expected = matches!(bit, KeyUsageBit::KeyCertSign | KeyUsageBit::CrlSign);
        assert_eq!(ku.contains(bit), expected, "{bit:?}");
    }
    assert_eq!(
        cert.subject_key_identifier().map(hex::encode).as_deref(),
        Some("cd5936aafec411c7a472693f0be8b38b217b19ed")
    );
}

#[test]
fn self_signature_verifies_with_the_oracle() {
    let der = cert_der();
    let cert = Cert::try_from(&der).unwrap();
    let counted = Counted::new(&SLH_DSA_SHA2_128S);
    let key = SubjectPublicKeyInfoDer::from(PUBLIC_KEY);
    for signed in [cert.signed_data(), SignedData::from_der(&der).unwrap()] {
        assert_eq!(signed.verify_signature(&[&counted], &key), Ok(()));
        assert_eq!(signed.verify_signature(SLH_DSA_ALGS, &key), Ok(()));
        // Only the supplied algorithms decide: classical and ML-DSA ones,
        // or other SLH-DSA identifiers, leave it unsupported.
        let others: Vec<&dyn SignatureVerificationAlgorithm> = ALGS
            .iter()
            .chain(ML_DSA_ALGS)
            .chain(&SLH_DSA_ALGS[1..])
            .copied()
            .collect();
        assert_eq!(
            signed.verify_signature(&others, &key),
            Err(Error::UnsupportedSignatureAlgorithm)
        );
    }
    assert_eq!(counted.counts(), (2, 2));
    // The example key relabelled as SHA2-128f: the 128f algorithm does not
    // match the 128s signature, and the 128s one no longer matches the
    // key.
    let relabelled = x509::spki(
        alg_id::SLH_DSA_SHA2_128F.as_bytes(),
        &hex::decode(RAW_PUBLIC_KEY).unwrap(),
    );
    let relabelled = SubjectPublicKeyInfoDer::from(&relabelled[..]);
    assert_eq!(
        cert.signed_data()
            .verify_signature(&[&SLH_DSA_SHA2_128F], &relabelled),
        Err(Error::UnsupportedSignatureAlgorithm)
    );
    assert_eq!(
        cert.signed_data()
            .verify_signature(&[&SLH_DSA_SHA2_128S], &relabelled),
        Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
    );
}

#[test]
fn single_byte_changes_are_rejected() {
    let der = CERT.to_vec();
    let original = cert_der();
    let cert = Cert::try_from(&original).unwrap();
    let key = SubjectPublicKeyInfoDer::from(PUBLIC_KEY);
    let tbs_at = find(&der, cert.signed_data().message());
    let sig = cert.signed_data().signature();
    let sig_at = find(&der, sig);
    let key_at = find(&der, &PUBLIC_KEY[18..]);
    let org_at = find(&der[tbs_at..], b"Bogus") + tbs_at;
    // The serial number, a byte of the issuer, the subject key (first and
    // last octets) and the signature's first, middle and last octets: each
    // change keeps the DER valid.
    for index in [
        tbs_at + 12,
        org_at,
        key_at,
        key_at + 31,
        sig_at,
        sig_at + sig.len() / 2,
        sig_at + sig.len() - 1,
    ] {
        let changed = CertificateDer::from(flip(der.clone(), index));
        let parsed = Cert::try_from(&changed).unwrap();
        assert_eq!(
            parsed.signed_data().verify_signature(SLH_DSA_ALGS, &key),
            Err(Error::InvalidSignatureForPublicKey),
            "{index}"
        );
    }
    // Changing the identifier's last OID octet in the tbsCertificate makes
    // the two signature fields disagree.
    let changed = flip(der.clone(), tbs_at + 43);
    assert_eq!(
        Cert::try_from(&CertificateDer::from(&changed[..])).err(),
        Some(Error::SignatureAlgorithmMismatch)
    );
}

#[test]
fn example_with_the_path_api() {
    let der = cert_der();
    let anchor = anchor_from_trusted_cert(&der).unwrap();
    assert_eq!(anchor.subject_public_key_info.as_ref(), &PUBLIC_KEY[2..]);
    let cert = Cert::try_from(&der).unwrap();
    // An end entity naming the example as issuer but signed by another
    // SLH-DSA key fails its signature check under the example's key.
    let impostor = SlhKey::new(Slh::Sha2_128f, "impostor");
    let mut spec = CertSpec::ee("end entity", "unused", &impostor);
    spec.issuer = tlv(0x30, cert.subject());
    spec.inner_alg = Some(alg_id::SLH_DSA_SHA2_128S.as_bytes().to_vec());
    let mut signed = spec.signed(&impostor);
    signed.alg = alg_id::SLH_DSA_SHA2_128S.as_bytes().to_vec();
    // A signature of the right length for SHA2-128s, but not the
    // example key's.
    signed.set_signature(&vec![0x5a; Slh::Sha2_128s.signature_len()]);
    let ee = CertificateDer::from(signed.der());
    let counted = Counted::new(&SLH_DSA_SHA2_128S);
    assert_eq!(
        common::verify(
            &ee,
            &[],
            core::slice::from_ref(&anchor),
            &[&counted],
            TIME,
            KeyUsage::server_auth(),
            None,
            None,
        ),
        Err(Error::InvalidSignatureForPublicKey)
    );
    assert_eq!(counted.counts(), (1, 0));
    // Presented as an end entity, the CA certificate is refused before any
    // signature is checked.
    counted.reset();
    assert_eq!(
        common::verify(
            &der,
            &[],
            core::slice::from_ref(&anchor),
            &[&counted],
            TIME,
            KeyUsage::server_auth(),
            None,
            None,
        ),
        Err(Error::CaUsedAsEndEntity)
    );
    assert_eq!(counted.counts(), (0, 0));
    // Its key verifies with `EndEntityCert::verify_signature`: here, its
    // own signature over its tbsCertificate.
    let as_ee = EndEntityCert::try_from(&der).unwrap();
    let signed = cert.signed_data();
    assert_eq!(
        as_ee.verify_signature(&SLH_DSA_SHA2_128S, signed.message(), signed.signature()),
        Ok(())
    );
}
