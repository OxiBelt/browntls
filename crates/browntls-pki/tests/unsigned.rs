//! Unsigned X.509 certificates (RFC 9925): accepted as trust anchors,
//! refused wherever a signature is checked.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use browntls_pki::{
    AlgorithmIdentifier, CertificateDer, EndEntityCert, Error, InvalidSignature,
    SignatureVerificationAlgorithm, alg_id, anchor_from_trusted_cert, unsigned,
};
use common::{ALGS, Chain, NOW, verify};

/// Splits a DER element into (tag, header length, total length).
fn tlv(der: &[u8]) -> (u8, usize, usize) {
    let tag = der[0];
    let (hdr, len) = match der[1] {
        n @ 0..=0x7f => (2, usize::from(n)),
        n => {
            let count = usize::from(n & 0x7f);
            let len = der[2..2 + count]
                .iter()
                .fold(0, |acc, &b| (acc << 8) | usize::from(b));
            (2 + count, len)
        }
    };
    (tag, hdr, hdr + len)
}

/// The elements of a constructed element's contents.
fn children(der: &[u8]) -> Vec<&[u8]> {
    let (_, hdr, total) = tlv(der);
    let mut rest = &der[hdr..total];
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (_, _, len) = tlv(rest);
        out.push(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

fn encode(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// `AlgorithmIdentifier` of `id-alg-unsigned`, complete DER.
fn unsigned_alg() -> Vec<u8> {
    encode(0x30, unsigned::ALGORITHM.as_bytes())
}

/// Re-encodes `cert` as an unsigned certificate (RFC 9925 section 3): both
/// signature algorithms become `id-alg-unsigned`, the signature an empty
/// `BIT STRING`, and the issuer, when `placeholder` is set, the
/// `id-rdna-unsigned` placeholder name.
fn make_unsigned(cert: &[u8], placeholder: bool) -> CertificateDer<'static> {
    let parts = children(cert);
    let mut fields: Vec<Vec<u8>> = children(parts[0]).iter().map(|f| f.to_vec()).collect();
    // version, serialNumber, signature, issuer, ...
    assert_eq!(fields[0][0], 0xa0);
    fields[2] = unsigned_alg();
    if placeholder {
        fields[3] = unsigned::PLACEHOLDER_ISSUER.to_vec();
    }
    let tbs = encode(0x30, &fields.concat());
    let body = [tbs, unsigned_alg(), vec![0x03, 0x01, 0x00]].concat();
    encode(0x30, &body).into()
}

#[test]
fn rewritten_certificate_parses_as_unsigned() {
    let chain = Chain::simple(&rcgen::PKCS_ECDSA_P256_SHA256, 0);
    let root = make_unsigned(&chain.root_der(), false);
    let ee = make_unsigned(&chain.ee_der(), true);
    for der in [&root, &ee] {
        let cert = browntls_pki::Cert::try_from(der).unwrap();
        assert!(cert.is_unsigned());
        assert!(cert.signed_data().signature().is_empty());
    }
    let signed = chain.root_der();
    assert!(!browntls_pki::Cert::try_from(&signed).unwrap().is_unsigned());
}

#[test]
fn unsigned_root_is_a_trust_anchor() {
    let chain = Chain::simple(&rcgen::PKCS_ECDSA_P256_SHA256, 1);
    for placeholder in [false, true] {
        let root = make_unsigned(&chain.root_der(), placeholder);
        let anchor = anchor_from_trusted_cert(&root).unwrap();
        // The anchor keeps the subject and key, which the intermediate
        // names and was signed with.
        let signed = chain.root_der();
        let signed_anchor = anchor_from_trusted_cert(&signed).unwrap();
        assert_eq!(anchor.subject, signed_anchor.subject);
        assert_eq!(
            anchor.subject_public_key_info,
            signed_anchor.subject_public_key_info
        );
        verify(
            &chain.ee_der(),
            &chain.intermediate_ders(),
            &[anchor],
            ALGS,
            NOW,
            browntls_pki::KeyUsage::server_auth(),
            None,
            None,
        )
        .unwrap();
    }
}

#[test]
fn unsigned_certificates_never_enter_a_path() {
    let chain = Chain::simple(&rcgen::PKCS_ECDSA_P256_SHA256, 1);
    let root = chain.root_der();
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let usage = browntls_pki::KeyUsage::server_auth;

    // Unsigned end entity, issuer kept so that path building reaches the
    // signature check.
    let ee = make_unsigned(&chain.ee_der(), false);
    let err = verify(
        &ee,
        &chain.intermediate_ders(),
        &anchors,
        ALGS,
        NOW,
        usage(),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err, Error::UnsupportedSignatureAlgorithm);

    // Unsigned intermediate.
    let int = make_unsigned(&chain.intermediate_ders()[0], false);
    let err = verify(
        &chain.ee_der(),
        &[int],
        &anchors,
        ALGS,
        NOW,
        usage(),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err, Error::UnsupportedSignatureAlgorithm);

    // Placeholder issuer: no issuer matches, and the end entity still
    // parses.
    let ee = make_unsigned(&chain.ee_der(), true);
    assert!(EndEntityCert::try_from(&ee).is_ok());
    assert!(
        verify(
            &ee,
            &chain.intermediate_ders(),
            &anchors,
            ALGS,
            NOW,
            usage(),
            None,
            None,
        )
        .is_err()
    );
}

/// A verification algorithm that claims `id-alg-unsigned` and accepts
/// everything, as a careless or hostile provider might.
#[derive(Debug)]
struct AcceptsUnsigned;

impl SignatureVerificationAlgorithm for AcceptsUnsigned {
    fn verify_signature(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), InvalidSignature> {
        Ok(())
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        unsigned::ALGORITHM
    }
}

#[test]
fn unsigned_signature_is_refused_whatever_the_algorithms() {
    let chain = Chain::simple(&rcgen::PKCS_ECDSA_P256_SHA256, 0);
    let root = chain.root_der();
    let anchors = [anchor_from_trusted_cert(&root).unwrap()];
    let ee = make_unsigned(&chain.ee_der(), false);
    let algs: &[&dyn SignatureVerificationAlgorithm] = &[&AcceptsUnsigned];

    let err = verify(
        &ee,
        &[],
        &anchors,
        algs,
        NOW,
        browntls_pki::KeyUsage::server_auth(),
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err, Error::UnsupportedSignatureAlgorithm);

    let cert = browntls_pki::Cert::try_from(&ee).unwrap();
    let anchor_spki = anchors[0].subject_public_key_info.as_ref();
    assert_eq!(
        cert.signed_data().verify_signature(algs, anchor_spki),
        Err(Error::UnsupportedSignatureAlgorithm)
    );
}
