//! The examples of RFC 9919 (the lightweight OCSP profile), Appendix B: the
//! request this crate encodes for the example certificate, and the example
//! response as this crate parses and matches it. The response signatures
//! use P-521 and P-384, which the test verifiers here lack; the CLI tests
//! verify it with the native provider.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/ocsp.rs"]
mod support;

use support::*;

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/rfc9919/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// 2024-04-03T12:37:47Z and 2024-04-10T12:37:47Z.
const THIS_UPDATE_B5: u64 = 1_712_147_867;
const NEXT_UPDATE_B5: u64 = 1_712_752_667;

#[test]
fn request_matches_appendix_b4() {
    let ca_der = CertificateDer::from(data("ca.der"));
    let ee_der = CertificateDer::from(data("ee.der"));
    let ca = Cert::try_from(&ca_der).unwrap();
    let ee = Cert::try_from(&ee_der).unwrap();
    let id = CertId::new(
        CertIdHash::Sha256,
        &HASHERS,
        &ee,
        ca.subject_public_key_info().as_ref(),
    )
    .unwrap();
    // RFC 9919 section 3.1.1: one Request, SHA-256, no extensions.
    assert_eq!(encode_request(&id, None).unwrap(), data("request.der"));
}

#[test]
fn response_of_appendix_b5() {
    let ca_der = CertificateDer::from(data("ca.der"));
    let ee_der = CertificateDer::from(data("ee.der"));
    let ca = Cert::try_from(&ca_der).unwrap();
    let ee = Cert::try_from(&ee_der).unwrap();
    let der = data("response.der");
    let response = OcspResponse::from_der(&der).unwrap();
    assert_eq!(response.status(), ResponseStatus::Successful);
    let basic = response.basic().unwrap();

    // RFC 9919 section 3.2.2: byKey, the SHA-1 hash of the responder's key
    // (here also its subject key identifier).
    let responder_der = data("responder.der");
    assert_eq!(basic.certificates().count(), 1);
    assert_eq!(
        basic.certificates().next().unwrap().as_ref(),
        &responder_der[..]
    );
    let ResponderId::ByKey(hash) = basic.responder_id() else {
        panic!("not byKey");
    };
    assert_eq!(
        hash,
        hex::decode("0ae3a0fe9dd4257698b5eb72ebca0ce7bf3df5f1").unwrap()
    );
    assert_eq!(basic.nonce(), None);

    // One single response, about the end entity under SHA-256, with
    // nextUpdate (section 3.2.4).
    let id = CertId::new(
        CertIdHash::Sha256,
        &HASHERS,
        &ee,
        ca.subject_public_key_info().as_ref(),
    )
    .unwrap();
    let singles: Vec<_> = basic.responses().collect();
    assert_eq!(singles.len(), 1);
    assert!(id.matches(&singles[0].cert_id()));
    assert_eq!(singles[0].status(), CertStatus::Good);
    assert_eq!(singles[0].this_update(), secs(THIS_UPDATE_B5));
    assert_eq!(singles[0].next_update(), Some(secs(NEXT_UPDATE_B5)));
}
