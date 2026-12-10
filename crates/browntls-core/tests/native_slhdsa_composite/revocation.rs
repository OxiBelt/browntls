//! CRLs and OCSP responses signed by SLH-DSA and composite ML-DSA CAs and
//! responders, as the default verifiers check them: CRLs during path
//! validation, stapled OCSP responses under a `RevocationPolicy`, and the
//! server's initial staple in `ServerStapleResolver`.

use std::sync::Arc;

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::ServerCertVerifier as _;
use browntls_core::crypto::CryptoProvider;
use browntls_core::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use browntls_core::revocation::{RevocationDigests, RevocationPolicy, ServerStapleResolver};
use browntls_core::sign::CertifiedKey;
use browntls_core::time_provider::TimeProvider;
use browntls_core::{CertRevocationListError, CertificateError, Error};
use browntls_crypto::composite_mldsa::Algorithm as Composite;
use browntls_crypto::slhdsa::ParameterSet;
use browntls_pki::Cert;
use browntls_pki::ocsp::{CertId, CertIdHash, CertIdHashers};
use sha2::Digest as _;

use crate::ml_dsa::Key;
use crate::ocsp_wire as wire;
use crate::x509::{CertSpec, CrlSpec, SignKey, ext_key_usage, extension, key_usage, ku, name};
use crate::{
    Chain, CompositeKey, NOW, Purpose, SlhKey, UNSUPPORTED, chain, classical_provider,
    default_provider, now,
};

// ---------------------------------------------------------------------------
// CRLs
// ---------------------------------------------------------------------------

/// The serial `x509_builder` gives the end entity.
fn ee_serial() -> Vec<u8> {
    sha2::Sha256::digest(b"end entity")[..8].to_vec()
}

/// A CRL of the root, signed by `issuer`, revoking `revoked`.
fn crl(issuer: &dyn SignKey, revoked: &[&[u8]]) -> Vec<u8> {
    let mut spec = CrlSpec::new("root", NOW - 3600, NOW + 30 * 86_400);
    for serial in revoked {
        spec = spec.revoke(serial, NOW - 7200);
    }
    spec.sign(issuer)
}

/// `crl` with one bit of its signature (which it ends with) flipped.
fn tampered(mut crl: Vec<u8>) -> Vec<u8> {
    let last = crl.len() - 1;
    crl[last] ^= 0x10;
    crl
}

#[test]
fn crls_signed_by_slh_dsa_and_composite_cas() {
    let ee = Key::p256();
    let unrelated: &[u8] = &[0x01, 0x02, 0x03];
    let slh = SlhKey::hash(ParameterSet::Sha2_128f, "crl root");
    let composite = CompositeKey::new(Composite::MlDsa87EcdsaP384Sha512);
    for root in [&slh as &dyn SignKey, &composite] {
        let what = format!("{:?}", root.key_alg());
        let chain = chain(root, &[], &ee, Purpose::Server);
        let good = crl(root, &[unrelated]);
        let revoked = crl(root, &[unrelated, &ee_serial()]);
        let verify = |crl: Vec<u8>| chain.verify_server(default_provider(), &[crl]);
        assert_eq!(verify(good.clone()), Ok(()), "{what}");
        assert_eq!(
            verify(revoked.clone()),
            Err(Error::InvalidCertificate(CertificateError::Revoked)),
            "{what}"
        );
        // A CRL whose signature does not verify revokes nothing and is
        // refused as a whole.
        for crl in [tampered(good.clone()), tampered(revoked)] {
            assert_eq!(
                verify(crl),
                Err(Error::InvalidCertRevocationList(
                    CertRevocationListError::BadSignature
                )),
                "{what}"
            );
        }
        // The classical table fails on the certificate signature of the
        // same issuer first.
        assert_eq!(
            chain.verify_server(classical_provider(), &[good]),
            Err(UNSUPPORTED),
            "{what}"
        );
    }
}

/// An SLH-DSA CRL issuer under a composite root, checked for the end
/// entity it issued (the CRL of the intermediate).
#[test]
fn crl_of_an_slh_dsa_intermediate() {
    let ee = Key::p256();
    let root = CompositeKey::new(Composite::MlDsa65Ed25519Sha512);
    let int = SlhKey::pure(ParameterSet::Shake128f, "crl intermediate");
    let chain = chain(&root, &[&int], &ee, Purpose::Server);
    let mut spec = CrlSpec::new("intermediate 0", NOW - 3600, NOW + 86_400);
    spec = spec.revoke(&ee_serial(), NOW - 7200);
    let revoked = spec.sign(&int);
    // The root's CRL clears the intermediate.
    let root_crl = crl(&root, &[]);
    assert_eq!(
        chain.verify_server(default_provider(), std::slice::from_ref(&root_crl)),
        Err(Error::InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
    assert_eq!(
        chain.verify_server(default_provider(), &[root_crl, revoked]),
        Err(Error::InvalidCertificate(CertificateError::Revoked))
    );
}

// ---------------------------------------------------------------------------
// OCSP
// ---------------------------------------------------------------------------

/// `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck` (encoded arcs).
const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const OCSP_NOCHECK: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];

const INVALID_STAPLE: Error = Error::InvalidCertificate(CertificateError::InvalidOcspResponse);

/// A "good" response for the chain's end entity (issued by the root),
/// naming `responder` and carrying `certs`; not yet signed.
fn response(chain: &Chain, responder: &str, certs: Vec<Vec<u8>>) -> wire::Response {
    let hashers = CertIdHashers {
        sha1: None,
        sha256: Some(RevocationDigests::native().sha256),
    };
    let ee = CertificateDer::from(&chain.ee[..]);
    let root = CertificateDer::from(&chain.root[..]);
    let leaf = Cert::try_from(&ee).unwrap();
    let root = Cert::try_from(&root).unwrap();
    let cert_id = CertId::new(
        CertIdHash::Sha256,
        &hashers,
        &leaf,
        root.subject_public_key_info().as_ref(),
    )
    .unwrap();
    wire::Response {
        version: None,
        responder_id: wire::tlv(0xa1, &name(responder)),
        produced_at: NOW - 3600,
        singles: vec![wire::Single::for_cert(&cert_id, NOW - 3600, NOW + 86_400)],
        extensions: Vec::new(),
        certs,
    }
}

/// `response` signed by `key` with its own algorithm.
fn signed(response: &wire::Response, key: &dyn SignKey) -> Vec<u8> {
    let tbs = response.tbs();
    let signature = [&[0u8][..], &key.sign(&tbs)].concat();
    let mut basic = [
        &tbs[..],
        &wire::tlv(0x30, key.sig_alg().as_bytes()),
        &wire::tlv(0x03, &signature),
    ]
    .concat();
    if !response.certs.is_empty() {
        basic.extend_from_slice(&wire::tlv(0xa0, &wire::tlv(0x30, &response.certs.concat())));
    }
    wire::successful(&wire::tlv(0x30, &basic))
}

/// A delegated OCSP responder certificate for `subject_key`, issued by
/// `root`: digitalSignature, `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`.
fn responder_cert(root: &dyn SignKey, subject_key: &dyn SignKey) -> Vec<u8> {
    CertSpec::bare("responder", "root", subject_key)
        .with(vec![
            key_usage(&[ku::DIGITAL_SIGNATURE]),
            ext_key_usage(&[OCSP_SIGNING]),
            extension(OCSP_NOCHECK, false, &[0x05, 0x00]),
        ])
        .sign(root)
}

/// Verifies the chain's end entity with a strict revocation policy (stapled
/// OCSP required) and `staple`.
fn verify(chain: &Chain, provider: Arc<CryptoProvider>, staple: &[u8]) -> Result<(), Error> {
    let verifier = WebPkiServerVerifier::builder_with_provider(chain.roots(), provider)
        .with_revocation_policy(RevocationPolicy::new(RevocationDigests::native()))
        .build()
        .unwrap();
    verifier
        .verify_server_cert(
            &CertificateDer::from(&chain.ee[..]),
            &chain.intermediates(),
            &ServerName::try_from("example.com").unwrap(),
            staple,
            now(),
        )
        .map(|_| ())
}

/// The last byte of an `OCSPResponse` is in its signature (no `certs`).
fn flip_last(mut staple: Vec<u8>) -> Vec<u8> {
    *staple.last_mut().unwrap() ^= 1;
    staple
}

#[test]
fn staples_signed_by_slh_dsa_and_composite_cas() {
    let ee = Key::p256();
    let slh = SlhKey::pure(ParameterSet::Sha2_192f, "ocsp root");
    let composite = CompositeKey::new(Composite::MlDsa44Rsa2048Pkcs15Sha256);
    for root in [&slh as &dyn SignKey, &composite] {
        let what = format!("{:?}", root.key_alg());
        let chain = chain(root, &[], &ee, Purpose::Server);
        let staple = signed(&response(&chain, "root", vec![]), root);
        assert_eq!(
            verify(&chain, default_provider(), &staple),
            Ok(()),
            "{what}"
        );
        assert_eq!(
            verify(&chain, default_provider(), &flip_last(staple.clone())),
            Err(INVALID_STAPLE),
            "{what}"
        );
        assert!(verify(&chain, default_provider(), &[]).is_err(), "{what}");
        // The classical table fails on the path before the staple.
        assert_eq!(
            verify(&chain, classical_provider(), &staple),
            Err(UNSUPPORTED),
            "{what}"
        );
    }
}

#[test]
fn staples_signed_by_delegated_responders_under_a_classical_ca() {
    let ee = Key::p256();
    let root = Key::p256();
    let chain = chain(&root, &[], &ee, Purpose::Server);
    let slh = SlhKey::hash(ParameterSet::Shake128f, "responder");
    let composite = CompositeKey::new(Composite::MlDsa65EcdsaBrainpoolP256r1Sha512);
    for responder in [&slh as &dyn SignKey, &composite] {
        let what = format!("{:?}", responder.key_alg());
        let certs = vec![responder_cert(&root, responder)];
        let staple = signed(&response(&chain, "responder", certs.clone()), responder);
        assert_eq!(
            verify(&chain, default_provider(), &staple),
            Ok(()),
            "{what}"
        );
        // The path is classical: with the classical table only the
        // response signature is unsupported, and the staple is invalid.
        assert_eq!(
            verify(&chain, classical_provider(), &staple),
            Err(INVALID_STAPLE),
            "{what}"
        );
        // A response by another key of the same algorithm is refused.
        let stranger: Box<dyn SignKey> = if responder.key_alg() == slh.key_alg() {
            Box::new(SlhKey::hash(ParameterSet::Shake128f, "stranger"))
        } else {
            Box::new(CompositeKey::new(
                Composite::MlDsa65EcdsaBrainpoolP256r1Sha512,
            ))
        };
        let forged = signed(&response(&chain, "responder", certs), &*stranger);
        assert_eq!(
            verify(&chain, default_provider(), &forged),
            Err(INVALID_STAPLE),
            "{what}"
        );
    }
}

#[test]
fn classical_delegated_responder_certified_by_a_composite_ca() {
    let ee = Key::p256();
    let root = CompositeKey::new(Composite::MlDsa44EcdsaP256Sha256);
    let chain = chain(&root, &[], &ee, Purpose::Server);
    let responder = Key::p256();
    let Key::P256(pair) = &responder else {
        unreachable!()
    };
    let certs = vec![responder_cert(&root, &responder)];
    let staple = response(&chain, "responder", certs).signed_by(pair);
    assert_eq!(verify(&chain, default_provider(), &staple), Ok(()));
    assert_eq!(
        verify(&chain, classical_provider(), &staple),
        Err(UNSUPPORTED)
    );
}

#[derive(Debug)]
struct FixedClock;

impl TimeProvider for FixedClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(now())
    }
}

/// The resolver validates the server's own SLH-DSA-signed chain and an
/// SLH-DSA-signed initial staple with the provider's list.
#[test]
fn server_staple_resolver() {
    let ee = Key::p256();
    let Key::P256(pair) = &ee else { unreachable!() };
    let root = SlhKey::pure(ParameterSet::Sha2_128f, "resolver root");
    let chain = chain(&root, &[], &ee, Purpose::Server);
    let staple = signed(&response(&chain, "root", vec![]), &root);
    let resolver = |provider: Arc<CryptoProvider>| {
        let mut key = CertifiedKey::from_der(
            vec![CertificateDer::from(chain.ee.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der())),
            &provider,
        )?;
        key.ocsp = Some(staple.clone());
        ServerStapleResolver::new(
            key,
            chain.roots(),
            provider,
            RevocationDigests::native(),
            Arc::new(FixedClock),
        )
    };
    let installed = resolver(default_provider()).unwrap();
    assert_eq!(
        installed.staple_expiry(),
        Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            NOW + 86_400
        )))
    );
    assert_eq!(resolver(classical_provider()).err(), Some(UNSUPPORTED));
}
