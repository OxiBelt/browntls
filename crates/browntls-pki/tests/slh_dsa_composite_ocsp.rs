//! OCSP responses signed with SLH-DSA (RFC 9909) and composite ML-DSA
//! (RFC 10073): by the issuing CA itself and by a delegated responder,
//! whose key usage must satisfy both RFC 6960 (digitalSignature, when
//! keyUsage is present) and RFC 9909 §6 or RFC 10073 §5.2.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/composite.rs"]
mod composite;
#[path = "common/ml_dsa.rs"]
mod ml_dsa;
#[path = "common/slh_dsa.rs"]
mod slh_dsa;
#[path = "common/ocsp.rs"]
mod support;
#[path = "common/x509_builder.rs"]
mod x509;

use browntls_pki::SignatureVerificationAlgorithm;
use browntls_pki::ocsp::MAX_RESPONSE_LEN;
use composite::CompositeKey;
use ml_dsa::{Key, ML_DSA_ALGS, Set};
use slh_dsa::{SLH_DSA_ALGS, Slh, SlhKey};
use support::{
    ALGS, CertIdHash, CertStatus, CertificateDer, DELEGATE_SERIAL, EE_SERIAL, HASHERS, NOW,
    OcspError, OcspIssuer, OcspPolicy, OcspSigner, Response, Single, VerifiedOcspStatus, sha1,
    successful, verify_response,
};
use x509::{CertSpec, SignKey, ku};

/// `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck` (encoded arcs).
const KP_OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const OCSP_NOCHECK: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];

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

/// The signature-only keys under test, by name.
fn keys(label: &str) -> Vec<(&'static str, Box<dyn SignKey>)> {
    vec![
        (
            "SLH-DSA-SHA2-128f",
            Box::new(SlhKey::new(Slh::Sha2_128f, label)),
        ),
        (
            "HashSLH-DSA-SHA2-128f-SHA256",
            Box::new(SlhKey::new(Slh::HashSha2_128f, label)),
        ),
        (
            "MLDSA44-ECDSA-P256-SHA256",
            Box::new(CompositeKey::mldsa44_p256(label)),
        ),
    ]
}

/// An issuing CA and an end entity it issued.
struct Fixture<'k> {
    ca_key: &'k dyn SignKey,
    ca: CertificateDer<'static>,
    ee: CertificateDer<'static>,
}

impl<'k> Fixture<'k> {
    fn new(ca_key: &'k dyn SignKey) -> Self {
        let ee_key = Key::ml_dsa(Set::MlDsa44, "ee");
        let ca = CertSpec::ca("issuing ca", "issuing ca", ca_key).sign(ca_key);
        let ee = CertSpec::ee("end entity", "issuing ca", &ee_key)
            .serial(EE_SERIAL)
            .sign(ca_key);
        Self {
            ca_key,
            ca: ca.into(),
            ee: ee.into(),
        }
    }

    /// A responder certificate issued by the CA, with OCSPSigning, nocheck
    /// and the given keyUsage bits (`None`: no keyUsage).
    fn delegate(&self, key: &dyn SignKey, key_usage: Option<&[u8]>) -> Vec<u8> {
        CertSpec::bare("ocsp responder", "issuing ca", key)
            .serial(DELEGATE_SERIAL)
            .with(vec![
                x509::basic_constraints(false, None),
                x509::ext_key_usage(&[KP_OCSP_SIGNING]),
                x509::extension(OCSP_NOCHECK, false, &[0x05, 0x00]),
            ])
            .key_usage(key_usage)
            .sign(self.ca_key)
    }

    /// A `good` response for the end entity, identifying `responder` by
    /// key, carrying `certs` and signed by `responder`.
    fn response(&self, responder: &dyn SignKey, certs: Vec<Vec<u8>>) -> Vec<u8> {
        let ee = support::Cert::try_from(&self.ee).unwrap();
        let ca = support::Cert::try_from(&self.ca).unwrap();
        let cert_id = support::CertId::new(
            CertIdHash::Sha1,
            &HASHERS,
            &ee,
            &ca.subject_public_key_info(),
        )
        .unwrap();
        let response = Response {
            version: None,
            responder_id: support::tlv(0xa2, &support::tlv(0x04, &sha1(&responder.public_key()))),
            produced_at: support::THIS_UPDATE,
            singles: vec![Single::good(&cert_id)],
            extensions: Vec::new(),
            certs,
        };
        let tbs = response.tbs();
        let mut basic = [
            &tbs[..],
            &x509::alg(responder.sig_alg().as_bytes()),
            &x509::bit_string(&responder.sign(&tbs)),
        ]
        .concat();
        if !response.certs.is_empty() {
            let certs = response.certs.concat();
            basic.extend_from_slice(&support::tlv(0xa0, &support::tlv(0x30, &certs)));
        }
        successful(&support::tlv(0x30, &basic))
    }

    fn verify<'r>(
        &self,
        response: &'r [u8],
        algs: &[&dyn SignatureVerificationAlgorithm],
    ) -> Result<VerifiedOcspStatus<'r>, OcspError> {
        let ee = support::Cert::try_from(&self.ee).unwrap();
        let ca = support::Cert::try_from(&self.ca).unwrap();
        let policy = OcspPolicy::stapled(algs, HASHERS, NOW);
        verify_response(response, &ee, &OcspIssuer::from_cert(&ca), &policy)
    }

    /// The status of a response signed by a delegate with `key_usage`.
    fn delegated(
        &self,
        key: &dyn SignKey,
        key_usage: Option<&[u8]>,
    ) -> Result<CertStatus, OcspError> {
        let delegate = self.delegate(key, key_usage);
        let der = self.response(key, vec![delegate]);
        self.verify(&der, &algs()).map(|verified| {
            assert!(matches!(
                verified.signer,
                OcspSigner::Delegate { nocheck: true, .. }
            ));
            verified.status
        })
    }
}

#[test]
fn issuer_signs_directly() {
    for (name, key) in keys("issuing ca") {
        let fx = Fixture::new(key.as_ref());
        let der = fx.response(key.as_ref(), Vec::new());
        let verified = fx.verify(&der, &algs()).unwrap();
        assert_eq!(verified.status, CertStatus::Good, "{name}");
        assert_eq!(verified.signer, OcspSigner::Issuer, "{name}");
        // Only the supplied algorithms are accepted.
        assert_eq!(
            fx.verify(&der, ALGS).err(),
            Some(OcspError::BadSignature(
                support::Error::UnsupportedSignatureAlgorithm
            )),
            "{name}"
        );
    }
}

#[test]
fn delegate_key_usage() {
    let ca_key = Key::ml_dsa(Set::MlDsa65, "issuing ca");
    let fx = Fixture::new(&ca_key);
    for (name, delegate) in keys("ocsp responder") {
        let delegate = delegate.as_ref();
        let ds = ku::DIGITAL_SIGNATURE;
        // digitalSignature, or no keyUsage at all, delegates signing.
        assert_eq!(fx.delegated(delegate, Some(&[ds])), Ok(CertStatus::Good));
        assert_eq!(fx.delegated(delegate, None), Ok(CertStatus::Good));
        assert_eq!(
            fx.delegated(delegate, Some(&[ds, ku::NON_REPUDIATION])),
            Ok(CertStatus::Good)
        );
        // RFC 9909 §6 and RFC 10073 §5.2: no encipherment or agreement
        // bit beside it.
        for forbidden in [
            ku::KEY_ENCIPHERMENT,
            ku::DATA_ENCIPHERMENT,
            ku::KEY_AGREEMENT,
            ku::ENCIPHER_ONLY,
            ku::DECIPHER_ONLY,
        ] {
            assert_eq!(
                fx.delegated(delegate, Some(&[ds, forbidden])),
                Err(OcspError::DelegateKeyUsage),
                "{name} {}",
                ku::NAMES[usize::from(forbidden)]
            );
        }
        // RFC 6960: digitalSignature is still required.
        assert_eq!(
            fx.delegated(delegate, Some(&[ku::NON_REPUDIATION])),
            Err(OcspError::DelegateKeyUsage),
            "{name}"
        );
    }
}

#[test]
fn delegates_under_signature_only_issuers() {
    // The CA and the delegate both signature-only: a composite CA with an
    // SLH-DSA delegate, and the reverse.
    let composite_ca = CompositeKey::mldsa44_p256("issuing ca");
    let slh_ca = SlhKey::new(Slh::HashSha2_128f, "issuing ca");
    let slh_delegate = SlhKey::new(Slh::Sha2_128f, "ocsp responder");
    let composite_delegate = CompositeKey::mldsa65_p256("ocsp responder");
    for (ca, delegate) in [
        (&composite_ca as &dyn SignKey, &slh_delegate as &dyn SignKey),
        (&slh_ca, &composite_delegate),
    ] {
        let fx = Fixture::new(ca);
        let ds = ku::DIGITAL_SIGNATURE;
        assert_eq!(fx.delegated(delegate, Some(&[ds])), Ok(CertStatus::Good));
        assert_eq!(
            fx.delegated(delegate, Some(&[ds, ku::KEY_AGREEMENT])),
            Err(OcspError::DelegateKeyUsage)
        );
    }
}

#[test]
fn large_slh_dsa_response_fits() {
    // An SLH-DSA-SHA2-128f delegate certificate (signed with SLH-DSA)
    // carried in a response signed with SLH-DSA: two 17088-octet
    // signatures.
    let ca = SlhKey::new(Slh::Sha2_128f, "issuing ca");
    let fx = Fixture::new(&ca);
    let delegate = SlhKey::new(Slh::Sha2_128f, "ocsp responder");
    let cert = fx.delegate(&delegate, Some(&[ku::DIGITAL_SIGNATURE]));
    let der = fx.response(&delegate, vec![cert.clone()]);
    assert_eq!(fx.verify(&der, &algs()).unwrap().status, CertStatus::Good);
    assert!(der.len() > 2 * 17_088);
    assert!(der.len() <= MAX_RESPONSE_LEN);
}
