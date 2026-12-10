//! Published examples through the RustCrypto provider's defaults: the
//! RFC 10073 Appendix E vectors (eighteen composite ML-DSA and three
//! ML-DSA self-signed certificates, each with a signature `s` over `m`
//! with the empty context and `sWithContext` over `m` with `ctx`), shared
//! with `browntls-pki/tests/composite_rfc10073.rs` by relative path, and
//! the RFC 9909 Appendix C.3 SLH-DSA-SHA2-128s CA certificate with its
//! Appendix C.2 private key, shared with `browntls-crypto`'s tests (see the
//! README next to each file for its provenance). The Ed448 composite is
//! the one the provider refuses.

use std::time::Duration;

use browntls_core::client::verify_server_cert_signed_by_trust_anchor;
use browntls_core::crypto::rustcrypto;
use browntls_core::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, SignatureVerificationAlgorithm, UnixTime,
};
use browntls_core::server::ParsedCertificate;
use browntls_core::{CertificateError, Error, RootCertStore};
use browntls_crypto::slhdsa;
use browntls_pki::{AlgorithmIdentifier, Cert, InvalidSignature, alg_id};
use sha2::Digest as _;

use crate::ml_dsa::Key;
use crate::x509::{self, CertSpec};
use crate::{
    COMPOSITE_IDS, Chain, UNSUPPORTED, classical_provider, default_provider, is_ed448,
    ml_dsa_x509_provider, native_alg, native_provider, rc_alg,
};

const VECTORS: &str = include_str!("../../../browntls-pki/tests/data/rfc10073/testvectors.json");

/// The SHA-256 the `browntls-pki` test records for the vector file
/// (lamps-wg/draft-composite-sigs commit
/// f0627ab34acfe1aee0abce4bee91ed2b577eab76, `src/testvectors.json`).
const VECTORS_SHA256: &str = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0";

const C3_CERT: &[u8] =
    include_bytes!("../../../browntls-crypto/tests/data/rfc9909/slh-dsa-sha2-128s-certificate.der");
const C2_KEY: &[u8] =
    include_bytes!("../../../browntls-crypto/tests/data/rfc9909/slh-dsa-sha2-128s-private-key.der");

/// 2027-01-01T00:00:00Z, inside the vector certificates' validity period
/// (2026-01-06 to 2036-01-07).
fn vector_time() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(1_798_761_600))
}

/// Standard Base64 with padding (RFC 4648 §4).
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

pub(crate) struct Vector {
    pub(crate) tc_id: String,
    pub(crate) pk: Vec<u8>,
    pub(crate) x5c: Vec<u8>,
    pub(crate) sk: Vec<u8>,
    pub(crate) sk_pkcs8: Vec<u8>,
    pub(crate) s: Vec<u8>,
    pub(crate) s_with_context: Vec<u8>,
}

pub(crate) struct Vectors {
    pub(crate) m: Vec<u8>,
    pub(crate) tests: Vec<Vector>,
}

/// The `"name": "value"` pairs of the file in order. The file holds only
/// objects, arrays and strings without escapes, so splitting at quotes
/// gives the strings at odd positions and the separators between them.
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

/// The Appendix E vectors, checked against the recorded digest.
pub(crate) fn vectors() -> Vectors {
    assert_eq!(
        hex::encode(sha2::Sha256::digest(VECTORS.as_bytes())),
        VECTORS_SHA256
    );
    let mut m = None;
    let mut tests: Vec<Vec<(&str, &str)>> = Vec::new();
    for (name, value) in string_fields(VECTORS) {
        match name {
            "m" => m = Some(base64(value)),
            "ctx" => {}
            "tcId" => tests.push(vec![(name, value)]),
            _ => tests.last_mut().unwrap().push((name, value)),
        }
    }
    let tests = tests
        .into_iter()
        .map(|fields| {
            let get = |name: &str| fields.iter().find(|(n, _)| *n == name).unwrap().1;
            Vector {
                tc_id: get("tcId").to_owned(),
                pk: base64(get("pk")),
                x5c: base64(get("x5c")),
                sk: base64(get("sk")),
                sk_pkcs8: base64(get("sk_pkcs8")),
                s: base64(get("s")),
                s_with_context: base64(get("sWithContext")),
            }
        })
        .collect();
    Vectors {
        m: m.unwrap(),
        tests,
    }
}

/// The identifier of a vector's `tcId`.
pub(crate) fn identifier(tc_id: &str) -> AlgorithmIdentifier {
    match tc_id {
        "id-ML-DSA-44" => alg_id::ML_DSA_44,
        "id-ML-DSA-65" => alg_id::ML_DSA_65,
        "id-ML-DSA-87" => alg_id::ML_DSA_87,
        other => {
            COMPOSITE_IDS
                .iter()
                .find(|(alg, _)| alg.name() == other)
                .unwrap_or_else(|| panic!("unknown tcId {other}"))
                .1
        }
    }
}

fn path(
    der: &CertificateDer<'_>,
    algs: &[&dyn SignatureVerificationAlgorithm],
) -> Result<(), Error> {
    let mut roots = RootCertStore::empty();
    roots.add(der.clone().into_owned()).unwrap();
    let parsed = ParsedCertificate::try_from(der).unwrap();
    verify_server_cert_signed_by_trust_anchor(&parsed, &roots, &[], vector_time(), algs)
}

/// Every Appendix E certificate but the Ed448 one verifies with the
/// provider's default list, through `SignedData` and through path
/// validation as its own trust anchor; the classical list refuses all of
/// them and the X.509-only ML-DSA list the composite ones. The Ed448
/// certificate is refused as unsupported by every list of this provider
/// (the native provider's default accepts it). `s` verifies with the
/// algorithm of the identifier, as it does with the native one;
/// `sWithContext` (another context) and a tampered `s` do not, nor does
/// any other algorithm of the list.
#[test]
fn rfc10073_vectors_verify_with_the_default_provider() {
    let v = vectors();
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(v.tests.len(), 21);
    let default = default_provider().signature_verification_algorithms.all;
    let classical = classical_provider().signature_verification_algorithms.all;
    let ml_dsa_only = ml_dsa_x509_provider().signature_verification_algorithms.all;
    let native = native_provider().signature_verification_algorithms.all;
    let mut verified = 0;
    for t in &v.tests {
        let id = identifier(&t.tc_id);
        let is_composite = !t.tc_id.starts_with("id-ML-DSA-");
        let der = CertificateDer::from(t.x5c.clone());
        let cert = Cert::try_from(&der).unwrap();
        let spki = cert.subject_public_key_info();
        let signed = cert.signed_data();
        assert_eq!(signed.algorithm(), id.as_bytes(), "{}", t.tc_id);
        assert_eq!(
            signed.verify_signature(native, &spki),
            Ok(()),
            "{}",
            t.tc_id
        );
        assert_eq!(
            signed.verify_signature(classical, &spki),
            Err(browntls_pki::Error::UnsupportedSignatureAlgorithm),
            "{}",
            t.tc_id
        );
        assert_eq!(path(&der, classical), Err(UNSUPPORTED), "{}", t.tc_id);
        assert_eq!(
            signed.verify_signature(ml_dsa_only, &spki).is_ok(),
            !is_composite,
            "{}",
            t.tc_id
        );

        if is_ed448(id) {
            assert!(rc_alg(id).is_none());
            for algs in [default, ml_dsa_only] {
                assert_eq!(
                    signed.verify_signature(algs, &spki),
                    Err(browntls_pki::Error::UnsupportedSignatureAlgorithm),
                );
                assert_eq!(path(&der, algs), Err(UNSUPPORTED));
            }
            continue;
        }
        let alg = rc_alg(id).unwrap();
        assert_eq!(
            signed.verify_signature(default, &spki),
            Ok(()),
            "{}",
            t.tc_id
        );
        assert_eq!(path(&der, default), Ok(()), "{}", t.tc_id);

        // `s` and `sWithContext`, with this provider and the native one.
        for alg in [alg, native_alg(id)] {
            assert_eq!(
                alg.verify_signature(&t.pk, &v.m, &t.s),
                Ok(()),
                "{}",
                t.tc_id
            );
            assert_eq!(
                alg.verify_signature(&t.pk, &v.m, &t.s_with_context),
                Err(InvalidSignature),
                "{}",
                t.tc_id
            );
        }
        for index in [0, t.s.len() / 2, t.s.len() - 1] {
            let tampered = x509::flip(t.s.clone(), index);
            assert!(alg.verify_signature(&t.pk, &v.m, &tampered).is_err());
        }
        for other in default.iter().filter(|a| a.public_key_alg_id() != id) {
            assert!(
                other.verify_signature(&t.pk, &v.m, &t.s).is_err(),
                "{} {other:?}",
                t.tc_id
            );
        }
        verified += 1;
    }
    // Three ML-DSA and seventeen composite certificates.
    assert_eq!(verified, 20);
}

/// The default key loader loads the ML-DSA vectors' private keys and
/// refuses the composite ones, Ed448 included, with an error that names
/// composite ML-DSA: no standardised TLS signature scheme exists for them.
#[test]
fn rfc10073_private_keys_and_the_default_key_loader() {
    let key_provider = rustcrypto::default_provider().key_provider;
    for t in vectors().tests {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(t.sk_pkcs8.clone()));
        let result = key_provider.load_private_key(der);
        if t.tc_id.starts_with("id-ML-DSA-") {
            assert!(result.is_ok(), "{}", t.tc_id);
            continue;
        }
        match result {
            Err(Error::General(msg)) => assert!(
                msg.starts_with("composite ML-DSA private keys cannot authenticate TLS"),
                "{}: {msg}",
                t.tc_id
            ),
            other => panic!("{}: {other:?}", t.tc_id),
        }
    }
}

/// The RFC 9909 Appendix C.3 CA certificate: its self-signature verifies
/// with the default list only, and as a root it anchors a chain issued
/// with its Appendix C.2 key (a pure SLH-DSA-SHA2-128s signature, the
/// "small" parameter set) through `WebPkiServerVerifier`.
#[test]
fn rfc9909_certificate_and_chain() {
    let der = CertificateDer::from(C3_CERT);
    let cert = Cert::try_from(&der).unwrap();
    let spki = cert.subject_public_key_info();
    assert_eq!(
        cert.signed_data().algorithm(),
        alg_id::SLH_DSA_SHA2_128S.as_bytes()
    );
    let default = default_provider().signature_verification_algorithms.all;
    let classical = classical_provider().signature_verification_algorithms.all;
    let ml_dsa_only = ml_dsa_x509_provider().signature_verification_algorithms.all;
    assert_eq!(cert.signed_data().verify_signature(default, &spki), Ok(()));
    for algs in [classical, ml_dsa_only] {
        assert_eq!(
            cert.signed_data().verify_signature(algs, &spki),
            Err(browntls_pki::Error::UnsupportedSignatureAlgorithm)
        );
    }

    // An end entity issued by the Appendix C.2 key under the C.3 subject.
    let issuer = slhdsa::SigningKey::from_pkcs8_der(C2_KEY).unwrap();
    assert_eq!(
        x509::spki(
            alg_id::SLH_DSA_SHA2_128S.as_bytes(),
            issuer.verifying_key().as_bytes()
        ),
        spki.as_ref()
    );
    let issuer = crate::SlhKey {
        key: Box::new(issuer),
    };
    let ee_key = Key::p256();
    let mut spec = CertSpec::ee("end entity", "unused", &ee_key);
    spec.issuer = x509::tlv(0x30, cert.subject());
    let chain = Chain {
        root: C3_CERT.to_vec(),
        intermediates: Vec::new(),
        ee: spec.sign(&issuer),
    };
    assert_eq!(chain.verify_server(default_provider(), &[]), Ok(()));
    assert_eq!(
        chain.verify_server(classical_provider(), &[]),
        Err(UNSUPPORTED)
    );
    assert_eq!(
        chain.verify_server(ml_dsa_x509_provider(), &[]),
        Err(UNSUPPORTED)
    );
    let mut tampered = spec.signed(&issuer);
    let sig = x509::flip(tampered.signature().to_vec(), 100);
    tampered.set_signature(&sig);
    let chain = Chain {
        ee: tampered.der(),
        ..chain
    };
    assert_eq!(
        chain.verify_server(default_provider(), &[]),
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    );
}
