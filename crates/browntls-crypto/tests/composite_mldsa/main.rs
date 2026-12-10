//! Composite ML-DSA (RFC 10073) integration tests: the Appendix E test
//! vectors for all eighteen algorithms and the three pure ML-DSA ones
//! (`vectors`), negative and label-binding tests (`negative`), encoding
//! tests (`encodings`), differential tests against independent
//! implementations of the components (`oracle`) and an ignored timing
//! measurement (`timing`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod encodings;
mod negative;
mod oracle;
mod timing;
mod vectors;

use std::sync::OnceLock;

use browntls_crypto::composite_mldsa::{Algorithm, SigningKey};
use browntls_crypto::der::{Reader, tag};
use browntls_crypto::hash::{HashFunction, Sha256};

/// Path of the RFC 10073 Appendix E test vectors.
const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/rfc10073/testvectors.json"
);

/// SHA-256 of the vectors file (recorded in `tests/data/rfc10073/README.md`).
const VECTORS_SHA256: &str = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0";

/// One Appendix E test case, decoded.
#[derive(Debug)]
pub(crate) struct Case {
    pub(crate) tc_id: String,
    pub(crate) pk: Vec<u8>,
    pub(crate) x5c: Vec<u8>,
    pub(crate) sk: Vec<u8>,
    pub(crate) sk_pkcs8: Vec<u8>,
    pub(crate) s: Vec<u8>,
    pub(crate) s_with_context: Vec<u8>,
}

/// The decoded vectors: the message, the context and the cases.
#[derive(Debug)]
pub(crate) struct Vectors {
    pub(crate) m: Vec<u8>,
    pub(crate) ctx: Vec<u8>,
    pub(crate) cases: Vec<Case>,
}

impl Vectors {
    /// The case of a composite algorithm.
    pub(crate) fn case(&self, alg: Algorithm) -> &Case {
        self.cases
            .iter()
            .find(|c| c.tc_id == alg.name())
            .unwrap_or_else(|| panic!("no vector for {}", alg.name()))
    }
}

/// Decodes standard Base64 with padding (test data only).
pub(crate) fn b64(s: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad Base64 character {c:#x}"),
        }
    };
    let s = s.as_bytes();
    assert_eq!(s.len() % 4, 0, "Base64 length");
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.chunks(4) {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        let mut acc = 0u32;
        for &c in &chunk[..4 - pad] {
            acc = (acc << 6) | value(c);
        }
        acc <<= 6 * pad as u32;
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    out
}

/// Loads the vectors once per test binary, after checking the file's
/// SHA-256.
pub(crate) fn vectors() -> &'static Vectors {
    static V: OnceLock<Vectors> = OnceLock::new();
    V.get_or_init(|| {
        let raw = std::fs::read(VECTORS).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&raw)), VECTORS_SHA256);
        let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let field = |v: &serde_json::Value, k: &str| b64(v[k].as_str().unwrap());
        let cases = json["tests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Case {
                tc_id: t["tcId"].as_str().unwrap().to_owned(),
                pk: field(t, "pk"),
                x5c: field(t, "x5c"),
                sk: field(t, "sk"),
                sk_pkcs8: field(t, "sk_pkcs8"),
                s: field(t, "s"),
                s_with_context: field(t, "sWithContext"),
            })
            .collect();
        Vectors {
            m: field(&json, "m"),
            ctx: field(&json, "ctx"),
            cases,
        }
    })
}

/// The signing key of a composite case, loaded once per test binary (RSA
/// private keys run a self-test on load).
pub(crate) fn vector_key(alg: Algorithm) -> &'static SigningKey {
    static KEYS: OnceLock<Vec<SigningKey>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        Algorithm::ALL
            .iter()
            .map(|&a| SigningKey::from_bytes(a, &vectors().case(a).sk).unwrap())
            .collect()
    });
    &keys[Algorithm::ALL.iter().position(|&a| a == alg).unwrap()]
}

/// The parts of an X.509 certificate a self-signature check needs.
#[derive(Debug)]
pub(crate) struct Certificate<'a> {
    /// The DER `tbsCertificate`, tag and length included.
    pub(crate) tbs: &'a [u8],
    /// The OBJECT IDENTIFIER contents of `tbsCertificate.signature`.
    pub(crate) tbs_signature_oid: &'a [u8],
    /// The DER `subjectPublicKeyInfo`, tag and length included.
    pub(crate) spki: &'a [u8],
    /// The OBJECT IDENTIFIER contents of `signatureAlgorithm`.
    pub(crate) signature_oid: &'a [u8],
    /// Whether both `AlgorithmIdentifier`s have absent parameters.
    pub(crate) parameters_absent: bool,
    /// The `signatureValue` octets.
    pub(crate) signature: &'a [u8],
}

/// Reads one TLV and returns it whole, tag and length included.
fn read_raw<'a>(r: &mut Reader<'a>) -> &'a [u8] {
    let before = r.remaining();
    r.read_any().unwrap();
    &before[..before.len() - r.remaining().len()]
}

/// Reads an `AlgorithmIdentifier`: its OID and whether parameters are
/// absent.
fn read_alg_id<'a>(r: &mut Reader<'a>) -> (&'a [u8], bool) {
    let mut alg = r.read_sequence().unwrap();
    let oid = alg.read_oid().unwrap();
    (oid, alg.is_empty())
}

/// A minimal test-only X.509 parser (RFC 5280 §4.1).
pub(crate) fn parse_certificate(der: &[u8]) -> Certificate<'_> {
    let mut outer = Reader::new(der);
    let mut cert = outer.read_sequence().unwrap();
    assert!(outer.is_empty());
    let tbs = read_raw(&mut cert);
    let (signature_oid, absent) = read_alg_id(&mut cert);
    let signature = cert.read_bit_string_octets().unwrap();
    assert!(cert.is_empty());

    let mut t = Reader::new(tbs).read_sequence().unwrap();
    t.read_optional(tag::context_constructed(0)).unwrap(); // version
    t.read(tag::INTEGER).unwrap(); // serialNumber
    let (tbs_signature_oid, tbs_absent) = read_alg_id(&mut t);
    t.read_sequence().unwrap(); // issuer
    t.read_sequence().unwrap(); // validity
    t.read_sequence().unwrap(); // subject
    let spki = read_raw(&mut t);
    Certificate {
        tbs,
        tbs_signature_oid,
        spki,
        signature_oid,
        parameters_absent: absent && tbs_absent,
        signature,
    }
}
