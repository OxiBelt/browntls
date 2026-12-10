//! `browntls-crypto`: Composite ML-DSA (`composite_mldsa`, RFC 10073), the
//! eighteen algorithms and their X.509 and PKCS #8 encodings.
//!
//! The input is a program of up to [`MAX_OPS`] operations, each an op byte
//! followed by its arguments (algorithm choices, seeds, scalars, messages,
//! contexts, signatures, keys, DER and mutations). Every public function of
//! the module is reached, and:
//!
//! - The algorithm table (names, labels, ML-DSA parameter sets, pre-hash
//!   functions, traditional components, OIDs, sizes) matches the harness's
//!   own copy of RFC 10073 §6, §6.1 and Appendix A; `from_oid` on fuzzed
//!   bytes finds exactly the harness's match; the message representative of
//!   a fuzzed message and context is the `M'` the harness builds with the
//!   RustCrypto hashes, and a 256-byte context is refused.
//! - Private keys built by the harness from a fuzzed ML-DSA seed and a
//!   fuzzed EC scalar (`ECPrivateKey` with or without the public key, or
//!   with a fault: no `namedCurve`, another curve, version 0, a short
//!   scalar, trailing data), a fuzzed EdDSA seed, or an RSA key of the
//!   RFC 10073 Appendix E vectors (with fuzzed flips) load exactly when the
//!   harness's model says (the oracles decide which EC scalars are valid);
//!   a loaded key's public key has the oracle's ML-DSA key, re-encodes to
//!   its input (or, for an `ECPrivateKey` with its public key, to the form
//!   without), and round-trips through PKCS #8 and SPKI.
//! - Signing (hedged from a fuzzed stream, deterministic, or with a failing
//!   source) of a fuzzed message and context: the signature verifies with
//!   ours and, component by component over the harness's `M'`, with the
//!   RustCrypto `ml-dsa` crate (with the label as context) and the
//!   `p256`/`p384`/`p521`/`bp256`/`bp384`/`ed25519-dalek`/`ed448-goldilocks`
//!   oracles; deterministic signatures of the non-RSA algorithms equal the
//!   oracles' byte for byte; a flipped byte, a truncation, another context
//!   or another algorithm's key is refused.
//! - Verification of fuzzed and mutated keys and signatures agrees with the
//!   oracles' verdict (for the non-RSA algorithms); keys that load are their
//!   own encoding.
//! - `from_pkcs8_der` and `from_spki_der` on fuzzed DER and on mutated
//!   Appendix E encodings: errors are `InvalidEncoding` or `InvalidKey`; an
//!   accepted SPKI re-encodes to its input, an accepted private key
//!   re-encodes to a PKCS #8 that loads the same key, and the untouched
//!   vectors re-encode to themselves.
//! - The Appendix E self-signed certificates verify, and refuse fuzzed
//!   flips.
//!
//! RSA key generation takes seconds, so generation covers the other
//! algorithms (and the failing source for all).

mod encodings;
mod keys;
mod oracle;

use std::sync::OnceLock;

use browntls_crypto::Error;
use browntls_crypto::composite_mldsa::{Algorithm, EcdsaCurve, MlDsaLevel, PreHash, Traditional};
use browntls_crypto::hash::HashAlgorithm;
use browntls_crypto::rand::SecureRandom;
use sha2::Digest as _;

use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 8;
/// Cost budget per input.
const BUDGET: u32 = 8;

const OP_META: u8 = 0;
const OP_KEY: u8 = 1;
const OP_SIGN: u8 = 2;
const OP_VERIFY: u8 = 3;
const OP_GENERATE: u8 = 4;
const OP_PKCS8: u8 = 5;
const OP_SPKI: u8 = 6;
const OP_CERT: u8 = 7;
const OPS: usize = 8;

/// Cost of each operation against [`BUDGET`], in op order.
const COST: [u32; OPS] = [1, 2, 3, 1, 2, 1, 1, 1];

/// The harness's copy of RFC 10073 §6 (and §6.1, Appendix A), in OID order:
/// name, label, ML-DSA set, pre-hash, traditional algorithm (`R` RSA-PSS,
/// `P` RSA PKCS #1 v1.5, `E` ECDSA, `D` EdDSA), its size (modulus bits,
/// curve field bits or EdDSA key length) and hash, and the maximum
/// signature length.
type Row = (
    &'static str,
    &'static str,
    u8,
    PreHash,
    char,
    usize,
    HashAlgorithm,
    usize,
);

#[rustfmt::skip]
const TABLE: [Row; 18] = [
    ("id-MLDSA44-RSA2048-PSS-SHA256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", 44, PreHash::Sha256, 'R', 2048, HashAlgorithm::Sha256, 2676),
    ("id-MLDSA44-RSA2048-PKCS15-SHA256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", 44, PreHash::Sha256, 'P', 2048, HashAlgorithm::Sha256, 2676),
    ("id-MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA44-Ed25519-SHA512", 44, PreHash::Sha512, 'D', 32, HashAlgorithm::Sha512, 2484),
    ("id-MLDSA44-ECDSA-P256-SHA256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", 44, PreHash::Sha256, 'E', 256, HashAlgorithm::Sha256, 2492),
    ("id-MLDSA65-RSA3072-PSS-SHA512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", 65, PreHash::Sha512, 'R', 3072, HashAlgorithm::Sha256, 3693),
    ("id-MLDSA65-RSA3072-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", 65, PreHash::Sha512, 'P', 3072, HashAlgorithm::Sha256, 3693),
    ("id-MLDSA65-RSA4096-PSS-SHA512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", 65, PreHash::Sha512, 'R', 4096, HashAlgorithm::Sha384, 3821),
    ("id-MLDSA65-RSA4096-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", 65, PreHash::Sha512, 'P', 4096, HashAlgorithm::Sha384, 3821),
    ("id-MLDSA65-ECDSA-P256-SHA512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", 65, PreHash::Sha512, 'E', 256, HashAlgorithm::Sha256, 3381),
    ("id-MLDSA65-ECDSA-P384-SHA512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", 65, PreHash::Sha512, 'E', 384, HashAlgorithm::Sha384, 3413),
    ("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", 65, PreHash::Sha512, 'E', 256, HashAlgorithm::Sha256, 3381),
    ("id-MLDSA65-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512", 65, PreHash::Sha512, 'D', 32, HashAlgorithm::Sha512, 3373),
    ("id-MLDSA87-ECDSA-P384-SHA512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", 87, PreHash::Sha512, 'E', 384, HashAlgorithm::Sha384, 4731),
    ("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", 87, PreHash::Sha512, 'E', 384, HashAlgorithm::Sha384, 4731),
    ("id-MLDSA87-Ed448-SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256", 87, PreHash::Shake256, 'D', 57, HashAlgorithm::Sha512, 4741),
    ("id-MLDSA87-RSA3072-PSS-SHA512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", 87, PreHash::Sha512, 'R', 3072, HashAlgorithm::Sha256, 5011),
    ("id-MLDSA87-RSA4096-PSS-SHA512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", 87, PreHash::Sha512, 'R', 4096, HashAlgorithm::Sha384, 5139),
    ("id-MLDSA87-ECDSA-P521-SHA512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512", 87, PreHash::Sha512, 'E', 521, HashAlgorithm::Sha512, 4766),
];

/// The position of `alg` in [`Algorithm::ALL`] (and [`TABLE`]).
fn index(alg: Algorithm) -> usize {
    Algorithm::ALL
        .iter()
        .position(|&a| a == alg)
        .expect("a listed algorithm")
}

/// A fuzzed algorithm.
fn algorithm(input: &mut Input<'_>) -> Algorithm {
    *input.pick(&Algorithm::ALL)
}

/// Whether the harness has an oracle for the traditional component.
fn has_oracle(alg: Algorithm) -> bool {
    !matches!(
        alg.traditional(),
        Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. }
    )
}

/// The `OP_META` operation: the table, `from_oid` and the message
/// representative.
fn meta_op(input: &mut Input<'_>) {
    let alg = algorithm(input);
    let (name, label, level, ph, kind, size, hash, max_sig) = TABLE[index(alg)];
    assert_eq!(alg.name(), name);
    assert_eq!(alg.label(), label);
    assert_eq!(alg.max_signature_len(), max_sig);
    let (set_name, pk_len, sig_len) = match level {
        44 => ("ML-DSA-44", 1312, 2420),
        65 => ("ML-DSA-65", 1952, 3309),
        _ => ("ML-DSA-87", 2592, 4627),
    };
    let set: MlDsaLevel = alg.ml_dsa();
    assert_eq!(
        (set.name(), set.public_key_len(), set.signature_len()),
        (set_name, pk_len, sig_len)
    );
    assert_eq!(alg.pre_hash(), ph);
    assert_eq!(ph.output_len(), if ph == PreHash::Sha256 { 32 } else { 64 });
    let trad = alg.traditional();
    match (kind, trad) {
        (
            'R',
            Traditional::RsaPss {
                modulus_bits,
                hash: h,
            },
        )
        | (
            'P',
            Traditional::RsaPkcs1v15 {
                modulus_bits,
                hash: h,
            },
        ) => {
            assert_eq!((modulus_bits, h), (size, hash));
            assert_eq!(trad.max_signature_len(), size / 8);
        }
        ('E', Traditional::Ecdsa { curve, hash: h }) => {
            assert_eq!(h, hash);
            let (bits, oid, der_max): (usize, &[u8], usize) = match curve {
                EcdsaCurve::P256 => (256, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 72),
                EcdsaCurve::P384 => (384, &[0x2b, 0x81, 0x04, 0x00, 0x22], 104),
                EcdsaCurve::P521 => (521, &[0x2b, 0x81, 0x04, 0x00, 0x23], 139),
                EcdsaCurve::BrainpoolP256r1 => (
                    256,
                    &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
                    72,
                ),
                EcdsaCurve::BrainpoolP384r1 => (
                    384,
                    &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
                    104,
                ),
            };
            assert_eq!(bits, size);
            assert_eq!(curve.oid(), oid);
            assert_eq!(curve.public_key_len(), 1 + 2 * size.div_ceil(8));
            assert_eq!(curve.max_signature_len(), der_max);
            assert_eq!(trad.max_signature_len(), der_max);
            let brainpool = name.contains("brainpool");
            assert_eq!(
                brainpool,
                matches!(
                    curve,
                    EcdsaCurve::BrainpoolP256r1 | EcdsaCurve::BrainpoolP384r1
                )
            );
        }
        ('D', Traditional::Ed25519) => assert_eq!(size, 32),
        ('D', Traditional::Ed448) => assert_eq!(size, 57),
        _ => panic!("{name}: {trad:?}"),
    }
    if matches!(trad, Traditional::Ed25519 | Traditional::Ed448) {
        assert_eq!(trad.max_signature_len(), 2 * size);
    }
    // 1.3.6.1.5.5.7.6.(37 + index)
    let oid = [
        0x2b,
        0x06,
        0x01,
        0x05,
        0x05,
        0x07,
        0x06,
        37 + index(alg) as u8,
    ];
    assert_eq!(alg.oid(), oid);
    assert_eq!(Algorithm::from_oid(&oid), Some(alg));
    let fuzzed = input.short_field();
    let expected = match fuzzed {
        [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, arc] if (37..=54).contains(arc) => {
            Some(Algorithm::ALL[usize::from(arc - 37)])
        }
        _ => None,
    };
    assert_eq!(Algorithm::from_oid(fuzzed), expected);

    let msg = input.field();
    let long = input.bool();
    let ctx = if long {
        vec![0x33; 256]
    } else {
        input.short_field().to_vec()
    };
    match alg.message_representative(msg, &ctx) {
        Ok(m) => {
            assert!(!long);
            assert_eq!(m, oracle::m_prime(alg, msg, &ctx));
        }
        Err(e) => {
            assert!(long);
            assert_eq!(e, Error::InvalidLength);
        }
    }
}

/// The `crypto_composite_mldsa` fuzz target.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let mut budget = BUDGET;
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        let op = u8::try_from(input.choose(OPS)).unwrap_or(0);
        let cost = COST[usize::from(op)];
        if cost > budget {
            break;
        }
        budget -= cost;
        match op {
            OP_META => meta_op(&mut input),
            OP_KEY => keys::key_op(&mut input),
            OP_SIGN => keys::sign_op(&mut input),
            OP_VERIFY => keys::verify_op(&mut input),
            OP_GENERATE => keys::generate_op(&mut input),
            OP_PKCS8 => encodings::pkcs8_op(&mut input),
            OP_SPKI => encodings::spki_op(&mut input),
            _ => encodings::cert_op(&mut input),
        }
    }
}

/// One RFC 10073 Appendix E test case.
struct Case {
    pk: Vec<u8>,
    x5c: Vec<u8>,
    sk: Vec<u8>,
    sk_pkcs8: Vec<u8>,
    s: Vec<u8>,
}

/// The Appendix E vectors (published, not secrets; see
/// `crates/browntls-crypto/tests/data/rfc10073/README.md`).
const VECTORS: &str =
    include_str!("../../crates/browntls-crypto/tests/data/rfc10073/testvectors.json");

/// Decodes standard Base64 with padding.
fn b64(s: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.as_bytes().chunks(4) {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        let mut acc = 0u32;
        for &c in &chunk[..chunk.len() - pad] {
            acc = (acc << 6) | value(c);
        }
        acc <<= 6 * (4 - (chunk.len() - pad)) as u32;
        out.extend_from_slice(&acc.to_be_bytes()[1..4 - pad]);
    }
    out
}

/// The string value of `"key": "..."` in `object` (the vectors' values hold
/// no escapes).
fn json_str<'a>(object: &'a str, key: &str) -> &'a str {
    let tag = format!("\"{key}\": \"");
    let start = object.find(&tag).expect("a field of the vectors") + tag.len();
    let len = object[start..].find('"').expect("a terminated string");
    &object[start..start + len]
}

/// The Appendix E composite cases, in [`Algorithm::ALL`] order.
fn vectors() -> &'static [Case] {
    static CASES: OnceLock<Vec<Case>> = OnceLock::new();
    CASES.get_or_init(|| {
        let digest = sha2::Sha256::digest(VECTORS.as_bytes());
        assert_eq!(
            digest[..4],
            [0xa6, 0x0f, 0x69, 0x7f],
            "the RFC 10073 vectors file"
        );
        let objects: Vec<&str> = VECTORS.split("\"tcId\"").skip(1).collect();
        Algorithm::ALL
            .iter()
            .map(|alg| {
                let object = objects
                    .iter()
                    .map(|o| format!("\"tcId\"{o}"))
                    .find(|o| json_str(o, "tcId") == alg.name())
                    .expect("a vector for every algorithm");
                Case {
                    pk: b64(json_str(&object, "pk")),
                    x5c: b64(json_str(&object, "x5c")),
                    sk: b64(json_str(&object, "sk")),
                    sk_pkcs8: b64(json_str(&object, "sk_pkcs8")),
                    s: b64(json_str(&object, "s")),
                }
            })
            .collect()
    })
}

/// The Appendix E message.
const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// `len` bytes from the input, zero-padded.
fn exact(input: &mut Input<'_>, len: usize) -> Vec<u8> {
    let mut out = input.bytes(len).to_vec();
    out.resize(len, 0);
    out
}

/// Flips one byte of `bytes` (if any) at a fuzzed 16-bit position; returns
/// whether it did.
fn flip_one(input: &mut Input<'_>, bytes: &mut [u8]) -> bool {
    let at = usize::from(input.u16());
    let x = input.byte() | 1;
    if bytes.is_empty() {
        return false;
    }
    let at = at % bytes.len();
    bytes[at] ^= x;
    true
}

/// Mutates `bytes`: a count (0 to 3), then for each a kind (flip,
/// truncate, insert, overwrite), a 16-bit position and a byte.
fn mutate(input: &mut Input<'_>, bytes: &mut Vec<u8>) {
    for _ in 0..input.choose(4) {
        let kind = input.choose(4);
        let at = usize::from(input.u16());
        let b = input.byte();
        let at = at % (bytes.len() + 1);
        match kind {
            0 if at < bytes.len() => bytes[at] ^= b | 1,
            1 => bytes.truncate(at),
            2 => bytes.insert(at, b),
            _ if at < bytes.len() => bytes[at] = b,
            _ => bytes.push(b),
        }
    }
}

/// A deterministic random stream (SHA-256 of a seed and a counter), so that
/// hedged signing and key generation are reproducible per input.
struct Stream {
    seed: [u8; 32],
    counter: std::cell::Cell<u64>,
}

impl Stream {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: std::cell::Cell::new(0),
        }
    }
}

impl SecureRandom for Stream {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        for chunk in dest.chunks_mut(32) {
            let n = self.counter.get();
            self.counter.set(n + 1);
            let block = sha2::Sha256::new()
                .chain_update(self.seed)
                .chain_update(n.to_be_bytes())
                .finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

/// A random source that always fails.
struct Failing;

impl SecureRandom for Failing {
    fn fill(&self, _dest: &mut [u8]) -> Result<(), Error> {
        Err(Error::RandomFailure)
    }
}

/// Starting inputs for `crypto_composite_mldsa`.
///
/// Unoptimised builds (`cargo test`) are slow at ML-DSA-87 and RSA, so the
/// seeds that sign mostly use ML-DSA-44 algorithms; fuzzing reaches the rest
/// by changing the algorithm byte.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let field = |bytes: &[u8]| {
        let mut out = Vec::new();
        put_field(&mut out, bytes);
        out
    };
    let short = |bytes: &[u8]| {
        let mut out = Vec::new();
        put_short_field(&mut out, bytes);
        out
    };
    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(29) ^ 0x6c).collect();
    let scalar: Vec<u8> = (0..66u8).map(|i| i.wrapping_mul(13) ^ 0x21).collect();

    // The table, an OID, M' with a context and the over-long context.
    for alg in 0..18u8 {
        let oid = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 37 + alg];
        seeds.push(
            [
                &[OP_META, alg][..],
                &short(&oid),
                &field(b"message"),
                &[0],
                &short(b"ctx"),
            ]
            .concat(),
        );
    }
    seeds.push([&[OP_META, 14][..], &short(&[1, 2]), &field(b"m"), &[1]].concat());

    // Keys: each algorithm once (RSA from the vectors), each EC fault, the
    // public key embedded, a flipped RSA key and an invalid EC scalar.
    let secret = |alg: u8| -> Vec<u8> {
        let (_, _, _, _, kind, size, _, _) = TABLE[usize::from(alg)];
        match kind {
            'E' => {
                let mut d = scalar[..size.div_ceil(8)].to_vec();
                if size == 521 {
                    d[0] = 1;
                }
                d
            }
            'D' => scalar[..size].to_vec(),
            _ => vec![0],
        }
    };
    for alg in 0..18u8 {
        seeds.push([&[OP_KEY, alg][..], &seed, &[0, 0], &secret(alg)].concat());
    }
    for fault in 1..7u8 {
        seeds.push([&[OP_KEY, 3][..], &seed, &[fault, 0], &secret(3)].concat());
    }
    seeds.push([&[OP_KEY, 3][..], &seed, &[0, 1], &secret(3)].concat());
    seeds.push([&[OP_KEY, 1][..], &seed, &[0, 0], &[1, 0, 40, 4]].concat());
    seeds.push([&[OP_KEY, 3][..], &seed, &[0, 0], &[0xff; 32]].concat());

    // Signing: hedged, deterministic and with a failing source, on the
    // ML-DSA-44 algorithms; each with a flip check.
    for (alg, mode) in [
        (3u8, 0u8),
        (3, 1),
        (2, 1),
        (2, 0),
        (0, 0),
        (1, 1),
        (0, 1),
        (1, 2),
    ] {
        seeds.push(
            [
                &[OP_SIGN, alg][..],
                &seed,
                &[0, 0],
                &secret(alg),
                &field(b"message"),
                &short(b"context"),
                &[mode],
                &seed,
                &[0, 9, 4],
            ]
            .concat(),
        );
    }
    seeds.push(
        [
            &[OP_SIGN, 14][..],
            &seed,
            &[0, 0],
            &secret(14),
            &field(b""),
            &short(b""),
            &[1],
            &[0, 1, 2],
        ]
        .concat(),
    );

    // Verification: each vector untouched, mutated, and a fuzzed key.
    for alg in 0..18u8 {
        seeds.push(vec![OP_VERIFY, alg, 1, 0, 1, 0]);
    }
    seeds.push(vec![OP_VERIFY, 3, 1, 1, 0, 0, 100, 1, 1, 0]);
    seeds.push(vec![OP_VERIFY, 2, 1, 0, 1, 1, 1, 0x0a, 0x00, 0x10]);
    seeds.push(
        [
            &[OP_VERIFY, 3, 0][..],
            &field(&[4; 1377]),
            &field(&[0x30; 2492]),
        ]
        .concat(),
    );

    // Generation, and a failing source for an RSA algorithm.
    for alg in [2u8, 3, 8, 10, 13, 14, 17] {
        seeds.push([&[OP_GENERATE, alg, 0][..], &seed, &field(b"m")].concat());
    }
    seeds.push(vec![OP_GENERATE, 0, 1]);

    // PKCS #8 and SPKI: the vectors untouched and mutated, built with
    // faults, and fuzzed DER.
    for alg in 0..18u8 {
        seeds.push(vec![OP_PKCS8, 1, alg, 0]);
    }
    for build in 0..6u8 {
        seeds.push(vec![OP_PKCS8, 2, 2, build]);
    }
    seeds.push(vec![OP_PKCS8, 1, 3, 1, 0, 0, 20, 0x40]);
    seeds.push([&[OP_PKCS8, 0][..], &field(&[0x30, 0x03, 0x02, 0x01, 0x00])].concat());
    for alg in 0..18u8 {
        seeds.push(vec![OP_SPKI, 1, alg, 0, 0]);
    }
    for fault in 1..5u8 {
        seeds.push(vec![OP_SPKI, 1, 2, fault, 0]);
    }
    seeds.push(vec![OP_SPKI, 1, 3, 0, 1, 0, 0, 30, 1]);
    seeds.push([&[OP_SPKI, 0][..], &field(&[0x30, 0x00])].concat());

    // Certificates: untouched and flipped.
    for alg in 0..18u8 {
        seeds.push(vec![OP_CERT, alg, 0]);
    }
    seeds.push(vec![OP_CERT, 3, 1, 0, 100, 2]);
    seeds.push(vec![OP_CERT, 2, 1, 0x10, 0, 0x81]);

    // Several operations in one input.
    seeds.push(
        [
            &[OP_META, 2][..],
            &short(&[]),
            &field(b""),
            &[0, 0],
            &[OP_SPKI, 1, 2, 0, 0],
            &[OP_CERT, 2, 0],
            &[OP_PKCS8, 1, 2, 0],
        ]
        .concat(),
    );
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vectors_load() {
        let cases = vectors();
        assert_eq!(cases.len(), 18);
        for (case, alg) in cases.iter().zip(Algorithm::ALL) {
            assert!(
                case.pk.len() > alg.ml_dsa().public_key_len(),
                "{}",
                alg.name()
            );
            assert!(
                case.s.len() > alg.ml_dsa().signature_len(),
                "{}",
                alg.name()
            );
            assert!(case.s.len() <= alg.max_signature_len(), "{}", alg.name());
            assert!(!case.sk.is_empty() && !case.x5c.is_empty());
        }
        assert_eq!(b64("TWFu"), b"Man");
        assert_eq!(b64("TWE="), b"Ma");
        assert_eq!(b64("TQ=="), b"M");
    }

    /// Every seed runs, and the seeds fit the budget (one operation each,
    /// apart from the last).
    #[test]
    fn seeds_run_within_the_budget() {
        for seed in &seeds() {
            run(seed);
        }
        assert!(COST.iter().all(|&c| c <= BUDGET));
        let last = [OP_META, OP_SPKI, OP_CERT, OP_PKCS8];
        assert!(last.iter().map(|&op| COST[usize::from(op)]).sum::<u32>() <= BUDGET);
    }

    /// The harness's expectations hold over mutated seeds: one-bit flips,
    /// truncations and insertions, as the workspace seed test makes them.
    #[test]
    fn mutated_seeds_hold_to_the_expectations() {
        let rounds: usize = std::env::var("COMPOSITE_MUTATION_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for seed in &seeds() {
            for _ in 0..rounds {
                let mut mutated = seed.clone();
                let at = (next() % mutated.len().max(1) as u64) as usize;
                match next() % 3 {
                    0 if !mutated.is_empty() => mutated[at] ^= 1 << (next() % 8),
                    1 => mutated.truncate(at),
                    _ => mutated.insert(at.min(mutated.len()), next() as u8),
                }
                run(&mutated);
            }
        }
    }
}
