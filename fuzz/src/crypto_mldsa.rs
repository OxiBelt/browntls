//! `browntls-crypto`: ML-DSA (`mldsa`, FIPS 204) at the 44, 65 and 87
//! parameter sets and its RFC 9881 key encodings.
//!
//! The input is a program of up to [`MAX_OPS`] operations, each an op byte
//! followed by its arguments (a parameter-set byte for the key and
//! signature operations, seeds, messages, contexts, signatures, keys, DER
//! and mutations). Every public function of the module is reached, and:
//!
//! - Key generation from a fuzzed seed gives the public key and the
//!   expanded private key of the RustCrypto `ml-dsa` oracle; `generate`
//!   draws exactly the 32-byte seed from its random source and fails with
//!   it; the encodings of both keys round-trip. Keys report the detected
//!   backend, a key pinned to a fuzz-chosen available backend
//!   (`from_seed_with_backend`) is the same key, and unavailable backends
//!   are refused (`Backend::{detect, is_available, available}`).
//! - Signing with a fuzzed seed, message, context (up to 255 bytes) and
//!   `rnd` is byte for byte the oracle's `ML-DSA.Sign_internal` (`rnd = 0`
//!   for `sign_deterministic`); the signatures verify with both, and a
//!   flipped signature byte, another message or another context verifies
//!   with neither. A 256-byte context and a failing random source are
//!   refused. A key reloaded from its expanded encoding signs identically.
//!   The signing key and a second verifier run on fuzz-chosen available
//!   backends (`with_backend`), so the SIMD backends meet the oracle too.
//! - Verification of a fuzzed or genuine-then-mutated signature under a
//!   fuzzed or genuine public key, message and context agrees with the
//!   oracle's verdict; a key of the wrong length is refused.
//! - `from_expanded_bytes` of a genuine expanded key with fuzzed flips
//!   accepts exactly when only `K` (bytes 32..64, which nothing binds)
//!   changed; any accepted expanded key derives the oracle's public key and
//!   signs as the oracle does with the same bytes.
//! - `from_pkcs8_der` and `from_spki_der` on fuzzed DER, and on the RFC 9881
//!   Appendix C keys with fuzzed mutations: at most one parameter set
//!   accepts an input; errors are `InvalidEncoding` or `InvalidKey`;
//!   an accepted SPKI re-encodes to its input byte for byte; an accepted
//!   private key re-encodes in every form it can (see
//!   `encodings::check_signing_key`) to the harness's own DER encoding of
//!   it, which parses back to the same key; and an input that is exactly
//!   `version`, `privateKeyAlgorithm` and `privateKey` (no attributes, no
//!   `publicKey`) re-encodes in its own CHOICE form to the input with
//!   `version` set to 0. The unmodified Appendix C.1 keys load, give the
//!   Appendix C.2 public keys, and the Appendix C.4 keys are refused.
//! - `OneAsymmetricKey` values built by the harness from fuzzed choices
//!   (version, algorithm parameters, CHOICE form, short seed, flips in the
//!   expanded key, attributes, `publicKey` correct, wrong or with unused
//!   bits) are accepted or refused, with the error kind, exactly as a model
//!   of the documented rules predicts.
//!
//! Signing is the expensive part, so each input has a budget in units of
//! about one ML-DSA-87 key generation.

mod encodings;
mod keys;
mod oracle;

use browntls_crypto::Error;
use browntls_crypto::mldsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use browntls_crypto::rand::SecureRandom;

use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 16;
/// Cost budget per input.
const BUDGET: u32 = 24;

const OP_KEYGEN: u8 = 0;
const OP_SIGN: u8 = 1;
const OP_VERIFY: u8 = 2;
const OP_EXPANDED: u8 = 3;
const OP_PKCS8: u8 = 4;
const OP_PKCS8_BUILD: u8 = 5;
const OP_SPKI: u8 = 6;
const OPS: usize = 7;

/// Cost of each operation against [`BUDGET`], in [`OPS`] order.
const COST: [u32; OPS] = [4, 12, 3, 4, 8, 6, 1];

/// A parameter set with its oracle.
pub(crate) trait Set: ParameterSet + oracle::Oracle {}

impl<T: ParameterSet + oracle::Oracle> Set for T {}

macro_rules! rfc9881 {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../crates/browntls-crypto/tests/data/rfc9881/",
            $file
        ))
    };
}

/// What an RFC 9881 Appendix C file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// C.1: a private key, of parameter set `0` (44), `1` (65) or `2` (87).
    Private(usize),
    /// C.2: a `SubjectPublicKeyInfo`.
    Public(usize),
    /// C.4: an inconsistent ML-DSA-44 private key.
    Inconsistent,
}

/// The RFC 9881 Appendix C keys (published examples, not secrets; see
/// `crates/browntls-crypto/tests/data/rfc9881/README.md`).
const FIXTURES: [(Kind, &[u8]); 15] = [
    (Kind::Private(0), rfc9881!("ml-dsa-44-seed.der")),
    (Kind::Private(0), rfc9881!("ml-dsa-44-expanded.der")),
    (Kind::Private(0), rfc9881!("ml-dsa-44-both.der")),
    (Kind::Private(1), rfc9881!("ml-dsa-65-seed.der")),
    (Kind::Private(1), rfc9881!("ml-dsa-65-expanded.der")),
    (Kind::Private(1), rfc9881!("ml-dsa-65-both.der")),
    (Kind::Private(2), rfc9881!("ml-dsa-87-seed.der")),
    (Kind::Private(2), rfc9881!("ml-dsa-87-expanded.der")),
    (Kind::Private(2), rfc9881!("ml-dsa-87-both.der")),
    (Kind::Public(0), rfc9881!("ml-dsa-44-public-key.der")),
    (Kind::Public(1), rfc9881!("ml-dsa-65-public-key.der")),
    (Kind::Public(2), rfc9881!("ml-dsa-87-public-key.der")),
    (Kind::Inconsistent, rfc9881!("ml-dsa-44-inconsistent-1.der")),
    (Kind::Inconsistent, rfc9881!("ml-dsa-44-inconsistent-2.der")),
    (Kind::Inconsistent, rfc9881!("ml-dsa-44-inconsistent-3.der")),
];

/// The `crypto_mldsa` fuzz target.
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
            OP_PKCS8 => encodings::pkcs8_op(&mut input),
            OP_SPKI => encodings::spki_op(&mut input),
            _ => match input.choose(3) {
                0 => set_op::<MlDsa44>(op, &mut input),
                1 => set_op::<MlDsa65>(op, &mut input),
                _ => set_op::<MlDsa87>(op, &mut input),
            },
        }
    }
}

fn set_op<P: Set>(op: u8, input: &mut Input<'_>) {
    match op {
        OP_KEYGEN => keys::keygen_op::<P>(input),
        OP_SIGN => keys::sign_op::<P>(input),
        OP_VERIFY => keys::verify_op::<P>(input),
        OP_EXPANDED => keys::expanded_op::<P>(input),
        _ => encodings::build_op::<P>(input),
    }
}

/// `len` bytes from the input, zero-padded.
fn exact(input: &mut Input<'_>, len: usize) -> Vec<u8> {
    let mut out = input.bytes(len).to_vec();
    out.resize(len, 0);
    out
}

/// Flips bytes of `bytes`: a count (0 to 3), then for each a 16-bit
/// position and a byte to XOR in (made odd, so never zero).
fn flip(input: &mut Input<'_>, bytes: &mut [u8]) {
    for _ in 0..input.choose(4) {
        let at = usize::from(input.u16());
        let x = input.byte() | 1;
        if !bytes.is_empty() {
            let at = at % bytes.len();
            bytes[at] ^= x;
        }
    }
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

/// Returns a fixed 32-byte value, and checks that 32 bytes are asked for.
struct Fixed([u8; 32]);

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        assert_eq!(dest.len(), 32, "ML-DSA draws 32 bytes at a time");
        dest.copy_from_slice(&self.0);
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

/// Starting inputs for `crypto_mldsa`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let seed: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
    let rnd: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(11) ^ 0xc3).collect();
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
    for set in 0..3u8 {
        let (pk_len, sk_len, sig_len) =
            [(1312, 2560, 2420), (1952, 4032, 3309), (2592, 4896, 4627)][usize::from(set)];
        let op = |op: u8| [op, set];
        // key generation, with wrong key lengths
        seeds.push([&op(OP_KEYGEN)[..], &seed, &[0, 0]].concat());
        seeds.push([&op(OP_KEYGEN)[..], &[0; 32], &[0x05, 0x21]].concat());
        // signing: empty context, a context, the longest context
        seeds.push(
            [
                &op(OP_SIGN)[..],
                &seed,
                &field(b"message"),
                &[0],
                &rnd,
                &[0, 7, 1, 9],
            ]
            .concat(),
        );
        seeds.push(
            [
                &op(OP_SIGN)[..],
                &seed,
                &field(&[0x33; 300]),
                &short(b"context"),
                &rnd,
                &[1, 2, 3, 4],
            ]
            .concat(),
        );
        seeds.push(
            [
                &op(OP_SIGN)[..],
                &seed,
                &field(b""),
                &short(&[0xa5; 255]),
                &rnd,
                &[0, 0, 0, 0],
            ]
            .concat(),
        );
        // verification: genuine key and signature, untouched and flipped;
        // fuzzed signature of the right length; fuzzed key; short key
        let genuine = [
            &op(OP_VERIFY)[..],
            &[0],
            &seed,
            &field(b"m"),
            &short(b"c"),
            &[0],
        ]
        .concat();
        seeds.push([&genuine[..], &[0]].concat());
        seeds.push([&genuine[..], &[1, 0, 10, 4]].concat());
        seeds.push([&op(OP_VERIFY)[..], &[0], &seed, &field(b"m"), &[0, 1], &rnd].concat());
        seeds.push(
            [
                &op(OP_VERIFY)[..],
                &[1],
                &vec![0x11; pk_len],
                &field(b"m"),
                &[0, 2],
                &field(&rnd),
            ]
            .concat(),
        );
        let mut fuzzed_key = [&op(OP_VERIFY)[..], &[2]].concat();
        fuzzed_key.extend(field(&vec![0x11; pk_len]));
        fuzzed_key.extend([&field(b"m")[..], &[0, 1], &vec![0x22; sig_len]].concat());
        seeds.push(fuzzed_key);
        seeds.push([&op(OP_VERIFY)[..], &[2], &field(&[1, 2, 3])].concat());
        // expanded keys: raw of the right and a wrong length; genuine,
        // flipped in K, in rho, in t0, twice at one place
        seeds.push([&op(OP_EXPANDED)[..], &[0], &field(&[7; 40])].concat());
        seeds.push([&op(OP_EXPANDED)[..], &[1], &vec![0x42; sk_len]].concat());
        for flips in [
            &[0u8][..],
            &[1, 0, 40, 0x80],
            &[1, 0, 3, 1],
            &[1, 0x09, 0xf0, 2],
            &[2, 0, 70, 4, 0, 70, 4],
        ] {
            seeds.push([&op(OP_EXPANDED)[..], &[2], &seed, flips, &short(b"msg")].concat());
        }
        // OneAsymmetricKey from parts: every form, then each fault
        for form in 0..3u8 {
            for version in 0..2u8 {
                seeds.push(
                    [
                        &op(OP_PKCS8_BUILD)[..],
                        &seed,
                        &[version, 0, form, 0, 0, 0, 0],
                    ]
                    .concat(),
                );
            }
            // v1 with attributes and a correct publicKey
            seeds.push(
                [
                    &op(OP_PKCS8_BUILD)[..],
                    &seed,
                    &[1, 0, form, 0, 0, 1],
                    &short(b"attr"),
                    &[1],
                ]
                .concat(),
            );
        }
        for faults in [
            &[2u8, 0, 0, 0, 0, 0, 0][..],
            &[0, 1, 0, 0, 0, 0, 0],
            &[0, 2, 0, 0, 0, 0, 0],
            &[0, 0, 0, 1, 0, 0, 0],
            &[0, 0, 2, 1, 0, 0, 0],
            &[0, 0, 1, 0, 1, 0, 40, 1, 0, 0],
            &[0, 0, 1, 0, 1, 0, 0, 1, 0, 0],
            &[0, 0, 2, 0, 1, 0, 40, 1, 0, 0],
            &[0, 0, 0, 0, 0, 2, 0],
            &[0, 0, 0, 0, 0, 0, 1],
            &[1, 0, 0, 0, 0, 0, 2, 0, 9, 4],
            &[1, 0, 2, 0, 0, 0, 3, 2],
        ] {
            seeds.push([&op(OP_PKCS8_BUILD)[..], &seed, faults].concat());
        }
    }
    // DER: each fixture untouched and with a mutation, a raw field, and a
    // genuine SPKI.
    for (i, _) in FIXTURES.iter().enumerate() {
        let i = u8::try_from(i + 2).unwrap_or(0);
        for op in [OP_PKCS8, OP_SPKI] {
            seeds.push(vec![op, i, 0]);
            seeds.push(vec![op, i, 1, 0, 0, 30, 0x40]);
            seeds.push(vec![op, i, 1, 1, 0, 30, 0]);
        }
    }
    seeds.push(
        [
            &[OP_PKCS8, 0][..],
            &field(&[0x30, 0x03, 0x02, 0x01, 0x00]),
            &[0],
        ]
        .concat(),
    );
    seeds.push([&[OP_SPKI, 0][..], &field(&[0x30, 0x00]), &[0]].concat());
    for set in 0..3u8 {
        seeds.push([&[OP_SPKI, 1, set][..], &seed, &[0]].concat());
    }
    // Several operations in one input.
    seeds.push(
        [
            &[OP_KEYGEN, 0][..],
            &seed,
            &[0, 0],
            &[OP_SPKI, 1, 2],
            &seed,
            &[0],
            &[OP_PKCS8, 2, 0],
        ]
        .concat(),
    );
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_have_the_rfc_lengths() {
        let lens: Vec<usize> = FIXTURES.iter().map(|(_, der)| der.len()).collect();
        assert_eq!(
            lens,
            [
                54, 2588, 2626, 54, 4060, 4098, 54, 4924, 4962, 1334, 1974, 2614, 2626, 2588, 2588
            ]
        );
    }

    /// Every seed runs, and the seeds fit the budget (one operation each,
    /// apart from the last).
    #[test]
    fn seeds_run_within_the_budget() {
        let seeds = seeds();
        for seed in &seeds {
            run(seed);
        }
        assert!(COST.iter().all(|&c| c <= BUDGET));
        assert!(
            COST[usize::from(OP_KEYGEN)] + COST[usize::from(OP_SPKI)] + COST[usize::from(OP_PKCS8)]
                <= BUDGET
        );
    }
}
