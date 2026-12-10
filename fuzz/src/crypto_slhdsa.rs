//! `browntls-crypto`: SLH-DSA (`slhdsa`, FIPS 205) at all twelve parameter
//! sets, pure and HashSLH-DSA, and its RFC 9909 key encodings.
//!
//! The input is a program of up to [`MAX_OPS`] operations, each an op byte
//! followed by its arguments (parameter-set and algorithm choices, seeds,
//! messages, contexts, signatures, keys, DER and mutations). Every public
//! function of the module is reached, and:
//!
//! - Key generation from fuzzed seeds is byte for byte the RustCrypto
//!   `slh-dsa` oracle's `slh_keygen_internal`; `generate` draws exactly
//!   `3 n` bytes and fails with its source; `slh_keygen_internal` writes
//!   exactly `4 n` bytes or refuses a short buffer untouched; reloading the
//!   private key with fuzzed flips succeeds exactly when only `SK.prf`
//!   changed (anything else breaks the `PK.root` check); lengths, names and
//!   pre-hash functions match FIPS 205 Table 2 and RFC 9909 as the harness
//!   writes them down, and `PreHash::is_adequate_for` follows the FIPS 205
//!   §10.2.2 collision-strength rule (the RFC 9909 function of every set is
//!   adequate; SHA-256 is not for the 192 and 256 sets).
//! - Signing (pure, HashSLH-DSA with the RFC 9909 or any other pre-hash
//!   function; deterministic or hedged with a fuzzed `opt_rand`; into a
//!   buffer or a vector) of a fuzzed message and context is byte for byte
//!   the oracle's `slh_sign_internal` of the `M'` the harness formats
//!   itself (with its own pre-hash and OID encoding), and so is
//!   `slh_sign_internal`. The signature verifies with both; a flipped byte,
//!   another context and the other of pure and HashSLH-DSA are refused. A
//!   key with a corrupted `PK.root` refuses to sign and zeroes the output;
//!   a 256-byte context, a short buffer and a failing source are refused.
//! - Verification of fuzzed keys, messages and signatures (any of the
//!   twelve sets) and of genuine-then-flipped ones (the `f` sets) agrees
//!   with the oracle's verdict, raw (`slh_verify_internal`) and through
//!   [`VerifyingKey::verify`](browntls_crypto::slhdsa::VerifyingKey::verify).
//! - `from_pkcs8_der` and `from_spki_der` on fuzzed DER and on the RFC 9909
//!   Appendix C examples with fuzzed mutations: at most one accepts; errors
//!   are `InvalidEncoding` or `InvalidKey`; an accepted SPKI re-encodes to
//!   its input; an accepted private key is the oracle's key for its seeds,
//!   re-encodes to the harness's DER and parses back.
//! - `OneAsymmetricKey` and `SubjectPublicKeyInfo` values built from fuzzed
//!   choices (version, OID, NULL parameters, attributes, `publicKey`, flips
//!   and truncation of the key) are accepted or refused, with the error
//!   kind and the resulting algorithm, as a model of the rules predicts.
//! - The RFC 9909 Appendix C.3 certificate's self-signature, with fuzzed
//!   flips, verifies exactly when the oracle's does.
//!
//! Signing is the expensive part: keys and signatures come from the `f`
//! sets (a few milliseconds per signature), and each input has a budget in
//! units of about one such signature.

mod encodings;
mod keys;
mod oracle;

use browntls_crypto::Error;
use browntls_crypto::rand::SecureRandom;
use browntls_crypto::slhdsa::{Algorithm, ParameterSet, PreHash};

use crate::input::{Input, put_field, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 8;
/// Cost budget per input.
const BUDGET: u32 = 8;

const OP_KEYGEN: u8 = 0;
const OP_SIGN: u8 = 1;
const OP_VERIFY: u8 = 2;
const OP_PKCS8: u8 = 3;
const OP_PKCS8_BUILD: u8 = 4;
const OP_SPKI: u8 = 5;
const OP_CERT: u8 = 6;
const OPS: usize = 7;

/// Cost of each operation against [`BUDGET`], in [`OPS`] order.
const COST: [u32; OPS] = [1, 4, 3, 2, 1, 1, 1];

/// The parameter sets whose keys and signatures are cheap enough to make
/// per input (FIPS 205 "fast" sets).
const FAST: [ParameterSet; 6] = [
    ParameterSet::Sha2_128f,
    ParameterSet::Sha2_192f,
    ParameterSet::Sha2_256f,
    ParameterSet::Shake128f,
    ParameterSet::Shake192f,
    ParameterSet::Shake256f,
];

/// What the harness knows of each set, in [`ParameterSet::ALL`] order:
/// the FIPS 205 name, `n` and signature length (Table 2), and the RFC 9909
/// pre-hash function of HashSLH-DSA.
const TABLE: [(&str, usize, usize, PreHash); 12] = [
    ("SLH-DSA-SHA2-128s", 16, 7856, PreHash::Sha256),
    ("SLH-DSA-SHA2-128f", 16, 17088, PreHash::Sha256),
    ("SLH-DSA-SHA2-192s", 24, 16224, PreHash::Sha512),
    ("SLH-DSA-SHA2-192f", 24, 35664, PreHash::Sha512),
    ("SLH-DSA-SHA2-256s", 32, 29792, PreHash::Sha512),
    ("SLH-DSA-SHA2-256f", 32, 49856, PreHash::Sha512),
    ("SLH-DSA-SHAKE-128s", 16, 7856, PreHash::Shake128),
    ("SLH-DSA-SHAKE-128f", 16, 17088, PreHash::Shake128),
    ("SLH-DSA-SHAKE-192s", 24, 16224, PreHash::Shake256),
    ("SLH-DSA-SHAKE-192f", 24, 35664, PreHash::Shake256),
    ("SLH-DSA-SHAKE-256s", 32, 29792, PreHash::Shake256),
    ("SLH-DSA-SHAKE-256f", 32, 49856, PreHash::Shake256),
];

/// The position of `set` in [`ParameterSet::ALL`].
fn index(set: ParameterSet) -> usize {
    ParameterSet::ALL
        .iter()
        .position(|&s| s == set)
        .expect("a listed parameter set")
}

/// The last arc of each pre-hash function's OID under
/// `2.16.840.1.101.3.4.2` (NIST hash algorithms), and its output length.
fn hash_arc(ph: PreHash) -> (u8, usize) {
    match ph {
        PreHash::Sha256 => (1, 32),
        PreHash::Sha384 => (2, 48),
        PreHash::Sha512 => (3, 64),
        PreHash::Sha224 => (4, 28),
        PreHash::Sha3_256 => (8, 32),
        PreHash::Sha3_384 => (9, 48),
        PreHash::Sha3_512 => (10, 64),
        PreHash::Shake128 => (11, 32),
        PreHash::Shake256 => (12, 64),
    }
}

/// The DER OBJECT IDENTIFIER (tag and length included) of `ph`.
fn hash_oid(ph: PreHash) -> [u8; 11] {
    let arc = hash_arc(ph).0;
    [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc,
    ]
}

/// A fuzzed algorithm for `set`: pure, HashSLH-DSA with the RFC 9909
/// function, or HashSLH-DSA with any function.
fn algorithm(input: &mut Input<'_>, set: ParameterSet) -> Algorithm {
    match input.choose(3) {
        0 => Algorithm::pure(set),
        1 => Algorithm::hash(set),
        _ => Algorithm::hash_with(set, *input.pick(&PreHash::ALL)),
    }
}

/// The formatted message `M'` of FIPS 205 Algorithms 22 and 23, built by
/// the harness (`ctx` at most 255 bytes).
fn m_prime(alg: Algorithm, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let len = u8::try_from(ctx.len()).expect("a context of at most 255 bytes");
    match alg.pre_hash() {
        None => [&[0, len][..], ctx, msg].concat(),
        Some(ph) => [
            &[1, len][..],
            ctx,
            &hash_oid(ph),
            &oracle::pre_hash(ph, msg),
        ]
        .concat(),
    }
}

/// The RFC 9909 examples (published, not secrets; see
/// `crates/browntls-crypto/tests/data/rfc9909/README.md`).
macro_rules! rfc9909 {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../crates/browntls-crypto/tests/data/rfc9909/",
            $file
        ))
    };
}

/// Appendix C.1: the SLH-DSA-SHA2-128s `SubjectPublicKeyInfo`.
const C1_PUBLIC: &[u8] = rfc9909!("slh-dsa-sha2-128s-public-key.der");
/// Appendix C.2: the matching PKCS #8 private key.
const C2_PRIVATE: &[u8] = rfc9909!("slh-dsa-sha2-128s-private-key.der");
/// Appendix C.3: the self-signed certificate of that key.
const C3_CERT: &[u8] = rfc9909!("slh-dsa-sha2-128s-certificate.der");

/// The `crypto_slhdsa` fuzz target.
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
            OP_KEYGEN => keys::keygen_op(&mut input),
            OP_SIGN => keys::sign_op(&mut input),
            OP_VERIFY => keys::verify_op(&mut input),
            OP_PKCS8 => encodings::pkcs8_op(&mut input),
            OP_PKCS8_BUILD => encodings::build_op(&mut input),
            OP_SPKI => encodings::spki_op(&mut input),
            _ => encodings::cert_op(&mut input),
        }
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
        flip_one(input, bytes);
    }
}

/// Flips one byte of `bytes` (if any) at a fuzzed 16-bit position.
fn flip_one(input: &mut Input<'_>, bytes: &mut [u8]) {
    let at = usize::from(input.u16());
    let x = input.byte() | 1;
    if !bytes.is_empty() {
        let at = at % bytes.len();
        bytes[at] ^= x;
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

/// Returns fixed bytes, and checks that exactly that many are asked for.
struct Fixed(Vec<u8>);

impl SecureRandom for Fixed {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        assert_eq!(
            dest.len(),
            self.0.len(),
            "SLH-DSA draws all it needs at once"
        );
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

/// Starting inputs for `crypto_slhdsa`.
///
/// Unoptimised builds (`cargo test`) are slow at SLH-DSA, SHAKE above all,
/// so the seeds that sign or build keys use SLH-DSA-SHA2-128f, and the
/// other fast sets only generate keys once; fuzzing reaches the rest by
/// changing the set byte.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let seed: Vec<u8> = (0..96u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
    let rnd: Vec<u8> = (0..16u8).map(|i| i.wrapping_mul(11) ^ 0xc3).collect();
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
    // SLH-DSA-SHA2-128f (`FAST[0]`, `ALL[1]`) and its seeds.
    let seeds3 = &seed[..48];

    // Key generation: each algorithm, buffer lengths, flips in each
    // component of the private key (`SK.prf`, bytes 16..32, is the one
    // accepted), then the other fast sets once.
    for (alg, flips) in [
        (&[0u8][..], &[0u8][..]),
        (&[1], &[1, 0, 1, 2]),
        (&[2, 4], &[1, 0, 20, 2]),
        (&[2, 8], &[2, 0, 40, 4, 0, 33, 8]),
    ] {
        seeds.push([&[OP_KEYGEN, 0][..], alg, seeds3, &[0xff], flips, &[0x21]].concat());
    }
    seeds.push([&[OP_KEYGEN, 0, 0][..], seeds3, &[3, 0, 16]].concat());
    for i in 1..4u8 {
        let n = FAST[usize::from(i)].n();
        seeds.push([&[OP_KEYGEN, i, 1][..], &seed[..3 * n], &[0xff, 0, 0x21]].concat());
    }

    // Signing: deterministic into a vector with the internal interface;
    // hedged into a buffer with a corrupted root; HashSLH-DSA with another
    // pre-hash function, hedged into a vector. (The refusals reach
    // `sign_deterministic_into` too.)
    for (alg, mode, check) in [
        (&[0u8][..], &[1u8, 0][..], 1u8),
        (&[1], &[0, 1], 2),
        (&[2, 6], &[0, 0], 0),
    ] {
        let mut s = [&[OP_SIGN, 0][..], alg, seeds3, &field(b"message")].concat();
        s.extend(short(b"context"));
        s.extend(mode);
        if mode[0] == 0 {
            s.extend(&rnd);
        }
        s.extend([2, check, 0, 9, 4, 1]);
        seeds.push(s);
    }

    // Verification of a genuine signature, untouched and with flips in
    // the signature and the key and another context.
    seeds.push(
        [
            &[OP_VERIFY, 1, 0, 0][..],
            seeds3,
            &field(b"m"),
            &short(b"c"),
            &[0, 0, 0],
        ]
        .concat(),
    );
    seeds.push(
        [
            &[OP_VERIFY, 1, 0, 1][..],
            seeds3,
            &field(b"m"),
            &short(b"cc"),
            &[1, 0, 9, 4, 1, 0, 3, 1, 1],
        ]
        .concat(),
    );
    // Fuzzed verification: a key and signature of the right lengths for
    // the SHA2 sets and SLH-DSA-SHAKE-128s, and a short key.
    for i in 0..7u8 {
        let set = ParameterSet::ALL[usize::from(i)];
        let pk = vec![0x11; set.verifying_key_len()];
        let sig = vec![0x22; set.signature_len()];
        seeds.push(
            [
                &[OP_VERIFY, 0, i, 0][..],
                &field(&pk),
                &field(b"m"),
                &[1],
                &sig,
                &[0],
            ]
            .concat(),
        );
    }
    seeds.push([&[OP_VERIFY, 0, 0, 0][..], &field(&[1, 2, 3])].concat());

    // OneAsymmetricKey from parts: the plain key, then each fault (another
    // set's OID: an arbitrary one, HashSLH-DSA of the same set, SHAKE with
    // the same `n`).
    for faults in [
        &[0u8, 0, 0, 0, 0, 0][..],
        &[1, 0, 0, 1, 0, 0],
        &[1, 0, 1, 0, 0, 0],
        &[2, 0, 0, 0, 0, 0],
        &[0, 1, 0, 0, 0, 0],
        &[0, 2, 5, 0, 0, 0, 0],
        &[0, 2, 1, 0, 0, 0, 0],
        &[0, 2, 7, 0, 0, 0, 0],
        &[0, 3, 0, 0, 0, 0],
        &[0, 0, 2, 0, 0, 0],
        &[0, 0, 0, 1, 0, 0],
        &[1, 0, 0, 2, 5, 0, 0],
        &[1, 0, 0, 3, 2, 0, 0],
        &[0, 0, 0, 0, 1, 0],
        &[0, 0, 0, 0, 0, 1, 0, 20, 4],
        &[0, 0, 0, 0, 0, 1, 0, 2, 4],
    ] {
        seeds.push([&[OP_PKCS8_BUILD, 0, 1][..], seeds3, faults].concat());
    }
    // SubjectPublicKeyInfo from parts: each fault.
    for faults in [&[0u8][..], &[1], &[2], &[3], &[4, 7], &[4, 19], &[5]] {
        seeds.push([&[OP_SPKI, 1, 0, 0][..], seeds3, faults, &[0]].concat());
    }

    // DER: each example untouched, the public key and the certificate
    // mutated, and a fuzzed field.
    for source in 1..4u8 {
        seeds.push(vec![OP_PKCS8, source, 0]);
    }
    seeds.push(vec![OP_PKCS8, 1, 1, 0, 0, 30, 0x40]);
    seeds.push(vec![OP_PKCS8, 3, 1, 1, 0, 30, 0]);
    seeds.push([&[OP_PKCS8, 0][..], &field(&[0x30, 0x03, 0x02, 0x01, 0x00])].concat());
    seeds.push(vec![OP_SPKI, 2, 0]);
    seeds.push(vec![OP_SPKI, 2, 1, 0, 0, 40, 1]);
    seeds.push([&[OP_SPKI, 0][..], &field(&[0x30, 0x00]), &[0]].concat());
    // The certificate, untouched and with flips in the signed part and in
    // the signature.
    seeds.push(vec![OP_CERT, 0]);
    seeds.push(vec![OP_CERT, 1, 0, 100, 2]);
    seeds.push(vec![OP_CERT, 2, 0x10, 0, 1, 0x1f, 0xff, 0x80]);
    // Several operations in one input.
    seeds.push(
        [
            &[OP_KEYGEN, 0, 0][..],
            seeds3,
            &[0, 0, 0],
            &[OP_SPKI, 2, 0],
            &[OP_CERT, 0],
            &[OP_PKCS8, 1, 0],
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
        assert_eq!(
            [C1_PUBLIC.len(), C2_PRIVATE.len(), C3_CERT.len()],
            [50, 84, 8241]
        );
    }

    /// The harness's table agrees with the library on every set.
    #[test]
    fn table_matches() {
        for (set, &(name, n, sig_len, ph)) in ParameterSet::ALL.iter().zip(&TABLE) {
            assert_eq!(set.name(), name);
            assert_eq!((set.n(), set.signature_len()), (n, sig_len));
            assert_eq!(set.rfc9909_pre_hash(), ph);
        }
        for ph in PreHash::ALL {
            assert_eq!(ph.oid_der(), &hash_oid(ph));
            assert_eq!(ph.output_len(), hash_arc(ph).1);
        }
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
        let last = [OP_KEYGEN, OP_SPKI, OP_CERT, OP_PKCS8];
        assert!(last.iter().map(|&op| COST[usize::from(op)]).sum::<u32>() <= BUDGET);
    }
}
