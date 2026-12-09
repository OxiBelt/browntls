//! SLH-DSA (FIPS 205), the stateless hash-based signature scheme, at all
//! twelve parameter sets: key generation, pure SLH-DSA and HashSLH-DSA
//! signing (hedged or deterministic) and verification, and the RFC 9909
//! encodings of keys.
//!
//! ```
//! use browntls_crypto::slhdsa::{Algorithm, ParameterSet, SigningKey};
//! use browntls_crypto::rand::OsRng;
//!
//! let alg = Algorithm::pure(ParameterSet::Shake128f);
//! let sk = SigningKey::generate(alg, &OsRng)?;
//! let mut sig = [0u8; 17088];
//! let len = sk.sign_into(b"message", b"", &OsRng, &mut sig)?;
//! sk.verifying_key().verify(b"message", b"", &sig[..len])?;
//! # Ok::<(), browntls_crypto::Error>(())
//! ```
//!
//! # Algorithms and keys
//!
//! An [`Algorithm`] is a [`ParameterSet`] used either as pure SLH-DSA
//! (FIPS 205 Algorithms 22 and 24) or as HashSLH-DSA with a [`PreHash`]
//! function (Algorithms 23 and 25). Every key carries its algorithm and
//! signs and verifies only with it: RFC 9909 §8 forbids using a key
//! identified by a pure SLH-DSA OID for HashSLH-DSA and the reverse, and
//! each RFC 9909 OID maps to exactly one algorithm ([`Algorithm::from_oid`],
//! [`Algorithm::oid`]). Both forms take a context string of at most
//! [`MAX_CONTEXT_LEN`] bytes.
//!
//! * A [`VerifyingKey`] is `PK.seed || PK.root` (`2 n` bytes); any byte
//!   string of that length is accepted.
//! * A [`SigningKey`] is `SK.seed || SK.prf || PK.seed || PK.root` (`4 n`
//!   bytes). [`SigningKey::from_bytes`] (and the PKCS #8 loader) recompute
//!   `PK.root` from `SK.seed` and `PK.seed` and reject the key unless it
//!   equals the stored one (compared in constant time): a corrupted key
//!   would otherwise sign garbage. The check costs one top-layer XMSS tree,
//!   about as much as key generation (see the timings below). `SK.prf`
//!   only randomises signing and cannot be checked.
//! * Signatures are `R || SIG_FORS || SIG_HT`, [`ParameterSet::signature_len`]
//!   bytes. [`SigningKey::sign_into`] writes into a caller buffer and needs
//!   no heap; [`SigningKey::sign`] returns a `Vec` (feature `alloc`).
//!   Verification never allocates and rejects keys and signatures of the
//!   wrong length.
//! * [`slh_keygen_internal`], [`slh_sign_internal`] and
//!   [`slh_verify_internal`] are FIPS 205 Algorithms 18 to 20 on raw byte
//!   strings, for known-answer tests (NIST ACVP) and protocols that format
//!   the message `M'` themselves. They perform no key validation.
//!
//! # X.509 and PKCS #8 encodings (RFC 9909)
//!
//! The 24 RFC 9909 OIDs (`id-slh-dsa-*`, `2.16.840.1.101.3.4.3.20` to
//! `.31`, and `id-hash-slh-dsa-*-with-*`, `.35` to `.46`) identify public
//! keys, private keys and signatures alike; their parameters must be
//! absent, and an `AlgorithmIdentifier` with any parameters (NULL included)
//! is rejected.
//!
//! * [`VerifyingKey::from_spki_der`] and [`VerifyingKey::to_spki_der`]: the
//!   raw public key in the BIT STRING of a `SubjectPublicKeyInfo`.
//! * [`SigningKey::from_pkcs8_der`] and [`SigningKey::to_pkcs8_der`]: the
//!   raw private key in the `privateKey` OCTET STRING of a PKCS #8
//!   `OneAsymmetricKey` (RFC 5958 version 1 or 2; an optional `publicKey`
//!   must equal the key's; attributes are parsed structurally and ignored).
//!   The writer produces version 1 without attributes or public key, as in
//!   RFC 9909 Appendix C.2.
//!
//! # Hedged and deterministic signing
//!
//! [`SigningKey::sign_into`] is the hedged variant FIPS 205 §9.2
//! recommends: `opt_rand` is `n` fresh bytes from the random source, and a
//! failing source fails the call ([`Error::RandomFailure`]) rather than
//! falling back to deterministic signing.
//! [`SigningKey::sign_deterministic_into`] uses `opt_rand = PK.seed`, so
//! signing a message twice repeats the computation exactly, which helps
//! fault and side-channel attacks; use it only where reproducible
//! signatures are required.
//!
//! # Security notes
//!
//! SLH-DSA relies only on the preimage resistance of its hash functions.
//! HashSLH-DSA relies on the collision resistance of the pre-hash function
//! too; the RFC 9909 pre-hash functions have twice the output length of the
//! internal hash for that reason.
//!
//! * A key must not sign more than 2^64 messages (FIPS 205 §11, RFC 9909
//!   §9). Operators that might approach that should count signatures or
//!   bound the key's lifetime.
//! * Fault attacks can forge signatures [CMP2018, Ge2023 in RFC 9909 §9]:
//!   a fault in a lower layer makes a WOTS+ key sign two messages.
//!   Verifying a signature before releasing it does not prevent this for
//!   SLH-DSA; replicating the computation does, at twice the cost, and is
//!   not done here. Signing does compare the root of the top tree with
//!   `PK.root` and fails without output on a mismatch, which catches an
//!   inconsistent key and faults in the top tree only.
//! * Power and electromagnetic side channels can leak the private key
//!   [SLotH in RFC 9909 §9]; this code has no countermeasures beyond
//!   constant-time execution.
//!
//! # Side channels and zeroisation
//!
//! Secret data (`SK.seed`, `SK.prf`, the WOTS+ and FORS private values
//! before they are published, `opt_rand`) only enters the hash functions,
//! whose backends are constant time. Branches and memory indices depend on
//! public data only: the parameter set, the message digest and the
//! indices derived from it, the WOTS+ digits of the (public) message of
//! each layer, and the tree roots. Loading a private key compares the
//! recomputed `PK.root` in constant time.
//!
//! Private keys and `opt_rand` are zeroised on drop. The hash functions of
//! an operation copy `SK.seed` straight into themselves and wipe it, their
//! final blocks and their chaining and sponge states when the operation
//! ends; the SHAKE `F` also wipes its lane copy of the (possibly secret)
//! chain or FORS value. The WOTS+ and FORS buffers of the tree code end
//! up holding public values: each secret value in them is overwritten by
//! the chain or leaf computed from it.
//!
//! Not wiped, as elsewhere in this crate: per-call stack temporaries
//! (byte, word and lane conversions, iterator state), whatever the hash
//! backends leave on the stack or in registers (such as the SHA-2 message
//! schedules and spilled Keccak state), the HMAC and SHAKE states of
//! `PRF_msg`, and the copies moves leave behind. Rust moves values by
//! copying them: creating the hash functions of an operation can leave an
//! unwiped copy of `SK.seed`, and returning a [`SigningKey`] one of the
//! private key, on the stack. Keep keys in place (behind a reference or in
//! a `Box`) where this matters.
//!
//! # Implementation
//!
//! The tree code (WOTS+, XMSS, FORS, hypertree) is generic over the hash
//! family (SHA2 or SHAKE) and takes the parameter set at run time, so it
//! is compiled twice rather than twelve times; `n` only changes slice
//! lengths, never the shape of a hash call, and the hashing dominates the
//! cost. Trees are computed leaf block by leaf block with the
//! authentication path of the signed leaf collected on the way, and the
//! WOTS+ signature and FORS private values of the signed leaf are taken
//! from the leaf computation itself, so signing computes each tree once.
//!
//! * SHA2 sets: the SHA-256 (and, at categories 3 and 5, SHA-512)
//!   chaining value after the `PK.seed` block is computed once per
//!   operation (FIPS 205 §11.2), so `F`, `H` and `PRF` cost one
//!   compression each on the crate's SHA-NI, AVX2, Armv8 and RISC-V
//!   backends.
//! * SHAKE sets: independent calls run four at a time on the four-way
//!   Keccak-f\[1600\] backends (AVX-512VL, AVX2, Armv8 SHA3, Advanced SIMD,
//!   RVV): WOTS+ chains and public keys of four leaves, four FORS leaves,
//!   four inner nodes, and in verification four WOTS+ chains (a lane takes
//!   the next chain as soon as its own ends) and four FORS trees.
//!
//! Memory: no operation allocates. Buffers are sized for `n = 32`, so stack
//! use barely depends on the parameter set. Measured with a thread
//! stack-size probe (x86-64 release build): key generation, verification
//! and signing at every SHAKE set and SLH-DSA-SHA2-128s/f run in the
//! smallest stack a thread can have (16 KiB); signing at
//! SLH-DSA-SHA2-192s/f and -256s/f needs about 25 KiB.
//!
//! Measured on the x86-64 machine this was developed on (Xeon at 2.3 GHz
//! with SHA-NI and AVX-512VL, release build, one thread), in milliseconds
//! for key generation / signing / verification:
//!
//! | Set | SHA2 | SHAKE |
//! |---|---|---|
//! | 128s | 16.9 / 130 / 0.15 | 27.2 / 169 / 0.21 |
//! | 128f | 0.26 / 5.9 / 0.41 | 0.37 / 8.5 / 0.63 |
//! | 192s | 25.0 / 285 / 0.30 | 38.1 / 317 / 0.45 |
//! | 192f | 0.38 / 11.7 / 0.66 | 0.51 / 13.3 / 0.83 |
//! | 256s | 16.9 / 293 / 0.45 | 21.0 / 263 / 0.40 |
//! | 256f | 1.10 / 27.2 / 0.76 | 1.30 / 27.5 / 0.83 |
//!
//! The four-way SHAKE code is about 2.7 to 3 times as fast as one call at a
//! time (SLH-DSA-SHAKE-128f signing 9.0 ms against 23.8 ms, verification
//! 0.56 ms against 1.62 ms; -256f 28.0 ms against 79.6 ms and 0.79 ms
//! against 2.37 ms).

mod adrs;
mod hasher;
mod params;
mod pkcs8;
mod sha2;
mod shake;
mod sign;
mod tree;

#[cfg(test)]
mod kat_tests;
#[cfg(test)]
mod tests;

pub use params::{Algorithm, ParameterSet, PreHash};

use crate::Error;
use crate::hash::{
    HashFunction, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512, Shake128, Shake256,
};
use crate::rand::SecureRandom;
use crate::zeroize::{Zeroize, Zeroizing, zeroize_bytes};
use params::{Family, MAX_N, Params};

/// Maximum context string length in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;
/// The longest public key (`2 n` for `n = 32`).
pub const MAX_VERIFYING_KEY_LEN: usize = 2 * MAX_N;
/// The longest private key (`4 n` for `n = 32`).
pub const MAX_SIGNING_KEY_LEN: usize = 4 * MAX_N;
/// The longest signature (SLH-DSA-*-256f).
pub const MAX_SIGNATURE_LEN: usize = 49856;

const _: () = {
    let mut i = 0;
    while i < ParameterSet::ALL.len() {
        assert!(ParameterSet::ALL[i].signature_len() <= MAX_SIGNATURE_LEN);
        i += 1;
    }
    assert!(ParameterSet::Shake256f.signature_len() == MAX_SIGNATURE_LEN);
};

/// `PK.root` from `SK.seed` and `PK.seed`, on the family's hasher.
fn keygen_root(p: &Params, sk_seed: &[u8], pk_seed: &[u8], root: &mut [u8]) {
    match p.family {
        Family::Shake => sign::keygen::<shake::Shake>(p, sk_seed, pk_seed, root),
        Family::Sha2Cat1 | Family::Sha2Cat35 => {
            sign::keygen::<sha2::Sha2>(p, sk_seed, pk_seed, root);
        }
    }
}

/// `slh_sign_internal` on the family's hasher (`sig` exactly the
/// signature length).
fn sign_raw(
    p: &Params,
    msg: &[&[u8]],
    sk: &[u8],
    opt_rand: &[u8],
    sig: &mut [u8],
) -> Result<(), Error> {
    match p.family {
        Family::Shake => sign::sign::<shake::Shake>(p, msg, sk, opt_rand, sig),
        Family::Sha2Cat1 | Family::Sha2Cat35 => sign::sign::<sha2::Sha2>(p, msg, sk, opt_rand, sig),
    }
}

/// `slh_verify_internal` on the family's hasher; any lengths.
fn verify_raw(p: &Params, msg: &[&[u8]], sig: &[u8], pk: &[u8]) -> bool {
    if sig.len() != p.sig_len() || pk.len() != 2 * p.n {
        return false;
    }
    match p.family {
        Family::Shake => sign::verify::<shake::Shake>(p, msg, sig, pk),
        Family::Sha2Cat1 | Family::Sha2Cat35 => sign::verify::<sha2::Sha2>(p, msg, sig, pk),
    }
}

/// `slh_keygen_internal` (FIPS 205 Algorithm 18): writes the private key
/// `SK.seed || SK.prf || PK.seed || PK.root` to `sk` and returns its length
/// (`4 n`); the public key is its last `2 n` bytes.
///
/// A low-level interface for known-answer tests; [`SigningKey::from_seeds`]
/// is the same with a key object.
///
/// # Errors
///
/// [`Error::InvalidLength`] if a seed is not `n` bytes or `sk` is shorter
/// than `4 n` bytes.
pub fn slh_keygen_internal(
    set: ParameterSet,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    sk: &mut [u8],
) -> Result<usize, Error> {
    let p = set.params();
    let n = p.n;
    if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n || sk.len() < 4 * n {
        return Err(Error::InvalidLength);
    }
    let (seeds, root) = sk[..4 * n].split_at_mut(3 * n);
    seeds[..n].copy_from_slice(sk_seed);
    seeds[n..2 * n].copy_from_slice(sk_prf);
    seeds[2 * n..].copy_from_slice(pk_seed);
    keygen_root(&p, sk_seed, pk_seed, root);
    Ok(4 * n)
}

/// `slh_sign_internal` (FIPS 205 Algorithm 19): signs the formatted message
/// `M'` with the raw private key `sk` into `sig` and returns the signature
/// length. `addrnd` is the `n`-byte additional randomness of hedged
/// signing; `None` signs deterministically (`opt_rand = PK.seed`).
///
/// A low-level interface for known-answer tests and callers that format
/// `M'` themselves; the key is not validated beyond the final root check
/// below. [`SigningKey::sign_into`] formats `M'` from a message and a
/// context.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `sk` is not `4 n` bytes, `addrnd` not `n`
/// bytes or `sig` shorter than the signature length;
/// [`Error::InvalidKey`] if the computed top tree root differs from the
/// key's `PK.root` (`sig` is then zeroed).
pub fn slh_sign_internal(
    set: ParameterSet,
    msg: &[u8],
    sk: &[u8],
    addrnd: Option<&[u8]>,
    sig: &mut [u8],
) -> Result<usize, Error> {
    let p = set.params();
    let n = p.n;
    if sk.len() != 4 * n || addrnd.is_some_and(|r| r.len() != n) || sig.len() < p.sig_len() {
        return Err(Error::InvalidLength);
    }
    let opt_rand = addrnd.unwrap_or(&sk[2 * n..3 * n]);
    sign_raw(&p, &[msg], sk, opt_rand, &mut sig[..p.sig_len()])?;
    Ok(p.sig_len())
}

/// `slh_verify_internal` (FIPS 205 Algorithm 20): verifies `sig` over the
/// formatted message `M'` with the raw public key `pk`.
///
/// A low-level interface for known-answer tests and callers that format
/// `M'` themselves; [`VerifyingKey::verify`] formats it from a message and
/// a context.
///
/// # Errors
///
/// [`Error::InvalidSignature`] for every rejection, including a public key
/// or signature of the wrong length.
pub fn slh_verify_internal(
    set: ParameterSet,
    msg: &[u8],
    sig: &[u8],
    pk: &[u8],
) -> Result<(), Error> {
    if verify_raw(&set.params(), &[msg], sig, pk) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

impl PreHash {
    /// `PH_M`: the digest of `msg` into `out`; returns its length.
    fn digest(self, msg: &[u8], out: &mut [u8; 64]) -> usize {
        fn put<H: HashFunction>(msg: &[u8], out: &mut [u8]) -> usize {
            let d = H::digest(msg);
            out[..H::OUTPUT_LEN].copy_from_slice(d.as_ref());
            H::OUTPUT_LEN
        }
        match self {
            Self::Sha224 => put::<Sha224>(msg, out),
            Self::Sha256 => put::<Sha256>(msg, out),
            Self::Sha384 => put::<Sha384>(msg, out),
            Self::Sha512 => put::<Sha512>(msg, out),
            Self::Sha3_256 => put::<Sha3_256>(msg, out),
            Self::Sha3_384 => put::<Sha3_384>(msg, out),
            Self::Sha3_512 => put::<Sha3_512>(msg, out),
            Self::Shake128 => {
                Shake128::digest_into(msg, &mut out[..32]);
                32
            }
            Self::Shake256 => {
                Shake256::digest_into(msg, &mut out[..64]);
                64
            }
        }
    }
}

/// Calls `f` with the parts of `M'` for `msg` and `ctx` under `alg`: `0 ||
/// |ctx| || ctx || M` for pure SLH-DSA (FIPS 205 Algorithms 22 and 24),
/// `1 || |ctx| || ctx || OID || PH_M` for HashSLH-DSA (Algorithms 23 and
/// 25).
fn with_m_prime<T>(
    alg: Algorithm,
    msg: &[u8],
    ctx: &[u8],
    f: impl FnOnce(&[&[u8]]) -> T,
) -> Result<T, Error> {
    let Ok(len) = u8::try_from(ctx.len()) else {
        return Err(Error::InvalidLength);
    };
    Ok(match alg.pre_hash() {
        None => f(&[&[0, len], ctx, msg]),
        Some(ph) => {
            let mut digest = [0u8; 64];
            let k = ph.digest(msg, &mut digest);
            f(&[&[1, len], ctx, ph.oid_der(), &digest[..k]])
        }
    })
}

/// An SLH-DSA verifying (public) key: `PK.seed || PK.root` and the
/// algorithm it verifies with.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    alg: Algorithm,
    bytes: [u8; MAX_VERIFYING_KEY_LEN],
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.alg)
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// A public key for `alg` from its encoding `PK.seed || PK.root`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is
    /// [`ParameterSet::verifying_key_len`] long.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != alg.parameter_set().verifying_key_len() {
            return Err(Error::InvalidLength);
        }
        let mut key = Self {
            alg,
            bytes: [0; MAX_VERIFYING_KEY_LEN],
        };
        key.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(key)
    }

    /// The algorithm the key verifies with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The encoded key `PK.seed || PK.root`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.alg.parameter_set().verifying_key_len()]
    }

    /// Verifies `sig` over `msg` with context string `ctx`: pure SLH-DSA
    /// (`slh_verify`, FIPS 205 Algorithm 24) or HashSLH-DSA
    /// (`hash_slh_verify`, Algorithm 25), as the key's algorithm says.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than
    /// [`MAX_CONTEXT_LEN`] bytes; [`Error::InvalidSignature`] for every
    /// rejection of the signature, including a wrong length.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let p = self.alg.parameter_set().params();
        if with_m_prime(self.alg, msg, ctx, |m| {
            verify_raw(&p, m, sig, self.as_bytes())
        })? {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// The private key bytes, wiped on drop.
#[derive(Clone)]
struct KeyBytes([u8; MAX_SIGNING_KEY_LEN]);

impl Zeroize for KeyBytes {
    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// An SLH-DSA signing (private) key: `SK.seed || SK.prf || PK.seed ||
/// PK.root` and the algorithm it signs with. Zeroised on drop.
pub struct SigningKey {
    sk: Zeroizing<KeyBytes>,
    vk: VerifyingKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.vk.alg)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generates a key (`slh_keygen`, FIPS 205 Algorithm 21): `SK.seed`,
    /// `SK.prf` and `PK.seed` are `3 n` fresh bytes from `rng`, in that
    /// order.
    ///
    /// # Errors
    ///
    /// [`Error::RandomFailure`] if `rng` fails.
    pub fn generate(alg: Algorithm, rng: &dyn SecureRandom) -> Result<Self, Error> {
        let n = alg.parameter_set().n();
        let mut seeds = Zeroizing(KeyBytes([0; MAX_SIGNING_KEY_LEN]));
        rng.fill(&mut seeds.0.0[..3 * n])?;
        let s = &seeds.0.0;
        Self::from_seeds(alg, &s[..n], &s[n..2 * n], &s[2 * n..3 * n])
    }

    /// Derives the key from its seeds (`slh_keygen_internal`, FIPS 205
    /// Algorithm 18), each `n` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if a seed is not `n` bytes long.
    pub fn from_seeds(
        alg: Algorithm,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self, Error> {
        let mut key = Self::empty(alg);
        slh_keygen_internal(
            alg.parameter_set(),
            sk_seed,
            sk_prf,
            pk_seed,
            &mut key.sk.0.0,
        )?;
        key.set_public();
        Ok(key)
    }

    /// Loads the encoding `SK.seed || SK.prf || PK.seed || PK.root` and
    /// checks that `PK.root` is the root that `SK.seed` and `PK.seed`
    /// derive (compared in constant time). The check costs one top-layer
    /// XMSS tree, as much as key generation.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] unless `bytes` is
    /// [`ParameterSet::signing_key_len`] long; [`Error::InvalidKey`] if
    /// `PK.root` does not match.
    pub fn from_bytes(alg: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        let set = alg.parameter_set();
        let n = set.n();
        if bytes.len() != set.signing_key_len() {
            return Err(Error::InvalidLength);
        }
        let mut root = [0u8; MAX_N];
        keygen_root(
            &set.params(),
            &bytes[..n],
            &bytes[2 * n..3 * n],
            &mut root[..n],
        );
        if !crate::ct::eq_bytes(&root[..n], &bytes[3 * n..]).declassify() {
            return Err(Error::InvalidKey);
        }
        let mut key = Self::empty(alg);
        key.sk.0.0[..4 * n].copy_from_slice(bytes);
        key.set_public();
        Ok(key)
    }

    /// An all-zero key for `alg`, to be filled in place.
    fn empty(alg: Algorithm) -> Self {
        Self {
            sk: Zeroizing(KeyBytes([0; MAX_SIGNING_KEY_LEN])),
            vk: VerifyingKey {
                alg,
                bytes: [0; MAX_VERIFYING_KEY_LEN],
            },
        }
    }

    /// Copies `PK.seed || PK.root` from the private key to the public key.
    fn set_public(&mut self) {
        let n = self.vk.alg.parameter_set().n();
        self.vk.bytes[..2 * n].copy_from_slice(&self.sk.0.0[2 * n..4 * n]);
    }

    /// The algorithm the key signs with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.vk.alg
    }

    /// The corresponding verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.vk
    }

    /// The encoded private key `SK.seed || SK.prf || PK.seed || PK.root`
    /// (secret).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.sk.0.0[..self.vk.alg.parameter_set().signing_key_len()]
    }

    /// Signs with `opt_rand` into `sig` (at least the signature length).
    fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: &[u8],
        sig: &mut [u8],
    ) -> Result<usize, Error> {
        let p = self.vk.alg.parameter_set().params();
        let len = p.sig_len();
        let Some(sig) = sig.get_mut(..len) else {
            return Err(Error::InvalidLength);
        };
        with_m_prime(self.vk.alg, msg, ctx, |m| {
            sign_raw(&p, m, self.as_bytes(), opt_rand, sig)
        })??;
        Ok(len)
    }

    /// Hedged signing of `msg` with context string `ctx` into `sig`: pure
    /// SLH-DSA (`slh_sign`, FIPS 205 Algorithm 22) or HashSLH-DSA
    /// (`hash_slh_sign`, Algorithm 23), as the key's algorithm says, with
    /// `opt_rand` `n` fresh bytes from `rng`. Writes the first
    /// [`ParameterSet::signature_len`] bytes of `sig` and returns that
    /// length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `ctx` is longer than
    /// [`MAX_CONTEXT_LEN`] bytes or `sig` is too short;
    /// [`Error::RandomFailure`] if `rng` fails (there is no deterministic
    /// fallback); [`Error::InvalidKey`] if the signature fails the final
    /// root check (see the [module documentation](self)).
    pub fn sign_into(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &dyn SecureRandom,
        sig: &mut [u8],
    ) -> Result<usize, Error> {
        let set = self.vk.alg.parameter_set();
        let n = set.n();
        // Check every length before drawing randomness.
        if ctx.len() > MAX_CONTEXT_LEN || sig.len() < set.signature_len() {
            return Err(Error::InvalidLength);
        }
        let mut opt_rand = Zeroizing([0u8; MAX_N]);
        rng.fill(&mut opt_rand.0[..n])?;
        self.sign_with(msg, ctx, &opt_rand.0[..n], sig)
    }

    /// Deterministic signing (`opt_rand = PK.seed`, FIPS 205 §10.2.1) of
    /// `msg` with context string `ctx` into `sig`; otherwise as
    /// [`Self::sign_into`]. See the [module documentation](self) for why
    /// hedged signing is preferable.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_into`], without the random source.
    pub fn sign_deterministic_into(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sig: &mut [u8],
    ) -> Result<usize, Error> {
        let n = self.vk.alg.parameter_set().n();
        let pk_seed = &self.as_bytes()[2 * n..3 * n];
        self.sign_with(msg, ctx, pk_seed, sig)
    }

    /// [`Self::sign_into`] into a new vector of the signature length.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_into`].
    #[cfg(feature = "alloc")]
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &dyn SecureRandom,
    ) -> Result<alloc::vec::Vec<u8>, Error> {
        let mut sig = alloc::vec![0u8; self.vk.alg.parameter_set().signature_len()];
        self.sign_into(msg, ctx, rng, &mut sig)?;
        Ok(sig)
    }

    /// [`Self::sign_deterministic_into`] into a new vector of the signature
    /// length.
    ///
    /// # Errors
    ///
    /// As [`Self::sign_deterministic_into`].
    #[cfg(feature = "alloc")]
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<alloc::vec::Vec<u8>, Error> {
        let mut sig = alloc::vec![0u8; self.vk.alg.parameter_set().signature_len()];
        self.sign_deterministic_into(msg, ctx, &mut sig)?;
        Ok(sig)
    }
}
