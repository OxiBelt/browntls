//! SLH-DSA (FIPS 205) signature verification for X.509 (RFC 9909) with the
//! RustCrypto `slh-dsa` crate: pure SLH-DSA and HashSLH-DSA at all twelve
//! parameter sets.
//!
//! The algorithms are re-exported from [`super::verify`], the list from
//! [`super`] (the `rustcrypto` module), which documents which lists the
//! provider uses by default. The design is that of the native provider's
//! SLH-DSA algorithms (`crypto::native::verify::SlhDsaVerify`).

use core::fmt;

use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, VerifyingKey,
};

/// The twelve FIPS 205 parameter sets, in the order of the RFC 9909
/// identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Set {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

impl Set {
    /// The FIPS 205 name.
    fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192s => "SLH-DSA-SHA2-192s",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256s => "SLH-DSA-SHA2-256s",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
            Self::Shake192s => "SLH-DSA-SHAKE-192s",
            Self::Shake192f => "SLH-DSA-SHAKE-192f",
            Self::Shake256s => "SLH-DSA-SHAKE-256s",
            Self::Shake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// The pre-hash function RFC 9909 §3 assigns to the set's HashSLH-DSA
    /// identifier: SHA-256 for SHA2-128*, SHA-512 for the other SHA2 sets,
    /// SHAKE128 for SHAKE-128*, SHAKE256 for the other SHAKE sets.
    const fn rfc9909_pre_hash(self) -> PreHash {
        match self {
            Self::Sha2_128s | Self::Sha2_128f => PreHash::Sha256,
            Self::Sha2_192s | Self::Sha2_192f | Self::Sha2_256s | Self::Sha2_256f => {
                PreHash::Sha512
            }
            Self::Shake128s | Self::Shake128f => PreHash::Shake128,
            Self::Shake192s | Self::Shake192f | Self::Shake256s | Self::Shake256f => {
                PreHash::Shake256
            }
        }
    }
}

/// A HashSLH-DSA pre-hash function (FIPS 205 §10.2.2) of RFC 9909.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreHash {
    Sha256,
    Sha512,
    /// SHAKE128 with 256 bits of output.
    Shake128,
    /// SHAKE256 with 512 bits of output.
    Shake256,
}

/// The longest pre-hash output, in octets.
const MAX_PRE_HASH_LEN: usize = 64;

impl PreHash {
    /// The DER encoding (tag, length and contents) of the function's
    /// OBJECT IDENTIFIER, the `OID` of FIPS 205 Algorithms 23 and 25:
    /// `id-sha256`, `id-sha512`, `id-shake128` and `id-shake256`
    /// (2.16.840.1.101.3.4.2.1, .3, .11 and .12).
    fn oid(self) -> &'static [u8; 11] {
        const fn oid(last: u8) -> [u8; 11] {
            [
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
            ]
        }
        const SHA256: [u8; 11] = oid(0x01);
        const SHA512: [u8; 11] = oid(0x03);
        const SHAKE128: [u8; 11] = oid(0x0b);
        const SHAKE256: [u8; 11] = oid(0x0c);
        match self {
            Self::Sha256 => &SHA256,
            Self::Sha512 => &SHA512,
            Self::Shake128 => &SHAKE128,
            Self::Shake256 => &SHAKE256,
        }
    }

    /// `PH(message)` into `out`; returns its length (32 or 64 octets).
    fn digest(self, message: &[u8], out: &mut [u8; MAX_PRE_HASH_LEN]) -> usize {
        match self {
            Self::Sha256 => {
                out[..32].copy_from_slice(&sha2::Sha256::digest(message));
                32
            }
            Self::Sha512 => {
                out.copy_from_slice(&sha2::Sha512::digest(message));
                64
            }
            Self::Shake128 => {
                let mut xof = shake::Shake128::default();
                xof.update(message);
                xof.finalize_xof().read(&mut out[..32]);
                32
            }
            Self::Shake256 => {
                let mut xof = shake::Shake256::default();
                xof.update(message);
                xof.finalize_xof().read(out);
                64
            }
        }
    }
}

/// Verifies with parameter set `P`: pure SLH-DSA (FIPS 205 Algorithm 24)
/// without `pre_hash`, HashSLH-DSA (Algorithm 25) with it, both with the
/// empty context string.
fn verify<P: ParameterSet>(
    pre_hash: Option<PreHash>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    // Both lengths are checked here: the crate accepts a key and a
    // signature of exactly the set's lengths only.
    let key = VerifyingKey::<P>::try_from(public_key).map_err(|_| InvalidSignature)?;
    let signature = Signature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
    let result = match pre_hash {
        None => key.try_verify_with_context(message, &[], &signature),
        Some(pre_hash) => {
            // FIPS 205 Algorithm 25, `hash_slh_verify`, with `ctx` empty:
            // `M' = toByte(1, 1) || toByte(0, 1) || OID || PH(M)`, verified
            // by `slh_verify_internal` (Algorithm 20). The crate has no
            // HashSLH-DSA interface of its own.
            let mut digest = [0; MAX_PRE_HASH_LEN];
            let len = pre_hash.digest(message, &mut digest);
            key.slh_verify_internal(&[&[0x01, 0x00], pre_hash.oid(), &digest[..len]], &signature)
        }
    };
    result.map_err(|_| InvalidSignature)
}

/// SLH-DSA verification for one RFC 9909 identifier, by the RustCrypto
/// `slh-dsa` crate: pure SLH-DSA (FIPS 205 Algorithm 24, `slh_verify`) for
/// an `id-slh-dsa-*` identifier, or HashSLH-DSA (Algorithm 25,
/// `hash_slh_verify`) with the pre-hash function RFC 9909 §3 assigns to
/// the parameter set for an `id-hash-slh-dsa-*` identifier, both with the
/// empty context string (RFC 9909 §1).
///
/// The public key is the content of the `subjectPublicKey` BIT STRING, the
/// raw `PK.seed || PK.root` of 32, 48 or 64 octets; the signature is the
/// content of the signature BIT STRING, the raw FIPS 205 signature. A key
/// or signature of another length, and every other failure, is
/// [`InvalidSignature`]. Verification does not allocate; the crate decodes
/// the signature (up to 49,856 octets) onto the stack.
///
/// Both identifiers are the same RFC 9909 identifier with absent
/// parameters ([`alg_id::SLH_DSA_SHA2_128S`] and so on), matched byte for
/// byte, so a key labelled with a pure identifier never verifies a
/// HashSLH-DSA signature, nor the reverse (RFC 9909 §8), and a key of one
/// parameter set never verifies a signature of another. The provider's
/// defaults include these algorithms, the classical table
/// [`SUPPORTED_SIG_ALGS`](super::SUPPORTED_SIG_ALGS) does not: see
/// [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS). No
/// standardised TLS signature scheme exists for SLH-DSA, so these algorithms
/// verify certificate, CRL and OCSP signatures only.
pub struct SlhDsaVerify {
    set: Set,
    pre_hash: Option<PreHash>,
    id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for SlhDsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let (k, m, s, h) = (public_key, message, signature, self.pre_hash);
        match self.set {
            Set::Sha2_128s => verify::<Sha2_128s>(h, k, m, s),
            Set::Sha2_128f => verify::<Sha2_128f>(h, k, m, s),
            Set::Sha2_192s => verify::<Sha2_192s>(h, k, m, s),
            Set::Sha2_192f => verify::<Sha2_192f>(h, k, m, s),
            Set::Sha2_256s => verify::<Sha2_256s>(h, k, m, s),
            Set::Sha2_256f => verify::<Sha2_256f>(h, k, m, s),
            Set::Shake128s => verify::<Shake128s>(h, k, m, s),
            Set::Shake128f => verify::<Shake128f>(h, k, m, s),
            Set::Shake192s => verify::<Shake192s>(h, k, m, s),
            Set::Shake192f => verify::<Shake192f>(h, k, m, s),
            Set::Shake256s => verify::<Shake256s>(h, k, m, s),
            Set::Shake256f => verify::<Shake256f>(h, k, m, s),
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}

impl fmt::Debug for SlhDsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaVerify")
            .field("parameter_set", &self.set.name())
            .field("pre_hash", &self.pre_hash)
            .finish()
    }
}

/// Pure SLH-DSA at `set` under `id`.
const fn pure(set: Set, id: AlgorithmIdentifier) -> SlhDsaVerify {
    SlhDsaVerify {
        set,
        pre_hash: None,
        id,
    }
}

/// HashSLH-DSA at `set` with its RFC 9909 pre-hash under `id`.
const fn hash(set: Set, id: AlgorithmIdentifier) -> SlhDsaVerify {
    SlhDsaVerify {
        set,
        pre_hash: Some(set.rfc9909_pre_hash()),
        id,
    }
}

/// Pure SLH-DSA-SHA2-128s (`id-slh-dsa-sha2-128s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_128S: SlhDsaVerify = pure(Set::Sha2_128s, alg_id::SLH_DSA_SHA2_128S);
/// Pure SLH-DSA-SHA2-128f (`id-slh-dsa-sha2-128f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_128F: SlhDsaVerify = pure(Set::Sha2_128f, alg_id::SLH_DSA_SHA2_128F);
/// Pure SLH-DSA-SHA2-192s (`id-slh-dsa-sha2-192s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_192S: SlhDsaVerify = pure(Set::Sha2_192s, alg_id::SLH_DSA_SHA2_192S);
/// Pure SLH-DSA-SHA2-192f (`id-slh-dsa-sha2-192f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_192F: SlhDsaVerify = pure(Set::Sha2_192f, alg_id::SLH_DSA_SHA2_192F);
/// Pure SLH-DSA-SHA2-256s (`id-slh-dsa-sha2-256s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_256S: SlhDsaVerify = pure(Set::Sha2_256s, alg_id::SLH_DSA_SHA2_256S);
/// Pure SLH-DSA-SHA2-256f (`id-slh-dsa-sha2-256f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_256F: SlhDsaVerify = pure(Set::Sha2_256f, alg_id::SLH_DSA_SHA2_256F);
/// Pure SLH-DSA-SHAKE-128s (`id-slh-dsa-shake-128s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_128S: SlhDsaVerify = pure(Set::Shake128s, alg_id::SLH_DSA_SHAKE_128S);
/// Pure SLH-DSA-SHAKE-128f (`id-slh-dsa-shake-128f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_128F: SlhDsaVerify = pure(Set::Shake128f, alg_id::SLH_DSA_SHAKE_128F);
/// Pure SLH-DSA-SHAKE-192s (`id-slh-dsa-shake-192s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_192S: SlhDsaVerify = pure(Set::Shake192s, alg_id::SLH_DSA_SHAKE_192S);
/// Pure SLH-DSA-SHAKE-192f (`id-slh-dsa-shake-192f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_192F: SlhDsaVerify = pure(Set::Shake192f, alg_id::SLH_DSA_SHAKE_192F);
/// Pure SLH-DSA-SHAKE-256s (`id-slh-dsa-shake-256s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_256S: SlhDsaVerify = pure(Set::Shake256s, alg_id::SLH_DSA_SHAKE_256S);
/// Pure SLH-DSA-SHAKE-256f (`id-slh-dsa-shake-256f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_256F: SlhDsaVerify = pure(Set::Shake256f, alg_id::SLH_DSA_SHAKE_256F);

/// HashSLH-DSA-SHA2-128s with SHA-256
/// (`id-hash-slh-dsa-sha2-128s-with-sha256`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_128S_SHA256: SlhDsaVerify =
    hash(Set::Sha2_128s, alg_id::HASH_SLH_DSA_SHA2_128S_SHA256);
/// HashSLH-DSA-SHA2-128f with SHA-256
/// (`id-hash-slh-dsa-sha2-128f-with-sha256`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_128F_SHA256: SlhDsaVerify =
    hash(Set::Sha2_128f, alg_id::HASH_SLH_DSA_SHA2_128F_SHA256);
/// HashSLH-DSA-SHA2-192s with SHA-512
/// (`id-hash-slh-dsa-sha2-192s-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_192S_SHA512: SlhDsaVerify =
    hash(Set::Sha2_192s, alg_id::HASH_SLH_DSA_SHA2_192S_SHA512);
/// HashSLH-DSA-SHA2-192f with SHA-512
/// (`id-hash-slh-dsa-sha2-192f-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_192F_SHA512: SlhDsaVerify =
    hash(Set::Sha2_192f, alg_id::HASH_SLH_DSA_SHA2_192F_SHA512);
/// HashSLH-DSA-SHA2-256s with SHA-512
/// (`id-hash-slh-dsa-sha2-256s-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_256S_SHA512: SlhDsaVerify =
    hash(Set::Sha2_256s, alg_id::HASH_SLH_DSA_SHA2_256S_SHA512);
/// HashSLH-DSA-SHA2-256f with SHA-512
/// (`id-hash-slh-dsa-sha2-256f-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_256F_SHA512: SlhDsaVerify =
    hash(Set::Sha2_256f, alg_id::HASH_SLH_DSA_SHA2_256F_SHA512);
/// HashSLH-DSA-SHAKE-128s with SHAKE128
/// (`id-hash-slh-dsa-shake-128s-with-shake128`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_128S_SHAKE128: SlhDsaVerify =
    hash(Set::Shake128s, alg_id::HASH_SLH_DSA_SHAKE_128S_SHAKE128);
/// HashSLH-DSA-SHAKE-128f with SHAKE128
/// (`id-hash-slh-dsa-shake-128f-with-shake128`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_128F_SHAKE128: SlhDsaVerify =
    hash(Set::Shake128f, alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128);
/// HashSLH-DSA-SHAKE-192s with SHAKE256
/// (`id-hash-slh-dsa-shake-192s-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_192S_SHAKE256: SlhDsaVerify =
    hash(Set::Shake192s, alg_id::HASH_SLH_DSA_SHAKE_192S_SHAKE256);
/// HashSLH-DSA-SHAKE-192f with SHAKE256
/// (`id-hash-slh-dsa-shake-192f-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_192F_SHAKE256: SlhDsaVerify =
    hash(Set::Shake192f, alg_id::HASH_SLH_DSA_SHAKE_192F_SHAKE256);
/// HashSLH-DSA-SHAKE-256s with SHAKE256
/// (`id-hash-slh-dsa-shake-256s-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_256S_SHAKE256: SlhDsaVerify =
    hash(Set::Shake256s, alg_id::HASH_SLH_DSA_SHAKE_256S_SHAKE256);
/// HashSLH-DSA-SHAKE-256f with SHAKE256
/// (`id-hash-slh-dsa-shake-256f-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_256F_SHAKE256: SlhDsaVerify =
    hash(Set::Shake256f, alg_id::HASH_SLH_DSA_SHAKE_256F_SHAKE256);

/// The statics in [`SLH_DSA_VERIFICATION_ALGS`] order, typed (the tests
/// check that the two lists agree).
static TYPED: [&SlhDsaVerify; 24] = [
    &SLH_DSA_SHA2_128S,
    &SLH_DSA_SHA2_128F,
    &SLH_DSA_SHA2_192S,
    &SLH_DSA_SHA2_192F,
    &SLH_DSA_SHA2_256S,
    &SLH_DSA_SHA2_256F,
    &SLH_DSA_SHAKE_128S,
    &SLH_DSA_SHAKE_128F,
    &SLH_DSA_SHAKE_192S,
    &SLH_DSA_SHAKE_192F,
    &SLH_DSA_SHAKE_256S,
    &SLH_DSA_SHAKE_256F,
    &HASH_SLH_DSA_SHA2_128S_SHA256,
    &HASH_SLH_DSA_SHA2_128F_SHA256,
    &HASH_SLH_DSA_SHA2_192S_SHA512,
    &HASH_SLH_DSA_SHA2_192F_SHA512,
    &HASH_SLH_DSA_SHA2_256S_SHA512,
    &HASH_SLH_DSA_SHA2_256F_SHA512,
    &HASH_SLH_DSA_SHAKE_128S_SHAKE128,
    &HASH_SLH_DSA_SHAKE_128F_SHAKE128,
    &HASH_SLH_DSA_SHAKE_192S_SHAKE256,
    &HASH_SLH_DSA_SHAKE_192F_SHAKE256,
    &HASH_SLH_DSA_SHAKE_256S_SHAKE256,
    &HASH_SLH_DSA_SHAKE_256F_SHAKE256,
];

/// The 24 SLH-DSA verification algorithms (RFC 9909): the twelve pure
/// SLH-DSA ones, then the twelve HashSLH-DSA ones, each in the order of the
/// RFC 9909 identifiers (SHA2-128s to SHAKE-256f), as in the native
/// provider. Not in the `all` list of
/// [`SUPPORTED_SIG_ALGS`](super::SUPPORTED_SIG_ALGS); part of
/// [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS).
pub static SLH_DSA_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &SLH_DSA_SHA2_128S,
    &SLH_DSA_SHA2_128F,
    &SLH_DSA_SHA2_192S,
    &SLH_DSA_SHA2_192F,
    &SLH_DSA_SHA2_256S,
    &SLH_DSA_SHA2_256F,
    &SLH_DSA_SHAKE_128S,
    &SLH_DSA_SHAKE_128F,
    &SLH_DSA_SHAKE_192S,
    &SLH_DSA_SHAKE_192F,
    &SLH_DSA_SHAKE_256S,
    &SLH_DSA_SHAKE_256F,
    &HASH_SLH_DSA_SHA2_128S_SHA256,
    &HASH_SLH_DSA_SHA2_128F_SHA256,
    &HASH_SLH_DSA_SHA2_192S_SHA512,
    &HASH_SLH_DSA_SHA2_192F_SHA512,
    &HASH_SLH_DSA_SHA2_256S_SHA512,
    &HASH_SLH_DSA_SHA2_256F_SHA512,
    &HASH_SLH_DSA_SHAKE_128S_SHAKE128,
    &HASH_SLH_DSA_SHAKE_128F_SHAKE128,
    &HASH_SLH_DSA_SHAKE_192S_SHAKE256,
    &HASH_SLH_DSA_SHAKE_192F_SHAKE256,
    &HASH_SLH_DSA_SHAKE_256S_SHAKE256,
    &HASH_SLH_DSA_SHAKE_256F_SHAKE256,
];

/// Whether `der`, the contents of a PKCS #8 `privateKeyAlgorithm`, begins
/// with an RFC 9909 identifier (with any parameters).
pub(super) fn names_slh_dsa(der: &[u8]) -> bool {
    TYPED.iter().any(|alg| der.starts_with(alg.id.as_bytes()))
}

#[cfg(test)]
mod tests;
