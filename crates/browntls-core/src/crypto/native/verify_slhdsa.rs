//! SLH-DSA (FIPS 205) signature verification for X.509 (RFC 9909): pure
//! SLH-DSA and HashSLH-DSA at all twelve parameter sets.
//!
//! The algorithms are re-exported from [`super::verify`], the list from
//! [`super`] (the `native` module), which documents which lists the
//! provider uses by default.

use core::fmt;

use browntls_crypto::slhdsa::{Algorithm, ParameterSet, VerifyingKey};
use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

/// SLH-DSA verification for one RFC 9909 identifier: pure SLH-DSA (FIPS 205
/// Algorithm 24, `slh_verify`) for an `id-slh-dsa-*` identifier, or
/// HashSLH-DSA (Algorithm 25, `hash_slh_verify`) with the pre-hash function
/// RFC 9909 §3 assigns to the parameter set for an `id-hash-slh-dsa-*`
/// identifier, both with the empty context string (RFC 9909 §1).
///
/// The public key is the content of the `subjectPublicKey` BIT STRING, the
/// raw `PK.seed || PK.root` of 32, 48 or 64 octets; the signature is the
/// content of the signature BIT STRING, the raw FIPS 205 signature. A key
/// or signature of another length, and every other failure, is
/// [`InvalidSignature`]. Verification does not allocate.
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
    alg: Algorithm,
    id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for SlhDsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = VerifyingKey::from_bytes(self.alg, public_key).map_err(|_| InvalidSignature)?;
        key.verify(message, b"", signature)
            .map_err(|_| InvalidSignature)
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
            .field("parameter_set", &self.alg.parameter_set().name())
            .field("pre_hash", &self.alg.pre_hash())
            .finish()
    }
}

/// The verification algorithm of `id` for `alg`.
const fn slh(alg: Algorithm, id: AlgorithmIdentifier) -> SlhDsaVerify {
    SlhDsaVerify { alg, id }
}

use ParameterSet as P;

/// Pure SLH-DSA-SHA2-128s (`id-slh-dsa-sha2-128s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_128S: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_128s), alg_id::SLH_DSA_SHA2_128S);
/// Pure SLH-DSA-SHA2-128f (`id-slh-dsa-sha2-128f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_128F: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_128f), alg_id::SLH_DSA_SHA2_128F);
/// Pure SLH-DSA-SHA2-192s (`id-slh-dsa-sha2-192s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_192S: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_192s), alg_id::SLH_DSA_SHA2_192S);
/// Pure SLH-DSA-SHA2-192f (`id-slh-dsa-sha2-192f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_192F: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_192f), alg_id::SLH_DSA_SHA2_192F);
/// Pure SLH-DSA-SHA2-256s (`id-slh-dsa-sha2-256s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_256S: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_256s), alg_id::SLH_DSA_SHA2_256S);
/// Pure SLH-DSA-SHA2-256f (`id-slh-dsa-sha2-256f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHA2_256F: SlhDsaVerify =
    slh(Algorithm::pure(P::Sha2_256f), alg_id::SLH_DSA_SHA2_256F);
/// Pure SLH-DSA-SHAKE-128s (`id-slh-dsa-shake-128s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_128S: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake128s), alg_id::SLH_DSA_SHAKE_128S);
/// Pure SLH-DSA-SHAKE-128f (`id-slh-dsa-shake-128f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_128F: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake128f), alg_id::SLH_DSA_SHAKE_128F);
/// Pure SLH-DSA-SHAKE-192s (`id-slh-dsa-shake-192s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_192S: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake192s), alg_id::SLH_DSA_SHAKE_192S);
/// Pure SLH-DSA-SHAKE-192f (`id-slh-dsa-shake-192f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_192F: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake192f), alg_id::SLH_DSA_SHAKE_192F);
/// Pure SLH-DSA-SHAKE-256s (`id-slh-dsa-shake-256s`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_256S: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake256s), alg_id::SLH_DSA_SHAKE_256S);
/// Pure SLH-DSA-SHAKE-256f (`id-slh-dsa-shake-256f`, RFC 9909). In the
/// defaults.
pub static SLH_DSA_SHAKE_256F: SlhDsaVerify =
    slh(Algorithm::pure(P::Shake256f), alg_id::SLH_DSA_SHAKE_256F);

/// HashSLH-DSA-SHA2-128s with SHA-256
/// (`id-hash-slh-dsa-sha2-128s-with-sha256`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_128S_SHA256: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_128s),
    alg_id::HASH_SLH_DSA_SHA2_128S_SHA256,
);
/// HashSLH-DSA-SHA2-128f with SHA-256
/// (`id-hash-slh-dsa-sha2-128f-with-sha256`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_128F_SHA256: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_128f),
    alg_id::HASH_SLH_DSA_SHA2_128F_SHA256,
);
/// HashSLH-DSA-SHA2-192s with SHA-512
/// (`id-hash-slh-dsa-sha2-192s-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_192S_SHA512: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_192s),
    alg_id::HASH_SLH_DSA_SHA2_192S_SHA512,
);
/// HashSLH-DSA-SHA2-192f with SHA-512
/// (`id-hash-slh-dsa-sha2-192f-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_192F_SHA512: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_192f),
    alg_id::HASH_SLH_DSA_SHA2_192F_SHA512,
);
/// HashSLH-DSA-SHA2-256s with SHA-512
/// (`id-hash-slh-dsa-sha2-256s-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_256S_SHA512: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_256s),
    alg_id::HASH_SLH_DSA_SHA2_256S_SHA512,
);
/// HashSLH-DSA-SHA2-256f with SHA-512
/// (`id-hash-slh-dsa-sha2-256f-with-sha512`, RFC 9909). In the defaults.
pub static HASH_SLH_DSA_SHA2_256F_SHA512: SlhDsaVerify = slh(
    Algorithm::hash(P::Sha2_256f),
    alg_id::HASH_SLH_DSA_SHA2_256F_SHA512,
);
/// HashSLH-DSA-SHAKE-128s with SHAKE128
/// (`id-hash-slh-dsa-shake-128s-with-shake128`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_128S_SHAKE128: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake128s),
    alg_id::HASH_SLH_DSA_SHAKE_128S_SHAKE128,
);
/// HashSLH-DSA-SHAKE-128f with SHAKE128
/// (`id-hash-slh-dsa-shake-128f-with-shake128`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_128F_SHAKE128: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake128f),
    alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128,
);
/// HashSLH-DSA-SHAKE-192s with SHAKE256
/// (`id-hash-slh-dsa-shake-192s-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_192S_SHAKE256: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake192s),
    alg_id::HASH_SLH_DSA_SHAKE_192S_SHAKE256,
);
/// HashSLH-DSA-SHAKE-192f with SHAKE256
/// (`id-hash-slh-dsa-shake-192f-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_192F_SHAKE256: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake192f),
    alg_id::HASH_SLH_DSA_SHAKE_192F_SHAKE256,
);
/// HashSLH-DSA-SHAKE-256s with SHAKE256
/// (`id-hash-slh-dsa-shake-256s-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_256S_SHAKE256: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake256s),
    alg_id::HASH_SLH_DSA_SHAKE_256S_SHAKE256,
);
/// HashSLH-DSA-SHAKE-256f with SHAKE256
/// (`id-hash-slh-dsa-shake-256f-with-shake256`, RFC 9909). In the
/// defaults.
pub static HASH_SLH_DSA_SHAKE_256F_SHAKE256: SlhDsaVerify = slh(
    Algorithm::hash(P::Shake256f),
    alg_id::HASH_SLH_DSA_SHAKE_256F_SHAKE256,
);

/// The 24 SLH-DSA verification algorithms (RFC 9909): the twelve pure
/// SLH-DSA ones, then the twelve HashSLH-DSA ones, each in the order of the
/// RFC 9909 identifiers (SHA2-128s to SHAKE-256f). Not in
/// [`ALL_VERIFICATION_ALGS`](super::ALL_VERIFICATION_ALGS); part of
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

/// The statics in [`SLH_DSA_VERIFICATION_ALGS`] order, typed, for tests.
#[cfg(test)]
pub(super) static SLH_DSA_ALGS: [&SlhDsaVerify; 24] = [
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

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use browntls_crypto::slhdsa::SigningKey;

    use super::*;

    #[test]
    fn identifiers_match_the_crypto_algorithms() {
        for (i, (alg, dyn_alg)) in SLH_DSA_ALGS
            .iter()
            .zip(SLH_DSA_VERIFICATION_ALGS)
            .enumerate()
        {
            // The table and the typed list hold the same statics.
            assert!(core::ptr::addr_eq(
                *alg as *const SlhDsaVerify,
                *dyn_alg as *const dyn SignatureVerificationAlgorithm,
            ));
            let id = alg.public_key_alg_id();
            assert_eq!(alg.signature_alg_id(), id);
            assert!(!alg.fips());
            // The identifier is the DER OID (absent parameters) of the
            // algorithm the static verifies with.
            let der = id.as_bytes();
            assert_eq!(der[0], 0x06);
            assert_eq!(usize::from(der[1]), der.len() - 2);
            assert_eq!(Algorithm::from_oid(&der[2..]), Some(alg.alg));
            assert_eq!(alg.alg.oid(), Some(&der[2..]));
            // Pure first, then HashSLH-DSA with the RFC 9909 pre-hash, each
            // in the parameter set order.
            let set = ParameterSet::ALL[i % 12];
            assert_eq!(alg.alg.parameter_set(), set);
            let expected = if i < 12 {
                None
            } else {
                Some(set.rfc9909_pre_hash())
            };
            assert_eq!(alg.alg.pre_hash(), expected);
            // Only the identifier bytes match: no NULL parameters.
            assert!(id.matches_public_key(der));
            let with_null = [der, &[0x05, 0x00]].concat();
            assert!(!id.matches_public_key(&with_null));
            assert!(!id.matches_signature(&with_null));
        }
        // Every identifier is distinct.
        for (i, a) in SLH_DSA_ALGS.iter().enumerate() {
            for b in &SLH_DSA_ALGS[i + 1..] {
                assert_ne!(a.id, b.id);
            }
        }
    }

    #[test]
    fn debug_names_the_algorithm() {
        assert_eq!(
            alloc::format!("{SLH_DSA_SHA2_128S:?}"),
            "SlhDsaVerify { parameter_set: \"SLH-DSA-SHA2-128s\", pre_hash: None }"
        );
        assert_eq!(
            alloc::format!("{HASH_SLH_DSA_SHAKE_256F_SHAKE256:?}"),
            "SlhDsaVerify { parameter_set: \"SLH-DSA-SHAKE-256f\", pre_hash: Some(Shake256) }"
        );
    }

    /// A key of `alg` from fixed seeds (test data).
    fn key(alg: Algorithm) -> SigningKey {
        let n = alg.parameter_set().n();
        SigningKey::from_seeds(alg, &[1; 32][..n], &[2; 32][..n], &[3; 32][..n]).unwrap()
    }

    /// Pure and HashSLH-DSA signatures verify with their own algorithm only:
    /// never with the other form of the same key (RFC 9909 §8), never with
    /// another parameter set, never with a non-empty context, never
    /// tampered.
    #[test]
    fn verifies_only_its_own_algorithm() {
        let pure = &SLH_DSA_SHAKE_128F;
        let hash = &HASH_SLH_DSA_SHAKE_128F_SHAKE128;
        for (signer, own, other) in [(pure, pure, hash), (hash, hash, pure)] {
            let sk = key(signer.alg);
            let pk = sk.verifying_key().as_bytes().to_vec();
            let sig = sk.sign_deterministic(b"tbs", b"").unwrap();
            assert_eq!(own.verify_signature(&pk, b"tbs", &sig), Ok(()));
            assert!(own.verify_signature(&pk, b"tbt", &sig).is_err());
            assert!(other.verify_signature(&pk, b"tbs", &sig).is_err());
            for alg in SLH_DSA_ALGS.iter().filter(|a| a.id != own.id) {
                assert!(alg.verify_signature(&pk, b"tbs", &sig).is_err(), "{alg:?}");
            }
            let mut tampered = sig.clone();
            tampered[sig.len() / 2] ^= 1;
            assert!(own.verify_signature(&pk, b"tbs", &tampered).is_err());
            // RFC 9909 uses the empty context; a signature with another
            // one is refused.
            let ctx_sig = sk.sign_deterministic(b"tbs", b"ctx").unwrap();
            assert!(own.verify_signature(&pk, b"tbs", &ctx_sig).is_err());
        }
    }

    /// Wrong lengths are invalid signatures, never panics, for every
    /// algorithm.
    #[test]
    fn wrong_lengths_are_invalid() {
        let sk = key(Algorithm::pure(ParameterSet::Sha2_128f));
        let pk = sk.verifying_key().as_bytes().to_vec();
        let sig = sk.sign_deterministic(b"tbs", b"").unwrap();
        assert_eq!(
            SLH_DSA_SHA2_128F.verify_signature(&pk, b"tbs", &sig),
            Ok(())
        );
        let long_key: Vec<u8> = [&pk[..], &[0]].concat();
        let long_sig: Vec<u8> = [&sig[..], &[0]].concat();
        for alg in SLH_DSA_ALGS {
            for (key, sig) in [
                (&[][..], &[][..]),
                (&pk[..pk.len() - 1], &sig[..]),
                (&long_key[..], &sig[..]),
                (&pk[..], &sig[..sig.len() - 1]),
                (&pk[..], &long_sig[..]),
                (&pk[..], &[][..]),
            ] {
                assert_eq!(
                    alg.verify_signature(key, b"tbs", sig),
                    Err(InvalidSignature),
                    "{alg:?}"
                );
            }
        }
    }
}
