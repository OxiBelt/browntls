//! Composite ML-DSA signature verification for X.509 (RFC 10073): the
//! eighteen algorithms that pair pure ML-DSA with RSASSA-PSS,
//! RSASSA-PKCS1-v1_5, ECDSA, Ed25519 or Ed448.
//!
//! The algorithms are re-exported from [`super::verify`], the list from
//! [`super`] (the `native` module), which documents which lists the
//! provider uses by default.

use core::fmt;

use browntls_crypto::composite_mldsa::{Algorithm, VerifyingKey};
use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

/// Composite ML-DSA verification for one RFC 10073 identifier
/// (`Composite-ML-DSA.Verify`, RFC 10073 §3.3) with the empty application
/// context, the default of RFC 10073 §3.2 and §3.3, which the Appendix E
/// certificates are signed with, over `browntls_crypto::composite_mldsa`.
///
/// The public key is the content of the `subjectPublicKey` BIT STRING, the
/// raw concatenation of the ML-DSA public key and the traditional one; the
/// signature is the content of the signature BIT STRING, the ML-DSA
/// signature followed by the traditional one. The signature is accepted
/// only when both components verify over the message representative `M'`
/// (the ML-DSA one with the algorithm's label as its context string). A
/// key whose components do not decode for the algorithm (a traditional key
/// on the wrong curve or of the wrong modulus size, for instance), a
/// signature of the wrong length or with a malformed component, and every
/// other failure, is [`InvalidSignature`]. Verification allocates a copy
/// of the key and the message representative.
///
/// Both identifiers are the same RFC 10073 identifier with absent
/// parameters ([`alg_id::MLDSA44_RSA2048_PSS_SHA256`] and so on), matched
/// byte for byte, so a composite key verifies only signatures of its own
/// composite algorithm, never those of another composite, of plain ML-DSA
/// or of its traditional component alone. The provider's defaults include
/// these algorithms, the classical table
/// [`SUPPORTED_SIG_ALGS`](super::SUPPORTED_SIG_ALGS) does not: see
/// [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS). No
/// standardised TLS signature scheme exists for composite ML-DSA, so these
/// algorithms verify certificate, CRL and OCSP signatures only.
pub struct CompositeMlDsaVerify {
    alg: Algorithm,
    id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for CompositeMlDsaVerify {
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

impl fmt::Debug for CompositeMlDsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeMlDsaVerify")
            .field("algorithm", &self.alg.name())
            .finish()
    }
}

/// The verification algorithm of `id` for `alg`.
const fn composite(alg: Algorithm, id: AlgorithmIdentifier) -> CompositeMlDsaVerify {
    CompositeMlDsaVerify { alg, id }
}

use Algorithm as A;

/// `id-MLDSA44-RSA2048-PSS-SHA256` (RFC 10073). In the defaults.
pub static MLDSA44_RSA2048_PSS_SHA256: CompositeMlDsaVerify = composite(
    A::MlDsa44Rsa2048PssSha256,
    alg_id::MLDSA44_RSA2048_PSS_SHA256,
);
/// `id-MLDSA44-RSA2048-PKCS15-SHA256` (RFC 10073). In the defaults.
pub static MLDSA44_RSA2048_PKCS15_SHA256: CompositeMlDsaVerify = composite(
    A::MlDsa44Rsa2048Pkcs15Sha256,
    alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
);
/// `id-MLDSA44-Ed25519-SHA512` (RFC 10073). In the defaults.
pub static MLDSA44_ED25519_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa44Ed25519Sha512, alg_id::MLDSA44_ED25519_SHA512);
/// `id-MLDSA44-ECDSA-P256-SHA256` (RFC 10073). In the defaults.
pub static MLDSA44_ECDSA_P256_SHA256: CompositeMlDsaVerify =
    composite(A::MlDsa44EcdsaP256Sha256, alg_id::MLDSA44_ECDSA_P256_SHA256);
/// `id-MLDSA65-RSA3072-PSS-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_RSA3072_PSS_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa65Rsa3072PssSha512,
    alg_id::MLDSA65_RSA3072_PSS_SHA512,
);
/// `id-MLDSA65-RSA3072-PKCS15-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_RSA3072_PKCS15_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa65Rsa3072Pkcs15Sha512,
    alg_id::MLDSA65_RSA3072_PKCS15_SHA512,
);
/// `id-MLDSA65-RSA4096-PSS-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_RSA4096_PSS_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa65Rsa4096PssSha512,
    alg_id::MLDSA65_RSA4096_PSS_SHA512,
);
/// `id-MLDSA65-RSA4096-PKCS15-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_RSA4096_PKCS15_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa65Rsa4096Pkcs15Sha512,
    alg_id::MLDSA65_RSA4096_PKCS15_SHA512,
);
/// `id-MLDSA65-ECDSA-P256-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_ECDSA_P256_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa65EcdsaP256Sha512, alg_id::MLDSA65_ECDSA_P256_SHA512);
/// `id-MLDSA65-ECDSA-P384-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_ECDSA_P384_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa65EcdsaP384Sha512, alg_id::MLDSA65_ECDSA_P384_SHA512);
/// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (RFC 10073). In the
/// defaults.
pub static MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa65EcdsaBrainpoolP256r1Sha512,
    alg_id::MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
);
/// `id-MLDSA65-Ed25519-SHA512` (RFC 10073). In the defaults.
pub static MLDSA65_ED25519_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa65Ed25519Sha512, alg_id::MLDSA65_ED25519_SHA512);
/// `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073). In the defaults.
pub static MLDSA87_ECDSA_P384_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa87EcdsaP384Sha512, alg_id::MLDSA87_ECDSA_P384_SHA512);
/// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (RFC 10073). In the
/// defaults.
pub static MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa87EcdsaBrainpoolP384r1Sha512,
    alg_id::MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
);
/// `id-MLDSA87-Ed448-SHAKE256` (RFC 10073). In the defaults.
pub static MLDSA87_ED448_SHAKE256: CompositeMlDsaVerify =
    composite(A::MlDsa87Ed448Shake256, alg_id::MLDSA87_ED448_SHAKE256);
/// `id-MLDSA87-RSA3072-PSS-SHA512` (RFC 10073). In the defaults.
pub static MLDSA87_RSA3072_PSS_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa87Rsa3072PssSha512,
    alg_id::MLDSA87_RSA3072_PSS_SHA512,
);
/// `id-MLDSA87-RSA4096-PSS-SHA512` (RFC 10073). In the defaults.
pub static MLDSA87_RSA4096_PSS_SHA512: CompositeMlDsaVerify = composite(
    A::MlDsa87Rsa4096PssSha512,
    alg_id::MLDSA87_RSA4096_PSS_SHA512,
);
/// `id-MLDSA87-ECDSA-P521-SHA512` (RFC 10073). In the defaults.
pub static MLDSA87_ECDSA_P521_SHA512: CompositeMlDsaVerify =
    composite(A::MlDsa87EcdsaP521Sha512, alg_id::MLDSA87_ECDSA_P521_SHA512);

/// The eighteen composite ML-DSA verification algorithms (RFC 10073), in
/// the order of their identifiers (1.3.6.1.5.5.7.6.37 to .54). Not in
/// [`ALL_VERIFICATION_ALGS`](super::ALL_VERIFICATION_ALGS); part of
/// [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS).
pub static COMPOSITE_ML_DSA_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &MLDSA44_RSA2048_PSS_SHA256,
    &MLDSA44_RSA2048_PKCS15_SHA256,
    &MLDSA44_ED25519_SHA512,
    &MLDSA44_ECDSA_P256_SHA256,
    &MLDSA65_RSA3072_PSS_SHA512,
    &MLDSA65_RSA3072_PKCS15_SHA512,
    &MLDSA65_RSA4096_PSS_SHA512,
    &MLDSA65_RSA4096_PKCS15_SHA512,
    &MLDSA65_ECDSA_P256_SHA512,
    &MLDSA65_ECDSA_P384_SHA512,
    &MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
    &MLDSA65_ED25519_SHA512,
    &MLDSA87_ECDSA_P384_SHA512,
    &MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
    &MLDSA87_ED448_SHAKE256,
    &MLDSA87_RSA3072_PSS_SHA512,
    &MLDSA87_RSA4096_PSS_SHA512,
    &MLDSA87_ECDSA_P521_SHA512,
];

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use browntls_crypto::composite_mldsa::SigningKey;
    use browntls_crypto::rand::OsRng;

    use super::*;

    /// The statics in list order, typed.
    const TYPED: [&CompositeMlDsaVerify; 18] = [
        &MLDSA44_RSA2048_PSS_SHA256,
        &MLDSA44_RSA2048_PKCS15_SHA256,
        &MLDSA44_ED25519_SHA512,
        &MLDSA44_ECDSA_P256_SHA256,
        &MLDSA65_RSA3072_PSS_SHA512,
        &MLDSA65_RSA3072_PKCS15_SHA512,
        &MLDSA65_RSA4096_PSS_SHA512,
        &MLDSA65_RSA4096_PKCS15_SHA512,
        &MLDSA65_ECDSA_P256_SHA512,
        &MLDSA65_ECDSA_P384_SHA512,
        &MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
        &MLDSA65_ED25519_SHA512,
        &MLDSA87_ECDSA_P384_SHA512,
        &MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
        &MLDSA87_ED448_SHAKE256,
        &MLDSA87_RSA3072_PSS_SHA512,
        &MLDSA87_RSA4096_PSS_SHA512,
        &MLDSA87_ECDSA_P521_SHA512,
    ];

    #[test]
    fn identifiers_match_the_crypto_algorithms() {
        assert_eq!(COMPOSITE_ML_DSA_VERIFICATION_ALGS.len(), 18);
        for ((typed, alg), expected) in TYPED
            .iter()
            .zip(COMPOSITE_ML_DSA_VERIFICATION_ALGS)
            .zip(Algorithm::ALL)
        {
            assert!(core::ptr::addr_eq(
                *typed as *const CompositeMlDsaVerify,
                *alg as *const dyn SignatureVerificationAlgorithm,
            ));
            assert_eq!(typed.alg, expected);
            let id = alg.public_key_alg_id();
            assert_eq!(alg.signature_alg_id(), id);
            assert!(!alg.fips());
            // The identifier is the DER OID (absent parameters) of the
            // algorithm the static verifies with.
            let der = id.as_bytes();
            assert_eq!(der[0], 0x06);
            assert_eq!(usize::from(der[1]), der.len() - 2);
            assert_eq!(&der[2..], expected.oid());
            assert_eq!(Algorithm::from_oid(&der[2..]), Some(expected));
            assert!(id.matches_public_key(der));
            let with_null = [der, &[0x05, 0x00]].concat();
            assert!(!id.matches_public_key(&with_null));
            assert!(!id.matches_signature(&with_null));
        }
        assert_eq!(
            alloc::format!("{MLDSA65_ED25519_SHA512:?}"),
            "CompositeMlDsaVerify { algorithm: \"id-MLDSA65-Ed25519-SHA512\" }"
        );
    }

    /// A signature verifies with its own composite only: not with another
    /// composite of the same ML-DSA parameter set, not over another
    /// message, not with a component changed, not with a context.
    #[test]
    fn verifies_only_its_own_algorithm() {
        for alg in [
            &MLDSA44_ECDSA_P256_SHA256,
            &MLDSA65_ED25519_SHA512,
            &MLDSA87_ED448_SHAKE256,
            &MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
        ] {
            let sk = SigningKey::generate(alg.alg, &OsRng).unwrap();
            let pk = sk.verifying_key().as_bytes().to_vec();
            let sig = sk.sign(b"tbs", b"", &OsRng).unwrap();
            assert_eq!(alg.verify_signature(&pk, b"tbs", &sig), Ok(()), "{alg:?}");
            assert!(alg.verify_signature(&pk, b"tbt", &sig).is_err());
            for other in TYPED.iter().filter(|o| o.id != alg.id) {
                assert!(
                    other.verify_signature(&pk, b"tbs", &sig).is_err(),
                    "{alg:?} {other:?}"
                );
            }
            // The ML-DSA component, then the traditional one.
            let split = alg.alg.ml_dsa().signature_len();
            for index in [0, split - 1, split, sig.len() - 1] {
                let mut tampered = sig.clone();
                tampered[index] ^= 1;
                assert!(alg.verify_signature(&pk, b"tbs", &tampered).is_err());
            }
            // X.509 uses the empty context.
            let ctx_sig = sk.sign(b"tbs", b"ctx", &OsRng).unwrap();
            assert!(alg.verify_signature(&pk, b"tbs", &ctx_sig).is_err());
            // Lengths: truncated or extended keys and signatures, the
            // ML-DSA part alone, nothing at all.
            let long_sig: Vec<u8> = [&sig[..], &[0]].concat();
            let long_key: Vec<u8> = [&pk[..], &[0]].concat();
            let mldsa_pk = alg.alg.ml_dsa().public_key_len();
            for (key, sig) in [
                (&pk[..], &sig[..split]),
                (&pk[..], &sig[..sig.len() - 1]),
                (&pk[..], &long_sig[..]),
                (&pk[..], &[][..]),
                (&pk[..mldsa_pk], &sig[..]),
                (&pk[..pk.len() - 1], &sig[..]),
                (&long_key[..], &sig[..]),
                (&[][..], &[][..]),
            ] {
                assert_eq!(
                    alg.verify_signature(key, b"tbs", sig),
                    Err(InvalidSignature),
                    "{alg:?}"
                );
            }
        }
    }

    /// Composite-ML-DSA.Verify also rejects malformed input for every
    /// algorithm without panicking.
    #[test]
    fn garbage_is_invalid_for_every_algorithm() {
        let junk = [0x5au8; 8192];
        for alg in TYPED {
            let pk = alg.alg.ml_dsa().public_key_len();
            let sig = alg.alg.ml_dsa().signature_len();
            for (key, signature) in [
                (&junk[..pk + 65], &junk[..sig + 64]),
                (&junk[..pk + 32], &junk[..sig + 64]),
                (&junk[..pk + 270], &junk[..sig + 256]),
                (&junk[..1], &junk[..1]),
            ] {
                assert_eq!(
                    alg.verify_signature(key, b"tbs", signature),
                    Err(InvalidSignature),
                    "{alg:?}"
                );
            }
        }
    }
}
