//! Signature verification algorithms for certificate paths (via
//! `browntls-pki`) and handshake signatures.
//!
//! Each algorithm pairs a `SubjectPublicKeyInfo` algorithm identifier with a
//! signature algorithm identifier, as webpki does. Public keys are the content
//! of the `subjectPublicKey` BIT STRING: an uncompressed SEC 1 point for ECDSA,
//! 32 bytes for Ed25519, 57 bytes for Ed448, a PKCS #1 `RSAPublicKey` for
//! RSA (with either the `rsaEncryption` or the `id-RSASSA-PSS` algorithm,
//! RFC 4055 §1.2), the FIPS 204 encoding for ML-DSA (1312, 1952 or 2592
//! bytes), the raw FIPS 205 `PK.seed || PK.root` for SLH-DSA and the
//! concatenated component keys for composite ML-DSA. Every failure,
//! including a malformed key, is reported as [`InvalidSignature`].
//!
//! # ML-DSA
//!
//! [`ML_DSA_44`], [`ML_DSA_65`] and [`ML_DSA_87`] ([`MlDsaVerify`]) verify
//! pure ML-DSA signatures with the empty context, for certificates and CRLs
//! (RFC 9881) and, through the default scheme mapping, TLS 1.3 handshakes.
//! They are not part of
//! [`ALL_VERIFICATION_ALGS`](super::ALL_VERIFICATION_ALGS); the provider's
//! default lists include them.
//!
//! # SLH-DSA and composite ML-DSA
//!
//! The 24 [`SlhDsaVerify`] algorithms ([`SLH_DSA_SHA2_128S`] to
//! [`HASH_SLH_DSA_SHAKE_256F_SHAKE256`]) verify pure SLH-DSA and
//! HashSLH-DSA (RFC 9909), the 18 [`CompositeMlDsaVerify`] algorithms
//! ([`MLDSA44_RSA2048_PSS_SHA256`] to [`MLDSA87_ECDSA_P521_SHA512`])
//! composite ML-DSA (RFC 10073), each with the empty context and one
//! identifier for key and signature. They verify certificate, CRL and OCSP
//! signatures only (no standardised TLS signature scheme exists for them), are
//! not part of [`ALL_VERIFICATION_ALGS`](super::ALL_VERIFICATION_ALGS), and are
//! in the provider's default list
//! [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS).
//!
//! # RSASSA-PSS public keys
//!
//! A key identified by `id-RSASSA-PSS` (TLS `rsa_pss_pss_*`, RFC 9846
//! §4.3.3) is matched by the canonical form of its `AlgorithmIdentifier`
//! (`browntls_pki::alg_id::canonical_public_key_alg_id`, through
//! `AlgorithmIdentifier::matches_public_key`), so that the encodings
//! RFC 4055 treats as equal (NULL or absent hash parameters, an absent or
//! explicit trailer field 1, any minimum salt length up to the digest
//! length) select the same algorithm:
//!
//! * without parameters ([`alg_id::RSASSA_PSS`]) by the
//!   `RSA_PSS_PSS_2048_8192_SHA*` algorithms, which verify RSASSA-PSS with
//!   any of the three hashes;
//! * with parameters restricting it to one hash
//!   ([`alg_id::RSASSA_PSS_SHA256_KEY`] and the SHA-384 and SHA-512
//!   equivalents) only by the `RSA_PSS_PSS_2048_8192_SHA*_RESTRICTED`
//!   algorithm with that hash, so a restricted key verifies only signatures
//!   with its own hash, MGF1 over it and a salt of the digest length, which
//!   meets the key's minimum (RFC 4055 §3.3, RFC 9846 §4.3.3).
//!
//! Certificate signature identifiers are canonicalised likewise
//! (`canonical_signature_alg_id`) but must have a salt of the digest
//! length. Any other parameters match no algorithm and are rejected as
//! unsupported; `browntls_crypto::rsa::RsaKeyAlgorithm` documents the
//! accepted set, which is the canonicaliser's. An `id-RSASSA-PSS` key never
//! matches an RSASSA-PKCS1-v1_5 algorithm, and an `rsaEncryption` key never
//! matches an `rsa_pss_pss_*` one.

use core::fmt;

use browntls_crypto::curve448::ed448;
use browntls_crypto::curve25519::ed25519;
use browntls_crypto::hash::HashAlgorithm as BcHash;
use browntls_crypto::nist::{p256, p384, p521};
use browntls_crypto::rsa::{self, RsaPublicKey};
use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

pub use super::verify_composite::{
    CompositeMlDsaVerify, MLDSA44_ECDSA_P256_SHA256, MLDSA44_ED25519_SHA512,
    MLDSA44_RSA2048_PKCS15_SHA256, MLDSA44_RSA2048_PSS_SHA256,
    MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512, MLDSA65_ECDSA_P256_SHA512, MLDSA65_ECDSA_P384_SHA512,
    MLDSA65_ED25519_SHA512, MLDSA65_RSA3072_PKCS15_SHA512, MLDSA65_RSA3072_PSS_SHA512,
    MLDSA65_RSA4096_PKCS15_SHA512, MLDSA65_RSA4096_PSS_SHA512,
    MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512, MLDSA87_ECDSA_P384_SHA512, MLDSA87_ECDSA_P521_SHA512,
    MLDSA87_ED448_SHAKE256, MLDSA87_RSA3072_PSS_SHA512, MLDSA87_RSA4096_PSS_SHA512,
};
pub use super::verify_mldsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaVerify};
pub use super::verify_slhdsa::{
    HASH_SLH_DSA_SHA2_128F_SHA256, HASH_SLH_DSA_SHA2_128S_SHA256, HASH_SLH_DSA_SHA2_192F_SHA512,
    HASH_SLH_DSA_SHA2_192S_SHA512, HASH_SLH_DSA_SHA2_256F_SHA512, HASH_SLH_DSA_SHA2_256S_SHA512,
    HASH_SLH_DSA_SHAKE_128F_SHAKE128, HASH_SLH_DSA_SHAKE_128S_SHAKE128,
    HASH_SLH_DSA_SHAKE_192F_SHAKE256, HASH_SLH_DSA_SHAKE_192S_SHAKE256,
    HASH_SLH_DSA_SHAKE_256F_SHAKE256, HASH_SLH_DSA_SHAKE_256S_SHAKE256, SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192F, SLH_DSA_SHA2_192S, SLH_DSA_SHA2_256F, SLH_DSA_SHA2_256S,
    SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_256F, SLH_DSA_SHAKE_256S, SlhDsaVerify,
};

/// The curves ECDSA verification supports.
#[derive(Clone, Copy, Debug)]
enum Curve {
    P256,
    P384,
    P521,
}

/// ECDSA with a DER `Ecdsa-Sig-Value` (RFC 5480, RFC 8446 §4.2.3).
pub struct EcdsaVerify {
    curve: Curve,
    hash: BcHash,
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for EcdsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Only the uncompressed point form is accepted, as in webpki.
        if public_key.first() != Some(&0x04) {
            return Err(InvalidSignature);
        }
        let ok = match self.curve {
            Curve::P256 => p256::PublicKey::from_sec1_bytes(public_key)
                .and_then(|pk| p256::verify(&pk, self.hash, message, signature)),
            Curve::P384 => p384::PublicKey::from_sec1_bytes(public_key)
                .and_then(|pk| p384::verify(&pk, self.hash, message, signature)),
            Curve::P521 => p521::PublicKey::from_sec1_bytes(public_key)
                .and_then(|pk| p521::verify(&pk, self.hash, message, signature)),
        };
        ok.map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}

impl fmt::Debug for EcdsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaVerify")
            .field("curve", &self.curve)
            .field("hash", &self.hash)
            .finish()
    }
}

macro_rules! ecdsa_alg {
    ($(#[$m:meta])* $name:ident, $curve:ident, $hash:ident, $pk:ident, $sig:ident) => {
        $(#[$m])*
        pub static $name: EcdsaVerify = EcdsaVerify {
            curve: Curve::$curve,
            hash: BcHash::$hash,
            public_key_alg_id: alg_id::$pk,
            signature_alg_id: alg_id::$sig,
        };
    };
}

ecdsa_alg!(
    /// ECDSA on P-256 with SHA-256.
    ECDSA_P256_SHA256,
    P256,
    Sha256,
    ECDSA_P256,
    ECDSA_SHA256
);
ecdsa_alg!(
    /// ECDSA on P-256 with SHA-384.
    ECDSA_P256_SHA384,
    P256,
    Sha384,
    ECDSA_P256,
    ECDSA_SHA384
);
ecdsa_alg!(
    /// ECDSA on P-256 with SHA-512.
    ECDSA_P256_SHA512,
    P256,
    Sha512,
    ECDSA_P256,
    ECDSA_SHA512
);
ecdsa_alg!(
    /// ECDSA on P-384 with SHA-256.
    ECDSA_P384_SHA256,
    P384,
    Sha256,
    ECDSA_P384,
    ECDSA_SHA256
);
ecdsa_alg!(
    /// ECDSA on P-384 with SHA-384.
    ECDSA_P384_SHA384,
    P384,
    Sha384,
    ECDSA_P384,
    ECDSA_SHA384
);
ecdsa_alg!(
    /// ECDSA on P-384 with SHA-512.
    ECDSA_P384_SHA512,
    P384,
    Sha512,
    ECDSA_P384,
    ECDSA_SHA512
);
ecdsa_alg!(
    /// ECDSA on P-521 with SHA-256.
    ECDSA_P521_SHA256,
    P521,
    Sha256,
    ECDSA_P521,
    ECDSA_SHA256
);
ecdsa_alg!(
    /// ECDSA on P-521 with SHA-384.
    ECDSA_P521_SHA384,
    P521,
    Sha384,
    ECDSA_P521,
    ECDSA_SHA384
);
ecdsa_alg!(
    /// ECDSA on P-521 with SHA-512.
    ECDSA_P521_SHA512,
    P521,
    Sha512,
    ECDSA_P521,
    ECDSA_SHA512
);

/// Ed25519 (RFC 8032, RFC 8410).
pub struct Ed25519Verify;

/// Ed25519.
pub static ED25519: Ed25519Verify = Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = ed25519::VerifyingKey::from_slice(public_key).map_err(|_| InvalidSignature)?;
        let sig: &[u8; ed25519::SIGNATURE_LEN] =
            signature.try_into().map_err(|_| InvalidSignature)?;
        key.verify(message, sig).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

impl fmt::Debug for Ed25519Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Verify")
    }
}

/// Ed448 (RFC 8032 §5.2 PureEdDSA with an empty context, RFC 8410 keys and
/// signatures, RFC 9846 §4.3.3 / RFC 8422 §5.10). Both identifiers are
/// `id-Ed448` without parameters (RFC 8410 §3, §6).
///
/// Verification follows `browntls_crypto::curve448::ed448`: strict point
/// and scalar decoding, small-order keys rejected, cofactored equation.
pub struct Ed448Verify;

/// Ed448.
pub static ED448: Ed448Verify = Ed448Verify;

impl SignatureVerificationAlgorithm for Ed448Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = ed448::VerifyingKey::from_slice(public_key).map_err(|_| InvalidSignature)?;
        let sig: &[u8; ed448::SIGNATURE_LEN] =
            signature.try_into().map_err(|_| InvalidSignature)?;
        key.verify(message, sig).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED448
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED448
    }
}

impl fmt::Debug for Ed448Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed448Verify")
    }
}

/// The RSA signature padding.
#[derive(Clone, Copy, Debug)]
enum RsaPadding {
    Pkcs1v15,
    Pss,
}

/// RSA with 2048- to 8192-bit moduli: RSASSA-PKCS1-v1_5, or RSASSA-PSS with
/// MGF1 over the same hash and a salt as long as the digest (RFC 8446
/// §4.2.3), for keys with the `rsaEncryption` or `id-RSASSA-PSS` algorithm.
pub struct RsaVerify {
    padding: RsaPadding,
    hash: BcHash,
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for RsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = RsaPublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
        match self.padding {
            RsaPadding::Pkcs1v15 => rsa::verify_pkcs1v15(&key, self.hash, message, signature),
            RsaPadding::Pss => rsa::verify_pss(&key, self.hash, message, signature),
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}

impl fmt::Debug for RsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaVerify")
            .field("padding", &self.padding)
            .field("hash", &self.hash)
            .finish()
    }
}

macro_rules! rsa_alg {
    ($(#[$m:meta])* $name:ident, $padding:ident, $hash:ident, $sig:ident) => {
        rsa_alg!($(#[$m])* $name, $padding, $hash, $sig, RSA_ENCRYPTION);
    };
    ($(#[$m:meta])* $name:ident, $padding:ident, $hash:ident, $sig:ident, $pk:ident) => {
        $(#[$m])*
        pub static $name: RsaVerify = RsaVerify {
            padding: RsaPadding::$padding,
            hash: BcHash::$hash,
            public_key_alg_id: alg_id::$pk,
            signature_alg_id: alg_id::$sig,
        };
    };
}

rsa_alg!(
    /// RSASSA-PKCS1-v1_5 with SHA-256 (2048 to 8192 bits).
    RSA_PKCS1_2048_8192_SHA256,
    Pkcs1v15,
    Sha256,
    RSA_PKCS1_SHA256
);
rsa_alg!(
    /// RSASSA-PKCS1-v1_5 with SHA-384 (2048 to 8192 bits).
    RSA_PKCS1_2048_8192_SHA384,
    Pkcs1v15,
    Sha384,
    RSA_PKCS1_SHA384
);
rsa_alg!(
    /// RSASSA-PKCS1-v1_5 with SHA-512 (2048 to 8192 bits).
    RSA_PKCS1_2048_8192_SHA512,
    Pkcs1v15,
    Sha512,
    RSA_PKCS1_SHA512
);
rsa_alg!(
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `rsaEncryption`).
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    Pss,
    Sha256,
    RSA_PSS_SHA256
);
rsa_alg!(
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `rsaEncryption`).
    RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    Pss,
    Sha384,
    RSA_PSS_SHA384
);
rsa_alg!(
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `rsaEncryption`).
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    Pss,
    Sha512,
    RSA_PSS_SHA512
);
rsa_alg!(
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` without parameters).
    RSA_PSS_PSS_2048_8192_SHA256,
    Pss,
    Sha256,
    RSA_PSS_SHA256,
    RSASSA_PSS
);
rsa_alg!(
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` without parameters).
    RSA_PSS_PSS_2048_8192_SHA384,
    Pss,
    Sha384,
    RSA_PSS_SHA384,
    RSASSA_PSS
);
rsa_alg!(
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` without parameters).
    RSA_PSS_PSS_2048_8192_SHA512,
    Pss,
    Sha512,
    RSA_PSS_SHA512,
    RSASSA_PSS
);
rsa_alg!(
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` restricted to SHA-256,
    /// in any encoding that canonicalises to `RSASSA_PSS_SHA256_KEY`).
    RSA_PSS_PSS_2048_8192_SHA256_RESTRICTED,
    Pss,
    Sha256,
    RSA_PSS_SHA256,
    RSASSA_PSS_SHA256_KEY
);
rsa_alg!(
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` restricted to SHA-384,
    /// in any encoding that canonicalises to `RSASSA_PSS_SHA384_KEY`).
    RSA_PSS_PSS_2048_8192_SHA384_RESTRICTED,
    Pss,
    Sha384,
    RSA_PSS_SHA384,
    RSASSA_PSS_SHA384_KEY
);
rsa_alg!(
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512 and a 64-byte salt (2048 to
    /// 8192 bits; the key's SPKI is `id-RSASSA-PSS` restricted to SHA-512,
    /// in any encoding that canonicalises to `RSASSA_PSS_SHA512_KEY`).
    RSA_PSS_PSS_2048_8192_SHA512_RESTRICTED,
    Pss,
    Sha512,
    RSA_PSS_SHA512,
    RSASSA_PSS_SHA512_KEY
);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use browntls_crypto::rand::OsRng;

    #[test]
    fn ed25519_verifies_and_rejects() {
        let key = ed25519::SigningKey::from_seed(&[3u8; 32]);
        let sig = key.sign(b"hello");
        let pk = *key.verifying_key().as_bytes();
        assert!(ED25519.verify_signature(&pk, b"hello", &sig).is_ok());
        assert!(ED25519.verify_signature(&pk, b"hellp", &sig).is_err());
        assert!(ED25519.verify_signature(&pk[..31], b"hello", &sig).is_err());
        assert!(ED25519.verify_signature(&pk, b"hello", &sig[..63]).is_err());
        assert!(
            ED25519
                .verify_signature(&[0u8; 32], b"hello", &sig)
                .is_err()
        );
        assert_eq!(ED25519.public_key_alg_id(), alg_id::ED25519);
    }

    #[test]
    fn ed448_verifies_and_rejects() {
        let key = ed448::SigningKey::from_seed(&[3u8; 57]);
        let sig = key.sign(b"hello");
        let pk = *key.verifying_key().as_bytes();
        assert!(ED448.verify_signature(&pk, b"hello", &sig).is_ok());
        assert!(ED448.verify_signature(&pk, b"hellp", &sig).is_err());
        assert!(ED448.verify_signature(&pk[..56], b"hello", &sig).is_err());
        assert!(ED448.verify_signature(&pk, b"hello", &sig[..113]).is_err());
        let mut long = sig.to_vec();
        long.push(0);
        assert!(ED448.verify_signature(&pk, b"hello", &long).is_err());
        let mut tampered = sig;
        tampered[100] ^= 1;
        assert!(ED448.verify_signature(&pk, b"hello", &tampered).is_err());
        // The identity is a small-order key.
        let mut identity = [0u8; 57];
        identity[0] = 1;
        assert!(ED448.verify_signature(&identity, b"hello", &sig).is_err());
        // An Ed25519 key or signature is not an Ed448 one.
        let ed25519_key = ed25519::SigningKey::from_seed(&[3u8; 32]);
        let ed25519_sig = ed25519_key.sign(b"hello");
        assert!(
            ED448
                .verify_signature(
                    ed25519_key.verifying_key().as_bytes(),
                    b"hello",
                    &ed25519_sig
                )
                .is_err()
        );
        assert_eq!(ED448.public_key_alg_id(), alg_id::ED448);
        assert_eq!(ED448.signature_alg_id(), alg_id::ED448);
        assert_ne!(ED448.public_key_alg_id(), ED25519.public_key_alg_id());
    }

    #[test]
    fn ecdsa_checks_curve_and_hash() {
        let key = p256::SigningKey::generate(&OsRng).unwrap();
        let pk = key.verifying_key().to_uncompressed();
        let sig = key.sign(BcHash::Sha256, b"data", &OsRng).unwrap();
        let der = sig.as_der();
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(&pk, b"data", der)
                .is_ok()
        );
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(&pk, b"datb", der)
                .is_err()
        );
        assert!(
            ECDSA_P256_SHA384
                .verify_signature(&pk, b"data", der)
                .is_err()
        );
        assert!(
            ECDSA_P384_SHA256
                .verify_signature(&pk, b"data", der)
                .is_err()
        );
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(&pk, b"data", sig.fixed())
                .is_err()
        );
        // compressed keys are not accepted
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02 | (pk[64] & 1);
        compressed[1..].copy_from_slice(&pk[1..33]);
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(&compressed, b"data", der)
                .is_err()
        );
        let sig512 = key.sign(BcHash::Sha512, b"data", &OsRng).unwrap();
        assert!(
            ECDSA_P256_SHA512
                .verify_signature(&pk, b"data", sig512.as_der())
                .is_ok()
        );
        assert_eq!(ECDSA_P256_SHA384.signature_alg_id(), alg_id::ECDSA_SHA384);
        assert_eq!(ECDSA_P521_SHA512.public_key_alg_id(), alg_id::ECDSA_P521);
    }

    #[test]
    fn rsa_rejects_malformed_input() {
        for alg in [
            &RSA_PKCS1_2048_8192_SHA256 as &dyn SignatureVerificationAlgorithm,
            &RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        ] {
            assert!(alg.verify_signature(&[0x30, 0], b"m", &[0; 256]).is_err());
            assert!(alg.verify_signature(&[], b"m", &[]).is_err());
            assert_eq!(alg.public_key_alg_id(), alg_id::RSA_ENCRYPTION);
        }
        assert_eq!(
            RSA_PKCS1_2048_8192_SHA384.signature_alg_id(),
            alg_id::RSA_PKCS1_SHA384
        );
    }

    /// Every RSASSA-PSS algorithm, with the hash it verifies.
    fn pss_algs() -> [(&'static RsaVerify, BcHash); 9] {
        [
            (&RSA_PSS_2048_8192_SHA256_LEGACY_KEY, BcHash::Sha256),
            (&RSA_PSS_2048_8192_SHA384_LEGACY_KEY, BcHash::Sha384),
            (&RSA_PSS_2048_8192_SHA512_LEGACY_KEY, BcHash::Sha512),
            (&RSA_PSS_PSS_2048_8192_SHA256, BcHash::Sha256),
            (&RSA_PSS_PSS_2048_8192_SHA384, BcHash::Sha384),
            (&RSA_PSS_PSS_2048_8192_SHA512, BcHash::Sha512),
            (&RSA_PSS_PSS_2048_8192_SHA256_RESTRICTED, BcHash::Sha256),
            (&RSA_PSS_PSS_2048_8192_SHA384_RESTRICTED, BcHash::Sha384),
            (&RSA_PSS_PSS_2048_8192_SHA512_RESTRICTED, BcHash::Sha512),
        ]
    }

    #[test]
    fn rsa_pss_identifiers_parse_as_their_parameters() {
        use browntls_crypto::rsa::RsaKeyAlgorithm;
        // `browntls-crypto`'s RSASSA-PSS-params parser (RFC 4055 §3.1)
        // reads every identifier as the parameters the algorithm verifies.
        for (alg, hash) in pss_algs() {
            assert_eq!(
                RsaKeyAlgorithm::from_algorithm_identifier(alg.signature_alg_id().as_bytes()),
                Ok(RsaKeyAlgorithm::RsassaPss(Some(hash))),
                "{alg:?}"
            );
            let key =
                RsaKeyAlgorithm::from_algorithm_identifier(alg.public_key_alg_id().as_bytes())
                    .unwrap();
            assert!(key.allows_pss(hash), "{alg:?}");
            match key {
                RsaKeyAlgorithm::RsaEncryption | RsaKeyAlgorithm::RsassaPss(None) => {}
                // A restricted key's parameters are the signature's.
                RsaKeyAlgorithm::RsassaPss(Some(restricted)) => {
                    assert_eq!(restricted, hash);
                    assert_eq!(alg.public_key_alg_id(), alg.signature_alg_id());
                }
            }
        }
        assert_eq!(
            RSA_PSS_PSS_2048_8192_SHA384.public_key_alg_id(),
            alg_id::RSASSA_PSS
        );
        assert_eq!(
            RSA_PSS_PSS_2048_8192_SHA384_RESTRICTED.public_key_alg_id(),
            alg_id::RSASSA_PSS_SHA384_KEY
        );
        assert_eq!(
            RSA_PSS_2048_8192_SHA384_LEGACY_KEY.public_key_alg_id(),
            alg_id::RSA_ENCRYPTION
        );
    }

    #[test]
    fn rsa_pss_verifies_with_both_key_identifiers() {
        let key = rsa::RsaPrivateKey::generate(2048, &OsRng).unwrap();
        let mut pk = [0u8; rsa::MAX_MODULUS_BYTES + 32];
        let len = key.public_key().to_pkcs1_der(&mut pk).unwrap();
        let pk = &pk[..len];
        let mut sig = [0u8; 256];
        for hash in [BcHash::Sha256, BcHash::Sha384, BcHash::Sha512] {
            key.sign_pss(hash, b"msg", &OsRng, &mut sig).unwrap();
            for (alg, alg_hash) in pss_algs() {
                // The key bits are the same RSAPublicKey whatever the SPKI
                // algorithm; the identifiers decide which keys an
                // algorithm is offered.
                assert_eq!(
                    alg.verify_signature(pk, b"msg", &sig).is_ok(),
                    alg_hash == hash,
                    "{alg:?} {hash:?}"
                );
                assert!(alg.verify_signature(pk, b"msh", &sig).is_err());
            }
            key.sign_pkcs1v15(hash, b"msg", &mut sig).unwrap();
            for (alg, _) in pss_algs() {
                assert!(alg.verify_signature(pk, b"msg", &sig).is_err());
            }
        }
    }

    /// `id-RSASSA-PSS` identifiers with every combination of field values
    /// that matters to the parsers, and the salt length each states (`None`
    /// when absent).
    fn pss_identifier_corpus() -> Vec<(Vec<u8>, Option<u16>)> {
        fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            assert!(value.len() < 0x80);
            [&[tag, value.len() as u8][..], value].concat()
        }
        fn hash_alg(oid: &[u8], null: bool) -> Vec<u8> {
            let null: &[u8] = if null { &[0x05, 0x00] } else { &[] };
            tlv(0x30, &[tlv(0x06, oid).as_slice(), null].concat())
        }
        const SHA2: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
        const MGF1: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
        let oids: [Vec<u8>; 6] = [
            vec![0x2b, 0x0e, 0x03, 0x02, 0x1a], // SHA-1
            [&SHA2[..], &[4]].concat(),         // SHA-224
            [&SHA2[..], &[1]].concat(),         // SHA-256
            [&SHA2[..], &[2]].concat(),         // SHA-384
            [&SHA2[..], &[3]].concat(),         // SHA-512
            vec![0x2a, 0x03],                   // unknown
        ];
        let mut hashes = vec![None];
        let mut mask_gens = vec![None];
        for oid in &oids {
            for null in [true, false] {
                hashes.push(Some(tlv(0xa0, &hash_alg(oid, null))));
                let mgf1 = [tlv(0x06, &MGF1), hash_alg(oid, null)].concat();
                mask_gens.push(Some(tlv(0xa1, &tlv(0x30, &mgf1))));
            }
        }
        // A function other than MGF1 (id-sha256 in its place).
        let other = [tlv(0x06, &oids[2]), hash_alg(&oids[2], true)].concat();
        mask_gens.push(Some(tlv(0xa1, &tlv(0x30, &other))));
        let salts: [Option<u16>; 13] = [
            None,
            Some(0),
            Some(1),
            Some(20),
            Some(28),
            Some(32),
            Some(33),
            Some(48),
            Some(49),
            Some(64),
            Some(65),
            Some(0x7f),
            Some(0x100),
        ];
        let mut corpus = Vec::new();
        for hash in &hashes {
            for mask_gen in &mask_gens {
                for salt in salts {
                    for trailer in [None, Some(0u8), Some(1), Some(2)] {
                        let mut params = Vec::new();
                        params.extend(hash.iter().flatten());
                        params.extend(mask_gen.iter().flatten());
                        if let Some(len) = salt {
                            let int = len.to_be_bytes();
                            let int = if len < 0x80 { &int[1..] } else { &int[..] };
                            params.extend(tlv(0xa2, &tlv(0x02, int)));
                        }
                        if let Some(t) = trailer {
                            params.extend(tlv(0xa3, &tlv(0x02, &[t])));
                        }
                        let alg = [alg_id::RSASSA_PSS.as_bytes(), &tlv(0x30, &params)].concat();
                        corpus.push((alg, salt));
                    }
                }
            }
        }
        // No parameters, NULL parameters, data after the parameters, and
        // the fields of a canonical identifier out of order.
        let canonical = alg_id::RSA_PSS_SHA256.as_bytes();
        let (head, fields) = canonical.split_at(13);
        let (hash, rest) = fields.split_at(17);
        let reordered = [head, &rest[..30], hash, &rest[30..]].concat();
        corpus.extend([
            (alg_id::RSASSA_PSS.as_bytes().to_vec(), None),
            (
                [alg_id::RSASSA_PSS.as_bytes(), &[0x05, 0x00]].concat(),
                None,
            ),
            ([canonical, &[0x05, 0x00]].concat(), Some(32)),
            (reordered, Some(32)),
        ]);
        corpus
    }

    #[test]
    fn pss_key_parser_and_canonicaliser_agree() {
        use browntls_crypto::rsa::RsaKeyAlgorithm;
        use browntls_pki::alg_id::{canonical_public_key_alg_id, canonical_signature_alg_id};
        // `browntls-crypto` loads keys, `browntls-pki` matches them to
        // verification algorithms: both must accept the same identifiers
        // and read the same restriction from them.
        let mut restricted = 0;
        for (alg, salt) in pss_identifier_corpus() {
            let parsed = RsaKeyAlgorithm::from_algorithm_identifier(&alg);
            let expected = match parsed {
                Ok(RsaKeyAlgorithm::RsassaPss(None)) => Some(alg_id::RSASSA_PSS),
                Ok(RsaKeyAlgorithm::RsassaPss(Some(BcHash::Sha256))) => {
                    Some(alg_id::RSASSA_PSS_SHA256_KEY)
                }
                Ok(RsaKeyAlgorithm::RsassaPss(Some(BcHash::Sha384))) => {
                    Some(alg_id::RSASSA_PSS_SHA384_KEY)
                }
                Ok(RsaKeyAlgorithm::RsassaPss(Some(BcHash::Sha512))) => {
                    Some(alg_id::RSASSA_PSS_SHA512_KEY)
                }
                Ok(other) => panic!("{other:?}"),
                Err(_) => None,
            };
            let hex = hex::encode(&alg);
            assert_eq!(
                canonical_public_key_alg_id(&alg),
                expected,
                "{parsed:?} {hex}"
            );
            // A signature identifier needs the parameters and a salt of
            // exactly the digest length.
            let expected = match parsed {
                Ok(RsaKeyAlgorithm::RsassaPss(Some(hash)))
                    if salt == u16::try_from(hash.output_len()).ok() =>
                {
                    Some(match hash {
                        BcHash::Sha256 => alg_id::RSA_PSS_SHA256,
                        BcHash::Sha384 => alg_id::RSA_PSS_SHA384,
                        _ => alg_id::RSA_PSS_SHA512,
                    })
                }
                _ => None,
            };
            assert_eq!(canonical_signature_alg_id(&alg), expected, "{hex}");
            // The provider's table: a restricted key matches the one
            // algorithm of its hash, an unrestricted key one per hash.
            let matching = crate::crypto::native::ALL_VERIFICATION_ALGS
                .iter()
                .filter(|a| a.public_key_alg_id().matches_public_key(&alg))
                .count();
            match parsed {
                Ok(RsaKeyAlgorithm::RsassaPss(None)) => assert_eq!(matching, 3),
                Ok(_) => {
                    restricted += 1;
                    assert_eq!(matching, 1, "{hex}");
                }
                Err(_) => assert_eq!(matching, 0, "{hex}"),
            }
        }
        // Per hash: 2 x 2 hash parameter forms, 2 trailer forms (absent or
        // 1), and the salts absent or at most hLen but not an explicit 20
        // (5, 7 and 9 of the list).
        assert_eq!(restricted, 8 * (5 + 7 + 9));
    }
}
