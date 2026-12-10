//! Composite ML-DSA (RFC 10073) test support: a test-only
//! `SignatureVerificationAlgorithm` for the composites whose components
//! the dev-dependencies can verify (`ml-dsa`, `p256`, `p384`,
//! `ed25519-dalek` and `rsa`, with `sha2`), and composite signing keys
//! (ML-DSA with ECDSA P-256) derived at run time from fixed labels.
//!
//! Verification follows RFC 10073 §3.3 with the empty application context
//! (`ctx`), as X.509 uses it: split the key and the signature at the fixed
//! ML-DSA lengths, compute `M' = Prefix || Label || 0x00 || PH(M)`, verify
//! the ML-DSA component over `M'` with the context `Label` and the
//! traditional component over `M'`, and accept only if both verify.
//!
//! Include it together with `common/ml_dsa.rs` (as `crate::ml_dsa`) and
//! `common/x509_builder.rs` (as `crate::x509`).

#![allow(dead_code, unreachable_pub, clippy::unwrap_used, clippy::expect_used)]

use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::signature::Verifier as _;
use rsa::traits::PublicKeyParts as _;
use sha2::Digest as _;

use crate::ml_dsa::Set;
use crate::x509::SignKey;

/// RFC 10073 §2.2 `Prefix`: "CompositeAlgorithmSignatures2025".
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The pre-hash `PH` of a composite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ph {
    Sha256,
    Sha512,
}

impl Ph {
    pub fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(msg).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(msg).to_vec(),
        }
    }
}

/// The traditional component of a composite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trad {
    /// RSASSA-PSS with SHA-256, MGF1(SHA-256) and a 32-octet salt.
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384, MGF1(SHA-384) and a 48-octet salt.
    RsaPssSha384,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RsaPkcs1Sha384,
    Ed25519,
    /// ECDSA P-256 with SHA-256.
    P256,
    /// ECDSA P-384 with SHA-384.
    P384,
}

/// The parameters of one composite algorithm (RFC 10073 §6).
#[derive(Clone, Copy, Debug)]
pub struct Composite {
    pub id: AlgorithmIdentifier,
    pub set: Set,
    pub trad: Trad,
    pub ph: Ph,
    pub label: &'static str,
    /// The RSA modulus size in bits the identifier names, for RSA
    /// composites.
    pub rsa_bits: Option<u32>,
}

impl Composite {
    /// `M' = Prefix || Label || len(ctx) || ctx || PH(M)` with empty `ctx`.
    pub fn message_representative(&self, msg: &[u8]) -> Vec<u8> {
        [PREFIX, self.label.as_bytes(), &[0x00], &self.ph.digest(msg)].concat()
    }
}

macro_rules! composite {
    ($name:ident, $set:ident, $trad:ident, $ph:ident, $label:literal) => {
        composite!(@ $name, $set, $trad, $ph, $label, None);
    };
    ($name:ident, $set:ident, $trad:ident($bits:literal), $ph:ident, $label:literal) => {
        composite!(@ $name, $set, $trad, $ph, $label, Some($bits));
    };
    (@ $name:ident, $set:ident, $trad:ident, $ph:ident, $label:literal, $bits:expr) => {
        pub static $name: CompositeAlg = CompositeAlg(Composite {
            id: alg_id::$name,
            set: Set::$set,
            trad: Trad::$trad,
            ph: Ph::$ph,
            label: $label,
            rsa_bits: $bits,
        });
    };
}

composite!(
    MLDSA44_RSA2048_PSS_SHA256,
    MlDsa44,
    RsaPssSha256(2048),
    Sha256,
    "COMPSIG-MLDSA44-RSA2048-PSS-SHA256"
);
composite!(
    MLDSA44_RSA2048_PKCS15_SHA256,
    MlDsa44,
    RsaPkcs1Sha256(2048),
    Sha256,
    "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256"
);
composite!(
    MLDSA44_ED25519_SHA512,
    MlDsa44,
    Ed25519,
    Sha512,
    "COMPSIG-MLDSA44-Ed25519-SHA512"
);
composite!(
    MLDSA44_ECDSA_P256_SHA256,
    MlDsa44,
    P256,
    Sha256,
    "COMPSIG-MLDSA44-ECDSA-P256-SHA256"
);
composite!(
    MLDSA65_RSA3072_PSS_SHA512,
    MlDsa65,
    RsaPssSha256(3072),
    Sha512,
    "COMPSIG-MLDSA65-RSA3072-PSS-SHA512"
);
composite!(
    MLDSA65_RSA3072_PKCS15_SHA512,
    MlDsa65,
    RsaPkcs1Sha256(3072),
    Sha512,
    "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512"
);
composite!(
    MLDSA65_RSA4096_PSS_SHA512,
    MlDsa65,
    RsaPssSha384(4096),
    Sha512,
    "COMPSIG-MLDSA65-RSA4096-PSS-SHA512"
);
composite!(
    MLDSA65_RSA4096_PKCS15_SHA512,
    MlDsa65,
    RsaPkcs1Sha384(4096),
    Sha512,
    "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512"
);
composite!(
    MLDSA65_ECDSA_P256_SHA512,
    MlDsa65,
    P256,
    Sha512,
    "COMPSIG-MLDSA65-ECDSA-P256-SHA512"
);
composite!(
    MLDSA65_ECDSA_P384_SHA512,
    MlDsa65,
    P384,
    Sha512,
    "COMPSIG-MLDSA65-ECDSA-P384-SHA512"
);
composite!(
    MLDSA65_ED25519_SHA512,
    MlDsa65,
    Ed25519,
    Sha512,
    "COMPSIG-MLDSA65-Ed25519-SHA512"
);
composite!(
    MLDSA87_ECDSA_P384_SHA512,
    MlDsa87,
    P384,
    Sha512,
    "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
);
composite!(
    MLDSA87_RSA3072_PSS_SHA512,
    MlDsa87,
    RsaPssSha256(3072),
    Sha512,
    "COMPSIG-MLDSA87-RSA3072-PSS-SHA512"
);
composite!(
    MLDSA87_RSA4096_PSS_SHA512,
    MlDsa87,
    RsaPssSha384(4096),
    Sha512,
    "COMPSIG-MLDSA87-RSA4096-PSS-SHA512"
);

/// Every composite this module verifies: all of RFC 10073 §6 except the
/// brainpool, Ed448 and P-521 ones.
pub static COMPOSITES: [&CompositeAlg; 14] = [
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
    &MLDSA65_ED25519_SHA512,
    &MLDSA87_ECDSA_P384_SHA512,
    &MLDSA87_RSA3072_PSS_SHA512,
    &MLDSA87_RSA4096_PSS_SHA512,
];

/// The same algorithms as trait objects.
pub fn composite_algs() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    COMPOSITES
        .iter()
        .map(|alg| *alg as &dyn SignatureVerificationAlgorithm)
        .collect()
}

/// The composite with identifier `id`, if this module verifies it.
pub fn by_id(id: &[u8]) -> Option<&'static CompositeAlg> {
    COMPOSITES
        .iter()
        .copied()
        .find(|alg| alg.0.id.as_bytes() == id)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Pure ML-DSA verification of `sig` over `msg` with context `ctx`.
fn ml_dsa_verify<P: MlDsaParams>(key: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (
        EncodedVerifyingKey::<P>::try_from(key),
        MlDsaSignature::<P>::try_from(sig),
    ) else {
        return false;
    };
    MlDsaVerifyingKey::<P>::decode(&key).verify_with_context(msg, ctx, &sig)
}

/// An RSA public key: a PKCS #1 `RSAPublicKey` whose modulus has exactly
/// `bits` bits (RFC 10073 §6 names one size per identifier).
fn rsa_key(key: &[u8], bits: Option<u32>) -> Option<rsa::PublicKey> {
    let pk = rsa::PublicKey::from_pkcs1_der(key).ok()?;
    (Some(pk.n().bit_width()) == bits).then_some(pk)
}

/// The SEC 1 uncompressed point `0x04 || X || Y` of `len` octets: RFC
/// 10073 §4 allows no other encoding, so compressed points are refused.
fn uncompressed_point(key: &[u8], len: usize) -> Option<&[u8]> {
    (key.len() == len && key.first() == Some(&0x04)).then_some(key)
}

fn trad_verify(c: &Composite, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let trad = c.trad;
    match trad {
        Trad::RsaPssSha256 | Trad::RsaPssSha384 => {
            let (Some(pk), Ok(sig)) =
                (rsa_key(key, c.rsa_bits), rsa::pss::Signature::try_from(sig))
            else {
                return false;
            };
            if trad == Trad::RsaPssSha256 {
                rsa::pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(pk, 32)
                    .verify(msg, &sig)
                    .is_ok()
            } else {
                rsa::pss::VerifyingKey::<sha2::Sha384>::new_with_salt_len(pk, 48)
                    .verify(msg, &sig)
                    .is_ok()
            }
        }
        Trad::RsaPkcs1Sha256 | Trad::RsaPkcs1Sha384 => {
            let (Some(pk), Ok(sig)) = (
                rsa_key(key, c.rsa_bits),
                rsa::pkcs1v15::Signature::try_from(sig),
            ) else {
                return false;
            };
            if trad == Trad::RsaPkcs1Sha256 {
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk)
                    .verify(msg, &sig)
                    .is_ok()
            } else {
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(pk)
                    .verify(msg, &sig)
                    .is_ok()
            }
        }
        Trad::Ed25519 => {
            let (Ok(key), Ok(sig)) = (
                <[u8; 32]>::try_from(key),
                ed25519_dalek::Signature::from_slice(sig),
            ) else {
                return false;
            };
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .is_ok_and(|vk| vk.verify_strict(msg, &sig).is_ok())
        }
        Trad::P256 => {
            let (Some(Ok(vk)), Ok(sig)) = (
                uncompressed_point(key, 65).map(p256::ecdsa::VerifyingKey::from_sec1_bytes),
                p256::ecdsa::Signature::from_der(sig),
            ) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok()
        }
        Trad::P384 => {
            let (Some(Ok(vk)), Ok(sig)) = (
                uncompressed_point(key, 97).map(p384::ecdsa::VerifyingKey::from_sec1_bytes),
                p384::ecdsa::Signature::from_der(sig),
            ) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok()
        }
    }
}

/// A test-only composite ML-DSA verification algorithm (one RFC 10073
/// identifier for both the key and the signature).
#[derive(Debug)]
pub struct CompositeAlg(pub Composite);

impl CompositeAlg {
    /// RFC 10073 §3.3 `Verify` with the empty application context.
    pub fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let c = &self.0;
        let (pk_len, sig_len) = (c.set.public_key_len(), c.set.signature_len());
        if public_key.len() < pk_len || signature.len() < sig_len {
            return false;
        }
        let (ml_dsa_pk, trad_pk) = public_key.split_at(pk_len);
        let (ml_dsa_sig, trad_sig) = signature.split_at(sig_len);
        let m_prime = c.message_representative(message);
        let ctx = c.label.as_bytes();
        let ml_dsa_ok = match c.set {
            Set::MlDsa44 => ml_dsa_verify::<MlDsa44>(ml_dsa_pk, &m_prime, ctx, ml_dsa_sig),
            Set::MlDsa65 => ml_dsa_verify::<MlDsa65>(ml_dsa_pk, &m_prime, ctx, ml_dsa_sig),
            Set::MlDsa87 => ml_dsa_verify::<MlDsa87>(ml_dsa_pk, &m_prime, ctx, ml_dsa_sig),
        };
        ml_dsa_ok && trad_verify(c, trad_pk, &m_prime, trad_sig)
    }
}

impl SignatureVerificationAlgorithm for CompositeAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if self.verify(public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.0.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.0.id
    }
}

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------

/// A composite signing key: ML-DSA-44 with ECDSA P-256 and a SHA-256
/// pre-hash, or ML-DSA-65 with ECDSA P-256 and a SHA-512 pre-hash. Both
/// components derive from `label` (SHA-256 of fixed strings; nothing secret
/// is stored), and both sign deterministically.
pub struct CompositeKey {
    alg: &'static CompositeAlg,
    ml_dsa: MlDsaKey,
    p256: p256::ecdsa::SigningKey,
}

enum MlDsaKey {
    MlDsa44(Box<MlDsaSigningKey<MlDsa44>>),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

impl core::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompositeKey({})", self.alg.0.label)
    }
}

impl CompositeKey {
    /// `id-MLDSA44-ECDSA-P256-SHA256`.
    pub fn mldsa44_p256(label: &str) -> Self {
        Self::new(&MLDSA44_ECDSA_P256_SHA256, label)
    }

    /// `id-MLDSA65-ECDSA-P256-SHA512`.
    pub fn mldsa65_p256(label: &str) -> Self {
        Self::new(&MLDSA65_ECDSA_P256_SHA512, label)
    }

    fn new(alg: &'static CompositeAlg, label: &str) -> Self {
        let derive = |part: &str| -> [u8; 32] {
            sha2::Sha256::digest(format!("browntls RFC 10073 test key {label} {part}")).into()
        };
        let seed = ml_dsa::B32::from(derive("ML-DSA"));
        let ml_dsa = match alg.0.set {
            Set::MlDsa44 => MlDsaKey::MlDsa44(Box::new(MlDsaSigningKey::from_seed(&seed))),
            Set::MlDsa65 => MlDsaKey::MlDsa65(Box::new(MlDsaSigningKey::from_seed(&seed))),
            Set::MlDsa87 => unreachable!(),
        };
        let p256 = p256::ecdsa::SigningKey::from_slice(&derive("P-256")).unwrap();
        Self { alg, ml_dsa, p256 }
    }

    pub fn alg(&self) -> &'static CompositeAlg {
        self.alg
    }
}

impl SignKey for CompositeKey {
    fn key_alg(&self) -> AlgorithmIdentifier {
        self.alg.0.id
    }

    fn sig_alg(&self) -> AlgorithmIdentifier {
        self.alg.0.id
    }

    /// `mldsaPK || tradPK`, the latter an uncompressed P-256 point.
    fn public_key(&self) -> Vec<u8> {
        use ml_dsa::signature::Keypair as _;
        let ml_dsa = match &self.ml_dsa {
            MlDsaKey::MlDsa44(k) => k.verifying_key().encode().to_vec(),
            MlDsaKey::MlDsa65(k) => k.verifying_key().encode().to_vec(),
        };
        let point = self.p256.verifying_key().to_sec1_point(false);
        [ml_dsa, point.as_bytes().to_vec()].concat()
    }

    /// RFC 10073 §3.2 `Sign` with the empty application context:
    /// `mldsaSig || tradSig`.
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let m_prime = self.alg.0.message_representative(msg);
        let ctx = self.alg.0.label.as_bytes();
        let ml_dsa = match &self.ml_dsa {
            MlDsaKey::MlDsa44(k) => k
                .expanded_key()
                .sign_deterministic(&m_prime, ctx)
                .unwrap()
                .encode()
                .to_vec(),
            MlDsaKey::MlDsa65(k) => k
                .expanded_key()
                .sign_deterministic(&m_prime, ctx)
                .unwrap()
                .encode()
                .to_vec(),
        };
        let trad: p256::ecdsa::Signature = self.p256.sign(&m_prime);
        [ml_dsa, trad.to_der().as_bytes().to_vec()].concat()
    }
}
