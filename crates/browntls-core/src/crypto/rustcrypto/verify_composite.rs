//! Composite ML-DSA signature verification for X.509 (RFC 10073) with the
//! RustCrypto crates: the seventeen algorithms that pair pure ML-DSA
//! (`ml-dsa`) with RSASSA-PSS or RSASSA-PKCS1-v1_5 (`rsa`), ECDSA (`p256`,
//! `p384`, `p521`, `bp256`, `bp384`) or Ed25519 (`ed25519-dalek`).
//!
//! `id-MLDSA87-Ed448-SHAKE256` is not supported: the provider has no
//! Ed448 implementation. A certificate signed with it, or with such a key,
//! is refused as signed with an unsupported algorithm.
//!
//! The algorithms are re-exported from [`super::verify`], the list from
//! [`super`] (the `rustcrypto` module), which documents which lists the
//! provider uses by default. The design is that of the native provider's
//! composite algorithms (`crypto::native::verify::CompositeMlDsaVerify`);
//! the table of labels and identifiers below is the provider's own, and
//! the tests compare it with that of `browntls_crypto::composite_mldsa`.

use core::fmt;

use browntls_pki::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use ecdsa::elliptic_curve;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use sha2::Digest;
use signature::Verifier as _;
use signature::hazmat::PrehashVerifier as _;

/// The prefix of every message representative: the ASCII string
/// `"CompositeAlgorithmSignatures2025"` (RFC 10073 §2.2).
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Length of the longest signature label.
const MAX_LABEL_LEN: usize = 40;

/// Length of the longest message representative: the prefix, the label,
/// the context length octet (the context is empty) and a SHA-512 digest.
const MAX_M_PRIME_LEN: usize = PREFIX.len() + MAX_LABEL_LEN + 1 + 64;

/// The ML-DSA component (FIPS 204 parameter set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Level {
    /// Length of the ML-DSA public key, the prefix of the composite key
    /// (RFC 10073 §4.1).
    const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Length of the ML-DSA signature, the prefix of the composite
    /// signature (RFC 10073 §4.3).
    const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

/// A SHA-2 hash function: the pre-hash `PH` (SHA-256 or SHA-512; the
/// SHAKE256 pre-hash belongs to the unsupported Ed448 composite) or the
/// hash of a traditional component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// The digest of `message` into `out`; returns its length.
    fn digest(self, message: &[u8], out: &mut [u8; 64]) -> usize {
        match self {
            Self::Sha256 => {
                out[..32].copy_from_slice(&sha2::Sha256::digest(message));
                32
            }
            Self::Sha384 => {
                out[..48].copy_from_slice(&sha2::Sha384::digest(message));
                48
            }
            Self::Sha512 => {
                out.copy_from_slice(&sha2::Sha512::digest(message));
                64
            }
        }
    }
}

/// The curve of an ECDSA component (RFC 10073 Appendix B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
    BrainpoolP256r1,
    BrainpoolP384r1,
}

impl Curve {
    /// Length of an uncompressed X9.62 point, `04 || X || Y`, the only
    /// form RFC 10073 §4 allows.
    const fn public_key_len(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 65,
            Self::P384 | Self::BrainpoolP384r1 => 97,
            Self::P521 => 133,
        }
    }
}

/// The traditional component (RFC 10073 §6, §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Traditional {
    /// RSASSA-PSS with `hash` as message and MGF1 hash, a salt as long as
    /// its output, and a modulus of exactly `modulus_bits` bits.
    RsaPss { modulus_bits: u32, hash: Hash },
    /// RSASSA-PKCS1-v1_5 with `hash` and a modulus of exactly
    /// `modulus_bits` bits.
    RsaPkcs1 { modulus_bits: u32, hash: Hash },
    /// ECDSA on `curve` with `hash`, DER `Ecdsa-Sig-Value` signatures.
    Ecdsa { curve: Curve, hash: Hash },
    /// Pure Ed25519 (RFC 8032).
    Ed25519,
}

/// Composite ML-DSA verification for one RFC 10073 identifier
/// (`Composite-ML-DSA.Verify`, RFC 10073 §3.3) with the empty application
/// context, the default of RFC 10073 §3.2 and §3.3, which the Appendix E
/// certificates are signed with, by the RustCrypto crates.
///
/// The public key is the content of the `subjectPublicKey` BIT STRING, the
/// raw concatenation of the ML-DSA public key and the traditional one; the
/// signature is the content of the signature BIT STRING, the ML-DSA
/// signature followed by the traditional one. Both components verify over
/// the message representative
/// `M' = Prefix || Label || 0x00 || PH(M)` (§2.2, with the empty
/// context), the ML-DSA one with the algorithm's label as its FIPS 204
/// context string, and the signature is accepted only when both do.
///
/// The components are checked as the native provider checks them: the
/// ML-DSA key has its parameter set's length; an RSA key is a DER
/// `RSAPublicKey` in its one canonical encoding with a modulus of exactly
/// the algorithm's size and an odd exponent from 3 to `2^33 - 1`; an ECDSA
/// key is an uncompressed point (leading `0x04`, nothing else) on the
/// algorithm's curve; an Ed25519 key is the canonical encoding of a point
/// that is not of small order. The ML-DSA signature has its fixed length,
/// an RSA signature the modulus length, an Ed25519 signature 64 octets.
/// Every rejection, and every other failure, is [`InvalidSignature`].
/// Verification allocates the decoded ML-DSA key and signature and the RSA
/// key. As with [`MlDsaVerify`](super::verify::MlDsaVerify), the `ml-dsa`
/// crate builds the expanded public matrix on the stack before moving it
/// to the heap, so one verification needs more stack than the native
/// algorithms: about 64 to 80 KiB with an ML-DSA-87 component (the figure
/// measured for `MlDsaVerify` on one x86-64 host).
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
    level: Level,
    pre_hash: Hash,
    traditional: Traditional,
    name: &'static str,
    label: &'static str,
    id: AlgorithmIdentifier,
}

impl CompositeMlDsaVerify {
    /// `M'` for `message` into `out`; returns its length.
    fn message_representative(&self, message: &[u8], out: &mut [u8; MAX_M_PRIME_LEN]) -> usize {
        let label = self.label.as_bytes();
        let mut len = 0;
        for part in [&PREFIX[..], label, &[0x00]] {
            out[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        let mut digest = [0; 64];
        let n = self.pre_hash.digest(message, &mut digest);
        out[len..len + n].copy_from_slice(&digest[..n]);
        len + n
    }

    /// Parses the traditional public key and, once it is valid, verifies
    /// the traditional signature over `m_prime`.
    fn verify_traditional(&self, key: &[u8], m_prime: &[u8], sig: &[u8]) -> Option<()> {
        match self.traditional {
            Traditional::RsaPss { modulus_bits, hash } => {
                let key = rsa_key(key, modulus_bits)?;
                rsa_signature_len(&key, sig)?;
                let sig = rsa::pss::Signature::try_from(sig).ok()?;
                // `VerifyingKey::new` takes a salt as long as the digest
                // (RFC 10073 Table 2) and MGF1 with the same hash.
                match hash {
                    Hash::Sha256 => rsa::pss::VerifyingKey::<sha2::Sha256>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                    Hash::Sha384 => rsa::pss::VerifyingKey::<sha2::Sha384>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                    Hash::Sha512 => rsa::pss::VerifyingKey::<sha2::Sha512>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                }
            }
            Traditional::RsaPkcs1 { modulus_bits, hash } => {
                let key = rsa_key(key, modulus_bits)?;
                rsa_signature_len(&key, sig)?;
                let sig = rsa::pkcs1v15::Signature::try_from(sig).ok()?;
                match hash {
                    Hash::Sha256 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                    Hash::Sha384 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                    Hash::Sha512 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key)
                        .verify(m_prime, &sig)
                        .ok(),
                }
            }
            Traditional::Ecdsa { curve, hash } => {
                if key.len() != curve.public_key_len() || key[0] != 0x04 {
                    return None;
                }
                let mut digest = [0; 64];
                let n = hash.digest(m_prime, &mut digest);
                let digest = &digest[..n];
                match curve {
                    Curve::P256 => ecdsa_verify::<p256::NistP256>(key, digest, sig),
                    Curve::P384 => ecdsa_verify::<p384::NistP384>(key, digest, sig),
                    Curve::P521 => ecdsa_verify::<p521::NistP521>(key, digest, sig),
                    Curve::BrainpoolP256r1 => {
                        ecdsa_verify::<bp256::BrainpoolP256r1>(key, digest, sig)
                    }
                    Curve::BrainpoolP384r1 => {
                        ecdsa_verify::<bp384::BrainpoolP384r1>(key, digest, sig)
                    }
                }
            }
            Traditional::Ed25519 => {
                let key: &[u8; 32] = key.try_into().ok()?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(key).ok()?;
                // The canonical encoding (`y < p`, no negative zero) of a
                // point that is not of small order, as the native
                // provider requires.
                if vk.is_weak() || vk.to_edwards().compress().as_bytes() != key {
                    return None;
                }
                let sig = ed25519_dalek::Signature::from_slice(sig).ok()?;
                // Cofactorless, `S < L` (the crate's `verify`), as the
                // native provider's Ed25519.
                vk.verify(m_prime, &sig).ok()
            }
        }
    }
}

/// A DER `RSAPublicKey` with a modulus of exactly `bits` bits and an odd
/// exponent from 3 to `2^33 - 1` (the crate refuses exponents below 2 and
/// above `2^33 - 1`, the provider even ones), in its one canonical
/// encoding.
fn rsa_key(der: &[u8], bits: u32) -> Option<rsa::PublicKey> {
    use rsa::pkcs1::{DecodeRsaPublicKey as _, EncodeRsaPublicKey as _};
    use rsa::traits::PublicKeyParts as _;
    let key = rsa::PublicKey::from_pkcs1_der(der).ok()?;
    let odd_exponent = key.e().to_be_bytes().last().is_some_and(|b| b & 1 == 1);
    let canonical = key.to_pkcs1_der().ok()?;
    (key.n().as_ref().bit_width() == bits && odd_exponent && canonical.as_bytes() == der)
        .then_some(key)
}

/// The signature is exactly as long as the modulus (RFC 8017 §8.1.2,
/// §8.2.2).
fn rsa_signature_len(key: &rsa::PublicKey, sig: &[u8]) -> Option<()> {
    use rsa::traits::PublicKeyParts as _;
    (sig.len() == key.size()).then_some(())
}

/// ECDSA verification of the DER signature `sig` of `digest` under the
/// SEC 1 point `key` on curve `C`.
fn ecdsa_verify<C>(key: &[u8], digest: &[u8], sig: &[u8]) -> Option<()>
where
    C: ecdsa::EcdsaCurve + elliptic_curve::CurveArithmetic,
    elliptic_curve::AffinePoint<C>:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
    elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
    ecdsa::der::MaxSize<C>: elliptic_curve::array::ArraySize,
    <elliptic_curve::FieldBytesSize<C> as core::ops::Add>::Output:
        core::ops::Add<ecdsa::der::MaxOverhead> + elliptic_curve::array::ArraySize,
{
    let key = ecdsa::VerifyingKey::<C>::from_sec1_bytes(key).ok()?;
    let sig = ecdsa::Signature::<C>::from_der(sig).ok()?;
    key.verify_prehash(digest, &sig).ok()
}

/// ML-DSA.Verify (FIPS 204 Algorithm 3) of `sig` over `m_prime` with the
/// context string `label`, at parameter set `P`.
fn ml_dsa_verify<P: MlDsaParams>(key: &[u8], m_prime: &[u8], label: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (
        EncodedVerifyingKey::<P>::try_from(key),
        ml_dsa::Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&key).verify_with_context(m_prime, label, &sig)
}

impl SignatureVerificationAlgorithm for CompositeMlDsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Split both at the ML-DSA lengths; each traditional part must be
        // non-empty (RFC 10073 §4.1, §4.3).
        let key_split = self.level.public_key_len();
        let sig_split = self.level.signature_len();
        if public_key.len() <= key_split || signature.len() <= sig_split {
            return Err(InvalidSignature);
        }
        let (ml_dsa_key, trad_key) = public_key.split_at(key_split);
        let (ml_dsa_sig, trad_sig) = signature.split_at(sig_split);
        let mut buf = [0; MAX_M_PRIME_LEN];
        let len = self.message_representative(message, &mut buf);
        let m_prime = &buf[..len];
        let label = self.label.as_bytes();
        let ml_dsa_ok = match self.level {
            Level::MlDsa44 => ml_dsa_verify::<MlDsa44>(ml_dsa_key, m_prime, label, ml_dsa_sig),
            Level::MlDsa65 => ml_dsa_verify::<MlDsa65>(ml_dsa_key, m_prime, label, ml_dsa_sig),
            Level::MlDsa87 => ml_dsa_verify::<MlDsa87>(ml_dsa_key, m_prime, label, ml_dsa_sig),
        };
        // Both components must verify (§3.3); all inputs are public, so
        // stopping at the first failure reveals nothing secret.
        if !ml_dsa_ok {
            return Err(InvalidSignature);
        }
        self.verify_traditional(trad_key, m_prime, trad_sig)
            .ok_or(InvalidSignature)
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
            .field("algorithm", &self.name)
            .finish()
    }
}

macro_rules! composites {
    ($(
        $static:ident = $id:ident, $name:literal, $label:literal,
        $level:ident, $ph:ident, $trad:expr;
    )*) => {
        $(
            #[doc = concat!("`", $name, "` (RFC 10073). In the defaults.")]
            pub static $static: CompositeMlDsaVerify = CompositeMlDsaVerify {
                level: Level::$level,
                pre_hash: Hash::$ph,
                traditional: $trad,
                name: $name,
                label: $label,
                id: alg_id::$id,
            };
        )*

        /// The statics in [`COMPOSITE_ML_DSA_VERIFICATION_ALGS`] order,
        /// typed.
        static TYPED: [&CompositeMlDsaVerify; 17] = [$(&$static,)*];

        /// The seventeen composite ML-DSA verification algorithms of the
        /// provider (RFC 10073), in the order of their identifiers
        /// (1.3.6.1.5.5.7.6.37 to .54, without .51,
        /// `id-MLDSA87-Ed448-SHAKE256`, which needs Ed448). Not in the
        /// `all` list of [`SUPPORTED_SIG_ALGS`](super::SUPPORTED_SIG_ALGS);
        /// part of
        /// [`DEFAULT_VERIFICATION_ALGS`](super::DEFAULT_VERIFICATION_ALGS).
        pub static COMPOSITE_ML_DSA_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] =
            &[$(&$static,)*];
    };
}

composites! {
    MLDSA44_RSA2048_PSS_SHA256 = MLDSA44_RSA2048_PSS_SHA256,
        "id-MLDSA44-RSA2048-PSS-SHA256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
        MlDsa44, Sha256, Traditional::RsaPss { modulus_bits: 2048, hash: Hash::Sha256 };
    MLDSA44_RSA2048_PKCS15_SHA256 = MLDSA44_RSA2048_PKCS15_SHA256,
        "id-MLDSA44-RSA2048-PKCS15-SHA256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
        MlDsa44, Sha256, Traditional::RsaPkcs1 { modulus_bits: 2048, hash: Hash::Sha256 };
    MLDSA44_ED25519_SHA512 = MLDSA44_ED25519_SHA512,
        "id-MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA44-Ed25519-SHA512",
        MlDsa44, Sha512, Traditional::Ed25519;
    MLDSA44_ECDSA_P256_SHA256 = MLDSA44_ECDSA_P256_SHA256,
        "id-MLDSA44-ECDSA-P256-SHA256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        MlDsa44, Sha256, Traditional::Ecdsa { curve: Curve::P256, hash: Hash::Sha256 };
    MLDSA65_RSA3072_PSS_SHA512 = MLDSA65_RSA3072_PSS_SHA512,
        "id-MLDSA65-RSA3072-PSS-SHA512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
        MlDsa65, Sha512, Traditional::RsaPss { modulus_bits: 3072, hash: Hash::Sha256 };
    MLDSA65_RSA3072_PKCS15_SHA512 = MLDSA65_RSA3072_PKCS15_SHA512,
        "id-MLDSA65-RSA3072-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
        MlDsa65, Sha512, Traditional::RsaPkcs1 { modulus_bits: 3072, hash: Hash::Sha256 };
    MLDSA65_RSA4096_PSS_SHA512 = MLDSA65_RSA4096_PSS_SHA512,
        "id-MLDSA65-RSA4096-PSS-SHA512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
        MlDsa65, Sha512, Traditional::RsaPss { modulus_bits: 4096, hash: Hash::Sha384 };
    MLDSA65_RSA4096_PKCS15_SHA512 = MLDSA65_RSA4096_PKCS15_SHA512,
        "id-MLDSA65-RSA4096-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
        MlDsa65, Sha512, Traditional::RsaPkcs1 { modulus_bits: 4096, hash: Hash::Sha384 };
    MLDSA65_ECDSA_P256_SHA512 = MLDSA65_ECDSA_P256_SHA512,
        "id-MLDSA65-ECDSA-P256-SHA512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        MlDsa65, Sha512, Traditional::Ecdsa { curve: Curve::P256, hash: Hash::Sha256 };
    MLDSA65_ECDSA_P384_SHA512 = MLDSA65_ECDSA_P384_SHA512,
        "id-MLDSA65-ECDSA-P384-SHA512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
        MlDsa65, Sha512, Traditional::Ecdsa { curve: Curve::P384, hash: Hash::Sha384 };
    MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512 = MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
        "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
        MlDsa65, Sha512, Traditional::Ecdsa { curve: Curve::BrainpoolP256r1, hash: Hash::Sha256 };
    MLDSA65_ED25519_SHA512 = MLDSA65_ED25519_SHA512,
        "id-MLDSA65-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512",
        MlDsa65, Sha512, Traditional::Ed25519;
    MLDSA87_ECDSA_P384_SHA512 = MLDSA87_ECDSA_P384_SHA512,
        "id-MLDSA87-ECDSA-P384-SHA512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        MlDsa87, Sha512, Traditional::Ecdsa { curve: Curve::P384, hash: Hash::Sha384 };
    MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512 = MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
        "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
        MlDsa87, Sha512, Traditional::Ecdsa { curve: Curve::BrainpoolP384r1, hash: Hash::Sha384 };
    MLDSA87_RSA3072_PSS_SHA512 = MLDSA87_RSA3072_PSS_SHA512,
        "id-MLDSA87-RSA3072-PSS-SHA512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
        MlDsa87, Sha512, Traditional::RsaPss { modulus_bits: 3072, hash: Hash::Sha256 };
    MLDSA87_RSA4096_PSS_SHA512 = MLDSA87_RSA4096_PSS_SHA512,
        "id-MLDSA87-RSA4096-PSS-SHA512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
        MlDsa87, Sha512, Traditional::RsaPss { modulus_bits: 4096, hash: Hash::Sha384 };
    MLDSA87_ECDSA_P521_SHA512 = MLDSA87_ECDSA_P521_SHA512,
        "id-MLDSA87-ECDSA-P521-SHA512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
        MlDsa87, Sha512, Traditional::Ecdsa { curve: Curve::P521, hash: Hash::Sha512 };
}

// Every label fits the message representative's buffer.
const _: () = {
    let mut i = 0;
    while i < TYPED.len() {
        assert!(TYPED[i].label.len() <= MAX_LABEL_LEN);
        i += 1;
    }
};

/// Whether `der`, the contents of a PKCS #8 `privateKeyAlgorithm`, begins
/// with an RFC 10073 identifier (with any parameters), the unsupported
/// `id-MLDSA87-Ed448-SHAKE256` included.
pub(super) fn names_composite(der: &[u8]) -> bool {
    TYPED
        .iter()
        .map(|alg| alg.id)
        .chain([alg_id::MLDSA87_ED448_SHAKE256])
        .any(|id| der.starts_with(id.as_bytes()))
}

#[cfg(test)]
mod tests;
