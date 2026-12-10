//! PKIX `AlgorithmIdentifier` values (RFC 5280 §4.1.1.2).
//!
//! Each constant holds the DER encoding of the *contents* of the
//! `AlgorithmIdentifier` SEQUENCE (the OID followed by any parameters), which
//! is how certificates are compared against verification algorithms.
//!
//! The comparison is byte for byte, except for `id-RSASSA-PSS`: its
//! parameters have several encodings RFC 4055 treats as equal, so
//! [`AlgorithmIdentifier::matches_public_key`] and
//! [`AlgorithmIdentifier::matches_signature`] first map them to a canonical
//! constant ([`canonical_public_key_alg_id`], [`canonical_signature_alg_id`]).
//! Certificate path validation and handshake signature verification
//! (including `browntls-core`'s raw public keys) all match through these two
//! functions.
//!
//! # RFC 9881 and ML-DSA
//!
//! [`ML_DSA_44`], [`ML_DSA_65`] and [`ML_DSA_87`] are the RFC 9881 §2
//! identifiers: the NIST OID with the parameters field *absent*, the only
//! form RFC 9881 allows. Each serves both as the `SubjectPublicKeyInfo`
//! algorithm (§4) and as the signature algorithm of certificates and CRLs,
//! in `signatureAlgorithm` and in the `tbsCertificate` or `tbsCertList`
//! `signature` field (§3). Matching stays byte for byte, with no
//! canonicalisation: an explicit `NULL` or any other parameters match no
//! verification algorithm declaring these constants, so such keys and
//! signatures are unsupported rather than accepted.
//!
//! The key in the `subjectPublicKey` `BIT STRING` is the raw FIPS 204
//! public key (`pkEncode`) of 1312, 1952 or 2592 octets, and the signature
//! is pure ML-DSA (FIPS 204 `ML-DSA.Sign`) with the empty context string
//! over the DER `tbs` element. A [`SignatureVerificationAlgorithm`] for
//! these identifiers must verify exactly that, and treat a key or signature
//! of the wrong length as invalid. The RFC 9881 §5 key usage rules for
//! ML-DSA keys apply as described in [Key usage of signature-only keys].
//!
//! HashML-DSA identifiers (`id-hash-ml-dsa-*-with-sha512`) are deliberately
//! not defined (RFC 9881 §8.3), nor are pre-standard Dilithium ones.
//!
//! # RFC 9909 and SLH-DSA
//!
//! The twelve pure SLH-DSA identifiers [`SLH_DSA_SHA2_128S`] to
//! [`SLH_DSA_SHAKE_256F`] (`id-slh-dsa-*`, 2.16.840.1.101.3.4.3.20 to .31)
//! and the twelve HashSLH-DSA identifiers [`HASH_SLH_DSA_SHA2_128S_SHA256`]
//! to [`HASH_SLH_DSA_SHAKE_256F_SHAKE256`] (`id-hash-slh-dsa-*`, .35 to .46)
//! are those of RFC 9909 §3, with the parameters field absent, the only
//! form RFC 9909 allows. As for ML-DSA, each serves both as the
//! `SubjectPublicKeyInfo` algorithm (§5) and as the signature algorithm
//! (§4), and matching is byte for byte: an explicit `NULL` or any other
//! parameters match no verification algorithm declaring these constants.
//!
//! The key in the `subjectPublicKey` `BIT STRING` is the raw FIPS 205
//! public key `PK.seed || PK.root` of 32, 48 or 64 octets, and the
//! signature `BIT STRING` holds the raw FIPS 205 signature
//! `R || SIG_FORS || SIG_HT`, both without ASN.1 wrapping. The signed
//! message is the DER `tbs` element and the context string is empty
//! (RFC 9909 §1). A [`SignatureVerificationAlgorithm`] for an
//! `id-slh-dsa-*` identifier must verify pure SLH-DSA (FIPS 205
//! `slh_verify`, Algorithm 24); one for an `id-hash-slh-dsa-*` identifier
//! must verify HashSLH-DSA (`hash_slh_verify`, Algorithm 25) with the
//! pre-hash the identifier names: SHA-256, SHA-512, SHAKE128 with a 256-bit
//! output or SHAKE256 with a 512-bit output. Either must treat a key or
//! signature of the wrong length as invalid.
//!
//! An SLH-DSA key labelled with a pure identifier never verifies a
//! HashSLH-DSA signature, nor the reverse (RFC 9909 §8), and a key of one
//! parameter set never verifies a signature of another: the key and
//! signature identifiers are the same and a verification algorithm declares
//! one of them for both, so exact matching rejects every other pairing as
//! unsupported. The RFC 9909 §6 key usage rules apply as described in
//! [Key usage of signature-only keys].
//!
//! # RFC 10073 and composite ML-DSA
//!
//! The eighteen identifiers [`MLDSA44_RSA2048_PSS_SHA256`] to
//! [`MLDSA87_ECDSA_P521_SHA512`] (1.3.6.1.5.5.7.6.37 to .54) are those of
//! RFC 10073 §6, with the parameters field absent (§5.3). Each names one
//! ML-DSA parameter set, one traditional algorithm with its curve or key
//! size and hash, a pre-hash function `PH` and a signature label `Label`,
//! and serves both as the `SubjectPublicKeyInfo` algorithm and as the
//! signature algorithm. Matching is byte for byte, as above, so a composite
//! key verifies only signatures of its own composite algorithm, never those
//! of another composite, of plain ML-DSA or of its traditional component.
//!
//! The `subjectPublicKey` `BIT STRING` holds the raw concatenation of the
//! FIPS 204 ML-DSA public key (1312, 1952 or 2592 octets) and the
//! traditional public key (RFC 10073 §4.1, §5.1): a PKCS #1
//! `RSAPublicKey`, an uncompressed elliptic curve point, or a raw Ed25519 or
//! Ed448 key. The signature `BIT STRING` holds the ML-DSA signature (2420,
//! 3309 or 4627 octets) followed by the traditional signature (§4.3): the
//! RSA signature, a DER `Ecdsa-Sig-Value` or a raw EdDSA signature. A
//! [`SignatureVerificationAlgorithm`] for these identifiers must implement
//! RFC 10073 §3.3 `Verify` over the DER `tbs` element with the empty
//! application context: split the key and the signature at the fixed
//! ML-DSA lengths, compute
//! `M' = Prefix || Label || 0x00 || PH(tbs)` (the `Prefix` being the ASCII
//! string `CompositeAlgorithmSignatures2025`), verify the ML-DSA component
//! over `M'` with pure ML-DSA and the context string `Label`, verify the
//! traditional component over `M'` with its own algorithm, and accept only
//! when both verify. A component key or signature that does not decode, or
//! has the wrong length, makes the signature invalid. So does a traditional
//! component key of the wrong type, size or encoding (RFC 10073 §4, §6): an
//! elliptic curve point that is not uncompressed (exactly 65, 97 or 133
//! octets with the leading `0x04` for a 256-, 384- or 521-bit curve, never
//! a compressed point), an RSA key whose modulus is not of the size the
//! identifier names (2048, 3072 or 4096 bits), or a key of another
//! algorithm. The RFC 10073 §5.2 key usage rules apply as described in
//! [Key usage of signature-only keys].
//!
//! # Key usage of signature-only keys
//!
//! RFC 9881 §5 (ML-DSA), RFC 9909 §6 (SLH-DSA and HashSLH-DSA) and
//! RFC 10073 §5.2 (composite ML-DSA) state the same rule: a `keyUsage`
//! extension in a certificate whose `SubjectPublicKeyInfo` names one of
//! these algorithms must assert at least one of digitalSignature,
//! nonRepudiation, keyCertSign and cRLSign, and none of keyEncipherment,
//! dataEncipherment, keyAgreement, encipherOnly and decipherOnly. The rule
//! is applied whenever the key's algorithm OID is one of the identifiers
//! above, whatever follows it (so also to keys whose parameters make them
//! unsupported), to the end entity and intermediates in path validation
//! ([`Error::KeyUsageNotPermittedForPublicKey`]) and to delegated OCSP
//! responder certificates ([`OcspError::DelegateKeyUsage`]), not to trust
//! anchors.
//!
//! [Key usage of signature-only keys]: crate::alg_id#key-usage-of-signature-only-keys
//! [`SignatureVerificationAlgorithm`]: crate::SignatureVerificationAlgorithm
//! [`Error::KeyUsageNotPermittedForPublicKey`]: crate::Error::KeyUsageNotPermittedForPublicKey
//! [`OcspError::DelegateKeyUsage`]: crate::ocsp::OcspError::DelegateKeyUsage

use core::fmt;

use crate::rsassa_pss;

mod composite;
mod slh_dsa;

pub use composite::*;
pub use slh_dsa::*;

/// The contents of a DER-encoded `AlgorithmIdentifier` (without the outer
/// SEQUENCE tag and length).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlgorithmIdentifier(&'static [u8]);

impl AlgorithmIdentifier {
    /// Wraps the contents of an `AlgorithmIdentifier`.
    #[must_use]
    pub const fn from_slice(bytes: &'static [u8]) -> Self {
        Self(bytes)
    }

    /// Returns the encoded contents.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.0
    }

    /// Whether this identifier, the [`public_key_alg_id`] of a verification
    /// algorithm, matches the contents of a `SubjectPublicKeyInfo`
    /// `algorithm`: they are equal byte for byte, or the input is an
    /// `id-RSASSA-PSS` identifier whose [`canonical_public_key_alg_id`] is
    /// this identifier.
    ///
    /// Only the input is canonicalised: a verification algorithm's
    /// identifier must itself be canonical (such as [`RSASSA_PSS`] or
    /// [`RSASSA_PSS_SHA256_KEY`]) to match equivalent encodings, and a
    /// non-canonical one matches only its own bytes.
    ///
    /// [`public_key_alg_id`]: crate::SignatureVerificationAlgorithm::public_key_alg_id
    #[must_use]
    pub fn matches_public_key(&self, spki_algorithm: &[u8]) -> bool {
        self.0 == spki_algorithm
            || canonical_public_key_alg_id(spki_algorithm).is_some_and(|key| key == *self)
    }

    /// Whether this identifier, the [`signature_alg_id`] of a verification
    /// algorithm, matches the contents of a certificate's or CRL's
    /// `signatureAlgorithm`: they are equal byte for byte, or the input is an
    /// `id-RSASSA-PSS` identifier whose [`canonical_signature_alg_id`] is
    /// this identifier. As for [`Self::matches_public_key`], only the input
    /// is canonicalised.
    ///
    /// [`signature_alg_id`]: crate::SignatureVerificationAlgorithm::signature_alg_id
    #[must_use]
    pub fn matches_signature(&self, signature_algorithm: &[u8]) -> bool {
        self.0 == signature_algorithm
            || canonical_signature_alg_id(signature_algorithm).is_some_and(|sig| sig == *self)
    }

    /// [`Self::matches_public_key`] or [`Self::matches_signature`] with the
    /// input's canonical form computed once by the caller.
    pub(crate) fn matches_given(&self, input: &[u8], canonical: Option<Self>) -> bool {
        self.0 == input || canonical.is_some_and(|c| c == *self)
    }
}

/// The canonical identifier of an `id-RSASSA-PSS` `SubjectPublicKeyInfo`
/// algorithm (the `AlgorithmIdentifier` contents), or `None` for any other
/// algorithm and for parameters outside the supported set.
///
/// * Absent parameters: [`RSASSA_PSS`] (RFC 4055 §3.3, case 2: any hash).
/// * Parameters with hash `H` (SHA-256, SHA-384 or SHA-512), MGF1 over `H`
///   (both hash identifiers with NULL or absent parameters, RFC 4055
///   §2.1), a `saltLength` absent (DEFAULT 20) or at most the digest length
///   (a minimum, RFC 4055 §3.3, case 3, which the digest-length salts of
///   TLS meet) and a `trailerField` absent or 1 (RFC 4055 §3.1):
///   [`RSASSA_PSS_SHA256_KEY`], [`RSASSA_PSS_SHA384_KEY`] or
///   [`RSASSA_PSS_SHA512_KEY`].
///
/// Malformed or non-DER parameters (X.690 §11.5; the explicit trailer field
/// 1, which RFC 4055 §3.1 requires validators to recognise, excepted) and
/// other hashes, mask generation functions, longer minimum salts or trailer
/// fields give `None`. `browntls_crypto::rsa::RsaKeyAlgorithm` accepts the
/// same set when it loads keys.
#[must_use]
pub fn canonical_public_key_alg_id(contents: &[u8]) -> Option<AlgorithmIdentifier> {
    rsassa_pss::public_key(contents).ok()
}

/// The canonical identifier of an `id-RSASSA-PSS` signature algorithm (the
/// `AlgorithmIdentifier` contents), or `None` for any other algorithm and
/// for parameters outside the supported set.
///
/// The parameters must be present (RFC 4055 §3.1) and are read as for
/// [`canonical_public_key_alg_id`], except that `saltLength` must be the
/// digest length: the only salt a TLS signature scheme describes (RFC 9846
/// §4.3.3). The result is [`RSA_PSS_SHA256`], [`RSA_PSS_SHA384`] or
/// [`RSA_PSS_SHA512`].
#[must_use]
pub fn canonical_signature_alg_id(contents: &[u8]) -> Option<AlgorithmIdentifier> {
    rsassa_pss::signature(contents).ok()
}

impl AsRef<[u8]> for AlgorithmIdentifier {
    fn as_ref(&self) -> &[u8] {
        self.0
    }
}

impl core::ops::Deref for AlgorithmIdentifier {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl fmt::Debug for AlgorithmIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AlgorithmIdentifier(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// AlgorithmIdentifier for `id-ecPublicKey` with named curve `secp256r1`.
pub const ECDSA_P256: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07,
]);

/// AlgorithmIdentifier for `id-ecPublicKey` with named curve `secp384r1`.
pub const ECDSA_P384: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
]);

/// AlgorithmIdentifier for `id-ecPublicKey` with named curve `secp521r1`.
pub const ECDSA_P521: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23,
]);

/// AlgorithmIdentifier for `ecdsa-with-SHA256`.
pub const ECDSA_SHA256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);

/// AlgorithmIdentifier for `ecdsa-with-SHA384`.
pub const ECDSA_SHA384: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);

/// AlgorithmIdentifier for `ecdsa-with-SHA512`.
pub const ECDSA_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]);

/// AlgorithmIdentifier for `rsaEncryption` with NULL parameters.
pub const RSA_ENCRYPTION: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
]);

/// AlgorithmIdentifier for `sha256WithRSAEncryption` with NULL parameters.
pub const RSA_PKCS1_SHA256: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
]);

/// AlgorithmIdentifier for `sha384WithRSAEncryption` with NULL parameters.
pub const RSA_PKCS1_SHA384: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
]);

/// AlgorithmIdentifier for `sha512WithRSAEncryption` with NULL parameters.
pub const RSA_PKCS1_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
]);

/// AlgorithmIdentifier for `rsassa-pss` with SHA-256, MGF1(SHA-256) and
/// a 32-byte salt.
pub const RSA_PSS_SHA256: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c,
    0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01,
    0x20,
]);

/// AlgorithmIdentifier for `rsassa-pss` with SHA-384, MGF1(SHA-384) and
/// a 48-byte salt.
pub const RSA_PSS_SHA384: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa1, 0x1c,
    0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01,
    0x30,
]);

/// AlgorithmIdentifier for `rsassa-pss` with SHA-512, MGF1(SHA-512) and
/// a 64-byte salt.
pub const RSA_PSS_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa1, 0x1c,
    0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01,
    0x40,
]);

/// AlgorithmIdentifier for `id-RSASSA-PSS` with absent parameters: the
/// `SubjectPublicKeyInfo` algorithm of an RSA key restricted to RSASSA-PSS
/// with any hash (RFC 4055 §1.2 and §3.1, RFC 5756 §2; TLS
/// `rsa_pss_pss_*`, RFC 9846 §4.3.3).
pub const RSASSA_PSS: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
]);

/// AlgorithmIdentifier of an `id-RSASSA-PSS` public key whose parameters
/// restrict it to SHA-256 and MGF1(SHA-256) (RFC 4055 §3.1): the canonical
/// form ([`canonical_public_key_alg_id`]) of every such key, whatever its
/// minimum salt length (up to 32 bytes) and other equivalent encodings.
///
/// The encoding is that of [`RSA_PSS_SHA256`], with a 32-byte salt: the
/// parameters of the signatures such a key makes in TLS (RFC 9846 §4.3.3),
/// and OpenSSL's encoding for `rsa_pss_keygen_saltlen:32`.
pub const RSASSA_PSS_SHA256_KEY: AlgorithmIdentifier = RSA_PSS_SHA256;

/// AlgorithmIdentifier of an `id-RSASSA-PSS` public key restricted to
/// SHA-384 and MGF1(SHA-384), with a minimum salt of up to 48 bytes, in
/// canonical form; the encoding of [`RSA_PSS_SHA384`].
pub const RSASSA_PSS_SHA384_KEY: AlgorithmIdentifier = RSA_PSS_SHA384;

/// AlgorithmIdentifier of an `id-RSASSA-PSS` public key restricted to
/// SHA-512 and MGF1(SHA-512), with a minimum salt of up to 64 bytes, in
/// canonical form; the encoding of [`RSA_PSS_SHA512`].
pub const RSASSA_PSS_SHA512_KEY: AlgorithmIdentifier = RSA_PSS_SHA512;

/// AlgorithmIdentifier for `id-Ed25519`.
pub const ED25519: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x70]);

/// AlgorithmIdentifier for `id-Ed448`.
pub const ED448: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x71]);

/// AlgorithmIdentifier for `id-ml-dsa-44` (2.16.840.1.101.3.4.3.17) with
/// absent parameters, for ML-DSA-44 keys and signatures alike (see
/// [RFC 9881 and ML-DSA]). The public key is 1312 octets.
///
/// [RFC 9881 and ML-DSA]: crate::alg_id#rfc-9881-and-ml-dsa
pub const ML_DSA_44: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
]);

/// AlgorithmIdentifier for `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18) with
/// absent parameters, for ML-DSA-65 keys and signatures alike (see
/// [RFC 9881 and ML-DSA]). The public key is 1952 octets.
///
/// [RFC 9881 and ML-DSA]: crate::alg_id#rfc-9881-and-ml-dsa
pub const ML_DSA_65: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
]);

/// AlgorithmIdentifier for `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19) with
/// absent parameters, for ML-DSA-87 keys and signatures alike (see
/// [RFC 9881 and ML-DSA]). The public key is 2592 octets (RFC 9881
/// erratum 8699 corrects the size in Appendix A).
///
/// [RFC 9881 and ML-DSA]: crate::alg_id#rfc-9881-and-ml-dsa
pub const ML_DSA_87: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
]);

/// Whether the contents of a `SubjectPublicKeyInfo` `algorithm` name a
/// signature-only key: the OID is that of an ML-DSA (RFC 9881), SLH-DSA or
/// HashSLH-DSA (RFC 9909) or composite ML-DSA (RFC 10073) identifier,
/// whatever follows it. Such a key is subject to the key usage rules of
/// RFC 9881 §5, RFC 9909 §6 and RFC 10073 §5.2 (see
/// [Key usage of signature-only keys]) even when its parameters are not the
/// absent ones those RFCs require (no verification algorithm declaring the
/// constants of this module matches those).
///
/// [Key usage of signature-only keys]: crate::alg_id#key-usage-of-signature-only-keys
pub(crate) fn is_signature_only_public_key(contents: &[u8]) -> bool {
    [ML_DSA_44, ML_DSA_65, ML_DSA_87]
        .iter()
        .chain(&SLH_DSA_IDS)
        .chain(&COMPOSITE_IDS)
        .any(|alg| contents.starts_with(alg.as_bytes()))
}

/// Test support shared by this module's submodules.
#[cfg(test)]
pub(crate) mod testing {
    use alloc::vec::Vec;

    use super::AlgorithmIdentifier;
    use crate::error::Error;
    use crate::path::Budget;
    use crate::signed_data::{SignedData, Spki, verify_signed_data};
    use crate::types::{InvalidSignature, SignatureVerificationAlgorithm};

    /// Accepts every signature; only the identifiers matter here.
    #[derive(Debug)]
    pub(crate) struct AcceptAll {
        pub(crate) public_key: AlgorithmIdentifier,
        pub(crate) signature: AlgorithmIdentifier,
    }

    impl SignatureVerificationAlgorithm for AcceptAll {
        fn verify_signature(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), InvalidSignature> {
            Ok(())
        }
        fn public_key_alg_id(&self) -> AlgorithmIdentifier {
            self.public_key
        }
        fn signature_alg_id(&self) -> AlgorithmIdentifier {
            self.signature
        }
    }

    /// One [`AcceptAll`] per identifier, each using it for both the key and
    /// the signature (as RFC 9881, RFC 9909 and RFC 10073 do).
    pub(crate) fn same_id_algs(ids: &[AlgorithmIdentifier]) -> Vec<AcceptAll> {
        ids.iter()
            .map(|&id| AcceptAll {
                public_key: id,
                signature: id,
            })
            .collect()
    }

    /// Path validation's signature check of an empty message: only the
    /// matching of `key` (the `SubjectPublicKeyInfo` algorithm) and `sig`
    /// (the signature algorithm) against `algs` decides.
    pub(crate) fn check(algs: &[AcceptAll], key: &[u8], sig: &[u8]) -> Result<(), Error> {
        let algs: Vec<&dyn SignatureVerificationAlgorithm> = algs
            .iter()
            .map(|alg| alg as &dyn SignatureVerificationAlgorithm)
            .collect();
        let spki = Spki {
            algorithm: key,
            key: &[],
        };
        let signed = SignedData {
            data: &[],
            algorithm: sig,
            signature: &[],
        };
        verify_signed_data(&algs, &spki, &signed, &mut Budget::default())
    }

    /// The DER `OBJECT IDENTIFIER` (tag, length and contents) of a dotted
    /// OID, encoded independently of the constants (X.690 §8.19).
    pub(crate) fn encode_dotted_oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
        let mut contents = Vec::new();
        let first = arcs[0] * 40 + arcs[1];
        for arc in core::iter::once(first).chain(arcs[2..].iter().copied()) {
            let mut groups = Vec::new();
            let mut rest = arc;
            loop {
                groups.push((rest & 0x7f) as u8);
                rest >>= 7;
                if rest == 0 {
                    break;
                }
            }
            for (i, group) in groups.iter().enumerate().rev() {
                contents.push(if i == 0 { *group } else { group | 0x80 });
            }
        }
        let mut out = alloc::vec![0x06, u8::try_from(contents.len()).unwrap()];
        out.extend_from_slice(&contents);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::path::Budget;
    use crate::signed_data::{SignedData, Spki, verify_signed_data};
    use crate::types::SignatureVerificationAlgorithm;
    use testing::AcceptAll;

    #[test]
    fn rsassa_pss_key_identifiers() {
        // `openssl genpkey -algorithm RSA-PSS` (OpenSSL 3.0.13) public keys,
        // without parameters and with `rsa_pss_keygen_md:sha256`,
        // `rsa_pss_keygen_mgf1_md:sha256` and `rsa_pss_keygen_saltlen:32`.
        assert_eq!(hex::encode(RSASSA_PSS), "06092a864886f70d01010a");
        assert_eq!(
            hex::encode(RSASSA_PSS_SHA256_KEY),
            "06092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a\
             864886f70d010108300d06096086480165030402010500a203020120"
        );
        for (key, sig, oid) in [
            (RSASSA_PSS_SHA256_KEY, RSA_PSS_SHA256, 1u8),
            (RSASSA_PSS_SHA384_KEY, RSA_PSS_SHA384, 2),
            (RSASSA_PSS_SHA512_KEY, RSA_PSS_SHA512, 3),
        ] {
            assert_eq!(key, sig);
            assert!(key.starts_with(&RSASSA_PSS));
            // Both hash identifiers (message and MGF1) name the same hash.
            let hash_oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, oid];
            assert_eq!(key.windows(9).filter(|w| *w == hash_oid).count(), 2);
        }
    }

    #[test]
    fn restricted_pss_keys_only_match_their_own_parameters() {
        // An issuer key restricted to one hash verifies only signatures whose
        // parameters are identical to its own (RFC 9846 §4.3.3).
        static ALGS: [&dyn SignatureVerificationAlgorithm; 4] = [
            &AcceptAll {
                public_key: RSA_ENCRYPTION,
                signature: RSA_PSS_SHA256,
            },
            &AcceptAll {
                public_key: RSASSA_PSS,
                signature: RSA_PSS_SHA256,
            },
            &AcceptAll {
                public_key: RSASSA_PSS_SHA256_KEY,
                signature: RSA_PSS_SHA256,
            },
            &AcceptAll {
                public_key: RSASSA_PSS_SHA384_KEY,
                signature: RSA_PSS_SHA384,
            },
        ];
        let check = |key: AlgorithmIdentifier, sig: AlgorithmIdentifier| {
            let spki = Spki {
                algorithm: key.as_bytes(),
                key: &[],
            };
            let signed = SignedData {
                data: &[],
                algorithm: sig.as_bytes(),
                signature: &[],
            };
            verify_signed_data(&ALGS, &spki, &signed, &mut Budget::default())
        };
        assert_eq!(check(RSASSA_PSS, RSA_PSS_SHA256), Ok(()));
        assert_eq!(check(RSASSA_PSS_SHA256_KEY, RSA_PSS_SHA256), Ok(()));
        assert_eq!(check(RSA_ENCRYPTION, RSA_PSS_SHA256), Ok(()));
        assert_eq!(check(RSASSA_PSS_SHA384_KEY, RSA_PSS_SHA384), Ok(()));
        assert_eq!(
            check(RSASSA_PSS_SHA384_KEY, RSA_PSS_SHA256),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
        );
        assert_eq!(
            check(RSASSA_PSS_SHA256_KEY, RSA_PSS_SHA384),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
        );
        // An RSASSA-PSS key never verifies PKCS #1 v1.5 signatures.
        assert_eq!(
            check(RSASSA_PSS, RSA_PKCS1_SHA256),
            Err(Error::UnsupportedSignatureAlgorithm)
        );
    }

    #[test]
    fn only_the_input_is_canonicalised() {
        use crate::rsassa_pss::testing::{S256, restricted};
        // A non-canonical algorithm identifier (minimum salt 0) matches only
        // its own bytes, not a key whose minimum is the digest length.
        let salt0 = restricted(S256, false, false, Some(0), false);
        let alg = AlgorithmIdentifier::from_slice(alloc::boxed::Box::leak(
            salt0.clone().into_boxed_slice(),
        ));
        assert!(alg.matches_public_key(&salt0));
        assert!(!alg.matches_public_key(RSASSA_PSS_SHA256_KEY.as_bytes()));
        // The canonical constant matches every equivalent encoding.
        assert!(RSASSA_PSS_SHA256_KEY.matches_public_key(&salt0));
        assert!(RSASSA_PSS_SHA256_KEY.matches_public_key(RSASSA_PSS_SHA256_KEY.as_bytes()));
    }

    #[test]
    fn equivalent_pss_encodings_match_the_canonical_algorithms() {
        use crate::rsassa_pss::testing::{
            S256, S384, hash_field, mgf_field, pss, restricted, salt, trailer,
        };
        use crate::signed_data::verify_signature;
        static ALGS: [&dyn SignatureVerificationAlgorithm; 3] = [
            &AcceptAll {
                public_key: RSASSA_PSS,
                signature: RSA_PSS_SHA384,
            },
            &AcceptAll {
                public_key: RSASSA_PSS_SHA256_KEY,
                signature: RSA_PSS_SHA256,
            },
            &AcceptAll {
                public_key: RSASSA_PSS_SHA384_KEY,
                signature: RSA_PSS_SHA384,
            },
        ];
        let check = |key: &[u8], sig: &[u8]| {
            let spki = Spki {
                algorithm: key,
                key: &[],
            };
            let signed = SignedData {
                data: &[],
                algorithm: sig,
                signature: &[],
            };
            verify_signed_data(&ALGS, &spki, &signed, &mut Budget::default())
        };
        // Keys restricted to SHA-256: absent hash parameters, the DEFAULT
        // (20) and 0 as minimum salt lengths, an explicit trailer field 1.
        let keys256 = [
            restricted(S256, false, false, Some(32), false),
            restricted(S256, true, false, None, false),
            restricted(S256, false, true, Some(0), true),
            restricted(S256, true, true, Some(31), true),
        ];
        // SHA-256 signature identifiers (salt 32) written differently.
        let sigs256 = [
            RSA_PSS_SHA256.as_bytes().to_vec(),
            restricted(S256, false, false, Some(32), false),
            restricted(S256, true, true, Some(32), true),
        ];
        let sig384 = restricted(S384, false, true, Some(48), true);
        for key in &keys256 {
            assert_eq!(
                canonical_public_key_alg_id(key),
                Some(RSASSA_PSS_SHA256_KEY)
            );
            assert!(RSASSA_PSS_SHA256_KEY.matches_public_key(key));
            assert!(!RSASSA_PSS_SHA384_KEY.matches_public_key(key));
            assert!(!RSASSA_PSS.matches_public_key(key));
            for sig in &sigs256 {
                assert_eq!(check(key, sig), Ok(()), "{}", hex::encode(key));
            }
            // Still only its own hash.
            assert_eq!(
                check(key, &sig384),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
            );
            for alg in ALGS {
                let spki = Spki {
                    algorithm: key,
                    key: &[],
                };
                let matched = alg.public_key_alg_id() == RSASSA_PSS_SHA256_KEY;
                assert_eq!(
                    verify_signature(alg, &spki, &[], &[]).is_ok(),
                    matched,
                    "{alg:?}"
                );
            }
        }
        for sig in &sigs256 {
            assert_eq!(canonical_signature_alg_id(sig), Some(RSA_PSS_SHA256));
            assert!(RSA_PSS_SHA256.matches_signature(sig));
            assert!(!RSA_PSS_SHA384.matches_signature(sig));
        }
        // The unrestricted key and the SHA-384 signature in another form.
        assert_eq!(check(RSASSA_PSS.as_bytes(), &sig384), Ok(()));
        assert_eq!(
            check(&restricted(S384, true, true, Some(0), false), &sig384),
            Ok(())
        );
        // Signature salts other than the digest length match nothing, even
        // where the key's minimum allows them (no TLS scheme has them).
        for sig in [
            restricted(S256, true, true, None, false),
            restricted(S256, true, true, Some(0), false),
            restricted(S256, true, true, Some(31), false),
            restricted(S256, true, true, Some(64), false),
        ] {
            assert_eq!(canonical_signature_alg_id(&sig), None);
            assert_eq!(
                check(&keys256[1], &sig),
                Err(Error::UnsupportedSignatureAlgorithm)
            );
        }
        // Keys outside the supported set match nothing.
        for key in [
            pss(&[hash_field(S256, true), salt(&[32])]),
            restricted(S256, true, true, Some(33), false),
            pss(&[hash_field(S256, true), mgf_field(S256, true), salt(&[20])]),
            pss(&[hash_field(S256, true), mgf_field(S256, true), trailer(&[2])]),
            [RSASSA_PSS.as_bytes(), &[0x05, 0x00]].concat(),
        ] {
            assert_eq!(canonical_public_key_alg_id(&key), None);
            assert!(!RSASSA_PSS_SHA256_KEY.matches_public_key(&key));
            assert_eq!(
                check(&key, RSA_PSS_SHA256.as_bytes()),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey),
                "{}",
                hex::encode(&key)
            );
        }
        // Other algorithms keep byte-for-byte matching.
        assert!(RSA_ENCRYPTION.matches_public_key(RSA_ENCRYPTION.as_bytes()));
        assert!(!RSA_ENCRYPTION.matches_public_key(RSASSA_PSS.as_bytes()));
        assert!(!RSASSA_PSS.matches_public_key(RSA_ENCRYPTION.as_bytes()));
        assert!(!ECDSA_P256.matches_public_key(&ECDSA_P256.as_bytes()[..18]));
        assert_eq!(canonical_public_key_alg_id(ED25519.as_bytes()), None);
        assert_eq!(
            canonical_signature_alg_id(RSA_PKCS1_SHA256.as_bytes()),
            None
        );
    }

    #[test]
    fn ml_dsa_identifiers_match_only_with_absent_parameters() {
        let sets = [(ML_DSA_44, 0x11u8), (ML_DSA_65, 0x12), (ML_DSA_87, 0x13)];
        static ALGS: [&dyn SignatureVerificationAlgorithm; 3] = [
            &AcceptAll {
                public_key: ML_DSA_44,
                signature: ML_DSA_44,
            },
            &AcceptAll {
                public_key: ML_DSA_65,
                signature: ML_DSA_65,
            },
            &AcceptAll {
                public_key: ML_DSA_87,
                signature: ML_DSA_87,
            },
        ];
        let check = |key: &[u8], sig: &[u8]| {
            let spki = Spki {
                algorithm: key,
                key: &[],
            };
            let signed = SignedData {
                data: &[],
                algorithm: sig,
                signature: &[],
            };
            verify_signed_data(&ALGS, &spki, &signed, &mut Budget::default())
        };
        for (alg, last) in sets {
            // 2.16.840.1.101.3.4.3.{17,18,19}, parameters absent.
            let mut expected = alloc::vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
            expected.extend_from_slice(&[0x03, last]);
            assert_eq!(alg.as_bytes(), expected);
            assert!(is_signature_only_public_key(alg.as_bytes()));
            assert_eq!(check(&alg, &alg), Ok(()));
            // No canonical form: an explicit NULL (or anything else) after
            // the OID matches nothing, in either position.
            let null = [alg.as_bytes(), &[0x05, 0x00]].concat();
            assert_eq!(canonical_public_key_alg_id(&null), None);
            assert_eq!(canonical_signature_alg_id(&null), None);
            assert!(!alg.matches_public_key(&null));
            assert!(!alg.matches_signature(&null));
            assert!(is_signature_only_public_key(&null));
            assert_eq!(
                check(&alg, &null),
                Err(Error::UnsupportedSignatureAlgorithm)
            );
            assert_eq!(
                check(&null, &alg),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
            );
            assert_eq!(
                check(&null, &null),
                Err(Error::UnsupportedSignatureAlgorithm)
            );
            // Truncated or extended OIDs are other algorithms.
            assert!(!is_signature_only_public_key(&alg[..10]));
            assert!(!alg.matches_public_key(&alg[..10]));
            let mut extended = alg.as_bytes().to_vec();
            extended[1] = 0x0a;
            extended.push(0x01);
            assert!(!is_signature_only_public_key(&extended));
            assert!(!alg.matches_public_key(&extended));
        }
        // Parameter sets never match each other.
        assert_eq!(
            check(&ML_DSA_44, &ML_DSA_65),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
        );
        // HashML-DSA-44 with SHA-512 (2.16.840.1.101.3.4.3.32) is neither
        // an ML-DSA key nor a supported signature.
        let hash_ml_dsa = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x20,
        ];
        assert!(!is_signature_only_public_key(&hash_ml_dsa));
        assert_eq!(
            check(&ML_DSA_44, &hash_ml_dsa),
            Err(Error::UnsupportedSignatureAlgorithm)
        );
        assert!(!is_signature_only_public_key(ED25519.as_bytes()));
    }
}
