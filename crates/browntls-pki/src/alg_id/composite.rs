//! The composite ML-DSA identifiers of RFC 10073 §6, re-exported from
//! [`alg_id`](crate::alg_id) (see [composite ML-DSA]).
//!
//! [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa

use super::AlgorithmIdentifier;

/// AlgorithmIdentifier for `id-MLDSA44-RSA2048-PSS-SHA256` (1.3.6.1.5.5.7.6.37)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-44 with RSASSA-PSS with a 2048-bit key (SHA-256,
/// MGF1 with SHA-256, a 32-octet salt), a SHA-256 pre-hash and the label
/// `COMPSIG-MLDSA44-RSA2048-PSS-SHA256`.
///
/// The public key is the 1312-octet ML-DSA-44 key followed by a PKCS #1
/// `RSAPublicKey` (at most 1582 octets in all, with e = 65537), the signature
/// the 2420-octet ML-DSA-44 signature followed by the RSA signature (2676
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA44_RSA2048_PSS_SHA256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x25]);

/// AlgorithmIdentifier for `id-MLDSA44-RSA2048-PKCS15-SHA256`
/// (1.3.6.1.5.5.7.6.38) with absent parameters, for composite keys and
/// signatures alike (see [composite ML-DSA]): ML-DSA-44 with RSASSA-PKCS1-v1_5
/// with SHA-256 and a 2048-bit key, a SHA-256 pre-hash and the label
/// `COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256`.
///
/// The public key is the 1312-octet ML-DSA-44 key followed by a PKCS #1
/// `RSAPublicKey` (at most 1582 octets in all, with e = 65537), the signature
/// the 2420-octet ML-DSA-44 signature followed by the RSA signature (2676
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA44_RSA2048_PKCS15_SHA256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x26]);

/// AlgorithmIdentifier for `id-MLDSA44-Ed25519-SHA512` (1.3.6.1.5.5.7.6.39)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-44 with Ed25519, a SHA-512 pre-hash and the
/// label `COMPSIG-MLDSA44-Ed25519-SHA512`.
///
/// The public key is the 1312-octet ML-DSA-44 key followed by the 32-octet
/// Ed25519 key (1344 octets in all), the signature the 2420-octet ML-DSA-44
/// signature followed by the 64-octet Ed25519 signature (2484 octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA44_ED25519_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27]);

/// AlgorithmIdentifier for `id-MLDSA44-ECDSA-P256-SHA256` (1.3.6.1.5.5.7.6.40)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-44 with ECDSA on P-256 with SHA-256, a SHA-256
/// pre-hash and the label `COMPSIG-MLDSA44-ECDSA-P256-SHA256`.
///
/// The public key is the 1312-octet ML-DSA-44 key followed by an uncompressed
/// P-256 point (1377 octets in all), the signature the 2420-octet ML-DSA-44
/// signature followed by a DER `Ecdsa-Sig-Value` (at most 2492 octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA44_ECDSA_P256_SHA256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x28]);

/// AlgorithmIdentifier for `id-MLDSA65-RSA3072-PSS-SHA512` (1.3.6.1.5.5.7.6.41)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-65 with RSASSA-PSS with a 3072-bit key (SHA-256,
/// MGF1 with SHA-256, a 32-octet salt), a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA65-RSA3072-PSS-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by a PKCS #1
/// `RSAPublicKey` (at most 2350 octets in all, with e = 65537), the signature
/// the 3309-octet ML-DSA-65 signature followed by the RSA signature (3693
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_RSA3072_PSS_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x29]);

/// AlgorithmIdentifier for `id-MLDSA65-RSA3072-PKCS15-SHA512`
/// (1.3.6.1.5.5.7.6.42) with absent parameters, for composite keys and
/// signatures alike (see [composite ML-DSA]): ML-DSA-65 with RSASSA-PKCS1-v1_5
/// with SHA-256 and a 3072-bit key, a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by a PKCS #1
/// `RSAPublicKey` (at most 2350 octets in all, with e = 65537), the signature
/// the 3309-octet ML-DSA-65 signature followed by the RSA signature (3693
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_RSA3072_PKCS15_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2a]);

/// AlgorithmIdentifier for `id-MLDSA65-RSA4096-PSS-SHA512` (1.3.6.1.5.5.7.6.43)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-65 with RSASSA-PSS with a 4096-bit key (SHA-384,
/// MGF1 with SHA-384, a 48-octet salt), a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA65-RSA4096-PSS-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by a PKCS #1
/// `RSAPublicKey` (at most 2478 octets in all, with e = 65537), the signature
/// the 3309-octet ML-DSA-65 signature followed by the RSA signature (3821
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_RSA4096_PSS_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2b]);

/// AlgorithmIdentifier for `id-MLDSA65-RSA4096-PKCS15-SHA512`
/// (1.3.6.1.5.5.7.6.44) with absent parameters, for composite keys and
/// signatures alike (see [composite ML-DSA]): ML-DSA-65 with RSASSA-PKCS1-v1_5
/// with SHA-384 and a 4096-bit key, a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by a PKCS #1
/// `RSAPublicKey` (at most 2478 octets in all, with e = 65537), the signature
/// the 3309-octet ML-DSA-65 signature followed by the RSA signature (3821
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_RSA4096_PKCS15_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2c]);

/// AlgorithmIdentifier for `id-MLDSA65-ECDSA-P256-SHA512` (1.3.6.1.5.5.7.6.45)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-65 with ECDSA on P-256 with SHA-256, a SHA-512
/// pre-hash and the label `COMPSIG-MLDSA65-ECDSA-P256-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by an uncompressed
/// P-256 point (2017 octets in all), the signature the 3309-octet ML-DSA-65
/// signature followed by a DER `Ecdsa-Sig-Value` (at most 3381 octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_ECDSA_P256_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2d]);

/// AlgorithmIdentifier for `id-MLDSA65-ECDSA-P384-SHA512` (1.3.6.1.5.5.7.6.46)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-65 with ECDSA on P-384 with SHA-384, a SHA-512
/// pre-hash and the label `COMPSIG-MLDSA65-ECDSA-P384-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by an uncompressed
/// P-384 point (2049 octets in all), the signature the 3309-octet ML-DSA-65
/// signature followed by a DER `Ecdsa-Sig-Value` (at most 3413 octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_ECDSA_P384_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2e]);

/// AlgorithmIdentifier for `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512`
/// (1.3.6.1.5.5.7.6.47) with absent parameters, for composite keys and
/// signatures alike (see [composite ML-DSA]): ML-DSA-65 with ECDSA on
/// brainpoolP256r1 with SHA-256, a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA65-ECDSA-BP256-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by an uncompressed
/// brainpoolP256r1 point (2017 octets in all), the signature the 3309-octet
/// ML-DSA-65 signature followed by a DER `Ecdsa-Sig-Value` (at most 3381
/// octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x2f]);

/// AlgorithmIdentifier for `id-MLDSA65-Ed25519-SHA512` (1.3.6.1.5.5.7.6.48)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-65 with Ed25519, a SHA-512 pre-hash and the
/// label `COMPSIG-MLDSA65-Ed25519-SHA512`.
///
/// The public key is the 1952-octet ML-DSA-65 key followed by the 32-octet
/// Ed25519 key (1984 octets in all), the signature the 3309-octet ML-DSA-65
/// signature followed by the 64-octet Ed25519 signature (3373 octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA65_ED25519_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30]);

/// AlgorithmIdentifier for `id-MLDSA87-ECDSA-P384-SHA512` (1.3.6.1.5.5.7.6.49)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-87 with ECDSA on P-384 with SHA-384, a SHA-512
/// pre-hash and the label `COMPSIG-MLDSA87-ECDSA-P384-SHA512`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by an uncompressed
/// P-384 point (2689 octets in all), the signature the 4627-octet ML-DSA-87
/// signature followed by a DER `Ecdsa-Sig-Value` (at most 4731 octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_ECDSA_P384_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31]);

/// AlgorithmIdentifier for `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512`
/// (1.3.6.1.5.5.7.6.50) with absent parameters, for composite keys and
/// signatures alike (see [composite ML-DSA]): ML-DSA-87 with ECDSA on
/// brainpoolP384r1 with SHA-384, a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA87-ECDSA-BP384-SHA512`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by an uncompressed
/// brainpoolP384r1 point (2689 octets in all), the signature the 4627-octet
/// ML-DSA-87 signature followed by a DER `Ecdsa-Sig-Value` (at most 4731
/// octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x32]);

/// AlgorithmIdentifier for `id-MLDSA87-Ed448-SHAKE256` (1.3.6.1.5.5.7.6.51)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-87 with Ed448, a SHAKE256 (64-octet output)
/// pre-hash and the label `COMPSIG-MLDSA87-Ed448-SHAKE256`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by the 57-octet
/// Ed448 key (2649 octets in all), the signature the 4627-octet ML-DSA-87
/// signature followed by the 114-octet Ed448 signature (4741 octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_ED448_SHAKE256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x33]);

/// AlgorithmIdentifier for `id-MLDSA87-RSA3072-PSS-SHA512` (1.3.6.1.5.5.7.6.52)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-87 with RSASSA-PSS with a 3072-bit key (SHA-256,
/// MGF1 with SHA-256, a 32-octet salt), a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA87-RSA3072-PSS-SHA512`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by a PKCS #1
/// `RSAPublicKey` (at most 2990 octets in all, with e = 65537), the signature
/// the 4627-octet ML-DSA-87 signature followed by the RSA signature (5011
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_RSA3072_PSS_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x34]);

/// AlgorithmIdentifier for `id-MLDSA87-RSA4096-PSS-SHA512` (1.3.6.1.5.5.7.6.53)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-87 with RSASSA-PSS with a 4096-bit key (SHA-384,
/// MGF1 with SHA-384, a 48-octet salt), a SHA-512 pre-hash and the label
/// `COMPSIG-MLDSA87-RSA4096-PSS-SHA512`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by a PKCS #1
/// `RSAPublicKey` (at most 3118 octets in all, with e = 65537), the signature
/// the 4627-octet ML-DSA-87 signature followed by the RSA signature (5139
/// octets in all).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_RSA4096_PSS_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x35]);

/// AlgorithmIdentifier for `id-MLDSA87-ECDSA-P521-SHA512` (1.3.6.1.5.5.7.6.54)
/// with absent parameters, for composite keys and signatures alike (see
/// [composite ML-DSA]): ML-DSA-87 with ECDSA on P-521 with SHA-512, a SHA-512
/// pre-hash and the label `COMPSIG-MLDSA87-ECDSA-P521-SHA512`.
///
/// The public key is the 2592-octet ML-DSA-87 key followed by an uncompressed
/// P-521 point (2725 octets in all), the signature the 4627-octet ML-DSA-87
/// signature followed by a DER `Ecdsa-Sig-Value` (at most 4766 octets).
///
/// [composite ML-DSA]: crate::alg_id#rfc-10073-and-composite-ml-dsa
pub const MLDSA87_ECDSA_P521_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x36]);

/// Every RFC 10073 identifier, in OID order.
pub(super) const COMPOSITE_IDS: [AlgorithmIdentifier; 18] = [
    MLDSA44_RSA2048_PSS_SHA256,
    MLDSA44_RSA2048_PKCS15_SHA256,
    MLDSA44_ED25519_SHA512,
    MLDSA44_ECDSA_P256_SHA256,
    MLDSA65_RSA3072_PSS_SHA512,
    MLDSA65_RSA3072_PKCS15_SHA512,
    MLDSA65_RSA4096_PSS_SHA512,
    MLDSA65_RSA4096_PKCS15_SHA512,
    MLDSA65_ECDSA_P256_SHA512,
    MLDSA65_ECDSA_P384_SHA512,
    MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
    MLDSA65_ED25519_SHA512,
    MLDSA87_ECDSA_P384_SHA512,
    MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
    MLDSA87_ED448_SHAKE256,
    MLDSA87_RSA3072_PSS_SHA512,
    MLDSA87_RSA4096_PSS_SHA512,
    MLDSA87_ECDSA_P521_SHA512,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg_id::testing::{check, encode_dotted_oid, same_id_algs};
    use crate::alg_id::{
        ML_DSA_44, ML_DSA_65, ML_DSA_87, canonical_public_key_alg_id, canonical_signature_alg_id,
        is_signature_only_public_key,
    };
    use crate::error::Error;

    /// The names and OIDs of the RFC 10073 §7 ASN.1 module.
    const TABLE: [(AlgorithmIdentifier, &str, &str); 18] = [
        (
            MLDSA44_RSA2048_PSS_SHA256,
            "id-MLDSA44-RSA2048-PSS-SHA256",
            "1.3.6.1.5.5.7.6.37",
        ),
        (
            MLDSA44_RSA2048_PKCS15_SHA256,
            "id-MLDSA44-RSA2048-PKCS15-SHA256",
            "1.3.6.1.5.5.7.6.38",
        ),
        (
            MLDSA44_ED25519_SHA512,
            "id-MLDSA44-Ed25519-SHA512",
            "1.3.6.1.5.5.7.6.39",
        ),
        (
            MLDSA44_ECDSA_P256_SHA256,
            "id-MLDSA44-ECDSA-P256-SHA256",
            "1.3.6.1.5.5.7.6.40",
        ),
        (
            MLDSA65_RSA3072_PSS_SHA512,
            "id-MLDSA65-RSA3072-PSS-SHA512",
            "1.3.6.1.5.5.7.6.41",
        ),
        (
            MLDSA65_RSA3072_PKCS15_SHA512,
            "id-MLDSA65-RSA3072-PKCS15-SHA512",
            "1.3.6.1.5.5.7.6.42",
        ),
        (
            MLDSA65_RSA4096_PSS_SHA512,
            "id-MLDSA65-RSA4096-PSS-SHA512",
            "1.3.6.1.5.5.7.6.43",
        ),
        (
            MLDSA65_RSA4096_PKCS15_SHA512,
            "id-MLDSA65-RSA4096-PKCS15-SHA512",
            "1.3.6.1.5.5.7.6.44",
        ),
        (
            MLDSA65_ECDSA_P256_SHA512,
            "id-MLDSA65-ECDSA-P256-SHA512",
            "1.3.6.1.5.5.7.6.45",
        ),
        (
            MLDSA65_ECDSA_P384_SHA512,
            "id-MLDSA65-ECDSA-P384-SHA512",
            "1.3.6.1.5.5.7.6.46",
        ),
        (
            MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
            "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            "1.3.6.1.5.5.7.6.47",
        ),
        (
            MLDSA65_ED25519_SHA512,
            "id-MLDSA65-Ed25519-SHA512",
            "1.3.6.1.5.5.7.6.48",
        ),
        (
            MLDSA87_ECDSA_P384_SHA512,
            "id-MLDSA87-ECDSA-P384-SHA512",
            "1.3.6.1.5.5.7.6.49",
        ),
        (
            MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
            "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            "1.3.6.1.5.5.7.6.50",
        ),
        (
            MLDSA87_ED448_SHAKE256,
            "id-MLDSA87-Ed448-SHAKE256",
            "1.3.6.1.5.5.7.6.51",
        ),
        (
            MLDSA87_RSA3072_PSS_SHA512,
            "id-MLDSA87-RSA3072-PSS-SHA512",
            "1.3.6.1.5.5.7.6.52",
        ),
        (
            MLDSA87_RSA4096_PSS_SHA512,
            "id-MLDSA87-RSA4096-PSS-SHA512",
            "1.3.6.1.5.5.7.6.53",
        ),
        (
            MLDSA87_ECDSA_P521_SHA512,
            "id-MLDSA87-ECDSA-P521-SHA512",
            "1.3.6.1.5.5.7.6.54",
        ),
    ];

    #[test]
    fn encodings_match_the_asn1_module() {
        for (index, (alg, name, dotted)) in TABLE.iter().enumerate() {
            // The OID alone: parameters absent (RFC 10073 §5.3).
            assert_eq!(alg.as_bytes(), encode_dotted_oid(dotted), "{name}");
            assert_eq!(COMPOSITE_IDS[index], *alg, "{name}");
        }
        for (index, alg) in COMPOSITE_IDS.iter().enumerate() {
            assert!(!COMPOSITE_IDS[index + 1..].contains(alg));
        }
    }

    #[test]
    fn identifiers_match_only_themselves_with_absent_parameters() {
        let algs = same_id_algs(&COMPOSITE_IDS);
        for alg in &COMPOSITE_IDS {
            assert!(is_signature_only_public_key(alg));
            assert_eq!(check(&algs, alg, alg), Ok(()));
            // No canonical form: an explicit NULL (or anything else) after
            // the OID matches nothing, in either position, but the key is
            // still a signature-only key.
            let null = [alg.as_bytes(), &[0x05, 0x00]].concat();
            assert_eq!(canonical_public_key_alg_id(&null), None);
            assert_eq!(canonical_signature_alg_id(&null), None);
            assert!(!alg.matches_public_key(&null));
            assert!(!alg.matches_signature(&null));
            assert!(is_signature_only_public_key(&null));
            assert_eq!(
                check(&algs, alg, &null),
                Err(Error::UnsupportedSignatureAlgorithm)
            );
            assert_eq!(
                check(&algs, &null, alg),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
            );
            // Truncated or extended OIDs are other algorithms.
            let truncated = &alg[..alg.len() - 1];
            assert!(!is_signature_only_public_key(truncated));
            let mut extended = alg.as_bytes().to_vec();
            extended[1] += 1;
            extended.push(0x01);
            assert!(!is_signature_only_public_key(&extended));
            assert!(!alg.matches_public_key(&extended));
            // Every other identifier of the family is another algorithm.
            for other in COMPOSITE_IDS.iter().filter(|other| *other != alg) {
                assert_eq!(
                    check(&algs, alg, other),
                    Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
                );
            }
        }
        // The neighbouring PKIX `alg` arcs (.36, .55) are not composite.
        let pkix = |last: u8| [&MLDSA44_RSA2048_PSS_SHA256.as_bytes()[..9], &[last]].concat();
        for last in [0x24, 0x37] {
            assert!(!is_signature_only_public_key(&pkix(last)), "{last}");
        }
        // A composite key never verifies a plain ML-DSA signature, nor the
        // reverse.
        let mut with_ml_dsa = same_id_algs(&[ML_DSA_44, ML_DSA_65, ML_DSA_87]);
        with_ml_dsa.extend(same_id_algs(&COMPOSITE_IDS));
        assert_eq!(
            check(&with_ml_dsa, &MLDSA44_ECDSA_P256_SHA256, &ML_DSA_44),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
        );
        assert_eq!(
            check(&with_ml_dsa, &ML_DSA_44, &MLDSA44_ECDSA_P256_SHA256),
            Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
        );
    }
}
