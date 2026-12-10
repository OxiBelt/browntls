//! The SLH-DSA and HashSLH-DSA identifiers of RFC 9909 §3, re-exported
//! from [`alg_id`](crate::alg_id) (see [RFC 9909 and SLH-DSA]).
//!
//! [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa

use super::AlgorithmIdentifier;

/// AlgorithmIdentifier for `id-slh-dsa-sha2-128s` (2.16.840.1.101.3.4.3.20)
/// with absent parameters, for pure SLH-DSA-SHA2-128s keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 32 octets
/// (`PK.seed || PK.root`) and the signature 7856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_128S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14,
]);

/// AlgorithmIdentifier for `id-slh-dsa-sha2-128f` (2.16.840.1.101.3.4.3.21)
/// with absent parameters, for pure SLH-DSA-SHA2-128f keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 32 octets
/// (`PK.seed || PK.root`) and the signature 17088.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_128F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15,
]);

/// AlgorithmIdentifier for `id-slh-dsa-sha2-192s` (2.16.840.1.101.3.4.3.22)
/// with absent parameters, for pure SLH-DSA-SHA2-192s keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 48 octets
/// (`PK.seed || PK.root`) and the signature 16224.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_192S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16,
]);

/// AlgorithmIdentifier for `id-slh-dsa-sha2-192f` (2.16.840.1.101.3.4.3.23)
/// with absent parameters, for pure SLH-DSA-SHA2-192f keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 48 octets
/// (`PK.seed || PK.root`) and the signature 35664.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_192F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17,
]);

/// AlgorithmIdentifier for `id-slh-dsa-sha2-256s` (2.16.840.1.101.3.4.3.24)
/// with absent parameters, for pure SLH-DSA-SHA2-256s keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 64 octets
/// (`PK.seed || PK.root`) and the signature 29792.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_256S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18,
]);

/// AlgorithmIdentifier for `id-slh-dsa-sha2-256f` (2.16.840.1.101.3.4.3.25)
/// with absent parameters, for pure SLH-DSA-SHA2-256f keys and signatures alike
/// (see [RFC 9909 and SLH-DSA]). The public key is 64 octets
/// (`PK.seed || PK.root`) and the signature 49856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHA2_256F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-128s` (2.16.840.1.101.3.4.3.26)
/// with absent parameters, for pure SLH-DSA-SHAKE-128s keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 32 octets
/// (`PK.seed || PK.root`) and the signature 7856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_128S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-128f` (2.16.840.1.101.3.4.3.27)
/// with absent parameters, for pure SLH-DSA-SHAKE-128f keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 32 octets
/// (`PK.seed || PK.root`) and the signature 17088.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_128F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-192s` (2.16.840.1.101.3.4.3.28)
/// with absent parameters, for pure SLH-DSA-SHAKE-192s keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 48 octets
/// (`PK.seed || PK.root`) and the signature 16224.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_192S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1c,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-192f` (2.16.840.1.101.3.4.3.29)
/// with absent parameters, for pure SLH-DSA-SHAKE-192f keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 48 octets
/// (`PK.seed || PK.root`) and the signature 35664.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_192F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-256s` (2.16.840.1.101.3.4.3.30)
/// with absent parameters, for pure SLH-DSA-SHAKE-256s keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 64 octets
/// (`PK.seed || PK.root`) and the signature 29792.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_256S: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e,
]);

/// AlgorithmIdentifier for `id-slh-dsa-shake-256f` (2.16.840.1.101.3.4.3.31)
/// with absent parameters, for pure SLH-DSA-SHAKE-256f keys and signatures
/// alike (see [RFC 9909 and SLH-DSA]). The public key is 64 octets
/// (`PK.seed || PK.root`) and the signature 49856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const SLH_DSA_SHAKE_256F: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-128s-with-sha256`
/// (2.16.840.1.101.3.4.3.35) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-128s over a SHA-256 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 32 octets and the signature 7856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_128S_SHA256: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x23,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-128f-with-sha256`
/// (2.16.840.1.101.3.4.3.36) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-128f over a SHA-256 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 32 octets and the signature
/// 17088.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_128F_SHA256: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x24,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-192s-with-sha512`
/// (2.16.840.1.101.3.4.3.37) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-192s over a SHA-512 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 48 octets and the signature
/// 16224.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_192S_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x25,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-192f-with-sha512`
/// (2.16.840.1.101.3.4.3.38) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-192f over a SHA-512 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 48 octets and the signature
/// 35664.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_192F_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x26,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-256s-with-sha512`
/// (2.16.840.1.101.3.4.3.39) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-256s over a SHA-512 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 64 octets and the signature
/// 29792.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_256S_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x27,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-sha2-256f-with-sha512`
/// (2.16.840.1.101.3.4.3.40) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHA2-256f over a SHA-512 pre-hash (see
/// [RFC 9909 and SLH-DSA]). The public key is 64 octets and the signature
/// 49856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHA2_256F_SHA512: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x28,
]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-128s-with-shake128`
/// (2.16.840.1.101.3.4.3.41) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-128s over a SHAKE128 (256-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 32 octets and the
/// signature 7856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_128S_SHAKE128: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x29,
    ]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-128f-with-shake128`
/// (2.16.840.1.101.3.4.3.42) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-128f over a SHAKE128 (256-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 32 octets and the
/// signature 17088.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_128F_SHAKE128: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2a,
    ]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-192s-with-shake256`
/// (2.16.840.1.101.3.4.3.43) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-192s over a SHAKE256 (512-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 48 octets and the
/// signature 16224.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_192S_SHAKE256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2b,
    ]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-192f-with-shake256`
/// (2.16.840.1.101.3.4.3.44) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-192f over a SHAKE256 (512-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 48 octets and the
/// signature 35664.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_192F_SHAKE256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2c,
    ]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-256s-with-shake256`
/// (2.16.840.1.101.3.4.3.45) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-256s over a SHAKE256 (512-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 64 octets and the
/// signature 29792.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_256S_SHAKE256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2d,
    ]);

/// AlgorithmIdentifier for `id-hash-slh-dsa-shake-256f-with-shake256`
/// (2.16.840.1.101.3.4.3.46) with absent parameters, for HashSLH-DSA keys and
/// signatures alike: SLH-DSA-SHAKE-256f over a SHAKE256 (512-bit output)
/// pre-hash (see [RFC 9909 and SLH-DSA]). The public key is 64 octets and the
/// signature 49856.
///
/// [RFC 9909 and SLH-DSA]: crate::alg_id#rfc-9909-and-slh-dsa
pub const HASH_SLH_DSA_SHAKE_256F_SHAKE256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2e,
    ]);

/// Every RFC 9909 identifier: the twelve pure SLH-DSA ones, then the
/// twelve HashSLH-DSA ones, each in OID order.
pub(super) const SLH_DSA_IDS: [AlgorithmIdentifier; 24] = [
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F,
    HASH_SLH_DSA_SHA2_128S_SHA256,
    HASH_SLH_DSA_SHA2_128F_SHA256,
    HASH_SLH_DSA_SHA2_192S_SHA512,
    HASH_SLH_DSA_SHA2_192F_SHA512,
    HASH_SLH_DSA_SHA2_256S_SHA512,
    HASH_SLH_DSA_SHA2_256F_SHA512,
    HASH_SLH_DSA_SHAKE_128S_SHAKE128,
    HASH_SLH_DSA_SHAKE_128F_SHAKE128,
    HASH_SLH_DSA_SHAKE_192S_SHAKE256,
    HASH_SLH_DSA_SHAKE_192F_SHAKE256,
    HASH_SLH_DSA_SHAKE_256S_SHAKE256,
    HASH_SLH_DSA_SHAKE_256F_SHAKE256,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg_id::testing::{check, encode_dotted_oid, same_id_algs};
    use crate::alg_id::{
        canonical_public_key_alg_id, canonical_signature_alg_id, is_signature_only_public_key,
    };
    use crate::error::Error;

    /// The names and OIDs of the RFC 9909 §3 and Appendix A ASN.1 module.
    const TABLE: [(AlgorithmIdentifier, &str, &str); 24] = [
        (
            SLH_DSA_SHA2_128S,
            "id-slh-dsa-sha2-128s",
            "2.16.840.1.101.3.4.3.20",
        ),
        (
            SLH_DSA_SHA2_128F,
            "id-slh-dsa-sha2-128f",
            "2.16.840.1.101.3.4.3.21",
        ),
        (
            SLH_DSA_SHA2_192S,
            "id-slh-dsa-sha2-192s",
            "2.16.840.1.101.3.4.3.22",
        ),
        (
            SLH_DSA_SHA2_192F,
            "id-slh-dsa-sha2-192f",
            "2.16.840.1.101.3.4.3.23",
        ),
        (
            SLH_DSA_SHA2_256S,
            "id-slh-dsa-sha2-256s",
            "2.16.840.1.101.3.4.3.24",
        ),
        (
            SLH_DSA_SHA2_256F,
            "id-slh-dsa-sha2-256f",
            "2.16.840.1.101.3.4.3.25",
        ),
        (
            SLH_DSA_SHAKE_128S,
            "id-slh-dsa-shake-128s",
            "2.16.840.1.101.3.4.3.26",
        ),
        (
            SLH_DSA_SHAKE_128F,
            "id-slh-dsa-shake-128f",
            "2.16.840.1.101.3.4.3.27",
        ),
        (
            SLH_DSA_SHAKE_192S,
            "id-slh-dsa-shake-192s",
            "2.16.840.1.101.3.4.3.28",
        ),
        (
            SLH_DSA_SHAKE_192F,
            "id-slh-dsa-shake-192f",
            "2.16.840.1.101.3.4.3.29",
        ),
        (
            SLH_DSA_SHAKE_256S,
            "id-slh-dsa-shake-256s",
            "2.16.840.1.101.3.4.3.30",
        ),
        (
            SLH_DSA_SHAKE_256F,
            "id-slh-dsa-shake-256f",
            "2.16.840.1.101.3.4.3.31",
        ),
        (
            HASH_SLH_DSA_SHA2_128S_SHA256,
            "id-hash-slh-dsa-sha2-128s-with-sha256",
            "2.16.840.1.101.3.4.3.35",
        ),
        (
            HASH_SLH_DSA_SHA2_128F_SHA256,
            "id-hash-slh-dsa-sha2-128f-with-sha256",
            "2.16.840.1.101.3.4.3.36",
        ),
        (
            HASH_SLH_DSA_SHA2_192S_SHA512,
            "id-hash-slh-dsa-sha2-192s-with-sha512",
            "2.16.840.1.101.3.4.3.37",
        ),
        (
            HASH_SLH_DSA_SHA2_192F_SHA512,
            "id-hash-slh-dsa-sha2-192f-with-sha512",
            "2.16.840.1.101.3.4.3.38",
        ),
        (
            HASH_SLH_DSA_SHA2_256S_SHA512,
            "id-hash-slh-dsa-sha2-256s-with-sha512",
            "2.16.840.1.101.3.4.3.39",
        ),
        (
            HASH_SLH_DSA_SHA2_256F_SHA512,
            "id-hash-slh-dsa-sha2-256f-with-sha512",
            "2.16.840.1.101.3.4.3.40",
        ),
        (
            HASH_SLH_DSA_SHAKE_128S_SHAKE128,
            "id-hash-slh-dsa-shake-128s-with-shake128",
            "2.16.840.1.101.3.4.3.41",
        ),
        (
            HASH_SLH_DSA_SHAKE_128F_SHAKE128,
            "id-hash-slh-dsa-shake-128f-with-shake128",
            "2.16.840.1.101.3.4.3.42",
        ),
        (
            HASH_SLH_DSA_SHAKE_192S_SHAKE256,
            "id-hash-slh-dsa-shake-192s-with-shake256",
            "2.16.840.1.101.3.4.3.43",
        ),
        (
            HASH_SLH_DSA_SHAKE_192F_SHAKE256,
            "id-hash-slh-dsa-shake-192f-with-shake256",
            "2.16.840.1.101.3.4.3.44",
        ),
        (
            HASH_SLH_DSA_SHAKE_256S_SHAKE256,
            "id-hash-slh-dsa-shake-256s-with-shake256",
            "2.16.840.1.101.3.4.3.45",
        ),
        (
            HASH_SLH_DSA_SHAKE_256F_SHAKE256,
            "id-hash-slh-dsa-shake-256f-with-shake256",
            "2.16.840.1.101.3.4.3.46",
        ),
    ];

    #[test]
    fn encodings_match_the_asn1_module() {
        for (index, (alg, name, dotted)) in TABLE.iter().enumerate() {
            // The OID alone: parameters absent (RFC 9909 §3).
            assert_eq!(alg.as_bytes(), encode_dotted_oid(dotted), "{name}");
            assert_eq!(SLH_DSA_IDS[index], *alg, "{name}");
            assert_eq!(name.starts_with("id-hash-"), index >= 12, "{name}");
        }
        for (index, alg) in SLH_DSA_IDS.iter().enumerate() {
            assert!(!SLH_DSA_IDS[index + 1..].contains(alg));
        }
    }

    #[test]
    fn identifiers_match_only_themselves_with_absent_parameters() {
        let algs = same_id_algs(&SLH_DSA_IDS);
        for alg in &SLH_DSA_IDS {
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
            for other in SLH_DSA_IDS.iter().filter(|other| *other != alg) {
                assert_eq!(
                    check(&algs, alg, other),
                    Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
                );
            }
        }
        // A pure key never verifies the HashSLH-DSA signature of its own
        // parameter set, nor the reverse (RFC 9909 §8).
        for (pure, hash) in SLH_DSA_IDS[..12].iter().zip(&SLH_DSA_IDS[12..]) {
            assert_eq!(
                check(&algs, pure, hash),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
            );
            assert_eq!(
                check(&algs, hash, pure),
                Err(Error::UnsupportedSignatureAlgorithmForPublicKey)
            );
        }
        // The neighbouring NIST arcs: ML-DSA (.17 to .19) keys are
        // signature-only, HashML-DSA (.32 to .34, not defined here) and the
        // unassigned .47 are not.
        let nist = |last: u8| [&SLH_DSA_SHA2_128S.as_bytes()[..10], &[last]].concat();
        for last in [0x11, 0x12, 0x13] {
            assert!(is_signature_only_public_key(&nist(last)));
        }
        for last in [0x10, 0x20, 0x21, 0x22, 0x2f] {
            assert!(!is_signature_only_public_key(&nist(last)), "{last}");
            assert_eq!(
                check(&algs, &nist(last), &nist(last)),
                Err(Error::UnsupportedSignatureAlgorithm)
            );
        }
    }
}
