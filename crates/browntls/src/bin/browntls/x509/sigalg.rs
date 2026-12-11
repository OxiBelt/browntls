//! Signature `AlgorithmIdentifier`s: the one a key and scheme sign with,
//! and the scheme an identifier names.

use std::sync::LazyLock;

use browntls::pki_types::AlgorithmIdentifier;
use browntls::pki_types::{alg_id, unsigned};
use browntls_crypto::composite_mldsa;
use browntls_crypto::slhdsa;

use crate::error::{Error, Result};
use crate::hash::HashArg;
use crate::key::{PublicKey, RsaPadding, SignOptions, composite_label, slh_dsa_display};

/// The family of a signature algorithm. SLH-DSA and composite ML-DSA
/// identifiers name the key's algorithm exactly (RFC 9909 §3, RFC 10073
/// §5), so their family is the algorithm itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Ecdsa,
    Rsa(RsaPadding),
    Ed25519,
    Ed448,
    MlDsa(u8),
    SlhDsa(slhdsa::Algorithm),
    Composite(composite_mldsa::Algorithm),
}

/// A supported signature algorithm: identifier contents, family, hash and
/// readable name.
type Entry = (&'static [u8], Family, Option<HashArg>, &'static str);

/// The supported signature algorithms: identifier, family, hash, name.
const TABLE: [(AlgorithmIdentifier, Family, Option<HashArg>, &str); 14] = [
    (
        alg_id::ECDSA_SHA256,
        Family::Ecdsa,
        Some(HashArg::Sha256),
        "ecdsa-with-SHA256",
    ),
    (
        alg_id::ECDSA_SHA384,
        Family::Ecdsa,
        Some(HashArg::Sha384),
        "ecdsa-with-SHA384",
    ),
    (
        alg_id::ECDSA_SHA512,
        Family::Ecdsa,
        Some(HashArg::Sha512),
        "ecdsa-with-SHA512",
    ),
    (
        alg_id::RSA_PKCS1_SHA256,
        Family::Rsa(RsaPadding::Pkcs1),
        Some(HashArg::Sha256),
        "sha256WithRSAEncryption",
    ),
    (
        alg_id::RSA_PKCS1_SHA384,
        Family::Rsa(RsaPadding::Pkcs1),
        Some(HashArg::Sha384),
        "sha384WithRSAEncryption",
    ),
    (
        alg_id::RSA_PKCS1_SHA512,
        Family::Rsa(RsaPadding::Pkcs1),
        Some(HashArg::Sha512),
        "sha512WithRSAEncryption",
    ),
    (
        alg_id::RSA_PSS_SHA256,
        Family::Rsa(RsaPadding::Pss),
        Some(HashArg::Sha256),
        "RSASSA-PSS with SHA-256",
    ),
    (
        alg_id::RSA_PSS_SHA384,
        Family::Rsa(RsaPadding::Pss),
        Some(HashArg::Sha384),
        "RSASSA-PSS with SHA-384",
    ),
    (
        alg_id::RSA_PSS_SHA512,
        Family::Rsa(RsaPadding::Pss),
        Some(HashArg::Sha512),
        "RSASSA-PSS with SHA-512",
    ),
    (alg_id::ED25519, Family::Ed25519, None, "Ed25519"),
    (alg_id::ED448, Family::Ed448, None, "Ed448"),
    (alg_id::ML_DSA_44, Family::MlDsa(44), None, "ML-DSA-44"),
    (alg_id::ML_DSA_65, Family::MlDsa(65), None, "ML-DSA-65"),
    (alg_id::ML_DSA_87, Family::MlDsa(87), None, "ML-DSA-87"),
];

/// The SLH-DSA identifiers (RFC 9909: 12 pure, then 12 HashSLH-DSA) and
/// the composite ML-DSA identifiers (RFC 10073), which take no parameters,
/// with their names.
static PQ_NAMES: LazyLock<Vec<(Vec<u8>, Family, String)>> = LazyLock::new(|| {
    let slh = [slhdsa::Algorithm::pure, slhdsa::Algorithm::hash]
        .into_iter()
        .flat_map(|make| slhdsa::ParameterSet::ALL.map(make))
        .filter_map(|alg| {
            let oid = alg.oid()?;
            Some((
                crate::der::oid(oid),
                Family::SlhDsa(alg),
                slh_dsa_display(alg),
            ))
        });
    let composite = composite_mldsa::Algorithm::ALL.into_iter().map(|alg| {
        (
            crate::der::oid(alg.oid()),
            Family::Composite(alg),
            composite_label(alg).to_owned(),
        )
    });
    slh.chain(composite).collect()
});

/// Every supported signature algorithm.
static ENTRIES: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    let fixed = TABLE
        .iter()
        .map(|(id, fam, hash, name)| (id.as_bytes(), *fam, *hash, *name));
    let pq = PQ_NAMES
        .iter()
        .map(|(id, fam, name)| (id.as_slice(), *fam, None, name.as_str()));
    fixed.chain(pq).collect()
});

fn family(key: &PublicKey) -> Family {
    match key {
        PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_) => Family::Ecdsa,
        PublicKey::Rsa(..) => Family::Rsa(RsaPadding::Pkcs1),
        PublicKey::Ed25519(_) => Family::Ed25519,
        PublicKey::Ed448(_) => Family::Ed448,
        PublicKey::MlDsa44(_) => Family::MlDsa(44),
        PublicKey::MlDsa65(_) => Family::MlDsa(65),
        PublicKey::MlDsa87(_) => Family::MlDsa(87),
        PublicKey::SlhDsa(k) => Family::SlhDsa(k.algorithm()),
        PublicKey::Composite(k) => Family::Composite(k.algorithm()),
    }
}

/// The `AlgorithmIdentifier` contents of a signature by `key` with
/// `options` (resolved as for `key sign`), and the options with every
/// choice made explicit.
pub(crate) fn for_key(
    key: &PublicKey,
    options: &SignOptions,
) -> Result<(&'static [u8], SignOptions)> {
    if !options.context.is_empty() {
        return Err(Error::new("certificate signatures take no context string"));
    }
    let scheme = options.resolve(key)?;
    let mut fam = family(key);
    if let Family::Rsa(_) = fam {
        fam = Family::Rsa(scheme.padding);
    }
    let uses_hash = matches!(fam, Family::Ecdsa | Family::Rsa(_));
    let entry = ENTRIES.iter().find(|(_, f, h, _)| {
        *f == fam && (!uses_hash || h.map(HashArg::algorithm) == Some(scheme.hash))
    });
    let Some((alg, _, hash, _)) = entry else {
        return Err(Error::new(format!(
            "no X.509 signature algorithm for {} with {}",
            key.describe(),
            crate::hash::name(scheme.hash)
        )));
    };
    let resolved = SignOptions {
        hash: *hash,
        padding: match fam {
            Family::Rsa(p) => Some(p),
            _ => None,
        },
        context: Vec::new(),
    };
    Ok((alg, resolved))
}

/// The table entry of identifier contents `alg` (RSASSA-PSS parameters
/// compared semantically).
fn lookup(alg: &[u8]) -> Option<&'static Entry> {
    let canonical = alg_id::canonical_signature_alg_id(alg);
    ENTRIES
        .iter()
        .find(|(id, ..)| *id == alg || canonical.is_some_and(|c| c.as_bytes() == *id))
}

/// The options that verify a signature with identifier contents `alg`
/// made by `key`, or why the two do not fit.
pub(crate) fn options_for(alg: &[u8], key: &PublicKey) -> Result<SignOptions> {
    let (_, fam, hash, name) = lookup(alg)
        .ok_or_else(|| Error::new(format!("unsupported signature algorithm {}", describe(alg))))?;
    let key_family = family(key);
    let fits = match (fam, key_family) {
        (Family::Rsa(_), Family::Rsa(_)) => true,
        (a, b) => *a == b,
    };
    if !fits {
        return Err(Error::new(format!(
            "a {name} signature cannot come from a {} key",
            key.describe()
        )));
    }
    Ok(SignOptions {
        hash: *hash,
        padding: match fam {
            Family::Rsa(p) => Some(*p),
            _ => None,
        },
        context: Vec::new(),
    })
}

/// A readable name of identifier contents `alg`.
pub(crate) fn describe(alg: &[u8]) -> String {
    if let Some((_, _, _, name)) = lookup(alg) {
        return (*name).to_owned();
    }
    if alg == unsigned::ALGORITHM.as_bytes() {
        return "unsigned (RFC 9925)".to_owned();
    }
    let mut reader = browntls_crypto::der::Reader::new(alg);
    match reader.read_oid() {
        Ok(oid) => super::oid_string(oid),
        Err(_) => "(malformed algorithm)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::key::{KeyAlgorithm, PrivateKey};

    #[test]
    fn pq_identifiers_are_the_pki_constants() {
        // Every entry, in order: the 12 pure SLH-DSA, the 12 HashSLH-DSA
        // (RFC 9909) and the 18 composite ML-DSA identifiers (RFC 10073),
        // as `browntls-pki` defines them.
        let expected = [
            alg_id::SLH_DSA_SHA2_128S,
            alg_id::SLH_DSA_SHA2_128F,
            alg_id::SLH_DSA_SHA2_192S,
            alg_id::SLH_DSA_SHA2_192F,
            alg_id::SLH_DSA_SHA2_256S,
            alg_id::SLH_DSA_SHA2_256F,
            alg_id::SLH_DSA_SHAKE_128S,
            alg_id::SLH_DSA_SHAKE_128F,
            alg_id::SLH_DSA_SHAKE_192S,
            alg_id::SLH_DSA_SHAKE_192F,
            alg_id::SLH_DSA_SHAKE_256S,
            alg_id::SLH_DSA_SHAKE_256F,
            alg_id::HASH_SLH_DSA_SHA2_128S_SHA256,
            alg_id::HASH_SLH_DSA_SHA2_128F_SHA256,
            alg_id::HASH_SLH_DSA_SHA2_192S_SHA512,
            alg_id::HASH_SLH_DSA_SHA2_192F_SHA512,
            alg_id::HASH_SLH_DSA_SHA2_256S_SHA512,
            alg_id::HASH_SLH_DSA_SHA2_256F_SHA512,
            alg_id::HASH_SLH_DSA_SHAKE_128S_SHAKE128,
            alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128,
            alg_id::HASH_SLH_DSA_SHAKE_192S_SHAKE256,
            alg_id::HASH_SLH_DSA_SHAKE_192F_SHAKE256,
            alg_id::HASH_SLH_DSA_SHAKE_256S_SHAKE256,
            alg_id::HASH_SLH_DSA_SHAKE_256F_SHAKE256,
            alg_id::MLDSA44_RSA2048_PSS_SHA256,
            alg_id::MLDSA44_RSA2048_PKCS15_SHA256,
            alg_id::MLDSA44_ED25519_SHA512,
            alg_id::MLDSA44_ECDSA_P256_SHA256,
            alg_id::MLDSA65_RSA3072_PSS_SHA512,
            alg_id::MLDSA65_RSA3072_PKCS15_SHA512,
            alg_id::MLDSA65_RSA4096_PSS_SHA512,
            alg_id::MLDSA65_RSA4096_PKCS15_SHA512,
            alg_id::MLDSA65_ECDSA_P256_SHA512,
            alg_id::MLDSA65_ECDSA_P384_SHA512,
            alg_id::MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
            alg_id::MLDSA65_ED25519_SHA512,
            alg_id::MLDSA87_ECDSA_P384_SHA512,
            alg_id::MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
            alg_id::MLDSA87_ED448_SHAKE256,
            alg_id::MLDSA87_RSA3072_PSS_SHA512,
            alg_id::MLDSA87_RSA4096_PSS_SHA512,
            alg_id::MLDSA87_ECDSA_P521_SHA512,
        ];
        let ids: Vec<&[u8]> = PQ_NAMES.iter().map(|(id, ..)| id.as_slice()).collect();
        assert_eq!(ids.len(), expected.len());
        for (index, (ours, theirs)) in ids.iter().zip(expected).enumerate() {
            assert_eq!(*ours, theirs.as_bytes(), "{index}");
        }
        assert_eq!(
            describe(alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128.as_bytes()),
            "HashSLH-DSA-SHAKE-128f with SHAKE128"
        );
        assert_eq!(
            describe(alg_id::MLDSA87_ED448_SHAKE256.as_bytes()),
            "MLDSA87-Ed448-SHAKE256"
        );
    }

    #[test]
    fn pq_keys_sign_with_their_own_identifier_only() {
        use browntls_crypto::slhdsa::{Algorithm, ParameterSet};
        let pure = PrivateKey::generate(
            KeyAlgorithm::SlhDsa(Algorithm::pure(ParameterSet::Shake128f)),
            0,
        )
        .unwrap()
        .public_key();
        let hash = PrivateKey::generate(
            KeyAlgorithm::SlhDsa(Algorithm::hash(ParameterSet::Shake128f)),
            0,
        )
        .unwrap()
        .public_key();
        let composite = PrivateKey::generate(
            KeyAlgorithm::Composite(composite_mldsa::Algorithm::MlDsa44Ed25519Sha512),
            0,
        )
        .unwrap()
        .public_key();
        let options = SignOptions::default();
        let id = |key| for_key(key, &options).unwrap().0;
        assert_eq!(id(&pure), alg_id::SLH_DSA_SHAKE_128F.as_bytes());
        assert_eq!(
            id(&hash),
            alg_id::HASH_SLH_DSA_SHAKE_128F_SHAKE128.as_bytes()
        );
        assert_eq!(id(&composite), alg_id::MLDSA44_ED25519_SHA512.as_bytes());
        // A pure key never verifies a HashSLH-DSA signature, nor the
        // reverse (RFC 9909 §8), and a composite key only its own.
        assert!(options_for(id(&hash), &pure).is_err());
        assert!(options_for(id(&pure), &hash).is_err());
        assert!(options_for(alg_id::MLDSA44_ED25519_SHA512.as_bytes(), &pure).is_err());
        assert!(options_for(alg_id::ED25519.as_bytes(), &composite).is_err());
        assert!(options_for(alg_id::ML_DSA_44.as_bytes(), &composite).is_err());
        assert!(options_for(alg_id::MLDSA44_ECDSA_P256_SHA256.as_bytes(), &composite).is_err());
        assert!(options_for(id(&composite), &composite).is_ok());
        // Certificates take no context string.
        let with_context = SignOptions {
            context: b"x".to_vec(),
            ..SignOptions::default()
        };
        assert!(for_key(&pure, &with_context).is_err());
    }
}
