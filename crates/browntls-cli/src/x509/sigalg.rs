//! Signature `AlgorithmIdentifier`s: the one a key and scheme sign with,
//! and the scheme an identifier names.

use browntls::pki_types::AlgorithmIdentifier;
use browntls::pki_types::{alg_id, unsigned};

use crate::error::{Error, Result};
use crate::hash::HashArg;
use crate::key::{PublicKey, RsaPadding, SignOptions};

/// The family of a signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Ecdsa,
    Rsa(RsaPadding),
    Ed25519,
    Ed448,
    MlDsa(u8),
}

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

fn family(key: &PublicKey) -> Family {
    match key {
        PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_) => Family::Ecdsa,
        PublicKey::Rsa(..) => Family::Rsa(RsaPadding::Pkcs1),
        PublicKey::Ed25519(_) => Family::Ed25519,
        PublicKey::Ed448(_) => Family::Ed448,
        PublicKey::MlDsa44(_) => Family::MlDsa(44),
        PublicKey::MlDsa65(_) => Family::MlDsa(65),
        PublicKey::MlDsa87(_) => Family::MlDsa(87),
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
    let entry = TABLE.iter().find(|(_, f, h, _)| {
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
    Ok((alg.as_bytes(), resolved))
}

/// The table entry of identifier contents `alg` (RSASSA-PSS parameters
/// compared semantically).
fn lookup(
    alg: &[u8],
) -> Option<&'static (AlgorithmIdentifier, Family, Option<HashArg>, &'static str)> {
    let canonical = alg_id::canonical_signature_alg_id(alg);
    TABLE
        .iter()
        .find(|(id, ..)| id.as_bytes() == alg || canonical.is_some_and(|c| c == *id))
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
