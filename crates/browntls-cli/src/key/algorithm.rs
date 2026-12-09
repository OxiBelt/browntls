//! The key types `key generate` can create and their command-line names.
//!
//! The classical and ML-DSA names are fixed; the SLH-DSA and composite
//! ML-DSA names are derived from the algorithm names of `browntls-crypto`,
//! in lower case:
//!
//! * pure SLH-DSA (FIPS 205, RFC 9909 `id-slh-dsa-*`): the FIPS 205 name,
//!   such as `slh-dsa-sha2-128s` or `slh-dsa-shake-256f`;
//! * HashSLH-DSA with the pre-hash function RFC 9909 assigns
//!   (`id-hash-slh-dsa-*-with-*`): `hash-` and the pure name, a hyphen and
//!   the pre-hash function, such as `hash-slh-dsa-sha2-128s-sha256` or
//!   `hash-slh-dsa-shake-192f-shake256`;
//! * composite ML-DSA (RFC 10073): the RFC 10073 identifier name without
//!   `id-`, such as `mldsa44-ecdsa-p256-sha256` or
//!   `mldsa65-ecdsa-brainpoolp256r1-sha512`.

use std::sync::LazyLock;

use browntls_crypto::composite_mldsa;
use browntls_crypto::slhdsa::{self, ParameterSet};
use clap::ValueEnum;
use clap::builder::PossibleValue;

/// A key type `key generate` can create.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyAlgorithm {
    /// ECDSA on NIST P-256.
    P256,
    /// ECDSA on NIST P-384.
    P384,
    /// ECDSA on NIST P-521.
    P521,
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// Ed448 (RFC 8032).
    Ed448,
    /// RSA (`rsaEncryption`), for PKCS #1 v1.5 and PSS signatures.
    Rsa,
    /// RSA restricted to PSS signatures (`id-RSASSA-PSS`, RFC 4055).
    RsaPss,
    /// ML-DSA-44 (FIPS 204, RFC 9881).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, RFC 9881).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, RFC 9881).
    MlDsa87,
    /// SLH-DSA or HashSLH-DSA with an RFC 9909 identifier.
    SlhDsa(slhdsa::Algorithm),
    /// Composite ML-DSA (RFC 10073).
    Composite(composite_mldsa::Algorithm),
}

/// The classical and ML-DSA key types, with their names and help.
const FIXED: [(KeyAlgorithm, &str, &str); 10] = [
    (KeyAlgorithm::P256, "p256", "ECDSA on NIST P-256"),
    (KeyAlgorithm::P384, "p384", "ECDSA on NIST P-384"),
    (KeyAlgorithm::P521, "p521", "ECDSA on NIST P-521"),
    (KeyAlgorithm::Ed25519, "ed25519", "Ed25519 (RFC 8032)"),
    (KeyAlgorithm::Ed448, "ed448", "Ed448 (RFC 8032)"),
    (
        KeyAlgorithm::Rsa,
        "rsa",
        "RSA (rsaEncryption), for PKCS #1 v1.5 and PSS signatures",
    ),
    (
        KeyAlgorithm::RsaPss,
        "rsa-pss",
        "RSA restricted to PSS signatures (id-RSASSA-PSS, RFC 4055)",
    ),
    (
        KeyAlgorithm::MlDsa44,
        "ml-dsa-44",
        "ML-DSA-44 (FIPS 204, RFC 9881)",
    ),
    (
        KeyAlgorithm::MlDsa65,
        "ml-dsa-65",
        "ML-DSA-65 (FIPS 204, RFC 9881)",
    ),
    (
        KeyAlgorithm::MlDsa87,
        "ml-dsa-87",
        "ML-DSA-87 (FIPS 204, RFC 9881)",
    ),
];

/// The number of SLH-DSA parameter sets: each gives a pure and a
/// HashSLH-DSA key type.
const SLH_DSA_SETS: usize = ParameterSet::ALL.len();

/// The number of composite ML-DSA algorithms.
const COMPOSITES: usize = composite_mldsa::Algorithm::ALL.len();

/// Every key type: the fixed ones, the 12 pure SLH-DSA sets, the 12
/// HashSLH-DSA sets (both in RFC 9909 OID order) and the 18 composites (in
/// RFC 10073 OID order).
static ALL: [KeyAlgorithm; FIXED.len() + 2 * SLH_DSA_SETS + COMPOSITES] = {
    const PURE: usize = FIXED.len();
    const HASH: usize = PURE + SLH_DSA_SETS;
    const COMPOSITE: usize = HASH + SLH_DSA_SETS;
    let mut out = [KeyAlgorithm::P256; COMPOSITE + COMPOSITES];
    let mut i = 0;
    while i < FIXED.len() {
        out[i] = FIXED[i].0;
        i += 1;
    }
    let mut j = 0;
    while j < SLH_DSA_SETS {
        let set = ParameterSet::ALL[j];
        out[PURE + j] = KeyAlgorithm::SlhDsa(slhdsa::Algorithm::pure(set));
        out[HASH + j] = KeyAlgorithm::SlhDsa(slhdsa::Algorithm::hash(set));
        j += 1;
    }
    let mut k = 0;
    while k < COMPOSITES {
        out[COMPOSITE + k] = KeyAlgorithm::Composite(composite_mldsa::Algorithm::ALL[k]);
        k += 1;
    }
    out
};

/// The names and help of [`ALL`] from position [`FIXED`]`.len()` on,
/// derived once.
static DERIVED: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
    ALL[FIXED.len()..]
        .iter()
        .map(|alg| match alg {
            KeyAlgorithm::SlhDsa(a) => (slh_dsa_name(*a), slh_dsa_help(*a)),
            KeyAlgorithm::Composite(a) => (
                composite_name(*a),
                format!("Composite ML-DSA {} (RFC 10073)", composite_label(*a)),
            ),
            _ => unreachable!("fixed algorithms come first"),
        })
        .collect()
});

/// The lower-case name of an SLH-DSA pre-hash function.
fn pre_hash_name(ph: slhdsa::PreHash) -> &'static str {
    use slhdsa::PreHash as P;
    match ph {
        P::Sha224 => "sha224",
        P::Sha256 => "sha256",
        P::Sha384 => "sha384",
        P::Sha512 => "sha512",
        P::Sha3_256 => "sha3-256",
        P::Sha3_384 => "sha3-384",
        P::Sha3_512 => "sha3-512",
        P::Shake128 => "shake128",
        P::Shake256 => "shake256",
    }
}

/// The FIPS 202 or FIPS 180-4 name of an SLH-DSA pre-hash function.
pub(crate) fn pre_hash_display(ph: slhdsa::PreHash) -> &'static str {
    use slhdsa::PreHash as P;
    match ph {
        P::Sha224 => "SHA-224",
        P::Sha256 => "SHA-256",
        P::Sha384 => "SHA-384",
        P::Sha512 => "SHA-512",
        P::Sha3_256 => "SHA3-256",
        P::Sha3_384 => "SHA3-384",
        P::Sha3_512 => "SHA3-512",
        P::Shake128 => "SHAKE128",
        P::Shake256 => "SHAKE256",
    }
}

/// The command-line name of an SLH-DSA algorithm.
fn slh_dsa_name(alg: slhdsa::Algorithm) -> String {
    let set = alg.parameter_set().name().to_ascii_lowercase();
    match alg.pre_hash() {
        None => set,
        Some(ph) => format!("hash-{set}-{}", pre_hash_name(ph)),
    }
}

fn slh_dsa_help(alg: slhdsa::Algorithm) -> String {
    format!("{} (FIPS 205, RFC 9909)", slh_dsa_display(alg))
}

/// The readable name of an SLH-DSA algorithm: `SLH-DSA-SHA2-128s`, or
/// `HashSLH-DSA-SHA2-128s with SHA-256`.
pub(crate) fn slh_dsa_display(alg: slhdsa::Algorithm) -> String {
    let set = alg.parameter_set().name();
    match alg.pre_hash() {
        None => set.to_owned(),
        Some(ph) => format!("Hash{set} with {}", pre_hash_display(ph)),
    }
}

/// The RFC 10073 name without `id-` (`MLDSA65-ECDSA-P256-SHA512`).
pub(crate) fn composite_label(alg: composite_mldsa::Algorithm) -> &'static str {
    let name = alg.name();
    name.strip_prefix("id-").unwrap_or(name)
}

/// The command-line name of a composite algorithm.
fn composite_name(alg: composite_mldsa::Algorithm) -> String {
    composite_label(alg).to_ascii_lowercase()
}

impl KeyAlgorithm {
    /// The command-line name and help.
    fn name_and_help(self) -> (&'static str, &'static str) {
        if let Some((_, name, help)) = FIXED.iter().find(|(a, ..)| *a == self) {
            return (name, help);
        }
        let i = ALL[FIXED.len()..]
            .iter()
            .position(|a| *a == self)
            .unwrap_or_else(|| unreachable!("every key type is listed"));
        let (name, help) = &DERIVED[i];
        (name, help)
    }
}

impl ValueEnum for KeyAlgorithm {
    fn value_variants<'a>() -> &'a [Self] {
        &ALL
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        let (name, help) = self.name_and_help();
        Some(PossibleValue::new(name).help(help))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(alg: KeyAlgorithm) -> &'static str {
        alg.name_and_help().0
    }

    #[test]
    fn names_are_unique_and_parse_back() {
        let mut seen = std::collections::HashSet::new();
        for alg in ALL {
            let n = name(alg);
            assert!(seen.insert(n), "{n}");
            assert!(
                n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{n}"
            );
            assert_eq!(KeyAlgorithm::from_str(n, false), Ok(alg), "{n}");
        }
        assert_eq!(seen.len(), 52);
    }

    #[test]
    fn derived_names() {
        use composite_mldsa::Algorithm as C;
        use slhdsa::{Algorithm as S, ParameterSet as P};
        let cases = [
            (
                KeyAlgorithm::SlhDsa(S::pure(P::Sha2_128s)),
                "slh-dsa-sha2-128s",
            ),
            (
                KeyAlgorithm::SlhDsa(S::pure(P::Shake256f)),
                "slh-dsa-shake-256f",
            ),
            (
                KeyAlgorithm::SlhDsa(S::hash(P::Sha2_128s)),
                "hash-slh-dsa-sha2-128s-sha256",
            ),
            (
                KeyAlgorithm::SlhDsa(S::hash(P::Sha2_192f)),
                "hash-slh-dsa-sha2-192f-sha512",
            ),
            (
                KeyAlgorithm::SlhDsa(S::hash(P::Shake128f)),
                "hash-slh-dsa-shake-128f-shake128",
            ),
            (
                KeyAlgorithm::SlhDsa(S::hash(P::Shake256s)),
                "hash-slh-dsa-shake-256s-shake256",
            ),
            (
                KeyAlgorithm::Composite(C::MlDsa44EcdsaP256Sha256),
                "mldsa44-ecdsa-p256-sha256",
            ),
            (
                KeyAlgorithm::Composite(C::MlDsa65EcdsaBrainpoolP256r1Sha512),
                "mldsa65-ecdsa-brainpoolp256r1-sha512",
            ),
            (
                KeyAlgorithm::Composite(C::MlDsa87Ed448Shake256),
                "mldsa87-ed448-shake256",
            ),
            (
                KeyAlgorithm::Composite(C::MlDsa44Rsa2048PssSha256),
                "mldsa44-rsa2048-pss-sha256",
            ),
        ];
        for (alg, expected) in cases {
            assert_eq!(name(alg), expected);
        }
        // Every RFC 9909 identifier is listed once.
        let slh = ALL
            .iter()
            .filter_map(|a| match a {
                KeyAlgorithm::SlhDsa(s) => s.oid(),
                _ => None,
            })
            .count();
        assert_eq!(slh, 24);
    }
}
