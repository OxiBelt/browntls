//! Hash function names on the command line.

use browntls_crypto::hash::HashAlgorithm;
use clap::ValueEnum;

/// A hash function the tool can compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum HashArg {
    /// SHA-224 (FIPS 180-4).
    Sha224,
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
    /// SHA3-256 (FIPS 202).
    #[value(name = "sha3-256")]
    Sha3_256,
    /// SHA3-384 (FIPS 202).
    #[value(name = "sha3-384")]
    Sha3_384,
    /// SHA3-512 (FIPS 202).
    #[value(name = "sha3-512")]
    Sha3_512,
}

impl HashArg {
    /// The algorithm of the crypto crate.
    pub(crate) fn algorithm(self) -> HashAlgorithm {
        match self {
            Self::Sha224 => HashAlgorithm::Sha224,
            Self::Sha256 => HashAlgorithm::Sha256,
            Self::Sha384 => HashAlgorithm::Sha384,
            Self::Sha512 => HashAlgorithm::Sha512,
            Self::Sha3_256 => HashAlgorithm::Sha3_256,
            Self::Sha3_384 => HashAlgorithm::Sha3_384,
            Self::Sha3_512 => HashAlgorithm::Sha3_512,
        }
    }
}

/// The command-line name of `hash`.
pub(crate) fn name(hash: HashAlgorithm) -> &'static str {
    match hash {
        HashAlgorithm::Sha224 => "sha224",
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
        HashAlgorithm::Sha3_256 => "sha3-256",
        HashAlgorithm::Sha3_384 => "sha3-384",
        HashAlgorithm::Sha3_512 => "sha3-512",
        _ => "unknown",
    }
}
