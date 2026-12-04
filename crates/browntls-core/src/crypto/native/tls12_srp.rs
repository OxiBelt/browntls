//! The RFC 5054 SRP cipher suites with AES-CBC and HMAC-SHA1: plain SRP,
//! whose server is authenticated by the verifier alone, and SRP_RSA, whose
//! server also signs the ServerKeyExchange with an RSA certificate key.
//!
//! The 3DES suites (64-bit block, RFC 9325 §4.1) and the DSS suites (no DSA
//! in browntls) are not implemented. The suites are in no default list:
//! add them to a provider's `cipher_suites` and configure SRP credentials
//! ([`crate::srp`]). They are TLS 1.2 only, never used over DTLS, and use
//! the record protection of the ECDHE AES-CBC suites (Encrypt-then-MAC by
//! default; see [`super::tls12_cbc`]). RFC 5246 §5: a suite that names no
//! PRF hash uses the SHA-256 PRF in TLS 1.2.

use super::tls12_cbc::{AES_128_CBC_SHA1, AES_256_CBC_SHA1, CBC_CONFIDENTIALITY_LIMIT};
use super::{hash, prf};
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12RecordProtection;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::{TLS12_RSA_SCHEMES, Tls12CipherSuite};

macro_rules! srp_suite {
    ($(#[$m:meta])* $name:ident, $sign:expr, $alg:ident) => {
        $(#[$m])*
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &hash::SHA256_IMPL,
                confidentiality_limit: CBC_CONFIDENTIALITY_LIMIT,
            },
            kx: KeyExchangeAlgorithm::SRP,
            sign: $sign,
            prf_provider: &prf::PRF_SHA256_IMPL,
            record: Tls12RecordProtection::BlockCipher(&$alg),
            psk: None,
        });
    };
}

srp_suite!(
    /// `TLS_SRP_SHA_WITH_AES_128_CBC_SHA` (RFC 5054 §2.7): no certificate.
    TLS_SRP_SHA_WITH_AES_128_CBC_SHA,
    &[],
    AES_128_CBC_SHA1
);
srp_suite!(
    /// `TLS_SRP_SHA_WITH_AES_256_CBC_SHA` (RFC 5054 §2.7): no certificate.
    TLS_SRP_SHA_WITH_AES_256_CBC_SHA,
    &[],
    AES_256_CBC_SHA1
);
srp_suite!(
    /// `TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA` (RFC 5054 §2.7): an RSA
    /// certificate signs the ServerKeyExchange.
    TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
    TLS12_RSA_SCHEMES,
    AES_128_CBC_SHA1
);
srp_suite!(
    /// `TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA` (RFC 5054 §2.7): an RSA
    /// certificate signs the ServerKeyExchange.
    TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA,
    TLS12_RSA_SCHEMES,
    AES_256_CBC_SHA1
);

/// The four SRP suites, SRP_RSA first, AES-256 before AES-128 within each.
/// Not part of any default list.
pub static ALL_SRP_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA,
    TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
    TLS_SRP_SHA_WITH_AES_256_CBC_SHA,
    TLS_SRP_SHA_WITH_AES_128_CBC_SHA,
];
