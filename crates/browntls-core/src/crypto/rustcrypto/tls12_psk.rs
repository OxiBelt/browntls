//! The TLS 1.2 PSK cipher suites with AES-GCM (RFC 5487 §2, RFC 8442 §3)
//! and ChaCha20-Poly1305 (RFC 7905 §2), which
//! [`ALL_CIPHER_SUITES`](super::ALL_CIPHER_SUITES) leaves out: see
//! [`TLS12_PSK_CIPHER_SUITES`](super::TLS12_PSK_CIPHER_SUITES). The AES-CCM
//! and AES-CBC PSK suites are in the native provider only.

use super::tls12::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use super::{hash, hmac};
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12RecordProtection;
use crate::crypto::tls12::PrfUsingHmac;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::{Tls12CipherSuite, Tls12PskKeyExchange};

/// Records under one AES-GCM key (RFC 9846 §5.5).
const GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 24;

/// ChaCha20-Poly1305 has no practical record limit (RFC 9846 §5.5).
const CHACHA_CONFIDENTIALITY_LIMIT: u64 = u64::MAX;

macro_rules! psk_suite {
    ($(#[$m:meta])* $name:ident, $psk:ident, $hash:ident, $hmac:ident, $alg:ident, $limit:expr) => {
        $(#[$m])*
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &hash::$hash,
                confidentiality_limit: $limit,
            },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: &[],
            prf_provider: &PrfUsingHmac(&hmac::$hmac),
            record: Tls12RecordProtection::Aead(&$alg),
            psk: Some(Tls12PskKeyExchange::$psk),
        });
    };
}

psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384` (RFC 8442 §3).
    TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
    EcdhePsk,
    SHA384,
    HMAC_SHA384,
    AES_256_GCM,
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905 §2).
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    EcdhePsk,
    SHA256,
    HMAC_SHA256,
    CHACHA20_POLY1305,
    CHACHA_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256` (RFC 8442 §3).
    TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
    EcdhePsk,
    SHA256,
    HMAC_SHA256,
    AES_128_GCM,
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_256_GCM_SHA384` (RFC 5487 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_256_GCM_SHA384,
    Psk,
    SHA384,
    HMAC_SHA384,
    AES_256_GCM,
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    Psk,
    SHA256,
    HMAC_SHA256,
    CHACHA20_POLY1305,
    CHACHA_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_128_GCM_SHA256` (RFC 5487 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_128_GCM_SHA256,
    Psk,
    SHA256,
    HMAC_SHA256,
    AES_128_GCM,
    GCM_CONFIDENTIALITY_LIMIT
);
