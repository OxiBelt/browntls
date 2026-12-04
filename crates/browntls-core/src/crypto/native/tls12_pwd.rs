//! The RFC 8492 TLS-PWD cipher suites (`TLS_ECCPWD_WITH_*`): the dragonfly
//! password exchange over P-256, P-384 or P-521 with AES-GCM (RFC 5288) or
//! AES-CCM with a 16-byte tag (RFC 6655) record protection. The suite's
//! hash is also TLS-PWD's random function `H` and the PRF of its password
//! element derivation (RFC 8492 §5).
//!
//! The suites are in no default list: add them to a provider's
//! `cipher_suites` and configure TLS-PWD ([`crate::pwd`]). They are TLS 1.2
//! only, send no Certificate and sign nothing; the password authenticates
//! both sides through the Finished messages. The AES-CCM records are those
//! of the RFC 8442 suites; kernel TLS offload takes AES-128-CCM keys, but
//! has no AES-256-CCM.

use super::tls12::{AES_128_GCM, AES_256_GCM};
use super::tls12_ccm::{AES_128_CCM, AES_256_CCM, CCM_CONFIDENTIALITY_LIMIT};
use super::{hash, prf};
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12RecordProtection;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::Tls12CipherSuite;

macro_rules! pwd_suite {
    ($(#[$m:meta])* $name:ident, $hash:ident, $prf:ident, $aead:ident, $limit:expr) => {
        $(#[$m])*
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &hash::$hash,
                confidentiality_limit: $limit,
            },
            kx: KeyExchangeAlgorithm::ECCPWD,
            sign: &[],
            prf_provider: &prf::$prf,
            record: Tls12RecordProtection::Aead(&$aead),
            psk: None,
        });
    };
}

pwd_suite!(
    /// `TLS_ECCPWD_WITH_AES_128_GCM_SHA256` (RFC 8492 §5, mandatory).
    TLS_ECCPWD_WITH_AES_128_GCM_SHA256,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    AES_128_GCM,
    1 << 24
);
pwd_suite!(
    /// `TLS_ECCPWD_WITH_AES_256_GCM_SHA384` (RFC 8492 §5).
    TLS_ECCPWD_WITH_AES_256_GCM_SHA384,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    AES_256_GCM,
    1 << 24
);
pwd_suite!(
    /// `TLS_ECCPWD_WITH_AES_128_CCM_SHA256` (RFC 8492 §5).
    TLS_ECCPWD_WITH_AES_128_CCM_SHA256,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    AES_128_CCM,
    CCM_CONFIDENTIALITY_LIMIT
);
pwd_suite!(
    /// `TLS_ECCPWD_WITH_AES_256_CCM_SHA384` (RFC 8492 §5).
    TLS_ECCPWD_WITH_AES_256_CCM_SHA384,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    AES_256_CCM,
    CCM_CONFIDENTIALITY_LIMIT
);

/// The four TLS-PWD suites, AES-GCM before AES-CCM and AES-256 before
/// AES-128 within each. Not part of any default list.
pub static ALL_PWD_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS_ECCPWD_WITH_AES_256_GCM_SHA384,
    TLS_ECCPWD_WITH_AES_128_GCM_SHA256,
    TLS_ECCPWD_WITH_AES_256_CCM_SHA384,
    TLS_ECCPWD_WITH_AES_128_CCM_SHA256,
];
