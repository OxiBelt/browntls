//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5487, RFC 5489, RFC 8442),
//! which [`ALL_CIPHER_SUITES`](super::ALL_CIPHER_SUITES) leaves out: see
//! [`TLS12_PSK_CIPHER_SUITES`](super::TLS12_PSK_CIPHER_SUITES).
//!
//! The `PSK` suites take their keys from the pre-shared key alone; the
//! `ECDHE_PSK` suites add an ephemeral ECDH exchange, and so forward
//! secrecy. The `DHE_PSK` and `RSA_PSK` suites of the same RFCs are not
//! implemented (RFC 10015 forbids them), nor are the `NULL` ones (RFC 9325
//! §4.1).

use super::tls12::{AES_128_GCM, AES_256_GCM};
use super::tls12_cbc::{
    AES_128_CBC_SHA1, AES_128_CBC_SHA256, AES_256_CBC_SHA1, AES_256_CBC_SHA384,
    CBC_CONFIDENTIALITY_LIMIT,
};
use super::tls12_ccm::{AES_128_CCM, AES_128_CCM_8, CCM_CONFIDENTIALITY_LIMIT};
use super::{hash, prf};
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12RecordProtection;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::{Tls12CipherSuite, Tls12PskKeyExchange};

/// Records under one AES-GCM key (RFC 9846 §5.5, as for the other TLS 1.2
/// AES-GCM suites).
const GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 24;

macro_rules! psk_suite {
    (
        $(#[$m:meta])* $name:ident, $psk:ident, $hash:ident, $prf:ident,
        $record:ident($alg:ident), $limit:expr
    ) => {
        $(#[$m])*
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &hash::$hash,
                confidentiality_limit: $limit,
            },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: &[],
            prf_provider: &prf::$prf,
            record: Tls12RecordProtection::$record(&$alg),
            psk: Some(Tls12PskKeyExchange::$psk),
        });
    };
}

psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384` (RFC 8442 §3).
    TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
    EcdhePsk,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    Aead(AES_256_GCM),
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256` (RFC 8442 §3).
    TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_GCM),
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256` (RFC 8442 §3).
    TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_CCM),
    CCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256` (RFC 8442 §3), with a
    /// 64-bit tag: a key accepts at most 2^7 failed authentications (RFC
    /// 9147 Appendix B.3), and its keys cannot be exported for kernel TLS.
    TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_CCM_8),
    CCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384` (RFC 5489 §3.2).
    TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384,
    EcdhePsk,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    BlockCipher(AES_256_CBC_SHA384),
    CBC_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256` (RFC 5489 §3.2).
    TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    BlockCipher(AES_128_CBC_SHA256),
    CBC_CONFIDENTIALITY_LIMIT
);
// RFC 5246 §5: suites that name no PRF hash use the SHA-256 PRF.
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA` (RFC 5489 §3.1); SHA-1 serves as
    /// the record HMAC only (RFC 9155).
    TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    BlockCipher(AES_256_CBC_SHA1),
    CBC_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA` (RFC 5489 §3.1); SHA-1 serves as
    /// the record HMAC only (RFC 9155).
    TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    BlockCipher(AES_128_CBC_SHA1),
    CBC_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_256_GCM_SHA384` (RFC 5487 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_256_GCM_SHA384,
    Psk,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    Aead(AES_256_GCM),
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_128_GCM_SHA256` (RFC 5487 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_128_GCM_SHA256,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_GCM),
    GCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_256_CBC_SHA384` (RFC 5487 §3.1); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_256_CBC_SHA384,
    Psk,
    SHA384_IMPL,
    PRF_SHA384_IMPL,
    BlockCipher(AES_256_CBC_SHA384),
    CBC_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_128_CBC_SHA256` (RFC 5487 §3.1); no forward
    /// secrecy.
    TLS_PSK_WITH_AES_128_CBC_SHA256,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    BlockCipher(AES_128_CBC_SHA256),
    CBC_CONFIDENTIALITY_LIMIT
);
