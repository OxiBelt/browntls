//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5487, RFC 5489, RFC 6655,
//! RFC 7905, RFC 8442), which [`ALL_CIPHER_SUITES`](super::ALL_CIPHER_SUITES)
//! leaves out: see [`TLS12_PSK_CIPHER_SUITES`].
//!
//! The `PSK` suites take their keys from the pre-shared key alone; the
//! `ECDHE_PSK` suites add an ephemeral ECDH exchange, and so forward
//! secrecy. The `DHE_PSK` and `RSA_PSK` suites of the same RFCs are not
//! implemented (RFC 10015 forbids them), nor are the `NULL` ones (RFC 9325
//! §4.1).

use super::tls12::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use super::tls12_cbc::{
    AES_128_CBC_SHA1, AES_128_CBC_SHA256, AES_256_CBC_SHA1, AES_256_CBC_SHA384,
    CBC_CONFIDENTIALITY_LIMIT,
};
use super::tls12_ccm::{
    AES_128_CCM, AES_128_CCM_8, AES_256_CCM, AES_256_CCM_8, CCM_CONFIDENTIALITY_LIMIT,
};
use super::{hash, prf};
use crate::crypto::KeyExchangeAlgorithm;
use crate::crypto::cipher::Tls12RecordProtection;
use crate::enums::CipherSuite;
use crate::suites::{CipherSuiteCommon, SupportedCipherSuite};
use crate::tls12::{Tls12CipherSuite, Tls12PskKeyExchange};

/// Records under one AES-GCM key (RFC 9846 §5.5, as for the other TLS 1.2
/// AES-GCM suites).
const GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 24;

/// ChaCha20-Poly1305 has no practical record limit (RFC 9846 §5.5), as for
/// the other ChaCha20-Poly1305 suites.
const CHACHA_CONFIDENTIALITY_LIMIT: u64 = u64::MAX;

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
    /// `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905 §2).
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    EcdhePsk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(CHACHA20_POLY1305),
    CHACHA_CONFIDENTIALITY_LIMIT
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
    /// `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905 §2); no forward
    /// secrecy.
    TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(CHACHA20_POLY1305),
    CHACHA_CONFIDENTIALITY_LIMIT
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
// RFC 6655 §4: the AES-CCM `PSK` suites use the SHA-256 PRF, also with
// AES-256.
psk_suite!(
    /// `TLS_PSK_WITH_AES_256_CCM` (RFC 6655 §4); no forward secrecy.
    TLS_PSK_WITH_AES_256_CCM,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_256_CCM),
    CCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_128_CCM` (RFC 6655 §4); no forward secrecy.
    TLS_PSK_WITH_AES_128_CCM,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_CCM),
    CCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_256_CCM_8` (RFC 6655 §4); no forward secrecy, and
    /// a 64-bit tag: a key accepts at most 2^7 failed authentications (RFC
    /// 9147 Appendix B.3), and its keys cannot be exported for kernel TLS.
    TLS_PSK_WITH_AES_256_CCM_8,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_256_CCM_8),
    CCM_CONFIDENTIALITY_LIMIT
);
psk_suite!(
    /// `TLS_PSK_WITH_AES_128_CCM_8` (RFC 6655 §4); no forward secrecy, and
    /// a 64-bit tag, as `TLS_PSK_WITH_AES_256_CCM_8`.
    TLS_PSK_WITH_AES_128_CCM_8,
    Psk,
    SHA256_IMPL,
    PRF_SHA256_IMPL,
    Aead(AES_128_CCM_8),
    CCM_CONFIDENTIALITY_LIMIT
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

/// The TLS 1.2 cipher suites authenticated by a pre-shared key instead of a
/// certificate, in preference order; in no default list.
///
/// To use them, add them to the provider's `cipher_suites` and configure
/// keys: [`ClientConfig::tls12_psks`](crate::ClientConfig::tls12_psks),
/// [`ServerConfig::tls12_psks`](crate::ServerConfig::tls12_psks). See
/// [`crate::psk::tls12`].
///
/// The `ECDHE_PSK` suites (RFC 5489, RFC 7905, RFC 8442) come first:
/// AES-GCM and ChaCha20-Poly1305, then the non-preferred AES-CCM and AES-CBC
/// tier. The `PSK` suites (RFC 5487, RFC 6655, RFC 7905) follow in the same
/// order; they lack forward secrecy, and a browntls server picks them only
/// when nothing else is shared ([`CipherSuite::lacks_forward_secrecy`]). The
/// AES-CCM-8 suites have a 64-bit tag, and their keys, the AES-256-CCM and
/// the AES-CBC suites' keys cannot be exported for kernel TLS.
///
/// [`CipherSuite::lacks_forward_secrecy`]: crate::CipherSuite::lacks_forward_secrecy
pub static TLS12_PSK_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256,
    TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256,
    TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA,
    TLS_PSK_WITH_AES_256_GCM_SHA384,
    TLS_PSK_WITH_AES_128_GCM_SHA256,
    TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    TLS_PSK_WITH_AES_256_CCM,
    TLS_PSK_WITH_AES_128_CCM,
    TLS_PSK_WITH_AES_256_CCM_8,
    TLS_PSK_WITH_AES_128_CCM_8,
    TLS_PSK_WITH_AES_256_CBC_SHA384,
    TLS_PSK_WITH_AES_128_CBC_SHA256,
];
