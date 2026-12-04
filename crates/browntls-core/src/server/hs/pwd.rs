//! Cipher suite selection with TLS-PWD (RFC 8492): when the server may
//! choose a TLS-PWD suite, which needs no certificate, no
//! `signature_algorithms` and no key exchange group of the provider.

use super::super::server_conn::ServerConfig;
use crate::enums::ProtocolVersion;
use crate::msgs::handshake::ClientHelloPayload;
use crate::suites::SupportedCipherSuite;

/// Whether `suite` is one of the TLS-PWD suites.
pub(super) fn is_pwd(suite: &SupportedCipherSuite) -> bool {
    match suite {
        #[cfg(feature = "tls12")]
        SupportedCipherSuite::Tls12(suite) => {
            suite.kx == crate::crypto::KeyExchangeAlgorithm::ECCPWD
        }
        SupportedCipherSuite::Tls13(_) => false,
    }
}

/// Whether a TLS-PWD suite may be selected: TLS 1.2 over TLS (not DTLS or
/// QUIC), a server with a TLS-PWD configuration and a group the client
/// lists, and a client that names itself (`pwd_clear` or `pwd_protect`)
/// and offers one of the provider's TLS-PWD suites. Always false without
/// TLS-PWD support.
pub(super) fn possible(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    version: ProtocolVersion,
    stream_tls: bool,
) -> bool {
    #[cfg(all(feature = "tls12", feature = "native"))]
    {
        let exts = &client_hello.extensions;
        version == ProtocolVersion::TLSv1_2
            && stream_tls
            && (exts.pwd_protect.is_some() || exts.pwd_clear.is_some())
            && config.pwd.as_ref().is_some_and(|pwd| {
                crate::pwd::choose_curve(pwd, client_hello.named_groups()).is_some()
            })
            && config
                .provider
                .cipher_suites
                .iter()
                .any(|s| is_pwd(s) && client_hello.cipher_suites.contains(&s.suite()))
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    {
        let _ = (config, client_hello, version, stream_tls);
        false
    }
}

/// Whether `suite`, a TLS-PWD one, is selectable: only when [`possible`].
/// A TLS-PWD server has no certificate and sends no CertificateRequest
/// (RFC 5246 §7.4.4), so a configuration that requires client
/// certificates never selects one.
pub(super) fn suite_allowed(config: &ServerConfig, possible: bool) -> bool {
    possible && !config.verifier.client_auth_mandatory()
}
