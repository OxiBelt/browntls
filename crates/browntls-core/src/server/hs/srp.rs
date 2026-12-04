//! Cipher suite selection with SRP (RFC 5054): when the server may choose
//! an SRP suite, which need no key exchange group and, for plain SRP, no
//! certificate.

use super::super::server_conn::ServerConfig;
#[cfg(feature = "tls12")]
use crate::crypto::KeyExchangeAlgorithm;
use alloc::vec::Vec;

use crate::enums::ProtocolVersion;
use crate::msgs::handshake::ClientHelloPayload;
use crate::suites::SupportedCipherSuite;

/// Whether `suite` is one of the SRP suites.
pub(super) fn is_srp(suite: &SupportedCipherSuite) -> bool {
    match suite {
        #[cfg(feature = "tls12")]
        SupportedCipherSuite::Tls12(suite) => suite.kx == KeyExchangeAlgorithm::SRP,
        SupportedCipherSuite::Tls13(_) => false,
    }
}

/// Whether `suite` is SRP without a certificate (RFC 5054 §2.7).
pub(super) fn is_plain(suite: &SupportedCipherSuite) -> bool {
    match suite {
        #[cfg(feature = "tls12")]
        SupportedCipherSuite::Tls12(suite) => {
            suite.kx == KeyExchangeAlgorithm::SRP && suite.sign.is_empty()
        }
        SupportedCipherSuite::Tls13(_) => false,
    }
}

/// Whether an SRP suite may be selected: TLS 1.2 over TLS (not DTLS or
/// QUIC), a server with an SRP configuration, and a client that offers
/// one of the provider's SRP suites. Always false without SRP support.
pub(super) fn possible(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    version: ProtocolVersion,
    stream_tls: bool,
) -> bool {
    #[cfg(all(feature = "tls12", feature = "native"))]
    {
        version == ProtocolVersion::TLSv1_2
            && stream_tls
            && config.srp.is_some()
            && config
                .provider
                .cipher_suites
                .iter()
                .any(|s| is_srp(s) && client_hello.cipher_suites.contains(&s.suite()))
    }
    #[cfg(not(all(feature = "tls12", feature = "native")))]
    {
        let _ = (config, client_hello, version, stream_tls);
        false
    }
}

/// Whether `suite` is selectable: an SRP suite only when [`possible`] (and
/// with a certificate unless plain), a TLS 1.2 suite of another kind only
/// with a certificate. TLS 1.3 suites are unaffected. A plain SRP server
/// sends no CertificateRequest (RFC 5246 §7.4.4), so a configuration that
/// requires client certificates never selects a plain SRP suite.
pub(super) fn suite_allowed(
    config: &ServerConfig,
    suite: &SupportedCipherSuite,
    possible: bool,
    has_cert: bool,
) -> bool {
    if is_plain(suite) {
        possible && !config.verifier.client_auth_mandatory()
    } else if is_srp(suite) {
        possible && has_cert
    } else {
        has_cert || suite.version().version != ProtocolVersion::TLSv1_2
    }
}

/// RFC 5054 §2.5.1.2: a client that offers SRP suites without the `srp`
/// extension gets `unknown_psk_identity` only if the server would select
/// an SRP suite. Without the extension the SRP suites are dropped whenever
/// another suite remains, whatever the client's order or the tiers.
pub(super) fn without_extension(
    suitable: &mut Vec<SupportedCipherSuite>,
    client_hello: &ClientHelloPayload,
) {
    if client_hello.extensions.srp.is_none() && suitable.iter().any(|s| !is_srp(s)) {
        suitable.retain(|s| !is_srp(s));
    }
}
