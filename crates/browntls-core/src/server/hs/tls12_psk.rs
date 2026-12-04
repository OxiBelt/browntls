//! Whether a server may choose a TLS 1.2 PSK cipher suite (RFC 4279,
//! RFC 5489); see [`crate::psk::tls12`].

use crate::enums::ProtocolVersion;
use crate::msgs::handshake::ClientHelloPayload;
use crate::server::server_conn::ServerConfig;

/// Whether TLS 1.2 is being negotiated, keys are configured, and the
/// client offered one of our PSK suites.
pub(super) fn possible(
    config: &ServerConfig,
    client_hello: &ClientHelloPayload,
    version: ProtocolVersion,
) -> bool {
    version == ProtocolVersion::TLSv1_2
        && configured(config)
        && config
            .provider
            .cipher_suites
            .iter()
            .any(|ours| ours.is_tls12_psk() && client_hello.cipher_suites.contains(&ours.suite()))
}

#[cfg(feature = "tls12")]
fn configured(config: &ServerConfig) -> bool {
    config.tls12_psks.is_some()
}

#[cfg(not(feature = "tls12"))]
fn configured(_: &ServerConfig) -> bool {
    false
}
