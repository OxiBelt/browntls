//! Common TLS, DTLS and QUIC server construction, and the post-handshake
//! client authentication request shared by the connection APIs.

use alloc::boxed::Box;

use super::super::hs;
use super::resolve_config::ResolveConfig;
use super::{ServerConfig, ServerConnectionData};
use crate::common_state::{CommonState, Side};
use crate::conn::ConnectionCore;
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::sync::Arc;

impl ConnectionCore<ServerConnectionData> {
    pub(crate) fn for_server(config: Arc<ServerConfig>) -> Result<Self, Error> {
        Self::for_server_with(config, None, None)
    }

    /// Queues a post-handshake CertificateRequest (RFC 9846 §4.7.2); the
    /// body of the buffered and unbuffered `request_client_auth`.
    pub(crate) fn request_client_auth(&mut self) -> Result<(), Error> {
        if self.common_state.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        if !self.common_state.is_tls13() {
            return Err(Error::General(
                "post-handshake client authentication requires TLS 1.3".into(),
            ));
        }
        let state = match &mut self.state {
            Ok(state) => state,
            Err(err) => return Err(err.clone()),
        };
        // A record whose encryption failed has used up its sequence number;
        // nothing may follow it.
        if self.common_state.encrypt_failed {
            return Err(Error::EncryptError);
        }
        // RFC 9846 §6.1: the client sends nothing after its close_notify,
        // and we would process nothing it sent, so a request would never be
        // answered.
        if self.common_state.has_received_close_notify {
            return Err(Error::General(
                "cannot request client authentication after the client's close_notify".into(),
            ));
        }
        let mut cx = crate::conn::Context {
            common: &mut self.common_state,
            data: &mut self.data,
        };
        state.request_client_auth(&mut cx)
    }

    /// A QUIC server (RFC 9001): TLS 1.3 only, with a QUIC-capable suite,
    /// and 0-RTT announced only with the sentinel size (§4.6.1).
    pub(crate) fn for_quic_server(
        config: Arc<ServerConfig>,
        quic: crate::quic::Quic,
    ) -> Result<Self, Error> {
        Self::check_quic_server_config(&config)?;
        Self::for_server_with(config, Some(quic), None)
    }

    /// What a QUIC server needs of its configuration (RFC 9001): TLS 1.3, a
    /// QUIC-capable suite, and `max_early_data_size` 0 or `u32::MAX`
    /// (§4.6.1). Checked when a `quic::ServerConnection` is created and
    /// when a `quic::Accepted` gets its configuration.
    pub(crate) fn check_quic_server_config(config: &ServerConfig) -> Result<(), Error> {
        if !config.supports_version(ProtocolVersion::TLSv1_3) {
            return Err(Error::General(
                "TLS 1.3 support is required for QUIC".into(),
            ));
        }
        if !config
            .provider
            .cipher_suites
            .iter()
            .any(|cs| cs.usable_for_quic())
        {
            return Err(Error::General(
                "no cipher suite of the configuration is usable with QUIC".into(),
            ));
        }
        #[cfg(feature = "quic-extended-key-update")]
        if config.extended_key_update {
            crate::quic::eku::check_groups(config.kx_groups())?;
        }
        if config.max_early_data_size != 0 && config.max_early_data_size != u32::MAX {
            return Err(Error::General(
                "QUIC servers must set max_early_data_size to 0 or u32::MAX".into(),
            ));
        }
        Ok(())
    }

    /// A DTLS server (RFC 9147, and RFC 6347 with `tls12`): a version that
    /// both the configuration and the endpoint policy `dtls` allow, a
    /// cipher suite usable with it, and a cookie sealer when `dtls`
    /// requires cookies. Encrypted Client Hello is supported in shared mode
    /// and as the back-end server of split mode. With a configuration
    /// resolver in `dtls`, `config` is only the default one: the first
    /// ClientHello decides which one the handshake uses.
    pub(crate) fn for_dtls_server(
        config: Arc<ServerConfig>,
        dtls: crate::dtls::Dtls,
    ) -> Result<Self, Error> {
        Self::check_dtls_server_config(&config, &dtls)?;
        let resolving = dtls.config_resolver().map(|resolver| {
            let cookies = dtls
                .require_cookie()
                .then(|| config.hello_retry_cookies.clone())
                .flatten();
            ResolveConfig::new(resolver, cookies)
        });
        let mut core = Self::for_server_with(config, None, Some(dtls))?;
        if let Some(state) = resolving {
            core.state = Ok(Box::new(state));
        }
        Ok(core)
    }

    /// What a DTLS server needs of its configuration under the settings in
    /// `dtls`. Checked when a `dtls::ServerConnection` is created and when
    /// its resolver returns a configuration.
    pub(super) fn check_dtls_server_config(
        config: &ServerConfig,
        dtls: &crate::dtls::Dtls,
    ) -> Result<(), Error> {
        if ![ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2]
            .iter()
            .any(|v| dtls.allows(*v) && config.supports_version(*v))
        {
            return Err(Error::General(
                "no configured version matches the DTLS endpoint policy".into(),
            ));
        }
        if !config.provider.cipher_suites.iter().any(|cs| {
            cs.usable_for_dtls()
                && dtls.allows(cs.version().version)
                && config.supports_version(cs.version().version)
        }) {
            return Err(Error::General(
                "no cipher suite of the configuration is usable with the DTLS endpoint policy"
                    .into(),
            ));
        }
        if dtls.require_cookie() && config.hello_retry_cookies.is_none() {
            return Err(Error::General(
                "DTLS servers that require cookies need hello_retry_cookies".into(),
            ));
        }
        Ok(())
    }

    fn for_server_with(
        config: Arc<ServerConfig>,
        quic: Option<crate::quic::Quic>,
        dtls: Option<crate::dtls::Dtls>,
    ) -> Result<Self, Error> {
        let mut common = CommonState::new(Side::Server);
        common.quic = quic.map(Box::new);
        common.dtls = dtls.map(Box::new);
        config.apply_to(&mut common)?;
        Ok(Self::new(
            Box::new(hs::ExpectClientHello::new(config)),
            ServerConnectionData::default(),
            common,
        ))
    }
}
