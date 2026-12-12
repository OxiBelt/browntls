//! Restricted configuration for the authenticated ECH split DTLS tunnel.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use browntls_pki::{CertificateDer, DnsName, PrivateKeyDer, ServerName};

use super::tunnel::{Authentication, TUNNEL_ALPN};
use crate::client::Resumption;
use crate::crypto::{CryptoProvider, hash::HashAlgorithm};
use crate::dtls::Versions;
use crate::error::Error;
use crate::psk::{ExternalPsk, ResolvesExternalPsk};
use crate::server::ProducesTickets;
use crate::{ClientConfig, RootCertStore, ServerConfig, server};

const MIN_PSK_LEN: usize = 32;

/// Client-side configuration for one authenticated tunnel association.
///
/// Its debug representation omits configuration details, including PSK
/// material and identities.
pub struct BackendTunnelClientConfig {
    pub(super) config: Arc<ClientConfig>,
    pub(super) name: ServerName<'static>,
    pub(super) authentication: Authentication,
    pub(super) versions: Versions,
}

impl fmt::Debug for BackendTunnelClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackendTunnelClientConfig { .. }")
    }
}

impl BackendTunnelClientConfig {
    /// Builds a client using a dedicated external PSK and DNS name binding.
    pub fn with_psk(
        provider: Arc<CryptoProvider>,
        relay_name: DnsName<'static>,
        identity: Vec<u8>,
        mut key: Vec<u8>,
    ) -> Result<Self, Error> {
        check_psk(&identity, &mut key)?;
        let psk = Arc::new(
            ExternalPsk::new(identity.clone(), key, HashAlgorithm::SHA256)?
                .with_server_name(relay_name.clone())
                .with_alpn_protocol(TUNNEL_ALPN.to_vec()),
        );
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_tls13_only()?
            .with_root_certificates(Arc::new(RootCertStore::empty()))
            .with_no_client_auth();
        config.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
        config.external_psks = vec![psk];
        config.require_external_psk = true;
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        config.ech_mode = None;
        Ok(Self {
            config: Arc::new(config),
            name: relay_name.into(),
            authentication: Authentication::Psk(vec![identity]),
            versions: Versions::V1_3,
        })
    }

    /// Builds a client that verifies the server and presents its own
    /// certificate, using WebPKI roots for server verification.
    pub fn with_mutual_certificate(
        provider: Arc<CryptoProvider>,
        relay_name: DnsName<'static>,
        server_roots: RootCertStore,
        client_chain: Vec<CertificateDer<'static>>,
        client_key: PrivateKeyDer<'static>,
    ) -> Result<Self, Error> {
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_tls13_only()?
            .with_root_certificates(Arc::new(server_roots))
            .with_client_auth_cert(client_chain, client_key)?;
        configure_client(&mut config);
        Ok(Self {
            config: Arc::new(config),
            name: relay_name.into(),
            authentication: Authentication::MutualCertificate,
            versions: Versions::V1_3,
        })
    }
}

/// Server-side configuration for one authenticated tunnel listener.
///
/// Its debug representation omits configuration details, including PSK
/// material and identities.
pub struct BackendTunnelServerConfig {
    pub(super) config: Arc<ServerConfig>,
    pub(super) relay_name: DnsName<'static>,
    pub(super) authentication: Authentication,
    pub(super) versions: Versions,
}

impl fmt::Debug for BackendTunnelServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackendTunnelServerConfig { .. }")
    }
}

impl BackendTunnelServerConfig {
    /// Builds a PSK-only server with accepted PSK identities for key rotation.
    pub fn with_psks(
        provider: Arc<CryptoProvider>,
        relay_name: DnsName<'static>,
        credentials: Vec<(Vec<u8>, Vec<u8>)>,
        cookie_sealer: Arc<dyn ProducesTickets>,
    ) -> Result<Self, Error> {
        check_cookie_sealer(&cookie_sealer)?;
        if credentials.is_empty() {
            return Err(Error::general("ECH split tunnel requires a PSK"));
        }
        let mut accepted_identities = Vec::with_capacity(credentials.len());
        let mut psks = Vec::with_capacity(credentials.len());
        for (identity, mut key) in credentials {
            check_psk(&identity, &mut key)?;
            if accepted_identities.iter().any(|known| known == &identity) {
                crate::crypto::zeroize_vec(&mut key);
                return Err(Error::general(
                    "ECH split tunnel PSK identities must be unique",
                ));
            }
            accepted_identities.push(identity.clone());
            psks.push(Arc::new(
                ExternalPsk::new(identity, key, HashAlgorithm::SHA256)?
                    .with_server_name(relay_name.clone())
                    .with_alpn_protocol(TUNNEL_ALPN.to_vec()),
            ));
        }
        let resolver: Arc<dyn ResolvesExternalPsk> = Arc::new(psks);
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_tls13_only()?
            .with_no_client_auth()
            .with_external_psks_only(resolver);
        configure_server(&mut config, cookie_sealer);
        config.require_external_psk = true;
        Ok(Self {
            config: Arc::new(config),
            relay_name,
            authentication: Authentication::Psk(accepted_identities),
            versions: Versions::V1_3,
        })
    }

    /// Builds a certificate server that requires and verifies client
    /// certificates against `client_roots`.
    pub fn with_mutual_certificate(
        provider: Arc<CryptoProvider>,
        relay_name: DnsName<'static>,
        client_roots: RootCertStore,
        server_chain: Vec<CertificateDer<'static>>,
        server_key: PrivateKeyDer<'static>,
        cookie_sealer: Arc<dyn ProducesTickets>,
    ) -> Result<Self, Error> {
        check_cookie_sealer(&cookie_sealer)?;
        let verifier = server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .map_err(|_| Error::general("could not build tunnel client certificate verifier"))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_tls13_only()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_key)?;
        configure_server(&mut config, cookie_sealer);
        Ok(Self {
            config: Arc::new(config),
            relay_name,
            authentication: Authentication::MutualCertificate,
            versions: Versions::V1_3,
        })
    }
}

fn check_psk(identity: &[u8], key: &mut Vec<u8>) -> Result<(), Error> {
    if identity.is_empty() {
        crate::crypto::zeroize_vec(key);
        return Err(Error::general("ECH split tunnel PSK identity is empty"));
    }
    if key.len() < MIN_PSK_LEN {
        crate::crypto::zeroize_vec(key);
        return Err(Error::general(
            "ECH split tunnel PSK must contain at least 32 bytes",
        ));
    }
    Ok(())
}

fn check_cookie_sealer(sealer: &Arc<dyn ProducesTickets>) -> Result<(), Error> {
    if !sealer.enabled() {
        return Err(Error::general(
            "ECH split tunnel requires an enabled DTLS cookie sealer",
        ));
    }
    Ok(())
}

fn configure_client(config: &mut ClientConfig) {
    config.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.ech_mode = None;
}

fn configure_server(config: &mut ServerConfig, cookie_sealer: Arc<dyn ProducesTickets>) {
    config.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.ech = None;
    config.ech_backend = false;
    config.hello_retry_cookies = Some(cookie_sealer);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_or_empty_psk_material() {
        assert!(check_psk(b"opaque", &mut vec![7; MIN_PSK_LEN - 1]).is_err());
        assert!(check_psk(b"", &mut vec![7; MIN_PSK_LEN]).is_err());
        assert!(check_psk(b"opaque", &mut vec![7; MIN_PSK_LEN]).is_ok());
    }
}
