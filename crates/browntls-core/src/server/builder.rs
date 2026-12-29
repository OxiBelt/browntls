//! The server half of the configuration builder.

use alloc::vec::Vec;
use core::marker::PhantomData;

use browntls_pki::{CertificateDer, PrivateKeyDer};

use super::{ResolvesServerCert, ServerConfig, handy};
use crate::builder::{ConfigBuilder, WantsVerifier};
use crate::error::Error;
use crate::key_log::NoKeyLog;
use crate::psk::ResolvesExternalPsk;
use crate::sign::{CertifiedKey, SingleCertAndKey};
use crate::sync::Arc;
use crate::verify::{ClientCertVerifier, NoClientAuth};
use crate::{compress, versions};

impl ConfigBuilder<ServerConfig, WantsVerifier> {
    /// Authenticates clients with `client_cert_verifier`.
    pub fn with_client_cert_verifier(
        self,
        client_cert_verifier: Arc<dyn ClientCertVerifier>,
    ) -> ConfigBuilder<ServerConfig, WantsServerCert> {
        ConfigBuilder {
            state: WantsServerCert {
                versions: self.state.versions,
                verifier: client_cert_verifier,
            },
            provider: self.provider,
            time_provider: self.time_provider,
            side: PhantomData,
        }
    }

    /// Does not ask clients for certificates.
    pub fn with_no_client_auth(self) -> ConfigBuilder<ServerConfig, WantsServerCert> {
        self.with_client_cert_verifier(Arc::new(NoClientAuth))
    }
}

/// The builder is waiting for the server's certificate.
#[derive(Clone)]
pub struct WantsServerCert {
    versions: versions::EnabledVersions,
    verifier: Arc<dyn ClientCertVerifier>,
}

impl core::fmt::Debug for WantsServerCert {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WantsServerCert")
            .field("versions", &self.versions)
            .finish_non_exhaustive()
    }
}

impl ConfigBuilder<ServerConfig, WantsServerCert> {
    /// Serves one certificate chain with `key_der`.
    pub fn with_single_cert(
        self,
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<ServerConfig, Error> {
        let certified_key = CertifiedKey::from_der(cert_chain, key_der, self.crypto_provider())?;
        Ok(self.with_single_certified_key(certified_key))
    }

    /// Uses a fixed certified key, including any attached credentials.
    pub fn with_single_certified_key(self, certified_key: CertifiedKey) -> ServerConfig {
        self.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)))
    }

    /// Like [`Self::with_single_cert`], stapling `ocsp` when clients ask.
    pub fn with_single_cert_with_ocsp(
        self,
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
        ocsp: Vec<u8>,
    ) -> Result<ServerConfig, Error> {
        let mut certified_key =
            CertifiedKey::from_der(cert_chain, key_der, self.crypto_provider())?;
        if !ocsp.is_empty() {
            certified_key.ocsp = Some(ocsp);
        }
        Ok(self.with_single_certified_key(certified_key))
    }

    /// Picks the certificate per connection with `cert_resolver`.
    pub fn with_cert_resolver(self, cert_resolver: Arc<dyn ResolvesServerCert>) -> ServerConfig {
        let require_ems = self.provider.fips();
        ServerConfig {
            provider: self.provider,
            verifier: self.state.verifier,
            cert_resolver,
            ignore_client_order: false,
            max_fragment_size: None,
            #[cfg(feature = "std")]
            session_storage: handy::ServerSessionMemoryCache::new(256),
            #[cfg(not(feature = "std"))]
            session_storage: Arc::new(handy::NoServerSessionStorage {}),
            ticketer: Arc::new(handy::NeverProducesTickets {}),
            #[cfg(feature = "tls12")]
            dtls12_ticketer: Arc::new(handy::NeverProducesTickets {}),
            #[cfg(feature = "tls12")]
            dtls12_resumption_context: None,
            alpn_protocols: Vec::new(),
            versions: self.state.versions,
            key_log: Arc::new(NoKeyLog {}),
            enable_secret_extraction: false,
            max_early_data_size: 0,
            send_half_rtt_data: false,
            send_tls13_tickets: 2,
            #[cfg(feature = "quic-extended-key-update")]
            extended_key_update: false,
            request_client_auth_after_handshake: false,
            hello_retry_cookies: None,
            require_ems,
            allow_mac_then_encrypt: false,
            time_provider: self.time_provider,
            cert_compressors: compress::default_cert_compressors().to_vec(),
            cert_compression_cache: Arc::new(compress::CompressionCache::default()),
            cert_decompressors: compress::default_cert_decompressors().to_vec(),
            cert_decompression_limit: compress::MAX_DECOMPRESSED_CERTIFICATE_SIZE,
            #[cfg(feature = "zstd")]
            cert_zstd_decompression_limits: compress::ZstdDecompressionLimits::default(),
            external_psks: None,
            #[cfg(feature = "tls12")]
            tls12_psks: None,
            external_psk_replay_policy: None,
            cert_with_extern_psk: false,
            require_cert_with_extern_psk: false,
            require_external_psk: false,
            reveal_unknown_psk_identities: false,
            client_certificate_url: None,
            enable_status_request_v2: false,
            accept_user_mapping: false,
            authz: crate::supplemental::AuthzConfig::default(),
            #[cfg(feature = "openpgp")]
            openpgp: None,
            enable_delegated_credentials: false,
            record_size_limit: Some(crate::common_state::max_record_size_limit(true)),
            external_binding: None,
            heartbeat: None,
            enable_grease: false,
            ech: None,
            ech_backend: false,
            cached_info: Default::default(),
            #[cfg(all(feature = "tls12", feature = "native"))]
            srp: None,
            #[cfg(all(feature = "tls12", feature = "native"))]
            pwd: None,
        }
    }

    /// Serves only TLS 1.3 clients that offer one of the external PSKs
    /// `psks` finds (RFC 9846 §4.3.11); without a certificate, a client
    /// that offers no PSK is refused as by any server without one
    /// (`unrecognised_name`, or `access_denied` without a server name), and
    /// one whose offer names none of them (or only tickets it does not
    /// resume) with `decrypt_error` (see
    /// [`ServerConfig::reveal_unknown_psk_identities`]).
    pub fn with_external_psks_only(self, psks: Arc<dyn ResolvesExternalPsk>) -> ServerConfig {
        let mut config = self.with_cert_resolver(Arc::new(handy::NoServerCert));
        config.external_psks = Some(psks);
        config
    }

    /// Serves only TLS 1.2 clients that select a plain SRP cipher suite
    /// (RFC 5054 §2.7) of the provider, authenticated by `srp`; without a
    /// certificate, any other client is refused. See [`crate::srp`].
    ///
    /// SRP exists only in TLS 1.2, so the configuration enables TLS 1.2
    /// alone (if the builder enabled it): a client that also offers TLS 1.3
    /// then negotiates TLS 1.2 and SRP rather than a TLS 1.3 handshake this
    /// server could not authenticate. A builder without TLS 1.2 yields a
    /// configuration with no version enabled, which refuses every client.
    #[cfg(all(feature = "tls12", feature = "native"))]
    pub fn with_srp_only(self, srp: crate::srp::SrpServerConfig) -> ServerConfig {
        let mut config = self.with_cert_resolver(Arc::new(handy::NoServerCert));
        let tls12: &[&'static versions::SupportedProtocolVersion] =
            if config.supports_version(crate::enums::ProtocolVersion::TLSv1_2) {
                &[&versions::TLS12]
            } else {
                &[]
            };
        config.versions = versions::EnabledVersions::new(tls12);
        config.srp = Some(srp);
        config
    }

    /// Serves only TLS 1.2 clients that use one of the PSK cipher suites
    /// with a key `psks` finds (RFC 4279); without a certificate, any other
    /// client is refused. The provider must list the PSK suites (see
    /// [`crate::psk::tls12`]), and the configuration should enable TLS 1.2
    /// only: a server that also enables TLS 1.3 negotiates it with every
    /// client that offers it, and then, having no certificate, refuses that
    /// client.
    #[cfg(feature = "tls12")]
    pub fn with_tls12_psks_only(
        self,
        psks: Arc<dyn crate::psk::ResolvesServerTls12Psk>,
    ) -> ServerConfig {
        let mut config = self.with_cert_resolver(Arc::new(handy::NoServerCert));
        config.tls12_psks = Some(psks);
        config
    }

    /// Serves only TLS 1.2 clients that select a TLS-PWD cipher suite
    /// (RFC 8492) of the provider, authenticated by `pwd`; without a
    /// certificate, any other client is refused. See [`crate::pwd`].
    ///
    /// As with [`Self::with_srp_only`], the configuration enables TLS 1.2
    /// alone (if the builder enabled it), so that a client that also
    /// offers TLS 1.3 negotiates TLS 1.2 and TLS-PWD.
    #[cfg(all(feature = "tls12", feature = "native"))]
    pub fn with_pwd_only(self, pwd: crate::pwd::PwdServerConfig) -> ServerConfig {
        let mut config = self.with_cert_resolver(Arc::new(handy::NoServerCert));
        let tls12: &[&'static versions::SupportedProtocolVersion] =
            if config.supports_version(crate::enums::ProtocolVersion::TLSv1_2) {
                &[&versions::TLS12]
            } else {
                &[]
            };
        config.versions = versions::EnabledVersions::new(tls12);
        config.pwd = Some(pwd);
        config
    }
}
