//! The DTLS client connection.

use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

use browntls_pki::ServerName;

use super::super::state::{Dtls, Settings};
use super::ConnectionCommon;
use crate::common_state::Side;
use crate::conn::ConnectionCore;
use crate::error::Error;
use crate::sync::Arc;

/// A DTLS client connection, using DTLS 1.3 by default.
pub struct ClientConnection {
    pub(in crate::dtls) inner: ConnectionCommon<crate::client::ClientConnectionData>,
}

impl ClientConnection {
    /// Starts a DTLS 1.3 handshake with `name`. The first ClientHello is
    /// ready for [`ConnectionCommon::write_datagram`] at once.
    ///
    /// The configuration must allow TLS 1.3 and contain a cipher suite
    /// usable with DTLS 1.3 (every TLS 1.3 suite but
    /// TLS_AES_128_CCM_8_SHA256); only those are offered. 0-RTT works as
    /// in TLS when the configuration enables it and a ticket allows it
    /// ([`Self::send_early_data`]); Encrypted Client Hello is supported
    /// (RFC 9849), in shared mode.
    pub fn new(config: Arc<crate::ClientConfig>, name: ServerName<'static>) -> Result<Self, Error> {
        Self::new_with_versions(config, name, super::super::Versions::default())
    }

    /// Starts a handshake under an explicit endpoint version policy.
    pub fn new_with_versions(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        versions: super::super::Versions,
    ) -> Result<Self, Error> {
        Self::new_with_settings(config, name, Settings::default().with_versions(versions))
    }

    /// Starts a DTLS client with explicit DTLS-only settings.
    pub fn new_with_settings(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        settings: Settings,
    ) -> Result<Self, Error> {
        let alpn = config.alpn_protocols.clone();
        Self::new_with_alpn_and_settings(config, name, alpn, settings)
    }

    /// Like [`Self::new`] with ALPN protocols overriding the configuration's,
    /// so that connections for different protocols can share one
    /// configuration. An empty list offers no ALPN.
    pub fn new_with_alpn(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::new_with_alpn_and_settings(config, name, alpn_protocols, Settings::default())
    }

    /// Starts a DTLS handshake with an ALPN override
    /// ([`Self::new_with_alpn`]) and explicit settings.
    pub fn new_with_alpn_and_settings(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        alpn_protocols: Vec<Vec<u8>>,
        settings: Settings,
    ) -> Result<Self, Error> {
        Self::start(config, name, None, alpn_protocols, settings)
    }

    /// Starts a DTLS handshake with an explicit service identity.
    pub fn new_with_identity(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
    ) -> Result<Self, Error> {
        Self::new_with_identity_and_settings(config, identity, Settings::default())
    }

    /// Starts a DTLS handshake with an explicit identity and settings.
    pub fn new_with_identity_and_settings(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
        settings: Settings,
    ) -> Result<Self, Error> {
        let alpn = config.alpn_protocols.clone();
        Self::new_with_identity_alpn_and_settings(config, identity, alpn, settings)
    }

    /// Starts a DTLS handshake with an explicit identity and ALPN override
    /// ([`Self::new_with_alpn`]).
    pub fn new_with_identity_and_alpn(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::new_with_identity_alpn_and_settings(
            config,
            identity,
            alpn_protocols,
            Settings::default(),
        )
    }

    /// Starts a DTLS handshake with an explicit identity, ALPN override
    /// ([`Self::new_with_alpn`]) and settings.
    pub fn new_with_identity_alpn_and_settings(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
        alpn_protocols: Vec<Vec<u8>>,
        settings: Settings,
    ) -> Result<Self, Error> {
        let (name, identity) = identity.into_parts();
        Self::start(config, name, Some(identity), alpn_protocols, settings)
    }

    fn start(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        identity: Option<crate::ServiceIdentity>,
        alpn_protocols: Vec<Vec<u8>>,
        settings: Settings,
    ) -> Result<Self, Error> {
        let mut dtls = Dtls::new(Side::Client, settings);
        dtls.initialize_cids(config.crypto_provider().secure_random)?;
        let core = ConnectionCore::for_dtls_client(config, name, identity, alpn_protocols, dtls)?;
        let mut connection = Self {
            inner: ConnectionCommon::new(core),
        };
        connection.inner.check_output_limit()?;
        Ok(connection)
    }

    /// How many TLS 1.3 tickets the server has sent so far.
    pub fn tls13_tickets_received(&self) -> u32 {
        self.inner.core.data.tls13_tickets_received
    }

    /// How many post-handshake CertificateRequests this client answered
    /// (RFC 9147 §5.8.4), with a certificate or declining.
    ///
    /// The client offers post-handshake authentication when its
    /// configuration sets `enable_post_handshake_auth` and has client
    /// credentials, and answers each request as it is processed.
    pub fn post_handshake_auth_responses(&self) -> u32 {
        self.inner.core.data.post_handshake_auth_responses
    }

    /// Where Encrypted Client Hello (RFC 9849) stands. A rejection also
    /// ends the handshake with [`Error::RejectedEch`], which holds the
    /// server's retry configurations.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.inner.core.data.ech_status
    }

    /// The `extension_data` of the server's `transparency_info` extension
    /// (RFC 9162 §6.5) from a full handshake: a `TransItemList`, or empty
    /// or an empty list, which §6.5 allows. It is well formed but **not
    /// verified**; see [`Self::peer_transparency_status`].
    pub fn peer_transparency_info(&self) -> Option<&[u8]> {
        self.inner.core.data.transparency.info.as_deref()
    }

    /// What the certificate verifier established about the server
    /// certificate's Certificate Transparency 2.0 evidence, once the
    /// certificate is verified; `None` when the verifier reports nothing,
    /// and after resumption. See [`crate::transparency`].
    pub fn peer_transparency_status(&self) -> Option<crate::transparency::TransparencyStatus> {
        self.inner.core.data.transparency.status
    }

    /// The delegated credential (RFC 9345) the server authenticated with,
    /// once its CertificateVerify has been verified with the credential's
    /// key; `None` when the server signed with its certificate key, after
    /// resumption, and always in DTLS 1.2.
    pub fn delegated_credential(
        &self,
    ) -> Option<&crate::delegated_credential::DelegatedCredential> {
        self.inner.core.data.delegated_credential.as_ref()
    }

    /// Whether the server acknowledged our `trusted_ca_keys` (RFC 6066 §6):
    /// it negotiated DTLS 1.2 in a full handshake and says the list guided
    /// its choice of certificate chain. Always false in DTLS 1.3, and after
    /// resuming a session. Meaningful once the ServerHello is processed.
    pub fn trusted_ca_keys_acknowledged(&self) -> bool {
        self.inner.core.data.trusted_ca_keys_acknowledged
    }
}

impl Deref for ClientConnection {
    type Target = ConnectionCommon<crate::client::ClientConnectionData>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for ClientConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::ClientConnection")
            .finish_non_exhaustive()
    }
}
