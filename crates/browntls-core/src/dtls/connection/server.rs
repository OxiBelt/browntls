//! The DTLS server connection.

use core::fmt;
use core::ops::{Deref, DerefMut};

use super::super::state::{Dtls, Settings};
use super::{ConnectionCommon, dtls_of};
use crate::common_state::Side;
use crate::conn::ConnectionCore;
use crate::error::Error;
use crate::sync::Arc;

/// A DTLS server connection, using DTLS 1.3 by default.
pub struct ServerConnection {
    pub(in crate::dtls) inner: ConnectionCommon<crate::server::ServerConnectionData>,
}

impl ServerConnection {
    /// Prepares to accept a DTLS 1.3 handshake from the client at
    /// `peer_address` (any stable encoding of its transport address).
    ///
    /// A ClientHello without a valid cookie is answered with a
    /// HelloRetryRequest carrying one, bound to `peer_address`, before the
    /// server commits any state or sends anything large (RFC 9147 §5.1).
    /// The configuration must therefore set `hello_retry_cookies`, allow
    /// TLS 1.3 and contain a cipher suite usable with DTLS 1.3.
    pub fn new(config: Arc<crate::ServerConfig>, peer_address: &[u8]) -> Result<Self, Error> {
        Self::new_with_versions(config, peer_address, super::super::Versions::default())
    }

    /// Accepts certificate handshakes under an explicit version policy.
    pub fn new_with_versions(
        config: Arc<crate::ServerConfig>,
        peer_address: &[u8],
        versions: super::super::Versions,
    ) -> Result<Self, Error> {
        Self::new_with_settings(
            config,
            peer_address,
            Settings::default().with_versions(versions),
        )
    }

    /// Prepares a server with DTLS-only settings and cookie exchange.
    /// The caller must keep the transport path pinned at this stage.
    pub fn new_with_settings(
        config: Arc<crate::ServerConfig>,
        peer_address: &[u8],
        mut settings: Settings,
    ) -> Result<Self, Error> {
        settings.peer_address = peer_address.to_vec();
        let mut dtls = Dtls::new(Side::Server, settings);
        dtls.initialize_cids(config.crypto_provider().secure_random)?;
        let core = ConnectionCore::for_dtls_server(config, dtls)?;
        let mut connection = Self {
            inner: ConnectionCommon::new(core),
        };
        connection.inner.check_output_limit()?;
        Ok(connection)
    }

    /// Like [`Self::new`], but without the cookie exchange: for paths
    /// where the client's address is already known to be genuine (for
    /// example after ICE, RFC 9147 §5.1). Such a server can be used to
    /// amplify traffic towards a spoofed address otherwise.
    pub fn new_without_cookie_exchange(
        config: Arc<crate::ServerConfig>,
        peer_address: &[u8],
    ) -> Result<Self, Error> {
        Self::new_without_cookie_exchange_with_settings(config, peer_address, Settings::default())
    }

    /// Combines explicit DTLS settings with the already-verified-path
    /// requirement of [`Self::new_without_cookie_exchange`]. The caller
    /// must keep the path pinned; CID authentication does not verify a new
    /// source address.
    pub fn new_without_cookie_exchange_with_settings(
        config: Arc<crate::ServerConfig>,
        peer_address: &[u8],
        mut settings: Settings,
    ) -> Result<Self, Error> {
        settings.require_cookie = false;
        Self::new_with_settings(config, peer_address, settings)
    }

    /// Before anything is processed: the client's ClientHello answers a
    /// HelloRetryRequest that another (stateless) connection sent.
    pub(crate) fn continue_after_stateless_retry(&mut self, message_seq: u16) {
        dtls_of(&mut self.inner.core.common_state).continue_after_stateless_retry(message_seq);
    }

    /// Whether all this server has sent is a hello-retry flight (a DTLS 1.3
    /// HelloRetryRequest or a DTLS 1.2 HelloVerifyRequest), so that it
    /// waits for the ClientHello that answers it. With the cookie exchange
    /// that ClientHello returns the cookie, which verifies the client's
    /// address: a connection from [`crate::dtls::Accepted::EchRetry`]
    /// keeps an unverified address until this turns false (it then has
    /// sent its ServerHello flight).
    pub fn answered_with_retry(&self) -> bool {
        self.inner.dtls().is_hrr_only()
    }

    /// Whether `datagram` starts with a later fragment of a ClientHello
    /// of which this connection holds a partial message: an unprotected
    /// ClientHello fragment, not at offset 0, with the `message_seq` and
    /// length of the one being reassembled. Such a fragment carries no
    /// `random` ([`crate::dtls::Acceptor::client_hello_random`]), so a
    /// server that keeps several handshakes for one address routes it by
    /// this instead. Nothing is authenticated: a forged fragment that
    /// matches still passes, and another connection may hold a matching
    /// partial message too.
    pub fn continues_client_hello(&self, datagram: &[u8]) -> bool {
        super::super::acceptor::first_client_hello(datagram).is_some_and(|(header, ..)| {
            header.fragment_offset != 0
                && self.inner.dtls().reassembler.is_reassembling(
                    header.message_seq,
                    header.typ,
                    header.length,
                    0,
                )
        })
    }

    /// Whether the connection failed because the configuration its resolver
    /// returned cannot serve it.
    pub(crate) fn resolved_config_refused(&self) -> bool {
        self.inner.core.data.resolved_config_refused
    }

    /// Whether that HelloRetryRequest needs this connection for the second
    /// ClientHello: it confirmed an Encrypted Client Hello offer, whose
    /// HPKE context a cookie cannot carry (RFC 9849 §7.1).
    pub(crate) fn retry_keeps_state(&self) -> bool {
        self.answered_with_retry() && self.inner.core.data.ech.is_accepted()
    }

    /// The server name the client indicated, once its ClientHello was
    /// processed: with an accepted Encrypted Client Hello, the name in the
    /// encrypted one.
    pub fn server_name(&self) -> Option<&str> {
        self.inner.core.data.server_name()
    }

    /// What the server made of the client's Encrypted Client Hello (RFC
    /// 9849), once its ClientHello was processed.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.inner.core.data.ech.status()
    }

    /// Application data stored with a resumed session, once resumed.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.inner.core.data.received_resumption_data()
    }

    /// Application data to store with the session for later resumption.
    /// Call before the handshake completes.
    pub fn set_resumption_data(&mut self, data: &[u8]) {
        self.inner.core.data.set_resumption_data(data);
    }

    /// Whether the client offered post-handshake authentication
    /// (`post_handshake_auth`, RFC 9846 §4.3.6), once its ClientHello has
    /// been processed.
    pub fn post_handshake_auth_offered(&self) -> bool {
        self.inner.core.data.post_handshake_auth_offered
    }

    /// Asks the client for a certificate after the handshake (RFC 9846
    /// §4.7.2, RFC 9147 §5.8.4): queues a CertificateRequest with a fresh,
    /// unpredictable `certificate_request_context` for
    /// [`ConnectionCommon::write_datagram`].
    ///
    /// It needs a completed DTLS 1.3 handshake with a client that offered
    /// `post_handshake_auth`, a client certificate verifier that offers
    /// client authentication, no request still unanswered and no
    /// close_notify sent or received. The request is retransmitted until
    /// the client's answer (or an ACK) arrives; the answer is checked with
    /// the configured verifier and acknowledged. Follow it with
    /// [`Self::post_handshake_auth_status`]; once it is
    /// [`Authenticated`](crate::server::PostHandshakeAuthStatus::Authenticated),
    /// `peer_certificates` returns the client's chain. A refused
    /// certificate, a bad signature or Finished, or a missing certificate
    /// when the verifier makes it mandatory ends the connection with the
    /// corresponding alert.
    ///
    /// Application data and KeyUpdates may arrive while the answer is under
    /// way, and DTLS reorders datagrams: data read while the status is
    /// `Requested`, or soon after it became `Authenticated`, may have been
    /// sent on either side of the answer. While a live revocation lookup
    /// of the answer's certificate is pending (see
    /// [`CommonState::pending_revocation`](crate::CommonState::pending_revocation)),
    /// handshake messages that arrive are acknowledged but wait for it: a
    /// close_notify read meanwhile ends the authentication unfinished, and
    /// data under the keys of a client KeyUpdate read meanwhile is lost.
    /// Resolve such lookups promptly, or fail the connection.
    ///
    /// Session tickets record the client's certificates when they are
    /// issued, and none is issued after this authentication: a connection
    /// that resumes from an earlier ticket has no client certificate.
    pub fn request_client_auth(&mut self) -> Result<(), Error> {
        self.inner.core.request_client_auth()?;
        self.inner.check_output_limit()
    }

    /// The state of the most recent [`Self::request_client_auth`], or
    /// `None` if none was made.
    pub fn post_handshake_auth_status(&self) -> Option<crate::server::PostHandshakeAuthStatus> {
        self.inner.core.data.post_handshake_auth
    }

    /// The delegated credential (RFC 9345 §4.1.2) the client
    /// authenticated with, during or after the handshake.
    pub fn client_delegated_credential(
        &self,
    ) -> Option<&crate::delegated_credential::DelegatedCredential> {
        self.inner.core.data.client_delegated_credential.as_ref()
    }
}

impl Deref for ServerConnection {
    type Target = ConnectionCommon<crate::server::ServerConnectionData>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for ServerConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::ServerConnection")
            .finish_non_exhaustive()
    }
}
