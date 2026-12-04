//! The server connection driven by the caller's buffers.

use core::fmt;

use super::{PostHandshakeAuthStatus, ServerConfig, ServerConnectionData};
use crate::conn::ConnectionCore;
use crate::delegated_credential::DelegatedCredential;
use crate::error::Error;
use crate::sync::Arc;

/// A server-side TLS connection driven by the caller's buffers; see
/// [`crate::unbuffered`].
///
/// Available without `std`. Accepted 0-RTT data is reported as
/// [`ConnectionState::ReadEarlyData`](crate::unbuffered::ConnectionState::ReadEarlyData)
/// records, in place, and is replayable by an attacker (see
/// [`ServerConfig::max_early_data_size`]).
pub struct UnbufferedServerConnection {
    pub(super) inner: crate::unbuffered::UnbufferedConnectionCommon<ServerConnectionData>,
}

impl UnbufferedServerConnection {
    /// Prepares to accept a connection with `config`.
    pub fn new(config: Arc<ServerConfig>) -> Result<Self, Error> {
        Ok(Self::from_core(ConnectionCore::for_server(config)?))
    }

    /// The server name the client indicated, once its ClientHello was
    /// processed.
    pub fn server_name(&self) -> Option<&str> {
        self.inner.core.data.sni.as_ref().map(|n| n.as_ref())
    }

    /// The user name the client authenticated as with SRP (RFC 5054), once
    /// the handshake has completed, or that of the SRP session it resumed;
    /// `None` without SRP. See [`crate::srp`].
    pub fn srp_username(&self) -> Option<&str> {
        self.inner
            .core
            .data
            .srp_username(&self.inner.core.common_state)
    }

    /// The user name the client authenticated as with TLS-PWD (RFC 8492),
    /// once the handshake has completed; `None` without TLS-PWD (TLS-PWD
    /// sessions are not resumed). See [`crate::pwd`].
    pub fn pwd_username(&self) -> Option<&str> {
        self.inner
            .core
            .data
            .pwd_username(&self.inner.core.common_state)
    }

    /// Application data stored with a resumed session, once resumed.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.inner.core.data.received_resumption_data.as_deref()
    }

    /// Application data to store with the session for later resumption.
    ///
    /// Call before the handshake completes; it is written into the tickets.
    pub fn set_resumption_data(&mut self, data: &[u8]) {
        self.inner.core.data.resumption_data = data.to_vec();
    }

    /// Refuses any 0-RTT data on this connection.
    ///
    /// Effective only before the ClientHello has been processed; once early
    /// data was accepted this does nothing (the client is already sending
    /// it under the early traffic key, RFC 9846 §4.3.10).
    pub fn reject_early_data(&mut self) {
        let early_data = &mut self.inner.core.data.early_data;
        if !early_data.was_accepted() {
            early_data.reject();
        }
    }

    /// Whether the connection accepted the client's 0-RTT data, once its
    /// ClientHello has been processed: from then on, the client's early
    /// data records are reported as
    /// [`ConnectionState::ReadEarlyData`](crate::unbuffered::ConnectionState::ReadEarlyData)
    /// until its `EndOfEarlyData` (RFC 9846 §4.3.10), which may still be
    /// on its way. `false` before, and for a connection that accepted none.
    ///
    /// The ClientHello may be a replay of a recorded one until the
    /// handshake completes; see [`ServerConfig::max_early_data_size`].
    pub fn is_early_data_accepted(&self) -> bool {
        self.inner.core.data.early_data.was_accepted()
    }

    /// Whether the connection only uses FIPS-validated components.
    pub fn fips(&self) -> bool {
        self.inner.core.common_state.fips()
    }

    /// The delegated credential (RFC 9345 §4.1.2) the client authenticated
    /// with; see
    /// [`ServerConnection::client_delegated_credential`](super::ServerConnection::client_delegated_credential).
    pub fn client_delegated_credential(&self) -> Option<&DelegatedCredential> {
        self.inner.core.data.client_delegated_credential.as_ref()
    }

    /// What was decided about Encrypted Client Hello. With
    /// [`EchStatus::Accepted`](crate::ech::EchStatus::Accepted), the
    /// handshake used the client's encrypted ClientHello, and
    /// [`Self::server_name`] is the name it carried.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.inner.core.data.ech.status()
    }

    /// Whether the client offered TLS 1.3 post-handshake authentication
    /// (`post_handshake_auth`, RFC 9846 §4.3.6), once its ClientHello has
    /// been processed.
    pub fn post_handshake_auth_offered(&self) -> bool {
        self.inner.core.data.post_handshake_auth_offered
    }

    /// Asks the client for a certificate after the handshake (RFC 9846
    /// §4.7.2): queues a CertificateRequest with a fresh, unpredictable
    /// `certificate_request_context`.
    ///
    /// The same rules as for the buffered `ServerConnection` apply: a
    /// completed TLS 1.3 handshake with a client that offered
    /// `post_handshake_auth`, a client certificate verifier that offers
    /// client authentication, no request still unanswered, and no
    /// `close_notify` sent or received (the client would never answer).
    /// Call it
    /// between calls of
    /// [`process_tls_records`](crate::unbuffered::UnbufferedConnectionCommon::process_tls_records),
    /// not while a state it returned is held. The next call then offers
    /// the CertificateRequest through
    /// [`ConnectionState::EncodeTlsData`](crate::unbuffered::ConnectionState::EncodeTlsData)
    /// before anything else; the client's answer arrives with the records
    /// `process_tls_records` processes and is checked with the configured
    /// verifier: follow it with [`Self::post_handshake_auth_status`]. A
    /// refused certificate, a bad signature or Finished, a missing
    /// certificate when the verifier makes it mandatory, or messages
    /// interleaved with the answer end the connection with the
    /// corresponding alert.
    pub fn request_client_auth(&mut self) -> Result<(), Error> {
        self.inner.core.request_client_auth()
    }

    /// The state of the most recent [`Self::request_client_auth`], or
    /// `None` if none was made.
    pub fn post_handshake_auth_status(&self) -> Option<PostHandshakeAuthStatus> {
        self.inner.core.data.post_handshake_auth
    }

    /// The client's user mapping hint (RFC 4681), when
    /// [`ServerConfig::accept_user_mapping`](crate::ServerConfig::accept_user_mapping)
    /// let a TLS 1.2 full handshake agree on one and the client sent it.
    /// `None` until the handshake is complete, and when the client did not
    /// authenticate with an X.509 certificate. The hint is the client's claim,
    /// not an identity (RFC 4681 §5): check that the account it names
    /// holds the client's certificate.
    pub fn user_mapping_hint(&self) -> Option<&crate::supplemental::UpnDomainHint> {
        self.inner
            .core
            .data
            .user_mapping_hint(&self.inner.core.common_state)
    }

    /// The client's authorization data (RFC 5878), when
    /// [`ServerConfig::authz`](crate::ServerConfig::authz) accepted a format
    /// the client provides in a TLS 1.2 full handshake. Empty until the
    /// handshake is complete. This crate neither verifies nor fetches it:
    /// see [`AuthorizationData`](crate::supplemental::AuthorizationData).
    ///
    /// Empty means "not provided": a resumed connection carries no data,
    /// and can resume a session whose full handshake agreed on none even
    /// when both sides would agree now. Refuse the connection if the data
    /// is required.
    pub fn peer_authorization_data(&self) -> &[crate::supplemental::AuthorizationData] {
        self.inner
            .core
            .data
            .peer_authorization_data(&self.inner.core.common_state)
    }

    /// See
    /// [`crate::unbuffered::UnbufferedConnectionCommon::dangerous_extract_secrets`].
    pub fn dangerous_extract_secrets(self) -> Result<crate::suites::ExtractedSecrets, Error> {
        self.inner.dangerous_extract_secrets()
    }

    /// See
    /// [`crate::unbuffered::UnbufferedConnectionCommon::dangerous_into_kernel_connection`].
    pub fn dangerous_into_kernel_connection(
        self,
    ) -> Result<
        (
            crate::suites::ExtractedSecrets,
            crate::kernel::KernelConnection<ServerConnectionData>,
        ),
        Error,
    > {
        self.inner.dangerous_into_kernel_connection()
    }
}

impl fmt::Debug for UnbufferedServerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnbufferedServerConnection")
            .finish_non_exhaustive()
    }
}

impl core::ops::Deref for UnbufferedServerConnection {
    type Target = crate::unbuffered::UnbufferedConnectionCommon<ServerConnectionData>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl core::ops::DerefMut for UnbufferedServerConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
