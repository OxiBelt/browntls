//! Post-handshake client authentication of a server connection handed to
//! the kernel, and what it still tells about its handshake.

use super::{PostHandshakeAuthStatus, ServerConnectionData};
use crate::delegated_credential::DelegatedCredential;
use crate::error::Error;
use crate::kernel::KernelConnection;

impl KernelConnection<ServerConnectionData> {
    /// Asks the client for a certificate after the handshake (RFC 9846
    /// §4.7.2), as `ServerConnection::request_client_auth` does: the
    /// CertificateRequest is queued for the kernel, and the client's answer
    /// arrives through [`Self::handle_record`].
    ///
    /// The client certificate verifier must settle the certificate's
    /// revocation status itself: a kernel connection cannot wait for an
    /// answer to a revocation query, so a verifier that asks for one here
    /// ends the connection with `internal_error`.
    ///
    /// Application data the client puts between the messages of its answer,
    /// which ends a userspace connection, goes unnoticed: the kernel gives
    /// it to the application directly.
    pub fn request_client_auth(&mut self) -> Result<(), Error> {
        self.core.request_client_auth()
    }

    /// Whether the client offered TLS 1.3 post-handshake authentication
    /// (`post_handshake_auth`, RFC 9846 §4.3.6), which
    /// [`Self::request_client_auth`] needs.
    pub fn post_handshake_auth_offered(&self) -> bool {
        self.core.data.post_handshake_auth_offered
    }

    /// The state of the most recent post-handshake authentication, before
    /// or after the handover, or `None` if none was requested.
    pub fn post_handshake_auth_status(&self) -> Option<PostHandshakeAuthStatus> {
        self.core.data.post_handshake_auth
    }

    /// The delegated credential (RFC 9345 §4.1.2) the client authenticated
    /// with, before or after the handover; see
    /// [`ServerConnection::client_delegated_credential`](crate::server::ServerConnection::client_delegated_credential).
    pub fn client_delegated_credential(&self) -> Option<&DelegatedCredential> {
        self.core.data.client_delegated_credential.as_ref()
    }

    /// The server name the client indicated.
    pub fn server_name(&self) -> Option<&str> {
        self.core.data.server_name()
    }

    /// Where Encrypted Client Hello (RFC 9849) stands. With
    /// [`EchStatus::Accepted`](crate::ech::EchStatus::Accepted),
    /// [`Self::server_name`] is the name the encrypted ClientHello carried.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.core.data.ech.status()
    }

    /// Whether the server accepted the client's early data (0-RTT); see
    /// [`UnbufferedServerConnection::is_early_data_accepted`](crate::server::UnbufferedServerConnection::is_early_data_accepted).
    pub fn is_early_data_accepted(&self) -> bool {
        self.core.data.early_data.was_accepted()
    }

    /// The client's user mapping hint (RFC 4681), its claim and not an
    /// identity; see
    /// [`UnbufferedServerConnection::user_mapping_hint`](crate::server::UnbufferedServerConnection::user_mapping_hint).
    pub fn user_mapping_hint(&self) -> Option<&crate::supplemental::UpnDomainHint> {
        self.core.data.user_mapping_hint(&self.core.common_state)
    }

    /// The client's authorization data (RFC 5878), neither verified nor
    /// fetched, empty when it provided none; see
    /// [`UnbufferedServerConnection::peer_authorization_data`](crate::server::UnbufferedServerConnection::peer_authorization_data).
    /// Refuse the connection if the data is required.
    pub fn peer_authorization_data(&self) -> &[crate::supplemental::AuthorizationData] {
        self.core
            .data
            .peer_authorization_data(&self.core.common_state)
    }

    /// Application data stored with the session this connection resumed.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.core.data.received_resumption_data()
    }

    /// The user name the client authenticated as with TLS-PWD (RFC 8492);
    /// `None` without TLS-PWD. See [`crate::pwd`].
    pub fn pwd_username(&self) -> Option<&str> {
        self.core.data.pwd_username(&self.core.common_state)
    }
}
