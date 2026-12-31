//! What a client connection handed to the kernel still tells about its
//! handshake.

use super::ClientConnectionData;
use crate::delegated_credential::DelegatedCredential;
use crate::kernel::KernelConnection;

impl KernelConnection<ClientConnectionData> {
    /// How many post-handshake CertificateRequests (RFC 9846 §4.7.2) this
    /// connection has answered, with or without a certificate, before and
    /// after the handover.
    pub fn post_handshake_auth_responses(&self) -> u32 {
        self.core.data.post_handshake_auth_responses
    }

    /// Whether the server accepted the early data offered before the
    /// handover. Data it did not accept is lost: the application sends it
    /// again.
    pub fn is_early_data_accepted(&self) -> bool {
        self.core.data.early_data.is_accepted()
    }

    /// The ALPN protocol the early data was offered under, if known; see
    /// [`UnbufferedClientConnection::early_data_alpn`](crate::client::UnbufferedClientConnection::early_data_alpn).
    pub fn early_data_alpn(&self) -> Option<&[u8]> {
        self.core.data.early_data.alpn.as_deref()
    }

    /// Whether the server acknowledged our `trusted_ca_keys` (RFC 6066 §6);
    /// see
    /// [`UnbufferedClientConnection::trusted_ca_keys_acknowledged`](crate::client::UnbufferedClientConnection::trusted_ca_keys_acknowledged).
    pub fn trusted_ca_keys_acknowledged(&self) -> bool {
        self.core.data.trusted_ca_keys_acknowledged
    }

    /// Whether our user mapping hint (RFC 4681) went out; see
    /// [`UnbufferedClientConnection::user_mapping_hint_sent`](crate::client::UnbufferedClientConnection::user_mapping_hint_sent).
    pub fn user_mapping_hint_sent(&self) -> bool {
        self.core.data.user_mapping_hint_sent()
    }

    /// The server's authorization data (RFC 5878), neither verified nor
    /// fetched, empty when it provided none; see
    /// [`UnbufferedClientConnection::peer_authorization_data`](crate::client::UnbufferedClientConnection::peer_authorization_data).
    /// Refuse the connection if the data is required.
    pub fn peer_authorization_data(&self) -> &[crate::supplemental::AuthorizationData] {
        self.core
            .data
            .peer_authorization_data(&self.core.common_state)
    }

    /// Where Encrypted Client Hello (RFC 9849) stands. A rejection ends the
    /// handshake, so an offer that got this far was accepted.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.core.data.ech_status
    }

    /// The delegated credential (RFC 9345) the server authenticated with;
    /// `None` when the server signed with its certificate key.
    pub fn delegated_credential(&self) -> Option<&DelegatedCredential> {
        self.core.data.delegated_credential.as_ref()
    }

    /// The `extension_data` of the server's `transparency_info` extension
    /// (RFC 9162 §6.5) from a full handshake, well formed but **not
    /// verified**; see [`Self::peer_transparency_status`].
    pub fn peer_transparency_info(&self) -> Option<&[u8]> {
        self.core.data.transparency.info.as_deref()
    }

    /// What the certificate verifier established about the server
    /// certificate's Certificate Transparency 2.0 evidence; `None` when the
    /// verifier reports nothing, and after resumption. See
    /// [`crate::transparency`].
    pub fn peer_transparency_status(&self) -> Option<crate::transparency::TransparencyStatus> {
        self.core.data.transparency.status
    }
}
