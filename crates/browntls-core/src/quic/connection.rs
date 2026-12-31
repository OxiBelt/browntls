//! The QUIC-TLS connection types.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

use browntls_pki::ServerName;

#[cfg(feature = "quic-extended-key-update")]
mod eku;

use super::{DirectionalKeys, KeyChange, Quic, Version};
use crate::common_state::CommonState;
use crate::conn::{ConnectionCore, SideData};
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::sync::Arc;

/// A QUIC-TLS connection, client or server.
///
/// It dereferences to [`CommonState`] for the negotiated parameters (ALPN
/// protocol, cipher suite, peer certificates, handshake progress).
pub struct ConnectionCommon<Data> {
    core: ConnectionCore<Data>,
}

impl<Data: SideData> ConnectionCommon<Data> {
    fn new(core: ConnectionCore<Data>) -> Self {
        Self { core }
    }

    pub(super) fn quic(&self) -> &Quic {
        // Every QUIC connection is created with its QUIC state.
        match &self.core.common_state.quic {
            Some(quic) => quic,
            None => unreachable!("QUIC connection without QUIC state"),
        }
    }

    pub(super) fn quic_mut(&mut self) -> &mut Quic {
        match &mut self.core.common_state.quic {
            Some(quic) => quic,
            None => unreachable!("QUIC connection without QUIC state"),
        }
    }

    /// Starting version used for ticket selection and 0-RTT.
    pub fn original_version(&self) -> Version {
        self.quic().original_version()
    }

    /// The QUIC version whose Handshake and 1-RTT keys this connection gives.
    pub fn version(&self) -> Version {
        self.quic().version()
    }

    /// Select the negotiated version once (RFC 9368 §2.3, RFC 9369 §4.1).
    /// Do this before consuming (client) or emitting (server) any server
    /// CRYPTO bytes, even a HelloRetryRequest. Validate the effective
    /// transport parameters after ECH. Repeating the current version is
    /// harmless. A late or second change returns [`Error::QuicVersion`]
    /// and leaves the connection unchanged.
    pub fn set_version(&mut self, version: Version) -> Result<(), Error> {
        if self.core.state.is_err() && version != self.version() {
            return Err(Error::QuicVersion(super::VersionError::Locked));
        }
        self.quic_mut().set_version(version)
    }

    /// The peer's transport parameters, once received (RFC 9001 §8.2).
    ///
    /// They are authenticated only once the handshake completes. A client
    /// that offered 0-RTT sees the parameters remembered with its ticket
    /// until the server's EncryptedExtensions replaces them (RFC 9000
    /// §7.4.1). Use [`Self::fresh_quic_transport_parameters`] for multipath.
    pub fn quic_transport_parameters(&self) -> Option<&[u8]> {
        self.quic().peer_params.as_deref()
    }

    /// The 0-RTT keys: on a client offering early data, for sending; on a
    /// server that accepted early data, for receiving.
    ///
    /// A client has them from its first ClientHello until a
    /// HelloRetryRequest or the server's refusal of early data; a QUIC
    /// implementation that took them earlier stops using them once
    /// `is_early_data_accepted` stays false at the end of the handshake.
    pub fn zero_rtt_keys(&self) -> Option<DirectionalKeys> {
        if self.quic().validate_params && self.core.common_state.side == super::Side::Server {
            return None;
        }
        self.quic().zero_rtt_keys()
    }

    /// Processes in-order handshake bytes received in CRYPTO frames.
    ///
    /// Bytes of one encryption level must not be mixed with another's:
    /// when a message changes the level the peer sends at, nothing may be
    /// left over (RFC 9001 §4.1.3). Which level a CRYPTO frame may arrive
    /// at otherwise is for the QUIC implementation to check: this call
    /// takes no level, so for example Handshake-level data arriving after
    /// the handshake is read as post-handshake messages.
    ///
    /// While processing is paused the unread suffix must fit in the
    /// bounded handshake buffer or the connection fails. Use
    /// [`Self::read_hs_partial`] to keep excess bytes in the transport.
    pub fn read_hs(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        self.quic_mut().started |= !plaintext.is_empty();
        self.core.read_quic_handshake(plaintext)?;
        self.note_input(plaintext.len());
        Ok(())
    }

    fn note_input(&mut self, used: usize) {
        if used != 0 && self.core.common_state.side == super::Side::Client {
            self.quic_mut().lock_version();
        }
    }

    /// Like [`Self::read_hs`], but returns the exact prefix accepted,
    /// including any buffered incomplete message. On a pause (such as
    /// pending revocation), retain the suffix and submit it after the
    /// continuation. While paused no input is consumed. Do not spin on
    /// a zero return. The same encryption-level rules apply.
    pub fn read_hs_partial(&mut self, plaintext: &[u8]) -> Result<usize, Error> {
        self.quic_mut().started |= !plaintext.is_empty();
        let used = self.core.read_quic_handshake_partial(plaintext)?;
        self.note_input(used);
        Ok(used)
    }

    /// Supplies the result of the current OCSP query and processes buffered
    /// CRYPTO data.
    pub fn resolve_peer_revocation(
        &mut self,
        id: u64,
        response: crate::revocation::RevocationResponse,
    ) -> Result<(), Error> {
        self.core.resolve_peer_revocation(id, response)?;
        self.read_hs(&[])
    }

    /// Appends the handshake bytes to send at the current sending level to
    /// `buf`, and returns the keys of the next level once they exist.
    ///
    /// The bytes appended by a call returning [`KeyChange`] go out under the
    /// previous level's keys. Call this until it returns `None`.
    pub fn write_hs(&mut self, buf: &mut Vec<u8>) -> Option<KeyChange> {
        let side = self.core.common_state.side;
        let before = buf.len();
        let change = self.quic_mut().write_hs(buf, side);
        self.quic_mut().started |= buf.len() != before || change.is_some();
        change
    }

    /// The TLS alert that ended the connection, if this side raised one.
    ///
    /// Send it as the QUIC CRYPTO_ERROR
    /// [`crypto_error_code`](super::crypto_error_code) of the alert in a
    /// CONNECTION_CLOSE frame (RFC 9001 §4.8). When a call failed and
    /// this is `None`, the peer broke a rule RFC 9001 makes a QUIC
    /// PROTOCOL_VIOLATION (for example
    /// [`PeerMisbehaved::KeyEpochWithPendingFragment`](crate::PeerMisbehaved::KeyEpochWithPendingFragment),
    /// [`PeerMisbehaved::InvalidMaxEarlyDataSize`](crate::PeerMisbehaved::InvalidMaxEarlyDataSize)
    /// or
    /// [`PeerMisbehaved::NonEmptySessionIdInQuicClientHello`](crate::PeerMisbehaved::NonEmptySessionIdInQuicClientHello)).
    pub fn alert(&self) -> Option<AlertDescription> {
        self.quic().alert
    }

    /// Derives keying material bound to this session (RFC 9846 §7.5).
    pub fn export_keying_material<T: AsMut<[u8]>>(
        &self,
        mut output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        self.core
            .export_keying_material(output.as_mut(), label, context)?;
        Ok(output)
    }

    /// The 0-RTT data of this connection is refused, so what is exported
    /// for it is of no more use.
    pub(super) fn withdraw_early_exporter(&mut self) {
        self.core.common_state.early_exporter = None;
    }

    /// Derives keying material from the early exporter (RFC 9846 §7.5,
    /// `early_exporter_master_secret`), the exporter for use with 0-RTT data.
    ///
    /// Available on a client from the moment it offers 0-RTT and on a
    /// server once it has accepted 0-RTT, like [`Self::zero_rtt_keys`] not
    /// while a [`super::Driver`] waits for the decision on the client's
    /// transport parameters. The client loses it again if the
    /// server rejects 0-RTT, as a HelloRetryRequest always does, since the
    /// two sides would no longer agree on the value; neither side has it
    /// once the connection has failed. Like 0-RTT data the output is bound
    /// to the ClientHello and the PSK only: it is not forward secret, and an
    /// attacker who replays the ClientHello replays it too. Use
    /// [`Self::export_keying_material`] for anything else; the two never
    /// return the same value.
    pub fn export_early_keying_material<T: AsMut<[u8]>>(
        &self,
        mut output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        if self.quic().validate_params && self.core.common_state.side == super::Side::Server {
            return Err(Error::general(
                "early exporter unavailable: transport parameters not validated",
            ));
        }
        self.core
            .export_early_keying_material(output.as_mut(), label, context)?;
        Ok(output)
    }

    /// The `tls-exporter` channel binding of RFC 9266: 32 bytes exported
    /// with the label `EXPORTER-Channel-Binding` and an empty context.
    /// Fails until the handshake is complete.
    pub fn tls_exporter_channel_binding(&self) -> Result<[u8; 32], Error> {
        self.export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(&[]))
    }
}

impl<Data> Deref for ConnectionCommon<Data> {
    type Target = CommonState;

    fn deref(&self) -> &Self::Target {
        &self.core.common_state
    }
}

impl<Data> DerefMut for ConnectionCommon<Data> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.core.common_state
    }
}

impl<Data> fmt::Debug for ConnectionCommon<Data> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quic::ConnectionCommon")
            .field("common", &self.core.common_state)
            .finish_non_exhaustive()
    }
}

/// A QUIC-TLS client connection.
pub struct ClientConnection {
    inner: ConnectionCommon<crate::client::ClientConnectionData>,
}

impl ClientConnection {
    /// Starts a QUIC handshake with `name`, offering `params` (the encoded
    /// transport parameters of the QUIC `version` in use).
    ///
    /// The configuration must allow TLS 1.3 and contain a cipher suite usable
    /// with QUIC; only those are offered. ALPN is mandatory with QUIC
    /// (RFC 9001 §8.1): if `config.alpn_protocols` is not empty and the server
    /// selects none of them, the handshake fails with
    /// `no_application_protocol`.
    pub fn new(
        config: Arc<crate::ClientConfig>,
        version: Version,
        name: ServerName<'static>,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        let alpn = config.alpn_protocols.clone();
        Self::new_with_alpn(config, version, name, params, alpn)
    }

    /// Like [`Self::new`] with ALPN protocols overriding the configuration's.
    pub fn new_with_alpn(
        config: Arc<crate::ClientConfig>,
        version: Version,
        name: ServerName<'static>,
        params: Vec<u8>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::start(config, version, name, None, params, alpn_protocols)
    }

    /// Starts a QUIC handshake with an explicit service identity.
    pub fn new_with_identity(
        config: Arc<crate::ClientConfig>,
        version: Version,
        identity: crate::ClientServerIdentity,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        let alpn = config.alpn_protocols.clone();
        Self::new_with_identity_and_alpn(config, version, identity, params, alpn)
    }

    /// Starts a QUIC handshake with an explicit identity and ALPN override.
    pub fn new_with_identity_and_alpn(
        config: Arc<crate::ClientConfig>,
        version: Version,
        identity: crate::ClientServerIdentity,
        params: Vec<u8>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        let (name, identity) = identity.into_parts();
        Self::start(
            config,
            version,
            name,
            Some(identity),
            params,
            alpn_protocols,
        )
    }

    fn start(
        config: Arc<crate::ClientConfig>,
        version: Version,
        name: ServerName<'static>,
        identity: Option<crate::ServiceIdentity>,
        params: Vec<u8>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, Error> {
        let core = ConnectionCore::for_quic_client(
            config,
            name,
            identity,
            alpn_protocols,
            Quic::new(version, params),
        )?;
        Ok(Self {
            inner: ConnectionCommon::new(core),
        })
    }

    /// Whether the server accepted 0-RTT.
    pub fn is_early_data_accepted(&self) -> bool {
        self.inner.core.data.early_data_accepted()
    }

    /// The ALPN protocol from the ticket-issuing handshake or provisioned
    /// external PSK, if known: the protocol 0-RTT data is for, whatever
    /// this connection offers. Available even after early data is declined.
    pub fn early_data_alpn(&self) -> Option<&[u8]> {
        self.inner.core.data.early_data_alpn()
    }

    /// How many TLS 1.3 tickets the server has sent so far.
    pub fn tls13_tickets_received(&self) -> u32 {
        self.inner.core.data.tls13_tickets_received
    }

    /// Where Encrypted Client Hello stands (RFC 9849). A rejection ends
    /// the handshake with [`Error::RejectedEch`], which carries the retry
    /// configurations, and [`ConnectionCommon::alert`] then holds
    /// `ech_required`, for the CRYPTO_ERROR that closes the connection.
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
    /// key; `None` when the server signed with its certificate key, and
    /// after resumption.
    pub fn delegated_credential(
        &self,
    ) -> Option<&crate::delegated_credential::DelegatedCredential> {
        self.inner.core.data.delegated_credential.as_ref()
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
        f.debug_struct("quic::ClientConnection")
            .finish_non_exhaustive()
    }
}

/// A QUIC-TLS server connection.
pub struct ServerConnection {
    inner: ConnectionCommon<crate::server::ServerConnectionData>,
}

impl ServerConnection {
    /// Prepares to accept a QUIC handshake, answering with `params` (the
    /// encoded transport parameters of the QUIC `version` in use).
    ///
    /// The configuration must allow TLS 1.3 and contain a cipher suite usable
    /// with QUIC, and its `max_early_data_size` must be 0 (no 0-RTT) or
    /// `u32::MAX` (RFC 9001 §4.6.1).
    pub fn new(
        config: Arc<crate::ServerConfig>,
        version: Version,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        let core = ConnectionCore::for_quic_server(config, Quic::new(version, params))?;
        Ok(Self {
            inner: ConnectionCommon::new(core),
        })
    }

    /// Wraps a core that [`super::Accepted::into_connection`] configured.
    pub(super) fn from_core(core: ConnectionCore<crate::server::ServerConnectionData>) -> Self {
        Self {
            inner: ConnectionCommon::new(core),
        }
    }

    pub(super) fn require_check(&mut self) {
        if !self.inner.core.data.zero_rtt_check.configured() {
            self.reject_early_data();
        }
    }

    /// The server name the client indicated, once its ClientHello was
    /// processed.
    pub fn server_name(&self) -> Option<&str> {
        self.inner.core.data.server_name()
    }

    /// Application data stored with a resumed session, once resumed.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.inner.core.data.received_resumption_data()
    }

    /// Application data to store with the session for later resumption,
    /// for example what the QUIC layer needs to judge 0-RTT acceptable
    /// (RFC 9001 §4.6.3). Call before the handshake completes.
    pub fn set_resumption_data(&mut self, data: &[u8]) {
        self.inner.core.data.set_resumption_data(data);
    }

    /// Refuses 0-RTT on this connection; call before the ClientHello is read.
    pub fn reject_early_data(&mut self) {
        self.inner.core.data.reject_early_data();
    }

    /// Lets the QUIC layer decide on 0-RTT with what it remembered with the
    /// session (RFC 9001 §4.6.2, §4.6.3); call before the ClientHello is
    /// read.
    ///
    /// `check` runs at most once, while the ClientHello is processed, and
    /// only when TLS would accept 0-RTT: the client resumes a session that
    /// allows early data, with the same suite and ALPN protocol, and
    /// [`Self::reject_early_data`] was not called. It sees the session's
    /// resumption data ([`Self::set_resumption_data`] on the connection
    /// that issued the ticket) and the client's transport parameters;
    /// returning false rejects 0-RTT, and the handshake goes on as a
    /// resumption without early data, so the client must send again what it
    /// sent in 0-RTT packets. Without a check, every 0-RTT attempt TLS would
    /// accept is accepted. The closure must be `Sync` (as well as `Send`)
    /// so that the connection stays `Sync`.
    pub fn set_zero_rtt_check<F>(&mut self, check: F)
    where
        F: FnOnce(&super::ZeroRttAttempt<'_>) -> bool + Send + Sync + 'static,
    {
        self.inner.core.data.zero_rtt_check.set(Box::new(check));
    }

    /// Whether 0-RTT was accepted, once the ClientHello was processed.
    pub fn is_early_data_accepted(&self) -> bool {
        self.inner.core.data.early_data_accepted()
    }

    /// Where Encrypted Client Hello stands (RFC 9849), once the ClientHello
    /// was processed: `Accepted` when the inner ClientHello was used, and
    /// then [`Self::server_name`] is the name it carried.
    pub fn ech_status(&self) -> crate::ech::EchStatus {
        self.inner.core.data.ech.status()
    }

    /// The delegated credential (RFC 9345 §4.1.2) the client authenticated
    /// with, once its CertificateVerify has been verified with the
    /// credential's key; `None` when the client signed with its certificate
    /// key, sent no certificate, or the session was resumed.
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
        f.debug_struct("quic::ServerConnection")
            .finish_non_exhaustive()
    }
}

/// A QUIC-TLS connection of either side.
#[derive(Debug)]
pub enum Connection {
    /// A client connection.
    Client(ClientConnection),
    /// A server connection.
    Server(ServerConnection),
}

impl Connection {
    /// See [`ConnectionCommon::quic_transport_parameters`].
    pub fn quic_transport_parameters(&self) -> Option<&[u8]> {
        match self {
            Self::Client(conn) => conn.quic_transport_parameters(),
            Self::Server(conn) => conn.quic_transport_parameters(),
        }
    }

    /// See [`ConnectionCommon::zero_rtt_keys`].
    pub fn zero_rtt_keys(&self) -> Option<DirectionalKeys> {
        match self {
            Self::Client(conn) => conn.zero_rtt_keys(),
            Self::Server(conn) => conn.zero_rtt_keys(),
        }
    }

    /// See [`ConnectionCommon::read_hs`].
    pub fn read_hs(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.read_hs(plaintext),
            Self::Server(conn) => conn.read_hs(plaintext),
        }
    }

    /// See [`ConnectionCommon::read_hs_partial`].
    pub fn read_hs_partial(&mut self, plaintext: &[u8]) -> Result<usize, Error> {
        match self {
            Self::Client(conn) => conn.read_hs_partial(plaintext),
            Self::Server(conn) => conn.read_hs_partial(plaintext),
        }
    }

    /// Supplies the result of the current OCSP query and processes buffered
    /// CRYPTO data.
    pub fn resolve_peer_revocation(
        &mut self,
        id: u64,
        response: crate::revocation::RevocationResponse,
    ) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.resolve_peer_revocation(id, response),
            Self::Server(conn) => conn.resolve_peer_revocation(id, response),
        }
    }

    /// See [`ConnectionCommon::write_hs`].
    pub fn write_hs(&mut self, buf: &mut Vec<u8>) -> Option<KeyChange> {
        match self {
            Self::Client(conn) => conn.write_hs(buf),
            Self::Server(conn) => conn.write_hs(buf),
        }
    }

    /// See [`ConnectionCommon::original_version`].
    pub fn original_version(&self) -> Version {
        match self {
            Self::Client(conn) => conn.original_version(),
            Self::Server(conn) => conn.original_version(),
        }
    }

    /// See [`ConnectionCommon::version`].
    pub fn version(&self) -> Version {
        match self {
            Self::Client(conn) => conn.version(),
            Self::Server(conn) => conn.version(),
        }
    }

    /// See [`ConnectionCommon::set_version`].
    pub fn set_version(&mut self, version: Version) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.set_version(version),
            Self::Server(conn) => conn.set_version(version),
        }
    }

    /// See [`ConnectionCommon::alert`].
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::Client(conn) => conn.alert(),
            Self::Server(conn) => conn.alert(),
        }
    }

    /// See [`ConnectionCommon::export_keying_material`].
    pub fn export_keying_material<T: AsMut<[u8]>>(
        &self,
        output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        match self {
            Self::Client(conn) => conn.export_keying_material(output, label, context),
            Self::Server(conn) => conn.export_keying_material(output, label, context),
        }
    }

    /// See [`ConnectionCommon::export_early_keying_material`].
    pub fn export_early_keying_material<T: AsMut<[u8]>>(
        &self,
        output: T,
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<T, Error> {
        match self {
            Self::Client(conn) => conn.export_early_keying_material(output, label, context),
            Self::Server(conn) => conn.export_early_keying_material(output, label, context),
        }
    }

    /// See [`ConnectionCommon::tls_exporter_channel_binding`].
    pub fn tls_exporter_channel_binding(&self) -> Result<[u8; 32], Error> {
        match self {
            Self::Client(conn) => conn.tls_exporter_channel_binding(),
            Self::Server(conn) => conn.tls_exporter_channel_binding(),
        }
    }
}

impl Deref for Connection {
    type Target = CommonState;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Client(conn) => conn,
            Self::Server(conn) => conn,
        }
    }
}

impl DerefMut for Connection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Client(conn) => conn,
            Self::Server(conn) => conn,
        }
    }
}

impl From<ClientConnection> for Connection {
    fn from(conn: ClientConnection) -> Self {
        Self::Client(conn)
    }
}

impl From<ServerConnection> for Connection {
    fn from(conn: ServerConnection) -> Self {
        Self::Server(conn)
    }
}
