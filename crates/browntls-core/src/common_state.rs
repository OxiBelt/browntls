//! State shared by client and server connections.

mod alerts;
mod record_limits;
mod send;
#[cfg(feature = "tls12")]
mod tls12;

use alloc::vec::Vec;
use core::fmt;

use browntls_pki::CertificateDer;

use crate::crypto::SupportedKxGroup;
use crate::enums::{AlertDescription, ProtocolVersion};
use crate::error::{Error, PeerMisbehaved};
use crate::log::debug;
use crate::msgs::base::Payload;
use crate::msgs::enums::KeyUpdateRequest;
use crate::msgs::fragmenter::MessageFragmenter;
use crate::msgs::handshake::CertificateChain;
use crate::msgs::message::{Message, OutboundChunks};
use crate::record_layer::RecordLayer;
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::vecbuf::ChunkVecBuffer;

/// Plaintext received from the peer is buffered up to this many bytes before
/// the application must read it.
pub(crate) const DEFAULT_RECEIVED_PLAINTEXT_LIMIT: usize = 16 * 1024;

/// The default limit on buffered outgoing data (TLS bytes plus unsent
/// plaintext).
pub(crate) const DEFAULT_BUFFER_LIMIT: usize = 64 * 1024;

/// RFC 8449 §4: the smallest record size limit an endpoint may announce;
/// a smaller one is `illegal_parameter`.
pub(crate) const MIN_RECORD_SIZE_LIMIT: u16 = 64;

/// RFC 8449 §4: the largest record size limit worth announcing, the
/// protocol's own limit: 2^14 for TLS 1.2, 2^14 + 1 for TLS 1.3 (whose
/// limit counts the content type byte).
pub(crate) const fn max_record_size_limit(tls13: bool) -> u16 {
    if tls13 { 16_385 } else { 16_384 }
}

/// Checks a configured `record_size_limit` when a connection is created.
pub(crate) fn check_record_size_limit_config(limit: Option<u16>) -> Result<(), Error> {
    match limit {
        Some(limit) if limit < MIN_RECORD_SIZE_LIMIT => Err(Error::BadRecordSizeLimit),
        _ => Ok(()),
    }
}

/// How many unprotected ChangeCipherSpec records a TLS 1.3 peer may send
/// during the handshake (RFC 9846 appendix E.4).
const MAX_MIDDLEBOX_CCS: u8 = 2;

/// How many consecutive warning alerts we tolerate.
const MAX_WARNING_ALERTS: u8 = 4;

/// RFC 9846 §4.7.3: a sender MUST NOT let the number of key updates (the
/// key epoch) exceed 2^48-1. Receivers do not enforce this on the peer.
pub(crate) const MAX_KEY_UPDATES: u64 = (1 << 48) - 1;

/// How many HelloRequests a client ignores during its own handshake before
/// treating the server as misbehaving (RFC 5246 §7.4.1.1).
const MAX_IGNORED_HELLO_REQUESTS: u8 = 4;

/// Which side of the connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The client.
    Client,
    /// The server.
    Server,
}

impl Side {
    pub(crate) fn peer(&self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// How the handshake was completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeKind {
    /// A full handshake: certificate authentication, or (TLS 1.3) an
    /// external PSK with (EC)DHE, see [`CommonState::external_psk_identity`].
    Full,
    /// A full handshake that needed a HelloRetryRequest (TLS 1.3 only).
    FullWithHelloRetryRequest,
    /// An abbreviated handshake using a previous session.
    Resumed,
}

/// The two hello randoms.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionRandoms {
    pub(crate) client: [u8; 32],
    pub(crate) server: [u8; 32],
}

impl ConnectionRandoms {
    pub(crate) fn new(
        client: crate::msgs::handshake::Random,
        server: crate::msgs::handshake::Random,
    ) -> Self {
        Self {
            client: client.0,
            server: server.0,
        }
    }
}

/// Which key exchange group is in use.
#[derive(Debug)]
pub(crate) enum KxState {
    Start,
    Started(&'static dyn SupportedKxGroup),
    Complete(&'static dyn SupportedKxGroup),
}

impl KxState {
    pub(crate) fn complete(&mut self) {
        if let Self::Started(group) = self {
            *self = Self::Complete(*group);
        }
    }
}

/// What a connection did during `process_new_packets`.
#[derive(Debug, Eq, PartialEq)]
pub struct IoState {
    tls_bytes_to_write: usize,
    plaintext_bytes_to_read: usize,
    peer_has_closed: bool,
    revocation_pending: bool,
    client_certificate_url_pending: bool,
}

impl IoState {
    /// TLS bytes waiting for `write_tls`.
    pub fn tls_bytes_to_write(&self) -> usize {
        self.tls_bytes_to_write
    }

    /// Plaintext bytes waiting for `reader()`.
    pub fn plaintext_bytes_to_read(&self) -> usize {
        self.plaintext_bytes_to_read
    }

    /// Whether the peer sent `close_notify`.
    pub fn peer_has_closed(&self) -> bool {
        self.peer_has_closed
    }

    /// Whether progress requires resolving a pending certificate status
    /// request.
    pub fn revocation_pending(&self) -> bool {
        self.revocation_pending
    }

    /// Whether progress requires resolving a pending client certificate
    /// URL query (RFC 6066 §5, servers only).
    pub fn client_certificate_url_pending(&self) -> bool {
        self.client_certificate_url_pending
    }
}

/// Connection state that is independent of the handshake position.
pub struct CommonState {
    pub(crate) negotiated_version: Option<ProtocolVersion>,
    pub(crate) handshake_kind: Option<HandshakeKind>,
    pub(crate) side: Side,
    pub(crate) record_layer: RecordLayer,
    pub(crate) suite: Option<SupportedCipherSuite>,
    pub(crate) kx_state: KxState,
    pub(crate) alpn_protocol: Option<Vec<u8>>,
    pub(crate) peer_certificates: Option<CertificateChain<'static>>,
    pub(crate) matched_service_identity: Option<browntls_pki::ReferenceIdentifier>,
    pub(crate) pending_revocation: Option<alloc::boxed::Box<crate::revocation::PendingRevocation>>,
    pub(crate) peer_revocation_status: Option<crate::revocation::RevocationStatus>,
    pub(crate) revocation_auth_outstanding: bool,
    /// The client certificate URL query a TLS 1.2 server waits on.
    pub(crate) pending_certificate_url:
        Option<alloc::boxed::Box<crate::certificate_url::PendingCertificateUrl>>,
    message_fragmenter: MessageFragmenter,
    pub(crate) received_plaintext: ChunkVecBuffer,
    pub(crate) sendable_plaintext: ChunkVecBuffer,
    pub(crate) sendable_tls: ChunkVecBuffer,
    pub(crate) may_send_application_data: bool,
    pub(crate) may_receive_application_data: bool,
    pub(crate) early_traffic: bool,
    /// The early exporter (RFC 9846 §7.5), while 0-RTT is offered (client)
    /// or once it was accepted; dropped when 0-RTT is rejected.
    pub(crate) early_exporter: Option<crate::tls13::key_schedule::EarlyExporter>,
    pub(crate) sent_fatal_alert: bool,
    sent_close_notify: bool,
    pub(crate) has_received_close_notify: bool,
    pub(crate) has_seen_eof: bool,
    pub(crate) received_middlebox_ccs: u8,
    pub(crate) ignored_hello_requests: u8,
    pub(crate) received_warning_alerts: u8,
    pub(crate) received_key_update_requests: u8,
    pub(crate) refresh_traffic_keys_pending: bool,
    /// The peer sent `update_requested`; one KeyUpdate of ours is owed
    /// before our next application data record (RFC 9846 §4.7.3).
    pub(crate) key_update_owed: bool,
    /// We sent `update_requested` and have not received a KeyUpdate since,
    /// so we must not send another `update_requested` (RFC 9846 §4.7.3).
    pub(crate) key_update_request_outstanding: bool,
    /// How many KeyUpdates we have sent (our write key epoch past the
    /// initial application traffic secret).
    pub(crate) sent_key_updates: u64,
    pub(crate) enable_secret_extraction: bool,
    pub(crate) encrypt_failed: bool,
    pub(crate) fips: bool,
    /// Present on QUIC connections (RFC 9001): handshake messages and alerts
    /// go to the QUIC implementation instead of the record layer.
    pub(crate) quic: Option<alloc::boxed::Box<crate::quic::Quic>>,
    /// Present on DTLS connections (RFC 9147): handshake messages, alerts
    /// and application data go to the DTLS record layer and its flights
    /// instead of the TLS record layer.
    pub(crate) dtls: Option<alloc::boxed::Box<crate::dtls::Dtls>>,
    /// A server only: the ClientHello held an ECH extension, GREASE or not,
    /// whether or not we have ECH keys.
    pub(crate) ech_offered: bool,
    /// Driven by the unbuffered API: received application data stays in the
    /// caller's buffer instead of being copied into `received_plaintext`.
    pub(crate) unbuffered: bool,
    /// Unbuffered only: the record just processed was application data the
    /// state machine accepted, left in place for the caller.
    pub(crate) app_data_in_place: bool,
    /// The external PSK the handshake uses: the one selected, or the one a
    /// resumed session was established with.
    pub(crate) external_psk: Option<Arc<crate::psk::ExternalPsk>>,
    /// The key of a TLS 1.2 PSK suite, once the peer has named it.
    #[cfg(feature = "tls12")]
    pub(crate) tls12_psk: Option<Arc<crate::psk::Tls12Psk>>,
    /// Whether the peer's Finished has verified, which authenticates the
    /// peer's knowledge of [`Self::external_psk`] (or the TLS 1.2 PSK).
    pub(crate) external_psk_confirmed: bool,
    pub(crate) cert_with_extern_psk: bool,
    /// Present once the connection is handed to the kernel: records go to
    /// this queue as plaintext for the kernel to protect
    /// ([`crate::kernel::KernelConnection`]).
    pub(crate) kernel: Option<alloc::boxed::Box<crate::kernel::KernelQueue>>,
    /// The RFC 8844 values the peer sent, when a binding is configured
    /// ([`crate::external_binding`]).
    pub(crate) peer_external_binding:
        Option<alloc::boxed::Box<crate::external_binding::PeerExternalBinding>>,
    /// RFC 7924 state of this handshake ([`crate::cached_info`]).
    pub(crate) cached_info: crate::cached_info::CachedInfoState,
    /// RFC 6520 state, once the handshake negotiated heartbeats
    /// ([`crate::heartbeat`]).
    pub(crate) heartbeat: Option<alloc::boxed::Box<crate::heartbeat::Heartbeat>>,

    /// RFC 6091 state, once OpenPGP certificates are negotiated
    /// (`crate::openpgp`; always `None` without the `openpgp` feature).
    pub(crate) openpgp: Option<alloc::boxed::Box<crate::openpgp::state::OpenPgpState>>,

    /// Whether the peer's TLS 1.2 Certificate carries an RFC 7250 raw
    /// public key, which changes its encoding
    /// ([`crate::msgs::handshake::read_tls12_raw_key_certificate`]).
    pub(crate) tls12_peer_raw_key: bool,
}

impl CommonState {
    pub(crate) fn new(side: Side) -> Self {
        Self {
            negotiated_version: None,
            handshake_kind: None,
            side,
            record_layer: RecordLayer::new(),
            suite: None,
            kx_state: KxState::Start,
            alpn_protocol: None,
            peer_certificates: None,
            matched_service_identity: None,
            pending_revocation: None,
            peer_revocation_status: None,
            revocation_auth_outstanding: false,
            pending_certificate_url: None,
            message_fragmenter: MessageFragmenter::default(),
            received_plaintext: ChunkVecBuffer::new(Some(DEFAULT_RECEIVED_PLAINTEXT_LIMIT)),
            sendable_plaintext: ChunkVecBuffer::new(Some(DEFAULT_BUFFER_LIMIT)),
            sendable_tls: ChunkVecBuffer::new(Some(DEFAULT_BUFFER_LIMIT)),
            may_send_application_data: false,
            may_receive_application_data: false,
            early_traffic: false,
            early_exporter: None,
            sent_fatal_alert: false,
            sent_close_notify: false,
            has_received_close_notify: false,
            has_seen_eof: false,
            received_middlebox_ccs: 0,
            ignored_hello_requests: 0,
            received_warning_alerts: 0,
            received_key_update_requests: 0,
            refresh_traffic_keys_pending: false,
            key_update_owed: false,
            key_update_request_outstanding: false,
            sent_key_updates: 0,
            enable_secret_extraction: false,
            encrypt_failed: false,
            fips: false,
            quic: None,
            dtls: None,
            ech_offered: false,
            unbuffered: false,
            app_data_in_place: false,
            external_psk: None,
            #[cfg(feature = "tls12")]
            tls12_psk: None,
            external_psk_confirmed: false,
            cert_with_extern_psk: false,
            kernel: None,
            peer_external_binding: None,
            cached_info: Default::default(),
            heartbeat: None,
            openpgp: None,
            tls12_peer_raw_key: false,
        }
    }

    /// Whether there are TLS bytes waiting for `write_tls`.
    pub fn wants_write(&self) -> bool {
        !self.sendable_tls.is_empty()
    }

    /// The OCSP request blocking certificate authentication, if any.
    pub fn pending_revocation(&self) -> Option<&crate::revocation::RevocationQuery> {
        self.pending_revocation
            .as_deref()
            .map(|pending| pending.query())
    }

    /// The revocation result of the most recently verified peer identity.
    pub fn peer_revocation_status(&self) -> Option<crate::revocation::RevocationStatus> {
        self.peer_revocation_status
    }

    /// Whether the handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        !(self.may_send_application_data && self.may_receive_application_data)
    }

    /// The peer's certificate chain, end entity first, once received.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates.as_ref().map(|c| c.0.as_slice())
    }

    /// The peer's OpenPGP certificate (RFC 6091), once the peer has
    /// authenticated with it: its certificate validated, the
    /// [`OpenPgpVerifier`](crate::openpgp::OpenPgpVerifier) accepted it and
    /// its handshake signature verified. `peer_certificates` is then
    /// `None`.
    #[cfg(feature = "openpgp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "openpgp")))]
    pub fn peer_openpgp(&self) -> Option<&crate::openpgp::OpenPgpPeer> {
        self.openpgp.as_ref()?.peer.as_ref()
    }

    /// The negotiated ALPN protocol, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol.as_deref()
    }

    /// The negotiated cipher suite, once chosen.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite
    }

    /// The key exchange group used, once the exchange completed.
    pub fn negotiated_key_exchange_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        match self.kx_state {
            KxState::Complete(group) => Some(group),
            _ => None,
        }
    }

    /// The negotiated protocol version, once agreed.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        match self.negotiated_version {
            // The state machines run DTLS 1.3 as TLS 1.3.
            Some(ProtocolVersion::TLSv1_2) if self.is_dtls() => Some(ProtocolVersion::DTLSv1_2),
            Some(ProtocolVersion::TLSv1_3) if self.is_dtls() => Some(ProtocolVersion::DTLSv1_3),
            version => version,
        }
    }

    /// How the handshake completed, once it has.
    pub fn handshake_kind(&self) -> Option<HandshakeKind> {
        self.handshake_kind
    }

    /// The identity of the external PSK (RFC 9846 §4.3.11) the handshake
    /// authenticated with; for an imported PSK (RFC 9258), its external
    /// identity. `None` until the peer's Finished message has verified (which
    /// proves the peer holds the key), and for a handshake that used no
    /// external PSK.
    ///
    /// Such a handshake is reported as [`HandshakeKind::Full`] (or
    /// [`HandshakeKind::FullWithHelloRetryRequest`]); unless certificate
    /// authentication was negotiated on top of it (RFC 9973), there are no
    /// peer certificates. A session resumed from a ticket issued on such a
    /// connection ([`HandshakeKind::Resumed`]) reports the same identity.
    ///
    /// A peer that offers or accepts external PSKs may still complete a
    /// handshake without one (with certificates, or by resuming a session
    /// that used none): unless `require_external_psk` is set in the
    /// [`ClientConfig`](crate::ClientConfig) or
    /// [`ServerConfig`](crate::ServerConfig), check this after the handshake.
    ///
    /// A TLS 1.2 handshake with a PSK suite reports its key's identity
    /// (see [`crate::psk::tls12`]); such sessions are never resumed.
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        let identity = self.external_psk.as_ref().map(|psk| psk.identity());
        #[cfg(feature = "tls12")]
        let identity = identity.or(self.tls12_psk.as_ref().map(|psk| psk.identity()));
        identity.filter(|_| self.external_psk_confirmed)
    }

    /// Whether this completed handshake negotiated RFC 9973 with a fresh
    /// external PSK and server certificate or raw public key authentication.
    ///
    /// Returns false during the handshake and for resumed sessions.
    pub fn negotiated_cert_with_extern_psk(&self) -> bool {
        self.cert_with_extern_psk && self.external_psk_confirmed && !self.is_handshaking()
    }

    /// The external PSK to record in a ticket issued on this connection.
    pub(crate) fn external_psk_binding(
        &self,
        suites: &[SupportedCipherSuite],
        resumption_secret: &[u8],
    ) -> Result<Option<crate::psk::ExternalPskBinding>, Error> {
        let Some(psk) = self
            .external_psk
            .as_ref()
            .filter(|_| self.external_psk_confirmed)
        else {
            return Ok(None);
        };
        crate::psk::ExternalPskBinding::of(psk, suites, resumption_secret)
            .map(Some)
            .ok_or_else(|| Error::general("external PSK hash is unavailable in the provider"))
    }

    /// Whether every negotiated component claims FIPS validation.
    pub fn fips(&self) -> bool {
        self.fips
    }

    /// Whether the connection wants to read more TLS bytes: not when buffered
    /// plaintext is waiting for the application, not after the peer closed,
    /// not while a certificate status or client certificate URL answer is
    /// pending, not before we may send application data while our own
    /// handshake records wait to be written (a caller whose reads block
    /// must not wait for a peer that waits for those records), and not
    /// while more control records (such as answers the peer's messages
    /// call for) wait to be written than the send buffer limit, capped at
    /// 64 KiB, allows.
    pub fn wants_read(&self) -> bool {
        self.wants_read_while_writing()
            && (self.may_send_application_data || self.sendable_tls.is_empty())
            && !self.control_backlog_full()
    }

    /// Whether a caller whose reads never wait (a non-blocking or
    /// asynchronous driver) may read more TLS bytes while records are
    /// still queued for the peer. Like [`wants_read`](Self::wants_read),
    /// except that until we may send application data, neither our own
    /// unwritten handshake records nor their size stop it, just as
    /// `ConnectionCommon::read_tls` takes input then.
    ///
    /// Such a caller should read whenever this holds and the transport
    /// cannot take more of our records yet: over a transport that holds
    /// fewer bytes than both peers have queued (a pipe of a few bytes,
    /// say), two peers that stop reading until their own flight is out
    /// both wait to write, and the handshake never ends. Reading the
    /// peer's records lets its writes, and so ours, go on. What a
    /// handshake queues meanwhile is bounded by the handshake itself.
    pub fn wants_read_while_writing(&self) -> bool {
        self.received_plaintext.is_empty()
            && self.pending_revocation.is_none()
            && self.pending_certificate_url.is_none()
            && !self.has_received_close_notify
            && !(self.may_send_application_data && self.control_backlog_full())
    }

    /// Whether more control records (anything but application data) wait to
    /// be written than the send buffer limit, capped at
    /// [`DEFAULT_BUFFER_LIMIT`], allows. They are queued whatever the limit,
    /// and the peer's requests call for some (KeyUpdate answers,
    /// post-handshake authentication responses): past this backlog the
    /// connection stops reading until the transport takes them.
    pub(crate) fn control_backlog_full(&self) -> bool {
        let bound = self
            .sendable_tls
            .limit()
            .map_or(DEFAULT_BUFFER_LIMIT, |limit| {
                limit.min(DEFAULT_BUFFER_LIMIT)
            });
        self.sendable_tls.control_len() > bound
    }

    /// Sets the limit on buffered outgoing data.
    pub fn set_buffer_limit(&mut self, limit: Option<usize>) {
        self.sendable_plaintext.set_limit(limit);
        self.sendable_tls.set_limit(limit);
    }

    /// Queues a `close_notify` alert (once).
    pub fn send_close_notify(&mut self) {
        if self.sent_fatal_alert || self.has_sent_close_notify() {
            return;
        }
        debug!("Sending warning alert {:?}", AlertDescription::CloseNotify);
        self.send_warning_alert_no_log(AlertDescription::CloseNotify);
        self.sent_close_notify = true;
    }

    pub(crate) fn has_sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }

    pub(crate) fn set_max_fragment_size(&mut self, new: Option<usize>) -> Result<(), Error> {
        self.message_fragmenter.set_max_fragment_size(new)
    }

    /// The largest plaintext fragment we put in one record.
    pub(crate) fn max_fragment_len(&self) -> usize {
        self.message_fragmenter.max_fragment_len()
    }

    pub(crate) fn current_io_state(&self) -> IoState {
        IoState {
            tls_bytes_to_write: self.sendable_tls.len(),
            plaintext_bytes_to_read: self.received_plaintext.len(),
            peer_has_closed: self.has_received_close_notify,
            revocation_pending: self.pending_revocation.is_some(),
            client_certificate_url_pending: self.pending_certificate_url.is_some(),
        }
    }

    pub(crate) fn is_tls13(&self) -> bool {
        self.negotiated_version == Some(ProtocolVersion::TLSv1_3)
    }

    /// Whether this is a QUIC connection (RFC 9001).
    pub(crate) fn is_quic(&self) -> bool {
        self.quic.is_some()
    }

    /// Whether this is a DTLS connection (RFC 9147).
    pub(crate) fn is_dtls(&self) -> bool {
        self.dtls.is_some()
    }

    /// Buffers received application data for the application, or, for an
    /// unbuffered connection, notes that the record's plaintext is to be
    /// handed to the caller where it was decrypted.
    pub(crate) fn take_received_plaintext(&mut self, bytes: Payload<'_>) {
        if self.unbuffered {
            self.app_data_in_place = true;
            return;
        }
        self.received_plaintext.append(bytes.into_vec());
    }

    /// We may now send application data; flushes anything the application
    /// wrote before the handshake finished.
    pub(crate) fn start_outgoing_traffic(&mut self) {
        self.may_send_application_data = true;
        self.flush_plaintext();
    }

    /// Both directions may now carry application data.
    pub(crate) fn start_traffic(&mut self) {
        self.may_receive_application_data = true;
        self.start_outgoing_traffic();
    }

    /// Sends plaintext buffered before application data could flow. What
    /// the record layer does not take (a key refresh is due first) stays
    /// buffered and goes out after the refresh.
    pub(crate) fn flush_plaintext(&mut self) {
        if !self.may_send_application_data {
            return;
        }
        while let Some(buf) = self.sendable_plaintext.pop() {
            let sent = self.send_appdata_encrypt(buf.as_slice().into(), Limit::No);
            if sent < buf.len() {
                self.sendable_plaintext.prepend(buf[sent..].to_vec());
                break;
            }
        }
    }

    /// Buffers application data for after the handshake.
    pub(crate) fn buffer_plaintext(&mut self, payload: OutboundChunks<'_>) -> usize {
        self.sendable_plaintext.append_limited_copy(payload)
    }

    /// Sends application data now, or buffers it until the handshake finishes.
    pub(crate) fn send_plain(&mut self, payload: OutboundChunks<'_>, limit: Limit) -> usize {
        if !self.may_send_application_data {
            return match limit {
                Limit::Yes => self.buffer_plaintext(payload),
                Limit::No => self.sendable_plaintext.append(payload.to_vec()),
            };
        }
        self.send_appdata_encrypt(payload, limit)
    }

    /// Encrypts and sends 0-RTT data under the early traffic key.
    pub(crate) fn send_early_plaintext(&mut self, data: &[u8]) -> usize {
        debug_assert!(self.early_traffic);
        debug_assert!(self.record_layer.is_encrypting());
        if data.is_empty() {
            return 0;
        }
        self.send_appdata_encrypt(data.into(), Limit::Yes)
    }

    /// Queues a TLS 1.3 KeyUpdate message to be encrypted under the *current*
    /// key before the caller rotates to the next one, and records it.
    ///
    /// Callers go through [`Self::key_update_to_send`] first, which applies
    /// the RFC 9846 §4.7.3 sending rules.
    pub(crate) fn send_key_update(&mut self, request: KeyUpdateRequest) {
        let m = Message::build_key_update(request);
        self.send_msg_encrypt(m.into());
        self.sent_key_updates += 1;
        // Any KeyUpdate of ours moves our write key on, which is what an
        // owed response would have done.
        self.key_update_owed = false;
        if request == KeyUpdateRequest::UpdateRequested {
            self.key_update_request_outstanding = true;
        }
    }

    /// Applies the RFC 9846 §4.7.3 sending rules to a wanted KeyUpdate.
    ///
    /// Returns `None` when no further KeyUpdate may be sent because the
    /// epoch limit (2^48-1 key updates) was reached. `update_requested` is
    /// downgraded to `update_not_requested` while an earlier request of ours
    /// has not been answered by any KeyUpdate from the peer.
    pub(crate) fn key_update_to_send(&self, wanted: KeyUpdateRequest) -> Option<KeyUpdateRequest> {
        if self.sent_key_updates >= MAX_KEY_UPDATES {
            return None;
        }
        match wanted {
            KeyUpdateRequest::UpdateRequested if self.key_update_request_outstanding => {
                Some(KeyUpdateRequest::UpdateNotRequested)
            }
            other => Some(other),
        }
    }

    /// Records a KeyUpdate received from the peer (after its validation).
    ///
    /// Returns an error when the peer keeps requesting updates without
    /// sending application data in between: a local resource bound, not an
    /// RFC 9846 rule.
    pub(crate) fn received_key_update(
        &mut self,
        request: KeyUpdateRequest,
        max_requests: u8,
    ) -> Result<(), Error> {
        // Any KeyUpdate from the peer lifts the ban on sending another
        // `update_requested` of ours.
        self.key_update_request_outstanding = false;
        if request == KeyUpdateRequest::UpdateRequested {
            self.received_key_update_requests = self.received_key_update_requests.saturating_add(1);
            if self.received_key_update_requests > max_requests {
                return Err(self.send_fatal_alert(
                    AlertDescription::UnexpectedMessage,
                    PeerMisbehaved::TooManyKeyUpdateRequests,
                ));
            }
            // Answered once, after this flight is processed and before any
            // further application data: several requests received while we
            // were silent get a single response (RFC 9846 §4.7.3).
            self.key_update_owed = true;
        }
        Ok(())
    }

    /// Notes that the transport reached EOF.
    pub(crate) fn mark_eof(&mut self) {
        self.has_seen_eof = true;
    }
}

/// Whether `send_plain` respects the outgoing buffer limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    Yes,
    No,
}

impl fmt::Debug for CommonState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommonState")
            .field("side", &self.side)
            .field("negotiated_version", &self.negotiated_version)
            .field("suite", &self.suite)
            .field("handshake_kind", &self.handshake_kind)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
