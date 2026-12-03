//! The low-level DTLS connection API: datagrams in, datagrams out,
//! and timers, with no I/O of its own.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut, Range};
use core::time::Duration;

use browntls_pki::ServerName;

use super::cid::{AuthenticatedRecord, ConnectionIdUsage};
use super::state::{Dtls, Incoming, Settings};
use crate::common_state::{CommonState, Side};
use crate::conn::{ConnectionCore, SideData};
use crate::enums::{AlertDescription, ProtocolVersion};
use crate::error::Error;
use crate::msgs::alert::AlertMessagePayload;
use crate::msgs::base::Payload;
use crate::msgs::codec::Reader;
use crate::msgs::handshake::HandshakeMessagePayload;
use crate::msgs::message::{Message, MessagePayload};
use crate::sync::Arc;

/// What [`ConnectionCommon::read_datagram`] found in a datagram.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Received {
    app_data: Vec<Range<usize>>,
    early_data: Vec<Range<usize>>,
    authenticated_records: Vec<AuthenticatedRecord>,
}

impl Received {
    /// The application data the datagram carried: one range of the
    /// datagram buffer per record, where it was decrypted, in order. Only
    /// 1-RTT data (epoch 3 and later), never 0-RTT data.
    pub fn app_data(&self) -> &[Range<usize>] {
        &self.app_data
    }

    /// The 0-RTT data the datagram carried (RFC 9147 §6.1, epoch 1), on a
    /// server that accepted early data: one range of the datagram buffer
    /// per record, in order, as for [`Self::app_data`]. Early data can be
    /// replayed by an attacker: act on it only where that is safe. It is
    /// read until the client's Finished, within the server's
    /// `max_early_data_size`, and never acknowledged.
    pub fn early_data(&self) -> &[Range<usize>] {
        &self.early_data
    }

    /// Records checked for this association, traffic-key authentication
    /// and replay. Unprotected, replayed and rejected records never appear.
    /// This metadata does not authorize a change of peer address.
    pub fn authenticated_records(&self) -> &[AuthenticatedRecord] {
        &self.authenticated_records
    }
}

/// A DTLS connection, client or server, without I/O.
///
/// Feed it each datagram received from the peer with
/// [`Self::read_datagram`], send what [`Self::write_datagram`] produces
/// until it returns `false` (after every call that may queue something:
/// reads, sends, timeouts, closing), and call [`Self::handle_timeout`] once
/// [`Self::next_timeout`] has passed. Times are durations since any fixed
/// origin of a monotonic clock the caller chooses, used consistently.
///
/// It dereferences to [`CommonState`] for the negotiated parameters and
/// handshake progress; [`CommonState::protocol_version`] reports
/// [`ProtocolVersion::DTLSv1_3`] or [`ProtocolVersion::DTLSv1_2`].
pub struct ConnectionCommon<Data> {
    /// Crate-visible for the exported authenticators (RFC 9261), whose
    /// methods run on the core of every connection type.
    pub(crate) core: ConnectionCore<Data>,
}

impl<Data: SideData> ConnectionCommon<Data> {
    fn new(mut core: ConnectionCore<Data>) -> Self {
        // Application data stays in the caller's datagram.
        core.common_state.unbuffered = true;
        Self { core }
    }

    pub(super) fn dtls(&self) -> &Dtls {
        match &self.core.common_state.dtls {
            Some(dtls) => dtls,
            None => unreachable!("DTLS connection without DTLS state"),
        }
    }

    pub(super) fn dtls_mut(&mut self) -> &mut Dtls {
        dtls_of(&mut self.core.common_state)
    }

    /// Processes one datagram received from the peer, decrypting it in
    /// place.
    ///
    /// Records that do not authenticate, are replayed or cannot be
    /// delimited are dropped silently (RFC 9147 §4.5.2). An error means the
    /// connection failed: send what [`Self::write_datagram`] still produces
    /// (the alert), then stop.
    pub fn read_datagram(&mut self, datagram: &mut [u8], now: Duration) -> Result<Received, Error> {
        let mut state = self.core.take_state()?;
        let mut received = Received::default();
        self.dtls_mut().note_received_datagram(datagram.len());
        self.dtls_mut().begin_input(now);
        let mut at = 0;
        loop {
            let common = &mut self.core.common_state;
            // RFC 9846 §6.1: nothing after close_notify is processed.
            if common.has_received_close_notify {
                break;
            }
            let handshaking = common.is_handshaking();
            let incoming = match dtls_of(common).read_record(datagram, &mut at, handshaking) {
                Ok(incoming) => incoming,
                Err(err) => {
                    let desc = match &err {
                        Error::InvalidMessage(e) => AlertDescription::from(*e),
                        Error::DecryptError => AlertDescription::BadRecordMac,
                        Error::PeerSentOversizedRecord => AlertDescription::RecordOverflow,
                        _ => AlertDescription::UnexpectedMessage,
                    };
                    let err = common.send_fatal_alert(desc, err);
                    return Err(self.fail(err));
                }
            };
            if let Some(record) = dtls_of(common).authenticated_record.take() {
                received.authenticated_records.push(record);
            }
            let message = match incoming {
                Incoming::End => break,
                Incoming::Handled => None,
                #[cfg(feature = "tls12")]
                Incoming::ChangeCipherSpec => None,
                Incoming::Alert(level, description) => Some(Message {
                    version: ProtocolVersion::TLSv1_3,
                    payload: MessagePayload::Alert(AlertMessagePayload { level, description }),
                }),
                Incoming::EarlyData(range) => {
                    received.early_data.push(range);
                    None
                }
                Incoming::ApplicationData(range) => {
                    let message = Message {
                        version: ProtocolVersion::TLSv1_3,
                        payload: MessagePayload::ApplicationData(Payload::Borrowed(
                            &datagram[range.clone()],
                        )),
                    };
                    state = match ConnectionCore::process_msg(
                        &mut self.core.common_state,
                        &mut self.core.data,
                        state,
                        message,
                    ) {
                        Ok(next) => next,
                        Err(err) => return Err(self.fail(err)),
                    };
                    if core::mem::take(&mut self.core.common_state.app_data_in_place) {
                        received.app_data.push(range);
                    }
                    None
                }
            };
            if let Some(message) = message {
                state = match ConnectionCore::process_msg(
                    &mut self.core.common_state,
                    &mut self.core.data,
                    state,
                    message,
                ) {
                    Ok(next) => next,
                    Err(err) => return Err(self.fail(err)),
                };
            }
            state = self.deliver_handshake(state)?;
        }
        self.core.state = Ok(state);
        self.after_input(now)?;
        if self.core.common_state.has_received_close_notify {
            // Nothing the peer sends is processed any more, its ACKs
            // included.
            self.dtls_mut().peer_closed();
        }
        Ok(received)
    }

    /// Fails the connection with `err`: from now on it only sends the
    /// alerts already queued.
    fn fail(&mut self, err: Error) -> Error {
        self.dtls_mut().abandon();
        self.core.fail(err)
    }

    fn check_output_limit(&mut self) -> Result<(), Error> {
        match self.core.common_state.check_dtls_output_limit() {
            Ok(()) => Ok(()),
            Err(err) => Err(self.fail(err)),
        }
    }

    /// Hands the peer's complete handshake messages, in order, to the
    /// state machine.
    fn deliver_handshake(
        &mut self,
        mut state: Box<dyn crate::conn::State<Data>>,
    ) -> Result<Box<dyn crate::conn::State<Data>>, Error> {
        loop {
            let common = &mut self.core.common_state;
            if common.pending_revocation.is_some()
                || common.pending_certificate_url.is_some()
                || common.has_received_close_notify
            {
                return Ok(state);
            }
            #[cfg(feature = "tls12")]
            if state.expects_dtls12_ccs() && dtls_of(common).take_v12_ccs() {
                state = match ConnectionCore::process_msg(
                    common,
                    &mut self.core.data,
                    state,
                    Message {
                        version: ProtocolVersion::TLSv1_2,
                        payload: MessagePayload::ChangeCipherSpec(
                            crate::msgs::ccs::ChangeCipherSpecPayload,
                        ),
                    },
                ) {
                    Ok(next) => next,
                    Err(err) => return Err(self.fail(err)),
                };
                continue;
            }
            let Some((epoch, bytes)) = dtls_of(common).next_message() else {
                return Ok(state);
            };
            let handshaking = common.is_handshaking();
            match dtls_of(common).handle_cid_message(epoch, &bytes, handshaking) {
                Ok(true) => continue,
                Ok(false) => {}
                Err((alert, err)) => {
                    let err = common.send_fatal_alert(alert, err);
                    return Err(self.fail(err));
                }
            }
            let version = common
                .negotiated_version
                .unwrap_or(ProtocolVersion::TLSv1_2);
            let result =
                match HandshakeMessagePayload::read_dtls(&mut Reader::init(&bytes), version) {
                    Ok(parsed) => {
                        #[cfg(feature = "tls12")]
                        let canonical;
                        let encoded = &bytes;
                        #[cfg(feature = "tls12")]
                        let encoded = if dtls_of(common).is_v12()
                            && bytes.first()
                                != Some(&u8::from(crate::enums::HandshakeType::ClientHello))
                        {
                            canonical = super::v12::canonical(&bytes, dtls_of(common).received_seq);
                            &canonical
                        } else {
                            encoded
                        };
                        ConnectionCore::process_msg(
                            common,
                            &mut self.core.data,
                            state,
                            Message {
                                version,
                                payload: MessagePayload::Handshake {
                                    parsed,
                                    encoded: Payload::Borrowed(encoded),
                                },
                            },
                        )
                    }
                    Err(err) => {
                        Err(common.send_fatal_alert(AlertDescription::from(err), Error::from(err)))
                    }
                };
            state = match result {
                Ok(next) => next,
                Err(err) => return Err(self.fail(err)),
            };
            self.check_output_limit()?;
        }
    }

    /// Sends the KeyUpdate with `update_requested` that failed decryptions
    /// asked for (RFC 9147 §4.5.3, `super::integrity`) once no KeyUpdate of
    /// ours awaits its acknowledgement. Nothing is sent after our
    /// close_notify or at the KeyUpdate cap: the integrity limit then
    /// applies as it is.
    fn request_peer_key_update(&mut self) -> Result<(), Error> {
        if !self.dtls().peer_key_update_wanted || self.dtls().key_update_pending() {
            return Ok(());
        }
        match self.core.refresh_traffic_keys() {
            Err(Error::HandshakeNotComplete) => return Ok(()),
            Ok(()) | Err(Error::EncryptError) => {}
            Err(err) => return Err(self.fail(err)),
        }
        self.dtls_mut().peer_key_update_wanted = false;
        self.check_output_limit()
    }

    /// What follows every input: a KeyUpdate owed to the peer or due for
    /// the confidentiality limit, and the acknowledgement decisions.
    fn after_input(&mut self, now: Duration) -> Result<(), Error> {
        if let Err(err) = self.dtls_mut().answer_cid_request() {
            let err = self
                .core
                .common_state
                .send_fatal_alert(AlertDescription::InternalError, err);
            return Err(self.fail(err));
        }
        if !self.dtls().key_update_pending() && self.core.common_state.pending_revocation.is_none()
        {
            self.request_peer_key_update()?;
            self.core.maybe_send_key_update()?;
        }
        self.check_output_limit()?;
        let handshaking = self.core.common_state.is_handshaking();
        self.dtls_mut().end_input(handshaking, now);
        Ok(())
    }

    /// Appends the next datagram to send to `out`; returns whether there
    /// was one. Call it until it returns `false`.
    ///
    /// One transmission carries at most ten records of handshake messages
    /// (RFC 9147 §5.8.3): the rest of a larger DTLS 1.3 flight follows only
    /// after the peer's ACK is read or a timer fires, so a caller must keep
    /// reading datagrams and calling [`Self::handle_timeout`] once
    /// [`Self::next_timeout`] has passed, on a clock that advances.
    ///
    /// This works after the connection failed too, to send its alert.
    pub fn write_datagram(&mut self, out: &mut Vec<u8>, now: Duration) -> Result<bool, Error> {
        self.check_output_limit()?;
        let start = out.len();
        let result = self.dtls_mut().write_datagram(out, now);
        // An ACK may have released the keys of our KeyUpdate; a KeyUpdate
        // that waited for that can go now.
        if result.is_ok()
            && !self.dtls().key_update_pending()
            && self.core.state.is_ok()
            && let Err(err) = self.request_peer_key_update()
        {
            out.truncate(start);
            return Err(err);
        }
        if result.is_ok()
            && !self.dtls().key_update_pending()
            && self.core.state.is_ok()
            && (self.core.common_state.key_update_owed
                || self.core.common_state.refresh_traffic_keys_pending)
        {
            self.core.maybe_send_key_update()?;
        }
        if let Err(err) = self.check_output_limit() {
            out.truncate(start);
            return Err(err);
        }
        result
    }

    /// Whether this endpoint has queued a `close_notify` for transmission.
    pub fn local_close_notify_queued(&self) -> bool {
        self.core.common_state.has_sent_close_notify()
    }

    /// Whether the peer sent `close_notify`; nothing it sends afterwards
    /// is processed.
    pub fn peer_has_closed(&self) -> bool {
        self.core.common_state.has_received_close_notify
    }

    /// Whether [`Self::write_datagram`] has something to send at `now`: not
    /// what the ten-record limit of a transmission holds back until the
    /// next ACK or timer.
    pub fn wants_write(&self, now: Duration) -> bool {
        self.dtls().wants_write(now)
    }

    /// Seals `data` as one application data record, appended to `out` as
    /// a datagram of its own. Application data is never fragmented: it
    /// must fit one datagram ([`Self::max_application_data`]). Until the
    /// client's address is validated, a server that skipped the cookie
    /// exchange refuses (half-RTT) data while its handshake flight or a
    /// retransmission of it waits for [`Self::write_datagram`], and data
    /// beyond its amplification limit (see
    /// [`Settings::with_early_data_without_cookie`]).
    pub fn send(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if let Err(err) = &self.core.state {
            return Err(err.clone());
        }
        let common = &mut self.core.common_state;
        if !common.may_send_application_data || common.has_sent_close_notify() {
            return Err(Error::HandshakeNotComplete);
        }
        let dtls = dtls_of(common);
        dtls.check_application_allowance(data.len())?;
        let start = out.len();
        let refresh = dtls.seal_application_data(out, data)?;
        dtls.note_sent_datagram(out.len() - start);
        if refresh {
            common.dtls_keys_running_out();
        }
        Ok(())
    }

    /// The most application data one [`Self::send`] takes, once the
    /// handshake is complete.
    pub fn max_application_data(&self) -> Option<usize> {
        self.dtls().max_application_data()
    }

    /// The locally issued, nonempty receiving CIDs for wrapper lookup.
    /// All remain valid for this association's lifetime, including IDs in
    /// unacknowledged updates. A lookup match still requires
    /// [`Self::read_datagram`] and its checked metadata before use.
    pub fn local_connection_ids(&self) -> impl Iterator<Item = &[u8]> {
        self.dtls().cid.local_ids()
    }

    /// The nonempty CID used to send protected records to the peer.
    pub fn outbound_connection_id(&self) -> Option<&[u8]> {
        let id = self.dtls().cid.outbound();
        (!id.is_empty()).then_some(id)
    }

    /// Issues up to `count` fresh, fixed-length receiving IDs. Returns the
    /// number actually issued; the lifetime cap includes the initial ID.
    /// Only one NewConnectionId may await ACK. An immediate update requires
    /// at least one fresh ID; an exhausted spare response may contain none.
    pub fn issue_connection_ids(
        &mut self,
        count: u8,
        usage: ConnectionIdUsage,
    ) -> Result<usize, Error> {
        self.check_cid_rotation_ready()?;
        let issued = self.dtls_mut().issue_cids(count, usage)?;
        self.check_output_limit()?;
        Ok(issued)
    }

    /// Requests at most [`super::MAX_CONNECTION_IDS`] peer IDs. A new
    /// request waits for both the previous ACK and a NewConnectionId
    /// response, which may contain fewer IDs, including none.
    pub fn request_connection_ids(&mut self, count: u8) -> Result<(), Error> {
        self.check_cid_rotation_ready()?;
        self.dtls_mut().request_cids(count)?;
        self.check_output_limit()
    }

    /// How many spare peer IDs (from the peer's NewConnectionId messages,
    /// RFC 9147 §9) wait behind [`Self::outbound_connection_id`].
    pub fn spare_outbound_connection_ids(&self) -> usize {
        self.dtls().cid.spare_count()
    }

    /// Stops using the peer's current ID and sends with its next spare
    /// one, in the order the peer provided them (RFC 9147 §9), for
    /// example on a new local address or port, where reusing an ID would
    /// link the two paths (RFC 9147 §11, RFC 9853 §9). Returns `false`,
    /// changing nothing, when there is no spare: ask for some with
    /// [`Self::request_connection_ids`]. DTLS 1.3 only, after the
    /// handshake; fails, keeping the current ID, when the spare does not
    /// leave room at the MTU for a handshake fragment and an ACK.
    ///
    /// The peer keeps accepting every ID it issued, so records in flight
    /// under the retired one still arrive. Only the ID this side sends
    /// with changes: the peer's records keep the ID it sends with, which
    /// only this side's new IDs ([`Self::issue_connection_ids`]) and the
    /// peer's own rotation change.
    pub fn rotate_outbound_connection_id(&mut self) -> Result<bool, Error> {
        self.check_cid_rotation_ready()?;
        self.dtls_mut().rotate_peer_cid()
    }

    fn check_cid_rotation_ready(&self) -> Result<(), Error> {
        self.check_cid_ready()?;
        if self.dtls().is_v12() {
            return Err(Error::General(
                "DTLS 1.2 connection IDs do not rotate".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn check_cid_ready(&self) -> Result<(), Error> {
        if let Err(err) = &self.core.state {
            return Err(err.clone());
        }
        if self.core.common_state.is_handshaking() {
            return Err(Error::HandshakeNotComplete);
        }
        if self.core.common_state.has_sent_close_notify()
            || self.core.common_state.has_received_close_notify
        {
            return Err(Error::General("DTLS connection is closed".into()));
        }
        Ok(())
    }

    /// When [`Self::handle_timeout`] is next due, if anything waits on a
    /// timer.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.dtls().next_timeout()
    }

    /// Acts on the timers that expired by `now`: retransmissions and
    /// delayed acknowledgements. Then call [`Self::write_datagram`].
    ///
    /// Fails when the peer acknowledged nothing through repeated
    /// retransmissions.
    pub fn handle_timeout(&mut self, now: Duration) -> Result<(), Error> {
        if let Err(err) = self.dtls_mut().handle_timeout(now) {
            return Err(self.fail(err));
        }
        Ok(())
    }

    /// The largest datagram this connection sends.
    pub fn mtu(&self) -> usize {
        self.dtls().mtu()
    }

    /// Sets the largest datagram this connection sends: the path MTU less
    /// the IP and UDP headers. The default, 1200 bytes, suits any IPv6
    /// path; 256 to 65507 bytes are accepted, provided a selected peer CID
    /// leaves room for a handshake fragment and a one-record ACK. A later
    /// selection of a longer CID can also make `write_datagram` fail until
    /// this limit is raised.
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        self.dtls_mut().set_mtu(mtu)
    }

    /// Derives keying material bound to this session (RFC 9846 §7.5, with
    /// the DTLS 1.3 label prefix).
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

    /// Updates our sending keys and asks the peer to update theirs
    /// (RFC 9147 §8). While an earlier KeyUpdate of ours awaits its
    /// acknowledgement the update waits for it.
    pub fn refresh_traffic_keys(&mut self) -> Result<(), Error> {
        if self.dtls().key_update_pending() {
            self.core.common_state.refresh_traffic_keys_pending = true;
            return Ok(());
        }
        self.core.refresh_traffic_keys()?;
        self.check_output_limit()
    }

    /// Supplies the result of the current OCSP query and continues the
    /// handshake with the messages already received.
    pub fn resolve_peer_revocation(
        &mut self,
        id: u64,
        response: crate::revocation::RevocationResponse,
        now: Duration,
    ) -> Result<(), Error> {
        self.core.resolve_peer_revocation(id, response)?;
        let state = self.core.take_state()?;
        self.dtls_mut().begin_input(now);
        let state = self.deliver_handshake(state)?;
        self.core.state = Ok(state);
        self.after_input(now)
    }
}

fn dtls_of(common: &mut CommonState) -> &mut Dtls {
    match &mut common.dtls {
        Some(dtls) => dtls,
        None => unreachable!("DTLS connection without DTLS state"),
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
        f.debug_struct("dtls::ConnectionCommon")
            .field("common", &self.core.common_state)
            .finish_non_exhaustive()
    }
}

/// A DTLS client connection, using DTLS 1.3 by default.
pub struct ClientConnection {
    pub(super) inner: ConnectionCommon<crate::client::ClientConnectionData>,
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
        Self::new_with_versions(config, name, super::Versions::default())
    }

    /// Starts a handshake under an explicit endpoint version policy.
    pub fn new_with_versions(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        versions: super::Versions,
    ) -> Result<Self, Error> {
        Self::new_with_settings(config, name, Settings::default().with_versions(versions))
    }

    /// Starts a DTLS client with explicit DTLS-only settings.
    pub fn new_with_settings(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        settings: Settings,
    ) -> Result<Self, Error> {
        Self::start(config, name, None, settings)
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
        let (name, identity) = identity.into_parts();
        Self::start(config, name, Some(identity), settings)
    }

    fn start(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        identity: Option<crate::ServiceIdentity>,
        settings: Settings,
    ) -> Result<Self, Error> {
        let mut dtls = Dtls::new(Side::Client, settings);
        dtls.initialize_cids(config.crypto_provider().secure_random)?;
        let core = ConnectionCore::for_dtls_client(config, name, identity, dtls)?;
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

/// A DTLS server connection, using DTLS 1.3 by default.
pub struct ServerConnection {
    pub(super) inner: ConnectionCommon<crate::server::ServerConnectionData>,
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
        Self::new_with_versions(config, peer_address, super::Versions::default())
    }

    /// Accepts certificate handshakes under an explicit version policy.
    pub fn new_with_versions(
        config: Arc<crate::ServerConfig>,
        peer_address: &[u8],
        versions: super::Versions,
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
        super::acceptor::first_client_hello(datagram).is_some_and(|(header, ..)| {
            header.fragment_offset != 0
                && self.inner.dtls().reassembler.is_reassembling(
                    header.message_seq,
                    header.typ,
                    header.length,
                    0,
                )
        })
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
