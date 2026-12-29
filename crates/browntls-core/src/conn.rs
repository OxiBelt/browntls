//! The connection core: feeding records to the handshake state machine and
//! the buffered I/O API around it.

mod buffered;
mod certificate_url;
#[cfg(all(test, feature = "std", feature = "native"))]
mod control_backlog_tests;
mod secrets;

use alloc::boxed::Box;
use core::fmt::Debug;
use core::mem;
use core::ops::Range;

pub use buffered::ConnectionCommon;
#[cfg(feature = "std")]
pub use buffered::{Connection, Reader, Writer};

use crate::common_state::{CommonState, IoState};
use crate::enums::{AlertDescription, ContentType, ProtocolVersion};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::log::{debug, trace};
use crate::msgs::base::Payload;
use crate::msgs::codec::Reader as CodecReader;
use crate::msgs::deframer::{Deframed, DeframerBuffer, DeframerVecBuffer, MessageDeframer};
use crate::msgs::enums::KeyUpdateRequest;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{InboundPlainMessage, Message, MessagePayload};
use crate::revocation::{RevocationCheck, RevocationResponse, RevocationStatus};
use crate::suites::PartiallyExtractedSecrets;

/// One position in the handshake state machine.
pub(crate) trait State<Data>: Send + Sync {
    #[cfg(feature = "tls12")]
    fn expects_dtls12_ccs(&self) -> bool {
        false
    }

    /// Handles `message`, returning the next state.
    fn handle(
        self: Box<Self>,
        cx: &mut Context<'_, Data>,
        message: Message<'_>,
    ) -> Result<Box<dyn State<Data>>, Error>;

    /// Continues authentication after the final pending OCSP response.
    fn resume_revocation(
        self: Box<Self>,
        _cx: &mut Context<'_, Data>,
        _status: Option<RevocationStatus>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        Err(Error::general("no revocation continuation"))
    }

    /// Continues a TLS 1.2 server handshake with the client certificate
    /// chain fetched for a CertificateURL message (RFC 6066 §5).
    fn resume_client_certificate_url(
        self: Box<Self>,
        _cx: &mut Context<'_, Data>,
        _chain: crate::msgs::handshake::CertificateChain<'static>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        Err(Error::general("no client certificate URL continuation"))
    }

    /// RFC 5705 / RFC 8446 §7.5 keying material export.
    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: Option<&[u8]>,
    ) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    /// The current traffic secrets, for kernel offload.
    fn extract_secrets(&self) -> Result<PartiallyExtractedSecrets, Error> {
        Err(Error::HandshakeNotComplete)
    }

    /// Sends a KeyUpdate carrying `request` under the current write key,
    /// then rotates to the next one (TLS 1.3). The caller has already
    /// applied the RFC 9846 §4.7.3 sending rules.
    fn send_key_update(
        &mut self,
        _common: &mut CommonState,
        _request: KeyUpdateRequest,
    ) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    /// Sends a post-handshake CertificateRequest (TLS 1.3 servers only,
    /// RFC 9846 §4.7.2).
    fn request_client_auth(&mut self, _cx: &mut Context<'_, Data>) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    /// Hook called when a record failed to decrypt.
    fn handle_decrypt_error(&self) {}

    /// Kernel offload: the kernel delivered non-empty application data,
    /// which renews the budgets of requests the peer may make without
    /// sending data (the state machine sees no application data records).
    fn received_application_data(&mut self, common: &mut CommonState) {
        common.received_key_update_requests = 0;
    }
}

/// What a state handler sees besides the message.
pub(crate) struct Context<'a, Data> {
    pub(crate) common: &'a mut CommonState,
    pub(crate) data: &'a mut Data,
}

/// Per-side connection data.
///
/// `Send + Sync` so that a [`Writer`], which borrows the whole connection,
/// stays `Send + Sync` like the connection itself.
pub trait SideData: Debug + Send + Sync {
    /// Called once when the connection fails for good, with the version
    /// negotiated so far.
    ///
    /// RFC 5246 §7.2.2: sessions corresponding to a connection that ended
    /// with a fatal alert cannot be resumed.
    #[doc(hidden)]
    fn on_fatal_error(&mut self, _negotiated_version: Option<ProtocolVersion>) {}

    /// Whether the record just processed was 0-RTT data that an unbuffered
    /// server left in place (clears the flag).
    #[doc(hidden)]
    fn take_early_data_in_place(&mut self) -> bool {
        false
    }

    /// Whether accepted 0-RTT data is buffered unread (server only).
    #[doc(hidden)]
    fn has_unread_early_data(&self) -> bool {
        false
    }
}

/// What [`ConnectionCore::process_one`] consumed.
#[derive(Debug)]
pub(crate) enum Processed {
    /// A message that the state machine dealt with entirely.
    Message,
    /// An application data record that an unbuffered connection left in
    /// place: its plaintext, as a range into the buffer's underlying storage
    /// (see [`DeframerBuffer::position`]).
    AppData(Range<usize>),
    /// Like [`Self::AppData`], for 0-RTT data accepted by a server.
    EarlyData(Range<usize>),
}

/// Where the read key stood before a handshake message was processed; see
/// [`ConnectionCore::check_read_key_change`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadEpoch {
    decrypting: bool,
    seq: u64,
}

/// The state after [`ConnectionCore::process_one`], and what it consumed
/// (`None`: no complete unit was buffered).
pub(crate) type Step<Data> = (Box<dyn State<Data>>, Option<Processed>);

/// The state machine plus everything it needs.
pub(crate) struct ConnectionCore<Data> {
    pub(crate) state: Result<Box<dyn State<Data>>, Error>,
    pub(crate) data: Data,
    pub(crate) common_state: CommonState,
    pub(crate) deframer: MessageDeframer,
}

impl<Data: SideData> ConnectionCore<Data> {
    pub(crate) fn new(state: Box<dyn State<Data>>, data: Data, common_state: CommonState) -> Self {
        Self {
            state: Ok(state),
            data,
            common_state,
            deframer: MessageDeframer::default(),
        }
    }

    /// Processes every complete record in `buffer`.
    pub(crate) fn process_new_packets(
        &mut self,
        buffer: &mut DeframerVecBuffer,
    ) -> Result<IoState, Error> {
        let mut state = self.take_state()?;

        if self.common_state.encrypt_failed {
            return Err(self.fail(Error::EncryptError));
        }

        loop {
            if self.common_state.has_received_close_notify
                || self.common_state.pending_revocation.is_some()
                || self.common_state.pending_certificate_url.is_some()
            {
                // RFC 8446 §6.1: everything after close_notify is ignored.
                break;
            }

            let (next, processed) = self.process_one(state, buffer)?;
            state = next;
            if processed.is_none() {
                break;
            }
        }

        self.state = Ok(state);

        if self.common_state.pending_revocation.is_none()
            && self.common_state.pending_certificate_url.is_none()
        {
            self.maybe_send_key_update()?;
        }

        Ok(self.common_state.current_io_state())
    }

    /// QUIC (RFC 9001 §4.1.3): processes in-order handshake bytes taken from
    /// CRYPTO frames. There is no record layer; the bytes are TLS handshake
    /// messages, possibly fragmented or coalesced.
    pub(crate) fn read_quic_handshake(&mut self, data: &[u8]) -> Result<(), Error> {
        let used = self.read_quic_handshake_partial(data)?;
        self.deframer
            .joiner
            .defer(&data[used..])
            .map_err(|err| self.quic_input_error(err))
    }

    fn quic_input_error(&mut self, err: Error) -> Error {
        let err = match err {
            Error::InvalidMessage(e) => self
                .common_state
                .send_fatal_alert(AlertDescription::from(e), err),
            other => other,
        };
        self.fail(err)
    }

    /// Process an exact prefix. In particular, leave a coalesced suffix
    /// with the caller if a continuation is needed.
    pub(crate) fn read_quic_handshake_partial(&mut self, mut data: &[u8]) -> Result<usize, Error> {
        let mut state = self.take_state()?;
        let initial = data.len();
        while self.common_state.pending_revocation.is_none() {
            if self
                .common_state
                .quic
                .as_ref()
                .is_some_and(|q| q.validate_params)
            {
                break;
            }
            #[cfg(feature = "quic-extended-key-update")]
            if self
                .common_state
                .quic
                .as_ref()
                .and_then(|q| q.eku.as_ref())
                .is_some_and(|eku| eku.paused())
            {
                break;
            }
            let needed = self
                .deframer
                .joiner
                .needed()
                .map_err(|err| self.quic_input_error(err))?;
            if needed != 0 {
                if data.is_empty() {
                    break;
                }
                let take = data.len().min(needed);
                self.deframer
                    .joiner
                    .push(&data[..take])
                    .map_err(|err| self.quic_input_error(err))?;
                data = &data[take..];
            }
            let Some(len) = self.deframer.joiner.complete_message_len() else {
                continue;
            };
            let read_level = self.common_state.quic.as_ref().map(|q| q.read_level);
            let version = self
                .common_state
                .negotiated_version
                .unwrap_or(ProtocolVersion::TLSv1_2);
            let bytes = &self.deframer.joiner.buffered()[..len];
            let result =
                match HandshakeMessagePayload::read_version(&mut CodecReader::init(bytes), version)
                {
                    Ok(parsed) => {
                        let msg = Message {
                            version,
                            payload: MessagePayload::Handshake {
                                parsed,
                                encoded: Payload::Borrowed(bytes),
                            },
                        };
                        Self::process_msg(&mut self.common_state, &mut self.data, state, msg)
                    }
                    #[cfg(feature = "quic-extended-key-update")]
                    Err(InvalidMessage::UnsolicitedCertificateFlags) => {
                        Err(self.common_state.send_fatal_alert(
                            AlertDescription::IllegalParameter,
                            InvalidMessage::DisallowedCertificateExtension,
                        ))
                    }
                    Err(err) => Err(self
                        .common_state
                        .send_fatal_alert(AlertDescription::from(err), Error::from(err))),
                };
            self.deframer.joiner.consume(len);
            state = match result {
                Ok(next) => next,
                Err(err) => return Err(self.fail(err)),
            };

            // RFC 9001 §4.1.3: once the peer moves to a new encryption
            // level, no data of the previous level may remain
            // unconsumed. That is a QUIC PROTOCOL_VIOLATION, not a TLS
            // alert.
            let level_changed = self.common_state.quic.as_ref().map(|q| q.read_level) != read_level;
            if level_changed && (!self.deframer.joiner.is_empty() || !data.is_empty()) {
                return Err(self.fail(PeerMisbehaved::KeyEpochWithPendingFragment.into()));
            }
        }
        self.state = Ok(state);
        Ok(initial - data.len())
    }

    pub(crate) fn resolve_peer_revocation(
        &mut self,
        id: u64,
        response: RevocationResponse,
    ) -> Result<(), Error> {
        if self
            .common_state
            .pending_revocation()
            .map(|query| query.id())
            != Some(id)
        {
            return Err(Error::general("no matching pending revocation request"));
        }
        let Some(pending) = self.common_state.pending_revocation.take() else {
            return Err(Error::general("no pending revocation request"));
        };
        let result = match pending.resolve(response) {
            Ok(RevocationCheck::Pending(next)) => {
                self.common_state.pending_revocation = Some(next);
                return Ok(());
            }
            Ok(RevocationCheck::Complete(status)) => {
                let state = self.take_state()?;
                state.resume_revocation(
                    &mut Context {
                        common: &mut self.common_state,
                        data: &mut self.data,
                    },
                    status,
                )
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(state) => {
                self.state = Ok(state);
                Ok(())
            }
            Err(err) => {
                let err =
                    crate::client::tls13::send_cert_path_error_alert(&mut self.common_state, err);
                Err(self.fail(err))
            }
        }
    }

    /// Takes the state machine out of `self.state` for processing, or
    /// returns the error that ended the connection.
    pub(crate) fn take_state(&mut self) -> Result<Box<dyn State<Data>>, Error> {
        match mem::replace(&mut self.state, Err(Error::HandshakeNotComplete)) {
            Ok(state) => Ok(state),
            Err(e) => {
                self.state = Err(e.clone());
                Err(e)
            }
        }
    }

    /// Deframes and processes one unit of `buffer`: a whole handshake
    /// message, or one non-handshake record.
    ///
    /// Returns the next state, and `None` instead of a [`Processed`] when
    /// `buffer` holds no complete unit. On error the connection has failed
    /// ([`Self::fail`]) and the state is gone.
    pub(crate) fn process_one(
        &mut self,
        state: Box<dyn State<Data>>,
        buffer: &mut impl DeframerBuffer,
    ) -> Result<Step<Data>, Error> {
        let item = match self.deframer.pop(
            &mut self.common_state.record_layer,
            self.common_state.negotiated_version,
            buffer,
        ) {
            Ok(Some(item)) => item,
            Ok(None) => return Ok((state, None)),
            Err(err) => {
                let err = self.handle_deframe_error(err, &*state);
                return Err(self.fail(err));
            }
        };

        let mut processed = Processed::Message;
        let result = match item {
            Deframed::Handshake { len, version } => {
                let epoch = self.read_epoch();
                let bytes = &self.deframer.joiner.buffered()[..len];
                let parse_version = self.common_state.negotiated_version.unwrap_or(version);
                let result = match crate::openpgp::state::read_handshake(
                    bytes,
                    parse_version,
                    self.common_state.openpgp.as_deref(),
                )
                .unwrap_or_else(|| {
                    crate::cached_info::read_handshake(
                        bytes,
                        parse_version,
                        self.common_state.cached_info.expect_hash_form,
                        self.common_state.tls12_peer_raw_key,
                    )
                }) {
                    Ok(parsed) => {
                        let msg = Message {
                            version,
                            payload: MessagePayload::Handshake {
                                parsed,
                                encoded: Payload::Borrowed(bytes),
                            },
                        };
                        Self::process_msg(&mut self.common_state, &mut self.data, state, msg)
                    }
                    Err(err) => {
                        let err = self
                            .common_state
                            .send_fatal_alert(AlertDescription::from(err), Error::from(err));
                        Err(err)
                    }
                };
                self.deframer.joiner.consume(len);
                result.and_then(|next| self.check_read_key_change(epoch).map(|()| next))
            }
            Deframed::Record {
                typ,
                version,
                plaintext,
                consumed,
                want_close_before_decrypt,
            } => {
                if want_close_before_decrypt {
                    self.common_state.send_close_notify();
                }
                // `plaintext` is relative to the buffer as `pop` left it.
                let position = buffer.position();
                let in_storage = position + plaintext.start..position + plaintext.end;
                let payload = &buffer.filled()[plaintext];
                // RFC 6520: heartbeat records, once negotiated.
                let result = if typ == ContentType::Heartbeat
                    && self.common_state.receive_heartbeat(payload)
                {
                    Ok(state)
                } else {
                    match Message::try_from(InboundPlainMessage::new(typ, version, payload)) {
                        Ok(msg) => {
                            Self::process_msg(&mut self.common_state, &mut self.data, state, msg)
                        }
                        Err(err) => Err(self
                            .common_state
                            .send_fatal_alert(AlertDescription::from(err), Error::from(err))),
                    }
                };
                // Unbuffered connections leave application data where it was
                // decrypted; the state machine only flagged that it took it.
                let app_data = mem::take(&mut self.common_state.app_data_in_place);
                let early_data = self.data.take_early_data_in_place();
                if result.is_ok() {
                    if app_data {
                        processed = Processed::AppData(in_storage);
                    } else if early_data {
                        processed = Processed::EarlyData(in_storage);
                    }
                }
                buffer.discard(consumed);
                result
            }
        };

        match result {
            Ok(new_state) => Ok((new_state, Some(processed))),
            Err(err) => Err(self.fail(err)),
        }
    }

    /// The read key epoch, to check a handshake message against with
    /// [`Self::check_read_key_change`] once it is processed.
    pub(crate) fn read_epoch(&self) -> ReadEpoch {
        let record_layer = &self.common_state.record_layer;
        ReadEpoch {
            decrypting: record_layer.is_decrypting(),
            seq: record_layer.read_seq(),
        }
    }

    /// RFC 8446 §5.1: a handshake message that changes the read key must end
    /// its record; nothing may follow it under the old key. Fails with an
    /// `unexpected_message` alert when the read key changed since `before`
    /// while handshake bytes are still buffered.
    ///
    /// Every handshake message processed by the state machine is checked:
    /// [`Self::process_one`] does it, and so do the server acceptors after
    /// the ClientHello they read.
    pub(crate) fn check_read_key_change(&mut self, before: ReadEpoch) -> Result<(), Error> {
        let record_layer = &self.common_state.record_layer;
        let changed = record_layer.is_decrypting() != before.decrypting
            || (record_layer.is_decrypting() && record_layer.read_seq() < before.seq);
        if changed && !self.deframer.joiner.is_empty() {
            return Err(self.common_state.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::KeyEpochWithPendingFragment,
            ));
        }
        Ok(())
    }

    /// Records `err` as the connection's final state and lets the side data
    /// forget any session the failed connection was using.
    pub(crate) fn fail(&mut self, err: Error) -> Error {
        #[cfg(feature = "quic-extended-key-update")]
        if let Some(quic) = &mut self.common_state.quic {
            quic.eku = None;
            quic.eku_negotiated = false;
        }
        self.common_state.pending_revocation = None;
        self.common_state.pending_certificate_url = None;
        self.data
            .on_fatal_error(self.common_state.protocol_version());
        self.state = Err(err.clone());
        err
    }

    pub(crate) fn process_msg(
        common: &mut CommonState,
        data: &mut Data,
        state: Box<dyn State<Data>>,
        msg: Message<'_>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        match &msg.payload {
            MessagePayload::Alert(alert) => {
                common.process_alert(alert)?;
                return Ok(state);
            }
            // Unprotected ChangeCipherSpec records in TLS 1.3 are middlebox
            // compatibility noise (RFC 8446 appendix D.4).
            MessagePayload::ChangeCipherSpec(_)
                if common.is_tls13()
                    || (common.side == crate::common_state::Side::Client
                        && common.negotiated_version.is_none()) =>
            {
                common.process_middlebox_ccs()?;
                return Ok(state);
            }
            // RFC 5246 §7.4.1.1: a client ignores HelloRequest while it is
            // negotiating; once the handshake is done the state machine
            // answers it (with no_renegotiation).
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRequest),
                ..
            } if common.side == crate::common_state::Side::Client
                && common.is_handshaking()
                && !common.is_tls13() =>
            {
                common.process_hello_request_during_handshake()?;
                return Ok(state);
            }
            // Application data during the handshake is for the state machine
            // to judge: a server may be skipping or reading 0-RTT data, and
            // every other state refuses it with unexpected_message.
            _ => {}
        }

        let mut cx = Context { common, data };
        match state.handle(&mut cx, msg) {
            Ok(next) => Ok(next),
            Err(err) => Err(Self::ensure_alert_sent(cx.common, err)),
        }
    }

    /// Makes sure every fatal error is accompanied by an alert.
    pub(crate) fn ensure_alert_sent(common: &mut CommonState, err: Error) -> Error {
        if common.sent_fatal_alert {
            return err;
        }
        // RFC 9001 makes these a QUIC PROTOCOL_VIOLATION, which has no TLS
        // alert: `quic::ConnectionCommon::alert` stays `None`.
        if common.is_quic()
            && matches!(
                err,
                Error::PeerMisbehaved(
                    PeerMisbehaved::InvalidMaxEarlyDataSize
                        | PeerMisbehaved::NonEmptySessionIdInQuicClientHello
                        | PeerMisbehaved::KeyEpochWithPendingFragment
                        | PeerMisbehaved::UnsolicitedPostHandshakeCertificateRequest
                )
            )
        {
            return err;
        }
        let desc = match &err {
            Error::InvalidMessage(e) => AlertDescription::from(*e),
            Error::InappropriateMessage { .. } | Error::InappropriateHandshakeMessage { .. } => {
                AlertDescription::UnexpectedMessage
            }
            Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
            Error::PeerIncompatible(_) => AlertDescription::HandshakeFailure,
            Error::InvalidCertificate(e) => AlertDescription::from(e.clone()),
            Error::InvalidCertRevocationList(_) => AlertDescription::BadCertificate,
            Error::NoCertificatesPresented if common.is_tls13() => {
                AlertDescription::CertificateRequired
            }
            Error::NoCertificatesPresented => AlertDescription::HandshakeFailure,
            Error::DecryptError => AlertDescription::BadRecordMac,
            Error::PeerSentOversizedRecord => AlertDescription::RecordOverflow,
            Error::NoApplicationProtocol => AlertDescription::NoApplicationProtocol,
            Error::AlertReceived(_) => return err,
            _ => AlertDescription::InternalError,
        };
        common.send_fatal_alert(desc, err)
    }

    fn handle_deframe_error(&mut self, err: Error, state: &dyn State<Data>) -> Error {
        match &err {
            Error::DecryptError => {
                state.handle_decrypt_error();
                self.common_state
                    .send_fatal_alert(AlertDescription::BadRecordMac, err)
            }
            Error::PeerSentOversizedRecord => self
                .common_state
                .send_fatal_alert(AlertDescription::RecordOverflow, err),
            Error::InvalidMessage(e) => {
                let desc = AlertDescription::from(*e);
                self.common_state.send_fatal_alert(desc, err)
            }
            Error::PeerMisbehaved(_) => self
                .common_state
                .send_fatal_alert(AlertDescription::UnexpectedMessage, err),
            _ => err,
        }
    }

    /// Reads one plaintext handshake message out of `buffer` without
    /// advancing the state machine; used by the server acceptors (buffered
    /// and unbuffered).
    pub(crate) fn first_handshake_message(
        &mut self,
        buffer: &mut impl DeframerBuffer,
    ) -> Result<Option<Message<'static>>, Error> {
        loop {
            match self.deframer.pop(
                &mut self.common_state.record_layer,
                self.common_state.negotiated_version,
                buffer,
            ) {
                Ok(Some(Deframed::Handshake { len, version })) => {
                    let bytes = &self.deframer.joiner.buffered()[..len];
                    let parsed = HandshakeMessagePayload::read_version(
                        &mut CodecReader::init(bytes),
                        ProtocolVersion::TLSv1_2,
                    )
                    .map_err(|e| {
                        self.common_state
                            .send_fatal_alert(AlertDescription::from(e), Error::from(e))
                    })?;
                    let msg = Message {
                        version,
                        payload: MessagePayload::Handshake {
                            parsed,
                            encoded: Payload::Borrowed(bytes),
                        },
                    }
                    .into_owned();
                    self.deframer.joiner.consume(len);
                    return Ok(Some(msg));
                }
                // RFC 9846 §4.3.2: a stateless server may receive the
                // client's compatibility change_cipher_spec ahead of a second
                // ClientHello. It is set aside here, within the usual bound;
                // the handshake refuses it unless the ClientHello continues
                // a stateless HelloRetryRequest.
                Ok(Some(Deframed::Record {
                    typ: ContentType::ChangeCipherSpec,
                    version,
                    plaintext,
                    consumed,
                    ..
                })) => {
                    let payload = &buffer.filled()[plaintext];
                    let result = match Message::try_from(InboundPlainMessage::new(
                        ContentType::ChangeCipherSpec,
                        version,
                        payload,
                    )) {
                        Ok(_) => self.common_state.process_middlebox_ccs(),
                        Err(err) => Err(self
                            .common_state
                            .send_fatal_alert(AlertDescription::from(err), Error::from(err))),
                    };
                    buffer.discard(consumed);
                    result?;
                }
                Ok(Some(Deframed::Record { typ, .. })) => {
                    return Err(self.common_state.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        Error::InappropriateMessage {
                            expect_types: alloc::vec![ContentType::Handshake],
                            got_type: typ,
                        },
                    ));
                }
                Ok(None) => return Ok(None),
                Err(err) => return Err(self.handle_deframe_error(err, &NoState)),
            }
        }
    }
}

struct NoState;

impl<Data> State<Data> for NoState {
    fn handle(
        self: Box<Self>,
        _cx: &mut Context<'_, Data>,
        _message: Message<'_>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        Err(Error::HandshakeNotComplete)
    }
}

#[allow(dead_code)]
fn log_unused() {
    trace!("");
    debug!("");
    let _ = InvalidMessage::MessageTooShort;
}
