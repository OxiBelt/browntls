//! The end of the TLS 1.2 server handshake and the connection after it: the
//! client's ChangeCipherSpec and Finished, our Finished, then application
//! data and refused renegotiation.

use alloc::boxed::Box;

use super::super::hs::{NextStateOrError, ServerContext};
use super::super::server_conn::{ServerConfig, ServerConnectionData};
use super::resumption;
use super::ticket::{emit_ticket, make_session_value};
use crate::common_state::{CommonState, Side};
use crate::conn::State;
use crate::ct::constant_time_eq;
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::{debug, warning};
use crate::msgs::base::Payload;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload, SessionId};
use crate::msgs::message::{Message, MessagePayload};
use crate::suites::PartiallyExtractedSecrets;
use crate::sync::Arc;
use crate::tls12::ConnectionSecrets;
use crate::verify::FinishedMessageVerified;

/// How many unsolicited ClientHellos (renegotiation attempts) we tolerate.
const MAX_RENEGOTIATION_REQUESTS: u8 = 16;

pub(super) fn emit_finished(
    secrets: &ConnectionSecrets,
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
) {
    let vh = transcript.current_hash();
    let verify_data = secrets.server_verify_data(&vh);
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Finished(
            Payload::new(verify_data),
        ))),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, true);
}

pub(super) struct ExpectCcs {
    pub(super) config: Arc<ServerConfig>,
    pub(super) secrets: ConnectionSecrets,
    pub(super) transcript: HandshakeHash,
    pub(super) session_id: SessionId,
    pub(super) using_ems: bool,
    pub(super) resuming: bool,
    pub(super) send_ticket: bool,
}

impl State<ServerConnectionData> for ExpectCcs {
    fn expects_dtls12_ccs(&self) -> bool {
        true
    }

    fn handle(self: Box<Self>, cx: &mut ServerContext<'_>, m: Message<'_>) -> NextStateOrError {
        match m.payload {
            MessagePayload::ChangeCipherSpec(..) => {}
            payload => {
                return Err(crate::check::inappropriate_message(
                    &payload,
                    &[ContentType::ChangeCipherSpec],
                ));
            }
        }
        cx.common.start_decrypting_tls12();
        Ok(Box::new(ExpectFinished {
            config: self.config,
            secrets: self.secrets,
            transcript: self.transcript,
            session_id: self.session_id,
            using_ems: self.using_ems,
            resuming: self.resuming,
            send_ticket: self.send_ticket,
        }))
    }
}

struct ExpectFinished {
    config: Arc<ServerConfig>,
    secrets: ConnectionSecrets,
    transcript: HandshakeHash,
    session_id: SessionId,
    using_ems: bool,
    resuming: bool,
    send_ticket: bool,
}

impl State<ServerConnectionData> for ExpectFinished {
    fn handle(self: Box<Self>, cx: &mut ServerContext<'_>, m: Message<'_>) -> NextStateOrError {
        let mut st = *self;
        let finished =
            require_handshake_msg!(m, HandshakeType::Finished, HandshakePayload::Finished)?;

        let vh = st.transcript.current_hash();
        let expect_verify_data = st.secrets.client_verify_data(&vh);
        if !constant_time_eq(&expect_verify_data, finished.bytes()) {
            return Err(cx
                .common
                .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError));
        }
        let fin = FinishedMessageVerified::assertion();
        st.transcript.add_message(&m);
        // The client has proved it holds the TLS 1.2 PSK it named.
        cx.common.external_psk_confirmed = cx.common.tls12_psk.is_some();

        if !st.resuming {
            // Full handshake: store the session, then finish our side.
            if st.send_ticket {
                let value = make_session_value(
                    cx,
                    &st.config,
                    &st.secrets,
                    st.secrets.suite(),
                    st.using_ems,
                )?;
                emit_ticket(&mut st.transcript, cx, &st.config, value)?;
            } else if !st.session_id.is_empty() {
                let value = make_session_value(
                    cx,
                    &st.config,
                    &st.secrets,
                    st.secrets.suite(),
                    st.using_ems,
                )?;
                let id = resumption::key(cx.common, st.session_id.as_ref()).into_owned();
                if st
                    .config
                    .session_storage
                    .put(id.clone(), resumption::encode(cx, &value)?)
                {
                    cx.data.tls12_session = Some((st.config.session_storage.clone(), id));
                } else {
                    debug!("session not stored by the session cache");
                }
            }
            cx.common.send_change_cipher_spec();
            emit_finished(&st.secrets, &mut st.transcript, cx.common);
        }

        cx.common.start_traffic();
        Ok(Box::new(ExpectTraffic {
            secrets: st.secrets,
            renegotiation_requests: 0,
            _fin_verified: fin,
        }))
    }
}

struct ExpectTraffic {
    secrets: ConnectionSecrets,
    renegotiation_requests: u8,
    _fin_verified: FinishedMessageVerified,
}

impl State<ServerConnectionData> for ExpectTraffic {
    fn handle(mut self: Box<Self>, cx: &mut ServerContext<'_>, m: Message<'_>) -> NextStateOrError {
        match m.payload {
            MessagePayload::ApplicationData(payload) => cx.common.take_received_plaintext(payload),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(..)),
                ..
            } => {
                // RFC 5746 §4.3: renegotiation is refused with a warning alert.
                self.renegotiation_requests = self.renegotiation_requests.saturating_add(1);
                if self.renegotiation_requests > MAX_RENEGOTIATION_REQUESTS {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        PeerMisbehaved::TooManyRenegotiationRequests,
                    ));
                }
                warning!("Refusing renegotiation request");
                cx.common
                    .send_warning_alert(AlertDescription::NoRenegotiation);
            }
            payload => {
                return Err(crate::check::inappropriate_handshake_message(
                    &payload,
                    &[ContentType::ApplicationData],
                    &[],
                ));
            }
        }
        Ok(self)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.secrets.export_keying_material(output, label, context)
    }

    fn extract_secrets(&self) -> Result<PartiallyExtractedSecrets, Error> {
        self.secrets.extract_secrets(Side::Server)
    }
}
