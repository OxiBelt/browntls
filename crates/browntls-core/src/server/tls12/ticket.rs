//! TLS 1.2 session state the server keeps or hands out: the session value
//! and the NewSessionTicket that carries it (RFC 5077 §3.3).

use alloc::vec::Vec;

use super::super::hs::ServerContext;
use super::super::server_conn::ServerConfig;
use super::super::ticket_len::max_ticket_len;
use super::resumption;
use crate::common_state::CommonState;
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::hash_hs::HandshakeHash;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload, NewSessionTicketPayload};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist::ServerSessionValue;
use crate::tls12::{ConnectionSecrets, Tls12CipherSuite};

pub(super) fn make_session_value(
    cx: &mut ServerContext<'_>,
    config: &ServerConfig,
    secrets: &ConnectionSecrets,
    suite: &'static Tls12CipherSuite,
    using_ems: bool,
) -> Result<ServerSessionValue, Error> {
    let now = config.current_time()?;
    let resumption_data = cx.data.session_resumption_data(cx.common)?;
    let mut value = ServerSessionValue::new(
        cx.data.sni.as_ref(),
        if cx.common.is_dtls() {
            ProtocolVersion::DTLSv1_2
        } else {
            ProtocolVersion::TLSv1_2
        },
        suite.common.suite,
        secrets.master_secret(),
        cx.common.peer_certificates.clone(),
        cx.common.alpn_protocol.clone(),
        resumption_data,
        now,
        0,
    );
    if using_ems {
        value.set_extended_ms_used();
    }
    // RFC 5054 §2.5.1.1: a resumption re-binds the SRP identity.
    if !cx.common.is_dtls() {
        value.srp_username = cx.data.srp_username.clone();
    }
    Ok(value)
}

/// Sends a NewSessionTicket (RFC 5077 §3.3) holding `value`.
pub(super) fn emit_ticket(
    transcript: &mut HandshakeHash,
    cx: &mut ServerContext<'_>,
    config: &ServerConfig,
    value: ServerSessionValue,
) -> Result<(), Error> {
    let ticketer = resumption::ticketer(config, cx.common);
    let Some(ticket) = ticketer.encrypt(&resumption::encode(cx, &value)?) else {
        // A failed encryption yields an empty ticket, which the client ignores.
        return emit_empty_ticket(transcript, cx.common);
    };
    // The application chooses how much data a session holds: a ticket too
    // long for the client to return is not issued either.
    if ticket.len() > max_ticket_len(cx) {
        return emit_empty_ticket(transcript, cx.common);
    }
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::NewSessionTicket(NewSessionTicketPayload::new(
                if cx.common.is_dtls() {
                    ticketer
                        .lifetime()
                        .min(crate::msgs::persist::MAX_TICKET_LIFETIME)
                } else {
                    ticketer.lifetime()
                },
                ticket,
            )),
        )),
    };
    cx.common.hash_tls12(transcript, &m);
    cx.common.send_msg(m, false);
    Ok(())
}

fn emit_empty_ticket(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
) -> Result<(), Error> {
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::NewSessionTicket(NewSessionTicketPayload::new(0, Vec::new())),
        )),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
    Ok(())
}
