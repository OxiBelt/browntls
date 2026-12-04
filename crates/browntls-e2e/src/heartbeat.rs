//! `--heartbeat` (RFC 6520): both sides advertise `peer_allowed_to_send`
//! and answer the peer's requests. After the handshake, before its request
//! (client) or reply (server), each side sends one HeartbeatRequest when the
//! peer allows it and waits for the matching response; its `connection`
//! event reports the peer's mode (`heartbeat_peer_mode`: `none` when the
//! extension was not negotiated) and whether its request was answered
//! (`heartbeat_answered`).

use std::net::TcpStream;
use std::ops::{Deref, DerefMut};
use std::time::Instant;

use browntls::heartbeat::{HeartbeatMode, MIN_PADDING};
use browntls::{ConnectionCommon, SideData, StreamOwned};

use super::{IO_TIMEOUT, Result};
use crate::options::Options;
use crate::output::Value;

/// The payload of our request.
const PAYLOAD: &[u8] = b"browntls-e2e heartbeat";

/// The mode both sides configure with `--heartbeat`.
pub(crate) fn mode(o: &Options) -> Option<HeartbeatMode> {
    o.heartbeat.then_some(HeartbeatMode::PeerAllowedToSend)
}

/// Completes the handshake, then sends a request when the peer allows it
/// and reads until its response arrives (keeping the application data it
/// reads on the way for later reads). Returns the event's fields.
pub(crate) fn exchange<C, S>(
    o: &Options,
    tls: &mut StreamOwned<C, TcpStream>,
) -> Result<Vec<(&'static str, Value)>>
where
    C: DerefMut + Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    if !o.heartbeat {
        return Ok(Vec::new());
    }
    if tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    let peer_mode = tls.conn.peer_heartbeat_mode();
    let mut answered = false;
    if peer_mode == Some(HeartbeatMode::PeerAllowedToSend) {
        tls.conn
            .send_heartbeat_request(PAYLOAD, MIN_PADDING)
            .map_err(|e| format!("heartbeat request: {e}"))?;
        let deadline = Instant::now() + IO_TIMEOUT;
        while !answered {
            while tls.conn.wants_write() {
                tls.conn
                    .write_tls(&mut tls.sock)
                    .map_err(|e| format!("write: {e}"))?;
            }
            if let Some(response) = tls.conn.take_heartbeat_response() {
                if response != PAYLOAD {
                    return Err("heartbeat response with another payload".into());
                }
                answered = true;
                break;
            }
            if Instant::now() > deadline {
                return Err("no heartbeat response".into());
            }
            let n = tls
                .conn
                .read_tls(&mut tls.sock)
                .map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                return Err("connection closed before the heartbeat response".into());
            }
            tls.conn
                .process_new_packets()
                .map_err(|e| format!("heartbeat: {e}"))?;
        }
    }
    let peer_mode = match peer_mode {
        None => "none",
        Some(HeartbeatMode::PeerAllowedToSend) => "peer_allowed_to_send",
        Some(_) => "peer_not_allowed_to_send",
    };
    Ok(vec![
        ("heartbeat_peer_mode", peer_mode.into()),
        ("heartbeat_answered", Value::Bool(answered)),
    ])
}
