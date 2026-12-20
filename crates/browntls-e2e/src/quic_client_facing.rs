//! `quic-client-facing`: the client-facing server of ECH split mode over
//! QUIC-TLS (RFC 9849 §7.1, RFC 9001), on the test transport of
//! [`quic_wire`](super::quic_wire).
//!
//! ```text
//! browntls-e2e quic-client-facing --listen ADDR --cert FILE --key FILE
//!                                 --alpn PROTO... --backend NAME=HOST:PORT...
//!                                 ECH-SERVER... [--accept N] [--wait SECS]
//! ```
//!
//! It reads the client's Initial CRYPTO frames into a
//! `browntls::ech::split::QuicClientFacing` until that decides. A
//! connection it keeps (`Local`: no ECH offer it can decrypt) it completes
//! as `quic-server` does, with the public name's certificate and the retry
//! configurations. A forwarded one it relays to the back-end server for
//! the inner server name: Initial CRYPTO data, each way, goes through the
//! `QuicClientFacing`, which writes the CRYPTO data each side receives, and
//! every other frame (Handshake and 1-RTT CRYPTO data, test packets,
//! closes) passes unchanged, as the Handshake and 1-RTT packets of a QUIC
//! proxy do. The test transport has no packet numbers, CRYPTO offsets or
//! connection IDs to keep or rewrite: that is a QUIC proxy's own work.
//!
//! Each connection reports a `client-facing` event (the decision, ECH
//! status and server name). A relayed one ends with a `relayed` event
//! counting the frames each way; one that failed reports `error`.

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browntls::ServerConfig;
use browntls::ech::EchServerConfig;
use browntls::ech::split::{ClientFacingDecision, QuicClientFacing};
use browntls::quic;

use super::output::{Value, emit};
use super::quic_peer;
use super::quic_wire::{Frame, INITIAL, PROTOCOL_VIOLATION, Wire, ZERO_RTT_PACKET};
use super::{Options, Result, connect_with_retry, required, set_timeouts};

const DECISION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_EARLY_FRAMES: usize = 64;
const MAX_EARLY_BYTES: usize = 1 << 20;

pub(super) fn client_facing(o: &Options) -> Result<()> {
    let ech = o
        .ech_server()?
        .ok_or("quic-client-facing requires an ECH decryption configuration")?;
    if o.backends.is_empty() {
        return Err("--backend is required".into());
    }
    // The local server: the public name's certificate, the same keys (for
    // the retry configurations).
    let local = quic_peer::server_config(o, Some(ech.clone()))?;
    let listen = required(o.listen.as_ref(), "--listen")?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    quic_peer::listening(&listener, Some(&ech))?;

    let mut failed = None;
    for index in 0..o.accept {
        let (sock, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        let started = Instant::now();
        let result =
            set_timeouts(&sock).and_then(|()| front(o, &ech, &local, sock, index, started));
        if let Err(e) = result {
            failed = Some(format!("connection {index}: {e}"));
        }
    }
    failed.map_or(Ok(()), |e| {
        Err(format!("at least one connection failed: {e}"))
    })
}

/// Reports a failed connection.
fn failure(index: usize, message: String) -> Result<()> {
    emit(&[
        ("event", "error".into()),
        ("index", Value::Num(index)),
        ("message", message.clone().into()),
    ]);
    Err(message)
}

/// Decides connection `index`, then completes or relays it.
fn front(
    o: &Options,
    ech: &Arc<EchServerConfig>,
    local: &Arc<ServerConfig>,
    sock: TcpStream,
    index: usize,
    started: Instant,
) -> Result<()> {
    let mut client = Wire::new(sock);
    let mut cf = QuicClientFacing::new(ech.clone());
    let mut early = Vec::new();
    if let Err(e) = decide(&mut client, &mut cf, &mut early, started + DECISION_TIMEOUT) {
        return failure(index, e);
    }
    client.restore_read_timeout()?;
    let decision = cf.decision();
    emit(&[
        ("event", "client-facing".into()),
        ("index", Value::Num(index)),
        (
            "decision",
            decision
                .map_or_else(|| "none".to_owned(), |d| format!("{d:?}"))
                .into(),
        ),
        ("ech", format!("{:?}", cf.ech_status()).into()),
        (
            "server_name",
            cf.server_name().unwrap_or("none").to_owned().into(),
        ),
    ]);
    match decision {
        Some(ClientFacingDecision::Local) if early.is_empty() => {
            let received = cf.into_received();
            // `serve` reports its own failures.
            quic_peer::serve(o, local, client.into_socket(), index, Some(&received))
        }
        Some(ClientFacingDecision::Local) => {
            client.close(PROTOCOL_VIOLATION);
            failure(
                index,
                "frames other than Initial CRYPTO data before the decision".into(),
            )
        }
        _ => forward(o, cf, client, early, index).or_else(|e| failure(index, e)),
    }
}

/// Reads the client's frames until the decision. Frames other than Initial
/// CRYPTO data (0-RTT packets) are kept in `early` for the back-end server.
fn decide(
    client: &mut Wire,
    cf: &mut QuicClientFacing,
    early: &mut Vec<Frame>,
    deadline: Instant,
) -> Result<()> {
    let mut early_bytes = 0usize;
    while cf.decision().is_none() {
        match client.recv_before(deadline)? {
            Frame::Crypto(INITIAL, data) => {
                if let Err(e) = cf.read_client(&data) {
                    client.close(close_code(cf.alert()));
                    return Err(format!("client-facing: {e}"));
                }
            }
            Frame::Close(code) => {
                return Err(format!(
                    "client closed with {code:#06x} before its ClientHello"
                ));
            }
            Frame::Packet(ZERO_RTT_PACKET, data) => {
                if let Err(e) = queue_early(early, &mut early_bytes, data) {
                    client.close(PROTOCOL_VIOLATION);
                    return Err(e);
                }
            }
            _ => {
                client.close(PROTOCOL_VIOLATION);
                return Err("unexpected frame before the decision".into());
            }
        }
    }
    Ok(())
}

fn queue_early(early: &mut Vec<Frame>, bytes: &mut usize, data: Vec<u8>) -> Result<()> {
    let next = bytes.checked_add(data.len());
    if early.len() >= MAX_EARLY_FRAMES || !matches!(next, Some(n) if n <= MAX_EARLY_BYTES) {
        return Err("too many 0-RTT frames before the decision".into());
    }
    if let Some(next) = next {
        *bytes = next;
    }
    early.push(Frame::Packet(ZERO_RTT_PACKET, data));
    Ok(())
}

/// The close code of a protocol error: its alert's CRYPTO_ERROR (RFC 9001
/// §4.8).
fn close_code(alert: Option<browntls::AlertDescription>) -> u64 {
    alert.map_or(PROTOCOL_VIOLATION, quic::crypto_error_code)
}

/// Relays a forwarded connection to the back-end server for its inner
/// server name, until both directions have ended.
fn forward(
    o: &Options,
    mut cf: QuicClientFacing,
    client: Wire,
    early: Vec<Frame>,
    index: usize,
) -> Result<()> {
    let name = cf.server_name().unwrap_or_default().to_owned();
    let addr = o
        .backends
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, addr)| addr.as_str())
        .ok_or_else(|| format!("no back-end server for {name:?}"))?;
    let sock = connect_with_retry(addr, o.wait)?;
    set_timeouts(&sock)?;
    let mut backend = Wire::new(sock);
    backend.send(INITIAL, &cf.take_for_backend())?;
    for frame in &early {
        backend.forward(frame)?;
    }
    let cf = Arc::new(Mutex::new(cf));
    let up = {
        let (cf, from, to) = (cf.clone(), client.try_clone()?, backend.try_clone()?);
        std::thread::spawn(move || relay(&cf, from, to, true))
    };
    let down = relay(&cf, backend, client, false);
    let up = up
        .join()
        .unwrap_or_else(|_| Err("relay thread panicked".into()));
    // The direction towards the client fails first when the back-end
    // server does; the other may then only have timed out.
    let to_client = down?;
    let to_backend = up?;
    emit(&[
        ("event", "relayed".into()),
        ("index", Value::Num(index)),
        ("to_backend", Value::Num(to_backend + early.len())),
        ("to_client", Value::Num(to_client)),
    ]);
    Ok(())
}

/// Copies frames from `from` to `to` (`from_client` says which direction
/// this is), Initial CRYPTO data through the client-facing server. Over
/// QUIC that never answers the sender itself (an alert is a close code),
/// so only this direction writes Initial CRYPTO data to `to`, in order.
/// Returns the number of frames received once `from` has ended the
/// connection.
fn relay(
    cf: &Mutex<QuicClientFacing>,
    mut from: Wire,
    mut to: Wire,
    from_client: bool,
) -> Result<usize> {
    let mut frames = 0;
    loop {
        let Some(frame) = from.recv_or_end()? else {
            to.end();
            return Ok(frames);
        };
        frames += 1;
        let Frame::Crypto(INITIAL, data) = frame else {
            to.forward(&frame)?;
            continue;
        };
        let (mut result, forward, back, alert) = {
            let mut cf = cf.lock().map_err(|_| "relay lock poisoned".to_owned())?;
            let result = match from_client {
                true => cf.read_client(&data),
                false => cf.read_backend(&data),
            };
            let (forward, back) = match from_client {
                true => (cf.take_for_backend(), cf.take_for_client()),
                false => (cf.take_for_client(), cf.take_for_backend()),
            };
            (result, forward, back, cf.alert())
        };
        if !back.is_empty() && result.is_ok() {
            result = Err(browntls::Error::General(
                "CRYPTO data for the sender of an Initial frame".into(),
            ));
        }
        if !forward.is_empty() && result.is_ok() {
            to.send(INITIAL, &forward)?;
        }
        if let Err(e) = result {
            // Both connections end: the client learns the alert.
            let code = close_code(alert);
            let (client, backend) = if from_client {
                (&mut from, &mut to)
            } else {
                (&mut to, &mut from)
            };
            client.close(code);
            backend.close(PROTOCOL_VIOLATION);
            return Err(format!("client-facing: {e}"));
        }
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn empty_packets_reach_the_count_limit() {
        let mut early = Vec::new();
        let mut bytes = 0;
        for _ in 0..MAX_EARLY_FRAMES {
            assert!(queue_early(&mut early, &mut bytes, Vec::new()).is_ok());
        }
        assert_eq!(bytes, 0);
        assert!(queue_early(&mut early, &mut bytes, Vec::new()).is_err());
        assert_eq!(early.len(), MAX_EARLY_FRAMES);
    }

    #[test]
    fn payloads_reach_the_byte_limit() {
        let mut early = Vec::new();
        let mut bytes = 0;
        for _ in 0..16 {
            assert!(queue_early(&mut early, &mut bytes, vec![0; 1 << 16]).is_ok());
        }
        assert_eq!(bytes, MAX_EARLY_BYTES);
        assert!(queue_early(&mut early, &mut bytes, vec![0]).is_err());
        assert_eq!(early.len(), 16);
    }
}
