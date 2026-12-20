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
//! It serves at most four connections concurrently. Every accepted
//! connection has one 120-second deadline across its decision, local or
//! forwarded handshake, back-end connection and relay.

use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use browntls::ServerConfig;
use browntls::ech::EchServerConfig;
use browntls::ech::split::{ClientFacingDecision, QuicClientFacing};
use browntls::quic;

use super::output::{Value, emit};
use super::quic_peer;
use super::quic_wire::{Frame, INITIAL, PROTOCOL_VIOLATION, Wire, ZERO_RTT_PACKET};
use super::{Options, Result, required};

const DECISION_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(120);
const MAX_ACTIVE_CONNECTIONS: usize = 4;
const MAX_EARLY_FRAMES: usize = 64;
const MAX_EARLY_BYTES: usize = 1 << 20;
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(200);

#[derive(Debug)]
struct Backend {
    name: String,
    configured: String,
    addresses: Vec<SocketAddr>,
}

#[derive(Debug)]
struct Completion {
    index: usize,
    result: Result<()>,
    reported: bool,
}

/// Ensures a panicking worker still releases its scheduler slot.
struct CompletionGuard {
    sender: Sender<Completion>,
    index: usize,
    sent: bool,
}

impl CompletionGuard {
    fn new(sender: Sender<Completion>, index: usize) -> Self {
        Self {
            sender,
            index,
            sent: false,
        }
    }

    fn finish(mut self, result: Result<()>, reported: bool) {
        let _ = self.sender.send(Completion {
            index: self.index,
            result,
            reported,
        });
        self.sent = true;
    }
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        if !self.sent {
            let _ = self.sender.send(Completion {
                index: self.index,
                result: Err("connection worker panicked".into()),
                reported: false,
            });
        }
    }
}

pub(super) fn client_facing(o: &Options) -> Result<()> {
    let ech = o
        .ech_server()?
        .ok_or("quic-client-facing requires an ECH decryption configuration")?;
    if o.backends.is_empty() {
        return Err("--backend is required".into());
    }
    let backends = resolve_backends(&o.backends)?;
    // The local server: the public name's certificate, the same keys (for
    // the retry configurations).
    let local = quic_peer::server_config(o, Some(ech.clone()))?;
    let listen = required(o.listen.as_ref(), "--listen")?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    quic_peer::listening(&listener, Some(&ech))?;

    let mut failures = vec![None; o.accept];
    let scheduler_error = std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut accepted = 0usize;
        let mut active = 0usize;
        let mut scheduler_error = None;

        while accepted < o.accept {
            if active == MAX_ACTIVE_CONNECTIONS {
                if let Err(e) = receive_completion(&receiver, &mut failures) {
                    scheduler_error = Some(e);
                    break;
                }
                active -= 1;
                continue;
            }

            let (sock, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(e) => {
                    scheduler_error = Some(format!("accept: {e}"));
                    break;
                }
            };
            let index = accepted;
            accepted += 1;
            let started = Instant::now();
            let worker_sender = sender.clone();
            let worker_ech = ech.clone();
            let worker_local = local.clone();
            let worker_backends = backends.as_slice();
            let worker = std::thread::Builder::new()
                .name(format!("quic-client-facing-{index}"))
                .spawn_scoped(scope, move || {
                    let completion = CompletionGuard::new(worker_sender, index);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        front(
                            o,
                            &worker_ech,
                            &worker_local,
                            worker_backends,
                            sock,
                            index,
                            started,
                        )
                    }));
                    let result = match result {
                        Ok(result) => result,
                        Err(_) => failure(index, "connection worker panicked".into()),
                    };
                    // Every error returned by `front` has already emitted
                    // its connection event, including a caught panic.
                    completion.finish(result, true);
                });
            match worker {
                Ok(_) => active += 1,
                Err(e) => {
                    let message = format!("spawn connection worker: {e}");
                    let _ = failure(index, message.clone());
                    failures[index] = Some(message);
                }
            }
        }

        while active > 0 {
            match receive_completion(&receiver, &mut failures) {
                Ok(()) => active -= 1,
                Err(e) => {
                    scheduler_error = Some(e);
                    break;
                }
            }
        }
        scheduler_error
    });

    let failed = failure_summary(&failures);
    match (scheduler_error, failed) {
        (None, None) => Ok(()),
        (Some(e), None) | (None, Some(e)) => Err(e),
        (Some(scheduler), Some(failed)) => Err(format!("{scheduler}; {failed}")),
    }
}

fn resolve_backends(configured: &[(String, String)]) -> Result<Vec<Backend>> {
    configured
        .iter()
        .map(|(name, configured)| {
            let addresses = configured
                .to_socket_addrs()
                .map_err(|e| format!("resolve back-end {configured}: {e}"))?
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err(format!("no address resolved for back-end {configured}"));
            }
            Ok(Backend {
                name: name.clone(),
                configured: configured.clone(),
                addresses,
            })
        })
        .collect()
}

fn receive_completion(
    receiver: &Receiver<Completion>,
    failures: &mut [Option<String>],
) -> Result<()> {
    let completion = receiver
        .recv()
        .map_err(|_| "connection workers stopped reporting completion".to_owned())?;
    if let Err(message) = completion.result {
        if !completion.reported {
            let _ = failure(completion.index, message.clone());
        }
        failures[completion.index] = Some(message);
    }
    Ok(())
}

fn failure_summary(failures: &[Option<String>]) -> Option<String> {
    let failures = failures
        .iter()
        .enumerate()
        .filter_map(|(index, failure)| {
            failure
                .as_ref()
                .map(|failure| format!("connection {index}: {failure}"))
        })
        .collect::<Vec<_>>();
    (!failures.is_empty())
        .then(|| format!("at least one connection failed: {}", failures.join("; ")))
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
    backends: &[Backend],
    sock: TcpStream,
    index: usize,
    started: Instant,
) -> Result<()> {
    let deadline = started + CONNECTION_LIFETIME;
    let mut client = Wire::with_deadline(sock, deadline);
    let mut cf = QuicClientFacing::new(ech.clone());
    let mut early = Vec::new();
    if let Err(e) = decide(&mut client, &mut cf, &mut early, started + DECISION_TIMEOUT) {
        return failure(index, e);
    }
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
            quic_peer::serve(o, local, client, index, Some(&received))
        }
        Some(ClientFacingDecision::Local) => {
            client.close(PROTOCOL_VIOLATION);
            failure(
                index,
                "frames other than Initial CRYPTO data before the decision".into(),
            )
        }
        _ => {
            forward(o, backends, cf, client, early, index, deadline).or_else(|e| failure(index, e))
        }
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
    backends: &[Backend],
    mut cf: QuicClientFacing,
    client: Wire,
    early: Vec<Frame>,
    index: usize,
    deadline: Instant,
) -> Result<()> {
    let name = cf.server_name().unwrap_or_default().to_owned();
    let backend = backends
        .iter()
        .find(|backend| backend.name == name)
        .ok_or_else(|| format!("no back-end server for {name:?}"))?;
    let sock = connect_backend(backend, o.wait, deadline)?;
    let mut backend_wire = Wire::with_deadline(sock, deadline);
    backend_wire.send(INITIAL, &cf.take_for_backend())?;
    for frame in &early {
        backend_wire.forward(frame)?;
    }
    let cf = Mutex::new(cf);
    let cancel = RelayCancellation {
        client: client.try_clone()?,
        backend: backend_wire.try_clone()?,
    };
    let first_error = OnceLock::new();
    let client_up = client.try_clone()?;
    let backend_up = backend_wire.try_clone()?;
    let directions = std::thread::scope(|scope| -> Result<(Result<usize>, Result<usize>)> {
        let up = std::thread::Builder::new()
            .name(format!("quic-client-facing-relay-{index}"))
            .spawn_scoped(scope, || {
                guarded_relay(&cf, client_up, backend_up, true, &cancel, &first_error)
            })
            .map_err(|e| {
                cancel.cancel();
                format!("spawn relay worker: {e}")
            })?;
        let down = guarded_relay(&cf, backend_wire, client, false, &cancel, &first_error);
        let up = up
            .join()
            .unwrap_or_else(|_| Err("relay thread panicked".into()));
        Ok((down, up))
    })?;
    if let Some(error) = first_error.get() {
        return Err(error.clone());
    }
    let to_client = directions.0?;
    let to_backend = directions.1?;
    emit(&[
        ("event", "relayed".into()),
        ("index", Value::Num(index)),
        ("to_backend", Value::Num(to_backend + early.len())),
        ("to_client", Value::Num(to_client)),
    ]);
    Ok(())
}

fn connect_backend(backend: &Backend, wait: Duration, deadline: Instant) -> Result<TcpStream> {
    let wait_deadline = Instant::now()
        .checked_add(wait)
        .map_or(deadline, |wait_deadline| wait_deadline.min(deadline));
    let mut last_error = None;
    loop {
        for address in &backend.addresses {
            let Some(remaining) = wait_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(address, remaining.min(CONNECT_ATTEMPT_TIMEOUT)) {
                Ok(sock) => return Ok(sock),
                Err(e) => last_error = Some(e),
            }
        }
        let Some(remaining) = wait_deadline.checked_duration_since(Instant::now()) else {
            return Err(connect_error(backend, last_error));
        };
        if remaining.is_zero() {
            return Err(connect_error(backend, last_error));
        }
        std::thread::sleep(remaining.min(CONNECT_RETRY_DELAY));
    }
}

fn connect_error(backend: &Backend, error: Option<std::io::Error>) -> String {
    error.map_or_else(
        || format!("connect {}: timed out", backend.configured),
        |error| format!("connect {}: {error}", backend.configured),
    )
}

struct RelayCancellation {
    client: Wire,
    backend: Wire,
}

impl RelayCancellation {
    fn cancel(&self) {
        self.client.cancel();
        self.backend.cancel();
    }
}

fn guarded_relay(
    cf: &Mutex<QuicClientFacing>,
    from: Wire,
    to: Wire,
    from_client: bool,
    cancel: &RelayCancellation,
    first_error: &OnceLock<String>,
) -> Result<usize> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        relay(cf, from, to, from_client)
    }))
    .unwrap_or_else(|_| Err("relay thread panicked".into()));
    if let Err(error) = &result {
        let _ = first_error.set(error.clone());
        cancel.cancel();
    }
    result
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

    #[test]
    fn failures_are_aggregated_in_connection_order() {
        let failures = vec![None, Some("second".into()), None, Some("fourth".into())];
        assert_eq!(
            failure_summary(&failures).as_deref(),
            Some(
                "at least one connection failed: connection 1: second; \
                 connection 3: fourth"
            )
        );
    }
}
