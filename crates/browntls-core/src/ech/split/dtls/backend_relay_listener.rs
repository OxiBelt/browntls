//! Multi-peer UDP listener for authenticated ECH split back-end tunnels.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::backend_relay::BackendRelaySession;
use super::{BackendTunnel, BackendTunnelAccepted, BackendTunnelServerConfig};
use crate::dtls::udp::recv_wait;

const MAX_PENDING_TUNNELS: usize = 64;
const MAX_ACTIVE_SESSIONS: usize = 256;
const PENDING_IDLE: Duration = Duration::from_secs(30);
const ACTIVE_IDLE: Duration = Duration::from_secs(120);
const MAX_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;
// Matches the per-tunnel ceiling in tunnel_frame.rs. Reserve the maximum
// possible growth before processing attacker-controlled application records.
const MAX_TUNNEL_REASSEMBLY: usize = 128 * 1024;
const INNER_CHANNEL_DEPTH: usize = 64;
const READER_RETRY: Duration = Duration::from_millis(5);
const INNER_READ_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_POLL_SLICE: Duration = Duration::from_millis(20);
// An extra byte makes an oversized IPv6 UDP payload observable as an error.
const OUTER_BUFFER_LEN: usize = 65_508;

struct PendingTunnel {
    tunnel: BackendTunnel,
    last_activity: Duration,
}

struct ActiveSession {
    session: BackendRelaySession,
    generation: u64,
    last_activity: Duration,
    stop_reader: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl ActiveSession {
    fn stop(&self) {
        self.stop_reader.store(true, Ordering::Release);
    }

    fn retire(&mut self) -> Option<JoinHandle<()>> {
        self.stop();
        self.reader.take()
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.stop();
    }
}

struct InnerDatagram {
    peer: SocketAddr,
    generation: u64,
    data: Vec<u8>,
}

enum InnerReaderEvent {
    Datagram(InnerDatagram),
    Failed(SocketAddr, u64),
}

/// A multi-peer listener that bridges authenticated DTLS tunnels to one fixed
/// loopback UDP service.
///
/// The listener uses one monotonic clock for handshakes, retransmissions,
/// fragment expiry, and idle limits. Its public fields and debug output do
/// not expose key material or tunnel plaintext. Peer addresses select only a
/// return path; they cannot select the local backend. An active session has
/// one reader thread. Removed readers are signaled and reaped after they
/// finish, without blocking this listener's polling path. Active and
/// retiring readers together are capped at 256; a full cap rejects new
/// authenticated sessions until a retiring reader finishes.
pub struct BackendRelay {
    outer: UdpSocket,
    acceptor: super::BackendTunnelAcceptor,
    target: SocketAddr,
    pending: HashMap<SocketAddr, PendingTunnel>,
    active: HashMap<SocketAddr, ActiveSession>,
    retiring_readers: Vec<JoinHandle<()>>,
    inner_sender: SyncSender<InnerReaderEvent>,
    inner_receiver: Receiver<InnerReaderEvent>,
    receive: Vec<u8>,
    origin: Instant,
    reassembly_bytes: usize,
    next_generation: u64,
}

impl std::fmt::Debug for BackendRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendRelay")
            .field("local_addr", &self.outer.local_addr().ok())
            .field("pending_tunnels", &self.pending.len())
            .field("active_sessions", &self.active.len())
            .finish_non_exhaustive()
    }
}

impl BackendRelay {
    /// Creates a protected multi-peer listener with a fixed loopback backend.
    pub fn new(
        config: &BackendTunnelServerConfig,
        outer: UdpSocket,
        fixed_inner_target: SocketAddr,
    ) -> io::Result<Self> {
        validate_target(fixed_inner_target)?;
        // Receives wait for the socket to become readable (`recv_wait`), so
        // a datagram is read as soon as it arrives.
        outer.set_nonblocking(false)?;
        let acceptor = config.acceptor().map_err(tunnel_error)?;
        let (inner_sender, inner_receiver) = mpsc::sync_channel(INNER_CHANNEL_DEPTH);
        Ok(Self {
            outer,
            acceptor,
            target: fixed_inner_target,
            pending: HashMap::new(),
            active: HashMap::new(),
            retiring_readers: Vec::new(),
            inner_sender,
            inner_receiver,
            receive: vec![0; OUTER_BUFFER_LEN],
            origin: Instant::now(),
            reassembly_bytes: 0,
            next_generation: 0,
        })
    }

    /// Drives one datagram, channel batch, or deadline, waiting no longer than
    /// `timeout`. Channel and deadline servicing is bounded by a 20 ms slice.
    pub fn poll_once(&mut self, timeout: Duration) -> io::Result<()> {
        reap_finished_readers(&mut self.retiring_readers);
        let start = self.now();
        self.service_channels(start);
        self.service_deadlines(start);
        self.drive_all(start);

        let wait = self.wait_duration(start, timeout);
        // Waiting for readiness rather than sleeping between nonblocking
        // reads: on macOS runners a 20 ms sleep took up to about 200 ms,
        // which stalled every tunnel handshake step behind it.
        match recv_wait::recv_from(&self.outer, &mut self.receive, Some(wait)) {
            Ok((len, peer)) => {
                if len > 65_507 {
                    // A larger IPv6 datagram may have been truncated to the
                    // receive buffer. Never pass its prefix to a tunnel.
                    return Ok(());
                }
                let packet = self.receive[..len].to_vec();
                let now = self.now();
                self.handle_outer(peer, &packet, now);
            }
            // Nothing within the short wait, which services channels and
            // the stop flag even when the public socket has no traffic, or
            // an ICMP report of an earlier send, which may have datagrams
            // queued behind it: read on at once.
            Err(error) if transient_socket(&error) => {}
            Err(error) => return Err(error),
        }

        let now = self.now();
        self.service_channels(now);
        self.service_deadlines(now);
        self.drive_all(now);
        reap_finished_readers(&mut self.retiring_readers);
        Ok(())
    }

    /// Runs until `stop` is set. The flag is observed within one short poll
    /// slice while the listener is idle.
    pub fn run(&mut self, stop: &AtomicBool) -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            if let Err(error) = self.poll_once(MAX_POLL_SLICE) {
                self.shutdown_sessions();
                return Err(error);
            }
        }
        self.shutdown_sessions();
        Ok(())
    }

    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wait_duration(&self, now: Duration, requested: Duration) -> Duration {
        let mut wait = requested.min(MAX_POLL_SLICE);
        for deadline in self
            .pending
            .values()
            .map(|entry| entry.last_activity.saturating_add(PENDING_IDLE))
            .chain(
                self.pending
                    .values()
                    .filter_map(|entry| entry.tunnel.next_timeout()),
            )
            .chain(
                self.active
                    .values()
                    .map(|entry| entry.last_activity.saturating_add(ACTIVE_IDLE)),
            )
            .chain(
                self.active
                    .values()
                    .filter_map(|entry| entry.session.next_timeout()),
            )
        {
            wait = wait.min(deadline.saturating_sub(now));
        }
        wait
    }

    fn handle_outer(&mut self, peer: SocketAddr, data: &[u8], now: Duration) {
        if self.active.contains_key(&peer) {
            self.process_active_outer(peer, data, now);
            return;
        }
        if self.pending.contains_key(&peer) {
            self.process_pending_outer(peer, data, now);
            return;
        }

        let mut datagram = data.to_vec();
        let peer_bytes = address_bytes(peer);
        let mut output = Vec::new();
        let accepted = match self
            .acceptor
            .accept(&mut datagram, &peer_bytes, &mut output, now)
        {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        if !output.is_empty() {
            let _ = self.send_outer(&output, peer);
        }
        let BackendTunnelAccepted::Connection(tunnel) = accepted else {
            return;
        };
        if self.pending.len() >= MAX_PENDING_TUNNELS {
            return;
        }
        self.pending.insert(
            peer,
            PendingTunnel {
                tunnel: *tunnel,
                last_activity: now,
            },
        );
        self.drive_pending(peer, now);
    }

    fn process_pending_outer(&mut self, peer: SocketAddr, data: &[u8], now: Duration) {
        let before = match self.pending.get(&peer) {
            Some(entry) => entry.tunnel.reassembly_bytes(),
            None => return,
        };
        if !self.reserve_reassembly_growth(before) {
            self.pending.remove(&peer);
            self.reconcile_reassembly();
            return;
        }
        let result = match self.pending.get_mut(&peer) {
            Some(entry) => entry.tunnel.read_outer_datagram(data, now),
            None => return,
        };
        if let Some(entry) = self.pending.get_mut(&peer) {
            entry.last_activity = now;
        }
        self.reconcile_reassembly();
        if result.is_err() || self.reassembly_bytes > MAX_REASSEMBLY_BYTES {
            self.pending.remove(&peer);
            self.reconcile_reassembly();
            return;
        }
        self.drive_pending(peer, now);
    }

    fn process_active_outer(&mut self, peer: SocketAddr, data: &[u8], now: Duration) {
        let before = match self.active.get(&peer) {
            Some(entry) => entry.session.reassembly_bytes(),
            None => return,
        };
        if !self.reserve_reassembly_growth(before) {
            self.retire_active(peer);
            self.reconcile_reassembly();
            return;
        }
        let result = match self.active.get_mut(&peer) {
            Some(entry) => entry.session.read_outer(data, now),
            None => return,
        };
        if let Some(entry) = self.active.get_mut(&peer) {
            entry.last_activity = now;
        }
        self.reconcile_reassembly();
        if result.is_err() || self.reassembly_bytes > MAX_REASSEMBLY_BYTES {
            self.retire_active(peer);
            self.reconcile_reassembly();
            return;
        }
        self.drive_active(peer, now);
    }

    fn reserve_reassembly_growth(&self, before: usize) -> bool {
        can_reserve_reassembly(self.reassembly_bytes, before)
    }

    fn reconcile_reassembly(&mut self) {
        self.reassembly_bytes = self
            .pending
            .values()
            .map(|entry| entry.tunnel.reassembly_bytes())
            .chain(
                self.active
                    .values()
                    .map(|entry| entry.session.reassembly_bytes()),
            )
            .fold(0_usize, usize::saturating_add);
    }

    fn drive_pending(&mut self, peer: SocketAddr, now: Duration) {
        loop {
            let output = match self
                .pending
                .get_mut(&peer)
                .map(|entry| entry.tunnel.take_outer_datagram(now))
            {
                None => return,
                Some(Ok(Some(output))) => output,
                Some(Ok(None)) => break,
                Some(Err(_)) => {
                    self.pending.remove(&peer);
                    self.reconcile_reassembly();
                    return;
                }
            };
            match self.send_outer(&output, peer) {
                Ok(true) => {}
                Ok(false) => return,
                Err(_) => {
                    self.pending.remove(&peer);
                    self.reconcile_reassembly();
                    return;
                }
            }
        }
        if !self
            .pending
            .get(&peer)
            .is_some_and(|entry| entry.tunnel.is_authenticated())
        {
            return;
        }
        if self.active.len() + self.retiring_readers.len() >= MAX_ACTIVE_SESSIONS {
            self.pending.remove(&peer);
            self.reconcile_reassembly();
            return;
        }
        let tunnel = match self.pending.remove(&peer) {
            Some(entry) => entry.tunnel,
            None => return,
        };
        let mut session = match BackendRelaySession::new(tunnel, self.target) {
            Ok(session) => session,
            Err(_) => {
                self.reconcile_reassembly();
                return;
            }
        };
        if session.flush_inner().is_err() {
            self.reconcile_reassembly();
            return;
        }
        match self.spawn_reader(peer, session, now) {
            Ok(active) => {
                self.active.insert(peer, active);
                self.reconcile_reassembly();
                self.drive_active(peer, now);
            }
            Err(_) => self.reconcile_reassembly(),
        }
    }

    fn spawn_reader(
        &mut self,
        peer: SocketAddr,
        session: BackendRelaySession,
        now: Duration,
    ) -> io::Result<ActiveSession> {
        let generation = self.next_generation;
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("ECH split relay generation exhausted"))?;
        let socket = session.try_clone_inner_socket()?;
        // Clones share the socket's mode. The relay owner only sends through
        // this socket after setup, so a blocking reader with a finite timeout
        // avoids a per-session nonblocking poll loop and bounds shutdown.
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(INNER_READ_TIMEOUT))?;
        socket.set_write_timeout(Some(INNER_READ_TIMEOUT))?;
        let stop_reader = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stop_reader);
        let sender = self.inner_sender.clone();
        let reader = thread::Builder::new()
            .name("browntls-backend-relay-udp".into())
            .spawn(move || inner_reader(socket, sender, stop, peer, generation))?;
        Ok(ActiveSession {
            session,
            generation,
            last_activity: now,
            stop_reader,
            reader: Some(reader),
        })
    }

    fn service_channels(&mut self, now: Duration) {
        for _ in 0..INNER_CHANNEL_DEPTH {
            match self.inner_receiver.try_recv() {
                Ok(InnerReaderEvent::Failed(peer, generation)) => {
                    if self
                        .active
                        .get(&peer)
                        .is_some_and(|entry| entry.generation == generation)
                    {
                        self.retire_active(peer);
                        self.reconcile_reassembly();
                    }
                }
                Ok(InnerReaderEvent::Datagram(message)) => {
                    let peer = message.peer;
                    let Some(entry) = self.active.get_mut(&peer) else {
                        continue;
                    };
                    if entry.generation != message.generation {
                        continue;
                    }
                    entry.last_activity = now;
                    if entry.session.read_inner_data(&message.data).is_err() {
                        self.retire_active(peer);
                        self.reconcile_reassembly();
                        continue;
                    }
                    self.drive_active(peer, now);
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    fn service_deadlines(&mut self, now: Duration) {
        let expired_pending: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(peer, entry)| {
                (now.saturating_sub(entry.last_activity) >= PENDING_IDLE).then_some(*peer)
            })
            .collect();
        for peer in expired_pending {
            self.pending.remove(&peer);
        }

        let pending_peers: Vec<_> = self.pending.keys().copied().collect();
        for peer in pending_peers {
            let result = self.pending.get_mut(&peer).and_then(|entry| {
                entry
                    .tunnel
                    .next_timeout()
                    .is_some_and(|due| due <= now)
                    .then(|| entry.tunnel.handle_timeout(now))
            });
            if matches!(result, Some(Err(_))) {
                self.pending.remove(&peer);
            }
        }

        let expired_active: Vec<_> = self
            .active
            .iter()
            .filter_map(|(peer, entry)| {
                (now.saturating_sub(entry.last_activity) >= ACTIVE_IDLE).then_some(*peer)
            })
            .collect();
        for peer in expired_active {
            self.retire_active(peer);
        }

        let active_peers: Vec<_> = self.active.keys().copied().collect();
        for peer in active_peers {
            let result = self.active.get_mut(&peer).and_then(|entry| {
                entry
                    .session
                    .next_timeout()
                    .is_some_and(|due| due <= now)
                    .then(|| entry.session.handle_timeout(now))
            });
            if matches!(result, Some(Err(_))) {
                self.retire_active(peer);
            }
        }
        self.reconcile_reassembly();
    }

    fn drive_all(&mut self, now: Duration) {
        for peer in self.pending.keys().copied().collect::<Vec<_>>() {
            self.drive_pending(peer, now);
        }
        for peer in self.active.keys().copied().collect::<Vec<_>>() {
            self.drive_active(peer, now);
        }
    }

    fn drive_active(&mut self, peer: SocketAddr, now: Duration) {
        loop {
            match self
                .active
                .get_mut(&peer)
                .map(|entry| entry.session.take_outer(now))
            {
                None => return,
                Some(Ok(Some(output))) => match self.send_outer(&output, peer) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(_) => {
                        self.retire_active(peer);
                        self.reconcile_reassembly();
                        return;
                    }
                },
                Some(Ok(None)) => return,
                Some(Err(_)) => {
                    self.retire_active(peer);
                    self.reconcile_reassembly();
                    return;
                }
            }
        }
    }

    fn retire_active(&mut self, peer: SocketAddr) {
        if let Some(mut entry) = self.active.remove(&peer)
            && let Some(reader) = entry.retire()
        {
            self.retiring_readers.push(reader);
        }
    }

    fn shutdown_sessions(&mut self) {
        // Signal every reader before joining any of them. In particular,
        // shutdown must not multiply one socket timeout by the session cap.
        for entry in self.active.values() {
            entry.stop();
        }
        for (_, mut entry) in self.active.drain() {
            if let Some(reader) = entry.reader.take() {
                self.retiring_readers.push(reader);
            }
        }
        for reader in self.retiring_readers.drain(..) {
            let _ = reader.join();
        }
        self.pending.clear();
        self.reassembly_bytes = 0;
    }

    fn send_outer(&self, data: &[u8], peer: SocketAddr) -> io::Result<bool> {
        match self.outer.send_to(data, peer) {
            Ok(sent) if sent == data.len() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ECH split relay sent a partial UDP datagram",
            )),
            Err(error) if transient_socket(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl Drop for BackendRelay {
    fn drop(&mut self) {
        self.shutdown_sessions();
    }
}

fn reap_finished_readers(readers: &mut Vec<JoinHandle<()>>) {
    let mut index = 0;
    while index < readers.len() {
        if readers[index].is_finished() {
            let _ = readers.swap_remove(index).join();
        } else {
            index += 1;
        }
    }
}

fn inner_reader(
    socket: UdpSocket,
    sender: SyncSender<InnerReaderEvent>,
    stop: Arc<AtomicBool>,
    peer: SocketAddr,
    generation: u64,
) {
    let mut buffer = vec![0_u8; OUTER_BUFFER_LEN];
    while !stop.load(Ordering::Acquire) {
        match socket.recv(&mut buffer) {
            Ok(len) => {
                let message = InnerReaderEvent::Datagram(InnerDatagram {
                    peer,
                    generation,
                    data: buffer[..len].to_vec(),
                });
                match sender.try_send(message) {
                    Ok(()) | Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                send_reader_failure(&sender, &stop, peer, generation);
                return;
            }
        }
    }
}

fn send_reader_failure(
    sender: &SyncSender<InnerReaderEvent>,
    stop: &AtomicBool,
    peer: SocketAddr,
    generation: u64,
) {
    let mut event = InnerReaderEvent::Failed(peer, generation);
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        match sender.try_send(event) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => return,
            Err(TrySendError::Full(returned)) => {
                event = returned;
                thread::sleep(READER_RETRY);
            }
        }
    }
}

fn validate_target(target: SocketAddr) -> io::Result<()> {
    if target.ip().is_loopback() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ECH split backend relay target must be loopback",
        ))
    }
}

/// Socket errors that leave the public socket usable: nothing to read, an
/// interruption, or an ICMP report of an earlier send. Windows reports an
/// ICMP port unreachable on the next receive of an unconnected UDP socket
/// as a connection reset (WSAECONNRESET), for example once a tunnel peer
/// closed its socket while the relay still sent it a retransmission.
fn transient_socket(error: &io::Error) -> bool {
    is_empty_socket(error)
        || matches!(
            error.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
        )
}

/// Whether a nonblocking receive failed only because nothing was queued.
fn is_empty_socket(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn can_reserve_reassembly(aggregate: usize, current_tunnel: usize) -> bool {
    current_tunnel <= MAX_TUNNEL_REASSEMBLY
        && aggregate.saturating_add(MAX_TUNNEL_REASSEMBLY - current_tunnel) <= MAX_REASSEMBLY_BYTES
}

fn address_bytes(address: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(23);
    match address {
        SocketAddr::V4(address) => {
            bytes.push(4);
            bytes.extend_from_slice(&address.ip().octets());
        }
        SocketAddr::V6(address) => {
            bytes.push(6);
            bytes.extend_from_slice(&address.ip().octets());
            bytes.extend_from_slice(&address.scope_id().to_be_bytes());
        }
    }
    bytes.extend_from_slice(&address.port().to_be_bytes());
    bytes
}

fn tunnel_error(error: crate::error::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn validates_fixed_backend_target() {
        for target in [
            SocketAddr::from(([0, 0, 0, 0], 53)),
            SocketAddr::from(([192, 0, 2, 1], 53)),
            SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 53)),
        ] {
            assert_eq!(
                validate_target(target).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(validate_target(SocketAddr::from(([127, 0, 0, 1], 53))).is_ok());
        assert!(validate_target(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 53))).is_ok());
    }

    #[test]
    fn cookie_identity_includes_ipv6_scope_and_port() {
        let first = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4444, 0, 2));
        let other_scope = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4444, 0, 3));
        let other_port = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4445, 0, 2));
        assert_ne!(address_bytes(first), address_bytes(other_scope));
        assert_ne!(address_bytes(first), address_bytes(other_port));
    }

    #[test]
    fn a_send_to_a_closed_port_leaves_the_public_socket_usable() {
        // A port that was just closed: an ICMP port unreachable answers
        // what is sent there.
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let outer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let outer_addr = outer.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        outer.send_to(b"retransmission", closed_addr).unwrap();
        thread::sleep(Duration::from_millis(100));
        outer.set_nonblocking(true).unwrap();
        let mut buf = [0; 64];
        // Linux and macOS report nothing on an unconnected socket; Windows
        // reports a reset. Either way the socket stays in service.
        while let Err(error) = outer.recv_from(&mut buf) {
            assert!(transient_socket(&error), "{error:?}");
            if is_empty_socket(&error) {
                break;
            }
        }
        peer.send_to(b"next", outer_addr).unwrap();
        outer.set_nonblocking(false).unwrap();
        outer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (len, from) = outer.recv_from(&mut buf).unwrap();
        assert_eq!(
            (&buf[..len], from),
            (&b"next"[..], peer.local_addr().unwrap())
        );
    }

    #[test]
    fn enforces_session_reservation_ceiling() {
        assert!(!can_reserve_reassembly(
            MAX_REASSEMBLY_BYTES - MAX_TUNNEL_REASSEMBLY + 1,
            0
        ));
        assert!(can_reserve_reassembly(
            MAX_REASSEMBLY_BYTES - MAX_TUNNEL_REASSEMBLY,
            0
        ));
        assert!(can_reserve_reassembly(
            MAX_REASSEMBLY_BYTES,
            MAX_TUNNEL_REASSEMBLY
        ));
    }

    #[test]
    fn reaping_does_not_wait_for_an_unfinished_reader() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv().unwrap();

        let (done_tx, done_rx) = mpsc::channel();
        let reaper = thread::spawn(move || {
            let mut readers = vec![reader];
            reap_finished_readers(&mut readers);
            done_tx.send(readers).unwrap();
        });
        let reaped = done_rx.recv_timeout(Duration::from_millis(500));
        release_tx.send(()).unwrap();
        reaper.join().unwrap();
        let mut readers = reaped.expect("poll-time reaping waited for an active reader");
        assert_eq!(readers.len(), 1);
        while !readers[0].is_finished() {
            thread::yield_now();
        }
        reap_finished_readers(&mut readers);
        assert!(readers.is_empty());
    }
}
