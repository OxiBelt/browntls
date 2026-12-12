//! Multi-peer Tokio listener for authenticated ECH split back-end tunnels.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use browntls_core::ech::split::dtls::{BackendTunnelAccepted, BackendTunnelServerConfig};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::BackendRelaySession;

const MAX_PENDING_PEERS: usize = 64;
const MAX_ACTIVE_PEERS: usize = 256;
const PENDING_IDLE: Duration = Duration::from_secs(30);
const ACTIVE_IDLE: Duration = Duration::from_secs(120);
const MAX_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TUNNEL_REASSEMBLY: usize = 128 * 1024;
// One complete maximum-sized inner datagram may occupy nearly sixty outer
// records at the tunnel's fixed 1200-byte MTU. Retain that burst per peer.
const SESSION_INPUT_DEPTH: usize = 64;
const OUTER_OUTPUT_DEPTH: usize = 32;
const MAX_UDP_PAYLOAD: usize = 65_507;
const RECEIVE_LEN: usize = MAX_UDP_PAYLOAD + 1;
const MAX_OUTER_TUNNEL_DATAGRAM: usize = 1200;

struct PendingTunnel {
    tunnel: browntls_core::ech::split::dtls::BackendTunnel,
    last_activity: Instant,
}

struct ActivePeer {
    input: mpsc::Sender<Vec<u8>>,
    _task: AbortOnDrop,
    identity: Arc<()>,
    last_activity: Instant,
}

/// Owns a UDP socket and relays authenticated multi-peer tunnels to one fixed
/// loopback UDP target. The source address is used only to bind a tunnel and
/// select its return route; it cannot choose the local target.
pub struct BackendRelay {
    outer: UdpSocket,
    acceptor: browntls_core::ech::split::dtls::BackendTunnelAcceptor,
    target: SocketAddr,
    pending: HashMap<SocketAddr, PendingTunnel>,
    active: HashMap<SocketAddr, ActivePeer>,
    output_tx: mpsc::Sender<RelayOutput>,
    output_rx: mpsc::Receiver<RelayOutput>,
    origin: Instant,
    reassembly_budget: Arc<AtomicUsize>,
}

impl std::fmt::Debug for BackendRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendRelay")
            .field("local_addr", &self.outer.local_addr().ok())
            .field("pending_peers", &self.pending.len())
            .field("active_peers", &self.active.len())
            .finish_non_exhaustive()
    }
}

impl BackendRelay {
    /// Creates a listener using a fixed loopback service as the inner target.
    pub fn new(
        config: &BackendTunnelServerConfig,
        outer: UdpSocket,
        fixed_loopback_target: SocketAddr,
    ) -> io::Result<Self> {
        validate_target(fixed_loopback_target)?;
        let acceptor = config.acceptor().map_err(tunnel_error)?;
        let (output_tx, output_rx) = mpsc::channel(OUTER_OUTPUT_DEPTH);
        Ok(Self {
            outer,
            acceptor,
            target: fixed_loopback_target,
            pending: HashMap::new(),
            active: HashMap::new(),
            output_tx,
            output_rx,
            origin: Instant::now(),
            reassembly_budget: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Drives the listener until `stop` completes. Dropping this future or
    /// completing `stop` aborts every active peer task and drops all queues.
    pub async fn run<F>(mut self, stop: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let mut stop = std::pin::pin!(stop);
        let mut receive = vec![0_u8; RECEIVE_LEN];
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = &mut stop => break,
                received = self.outer.recv_from(&mut receive) => {
                    match received {
                        Ok((length, peer)) => {
                            if length > MAX_OUTER_TUNNEL_DATAGRAM {
                                // Never hand a potentially truncated IPv6
                                // datagram or an oversized outer packet to
                                // an active tunnel. The built-in outer DTLS
                                // connections use the 1200-byte default MTU.
                                continue;
                            }
                            let now = Instant::now();
                            let datagram = receive[..length].to_vec();
                            self.handle_outer(peer, datagram, now).await;
                        }
                        Err(error) if transient_receive(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
                output = self.output_rx.recv() => {
                    if let Some(output) = output {
                        self.handle_output(output);
                    }
                }
                _ = tick.tick() => self.service_deadlines(Instant::now()).await,
            }
        }

        self.active.clear();
        self.pending.clear();
        Ok(())
    }

    async fn handle_outer(&mut self, peer: SocketAddr, datagram: Vec<u8>, now: Instant) {
        if let Some(active) = self.active.get_mut(&peer) {
            active.last_activity = now;
            // A full queue drops this datagram, just as a full UDP receive
            // buffer would. It never redirects it to another association.
            let _ = active.input.try_send(datagram);
            return;
        }
        if let Some(pending) = self.pending.get_mut(&peer) {
            let elapsed = now.saturating_duration_since(self.origin);
            pending.last_activity = now;
            let before = pending.tunnel.reassembly_bytes();
            let Some(reserved) = reserve_reassembly_growth(&self.reassembly_budget, before) else {
                self.remove_pending(peer);
                return;
            };
            let result = pending.tunnel.read_outer_datagram(&datagram, elapsed);
            let after = pending.tunnel.reassembly_bytes();
            settle_reassembly_growth(&self.reassembly_budget, before, reserved, after);
            if result.is_err() {
                self.remove_pending(peer);
                return;
            }
            self.drive_pending(peer, now).await;
            return;
        }

        let mut input = datagram;
        let peer_bytes = address_bytes(peer);
        let mut response = Vec::new();
        let accepted =
            match self
                .acceptor
                .accept(&mut input, &peer_bytes, &mut response, self.elapsed(now))
            {
                Ok(accepted) => accepted,
                Err(_) => return,
            };
        if !response.is_empty() {
            let _ = self.try_send_outer(&response, peer);
        }
        let BackendTunnelAccepted::Connection(tunnel) = accepted else {
            return;
        };
        if self.pending.len() >= MAX_PENDING_PEERS {
            return;
        }
        self.pending.insert(
            peer,
            PendingTunnel {
                tunnel: *tunnel,
                last_activity: now,
            },
        );
        self.drive_pending(peer, now).await;
    }

    async fn drive_pending(&mut self, peer: SocketAddr, now: Instant) {
        let elapsed = self.elapsed(now);
        loop {
            let next = match self.pending.get_mut(&peer) {
                Some(entry) => entry.tunnel.take_outer_datagram(elapsed),
                None => return,
            };
            let output = match next {
                Ok(Some(output)) => output,
                Ok(None) => break,
                Err(_) => {
                    self.remove_pending(peer);
                    return;
                }
            };
            match self.try_send_outer(&output, peer) {
                Ok(true) => {}
                Ok(false) => return,
                Err(_) => {
                    self.remove_pending(peer);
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
        if self.active.len() >= MAX_ACTIVE_PEERS {
            self.remove_pending(peer);
            return;
        }
        let Some(pending) = self.pending.remove(&peer) else {
            return;
        };
        let reassembly_bytes = pending.tunnel.reassembly_bytes();
        let session = match BackendRelaySession::new(pending.tunnel, self.target).await {
            Ok(session) => session,
            Err(_) => {
                release_reassembly(&self.reassembly_budget, reassembly_bytes);
                return;
            }
        };
        let (input_tx, input_rx) = mpsc::channel(SESSION_INPUT_DEPTH);
        let identity = Arc::new(());
        let task = spawn_session(
            peer,
            Arc::clone(&identity),
            session,
            input_rx,
            self.output_tx.clone(),
            self.origin,
            Arc::clone(&self.reassembly_budget),
        );
        self.active.insert(
            peer,
            ActivePeer {
                input: input_tx,
                _task: AbortOnDrop(task),
                identity,
                last_activity: now,
            },
        );
    }

    fn handle_output(&mut self, output: RelayOutput) {
        match output {
            RelayOutput::Datagram {
                peer,
                identity,
                data,
            } => {
                if self
                    .active
                    .get(&peer)
                    .is_some_and(|active| Arc::ptr_eq(&active.identity, &identity))
                {
                    match self.try_send_outer(&data, peer) {
                        Ok(true) => {
                            if let Some(active) = self.active.get_mut(&peer) {
                                active.last_activity = Instant::now();
                            }
                        }
                        Ok(false) => {}
                        Err(_) => self.remove_active(peer),
                    }
                }
            }
            RelayOutput::Closed { peer, identity } => {
                if self
                    .active
                    .get(&peer)
                    .is_some_and(|active| Arc::ptr_eq(&active.identity, &identity))
                {
                    self.remove_active(peer);
                }
            }
        }
    }

    async fn service_deadlines(&mut self, now: Instant) {
        let elapsed = self.elapsed(now);
        let expired_pending: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(peer, entry)| {
                (now.duration_since(entry.last_activity) >= PENDING_IDLE
                    || entry
                        .tunnel
                        .next_timeout()
                        .is_some_and(|deadline| elapsed >= deadline))
                .then_some(*peer)
            })
            .collect();
        for peer in expired_pending {
            if now.duration_since(
                self.pending
                    .get(&peer)
                    .map_or(now, |entry| entry.last_activity),
            ) >= PENDING_IDLE
            {
                self.remove_pending(peer);
                continue;
            }
            let Some(entry) = self.pending.get_mut(&peer) else {
                continue;
            };
            let before = entry.tunnel.reassembly_bytes();
            let result = entry.tunnel.handle_timeout(elapsed);
            let after = entry.tunnel.reassembly_bytes();
            adjust_reassembly(&self.reassembly_budget, before, after);
            if result.is_err() {
                self.remove_pending(peer);
            } else {
                self.drive_pending(peer, now).await;
            }
        }

        let expired_active: Vec<_> = self
            .active
            .iter()
            .filter_map(|(peer, entry)| {
                (now.duration_since(entry.last_activity) >= ACTIVE_IDLE).then_some(*peer)
            })
            .collect();
        for peer in expired_active {
            self.remove_active(peer);
        }
    }

    fn remove_pending(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.pending.remove(&peer) {
            release_reassembly(&self.reassembly_budget, entry.tunnel.reassembly_bytes());
        }
    }

    fn remove_active(&mut self, peer: SocketAddr) {
        // The task's budget lease releases its allocation when it is aborted.
        let _ = self.active.remove(&peer);
    }

    fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.origin)
    }

    fn try_send_outer(&self, data: &[u8], peer: SocketAddr) -> io::Result<bool> {
        match self.outer.try_send_to(data, peer) {
            Ok(sent) if sent == data.len() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ECH split relay sent a partial UDP datagram",
            )),
            Err(error) if transient_receive(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

enum RelayOutput {
    Datagram {
        peer: SocketAddr,
        identity: Arc<()>,
        data: Vec<u8>,
    },
    Closed {
        peer: SocketAddr,
        identity: Arc<()>,
    },
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn spawn_session(
    peer: SocketAddr,
    identity: Arc<()>,
    mut session: BackendRelaySession,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<RelayOutput>,
    origin: Instant,
    budget: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut lease = ReassemblyLease {
            budget,
            bytes: session.reassembly_bytes(),
        };
        let mut failed = session.flush_inner().await.is_err();
        if !failed {
            failed = flush_outer(peer, &identity, &mut session, &output, origin).await;
        }
        while !failed {
            let now = Instant::now();
            let deadline = session
                .next_timeout()
                .map(|duration| origin + duration)
                .unwrap_or_else(|| now + Duration::from_secs(24 * 60 * 60));
            tokio::select! {
                input_datagram = input.recv() => match input_datagram {
                    Some(data) => {
                        let before = lease.bytes;
                        let Some(reserved) = lease.reserve_growth() else {
                            failed = true;
                            continue;
                        };
                        let result = session.read_outer(&data, elapsed(origin)).await;
                        let after = session.reassembly_bytes();
                        lease.settle_growth(before, reserved, after);
                        failed = result.is_err();
                    },
                    None => break,
                },
                ready = session.wait_inner_ready() => match ready {
                    Ok(()) => failed = session.try_recv_inner().is_err(),
                    Err(_) => failed = true,
                },
                _ = tokio::time::sleep_until(deadline) => {
                    failed = session.handle_timeout(elapsed(origin)).is_err();
                    let after = session.reassembly_bytes();
                    if !lease.adjust(after) {
                        failed = true;
                    }
                }
            }
            if failed {
                break;
            }
            failed = flush_outer(peer, &identity, &mut session, &output, origin).await;
        }
        if failed {
            let _ = output.send(RelayOutput::Closed { peer, identity }).await;
        }
    })
}

async fn flush_outer(
    peer: SocketAddr,
    identity: &Arc<()>,
    session: &mut BackendRelaySession,
    output: &mpsc::Sender<RelayOutput>,
    origin: Instant,
) -> bool {
    loop {
        match session.take_outer(elapsed(origin)) {
            Ok(Some(data)) => {
                if output
                    .send(RelayOutput::Datagram {
                        peer,
                        identity: Arc::clone(identity),
                        data,
                    })
                    .await
                    .is_err()
                {
                    return true;
                }
            }
            Ok(None) => return false,
            Err(_) => return true,
        }
    }
}

fn elapsed(origin: Instant) -> Duration {
    Instant::now().saturating_duration_since(origin)
}

struct ReassemblyLease {
    budget: Arc<AtomicUsize>,
    bytes: usize,
}

impl ReassemblyLease {
    fn reserve_growth(&mut self) -> Option<usize> {
        let reserved = reserve_reassembly_growth(&self.budget, self.bytes)?;
        // Hold the reservation in the lease before any await. If this task
        // is cancelled while forwarding a completed inner datagram, Drop
        // releases both existing reassembly and the reserved growth.
        self.bytes += reserved;
        Some(reserved)
    }

    fn settle_growth(&mut self, before: usize, reserved: usize, after: usize) {
        settle_reassembly_growth(&self.budget, before, reserved, after);
        self.bytes = after;
    }

    fn adjust(&mut self, after: usize) -> bool {
        let valid = adjust_reassembly(&self.budget, self.bytes, after);
        self.bytes = after;
        valid
    }
}

impl Drop for ReassemblyLease {
    fn drop(&mut self) {
        release_reassembly(&self.budget, self.bytes);
    }
}

fn reserve_reassembly_growth(budget: &AtomicUsize, current: usize) -> Option<usize> {
    if current > MAX_TUNNEL_REASSEMBLY {
        return None;
    }
    let growth = MAX_TUNNEL_REASSEMBLY - current;
    budget
        .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            used.checked_add(growth)
                .filter(|next| *next <= MAX_REASSEMBLY_BYTES)
        })
        .ok()?;
    Some(growth)
}

fn settle_reassembly_growth(
    budget: &AtomicUsize,
    before: usize,
    reserved_growth: usize,
    after: usize,
) {
    let held = before.saturating_add(reserved_growth);
    if after <= held {
        release_reassembly(budget, held - after);
    }
}

fn adjust_reassembly(budget: &AtomicUsize, before: usize, after: usize) -> bool {
    if after <= before {
        release_reassembly(budget, before - after);
        return true;
    }
    let growth = after - before;
    budget
        .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            used.checked_add(growth)
                .filter(|next| *next <= MAX_REASSEMBLY_BYTES)
        })
        .is_ok()
}

fn release_reassembly(budget: &AtomicUsize, bytes: usize) {
    if bytes != 0 {
        let _ = budget.try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
            Some(used.saturating_sub(bytes))
        });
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
fn transient_receive(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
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

fn tunnel_error(error: browntls_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn enforces_admission_and_queue_bounds() {
        assert_eq!(MAX_PENDING_PEERS, 64);
        assert_eq!(MAX_ACTIVE_PEERS, 256);
        assert_eq!(SESSION_INPUT_DEPTH, 64);
        assert_eq!(MAX_REASSEMBLY_BYTES / MAX_TUNNEL_REASSEMBLY, 128);
    }

    #[test]
    fn reassembly_budget_tracks_growth_instead_of_peer_count() {
        let budget = AtomicUsize::new(0);
        for _ in 0..MAX_ACTIVE_PEERS {
            assert_eq!(budget.load(Ordering::Acquire), 0);
        }

        let reserved = reserve_reassembly_growth(&budget, 0).unwrap();
        settle_reassembly_growth(&budget, 0, reserved, 24 * 1024);
        assert_eq!(budget.load(Ordering::Acquire), 24 * 1024);
        release_reassembly(&budget, 24 * 1024);
        assert_eq!(budget.load(Ordering::Acquire), 0);

        for _ in 0..(MAX_REASSEMBLY_BYTES / MAX_TUNNEL_REASSEMBLY) {
            assert!(reserve_reassembly_growth(&budget, 0).is_some());
            settle_reassembly_growth(&budget, 0, MAX_TUNNEL_REASSEMBLY, MAX_TUNNEL_REASSEMBLY);
        }
        assert_eq!(budget.load(Ordering::Acquire), MAX_REASSEMBLY_BYTES);
        assert!(reserve_reassembly_growth(&budget, 0).is_none());
        release_reassembly(&budget, MAX_REASSEMBLY_BYTES);
    }

    #[test]
    fn cancelled_session_releases_an_unsettled_reservation() {
        let budget = Arc::new(AtomicUsize::new(0));
        let mut lease = ReassemblyLease {
            budget: Arc::clone(&budget),
            bytes: 0,
        };
        assert_eq!(lease.reserve_growth(), Some(MAX_TUNNEL_REASSEMBLY));
        assert_eq!(budget.load(Ordering::Acquire), MAX_TUNNEL_REASSEMBLY);
        drop(lease);
        assert_eq!(budget.load(Ordering::Acquire), 0);
    }

    #[test]
    fn cookie_identity_preserves_exact_address_scope_and_port() {
        let address = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4444, 0, 2));
        let other_scope = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4444, 0, 3));
        let other_port = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4445, 0, 2));
        assert_ne!(address_bytes(address), address_bytes(other_scope));
        assert_ne!(address_bytes(address), address_bytes(other_port));
    }

    #[test]
    fn rejects_non_loopback_inner_targets() {
        assert!(validate_target(SocketAddr::from(([127, 0, 0, 1], 53))).is_ok());
        for target in [
            SocketAddr::from(([0, 0, 0, 0], 53)),
            SocketAddr::from(([192, 0, 2, 1], 53)),
        ] {
            assert_eq!(
                validate_target(target).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[tokio::test]
    async fn a_send_to_a_closed_port_leaves_the_public_socket_usable() {
        // A port that was just closed: an ICMP port unreachable answers
        // what is sent there.
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let outer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        outer.send_to(b"retransmission", closed_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        peer.send_to(b"next", outer.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 64];
        // Linux and macOS report nothing on an unconnected socket; Windows
        // reports a reset first. Either way the datagram behind it arrives.
        let received = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match outer.recv_from(&mut buf).await {
                    Ok(received) => return received,
                    Err(error) => assert!(transient_receive(&error), "{error:?}"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received, (4, peer.local_addr().unwrap()));
        assert_eq!(&buf[..4], b"next");
    }

    #[tokio::test]
    async fn dropping_a_session_task_aborts_it() {
        let (input_tx, input_rx) = mpsc::channel::<Vec<u8>>(SESSION_INPUT_DEPTH);
        let (output_tx, _output_rx) = mpsc::channel::<RelayOutput>(OUTER_OUTPUT_DEPTH);
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped_by_task = Arc::clone(&dropped);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            struct MarkDropped(Arc<std::sync::atomic::AtomicBool>);
            impl Drop for MarkDropped {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let _guard = MarkDropped(dropped_by_task);
            let _channels = (input_tx, input_rx, output_tx);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        let guard = AbortOnDrop(task);
        drop(guard);
        tokio::task::yield_now().await;
        assert!(dropped.load(Ordering::Acquire));
    }
}
