//! [`ClientFacingDriver`]: the sole reader of the public socket.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::{Accepted, Acceptor, ConnectionIdRoute};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::dtls::DtlsUnroutedClientFacing;
use browntls_core::ech::split::dtls::TunnelReassemblyBudget;
use browntls_core::ech::split::{DtlsAccepted, DtlsClientFacingAcceptor, SplitLimits};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit as Permit, Semaphore, mpsc};
use tokio::time::{Instant, sleep_until};

use super::{
    DatagramPipe, Decided, Forward, ForwardShared, Lease, Link, Local, PEER_BYTES, PathState,
    QueueLimits, Queued, Routed, UNVALIDATED_BYTES,
};
use crate::dtls::address_bytes;

/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_535;

/// How long the driver sleeps when no forward waits for validation.
const IDLE: Duration = Duration::from_secs(3600);

/// How long after its unvalidated timeout the driver drops a forward
/// whose relay does not run: one that does ends with `TimedOut` first.
const GRACE: Duration = Duration::from_secs(1);

/// What [`super::ClientFacingListener::new`] hands to the driver.
pub(super) struct Parts {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) split: DtlsClientFacingAcceptor,
    pub(super) local: Acceptor,
    pub(super) limits: SplitLimits,
    pub(super) queues: QueueLimits,
    pub(super) reassembly: Arc<TunnelReassemblyBudget>,
    pub(super) decided: mpsc::Sender<Decided>,
    pub(super) wake: Arc<Notify>,
    pub(super) failure: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    pub(super) next_acceptor: super::NextAcceptor,
}

/// One client address the driver routes datagrams to.
struct Entry {
    tx: mpsc::Sender<Queued>,
    /// The client's share of the byte budget: `PEER_BYTES`.
    bytes: Arc<Semaphore>,
    /// A forward's validation and when it was created; `None` for a
    /// local client.
    forward: Option<(Arc<ForwardShared>, Instant)>,
    /// For a further address of a forward (a path), the forward's first
    /// address and the path.
    path: Option<(SocketAddr, Arc<PathState>)>,
    /// For a forward's first address, its further addresses, oldest first.
    paths: Vec<(SocketAddr, Arc<PathState>)>,
    /// For a forward's first address, when it last opened a path
    /// ([`SplitLimits::path_interval`]).
    last_path: Option<Instant>,
}

/// The first address and identity of the forward that published a CID route.
/// An address can later belong to another forward or to one of its paths.
struct RouteOwner {
    first: SocketAddr,
    shared: Weak<ForwardShared>,
}

impl RouteOwner {
    fn new(first: SocketAddr, shared: &Arc<ForwardShared>) -> Self {
        Self {
            first,
            shared: Arc::downgrade(shared),
        }
    }

    fn is_live(&self, peers: &HashMap<SocketAddr, Entry>) -> bool {
        let Some(shared) = self.shared.upgrade() else {
            return false;
        };
        peers.get(&self.first).is_some_and(|entry| {
            entry.path.is_none()
                && !entry.tx.is_closed()
                && entry
                    .forward
                    .as_ref()
                    .is_some_and(|(forward, _)| Arc::ptr_eq(forward, &shared))
        })
    }
}

impl Entry {
    fn new(tx: mpsc::Sender<Queued>, forward: Option<(Arc<ForwardShared>, Instant)>) -> Self {
        Self {
            tx,
            bytes: Arc::new(Semaphore::new(PEER_BYTES)),
            forward,
            path: None,
            paths: Vec::new(),
            last_path: None,
        }
    }

    /// Whether this is a path that ended, or that the back-end server
    /// never answered and `datagram` from its address is a ClientHello:
    /// a copied connection ID does not keep an address from a handshake.
    fn is_ended_path(&self, datagram: &[u8]) -> bool {
        self.path.as_ref().is_some_and(|(_, state)| {
            state.ended.load(Ordering::Acquire)
                || (!state.answered.load(Ordering::Acquire) && is_client_hello(datagram))
        })
    }

    /// Takes `charge` bytes of this client's share and of `total`, or
    /// `None` when either is spent.
    fn charge(&self, total: &Arc<Semaphore>, charge: usize) -> Option<(Permit, Permit)> {
        let cap = match self.unvalidated() {
            Some(_) => UNVALIDATED_BYTES,
            None => PEER_BYTES,
        };
        let used = PEER_BYTES - self.bytes.available_permits();
        if used + charge > cap {
            return None;
        }
        let charge = u32::try_from(charge).ok()?;
        let peer = self.bytes.clone().try_acquire_many_owned(charge).ok()?;
        let bytes = total.clone().try_acquire_many_owned(charge).ok()?;
        Some((bytes, peer))
    }

    fn unvalidated(&self) -> Option<Instant> {
        self.forward
            .as_ref()
            .filter(|(shared, _)| !shared.validated.load(Ordering::Acquire))
            .map(|(_, created)| *created)
    }
}

/// Reads the public socket of a [`super::ClientFacingListener`]: routes
/// datagrams by source address, classifies new addresses, answers the
/// local cookie exchange, and enforces the limits.
///
/// Socket output of forwards and local clients does not go through it:
/// they send on the shared socket themselves.
pub struct ClientFacingDriver {
    parts: Parts,
    origin: Instant,
    peers: HashMap<SocketAddr, Entry>,
    /// Whether clients may be gone or the next expiry changed: set when
    /// woken, on a timer, and when the clients change.
    tidy: bool,
    /// When the next unvalidated forward expires.
    due: Option<Instant>,
    bytes: Arc<Semaphore>,
    buf: Vec<u8>,
    out: Vec<u8>,
    /// What relays learned, and the table it goes into.
    routed: Routed,
    routes: HashMap<ConnectionIdRoute, RouteOwner>,
    /// The rate of new paths ([`SplitLimits::max_new_paths_per_second`]).
    path_rate: PathRate,
}

impl ClientFacingDriver {
    pub(super) fn new(parts: Parts) -> Self {
        let bytes = Arc::new(Semaphore::new(parts.queues.queued_bytes));
        Self {
            parts,
            origin: Instant::now(),
            peers: HashMap::new(),
            tidy: true,
            due: None,
            bytes,
            buf: vec![0; MAX_DATAGRAM],
            out: Vec::new(),
            routed: Arc::new(Mutex::new(Vec::new())),
            routes: HashMap::new(),
            path_rate: PathRate::default(),
        }
    }

    /// Runs until the listener and every [`Forward`], [`Local`] and
    /// [`DatagramPipe`] it handed out are gone, or the socket fails.
    /// Dropping this future drops the driver: every forward's relay ends
    /// and every pipe fails, and the listener reports that the driver is
    /// gone. No task is started or left running.
    pub async fn run(mut self) -> io::Result<()> {
        let result = self.run_inner().await;
        if let Err(error) = &result {
            *self
                .parts
                .failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((error.kind(), error.to_string()));
        }
        result
    }

    async fn run_inner(&mut self) -> io::Result<()> {
        loop {
            // Not for each datagram: that would cost a pass over every
            // client.
            if std::mem::take(&mut self.tidy) {
                self.take_acceptor();
                self.prune(Instant::now());
                if self.parts.decided.is_closed() && self.peers.is_empty() {
                    return Ok(());
                }
                self.due = self.next_due();
            }
            let due = self.due;
            let wake = self.parts.wake.clone();
            let socket = self.parts.socket.clone();
            let received = {
                let mut woken = pin!(wake.notified());
                let mut sleep = pin!(sleep_until(due.unwrap_or_else(|| Instant::now() + IDLE)));
                let buf = &mut self.buf;
                poll_fn(|cx| {
                    if woken.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    let mut read = ReadBuf::new(buf);
                    match socket.poll_recv_from(cx, &mut read) {
                        Poll::Ready(Ok(peer)) => Poll::Ready(Some(Ok((peer, read.filled().len())))),
                        Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await
            };
            match received {
                None => self.tidy = true,
                Some(Ok((peer, len))) => {
                    #[cfg(browntls_route_probe)]
                    super::route_probe::after_recv(peer);
                    self.datagram(peer, len);
                }
                // ICMP reports, which anyone can forge, and interruptions.
                Some(Err(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                    ) => {}
                Some(Err(error)) => return Err(error),
            }
        }
    }

    /// Takes up the acceptor of [`super::ClientFacingListener::set_acceptor`].
    fn take_acceptor(&mut self) {
        let next = self
            .parts
            .next_acceptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(acceptor) = next {
            self.parts.split = acceptor;
        }
    }

    /// Forgets the clients whose queue is gone, the forwards that stayed
    /// unvalidated too long (their relay then ends) and the paths that
    /// ended, and takes up the routes relays learned.
    fn prune(&mut self, now: Instant) {
        let limits = &self.parts.limits;
        let unvalidated = limits.unvalidated_timeout + GRACE;
        self.peers.retain(|_, entry| {
            !entry.tx.is_closed()
                && entry
                    .unvalidated()
                    .is_none_or(|created| now < created + unvalidated)
                && !entry.is_ended_path(&[])
        });
        for entry in self.peers.values_mut() {
            entry
                .paths
                .retain(|(_, state)| !state.ended.load(Ordering::Acquire));
        }
        let peers = &self.peers;
        self.routes.retain(|_, owner| owner.is_live(peers));
        self.take_routes();
    }

    /// Takes up the routes that relays learned, for forwards that are still
    /// there: the first forward with a route keeps it (routes are 64
    /// random bits).
    fn take_routes(&mut self) {
        let routed = std::mem::take(
            &mut *self
                .routed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let peers = &self.peers;
        for (first, route, shared) in routed {
            let current = self.peers.get(&first).is_some_and(|entry| {
                entry.path.is_none()
                    && entry
                        .forward
                        .as_ref()
                        .is_some_and(|(forward, _)| Arc::ptr_eq(forward, &shared))
            });
            if current {
                let owner = RouteOwner::new(first, &shared);
                match self.routes.entry(route) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(owner);
                    }
                    std::collections::hash_map::Entry::Occupied(mut slot)
                        if !slot.get().is_live(peers) =>
                    {
                        slot.insert(owner);
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                }
            }
        }
    }

    /// Forgets the path at `peer` (its address is free again).
    fn end_path(&mut self, peer: SocketAddr) {
        let Some(entry) = self.peers.remove(&peer) else {
            return;
        };
        if let Some((first, state)) = entry.path {
            state.ended.store(true, Ordering::Release);
            if let Some(forward) = self.peers.get_mut(&first) {
                forward.paths.retain(|(addr, _)| *addr != peer);
            }
        }
    }

    /// When the next unvalidated forward expires.
    fn next_due(&self) -> Option<Instant> {
        let limits = &self.parts.limits;
        let unvalidated = limits.unvalidated_timeout + GRACE;
        self.peers
            .values()
            .filter_map(Entry::unvalidated)
            .min()
            .map(|created| created + unvalidated)
    }

    fn datagram(&mut self, peer: SocketAddr, len: usize) {
        if self
            .peers
            .get(&peer)
            .is_some_and(|entry| entry.is_ended_path(&self.buf[..len]))
        {
            self.end_path(peer);
        }
        if let Some(entry) = self.peers.get(&peer) {
            if !entry.tx.is_closed() {
                // Over the byte budget, the client's share or its queue:
                // dropped.
                if let Some((bytes, share)) = entry.charge(&self.bytes, len.max(1)) {
                    let queued = Queued {
                        data: self.buf[..len].to_vec(),
                        from: peer,
                        path: entry.path.as_ref().map(|(_, state)| state.clone()),
                        _bytes: bytes,
                        _peer: share,
                    };
                    let _ = entry.tx.try_send(queued);
                }
                return;
            }
            // Its forward or pipe is gone: the address is new again.
            self.peers.remove(&peer);
            self.tidy = true;
        }
        // A forward's client on a new address: never a ClientHello.
        if let Some(route) = self.parts.split.connection_id_route(&self.buf[..len]) {
            self.migrate(peer, len, route);
            return;
        }
        if self.parts.decided.is_closed() {
            return;
        }
        match self.parts.split.accept(&self.buf[..len]) {
            Ok(DtlsAccepted::Forward(engine)) => self.forward(peer, engine),
            Ok(_) => self.local(peer, len),
            // Not answered: the address is not verified.
            Err(_) => {}
        }
    }

    /// Queues a datagram from `peer`, an address with no entry, for the
    /// forward of the back-end server whose connection ID route `route`
    /// names, as a path of its own (see [`Forward::relay`]); the forward's
    /// relay opens it. A forward has at most `max_paths` addresses: a
    /// further one replaces its oldest path that the back-end server never
    /// answered, or else its oldest. There are at most `max_forwards` paths
    /// in all, a forward opens at most one per `path_interval`, and all of
    /// them together at most `max_new_paths_per_second`.
    fn migrate(&mut self, peer: SocketAddr, len: usize, route: ConnectionIdRoute) {
        self.take_routes();
        let limits = self.parts.limits;
        let Some(owner) = self.routes.get(&route) else {
            return;
        };
        if !owner.is_live(&self.peers) {
            self.routes.remove(&route);
            return;
        }
        let first = owner.first;
        let Some(entry) = self.peers.get_mut(&first) else {
            return;
        };
        let relaying = entry
            .forward
            .as_ref()
            .is_some_and(|(shared, _)| shared.relaying.load(Ordering::Acquire));
        if !relaying || entry.tx.is_closed() || limits.max_paths <= 1 {
            return;
        }
        let ended: Vec<SocketAddr> = entry
            .paths
            .iter()
            .filter(|(_, state)| state.ended.load(Ordering::Acquire))
            .map(|(addr, _)| *addr)
            .collect();
        for addr in ended {
            self.end_path(addr);
        }
        let Some(entry) = self.peers.get(&first) else {
            return;
        };
        let now = Instant::now();
        // Before the prune below: copies of a forward's IDs within its
        // interval cost no walk over the table.
        if entry
            .last_path
            .is_some_and(|last| now < last + limits.path_interval)
        {
            return;
        }
        let evicted = (entry.paths.len() + 1 >= limits.max_paths)
            .then(|| {
                entry
                    .paths
                    .iter()
                    .find(|(_, state)| !state.answered.load(Ordering::Acquire))
                    .or(entry.paths.first())
                    .map(|(addr, _)| *addr)
            })
            .flatten();
        let count = |peers: &HashMap<SocketAddr, Entry>| {
            peers.values().filter(|e| e.path.is_some()).count()
        };
        if evicted.is_none() && count(&self.peers) >= limits.max_forwards {
            // Paths that ended go first: their relays do not wake the
            // driver.
            self.prune(now);
            if count(&self.peers) >= limits.max_forwards {
                // As many paths as forwards in all.
                return;
            }
        }
        let Some(entry) = self.peers.get_mut(&first) else {
            return;
        };
        if !self.path_rate.admit(now, limits.max_new_paths_per_second) {
            return;
        }
        entry.last_path = Some(now);
        let entry = &*entry;
        let state = Arc::new(PathState::default());
        let path = Entry {
            tx: entry.tx.clone(),
            // One share for every address of the forward.
            bytes: entry.bytes.clone(),
            forward: entry.forward.clone(),
            path: Some((first, state.clone())),
            paths: Vec::new(),
            last_path: None,
        };
        if let Some(evicted) = evicted {
            self.end_path(evicted);
        }
        if let Some((bytes, share)) = path.charge(&self.bytes, len.max(1)) {
            let _ = path.tx.try_send(Queued {
                data: self.buf[..len].to_vec(),
                from: peer,
                path: Some(state.clone()),
                _bytes: bytes,
                _peer: share,
            });
        }
        self.peers.insert(peer, path);
        if let Some(entry) = self.peers.get_mut(&first) {
            entry.paths.push((peer, state));
        }
    }

    /// Admits a forward under the limits.
    fn forward(&mut self, peer: SocketAddr, engine: DtlsUnroutedClientFacing) {
        let now = Instant::now();
        self.prune(now);
        let limits = self.parts.limits;
        let forwards = self
            .peers
            .values()
            .filter(|e| e.forward.is_some() && e.path.is_none())
            .count();
        let full = forwards >= limits.max_forwards;
        let (mut count, mut same, mut oldest) = (0, 0, None::<(Instant, SocketAddr)>);
        for (addr, created) in self
            .peers
            .iter()
            .filter_map(|(addr, entry)| Some((addr, entry.unvalidated()?)))
        {
            count += 1;
            if SplitLimits::same_source(addr.ip(), peer.ip()) {
                same += 1;
            }
            if oldest.is_none_or(|(first, _)| created < first) {
                oldest = Some((created, *addr));
            }
        }
        // A full table replaces its oldest unvalidated forward; with none,
        // the ClientHello is dropped.
        if (full && oldest.is_none()) || same >= limits.max_unvalidated_per_source {
            return;
        }
        let Ok(permit) = self.parts.decided.try_reserve() else {
            return;
        };
        if (full || count >= limits.max_unvalidated)
            && let Some((_, addr)) = oldest
        {
            // Its relay ends once its queue is gone.
            self.peers.remove(&addr);
        }
        let (tx, rx) = mpsc::channel(self.parts.queues.peer_queue);
        let shared = Arc::new(ForwardShared {
            validated: AtomicBool::new(false),
            relaying: AtomicBool::new(false),
        });
        permit.send(Decided::Forward(Forward {
            engine,
            reassembly: self.parts.reassembly.clone(),
            link: self.link(rx, peer),
            shared: shared.clone(),
            routed: self.routed.clone(),
            limits,
            created: now,
        }));
        self.peers.insert(peer, Entry::new(tx, Some((shared, now))));
        self.tidy = true;
    }

    /// Gives the datagram to the shared-mode acceptor.
    fn local(&mut self, peer: SocketAddr, len: usize) {
        self.out.clear();
        let now = self.origin.elapsed();
        let accepted = self.parts.local.accept(
            &mut self.buf[..len],
            &address_bytes(peer),
            &mut self.out,
            now,
        );
        let conn = match accepted {
            // The cookie exchange, or the refusal of a bad cookie: one
            // datagram, no larger than the one received.
            Ok(Accepted::Retry | Accepted::Rejected) => {
                let _ = self.parts.socket.try_send_to(&self.out, peer);
                return;
            }
            // Only a back-end server completes a handshake with ECH
            // accepted; this one never does.
            Ok(Accepted::Connection(conn)) if conn.ech_status() != EchStatus::Accepted => conn,
            _ => return,
        };
        self.prune(Instant::now());
        let locals = self.peers.values().filter(|e| e.forward.is_none()).count();
        if locals >= self.parts.queues.max_local {
            return;
        }
        let Ok(permit) = self.parts.decided.try_reserve() else {
            return;
        };
        if !self.out.is_empty() {
            let _ = self.parts.socket.try_send_to(&self.out, peer);
        }
        let (tx, rx) = mpsc::channel(self.parts.queues.peer_queue);
        permit.send(Decided::Local(Local {
            conn,
            pipe: DatagramPipe {
                link: self.link(rx, peer),
            },
            origin: self.origin,
        }));
        self.peers.insert(peer, Entry::new(tx, None));
        self.tidy = true;
    }

    fn link(&self, rx: mpsc::Receiver<Queued>, peer: SocketAddr) -> Link {
        Link {
            rx,
            socket: self.parts.socket.clone(),
            peer,
            _lease: Lease {
                wake: self.parts.wake.clone(),
            },
        }
    }
}

impl fmt::Debug for ClientFacingDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFacingDriver")
            .field("socket", &self.parts.socket)
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

/// The token bucket of [`SplitLimits::max_new_paths_per_second`], as a
/// generic cell rate algorithm: the time the bucket would be empty again.
#[derive(Default)]
struct PathRate {
    full_at: Option<Instant>,
}

impl PathRate {
    /// Whether a new path may open at `now`, at most `per_second` a
    /// second in a burst of as many; takes a token if so.
    fn admit(&mut self, now: Instant, per_second: usize) -> bool {
        let per_second = u32::try_from(per_second.max(1)).unwrap_or(u32::MAX);
        let each = Duration::from_secs(1) / per_second;
        let burst = Duration::from_secs(1) - each;
        let at = self.full_at.map_or(now, |at| at.max(now));
        if at > now + burst {
            return false;
        }
        self.full_at = Some(at + each);
        true
    }
}

/// Whether `datagram` starts with an unprotected ClientHello record (RFC
/// 9147 §4: content type, version, epoch 0, sequence number, length, then
/// the handshake type).
fn is_client_hello(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22)
        && datagram.get(3..5) == Some(&[0, 0])
        && datagram.get(13) == Some(&1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cid_route_does_not_follow_a_reused_address() {
        let first: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:4434".parse().unwrap();
        let original = Arc::new(ForwardShared {
            validated: AtomicBool::new(true),
            relaying: AtomicBool::new(true),
        });
        let replacement = Arc::new(ForwardShared {
            validated: AtomicBool::new(true),
            relaying: AtomicBool::new(true),
        });
        let owner = RouteOwner::new(first, &original);
        let (tx_a, _rx_a) = mpsc::channel(1);
        let (tx_b, _rx_b) = mpsc::channel(1);
        let mut peers = HashMap::new();
        peers.insert(
            first,
            Entry::new(tx_a, Some((original.clone(), Instant::now()))),
        );
        assert!(owner.is_live(&peers));

        let mut path = Entry::new(tx_b, Some((replacement, Instant::now())));
        path.path = Some((other, Arc::new(PathState::default())));
        peers.insert(first, path);
        assert!(
            !owner.is_live(&peers),
            "a new forward's path cannot own the old route"
        );
        peers.get_mut(&first).unwrap().path = None;
        assert!(
            !owner.is_live(&peers),
            "a new root cannot own the old route"
        );
    }

    #[test]
    fn new_paths_come_in_bursts_then_at_the_rate() {
        let start = Instant::now();
        let mut rate = PathRate::default();
        assert!((0..4).all(|_| rate.admit(start, 4)));
        assert!(!rate.admit(start, 4));
        assert!(!rate.admit(start + Duration::from_millis(200), 4));
        assert!(rate.admit(start + Duration::from_millis(250), 4));
        assert!(!rate.admit(start + Duration::from_millis(250), 4));
        let later = start + Duration::from_secs(5);
        assert!((0..4).all(|_| rate.admit(later, 4)));
        assert!(!rate.admit(later, 4));
    }
}
