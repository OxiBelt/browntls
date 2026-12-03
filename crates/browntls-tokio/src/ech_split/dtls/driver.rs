//! [`ClientFacingDriver`]: the sole reader of the public socket.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::{Accepted, Acceptor};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::{
    DtlsAccepted, DtlsClientFacing, DtlsClientFacingAcceptor, SplitLimits,
};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit as Permit, Semaphore, mpsc};
use tokio::time::{Instant, sleep_until};

use super::{
    DatagramPipe, Decided, Forward, ForwardShared, Lease, Link, Local, PEER_BYTES, QueueLimits,
    Queued, UNVALIDATED_BYTES,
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
    pub(super) decided: mpsc::Sender<Decided>,
    pub(super) wake: Arc<Notify>,
    pub(super) failure: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
}

/// One client address the driver routes datagrams to.
struct Entry {
    tx: mpsc::Sender<Queued>,
    /// The client's share of the byte budget: `PEER_BYTES`.
    bytes: Arc<Semaphore>,
    /// A forward's validation and when it was created; `None` for a
    /// local client.
    forward: Option<(Arc<ForwardShared>, Instant)>,
}

impl Entry {
    fn new(tx: mpsc::Sender<Queued>, forward: Option<(Arc<ForwardShared>, Instant)>) -> Self {
        Self {
            tx,
            bytes: Arc::new(Semaphore::new(PEER_BYTES)),
            forward,
        }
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
                Some(Ok((peer, len))) => self.datagram(peer, len),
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

    /// Forgets the clients whose queue is gone, and the forwards that
    /// stayed unvalidated too long (their relay then ends).
    fn prune(&mut self, now: Instant) {
        let limits = &self.parts.limits;
        let unvalidated = limits.unvalidated_timeout + GRACE;
        self.peers.retain(|_, entry| {
            !entry.tx.is_closed()
                && entry
                    .unvalidated()
                    .is_none_or(|created| now < created + unvalidated)
        });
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
        if let Some(entry) = self.peers.get(&peer) {
            if !entry.tx.is_closed() {
                // Over the byte budget, the client's share or its queue:
                // dropped.
                if let Some((bytes, share)) = entry.charge(&self.bytes, len.max(1)) {
                    let queued = Queued {
                        data: self.buf[..len].to_vec(),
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

    /// Admits a forward under the limits.
    fn forward(&mut self, peer: SocketAddr, engine: Box<DtlsClientFacing>) {
        let now = Instant::now();
        self.prune(now);
        let limits = self.parts.limits;
        let forwards = self.peers.values().filter(|e| e.forward.is_some()).count();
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
        });
        permit.send(Decided::Forward(Forward {
            engine,
            link: self.link(rx, peer),
            shared: shared.clone(),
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
