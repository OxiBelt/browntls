//! The client-facing server of ECH split mode over DTLS 1.3 (RFC 9849
//! §3.1, §7.1; RFC 9147) on one Tokio UDP socket, built on
//! `browntls-core`'s sans-I/O [`DtlsClientFacing`].
//!
//! [`ClientFacingListener::new`] wraps the public socket and returns a
//! [`ClientFacingDriver`], the sole reader of that socket, which the
//! caller runs ([`ClientFacingDriver::run`]) alongside the listener: no
//! task is spawned. The driver routes each datagram by its source address
//! to a bounded queue (a full queue drops the datagram, as a full socket
//! buffer would), and gives the first datagram of an address it does not
//! know to the stateless [`DtlsClientFacingAcceptor`].
//! [`ClientFacingListener::accept`] then returns the [`Decided`] client:
//!
//! - [`Decided::Forward`]: a first ClientHello whose ECH offer decrypted.
//!   Select a protected relay address and its
//!   [`BackendTunnelClientConfig`](browntls_core::ech::split::dtls::BackendTunnelClientConfig)
//!   for [`Forward::server_name`], open a connected UDP socket to that
//!   relay, and run [`Forward::relay`] on it. The adapter authenticates a
//!   DTLS tunnel and carries every inner datagram through it for the
//!   forward's lifetime. Never share a back-end socket between forwards.
//! - [`Decided::Local`]: no ECH, GREASE, or an offer that did not decrypt,
//!   once the client answered the cookie exchange of a shared-mode
//!   [`dtls::Acceptor`] built from the `local` configuration, whose
//!   [`ServerConfig::ech`] holds the same keys and sends them as retry
//!   configurations. Run its connection with
//!   [`DtlsDriver`](crate::dtls::low_level::DtlsDriver) over its
//!   [`DatagramPipe`] ([`Local::into_driver`]).
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use browntls_tokio::browntls::ServerConfig;
//! use browntls_tokio::browntls::dtls::Settings;
//! use browntls_tokio::browntls::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
//! use browntls_tokio::browntls::ech::split::dtls::BackendTunnelClientConfig;
//! use browntls_tokio::ech_split::dtls::{ClientFacingListener, Decided, QueueLimits};
//! use tokio::net::UdpSocket;
//!
//! # async fn run(
//! #     acceptor: DtlsClientFacingAcceptor,
//! #     local: Arc<ServerConfig>,
//! # ) -> std::io::Result<()> {
//! let socket = UdpSocket::bind("0.0.0.0:443").await?;
//! let (mut listener, driver) = ClientFacingListener::new(
//!     acceptor,
//!     local,
//!     socket,
//!     Settings::default(),
//!     SplitLimits::default(),
//!     QueueLimits::default(),
//! )?;
//! let serve = async {
//!     loop {
//!         match listener.accept().await? {
//!             Decided::Forward(forward) => {
//!                 // The application maps the inner name to a protected
//!                 // relay address and its tunnel credentials.
//!                 let route: Option<(std::net::SocketAddr, Arc<BackendTunnelClientConfig>)> =
//!                     match forward.server_name() {
//!                         Some("hidden.example") => Some((
//!                             "10.0.0.2:443".parse().unwrap(),
//!                             Arc::new(todo!()),
//!                         )),
//!                         _ => None,
//!                     };
//!                 let Some((address, tunnel)) = route else { continue };
//!                 let backend = UdpSocket::bind("0.0.0.0:0").await?;
//!                 backend.connect(address).await?;
//!                 tokio::spawn(forward.relay(backend, tunnel));
//!             }
//!             Decided::Local(local) => {
//!                 let mut driver = local.into_driver();
//!                 tokio::spawn(async move {
//!                     // Serve the public name over `driver`.
//!                     let _ = driver.complete_handshake().await;
//!                 });
//!             }
//!             _ => {}
//!         }
//!     }
//! };
//! let (run, served): (std::io::Result<()>, std::io::Result<()>) = tokio::join!(driver.run(), serve);
//! # let _ = (run, served);
//! # Ok(())
//! # }
//! ```
//!
//! # Bounds
//!
//! [`SplitLimits`] bounds the forwards: how many exist (an
//! unaccepted, a relaying or a never relayed [`Forward`] counts until it
//! is dropped), how many have not validated their address, how many of
//! those come from one source (an IPv4 address or an IPv6 /64), and how
//! long a forward may stay unvalidated, take until it relays, or relay
//! without a datagram. A new forward over `max_unvalidated` or
//! `max_forwards` replaces the oldest unvalidated one, whose relay then
//! ends with `ConnectionAborted`. An evicted or expired forward stops
//! counting at once, even while the application still holds it or its
//! back-end socket: bound the relay tasks' sockets by running each
//! [`Forward::relay`] to its end. [`QueueLimits`] bounds the local
//! clients, the decisions waiting for [`ClientFacingListener::accept`] and
//! the datagrams waiting in the queues, each client's share of those
//! bytes (1 MiB, and 64 KiB for an unvalidated forward) included. A first
//! ClientHello over a bound is dropped; the client retransmits it. Until
//! its address is validated, a forward sends the client at most three
//! times what the client sent (RFC 9147 §5.1).
//! Incomplete inner datagram reassembly across this listener's protected
//! tunnels has one 16 MiB budget. Each forward's primary tunnel and each
//! migration path has its own lease, limited to 128 KiB; a budget refusal
//! ends that forward or path.
//!
//! A forward's back-end socket comes from the application: when its
//! ephemeral port serves a later forward to the same back-end server, a
//! late datagram of the old back-end handshake reaches the new client,
//! which cannot authenticate it. With connection ID routing, each
//! relaying forward opens up to `max_paths - 1` back-end sockets of its
//! own for its client's further addresses, which anyone who saw one of
//! its connection IDs can make it open, and at most `max_forwards` in all
//! (a new address beyond that is dropped); the same caveat holds for
//! their ports. A forward opens at most one per `path_interval`, and all
//! forwards together at most `max_new_paths_per_second`.
//!
//! Bound each local client's handshake in time
//! ([`DtlsDriver::set_timeout`](crate::dtls::low_level::DtlsDriver::set_timeout)):
//! its entry, and its share of [`QueueLimits::max_local`], lasts until its
//! [`DatagramPipe`] is dropped.
//!
//! # Addresses
//!
//! Clients are found by source address. Connection IDs (RFC 9146) pass
//! through a forward untouched. Without connection ID routing, a client
//! that migrates (RFC 9853) to another address leaves its forward behind:
//! a datagram from the new address is a new address's first datagram,
//! which is not a ClientHello and is dropped. With
//! [`DtlsClientFacingAcceptor::with_connection_id_routing`], and back-end
//! servers that issue their connection IDs under the same key, a DTLS 1.3
//! datagram from an address with no client whose connection ID names the
//! route of a relaying forward goes to that forward's [`Forward::relay`],
//! which gives the new address a back-end socket of its own (see
//! [`ech::split::dtls`](browntls_core::ech::split::dtls#migration)). The
//! route of a forward is known once its back-end ServerHello went by.
//!
//! Local connections stay bound to their first address: leave return
//! routability checks off in the `settings`, since they run on a
//! [`DtlsDriver`](crate::dtls::low_level::DtlsDriver), which cannot run
//! them.
//!
//! [`DtlsClientFacing`]: browntls_core::ech::split::DtlsClientFacing
//! [`ServerConfig::ech_backend`]: browntls_core::ServerConfig::ech_backend
//! [`ServerConfig::ech`]: browntls_core::ServerConfig::ech
//! [`dtls::Acceptor`]: browntls_core::dtls::Acceptor

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use browntls_core::dtls::{ConnectionIdRoute, ServerConnection};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::dtls::DtlsUnroutedClientFacing;
use browntls_core::ech::split::dtls::TunnelReassemblyBudget;
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc};
use tokio::time::Instant;

use crate::dtls::low_level::{DatagramTransport, ServerDriver};

mod backend_relay;
mod backend_relay_listener;
mod driver;
mod relay;
#[cfg(browntls_route_probe)]
#[path = "dtls/tests/route_probe.rs"]
pub mod route_probe;

pub use backend_relay::BackendRelaySession;
pub use backend_relay_listener::BackendRelay;
pub use driver::ClientFacingDriver;

/// The most datagrams one client's queue may hold.
const MAX_PEER_QUEUE: usize = 4096;
/// The fewest datagrams one client's queue may hold: one transmission
/// burst of a DTLS 1.3 peer. `browntls-core` sends at most ten records of
/// handshake fragments at once (`MAX_BURST` in its `dtls::flight`, RFC
/// 9147 §5.8.3), each in a datagram of its own at worst.
const MIN_PEER_QUEUE: usize = 10;
/// The most bytes all queues may hold together.
const MAX_QUEUED_BYTES: usize = 256 * 1024 * 1024;
/// The most local clients.
const MAX_LOCAL: usize = 65_536;
/// The most decisions waiting for [`ClientFacingListener::accept`]: one
/// for every local client and every forward [`SplitLimits`] allows.
const MAX_ACCEPT_QUEUE: usize = MAX_LOCAL + 4096;
/// The most bytes one client's queue may hold.
const PEER_BYTES: usize = 1024 * 1024;
/// The most bytes the queue of a forward whose address is not validated
/// may hold.
const UNVALIDATED_BYTES: usize = 64 * 1024;

/// The bounds of a [`ClientFacingDriver`] besides the forwards'
/// ([`SplitLimits`]).
///
/// Construction refuses zero values, a `peer_queue` under 10 or over 4096
/// datagrams, `queued_bytes` under 65,535 or over 256 MiB, `max_local`
/// over 65,536, and an `accept_queue` over 69,632 (65,536 local clients
/// and 4096 forwards). One client's queue holds at most 1 MiB, or 64 KiB
/// for a forward that has not validated its address, whatever
/// `queued_bytes`.
/// The fields are public, without `#[non_exhaustive]`, like those of
/// [`SplitLimits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLimits {
    /// The most local clients (after their cookie exchange) at once; a
    /// new one over it is dropped. 256 by default.
    pub max_local: usize,
    /// The most decisions waiting for [`ClientFacingListener::accept`]; a
    /// new one over it is dropped. 32 by default.
    pub accept_queue: usize,
    /// The most datagrams waiting for one client's forward or pipe. 64 by
    /// default, and at least 10: one transmission burst of a DTLS peer.
    /// The driver reads a whole burst off the socket before the forward
    /// or pipe runs, so a smaller queue would drop part of every flight
    /// that spans several datagrams (a ClientHello with a cookie at a
    /// small MTU, a Finished and the first record after it), and of every
    /// retransmission of it, which then never completes.
    pub peer_queue: usize,
    /// The most UDP payload bytes waiting in all queues together. 16 MiB
    /// by default.
    pub queued_bytes: usize,
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            max_local: 256,
            accept_queue: 32,
            peer_queue: 64,
            queued_bytes: 16 * 1024 * 1024,
        }
    }
}

impl QueueLimits {
    /// Checks the limits and returns them.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when a value is out of range (see [`QueueLimits`]).
    pub fn validate(self) -> io::Result<Self> {
        if self.max_local == 0
            || self.max_local > MAX_LOCAL
            || self.accept_queue == 0
            || self.accept_queue > MAX_ACCEPT_QUEUE
            || self.peer_queue < MIN_PEER_QUEUE
            || self.peer_queue > MAX_PEER_QUEUE
            || self.queued_bytes < usize::from(u16::MAX)
            || self.queued_bytes > MAX_QUEUED_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH split queue limits out of range",
            ));
        }
        Ok(self)
    }
}

/// Hands out the [`Decided`] clients of one public socket; see the
/// [module documentation](self).
pub struct ClientFacingListener {
    decided: mpsc::Receiver<Decided>,
    wake: Arc<Notify>,
    failure: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    /// The ECH configuration list the local clients are served with.
    ech_config_list: Vec<u8>,
    /// An acceptor for the driver to take up ([`Self::set_acceptor`]).
    next_acceptor: NextAcceptor,
}

/// The acceptor [`ClientFacingListener::set_acceptor`] hands to the
/// driver.
type NextAcceptor = Arc<Mutex<Option<DtlsClientFacingAcceptor>>>;

impl ClientFacingListener {
    /// Wraps `socket`, unconnected, for the client-facing server with
    /// `acceptor`'s ECH keys. Local clients are served with a shared-mode
    /// [`dtls::Acceptor`](browntls_core::dtls::Acceptor) of `local` and
    /// `settings`. Returns the listener and its driver, without starting
    /// any task.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `local` has no [`ServerConfig::ech`] with the
    /// same keys as `acceptor` (the same configuration list), when the
    /// acceptor refuses `local` (no `hello_retry_cookies`, say), or when
    /// [`SplitLimits::validate`] refuses `limits` or [`QueueLimits`] its
    /// values.
    ///
    /// [`ServerConfig::ech`]: browntls_core::ServerConfig::ech
    pub fn new(
        acceptor: DtlsClientFacingAcceptor,
        local: Arc<browntls_core::ServerConfig>,
        socket: UdpSocket,
        settings: browntls_core::dtls::Settings,
        limits: SplitLimits,
        queues: QueueLimits,
    ) -> io::Result<(Self, ClientFacingDriver)> {
        let invalid = |error| io::Error::new(io::ErrorKind::InvalidInput, error);
        let limits = limits.validate().map_err(invalid)?;
        let queues = queues.validate()?;
        let same_keys = local
            .ech
            .as_ref()
            .is_some_and(|ech| ech.ech_config_list() == acceptor.config().ech_config_list());
        if !same_keys {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH split mode needs ServerConfig::ech with the same keys",
            ));
        }
        let ech_config_list = acceptor.config().ech_config_list().to_vec();
        let local =
            browntls_core::dtls::Acceptor::new_with_settings(local, settings).map_err(invalid)?;
        let (decided_tx, decided) = mpsc::channel(queues.accept_queue);
        let wake = Arc::new(Notify::new());
        let failure = Arc::new(Mutex::new(None));
        let next_acceptor = NextAcceptor::default();
        let driver = ClientFacingDriver::new(driver::Parts {
            socket: Arc::new(socket),
            split: acceptor,
            local,
            limits,
            queues,
            reassembly: TunnelReassemblyBudget::new(),
            decided: decided_tx,
            wake: wake.clone(),
            failure: failure.clone(),
            next_acceptor: next_acceptor.clone(),
        });
        let listener = Self {
            decided,
            wake,
            failure,
            ech_config_list,
            next_acceptor,
        };
        Ok((listener, driver))
    }

    /// Replaces the acceptor for the first datagrams of new addresses and
    /// for finding forwards by connection ID, as the blocking server's
    /// `set_ech_split` does: for changing connection ID routing keys while
    /// serving ([rotation]). Forwards made before keep their own acceptor's
    /// keys for learning their route; the routes learned stay. The driver
    /// takes the acceptor up the next time it wakes: at most one datagram
    /// already read may still go through the old one.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `acceptor` has other ECH keys (another
    /// configuration list) than the one the listener was made with;
    /// `BrokenPipe` once the driver has ended.
    ///
    /// [rotation]: browntls_core::dtls::ConnectionIdRoutingKey#rotation
    pub fn set_acceptor(&self, acceptor: DtlsClientFacingAcceptor) -> io::Result<()> {
        if acceptor.config().ech_config_list() != self.ech_config_list.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH split mode needs an acceptor with the same ECH keys",
            ));
        }
        if self.decided.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the ECH split driver is gone",
            ));
        }
        *self
            .next_acceptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(acceptor);
        self.wake.notify_one();
        Ok(())
    }

    /// Waits for the next client. Cancellation leaves it queued. Fails
    /// once the driver has ended (with its error, if it failed).
    pub async fn accept(&mut self) -> io::Result<Decided> {
        match self.decided.recv().await {
            Some(decided) => Ok(decided),
            None => {
                let failure = self
                    .failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                Err(match failure {
                    Some((kind, message)) => io::Error::new(kind, message),
                    None => {
                        io::Error::new(io::ErrorKind::BrokenPipe, "the ECH split driver is gone")
                    }
                })
            }
        }
    }
}

impl Drop for ClientFacingListener {
    fn drop(&mut self) {
        // Close before notifying: the driver may run on another thread.
        self.decided.close();
        self.wake.notify_one();
    }
}

impl fmt::Debug for ClientFacingListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFacingListener")
            .finish_non_exhaustive()
    }
}

/// What [`ClientFacingListener::accept`] made of a new client address.
#[non_exhaustive]
#[derive(Debug)]
pub enum Decided {
    /// An accepted ECH offer, to relay to a back-end server.
    Forward(Forward),
    /// A client of the client-facing server's own, as the public name.
    Local(Local),
}

/// A datagram in a client's queue, with its share of the byte budget and
/// of the client's.
struct Queued {
    data: Vec<u8>,
    /// The client address it came from: a forward's first, or one of its
    /// further paths.
    from: SocketAddr,
    /// The path it came on, for a further address of a forward.
    path: Option<Arc<PathState>>,
    _bytes: OwnedSemaphorePermit,
    _peer: OwnedSemaphorePermit,
}

/// Wakes the driver when a client's queue goes away, so that it forgets
/// the client.
struct Lease {
    wake: Arc<Notify>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

/// One client's datagrams from the driver, and its address on the public
/// socket.
struct Link {
    rx: mpsc::Receiver<Queued>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    _lease: Lease,
}

/// What a forward and the driver share.
struct ForwardShared {
    validated: AtomicBool,
    /// Whether the forward only relays: only then may it get paths.
    relaying: AtomicBool,
}

/// What the driver and a forward's relay share about one further address
/// of the forward's client (a path).
#[derive(Default)]
struct PathState {
    /// The back-end server sent on it.
    answered: AtomicBool,
    /// The relay dropped it, or the driver gave it up: the address is
    /// free again.
    ended: AtomicBool,
}

/// The routes of forwards' back-end servers that relays learned, with the
/// forwards' first addresses and the forwards themselves, for the driver
/// to take up.
type Routed = Arc<Mutex<Vec<(SocketAddr, ConnectionIdRoute, Arc<ForwardShared>)>>>;

/// A client whose first ClientHello carried an ECH offer that decrypted;
/// see [`Self::relay`].
///
/// Its `Debug` output tells whether there is a server name, not which.
pub struct Forward {
    engine: DtlsUnroutedClientFacing,
    reassembly: Arc<TunnelReassemblyBudget>,
    link: Link,
    shared: Arc<ForwardShared>,
    routed: Routed,
    limits: SplitLimits,
    created: Instant,
}

impl Forward {
    /// The inner ClientHello's server name: the back-end server to choose.
    pub fn server_name(&self) -> Option<&str> {
        self.engine.server_name()
    }

    /// [`EchStatus::Accepted`]: only an accepted offer is forwarded.
    pub fn ech_status(&self) -> EchStatus {
        EchStatus::Accepted
    }

    /// The client's address.
    pub fn peer_addr(&self) -> SocketAddr {
        self.link.peer
    }
}

impl fmt::Debug for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Forward")
            .field("peer", &self.link.peer)
            .field("server_name", &self.server_name().is_some())
            .finish_non_exhaustive()
    }
}

/// A client of the client-facing server's own, past its cookie exchange.
pub struct Local {
    conn: Box<ServerConnection>,
    pipe: DatagramPipe,
    origin: Instant,
}

impl Local {
    /// The client's address.
    pub fn peer_addr(&self) -> SocketAddr {
        self.pipe.link.peer
    }

    /// The connection, which has read the client's second ClientHello.
    pub fn connection(&self) -> &ServerConnection {
        &self.conn
    }

    /// The origin of the connection's clock: pass it to
    /// [`DtlsDriver::with_clock_origin`](crate::dtls::low_level::DtlsDriver::with_clock_origin).
    pub fn clock_origin(&self) -> Instant {
        self.origin
    }

    /// The connection and the client's datagram pipe.
    pub fn into_parts(self) -> (ServerConnection, DatagramPipe) {
        (*self.conn, self.pipe)
    }

    /// A driver of the connection over the client's pipe, on the clock
    /// the connection started on; its first operation sends the
    /// connection's answer.
    pub fn into_driver(self) -> ServerDriver<DatagramPipe> {
        ServerDriver::with_clock_origin(*self.conn, self.pipe, self.origin)
    }
}

impl fmt::Debug for Local {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Local")
            .field("peer", &self.pipe.link.peer)
            .finish_non_exhaustive()
    }
}

/// The datagrams of one local client: what the driver routed to it by its
/// address, and sends to that address on the public socket.
///
/// When its queue is full, the driver drops the client's datagrams. When
/// it is dropped, the driver forgets the client. Receiving fails with
/// `UnexpectedEof` once the driver is gone.
pub struct DatagramPipe {
    link: Link,
}

impl DatagramPipe {
    /// The client's address.
    pub fn peer_addr(&self) -> SocketAddr {
        self.link.peer
    }
}

impl DatagramTransport for DatagramPipe {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.link.rx.poll_recv(cx) {
            Poll::Ready(Some(queued)) => {
                let len = queued.data.len().min(buf.remaining());
                buf.put_slice(&queued.data[..len]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the ECH split driver is gone",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        self.link.socket.poll_send_to(cx, datagram, self.link.peer)
    }
}

impl fmt::Debug for DatagramPipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramPipe")
            .field("peer", &self.link.peer)
            .finish_non_exhaustive()
    }
}
