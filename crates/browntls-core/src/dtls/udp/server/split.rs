//! Encrypted Client Hello split mode (RFC 9849 §3.1, §7.1) in
//! [`UdpServer`]: the client-facing server over DTLS 1.3, with one relay
//! thread and one connected socket toward the back-end server per
//! forward. See [`UdpServer::set_ech_split`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Instant;

use super::{ServerEvent, UdpServer};
use crate::dtls::{Accepted, ConnectionIdRoute};
use crate::ech::EchStatus;
use crate::ech::split::SplitLimits;
use crate::ech::split::dtls::{
    BackendRoute, BackendTunnelClientConfig, DtlsAccepted, DtlsClientFacing,
    DtlsClientFacingAcceptor, DtlsUnroutedClientFacing, TunnelReassemblyBudget,
    TunnelReassemblyLease,
};
use crate::error::Error;
use crate::log::debug;
use crate::sync::Arc;

mod path;
mod relay;

use path::{Path, PathPolicy};

/// How often [`UdpServer::next_event`] looks for what the relay threads
/// report while forwards exist.
pub(super) const REPORT_POLL: Duration = Duration::from_millis(50);

/// The protected relay route for an inner server name (`None` when the
/// inner ClientHello has none), or `None` to drop the ClientHello.
pub type SplitRoute = Box<dyn FnMut(Option<&str>) -> Option<BackendRoute> + Send>;

/// The split mode of a [`UdpServer`].
pub(super) struct Split {
    acceptor: DtlsClientFacingAcceptor,
    route: SplitRoute,
    limits: SplitLimits,
    /// Shared by every protected forward and migration path of this split.
    budget: Arc<TunnelReassemblyBudget>,
    forwards: HashMap<SocketAddr, Forward>,
    /// The further client addresses of forwards (their paths), to the
    /// forward's first address.
    paths: HashMap<SocketAddr, SocketAddr>,
    /// The routes of the back-end servers' connection IDs, to forwards.
    routes: HashMap<ConnectionIdRoute, SocketAddr>,
    /// The rate of new paths ([`SplitLimits::max_new_paths_per_second`]).
    path_rate: path::PathRate,
    reports: mpsc::Receiver<Report>,
    reports_tx: mpsc::Sender<Report>,
    /// The public socket, for the relay threads' sends to clients.
    public: Arc<UdpSocket>,
}

/// One client's forward, as the server's thread sees it.
struct Forward {
    shared: Arc<Shared>,
    backend: Arc<UdpSocket>,
    tunnel_config: Arc<BackendTunnelClientConfig>,
    route_address: SocketAddr,
    thread: Option<JoinHandle<()>>,
    created: Instant,
    /// Told to stop: it no longer counts against the limits and takes no
    /// more datagrams, but its thread may still run until it reports its
    /// end (at most `max_unvalidated` such forwards).
    stopping: bool,
    /// The paths of the client's further addresses.
    paths: Vec<Path>,
    /// When it last opened a path ([`SplitLimits::path_interval`]).
    last_path: Option<Instant>,
    /// Its back-end server's route, once reported.
    route: Option<ConnectionIdRoute>,
}

/// What the server's thread and a relay thread share.
struct Shared {
    state: Mutex<State>,
    stop: AtomicBool,
    validated: AtomicBool,
}

struct State {
    engine: Box<DtlsClientFacing>,
    lease: TunnelReassemblyLease,
    /// When the last datagram of either side arrived.
    last: Instant,
    /// Why the server's thread stopped the forward.
    reason: Option<Error>,
}

/// What a relay thread reports to the server's thread.
enum Report {
    Validated(SocketAddr),
    Ended(SocketAddr, Option<Error>),
    /// The route of the back-end server's connection ID.
    Route(SocketAddr, ConnectionIdRoute),
    /// A path of a forward (its first address) ended (the client address,
    /// and which path it was).
    PathEnded(SocketAddr, SocketAddr, Arc<path::Times>),
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A relay thread that panicked leaves a consistent forward, or a
        // failed one: nothing in it is half-written across an await.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Sends what `engine` queued for either side.
fn drain(
    state: &mut State,
    backend: &UdpSocket,
    public: &UdpSocket,
    peer: SocketAddr,
    now: Duration,
) -> Result<(), Error> {
    let engine = &mut state.engine;
    let mut tunnel_error = None;
    loop {
        match engine.take_for_backend_tunnel(now) {
            Ok(Some(datagram)) => {
                if let Err(err) = backend.send(&datagram) {
                    debug!("ECH split: could not send to a protected back-end relay: {err}");
                }
            }
            Ok(None) => break,
            Err(err) => {
                tunnel_error = Some(err);
                break;
            }
        }
    }
    while let Some(datagram) = engine.take_for_client() {
        if let Err(err) = public.send_to(&datagram, peer) {
            debug!("ECH split: could not send to a client: {err}");
        }
    }
    let actual = engine.backend_reassembly_bytes();
    if !state.lease.settle(actual) {
        return Err(budget_error());
    }
    tunnel_error.map_or(Ok(()), Err)
}

pub(super) fn budget_error() -> Error {
    Error::General(String::from(
        "ECH split: protected back-end reassembly budget exhausted",
    ))
}

/// Whether `datagram` starts with an unprotected ClientHello record (RFC
/// 9147 §4: content type, version, epoch 0, sequence number, length, then
/// the handshake type).
fn is_client_hello(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22)
        && datagram.get(3..5) == Some(&[0, 0])
        && datagram.get(13) == Some(&1)
}

fn invalid_input(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

impl UdpServer {
    /// Turns this server into the client-facing server of Encrypted Client
    /// Hello split mode over DTLS 1.3 (RFC 9849 §3.1, §7.1), with the
    /// default [`SplitLimits`]; see
    /// [`ech::split::dtls`](crate::ech::split::dtls).
    ///
    /// The first datagram from an address the server knows nothing of goes
    /// to `acceptor` first. A first ClientHello whose ECH offer decrypts
    /// becomes a forward: `route` maps its inner server name to a protected
    /// relay address and tunnel credentials (`None` drops the ClientHello).
    /// The forward gets an ephemeral connected socket to that relay and a
    /// thread that carries every back-end datagram through the authenticated
    /// tunnel for the lifetime of the forward. The back-end server must
    /// run its cookie exchange (a DTLS server with
    /// [`ServerConfig::ech_backend`] and `hello_retry_cookies`), or every
    /// forward ends.
    /// [`ServerEvent::Forwarded`], [`ServerEvent::ForwardValidated`] and
    /// [`ServerEvent::ForwardEnded`] report each forward; they reach
    /// [`Self::next_event`] within 50 milliseconds, which it waits at most
    /// while forwards exist.
    ///
    /// Everything else (no ECH, GREASE, an offer that does not decrypt) is
    /// this server's own, as the public name, through its acceptor:
    /// cookie exchange, limits, timers and events as without split mode.
    /// Its configuration's [`ServerConfig::ech`] must hold the keys of
    /// `acceptor` (the same configuration list), so that it sends them as
    /// retry configurations; a ClientHello this server would complete
    /// with ECH accepted is dropped instead. A ClientHello with an offer
    /// that decrypts, from the address of a connected client of its own,
    /// is ignored.
    ///
    /// Forwards are found by the client's address. Connection IDs pass through
    /// untouched, and without connection ID routing a client that migrates (RFC
    /// 9146, RFC 9853) to another address loses its forward: a datagram from
    /// there is this server's own, and dropped. With
    /// [`DtlsClientFacingAcceptor::with_connection_id_routing`] (and the
    /// back-end servers issuing their IDs under the same key), a DTLS 1.3
    /// datagram from an unknown address, with no connection of this server's
    /// own for its connection ID, whose ID names the route of a forward that
    /// has validated its client and relays goes to that forward on a new path:
    /// a socket of its own toward the protected relay and a path-specific
    /// authenticated tunnel that carries datagrams to and from the new
    /// address, so that the back-end server
    /// validates the move itself (see
    /// [`ech::split::dtls`](crate::ech::split::dtls#migration)). A forward
    /// keeps at most [`SplitLimits::max_paths`] addresses, its first one
    /// included, and a new one replaces an unanswered path first (see
    /// [`SplitLimits::max_paths`]); a path the back-end server has not
    /// answered within [`SplitLimits::unvalidated_timeout`], or that is idle
    /// for [`SplitLimits::idle_timeout`], ends, and there are at most
    /// [`SplitLimits::max_forwards`] paths in all. A forward opens at most
    /// one path per [`SplitLimits::path_interval`], and all forwards
    /// together at most [`SplitLimits::max_new_paths_per_second`]; a
    /// datagram over either is dropped. An address that is a
    /// forward's or a connected client's is never taken as a path, and a
    /// ClientHello from the address of an unanswered path ends that path and
    /// goes to `acceptor`, so that a copied connection ID does not keep an
    /// address from a handshake. A client of this server's
    /// own that migrates to an address a forward holds keeps its association: a
    /// record with one of this server's connection IDs is its own. Each forward
    /// is bounded in number and time by [`SplitLimits`]
    /// ([`Self::set_split_limits`]), and the client is sent at most three times
    /// what it sent until its address is validated. Once a forward ends, its
    /// ephemeral port may serve a later forward to the same back-end server,
    /// and a late datagram of the old back-end handshake then reaches the new
    /// client, which cannot authenticate it. Calling this again replaces
    /// `acceptor` and `route` for new forwards, and `acceptor` for finding
    /// forwards by connection ID: for changing routing keys while serving
    /// ([rotation]). The routes learned stay.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when the configuration's
    /// [`ServerConfig::ech`] is not set or holds other keys than
    /// `acceptor`; an error cloning the socket.
    ///
    /// [`ServerConfig::ech`]: crate::ServerConfig::ech
    /// [`ServerConfig::ech_backend`]: crate::ServerConfig::ech_backend
    /// [rotation]: crate::dtls::ConnectionIdRoutingKey#rotation
    pub fn set_ech_split(
        &mut self,
        acceptor: DtlsClientFacingAcceptor,
        route: SplitRoute,
    ) -> io::Result<()> {
        let same_keys = self
            .acceptor
            .config()
            .ech
            .as_ref()
            .is_some_and(|ech| ech.ech_config_list() == acceptor.config().ech_config_list());
        if !same_keys {
            return Err(invalid_input(
                "ECH split mode needs ServerConfig::ech with the same keys",
            ));
        }
        if let Some(split) = &mut self.split {
            split.acceptor = acceptor;
            split.route = route;
            return Ok(());
        }
        let (reports_tx, reports) = mpsc::channel();
        self.split = Some(Box::new(Split {
            acceptor,
            route,
            limits: SplitLimits::default(),
            budget: TunnelReassemblyBudget::new(),
            forwards: HashMap::new(),
            paths: HashMap::new(),
            routes: HashMap::new(),
            path_rate: path::PathRate::default(),
            reports,
            reports_tx,
            public: Arc::new(self.socket.try_clone()?),
        }));
        Ok(())
    }

    /// Sets the bounds of ECH split mode's forwards, for decisions and
    /// forwards from now on.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when [`SplitLimits::validate`]
    /// refuses `limits`, or split mode is off ([`Self::set_ech_split`]).
    pub fn set_split_limits(&mut self, limits: SplitLimits) -> io::Result<()> {
        let limits = limits.validate().map_err(invalid_input)?;
        let split = self
            .split
            .as_mut()
            .ok_or_else(|| invalid_input("ECH split mode is off"))?;
        split.limits = limits;
        Ok(())
    }

    /// How many ECH split forwards exist, including those that are ending
    /// and have not reported [`ServerEvent::ForwardEnded`] yet: the
    /// number of relay threads. Ending forwards do not count against
    /// [`SplitLimits::max_forwards`], but at most
    /// [`SplitLimits::max_unvalidated`] of them may wait for their thread
    /// to exit, which an ending forward's thread does at once (or within
    /// 100 milliseconds): beyond that, new ClientHellos are dropped. So
    /// there are at most `max_forwards + max_unvalidated` relay threads,
    /// and with connection ID routing at most `max_forwards` path threads
    /// besides (each with a back-end socket; one more for a moment while a
    /// new path replaces an old one).
    pub fn forwards(&self) -> usize {
        self.split.as_ref().map_or(0, |split| split.forwards.len())
    }

    /// How long [`Self::next_event`] may wait before it looks for reports.
    pub(super) fn split_poll(&self) -> Option<Duration> {
        let split = self.split.as_ref()?;
        (!split.forwards.is_empty()).then_some(REPORT_POLL)
    }

    /// Turns what the relay threads reported into events.
    pub(super) fn split_reports(&mut self) {
        let Some(split) = &mut self.split else {
            return;
        };
        while let Ok(report) = split.reports.try_recv() {
            match report {
                Report::Validated(peer) => {
                    if split.forwards.contains_key(&peer) {
                        self.events.push_back(ServerEvent::ForwardValidated(peer));
                    }
                }
                Report::Ended(peer, error) => {
                    if let Some(mut forward) = split.forwards.remove(&peer) {
                        if let Some(thread) = forward.thread.take() {
                            // It sent its report last: this returns at once.
                            let _ = thread.join();
                        }
                        for path in forward.paths.drain(..) {
                            split.paths.remove(&path.client());
                            path.end();
                        }
                        if let Some(route) = forward.route {
                            split.routes.remove(&route);
                        }
                        self.events
                            .push_back(ServerEvent::ForwardEnded(peer, error));
                    }
                }
                Report::Route(peer, route) => {
                    if let Some(forward) = split.forwards.get_mut(&peer)
                        && forward.route.is_none()
                        && !forward.stopping
                        && !split.routes.contains_key(&route)
                    {
                        // The first forward with a route keeps it: routes
                        // are 64 random bits.
                        split.routes.insert(route, peer);
                        forward.route = Some(route);
                    }
                }
                Report::PathEnded(peer, client, times) => {
                    if let Some(forward) = split.forwards.get_mut(&peer)
                        && let Some(at) = forward.paths.iter().position(|p| p.is(&times))
                    {
                        split.paths.remove(&client);
                        forward.paths.swap_remove(at).end();
                    }
                }
            }
        }
    }

    /// Takes a datagram from `source` if it has a forward.
    pub(super) fn split_input(&mut self, source: SocketAddr, len: usize) -> bool {
        let Some(split) = &mut self.split else {
            return false;
        };
        if let Some(&first) = split.paths.get(&source) {
            let Some(forward) = split.forwards.get_mut(&first) else {
                return true;
            };
            let Some(at) = forward.paths.iter().position(|p| p.client() == source) else {
                return true;
            };
            if !forward.paths[at].is_answered() && is_client_hello(&self.buf[..len]) {
                // Whoever copied a connection ID from this address does
                // not keep it from a handshake of its own.
                split.paths.remove(&source);
                forward.paths.swap_remove(at).end();
                return false;
            }
            if !forward.stopping {
                // Copies on a path the back-end server never answered do
                // not keep the forward alive.
                if forward.paths[at].is_answered() {
                    forward.shared.lock().last = Instant::now();
                }
                forward.paths[at].send_to_backend(&self.buf[..len]);
            }
            return true;
        }
        let Some(forward) = split.forwards.get_mut(&source) else {
            return false;
        };
        if forward.stopping {
            return true;
        }
        let mut state = forward.shared.lock();
        state.last = Instant::now();
        // A first ClientHello from this address again is the forward's: it
        // answers a retransmission and ignores anything else.
        let result = state.engine.read_client(&self.buf[..len]);
        let drained = drain(
            &mut state,
            &forward.backend,
            &split.public,
            source,
            forward.created.elapsed(),
        );
        drop(state);
        if let Err(err) = result.and(drained) {
            debug!("ECH split: a client's datagram ended its forward: {err}");
            stop(forward, Some(err));
        }
        true
    }

    /// Takes a datagram from `source`, an address with no forward, whose
    /// connection ID names the route of a forward's back-end server
    /// ([`DtlsClientFacingAcceptor::with_connection_id_routing`]): a client
    /// that moved to another address (RFC 9853). It goes to the back-end
    /// server from a new socket of the forward, so that the back-end
    /// server sees a new address too, which its own return routability
    /// checks validate; what it sends there goes to `source`. Returns
    /// whether it was taken (or dropped as the forward's).
    pub(super) fn split_migrate(&mut self, source: SocketAddr, len: usize) -> bool {
        let Some(split) = &mut self.split else {
            return false;
        };
        let Some(route) = split.acceptor.connection_id_route(&self.buf[..len]) else {
            return false;
        };
        let Some(&first) = split.routes.get(&route) else {
            return false;
        };
        if self.peers.contains_key(&source) || self.physical.contains_key(&source) {
            return true;
        }
        let Some(forward) = split.forwards.get_mut(&first) else {
            return false;
        };
        if forward.stopping
            || split.limits.max_paths <= 1
            || !forward.shared.validated.load(Ordering::Acquire)
            || !forward.shared.lock().engine.is_inner_relaying()
        {
            return true;
        }
        let full = forward.paths.len() + 1 >= split.limits.max_paths;
        if !full && split.paths.len() >= split.limits.max_forwards {
            // As many paths as forwards in all, so as many threads.
            return true;
        }
        let now = Instant::now();
        if forward
            .last_path
            .is_some_and(|last| now < last + split.limits.path_interval)
            || !split
                .path_rate
                .admit(now, split.limits.max_new_paths_per_second)
        {
            return true;
        }
        let path = match Path::open(
            (first, source),
            BackendRoute::new(forward.route_address, forward.tunnel_config.clone()),
            &self.buf[..len],
            PathPolicy {
                budget: split.budget.clone(),
                limits: split.limits,
            },
            forward.shared.clone(),
            split.public.clone(),
            split.reports_tx.clone(),
        ) {
            Ok(path) => path,
            Err(err) => {
                debug!("ECH split: could not open a path: {err}");
                return true;
            }
        };
        // A path that cannot open evicts nobody.
        if full && let Some(at) = path::stalest(&forward.paths) {
            let old = forward.paths.swap_remove(at);
            split.paths.remove(&old.client());
            old.end();
        }
        forward.paths.push(path);
        forward.last_path = Some(now);
        split.paths.insert(source, first);
        true
    }

    /// Classifies the first datagram from `source`, an address the server
    /// knows nothing of. Returns whether it was taken (a forward, or an
    /// error or a refusal that drops it); otherwise it is the server's own.
    pub(super) fn split_accept(&mut self, source: SocketAddr, len: usize) -> bool {
        let Some(split) = &mut self.split else {
            return false;
        };
        let forward = match split.acceptor.accept(&self.buf[..len]) {
            Ok(DtlsAccepted::Forward(forward)) => forward,
            Ok(_) => return false,
            Err(err) => {
                debug!("ECH split: first datagram refused: {err}");
                return true;
            }
        };
        if let Some(name) = split.admit(source, forward) {
            self.events.push_back(ServerEvent::Forwarded(source, name));
        }
        true
    }

    /// Whether a ClientHello from a connected client's address, in the
    /// receive buffer, must not restart its association: in split mode,
    /// one with an offer that decrypts (or a broken one) is ignored.
    pub(super) fn split_refuses_restart(&self, len: usize) -> bool {
        self.split.as_ref().is_some_and(|split| {
            !matches!(
                split.acceptor.accept(&self.buf[..len]),
                Ok(DtlsAccepted::Local)
            )
        })
    }

    /// Whether what the server's acceptor made of a datagram must be
    /// dropped: in split mode the server completes no handshake with ECH
    /// accepted, which only a back-end server may.
    pub(super) fn split_refuses_local(&self, accepted: &Accepted) -> bool {
        self.split.is_some()
            && match accepted {
                Accepted::EchRetry(_) => true,
                Accepted::Connection(conn) => conn.ech_status() == EchStatus::Accepted,
                _ => false,
            }
    }
}

impl Split {
    /// Admits `unrouted` for `peer` under the limits: opens its protected
    /// tunnel and starts its thread. Returns its inner server name, or
    /// `None` when it was dropped.
    fn admit(
        &mut self,
        peer: SocketAddr,
        unrouted: DtlsUnroutedClientFacing,
    ) -> Option<Option<String>> {
        let limits = self.limits;
        let (mut live, mut stopping) = (0, 0);
        let (mut count, mut same, mut oldest) = (0, 0, None::<(Instant, SocketAddr)>);
        for (addr, forward) in &self.forwards {
            if forward.stopping {
                stopping += 1;
                continue;
            }
            live += 1;
            if forward.shared.validated.load(Ordering::Acquire) {
                continue;
            }
            count += 1;
            if SplitLimits::same_source(addr.ip(), peer.ip()) {
                same += 1;
            }
            if oldest.is_none_or(|(created, _)| forward.created < created) {
                oldest = Some((forward.created, *addr));
            }
        }
        // Ending forwards keep their thread until it exits: bound them too,
        // so that eviction churn cannot multiply the threads.
        if stopping >= limits.max_unvalidated {
            debug!("ECH split: too many forwards still ending");
            return None;
        }
        if same >= limits.max_unvalidated_per_source {
            debug!("ECH split: too many unvalidated forwards from one source");
            return None;
        }
        // A full table replaces its oldest unvalidated forward; with none,
        // the ClientHello is dropped.
        let evict = count >= limits.max_unvalidated || live >= limits.max_forwards;
        if live >= limits.max_forwards && oldest.is_none() {
            debug!("ECH split: too many forwards");
            return None;
        }
        let name = unrouted.server_name().map(String::from);
        let Some(route) = (self.route)(name.as_deref()) else {
            debug!("ECH split: no protected back-end route for this name");
            return None;
        };
        let lease = self.budget.lease();
        let engine = match unrouted.connect_backend(&route.tunnel) {
            Ok(engine) => engine,
            Err(err) => {
                debug!("ECH split: could not start the protected back-end tunnel: {err}");
                return None;
            }
        };
        let backend = match connect(route.address) {
            Ok(backend) => Arc::new(backend),
            Err(err) => {
                debug!("ECH split: could not open a back-end socket: {err}");
                return None;
            }
        };
        let now = Instant::now();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                engine,
                lease,
                last: now,
                reason: None,
            }),
            stop: AtomicBool::new(false),
            validated: AtomicBool::new(false),
        });
        if let Err(err) = drain(
            &mut shared.lock(),
            &backend,
            &self.public,
            peer,
            now.elapsed(),
        ) {
            debug!("ECH split: could not queue the protected back-end tunnel: {err}");
            return None;
        }
        let relay = relay::Relay {
            peer,
            shared: shared.clone(),
            backend: backend.clone(),
            public: self.public.clone(),
            limits,
            created: now,
            reports: self.reports_tx.clone(),
        };
        // Before anything else: a thread that cannot start evicts nobody.
        let thread = std::thread::Builder::new()
            .name(String::from("browntls-ech-relay"))
            .stack_size(relay::STACK)
            .spawn(move || relay.run());
        let thread = match thread {
            Ok(thread) => thread,
            Err(err) => {
                debug!("ECH split: could not start a relay thread: {err}");
                return None;
            }
        };
        if evict && let Some(forward) = oldest.and_then(|(_, addr)| self.forwards.get_mut(&addr)) {
            let reason = "ECH split: a newer unvalidated forward replaced this one";
            stop(forward, Some(Error::General(String::from(reason))));
        }
        self.forwards.insert(
            peer,
            Forward {
                shared,
                backend,
                tunnel_config: route.tunnel,
                route_address: route.address,
                thread: Some(thread),
                created: now,
                stopping: false,
                paths: Vec::new(),
                last_path: None,
                route: None,
            },
        );
        Some(name)
    }
}

/// Tells `forward`'s thread to end it, for `reason`, and wakes it.
fn stop(forward: &mut Forward, reason: Option<Error>) {
    forward.shared.lock().reason = reason;
    forward.shared.stop.store(true, Ordering::Release);
    forward.stopping = true;
    for path in &forward.paths {
        path.stop();
    }
    // The thread blocks on the back-end socket: connected to itself, the
    // socket takes an empty datagram of its own, which wakes the thread at
    // once. Nothing more goes to the back-end server. If this fails, the
    // thread still sees the flag within `relay::POLL`.
    if let Err(err) = wake(&forward.backend) {
        debug!("ECH split: could not wake a relay thread: {err}");
    }
}

/// Connects `socket` to itself and sends it an empty datagram.
pub(super) fn wake(socket: &UdpSocket) -> io::Result<()> {
    let mut own = socket.local_addr()?;
    if own.ip().is_unspecified() {
        own.set_ip(match own {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    socket.connect(own)?;
    socket.send(&[]).map(drop)
}

/// A socket on an ephemeral port connected to `target`.
pub(super) fn connect(target: SocketAddr) -> io::Result<UdpSocket> {
    let local = match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(target)?;
    Ok(socket)
}

impl Drop for Split {
    fn drop(&mut self) {
        for forward in self.forwards.values_mut() {
            for path in forward.paths.drain(..) {
                path.end();
            }
            forward.shared.stop.store(true, Ordering::Release);
            if let Err(err) = wake(&forward.backend) {
                debug!("ECH split: could not wake a relay thread: {err}");
            }
        }
        for forward in self.forwards.values_mut() {
            if let Some(thread) = forward.thread.take() {
                // Woken, or looking at its stop flag at least every
                // `relay::POLL`.
                let _ = thread.join();
            }
        }
    }
}
