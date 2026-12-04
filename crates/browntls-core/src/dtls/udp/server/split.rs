//! Encrypted Client Hello split mode (RFC 9849 §3.1, §7.1) in
//! [`UdpServer`]: the client-facing server over DTLS 1.3, with one relay
//! thread and one connected socket toward the back-end server per
//! forward. See [`UdpServer::set_ech_split`].

use alloc::boxed::Box;
use alloc::string::String;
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
use crate::dtls::Accepted;
use crate::ech::EchStatus;
use crate::ech::split::{DtlsAccepted, DtlsClientFacing, DtlsClientFacingAcceptor, SplitLimits};
use crate::error::Error;
use crate::log::debug;
use crate::sync::Arc;

mod relay;

/// How often [`UdpServer::next_event`] looks for what the relay threads
/// report while forwards exist.
pub(super) const REPORT_POLL: Duration = Duration::from_millis(50);

/// The route of [`UdpServer::set_ech_split`]: the address of the back-end
/// server for an inner server name (`None` when the inner ClientHello has
/// none), or `None` to drop the ClientHello.
pub type SplitRoute = Box<dyn FnMut(Option<&str>) -> Option<SocketAddr> + Send>;

/// The split mode of a [`UdpServer`].
pub(super) struct Split {
    acceptor: DtlsClientFacingAcceptor,
    route: SplitRoute,
    limits: SplitLimits,
    forwards: HashMap<SocketAddr, Forward>,
    reports: mpsc::Receiver<Report>,
    reports_tx: mpsc::Sender<Report>,
    /// The public socket, for the relay threads' sends to clients.
    public: Arc<UdpSocket>,
}

/// One client's forward, as the server's thread sees it.
struct Forward {
    shared: Arc<Shared>,
    backend: Arc<UdpSocket>,
    thread: Option<JoinHandle<()>>,
    created: Instant,
    /// Told to stop: it no longer counts against the limits and takes no
    /// more datagrams, but its thread may still run until it reports its
    /// end (at most `max_unvalidated` such forwards).
    stopping: bool,
}

/// What the server's thread and a relay thread share.
struct Shared {
    state: Mutex<State>,
    stop: AtomicBool,
    validated: AtomicBool,
}

struct State {
    engine: Box<DtlsClientFacing>,
    /// When the last datagram of either side arrived.
    last: Instant,
    /// Why the server's thread stopped the forward.
    reason: Option<Error>,
}

/// What a relay thread reports to the server's thread.
enum Report {
    Validated(SocketAddr),
    Ended(SocketAddr, Option<Error>),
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
fn drain(engine: &mut DtlsClientFacing, backend: &UdpSocket, public: &UdpSocket, peer: SocketAddr) {
    while let Some(datagram) = engine.take_for_backend() {
        if let Err(err) = backend.send(&datagram) {
            debug!("ECH split: could not send to a back-end server: {err}");
        }
    }
    while let Some(datagram) = engine.take_for_client() {
        if let Err(err) = public.send_to(&datagram, peer) {
            debug!("ECH split: could not send to a client: {err}");
        }
    }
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
    /// becomes a forward: `route` maps its inner server name to the
    /// back-end server's address (`None` drops the ClientHello), and the
    /// forward gets a socket of its own, bound to an ephemeral port and
    /// connected to that address, and a thread that reads it. Every later
    /// datagram from the client's address goes to that forward, and only
    /// what the back-end server sends to that socket goes back to the
    /// client: the client's address and the socket are tied one to one,
    /// which the back-end server's cookie relies on to validate the
    /// client's address. The back-end server must therefore run its cookie
    /// exchange (a DTLS server with [`ServerConfig::ech_backend`] and
    /// `hello_retry_cookies`), or every forward ends.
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
    /// Forwards are found by the client's address only. Connection IDs
    /// pass through untouched, and a client that migrates (RFC 9146, RFC
    /// 9853) to another address loses its forward: a datagram from there
    /// is this server's own, and dropped. A client of this server's own
    /// that migrates to an address a forward holds keeps its association:
    /// a record with one of this server's connection IDs is its own. Each
    /// forward is bounded in number and time by [`SplitLimits`]
    /// ([`Self::set_split_limits`]), and the client is sent at most three
    /// times what it sent until its address is validated. Once a forward
    /// ends, its ephemeral port may serve a later forward to the same
    /// back-end server, and a late datagram of the old back-end handshake
    /// then reaches the new client, which cannot authenticate it. Calling
    /// this again replaces `acceptor` and `route` for new forwards.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when the configuration's
    /// [`ServerConfig::ech`] is not set or holds other keys than
    /// `acceptor`; an error cloning the socket.
    ///
    /// [`ServerConfig::ech`]: crate::ServerConfig::ech
    /// [`ServerConfig::ech_backend`]: crate::ServerConfig::ech_backend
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
            forwards: HashMap::new(),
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
    /// there are at most `max_forwards + max_unvalidated` relay threads.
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
                        self.events
                            .push_back(ServerEvent::ForwardEnded(peer, error));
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
        drain(&mut state.engine, &forward.backend, &split.public, source);
        drop(state);
        if let Err(err) = result {
            debug!("ECH split: a client's datagram ended its forward: {err}");
            stop(forward, Some(err));
        }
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
    /// Admits `engine` for `peer` under the limits: opens its back-end
    /// socket and starts its thread. Returns its inner server name, or
    /// `None` when it was dropped.
    fn admit(&mut self, peer: SocketAddr, engine: Box<DtlsClientFacing>) -> Option<Option<String>> {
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
        let name = engine.server_name().map(String::from);
        let Some(target) = (self.route)(name.as_deref()) else {
            debug!("ECH split: no back-end server for this name");
            return None;
        };
        let backend = match connect(target) {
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
                last: now,
                reason: None,
            }),
            stop: AtomicBool::new(false),
            validated: AtomicBool::new(false),
        });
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
        drain(&mut shared.lock().engine, &backend, &self.public, peer);
        self.forwards.insert(
            peer,
            Forward {
                shared,
                backend,
                thread: Some(thread),
                created: now,
                stopping: false,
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
    // The thread blocks on the back-end socket: connected to itself, the
    // socket takes an empty datagram of its own, which wakes the thread at
    // once. Nothing more goes to the back-end server. If this fails, the
    // thread still sees the flag within `relay::POLL`.
    if let Err(err) = wake(&forward.backend) {
        debug!("ECH split: could not wake a relay thread: {err}");
    }
}

/// Connects `socket` to itself and sends it an empty datagram.
fn wake(socket: &UdpSocket) -> io::Result<()> {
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
fn connect(target: SocketAddr) -> io::Result<UdpSocket> {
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
