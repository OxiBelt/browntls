//! Bounded DTLS session handles driven by one caller-run event server.
//!
//! No task is spawned. The caller must poll [`SessionDriver::run`] alongside
//! listener and session operations, with Tokio's I/O and time drivers enabled.
#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use browntls_core::ServerConfig;
use browntls_core::dtls::{Settings, Versions, rrc::Selection};
use browntls_core::ech::EchStatus;
use browntls_core::server::PostHandshakeAuthStatus;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use super::MAX_DATAGRAM;
use super::server::{ServerEvent, UdpServer};
use settings::Control;

mod connection;
mod exported;
mod settings;

pub use connection::SessionParameters;

const MAX_SESSIONS: usize = 1024;
const RECEIVE_BYTES: usize = 64 * 1024 * 1024;
const COMMAND_BYTES: usize = 4 * 1024 * 1024;

/// Datagram counts for every session-layer queue.
///
/// Construction rejects zero counts, more than 1024 session handles, an
/// accept queue larger than the handle limit, or receive/command budgets
/// above 64 MiB/4 MiB respectively. Every datagram is charged at 65,535
/// bytes, including empty datagrams. Receive accounting is
/// `max_sessions * receive_queue * 65_535`; command accounting includes
/// the active command: `(command_queue + 1) * 65_535`.
///
/// These are payload limits, excluding channel bookkeeping, the event
/// server's bounded protocol state, and datagrams returned to the caller.
/// Accepted, unaccepted and closed-but-retained handles all consume a
/// session slot until dropped, and so does a handshake in progress that
/// delivered 0-RTT data: its early datagrams count against the same
/// `receive_queue`, before and after the session is accepted. Such
/// handshakes hold at most half of `max_sessions` slots (at least one),
/// so that clients holding tickets cannot starve other admissions by
/// sending early data and never finishing their handshakes. The accept
/// queue holds handles, without another payload copy. Pending send callers
/// allocate no payload copy until they acquire a command slot.
#[derive(Clone, Copy, Debug)]
pub struct SessionLimits {
    /// Maximum number of retained handles, also bounding live peers.
    pub max_sessions: usize,
    /// Completed handshakes waiting for `accept`.
    pub accept_queue: usize,
    /// Whole received application datagrams per handle.
    pub receive_queue: usize,
    /// Send, close, client authentication, KeyUpdate, exported
    /// authenticator, parameter, exporter, MTU and CID requests waiting for
    /// the driver, plus one active request.
    pub command_queue: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: 128,
            accept_queue: 32,
            receive_queue: 8,
            command_queue: 32,
        }
    }
}

impl SessionLimits {
    fn validate(self) -> io::Result<Self> {
        let receive_bytes = self
            .max_sessions
            .checked_mul(self.receive_queue)
            .and_then(|count| count.checked_mul(MAX_DATAGRAM));
        let command_bytes = self
            .command_queue
            .checked_add(1)
            .and_then(|count| count.checked_mul(MAX_DATAGRAM));
        if self.max_sessions == 0
            || self.max_sessions > MAX_SESSIONS
            || self.accept_queue == 0
            || self.accept_queue > self.max_sessions
            || self.receive_queue == 0
            || self.command_queue == 0
            || !receive_bytes.is_some_and(|bytes| bytes <= RECEIVE_BYTES)
            || !command_bytes.is_some_and(|bytes| bytes <= COMMAND_BYTES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS session limits exceed the count or payload budget",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone)]
enum Terminal {
    Closed,
    Failed(Arc<io::Error>),
}

impl Terminal {
    fn error(&self) -> io::Error {
        match self {
            Self::Closed => disconnected(),
            Self::Failed(error) => io::Error::new(error.kind(), error.to_string()),
        }
    }
}

struct Identity;

struct Peer {
    identity: Arc<Identity>,
    received: mpsc::Sender<Vec<u8>>,
    terminal: watch::Sender<Option<Terminal>>,
    current_address: watch::Sender<SocketAddr>,
    client_auth: watch::Sender<Option<PostHandshakeAuthStatus>>,
}

enum Request {
    Send(Vec<u8>),
    Close,
    ClientAuth,
    KeyUpdate,
    /// An exported authenticator call (RFC 9261) on the connection.
    Authenticator(exported::Call),
    /// Parameters, exporters, the MTU or CIDs of the connection.
    Connection(connection::Call),
}

struct Command {
    peer: SocketAddr,
    identity: Arc<Identity>,
    request: Request,
    reply: oneshot::Sender<io::Result<()>>,
}

/// An accept queue for authenticated DTLS associations.
///
/// Dropping the listener stops admissions while existing handles continue
/// to work. A full accept queue rejects the newly connected association;
/// it does not evict an existing handle or block other peers.
///
/// With settings that carry `Settings::with_early_data_without_cookie`
/// ([`Self::new_with_settings`]), a resuming client may send 0-RTT data
/// that the event server accepts (see [`UdpServer`] for when). The
/// driver keeps it, under a session slot, until the handshake completes,
/// and the accepted session hands it over apart from 1-RTT data
/// ([`UdpSession::recv_early_data`]): a session never delivers early data
/// before the client's Finished, which a replay cannot produce. To act
/// on early data as it arrives, use [`UdpServer`] and its
/// [`ServerEvent::EarlyData`] instead. At most `receive_queue` early
/// datagrams are kept per handshake, and none when every slot is taken,
/// when handshakes with early data already hold half of the slots (see
/// [`SessionLimits`]), or when the listener is gone: the rest is dropped
/// like lost datagrams, although the client sees its early data accepted.
/// Early data can be replayed: act on it only for requests that are safe
/// to repeat.
///
/// The event server's bounds on handshakes and on unverified Encrypted
/// Client Hello retries, their timeouts and the connection ID routing key
/// can be changed at any time, before and while the driver runs
/// ([`Self::set_max_handshakes`], [`Self::set_handshake_timeout`],
/// [`Self::set_max_ech_retries`], [`Self::set_ech_retry_timeout`],
/// [`Self::set_connection_id_routing`]). So can the fetcher that answers
/// the live OCSP queries of the client certificate verifier
/// (`set_revocation_fetcher`, feature `ocsp`).
pub struct UdpListener {
    accepted: mpsc::Receiver<UdpSession>,
    terminal: watch::Receiver<Option<Terminal>>,
    wake: Arc<Notify>,
    control: Arc<Control>,
}

impl UdpListener {
    /// Wraps an unconnected socket and cookie-enabled server configuration.
    /// Returns the listener and its driver without starting any task.
    pub fn new(
        config: Arc<ServerConfig>,
        socket: UdpSocket,
        limits: SessionLimits,
    ) -> io::Result<(Self, SessionDriver)> {
        Self::new_with_versions(config, socket, Versions::default(), limits)
    }

    /// Wraps an unconnected socket with an explicit DTLS version policy.
    /// Returns the listener and its driver without starting any task.
    pub fn new_with_versions(
        config: Arc<ServerConfig>,
        socket: UdpSocket,
        versions: Versions,
        limits: SessionLimits,
    ) -> io::Result<(Self, SessionDriver)> {
        Self::new_with_settings(
            config,
            socket,
            Settings::default().with_versions(versions),
            Selection::Enhanced,
            limits,
        )
    }

    /// Constructs a listener with explicit endpoint settings and path mode.
    ///
    /// With a resolver (`Settings::with_config_resolver`) the driver serves
    /// each client with the configuration it returns for the client's
    /// ClientHello; see [`UdpServer::new_with_settings`].
    pub fn new_with_settings(
        config: Arc<ServerConfig>,
        socket: UdpSocket,
        settings: Settings,
        selection: Selection,
        limits: SessionLimits,
    ) -> io::Result<(Self, SessionDriver)> {
        let limits = limits.validate()?;
        let control = Arc::new(Control::new(config.clone(), settings.clone()));
        let mut server = UdpServer::new_with_settings(config, socket, settings)?;
        server.set_path_selection(selection);
        server.set_max_peers(limits.max_sessions);
        let (accepted_tx, accepted) = mpsc::channel(limits.accept_queue);
        let (commands_tx, commands) = mpsc::channel(limits.command_queue);
        let (terminal_tx, terminal) = watch::channel(None);
        let wake = Arc::new(Notify::new());
        let listener = Self {
            accepted,
            terminal,
            wake: wake.clone(),
            control: control.clone(),
        };
        let driver = SessionDriver {
            server,
            accepted: accepted_tx,
            terminal: terminal_tx,
            commands,
            commands_tx,
            wake,
            control,
            slots: Arc::new(Semaphore::new(limits.max_sessions)),
            peers: BTreeMap::new(),
            early: BTreeMap::new(),
            limits,
            event_first: true,
        };
        Ok((listener, driver))
    }

    /// Waits for a session. Cancellation leaves the next handle queued.
    /// The driver must run concurrently; driver failure is returned here.
    pub async fn accept(&mut self) -> io::Result<UdpSession> {
        self.accepted.recv().await.ok_or_else(|| {
            self.terminal
                .borrow()
                .as_ref()
                .map_or_else(driver_gone, Terminal::error)
        })
    }
}

impl Drop for UdpListener {
    fn drop(&mut self) {
        // Close before notifying: the driver may run on another thread.
        self.accepted.close();
        self.wake.notify_one();
    }
}

/// One association, identified by its address and a unique handle identity.
///
/// No socket or protocol state is shared with this handle. Address reuse
/// never lets an old handle send to or close a replacement association.
/// Dropping the handle discards its queued input and requests immediate
/// removal without `close_notify`; use [`Self::close`] for graceful close.
pub struct UdpSession {
    peer: SocketAddr,
    identity: Arc<Identity>,
    received: Option<mpsc::Receiver<Vec<u8>>>,
    terminal: watch::Receiver<Option<Terminal>>,
    current_address: watch::Receiver<SocketAddr>,
    client_auth: watch::Receiver<Option<PostHandshakeAuthStatus>>,
    ech_status: EchStatus,
    resumption_data: Option<Vec<u8>>,
    // Early datagrams at the front of `received`, not yet taken.
    early_left: usize,
    early_accepted: bool,
    commands: mpsc::Sender<Command>,
    wake: Arc<Notify>,
    slot: Option<OwnedSemaphorePermit>,
}

impl UdpSession {
    /// The latest validated physical address of the peer.
    pub fn peer_addr(&self) -> SocketAddr {
        *self.current_address.borrow()
    }

    /// The stable address that identified this association at admission.
    pub fn original_peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// What the server made of the client's Encrypted Client Hello (RFC
    /// 9849) in the handshake that admitted this session: `Accepted` when
    /// the server used the encrypted, inner ClientHello.
    pub fn ech_status(&self) -> EchStatus {
        self.ech_status
    }

    /// The application data of the TLS session that the handshake admitting
    /// this session resumed: what
    /// [`Settings::with_resumption_data`](browntls_core::dtls::Settings::with_resumption_data)
    /// chose for it earlier. `None` after a full handshake.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.resumption_data.as_deref()
    }

    /// Whether the handshake that admitted this session accepted the
    /// client's 0-RTT data (see [`UdpListener`]).
    pub fn is_early_data_accepted(&self) -> bool {
        self.early_accepted
    }

    /// Takes the next datagram of 0-RTT ("early") data the client sent
    /// before the handshake completed, in order (with a gap where one was
    /// dropped because no slot was free then, see [`UdpListener`]), apart
    /// from the 1-RTT data of [`Self::recv`]; `None` once every one was
    /// taken. They were all received before the session was accepted, so
    /// this never waits. The first [`Self::recv`] drops those not taken
    /// yet.
    ///
    /// Early data can be replayed by an attacker: although the handshake
    /// has completed, the same request may also have arrived over another
    /// association, for example when the client sent it again after an
    /// attacker kept its first attempt from completing. Act on it only for
    /// requests that are safe to repeat.
    pub fn recv_early_data(&mut self) -> Option<Vec<u8>> {
        if self.early_left == 0 {
            return None;
        }
        self.early_left -= 1;
        self.received.as_mut()?.try_recv().ok()
    }

    /// Waits for a validated address change. Changes are coalesced and
    /// cancellation does not consume a notification.
    pub async fn peer_addr_changed(&mut self) -> io::Result<SocketAddr> {
        self.current_address
            .changed()
            .await
            .map_err(|_| disconnected())?;
        Ok(*self.current_address.borrow_and_update())
    }

    /// Receives a whole datagram, including an empty one, or `None` after
    /// graceful close. Buffered data is drained before close or failure.
    /// A saturated queue drops only the newest arriving application
    /// datagram; terminal state has a separate channel and cannot be lost.
    /// Cancellation consumes no datagram. Returned data belongs to the
    /// caller and is outside the layer's retained-payload budget.
    pub async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let received = self.received.as_mut().ok_or_else(driver_gone)?;
        // Early data not taken by now is dropped, never returned here.
        while self.early_left > 0 {
            self.early_left -= 1;
            let _ = received.try_recv();
        }
        if let Some(data) = received.recv().await {
            return Ok(Some(data));
        }
        match self.terminal.borrow().as_ref() {
            Some(Terminal::Closed) => Ok(None),
            Some(terminal) => Err(terminal.error()),
            None => Err(driver_gone()),
        }
    }

    /// Sends one whole application datagram with command-queue backpressure.
    /// Payloads larger than 65,535 bytes are rejected before allocation;
    /// the protocol may impose a smaller MTU-dependent limit.
    ///
    /// Cancellation while waiting for queue capacity submits nothing. A
    /// queued request whose caller has already cancelled is skipped. Once
    /// execution starts, cancellation or error cannot establish whether a
    /// datagram reached the socket; retrying may duplicate application data.
    /// A handle/listener drop interrupts blocked output with `Interrupted`
    /// so the driver can prune handles. Sealed output survives interruption
    /// in the event server unless its association is removed.
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS application datagram exceeds the session byte cap",
            ));
        }
        self.submit(|| Request::Send(data.to_vec())).await
    }

    /// Sends `close_notify` and closes both directions locally. Input
    /// already queued remains readable. This does not wait for the peer's
    /// acknowledgement. Cancellation before execution submits no close;
    /// once started, the event server continues its bounded close drain
    /// while the driver runs.
    /// Lifecycle interruption can return `Interrupted` after close started.
    pub async fn close(&self) -> io::Result<()> {
        if matches!(*self.terminal.borrow(), Some(Terminal::Closed)) {
            return Ok(());
        }
        self.submit(|| Request::Close).await
    }

    /// Asks the client for a certificate after the handshake
    /// (post-handshake client authentication, RFC 9147 §5.8.4), through
    /// the command queue like [`Self::send`]; it returns once the request
    /// is sent. [`Self::client_auth_completed`] reports the outcome; an
    /// answer that fails the server's checks ends the session with an
    /// error from every operation.
    ///
    /// A request the connection refuses (the client did not offer
    /// post-handshake authentication, or a request is still unanswered)
    /// returns `InvalidData` and leaves the session open. Cancellation
    /// before execution submits nothing; once started, the request stays
    /// with the event server, which sends it while the driver runs.
    pub async fn request_client_auth(&self) -> io::Result<()> {
        self.submit(|| Request::ClientAuth).await
    }

    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8) through the command queue
    /// like [`Self::send`]: rotates the server's sending key and asks the
    /// client to rotate its own. It returns once the KeyUpdate is sent; the
    /// event server retransmits it until the client acknowledges it.
    ///
    /// A DTLS 1.2 session returns `Unsupported`, and a refusal of the
    /// connection (it sent as many KeyUpdates as it allows) `InvalidData`;
    /// both leave the session open. An exhausted retained-output budget
    /// instead fails the association, which ends the session.
    /// Cancellation before execution submits
    /// nothing; once started, the KeyUpdate stays with the event server,
    /// which sends it while the driver runs.
    pub async fn refresh_traffic_keys(&self) -> io::Result<()> {
        self.submit(|| Request::KeyUpdate).await
    }

    /// The outcome of the latest completed post-handshake client
    /// authentication, `Authenticated` or `Declined`, or `None` before the
    /// first one completed.
    pub fn client_auth_status(&self) -> Option<PostHandshakeAuthStatus> {
        *self.client_auth.borrow()
    }

    /// Waits for a post-handshake client authentication to complete and
    /// returns its outcome. Outcomes are coalesced: one that completed
    /// since the last call, and was not yet returned, is returned at once.
    /// Cancellation does not consume a notification. Once the session has
    /// ended this returns its terminal error (`NotConnected` after a close).
    pub async fn client_auth_completed(&mut self) -> io::Result<PostHandshakeAuthStatus> {
        if self.client_auth.changed().await.is_err() {
            return Err(self
                .terminal
                .borrow()
                .as_ref()
                .map_or_else(driver_gone, Terminal::error));
        }
        (*self.client_auth.borrow_and_update()).ok_or_else(disconnected)
    }

    async fn submit(&self, request: impl FnOnce() -> Request) -> io::Result<()> {
        self.check_open()?;
        let mut terminal = self.terminal.clone();
        let permit = {
            let mut changed = pin!(terminal.changed());
            let mut reservation = pin!(self.commands.reserve());
            poll_fn(|cx| {
                if let Err(error) = self.check_open() {
                    return Poll::Ready(Err(error));
                }
                if let Poll::Ready(result) = reservation.as_mut().poll(cx) {
                    return Poll::Ready(result.map_err(|_| driver_gone()));
                }
                if changed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(self.check_open().err().unwrap_or_else(driver_gone)));
                }
                Poll::Pending
            })
            .await?
        };
        self.check_open()?;
        let (reply, response) = oneshot::channel();
        permit.send(Command {
            peer: self.peer,
            identity: self.identity.clone(),
            request: request(),
            reply,
        });
        response.await.map_err(|_| driver_gone())?
    }

    fn check_open(&self) -> io::Result<()> {
        if let Some(terminal) = self.terminal.borrow().as_ref() {
            return Err(terminal.error());
        }
        if self.terminal.has_changed().is_err() {
            return Err(driver_gone());
        }
        Ok(())
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        // Destroy the data queue before releasing its payload-budget slot.
        // Publish both changes before another thread observes the wake.
        drop(self.received.take());
        drop(self.slot.take());
        self.wake.notify_one();
    }
}

/// Sole owner of the UDP socket, protocol state and session admission.
///
/// Socket-output operations are serialized through the event server. A
/// blocked send/close temporarily pauses network input; a lifecycle wake
/// interrupts it to allow pruning and shutdown. Events and queued commands
/// alternate priority so ready traffic cannot starve commands or vice versa.
/// The event server retains its own cookie/handshake limits and timers,
/// which the [`UdpListener`] can set.
pub struct SessionDriver {
    server: UdpServer,
    accepted: mpsc::Sender<UdpSession>,
    terminal: watch::Sender<Option<Terminal>>,
    commands: mpsc::Receiver<Command>,
    commands_tx: mpsc::Sender<Command>,
    wake: Arc<Notify>,
    control: Arc<Control>,
    slots: Arc<Semaphore>,
    peers: BTreeMap<SocketAddr, Peer>,
    // 0-RTT data of handshakes in progress, each under a session slot.
    early: BTreeMap<SocketAddr, PendingEarly>,
    limits: SessionLimits,
    event_first: bool,
}

/// The early datagrams a handshake in progress delivered, and the session
/// slot that bounds them.
struct PendingEarly {
    slot: OwnedSemaphorePermit,
    data: Vec<Vec<u8>>,
}

enum Work {
    Changed,
    Command(Command),
    Event(io::Result<ServerEvent>),
}

impl SessionDriver {
    /// Runs until the listener and every retained session are gone, or a
    /// socket-level error occurs. Peer errors terminate only that session.
    /// Dropping this future also drops the driver: all handles become
    /// failed and pending requests wake with an error. It cannot be resumed.
    /// No background task is started or left running on cancellation.
    pub async fn run(mut self) -> io::Result<()> {
        let result = self.run_inner().await;
        let terminal = match &result {
            Ok(()) => Terminal::Closed,
            Err(error) => {
                Terminal::Failed(Arc::new(io::Error::new(error.kind(), error.to_string())))
            }
        };
        self.finish(terminal);
        result
    }

    async fn run_inner(&mut self) -> io::Result<()> {
        loop {
            self.control.apply(&mut self.server);
            self.prune();
            if self.accepted.is_closed() {
                // No session will hand this early data over.
                self.early.clear();
            }
            if self.accepted.is_closed()
                && self.slots.available_permits() == self.limits.max_sessions
            {
                return Ok(());
            }
            match self.next_work().await {
                Work::Changed => {}
                Work::Command(command) => self.command(command).await,
                Work::Event(event) => self.event(event?),
            }
        }
    }

    async fn next_work(&mut self) -> Work {
        let mut changed = pin!(self.wake.notified());
        let mut settings = pin!(self.control.changed());
        // Deliver already-observed events before commands can retire a
        // session. Alternate only when selecting new work from the socket.
        let event_first = self.event_first || self.server.has_queued_events();
        let mut event = pin!(self.server.next_event());
        self.event_first = !self.event_first;
        poll_fn(|cx| {
            if changed.as_mut().poll(cx).is_ready() || settings.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Work::Changed);
            }
            if event_first && let Poll::Ready(event) = event.as_mut().poll(cx) {
                return Poll::Ready(Work::Event(event));
            }
            if let Poll::Ready(Some(command)) = self.commands.poll_recv(cx) {
                return Poll::Ready(Work::Command(command));
            }
            if !event_first && let Poll::Ready(event) = event.as_mut().poll(cx) {
                return Poll::Ready(Work::Event(event));
            }
            Poll::Pending
        })
        .await
    }

    fn prune(&mut self) {
        self.peers.retain(|address, peer| {
            if peer.received.is_closed() {
                // Not an association that already replaced this handle's.
                if !self.server.connects_anew(*address) {
                    self.server.remove(*address);
                }
                false
            } else {
                true
            }
        });
    }

    fn event(&mut self, event: ServerEvent) {
        match event {
            ServerEvent::Connected(address) => self.admit(address),
            ServerEvent::PeerAddressChanged(address, current) => {
                if let Some(peer) = self.peers.get(&address) {
                    peer.current_address.send_replace(current);
                }
            }
            ServerEvent::Received(address, data) => {
                if let Some(peer) = self.peers.get(&address) {
                    if data.len() > MAX_DATAGRAM {
                        self.retire(
                            address,
                            Terminal::Failed(Arc::new(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DTLS event exceeds the session byte cap",
                            ))),
                        );
                        self.server.remove(address);
                    } else {
                        // Full means UDP-style loss of this newest record.
                        // Closed is pruned before the next driver operation.
                        let _ = peer.received.try_send(data);
                    }
                }
            }
            ServerEvent::ClientAuthCompleted(address, status) => {
                if let Some(peer) = self.peers.get(&address) {
                    peer.client_auth.send_replace(Some(status));
                }
            }
            ServerEvent::EarlyData(address, data) => self.keep_early(address, data),
            ServerEvent::Closed(address) => {
                self.early.remove(&address);
                self.retire(address, Terminal::Closed);
            }
            ServerEvent::Failed(address, error) => {
                self.early.remove(&address);
                self.retire(
                    address,
                    Terminal::Failed(Arc::new(io::Error::new(io::ErrorKind::InvalidData, error))),
                );
            }
        }
    }

    /// Keeps a datagram of early data until the handshake completes, under
    /// a session slot and at most `receive_queue` datagrams; otherwise it
    /// is dropped like a lost datagram. Handshakes in progress hold at most
    /// [`Self::early_slots`] slots.
    fn keep_early(&mut self, address: SocketAddr, data: Vec<u8>) {
        if self.accepted.is_closed() || data.len() > MAX_DATAGRAM {
            return;
        }
        if let Some(pending) = self.early.get_mut(&address) {
            if pending.data.len() < self.limits.receive_queue {
                pending.data.push(data);
            }
            return;
        }
        if self.early.len() >= self.early_slots() {
            return;
        }
        if let Ok(slot) = self.slots.clone().try_acquire_owned() {
            self.early.insert(
                address,
                PendingEarly {
                    slot,
                    data: vec![data],
                },
            );
        }
    }

    /// How many session slots handshakes in progress may hold for their
    /// early data: half of them, at least one. The rest stay for
    /// completed handshakes and retained handles.
    fn early_slots(&self) -> usize {
        (self.limits.max_sessions / 2).max(1)
    }

    fn admit(&mut self, address: SocketAddr) {
        let early = self.early.remove(&address);
        if self.accepted.is_closed() || self.accepted.capacity() == 0 {
            self.server.remove(address);
            return;
        }
        let (slot, early) = match early {
            Some(PendingEarly { slot, data }) => (slot, data),
            None => match self.slots.clone().try_acquire_owned() {
                Ok(slot) => (slot, Vec::new()),
                Err(_) => {
                    self.server.remove(address);
                    return;
                }
            },
        };
        let (received_tx, received) = mpsc::channel(self.limits.receive_queue);
        // At most `receive_queue` early datagrams were kept: they all fit,
        // ahead of any 1-RTT data.
        let mut early_left = 0;
        for data in early {
            if received_tx.try_send(data).is_ok() {
                early_left += 1;
            }
        }
        let (terminal_tx, terminal) = watch::channel(None);
        let identity = Arc::new(Identity);
        let (current_address_tx, current_address) = watch::channel(address);
        let (client_auth_tx, client_auth) = watch::channel(None);
        let conn = self.server.connection(address);
        let ech_status = conn.map_or(EchStatus::NotOffered, |conn| conn.ech_status());
        let early_accepted = conn.is_some_and(|conn| conn.is_early_data_accepted());
        let resumption_data = conn
            .and_then(|conn| conn.received_resumption_data())
            .map(<[u8]>::to_vec);
        let session = UdpSession {
            peer: address,
            identity: identity.clone(),
            received: Some(received),
            terminal,
            current_address,
            client_auth,
            ech_status,
            resumption_data,
            early_left,
            early_accepted,
            commands: self.commands_tx.clone(),
            wake: self.wake.clone(),
            slot: Some(slot),
        };
        // No address may silently replace an existing handle identity.
        self.retire(address, Terminal::Closed);
        self.peers.insert(
            address,
            Peer {
                identity,
                received: received_tx,
                terminal: terminal_tx,
                current_address: current_address_tx,
                client_auth: client_auth_tx,
            },
        );
        if self.accepted.try_send(session).is_err() {
            self.peers.remove(&address);
            self.server.remove(address);
        }
    }

    async fn command(&mut self, command: Command) {
        if command.reply.is_closed() {
            return;
        }
        let current = self.peers.get(&command.peer).is_some_and(|peer| {
            Arc::ptr_eq(&peer.identity, &command.identity) && !peer.received.is_closed()
        });
        if !current {
            let _ = command.reply.send(Err(disconnected()));
            return;
        }
        let result = match command.request {
            Request::Send(data) => {
                interruptible(self.server.send_to(&data, command.peer), self.wake.as_ref()).await
            }
            Request::ClientAuth => {
                interruptible(
                    self.server.request_client_auth(command.peer),
                    self.wake.as_ref(),
                )
                .await
            }
            Request::KeyUpdate => {
                interruptible(
                    self.server.refresh_traffic_keys(command.peer),
                    self.wake.as_ref(),
                )
                .await
            }
            // No I/O: the call's result has its own channel.
            Request::Authenticator(call) => match self.server.connection_mut(command.peer) {
                Some(conn) => {
                    call.run(conn);
                    Ok(())
                }
                None => Err(disconnected()),
            },
            Request::Connection(call) => match self.server.connection_mut(command.peer) {
                Some(conn) => {
                    call.run(conn);
                    Ok(())
                }
                None => Err(disconnected()),
            },
            Request::Close => {
                let result = interruptible(self.server.close(command.peer), &self.wake).await;
                // A cancelled close remains owned by the event server and
                // is drained by its subsequent operations/timer.
                let terminal = match &result {
                    Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                        Terminal::Failed(Arc::new(io::Error::new(error.kind(), error.to_string())))
                    }
                    _ => Terminal::Closed,
                };
                self.retire(command.peer, terminal);
                result
            }
        };
        let _ = command.reply.send(result);
    }

    fn retire(&mut self, address: SocketAddr, terminal: Terminal) {
        if let Some(peer) = self.peers.remove(&address) {
            peer.terminal.send_replace(Some(terminal));
            // Dropping the data sender exposes terminal after queued data.
        }
    }

    fn finish(&mut self, terminal: Terminal) {
        self.early.clear();
        self.terminal.send_replace(Some(terminal.clone()));
        for (_, peer) in std::mem::take(&mut self.peers) {
            peer.terminal.send_replace(Some(terminal.clone()));
        }
        self.commands.close();
    }
}

// Poll the operation first so a close interrupted by a stored notification
// has actually started; a pending send may already own sealed ciphertext.
async fn interruptible(
    operation: impl Future<Output = io::Result<()>>,
    wake: &Notify,
) -> io::Result<()> {
    let mut operation = pin!(operation);
    let mut changed = pin!(wake.notified());
    poll_fn(|cx| {
        if let Poll::Ready(result) = operation.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if changed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DTLS output interrupted for session lifecycle cleanup",
            )));
        }
        Poll::Pending
    })
    .await
}

impl Drop for SessionDriver {
    fn drop(&mut self) {
        if self.terminal.borrow().is_none() {
            self.finish(Terminal::Failed(Arc::new(driver_gone())));
        }
    }
}

fn disconnected() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "DTLS session is closed or stale",
    )
}

fn driver_gone() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "DTLS session driver stopped")
}

impl fmt::Debug for UdpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpListener").finish_non_exhaustive()
    }
}

impl fmt::Debug for UdpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpSession")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SessionDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::SessionDriver")
            .field("peers", &self.peers.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, any(feature = "native", feature = "rustcrypto")))]
mod tests;
