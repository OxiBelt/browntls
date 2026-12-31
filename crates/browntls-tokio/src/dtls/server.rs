//! Event-driven DTLS associations on a caller-created Tokio UDP socket.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::dtls::{
    Accepted, Acceptor, CidDemux, ServerConnection, Settings, UdpPathValidation, Versions,
    rrc::Selection,
};
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::{Error, ServerConfig};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{Instant, Sleep};

use super::revocation::Lookup;
use super::{IO_BURST, MAX_DATAGRAM, io_error};
use crate::common::RevocationSource;
pub(crate) use admission::address_bytes;
use event::Input;
pub use event::ServerEvent;

const DEFAULT_MAX_HANDSHAKES: usize = 256;
const DEFAULT_MAX_PEERS: usize = 1024;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_ECH_RETRIES: usize = 16;
// A cancelled close or a failed peer must not retain a slot forever if
// the socket never becomes writable again.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Many DTLS 1.3 associations on a caller-created, unconnected UDP socket.
///
/// The caller supplies the runtime, socket, I/O driver and time driver.
/// No background task is started: poll an operation to advance the server.
/// Events and methods use the original address as a stable handle.
/// Negotiated CID/RRC may validate a new physical address. The new address
/// gets a spare CID that the client issued, from the first probe on, and
/// the old address the ID it saw, when the client issued one (RFC 9853 §9,
/// `browntls_core::dtls::UdpPathValidation`); a datagram sealed before the
/// switch goes to the old address.
/// Cookie validation through [`Acceptor`] precedes handshake allocation.
/// There are at most 256 handshakes and 1024 established peers by default;
/// a new validated handshake evicts the oldest pending handshake, and a
/// handshake completing at the established-peer limit is rejected.
///
/// Each peer has at most one sealed ordinary output and one scheduled
/// path probe. The server also retains replies to one input datagram
/// and one stateless cookie reply. An outstanding reply batch is sent
/// before receiving more input.
/// Core bounds its own protocol queues. Application input is buffered for
/// one UDP datagram;
/// its events are consumed before another receive. Events from timers are
/// bounded by the peer slots. Unauthenticated input cannot grow a queue
/// across receives. A live OCSP query, during the handshake or a
/// post-handshake client authentication, fails that peer unless the server
/// has a fetcher (`set_revocation_fetcher`, feature `ocsp`).
///
/// A first ClientHello whose Encrypted Client Hello offer the configuration
/// accepts is the exception to stateless admission
/// ([`Accepted::EchRetry`]): the connection that sent its
/// HelloRetryRequest holds the HPKE context of the second ClientHello, so
/// it is kept, and gets that address's datagrams, before the address is
/// verified. These unverified ECH retries have their own small bound
/// ([`Self::set_max_ech_retries`], 16 by default; a new one evicts the
/// oldest) and expire after 10 seconds ([`Self::set_ech_retry_timeout`]),
/// or the handshake timeout if that is shorter: they neither count against
/// nor evict pending handshakes. The second ClientHello verifies the
/// address and turns the retry into a pending handshake under the
/// handshake limit and timeout. Rejected and GREASE offers stay stateless.
///
/// 0-RTT is the other exception, and only with settings that carry
/// [`Settings::with_early_data_without_cookie`] ([`Self::new_with_settings`])
/// and a configuration that allows early data (a nonzero
/// `max_early_data_size`, and `ticketer` disabled so that tickets are
/// single-use): a resuming client's first ClientHello that offers early
/// data with a ticket issued to its address is answered without the
/// cookie exchange. Its connection is kept as a pending handshake, under
/// the handshake limit and lifetime ([`Self::handshakes`] counts it),
/// before the address is validated: each such connection uses up a ticket
/// from the session storage that only the client holding its resumption
/// secret can present, and that names this very address, so they are
/// bounded like the handshakes of verified addresses. Until a record under
/// the client's handshake keys validates the address, the connection sends
/// at most three times the bytes it received (RFC 9147 §5.1); its
/// retransmission timer keeps running meanwhile, and it sends again once
/// the address is validated. Such a pending connection never migrates: a
/// datagram for it from another address is dropped. The early data it
/// accepted is reported as [`ServerEvent::EarlyData`], as it arrives and
/// before [`ServerEvent::Connected`]; read the replay warning there.
/// Without the setting every 0-RTT offer gets a HelloRetryRequest, which
/// rejects its early data, and nothing changes.
///
/// [`Self::request_client_auth`] asks an established peer for a
/// certificate after the handshake (RFC 9147 §5.8.4);
/// [`ServerEvent::ClientAuthCompleted`] reports the outcome.
///
/// A ClientHello from the address of an established peer, such as a client
/// restarted on the same port, starts a new handshake (RFC 9147 §5.11, RFC
/// 6347 §4.2.8) through `Acceptor::accept_restart`: the cookie exchange
/// first, always, so that a ClientHello forged with that address costs one
/// small datagram and leaves the association alone. Once the cookie comes
/// back, the new handshake runs beside the association, which keeps
/// working: datagrams from the address go to the association first, and to
/// the new handshake when the association authenticates none of their
/// records. When the new client's Finished arrives, the old association is
/// abandoned without an alert and reported as [`ServerEvent::Failed`], then
/// the new one as [`ServerEvent::Connected`], under the same address; a
/// [`UdpSession`](super::UdpSession) of the old one ends with that error.
/// Check the new connection's identity again: without client
/// authentication, whoever completes a handshake from that address takes
/// it over.
///
/// There is at most one such handshake per established peer whose address
/// was verified, with the handshake timeout, beyond the handshake limit:
/// each established peer can add one. It ignores unprotected alerts, which
/// anyone who knows the address could forge to end it; a real client's
/// unprotected failure alert then leaves it in place until its timeout. A
/// ClientHello with another `random` than that handshake's
/// (`Acceptor::client_hello_random`) goes through the cookie exchange
/// again, and once its cookie comes back takes that handshake's place, so a
/// handshake that the client abandoned, or that someone else started, does
/// not hold the place. So can a second ClientHello of another handshake,
/// replayed from the address by someone who cannot receive there: the
/// pending handshake may then have to start over, while the association
/// stays. An accepted Encrypted Client Hello offer is the exception to the
/// cookie exchange, as for new peers: its connection is kept unverified,
/// counted by [`Self::ech_retries`] under [`Self::set_max_ech_retries`] and
/// the ECH retry timeout, evicted like other ECH retries, and never takes
/// the place of a handshake whose address its cookie verified. Up to four
/// are kept per established peer, one per `random`; at that bound, the
/// oldest goes. One forged offer thus does not displace the client's own,
/// but four created after its first ClientHello, or a flood of ECH retries,
/// can. A retransmitted first ClientHello makes such a connection send its
/// HelloRetryRequest again: reflection, without amplification. A later
/// fragment of a ClientHello, which has no `random`, goes to every
/// connection whose reassembly it continues
/// (`ServerConnection::continues_client_hello`), as an attacker's may hold
/// a matching start too, and is dropped otherwise, also when it arrives
/// before its own first fragment (the client's retransmission recovers). A
/// forged fragment that matches the real partial message can still spoil
/// that attempt if it arrives first, as for any fragmented handshake. The
/// one whose second ClientHello verifies the address drops the others. Its
/// HelloRetryRequest, like the rest of that handshake's output, goes out
/// apart from the association's, so a failed send ends only the new
/// handshake. If the old association ends first, the new handshake
/// continues as a pending one, under the limits. Restarts are taken only
/// from the address a peer was admitted from and is still on: a peer that
/// migrated to another address keeps its admission address reserved, and a
/// ClientHello from there is ignored, as is one from a peer whose handshake
/// is still under way.
pub struct UdpServer {
    socket: UdpSocket,
    acceptor: Acceptor,
    peers: BTreeMap<SocketAddr, Peer>,
    physical: BTreeMap<SocketAddr, SocketAddr>,
    cids: CidDemux<SocketAddr>,
    touched: BTreeSet<SocketAddr>,
    path_selection: Selection,
    revocation: RevocationSource,
    events: VecDeque<ServerEvent>,
    retry: Option<(SocketAddr, Vec<u8>)>,
    /// Datagrams to send: owner, destination, data. An owner whose send
    /// fails is removed; a datagram without one is sent best-effort.
    replies: VecDeque<(Option<SocketAddr>, SocketAddr, Vec<u8>)>,
    send_cursor: Option<SocketAddr>,
    max_handshakes: usize,
    max_ech_retries: usize,
    max_peers: usize,
    ech_retry_timeout: Duration,
    handshake_timeout: Duration,
    read_timeout: Option<Duration>,
    start: Instant,
    timer: Option<Pin<Box<Sleep>>>,
    buf: Vec<u8>,
    #[cfg(test)]
    pub(super) send_hook: super::SendHook,
}

struct Peer {
    conn: ServerConnection,
    started: Duration,
    expires: Duration,
    connected: bool,
    // An unverified ECH retry: its connection answered the first
    // ClientHello and waits for the second. Bounded apart from handshakes.
    ech_retry: bool,
    retiring: bool,
    // A post-handshake client authentication is under way whose outcome
    // has not been reported yet.
    client_auth: bool,
    // EarlyData was reported: the end of its handshake is reported too.
    early: bool,
    // Core leaves an expired delayed-ACK timer due until output can be
    // written. Service that timer once, then wait for send readiness rather
    // than repeatedly waking on the same expired deadline.
    serviced_timeout: Option<Duration>,
    // Never call write_datagram or send while this is nonempty. It is
    // already sealed and belongs to the association until sent or removed.
    out: Vec<u8>,
    // `out` came from write_datagram, not from send: protocol output,
    // which backs off when the socket refuses it as too big.
    out_protocol: bool,
    // Application data from `out` that the socket refused as too big: it
    // was dropped and the association kept. `send_to` returns the error of
    // its own datagram; one left from a cancelled call is discarded.
    refused: Option<io::Error>,
    active: SocketAddr,
    paths: Option<UdpPathValidation>,
    probe: Option<(SocketAddr, Vec<u8>)>,
    // The handshakes of clients restarted on this address, while this
    // association still works (RFC 9147 §5.11): one whose address was
    // verified, or a few unverified ECH retries.
    replacements: Vec<restart::Replacement>,
    lookup: Lookup,
}

impl Peer {
    /// Starts path validation once the connection negotiated it.
    fn start_paths(&mut self, selection: Selection) -> Result<(), Error> {
        if self.paths.is_none()
            && self.conn.return_routability_checks_negotiated()
            && !self.conn.peer_has_closed()
            && !self.conn.local_close_notify_queued()
        {
            let paths = UdpPathValidation::new(&self.conn, self.active, selection)?;
            self.paths = Some(paths);
        }
        Ok(())
    }

    fn next_due(&self) -> Option<Duration> {
        if self.retiring {
            return Some(self.expires);
        }
        let timer = self
            .conn
            .next_timeout()
            .filter(|due| Some(*due) != self.serviced_timeout)
            .into_iter()
            .chain(
                self.paths
                    .as_ref()
                    .and_then(UdpPathValidation::next_timeout),
            )
            .chain(self.replacements.iter().map(restart::Replacement::next_due))
            .min();
        if self.connected {
            timer
        } else {
            Some(timer.map_or(self.expires, |due| due.min(self.expires)))
        }
    }
}

impl UdpServer {
    /// Uses `socket` without changing its options. `config` must enable
    /// hello-retry cookies; the socket must be unconnected.
    pub fn new(config: Arc<ServerConfig>, socket: UdpSocket) -> io::Result<Self> {
        Self::new_with_versions(config, socket, Versions::default())
    }

    /// Creates a server with an explicit DTLS version policy.
    /// Peer admission remains stateless until its address cookie is verified.
    pub fn new_with_versions(
        config: Arc<ServerConfig>,
        socket: UdpSocket,
        versions: Versions,
    ) -> io::Result<Self> {
        Self::new_with_settings(config, socket, Settings::default().with_versions(versions))
    }

    /// Creates a server with explicit CID and return-routability settings.
    ///
    /// With a resolver (`Settings::with_config_resolver`) each client is
    /// served with the configuration it returns for the client's
    /// ClientHello, and `config` is the default one. The resolver runs
    /// within the server's operations and must not block. A client it
    /// refuses before its address is verified gets no answer and causes no
    /// event.
    pub fn new_with_settings(
        config: Arc<ServerConfig>,
        socket: UdpSocket,
        settings: Settings,
    ) -> io::Result<Self> {
        if socket.peer_addr().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a DTLS server requires an unconnected UDP socket",
            ));
        }
        let acceptor = Acceptor::new_with_settings(config, settings)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Ok(Self {
            socket,
            acceptor,
            peers: BTreeMap::new(),
            physical: BTreeMap::new(),
            cids: CidDemux::default(),
            touched: BTreeSet::new(),
            path_selection: Selection::Enhanced,
            revocation: RevocationSource::default(),
            events: VecDeque::new(),
            retry: None,
            replies: VecDeque::new(),
            send_cursor: None,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            max_ech_retries: DEFAULT_MAX_ECH_RETRIES,
            max_peers: DEFAULT_MAX_PEERS,
            ech_retry_timeout: admission::ECH_RETRY_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            read_timeout: None,
            start: Instant::now(),
            timer: None,
            buf: vec![0; MAX_DATAGRAM],
            #[cfg(test)]
            send_hook: super::SendHook::Off,
        })
    }

    /// Issues the connection IDs of clients accepted from now on under
    /// `key`, for changing routing keys while serving: see
    /// [`Acceptor::set_connection_id_routing`].
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the settings have no connection IDs of
    /// [`ConnectionIdRoutingKey::CID_LEN`] bytes.
    ///
    /// [`ConnectionIdRoutingKey::CID_LEN`]: browntls_core::dtls::ConnectionIdRoutingKey::CID_LEN
    pub fn set_connection_id_routing(
        &mut self,
        key: browntls_core::dtls::ConnectionIdRoutingKey,
    ) -> io::Result<()> {
        self.acceptor
            .set_connection_id_routing(key)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    /// Selects basic or enhanced validation for newly initialized paths.
    pub fn set_path_selection(&mut self, selection: Selection) {
        self.path_selection = selection;
    }

    /// Returns the current validated physical address for a stable handle.
    pub fn peer_addr(&self, peer: SocketAddr) -> Option<SocketAddr> {
        self.peers
            .get(&peer)
            .filter(|entry| entry.connected && !entry.retiring)
            .map(|entry| entry.active)
    }

    /// Bounds pending handshakes (at least one), evicting the oldest
    /// immediately if the limit is reduced below the current count.
    pub fn set_max_handshakes(&mut self, max: usize) {
        self.max_handshakes = max.max(1);
        while self.handshakes() > self.max_handshakes {
            if !self.drop_oldest_handshake(false) {
                break;
            }
        }
    }

    /// Bounds unverified Encrypted Client Hello retries (at least one):
    /// connections that answered a first ClientHello with an accepted ECH
    /// offer and wait for the second. A new one evicts the oldest, and a
    /// reduced limit evicts the oldest immediately. One for a client
    /// restarted on its address counts too, is refused when no other one
    /// can make room, and is not evicted. They do not count against
    /// [`Self::set_max_handshakes`].
    pub fn set_max_ech_retries(&mut self, max: usize) {
        self.max_ech_retries = max.max(1);
        while self.ech_retries() > self.max_ech_retries {
            if !self.drop_oldest_handshake(true) {
                break;
            }
        }
    }

    /// Bounds established associations (at least one). A reduced limit
    /// applies to subsequent admissions; existing peers remain connected.
    pub fn set_max_peers(&mut self, max: usize) {
        self.max_peers = max.max(1);
    }

    /// Sets how long an unverified Encrypted Client Hello retry waits for
    /// the second ClientHello (10 seconds by default, or the handshake
    /// timeout if that is shorter), from the next retry on. Once the
    /// second ClientHello arrives, the handshake timeout applies afresh.
    pub fn set_ech_retry_timeout(&mut self, timeout: Duration) {
        self.ech_retry_timeout = timeout;
    }

    /// Sets the lifetime of newly admitted handshakes (default 30 seconds).
    /// An unverified ECH retry lives at most
    /// [`Self::set_ech_retry_timeout`], or this lifetime if it is shorter.
    pub fn set_handshake_timeout(&mut self, timeout: Duration) {
        self.handshake_timeout = timeout;
    }

    /// Sets the timeout of each subsequent `next_event` call. Timers use
    /// Tokio's monotonic clock; traffic does not extend this deadline.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// Waits for an event while driving protocol output and timers.
    ///
    /// Cancellation preserves received events and pending ciphertext in
    /// the server. No receive is left running after this future is dropped.
    /// A zero timeout still checks the socket once for a waiting event.
    pub async fn next_event(&mut self) -> io::Result<ServerEvent> {
        let deadline = self
            .read_timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        poll_fn(|cx| self.poll_next_event(cx, deadline)).await
    }

    /// Asks an established peer for a certificate after the handshake
    /// (post-handshake client authentication, RFC 9147 §5.8.4) and sends
    /// the request; see `ServerConnection::request_client_auth` for what
    /// it needs.
    ///
    /// [`Self::next_event`] retransmits the request and reads the answer,
    /// then reports [`ServerEvent::ClientAuthCompleted`]; an answer that
    /// fails the checks ends the association with [`ServerEvent::Failed`].
    /// An unknown or not yet established peer returns `NotConnected`; a
    /// request the connection refuses (the client did not offer
    /// post-handshake authentication, or a request is still unanswered)
    /// returns `InvalidData` and leaves the association as it was. An
    /// exhausted retained-output budget fails the association. Once
    /// accepted, the request survives cancellation and is sent by the next
    /// operation.
    pub async fn request_client_auth(&mut self, peer: SocketAddr) -> io::Result<()> {
        let entry = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.connected && !entry.retiring)
            .ok_or_else(not_connected)?;
        if let Err(err) = entry.conn.request_client_auth() {
            if err == Error::DtlsHandshakeOutputLimitExceeded {
                self.fail(peer, err.clone());
                let _ = poll_fn(|cx| self.poll_flushed(cx, peer, true)).await;
            }
            return Err(io_error(err));
        }
        entry.client_auth = true;
        poll_fn(|cx| self.poll_flushed(cx, peer, false)).await
    }

    /// Queues `close_notify`, drains output, and removes the association.
    /// A cancelled close is completed by subsequent operations. If output
    /// remains blocked, the association is removed after one second.
    pub async fn close(&mut self, peer: SocketAddr) -> io::Result<()> {
        let now = self.now();
        if let Some(entry) = self.peers.get_mut(&peer)
            && !entry.retiring
        {
            entry.conn.send_close_notify();
            entry.retiring = true;
            entry.expires = now.saturating_add(DRAIN_TIMEOUT);
        }
        poll_fn(|cx| self.poll_flushed(cx, peer, true)).await
    }

    /// Removes a peer immediately, discarding its pending output.
    ///
    /// The handshake of a client restarted on its address, if one is under
    /// way, continues as a pending handshake.
    pub fn remove(&mut self, peer: SocketAddr) -> Option<ServerConnection> {
        let mut entry = self.peers.remove(&peer)?;
        self.physical.remove(&entry.active);
        self.cids.remove(peer);
        self.touched.remove(&peer);
        self.replies.retain(|(owner, _, _)| *owner != Some(peer));
        let replacements = std::mem::take(&mut entry.replacements);
        self.keep_replacements(peer, replacements);
        Some(entry.conn)
    }

    /// The established connection for an address, or the connection of a
    /// handshake in progress that reported [`ServerEvent::EarlyData`].
    pub fn connection(&self, peer: SocketAddr) -> Option<&ServerConnection> {
        self.peers
            .get(&peer)
            .filter(|entry| (entry.connected || entry.early) && !entry.retiring)
            .map(|entry| &entry.conn)
    }

    /// Mutates an established connection, for example to request new keys.
    /// Subsequent operations drive any protocol output it queues.
    pub fn connection_mut(&mut self, peer: SocketAddr) -> Option<&mut ServerConnection> {
        let entry = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.connected && !entry.retiring)?;
        self.touched.insert(peer);
        Some(&mut entry.conn)
    }

    /// Addresses of the established, usable associations.
    pub fn peers(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.peers
            .iter()
            .filter(|(_, entry)| entry.connected && !entry.retiring)
            .map(|(peer, _)| *peer)
    }

    /// Pending handshake slots, including ones draining a fatal alert, but
    /// not unverified ECH retries ([`Self::ech_retries`]) or the handshakes
    /// of clients restarted on the address of an established peer.
    pub fn handshakes(&self) -> usize {
        self.peers
            .values()
            .filter(|entry| !entry.connected && !entry.ech_retry)
            .count()
    }

    /// Unverified Encrypted Client Hello retry slots, including ones
    /// draining a fatal alert and those of restarted clients; see
    /// [`Self::set_max_ech_retries`].
    pub fn ech_retries(&self) -> usize {
        self.peers
            .values()
            .map(|entry| {
                usize::from(!entry.connected && entry.ech_retry)
                    + entry.replacements.iter().filter(|r| r.unverified()).count()
            })
            .sum()
    }

    /// The socket supplied by the caller.
    ///
    /// Receiving from it or polling it concurrently with the server can
    /// consume protocol datagrams or replace the server's registered waker.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    pub(super) fn has_queued_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Whether a queued event announces a new association for `peer`: a
    /// client restarted on its address replaced the one a handle knew.
    pub(super) fn connects_anew(&self, peer: SocketAddr) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, ServerEvent::Connected(addr) if *addr == peer))
    }

    #[cfg(test)]
    pub(super) fn queue_event_for_test(&mut self, event: ServerEvent) {
        self.events.push_back(event);
    }

    fn now(&self) -> Duration {
        Instant::now().saturating_duration_since(self.start)
    }

    fn poll_next_event(
        &mut self,
        cx: &mut Context<'_>,
        deadline: Option<Instant>,
    ) -> Poll<io::Result<ServerEvent>> {
        let mut budget = IO_BURST;
        let mut looked = false;
        loop {
            // Check timers before consuming even an already-ready event or
            // socket. Continuous successful receives cannot starve expiry.
            for peer in std::mem::take(&mut self.touched) {
                self.refresh_peer(peer);
            }
            self.run_timers();
            self.poll_revocations(cx);
            // Reserve receive work even when many associations have
            // continuously ready output.
            let mut output_budget = budget.saturating_sub(1).min(IO_BURST / 2);
            let available = output_budget;
            self.poll_output(cx, &mut output_budget, None)?;
            budget -= available - output_budget;
            if let Some(event) = self.events.pop_front() {
                return Poll::Ready(Ok(event));
            }
            let expired = deadline.is_some_and(|due| due <= Instant::now());
            if expired && looked {
                return Poll::Ready(Err(timed_out()));
            }
            if budget == 0 {
                cx.waker().wake_by_ref();
                self.poll_timer(cx, deadline);
                return Poll::Pending;
            }
            if !self.replies.is_empty() {
                self.poll_timer(cx, deadline);
                if expired {
                    return Poll::Ready(Err(timed_out()));
                }
                return Poll::Pending;
            }
            let mut buf = ReadBuf::new(&mut self.buf);
            match self.socket.poll_recv_from(cx, &mut buf) {
                Poll::Ready(Ok(peer)) => {
                    let len = buf.filled().len();
                    budget -= 1;
                    looked = true;
                    self.handle_datagram(peer, len);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if expired => return Poll::Ready(Err(timed_out())),
                Poll::Pending => {
                    self.poll_timer(cx, deadline);
                    return Poll::Pending;
                }
            }
        }
    }

    fn poll_flushed(
        &mut self,
        cx: &mut Context<'_>,
        peer: SocketAddr,
        closing: bool,
    ) -> Poll<io::Result<()>> {
        self.run_timers();
        let mut budget = IO_BURST;
        self.poll_output(cx, &mut budget, Some(peer))?;
        match self.peers.get(&peer) {
            None if closing => return Poll::Ready(Ok(())),
            None => return Poll::Ready(Err(not_connected())),
            Some(entry) if !closing && (!entry.connected || entry.retiring) => {
                return Poll::Ready(Err(not_connected()));
            }
            Some(entry)
                if entry.probe.is_none()
                    && entry.out.is_empty()
                    && !entry.conn.wants_write(self.now()) =>
            {
                return Poll::Ready(Ok(()));
            }
            _ => {}
        }
        self.poll_timer(cx, None);
        Poll::Pending
    }

    fn poll_timer(&mut self, cx: &mut Context<'_>, deadline: Option<Instant>) {
        let due = self
            .peers
            .values()
            .filter_map(Peer::next_due)
            .filter_map(|due| self.start.checked_add(due))
            .chain(deadline)
            .min();
        if let Some(due) = due {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
            timer.as_mut().reset(due);
            if timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
    }

    fn handle_datagram(&mut self, peer: SocketAddr, len: usize) {
        let now = self.now();
        let source = peer;
        let has_cid = CidDemux::<SocketAddr>::has_cid(&self.buf[..len]);
        let owner = if has_cid {
            self.cids.lookup(&self.buf[..len])
        } else {
            self.physical.get(&source).copied()
        };
        if self.restart_input(source, owner, has_cid, len, now) {
            return;
        }
        if let Some(peer) = owner {
            if (source != peer && self.peers.contains_key(&source))
                || self
                    .physical
                    .get(&source)
                    .is_some_and(|owner| *owner != peer)
            {
                return;
            }
            let Some(entry) = self.peers.get_mut(&peer) else {
                return;
            };
            if entry.retiring
                || (source != entry.active
                    && (!entry.connected
                        || !has_cid
                        || entry.paths.is_none()
                        || entry
                            .paths
                            .as_ref()
                            .and_then(UdpPathValidation::pending)
                            .is_some_and(|pending| pending != source)))
            {
                return;
            }
            let datagram = &mut self.buf[..len];
            // While a verified restarted client's handshake is under way,
            // what this association does not authenticate goes to it.
            let verified = entry
                .replacements
                .iter()
                .find_map(restart::Replacement::verified)
                .filter(|_| source == peer);
            let copy = verified.map(|_| datagram.to_vec());
            let mut unclaimed = false;
            let result = entry
                .conn
                .read_datagram(datagram, now)
                .and_then(|received| {
                    unclaimed = received.authenticated_records().is_empty();
                    entry.start_paths(self.path_selection)?;
                    // 0-RTT data comes from the admission address only:
                    // a handshake does not migrate.
                    let early = received.early_data().to_vec();
                    let app = if let Some(paths) = &mut entry.paths {
                        paths.input(
                            &mut entry.conn,
                            &received,
                            datagram,
                            source,
                            now,
                            &mut |data, destination| {
                                self.replies
                                    .push_back((Some(peer), destination, data.to_vec()));
                            },
                        )?
                    } else {
                        received.app_data().to_vec()
                    };
                    Ok(Input { early, app })
                });
            if result.is_ok() {
                self.refresh_peer(peer);
            }
            self.after_input(peer, result);
            if let (Some(copy), Some(random)) = (copy.filter(|_| unclaimed), verified) {
                self.buf[..len].copy_from_slice(&copy);
                self.replacement_input(peer, random, len, now);
            }
            return;
        }
        if has_cid || self.peers.contains_key(&source) {
            return;
        }
        let mut out = Vec::new();
        match self
            .acceptor
            .accept(&mut self.buf[..len], &address_bytes(peer), &mut out, now)
        {
            // A cookie challenge, or the alert refusing a bad cookie
            // (RFC 9147 §5.1): one datagram, no larger than the received one.
            Ok(Accepted::Retry | Accepted::Rejected) if self.retry.is_none() => {
                self.retry = Some((peer, out));
            }
            Ok(Accepted::Connection(conn)) => self.admit(peer, *conn, false, now),
            // An accepted ECH offer's connection keeps the HPKE context for
            // the second ClientHello (RFC 9849 §7.1): it is kept apart from
            // pending handshakes until that ClientHello verifies the
            // address.
            Ok(Accepted::EchRetry(conn)) => {
                self.replies.push_back((Some(peer), peer, out));
                self.admit(peer, *conn, true, now);
            }
            // Unvalidated traffic has no association to fail. A full
            // cookie-reply slot behaves like UDP packet loss.
            _ => {}
        }
    }

    fn after_input(&mut self, peer: SocketAddr, result: Result<Input, Error>) {
        let now = self.now();
        let input = match result {
            Ok(input) => input,
            Err(err) => return self.fail(peer, err),
        };
        if self.peers.get(&peer).is_some_and(|entry| {
            entry.ech_retry && !entry.retiring && !entry.conn.answered_with_retry()
        }) {
            // The second ClientHello returned the cookie.
            self.promote(peer, now);
        }
        // Include retiring established slots in admission accounting.
        let established = self.peers.values().filter(|entry| entry.connected).count();
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        if entry.conn.pending_revocation().is_some() && !self.revocation.is_attached() {
            return self.fail(peer, revocation::unsupported());
        }
        // Early data precedes the client's Finished, even within one
        // datagram: report it first. That which shared the ClientHello's
        // datagram was kept by the acceptor, and comes before the rest.
        let held = entry.conn.take_acceptor_early_data();
        let read = input
            .early
            .into_iter()
            .map(|range| self.buf[range].to_vec());
        for data in held.into_iter().chain(read) {
            entry.early = true;
            self.events.push_back(ServerEvent::EarlyData(peer, data));
        }
        if !entry.connected && !entry.conn.is_handshaking() {
            if established >= self.max_peers {
                return self.fail(peer, Error::General("DTLS peer limit reached".into()));
            }
            entry.connected = true;
            entry.ech_retry = false;
            self.events.push_back(ServerEvent::Connected(peer));
        }
        for range in input.app {
            self.events
                .push_back(ServerEvent::Received(peer, self.buf[range].to_vec()));
        }
        if entry.client_auth
            && let Some(status) = entry
                .conn
                .post_handshake_auth_status()
                .filter(|status| *status != PostHandshakeAuthStatus::Requested)
        {
            entry.client_auth = false;
            self.events
                .push_back(ServerEvent::ClientAuthCompleted(peer, status));
        }
        if entry.conn.peer_has_closed() {
            if entry.connected {
                self.events.push_back(ServerEvent::Closed(peer));
            } else if entry.early {
                self.events
                    .push_back(ServerEvent::Failed(peer, handshake_ended("closed")));
            }
            entry.retiring = true;
            entry.expires = now.saturating_add(DRAIN_TIMEOUT);
        }
    }

    fn refresh_peer(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            // A request made through `connection_mut` is reported too.
            if entry.conn.post_handshake_auth_status() == Some(PostHandshakeAuthStatus::Requested) {
                entry.client_auth = true;
            }
            self.cids.replace(peer, entry.conn.local_connection_ids());
            if let Some(paths) = &mut entry.paths {
                if let Some(left) = paths.take_left_path()
                    && !entry.out.is_empty()
                {
                    // Sealed for the path left behind, under the peer CID
                    // used there: it goes there, never to the new path
                    // (RFC 9853 §9), best-effort: a failure to reach an
                    // abandoned address does not end the association.
                    let out = std::mem::take(&mut entry.out);
                    self.replies.push_back((None, left, out));
                }
                let active = paths.active();
                if active != entry.active {
                    self.physical.remove(&entry.active);
                    self.physical.insert(active, peer);
                    entry.active = active;
                    self.events
                        .push_back(ServerEvent::PeerAddressChanged(peer, active));
                }
            }
        }
    }

    fn fail(&mut self, peer: SocketAddr, err: Error) {
        let expires = self.now().saturating_add(DRAIN_TIMEOUT);
        if let Some(entry) = self.peers.get_mut(&peer) {
            if entry.retiring {
                return;
            }
            if entry.connected || entry.early {
                self.events.push_back(ServerEvent::Failed(peer, err));
            }
            entry.retiring = true;
            entry.expires = expires;
        }
    }

    fn run_timers(&mut self) {
        let now = self.now();
        let due: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, entry)| entry.next_due().is_some_and(|due| due <= now))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            self.replacement_timers(peer, now);
            let Some(entry) = self.peers.get_mut(&peer) else {
                continue;
            };
            if (!entry.connected || entry.retiring) && entry.expires <= now {
                if !entry.retiring && entry.early {
                    self.events
                        .push_back(ServerEvent::Failed(peer, handshake_ended("timed out")));
                }
                self.remove(peer);
            } else {
                if let Some(paths) = &mut entry.paths
                    && let Err(err) = paths.poll(&mut entry.conn, now, &mut |data, destination| {
                        if entry.probe.is_none() {
                            entry.probe = Some((destination, data.to_vec()));
                        }
                    })
                {
                    self.fail(peer, err);
                    continue;
                }
                let previous = entry.conn.next_timeout();
                if !previous.is_some_and(|due| due <= now && Some(due) != entry.serviced_timeout) {
                    self.refresh_peer(peer);
                    continue;
                }
                match entry.conn.handle_timeout(now) {
                    Ok(()) => {
                        entry.serviced_timeout = previous
                            .filter(|previous| Some(*previous) == entry.conn.next_timeout());
                    }
                    Err(err) => self.fail(peer, err),
                }
            }
        }
    }
}

/// Why a handshake that reported early data ended before completing.
fn handshake_ended(how: &str) -> Error {
    Error::General(format!("the DTLS handshake {how} before completing"))
}

fn not_connected() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "no DTLS association with this address",
    )
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "DTLS read timeout")
}

impl fmt::Debug for UdpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpServer")
            .field("socket", &self.socket)
            .field("peers", &self.peers.len())
            .field("handshakes", &self.handshakes())
            .field("ech_retries", &self.ech_retries())
            .finish_non_exhaustive()
    }
}

mod admission;
mod event;
mod heartbeat;
mod key_update;
mod output;
#[cfg(all(test, any(feature = "native", feature = "rustcrypto")))]
mod output_limit_tests;
mod restart;
mod revocation;
mod send;
#[cfg(all(test, any(feature = "native", feature = "rustcrypto")))]
mod tests;
