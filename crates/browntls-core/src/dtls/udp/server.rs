//! [`UdpServer`]: many DTLS 1.3 clients on one UDP socket.

use alloc::collections::{BinaryHeap, VecDeque};
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;
use core::time::Duration;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use super::demux::CidDemux;
use super::migration::UdpPathValidation as Paths;
use super::{
    LAST_LOOKS, MAX_DATAGRAM, address_bytes, flush, io_error, is_transient, timed_out, wait_until,
};
use crate::dtls::{Accepted, Acceptor, ServerConnection};
use crate::error::Error;
use crate::log::debug;
use crate::server::PostHandshakeAuthStatus;
use crate::sync::Arc;

/// How many handshakes [`UdpServer`] runs at once by default.
const DEFAULT_MAX_HANDSHAKES: usize = 256;

/// How long a handshake may take by default.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many unverified Encrypted Client Hello retries [`UdpServer`] keeps
/// by default.
const DEFAULT_MAX_ECH_RETRIES: usize = 16;

/// How long an unverified Encrypted Client Hello retry waits for the
/// second ClientHello by default (never longer than the handshake
/// timeout). A client retransmitting from a one-second timer that doubles
/// (as browntls clients do) sends its first ClientHello again after 1, 3
/// and 7 seconds, which the retry answers again: this rides out three lost
/// datagrams, and holds an address nobody verified for a third of the
/// default handshake time.
const ECH_RETRY_TIMEOUT: Duration = Duration::from_secs(10);

/// What [`UdpServer::next_event`] reports.
/// Addresses are stable handles: the source admitted by the cookie exchange,
/// even after the physical destination changes through validated migration.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerEvent {
    /// A client completed its handshake; its connection is available.
    Connected(SocketAddr),
    /// A datagram of application data from a connected client, possibly
    /// empty (only `UdpClient::recv` skips empty datagrams).
    Received(SocketAddr, Vec<u8>),
    /// A connected client sent `close_notify`; its connection is gone.
    Closed(SocketAddr),
    /// The connection of a connected client failed, and is gone; also
    /// when a client restarted on its address completed a new handshake,
    /// reported next as [`Self::Connected`] (see [`UdpServer`]). Also
    /// reported for a client whose [`Self::EarlyData`] was reported when
    /// its handshake fails, times out or is dropped before
    /// [`Self::Connected`].
    Failed(SocketAddr, Error),
    /// A connected client completed its answer to a post-handshake
    /// CertificateRequest ([`UdpServer::request_client_auth`]), reported
    /// once per request: [`PostHandshakeAuthStatus::Authenticated`] (its
    /// certificate is now the connection's `peer_certificates`) or
    /// [`PostHandshakeAuthStatus::Declined`]. An answer that fails the
    /// checks ends the connection with [`Self::Failed`] instead.
    ClientAuthCompleted(SocketAddr, PostHandshakeAuthStatus),
    /// A record of 0-RTT ("early") data, possibly empty, that the
    /// connection with this client accepted (RFC 9147 §5.6, §6.1),
    /// reported as it arrives, before [`Self::Connected`] and apart from
    /// [`Self::Received`]. Only a server whose settings carry
    /// [`Settings::with_early_data_without_cookie`] accepts early data:
    /// see [`UdpServer`] for when.
    ///
    /// The handshake has not completed yet: [`UdpServer::connection`]
    /// shows its parameters (server name, ALPN, resumption data), and
    /// [`Self::Connected`] follows once the client's Finished arrives. If
    /// the handshake fails, times out or is dropped instead,
    /// [`Self::Failed`] reports it.
    ///
    /// # Replay
    ///
    /// Early data is **replayable**. Until [`Self::Connected`], nothing
    /// shows that the client takes part in this connection now, rather
    /// than an attacker sending again a ClientHello and early data it
    /// recorded, from the client's address. The single-use ticket (taken
    /// out of the session storage) makes each ticket good for one
    /// connection on servers that share that storage, but an attacker who
    /// keeps the client's datagrams from the server can deliver them
    /// itself, and the client, seeing its handshake fail or its early
    /// data rejected, sends the request again. Act on early data only for
    /// requests that are safe to repeat (RFC 9846 §2.3 and §8; for HTTP,
    /// RFC 8470); wait for [`Self::Connected`] before acting on others.
    /// Early data also lacks forward secrecy with respect to the
    /// resumption secret.
    ///
    /// [`Settings::with_early_data_without_cookie`]: crate::dtls::Settings::with_early_data_without_cookie
    EarlyData(SocketAddr, Vec<u8>),
}

/// A DTLS 1.3 server for many clients over one UDP socket.
///
/// Client handles are the addresses originally admitted by the cookie
/// exchange. They stay stable through migration: events and methods use
/// that original address, while [`Self::peer_addr`] reports the active
/// physical address. With settings that negotiate CID/RRC, an authenticated
/// CID record from a new address starts enhanced path validation. Ordinary
/// output stays on the active path; candidate application input is dropped
/// until validation succeeds. Without negotiated RRC, routing stays pinned.
///
/// A client's first ClientHello
/// gets a HelloRetryRequest with a cookie and leaves no state behind (see
/// [`Acceptor`]); a connection exists only for a client that answered it.
/// One whose cookie is not valid gets the acceptor's stateless answer (an
/// `illegal_parameter` alert, or a fresh HelloVerifyRequest for DTLS 1.2).
/// Handshakes that do not complete within the handshake timeout are
/// dropped, and when the handshake limit is reached a new one replaces
/// the oldest.
///
/// [`Self::next_event`] blocks until something happens: a client
/// connects, sends application data, closes or fails. While blocked it
/// runs every connection's retransmissions and acknowledgements. The
/// server keeps connected clients until they close or fail, or until
/// [`Self::close`] or [`Self::remove`]; drop the ones that stay silent
/// for too long.
///
/// Handshakes are bounded, connected clients are not: the application
/// decides how many to keep. The bound counts addresses, so one host
/// using many ports can take the place of others' handshakes; filter
/// such hosts before the server if that matters.
///
/// A first ClientHello whose Encrypted Client Hello offer the
/// configuration accepts is the exception to the stateless cookie
/// exchange ([`crate::dtls::Accepted::EchRetry`]): the connection that
/// sent its HelloRetryRequest holds the HPKE context of the second
/// ClientHello, so it is kept, and gets that address's datagrams, before
/// the address is verified. These unverified ECH retries have a separate,
/// small bound ([`Self::set_max_ech_retries`], 16 by default; a new one
/// replaces the oldest) and expire after 10 seconds
/// ([`Self::set_ech_retry_timeout`]), or the handshake timeout if that is
/// shorter, so that they can neither count against nor
/// replace ordinary handshakes. Once the second ClientHello arrives, which
/// verifies the address, the retry becomes an ordinary handshake under the
/// handshake limit and timeout. A rejected or GREASE offer keeps nothing.
///
/// 0-RTT is the other exception, and only with settings that carry
/// [`Settings::with_early_data_without_cookie`] ([`Self::new_with_settings`])
/// and a configuration that allows early data (a nonzero
/// `max_early_data_size`, and `ticketer` disabled so that tickets are
/// single-use): a resuming client's first ClientHello that offers early
/// data with a ticket issued to its address is answered without the
/// cookie exchange. Its connection is kept as an ordinary handshake, under
/// the handshake limit and timeout ([`Self::handshakes`] counts it),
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
/// [`Self::request_client_auth`] asks a connected client for a
/// certificate after the handshake (RFC 9147 §5.8.4), and
/// [`ServerEvent::ClientAuthCompleted`] reports the outcome.
///
/// Live OCSP checks ([`crate::revocation`]) are not supported: a
/// handshake, or a post-handshake client authentication, that would wait
/// for one fails.
///
/// A ClientHello from the address of a connected client, such as a client
/// restarted on the same port, starts a new handshake (RFC 9147 §5.11, RFC
/// 6347 §4.2.8) through [`Acceptor::accept_restart`]: the cookie exchange
/// first, always, so that a ClientHello forged with that address costs one
/// small datagram and leaves the association alone. Once the cookie comes
/// back, the new handshake runs beside the association, which keeps
/// working: datagrams from the address go to the association first, and to
/// the new handshake when the association authenticates none of their
/// records. When the new client's Finished arrives, the old association is
/// abandoned without an alert and reported as [`ServerEvent::Failed`]
/// (unless its [`ServerEvent::Closed`] is queued), then the new one as
/// [`ServerEvent::Connected`], under the same address: check the new
/// connection's identity again, since without client authentication
/// whoever completes a handshake from that address takes it over.
///
/// There is at most one such handshake per connected client whose address
/// was verified, with the handshake timeout, beyond the handshake limit:
/// each connected client can add one. It ignores unprotected alerts, which
/// anyone who knows the address could forge to end it; a real client's
/// unprotected failure alert then leaves it in place until its timeout. A
/// ClientHello with another `random` than that handshake's
/// ([`Acceptor::client_hello_random`]) goes through the cookie exchange
/// again, and once its cookie comes back takes that handshake's place, so a
/// handshake that the client abandoned, or that someone else started, does
/// not hold the place. So can a second ClientHello of another handshake,
/// replayed from the address by someone who cannot receive there: the
/// pending handshake may then have to start over, while the association
/// stays. An accepted Encrypted Client Hello offer is the exception to the
/// cookie exchange, as for new clients: its connection is kept unverified,
/// counted with [`Self::ech_retries`] under [`Self::set_max_ech_retries`]
/// and the ECH retry timeout, evicted like other ECH retries, and never
/// takes the place of a handshake whose address its cookie verified. Up to
/// four are kept per connected client, one per `random`; at that bound, the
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
/// one whose second ClientHello verifies the address drops the others. If
/// the old association ends first, the new handshake continues as an
/// ordinary one, under the limits. Restarts are taken only from the address
/// a client was admitted from and is still on: a client that migrated to
/// another address keeps its admission address reserved, and a ClientHello
/// from there is ignored, as is one from a client whose handshake is still
/// under way.
///
/// [`Settings::with_early_data_without_cookie`]: crate::dtls::Settings::with_early_data_without_cookie
pub struct UdpServer {
    socket: UdpSocket,
    acceptor: Acceptor,
    peers: HashMap<SocketAddr, Peer>,
    /// Active physical address to stable handle; admission addresses stay
    /// reserved in `peers` for the association's lifetime.
    physical: HashMap<SocketAddr, SocketAddr>,
    cids: CidDemux<SocketAddr>,
    timers: BinaryHeap<Reverse<(Duration, SocketAddr)>>,
    events: VecDeque<ServerEvent>,
    /// Peers changed through [`Self::connection_mut`], to flush.
    touched: Vec<SocketAddr>,
    /// Ordinary handshakes (not connected, not ECH retries).
    handshakes: usize,
    max_handshakes: usize,
    /// Unverified ECH retries (peers whose `ech_retry` is set).
    ech_retries: usize,
    max_ech_retries: usize,
    ech_retry_timeout: Duration,
    handshake_timeout: Duration,
    path_selection: crate::dtls::rrc::Selection,
    read_timeout: Option<Duration>,
    start: Instant,
    buf: Vec<u8>,
    out: Vec<u8>,
}

struct Peer {
    conn: ServerConnection,
    /// When its connection was created.
    started: Duration,
    /// When its handshake times out.
    expires: Duration,
    /// Whether [`ServerEvent::Connected`] was reported for it.
    connected: bool,
    /// Whether it is an unverified ECH retry: its connection answered the
    /// first ClientHello and waits for the second (counted in
    /// `ech_retries`, not in `handshakes`).
    ech_retry: bool,
    /// The due time of its entry in the timer queue, if it has one.
    scheduled: Option<Duration>,
    /// Whether a post-handshake client authentication is under way whose
    /// outcome [`ServerEvent::ClientAuthCompleted`] has yet to report.
    client_auth: bool,
    /// Whether [`ServerEvent::EarlyData`] was reported for it: its end is
    /// reported even before it connected.
    early: bool,
    active: SocketAddr,
    paths: Option<Paths>,
    /// The handshakes of clients restarted on this address, while this
    /// association still works (RFC 9147 §5.11): one whose address was
    /// verified, or a few unverified ECH retries.
    replacements: Vec<restart::Replacement>,
    /// Whether a `Closed` event of the association it replaced is still
    /// queued: popping that one leaves this association alone.
    stale_close: bool,
}

impl Peer {
    /// When this peer next needs attention: its connection's timer, or
    /// the end of its handshake time.
    fn next_due(&self) -> Option<Duration> {
        let timer = [
            self.conn.next_timeout(),
            self.paths.as_ref().and_then(Paths::next_timeout),
        ]
        .into_iter()
        .chain(self.replacements.iter().map(|r| Some(r.next_due())))
        .flatten()
        .min();
        // after_input flushes before announcing handshake completion.
        if self.connected || !self.conn.is_handshaking() {
            return timer;
        }
        Some(timer.map_or(self.expires, |timer| timer.min(self.expires)))
    }
}

impl UdpServer {
    /// A server for clients on `socket`, with `config`, which must set
    /// `hello_retry_cookies` (see [`Acceptor::new`]).
    ///
    /// The socket is put in blocking mode.
    pub fn new(config: Arc<crate::ServerConfig>, socket: UdpSocket) -> io::Result<Self> {
        Self::new_with_versions(config, socket, super::super::Versions::default())
    }

    /// Serves clients under an explicit DTLS endpoint version policy.
    pub fn new_with_versions(
        config: Arc<crate::ServerConfig>,
        socket: UdpSocket,
        versions: super::super::Versions,
    ) -> io::Result<Self> {
        Self::new_with_settings(
            config,
            socket,
            crate::dtls::Settings::default().with_versions(versions),
        )
    }

    /// Serves clients with explicit endpoint settings. CID/RRC must be
    /// negotiated to enable migration. Enhanced selection probes the old
    /// path first, with one second per stage and at most three probes per
    /// stage. Candidate state expires within three seconds even if it
    /// cannot send a probe within the amplification limit.
    ///
    /// A new address cannot displace another client's active or originally
    /// admitted address. Applications continue to use the original handle.
    pub fn new_with_settings(
        config: Arc<crate::ServerConfig>,
        socket: UdpSocket,
        settings: crate::dtls::Settings,
    ) -> io::Result<Self> {
        let acceptor = Acceptor::new_with_settings(config, settings)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        socket.set_nonblocking(false)?;
        Ok(Self {
            socket,
            acceptor,
            peers: HashMap::new(),
            physical: HashMap::new(),
            cids: CidDemux::default(),
            timers: BinaryHeap::new(),
            events: VecDeque::new(),
            touched: Vec::new(),
            handshakes: 0,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            ech_retries: 0,
            max_ech_retries: DEFAULT_MAX_ECH_RETRIES,
            ech_retry_timeout: ECH_RETRY_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            path_selection: crate::dtls::rrc::Selection::Enhanced,
            read_timeout: None,
            start: Instant::now(),
            buf: alloc::vec![0; MAX_DATAGRAM],
            out: Vec::new(),
        })
    }

    /// Sets how many handshakes run at once (256 by default, at least 1),
    /// besides the one that each connected client restarted on its address
    /// can have (see [`UdpServer`]).
    pub fn set_max_handshakes(&mut self, max: usize) {
        self.max_handshakes = max.max(1);
    }

    /// Sets how many unverified Encrypted Client Hello retries are kept at
    /// once (16 by default, at least 1): connections that answered a first
    /// ClientHello with an accepted ECH offer and wait for the second. A
    /// new one replaces the oldest; one for a client restarted on its
    /// address counts too, and is refused when no other one can make room.
    /// They do not count against [`Self::set_max_handshakes`].
    pub fn set_max_ech_retries(&mut self, max: usize) {
        self.max_ech_retries = max.max(1);
    }

    /// Sets how long an unverified Encrypted Client Hello retry waits for
    /// the second ClientHello (10 seconds by default, or the handshake
    /// timeout if that is shorter), from the next retry on. Once the
    /// second ClientHello arrives, the handshake timeout applies afresh.
    pub fn set_ech_retry_timeout(&mut self, timeout: Duration) {
        self.ech_retry_timeout = timeout;
    }

    /// Sets how long a handshake may take (30 seconds by default), from
    /// the next handshake on. An unverified ECH retry waits at most
    /// [`Self::set_ech_retry_timeout`], or this timeout if it is shorter.
    pub fn set_handshake_timeout(&mut self, timeout: Duration) {
        self.handshake_timeout = timeout;
    }

    /// Selects the path validation mode for newly established associations.
    pub fn set_path_selection(&mut self, selection: crate::dtls::rrc::Selection) {
        self.path_selection = selection;
    }

    /// Sets how long [`Self::next_event`] waits for an event; `None` (the
    /// default) waits forever. Even a zero timeout reads what arrives within a
    /// moment of the deadline, up to 64 datagrams.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// Blocks until the next event, or fails with
    /// [`io::ErrorKind::TimedOut`] once the read timeout passes.
    /// Queued events are returned before further socket or timer work.
    pub fn next_event(&mut self) -> io::Result<ServerEvent> {
        let deadline = self
            .read_timeout
            .map(|timeout| self.now().saturating_add(timeout));
        let mut late = 0;
        loop {
            if let Some(event) = self.pop_event() {
                return Ok(event);
            }
            for peer in core::mem::take(&mut self.touched) {
                self.flush_peer(peer);
            }
            self.run_timers();
            if let Some(event) = self.pop_event() {
                return Ok(event);
            }
            let now = self.now();
            // Once the deadline passed, one last look at the socket.
            let expired = deadline.is_some_and(|deadline| deadline <= now);
            let timer = self.timers.peek().map(|Reverse((due, _))| *due);
            self.socket
                .set_read_timeout(wait_until(now, [timer, deadline]))?;
            match self.socket.recv_from(&mut self.buf) {
                Ok((len, peer)) => {
                    self.handle_datagram(peer, len);
                    if expired {
                        // A stream of datagrams must not keep the read
                        // timeout from passing.
                        late += 1;
                        if late >= LAST_LOOKS {
                            if let Some(event) = self.pop_event() {
                                return Ok(event);
                            }
                            self.run_timers();
                            return self.pop_event().ok_or_else(timed_out);
                        }
                    }
                }
                Err(err) if is_transient(&err) && expired => return Err(timed_out()),
                Err(err) if is_transient(&err) => {}
                Err(err) => return Err(err),
            }
        }
    }

    /// Sends `data` to the connected client `peer` as one datagram of
    /// application data.
    pub fn send_to(&mut self, data: &[u8], peer: SocketAddr) -> io::Result<()> {
        let entry = match self.peers.get_mut(&peer) {
            Some(entry) if entry.connected => entry,
            _ => return Err(not_connected()),
        };
        let mut datagram = Vec::new();
        entry.conn.send(data, &mut datagram).map_err(io_error)?;
        self.socket.send_to(&datagram, entry.active)?;
        // The confidentiality limit may have queued a KeyUpdate.
        self.flush_peer(peer);
        Ok(())
    }

    /// Asks the connected client `peer` for a certificate after the
    /// handshake (post-handshake client authentication, RFC 9147 §5.8.4)
    /// and sends the request at once; see
    /// [`ServerConnection::request_client_auth`] for what it needs.
    ///
    /// [`Self::next_event`] retransmits the request and reads the answer,
    /// then reports [`ServerEvent::ClientAuthCompleted`]; an answer that
    /// fails the checks ends the connection with [`ServerEvent::Failed`].
    /// Fails with [`io::ErrorKind::NotConnected`] when `peer` is not a
    /// connected client, and with [`io::ErrorKind::InvalidData`] when the
    /// connection refuses the request (for example when the client did not
    /// offer post-handshake authentication, or a request is still
    /// unanswered), which leaves the connection as it was. An exhausted
    /// retained-output budget instead fails the association and sends its
    /// fatal alert.
    pub fn request_client_auth(&mut self, peer: SocketAddr) -> io::Result<()> {
        let entry = match self.peers.get_mut(&peer) {
            Some(entry) if entry.connected => entry,
            _ => return Err(not_connected()),
        };
        if let Err(err) = entry.conn.request_client_auth() {
            if err == Error::DtlsHandshakeOutputLimitExceeded {
                self.fail(peer, err.clone());
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }
        entry.client_auth = true;
        self.flush_peer(peer);
        Ok(())
    }

    /// Sends `close_notify` to `peer` and forgets its connection.
    pub fn close(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.conn.send_close_notify();
            self.flush_peer(peer);
            self.remove(peer);
        }
    }

    /// Forgets the connection with `peer`, without telling it, and
    /// discards its queued events. The handshake of a client restarted on
    /// its address, if one is under way, continues as an ordinary one.
    pub fn remove(&mut self, peer: SocketAddr) -> Option<ServerConnection> {
        self.events.retain(|event| match event {
            ServerEvent::Connected(addr)
            | ServerEvent::Received(addr, _)
            | ServerEvent::Closed(addr)
            | ServerEvent::Failed(addr, _)
            | ServerEvent::ClientAuthCompleted(addr, _)
            | ServerEvent::EarlyData(addr, _) => *addr != peer,
        });
        self.touched.retain(|addr| *addr != peer);
        let mut entry = self.peers.remove(&peer)?;
        self.physical.remove(&entry.active);
        self.cids.remove(peer);
        match (entry.connected, entry.ech_retry) {
            (true, _) => {}
            (false, true) => self.ech_retries -= 1,
            (false, false) => self.handshakes -= 1,
        }
        let replacements = core::mem::take(&mut entry.replacements);
        self.keep_replacements(peer, replacements);
        Some(entry.conn)
    }

    /// The connection with `peer`, once it connected, or once it reported
    /// [`ServerEvent::EarlyData`] (while its handshake is in progress).
    pub fn connection(&self, peer: SocketAddr) -> Option<&ServerConnection> {
        self.peers
            .get(&peer)
            .filter(|entry| entry.connected || entry.early)
            .map(|entry| &entry.conn)
    }

    /// The connection with `peer`, once it connected, for example to
    /// refresh its traffic keys. What the change queues is sent by
    /// [`Self::send_to`] or by [`Self::next_event`] after queued events
    /// have been returned.
    pub fn connection_mut(&mut self, peer: SocketAddr) -> Option<&mut ServerConnection> {
        let entry = self.peers.get_mut(&peer).filter(|entry| entry.connected)?;
        if !self.touched.contains(&peer) {
            self.touched.push(peer);
        }
        Some(&mut entry.conn)
    }

    /// Stable handles of connected clients: their original admission addresses.
    pub fn peers(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.peers
            .iter()
            .filter(|(_, entry)| entry.connected)
            .map(|(addr, _)| *addr)
    }

    /// The validated physical destination for the stable client handle.
    /// Pending candidates are never returned as send destinations.
    pub fn peer_addr(&self, peer: SocketAddr) -> Option<SocketAddr> {
        self.peers
            .get(&peer)
            .filter(|entry| entry.connected)
            .map(|entry| entry.active)
    }

    /// How many handshakes are in progress, not counting unverified ECH
    /// retries ([`Self::ech_retries`]) or the handshakes of clients
    /// restarted on the address of a connected client.
    pub fn handshakes(&self) -> usize {
        self.handshakes
    }

    /// How many unverified Encrypted Client Hello retries are kept, those
    /// of restarted clients included: see [`Self::set_max_ech_retries`].
    pub fn ech_retries(&self) -> usize {
        self.ech_retries
    }

    /// The socket.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    /// Keeps negotiated state available through Connected and Received,
    /// then removes the peer when its Closed event is returned.
    fn pop_event(&mut self) -> Option<ServerEvent> {
        let event = self.events.pop_front()?;
        if let ServerEvent::Closed(peer) = &event
            && let Some(entry) = self.peers.get_mut(peer)
        {
            if entry.stale_close {
                // That of the association a restarted client replaced.
                entry.stale_close = false;
            } else if entry.conn.peer_has_closed() {
                self.remove(*peer);
            }
        }
        Some(event)
    }

    fn handle_datagram(&mut self, source: SocketAddr, len: usize) {
        let now = self.now();
        let datagram = &mut self.buf[..len];
        let has_cid = CidDemux::<SocketAddr>::has_cid(datagram);
        let peer = if has_cid {
            self.cids.lookup(datagram)
        } else {
            self.physical.get(&source).copied()
        };
        if self.restart_input(source, peer, has_cid, len, now) {
            return;
        }
        let datagram = &mut self.buf[..len];
        if let Some(peer) = peer {
            if (source != peer && self.peers.contains_key(&source))
                || self
                    .physical
                    .get(&source)
                    .is_some_and(|owner| *owner != peer)
            {
                return;
            }
            // While a verified restarted client's handshake is under way,
            // what this association does not authenticate goes to it.
            let verified = (source == peer)
                .then(|| self.verified_replacement(peer))
                .flatten();
            let datagram = &mut self.buf[..len];
            let Some(entry) = self.peers.get_mut(&peer) else {
                return;
            };
            if source != entry.active
                && (!entry.connected
                    || !has_cid
                    || entry.paths.is_none()
                    || entry
                        .paths
                        .as_ref()
                        .and_then(Paths::pending)
                        .is_some_and(|pending| pending != source))
            {
                return;
            }
            let copy = verified.map(|_| datagram.to_vec());
            let mut unclaimed = false;
            let result = entry
                .conn
                .read_datagram(datagram, now)
                .and_then(|received| {
                    unclaimed = received.authenticated_records().is_empty();
                    if entry.paths.is_none()
                        && entry.conn.return_routability_checks_negotiated()
                        && !entry.conn.peer_has_closed()
                        && !entry.conn.has_sent_close_notify()
                    {
                        entry.paths =
                            Some(Paths::new(&entry.conn, entry.active, self.path_selection)?);
                    }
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
                            &mut |datagram, destination| {
                                if let Err(err) = self.socket.send_to(datagram, destination) {
                                    debug!("DTLS: could not send an RRC reply: {err}");
                                }
                            },
                        )?
                    } else {
                        received.app_data().to_vec()
                    };
                    Ok(Input { early, app })
                });
            self.after_input(peer, result);
            if let (Some(copy), Some(random)) = (copy.filter(|_| unclaimed), verified) {
                self.buf[..len].copy_from_slice(&copy);
                self.replacement_input(peer, random, len, now);
            }
            return;
        }
        // Unknown/ambiguous CID records never fall back to address routing.
        // A stable handle remains reserved even after its physical path moves.
        if has_cid || self.peers.contains_key(&source) {
            return;
        }
        let peer = source;
        self.out.clear();
        let accepted = self
            .acceptor
            .accept(datagram, &address_bytes(&peer), &mut self.out, now);
        match accepted {
            // A cookie challenge, or the alert refusing a bad cookie
            // (RFC 9147 §5.1): one datagram, no larger than the received one.
            Ok(Accepted::Retry | Accepted::Rejected) => {
                if let Err(err) = self.socket.send_to(&self.out, peer) {
                    debug!("DTLS: could not answer a ClientHello: {err}");
                }
            }
            Ok(Accepted::Connection(conn)) => self.admit(peer, *conn, false, now),
            // An accepted ECH offer's connection keeps the HPKE context for
            // the second ClientHello (RFC 9849 §7.1): it is kept apart from
            // ordinary handshakes until that ClientHello verifies the
            // address.
            Ok(Accepted::EchRetry(conn)) => {
                if let Err(err) = self.socket.send_to(&self.out, peer) {
                    debug!("DTLS: could not send a HelloRetryRequest: {err}");
                }
                self.admit(peer, *conn, true, now);
            }
            Ok(Accepted::Ignored) => {}
            Err(err) => debug!("DTLS: datagram not accepted: {err}"),
        }
    }

    /// Reports what reading a datagram from `peer` did, and sends what its
    /// connection queued in response.
    fn after_input(&mut self, peer: SocketAddr, result: Result<Input, Error>) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let input = match result {
            Ok(input) => input,
            Err(err) => {
                self.fail(peer, err);
                return;
            }
        };
        if entry.conn.pending_revocation().is_some() {
            // Nothing here would answer the query, whether a handshake or
            // a post-handshake client authentication waits for it.
            self.fail(
                peer,
                Error::General("live OCSP checks are not supported by UdpServer".into()),
            );
            return;
        }
        if entry.ech_retry && !entry.conn.answered_with_retry() {
            // The second ClientHello returned the cookie: the address is
            // verified, before the flush schedules the new expiry.
            self.promote(peer);
        }
        // Flush before announcing new events: a sealing failure removes
        // the peer, so no event may promise its connection afterwards.
        self.flush_peer(peer);
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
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
            entry.connected = true;
            if core::mem::take(&mut entry.ech_retry) {
                self.ech_retries -= 1;
            } else {
                self.handshakes -= 1;
            }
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
                // Connected and any Received events still need the
                // connection. pop_event removes it when returning Closed.
                self.events.push_back(ServerEvent::Closed(peer));
            } else {
                self.forget_handshake(peer, "the client closed during the handshake");
            }
        }
    }

    /// Sends the alert of `peer`'s failed connection, forgets it, and
    /// reports the failure if it had connected.
    fn fail(&mut self, peer: SocketAddr, err: Error) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.paths = None;
        }
        self.flush_peer(peer);
        if let Some(entry) = self.peers.get(&peer) {
            let reported = entry.connected || entry.early;
            self.remove(peer);
            if reported {
                self.events.push_back(ServerEvent::Failed(peer, err));
            } else {
                debug!("DTLS: handshake with a client failed: {err}");
            }
        }
    }

    /// Sends what `peer`'s connection queued, and schedules its next
    /// timer.
    fn flush_peer(&mut self, peer: SocketAddr) {
        let now = self.now();
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        // A request made through `connection_mut` is reported too.
        if entry.conn.post_handshake_auth_status() == Some(PostHandshakeAuthStatus::Requested) {
            entry.client_auth = true;
        }
        self.flush_replacements(peer);
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let socket = &self.socket;
        let result = (|| {
            if let Some(paths) = &mut entry.paths {
                paths
                    .poll(&mut entry.conn, now, &mut |datagram, destination| {
                        if let Err(err) = socket.send_to(datagram, destination) {
                            debug!("DTLS: could not send an RRC probe: {err}");
                        }
                    })
                    .map_err(io_error)?;
                let active = paths.active();
                if active != entry.active {
                    self.physical.remove(&entry.active);
                    self.physical.insert(active, peer);
                    entry.active = active;
                }
            }
            flush(&mut entry.conn, &mut self.out, now, |datagram| {
                match socket.send_to(datagram, entry.active) {
                    // The connection backs off to smaller datagrams.
                    Err(err) if super::is_datagram_too_big(&err) => Err(err),
                    // Any other datagram that cannot be sent is as good as
                    // lost.
                    Err(err) => {
                        debug!("DTLS: could not send a datagram: {err}");
                        Ok(())
                    }
                    Ok(_) => Ok(()),
                }
            })
        })();
        self.cids.replace(peer, entry.conn.local_connection_ids());
        let due = entry.next_due();
        let scheduled = due != entry.scheduled && due.is_some();
        if due != entry.scheduled {
            entry.scheduled = due;
            if let Some(due) = due {
                self.timers.push(Reverse((due, peer)));
            }
        }
        if let Err(err) = result {
            // A connection that cannot seal, or one that reached its
            // output limit while writing, fails here (after sending its
            // alert); the connection's own error is reported when it has
            // one.
            debug!("DTLS: connection failed while sending: {err}");
            let reported = entry.connected || entry.early;
            self.remove(peer);
            if reported {
                let error = err
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<Error>())
                    .cloned()
                    .unwrap_or_else(|| Error::General(alloc::format!("{err}")));
                self.events.push_back(ServerEvent::Failed(peer, error));
            }
        }
        if scheduled {
            self.compact_timers();
        }
    }

    /// Acts on the timers that are due.
    fn run_timers(&mut self) {
        let now = self.now();
        while let Some(Reverse((due, peer))) = self.timers.peek().copied() {
            if due > now {
                return;
            }
            self.timers.pop();
            let Some(entry) = self.peers.get_mut(&peer) else {
                continue;
            };
            // Each change of a peer's timer pushes a new entry: skip the
            // ones that no longer match.
            if entry.scheduled != Some(due) {
                continue;
            }
            entry.scheduled = None;
            self.replacement_timers(peer, now);
            let Some(entry) = self.peers.get_mut(&peer) else {
                continue;
            };
            if !entry.connected && entry.expires <= now {
                debug!("DTLS: handshake timed out");
                self.forget_handshake(peer, "the DTLS handshake timed out");
                continue;
            }
            match entry.conn.handle_timeout(now) {
                Ok(()) => self.flush_peer(peer),
                Err(err) => self.fail(peer, err),
            }
        }
    }
}

/// What a datagram read by a connection holds for the application: the
/// ranges of its 0-RTT data and of its 1-RTT data in the receive buffer.
#[derive(Default)]
struct Input {
    early: Vec<core::ops::Range<usize>>,
    app: Vec<core::ops::Range<usize>>,
}

fn not_connected() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "no DTLS connection with this address",
    )
}

impl fmt::Debug for UdpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpServer")
            .field("socket", &self.socket)
            .field("peers", &self.peers.len())
            .field("handshakes", &self.handshakes)
            .field("ech_retries", &self.ech_retries)
            .finish_non_exhaustive()
    }
}

mod admission;
mod key_update;
mod restart;
#[cfg(all(test, feature = "native"))]
mod tests;
