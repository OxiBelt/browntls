//! Blocking DTLS 1.3 over `std::net::UdpSocket`: [`UdpClient`] for one
//! server, [`UdpServer`] for many clients on one socket.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use crate::svcb::PreparedAttempt;
use browntls_pki::ServerName;

use super::connection::{ClientConnection, ConnectionCommon};
use crate::enums::ProtocolVersion;
use crate::error::Error;
use crate::log::debug;
use crate::sync::Arc;

mod demux;
mod heartbeat;
mod migration;
mod output;
#[cfg(all(test, feature = "native"))]
mod read_ahead_tests;
pub(crate) mod recv_wait;
mod revocation;
mod server;

pub use demux::CidDemux;
pub use migration::UdpPathValidation;
use output::flush;
pub use output::is_datagram_too_big;
pub use server::{ServerEvent, SplitRoute, UdpServer};

/// How long a client still reads the socket it replaced: the old-path
/// stage of a server's enhanced validation takes a second, and a server
/// gives up a candidate path after three.
const OLD_PATH_TIME: Duration = Duration::from_secs(3);

/// How often a client blocked on its socket looks at the one it replaced.
const OLD_PATH_POLL: Duration = Duration::from_millis(20);

/// The largest UDP payload over IPv4 or IPv6 (without jumbograms).
const MAX_DATAGRAM: usize = 65535;

/// The shortest wait on a socket: a read timeout of zero means "forever".
const MIN_WAIT: Duration = Duration::from_millis(1);

/// How many datagrams, each waited for at most [`MIN_WAIT`], are still read
/// once the read timeout has passed.
const LAST_LOOKS: usize = 64;

/// How many datagrams that already wait on the socket a client reads before
/// it acts on a retransmission timer that expired: one may be the ACK that
/// ends the retransmission. Bounded, so that a flood cannot hold an expired
/// timer back.
const READS_AHEAD: usize = 16;

/// A DTLS 1.3 client over a UDP socket connected to its server.
///
/// Its calls block: [`Self::connect`] until the handshake completes,
/// [`Self::recv`] until a datagram of application data arrives or the
/// read timeout passes. While blocked it retransmits and acknowledges as
/// the connection asks. Each [`Self::send`] is one datagram, and each
/// [`Self::recv`] returns one: DTLS keeps datagram boundaries and, like
/// UDP, does not deliver lost or replayed application data.
///
/// A timer that expired between calls waits until up to 16 datagrams that
/// already arrived are read (besides what waits on a socket replaced
/// within the last three seconds), so that a server's ACK that came in time
/// is not counted as missing.
///
/// A client whose configuration offers post-handshake authentication
/// (`ClientConfig::enable_post_handshake_auth` and client credentials)
/// answers the server's CertificateRequests (RFC 9147 §5.8.4) by itself as
/// it reads them: the answer is sent by the same call, or by the next one
/// that does I/O when that call returns first with data read alongside the
/// request, and retransmitted while calls block until the server
/// acknowledges it. Keep calling [`Self::recv`] while the server may ask.
/// [`ClientConnection::post_handshake_auth_responses`] counts the answers.
///
/// A client resuming a session whose ticket allows it can send 0-RTT
/// ("early") data before the handshake completes: create it with
/// [`Self::from_connection`], call [`Self::send_early_data`], then
/// [`Self::complete_handshake`], and check
/// [`Self::is_early_data_accepted`]. Early data the server did not accept
/// is not sent again by itself: send it with [`Self::send`] if it still
/// matters.
///
/// A verifier that needs a live OCSP lookup asks the function given to
/// [`Self::set_revocation_handler`]; without one, the handshake fails.
///
/// ```no_run
/// # fn run(
/// #     config: std::sync::Arc<browntls_core::ClientConfig>,
/// #     name: browntls_core::pki_types::ServerName<'static>,
/// #     socket: std::net::UdpSocket,
/// # ) -> std::io::Result<()> {
/// use browntls_core::dtls::{ClientConnection, UdpClient};
///
/// let conn = ClientConnection::new(config, name)
///     .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
/// let mut client = UdpClient::from_connection(conn, socket);
/// // Only a request that is safe to repeat: early data can be replayed.
/// let request = b"GET /time";
/// let early = client.send_early_data(request).is_ok();
/// client.complete_handshake()?;
/// if !early || !client.is_early_data_accepted() {
///     client.send(request)?;
/// }
/// # Ok(())
/// # }
/// ```
pub struct UdpClient {
    conn: ClientConnection,
    socket: UdpSocket,
    start: Instant,
    read_timeout: Option<Duration>,
    received: VecDeque<Vec<u8>>,
    buf: Vec<u8>,
    out: Vec<u8>,
    paths: Option<UdpPathValidation>,
    /// The socket replaced by [`Self::replace_socket`], still read until
    /// the deadline to answer challenges with `path_drop`.
    old: Option<(UdpSocket, Duration, Vec<u8>)>,
    /// Bytes sent as 0-RTT data.
    early_sent: usize,
    revocation: Option<revocation::Handler>,
}

impl UdpClient {
    /// Connects over a connected UDP socket using a prepared and validated
    /// service binding attempt. The TLS configuration is the attempt's own:
    /// the `ClientConfig` given to the `Resolution`, with the ECH mode,
    /// resumption, 0-RTT and ALPN adjusted for the attempt. `settings`
    /// controls the DTLS endpoint policy.
    /// The socket is put in blocking mode, as with the other `connect`
    /// constructors.
    pub fn connect_prepared(
        attempt: &PreparedAttempt,
        socket: UdpSocket,
        settings: super::Settings,
    ) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        let conn = attempt.dtls_connection(settings).map_err(io_error)?;
        Self::connect_prepared_connection(conn, socket)
    }

    /// Connects to `name` over `socket`, which must be connected (with
    /// [`UdpSocket::connect`]) to the server's address, and completes the
    /// handshake.
    ///
    /// A handshake the server never answers fails after its
    /// retransmissions run out, after about five minutes; set a read
    /// timeout with [`Self::from_connection`] and
    /// [`Self::set_read_timeout`] to give up sooner. The socket is put in
    /// blocking mode.
    pub fn connect(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
    ) -> io::Result<Self> {
        Self::connect_with_versions(config, name, socket, super::Versions::default())
    }

    /// Connects with an explicit DTLS endpoint version policy.
    pub fn connect_with_versions(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
        versions: super::Versions,
    ) -> io::Result<Self> {
        Self::connect_with_settings(
            config,
            name,
            socket,
            super::Settings::default().with_versions(versions),
        )
    }

    /// Connects with explicit endpoint settings, including opt-in CID/RRC.
    /// Negotiated RRC challenges are answered on this connected socket.
    pub fn connect_with_settings(
        config: Arc<crate::ClientConfig>,
        name: ServerName<'static>,
        socket: UdpSocket,
        settings: super::Settings,
    ) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        let conn = ClientConnection::new_with_settings(config, name, settings).map_err(io_error)?;
        Self::connect_prepared_connection(conn, socket)
    }

    /// Completes a blocking DTLS handshake for the explicit identity.
    pub fn connect_with_identity(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
        socket: UdpSocket,
    ) -> io::Result<Self> {
        Self::connect_with_identity_and_settings(
            config,
            identity,
            socket,
            super::Settings::default(),
        )
    }

    /// Completes a blocking DTLS handshake with explicit identity and settings.
    pub fn connect_with_identity_and_settings(
        config: Arc<crate::ClientConfig>,
        identity: crate::ClientServerIdentity,
        socket: UdpSocket,
        settings: super::Settings,
    ) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        let conn = ClientConnection::new_with_identity_and_settings(config, identity, settings)
            .map_err(io_error)?;
        Self::connect_prepared_connection(conn, socket)
    }

    fn connect_prepared_connection(conn: ClientConnection, socket: UdpSocket) -> io::Result<Self> {
        let mut client = Self::from_connection(conn, socket);
        client.complete_handshake()?;
        Ok(client)
    }

    /// Pairs `conn`, configured as needed (for example its MTU), with
    /// `socket`, connected to the server, without doing any I/O yet. The
    /// socket must be in blocking mode (the default).
    ///
    /// This starts a new monotonic clock at zero. Use it before driving
    /// `conn`; for a connection already driven with a clock, use
    /// [`Self::from_connection_with_clock`] to preserve its deadlines.
    pub fn from_connection(conn: ClientConnection, socket: UdpSocket) -> Self {
        Self::from_connection_with_clock(conn, socket, Instant::now())
    }

    /// Pairs an in-progress `conn` with `socket`, preserving its clock.
    ///
    /// `start` must be the same monotonic origin used to drive `conn`:
    /// protocol times must have been measured as `start.elapsed()`. Time
    /// spent outside the wrapper still counts toward its deadlines. Use
    /// [`Self::into_parts_with_clock`] to transfer an existing client's
    /// origin. The socket must be connected and in blocking mode.
    pub fn from_connection_with_clock(
        conn: ClientConnection,
        socket: UdpSocket,
        start: Instant,
    ) -> Self {
        Self {
            conn,
            socket,
            start,
            read_timeout: None,
            received: VecDeque::new(),
            buf: alloc::vec![0; MAX_DATAGRAM],
            out: Vec::new(),
            paths: None,
            old: None,
            early_sent: 0,
            revocation: None,
        }
    }

    /// Blocks until the handshake is complete and its final flight sent.
    ///
    /// A final flight of more than ten records (a large client certificate
    /// chain) leaves in parts, as the server acknowledges them (see
    /// [`ConnectionCommon::final_flight_unsent`]): this waits for the last
    /// part, so that a client that only sends afterwards does not stall the
    /// server's handshake.
    ///
    /// Fails with [`io::ErrorKind::TimedOut`] when the read timeout passes
    /// first; calling it again continues the handshake.
    pub fn complete_handshake(&mut self) -> io::Result<()> {
        let deadline = self.deadline();
        self.handshake_until(deadline)
    }

    fn handshake_until(&mut self, deadline: Option<Duration>) -> io::Result<()> {
        let mut late = 0;
        while self.handshake_pending() {
            if self.conn.peer_has_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the server closed the connection during the handshake",
                ));
            }
            self.answer_revocation()?;
            // Sending what is queued may complete the final flight (all of
            // a small one): then there is nothing to wait for.
            self.flush()?;
            if !self.handshake_pending() {
                break;
            }
            let expired = self.expired(deadline);
            let read = self.wait(deadline)?;
            if expired {
                late += 1;
                if (!read || late >= LAST_LOOKS) && self.handshake_pending() {
                    return Err(timed_out());
                }
            }
        }
        self.flush()
    }

    /// Whether the handshake is incomplete, or its final flight is not
    /// all sent yet.
    fn handshake_pending(&self) -> bool {
        self.conn.is_handshaking() || self.conn.final_flight_unsent()
    }

    /// Sends `data` as one datagram of application data, completing the
    /// handshake first if needed.
    ///
    /// `data` must fit one datagram: at most
    /// [`ConnectionCommon::max_application_data`] bytes. An error the
    /// network reported for an earlier datagram (such as
    /// [`io::ErrorKind::ConnectionRefused`]) may surface here, in which
    /// case this datagram was not sent.
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.complete_handshake()?;
        let mut datagram = Vec::new();
        self.conn.send(data, &mut datagram).map_err(io_error)?;
        self.socket.send(&datagram)?;
        // The confidentiality limit may have queued a KeyUpdate.
        self.flush()
    }

    /// Blocks until a datagram of application data arrives, copies it to
    /// `buf` and returns its length.
    ///
    /// Returns 0 once the server closed the connection; empty datagrams
    /// are skipped. Fails with
    /// [`io::ErrorKind::TimedOut`] when the read timeout passes first,
    /// and with [`io::ErrorKind::InvalidInput`] when `buf` is shorter than
    /// the datagram, which stays queued for a larger buffer.
    pub fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self.deadline();
        // Data that already arrived is returned at once, also while the
        // final flight is still going out: the next call goes on with it.
        if self.received.is_empty() {
            self.handshake_until(deadline)?;
        }
        let mut late = 0;
        loop {
            if let Some(data) = self.received.front() {
                let Some(dest) = buf.get_mut(..data.len()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "buffer shorter than the received datagram",
                    ));
                };
                dest.copy_from_slice(data);
                let len = data.len();
                self.received.pop_front();
                return Ok(len);
            }
            if self.conn.peer_has_closed() {
                return Ok(0);
            }
            let expired = self.expired(deadline);
            let read = self.wait(deadline)?;
            if expired {
                late += 1;
                if (!read || late >= LAST_LOOKS)
                    && self.received.is_empty()
                    && !self.conn.peer_has_closed()
                {
                    return Err(timed_out());
                }
            }
        }
    }

    /// Sends `data` as one datagram of 0-RTT ("early") data, before the
    /// handshake completes, after the ClientHello (which this sends first
    /// if it is still queued).
    ///
    /// Early data is possible when the configuration sets
    /// `enable_early_data` and the client resumes with a ticket that
    /// allows it (`max_early_data_size`), until the server's answer to the
    /// ClientHello arrives: in practice, right after
    /// [`Self::from_connection`] and before [`Self::complete_handshake`].
    /// Fails with [`io::ErrorKind::Unsupported`] when early data is not
    /// possible (now), and with [`io::ErrorKind::InvalidInput`] when
    /// `data` does not fit one datagram
    /// ([`ClientConnection::max_early_data`]) or what the server allows
    /// ([`ClientConnection::early_data_bytes_left`]), and with
    /// [`io::ErrorKind::BrokenPipe`] after [`Self::close`]; nothing is
    /// sent then.
    ///
    /// Early data can be replayed by an attacker: send only requests that
    /// are safe to repeat. Like other datagrams it is never retransmitted
    /// and may be lost. Nothing is sent again by itself when the server
    /// rejects it: check [`Self::is_early_data_accepted`] once the
    /// handshake completes, and send again with [`Self::send`] what
    /// still matters.
    pub fn send_early_data(&mut self, data: &[u8]) -> io::Result<()> {
        if self.conn.local_close_notify_queued() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        // The ClientHello goes first: early data ahead of it is dropped.
        self.flush()?;
        let Some(max) = self.conn.max_early_data() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DTLS early data is not possible now",
            ));
        };
        if data.len() > max.min(self.conn.early_data_bytes_left()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS early data does not fit one datagram or the server's allowance",
            ));
        }
        let mut datagram = Vec::new();
        self.conn
            .send_early_data(data, &mut datagram)
            .map_err(io_error)?;
        // Sealed and charged against the server's allowance: counted even
        // if the socket then fails.
        self.early_sent += data.len();
        self.socket.send(&datagram)?;
        Ok(())
    }

    /// How many bytes [`Self::send_early_data`] sealed as early data
    /// (charged against the server's allowance), whether or not their
    /// datagrams then left the socket.
    pub fn early_data_sent(&self) -> usize {
        self.early_sent
    }

    /// Whether the server accepted our early data, once the handshake
    /// completed (see [`ClientConnection::is_early_data_accepted`]).
    /// `false` after [`Self::send_early_data`] means that the server
    /// ignored that data: send it again with [`Self::send`] if it still
    /// matters. Accepted early data may still have been lost, like any
    /// datagram.
    pub fn is_early_data_accepted(&self) -> bool {
        self.conn.is_early_data_accepted()
    }

    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8), completing the handshake
    /// first if needed: rotates the key this side sends with and asks the
    /// server to rotate its own. The KeyUpdate goes out at once, and
    /// [`Self::recv`] retransmits it until the server acknowledges it; a
    /// request made before then is sent after the acknowledgement.
    ///
    /// Fails with [`io::ErrorKind::Unsupported`] on DTLS 1.2, which has no
    /// KeyUpdate, with [`io::ErrorKind::BrokenPipe`] after [`Self::close`],
    /// and with [`io::ErrorKind::InvalidData`] when the connection refuses
    /// (it sent as many KeyUpdates as it allows, or failed). An exhausted
    /// retained-output budget fails the connection, whose fatal alert is
    /// sent before the error returns.
    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        if self.conn.local_close_notify_queued() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS client is closed",
            ));
        }
        self.complete_handshake()?;
        check_key_update(&self.conn)?;
        if let Err(error) = self.conn.refresh_traffic_keys() {
            // A failed connection queued its fatal alert; the refusal is
            // reported even if sending that alert fails.
            let _ = self.flush();
            return Err(io_error(error));
        }
        self.flush()
    }

    /// Sends `close_notify`. The server is not obliged to answer it, and
    /// nothing confirms it arrived.
    pub fn close(&mut self) -> io::Result<()> {
        self.conn.send_close_notify();
        self.flush()
    }

    /// Sets how long [`Self::recv`] and the handshake wait for the server;
    /// `None` (the default) waits as long as the connection does. Even a
    /// zero timeout reads what arrives within a moment of the deadline, up
    /// to 64 datagrams, besides those already waiting that are read ahead
    /// of a retransmission timer that expired.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// The read timeout set with [`Self::set_read_timeout`].
    pub fn read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    /// The connection, for its negotiated parameters.
    pub fn connection(&self) -> &ClientConnection {
        &self.conn
    }

    /// The connection, for example to refresh its traffic keys. What the
    /// change queues is sent by the next call that does I/O.
    pub fn connection_mut(&mut self) -> &mut ClientConnection {
        &mut self.conn
    }

    /// The socket.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Replaces the local socket after CID/RRC negotiation, retaining the
    /// association, clock, read timeout and queued application datagrams.
    ///
    /// The new socket must be connected to the same remote address. It is
    /// also necessary for the peer to have selected a nonempty receiving
    /// CID, so it can route records from the new local address. The socket is
    /// put in blocking mode. Send fresh application data to trigger the
    /// server's validation, then drive `recv` to answer its probes. Data
    /// sent before validation may be discarded by the server.
    ///
    /// When the server gave spare CIDs, the next one is used from now on
    /// ([`ConnectionCommon::rotate_outbound_connection_id`]), so that the
    /// new path does not carry the old path's CID (RFC 9147 §9 and §11);
    /// ask for spares ahead of time with
    /// [`ConnectionCommon::request_connection_ids`] through
    /// [`Self::connection_mut`]. Without one, the current CID stays. For
    /// the server's records, give it spare IDs of this side ahead of time
    /// ([`ConnectionCommon::issue_connection_ids`] with
    /// [`ConnectionIdUsage::Spare`](super::ConnectionIdUsage::Spare)): a
    /// browntls server then probes and adopts the new path under one of
    /// them ([`UdpPathValidation`]); without one, its records still link
    /// the two paths.
    ///
    /// For three seconds (the old-path stage of the server's enhanced
    /// validation, and more) the calls that read also read a duplicate of
    /// the old socket, without blocking, and answer a challenge there with
    /// `path_drop` (RFC 9853 §5.2), under the CID that the old path used,
    /// so that no CID used since appears there (nothing is sent once that
    /// CID is no longer valid): the server then validates the new path
    /// at once instead of waiting for its old-path timeout. Application data
    /// that arrives there meanwhile is still delivered. This puts the old
    /// socket, which the duplicate shares, in non-blocking mode; the caller
    /// should not read the returned old socket.
    pub fn replace_socket(&mut self, socket: UdpSocket) -> io::Result<UdpSocket> {
        if !self.conn.return_routability_checks_negotiated()
            || self.conn.peer_has_closed()
            || self.conn.has_sent_close_notify()
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "socket replacement requires a live CID/RRC association",
            ));
        }
        if self.conn.outbound_connection_id().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "socket replacement requires a nonempty peer receiving CID",
            ));
        }
        if socket.peer_addr()? != self.socket.peer_addr()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "replacement socket has a different remote address",
            ));
        }
        socket.set_nonblocking(false)?;
        // The ID the old path used, for what is still answered there.
        let path_id = self
            .conn
            .outbound_connection_id()
            .unwrap_or_default()
            .to_vec();
        if self.conn.spare_outbound_connection_ids() > 0
            && let Err(err) = self.conn.rotate_outbound_connection_id()
        {
            debug!("DTLS: keeping the current peer CID: {err}");
        }
        let old = core::mem::replace(&mut self.socket, socket);
        self.old = old
            .try_clone()
            .and_then(|copy| copy.set_nonblocking(true).map(|()| copy))
            .ok()
            .map(|copy| (copy, self.now().saturating_add(OLD_PATH_TIME), path_id));
        Ok(old)
    }

    /// The connection and the socket. Application data received but not
    /// yet returned by [`Self::recv`] is lost.
    ///
    /// This discards the clock origin. To continue driving the connection
    /// with its existing deadlines, use [`Self::into_parts_with_clock`].
    pub fn into_parts(self) -> (ClientConnection, UdpSocket) {
        (self.conn, self.socket)
    }

    /// The connection, socket and monotonic clock origin, for continuing
    /// with [`Self::from_connection_with_clock`] or the low-level API.
    /// Low-level protocol times must be measured as `start.elapsed()`.
    /// Application data not yet returned by [`Self::recv`] is lost, and
    /// the wrapper's read timeout is not transferred.
    pub fn into_parts_with_clock(self) -> (ClientConnection, UdpSocket, Instant) {
        (self.conn, self.socket, self.start)
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    /// Whether `deadline` has passed: the next wait is the last look.
    fn expired(&self, deadline: Option<Duration>) -> bool {
        deadline.is_some_and(|deadline| deadline <= self.now())
    }

    fn deadline(&self) -> Option<Duration> {
        self.read_timeout
            .map(|timeout| self.now().saturating_add(timeout))
    }

    /// Sends what the connection has queued.
    fn flush(&mut self) -> io::Result<()> {
        let now = self.now();
        self.ensure_paths()?;
        if let Some(paths) = &mut self.paths {
            paths
                .poll(&mut self.conn, now, &mut |datagram, _| {
                    if let Err(err) = self.socket.send(datagram) {
                        debug!("DTLS: could not send an RRC probe: {err}");
                    }
                })
                .map_err(io_error)?;
        }
        self.flush_protocol(now)
    }

    /// Drain protocol output even after an error invalidates RRC readiness.
    fn flush_protocol(&mut self, now: Duration) -> io::Result<()> {
        flush(&mut self.conn, &mut self.out, now, |datagram| {
            match self.socket.send(datagram) {
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
                result => result.map(|_| ()),
            }
        })
    }

    fn ensure_paths(&mut self) -> io::Result<()> {
        if self.paths.is_none()
            && self.conn.return_routability_checks_negotiated()
            && !self.conn.peer_has_closed()
            && !self.conn.has_sent_close_notify()
        {
            self.paths = Some(
                UdpPathValidation::new(
                    &self.conn,
                    self.socket.peer_addr()?,
                    super::rrc::Selection::Basic,
                )
                .map_err(io_error)?,
            );
        }
        Ok(())
    }

    /// Sends what is queued and acts on a timer that is due, after reading
    /// the datagrams that already wait (then returns at once); otherwise
    /// waits for one datagram, or for the next timer or `deadline`, and
    /// processes it. Returns whether a datagram was read.
    fn wait(&mut self, deadline: Option<Duration>) -> io::Result<bool> {
        self.flush()?;
        self.read_old_socket()?;
        let now = self.now();
        if self.timer_expired(now) {
            // Datagrams that already arrived go first: one may be the ACK
            // that ends a retransmission, which a client nobody called for
            // a while would otherwise count towards giving up on a server
            // that answered in time.
            let read = self.read_ahead(now)?;
            if self.timer_expired(now) {
                self.conn.handle_timeout(now).map_err(io_error)?;
            }
            self.flush()?;
            if read {
                return Ok(true);
            }
        }
        // Past the deadline this waits briefly: the caller's last look.
        let wait = wait_until(
            now,
            [
                self.conn.next_timeout(),
                self.paths
                    .as_ref()
                    .and_then(UdpPathValidation::next_timeout),
                deadline,
                self.old.as_ref().map(|_| now.saturating_add(OLD_PATH_POLL)),
            ],
        );
        let len = match recv_wait::recv(&self.socket, &mut self.buf, wait) {
            Ok(len) => len,
            // ICMP errors are not authenticated: an unreachable port
            // during the handshake is worth another retransmission.
            Err(err) if is_transient(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
        self.process(len, true)?;
        Ok(true)
    }

    /// Whether a timer of the connection is due at `now`.
    fn timer_expired(&self, now: Duration) -> bool {
        self.conn.next_timeout().is_some_and(|timer| timer <= now)
    }

    /// Reads, without blocking, up to [`READS_AHEAD`] datagrams that
    /// already wait on the socket, until the timer due at `now` is no
    /// longer due; returns whether it read any. The socket stays in
    /// blocking mode outside this call.
    fn read_ahead(&mut self, now: Duration) -> io::Result<bool> {
        // What `process` sends meanwhile (RRC replies, a fatal alert) is
        // best effort, as always: a full send buffer now loses it rather
        // than blocking.
        self.socket.set_nonblocking(true)?;
        let mut result = Ok(false);
        for _ in 0..READS_AHEAD {
            match self.socket.recv(&mut self.buf) {
                Ok(len) => {
                    result = self.process(len, true).map(|()| true);
                    if result.is_err() || !self.timer_expired(now) {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                // An ICMP error from an earlier send, say.
                Err(err) if is_transient(&err) => {}
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
        }
        let restored = self.socket.set_nonblocking(false);
        let read = result?;
        restored?;
        Ok(read)
    }

    /// Reads what waits on the replaced socket, until its time is up.
    fn read_old_socket(&mut self) -> io::Result<()> {
        if self
            .old
            .as_ref()
            .is_some_and(|(_, until, _)| *until <= self.now())
        {
            self.old = None;
        }
        for _ in 0..LAST_LOOKS {
            let Some((old, _, _)) = &self.old else {
                return Ok(());
            };
            match old.recv(&mut self.buf) {
                Ok(len) => self.process(len, false)?,
                Err(err) if is_transient(&err) => return Ok(()),
                Err(err) => {
                    debug!("DTLS: stopped reading the replaced socket: {err}");
                    self.old = None;
                }
            }
        }
        Ok(())
    }

    /// Processes the datagram in `self.buf[..len]`, which arrived on the
    /// current socket when `preferred`, otherwise on the replaced one.
    fn process(&mut self, len: usize, preferred: bool) -> io::Result<()> {
        let now = self.now();
        let remote = self.socket.peer_addr()?;
        let datagram = &mut self.buf[..len];
        let received = match self.conn.read_datagram(datagram, now) {
            Ok(received) => received,
            Err(err) => {
                // Send the alert, then report the failure.
                let _ = self.flush_protocol(now);
                return Err(io_error(err));
            }
        };
        if self.paths.is_none()
            && self.conn.return_routability_checks_negotiated()
            && !self.conn.peer_has_closed()
            && !self.conn.has_sent_close_notify()
        {
            self.paths = Some(
                UdpPathValidation::new(&self.conn, remote, super::rrc::Selection::Basic)
                    .map_err(io_error)?,
            );
        }
        // Replies go out on the socket the challenge came in on, under the
        // ID that its path used.
        let (socket, old_path_id) = match (&self.old, preferred) {
            (Some((old, _, id)), false) => (old, Some(id.as_slice())),
            _ => (&self.socket, None),
        };
        let mut send = |datagram: &[u8], _| {
            if let Err(err) = socket.send(datagram) {
                debug!("DTLS: could not send an RRC reply: {err}");
            }
        };
        // An empty datagram carries nothing, and `recv` returning 0 means
        // that the server closed.
        let ranges = if let Some(paths) = &mut self.paths {
            match old_path_id {
                Some(id) => paths.input_on_old_path(
                    &mut self.conn,
                    &received,
                    datagram,
                    remote,
                    id,
                    now,
                    &mut send,
                ),
                None => paths.input(&mut self.conn, &received, datagram, remote, now, &mut send),
            }
            .map_err(io_error)?
        } else {
            received.app_data().to_vec()
        };
        for range in ranges.iter().filter(|r| !r.is_empty()) {
            self.received.push_back(datagram[range.clone()].to_vec());
        }
        Ok(())
    }
}

impl fmt::Debug for UdpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::UdpClient")
            .field("conn", &self.conn)
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

/// How long to wait from `now` for the earliest of `deadlines`; `None`
/// is forever.
fn wait_until(
    now: Duration,
    deadlines: impl IntoIterator<Item = Option<Duration>>,
) -> Option<Duration> {
    deadlines
        .into_iter()
        .flatten()
        .min()
        .map(|deadline| deadline.saturating_sub(now).max(MIN_WAIT))
}

/// Socket errors that leave the socket usable: a read timeout, an
/// interruption, or an ICMP error from an earlier send.
fn is_transient(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    )
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "DTLS read timeout")
}

/// Refuses a KeyUpdate where the version has none (DTLS 1.2).
fn check_key_update<Data>(conn: &ConnectionCommon<Data>) -> io::Result<()> {
    match conn.protocol_version() {
        Some(ProtocolVersion::DTLSv1_3) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "KeyUpdate needs DTLS 1.3",
        )),
    }
}

fn io_error(err: Error) -> io::Error {
    debug!("DTLS connection failed: {err}");
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// The bytes a cookie binds a client to: its address family, address,
/// IPv6 scope identifier (when present), and port.
fn address_bytes(addr: &SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(23);
    match addr {
        SocketAddr::V4(v4) => {
            bytes.push(4);
            bytes.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            bytes.push(6);
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
    bytes.extend_from_slice(&addr.port().to_be_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn waits_for_the_earliest_deadline() {
        let now = Duration::from_secs(10);
        assert_eq!(wait_until(now, [None, None]), None);
        assert_eq!(
            wait_until(now, [Some(Duration::from_secs(12)), None]),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            wait_until(
                now,
                [Some(Duration::from_secs(12)), Some(Duration::from_secs(11))]
            ),
            Some(Duration::from_secs(1))
        );
        // A deadline already passed still waits a little, never forever.
        assert_eq!(
            wait_until(now, [Some(Duration::from_secs(9))]),
            Some(MIN_WAIT)
        );
    }

    #[test]
    fn address_bytes_tell_families_apart() {
        let v4: SocketAddr = "1.2.3.4:5".parse().unwrap();
        let v6: SocketAddr = "[::ffff:1.2.3.4]:5".parse().unwrap();
        assert_eq!(address_bytes(&v4), [4, 1, 2, 3, 4, 0, 5]);
        assert_ne!(address_bytes(&v4), address_bytes(&v6));
        assert_eq!(address_bytes(&v6).len(), 23);
    }

    #[test]
    fn address_bytes_bind_ipv6_scope() {
        let ip: Ipv6Addr = "fe80::1234".parse().unwrap();
        let scoped = |scope_id| SocketAddr::V6(SocketAddrV6::new(ip, 5000, 0, scope_id));
        let scope_zero = address_bytes(&scoped(0));
        let scope_two = address_bytes(&scoped(2));
        let scope_three = address_bytes(&scoped(3));

        assert_ne!(scoped(2), scoped(3));
        assert_ne!(scope_zero, scope_two);
        assert_ne!(scope_two, scope_three);
        assert_eq!(scope_two[0], 6);
        assert_eq!(&scope_two[1..17], &ip.octets());
        assert_eq!(&scope_two[17..21], &2_u32.to_be_bytes());
        assert_eq!(&scope_two[21..], &5000_u16.to_be_bytes());
    }
}
