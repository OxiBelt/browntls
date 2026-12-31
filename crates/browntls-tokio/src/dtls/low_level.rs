//! DTLS over a datagram transport of the caller's choosing: the
//! asynchronous counterpart of the sans-I/O connections in
//! [`browntls_core::dtls`], as [`unbuffered`](crate::unbuffered) is for
//! TLS.
//!
//! [`DtlsDriver`] drives one [`dtls::ClientConnection`] or
//! [`dtls::ServerConnection`] ([`ClientDriver`], [`ServerDriver`]) over a
//! [`DatagramTransport`]: a connected [`UdpSocket`], or the channels of a
//! demultiplexer, a datagram link other than UDP, a socket shared with
//! another protocol, a simulated network. It runs the handshake,
//! retransmissions and acknowledgements on Tokio time while an operation
//! is polled, and lends each received application record where it was
//! decrypted, in its receive buffer.
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use browntls_tokio::browntls::ClientConfig;
//! use browntls_tokio::browntls::pki_types::ServerName;
//! use browntls_tokio::dtls::low_level::ClientDriver;
//! use tokio::net::UdpSocket;
//!
//! # async fn run(config: Arc<ClientConfig>) -> std::io::Result<()> {
//! let socket = UdpSocket::bind("0.0.0.0:0").await?;
//! socket.connect("192.0.2.1:4433").await?;
//! let name = ServerName::try_from("example.com").expect("valid DNS name");
//! let mut driver = ClientDriver::connect(config, name, socket).await?;
//! driver.set_timeout(Some(Duration::from_secs(10)));
//!
//! driver.send(b"ping").await?;
//! // One application datagram, decrypted in place and borrowed from the
//! // driver; `None` is the server's close_notify.
//! if let Some(record) = driver.recv().await? {
//!     println!("{} bytes", record.len());
//! }
//! driver.close().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # The four DTLS APIs
//!
//! - [`browntls_core::dtls`]: the connections, which take and produce
//!   whole datagrams on a clock the caller supplies, and do no I/O.
//! - `browntls_core::dtls::{UdpClient, UdpServer}`: blocking, over
//!   `std::net::UdpSocket`.
//! - [`UdpClient`](super::UdpClient), [`UdpServer`](super::UdpServer) and
//!   [`UdpListener`](super::UdpListener): asynchronous, over a Tokio
//!   [`UdpSocket`] they own, with the server's demultiplexing, cookies,
//!   admission bounds and path validation.
//! - This module: asynchronous over any transport, one connection per
//!   driver, which [`DtlsDriver::get_ref`] and [`DtlsDriver::get_mut`]
//!   expose.
//!
//! # What the caller owns
//!
//! - **Demultiplexing and admission.** A server gives the datagrams of
//!   unknown peers to a [`dtls::Acceptor`], which answers ClientHellos
//!   without a cookie statelessly, and makes a driver from each
//!   [`Accepted::Connection`](dtls::Accepted::Connection) with
//!   [`DtlsDriver::with_clock_origin`] (see there), whose transport then
//!   carries that peer's datagrams. Routing by address or by connection
//!   ID ([`dtls::CidDemux`]), bounding the number of peers and dropping
//!   those that make no progress are the caller's.
//! - **Addresses.** A transport is bound to one peer. The driver runs no
//!   path validation (RFC 9853, [`dtls::UdpPathValidation`]) and never
//!   changes a peer address: a transport must not follow a datagram that
//!   arrived from elsewhere, connection ID or not. Use the socket-bound
//!   adapters for migration. The core never answers the peer's path
//!   challenges either, so once return routability checks are negotiated
//!   (`Settings::with_return_routability_checks` on both sides) every
//!   operation but [`DtlsDriver::close`] fails with `Unsupported`: leave
//!   them off for a driver.
//! - **The runtime.** Enable Tokio's time driver (and the I/O driver for
//!   sockets). No task runs while the driver is idle: retransmissions,
//!   acknowledgements and the answers to the peer's KeyUpdates and
//!   post-handshake CertificateRequests happen while an operation is
//!   polled. [`DtlsDriver::recv`] is cancellation-safe: while the
//!   association is otherwise idle, race it (with `tokio::select!`, say)
//!   against the outgoing work, so that these still run. A timer that
//!   expired while nothing was polled waits until up to 16 datagrams that
//!   already arrived are read, so that a peer's ACK that came in time is
//!   not counted as missing: a receive returns the data among them one
//!   record per call and reads on in the next call, while other
//!   operations act on the timer as soon as data waits unread.
//!
//! # Buffers and cancellation
//!
//! The driver reads each datagram into one receive buffer of 65,535 bytes
//! and decrypts it there; [`DtlsDriver::recv`] lends one record's
//! plaintext from it, and no other datagram is read while plaintext of
//! the last one remains. [`DtlsDriver::recv_into`] copies instead. A
//! server copies 0-RTT data out at once (the handshake reads on): at most
//! 256 records of it queue in the driver, besides what a connection from
//! an `Acceptor` kept from the ClientHello's datagram, and the
//! configuration's `max_early_data_size` bounds the bytes. A record past
//! that cap, which only a flood of tiny records reaches, is a terminal
//! failure (`InvalidData`), not a loss: take early data with
//! [`DtlsDriver::recv_early_data`] as it comes.
//!
//! Each send seals one datagram into a buffer of the driver, which keeps
//! it until the transport accepts all of it. As with
//! [`UdpClient`](super::UdpClient), cancelling an operation, or its
//! timeout ([`DtlsDriver::set_timeout`]), keeps the protocol state,
//! received plaintext and that datagram: the next operation sends it
//! first, byte for byte, and nothing is sealed twice. A cancelled send may
//! therefore have accepted its data: do not blindly send it again. A
//! protocol failure is terminal: its alert is sent as far as the transport
//! takes it, and every later operation reports the failure.
//!
//! A datagram the transport refuses as too big (`EMSGSIZE`, see
//! [`DatagramTransport::poll_send`]) is not offered again. When it is the
//! connection's own output (handshake messages, ACKs, alerts), that output
//! backs off to a smaller size at once and is written again (RFC 9147
//! §4.4), and the operation goes on. Application data is dropped instead:
//! the operation that tried to send it, which for a cancelled send is the
//! next one, fails with that error, and the connection stays usable.
//!
//! When nothing smaller is left (the output is at 256 bytes already, or a
//! peer connection ID needs more), the refused datagram is lost with any
//! ACK or alert it carried, and the operation fails with `EMSGSIZE`; this
//! holds for clients and servers alike, and the connection stays. Later
//! operations that write the connection's output, its retransmissions
//! included, meet the same refusal: a flight or KeyUpdate that never gets
//! through fails the connection at the retransmission limit.
//!
//! Each poll does a bounded amount of work and then yields. The clock of
//! the connection is the Tokio time elapsed since one origin
//! ([`DtlsDriver::clock_origin`]), which operation deadlines measure too.
//!
//! [`UdpSocket`]: tokio::net::UdpSocket

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::ops::{DerefMut, Range};
use std::sync::Arc;
use std::time::Duration;

#[cfg(doc)]
use browntls_core::dtls;
use browntls_core::dtls::{ClientConnection, ConnectionCommon, ServerConnection};
use browntls_core::pki_types::ServerName;
use browntls_core::{ClientConfig, Error, SideData};
use tokio::time::Instant;

use super::revocation::Lookup;
use super::{MAX_DATAGRAM, Recv, check_key_update, io_error};
use crate::common::RevocationSource;

mod heartbeat;
mod poll;
mod transport;

use poll::Goal;
pub use transport::DatagramTransport;

/// The most datagrams of 0-RTT data a server driver keeps for
/// [`DtlsDriver::recv_early_data`]; later ones are dropped like lost
/// datagrams.
const MAX_EARLY_DATAGRAMS: usize = 256;

/// A driver of a DTLS client connection.
pub type ClientDriver<T> = DtlsDriver<T, ClientConnection>;

/// A driver of a DTLS server connection.
pub type ServerDriver<T> = DtlsDriver<T, ServerConnection>;

/// One DTLS connection `C` over the datagram transport `T`; see the
/// [module documentation](self).
///
/// `C` is a [`dtls::ClientConnection`] or a [`dtls::ServerConnection`]
/// (anything that dereferences to [`dtls::ConnectionCommon`]). Operations
/// borrow the driver exclusively and complete the handshake first, except
/// [`Self::close`]; cancelling one keeps the driver's state.
pub struct DtlsDriver<T, C> {
    transport: T,
    conn: C,
    origin: Instant,
    timeout: Option<Duration>,
    // Ranges refer to `input`, which is never overwritten while any remain.
    received: VecDeque<Range<usize>>,
    input: Vec<u8>,
    // Exactly one sealed datagram, never a stream or a queue of plaintext.
    out: Vec<u8>,
    // `out` came from write_datagram, not from a send of data: protocol
    // output, which backs off when the transport refuses it as too big.
    out_protocol: bool,
    // A server's 0-RTT data, copied out of `input`.
    early: VecDeque<Vec<u8>>,
    // Bytes a client sealed as 0-RTT data.
    early_sealed: usize,
    closing: bool,
    // Protocol errors are terminal, even if sending their alert blocks.
    failure: Option<Error>,
    // Datagrams read while a timer had expired, before acting on it.
    reads_ahead: usize,
    revocation: RevocationSource,
    lookup: Lookup,
}

impl<T, C, D> DtlsDriver<T, C>
where
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    /// Drives `conn` over `transport`, without doing I/O, on a clock that
    /// starts now.
    ///
    /// `conn` must not have been driven yet on another clock: use
    /// [`Self::with_clock_origin`] for a server connection that
    /// [`dtls::Acceptor::accept`] returned, or for any connection whose
    /// timers already run. Configure it (its MTU, say) before or through
    /// [`Self::get_mut`]. Do not enable return routability checks: the
    /// driver cannot answer them and fails with `Unsupported` once they
    /// are negotiated (see the module documentation).
    pub fn new(conn: C, transport: T) -> Self {
        Self::with_clock_origin(conn, transport, Instant::now())
    }

    /// Drives `conn` over `transport`, without doing I/O, on the clock
    /// whose times are the Tokio time elapsed since `origin`.
    ///
    /// Pass the origin of the times the connection was already given: for
    /// a connection from [`dtls::Acceptor::accept`], the origin of the
    /// `now` given to `accept` (its `elapsed()`), so that the
    /// retransmission timers keep their deadlines. The connection has read
    /// the datagram that created it, and sends its answer when the first
    /// operation runs; send what `accept` appended to its `out` argument
    /// yourself, before. Early data that shared that datagram is kept by
    /// the connection, and [`DtlsDriver::recv_early_data`] returns it
    /// first. As for [`Self::new`], return routability checks must stay
    /// off, in the acceptor's settings too.
    pub fn with_clock_origin(conn: C, transport: T, origin: Instant) -> Self {
        let closing = conn.local_close_notify_queued();
        Self {
            transport,
            conn,
            origin,
            timeout: None,
            received: VecDeque::new(),
            input: vec![0; MAX_DATAGRAM],
            out: Vec::new(),
            out_protocol: false,
            early: VecDeque::new(),
            early_sealed: 0,
            closing,
            failure: None,
            reads_ahead: 0,
            revocation: RevocationSource::default(),
            lookup: None,
        }
    }
}

impl<T, C> DtlsDriver<T, C> {
    /// The origin of the connection's clock: its times are the Tokio time
    /// elapsed since this instant.
    pub fn clock_origin(&self) -> Instant {
        self.origin
    }

    /// Sets the maximum elapsed time of each operation, including its
    /// handshake, reads and writes. `None` (the default) adds no deadline;
    /// the connection's retransmission limit still applies. Zero expires
    /// at once. An operation that times out fails with `TimedOut` and
    /// keeps the driver's state, as cancellation does; the next one starts
    /// a new deadline on the same clock.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// The operation timeout, if one is set.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Answers the live OCSP queries of the certificate verifier
    /// (`RevocationPolicy::with_live_ocsp`) with `fetcher`, from the next
    /// query on: during the handshake and, on a server, for a post-handshake
    /// client authentication. Without one, such a query fails the operation
    /// that meets it with `Unsupported`.
    ///
    /// The operation that runs the handshake, or a receive after it, drives
    /// the fetch, and goes on reading and retransmitting meanwhile.
    /// Cancelling that operation, or its timeout, keeps the fetch for the
    /// next one; [`Self::into_parts`] drops it. Keep the fetcher's deadline
    /// (`RevocationFetcherBuilder::deadline`) well below what the peer gives
    /// a handshake. What a DTLS 1.3 client sends before a server's lookup
    /// completes its handshake is dropped, like a lost datagram, and so is
    /// what a connected client sends after its next KeyUpdate until its
    /// lookup ended. See [`crate::revocation`].
    #[cfg(feature = "ocsp")]
    pub fn set_revocation_fetcher(&mut self, fetcher: Arc<crate::revocation::RevocationFetcher>) {
        self.revocation.set_fetcher(fetcher);
    }

    /// The transport and the connection: the negotiated parameters,
    /// handshake progress, exporters and status of the connection.
    pub fn get_ref(&self) -> (&T, &C) {
        (&self.transport, &self.conn)
    }

    /// The transport and the connection.
    ///
    /// What a call queues on the connection (a server's
    /// `request_client_auth`, new connection IDs, a changed MTU) is sent
    /// by the next operation. Receiving from or sending to the transport,
    /// and the connection's own I/O (`read_datagram`, `write_datagram`,
    /// `send`, `handle_timeout`), bypass the driver: its pending datagram
    /// and received plaintext come first. For a KeyUpdate use
    /// [`DtlsDriver::refresh_traffic_keys`].
    pub fn get_mut(&mut self) -> (&mut T, &mut C) {
        (&mut self.transport, &mut self.conn)
    }

    /// Takes the driver apart without losing what it holds; see
    /// [`DriverParts`]. [`Self::with_clock_origin`] makes a driver of the
    /// parts again, once their unsent datagram is sent; the operation
    /// timeout and the count of [`DtlsDriver::early_data_sent`] start
    /// afresh, and a failure the driver recorded is the connection's own.
    pub fn into_parts(self) -> DriverParts<T, C> {
        let received = self
            .received
            .iter()
            .filter_map(|range| self.input.get(range.clone()))
            .map(<[u8]>::to_vec)
            .collect();
        DriverParts {
            transport: self.transport,
            connection: self.conn,
            clock_origin: self.origin,
            unsent_is_protocol: self.out_protocol && !self.out.is_empty(),
            unsent: self.out,
            received,
            early_data: self.early.into(),
        }
    }

    fn check_open(&self) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS connection is closed",
            ));
        }
        Ok(())
    }
}

impl<T, C, D> DtlsDriver<T, C>
where
    T: DatagramTransport,
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    /// Completes the handshake and sends what it queued, all of its final
    /// flight included (see
    /// `browntls_core::dtls::ConnectionCommon::final_flight_unsent`).
    /// Calling again after cancellation or a timeout continues it. Closing
    /// before the handshake completes makes it fail with
    /// `ConnectionAborted`, and so does the peer's `close_notify`. A
    /// connection that needs a live OCSP lookup fails with `Unsupported`
    /// unless the driver has a fetcher (`set_revocation_fetcher`, feature
    /// `ocsp`), and so does one that negotiated return routability checks,
    /// once its last flight is sent.
    pub async fn complete_handshake(&mut self) -> io::Result<()> {
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await
    }

    /// Sends `data` as one application datagram, completing the handshake
    /// first. It must fit the connection's `max_application_data`:
    /// larger data fails with `InvalidInput`, and so does nothing else.
    /// Fails with `BrokenPipe` after [`Self::close`], and with
    /// `InvalidData` when the connection refuses (a server that has not
    /// validated the client's address yet, past its allowance).
    ///
    /// Once sealed, the datagram belongs to the driver: cancellation or a
    /// transport error leaves it for the next operation to send, and the
    /// data counts as sent. A transport that refuses it as too big
    /// (`EMSGSIZE`) is the exception: the datagram is dropped and the
    /// error fails the operation that tried to send it (this one, or the
    /// next one after a cancellation), while the connection stays usable.
    /// Send less, or lower the connection's MTU through [`Self::get_mut`].
    /// So after a cancelled send whose datagram is then refused, the next
    /// send fails with that earlier datagram's error, before it seals its
    /// own data: nothing of `data` is sent, and it can be sent again.
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.check_open()?;
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        if self
            .conn
            .max_application_data()
            .is_some_and(|max| data.len() > max)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "application data does not fit one DTLS datagram",
            ));
        }
        // handshake_until drained `out`; sealing happens exactly once,
        // before the cancellable flush, into state owned by the driver.
        if let Err(error) = self.conn.send(data, &mut self.out) {
            self.out.clear();
            return Err(io_error(error));
        }
        self.out_protocol = false;
        self.flush_until(&mut wait).await
    }

    /// Receives one application datagram and lends its plaintext, decrypted
    /// in place in the driver's receive buffer; `None` once the peer sent
    /// `close_notify`. An empty slice is an empty record, not a close.
    ///
    /// Completes the handshake first. Records that one datagram carried
    /// come one per call, before anything else is read, and data precedes
    /// a `close_notify` of the same datagram. The record is consumed when
    /// this returns: cancellation before then loses nothing.
    pub async fn recv(&mut self) -> io::Result<Option<&mut [u8]>> {
        self.receive().await?;
        let Some(range) = self.received.pop_front() else {
            return Ok(None);
        };
        match self.input.get_mut(range) {
            Some(plaintext) => Ok(Some(plaintext)),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DTLS record outside the receive buffer",
            )),
        }
    }

    /// Like [`Self::recv`], copying the plaintext into `buf`. A `buf`
    /// shorter than the record fails with `InvalidInput` and keeps the
    /// record for the next call.
    pub async fn recv_into(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        self.receive().await?;
        let Some(range) = self.received.front() else {
            return Ok(Recv::Closed);
        };
        let Some(dest) = buf.get_mut(..range.len()) else {
            // The record stays and nothing is read past it: counted like a
            // read ahead, so repeated short buffers cannot hold an expired
            // timer back for ever.
            self.reads_ahead = self.reads_ahead.saturating_add(1);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer shorter than the received DTLS datagram",
            ));
        };
        let len = range.len();
        if let Some(plaintext) = self.input.get(range.clone()) {
            dest.copy_from_slice(plaintext);
        }
        self.received.pop_front();
        Ok(Recv::Data(len))
    }

    /// Sends a DTLS 1.3 KeyUpdate (RFC 9147 §8), completing the handshake
    /// first: the key this side sends with rotates once the peer
    /// acknowledges it, and the peer is asked to rotate its own. Returns
    /// once the KeyUpdate left through the transport; later operations
    /// retransmit it until it is acknowledged, so poll an operation, such
    /// as a cancellation-safe [`Self::recv`] raced against outgoing work,
    /// until then. A request made before then is sent after the
    /// acknowledgement.
    ///
    /// Fails with `Unsupported` on DTLS 1.2, which has no KeyUpdate,
    /// `BrokenPipe` after [`Self::close`], and `InvalidData` when the
    /// connection refuses (it sent as many KeyUpdates as it allows, or
    /// failed); nothing is queued then. An exhausted retained-output budget
    /// fails the connection: its fatal alert is sent first, and later
    /// operations report the failure. Cancellation once the KeyUpdate is
    /// queued leaves it to the next operation, as for [`Self::send`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.check_open()?;
        let mut wait = self.wait();
        self.handshake_until(&mut wait).await?;
        wait.check(self.now())?;
        check_key_update(&self.conn)?;
        // handshake_until drained `out`; the KeyUpdate is queued exactly
        // once, before the cancellable flush.
        if let Err(error) = self.conn.refresh_traffic_keys() {
            if error == Error::DtlsHandshakeOutputLimitExceeded {
                // The connection failed and queued its fatal alert: send
                // it, and report the failure from every later operation.
                self.failure = Some(error.clone());
                let _ = self.flush_until(&mut wait).await;
            }
            return Err(io_error(error));
        }
        self.flush_until(&mut wait).await
    }

    /// Sends `close_notify` after any pending datagram. Calling again is
    /// harmless and resumes a cancelled close. It neither waits for the
    /// peer nor confirms delivery. Sending fails with `BrokenPipe`
    /// afterwards; receiving goes on after a completed handshake, while
    /// the handshake and receiving fail with `ConnectionAborted` if it had
    /// not completed.
    ///
    /// A pending datagram of a cancelled send that the transport refuses
    /// as too big fails the close with that error (see [`Self::send`]);
    /// `close_notify` stays queued, and calling again sends it.
    pub async fn close(&mut self) -> io::Result<()> {
        let mut wait = self.wait();
        self.closing = true;
        self.conn.send_close_notify();
        self.flush_until(&mut wait).await
    }

    async fn receive(&mut self) -> io::Result<()> {
        let mut wait = self.wait();
        // After the handshake, the receive itself flushes and acts on
        // timers: data it reads ahead of an expired timer is returned.
        if self.received.is_empty() && self.conn.is_handshaking() {
            self.handshake_until(&mut wait).await?;
        }
        poll_fn(|cx| self.poll_run(cx, &mut wait, Goal::Receive)).await
    }
}

impl<T: DatagramTransport> DtlsDriver<T, ClientConnection> {
    /// Creates a client for the server `name` and completes its handshake
    /// over `transport`. Cancelling this future drops the client and the
    /// transport; make the driver with [`DtlsDriver::new`] (from
    /// [`dtls::ClientConnection::new_with_settings`] for explicit versions,
    /// connection IDs or 0-RTT) to keep them.
    pub async fn connect(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        transport: T,
    ) -> io::Result<Self> {
        let conn = ClientConnection::new(config, name).map_err(io_error)?;
        let mut driver = Self::new(conn, transport);
        driver.complete_handshake().await?;
        Ok(driver)
    }

    /// Sends `data` as one datagram of 0-RTT ("early") data, after the
    /// ClientHello, which this sends first if it is still pending.
    ///
    /// Early data is possible when the configuration sets
    /// `enable_early_data` and the client resumes with a ticket that
    /// allows it, until the server's answer to the ClientHello arrives: in
    /// practice after [`DtlsDriver::new`] and before
    /// [`DtlsDriver::complete_handshake`]. Fails with `Unsupported` when it
    /// is not possible (now), `InvalidInput` when `data` does not fit one
    /// datagram (`max_early_data`) or what the server allows
    /// (`early_data_bytes_left`), and `BrokenPipe` after
    /// [`DtlsDriver::close`]; nothing is sealed then.
    ///
    /// Early data can be replayed by an attacker: send only requests that
    /// are safe to repeat. It is never retransmitted, and nothing is sent
    /// again when the server rejects it: check
    /// [`Self::is_early_data_accepted`] once the handshake completes, and
    /// send what still matters with [`DtlsDriver::send`]. Cancellation
    /// after sealing leaves the datagram pending, as for a send, and a
    /// transport that refuses it as too big (`EMSGSIZE`) has it dropped,
    /// as for a send: the operation that tried to send it fails with that
    /// error, the connection stays, and the data still counts in
    /// [`Self::early_data_sent`].
    pub async fn send_early_data(&mut self, data: &[u8]) -> io::Result<()> {
        self.check_open()?;
        let mut wait = self.wait();
        // The ClientHello goes first: early data ahead of it is dropped.
        self.flush_until(&mut wait).await?;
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
        // flush_until drained `out`; seal once, before the cancellable
        // flush, into state owned by the driver.
        if let Err(error) = self.conn.send_early_data(data, &mut self.out) {
            self.out.clear();
            return Err(io_error(error));
        }
        self.out_protocol = false;
        self.early_sealed += data.len();
        self.flush_until(&mut wait).await
    }

    /// How many bytes [`Self::send_early_data`] of this driver sealed as
    /// early data, whether or not their datagrams left through the
    /// transport.
    pub fn early_data_sent(&self) -> usize {
        self.early_sealed
    }

    /// Whether the server accepted our early data, once the handshake
    /// completed. `false` after [`Self::send_early_data`] means that the
    /// server ignored it. Accepted early data may still have been lost.
    pub fn is_early_data_accepted(&self) -> bool {
        self.conn.is_early_data_accepted()
    }
}

impl<T: DatagramTransport> DtlsDriver<T, ServerConnection> {
    /// Takes the next datagram of 0-RTT ("early") data the client sent,
    /// driving the handshake until one arrives; `None` once the handshake
    /// completed and none is left.
    ///
    /// Early data that shared the datagram of the ClientHello (kept by a
    /// connection from [`dtls::Acceptor::accept`]) comes first. The
    /// connection reads early data until the client's Finished, within
    /// `max_early_data_size`, and the driver keeps it apart from 1-RTT data
    /// until taken here: at most 256 records queued by the driver, besides
    /// those the acceptor kept. One more fails the driver with
    /// `InvalidData`, sending `close_notify` best effort, like a protocol
    /// failure: early data the connection accepted is never dropped, and
    /// after a failure this reports it too. Early data can be
    /// replayed by an attacker: act on it only where that is safe, or wait
    /// for [`DtlsDriver::complete_handshake`] first, which a replay cannot
    /// complete. Fails as the handshake does.
    pub async fn recv_early_data(&mut self) -> io::Result<Option<Vec<u8>>> {
        if let Some(error) = &self.failure {
            return Err(io_error(error.clone()));
        }
        for data in self.conn.take_acceptor_early_data().into_iter().rev() {
            self.early.push_front(data);
        }
        if self.early.is_empty() && self.conn.is_handshaking() {
            if self.closing {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "DTLS connection closed during the handshake",
                ));
            }
            let mut wait = self.wait();
            poll_fn(|cx| self.poll_run(cx, &mut wait, Goal::EarlyData)).await?;
        }
        Ok(self.early.pop_front())
    }
}

impl<T: fmt::Debug, C: fmt::Debug> fmt::Debug for DtlsDriver<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("dtls::low_level::DtlsDriver")
            .field("transport", &self.transport)
            .field("conn", &self.conn)
            .field("closing", &self.closing)
            .finish_non_exhaustive()
    }
}

/// What [`DtlsDriver::into_parts`] returns: the transport, the connection,
/// its clock, and what the driver held.
#[non_exhaustive]
pub struct DriverParts<T, C> {
    /// The transport.
    pub transport: T,
    /// The connection.
    pub connection: C,
    /// The origin of the connection's clock: keep giving the connection
    /// the Tokio time elapsed since it.
    pub clock_origin: Instant,
    /// A sealed datagram the transport has not accepted yet, or nothing:
    /// send it before anything the connection writes.
    pub unsent: Vec<u8>,
    /// Whether `unsent` is the connection's own output (from
    /// `write_datagram`: handshake messages, ACKs, alerts), rather than
    /// application or 0-RTT data; `false` when it is empty. Refused as too
    /// big, such output is handed to `datagram_too_big`, which writes it
    /// again in smaller datagrams, while application data is dropped.
    pub unsent_is_protocol: bool,
    /// The plaintext of application records received and not returned
    /// yet, one entry per record, in order.
    pub received: Vec<Vec<u8>>,
    /// A server's 0-RTT data not taken yet, one entry per record, in
    /// order. Early data that shared the ClientHello's datagram may still
    /// be in the connection (`take_acceptor_early_data`).
    pub early_data: Vec<Vec<u8>>,
}

/// Lengths only: the buffers hold ciphertext and application plaintext.
impl<T: fmt::Debug, C: fmt::Debug> fmt::Debug for DriverParts<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriverParts")
            .field("transport", &self.transport)
            .field("connection", &self.connection)
            .field("clock_origin", &self.clock_origin)
            .field("unsent", &self.unsent.len())
            .field("unsent_is_protocol", &self.unsent_is_protocol)
            .field("received", &self.received.len())
            .field("early_data", &self.early_data.len())
            .finish()
    }
}
