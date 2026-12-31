//! Streams over `browntls-core`'s unbuffered connection API
//! ([`browntls_core::unbuffered`]): records are decrypted where the transport
//! put them and encrypted straight into the bytes the transport is given.
//!
//! [`TlsConnector`] and [`TlsAcceptor`] here are used like the ones at the
//! crate root, and return a [`TlsStream`] over an
//! [`UnbufferedClientConnection`] or an [`UnbufferedServerConnection`]
//! ([`ClientTlsStream`], [`ServerTlsStream`]):
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use browntls_tokio::browntls::pki_types::ServerName;
//! use browntls_tokio::browntls::ClientConfig;
//! use browntls_tokio::unbuffered::TlsConnector;
//! use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
//! use tokio::net::TcpStream;
//!
//! # async fn run(config: Arc<ClientConfig>) -> std::io::Result<()> {
//! let tcp = TcpStream::connect("example.com:443").await?;
//! let name = ServerName::try_from("example.com").expect("valid DNS name");
//! let mut tls = TlsConnector::from(config).connect(name, tcp).await?;
//!
//! tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await?;
//! tls.flush().await?;
//! // The plaintext of one record, borrowed from the receive buffer.
//! let record = tls.fill_buf().await?;
//! let len = record.len();
//! tls.consume(len);
//! # Ok(())
//! # }
//! ```
//!
//! # What differs from the streams at the crate root
//!
//! The streams at the crate root keep each connection's records in the
//! queues of a buffered [`ClientConnection`](browntls_core::ClientConnection)
//! or [`ServerConnection`](browntls_core::ServerConnection): the plaintext of a
//! received record is copied out of the connection's receive buffer into
//! an allocation of its own, which [`AsyncBufRead`] lends and
//! [`AsyncRead`] copies into the caller's buffer. Here the stream owns two
//! buffers and the connection none:
//!
//! * **Reading.** TLS bytes are read from the transport into one receive
//!   buffer of 18 437 bytes (the largest record), allocated at the first
//!   read. Each record is decrypted in place. [`AsyncBufRead`] lends that
//!   plaintext, one record per `fill_buf`, with no copy; [`AsyncRead`]
//!   copies it once, into the caller's buffer. (The received start of a
//!   record, still encrypted, moves to the front of the buffer when the
//!   rest of it would not fit behind it.)
//! * **Writing.** A write encrypts up to 65 536 bytes (four records of the
//!   largest size) into the outgoing buffer and hands it to the transport
//!   as far as the transport takes it without waiting. The next write
//!   waits until the transport took all of it, so the outgoing buffer
//!   holds the records of one write at most, besides the answers below; it
//!   grows to what that takes and is reused. A vectored write of several
//!   small slices gathers up to 16 384 bytes of them into one record.
//! * **Answers to the peer.** As at the crate root, a read writes the
//!   KeyUpdate answer, post-handshake authentication response or alert its
//!   input calls for at once, as far as the transport takes it. While more
//!   than 16 KiB of such records wait for the transport, reads take no more
//!   input.
//! * **The connection.** [`TlsStream::get_ref`] gives an unbuffered
//!   connection: the negotiated parameters, exporters and status accessors
//!   are there, the buffered connection's reader, writer and I/O methods are
//!   not. [`TlsStream::into_parts`] returns the buffers too, to go on with
//!   [`process_tls_records`] by hand. [`TlsStream::into_kernel_handoff`]
//!   empties them and readies the connection for the kernel, as for the
//!   streams at the crate root ([`crate::kernel`]). One generic
//!   [`TlsStream`] serves both sides; there is no enum over a client and a
//!   server stream.
//! * **0-RTT.** A client can opt into early writes with
//!   [`TlsConnector::early_data`]. It uses the same resend policy and
//!   acknowledgement as the buffered client. A server that accepts early
//!   data keeps it apart from ordinary reads, in [`TlsStream::early_data`].
//!   With [`TlsAcceptor::early_data`] the server's stream is returned before
//!   the client's Finished when the connection accepted early data:
//!   [`TlsStream::early_data_reader`] reads the early data as it arrives,
//!   and with `ServerConfig::send_half_rtt_data` writes go out at once, as
//!   0.5-RTT data. Early data is replayable; see
//!   [`TlsAcceptor::early_data`].
//!
//! Flushing, closing and errors are as described at the
//! [crate root](crate). [`TlsStream::into_split`] splits either stream
//! into halves of this crate ([`ReadHalf`], [`WriteHalf`]) that keep its
//! early-data state: a client's halves its early-data outcome, a server's
//! read half the early data ([`ReadHalf::early_data_reader`]), also in the
//! early phase. [`tokio::io::split`] works too. With the `coop` feature
//! the streams, their early-data readers, the handshake futures and
//! [`LazyConfigAcceptor`] take part in Tokio's cooperative scheduling as
//! at the [crate root](crate#cooperative-scheduling).
//!
//! [`tokio::io::split`]: https://docs.rs/tokio/1/tokio/io/fn.split.html
//! [`process_tls_records`]: browntls_core::unbuffered::UnbufferedConnectionCommon::process_tls_records
//! [`UnbufferedClientConnection`]: browntls_core::client::UnbufferedClientConnection
//! [`UnbufferedServerConnection`]: browntls_core::server::UnbufferedServerConnection

use std::fmt;
use std::io;
use std::ops::DerefMut;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use browntls_core::SideData;
use browntls_core::client::UnbufferedClientConnection;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use crate::client_early::{EarlyDataOutcome, EarlyResult};
use crate::common::{PeerRevocation, TlsState, coop};
use crate::pool::turn::{Operation, QueryTurn};
use crate::pool::{SmartContextPool, SmartQueryPool};
use crate::split::{self, ReadHalf, WriteHalf};

mod buffers;
mod driver;
mod early_reader;
mod handshake;
mod lazy;

use buffers::{EarlyData, Incoming, Outgoing};
pub use early_reader::{EarlyDataReader, SplitEarlyDataReader};
pub use handshake::{
    Accept, Connect, FallibleAccept, FallibleConnect, TlsAcceptor, TlsConnector,
    TlsConnectorWithAlpn,
};
pub use lazy::{LazyConfigAcceptor, StartHandshake};

/// A TLS connection over a transport `IO`, driven through the unbuffered
/// connection `C`; see the [module documentation](self).
///
/// Reads and writes plaintext; [`AsyncWriteExt::shutdown`] sends
/// `close_notify` and shuts the transport's write side. Records the
/// transport did not take at once wait in the stream until a later write or
/// [`AsyncWriteExt::flush`].
///
/// [`AsyncWriteExt::shutdown`]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
/// [`AsyncWriteExt::flush`]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.flush
pub struct TlsStream<IO, C> {
    io: IO,
    conn: C,
    /// Received TLS bytes, and the plaintext of the record decrypted last.
    incoming: Incoming,
    /// Encoded TLS bytes the transport has not taken yet.
    outgoing: Outgoing,
    /// 0-RTT data a server accepted, not taken yet.
    early_data: EarlyData,
    /// An opt-in server early phase: the stream was handed out before its
    /// handshake completed, to read early data and answer it.
    server_early: Option<driver::ServerEarly<C>>,
    /// An opt-in client early write phase and its durable result.
    client_early: Option<driver::ClientEarly<C>>,
    client_early_result: EarlyResult,
    /// Scratch space of vectored writes; empty between them.
    gather: Vec<u8>,
    state: TlsState,
    /// TLS bytes reached the transport and were not flushed yet.
    need_flush: bool,
    /// The handshake failed; its alert is on its way out.
    handshake_failure: Option<io::Error>,
    /// A read error met after a read already returned bytes.
    deferred_error: Option<io::Error>,
    /// A write error met after plaintext was accepted, reported by the
    /// next nonempty write, flush, shutdown or kernel handoff.
    deferred_write_error: Option<io::Error>,
    /// The waker of the last write, flush or shutdown that returned
    /// `Pending`. A read that writes to the transport (to answer the peer)
    /// may take over the transport's write-readiness registration, so it
    /// registers this waker too and wakes it when it moved bytes.
    write_waker: Option<Waker>,
    /// The waker of a read waiting for the transport to take records it
    /// owes the peer. A write, flush or shutdown may take over the
    /// transport's write-readiness registration and write those bytes
    /// itself, so it wakes this waker when it moved bytes or failed.
    read_waker: Option<Waker>,
    /// A read encoded records the peer may be waiting for, and they may not
    /// all be written and flushed yet: later reads go on with that.
    answering: bool,
    /// How many bytes of records the connection queued by itself were
    /// encoded since the outgoing buffer was last empty or took a write.
    control_bytes: usize,
    /// The poll in progress wrote TLS bytes to the transport.
    moved: bool,
    /// The poll in progress read from the transport: every further read
    /// of that poll takes a unit of the task's cooperative budget.
    read_before: bool,
    /// The answers to the connection's certificate status queries.
    revocation: PeerRevocation,
    /// The turns of reads and writes in a query pool, if the stream has
    /// one.
    query: QueryTurn,
    /// A server stream: once a TLS 1.3 handshake is complete, the records
    /// it left queued (the tickets) need not be out before the stream is
    /// returned.
    server: bool,
}

/// A [`TlsStream`] from [`TlsConnector`].
pub type ClientTlsStream<IO> = TlsStream<IO, UnbufferedClientConnection>;

/// A [`TlsStream`] from [`TlsAcceptor`].
pub type ServerTlsStream<IO> = TlsStream<IO, UnbufferedServerConnection>;

impl<IO, C> TlsStream<IO, C> {
    /// A stream about to handshake; `incoming` holds what was received
    /// before the connection existed.
    fn new(io: IO, conn: C, incoming: Incoming, revocation: PeerRevocation) -> Self {
        Self {
            io,
            conn,
            incoming,
            outgoing: Outgoing::new(),
            early_data: EarlyData::default(),
            server_early: None,
            client_early: None,
            client_early_result: EarlyResult::default(),
            gather: Vec::new(),
            state: TlsState::Stream,
            need_flush: false,
            handshake_failure: None,
            deferred_error: None,
            deferred_write_error: None,
            write_waker: None,
            read_waker: None,
            answering: false,
            control_bytes: 0,
            moved: false,
            read_before: false,
            revocation,
            query: QueryTurn::default(),
            server: false,
        }
    }

    /// [`Self::new`] for a server stream.
    fn new_server(io: IO, conn: C, incoming: Incoming, revocation: PeerRevocation) -> Self {
        Self {
            server: true,
            ..Self::new(io, conn, incoming, revocation)
        }
    }

    fn check_write_error(&mut self) -> io::Result<()> {
        match self.deferred_write_error.take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Borrows the record buffers from `pool` from now on.
    fn lend_from(&mut self, pool: Option<&SmartContextPool>) {
        self.incoming.lend_from(pool.cloned());
        self.outgoing.lend_from(pool.cloned());
    }

    /// The transport and the connection.
    pub fn get_ref(&self) -> (&IO, &C) {
        (&self.io, &self.conn)
    }

    /// The transport and the connection.
    ///
    /// Reading from or writing to the transport directly corrupts the TLS
    /// stream, and so does giving the connection received bytes
    /// (`process_tls_records` with input) or encoding the records it has
    /// queued (`EncodeTlsData::encode`): the stream holds bytes of both.
    ///
    /// What a call queues on the connection (a server's
    /// `request_client_auth`, say) is sent by the next write or flush. For a
    /// KeyUpdate use [`Self::refresh_traffic_keys`]. `process_tls_records(&mut
    /// [])`, with no input, decrypts nothing and is the way to the
    /// connection's `WriteTraffic`; when it returns another state, drop
    /// that: the stream handles it.
    pub fn get_mut(&mut self) -> (&mut IO, &mut C) {
        (&mut self.io, &mut self.conn)
    }

    /// The transport and the connection, ending the stream.
    ///
    /// Drops what the stream buffered: plaintext not read yet, TLS bytes
    /// received and not processed, TLS bytes not written, and errors kept
    /// for a later operation. Use [`Self::into_parts`] to keep the bytes.
    pub fn into_inner(self) -> (IO, C) {
        (self.io, self.conn)
    }

    /// Takes the stream apart without losing what it buffered.
    ///
    /// Settle client early data and flush the stream first; the flush also
    /// completes the handshake of a server stream returned before it (see
    /// [`TlsAcceptor::early_data`]), whose early phase, with a failure it
    /// recorded, is not kept. The adapter's pending resend state and
    /// deferred read or write errors are dropped. Flush successfully first
    /// to surface a retained write error and deliver queued records.
    /// TLS bytes already written to the transport are not
    /// flushed here. After the peer closes and reads return EOF, the
    /// connection reports `WriteTraffic` or `Closed`.
    pub fn into_parts(self) -> StreamParts<IO, C> {
        let (plaintext, incoming_tls) = self.incoming.into_parts();
        StreamParts {
            io: self.io,
            connection: self.conn,
            plaintext,
            incoming_tls,
            outgoing_tls: self.outgoing.into_unsent(),
            early_data: self.early_data.into_unread(),
            early_data_outcome: self.client_early_result.outcome,
        }
    }
}

impl<IO, C> TlsStream<IO, C> {
    /// Splits the stream into a read half and a write half that two tasks
    /// can use at the same time; [`ReadHalf::reunite`] puts them back
    /// together.
    ///
    /// The halves share the stream and take turns with it, one poll at a
    /// time, as the halves of the streams at the [crate root](crate) do.
    /// Neither ever blocks its thread for the other: a half that finds the
    /// other's poll in progress returns `Pending` and is woken when that
    /// poll ends. [`ReadHalf::with_stream`] and [`WriteHalf::with_stream`]
    /// reach the stream's own methods in between.
    ///
    /// The halves keep the stream's early-data state:
    ///
    /// * A client's halves report the local early-data outcome, and the
    ///   write half settles and acknowledges it
    ///   ([`WriteHalf::finish_early_data`],
    ///   [`WriteHalf::acknowledge_rejected_early_data`]).
    /// * A server stream may be split in its early phase, returned before
    ///   the client's Finished (see [`TlsAcceptor::early_data`]): the read
    ///   half reads the early data as it arrives with
    ///   [`ReadHalf::early_data_reader`], and the write half's writes go
    ///   out as 0.5-RTT data when `ServerConfig::send_half_rtt_data` is
    ///   set. An ordinary read of the read half, and a flush of the write
    ///   half, complete the handshake first, as on the whole stream.
    ///
    /// Both sides' write halves send KeyUpdates
    /// ([`WriteHalf::refresh_traffic_keys`]).
    pub fn into_split(self) -> (ReadHalf<Self>, WriteHalf<Self>) {
        split::split(self)
    }

    /// Puts the stream's reads and writes in a query pool with a priority,
    /// or takes them out of their pool with `None`. An operation waiting
    /// for its turn gives up its place. See [`crate::pool`].
    pub fn set_query_pool(&mut self, pool: Option<(SmartQueryPool, i64)>) {
        self.query.set(pool);
    }

    /// The priority of the stream in its query pool, `None` without one.
    pub fn query_priority(&self) -> Option<i64> {
        self.query.priority()
    }

    /// Changes the priority of the stream in its query pool: `false`, with
    /// nothing changed, when it has none. An operation waiting for its turn
    /// waits again with the new priority.
    pub fn set_query_priority(&mut self, priority: i64) -> bool {
        self.query.set_priority(priority)
    }
}

impl<IO> TlsStream<IO, UnbufferedClientConnection> {
    /// Returns the local early-data outcome without consuming it.
    pub fn early_data_outcome(&self) -> EarlyDataOutcome {
        self.client_early_result.outcome
    }

    /// Acknowledges unresent early data, returning its byte count once.
    ///
    /// Subsequent writes may proceed. The caller decides what to send.
    pub fn acknowledge_rejected_early_data(&mut self) -> Option<usize> {
        self.client_early_result.acknowledge()
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Updates our TLS 1.3 traffic key and asks the peer to update its own
    /// (a KeyUpdate with `update_requested`, RFC 9846 §4.7.3), then
    /// flushes the stream.
    ///
    /// Data written before goes out under the old key, data written after
    /// under the new one. The peer answers when it reads the request, and
    /// this stream's reads take the answer in. While an earlier request is
    /// not answered, the KeyUpdate updates our key only and asks nothing.
    ///
    /// The operation completes a handshake still in progress first, as a
    /// flush does: the early phase of a client that wrote 0-RTT data, or of
    /// a server stream returned before its handshake completed. A
    /// certificate status query the connection waits on is answered first.
    ///
    /// Fails as a flush would: with the failure an early phase kept, with
    /// [`EarlyDataNotResent`](crate::EarlyDataNotResent) while rejected
    /// early data is not acknowledged, with the error of a write after
    /// [shutdown], and with the transport's errors. Besides, it fails with
    /// [`io::ErrorKind::Unsupported`] on a TLS 1.2 connection, which has no
    /// KeyUpdate, and with [`io::ErrorKind::InvalidData`] when the
    /// connection refuses (it sent as many KeyUpdates as it allows, or
    /// failed).
    ///
    /// Dropping the future once the KeyUpdate is queued leaves it to the
    /// next write or flush.
    ///
    /// [shutdown]: https://docs.rs/tokio/1/tokio/io/trait.AsyncWriteExt.html#method.shutdown
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_queue_key_update(cx)).await?;
        std::future::poll_fn(|cx| self.poll_flush_op(cx)).await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TlsStream<IO, UnbufferedClientConnection> {
    /// Completes the early phase and returns its outcome. A rejected
    /// outcome leaves the stream usable after acknowledgement.
    pub async fn finish_early_data(&mut self) -> io::Result<EarlyDataOutcome> {
        std::future::poll_fn(|cx| self.poll_early_data_outcome(cx)).await
    }
}

impl<IO> ReadHalf<ClientTlsStream<IO>> {
    /// Returns the shared stream's local early-data outcome.
    pub async fn early_data_outcome(&mut self) -> io::Result<EarlyDataOutcome> {
        self.inspect(TlsStream::early_data_outcome).await
    }
}

impl<IO> WriteHalf<ClientTlsStream<IO>> {
    /// Returns the shared stream's local early-data outcome.
    pub async fn early_data_outcome(&mut self) -> io::Result<EarlyDataOutcome> {
        self.inspect(|stream| stream.early_data_outcome()).await
    }

    /// Acknowledges unresent early data on the shared stream.
    pub async fn acknowledge_rejected_early_data(&mut self) -> io::Result<Option<usize>> {
        self.inspect(TlsStream::acknowledge_rejected_early_data)
            .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WriteHalf<ClientTlsStream<IO>> {
    /// Completes the shared stream's early phase and returns its outcome.
    pub async fn finish_early_data(&mut self) -> io::Result<EarlyDataOutcome> {
        self.drive(TlsStream::poll_early_data_outcome).await
    }
}

impl<IO, C, D> WriteHalf<TlsStream<IO, C>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Sends a KeyUpdate on the shared stream and flushes it; see
    /// [`TlsStream::refresh_traffic_keys`].
    pub async fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.drive(TlsStream::poll_queue_key_update).await?;
        self.drive(TlsStream::poll_flush_op).await
    }
}

impl<IO> TlsStream<IO, UnbufferedServerConnection> {
    /// The 0-RTT ("early") data the client sent and the server accepted,
    /// not read or taken yet; empty when there was none. On a stream
    /// returned before its handshake completed (see
    /// [`TlsAcceptor::early_data`]) it is what has arrived so far: read it as
    /// it arrives with [`Self::early_data_reader`].
    ///
    /// Early data is **replayable** by an attacker: act on it only where
    /// repeating the request is harmless. It is kept apart from the data
    /// reads return for that reason. A server accepts at most
    /// [`ServerConfig::max_early_data_size`] bytes of it (none by default).
    ///
    /// [`ServerConfig::max_early_data_size`]: browntls_core::ServerConfig::max_early_data_size
    pub fn early_data(&self) -> &[u8] {
        self.early_data.unread()
    }

    /// Takes the accepted 0-RTT data out; see [`Self::early_data`].
    pub fn take_early_data(&mut self) -> Vec<u8> {
        self.early_data.take()
    }
}

/// Lengths and state only: the buffers hold application plaintext.
impl<IO: fmt::Debug, C: fmt::Debug> fmt::Debug for TlsStream<IO, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("io", &self.io)
            .field("conn", &self.conn)
            .field("incoming", &self.incoming)
            .field("outgoing", &self.outgoing)
            .field("early_data", &self.early_data.unread().len())
            .field("early_phase", &self.server_early.is_some())
            .field("early_data_outcome", &self.client_early_result.outcome)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// What [`TlsStream::into_parts`] returns: the transport, the connection,
/// and the bytes the stream had buffered. Adapter errors are not retained;
/// see [`TlsStream::into_parts`].
#[non_exhaustive]
pub struct StreamParts<IO, C> {
    /// The transport.
    pub io: IO,
    /// The connection.
    pub connection: C,
    /// Application data received and decrypted, and not read yet.
    pub plaintext: Vec<u8>,
    /// TLS bytes received from the transport and not processed yet: the
    /// front of what the next `process_tls_records` call is given. A
    /// connection handed to the kernel must have none.
    pub incoming_tls: Vec<u8>,
    /// TLS bytes encoded and not written yet: they go to the transport
    /// before anything else the connection sends.
    pub outgoing_tls: Vec<u8>,
    /// 0-RTT data a server accepted and that was not read or taken; see
    /// [`TlsStream::early_data`].
    pub early_data: Vec<u8>,
    /// The local client early-data outcome, if any.
    pub early_data_outcome: EarlyDataOutcome,
}

/// Lengths only: the buffers hold application plaintext.
impl<IO: fmt::Debug, C: fmt::Debug> fmt::Debug for StreamParts<IO, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamParts")
            .field("io", &self.io)
            .field("connection", &self.connection)
            .field("plaintext", &self.plaintext.len())
            .field("incoming_tls", &self.incoming_tls.len())
            .field("outgoing_tls", &self.outgoing_tls.len())
            .field("early_data", &self.early_data.len())
            .finish()
    }
}

impl<IO, C, D> AsyncRead for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    /// Copies plaintext into `buf`, then keeps filling while more is ready
    /// without waiting. An error met after some bytes were copied is kept
    /// and returned by the next read.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut()
            .budgeted(cx, |this, cx| this.read_plaintext(cx, buf))
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    /// [`AsyncRead::poll_read`] within the task's budget.
    fn read_plaintext(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        if let Some(err) = this.deferred_error.take() {
            return Poll::Ready(Err(err));
        }
        let _turn = ready!(this.query.poll(cx, Operation::Read))?;
        let mut copied = false;
        while buf.remaining() > 0 {
            match this.poll_fill(cx) {
                Poll::Ready(Ok(())) => {
                    let chunk = this.incoming.plaintext();
                    if chunk.is_empty() {
                        break;
                    }
                    let len = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..len]);
                    this.incoming.consume(len);
                    copied = true;
                }
                Poll::Ready(Err(err)) if copied => {
                    this.deferred_error = Some(err);
                    break;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if copied => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO, C, D> AsyncBufRead for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    /// The plaintext of the record received last that was not consumed
    /// yet, in the receive buffer; empty at the end of the stream.
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        this.begin_poll();
        ready!(coop::poll_budget(cx));
        let poll = match this.deferred_error.take() {
            Some(err) => Poll::Ready(Err(err)),
            None => match this.query.poll(cx, Operation::Read) {
                Poll::Ready(Ok(_turn)) => this.poll_fill(cx),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            },
        };
        ready!(coop::spend_if_ready(cx, poll))?;
        Poll::Ready(Ok(this.incoming.plaintext()))
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        self.incoming.consume(amt);
    }
}

impl<IO, C, D> AsyncWrite for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>> + Unpin,
    D: SideData,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            // Moves nothing, as at the crate root: outside the budget.
            this.begin_poll();
            return this.poll_write_plain(cx, buf);
        }
        this.budgeted(cx, |this, cx| {
            this.check_write_error()?;
            let _turn = ready!(this.query.poll(cx, Operation::Write))?;
            this.poll_write_plain(cx, buf)
        })
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|buf| buf.is_empty()) {
            this.begin_poll();
            return this.poll_write_slices(cx, bufs);
        }
        this.budgeted(cx, |this, cx| {
            this.check_write_error()?;
            let _turn = ready!(this.query.poll(cx, Operation::Write))?;
            this.poll_write_slices(cx, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_op(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().budgeted(cx, Self::poll_shutdown_all)
    }
}

/// File descriptor and socket access to the transport, for socket options.
/// Reading or writing through it corrupts the TLS stream.
#[cfg(unix)]
mod os {
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};

    use super::TlsStream;

    impl<IO: AsRawFd, C> AsRawFd for TlsStream<IO, C> {
        fn as_raw_fd(&self) -> RawFd {
            self.io.as_raw_fd()
        }
    }

    impl<IO: AsFd, C> AsFd for TlsStream<IO, C> {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.io.as_fd()
        }
    }
}

/// Socket access to the transport, for socket options. Reading or writing
/// through it corrupts the TLS stream.
#[cfg(windows)]
mod os {
    use std::os::windows::io::{AsRawSocket, AsSocket, BorrowedSocket, RawSocket};

    use super::TlsStream;

    impl<IO: AsRawSocket, C> AsRawSocket for TlsStream<IO, C> {
        fn as_raw_socket(&self) -> RawSocket {
            self.io.as_raw_socket()
        }
    }

    impl<IO: AsSocket, C> AsSocket for TlsStream<IO, C> {
        fn as_socket(&self) -> BorrowedSocket<'_> {
            self.io.as_socket()
        }
    }
}
