//! [`KtlsStream`]: a socket whose records the kernel protects, and the
//! handover that makes one.

use std::fmt;
use std::io::{self, Read, Write};
use std::ops::DerefMut;
use std::os::fd::{AsFd, BorrowedFd};

use browntls_core::client::{ClientConnectionData, UnbufferedClientConnection};
use browntls_core::kernel::{KernelConnection, KernelHandoffBlocker};
use browntls_core::server::{ServerConnectionData, UnbufferedServerConnection};
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use browntls_core::{
    ClientConnection, ConnectionCommon, Error, ExtractedSecrets, ServerConnection, SideData,
};

use crate::engine::{Engine, invalid_data, option_error};
use crate::quiet_close::QuietClose;
use crate::sys;
use crate::unbuffered::{self, UnbufferedHandoffError, UnbufferedParts};

mod sealed {
    pub trait Sealed {}
    impl Sealed for browntls_core::ClientConnection {}
    impl Sealed for browntls_core::ServerConnection {}
    impl Sealed for browntls_core::client::UnbufferedClientConnection {}
    impl Sealed for browntls_core::server::UnbufferedServerConnection {}
}

/// A browntls connection that the kernel can take over once nothing of it
/// is in flight: a buffered [`ClientConnection`] or [`ServerConnection`]
/// ([`Offload`]), or an unbuffered [`UnbufferedClientConnection`] or
/// [`UnbufferedServerConnection`].
///
/// [`KtlsStream::new`] takes the buffered ones and
/// [`KtlsStream::from_unbuffered`] the unbuffered ones, each completing the
/// handshake and draining what is in flight first; `AsyncKtlsStream::new`
/// (feature `tokio`) takes any of them once nothing is in flight.
pub trait Handover: sealed::Sealed + Sized {
    /// The connection's side.
    type Data: SideData;

    /// `kernel_handoff_blocker`.
    #[doc(hidden)]
    fn handoff_blocker(&self) -> Option<KernelHandoffBlocker>;

    /// `is_handshaking`.
    #[doc(hidden)]
    fn handshaking(&self) -> bool;

    /// `max_tx_payload_len`.
    #[doc(hidden)]
    fn tx_payload_limit(&self) -> Option<u16>;

    /// `dangerous_into_kernel_connection`.
    #[doc(hidden)]
    fn into_kernel(self) -> Result<(ExtractedSecrets, KernelConnection<Self::Data>), Error>;
}

/// A buffered browntls connection that [`KtlsStream::new`] can hand to the
/// kernel: [`ClientConnection`] or [`ServerConnection`].
pub trait Offload:
    Handover + DerefMut<Target = ConnectionCommon<<Self as Handover>::Data>>
{
    /// Moves 0-RTT data a server accepted and has not read into `out`.
    #[doc(hidden)]
    fn take_early_data(&mut self, out: &mut Vec<u8>) -> io::Result<()>;
}

/// [`Handover`] for a connection type whose methods have the usual names.
macro_rules! handover {
    ($conn:ty, $data:ty) => {
        impl Handover for $conn {
            type Data = $data;

            fn handoff_blocker(&self) -> Option<KernelHandoffBlocker> {
                self.kernel_handoff_blocker()
            }

            fn handshaking(&self) -> bool {
                self.is_handshaking()
            }

            fn tx_payload_limit(&self) -> Option<u16> {
                self.max_tx_payload_len()
            }

            fn into_kernel(
                self,
            ) -> Result<(ExtractedSecrets, KernelConnection<Self::Data>), Error> {
                self.dangerous_into_kernel_connection()
            }
        }
    };
}

handover!(ClientConnection, ClientConnectionData);
handover!(ServerConnection, ServerConnectionData);
handover!(UnbufferedClientConnection, ClientConnectionData);
handover!(UnbufferedServerConnection, ServerConnectionData);

impl Offload for ClientConnection {
    fn take_early_data(&mut self, _out: &mut Vec<u8>) -> io::Result<()> {
        Ok(())
    }
}

impl Offload for ServerConnection {
    fn take_early_data(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        match self.early_data() {
            Some(mut early) => early.read_to_end(out).map(|_| ()),
            None => Ok(()),
        }
    }
}

/// Why [`KtlsStream::new`] did not hand a connection to the kernel.
pub enum HandoffError<C, S> {
    /// Nothing was given to the kernel: the connection and the socket are
    /// returned as they were, and can go on in userspace (or try again,
    /// for example after `WouldBlock` on a non-blocking socket).
    ///
    /// The socket may carry the kernel's `tls` upper layer protocol without
    /// keys, which leaves its bytes untouched.
    Refused {
        /// The connection, still usable unless `error` came from it.
        conn: C,
        /// The socket.
        socket: S,
        /// Application data the handover had already taken from the
        /// connection, to be read before anything the connection yields.
        received: Vec<u8>,
        /// What stood in the way: the kernel did not attach the `tls`
        /// upper layer protocol (no `tls` module: `ENOENT`; a peer that
        /// has already closed TCP: `ENOTCONN`), the connection cannot be
        /// offloaded (a [`KernelHandoffBlocker`] wrapped as
        /// [`io::ErrorKind::Unsupported`]), or I/O failed while the
        /// handshake was completed or the received records drained.
        error: io::Error,
    },
    /// The kernel took part of the connection's state and then failed: the
    /// connection is lost and the socket was closed.
    Failed(io::Error),
}

impl<C, S> HandoffError<C, S> {
    /// The error, dropping the connection and the socket.
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Refused { error, .. } | Self::Failed(error) => error,
        }
    }
}

impl<C, S> fmt::Debug for HandoffError<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused {
                error, received, ..
            } => f
                .debug_struct("Refused")
                .field("error", error)
                .field("received", &received.len())
                .finish_non_exhaustive(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl<C, S> fmt::Display for HandoffError<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { error, .. } => write!(f, "kernel TLS handover refused: {error}"),
            Self::Failed(error) => write!(f, "kernel TLS handover failed: {error}"),
        }
    }
}

impl<C, S> std::error::Error for HandoffError<C, S> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused { error, .. } | Self::Failed(error) => Some(error),
        }
    }
}

/// A TCP socket whose records Linux kernel TLS protects, with the browntls
/// connection that handles everything that is not application data.
///
/// Reading returns the application data the kernel decrypted; records of
/// other types are handled on the way (a TLS 1.3 KeyUpdate is answered and
/// the new keys installed, tickets are stored, `close_notify` ends the
/// stream). Writing gives the bytes to the kernel, which makes records of
/// them, and counts those records against the cipher suite's
/// confidentiality limit, refreshing the TLS 1.3 keys when it is reached.
///
/// Errors from the connection are reported as [`io::ErrorKind::InvalidData`]
/// with the [`browntls_core::Error`] inside; the connection has then sent its
/// alert and failed for good. The exceptions are
/// [`refresh_traffic_keys`](Self::refresh_traffic_keys) and
/// `request_client_auth`, which refuse what the connection does not allow
/// with the same kind and leave it as it was.
///
/// The socket may be non-blocking: `WouldBlock` then means "call again when
/// the socket is readable or writable", since a read may first have to send
/// a control record (a KeyUpdate answer) that did not fit. While the
/// control records it owes and cannot send yet take more than 64 KiB (a
/// peer that keeps asking for KeyUpdates or post-handshake authentication
/// and reads no answers), a read takes in nothing more and returns
/// `WouldBlock` until the socket has taken enough of them, although the
/// socket stays readable. So when a read returns `WouldBlock` while the
/// socket was reported readable, wait for it to be writable (not readable)
/// before reading again, or the wait returns at once. A blocking socket
/// sends them inside the read.
///
/// On non-blocking sockets (and, as the kernel's code reads, untested
/// here, on sockets with a send timeout) Linux reports a write as done
/// once the record is encrypted, even when TCP had no room for all of it,
/// and sends the rest when room appears. Shutting the socket's write side
/// or closing it before then drops what is left, and the peer sees a
/// truncated stream. [`unsent`](Self::unsent) tells how much the kernel
/// still holds: before closing such a socket, send what the stream itself
/// still holds ([`Write::flush`] until it succeeds) and wait until
/// `unsent` is zero. While it is not, wait for the socket to be writable;
/// if it is writable already, the kernel is about to send, usually within
/// microseconds, so ask again after a short pause and not in a tight loop.
/// A blocking socket without a send timeout waits inside the write and
/// needs no such care.
///
/// Known kernel limitation: Linux pauses reception when a handshake record
/// merely starts with the KeyUpdate type byte, or holds only the start of a
/// KeyUpdate. browntls then has no new keys to give, so the read fails
/// (`EKEYEXPIRED` from the kernel) and the connection is lost.
pub struct KtlsStream<S, Data> {
    socket: S,
    /// Right behind `socket`, which must be dropped first and nothing else
    /// while the signal is held: see [`QuietClose`].
    quiet_close: QuietClose,
    engine: Engine<Data>,
    /// See [`KtlsStream::early_data_len`].
    early_data_len: usize,
}

impl<S, Data> Drop for KtlsStream<S, Data> {
    fn drop(&mut self) {
        self.quiet_close.closing();
    }
}

impl<S, Data> KtlsStream<S, Data>
where
    S: AsFd,
    Data: SideData,
{
    /// Completes the handshake of `conn` over `socket` if needed, then
    /// hands the connection to the kernel.
    ///
    /// `socket` must be a connected TCP socket, and `conn` must have been
    /// made with `enable_secret_extraction` set. Before the handover the
    /// stream writes the queued records, keeps the application data already
    /// received (it is read first), and reads exactly up to the next record
    /// boundary, so that the kernel starts with a whole record.
    ///
    /// When the kernel lacks TLS support (no `tls` module), or the
    /// connection cannot be offloaded, the connection and the socket come
    /// back unharmed in [`HandoffError::Refused`]. A running kernel that
    /// lacks the suite's cipher refuses the keys only after they were taken
    /// out of the connection: that is [`HandoffError::Failed`], and the
    /// connection is lost.
    ///
    /// A refused handover can be tried again on the same socket.
    ///
    /// 0-RTT data a server accepted and had not read comes first in what
    /// the stream returns; [`Self::early_data_len`] tells how much. A
    /// client that sent 0-RTT data checks
    /// `kernel_connection().is_early_data_accepted()` afterwards, and sends
    /// the data again when the server rejected it.
    pub fn new<C>(mut conn: C, mut socket: S) -> Result<Self, HandoffError<C, S>>
    where
        C: Offload<Data = Data>,
        S: Read + Write,
    {
        if let Some(blocker) = conn.kernel_handoff_blocker()
            && !transient(blocker, conn.is_handshaking())
        {
            return Err(refused(conn, socket, Vec::new(), unsupported(blocker)));
        }
        // Checks kernel support before anything is consumed: with the
        // upper layer protocol attached but no keys, the socket passes its
        // bytes through unchanged.
        if let Err(error) = sys::set_ulp_tls(socket.as_fd()) {
            return Err(refused(conn, socket, Vec::new(), error));
        }

        let mut pending = Vec::new();
        let mut early_data_len = 0;
        while let Some(blocker) = conn.kernel_handoff_blocker() {
            let step = if transient(blocker, conn.is_handshaking()) {
                drain_step(
                    &mut conn,
                    &mut socket,
                    blocker,
                    &mut pending,
                    &mut early_data_len,
                )
            } else {
                Err(unsupported(blocker))
            };
            if let Err(error) = step {
                return Err(refused(conn, socket, pending, error));
            }
        }
        if let Err(error) = check_record_size(conn.max_tx_payload_len(), socket.as_fd()) {
            return Err(refused(conn, socket, pending, error));
        }
        match install(conn, socket.as_fd(), pending) {
            Ok(engine) => Ok(Self::with_engine(socket, engine, early_data_len)),
            Err(error) => Err(HandoffError::Failed(error)),
        }
    }

    /// Completes the handshake of the unbuffered connection `conn` over
    /// `socket` if needed, then hands the connection to the kernel.
    ///
    /// `parts` holds what the caller's driver of the connection had
    /// buffered: received TLS bytes not processed yet, encoded TLS bytes
    /// not written yet, and the plaintext (0-RTT data a server accepted,
    /// then the rest) not read yet ([`UnbufferedParts`]). A fresh
    /// connection comes with empty `parts`.
    ///
    /// `socket` must be a connected TCP socket, and `conn` must have been
    /// made with `enable_secret_extraction` set. Before the handover the
    /// stream writes the encoded records, has the connection process the
    /// received bytes (its answers to them written as well) and reads
    /// exactly up to the next record boundary, so that the kernel starts
    /// with a whole record. While the handshake is not complete it reads
    /// record by record too, and never past the record it needs.
    ///
    /// The plaintext taken on the way, after what `parts` held, is
    /// returned first by the stream's reads: 0-RTT data a server accepted
    /// and had not read in front ([`Self::early_data_len`] tells how
    /// much), then the rest.
    ///
    /// When the kernel lacks TLS support (no `tls` module), the connection
    /// cannot be offloaded, or I/O fails before the keys are installed
    /// (`WouldBlock` on a non-blocking socket included), the connection,
    /// the socket and the parts come back in
    /// [`UnbufferedHandoffError::Refused`], with what the attempt had
    /// already done recorded in the connection and the parts: the call
    /// can be made again with them. A connection that waits on a
    /// certificate status query or a client certificate URL is refused
    /// with [`io::ErrorKind::Unsupported`]: answer the query and call
    /// again. A running kernel that lacks the suite's cipher refuses the
    /// keys only after they were taken out of the connection: that is
    /// [`UnbufferedHandoffError::Failed`], and the connection is lost.
    ///
    /// A server that asked the client for a certificate after the
    /// handshake waits here for the answer, reading record by record and
    /// taking the plaintext that comes first, up to 64 KiB of it; then,
    /// or when the peer closes, the connection is refused. On a blocking
    /// socket that wait lasts until the client answers: give the socket a
    /// read timeout, or hand over before asking.
    ///
    /// A client that sent 0-RTT data checks
    /// `kernel_connection().is_early_data_accepted()` afterwards, and sends
    /// the data again when the server rejected it.
    ///
    /// The socket must not be read from or written to by anything else
    /// meanwhile: it carries the connection's records until the kernel
    /// takes over.
    pub fn from_unbuffered<C>(
        mut conn: C,
        mut socket: S,
        mut parts: UnbufferedParts,
    ) -> Result<Self, UnbufferedHandoffError<C, S>>
    where
        C: Handover<Data = Data> + DerefMut<Target = UnbufferedConnectionCommon<Data>>,
        S: Read + Write,
    {
        let refuse = |conn, socket, parts, error| UnbufferedHandoffError::Refused {
            conn,
            socket,
            parts,
            error,
        };
        if let Some(blocker) = conn.handoff_blocker()
            && permanent(blocker, conn.handshaking())
        {
            return Err(refuse(conn, socket, parts, unsupported(blocker)));
        }
        // Kernel support first, before anything is consumed: with the
        // upper layer protocol attached but no keys, the socket passes its
        // bytes through unchanged.
        if let Err(error) = sys::set_ulp_tls(socket.as_fd()) {
            return Err(refuse(conn, socket, parts, error));
        }
        if let Err(error) = unbuffered::ready(&mut conn, &mut socket, &mut parts) {
            return Err(refuse(conn, socket, parts, error));
        }
        if let Err(error) = check_record_size(conn.tx_payload_limit(), socket.as_fd()) {
            return Err(refuse(conn, socket, parts, error));
        }
        let early_data_len = parts.early_data.len();
        let received = parts.into_received();
        match install(conn, socket.as_fd(), received) {
            Ok(engine) => Ok(Self::with_engine(socket, engine, early_data_len)),
            Err(error) => Err(UnbufferedHandoffError::Failed(error)),
        }
    }

    fn with_engine(socket: S, engine: Engine<Data>, early_data_len: usize) -> Self {
        Self {
            socket,
            engine,
            quiet_close: QuietClose::default(),
            early_data_len,
        }
    }
}

impl<S: AsFd, Data: SideData> KtlsStream<S, Data> {
    /// How many outputs wait for room (tests).
    #[cfg(test)]
    pub(crate) fn waiting_len(&self) -> usize {
        self.engine.waiting_len()
    }

    /// The connection's state after the handover. It knows nothing of a
    /// failure of the socket (a stream that ended without `close_notify`,
    /// for one), which the calls of this stream report.
    pub fn kernel_connection(&self) -> &KernelConnection<Data> {
        self.engine.conn()
    }

    /// How many of the first bytes this stream returns are 0-RTT data that
    /// a server had accepted and not read when its connection was handed
    /// over. An attacker can replay that data, so a server must not act on
    /// it as on the rest: the reads of a browntls connection return it
    /// only through `early_data()`, this stream returns it first, in the
    /// order it was sent. The number is fixed at the handover and does not
    /// shrink as the data is read. Zero for a client.
    pub fn early_data_len(&self) -> usize {
        self.early_data_len
    }

    /// The socket.
    ///
    /// Bytes sent on it directly (for example with `splice`) become
    /// application data records the stream did not count: report them with
    /// [`Self::records_sent`]. For a file, [`Self::sendfile`] does the
    /// counting.
    pub fn get_ref(&self) -> &S {
        &self.socket
    }

    /// Sends up to `count` bytes of the regular file `file`, starting at
    /// `offset`, as application data with `sendfile(2)`: the kernel makes
    /// the records from the file's pages, and the bytes never pass through
    /// userspace. Returns how many bytes were sent, which is zero only at
    /// or behind the end of the file (or for a `count` of zero) and may be
    /// less than `count`: call again with the offset moved on, as with
    /// [`Write::write`]. One call sends at most 64 records' worth (a
    /// mebibyte, unless the connection sends smaller records). The file's
    /// own position is neither used nor moved.
    ///
    /// Like a write, the call first sends what the stream holds, counts
    /// the records against the cipher suite's confidentiality limit and
    /// refreshes the keys at it, and keeps [`Self::unsent`] right, which
    /// `sendfile` on [`Self::get_ref`] would not.
    ///
    /// ```no_run
    /// # fn send<S: std::os::fd::AsFd, D: browntls_core::SideData>(
    /// #     tls: &mut browntls_ktls::KtlsStream<S, D>,
    /// # ) -> std::io::Result<()> {
    /// let file = std::fs::File::open("index.html")?;
    /// let len = file.metadata()?.len();
    /// let mut offset = 0;
    /// while offset < len {
    ///     let rest = usize::try_from(len - offset).unwrap_or(usize::MAX);
    ///     match tls.sendfile(&file, offset, rest)? {
    ///         0 => break, // the file was cut short meanwhile
    ///         n => offset += n as u64,
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// On a non-blocking socket `WouldBlock` means no room, as for a
    /// write. A call that was cut short (no room on a non-blocking socket,
    /// a signal on a blocking one) may leave its last bytes in a record
    /// the kernel has not closed: they go out with what is sent next (more
    /// of the file, a write, `close_notify`), [`Self::unsent`] counts them
    /// until then, and they are lost if the stream is dropped first.
    ///
    /// The call never asks the kernel for more than the file holds behind
    /// `offset`, whatever `count` is: finding the end of a file before the
    /// count it was given, the kernel waits for TCP to take the last
    /// record even on a non-blocking socket. A file that holds less than
    /// the size it reports (cut short while it is sent, for one) can
    /// still cause that wait.
    ///
    /// `sendfile(2)` cannot be told not to raise `SIGPIPE` on a connection
    /// that is closed for sending, as this stream's writes are, and the
    /// kernel raises it even for a call that reports bytes as sent. The
    /// call holds the signal back for its thread and takes one that became
    /// pending meanwhile, so that it raises none whatever the process does
    /// with the signal; a `SIGPIPE` that was pending for the thread before
    /// stays pending, and one that something else sent to the process
    /// meanwhile may be taken along. Dropping the stream does the same
    /// around the close of its socket, when the kernel sends the records
    /// of files it still holds.
    ///
    /// That covers a socket which the stream owns and nothing else holds.
    /// The kernel sends those records when the last holder of the socket
    /// lets go of it, in that holder's thread: a borrowed, shared or
    /// duplicated socket that is closed elsewhere after sending files can
    /// raise the signal there, and so can a child process that inherited
    /// the descriptor and closes it after the stream was dropped (between
    /// `fork` and `exec` too, where close-on-exec closes it in the new
    /// program, whose `SIGPIPE` a spawned command usually has reset to
    /// terminate it). The signal is then that closer's to ignore or hold
    /// back; a process that spawns children while it sends files to peers
    /// it does not trust is better served by writes.
    ///
    /// On a connection that has failed the kernel may go on reporting
    /// bytes as sent; [`Self::unsent`] and the reads tell.
    ///
    /// The error is [`io::ErrorKind::InvalidInput`] for a `file` that is
    /// not a regular file. Where the platform's file offsets have 32 bits,
    /// a file or an `offset` of 2 GiB or more is an error as well.
    pub fn sendfile(&mut self, file: &impl AsFd, offset: u64, count: usize) -> io::Result<usize> {
        self.quiet_close.sent_file();
        self.engine
            .sendfile(self.socket.as_fd(), file.as_fd(), offset, count)
    }

    /// Reports `records` application data records sent on the socket
    /// directly, then carries out what the connection asks for (a key
    /// refresh at the confidentiality limit). Overcount when unsure: one
    /// `send` of `n` bytes without `MSG_MORE` makes at most
    /// `n.div_ceil(16384)` records.
    ///
    /// On a non-blocking socket what the socket has no room for is sent by
    /// the next write or [`Write::flush`].
    ///
    /// The stream then no longer knows what the socket was given:
    /// [`Self::unsent`] reports `Unsupported` from this call on.
    pub fn records_sent(&mut self, records: u64) -> io::Result<()> {
        self.engine.records_sent(self.socket.as_fd(), records)
    }

    /// Rotates the TLS 1.3 transmit keys and asks the peer to rotate theirs.
    ///
    /// On a non-blocking socket the KeyUpdate may wait for room; it is sent,
    /// and the new keys installed, by the next write or [`Write::flush`].
    pub fn refresh_traffic_keys(&mut self) -> io::Result<()> {
        self.engine.refresh_traffic_keys(self.socket.as_fd())
    }

    /// How many bytes of TLS records the kernel has accepted from this
    /// stream and not yet given to TCP.
    ///
    /// Zero means that everything the kernel accepted so far, control
    /// records included, is in TCP's hands, which delivers it or reports a
    /// failure as for any socket: the write side can then be shut, or the
    /// socket closed, without cutting the stream short. A control record
    /// the socket had no room for at all (`WouldBlock` from
    /// [`Self::send_close_notify`] or [`Write::flush`]) is still with the
    /// stream and not counted here. On a blocking socket without a send
    /// timeout this is zero after every call. On other sockets the kernel
    /// sends what is left when TCP has room (see the type's
    /// documentation for how to wait). The number may be reported higher
    /// than it is when acknowledgements kept arriving while it was read,
    /// never lower.
    ///
    /// It is worked out from two counters the kernel keeps (the records it
    /// has made and the bytes TCP has taken) and the plaintext this stream
    /// handed over. The error is [`io::ErrorKind::Unsupported`] when the
    /// stream has no such count: the counters could not be read at the
    /// handover, or bytes were sent on the socket directly
    /// ([`Self::records_sent`]). Any other error means the counters cannot
    /// be read or do not fit together, as after the write side was shut
    /// (TCP counts the FIN).
    pub fn unsent(&self) -> io::Result<u64> {
        let backlog = self.engine.backlog(self.socket.as_fd())?;
        Ok(backlog.unsent)
    }

    /// Tells the kernel whether to expect the peer's TLS 1.3 records to be
    /// unpadded (`TLS_RX_EXPECT_NO_PAD`; off after the handover). Setting
    /// it takes Linux 7.2 or later.
    ///
    /// A TLS 1.3 record may end in padding, which hides its content type
    /// and the length of its data until it is decrypted, so the kernel
    /// decrypts into a buffer of its own and copies the data out. With
    /// this set it decrypts straight into the buffer of a read that has
    /// room for the whole record. A record that turns out to be padded, or
    /// not application data, is decrypted a second time the usual way, so
    /// the peer decides how often the work is done twice: set it only for
    /// peers trusted not to exploit that. browntls and the Linux kernel
    /// never pad the records they send. The kernel counts the second
    /// decryptions (`TlsDecryptRetry` and `TlsRxNoPadViolation` in
    /// `/proc/net/tls_stat`).
    ///
    /// The kernel has had the option since Linux 6.0, but before 7.2 it
    /// copies the second decryption to the wrong place in the reader's
    /// buffer, so that a peer that pads corrupts what the application
    /// reads. The stream therefore refuses to set it on a kernel whose
    /// release (as `uname` gives it) is older, including an older kernel
    /// that was given the correction. The release is all it can go by: a
    /// kernel built from a 7.2 pre-release source under a release that
    /// does not say so is taken for 7.2.
    ///
    /// While it is set, a read zeroes its buffer for up to a record's
    /// length behind the bytes it returns, and from the buffer's start
    /// when the kernel was asked and the read returns an error
    /// (`WouldBlock` included): the kernel's first attempt may have left
    /// plaintext there that is not application data.
    ///
    /// Setting it fails with [`io::ErrorKind::Unsupported`] on a kernel
    /// before 7.2 (a release candidate of 7.2 counts as one: the
    /// correction came with the last of them), and for TLS 1.2, whose
    /// records have no padding and are decrypted into the reader's buffer
    /// as they are. Taking it back where this stream did not set it is no
    /// error and does nothing: the stream knows only of what it set, not
    /// of an option set on the descriptor behind its back, after which
    /// its reads zero nothing.
    pub fn set_rx_expect_no_pad(&mut self, expect: bool) -> io::Result<()> {
        self.engine
            .set_rx_expect_no_pad(self.socket.as_fd(), expect)
    }

    /// Whether the kernel expects unpadded records
    /// ([`Self::set_rx_expect_no_pad`]). The error is
    /// [`io::ErrorKind::Unsupported`] for TLS 1.2 and when the kernel
    /// lacks the option (it came with Linux 6.0).
    pub fn rx_expect_no_pad(&self) -> io::Result<bool> {
        self.engine.rx_expect_no_pad(self.socket.as_fd())
    }

    /// Lets a network device that encrypts the records itself (kernel TLS
    /// device offload) send the pages of a file given to `sendfile`
    /// without the kernel copying them first (`TLS_TX_ZEROCOPY_RO`, Linux
    /// 5.19; off after the handover).
    ///
    /// The file must then not change until the peer has acknowledged its
    /// bytes: a retransmission would carry the changed bytes, and the
    /// peer, finding a record that does not authenticate, ends the
    /// connection. Where the kernel encrypts in software (no such device)
    /// the option is accepted and changes nothing: the ciphertext goes to
    /// pages of the kernel's own either way. The error is
    /// [`io::ErrorKind::Unsupported`] when the kernel lacks the option.
    pub fn set_tx_zerocopy_sendfile(&mut self, enable: bool) -> io::Result<()> {
        sys::set_tx_zerocopy_ro(self.socket.as_fd(), enable).map_err(option_error)
    }

    /// Whether `sendfile` may skip the kernel's copy
    /// ([`Self::set_tx_zerocopy_sendfile`]).
    pub fn tx_zerocopy_sendfile(&self) -> io::Result<bool> {
        sys::tx_zerocopy_ro(self.socket.as_fd()).map_err(option_error)
    }

    /// Sends `close_notify`; nothing can be written afterwards. The socket
    /// stays open for reading the rest of the peer's data. `WouldBlock`
    /// means it waits for room: call [`Write::flush`] until it succeeds.
    pub fn send_close_notify(&mut self) -> io::Result<()> {
        self.engine.queue_close_notify()?;
        self.engine.flush_outputs(self.socket.as_fd())
    }
}

crate::post_handshake::post_handshake_methods!(KtlsStream, S: AsFd);

impl<S: AsFd, Data: SideData> Read for KtlsStream<S, Data> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.engine.read(self.socket.as_fd(), buf)
    }
}

impl<S: AsFd, Data: SideData> Write for KtlsStream<S, Data> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.engine.write(self.socket.as_fd(), buf)
    }

    /// Sends what waits, including a fatal alert after a failure.
    fn flush(&mut self) -> io::Result<()> {
        self.engine.flush(self.socket.as_fd())
    }
}

impl<S: AsFd, Data> AsFd for KtlsStream<S, Data> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl<S, Data> fmt::Debug for KtlsStream<S, Data> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KtlsStream")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

/// Refuses a connection that must send smaller records (a peer's
/// `record_size_limit`, or the configured `max_fragment_size`) than the
/// kernel can be told to make: `TLS_TX_MAX_PAYLOAD_LEN` needs Linux 6.19.
/// Asked with the upper layer protocol attached and before any key is set,
/// while a refusal still leaves the connection usable.
pub(crate) fn check_record_size(
    max_tx_payload_len: Option<u16>,
    fd: BorrowedFd<'_>,
) -> io::Result<()> {
    if max_tx_payload_len.is_none() || sys::has_tx_max_payload_len(fd)? {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "records below the protocol maximum need TLS_TX_MAX_PAYLOAD_LEN (Linux 6.19)",
    ))
}

/// Hands `conn`, which has nothing in flight, to the kernel socket `fd`
/// (with the upper layer protocol attached). A failure leaves the
/// connection lost: the kernel may have taken part of its state.
pub(crate) fn install<C: Handover>(
    conn: C,
    fd: BorrowedFd<'_>,
    received: Vec<u8>,
) -> io::Result<Engine<C::Data>> {
    let (secrets, conn) = conn.into_kernel().map_err(io::Error::other)?;
    Engine::install(conn, secrets, received, fd)
}

/// Whether driving a connection or stream on cannot clear `blocker`.
pub(crate) fn permanent(blocker: KernelHandoffBlocker, handshaking: bool) -> bool {
    match blocker {
        KernelHandoffBlocker::HandshakeIncomplete => !handshaking,
        KernelHandoffBlocker::SecretExtractionDisabled
        | KernelHandoffBlocker::Quic
        | KernelHandoffBlocker::UnsupportedCipherSuite
        | KernelHandoffBlocker::Closed
        | KernelHandoffBlocker::FragmentTooSmall
        | KernelHandoffBlocker::ReceiveRecordSizeLimit => true,
        _ => false,
    }
}

/// Whether driving the connection on can clear `blocker`, for a connection
/// that is `handshaking` or not.
pub(crate) fn transient(blocker: KernelHandoffBlocker, handshaking: bool) -> bool {
    match blocker {
        KernelHandoffBlocker::HandshakeIncomplete => handshaking,
        KernelHandoffBlocker::UnreadPlaintext
        | KernelHandoffBlocker::UnprocessedInput
        | KernelHandoffBlocker::UnsentRecords => true,
        _ => false,
    }
}

/// One step towards a handover: completes the handshake, writes the queued
/// records, takes the received plaintext, or reads up to a record boundary.
fn drain_step<C, S>(
    conn: &mut C,
    socket: &mut S,
    blocker: KernelHandoffBlocker,
    pending: &mut Vec<u8>,
    early_data_len: &mut usize,
) -> io::Result<()>
where
    C: Offload,
    S: Read + Write,
{
    match blocker {
        KernelHandoffBlocker::HandshakeIncomplete => {
            let (read, written) = conn.complete_io(socket)?;
            if read == 0 && written == 0 && conn.is_handshaking() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        KernelHandoffBlocker::UnsentRecords => {
            if conn.write_tls(socket)? == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        KernelHandoffBlocker::UnreadPlaintext => {
            // 0-RTT data goes in front of the rest, as it was sent first,
            // and is kept even when taking it failed part of the way.
            let mut early = Vec::new();
            let result = conn.take_early_data(&mut early);
            let at = *early_data_len;
            *early_data_len += early.len();
            pending.splice(at..at, early);
            result?;
            let mut chunk = [0u8; 4096];
            loop {
                match conn.reader().read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Err(err),
                }
            }
        }
        KernelHandoffBlocker::UnprocessedInput => {
            let state = conn.process_new_packets().map_err(invalid_data)?;
            if conn.kernel_handoff_blocker() != Some(blocker) {
                return Ok(());
            }
            if state.peer_has_closed() {
                // Processing stops at the peer's close_notify: what follows
                // it, whole or in part, would stay unprocessed for good.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "data follows the peer's close_notify",
                ));
            }
            let missing = conn.bytes_to_record_boundary();
            if missing == 0 {
                // Whole records that processing left in place.
                return Err(unsupported(blocker));
            }
            // Exactly the rest of the record: what follows is the kernel's.
            // The next step processes it.
            let mut limited = Read::take(&mut *socket, missing as u64);
            if conn.read_tls(&mut limited)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        other => return Err(unsupported(other)),
    }
    Ok(())
}

pub(crate) fn refused<C, S>(
    conn: C,
    socket: S,
    received: Vec<u8>,
    error: io::Error,
) -> HandoffError<C, S> {
    HandoffError::Refused {
        conn,
        socket,
        received,
        error,
    }
}

pub(crate) fn unsupported(blocker: KernelHandoffBlocker) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, blocker.to_string())
}
