//! [`RoutedUnbuffered`]: a connection of `browntls-core`'s unbuffered API
//! left where the routing places it, the counterpart of
//! [`RoutedStream`](super::RoutedStream) for connections whose driver is
//! the application's own.

use std::fmt;
use std::io::{self, Read, Write};
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsFd, BorrowedFd};

use browntls_core::CommonState;
use browntls_core::crypto::native::accel::load::kernel::{self, Place};
use browntls_core::unbuffered::UnbufferedConnectionCommon;

use crate::meter::{Meter, Timing, records_of};
use crate::stream::{Handover, KtlsStream, transient, unsupported};
use crate::unbuffered::{self, UnbufferedHandoffError, UnbufferedParts};

/// A connection of `browntls-core`'s unbuffered API
/// ([`UnbufferedClientConnection`] or [`UnbufferedServerConnection`]) left
/// where the routing placed it: with the kernel, as a [`KtlsStream`], or in
/// userspace, given back to the application's own driver.
///
/// An unbuffered connection has no stream in userspace: its driver is the
/// application's. So this is no stream either, and the place decides what
/// the application goes on with, its handshake complete either way. In
/// userspace that is the connection, the socket and the driver's buffers
/// ([`UnbufferedUserspace::into_parts`]), and a [`WriteMeter`] that times
/// the driver's writes for the routing.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let config: std::sync::Arc<browntls_core::ClientConfig> = unimplemented!();
/// use browntls_core::client::UnbufferedClientConnection;
/// use browntls_ktls::UnbufferedParts;
/// use browntls_ktls::routing::RoutedUnbuffered;
///
/// // `config` has `enable_secret_extraction` set, and
/// // `browntls_ktls::routing::activate` was called.
/// let tcp = std::net::TcpStream::connect("example.com:443")?;
/// let conn = UnbufferedClientConnection::new(config, "example.com".try_into()?)?;
/// match RoutedUnbuffered::new(conn, tcp, UnbufferedParts::default())
///     .map_err(|e| e.into_io_error())?
/// {
///     RoutedUnbuffered::Kernel(tls) => { /* a `KtlsStream`: read and write */ }
///     RoutedUnbuffered::Userspace(stream) => {
///         // The application's driver goes on, and times its writes
///         // with `stream.write_meter()`.
///         let meter = stream.write_meter();
///         let (conn, tcp, parts) = stream.into_parts();
///         # let _ = (meter, conn, tcp, parts);
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// [`UnbufferedClientConnection`]: browntls_core::client::UnbufferedClientConnection
/// [`UnbufferedServerConnection`]: browntls_core::server::UnbufferedServerConnection
// One per connection, and moved rarely.
#[allow(clippy::large_enum_variant)]
pub enum RoutedUnbuffered<C: Handover, S> {
    /// The kernel protects the records.
    Kernel(KtlsStream<S, C::Data>),
    /// The application's driver goes on with the connection, whose
    /// provider protects the records in userspace.
    Userspace(UnbufferedUserspace<C, S>),
}

impl<C, S> RoutedUnbuffered<C, S>
where
    C: Handover + DerefMut<Target = UnbufferedConnectionCommon<<C as Handover>::Data>>,
    S: AsFd + Read + Write,
{
    /// Completes the handshake of `conn` over `socket` if needed, then
    /// leaves the connection, its socket and what its driver holds for it
    /// (`parts`) where the routing places the connection, as
    /// [`RoutedStream::new`](super::RoutedStream::new) does for a buffered
    /// one.
    ///
    /// The handshake is completed first so that the connection is placed
    /// by its negotiated cipher suite, wherever it goes: the records in
    /// `parts.outgoing_tls` and those the handshake queues are written,
    /// `parts.incoming_tls` is processed first, and the socket is read
    /// record by record, never past the record the handshake needs, as
    /// [`KtlsStream::from_unbuffered`] reads. A connection whose handshake
    /// is complete is not driven here.
    ///
    /// A connection placed in userspace is then returned as it is: after
    /// the handshake nothing is read or written, and the kernel is not
    /// asked. Userspace placement does not require secret extraction, even
    /// when a half-RTT server could write before its handshake completes.
    /// One placed with the kernel is handed over as by
    /// [`KtlsStream::from_unbuffered`], for which the connection's
    /// configuration must have `enable_secret_extraction` set and `socket`
    /// must be a connected TCP socket. A connection that the kernel cannot
    /// take (no `tls` module, a cipher suite or a configuration without a
    /// kernel form, a cipher the running kernel does not have, a server
    /// that waits for a client's answer to a post-handshake
    /// CertificateRequest, a peer's `record_size_limit` that needs a newer
    /// kernel) stays in userspace, and
    /// [`UnbufferedUserspace::kernel_refusal`] tells why: the routing does
    /// not wait for that answer.
    /// The parts then hold what the handover did on the way, as
    /// [`UnbufferedHandoffError::Refused`] describes: records written are
    /// gone from them, plaintext it took is in `early_data` and
    /// `plaintext`, to be read before anything the connection yields. The
    /// socket may carry the kernel's `tls` upper layer protocol without
    /// keys, which leaves its bytes untouched.
    ///
    /// # 0-RTT data
    ///
    /// 0-RTT data a server accepted and had not read comes where the place
    /// puts it: with the kernel it is the first data the stream returns,
    /// and [`KtlsStream::early_data_len`] tells how much of it there is;
    /// in userspace it stays where the application's driver keeps it, or
    /// in the parts' `early_data` when the handshake or the handover took
    /// it.
    ///
    /// # Errors
    ///
    /// [`UnbufferedHandoffError::Refused`] returns the connection, the
    /// socket and the parts when completing the handshake failed (I/O,
    /// `WouldBlock` on a non-blocking socket, a failed handshake: see
    /// there for what the connection is good for afterwards; a
    /// certificate status query or a client certificate URL that the
    /// handshake waits on is [`io::ErrorKind::Unsupported`]: answer it and
    /// call again), and for those errors of
    /// [`KtlsStream::from_unbuffered`] that do not mean that the kernel
    /// cannot take the connection (I/O while the records to be written and
    /// read first are drained, data after the peer's `close_notify`).
    /// [`UnbufferedHandoffError::Failed`] means the kernel took part of the
    /// connection's state and then failed.
    pub fn new(
        mut conn: C,
        mut socket: S,
        mut parts: UnbufferedParts,
    ) -> Result<Self, UnbufferedHandoffError<C, S>> {
        if conn.handshaking()
            && let Err(error) = unbuffered::complete_handshake(&mut conn, &mut socket, &mut parts)
        {
            return Err(UnbufferedHandoffError::Refused {
                conn,
                socket,
                parts,
                error,
            });
        }
        let userspace = |conn, socket, parts, refusal| {
            Ok(Self::Userspace(UnbufferedUserspace {
                conn,
                socket,
                parts,
                refusal,
            }))
        };
        let suite = conn.negotiated_cipher_suite();
        let records = suite.and_then(records_of);
        let place = match records {
            Some(records) => kernel::place(records),
            // No stream compares the places of such records (AES-CCM): the
            // order alone decides.
            None if kernel::is_active() => Place::Kernel,
            None => Place::Userspace,
        };
        if place == Place::Userspace {
            return userspace(conn, socket, parts, None);
        }
        // What the kernel cannot take is found out before anything is
        // consumed, and is no error here: the next place takes it. Only
        // what the drain clears goes on to it, as for a buffered
        // connection: a connection that waits for a client's answer to a
        // post-handshake CertificateRequest is not waited for.
        if let Some(blocker) = conn.handoff_blocker()
            && !transient(blocker, conn.handshaking())
        {
            return userspace(conn, socket, parts, Some(unsupported(blocker)));
        }
        if let Err(error) = super::probe::ready(suite, socket.as_fd()) {
            return userspace(conn, socket, parts, Some(error));
        }
        match KtlsStream::from_unbuffered(conn, socket, parts) {
            Ok(stream) => Ok(Self::Kernel(stream)),
            Err(UnbufferedHandoffError::Refused {
                conn,
                socket,
                parts,
                error,
            }) if error.kind() == io::ErrorKind::Unsupported => {
                userspace(conn, socket, parts, Some(error))
            }
            Err(other) => Err(other),
        }
    }
}

impl<C: Handover, S> RoutedUnbuffered<C, S> {
    /// Where the connection's records are protected.
    pub fn place(&self) -> Place {
        match self {
            Self::Kernel(_) => Place::Kernel,
            Self::Userspace(_) => Place::Userspace,
        }
    }
}

impl<C: Handover, S: AsFd> AsFd for RoutedUnbuffered<C, S> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Kernel(stream) => stream.as_fd(),
            Self::Userspace(stream) => stream.socket.as_fd(),
        }
    }
}

impl<C: Handover, S> fmt::Debug for RoutedUnbuffered<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(stream) => f.debug_tuple("Kernel").field(stream).finish(),
            Self::Userspace(stream) => f.debug_tuple("Userspace").field(stream).finish(),
        }
    }
}

/// An unbuffered connection that the routing left in userspace: the
/// connection, its socket and what its driver holds for it, for the
/// application's driver to go on with.
pub struct UnbufferedUserspace<C, S> {
    conn: C,
    socket: S,
    parts: UnbufferedParts,
    refusal: Option<io::Error>,
}

impl<C, S> UnbufferedUserspace<C, S> {
    /// The connection.
    pub fn connection(&self) -> &C {
        &self.conn
    }

    /// The connection.
    pub fn connection_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// The socket.
    pub fn get_ref(&self) -> &S {
        &self.socket
    }

    /// The socket.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.socket
    }

    /// What the driver held for the connection, as the routing left it:
    /// as given to [`RoutedUnbuffered::new`], or as a handover that the
    /// kernel refused left it (see [`UnbufferedParts`]).
    pub fn parts(&self) -> &UnbufferedParts {
        &self.parts
    }

    /// Why the kernel did not take the connection, when the routing had
    /// placed it there: the kernel did not attach the `tls` upper layer
    /// protocol (without the `tls` module: [`io::ErrorKind::NotFound`]),
    /// or the connection has no kernel form, a cipher the running kernel
    /// does not take, smaller records than the kernel can be told to make,
    /// or something to settle first that the handover does not wait for
    /// ([`io::ErrorKind::Unsupported`]). `None` for a connection the
    /// routing kept in userspace.
    pub fn kernel_refusal(&self) -> Option<&io::Error> {
        self.refusal.as_ref()
    }

    /// The connection, the socket and the parts. The driver goes on with
    /// them: it writes `outgoing_tls` first, gives `incoming_tls` to the
    /// connection before anything it reads, and delivers `early_data`
    /// and then `plaintext` before anything the connection yields.
    pub fn into_parts(self) -> (C, S, UnbufferedParts) {
        (self.conn, self.socket, self.parts)
    }
}

impl<C, S> UnbufferedUserspace<C, S>
where
    C: Deref<Target = UnbufferedConnectionCommon<<C as Handover>::Data>> + Handover,
{
    /// [`WriteMeter::new`] for the connection, whose handshake is
    /// complete.
    pub fn write_meter(&self) -> WriteMeter {
        WriteMeter::new(&self.conn)
    }
}

/// `Debug` shows the parts' lengths only: they hold application plaintext.
impl<C, S> fmt::Debug for UnbufferedUserspace<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnbufferedUserspace")
            .field("parts", &self.parts)
            .field("kernel_refusal", &self.refusal)
            .finish_non_exhaustive()
    }
}

/// Times the writes of one connection that the routing left in userspace
/// with its application's own driver ([`Self::new`],
/// [`UnbufferedUserspace::write_meter`]).
///
/// The routing wants one write in sixteen of at least 4096 bytes of
/// application data timed (every such write while it measures the kernel,
/// until four were), in processor time of the calling thread: from before
/// the plaintext is encrypted to after the socket took the records, so
/// that it compares with the kernel's `send`, which does both. Waiting for
/// the peer or for room in the socket counts for neither place.
///
/// ```no_run
/// # fn write(
/// #     meter: browntls_ktls::routing::WriteMeter,
/// #     plaintext: &[u8],
/// #     mut encrypt_and_send: impl FnMut(&[u8]) -> std::io::Result<usize>,
/// # ) -> std::io::Result<usize> {
/// let timing = meter.start(plaintext.len());
/// // Encrypt with `WriteTraffic::encrypt` and write the records.
/// let sent = encrypt_and_send(plaintext)?;
/// if let Some(timing) = timing {
///     timing.done(sent);
/// }
/// # Ok(sent)
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct WriteMeter(Meter);

impl WriteMeter {
    /// The meter for the writes of `conn`, a connection whose records are
    /// protected in userspace.
    ///
    /// Make it once the handshake is complete: before that the connection
    /// may have no cipher suite, and a meter made then times nothing. It
    /// is a copy, kept by the driver for the life of the connection.
    pub fn new(conn: &CommonState) -> Self {
        let records = if conn.is_handshaking() {
            None
        } else {
            conn.negotiated_cipher_suite().and_then(records_of)
        };
        Self(Meter::userspace(records))
    }

    /// Before a write of `len` bytes of application data: `Some` when the
    /// routing wants it timed. Costs two relaxed atomic loads while
    /// load-aware routing is disabled or kernel TLS is not in its order.
    pub fn start(&self, len: usize) -> Option<WriteTiming> {
        self.0.start(len).map(WriteTiming)
    }
}

/// A write that is being timed ([`WriteMeter::start`]).
#[derive(Debug)]
#[must_use = "a timing reports nothing until `done` is called"]
pub struct WriteTiming(Timing);

impl WriteTiming {
    /// The write gave `sent` bytes of application data to the socket, as
    /// records. A write that failed is not reported: drop the timing.
    pub fn done(self, sent: usize) {
        self.0.done(sent);
    }
}
