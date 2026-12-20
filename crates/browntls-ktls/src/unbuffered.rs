//! The handover of connections driven through `browntls-core`'s unbuffered
//! API ([`KtlsStream::from_unbuffered`](crate::KtlsStream::from_unbuffered)):
//! the buffers their driver keeps, and the drain that empties them.
//!
//! An unbuffered connection holds no TLS bytes itself: its driver keeps the
//! received bytes not processed yet, the encoded bytes not written yet and
//! the plaintext not read yet. The drain here takes those over, writes and
//! processes them, completes the handshake, and reads record by record,
//! never past the record it needs, so that the kernel starts at a record
//! boundary with nothing of the connection left in userspace.

use std::fmt;
use std::io::{self, Read, Write};
use std::ops::DerefMut;

use browntls_core::SideData;
use browntls_core::kernel::KernelHandoffBlocker;
use browntls_core::unbuffered::{
    ConnectionState, EncodeError, InsufficientSizeError, UnbufferedConnectionCommon,
    UnbufferedStatus,
};

use crate::engine::invalid_data;
use crate::stream::{Handover, unsupported};

/// The size of a record header (RFC 9846 §5.1): type, version, length.
const HEADER_LEN: usize = 5;

/// How often a buffer is grown for one encoding before the connection's
/// size estimate is taken to be wrong.
const MAX_GROW_ATTEMPTS: usize = 4;

/// How much application data (0-RTT data aside) the drain takes while a
/// server waits for a client's answer to a post-handshake
/// CertificateRequest. Past it the handover is refused, with what was taken
/// in the parts.
const MAX_TAKEN_BEFORE_ANSWER: usize = 64 * 1024;

/// What the driver of an unbuffered connection holds for it besides the
/// connection: the bytes a handover must account for.
///
/// [`KtlsStream::from_unbuffered`](crate::KtlsStream::from_unbuffered)
/// takes them and, when it refuses, gives them back with what it did
/// meanwhile: bytes written to the socket are gone from `outgoing_tls`,
/// bytes read from it and processed are gone from `incoming_tls` (their
/// plaintext added to `early_data` or `plaintext`), and records the
/// connection queued are in `outgoing_tls`. Read the plaintext before
/// anything the connection yields, or hand the parts over again.
#[derive(Default)]
pub struct UnbufferedParts {
    /// Received TLS bytes not processed yet: the front of what the next
    /// `process_tls_records` call is given. They may end in the middle of
    /// a record.
    pub incoming_tls: Vec<u8>,
    /// Encoded TLS bytes not written yet, whether or not the connection
    /// was told they were sent (`TransmitTlsData::done`): they go to the
    /// socket before anything else.
    pub outgoing_tls: Vec<u8>,
    /// Application data received and not read yet, behind `early_data`.
    pub plaintext: Vec<u8>,
    /// 0-RTT data a server accepted and has not read yet. An attacker can
    /// replay it; it comes before `plaintext`.
    pub early_data: Vec<u8>,
}

impl UnbufferedParts {
    /// Parts with `incoming_tls` received and not processed yet, and
    /// nothing else.
    pub fn with_incoming(incoming_tls: Vec<u8>) -> Self {
        Self {
            incoming_tls,
            ..Self::default()
        }
    }

    /// The plaintext in the order it was sent: 0-RTT data first.
    pub(crate) fn into_received(self) -> Vec<u8> {
        let Self {
            mut early_data,
            plaintext,
            ..
        } = self;
        if early_data.is_empty() {
            return plaintext;
        }
        early_data.extend_from_slice(&plaintext);
        early_data
    }
}

/// Lengths only: the buffers hold application plaintext.
impl fmt::Debug for UnbufferedParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnbufferedParts")
            .field("incoming_tls", &self.incoming_tls.len())
            .field("outgoing_tls", &self.outgoing_tls.len())
            .field("plaintext", &self.plaintext.len())
            .field("early_data", &self.early_data.len())
            .finish()
    }
}

/// Why [`KtlsStream::from_unbuffered`](crate::KtlsStream::from_unbuffered)
/// did not hand a connection to the kernel.
pub enum UnbufferedHandoffError<C, S> {
    /// Nothing was given to the kernel: the connection, the socket and the
    /// parts are returned, and can go on in userspace or be handed over
    /// again (for example after `WouldBlock` on a non-blocking socket, or
    /// once a certificate status query is answered).
    ///
    /// The socket may carry the kernel's `tls` upper layer protocol without
    /// keys, which leaves its bytes untouched.
    Refused {
        /// The connection, still usable unless `error` came from it.
        conn: C,
        /// The socket.
        socket: S,
        /// What the connection's driver holds, as the handover left it; see
        /// [`UnbufferedParts`].
        parts: UnbufferedParts,
        /// What stood in the way: the kernel did not attach the `tls`
        /// upper layer protocol (no `tls` module: `ENOENT`; a peer that
        /// has already closed TCP: `ENOTCONN`), the connection cannot be
        /// offloaded now (a [`KernelHandoffBlocker`] wrapped as
        /// [`io::ErrorKind::Unsupported`]), the connection failed
        /// ([`io::ErrorKind::InvalidData`] with the [`browntls_core::Error`]
        /// inside; its alert was written), data follows the peer's
        /// `close_notify` ([`io::ErrorKind::InvalidData`] without one), or
        /// I/O failed.
        error: io::Error,
    },
    /// The kernel took part of the connection's state and then failed: the
    /// connection is lost and the socket was closed.
    Failed(io::Error),
}

impl<C, S> UnbufferedHandoffError<C, S> {
    /// The error, dropping the connection, the socket and the parts.
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Refused { error, .. } | Self::Failed(error) => error,
        }
    }
}

impl<C, S> fmt::Debug for UnbufferedHandoffError<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { error, parts, .. } => f
                .debug_struct("Refused")
                .field("error", error)
                .field("parts", parts)
                .finish_non_exhaustive(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl<C, S> fmt::Display for UnbufferedHandoffError<C, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { error, .. } => write!(f, "kernel TLS handover refused: {error}"),
            Self::Failed(error) => write!(f, "kernel TLS handover failed: {error}"),
        }
    }
}

impl<C, S> std::error::Error for UnbufferedHandoffError<C, S> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused { error, .. } | Self::Failed(error) => Some(error),
        }
    }
}

/// What the drain does after one `process_tls_records` call.
enum Next {
    /// Call again.
    Again,
    /// The handshake needs the peer's next record.
    Read,
    /// Everything received is processed (a partial record aside) and the
    /// connection may send: hand over, or read on to what is missing.
    Settle,
}

/// Drives `conn` until nothing of it is in flight: the records in
/// `parts.outgoing_tls` and those the connection queues are written, the
/// received bytes processed (the handshake completed on the way, reading
/// record by record), the plaintext moved into `parts`, and a partial
/// record at the end read up to its boundary and no further.
///
/// Every round writes, processes or reads, or returns; on an error the
/// parts hold what was done so far.
pub(crate) fn ready<C, D, S>(
    conn: &mut C,
    socket: &mut S,
    parts: &mut UnbufferedParts,
) -> io::Result<()>
where
    C: Handover<Data = D> + DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
    S: Read + Write,
{
    drive(conn, socket, parts, false)
}

/// Drives `conn` as [`ready`] does until its handshake is complete and
/// the connection may write, and no further: what it received after that
/// stays in `parts`, and blockers of a handover are not looked at. Reads
/// record by record as well, so that a handover can follow.
#[cfg(feature = "native")]
pub(crate) fn complete_handshake<C, D, S>(
    conn: &mut C,
    socket: &mut S,
    parts: &mut UnbufferedParts,
) -> io::Result<()>
where
    C: Handover<Data = D> + DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
    S: Read + Write,
{
    drive(conn, socket, parts, true)
}

/// [`ready`], or [`complete_handshake`] when `handshake_only`.
fn drive<C, D, S>(
    conn: &mut C,
    socket: &mut S,
    parts: &mut UnbufferedParts,
    handshake_only: bool,
) -> io::Result<()>
where
    C: Handover<Data = D> + DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
    S: Read + Write,
{
    let mut peer_closed = false;
    loop {
        write_out(socket, &mut parts.outgoing_tls)?;
        let UnbufferedStatus { discard, state } = conn.process_tls_records(&mut parts.incoming_tls);
        let next = match state {
            // The connection's alert, if any, was encoded and written in
            // the rounds before: it reports the error after it.
            Err(err) => Err(invalid_data(err)),
            Ok(ConnectionState::ReadTraffic(record)) => {
                parts.plaintext.extend_from_slice(record.payload());
                Ok(Next::Again)
            }
            Ok(ConnectionState::ReadEarlyData(record)) => {
                // Kept even when out of order, so that a refusal loses
                // none of it.
                let in_order = parts.plaintext.is_empty();
                parts.early_data.extend_from_slice(record.payload());
                if in_order {
                    Ok(Next::Again)
                } else {
                    Err(io::Error::other("0-RTT data after application data"))
                }
            }
            Ok(ConnectionState::EncodeTlsData(mut encoder)) => {
                encode(&mut parts.outgoing_tls, |room| encoder.encode(room)).map(|()| Next::Again)
            }
            Ok(ConnectionState::TransmitTlsData(transmit)) => {
                // Out before the connection hears that they are: a
                // `WouldBlock` here leaves it asking again.
                match write_out(socket, &mut parts.outgoing_tls).and_then(|()| socket.flush()) {
                    Ok(()) => {
                        transmit.done();
                        Ok(Next::Again)
                    }
                    Err(err) => Err(err),
                }
            }
            Ok(ConnectionState::BlockedHandshake) => Ok(Next::Read),
            Ok(ConnectionState::PendingRevocation) => {
                Err(unsupported(KernelHandoffBlocker::RevocationPending))
            }
            Ok(ConnectionState::PendingClientCertificateUrl) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a client certificate URL query is waiting for its answer",
            )),
            Ok(ConnectionState::WriteTraffic(_)) => Ok(Next::Settle),
            Ok(ConnectionState::PeerClosed) => {
                peer_closed = true;
                Ok(Next::Again)
            }
            Ok(ConnectionState::Closed) => Err(unsupported(KernelHandoffBlocker::Closed)),
            Ok(_) => Err(io::Error::other("unexpected TLS connection state")),
        };
        // What was processed may hold plaintext decrypted in place: the
        // buffer keeps its allocation, not those bytes.
        let discard = discard.min(parts.incoming_tls.len());
        parts.incoming_tls[..discard].fill(0);
        parts.incoming_tls.drain(..discard);
        match next? {
            Next::Again => {}
            Next::Read => read_record_part(socket, &mut parts.incoming_tls)?,
            Next::Settle if handshake_only => {
                if !conn.handshaking() {
                    return socket.flush();
                }
                // Half-RTT permits writing before the client's Finished.
                // Completing that handshake does not require kernel handoff
                // eligibility, including permission to extract secrets.
                if peer_closed && !parts.incoming_tls.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "data follows the peer's close_notify",
                    ));
                }
                if peer_closed || !conn.wants_read_while_writing() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "the connection takes no more input",
                    ));
                }
                if parts.incoming_tls.is_empty() || missing(&parts.incoming_tls) != 0 {
                    read_record_part(socket, &mut parts.incoming_tls)?;
                }
            }
            Next::Settle => {
                // The connection reports the peer's close_notify once:
                // after a refused attempt only its state tells (it then
                // takes no more input, as while it waits on a query).
                let takes_input = !peer_closed && conn.wants_read_while_writing();
                if !takes_input && !parts.incoming_tls.is_empty() {
                    // What follows would stay unprocessed for good.
                    return Err(if peer_closed {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "data follows the peer's close_notify",
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "the connection takes no more input",
                        )
                    });
                }
                if !parts.incoming_tls.is_empty() {
                    // The rest of the record, and no byte beyond it.
                    read_record_part(socket, &mut parts.incoming_tls)?;
                    continue;
                }
                match conn.handoff_blocker() {
                    None => return socket.flush(),
                    // A server that sends 0.5-RTT data hears it may write
                    // before the client's Finished.
                    Some(KernelHandoffBlocker::HandshakeIncomplete)
                        if conn.handshaking() && takes_input =>
                    {
                        read_record_part(socket, &mut parts.incoming_tls)?;
                    }
                    // A server that asked for a client certificate after
                    // the handshake waits for the answer: checking it for
                    // revocation is not the kernel's to do.
                    Some(blocker @ KernelHandoffBlocker::RevocationPending) => {
                        if !takes_input || parts.plaintext.len() >= MAX_TAKEN_BEFORE_ANSWER {
                            return Err(unsupported(blocker));
                        }
                        read_record_part(socket, &mut parts.incoming_tls)?;
                    }
                    Some(blocker) => return Err(unsupported(blocker)),
                }
            }
        }
    }
}

/// Runs `encode` (the connection's records into the room behind `out`)
/// until the room is large enough.
fn encode(
    out: &mut Vec<u8>,
    mut encode: impl FnMut(&mut [u8]) -> Result<usize, EncodeError>,
) -> io::Result<()> {
    let start = out.len();
    let mut room = HEADER_LEN;
    for _ in 0..MAX_GROW_ATTEMPTS {
        out.resize(start + room, 0);
        match encode(&mut out[start..]) {
            Ok(n) => {
                out.truncate(start + n);
                return Ok(());
            }
            Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
                room = required_size;
            }
            Err(_) => break,
        }
    }
    out.truncate(start);
    Err(io::Error::other("TLS records could not be encoded"))
}

/// Writes all of `outgoing`, dropping what the socket took.
fn write_out<S: Write>(socket: &mut S, outgoing: &mut Vec<u8>) -> io::Result<()> {
    while !outgoing.is_empty() {
        match socket.write(outgoing) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                outgoing.drain(..n);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Reads towards the end of the record at the front of `incoming`, or of
/// the next one when it is empty, and no byte beyond it: what follows the
/// last record before the handover is the kernel's.
fn read_record_part<S: Read>(socket: &mut S, incoming: &mut Vec<u8>) -> io::Result<()> {
    let missing = missing(incoming);
    if missing == 0 {
        // A whole record the connection left unprocessed.
        return Err(unsupported(KernelHandoffBlocker::UnprocessedInput));
    }
    let start = incoming.len();
    incoming.resize(start + missing, 0);
    let result = loop {
        match socket.read(&mut incoming[start..]) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => break other,
        }
    };
    let read = *result.as_ref().unwrap_or(&0);
    incoming.truncate(start + read);
    match result {
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed the connection before the handover",
        )),
        Ok(_) => Ok(()),
        Err(err) => Err(err),
    }
}

/// How many more bytes complete the record at the front of `incoming`:
/// what is left of a header while that is not complete (a whole header for
/// an empty buffer), zero when a whole record is there.
fn missing(incoming: &[u8]) -> usize {
    let Some(length) = incoming.get(3..HEADER_LEN) else {
        return HEADER_LEN - incoming.len();
    };
    let record = HEADER_LEN + usize::from(u16::from_be_bytes([length[0], length[1]]));
    record.saturating_sub(incoming.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_counts_to_the_record_boundary() {
        assert_eq!(missing(&[]), HEADER_LEN);
        assert_eq!(missing(&[23, 3]), 3);
        assert_eq!(missing(&[23, 3, 3, 0, 4]), 4);
        assert_eq!(missing(&[23, 3, 3, 0, 4, 1, 2]), 2);
        assert_eq!(missing(&[23, 3, 3, 0, 4, 1, 2, 3, 4]), 0);
        assert_eq!(missing(&[23, 3, 3, 0, 0]), 0);
    }

    #[test]
    fn a_short_read_stops_at_the_boundary() {
        let mut incoming = vec![23, 3, 3, 0, 4, 1];
        let mut socket: &[u8] = &[2, 3, 4, 99, 99];
        read_record_part(&mut socket, &mut incoming).unwrap();
        assert_eq!(incoming, [23, 3, 3, 0, 4, 1, 2, 3, 4]);
        assert_eq!(socket, [99, 99]);
    }

    #[test]
    fn the_end_of_the_socket_is_an_error() {
        let mut incoming = vec![23, 3];
        let mut socket: &[u8] = &[];
        let err = read_record_part(&mut socket, &mut incoming).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(incoming, [23, 3]);
    }

    #[test]
    fn plaintext_follows_early_data() {
        let parts = UnbufferedParts {
            early_data: b"early".to_vec(),
            plaintext: b" late".to_vec(),
            ..UnbufferedParts::default()
        };
        assert_eq!(parts.into_received(), b"early late");
    }
}
