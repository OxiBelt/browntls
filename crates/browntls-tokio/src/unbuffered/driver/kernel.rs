//! Readying an unbuffered stream for kernel TLS offload
//! ([`TlsStream::into_kernel_handoff`]), as [`crate::kernel`] readies the
//! streams over buffered connections.
//!
//! The stream's own buffers are what stands between the connection and the
//! kernel here: the encoded bytes not written yet go out, the received
//! bytes not processed yet are processed (the records the connection
//! answers with written too), the plaintext and the accepted 0-RTT data
//! not read yet are taken, and a partial record at the end is read up to
//! its end and no further.
//! With `coop`, these reads spend the same task budget as normal stream reads.

use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};

use browntls_core::SideData;
use browntls_core::client::UnbufferedClientConnection;
use browntls_core::kernel::KernelHandoffBlocker;
use browntls_core::unbuffered::UnbufferedConnectionCommon;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Step, TlsStream};
use crate::kernel::{IntoKernelHandoff, KernelHandoff, sealed};

/// How much application data (0-RTT data aside) the handoff takes while
/// a server waits for a client's answer to a post-handshake
/// CertificateRequest, as for the streams over buffered connections.
const MAX_TAKEN_BEFORE_ANSWER: usize = 64 * 1024;

impl<IO, C> TlsStream<IO, C> {
    /// Readies the stream for kernel TLS offload: resolves, once nothing of
    /// the connection is in flight, to a [`KernelHandoff`] holding the
    /// stream and the application data it had received.
    ///
    /// The future finishes a client's 0-RTT phase and the handshake of a
    /// server's stream returned before its end, writes and flushes every
    /// encoded record, has the connection process the received bytes the
    /// stream holds (its answers written too), reads a partial record up to
    /// its end and no byte beyond it (the kernel must start at a record
    /// boundary), answers the certificate status query the connection
    /// waits on, waits for a client's answer to a server's post-handshake
    /// CertificateRequest when client certificates are checked for
    /// revocation, and takes the plaintext received so far, 0-RTT data a
    /// server accepted and had not read in front. Then
    /// [`KernelHandoff::into_parts`] gives the transport, the connection
    /// (for `dangerous_into_kernel_connection`) and that plaintext.
    ///
    /// The transport must not read ahead of what it is asked for, as for
    /// the streams at the crate root: see [`crate::kernel`]. On failure the
    /// stream comes back in the
    /// [`KernelHandoffError`](crate::kernel::KernelHandoffError), with the
    /// data already taken out of it: the stream goes on in userspace after
    /// [`io::ErrorKind::Unsupported`] (a blocker driving does not clear),
    /// after [`EarlyDataNotResent`](crate::client::EarlyDataNotResent)
    /// (acknowledge the rejection before trying again) and after an
    /// [`io::ErrorKind::InvalidData`] error without a
    /// [`browntls_core::Error`] inside (data follows the peer's
    /// `close_notify`; the stream can still write and shut down); after
    /// any other error it has failed like a stream whose read or write
    /// returned that error.
    pub fn into_kernel_handoff(mut self) -> IntoKernelHandoff<Self> {
        // The kernel protects the records from here: no pool takes part.
        self.query.set(None);
        IntoKernelHandoff::new(self)
    }
}

impl<IO, C> KernelHandoff<TlsStream<IO, C>> {
    /// The transport and the connection.
    pub fn get_ref(&self) -> (&IO, &C) {
        self.stream().get_ref()
    }

    /// The transport, the connection to hand to the kernel, and the data to
    /// read before anything the kernel delivers. Its first
    /// [`early_data_len`](Self::early_data_len) bytes are 0-RTT data;
    /// take that length first, this drops it.
    pub fn into_parts(self) -> (IO, C, Vec<u8>) {
        let (stream, received) = self.into_stream();
        // The handoff left the stream's buffers empty.
        let (io, conn) = stream.into_inner();
        (io, conn, received)
    }
}

impl<IO> KernelHandoff<TlsStream<IO, UnbufferedClientConnection>> {
    /// The local outcome of any early data the client wrote.
    pub fn early_data_outcome(&self) -> crate::EarlyDataOutcome {
        self.stream().early_data_outcome()
    }
}

impl<IO, C, D> sealed::Prepare for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// One poll towards a connection with nothing in flight. Every round
    /// of the loop writes, processes, reads or takes something, or returns.
    fn poll_prepare(
        &mut self,
        cx: &mut Context<'_>,
        taken: &mut sealed::Taken,
    ) -> Poll<io::Result<()>> {
        // A new poll, as on the streams at the crate root: the handoff
        // takes no unit of the task's budget for resolving, and the
        // handshake's reads after the first take one each.
        self.begin_poll();
        self.check_write_error()?;
        if let Some(err) = self.deferred_error.take() {
            return Poll::Ready(Err(err));
        }
        // What no driving clears, and what is known before the handshake
        // completes, is found out before anything is taken.
        if let Some(
            blocker @ (KernelHandoffBlocker::SecretExtractionDisabled | KernelHandoffBlocker::Quic),
        ) = self.conn.kernel_handoff_blocker()
        {
            return Poll::Ready(Err(unsupported(blocker)));
        }
        // The early phases and the handshake first, as a flush completes
        // them (keeping a failure for the operations that follow), and
        // every encoded record out.
        ready!(self.poll_flush_all(cx))?;
        loop {
            self.take_plaintext(taken);
            if !self.outgoing.is_empty() || self.need_flush {
                // Answers to what was processed on the way.
                ready!(self.poll_write_out(cx))?;
                ready!(self.poll_flush_io(cx))?;
                self.answering = false;
            }
            if !self.incoming.unprocessed().is_empty() {
                if !self.state.readable() {
                    // The connection stops at the peer's close_notify: what
                    // follows it would stay unprocessed for good.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "data follows the peer's close_notify",
                    )));
                }
                match self.read_step()? {
                    Step::Progress | Step::Plaintext | Step::Transmit => {}
                    // A complete control record can also need no more input.
                    // Recheck the blocker before reading another header.
                    Step::NeedInput => {
                        if self.incoming.unprocessed().is_empty() {
                            continue;
                        }
                        // Part of a record: its rest, and no byte beyond it.
                        if ready!(self.poll_read_record_part(cx))? == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "peer closed the connection inside a record",
                            )));
                        }
                    }
                    Step::Revocation => ready!(self.poll_revocation(cx))?,
                    Step::PeerClosed => self.peer_closed(),
                }
                continue;
            }
            let Some(blocker) = self.conn.kernel_handoff_blocker() else {
                return Poll::Ready(Ok(()));
            };
            match blocker {
                KernelHandoffBlocker::UnsentRecords | KernelHandoffBlocker::KeyUpdatePending => {
                    // Encoding without input sends the KeyUpdate that is
                    // due; the next round writes it.
                    self.encode_queued()?;
                    if self.outgoing.is_empty() {
                        return Poll::Ready(Err(unsupported(blocker)));
                    }
                }
                KernelHandoffBlocker::RevocationPending
                    if self.conn.pending_revocation().is_some()
                        || self.conn.pending_client_certificate_url().is_some() =>
                {
                    ready!(self.poll_revocation(cx))?;
                }
                KernelHandoffBlocker::RevocationPending => {
                    // A server that asked for a client certificate after
                    // the handshake waits for the answer: checking it for
                    // revocation is not the kernel's to do.
                    if !self.state.writeable() {
                        return Poll::Ready(Err(unsupported(KernelHandoffBlocker::Closed)));
                    }
                    if !self.state.readable()
                        || taken.data.len() - taken.early_len >= MAX_TAKEN_BEFORE_ANSWER
                    {
                        return Poll::Ready(Err(unsupported(blocker)));
                    }
                    if ready!(self.poll_read_record_part(cx))? == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed the connection before answering the \
                             CertificateRequest",
                        )));
                    }
                }
                // Any other blocker is one driving the stream does not
                // clear (a connection that has failed reports an
                // incomplete handshake).
                other => return Poll::Ready(Err(unsupported(other))),
            }
        }
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// Moves the plaintext the stream holds into `taken`: accepted 0-RTT
    /// data in front of everything else, as it was sent first.
    fn take_plaintext(&mut self, taken: &mut sealed::Taken) {
        let early = self.early_data.take();
        let at = taken.early_len;
        taken.early_len += early.len();
        taken.data.splice(at..at, early);
        let plain = self.incoming.plaintext();
        let len = plain.len();
        taken.data.extend_from_slice(plain);
        self.incoming.consume(len);
    }

    /// Reads towards the end of the record at the front of the received
    /// bytes, or the header of the next one when none is buffered, and no
    /// byte beyond it: what follows is the kernel's. `Ready(Ok(0))` is end
    /// of file.
    fn poll_read_record_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let missing = self.incoming.missing();
        if missing == 0 {
            // A whole record the connection left unprocessed.
            return Poll::Ready(Err(unsupported(KernelHandoffBlocker::UnprocessedInput)));
        }
        self.poll_read_in_up_to(cx, missing)
    }
}

fn unsupported(blocker: KernelHandoffBlocker) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, blocker.to_string())
}
