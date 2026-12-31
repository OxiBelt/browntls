//! The polling core shared by the client and server streams: moving TLS
//! records between a `browntls-core` connection and an `AsyncRead + AsyncWrite`
//! transport without blocking.
//!
//! Adapted from tokio-rustls (`src/common/mod.rs`, Copyright (c) 2017
//! quininer kel, MIT OR Apache-2.0), used here under Apache-2.0. Changes:
//! browntls types, writes that cannot spin on a connection that takes no
//! plaintext, a handshake exit when no progress is possible, reads that
//! send the answers the peer waits for, reads that wait for those answers
//! to be written before they take more input, and the answers to the
//! connection's certificate status queries.

use std::io::{self, IoSlice, Write};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use browntls_core::{ConnectionCommon, SideData};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::pool::turn::QueryTurn;

mod adapter;
mod certificate_url;
mod coalesce;
pub(crate) mod coop;
mod handshake;
mod poll;
mod revocation;
pub(crate) use adapter::{SyncReadAdapter, SyncWriteAdapter};
pub(crate) use handshake::{HandshakeFailure, IoSession, MidHandshake, poll_post_handshake};
pub(crate) use poll::{
    empty_write, poll_fill_buf, poll_flush, poll_read, poll_send_alert, poll_shutdown, poll_write,
    poll_write_vectored,
};
#[cfg(feature = "dtls")]
pub(crate) use revocation::StatusAnswers;
pub(crate) use revocation::{PeerRevocation, RevocationSource};

/// Which directions of a stream are still open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsState {
    /// Both directions are open.
    Stream,
    /// The peer closed its direction (a `close_notify`, or end of file).
    ReadShutdown,
    /// We sent `close_notify`; nothing more may be written.
    WriteShutdown,
    /// Both of the above.
    FullyShutdown,
}

impl TlsState {
    pub(crate) fn shutdown_read(&mut self) {
        *self = match *self {
            Self::WriteShutdown | Self::FullyShutdown => Self::FullyShutdown,
            _ => Self::ReadShutdown,
        };
    }

    pub(crate) fn shutdown_write(&mut self) {
        *self = match *self {
            Self::ReadShutdown | Self::FullyShutdown => Self::FullyShutdown,
            _ => Self::WriteShutdown,
        };
    }

    pub(crate) fn readable(self) -> bool {
        !matches!(self, Self::ReadShutdown | Self::FullyShutdown)
    }

    pub(crate) fn writeable(self) -> bool {
        !matches!(self, Self::WriteShutdown | Self::FullyShutdown)
    }
}

/// The per-stream state the polling functions share.
#[derive(Debug)]
pub(crate) struct StreamState {
    pub(crate) state: TlsState,
    /// TLS bytes reached the transport during the handshake and were not
    /// flushed yet.
    pub(crate) need_flush: bool,
    /// A read error met after a read already returned bytes.
    pub(crate) deferred_error: Option<io::Error>,
    /// A write error met after plaintext was accepted, reported by the
    /// next nonempty write, flush, shutdown or kernel handoff.
    pub(crate) deferred_write_error: Option<io::Error>,
    /// The waker of the last write, flush or shutdown that returned
    /// `Pending`. A read that writes to the transport (to answer the peer)
    /// may take over the transport's write-readiness registration, so it
    /// wakes this waker afterwards to let the writer register again.
    pub(crate) write_waker: Option<Waker>,
    /// The waker of a read waiting for queued TLS bytes to be written
    /// before it takes more input (`Stream::write_before_reading`). A write,
    /// flush or shutdown may take over the transport's write-readiness
    /// registration and write those bytes itself, so it wakes this waker
    /// when it moved bytes or failed.
    pub(crate) read_waker: Option<Waker>,
    /// A read queued TLS bytes the peer may be waiting for, and they are
    /// not all written yet: later reads keep writing them.
    pub(crate) answering: bool,
    /// The poll now running already read from the transport: its later
    /// reads take from the task's cooperative budget, whichever [`Stream`]
    /// of the poll makes them (`begin_poll` clears it).
    pub(crate) read_before: bool,
    /// The answers to the connection's certificate status queries.
    pub(crate) revocation: PeerRevocation,
    /// The turns of reads and writes in a query pool, if the stream has
    /// one.
    pub(crate) query: QueryTurn,
}

impl StreamState {
    pub(crate) fn new(revocation: PeerRevocation, query: QueryTurn) -> Self {
        Self {
            state: TlsState::Stream,
            need_flush: false,
            deferred_error: None,
            deferred_write_error: None,
            write_waker: None,
            read_waker: None,
            answering: false,
            read_before: false,
            revocation,
            query,
        }
    }

    /// Starts a poll of the stream that may read from the transport: its
    /// first read is free of the cooperative budget again.
    pub(crate) fn begin_poll(&mut self) {
        self.read_before = false;
    }

    pub(crate) fn check_write_error(&mut self) -> io::Result<()> {
        match self.deferred_write_error.take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Records the waker of a read about to wait for queued TLS bytes to be
    /// written.
    fn park_reader(&mut self, cx: &Context<'_>) {
        match &mut self.read_waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
    }

    /// After a write-side poll: wakes a read waiting for queued bytes when
    /// the poll moved bytes or failed, then records `cx` if it is `Pending`.
    fn settle<T>(
        &mut self,
        cx: &Context<'_>,
        wrote: bool,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if (wrote || self.deferred_write_error.is_some() || matches!(poll, Poll::Ready(Err(_))))
            && let Some(waker) = self.read_waker.take()
        {
            waker.wake();
        }
        self.track(cx, poll)
    }

    /// Records the waker of a write-side poll about to return `Pending`.
    fn park_writer(&mut self, cx: &Context<'_>) {
        match &mut self.write_waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
    }

    /// Records `cx` when `poll` is `Pending`, and passes it on.
    pub(crate) fn track<T>(&mut self, cx: &Context<'_>, poll: Poll<T>) -> Poll<T> {
        if poll.is_pending() {
            self.park_writer(cx);
        }
        poll
    }
}

/// Wakes two tasks: a read that writes to the transport, and the writer
/// whose registration that write may replace.
struct JointWaker {
    reader: Waker,
    writer: Waker,
}

impl Wake for JointWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.reader.wake_by_ref();
        self.writer.wake_by_ref();
    }
}

/// `reader`, or a waker for both `reader` and `writer` when a writer is
/// parked.
pub(crate) fn joint_waker(reader: &Waker, writer: Option<&Waker>) -> Waker {
    match writer {
        Some(writer) if !writer.will_wake(reader) => Waker::from(Arc::new(JointWaker {
            reader: reader.clone(),
            writer: writer.clone(),
        })),
        _ => reader.clone(),
    }
}

/// The error for a write after `close_notify` was sent: RFC 9846 §6.1 lets
/// nothing follow it.
pub(crate) fn write_after_shutdown() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "TLS stream was shut down for writing (close_notify sent)",
    )
}

/// A connection paired with its transport for the duration of one poll.
pub(crate) struct Stream<'a, IO, C> {
    pub(crate) io: &'a mut IO,
    pub(crate) session: &'a mut C,
    /// The transport reached end of file (or reading was shut down).
    pub(crate) eof: bool,
    /// TLS bytes were written to the transport and not flushed yet.
    pub(crate) need_flush: bool,
    /// Some TLS bytes reached the transport during this poll.
    pub(crate) wrote: bool,
    /// An error met after accepting plaintext during this poll. The public
    /// write wrapper moves it to the persistent [`StreamState`].
    pub(crate) deferred_write_error: Option<io::Error>,
    /// This poll already read from the transport: its later reads take
    /// from the task's cooperative budget. A poll that uses several
    /// `Stream`s carries it from one to the next in
    /// [`StreamState::read_before`].
    pub(crate) read_before: bool,
}

impl<'a, IO, C, SD> Stream<'a, IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    pub(crate) fn new(io: &'a mut IO, session: &'a mut C) -> Self {
        Self {
            io,
            session,
            eof: false,
            need_flush: false,
            wrote: false,
            deferred_write_error: None,
            read_before: false,
        }
    }

    pub(crate) fn set_eof(mut self, eof: bool) -> Self {
        self.eof = eof;
        self
    }

    pub(crate) fn set_need_flush(mut self, need_flush: bool) -> Self {
        self.need_flush = need_flush;
        self
    }

    pub(crate) fn set_read_before(mut self, read_before: bool) -> Self {
        self.read_before = read_before;
        self
    }

    pub(crate) fn as_mut_pin(&mut self) -> Pin<&mut Self> {
        Pin::new(self)
    }

    /// Reads TLS bytes from the transport and processes them. `Ready(Ok(0))`
    /// is end of file.
    ///
    /// Every read after the first in one poll takes a unit of the task's
    /// cooperative budget, and is `Pending` (the task being rescheduled)
    /// once the budget is spent: the peer decides how long a read loop goes
    /// on (records without plaintext, a handshake in small pieces), and the
    /// transport need not take part in the budget itself.
    pub(crate) fn read_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let unit = match self.read_before {
            true => Some(ready!(coop::poll_proceed(cx))),
            false => None,
        };
        let mut reader = SyncReadAdapter { io: self.io, cx };
        let n = match self.session.read_tls(&mut reader) {
            // The transport is not ready: `unit` returns to the budget.
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            result => {
                self.read_before = true;
                if let Some(unit) = unit {
                    unit.spent();
                }
                match result {
                    Ok(n) => n,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        };

        if let Err(err) = self.session.process_new_packets() {
            // Deliver the alert describing the failure if the transport takes
            // it now; the failure itself is what the caller sees.
            let _ = self.write_io(cx);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
        }
        Poll::Ready(Ok(n))
    }

    /// Writes queued TLS bytes to the transport.
    pub(crate) fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut writer = SyncWriteAdapter { io: self.io, cx };
        match self.session.write_tls(&mut writer) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => {
                if matches!(result, Ok(n) if n > 0) {
                    self.wrote = true;
                }
                Poll::Ready(result)
            }
        }
    }

    /// Answers the client certificate URL query (RFC 6066 §5), then the
    /// certificate status queries the connection waits on
    /// (one after another, when a chain needs several): `Ready(Ok(()))`
    /// once it waits on none, `Pending` while an answer is fetched, the
    /// fetch then waking `cx`.
    ///
    /// The connection goes on with the input it had buffered as it takes
    /// an answer. When it fails over one, its alert is written if the
    /// transport takes it now, as after a failed read.
    pub(crate) fn poll_revocation(
        &mut self,
        cx: &mut Context<'_>,
        revocation: &mut PeerRevocation,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_client_certificate_url(cx, &mut revocation.certificate_url))?;
        while let Some(query) = self.session.pending_revocation() {
            let id = query.id();
            let response = ready!(revocation.poll_response(cx, query));
            let result = self.session.resolve_peer_revocation(id, response);
            revocation.settled(result.is_ok());
            if let Err(err) = result {
                let _ = self.write_io(cx);
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads records until plaintext is available or the peer closed, and
    /// returns the first buffered chunk (empty after `close_notify`).
    ///
    /// Messages the records call for (an alert, a KeyUpdate answer, a
    /// post-handshake authentication response) are written at once, as far
    /// as the transport takes them without waiting: a peer may wait for
    /// them before it sends what this read waits for. Records already
    /// queued by writes are left to the writer, unless a read failed (the
    /// alert must go out). Touching the write side wakes the parked
    /// writer, whose registration it may have replaced. When the connection
    /// stops reading until its queued records are written, the read writes
    /// them itself and waits for writability rather than taking more input.
    ///
    /// A certificate the records bring (post-handshake authentication) may
    /// leave the connection waiting on a certificate status query: the read
    /// answers it through `st` and takes no more input meanwhile.
    pub(crate) fn poll_fill_buf(
        mut self,
        cx: &mut Context<'_>,
        st: &mut StreamState,
    ) -> Poll<io::Result<&'a [u8]>>
    where
        SD: 'a,
    {
        let had_queued_tls = self.session.wants_write();
        let mut io_pending = false;
        let mut error = None;

        loop {
            match self.poll_revocation(cx, &mut st.revocation) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => {
                    error = Some(err);
                    break;
                }
                Poll::Pending => {
                    // The fetch wakes this read, as the transport would.
                    io_pending = true;
                    break;
                }
            }
            if self.eof || !self.session.wants_read() {
                break;
            }
            match self.read_io(cx) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => {
                    io_pending = true;
                    break;
                }
                Poll::Ready(Err(err)) => {
                    error = Some(err);
                    break;
                }
            }
        }
        // Nothing below reads from the transport.
        st.read_before = self.read_before;

        // An answer partly written by an earlier read is still ours to
        // finish, even though bytes were queued when this read began.
        let answer = self.session.wants_write() && (st.answering || !had_queued_tls);
        if answer || error.is_some() {
            st.answering = answer;
            // The read's write may take over the transport's write-readiness
            // registration from a parked writer, so it registers a waker for
            // both tasks: writability then wakes the writer too, and the
            // reader need not poll again for that. Waking the writer at
            // every `Pending` instead would spin a task that polls both
            // directions. A write that moved bytes changed the writer's
            // queue, and a failed read is final: both wake it at once.
            let joint = joint_waker(cx.waker(), st.write_waker.as_ref());
            let wrote = self.answer_peer(&mut Context::from_waker(&joint));
            if (wrote || error.is_some())
                && let Some(waker) = st.write_waker.take()
            {
                waker.wake();
            }
        }
        if !self.session.wants_write() {
            st.answering = false;
        }
        if let Some(err) = error {
            return Poll::Ready(Err(err));
        }

        let no_plaintext = matches!(
            self.session.reader().into_first_chunk(),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock
        );
        if no_plaintext && !io_pending && !self.eof && self.session.wants_write() {
            return self.write_before_reading(cx, st);
        }

        match self.session.reader().into_first_chunk() {
            Ok(chunk) => Poll::Ready(Ok(chunk)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if !io_pending {
                    // The read loop stopped because the backlog of control
                    // records the connection owes was full (when the poll
                    // began, or once this poll's reads filled it), and the
                    // answer above then wrote all of it. No transport
                    // waker is registered (the last read returned, or none
                    // was made) and nothing is left to write: poll again
                    // rather than hang. The next poll reads, so the wake
                    // does not repeat, and the task returns to the
                    // scheduler in between.
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(err)),
        }
    }

    /// A read that cannot go on until queued TLS bytes are written: the
    /// connection stops reading while the control records it owes the peer
    /// (KeyUpdate answers, post-handshake authentication responses) pile up
    /// unwritten, so that a peer that sends requests and reads nothing
    /// cannot grow them without bound. Writes everything queued, the
    /// writer's records ahead of the answers included, and polls again once
    /// it is out; otherwise waits for writability. Like the answers above,
    /// the write registers a waker for a parked writer too, and wakes it at
    /// once when bytes moved or the transport failed. A read left waiting is
    /// recorded in `st`: a write that takes the registration over wakes it.
    fn write_before_reading(
        &mut self,
        cx: &mut Context<'_>,
        st: &mut StreamState,
    ) -> Poll<io::Result<&'a [u8]>> {
        let joint = joint_waker(cx.waker(), st.write_waker.as_ref());
        let mut jcx = Context::from_waker(&joint);
        let mut wrote = false;
        let outcome = loop {
            if !self.session.wants_write() {
                let _ = Pin::new(&mut *self.io).poll_flush(&mut jcx);
                break Ok(true);
            }
            match self.write_io(&mut jcx) {
                Poll::Ready(Ok(0)) => {
                    break Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "transport accepted no TLS bytes",
                    ));
                }
                Poll::Ready(Ok(_)) => wrote = true,
                Poll::Pending => break Ok(false),
                Poll::Ready(Err(err)) => break Err(err),
            }
        };
        if (wrote || outcome.is_err())
            && let Some(waker) = st.write_waker.take()
        {
            waker.wake();
        }
        match outcome {
            Err(err) => Poll::Ready(Err(err)),
            Ok(true) => {
                // Reading may resume: poll again.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Ok(false) => {
                // A writer may take the registration over and write the
                // bytes itself: it wakes this read when it does.
                st.park_reader(cx);
                Poll::Pending
            }
        }
    }

    /// Writes and flushes queued TLS bytes as far as the transport takes them
    /// now; returns whether any were written. Errors are left for the next
    /// write to report.
    fn answer_peer(&mut self, cx: &mut Context<'_>) -> bool {
        let mut wrote = false;
        while self.session.wants_write() {
            match self.write_io(cx) {
                Poll::Ready(Ok(n)) if n > 0 => wrote = true,
                _ => break,
            }
        }
        let _ = Pin::new(&mut *self.io).poll_flush(cx);
        wrote
    }
}

impl<IO, C, SD> AsyncWrite for Stream<'_, IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut pos = 0;
        loop {
            let taken = match this.session.writer().write(&buf[pos..]) {
                Ok(taken) => taken,
                Err(err) => return this.write_error(pos, err),
            };
            pos += taken;
            match this.drain(cx) {
                Drain::Error(err) => return this.write_error(pos, err),
                Drain::Blocked if pos == 0 => return Poll::Pending,
                Drain::Blocked => return Poll::Ready(Ok(pos)),
                Drain::Done { wrote } => {
                    if pos == buf.len() {
                        return Poll::Ready(Ok(pos));
                    }
                    if taken == 0 && !wrote {
                        // The connection took nothing and has nothing queued:
                        // another round would not change that.
                        return Poll::Ready(no_progress(pos));
                    }
                }
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        loop {
            let taken = this.session.writer().write_vectored(bufs)?;
            match this.drain(cx) {
                Drain::Error(err) => return this.write_error(taken, err),
                Drain::Blocked if taken == 0 => return Poll::Pending,
                Drain::Blocked => return Poll::Ready(Ok(taken)),
                Drain::Done { .. } if taken != 0 => return Poll::Ready(Ok(taken)),
                Drain::Done { wrote: false } => return Poll::Ready(no_progress(0)),
                Drain::Done { wrote: true } => {}
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.session.writer().flush()?;
        while this.session.wants_write() {
            if ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Pin::new(&mut *this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.session.wants_write() {
            if ready!(this.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(match ready!(Pin::new(&mut *this.io).poll_shutdown(cx)) {
            // A transport that is already gone has nothing left to shut.
            Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
            result => result,
        })
    }
}

/// The outcome of writing queued TLS bytes out.
enum Drain {
    /// Everything queued was written; `wrote` says whether anything was.
    Done {
        wrote: bool,
    },
    /// The transport is not ready; its waker is registered.
    Blocked,
    Error(io::Error),
}

impl<IO, C, SD> Stream<'_, IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
    SD: SideData,
{
    /// Acceptance cannot be undone by a later transport error. Return the
    /// count now and let the next write-side operation report the error.
    fn write_error(&mut self, accepted: usize, err: io::Error) -> Poll<io::Result<usize>> {
        if accepted == 0 {
            return Poll::Ready(Err(err));
        }
        self.deferred_write_error = Some(err);
        Poll::Ready(Ok(accepted))
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Drain {
        let mut wrote = false;
        while self.session.wants_write() {
            match self.write_io(cx) {
                Poll::Ready(Ok(0)) => {
                    return Drain::Error(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "transport accepted no TLS bytes",
                    ));
                }
                Poll::Ready(Ok(_)) => wrote = true,
                Poll::Pending => return Drain::Blocked,
                Poll::Ready(Err(err)) => return Drain::Error(err),
            }
        }
        Drain::Done { wrote }
    }
}

/// What a write returns when the connection accepted no more plaintext and
/// had nothing to send: the bytes taken so far, or `WriteZero`.
fn no_progress(pos: usize) -> io::Result<usize> {
    if pos > 0 {
        Ok(pos)
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "TLS connection accepted no plaintext",
        ))
    }
}

#[cfg(test)]
mod tests;
