//! The server's early phase: a stream handed out before its handshake
//! completed, because the connection accepted the client's 0-RTT data.
//!
//! The application reads the early data as it arrives (the reader drives
//! the handshake while it waits) and may answer it at once, as 0.5-RTT data,
//! when the connection sends application data ahead of the client's Finished
//! (`ServerConfig::send_half_rtt_data`). Every other operation completes the
//! handshake first, which ends the phase.

use std::fmt;
use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};

use browntls_core::SideData;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::unbuffered::{ConnectionState, UnbufferedConnectionCommon};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{TlsStream, encode, internal, joint_waker, tls_error};
use crate::common::HandshakeFailure;

/// Only a server installs this state; the operation specific to the server
/// connection is supplied when it is installed.
pub(in crate::unbuffered) struct ServerEarly<C> {
    /// Whether the connection accepted early data.
    accepted: fn(&C) -> bool,
    /// The handshake failed in the phase: every later operation reports it.
    failure: Option<HandshakeFailure>,
}

impl ServerEarly<UnbufferedServerConnection> {
    pub(in crate::unbuffered) fn new() -> Self {
        Self {
            accepted: UnbufferedServerConnection::is_early_data_accepted,
            failure: None,
        }
    }
}

impl<C> ServerEarly<C> {
    fn check(&self) -> io::Result<()> {
        match &self.failure {
            Some(failure) => Err(failure.error()),
            None => Ok(()),
        }
    }
}

impl<C> fmt::Debug for ServerEarly<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEarly")
            .field("failed", &self.failure.is_some())
            .finish_non_exhaustive()
    }
}

impl<IO, C, D> TlsStream<IO, C>
where
    C: DerefMut<Target = UnbufferedConnectionCommon<D>>,
    D: SideData,
{
    /// The handshake failure kept by the early phase, if any.
    pub(super) fn check_server_early(&self) -> io::Result<()> {
        match &self.server_early {
            Some(early) => early.check(),
            None => Ok(()),
        }
    }

    /// Whether the accept future may return in the early phase: the
    /// handshake waits for the client (`waiting`), early data was accepted,
    /// and our flight is written and flushed. (Before the handshake waits,
    /// the connection may have queued records not encoded yet: a lazy
    /// acceptor's connection accepted early data before its first step.)
    fn early_accept_ready(&self, waiting: bool) -> bool {
        waiting
            && self
                .server_early
                .as_ref()
                .is_some_and(|early| (early.accepted)(&self.conn))
            && self.outgoing.is_empty()
            && !self.need_flush
    }

    /// Whether the connection takes application data now, ahead of the
    /// client's Finished: encodes what it queued, as a write would, until
    /// it offers to write or waits for the client.
    fn may_send_half_rtt(&mut self) -> io::Result<bool> {
        loop {
            let status = self.conn.process_tls_records(&mut []);
            match status.state.map_err(tls_error)? {
                ConnectionState::EncodeTlsData(mut encoder) => {
                    let n = encode(&mut encoder, &mut self.outgoing)?;
                    self.control_bytes = self.control_bytes.saturating_add(n);
                }
                ConnectionState::TransmitTlsData(transmit) => transmit.done(),
                ConnectionState::WriteTraffic(_) => return Ok(true),
                ConnectionState::BlockedHandshake
                | ConnectionState::PendingRevocation
                | ConnectionState::PendingClientCertificateUrl => return Ok(false),
                _ => return Err(internal("unexpected TLS connection state")),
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
    /// The accept future's handshake: complete, or, in the early phase, as
    /// far as [`Self::early_accept_ready`]. A stream whose handshake
    /// completed leaves the phase.
    pub(in crate::unbuffered) fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.server_early.is_none() {
            return self.poll_handshake(cx);
        }
        ready!(self.poll_handshake_until(cx, Self::early_accept_ready))?;
        if !self.conn.is_handshaking() {
            self.server_early = None;
        }
        Poll::Ready(Ok(()))
    }

    /// Completes the handshake, writes what it queued (the tickets) as far
    /// as the transport takes them now (the stream's operations write the
    /// rest) and ends the early phase. A handshake failure is kept and
    /// reported by every later call. Wakes a read and a write that may wait
    /// on the phase: this poll may have taken over their registrations in
    /// the transport.
    pub(super) fn poll_finish_server_early(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(early) = &self.server_early else {
            return Poll::Ready(Ok(()));
        };
        early.check()?;
        let result = ready!(self.poll_handshake(cx));
        match &result {
            Ok(()) => self.server_early = None,
            Err(err) => {
                if let Some(early) = &mut self.server_early {
                    early.failure = Some(HandshakeFailure::new(err));
                }
            }
        }
        self.wake_both();
        Poll::Ready(result)
    }

    /// [`Self::poll_finish_server_early`] for a read, which may take over a
    /// parked writer's registration: both tasks are registered, and a read
    /// left waiting is recorded for write-side polls to wake.
    pub(super) fn poll_finish_server_early_for_read(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.server_early.is_none() {
            return Poll::Ready(Ok(()));
        }
        let joint = joint_waker(cx.waker(), self.write_waker.as_ref());
        let poll = self.poll_finish_server_early(&mut Context::from_waker(&joint));
        self.park_reader(cx, poll.is_pending());
        poll
    }

    /// The early-phase part of a write: `Ready(Ok(()))` once the connection
    /// takes application data. In the phase that is at once when it sends
    /// 0.5-RTT data; otherwise the handshake completes first.
    pub(super) fn poll_write_server_early(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_server_early()?;
        if self.server_early.is_none() || self.may_send_half_rtt()? {
            return Poll::Ready(Ok(()));
        }
        self.poll_finish_server_early(cx)
    }

    /// A read of early data: makes some available in `EarlyData::unread`,
    /// driving the handshake while none is there. `Ready(Ok(()))` with none
    /// is the end of the early data: the handshake is complete (or the
    /// stream was not in the early phase). Early data that arrived before a
    /// failure is returned before it.
    pub(in crate::unbuffered) fn poll_fill_early(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.early_data.unread().is_empty() {
                return Poll::Ready(Ok(()));
            }
            let Some(early) = &self.server_early else {
                return Poll::Ready(Ok(()));
            };
            early.check()?;
            if !self.conn.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            // The handshake writes too, and may take a parked writer's
            // registration in the transport: register both tasks.
            let joint = joint_waker(cx.waker(), self.write_waker.as_ref());
            let poll = self.poll_handshake_until(&mut Context::from_waker(&joint), |this, _| {
                !this.early_data.unread().is_empty()
            });
            // A write-side poll that takes the registration over wakes the
            // read when it moves the handshake on.
            self.park_reader(cx, poll.is_pending());
            let result = ready!(poll);
            if let Some(waker) = self.write_waker.take() {
                waker.wake();
            }
            match result {
                // Complete, and what it queued written as far as the
                // transport takes it (the tickets left go out with later
                // operations): the phase is over.
                Ok(()) if !self.conn.is_handshaking() => self.server_early = None,
                Ok(()) => {}
                Err(err) => {
                    if let Some(early) = &mut self.server_early {
                        early.failure = Some(HandshakeFailure::new(&err));
                    }
                    return Poll::Ready(Err(err));
                }
            }
        }
    }

    fn wake_both(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
    }
}
