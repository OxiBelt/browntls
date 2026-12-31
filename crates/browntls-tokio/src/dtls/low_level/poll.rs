//! The poll loop of [`DtlsDriver`]: flushing, timers and reading.
//!
//! It follows `UdpClient::poll_run` and `UdpClient::poll_flush` without
//! the path validation those run, over any [`DatagramTransport`].

use std::future::poll_fn;
use std::io;
use std::ops::DerefMut;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::dtls::ConnectionCommon;
use browntls_core::{Error, SideData};
use tokio::io::ReadBuf;

use super::super::revocation::poll_answer;
use super::super::wait::{Wait, transient};
use super::super::{IO_BURST, READS_AHEAD, budget_spent, io_error, poll_send_output};
use super::{DatagramTransport, DtlsDriver, MAX_EARLY_DATAGRAMS};

/// What an operation waits for before it returns.
#[derive(Clone, Copy)]
pub(super) enum Goal {
    /// The handshake completed.
    Handshake,
    /// A record of application data, or the peer's `close_notify`.
    Receive,
    /// A datagram of early data, or the end of the handshake (server).
    EarlyData,
}

impl<T, C> DtlsDriver<T, C> {
    pub(super) fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    pub(super) fn wait(&self) -> Wait {
        Wait {
            deadline: self
                .timeout
                .map(|timeout| self.now().saturating_add(timeout)),
            sleep: None,
        }
    }
}

impl<T, C, D> DtlsDriver<T, C>
where
    T: DatagramTransport,
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    pub(super) async fn handshake_until(&mut self, wait: &mut Wait) -> io::Result<()> {
        if self.closing && self.conn.is_handshaking() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "DTLS connection closed during the handshake",
            ));
        }
        poll_fn(|cx| self.poll_run(cx, wait, Goal::Handshake)).await
    }

    pub(super) async fn flush_until(&mut self, wait: &mut Wait) -> io::Result<()> {
        poll_fn(|cx| {
            let mut budget = IO_BURST;
            self.poll_flush(cx, wait, &mut budget)
        })
        .await?;
        // A failure while writing is reported once its alert is sent, to
        // this and every later operation that flushes.
        match &self.failure {
            Some(error) => Err(io_error(error.clone())),
            None => Ok(()),
        }
    }

    /// Sends the pending datagram, then everything the connection has to
    /// send. A datagram leaves `out` only once the transport took it all,
    /// or refused it as too big: the connection's own output then backs
    /// off and is written again, and application data is dropped with the
    /// error, as on `UdpClient`.
    pub(super) fn poll_flush(
        &mut self,
        cx: &mut Context<'_>,
        wait: &mut Wait,
        budget: &mut usize,
    ) -> Poll<io::Result<()>> {
        loop {
            wait.check(self.now())?;
            if *budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            *budget -= 1;
            if self.out.is_empty() {
                let now = self.now();
                match self.conn.write_datagram(&mut self.out, now) {
                    Ok(true) => self.out_protocol = true,
                    Ok(false) => return Poll::Ready(Ok(())),
                    Err(error) => {
                        self.out.clear();
                        if self.failure.is_some() {
                            return Poll::Ready(Err(io_error(error)));
                        }
                        // The connection failed while writing (its output
                        // limit, say) and queued its fatal alert: this
                        // loop sends it, and operations report the error.
                        self.failure = Some(error);
                        continue;
                    }
                }
            }
            let conn = &mut self.conn;
            let too_big = |len| conn.datagram_too_big(len);
            let transport = &mut self.transport;
            let send = |data: &[u8]| transport.poll_send(cx, data);
            match poll_send_output(&mut self.out, self.out_protocol, too_big, send) {
                Poll::Pending => {
                    // Do not advance core timers while this exact datagram
                    // still waits for the transport. The operation timer
                    // must still wake a blocked transport at its deadline.
                    wait.poll_wake(cx, self.origin, None);
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(result) => result?,
            }
        }
    }

    /// Fails the driver for too many unread early data records. The core
    /// has no fatal alert to queue for this: a `close_notify`, sent best
    /// effort like an alert, ends the peer's handshake.
    fn fail_early_overflow(&mut self) {
        self.conn.send_close_notify();
        self.failure = Some(Error::General(
            "too many unread DTLS early data records".into(),
        ));
    }

    pub(super) fn poll_run(
        &mut self,
        cx: &mut Context<'_>,
        wait: &mut Wait,
        goal: Goal,
    ) -> Poll<io::Result<()>> {
        let mut budget = IO_BURST;
        loop {
            if let Some(error) = self.failure.clone() {
                // Best effort to send the alert without hiding the
                // original failure behind blocked I/O or another error.
                let _ = self.poll_flush(cx, wait, &mut budget);
                return Poll::Ready(Err(io_error(error)));
            }
            ready!(self.poll_flush(cx, wait, &mut budget))?;
            if self.failure.is_some() {
                continue;
            }
            let now = self.now();
            wait.check(now)?;
            // Even a send-only caller must service elapsed retransmission
            // and ACK timers before considering the operation complete.
            // Datagrams that already arrived go first, though: one may be
            // the ACK that ends a retransmission, which a driver nobody
            // polled for a while would otherwise count towards giving up
            // on a peer that answered in time. At most `READS_AHEAD`
            // datagrams read, across operations, so that a flood cannot
            // hold an expired timer back.
            let expired = self.conn.next_timeout().is_some_and(|timer| timer <= now);
            if !expired {
                self.reads_ahead = 0;
            }
            let ahead = expired && self.reads_ahead < READS_AHEAD;
            if ahead && self.received.is_empty() {
                if budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                budget -= 1;
                match self.poll_read(cx) {
                    Poll::Ready(Ok(())) => {
                        self.reads_ahead += 1;
                        continue;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    // A spent Tokio budget hides what waits: yield, and
                    // read on first in the next poll. Counted like a read,
                    // so that a caller that always polls with a spent
                    // budget cannot hold the timer back for ever.
                    Poll::Pending if budget_spent() => {
                        self.reads_ahead += 1;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Poll::Pending => {}
                }
            }
            // A receive returns data read so first; the next one reads on.
            // Other operations cannot read past unread data: they act on
            // the timer.
            let deliver_first = ahead && !self.received.is_empty() && matches!(goal, Goal::Receive);
            if expired && !deliver_first {
                if budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                budget -= 1;
                self.reads_ahead = 0;
                if let Err(error) = self.conn.handle_timeout(now) {
                    self.failure = Some(error);
                }
                continue;
            }
            if self.conn.return_routability_checks_negotiated() {
                // The core never answers the peer's path challenges, and
                // this driver runs no path validation: the peer's checks
                // would fail and the association stall. The pending
                // flight (the client's Finished, say) has been flushed.
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "DTLS return routability checks are not supported by the DTLS driver",
                )));
            }
            let handshaking = self.conn.is_handshaking();
            let done = match goal {
                // Once the final flight is all sent: a flight of more than
                // ten records leaves in parts as the peer acknowledges
                // them, and a caller that only sends afterwards would
                // stall the peer's handshake. Data that arrives meanwhile
                // ends the wait, for `recv` to take.
                Goal::Handshake => {
                    !handshaking
                        && (!self.conn.final_flight_unsent()
                            || !self.received.is_empty()
                            || self.conn.peer_has_closed())
                }
                Goal::Receive => {
                    !self.received.is_empty() || (!handshaking && self.conn.peer_has_closed())
                }
                Goal::EarlyData => !self.early.is_empty() || !handshaking,
            };
            if done {
                return Poll::Ready(Ok(()));
            }
            if handshaking && self.conn.peer_has_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "peer closed during the DTLS handshake",
                )));
            }
            // While a lookup is under way, reads and timers go on.
            if self.conn.pending_revocation().is_some()
                && let Poll::Ready(answered) = self.poll_revocation(cx)
            {
                answered?;
                continue;
            }
            if !self.received.is_empty() {
                // The connection reports application data only once the
                // handshake completed, so this is not reached. Reading on
                // would overwrite that plaintext: refuse instead, and let
                // `recv` take it.
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DTLS application data arrived before the handshake completed",
                )));
            }
            if budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            budget -= 1;
            // No plaintext range refers to `input` here (checked above).
            match self.poll_read(cx) {
                Poll::Pending => {
                    wait.poll_wake(cx, self.origin, self.conn.next_timeout());
                    return Poll::Pending;
                }
                Poll::Ready(result) => result?,
            }
        }
    }

    /// Answers the query that the connection waits on. `Ready(Ok)` also
    /// stands for a connection that failed over the answer: the caller
    /// reports `failure`, after its alert.
    fn poll_revocation(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.revocation.is_attached() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live OCSP checks need a revocation fetcher on the DTLS driver",
            )));
        }
        let origin = self.origin;
        let answered = ready!(poll_answer(
            &self.revocation,
            &mut self.lookup,
            &mut *self.conn,
            cx,
            || origin.elapsed(),
        ));
        if let Err(error) = answered {
            self.failure = Some(error);
        }
        Poll::Ready(Ok(()))
    }

    /// Reads one datagram from the transport and processes it. `Ready(Ok)`
    /// also stands for a transient transport error: the caller loops on.
    /// The caller checks that no plaintext range refers to `input`.
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // No plaintext range refers to `input` (see above): this read may
        // overwrite it.
        let base = self.input.as_ptr();
        let mut input = ReadBuf::new(&mut self.input);
        match self.transport.poll_recv(cx, &mut input) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) if transient(&error) => return Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        // A transport may replace the `ReadBuf` it was lent; only a
        // datagram written into `input` is accepted.
        let filled = input.filled();
        let len = filled.len();
        let in_place = std::ptr::eq(filled.as_ptr(), base);
        let now = self.now();
        let Some(datagram) = self.input.get_mut(..len).filter(|_| in_place) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram transport filled a buffer other than the one lent",
            )));
        };
        match self.conn.read_datagram(datagram, now) {
            Ok(received) => {
                self.received.extend(received.app_data().iter().cloned());
                // Early data is copied out at once: the next read of the
                // handshake overwrites `input`. The cap counts the records
                // queued here, whatever their size; `max_early_data_size`
                // bounds the bytes. The connection counts a record past the
                // cap as accepted, so it fails the driver rather than being
                // dropped.
                for range in received.early_data() {
                    if self.early.len() >= MAX_EARLY_DATAGRAMS {
                        self.fail_early_overflow();
                        break;
                    }
                    if let Some(data) = datagram.get(range.clone()) {
                        self.early.push_back(data.to_vec());
                    }
                }
            }
            Err(error) => self.failure = Some(error),
        }
        Poll::Ready(Ok(()))
    }
}
