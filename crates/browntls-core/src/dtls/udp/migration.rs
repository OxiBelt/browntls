//! Socket path policy around the transport-independent RRC validator.

use alloc::vec::Vec;
use core::ops::Range;
use core::time::Duration;
use std::net::SocketAddr;

use crate::conn::SideData;
use crate::dtls::rrc::{self, Action, Validation};
use crate::dtls::{ConnectionCommon, Received};
use crate::error::Error;

/// The wrapper owns one validated destination and at most one candidate.
/// Application output and ordinary protocol output use only the bound path.
/// Socket-address validation shared by the blocking and Tokio adapters.
///
/// What goes to the candidate carries a peer CID that no other path saw
/// (RFC 9147 §9, RFC 9853 §9): the first spare the peer gave (its
/// NewConnectionId messages, such as the answer to
/// [`ConnectionCommon::request_connection_ids`]) of the length in use is
/// taken for that path, and becomes the ID in use when the candidate is
/// adopted; one taken for a candidate that is given up is not used again.
/// What still goes to the old path (the old-path probes of enhanced
/// validation, and everything until the candidate is adopted) carries the
/// ID used there so far. Without such a spare everything carries the ID in
/// use, which links the two paths.
///
/// The ID taken is held by the connection, not by this value: keep one
/// `UdpPathValidation` per connection for its life, or a new one's first
/// candidate is sent the ID taken for the last one's.
#[derive(Debug)]
pub struct UdpPathValidation {
    validation: Validation<SocketAddr>,
    selection: rrc::Selection,
    next_poll: Option<Duration>,
    pending_since: Option<Duration>,
    /// The validated address that the last adoption left, when the peer
    /// CID changed with it.
    left: Option<SocketAddr>,
}

impl UdpPathValidation {
    /// Starts validation from an established, already validated address.
    pub fn new<D: SideData>(
        conn: &ConnectionCommon<D>,
        active: SocketAddr,
        selection: rrc::Selection,
    ) -> Result<Self, Error> {
        Ok(Self {
            validation: conn.new_path_validation(active, selection, rrc::DEFAULT_TIMEOUT)?,
            selection,
            next_poll: None,
            pending_since: None,
            left: None,
        })
    }

    /// The validated address that the last adoption of a candidate left
    /// behind, when the peer CID changed with it, once: what was sealed
    /// before (and not sent yet) carries the old path's ID, so it may go
    /// to that address, or nowhere, but never to the new one.
    pub fn take_left_path(&mut self) -> Option<SocketAddr> {
        self.left.take()
    }

    /// The active validated transport address.
    pub fn active(&self) -> SocketAddr {
        *self.validation.bound_path()
    }

    /// The candidate being validated, when one is pending.
    pub fn pending(&self) -> Option<SocketAddr> {
        self.validation.pending_path().copied()
    }

    /// The next probe or expiry time on the connection clock.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.next_poll
    }

    /// Only checked records grant credit. Foreign paths must carry a CID;
    /// a third path cannot satisfy a probe or replace a pending candidate.
    /// Application data is released per record, only on the validated path
    /// at that point in the datagram. Pre-validation data is discarded.
    pub fn input<D: SideData>(
        &mut self,
        conn: &mut ConnectionCommon<D>,
        received: &Received,
        datagram: &[u8],
        source: SocketAddr,
        now: Duration,
        send: &mut impl FnMut(&[u8], SocketAddr),
    ) -> Result<Vec<Range<usize>>, Error> {
        self.input_from(conn, received, datagram, source, None, now, send)
    }

    /// Like [`Self::input`], for a datagram that arrived on a local socket
    /// that is no longer preferred, such as the socket a client replaced,
    /// whose path sent with the peer ID `old_path_id`. A challenge there is
    /// answered with `path_drop` instead of `path_response` (RFC 9853
    /// §5.2), so that a peer validating that path moves on to the new one at
    /// once, and under `old_path_id`, so that no ID used since appears on
    /// that path (RFC 9853 §9, RFC 9147 §11). Record `old_path_id` when
    /// leaving the path, before any rotation. Nothing is answered when that
    /// ID is no longer valid (the peer asked for an immediate change since)
    /// or differs in length from the ID in use.
    #[allow(clippy::too_many_arguments)]
    pub fn input_on_old_path<D: SideData>(
        &mut self,
        conn: &mut ConnectionCommon<D>,
        received: &Received,
        datagram: &[u8],
        source: SocketAddr,
        old_path_id: &[u8],
        now: Duration,
        send: &mut impl FnMut(&[u8], SocketAddr),
    ) -> Result<Vec<Range<usize>>, Error> {
        self.input_from(
            conn,
            received,
            datagram,
            source,
            Some(old_path_id),
            now,
            send,
        )
    }

    /// [`Self::input`], or with `old_path_id` [`Self::input_on_old_path`].
    #[allow(clippy::too_many_arguments)]
    fn input_from<D: SideData>(
        &mut self,
        conn: &mut ConnectionCommon<D>,
        received: &Received,
        datagram: &[u8],
        source: SocketAddr,
        old_path_id: Option<&[u8]>,
        now: Duration,
        send: &mut impl FnMut(&[u8], SocketAddr),
    ) -> Result<Vec<Range<usize>>, Error> {
        let preferred = old_path_id.is_none();
        let mut app = Vec::new();
        let mut ranges = received.app_data().iter().peekable();
        for record in received.authenticated_records() {
            let active = source == self.active();
            if !active
                && (record.connection_id().is_none()
                    || self.pending().is_some_and(|pending| pending != source))
            {
                continue;
            }
            if !conn.peer_has_closed() && !conn.has_sent_close_notify() {
                // RFC 9853 §5.2 uses the responder's local preference. A
                // socket remains preferred when the peer changes address.
                let before = self.active();
                let action = conn.handle_path_record(
                    &mut self.validation,
                    record,
                    datagram,
                    source,
                    preferred,
                    now,
                )?;
                self.execute(conn, action, before, old_path_id, send)?;
            }
            let authenticated = record.range();
            while let Some(range) = ranges.peek().copied() {
                if range.end > authenticated.end {
                    break;
                }
                if source == self.active() && range.start >= authenticated.start {
                    app.push(range.clone());
                }
                ranges.next();
            }
        }
        self.schedule(now);
        Ok(app)
    }

    /// Drives due probes through the caller's send operation.
    pub fn poll<D: SideData>(
        &mut self,
        conn: &mut ConnectionCommon<D>,
        now: Duration,
        send: &mut impl FnMut(&[u8], SocketAddr),
    ) -> Result<(), Error> {
        if conn.peer_has_closed() || conn.has_sent_close_notify() {
            self.next_poll = None;
            return Ok(());
        }
        // A validator waiting for amplification credit has no deadline.
        // Bound that wait too, without allocating or retaining app data.
        // Three stage lengths leave time for both enhanced/basic stages.
        if self
            .pending_since
            .is_some_and(|since| now.saturating_sub(since) >= rrc::DEFAULT_TIMEOUT * 3)
        {
            conn.release_new_path_cid();
            let left = self.left;
            *self = Self::new(conn, self.active(), self.selection)?;
            self.left = left;
            return Ok(());
        }
        if self.next_poll.is_some_and(|due| due <= now) {
            let action = conn.poll_path_validation(&mut self.validation, now)?;
            let before = self.active();
            self.execute(conn, action, before, None, send)?;
            let next = now.saturating_add(rrc::DEFAULT_TIMEOUT / rrc::MAX_PROBES as u32);
            self.next_poll = Some(self.validation.deadline().map_or(next, |due| due.min(next)));
        }
        self.schedule(now);
        Ok(())
    }

    fn schedule(&mut self, now: Duration) {
        if self.pending().is_none() {
            self.pending_since = None;
            self.next_poll = None;
        } else {
            self.pending_since.get_or_insert(now);
            // Poll on a fixed cadence, independently of input.
            // The first probe is immediate; further probes are paced.
            self.next_poll.get_or_insert(now);
        }
    }

    fn execute<D: SideData>(
        &mut self,
        conn: &mut ConnectionCommon<D>,
        action: Action<SocketAddr>,
        before: SocketAddr,
        old_path_id: Option<&[u8]>,
        send: &mut impl FnMut(&[u8], SocketAddr),
    ) -> Result<(), Error> {
        match action {
            Action::Send { path, message } => {
                // The validator has already reserved this exact protected
                // size. Never reserve twice or refund credit after a socket
                // failure.
                let reserved = conn.rrc_record_len()?;
                let mut out = Vec::new();
                if let Some(id) = old_path_id {
                    if !conn.send_rrc_on_path(&message, id, &mut out)? {
                        // Rather no answer than one that links the two paths.
                        return Ok(());
                    }
                } else if self.pending() == Some(path) {
                    conn.send_rrc_on_new_path(&message, &mut out)?;
                } else {
                    conn.send_rrc(&message, &mut out)?;
                }
                if out.len() > reserved {
                    return Err(Error::EncryptError);
                }
                send(&out, path);
            }
            // `before` is the address the adoption left.
            Action::Adopt { .. } => {
                if conn.adopt_new_path_cid() {
                    self.left = Some(before);
                }
            }
            Action::Keep { .. } | Action::Failed { .. } => conn.release_new_path_cid(),
            Action::None => {}
        }
        Ok(())
    }
}
