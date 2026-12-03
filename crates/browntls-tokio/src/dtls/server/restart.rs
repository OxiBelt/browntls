//! A client restarted on the address of an established peer (RFC 9147
//! §5.11, RFC 6347 §4.2.8): its handshake runs beside the association it
//! replaces, which keeps working until the new client's Finished arrives.

use std::net::SocketAddr;
use std::ops::Range;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::Error;
use browntls_core::dtls::{Accepted, Acceptor, ServerConnection};

use super::super::poll_send_output;
use super::{Peer, ServerEvent, UdpServer, address_bytes};

/// The handshake of a client restarted on an established peer's address.
/// There is at most one per association, kept in its [`Peer`].
pub(super) struct Replacement {
    conn: ServerConnection,
    started: Duration,
    expires: Duration,
    // An unverified ECH retry: it waits for the second ClientHello.
    ech_retry: bool,
    // As for a peer: an expired timer serviced while output waits.
    serviced_timeout: Option<Duration>,
    // One sealed datagram, owned until sent.
    out: Vec<u8>,
}

impl Replacement {
    pub(super) fn next_due(&self) -> Duration {
        self.conn
            .next_timeout()
            .filter(|due| Some(*due) != self.serviced_timeout)
            .map_or(self.expires, |due| due.min(self.expires))
    }
}

/// Why the replaced association ended.
fn replaced() -> Error {
    Error::General("a new handshake from the same address replaced the DTLS association".into())
}

impl UdpServer {
    /// Takes a datagram from `source`, the admission address of an
    /// established peer still on it, that belongs to a new handshake from
    /// that address: a ClientHello, or once such a handshake is under way, a
    /// datagram with a CID that no association owns. Returns whether it took
    /// the datagram. `owner` is the association that the CID or the address
    /// routes to.
    pub(super) fn restart_input(
        &mut self,
        source: SocketAddr,
        owner: Option<SocketAddr>,
        has_cid: bool,
        len: usize,
        now: Duration,
    ) -> bool {
        let Some(entry) = self.peers.get(&source) else {
            return false;
        };
        // A migrated association keeps its handle reserved, as before.
        if !entry.connected || entry.active != source {
            return false;
        }
        let pending = entry.replacement.is_some();
        if has_cid {
            // The new handshake's IDs join the demux only once it replaces
            // the association.
            if owner.is_some() || !pending {
                return false;
            }
            self.replacement_input(source, len, now);
            return true;
        }
        if !Acceptor::is_client_hello(&self.buf[..len]) {
            return false;
        }
        if pending {
            self.replacement_input(source, len, now);
            return true;
        }
        if entry.retiring {
            return false;
        }
        // The cookie exchange proves the client receives at this address
        // before anything is kept (RFC 9147 §5.11): a forged ClientHello
        // costs one datagram, no larger than its own.
        let mut out = Vec::new();
        let accepted = self.acceptor.accept_restart(
            &mut self.buf[..len],
            &address_bytes(source),
            &mut out,
            now,
        );
        let (conn, ech_retry) = match accepted {
            Ok(Accepted::Retry | Accepted::Rejected) => {
                if self.retry.is_none() {
                    self.retry = Some((source, out));
                }
                return true;
            }
            Ok(Accepted::Connection(conn)) => (conn, false),
            Ok(Accepted::EchRetry(conn)) => {
                self.replies.push_back((source, source, out));
                (conn, true)
            }
            _ => return true,
        };
        let timeout = if ech_retry {
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            self.handshake_timeout
        };
        if let Some(entry) = self.peers.get_mut(&source) {
            entry.replacement = Some(Box::new(Replacement {
                conn: *conn,
                started: now,
                expires: now.saturating_add(timeout),
                ech_retry,
                serviced_timeout: None,
                out: Vec::new(),
            }));
        }
        true
    }

    /// Reads `self.buf[..len]` into `peer`'s replacement handshake.
    pub(super) fn replacement_input(&mut self, peer: SocketAddr, len: usize, now: Duration) {
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacement.as_mut())
        else {
            return;
        };
        match replacement.conn.read_datagram(&mut self.buf[..len], now) {
            Ok(received) => {
                if replacement.ech_retry && !replacement.conn.answered_with_retry() {
                    // The second ClientHello returned the cookie.
                    replacement.ech_retry = false;
                    replacement.started = now;
                    replacement.expires = now.saturating_add(self.handshake_timeout);
                }
                let app = received.app_data().to_vec();
                self.after_replacement_input(peer, app, now);
            }
            Err(_) => self.drop_replacement(peer),
        }
    }

    /// Once the replacement's handshake completed, abandons the association
    /// it replaces (RFC 9147 §5.11) and reports it: [`ServerEvent::Failed`],
    /// then [`ServerEvent::Connected`] and the data that came with the
    /// Finished. Its pending output is discarded.
    fn after_replacement_input(&mut self, peer: SocketAddr, app: Vec<Range<usize>>, now: Duration) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(replacement) = entry.replacement.as_ref() else {
            return;
        };
        if replacement.conn.pending_revocation().is_some() || replacement.conn.peer_has_closed() {
            entry.replacement = None;
            return;
        }
        if replacement.conn.is_handshaking() {
            return;
        }
        let Some(replacement) = entry.replacement.take() else {
            return;
        };
        let old = std::mem::replace(
            entry,
            Peer {
                conn: replacement.conn,
                started: now,
                expires: now,
                connected: true,
                ech_retry: false,
                retiring: false,
                client_auth: false,
                early: false,
                serviced_timeout: None,
                out: replacement.out,
                active: peer,
                paths: None,
                probe: None,
                replacement: None,
            },
        );
        self.touched.remove(&peer);
        self.replies.retain(|(owner, _, _)| *owner != peer);
        if !old.retiring {
            self.events.push_back(ServerEvent::Failed(peer, replaced()));
        }
        self.events.push_back(ServerEvent::Connected(peer));
        for range in app.into_iter().filter(|range| range.end <= self.buf.len()) {
            self.events
                .push_back(ServerEvent::Received(peer, self.buf[range].to_vec()));
        }
        self.refresh_peer(peer);
    }

    /// Acts on the replacement's timer and expiry, if due.
    pub(super) fn replacement_timers(&mut self, peer: SocketAddr, now: Duration) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(replacement) = entry.replacement.as_mut() else {
            return;
        };
        if replacement.expires <= now {
            entry.replacement = None;
            return;
        }
        let previous = replacement.conn.next_timeout();
        if !previous.is_some_and(|due| due <= now && Some(due) != replacement.serviced_timeout) {
            return;
        }
        match replacement.conn.handle_timeout(now) {
            Ok(()) => {
                replacement.serviced_timeout =
                    previous.filter(|previous| Some(*previous) == replacement.conn.next_timeout());
            }
            Err(_) => entry.replacement = None,
        }
    }

    /// Sends one datagram of `peer`'s replacement handshake, if it has one.
    /// Returns whether it sent one.
    pub(super) fn poll_replacement_output(
        &mut self,
        cx: &mut Context<'_>,
        peer: SocketAddr,
        now: Duration,
    ) -> bool {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(replacement) = entry.replacement.as_mut() else {
            return false;
        };
        if replacement.out.is_empty() {
            match replacement.conn.write_datagram(&mut replacement.out, now) {
                Ok(true) => replacement.serviced_timeout = None,
                Ok(false) => return false,
                Err(_) => {
                    // A failure queued its alert: send that once.
                    replacement.out.clear();
                    let alert = replacement
                        .conn
                        .write_datagram(&mut replacement.out, now)
                        .unwrap_or(false);
                    if !alert {
                        entry.replacement = None;
                        return false;
                    }
                }
            }
        }
        let too_big = |len| replacement.conn.datagram_too_big(len);
        match poll_send_output(&mut replacement.out, too_big, |out| {
            self.socket.poll_send_to(cx, out, peer)
        }) {
            Poll::Ready(Ok(())) => true,
            Poll::Ready(Err(_)) => {
                entry.replacement = None;
                false
            }
            Poll::Pending => false,
        }
    }

    /// Forgets `peer`'s replacement handshake. The association it would
    /// have replaced stays.
    fn drop_replacement(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.replacement = None;
        }
    }

    /// After `peer`'s association was removed: its replacement handshake, if
    /// one was under way, carries on as a pending handshake (counted against
    /// the limits from now on).
    pub(super) fn keep_replacement(&mut self, peer: SocketAddr, replacement: Replacement) {
        self.peers.insert(
            peer,
            Peer {
                conn: replacement.conn,
                started: replacement.started,
                expires: replacement.expires,
                connected: false,
                ech_retry: replacement.ech_retry,
                retiring: false,
                client_auth: false,
                early: false,
                serviced_timeout: replacement.serviced_timeout,
                out: replacement.out,
                active: peer,
                paths: None,
                probe: None,
                replacement: None,
            },
        );
        self.physical.insert(peer, peer);
    }
}
