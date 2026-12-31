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
use super::super::revocation::{Lookup, poll_answer};
use super::{Peer, ServerEvent, UdpServer, address_bytes};

/// The handshake of a client restarted on an established peer's address,
/// kept in its [`Peer`]: there is either one whose address was verified,
/// or up to [`MAX_UNVERIFIED`] unverified ECH retries, one per random,
/// beside any that only send their alert.
pub(super) struct Replacement {
    conn: ServerConnection,
    started: Duration,
    expires: Duration,
    // An unverified ECH retry: it waits for the second ClientHello, and
    // counts among the ECH retries until then.
    ech_retry: bool,
    // The `random` of its ClientHellos: another one is another client's.
    random: [u8; 32],
    // Failed: it only sends its alert, then goes.
    closing: bool,
    // As for a peer: an expired timer serviced while output waits.
    serviced_timeout: Option<Duration>,
    // One sealed datagram, owned until sent: its HelloRetryRequest first,
    // for an ECH retry, so that a failed send ends only this handshake.
    out: Vec<u8>,
    lookup: Lookup,
}

impl Replacement {
    /// Which of an address's handshakes goes first at its bound (the
    /// smallest): one that only sends its alert, then the oldest. Not the
    /// one that read least recently: an attacker refreshes its own for
    /// free with replayed ClientHellos.
    fn eviction_order(&self) -> (bool, Duration) {
        (!self.closing, self.started)
    }

    pub(super) fn next_due(&self) -> Duration {
        self.conn
            .next_timeout()
            .filter(|due| Some(*due) != self.serviced_timeout && !self.closing)
            .map_or(self.expires, |due| due.min(self.expires))
    }

    /// Counted among the unverified ECH retries.
    pub(super) fn unverified(&self) -> bool {
        self.ech_retry && !self.closing
    }

    /// Its random, if its address was verified and it has not failed.
    pub(super) fn verified(&self) -> Option<[u8; 32]> {
        (!self.ech_retry && !self.closing).then_some(self.random)
    }
}

/// How many unverified ECH retries of restarted clients an association
/// keeps at most, each under its own random, the oldest evicted first:
/// one forged ClientHello does not displace another client's, though four
/// sent after it, or a flood of ECH retries, can.
const MAX_UNVERIFIED: usize = 4;

/// Why the replaced association ended.
fn replaced() -> Error {
    Error::General("a new handshake from the same address replaced the DTLS association".into())
}

impl UdpServer {
    /// Takes a datagram from `source`, the admission address of an
    /// established peer still on it, that belongs to a new handshake from
    /// that address: a ClientHello, or once a verified one is under way, a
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
        let verified = entry.replacements.iter().find_map(Replacement::verified);
        if has_cid {
            // The new handshake's IDs join the demux only once it replaces
            // the association.
            let Some(verified) = verified.filter(|_| owner.is_none()) else {
                return false;
            };
            self.replacement_input(source, verified, len, now);
            return true;
        }
        if !Acceptor::is_client_hello(&self.buf[..len]) {
            return false;
        }
        let random = Acceptor::client_hello_random(&self.buf[..len]);
        // A pending handshake's own ClientHello (retransmitted, or
        // answering its HelloRetryRequest), or a later fragment of one,
        // which has no random: it goes to every handshake that holds the
        // start of a ClientHello it continues, as an attacker's handshake
        // may hold one too.
        let pending: Vec<[u8; 32]> = entry
            .replacements
            .iter()
            .filter(|r| !r.closing)
            .filter(|r| match random {
                Some(random) => r.random == random,
                None => r.conn.continues_client_hello(&self.buf[..len]),
            })
            .map(|r| r.random)
            .collect();
        if !pending.is_empty() {
            let datagram = (pending.len() > 1).then(|| self.buf[..len].to_vec());
            for (n, random) in pending.into_iter().enumerate() {
                if let Some(datagram) = datagram.as_ref().filter(|_| n > 0) {
                    self.buf[..len].copy_from_slice(datagram);
                }
                self.replacement_input(source, random, len, now);
            }
            return true;
        }
        if entry.retiring {
            return false;
        }
        // A later fragment that continues no handshake's ClientHello is
        // dropped: it could only start a message under a length of its
        // own choosing, which the real fragments would then not match.
        let Some(random) = random else {
            return true;
        };
        // Another client: the cookie exchange proves that it receives at
        // this address before anything is kept (RFC 9147 §5.11), so a
        // forged ClientHello costs one datagram no larger than its own.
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
            Ok(Accepted::EchRetry(conn)) => (conn, true),
            _ => return true,
        };
        let timeout = if ech_retry {
            // Unverified, it never takes the place of a handshake whose
            // address was verified.
            if verified.is_some() || !self.make_room_for_unverified(source) {
                return true;
            }
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            // The client receives at this address: its handshake takes the
            // place of any other under way there, verified or not.
            if let Some(entry) = self.peers.get_mut(&source) {
                entry.replacements.retain(|r| r.closing);
            }
            self.handshake_timeout
        };
        if let Some(entry) = self.peers.get_mut(&source) {
            entry.replacements.retain(|r| r.random != random);
            entry.replacements.push(Replacement {
                conn: *conn,
                started: now,
                expires: now.saturating_add(timeout),
                ech_retry,
                random,
                closing: false,
                serviced_timeout: None,
                out: if ech_retry { out } else { Vec::new() },
                lookup: None,
            });
        }
        true
    }

    /// Makes room for one more unverified ECH retry of a client restarted
    /// at `peer`: under the bound per address, then under that of all ECH
    /// retries. Returns false, having dropped nothing but the replacements
    /// of `peer` over its bound, when there is none.
    fn make_room_for_unverified(&mut self, peer: SocketAddr) -> bool {
        if let Some(entry) = self.peers.get_mut(&peer)
            && entry.replacements.len() >= MAX_UNVERIFIED
            && let Some(stale) = entry
                .replacements
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| r.eviction_order())
                .map(|(index, _)| index)
        {
            entry.replacements.remove(stale);
        }
        // Each eviction takes one unverified ECH retry.
        let mut retries = self.ech_retries();
        while retries >= self.max_ech_retries {
            if !self.drop_oldest_handshake(true) {
                return false;
            }
            retries -= 1;
        }
        true
    }

    /// Reads `self.buf[..len]` into `peer`'s replacement handshake with
    /// `random`.
    pub(super) fn replacement_input(
        &mut self,
        peer: SocketAddr,
        random: [u8; 32],
        len: usize,
        now: Duration,
    ) {
        let Some(replacement) = self.peers.get_mut(&peer).and_then(|entry| {
            entry
                .replacements
                .iter_mut()
                .find(|r| r.random == random && !r.closing)
        }) else {
            return;
        };
        match replacement.conn.read_datagram(&mut self.buf[..len], now) {
            Ok(received) => {
                let app = received.app_data().to_vec();
                self.after_replacement_input(peer, random, app, now);
            }
            Err(_) => self.fail_replacement(peer, random, now),
        }
    }

    /// Drives the lookups that `peer`'s replacement handshakes wait on, as
    /// `poll_peer_revocation` does for its association.
    pub(super) fn poll_replacement_revocations(&mut self, cx: &mut Context<'_>, peer: SocketAddr) {
        for random in self.replacement_randoms(peer) {
            while let Some(replacement) = self.peers.get_mut(&peer).and_then(|entry| {
                entry.replacements.iter_mut().find(|r| {
                    r.random == random && !r.closing && r.conn.pending_revocation().is_some()
                })
            }) {
                let start = self.start;
                let Poll::Ready(answered) = poll_answer(
                    &self.revocation,
                    &mut replacement.lookup,
                    &mut replacement.conn,
                    cx,
                    || start.elapsed(),
                ) else {
                    break;
                };
                let now = self.now();
                match answered {
                    Ok(()) => self.after_replacement_input(peer, random, Vec::new(), now),
                    Err(_) => self.fail_replacement(peer, random, now),
                }
            }
        }
    }

    /// Once the replacement's handshake completed, abandons the association
    /// it replaces (RFC 9147 §5.11) and reports it: [`ServerEvent::Failed`],
    /// then [`ServerEvent::Connected`] and the data that came with the
    /// Finished. Its pending output is discarded.
    fn after_replacement_input(
        &mut self,
        peer: SocketAddr,
        random: [u8; 32],
        app: Vec<Range<usize>>,
        now: Duration,
    ) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(index) = entry.replacements.iter().position(|r| r.random == random) else {
            return;
        };
        let conn = &entry.replacements[index].conn;
        let unanswered = conn.pending_revocation().is_some() && !self.revocation.is_attached();
        if unanswered || conn.peer_has_closed() {
            entry.replacements.remove(index);
            return;
        }
        if conn.is_handshaking() {
            return;
        }
        let replacement = entry.replacements.remove(index);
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
                // A replacement's output is its handshake flight.
                out_protocol: true,
                refused: None,
                active: peer,
                paths: None,
                probe: None,
                replacements: Vec::new(),
                lookup: replacement.lookup,
            },
        );
        self.touched.remove(&peer);
        self.replies.retain(|(owner, _, _)| *owner != Some(peer));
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

    /// After `peer`'s replacement handshake with `random` failed: keeps it
    /// only to send the alert it queued, as the blocking server does.
    fn fail_replacement(&mut self, peer: SocketAddr, random: [u8; 32], now: Duration) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(index) = entry.replacements.iter().position(|r| r.random == random) else {
            return;
        };
        let replacement = &mut entry.replacements[index];
        replacement.closing = true;
        replacement.out.clear();
        if !replacement
            .conn
            .write_datagram(&mut replacement.out, now)
            .unwrap_or(false)
        {
            entry.replacements.remove(index);
        }
    }

    fn replacement_randoms(&self, peer: SocketAddr) -> Vec<[u8; 32]> {
        self.peers
            .get(&peer)
            .map(|entry| entry.replacements.iter().map(|r| r.random).collect())
            .unwrap_or_default()
    }

    /// Acts on the replacements' timers and expiry, if due.
    pub(super) fn replacement_timers(&mut self, peer: SocketAddr, now: Duration) {
        for random in self.replacement_randoms(peer) {
            let Some(entry) = self.peers.get_mut(&peer) else {
                return;
            };
            let Some(index) = entry.replacements.iter().position(|r| r.random == random) else {
                continue;
            };
            let replacement = &mut entry.replacements[index];
            if replacement.expires <= now {
                entry.replacements.remove(index);
                continue;
            }
            let previous = replacement.conn.next_timeout();
            if replacement.closing
                || !previous
                    .is_some_and(|due| due <= now && Some(due) != replacement.serviced_timeout)
            {
                continue;
            }
            match replacement.conn.handle_timeout(now) {
                Ok(()) => {
                    replacement.serviced_timeout = previous
                        .filter(|previous| Some(*previous) == replacement.conn.next_timeout());
                }
                Err(_) => self.fail_replacement(peer, random, now),
            }
        }
    }

    /// Sends one datagram of one of `peer`'s replacement handshakes, if
    /// they have one. Returns whether it sent one. A failure ends that
    /// handshake only.
    pub(super) fn poll_replacement_output(
        &mut self,
        cx: &mut Context<'_>,
        peer: SocketAddr,
        now: Duration,
    ) -> bool {
        self.replacement_randoms(peer)
            .into_iter()
            .any(|random| self.poll_one_replacement_output(cx, peer, random, now))
    }

    fn poll_one_replacement_output(
        &mut self,
        cx: &mut Context<'_>,
        peer: SocketAddr,
        random: [u8; 32],
        now: Duration,
    ) -> bool {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(mut index) = entry.replacements.iter().position(|r| r.random == random) else {
            return false;
        };
        let replacement = &mut entry.replacements[index];
        if replacement.out.is_empty() {
            if replacement.closing {
                entry.replacements.remove(index);
                return false;
            }
            match replacement.conn.write_datagram(&mut replacement.out, now) {
                Ok(true) => {
                    replacement.serviced_timeout = None;
                    if replacement.ech_retry && !replacement.conn.answered_with_retry() {
                        // The second ClientHello returned the cookie, and
                        // the ServerHello flight is going out: the address
                        // is verified, and the other unverified handshakes
                        // from it go.
                        replacement.ech_retry = false;
                        replacement.started = now;
                        replacement.expires = now.saturating_add(self.handshake_timeout);
                        entry
                            .replacements
                            .retain(|r| r.random == random || !r.unverified());
                        let Some(kept) = entry.replacements.iter().position(|r| r.random == random)
                        else {
                            return false;
                        };
                        index = kept;
                    }
                }
                Ok(false) => return false,
                Err(_) => {
                    // A failure queued its alert: send that once.
                    self.fail_replacement(peer, random, now);
                    return false;
                }
            }
        }
        let replacement = &mut entry.replacements[index];
        let too_big = |len| replacement.conn.datagram_too_big(len);
        match poll_send_output(&mut replacement.out, true, too_big, |out| {
            self.socket.poll_send_to(cx, out, peer)
        }) {
            Poll::Ready(Ok(())) => {
                if replacement.closing {
                    entry.replacements.remove(index);
                }
                true
            }
            Poll::Ready(Err(_)) => {
                entry.replacements.remove(index);
                false
            }
            Poll::Pending => false,
        }
    }

    /// Evicts the oldest unverified ECH retry of a client restarted on an
    /// established peer's address, if it started before `before` (or there
    /// is no `before`); returns whether there was one.
    pub(super) fn drop_oldest_unverified_replacement(&mut self, before: Option<Duration>) -> bool {
        let oldest = self
            .peers
            .iter()
            .flat_map(|(peer, entry)| {
                entry
                    .replacements
                    .iter()
                    .filter(|r| r.unverified())
                    .map(|r| (r.started, *peer, r.random))
            })
            .min_by_key(|(started, ..)| *started)
            .filter(|(started, ..)| before.is_none_or(|before| *started < before));
        let Some((_, peer, random)) = oldest else {
            return false;
        };
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.replacements.retain(|r| r.random != random);
        }
        true
    }

    /// After `peer`'s association was removed: the replacement handshake
    /// whose address was verified, or else the newest unverified one,
    /// carries on as a pending handshake, admitted under the limits like a
    /// new one. The others are forgotten.
    pub(super) fn keep_replacements(&mut self, peer: SocketAddr, replacements: Vec<Replacement>) {
        let kept = replacements
            .into_iter()
            .filter(|r| !r.closing)
            .max_by_key(|r| (!r.ech_retry, r.started));
        let Some(replacement) = kept else {
            return;
        };
        if replacement.ech_retry {
            let mut retries = self.ech_retries();
            while retries >= self.max_ech_retries && self.drop_oldest_handshake(true) {
                retries -= 1;
            }
        } else {
            while self.handshakes() >= self.max_handshakes {
                if !self.drop_oldest_handshake(false) {
                    break;
                }
            }
        }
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
                // A replacement's output is its handshake flight.
                out_protocol: true,
                refused: None,
                active: peer,
                paths: None,
                probe: None,
                replacements: Vec::new(),
                lookup: replacement.lookup,
            },
        );
        self.physical.insert(peer, peer);
    }
}
