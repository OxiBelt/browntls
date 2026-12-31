//! A client restarted on the address of a connected client (RFC 9147
//! §5.11, RFC 6347 §4.2.8): its handshake runs beside the association it
//! replaces, which keeps working until the new client's Finished arrives.

use alloc::vec::Vec;
use core::cmp::Reverse;
use core::time::Duration;
use std::net::SocketAddr;

use super::super::{address_bytes, flush, is_datagram_too_big};
use super::{Peer, ServerEvent, UdpServer, revocation};
use crate::dtls::{Accepted, Acceptor, ServerConnection};
use crate::error::Error;
use crate::log::debug;

/// The handshake of a client restarted on a connected client's address,
/// kept in its [`Peer`]: there is either one whose address was verified,
/// or up to [`MAX_UNVERIFIED`] unverified ECH retries, one per random.
pub(super) struct Replacement {
    pub(super) conn: ServerConnection,
    pub(super) started: Duration,
    pub(super) expires: Duration,
    /// An unverified ECH retry: it waits for the second ClientHello, and
    /// counts in `ech_retries` until then.
    pub(super) ech_retry: bool,
    /// The `random` of its ClientHellos: another one is another client's.
    pub(super) random: [u8; 32],
    /// The last OCSP query reported for it.
    revocation: Option<u64>,
}

impl Replacement {
    pub(super) fn next_due(&self) -> Duration {
        self.conn
            .next_timeout()
            .map_or(self.expires, |timer| timer.min(self.expires))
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
    /// Takes a datagram from `source`, the admission address of a connected
    /// client still on it, that belongs to a new handshake from that
    /// address: a ClientHello, or once a verified one is under way, a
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
        let verified = entry
            .replacements
            .iter()
            .find(|r| !r.ech_retry)
            .map(|r| r.random);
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
        // A later fragment that continues no handshake's ClientHello is
        // dropped: it could only start a message under a length of its
        // own choosing, which the real fragments would then not match.
        let Some(random) = random else {
            return true;
        };
        // In ECH split mode, an offer that decrypts is a back-end server's.
        if self.split_refuses_restart(len) {
            return true;
        }
        // Another client: the cookie exchange proves that it receives at
        // this address before anything is kept (RFC 9147 §5.11), so a
        // forged ClientHello costs one datagram no larger than its own.
        self.out.clear();
        let accepted = self.acceptor.accept_restart(
            &mut self.buf[..len],
            &address_bytes(&source),
            &mut self.out,
            now,
        );
        // Should the two parsers ever disagree on the datagram, the
        // server's own still finishes no handshake with ECH accepted.
        if accepted
            .as_ref()
            .is_ok_and(|accepted| self.split_refuses_local(accepted))
        {
            debug!("DTLS: ECH split mode completes no handshake with ECH accepted");
            return true;
        }
        let (conn, ech_retry) = match accepted {
            Ok(Accepted::Retry | Accepted::Rejected) => {
                if let Err(err) = self.socket.send_to(&self.out, source) {
                    debug!("DTLS: could not answer a ClientHello: {err}");
                }
                return true;
            }
            Ok(Accepted::Connection(conn)) => (conn, false),
            Ok(Accepted::EchRetry(conn)) => (conn, true),
            Ok(_) => return true,
            Err(err) => {
                debug!("DTLS: datagram not accepted: {err}");
                return true;
            }
        };
        let timeout = if ech_retry {
            // Unverified, it never takes the place of a handshake whose
            // address was verified.
            if verified.is_some() {
                debug!("DTLS: an unverified restart left a verified one in place");
                return true;
            }
            let hello_retry = core::mem::take(&mut self.out);
            if !self.make_room_for_unverified(source) {
                debug!("DTLS: too many ECH retries for a restarted client");
                return true;
            }
            if let Err(err) = self.socket.send_to(&hello_retry, source) {
                debug!("DTLS: could not send a HelloRetryRequest: {err}");
            }
            self.out = hello_retry;
            self.ech_retries += 1;
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            // The client receives at this address: its handshake takes the
            // place of any other under way there, verified or not.
            self.take_replacements(source);
            self.handshake_timeout
        };
        let Some(entry) = self.peers.get_mut(&source) else {
            return true;
        };
        entry.replacements.push(Replacement {
            conn: *conn,
            started: now,
            expires: now.saturating_add(timeout),
            ech_retry,
            random,
            revocation: None,
        });
        self.after_replacement_input(source, random, Vec::new());
        true
    }

    /// Makes room for one more unverified ECH retry of a client restarted
    /// at `peer`: under the bound per address, then under that of all ECH
    /// retries. Returns false, having dropped nothing but the replacements
    /// of `peer` over its bound, when there is none.
    fn make_room_for_unverified(&mut self, peer: SocketAddr) -> bool {
        let oldest = self.peers.get(&peer).and_then(|entry| {
            (entry.replacements.len() >= MAX_UNVERIFIED)
                .then(|| entry.replacements.iter().min_by_key(|r| r.started))
                .flatten()
                .map(|r| r.random)
        });
        if let Some(oldest) = oldest {
            debug!("DTLS: too many restarts from one address, dropping the oldest");
            self.take_replacement(peer, oldest);
        }
        while self.ech_retries >= self.max_ech_retries {
            if !self.drop_oldest_handshake(true) {
                return false;
            }
        }
        true
    }

    /// The replacement handshake of `peer` with `random`.
    fn replacement_mut(&mut self, peer: SocketAddr, random: [u8; 32]) -> Option<&mut Replacement> {
        self.peers
            .get_mut(&peer)?
            .replacements
            .iter_mut()
            .find(|r| r.random == random)
    }

    /// The replacement handshake of `peer` whose address was verified.
    pub(super) fn verified_replacement(&self, peer: SocketAddr) -> Option<[u8; 32]> {
        self.peers
            .get(&peer)?
            .replacements
            .iter()
            .find(|r| !r.ech_retry)
            .map(|r| r.random)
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
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacements.iter_mut().find(|r| r.random == random))
        else {
            return;
        };
        match replacement.conn.read_datagram(&mut self.buf[..len], now) {
            Ok(received) => {
                let app = received.app_data().to_vec();
                self.after_replacement_input(peer, random, app);
            }
            Err(err) => self.drop_replacement(peer, random, &err),
        }
    }

    /// Sends what the replacement queued, and once its handshake completed,
    /// abandons the association it replaces (RFC 9147 §5.11) and reports
    /// it: [`ServerEvent::Failed`] (unless its `Closed` is queued), then
    /// [`ServerEvent::Connected`] and the data that came with the Finished.
    pub(super) fn after_replacement_input(
        &mut self,
        peer: SocketAddr,
        random: [u8; 32],
        app: Vec<core::ops::Range<usize>>,
    ) {
        if let Err(err) = self.flush_replacement(peer, random) {
            return self.drop_replacement(peer, random, &err);
        }
        let now = self.now();
        let handshake_timeout = self.handshake_timeout;
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(replacement) = entry.replacements.iter_mut().find(|r| r.random == random) else {
            return;
        };
        if replacement.ech_retry && !replacement.conn.answered_with_retry() {
            // The second ClientHello returned the cookie, and the
            // ServerHello flight went out: the address is verified, and
            // the other unverified handshakes from it are dropped.
            replacement.ech_retry = false;
            replacement.started = now;
            replacement.expires = now.saturating_add(handshake_timeout);
            self.ech_retries -= 1;
            let (kept, others) = core::mem::take(&mut entry.replacements)
                .into_iter()
                .partition(|r| r.random == random);
            entry.replacements = kept;
            self.release(&others);
        }
        let Some(replacement) = self.replacement_mut(peer, random) else {
            return;
        };
        let query = revocation::unreported(&replacement.conn, &mut replacement.revocation);
        if replacement.conn.pending_revocation().is_some() && !self.revocation_events {
            return self.drop_replacement(peer, random, &revocation::unsupported());
        }
        if let Some(query) = query {
            self.events
                .push_back(ServerEvent::RevocationPending(peer, query));
        }
        let Some(replacement) = self.replacement_mut(peer, random) else {
            return;
        };
        if replacement.conn.peer_has_closed() {
            return self.drop_replacement(peer, random, &replaced());
        }
        if replacement.conn.is_handshaking() {
            self.schedule_replacement(peer);
            return;
        }
        let Some(replacement) = self
            .take_replacements(peer)
            .into_iter()
            .find(|r| r.random == random)
        else {
            return;
        };
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let stale_close = entry.conn.peer_has_closed();
        *entry = Peer {
            conn: replacement.conn,
            started: now,
            expires: now,
            connected: true,
            ech_retry: false,
            scheduled: None,
            client_auth: false,
            revocation: None,
            early: false,
            active: peer,
            paths: None,
            replacements: Vec::new(),
            // Its `Closed` is queued: popping it leaves this one.
            stale_close,
        };
        debug!("DTLS: a restarted client replaced its old association");
        self.touched.retain(|addr| *addr != peer);
        self.cids.remove(peer);
        if !stale_close {
            self.events.push_back(ServerEvent::Failed(peer, replaced()));
        }
        self.events.push_back(ServerEvent::Connected(peer));
        for range in app.into_iter().filter(|range| range.end <= self.buf.len()) {
            self.events
                .push_back(ServerEvent::Received(peer, self.buf[range].to_vec()));
        }
        self.flush_peer(peer);
    }

    /// Sends what `peer`'s replacement handshake with `random` queued.
    fn flush_replacement(&mut self, peer: SocketAddr, random: [u8; 32]) -> std::io::Result<()> {
        let now = self.now();
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacements.iter_mut().find(|r| r.random == random))
        else {
            return Ok(());
        };
        let socket = &self.socket;
        flush(
            &mut replacement.conn,
            &mut self.out,
            now,
            |datagram| match socket.send_to(datagram, peer) {
                Err(err) if is_datagram_too_big(&err) => Err(err),
                Err(err) => {
                    debug!("DTLS: could not send a datagram: {err}");
                    Ok(())
                }
                Ok(_) => Ok(()),
            },
        )
    }

    /// Sends what `peer`'s replacement handshakes queued, dropping those
    /// that fail.
    pub(super) fn flush_replacements(&mut self, peer: SocketAddr) {
        for random in self.replacement_randoms(peer) {
            if let Err(err) = self.flush_replacement(peer, random) {
                debug!("DTLS: a restarted client's handshake failed while sending: {err}");
                self.take_replacement(peer, random);
            }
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
            let Some(replacement) = self.replacement_mut(peer, random) else {
                continue;
            };
            if replacement.expires <= now {
                let err = Error::General("the DTLS handshake timed out".into());
                self.drop_replacement(peer, random, &err);
                continue;
            }
            if replacement
                .conn
                .next_timeout()
                .is_some_and(|due| due <= now)
            {
                if let Err(err) = replacement.conn.handle_timeout(now) {
                    self.drop_replacement(peer, random, &err);
                    continue;
                }
                if let Err(err) = self.flush_replacement(peer, random) {
                    self.drop_replacement(peer, random, &err);
                }
            }
        }
    }

    /// Takes `peer`'s replacement handshake with `random` out of its entry,
    /// and out of the count of unverified ECH retries.
    pub(super) fn take_replacement(&mut self, peer: SocketAddr, random: [u8; 32]) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(index) = entry.replacements.iter().position(|r| r.random == random) else {
            return;
        };
        if entry.replacements.swap_remove(index).ech_retry {
            self.ech_retries -= 1;
        }
    }

    /// Takes all of `peer`'s replacement handshakes out of its entry, and
    /// out of the count of unverified ECH retries.
    fn take_replacements(&mut self, peer: SocketAddr) -> Vec<Replacement> {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        let replacements = core::mem::take(&mut entry.replacements);
        self.release(&replacements);
        replacements
    }

    /// Takes `replacements` out of the count of unverified ECH retries.
    pub(super) fn release(&mut self, replacements: &[Replacement]) {
        self.ech_retries -= replacements.iter().filter(|r| r.ech_retry).count();
    }

    /// Forgets `peer`'s replacement handshake with `random` after sending
    /// what it still queued (its alert). The association it would have
    /// replaced stays.
    pub(super) fn drop_replacement(
        &mut self,
        peer: SocketAddr,
        random: [u8; 32],
        err: &dyn core::fmt::Display,
    ) {
        debug!("DTLS: a restarted client's handshake ended: {err}");
        let _ = self.flush_replacement(peer, random);
        self.take_replacement(peer, random);
    }

    /// Makes sure the peer's timer covers its replacements'.
    fn schedule_replacement(&mut self, peer: SocketAddr) {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        let due = entry.next_due();
        if due != entry.scheduled {
            entry.scheduled = due;
            if let Some(due) = due {
                self.timers.push(Reverse((due, peer)));
            }
        }
    }

    /// The oldest unverified ECH retry of a restarted client, of any
    /// association: when it started, its address and its random.
    pub(super) fn oldest_unverified_replacement(&self) -> Option<(Duration, SocketAddr, [u8; 32])> {
        self.peers
            .iter()
            .flat_map(|(addr, entry)| {
                entry
                    .replacements
                    .iter()
                    .filter(|r| r.ech_retry)
                    .map(|r| (r.started, *addr, r.random))
            })
            .min_by_key(|(started, ..)| *started)
    }

    /// After `peer`'s association was removed, with `replacements` (still
    /// counted) taken out of it: the verified one, or else the newest
    /// unverified one, carries on as an ordinary handshake, admitted under
    /// the limits like a new one. The others are forgotten.
    pub(super) fn keep_replacements(&mut self, peer: SocketAddr, replacements: Vec<Replacement>) {
        self.release(&replacements);
        let kept = replacements
            .into_iter()
            .max_by_key(|r| (!r.ech_retry, r.started));
        if let Some(replacement) = kept {
            self.keep_replacement(peer, replacement);
        }
    }

    /// Keeps `replacement` (no longer counted) as `peer`'s handshake.
    fn keep_replacement(&mut self, peer: SocketAddr, replacement: Replacement) {
        if replacement.ech_retry {
            while self.ech_retries >= self.max_ech_retries {
                if !self.drop_oldest_handshake(true) {
                    break;
                }
            }
            self.ech_retries += 1;
        } else {
            while self.handshakes >= self.max_handshakes {
                if !self.drop_oldest_handshake(false) {
                    break;
                }
            }
            self.handshakes += 1;
        }
        let due = replacement.next_due();
        self.peers.insert(
            peer,
            Peer {
                conn: replacement.conn,
                started: replacement.started,
                expires: replacement.expires,
                connected: false,
                ech_retry: replacement.ech_retry,
                scheduled: Some(due),
                client_auth: false,
                revocation: replacement.revocation,
                early: false,
                active: peer,
                paths: None,
                replacements: Vec::new(),
                stale_close: false,
            },
        );
        self.physical.insert(peer, peer);
        self.timers.push(Reverse((due, peer)));
    }
}
