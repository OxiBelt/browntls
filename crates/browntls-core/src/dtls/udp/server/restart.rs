//! A client restarted on the address of a connected client (RFC 9147
//! §5.11, RFC 6347 §4.2.8): its handshake runs beside the association it
//! replaces, which keeps working until the new client's Finished arrives.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::time::Duration;
use std::net::SocketAddr;

use super::super::{address_bytes, flush, is_datagram_too_big};
use super::{Peer, ServerEvent, UdpServer};
use crate::dtls::{Accepted, Acceptor, ServerConnection};
use crate::error::Error;
use crate::log::debug;

/// The handshake of a client restarted on a connected client's address.
/// There is at most one per association, kept in its [`Peer`].
pub(super) struct Replacement {
    pub(super) conn: ServerConnection,
    pub(super) started: Duration,
    pub(super) expires: Duration,
    /// An unverified ECH retry: it waits for the second ClientHello, and
    /// counts in `ech_retries` until then.
    pub(super) ech_retry: bool,
    /// The `random` of its ClientHellos: another one is another client's.
    random: [u8; 32],
}

impl Replacement {
    pub(super) fn next_due(&self) -> Duration {
        self.conn
            .next_timeout()
            .map_or(self.expires, |timer| timer.min(self.expires))
    }
}

/// Why the replaced association ended.
fn replaced() -> Error {
    Error::General("a new handshake from the same address replaced the DTLS association".into())
}

impl UdpServer {
    /// Takes a datagram from `source`, the admission address of a connected
    /// client still on it, that belongs to a new handshake from that
    /// address: a ClientHello, or once such a handshake is under way, a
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
        let pending = entry.replacement.as_ref().map(|r| (r.random, r.ech_retry));
        if has_cid {
            // The new handshake's IDs join the demux only once it replaces
            // the association.
            if owner.is_some() || pending.is_none() {
                return false;
            }
            self.replacement_input(source, len, now);
            return true;
        }
        if !Acceptor::is_client_hello(&self.buf[..len]) {
            return false;
        }
        let random = Acceptor::client_hello_random(&self.buf[..len]);
        // The pending handshake's own ClientHello (retransmitted, or
        // answering its HelloRetryRequest), or a later fragment of one.
        if let Some((pending, _)) = pending
            && random.is_none_or(|random| random == pending)
        {
            self.replacement_input(source, len, now);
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
        // Unverified, it never takes the place of a handshake whose
        // address was verified.
        if ech_retry && pending.is_some_and(|(_, unverified)| !unverified) {
            debug!("DTLS: an unverified restart left a verified one in place");
            return true;
        }
        self.take_replacement(source);
        if ech_retry {
            // Under the bound of other unverified ECH retries.
            while self.ech_retries >= self.max_ech_retries {
                if !self.drop_oldest_handshake(true) {
                    debug!("DTLS: too many ECH retries for a restarted client");
                    return true;
                }
            }
            if let Err(err) = self.socket.send_to(&self.out, source) {
                debug!("DTLS: could not send a HelloRetryRequest: {err}");
            }
            self.ech_retries += 1;
        }
        let timeout = if ech_retry {
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            self.handshake_timeout
        };
        let Some(entry) = self.peers.get_mut(&source) else {
            return true;
        };
        entry.replacement = Some(Box::new(Replacement {
            conn: *conn,
            started: now,
            expires: now.saturating_add(timeout),
            ech_retry,
            random: random.unwrap_or_default(),
        }));
        self.after_replacement_input(source, Vec::new());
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
                let app = received.app_data().to_vec();
                self.after_replacement_input(peer, app);
            }
            Err(err) => self.drop_replacement(peer, &err),
        }
    }

    /// Sends what the replacement queued, and once its handshake completed,
    /// abandons the association it replaces (RFC 9147 §5.11) and reports
    /// it: [`ServerEvent::Failed`] (unless its `Closed` is queued), then
    /// [`ServerEvent::Connected`] and the data that came with the Finished.
    fn after_replacement_input(&mut self, peer: SocketAddr, app: Vec<core::ops::Range<usize>>) {
        if let Err(err) = self.flush_replacement(peer) {
            return self.drop_replacement(peer, &err);
        }
        let now = self.now();
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacement.as_mut())
        else {
            return;
        };
        if replacement.ech_retry && !replacement.conn.answered_with_retry() {
            // The second ClientHello returned the cookie, and the
            // ServerHello flight went out.
            replacement.ech_retry = false;
            replacement.started = now;
            replacement.expires = now.saturating_add(self.handshake_timeout);
            self.ech_retries -= 1;
        }
        if replacement.conn.pending_revocation().is_some() {
            let err = Error::General("live OCSP checks are not supported by UdpServer".into());
            return self.drop_replacement(peer, &err);
        }
        if replacement.conn.peer_has_closed() {
            return self.drop_replacement(peer, &replaced());
        }
        if replacement.conn.is_handshaking() {
            self.schedule_replacement(peer);
            return;
        }
        let Some(replacement) = self.take_replacement(peer) else {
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
            early: false,
            active: peer,
            paths: None,
            replacement: None,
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

    /// Sends what `peer`'s replacement handshake queued.
    pub(super) fn flush_replacement(&mut self, peer: SocketAddr) -> std::io::Result<()> {
        let now = self.now();
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacement.as_mut())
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

    /// Acts on the replacement's timer and expiry, if due.
    pub(super) fn replacement_timers(&mut self, peer: SocketAddr, now: Duration) {
        let Some(replacement) = self
            .peers
            .get_mut(&peer)
            .and_then(|entry| entry.replacement.as_mut())
        else {
            return;
        };
        if replacement.expires <= now {
            let err = Error::General("the DTLS handshake timed out".into());
            return self.drop_replacement(peer, &err);
        }
        if replacement
            .conn
            .next_timeout()
            .is_some_and(|due| due <= now)
        {
            if let Err(err) = replacement.conn.handle_timeout(now) {
                return self.drop_replacement(peer, &err);
            }
            if let Err(err) = self.flush_replacement(peer) {
                self.drop_replacement(peer, &err);
            }
        }
    }

    /// Takes `peer`'s replacement handshake out of its entry, and out of
    /// the count of unverified ECH retries.
    pub(super) fn take_replacement(&mut self, peer: SocketAddr) -> Option<Box<Replacement>> {
        let replacement = self.peers.get_mut(&peer)?.replacement.take()?;
        if replacement.ech_retry {
            self.ech_retries -= 1;
        }
        Some(replacement)
    }

    /// Forgets `peer`'s replacement handshake after sending what it still
    /// queued (its alert). The association it would have replaced stays.
    fn drop_replacement(&mut self, peer: SocketAddr, err: &dyn core::fmt::Display) {
        debug!("DTLS: a restarted client's handshake ended: {err}");
        let _ = self.flush_replacement(peer);
        self.take_replacement(peer);
    }

    /// Makes sure the peer's timer covers its replacement's.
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

    /// After `peer`'s association was removed: its replacement handshake, if
    /// one was under way (no longer counted), carries on as an ordinary
    /// handshake, admitted under the limits like a new one.
    pub(super) fn keep_replacement(&mut self, peer: SocketAddr, replacement: Replacement) {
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
                early: false,
                active: peer,
                paths: None,
                replacement: None,
                stale_close: false,
            },
        );
        self.physical.insert(peer, peer);
        self.timers.push(Reverse((due, peer)));
    }
}
