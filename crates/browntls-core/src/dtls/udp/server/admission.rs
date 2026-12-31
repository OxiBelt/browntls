//! Admission of new handshakes and of unverified Encrypted Client Hello
//! retries, each under its own bound, and the timer queue.

use alloc::vec::Vec;
use core::cmp::Reverse;
use core::time::Duration;
use std::net::SocketAddr;

use super::{Input, Peer, ServerEvent, UdpServer};
use crate::dtls::ServerConnection;
use crate::error::Error;
use crate::log::debug;

impl UdpServer {
    /// Keeps the connection of a new handshake with `peer`, or of an
    /// unverified ECH retry, making room under its bound.
    pub(super) fn admit(
        &mut self,
        peer: SocketAddr,
        conn: ServerConnection,
        ech_retry: bool,
        now: Duration,
    ) {
        let timeout = if ech_retry {
            while self.ech_retries >= self.max_ech_retries {
                if !self.drop_oldest_handshake(true) {
                    break;
                }
            }
            self.ech_retries += 1;
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            while self.handshakes >= self.max_handshakes {
                if !self.drop_oldest_handshake(false) {
                    break;
                }
            }
            self.handshakes += 1;
            self.handshake_timeout
        };
        self.peers.insert(
            peer,
            Peer {
                conn,
                started: now,
                expires: now.saturating_add(timeout),
                connected: false,
                ech_retry,
                scheduled: None,
                client_auth: false,
                revocation: None,
                early: false,
                active: peer,
                paths: None,
                replacements: Vec::new(),
                stale_close: false,
            },
        );
        self.physical.insert(peer, peer);
        // The acceptor processed the datagram, which cannot hold 1-RTT
        // data yet; early data in it waits in the connection.
        self.after_input(peer, Ok(Input::default()));
    }

    /// Drops the entries of the timer queue that no longer match a
    /// peer's timer once they outnumber the peers, so that the queue stays
    /// in proportion to the peers.
    pub(super) fn compact_timers(&mut self) {
        if self.timers.len() <= 2 * self.peers.len() + 64 {
            return;
        }
        self.timers = self
            .peers
            .iter()
            .filter_map(|(addr, entry)| entry.scheduled.map(|due| Reverse((due, *addr))))
            .collect();
    }

    /// Turns the unverified ECH retry `peer` into an ordinary handshake,
    /// which starts now, replacing the oldest one when the handshake limit
    /// is reached.
    pub(super) fn promote(&mut self, peer: SocketAddr) {
        while self.handshakes >= self.max_handshakes {
            // `peer` is still an ECH retry, which this does not drop.
            if !self.drop_oldest_handshake(false) {
                break;
            }
        }
        let now = self.now();
        let Some(entry) = self.peers.get_mut(&peer) else {
            return;
        };
        entry.ech_retry = false;
        entry.started = now;
        entry.expires = now.saturating_add(self.handshake_timeout);
        self.ech_retries -= 1;
        self.handshakes += 1;
    }

    /// Makes room for one more handshake, or ECH retry with `ech_retry`;
    /// returns whether there was one to drop. An ECH retry is dropped
    /// from among the unverified ones, including those of clients
    /// restarted on a connected address, oldest first.
    pub(super) fn drop_oldest_handshake(&mut self, ech_retry: bool) -> bool {
        let oldest = self
            .peers
            .iter()
            .filter(|(_, entry)| !entry.connected && entry.ech_retry == ech_retry)
            .min_by_key(|(_, entry)| entry.started)
            .map(|(addr, entry)| (entry.started, *addr));
        let replacement = ech_retry
            .then(|| self.oldest_unverified_replacement())
            .flatten()
            .filter(|(started, ..)| oldest.is_none_or(|(oldest, _)| *started < oldest));
        if let Some((_, peer, random)) = replacement {
            debug!("DTLS: too many ECH retries, dropping a restarted client's oldest");
            self.take_replacement(peer, random);
            return true;
        }
        let Some((_, peer)) = oldest else {
            return false;
        };
        debug!("DTLS: too many handshakes or ECH retries, dropping the oldest");
        self.forget_handshake(peer, "too many DTLS handshakes: dropped the oldest");
        true
    }

    /// Forgets the handshake with `peer`, reporting it as failed when it
    /// reported early data.
    pub(super) fn forget_handshake(&mut self, peer: SocketAddr, why: &str) {
        let early = self.peers.get(&peer).is_some_and(|entry| entry.early);
        self.remove(peer);
        if early {
            self.events
                .push_back(ServerEvent::Failed(peer, Error::General(why.into())));
        }
    }
}
