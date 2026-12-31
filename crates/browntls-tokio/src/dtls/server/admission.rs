//! Admission of new handshakes and of unverified Encrypted Client Hello
//! retries, each under its own bound.

use std::net::SocketAddr;
use std::time::Duration;

use browntls_core::dtls::ServerConnection;

use super::{Input, Peer, ServerEvent, UdpServer, handshake_ended};

/// How long an unverified ECH retry waits for the second ClientHello by
/// default (never longer than the handshake timeout). A client
/// retransmitting from a one-second timer that doubles (as browntls clients
/// do) sends its first ClientHello again after 1, 3 and 7 seconds, which
/// the retry answers again: this rides out three lost datagrams, and holds
/// an address nobody verified for a third of the default handshake time.
pub(super) const ECH_RETRY_TIMEOUT: Duration = Duration::from_secs(10);

impl UdpServer {
    /// Keeps the connection of a new pending handshake with `peer`, or of
    /// an unverified ECH retry, evicting the oldest under its bound.
    pub(super) fn admit(
        &mut self,
        peer: SocketAddr,
        conn: ServerConnection,
        ech_retry: bool,
        now: Duration,
    ) {
        let timeout = if ech_retry {
            while self.ech_retries() >= self.max_ech_retries {
                if !self.drop_oldest_handshake(true) {
                    break;
                }
            }
            self.handshake_timeout.min(self.ech_retry_timeout)
        } else {
            while self.handshakes() >= self.max_handshakes {
                if !self.drop_oldest_handshake(false) {
                    break;
                }
            }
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
                retiring: false,
                client_auth: false,
                early: false,
                serviced_timeout: None,
                out: Vec::new(),
                out_protocol: false,
                refused: None,
                active: peer,
                paths: None,
                probe: None,
                replacements: Vec::new(),
                lookup: None,
            },
        );
        self.physical.insert(peer, peer);
        self.after_input(peer, Ok(Input::default()));
        self.refresh_peer(peer);
    }

    /// Turns the unverified ECH retry `peer`, whose second ClientHello
    /// verified its address, into a pending handshake that starts now,
    /// evicting the oldest one at the handshake limit.
    pub(super) fn promote(&mut self, peer: SocketAddr, now: Duration) {
        // `peer` is still an ECH retry, which this does not evict.
        while self.handshakes() >= self.max_handshakes {
            if !self.drop_oldest_handshake(false) {
                break;
            }
        }
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.ech_retry = false;
            entry.started = now;
            entry.expires = now.saturating_add(self.handshake_timeout);
        }
    }

    /// Evicts the oldest pending handshake, or with `ech_retry` the oldest
    /// unverified ECH retry, including those of clients restarted on an
    /// established peer's address; returns whether there was one.
    pub(super) fn drop_oldest_handshake(&mut self, ech_retry: bool) -> bool {
        let oldest = self
            .peers
            .iter()
            .filter(|(_, entry)| !entry.connected && entry.ech_retry == ech_retry)
            .min_by_key(|(_, entry)| entry.started)
            .map(|(peer, entry)| (*peer, entry.started));
        if ech_retry && self.drop_oldest_unverified_replacement(oldest.map(|(_, started)| started))
        {
            return true;
        }
        if let Some((peer, _)) = oldest {
            if self
                .peers
                .get(&peer)
                .is_some_and(|e| e.early && !e.retiring)
            {
                self.events
                    .push_back(ServerEvent::Failed(peer, handshake_ended("was evicted")));
            }
            self.remove(peer);
            return true;
        }
        false
    }
}

/// The bytes a cookie binds a client to: its address family, address,
/// IPv6 scope identifier (when present), and port.
pub(crate) fn address_bytes(peer: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(23);
    match peer {
        SocketAddr::V4(peer) => {
            bytes.push(4);
            bytes.extend_from_slice(&peer.ip().octets());
        }
        SocketAddr::V6(peer) => {
            bytes.push(6);
            bytes.extend_from_slice(&peer.ip().octets());
            bytes.extend_from_slice(&peer.scope_id().to_be_bytes());
        }
    }
    bytes.extend_from_slice(&peer.port().to_be_bytes());
    bytes
}
