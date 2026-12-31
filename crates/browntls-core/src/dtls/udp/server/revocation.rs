//! Live OCSP lookups of a [`UdpServer`]'s clients ([`crate::revocation`]).

use alloc::vec::Vec;
use std::io;
use std::net::SocketAddr;

use super::{Input, UdpServer};
use crate::dtls::ServerConnection;
use crate::error::Error;
use crate::revocation::{RevocationQuery, RevocationResponse};

/// Why a connection that needs a lookup nobody will make ends.
pub(super) fn unsupported() -> Error {
    Error::General("live OCSP checks need UdpServer::set_revocation_events".into())
}

/// The query that `conn` waits for, unless its client closed.
fn pending(conn: &ServerConnection) -> Option<&RevocationQuery> {
    conn.pending_revocation()
        .filter(|_| !conn.peer_has_closed())
}

/// The query that `conn` waits for, the first time: `reported` holds the
/// identifier of the last one returned.
pub(super) fn unreported(
    conn: &ServerConnection,
    reported: &mut Option<u64>,
) -> Option<RevocationQuery> {
    let query = pending(conn).filter(|query| *reported != Some(query.id()))?;
    *reported = Some(query.id());
    Some(query.clone())
}

/// Which connection under an address waits for a query.
enum Waiting {
    /// The client's own.
    Peer,
    /// The handshake of a client restarted there, with this `random`.
    Replacement([u8; 32]),
}

impl UdpServer {
    /// Reports the live OCSP queries of the client certificate verifier
    /// ([`RevocationPolicy::with_live_ocsp`]) as
    /// [`RevocationPending`] when `on`, from now on. Answer each with
    /// [`Self::resolve_peer_revocation`]. By default a handshake, or a
    /// post-handshake client authentication, that needs a lookup fails.
    ///
    /// [`RevocationPending`]: super::ServerEvent::RevocationPending
    /// [`RevocationPolicy::with_live_ocsp`]: crate::revocation::RevocationPolicy::with_live_ocsp
    pub fn set_revocation_events(&mut self, on: bool) {
        self.revocation_events = on;
    }

    /// Answers the query `id` of [`RevocationPending`] for `peer`, and goes
    /// on with the messages that waited for it: the next events report what
    /// follows, which may be another query.
    ///
    /// The verifier authenticates `response`;
    /// [`RevocationResponse::Unavailable`] leaves the decision to the
    /// revocation policy.
    ///
    /// # Errors
    ///
    /// - [`io::ErrorKind::NotFound`] when no connection with `peer` waits
    ///   for this query any more: its handshake timed out or was replaced,
    ///   the client closed, or the query was answered. Nothing changes.
    /// - [`io::ErrorKind::InvalidData`] when the connection failed, for
    ///   example because the certificate is revoked. It was sent an alert
    ///   and is gone. [`Failed`] reports it too, for a client that had
    ///   connected or sent early data.
    ///
    /// [`Failed`]: super::ServerEvent::Failed
    /// [`RevocationPending`]: super::ServerEvent::RevocationPending
    pub fn resolve_peer_revocation(
        &mut self,
        peer: SocketAddr,
        id: u64,
        response: RevocationResponse,
    ) -> io::Result<()> {
        // A handshake whose time ran out does not complete any more. Other
        // clients' timers wait for `next_event`, behind the queued events.
        let now = self.now();
        self.replacement_timers(peer, now);
        if let Some(entry) = self.peers.get(&peer)
            && !entry.connected
            && entry.expires <= now
        {
            self.forget_handshake(peer, "the DTLS handshake timed out");
        }
        let waiting = self.waiting(peer, id);
        let (Some(waiting), Some(entry)) = (waiting, self.peers.get_mut(&peer)) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no DTLS connection waits for this OCSP query",
            ));
        };
        let result = match waiting {
            Waiting::Peer => {
                let result = entry
                    .conn
                    .resolve_peer_revocation(id, response, now)
                    .and_then(|()| entry.start_paths(self.path_selection));
                self.after_input(peer, result.clone().map(|()| Input::default()));
                result
            }
            Waiting::Replacement(random) => {
                let Some(replacement) = entry.replacements.iter_mut().find(|r| r.random == random)
                else {
                    return Ok(());
                };
                let result = replacement.conn.resolve_peer_revocation(id, response, now);
                match &result {
                    Ok(()) => self.after_replacement_input(peer, random, Vec::new()),
                    Err(err) => self.drop_replacement(peer, random, err),
                }
                result
            }
        };
        result.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    /// Whether a connection with `peer` still waits for the query `id`.
    pub(super) fn awaits_revocation(&self, peer: SocketAddr, id: u64) -> bool {
        self.waiting(peer, id).is_some()
    }

    fn waiting(&self, peer: SocketAddr, id: u64) -> Option<Waiting> {
        let waits = |conn| pending(conn).is_some_and(|query| query.id() == id);
        let entry = self.peers.get(&peer)?;
        if waits(&entry.conn) {
            return Some(Waiting::Peer);
        }
        entry
            .replacements
            .iter()
            .find(|r| waits(&r.conn))
            .map(|r| Waiting::Replacement(r.random))
    }
}
