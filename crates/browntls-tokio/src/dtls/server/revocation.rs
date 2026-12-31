//! Live OCSP lookups of the event server's clients, in the handshake and
//! in post-handshake client authentication.

use std::net::SocketAddr;
use std::task::{Context, Poll};

use browntls_core::Error;

use super::super::revocation::poll_answer;
use super::{Input, UdpServer};

/// Why a connection that needs a lookup nobody will make ends.
pub(super) fn unsupported() -> Error {
    Error::General("live OCSP checks need a revocation fetcher on the DTLS UdpServer".into())
}

impl UdpServer {
    /// Answers the live OCSP queries of the client certificate verifier
    /// (`RevocationPolicy::with_live_ocsp`) with `fetcher`, from the next
    /// query on. Without one, a handshake, or a post-handshake client
    /// authentication, that needs a lookup fails.
    ///
    /// [`Self::next_event`] drives the fetches while it serves the other
    /// peers. The peer's handshake completes, or its
    /// [`ServerEvent::ClientAuthCompleted`] follows, once the verifier
    /// took the answer. A client that a lookup refuses is sent an alert,
    /// and reported as [`ServerEvent::Failed`] when it had connected.
    ///
    /// A handshake keeps its slot and its timeout while it waits
    /// ([`Self::set_max_handshakes`], [`Self::set_handshake_timeout`]):
    /// keep the fetcher's deadline (`RevocationFetcherBuilder::deadline`)
    /// below the timeout. Only a client that proved it holds the key of a
    /// certificate the verifier accepts causes a lookup. What a DTLS 1.3
    /// client sends before the lookup completes its handshake is dropped,
    /// like a lost datagram, and so is what a connected client sends after
    /// its next KeyUpdate until its lookup ended. See [`crate::revocation`].
    ///
    /// [`ServerEvent::ClientAuthCompleted`]: super::ServerEvent::ClientAuthCompleted
    /// [`ServerEvent::Failed`]: super::ServerEvent::Failed
    #[cfg(feature = "ocsp")]
    pub fn set_revocation_fetcher(
        &mut self,
        fetcher: std::sync::Arc<crate::revocation::RevocationFetcher>,
    ) {
        self.revocation.set_fetcher(fetcher);
    }

    /// Drives the lookups that connections wait on, and goes on with those
    /// that got their answer.
    pub(super) fn poll_revocations(&mut self, cx: &mut Context<'_>) {
        if !self.revocation.is_attached() {
            return;
        }
        let waiting: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, entry)| {
                (!entry.retiring && entry.conn.pending_revocation().is_some())
                    || !entry.replacements.is_empty()
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in waiting {
            self.poll_peer_revocation(cx, peer);
            self.poll_replacement_revocations(cx, peer);
        }
    }

    fn poll_peer_revocation(&mut self, cx: &mut Context<'_>, peer: SocketAddr) {
        // The answer to one query may lead to the next.
        while let Some(entry) = self
            .peers
            .get_mut(&peer)
            .filter(|entry| !entry.retiring && entry.conn.pending_revocation().is_some())
        {
            let start = self.start;
            let Poll::Ready(answered) = poll_answer(
                &self.revocation,
                &mut entry.lookup,
                &mut entry.conn,
                cx,
                || start.elapsed(),
            ) else {
                return;
            };
            let result = answered.and_then(|()| entry.start_paths(self.path_selection));
            if result.is_ok() {
                self.refresh_peer(peer);
            }
            self.after_input(peer, result.map(|()| Input::default()));
        }
    }
}
