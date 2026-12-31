//! Live OCSP lookups of a client's handshake.

use std::io;
use std::task::{Context, Poll};

use super::super::revocation::poll_answer;
use super::UdpClient;

impl UdpClient {
    /// Answers the live OCSP queries of the certificate verifier
    /// (`RevocationPolicy::with_live_ocsp`) with `fetcher`, from the next
    /// query on. Without one, a handshake that needs a lookup fails with
    /// `Unsupported`.
    ///
    /// Set it after a constructor that does no I/O and before
    /// [`Self::complete_handshake`]: [`Self::connect`] leaves no room for
    /// it.
    ///
    /// The operation that runs the handshake drives the fetch, and goes on
    /// reading and retransmitting meanwhile. Cancelling that operation, or
    /// its timeout ([`Self::set_timeout`]), keeps the fetch for the next
    /// one. Keep the fetcher's deadline (`RevocationFetcherBuilder::deadline`)
    /// well below what the server gives a handshake: 30 seconds for a
    /// [`UdpServer`](crate::dtls::UdpServer) by default. See
    /// [`crate::revocation`].
    #[cfg(feature = "ocsp")]
    pub fn set_revocation_fetcher(
        &mut self,
        fetcher: std::sync::Arc<crate::revocation::RevocationFetcher>,
    ) {
        self.revocation.set_fetcher(fetcher);
    }

    /// Answers the query that the connection waits on. `Ready(Ok)` also
    /// stands for a connection that failed over the answer: the caller
    /// reports `failure`, after its alert.
    pub(super) fn poll_revocation(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.revocation.is_attached() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "live OCSP checks need a revocation fetcher on the DTLS UdpClient",
            )));
        }
        let start = self.start;
        let answered = ready!(poll_answer(
            &self.revocation,
            &mut self.lookup,
            &mut self.conn,
            cx,
            || start.elapsed(),
        ));
        let source = self.socket.peer_addr()?;
        if let Err(error) =
            answered.and_then(|()| Self::start_paths(&mut self.paths, &self.conn, source))
        {
            self.failure = Some(error);
        }
        Poll::Ready(Ok(()))
    }
}
