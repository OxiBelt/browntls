//! Live OCSP lookups of a blocking [`UdpClient`] ([`crate::revocation`]).

use alloc::boxed::Box;
use std::io;

use super::{UdpClient, io_error};
use crate::revocation::{RevocationQuery, RevocationResponse};

/// The function of [`UdpClient::set_revocation_handler`].
pub(super) type Handler = Box<dyn FnMut(&RevocationQuery) -> RevocationResponse + Send + Sync>;

impl UdpClient {
    /// Answers the live OCSP queries of the certificate verifier with
    /// `handler` ([`RevocationPolicy::with_live_ocsp`]). Without one, a
    /// handshake that needs a lookup fails with
    /// [`io::ErrorKind::Unsupported`].
    ///
    /// Set it between [`Self::from_connection`] and
    /// [`Self::complete_handshake`]: the constructors that connect at once
    /// leave no room for it.
    ///
    /// The call that runs the handshake sends what is queued, then calls
    /// `handler` with each query in turn, and goes on once it returns. The
    /// handler blocks that call: nothing is sent, retransmitted or read
    /// meanwhile, and the read timeout does not interrupt it. Bound its time
    /// well below what the server gives a handshake (30 seconds for a
    /// [`UdpServer`](super::UdpServer) by default). It must authorize the
    /// destination before it contacts a responder that the certificate names
    /// (see [`RevocationQuery`]). The verifier authenticates the response it
    /// returns; [`RevocationResponse::Unavailable`] leaves the decision to
    /// the revocation policy.
    ///
    /// [`RevocationPolicy::with_live_ocsp`]: crate::revocation::RevocationPolicy::with_live_ocsp
    pub fn set_revocation_handler(
        &mut self,
        handler: impl FnMut(&RevocationQuery) -> RevocationResponse + Send + Sync + 'static,
    ) {
        self.revocation = Some(Box::new(handler));
    }

    /// Answers the outstanding queries, if there are any.
    pub(super) fn answer_revocation(&mut self) -> io::Result<()> {
        while let Some(query) = self.conn.pending_revocation().cloned() {
            if self.revocation.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "live OCSP checks need UdpClient::set_revocation_handler",
                ));
            }
            // The server need not wait for what is queued meanwhile, such
            // as an ACK.
            self.flush()?;
            let Some(handler) = &mut self.revocation else {
                break;
            };
            let response = handler(&query);
            let now = self.now();
            if let Err(err) = self.conn.resolve_peer_revocation(query.id(), response, now) {
                // Send the alert, then report the failure.
                let _ = self.flush_protocol(now);
                return Err(io_error(err));
            }
        }
        Ok(())
    }
}
