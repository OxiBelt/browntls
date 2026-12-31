//! Application data that a DTLS server stores with the sessions its
//! clients may resume.
//!
//! The UDP servers and the stateless [`Acceptor`](super::Acceptor) make
//! their connections themselves, so an application cannot call
//! `ServerConnection::set_resumption_data` in time: it gives
//! [`Settings::with_resumption_data`] a function instead.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use browntls_pki::CertificateDer;

use super::Settings;
use crate::error::Error;
use crate::sync::Arc;

/// The most application data one session holds: it is stored under a
/// two-byte length.
const MAX_RESUMPTION_DATA: usize = u16::MAX as usize;

/// A session that a server is about to store or to seal in a ticket: see
/// [`Settings::with_resumption_data`].
#[non_exhaustive]
pub struct ResumableSession<'a> {
    /// The server name the client indicated.
    pub server_name: Option<&'a str>,
    /// The negotiated ALPN protocol.
    pub alpn_protocol: Option<&'a [u8]>,
    /// The certificate chain the client authenticated with, in this
    /// handshake or in the one it resumed.
    pub peer_certificates: Option<&'a [CertificateDer<'static>]>,
    /// The application data of the session that this handshake resumed
    /// (`ServerConnection::received_resumption_data`); `None` after a full
    /// handshake.
    pub received: Option<&'a [u8]>,
}

impl fmt::Debug for ResumableSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The application's data is the application's to show.
        f.debug_struct("ResumableSession")
            .field("server_name", &self.server_name)
            .field("alpn_protocol", &self.alpn_protocol)
            .field("resumed", &self.received.is_some())
            .finish_non_exhaustive()
    }
}

type Source = dyn Fn(&ResumableSession<'_>) -> Vec<u8> + Send + Sync;

/// The function of [`Settings::with_resumption_data`].
#[derive(Clone)]
pub(crate) struct ResumptionData(Arc<Source>);

impl ResumptionData {
    pub(crate) fn data_for(&self, session: &ResumableSession<'_>) -> Result<Vec<u8>, Error> {
        let data = (self.0)(session);
        if data.len() > MAX_RESUMPTION_DATA {
            return Err(Error::General(
                "DTLS resumption data is longer than 65535 bytes".into(),
            ));
        }
        Ok(data)
    }
}

impl fmt::Debug for ResumptionData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumptionData").finish_non_exhaustive()
    }
}

impl Settings {
    /// Stores what `data` returns with each session that a server lets its
    /// client resume: `ServerConnection::received_resumption_data` returns
    /// it on the connection that resumes the session. Clients ignore this
    /// setting.
    ///
    /// The server calls `data` each time it is about to issue a ticket or
    /// store a session, once the handshake has settled what
    /// [`ResumableSession`] shows. It must not block. In DTLS 1.3 that is
    /// after the client's Finished, once per ticket. In DTLS 1.2 it is also
    /// when a resumed handshake renews its ticket, before the client's
    /// Finished: such a handshake may be a replay of a ticket seen on the
    /// network, and never complete. The server may also drop the session
    /// afterwards, for example for want of room to send its ticket. So
    /// compute the data, and act on nothing else here. Data is not carried
    /// over by itself: return [`ResumableSession::received`] to keep it for
    /// the next resumption.
    ///
    /// Data set on the connection itself with
    /// `ServerConnection::set_resumption_data`, unless empty, takes
    /// precedence. More than 65,535 bytes fail the handshake with
    /// `internal_error`. Keep it short: a stateless ticket carries it to the
    /// client and back in its ClientHello, the client's certificate chain with
    /// it, and one too long for that is not issued: over 56 KiB, or, from an
    /// [`Acceptor`](super::Acceptor) (so from the UDP servers) that allows DTLS
    /// 1.3, over 768 bytes, since a first ClientHello has to fit one datagram
    /// there (28 KiB and 256 bytes when the client offered Encrypted Client
    /// Hello). That assumes datagrams of 1200 bytes: a client with a smaller
    /// MTU or a very long server name may still be unable to return a ticket
    /// near the bound. Leave `ServerConfig::ticketer` disabled to keep longer
    /// sessions in `ServerConfig::session_storage` instead. Tickets are sealed
    /// and session stores are the server's own, so the client can neither read
    /// nor change it, but it can present an older ticket than the last one.
    pub fn with_resumption_data(
        mut self,
        data: impl Fn(&ResumableSession<'_>) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        let data: Box<Source> = Box::new(data);
        self.resumption_data = Some(ResumptionData(Arc::from(data)));
        self
    }
}
