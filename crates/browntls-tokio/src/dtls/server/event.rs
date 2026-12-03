//! What the event server reports, and what one datagram holds for the
//! application.

use std::net::SocketAddr;
use std::ops::Range;

use browntls_core::Error;
use browntls_core::server::PostHandshakeAuthStatus;

/// An association event from [`UdpServer::next_event`].
///
/// [`UdpServer::next_event`]: super::UdpServer::next_event
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerEvent {
    /// A peer completed its authenticated handshake.
    Connected(SocketAddr),
    /// One whole application record, including an empty record.
    Received(SocketAddr, Vec<u8>),
    /// An established peer sent authenticated `close_notify`.
    Closed(SocketAddr),
    /// An established peer failed; other associations remain usable. Also
    /// when a client restarted on its address completed a new handshake,
    /// reported next as [`Self::Connected`] (see
    /// [`UdpServer`](super::UdpServer)). Also
    /// reported for a peer whose [`Self::EarlyData`] was reported when its
    /// handshake fails, closes, expires or is evicted before
    /// [`Self::Connected`].
    Failed(SocketAddr, Error),
    /// The validated physical address changed for this stable handle.
    PeerAddressChanged(SocketAddr, SocketAddr),
    /// An established peer completed its answer to a post-handshake
    /// CertificateRequest ([`UdpServer::request_client_auth`]), reported
    /// once per request: `Authenticated` (its certificate is now the
    /// connection's `peer_certificates`) or `Declined`. An answer that
    /// fails the checks ends the association with [`Self::Failed`].
    ///
    /// [`UdpServer::request_client_auth`]: super::UdpServer::request_client_auth
    ClientAuthCompleted(SocketAddr, PostHandshakeAuthStatus),
    /// One whole record of 0-RTT ("early") data, possibly empty, that the
    /// connection with this peer accepted (RFC 9147 §5.6, §6.1), reported
    /// as it arrives, before [`Self::Connected`] and apart from
    /// [`Self::Received`]. Only a server whose settings carry
    /// `Settings::with_early_data_without_cookie` accepts early data: see
    /// [`UdpServer`](super::UdpServer) for when.
    ///
    /// The handshake has not completed yet: `UdpServer::connection` shows
    /// its parameters (server name, ALPN, resumption data), and
    /// [`Self::Connected`] follows once the client's Finished arrives. If
    /// the handshake fails, closes, expires or is evicted instead,
    /// [`Self::Failed`] reports it.
    ///
    /// # Replay
    ///
    /// Early data is **replayable**. Until [`Self::Connected`], nothing
    /// shows that the client takes part in this association now, rather
    /// than an attacker sending again a ClientHello and early data it
    /// recorded, from the client's address. The single-use ticket (taken
    /// out of the session storage) makes each ticket good for one
    /// connection on servers that share that storage, but an attacker who
    /// keeps the client's datagrams from the server can deliver them
    /// itself, and the client, seeing its handshake fail or its early data
    /// rejected, sends the request again. Act on early data only for
    /// requests that are safe to repeat (RFC 9846 §2.3 and §8; for HTTP,
    /// RFC 8470); wait for [`Self::Connected`] before acting on others.
    /// Early data also lacks forward secrecy with respect to the
    /// resumption secret.
    EarlyData(SocketAddr, Vec<u8>),
}

/// What a datagram read by a connection holds for the application: the
/// ranges of its 0-RTT data and of its 1-RTT data in the receive buffer.
#[derive(Default)]
pub(super) struct Input {
    pub(super) early: Vec<Range<usize>>,
    pub(super) app: Vec<Range<usize>>,
}
