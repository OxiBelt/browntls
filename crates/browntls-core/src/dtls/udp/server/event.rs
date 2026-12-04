//! [`ServerEvent`]: what [`UdpServer::next_event`] reports.

use alloc::string::String;
use alloc::vec::Vec;
use std::net::SocketAddr;

#[cfg(doc)]
use super::UdpServer;
use crate::error::Error;
use crate::server::PostHandshakeAuthStatus;

/// What [`UdpServer::next_event`] reports.
/// Addresses are stable handles: the source admitted by the cookie exchange,
/// even after the physical destination changes through validated migration.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServerEvent {
    /// A client completed its handshake; its connection is available.
    Connected(SocketAddr),
    /// A datagram of application data from a connected client, possibly
    /// empty (only `UdpClient::recv` skips empty datagrams).
    Received(SocketAddr, Vec<u8>),
    /// A connected client sent `close_notify`; its connection is gone.
    Closed(SocketAddr),
    /// The connection of a connected client failed, and is gone; also
    /// when a client restarted on its address completed a new handshake,
    /// reported next as [`Self::Connected`] (see [`UdpServer`]). Also
    /// reported for a client whose [`Self::EarlyData`] was reported when
    /// its handshake fails, times out or is dropped before
    /// [`Self::Connected`].
    Failed(SocketAddr, Error),
    /// A connected client completed its answer to a post-handshake
    /// CertificateRequest ([`UdpServer::request_client_auth`]), reported
    /// once per request: [`PostHandshakeAuthStatus::Authenticated`] (its
    /// certificate is now the connection's `peer_certificates`) or
    /// [`PostHandshakeAuthStatus::Declined`]. An answer that fails the
    /// checks ends the connection with [`Self::Failed`] instead.
    ClientAuthCompleted(SocketAddr, PostHandshakeAuthStatus),
    /// A record of 0-RTT ("early") data, possibly empty, that the
    /// connection with this client accepted (RFC 9147 §5.6, §6.1),
    /// reported as it arrives, before [`Self::Connected`] and apart from
    /// [`Self::Received`]. Only a server whose settings carry
    /// [`Settings::with_early_data_without_cookie`] accepts early data:
    /// see [`UdpServer`] for when.
    ///
    /// The handshake has not completed yet: [`UdpServer::connection`]
    /// shows its parameters (server name, ALPN, resumption data), and
    /// [`Self::Connected`] follows once the client's Finished arrives. If
    /// the handshake fails, times out or is dropped instead,
    /// [`Self::Failed`] reports it.
    ///
    /// # Replay
    ///
    /// Early data is **replayable**. Until [`Self::Connected`], nothing
    /// shows that the client takes part in this connection now, rather
    /// than an attacker sending again a ClientHello and early data it
    /// recorded, from the client's address. The single-use ticket (taken
    /// out of the session storage) makes each ticket good for one
    /// connection on servers that share that storage, but an attacker who
    /// keeps the client's datagrams from the server can deliver them
    /// itself, and the client, seeing its handshake fail or its early
    /// data rejected, sends the request again. Act on early data only for
    /// requests that are safe to repeat (RFC 9846 §2.3 and §8; for HTTP,
    /// RFC 8470); wait for [`Self::Connected`] before acting on others.
    /// Early data also lacks forward secrecy with respect to the
    /// resumption secret.
    ///
    /// [`Settings::with_early_data_without_cookie`]: crate::dtls::Settings::with_early_data_without_cookie
    EarlyData(SocketAddr, Vec<u8>),
    /// In ECH split mode ([`UdpServer::set_ech_split`]), a first
    /// ClientHello from this address whose ECH offer decrypted is
    /// forwarded to the back-end server that the route chose for its inner
    /// server name, given here. Nothing has checked the address yet.
    Forwarded(SocketAddr, Option<String>),
    /// The back-end server's cookie came back from the address of this
    /// forward ([`ech::split::DtlsClientFacing::is_address_validated`]).
    ///
    /// [`ech::split::DtlsClientFacing::is_address_validated`]: crate::ech::split::DtlsClientFacing::is_address_validated
    ForwardValidated(SocketAddr),
    /// The forward of this address ended, and its socket toward the
    /// back-end server is closed: `None` when it relayed and went idle for
    /// the idle timeout (the client-facing server cannot see the protected
    /// `close_notify`); otherwise why (a protocol error or an alert of
    /// either side, the back-end server answering without its cookie
    /// exchange, a timeout before it relayed, a newer unvalidated forward
    /// replacing it, or a socket error).
    ForwardEnded(SocketAddr, Option<Error>),
}
