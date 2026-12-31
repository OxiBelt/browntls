//! [`ServerEvent`]: what [`UdpServer::next_event`] reports.

use alloc::string::String;
use alloc::vec::Vec;
use std::net::SocketAddr;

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
    /// The verifier needs an OCSP response about the certificate of a client
    /// at this address before the handshake, or the post-handshake
    /// authentication, can go on. Only reported with
    /// [`UdpServer::set_revocation_events`], once per query.
    ///
    /// Look the certificate up without blocking the thread that calls
    /// [`UdpServer::next_event`] for long, since it serves the other
    /// clients, and pass the outcome with [`RevocationQuery::id`] to
    /// [`UdpServer::resolve_peer_revocation`]. Authorize the destination
    /// before contacting a responder that the certificate names. The
    /// handshake timeout keeps running for a handshake. A connected client
    /// has no such limit: its connection works on until the query is
    /// answered or the application drops it. What a DTLS 1.3 client sends
    /// while its handshake waits is dropped, as if lost: let the server
    /// speak first, or have the client send again. The same holds for a
    /// connected client from its next KeyUpdate on (its own, or its answer
    /// to one of the server's), which also waits for the lookup: give every
    /// lookup a deadline.
    ///
    /// This client need not be the connected one, if there is one: a client
    /// restarted on the address is verified too (see [`UdpServer`]).
    ///
    /// [`RevocationQuery::id`]: crate::revocation::RevocationQuery::id
    RevocationPending(SocketAddr, crate::revocation::RevocationQuery),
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

impl UdpServer {
    /// Keeps negotiated state available through Connected and Received,
    /// then removes the peer when its Closed event is returned.
    pub(super) fn pop_event(&mut self) -> Option<ServerEvent> {
        let event = loop {
            match self.events.pop_front()? {
                ServerEvent::RevocationPending(peer, query)
                    if !self.awaits_revocation(peer, query.id()) => {}
                event => break event,
            }
        };
        if let ServerEvent::Closed(peer) = &event
            && let Some(entry) = self.peers.get_mut(peer)
        {
            if entry.stale_close {
                // That of the association a restarted client replaced.
                entry.stale_close = false;
            } else if entry.conn.peer_has_closed() {
                self.remove(*peer);
            }
        }
        Some(event)
    }
}
