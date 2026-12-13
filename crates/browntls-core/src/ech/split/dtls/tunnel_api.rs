//! Sans-I/O API of the protected ECH split back-end transport.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use browntls_pki::DnsName;

use super::tunnel::{Authentication, Tunnel};
use super::tunnel_config::{BackendTunnelClientConfig, BackendTunnelServerConfig};
use crate::dtls::{Accepted, Acceptor, ClientConnection};
use crate::error::Error;

/// One authenticated DTLS 1.3 connection carrying framed inner datagrams.
///
/// A caller gives outer datagrams to [`Self::read_outer_datagram`] and sends
/// every datagram returned by [`Self::take_outer_datagram`] to the same peer.
/// A connected back-end socket is required by I/O adapters: an address alone
/// does not authenticate an outer datagram. The tunnel checks the peer's
/// configured authentication mode, protocol version, and ALPN before it
/// releases an inner datagram. Its caller must drive [`Self::next_timeout`]
/// and [`Self::handle_timeout`] using one monotonic clock.
pub struct BackendTunnel {
    inner: Tunnel,
}

impl fmt::Debug for BackendTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendTunnel")
            .field("authenticated", &self.is_authenticated())
            .finish_non_exhaustive()
    }
}

impl BackendTunnel {
    /// Starts the client side of a tunnel to the configured relay identity.
    pub fn client(config: &BackendTunnelClientConfig) -> Result<Self, Error> {
        let conn = ClientConnection::new_with_versions(
            config.config.clone(),
            config.name.clone(),
            config.versions,
        )?;
        Ok(Self {
            inner: Tunnel::client(conn, config.authentication.clone()),
        })
    }

    /// Whether a full authenticated outer handshake has completed.
    pub fn is_authenticated(&self) -> bool {
        self.inner.is_ready()
    }

    /// Bytes currently allocated for incomplete inner datagram reassembly.
    /// Adapters use this to enforce an aggregate budget across tunnels.
    pub fn reassembly_bytes(&self) -> usize {
        self.inner.reassembly_bytes()
    }

    /// Queues one complete inner UDP datagram. Before authentication it
    /// remains bounded in memory and cannot be transmitted as 0-RTT data.
    pub fn send_inner_datagram(&mut self, data: &[u8]) -> Result<(), Error> {
        self.inner.send_inner(data.to_vec())
    }

    /// Reads an outer DTLS datagram from this tunnel's peer. Its source
    /// address must already have been associated with this tunnel by the
    /// caller's socket or association table.
    pub fn read_outer_datagram(&mut self, data: &[u8], now: Duration) -> Result<(), Error> {
        self.inner.read_outer(data, now)
    }

    /// Takes one complete authenticated inner UDP datagram, if available.
    pub fn take_inner_datagram(&mut self) -> Option<Vec<u8>> {
        self.inner.take_inner()
    }

    /// Takes the next outer DTLS datagram to transmit, including handshake
    /// retransmissions, ACKs and sealed inner data.
    pub fn take_outer_datagram(&mut self, now: Duration) -> Result<Option<Vec<u8>>, Error> {
        self.inner.take_outer(now)
    }

    /// The next outer DTLS or fragment-reassembly deadline.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.inner.next_timeout()
    }

    /// Services retransmission and fragment-expiry deadlines.
    pub fn handle_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.inner.handle_timeout(now)
    }
}

/// The stateless cookie gate for new protected back-end tunnel connections.
/// It constructs the established-side tunnel from its own restricted config.
pub struct BackendTunnelAcceptor {
    acceptor: Acceptor,
    authentication: Authentication,
    relay_name: DnsName<'static>,
}

impl fmt::Debug for BackendTunnelAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackendTunnelAcceptor { .. }")
    }
}

/// What a protected back-end tunnel acceptor made of a datagram.
#[non_exhaustive]
#[derive(Debug)]
pub enum BackendTunnelAccepted {
    /// The input was not a complete first ClientHello.
    Ignored,
    /// A stateless cookie reply is in the acceptor's output buffer.
    Retry,
    /// A fatal rejection reply is in the acceptor's output buffer.
    Rejected,
    /// The cookie was returned; drive this connection to full authentication
    /// before any inner datagram can be read or sent.
    Connection(Box<BackendTunnel>),
}

impl BackendTunnelAcceptor {
    /// Processes a datagram from `peer_address`. Send any bytes appended to
    /// `out` before driving the returned tunnel. Use the actual transport
    /// address as `peer_address`, so the DTLS cookie binds to it.
    pub fn accept(
        &self,
        datagram: &mut [u8],
        peer_address: &[u8],
        out: &mut Vec<u8>,
        now: Duration,
    ) -> Result<BackendTunnelAccepted, Error> {
        let accepted = self.acceptor.accept(datagram, peer_address, out, now)?;
        match accepted {
            Accepted::Ignored => Ok(BackendTunnelAccepted::Ignored),
            Accepted::Retry => Ok(BackendTunnelAccepted::Retry),
            Accepted::Rejected => Ok(BackendTunnelAccepted::Rejected),
            Accepted::Connection(conn) => {
                Ok(BackendTunnelAccepted::Connection(Box::new(BackendTunnel {
                    inner: Tunnel::server(
                        *conn,
                        self.authentication.clone(),
                        self.relay_name.clone(),
                    ),
                })))
            }
            Accepted::EchRetry(_) => Err(Error::General(String::from(
                "ECH split tunnel: ECH retry on protected link",
            ))),
        }
    }
}

impl BackendTunnelServerConfig {
    /// Builds the stateless DTLS 1.3 admission gate for this relay's
    /// protected outer connections. It performs a cookie exchange before
    /// retaining an unauthenticated connection.
    pub fn acceptor(&self) -> Result<BackendTunnelAcceptor, Error> {
        Ok(BackendTunnelAcceptor {
            acceptor: Acceptor::new_with_versions(self.config.clone(), self.versions)?,
            authentication: self.authentication.clone(),
            relay_name: self.relay_name.clone(),
        })
    }
}
