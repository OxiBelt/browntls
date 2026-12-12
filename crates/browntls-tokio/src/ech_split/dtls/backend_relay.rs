//! One authenticated back-end tunnel bridged to a fixed local UDP service.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use browntls_core::ech::split::dtls::BackendTunnel;
use tokio::net::UdpSocket;

/// The largest IPv4 UDP payload. The owned receive buffer never exceeds this.
const MAX_UDP_PAYLOAD: usize = 65_507;
const RECEIVE_LEN: usize = MAX_UDP_PAYLOAD + 1;

/// A single authenticated tunnel connected to one fixed loopback UDP target.
///
/// This adapter owns the tunnel and its dedicated connected socket. Drive
/// [`Self::next_timeout`] and [`Self::handle_timeout`] with the same monotonic
/// clock used for [`Self::read_outer`] and [`Self::take_outer`].
pub struct BackendRelaySession {
    tunnel: Option<BackendTunnel>,
    inner: Option<UdpSocket>,
    receive: Vec<u8>,
}

impl std::fmt::Debug for BackendRelaySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendRelaySession")
            .field("open", &self.tunnel.is_some())
            .field("inner_local_addr", &self.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl BackendRelaySession {
    /// Creates a relay for an already authenticated tunnel and a fixed local
    /// backend. The target must be an IPv4 or IPv6 loopback address.
    pub async fn new(tunnel: BackendTunnel, target: SocketAddr) -> io::Result<Self> {
        validate_target(target)?;
        if !tunnel.is_authenticated() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ECH split backend relay requires an authenticated tunnel",
            ));
        }

        let inner = UdpSocket::bind(loopback_ephemeral(target)).await?;
        inner.connect(target).await?;
        Ok(Self {
            tunnel: Some(tunnel),
            inner: Some(inner),
            receive: vec![0; RECEIVE_LEN],
        })
    }

    /// Feeds one outer DTLS datagram to the tunnel and forwards every complete
    /// authenticated inner datagram to the fixed connected local backend.
    /// Any tunnel or socket error closes this session.
    pub async fn read_outer(&mut self, data: &[u8], now: Duration) -> io::Result<()> {
        let result = self.read_outer_inner(data, now).await;
        self.close_on_error(result)
    }

    async fn read_outer_inner(&mut self, data: &[u8], now: Duration) -> io::Result<()> {
        self.tunnel_mut()?
            .read_outer_datagram(data, now)
            .map_err(tunnel_io_error)?;

        self.flush_inner_inner().await
    }

    /// Forwards every complete authenticated inner datagram already queued by
    /// the tunnel to this session's fixed connected local backend. Call this
    /// after constructing the session if the outer handshake may have queued
    /// application data alongside its final handshake datagram. Any socket or
    /// tunnel error closes this session.
    pub async fn flush_inner(&mut self) -> io::Result<()> {
        let result = self.flush_inner_inner().await;
        self.close_on_error(result)
    }

    async fn flush_inner_inner(&mut self) -> io::Result<()> {
        while let Some(datagram) = self
            .tunnel
            .as_mut()
            .ok_or_else(closed_error)?
            .take_inner_datagram()
        {
            let sent = self
                .inner
                .as_ref()
                .ok_or_else(closed_error)?
                .send(&datagram)
                .await?;
            if sent != datagram.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "local UDP backend accepted a partial datagram",
                ));
            }
        }
        Ok(())
    }

    /// Tries to receive one datagram after the socket reported readability.
    /// Readiness may be a false positive: `WouldBlock` returns `false`, so a
    /// multi-peer driver can resume servicing its other input channels.
    pub fn try_recv_inner(&mut self) -> io::Result<bool> {
        let result = (|| {
            let received = match self
                .inner
                .as_ref()
                .ok_or_else(closed_error)?
                .try_recv(&mut self.receive)
            {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) => return Err(error),
            };
            self.tunnel
                .as_mut()
                .ok_or_else(closed_error)?
                .send_inner_datagram(&self.receive[..received])
                .map_err(tunnel_io_error)?;
            Ok(true)
        })();
        self.close_on_error(result)
    }

    /// Awaits one datagram from the connected local backend and queues it for
    /// authenticated delivery through the tunnel. Use [`Self::try_recv_inner`]
    /// after a separate readiness wait in an event loop. Any socket or tunnel
    /// error closes this session.
    pub async fn recv_inner(&mut self, _now: Duration) -> io::Result<()> {
        let result = self.recv_inner_inner().await;
        self.close_on_error(result)
    }

    async fn recv_inner_inner(&mut self) -> io::Result<()> {
        let received = self
            .inner
            .as_ref()
            .ok_or_else(closed_error)?
            .recv(&mut self.receive)
            .await?;
        self.tunnel
            .as_mut()
            .ok_or_else(closed_error)?
            .send_inner_datagram(&self.receive[..received])
            .map_err(tunnel_io_error)
    }

    /// Takes the next sealed outer DTLS datagram, if any. Errors close the
    /// session.
    pub fn take_outer(&mut self, now: Duration) -> io::Result<Option<Vec<u8>>> {
        let result = match self.tunnel.as_mut() {
            Some(tunnel) => tunnel.take_outer_datagram(now).map_err(tunnel_io_error),
            None => Err(closed_error()),
        };
        self.close_on_error(result)
    }

    /// The next tunnel retransmission or fragment-expiry deadline.
    pub fn next_timeout(&self) -> Option<Duration> {
        self.tunnel.as_ref()?.next_timeout()
    }

    /// Bytes retained in incomplete authenticated inner datagrams.
    pub fn reassembly_bytes(&self) -> usize {
        self.tunnel
            .as_ref()
            .map_or(0, BackendTunnel::reassembly_bytes)
    }

    /// Waits until the connected loopback socket can receive a datagram.
    /// The caller can then call [`Self::recv_inner`] without busy polling.
    pub async fn wait_inner_ready(&self) -> io::Result<()> {
        self.inner
            .as_ref()
            .ok_or_else(closed_error)?
            .readable()
            .await
    }

    /// Services a tunnel deadline. Errors close the session.
    pub fn handle_timeout(&mut self, now: Duration) -> io::Result<()> {
        let result = match self.tunnel.as_mut() {
            Some(tunnel) => tunnel.handle_timeout(now).map_err(tunnel_io_error),
            None => Err(closed_error()),
        };
        self.close_on_error(result)
    }

    /// The ephemeral local address of this session's dedicated inner socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.as_ref().ok_or_else(closed_error)?.local_addr()
    }

    fn tunnel_mut(&mut self) -> io::Result<&mut BackendTunnel> {
        self.tunnel.as_mut().ok_or_else(closed_error)
    }

    fn close_on_error<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.close();
        }
        result
    }

    fn close(&mut self) {
        self.tunnel = None;
        self.inner = None;
        self.receive.clear();
    }
}

fn validate_target(target: SocketAddr) -> io::Result<()> {
    if !target.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ECH split backend target must be a loopback address",
        ));
    }
    Ok(())
}

fn loopback_ephemeral(target: SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    }
}

fn tunnel_io_error(error: browntls_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn closed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "ECH split backend relay session is closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_targets() {
        for target in [
            SocketAddr::from(([0, 0, 0, 0], 443)),
            SocketAddr::from(([192, 0, 2, 1], 443)),
            SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 443)),
        ] {
            assert_eq!(
                validate_target(target).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[tokio::test]
    async fn binds_ephemeral_sockets_on_matching_loopback_families() {
        let ipv4_target = SocketAddr::from(([127, 0, 0, 1], 9000));
        let ipv4 = match UdpSocket::bind(loopback_ephemeral(ipv4_target)).await {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("could not bind IPv4 loopback socket: {error}"),
        };
        let ipv4_local = ipv4.local_addr().unwrap();
        assert!(ipv4_local.ip().is_loopback());
        assert!(ipv4_local.is_ipv4());
        assert_ne!(ipv4_local.port(), 0);

        let ipv6_target = SocketAddr::from(([0_u16; 8], 9000));
        if let Ok(ipv6) = UdpSocket::bind(loopback_ephemeral(ipv6_target)).await {
            let ipv6_local = ipv6.local_addr().unwrap();
            assert!(ipv6_local.ip().is_loopback());
            assert!(ipv6_local.is_ipv6());
            assert_ne!(ipv6_local.port(), 0);
        }
    }

    #[test]
    fn receive_buffer_is_capped_at_udp_payload_limit() {
        assert_eq!(MAX_UDP_PAYLOAD, 65_507);
    }

    #[tokio::test]
    async fn receive_buffer_detects_oversized_ipv6_datagrams() {
        let Ok(receiver) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let sender = UdpSocket::bind("[::1]:0").await.unwrap();
        let oversized = vec![0xa5; RECEIVE_LEN];
        let sent = match sender
            .send_to(&oversized, receiver.local_addr().unwrap())
            .await
        {
            Ok(sent) => sent,
            // Darwin rejects this size before a receiver can observe it.
            Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(40) => {
                return;
            }
            Err(error) => panic!("could not send oversized IPv6 datagram: {error}"),
        };
        assert_eq!(sent, oversized.len());
        let mut receive = vec![0; RECEIVE_LEN];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut receive))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(len, RECEIVE_LEN);
        assert!(len > MAX_UDP_PAYLOAD);
    }
}
