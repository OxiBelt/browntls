//! One authenticated back-end tunnel bridged to a fixed local UDP service.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::tunnel_api::BackendTunnel;

const MAX_UDP_PAYLOAD: usize = 65_507;
/// One extra byte reveals truncation of a UDP payload outside our contract.
const RECEIVE_LEN: usize = MAX_UDP_PAYLOAD + 1;

/// A single authenticated tunnel connected to one fixed loopback UDP target.
///
/// This adapter owns the tunnel and its dedicated connected socket. The socket
/// is nonblocking, so callers drive it with [`Self::poll_inner`] or clone it
/// with [`Self::try_clone_inner_socket`] for an event-driven reader. All tunnel
/// deadlines must use one monotonic clock.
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
    pub fn new(tunnel: BackendTunnel, target: SocketAddr) -> io::Result<Self> {
        validate_target(target)?;
        if !tunnel.is_authenticated() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ECH split backend relay requires an authenticated tunnel",
            ));
        }
        let inner = bind_inner(target)?;
        inner.connect(target)?;
        inner.set_nonblocking(true)?;
        Ok(Self {
            tunnel: Some(tunnel),
            inner: Some(inner),
            receive: vec![0; RECEIVE_LEN],
        })
    }

    /// Feeds one outer DTLS datagram to the tunnel and forwards every complete
    /// authenticated inner datagram to the fixed connected local backend.
    /// Any tunnel or socket error closes this session.
    pub fn read_outer(&mut self, data: &[u8], now: Duration) -> io::Result<()> {
        let result = self
            .tunnel_mut()?
            .read_outer_datagram(data, now)
            .map_err(tunnel_io_error);
        self.close_on_error(result)?;
        self.flush_inner()
    }

    /// Sends any authenticated inner datagrams already queued by the tunnel,
    /// including data received alongside the outer Finished record.
    pub fn flush_inner(&mut self) -> io::Result<()> {
        let result = (|| {
            while let Some(datagram) = self.tunnel_mut()?.take_inner_datagram() {
                let socket = self.inner.as_ref().ok_or_else(closed_error)?;
                let sent = socket.send(&datagram)?;
                if sent != datagram.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "local UDP backend accepted a partial datagram",
                    ));
                }
            }
            Ok(())
        })();
        self.close_on_error(result)
    }

    /// Nonblocking-reads at most one datagram from the local backend and queues
    /// it for authenticated delivery through the tunnel. Returns `false` when
    /// no datagram is ready. Any socket or tunnel error closes this session.
    pub fn poll_inner(&mut self, _now: Duration) -> io::Result<bool> {
        let result = (|| {
            let Self {
                tunnel,
                inner,
                receive,
            } = self;
            let inner = inner.as_ref().ok_or_else(closed_error)?;
            match inner.recv(receive) {
                Ok(len) => {
                    tunnel
                        .as_mut()
                        .ok_or_else(closed_error)?
                        .send_inner_datagram(&receive[..len])
                        .map_err(tunnel_io_error)?;
                    Ok(true)
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
                Err(error) => Err(error),
            }
        })();
        self.close_on_error(result)
    }

    /// Queues one datagram received by an external reader on a cloned inner
    /// socket. This supports listener designs with one bounded reader per
    /// session and a channel back to the session owner.
    pub fn read_inner_data(&mut self, data: &[u8]) -> io::Result<()> {
        let result = (|| {
            if data.len() > MAX_UDP_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "local UDP backend datagram exceeds the UDP payload limit",
                ));
            }
            self.tunnel_mut()?
                .send_inner_datagram(data)
                .map_err(tunnel_io_error)
        })();
        self.close_on_error(result)
    }

    /// Takes the next sealed outer DTLS datagram, if any. Errors close the
    /// session.
    pub fn take_outer(&mut self, now: Duration) -> io::Result<Option<Vec<u8>>> {
        let result = self
            .tunnel_mut()?
            .take_outer_datagram(now)
            .map_err(tunnel_io_error);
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

    /// Services a tunnel deadline. Errors close the session.
    pub fn handle_timeout(&mut self, now: Duration) -> io::Result<()> {
        let result = self
            .tunnel_mut()?
            .handle_timeout(now)
            .map_err(tunnel_io_error);
        self.close_on_error(result)
    }

    /// The ephemeral local address of this session's dedicated inner socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.as_ref().ok_or_else(closed_error)?.local_addr()
    }

    /// Clones the connected inner socket for a dedicated reader. Copies share
    /// socket mode and timeouts: after a reader makes it blocking, use that
    /// reader and [`Self::read_inner_data`] instead of [`Self::poll_inner`].
    /// It returns `NotConnected` after the session closes.
    pub fn try_clone_inner_socket(&self) -> io::Result<UdpSocket> {
        self.inner.as_ref().ok_or_else(closed_error)?.try_clone()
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

fn bind_inner(target: SocketAddr) -> io::Result<UdpSocket> {
    let local = match target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    UdpSocket::bind(local)
}

fn tunnel_io_error(error: crate::error::Error) -> io::Error {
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

    #[test]
    fn binds_ephemeral_sockets_on_matching_loopback_families() {
        let ipv4 = match bind_inner(SocketAddr::from(([127, 0, 0, 1], 9000))) {
            Ok(socket) => socket,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("could not bind IPv4 loopback socket: {error}"),
        };
        assert!(ipv4.local_addr().unwrap().ip().is_loopback());
        assert_ne!(ipv4.local_addr().unwrap().port(), 0);
        assert!(ipv4.local_addr().unwrap().is_ipv4());

        if let Ok(ipv6) = bind_inner(SocketAddr::from(([0_u16; 8], 9000))) {
            assert!(ipv6.local_addr().unwrap().ip().is_loopback());
            assert!(ipv6.local_addr().unwrap().is_ipv6());
        }
    }

    #[test]
    fn receive_buffer_detects_oversized_ipv6_datagrams() {
        let Ok(receiver) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let sender = UdpSocket::bind("[::1]:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let oversized = vec![0xa5; RECEIVE_LEN];
        let sent = match sender.send_to(&oversized, receiver.local_addr().unwrap()) {
            Ok(sent) => sent,
            // Darwin rejects this size before a receiver can observe it.
            Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(40) => {
                return;
            }
            Err(error) => panic!("could not send oversized IPv6 datagram: {error}"),
        };
        assert_eq!(sent, oversized.len());
        let mut receive = vec![0; RECEIVE_LEN];
        let (len, _) = receiver.recv_from(&mut receive).unwrap();
        assert_eq!(len, RECEIVE_LEN);
        assert!(len > MAX_UDP_PAYLOAD);
    }
}
