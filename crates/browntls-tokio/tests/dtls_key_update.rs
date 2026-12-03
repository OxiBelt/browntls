//! KeyUpdates (RFC 9147 §8) that the Tokio DTLS adapters send at once
//! through `refresh_traffic_keys` (`UdpClient`, `UdpServer`, `UdpSession`),
//! seen by a low-level peer first as a KeyUpdate it must answer before any
//! data, then as the epoch of the application data that follows: 3 before,
//! 4 once the update is acknowledged.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::ops::DerefMut;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ConnectionCommon, ServerConnection};
use browntls_core::version::TLS13;
use browntls_core::{ServerConfig, SideData};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(10);

/// A connection driven by hand over a connected socket.
struct Peer<C> {
    conn: C,
    socket: UdpSocket,
    start: Instant,
}

impl<C, D> Peer<C>
where
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    /// Sends what the connection queued; returns the number of datagrams.
    async fn flush(&mut self) -> usize {
        let mut out = Vec::new();
        let mut sent = 0;
        while self
            .conn
            .write_datagram(&mut out, self.start.elapsed())
            .unwrap()
        {
            assert_eq!(self.socket.send(&out).await.unwrap(), out.len());
            out.clear();
            sent += 1;
        }
        sent
    }

    /// Reads one datagram, sends what that queued (flights, ACKs, a
    /// KeyUpdate answer) and returns its application data with the epoch of
    /// each record.
    async fn read(&mut self) -> Vec<(Vec<u8>, u64)> {
        self.read_counting().await.0
    }

    /// Like [`Self::read`], and also whether the datagram made this side
    /// send anything.
    async fn read_counting(&mut self) -> (Vec<(Vec<u8>, u64)>, bool) {
        let mut input = vec![0; 65_535];
        let len = self.socket.recv(&mut input).await.unwrap();
        let received = self
            .conn
            .read_datagram(&mut input[..len], self.start.elapsed())
            .unwrap();
        let data = received
            .app_data()
            .iter()
            .map(|range| {
                let record = received
                    .authenticated_records()
                    .iter()
                    .find(|record| record.range().contains(&range.start))
                    .unwrap();
                (input[range.clone()].to_vec(), record.epoch())
            })
            .collect();
        let answered = self.flush().await > 0;
        (data, answered)
    }

    /// Reads datagrams past the handshake, with no NewSessionTicket to
    /// acknowledge, until one makes this side answer: only a KeyUpdate does
    /// that (with its ACK and the update it asks for). No application data
    /// may come first.
    async fn await_key_update(&mut self) {
        loop {
            let (data, answered) = self.read_counting().await;
            assert!(data.is_empty(), "application data before the KeyUpdate");
            if answered {
                return;
            }
        }
    }

    async fn handshake(&mut self) {
        self.flush().await;
        while self.conn.is_handshaking() {
            self.read().await;
        }
    }

    async fn send(&mut self, data: &[u8]) {
        let mut out = Vec::new();
        self.conn.send(data, &mut out).unwrap();
        assert_eq!(self.socket.send(&out).await.unwrap(), out.len());
    }

    /// Reads until `expected` arrives; returns the epoch of its record.
    async fn receive_epoch(&mut self, expected: &[u8]) -> u64 {
        loop {
            if let Some((data, epoch)) = self.read().await.pop() {
                assert_eq!(data, expected);
                return epoch;
            }
        }
    }
}

fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let mut config = pki.server_config_with_client_auth(&TLS13);
    #[cfg(feature = "native")]
    let cookies = Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    );
    #[cfg(not(feature = "native"))]
    let cookies = browntls_core::crypto::rustcrypto::Ticketer::new().unwrap();
    config.hello_retry_cookies = Some(cookies);
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// A low-level client of the server at `server`.
async fn low_level_client(pki: &Pki, server: SocketAddr) -> Peer<ClientConnection> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    let config = Arc::new(pki.client_config_with_cert(&TLS13));
    Peer {
        conn: ClientConnection::new(config, localhost()).unwrap(),
        socket,
        start: Instant::now(),
    }
}

#[tokio::test]
async fn a_client_key_update_is_sent_at_once() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        client_socket.connect(server_addr).await.unwrap();
        server_socket
            .connect(client_socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut client = UdpClient::new(
            Arc::new(pki.client_config(&TLS13)),
            localhost(),
            client_socket,
        )
        .unwrap();
        let mut peer = Peer {
            conn: ServerConnection::new_without_cookie_exchange(
                Arc::new(pki.server_config(&TLS13)),
                b"connected loopback test peer",
            )
            .unwrap(),
            socket: server_socket,
            start: Instant::now(),
        };
        let (handshake, ()) = tokio::join!(client.complete_handshake(), peer.handshake());
        handshake.unwrap();
        // Tickets and acknowledgments settle first.
        let mut buf = [0; 32];
        peer.send(b"ready").await;
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(5));

        client.refresh_traffic_keys().await.unwrap();
        // The KeyUpdate arrives alone, under the current epoch; reading it
        // sends the ACK and the peer's own KeyUpdate, which it asked for.
        assert!(peer.read().await.is_empty());
        client.send(b"one").await.unwrap();
        assert_eq!(peer.receive_epoch(b"one").await, 3);
        peer.send(b"echo").await;
        // The client's receive takes the ACK in: new keys from here on.
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(4));
        client.send(b"two").await.unwrap();
        assert_eq!(peer.receive_epoch(b"two").await, 4);

        client.close().await.unwrap();
        let err = client.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_server_key_update_is_sent_at_once() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut server = UdpServer::new(server_config(&pki), socket).unwrap();
        let mut client = low_level_client(&pki, addr).await;
        let (event, ()) = tokio::join!(server.next_event(), client.handshake());
        let ServerEvent::Connected(peer) = event.unwrap() else {
            panic!("expected a connection");
        };
        let unknown = "127.0.0.1:9".parse().unwrap();
        let err = server.refresh_traffic_keys(unknown).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);

        server.refresh_traffic_keys(peer).await.unwrap();
        // The KeyUpdate arrives with no other call of the server's. The
        // client's ACK precedes its data, so the echo has the new keys.
        client.await_key_update().await;
        client.send(b"after the update").await;
        let ServerEvent::Received(from, data) = server.next_event().await.unwrap() else {
            panic!("expected data");
        };
        assert_eq!(from, peer);
        server.send_to(&data, peer).await.unwrap();
        assert_eq!(client.receive_epoch(b"after the update").await, 4);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_session_key_update_is_sent_at_once() {
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (mut listener, driver) =
        UdpListener::new(server_config(&pki), socket, SessionLimits::default()).unwrap();
    let mut client = low_level_client(&pki, addr).await;
    let application = async move {
        let (accepted, ()) = tokio::join!(listener.accept(), client.handshake());
        let mut session = accepted.unwrap();
        session.refresh_traffic_keys().await.unwrap();
        // As for the server: the KeyUpdate needs nothing more of the
        // session, and the echo has the new keys.
        client.await_key_update().await;
        client.send(b"after the update").await;
        let data = session.recv().await.unwrap().unwrap();
        session.send(&data).await.unwrap();
        assert_eq!(client.receive_epoch(b"after the update").await, 4);
        session.close().await.unwrap();
        let err = session.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(driver.run(), application) })
        .await
        .unwrap();
    result.unwrap();
}

#[cfg(feature = "tls12")]
#[tokio::test]
async fn dtls12_has_no_key_update() {
    use browntls_core::dtls::Versions;
    use browntls_core::version::TLS12;

    timeout(LIMIT, async {
        let pki = Pki::new();
        let mut config = pki.server_config_with_client_auth(&TLS12);
        config.hello_retry_cookies = server_config(&pki).hello_retry_cookies.clone();
        let listening = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = listening.local_addr().unwrap();
        let mut server =
            UdpServer::new_with_versions(Arc::new(config), listening, Versions::V1_2).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(remote).await.unwrap();
        let mut client = UdpClient::new_with_versions(
            Arc::new(pki.client_config_with_cert(&TLS12)),
            localhost(),
            socket,
            Versions::V1_2,
        )
        .unwrap();
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let ServerEvent::Connected(peer) = event.unwrap() else {
            panic!("expected a connection");
        };
        let err = client.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let err = server.refresh_traffic_keys(peer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        // The refusals leave both sides working.
        let (sent, received) = tokio::join!(client.send(b"still here"), server.next_event());
        sent.unwrap();
        assert!(
            matches!(received.unwrap(), ServerEvent::Received(addr, data)
            if addr == peer && data == b"still here")
        );
    })
    .await
    .unwrap();
}
