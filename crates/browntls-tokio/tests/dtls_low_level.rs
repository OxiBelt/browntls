//! The asynchronous low-level DTLS driver (`dtls::low_level`): clients and
//! servers over connected loopback UDP sockets, a server behind a
//! demultiplexer of the test's own built on `dtls::Acceptor`, and pairs on
//! an in-memory network that loses, duplicates and reorders datagrams or
//! holds sends back, or refuses datagrams over a size as too big, and
//! exported authenticators (RFC 9261) through `get_mut`, and a driver
//! that nobody polled while its peer's ACK arrived.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "dtls_low_level/cancel.rs"]
mod cancel;
mod common;
#[path = "dtls_low_level/demux.rs"]
mod demux;
#[path = "dtls_low_level/early.rs"]
mod early;
#[path = "dtls_low_level/exported.rs"]
mod exported;
#[path = "dtls_low_level/idle.rs"]
mod idle;
#[path = "dtls_low_level/net.rs"]
mod net;
#[path = "dtls_low_level/too_big.rs"]
mod too_big;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ServerConnection};
use browntls_core::version::TLS13;
use browntls_core::{ClientConfig, ProtocolVersion, ServerConfig};
use browntls_tokio::dtls::Recv;
use browntls_tokio::dtls::low_level::{ClientDriver, DatagramTransport, DtlsDriver, ServerDriver};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);

fn sealer() -> Arc<dyn browntls_core::server::ProducesTickets> {
    #[cfg(feature = "native")]
    return Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    );
    #[cfg(not(feature = "native"))]
    browntls_core::crypto::rustcrypto::Ticketer::new().unwrap()
}

/// A DTLS 1.3 server configuration with HelloRetryRequest cookies.
fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let mut config = pki.server_config(&TLS13);
    config.hello_retry_cookies = Some(sealer());
    Arc::new(config)
}

fn client_config(pki: &Pki) -> Arc<ClientConfig> {
    Arc::new(pki.client_config(&TLS13))
}

/// A client and a server driver on a reliable in-memory link, before their
/// handshake.
fn memory_pair(pki: &Pki) -> (ClientDriver<net::Link>, ServerDriver<net::Link>) {
    let (client_link, server_link) = net::pair();
    let client = ClientConnection::new(client_config(pki), localhost()).unwrap();
    let server = ServerConnection::new(server_config(pki), b"in-memory peer").unwrap();
    (
        DtlsDriver::new(client, client_link),
        DtlsDriver::new(server, server_link),
    )
}

/// Completes both handshakes, polling the two drivers together.
async fn handshake<T: DatagramTransport, U: DatagramTransport>(
    client: &mut ClientDriver<T>,
    server: &mut ServerDriver<U>,
) {
    let (a, b) = tokio::join!(client.complete_handshake(), server.complete_handshake());
    a.unwrap();
    b.unwrap();
}

async fn udp_pair() -> (UdpSocket, UdpSocket) {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    a.connect(b.local_addr().unwrap()).await.unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();
    (a, b)
}

#[tokio::test]
async fn client_and_server_over_connected_udp_sockets() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_socket, server_socket) = udp_pair().await;
        let server_socket = Arc::new(server_socket);
        let conn = ServerConnection::new(server_config(&pki), b"loopback peer").unwrap();
        let mut server = ServerDriver::new(conn, server_socket.clone());
        server.set_timeout(Some(LIMIT));
        assert_eq!(server.timeout(), Some(LIMIT));
        let (client, handshake) = tokio::join!(
            ClientDriver::connect(client_config(&pki), localhost(), client_socket),
            server.complete_handshake()
        );
        let mut client = client.unwrap();
        handshake.unwrap();
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::DTLSv1_3)
        );
        assert!(!server.get_ref().1.is_handshaking());
        assert!(Arc::ptr_eq(server.get_ref().0, &server_socket));

        // The server lends each record in place and may change it there.
        client.send(b"ping").await.unwrap();
        let record = server.recv().await.unwrap().unwrap();
        assert_eq!(record, b"ping");
        record.make_ascii_uppercase();
        let echo = record.to_vec();
        server.send(&echo).await.unwrap();
        let mut buf = [0; 16];
        assert_eq!(client.recv_into(&mut buf).await.unwrap(), Recv::Data(4));
        assert_eq!(&buf[..4], b"PING");

        // An empty datagram is a record, not a close; a short buffer keeps
        // the record.
        client.send(b"").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"");
        server.send(b"longer than four").await.unwrap();
        let err = client.recv_into(&mut buf[..4]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(client.recv().await.unwrap().unwrap(), b"longer than four");

        // Oversized data is refused without sealing anything.
        let max = client.get_ref().1.max_application_data().unwrap();
        let err = client.send(&vec![0; max + 1]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        client.send(&vec![7; max]).await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), vec![7; max]);

        client.close().await.unwrap();
        client.close().await.unwrap();
        let err = client.send(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(server.recv().await.unwrap().is_none());
        assert_eq!(server.recv_into(&mut buf).await.unwrap(), Recv::Closed);
        // The server may still send after the client closed.
        server.send(b"bye").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"bye");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn borrowed_and_boxed_sockets_are_transports() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_socket, server_socket) = udp_pair().await;
        let conn = ServerConnection::new(server_config(&pki), b"loopback peer").unwrap();
        let boxed: Box<dyn DatagramTransport + Send> = Box::new(server_socket);
        let mut server = DtlsDriver::new(conn, boxed);
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, &client_socket);
        handshake(&mut client, &mut server).await;
        client.send(b"over a reference").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"over a reference");
        server.send(b"back").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"back");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn records_of_one_datagram_are_lent_one_by_one_before_its_close() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        let mut client_link = client_link;
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        // `&mut T` is a transport too.
        let mut client = DtlsDriver::new(conn, &mut client_link);
        let conn = ServerConnection::new(server_config(&pki), b"peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        handshake(&mut client, &mut server).await;
        // Two records and a close_notify in one datagram, sealed by hand
        // through the server's connection, on its clock.
        let now = server.clock_origin().elapsed();
        let (link, conn) = server.get_mut();
        let mut datagram = Vec::new();
        conn.send(b"one", &mut datagram).unwrap();
        conn.send(b"two", &mut datagram).unwrap();
        conn.send_close_notify();
        while conn.write_datagram(&mut datagram, now).unwrap() {}
        link.send_raw(datagram);
        assert_eq!(client.recv().await.unwrap().unwrap(), b"one");
        assert_eq!(client.recv().await.unwrap().unwrap(), b"two");
        assert!(client.recv().await.unwrap().is_none());
        assert!(client.get_ref().1.peer_has_closed());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn into_parts_returns_the_connection_clock_and_unread_records() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        let origin = client.clock_origin();
        handshake(&mut client, &mut server).await;
        let (link, conn) = server.get_mut();
        let mut datagram = Vec::new();
        conn.send(b"first", &mut datagram).unwrap();
        conn.send(b"second", &mut datagram).unwrap();
        link.send_raw(datagram);
        assert_eq!(client.recv().await.unwrap().unwrap(), b"first");
        let parts = client.into_parts();
        assert_eq!(parts.clock_origin, origin);
        assert_eq!(parts.received, vec![b"second".to_vec()]);
        assert!(parts.unsent.is_empty());
        assert!(parts.early_data.is_empty());
        assert!(format!("{parts:?}").contains("DriverParts"));
        // The parts make a driver again on the same clock.
        let mut client =
            DtlsDriver::with_clock_origin(parts.connection, parts.transport, parts.clock_origin);
        assert!(format!("{client:?}").contains("DtlsDriver"));
        server.send(b"third").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"third");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_failed_handshake_is_terminal_and_tells_the_peer() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, server_link) = net::pair();
        // A client that trusts another CA refuses the server's certificate.
        let untrusting = Arc::new(Pki::new().client_config(&TLS13));
        let conn = ClientConnection::new(untrusting, localhost()).unwrap();
        let mut client = DtlsDriver::new(conn, client_link);
        let conn = ServerConnection::new(server_config(&pki), b"peer").unwrap();
        let mut server = DtlsDriver::new(conn, server_link);
        let (a, b) = tokio::join!(client.complete_handshake(), server.complete_handshake());
        assert_eq!(a.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(b.unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Every later operation reports the failure.
        let err = client.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = client.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = server.send(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn closing_before_the_handshake_completes_aborts_it() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (mut client, mut server) = memory_pair(&pki);
        client.close().await.unwrap();
        let err = client.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        let err = client.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        // No ClientHello went out: the server sees no handshake.
        server.set_timeout(Some(Duration::from_millis(100)));
        let err = server.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(server.get_ref().1.is_handshaking());
    })
    .await
    .unwrap();
}

#[cfg(feature = "tls12")]
#[tokio::test]
async fn dtls12_over_udp_has_no_key_update() {
    use browntls_core::dtls::{Settings, Versions};
    use browntls_core::version::TLS12;

    timeout(LIMIT, async {
        let pki = Pki::new();
        let mut config = pki.server_config_with_client_auth(&TLS12);
        config.hello_retry_cookies = Some(sealer());
        let (client_socket, server_socket) = udp_pair().await;
        let settings = Settings::default().with_versions(Versions::V1_2);
        let conn = ServerConnection::new_with_settings(Arc::new(config), b"peer", settings.clone())
            .unwrap();
        let mut server = ServerDriver::new(conn, server_socket);
        let conn = ClientConnection::new_with_settings(
            Arc::new(pki.client_config_with_cert(&TLS12)),
            localhost(),
            settings,
        )
        .unwrap();
        let mut client = ClientDriver::new(conn, client_socket);
        handshake(&mut client, &mut server).await;
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::DTLSv1_2)
        );
        let err = client.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let err = server.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        client.send(b"still here").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"still here");
        server.close().await.unwrap();
        assert!(client.recv().await.unwrap().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn negotiated_return_routability_checks_are_refused() {
    use browntls_core::dtls::{ConnectionIdPolicy, Settings};

    timeout(LIMIT, async {
        let pki = Pki::new();
        let settings = Settings::default()
            .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap());
        let (client_link, server_link) = net::pair();
        let conn =
            ClientConnection::new_with_settings(client_config(&pki), localhost(), settings.clone())
                .unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        let conn =
            ServerConnection::new_with_settings(server_config(&pki), b"in-memory peer", settings)
                .unwrap();
        let mut server = ServerDriver::new(conn, server_link);
        // Both sides finish the handshake, and only then refuse: the
        // driver cannot answer the peer's path challenges.
        let (a, b) = tokio::join!(client.complete_handshake(), server.complete_handshake());
        assert_eq!(a.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(b.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(client.get_ref().1.return_routability_checks_negotiated());
        assert!(server.get_ref().1.return_routability_checks_negotiated());
        assert!(!client.get_ref().1.is_handshaking());
        assert!(!server.get_ref().1.is_handshaking());
        let err = client.send(b"data").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let err = server.recv().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let err = client.refresh_traffic_keys().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        client.close().await.unwrap();
    })
    .await
    .unwrap();
}

/// A transport that fills a buffer of its own, larger than the one lent.
struct SwappingTransport;

impl DatagramTransport for SwappingTransport {
    fn poll_recv(
        &mut self,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let other: &'static mut [u8] = Box::leak(vec![0; 70_000].into_boxed_slice());
        *buf = tokio::io::ReadBuf::new(other);
        buf.set_filled(70_000);
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_send(
        &mut self,
        _: &mut std::task::Context<'_>,
        datagram: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(datagram.len()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_transport_that_replaces_the_receive_buffer_is_refused() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, SwappingTransport);
        let err = client.complete_handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    })
    .await
    .unwrap();
}
