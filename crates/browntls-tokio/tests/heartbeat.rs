//! Heartbeats (RFC 6520) through both stream families, their write halves,
//! and the DTLS client and server: a request goes out at once, the peer's
//! reads answer it, and our reads take the response in.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::sync::Arc;

use browntls_core::heartbeat::HeartbeatMode;
use browntls_core::{ClientConfig, ServerConfig, SupportedProtocolVersion};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};

const ALLOWED: Option<HeartbeatMode> = Some(HeartbeatMode::PeerAllowedToSend);

fn tls_versions() -> Vec<&'static SupportedProtocolVersion> {
    vec![
        &browntls_core::version::TLS13,
        #[cfg(feature = "tls12")]
        &browntls_core::version::TLS12,
    ]
}

fn configs(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    server_mode: Option<HeartbeatMode>,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut client = pki.client_config(version);
    client.heartbeat = ALLOWED;
    let mut server = pki.server_config(version);
    server.heartbeat = server_mode;
    (Arc::new(client), Arc::new(server))
}

/// `from` writes a byte that `to` reads, so `to` takes in what came
/// before it (a request it answers, or a response).
async fn carry<A, B>(from: &mut A, to: &mut B)
where
    A: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    from.write_all(b"x").await.unwrap();
    from.flush().await.unwrap();
    let mut buf = [0u8; 1];
    to.read_exact(&mut buf).await.unwrap();
}

#[tokio::test]
async fn buffered_streams() {
    use browntls_tokio::{TlsAcceptor, TlsConnector};

    let pki = Pki::new();
    for version in tls_versions() {
        let (client, server) = configs(&pki, version, ALLOWED);
        let (connector, acceptor) = (TlsConnector::from(client), TlsAcceptor::from(server));
        let (c, s) = duplex(64 * 1024);
        let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
        let (mut client, mut server) = (client.unwrap(), server.unwrap());

        client.send_heartbeat_request(b"client", 16).await.unwrap();
        let err = client
            .send_heartbeat_request(b"again", 16)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        carry(&mut client, &mut server).await;
        carry(&mut server, &mut client).await;
        assert_eq!(
            client.get_mut().1.take_heartbeat_response().as_deref(),
            Some(&b"client"[..]),
            "{version:?}"
        );

        server.send_heartbeat_request(b"server", 100).await.unwrap();
        carry(&mut server, &mut client).await;
        carry(&mut client, &mut server).await;
        assert_eq!(
            server.get_mut().1.take_heartbeat_response().as_deref(),
            Some(&b"server"[..])
        );

        // The write half of a split client.
        let (mut reader, mut writer) = client.into_split();
        writer.send_heartbeat_request(b"half", 16).await.unwrap();
        carry(&mut writer, &mut server).await;
        carry(&mut server, &mut reader).await;
        let response = writer
            .with_stream(|stream| stream.get_mut().1.take_heartbeat_response())
            .await
            .unwrap();
        assert_eq!(response.as_deref(), Some(&b"half"[..]));
    }
}

#[tokio::test]
async fn buffered_streams_refuse_without_negotiation() {
    use browntls_tokio::{TlsAcceptor, TlsConnector};

    let pki = Pki::new();
    let (client, server) = configs(&pki, &browntls_core::version::TLS13, None);
    let (connector, acceptor) = (TlsConnector::from(client), TlsAcceptor::from(server));
    let (c, s) = duplex(64 * 1024);
    let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    let err = client.send_heartbeat_request(b"x", 16).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    client.shutdown().await.unwrap();
    let err = client.send_heartbeat_request(b"x", 16).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
}

#[tokio::test]
async fn unbuffered_streams() {
    use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector};

    let pki = Pki::new();
    for version in tls_versions() {
        let (client, server) = configs(&pki, version, ALLOWED);
        let (connector, acceptor) = (TlsConnector::from(client), TlsAcceptor::from(server));
        let (c, s) = duplex(64 * 1024);
        let (client, server) = tokio::join!(connector.connect(localhost(), c), acceptor.accept(s));
        let (mut client, mut server) = (client.unwrap(), server.unwrap());

        client.send_heartbeat_request(b"client", 16).await.unwrap();
        carry(&mut client, &mut server).await;
        carry(&mut server, &mut client).await;
        assert_eq!(
            client.get_mut().1.take_heartbeat_response().as_deref(),
            Some(&b"client"[..]),
            "{version:?}"
        );

        server.send_heartbeat_request(b"server", 16).await.unwrap();
        carry(&mut server, &mut client).await;
        carry(&mut client, &mut server).await;
        assert_eq!(
            server.get_mut().1.take_heartbeat_response().as_deref(),
            Some(&b"server"[..])
        );

        let (mut client_reader, mut client_writer) = client.into_split();
        let err = client_writer
            .send_heartbeat_request(b"short", 15)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        client_writer
            .send_heartbeat_request(b"half", 16)
            .await
            .unwrap();
        carry(&mut client_writer, &mut server).await;
        carry(&mut server, &mut client_reader).await;
        let response = client_writer
            .with_stream(|stream| stream.get_mut().1.take_heartbeat_response())
            .await
            .unwrap();
        assert_eq!(response.as_deref(), Some(&b"half"[..]));

        // A server's write half, likewise.
        let (mut server_reader, mut server_writer) = server.into_split();
        server_writer
            .send_heartbeat_request(b"server half", 16)
            .await
            .unwrap();
        carry(&mut server_writer, &mut client_reader).await;
        carry(&mut client_writer, &mut server_reader).await;
        let response = server_reader
            .with_stream(|stream| stream.get_mut().1.take_heartbeat_response())
            .await
            .unwrap();
        assert_eq!(
            response.as_deref(),
            Some(&b"server half"[..]),
            "{version:?}"
        );
    }
}

#[cfg(feature = "dtls")]
mod dtls {
    use browntls_core::dtls::Versions;
    use browntls_tokio::dtls::{
        Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer,
    };
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(10);

    fn versions() -> Vec<(Versions, &'static SupportedProtocolVersion)> {
        vec![
            (Versions::V1_3, &browntls_core::version::TLS13),
            #[cfg(feature = "tls12")]
            (Versions::V1_2, &browntls_core::version::TLS12),
        ]
    }

    fn cookies() -> Arc<dyn browntls_core::server::ProducesTickets> {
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

    #[tokio::test]
    async fn udp_client_and_server() {
        let pki = Pki::new();
        for (versions, version) in versions() {
            timeout(LIMIT, exchange(&pki, versions, version))
                .await
                .unwrap();
        }
    }

    async fn exchange(pki: &Pki, versions: Versions, version: &'static SupportedProtocolVersion) {
        let (client_config, server_config) = configs(pki, version, ALLOWED);
        let mut server_config = Arc::unwrap_or_clone(server_config);
        server_config.hello_retry_cookies = Some(cookies());
        server_config.send_tls13_tickets = 0;
        let listening = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = listening.local_addr().unwrap();
        let mut server =
            UdpServer::new_with_versions(Arc::new(server_config), listening, versions).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(remote).await.unwrap();
        let mut client =
            UdpClient::new_with_versions(client_config, localhost(), socket, versions).unwrap();
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let ServerEvent::Connected(peer) = event.unwrap() else {
            panic!("expected a connection");
        };

        // The client asks; the server echoes data until the client's
        // receive has taken the response in.
        client.send_heartbeat_request(b"client", 16).await.unwrap();
        let echo = async {
            loop {
                if let ServerEvent::Received(from, data) = server.next_event().await.unwrap() {
                    server.send_to(&data, from).await.unwrap();
                }
            }
        };
        let ask = async {
            let mut buf = [0u8; 16];
            loop {
                if let Some(response) = client.take_heartbeat_response() {
                    return response;
                }
                client.send(b"ping").await.unwrap();
                assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(4));
            }
        };
        let response = tokio::select! {
            response = ask => response,
            () = echo => unreachable!(),
        };
        assert_eq!(response, b"client", "{versions:?}");

        // The server asks; the client's receive answers.
        server
            .send_heartbeat_request(peer, b"server", 16)
            .await
            .unwrap();
        let answer = async {
            let mut buf = [0u8; 16];
            loop {
                client.recv(&mut buf).await.unwrap();
            }
        };
        let wait = async {
            loop {
                let _ = timeout(Duration::from_millis(20), server.next_event()).await;
                let conn = server.connection_mut(peer).unwrap();
                if let Some(response) = conn.take_heartbeat_response() {
                    return response;
                }
            }
        };
        let response = tokio::select! {
            response = wait => response,
            () = answer => unreachable!(),
        };
        assert_eq!(response, b"server");

        let unknown = "127.0.0.1:9".parse().unwrap();
        let err = server
            .send_heartbeat_request(unknown, b"x", 16)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        client.close().await.unwrap();
        let err = client.send_heartbeat_request(b"x", 16).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn udp_sessions() {
        let pki = Pki::new();
        let (client_config, server_config) = configs(&pki, &browntls_core::version::TLS13, ALLOWED);
        let mut server_config = Arc::unwrap_or_clone(server_config);
        server_config.hello_retry_cookies = Some(cookies());
        server_config.send_tls13_tickets = 0;
        let listening = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = listening.local_addr().unwrap();
        let (mut listener, driver) =
            UdpListener::new(Arc::new(server_config), listening, SessionLimits::default()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(remote).await.unwrap();
        let mut client = UdpClient::new(client_config, localhost(), socket).unwrap();
        let application = async move {
            let (accepted, handshake) =
                tokio::join!(listener.accept(), client.complete_handshake());
            handshake.unwrap();
            let mut session = accepted.unwrap();
            let mut buf = [0u8; 16];

            client.send_heartbeat_request(b"client", 16).await.unwrap();
            let response = loop {
                if let Some(response) = client.take_heartbeat_response() {
                    break response;
                }
                client.send(b"ping").await.unwrap();
                let data = session.recv().await.unwrap().unwrap();
                session.send(&data).await.unwrap();
                assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(4));
            };
            assert_eq!(response, b"client");

            session.send_heartbeat_request(b"server", 16).await.unwrap();
            let err = session
                .send_heartbeat_request(b"again", 16)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let answer = async {
                loop {
                    client.recv(&mut buf).await.unwrap();
                }
            };
            let wait = async {
                loop {
                    if let Some(response) = session.take_heartbeat_response().await.unwrap() {
                        return response;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let response = tokio::select! {
                response = wait => response,
                () = answer => unreachable!(),
            };
            assert_eq!(response, b"server");
            session.close().await.unwrap();
        };
        let (result, ()) = timeout(LIMIT, async { tokio::join!(driver.run(), application) })
            .await
            .unwrap();
        result.unwrap();
    }
}
