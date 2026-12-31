//! Application data stored with the DTLS sessions of a `UdpServer` and a
//! `UdpListener` (`Settings::with_resumption_data`).
#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::native::ticketer::AeadTicketProducer;
use browntls_core::dtls::Settings;
use browntls_core::dtls::rrc::Selection;
use browntls_core::server::ProducesTickets;
use browntls_core::ticketer::TicketRotator;
use browntls_core::{ClientConfig, ServerConfig, version};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);

fn sealer() -> Arc<dyn ProducesTickets> {
    let rotator = TicketRotator::new(3600, || Ok(Box::new(AeadTicketProducer::new()?))).unwrap();
    Arc::new(rotator)
}

fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let pki = Pki::new();
    let mut server = pki.server_config_with_client_auth(&version::TLS13);
    server.hello_retry_cookies = Some(sealer());
    (
        Arc::new(pki.client_config_with_cert(&version::TLS13)),
        Arc::new(server),
    )
}

/// Stores the number of handshakes in a row, seeing who the client is.
fn settings() -> Settings {
    Settings::default().with_resumption_data(|session| {
        assert_eq!(session.server_name, Some("localhost"));
        assert!(session.peer_certificates.is_some());
        vec![session.received.map_or(1, |data| data[0] + 1)]
    })
}

async fn socket() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

/// Three connections in a row. Reading the server's datagram also takes
/// the tickets sent before it.
async fn clients(config: Arc<ClientConfig>, server: SocketAddr) {
    for _ in 0..3 {
        let (socket, _) = socket().await;
        socket.connect(server).await.unwrap();
        let mut client = UdpClient::new(config.clone(), localhost(), socket).unwrap();
        client.set_timeout(Some(DEADLINE));
        client.complete_handshake().await.unwrap();
        let mut data = [0; 16];
        assert_eq!(client.recv(&mut data).await.unwrap(), Recv::Data(5));
        client.close().await.unwrap();
    }
}

const EXPECTED: [Option<&[u8]>; 3] = [None, Some(&[1]), Some(&[2])];

#[tokio::test]
async fn an_event_server_stores_data_with_its_sessions() {
    let (client, server) = configs();
    let (socket, addr) = socket().await;
    let mut server = UdpServer::new_with_settings(server, socket, settings()).unwrap();
    let serve = async {
        let mut expected = EXPECTED.into_iter();
        while expected.len() > 0 {
            match server.next_event().await.unwrap() {
                ServerEvent::Connected(peer) => {
                    let conn = server.connection(peer).unwrap();
                    assert_eq!(conn.received_resumption_data(), expected.next().unwrap());
                    server.send_to(b"ready", peer).await.unwrap();
                }
                ServerEvent::Closed(_) => {}
                other => panic!("{other:?}"),
            }
        }
        let _ = server.next_event().await;
    };
    timeout(DEADLINE, async {
        tokio::select! {
            () = clients(client, addr) => {}
            () = serve => panic!("the server stopped first"),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_session_returns_the_data_of_the_one_it_resumes() {
    let (client, server) = configs();
    let (socket, addr) = socket().await;
    let (mut listener, driver) = UdpListener::new_with_settings(
        server,
        socket,
        settings(),
        Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    let accept = async move {
        let mut sessions = Vec::new();
        for expected in EXPECTED {
            let session = listener.accept().await.unwrap();
            assert_eq!(session.received_resumption_data(), expected);
            session.send(b"ready").await.unwrap();
            sessions.push(session);
        }
        (listener, sessions)
    };
    timeout(DEADLINE, async {
        let (result, ()) = tokio::join!(driver.run(), async {
            let (kept, ()) = tokio::join!(accept, clients(client, addr));
            drop(kept);
        });
        result.unwrap();
    })
    .await
    .unwrap();
}

/// A stateless server's ticket has to come back in one datagram with the
/// ClientHello: longer data is not kept, and the clients still get in.
#[tokio::test]
async fn data_too_long_for_a_ticket_locks_nobody_out() {
    let (client, server) = configs();
    let mut server = Arc::unwrap_or_clone(server);
    server.ticketer = sealer();
    let (socket, addr) = socket().await;
    let settings = Settings::default().with_resumption_data(|_| vec![7; 2000]);
    let mut server = UdpServer::new_with_settings(Arc::new(server), socket, settings).unwrap();
    let serve = async {
        loop {
            if let ServerEvent::Connected(peer) = server.next_event().await.unwrap() {
                let conn = server.connection(peer).unwrap();
                assert_eq!(conn.received_resumption_data(), None);
                server.send_to(b"ready", peer).await.unwrap();
            }
        }
    };
    timeout(DEADLINE, async {
        tokio::select! {
            () = clients(client, addr) => {}
            () = serve => {}
        }
    })
    .await
    .unwrap();
}
