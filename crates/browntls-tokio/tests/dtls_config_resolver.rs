//! Loopback coverage of DTLS servers that choose their configuration from
//! the ClientHello (`dtls::Settings::with_config_resolver`), through the
//! Tokio event server, the session listener and the low-level driver.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{ResolvesServerConfig, ServerConnection, Settings, Versions, rrc};
use browntls_core::server::{ClientHello, ProducesTickets};
use browntls_core::{ServerConfig, SupportedProtocolVersion};
use browntls_tokio::dtls::low_level::ServerDriver;
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::Pki;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(20);

fn cookies() -> Arc<dyn ProducesTickets> {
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
    cookies
}

/// Serves each ALPN protocol with its configuration, and nobody else.
#[derive(Debug)]
struct ByProtocol(Vec<Arc<ServerConfig>>);

impl ResolvesServerConfig for ByProtocol {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<ServerConfig>> {
        let offered = hello.alpn()?.next()?;
        let mut configs = self.0.iter();
        configs
            .find(|config| config.alpn_protocols[0] == offered)
            .cloned()
    }
}

/// A server configuration for `protocol` with `pki`'s certificate.
fn config(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    cookies: &Arc<dyn ProducesTickets>,
    protocol: &str,
) -> Arc<ServerConfig> {
    let mut config = pki.server_config(version);
    config.hello_retry_cookies = Some(cookies.clone());
    config.send_tls13_tickets = 0;
    config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
    Arc::new(config)
}

/// Two protocols, each served under a CA of its own, and the default
/// configuration, whose CA nobody trusts.
struct Served {
    version: &'static SupportedProtocolVersion,
    versions: Versions,
    pkis: [Pki; 2],
    default: Arc<ServerConfig>,
    settings: Settings,
}

const PROTOCOLS: [&str; 2] = ["one", "two"];

impl Served {
    fn new(version: &'static SupportedProtocolVersion, versions: Versions) -> Self {
        let cookies = cookies();
        let pkis = [Pki::new(), Pki::new()];
        let resolver = ByProtocol(
            pkis.iter()
                .zip(PROTOCOLS)
                .map(|(pki, protocol)| config(pki, version, &cookies, protocol))
                .collect(),
        );
        Self {
            version,
            versions,
            pkis,
            default: config(&Pki::new(), version, &cookies, "default"),
            settings: Settings::default()
                .with_versions(versions)
                .with_config_resolver(Arc::new(resolver)),
        }
    }

    /// A client that offers `protocol` and trusts only the CA `pki`.
    async fn client(&self, remote: SocketAddr, pki: usize, protocol: &str) -> UdpClient {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(remote).await.unwrap();
        let mut config = self.pkis[pki].client_config(self.version);
        config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
        UdpClient::new_with_settings(
            Arc::new(config),
            common::localhost(),
            socket,
            Settings::default().with_versions(self.versions),
        )
        .unwrap()
    }

    /// A client nobody serves gets no answer; one for each protocol gets
    /// its configuration and an echo.
    async fn clients(&self, remote: SocketAddr) {
        let mut refused = self.client(remote, 0, "three").await;
        refused.set_timeout(Some(Duration::from_millis(200)));
        assert_eq!(
            refused.complete_handshake().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        for (pki, protocol) in PROTOCOLS.into_iter().enumerate() {
            let mut client = self.client(remote, pki, protocol).await;
            client.complete_handshake().await.unwrap();
            assert_eq!(
                client.connection().alpn_protocol(),
                Some(protocol.as_bytes())
            );
            client.send(protocol.as_bytes()).await.unwrap();
            let mut buf = [0; 16];
            let received = client.recv(&mut buf).await.unwrap();
            assert_eq!(received, Recv::Data(protocol.len()));
            assert_eq!(&buf[..protocol.len()], protocol.as_bytes());
            client.close().await.unwrap();
        }
    }
}

async fn bound() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

async fn event_server(version: &'static SupportedProtocolVersion, versions: Versions) {
    let served = Served::new(version, versions);
    let (socket, remote) = bound().await;
    let mut server =
        UdpServer::new_with_settings(served.default.clone(), socket, served.settings.clone())
            .unwrap();
    let serve = async {
        let mut protocols = Vec::new();
        while protocols.len() < 2 {
            match server.next_event().await.unwrap() {
                ServerEvent::Connected(_) => {}
                ServerEvent::Received(peer, data) => {
                    let conn = server.connection(peer).unwrap();
                    assert_eq!(conn.alpn_protocol(), Some(&data[..]));
                    server.send_to(&data, peer).await.unwrap();
                }
                ServerEvent::Closed(peer) => protocols.push(peer),
                other => panic!("{other:?}"),
            }
        }
    };
    timeout(DEADLINE, async {
        tokio::join!(serve, served.clients(remote))
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_event_server_chooses_each_clients_configuration() {
    event_server(&browntls_core::version::TLS13, Versions::V1_3).await;
    #[cfg(feature = "tls12")]
    event_server(&browntls_core::version::TLS12, Versions::V1_2).await;
}

#[tokio::test]
async fn the_listener_chooses_each_sessions_configuration() {
    let served = Served::new(&browntls_core::version::TLS13, Versions::V1_3);
    let (socket, remote) = bound().await;
    let (mut listener, driver) = UdpListener::new_with_settings(
        served.default.clone(),
        socket,
        served.settings.clone(),
        rrc::Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    let application = async move {
        for protocol in PROTOCOLS {
            let mut session = listener.accept().await.unwrap();
            let data = session.recv().await.unwrap().unwrap();
            assert_eq!(data, protocol.as_bytes());
            session.send(&data).await.unwrap();
            assert_eq!(session.recv().await.unwrap(), None);
        }
    };
    let (result, (), ()) = timeout(DEADLINE, async {
        tokio::join!(driver.run(), application, served.clients(remote))
    })
    .await
    .unwrap();
    result.unwrap();
}

/// A connection of its own, whose driver sends the HelloRetryRequest.
#[tokio::test]
async fn the_low_level_driver_runs_a_connection_with_a_resolver() {
    let served = Served::new(&browntls_core::version::TLS13, Versions::V1_3);
    let (socket, remote) = bound().await;
    let mut client = served.client(remote, 1, PROTOCOLS[1]).await;
    let address = client.socket().local_addr().unwrap();
    socket.connect(address).await.unwrap();
    let conn = ServerConnection::new_with_settings(
        served.default.clone(),
        address.to_string().as_bytes(),
        served.settings.clone(),
    )
    .unwrap();
    let mut server = ServerDriver::new(conn, socket);
    let (client_done, server_done) = timeout(DEADLINE, async {
        tokio::join!(client.complete_handshake(), server.complete_handshake())
    })
    .await
    .unwrap();
    client_done.unwrap();
    server_done.unwrap();
    assert_eq!(server.get_ref().1.alpn_protocol(), Some(&b"two"[..]));
}
