//! ML-DSA TLS 1.3 authentication (`draft-ietf-tls-mldsa-06`) over DTLS 1.3
//! (RFC 9147) through the Tokio DTLS adapters, on the library's
//! post-quantum defaults (X25519MLKEM768 alone, whose share needs a
//! HelloRetryRequest over DTLS, and the ML-DSA schemes): the event server
//! with `UdpClient`, the session listener with its handles, and the
//! low-level drivers, each over loopback UDP. The large Certificate and
//! CertificateVerify messages cross in many fragments. Post-handshake
//! client authentication (RFC 9147 §5.8.4) with an ML-DSA-87 client runs
//! through each adapter as well.

#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use browntls_core as tls;

#[path = "mldsa/pki.rs"]
mod pki;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ServerConnection, Settings};
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_core::server::danger::ClientCertVerifier;
use browntls_core::{ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, ServerConfig};
use browntls_tokio::dtls::low_level::{ClientDriver, ServerDriver};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use pki::{Identity, Purpose, Recorder, SETS, Set, localhost, opt_in};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(60);

/// The configurations of one case and the verifiers that record the
/// `CertificateVerify` schemes.
struct Configs {
    set: Set,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    client_id: Identity,
    server_auth: Arc<Recorder<browntls_core::client::WebPkiServerVerifier>>,
    client_auth: Arc<Recorder<dyn ClientCertVerifier>>,
}

impl Configs {
    /// Mutual authentication with keys of `set`, in the handshake or, if
    /// `deferred`, after it.
    fn new(set: Set, deferred: bool) -> Self {
        let server_id = Identity::new(set, Purpose::Server);
        let client_id = Identity::new(set, Purpose::Client);
        let server_auth = server_id.server_verifier();
        let client_auth = client_id.client_verifier();
        let mut client = ClientConfig::builder_with_provider(opt_in())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(server_auth.clone())
            .with_client_auth_cert(client_id.chain(), client_id.private_key())
            .unwrap();
        client.enable_post_handshake_auth = deferred;
        let mut server = ServerConfig::builder_with_provider(opt_in())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_auth.clone())
            .with_single_cert(server_id.chain(), server_id.private_key())
            .unwrap();
        server.hello_retry_cookies = Some(sealer());
        server.request_client_auth_after_handshake = deferred;
        Self {
            set,
            client: Arc::new(client),
            server: Arc::new(server),
            client_id,
            server_auth,
            client_auth,
        }
    }

    /// The client checked one signature of this set's scheme, and the
    /// server `client_signatures` of them.
    fn assert_schemes(&self, client_signatures: usize) {
        let scheme = self.set.scheme();
        assert_eq!(self.server_auth.seen(), [scheme], "{:?}", self.set);
        assert_eq!(
            self.client_auth.seen(),
            vec![scheme; client_signatures],
            "{:?}",
            self.set
        );
    }
}

fn sealer() -> Arc<dyn browntls_core::server::ProducesTickets> {
    Arc::new(
        tls::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                tls::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    )
}

/// A DTLS 1.3 handshake on the defaults: the hybrid share follows a
/// HelloRetryRequest.
fn assert_dtls13_hybrid(conn: &tls::CommonState) {
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::DTLSv1_3));
    assert_eq!(
        conn.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}

/// Settings for 512-byte datagrams.
fn small() -> Settings {
    Settings::default().with_mtu(512).unwrap()
}

async fn client_socket(server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

/// The event server and `UdpClient`: a handshake, data both ways, then
/// (if deferred) two post-handshake authentications.
async fn event_server(configs: &Configs, deferred: bool) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut server = UdpServer::new(configs.server.clone(), socket).unwrap();
    server.set_read_timeout(Some(LIMIT));
    let mut client = UdpClient::new(
        configs.client.clone(),
        localhost(),
        client_socket(address).await,
    )
    .unwrap();
    client.set_timeout(Some(LIMIT));
    let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
    handshake.unwrap();
    let peer = client.socket().local_addr().unwrap();
    assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));
    assert_dtls13_hybrid(client.connection());
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.peer_certificates().is_none(), deferred);

    let mut buf = [0; 64];
    client.send(b"ping").await.unwrap();
    let event = server.next_event().await.unwrap();
    assert!(
        matches!(event, ServerEvent::Received(addr, ref data) if addr == peer && data == b"ping")
    );
    server.send_to(b"pong", peer).await.unwrap();
    assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(4));
    if !deferred {
        configs.assert_schemes(1);
        return;
    }

    for round in 1..=2 {
        server.request_client_auth(peer).await.unwrap();
        // The client answers while it receives.
        let (received, event) = tokio::join!(client.recv(&mut buf), async {
            let event = server.next_event().await.unwrap();
            server.send_to(b"authenticated", peer).await.unwrap();
            event
        });
        assert_eq!(received.unwrap(), Recv::Data(13));
        assert!(matches!(
            event,
            ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                if addr == peer
        ));
        assert_eq!(client.connection().post_handshake_auth_responses(), round);
    }
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.peer_certificates().unwrap(), configs.client_id.chain());
    configs.assert_schemes(2);
}

#[tokio::test]
async fn ml_dsa_through_the_event_server_and_client() {
    for set in SETS {
        let configs = Configs::new(set, false);
        timeout(LIMIT, event_server(&configs, false)).await.unwrap();
    }
}

#[tokio::test]
async fn ml_dsa_87_post_handshake_auth_through_the_event_server() {
    let configs = Configs::new(Set::MlDsa87, true);
    timeout(LIMIT, event_server(&configs, true)).await.unwrap();
}

/// The session listener and its handles, while the session driver runs.
#[tokio::test]
async fn ml_dsa_87_through_the_session_listener() {
    let configs = Configs::new(Set::MlDsa87, true);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (mut listener, driver) =
        UdpListener::new(configs.server.clone(), socket, SessionLimits::default()).unwrap();
    let mut client = UdpClient::new(
        configs.client.clone(),
        localhost(),
        client_socket(address).await,
    )
    .unwrap();
    client.set_timeout(Some(LIMIT));
    let application = async move {
        let (handshake, accepted) = tokio::join!(client.complete_handshake(), listener.accept());
        handshake.unwrap();
        let mut session = accepted.unwrap();
        // The driver runs until the listener and every handle are gone.
        drop(listener);
        assert_dtls13_hybrid(client.connection());

        let mut buf = [0; 64];
        client.send(b"ping").await.unwrap();
        assert_eq!(session.recv().await.unwrap(), Some(b"ping".to_vec()));
        session.request_client_auth().await.unwrap();
        let (received, status) = tokio::join!(client.recv(&mut buf), async {
            let status = session.client_auth_completed().await.unwrap();
            session.send(b"authenticated").await.unwrap();
            status
        });
        assert_eq!(received.unwrap(), Recv::Data(13));
        assert_eq!(status, PostHandshakeAuthStatus::Authenticated);
        assert_eq!(client.connection().post_handshake_auth_responses(), 1);
        configs.assert_schemes(1);
        session.close().await.unwrap();
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Closed);
        drop(session);
    };
    let (result, ()) = timeout(LIMIT, async { tokio::join!(driver.run(), application) })
        .await
        .unwrap();
    result.unwrap();
}

/// The low-level drivers over connected loopback sockets; the server asks
/// for the client's certificate through `get_mut`.
#[tokio::test]
async fn ml_dsa_87_through_the_low_level_drivers() {
    let configs = Configs::new(Set::MlDsa87, true);
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_socket = client_socket(server_socket.local_addr().unwrap()).await;
    server_socket
        .connect(client_socket.local_addr().unwrap())
        .await
        .unwrap();
    let conn =
        ServerConnection::new_with_settings(configs.server.clone(), b"loopback peer", small())
            .unwrap();
    let mut server = ServerDriver::new(conn, server_socket);
    server.set_timeout(Some(LIMIT));
    // 512-byte datagrams: the client's final flight takes about 30 records,
    // three times what one transmission carries.
    let conn =
        ClientConnection::new_with_settings(configs.client.clone(), localhost(), small()).unwrap();
    let mut client = ClientDriver::new(conn, client_socket);
    client.set_timeout(Some(LIMIT));
    timeout(LIMIT, async {
        // The server runs in a task of its own: once its handshake call
        // returns, the client is not polled until the server's is done.
        let server_task = tokio::spawn(async move {
            server.complete_handshake().await.unwrap();
            server
        });
        client.complete_handshake().await.unwrap();
        assert!(!client.get_ref().1.final_flight_unsent());
        let mut server = server_task.await.unwrap();
        assert_dtls13_hybrid(client.get_ref().1);
        assert_dtls13_hybrid(server.get_ref().1);

        server.get_mut().1.request_client_auth().unwrap();
        // The request leaves with the server's data, and the client
        // answers while it receives. The answer (a 7 kB certificate and a
        // 4.6 kB signature) leaves in parts as the server acknowledges
        // them: the client reads on while the server waits for the rest.
        server.send(b"authenticate").await.unwrap();
        let mut buf = [0; 64];
        assert_eq!(client.recv_into(&mut buf).await.unwrap(), Recv::Data(12));
        let (reply, ()) = tokio::join!(client.recv_into(&mut buf), async {
            while server.get_ref().1.post_handshake_auth_status()
                != Some(PostHandshakeAuthStatus::Authenticated)
            {
                // Only the answer arrives: each read ends at its timeout,
                // which loses nothing.
                let read = timeout(Duration::from_millis(100), server.recv()).await;
                assert!(read.is_err(), "unexpected data");
            }
            server.send(b"authenticated").await.unwrap();
        });
        assert_eq!(reply.unwrap(), Recv::Data(13));
        let conn = server.get_ref().1;
        assert_eq!(
            conn.post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated)
        );
        assert_eq!(conn.peer_certificates().unwrap(), configs.client_id.chain());
        assert_eq!(client.get_ref().1.post_handshake_auth_responses(), 1);
        configs.assert_schemes(1);
    })
    .await
    .unwrap();
}
