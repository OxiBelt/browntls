//! Live OCSP lookups through the Tokio DTLS adapters: a client's, the event
//! server's and a listener's, and the low-level driver's, in the handshake
//! and in post-handshake client authentication.
#![cfg(all(
    feature = "dtls",
    feature = "ocsp",
    any(feature = "native", feature = "rustcrypto")
))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use browntls_core::dtls::{
    ClientConnection, ConnectionIdPolicy, ServerConnection, Settings, Versions,
};
use browntls_core::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls_core::revocation::{
    PeerEvidence, RevocationCheck, RevocationQuery, RevocationResponse, RevocationStatus,
};
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::server::{PostHandshakeAuthStatus, WebPkiClientVerifier};
use browntls_core::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme, SupportedProtocolVersion,
};
use browntls_tokio::dtls::low_level::{ClientDriver, ServerDriver};
use browntls_tokio::dtls::{
    Recv, ServerEvent, SessionDriver, SessionLimits, UdpClient, UdpListener, UdpServer,
};
use browntls_tokio::revocation::{FetchLimits, RevocationFetcher};
use common::{Pki, localhost, provider, tls_error, versions};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(20);
/// Long enough for a loopback exchange that is expected not to happen.
const QUIET: Duration = Duration::from_millis(300);
const TLS13: &SupportedProtocolVersion = &browntls_core::version::TLS13;

const REVOKED: u8 = 0;
const GOOD: u8 = 1;
const ASK_AGAIN: u8 = 2;

/// Every query of one test stands for a request of its own: 0, 1, ...
type Requests = Arc<AtomicU8>;

fn ask(requests: &Requests) -> RevocationCheck {
    let requests = requests.clone();
    let request = requests.fetch_add(1, Ordering::SeqCst);
    RevocationCheck::pending(
        [request; 32],
        vec!["http://ocsp.invalid/".into()],
        vec![0x30, 1, request],
        move |response| match response {
            RevocationResponse::Der(der) if der == [GOOD] => {
                Ok(RevocationCheck::Complete(Some(RevocationStatus::Good)))
            }
            RevocationResponse::Der(der) if der == [ASK_AGAIN] => Ok(ask(&requests)),
            RevocationResponse::Der(_) => Err(CertificateError::Revoked.into()),
            _ => Err(CertificateError::UnknownRevocationStatus.into()),
        },
    )
}

/// The application's fetches: each waits until the test released its
/// request, then answers what the test chose for it (`GOOD` by default).
struct Fetches {
    released: watch::Sender<u64>,
    answers: Mutex<Vec<u8>>,
    started: AtomicUsize,
    dropped: AtomicUsize,
}

struct Running(Arc<Fetches>, bool);

impl Drop for Running {
    fn drop(&mut self) {
        if !self.1 {
            self.0.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Fetches {
    fn new(answers: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            released: watch::channel(0).0,
            answers: Mutex::new(answers.to_vec()),
            started: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        })
    }

    fn release(&self, request: u8) {
        self.released.send_modify(|bits| *bits |= 1 << request);
    }

    fn release_all(&self) {
        self.released.send_replace(u64::MAX);
    }

    async fn started(&self, count: usize) {
        while self.started.load(Ordering::SeqCst) < count {
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(self.started.load(Ordering::SeqCst), count);
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }

    fn fetcher(self: &Arc<Self>) -> Arc<RevocationFetcher> {
        let fetches = self.clone();
        let fetch = move |query: RevocationQuery, _limits: FetchLimits| {
            fetches.started.fetch_add(1, Ordering::SeqCst);
            let request = query.request_der()[2];
            let mut running = Running(fetches.clone(), false);
            let mut released = fetches.released.subscribe();
            async move {
                let bits = released.wait_for(|bits| bits >> request & 1 != 0).await;
                drop(bits.map_err(io::Error::other)?);
                running.1 = true;
                let answers = running.0.answers.lock().unwrap();
                Ok(vec![
                    answers.get(usize::from(request)).copied().unwrap_or(GOOD),
                ])
            }
        };
        Arc::new(RevocationFetcher::builder(fetch).deadline(DEADLINE).build())
    }
}

/// Verifies as `inner` does, then asks for a lookup.
#[derive(Debug)]
struct Asks<V> {
    inner: V,
    requests: Requests,
}

impl ServerCertVerifier for Asks<Arc<WebPkiServerVerifier>> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        staple: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, name, staple, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(end_entity, intermediates, name, &[], now)?;
        Ok(ask(&self.requests))
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl ClientCertVerifier for Asks<Arc<dyn ClientCertVerifier>> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_client_cert_with_evidence(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_client_cert(end_entity, intermediates, now)?;
        Ok(ask(&self.requests))
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn with_cookies(mut config: ServerConfig) -> Arc<ServerConfig> {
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

/// A server that looks each client certificate up, after the handshake
/// when the client offers that and `later` is set.
fn asking_server(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    later: bool,
) -> Arc<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .build()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(Arc::new(Asks {
            inner: verifier,
            requests: Requests::default(),
        }))
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    config.request_client_auth_after_handshake = later;
    with_cookies(config)
}

/// A client that looks the server's certificate up.
fn asking_client(pki: &Pki, version: &'static SupportedProtocolVersion) -> Arc<ClientConfig> {
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .build()
        .unwrap();
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Asks {
            inner,
            requests: Requests::default(),
        }))
        .with_no_client_auth();
    Arc::new(config)
}

fn settings(version: &'static SupportedProtocolVersion) -> Settings {
    Settings::default().with_versions(if version == TLS13 {
        Versions::V1_3
    } else {
        Versions::V1_2
    })
}

async fn bind() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

async fn client_at(
    config: &Arc<ClientConfig>,
    settings: Settings,
    local: SocketAddr,
    server: SocketAddr,
) -> UdpClient {
    let socket = UdpSocket::bind(local).await.unwrap();
    socket.connect(server).await.unwrap();
    let mut client =
        UdpClient::new_with_settings(config.clone(), localhost(), socket, settings).unwrap();
    client.set_timeout(Some(DEADLINE));
    client
}

async fn client(config: &Arc<ClientConfig>, settings: Settings, server: SocketAddr) -> UdpClient {
    client_at(config, settings, "127.0.0.1:0".parse().unwrap(), server).await
}

fn local(client: &UdpClient) -> SocketAddr {
    client.socket().local_addr().unwrap()
}

/// Receives `expected`.
async fn receives(client: &mut UdpClient, expected: &[u8]) {
    let mut buf = [0; 64];
    let received = client.recv(&mut buf).await.unwrap();
    assert_eq!(received, Recv::Data(expected.len()));
    assert_eq!(&buf[..expected.len()], expected);
}

/// Waits for the server's "ready" before it sends `data`, and receives it
/// back: what a client sends before a lookup completed its handshake at
/// the server could be lost.
async fn echoes(client: &mut UdpClient, data: &[u8]) {
    receives(client, b"ready").await;
    client.send(data).await.unwrap();
    receives(client, data).await;
}

/// Serves `echoes`, until the peer at `address` got its answer.
async fn serve_one(server: &mut UdpServer, address: SocketAddr) {
    loop {
        match server.next_event().await.unwrap() {
            ServerEvent::Connected(peer) => {
                assert_eq!(peer, address);
                let conn = server.connection(peer).unwrap();
                assert!(conn.peer_certificates().is_some());
                assert_eq!(conn.peer_revocation_status(), Some(RevocationStatus::Good));
                server.send_to(b"ready", peer).await.unwrap();
            }
            ServerEvent::Received(peer, data) => {
                assert_eq!(peer, address);
                server.send_to(&data, peer).await.unwrap();
                return;
            }
            other => panic!("{other:?}"),
        }
    }
}

fn certificate_error(err: &io::Error) -> &CertificateError {
    match tls_error(err) {
        Some(Error::InvalidCertificate(reason)) => reason,
        _ => panic!("{err}"),
    }
}

#[test]
fn the_adapters_stay_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<UdpClient>();
    check::<UdpServer>();
    check::<UdpListener>();
    check::<SessionDriver>();
    check::<ClientDriver<UdpSocket>>();
    check::<ServerDriver<UdpSocket>>();
}

#[tokio::test]
async fn a_client_looks_its_server_up() {
    for version in versions() {
        let pki = Pki::new();
        let (socket, address) = bind().await;
        let config = with_cookies(pki.server_config(version));
        let mut server = UdpServer::new_with_settings(config, socket, settings(version)).unwrap();
        let config = asking_client(&pki, version);
        let clients = async {
            // The first answer leads to a second query. A timeout keeps the
            // lookup for the next operation.
            let fetches = Fetches::new(&[ASK_AGAIN]);
            let mut accepted = client(&config, settings(version), address).await;
            accepted.set_revocation_fetcher(fetches.fetcher());
            accepted.set_timeout(Some(QUIET));
            let err = accepted.complete_handshake().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(accepted.connection().pending_revocation().is_some());
            let err = accepted.send(b"early").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            fetches.started(1).await;
            fetches.release_all();
            accepted.set_timeout(Some(DEADLINE));
            accepted.complete_handshake().await.unwrap();
            fetches.started(2).await;
            assert_eq!(fetches.dropped(), 0);
            assert_eq!(
                accepted.connection().peer_revocation_status(),
                Some(RevocationStatus::Good)
            );
            accepted.send(b"hello").await.unwrap();
            receives(&mut accepted, b"hello").await;

            // Refused: every later operation reports it too.
            let fetches = Fetches::new(&[GOOD, GOOD, REVOKED]);
            fetches.release_all();
            let mut refused = client(&config, settings(version), address).await;
            refused.set_revocation_fetcher(fetches.fetcher());
            for _ in 0..2 {
                let err = refused.complete_handshake().await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(certificate_error(&err), &CertificateError::Revoked);
            }

            // Dropping the client drops the fetch.
            let fetches = Fetches::new(&[]);
            let mut dropped = client(&config, settings(version), address).await;
            dropped.set_revocation_fetcher(fetches.fetcher());
            tokio::select! {
                result = dropped.complete_handshake() => panic!("{result:?}"),
                () = fetches.started(1) => {}
            }
            assert_eq!(fetches.dropped(), 0);
            drop(dropped);
            assert_eq!(fetches.dropped(), 1);

            let mut without = client(&config, settings(version), address).await;
            let err = without.complete_handshake().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        };
        timeout(DEADLINE, async {
            tokio::select! {
                () = clients => {}
                () = async {
                    loop {
                        if let ServerEvent::Received(peer, data) = server.next_event().await.unwrap() {
                            server.send_to(&data, peer).await.unwrap();
                        }
                    }
                } => {}
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn the_event_server_serves_others_while_a_lookup_runs() {
    for version in versions() {
        let pki = Pki::new();
        let (socket, address) = bind().await;
        let config = asking_server(&pki, version, false);
        let mut server = UdpServer::new_with_settings(config, socket, settings(version)).unwrap();
        // The quick client's first answer leads to a second query.
        let fetches = Fetches::new(&[GOOD, ASK_AGAIN]);
        server.set_revocation_fetcher(fetches.fetcher());
        let config = Arc::new(pki.client_config_with_cert(version));
        let mut slow = client(&config, settings(version), address).await;
        let mut quick = client(&config, settings(version), address).await;
        timeout(DEADLINE, async {
            let addresses = [local(&quick), local(&slow)];
            let clients = async {
                let first = echoes(&mut slow, b"slow");
                tokio::pin!(first);
                tokio::select! {
                    () = &mut first => panic!("served before its lookup"),
                    () = fetches.started(1) => {}
                }
                fetches.release(1);
                fetches.release(2);
                echoes(&mut quick, b"quick").await;
                fetches.started(3).await;
                // The client repeats its flight while it waits, which asks
                // for nothing more.
                assert!(timeout(QUIET, &mut first).await.is_err());
                fetches.started(3).await;
                fetches.release(0);
                first.await;
            };
            let serving = async {
                for address in addresses {
                    serve_one(&mut server, address).await;
                }
                assert_eq!(server.handshakes(), 0);
            };
            tokio::join!(clients, serving);
        })
        .await
        .unwrap();
        assert_eq!(fetches.dropped(), 0);
    }
}

#[tokio::test]
async fn the_event_server_refuses_a_client_its_lookup_refuses() {
    for version in versions() {
        for attached in [true, false] {
            let pki = Pki::new();
            let (socket, address) = bind().await;
            let config = asking_server(&pki, version, false);
            let mut server =
                UdpServer::new_with_settings(config, socket, settings(version)).unwrap();
            server.set_read_timeout(Some(QUIET));
            let fetches = Fetches::new(&[REVOKED]);
            fetches.release_all();
            if attached {
                server.set_revocation_fetcher(fetches.fetcher());
            }
            let config = Arc::new(pki.client_config_with_cert(version));
            let mut client = client(&config, settings(version), address).await;
            if !attached {
                // Nothing tells the client why: there is no alert.
                client.set_timeout(Some(QUIET));
            }
            let mut buf = [0; 16];
            let (received, event) = timeout(DEADLINE, async {
                tokio::join!(client.recv(&mut buf), server.next_event())
            })
            .await
            .unwrap();
            let kind = received.unwrap_err().kind();
            if attached {
                assert_eq!(kind, io::ErrorKind::InvalidData);
            } else {
                assert_eq!(kind, io::ErrorKind::TimedOut);
            }
            // A client that had not connected is not reported.
            assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(server.connection(local(&client)).is_none());
        }
    }
}

#[tokio::test]
async fn a_lookup_ends_with_its_handshake() {
    let pki = Pki::new();
    let (socket, address) = bind().await;
    let mut server = UdpServer::new(asking_server(&pki, TLS13, false), socket).unwrap();
    let fetches = Fetches::new(&[]);
    server.set_revocation_fetcher(fetches.fetcher());
    let config = Arc::new(pki.client_config_with_cert(TLS13));
    let mut first = client(&config, settings(TLS13), address).await;
    let mut second = client(&config, settings(TLS13), address).await;
    timeout(DEADLINE, async {
        // At the handshake timeout.
        server.set_handshake_timeout(QUIET * 2);
        server.set_read_timeout(Some(QUIET * 3));
        let (handshake, event) = tokio::join!(first.complete_handshake(), server.next_event());
        handshake.unwrap();
        assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
        fetches.started(1).await;
        assert_eq!((fetches.dropped(), server.handshakes()), (1, 0));

        // When it is evicted.
        server.set_handshake_timeout(DEADLINE);
        server.set_read_timeout(Some(QUIET));
        let (handshake, event) = tokio::join!(second.complete_handshake(), server.next_event());
        handshake.unwrap();
        assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
        fetches.started(2).await;
        assert_eq!((fetches.dropped(), server.handshakes()), (1, 1));
        assert!(server.remove(local(&second)).is_some());
        assert_eq!(fetches.dropped(), 2);
    })
    .await
    .unwrap();
}

/// Path validation starts with a handshake that a lookup completes, the
/// server's or (`own`) the client's: nothing from the admission address
/// follows the server's here, nor the client's own.
#[tokio::test]
async fn a_client_can_move_right_after_a_lookup() {
    for own in [false, true] {
        let pki = Pki::new();
        let (socket, address) = bind().await;
        let migrating = settings(TLS13)
            .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap());
        let (config, client_config) = if own {
            let config = with_cookies(pki.server_config(TLS13));
            (config, asking_client(&pki, TLS13))
        } else {
            let config = asking_server(&pki, TLS13, false);
            (config, Arc::new(pki.client_config_with_cert(TLS13)))
        };
        let mut server = UdpServer::new_with_settings(config, socket, migrating.clone()).unwrap();
        let mut client = client(&client_config, migrating, address).await;
        let fetches = Fetches::new(&[]);
        fetches.release_all();
        server.set_revocation_fetcher(fetches.fetcher());
        client.set_revocation_fetcher(fetches.fetcher());
        let peer = local(&client);
        let moving = async {
            client.complete_handshake().await.unwrap();
            if !own {
                receives(&mut client, b"ready").await;
            }
            let (socket, moved) = bind().await;
            socket.connect(address).await.unwrap();
            drop(client.replace_socket(socket).unwrap());
            client.send(b"moved").await.unwrap();
            receives(&mut client, b"there").await;
            moved
        };
        let serving = async {
            let event = server.next_event().await.unwrap();
            assert!(matches!(event, ServerEvent::Connected(addr) if addr == peer));
            if !own {
                server.send_to(b"ready", peer).await.unwrap();
            }
            loop {
                if let ServerEvent::PeerAddressChanged(addr, moved) =
                    server.next_event().await.unwrap()
                {
                    assert_eq!(addr, peer);
                    server.send_to(b"there", peer).await.unwrap();
                    return moved;
                }
            }
        };
        let (moved, seen) = timeout(DEADLINE, async { tokio::join!(moving, serving) })
            .await
            .unwrap();
        assert_eq!(moved, seen);
        fetches.started(1).await;
    }
}

fn offering_client(pki: &Pki) -> Arc<ClientConfig> {
    let mut config = pki.client_config_with_cert(TLS13);
    config.enable_post_handshake_auth = true;
    Arc::new(config)
}

#[tokio::test]
async fn post_handshake_authentication_waits_for_a_lookup() {
    for answer in [GOOD, REVOKED] {
        let pki = Pki::new();
        let (socket, address) = bind().await;
        let mut server = UdpServer::new(asking_server(&pki, TLS13, true), socket).unwrap();
        server.set_read_timeout(Some(DEADLINE));
        let fetches = Fetches::new(&[answer]);
        let mut client = client(&offering_client(&pki), settings(TLS13), address).await;
        let peer = local(&client);
        timeout(DEADLINE, async {
            let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
            handshake.unwrap();
            assert!(matches!(event.unwrap(), ServerEvent::Connected(_)));
            // Also for a peer that connected before.
            server.set_revocation_fetcher(fetches.fetcher());
            server.request_client_auth(peer).await.unwrap();

            // The association works on while the lookup runs.
            let mut buf = [0; 16];
            {
                let answering = client.recv(&mut buf);
                tokio::pin!(answering);
                tokio::select! {
                    result = &mut answering => panic!("{result:?}"),
                    event = server.next_event() => panic!("{event:?}"),
                    () = fetches.started(1) => {}
                }
            }
            client.send(b"during").await.unwrap();
            let event = server.next_event().await.unwrap();
            assert!(matches!(event, ServerEvent::Received(_, data) if data == b"during"));
            assert!(
                server
                    .connection(peer)
                    .unwrap()
                    .peer_certificates()
                    .is_none()
            );

            fetches.release_all();
            let event = server.next_event().await.unwrap();
            if answer == GOOD {
                assert!(matches!(
                    event,
                    ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                        if addr == peer
                ));
                let conn = server.connection(peer).unwrap();
                assert_eq!(conn.peer_certificates().unwrap(), pki.client_chain);
                server.send_to(b"after", peer).await.unwrap();
                receives(&mut client, b"after").await;
            } else {
                assert!(matches!(
                    event,
                    ServerEvent::Failed(addr, Error::InvalidCertificate(CertificateError::Revoked))
                        if addr == peer
                ));
                assert!(server.connection(peer).is_none());
                // The alert goes out with the next events.
                server.set_read_timeout(Some(QUIET));
                let (received, event) = tokio::join!(client.recv(&mut buf), server.next_event());
                assert_eq!(received.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_restarted_client_waits_for_its_lookup() {
    for forgotten in [false, true] {
        let pki = Pki::new();
        let (socket, address) = bind().await;
        let mut server = UdpServer::new(asking_server(&pki, TLS13, false), socket).unwrap();
        let fetches = Fetches::new(&[]);
        fetches.release(0);
        server.set_revocation_fetcher(fetches.fetcher());
        let config = Arc::new(pki.client_config_with_cert(TLS13));
        timeout(DEADLINE, async {
            let mut first = client(&config, settings(TLS13), address).await;
            let peer = local(&first);
            tokio::join!(echoes(&mut first, b"first"), serve_one(&mut server, peer));
            drop(first);
            let mut second = client_at(&config, settings(TLS13), peer, address).await;
            let restarted = echoes(&mut second, b"second");
            tokio::pin!(restarted);
            tokio::select! {
                () = &mut restarted => panic!("served before its lookup"),
                event = server.next_event() => panic!("{event:?}"),
                () = fetches.started(2) => {}
            }
            // The association it replaces is still there, and its end
            // leaves the lookup to the new handshake.
            assert!(server.connection(peer).is_some());
            if forgotten {
                server.remove(peer);
                assert_eq!(server.handshakes(), 1);
            }
            assert_eq!(fetches.dropped(), 0);
            fetches.release(1);
            let serving = async {
                if !forgotten {
                    let event = server.next_event().await.unwrap();
                    let ServerEvent::Failed(addr, err) = event else {
                        panic!("{event:?}");
                    };
                    assert_eq!(addr, peer);
                    assert!(err.to_string().contains("replaced"), "{err}");
                }
                serve_one(&mut server, peer).await;
            };
            tokio::join!(restarted, serving);
            fetches.started(2).await;
        })
        .await
        .unwrap();
    }
}

/// A restarted client whose lookup refuses it gets its alert, and leaves
/// the association it would have replaced alone.
#[tokio::test]
async fn a_refused_restart_leaves_the_association() {
    let pki = Pki::new();
    let (socket, address) = bind().await;
    let mut server = UdpServer::new(asking_server(&pki, TLS13, false), socket).unwrap();
    server.set_read_timeout(Some(QUIET));
    let fetches = Fetches::new(&[GOOD, REVOKED]);
    fetches.release_all();
    server.set_revocation_fetcher(fetches.fetcher());
    let config = Arc::new(pki.client_config_with_cert(TLS13));
    timeout(DEADLINE, async {
        let mut first = client(&config, settings(TLS13), address).await;
        let peer = local(&first);
        tokio::join!(echoes(&mut first, b"first"), serve_one(&mut server, peer));
        drop(first);
        let mut second = client_at(&config, settings(TLS13), peer, address).await;
        let mut buf = [0; 16];
        let (received, event) = tokio::join!(second.recv(&mut buf), server.next_event());
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(server.connection(peer).is_some());
    })
    .await
    .unwrap();
}

/// So does one that needs a lookup nobody makes any more.
#[tokio::test]
async fn a_restart_is_refused_without_a_fetcher() {
    let pki = Pki::new();
    let (socket, address) = bind().await;
    let later = asking_server(&pki, TLS13, true);
    let mut server = UdpServer::new(later, socket).unwrap();
    server.set_read_timeout(Some(QUIET));
    // The first client offers post-handshake authentication: no lookup.
    timeout(DEADLINE, async {
        let mut first = client(&offering_client(&pki), settings(TLS13), address).await;
        let peer = local(&first);
        let (done, event) = tokio::join!(first.complete_handshake(), server.next_event());
        done.unwrap();
        assert!(matches!(event.unwrap(), ServerEvent::Connected(addr) if addr == peer));
        drop(first);
        let config = Arc::new(pki.client_config_with_cert(TLS13));
        let mut second = client_at(&config, settings(TLS13), peer, address).await;
        second.set_timeout(Some(QUIET));
        let mut buf = [0; 16];
        let (received, event) = tokio::join!(second.recv(&mut buf), server.next_event());
        assert!(received.is_err());
        assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // No handshake was left to take the place of the association.
        assert!(server.connection(peer).is_some());
        server.remove(peer);
        assert_eq!(server.handshakes(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_listener_looks_its_clients_up() {
    let pki = Pki::new();
    let (socket, address) = bind().await;
    let config = asking_server(&pki, TLS13, true);
    let (mut listener, driver) =
        UdpListener::new(config, socket, SessionLimits::default()).unwrap();
    let running = tokio::spawn(driver.run());
    timeout(DEADLINE, async {
        let mut buf = [0; 16];
        // Without a fetcher, a client that is looked up in its handshake is
        // not admitted; one that connected first loses its session.
        let plain = Arc::new(pki.client_config_with_cert(TLS13));
        let mut refused = client(&plain, settings(TLS13), address).await;
        refused.complete_handshake().await.unwrap();
        assert!(timeout(QUIET, listener.accept()).await.is_err());

        let fetches = Fetches::new(&[GOOD, GOOD, GOOD, REVOKED]);
        listener.set_revocation_fetcher(fetches.fetcher());
        let mut admitted = client(&plain, settings(TLS13), address).await;
        admitted.complete_handshake().await.unwrap();
        fetches.started(1).await;
        assert!(timeout(QUIET, listener.accept()).await.is_err());
        fetches.release_all();
        let session = listener.accept().await.unwrap();
        session.send(b"ready").await.unwrap();
        receives(&mut admitted, b"ready").await;

        let mut later = client(&offering_client(&pki), settings(TLS13), address).await;
        later.complete_handshake().await.unwrap();
        let mut session = listener.accept().await.unwrap();
        for expected in [Some(PostHandshakeAuthStatus::Authenticated), None] {
            session.request_client_auth().await.unwrap();
            let (received, status) = tokio::join!(later.recv(&mut buf), async {
                let status = session.client_auth_completed().await;
                if status.is_ok() {
                    session.send(b"done").await.unwrap();
                }
                status
            });
            assert_eq!(status.as_ref().ok(), expected.as_ref());
            assert_eq!(received.is_ok(), expected.is_some());
        }
        fetches.started(3).await;
    })
    .await
    .unwrap();
    running.abort();
}

/// Two drivers on connected sockets, before their handshake.
async fn drivers(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> (ClientDriver<UdpSocket>, ServerDriver<UdpSocket>) {
    let ((a, a_addr), (b, b_addr)) = (bind().await, bind().await);
    a.connect(b_addr).await.unwrap();
    b.connect(a_addr).await.unwrap();
    let client = ClientConnection::new(client, localhost()).unwrap();
    let server = ServerConnection::new(server, b"peer").unwrap();
    let mut client = ClientDriver::new(client, a);
    let mut server = ServerDriver::new(server, b);
    client.set_timeout(Some(DEADLINE));
    server.set_timeout(Some(DEADLINE));
    (client, server)
}

#[tokio::test]
async fn low_level_drivers_look_their_peer_up() {
    let pki = Pki::new();
    timeout(DEADLINE, async {
        // A client, whose lookup outlives a cancelled operation.
        let config = with_cookies(pki.server_config(TLS13));
        let (mut client, mut server) = drivers(asking_client(&pki, TLS13), config).await;
        let fetches = Fetches::new(&[ASK_AGAIN]);
        client.set_revocation_fetcher(fetches.fetcher());
        let serving = server.complete_handshake();
        tokio::pin!(serving);
        tokio::select! {
            result = client.complete_handshake() => panic!("{result:?}"),
            result = &mut serving => panic!("{result:?}"),
            () = fetches.started(1) => {}
        }
        fetches.release_all();
        let (a, b) = tokio::join!(client.complete_handshake(), serving);
        a.unwrap();
        b.unwrap();
        fetches.started(2).await;
        assert_eq!(fetches.dropped(), 0);

        // A server, after the handshake: data flows meanwhile.
        for answer in [GOOD, REVOKED] {
            let config = asking_server(&pki, TLS13, true);
            let (mut client, mut server) = drivers(offering_client(&pki), config).await;
            let fetches = Fetches::new(&[answer]);
            server.set_revocation_fetcher(fetches.fetcher());
            let (a, b) = tokio::join!(client.complete_handshake(), server.complete_handshake());
            a.unwrap();
            b.unwrap();
            server.get_mut().1.request_client_auth().unwrap();
            tokio::select! {
                _ = client.recv() => panic!("nothing was sent"),
                _ = server.recv() => panic!("nothing was sent"),
                () = fetches.started(1) => {}
            }
            client.send(b"during").await.unwrap();
            assert_eq!(server.recv().await.unwrap().unwrap(), b"during");
            fetches.release_all();
            client.send(b"after").await.unwrap();
            let received = server.recv().await.map(|data| data.unwrap().to_vec());
            if answer == GOOD {
                assert_eq!(received.unwrap(), b"after");
                // The lookup completes with this receive or the next.
                client.send(b"last").await.unwrap();
                assert_eq!(server.recv().await.unwrap().unwrap(), b"last");
                let (_, conn) = server.get_ref();
                assert_eq!(
                    conn.post_handshake_auth_status(),
                    Some(PostHandshakeAuthStatus::Authenticated)
                );
            } else {
                assert_eq!(
                    certificate_error(&received.unwrap_err()),
                    &CertificateError::Revoked
                );
                assert_eq!(
                    client.recv().await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }

        // Without a fetcher.
        let config = asking_server(&pki, TLS13, false);
        let plain = Arc::new(pki.client_config_with_cert(TLS13));
        let (mut client, mut server) = drivers(plain, config).await;
        let (a, b) = tokio::join!(client.complete_handshake(), server.complete_handshake());
        a.unwrap();
        assert_eq!(b.unwrap_err().kind(), io::ErrorKind::Unsupported);
    })
    .await
    .unwrap();
}
