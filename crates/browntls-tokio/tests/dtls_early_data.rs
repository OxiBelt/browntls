//! 0-RTT through the Tokio DTLS adapters (RFC 9147 §5.1, §5.6, §6.1): with
//! `Settings::with_early_data_without_cookie`, the event server skips the
//! cookie exchange for a single-use ticket issued to the same address and
//! reports the early data as `ServerEvent::EarlyData` before `Connected`,
//! apart from 1-RTT data, within three times what it received until the
//! address is validated; sessions hand it over through
//! `UdpSession::recv_early_data`; `UdpClient::send_early_data` sends it.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use browntls_core::dtls::{ClientConnection, Settings, rrc::Selection};
use browntls_core::{ClientConfig, NamedGroup, ServerConfig, version};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::{Pki, localhost, provider};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);

/// The most early data the servers accept.
const EARLY_MAX: u32 = 4096;

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a cookie-sealing server with single-use tickets
/// allowing it (or stateless tickets, which allow none).
fn configs(pki: &Pki, stateless: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut provider = (*provider()).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let provider = Arc::new(provider);
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    server.hello_retry_cookies = Some(sealer());
    server.max_early_data_size = EARLY_MAX;
    if stateless {
        server.ticketer = sealer();
    }
    (Arc::new(client), Arc::new(server))
}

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

fn early_settings() -> Settings {
    Settings::default().with_early_data_without_cookie()
}

/// What the server task saw.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// Early data, whether its connection skipped the cookie exchange,
    /// whether its address was validated, and the handshake count.
    Early(SocketAddr, Vec<u8>, bool, bool, usize),
    Connected(SocketAddr, bool),
    Received(SocketAddr, Vec<u8>),
    Closed(SocketAddr),
    Failed(SocketAddr),
}

/// Runs `server` in a task that echoes 1-RTT data and reports events.
fn serve(mut server: UdpServer) -> (SocketAddr, mpsc::UnboundedReceiver<Seen>) {
    let addr = server.socket().local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let seen = match server.next_event().await.unwrap() {
                ServerEvent::EarlyData(peer, data) => {
                    let conn = server.connection(peer).expect("its connection");
                    assert!(conn.is_handshaking() && conn.is_early_data_accepted());
                    Seen::Early(
                        peer,
                        data,
                        conn.skipped_cookie_exchange(),
                        conn.is_address_validated(),
                        server.handshakes(),
                    )
                }
                ServerEvent::Connected(peer) => {
                    let conn = server.connection(peer).unwrap();
                    Seen::Connected(peer, conn.is_early_data_accepted())
                }
                ServerEvent::Received(peer, data) => {
                    server.send_to(&data, peer).await.unwrap();
                    Seen::Received(peer, data)
                }
                ServerEvent::Closed(peer) => Seen::Closed(peer),
                ServerEvent::Failed(peer, _) => Seen::Failed(peer),
                other => panic!("unexpected {other:?}"),
            };
            if tx.send(seen).is_err() {
                return;
            }
        }
    });
    (addr, rx)
}

async fn next(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
    timeout(DEADLINE, seen.recv()).await.unwrap().unwrap()
}

/// Expects no event for `time`.
async fn quiet(seen: &mut mpsc::UnboundedReceiver<Seen>, time: Duration) {
    if let Ok(event) = timeout(time, seen.recv()).await {
        panic!("unexpected {event:?}");
    }
}

/// A socket bound to `local` and connected to `server`.
async fn socket(local: SocketAddr, server: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind(local).await.unwrap();
    socket.connect(server).await.unwrap();
    socket
}

fn any_port() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// Completes a first handshake from a new socket, so that the client holds
/// tickets issued to its address, then closes; returns that address.
async fn obtain_tickets(
    config: &Arc<ClientConfig>,
    server: SocketAddr,
    seen: Option<&mut mpsc::UnboundedReceiver<Seen>>,
) -> SocketAddr {
    let socket = socket(any_port(), server).await;
    let addr = socket.local_addr().unwrap();
    let mut client = UdpClient::new(config.clone(), localhost(), socket).unwrap();
    client.set_timeout(Some(DEADLINE));
    client.complete_handshake().await.unwrap();
    client.send(b"first").await.unwrap();
    assert_eq!(client.recv(&mut [0; 16]).await.unwrap(), Recv::Data(5));
    assert!(client.connection().tls13_tickets_received() > 0);
    client.close().await.unwrap();
    if let Some(seen) = seen {
        assert_eq!(next(seen).await, Seen::Connected(addr, false));
        assert_eq!(next(seen).await, Seen::Received(addr, b"first".to_vec()));
        assert_eq!(next(seen).await, Seen::Closed(addr));
    }
    addr
}

/// Resumes from `local` with `early` as early data, completes the
/// handshake, exchanges `after` as 1-RTT data and closes; returns whether
/// the server accepted the early data.
async fn resume(
    config: &Arc<ClientConfig>,
    local: SocketAddr,
    server: SocketAddr,
    early: &[u8],
    after: &[u8],
) -> bool {
    let socket = socket(local, server).await;
    let mut client = UdpClient::new(config.clone(), localhost(), socket).unwrap();
    client.set_timeout(Some(DEADLINE));
    client.send_early_data(early).await.unwrap();
    assert_eq!(client.early_data_sent(), early.len());
    let too_much = vec![0; EARLY_MAX as usize + 1];
    let err = client.send_early_data(&too_much).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    client.complete_handshake().await.unwrap();
    let err = client.send_early_data(b"late").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    let accepted = client.is_early_data_accepted();
    client.send(after).await.unwrap();
    let mut buf = [0; 256];
    let Recv::Data(len) = client.recv(&mut buf).await.unwrap() else {
        panic!("closed");
    };
    assert_eq!(&buf[..len], after);
    client.close().await.unwrap();
    let err = client.send_early_data(b"closed").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(client.early_data_sent(), early.len());
    accepted
}

async fn early_server(config: Arc<ServerConfig>, settings: Settings) -> UdpServer {
    let socket = UdpSocket::bind(any_port()).await.unwrap();
    UdpServer::new_with_settings(config, socket, settings).unwrap()
}

#[tokio::test]
async fn the_event_server_reports_early_data_once_before_connected() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let (server, mut seen) = serve(early_server(server_config, early_settings()).await);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;

    assert!(resume(&config, addr, server, b"early", b"one rtt").await);
    assert_eq!(
        next(&mut seen).await,
        Seen::Early(addr, b"early".to_vec(), true, false, 1)
    );
    assert_eq!(next(&mut seen).await, Seen::Connected(addr, true));
    assert_eq!(
        next(&mut seen).await,
        Seen::Received(addr, b"one rtt".to_vec())
    );
    assert_eq!(next(&mut seen).await, Seen::Closed(addr));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

/// Early data the server does not accept is never reported; the client
/// learns it and sends it again as 1-RTT data.
async fn assert_rejected(server: UdpServer, config: &Arc<ClientConfig>, other: bool) {
    let (server, mut seen) = serve(server);
    let addr = obtain_tickets(config, server, Some(&mut seen)).await;
    let addr = if other { any_port() } else { addr };
    assert!(!resume(config, addr, server, b"early", b"early").await);
    let Seen::Connected(addr, false) = next(&mut seen).await else {
        panic!("expected a handshake without early data");
    };
    assert_eq!(
        next(&mut seen).await,
        Seen::Received(addr, b"early".to_vec())
    );
    assert_eq!(next(&mut seen).await, Seen::Closed(addr));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn early_data_without_the_setting_is_rejected_as_before() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let server = early_server(server_config, Settings::default()).await;
    assert_rejected(server, &config, false).await;
}

#[tokio::test]
async fn early_data_from_another_address_is_rejected() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let server = early_server(server_config, early_settings()).await;
    assert_rejected(server, &config, true).await;
}

#[tokio::test]
async fn stateless_tickets_allow_no_early_data() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, true);
    let (server, mut seen) = serve(early_server(server_config, early_settings()).await);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let mut client =
        UdpClient::new(config.clone(), localhost(), socket(addr, server).await).unwrap();
    client.set_timeout(Some(DEADLINE));
    let err = client.send_early_data(b"early").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert_eq!(client.early_data_sent(), 0);
    client.complete_handshake().await.unwrap();
    assert!(!client.is_early_data_accepted());
    assert_eq!(next(&mut seen).await, Seen::Connected(addr, false));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

/// Sends a resuming ClientHello and one early data datagram from
/// `socket`; returns the connection, driven on the clock of `start`, and
/// the datagrams.
async fn hello_and_early_data(
    config: &Arc<ClientConfig>,
    socket: &UdpSocket,
    start: Instant,
    data: &[u8],
) -> (ClientConnection, Vec<Vec<u8>>) {
    let mut conn = ClientConnection::new(config.clone(), localhost()).unwrap();
    let mut hello = Vec::new();
    assert!(conn.write_datagram(&mut hello, start.elapsed()).unwrap());
    let mut early = Vec::new();
    conn.send_early_data(data, &mut early).unwrap();
    for datagram in [&hello, &early] {
        socket.send(datagram).await.unwrap();
    }
    (conn, vec![hello, early])
}

/// Reads what the server sends to `socket` for `time`.
async fn collect(socket: &UdpSocket, time: Duration) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut buf = vec![0; 65535];
    let until = tokio::time::Instant::now() + time;
    while let Ok(Ok(len)) = tokio::time::timeout_at(until, socket.recv(&mut buf)).await {
        datagrams.push(buf[..len].to_vec());
    }
    datagrams
}

/// Finishes the handshake of `conn`, which read the server's flight, over
/// `socket`.
async fn finish(conn: &mut ClientConnection, socket: &UdpSocket, flight: Vec<Vec<u8>>) {
    for mut datagram in flight {
        conn.read_datagram(&mut datagram, Duration::ZERO).unwrap();
    }
    assert!(!conn.is_handshaking());
    let mut out = Vec::new();
    while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).await.unwrap();
        out.clear();
    }
}

#[tokio::test]
async fn a_replayed_hello_with_early_data_is_refused() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let (server, mut seen) = serve(early_server(server_config, early_settings()).await);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let socket = socket(addr, server).await;
    let start = Instant::now();
    let (mut conn, recorded) = hello_and_early_data(&config, &socket, start, b"once").await;
    assert!(matches!(
        next(&mut seen).await,
        Seen::Early(a, d, true, false, 1) if a == addr && d == b"once"
    ));
    let flight = collect(&socket, Duration::from_millis(300)).await;
    finish(&mut conn, &socket, flight).await;
    assert!(conn.is_early_data_accepted());
    assert_eq!(next(&mut seen).await, Seen::Connected(addr, true));
    let mut out = Vec::new();
    conn.send_close_notify();
    while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
        socket.send(&out).await.unwrap();
        out.clear();
    }
    assert_eq!(next(&mut seen).await, Seen::Closed(addr));

    // The same datagrams again, from the same address: the ticket is used
    // up, so the server answers with a HelloRetryRequest and reports
    // nothing, early data least of all.
    tokio::time::sleep(Duration::from_millis(100)).await;
    for datagram in &recorded {
        socket.send(datagram).await.unwrap();
    }
    assert!(
        !collect(&socket, Duration::from_millis(300))
            .await
            .is_empty()
    );
    quiet(&mut seen, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn early_data_sharing_the_hello_datagram_is_reported_too() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let (server, mut seen) = serve(early_server(server_config, early_settings()).await);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let socket = socket(addr, server).await;

    // The ClientHello and two early data records in one datagram: the
    // acceptor creates the connection from it and keeps the early data.
    let mut conn = ClientConnection::new(config, localhost()).unwrap();
    let mut datagram = Vec::new();
    assert!(conn.write_datagram(&mut datagram, Duration::ZERO).unwrap());
    for data in [&b"along"[..], b"with it"] {
        let mut early = Vec::new();
        conn.send_early_data(data, &mut early).unwrap();
        datagram.extend_from_slice(&early);
    }
    socket.send(&datagram).await.unwrap();
    for data in [&b"along"[..], b"with it"] {
        assert_eq!(
            next(&mut seen).await,
            Seen::Early(addr, data.to_vec(), true, false, 1)
        );
    }
    let flight = collect(&socket, Duration::from_millis(300)).await;
    finish(&mut conn, &socket, flight).await;
    assert!(conn.is_early_data_accepted());
    assert_eq!(next(&mut seen).await, Seen::Connected(addr, true));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn the_event_server_sends_at_most_three_times_what_it_received() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let (server, mut seen) = serve(early_server(server_config, early_settings()).await);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let socket = socket(addr, server).await;
    let start = Instant::now();
    let (mut conn, sent) = hello_and_early_data(&config, &socket, start, b"bounded").await;
    let received_by_server: usize = sent.iter().map(Vec::len).sum();
    assert!(matches!(
        next(&mut seen).await,
        Seen::Early(a, _, true, false, 1) if a == addr
    ));

    // The client does not answer: the flight and its retransmission (after
    // a second) stay within three times what the server received, as a
    // few datagrams, not a flood.
    let flight = collect(&socket, Duration::from_millis(2500)).await;
    let sent_by_server: usize = flight.iter().map(Vec::len).sum();
    assert!(flight.len() >= 2, "a retransmission: {}", flight.len());
    assert!(flight.len() <= 12, "no flood: {}", flight.len());
    assert!(sent_by_server <= 3 * received_by_server);

    // The client's handshake keys validate its address.
    finish(&mut conn, &socket, flight).await;
    assert_eq!(next(&mut seen).await, Seen::Connected(addr, true));
}

#[tokio::test]
async fn an_exhausted_allowance_neither_sends_nor_spins_until_validation() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let mut server = early_server(server_config, early_settings()).await;
    server.set_handshake_timeout(Duration::from_secs(600));
    let server_addr = server.socket().local_addr().unwrap();
    let (addr, ()) = tokio::join!(obtain_tickets(&config, server_addr, None), async {
        loop {
            match server.next_event().await.unwrap() {
                ServerEvent::Received(peer, data) => server.send_to(&data, peer).await.unwrap(),
                ServerEvent::Closed(_) => break,
                _ => {}
            }
        }
    });
    let socket = socket(addr, server_addr).await;
    let (mut conn, sent) = hello_and_early_data(&config, &socket, Instant::now(), b"x").await;
    let received_by_server: usize = sent.iter().map(Vec::len).sum();
    match server.next_event().await.unwrap() {
        ServerEvent::EarlyData(peer, _) => assert_eq!(peer, addr),
        other => panic!("unexpected {other:?}"),
    }

    // The clock now advances only when nothing is left to do: through
    // the retransmissions with their backoff, until the allowance is used
    // up. A server that kept waking itself would never let it advance, so
    // the number of polls bounds the test.
    tokio::time::pause();
    let mut polls = 0;
    {
        let mut event = pin!(server.next_event());
        let waited = timeout(
            Duration::from_secs(200),
            poll_fn(|cx| {
                polls += 1;
                if polls > 1000 {
                    return Poll::Ready(None);
                }
                event.as_mut().poll(cx).map(Some)
            }),
        )
        .await;
        assert!(waited.is_err(), "no event and no spinning: {waited:?}");
    }
    assert!(polls < 100, "{polls} polls");
    let flight = collect(&socket, Duration::from_millis(100)).await;
    let sent_by_server: usize = flight.iter().map(Vec::len).sum();
    let largest = flight.iter().map(Vec::len).max().unwrap();
    assert!(sent_by_server <= 3 * received_by_server);
    // Used up: not even the largest datagram would fit any more.
    assert!(sent_by_server + largest > 3 * received_by_server);

    // The client's handshake keys validate its address: the server
    // completes the handshake and sends again.
    finish(&mut conn, &socket, flight).await;
    match server.next_event().await.unwrap() {
        ServerEvent::Connected(peer) => assert_eq!(peer, addr),
        other => panic!("unexpected {other:?}"),
    }
    assert!(server.connection(addr).unwrap().is_address_validated());
    server.send_to(&[7; 1000], addr).await.unwrap();
    assert!(
        !collect(&socket, Duration::from_millis(100))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn an_unfinished_handshake_with_early_data_is_reported_failed() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let mut server = early_server(server_config, early_settings()).await;
    server.set_handshake_timeout(Duration::from_millis(500));
    let (server, mut seen) = serve(server);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let socket = socket(addr, server).await;
    let _client = hello_and_early_data(&config, &socket, Instant::now(), b"abandoned").await;
    assert!(matches!(
        next(&mut seen).await,
        Seen::Early(a, _, true, false, 1) if a == addr
    ));
    assert_eq!(next(&mut seen).await, Seen::Failed(addr));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn an_evicted_handshake_with_early_data_is_reported_failed() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let mut server = early_server(server_config, early_settings()).await;
    server.set_max_handshakes(1);
    let (server, mut seen) = serve(server);
    let addr = obtain_tickets(&config, server, Some(&mut seen)).await;
    let socket = socket(addr, server).await;
    let _client = hello_and_early_data(&config, &socket, Instant::now(), b"evicted").await;
    assert!(matches!(
        next(&mut seen).await,
        Seen::Early(a, _, true, false, 1) if a == addr
    ));

    // Another client goes through the cookie exchange: its handshake takes
    // the only slot, and the one that reported early data ends.
    let (other_config, _) = configs(&pki, false);
    let other = self::socket(any_port(), server).await;
    let mut conn = ClientConnection::new(other_config, localhost()).unwrap();
    let mut out = Vec::new();
    assert!(conn.write_datagram(&mut out, Duration::ZERO).unwrap());
    other.send(&out).await.unwrap();
    for mut datagram in collect(&other, Duration::from_millis(300)).await {
        conn.read_datagram(&mut datagram, Duration::ZERO).unwrap();
    }
    out.clear();
    while conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
        other.send(&out).await.unwrap();
        out.clear();
    }
    assert_eq!(next(&mut seen).await, Seen::Failed(addr));
    quiet(&mut seen, Duration::from_millis(200)).await;
}

#[tokio::test]
async fn sessions_hand_early_data_over_apart_from_one_rtt_data() {
    let pki = Pki::new();
    let (config, server_config) = configs(&pki, false);
    let socket = UdpSocket::bind(any_port()).await.unwrap();
    let server = socket.local_addr().unwrap();
    let (mut listener, driver) = UdpListener::new_with_settings(
        server_config,
        socket,
        early_settings(),
        Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    let driver = tokio::spawn(driver.run());

    let application = async {
        let (addr, session) = tokio::join!(obtain_tickets(&config, server, None), async {
            let mut session = listener.accept().await.unwrap();
            assert!(!session.is_early_data_accepted());
            assert_eq!(session.recv_early_data(), None);
            let data = session.recv().await.unwrap().unwrap();
            session.send(&data).await.unwrap();
            assert_eq!(session.recv().await.unwrap(), None);
            session
        });
        drop(session);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (accepted, ()) =
            tokio::join!(resume(&config, addr, server, b"early", b"one rtt"), async {
                let mut session = listener.accept().await.unwrap();
                assert_eq!(session.peer_addr(), addr);
                assert!(session.is_early_data_accepted());
                assert_eq!(session.recv_early_data(), Some(b"early".to_vec()));
                assert_eq!(session.recv_early_data(), None);
                let data = session.recv().await.unwrap().unwrap();
                assert_eq!(data, b"one rtt");
                session.send(&data).await.unwrap();
                assert_eq!(session.recv().await.unwrap(), None);
            });
        assert!(accepted);

        // Early data a session leaves untaken never shows up as 1-RTT data.
        let (accepted, ()) = tokio::join!(
            async {
                let addr = obtain_tickets(&config, server, None).await;
                resume(&config, addr, server, b"ignored", b"after").await
            },
            async {
                let mut session = listener.accept().await.unwrap();
                let data = session.recv().await.unwrap().unwrap();
                session.send(&data).await.unwrap();
                drop(session);
                let mut session = listener.accept().await.unwrap();
                assert!(session.is_early_data_accepted());
                let data = session.recv().await.unwrap().unwrap();
                assert_eq!(data, b"after");
                assert_eq!(session.recv_early_data(), None);
                session.send(&data).await.unwrap();
            }
        );
        assert!(accepted);
    };
    timeout(DEADLINE, application).await.unwrap();
    driver.abort();
}
