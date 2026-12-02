//! 0-RTT through the Tokio event server and session listener: a first
//! handshake leaves the client tickets issued to its address, then a
//! resumption sends early data with `UdpClient::send_early_data` (or as
//! low-level datagrams) to a server with or without
//! `Settings::with_early_data_without_cookie`, from the ticket's address or
//! another one, with single-use or stateless tickets.
//!
//! The constructor selector picks the mode (0 the setting and the ticket's
//! address, 1 no setting, 2 the setting from another address, 3 stateless
//! tickets) and flag bit 0 RustCrypto for both sides. The input after the
//! MTU byte holds how many early datagrams (modulo 4) and flags: bit 0 the
//! session listener instead of the event server, bit 1 low-level datagrams
//! from a client that never finishes its handshake (event server only),
//! bit 2 with them the early data in the ClientHello's datagram.
//!
//! Checked properties: early data is possible on the client exactly when
//! its ticket allows it, and accepted exactly in mode 0; the event server
//! reports it only then, once each, in order, as `EarlyData` before
//! `Connected` and never as `Received`, with the connection available and
//! its handshake counted; a session hands it over only through
//! `recv_early_data`, never through `recv`; what the client sends again as
//! 1-RTT data after a rejection arrives as 1-RTT data; before the client's
//! handshake flight the server sends at most three times what it received;
//! a handshake that reported early data and does not finish ends with
//! `Failed`.

use std::net::SocketAddr;

use browntls_core::ServerConfig;
use browntls_core::dtls::{Settings, rrc::Selection};
use browntls_tokio::dtls::{Recv, SessionLimits, UdpListener};

use super::sessions::drive;
use super::*;

/// The most early data the server accepts.
const EARLY_LIMIT: u32 = 2048;

/// What the event server reported.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Early(SocketAddr, Vec<u8>),
    Connected(SocketAddr),
    Received(SocketAddr, Vec<u8>),
    Closed(SocketAddr),
    Failed(SocketAddr),
}

/// Runs `server` until it reports `Closed` or `Failed`, echoing 1-RTT
/// data; returns what it reported.
async fn serve(server: &mut UdpServer) -> Vec<Seen> {
    let mut seen = Vec::new();
    loop {
        let event = server.next_event().await.expect("an event");
        let end = matches!(event, ServerEvent::Closed(_) | ServerEvent::Failed(..));
        seen.push(match event {
            ServerEvent::EarlyData(peer, data) => {
                let conn = server.connection(peer).expect("the connection");
                assert!(conn.is_handshaking() && conn.is_early_data_accepted());
                assert!(conn.skipped_cookie_exchange());
                assert!(server.handshakes() >= 1, "counted as a handshake");
                Seen::Early(peer, data)
            }
            ServerEvent::Connected(peer) => Seen::Connected(peer),
            ServerEvent::Received(peer, data) => {
                server.send_to(&data, peer).await.expect("echo");
                Seen::Received(peer, data)
            }
            ServerEvent::Closed(peer) => Seen::Closed(peer),
            ServerEvent::Failed(peer, _) => Seen::Failed(peer),
            other => panic!("unexpected {other:?}"),
        });
        if end {
            return seen;
        }
    }
}

/// A socket bound to `local` and connected to `server`.
async fn bound_socket(local: SocketAddr, server: SocketAddr) -> UdpSocket {
    let socket = bounded(UdpSocket::bind(local)).await.expect("bind");
    bounded(socket.connect(server)).await.expect("connect");
    socket
}

/// A first handshake, an echo and a close from a new socket; returns its
/// address, where the client's tickets are bound.
async fn tickets(config: &Arc<ClientConfig>, server: SocketAddr) -> (SocketAddr, UdpClient) {
    let socket = connected_socket(server).await;
    let addr = socket.local_addr().unwrap();
    let mut client = UdpClient::new(config.clone(), setup::localhost(), socket).expect("client");
    client.set_timeout(Some(LIMIT));
    (addr, client)
}

async fn first_exchange(client: &mut UdpClient) {
    client.complete_handshake().await.expect("handshake");
    client.send(b"tickets").await.expect("send");
    assert_eq!(
        client.recv(&mut [0; 16]).await.expect("echo"),
        Recv::Data(7)
    );
    assert!(client.connection().tls13_tickets_received() > 0);
    client.close().await.expect("close");
}

/// The resuming client, with `early` sent as early data through it.
async fn resume(
    config: &Arc<ClientConfig>,
    socket: UdpSocket,
    early: &[Vec<u8>],
    stateless: bool,
) -> UdpClient {
    let mut client = UdpClient::new(config.clone(), setup::localhost(), socket).expect("client");
    client.set_timeout(Some(LIMIT));
    for data in early {
        match client.send_early_data(data).await {
            Ok(()) => assert!(!stateless),
            Err(err) => {
                assert!(stateless);
                assert_eq!(err.kind(), ErrorKind::Unsupported);
            }
        }
    }
    let sent: usize = early.iter().map(Vec::len).sum();
    assert_eq!(client.early_data_sent(), if stateless { 0 } else { sent });
    client
}

/// Completes the handshake, sends again what was rejected, and closes.
async fn complete(client: &mut UdpClient, early: &[Vec<u8>], accepted: bool) {
    client.complete_handshake().await.expect("handshake");
    assert_eq!(client.is_early_data_accepted(), accepted);
    if !accepted {
        for data in early {
            client.send(data).await.expect("send again");
            assert_eq!(
                client.recv(&mut [0; 64]).await.expect("echo"),
                Recv::Data(data.len())
            );
        }
    }
    client.close().await.expect("close");
}

pub(super) async fn exercise(constructor: usize, flags: u8, mut input: Input<'_>) {
    let mode = constructor;
    let count = input.choose(4);
    let options = input.byte();
    let stateless = mode == 3;
    let accepted = mode == 0;
    let (config, server_config) = setup::early_configs(flags & 1 != 0, stateless, EARLY_LIMIT);
    let settings = match mode {
        1 => Settings::default(),
        _ => Settings::default().with_early_data_without_cookie(),
    };
    let early: Vec<Vec<u8>> = (0..count)
        .map(|i| format!("early {i}").into_bytes())
        .collect();
    if options & 1 != 0 {
        return sessions(config, server_config, settings, early, mode).await;
    }
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let mut server = UdpServer::new_with_settings(server_config, transport, settings).unwrap();
    server.set_handshake_timeout(LIMIT);
    let (addr, mut client) = tickets(&config, server_addr).await;
    let ((), seen) = together(first_exchange(&mut client), serve(&mut server)).await;
    assert_eq!(
        seen,
        [
            Seen::Connected(addr),
            Seen::Received(addr, b"tickets".to_vec()),
            Seen::Closed(addr)
        ]
    );
    drop(client);
    let local = if mode == 2 {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        addr
    };
    let socket = bound_socket(local, server_addr).await;
    let addr = socket.local_addr().unwrap();

    if options & 2 != 0 {
        let shared = options & 4 != 0;
        return abandon(server, config, socket, &early, accepted, stateless, shared).await;
    }
    let mut client = resume(&config, socket, &early, stateless).await;
    let ((), seen) = together(complete(&mut client, &early, accepted), serve(&mut server)).await;
    let mut expected = Vec::new();
    if accepted {
        expected.extend(early.iter().map(|data| Seen::Early(addr, data.clone())));
    }
    expected.push(Seen::Connected(addr));
    if !accepted {
        expected.extend(early.iter().map(|data| Seen::Received(addr, data.clone())));
    }
    expected.push(Seen::Closed(addr));
    assert_eq!(seen, expected);
    reached(match mode {
        0 => "early accepted",
        1 => "early without the setting",
        2 => "early from another address",
        _ => "early stateless",
    });
}

/// A low-level client sends its ClientHello and early data (with `shared`
/// in the same datagram), reads the server's answer without answering, and
/// goes away: the server stays within three times what it received, and a
/// handshake that reported early data ends with `Failed`.
async fn abandon(
    mut server: UdpServer,
    config: Arc<ClientConfig>,
    socket: UdpSocket,
    early: &[Vec<u8>],
    accepted: bool,
    stateless: bool,
    shared: bool,
) {
    let addr = socket.local_addr().unwrap();
    server.set_handshake_timeout(Duration::from_millis(100));
    let mut conn = ClientConnection::new(config, setup::localhost()).expect("client");
    let mut sent = Vec::new();
    let mut out = Vec::new();
    assert!(conn.write_datagram(&mut out, Duration::ZERO).unwrap());
    sent.push(std::mem::take(&mut out));
    for data in early {
        match conn.send_early_data(data, &mut out) {
            Ok(()) if shared => sent[0].append(&mut out),
            Ok(()) => sent.push(std::mem::take(&mut out)),
            Err(_) => assert!(stateless),
        }
    }
    for datagram in &sent {
        bounded(socket.send(datagram)).await.expect("send");
    }
    let received: usize = sent.iter().map(Vec::len).sum();
    // Reads the server's answers for a while, never answering.
    let mut answered = 0;
    let listen = async {
        let mut buf = vec![0; 65535];
        let until = tokio::time::Instant::now() + Duration::from_millis(50);
        while let Ok(Ok(len)) = tokio::time::timeout_at(until, socket.recv(&mut buf)).await {
            answered += len;
        }
    };
    let reported = async {
        server.set_read_timeout(Some(Duration::from_millis(400)));
        let mut seen = Vec::new();
        while let Ok(event) = server.next_event().await {
            seen.push(match event {
                ServerEvent::EarlyData(peer, data) => Seen::Early(peer, data),
                ServerEvent::Failed(peer, _) => Seen::Failed(peer),
                other => panic!("unexpected {other:?}"),
            });
        }
        seen
    };
    let ((), seen) = together(listen, reported).await;
    if accepted {
        assert!(answered <= 3 * received, "{answered} > 3 * {received}");
        reached("early amplification limit");
    }
    let mut expected: Vec<_> = if accepted {
        early
            .iter()
            .map(|data| Seen::Early(addr, data.clone()))
            .collect()
    } else {
        Vec::new()
    };
    if accepted && !early.is_empty() {
        expected.push(Seen::Failed(addr));
        reached("early abandoned");
        if shared {
            reached("early in the hello datagram");
        }
    }
    assert_eq!(seen, expected);
    assert_eq!(server.handshakes(), 0);
}

/// The session listener: early data only through `recv_early_data`.
async fn sessions(
    config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    settings: Settings,
    early: Vec<Vec<u8>>,
    mode: usize,
) {
    let accepted = mode == 0;
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let (mut listener, driver) = UdpListener::new_with_settings(
        server_config,
        transport,
        settings,
        Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    let mut driver = Box::pin(driver.run());
    drive(driver.as_mut(), async {
        let (addr, mut client) = tickets(&config, server_addr).await;
        let ((), ()) = together(first_exchange(&mut client), async {
            let mut session = listener.accept().await.expect("session");
            assert!(!session.is_early_data_accepted());
            assert_eq!(session.recv_early_data(), None);
            let data = session.recv().await.expect("data").expect("open");
            session.send(&data).await.expect("echo");
            assert_eq!(session.recv().await.expect("close"), None);
        })
        .await;
        drop(client);
        let local = if mode == 2 {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            addr
        };
        let socket = bound_socket(local, server_addr).await;
        let mut client = resume(&config, socket, &early, mode == 3).await;
        let ((), ()) = together(complete(&mut client, &early, accepted), async {
            let mut session = listener.accept().await.expect("session");
            assert_eq!(session.is_early_data_accepted(), accepted);
            if accepted {
                for data in &early {
                    assert_eq!(session.recv_early_data().as_ref(), Some(data));
                }
            }
            assert_eq!(session.recv_early_data(), None);
            if !accepted {
                for _ in &early {
                    let data = session.recv().await.expect("data").expect("open");
                    session.send(&data).await.expect("echo");
                }
            }
            assert_eq!(session.recv().await.expect("close"), None);
        })
        .await;
        reached("early session");
    })
    .await;
    drop(listener);
    bounded(driver).await.expect("driver shutdown");
}
