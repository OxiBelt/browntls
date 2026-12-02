//! 0-RTT through the blocking adapters: a first handshake leaves the
//! client tickets issued to its address, then a resumption sends early
//! data with `UdpClient::send_early_data` (or as recorded low-level
//! datagrams, afterwards replayed) to a `UdpServer` with or without
//! `Settings::with_early_data_without_cookie`, from the ticket's address
//! or another one, with single-use or stateless tickets.
//!
//! Input after the header (bit 0: RustCrypto for both sides): the mode
//! (modulo 4: 0 the setting and the ticket's address, 1 no setting, 2 the
//! setting from another address, 3 stateless tickets), how many early
//! datagrams (modulo 4), then flags: bit 0 low-level datagrams, recorded
//! and replayed once the connection closed; bit 1 a client that never
//! finishes its handshake; bit 2 the early data in the ClientHello's
//! datagram (with bit 0 or 1).
//!
//! Checked properties: early data is possible on the client exactly when
//! its ticket allows it, and accepted exactly in mode 0; the server
//! reports it only then, once each, in order, as `EarlyData` before
//! `Connected` and never as `Received`, with the connection available and
//! its handshake under way and counted; what the client sends again as
//! 1-RTT data after a rejection arrives as `Received`; before the client's
//! handshake flight the server sends at most three times what it received
//! from that address; a replayed ClientHello with early data is refused
//! (no event, nothing kept); a handshake that reported early data and does
//! not finish ends with `Failed`; nothing else reports `Failed`.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls_core::dtls::{self, ClientConnection, ServerEvent, UdpClient, UdpServer};
use browntls_core::{ClientConfig, ServerConfig};

use super::{BUDGET, MAX_DATAGRAM, loopback, reached};
use crate::input::Input;
use crate::tls_dtls::setup;

/// The most early data the server accepts.
const EARLY_LIMIT: u32 = 2048;

/// What the server reported.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Early(SocketAddr, Vec<u8>),
    Connected(SocketAddr),
    Received(SocketAddr, Vec<u8>),
    Closed(SocketAddr),
    Failed(SocketAddr),
}

/// Runs `server` until it reports `Closed` or `Failed`, or [`BUDGET`]
/// passes, echoing 1-RTT data; returns what it reported.
fn serve(server: &mut UdpServer) -> Vec<Seen> {
    server.set_read_timeout(Some(Duration::from_millis(5)));
    let deadline = Instant::now() + BUDGET;
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        let event = match server.next_event() {
            Ok(event) => event,
            Err(err) if err.kind() == ErrorKind::TimedOut => continue,
            Err(err) => panic!("{err}"),
        };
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
                server.send_to(&data, peer).expect("echo");
                Seen::Received(peer, data)
            }
            ServerEvent::Closed(peer) => Seen::Closed(peer),
            ServerEvent::Failed(peer, _) => Seen::Failed(peer),
            other => panic!("unexpected {other:?}"),
        });
        if end {
            break;
        }
    }
    seen
}

/// Lets the server read what waits, collecting what it reports.
fn pump(server: &mut UdpServer) -> Vec<ServerEvent> {
    server.set_read_timeout(Some(Duration::ZERO));
    let mut events = Vec::new();
    loop {
        match server.next_event() {
            Ok(event) => events.push(event),
            Err(err) if err.kind() == ErrorKind::TimedOut => return events,
            Err(err) => panic!("{err}"),
        }
    }
}

fn connected_socket(server: &UdpServer) -> UdpSocket {
    let socket = loopback();
    socket
        .connect(server.socket().local_addr().expect("address"))
        .expect("connect");
    socket.set_read_timeout(Some(BUDGET)).expect("timeout");
    socket
}

/// A first handshake from `socket`, run with the server in a scoped
/// thread, after which the client holds tickets issued to its address.
fn obtain_tickets(
    server: &mut UdpServer,
    config: &Arc<ClientConfig>,
    socket: UdpSocket,
) -> UdpSocket {
    let addr = socket.local_addr().expect("address");
    let (socket, seen) = std::thread::scope(|scope| {
        let thread = scope.spawn(|| serve(server));
        let mut client =
            UdpClient::connect(config.clone(), setup::localhost(), socket).expect("handshake");
        client.set_read_timeout(Some(BUDGET));
        client.send(b"tickets").expect("send");
        assert_eq!(client.recv(&mut [0; 16]).expect("echo"), 7);
        assert!(client.connection().tls13_tickets_received() > 0);
        client.close().expect("close");
        (client.into_parts().1, thread.join().expect("server"))
    });
    assert_eq!(
        seen,
        [
            Seen::Connected(addr),
            Seen::Received(addr, b"tickets".to_vec()),
            Seen::Closed(addr)
        ]
    );
    socket
}

pub(super) fn exercise(header: u8, input: &mut Input) {
    let rustcrypto = header & 1 != 0;
    let mode = input.choose(4);
    let count = input.choose(4);
    let flags = input.byte();
    let low_level = flags & 1 != 0;
    let unfinished = flags & 2 != 0;
    let shared = flags & 4 != 0;
    let stateless = mode == 3;
    let (config, server_config) = setup::early_configs(rustcrypto, stateless, EARLY_LIMIT);
    let settings = match mode {
        1 => dtls::Settings::default(),
        _ => dtls::Settings::default().with_early_data_without_cookie(),
    };
    let mut server = server(server_config, settings);
    let socket = connected_socket(&server);
    let socket = obtain_tickets(&mut server, &config, socket);
    let socket = if mode == 2 {
        connected_socket(&server)
    } else {
        socket
    };
    let addr = socket.local_addr().expect("address");
    let accepted = mode == 0;
    let early: Vec<Vec<u8>> = (0..count)
        .map(|i| format!("early {i}").into_bytes())
        .collect();

    if unfinished {
        // Expires the resumption's handshake soon.
        server.set_handshake_timeout(Duration::from_millis(30));
    }
    let start = Instant::now();
    let mut conn = ClientConnection::new(config, setup::localhost()).expect("client");
    assert_eq!(conn.max_early_data().is_some(), !stateless);
    let mut recorded = Vec::new();
    let mut client = if low_level || unfinished {
        let mut hello = Vec::new();
        assert!(
            conn.write_datagram(&mut hello, start.elapsed())
                .expect("hello")
        );
        recorded.push(hello);
        for data in &early {
            let mut out = Vec::new();
            match conn.send_early_data(data, &mut out) {
                // In the ClientHello's datagram, kept by the acceptor.
                Ok(()) if shared => recorded[0].extend_from_slice(&out),
                Ok(()) => recorded.push(out),
                Err(_) => assert!(stateless),
            }
        }
        for datagram in &recorded {
            socket.send(datagram).expect("send");
        }
        if unfinished {
            let records = if stateless || shared { 0 } else { count };
            assert_eq!(recorded.len(), 1 + records);
            return abandon(server, count, accepted, addr);
        }
        let received: usize = recorded.iter().map(Vec::len).sum();
        // The server answers; the client does not, yet.
        let events = pump(&mut server);
        let mut sent = 0;
        let mut buf = vec![0; MAX_DATAGRAM];
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        while let Ok(len) = socket.recv(&mut buf) {
            sent += len;
            conn.read_datagram(&mut buf[..len], start.elapsed())
                .expect("server flight");
        }
        socket.set_read_timeout(Some(BUDGET)).expect("timeout");
        if accepted {
            assert!(sent <= 3 * received, "{sent} > 3 * {received}");
            reached("early amplification limit");
        }
        if accepted && shared && count > 0 {
            reached("early in the hello datagram");
        }
        let reported: Vec<_> = events
            .into_iter()
            .map(|event| match event {
                ServerEvent::EarlyData(peer, data) => Seen::Early(peer, data),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        let expected: Vec<_> = if accepted {
            early
                .iter()
                .map(|data| Seen::Early(addr, data.clone()))
                .collect()
        } else {
            Vec::new()
        };
        assert_eq!(reported, expected);
        UdpClient::from_connection_with_clock(conn, socket, start)
    } else {
        let mut client = UdpClient::from_connection(conn, socket);
        for data in &early {
            match client.send_early_data(data) {
                Ok(()) => {}
                Err(err) => {
                    assert!(stateless);
                    assert_eq!(err.kind(), ErrorKind::Unsupported);
                }
            }
        }
        client
    };
    let sent_early = if stateless {
        0
    } else {
        early.iter().map(Vec::len).sum()
    };
    if !low_level {
        assert_eq!(client.early_data_sent(), sent_early);
    }

    // The handshake, a rejected request sent again, and the close.
    client.set_read_timeout(Some(BUDGET));
    let seen = std::thread::scope(|scope| {
        let thread = scope.spawn(|| serve(&mut server));
        client.complete_handshake().expect("handshake");
        assert_eq!(client.is_early_data_accepted(), accepted);
        if !accepted {
            for data in &early {
                client.send(data).expect("send again");
                assert_eq!(client.recv(&mut [0; 64]).expect("echo"), data.len());
            }
        }
        client.close().expect("close");
        thread.join().expect("server")
    });
    let mut expected = Vec::new();
    if accepted && !low_level {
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

    // The recorded ClientHello and early data again: refused, and nothing
    // kept.
    if low_level {
        let socket = client.into_parts().1;
        for datagram in &recorded {
            socket.send(datagram).expect("replay");
        }
        assert!(pump(&mut server).is_empty(), "a replay reports nothing");
        assert_eq!(server.handshakes(), 0);
        reached("early replay refused");
    }
}

fn server(config: Arc<ServerConfig>, settings: dtls::Settings) -> UdpServer {
    let mut server = UdpServer::new_with_settings(config, loopback(), settings).expect("server");
    server.set_handshake_timeout(BUDGET);
    server
}

/// The client sent its ClientHello and early data and goes away: a
/// handshake that reported early data ends with `Failed`.
fn abandon(mut server: UdpServer, count: usize, accepted: bool, addr: SocketAddr) {
    let events = pump(&mut server);
    let early = events
        .iter()
        .filter(|event| matches!(event, ServerEvent::EarlyData(peer, _) if *peer == addr))
        .count();
    assert_eq!(events.len(), early, "{events:?}");
    assert_eq!(early, if accepted { count } else { 0 });
    assert_eq!(server.handshakes(), usize::from(accepted));
    // The handshake timer expires the connection.
    std::thread::sleep(Duration::from_millis(60));
    let events = pump(&mut server);
    assert_eq!(server.handshakes(), 0);
    match (&events[..], early) {
        ([], 0) => reached("early abandoned quietly"),
        ([ServerEvent::Failed(peer, _)], 1..) if *peer == addr => reached("early abandoned"),
        _ => panic!("unexpected {events:?}"),
    }
}
