//! Heartbeats through the blocking DTLS API over loopback: `UdpClient`
//! and `UdpServer`, the server run in the harness's thread with short read
//! timeouts.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use browntls_core::dtls::{ClientConnection, ServerEvent, UdpClient, UdpServer, Versions};

use super::{Choice, request};
use crate::input::{Input, put_short_field};
use crate::tls_conn::setup::server_name;

/// Requests per input.
const MAX_REQUESTS: usize = 4;

const TICK: Duration = Duration::from_millis(2);

/// Operations (modulo 3): a client request, a server request, a close of
/// the client. Each request is followed by a few rounds of the server's
/// events and the client's receive; a response taken is the payload
/// requested.
pub(super) fn run(choice: Choice, input: &mut Input) {
    let versions = match choice.tls12 {
        true => Versions::V1_2,
        false => Versions::V1_3,
    };
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = socket.local_addr() else {
        return;
    };
    let mut server =
        UdpServer::new_with_versions(Arc::new(choice.server_config()), socket, versions)
            .expect("server");
    server.set_read_timeout(Some(TICK));
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
        return;
    };
    if socket.connect(addr).is_err() {
        return;
    }
    let conn = ClientConnection::new_with_versions(
        Arc::new(choice.client_config()),
        server_name(),
        versions,
    )
    .expect("client");
    let mut client = UdpClient::from_connection(conn, socket);
    client.set_read_timeout(Some(TICK));
    let Some(peer) = handshake(&mut client, &mut server) else {
        return;
    };
    let mut closed = false;
    for _ in 0..MAX_REQUESTS {
        if input.is_empty() {
            break;
        }
        match input.choose(3) {
            0 => {
                let (payload, padding) = request(input);
                match client.send_heartbeat_request(&payload, padding) {
                    Ok(()) => {
                        assert!(choice.client_may_ask() && !closed);
                        rounds(&mut client, &mut server);
                        let response = client.connection_mut().take_heartbeat_response();
                        assert!(response.is_none_or(|r| r == payload));
                    }
                    Err(err) if closed => assert_eq!(err.kind(), ErrorKind::BrokenPipe),
                    Err(err) => assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}"),
                }
            }
            1 => {
                let (payload, padding) = request(input);
                match server.send_heartbeat_request(peer, &payload, padding) {
                    Ok(()) => {
                        assert!(choice.server_may_ask());
                        rounds(&mut client, &mut server);
                        if let Some(conn) = server.connection_mut(peer) {
                            let response = conn.take_heartbeat_response();
                            assert!(response.is_none_or(|r| r == payload));
                        }
                    }
                    Err(err) => assert!(
                        matches!(
                            err.kind(),
                            ErrorKind::InvalidInput | ErrorKind::NotConnected
                        ),
                        "{err}"
                    ),
                }
            }
            _ => {
                let _ = client.close();
                closed = true;
            }
        }
    }
    let unknown: SocketAddr = "127.0.0.1:9".parse().expect("address");
    let err = server
        .send_heartbeat_request(unknown, b"x", 16)
        .expect_err("unknown peer");
    assert_eq!(err.kind(), ErrorKind::NotConnected);
}

/// Completes the handshake: the client's attempts and the server's events
/// take turns, for at most two seconds.
fn handshake(client: &mut UdpClient, server: &mut UdpServer) -> Option<SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut peer = None;
    while Instant::now() < deadline {
        match client.complete_handshake() {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::TimedOut => {}
            Err(_) => return None,
        }
        if let Ok(ServerEvent::Connected(addr)) = server.next_event() {
            peer = Some(addr);
        }
        if peer.is_some() && !client.connection().is_handshaking() {
            return peer;
        }
    }
    None
}

/// The server's events and the client's receive, in turns: each side
/// answers the other's request and takes in the other's response.
fn rounds(client: &mut UdpClient, server: &mut UdpServer) {
    let mut buf = [0u8; 64];
    for _ in 0..3 {
        let _ = server.next_event();
        let _ = client.recv(&mut buf);
    }
}

/// DTLS 1.3 and 1.2 inputs: requests both ways, a refusal, a close.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let ask = |side: u8, payload: &[u8], padding: u8| {
        let mut op = vec![side];
        put_short_field(&mut op, payload);
        op.push(padding);
        op
    };
    let mut seeds = Vec::new();
    for config in [0x0a, 0x0b, 0x02] {
        let mut seed = vec![4, config];
        seed.extend(ask(0, b"client", 4));
        seed.extend(ask(1, b"server", 4));
        seed.extend(ask(0, b"short", 1));
        seed.push(2);
        seeds.push(seed);
    }
    seeds
}
