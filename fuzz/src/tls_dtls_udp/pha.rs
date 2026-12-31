//! Post-handshake client authentication through the blocking adapters:
//! `UdpServer::request_client_auth` and `ServerEvent::ClientAuthCompleted`,
//! with a `UdpClient` that answers while it reads.
//!
//! Checked properties: a request for an address that is not a connected
//! client fails with `NotConnected`; a request is accepted exactly when the
//! client offered post-handshake authentication and no request is still
//! unanswered, and a refused one leaves the connection usable; every
//! accepted request, made with `request_client_auth` or through
//! `connection_mut`, is reported once as `Authenticated` with the client's
//! certificate, and the client counts one answer per request; a server
//! that looks certificates up reports each query once and takes one answer
//! to it; nothing fails.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use browntls_core::dtls::{ServerEvent, UdpClient, UdpServer};
use browntls_core::revocation::RevocationResponse;
use browntls_core::server::PostHandshakeAuthStatus;

use super::{BUDGET, UNKNOWN, loopback, reached};
use crate::tls_dtls::setup;

/// Requests per input.
const MAX_ROUNDS: u8 = 3;

/// Header bit 0: RustCrypto; bit 1: the client does not offer; bits 2-3:
/// requests (at least one); bit 4: the first through `connection_mut`; bit
/// 5: the server looks each certificate up.
pub(super) fn exercise(header: u8) {
    let offer = header & 2 == 0;
    let rounds = (header >> 2 & 3).clamp(1, MAX_ROUNDS);
    let through_connection = header & 16 != 0;
    let lookup = header & 32 != 0;
    let (client_config, server_config) = setup::pha_configs(header & 1 != 0, offer, lookup);
    let mut server = UdpServer::new(server_config, loopback()).expect("server");
    server.set_read_timeout(Some(Duration::from_millis(10)));
    server.set_handshake_timeout(BUDGET);
    server.set_revocation_events(lookup);
    let remote = server.socket().local_addr().expect("address");
    let socket = loopback();
    socket.connect(remote).expect("connect");
    let local = socket.local_addr().expect("address");
    let thread = std::thread::spawn(move || {
        serve(
            &mut server,
            local,
            offer,
            rounds,
            (through_connection, lookup),
        );
    });
    let mut client =
        UdpClient::connect(client_config, setup::localhost(), socket).expect("PHA handshake");
    client.set_read_timeout(Some(BUDGET));
    let mut buffer = [0; 32];
    // The client answers each request while it waits for the reply.
    let replies = if offer { rounds } else { 1 };
    for round in 1..=replies {
        let len = client.recv(&mut buffer).expect("reply");
        assert_eq!(&buffer[..len], &[round]);
        let answered = if offer { u32::from(round) } else { 0 };
        assert_eq!(
            client.connection().post_handshake_auth_responses(),
            answered
        );
    }
    client.close().expect("close");
    thread.join().expect("server thread");
    // `reached` records per thread: here, once the server checked.
    if lookup {
        reached(if offer {
            "client auth lookup"
        } else {
            "client lookup in the handshake"
        });
    }
    reached(if offer {
        "client auth"
    } else {
        "client auth refused"
    });
}

/// The server's side: requests, outcomes and a reply after each.
fn serve(
    server: &mut UdpServer,
    peer: SocketAddr,
    offer: bool,
    rounds: u8,
    (through, lookup): (bool, bool),
) {
    let deadline = Instant::now() + BUDGET;
    let next = |server: &mut UdpServer| loop {
        assert!(Instant::now() < deadline, "PHA server deadline");
        match server.next_event() {
            Ok(event) => return event,
            Err(err) => assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}"),
        }
    };
    loop {
        match next(server) {
            ServerEvent::Connected(addr) => break assert_eq!(addr, peer),
            // A client that does not offer is looked up in the handshake.
            ServerEvent::RevocationPending(addr, query) if lookup && !offer => {
                assert_eq!(addr, peer);
                server
                    .resolve_peer_revocation(peer, query.id(), RevocationResponse::Der(vec![1]))
                    .expect("the handshake's query");
            }
            other => panic!("expected the handshake, got {other:?}"),
        }
    }
    let err = server.request_client_auth(UNKNOWN).expect_err("unknown");
    assert_eq!(err.kind(), ErrorKind::NotConnected);
    let conn = server.connection(peer).expect("connected");
    assert_eq!(conn.post_handshake_auth_offered(), offer);
    assert_eq!(conn.peer_certificates().is_none(), offer, "deferred");
    if !offer {
        let err = server.request_client_auth(peer).expect_err("not offered");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(
            server
                .connection(peer)
                .expect("usable")
                .post_handshake_auth_status(),
            None
        );
        server.send_to(&[1], peer).expect("reply");
    }
    for round in 1..=if offer { rounds } else { 0 } {
        if through && round == 1 {
            let conn = server.connection_mut(peer).expect("connected");
            conn.request_client_auth().expect("request");
        } else {
            server.request_client_auth(peer).expect("request");
        }
        // One at a time.
        let err = server.request_client_auth(peer).expect_err("pending");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // The first answer of every other round asks once more.
        let answers: &[u8] = match (lookup, round % 2) {
            (false, _) => &[],
            (true, 0) => &[2, 0],
            (true, _) => &[1],
        };
        for answer in answers {
            let ServerEvent::RevocationPending(addr, query) = next(server) else {
                panic!("expected a query");
            };
            assert_eq!(addr, peer);
            let conn = server.connection(peer).expect("connected");
            assert_eq!(
                conn.post_handshake_auth_status(),
                Some(PostHandshakeAuthStatus::Requested)
            );
            let mut resolve = |id| {
                server.resolve_peer_revocation(peer, id, RevocationResponse::Der(vec![*answer]))
            };
            let err = resolve(query.id().wrapping_add(1 << 20)).expect_err("another query");
            assert_eq!(err.kind(), ErrorKind::NotFound);
            resolve(query.id()).expect("the query");
            let err = resolve(query.id()).expect_err("answered");
            assert_eq!(err.kind(), ErrorKind::NotFound);
        }
        match next(server) {
            ServerEvent::ClientAuthCompleted(addr, status) => {
                assert_eq!(addr, peer);
                assert_eq!(status, PostHandshakeAuthStatus::Authenticated);
            }
            other => panic!("expected the outcome, got {other:?}"),
        }
        let conn = server.connection(peer).expect("connected");
        assert_eq!(
            conn.peer_certificates(),
            Some(crate::tls_conn::setup::Pki::get().client_chain.as_slice())
        );
        server.send_to(&[round], peer).expect("reply");
    }
    match next(server) {
        ServerEvent::Closed(addr) => assert_eq!(addr, peer),
        other => panic!("expected the close, got {other:?}"),
    }
}
