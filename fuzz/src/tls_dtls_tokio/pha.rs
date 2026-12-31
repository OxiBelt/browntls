//! Post-handshake client authentication through the Tokio adapters: the
//! event server's `request_client_auth` and `ClientAuthCompleted`, and the
//! session handle's `request_client_auth`, `client_auth_completed` and
//! `client_auth_status`, with clients that answer while they receive.
//!
//! Checked properties: a request for an address that is not an established
//! peer fails with `NotConnected`; a request is accepted exactly when the
//! client offered post-handshake authentication and no request is still
//! unanswered, and a refused one leaves the association usable; every
//! accepted request is reported once as `Authenticated` (by the event
//! server with the client's certificate), and the client counts one answer
//! per request; a session's outcome wait consumes nothing when cancelled
//! and fails once the session is closed; a server that looks certificates
//! up reports each outcome after its lookup. The same associations exchange
//! exported authenticators first (see [`exported`]).

use std::io;
use std::sync::atomic::Ordering;

use browntls_core::ServerConfig;
use browntls_core::server::PostHandshakeAuthStatus;
use browntls_tokio::dtls::{Recv, SessionLimits, UdpListener};

use super::*;
use crate::tls_dtls_tokio::{exported, lookup};

/// Requests per association.
const MAX_ROUNDS: usize = 3;

/// `flags` bit 0: RustCrypto; bit 4: the client does not offer; bit 3:
/// the exported authenticators (see [`exported`]) are tampered with; bit
/// 1: live OCSP lookups of the certificates (see [`lookup`]).
/// `constructor` (modulo [`MAX_ROUNDS`]) adds requests to the first.
pub(super) async fn exercise(constructor: usize, flags: u8) {
    let offer = flags & 0x10 == 0;
    let rustcrypto = flags & 1 != 0;
    let tamper = flags & 8 != 0;
    let lookup = flags & 2 != 0;
    let rounds = 1 + constructor % MAX_ROUNDS;
    let (config, server_config) = setup::pha_configs(rustcrypto, offer, lookup);
    // Keep idle checks about application records rather than tickets.
    let mut server_config = (*server_config).clone();
    server_config.send_tls13_tickets = 0;
    let server_config = Arc::new(server_config);
    let ea = (rustcrypto, tamper);
    let options = Options {
        offer,
        rounds,
        lookup,
    };
    event_server(config.clone(), server_config.clone(), options, ea).await;
    session_handles(config, server_config, options, ea).await;
    if lookup {
        lookup::client(rustcrypto).await;
    }
}

#[derive(Clone, Copy)]
struct Options {
    offer: bool,
    rounds: usize,
    lookup: bool,
}

async fn event_server(
    config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    Options {
        offer,
        rounds,
        lookup,
    }: Options,
    (rustcrypto, tamper): (bool, bool),
) {
    let mut server = UdpServer::new(server_config, socket().await).expect("event server");
    server.set_read_timeout(Some(LIMIT));
    let (fetcher, fetches) = lookup::fetcher();
    if lookup {
        server.set_revocation_fetcher(fetcher);
    }
    let transport = connected_socket(server.socket().local_addr().unwrap()).await;
    let peer = transport.local_addr().unwrap();
    let mut client = UdpClient::new(config, setup::localhost(), transport).expect("client");
    client.set_timeout(Some(LIMIT));
    let (handshake, event) = together(client.complete_handshake(), server.next_event()).await;
    handshake.expect("PHA handshake");
    connected(event.unwrap(), peer);
    let unknown = SocketAddr::from(([127, 0, 0, 1], 0));
    assert_eq!(
        bounded(server.request_client_auth(unknown))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotConnected
    );
    let conn = server.connection_mut(peer).unwrap();
    exported::with_event_server(&mut client, conn, rustcrypto, tamper).await;
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.post_handshake_auth_offered(), offer);
    assert_eq!(conn.peer_certificates().is_none(), offer, "deferred");
    if !offer {
        assert_eq!(
            bounded(server.request_client_auth(peer))
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        exchange(&mut client, &mut server, peer).await;
        reached("event server auth refused");
        return;
    }
    for round in 1..=rounds {
        bounded(server.request_client_auth(peer)).await.unwrap();
        assert_eq!(
            bounded(server.request_client_auth(peer))
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
        let mut buf = [0; 8];
        let (received, event) = together(client.recv(&mut buf), async {
            let event = server.next_event().await.unwrap();
            server.send_to(b"reply", peer).await.unwrap();
            event
        })
        .await;
        assert_eq!(received.unwrap(), Recv::Data(5));
        assert!(matches!(
            event,
            ServerEvent::ClientAuthCompleted(addr, PostHandshakeAuthStatus::Authenticated)
                if addr == peer
        ));
        assert_eq!(
            server.connection(peer).unwrap().peer_certificates(),
            Some(crate::tls_conn::setup::Pki::get().client_chain.as_slice())
        );
        assert_eq!(
            client.connection().post_handshake_auth_responses(),
            u32::try_from(round).unwrap()
        );
    }
    exchange(&mut client, &mut server, peer).await;
    looked_up(lookup, rounds, &fetches);
    reached("event server auth");
}

/// Whether the server fetched for each of `rounds`, or never.
fn looked_up(lookup: bool, rounds: usize, fetches: &lookup::Fetches) {
    let fetches = usize::from(fetches.load(Ordering::SeqCst));
    if lookup {
        assert!(fetches >= rounds, "{fetches} fetches");
        reached("client auth lookup");
    } else {
        assert_eq!(fetches, 0);
    }
}

/// Application data still flows both ways.
async fn exchange(client: &mut UdpClient, server: &mut UdpServer, peer: SocketAddr) {
    bounded(client.send(b"after")).await.unwrap();
    assert!(matches!(
        bounded(server.next_event()).await.unwrap(),
        ServerEvent::Received(addr, data) if addr == peer && data == b"after"
    ));
    bounded(server.send_to(b"back", peer)).await.unwrap();
    assert_eq!(
        bounded(client.recv(&mut [0; 8])).await.unwrap(),
        Recv::Data(4)
    );
}

async fn session_handles(
    config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    Options {
        offer,
        rounds,
        lookup,
    }: Options,
    (rustcrypto, tamper): (bool, bool),
) {
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let limits = SessionLimits {
        max_sessions: 1,
        accept_queue: 1,
        receive_queue: 2,
        command_queue: 1,
    };
    let (mut listener, driver) =
        UdpListener::new(server_config, transport, limits).expect("listener");
    let (fetcher, fetches) = lookup::fetcher();
    if lookup {
        listener.set_revocation_fetcher(fetcher);
    }
    let mut client = UdpClient::new(
        config,
        setup::localhost(),
        connected_socket(server_addr).await,
    )
    .expect("client");
    client.set_timeout(Some(LIMIT));
    let mut driver = Box::pin(driver.run());
    sessions::drive(driver.as_mut(), async {
        let (handshake, accepted) = together(client.complete_handshake(), listener.accept()).await;
        handshake.expect("PHA session handshake");
        let mut session = accepted.expect("session");
        drop(listener);
        exported::with_session(&mut client, &session, rustcrypto, tamper).await;
        assert_eq!(session.client_auth_status(), None);
        if !offer {
            assert_eq!(
                bounded(session.request_client_auth())
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
            bounded(session.send(b"open")).await.unwrap();
            assert_eq!(
                bounded(client.recv(&mut [0; 8])).await.unwrap(),
                Recv::Data(4)
            );
            assert_eq!(session.client_auth_status(), None);
            reached("session auth refused");
        }
        for round in 1..=if offer { rounds } else { 0 } {
            // Nothing completed yet: a cancelled wait consumes nothing.
            cancel_pending(session.client_auth_completed()).await;
            bounded(session.request_client_auth()).await.unwrap();
            let mut buf = [0; 8];
            let (received, status) = together(client.recv(&mut buf), async {
                let status = session.client_auth_completed().await.unwrap();
                session.send(b"reply").await.unwrap();
                status
            })
            .await;
            assert_eq!(received.unwrap(), Recv::Data(5));
            assert_eq!(status, PostHandshakeAuthStatus::Authenticated);
            assert_eq!(
                session.client_auth_status(),
                Some(PostHandshakeAuthStatus::Authenticated)
            );
            assert_eq!(
                client.connection().post_handshake_auth_responses(),
                u32::try_from(round).unwrap()
            );
            reached("session auth");
        }
        if offer {
            looked_up(lookup, rounds, &fetches);
        }
        bounded(session.close()).await.unwrap();
        let closed: io::Result<_> = bounded(session.client_auth_completed()).await;
        assert_eq!(closed.unwrap_err().kind(), ErrorKind::NotConnected);
        assert_eq!(
            bounded(session.request_client_auth())
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotConnected
        );
    })
    .await;
    bounded(driver).await.expect("driver shutdown");
}
