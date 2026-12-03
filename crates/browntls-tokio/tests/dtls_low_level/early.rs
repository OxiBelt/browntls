//! 0-RTT with a ticket, admitted by hand through `dtls::Acceptor` on an
//! in-memory link, and post-handshake client authentication.

use std::io;
use std::sync::Arc;

use browntls_core::dtls::{Accepted, Acceptor, ClientConnection, ServerConnection, Settings};
use browntls_core::server::{PostHandshakeAuthStatus, WebPkiClientVerifier};
use browntls_core::version::TLS13;
use browntls_core::{ClientConfig, NamedGroup, ServerConfig};
use browntls_tokio::dtls::low_level::{ClientDriver, DtlsDriver, ServerDriver};
use tokio::time::{Instant, timeout};

use super::common::{Pki, localhost, provider};
use super::net::{self, Link};
use super::{LIMIT, handshake, sealer};

/// The most early data the server accepts.
const EARLY_MAX: u32 = 4096;

/// The address the tickets are bound to.
const PEER: &[u8] = b"in-memory client";

/// A client offering 0-RTT with an X25519 key share, which fits its first
/// ClientHello, and a cookie-sealing server with single-use tickets.
fn early_configs(pki: &Pki) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut provider = (*provider()).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let provider = Arc::new(provider);
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    client.enable_early_data = true;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    server.hello_retry_cookies = Some(sealer());
    server.max_early_data_size = EARLY_MAX;
    (Arc::new(client), Arc::new(server))
}

/// Admits the client on `link` through `acceptor`, answering cookie
/// requests, and returns its server driver. With `coalesce`, the first
/// datagram is given together with the one after it (early data).
async fn admit(
    acceptor: &Acceptor,
    mut link: Link,
    origin: Instant,
    coalesce: bool,
) -> ServerDriver<Link> {
    loop {
        let mut datagram = link.recv_raw().await;
        if coalesce {
            datagram.extend(link.recv_raw().await);
        }
        let mut out = Vec::new();
        let now = origin.elapsed();
        match acceptor.accept(&mut datagram, PEER, &mut out, now).unwrap() {
            Accepted::Retry => link.send_raw(out),
            Accepted::Connection(conn) => {
                return DtlsDriver::with_clock_origin(*conn, link, origin);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn early_data_with_a_ticket_reaches_the_server_apart_from_1rtt_data() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_config, server_config) = early_configs(&pki);
        let settings = Settings::default().with_early_data_without_cookie();
        let acceptor = Acceptor::new_with_settings(server_config, settings).unwrap();
        let origin = Instant::now();

        // A full handshake through the cookie exchange leaves a ticket.
        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        let err = client.send_early_data(b"no ticket").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        let (handshake, server) = tokio::join!(client.complete_handshake(), async {
            let mut server = admit(&acceptor, server_link, origin, false).await;
            server.complete_handshake().await.unwrap();
            server
        });
        handshake.unwrap();
        let mut server = server;
        assert!(!server.get_ref().1.skipped_cookie_exchange());
        assert_eq!(server.recv_early_data().await.unwrap(), None);
        server.send(b"ticket carrier").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"ticket carrier");
        assert!(client.get_ref().1.tls13_tickets_received() > 0);
        client.close().await.unwrap();
        assert!(server.recv().await.unwrap().is_none());

        for coalesce in [false, true] {
            // Resumption from the same address, with early data.
            let (client_link, server_link) = net::pair();
            let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
            let mut client = ClientDriver::new(conn, client_link);
            client.send_early_data(b"early").await.unwrap();
            let too_much = vec![0; EARLY_MAX as usize + 1];
            let err = client.send_early_data(&too_much).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(client.early_data_sent(), 5);
            if !coalesce {
                client.send_early_data(b"more").await.unwrap();
            }
            let mut server = admit(&acceptor, server_link, origin, coalesce).await;
            assert!(server.get_ref().1.skipped_cookie_exchange());
            // Early data comes first, as it arrives, before the handshake
            // completes: from the ClientHello's datagram when coalesced.
            let (handshake, early) = tokio::join!(client.complete_handshake(), async {
                let first = server.recv_early_data().await.unwrap();
                assert!(server.get_ref().1.is_handshaking());
                let second = if coalesce {
                    None
                } else {
                    server.recv_early_data().await.unwrap()
                };
                server.complete_handshake().await.unwrap();
                (first, second)
            });
            handshake.unwrap();
            assert_eq!(early.0.as_deref(), Some(&b"early"[..]));
            if !coalesce {
                assert_eq!(early.1.as_deref(), Some(&b"more"[..]));
            }
            assert!(client.is_early_data_accepted());
            let err = client.send_early_data(b"late").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(server.get_ref().1.is_early_data_accepted());
            assert_eq!(server.recv_early_data().await.unwrap(), None);
            client.send(b"1-RTT").await.unwrap();
            assert_eq!(server.recv().await.unwrap().unwrap(), b"1-RTT");
            client.close().await.unwrap();
            let err = client.send_early_data(b"closed").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(server.recv().await.unwrap().is_none());
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn early_data_left_unread_is_kept_in_the_parts() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_config, server_config) = early_configs(&pki);
        let settings = Settings::default().with_early_data_without_cookie();
        let acceptor = Acceptor::new_with_settings(server_config, settings).unwrap();
        let origin = Instant::now();
        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        let (done, server) = tokio::join!(client.complete_handshake(), async {
            let mut server = admit(&acceptor, server_link, origin, false).await;
            server.complete_handshake().await.unwrap();
            server
        });
        done.unwrap();
        let mut server = server;
        server.send(b"ticket").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"ticket");

        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(client_config, localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        client.send_early_data(b"kept").await.unwrap();
        let mut server = admit(&acceptor, server_link, origin, false).await;
        handshake(&mut client, &mut server).await;
        let parts = server.into_parts();
        assert_eq!(parts.early_data, vec![b"kept".to_vec()]);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_client_answers_post_handshake_authentication_while_receiving() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
                .build()
                .unwrap();
        let mut server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(pki.server_chain.clone(), pki.server_key())
            .unwrap();
        server_config.hello_retry_cookies = Some(sealer());
        server_config.request_client_auth_after_handshake = true;
        let mut client_config = pki.client_config_with_cert(&TLS13);
        client_config.enable_post_handshake_auth = true;
        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        let conn = ServerConnection::new(Arc::new(server_config), b"peer").unwrap();
        let mut server = ServerDriver::new(conn, server_link);
        handshake(&mut client, &mut server).await;
        assert!(server.get_ref().1.peer_certificates().is_none());
        // Queued through the connection; the next operation sends it.
        server.get_mut().1.request_client_auth().unwrap();
        server.send(b"who are you?").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"who are you?");
        assert_eq!(client.get_ref().1.post_handshake_auth_responses(), 1);
        client.send(b"me").await.unwrap();
        assert_eq!(server.recv().await.unwrap().unwrap(), b"me");
        assert_eq!(
            server.get_ref().1.post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated)
        );
        assert!(server.get_ref().1.peer_certificates().is_some());
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn unread_early_data_past_the_cap_fails_the_server_driver() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_config, server_config) = early_configs(&pki);
        let settings = Settings::default().with_early_data_without_cookie();
        let acceptor = Acceptor::new_with_settings(server_config, settings).unwrap();
        let origin = Instant::now();

        // A full handshake leaves a ticket.
        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(client_config.clone(), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        let (handshake, server) = tokio::join!(client.complete_handshake(), async {
            let mut server = admit(&acceptor, server_link, origin, false).await;
            server.complete_handshake().await.unwrap();
            server
        });
        handshake.unwrap();
        let mut server = server;
        server.send(b"ticket carrier").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"ticket carrier");
        client.close().await.unwrap();

        // 257 one-byte records of early data, which the server's handshake
        // reads without anyone taking them: the last one is past the cap.
        let (client_link, server_link) = net::pair();
        let conn = ClientConnection::new(client_config, localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_link);
        for _ in 0..257 {
            client.send_early_data(b"e").await.unwrap();
        }
        let mut server = admit(&acceptor, server_link, origin, false).await;
        let (handshake, failed) =
            tokio::join!(client.complete_handshake(), server.complete_handshake());
        let err = failed.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("too many unread"));
        // The close_notify sent in its place reaches the client, which may
        // have completed its handshake already (its Finished unread).
        match handshake {
            Ok(()) => assert!(client.recv().await.unwrap().is_none()),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted),
        }
        // The failure is terminal, also for the early data queued before.
        let err = server.recv_early_data().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(server.into_parts().early_data.len(), 256);
    })
    .await
    .unwrap();
}
