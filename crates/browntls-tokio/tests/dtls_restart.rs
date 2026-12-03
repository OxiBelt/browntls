//! Loopback coverage of a client restarted on a connected address (RFC 9147
//! §5.11), connection ID updates and rotation (RFC 9147 §9), `path_drop` on a
//! replaced socket (RFC 9853 §5.2), the session accessors and DTLS 1.2
//! resumption through the Tokio DTLS adapters.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{ConnectionIdPolicy, ConnectionIdUsage, Settings, Versions};
use browntls_core::{HandshakeKind, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::Pki;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

const DEADLINE: Duration = Duration::from_secs(20);

fn config(pki: &Pki, version: &'static SupportedProtocolVersion) -> ServerConfig {
    let mut config = pki.server_config_with_client_auth(version);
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
    config
}

fn cid_settings(versions: Versions) -> Settings {
    Settings::default()
        .with_versions(versions)
        .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap())
}

async fn connected_socket(local: SocketAddr, remote: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind(local).await.unwrap();
    socket.connect(remote).await.unwrap();
    socket
}

async fn echo(client: &mut UdpClient, data: &[u8]) {
    client.send(data).await.unwrap();
    let mut buf = [0; 64];
    assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(data.len()));
    assert_eq!(&buf[..data.len()], data);
}

/// Echoes and logs the events until a peer closes.
async fn serve(server: &mut UdpServer) -> Vec<String> {
    let mut log = Vec::new();
    loop {
        match server.next_event().await.unwrap() {
            ServerEvent::Connected(peer) => {
                assert!(server.connection(peer).is_some());
                log.push("connected".to_string());
            }
            ServerEvent::Received(peer, data) => {
                server.send_to(&data, peer).await.unwrap();
                log.push(String::from_utf8(data).unwrap());
            }
            ServerEvent::Failed(_, err) => {
                assert!(err.to_string().contains("replaced"), "{err}");
                log.push("replaced".to_string());
            }
            ServerEvent::Closed(_) => {
                log.push("closed".to_string());
                return log;
            }
            other => panic!("{other:?}"),
        }
    }
}

async fn restart(version: &'static SupportedProtocolVersion, settings: Settings) {
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let mut server =
        UdpServer::new_with_settings(Arc::new(config(&pki, version)), socket, settings.clone())
            .unwrap();
    let client_config = Arc::new(pki.client_config_with_cert(version));
    let clients = async {
        let socket = connected_socket("127.0.0.1:0".parse().unwrap(), remote).await;
        let local = socket.local_addr().unwrap();
        let mut first = UdpClient::new_with_settings(
            client_config.clone(),
            common::localhost(),
            socket,
            settings.clone(),
        )
        .unwrap();
        echo(&mut first, b"first").await;
        // The client restarts on the same address and port, without
        // closing.
        drop(first);
        let mut second = UdpClient::new_with_settings(
            client_config.clone(),
            common::localhost(),
            connected_socket(local, remote).await,
            settings.clone(),
        )
        .unwrap();
        echo(&mut second, b"second").await;
        second.close().await.unwrap();
    };
    let (log, ()) = timeout(DEADLINE, async {
        tokio::join!(serve(&mut server), clients)
    })
    .await
    .unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "first",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
}

#[tokio::test]
async fn a_restarted_client_replaces_its_association_on_the_event_server() {
    use browntls_core::version::TLS13;
    restart(&TLS13, Settings::default()).await;
    restart(&TLS13, cid_settings(Versions::V1_3)).await;
}

#[cfg(feature = "tls12")]
#[tokio::test]
async fn a_restarted_dtls12_client_replaces_its_association_on_the_event_server() {
    use browntls_core::version::TLS12;
    restart(&TLS12, Settings::default().with_versions(Versions::V1_2)).await;
    restart(&TLS12, cid_settings(Versions::V1_2)).await;
}

/// Someone who sends and receives at `socket`'s address starts a handshake
/// there, up to the server's ServerHello, and leaves it unfinished.
async fn intrude(config: Arc<browntls_core::ClientConfig>, socket: &UdpSocket) {
    let start = std::time::Instant::now();
    let mut intruder =
        browntls_core::dtls::ClientConnection::new(config, common::localhost()).unwrap();
    let mut buf = vec![0; 65_535];
    for expected in ["a HelloRetryRequest", "the ServerHello of a new handshake"] {
        let mut out = Vec::new();
        while intruder.write_datagram(&mut out, start.elapsed()).unwrap() {
            socket.send(&out).await.unwrap();
            out.clear();
        }
        // The next unprotected handshake message for this address.
        let len = loop {
            let len = socket.recv(&mut buf).await.unwrap();
            if buf[0] == 22 && len > 13 && buf[13] == 2 {
                break len;
            }
        };
        intruder
            .read_datagram(&mut buf[..len], start.elapsed())
            .expect(expected);
    }
    // The rest of that flight is not for whoever reads here next.
    while timeout(Duration::from_millis(100), socket.recv(&mut buf))
        .await
        .is_ok()
    {}
}

#[tokio::test]
async fn a_pending_restart_does_not_lock_out_another_one() {
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let mut server = UdpServer::new(Arc::new(config(&pki, &TLS13)), socket).unwrap();
    let client_config = Arc::new(pki.client_config_with_cert(&TLS13));
    let clients = async {
        let socket = connected_socket("127.0.0.1:0".parse().unwrap(), remote).await;
        let local = socket.local_addr().unwrap();
        let mut first = UdpClient::new(client_config.clone(), common::localhost(), socket).unwrap();
        echo(&mut first, b"first").await;
        drop(first);
        // A handshake from the client's address holds the association's
        // one place for a restart, unfinished.
        let socket = connected_socket(local, remote).await;
        intrude(client_config.clone(), &socket).await;
        drop(socket);
        // The client restarts there all the same: its ClientHello, with
        // another random, takes that place once its cookie comes back.
        let mut second = UdpClient::new(
            client_config.clone(),
            common::localhost(),
            connected_socket(local, remote).await,
        )
        .unwrap();
        echo(&mut second, b"second").await;
        second.close().await.unwrap();
    };
    let (log, ()) = timeout(DEADLINE, async {
        tokio::join!(serve(&mut server), clients)
    })
    .await
    .unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "first",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

#[tokio::test]
async fn a_forged_plaintext_alert_does_not_end_a_restart() {
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let mut server = UdpServer::new(Arc::new(config(&pki, &TLS13)), socket).unwrap();
    let client_config = Arc::new(pki.client_config_with_cert(&TLS13));
    let clients = async {
        let socket = connected_socket("127.0.0.1:0".parse().unwrap(), remote).await;
        let local = socket.local_addr().unwrap();
        let mut first = UdpClient::new(client_config.clone(), common::localhost(), socket).unwrap();
        echo(&mut first, b"first").await;
        drop(first);
        // The client restarts on its address, driven by hand up to its
        // second ClientHello, after which an off-path attacker who knows
        // the address forges an unprotected fatal alert from it.
        let socket = connected_socket(local, remote).await;
        let start = std::time::Instant::now();
        let mut conn =
            browntls_core::dtls::ClientConnection::new(client_config.clone(), common::localhost())
                .unwrap();
        let mut buf = vec![0; 65_535];
        let mut out = Vec::new();
        while conn.write_datagram(&mut out, start.elapsed()).unwrap() {
            socket.send(&out).await.unwrap();
            out.clear();
        }
        let len = loop {
            let len = socket.recv(&mut buf).await.unwrap();
            if buf[0] == 22 && len > 13 && buf[13] == 2 {
                break len;
            }
        };
        conn.read_datagram(&mut buf[..len], start.elapsed())
            .unwrap();
        while conn.write_datagram(&mut out, start.elapsed()).unwrap() {
            socket.send(&out).await.unwrap();
            out.clear();
        }
        // handshake_failure, at epoch 0.
        let alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40];
        socket.send(&alert).await.unwrap();
        // The restarted handshake carries on, and replaces the association.
        let mut second = UdpClient::from_connection(conn, socket).unwrap();
        echo(&mut second, b"second").await;
        second.close().await.unwrap();
    };
    let (log, ()) = timeout(DEADLINE, async {
        tokio::join!(serve(&mut server), clients)
    })
    .await
    .unwrap();
    assert_eq!(
        log,
        [
            "connected",
            "first",
            "replaced",
            "connected",
            "second",
            "closed"
        ]
    );
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

#[tokio::test]
async fn a_restarted_client_ends_the_old_session_and_gets_a_new_one() {
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let (mut listener, driver) = UdpListener::new(
        Arc::new(config(&pki, &TLS13)),
        socket,
        SessionLimits::default(),
    )
    .unwrap();
    let client_config = Arc::new(pki.client_config_with_cert(&TLS13));
    let application = async {
        let socket = connected_socket("127.0.0.1:0".parse().unwrap(), remote).await;
        let local = socket.local_addr().unwrap();
        let mut first = UdpClient::new(client_config.clone(), common::localhost(), socket).unwrap();
        let (handshake, accepted) = tokio::join!(first.complete_handshake(), listener.accept());
        handshake.unwrap();
        let mut old = accepted.unwrap();
        first.send(b"first").await.unwrap();
        assert_eq!(old.recv().await.unwrap().unwrap(), b"first");
        drop(first);
        let mut second = UdpClient::new(
            client_config.clone(),
            common::localhost(),
            connected_socket(local, remote).await,
        )
        .unwrap();
        let (handshake, accepted) = tokio::join!(second.complete_handshake(), listener.accept());
        handshake.unwrap();
        let mut new = accepted.unwrap();
        assert_eq!(new.original_peer_addr(), local);
        let err = old.recv().await.unwrap_err();
        assert!(err.to_string().contains("replaced"), "{err}");
        assert!(old.send(b"stale").await.is_err());
        second.send(b"second").await.unwrap();
        assert_eq!(new.recv().await.unwrap().unwrap(), b"second");
        new.send(b"answer").await.unwrap();
        let mut buf = [0; 16];
        assert_eq!(second.recv(&mut buf).await.unwrap(), Recv::Data(6));
        drop((old, new, listener));
    };
    timeout(DEADLINE, async {
        let (result, ()) = tokio::join!(driver.run(), application);
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connection_ids_update_and_rotate_through_the_client_and_event_server() {
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let settings = cid_settings(Versions::V1_3);
    let mut server =
        UdpServer::new_with_settings(Arc::new(config(&pki, &TLS13)), socket, settings.clone())
            .unwrap();
    let mut client = UdpClient::new_with_settings(
        Arc::new(pki.client_config_with_cert(&TLS13)),
        common::localhost(),
        connected_socket("127.0.0.1:0".parse().unwrap(), remote).await,
        settings,
    )
    .unwrap();
    let peer = client.socket().local_addr().unwrap();
    let application = async {
        // No CID update before the handshake.
        assert!(client.rotate_outbound_connection_id().is_err());
        client.request_connection_ids(2).await.unwrap();
        echo(&mut client, b"requested").await;
        assert_eq!(client.connection().spare_outbound_connection_ids(), 2);
        let used = client
            .connection()
            .outbound_connection_id()
            .unwrap()
            .to_vec();
        assert!(client.rotate_outbound_connection_id().unwrap());
        assert_ne!(client.connection().outbound_connection_id().unwrap(), used);
        // The server routes the spare CID to the same association.
        echo(&mut client, b"rotated").await;
        assert_eq!(
            client
                .issue_connection_ids(2, ConnectionIdUsage::Spare)
                .await
                .unwrap(),
            2
        );
        assert!(
            client
                .issue_connection_ids(1, ConnectionIdUsage::Spare)
                .await
                .is_err(),
            "one update at a time"
        );
        echo(&mut client, b"issued").await;
        client.set_mtu(1000).unwrap();
        assert_eq!(client.connection().mtu(), 1000);
        assert_eq!(
            client.set_mtu(100).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        client.close().await.unwrap();
    };
    let serving = async {
        let mut log = Vec::new();
        loop {
            match server.next_event().await.unwrap() {
                ServerEvent::Connected(_) => {}
                ServerEvent::Received(from, data) => {
                    assert_eq!(from, peer);
                    if data == b"issued" {
                        let conn = server.connection(peer).unwrap();
                        assert_eq!(conn.spare_outbound_connection_ids(), 2);
                    }
                    server.send_to(&data, from).await.unwrap();
                    log.push(String::from_utf8(data).unwrap());
                }
                ServerEvent::Closed(_) => return log,
                other => panic!("{other:?}"),
            }
        }
    };
    let (log, ()) = timeout(DEADLINE, async { tokio::join!(serving, application) })
        .await
        .unwrap();
    assert_eq!(log, ["requested", "rotated", "issued"]);
}

#[tokio::test]
async fn sessions_reach_parameters_exporters_the_mtu_and_connection_ids() {
    use browntls_core::dtls::rrc::Selection;
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let settings = cid_settings(Versions::V1_3);
    let (mut listener, driver) = UdpListener::new_with_settings(
        Arc::new(config(&pki, &TLS13)),
        socket,
        settings.clone(),
        Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    let mut client = UdpClient::new_with_settings(
        Arc::new(pki.client_config_with_cert(&TLS13)),
        common::localhost(),
        connected_socket("127.0.0.1:0".parse().unwrap(), remote).await,
        settings,
    )
    .unwrap();
    let application = async {
        let (handshake, accepted) = tokio::join!(client.complete_handshake(), listener.accept());
        handshake.unwrap();
        let mut session = accepted.unwrap();
        let parameters = session.parameters().await.unwrap();
        assert_eq!(parameters.protocol_version, Some(ProtocolVersion::DTLSv1_3));
        assert_eq!(
            parameters.cipher_suite,
            client.connection().negotiated_cipher_suite()
        );
        assert_eq!(
            parameters.handshake_kind,
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(parameters.server_name.as_deref(), Some("localhost"));
        assert_eq!(parameters.alpn_protocol, None);
        assert!(parameters.peer_certificates.is_some());
        assert_eq!(parameters.mtu, 1200);
        assert_eq!(
            parameters.outbound_connection_id.as_deref(),
            client.connection().local_connection_ids().next()
        );
        let exported = session
            .export_keying_material(32, b"EXPORTER-test", Some(b"context"))
            .await
            .unwrap();
        let expected = client
            .connection()
            .export_keying_material([0; 32], b"EXPORTER-test", Some(b"context"))
            .unwrap();
        assert_eq!(exported, expected);
        assert_eq!(
            session
                .export_keying_material(65_536, b"label", None)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        session.set_mtu(1000).await.unwrap();
        assert_eq!(
            session.set_mtu(100).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(session.parameters().await.unwrap().mtu, 1000);

        // CIDs both ways, through the session.
        assert!(!session.rotate_outbound_connection_id().await.unwrap());
        assert_eq!(
            session
                .issue_connection_ids(2, ConnectionIdUsage::Spare)
                .await
                .unwrap(),
            2
        );
        session.request_connection_ids(1).await.unwrap();
        session.send(b"ids").await.unwrap();
        let mut buf = [0; 16];
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(3));
        assert_eq!(client.connection().spare_outbound_connection_ids(), 2);
        client.send(b"answered").await.unwrap();
        assert_eq!(session.recv().await.unwrap().unwrap(), b"answered");
        let parameters = session.parameters().await.unwrap();
        assert_eq!(parameters.spare_outbound_connection_ids, 1);
        let used = parameters.outbound_connection_id.unwrap();
        assert!(session.rotate_outbound_connection_id().await.unwrap());
        let rotated = session.parameters().await.unwrap();
        assert_ne!(rotated.outbound_connection_id.unwrap(), used);
        session.send(b"rotated").await.unwrap();
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(7));
        session.close().await.unwrap();
        assert!(session.parameters().await.is_err());
        drop((session, listener));
    };
    timeout(DEADLINE, async {
        let (result, ()) = tokio::join!(driver.run(), application);
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_replaced_socket_answers_old_path_probes_with_path_drop() {
    use browntls_core::dtls::rrc::Selection;
    use browntls_core::version::TLS13;
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = socket.local_addr().unwrap();
    let settings = cid_settings(Versions::V1_3);
    let mut server =
        UdpServer::new_with_settings(Arc::new(config(&pki, &TLS13)), socket, settings.clone())
            .unwrap();
    server.set_path_selection(Selection::Enhanced);
    let mut client = UdpClient::new_with_settings(
        Arc::new(pki.client_config_with_cert(&TLS13)),
        common::localhost(),
        connected_socket("127.0.0.1:0".parse().unwrap(), remote).await,
        settings,
    )
    .unwrap();
    let admitted = client.socket().local_addr().unwrap();
    let application = async {
        echo(&mut client, b"ids").await;
        assert_eq!(client.connection().spare_outbound_connection_ids(), 1);
        let used = client
            .connection()
            .outbound_connection_id()
            .unwrap()
            .to_vec();
        let replacement = connected_socket("127.0.0.1:0".parse().unwrap(), remote).await;
        drop(client.replace_socket(replacement).unwrap());
        assert_ne!(client.connection().outbound_connection_id().unwrap(), used);
        let moved = Instant::now();
        client.send(b"moved").await.unwrap();
        let mut buf = [0; 16];
        assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(9));
        assert_eq!(&buf[..9], b"validated");
        // Without path_drop the server waits a second on the old path.
        assert!(
            moved.elapsed() < Duration::from_millis(900),
            "{:?}",
            moved.elapsed()
        );
        client.close().await.unwrap();
    };
    let serving = async {
        loop {
            match server.next_event().await.unwrap() {
                ServerEvent::Connected(peer) => {
                    let conn = server.connection_mut(peer).unwrap();
                    conn.issue_connection_ids(1, ConnectionIdUsage::Spare)
                        .unwrap();
                }
                ServerEvent::Received(peer, data) => server.send_to(&data, peer).await.unwrap(),
                ServerEvent::PeerAddressChanged(peer, _) => {
                    assert_eq!(peer, admitted);
                    server.send_to(b"validated", peer).await.unwrap();
                }
                ServerEvent::Closed(_) => return,
                other => panic!("{other:?}"),
            }
        }
    };
    timeout(DEADLINE, async { tokio::join!(serving, application) })
        .await
        .unwrap();
}

#[cfg(feature = "tls12")]
#[tokio::test]
async fn dtls12_session_ids_and_tickets_resume_over_the_tokio_adapters() {
    use browntls_core::version::TLS12;
    for tickets in [false, true] {
        let pki = Pki::new();
        let mut server_config = config(&pki, &TLS12);
        server_config.enable_dtls12_resumption().unwrap();
        if tickets {
            #[cfg(feature = "native")]
            let ticketer = Arc::new(
                browntls_core::ticketer::TicketRotator::new(3600, || {
                    Ok(Box::new(
                        browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
                    ))
                })
                .unwrap(),
            );
            #[cfg(not(feature = "native"))]
            let ticketer = browntls_core::crypto::rustcrypto::Ticketer::new().unwrap();
            server_config.dtls12_ticketer = ticketer;
            server_config.session_storage =
                Arc::new(browntls_core::server::NoServerSessionStorage {});
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = socket.local_addr().unwrap();
        let mut server =
            UdpServer::new_with_versions(Arc::new(server_config), socket, Versions::V1_2).unwrap();
        let client_config = Arc::new(pki.client_config_with_cert(&TLS12));
        for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut client = UdpClient::new_with_versions(
                client_config.clone(),
                common::localhost(),
                connected_socket("127.0.0.1:0".parse().unwrap(), remote).await,
                Versions::V1_2,
            )
            .unwrap();
            let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
            handshake.unwrap();
            let ServerEvent::Connected(peer) = event.unwrap() else {
                panic!("expected a connection");
            };
            let conn = server.connection(peer).unwrap();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
            assert_eq!(conn.handshake_kind(), Some(expected));
            assert_eq!(client.connection().handshake_kind(), Some(expected));
            // A resumed session keeps the client's identity.
            assert!(conn.peer_certificates().is_some());
            let (closed, event) = tokio::join!(client.close(), server.next_event());
            closed.unwrap();
            assert!(matches!(event.unwrap(), ServerEvent::Closed(_)));
        }
    }
}
