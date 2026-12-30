//! What a [`KtlsStream`] asks of its connection after the handover, against
//! the running kernel over loopback TCP: post-handshake client
//! authentication, exported authenticators (RFC 9261) and the response to a
//! heartbeat request sent before the handover.
//!
//! The tests are skipped without the `tls` module unless
//! `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(target_os = "linux", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use browntls_core::client::ClientConnectionData;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::heartbeat::HeartbeatMode;
use browntls_core::server::{PostHandshakeAuthStatus, ServerConnectionData};
use browntls_core::{
    ClientConfig, ClientConnection, ProtocolVersion, ServerConfig, ServerConnection,
    SupportedCipherSuite,
};
use browntls_ktls::KtlsStream;
use common::*;

type Client = KtlsStream<TcpStream, ClientConnectionData>;
type Server = KtlsStream<TcpStream, ServerConnectionData>;

/// One offloadable suite of each version.
fn suites() -> Vec<SupportedCipherSuite> {
    let mut suites = offloadable_suites();
    let tls12 = suites
        .iter()
        .position(|suite| suite.version().version == ProtocolVersion::TLSv1_2)
        .unwrap();
    let tls12 = suites.swap_remove(tls12);
    vec![tls13_suite(), tls12]
}

fn tls13_suite() -> SupportedCipherSuite {
    offloadable_suites()
        .into_iter()
        .find(|suite| suite.version().version == ProtocolVersion::TLSv1_3)
        .unwrap()
}

/// Loopback sockets whose blocked calls fail instead of hanging the test.
fn sockets() -> (TcpStream, TcpStream) {
    let (client, server) = tcp_pair();
    for tcp in [&client, &server] {
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(20)))
            .unwrap();
    }
    (client, server)
}

/// Both ends of a connection, handed over.
fn offloaded(client: ClientConfig, server: ServerConfig) -> (Client, Server) {
    let (client_tcp, server_tcp) = sockets();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let conn = ServerConnection::new(Arc::new(server)).unwrap();
            KtlsStream::new(conn, server_tcp).unwrap()
        });
        let conn = ClientConnection::new(Arc::new(client), localhost()).unwrap();
        let client = KtlsStream::new(conn, client_tcp).unwrap();
        (client, server.join().unwrap())
    })
}

/// Sends `data` one way; the receiver processes the control records before
/// it.
fn pass(from: &mut impl Write, to: &mut impl Read, data: &[u8]) {
    from.write_all(data).unwrap();
    assert_eq!(read_n(to, data.len()).unwrap(), data);
}

#[test]
fn a_server_asks_for_a_certificate_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suite = tls13_suite();
    let (mut client, mut server) = offloaded(
        pki.post_handshake_auth_client_config(suite),
        pki.deferred_client_auth_server_config(suite),
    );
    assert!(server.kernel_connection().post_handshake_auth_offered());
    let status = |server: &Server| server.kernel_connection().post_handshake_auth_status();
    assert_eq!(status(&server), None);

    server.request_client_auth().unwrap();
    assert_eq!(status(&server), Some(PostHandshakeAuthStatus::Requested));
    // One at a time; the refusal changes nothing.
    let err = server.request_client_auth().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(status(&server), Some(PostHandshakeAuthStatus::Requested));

    pass(&mut server, &mut client, b"who are you?");
    assert_eq!(
        client.kernel_connection().post_handshake_auth_responses(),
        1
    );
    pass(&mut client, &mut server, b"this is me");
    assert_eq!(
        status(&server),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    let expected = pki.client_certified_key();
    assert_eq!(
        server
            .kernel_connection()
            .common_state()
            .peer_certificates()
            .unwrap(),
        &expected.cert[..]
    );

    // Again, with key updates around it.
    client.refresh_traffic_keys().unwrap();
    server.request_client_auth().unwrap();
    server.refresh_traffic_keys().unwrap();
    pass(&mut server, &mut client, b"still you?");
    pass(&mut client, &mut server, b"yes");
    assert_eq!(
        client.kernel_connection().post_handshake_auth_responses(),
        2
    );
    assert_eq!(
        status(&server),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
}

#[test]
fn a_refused_request_leaves_the_stream_usable() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in suites() {
        // The client offers nothing (and TLS 1.2 has no such request).
        let (mut client, mut server) = offloaded(
            pki.client_config(suite),
            pki.deferred_client_auth_server_config(suite),
        );
        assert!(!server.kernel_connection().post_handshake_auth_offered());
        let err = server.request_client_auth().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData, "{suite:?}");
        pass(&mut server, &mut client, b"from the server");
        pass(&mut client, &mut server, b"from the client");
        server.send_close_notify().unwrap();
        assert_eq!(client.read(&mut [0; 8]).unwrap(), 0);
        // After our close_notify too the refusal is an error, no panic.
        server.request_client_auth().unwrap_err();
    }
}

#[test]
fn authenticators_are_exchanged_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let extensions = AuthenticatorRequestExtensions::default();
    let server_key = pki.server_certified_key();
    let client_key = pki.client_certified_key();
    for suite in suites() {
        let (mut client, mut server) = offloaded(
            pki.client_config(suite),
            pki.deferred_client_auth_server_config(suite),
        );

        let request = client.request_authenticator(b"one", &extensions).unwrap();
        pass(&mut client, &mut server, &request);
        let answer = server
            .authenticator(Some(&request), Some(&server_key))
            .unwrap();
        pass(&mut server, &mut client, &answer);
        let chain = client
            .validate_authenticator(Some(&request), &answer)
            .unwrap();
        assert_eq!(chain.unwrap(), server_key.cert);

        let request = server.request_authenticator(b"two", &extensions).unwrap();
        pass(&mut server, &mut client, &request);
        let answer = client.authenticator(&request, Some(&client_key)).unwrap();
        pass(&mut client, &mut server, &answer);
        let mut damaged = answer.clone();
        *damaged.last_mut().unwrap() ^= 1;
        server
            .validate_authenticator(&request, &damaged)
            .unwrap_err();
        let chain = server.validate_authenticator(&request, &answer).unwrap();
        assert_eq!(chain.unwrap(), client_key.cert);

        // Unasked, and still the same exporter after a key update.
        if suite == tls13_suite() {
            client.refresh_traffic_keys().unwrap();
            pass(&mut client, &mut server, b"new keys");
        }
        let spontaneous = server.authenticator(None, Some(&server_key)).unwrap();
        pass(&mut server, &mut client, &spontaneous);
        let chain = client.validate_authenticator(None, &spontaneous).unwrap();
        assert_eq!(chain.unwrap(), server_key.cert);
        assert_eq!(
            client
                .kernel_connection()
                .tls_exporter_channel_binding()
                .unwrap(),
            server
                .kernel_connection()
                .tls_exporter_channel_binding()
                .unwrap()
        );
    }
}

/// A stream cut short fails the authenticators, although the connection
/// itself knows nothing of the socket.
#[test]
fn a_failed_stream_takes_no_authenticators() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suite = tls13_suite();
    let extensions = AuthenticatorRequestExtensions::default();
    let key = pki.server_certified_key();
    let (mut client, mut server) = offloaded(
        pki.client_config(suite),
        pki.deferred_client_auth_server_config(suite),
    );
    let request = client.request_authenticator(b"one", &extensions).unwrap();
    let answer = server.authenticator(Some(&request), Some(&key)).unwrap();
    let asked = server.request_authenticator(b"two", &extensions).unwrap();
    server.get_ref().shutdown(Shutdown::Both).unwrap();
    let err = client.read(&mut [0; 8]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    client
        .validate_authenticator(Some(&request), &answer)
        .unwrap_err();
    client
        .request_authenticator(b"three", &extensions)
        .unwrap_err();
    client.authenticator(&asked, None).unwrap_err();
}

/// The client sends a heartbeat request as its last record from userspace;
/// the response comes through the kernel.
#[test]
fn a_heartbeat_response_arrives_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    for suite in suites() {
        let mut client = pki.client_config(suite);
        let mut server = pki.server_config(suite);
        client.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
        server.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
        let (mut client_tcp, server_tcp) = sockets();
        let (mut client, mut server) = std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let conn = ServerConnection::new(Arc::new(server)).unwrap();
                KtlsStream::new(conn, server_tcp).unwrap()
            });
            let mut conn = ClientConnection::new(Arc::new(client), localhost()).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut client_tcp).unwrap();
            }
            conn.send_heartbeat_request(b"are you there?", 16).unwrap();
            let client = KtlsStream::new(conn, client_tcp).unwrap();
            (client, server.join().unwrap())
        });
        assert_eq!(client.take_heartbeat_response(), None);
        // The server answers while it reads; the answer precedes its data.
        pass(&mut client, &mut server, b"ping");
        pass(&mut server, &mut client, b"pong");
        assert_eq!(
            client.take_heartbeat_response().as_deref(),
            Some(&b"are you there?"[..]),
            "{suite:?}"
        );
        assert_eq!(client.take_heartbeat_response(), None);
        assert_eq!(server.take_heartbeat_response(), None);
    }
}
