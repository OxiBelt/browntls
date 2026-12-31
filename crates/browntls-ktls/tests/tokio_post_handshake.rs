//! What an [`AsyncKtlsStream`] asks of its connection after the handover,
//! against the running kernel over loopback TCP: post-handshake client
//! authentication, exported authenticators (RFC 9261) and the response to a
//! heartbeat request sent before the handover. A request on a full socket is
//! tested in `src/backpressure_tests.rs`.
//!
//! The tests are skipped without the `tls` module unless
//! `BROWNTLS_KTLS_REQUIRED=1`.

#![cfg(all(
    target_os = "linux",
    feature = "tokio",
    any(feature = "native", feature = "rustcrypto")
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::client::ClientConnectionData;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::heartbeat::HeartbeatMode;
use browntls_core::server::{PostHandshakeAuthStatus, ServerConnectionData};
use browntls_core::{ClientConfig, ProtocolVersion, ServerConfig, SupportedCipherSuite};
use browntls_ktls::AsyncKtlsStream;
use browntls_tokio::{TlsAcceptor, TlsConnector};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

type Client = AsyncKtlsStream<ClientConnectionData>;
type Server = AsyncKtlsStream<ServerConnectionData>;

const LIMIT: Duration = Duration::from_secs(60);

fn tls13_suite() -> SupportedCipherSuite {
    offloadable_suites()
        .into_iter()
        .find(|suite| suite.version().version == ProtocolVersion::TLSv1_3)
        .unwrap()
}

fn to_tokio(tcp: std::net::TcpStream) -> TcpStream {
    tcp.set_nonblocking(true).unwrap();
    TcpStream::from_std(tcp).unwrap()
}

/// Both ends of a connection, handed over. The client sends a heartbeat
/// request with `heartbeat` before its handover.
async fn offloaded(
    client: ClientConfig,
    server: ServerConfig,
    heartbeat: Option<&[u8]>,
) -> (Client, Server) {
    let (client_tcp, server_tcp) = tcp_pair();
    let client = async {
        let mut tls = TlsConnector::from(Arc::new(client))
            .connect(localhost(), to_tokio(client_tcp))
            .await
            .unwrap();
        if let Some(payload) = heartbeat {
            let (_, conn) = tls.get_mut();
            conn.send_heartbeat_request(payload, 16).unwrap();
        }
        AsyncKtlsStream::from_client(tls).await.unwrap()
    };
    let server = async {
        let tls = TlsAcceptor::from(Arc::new(server))
            .accept(to_tokio(server_tcp))
            .await
            .unwrap();
        AsyncKtlsStream::from_server(tls).await.unwrap()
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .expect("handover timed out")
}

/// Sends `data` one way; the receiver processes the control records before
/// it.
async fn pass<A, B>(from: &mut AsyncKtlsStream<A>, to: &mut AsyncKtlsStream<B>, data: &[u8])
where
    A: browntls_core::SideData + Unpin,
    B: browntls_core::SideData + Unpin,
{
    let mut got = vec![0; data.len()];
    timeout(LIMIT, async {
        tokio::try_join!(from.write_all(data), to.read_exact(&mut got))
    })
    .await
    .expect("transfer timed out")
    .unwrap();
    assert_eq!(got, data);
}

#[tokio::test]
async fn a_server_asks_for_a_certificate_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suite = tls13_suite();
    let (mut client, mut server) = offloaded(
        pki.post_handshake_auth_client_config(suite),
        pki.deferred_client_auth_server_config(suite),
        None,
    )
    .await;
    server.request_client_auth().unwrap();
    let err = server.request_client_auth().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    pass(&mut server, &mut client, b"who are you?").await;
    pass(&mut client, &mut server, b"this is me").await;
    let conn = server.kernel_connection();
    assert_eq!(
        conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    assert_eq!(
        conn.common_state().peer_certificates().unwrap(),
        &pki.client_certified_key().cert[..]
    );
}

#[tokio::test]
async fn authenticators_are_exchanged_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suite = tls13_suite();
    let extensions = AuthenticatorRequestExtensions::default();
    let server_key = pki.server_certified_key();
    let client_key = pki.client_certified_key();
    let (mut client, mut server) = offloaded(
        pki.client_config(suite),
        pki.deferred_client_auth_server_config(suite),
        None,
    )
    .await;

    let request = client.request_authenticator(b"one", &extensions).unwrap();
    pass(&mut client, &mut server, &request).await;
    let answer = server
        .authenticator(Some(&request), Some(&server_key))
        .unwrap();
    pass(&mut server, &mut client, &answer).await;
    let chain = client.validate_authenticator(Some(&request), &answer);
    assert_eq!(chain.unwrap().unwrap(), server_key.cert);

    let request = server.request_authenticator(b"two", &extensions).unwrap();
    pass(&mut server, &mut client, &request).await;
    let answer = client.authenticator(&request, Some(&client_key)).unwrap();
    pass(&mut client, &mut server, &answer).await;
    let chain = server.validate_authenticator(&request, &answer);
    assert_eq!(chain.unwrap().unwrap(), client_key.cert);
}

#[tokio::test]
async fn a_heartbeat_response_arrives_after_the_handover() {
    if !kernel_tls() {
        return;
    }
    let pki = Pki::new();
    let suite = tls13_suite();
    let mut client = pki.client_config(suite);
    let mut server = pki.server_config(suite);
    client.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
    server.heartbeat = Some(HeartbeatMode::PeerAllowedToSend);
    let (mut client, mut server) = offloaded(client, server, Some(b"are you there?")).await;
    pass(&mut client, &mut server, b"ping").await;
    pass(&mut server, &mut client, b"pong").await;
    assert_eq!(
        client.take_heartbeat_response().as_deref(),
        Some(&b"are you there?"[..])
    );
    assert_eq!(client.take_heartbeat_response(), None);
}
