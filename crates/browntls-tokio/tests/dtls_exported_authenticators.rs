//! Exported authenticators (RFC 9261) through the Tokio DTLS adapters,
//! over loopback: the client's own methods, the event server through
//! `connection_mut`, and session handles through the command queue. The
//! messages travel as application datagrams of the association.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::exported_authenticator::{
    AuthenticatorRequestExtensions, authenticator_context,
};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::sign::CertifiedKey;
use browntls_core::{ClientConfig, DistinguishedName, Error, ServerConfig};
use browntls_tokio::dtls::{
    Recv, ServerEvent, SessionDriver, SessionLimits, UdpClient, UdpListener, UdpServer, UdpSession,
};
use common::{Pki, localhost, provider, tls_error};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);
const TLS13: &browntls_core::SupportedProtocolVersion = &browntls_core::version::TLS13;

/// A server that verifies client certificates from `pki`'s CA without
/// asking for one in the handshake.
fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .allow_unauthenticated()
        .build()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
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
    Arc::new(config)
}

fn client_config(pki: &Pki) -> Arc<ClientConfig> {
    Arc::new(pki.client_config(TLS13))
}

fn server_key(pki: &Pki) -> Arc<CertifiedKey> {
    Arc::new(
        CertifiedKey::from_der(pki.server_chain.clone(), pki.server_key(), &provider()).unwrap(),
    )
}

fn client_key(pki: &Pki) -> CertifiedKey {
    CertifiedKey::from_der(pki.client_chain.clone(), pki.client_key(), &provider()).unwrap()
}

fn no_extensions() -> AuthenticatorRequestExtensions {
    AuthenticatorRequestExtensions::default()
}

/// A client that has done no I/O yet.
async fn client(pki: &Pki, server: SocketAddr) -> UdpClient {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    let mut client = UdpClient::new(client_config(pki), localhost(), socket).unwrap();
    client.set_timeout(Some(DEADLINE));
    client
}

/// The next application datagram the client receives.
async fn recv(client: &mut UdpClient) -> Vec<u8> {
    let mut buf = vec![0; 64 * 1024];
    match client.recv(&mut buf).await.unwrap() {
        Recv::Data(len) => buf[..len].to_vec(),
        Recv::Closed => panic!("the server closed"),
    }
}

/// The next application datagram the event server receives.
async fn received(server: &mut UdpServer) -> (SocketAddr, Vec<u8>) {
    loop {
        match server.next_event().await.unwrap() {
            ServerEvent::Connected(_) => {}
            ServerEvent::Received(peer, data) => return (peer, data),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn the_event_server_and_a_client_exchange_authenticators() {
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut server = UdpServer::new(server_config(&pki), socket).unwrap();
    server.set_read_timeout(Some(DEADLINE));
    let mut client = client(&pki, address).await;
    // A request needs no exporter: made before any I/O.
    let request = client
        .request_authenticator(b"client ctx", &no_extensions())
        .unwrap();
    assert!(client.connection().is_handshaking());

    let key = server_key(&pki);
    let server_side = async {
        // The client's request: answered through `connection_mut`.
        let (peer, request) = received(&mut server).await;
        let auth = server
            .connection_mut(peer)
            .unwrap()
            .authenticator(Some(&request), Some(&key))
            .unwrap();
        server.send_to(&auth, peer).await.unwrap();
        // A spontaneous authenticator, then a request of our own.
        let spontaneous = server
            .connection_mut(peer)
            .unwrap()
            .authenticator(None, Some(&key))
            .unwrap();
        server.send_to(&spontaneous, peer).await.unwrap();
        let request = server
            .connection_mut(peer)
            .unwrap()
            .request_authenticator(b"server ctx", &no_extensions())
            .unwrap();
        server.send_to(&request, peer).await.unwrap();
        let (_, auth) = received(&mut server).await;
        let chain = server
            .connection_mut(peer)
            .unwrap()
            .validate_authenticator(&request, &auth)
            .unwrap();
        assert_eq!(chain.unwrap(), pki.client_chain);
        server.send_to(b"done", peer).await.unwrap();
    };
    let client_side = async {
        client.send(&request).await.unwrap();
        let auth = recv(&mut client).await;
        assert_eq!(authenticator_context(&auth).unwrap(), b"client ctx");
        let chain = client
            .validate_authenticator(Some(&request), &auth)
            .await
            .unwrap();
        assert_eq!(chain.unwrap(), pki.server_chain);
        // Answered once.
        let again = client
            .validate_authenticator(Some(&request), &auth)
            .await
            .unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::InvalidData);

        let spontaneous = recv(&mut client).await;
        let chain = client
            .validate_authenticator(None, &spontaneous)
            .await
            .unwrap();
        assert_eq!(chain.unwrap(), pki.server_chain);

        let request = recv(&mut client).await;
        let auth = client
            .authenticator(&request, Some(&client_key(&pki)))
            .await
            .unwrap();
        client.send(&auth).await.unwrap();
        assert_eq!(recv(&mut client).await, b"done");
    };
    timeout(DEADLINE, async { tokio::join!(server_side, client_side) })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_client_completes_its_handshake_before_it_exports() {
    let pki = Pki::new();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut server = UdpServer::new(server_config(&pki), socket).unwrap();
    server.set_read_timeout(Some(DEADLINE));
    let mut client = client(&pki, address).await;
    let client_side = async {
        // Not an authenticator: the handshake completes, then the
        // connection refuses it, and the client stays usable.
        let err = client
            .validate_authenticator(None, b"\x14\x00\x00\x00")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_ne!(tls_error(&err), Some(&Error::HandshakeNotComplete));
        assert!(!client.connection().is_handshaking());
        client.send(b"still here").await.unwrap();
    };
    let server_side = async {
        let (_, data) = received(&mut server).await;
        assert_eq!(data, b"still here");
    };
    timeout(DEADLINE, async { tokio::join!(client_side, server_side) })
        .await
        .unwrap();
}

async fn listener(pki: &Pki) -> (SocketAddr, UdpListener, SessionDriver) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (listener, driver) =
        UdpListener::new(server_config(pki), socket, SessionLimits::default()).unwrap();
    (address, listener, driver)
}

async fn accept(listener: &mut UdpListener, client: &mut UdpClient) -> UdpSession {
    let (handshake, accepted) = tokio::join!(client.complete_handshake(), listener.accept());
    handshake.unwrap();
    accepted.unwrap()
}

async fn drive(driver: SessionDriver, application: impl Future<Output = ()>) {
    let (result, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), application) })
        .await
        .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn a_session_exchanges_authenticators_through_the_driver() {
    let pki = Pki::new();
    let (address, mut listener, driver) = listener(&pki).await;
    let mut client = client(&pki, address).await;
    let key = server_key(&pki);
    drive(driver, async move {
        let mut session = accept(&mut listener, &mut client).await;
        drop(listener);

        // Server authentication on the client's request.
        let request = client
            .request_authenticator(b"client ctx", &no_extensions())
            .unwrap();
        client.send(&request).await.unwrap();
        let carried = session.recv().await.unwrap().unwrap();
        let auth = session
            .authenticator(Some(&carried), Some(key.clone()))
            .await
            .unwrap();
        session.send(&auth).await.unwrap();
        let auth = recv(&mut client).await;
        let chain = client
            .validate_authenticator(Some(&request), &auth)
            .await
            .unwrap();
        assert_eq!(chain.unwrap(), pki.server_chain);

        // Client authentication, then a declined request.
        for (context, key) in [
            (&b"server ctx"[..], Some(client_key(&pki))),
            (b"declined", None),
        ] {
            let request = session
                .request_authenticator(context, &no_extensions())
                .await
                .unwrap();
            session.send(&request).await.unwrap();
            let request = recv(&mut client).await;
            let auth = client.authenticator(&request, key.as_ref()).await.unwrap();
            client.send(&auth).await.unwrap();
            let auth = session.recv().await.unwrap().unwrap();
            let chain = session.validate_authenticator(&request, &auth).await;
            match key {
                Some(_) => assert_eq!(chain.unwrap().unwrap(), pki.client_chain),
                None => assert_eq!(chain.unwrap(), None),
            }
        }

        // A spontaneous server authenticator.
        let auth = session
            .authenticator(None, Some(key.clone()))
            .await
            .unwrap();
        let chain = client.validate_authenticator(None, &auth).await.unwrap();
        assert_eq!(chain.unwrap(), pki.server_chain);

        // Refusals leave the session open: a reused context, an
        // unknown request, oversized input.
        let err = session
            .request_authenticator(b"server ctx", &no_extensions())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = session
            .validate_authenticator(&auth, &auth)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let big = vec![0; 65_536];
        // Extensions count too: 40 names of about 2 KB each.
        let names = AuthenticatorRequestExtensions {
            signature_schemes: None,
            certificate_authorities: Some(vec![DistinguishedName::in_sequence(&[0; 2000]); 40]),
        };
        for err in [
            session
                .request_authenticator(&big, &no_extensions())
                .await
                .unwrap_err(),
            session
                .request_authenticator(b"names", &names)
                .await
                .unwrap_err(),
            session.authenticator(Some(&big), None).await.unwrap_err(),
            session
                .validate_authenticator(&big[..40_000], &big[..30_000])
                .await
                .unwrap_err(),
        ] {
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        client.send(b"still here").await.unwrap();
        assert_eq!(session.recv().await.unwrap(), Some(b"still here".to_vec()));

        // A closed session refuses further calls.
        session.close().await.unwrap();
        let err = session
            .authenticator(None, Some(key.clone()))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    })
    .await;
}
