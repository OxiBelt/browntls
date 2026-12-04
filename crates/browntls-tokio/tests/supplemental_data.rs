//! Supplemental data in TLS 1.2 (RFC 4680) through the Tokio streams: the
//! core configuration and accessors reach it with no API of this crate, on
//! the buffered (`TlsConnector`, `TlsAcceptor`) and the unbuffered
//! (`browntls_tokio::unbuffered`) streams. TLS 1.2 only, as the message.

#![cfg(all(feature = "tls12", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::hash::HashAlgorithm;
use browntls_core::supplemental::{AuthorizationData, AuthzConfig, AuthzDataFormat, UpnDomainHint};
use browntls_core::{ClientConfig, HandshakeKind, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

fn hint() -> UpnDomainHint {
    UpnDomainHint::new(Some("alice@corp.example"), None).unwrap()
}

/// A TLS 1.2 client with a certificate and a user mapping hint.
fn hinting_client(pki: &Pki) -> ClientConfig {
    let mut config = pki.client_config_with_cert(&version::TLS12);
    config.user_mapping_hint = Some(hint());
    config
}

/// A TLS 1.2 server that asks for a certificate and accepts the hint.
fn mapping_server(pki: &Pki) -> ServerConfig {
    let mut config = pki.server_config_with_client_auth(&version::TLS12);
    config.accept_user_mapping = true;
    config
}

#[tokio::test]
async fn buffered_streams_carry_the_user_mapping_hint() {
    let pki = Pki::new();
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(hinting_client(&pki)));
    let acceptor = TlsAcceptor::from(Arc::new(mapping_server(&pki)));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert!(client.get_ref().1.user_mapping_hint_sent());
    assert_eq!(server.get_ref().1.user_mapping_hint(), Some(&hint()));
    assert_eq!(
        server.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Full)
    );

    client.write_all(b"mapped").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"mapped");
}

#[tokio::test]
async fn unbuffered_streams_carry_the_user_mapping_hint() {
    let pki = Pki::new();
    let (c, s) = duplex(64 * 1024);
    let connector = unbuffered::TlsConnector::from(Arc::new(hinting_client(&pki)));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(mapping_server(&pki)));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(client.get_ref().1.user_mapping_hint_sent());
    assert_eq!(server.get_ref().1.user_mapping_hint(), Some(&hint()));
}

#[tokio::test]
async fn a_server_that_does_not_accept_gets_no_hint() {
    let pki = Pki::new();
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(hinting_client(&pki)));
    let acceptor = TlsAcceptor::from(Arc::new(
        pki.server_config_with_client_auth(&version::TLS12),
    ));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(!client.get_ref().1.user_mapping_hint_sent());
    assert_eq!(server.get_ref().1.user_mapping_hint(), None);
}

fn client_assertion() -> AuthorizationData {
    AuthorizationData::saml_assertion(b"<Assertion/>").unwrap()
}

fn server_url() -> AuthorizationData {
    AuthorizationData::x509_attr_cert_url("http://ac.example/s", HashAlgorithm::SHA256, &[7; 32])
        .unwrap()
}

/// RFC 5878: a client and a server that exchange authorization data both
/// ways; the client also sends its user mapping hint.
fn authz_pair(pki: &Pki) -> (ClientConfig, ServerConfig) {
    let mut client = hinting_client(pki);
    client.authz = AuthzConfig::new(
        vec![client_assertion()],
        &[AuthzDataFormat::X509AttrCertUrl],
    )
    .unwrap();
    let mut server = mapping_server(pki);
    server.authz = AuthzConfig::new(vec![server_url()], &[AuthzDataFormat::SamlAssertion]).unwrap();
    (client, server)
}

#[tokio::test]
async fn buffered_streams_carry_authorization_data() {
    let pki = Pki::new();
    let (client, server) = authz_pair(&pki);
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(client.get_ref().1.peer_authorization_data(), [server_url()]);
    assert_eq!(
        server.get_ref().1.peer_authorization_data(),
        [client_assertion()]
    );
    assert_eq!(server.get_ref().1.user_mapping_hint(), Some(&hint()));

    client.write_all(b"authorized").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"authorized");
}

#[tokio::test]
async fn unbuffered_streams_carry_authorization_data() {
    let pki = Pki::new();
    let (client, server) = authz_pair(&pki);
    let (c, s) = duplex(64 * 1024);
    let connector = unbuffered::TlsConnector::from(Arc::new(client));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (client, server) = (client.unwrap(), server.unwrap());
    assert_eq!(client.get_ref().1.peer_authorization_data(), [server_url()]);
    assert_eq!(
        server.get_ref().1.peer_authorization_data(),
        [client_assertion()]
    );
}

#[tokio::test]
async fn a_server_without_authz_exchanges_none() {
    // Off on the server: the client's offers go unanswered and nothing is
    // exchanged in either direction.
    let pki = Pki::new();
    let (client, mut server) = authz_pair(&pki);
    server.authz = AuthzConfig::default();
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(client.get_ref().1.peer_authorization_data().is_empty());
    assert!(server.get_ref().1.peer_authorization_data().is_empty());
}
