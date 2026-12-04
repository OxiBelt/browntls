//! SRP authentication (RFC 5054) through the Tokio streams: the core
//! configuration reaches it with no API of this crate, on the buffered and
//! the unbuffered streams. TLS 1.2 and the native provider only, as SRP.

#![cfg(all(feature = "tls12", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::CryptoProvider;
use browntls_core::crypto::native::cipher_suite::ALL_SRP_CIPHER_SUITES;
use browntls_core::srp::{
    Group, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore, UnknownUsers,
};
use browntls_core::{ClientConfig, RootCertStore, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// One user, `alice`.
#[derive(Debug)]
struct Store(SrpVerifier);

impl SrpVerifierStore for Store {
    fn lookup(&self, username: &str) -> Option<SrpVerifier> {
        (username == "alice").then(|| self.0.clone())
    }
}

fn srp_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: ALL_SRP_CIPHER_SUITES.to_vec(),
        ..(*provider()).clone()
    })
}

fn server() -> ServerConfig {
    let verifier = SrpVerifier::generate(Group::Srp2048, "alice", "secret").unwrap();
    let srp = SrpServerConfig::new(Arc::new(Store(verifier)))
        .unwrap()
        .with_unknown_users(UnknownUsers::Reject);
    ServerConfig::builder_with_provider(srp_provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_srp_only(srp)
}

/// A client with no trusted certificates: plain SRP needs none.
fn client(password: &str) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(srp_provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.srp = Some(SrpCredentials::new("alice", password).unwrap());
    config
}

#[tokio::test]
async fn buffered_streams_authenticate() {
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client("secret")));
    let acceptor = TlsAcceptor::from(Arc::new(server()));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(server.get_ref().1.srp_username(), Some("alice"));
    assert!(client.get_ref().1.peer_certificates().is_none());

    client.write_all(b"srp").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"srp");
}

#[tokio::test]
async fn buffered_streams_refuse_a_wrong_password() {
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client("wrong")));
    let acceptor = TlsAcceptor::from(Arc::new(server()));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let server = server.unwrap_err();
    assert_eq!(
        tls_error(&server),
        Some(&browntls_core::Error::DecryptError)
    );
    // The client sees the server's bad_record_mac, at its handshake or at
    // its first read.
    if let Ok(mut client) = client {
        let mut buf = [0u8; 1];
        assert!(client.read(&mut buf).await.is_err());
    }
}

#[tokio::test]
async fn unbuffered_streams_authenticate() {
    let (c, s) = duplex(64 * 1024);
    let connector = unbuffered::TlsConnector::from(Arc::new(client("secret")));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(server()));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(server.get_ref().1.srp_username(), Some("alice"));

    client.write_all(b"unbuffered").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"unbuffered");
}
