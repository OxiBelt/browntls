//! TLS-PWD authentication (RFC 8492) through the Tokio streams: the core
//! configuration reaches it with no API of this crate, on the buffered and
//! the unbuffered streams. TLS 1.2 and the native provider only, as
//! TLS-PWD.

#![cfg(all(feature = "tls12", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::CryptoProvider;
use browntls_core::crypto::native::cipher_suite::ALL_PWD_CIPHER_SUITES;
use browntls_core::crypto::native::kx_group;
use browntls_core::pwd::{
    Curve, ProtectionKey, PwdCredentials, PwdRecord, PwdServerConfig, PwdStore, UnknownUsers,
};
use browntls_core::{ClientConfig, RootCertStore, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

/// One user, `fred`.
#[derive(Debug)]
struct Store(PwdRecord);

impl PwdStore for Store {
    fn lookup(&self, username: &str) -> Option<PwdRecord> {
        (username == "fred").then(|| self.0.clone())
    }
}

fn pwd_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: ALL_PWD_CIPHER_SUITES.to_vec(),
        kx_groups: vec![kx_group::SECP256R1, kx_group::SECP384R1],
        ..(*provider()).clone()
    })
}

fn protection_key() -> ProtectionKey {
    ProtectionKey::from_secret_bytes(Curve::P256, &[0x5a; 32]).unwrap()
}

fn server() -> ServerConfig {
    let record = PwdRecord::generate("fred", "barney").unwrap();
    let pwd = PwdServerConfig::new(Arc::new(Store(record)))
        .unwrap()
        .with_unknown_users(UnknownUsers::Reject)
        .with_protection_key(protection_key());
    ServerConfig::builder_with_provider(pwd_provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_pwd_only(pwd)
}

/// A client with no trusted certificates: TLS-PWD needs none. The user
/// name is protected.
fn client(password: &str) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(pwd_provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.pwd = Some(
        PwdCredentials::new("fred", password)
            .unwrap()
            .with_username_protection(Curve::P256, protection_key().public_key())
            .unwrap(),
    );
    config
}

#[tokio::test]
async fn buffered_streams_authenticate() {
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client("barney")));
    let acceptor = TlsAcceptor::from(Arc::new(server()));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(server.get_ref().1.pwd_username(), Some("fred"));
    assert!(client.get_ref().1.peer_certificates().is_none());

    client.write_all(b"pwd").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"pwd");
}

#[tokio::test]
async fn buffered_streams_refuse_a_wrong_password() {
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client("wilma")));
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
    let connector = unbuffered::TlsConnector::from(Arc::new(client("barney")));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(server()));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(server.get_ref().1.pwd_username(), Some("fred"));

    client.write_all(b"unbuffered").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"unbuffered");
}
