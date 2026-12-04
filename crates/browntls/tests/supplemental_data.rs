//! Supplemental data in TLS 1.2 (RFC 4680), named through `browntls`
//! only: the `browntls::supplemental` types, the configuration fields and
//! the connection accessors.

#![cfg(all(feature = "std", feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use browntls::supplemental::{SupplementalDataError, UpnDomainHint};
use browntls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use common::*;

/// Drives both connections to the end of their handshake.
fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        client.read_tls(&mut &buf[..]).unwrap();
        client.process_new_packets().unwrap();
    }
}

/// A TLS 1.2 client presenting the client certificate; the servers of
/// `Pki` offer TLS 1.3 too.
fn tls12_client(pki: &Pki) -> ClientConfig {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&browntls::version::TLS12])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_client_auth_cert(pki.client_chain.clone(), pki.client_key())
        .unwrap()
}

/// RFC 4681: the client's UPN domain hint reaches the server.
#[test]
fn user_mapping_through_the_root() {
    assert_eq!(
        UpnDomainHint::new(None, None),
        Err(SupplementalDataError::EmptyUpnDomainHint)
    );
    let hint = UpnDomainHint::new(Some("alice@corp.example"), Some("corp.example")).unwrap();
    let pki = Pki::new();
    let mut client_config = tls12_client(&pki);
    client_config.user_mapping_hint = Some(hint.clone());
    let mut server_config: ServerConfig = pki.server_config_with_client_auth();
    server_config.accept_user_mapping = true;

    let mut client = ClientConnection::new(Arc::new(client_config), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    handshake(&mut client, &mut server);
    assert!(client.user_mapping_hint_sent());
    assert_eq!(server.user_mapping_hint(), Some(&hint));
    assert_eq!(
        client.protocol_version(),
        Some(browntls::ProtocolVersion::TLSv1_2)
    );
}
