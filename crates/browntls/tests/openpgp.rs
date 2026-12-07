//! OpenPGP certificates (RFC 6091) through the facade: the certificate
//! builder, the credential, the client and server settings, the pinning
//! verifier and the peer accessor, every item named through `browntls`.

#![cfg(all(feature = "std", feature = "native", feature = "openpgp"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls::crypto::native::OPENPGP_HASHES;
use browntls::openpgp::{
    OpenPgpCertificate, OpenPgpCertificateBuilder, OpenPgpClientConfig, OpenPgpCredential,
    OpenPgpServerConfig, PinnedOpenPgpVerifier,
};
use browntls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use browntls::sign::SigningKey;
use browntls::version::TLS12;
use browntls::{ClientConnection, ProtocolVersion, ServerConnection};
use common::*;

fn ed25519_key() -> Arc<dyn SigningKey> {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der()));
    provider().key_provider.load_private_key(der).unwrap()
}

#[test]
fn openpgp_server_authentication_through_the_root() {
    let subkey = ed25519_key();
    let created = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() - 60));
    let cert = OpenPgpCertificateBuilder::new(ed25519_key(), created)
        .user_id("facade <facade@example.com>")
        .subkey(subkey.clone(), 0x20)
        .build(&OPENPGP_HASHES)
        .unwrap();
    let parsed = OpenPgpCertificate::parse(&cert, &OPENPGP_HASHES).unwrap();
    let credential = Arc::new(
        OpenPgpCredential::new(
            cert.clone(),
            parsed.key_ids()[1],
            subkey,
            &provider(),
            &OPENPGP_HASHES,
        )
        .unwrap(),
    );

    let pki = Pki::new();
    let mut client = pki.client_config_with_versions(&[&TLS12]);
    client.openpgp = Some(Arc::new(OpenPgpClientConfig::new(
        Arc::new(PinnedOpenPgpVerifier {
            fingerprints: vec![parsed.fingerprint()],
        }),
        OPENPGP_HASHES,
    )));
    let mut server = pki.server_config_with_versions(&[&TLS12]);
    server.openpgp = Some(Arc::new(OpenPgpServerConfig::new(
        credential,
        OPENPGP_HASHES,
    )));

    let mut client = ClientConnection::new(Arc::new(client), localhost()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        client.write_tls(&mut buf).unwrap();
        server.read_tls(&mut &buf[..]).unwrap();
        server.process_new_packets().unwrap();
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        client.read_tls(&mut &buf[..]).unwrap();
        client.process_new_packets().unwrap();
    }
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    let peer = client.peer_openpgp().unwrap();
    assert_eq!(peer.fingerprint(), parsed.fingerprint());
    assert_eq!(peer.certificate(), &cert[..]);
    assert!(client.peer_certificates().is_none());
}
