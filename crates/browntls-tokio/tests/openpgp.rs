//! OpenPGP certificates (RFC 6091) through the Tokio streams: the core
//! configuration reaches them with no API of this crate, on the buffered
//! (`TlsConnector`, `TlsAcceptor`) and the unbuffered
//! (`browntls_tokio::unbuffered`) streams. TLS 1.2 only, as the extension.

#![cfg(all(feature = "openpgp", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::openpgp::{
    Fingerprint, OpenPgpCertificate, OpenPgpCertificateBuilder, OpenPgpClientConfig,
    OpenPgpCredential, OpenPgpHashes, OpenPgpServerConfig, PinnedOpenPgpVerifier,
};
use browntls_core::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use browntls_core::sign::SigningKey;
use browntls_core::{ClientConfig, ServerConfig, version};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

const HASHES: OpenPgpHashes = {
    #[cfg(feature = "native")]
    let hashes = browntls_core::crypto::native::OPENPGP_HASHES;
    #[cfg(not(feature = "native"))]
    let hashes = browntls_core::crypto::rustcrypto::OPENPGP_HASHES;
    hashes
};

fn p256_key() -> Arc<dyn SigningKey> {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pair.serialize_der()));
    provider().key_provider.load_private_key(der).unwrap()
}

/// A fresh OpenPGP credential and the fingerprint that pins it.
fn credential(user_id: &str) -> (Arc<OpenPgpCredential>, Fingerprint) {
    let subkey = p256_key();
    let created = UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() - 60));
    let cert = OpenPgpCertificateBuilder::new(p256_key(), created)
        .user_id(user_id)
        .subkey(subkey.clone(), 0x20)
        .build(&HASHES)
        .unwrap();
    let parsed = OpenPgpCertificate::parse(&cert, &HASHES).unwrap();
    let credential =
        OpenPgpCredential::new(cert, parsed.key_ids()[1], subkey, &provider(), &HASHES).unwrap();
    (Arc::new(credential), parsed.fingerprint())
}

/// A client and a server authenticating each other with OpenPGP; the X.509
/// configuration underneath is the usual test PKI's.
struct Setup {
    client: ClientConfig,
    server: ServerConfig,
    client_fingerprint: Fingerprint,
    server_fingerprint: Fingerprint,
}

impl Setup {
    fn new() -> Self {
        let pki = Pki::new();
        let (server_credential, server_fingerprint) = credential("server");
        let (client_credential, client_fingerprint) = credential("client");

        let mut client = pki.client_config(&version::TLS12);
        let mut ours = OpenPgpClientConfig::new(
            Arc::new(PinnedOpenPgpVerifier {
                fingerprints: vec![server_fingerprint],
            }),
            HASHES,
        );
        ours.credential = Some(client_credential);
        client.openpgp = Some(Arc::new(ours));

        let mut server = pki.server_config(&version::TLS12);
        let mut theirs = OpenPgpServerConfig::new(server_credential, HASHES);
        theirs.client_verifier = Some(Arc::new(PinnedOpenPgpVerifier {
            fingerprints: vec![client_fingerprint],
        }));
        theirs.client_auth_mandatory = true;
        server.openpgp = Some(Arc::new(theirs));
        Self {
            client,
            server,
            client_fingerprint,
            server_fingerprint,
        }
    }
}

#[tokio::test]
async fn buffered_streams_authenticate_with_openpgp() {
    let setup = Setup::new();
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(setup.client));
    let acceptor = TlsAcceptor::from(Arc::new(setup.server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    let peer = client.get_ref().1.peer_openpgp().unwrap();
    assert_eq!(peer.fingerprint(), setup.server_fingerprint);
    assert_eq!(peer.user_ids(), &[b"server".to_vec()][..]);
    assert!(client.get_ref().1.peer_certificates().is_none());
    let peer = server.get_ref().1.peer_openpgp().unwrap();
    assert_eq!(peer.fingerprint(), setup.client_fingerprint);

    client.write_all(b"openpgp").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"openpgp");
}

#[tokio::test]
async fn unbuffered_streams_authenticate_with_openpgp() {
    let setup = Setup::new();
    let (c, s) = duplex(64 * 1024);
    let connector = unbuffered::TlsConnector::from(Arc::new(setup.client));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(setup.server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    let peer = client.get_ref().1.peer_openpgp().unwrap();
    assert_eq!(peer.fingerprint(), setup.server_fingerprint);
    let peer = server.get_ref().1.peer_openpgp().unwrap();
    assert_eq!(peer.fingerprint(), setup.client_fingerprint);

    client.write_all(b"unbuffered").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"unbuffered");
}

#[tokio::test]
async fn untrusted_server_fails_the_connect() {
    let mut setup = Setup::new();
    let mut ours = (**setup.client.openpgp.as_ref().unwrap()).clone();
    ours.verifier = Arc::new(PinnedOpenPgpVerifier {
        fingerprints: vec![setup.client_fingerprint],
    });
    setup.client.openpgp = Some(Arc::new(ours));
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(setup.client));
    let acceptor = TlsAcceptor::from(Arc::new(setup.server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let err = client.expect_err("the client refuses the server");
    assert!(
        matches!(
            tls_error(&err),
            Some(browntls_core::Error::InvalidCertificate(_))
        ),
        "{err:?}"
    );
    assert!(server.is_err());
}
