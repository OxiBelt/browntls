//! Multiple certificate status requests (RFC 6961) through the Tokio
//! streams: the core configuration reaches them with no API of this crate,
//! on the buffered (`TlsConnector`, `TlsAcceptor`) and the unbuffered
//! (`browntls_tokio::unbuffered`) streams. TLS 1.2 only, as the extension.

#![cfg(all(feature = "tls12", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::{
    CertificateIdentity, HandshakeSignatureValid, ServerCertVerificationContext,
    ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
};
use browntls_core::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls_core::revocation::PeerEvidence;
use browntls_core::sign::{CertifiedKey, SingleCertAndKey};
use browntls_core::{
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme, version,
};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);
const LEAF: &[u8] = b"end entity status";
const CA: &[u8] = b"CA status";

/// Records the stapled OCSP responses the client hands its verifier, which
/// has no revocation policy (so they are opaque).
#[derive(Debug)]
struct Recording {
    inner: Arc<dyn ServerCertVerifier>,
    seen: Mutex<Vec<Vec<Option<Vec<u8>>>>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        panic!("the client must use verify_server_cert_with_context");
    }

    fn verify_server_cert_with_context(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        context: ServerCertVerificationContext,
    ) -> Result<ServerCertificateVerification, Error> {
        self.seen.lock().unwrap().push(
            evidence
                .iter()
                .map(|entry| entry.ocsp.map(<[u8]>::to_vec))
                .collect(),
        );
        self.inner.verify_server_cert_with_context(
            end_entity,
            intermediates,
            identity,
            evidence,
            now,
            context,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A client with `status_request_v2` on, its verifier, and a server with
/// it on stapling a response for both certificates of its chain.
fn configs(pki: &Pki) -> (ClientConfig, Arc<Recording>, ServerConfig) {
    let verifier = Arc::new(Recording {
        inner: WebPkiServerVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
            .build()
            .unwrap(),
        seen: Mutex::new(Vec::new()),
    });
    let mut client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    client.enable_status_request_v2 = true;

    let mut key =
        CertifiedKey::from_der(pki.server_chain.clone(), pki.server_key(), &provider()).unwrap();
    key.set_ocsp_for(0, Some(LEAF.to_vec())).unwrap();
    key.set_ocsp_for(1, Some(CA.to_vec())).unwrap();
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::new(key))));
    server.enable_status_request_v2 = true;
    (client, verifier, server)
}

fn expected() -> Vec<Vec<Option<Vec<u8>>>> {
    vec![vec![Some(LEAF.to_vec()), Some(CA.to_vec())]]
}

#[tokio::test]
async fn buffered_streams_staple_the_chain() {
    let pki = Pki::new();
    let (client, verifier, server) = configs(&pki);
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(*verifier.seen.lock().unwrap(), expected());

    client.write_all(b"stapled").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"stapled");
}

#[tokio::test]
async fn unbuffered_streams_staple_the_chain() {
    let pki = Pki::new();
    let (client, verifier, server) = configs(&pki);
    let (c, s) = duplex(64 * 1024);
    let connector = unbuffered::TlsConnector::from(Arc::new(client));
    let acceptor = unbuffered::TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(*verifier.seen.lock().unwrap(), expected());

    client.write_all(b"stapled").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"stapled");
}

/// With the client's setting off, the server answers `status_request`:
/// the end entity's response alone.
#[tokio::test]
async fn a_client_with_the_setting_off_gets_the_end_entity_response() {
    let pki = Pki::new();
    let (mut client, verifier, server) = configs(&pki);
    client.enable_status_request_v2 = false;
    let (c, s) = duplex(64 * 1024);
    let connector = TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(connector.connect(localhost(), c), acceptor.accept(s))
    })
    .await
    .unwrap();
    let (_client, _server) = (client.unwrap(), server.unwrap());
    assert_eq!(
        *verifier.seen.lock().unwrap(),
        vec![vec![Some(LEAF.to_vec())]]
    );
}
