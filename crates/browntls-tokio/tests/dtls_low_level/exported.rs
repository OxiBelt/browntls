//! Exported authenticators (RFC 9261) through the low-level drivers: each
//! side reaches its connection with `DtlsDriver::get_mut`, and the
//! requests and authenticators travel as application records of the
//! association, in DTLS 1.3 and, with `tls12`, DTLS 1.2.

use std::sync::Arc;

use browntls_core::dtls::{ClientConnection, ServerConnection, Settings, Versions};
use browntls_core::exported_authenticator::{
    AuthenticatorRequestExtensions, authenticator_context,
};
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::sign::CertifiedKey;
use browntls_core::{Error, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use browntls_tokio::dtls::low_level::{ClientDriver, DtlsDriver, ServerDriver};
use tokio::time::timeout;

use super::common::{Pki, localhost, provider};
use super::net::{self, Link};
use super::{LIMIT, handshake, sealer};

/// A server that verifies client certificates from `pki`'s CA without
/// asking for one in the handshake.
fn server_config(pki: &Pki, version: &'static SupportedProtocolVersion) -> Arc<ServerConfig> {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), provider())
        .allow_unauthenticated()
        .build()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    config.hello_retry_cookies = Some(sealer());
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// A client and a server driver of `version` on a reliable in-memory
/// link, with their handshake done.
async fn pair(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    versions: Versions,
) -> (ClientDriver<Link>, ServerDriver<Link>) {
    let settings = Settings::default().with_versions(versions);
    let (client_link, server_link) = net::pair();
    let client = ClientConnection::new_with_settings(
        Arc::new(pki.client_config(version)),
        localhost(),
        settings.clone(),
    )
    .unwrap();
    let server =
        ServerConnection::new_with_settings(server_config(pki, version), b"peer", settings)
            .unwrap();
    let mut client = DtlsDriver::new(client, client_link);
    let mut server = DtlsDriver::new(server, server_link);
    handshake(&mut client, &mut server).await;
    (client, server)
}

fn no_extensions() -> AuthenticatorRequestExtensions {
    AuthenticatorRequestExtensions::default()
}

/// Every sequence of RFC 9261 §3 between two drivers.
async fn exchange(pki: &Pki, client: &mut ClientDriver<Link>, server: &mut ServerDriver<Link>) {
    let server_key =
        CertifiedKey::from_der(pki.server_chain.clone(), pki.server_key(), &provider()).unwrap();
    let client_key =
        CertifiedKey::from_der(pki.client_chain.clone(), pki.client_key(), &provider()).unwrap();

    // Server authentication: the client asks, the server answers.
    let request = client
        .get_mut()
        .1
        .request_authenticator(b"client ctx", &no_extensions())
        .unwrap();
    client.send(&request).await.unwrap();
    let received = server.recv().await.unwrap().unwrap().to_vec();
    assert_eq!(received, request);
    let auth = server
        .get_mut()
        .1
        .authenticator(Some(&received), Some(&server_key))
        .unwrap();
    server.send(&auth).await.unwrap();
    let auth = client.recv().await.unwrap().unwrap().to_vec();
    assert_eq!(authenticator_context(&auth).unwrap(), b"client ctx");
    let conn = client.get_mut().1;
    let chain = conn.validate_authenticator(Some(&request), &auth).unwrap();
    assert_eq!(chain.unwrap(), pki.server_chain);
    // A request is answered once.
    assert!(conn.validate_authenticator(Some(&request), &auth).is_err());

    // A spontaneous server authenticator; its context is used once.
    let auth = server
        .get_mut()
        .1
        .authenticator(None, Some(&server_key))
        .unwrap();
    server.send(&auth).await.unwrap();
    let auth = client.recv().await.unwrap().unwrap().to_vec();
    let conn = client.get_mut().1;
    let chain = conn.validate_authenticator(None, &auth).unwrap();
    assert_eq!(chain.unwrap(), pki.server_chain);
    assert!(conn.validate_authenticator(None, &auth).is_err());

    // Client authentication, then a declined request (the empty
    // authenticator).
    for (context, key) in [(b"server ctx", Some(&client_key)), (b"declined!!", None)] {
        let request = server
            .get_mut()
            .1
            .request_authenticator(context, &no_extensions())
            .unwrap();
        server.send(&request).await.unwrap();
        let received = client.recv().await.unwrap().unwrap().to_vec();
        let auth = client.get_mut().1.authenticator(&received, key).unwrap();
        client.send(&auth).await.unwrap();
        let auth = server.recv().await.unwrap().unwrap().to_vec();
        let chain = server
            .get_mut()
            .1
            .validate_authenticator(&request, &auth)
            .unwrap();
        assert_eq!(chain, key.map(|_| pki.client_chain.clone()));
    }

    // A tampered authenticator fails, and the association goes on.
    let request = client
        .get_mut()
        .1
        .request_authenticator(b"tampered", &no_extensions())
        .unwrap();
    let mut auth = server
        .get_mut()
        .1
        .authenticator(Some(&request), Some(&server_key))
        .unwrap();
    *auth.last_mut().unwrap() ^= 1;
    let err = client
        .get_mut()
        .1
        .validate_authenticator(Some(&request), &auth)
        .unwrap_err();
    assert_eq!(err, Error::DecryptError);
    client.send(b"still here").await.unwrap();
    assert_eq!(server.recv().await.unwrap().unwrap(), b"still here");
    server.send(b"and here").await.unwrap();
    assert_eq!(client.recv().await.unwrap().unwrap(), b"and here");
}

#[tokio::test(start_paused = true)]
async fn dtls13_drivers_exchange_authenticators() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let version = &browntls_core::version::TLS13;
        let (mut client, mut server) = pair(&pki, version, Versions::V1_3).await;
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::DTLSv1_3)
        );
        exchange(&pki, &mut client, &mut server).await;
    })
    .await
    .unwrap();
}

#[cfg(feature = "tls12")]
#[tokio::test(start_paused = true)]
async fn dtls12_drivers_exchange_authenticators() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let version = &browntls_core::version::TLS12;
        let (mut client, mut server) = pair(&pki, version, Versions::V1_2).await;
        assert_eq!(
            client.get_ref().1.protocol_version(),
            Some(ProtocolVersion::DTLSv1_2)
        );
        exchange(&pki, &mut client, &mut server).await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_driver_before_its_handshake_has_no_exporter() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_link, _server_link) = net::pair();
        let version = &browntls_core::version::TLS13;
        let conn =
            ClientConnection::new(Arc::new(pki.client_config(version)), localhost()).unwrap();
        let mut client: ClientDriver<Link> = DtlsDriver::new(conn, client_link);
        // A request needs no exporter; validating its answer does.
        let request = client
            .get_mut()
            .1
            .request_authenticator(b"early", &no_extensions())
            .unwrap();
        let err = client
            .get_mut()
            .1
            .validate_authenticator(Some(&request), b"not yet")
            .unwrap_err();
        assert_eq!(err, Error::HandshakeNotComplete);
    })
    .await
    .unwrap();
}
