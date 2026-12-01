//! The unbuffered connection API with the legacy key beyond the plain
//! handshake: post-handshake client authentication (RFC 9846 §4.6.2)
//! asked for by an unbuffered server, by an opted-in server and by one
//! without the opt-in, and, with the RustCrypto provider, a RustCrypto
//! server verifying the native key. The plumbing is that of
//! `unbuffered.rs`.

use std::sync::Arc;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::server::danger::ClientCertVerifier as _;
use browntls_core::server::{
    PostHandshakeAuthStatus, UnbufferedServerConnection, WebPkiClientVerifier,
};
use browntls_core::{AlertDescription, Error, RootCertStore, SignatureScheme};

use crate::common::{SchemeRecordingClientVerifier, server_name};
use crate::identity::{
    Setup, TLS13_ONLY, client_config, default_provider, is_legacy, rsa_client, server_config,
    server_verifier,
};
use crate::unbuffered::{Side, pump};

type Client = Side<UnbufferedClientConnection>;
type Server = Side<UnbufferedServerConnection>;

fn connect(setup: &Setup) -> (Client, Server) {
    let client = UnbufferedClientConnection::new(setup.client.clone(), server_name()).unwrap();
    let server = UnbufferedServerConnection::new(setup.server.clone()).unwrap();
    let (mut client, mut server) = (Side::new(client), Side::new(server));
    pump(&mut client, &mut server);
    (client, server)
}

/// Data both ways over a connected pair.
fn exchange(client: &mut Client, server: &mut Server, data: &[u8]) {
    let (sent, received) = (client.received.len(), server.received.len());
    client.to_send = data.to_vec();
    pump(client, server);
    assert_eq!(&server.received[received..], data);
    server.to_send = data.to_vec();
    pump(client, server);
    assert_eq!(&client.received[sent..], data);
}

/// Asks for the client's certificate after the handshake, checks a second
/// request is refused while it is outstanding, and runs the exchange.
fn request(client: &mut Client, server: &mut Server) {
    assert!(server.conn.post_handshake_auth_offered());
    server.conn.request_client_auth().unwrap();
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Requested)
    );
    assert!(server.conn.request_client_auth().is_err(), "one at a time");
    pump(client, server);
}

/// Client authentication after the handshake only.
fn after_handshake(
    client: &mut browntls_core::ClientConfig,
    server: &mut browntls_core::ServerConfig,
) {
    client.enable_post_handshake_auth = true;
    server.request_client_auth_after_handshake = true;
}

/// An opted-in unbuffered server asks for the client's certificate after
/// the handshake, twice: the legacy key answers each request with an
/// `rsa_pkcs1_sha512_legacy` signature, which the server verifies, and the
/// server reports the client's chain from the first answer on.
#[test]
fn unbuffered_post_handshake_auth_with_the_legacy_key() {
    let setup = Setup::with(true, after_handshake);
    let (mut client, mut server) = connect(&setup);
    assert!(client.error.is_none() && server.error.is_none());
    assert!(server.conn.peer_certificates().is_none(), "deferred");
    assert!(setup.client_auth.seen().is_empty());
    assert_eq!(server.conn.post_handshake_auth_status(), None);
    for round in 1..=2u32 {
        request(&mut client, &mut server);
        assert!(client.error.is_none() && server.error.is_none());
        assert_eq!(client.conn.post_handshake_auth_responses(), round);
        assert_eq!(
            server.conn.post_handshake_auth_status(),
            Some(PostHandshakeAuthStatus::Authenticated)
        );
        assert_eq!(
            setup.client_auth.seen(),
            vec![SignatureScheme::RSA_PKCS1_SHA512_LEGACY; round as usize]
        );
        assert_eq!(
            server.conn.peer_certificates().unwrap(),
            rsa_client().cert_chain()
        );
        exchange(&mut client, &mut server, b"after authentication");
    }
    assert_eq!(
        setup.server_auth.seen(),
        [SignatureScheme::ECDSA_NISTP256_SHA256]
    );
}

/// The native client verifier without the opt-in for the legacy client's
/// CA, with client authentication optional, recording.
fn optional_default_verifier() -> Arc<SchemeRecordingClientVerifier> {
    let mut roots = RootCertStore::empty();
    roots.add(rsa_client().ca.clone()).unwrap();
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), default_provider())
        .allow_unauthenticated()
        .build()
        .unwrap();
    let offer = inner.supported_verify_schemes();
    SchemeRecordingClientVerifier::new(inner, &offer)
}

/// A server without the opt-in lists no legacy scheme in its
/// post-handshake CertificateRequest, so the legacy key does not sign and
/// the client answers with an empty Certificate: the end of the connection
/// when client authentication is mandatory, a decline (the connection
/// carries on) when it is optional.
#[test]
fn unbuffered_post_handshake_auth_without_the_opt_in() {
    // Mandatory.
    let setup = Setup::with(false, after_handshake);
    let (mut client, mut server) = connect(&setup);
    assert!(client.error.is_none() && server.error.is_none());
    request(&mut client, &mut server);
    assert_eq!(client.conn.post_handshake_auth_responses(), 1);
    assert_eq!(server.error, Some(Error::NoCertificatesPresented));
    assert_eq!(
        client.error,
        Some(Error::AlertReceived(AlertDescription::CertificateRequired))
    );
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Requested)
    );
    assert!(setup.client_auth.seen().is_empty());
    assert!(server.conn.peer_certificates().is_none());

    // Optional.
    let server_auth = server_verifier(default_provider());
    let client_auth = optional_default_verifier();
    let offer = client_auth.supported_verify_schemes();
    assert!(offer.iter().all(|s| !is_legacy(s)), "{offer:?}");
    let mut client = client_config(default_provider(), &server_auth, TLS13_ONLY);
    let mut server = server_config(default_provider(), &client_auth, TLS13_ONLY);
    after_handshake(&mut client, &mut server);
    let setup = Setup {
        client: Arc::new(client),
        server: Arc::new(server),
        server_auth,
        client_auth,
    };
    let (mut client, mut server) = connect(&setup);
    request(&mut client, &mut server);
    assert!(client.error.is_none() && server.error.is_none());
    assert_eq!(client.conn.post_handshake_auth_responses(), 1);
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Declined)
    );
    assert!(setup.client_auth.seen().is_empty());
    assert!(server.conn.peer_certificates().is_none());
    exchange(&mut client, &mut server, b"anonymous");
}

/// A RustCrypto server with RustCrypto's opt-in table
/// (`cross_provider.rs`) verifies the native legacy key, in the handshake
/// and after it.
#[cfg(feature = "rustcrypto")]
#[test]
fn unbuffered_legacy_key_to_a_rustcrypto_server() {
    let setup = crate::cross_provider::setup(false);
    let (mut client, mut server) = connect(&setup);
    assert!(client.error.is_none() && server.error.is_none());
    setup.assert_schemes();
    assert_eq!(
        server.conn.peer_certificates().unwrap(),
        rsa_client().cert_chain()
    );
    exchange(&mut client, &mut server, b"across providers");

    let setup = crate::cross_provider::setup(true);
    let (mut client, mut server) = connect(&setup);
    assert!(setup.client_auth.seen().is_empty());
    request(&mut client, &mut server);
    assert!(client.error.is_none() && server.error.is_none());
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    setup.assert_schemes();
    assert_eq!(
        server.conn.peer_certificates().unwrap(),
        rsa_client().cert_chain()
    );
}
