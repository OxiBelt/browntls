//! The unbuffered connection API with ML-DSA client identities beyond the
//! plain handshake: post-handshake client authentication (RFC 9846
//! §4.6.2) asked for by an unbuffered server and answered by an unbuffered
//! or a buffered client, a server whose verifier lacks the opt-in (in the
//! handshake and after it), an ML-DSA-only server against a client without
//! the opt-in, and, with the RustCrypto provider, both providers in one
//! connection. The plumbing is that of `unbuffered.rs`.

use std::sync::Arc;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::native;
use browntls_core::server::{
    PostHandshakeAuthStatus, UnbufferedServerConnection, WebPkiClientVerifier,
};
use browntls_core::{
    AlertDescription, ClientConfig, ClientConnection, Error, HandshakeKind, PeerIncompatible,
    SignatureScheme,
};

use crate::common::SchemeRecordingClientVerifier;
use crate::identity::{
    Identity, Setup, TLS13_ONLY, client_config, scheme, server_config, server_name,
};
use crate::ml_dsa::Set;
use crate::support::Purpose;
use crate::unbuffered::{Side, pump};

type Client = Side<UnbufferedClientConnection>;
type Server = Side<UnbufferedServerConnection>;

const ML_DSA: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

/// The native provider's client verifier as it comes (no ML-DSA scheme)
/// for `client`'s root, recording the scheme of every signature.
fn verifier_without_the_opt_in(
    client: &Identity,
    mandatory: bool,
) -> Arc<SchemeRecordingClientVerifier> {
    let builder = WebPkiClientVerifier::builder_with_provider(
        client.chain.roots(),
        Arc::new(native::default_provider()),
    );
    let builder = match mandatory {
        true => builder,
        false => builder.allow_unauthenticated(),
    };
    let inner = builder.build().unwrap();
    let offer = inner.supported_verify_schemes();
    assert!(offer.iter().all(|s| !ML_DSA.contains(s)), "{offer:?}");
    SchemeRecordingClientVerifier::new(inner, &offer)
}

/// ML-DSA server and client identities of `set`; the server verifies the
/// client through `client_auth`, in the handshake or, if
/// `after_handshake`, only when asked to after it (the client then offers
/// `post_handshake_auth`). Also returns the client's identity.
fn setup_with(
    set: Set,
    after_handshake: bool,
    client_auth: impl FnOnce(&Identity) -> Arc<SchemeRecordingClientVerifier>,
) -> (Setup, Identity) {
    let server_id = Identity::new(set, Purpose::Server);
    let client_id = Identity::new(set, Purpose::Client);
    let server_auth = server_id.server_verifier();
    let client_auth = client_auth(&client_id);
    let mut client = client_config(&server_auth, Some(&client_id), TLS13_ONLY);
    client.enable_post_handshake_auth = after_handshake;
    let mut server = server_config(&server_id, Some(&client_auth), TLS13_ONLY);
    server.request_client_auth_after_handshake = after_handshake;
    let setup = Setup {
        client: Arc::new(client),
        server: Arc::new(server),
        server_auth,
        client_auth: Some(client_auth),
        server_id,
    };
    (setup, client_id)
}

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

/// Asks for the client's certificate, checks a second request is refused
/// while it is outstanding, and runs the exchange.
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

/// The client signs with its ML-DSA key after the handshake, twice (each
/// request has its own context): the server's verifier sees one
/// signature of the set's scheme per request, and the server reports the
/// client's chain from the first answer on.
#[test]
fn unbuffered_post_handshake_auth_with_an_ml_dsa_client() {
    for set in [Set::MlDsa44, Set::MlDsa87] {
        let (setup, client_id) = setup_with(set, true, Identity::client_verifier);
        let client_auth = setup.client_auth.as_ref().unwrap();
        let (mut client, mut server) = connect(&setup);
        assert!(client.error.is_none() && server.error.is_none());
        assert_eq!(server.conn.handshake_kind(), Some(HandshakeKind::Full));
        assert!(server.conn.peer_certificates().is_none(), "deferred");
        assert!(client_auth.seen().is_empty());
        assert_eq!(setup.server_auth.seen(), [scheme(set)]);
        assert_eq!(server.conn.post_handshake_auth_status(), None);
        for round in 1..=2 {
            request(&mut client, &mut server);
            assert!(client.error.is_none() && server.error.is_none(), "{set:?}");
            assert_eq!(client.conn.post_handshake_auth_responses(), round);
            assert_eq!(
                server.conn.post_handshake_auth_status(),
                Some(PostHandshakeAuthStatus::Authenticated)
            );
            assert_eq!(client_auth.seen(), vec![scheme(set); round as usize]);
            assert_eq!(server.conn.peer_certificates().unwrap(), client_id.served());
            exchange(&mut client, &mut server, b"after authentication");
        }
        // The server's signature is still the one of the handshake.
        assert_eq!(setup.server_auth.seen(), [scheme(set)]);
    }
}

/// Moves records between a buffered client and an unbuffered server until
/// neither has anything to send.
fn pump_buffered(client: &mut ClientConnection, server: &mut Server) {
    for _ in 0..32 {
        server.run();
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        let c = !to_server.is_empty();
        server.pending.extend(to_server);
        server.feed();
        let s = !server.outgoing.is_empty();
        let to_client = std::mem::take(&mut server.outgoing);
        let mut rest = &to_client[..];
        while !rest.is_empty() {
            client.read_tls(&mut rest).unwrap();
            client.process_new_packets().unwrap();
        }
        if !c && !s {
            return;
        }
    }
    panic!("pump did not settle");
}

/// The same answered by a buffered client: the ML-DSA-65
/// CertificateRequest from an unbuffered server, and the client's
/// Certificate, CertificateVerify and Finished back to it.
#[test]
fn buffered_client_answers_an_unbuffered_server_with_ml_dsa() {
    let set = Set::MlDsa65;
    let (setup, client_id) = setup_with(set, true, Identity::client_verifier);
    let client_auth = setup.client_auth.as_ref().unwrap();
    let mut client = ClientConnection::new(setup.client.clone(), server_name()).unwrap();
    let mut server = Side::new(UnbufferedServerConnection::new(setup.server.clone()).unwrap());
    pump_buffered(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.conn.is_handshaking());
    assert!(server.error.is_none());
    assert!(client_auth.seen().is_empty());

    server.conn.request_client_auth().unwrap();
    pump_buffered(&mut client, &mut server);
    assert!(server.error.is_none());
    assert_eq!(client.post_handshake_auth_responses(), 1);
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    assert_eq!(client_auth.seen(), [scheme(set)]);
    assert_eq!(server.conn.peer_certificates().unwrap(), client_id.served());
}

/// A server whose verifier lacks the opt-in lists no ML-DSA scheme in its
/// post-handshake CertificateRequest, so the ML-DSA client answers with
/// an empty Certificate: a decline when client authentication is
/// optional (the connection carries on, without a peer certificate), the
/// end of the connection when it is mandatory.
#[test]
fn unbuffered_post_handshake_auth_declined_without_the_opt_in() {
    for mandatory in [false, true] {
        let (setup, _) = setup_with(Set::MlDsa65, true, |id| {
            verifier_without_the_opt_in(id, mandatory)
        });
        let client_auth = setup.client_auth.as_ref().unwrap();
        let (mut client, mut server) = connect(&setup);
        assert!(client.error.is_none() && server.error.is_none());
        request(&mut client, &mut server);
        assert_eq!(client.conn.post_handshake_auth_responses(), 1);
        assert!(client_auth.seen().is_empty());
        assert!(server.conn.peer_certificates().is_none());
        if mandatory {
            assert_eq!(server.error, Some(Error::NoCertificatesPresented));
            assert_eq!(
                client.error,
                Some(Error::AlertReceived(AlertDescription::CertificateRequired))
            );
            assert_eq!(
                server.conn.post_handshake_auth_status(),
                Some(PostHandshakeAuthStatus::Requested)
            );
        } else {
            assert!(client.error.is_none() && server.error.is_none());
            assert_eq!(
                server.conn.post_handshake_auth_status(),
                Some(PostHandshakeAuthStatus::Declined)
            );
            exchange(&mut client, &mut server, b"anonymous");
        }
    }
}

/// The same refusal in the handshake: mandatory client authentication
/// fails with `NoCertificatesPresented` and the client receives
/// `certificate_required` (as in `cases/mldsa_tls13/negotiation.rs`);
/// optional client authentication completes unauthenticated.
#[test]
fn unbuffered_ml_dsa_client_against_a_verifier_without_the_opt_in() {
    for mandatory in [true, false] {
        let (setup, _) = setup_with(Set::MlDsa44, false, |id| {
            verifier_without_the_opt_in(id, mandatory)
        });
        let client_auth = setup.client_auth.as_ref().unwrap();
        let (mut client, mut server) = connect(&setup);
        assert!(client_auth.seen().is_empty());
        assert!(server.conn.peer_certificates().is_none());
        if mandatory {
            assert_eq!(server.error, Some(Error::NoCertificatesPresented));
            assert_eq!(
                client.error,
                Some(Error::AlertReceived(AlertDescription::CertificateRequired))
            );
        } else {
            assert!(client.error.is_none() && server.error.is_none());
            assert!(!server.conn.is_handshaking());
            exchange(&mut client, &mut server, b"anonymous");
        }
    }
}

/// An ML-DSA-only server against a client without the opt-in: the server
/// finds no scheme its key can sign with and says `handshake_failure`
/// (as in `cases/mldsa_tls13/negotiation.rs`).
#[test]
fn unbuffered_ml_dsa_only_server_against_a_client_without_the_opt_in() {
    let setup = Setup::new(Set::MlDsa65, false);
    let client = ClientConfig::builder_with_provider(Arc::new(native::default_provider()))
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_root_certificates(setup.server_id.chain.roots())
        .with_no_client_auth();
    let client = UnbufferedClientConnection::new(Arc::new(client), server_name()).unwrap();
    let server = UnbufferedServerConnection::new(setup.server.clone()).unwrap();
    let (mut client, mut server) = (Side::new(client), Side::new(server));
    pump(&mut client, &mut server);
    assert_eq!(
        server.error,
        Some(Error::PeerIncompatible(
            PeerIncompatible::NoSignatureSchemesInCommon
        ))
    );
    assert_eq!(
        client.error,
        Some(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
    assert!(setup.server_auth.seen().is_empty());
    assert!(client.conn.peer_certificates().is_none());
}

/// Mutual ML-DSA authentication across the providers
/// (`cross_provider.rs`): the native client verifies the server's
/// RustCrypto signature and RustCrypto's verifier the client's native one,
/// in the handshake and, with ML-DSA-65, after it.
#[cfg(feature = "rustcrypto")]
#[test]
fn unbuffered_ml_dsa_across_providers() {
    for set in [Set::MlDsa44, Set::MlDsa87] {
        let (setup, client_id) = crate::cross_provider::setup(set, false);
        let (mut client, mut server) = connect(&setup);
        assert!(client.error.is_none() && server.error.is_none(), "{set:?}");
        setup.assert_schemes(set);
        assert_eq!(server.conn.peer_certificates().unwrap(), client_id.served());
        assert_eq!(
            client.conn.peer_certificates().unwrap(),
            setup.server_id.served()
        );
        exchange(&mut client, &mut server, b"across providers");
    }

    let set = Set::MlDsa65;
    let (setup, client_id) = crate::cross_provider::setup(set, true);
    let (mut client, mut server) = connect(&setup);
    assert!(client.error.is_none() && server.error.is_none());
    assert!(setup.client_auth.as_ref().unwrap().seen().is_empty());
    request(&mut client, &mut server);
    assert!(client.error.is_none() && server.error.is_none());
    assert_eq!(
        server.conn.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    setup.assert_schemes(set);
    assert_eq!(server.conn.peer_certificates().unwrap(), client_id.served());
}
