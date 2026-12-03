//! Exported authenticators (RFC 9261) through the Tokio DTLS adapters,
//! part of the post-handshake authentication program: the client's own
//! methods against the event server's connection and against a session
//! handle's calls through the driver.
//!
//! Checked properties: every sequence (server authentication on the
//! client's request, client authentication on the server's, the empty
//! authenticator, a spontaneous server authenticator) validates to the
//! certificates that made it; a tampered authenticator fails with
//! `InvalidData` wrapping `DecryptError` and leaves the association
//! usable; a session refuses oversized input with `InvalidInput`.

use std::io::ErrorKind;
use std::sync::Arc;

use browntls_core::Error;
use browntls_core::dtls::ServerConnection;
use browntls_core::exported_authenticator::AuthenticatorRequestExtensions;
use browntls_core::sign::CertifiedKey;
use browntls_tokio::dtls::{UdpClient, UdpSession};

use super::{bounded, reached, setup};
use crate::tls_conn::setup::Pki;

struct Keys {
    server: Arc<CertifiedKey>,
    client: CertifiedKey,
}

fn keys(rustcrypto: bool) -> Keys {
    let pki = Pki::get();
    let provider = setup::provider(rustcrypto);
    Keys {
        server: Arc::new(
            CertifiedKey::from_der(pki.server_chain.clone(), pki.server_key(), provider)
                .expect("server key"),
        ),
        client: CertifiedKey::from_der(pki.client_chain.clone(), pki.client_key(), provider)
            .expect("client key"),
    }
}

/// Flips the last byte of `auth` when `tamper` is set.
fn spoil(mut auth: Vec<u8>, tamper: bool) -> Vec<u8> {
    if tamper {
        *auth
            .last_mut()
            .expect("an authenticator ends in a Finished") ^= 1;
    }
    auth
}

/// Checks a validation's result: the expected chain, or for a tampered
/// authenticator the refusal of its Finished.
fn check<T: PartialEq + std::fmt::Debug>(result: std::io::Result<T>, expected: T, tamper: bool) {
    match result {
        Ok(got) if !tamper => assert_eq!(got, expected),
        Err(err) if tamper => {
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            let inner = err.get_ref().and_then(|e| e.downcast_ref::<Error>());
            assert_eq!(inner, Some(&Error::DecryptError));
        }
        other => panic!("tamper {tamper}: {other:?}"),
    }
}

/// Every sequence between `client` and the event server's `conn`.
pub(super) async fn with_event_server(
    client: &mut UdpClient,
    conn: &mut ServerConnection,
    rustcrypto: bool,
    tamper: bool,
) {
    let keys = keys(rustcrypto);
    let pki = Pki::get();
    let none = AuthenticatorRequestExtensions::default();
    let request = client.request_authenticator(b"ea client", &none).unwrap();
    let auth = conn
        .authenticator(Some(&request), Some(&keys.server))
        .unwrap();
    let result = bounded(client.validate_authenticator(Some(&request), &spoil(auth, tamper))).await;
    check(result, Some(pki.server_chain.clone()), tamper);
    for (context, key) in [
        (&b"ea server"[..], Some(&keys.client)),
        (b"ea declined", None),
    ] {
        let request = conn.request_authenticator(context, &none).unwrap();
        let auth = bounded(client.authenticator(&request, key)).await.unwrap();
        let result = conn.validate_authenticator(&request, &spoil(auth, tamper));
        let expected = key.map(|_| pki.client_chain.clone());
        check(
            result.map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e)),
            expected,
            tamper,
        );
    }
    let auth = conn.authenticator(None, Some(&keys.server)).unwrap();
    let result = bounded(client.validate_authenticator(None, &spoil(auth, tamper))).await;
    check(result, Some(pki.server_chain.clone()), tamper);
    reached("event server authenticators");
}

/// Every sequence between `client` and `session`, through the driver.
pub(super) async fn with_session(
    client: &mut UdpClient,
    session: &UdpSession,
    rustcrypto: bool,
    tamper: bool,
) {
    let keys = keys(rustcrypto);
    let pki = Pki::get();
    let none = AuthenticatorRequestExtensions::default();
    let request = client.request_authenticator(b"ea client", &none).unwrap();
    let auth = bounded(session.authenticator(Some(&request), Some(keys.server.clone())))
        .await
        .unwrap();
    let result = bounded(client.validate_authenticator(Some(&request), &spoil(auth, tamper))).await;
    check(result, Some(pki.server_chain.clone()), tamper);
    for (context, key) in [
        (&b"ea server"[..], Some(&keys.client)),
        (b"ea declined", None),
    ] {
        let request = bounded(session.request_authenticator(context, &none))
            .await
            .unwrap();
        let auth = bounded(client.authenticator(&request, key)).await.unwrap();
        let result = bounded(session.validate_authenticator(&request, &spoil(auth, tamper))).await;
        check(result, key.map(|_| pki.client_chain.clone()), tamper);
    }
    let auth = bounded(session.authenticator(None, Some(keys.server.clone())))
        .await
        .unwrap();
    let result = bounded(client.validate_authenticator(None, &spoil(auth, tamper))).await;
    check(result, Some(pki.server_chain.clone()), tamper);
    let big = vec![0; 65_536];
    let refused = bounded(session.request_authenticator(&big, &none)).await;
    assert_eq!(refused.unwrap_err().kind(), ErrorKind::InvalidInput);
    reached("session authenticators");
}
