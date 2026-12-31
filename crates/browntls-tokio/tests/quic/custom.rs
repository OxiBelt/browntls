//! Sessions over a core driver the application set up itself.
#![cfg(feature = "ocsp")]

use std::sync::atomic::{AtomicUsize, Ordering};

use browntls_core::quic::{ClientConnection, Driver, ServerConnection};
use browntls_core::revocation::RevocationStatus;
use browntls_core::server::WebPkiClientVerifier;
use browntls_core::{CertificateError, Error as CoreError};
use browntls_tokio::revocation::RevocationFetcher;

use super::*;
use common::status::{self, GOOD};

/// A fetcher that takes a few polls to answer `response`, and its count
/// of fetches begun.
fn fetcher(response: &'static [u8]) -> (Arc<RevocationFetcher>, Arc<AtomicUsize>) {
    let fetches = Arc::new(AtomicUsize::new(0));
    let count = fetches.clone();
    let fetcher = RevocationFetcher::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
        async move {
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            Ok(response.to_vec())
        }
    });
    (Arc::new(fetcher), fetches)
}

/// A client session over a driver of its own, and a server session.
fn sessions(pki: &Pki) -> (Session<Carrier>, Session<Carrier>) {
    let (c, mut s) = pair();
    // Keep the certificate and Finished together, so that the lookup
    // leaves an unread suffix in the session.
    s.write_size = 8192;
    let config = Arc::new(status::client_config(pki, &TLS13));
    let conn = ClientConnection::new(config, Version::V1, localhost(), vec![1]).unwrap();
    let client = Session::new(Driver::client(conn).unwrap(), c);
    let server = Acceptor::new(Arc::new(pki.server_config(&TLS13)))
        .accept(Version::V1, vec![2], s)
        .unwrap();
    (client, server)
}

#[tokio::test]
async fn a_custom_driver_gets_live_status() {
    let pki = Pki::new();
    let (fetcher, fetches) = fetcher(GOOD);
    // The second handshake is given the remembered response.
    for _ in 0..2 {
        let (client, mut server) = sessions(&pki);
        let mut client = client.revocation_fetcher(fetcher.clone());
        handshakes(&mut client, &mut server).await.unwrap();
        assert_eq!(
            client.connection().peer_revocation_status(),
            Some(RevocationStatus::Good)
        );
        check(&client, 2);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}

/// Without a fetcher the query is unavailable, and a refused response
/// fails the handshake: the verifier decides either way.
#[tokio::test]
async fn a_custom_driver_keeps_the_verifier_decision() {
    let pki = Pki::new();
    let (refused, fetches) = fetcher(b"refused");
    for (attach, reason) in [
        (false, CertificateError::UnknownRevocationStatus),
        (true, CertificateError::InvalidOcspResponse),
    ] {
        let (mut client, mut server) = sessions(&pki);
        if attach {
            client = client.revocation_fetcher(refused.clone());
        }
        let result = handshakes(&mut client, &mut server).await;
        assert!(
            matches!(
                &result,
                Err(Error::Tls { source: CoreError::InvalidCertificate(r), .. }) if *r == reason
            ),
            "{result:?}"
        );
        assert!(!client.is_complete());
        assert_eq!(fetches.load(Ordering::SeqCst), usize::from(attach));
    }
}

/// Replacing the fetcher while its lookup runs asks the new one.
#[tokio::test]
async fn a_replaced_fetcher_answers_the_outstanding_query() {
    let pki = Pki::new();
    let begun = Arc::new(AtomicUsize::new(0));
    let count = begun.clone();
    let stalled = Arc::new(RevocationFetcher::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
        std::future::pending()
    }));
    let (client, mut server) = sessions(&pki);
    let mut client = client.revocation_fetcher(stalled);
    let waiting = poll_fn(|cx| {
        let _ = server.poll_handshake(cx);
        assert!(client.poll_handshake(cx).is_pending());
        match begun.load(Ordering::SeqCst) {
            0 => Poll::Pending,
            _ => Poll::Ready(()),
        }
    });
    timeout(Duration::from_secs(10), waiting).await.unwrap();
    assert!(client.connection().pending_revocation().is_some());

    let (fetcher, fetches) = fetcher(GOOD);
    let mut client = client.revocation_fetcher(fetcher);
    handshakes(&mut client, &mut server).await.unwrap();
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    check(&client, 2);
}

/// A server over its own driver fetches the status of a client
/// certificate.
#[tokio::test]
async fn a_custom_server_driver_gets_live_status() {
    use browntls_core::revocation::{RevocationDigests, RevocationPolicy};
    use browntls_core::time_provider::DefaultTimeProvider;

    let pki = Pki::new();
    #[cfg(feature = "native")]
    let digests = RevocationDigests::native();
    #[cfg(not(feature = "native"))]
    let digests = RevocationDigests::rustcrypto();
    let policy = RevocationPolicy::new(digests).with_live_ocsp(Arc::new(DefaultTimeProvider));
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(pki.roots()), common::provider())
            .with_revocation_policy(policy.best_effort())
            .build()
            .unwrap();
    let config = ServerConfig::builder_with_provider(common::provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pki.server_chain.clone(), pki.server_key())
        .unwrap();
    let (c, s) = pair();
    let mut client = Connector::new(Arc::new(pki.client_config_with_cert(&TLS13)))
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let conn = ServerConnection::new(Arc::new(config), Version::V1, vec![2]).unwrap();
    // An answer the verifier cannot use, which its policy lets pass.
    let failing = Arc::new(AtomicUsize::new(0));
    let count = failing.clone();
    let fetcher = RevocationFetcher::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
        async { Err(io::ErrorKind::Unsupported.into()) }
    });
    let mut server =
        Session::new(Driver::server(conn).unwrap(), s).revocation_fetcher(Arc::new(fetcher));
    handshakes(&mut client, &mut server).await.unwrap();
    assert_eq!(failing.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.connection().peer_revocation_status(),
        Some(RevocationStatus::Indeterminate)
    );
}
