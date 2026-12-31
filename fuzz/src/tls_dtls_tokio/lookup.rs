//! Live OCSP lookups through the Tokio adapters, for the authentication
//! program (`pha.rs`): the fetchers of its server and listener, and a
//! client that looks its server's certificate up in the handshake.
//!
//! Checked properties: every handshake or authentication that needs a
//! lookup completes once it was answered, also when the first answer asks
//! again and when the operation that waited was cancelled, and never
//! without a fetch; a client without a fetcher fails with `Unsupported`.

use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use browntls_core::revocation::RevocationQuery;
use browntls_tokio::dtls::{UdpClient, UdpServer};
use browntls_tokio::revocation::{FetchLimits, RevocationFetcher};

use super::*;

/// Counts the fetches of one [`RevocationFetcher`].
pub(super) type Fetches = Arc<AtomicU8>;

/// Every second lookup is asked again (see `setup::pha_configs`); each
/// takes a moment, so that its connection waits.
pub(super) fn fetcher() -> (Arc<RevocationFetcher>, Fetches) {
    let fetches = Fetches::default();
    let count = fetches.clone();
    let fetch = move |query: RevocationQuery, _: FetchLimits| {
        assert_eq!(query.request_der(), [0x30, 0]);
        let answer = 1 + count.fetch_add(1, Ordering::SeqCst) % 2;
        async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            Ok(vec![answer])
        }
    };
    // Nothing is remembered: every query is a fetch.
    let fetcher = RevocationFetcher::builder(fetch)
        .cache_ttl(Duration::ZERO)
        .build();
    (Arc::new(fetcher), fetches)
}

/// A client's lookups of its server, two handshakes on one fetcher, and a
/// client without one.
pub(super) async fn client(rustcrypto: bool) {
    let side = Side {
        rustcrypto,
        versions: 0,
        suites: 0xff,
    };
    let configs = setup::configs(&Choice {
        client: side,
        server: side,
        key_type: 0,
        server_group: None,
        cookies: true,
        defer: true,
    });
    let config = configs.client.expect("client config");
    let server_config = configs.server.expect("server config");
    let (fetcher, fetches) = fetcher();
    for attached in [true, true, false] {
        let mut server = UdpServer::new(server_config.clone(), socket().await).expect("server");
        server.set_read_timeout(Some(LIMIT));
        let transport = connected_socket(server.socket().local_addr().unwrap()).await;
        let peer = transport.local_addr().unwrap();
        let mut client =
            UdpClient::new(config.clone(), setup::localhost(), transport).expect("client");
        client.set_timeout(Some(LIMIT));
        if !attached {
            server.set_read_timeout(Some(Duration::from_millis(20)));
            let refused = AtomicBool::new(false);
            let handshake = async {
                let result = client.complete_handshake().await;
                refused.store(true, Ordering::SeqCst);
                result
            };
            // The server serves until the client gave up.
            let serving = async {
                while !refused.load(Ordering::SeqCst) {
                    let err = server.next_event().await.expect_err("no client");
                    assert_eq!(err.kind(), ErrorKind::TimedOut);
                }
            };
            let (handshake, ()) = together(handshake, serving).await;
            assert_eq!(handshake.unwrap_err().kind(), ErrorKind::Unsupported);
            reached("client lookup refused");
            continue;
        }
        client.set_revocation_fetcher(fetcher.clone());
        let before = fetches.load(Ordering::SeqCst);
        cancel_pending(client.complete_handshake()).await;
        let (handshake, event) = together(client.complete_handshake(), server.next_event()).await;
        handshake.expect("looked up handshake");
        connected(event.unwrap(), peer);
        assert!(fetches.load(Ordering::SeqCst) > before);
        assert!(client.connection().pending_revocation().is_none());
        reached("client lookup");
    }
}
