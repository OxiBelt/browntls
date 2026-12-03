//! Datagrams the socket refuses as too big (`EMSGSIZE`): handshake output
//! backs off, application data is dropped with an error for its sender.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::OnceLock;

use browntls_core::dtls::is_datagram_too_big;

use super::*;

/// The platform's `EMSGSIZE` (or `WSAEMSGSIZE`, 10040), as `browntls_core`
/// recognises it.
pub(super) fn too_big_error() -> Option<io::Error> {
    static CODE: OnceLock<Option<i32>> = OnceLock::new();
    let code = CODE.get_or_init(|| {
        (1..=10_040).find(|&code| is_datagram_too_big(&io::Error::from_raw_os_error(code)))
    });
    code.map(io::Error::from_raw_os_error)
}

fn refused() -> Poll<io::Result<usize>> {
    Poll::Ready(Err(too_big_error().unwrap()))
}

#[test]
fn a_datagram_too_big_is_handed_to_the_connection() {
    if too_big_error().is_none() {
        return;
    }
    let mut out = vec![0; 1200];
    let mut size = None;
    let too_big = |len| {
        size = Some(len);
        true
    };
    let result = poll_send_output(&mut out, true, too_big, |_| refused());
    assert!(matches!(result, Poll::Ready(Ok(()))));
    assert_eq!(size, Some(1200));
    assert!(out.is_empty());

    // Nothing smaller left: the error stands, and the datagram, which
    // can never go, is dropped.
    let mut out = vec![0; 256];
    let result = poll_send_output(&mut out, true, |_| false, |_| refused());
    assert!(matches!(result, Poll::Ready(Err(_))));
    assert!(out.is_empty());

    // Other errors do not concern the datagram size.
    let mut out = vec![0; 256];
    let result = poll_send_output(
        &mut out,
        true,
        |_| panic!("not too big"),
        |_| Poll::Ready(Err(io::ErrorKind::PermissionDenied.into())),
    );
    assert!(matches!(result, Poll::Ready(Err(_))));
    assert_eq!(out.len(), 256);
}

#[test]
fn application_data_too_big_fails_without_touching_the_connection() {
    if too_big_error().is_none() {
        return;
    }
    let mut out = vec![0; 1200];
    let result = poll_send_output(
        &mut out,
        false,
        |_| panic!("application data is not handshake output"),
        |_| refused(),
    );
    match result {
        Poll::Ready(Err(err)) => assert!(is_datagram_too_big(&err)),
        other => panic!("{other:?}"),
    }
    assert!(out.is_empty());
}

#[cfg(any(feature = "native", feature = "rustcrypto"))]
mod adapters {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use browntls_core::{ClientConfig, RootCertStore, ServerConfig};
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);
    /// Large enough that a refusal of it as handshake output would back
    /// off to a smaller size and succeed instead of failing.
    const DATA: [u8; 1000] = [7; 1000];

    fn provider() -> Arc<browntls_core::crypto::CryptoProvider> {
        #[cfg(feature = "native")]
        let provider = browntls_core::crypto::native::default_provider();
        #[cfg(not(feature = "native"))]
        let provider = browntls_core::crypto::rustcrypto::default_provider();
        Arc::new(provider)
    }

    fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&browntls_core::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], PrivateKeyDer::from(key))
            .unwrap();
        #[cfg(feature = "native")]
        let cookies = Arc::new(
            browntls_core::ticketer::TicketRotator::new(3600, || {
                Ok(Box::new(
                    browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
                ))
            })
            .unwrap(),
        );
        #[cfg(not(feature = "native"))]
        let cookies = browntls_core::crypto::rustcrypto::Ticketer::new().unwrap();
        server.hello_retry_cookies = Some(cookies);
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&browntls_core::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (Arc::new(server), Arc::new(client))
    }

    async fn connected() -> (UdpServer, UdpClient, SocketAddr) {
        let (server_config, client_config) = configs();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut server = UdpServer::new(server_config, socket).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = UdpClient::new(client_config, name, socket).unwrap();
        let (event, done) = timeout(WAIT, async {
            tokio::join!(server.next_event(), client.complete_handshake())
        })
        .await
        .unwrap();
        done.unwrap();
        let peer = match event.unwrap() {
            ServerEvent::Connected(peer) => peer,
            event => panic!("expected a connection, got {event:?}"),
        };
        // Let the last handshake messages and their ACKs settle, so that
        // only application data meets the refusing socket.
        server.set_read_timeout(Some(Duration::from_millis(200)));
        client.set_timeout(Some(Duration::from_millis(200)));
        let mut buf = vec![0; MAX_DATAGRAM];
        let (event, received) = tokio::join!(server.next_event(), client.recv(&mut buf));
        assert_eq!(event.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(received.unwrap_err().kind(), io::ErrorKind::TimedOut);
        (server, client, peer)
    }

    /// Polls `future` once, expecting it to wait, then drops it.
    fn cancel(future: impl Future) {
        let future = pin!(future);
        assert!(
            future
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    #[tokio::test]
    async fn the_client_drops_application_data_too_big_and_keeps_going() {
        if too_big_error().is_none() {
            return;
        }
        let (mut server, mut client, peer) = connected().await;
        let mut buf = vec![0; MAX_DATAGRAM];

        // The send's own datagram: its error, and the connection stays.
        client.send_hook = SendHook::TooBig;
        assert!(is_datagram_too_big(&client.send(&DATA).await.unwrap_err()));

        // A cancelled send's datagram fails the operation that sends it.
        client.send_hook = SendHook::Pending;
        cancel(client.send(&DATA));
        client.send_hook = SendHook::TooBig;
        let err = client.recv(&mut buf).await.unwrap_err();
        assert!(is_datagram_too_big(&err), "{err:?}");

        client.send_hook = SendHook::Off;
        client.send(b"after").await.unwrap();
        match timeout(WAIT, server.next_event()).await.unwrap().unwrap() {
            ServerEvent::Received(from, data) => {
                assert_eq!((from, &data[..]), (peer, &b"after"[..]));
            }
            event => panic!("expected data, got {event:?}"),
        }
    }

    #[tokio::test]
    async fn the_server_drops_application_data_too_big_and_keeps_the_peer() {
        if too_big_error().is_none() {
            return;
        }
        let (mut server, mut client, peer) = connected().await;
        let mut buf = vec![0; MAX_DATAGRAM];

        // The send's own datagram: its error, and the association stays.
        server.send_hook = SendHook::TooBig;
        let err = server.send_to(&DATA, peer).await.unwrap_err();
        assert!(is_datagram_too_big(&err), "{err:?}");
        assert!(server.connection(peer).is_some());

        // A cancelled send's datagram, sent by another operation: dropped
        // without an error or an event, and the association stays.
        server.send_hook = SendHook::Pending;
        cancel(server.send_to(&DATA, peer));
        server.send_hook = SendHook::TooBig;
        let err = server.next_event().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(server.connection(peer).is_some());

        server.send_hook = SendHook::Off;
        server.send_to(b"after", peer).await.unwrap();
        client.set_timeout(Some(WAIT));
        match client.recv(&mut buf).await.unwrap() {
            Recv::Data(len) => assert_eq!(&buf[..len], b"after"),
            other => panic!("expected data, got {other:?}"),
        }
    }
}
