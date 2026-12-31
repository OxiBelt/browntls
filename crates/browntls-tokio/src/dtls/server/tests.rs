//! Adapter queue failure coverage.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::poll_fn;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use browntls_core::server::{ProducesTickets, ResolvesServerCertUsingSni};

use super::*;

/// The provider under test: the native one when built, else RustCrypto.
pub(super) fn provider() -> Arc<browntls_core::crypto::CryptoProvider> {
    #[cfg(feature = "native")]
    use browntls_core::crypto::native as p;
    #[cfg(not(feature = "native"))]
    use browntls_core::crypto::rustcrypto as p;
    Arc::new(p::default_provider())
}

/// Seals the cookies of a server.
pub(super) fn cookies() -> Arc<dyn ProducesTickets> {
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
    cookies
}

/// A server configuration without a certificate.
pub(super) fn empty_config() -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new()));
    config.hello_retry_cookies = Some(cookies());
    Arc::new(config)
}

/// Makes `conn` the established association of `owner`.
pub(super) fn insert(server: &mut UdpServer, owner: SocketAddr, conn: ServerConnection) {
    server.peers.insert(
        owner,
        Peer {
            conn,
            started: Duration::ZERO,
            expires: Duration::from_secs(10),
            connected: true,
            ech_retry: false,
            retiring: false,
            client_auth: false,
            early: false,
            serviced_timeout: None,
            out: Vec::new(),
            out_protocol: false,
            refused: None,
            active: owner,
            paths: None,
            probe: None,
            replacements: Vec::new(),
            lookup: None,
        },
    );
}

#[test]
fn ipv6_cookie_identity_serialization_includes_scope_id() {
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1234);
    let scoped = SocketAddr::V6(SocketAddrV6::new(ip, 4433, 0, 2));
    let other_scope = SocketAddr::V6(SocketAddrV6::new(ip, 4433, 0, 3));

    let mut expected = vec![6];
    expected.extend_from_slice(&ip.octets());
    expected.extend_from_slice(&2u32.to_be_bytes());
    expected.extend_from_slice(&4433u16.to_be_bytes());

    assert_eq!(address_bytes(scoped), expected);
    assert_ne!(address_bytes(scoped), address_bytes(other_scope));
}

#[tokio::test]
async fn a_failed_path_reply_is_reported_to_its_association() {
    let config = empty_config();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let owner = SocketAddr::from(([127, 0, 0, 1], 12345));
    // An IPv6 destination on an IPv4 socket: every platform refuses the
    // send (port 0 is refused by Linux but accepted by Windows and macOS).
    let invalid = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
    let mut server = UdpServer::new(config.clone(), socket).unwrap();
    let conn = ServerConnection::new(config, &address_bytes(owner)).unwrap();
    insert(&mut server, owner, conn);
    // A best-effort datagram, sealed for a path its association left,
    // fails alone.
    server.replies.push_back((None, invalid, vec![0]));
    poll_fn(|cx| {
        let result = server.poll_output(cx, &mut 4, Some(owner));
        assert!(result.is_ok());
        if server.replies.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert!(server.connection(owner).is_some());
    assert!(server.events.is_empty());
    // A socket error on one failed reply discards the rest of that
    // association's batch and is observable to both callers and events.
    server.replies.push_back((Some(owner), invalid, vec![1]));
    server.replies.push_back((Some(owner), invalid, vec![2]));
    let error = poll_fn(|cx| {
        let result = server.poll_output(cx, &mut 4, Some(owner));
        if result.is_ok() && !server.replies.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(result)
        }
    })
    .await;
    assert!(error.is_err());
    assert!(server.replies.is_empty());
    assert!(server.connection(owner).is_none());
    assert!(matches!(
        server.events.pop_front(),
        Some(ServerEvent::Failed(peer, _)) if peer == owner
    ));
}
