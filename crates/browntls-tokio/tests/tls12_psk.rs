//! The TLS 1.2 PSK cipher suites (RFC 4279, RFC 5489, RFC 6655, RFC 7905,
//! RFC 8442) through the buffered, unbuffered and lazy Tokio stream
//! adapters, and DTLS 1.2 through the Tokio UDP client.

#![cfg(all(feature = "tls12", any(feature = "native", feature = "rustcrypto")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::CryptoProvider;
use browntls_core::psk::Tls12Psk;
use browntls_core::server::{Acceptor, UnbufferedAcceptor};
use browntls_core::{ClientConfig, ProtocolVersion, ServerConfig, SupportedCipherSuite, version};
use browntls_tokio::{TlsAcceptor, TlsConnector};
use common::{Pki, localhost};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(20);
const IDENTITY: &[u8] = b"tokio-tls12-psk";

fn key() -> Arc<Tls12Psk> {
    Arc::new(Tls12Psk::new(IDENTITY.to_vec(), vec![0x2e; 32]).unwrap())
}

/// The provider's TLS 1.2 PSK suites.
fn psk_suites() -> &'static [SupportedCipherSuite] {
    #[cfg(feature = "native")]
    return browntls_core::crypto::native::TLS12_PSK_CIPHER_SUITES;
    #[cfg(not(feature = "native"))]
    return browntls_core::crypto::rustcrypto::TLS12_PSK_CIPHER_SUITES;
}

/// The provider's TLS 1.2 PSK suites alone, or `suite` alone.
fn provider(suite: Option<SupportedCipherSuite>) -> Arc<CryptoProvider> {
    let mut provider = (*common::provider()).clone();
    provider.cipher_suites = match suite {
        Some(suite) => vec![suite],
        None => psk_suites().to_vec(),
    };
    Arc::new(provider)
}

/// The suites of RFC 7905 (ChaCha20-Poly1305) and RFC 6655 (`PSK` with
/// AES-CCM) the provider has.
fn rfc7905_and_rfc6655_suites() -> Vec<SupportedCipherSuite> {
    let suites: Vec<_> = psk_suites()
        .iter()
        .copied()
        .filter(|s| {
            let name = format!("{:?}", s.suite());
            name.contains("CHACHA20") || (name.starts_with("TLS_PSK_") && name.contains("CCM"))
        })
        .collect();
    // Two ChaCha20-Poly1305 suites in both providers, four AES-CCM ones in
    // the native provider.
    let expected = if cfg!(feature = "native") { 6 } else { 2 };
    assert_eq!(suites.len(), expected, "{suites:?}");
    suites
}

fn client_config(pki: &Pki) -> Arc<ClientConfig> {
    client_config_with(pki, None)
}

fn client_config_with(pki: &Pki, suite: Option<SupportedCipherSuite>) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider(suite))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    config.tls12_psks = vec![key()];
    Arc::new(config)
}

fn server_config() -> Arc<ServerConfig> {
    server_config_with(None)
}

fn server_config_with(suite: Option<SupportedCipherSuite>) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider(suite))
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_tls12_psks_only(Arc::new(vec![key()])),
    )
}

fn assert_psk(common: &browntls_core::CommonState) {
    assert_eq!(common.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(common.external_psk_identity(), Some(IDENTITY));
    assert!(common.peer_certificates().is_none());
}

/// Sends a request one way and its reverse back.
async fn exchange<C, S>(client: &mut C, server: &mut S)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    client.write_all(b"tls 1.2 psk request").await.unwrap();
    client.flush().await.unwrap();
    let mut request = [0; 19];
    server.read_exact(&mut request).await.unwrap();
    request.reverse();
    server.write_all(&request).await.unwrap();
    server.flush().await.unwrap();
    let mut reply = [0; 19];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"tseuqer ksp 2.1 slt");
}

#[tokio::test]
async fn buffered_streams() {
    let pki = Pki::new();
    let (client_io, server_io) = duplex(64 * 1024);
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            TlsConnector::from(client_config(&pki)).connect(localhost(), client_io),
            TlsAcceptor::from(server_config()).accept(server_io),
        )
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_psk(client.get_ref().1);
    assert_psk(server.get_ref().1);
    timeout(LIMIT, exchange(&mut client, &mut server))
        .await
        .unwrap();
}

#[tokio::test]
async fn unbuffered_streams() {
    use browntls_tokio::unbuffered;

    let pki = Pki::new();
    let (client_io, server_io) = duplex(64 * 1024);
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            unbuffered::TlsConnector::from(client_config(&pki)).connect(localhost(), client_io),
            unbuffered::TlsAcceptor::from(server_config()).accept(server_io),
        )
    })
    .await
    .unwrap();
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_psk(client.get_ref().1);
    assert_psk(server.get_ref().1);
    timeout(LIMIT, exchange(&mut client, &mut server))
        .await
        .unwrap();
}

/// Each suite of RFC 7905 and RFC 6655 through the buffered and the
/// unbuffered Tokio streams.
#[tokio::test]
async fn rfc7905_and_rfc6655_suites_through_both_streams() {
    use browntls_tokio::unbuffered;

    let pki = Pki::new();
    for suite in rfc7905_and_rfc6655_suites() {
        let (client_config, server_config) = (
            client_config_with(&pki, Some(suite)),
            server_config_with(Some(suite)),
        );
        let (client_io, server_io) = duplex(64 * 1024);
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(
                TlsConnector::from(client_config.clone()).connect(localhost(), client_io),
                TlsAcceptor::from(server_config.clone()).accept(server_io),
            )
        })
        .await
        .unwrap();
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        assert_psk(client.get_ref().1);
        assert_eq!(client.get_ref().1.negotiated_cipher_suite(), Some(suite));
        assert_eq!(server.get_ref().1.negotiated_cipher_suite(), Some(suite));
        timeout(LIMIT, exchange(&mut client, &mut server))
            .await
            .unwrap();

        let (client_io, server_io) = duplex(64 * 1024);
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(
                unbuffered::TlsConnector::from(client_config).connect(localhost(), client_io),
                unbuffered::TlsAcceptor::from(server_config).accept(server_io),
            )
        })
        .await
        .unwrap();
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        assert_psk(server.get_ref().1);
        assert_eq!(client.get_ref().1.negotiated_cipher_suite(), Some(suite));
        assert_eq!(server.get_ref().1.negotiated_cipher_suite(), Some(suite));
        timeout(LIMIT, exchange(&mut client, &mut server))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn lazy_acceptors() {
    use browntls_tokio::unbuffered;

    let pki = Pki::new();
    let (client_io, server_io) = duplex(64 * 1024);
    let server = async {
        let start = browntls_tokio::LazyConfigAcceptor::new(Acceptor::default(), server_io).await?;
        start.into_stream(server_config()).await
    };
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            TlsConnector::from(client_config(&pki)).connect(localhost(), client_io),
            server,
        )
    })
    .await
    .unwrap();
    assert_psk(client.unwrap().get_ref().1);
    assert_psk(server.unwrap().get_ref().1);

    let (client_io, server_io) = duplex(64 * 1024);
    let server = async {
        let start =
            unbuffered::LazyConfigAcceptor::new(UnbufferedAcceptor::new(), server_io).await?;
        start.into_stream(server_config()).await
    };
    let (client, server) = timeout(LIMIT, async {
        tokio::join!(
            unbuffered::TlsConnector::from(client_config(&pki)).connect(localhost(), client_io),
            server,
        )
    })
    .await
    .unwrap();
    assert_psk(client.unwrap().get_ref().1);
    assert_psk(server.unwrap().get_ref().1);
}

/// An identity the server does not know fails both ends: by default at the
/// client's Finished, as for a wrong key (RFC 4279 §2); at once with
/// `reveal_unknown_psk_identities`.
#[tokio::test]
async fn unknown_identity() {
    let pki = Pki::new();
    let mut config = (*client_config(&pki)).clone();
    config.tls12_psks = vec![Arc::new(
        Tls12Psk::new(b"stranger".to_vec(), vec![0x2e; 32]).unwrap(),
    )];
    let config = Arc::new(config);
    for reveal in [false, true] {
        let mut server_config = (*server_config()).clone();
        server_config.reveal_unknown_psk_identities = reveal;
        let (client_io, server_io) = duplex(64 * 1024);
        let (client, server) = timeout(LIMIT, async {
            tokio::join!(
                TlsConnector::from(config.clone()).connect(localhost(), client_io),
                TlsAcceptor::from(Arc::new(server_config)).accept(server_io),
            )
        })
        .await
        .unwrap();
        let server = server.unwrap_err();
        let client = client.unwrap_err();
        let (server_error, client_alert) = match reveal {
            false => (
                browntls_core::Error::DecryptError,
                browntls_core::AlertDescription::BadRecordMac,
            ),
            true => (
                browntls_core::Error::PeerIncompatible(
                    browntls_core::PeerIncompatible::UnknownPskIdentity,
                ),
                browntls_core::AlertDescription::UnknownPSKIdentity,
            ),
        };
        assert_eq!(common::tls_error(&server), Some(&server_error));
        assert_eq!(
            common::tls_error(&client),
            Some(&browntls_core::Error::AlertReceived(client_alert))
        );
    }
}

/// DTLS 1.2 with a PSK suite through the Tokio UDP client and server.
#[cfg(feature = "dtls")]
#[tokio::test]
async fn dtls12_udp() {
    dtls12_udp_with(None).await;
}

/// DTLS 1.2 with each suite of RFC 7905 and RFC 6655 (both name DTLS).
#[cfg(feature = "dtls")]
#[tokio::test]
async fn dtls12_udp_rfc7905_and_rfc6655_suites() {
    for suite in rfc7905_and_rfc6655_suites() {
        dtls12_udp_with(Some(suite)).await;
    }
}

#[cfg(feature = "dtls")]
async fn dtls12_udp_with(suite: Option<SupportedCipherSuite>) {
    use browntls_core::dtls::{ClientConnection, Versions};
    use browntls_tokio::dtls::{ServerEvent, UdpClient, UdpServer};
    use tokio::net::UdpSocket;

    let pki = Pki::new();
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server_socket.local_addr().unwrap();
    let mut config = (*server_config_with(suite)).clone();
    #[cfg(feature = "native")]
    {
        config.hello_retry_cookies = Some(Arc::new(
            browntls_core::ticketer::TicketRotator::new(3600, || {
                Ok(Box::new(
                    browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
                ))
            })
            .unwrap(),
        ));
    }
    #[cfg(not(feature = "native"))]
    {
        config.hello_retry_cookies =
            Some(browntls_core::crypto::rustcrypto::Ticketer::new().unwrap());
    }
    let mut server =
        UdpServer::new_with_versions(Arc::new(config), server_socket, Versions::V1_2).unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_socket.connect(address).await.unwrap();
    let conn = ClientConnection::new_with_versions(
        client_config_with(&pki, suite),
        localhost(),
        Versions::V1_2,
    )
    .unwrap();
    let mut client = UdpClient::from_connection(conn, client_socket).unwrap();

    let server_side = async {
        loop {
            match server.next_event().await.unwrap() {
                ServerEvent::Received(peer, data) => {
                    let mut reply = data.clone();
                    reply.reverse();
                    server.send_to(&reply, peer).await.unwrap();
                    let conn = server.connection(peer).unwrap();
                    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::DTLSv1_2));
                    assert_eq!(conn.external_psk_identity(), Some(IDENTITY));
                    assert!(conn.peer_certificates().is_none());
                    if let Some(suite) = suite {
                        assert_eq!(conn.negotiated_cipher_suite(), Some(suite));
                    }
                    return;
                }
                _ => continue,
            }
        }
    };
    let client_side = async {
        client.complete_handshake().await.unwrap();
        assert_eq!(
            client.connection().protocol_version(),
            Some(ProtocolVersion::DTLSv1_2)
        );
        assert_eq!(client.connection().external_psk_identity(), Some(IDENTITY));
        client.send(b"datagram").await.unwrap();
        let mut buf = [0; 64];
        loop {
            if let browntls_tokio::dtls::Recv::Data(n) = client.recv(&mut buf).await.unwrap() {
                assert_eq!(&buf[..n], b"margatad");
                return;
            }
        }
    };
    timeout(LIMIT, async { tokio::join!(server_side, client_side) })
        .await
        .unwrap();
}
