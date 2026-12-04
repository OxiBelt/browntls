//! DTLS-SRTP (RFC 5764) through the Tokio DTLS adapters: the event server
//! with its client, and the session layer, over loopback UDP.
#![cfg(all(feature = "dtls", any(feature = "native", feature = "rustcrypto")))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::{Settings, SrtpProtectionProfile as P, SrtpSettings, Versions};
use browntls_core::{ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use browntls_tokio::dtls::{Recv, ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use common::Pki;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(10);

fn config(pki: &Pki, version: &'static SupportedProtocolVersion) -> Arc<ServerConfig> {
    let mut config = pki.server_config_with_client_auth(version);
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
    config.hello_retry_cookies = Some(cookies);
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

fn versions() -> Vec<(&'static SupportedProtocolVersion, Versions, ProtocolVersion)> {
    vec![
        (
            &browntls_core::version::TLS13,
            Versions::V1_3,
            ProtocolVersion::DTLSv1_3,
        ),
        #[cfg(feature = "tls12")]
        (
            &browntls_core::version::TLS12,
            Versions::V1_2,
            ProtocolVersion::DTLSv1_2,
        ),
    ]
}

fn server_settings(versions: Versions) -> Settings {
    Settings::default().with_versions(versions).with_srtp(
        SrtpSettings::new(&[P::SRTP_AES128_CM_HMAC_SHA1_80, P::SRTP_AEAD_AES_256_GCM])
            .unwrap()
            .with_mki_accepted(true),
    )
}

fn client_settings(versions: Versions) -> Settings {
    Settings::default().with_versions(versions).with_srtp(
        SrtpSettings::new(&[P::SRTP_AEAD_AES_256_GCM, P::SRTP_AES128_CM_HMAC_SHA1_80])
            .unwrap()
            .with_mki(&[0x5e])
            .unwrap(),
    )
}

async fn client(
    pki: &Pki,
    version: &'static SupportedProtocolVersion,
    server: std::net::SocketAddr,
    settings: Settings,
) -> UdpClient {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server).await.unwrap();
    UdpClient::new_with_settings(
        Arc::new(pki.client_config_with_cert(version)),
        common::localhost(),
        socket,
        settings,
    )
    .unwrap()
}

#[tokio::test]
async fn event_server_and_client_agree_on_srtp_keys() {
    timeout(DEADLINE, async {
        let pki = Pki::new();
        for (tls, versions, version) in versions() {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let mut server =
                UdpServer::new_with_settings(config(&pki, tls), socket, server_settings(versions))
                    .unwrap();
            let mut client = client(&pki, tls, address, client_settings(versions)).await;
            let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
            handshake.unwrap();
            let ServerEvent::Connected(peer) = event.unwrap() else {
                panic!("expected a connection");
            };
            let ours = client.connection();
            let theirs = server.connection(peer).unwrap();
            assert_eq!(ours.protocol_version(), Some(version));
            assert_eq!(
                ours.srtp_protection_profile(),
                Some(P::SRTP_AEAD_AES_256_GCM)
            );
            assert_eq!(
                theirs.srtp_protection_profile(),
                Some(P::SRTP_AEAD_AES_256_GCM)
            );
            assert_eq!(ours.srtp_mki(), Some(&[0x5e][..]));
            assert_eq!(theirs.srtp_mki(), Some(&[0x5e][..]));
            let keys = ours.srtp_keying_material().unwrap();
            assert_eq!(keys.as_bytes().len(), 2 * (32 + 12));
            assert_eq!(
                keys.as_bytes(),
                theirs.srtp_keying_material().unwrap().as_bytes()
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sessions_report_srtp_parameters_and_keys() {
    let pki = Pki::new();
    for (tls, versions, _) in versions() {
        for enabled in [true, false] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let settings = match enabled {
                true => server_settings(versions),
                false => Settings::default().with_versions(versions),
            };
            let (mut listener, driver) = UdpListener::new_with_settings(
                config(&pki, tls),
                socket,
                settings,
                browntls_core::dtls::rrc::Selection::Enhanced,
                SessionLimits::default(),
            )
            .unwrap();
            let mut client = client(&pki, tls, address, client_settings(versions)).await;
            let application = async {
                let (handshake, accepted) =
                    tokio::join!(client.complete_handshake(), listener.accept());
                handshake.unwrap();
                let session = accepted.unwrap();
                let parameters = session.parameters().await.unwrap();
                let conn = client.connection();
                assert_eq!(
                    parameters.srtp_protection_profile,
                    conn.srtp_protection_profile()
                );
                assert_eq!(parameters.srtp_mki.as_deref(), conn.srtp_mki());
                if enabled {
                    assert_eq!(
                        parameters.srtp_protection_profile,
                        Some(P::SRTP_AEAD_AES_256_GCM)
                    );
                    assert_eq!(
                        session.srtp_keying_material().await.unwrap().as_bytes(),
                        conn.srtp_keying_material().unwrap().as_bytes()
                    );
                } else {
                    assert_eq!(parameters.srtp_protection_profile, None);
                    assert_eq!(
                        session.srtp_keying_material().await.unwrap_err().kind(),
                        io::ErrorKind::InvalidData
                    );
                    assert!(conn.srtp_keying_material().is_err());
                }
                // DTLS records still carry the application's data.
                session.send(b"beside SRTP").await.unwrap();
                let mut buf = [0; 32];
                assert_eq!(client.recv(&mut buf).await.unwrap(), Recv::Data(11));
                drop(session);
                drop(listener);
            };
            let (result, ()) = timeout(DEADLINE, async { tokio::join!(driver.run(), application) })
                .await
                .unwrap();
            result.unwrap();
        }
    }
}
