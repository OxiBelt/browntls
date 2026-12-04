//! DTLS-SRTP (RFC 5764) through the facade's re-exports.
#![cfg(all(feature = "dtls", feature = "native"))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use browntls::dtls::{Settings, SrtpKeyingMaterial, SrtpProtectionProfile, SrtpSettings};
use browntls::tokio::dtls::{ServerEvent, UdpClient, UdpServer};
use common::{Pki, localhost};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[tokio::test]
async fn facade_dtls_exports_srtp_keys() {
    timeout(Duration::from_secs(15), async {
        let pki = Pki::new();
        let mut config = pki.server_config();
        config.hello_retry_cookies = Some(Arc::new(
            browntls::ticketer::TicketRotator::new(3600, || {
                Ok(Box::new(
                    browntls::crypto::native::ticketer::AeadTicketProducer::new()?,
                ))
            })
            .unwrap(),
        ));
        let settings = Settings::default().with_srtp(
            SrtpSettings::new(&[SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80]).unwrap(),
        );
        let listening = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = listening.local_addr().unwrap();
        let mut server =
            UdpServer::new_with_settings(Arc::new(config), listening, settings.clone()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let mut client = UdpClient::new_with_settings(
            Arc::new(pki.client_config()),
            localhost(),
            socket,
            settings,
        )
        .unwrap();
        let (handshake, event) = tokio::join!(client.complete_handshake(), server.next_event());
        handshake.unwrap();
        let Ok(ServerEvent::Connected(peer)) = event else {
            panic!("expected a connection");
        };
        let keys: SrtpKeyingMaterial = client.connection().srtp_keying_material().unwrap();
        assert_eq!(
            keys.profile(),
            SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80
        );
        // `-keymatexportlen 60` in OpenSSL terms.
        assert_eq!(keys.as_bytes().len(), 60);
        let theirs = server
            .connection(peer)
            .unwrap()
            .srtp_keying_material()
            .unwrap();
        assert_eq!(
            keys.client_write_master_key(),
            theirs.client_write_master_key()
        );
        assert_eq!(
            keys.server_write_master_salt(),
            theirs.server_write_master_salt()
        );
    })
    .await
    .unwrap();
}
