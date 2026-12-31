//! Heartbeat records over connected DTLS endpoints, as a peer may send
//! them whatever a well-behaved one does: sealed by hand, during the
//! handshake, malformed, without negotiation or from an older epoch; and
//! the refusal of oversized datagrams as too big (RFC 6520 §§3, 4, 5.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use super::super::state::MAX_MTU;
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::dtls::{ClientConnection, ConnectionCommon, ServerConnection, Settings, Versions};
use crate::enums::{ContentType, SignatureScheme};
use crate::error::Error;
use crate::heartbeat::HeartbeatMode;
use crate::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use crate::sync::Arc;
use crate::verify::DigitallySignedStruct;
use crate::{ClientConfig, ServerConfig, SideData};

const ALLOWED: Option<HeartbeatMode> = Some(HeartbeatMode::PeerAllowedToSend);
const NOW: Duration = Duration::from_secs(1);

/// Accepts any server: these tests are about records, not authentication.
#[derive(Debug)]
struct AcceptAnything;

impl ServerCertVerifier for AcceptAnything {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn all_versions() -> Vec<Versions> {
    vec![
        Versions::V1_3,
        #[cfg(feature = "tls12")]
        Versions::V1_2,
    ]
}

/// A client and server under `versions`, before the handshake.
fn unconnected(
    versions: Versions,
    client_mode: Option<HeartbeatMode>,
    server_mode: Option<HeartbeatMode>,
) -> (ClientConnection, ServerConnection) {
    let provider = Arc::new(crate::crypto::native::compat_provider());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server.heartbeat = server_mode;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything))
        .with_no_client_auth();
    client.heartbeat = client_mode;
    let client = ClientConnection::new_with_versions(
        Arc::new(client),
        ServerName::try_from("localhost").unwrap(),
        versions,
    )
    .unwrap();
    let server = ServerConnection::new_without_cookie_exchange_with_settings(
        Arc::new(server),
        b"client",
        Settings::default().with_versions(versions),
    )
    .unwrap();
    (client, server)
}

/// A client and server after the handshake.
fn connected(
    versions: Versions,
    client_mode: Option<HeartbeatMode>,
    server_mode: Option<HeartbeatMode>,
) -> (ClientConnection, ServerConnection) {
    let (mut client, mut server) = unconnected(versions, client_mode, server_mode);
    exchange(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// What `conn` has to send now.
fn datagrams<D: SideData>(conn: &mut ConnectionCommon<D>) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut out = Vec::new();
    for _ in 0..64 {
        if conn.write_datagram(&mut out, NOW).unwrap() {
            all.push(core::mem::take(&mut out));
        } else if !conn.wants_write(NOW) {
            return all;
        }
    }
    panic!("the endpoint keeps writing");
}

/// Delivers everything both sides send until neither has anything left.
fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    for _ in 0..16 {
        let to_server = datagrams(client);
        let to_client = datagrams(server);
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
        for mut datagram in to_server {
            server.read_datagram(&mut datagram, NOW).unwrap();
        }
        for mut datagram in to_client {
            client.read_datagram(&mut datagram, NOW).unwrap();
        }
    }
    panic!("the endpoints keep talking");
}

/// A HeartbeatMessage: `typ`, the given `payload_length`, `payload` and
/// `padding` bytes of padding.
fn message(typ: u8, payload_length: u16, payload: &[u8], padding: usize) -> Vec<u8> {
    let mut v = vec![typ];
    v.extend_from_slice(&payload_length.to_be_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len() + padding, 0x77);
    v
}

/// A datagram of one heartbeat record carrying `message`, sealed by
/// `conn` under its current sending epoch whatever was negotiated.
fn sealed<D: SideData>(conn: &mut ConnectionCommon<D>, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    conn.dtls_mut()
        .seal_application_record_within(&mut out, ContentType::Heartbeat, message, MAX_MTU)
        .unwrap();
    out
}

/// Whether `conn` has an answer waiting for its next datagram.
fn answers<D: SideData>(conn: &ConnectionCommon<D>) -> bool {
    conn.heartbeat_wants_write()
}

/// Without negotiation a heartbeat record is what it always was: an
/// unexpected message in DTLS 1.3, and in DTLS 1.2 a record of an unknown
/// type whose plain header ends the reading of its datagram. Negotiated,
/// the same datagram is read through.
#[test]
fn heartbeat_records_are_unchanged_unless_negotiated() {
    for versions in all_versions() {
        for mode in [None, ALLOWED] {
            let (mut client, mut server) = connected(versions, mode, mode);
            let mut datagram = sealed(&mut client, &message(1, 4, b"ping", 16));
            client.send(b"after", &mut datagram).unwrap();
            let result = server.read_datagram(&mut datagram, NOW);
            match (versions, mode) {
                (Versions::V1_3, None) => {
                    assert!(
                        matches!(result, Err(Error::InappropriateMessage { .. })),
                        "{result:?}"
                    );
                    continue;
                }
                (_, None) => {
                    assert!(result.unwrap().app_data().is_empty(), "{versions:?}");
                    assert!(!answers(&server));
                }
                _ => {
                    let received = result.unwrap();
                    let range = received.app_data()[0].clone();
                    assert_eq!(&datagram[range], b"after", "{versions:?}");
                    assert!(answers(&server));
                }
            }
        }
    }
}

/// RFC 6520 §4: a Heartbleed `payload_length`, short padding, an unknown
/// type or a truncated header, sealed and authenticated, are discarded
/// silently; a well-formed request is still answered.
#[test]
fn malformed_heartbeats_on_the_wire_are_discarded() {
    for versions in all_versions() {
        let (mut client, mut server) = connected(versions, ALLOWED, ALLOWED);
        for bad in [
            message(1, 0x4000, b"bleed", 16),
            message(1, 0xffff, b"", 0),
            message(1, 5, b"hello", 15),
            message(3, 5, b"hello", 16),
            message(2, 5, b"hello", 16),
            vec![1, 0],
        ] {
            let mut datagram = sealed(&mut client, &bad);
            server.read_datagram(&mut datagram, NOW).unwrap();
            assert!(!answers(&server), "{versions:?} {bad:?}");
        }
        let mut datagram = sealed(&mut client, &message(1, 2, b"ok", 16));
        server.read_datagram(&mut datagram, NOW).unwrap();
        assert!(answers(&server), "{versions:?}");
    }
}

/// RFC 6520 §3: a request that reaches an endpoint still in its handshake
/// is dropped, Heartbleed or not. The side that completes first sends it
/// ahead of its last flight; the handshake then completes and requests are
/// answered.
#[test]
fn heartbeats_during_the_handshake_are_dropped() {
    for versions in all_versions() {
        let (mut client, mut server) = unconnected(versions, ALLOWED, ALLOWED);
        let early = [
            message(1, 5, b"early", 16),
            message(1, 0x4000, b"bleed", 16),
        ];
        let mut dropped = 0;
        for _ in 0..16 {
            for mut datagram in datagrams(&mut client) {
                server.read_datagram(&mut datagram, NOW).unwrap();
            }
            if !server.is_handshaking() && client.is_handshaking() {
                for message in &early {
                    let mut datagram = sealed(&mut server, message);
                    client.read_datagram(&mut datagram, NOW).unwrap();
                    assert!(!answers(&client), "{versions:?}");
                    dropped += 1;
                }
            }
            for mut datagram in datagrams(&mut server) {
                client.read_datagram(&mut datagram, NOW).unwrap();
            }
            if !client.is_handshaking() && server.is_handshaking() {
                for message in &early {
                    let mut datagram = sealed(&mut client, message);
                    server.read_datagram(&mut datagram, NOW).unwrap();
                    assert!(!answers(&server), "{versions:?}");
                    dropped += 1;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert_eq!(dropped, 2, "{versions:?}");
        exchange(&mut client, &mut server);
        assert!(!answers(&client) && !answers(&server));
        client.send_heartbeat_request(b"late", 16).unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(
            client.take_heartbeat_response().as_deref(),
            Some(&b"late"[..])
        );
    }
}

/// RFC 6520 §3: once the peer's KeyUpdate installed a newer epoch, a
/// request from the older one is dropped; its retransmission in the new
/// epoch is answered.
#[test]
fn heartbeats_from_an_older_epoch_are_dropped() {
    let (mut client, mut server) = connected(Versions::V1_3, ALLOWED, ALLOWED);
    client.send_heartbeat_request(b"old", 16).unwrap();
    let mut held = datagrams(&mut client);
    assert_eq!(held.len(), 1);
    client.refresh_traffic_keys().unwrap();
    exchange(&mut client, &mut server);
    server.read_datagram(&mut held[0], NOW).unwrap();
    assert!(!answers(&server));
    // The request's timer retransmits it under the new keys.
    let deadline = client.next_timeout().unwrap();
    client.handle_timeout(deadline).unwrap();
    for mut datagram in datagrams(&mut client) {
        server.read_datagram(&mut datagram, deadline).unwrap();
    }
    assert!(answers(&server));
    exchange(&mut client, &mut server);
    assert_eq!(
        client.take_heartbeat_response().as_deref(),
        Some(&b"old"[..])
    );
}

/// Our answer to the peer's path MTU probe may be larger than our
/// datagram size; its refusal as too big loses that answer only. Our own
/// probe in flight stays, and the size of handshake output is left
/// alone, however often the transport refuses.
#[test]
fn a_refused_answer_to_a_probe_changes_nothing_else() {
    for versions in all_versions() {
        for ours in [false, true] {
            let (mut client, mut server) = connected(versions, ALLOWED, ALLOWED);
            if ours {
                client.send_heartbeat_request(b"ours", 3000).unwrap();
                let probe = datagrams(&mut client);
                assert!(probe[0].len() > 3000);
            }
            server.send_heartbeat_request(&[7; 2500], 16).unwrap();
            for mut datagram in datagrams(&mut server) {
                client.read_datagram(&mut datagram, NOW).unwrap();
            }
            let mut answer = Vec::new();
            assert!(client.write_datagram(&mut answer, NOW).unwrap());
            assert!(answer.len() > 2500 && answer.len() < 3000);
            for _ in 0..4 {
                assert!(client.datagram_too_big(answer.len()), "{versions:?}");
            }
            assert_eq!(client.heartbeat_request_in_flight(), ours);
            assert_eq!(client.dtls().output_mtu(), 1200, "{versions:?}");
            assert_eq!(client.mtu(), 1200);
        }
    }
}

/// Our probe refused as too big is abandoned, even after an answer of
/// ours went out.
#[test]
fn a_refused_probe_is_abandoned() {
    for versions in all_versions() {
        let (mut client, mut server) = connected(versions, ALLOWED, ALLOWED);
        server.send_heartbeat_request(b"theirs", 16).unwrap();
        for mut datagram in datagrams(&mut server) {
            client.read_datagram(&mut datagram, NOW).unwrap();
        }
        client.send_heartbeat_request(b"ours", 3000).unwrap();
        let written = datagrams(&mut client);
        assert_eq!(written.len(), 2);
        assert!(client.datagram_too_big(written[1].len()));
        assert!(!client.heartbeat_request_in_flight(), "{versions:?}");
        assert_eq!(client.dtls().output_mtu(), 1200);
    }
}

/// A request within the datagram size, refused after a back-off went below
/// its length, still steps the size down, and is reported at the bottom.
#[test]
fn a_refused_request_within_the_mtu_steps_the_size_down() {
    for versions in all_versions() {
        let (mut client, _server) = connected(versions, ALLOWED, ALLOWED);
        client.send_heartbeat_request(b"ours", 900).unwrap();
        let len = datagrams(&mut client)[0].len();
        assert!(len > 900 && len < 1200);
        assert!(client.datagram_too_big(len));
        assert_eq!(client.dtls().output_mtu(), 548, "{versions:?}");
        assert!(client.datagram_too_big(len));
        assert_eq!(client.dtls().output_mtu(), 256, "{versions:?}");
        assert!(!client.datagram_too_big(len), "{versions:?}");
        assert!(client.heartbeat_request_in_flight());
    }
}

/// A connection that closed keeps no request in flight: the timer of
/// its last transmission cannot fail it with `Unanswered` afterwards.
#[test]
fn closing_drops_the_request_in_flight() {
    for versions in all_versions() {
        let (mut client, _server) = connected(versions, ALLOWED, ALLOWED);
        client.send_heartbeat_request(b"bye", 16).unwrap();
        // Ten transmissions, all lost.
        let mut now = NOW;
        assert_eq!(datagrams(&mut client).len(), 1);
        for _ in 1..10 {
            now = client.next_timeout().unwrap();
            client.handle_timeout(now).unwrap();
            assert_eq!(datagrams(&mut client).len(), 1);
        }
        let last = client.next_timeout().unwrap();
        client.send_close_notify();
        client.handle_timeout(last.max(now)).unwrap();
        assert!(!client.heartbeat_request_in_flight(), "{versions:?}");
    }
}
