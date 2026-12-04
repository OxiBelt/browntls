//! Heartbeat records over connected buffered TLS endpoints, as a peer may
//! send them whatever a well-behaved one does: encrypted without
//! negotiation, before the client's Finished, and as a flood of requests
//! from a peer that reads nothing (RFC 6520 §§3, 4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;
use std::io::Read as _;

use super::{HeartbeatMode, REQUEST};
use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::enums::{AlertDescription, SignatureScheme};
use crate::error::{Error, InvalidMessage};
use crate::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use crate::sync::Arc;
use crate::verify::DigitallySignedStruct;
use crate::{
    ClientConfig, ClientConnection, ServerConfig, ServerConnection, SupportedProtocolVersion,
};

const ALLOWED: Option<HeartbeatMode> = Some(HeartbeatMode::PeerAllowedToSend);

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
        vec![SignatureScheme::ED25519]
    }
}

fn versions() -> Vec<&'static SupportedProtocolVersion> {
    vec![
        &crate::version::TLS13,
        #[cfg(feature = "tls12")]
        &crate::version::TLS12,
    ]
}

/// A pair under `version` before the handshake.
fn unconnected(
    version: &'static SupportedProtocolVersion,
    client_mode: Option<HeartbeatMode>,
    server_mode: Option<HeartbeatMode>,
) -> (ClientConnection, ServerConnection) {
    let provider = Arc::new(crate::crypto::native::default_provider());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server_config.heartbeat = server_mode;
    let mut client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything))
        .with_no_client_auth();
    client_config.heartbeat = client_mode;
    let client = ClientConnection::new(
        Arc::new(client_config),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let server = ServerConnection::new(Arc::new(server_config)).unwrap();
    (client, server)
}

/// A pair after the handshake, with everything delivered.
fn connected(
    version: &'static SupportedProtocolVersion,
    client_mode: Option<HeartbeatMode>,
    server_mode: Option<HeartbeatMode>,
) -> (ClientConnection, ServerConnection) {
    let (mut client, mut server) = unconnected(version, client_mode, server_mode);
    for _ in 0..8 {
        deliver(&mut client, &mut server);
        server.process_new_packets().unwrap();
        deliver(&mut server, &mut client);
        client.process_new_packets().unwrap();
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// What `from` has to send.
fn output<A: crate::conn::SideData>(from: &mut crate::conn::ConnectionCommon<A>) -> Vec<u8> {
    let mut bytes = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut bytes).unwrap();
    }
    bytes
}

/// Moves everything `from` queued into `to`.
fn deliver<A: crate::conn::SideData, B: crate::conn::SideData>(
    from: &mut crate::conn::ConnectionCommon<A>,
    to: &mut crate::conn::ConnectionCommon<B>,
) {
    let bytes = output(from);
    to.read_tls(&mut bytes.as_slice()).unwrap();
}

/// A HeartbeatRequest with `payload` and 16 bytes of padding.
fn request(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![REQUEST];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len() + 16, 0x77);
    v
}

/// Queues on `client` a heartbeat record carrying `message` under its
/// current keys, whatever was negotiated.
fn queue_heartbeat(client: &mut ClientConnection, message: Vec<u8>) {
    assert!(client.core.common_state.send_heartbeat_record(message));
}

/// Without negotiation an encrypted heartbeat record after the handshake
/// is an `unexpected_message`, as it always was; negotiated, a request is
/// answered.
#[test]
fn an_encrypted_heartbeat_record_is_unexpected_unless_negotiated() {
    for version in versions() {
        for mode in [None, ALLOWED] {
            let (mut client, mut server) = connected(version, mode, mode);
            queue_heartbeat(&mut client, request(b"ping"));
            deliver(&mut client, &mut server);
            let result = server.process_new_packets();
            if mode.is_some() {
                result.unwrap();
                assert!(server.wants_write(), "{version:?}");
                continue;
            }
            assert_eq!(
                result.unwrap_err(),
                Error::InvalidMessage(InvalidMessage::InvalidContentType),
                "{version:?}"
            );
            deliver(&mut server, &mut client);
            assert_eq!(
                client.process_new_packets().unwrap_err(),
                Error::AlertReceived(AlertDescription::UnexpectedMessage),
                "{version:?}"
            );
        }
    }
}

/// RFC 6520 §3: a TLS 1.3 request under the client's handshake keys,
/// ahead of its Finished, reaches a server still in its handshake and is
/// dropped; the server answers nothing and completes.
#[test]
fn a_tls13_request_before_the_client_finished_is_dropped() {
    let mut written = Vec::new();
    for early in [false, true] {
        let (mut client, mut server) = unconnected(&crate::version::TLS13, ALLOWED, ALLOWED);
        deliver(&mut client, &mut server);
        server.process_new_packets().unwrap();
        let flight = output(&mut server);
        // The client takes the server's flight a byte at a time until its
        // handshake keys are in place: then the request goes out under
        // them, ahead of its Finished.
        let mut rest = flight.as_slice();
        while client.is_handshaking() {
            client.read_tls(&mut &rest[..1]).unwrap();
            rest = &rest[1..];
            client.process_new_packets().unwrap();
            let common = &client.core.common_state;
            if early && common.record_layer.is_encrypting() && common.heartbeat.is_some() {
                break;
            }
        }
        if early {
            assert!(client.is_handshaking());
            queue_heartbeat(&mut client, request(b"early"));
        }
        while !rest.is_empty() {
            client.read_tls(&mut rest).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking());
        deliver(&mut client, &mut server);
        server.process_new_packets().unwrap();
        assert!(!server.is_handshaking());
        written.push(server.core.common_state.record_layer.write_seq());
    }
    // The server sent as many records (its tickets) either way.
    assert_eq!(written[0], written[1]);
}

/// A peer that floods requests while it reads nothing: the answers owed
/// stay within the send buffer limit, reading stops, and resumes once the
/// transport takes them.
#[test]
fn answers_owed_to_a_peer_that_reads_nothing_stay_bounded() {
    const LIMIT: usize = 1024;
    for version in versions() {
        let (mut client, mut server) = connected(version, ALLOWED, ALLOWED);
        server.set_buffer_limit(Some(LIMIT));
        let mut input = Vec::new();
        for _ in 0..400 {
            queue_heartbeat(&mut client, request(&[0x42; 32]));
            input.extend(output(&mut client));
        }
        let mut unread = &input[..];
        let mut plaintext = [0u8; 64];
        for _ in 0..input.len() {
            if unread.is_empty() || !server.wants_read() {
                break;
            }
            let n = server
                .read_tls(&mut &unread[..unread.len().min(64)])
                .unwrap();
            unread = &unread[n..];
            server.process_new_packets().unwrap();
            while let Ok(n) = server.reader().read(&mut plaintext) {
                if n == 0 {
                    break;
                }
            }
        }
        let queued = server.core.common_state.sendable_tls.len();
        assert!(queued <= LIMIT + 128, "{version:?}: queued {queued} bytes");
        assert!(!unread.is_empty(), "{version:?}");
        assert!(!server.wants_read());
        let err = server.read_tls(&mut &unread[..1]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);

        output(&mut server);
        assert!(server.wants_read(), "{version:?}");
    }
}
