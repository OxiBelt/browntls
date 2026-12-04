//! Key usage limits over connected endpoints: the sequence number space
//! (RFC 9147 §4.2.1, RFC 6347 §4.1) and the integrity limit (RFC 9147
//! §4.5.3), with counters moved near their limits by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use crate::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use crate::dtls::{ClientConnection, ConnectionCommon, ServerConnection, Versions};
use crate::enums::SignatureScheme;
use crate::error::Error;
use crate::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::verify::DigitallySignedStruct;
use crate::{ClientConfig, ServerConfig, SideData};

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

const NOW: Duration = Duration::from_secs(1);

/// A connected client and server on `suite` only, under `versions`.
fn connected(
    suite: SupportedCipherSuite,
    versions: Versions,
) -> (ClientConnection, ServerConnection) {
    let mut provider = crate::crypto::native::compat_provider();
    provider.cipher_suites = vec![suite];
    let provider = Arc::new(provider);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(crate::versions::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnything))
        .with_no_client_auth();
    let mut client = ClientConnection::new_with_versions(
        Arc::new(client),
        ServerName::try_from("localhost").unwrap(),
        versions,
    )
    .unwrap();
    let settings = crate::dtls::Settings::default().with_versions(versions);
    let mut server = ServerConnection::new_without_cookie_exchange_with_settings(
        Arc::new(server),
        b"client",
        settings,
    )
    .unwrap();
    exchange(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// What `conn` has to send now, including a KeyUpdate that writing
/// released.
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

/// One application data datagram from `conn`, with its tag damaged.
fn forged<D: SideData>(conn: &mut ConnectionCommon<D>) -> Vec<u8> {
    let mut out = Vec::new();
    conn.send(b"forged", &mut out).unwrap();
    *out.last_mut().unwrap() ^= 1;
    out
}

/// The data of one datagram that `to` reads.
fn read<D: SideData>(to: &mut ConnectionCommon<D>, mut datagram: Vec<u8>) -> Vec<u8> {
    let received = to.read_datagram(&mut datagram, NOW).unwrap();
    let range = received.app_data().first().cloned().unwrap();
    datagram[range].to_vec()
}

#[test]
fn chacha20_keys_are_updated_before_the_sequence_number_wraps() {
    use crate::crypto::native::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256 as SUITE;
    let (mut client, mut server) = connected(SUITE, Versions::V1_3);
    // RFC 9147 §4.2.1: 2^48 records per epoch, whatever the AEAD allows;
    // the update is asked for with the margin of the confidentiality
    // limit (an eighth of it left).
    let limit = 1u64 << 48;
    let trigger = limit - limit / 8 - 1;
    client.inner.dtls_mut().write.last_mut().unwrap().next_seq = trigger - 1;
    // The receiver's record number reconstruction follows the jump.
    server
        .inner
        .dtls_mut()
        .read
        .last_mut()
        .unwrap()
        .window
        .mark(trigger - 2);
    let mut out = Vec::new();
    client.send(b"one", &mut out).unwrap();
    assert_eq!(read(&mut server, out), b"one");
    assert!(!client.inner.core.common_state.refresh_traffic_keys_pending);
    let mut out = Vec::new();
    client.send(b"two", &mut out).unwrap();
    assert_eq!(read(&mut server, out), b"two");
    assert!(client.inner.core.common_state.refresh_traffic_keys_pending);
    let epoch = client.inner.dtls().write_epoch();
    exchange(&mut client, &mut server);
    // Acknowledged: the new keys send from sequence number zero.
    assert_eq!(client.inner.dtls().write_epoch(), epoch + 1);
    assert_eq!(client.inner.dtls().write.last().unwrap().next_seq, 0);
    let mut out = Vec::new();
    client.send(b"three", &mut out).unwrap();
    assert_eq!(read(&mut server, out), b"three");
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_closes_before_its_sequence_numbers_run_out() {
    use crate::crypto::native::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 as SUITE;
    let (mut client, mut server) = connected(SUITE, Versions::V1_2);
    let limit = client.inner.dtls().v12.limit;
    assert_eq!(limit, crate::dtls::wire::MAX_SEQ);
    client.inner.dtls_mut().write.last_mut().unwrap().next_seq = limit - 3;
    let mut out = Vec::new();
    client.send(b"one", &mut out).unwrap();
    assert_eq!(read(&mut server, out), b"one");
    assert!(!client.local_close_notify_queued());
    // The last record of data: the number after it is kept for the
    // close_notify that follows (DTLS 1.2 has no KeyUpdate).
    let mut out = Vec::new();
    client.send(b"two", &mut out).unwrap();
    assert_eq!(read(&mut server, out), b"two");
    assert!(client.local_close_notify_queued());
    assert!(client.send(b"three", &mut Vec::new()).is_err());
    let close = datagrams(&mut client);
    assert_eq!(close.len(), 1);
    for mut datagram in close {
        server.read_datagram(&mut datagram, NOW).unwrap();
    }
    assert!(server.peer_has_closed());
}

#[test]
fn failed_decryptions_ask_the_peer_to_update_and_retire_its_old_keys() {
    use crate::crypto::native::cipher_suite::TLS13_AES_128_GCM_SHA256 as SUITE;
    let (mut client, mut server) = connected(SUITE, Versions::V1_3);
    let old_epoch = server.inner.dtls().write_epoch();
    let forged_old = [forged(&mut server), forged(&mut server)];
    let limit = {
        let read = client.inner.dtls_mut().read.last_mut().unwrap();
        assert_eq!(read.epoch, old_epoch);
        let limit = read.keys.integrity_limit();
        read.failures = limit / 2 - 1;
        limit
    };

    // Halfway to the integrity limit: a KeyUpdate of ours asks the peer
    // to update its keys too (RFC 9147 §4.5.3).
    let mut datagram = forged_old[0].clone();
    client.read_datagram(&mut datagram, NOW).unwrap();
    assert!(client.inner.dtls().key_update_pending());
    assert!(!client.inner.dtls().peer_key_update_wanted);
    exchange(&mut client, &mut server);
    assert_eq!(server.inner.dtls().write_epoch(), old_epoch + 1);
    let newest = client.inner.dtls().read.last().unwrap().epoch;
    assert_eq!(newest, old_epoch + 1);
    let mut out = Vec::new();
    server.send(b"fresh", &mut out).unwrap();
    assert_eq!(read(&mut client, out), b"fresh");

    // The peer moved on: its old keys are retired at their limit instead
    // of failing the connection.
    let dtls = client.inner.dtls_mut();
    let old = dtls.read.iter_mut().find(|r| r.epoch == old_epoch).unwrap();
    old.failures = limit;
    let mut datagram = forged_old[1].clone();
    client.read_datagram(&mut datagram, NOW).unwrap();
    assert!(
        client
            .inner
            .dtls()
            .read
            .iter()
            .all(|r| r.epoch != old_epoch)
    );

    // Past the limit of the current keys the connection still fails.
    let mut datagram = forged(&mut server);
    client.inner.dtls_mut().read.last_mut().unwrap().failures = limit;
    assert!(matches!(
        client.read_datagram(&mut datagram, NOW),
        Err(Error::DecryptError)
    ));
}

#[test]
fn the_update_request_waits_for_an_unacknowledged_key_update() {
    use crate::crypto::native::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256 as SUITE;
    let (mut client, mut server) = connected(SUITE, Versions::V1_3);
    let old_epoch = server.inner.dtls().write_epoch();
    let forged_old = forged(&mut server);
    client.refresh_traffic_keys().unwrap();
    let pending = datagrams(&mut client);
    assert!(client.inner.dtls().key_update_pending());
    let read = client.inner.dtls_mut().read.last_mut().unwrap();
    read.failures = read.keys.integrity_limit() / 2 - 1;
    let mut datagram = forged_old;
    client.read_datagram(&mut datagram, NOW).unwrap();
    // Only one KeyUpdate of ours at a time (RFC 9147 §8): the request
    // waits for the acknowledgement of the first.
    assert!(client.inner.dtls().peer_key_update_wanted);
    for mut datagram in pending {
        server.read_datagram(&mut datagram, NOW).unwrap();
    }
    exchange(&mut client, &mut server);
    assert!(!client.inner.dtls().peer_key_update_wanted);
    // The peer has left the keys that failed (once for our first
    // KeyUpdate's request, and again for this one unless that request was
    // still outstanding when it went out).
    assert!(server.inner.dtls().write_epoch() > old_epoch);
    assert_eq!(
        client.inner.dtls().read.last().unwrap().epoch,
        server.inner.dtls().write_epoch()
    );
}

#[test]
fn old_keys_stay_until_the_peer_sends_under_the_new_ones() {
    use crate::crypto::native::cipher_suite::TLS13_AES_128_GCM_SHA256 as SUITE;
    let (mut client, mut server) = connected(SUITE, Versions::V1_3);
    let old_epoch = server.inner.dtls().write_epoch();
    let forged_old = forged(&mut server);
    // Failures asked for an update that has not gone out yet.
    client.inner.dtls_mut().peer_key_update_wanted = true;

    // The peer's KeyUpdate arrives, and our ACK of it is lost.
    server.refresh_traffic_keys().unwrap();
    for mut datagram in datagrams(&mut server) {
        client.read_datagram(&mut datagram, NOW).unwrap();
    }
    let _lost_ack = datagrams(&mut client);
    assert_eq!(
        client.inner.dtls().read.last().unwrap().epoch,
        old_epoch + 1
    );
    // The peer updated on its own: nothing is asked of it any more, so
    // our answer to its request carries no request of ours.
    assert!(!client.inner.dtls().peer_key_update_wanted);
    assert!(
        !client
            .inner
            .core
            .common_state
            .key_update_request_outstanding
    );

    // Until the peer sends under its new keys (it retransmits its
    // KeyUpdate under the old ones while our ACK is missing, RFC 9147 §8),
    // the old keys are not retired: their limit still fails the
    // connection.
    let dtls = client.inner.dtls_mut();
    let old = dtls.read.iter_mut().find(|r| r.epoch == old_epoch).unwrap();
    old.failures = old.keys.integrity_limit();
    let mut datagram = forged_old;
    assert!(matches!(
        client.read_datagram(&mut datagram, NOW),
        Err(Error::DecryptError)
    ));
}
