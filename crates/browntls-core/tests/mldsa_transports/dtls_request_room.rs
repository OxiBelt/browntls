//! A DTLS 1.3 server's session tickets leave room for the post-handshake
//! CertificateRequest it may still send (RFC 9147 §5.8.4, §7.1).
//!
//! Tickets record the client's certificates, so after an ML-DSA-87 mutual
//! handshake each is about 15 kB, and a few fill the smallest retained
//! output limit (128 KiB) up to the fixed 8 KiB reserve. A request whose
//! `certificate_authorities` list is larger than that reserve, sent before
//! the client acknowledged the tickets, used to fail the connection with
//! `DtlsHandshakeOutputLimitExceeded`.

use browntls_core::client::danger::HandshakeSignatureValid;
use browntls_core::pki_types::{CertificateDer, UnixTime};
use browntls_core::server::danger::{ClientCertVerified, ClientCertVerifier};
use browntls_core::{DigitallySignedStruct, DistinguishedName};

use super::*;
use crate::identity::opt_in;

const LIMIT: usize = 128 * 1024;

/// The library's verifier for the ML-DSA client, with `hints` as its root
/// hint subjects, which every CertificateRequest lists.
#[derive(Debug)]
struct ManyHints {
    inner: Arc<SchemeRecordingClientVerifier>,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for ManyHints {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// `count` distinct names `CN=Example Root CA <n>`, about 40 bytes each.
fn hints(count: usize) -> Vec<DistinguishedName> {
    (0..count)
        .map(|i| {
            let cn = format!("Example Root CA {i:05}");
            let len = u8::try_from(cn.len()).unwrap();
            // SET { SEQUENCE { OID 2.5.4.3, UTF8String } }
            let mut name = vec![0x31, len + 9, 0x30, len + 7, 0x06, 0x03, 0x55, 0x04, 0x03];
            name.extend([0x0c, len]);
            name.extend(cn.as_bytes());
            DistinguishedName::in_sequence(&name)
        })
        .collect()
}

/// Runs the handshake, requesting client authentication as soon as the
/// server has read the client's Finished (and queued its tickets), then
/// until everything is acknowledged.
fn request_before_the_tickets_are_acknowledged(pair: &mut Pair, net: &mut Net) {
    let mut requested = false;
    for _ in 0..10_000 {
        let mut moved = false;
        let mut out = Vec::new();
        while pair.client.write_datagram(&mut out, net.now).unwrap() {
            net.to_server.send(std::mem::take(&mut out));
            moved = true;
        }
        while pair.server.write_datagram(&mut out, net.now).unwrap() {
            net.to_client.send(std::mem::take(&mut out));
            moved = true;
        }
        while let Some(mut datagram) = net.to_server.inbox.pop_front() {
            moved = true;
            pair.server.read_datagram(&mut datagram, net.now).unwrap();
            if !requested && !pair.server.is_handshaking() {
                requested = true;
                pair.server.request_client_auth().unwrap();
            }
        }
        while let Some(mut datagram) = net.to_client.inbox.pop_front() {
            moved = true;
            pair.client.read_datagram(&mut datagram, net.now).unwrap();
        }
        if !moved && requested && pair.settled() {
            return;
        }
        assert!(moved, "stalled");
    }
    panic!("the simulation did not settle");
}

#[test]
fn dtls13_tickets_leave_room_for_a_large_certificate_request() {
    let client_id = Identity::new(Set::MlDsa87, Purpose::Client);
    // Over 12 kB of names: more than the fixed 8 KiB reserve.
    let hints = hints(360);
    assert!(hints.iter().map(|h| h.as_ref().len() + 2).sum::<usize>() > 12_000);
    let verifier = Arc::new(ManyHints {
        inner: client_id.client_verifier(),
        hints,
    });
    let setup = Setup::new(Set::MlDsa87, true);
    let mut server = ServerConfig::builder_with_provider(opt_in())
        .with_protocol_versions(TLS13_ONLY)
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(setup.server_id.served(), setup.server_id.private_key())
        .unwrap();
    server.send_tls13_tickets = 56;
    server.hello_retry_cookies = Some(crate::prov::Ticketer::new().unwrap());
    server.ticketer = crate::prov::Ticketer::new().unwrap();
    let mut client = (*setup.client).clone();
    client.enable_post_handshake_auth = true;

    let settings = dtls::Settings::default()
        .with_max_retained_handshake_bytes(LIMIT)
        .unwrap();
    let mut pair = Pair {
        client: dtls::ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        server: dtls::ServerConnection::new_with_settings(Arc::new(server), PEER, settings)
            .unwrap(),
    };
    let mut net = Net::perfect();
    request_before_the_tickets_are_acknowledged(&mut pair, &mut net);
    pair.assert_version(ProtocolVersion::DTLSv1_3);

    // The byte budget stopped the tickets early, and the request fitted.
    let tickets = pair.client.tls13_tickets_received();
    assert!((1..8).contains(&tickets), "{tickets}");
    assert_eq!(
        pair.server.post_handshake_auth_status(),
        Some(PostHandshakeAuthStatus::Authenticated)
    );
    assert_eq!(pair.client.post_handshake_auth_responses(), 1);
    assert_eq!(pair.server.peer_certificates().unwrap(), client_id.served());
    pair.exchange(&mut net);
}
