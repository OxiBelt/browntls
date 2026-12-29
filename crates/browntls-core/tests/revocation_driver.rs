//! The transport-independent revocation pause in the ordinary TLS drivers.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used)]

mod common;
#[path = "providers/native.rs"]
mod prov;

use std::io::ErrorKind;
use std::sync::Arc;

use browntls_core::client::danger::{
    CertificateIdentity, HandshakeSignatureValid, ServerCertVerificationContext,
    ServerCertVerified, ServerCertVerifier, ServerCertificateVerification,
};
use browntls_core::pki_types::{CertificateDer, ServerName, UnixTime};
use browntls_core::revocation::{
    PeerEvidence, RevocationCheck, RevocationResponse, RevocationStatus,
};
use browntls_core::{
    CertificateError, ClientConfig, ClientConnection, ClientServerIdentity, DigitallySignedStruct,
    Error, ReferenceIdentifier, ServerConfig, ServerConnection, ServiceIdentity, SignatureScheme,
    SupportedProtocolVersion,
};
use common::{
    Chain, KeyType, PinnedServerVerifier, do_handshake, provider, server_chain, transfer,
};

#[derive(Debug)]
struct Deferred {
    inner: Arc<PinnedServerVerifier>,
}

impl ServerCertVerifier for Deferred {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        staple: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner.verify_server_cert(end, chain, name, staple, now)
    }

    fn verify_server_cert_with_evidence(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
    ) -> Result<RevocationCheck, Error> {
        self.verify_server_cert(
            end,
            chain,
            name,
            evidence.first().and_then(|e| e.ocsp).unwrap_or_default(),
            now,
        )?;
        Ok(RevocationCheck::pending(
            [7; 32],
            vec!["http://ocsp.invalid/".into()],
            vec![0x30, 0],
            |response| match response {
                RevocationResponse::Der(bytes) if bytes == [1] => {
                    Ok(RevocationCheck::Complete(Some(RevocationStatus::Good)))
                }
                RevocationResponse::Unavailable => Err(Error::InvalidCertificate(
                    CertificateError::UnknownRevocationStatus,
                )),
                _ => Err(Error::InvalidCertificate(
                    CertificateError::InvalidOcspResponse,
                )),
            },
        ))
    }

    fn verify_server_cert_with_identity(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        identity: CertificateIdentity<'_>,
        evidence: PeerEvidence<'_>,
        now: UnixTime,
        allow_live: bool,
    ) -> Result<ServerCertificateVerification, Error> {
        let (revocation, matched_reference) = match identity {
            CertificateIdentity::Name(_) if !allow_live => {
                return Err(Error::InvalidCertificate(
                    CertificateError::UnknownRevocationStatus,
                ));
            }
            CertificateIdentity::Name(name) => (
                self.verify_server_cert_with_evidence(end, chain, name, evidence, now)?,
                None,
            ),
            CertificateIdentity::Service(policy) => {
                assert!(allow_live);
                let end_entity = browntls_core::server::ParsedCertificate::try_from(end)?;
                let matched = browntls_core::client::verify_server_identity(&end_entity, policy)?;
                let index = policy
                    .references()
                    .iter()
                    .position(|r| r == matched)
                    .unwrap();
                (
                    self.verify_server_cert_with_evidence(
                        end,
                        chain,
                        &common::server_name(),
                        evidence,
                        now,
                    )?,
                    Some(index),
                )
            }
            _ => unreachable!(),
        };
        Ok(ServerCertificateVerification {
            revocation,
            transparency: None,
            matched_reference,
        })
    }

    fn revocation_enabled(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[test]
fn standalone_and_authenticator_checks_keep_their_verifier_dispatch() {
    let chain = server_chain(KeyType::EcdsaP256);
    let verifier = Deferred {
        inner: PinnedServerVerifier::new(&chain),
    };
    let name = common::server_name();
    let verify = |context| {
        verifier.verify_server_cert_with_context(
            &chain.end_entity,
            &[],
            CertificateIdentity::Name(&name),
            &[],
            UnixTime::now(),
            context,
        )
    };
    assert_eq!(
        verify(ServerCertVerificationContext::LocalEvidence { allow_live: false }).unwrap_err(),
        Error::InvalidCertificate(CertificateError::UnknownRevocationStatus)
    );
    assert!(matches!(
        verify(ServerCertVerificationContext::ExportedAuthenticator)
            .unwrap()
            .revocation,
        RevocationCheck::Complete(None)
    ));
}

fn configs(
    version: &'static SupportedProtocolVersion,
    chain: &Chain,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Deferred {
            inner: PinnedServerVerifier::new(chain),
        }))
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    (Arc::new(client), Arc::new(server))
}

fn pause(client: &mut ClientConnection, server: &mut ServerConnection) -> u64 {
    transfer(client, server);
    server.process_new_packets().unwrap();
    transfer(server, client);
    assert!(client.process_new_packets().unwrap().revocation_pending());
    assert!(client.is_handshaking());
    assert!(client.peer_certificates().is_none());
    let mut queued = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut queued).unwrap();
    }
    // TLS 1.3 may already have queued a compatibility ChangeCipherSpec.
    assert!(queued.is_empty() || queued == [20, 3, 3, 0, 1, 1]);
    if !queued.is_empty() {
        server.read_tls(&mut queued.as_slice()).unwrap();
        server.process_new_packets().unwrap();
    }
    assert!(!client.wants_read());
    assert_eq!(
        client.read_tls(&mut &[][..]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    client.pending_revocation().unwrap().id()
}

fn check_roundtrips(version: &'static SupportedProtocolVersion) {
    let (client, server) = configs(version, &server_chain(KeyType::EcdsaP256));

    for _ in 0..2 {
        let mut client = ClientConnection::new(client.clone(), common::server_name()).unwrap();
        let mut server = ServerConnection::new(server.clone()).unwrap();
        let id = pause(&mut client, &mut server);
        assert!(
            client
                .resolve_peer_revocation(id.wrapping_add(1), RevocationResponse::Unavailable)
                .is_err()
        );
        assert_eq!(client.pending_revocation().unwrap().id(), id);
        client
            .resolve_peer_revocation(id, RevocationResponse::Der(vec![1]))
            .unwrap();
        assert!(
            client.wants_write(),
            "client flight requires no new socket input"
        );
        assert!(client.pending_revocation().is_none());
        assert!(
            client
                .resolve_peer_revocation(id, RevocationResponse::Unavailable)
                .is_err()
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(
            client.peer_revocation_status(),
            Some(RevocationStatus::Good)
        );
    }
}

#[test]
fn tls13_coalesced_finished_resumes_and_each_connection_is_checked() {
    check_roundtrips(&browntls_core::version::TLS13);
}

#[test]
fn quic_resumes_with_coalesced_server_finished_and_no_new_crypto_bytes() {
    quic_revocation(false);
}

#[test]
fn quic_partial_read_leaves_the_coalesced_suffix_with_the_caller() {
    quic_revocation(true);
}

fn quic_revocation(partial: bool) {
    use browntls_core::quic::{ClientConnection, KeyChange, ServerConnection, Version};

    let (client, server) = configs(
        &browntls_core::version::TLS13,
        &server_chain(KeyType::EcdsaP256),
    );
    let mut client =
        ClientConnection::new(client, Version::V1, common::server_name(), vec![]).unwrap();
    let mut server = ServerConnection::new(server, Version::V1, vec![]).unwrap();
    let mut flight = Vec::new();
    assert!(client.write_hs(&mut flight).is_none());
    server.read_hs(&flight).unwrap();
    flight.clear();
    assert!(matches!(
        server.write_hs(&mut flight),
        Some(KeyChange::Handshake { .. })
    ));
    client.read_hs(&flight).unwrap();
    flight.clear();
    assert!(matches!(
        client.write_hs(&mut flight),
        Some(KeyChange::Handshake { .. })
    ));
    assert!(flight.is_empty());
    assert!(matches!(
        server.write_hs(&mut flight),
        Some(KeyChange::OneRtt { .. })
    ));
    let suffix = if partial {
        assert_eq!(client.read_hs_partial(&flight[..3]).unwrap(), 3);
        let used = 3 + client.read_hs_partial(&flight[3..]).unwrap();
        assert!(used < flight.len());
        assert_eq!(client.read_hs_partial(&flight[used..]).unwrap(), 0);
        flight[used..].to_vec()
    } else {
        client.read_hs(&flight).unwrap();
        Vec::new()
    };
    flight.clear();
    assert!(client.write_hs(&mut flight).is_none());
    assert!(flight.is_empty());
    assert!(client.peer_certificates().is_none());

    let id = client.pending_revocation().unwrap().id();
    client
        .resolve_peer_revocation(id, RevocationResponse::Der(vec![1]))
        .unwrap();
    if partial {
        assert!(client.is_handshaking());
        assert_eq!(client.read_hs_partial(&suffix).unwrap(), suffix.len());
    }
    assert_eq!(
        client.peer_revocation_status(),
        Some(RevocationStatus::Good)
    );
    assert!(matches!(
        client.write_hs(&mut flight),
        Some(KeyChange::OneRtt { .. })
    ));
    server.read_hs(&flight).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
#[cfg(feature = "tls12")]
fn tls12_client_flight_resumes_and_each_connection_is_checked() {
    check_roundtrips(&browntls_core::version::TLS12);
}

#[test]
fn unavailable_status_sends_a_fatal_alert_and_exposes_no_identity() {
    let (client, server) = configs(
        &browntls_core::version::TLS13,
        &server_chain(KeyType::EcdsaP256),
    );
    let mut client = ClientConnection::new(client, common::server_name()).unwrap();
    let mut server = ServerConnection::new(server).unwrap();
    let id = pause(&mut client, &mut server);

    let result = client.resolve_peer_revocation(id, RevocationResponse::Unavailable);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
    assert!(client.peer_certificates().is_none());
    assert!(client.wants_write());
    transfer(&mut client, &mut server);
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::AlertReceived(_))
    ));
}

#[test]
fn matched_identity_waits_for_revocation_and_finished() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::version;

    let (config, server) = configs(&version::TLS13, &server_chain(KeyType::EcdsaP256));
    let expected = ReferenceIdentifier::Dns(DnsName::try_from("localhost").unwrap());
    let policy = ServiceIdentity::new(vec![expected.clone()]).unwrap();
    let identity = ClientServerIdentity::new(
        ServerName::try_from("routing-only.example").unwrap(),
        policy,
    );
    let mut client = ClientConnection::new_with_identity(config, identity).unwrap();
    let mut server = ServerConnection::new(server).unwrap();
    let id = pause(&mut client, &mut server);
    assert!(client.matched_service_identity().is_none());
    client
        .resolve_peer_revocation(id, RevocationResponse::Der(vec![1]))
        .unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.matched_service_identity(), Some(&expected));
}

#[test]
fn quic_driver_validates_then_resumes_coalesced_v2_flight() {
    use browntls_core::quic::{self, Driver, Event, Level, Version};
    let (c, s) = configs(
        &browntls_core::version::TLS13,
        &server_chain(KeyType::EcdsaP256),
    );
    let mut client = Driver::client(
        quic::ClientConnection::new(c, Version::V2, common::server_name(), vec![]).unwrap(),
    )
    .unwrap();
    let mut server = quic::ServerConnection::new(s, Version::V2, vec![]).unwrap();
    if let Event::Write { bytes, .. } = client.next_event().unwrap() {
        server.read_hs(&bytes).unwrap();
    }
    let mut hello = vec![];
    assert!(server.write_hs(&mut hello).is_some());
    assert!(matches!(
        client.next_event().unwrap(),
        Event::Read(Level::Initial)
    ));
    client.read(Level::Initial, &hello).unwrap();
    assert!(matches!(client.next_event().unwrap(), Event::Keys(_)));
    let mut flight = vec![];
    assert!(server.write_hs(&mut flight).is_some());
    let read = |d: &mut Driver, input: &[u8]| {
        assert!(matches!(
            d.next_event().unwrap(),
            Event::Read(Level::Handshake)
        ));
        d.read(Level::Handshake, input).unwrap()
    };
    let n = read(&mut client, &flight);
    assert!(matches!(
        client.next_event().unwrap(),
        Event::ValidateParameters(_)
    ));
    client.validate_parameters(true).unwrap();
    let used = n + read(&mut client, &flight[n..]);
    assert!(used < flight.len());
    assert!(matches!(client.next_event().unwrap(), Event::Revocation(_)));
    let id = client.connection().pending_revocation().unwrap().id();
    assert!(client.connection().peer_certificates().is_none());
    client
        .resolve_peer_revocation(id, RevocationResponse::Der(vec![1]))
        .unwrap();
    assert_eq!(read(&mut client, &flight[used..]), flight.len() - used);
    assert_eq!(
        client.connection().peer_revocation_status(),
        Some(RevocationStatus::Good)
    );
    assert!(matches!(
        client.next_event().unwrap(),
        Event::Write {
            level: Level::Handshake,
            ..
        }
    ));
}
