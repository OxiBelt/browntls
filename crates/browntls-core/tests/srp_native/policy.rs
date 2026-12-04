//! Which suite and version an SRP configuration ends up with: a missing
//! `srp` extension (RFC 5054 §2.5.1.2), TLS 1.3 on either side, and client
//! certificates (RFC 5246 §7.4.4).

use browntls_core::server::danger::ClientCertVerifier;
use browntls_core::srp::Group;
use browntls_core::{AlertDescription, Error, PeerMisbehaved, ProtocolVersion, ServerConnection};

use super::*;
use crate::common::hello_wire::{
    client_hello_cipher_suites, fatal_alert, give, remove_hello_extension, take_flight,
};
use crate::wire::{join, message, split};

/// The handshake message types at the start of `flight`.
fn types(flight: &[u8]) -> Vec<u8> {
    split(flight).0.iter().map(|m| m[0]).collect()
}

/// The provider's TLS 1.2 ECDHE CBC suites (non-preferred, as SRP is).
fn ecdhe_cbc_suites() -> Vec<SupportedCipherSuite> {
    ecdhe_suites()
        .into_iter()
        .filter(|s| format!("{:?}", s.suite()).contains("_CBC_"))
        .collect()
}

/// The provider's TLS 1.3 suites.
fn tls13_suites() -> Vec<SupportedCipherSuite> {
    prov::ALL_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| s.tls13().is_some())
        .collect()
}

/// The suite of a ServerHello at the start of `flight`.
fn server_hello_suite(flight: &[u8]) -> u16 {
    // Record header (5), message header (4), version (2), random (32).
    let sid = 5 + 4 + 2 + 32;
    let at = sid + 1 + usize::from(flight[sid]);
    u16::from_be_bytes([flight[at], flight[at + 1]])
}

#[test]
fn a_missing_extension_leaves_the_other_suites() {
    // The client lists SRP first, then ECDHE CBC (the same tier), but its
    // ClientHello lacks the `srp` extension: the server picks ECDHE rather
    // than refusing with unknown_psk_identity.
    let chain = server_chain(KeyType::Rsa2048);
    let mut suites = rsa_suites();
    suites.extend(plain_suites());
    suites.extend(ecdhe_cbc_suites());
    let (mut c, mut s) = connect(
        client(&chain, &suites, Some((USER, PASSWORD))),
        server(&suites, Some(srp_config(Group::Srp2048)), Some(&chain)),
    );
    let mut hello = take_flight(&mut c);
    assert!((0xc01d..=0xc021).contains(&client_hello_cipher_suites(&hello)[0]));
    assert!(remove_hello_extension(&mut hello, true, 0x000c));
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    let flight = take_flight(&mut s);
    let chosen = server_hello_suite(&flight);
    assert!(
        ecdhe_cbc_suites()
            .iter()
            .any(|cs| u16::from(cs.suite()) == chosen),
        "{chosen:#06x}"
    );

    // With the extension the client's first suite, SRP_RSA, is chosen.
    let (mut c, mut s) = connect(
        client(&chain, &suites, Some((USER, PASSWORD))),
        server(&suites, Some(srp_config(Group::Srp2048)), Some(&chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_cipher_suite(), Some(suites[0]));
    assert_eq!(s.srp_username(), Some(USER));
}

/// A client of `suites` with the default versions (TLS 1.3 and 1.2).
fn default_version_client(
    chain: &Chain,
    suites: &[SupportedCipherSuite],
    creds: Option<(&str, &str)>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider_with(suites))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.srp = creds.map(|(user, password)| SrpCredentials::new(user, password).unwrap());
    config
}

#[test]
fn an_srp_only_server_serves_tls13_clients_over_tls12() {
    // `with_srp_only` enables TLS 1.2 alone, so a client that also offers
    // TLS 1.3 gets TLS 1.2 and SRP.
    let chain = server_chain(KeyType::EcdsaP256);
    let mut suites = tls13_suites();
    suites.extend(plain_suites());
    let config = ServerConfig::builder_with_provider(provider_with(&suites))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_srp_only(srp_config(Group::Srp2048));
    let (mut c, mut s) = connect(
        default_version_client(&chain, &suites, Some((USER, PASSWORD))),
        config,
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(s.srp_username(), Some(USER));
    assert!(c.peer_certificates().is_none());
    exchange(&mut c, &mut s);

    // A builder without TLS 1.2 leaves no version: every client fails.
    let config = ServerConfig::builder_with_provider(provider_with(&suites))
        .with_tls13_only()
        .unwrap()
        .with_no_client_auth()
        .with_srp_only(srp_config(Group::Srp2048));
    let (mut c, mut s) = connect(
        default_version_client(&chain, &suites, Some((USER, PASSWORD))),
        config,
    );
    let (_, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
}

#[test]
fn a_tls13_client_meets_a_certificate_server_with_tls13() {
    // SRP is TLS 1.2 only (see the `srp` module, "Versions"): a client
    // with credentials and TLS 1.3 enabled, against a server with a
    // certificate and both versions, negotiates TLS 1.3 and authenticates
    // the server by its certificate; no SRP takes place.
    let chain = server_chain(KeyType::EcdsaP256);
    let mut suites = tls13_suites();
    suites.extend(plain_suites());
    suites.extend(ecdhe_suites());
    let server_config = || {
        let mut config = ServerConfig::builder_with_provider(provider_with(&suites))
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.cert_chain(), chain.private_key())
            .unwrap();
        config.srp = Some(srp_config(Group::Srp2048));
        config
    };
    let (mut c, mut s) = connect(
        default_version_client(&chain, &suites, Some((USER, PASSWORD))),
        server_config(),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(s.srp_username(), None);
    assert!(c.peer_certificates().is_some());

    // Restricted to TLS 1.2 and SRP suites, the client authenticates with
    // SRP (with AEAD ECDHE suites too, the server would prefer those).
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        server_config(),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(s.srp_username(), Some(USER));
}

/// A TLS 1.2 server of `suites` that asks for client certificates.
fn client_auth_server(
    suites: &[SupportedCipherSuite],
    verifier: Arc<dyn ClientCertVerifier>,
    chain: Option<&Chain>,
) -> ServerConfig {
    let builder = ServerConfig::builder_with_provider(provider_with(suites))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_client_cert_verifier(verifier);
    let srp = srp_config(Group::Srp2048);
    match chain {
        Some(chain) => {
            let mut config = builder
                .with_single_cert(chain.cert_chain(), chain.private_key())
                .unwrap();
            config.srp = Some(srp);
            config
        }
        None => builder.with_srp_only(srp),
    }
}

#[test]
fn plain_srp_requests_no_client_certificate() {
    // RFC 5246 §7.4.4: a server without a certificate (plain SRP) sends no
    // CertificateRequest, even with optional client authentication.
    let chain = server_chain(KeyType::Rsa2048);
    let optional = PinnedClientVerifier::new(&client_chain(KeyType::EcdsaP256), false);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        client_auth_server(&plain_suites(), optional.clone(), None),
    );
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    let flight = take_flight(&mut s);
    assert_eq!(types(&flight), [2, 12, 14]);
    give(&mut c, &flight);
    c.process_new_packets().unwrap();
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.srp_username(), Some(USER));
    assert!(s.peer_certificates().is_none());

    // SRP_RSA, which has a certificate, still asks.
    let (mut c, mut s) = connect(
        client(&chain, &rsa_suites(), Some((USER, PASSWORD))),
        client_auth_server(&rsa_suites(), optional, Some(&chain)),
    );
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    assert_eq!(types(&take_flight(&mut s)), [2, 11, 12, 13, 14]);

    // Required client authentication rules plain SRP out.
    let required = PinnedClientVerifier::new(&client_chain(KeyType::EcdsaP256), true);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        client_auth_server(&plain_suites(), required.clone(), None),
    );
    let (client_res, _) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
    let all = prov::cipher_suite::ALL_SRP_CIPHER_SUITES;
    let (mut c, mut s) = connect(
        client(&chain, all, Some((USER, PASSWORD))),
        client_auth_server(all, required, Some(&chain)),
    );
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    let flight = take_flight(&mut s);
    assert!(
        rsa_suites()
            .iter()
            .any(|cs| u16::from(cs.suite()) == server_hello_suite(&flight))
    );
}

#[test]
fn a_client_refuses_a_certificate_request_under_plain_srp() {
    // A CertificateRequest slipped into a plain SRP flight is fatal
    // (RFC 5246 §7.4.4: handshake_failure).
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s): (ClientConnection, ServerConnection) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    let (mut messages, rest) = split(&take_flight(&mut s));
    assert_eq!(
        messages.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 12, 14]
    );
    // certificate_types [rsa_sign], signature_algorithms
    // [rsa_pkcs1_sha256], no certificate authorities.
    messages.insert(2, message(13, &[1, 1, 0, 2, 4, 1, 0, 0]));
    give(&mut c, &join(&messages, &rest));
    assert_eq!(
        c.process_new_packets().map(|_| ()),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::CertificateRequestWithoutServerCertificate
        ))
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut c)),
        Some(u8::from(AlertDescription::HandshakeFailure))
    );
}

/// Supplemental data (RFC 4680) needs the server's Certificate as the
/// point where the client checks the server's SupplementalData, so plain
/// SRP, which has none (RFC 5054 §2.7), never negotiates it, and a client
/// refuses an answer that comes with it; SRP_RSA does negotiate it.
#[test]
fn supplemental_data_only_with_a_certificate() {
    use crate::common::hello_wire::{add_hello_extension, hello_extension_types};
    use browntls_core::supplemental::{AuthorizationData, AuthzConfig, AuthzDataFormat};
    let saml = AuthorizationData::saml_assertion(b"<Assertion/>").unwrap();
    let ac = AuthorizationData::x509_attr_cert(&[0x30, 0x00]).unwrap();
    let chain = server_chain(KeyType::Rsa2048);
    for (suites, with_cert) in [(plain_suites(), false), (rsa_suites(), true)] {
        let mut client_config = client(&chain, &suites, Some((USER, PASSWORD)));
        client_config.authz =
            AuthzConfig::new(vec![saml.clone()], &[AuthzDataFormat::X509AttrCert]).unwrap();
        let mut server_config = server(
            &suites,
            Some(srp_config(Group::Srp2048)),
            with_cert.then_some(&chain),
        );
        server_config.authz =
            AuthzConfig::new(vec![ac.clone()], &[AuthzDataFormat::SamlAssertion]).unwrap();
        if !with_cert {
            // An answer with a plain SRP suite is refused as unsolicited.
            for typ in [7, 8] {
                let (mut c, mut s) = connect(client_config.clone(), server_config.clone());
                give(&mut s, &take_flight(&mut c));
                s.process_new_packets().unwrap();
                let mut flight = take_flight(&mut s);
                add_hello_extension(&mut flight, false, typ, &[1, 1]);
                give(&mut c, &flight);
                assert_eq!(
                    c.process_new_packets().unwrap_err(),
                    Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
                );
                assert_eq!(
                    fatal_alert(&take_flight(&mut c)),
                    Some(u8::from(AlertDescription::UnsupportedExtension))
                );
            }
        }
        let (mut c, mut s) = connect(client_config, server_config);
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        let flight = take_flight(&mut s);
        let answered = hello_extension_types(&flight, false)
            .iter()
            .any(|t| [7, 8].contains(t));
        assert_eq!(answered, with_cert);
        assert_eq!(types(&flight).contains(&23), with_cert);
        give(&mut c, &flight);
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(s.srp_username(), Some(USER));
        let (client_got, server_got) = match with_cert {
            true => (vec![ac.clone()], vec![saml.clone()]),
            false => (Vec::new(), Vec::new()),
        };
        assert_eq!(c.peer_authorization_data(), client_got);
        assert_eq!(s.peer_authorization_data(), server_got);
    }
}
