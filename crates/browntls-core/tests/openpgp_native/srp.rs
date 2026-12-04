//! OpenPGP beside the SRP suites (RFC 5054), native provider only: an SRP
//! suite is never combined with OpenPGP, and `cert_type` is ignored when
//! only plain SRP, which sends no certificate, can be chosen.

use browntls_core::SupportedCipherSuite;
use browntls_core::srp::{Group, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore};

use super::*;

const USER: &str = "alice";
const PASSWORD: &str = "password123";

/// A verifier store knowing only `alice`.
#[derive(Debug)]
struct Alice(SrpVerifier);

impl SrpVerifierStore for Alice {
    fn lookup(&self, username: &str) -> Option<SrpVerifier> {
        (username == USER).then(|| self.0.clone())
    }
}

/// The provider's SRP suites that sign with RSA (`SRP_RSA`) or, with
/// `rsa` false, the others: plain SRP (the provider has no `SRP_DSS`).
fn srp_suites(rsa: bool) -> Vec<SupportedCipherSuite> {
    prov::cipher_suite::ALL_SRP_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|suite| suite.usable_for_signature_algorithm(SignatureAlgorithm::RSA) == rsa)
        .collect()
}

/// Every SRP suite, then the provider's default suites.
fn srp_first() -> Vec<SupportedCipherSuite> {
    let mut suites = prov::cipher_suite::ALL_SRP_CIPHER_SUITES.to_vec();
    suites.extend(prov::default_provider().cipher_suites);
    suites
}

fn is_srp_suite(conn: &browntls_core::CommonState) -> bool {
    let suite = conn.negotiated_cipher_suite().unwrap().suite();
    prov::cipher_suite::ALL_SRP_CIPHER_SUITES
        .iter()
        .any(|srp| srp.suite() == suite)
}

fn with_suites(suites: Vec<SupportedCipherSuite>) -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    provider.cipher_suites = suites;
    Arc::new(provider)
}

/// A TLS 1.2 client with SRP credentials, `suites`, and OpenPGP settings
/// that offer X.509 only with `offer_x509`.
fn srp_client(setup: &Setup, suites: Vec<SupportedCipherSuite>, offer_x509: bool) -> ClientConfig {
    let mut client = ClientConfig::builder_with_provider(with_suites(suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    let mut openpgp = setup.client_openpgp();
    openpgp.offer_x509 = offer_x509;
    client.openpgp = Some(Arc::new(openpgp));
    client.srp = Some(SrpCredentials::new(USER, PASSWORD).unwrap());
    client
}

/// A TLS 1.2 server knowing `alice`, with `suites`, the X.509 chain and,
/// with `openpgp`, the OpenPGP settings.
fn srp_server(setup: &Setup, suites: Vec<SupportedCipherSuite>, openpgp: bool) -> ServerConfig {
    let verifier = SrpVerifier::generate(Group::Srp2048, USER, PASSWORD).unwrap();
    let mut server = ServerConfig::builder_with_provider(with_suites(suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(setup.x509.cert_chain(), setup.x509.private_key())
        .unwrap();
    server.openpgp = openpgp.then(|| Arc::new(setup.server_openpgp()));
    server.srp = Some(SrpServerConfig::new(Arc::new(Alice(verifier))).unwrap());
    server
}

#[test]
fn openpgp_leaves_out_srp_suites() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        srp_client(&setup, srp_first(), true),
        srp_server(&setup, srp_first(), true),
    );
    do_handshake(&mut client, &mut server).unwrap();
    let peer = client.peer_openpgp().expect("OpenPGP server");
    assert_eq!(peer.fingerprint(), setup.server.fingerprint);
    assert!(!is_srp_suite(&client));
    assert!(!is_srp_suite(&server));
    assert_eq!(server.srp_username(), None);
}

#[test]
fn srp_only_offer_ignores_cert_type() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // Plain SRP sends no certificate: the server neither selects a type
    // nor answers, and the client accepts, X.509 offered or not.
    for offer_x509 in [true, false] {
        let (mut client, mut server) = connect(
            srp_client(&setup, srp_suites(false), offer_x509),
            srp_server(&setup, srp_first(), true),
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert!(client.peer_openpgp().is_none());
        assert!(is_srp_suite(&client));
        assert_eq!(server.srp_username(), Some(USER));
    }
}

#[test]
fn openpgp_answer_with_plain_srp_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        srp_client(&setup, srp_suites(false), true),
        srp_server(&setup, srp_first(), true),
    );
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    assert!(is_srp_suite(&server));
    // A server answering OpenPGP beside plain SRP, which sends no
    // certificate.
    let mut flight = take_flight(&mut server);
    add_hello_extension(&mut flight, false, EXT_CERT_TYPE, &[1]);
    give(&mut client, &flight);
    assert!(client.process_new_packets().is_err());
    assert_eq!(
        fatal_alert(&take_flight(&mut client)),
        Some(ALERT_ILLEGAL_PARAMETER)
    );
}

#[test]
fn srp_rsa_without_an_answer_needs_x509_offered() {
    init_logging();
    let setup = Setup {
        x509: server_chain(KeyType::Rsa2048),
        ..Setup::new(KeyType::EcdsaP256)
    };
    // A server without OpenPGP settings ignores `cert_type` and chooses
    // SRP_RSA, which sends an X.509 certificate the client did not offer.
    let (mut client, mut server) = connect(
        srp_client(&setup, srp_suites(true), false),
        srp_server(&setup, srp_suites(true), false),
    );
    let (client_err, server_err) = failure(&mut client, &mut server);
    assert_eq!(
        client_err,
        Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension)
    );
    assert_eq!(server_err, alert(ALERT_UNSUPPORTED_CERTIFICATE));
}

#[test]
fn srp_rsa_and_psk_with_only_openpgp_listed_is_unsupported() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let psk = Arc::new(Tls12Psk::new(b"client-1".to_vec(), vec![0x5a; 32]).unwrap());
    // SRP_RSA sends a certificate, so the type question stays open even
    // though a PSK suite would need none: with neither OpenPGP (never
    // with SRP or PSK) nor X.509 listed, unsupported_certificate.
    let mut offered = srp_suites(true);
    offered.extend(prov::TLS12_PSK_CIPHER_SUITES);
    let mut client = srp_client(&setup, offered, false);
    client.tls12_psks = vec![psk.clone()];
    let mut all = srp_first();
    all.extend(prov::TLS12_PSK_CIPHER_SUITES);
    let mut server = srp_server(&setup, all, true);
    server.tls12_psks = Some(Arc::new(vec![psk]));
    let (mut client, mut server) = connect(client, server);
    let (server_err, client_err) = failure(&mut client, &mut server);
    assert_eq!(
        server_err,
        Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension)
    );
    assert_eq!(client_err, alert(ALERT_UNSUPPORTED_CERTIFICATE));
}
