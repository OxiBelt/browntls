//! OpenPGP beside the TLS-PWD suites (RFC 8492), native provider only: a
//! TLS-PWD server sends no certificate, so a TLS-PWD suite is never
//! combined with OpenPGP, and `cert_type` is ignored when only TLS-PWD
//! suites can be chosen.

use browntls_core::SupportedCipherSuite;
use browntls_core::pwd::{PwdCredentials, PwdRecord, PwdServerConfig, PwdStore};

use super::*;

const USER: &str = "alice";
const PASSWORD: &str = "password123";

/// A record store knowing only `alice`.
#[derive(Debug)]
struct Alice(PwdRecord);

impl PwdStore for Alice {
    fn lookup(&self, username: &str) -> Option<PwdRecord> {
        (username == USER).then(|| self.0.clone())
    }
}

/// Every TLS-PWD suite, then the provider's default suites.
fn pwd_first() -> Vec<SupportedCipherSuite> {
    let mut suites = prov::cipher_suite::ALL_PWD_CIPHER_SUITES.to_vec();
    suites.extend(prov::default_provider().cipher_suites);
    suites
}

fn is_pwd_suite(conn: &browntls_core::CommonState) -> bool {
    let suite = conn.negotiated_cipher_suite().unwrap().suite();
    prov::cipher_suite::ALL_PWD_CIPHER_SUITES
        .iter()
        .any(|pwd| pwd.suite() == suite)
}

fn with_suites(suites: Vec<SupportedCipherSuite>) -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    provider.cipher_suites = suites;
    Arc::new(provider)
}

/// A TLS 1.2 client with TLS-PWD credentials, `suites`, and OpenPGP
/// settings that offer X.509 only with `offer_x509`.
fn pwd_client(setup: &Setup, suites: Vec<SupportedCipherSuite>, offer_x509: bool) -> ClientConfig {
    let mut client = ClientConfig::builder_with_provider(with_suites(suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    let mut openpgp = setup.client_openpgp();
    openpgp.offer_x509 = offer_x509;
    client.openpgp = Some(Arc::new(openpgp));
    client.pwd = Some(PwdCredentials::new(USER, PASSWORD).unwrap());
    client
}

/// A TLS 1.2 server knowing `alice`, with `suites`, the X.509 chain and
/// the OpenPGP settings.
fn pwd_server(setup: &Setup, suites: Vec<SupportedCipherSuite>) -> ServerConfig {
    let record = PwdRecord::generate(USER, PASSWORD).unwrap();
    let mut server = ServerConfig::builder_with_provider(with_suites(suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(setup.x509.cert_chain(), setup.x509.private_key())
        .unwrap();
    server.openpgp = Some(Arc::new(setup.server_openpgp()));
    server.pwd = Some(PwdServerConfig::new(Arc::new(Alice(record))).unwrap());
    server
}

#[test]
fn openpgp_leaves_out_pwd_suites() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        pwd_client(&setup, pwd_first(), true),
        pwd_server(&setup, pwd_first()),
    );
    do_handshake(&mut client, &mut server).unwrap();
    let peer = client.peer_openpgp().expect("OpenPGP server");
    assert_eq!(peer.fingerprint(), setup.server.fingerprint);
    assert!(!is_pwd_suite(&client));
    assert!(!is_pwd_suite(&server));
    assert_eq!(server.pwd_username(), None);
}

#[test]
fn pwd_only_offer_ignores_cert_type() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // TLS-PWD sends no certificate: the server neither selects a type nor
    // answers, and the client accepts, X.509 offered or not.
    let pwd_only = prov::cipher_suite::ALL_PWD_CIPHER_SUITES.to_vec();
    for offer_x509 in [true, false] {
        let (mut client, mut server) = connect(
            pwd_client(&setup, pwd_only.clone(), offer_x509),
            pwd_server(&setup, pwd_first()),
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert!(client.peer_openpgp().is_none());
        assert!(is_pwd_suite(&client));
        assert_eq!(server.pwd_username(), Some(USER));
    }
}

#[test]
fn openpgp_answer_with_pwd_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        pwd_client(
            &setup,
            prov::cipher_suite::ALL_PWD_CIPHER_SUITES.to_vec(),
            true,
        ),
        pwd_server(&setup, pwd_first()),
    );
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    assert!(is_pwd_suite(&server));
    // A server answering OpenPGP beside TLS-PWD, which sends no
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
fn no_answer_with_a_pwd_suite() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        pwd_client(&setup, pwd_first(), true),
        pwd_server(&setup, pwd_first()),
    );
    // The list [X.509]: the server selects X.509, then the TLS-PWD suite
    // it prefers, which sends no certificate, so `cert_type` is not
    // answered.
    let mut hello = take_flight(&mut client);
    assert!(remove_hello_extension(&mut hello, true, EXT_CERT_TYPE));
    add_hello_extension(&mut hello, true, EXT_CERT_TYPE, &[1, 0]);
    give(&mut server, &hello);
    server.process_new_packets().unwrap();
    assert!(is_pwd_suite(&server));
    let flight = take_flight(&mut server);
    assert!(!hello_extension_types(&flight, false).contains(&EXT_CERT_TYPE));
}
