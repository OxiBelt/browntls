//! OpenPGP beside the SRP suites (RFC 5054), native provider only: an SRP
//! suite is never combined with OpenPGP.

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

/// The provider's SRP suites, then its default ones; with
/// `certificate_suites` false, its plain SRP suites only.
fn srp_first_provider(certificate_suites: bool) -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    let srp = prov::cipher_suite::ALL_SRP_CIPHER_SUITES.iter().copied();
    provider.cipher_suites = match certificate_suites {
        true => srp.chain(provider.cipher_suites).collect(),
        false => srp
            .filter(|suite| !format!("{:?}", suite.suite()).contains("_RSA_"))
            .collect(),
    };
    Arc::new(provider)
}

fn is_srp_suite(conn: &browntls_core::CommonState) -> bool {
    let suite = conn.negotiated_cipher_suite().unwrap().suite();
    prov::cipher_suite::ALL_SRP_CIPHER_SUITES
        .iter()
        .any(|srp| srp.suite() == suite)
}

/// A client and a server with OpenPGP settings, SRP credentials and the
/// SRP suites first; the client offers certificate suites only with
/// `certificate_suites`, and X.509 only with `offer_x509`.
fn openpgp_and_srp(
    setup: &Setup,
    certificate_suites: bool,
    offer_x509: bool,
) -> (ClientConfig, ServerConfig) {
    let mut client = ClientConfig::builder_with_provider(srp_first_provider(certificate_suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    let mut openpgp = setup.client_openpgp();
    openpgp.offer_x509 = offer_x509;
    client.openpgp = Some(Arc::new(openpgp));
    client.srp = Some(SrpCredentials::new(USER, PASSWORD).unwrap());
    let verifier = SrpVerifier::generate(Group::Srp2048, USER, PASSWORD).unwrap();
    let mut server = ServerConfig::builder_with_provider(srp_first_provider(true))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(setup.x509.cert_chain(), setup.x509.private_key())
        .unwrap();
    server.openpgp = Some(Arc::new(setup.server_openpgp()));
    server.srp = Some(SrpServerConfig::new(Arc::new(Alice(verifier))).unwrap());
    (client, server)
}

#[test]
fn openpgp_leaves_out_srp_suites() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (client, server) = openpgp_and_srp(&setup, true, true);
    let (mut client, mut server) = connect(client, server);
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
        let (client, server) = openpgp_and_srp(&setup, false, offer_x509);
        let (mut client, mut server) = connect(client, server);
        do_handshake(&mut client, &mut server).unwrap();
        assert!(client.peer_openpgp().is_none());
        assert!(is_srp_suite(&client));
        assert_eq!(server.srp_username(), Some(USER));
    }
}
