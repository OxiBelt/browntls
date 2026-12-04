// OpenPGP and the suite choice: a TLS 1.2 PSK suite (RFC 4279) sends no
// certificate, so OpenPGP is never combined with one, and `cert_type` is
// ignored when only such suites can be chosen; OpenPGP is selected only
// with a suite that signs with its key.

/// The provider's PSK suites, then (with `certificate_suites`) its
/// default ones.
fn psk_first_provider(certificate_suites: bool) -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    let psk = prov::TLS12_PSK_CIPHER_SUITES.iter().copied();
    provider.cipher_suites = match certificate_suites {
        true => psk.chain(provider.cipher_suites).collect(),
        false => psk.collect(),
    };
    Arc::new(provider)
}

fn is_psk_suite(conn: &browntls_core::CommonState) -> bool {
    let suite = conn.negotiated_cipher_suite().unwrap().suite();
    prov::TLS12_PSK_CIPHER_SUITES
        .iter()
        .any(|psk| psk.suite() == suite)
}

/// A client and a server with OpenPGP settings, a shared PSK and the PSK
/// suites first; the client offers certificate suites only with
/// `certificate_suites`, and X.509 only with `offer_x509`.
fn openpgp_and_psk(
    setup: &Setup,
    certificate_suites: bool,
    offer_x509: bool,
) -> (ClientConfig, ServerConfig) {
    let psk = Arc::new(Tls12Psk::new(b"client-1".to_vec(), vec![0x5a; 32]).unwrap());
    let mut client = ClientConfig::builder_with_provider(psk_first_provider(certificate_suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    let mut openpgp = setup.client_openpgp();
    openpgp.offer_x509 = offer_x509;
    client.openpgp = Some(Arc::new(openpgp));
    client.tls12_psks = vec![psk.clone()];
    let mut server = ServerConfig::builder_with_provider(psk_first_provider(true))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(setup.x509.cert_chain(), setup.x509.private_key())
        .unwrap();
    server.openpgp = Some(Arc::new(setup.server_openpgp()));
    server.tls12_psks = Some(Arc::new(vec![psk]));
    (client, server)
}

#[test]
fn openpgp_leaves_out_psk_suites() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (client, server) = openpgp_and_psk(&setup, true, true);
    let (mut client, mut server) = connect(client, server);
    do_handshake(&mut client, &mut server).unwrap();
    // OpenPGP is selected first, so the preferred PSK suites are not.
    let peer = client.peer_openpgp().expect("OpenPGP server");
    assert_eq!(peer.fingerprint(), setup.server.fingerprint);
    assert!(!is_psk_suite(&client));
    assert!(!is_psk_suite(&server));
    assert_eq!(client.external_psk_identity(), None);
    assert_eq!(
        send_and_receive(&mut client, &mut server, b"hello"),
        b"hello"
    );
}

#[test]
fn psk_only_offer_ignores_cert_type() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // Without X.509 in the list too: no suite sends a certificate, so the
    // server neither selects a type nor answers, and the client accepts.
    for offer_x509 in [true, false] {
        let (client, server) = openpgp_and_psk(&setup, false, offer_x509);
        let (mut client, mut server) = connect(client, server);
        do_handshake(&mut client, &mut server).unwrap();
        assert!(client.peer_openpgp().is_none());
        assert!(client.peer_certificates().is_none());
        assert!(is_psk_suite(&client));
        assert_eq!(client.external_psk_identity(), Some(&b"client-1"[..]));
        assert_eq!(server.external_psk_identity(), Some(&b"client-1"[..]));
    }
}

#[test]
fn openpgp_key_needs_a_suite_that_signs_with_it() {
    init_logging();
    if !prov::SIGNS_RSA {
        return;
    }
    // An ECDSA OpenPGP key, an RSA X.509 chain, and only ECDHE_RSA suites:
    // OpenPGP is passed over for X.509, which the suites can sign with.
    let setup = Setup {
        x509: server_chain(KeyType::Rsa2048),
        ..Setup::new(KeyType::EcdsaP256)
    };
    let mut provider = prov::default_provider();
    provider.cipher_suites.retain(|suite| {
        suite.tls13().is_none()
            && suite.usable_for_signature_algorithm(SignatureAlgorithm::RSA)
            && !suite.usable_for_signature_algorithm(SignatureAlgorithm::ECDSA)
    });
    assert!(!provider.cipher_suites.is_empty());
    let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    client.openpgp = Some(Arc::new(setup.client_openpgp()));
    let server = setup.server(&TLS12, None, Some(setup.server_openpgp()));
    let (mut client, mut server) = connect(client, server);
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.peer_openpgp().is_none());
    assert!(client.peer_certificates().is_some());
}

#[test]
fn no_answer_with_a_psk_suite() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (client, server) = openpgp_and_psk(&setup, true, true);
    let (mut client, mut server) = connect(client, server);
    // The list [X.509]: the server selects X.509, then the PSK suite it
    // prefers, which sends no certificate, so `cert_type` is not answered.
    let mut hello = take_flight(&mut client);
    assert!(remove_hello_extension(&mut hello, true, EXT_CERT_TYPE));
    add_hello_extension(&mut hello, true, EXT_CERT_TYPE, &[1, 0]);
    give(&mut server, &hello);
    server.process_new_packets().unwrap();
    assert!(is_psk_suite(&server));
    let flight = take_flight(&mut server);
    assert!(!hello_extension_types(&flight, false).contains(&EXT_CERT_TYPE));
}

#[test]
fn openpgp_answer_with_a_psk_suite_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (client, server) = openpgp_and_psk(&setup, false, true);
    let (mut client, mut server) = connect(client, server);
    give(&mut server, &take_flight(&mut client));
    server.process_new_packets().unwrap();
    assert!(is_psk_suite(&server));
    // A server answering OpenPGP beside a PSK suite, which sends no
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
