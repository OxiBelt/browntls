// OpenPGP certificates (RFC 6091) beside supplemental data (RFC 4680):
// authorization data (RFC 5878) travels in both directions around the
// OpenPGP Certificate messages, and no user mapping hint (RFC 4681), which
// names the account of an X.509 certificate, goes with an OpenPGP one: the
// server does not agree on it then, and the client sends none.

#[test]
fn openpgp_with_supplemental_data() {
    use browntls_core::supplemental::{
        AuthorizationData, AuthzConfig, AuthzDataFormat, UpnDomainHint,
    };
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let x509_client = client_chain(KeyType::EcdsaP256);
    let saml = AuthorizationData::saml_assertion(b"<Assertion/>").unwrap();
    let ac = AuthorizationData::x509_attr_cert(&[0x30, 0x00]).unwrap();

    let mut ours = setup.client_openpgp();
    ours.credential = Some(setup.client.credential());
    // An X.509 client certificate too, so that the hint is offered.
    let mut client_config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_client_auth_cert(x509_client.cert_chain(), x509_client.private_key())
        .unwrap();
    client_config.openpgp = Some(Arc::new(ours));
    client_config.authz =
        AuthzConfig::new(vec![saml.clone()], &[AuthzDataFormat::X509AttrCert]).unwrap();
    client_config.user_mapping_hint =
        Some(UpnDomainHint::new(Some("alice@corp.example"), None).unwrap());

    let mut theirs = setup.server_openpgp();
    theirs.client_verifier = Some(setup.client.pinned());
    theirs.client_auth_mandatory = true;
    // An X.509 client verifier too, so that the server answers the hint
    // offer (it does only when it asks for a client certificate).
    let x509_verifier: Arc<dyn ClientCertVerifier> = PinnedClientVerifier::new(&x509_client, true);
    let mut server_config = setup.server(&TLS12, Some(x509_verifier), Some(theirs));
    server_config.authz =
        AuthzConfig::new(vec![ac.clone()], &[AuthzDataFormat::SamlAssertion]).unwrap();
    server_config.accept_user_mapping = true;

    let (mut client, mut server) = connect(client_config, server_config);
    let hello = take_flight(&mut client);
    let offered = hello_extension_types(&hello, true);
    assert!([6, 7, 8, 9].iter().all(|t| offered.contains(t)));
    give(&mut server, &hello);
    server.process_new_packets().unwrap();
    let flight = take_flight(&mut server);
    let answered = hello_extension_types(&flight, false);
    assert!([7, 8, 9].iter().all(|t| answered.contains(t)));
    assert!(!answered.contains(&6));
    // ServerHello, SupplementalData, then the OpenPGP Certificate.
    assert_eq!(handshake_types(&flight)[..3], [2, 23, 11]);
    give(&mut client, &flight);
    client.process_new_packets().unwrap();
    // The client's SupplementalData precedes its OpenPGP Certificate.
    let flight = take_flight(&mut client);
    assert_eq!(handshake_types(&flight)[..2], [23, 11]);
    give(&mut server, &flight);
    do_handshake(&mut client, &mut server).unwrap();

    assert_eq!(
        server.peer_openpgp().expect("OpenPGP client").fingerprint(),
        setup.client.fingerprint
    );
    assert!(client.peer_openpgp().is_some());
    assert_eq!(client.peer_authorization_data(), [ac]);
    assert_eq!(server.peer_authorization_data(), [saml]);
    assert!(!client.user_mapping_hint_sent());
    assert!(server.user_mapping_hint().is_none());
    assert_eq!(send_and_receive(&mut client, &mut server, b"ping"), b"ping");
}

/// The types of the handshake messages in the plaintext handshake records
/// at the start of `flight`.
fn handshake_types(flight: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    let mut at = 0;
    while at + 5 <= flight.len() && flight[at] == 22 {
        let len = usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
        payload.extend_from_slice(&flight[at + 5..at + 5 + len]);
        at += 5 + len;
    }
    let mut types = Vec::new();
    let mut m = 0;
    while m + 4 <= payload.len() {
        types.push(payload[m]);
        let len = (usize::from(payload[m + 1]) << 16)
            | usize::from(u16::from_be_bytes([payload[m + 2], payload[m + 3]]));
        m += 4 + len;
    }
    types
}
