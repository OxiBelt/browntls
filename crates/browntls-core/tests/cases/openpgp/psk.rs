// OpenPGP beside the TLS 1.2 PSK suites (RFC 4279): a PSK suite sends no
// certificate, so OpenPGP is never combined with one.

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
/// `certificate_suites`.
fn openpgp_and_psk(setup: &Setup, certificate_suites: bool) -> (ClientConfig, ServerConfig) {
    let psk = Arc::new(Tls12Psk::new(b"client-1".to_vec(), vec![0x5a; 32]).unwrap());
    let mut client = ClientConfig::builder_with_provider(psk_first_provider(certificate_suites))
        .with_protocol_versions(&TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&setup.x509))
        .with_no_client_auth();
    client.openpgp = Some(Arc::new(setup.client_openpgp()));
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
    let (client, server) = openpgp_and_psk(&setup, true);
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
fn psk_only_offer_does_not_select_openpgp() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (client, server) = openpgp_and_psk(&setup, false);
    let (mut client, mut server) = connect(client, server);
    do_handshake(&mut client, &mut server).unwrap();
    // No certificate suite to sign in: the PSK suite authenticates.
    assert!(client.peer_openpgp().is_none());
    assert!(client.peer_certificates().is_none());
    assert!(is_psk_suite(&client));
    assert_eq!(client.external_psk_identity(), Some(&b"client-1"[..]));
    assert_eq!(server.external_psk_identity(), Some(&b"client-1"[..]));
}
