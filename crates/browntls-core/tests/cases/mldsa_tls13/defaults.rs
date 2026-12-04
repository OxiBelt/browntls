// Cases included by `cases/mldsa_tls13.rs`, which holds the imports and the
// shared helpers: ML-DSA in the library's own defaults, as an application
// gets them without changing any provider field.

/// The library's `default_provider` verifies and offers the three ML-DSA
/// schemes after the classical ones, verifies ML-DSA certificate paths and
/// loads ML-DSA private keys; the classical table and loader, which turn
/// ML-DSA off, do none of that.
#[test]
fn library_defaults_include_ml_dsa() {
    let defaults = prov::library_default_provider();
    let off = prov::provider();
    let schemes = defaults
        .signature_verification_algorithms
        .supported_schemes();
    let classical = off.signature_verification_algorithms.supported_schemes();
    assert_eq!(schemes[..classical.len()], classical[..]);
    assert_eq!(schemes[classical.len()..], ML_DSA_SCHEMES);
    assert_eq!(
        schemes,
        prov::provider_with_ml_dsa()
            .signature_verification_algorithms
            .supported_schemes()
    );
    for set in ml_dsa::SETS {
        let id = server_id(Alg::Ml(set));
        let key = id.signing_key(&defaults);
        assert_eq!(
            key.choose_scheme(&ML_DSA_SCHEMES).map(|s| s.scheme()),
            Some(scheme_of(set)),
            "{set:?}"
        );
        assert!(
            off.key_provider
                .load_private_key(id.private_key.clone_key())
                .is_err(),
            "{set:?}"
        );
    }
}

/// Mutual authentication with ML-DSA end entities, both configurations
/// built from the library's `default_provider` with the plain builders
/// (`with_root_certificates`, `WebPkiClientVerifier::builder_with_provider`,
/// `with_safe_default_protocol_versions`): no ML-DSA setting anywhere.
#[test]
fn mutual_ml_dsa_authentication_with_library_defaults() {
    for (server_set, client_set) in [
        (Set::MlDsa65, Set::MlDsa44),
        (Set::MlDsa87, Set::MlDsa65),
        (Set::MlDsa44, Set::MlDsa87),
    ] {
        let server = server_id(Alg::Ml(server_set));
        let client = client_id(Alg::Ml(client_set));
        let provider = arc(prov::library_default_provider());
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(server.roots())
            .with_client_auth_cert(client.chain.clone(), client.private_key.clone_key())
            .unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(client.roots(), provider.clone())
                .build()
                .unwrap();
        // The CertificateRequest the server sends lists the ML-DSA
        // schemes, last.
        let offered = verifier.supported_verify_schemes();
        assert_eq!(offered[offered.len() - 3..], ML_DSA_SCHEMES);
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(server.chain.clone(), server.private_key.clone_key())
            .unwrap();
        let (mut c, mut s) = connect(client_config, server_config);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c.peer_certificates().unwrap(), server.chain);
        assert_eq!(s.peer_certificates().unwrap(), client.chain);
        exchange(&mut c, &mut s);
    }
}
