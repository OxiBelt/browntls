// Cases included by `cases/unbuffered.rs`: the TLS 1.2 PSK cipher suites
// (RFC 4279, RFC 5489, RFC 6655, RFC 7905) on the unbuffered path.

use browntls_core::SupportedCipherSuite;
use browntls_core::psk::Tls12Psk;

fn tls12_psk_configs(
    chain: &Chain,
    client_identity: &[u8],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    tls12_psk_configs_with(chain, client_identity, prov::TLS12_PSK_CIPHER_SUITES)
}

fn tls12_psk_configs_with(
    chain: &Chain,
    client_identity: &[u8],
    suites: &[SupportedCipherSuite],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let psk = |identity: &[u8]| Arc::new(Tls12Psk::new(identity.to_vec(), vec![7; 32]).unwrap());
    let mut provider = prov::default_provider();
    provider.cipher_suites = suites.to_vec();
    let provider = Arc::new(provider);
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    client.tls12_psks = vec![psk(client_identity)];
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_tls12_psks_only(Arc::new(vec![psk(b"unbuffered-psk")]));
    (Arc::new(client), Arc::new(server))
}

#[test]
fn tls12_psk_suites_on_the_unbuffered_path() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (cc, sc) = tls12_psk_configs(&chain, b"unbuffered-psk");
    for feed in [Feed::Whole, Feed::ByteByByte] {
        let mut c = ub_client(&cc, feed);
        let mut s = ub_server(&sc, feed);
        handshake(&mut c, &mut s);
        exchange(&mut c, &mut s, b"psk over the unbuffered API");
        assert_eq!(c.conn.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(c.conn.external_psk_identity(), Some(&b"unbuffered-psk"[..]));
        assert_eq!(s.conn.external_psk_identity(), Some(&b"unbuffered-psk"[..]));
        assert!(c.conn.peer_certificates().is_none());

        // Against buffered peers.
        let mut c = ub_client(&cc, feed);
        let mut s = b_server(&sc);
        handshake(&mut c, &mut s);
        exchange(&mut c, &mut s, b"to a buffered server");
        let mut c = b_client(&cc);
        let mut s = ub_server(&sc, feed);
        handshake(&mut c, &mut s);
        exchange(&mut c, &mut s, b"from a buffered client");
        assert_eq!(s.conn.external_psk_identity(), Some(&b"unbuffered-psk"[..]));
    }

    // An identity the server does not know ends both sides: by default at
    // the client's Finished, as for a wrong key (RFC 4279 §2), and at once
    // with `reveal_unknown_psk_identities`.
    let (cc, sc) = tls12_psk_configs(&chain, b"stranger");
    let mut c = ub_client(&cc, Feed::Whole);
    let mut s = ub_server(&sc, Feed::Whole);
    pump(&mut c, &mut s);
    assert!(s.error.is_some());
    assert_eq!(
        c.error,
        Some(Error::AlertReceived(
            browntls_core::AlertDescription::BadRecordMac
        ))
    );
    let mut revealing = (*sc).clone();
    revealing.reveal_unknown_psk_identities = true;
    let sc = Arc::new(revealing);
    let mut c = ub_client(&cc, Feed::Whole);
    let mut s = ub_server(&sc, Feed::Whole);
    pump(&mut c, &mut s);
    assert_eq!(
        s.error,
        Some(Error::PeerIncompatible(
            browntls_core::PeerIncompatible::UnknownPskIdentity
        ))
    );
    assert_eq!(
        c.error,
        Some(Error::AlertReceived(
            browntls_core::AlertDescription::UnknownPSKIdentity
        ))
    );
}

#[test]
fn explicit_identity_refuses_psk_before_unbuffered_output() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::{ClientServerIdentity, ReferenceIdentifier, ServiceIdentity};

    let chain = server_chain(KeyType::EcdsaP256);
    let (config, _) = tls12_psk_configs_with(
        &chain,
        b"unbuffered-psk",
        &prov::TLS12_PSK_CIPHER_SUITES[..1],
    );
    let identity = ClientServerIdentity::new(
        server_name(),
        ServiceIdentity::new(vec![ReferenceIdentifier::Dns(
            DnsName::try_from("localhost").unwrap(),
        )])
        .unwrap(),
    );
    assert!(matches!(
        UnbufferedClientConnection::new_with_identity(config, identity),
        Err(Error::NoCertificateAuthenticatedCipherSuites)
    ));
}

/// The ChaCha20-Poly1305 suites (RFC 7905, no explicit nonce) and the
/// RFC 6655 AES-CCM suites, one at a time, fed whole and byte by byte.
#[test]
fn tls12_psk_chacha20_and_ccm_suites_on_the_unbuffered_path() {
    let chain = server_chain(KeyType::EcdsaP256);
    let suites = prov::TLS12_PSK_CIPHER_SUITES.iter().filter(|s| {
        let name = format!("{:?}", s.suite());
        name.contains("CHACHA20") || (name.starts_with("TLS_PSK_") && name.contains("CCM"))
    });
    let mut count = 0;
    for suite in suites {
        count += 1;
        let (cc, sc) = tls12_psk_configs_with(&chain, b"unbuffered-psk", &[*suite]);
        for feed in [Feed::Whole, Feed::ByteByByte] {
            let mut c = ub_client(&cc, feed);
            let mut s = ub_server(&sc, feed);
            handshake(&mut c, &mut s);
            exchange(&mut c, &mut s, b"new psk suite, unbuffered");
            assert_eq!(c.conn.negotiated_cipher_suite(), Some(*suite));
            assert_eq!(s.conn.negotiated_cipher_suite(), Some(*suite));
        }
    }
    // Two ChaCha20-Poly1305 suites in every provider, four AES-CCM ones in
    // the native provider.
    assert_eq!(count, if prov::NAME == "native" { 6 } else { 2 });
}
