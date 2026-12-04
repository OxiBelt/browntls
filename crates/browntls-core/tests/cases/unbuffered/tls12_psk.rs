// Cases included by `cases/unbuffered.rs`: the TLS 1.2 PSK cipher suites
// (RFC 4279, RFC 5489) on the unbuffered path.

use browntls_core::psk::Tls12Psk;

fn tls12_psk_configs(
    chain: &Chain,
    client_identity: &[u8],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let psk = |identity: &[u8]| Arc::new(Tls12Psk::new(identity.to_vec(), vec![7; 32]).unwrap());
    let mut provider = prov::default_provider();
    provider.cipher_suites = prov::TLS12_PSK_CIPHER_SUITES.to_vec();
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

    // An identity the server does not know ends both sides.
    let (cc, sc) = tls12_psk_configs(&chain, b"stranger");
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
