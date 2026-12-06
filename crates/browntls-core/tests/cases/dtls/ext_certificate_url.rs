// RFC 6066 §5 `client_certificate_url` over DTLS. browntls negotiates it in
// TLS 1.2 over a stream only (docs/DTLS12.md): a DTLS client never offers
// it, and a DTLS 1.2 server never acknowledges an offer, so a client
// always sends its certificate chain itself and no server waits for the
// application to fetch one.

use browntls_core::certificate_url::{CertificateUrl, ClientCertificateUrlPolicy, UrlAndHash};
use browntls_core::sign::{CertifiedKey, SingleCertAndKey};

use super::*;

/// The `client_certificate_url` extension code point (RFC 6066 §5).
const EXT: u16 = 2;
const EE_URL: &str = "http://certs.example/client.der";

/// A client that would offer certificate URLs: the option is on and its
/// key names where its certificate is published.
fn client(server: &Chain, auth: &Chain) -> Arc<ClientConfig> {
    let key = provider()
        .key_provider
        .load_private_key(auth.private_key())
        .unwrap();
    let mut key = CertifiedKey::new(auth.cert_chain(), key);
    let urls = CertificateUrl::individual_certs(vec![
        UrlAndHash::for_object(EE_URL, &auth.end_entity, prov::sha1).unwrap(),
    ])
    .unwrap();
    key.set_certificate_url(Some(urls));
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(server))
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    config.enable_client_certificate_url = true;
    Arc::new(config)
}

/// A DTLS server that accepts certificate URLs and requires `auth`'s
/// certificate.
fn server(chain: &Chain, auth: &Chain) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(auth, true))
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config.client_certificate_url = Some(ClientCertificateUrlPolicy::new(prov::sha1));
    Arc::new(config)
}

#[test]
fn a_dtls_client_never_offers_it_and_sends_its_chain() {
    let chain = server_chain(KeyType::EcdsaP256);
    let auth = client_chain(KeyType::EcdsaP256);
    let (cc, sc) = (client(&chain, &auth), server(&chain, &auth));
    for versions in [
        dtls::Versions::V1_2,
        dtls::Versions::V1_3,
        dtls::Versions::V1_2And1_3,
    ] {
        let wire = Wire::default();
        let mut sim = wire.sim();
        let mut pair = pair_with(&cc, &sc, versions);
        pair.handshake(&mut sim).unwrap();
        assert!(!types(&wire.client_hello()).contains(&EXT), "{versions:?}");
        assert!(!types(&wire.server_hello()).contains(&EXT));
        assert!(pair.server.pending_client_certificate_url().is_none());
        assert_eq!(
            pair.server.peer_certificates().unwrap(),
            auth.cert_chain().as_slice()
        );
        pair.exchange(&mut sim, &format!("{versions:?}"));
    }
}

#[test]
fn a_dtls12_server_never_acknowledges_an_offer() {
    let chain = server_chain(KeyType::EcdsaP256);
    let auth = client_chain(KeyType::EcdsaP256);
    let flight = first_flight_with(
        &client(&chain, &auth),
        &server(&chain, &auth),
        dtls::Versions::V1_2,
        &[(EXT, &[])],
    );
    assert!(!types(&server_hello_of(&flight)).contains(&EXT));
    // The server asks for the client's certificate as usual.
    assert_eq!(bodies_of(&flight, 13).len(), 1, "a CertificateRequest");
}
