// RFC 7924 `cached_info` over DTLS. browntls negotiates it in TLS 1.2 over
// a stream only (docs/DTLS12.md): a DTLS client never offers it, and a DTLS
// 1.2 server never answers an offer, so that the Certificate and
// CertificateRequest always go in full. These cases hold that line.

use browntls_core::cached_info::{
    CachedInformationType, CachedObject, ClientCachedInfoMemoryCache, ClientCachedInfoStore,
    fingerprint,
};
use browntls_core::client::Resumption;

use super::*;

const CERT: CachedInformationType = CachedInformationType::Cert;
const CERT_REQ: CachedInformationType = CachedInformationType::CertReq;
/// The `cached_info` extension code point (RFC 7924 §8.1).
const EXT: u16 = 25;

/// The TLS Certificate message (RFC 5246 §7.4.2) carrying `chain`: what a
/// stream server sends and what RFC 7924 §5 fingerprints.
fn certificate_message(chain: &Chain) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in chain.cert_chain() {
        list.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        list.extend_from_slice(&cert);
    }
    let mut body = (list.len() as u32).to_be_bytes()[1..].to_vec();
    body.extend(list);
    message_of(11, &body)
}

/// `body` with the four-byte TLS handshake header of type `typ`.
fn message_of(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![typ];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(body);
    message
}

/// A store holding the server's Certificate message, as a TLS 1.2 stream
/// handshake with the same server would have left it.
fn filled_store(chain: &Chain) -> Arc<ClientCachedInfoMemoryCache> {
    let store = Arc::new(ClientCachedInfoMemoryCache::new(8, 2));
    let object = CachedObject::new(&provider(), CERT, certificate_message(chain)).unwrap();
    store.insert(server_name(), Arc::new(object));
    store
}

/// A client caching in `store`, without resumption (every handshake is
/// full), authenticating with `auth` when given.
fn client(
    server: &Chain,
    store: &Arc<ClientCachedInfoMemoryCache>,
    auth: Option<&Chain>,
) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(server));
    let mut config = match auth {
        Some(chain) => builder
            .with_client_auth_cert(chain.cert_chain(), chain.private_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    config.cached_info = Some(store.clone());
    Arc::new(config)
}

/// A DTLS server whose policy replaces both messages, requiring `auth`'s
/// certificate when given.
fn server(chain: &Chain, auth: Option<&Chain>) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap();
    let builder = match auth {
        Some(chain) => builder.with_client_cert_verifier(PinnedClientVerifier::new(chain, true)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
    config.cached_info.cert = true;
    config.cached_info.cert_req = true;
    Arc::new(config)
}

#[test]
fn the_stored_fingerprint_is_what_a_stream_server_would_send() {
    // The cases below are only meaningful if the offered fingerprint is
    // the one a stream server would replace its Certificate by.
    let chain = server_chain(KeyType::EcdsaP256);
    let store = filled_store(&chain);
    let stored = store.lookup(&server_name(), CERT);
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].fingerprint(),
        &fingerprint(&provider(), &certificate_message(&chain)).unwrap()
    );
}

#[test]
fn a_dtls_client_never_offers_it() {
    let chain = server_chain(KeyType::EcdsaP256);
    let auth = client_chain(KeyType::EcdsaP256);
    let store = filled_store(&chain);
    let cc = client(&chain, &store, Some(&auth));
    let sc = server(&chain, Some(&auth));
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
        assert!(pair.client.cached_info_replaced().is_empty());
        assert!(pair.server.cached_info_replaced().is_empty());
        assert_eq!(
            pair.client.peer_certificates().unwrap(),
            chain.cert_chain().as_slice()
        );
        assert_eq!(
            pair.server.peer_certificates().unwrap(),
            auth.cert_chain().as_slice()
        );
        pair.exchange(&mut sim, &format!("{versions:?}"));
    }
    // Nothing a DTLS handshake received joined the store.
    assert_eq!(store.lookup(&server_name(), CERT).len(), 1);
    assert!(store.lookup(&server_name(), CERT_REQ).is_empty());
}

#[test]
fn a_dtls12_server_ignores_an_offer_and_sends_its_certificate_in_full() {
    let chain = server_chain(KeyType::EcdsaP256);
    let store = filled_store(&chain);
    let cc = client(&chain, &store, None);
    let sc = server(&chain, None);
    // What a stream client with this store offers: the fingerprint of the
    // very Certificate this server sends.
    let mut offer = vec![0, 34, 1, 32];
    offer.extend_from_slice(store.lookup(&server_name(), CERT)[0].fingerprint());
    let flight = first_flight_with(&cc, &sc, dtls::Versions::V1_2, &[(EXT, &offer)]);
    assert!(!types(&server_hello_of(&flight)).contains(&EXT));
    let certificate = bodies_of(&flight, 11);
    assert_eq!(certificate.len(), 1);
    assert_eq!(
        message_of(11, certificate[0]),
        certificate_message(&chain),
        "the Certificate goes in full"
    );
}
