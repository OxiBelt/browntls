// RFC 6066 §5 `client_certificate_url` over DTLS. browntls negotiates it in
// TLS 1.2 over a stream only (docs/DTLS12.md): a DTLS client never offers
// it, a DTLS 1.2 server never acknowledges an offer and so refuses a
// CertificateURL message, so a client always sends its certificate chain
// itself and no server waits for the application to fetch one.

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

/// A DTLS 1.2 handshake record at epoch 0 holding one CertificateURL
/// message (RFC 6066 §5) with record sequence `record_seq` and message
/// sequence `message_seq`, naming `url` with a stand-in hash.
fn certificate_url_record(record_seq: u8, message_seq: u16, url: &str) -> Vec<u8> {
    let mut entry = (url.len() as u16).to_be_bytes().to_vec();
    entry.extend_from_slice(url.as_bytes());
    entry.push(1);
    entry.extend_from_slice(&[0x5a; 20]);
    // individual_certs, then the URLAndHash list.
    let mut body = vec![0];
    body.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    body.extend(entry);
    let len = (body.len() as u32).to_be_bytes();
    let mut message = vec![21];
    message.extend_from_slice(&len[1..]);
    message.extend_from_slice(&message_seq.to_be_bytes());
    message.extend_from_slice(&[0, 0, 0]);
    message.extend_from_slice(&len[1..]);
    message.extend(body);
    let mut record = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, record_seq];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}

#[test]
fn a_dtls12_server_refuses_a_certificate_url_it_did_not_agree_to() {
    // RFC 6066 §5: the client may send CertificateURL only after the
    // server agreed in its ServerHello. A DTLS server never agrees, so it
    // must not take one and wait for the application to fetch it (the
    // DTLS connection has no way to answer such a query).
    let chain = server_chain(KeyType::EcdsaP256);
    let auth = client_chain(KeyType::EcdsaP256);
    let now = Duration::from_secs(1);
    let mut client = dtls::ClientConnection::new_with_versions(
        client(&chain, &auth),
        server_name(),
        dtls::Versions::V1_2,
    )
    .unwrap();
    let mut server = dtls::ServerConnection::new_without_cookie_exchange_with_settings(
        server(&chain, &auth),
        PEER,
        dtls::Settings::default().with_versions(dtls::Versions::V1_2),
    )
    .unwrap();
    let mut hello = client_datagrams(&mut client, now);
    assert_eq!(hello.len(), 1);
    add_client_hello_extension(&mut hello[0], EXT, &[]);
    server.read_datagram(&mut hello[0], now).unwrap();
    let mut flight = Vec::new();
    let mut out = Vec::new();
    while server.write_datagram(&mut out, now).unwrap() {
        flight.push(std::mem::take(&mut out));
    }
    let messages = epoch0_messages(flight.iter());
    assert!(!types(&server_hello_of(&messages)).contains(&EXT));
    // The flight ends with ServerHelloDone after a CertificateRequest.
    assert_eq!(messages.last().unwrap().0, 14);

    let mut forged = certificate_url_record(1, 1, EE_URL);
    let result = server.read_datagram(&mut forged, now).map(|_| ());
    assert!(server.pending_client_certificate_url().is_none());
    assert!(
        matches!(result, Err(Error::InappropriateHandshakeMessage { .. })),
        "{result:?}"
    );
}
