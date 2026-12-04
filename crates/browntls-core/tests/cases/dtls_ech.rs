// Cases for the native provider (HPKE), included by `tests/dtls_native.rs`
// after `cases/dtls.rs`, whose simulation and helpers they use.
//
// Encrypted Client Hello over DTLS 1.3 (RFC 9849 §§5-7, RFC 9147 §5.1):
// the DTLS encodings of the inner hello and the AAD, the DTLS label of
// the acceptance confirmation, and the cookie exchange, which keeps the
// connection of an accepted offer and none for a rejected or GREASE one.

use browntls_core::RootCertStore;
use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::pki_types::ServerName;
use browntls_core::server::ResolvesServerCertUsingSni;
use browntls_core::sign::CertifiedKey;

const ECH_SECRET: &str = "secret.example";
const ECH_PUBLIC: &str = "public.example";

/// Certificates for the hidden and the public name, from separate CAs.
struct EchCerts {
    secret: Chain,
    public: Chain,
}

impl EchCerts {
    fn new() -> Self {
        let purpose = rcgen::ExtendedKeyUsagePurpose::ServerAuth;
        Self {
            secret: gen_chain(KeyType::EcdsaP256, &[ECH_SECRET], purpose.clone()),
            public: gen_chain(KeyType::Ed25519, &[ECH_PUBLIC], purpose),
        }
    }

    fn client(&self, mode: Option<EchMode>) -> Arc<ClientConfig> {
        Arc::new(self.client_config(mode, provider(), None))
    }

    /// A client with `provider` offering `mode`, and authenticating with
    /// `identity` when asked.
    fn client_config(
        &self,
        mode: Option<EchMode>,
        provider: Arc<browntls_core::crypto::CryptoProvider>,
        identity: Option<&Chain>,
    ) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.secret.ca.clone()).unwrap();
        roots.add(self.public.ca.clone()).unwrap();
        let verifier = browntls_core::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_webpki_verifier(verifier);
        let mut config = match identity {
            Some(chain) => builder
                .with_client_auth_cert(chain.cert_chain(), chain.private_key())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.ech_mode = mode;
        config
    }

    fn server(&self, ech: &Arc<EchServerConfig>) -> Arc<ServerConfig> {
        let mut config = self.server_config(ech, None);
        config.ticketer = prov::Ticketer::new().unwrap();
        Arc::new(config)
    }

    /// A server with `ech` and a cookie sealer, whose tickets are the
    /// default single-use ones, verifying clients with `verifier` if given.
    fn server_config(
        &self,
        ech: &Arc<EchServerConfig>,
        verifier: Option<Arc<dyn browntls_core::server::danger::ClientCertVerifier>>,
    ) -> ServerConfig {
        let mut resolver = ResolvesServerCertUsingSni::new();
        for (name, chain) in [(ECH_SECRET, &self.secret), (ECH_PUBLIC, &self.public)] {
            resolver
                .add(
                    name,
                    CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider())
                        .unwrap(),
                )
                .unwrap();
        }
        let builder = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap();
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.ech = Some(ech.clone());
        config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        config
    }
}

fn ech_keys(config_id: u8) -> Arc<EchServerConfig> {
    let key = EchServerKey::generate(config_id, ECH_PUBLIC, 32, ALL_SUPPORTED_SUITES).unwrap();
    Arc::new(EchServerConfig::new(vec![key]).unwrap())
}

fn ech_enable(keys: &EchServerConfig) -> Option<EchMode> {
    Some(EchMode::Enable(
        EchConfig::new(keys.ech_config_list(), ALL_SUPPORTED_SUITES).unwrap(),
    ))
}

fn ech_grease() -> Option<EchMode> {
    Some(EchMode::Grease(
        EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap(),
    ))
}

fn ech_client(config: Arc<ClientConfig>) -> dtls::ClientConnection {
    dtls::ClientConnection::new(config, ServerName::try_from(ECH_SECRET).unwrap()).unwrap()
}

/// An ECH pair (the server asking for a cookie unless `cookie` is false).
fn ech_pair(client: Arc<ClientConfig>, server: Arc<ServerConfig>, cookie: bool) -> Pair {
    let server = match cookie {
        true => dtls::ServerConnection::new(server, PEER),
        false => dtls::ServerConnection::new_without_cookie_exchange(server, PEER),
    };
    Pair {
        client: ech_client(client),
        server: server.unwrap(),
    }
}

fn assert_ech_accepted(pair: &Pair) {
    assert_dtls13(pair);
    assert_eq!(pair.client.ech_status(), EchStatus::Accepted);
    assert_eq!(pair.server.ech_status(), EchStatus::Accepted);
    // The server saw the inner hello: its name and its ALPN offer.
    assert_eq!(pair.server.server_name(), Some(ECH_SECRET));
    assert_eq!(pair.client.alpn_protocol(), Some(&b"h2"[..]));
}

#[test]
fn dtls_ech_is_accepted_with_and_without_the_cookie_exchange() {
    let certs = EchCerts::new();
    let keys = ech_keys(7);
    let server = certs.server(&keys);
    for cookie in [true, false] {
        // A fresh client: no ticket to resume with.
        let client = certs.client(ech_enable(&keys));
        let mut pair = ech_pair(client, server.clone(), cookie);
        let mut sim = Sim::perfect();
        pair.handshake(&mut sim).unwrap();
        assert_ech_accepted(&pair);
        // A HelloRetryRequest for the cookie, or for a key share when the
        // client's would not fit one datagram next to the ECH payload.
        if cookie {
            assert_eq!(
                pair.server.handshake_kind(),
                Some(HandshakeKind::FullWithHelloRetryRequest)
            );
        }
        pair.exchange(&mut sim, "hidden");
    }
}

#[test]
fn dtls_ech_survives_every_single_datagram_loss() {
    let certs = EchCerts::new();
    let keys = ech_keys(8);
    let client = certs.client(ech_enable(&keys));
    let server = certs.server(&keys);
    for lost in 0..6 {
        for to_server in [true, false] {
            let mut pair = ech_pair(client.clone(), server.clone(), true);
            let drop = move |n: usize, _: &[u8]| match n == lost {
                true => Fate::Drop,
                false => Fate::Deliver,
            };
            let mut sim = match to_server {
                true => Sim::new(Link::new(drop), Link::perfect()),
                false => Sim::new(Link::perfect(), Link::new(drop)),
            };
            pair.handshake(&mut sim)
                .unwrap_or_else(|e| panic!("datagram {lost} to server {to_server}: {e:?}"));
            assert_ech_accepted(&pair);
        }
    }
}

/// The datagrams the server queued.
fn ech_server_datagrams(server: &mut dtls::ServerConnection, now: Duration) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut out = Vec::new();
    while server.write_datagram(&mut out, now).unwrap() {
        datagrams.push(std::mem::take(&mut out));
    }
    datagrams
}

#[test]
fn dtls_ech_acceptor_keeps_the_connection_of_an_accepted_offer() {
    let certs = EchCerts::new();
    let keys = ech_keys(9);
    let acceptor = dtls::Acceptor::new(certs.server(&keys)).unwrap();
    let now = Duration::from_secs(5);
    let mut client = ech_client(certs.client(ech_enable(&keys)));

    let mut first = client_datagrams(&mut client, now);
    assert_eq!(first.len(), 1, "the outer ClientHello fits one datagram");
    let hello_bytes = first[0].len();
    let mut retry = Vec::new();
    let mut server = match acceptor
        .accept(&mut first[0].clone(), PEER, &mut retry, now)
        .unwrap()
    {
        dtls::Accepted::EchRetry(conn) => *conn,
        other => panic!("{other:?}"),
    };
    // RFC 9147 §5.1 counts UDP payload bytes before address validation.
    assert!(!retry.is_empty() && retry.len() <= 3 * hello_bytes);
    assert_eq!(server.ech_status(), EchStatus::Accepted);
    // The first ClientHello again, as if the HelloRetryRequest were lost:
    // the kept connection answers it with the same HelloRetryRequest.
    // Only the record sequence number differs.
    server.read_datagram(&mut first[0], now).unwrap();
    let again = ech_server_datagrams(&mut server, now);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0][13..], retry[13..]);

    client.read_datagram(&mut retry, now).unwrap();
    // The second ClientHello goes to the kept connection; the acceptor
    // cannot verify its cookie, which only that connection knows, and
    // refuses it (RFC 9147 §5.1) without keeping anything.
    let second = client_datagrams(&mut client, now);
    assert!(matches!(
        acceptor
            .accept(&mut second[0].clone(), PEER, &mut Vec::new(), now)
            .unwrap(),
        dtls::Accepted::Rejected
    ));
    for mut datagram in second {
        server.read_datagram(&mut datagram, now).unwrap();
    }
    let mut pair = Pair { client, server };
    let mut sim = Sim::perfect();
    sim.now = now;
    pair.handshake(&mut sim).unwrap();
    assert_ech_accepted(&pair);
    assert_eq!(
        pair.server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    pair.exchange(&mut sim, "accepted");
}

/// Runs the cookie exchange through the acceptor, which must keep nothing,
/// and returns the pair that continues from the second ClientHello.
fn ech_stateless_retry(acceptor: &dtls::Acceptor, mut client: dtls::ClientConnection) -> Pair {
    let now = Duration::from_secs(5);
    let mut first = client_datagrams(&mut client, now);
    assert_eq!(first.len(), 1, "the first ClientHello fits one datagram");
    let mut retry = Vec::new();
    match acceptor
        .accept(&mut first[0], PEER, &mut retry, now)
        .unwrap()
    {
        dtls::Accepted::Retry => {}
        other => panic!("{other:?}"),
    }
    client.read_datagram(&mut retry, now).unwrap();
    let mut second = client_datagrams(&mut client, now).into_iter();
    let mut head = second.next().unwrap();
    let mut server = match acceptor
        .accept(&mut head, PEER, &mut Vec::new(), now)
        .unwrap()
    {
        dtls::Accepted::Connection(conn) => *conn,
        other => panic!("{other:?}"),
    };
    for mut datagram in second {
        server.read_datagram(&mut datagram, now).unwrap();
    }
    Pair { client, server }
}

#[test]
fn dtls_ech_rejection_is_stateless_and_sends_retry_configs() {
    let certs = EchCerts::new();
    let keys = ech_keys(10);
    let stale = ech_keys(11);
    let acceptor = dtls::Acceptor::new(certs.server(&keys)).unwrap();
    let client = ech_client(certs.client(ech_enable(&stale)));
    let mut pair = ech_stateless_retry(&acceptor, client);
    let mut sim = Sim::perfect();
    sim.now = Duration::from_secs(5);
    let rejected = match pair.handshake(&mut sim) {
        Err(Failure::Client(Error::RejectedEch(rejected))) => rejected,
        other => panic!("{other:?}"),
    };
    assert_eq!(pair.client.ech_status(), EchStatus::Rejected);
    assert_eq!(pair.server.ech_status(), EchStatus::Rejected);
    // The server authenticated as the public name, the cookie recorded the
    // rejection, and the retry configurations are the server's.
    assert_eq!(pair.server.server_name(), Some(ECH_PUBLIC));
    assert_eq!(rejected.retry_configs(), Some(keys.ech_config_list()));
    // RFC 9849 §6.1.6: the client reports the rejection.
    let alerts = client_datagrams(&mut pair.client, sim.now);
    assert!(!alerts.is_empty());
    let errors: Vec<_> = alerts
        .into_iter()
        .filter_map(|mut datagram| pair.server.read_datagram(&mut datagram, sim.now).err())
        .collect();
    assert_eq!(
        errors,
        vec![Error::AlertReceived(
            browntls_core::AlertDescription::EncryptedClientHelloRequired
        )]
    );
}

#[test]
fn dtls_ech_grease_is_stateless() {
    let certs = EchCerts::new();
    let keys = ech_keys(12);
    let acceptor = dtls::Acceptor::new(certs.server(&keys)).unwrap();
    let client = public_client(certs.client(ech_grease()));
    let mut pair = ech_stateless_retry(&acceptor, client);
    let mut sim = Sim::perfect();
    sim.now = Duration::from_secs(5);
    pair.handshake(&mut sim).unwrap();
    assert_dtls13(&pair);
    assert_eq!(pair.client.ech_status(), EchStatus::Grease);
    assert_eq!(pair.server.ech_status(), EchStatus::Rejected);
    assert_eq!(
        pair.server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    pair.exchange(&mut sim, "grease");
}

/// `retry`, one plaintext record holding a whole HelloRetryRequest,
/// without its ECH extension: what a client that did not offer ECH reads.
fn without_ech(retry: &[u8]) -> Vec<u8> {
    let (record, header, body) = (&retry[..13], &retry[13..25], &retry[25..]);
    assert_eq!(header[0], 2, "a ServerHello");
    assert_eq!(header[6..9], [0, 0, 0], "a whole message");
    // legacy_version, random, legacy_session_id_echo, cipher_suite,
    // legacy_compression_method.
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    at += 2 + 1;
    let mut extensions = Vec::new();
    let mut p = at + 2;
    while p < body.len() {
        let len = 4 + usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        if body[p..p + 2] != [0xfe, 0x0d] {
            extensions.extend_from_slice(&body[p..p + len]);
        }
        p += len;
    }
    assert!(extensions.len() < body.len() - at - 2, "no ECH extension");
    let mut body = body[..at].to_vec();
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = record[..11].to_vec();
    out.extend_from_slice(&u16::try_from(12 + body.len()).unwrap().to_be_bytes());
    out.push(header[0]);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&header[4..6]);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&len[1..]);
    out.extend_from_slice(&body);
    out
}

/// What the acceptor makes of a second ClientHello flight: "connection"
/// when it keeps a connection that reads the whole flight, "refused" when
/// it ignores the flight or the connection fails on it.
fn second_hello(acceptor: &dtls::Acceptor, flight: &[Vec<u8>]) -> &'static str {
    let now = Duration::from_secs(5);
    let mut conn = match acceptor
        .accept(&mut flight[0].clone(), PEER, &mut Vec::new(), now)
        .unwrap()
    {
        dtls::Accepted::Connection(conn) => conn,
        dtls::Accepted::Ignored => return "refused",
        other => panic!("{other:?}"),
    };
    for datagram in &flight[1..] {
        if conn.read_datagram(&mut datagram.clone(), now).is_err() {
            return "refused";
        }
    }
    "connection"
}

/// The first ClientHello of `client`, answered by `acceptor`; returns the
/// HelloRetryRequest.
fn stateless_hello_retry(
    acceptor: &dtls::Acceptor,
    client: &mut dtls::ClientConnection,
) -> Vec<u8> {
    let now = Duration::from_secs(5);
    let mut first = client_datagrams(client, now);
    assert_eq!(first.len(), 1);
    let mut retry = Vec::new();
    match acceptor
        .accept(&mut first[0], PEER, &mut retry, now)
        .unwrap()
    {
        dtls::Accepted::Retry => retry,
        other => panic!("{other:?}"),
    }
}

/// RFC 9849 §7.1.1: the ECH state of a second ClientHello must agree with
/// the cookie of the first. A cookie issued without ECH does not admit a
/// second ClientHello that offers it, and one that recorded a rejection
/// does not admit a second ClientHello without ECH.
#[test]
fn dtls_ech_second_hello_must_agree_with_the_cookie() {
    let certs = EchCerts::new();
    let keys = ech_keys(14);
    let stale = ech_keys(15);
    let acceptor = dtls::Acceptor::new(certs.server(&keys)).unwrap();
    let now = Duration::from_secs(5);

    // A cookie for a first ClientHello without ECH, then the second
    // ClientHello of a client offering ECH.
    // The public name, so that only the ECH state differs on the wire.
    let mut plain = public_client(certs.client(None));
    let mut retry = stateless_hello_retry(&acceptor, &mut plain);
    let mut offering = ech_client(certs.client(ech_enable(&stale)));
    let _ = client_datagrams(&mut offering, now);
    offering.read_datagram(&mut retry.clone(), now).unwrap();
    plain.read_datagram(&mut retry, now).unwrap();
    let honest = client_datagrams(&mut plain, now);
    let spliced = client_datagrams(&mut offering, now);
    assert_eq!(second_hello(&acceptor, &honest), "connection");
    assert_eq!(second_hello(&acceptor, &spliced), "refused");

    // A cookie that recorded a rejected (GREASE) offer, then the second
    // ClientHello of a client without ECH, which reads the
    // HelloRetryRequest without its random ECH extension.
    let mut grease = public_client(certs.client(ech_grease()));
    let mut retry = stateless_hello_retry(&acceptor, &mut grease);
    // The public name, so that only the ECH state differs on the wire.
    let mut plain = public_client(certs.client(None));
    let _ = client_datagrams(&mut plain, now);
    plain.read_datagram(&mut without_ech(&retry), now).unwrap();
    grease.read_datagram(&mut retry, now).unwrap();
    let honest = client_datagrams(&mut grease, now);
    let spliced = client_datagrams(&mut plain, now);
    assert_eq!(second_hello(&acceptor, &honest), "connection");
    assert_eq!(second_hello(&acceptor, &spliced), "refused");
}

fn public_client(config: Arc<ClientConfig>) -> dtls::ClientConnection {
    dtls::ClientConnection::new(config, ServerName::try_from(ECH_PUBLIC).unwrap()).unwrap()
}

#[test]
fn dtls_ech_offer_needs_a_client_that_does_dtls_13() {
    // A DTLS client offering ECH must allow DTLS 1.3 (RFC 9849 §6.1).
    let certs = EchCerts::new();
    let keys = ech_keys(13);
    let result = dtls::ClientConnection::new_with_versions(
        certs.client(ech_enable(&keys)),
        server_name(),
        dtls::Versions::V1_2,
    );
    assert!(result.is_err());
}
