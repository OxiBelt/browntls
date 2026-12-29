// Cases for the native provider (HPKE), included by `tests/quic_native.rs`
// after `cases/quic.rs`, whose handshake plumbing they use.
//
// Encrypted Client Hello (RFC 9849) over QUIC-TLS (RFC 9001): accepted,
// rejected with retry configurations, GREASE, after a HelloRetryRequest and
// with resumption. Over QUIC the outer ClientHello keeps the ALPN offer and
// the transport parameters, which every QUIC handshake needs (RFC 9001 §8.1,
// §8.2), the one that only authenticates a rejection included.

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::server::ResolvesServerCertUsingSni;

const ECH_SECRET: &str = "secret.example";
const ECH_PUBLIC: &str = "public.example";

/// Certificates for the hidden and the public name, from separate CAs.
struct EchCerts {
    secret: Chain,
    public: Chain,
}

impl EchCerts {
    fn new() -> Self {
        let purpose = ExtendedKeyUsagePurpose::ServerAuth;
        Self {
            secret: gen_chain(KeyType::EcdsaP256, &[ECH_SECRET], purpose.clone()),
            public: gen_chain(KeyType::Ed25519, &[ECH_PUBLIC], purpose),
        }
    }

    /// A QUIC client offering `mode`, with `groups` if given.
    fn client(
        &self,
        mode: Option<EchMode>,
        groups: Option<&[&'static dyn browntls_core::crypto::SupportedKxGroup]>,
    ) -> browntls_core::ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.secret.ca.clone()).unwrap();
        roots.add(self.public.ca.clone()).unwrap();
        let mut provider = prov::default_provider();
        if let Some(groups) = groups {
            provider.kx_groups = groups.to_vec();
        }
        let provider = Arc::new(provider);
        let verifier = browntls_core::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let mut config = browntls_core::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_webpki_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.ech_mode = mode;
        config
    }

    /// A QUIC server with `ech`, the certificates of both names, and
    /// `groups` if given.
    fn server(
        &self,
        ech: Option<&Arc<EchServerConfig>>,
        groups: Option<&[&'static dyn browntls_core::crypto::SupportedKxGroup]>,
    ) -> browntls_core::ServerConfig {
        let mut provider = prov::default_provider();
        if let Some(groups) = groups {
            provider.kx_groups = groups.to_vec();
        }
        let mut resolver = ResolvesServerCertUsingSni::new();
        for (name, chain) in [(ECH_SECRET, &self.secret), (ECH_PUBLIC, &self.public)] {
            resolver
                .add(
                    name,
                    browntls_core::sign::CertifiedKey::from_der(
                        chain.cert_chain(),
                        chain.private_key(),
                        &provider,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        let mut config = browntls_core::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.ech = ech.cloned();
        config
    }
}

fn ech_key(config_id: u8) -> EchServerKey {
    EchServerKey::generate(config_id, ECH_PUBLIC, 32, ALL_SUPPORTED_SUITES).unwrap()
}

fn ech_server_config(config_id: u8) -> Arc<EchServerConfig> {
    Arc::new(EchServerConfig::new(vec![ech_key(config_id)]).unwrap())
}

fn ech_enable(list: &[u8]) -> Option<EchMode> {
    Some(EchMode::Enable(
        EchConfig::new(list, ALL_SUPPORTED_SUITES).unwrap(),
    ))
}

fn ech_quic_client(config: &Arc<browntls_core::ClientConfig>) -> bq::ClientConnection {
    bq::ClientConnection::new(
        config.clone(),
        bq::Version::V1,
        ServerName::try_from(ECH_SECRET).unwrap(),
        CLIENT_PARAMS.to_vec(),
    )
    .unwrap()
}

fn ech_quic_server(config: &Arc<browntls_core::ServerConfig>) -> bq::ServerConnection {
    bq::ServerConnection::new(config.clone(), bq::Version::V1, SERVER_PARAMS.to_vec()).unwrap()
}

/// The first error of a handshake and the side that raised it.
#[derive(Debug, PartialEq)]
enum EchFailure {
    Client(Error),
    Server(Error),
}

/// Moves handshake bytes between the two sides until neither has anything
/// to send, ignoring keys; records the levels each side sent at (as in
/// [`Peer`]).
fn ech_drive(
    client: &mut bq::ClientConnection,
    server: &mut bq::ServerConnection,
    client_levels: &mut Vec<usize>,
    server_levels: &mut Vec<usize>,
) -> Result<(), EchFailure> {
    fn flush(
        conn: &mut bq::ConnectionCommon<impl browntls_core::SideData>,
        level: &mut usize,
        levels: &mut Vec<usize>,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let mut buf = Vec::new();
            let change = conn.write_hs(&mut buf);
            if !buf.is_empty() {
                levels.push(*level);
                out.push(buf);
            }
            match change {
                Some(bq::KeyChange::Handshake { .. }) => *level = HANDSHAKE,
                Some(bq::KeyChange::OneRtt { .. }) => *level = ONE_RTT,
                None => return out,
            }
        }
    }

    let (mut client_level, mut server_level) = (INITIAL, INITIAL);
    for _ in 0..16 {
        let from_client = flush(client, &mut client_level, client_levels);
        for bytes in &from_client {
            server.read_hs(bytes).map_err(EchFailure::Server)?;
        }
        let from_server = flush(server, &mut server_level, server_levels);
        for bytes in &from_server {
            client.read_hs(bytes).map_err(EchFailure::Client)?;
        }
        if from_client.is_empty()
            && from_server.is_empty()
            && !client.is_handshaking()
            && !server.is_handshaking()
        {
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

/// The extension types of a QUIC ClientHello message.
fn quic_hello_extension_types(hello: &[u8]) -> Vec<u16> {
    hello_wire::hello_extension_types(&hello_record(hello), true)
}

#[test]
fn ech_is_accepted_over_quic() {
    let certs = EchCerts::new();
    let ech = ech_server_config(1);
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let server_config = Arc::new(certs.server(Some(&ech), None));

    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    assert_eq!(client.conn.ech(), Some(EchStatus::Offered));

    // What goes out in Initial packets is the outer ClientHello: the public
    // name, and the ALPN offer and transport parameters QUIC needs.
    client.poll();
    let (level, hello) = &client.outbox[0];
    assert_eq!(*level, INITIAL);
    let types = quic_hello_extension_types(hello);
    for ext in [0x0010, 0x0039, 0xfe0d] {
        assert!(types.contains(&ext), "outer hello lacks {ext:#06x}");
    }
    let contains = |name: &str| hello.windows(name.len()).any(|w| w == name.as_bytes());
    assert!(contains(ECH_PUBLIC));
    assert!(!contains(ECH_SECRET));

    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.ech(), Some(EchStatus::Accepted));
    // The server answered the inner hello: its name.
    assert_eq!(server.conn.sni().as_deref(), Some(ECH_SECRET));
    assert_full_handshake(&mut client, &mut server);
}

/// A server choosing its configuration from the ClientHello sees the outer
/// one (the public name, with the ALPN offer and transport parameters QUIC
/// needs); the connection it then becomes decrypts the inner one.
#[test]
fn quic_acceptor_sees_the_outer_hello_and_its_connection_accepts_ech() {
    let certs = EchCerts::new();
    let ech = ech_server_config(1);
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let server_config = Arc::new(certs.server(Some(&ech), None));

    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let seen = SeenLog::default();
    let log = seen.clone();
    let mut server = Peer::new(AcceptingServer::new(move |accepted| {
        log.lock().unwrap().push(HelloSeen::of(accepted));
        (server_config.clone(), SERVER_PARAMS.to_vec())
    }));
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        [HelloSeen {
            server_name: Some(ECH_PUBLIC.to_owned()),
            alpn: vec![ALPN.to_vec()],
            transport_parameters: CLIENT_PARAMS.to_vec(),
        }]
    );
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.sni().as_deref(), Some(ECH_SECRET));
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn quic_acceptor_switches_version_and_exposes_effective_ech_parameters() {
    let certs = EchCerts::new();
    let ech = ech_server_config(1);
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let server_config = Arc::new(certs.server(Some(&ech), None));

    let mut client = ech_quic_client(&client_config);
    let mut outer = Vec::new();
    assert!(client.write_hs(&mut outer).is_none());
    let accepted = bq::Acceptor::new(bq::Version::V1)
        .read_hs(&outer)
        .unwrap()
        .unwrap();
    assert_eq!(accepted.client_hello().server_name(), Some(ECH_PUBLIC));
    assert_eq!(accepted.quic_transport_parameters(), CLIENT_PARAMS);
    let server = accepted
        .into_connection_with_version(server_config, bq::Version::V2, SERVER_PARAMS.to_vec())
        .unwrap();
    assert_eq!(server.server_name(), Some(ECH_SECRET));
    assert_eq!(server.quic_transport_parameters(), Some(CLIENT_PARAMS));
    assert_eq!(
        server.fresh_quic_transport_parameters(),
        Some(CLIENT_PARAMS)
    );
    assert_eq!(server.original_version(), bq::Version::V1);
    assert_eq!(server.version(), bq::Version::V2);

    client.set_version(bq::Version::V2).unwrap();
    let mut client = Peer::new(bq::Connection::Client(client));
    client.sent_at.push(INITIAL);
    let mut server = Peer::new(bq::Connection::Server(server));
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.ech(), Some(EchStatus::Accepted));
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn quic_server_without_an_offer_reports_none() {
    let certs = EchCerts::new();
    let ech = ech_server_config(1);
    let client_config = Arc::new(certs.client(None, None));
    let server_config = Arc::new(certs.server(Some(&ech), None));
    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.conn.ech(), Some(EchStatus::NotOffered));
    assert_eq!(server.conn.ech(), Some(EchStatus::NotOffered));
    assert_full_handshake(&mut client, &mut server);
}

/// A rejection over QUIC completes the handshake with the outer hello up to
/// the server's Finished; the client then fails with `ech_required` before
/// its own flight, so no Handshake-level bytes and no 1-RTT keys come out
/// of it. Returns the retry configurations.
fn assert_rejected_over_quic(
    client: &mut bq::ClientConnection,
    server: &mut bq::ServerConnection,
    hrr: bool,
) -> Vec<u8> {
    let (mut client_levels, mut server_levels) = (Vec::new(), Vec::new());
    let failure = ech_drive(client, server, &mut client_levels, &mut server_levels).unwrap_err();
    let EchFailure::Client(Error::RejectedEch(rejected)) = failure else {
        panic!("unexpected failure {failure:?}");
    };
    assert!(rejected.can_retry());
    assert_eq!(client.ech_status(), EchStatus::Rejected);
    assert_eq!(server.ech_status(), EchStatus::Rejected);
    // RFC 9001 §4.8: CRYPTO_ERROR 0x100 + ech_required (121).
    let alert = client.alert().unwrap();
    assert_eq!(alert, AlertDescription::EncryptedClientHelloRequired);
    assert_eq!(bq::crypto_error_code(alert), 0x0179);
    // Only the ClientHello (or two, after a HelloRetryRequest) went out.
    let hellos = if hrr { 2 } else { 1 };
    assert_eq!(client_levels, vec![INITIAL; hellos]);
    // The Handshake keys may still be due, for the CONNECTION_CLOSE that
    // carries the alert; nothing else is.
    let mut rest = Vec::new();
    while let Some(change) = client.write_hs(&mut rest) {
        assert!(matches!(change, bq::KeyChange::Handshake { .. }));
    }
    assert!(rest.is_empty());
    // The server authenticated as the public name and waits for a
    // Finished that never comes.
    assert_eq!(server.server_name(), Some(ECH_PUBLIC));
    assert!(server.is_handshaking());
    rejected.retry_configs().unwrap().to_vec()
}

#[test]
fn rejected_ech_over_quic_returns_retry_configs_that_work() {
    let certs = EchCerts::new();
    let current = ech_server_config(2);
    let stale = ech_server_config(1);
    let server_config = Arc::new(certs.server(Some(&current), None));

    let client_config = Arc::new(certs.client(ech_enable(stale.ech_config_list()), None));
    let mut client = ech_quic_client(&client_config);
    let mut server = ech_quic_server(&server_config);
    let retry = assert_rejected_over_quic(&mut client, &mut server, false);
    assert_eq!(retry, current.ech_config_list());

    // RFC 9849 §6.1.6: one retry with the server's configurations.
    let client_config = Arc::new(certs.client(ech_enable(&retry), None));
    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn ech_over_quic_after_a_hello_retry_request() {
    let certs = EchCerts::new();
    let ech = ech_server_config(3);
    let client_groups = [prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let server_groups = [prov::kx_group::SECP256R1];
    let client_config =
        Arc::new(certs.client(ech_enable(ech.ech_config_list()), Some(&client_groups[..])));
    let server_config = Arc::new(certs.server(Some(&ech), Some(&server_groups[..])));

    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.sni().as_deref(), Some(ECH_SECRET));
    // The HelloRetryRequest and the second ClientHello stay at Initial.
    assert_eq!(client.sent_at, [INITIAL, INITIAL, HANDSHAKE]);
    client.sent_at.remove(0);
    server.sent_at.remove(0);
    assert_full_handshake(&mut client, &mut server);
}

#[test]
fn ech_rejected_at_a_hello_retry_request_over_quic() {
    let certs = EchCerts::new();
    let current = ech_server_config(4);
    let stale = ech_server_config(5);
    let client_groups = [prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let server_groups = [prov::kx_group::SECP256R1];
    let client_config = Arc::new(certs.client(
        ech_enable(stale.ech_config_list()),
        Some(&client_groups[..]),
    ));
    let server_config = Arc::new(certs.server(Some(&current), Some(&server_groups[..])));

    let mut client = ech_quic_client(&client_config);
    let mut server = ech_quic_server(&server_config);
    let retry = assert_rejected_over_quic(&mut client, &mut server, true);
    assert_eq!(retry, current.ech_config_list());
}

#[test]
fn second_outer_hello_over_quic_keeps_alpn_and_transport_parameters() {
    let certs = EchCerts::new();
    let current = ech_server_config(6);
    let stale = ech_server_config(7);
    let client_groups = [prov::kx_group::X25519, prov::kx_group::SECP256R1];
    let server_groups = [prov::kx_group::SECP256R1];
    let client_config = Arc::new(certs.client(
        ech_enable(stale.ech_config_list()),
        Some(&client_groups[..]),
    ));
    let server_config = Arc::new(certs.server(Some(&current), Some(&server_groups[..])));
    let mut client = ech_quic_client(&client_config);
    let mut server = ech_quic_server(&server_config);

    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    server.read_hs(&hello).unwrap();
    let mut hrr = Vec::new();
    assert!(server.write_hs(&mut hrr).is_none());
    client.read_hs(&hrr).unwrap();
    let mut second = Vec::new();
    assert!(client.write_hs(&mut second).is_none());
    // RFC 9849 §6.1.5: the server rejected ECH at the HelloRetryRequest,
    // so the second ClientHello follows the outer one; over QUIC it keeps
    // ALPN and the transport parameters.
    let types = quic_hello_extension_types(&second);
    for ext in [0x0010, 0x0039, 0xfe0d] {
        assert!(types.contains(&ext), "second hello lacks {ext:#06x}");
    }
    assert!(
        !second
            .windows(ECH_SECRET.len())
            .any(|w| w == ECH_SECRET.as_bytes())
    );
}

#[test]
fn grease_ech_over_quic() {
    let certs = EchCerts::new();
    let grease = EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap();
    let ech = ech_server_config(8);
    for (server_ech, server_status) in [
        (None, EchStatus::NotOffered),
        (Some(&ech), EchStatus::Rejected),
    ] {
        let client_config = Arc::new(certs.client(Some(EchMode::Grease(grease.clone())), None));
        let server_config = Arc::new(certs.server(server_ech, None));
        let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
        let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
        client.poll();
        assert!(quic_hello_extension_types(&client.outbox[0].1).contains(&0xfe0d));
        handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.conn.ech(), Some(EchStatus::Grease));
        assert_eq!(server.conn.ech(), Some(server_status));
        assert_eq!(server.conn.sni().as_deref(), Some(ECH_SECRET));
        assert_full_handshake(&mut client, &mut server);
    }
}

#[test]
fn ech_over_quic_resumes_inside_the_inner_hello() {
    let certs = EchCerts::new();
    let ech = ech_server_config(9);
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let server_config = Arc::new(certs.server(Some(&ech), None));

    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    handshake(&mut client, &mut server).unwrap();
    assert!(!client.conn.resumed());

    let mut client = Peer::new(bq::Connection::Client(ech_quic_client(&client_config)));
    let mut server = Peer::new(bq::Connection::Server(ech_quic_server(&server_config)));
    client.poll();
    // The ticket is in the inner hello alone; the outer one carries a
    // GREASE PSK of the same shape (RFC 9849 §6.1.2).
    assert!(quic_hello_extension_types(&client.outbox[0].1).contains(&0x0029));
    handshake(&mut client, &mut server).unwrap();
    assert!(client.conn.resumed() && server.conn.resumed());
    assert_eq!(client.conn.ech(), Some(EchStatus::Accepted));
    assert_eq!(server.conn.ech(), Some(EchStatus::Accepted));
    assert_full_handshake(&mut client, &mut server);
}
