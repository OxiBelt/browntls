// Shared cases, included by `tests/tls12_psk.rs` (RustCrypto provider) and
// `tests/tls12_psk_native.rs` (native provider): the TLS 1.2 PSK cipher
// suites (RFC 4279, RFC 5487, RFC 5489, RFC 6655, RFC 7905, RFC 8442).
// Provider items are
// reached through the including target's `prov` module.

use std::sync::Arc;

use browntls_core::pki_types::DnsName;
use browntls_core::psk::{ResolvesServerTls12Psk, Tls12Psk};
use browntls_core::{
    AlertDescription, CipherSuite, ClientConfig, ClientConnection, Error, HandshakeKind,
    PeerIncompatible, PeerMisbehaved, ProtocolVersion, ServerConfig, ServerConnection,
    SupportedCipherSuite, version,
};
use common::*;

const IDENTITY: &[u8] = b"client-1";
const KEY: [u8; 32] = [0x5a; 32];

fn key(identity: &[u8], key: &[u8]) -> Arc<Tls12Psk> {
    Arc::new(Tls12Psk::new(identity.to_vec(), key.to_vec()).unwrap())
}

/// The provider's default suites plus its PSK suites; `psk_first` puts the
/// PSK suites ahead.
fn psk_provider(
    suites: Option<&[SupportedCipherSuite]>,
    psk_first: bool,
) -> Arc<browntls_core::crypto::CryptoProvider> {
    let mut provider = prov::default_provider();
    let psk = prov::TLS12_PSK_CIPHER_SUITES.to_vec();
    provider.cipher_suites = match (suites, psk_first) {
        (Some(suites), _) => suites.to_vec(),
        (None, true) => psk.into_iter().chain(provider.cipher_suites).collect(),
        (None, false) => provider.cipher_suites.into_iter().chain(psk).collect(),
    };
    Arc::new(provider)
}

/// A TLS 1.2 client with `psks`, trusting `chain` for certificate suites.
fn psk_client(
    chain: &Chain,
    psks: Vec<Arc<Tls12Psk>>,
    suites: Option<&[SupportedCipherSuite]>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(psk_provider(suites, true))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.tls12_psks = psks;
    config
}

/// A TLS 1.2 server with no certificate that accepts `psks`.
fn psk_only_server(psks: Arc<dyn ResolvesServerTls12Psk>) -> ServerConfig {
    ServerConfig::builder_with_provider(psk_provider(None, true))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_tls12_psks_only(psks)
}

/// A server with `chain`'s certificate that also accepts `psks`.
fn cert_and_psk_server(chain: &Chain, psks: Vec<Arc<Tls12Psk>>, psk_first: bool) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(psk_provider(None, psk_first))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    config.tls12_psks = Some(Arc::new(psks));
    config
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn exchange_data(client: &mut ClientConnection, server: &mut ServerConnection) {
    assert_eq!(send_and_receive(client, server, b"ping"), b"ping");
    assert_eq!(send_and_receive(server, client, b"pong"), b"pong");
}

fn suite_of(conn: &browntls_core::CommonState) -> CipherSuite {
    conn.negotiated_cipher_suite().unwrap().suite()
}

fn assert_psk_handshake(client: &ClientConnection, server: &ServerConnection, suite: CipherSuite) {
    let sides: [&browntls_core::CommonState; 2] = [client, server];
    for side in sides {
        assert_eq!(side.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(suite_of(side), suite);
        assert_eq!(side.external_psk_identity(), Some(IDENTITY));
        assert_eq!(side.handshake_kind(), Some(HandshakeKind::Full));
        // The key authenticates both peers: no certificate either way.
        assert!(side.peer_certificates().is_none());
    }
}

/// A resolver that also sends an identity hint, which the client ignores
/// (RFC 4279 §5.2).
#[derive(Debug)]
struct Hinting(Vec<Arc<Tls12Psk>>);

impl ResolvesServerTls12Psk for Hinting {
    fn resolve(&self, identity: &[u8]) -> Option<Arc<Tls12Psk>> {
        self.0.resolve(identity)
    }

    fn identity_hint(&self) -> Option<&[u8]> {
        Some(b"use the client-1 key")
    }
}

#[test]
fn every_psk_suite_with_a_psk_only_server() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in prov::TLS12_PSK_CIPHER_SUITES {
        for hint in [false, true] {
            let resolver: Arc<dyn ResolvesServerTls12Psk> = match hint {
                false => Arc::new(vec![key(IDENTITY, &KEY)]),
                true => Arc::new(Hinting(vec![key(IDENTITY, &KEY)])),
            };
            let (mut client, mut server) = connect(
                psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&[*suite])),
                psk_only_server(resolver),
            );
            do_handshake(&mut client, &mut server).unwrap();
            assert_psk_handshake(&client, &server, suite.suite());
            exchange_data(&mut client, &mut server);

            let mut a = [0u8; 32];
            let mut b = [0u8; 32];
            client
                .export_keying_material(&mut a, b"EXPORTER-test", Some(b"ctx"))
                .unwrap();
            server
                .export_keying_material(&mut b, b"EXPORTER-test", Some(b"ctx"))
                .unwrap();
            assert_eq!(a, b);
        }
    }
}

#[test]
fn the_server_ranks_suites_by_forward_secrecy() {
    let chain = server_chain(KeyType::EcdsaP256);
    let psk_suites = prov::TLS12_PSK_CIPHER_SUITES;
    let plain_psk: Vec<_> = psk_suites
        .iter()
        .copied()
        .filter(|s| s.suite().lacks_forward_secrecy())
        .collect();
    assert!(!plain_psk.is_empty());

    // An ECDHE_PSK suite the server lists first beats certificate suites.
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &KEY)], None),
        cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], true),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(suite_of(&client), psk_suites[0].suite());
    assert_eq!(client.external_psk_identity(), Some(IDENTITY));

    // A `PSK` suite, without forward secrecy, comes after every
    // certificate suite even when the server lists it first.
    let mut offered: Vec<_> = plain_psk.clone();
    offered.extend(prov::default_provider().cipher_suites);
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&offered)),
        cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], true),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert!(!suite_of(&client).lacks_forward_secrecy());
    assert!(!suite_of(&client).is_tls12_psk_for_tests());
    assert!(client.peer_certificates().is_some());
    assert_eq!(client.external_psk_identity(), None);
    assert_eq!(server.external_psk_identity(), None);

    // Offered alone, it is chosen.
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&plain_psk)),
        cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], false),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert!(suite_of(&client).lacks_forward_secrecy());
    assert_psk_handshake(&client, &server, plain_psk[0].suite());
}

/// TLS 1.3 wins over the TLS 1.2 PSK suites when both peers enable it.
#[test]
fn tls13_is_preferred() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = ClientConfig::builder_with_provider(psk_provider(None, true))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_no_client_auth();
    config.tls12_psks = vec![key(IDENTITY, &KEY)];
    let (mut client, mut server) = connect(
        config,
        cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], true),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.external_psk_identity(), None);
}

#[test]
fn a_client_without_a_key_does_not_offer_the_psk_suites() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        psk_client(&chain, Vec::new(), None),
        cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], true),
    );
    let hello = hello_wire::take_flight(&mut client);
    let offered = hello_wire::client_hello_cipher_suites(&hello);
    for suite in prov::TLS12_PSK_CIPHER_SUITES {
        assert!(!offered.contains(&u16::from(suite.suite())));
    }
    hello_wire::give(&mut server, &hello);
    server.process_new_packets().unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.peer_certificates().is_some());
}

/// The errors on both sides of a failed handshake.
fn failure(client: ClientConfig, server: ServerConfig) -> (Error, Error) {
    let (mut client, mut server) = connect(client, server);
    let (client_res, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert!(client.external_psk_identity().is_none());
    assert!(server.external_psk_identity().is_none());
    (client_res.unwrap_err(), server_res.unwrap_err())
}

/// By default an unknown identity is handled as a known one with a wrong
/// key (RFC 4279 §2): both sides fail exactly alike, at the client's
/// Finished, whatever the suite.
#[test]
fn an_unknown_identity_is_hidden() {
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in prov::TLS12_PSK_CIPHER_SUITES {
        let server = || psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)]));
        let unknown = failure(
            psk_client(&chain, vec![key(b"someone-else", &KEY)], Some(&[*suite])),
            server(),
        );
        let wrong_key = failure(
            psk_client(&chain, vec![key(IDENTITY, &[0x11; 32])], Some(&[*suite])),
            server(),
        );
        assert_eq!(unknown, wrong_key, "{suite:?}");
        assert_eq!(
            unknown.0,
            Error::AlertReceived(AlertDescription::BadRecordMac),
            "{suite:?}"
        );
    }
}

/// `reveal_unknown_psk_identities` refuses an unknown identity at once.
#[test]
fn an_unknown_identity_can_be_revealed() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut server = psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)]));
    server.reveal_unknown_psk_identities = true;
    let (client_err, server_err) = failure(
        psk_client(&chain, vec![key(b"someone-else", &KEY)], None),
        server,
    );
    assert_eq!(
        server_err,
        Error::PeerIncompatible(PeerIncompatible::UnknownPskIdentity)
    );
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::UnknownPSKIdentity)
    );
}

/// A different key under the same identity fails at the Finished message.
#[test]
fn a_wrong_key_fails_the_handshake() {
    let chain = server_chain(KeyType::EcdsaP256);
    for suite in prov::TLS12_PSK_CIPHER_SUITES {
        for reveal in [false, true] {
            let mut server = psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)]));
            server.reveal_unknown_psk_identities = reveal;
            let (client_err, _) = failure(
                psk_client(&chain, vec![key(IDENTITY, &[0x11; 32])], Some(&[*suite])),
                server,
            );
            assert_eq!(
                client_err,
                Error::AlertReceived(AlertDescription::BadRecordMac),
                "{suite:?}"
            );
        }
    }
}

#[test]
fn server_name_restrictions() {
    let chain = server_chain(KeyType::EcdsaP256);
    let localhost = DnsName::try_from("localhost").unwrap().to_owned();
    let elsewhere = DnsName::try_from("elsewhere.example").unwrap().to_owned();

    // A client key for another name is not used: with only PSK suites the
    // client has nothing to offer and the server finds no suite.
    let restricted = Arc::new(
        Tls12Psk::new(IDENTITY.to_vec(), KEY.to_vec())
            .unwrap()
            .with_server_name(elsewhere.clone()),
    );
    let (mut client, mut server) = connect(
        psk_client(
            &chain,
            vec![restricted],
            Some(prov::TLS12_PSK_CIPHER_SUITES),
        ),
        psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)])),
    );
    assert!(
        do_handshake_until_error(&mut client, &mut server)
            .0
            .is_err()
    );

    // A key for this name is used.
    let matching = Arc::new(
        Tls12Psk::new(IDENTITY.to_vec(), KEY.to_vec())
            .unwrap()
            .with_server_name(localhost.clone()),
    );
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![matching.clone()], None),
        psk_only_server(Arc::new(vec![matching])),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(server.external_psk_identity(), Some(IDENTITY));

    // A server key for another name is refused like an unknown identity:
    // hidden by default, revealed on request.
    let server_key = Arc::new(
        Tls12Psk::new(IDENTITY.to_vec(), KEY.to_vec())
            .unwrap()
            .with_server_name(elsewhere),
    );
    let mut server = psk_only_server(Arc::new(vec![server_key]));
    let (client_err, _) = failure(
        psk_client(&chain, vec![key(IDENTITY, &KEY)], None),
        server.clone(),
    );
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::BadRecordMac)
    );
    server.reveal_unknown_psk_identities = true;
    let (_, server_err) = failure(psk_client(&chain, vec![key(IDENTITY, &KEY)], None), server);
    assert_eq!(
        server_err,
        Error::PeerIncompatible(PeerIncompatible::UnknownPskIdentity)
    );
}

/// RFC 8442 §5: AES-256 suites need a key of at least 192 bits.
#[test]
fn aes_256_needs_a_longer_key() {
    let chain = server_chain(KeyType::EcdsaP256);
    let aes_256: Vec<_> = prov::TLS12_PSK_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| format!("{:?}", s.suite()).contains("AES_256"))
        .collect();
    assert!(!aes_256.is_empty());
    let short = [0x77; Tls12Psk::MIN_KEY_LEN];
    let long = [0x77; Tls12Psk::MIN_AES_256_KEY_LEN];

    // A client with a 128-bit key offers no AES-256 suite.
    let mut offered = aes_256.clone();
    offered.extend(prov::TLS12_PSK_CIPHER_SUITES);
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &short)], Some(&offered)),
        psk_only_server(Arc::new(vec![key(IDENTITY, &short)])),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert!(!format!("{:?}", suite_of(&client)).contains("AES_256"));

    // With only AES-256 suites it has nothing to offer.
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &short)], Some(&aes_256)),
        psk_only_server(Arc::new(vec![key(IDENTITY, &short)])),
    );
    assert!(
        do_handshake_until_error(&mut client, &mut server)
            .0
            .is_err()
    );

    // A server whose key under the identity is too short refuses it, as
    // for an unknown identity, so as not to tell that the identity exists;
    // with `reveal_unknown_psk_identities`, with insufficient_security.
    let mut server = psk_only_server(Arc::new(vec![key(IDENTITY, &short)]));
    let (client_err, _) = failure(
        psk_client(&chain, vec![key(IDENTITY, &long)], Some(&aes_256)),
        server.clone(),
    );
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::BadRecordMac)
    );
    server.reveal_unknown_psk_identities = true;
    let (client_err, server_err) = failure(
        psk_client(&chain, vec![key(IDENTITY, &long)], Some(&aes_256)),
        server,
    );
    assert_eq!(
        server_err,
        Error::PeerIncompatible(PeerIncompatible::PskTooShortForCipherSuite)
    );
    assert_eq!(
        client_err,
        Error::AlertReceived(AlertDescription::InsufficientSecurity)
    );

    // A 192-bit key works with them.
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &long)], Some(&aes_256)),
        psk_only_server(Arc::new(vec![key(IDENTITY, &long)])),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_psk_handshake(&client, &server, aes_256[0].suite());
}

/// Sessions of a PSK suite are neither issued nor stored.
#[test]
fn psk_sessions_are_not_resumed() {
    let chain = server_chain(KeyType::EcdsaP256);
    for tickets in [false, true] {
        let client = Arc::new(psk_client(&chain, vec![key(IDENTITY, &KEY)], None));
        let mut server = psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)]));
        server.session_storage = browntls_core::server::ServerSessionMemoryCache::new(16);
        if tickets {
            server.ticketer = prov::Ticketer::new().unwrap();
        }
        let server = Arc::new(server);
        for _ in 0..2 {
            let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
            let mut s = ServerConnection::new(server.clone()).unwrap();
            do_handshake(&mut c, &mut s).unwrap();
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
            exchange_data(&mut c, &mut s);
        }
    }
}

#[test]
fn require_external_psk_accepts_a_psk_suite() {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = psk_client(&chain, vec![key(IDENTITY, &KEY)], None);
    config.require_external_psk = true;
    let mut server_config = cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], true);
    server_config.require_external_psk = true;
    let (mut client, mut server) = connect(config, server_config.clone());
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.external_psk_identity(), Some(IDENTITY));

    // A client without a key is refused.
    let (mut client, mut server) = connect(client_config_tls12(&chain), server_config);
    let (_, server_res) = do_handshake_until_error(&mut client, &mut server);
    assert_eq!(
        server_res.unwrap_err(),
        Error::PeerIncompatible(PeerIncompatible::ExternalPskRequired)
    );

    // A client that requires a PSK refuses a certificate suite.
    let mut config = psk_client(&chain, vec![key(IDENTITY, &KEY)], None);
    config.require_external_psk = true;
    let (mut client, mut server) = connect(config, server_config_tls12(&chain));
    assert!(
        do_handshake_until_error(&mut client, &mut server)
            .0
            .is_err()
    );
}

/// `require_external_psk` on either side narrows TLS 1.2 to the PSK suites
/// before the choice, so a certificate suite ranked first by the client or
/// by the server does not displace the PSK suite the requirement accepts.
#[test]
fn require_external_psk_outranks_certificate_suites() {
    let chain = server_chain(KeyType::EcdsaP256);
    let cert_first: Vec<SupportedCipherSuite> = prov::default_provider()
        .cipher_suites
        .into_iter()
        .chain(prov::TLS12_PSK_CIPHER_SUITES.iter().copied())
        .collect();
    for (client_requires, server_requires) in [(false, true), (true, false), (true, true)] {
        for ignore_client_order in [false, true] {
            let mut config = psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&cert_first));
            config.require_external_psk = client_requires;
            let mut server_config = cert_and_psk_server(&chain, vec![key(IDENTITY, &KEY)], false);
            server_config.require_external_psk = server_requires;
            server_config.ignore_client_order = ignore_client_order;
            let (mut client, mut server) = connect(config, server_config);
            do_handshake(&mut client, &mut server).unwrap_or_else(|e| {
                panic!("client {client_requires} server {server_requires}: {e:?}")
            });
            assert!(suite_of(&client).is_tls12_psk_for_tests());
            assert_eq!(client.external_psk_identity(), Some(IDENTITY));
            assert_eq!(server.external_psk_identity(), Some(IDENTITY));
        }
    }
}

/// A server that demands client certificates still serves a PSK client
/// without one: the key authenticates the client (RFC 4279 §2).
#[test]
fn the_client_certificate_verifier_is_not_consulted() {
    let chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let mut server_config = ServerConfig::builder_with_provider(psk_provider(None, true))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_client_cert_verifier(PinnedClientVerifier::new(&client_chain, true))
        .with_single_cert(chain.cert_chain(), chain.private_key())
        .unwrap();
    server_config.tls12_psks = Some(Arc::new(vec![key(IDENTITY, &KEY)]));
    let (mut client, mut server) = connect(
        psk_client(
            &chain,
            vec![key(IDENTITY, &KEY)],
            Some(prov::TLS12_PSK_CIPHER_SUITES),
        ),
        server_config,
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_psk_handshake(&client, &server, prov::TLS12_PSK_CIPHER_SUITES[0].suite());
}

fn client_config_tls12(chain: &Chain) -> ClientConfig {
    psk_client(chain, Vec::new(), None)
}

fn server_config_tls12(chain: &Chain) -> ServerConfig {
    let mut config = cert_and_psk_server(chain, Vec::new(), false);
    config.tls12_psks = None;
    config
}

trait IsTls12Psk {
    fn is_tls12_psk_for_tests(&self) -> bool;
}

impl IsTls12Psk for CipherSuite {
    fn is_tls12_psk_for_tests(&self) -> bool {
        prov::TLS12_PSK_CIPHER_SUITES
            .iter()
            .any(|s| s.suite() == *self)
    }
}

/// Kernel TLS keys of the PSK suites: AES-GCM and AES-128-CCM are extracted
/// with the IV at the next record's explicit nonce, as for the certificate
/// suites, ChaCha20-Poly1305 with its fixed IV (RFC 7905 §2: no explicit
/// nonce); CCM_8, AES-256-CCM and CBC have no kernel cipher.
#[test]
fn psk_suite_secrets_for_kernel_tls() {
    use browntls_core::ConnectionTrafficSecrets as Secrets;

    fn parts(secrets: &Secrets) -> Option<(&'static str, Vec<u8>, Vec<u8>)> {
        Some(match secrets {
            Secrets::Aes128Gcm { key, iv } => ("gcm", key.as_ref().to_vec(), iv.as_ref().to_vec()),
            Secrets::Aes256Gcm { key, iv } => ("gcm", key.as_ref().to_vec(), iv.as_ref().to_vec()),
            Secrets::Aes128Ccm { key, iv } => ("ccm", key.as_ref().to_vec(), iv.as_ref().to_vec()),
            Secrets::Chacha20Poly1305 { key, iv } => {
                ("chacha", key.as_ref().to_vec(), iv.as_ref().to_vec())
            }
            _ => return None,
        })
    }

    let chain = server_chain(KeyType::EcdsaP256);
    for suite in prov::TLS12_PSK_CIPHER_SUITES {
        let mut client_config = psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&[*suite]));
        client_config.enable_secret_extraction = true;
        let mut server_config = psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)]));
        server_config.enable_secret_extraction = true;
        let (mut client, mut server) = connect(client_config, server_config);
        do_handshake(&mut client, &mut server).unwrap();
        // Three records each way; the client's explicit nonces are kept.
        let mut explicit = Vec::new();
        for _ in 0..3 {
            use std::io::Write;
            client.writer().write_all(b"record").unwrap();
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            assert_eq!(wire[0], 23);
            explicit.push(u64::from_be_bytes(wire[5..13].try_into().unwrap()));
            // (Meaningless for ChaCha20-Poly1305, whose records start with
            // ciphertext; not checked for it below.)
            server.read_tls(&mut &wire[..]).unwrap();
            server.process_new_packets().unwrap();
            let mut got = [0u8; 6];
            std::io::Read::read_exact(&mut server.reader(), &mut got).unwrap();
            assert_eq!(&got, b"record");
            assert_eq!(
                send_and_receive(&mut server, &mut client, b"reply"),
                b"reply"
            );
        }
        let name = format!("{:?}", suite.suite());
        let chacha = name.contains("CHACHA20");
        let kernel_cipher = chacha
            || name.contains("GCM")
            || (name.contains("AES_128_CCM") && !name.contains("CCM_8"));
        let client_secrets = client.dangerous_extract_secrets();
        let server_secrets = server.dangerous_extract_secrets();
        if !kernel_cipher {
            assert!(client_secrets.is_err(), "{name}");
            assert!(server_secrets.is_err(), "{name}");
            continue;
        }
        let (client_secrets, server_secrets) = (client_secrets.unwrap(), server_secrets.unwrap());
        // Finished plus three records each way.
        assert_eq!(client_secrets.tx.0, 4, "{name}");
        let (kind, tx_key, tx_iv) = parts(&client_secrets.tx.1).unwrap();
        assert_eq!(kind == "ccm", name.contains("CCM"), "{name}");
        assert_eq!(kind == "chacha", chacha, "{name}");
        let (_, rx_key, rx_iv) = parts(&server_secrets.rx.1).unwrap();
        assert_eq!((tx_key, &tx_iv), (rx_key, &rx_iv), "{name}");
        assert_eq!(server_secrets.tx.0, 4, "{name}");
        if chacha {
            // The kernel takes the key block's IV and the record count.
            continue;
        }
        // The kernel continues from the next record's explicit nonce.
        let next = u64::from_be_bytes(tx_iv[4..].try_into().unwrap());
        assert_eq!(explicit[1], explicit[0] + 1, "{name}");
        assert_eq!(next, explicit[2] + 1, "{name}");
    }
}

/// The suites of RFC 7905 and RFC 6655: their code points, tiers and
/// record layouts. ChaCha20-Poly1305 records carry no explicit nonce (RFC
/// 7905 §2); AES-CCM records carry the 8-byte explicit nonce of RFC 6655 §3
/// and a 16- or 8-byte tag.
#[test]
fn rfc7905_and_rfc6655_suites() {
    let expected: &[(CipherSuite, u16, usize, usize)] = &[
        // (suite, code point, explicit nonce, tag)
        (
            CipherSuite::TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
            0xccab,
            0,
            16,
        ),
        (
            CipherSuite::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
            0xccac,
            0,
            16,
        ),
        (CipherSuite::TLS_PSK_WITH_AES_128_CCM, 0xc0a4, 8, 16),
        (CipherSuite::TLS_PSK_WITH_AES_256_CCM, 0xc0a5, 8, 16),
        (CipherSuite::TLS_PSK_WITH_AES_128_CCM_8, 0xc0a8, 8, 8),
        (CipherSuite::TLS_PSK_WITH_AES_256_CCM_8, 0xc0a9, 8, 8),
    ];
    let chain = server_chain(KeyType::EcdsaP256);
    let mut seen = 0;
    for &(suite, code, explicit, tag) in expected {
        assert_eq!(u16::from(suite), code, "{suite:?}");
        assert_eq!(CipherSuite::from(code), suite);
        let name = format!("{suite:?}");
        assert_eq!(suite.is_non_preferred(), name.contains("CCM"), "{name}");
        assert_eq!(
            suite.lacks_forward_secrecy(),
            name.starts_with("TLS_PSK_"),
            "{name}"
        );
        // The RustCrypto provider has the ChaCha20-Poly1305 suites only.
        let Some(supported) = prov::TLS12_PSK_CIPHER_SUITES
            .iter()
            .find(|s| s.suite() == suite)
        else {
            assert!(
                prov::NAME != "native" && name.contains("CCM"),
                "{name} missing"
            );
            continue;
        };
        seen += 1;
        let (mut client, mut server) = connect(
            psk_client(&chain, vec![key(IDENTITY, &KEY)], Some(&[*supported])),
            psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)])),
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert_psk_handshake(&client, &server, suite);
        use std::io::Write;
        client.writer().write_all(&[7; 100]).unwrap();
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        assert_eq!(wire[0], 23, "{name}");
        let len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        assert_eq!(len, explicit + 100 + tag, "{name}");
        assert_eq!(wire.len(), 5 + len, "{name}");
        server.read_tls(&mut &wire[..]).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0u8; 100];
        std::io::Read::read_exact(&mut server.reader(), &mut got).unwrap();
        assert_eq!(got, [7; 100], "{name}");
    }
    // All six in the native provider, the two ChaCha20-Poly1305 suites in
    // the RustCrypto one.
    assert_eq!(seen, if prov::NAME == "native" { 6 } else { 2 });
}

/// RFC 8442 §5's 192-bit bound covers the AES-256 suites, not ChaCha20:
/// RFC 7905 sets none, so a 128-bit key negotiates the ChaCha20-Poly1305
/// suites.
#[test]
fn chacha20_suites_take_a_128_bit_key() {
    let chain = server_chain(KeyType::EcdsaP256);
    let short = [0x33; Tls12Psk::MIN_KEY_LEN];
    for suite in prov::TLS12_PSK_CIPHER_SUITES
        .iter()
        .filter(|s| format!("{:?}", s.suite()).contains("CHACHA20"))
    {
        let (mut client, mut server) = connect(
            psk_client(&chain, vec![key(IDENTITY, &short)], Some(&[*suite])),
            psk_only_server(Arc::new(vec![key(IDENTITY, &short)])),
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert_psk_handshake(&client, &server, suite.suite());
        exchange_data(&mut client, &mut server);
    }
}

/// Adds an empty extension of type `typ` to the ServerHello that opens
/// `flight` (one handshake record whose first message is the ServerHello).
fn add_server_hello_extension(flight: &mut Vec<u8>, typ: u16) {
    let u16_at = |buf: &[u8], at: usize| usize::from(u16::from_be_bytes([buf[at], buf[at + 1]]));
    assert_eq!(
        (flight[0], flight[5]),
        (22, 2),
        "a ServerHello record first"
    );
    let body_len = usize::from(flight[7]) << 8 | usize::from(flight[8]);
    let session_id_at = 9 + 2 + 32;
    let exts_len_at = session_id_at + 1 + usize::from(flight[session_id_at]) + 2 + 1;
    let end = 9 + body_len;
    assert_eq!(exts_len_at + 2 + u16_at(flight, exts_len_at), end);
    flight.splice(end..end, typ.to_be_bytes().into_iter().chain([0, 0]));
    let bump = |buf: &mut Vec<u8>, at: usize| {
        let len = u16_at(buf, at) + 4;
        buf[at..at + 2].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    };
    bump(flight, exts_len_at);
    bump(flight, 7); // the handshake length's low 16 bits
    bump(flight, 3); // the record length
}

/// RFC 6066 §8: a server may acknowledge status_request and send no
/// CertificateStatus, and with a PSK suite it never has one to send.
/// Botan acknowledges whenever the client offers it; the client carries on
/// (the patched transcript then fails the Finished, not the ServerHello).
#[test]
fn a_status_request_acknowledgement_is_tolerated() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        psk_client(&chain, vec![key(IDENTITY, &KEY)], None),
        psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)])),
    );
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.read_tls(&mut &hello[..]).unwrap();
    server.process_new_packets().unwrap();
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    add_server_hello_extension(&mut flight, 5); // status_request
    client.read_tls(&mut &flight[..]).unwrap();
    client.process_new_packets().unwrap();
    let mut answer = Vec::new();
    client.write_tls(&mut answer).unwrap();
    // ClientKeyExchange, not an alert.
    assert_eq!(answer.first(), Some(&22));
}

/// The other certificate acknowledgements stay refused with a PSK suite:
/// one for trusted CA indication (RFC 6066 §6), which this client offers,
/// fails the ServerHello, as no Certificate goes either way.
#[test]
fn a_trusted_ca_keys_acknowledgement_is_refused() {
    init_logging();
    let chain = server_chain(KeyType::EcdsaP256);
    let mut config = psk_client(&chain, vec![key(IDENTITY, &KEY)], None);
    config.trusted_ca_keys = Some(vec![browntls_core::TrustedAuthority::PreAgreed]);
    let (mut client, mut server) =
        connect(config, psk_only_server(Arc::new(vec![key(IDENTITY, &KEY)])));
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.read_tls(&mut &hello[..]).unwrap();
    server.process_new_packets().unwrap();
    let mut flight = Vec::new();
    server.write_tls(&mut flight).unwrap();
    add_server_hello_extension(&mut flight, 3); // trusted_ca_keys
    client.read_tls(&mut &flight[..]).unwrap();
    assert_eq!(
        client.process_new_packets().unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
    );
}
