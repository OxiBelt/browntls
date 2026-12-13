// Shared cases, included by `tests/openpgp.rs` (RustCrypto provider) and
// `tests/openpgp_native.rs` (native provider): OpenPGP certificates in TLS
// 1.2 (RFC 6091), client and server. Provider items are reached through
// the including target's `prov` module.
//
// The certificates are made in-process with `OpenPgpCertificateBuilder`
// from freshly generated keys; no private key is stored in the repository.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use browntls_core::client::{Resumption, Tls12Resumption};
use browntls_core::openpgp::{
    Fingerprint, KeyId, OpenPgpCertificate, OpenPgpCertificateBuilder, OpenPgpClientConfig,
    OpenPgpCredential, OpenPgpServerConfig, PinnedOpenPgpVerifier, PublicKeyAlgorithm,
    ResolvesOpenPgpFingerprint,
};
use browntls_core::pki_types::UnixTime;
use browntls_core::psk::Tls12Psk;
use browntls_core::server::danger::ClientCertVerifier;
use browntls_core::sign::SigningKey;
use browntls_core::{
    AlertDescription, ClientConfig, ClientConnection, Error, HandshakeKind, PeerIncompatible,
    PeerMisbehaved, ProtocolVersion, ServerConfig, ServerConnection, SignatureAlgorithm,
    SupportedProtocolVersion, version,
};
use common::hello_wire::*;
use common::*;

/// `cert_type` (RFC 6091).
const EXT_CERT_TYPE: u16 = 9;
const EXT_SESSION_TICKET: u16 = 35;
const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_UNSUPPORTED_CERTIFICATE: u8 = 43;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

static TLS12: [&SupportedProtocolVersion; 1] = [&version::TLS12];
static TLS13: [&SupportedProtocolVersion; 1] = [&version::TLS13];
static BOTH: [&SupportedProtocolVersion; 2] = [&version::TLS13, &version::TLS12];

/// An OpenPGP certificate made for a test: a P-256 primary key and an
/// authentication subkey of `subkey` type.
#[derive(Clone)]
struct Pgp {
    cert: Vec<u8>,
    key_id: KeyId,
    fingerprint: Fingerprint,
    signer: Arc<dyn SigningKey>,
}

fn signing_key(key_type: KeyType) -> Arc<dyn SigningKey> {
    provider()
        .key_provider
        .load_private_key(client_chain(key_type).private_key())
        .unwrap()
}

fn an_hour_ago() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(UnixTime::now().as_secs() - 3600))
}

fn pgp(subkey: KeyType, user_id: &str) -> Pgp {
    let signer = signing_key(subkey);
    let cert = OpenPgpCertificateBuilder::new(signing_key(KeyType::EcdsaP256), an_hour_ago())
        .user_id(user_id)
        .subkey(signer.clone(), 0x20)
        .build(&prov::OPENPGP_HASHES)
        .unwrap();
    let parsed = OpenPgpCertificate::parse(&cert, &prov::OPENPGP_HASHES).unwrap();
    Pgp {
        key_id: parsed.key_ids()[1],
        fingerprint: parsed.fingerprint(),
        cert,
        signer,
    }
}

impl Pgp {
    fn credential(&self) -> Arc<OpenPgpCredential> {
        Arc::new(
            OpenPgpCredential::new(
                self.cert.clone(),
                self.key_id,
                self.signer.clone(),
                &provider(),
                &prov::OPENPGP_HASHES,
            )
            .unwrap(),
        )
    }

    fn pinned(&self) -> Arc<PinnedOpenPgpVerifier> {
        Arc::new(PinnedOpenPgpVerifier {
            fingerprints: vec![self.fingerprint],
        })
    }
}

/// The endpoints of one test: X.509 chains, and OpenPGP certificates.
struct Setup {
    x509: Chain,
    server: Pgp,
    client: Pgp,
}

impl Setup {
    fn new(key_type: KeyType) -> Self {
        Self {
            x509: server_chain(KeyType::EcdsaP256),
            server: pgp(key_type, "server <server@example.com>"),
            client: pgp(key_type, "client <client@example.com>"),
        }
    }

    /// A client trusting the X.509 server and, with `openpgp`, the OpenPGP
    /// server.
    fn client(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        openpgp: Option<OpenPgpClientConfig>,
    ) -> ClientConfig {
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(PinnedServerVerifier::new(&self.x509))
            .with_no_client_auth();
        config.openpgp = openpgp.map(Arc::new);
        config
    }

    fn client_openpgp(&self) -> OpenPgpClientConfig {
        OpenPgpClientConfig::new(self.server.pinned(), prov::OPENPGP_HASHES)
    }

    /// A server with the X.509 chain, `x509_client_auth` as its X.509
    /// client verifier, and `openpgp`.
    fn server(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        x509_client_auth: Option<Arc<dyn ClientCertVerifier>>,
        openpgp: Option<OpenPgpServerConfig>,
    ) -> ServerConfig {
        let builder = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .unwrap();
        let builder = match x509_client_auth {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder
            .with_single_cert(self.x509.cert_chain(), self.x509.private_key())
            .unwrap();
        config.openpgp = openpgp.map(Arc::new);
        config
    }

    fn server_openpgp(&self) -> OpenPgpServerConfig {
        OpenPgpServerConfig::new(self.server.credential(), prov::OPENPGP_HASHES)
    }
}

fn connect(client: ClientConfig, server: ServerConfig) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

/// Runs a handshake expected to fail; returns the error of the side that
/// failed and the alert the other side received.
fn failure(client: &mut ClientConnection, server: &mut ServerConnection) -> (Error, Error) {
    match do_handshake_until_error(client, server) {
        (Err(c), Err(s)) => match c {
            Error::AlertReceived(_) => (s, c),
            _ => (c, s),
        },
        other => panic!("expected a failure on both sides, got {other:?}"),
    }
}

fn alert(description: u8) -> Error {
    Error::AlertReceived(AlertDescription::from(description))
}

#[test]
fn explicit_service_identity_uses_x509_instead_of_openpgp() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::{
        ClientServerIdentity, ReferenceIdentifier, RootCertStore, ServiceIdentity,
    };

    let setup = Setup::new(KeyType::EcdsaP256);
    let reference = ReferenceIdentifier::Dns(DnsName::try_from("localhost").unwrap());
    let identity = || {
        ClientServerIdentity::new(
            server_name(),
            ServiceIdentity::new(vec![reference.clone()]).unwrap(),
        )
    };
    let client_config = |versions: &[&'static SupportedProtocolVersion], offer_x509| {
        let mut roots = RootCertStore::empty();
        roots.add(setup.x509.ca.clone()).unwrap();
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut openpgp = setup.client_openpgp();
        openpgp.offer_x509 = offer_x509;
        config.openpgp = Some(Arc::new(openpgp));
        config
    };

    assert!(matches!(
        ClientConnection::new_with_identity(Arc::new(client_config(&TLS12, false)), identity()),
        Err(Error::NoCertificateAuthenticatedCipherSuites)
    ));

    let client = Arc::new(client_config(&TLS12, true));
    let mut offered = ClientConnection::new_with_identity(client.clone(), identity()).unwrap();
    let hello = take_flight(&mut offered);
    assert!(!hello_extension_types(&hello, true).contains(&EXT_CERT_TYPE));
    let mut accepted = ClientConnection::new_with_identity(client.clone(), identity()).unwrap();
    let mut server = ServerConnection::new(Arc::new(setup.server(
        &TLS12,
        None,
        Some(setup.server_openpgp()),
    )))
    .unwrap();
    do_handshake(&mut accepted, &mut server).unwrap();
    assert!(accepted.peer_openpgp().is_none());
    assert!(accepted.peer_certificates().is_some());
    assert_eq!(accepted.matched_service_identity(), Some(&reference));

    let mut ordinary = ClientConnection::new(client.clone(), server_name()).unwrap();
    let mut peer = ServerConnection::new(Arc::new(setup.server(
        &TLS12,
        None,
        Some(setup.server_openpgp()),
    )))
    .unwrap();
    give(&mut peer, &take_flight(&mut ordinary));
    peer.process_new_packets().unwrap();
    let peer_flight = take_flight(&mut peer);
    assert!(
        hello_extension_types(&first_handshake_message(&peer_flight), false)
            .contains(&EXT_CERT_TYPE)
    );
    let mut forced = ClientConnection::new_with_identity(client, identity()).unwrap();
    let _ = take_flight(&mut forced);
    give(&mut forced, &peer_flight);
    assert_eq!(
        forced.process_new_packets().map(|_| ()),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::UnsolicitedServerHelloExtension
        ))
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut forced)),
        Some(ALERT_UNSUPPORTED_EXTENSION)
    );
    assert!(forced.peer_openpgp().is_none());
    assert!(forced.matched_service_identity().is_none());

    // Leave a TLS 1.2 session bound to this identity in the shared cache,
    // then switch to OpenPGP-only TLS 1.2 policy while keeping TLS 1.3.
    let mut config = client_config(&BOTH, true);
    let mut first =
        ClientConnection::new_with_identity(Arc::new(config.clone()), identity()).unwrap();
    let mut first_server = ServerConnection::new(Arc::new(setup.server(
        &TLS12,
        None,
        Some(setup.server_openpgp()),
    )))
    .unwrap();
    do_handshake(&mut first, &mut first_server).unwrap();
    assert_eq!(first.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    let mut openpgp = setup.client_openpgp();
    openpgp.offer_x509 = false;
    config.openpgp = Some(Arc::new(openpgp));
    let client = Arc::new(config);
    let mut offered = ClientConnection::new_with_identity(client.clone(), identity()).unwrap();
    let hello = take_flight(&mut offered);
    let suites = client_hello_cipher_suites(&hello);
    for suite in prov::ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.tls13().is_none())
    {
        assert!(!suites.contains(&u16::from(suite.suite())));
    }
    let versions = hello_extensions(&hello, true)
        .into_iter()
        .find(|(typ, _)| *typ == 43)
        .unwrap()
        .1;
    assert_eq!(versions, [2, 3, 4]);
    assert!(!hello_extension_types(&hello, true).contains(&35)); // No TLS 1.2 ticket.
    let mut accepted = ClientConnection::new_with_identity(client, identity()).unwrap();
    let mut server = ServerConnection::new(Arc::new(setup.server(
        &BOTH,
        None,
        Some(setup.server_openpgp()),
    )))
    .unwrap();
    do_handshake(&mut accepted, &mut server).unwrap();
    assert_eq!(accepted.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(accepted.matched_service_identity(), Some(&reference));
}

#[test]
fn server_authenticates_with_openpgp() {
    init_logging();
    for &key_type in KeyType::SIGNING {
        let setup = Setup::new(key_type);
        let (mut client, mut server) = connect(
            setup.client(&BOTH, Some(setup.client_openpgp())),
            setup.server(&TLS12, None, Some(setup.server_openpgp())),
        );
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        let peer = client.peer_openpgp().expect("OpenPGP server");
        assert_eq!(peer.fingerprint(), setup.server.fingerprint);
        assert_eq!(peer.key_id(), setup.server.key_id);
        assert_eq!(peer.certificate(), &setup.server.cert[..]);
        assert_eq!(
            peer.user_ids(),
            &[b"server <server@example.com>".to_vec()][..]
        );
        let expected = match key_type {
            KeyType::Ed25519 => PublicKeyAlgorithm::Ed25519,
            KeyType::EcdsaP256 => PublicKeyAlgorithm::EcdsaP256,
            KeyType::EcdsaP384 => PublicKeyAlgorithm::EcdsaP384,
            KeyType::Rsa2048 => PublicKeyAlgorithm::Rsa(2048),
        };
        assert_eq!(peer.algorithm(), expected, "{key_type:?}");
        assert!(client.peer_certificates().is_none());
        assert!(server.peer_openpgp().is_none());
        assert_eq!(
            send_and_receive(&mut client, &mut server, b"hello"),
            b"hello"
        );
        assert_eq!(
            send_and_receive(&mut server, &mut client, b"world"),
            b"world"
        );
    }
}

#[test]
fn client_authenticates_with_openpgp() {
    init_logging();
    for &key_type in KeyType::SIGNING {
        let setup = Setup::new(key_type);
        let mut ours = setup.client_openpgp();
        ours.credential = Some(setup.client.credential());
        let mut theirs = setup.server_openpgp();
        theirs.client_verifier = Some(setup.client.pinned());
        theirs.client_auth_mandatory = true;
        let (mut client, mut server) = connect(
            setup.client(&TLS12, Some(ours)),
            setup.server(&TLS12, None, Some(theirs)),
        );
        do_handshake(&mut client, &mut server).unwrap();
        let peer = server.peer_openpgp().expect("OpenPGP client");
        assert_eq!(peer.fingerprint(), setup.client.fingerprint);
        assert_eq!(peer.key_id(), setup.client.key_id);
        assert!(server.peer_certificates().is_none());
        assert!(client.peer_openpgp().is_some());
        assert_eq!(send_and_receive(&mut client, &mut server, b"ping"), b"ping");
    }
}

#[test]
fn client_without_a_certificate_sends_empty_cert() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    for mandatory in [false, true] {
        let mut theirs = setup.server_openpgp();
        theirs.client_verifier = Some(setup.client.pinned());
        theirs.client_auth_mandatory = mandatory;
        let (mut client, mut server) = connect(
            setup.client(&TLS12, Some(setup.client_openpgp())),
            setup.server(&TLS12, None, Some(theirs)),
        );
        if mandatory {
            // RFC 6091 §3.5: handshake_failure.
            let (server_err, client_err) = failure(&mut client, &mut server);
            assert_eq!(server_err, Error::NoCertificatesPresented);
            assert_eq!(client_err, alert(ALERT_HANDSHAKE_FAILURE));
        } else {
            do_handshake(&mut client, &mut server).unwrap();
            assert!(server.peer_openpgp().is_none());
            assert!(client.peer_openpgp().is_some());
        }
    }
}

#[test]
fn untrusted_client_certificate_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let mut ours = setup.client_openpgp();
    ours.credential = Some(setup.client.credential());
    let mut theirs = setup.server_openpgp();
    // Trusts the server's own certificate, not the client's.
    theirs.client_verifier = Some(setup.server.pinned());
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(ours)),
        setup.server(&TLS12, None, Some(theirs)),
    );
    let (server_err, client_err) = failure(&mut client, &mut server);
    assert!(
        matches!(server_err, Error::InvalidCertificate(_)),
        "{server_err:?}"
    );
    assert_eq!(client_err, alert(48));
}

#[test]
fn untrusted_server_certificate_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let ours = OpenPgpClientConfig::new(setup.client.pinned(), prov::OPENPGP_HASHES);
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(ours)),
        setup.server(&TLS12, None, Some(setup.server_openpgp())),
    );
    let (client_err, server_err) = failure(&mut client, &mut server);
    assert!(
        matches!(client_err, Error::InvalidCertificate(_)),
        "{client_err:?}"
    );
    assert_eq!(server_err, alert(48));
}

#[test]
fn without_openpgp_on_either_side_x509_is_used() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // The client does not offer: no cert_type, the server's settings unused.
    let (mut client, mut server) = connect(
        setup.client(&TLS12, None),
        setup.server(&TLS12, None, Some(setup.server_openpgp())),
    );
    let hello = take_flight(&mut client);
    assert!(!hello_extension_types(&hello, true).contains(&EXT_CERT_TYPE));
    give(&mut server, &hello);
    server.process_new_packets().unwrap();
    let flight = take_flight(&mut server);
    assert!(!hello_extension_types(&flight, false).contains(&EXT_CERT_TYPE));
    give(&mut client, &flight);
    client.process_new_packets().unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.peer_certificates().is_some());
    assert!(client.peer_openpgp().is_none());

    // The server does not support it: cert_type is ignored and X.509 is
    // still acceptable to the client.
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(setup.client_openpgp())),
        setup.server(&TLS12, None, None),
    );
    let hello = take_flight(&mut client);
    let offered = hello_extensions(&hello, true);
    let cert_type = offered.iter().find(|(t, _)| *t == EXT_CERT_TYPE);
    assert_eq!(cert_type.map(|(_, b)| &b[..]), Some(&[2u8, 1, 0][..]));
    give(&mut server, &hello);
    do_handshake(&mut client, &mut server).unwrap();
    assert!(client.peer_certificates().is_some());
    assert!(client.peer_openpgp().is_none());
}

#[test]
fn client_requiring_openpgp_refuses_an_x509_server() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let mut ours = setup.client_openpgp();
    ours.offer_x509 = false;
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(ours)),
        setup.server(&TLS12, None, None),
    );
    let hello = take_flight(&mut client);
    let offered = hello_extensions(&hello, true);
    assert!(offered.contains(&(EXT_CERT_TYPE, vec![1, 1])));
    give(&mut server, &hello);
    let (client_err, server_err) = failure(&mut client, &mut server);
    assert_eq!(
        client_err,
        Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension)
    );
    assert_eq!(server_err, alert(ALERT_UNSUPPORTED_CERTIFICATE));
}

/// The ServerHello's answer to a ClientHello whose `cert_type` list is
/// replaced by `list`: the `cert_type` body, or the alert sent.
fn answer_to(server_config: ServerConfig, list: &[u8]) -> Result<Option<Vec<u8>>, u8> {
    let mut body = vec![u8::try_from(list.len()).unwrap()];
    body.extend_from_slice(list);
    answer_to_body(server_config, &body)
}

/// Like [`answer_to`], with `body` as the whole `cert_type` body.
fn answer_to_body(server_config: ServerConfig, body: &[u8]) -> Result<Option<Vec<u8>>, u8> {
    let setup = Setup::new(KeyType::EcdsaP256);
    let mut client = ClientConnection::new(
        Arc::new(setup.client(&TLS12, Some(setup.client_openpgp()))),
        server_name(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    let mut hello = take_flight(&mut client);
    assert!(remove_hello_extension(&mut hello, true, EXT_CERT_TYPE));
    add_hello_extension(&mut hello, true, EXT_CERT_TYPE, body);
    give(&mut server, &hello);
    let processed = server.process_new_packets();
    let flight = take_flight(&mut server);
    match processed {
        Ok(_) => Ok(hello_extensions(&flight, false)
            .into_iter()
            .find(|(t, _)| *t == EXT_CERT_TYPE)
            .map(|(_, b)| b)),
        Err(_) => Err(fatal_alert(&flight).expect("an alert")),
    }
}

#[test]
fn server_selects_by_the_clients_preference() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let server = || setup.server(&TLS12, None, Some(setup.server_openpgp()));
    assert_eq!(answer_to(server(), &[1, 0]), Ok(Some(vec![1])));
    assert_eq!(answer_to(server(), &[0, 1]), Ok(Some(vec![0])));
    assert_eq!(answer_to(server(), &[0]), Ok(Some(vec![0])));
    assert_eq!(answer_to(server(), &[1]), Ok(Some(vec![1])));
    assert_eq!(answer_to(server(), &[7, 1]), Ok(Some(vec![1])));
    // §3.2: no type the server can serve.
    assert_eq!(
        answer_to(server(), &[7]),
        Err(ALERT_UNSUPPORTED_CERTIFICATE)
    );
    // A server without OpenPGP settings ignores the extension.
    assert_eq!(answer_to(setup.server(&TLS12, None, None), &[1]), Ok(None));
}

/// Malformed `cert_type` bodies: empty, an empty list, a list shorter
/// than its length, trailing bytes.
const MALFORMED_OFFERS: [&[u8]; 5] = [&[], &[0], &[1], &[2, 0], &[1, 1, 0]];

#[test]
fn malformed_cert_type_offers() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    for body in MALFORMED_OFFERS {
        // Without OpenPGP settings the server ignores the extension, as it
        // did before RFC 6091 support: no answer, no error.
        assert_eq!(
            answer_to_body(setup.server(&TLS12, None, None), body),
            Ok(None),
            "{body:?}"
        );
        // With them, it reads it: decode_error.
        assert_eq!(
            answer_to_body(
                setup.server(&TLS12, None, Some(setup.server_openpgp())),
                body
            ),
            Err(50),
            "{body:?}"
        );
    }
}

#[test]
fn server_keeps_x509_client_authentication() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let x509_client = client_chain(KeyType::EcdsaP256);
    let verifier = || -> Option<Arc<dyn ClientCertVerifier>> {
        Some(PinnedClientVerifier::new(&x509_client, true))
    };
    // OpenPGP would skip the X.509 client authentication: not selected.
    let server = || setup.server(&TLS12, verifier(), Some(setup.server_openpgp()));
    assert_eq!(answer_to(server(), &[1, 0]), Ok(Some(vec![0])));
    assert_eq!(
        answer_to(server(), &[1]),
        Err(ALERT_UNSUPPORTED_CERTIFICATE)
    );
    // With an OpenPGP client verifier it is.
    let mut theirs = setup.server_openpgp();
    theirs.client_verifier = Some(setup.client.pinned());
    let server = setup.server(&TLS12, verifier(), Some(theirs));
    assert_eq!(answer_to(server, &[1, 0]), Ok(Some(vec![1])));
}

#[test]
fn mandatory_x509_client_authentication_stays_mandatory() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let x509_client = client_chain(KeyType::EcdsaP256);
    for x509_mandatory in [true, false] {
        let mut theirs = setup.server_openpgp();
        theirs.client_verifier = Some(setup.client.pinned());
        // Left optional in the OpenPGP settings.
        theirs.client_auth_mandatory = false;
        let x509: Arc<dyn ClientCertVerifier> =
            PinnedClientVerifier::new(&x509_client, x509_mandatory);
        let mut ours = setup.client_openpgp();
        ours.offer_x509 = false;
        let (mut client, mut server) = connect(
            setup.client(&TLS12, Some(ours)),
            setup.server(&TLS12, Some(x509), Some(theirs)),
        );
        if x509_mandatory {
            // The client sends empty_cert: refused as an X.509 client
            // without a certificate would be.
            let (server_err, client_err) = failure(&mut client, &mut server);
            assert_eq!(server_err, Error::NoCertificatesPresented);
            assert_eq!(client_err, alert(ALERT_HANDSHAKE_FAILURE));
        } else {
            do_handshake(&mut client, &mut server).unwrap();
            assert!(client.peer_openpgp().is_some());
            assert!(server.peer_openpgp().is_none());
        }
    }
}

#[test]
fn unsolicited_cert_type_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // Whatever the body, well-formed or not: unsupported_extension, as
    // for any extension the client did not offer.
    for answer in [&[0u8][..], &[1], &[], &[0, 1], &[7]] {
        let (mut client, mut server) =
            connect(setup.client(&TLS12, None), setup.server(&TLS12, None, None));
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        let mut flight = take_flight(&mut server);
        add_hello_extension(&mut flight, false, EXT_CERT_TYPE, answer);
        give(&mut client, &flight);
        assert!(client.process_new_packets().is_err());
        assert_eq!(
            fatal_alert(&take_flight(&mut client)),
            Some(ALERT_UNSUPPORTED_EXTENSION)
        );
    }
}

#[test]
fn unoffered_certificate_type_is_refused() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // A type not offered, then malformed answers.
    for (answer, alert) in [
        (&[2u8][..], ALERT_ILLEGAL_PARAMETER),
        (&[], 50),
        (&[1, 1], 50),
    ] {
        let (mut client, mut server) = connect(
            setup.client(&TLS12, Some(setup.client_openpgp())),
            setup.server(&TLS12, None, None),
        );
        transfer(&mut client, &mut server);
        server.process_new_packets().unwrap();
        let mut flight = take_flight(&mut server);
        add_hello_extension(&mut flight, false, EXT_CERT_TYPE, answer);
        give(&mut client, &flight);
        assert!(client.process_new_packets().is_err());
        assert_eq!(fatal_alert(&take_flight(&mut client)), Some(alert));
    }
}

#[test]
fn tls13_ignores_openpgp() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    // A TLS 1.3-only client does not offer cert_type.
    let mut client = ClientConnection::new(
        Arc::new(setup.client(&TLS13, Some(setup.client_openpgp()))),
        server_name(),
    )
    .unwrap();
    let hello = take_flight(&mut client);
    assert!(!hello_extension_types(&hello, true).contains(&EXT_CERT_TYPE));

    // A dual-version client offers it; a server negotiating TLS 1.3 uses
    // X.509 (RFC 9846 §4.4.2: OpenPGP must not be used with TLS 1.3).
    let (mut client, mut server) = connect(
        setup.client(&BOTH, Some(setup.client_openpgp())),
        setup.server(&BOTH, None, Some(setup.server_openpgp())),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert!(client.peer_certificates().is_some());
    assert!(client.peer_openpgp().is_none());
}

#[test]
fn openpgp_off_leaves_the_client_hello_unchanged() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    for versions in [&TLS12[..], &BOTH[..]] {
        let hello = |openpgp| {
            let mut client =
                ClientConnection::new(Arc::new(setup.client(versions, openpgp)), server_name())
                    .unwrap();
            hello_extensions(&take_flight(&mut client), true)
        };
        let mut with = hello(Some(setup.client_openpgp()));
        let without = hello(None);
        with.retain(|(t, _)| *t != EXT_CERT_TYPE);
        let types = |exts: &[(u16, Vec<u8>)]| exts.iter().map(|(t, _)| *t).collect::<Vec<_>>();
        assert_eq!(types(&with), types(&without));
    }
}

#[test]
fn openpgp_sessions_are_not_resumed() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let client_config = Arc::new(setup.client(&TLS12, Some(setup.client_openpgp())));
    let server_config = Arc::new(setup.server(&TLS12, None, Some(setup.server_openpgp())));
    for _ in 0..2 {
        let mut client = ClientConnection::new(client_config.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert!(client.peer_openpgp().is_some());
    }
}

#[test]
fn x509_session_cannot_resume_after_openpgp_only_policy_change() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    for tickets in [false, true] {
        let mut config = setup.client(&TLS12, Some(setup.client_openpgp()));
        config.resumption = Resumption::in_memory_sessions(4).tls12_resumption(if tickets {
            Tls12Resumption::SessionIdOrTickets
        } else {
            Tls12Resumption::SessionIdOnly
        });
        let config = Arc::new(config);
        let mut server_config = setup.server(&TLS12, None, None);
        if tickets {
            server_config.ticketer = prov::Ticketer::new().unwrap();
            server_config.session_storage =
                Arc::new(browntls_core::server::NoServerSessionStorage {});
        }
        let server_config = Arc::new(server_config);

        for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut client = ClientConnection::new(config.clone(), server_name()).unwrap();
            let mut server = ServerConnection::new(server_config.clone()).unwrap();
            let hello = take_flight(&mut client);
            if expected == HandshakeKind::Resumed {
                if tickets {
                    assert!(
                        hello_extensions(&hello, true)
                            .iter()
                            .any(|(typ, body)| { *typ == EXT_SESSION_TICKET && !body.is_empty() })
                    );
                } else {
                    assert!(!hello_session_id(&hello).is_empty());
                }
            }
            give(&mut server, &hello);
            do_handshake(&mut client, &mut server).unwrap();
            assert_eq!(client.handshake_kind(), Some(expected));
            assert_eq!(server.handshake_kind(), Some(expected));
            assert!(client.peer_certificates().is_some());
            assert!(client.peer_openpgp().is_none());
        }

        let mut changed = (*config).clone();
        let mut openpgp = changed.openpgp.as_ref().unwrap().as_ref().clone();
        openpgp.offer_x509 = false;
        changed.openpgp = Some(Arc::new(openpgp));
        let changed = Arc::new(changed);
        let mut client = ClientConnection::new(changed.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config).unwrap();
        let hello = take_flight(&mut client);
        assert!(hello_session_id(&hello).is_empty());
        let extensions = hello_extensions(&hello, true);
        assert!(
            extensions
                .iter()
                .all(|(typ, body)| { *typ != EXT_SESSION_TICKET || body.is_empty() })
        );
        assert!(extensions.contains(&(EXT_CERT_TYPE, vec![1, 1])));
        give(&mut server, &hello);
        let (client_err, server_err) = failure(&mut client, &mut server);
        assert_eq!(
            client_err,
            Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension)
        );
        assert_eq!(server_err, alert(ALERT_UNSUPPORTED_CERTIFICATE));

        let mut client = ClientConnection::new(changed, server_name()).unwrap();
        let mut server = ServerConnection::new(Arc::new(setup.server(
            &TLS12,
            None,
            Some(setup.server_openpgp()),
        )))
        .unwrap();
        do_handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert!(client.peer_openpgp().is_some());
    }
}

/// Finds certificates by fingerprint in a fixed list, and counts calls.
#[derive(Debug, Default)]
struct Directory {
    certs: Vec<(Fingerprint, Vec<u8>)>,
    calls: Mutex<usize>,
}

impl ResolvesOpenPgpFingerprint for Directory {
    fn resolve(&self, fingerprint: &Fingerprint) -> Option<Vec<u8>> {
        *self.calls.lock().unwrap() += 1;
        self.certs
            .iter()
            .find(|(f, _)| f == fingerprint)
            .map(|(_, c)| c.clone())
    }
}

#[test]
fn certificates_sent_as_fingerprints() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let directory = Arc::new(Directory {
        certs: vec![
            (setup.server.fingerprint, setup.server.cert.clone()),
            (setup.client.fingerprint, setup.client.cert.clone()),
        ],
        ..Directory::default()
    });
    let mut ours = setup.client_openpgp();
    ours.credential = Some(setup.client.credential());
    ours.fingerprint_resolver = Some(directory.clone());
    ours.send_fingerprint = true;
    let mut theirs = setup.server_openpgp();
    theirs.client_verifier = Some(setup.client.pinned());
    theirs.fingerprint_resolver = Some(directory.clone());
    theirs.send_fingerprint = true;
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(ours)),
        setup.server(&TLS12, None, Some(theirs)),
    );
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(*directory.calls.lock().unwrap(), 2);
    assert_eq!(
        client.peer_openpgp().unwrap().certificate(),
        &setup.server.cert[..]
    );
    assert_eq!(
        server.peer_openpgp().unwrap().certificate(),
        &setup.client.cert[..]
    );

    // Without a resolver, or one that does not know the certificate:
    // certificate_unobtainable (RFC 6091 §3.3).
    for resolver in [None, Some(Arc::new(Directory::default()))] {
        let mut ours = setup.client_openpgp();
        ours.fingerprint_resolver = resolver.map(|r| r as Arc<dyn ResolvesOpenPgpFingerprint>);
        let mut theirs = setup.server_openpgp();
        theirs.send_fingerprint = true;
        let (mut client, mut server) = connect(
            setup.client(&TLS12, Some(ours)),
            setup.server(&TLS12, None, Some(theirs)),
        );
        let (_, server_err) = failure(&mut client, &mut server);
        assert_eq!(
            server_err,
            Error::AlertReceived(AlertDescription::CertificateUnobtainable)
        );
    }
}

/// Replaces the first `old` in `buf` by `new` (of the same length).
fn replace_once(buf: &mut [u8], old: &[u8], new: &[u8]) {
    let at = buf
        .windows(old.len())
        .position(|w| w == old)
        .expect("pattern present");
    buf[at..at + new.len()].copy_from_slice(new);
}

#[test]
fn unknown_key_id_is_unsupported_certificate() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(setup.client_openpgp())),
        setup.server(&TLS12, None, Some(setup.server_openpgp())),
    );
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    // The subkey_cert descriptor: type 2, the key ID's length and value.
    let mut descriptor = vec![2, 8];
    descriptor.extend_from_slice(&setup.server.key_id.0);
    let mut other = descriptor.clone();
    other[2] ^= 0xff;
    replace_once(&mut flight, &descriptor, &other);
    give(&mut client, &flight);
    assert!(client.process_new_packets().is_err());
    assert_eq!(
        fatal_alert(&take_flight(&mut client)),
        Some(ALERT_UNSUPPORTED_CERTIFICATE)
    );
}

#[test]
fn malformed_certificate_message_is_decode_error() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let (mut client, mut server) = connect(
        setup.client(&TLS12, Some(setup.client_openpgp())),
        setup.server(&TLS12, None, Some(setup.server_openpgp())),
    );
    transfer(&mut client, &mut server);
    server.process_new_packets().unwrap();
    let mut flight = take_flight(&mut server);
    // An unknown descriptor type in place of subkey_cert.
    let mut descriptor = vec![2, 8];
    descriptor.extend_from_slice(&setup.server.key_id.0);
    let mut other = descriptor.clone();
    other[0] = 9;
    replace_once(&mut flight, &descriptor, &other);
    give(&mut client, &flight);
    assert!(client.process_new_packets().is_err());
    assert_eq!(fatal_alert(&take_flight(&mut client)), Some(50));
}

include!("openpgp/suites.rs");
include!("openpgp/supplemental.rs");
include!("openpgp/unbuffered.rs");
