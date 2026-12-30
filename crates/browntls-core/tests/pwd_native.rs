//! TLS-PWD for TLS 1.2 (RFC 8492), native provider only.
//!
//! * Every suite completes a handshake and carries data on every curve,
//!   with the user name in the clear or protected; the server reports the
//!   name only once the handshake is done, and nothing is resumed.
//! * A wrong password fails at the client's Finished (`bad_record_mac`);
//!   an unknown user is simulated (the same failure) or refused with
//!   `unknown_psk_identity`.
//! * Nothing changes while TLS-PWD is not configured: no suite, no
//!   extension, and a server without TLS-PWD never selects a TLS-PWD
//!   suite.
//! * `wire`: hostile values on the wire (scalars and elements out of
//!   range, a reflected commit, a curve the client did not offer, both
//!   name extensions, a suite the client did not offer) and the salt the
//!   ServerKeyExchange carries.

#![cfg(all(feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

#[path = "pwd_native/wire.rs"]
mod wire;

use std::collections::HashMap;
use std::sync::Arc;

use browntls_core::client::{ClientSessionMemoryCache, Resumption, UnbufferedClientConnection};
use browntls_core::crypto::{CryptoProvider, SupportedKxGroup};
use browntls_core::pwd::{
    Curve, ProtectionKey, PwdCredentials, PwdRecord, PwdServerConfig, PwdStore, SimulatedUsers,
    UnknownUsers,
};
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::unbuffered::{ConnectionState, UnbufferedConnectionCommon};
use browntls_core::{
    AlertDescription, ClientConfig, ClientConnection, Error, HandshakeKind, PeerIncompatible,
    ServerConfig, ServerConnection, SideData, SupportedCipherSuite, version,
};
use common::*;

pub(crate) const USER: &str = "fred";

/// The certificate of the servers that have one, which clients trust.
pub(crate) fn chain() -> &'static Chain {
    static CHAIN: std::sync::OnceLock<Chain> = std::sync::OnceLock::new();
    CHAIN.get_or_init(|| server_chain(KeyType::EcdsaP256))
}
pub(crate) const PASSWORD: &str = "barney";

pub(crate) fn pwd_suites() -> Vec<SupportedCipherSuite> {
    prov::cipher_suite::ALL_PWD_CIPHER_SUITES.to_vec()
}

/// The provider's own TLS 1.2 ECDHE suites.
pub(crate) fn ecdhe_suites() -> Vec<SupportedCipherSuite> {
    prov::ALL_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| s.tls13().is_none())
        .collect()
}

pub(crate) fn kx_group(curve: Curve) -> &'static dyn SupportedKxGroup {
    match curve {
        Curve::P256 => prov::kx_group::SECP256R1,
        Curve::P384 => prov::kx_group::SECP384R1,
        Curve::P521 => prov::kx_group::SECP521R1,
    }
}

pub(crate) const ALL_CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

pub(crate) fn provider_with(
    suites: &[SupportedCipherSuite],
    curves: &[Curve],
) -> Arc<CryptoProvider> {
    let mut kx_groups = vec![prov::kx_group::X25519];
    kx_groups.extend(curves.iter().map(|c| kx_group(*c)));
    Arc::new(CryptoProvider {
        cipher_suites: suites.to_vec(),
        kx_groups,
        ..prov::default_provider()
    })
}

/// A record store over a map.
#[derive(Debug, Default)]
pub(crate) struct Store(HashMap<String, PwdRecord>);

impl Store {
    pub(crate) fn with(users: &[(&str, &str)]) -> Arc<Self> {
        let mut map = HashMap::new();
        for (user, password) in users {
            map.insert(
                user.to_string(),
                PwdRecord::generate(user, password).unwrap(),
            );
        }
        Arc::new(Self(map))
    }
}

impl PwdStore for Store {
    fn lookup(&self, username: &str) -> Option<PwdRecord> {
        self.0.get(username).cloned()
    }
}

/// A server configuration knowing `fred`, with a fixed simulation seed.
pub(crate) fn pwd_config() -> PwdServerConfig {
    PwdServerConfig::new(Store::with(&[(USER, PASSWORD)]))
        .unwrap()
        .with_unknown_users(UnknownUsers::Simulate(
            SimulatedUsers::new([9; 32], 32).unwrap(),
        ))
}

pub(crate) fn credentials(user: &str, password: &str) -> PwdCredentials {
    PwdCredentials::new(user, password).unwrap()
}

/// A TLS 1.2 client with `suites`, the groups of `curves` (and X25519)
/// and, if given, credentials.
pub(crate) fn client(
    suites: &[SupportedCipherSuite],
    curves: &[Curve],
    creds: Option<PwdCredentials>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider_with(suites, curves))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain()))
        .with_no_client_auth();
    config.pwd = creds;
    config
}

/// A TLS 1.2 server with `suites` and `pwd`, with `chain`'s certificate or
/// with TLS-PWD only.
pub(crate) fn server(
    suites: &[SupportedCipherSuite],
    pwd: Option<PwdServerConfig>,
    chain: Option<&Chain>,
) -> ServerConfig {
    let builder = ServerConfig::builder_with_provider(provider_with(suites, &ALL_CURVES))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth();
    match chain {
        Some(chain) => {
            let mut config = builder
                .with_single_cert(chain.cert_chain(), chain.private_key())
                .unwrap();
            config.pwd = pwd;
            config
        }
        None => builder.with_pwd_only(pwd.unwrap()),
    }
}

pub(crate) fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (ClientConnection, ServerConnection) {
    (
        ClientConnection::new(Arc::new(client), server_name()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    let data: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
    assert_eq!(send_and_receive(client, server, &data), data);
    assert_eq!(send_and_receive(server, client, &data), data);
}

#[test]
fn explicit_identity_excludes_tls_pwd() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::{ClientServerIdentity, ReferenceIdentifier, ServiceIdentity};

    let pwd = pwd_suites()[0];
    let identity = || {
        ClientServerIdentity::new(
            server_name(),
            ServiceIdentity::new(vec![ReferenceIdentifier::Dns(
                DnsName::try_from("localhost").unwrap(),
            )])
            .unwrap(),
        )
    };
    let config = client(&[pwd], &[Curve::P256], Some(credentials(USER, PASSWORD)));
    assert!(matches!(
        ClientConnection::new_with_identity(Arc::new(config), identity()),
        Err(Error::NoCertificateAuthenticatedCipherSuites)
    ));

    let cert = ecdhe_suites()[0];
    let config = client(
        &[pwd, cert],
        &[Curve::P256],
        Some(credentials(USER, PASSWORD)),
    );
    let mut connection = ClientConnection::new_with_identity(Arc::new(config), identity()).unwrap();
    let hello = hello_wire::take_flight(&mut connection);
    let offered = hello_wire::client_hello_cipher_suites(&hello);
    assert!(!offered.contains(&u16::from(pwd.suite())));
    assert!(offered.contains(&u16::from(cert.suite())));
    let extensions = hello_wire::hello_extension_types(&hello, true);
    assert!(!extensions.contains(&0x001d)); // pwd_protect.
    assert!(!extensions.contains(&0x001e)); // pwd_clear.

    let (mut ordinary, mut peer) = connect(
        client(&[pwd], &[Curve::P256], Some(credentials(USER, PASSWORD))),
        server(&[pwd], Some(pwd_config()), None),
    );
    hello_wire::give(&mut peer, &hello_wire::take_flight(&mut ordinary));
    peer.process_new_packets().unwrap();
    let peer_flight = hello_wire::take_flight(&mut peer);
    let config = client(
        &[pwd, cert],
        &[Curve::P256],
        Some(credentials(USER, PASSWORD)),
    );
    let mut forced = ClientConnection::new_with_identity(Arc::new(config), identity()).unwrap();
    let _ = hello_wire::take_flight(&mut forced);
    hello_wire::give(&mut forced, &peer_flight);
    assert_eq!(
        forced.process_new_packets().map(|_| ()),
        Err(Error::NoCertificatesPresented)
    );
    assert_eq!(
        hello_wire::fatal_alert(&hello_wire::take_flight(&mut forced)),
        Some(u8::from(AlertDescription::HandshakeFailure))
    );
}

/// Fails with the client's Finished, as for a wrong password.
fn assert_fails_at_finished(c: &mut ClientConnection, s: &mut ServerConnection) {
    let (client_res, server_res) = do_handshake_until_error(c, s);
    assert_eq!(server_res, Err(Error::DecryptError));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::BadRecordMac))
    );
    assert_eq!(s.pwd_username(), None);
}

#[test]
fn every_suite_on_every_curve() {
    let key = || ProtectionKey::from_secret_bytes(Curve::P256, &[0x11; 32]).unwrap();
    for suite in pwd_suites() {
        for curve in ALL_CURVES {
            for protect in [false, true] {
                let mut creds = credentials(USER, PASSWORD);
                let mut config = pwd_config();
                if protect {
                    creds = creds
                        .with_username_protection(Curve::P256, key().public_key())
                        .unwrap();
                    config = config.with_protection_key(key());
                }
                let (mut c, mut s) = connect(
                    client(&[suite], &[curve], Some(creds)),
                    server(&[suite], Some(config), None),
                );
                assert_eq!(s.pwd_username(), None);
                do_handshake(&mut c, &mut s)
                    .unwrap_or_else(|e| panic!("{suite:?} {curve:?} {protect}: {e}"));
                assert_eq!(c.negotiated_cipher_suite(), Some(suite));
                assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(s.pwd_username(), Some(USER));
                assert!(c.peer_certificates().is_none());
                exchange(&mut c, &mut s);
            }
        }
    }
}

/// The user name is still reported once the connection is in the kernel.
#[test]
fn a_kernel_connection_keeps_the_username() {
    let suite = pwd_suites()
        .into_iter()
        .find(|s| s.suite() == browntls_core::CipherSuite::TLS_ECCPWD_WITH_AES_128_GCM_SHA256)
        .unwrap();
    let creds = credentials(USER, PASSWORD);
    let mut config = server(&[suite], Some(pwd_config()), None);
    config.enable_secret_extraction = true;
    let (mut c, mut s) = connect(client(&[suite], &[Curve::P256], Some(creds)), config);
    do_handshake(&mut c, &mut s).unwrap();
    let (_, kernel) = s.dangerous_into_kernel_connection().unwrap();
    assert_eq!(kernel.pwd_username(), Some(USER));
}

#[test]
fn username_protection_on_p384_and_p521() {
    for curve in [Curve::P384, Curve::P521] {
        let mut secret = vec![0x22; curve.field_len()];
        secret[0] = 1;
        let key = ProtectionKey::from_secret_bytes(curve, &secret).unwrap();
        let creds = credentials(USER, PASSWORD)
            .with_username_protection(curve, key.public_key())
            .unwrap();
        let config = pwd_config().with_protection_key(key);
        let (mut c, mut s) = connect(
            client(&pwd_suites(), &[Curve::P256], Some(creds)),
            server(&pwd_suites(), Some(config), None),
        );
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(s.pwd_username(), Some(USER), "{curve:?}");
    }
}

#[test]
fn protected_names_without_the_key_are_unknown() {
    let key = ProtectionKey::from_secret_bytes(Curve::P256, &[0x11; 32]).unwrap();
    let other = ProtectionKey::from_secret_bytes(Curve::P256, &[0x33; 32]).unwrap();
    let creds = credentials(USER, PASSWORD)
        .with_username_protection(Curve::P256, key.public_key())
        .unwrap();
    // No key at all, then the wrong key: simulated as unknown users...
    for config in [pwd_config(), pwd_config().with_protection_key(other)] {
        let (mut c, mut s) = connect(
            client(&pwd_suites(), &[Curve::P256], Some(creds.clone())),
            server(&pwd_suites(), Some(config), None),
        );
        assert_fails_at_finished(&mut c, &mut s);
    }
    // ...or refused.
    let (mut c, mut s) = connect(
        client(&pwd_suites(), &[Curve::P256], Some(creds)),
        server(
            &pwd_suites(),
            Some(pwd_config().with_unknown_users(UnknownUsers::Reject)),
            None,
        ),
    );
    let (_, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        server_res,
        Err(Error::PeerIncompatible(PeerIncompatible::PwdUnknownUser))
    );
}

#[test]
fn username_is_hidden_until_the_handshake_completes() {
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, PASSWORD)),
        ),
        server(&pwd_suites(), Some(pwd_config()), None),
    );
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    assert!(s.is_handshaking());
    assert_eq!(s.pwd_username(), None);
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.pwd_username(), Some(USER));
}

#[test]
fn prepared_names_and_passwords_match() {
    // The client and the record both map U+3000 to a space.
    let store = Arc::new(Store(HashMap::from([(
        "fred flintstone".to_string(),
        PwdRecord::new("fred\u{3000}flintstone", "bar ney", b"salt").unwrap(),
    )])));
    let config = PwdServerConfig::new(store)
        .unwrap()
        .with_unknown_users(UnknownUsers::Reject);
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials("fred flintstone", "bar\u{2003}ney")),
        ),
        server(&pwd_suites(), Some(config), None),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.pwd_username(), Some("fred flintstone"));
}

#[test]
fn wrong_password_fails_at_finished() {
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, "wilma")),
        ),
        server(&pwd_suites(), Some(pwd_config()), None),
    );
    assert_fails_at_finished(&mut c, &mut s);
}

#[test]
fn unknown_users_fail_like_wrong_passwords() {
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P384],
            Some(credentials("mallory", PASSWORD)),
        ),
        server(&pwd_suites(), Some(pwd_config()), None),
    );
    assert_fails_at_finished(&mut c, &mut s);
}

#[test]
fn unknown_users_can_be_refused() {
    let config = pwd_config().with_unknown_users(UnknownUsers::Reject);
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials("mallory", PASSWORD)),
        ),
        server(&pwd_suites(), Some(config.clone()), None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        server_res,
        Err(Error::PeerIncompatible(PeerIncompatible::PwdUnknownUser))
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::UnknownPSKIdentity))
    );
    // Known users are unaffected.
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, PASSWORD)),
        ),
        server(&pwd_suites(), Some(config), None),
    );
    do_handshake(&mut c, &mut s).unwrap();
}

#[test]
fn server_picks_its_first_curve_the_client_lists() {
    let config = pwd_config()
        .with_curves(&[Curve::P521, Curve::P384])
        .unwrap();
    for (client_curves, ok) in [
        (&[Curve::P256, Curve::P384][..], true),
        (&ALL_CURVES[..], true),
        (&[Curve::P256][..], false),
    ] {
        let (mut c, mut s) = connect(
            client(
                &pwd_suites(),
                client_curves,
                Some(credentials(USER, PASSWORD)),
            ),
            server(&pwd_suites(), Some(config.clone()), None),
        );
        assert_eq!(
            do_handshake(&mut c, &mut s).is_ok(),
            ok,
            "{client_curves:?}"
        );
    }
}

#[test]
fn sessions_are_not_resumed() {
    let store = Arc::new(ClientSessionMemoryCache::new(8));
    let mut config = client(
        &pwd_suites(),
        &[Curve::P256],
        Some(credentials(USER, PASSWORD)),
    );
    config.resumption = Resumption::store(store);
    let config = Arc::new(config);
    let server = Arc::new(server(&pwd_suites(), Some(pwd_config()), None));
    for _ in 0..2 {
        let mut c = ClientConnection::new(config.clone(), server_name()).unwrap();
        let mut s = ServerConnection::new(server.clone()).unwrap();
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    }
}

#[test]
fn credentials_without_pwd_suites_change_nothing() {
    // TLS-PWD suites are offered only with credentials, and names are sent
    // only with TLS-PWD suites.
    let chain = chain();
    let mut with_pwd = ecdhe_suites();
    with_pwd.extend(pwd_suites());
    let creds = Some(credentials(USER, PASSWORD));
    for (suites, creds) in [(&with_pwd, None), (&ecdhe_suites(), creds)] {
        let (mut c, mut s) = connect(
            client(suites, &[Curve::P256], creds),
            server(&with_pwd, Some(pwd_config()), Some(chain)),
        );
        let hello = hello_wire::take_flight(&mut c);
        let offered = hello_wire::client_hello_cipher_suites(&hello);
        assert!(offered.iter().all(|s| !(0xc0b0..=0xc0b3).contains(s)));
        let types = hello_wire::hello_extension_types(&hello, true);
        assert!(types.iter().all(|t| !(29..=31).contains(t)));
        hello_wire::give(&mut s, &hello);
        s.process_new_packets().unwrap();
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(s.pwd_username(), None);
        assert!(c.peer_certificates().is_some());
    }
}

#[test]
fn server_without_pwd_never_selects_it() {
    let chain = chain();
    let mut suites = pwd_suites();
    suites.extend(ecdhe_suites());
    // A TLS-PWD-only client fails...
    let (mut c, mut s) = connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, PASSWORD)),
        ),
        server(&suites, None, Some(chain)),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
    // ...and a client with both gets ECDHE.
    let (mut c, mut s) = connect(
        client(&suites, &[Curve::P256], Some(credentials(USER, PASSWORD))),
        server(&suites, None, Some(chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert!(c.peer_certificates().is_some());
}

#[test]
fn server_with_both_prefers_pwd_by_client_order() {
    // TLS-PWD GCM suites are in the preferred tier: the client's order
    // decides.
    let chain = chain();
    let mut suites = pwd_suites();
    suites.extend(ecdhe_suites());
    let (mut c, mut s) = connect(
        client(&suites, &[Curve::P256], Some(credentials(USER, PASSWORD))),
        server(&suites, Some(pwd_config()), Some(chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_cipher_suite(), Some(pwd_suites()[0]));
    assert_eq!(s.pwd_username(), Some(USER));
    assert!(c.peer_certificates().is_none());
}

#[test]
fn pwd_only_server_refuses_other_clients() {
    let (mut c, mut s) = connect(
        client(&ecdhe_suites(), &[Curve::P256], None),
        server(&pwd_suites(), Some(pwd_config()), None),
    );
    let (_, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
}

#[test]
fn pwd_only_server_answers_a_tls13_capable_client_with_tls12() {
    let chain = chain();
    let mut suites = pwd_suites();
    suites.extend(
        prov::ALL_CIPHER_SUITES
            .iter()
            .filter(|s| s.tls13().is_some()),
    );
    let mut config = ClientConfig::builder_with_provider(provider_with(&suites, &[Curve::P256]))
        .with_protocol_versions(&[&version::TLS13, &version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.pwd = Some(credentials(USER, PASSWORD));
    let server = ServerConfig::builder_with_provider(provider_with(&suites, &ALL_CURVES))
        .with_protocol_versions(browntls_core::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_pwd_only(pwd_config());
    let (mut c, mut s) = connect(config, server);
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.protocol_version(),
        Some(browntls_core::ProtocolVersion::TLSv1_2)
    );
    assert_eq!(s.pwd_username(), Some(USER));
}

/// Runs `conn` until it needs input, appending what it sends to `out`.
/// Returns whether the handshake is done.
fn run_unbuffered<D: SideData>(
    conn: &mut UnbufferedConnectionCommon<D>,
    incoming: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<bool, Error> {
    loop {
        let status = conn.process_tls_records(incoming);
        let discard = status.discard;
        let done = match status.state? {
            ConnectionState::EncodeTlsData(mut e) => {
                let mut buf = vec![0u8; 1 << 16];
                let n = e.encode(&mut buf).unwrap();
                out.extend_from_slice(&buf[..n]);
                None
            }
            ConnectionState::TransmitTlsData(t) => {
                t.done();
                None
            }
            ConnectionState::BlockedHandshake => Some(false),
            ConnectionState::WriteTraffic(_) => Some(true),
            ConnectionState::ReadTraffic(_) => None,
            other => panic!("unexpected state {other:?}"),
        };
        incoming.drain(..discard);
        if let Some(done) = done {
            return Ok(done);
        }
    }
}

#[test]
fn unbuffered_connections_negotiate_pwd() {
    for (password, ok) in [(PASSWORD, true), ("wilma", false)] {
        let client = Arc::new(client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, password)),
        ));
        let server = Arc::new(server(&pwd_suites(), Some(pwd_config()), None));
        let mut c = UnbufferedClientConnection::new(client, server_name()).unwrap();
        let mut s = UnbufferedServerConnection::new(server).unwrap();
        let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
        let mut done = (false, false);
        let mut failed = false;
        for _ in 0..20 {
            let mut sent = Vec::new();
            done.0 = run_unbuffered(&mut c, &mut to_client, &mut sent).unwrap_or_else(|_| {
                failed = true;
                false
            });
            to_server.extend(sent);
            let mut sent = Vec::new();
            match run_unbuffered(&mut s, &mut to_server, &mut sent) {
                Ok(d) => done.1 = d,
                Err(e) => {
                    assert_eq!(e, Error::DecryptError);
                    failed = true;
                }
            }
            to_client.extend(sent);
            if failed || (done == (true, true) && to_client.is_empty() && to_server.is_empty()) {
                break;
            }
            if !done.1 {
                assert!(s.pwd_username().is_none());
            }
        }
        assert_eq!(done == (true, true), ok);
        assert_eq!(failed, !ok);
        assert_eq!(s.pwd_username(), ok.then_some(USER));
    }
}
