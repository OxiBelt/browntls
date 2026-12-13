//! SRP authentication for TLS 1.2 (RFC 5054), native provider only.
//!
//! * Plain SRP and SRP_RSA suites complete a handshake and carry data in
//!   every group; the server reports the authenticated user name only once
//!   the handshake is done.
//! * A wrong password fails at the client's Finished (`bad_record_mac`); an
//!   unknown user is simulated (the same failure, with a stable salt and
//!   the same messages) or refused with `unknown_psk_identity`.
//! * Nothing changes while SRP is not configured: no suite, no extension,
//!   and a server without SRP never selects an SRP suite.
//! * `wire`: hostile values on the wire (groups the client refuses, `B` or
//!   `A` outside `[1, N)`, a missing `srp` extension, a suite the
//!   client did not offer).
//! * `policy`: a missing `srp` extension leaves the other suites, TLS 1.3
//!   on either side, and no client certificate request under plain SRP.
//! * `combo`: SRP and the TLS 1.2 PSK suites on one configuration.
//! * `resume`: session IDs and tickets keep the user name, and a client
//!   never resumes another user's session; the unbuffered API.

#![cfg(all(feature = "native", feature = "tls12"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "providers/native.rs"]
mod prov;

mod common;

#[path = "srp_native/combo.rs"]
mod combo;
#[path = "srp_native/policy.rs"]
mod policy;
#[path = "srp_native/resume.rs"]
mod resume;
#[path = "srp_native/wire.rs"]
mod wire;

use std::collections::HashMap;
use std::sync::Arc;

use browntls_core::crypto::CryptoProvider;
use browntls_core::srp::{
    Group, SimulatedUsers, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore,
    UnknownUsers,
};
use browntls_core::{
    AlertDescription, CipherSuite, ClientConfig, ClientConnection, Error, HandshakeKind,
    PeerIncompatible, ServerConfig, ServerConnection, SupportedCipherSuite, version,
};
use common::*;

pub(crate) const USER: &str = "alice";
pub(crate) const PASSWORD: &str = "password123";

/// The SRP suites without a certificate.
pub(crate) fn plain_suites() -> Vec<SupportedCipherSuite> {
    prov::cipher_suite::ALL_SRP_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| !format!("{:?}", s.suite()).contains("_RSA_"))
        .collect()
}

/// The SRP suites signed with an RSA certificate.
pub(crate) fn rsa_suites() -> Vec<SupportedCipherSuite> {
    prov::cipher_suite::ALL_SRP_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| format!("{:?}", s.suite()).contains("_RSA_"))
        .collect()
}

/// The provider's own TLS 1.2 ECDHE suites.
pub(crate) fn ecdhe_suites() -> Vec<SupportedCipherSuite> {
    prov::ALL_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|s| s.tls13().is_none())
        .collect()
}

pub(crate) fn provider_with(suites: &[SupportedCipherSuite]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: suites.to_vec(),
        ..prov::default_provider()
    })
}

/// A verifier store over a map.
#[derive(Debug, Default)]
pub(crate) struct Store(HashMap<String, SrpVerifier>);

impl Store {
    pub(crate) fn with(group: Group, users: &[(&str, &str)]) -> Arc<Self> {
        let mut map = HashMap::new();
        for (user, password) in users {
            let verifier = SrpVerifier::generate(group, user, password).unwrap();
            map.insert(user.to_string(), verifier);
        }
        Arc::new(Self(map))
    }
}

impl SrpVerifierStore for Store {
    fn lookup(&self, username: &str) -> Option<SrpVerifier> {
        self.0.get(username).cloned()
    }
}

/// The `srp` configuration of a server knowing `alice` in `group`, with a
/// fixed simulation seed.
pub(crate) fn srp_config(group: Group) -> SrpServerConfig {
    let simulated = SimulatedUsers::new([9; 32], group, 16).unwrap();
    SrpServerConfig::new(Store::with(group, &[(USER, PASSWORD)]))
        .unwrap()
        .with_unknown_users(UnknownUsers::Simulate(simulated))
}

/// A TLS 1.2 client with `suites` and, if given, credentials; it trusts
/// `chain` for the suites that need a certificate.
pub(crate) fn client(
    chain: &Chain,
    suites: &[SupportedCipherSuite],
    creds: Option<(&str, &str)>,
) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider_with(suites))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(chain))
        .with_no_client_auth();
    config.srp = creds.map(|(user, password)| SrpCredentials::new(user, password).unwrap());
    config
}

/// A TLS 1.2 server with `suites`, `srp` and, if given, a certificate.
pub(crate) fn server(
    suites: &[SupportedCipherSuite],
    srp: Option<SrpServerConfig>,
    chain: Option<&Chain>,
) -> ServerConfig {
    let builder = ServerConfig::builder_with_provider(provider_with(suites))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth();
    match chain {
        Some(chain) => {
            let mut config = builder
                .with_single_cert(chain.cert_chain(), chain.private_key())
                .unwrap();
            config.srp = srp;
            config
        }
        None => builder.with_srp_only(srp.unwrap()),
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

pub(crate) fn exchange(client: &mut ClientConnection, server: &mut ServerConnection) {
    let data: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
    assert_eq!(send_and_receive(client, server, &data), data);
    assert_eq!(send_and_receive(server, client, &data), data);
}

#[test]
fn explicit_identity_excludes_plain_srp() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::{ClientServerIdentity, ReferenceIdentifier, ServiceIdentity};

    let chain = server_chain(KeyType::EcdsaP256);
    let plain = plain_suites()[0];
    let identity = || {
        ClientServerIdentity::new(
            server_name(),
            ServiceIdentity::new(vec![ReferenceIdentifier::Dns(
                DnsName::try_from("localhost").unwrap(),
            )])
            .unwrap(),
        )
    };
    let config = client(&chain, &[plain], Some((USER, PASSWORD)));
    assert!(matches!(
        ClientConnection::new_with_identity(Arc::new(config), identity()),
        Err(Error::NoCertificateAuthenticatedCipherSuites)
    ));

    let cert = ecdhe_suites()[0];
    let config = client(&chain, &[plain, cert], Some((USER, PASSWORD)));
    let mut connection = ClientConnection::new_with_identity(Arc::new(config), identity()).unwrap();
    let hello = hello_wire::take_flight(&mut connection);
    let offered = hello_wire::client_hello_cipher_suites(&hello);
    assert!(!offered.contains(&u16::from(plain.suite())));
    assert!(offered.contains(&u16::from(cert.suite())));
    assert!(!hello_wire::hello_extension_types(&hello, true).contains(&12)); // SRP user name.

    let (mut ordinary, mut peer) = connect(
        client(&chain, &[plain], Some((USER, PASSWORD))),
        server(&[plain], Some(srp_config(Group::Srp2048)), None),
    );
    hello_wire::give(&mut peer, &hello_wire::take_flight(&mut ordinary));
    peer.process_new_packets().unwrap();
    let peer_flight = hello_wire::take_flight(&mut peer);
    let config = client(&chain, &[plain, cert], Some((USER, PASSWORD)));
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

#[test]
fn explicit_identity_allows_certificate_backed_srp() {
    use browntls_core::pki_types::DnsName;
    use browntls_core::{
        ClientServerIdentity, ReferenceIdentifier, RootCertStore, ServiceIdentity,
    };

    let chain = server_chain(KeyType::Rsa2048);
    let suite = rsa_suites()[0];
    let mut roots = RootCertStore::empty();
    roots.add(chain.ca.clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider_with(&[suite]))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.srp = Some(SrpCredentials::new(USER, PASSWORD).unwrap());
    let identity = ClientServerIdentity::new(
        server_name(),
        ServiceIdentity::new(vec![ReferenceIdentifier::Dns(
            DnsName::try_from("localhost").unwrap(),
        )])
        .unwrap(),
    );
    let mut client = ClientConnection::new_with_identity(Arc::new(config), identity).unwrap();
    let mut server = ServerConnection::new(Arc::new(server(
        &[suite],
        Some(srp_config(Group::Srp2048)),
        Some(&chain),
    )))
    .unwrap();
    do_handshake(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_cipher_suite(), Some(suite));
    assert!(client.peer_certificates().is_some());
    assert_eq!(
        client.matched_service_identity(),
        Some(&ReferenceIdentifier::Dns(
            DnsName::try_from("localhost").unwrap()
        ))
    );
}

#[test]
fn plain_srp_handshakes_in_every_group() {
    let chain = server_chain(KeyType::EcdsaP256);
    for group in Group::ALL {
        for suite in plain_suites() {
            let (mut c, mut s) = connect(
                client(&chain, &[suite], Some((USER, PASSWORD))),
                server(&[suite], Some(srp_config(group)), None),
            );
            assert_eq!(s.srp_username(), None);
            do_handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{group:?} {suite:?}: {e}"));
            assert_eq!(c.negotiated_cipher_suite(), Some(suite));
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(s.srp_username(), Some(USER));
            assert!(c.peer_certificates().is_none());
            exchange(&mut c, &mut s);
        }
    }
}

#[test]
fn username_is_hidden_until_the_handshake_completes() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    // ClientHello in, ServerHello to ServerHelloDone out.
    transfer(&mut c, &mut s);
    s.process_new_packets().unwrap();
    assert!(s.is_handshaking());
    assert_eq!(s.srp_username(), None);
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.srp_username(), Some(USER));
}

#[test]
fn prepared_names_and_passwords_match() {
    // The client and the verifier both map U+00A0 to a space and drop
    // U+00AD (RFC 4013 §2.1).
    let chain = server_chain(KeyType::EcdsaP256);
    let srp = SrpServerConfig::new(Store::with(Group::Srp2048, &[("al ice", "pass word")]))
        .unwrap()
        .with_unknown_users(UnknownUsers::Reject);
    let (mut c, mut s) = connect(
        client(
            &chain,
            &plain_suites(),
            Some(("al\u{a0}ice", "pass\u{ad} word")),
        ),
        server(&plain_suites(), Some(srp), None),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.srp_username(), Some("al ice"));
}

#[test]
fn srp_rsa_signs_with_an_rsa_certificate() {
    let chain = server_chain(KeyType::Rsa2048);
    for suite in rsa_suites() {
        let (mut c, mut s) = connect(
            client(&chain, &[suite], Some((USER, PASSWORD))),
            server(&[suite], Some(srp_config(Group::Srp3072)), Some(&chain)),
        );
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.negotiated_cipher_suite(), Some(suite));
        assert_eq!(c.peer_certificates().unwrap(), &chain.cert_chain()[..]);
        assert_eq!(s.srp_username(), Some(USER));
        exchange(&mut c, &mut s);
    }

    // With every SRP suite, the client's first (SRP_RSA) is chosen.
    let all = prov::cipher_suite::ALL_SRP_CIPHER_SUITES;
    let (mut c, mut s) = connect(
        client(&chain, all, Some((USER, PASSWORD))),
        server(all, Some(srp_config(Group::Srp2048)), Some(&chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_cipher_suite(), Some(all[0]));
}

#[test]
fn srp_rsa_needs_an_rsa_certificate() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client(&chain, &rsa_suites(), Some((USER, PASSWORD))),
        server(
            &rsa_suites(),
            Some(srp_config(Group::Srp2048)),
            Some(&chain),
        ),
    );
    let (_, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());

    // A plain suite still serves the same client.
    let all = prov::cipher_suite::ALL_SRP_CIPHER_SUITES;
    let (mut c, mut s) = connect(
        client(&chain, all, Some((USER, PASSWORD))),
        server(all, Some(srp_config(Group::Srp2048)), Some(&chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS_SRP_SHA_WITH_AES_256_CBC_SHA
    );
}

#[test]
fn wrong_password_fails_at_finished() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, "wrong"))),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(server_res, Err(Error::DecryptError));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::BadRecordMac))
    );
    assert_eq!(s.srp_username(), None);
}

#[test]
fn unknown_users_fail_like_wrong_passwords() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some(("mallory", PASSWORD))),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(server_res, Err(Error::DecryptError));
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::BadRecordMac))
    );
    assert_eq!(s.srp_username(), None);
}

#[test]
fn unknown_users_can_be_refused() {
    let chain = server_chain(KeyType::EcdsaP256);
    let srp = srp_config(Group::Srp2048).with_unknown_users(UnknownUsers::Reject);
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some(("mallory", PASSWORD))),
        server(&plain_suites(), Some(srp.clone()), None),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        server_res,
        Err(Error::PeerIncompatible(PeerIncompatible::SrpUnknownUser))
    );
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::UnknownPSKIdentity))
    );

    // Known users are unaffected.
    let (mut c, mut s) = connect(
        client(&chain, &plain_suites(), Some((USER, PASSWORD))),
        server(&plain_suites(), Some(srp), None),
    );
    do_handshake(&mut c, &mut s).unwrap();
}

#[test]
fn credentials_without_srp_suites_change_nothing() {
    // SRP suites are offered only with credentials, and credentials are
    // sent only with SRP suites.
    let chain = server_chain(KeyType::EcdsaP256);
    let mut with_srp = ecdhe_suites();
    with_srp.extend(prov::cipher_suite::ALL_SRP_CIPHER_SUITES);
    for (suites, creds) in [(&with_srp, None), (&ecdhe_suites(), Some((USER, PASSWORD)))] {
        let (mut c, mut s) = connect(
            client(&chain, suites, creds),
            server(&with_srp, Some(srp_config(Group::Srp2048)), Some(&chain)),
        );
        let hello = hello_wire::take_flight(&mut c);
        let offered = hello_wire::client_hello_cipher_suites(&hello);
        assert!(offered.iter().all(|s| !(0xc01a..=0xc022).contains(s)));
        assert!(!hello_wire::hello_extension_types(&hello, true).contains(&0x000c));
        hello_wire::give(&mut s, &hello);
        s.process_new_packets().unwrap();
        do_handshake(&mut c, &mut s).unwrap();
        assert_eq!(s.srp_username(), None);
        assert!(!format!("{:?}", c.negotiated_cipher_suite().unwrap()).contains("SRP"));
    }
}

#[test]
fn srp_suites_are_the_non_preferred_tier() {
    // A server with a certificate prefers any shared AEAD ECDHE suite.
    let chain = server_chain(KeyType::Rsa2048);
    let mut suites = prov::cipher_suite::ALL_SRP_CIPHER_SUITES.to_vec();
    suites.extend(ecdhe_suites());
    let (mut c, mut s) = connect(
        client(&chain, &suites, Some((USER, PASSWORD))),
        server(&suites, Some(srp_config(Group::Srp2048)), Some(&chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert!(!format!("{:?}", c.negotiated_cipher_suite().unwrap()).contains("SRP"));
    assert_eq!(s.srp_username(), None);
}

#[test]
fn server_without_srp_never_selects_it() {
    let chain = server_chain(KeyType::Rsa2048);
    let mut suites = prov::cipher_suite::ALL_SRP_CIPHER_SUITES.to_vec();
    suites.extend(ecdhe_suites());
    // An SRP-only client fails...
    let (mut c, mut s) = connect(
        client(&chain, &rsa_suites(), Some((USER, PASSWORD))),
        server(&suites, None, Some(&chain)),
    );
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    );
    // ...and a client with both gets ECDHE.
    let (mut c, mut s) = connect(
        client(&chain, &suites, Some((USER, PASSWORD))),
        server(&suites, None, Some(&chain)),
    );
    do_handshake(&mut c, &mut s).unwrap();
    assert!(!format!("{:?}", c.negotiated_cipher_suite().unwrap()).contains("SRP"));
}

#[test]
fn srp_only_server_refuses_other_clients() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut c, mut s) = connect(
        client(&chain, &ecdhe_suites(), None),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    let (_, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
}

#[test]
fn credentials_are_prepared_and_checked() {
    assert!(SrpCredentials::new("", "pw").is_err());
    assert!(SrpCredentials::new("\u{ad}", "pw").is_err());
    assert!(SrpCredentials::new(&"a".repeat(256), "pw").is_err());
    assert!(SrpCredentials::new(&"a".repeat(255), "pw").is_ok());
    assert!(SrpCredentials::new("user", "bell\u{7}").is_err());
    let creds = SrpCredentials::new("us\u{2003}er", "secret").unwrap();
    assert_eq!(creds.username(), "us er");
    assert!(!format!("{creds:?}").contains("secret"));

    let v = SrpVerifier::new(Group::Srp2048, USER, PASSWORD, b"salt").unwrap();
    assert_eq!(v.group(), Group::Srp2048);
    assert_eq!(v.salt(), b"salt");
    assert_eq!(v.verifier().len(), 256);
    assert!(SrpVerifier::new(Group::Srp2048, USER, PASSWORD, b"").is_err());
    assert!(SrpVerifier::new(Group::Srp2048, USER, PASSWORD, &[0; 256]).is_err());
    let again =
        SrpVerifier::from_parts(Group::Srp2048, v.salt().to_vec(), v.verifier().to_vec()).unwrap();
    assert_eq!(again.verifier(), v.verifier());
    assert!(SrpVerifier::from_parts(Group::Srp2048, vec![1], vec![1; 257]).is_err());
    assert!(SrpVerifier::from_parts(Group::Srp2048, vec![1], vec![]).is_err());
    let generated = SrpVerifier::generate(Group::Srp3072, USER, PASSWORD).unwrap();
    assert_eq!(generated.salt().len(), browntls_core::srp::DEFAULT_SALT_LEN);
    assert_eq!(generated.verifier().len(), 384);
    assert!(!format!("{generated:?}").contains("verifier: ["));

    assert!(SimulatedUsers::new([0; 32], Group::Srp2048, 0).is_err());
    assert!(SimulatedUsers::new([0; 32], Group::Srp2048, 256).is_err());
    assert!(SimulatedUsers::new([0; 32], Group::Srp2048, 255).is_ok());
}

/// A plain SRP server sends no Certificate (RFC 5054 §2.7), so it cannot
/// agree on supplemental data (RFC 4680): a ServerHello that selects a
/// plain SRP suite and answers user_mapping is refused as unsolicited.
#[test]
fn plain_srp_refuses_a_user_mapping_answer() {
    use browntls_core::PeerMisbehaved;
    use browntls_core::supplemental::UpnDomainHint;
    use common::hello_wire::{add_hello_extension, fatal_alert, give, take_flight};
    let chain = server_chain(KeyType::EcdsaP256);
    let client_chain = client_chain(KeyType::EcdsaP256);
    let mut client_config = ClientConfig::builder_with_provider(provider_with(&plain_suites()))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(PinnedServerVerifier::new(&chain))
        .with_client_auth_cert(client_chain.cert_chain(), client_chain.private_key())
        .unwrap();
    client_config.srp = Some(SrpCredentials::new(USER, PASSWORD).unwrap());
    client_config.user_mapping_hint = Some(UpnDomainHint::new(None, Some("corp.example")).unwrap());
    let (mut c, mut s) = connect(
        client_config,
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    );
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    let mut flight = take_flight(&mut s);
    add_hello_extension(&mut flight, false, 6, &[1, 64]);
    give(&mut c, &flight);
    assert_eq!(
        c.process_new_packets().unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut c)),
        Some(u8::from(AlertDescription::UnsupportedExtension))
    );
}
