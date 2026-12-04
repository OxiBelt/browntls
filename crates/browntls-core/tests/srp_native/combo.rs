//! SRP (RFC 5054) and the TLS 1.2 PSK suites (RFC 4279) on one
//! configuration: the suite choice keeps the guarantees of both, with or
//! without a certificate, `require_external_psk`, groups or signature
//! algorithms.

use browntls_core::PeerIncompatible;
use browntls_core::psk::Tls12Psk;
use browntls_core::srp::Group;

use super::*;
use crate::common::hello_wire::{give, remove_hello_extension, take_flight};

fn psk_key() -> Arc<Tls12Psk> {
    Arc::new(Tls12Psk::new(b"client-1".to_vec(), vec![0x5a; 48]).unwrap())
}

fn psk_suites() -> Vec<SupportedCipherSuite> {
    prov::TLS12_PSK_CIPHER_SUITES.to_vec()
}

fn plain_psk_suites() -> Vec<SupportedCipherSuite> {
    psk_suites()
        .into_iter()
        .filter(|s| !format!("{:?}", s.suite()).contains("ECDHE"))
        .collect()
}

fn all() -> Vec<SupportedCipherSuite> {
    let mut v = rsa_suites();
    v.extend(plain_suites());
    v.extend(psk_suites());
    v.extend(ecdhe_suites());
    v
}

fn server_hello_suite(flight: &[u8]) -> u16 {
    let sid = 5 + 4 + 2 + 32;
    let at = sid + 1 + usize::from(flight[sid]);
    u16::from_be_bytes([flight[at], flight[at + 1]])
}

fn full_server(chain: &Chain, suites: &[SupportedCipherSuite]) -> ServerConfig {
    let mut s = server(suites, Some(srp_config(Group::Srp2048)), Some(chain));
    s.tls12_psks = Some(Arc::new(vec![psk_key()]));
    s
}

fn full_client(chain: &Chain, suites: &[SupportedCipherSuite]) -> ClientConfig {
    let mut c = client(chain, suites, Some((USER, PASSWORD)));
    c.tls12_psks = vec![psk_key()];
    c
}

#[test]
fn combo_both_on_cert_server() {
    let chain = server_chain(KeyType::Rsa2048);
    let (mut c, mut s) = connect(full_client(&chain, &all()), full_server(&chain, &all()));
    do_handshake(&mut c, &mut s).unwrap();
    // A forward-secret suite wins over the `PSK` ones.
    let chosen = c.negotiated_cipher_suite().unwrap();
    assert!(!chosen.suite().lacks_forward_secrecy(), "{chosen:?}");
    exchange(&mut c, &mut s);

    // Client with SRP and PSK suites only, both creds.
    let mut suites = plain_suites();
    suites.extend(psk_suites());
    suites.extend(rsa_suites());
    let (mut c, mut s) = connect(full_client(&chain, &suites), full_server(&chain, &all()));
    do_handshake(&mut c, &mut s).unwrap();
    let chosen = c.negotiated_cipher_suite().unwrap();
    assert!(!chosen.suite().lacks_forward_secrecy(), "{chosen:?}");
    exchange(&mut c, &mut s);
}

#[test]
fn combo_server_require_external_psk() {
    let chain = server_chain(KeyType::Rsa2048);
    let mut server_cfg = full_server(&chain, &all());
    server_cfg.require_external_psk = true;
    // Client with SRP only: refused.
    let (mut c, mut s) = connect(
        client(&chain, &all(), Some((USER, PASSWORD))),
        server_cfg.clone(),
    );
    let (_, sr) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        sr.unwrap_err(),
        Error::PeerIncompatible(PeerIncompatible::ExternalPskRequired)
    );
    // SRP first in the client's order, both creds: PSK chosen.
    let mut suites = plain_suites();
    suites.extend(rsa_suites());
    suites.extend(psk_suites());
    let (mut c, mut s) = connect(full_client(&chain, &suites), server_cfg);
    do_handshake(&mut c, &mut s).unwrap();
    let chosen = c.negotiated_cipher_suite().unwrap();
    assert!(psk_suites().contains(&chosen), "{chosen:?}");
    assert_eq!(s.srp_username(), None);
}

#[test]
fn combo_client_require_external_psk() {
    let chain = server_chain(KeyType::Rsa2048);
    let mut cc = full_client(&chain, &all());
    cc.require_external_psk = true;
    let (mut c, mut s) = connect(cc, full_server(&chain, &all()));
    let hello = take_flight(&mut c);
    let mut h2 = hello.clone();
    assert!(
        !remove_hello_extension(&mut h2, true, 0x000c),
        "srp ext sent"
    );
    give(&mut s, &hello);
    do_handshake(&mut c, &mut s).unwrap();
    let chosen = c.negotiated_cipher_suite().unwrap();
    assert!(psk_suites().contains(&chosen), "{chosen:?}");
}

#[test]
fn combo_no_groups_no_sigalgs() {
    let chain = server_chain(KeyType::Rsa2048);
    // No supported_groups: only plain PSK or an SRP suite.
    for (strip_sigalgs, order) in [(false, 0), (true, 0), (false, 1), (true, 1)] {
        let mut suites = if order == 0 {
            psk_suites()
        } else {
            ecdhe_suites()
        };
        suites.extend(rsa_suites());
        suites.extend(plain_suites());
        suites.extend(if order == 0 {
            ecdhe_suites()
        } else {
            psk_suites()
        });
        let (mut c, mut s) = connect(full_client(&chain, &suites), full_server(&chain, &all()));
        let mut hello = take_flight(&mut c);
        assert!(remove_hello_extension(&mut hello, true, 0x000a));
        if strip_sigalgs {
            assert!(remove_hello_extension(&mut hello, true, 0x000d));
        }
        give(&mut s, &hello);
        s.process_new_packets().unwrap();
        let chosen = server_hello_suite(&take_flight(&mut s));
        let ok: Vec<u16> = plain_psk_suites()
            .iter()
            .chain(plain_suites().iter())
            .chain(if strip_sigalgs { vec![] } else { rsa_suites() }.iter())
            .map(|s| u16::from(s.suite()))
            .collect();
        assert!(ok.contains(&chosen), "{chosen:#06x}");
    }
}

#[test]
fn combo_psk_only_server_with_srp_and_mandatory_client_auth() {
    let chain = server_chain(KeyType::Rsa2048);
    let cchain = client_chain(KeyType::EcdsaP256);
    let mk = |suites: &[SupportedCipherSuite]| {
        let mut cfg = ServerConfig::builder_with_provider(provider_with(suites))
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_client_cert_verifier(PinnedClientVerifier::new(&cchain, true))
            .with_tls12_psks_only(Arc::new(vec![psk_key()]));
        cfg.srp = Some(srp_config(Group::Srp2048));
        cfg
    };
    // Plain SRP and PSK offered: plain SRP is barred by mandatory auth.
    let mut suites = plain_suites();
    suites.extend(plain_psk_suites());
    let (mut c, mut s) = connect(full_client(&chain, &suites), mk(&all()));
    do_handshake(&mut c, &mut s).unwrap();
    let chosen = c.negotiated_cipher_suite().unwrap();
    assert!(psk_suites().contains(&chosen), "{chosen:?}");
    // Only SRP_RSA offered: no certificate, must fail.
    let (mut c, mut s) = connect(full_client(&chain, &rsa_suites()), mk(&all()));
    let (_, sr) = do_handshake_until_error(&mut c, &mut s);
    assert!(sr.is_err());
    // Only plain SRP offered, mandatory auth: must fail.
    let (mut c, mut s) = connect(full_client(&chain, &plain_suites()), mk(&all()));
    let (_, sr) = do_handshake_until_error(&mut c, &mut s);
    assert!(sr.is_err());
}

#[test]
fn combo_certless_srp_plus_psk_ecdhe_client() {
    // No-certificate server with SRP and PSK; a certificate-only client.
    let chain = server_chain(KeyType::Rsa2048);
    let mut cfg = ServerConfig::builder_with_provider(provider_with(&all()))
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_tls12_psks_only(Arc::new(vec![psk_key()]));
    cfg.srp = Some(srp_config(Group::Srp2048));
    let (mut c, mut s) = connect(client(&chain, &ecdhe_suites(), None), cfg.clone());
    let (_, sr) = do_handshake_until_error(&mut c, &mut s);
    assert!(sr.is_err());
    // Plain SRP client against it: succeeds.
    let (mut c, mut s) = connect(client(&chain, &plain_suites(), Some((USER, PASSWORD))), cfg);
    do_handshake(&mut c, &mut s).unwrap();
    assert!(c.peer_certificates().is_none());
    assert_eq!(s.srp_username(), Some(USER));
}
