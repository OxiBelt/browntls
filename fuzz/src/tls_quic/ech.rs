//! The ECH operation of the `tls_quic` target: Encrypted Client Hello
//! (RFC 9849) over QUIC-TLS (RFC 9001) on the native provider, the only one
//! with HPKE.
//!
//! The input chooses the client's mode (a real offer with the server's
//! configuration, a real offer with a stale configuration, GREASE or none),
//! whether the server has ECH keys, an optional single server key exchange
//! group (a HelloRetryRequest when the client's first key share is not in
//! it), the transport parameters, how the CRYPTO data travels and is
//! damaged, and whether the server runs in split mode (see [`split`]).
//!
//! Checked for undamaged runs: an accepted offer completes with both sides
//! reporting `Accepted` and the server answering the hidden name, with the
//! keys and exporters of [`check_agreement`]; a rejected offer (a stale
//! configuration, or a server without keys) fails the client with
//! `RejectedEch` carrying the server's retry configurations (none from a
//! server without keys) and an `ech_required` alert, CRYPTO_ERROR 0x179,
//! before the client derives 1-RTT keys or writes a Handshake flight; GREASE
//! and no offer complete as ordinary handshakes. A damaged run may fail in
//! any way but a panic.

use std::sync::{Arc, OnceLock};

use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::crypto::{CryptoProvider, SupportedKxGroup};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use browntls_core::quic::{self, Connection, KeyChange, Version};
use browntls_core::{
    AlertDescription, ClientConfig, Error, HandshakeKind, RootCertStore, ServerConfig, version,
};

use super::{Delivery, End, HANDSHAKE, ONE_RTT, check_agreement, drive};
use crate::input::{Input, put_field, put_short_field};

mod split;

/// The name the client hides, and the outer ClientHello's public name.
const SECRET: &str = "secret.example";
const PUBLIC: &str = "public.example";

/// The ALPN protocol both sides use.
const ALPN: &[u8] = b"h3";

/// The client's ECH mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// A real offer with the server's current configuration.
    Offer,
    /// A real offer with a configuration the server no longer holds.
    Stale,
    Grease,
    None,
}

const MODES: [Mode; 4] = [Mode::Offer, Mode::Stale, Mode::Grease, Mode::None];

/// Certificates for both names and the ECH configurations, made once per
/// process (HPKE key generation is costly).
struct Fixture {
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    current: Arc<EchServerConfig>,
    stale: Arc<EchServerConfig>,
    grease: EchGreaseConfig,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec![PUBLIC.to_string(), SECRET.to_string()])
                .expect("params");
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).expect("certificate");
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_cert.der().to_vec()))
            .expect("root");
        let server_config = |config_id| {
            let key = EchServerKey::generate(config_id, PUBLIC, 32, ALL_SUPPORTED_SUITES)
                .expect("ECH key");
            Arc::new(EchServerConfig::new(vec![key]).expect("ECH server configuration"))
        };
        Fixture {
            roots: Arc::new(roots),
            chain: vec![CertificateDer::from(cert.der().to_vec())],
            key: key.serialize_der(),
            current: server_config(1),
            stale: server_config(2),
            grease: EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128)
                .expect("GREASE configuration"),
        }
    })
}

fn server_config(provider: CryptoProvider, group: Option<usize>, keys: bool) -> ServerConfig {
    let fixture = fixture();
    let mut provider = provider;
    if let Some(group) = group {
        let groups: Vec<&'static dyn SupportedKxGroup> = provider.kx_groups.clone();
        provider.kx_groups = vec![groups[group % groups.len()]];
    }
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(
            fixture.chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fixture.key.clone())),
        )
        .expect("server certificate");
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.ech = keys.then(|| fixture.current.clone());
    config
}

fn client_config(provider: CryptoProvider, mode: Mode) -> Arc<ClientConfig> {
    let fixture = fixture();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13])
        .expect("client versions")
        .with_root_certificates(fixture.roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    let enable = |server: &EchServerConfig| {
        EchMode::Enable(
            EchConfig::new(server.ech_config_list(), ALL_SUPPORTED_SUITES)
                .expect("ECH configuration"),
        )
    };
    config.ech_mode = match mode {
        Mode::Offer => Some(enable(&fixture.current)),
        Mode::Stale => Some(enable(&fixture.stale)),
        Mode::Grease => Some(EchMode::Grease(fixture.grease.clone())),
        Mode::None => None,
    };
    Arc::new(config)
}

/// Runs one ECH handshake. Returns the client's final ECH status and
/// whether a HelloRetryRequest was needed, for an undamaged run (`None`
/// for a damaged one).
pub(super) fn ech(input: &mut Input) -> Option<(EchStatus, bool)> {
    let fixture = fixture();
    let mode = *input.pick(&MODES);
    let flags = input.byte();
    let keys = flags & 1 != 0;
    let group = match input.byte() {
        0..=127 => None,
        n => Some(usize::from(n)),
    };
    let client_params = input.short_field().to_vec();
    let server_params = input.short_field().to_vec();
    let damage = match input.byte() {
        0 => None,
        transfer => Some((
            usize::from(transfer % 16),
            usize::from(input.u16()),
            input.byte(),
        )),
    };

    let provider = crate::native_provider();
    let client_config = client_config(provider.clone(), mode);
    let delivery = Delivery {
        input: Input::new(input.field()),
        transfers: 0,
        damage,
        damaged: false,
    };
    if flags & 2 != 0 {
        let split = split::Split::new(
            client_config,
            server_config(provider.clone(), group, false),
            server_config(provider, group, true),
            &client_params,
            &server_params,
            flags,
        );
        return split.run(mode, delivery, input);
    }
    let client = quic::ClientConnection::new(
        client_config,
        Version::V1,
        ServerName::try_from(SECRET).expect("name"),
        client_params.clone(),
    )
    .expect("QUIC client with ECH");
    let offered = matches!(mode, Mode::Offer | Mode::Stale);
    assert_eq!(
        client.ech_status(),
        match mode {
            Mode::Offer | Mode::Stale => EchStatus::Offered,
            Mode::Grease => EchStatus::Grease,
            Mode::None => EchStatus::NotOffered,
        }
    );
    let server = quic::ServerConnection::new(
        Arc::new(server_config(provider, group, keys)),
        Version::V1,
        server_params.clone(),
    )
    .expect("QUIC server with ECH");

    let mut delivery = delivery;
    let mut c = End::new(Connection::Client(client));
    let mut s = End::new(Connection::Server(server));
    let result = drive(&mut c, &mut s, &mut delivery);
    let (Connection::Client(client), Connection::Server(server)) = (&c.conn, &s.conn) else {
        unreachable!()
    };
    if delivery.damaged {
        let _ = (client.ech_status(), server.ech_status(), server.alert());
        if let Some(alert) = client.alert() {
            assert!(quic::alert_from_crypto_error(quic::crypto_error_code(alert)).is_some());
        }
        return None;
    }

    // What the server makes of the offer: GREASE and a stale configuration
    // do not decrypt; a server without keys ignores the extension.
    let server_status = match mode {
        Mode::None => EchStatus::NotOffered,
        _ if !keys => EchStatus::NotOffered,
        Mode::Offer => EchStatus::Accepted,
        Mode::Stale | Mode::Grease => EchStatus::Rejected,
    };
    let hrr = match c.initial_flights {
        1 => false,
        2 => true,
        n => panic!("{n} ClientHellos"),
    };

    if offered && server_status != EchStatus::Accepted {
        let error = match result {
            Ok(()) => panic!("a rejected ECH offer completed ({mode:?}, keys {keys})"),
            Err(error) => error,
        };
        let Error::RejectedEch(rejected) = error else {
            panic!("a rejected ECH offer failed with {error:?} ({mode:?}, keys {keys})");
        };
        // RFC 9849 §6.1.6: the retry configurations of a server with keys;
        // a server without keys sends none.
        let retry = keys.then(|| fixture.current.ech_config_list());
        assert_eq!(rejected.retry_configs(), retry);
        assert_eq!(rejected.can_retry(), keys);
        assert_eq!(client.ech_status(), EchStatus::Rejected);
        assert_eq!(server.ech_status(), server_status);
        // RFC 9001 §4.8: CRYPTO_ERROR 0x100 + ech_required (121).
        let alert = client.alert().expect("ech_required");
        assert_eq!(alert, AlertDescription::EncryptedClientHelloRequired);
        assert_eq!(quic::crypto_error_code(alert), 0x0179);
        // The server authenticated as the public name and waits for a
        // Finished that never comes.
        assert!(server.alert().is_none());
        assert_eq!(server.server_name(), Some(PUBLIC));
        assert!(server.is_handshaking());
        // The client stopped before its own flight: no 1-RTT keys, and at
        // most the Handshake keys (for the CONNECTION_CLOSE) are still due,
        // with no bytes.
        assert!(c.keys[ONE_RTT].is_none() && c.next.is_none());
        assert!(c.keys[HANDSHAKE].is_none());
        let mut rest = Vec::new();
        let mut changes = 0;
        while let Some(change) = c.conn.write_hs(&mut rest) {
            assert!(
                matches!(change, KeyChange::Handshake { .. }),
                "1-RTT keys after a rejected ECH offer"
            );
            changes += 1;
            assert_eq!(changes, 1, "Handshake keys twice");
        }
        assert!(rest.is_empty(), "a flight after a rejected ECH offer");
        return Some((EchStatus::Rejected, hrr));
    }

    if let Err(error) = result {
        panic!("ECH handshake over QUIC failed: {error:?} ({mode:?}, keys {keys})");
    }
    let client_status = match mode {
        Mode::Offer => EchStatus::Accepted,
        Mode::Grease => EchStatus::Grease,
        _ => EchStatus::NotOffered,
    };
    assert_eq!(client.ech_status(), client_status);
    assert_eq!(server.ech_status(), server_status);
    // An accepted offer reaches the hidden name; GREASE and no offer send
    // it in the clear.
    assert_eq!(server.server_name(), Some(SECRET));
    let kind = server.handshake_kind();
    assert_eq!(client.handshake_kind(), kind);
    assert_eq!(kind == Some(HandshakeKind::FullWithHelloRetryRequest), hrr);
    check_agreement(&mut c, &mut s, &client_params, &server_params, input);
    Some((client_status, hrr))
}

// ------------------------------------------------------------------ seeds

/// The group byte that makes the server's only group SECP256R1, which is
/// not the client's first key share: a HelloRetryRequest.
fn hrr_group() -> u8 {
    let groups = crate::native_provider().kx_groups;
    let p256 = browntls_core::crypto::native::kx_group::SECP256R1.name();
    assert_ne!(groups[0].name(), p256, "P-256 is the first key share");
    (128..=255u8)
        .find(|n| groups[usize::from(*n) % groups.len()].name() == p256)
        .expect("P-256 among the native groups")
}

/// Seeds for the ECH operation (5): accepted, rejected, both after a
/// HelloRetryRequest, a server without keys, GREASE, no offer, delivery in
/// pieces and damage, in shared and in split mode.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let hrr = hrr_group();
    // mode (offer, stale, GREASE, none), flags (1: server keys, 2: split
    // mode, 4: key log, 8: local server from `into_received`), group,
    // damage, one byte at a time
    let configs: &[(u8, u8, u8, u8, bool)] = &[
        (0, 1, 0, 0, false),
        (1, 1, 0, 0, false),
        (0, 1, hrr, 0, false),
        (1, 1, hrr, 0, false),
        (2, 1, 0, 0, false),
        (2, 0, 0, 0, false),
        (0, 0, 0, 0, false),
        (3, 1, 0, 0, false),
        (0, 1, hrr, 0, true),
        (1, 1, 0, 0, true),
        (0, 1, 0, 2, false),
        (1, 1, hrr, 3, false),
        (0, 2, 0, 0, false),
        (0, 2 | 4, hrr, 0, true),
        (1, 2, 0, 0, false),
        (1, 2 | 8, hrr, 0, false),
        (2, 2, 0, 0, false),
        (3, 2 | 8, 0, 0, true),
        (0, 2, 0, 2, false),
        (1, 2 | 4, 0, 1, false),
    ];
    let params = b"\x01\x04\x80\x00\xea\x60";
    let mut seeds: Vec<_> = configs.iter().map(|&config| seed(config, params)).collect();
    // A split handshake whose client transport parameters spell the public
    // name (in an unknown parameter): the inner ClientHello forwarded to
    // the back-end server carries them too.
    seeds.push(seed(
        (0, 2, 0, 0, false),
        b"\x01\x04\x80\x00\xea\x60\x21\x0epublic.example",
    ));
    // The same with 0x70 = 112 bytes of parameters, whose length spells the
    // first letter: `ublic.example` starts a parameter longer than the rest,
    // which the server refuses.
    let mut params = [0; 0x70];
    params[..13].copy_from_slice(b"ublic.example");
    seeds.push(seed((0, 2, 0, 0, false), &params));
    seeds
}

/// One ECH seed: `(mode, flags, group, damage, bytewise)` and the client's
/// transport parameters.
fn seed((mode, flags, group, damage, bytewise): (u8, u8, u8, u8, bool), params: &[u8]) -> Vec<u8> {
    let mut out = vec![5, mode, flags, group];
    put_short_field(&mut out, params);
    put_short_field(&mut out, b"\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00");
    out.push(damage);
    if damage != 0 {
        out.extend_from_slice(&[0, 9, 0x40]);
    }
    let delivery: &[u8] = if bytewise { &[1; 64] } else { &[0; 8] };
    put_field(&mut out, delivery);
    put_short_field(&mut out, b"EXPORTER-test");
    put_short_field(&mut out, b"ctx");
    out.push(0x41);
    out.extend_from_slice(&7u64.to_be_bytes());
    put_short_field(&mut out, b"");
    put_field(&mut out, b"stream data");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seeds reach every outcome the operation checks, in shared and
    /// in split mode.
    #[test]
    fn seeds_reach_each_outcome() {
        crate::init();
        let seeds = seeds();
        for split in [false, true] {
            let outcomes: Vec<_> = seeds
                .iter()
                .filter(|seed| (seed[2] & 2 != 0) == split)
                .map(|seed| ech(&mut Input::new(&seed[1..])))
                .collect();
            check_outcomes(&outcomes);
        }
    }

    fn check_outcomes(outcomes: &[Option<(EchStatus, bool)>]) {
        for wanted in [
            (EchStatus::Accepted, false),
            (EchStatus::Rejected, false),
            (EchStatus::Accepted, true),
            (EchStatus::Rejected, true),
            (EchStatus::Grease, false),
            (EchStatus::NotOffered, false),
        ] {
            assert!(
                outcomes.contains(&Some(wanted)),
                "no seed reaches {wanted:?}: {outcomes:?}"
            );
        }
        assert!(outcomes.contains(&None), "no seed is damaged");
    }

    /// Empty transport parameters, any group, every mode, with and without
    /// server keys, shared and split: undamaged runs check their outcome.
    #[test]
    fn every_mode_and_group() {
        crate::init();
        for mode in 0..4u8 {
            for flags in 0..4u8 {
                for group in [0u8, 128, 129, 130, 131, 132, 133, 134, 135, 136] {
                    let data = [mode, flags, group, 0, 0, 0];
                    assert!(ech(&mut Input::new(&data)).is_some());
                }
            }
        }
    }
}
