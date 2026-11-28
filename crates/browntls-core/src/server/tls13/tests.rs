//! A stateless ticket never allows DTLS 0-RTT: neither early data
//! (RFC 8446 §8.1) nor the cookie exchange skipped for it (RFC 9147 §5.1),
//! however well its session value qualifies otherwise.

#![cfg(feature = "native")]

use alloc::boxed::Box;
use alloc::vec;

use browntls_pki::UnixTime;

use super::*;
use crate::common_state::{CommonState, Side};
use crate::conn::Context;
use crate::dtls::{Dtls, Settings};
use crate::hash_hs::HandshakeHashBuffer;
use crate::msgs::enums::Compression;
use crate::msgs::handshake::{
    ClientExtensions, PresharedKeyIdentity, PresharedKeyOffer, Random, SessionId,
};
use crate::server::server_conn::{ProducesTickets, ServerConnectionData};

const PEER: &[u8] = b"192.0.2.1:4433";
const TICKET: &[u8] = b"a ticket in the session cache";

/// A ticketer that is on: tickets are stateless.
#[derive(Debug)]
struct Stateless;

impl ProducesTickets for Stateless {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        3600
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        Some(cipher.to_vec())
    }
}

fn suite() -> &'static Tls13CipherSuite {
    crate::crypto::native::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| suite.tls13())
        .unwrap()
}

/// A fresh DTLS 1.3 session issued to [`PEER`] with `suite`, which
/// qualifies for 0-RTT in every other respect.
fn session(now: UnixTime) -> ServerSessionValue {
    let mut value = ServerSessionValue::new(
        None,
        ProtocolVersion::DTLSv1_3,
        suite().common.suite,
        &[1; 32],
        None,
        None,
        Vec::new(),
        now,
        0,
    );
    value.peer_address = Some(PEER.to_vec());
    value.set_freshness(0, now)
}

/// A server allowing 0-RTT, with the session in its cache under
/// [`TICKET`]; `stateless` turns its ticketer on.
fn config(stateless: bool, now: UnixTime) -> Arc<ServerConfig> {
    let provider = Arc::new(crate::crypto::native::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(crate::server::handy::NoServerCert));
    config.max_early_data_size = 1024;
    if stateless {
        config.ticketer = Arc::new(Stateless);
    }
    assert!(
        config
            .session_storage
            .put(TICKET.to_vec(), session(now).get_encoding())
    );
    Arc::new(config)
}

/// A DTLS server's state at [`PEER`], with the cookie skip allowed.
fn common() -> CommonState {
    let mut settings = Settings::default().with_early_data_without_cookie();
    settings.peer_address = PEER.to_vec();
    let mut common = CommonState::new(Side::Server);
    common.dtls = Some(Box::new(Dtls::new(Side::Server, settings)));
    common
}

fn may_skip_cookie(config: Arc<ServerConfig>) -> bool {
    let suite = suite();
    let handling = CompleteClientHelloHandling {
        config,
        transcript: HandshakeHashBuffer::new().start_hash(suite.common.hash_provider),
        suite,
        randoms: ConnectionRandoms::new(Random::from([0; 32]), Random::from([0; 32])),
        done_retry: false,
        send_tickets: 0,
        cert_types: Default::default(),
        external_psks: Vec::new(),
    };
    let client_hello = ClientHelloPayload {
        client_version: ProtocolVersion::DTLSv1_2,
        random: Random::from([0; 32]),
        session_id: SessionId::empty(),
        legacy_cookie: None,
        cipher_suites: vec![suite.common.suite],
        compression_methods: vec![Compression::Null],
        extensions: ClientExtensions {
            preshared_key: Some(PresharedKeyOffer::new(
                PresharedKeyIdentity::new(TICKET.to_vec(), 0),
                vec![0; 32],
            )),
            ..Default::default()
        },
    };
    let mut common = common();
    let mut data = ServerConnectionData::default();
    let cx = Context {
        common: &mut common,
        data: &mut data,
    };
    handling.may_skip_cookie(&cx, &client_hello)
}

fn early_data_decision(config: &ServerConfig, now: UnixTime) -> EarlyDataDecision {
    let mut common = common();
    let mut data = ServerConnectionData::default();
    let mut cx = Context {
        common: &mut common,
        data: &mut data,
    };
    decide_if_early_data_allowed(&mut cx, true, Some((0, &session(now))), suite(), config)
}

#[test]
fn a_stateless_ticket_gets_no_early_data_nor_the_cookie_skip() {
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_secs(1_700_000_000));
    // The same session with single-use tickets qualifies for both.
    assert!(may_skip_cookie(config(false, now)));
    assert_eq!(
        early_data_decision(&config(false, now), now),
        EarlyDataDecision::Accepted
    );

    assert!(!may_skip_cookie(config(true, now)));
    assert_eq!(
        early_data_decision(&config(true, now), now),
        EarlyDataDecision::RequestedButRejected
    );
}
