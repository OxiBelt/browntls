//! Session resumption keeps the SRP identity (RFC 5054 §2.5.1.1), and the
//! unbuffered API negotiates SRP as the buffered one does.

use std::sync::Arc;

use browntls_core::client::{
    ClientSessionMemoryCache, Resumption, Tls12Resumption, UnbufferedClientConnection,
};
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::srp::Group;
use browntls_core::unbuffered::{ConnectionState, UnbufferedConnectionCommon};
use browntls_core::{HandshakeKind, SideData};

use super::*;

fn resuming_client(
    chain: &Chain,
    store: &Arc<ClientSessionMemoryCache>,
    user: &str,
) -> Arc<ClientConfig> {
    let mut config = client(chain, &plain_suites(), Some((user, PASSWORD)));
    config.resumption =
        Resumption::store(store.clone()).tls12_resumption(Tls12Resumption::SessionIdOrTickets);
    Arc::new(config)
}

#[test]
fn sessions_resume_with_the_user_name() {
    let chain = server_chain(KeyType::EcdsaP256);
    let srp = SrpServerConfig::new(Store::with(
        Group::Srp2048,
        &[(USER, PASSWORD), ("bob", PASSWORD)],
    ))
    .unwrap();
    for tickets in [false, true] {
        let store = Arc::new(ClientSessionMemoryCache::new(8));
        let alice = resuming_client(&chain, &store, USER);
        let mut server_config = server(&plain_suites(), Some(srp.clone()), None);
        if tickets {
            server_config.ticketer = prov::Ticketer::new().unwrap();
        }
        let server_config = Arc::new(server_config);
        let run = |client: &Arc<ClientConfig>| {
            let mut c = ClientConnection::new(client.clone(), server_name()).unwrap();
            let mut s = ServerConnection::new(server_config.clone()).unwrap();
            do_handshake(&mut c, &mut s).unwrap();
            exchange(&mut c, &mut s);
            assert!(c.peer_certificates().is_none());
            (
                c.handshake_kind().unwrap(),
                s.srp_username().map(String::from),
            )
        };

        let first = run(&alice);
        assert_eq!(first, (HandshakeKind::Full, Some(USER.into())));
        let again = run(&alice);
        assert_eq!(
            again,
            (HandshakeKind::Resumed, Some(USER.into())),
            "tickets {tickets}"
        );
        // Another user sharing the session store does not resume alice's
        // session.
        let bob = resuming_client(&chain, &store, "bob");
        assert_eq!(run(&bob), (HandshakeKind::Full, Some("bob".into())));
        assert_eq!(run(&bob), (HandshakeKind::Resumed, Some("bob".into())));
    }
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
fn unbuffered_connections_negotiate_srp() {
    let chain = server_chain(KeyType::EcdsaP256);
    for (password, ok) in [(PASSWORD, true), ("wrong", false)] {
        let client = Arc::new(client(&chain, &plain_suites(), Some((USER, password))));
        let server = Arc::new(server(
            &plain_suites(),
            Some(srp_config(Group::Srp2048)),
            None,
        ));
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
                assert!(s.srp_username().is_none());
            }
        }
        assert_eq!(done == (true, true), ok);
        assert_eq!(failed, !ok);
        assert_eq!(s.srp_username(), ok.then_some(USER));
    }
}
