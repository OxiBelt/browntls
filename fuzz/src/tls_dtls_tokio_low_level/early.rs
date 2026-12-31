//! 0-RTT through the drivers: a first handshake through the `Acceptor`
//! leaves a single-use ticket, then a resumed client sends up to three
//! datagrams of early data with `send_early_data` over the faulty link,
//! and the server, admitted through an `Acceptor` with
//! `Settings::with_early_data_without_cookie` (optionally given the
//! ClientHello and the first early datagram together), takes them with
//! `recv_early_data`. On an undisturbed link the early data must be
//! accepted on both sides and arrive whole, in order. The action loop of
//! `ops.rs` follows.

use std::io::ErrorKind;

use browntls_core::dtls::{Acceptor, ClientConnection, Settings};
use browntls_tokio::dtls::low_level::DtlsDriver;
use tokio::time::Instant;

use super::net::{self, Faults};
use super::ops::{Flow, Session};
use super::{ROUNDS, STEP, Setup, finish_handshakes, handshake, reached, server_driver, together};
use crate::input::Input;
use crate::tls_dtls::setup;

/// The most early data the server accepts.
const EARLY_LIMIT: u32 = 2048;

pub(super) async fn exercise(flags: u8, faults: Faults, constructor: usize, mut input: Input<'_>) {
    let (client_config, server_config) = setup::early_configs(flags & 1 != 0, false, EARLY_LIMIT);
    let early_settings = Settings::default().with_early_data_without_cookie();
    let acceptor = Acceptor::new_with_settings(server_config.clone(), early_settings)
        .expect("early data acceptor");
    let setup = Setup {
        client: client_config.clone(),
        server: server_config,
        settings: Settings::default(),
        default_settings: true,
        acceptor: Some(acceptor),
        origin: Instant::now(),
        lookup: None,
    };

    // A first, undisturbed handshake through the cookie exchange.
    let (client_link, server_link) = net::pair(Faults::default());
    let (mut client, mut server) = handshake(&setup, constructor, client_link, server_link, false)
        .await
        .expect("first handshake");
    server
        .send(b"\0\0ticket carrier")
        .await
        .expect("server send");
    let record = client.recv().await.expect("ticket carrier").expect("open");
    assert_eq!(record, b"\0\0ticket carrier");
    assert!(client.get_ref().1.tls13_tickets_received() > 0);
    client.close().await.expect("close");
    drop((client, server));

    // The resumption, with early data, over the fuzz-chosen faults.
    let strict = !faults.any();
    let (client_link, server_link) = net::pair(faults);
    let conn = ClientConnection::new(client_config, setup::localhost()).expect("client");
    let mut client = DtlsDriver::new(conn, client_link);
    client.set_timeout(Some(STEP));
    let mut early = Flow::default();
    let mut sealed = 0;
    for _ in 0..input.choose(4) {
        let (id, datagram) = early.register(input.short_field());
        match client.send_early_data(&datagram).await {
            Ok(()) => {
                early.confirm(id);
                sealed += datagram.len();
                reached("early data sent");
            }
            Err(error) => assert_eq!(error.kind(), ErrorKind::InvalidInput),
        }
    }
    let too_much = vec![0; EARLY_LIMIT as usize + 1];
    assert!(client.send_early_data(&too_much).await.is_err());
    assert_eq!(client.early_data_sent(), sealed);

    let coalesce = input.bool();
    let server_side = async {
        let mut server = server_driver(&setup, server_link, coalesce).await?;
        server.set_timeout(Some(STEP));
        let mut taken = Vec::new();
        for _ in 0..ROUNDS {
            match server.recv_early_data().await {
                Ok(Some(data)) => taken.push(data),
                Ok(None) => break,
                Err(error) if error.kind() == ErrorKind::TimedOut => {}
                Err(_) => return None,
            }
        }
        Some((server, taken))
    };
    let (result, server) = together(client.complete_handshake(), server_side).await;
    if result.is_err_and(|error| error.kind() != ErrorKind::TimedOut) {
        assert!(!strict, "an undisturbed resumption failed");
        return;
    }
    let Some((server, taken)) = server else {
        assert!(!strict, "an undisturbed resumption failed");
        return;
    };
    for data in &taken {
        early.arrived(data, strict);
        reached("early data taken");
    }
    let Some((mut client, server)) = finish_handshakes(client, server).await else {
        assert!(!strict, "an undisturbed resumption failed");
        return;
    };
    assert!(client.send_early_data(b"late").await.is_err());
    if strict {
        assert!(client.is_early_data_accepted());
        assert!(server.get_ref().1.is_early_data_accepted());
        assert!(server.get_ref().1.skipped_cookie_exchange());
        assert!(early.complete(), "accepted early data lost");
        reached("early data complete");
    }
    let mut session = Session::new(client, server, strict, false);
    session.early = early;
    session.run(input).await;
}
