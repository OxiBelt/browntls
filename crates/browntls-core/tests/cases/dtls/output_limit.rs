//! The bounded retained handshake output (RFC 9147 §5.8, §7.1) and the
//! session tickets that a valid configuration queues after a handshake.

use super::*;

/// The most tickets a DTLS server sends after one handshake.
const MAX_DTLS_TICKETS: u32 = 56;

/// A completed handshake whose server was configured to send `tickets`
/// tickets, padded to `padding` bytes when given, with `settings`.
fn tickets_received(tickets: usize, padding: Option<usize>, settings: dtls::Settings) -> u32 {
    let chain = server_chain(KeyType::EcdsaP256);
    let mut client = client_config(&chain);
    client.max_tls13_tickets_per_connection = 255;
    let client = Arc::new(client);
    let mut server = dtls_server_config(&chain);
    server.send_tls13_tickets = tickets;
    if let Some(len) = padding {
        server.ticketer = Arc::new(PaddedTickets {
            inner: server.ticketer.clone(),
            len,
        });
    }
    let server = Arc::new(server);
    let mut pair = Pair {
        client: dtls::ClientConnection::new(client.clone(), server_name()).unwrap(),
        server: dtls::ServerConnection::new_with_settings(server.clone(), PEER, settings).unwrap(),
    };
    let tag = format!("{tickets} tickets of {padding:?} bytes");
    let mut sim = Sim::perfect();
    pair.handshake(&mut sim)
        .unwrap_or_else(|e| panic!("{tag}: {e:?}"));
    assert_dtls13(&pair);
    pair.exchange(&mut sim, &tag);
    let received = pair.client.tls13_tickets_received();

    // The tickets resume.
    let mut resumed = Pair::new(&client, &server);
    resumed
        .handshake(&mut Sim::perfect())
        .unwrap_or_else(|e| panic!("{tag}, resumed: {e:?}"));
    if received > 0 {
        assert_eq!(
            resumed.server.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "{tag}"
        );
    }
    received
}

#[test]
fn more_configured_tickets_than_retained_messages_are_capped() {
    for tickets in [2, 55, 56, 57, 64, 65, 70, 1000] {
        let expected = u32::try_from(tickets).unwrap().min(MAX_DTLS_TICKETS);
        assert_eq!(
            tickets_received(tickets, None, dtls::Settings::default()),
            expected,
            "{tickets} tickets"
        );
    }
}

#[test]
fn large_tickets_stop_at_the_retained_byte_limit() {
    // Each ticket retains about 50 KB until acknowledged; 8 KiB of the
    // budget stay free for later messages.
    let small = dtls::Settings::default()
        .with_max_retained_handshake_bytes(128 * 1024)
        .unwrap();
    for (settings, expected) in [(dtls::Settings::default(), 20), (small, 2)] {
        assert_eq!(tickets_received(70, Some(50_000), settings), expected);
    }
}
