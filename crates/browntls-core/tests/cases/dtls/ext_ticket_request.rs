// RFC 9149 `ticket_request` over DTLS 1.3: the client asks for a number of
// tickets, the server sends at most that many, also bounded by its own
// setting and by the tickets a DTLS server can keep unacknowledged (RFC 9147
// §7.1). The extension is TLS 1.3's: a DTLS 1.2 handshake sends no ticket
// of that kind.

use browntls_core::client::TicketRequest;

use super::*;

/// The `ticket_request` extension code point (RFC 9149 §5).
const EXT: u16 = 0x003a;

fn request(new_session_count: u8, resumption_count: u8) -> Option<TicketRequest> {
    Some(TicketRequest {
        new_session_count,
        resumption_count,
    })
}

/// A client asking for `requested` tickets and accepting up to 255, and a
/// server sending up to `server_max`.
fn configs(
    chain: &Chain,
    requested: Option<TicketRequest>,
    server_max: usize,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let mut cc = client_config(chain);
    cc.max_tls13_tickets_per_connection = 255;
    cc.tls13_ticket_request = requested;
    let mut sc = dtls_server_config(chain);
    sc.send_tls13_tickets = server_max;
    (Arc::new(cc), Arc::new(sc))
}

/// Runs a DTLS 1.3 handshake until every ticket is acknowledged; returns
/// how many the client received and the wire.
fn tickets(cc: &Arc<ClientConfig>, sc: &Arc<ServerConfig>) -> (Pair, u32, Wire) {
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = Pair::new(cc, sc);
    pair.handshake(&mut sim).unwrap();
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_3);
    pair.exchange(&mut sim, "tickets");
    let received = pair.client.tls13_tickets_received();
    (pair, received, wire)
}

#[test]
fn the_request_bounds_the_tickets_sent() {
    let chain = server_chain(KeyType::EcdsaP256);
    for (requested, server_max, expected) in [(1, 3, 1), (0, 3, 0), (5, 3, 3), (2, 0, 0)] {
        let (cc, sc) = configs(&chain, request(requested, 0), server_max);
        let (_, received, wire) = tickets(&cc, &sc);
        assert_eq!(
            received, expected,
            "requested {requested}, server maximum {server_max}"
        );
        // Both ClientHellos carry the request (the second repeats the
        // first, RFC 9846 §4.1.2).
        assert_eq!(
            find(&wire.first_client_hello(), EXT),
            Some(&[requested, 0][..])
        );
        assert_eq!(find(&wire.client_hello(), EXT), Some(&[requested, 0][..]));
    }

    // Without the extension the server sends its own number.
    let (cc, sc) = configs(&chain, None, 3);
    let (_, received, wire) = tickets(&cc, &sc);
    assert_eq!(received, 3);
    assert!(find(&wire.client_hello(), EXT).is_none());
}

#[test]
fn a_dtls_server_sends_no_more_than_it_can_keep_unacknowledged() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (cc, sc) = configs(&chain, request(200, 0), 200);
    let (_, received, _) = tickets(&cc, &sc);
    // RFC 9147 §7.1: each ticket is retained until acknowledged, in a
    // bounded queue. The cap keeps eight places free for later messages.
    assert_eq!(received, 56);
}

#[test]
fn the_resumption_count_applies_to_resumed_sessions() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (cc, sc) = configs(&chain, request(3, 1), 4);
    let (_, received, _) = tickets(&cc, &sc);
    assert_eq!(received, 3);
    let (pair, received, wire) = tickets(&cc, &sc);
    assert_eq!(pair.client.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(received, 1);
    assert_eq!(find(&wire.client_hello(), EXT), Some(&[3, 1][..]));
}

#[cfg(feature = "tls12")]
#[test]
fn dtls12_sends_no_tls13_tickets() {
    let chain = server_chain(KeyType::EcdsaP256);
    let (cc, sc) = configs(&chain, request(3, 1), 3);
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = pair_with(&cc, &sc, dtls::Versions::V1_2);
    pair.handshake(&mut sim).unwrap();
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_2);
    // A DTLS 1.2-only ClientHello offers no TLS 1.3 extension.
    assert!(find(&wire.client_hello(), EXT).is_none());
    assert_eq!(pair.client.tls13_tickets_received(), 0);
    pair.exchange(&mut sim, "dtls12");

    // A client offering both versions asks; a server choosing DTLS 1.2
    // ignores the request.
    let wire = Wire::default();
    let mut sim = wire.sim();
    let mut pair = Pair {
        client: dtls::ClientConnection::new_with_versions(
            cc.clone(),
            server_name(),
            dtls::Versions::V1_2And1_3,
        )
        .unwrap(),
        server: dtls::ServerConnection::new_with_versions(sc.clone(), PEER, dtls::Versions::V1_2)
            .unwrap(),
    };
    pair.handshake(&mut sim).unwrap();
    assert_eq!(negotiated(&pair), ProtocolVersion::DTLSv1_2);
    assert_eq!(find(&wire.client_hello(), EXT), Some(&[3, 1][..]));
    assert_eq!(pair.client.tls13_tickets_received(), 0);
    pair.exchange(&mut sim, "dtls12 from both");
}
