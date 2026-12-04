// Included by `cases/heartbeat.rs`: heartbeats on the unbuffered API,
// against a buffered peer.

mod unbuffered_cases {
    use browntls_core::client::UnbufferedClientConnection;
    use browntls_core::unbuffered::ConnectionState;

    use super::*;

    /// Runs `conn` over `incoming` until it needs more input, appending
    /// what it sends to `outgoing`. Where it may write, `request` is sent
    /// first.
    fn drive(
        conn: &mut UnbufferedClientConnection,
        incoming: &mut Vec<u8>,
        outgoing: &mut Vec<u8>,
        mut request: Option<&[u8]>,
    ) -> Result<(), Error> {
        loop {
            let status = conn.process_tls_records(&mut incoming[..]);
            let discard = status.discard;
            let mut done = false;
            match status.state? {
                ConnectionState::EncodeTlsData(mut encode) => {
                    let mut buf = vec![0; 20_000];
                    let n = encode.encode(&mut buf).unwrap();
                    outgoing.extend_from_slice(&buf[..n]);
                }
                ConnectionState::TransmitTlsData(transmit) => transmit.done(),
                ConnectionState::BlockedHandshake => done = true,
                ConnectionState::WriteTraffic(mut write) => match request.take() {
                    Some(payload) => write.send_heartbeat_request(payload, 16)?,
                    None => done = true,
                },
                ConnectionState::ReadTraffic(_) => {}
                other => panic!("{other:?}"),
            }
            incoming.drain(..discard);
            if done {
                return Ok(());
            }
        }
    }

    /// Moves `outgoing` into the buffered `server`, processes it, and
    /// returns what the server answers into `incoming`.
    fn to_server(server: &mut ServerConnection, outgoing: &mut Vec<u8>, incoming: &mut Vec<u8>) {
        give(server, outgoing);
        outgoing.clear();
        server.process_new_packets().unwrap();
        incoming.extend(take_flight(server));
    }

    #[test]
    fn unbuffered_requests_and_answers() {
        init_logging();
        let chain = server_chain(KeyType::EcdsaP256);
        for version in versions() {
            let mut client = UnbufferedClientConnection::new(
                Arc::new(client_for(&chain, version, Some(ALLOWED))),
                server_name(),
            )
            .unwrap();
            let mut server =
                ServerConnection::new(Arc::new(server_for(&chain, version, Some(ALLOWED))))
                    .unwrap();
            let (mut incoming, mut outgoing) = (Vec::new(), Vec::new());
            for _ in 0..8 {
                drive(&mut client, &mut incoming, &mut outgoing, None).unwrap();
                to_server(&mut server, &mut outgoing, &mut incoming);
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(client.peer_heartbeat_mode(), Some(ALLOWED));

            // Ours, answered by the buffered server.
            drive(
                &mut client,
                &mut incoming,
                &mut outgoing,
                Some(b"unbuffered"),
            )
            .unwrap();
            assert!(client.heartbeat_request_in_flight());
            assert_eq!(
                drive(&mut client, &mut incoming, &mut outgoing, Some(b"again")),
                Err(Error::Heartbeat(HeartbeatError::RequestInFlight))
            );
            to_server(&mut server, &mut outgoing, &mut incoming);
            drive(&mut client, &mut incoming, &mut outgoing, None).unwrap();
            assert_eq!(
                client.take_heartbeat_response().as_deref(),
                Some(&b"unbuffered"[..])
            );

            // The server's, answered by the unbuffered client.
            server.send_heartbeat_request(b"buffered", 20).unwrap();
            incoming.extend(take_flight(&mut server));
            drive(&mut client, &mut incoming, &mut outgoing, None).unwrap();
            assert!(!outgoing.is_empty());
            to_server(&mut server, &mut outgoing, &mut incoming);
            assert_eq!(
                server.take_heartbeat_response().as_deref(),
                Some(&b"buffered"[..])
            );
        }
    }
}
