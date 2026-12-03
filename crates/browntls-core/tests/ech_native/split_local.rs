//! Split mode: the connections the client-facing server completes itself
//! (`ClientFacingDecision::Local`), through a buffered connection adjusted
//! before it reads, and through an unbuffered one.

use browntls_core::server::UnbufferedServerConnection;
use browntls_core::unbuffered::ConnectionState;

use super::*;

/// An unbuffered local server and the buffers its caller keeps.
struct UnbufferedLocal {
    conn: UnbufferedServerConnection,
    /// Received TLS bytes not discarded yet.
    incoming: Vec<u8>,
    /// Encoded TLS bytes to send to the client.
    outgoing: Vec<u8>,
    /// Plaintext received from the client.
    received: Vec<u8>,
    writable: bool,
    error: Option<Error>,
}

impl UnbufferedLocal {
    fn new((conn, incoming): (UnbufferedServerConnection, Vec<u8>)) -> Self {
        Self {
            conn,
            incoming,
            outgoing: Vec::new(),
            received: Vec::new(),
            writable: false,
            error: None,
        }
    }

    /// Runs `process_tls_records` until the connection needs input, and
    /// encrypts `send` once it may write.
    fn run(&mut self, mut send: &[u8]) {
        for _ in 0..1000 {
            if self.error.is_some() {
                return;
            }
            let status = self.conn.process_tls_records(&mut self.incoming);
            let discard = status.discard;
            let mut stop = false;
            match status.state {
                Ok(ConnectionState::ReadTraffic(r)) => {
                    self.received.extend_from_slice(r.payload());
                }
                Ok(ConnectionState::EncodeTlsData(mut e)) => {
                    let mut buf = vec![0u8; 1 << 16];
                    let n = e.encode(&mut buf).unwrap();
                    self.outgoing.extend_from_slice(&buf[..n]);
                }
                Ok(ConnectionState::TransmitTlsData(t)) => t.done(),
                Ok(ConnectionState::WriteTraffic(mut w)) => {
                    self.writable = true;
                    if send.is_empty() {
                        stop = true;
                    } else {
                        let mut buf = vec![0u8; 1 << 16];
                        let n = w.encrypt(send, &mut buf).unwrap();
                        self.outgoing.extend_from_slice(&buf[..n]);
                        send = &[];
                    }
                }
                Ok(
                    ConnectionState::BlockedHandshake
                    | ConnectionState::PeerClosed
                    | ConnectionState::Closed,
                ) => stop = true,
                Ok(other) => panic!("unexpected state {other:?}"),
                Err(e) => {
                    self.error = Some(e);
                    stop = true;
                }
            }
            self.incoming.drain(..discard);
            if stop {
                return;
            }
        }
        panic!("unbuffered connection did not settle");
    }
}

/// Moves bytes between `client` and `local` until nothing changes; returns
/// the client's first error.
fn pump_unbuffered(client: &mut ClientConnection, local: &mut UnbufferedLocal) -> Option<Error> {
    let mut client_err = None;
    for _ in 0..64 {
        local.run(&[]);
        let to_client = std::mem::take(&mut local.outgoing);
        feed(client, &to_client);
        if client_err.is_none()
            && let Err(e) = client.process_new_packets()
        {
            client_err = Some(e);
        }
        let to_server = drain(client);
        local.incoming.extend_from_slice(&to_server);
        if to_client.is_empty() && to_server.is_empty() {
            break;
        }
    }
    client_err
}

/// A client with `mode` and a client-facing server with `ech` that has
/// decided `Local` on the client's first flight, given in two pieces.
fn decided_locally(
    certs: &Certs,
    ech: &Arc<EchServerConfig>,
    mode: Option<EchMode>,
) -> (ClientConnection, ClientFacing, Vec<u8>) {
    let mut client = ClientConnection::new(
        Arc::new(client_config(certs, mode)),
        ServerName::try_from(SECRET).unwrap(),
    )
    .unwrap();
    let first = drain(&mut client);
    let (head, tail) = first.split_at(first.len() / 2);
    let mut front = ClientFacing::new(ech.clone());
    front.read_client(head).unwrap();
    front.read_client(tail).unwrap();
    assert_eq!(front.decision(), Some(ClientFacingDecision::Local));
    (client, front, first)
}

#[test]
fn split_mode_local_through_an_unbuffered_server() {
    init_logging();
    let certs = Certs::new();
    let stale = EchServerConfig::new(vec![server_key(1)]).unwrap();
    let ech = Arc::new(EchServerConfig::new(vec![server_key(2)]).unwrap());
    let local_config = Arc::new(server_config(&certs, Some(&ech), None));

    // A stale configuration: rejected, with the retry configurations.
    let (mut client, front, first) = decided_locally(&certs, &ech, enable(stale.ech_config_list()));
    assert_eq!(front.ech_status(), EchStatus::Rejected);
    assert_eq!(front.server_name(), Some(PUBLIC));
    let parts = front
        .into_unbuffered_server_connection(local_config.clone())
        .unwrap();
    // Nothing processed yet: every byte the client sent is handed over.
    assert_eq!(parts.1, first);
    assert_eq!(parts.0.server_name(), None);
    let mut local = UnbufferedLocal::new(parts);
    let Some(Error::RejectedEch(rejected)) = pump_unbuffered(&mut client, &mut local) else {
        panic!("{:?}", local.error);
    };
    assert_eq!(rejected.retry_configs(), Some(ech.ech_config_list()));
    assert_eq!(local.conn.ech_status(), EchStatus::Rejected);
    assert_eq!(local.conn.server_name(), Some(PUBLIC));
    assert_eq!(
        local.error,
        Some(Error::AlertReceived(
            AlertDescription::EncryptedClientHelloRequired
        ))
    );

    // GREASE and no ECH: the local server completes the handshake.
    let grease = EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap();
    for (mode, status) in [
        (Some(EchMode::Grease(grease)), EchStatus::Rejected),
        (None, EchStatus::NotOffered),
    ] {
        let (mut client, front, _) = decided_locally(&certs, &ech, mode);
        assert_eq!(front.ech_status(), status);
        let mut local = UnbufferedLocal::new(
            front
                .into_unbuffered_server_connection(local_config.clone())
                .unwrap(),
        );
        assert_eq!(pump_unbuffered(&mut client, &mut local), None);
        assert!(!client.is_handshaking());
        assert!(local.writable, "{:?}", local.error);
        assert_eq!(local.conn.ech_status(), status);
        assert_eq!(local.conn.server_name(), Some(SECRET));
        assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));

        client.writer().write_all(b"to local").unwrap();
        assert_eq!(pump_unbuffered(&mut client, &mut local), None);
        assert_eq!(local.received, b"to local");
        local.run(b"reply");
        feed(&mut client, &std::mem::take(&mut local.outgoing));
        client.process_new_packets().unwrap();
        let mut got = [0u8; 5];
        client.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"reply");
    }
}

#[test]
fn split_mode_unbuffered_local_after_a_hello_retry_request() {
    init_logging();
    let certs = Certs::new();
    let stale = EchServerConfig::new(vec![server_key(3)]).unwrap();
    let ech = Arc::new(EchServerConfig::new(vec![server_key(4)]).unwrap());
    let groups = Some(&[prov::kx_group::SECP256R1][..]);
    let local_config = Arc::new(server_config(&certs, Some(&ech), groups));
    let (mut client, mut front, first) =
        decided_locally(&certs, &ech, enable(stale.ech_config_list()));
    // Client bytes that arrive after the decision are kept too: a
    // change_cipher_spec record, which a TLS 1.3 server drops (RFC 9846
    // §5).
    let ccs = [20, 3, 3, 0, 1, 1];
    front.read_client(&ccs).unwrap();
    let parts = front
        .into_unbuffered_server_connection(local_config)
        .unwrap();
    assert_eq!(parts.1, [&first[..], &ccs[..]].concat());
    let mut local = UnbufferedLocal::new(parts);
    let Some(Error::RejectedEch(rejected)) = pump_unbuffered(&mut client, &mut local) else {
        panic!("{:?}", local.error);
    };
    assert_eq!(rejected.retry_configs(), Some(ech.ech_config_list()));
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(local.conn.ech_status(), EchStatus::Rejected);
}

#[test]
fn split_mode_unbuffered_local_reports_what_the_client_sent_wrong() {
    init_logging();
    let certs = Certs::new();
    let ech = Arc::new(EchServerConfig::new(vec![server_key(5)]).unwrap());
    // A ClientHello that does not parse: local, and refused there.
    let input = [22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3];
    let mut front = ClientFacing::new(ech.clone());
    front.read_client(&input).unwrap();
    assert_eq!(front.decision(), Some(ClientFacingDecision::Local));
    let mut local = UnbufferedLocal::new(
        front
            .into_unbuffered_server_connection(Arc::new(server_config(&certs, Some(&ech), None)))
            .unwrap(),
    );
    local.run(&[]);
    assert!(
        matches!(local.error, Some(Error::InvalidMessage(_))),
        "{:?}",
        local.error
    );
    // The alert went out first, in plaintext.
    assert_eq!(&local.outgoing[..5], &[21, 3, 3, 0, 2]);
}

#[test]
fn split_mode_local_connection_is_adjusted_before_it_reads() {
    init_logging();
    let certs = Certs::new();
    let ech = Arc::new(EchServerConfig::new(vec![server_key(6)]).unwrap());
    let grease = EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap();
    let (mut client, front, _) = decided_locally(&certs, &ech, Some(EchMode::Grease(grease)));
    let mut ran = false;
    let mut local = front
        .into_server_connection_with(Arc::new(server_config(&certs, Some(&ech), None)), |conn| {
            // Nothing was read yet.
            assert_eq!(conn.server_name(), None);
            assert!(conn.is_handshaking());
            conn.set_resumption_data(b"chosen before the hello");
            ran = true;
        })
        .unwrap();
    assert!(ran);
    // The ClientHello was processed afterwards: the answer is queued.
    assert_eq!(local.server_name(), Some(SECRET));
    assert!(local.wants_write());
    do_handshake(&mut client, &mut local).unwrap();
    assert_eq!(local.ech_status(), EchStatus::Rejected);
    assert_eq!(send_and_receive(&mut client, &mut local, b"x"), b"x");
}

#[test]
fn split_mode_local_conversions_need_the_local_decision() {
    init_logging();
    let certs = Certs::new();
    let ech = Arc::new(EchServerConfig::new(vec![server_key(8)]).unwrap());
    let config = Arc::new(server_config(&certs, Some(&ech), None));
    let not_local = |front: ClientFacing| {
        let err = front
            .into_unbuffered_server_connection(config.clone())
            .unwrap_err();
        assert!(matches!(err, Error::General(_)), "{err:?}");
    };

    // Undecided.
    not_local(ClientFacing::new(ech.clone()));
    let front = ClientFacing::new(ech.clone());
    let called = std::cell::Cell::new(false);
    assert!(
        front
            .into_server_connection_with(config.clone(), |_| called.set(true))
            .is_err()
    );
    assert!(!called.get(), "no connection is made");

    // Forwarded.
    let mut client = ClientConnection::new(
        Arc::new(client_config(&certs, enable(ech.ech_config_list()))),
        ServerName::try_from(SECRET).unwrap(),
    )
    .unwrap();
    let mut front = ClientFacing::new(ech.clone());
    front.read_client(&drain(&mut client)).unwrap();
    assert_eq!(front.decision(), Some(ClientFacingDecision::Forward));
    not_local(front);
}
