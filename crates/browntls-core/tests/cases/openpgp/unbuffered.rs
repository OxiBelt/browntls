// The unbuffered API (`UnbufferedClientConnection`,
// `UnbufferedServerConnection`): OpenPGP authentication both ways, and the
// peer reported through `CommonState`.

/// One end of an unbuffered connection and its buffers.
struct UbEnd<C> {
    conn: C,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    error: Option<Error>,
}

impl<C, D> UbEnd<C>
where
    C: std::ops::DerefMut<Target = browntls_core::unbuffered::UnbufferedConnectionCommon<D>>,
    D: browntls_core::SideData,
{
    fn new(conn: C) -> Self {
        Self {
            conn,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            error: None,
        }
    }

    /// Runs `process_tls_records` until the connection needs input.
    fn run(&mut self) {
        use browntls_core::unbuffered::{ConnectionState, EncodeError, InsufficientSizeError};
        if self.error.is_some() {
            return;
        }
        for _ in 0..1000 {
            let status = self.conn.process_tls_records(&mut self.incoming);
            let discard = status.discard;
            let stop = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut e)) => {
                    let mut buf = vec![0u8; 1];
                    let n = match e.encode(&mut buf) {
                        Ok(n) => n,
                        Err(EncodeError::InsufficientSize(InsufficientSizeError {
                            required_size,
                        })) => {
                            buf.resize(required_size, 0);
                            e.encode(&mut buf).unwrap()
                        }
                        Err(e) => panic!("{e:?}"),
                    };
                    self.outgoing.extend_from_slice(&buf[..n]);
                    false
                }
                Ok(ConnectionState::TransmitTlsData(t)) => {
                    t.done();
                    false
                }
                Ok(ConnectionState::ReadTraffic(_)) => false,
                Ok(_) => true,
                Err(e) => {
                    self.error = Some(e);
                    true
                }
            };
            self.incoming.drain(..discard);
            if stop {
                return;
            }
        }
        panic!("unbuffered connection did not settle");
    }

    fn take_output(&mut self) -> Vec<u8> {
        self.run();
        std::mem::take(&mut self.outgoing)
    }

    fn give_input(&mut self, bytes: &[u8]) {
        self.incoming.extend_from_slice(bytes);
        self.run();
    }
}

fn ub_client(
    config: &Arc<ClientConfig>,
) -> UbEnd<browntls_core::client::UnbufferedClientConnection> {
    UbEnd::new(
        browntls_core::client::UnbufferedClientConnection::new(config.clone(), server_name())
            .unwrap(),
    )
}

fn ub_server(
    config: &Arc<ServerConfig>,
) -> UbEnd<browntls_core::server::UnbufferedServerConnection> {
    UbEnd::new(browntls_core::server::UnbufferedServerConnection::new(config.clone()).unwrap())
}

/// Moves bytes both ways until neither side has anything to send; the alert
/// of a failed side is delivered too.
fn pump<A, B, DA, DB>(client: &mut UbEnd<A>, server: &mut UbEnd<B>)
where
    A: std::ops::DerefMut<Target = browntls_core::unbuffered::UnbufferedConnectionCommon<DA>>,
    B: std::ops::DerefMut<Target = browntls_core::unbuffered::UnbufferedConnectionCommon<DB>>,
    DA: browntls_core::SideData,
    DB: browntls_core::SideData,
{
    for _ in 0..32 {
        let to_server = client.take_output();
        server.give_input(&to_server);
        let to_client = server.take_output();
        client.give_input(&to_client);
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
    }
    panic!("pump did not settle");
}

#[test]
fn unbuffered_connections_authenticate_with_openpgp() {
    init_logging();
    let setup = Setup::new(KeyType::EcdsaP256);
    let mut ours = setup.client_openpgp();
    ours.credential = Some(setup.client.credential());
    let mut theirs = setup.server_openpgp();
    theirs.client_verifier = Some(setup.client.pinned());
    theirs.client_auth_mandatory = true;
    let mut client = ub_client(&Arc::new(setup.client(&TLS12, Some(ours))));
    let mut server = ub_server(&Arc::new(setup.server(&TLS12, None, Some(theirs))));
    pump(&mut client, &mut server);
    assert!(client.error.is_none(), "{:?}", client.error);
    assert!(server.error.is_none(), "{:?}", server.error);
    assert!(!client.conn.is_handshaking() && !server.conn.is_handshaking());
    assert_eq!(
        client.conn.peer_openpgp().map(|p| p.fingerprint()),
        Some(setup.server.fingerprint)
    );
    assert_eq!(
        server.conn.peer_openpgp().map(|p| p.fingerprint()),
        Some(setup.client.fingerprint)
    );

    // An untrusted server: the client refuses it.
    let ours = OpenPgpClientConfig::new(setup.client.pinned(), prov::OPENPGP_HASHES);
    let mut client = ub_client(&Arc::new(setup.client(&TLS12, Some(ours))));
    let mut server = ub_server(&Arc::new(setup.server(
        &TLS12,
        None,
        Some(setup.server_openpgp()),
    )));
    pump(&mut client, &mut server);
    assert!(
        matches!(client.error, Some(Error::InvalidCertificate(_))),
        "{:?}",
        client.error
    );
    assert!(client.conn.peer_openpgp().is_none());
}
