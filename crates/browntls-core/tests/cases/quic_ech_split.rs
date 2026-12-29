// Cases for the native provider (HPKE), included by `tests/quic_native.rs`
// after `cases/quic_ech.rs`, whose certificates and configurations they
// use.
//
// ECH split mode over QUIC (RFC 9849 §7, RFC 9001): a `QuicClientFacing`
// makes the decisions on Initial CRYPTO data, a QUIC back-end server
// terminates accepted offers, and a local QUIC server completes the others.
// The harness stands in for the QUIC proxy: Initial-level bytes go through
// the client-facing server, Handshake and 1-RTT bytes pass unchanged.

use browntls_core::ech::split::{ClientFacingDecision, QuicClientFacing};

/// Which server the client's handshake ends up with.
enum Terminator {
    Undecided,
    Backend(bq::ServerConnection),
    Local(bq::ServerConnection),
}

/// A client, a client-facing server and the server that completes the
/// handshake, with the level each one sends at.
struct QuicSplit {
    client: bq::ClientConnection,
    client_level: usize,
    /// Taken by a local server.
    front: Option<QuicClientFacing>,
    backend_config: Arc<browntls_core::ServerConfig>,
    local_config: Arc<browntls_core::ServerConfig>,
    server: Terminator,
    server_version: bq::Version,
    server_level: usize,
    /// The levels the client sent its flights at.
    client_sent: Vec<usize>,
}

impl QuicSplit {
    fn new(
        certs: &EchCerts,
        mode: Option<EchMode>,
        ech: &Arc<EchServerConfig>,
        backend_groups: Option<&[&'static dyn browntls_core::crypto::SupportedKxGroup]>,
    ) -> Self {
        let client_groups = [prov::kx_group::X25519, prov::kx_group::SECP256R1];
        let client_config = Arc::new(certs.client(mode, Some(&client_groups[..])));
        let mut backend_config = certs.server(None, backend_groups);
        backend_config.ech_backend = true;
        Self {
            client: ech_quic_client(&client_config),
            client_level: INITIAL,
            front: Some(QuicClientFacing::new(ech.clone())),
            backend_config: Arc::new(backend_config),
            local_config: Arc::new(certs.server(Some(ech), None)),
            server: Terminator::Undecided,
            server_version: bq::Version::V1,
            server_level: INITIAL,
            client_sent: Vec::new(),
        }
    }

    /// Everything a connection has to send, by level.
    fn flush(
        conn: &mut bq::ConnectionCommon<impl browntls_core::SideData>,
        level: &mut usize,
    ) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let mut buf = Vec::new();
            let change = conn.write_hs(&mut buf);
            if !buf.is_empty() {
                out.push((*level, buf));
            }
            match change {
                Some(bq::KeyChange::Handshake { .. }) => *level = HANDSHAKE,
                Some(bq::KeyChange::OneRtt { .. }) => *level = ONE_RTT,
                None => return out,
            }
        }
    }

    /// Gives the client's bytes at `level` to whoever takes them.
    fn give_client(&mut self, level: usize, bytes: &[u8]) -> Result<(), EchFailure> {
        if level == INITIAL && !matches!(self.server, Terminator::Local(_)) {
            let front = self.front.as_mut().unwrap();
            front.read_client(bytes).map_err(EchFailure::Server)?;
            match (front.decision(), &mut self.server) {
                (Some(ClientFacingDecision::Forward), Terminator::Undecided) => {
                    let mut backend = bq::ServerConnection::new(
                        self.backend_config.clone(),
                        bq::Version::V1,
                        SERVER_PARAMS.to_vec(),
                    )
                    .unwrap();
                    backend.set_version(self.server_version).unwrap();
                    self.server = Terminator::Backend(backend);
                }
                (Some(ClientFacingDecision::Local), Terminator::Undecided) => {
                    let (mut conn, received) = self
                        .front
                        .take()
                        .unwrap()
                        .into_server_connection(
                            self.local_config.clone(),
                            bq::Version::V1,
                            SERVER_PARAMS.to_vec(),
                        )
                        .unwrap();
                    conn.set_version(self.server_version).unwrap();
                    conn.read_hs(&received).map_err(EchFailure::Server)?;
                    self.server = Terminator::Local(conn);
                    return Ok(());
                }
                _ => {}
            }
            if let Terminator::Backend(backend) = &mut self.server {
                let forwarded = self.front.as_mut().unwrap().take_for_backend();
                if !forwarded.is_empty() {
                    backend.read_hs(&forwarded).map_err(EchFailure::Server)?;
                }
            }
            return Ok(());
        }
        match &mut self.server {
            Terminator::Backend(conn) | Terminator::Local(conn) => {
                conn.read_hs(bytes).map_err(EchFailure::Server)
            }
            Terminator::Undecided => panic!("client sent past Initial before a decision"),
        }
    }

    /// Runs the handshake until nobody has anything to send.
    fn run(&mut self) -> Result<(), EchFailure> {
        for _ in 0..16 {
            let flights = Self::flush(&mut self.client, &mut self.client_level);
            let client_moved = !flights.is_empty();
            for (level, bytes) in flights {
                self.client_sent.push(level);
                self.give_client(level, &bytes)?;
            }
            let mut server_moved = false;
            let backend = matches!(self.server, Terminator::Backend(_));
            let flights = match &mut self.server {
                Terminator::Backend(conn) | Terminator::Local(conn) => {
                    Self::flush(conn, &mut self.server_level)
                }
                Terminator::Undecided => Vec::new(),
            };
            for (level, bytes) in flights {
                server_moved = true;
                let bytes = if backend && level == INITIAL {
                    let front = self.front.as_mut().unwrap();
                    front.read_backend(&bytes).map_err(EchFailure::Server)?;
                    front.take_for_client()
                } else {
                    bytes
                };
                // The caller selects the version before forwarding the first
                // server CRYPTO bytes, which may contain a HelloRetryRequest.
                if self.client.version() != self.server_version {
                    self.client.set_version(self.server_version).unwrap();
                }
                self.client.read_hs(&bytes).map_err(EchFailure::Client)?;
            }
            let done = match &self.server {
                Terminator::Backend(conn) | Terminator::Local(conn) => !conn.is_handshaking(),
                Terminator::Undecided => false,
            };
            if !client_moved && !server_moved && done && !self.client.is_handshaking() {
                return Ok(());
            }
        }
        panic!("split handshake did not finish");
    }

    fn server(&self) -> &bq::ServerConnection {
        match &self.server {
            Terminator::Backend(conn) | Terminator::Local(conn) => conn,
            Terminator::Undecided => panic!("no server"),
        }
    }

    fn exporters_agree(&self) {
        let label = b"EXPORTER-split";
        let a = self
            .client
            .export_keying_material([0; 32], label, None)
            .unwrap();
        let b = self
            .server()
            .export_keying_material([0; 32], label, None)
            .unwrap();
        assert_eq!(a, b);
    }
}

#[test]
fn quic_split_mode_forwards_an_accepted_offer() {
    for (hrr, server_version) in [
        (false, bq::Version::V1),
        (true, bq::Version::V1),
        (true, bq::Version::V2),
    ] {
        let certs = EchCerts::new();
        let ech = ech_server_config(11);
        let backend_groups = [prov::kx_group::SECP256R1];
        let mut split = QuicSplit::new(
            &certs,
            ech_enable(ech.ech_config_list()),
            &ech,
            hrr.then_some(&backend_groups[..]),
        );
        split.server_version = server_version;
        split.run().unwrap();
        assert_eq!(split.client.original_version(), bq::Version::V1);
        assert_eq!(split.server().original_version(), bq::Version::V1);
        assert_eq!(split.client.version(), server_version);
        assert_eq!(split.server().version(), server_version);
        assert!(matches!(split.server, Terminator::Backend(_)));
        let front = split.front.as_ref().unwrap();
        assert_eq!(front.decision(), Some(ClientFacingDecision::Forward));
        assert_eq!(front.ech_status(), EchStatus::Accepted);
        assert_eq!(front.server_name(), Some(ECH_SECRET));
        assert!(front.is_relaying());
        assert_eq!(front.alert(), None);
        assert_eq!(split.client.ech_status(), EchStatus::Accepted);
        // The back-end server read the inner hello: its name and its
        // transport parameters.
        assert_eq!(split.server().server_name(), Some(ECH_SECRET));
        assert_eq!(
            split.server().quic_transport_parameters(),
            Some(CLIENT_PARAMS)
        );
        assert_eq!(
            split.client.quic_transport_parameters(),
            Some(SERVER_PARAMS)
        );
        assert_eq!(split.client.alpn_protocol(), Some(ALPN));
        let hellos = if hrr { 2 } else { 1 };
        let mut expected = vec![INITIAL; hellos];
        expected.push(HANDSHAKE);
        assert_eq!(split.client_sent, expected);
        split.exporters_agree();
    }
}

#[test]
fn quic_split_mode_completes_other_handshakes_locally() {
    let certs = EchCerts::new();
    let ech = ech_server_config(12);
    let grease = EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap();
    for (mode, status) in [
        (None, EchStatus::NotOffered),
        (Some(EchMode::Grease(grease)), EchStatus::Rejected),
    ] {
        let mut split = QuicSplit::new(&certs, mode, &ech, None);
        split.run().unwrap();
        assert!(matches!(split.server, Terminator::Local(_)));
        assert_eq!(split.server().ech_status(), status);
        assert_eq!(split.server().server_name(), Some(ECH_SECRET));
        split.exporters_agree();
    }

    // A stale configuration: the local server completes the rejection,
    // and its retry configurations work through the client-facing server.
    let stale = ech_server_config(13);
    let mut split = QuicSplit::new(&certs, ech_enable(stale.ech_config_list()), &ech, None);
    let failure = split.run().unwrap_err();
    let EchFailure::Client(Error::RejectedEch(rejected)) = failure else {
        panic!("unexpected failure {failure:?}");
    };
    assert!(matches!(split.server, Terminator::Local(_)));
    assert_eq!(
        split.client.alert(),
        Some(AlertDescription::EncryptedClientHelloRequired)
    );
    let retry = rejected.retry_configs().unwrap();
    assert_eq!(retry, ech.ech_config_list());
    let mut split = QuicSplit::new(&certs, ech_enable(retry), &ech, None);
    split.run().unwrap();
    assert!(matches!(split.server, Terminator::Backend(_)));
    assert_eq!(split.client.ech_status(), EchStatus::Accepted);
}

#[test]
fn quic_split_mode_switches_version_when_completing_locally() {
    let certs = EchCerts::new();
    let ech = ech_server_config(12);
    let mut split = QuicSplit::new(&certs, None, &ech, None);
    split.server_version = bq::Version::V2;
    split.run().unwrap();

    assert!(matches!(split.server, Terminator::Local(_)));
    assert_eq!(split.client.original_version(), bq::Version::V1);
    assert_eq!(split.server().original_version(), bq::Version::V1);
    assert_eq!(split.client.version(), bq::Version::V2);
    assert_eq!(split.server().version(), bq::Version::V2);
    split.exporters_agree();
}

#[test]
fn quic_client_facing_byte_by_byte_and_its_errors() {
    let certs = EchCerts::new();
    let ech = ech_server_config(14);
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let mut client = ech_quic_client(&client_config);
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());

    // One CRYPTO byte at a time: nothing is decided before the whole
    // ClientHello, then the inner one goes out in one piece.
    let mut front = QuicClientFacing::new(ech.clone());
    assert!(front.read_backend(b"too early").is_err());
    for (i, byte) in hello.iter().enumerate() {
        front.read_client(&[*byte]).unwrap();
        assert_eq!(front.decision().is_some(), i == hello.len() - 1);
    }
    let inner = front.take_for_backend();
    assert_eq!(inner[0], 1, "a ClientHello");
    let len = usize::from(inner[1]) << 16 | usize::from(inner[2]) << 8 | usize::from(inner[3]);
    assert_eq!(inner.len(), 4 + len);
    assert!(
        inner
            .windows(ECH_SECRET.len())
            .any(|w| w == ECH_SECRET.as_bytes())
    );
    assert!(front.take_for_client().is_empty());

    // A handshake message longer than any may be is fatal, with an alert
    // for the CRYPTO_ERROR.
    let mut front = QuicClientFacing::new(ech.clone());
    let error = front.read_client(&[1, 0xff, 0xff, 0xff]).unwrap_err();
    assert!(front.alert().is_some(), "{error:?}");
    assert_eq!(front.read_client(b"more").unwrap_err(), error);
    assert!(front.take_for_client().is_empty());

    // Something other than a ClientHello is the local server's to refuse.
    let mut front = QuicClientFacing::new(ech);
    front.read_client(&[2, 0, 0, 0]).unwrap();
    assert_eq!(front.decision(), Some(ClientFacingDecision::Local));
    assert_eq!(front.into_received(), [2, 0, 0, 0]);
}

#[test]
fn quic_client_facing_backend_byte_by_byte_and_trailing_client_bytes() {
    let certs = EchCerts::new();
    let ech = ech_server_config(15);
    let mut split = QuicSplit::new(&certs, ech_enable(ech.ech_config_list()), &ech, None);
    let flights = QuicSplit::flush(&mut split.client, &mut split.client_level);
    assert_eq!(flights.len(), 1);
    split.give_client(INITIAL, &flights[0].1).unwrap();
    let Terminator::Backend(backend) = &mut split.server else {
        panic!("not forwarded");
    };
    let flights = QuicSplit::flush(backend, &mut split.server_level);
    assert_eq!(flights[0].0, INITIAL);

    // The back-end server's ServerHello one CRYPTO byte at a time: it
    // reaches the client unchanged, in one piece, once it is complete.
    let front = split.front.as_mut().unwrap();
    let server_hello = &flights[0].1;
    let mut to_client = Vec::new();
    for (i, byte) in server_hello.iter().enumerate() {
        front.read_backend(&[*byte]).unwrap();
        let out = front.take_for_client();
        assert!(out.is_empty() || i == server_hello.len() - 1);
        to_client.extend(out);
        assert_eq!(front.is_relaying(), i == server_hello.len() - 1);
    }
    assert_eq!(&to_client, server_hello);
    split.client.read_hs(&to_client).unwrap();

    // Initial CRYPTO bytes after a forwarded ClientHello, which a QUIC
    // client never sends, are the back-end server's to refuse.
    let client_config = Arc::new(certs.client(ech_enable(ech.ech_config_list()), None));
    let mut client = ech_quic_client(&client_config);
    let mut hello = Vec::new();
    assert!(client.write_hs(&mut hello).is_none());
    let mut front = QuicClientFacing::new(ech);
    front
        .read_client(&[hello.as_slice(), &[2, 0, 0, 0]].concat())
        .unwrap();
    assert_eq!(front.decision(), Some(ClientFacingDecision::Forward));
    assert_eq!(front.alert(), None);
    let forwarded = front.take_for_backend();
    assert!(forwarded.ends_with(&[2, 0, 0, 0]));
    let mut backend = bq::ServerConnection::new(
        split.backend_config.clone(),
        bq::Version::V1,
        SERVER_PARAMS.to_vec(),
    )
    .unwrap();
    assert!(backend.read_hs(&forwarded).is_err());
}

#[cfg(feature = "quic-extended-key-update")]
#[test]
fn eku_uses_only_the_inner_hello_with_retry_and_split_ech() {
    for split in [false, true] {
        let certs = EchCerts::new();
        let ech = ech_server_config(13);
        let client_groups = [prov::kx_group::X25519, prov::kx_group::SECP256R1];
        let groups = [prov::kx_group::SECP256R1];
        let mut cfg = certs.client(ech_enable(ech.ech_config_list()), Some(&client_groups));
        cfg.extended_key_update = true;
        let cfg = Arc::new(cfg);
        let (client, server) = if split {
            let mut relay = QuicSplit::new(&certs, None, &ech, Some(&groups));
            relay.client = ech_quic_client(&cfg);
            Arc::make_mut(&mut relay.backend_config).extended_key_update = true;
            relay.run().unwrap();
            let Terminator::Backend(server) = relay.server else {
                panic!("expected backend")
            };
            (relay.client, server)
        } else {
            let mut client = ech_quic_client(&cfg);
            let mut server = certs.server(Some(&ech), Some(&groups));
            server.extended_key_update = true;
            let mut server = ech_quic_server(&Arc::new(server));
            let mut hello = Vec::new();
            assert!(client.write_hs(&mut hello).is_none());
            assert!(!quic_hello_extension_types(&hello).contains(&62));
            server.read_hs(&hello).unwrap();
            ech_drive(&mut client, &mut server, &mut vec![], &mut vec![]).unwrap();
            (client, server)
        };
        assert_eq!(client.ech_status(), EchStatus::Accepted);
        let (mut c, mut s): (bq::Connection, bq::Connection) = (client.into(), server.into());
        c.confirm_handshake().unwrap();
        s.confirm_handshake().unwrap();
        s.read_hs(&eku_start(&mut c)).unwrap();
        eku_finish(&mut c, &mut s, 1);
    }
}
