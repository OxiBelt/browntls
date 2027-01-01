// Cases for the native provider (HPKE), included by
// `tests/dtls_udp_native.rs` after `cases/dtls_udp.rs`,
// `cases/dtls_udp_pha.rs` and `cases/dtls_udp_early.rs`, whose helpers
// they use.
//
// Encrypted Client Hello (RFC 9849) through the blocking `dtls::UdpServer`:
// an accepted offer's connection is kept from the first ClientHello on,
// under its own small bound, apart from ordinary handshakes; a rejected or
// GREASE offer stays stateless.

use browntls_core::HandshakeKind;
use browntls_core::RootCertStore;
use browntls_core::client::{Resumption, WebPkiServerVerifier};
use browntls_core::crypto::native::hpke::{
    ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128,
};
use browntls_core::ech::{
    EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchServerKey, EchStatus,
};
use browntls_core::server::ResolvesServerCertUsingSni;

const ECH_INNER: &str = "secret.example";
const ECH_OUTER: &str = "public.example";

/// Certificates for the hidden and the public name, and the server's ECH
/// keys.
struct EchSetup {
    secret: Chain,
    public: Chain,
    keys: Arc<EchServerConfig>,
}

impl EchSetup {
    fn new(config_id: u8) -> Self {
        let purpose = rcgen::ExtendedKeyUsagePurpose::ServerAuth;
        let key = EchServerKey::generate(config_id, ECH_OUTER, 32, ALL_SUPPORTED_SUITES).unwrap();
        Self {
            secret: gen_chain(KeyType::EcdsaP256, &[ECH_INNER], purpose.clone()),
            public: gen_chain(KeyType::Ed25519, &[ECH_OUTER], purpose),
            keys: Arc::new(EchServerConfig::new(vec![key]).unwrap()),
        }
    }

    fn client(&self, mode: Option<EchMode>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.secret.ca.clone()).unwrap();
        roots.add(self.public.ca.clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_webpki_verifier(verifier)
            .with_no_client_auth();
        config.ech_mode = mode;
        Arc::new(config)
    }

    /// A client offering ECH with these keys, or with `stale` ones.
    fn enabled(&self, keys: &EchServerConfig) -> Arc<ClientConfig> {
        self.client(Some(EchMode::Enable(
            EchConfig::new(keys.ech_config_list(), ALL_SUPPORTED_SUITES).unwrap(),
        )))
    }

    fn grease(&self) -> Arc<ClientConfig> {
        self.client(Some(EchMode::Grease(
            EchGreaseConfig::generate(DH_KEM_X25519_HKDF_SHA256_AES_128).unwrap(),
        )))
    }

    fn config(&self) -> ServerConfig {
        let mut resolver = ResolvesServerCertUsingSni::new();
        for (name, chain) in [(ECH_INNER, &self.secret), (ECH_OUTER, &self.public)] {
            resolver
                .add(
                    name,
                    CertifiedKey::from_der(chain.cert_chain(), chain.private_key(), &provider())
                        .unwrap(),
                )
                .unwrap();
        }
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(browntls_core::ALL_VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.ech = Some(self.keys.clone());
        config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        config.ticketer = prov::Ticketer::new().unwrap();
        config
    }

    fn server(&self) -> UdpServer {
        let mut server = UdpServer::new(Arc::new(self.config()), loopback()).unwrap();
        server.set_read_timeout(Some(Duration::ZERO));
        server
    }
}

/// A low-level client for `name` on its own socket connected to `server`.
fn ech_peer(
    config: Arc<ClientConfig>,
    name: &'static str,
    server: &UdpServer,
) -> (dtls::ClientConnection, UdpSocket) {
    let socket = client_socket(server.socket().local_addr().unwrap());
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let client = dtls::ClientConnection::new(config, ServerName::try_from(name).unwrap()).unwrap();
    (client, socket)
}

/// Lets the server read what waits on its socket, expecting no event.
/// Everything sent before the call waits there first: the server reads
/// for its shortest wait only, and a macOS loopback send can return
/// before delivery ([`loopback_delivered`]).
fn serve_quietly(server: &mut UdpServer) {
    loopback_delivered();
    match server.next_event() {
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::TimedOut),
        Ok(event) => panic!("unexpected {event:?}"),
    }
}

/// Sends the client's first ClientHello (one datagram, returned) and lets
/// the server answer it.
fn first_hello(
    server: &mut UdpServer,
    client: &mut dtls::ClientConnection,
    socket: &UdpSocket,
) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(client.write_datagram(&mut out, Duration::ZERO).unwrap());
    let mut rest = Vec::new();
    assert!(!client.write_datagram(&mut rest, Duration::ZERO).unwrap());
    socket.send(&out).unwrap();
    serve_quietly(server);
    out
}

/// Reads the server's next datagram into the client.
fn client_reads(client: &mut dtls::ClientConnection, socket: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0; 65535];
    let len = socket.recv(&mut buf).unwrap();
    buf.truncate(len);
    client
        .read_datagram(&mut buf.clone(), Duration::ZERO)
        .unwrap();
    buf
}

/// Reads the server's HelloRetryRequest into a client that restarted on the
/// address of a connected one. The old association can send its tickets
/// again before it, on a machine slow enough for its retransmission timer:
/// nobody acknowledges them. They are protected records, which the new
/// client drops.
fn restarted_reads_retry(client: &mut dtls::ClientConnection, socket: &UdpSocket) {
    while client_reads(client, socket)[0] != 22 {}
}

/// Completes the handshake of a client whose second ClientHello the
/// server has processed, and returns the address the server reported.
fn finish_connected(
    server: &mut UdpServer,
    client: &mut dtls::ClientConnection,
    socket: &UdpSocket,
) -> SocketAddr {
    while client.is_handshaking() {
        client_reads(client, socket);
    }
    send_all(client, socket);
    server.set_read_timeout(Some(Duration::from_secs(5)));
    let event = server.next_event().unwrap();
    server.set_read_timeout(Some(Duration::ZERO));
    match event {
        ServerEvent::Connected(peer) => peer,
        other => panic!("expected the handshake, got {other:?}"),
    }
}

#[test]
fn an_ech_handshake_completes_through_the_blocking_server() {
    let setup = EchSetup::new(21);
    let mut server = setup.server();
    server.set_read_timeout(Some(Duration::from_secs(20)));
    let addr = server.socket().local_addr().unwrap();
    let task = thread::spawn(move || {
        let ServerEvent::Connected(peer) = server.next_event().unwrap() else {
            panic!("expected a handshake");
        };
        let conn = server.connection(peer).unwrap();
        assert_eq!(conn.ech_status(), EchStatus::Accepted);
        assert_eq!(conn.server_name(), Some(ECH_INNER));
        assert_eq!(
            conn.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
        let ServerEvent::Received(peer, data) = server.next_event().unwrap() else {
            panic!("expected data");
        };
        server.send_to(&data, peer).unwrap();
        match server.next_event().unwrap() {
            ServerEvent::Closed(addr) => assert_eq!(addr, peer),
            other => panic!("expected the close, got {other:?}"),
        }
    });
    let config = setup.enabled(&setup.keys);
    let name = ServerName::try_from(ECH_INNER).unwrap();
    let mut client = UdpClient::connect(config, name, client_socket(addr)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(20)));
    assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
    client.send(b"hidden").unwrap();
    let mut buf = [0; 16];
    let len = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"hidden");
    client.close().unwrap();
    task.join().unwrap();
}

#[test]
fn an_ech_retry_answers_a_retransmitted_first_hello_and_then_becomes_a_handshake() {
    let setup = EchSetup::new(22);
    let mut server = setup.server();
    let (mut client, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    let hello = first_hello(&mut server, &mut client, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));
    assert_eq!(server.peers().count(), 0);
    let mut buf = vec![0; 65535];
    let len = socket.recv(&mut buf).unwrap();
    let retry = buf[..len].to_vec();

    // The HelloRetryRequest was lost: the kept connection answers the
    // retransmitted first ClientHello with the same one (only the record
    // sequence number differs), and nothing else is kept.
    socket.send(&hello).unwrap();
    serve_quietly(&mut server);
    let len = socket.recv(&mut buf).unwrap();
    assert_eq!(buf[13..len], retry[13..]);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));

    client
        .read_datagram(&mut retry.clone(), Duration::ZERO)
        .unwrap();
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    // The second ClientHello verified the address.
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    let peer = finish_connected(&mut server, &mut client, &socket);
    assert_eq!(peer, socket.local_addr().unwrap());
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.ech_status(), EchStatus::Accepted);
    assert_eq!(conn.server_name(), Some(ECH_INNER));
    assert_eq!(client.ech_status(), EchStatus::Accepted);
}

#[test]
fn ech_retries_are_bounded_apart_from_handshakes() {
    let setup = EchSetup::new(23);
    let mut server = setup.server();
    server.set_max_handshakes(2);
    server.set_max_ech_retries(0);
    server.set_max_ech_retries(3);

    // An ordinary handshake (no ECH), past its cookie exchange.
    let (mut plain, plain_socket) = ech_peer(setup.client(None), ECH_INNER, &server);
    first_hello(&mut server, &mut plain, &plain_socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    client_reads(&mut plain, &plain_socket);
    send_all(&mut plain, &plain_socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));

    // A flood of first ClientHellos whose ECH offers the server accepts.
    let mut flood = Vec::new();
    for n in 0..8 {
        let (mut client, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
        first_hello(&mut server, &mut client, &socket);
        assert_eq!(server.handshakes(), 1, "flood {n}");
        assert_eq!(server.ech_retries(), (n + 1).min(3), "flood {n}");
        client_reads(&mut client, &socket);
        flood.push((client, socket));
    }

    // The ordinary handshake was not evicted: it completes.
    let peer = finish_connected(&mut server, &mut plain, &plain_socket);
    assert_eq!(peer, plain_socket.local_addr().unwrap());
    assert_eq!(
        server.connection(peer).unwrap().ech_status(),
        EchStatus::NotOffered
    );
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 3));

    // An evicted retry's second ClientHello finds nothing: its cookie is
    // one only the evicted connection could check. The acceptor refuses
    // it (RFC 9147 §5.1), and the server sends that alert.
    let (evicted, evicted_socket) = &mut flood[0];
    send_all(evicted, evicted_socket);
    serve_quietly(&mut server);
    let mut alert = vec![0; 65535];
    let len = evicted_socket.recv(&mut alert).unwrap();
    assert_eq!(
        evicted
            .read_datagram(&mut alert[..len], Duration::ZERO)
            .unwrap_err(),
        Error::AlertReceived(browntls_core::AlertDescription::IllegalParameter)
    );
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 3));

    // The kept ones become ordinary handshakes; at the handshake limit,
    // the last one replaces the oldest.
    for (n, (client, socket)) in flood.iter_mut().skip(5).enumerate() {
        send_all(client, socket);
        serve_quietly(&mut server);
        assert_eq!(server.handshakes(), (n + 1).min(2));
        assert_eq!(server.ech_retries(), 2 - n);
    }
    let (client, socket) = flood.last_mut().unwrap();
    let peer = finish_connected(&mut server, client, socket);
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.ech_status(), EchStatus::Accepted);
    assert_eq!(conn.server_name(), Some(ECH_INNER));
    assert_eq!(client.ech_status(), EchStatus::Accepted);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    // Removing the remaining handshake leaves nothing counted.
    let (_, remaining) = &flood[6];
    assert!(server.remove(remaining.local_addr().unwrap()).is_some());
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

#[test]
fn an_unverified_ech_restart_does_not_hold_a_connected_address() {
    let setup = EchSetup::new(28);
    let mut server = setup.server();
    let (mut first, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut first, &socket);
    client_reads(&mut first, &socket);
    send_all(&mut first, &socket);
    serve_quietly(&mut server);
    let peer = finish_connected(&mut server, &mut first, &socket);
    // What the association still sends (its tickets) is for nobody else.
    let drain = || {
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = vec![0; 65535];
        while socket.recv(&mut buf).is_ok() {}
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    };
    drain();
    let new = || {
        let name = ServerName::try_from(ECH_INNER).unwrap();
        dtls::ClientConnection::new(setup.enabled(&setup.keys), name).unwrap()
    };

    // Anyone with the public ECH configuration can forge a first
    // ClientHello from the client's address: its accepted offer keeps a
    // connection before the address is verified, counted as an ECH retry.
    let mut forged = new();
    let forged_hello = first_hello(&mut server, &mut forged, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));
    drain();

    // The client restarts there: its first ClientHello keeps another
    // unverified connection beside that one, under its own random, and so
    // does one forged after it; the client's second ClientHello verifies
    // the address, and the unverified ones are dropped.
    let mut restarted = new();
    first_hello(&mut server, &mut restarted, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 2));
    restarted_reads_retry(&mut restarted, &socket);
    first_hello(&mut server, &mut new(), &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 3));
    drain();
    send_all(&mut restarted, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));

    // Unverified, a forged one cannot take the place back: nothing is
    // kept, and nothing is sent.
    socket.send(&forged_hello).unwrap();
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));

    while restarted.is_handshaking() {
        client_reads(&mut restarted, &socket);
    }
    send_all(&mut restarted, &socket);
    server.set_read_timeout(Some(Duration::from_secs(5)));
    match server.next_event().unwrap() {
        ServerEvent::Failed(addr, err) => {
            assert_eq!(addr, peer);
            assert!(err.to_string().contains("replaced"), "{err}");
        }
        other => panic!("expected the old association to end, got {other:?}"),
    }
    assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(addr) if addr == peer));
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.ech_status(), EchStatus::Accepted);
    assert_eq!(conn.server_name(), Some(ECH_INNER));
    assert_eq!(restarted.ech_status(), EchStatus::Accepted);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

/// An unprotected record holding one ClientHello fragment: `part` at
/// `offset` of message `message_seq`, whose body is `length` bytes.
fn hello_fragment(
    record_seq: u64,
    message_seq: u16,
    length: usize,
    offset: usize,
    part: &[u8],
) -> Vec<u8> {
    let mut out = vec![22, 0xfe, 0xfd, 0, 0];
    out.extend_from_slice(&record_seq.to_be_bytes()[2..]);
    out.extend_from_slice(&(12 + part.len() as u16).to_be_bytes());
    out.push(1);
    out.extend_from_slice(&(length as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&message_seq.to_be_bytes());
    out.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&(part.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(part);
    out
}

#[test]
fn a_restarts_later_hello_fragments_reach_only_its_own_handshake() {
    let setup = EchSetup::new(30);
    let mut server = setup.server();
    let (mut first, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut first, &socket);
    client_reads(&mut first, &socket);
    send_all(&mut first, &socket);
    serve_quietly(&mut server);
    let peer = finish_connected(&mut server, &mut first, &socket);
    let drain = || {
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = vec![0; 65535];
        while socket.recv(&mut buf).is_ok() {}
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    };
    drain();
    let new = || {
        let name = ServerName::try_from(ECH_INNER).unwrap();
        dtls::ClientConnection::new(setup.enabled(&setup.keys), name).unwrap()
    };
    // A forged unverified restart, and the client's own.
    let forged_hello = first_hello(&mut server, &mut new(), &socket);
    drain();
    let mut restarted = new();
    first_hello(&mut server, &mut restarted, &socket);
    restarted_reads_retry(&mut restarted, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 2));

    // A forged later fragment of the second ClientHello, with a length of
    // its own, starts no message anywhere.
    socket
        .send(&hello_fragment(70, 1, 5000, 60, &[0; 10]))
        .unwrap();
    serve_quietly(&mut server);
    // The client's second ClientHello, with its Encrypted Client Hello,
    // takes two fragments. Between them, the forged handshake reads its
    // ClientHello again, which makes it the latest to read, and another
    // forged fragment arrives.
    let mut hellos = Vec::new();
    let mut out = Vec::new();
    while restarted.write_datagram(&mut out, Duration::ZERO).unwrap() {
        hellos.push(core::mem::take(&mut out));
    }
    let [head, tail] = &hellos[..] else {
        panic!("{} datagrams", hellos.len());
    };
    assert!(dtls::Acceptor::client_hello_random(tail).is_none());
    socket.send(head).unwrap();
    serve_quietly(&mut server);
    socket.send(&forged_hello).unwrap();
    serve_quietly(&mut server);
    drain();
    socket
        .send(&hello_fragment(71, 1, 5000, 60, &[0; 10]))
        .unwrap();
    serve_quietly(&mut server);
    socket.send(tail).unwrap();
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));

    while restarted.is_handshaking() {
        client_reads(&mut restarted, &socket);
    }
    send_all(&mut restarted, &socket);
    server.set_read_timeout(Some(Duration::from_secs(5)));
    assert!(matches!(
        server.next_event().unwrap(),
        ServerEvent::Failed(addr, _) if addr == peer
    ));
    assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(addr) if addr == peer));
    assert_eq!(restarted.ech_status(), EchStatus::Accepted);
}

#[test]
fn an_attackers_matching_partial_hello_does_not_take_a_restarts_fragments() {
    let setup = EchSetup::new(31);
    let mut server = setup.server();
    let (mut first, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut first, &socket);
    client_reads(&mut first, &socket);
    send_all(&mut first, &socket);
    serve_quietly(&mut server);
    let peer = finish_connected(&mut server, &mut first, &socket);
    let drain = || {
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = vec![0; 65535];
        while socket.recv(&mut buf).is_ok() {}
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    };
    drain();
    let new = || {
        let name = ServerName::try_from(ECH_INNER).unwrap();
        dtls::ClientConnection::new(setup.enabled(&setup.keys), name).unwrap()
    };
    // An attacker's unverified restart, then the client's own.
    let forged_hello = first_hello(&mut server, &mut new(), &socket);
    let forged_random = dtls::Acceptor::client_hello_random(&forged_hello).unwrap();
    drain();
    let mut restarted = new();
    first_hello(&mut server, &mut restarted, &socket);
    restarted_reads_retry(&mut restarted, &socket);
    let mut hellos = Vec::new();
    let mut out = Vec::new();
    while restarted.write_datagram(&mut out, Duration::ZERO).unwrap() {
        hellos.push(core::mem::take(&mut out));
    }
    let [head, tail] = &hellos[..] else {
        panic!("{} datagrams", hellos.len());
    };

    // The attacker starts a second ClientHello in its own handshake, of
    // the length the client's has (which is predictable), before the
    // client's first fragment arrives.
    let length = u32::from_be_bytes([0, head[14], head[15], head[16]]) as usize;
    let mut start = vec![0xfe, 0xfd];
    start.extend_from_slice(&forged_random);
    start.extend_from_slice(&[0; 8]);
    socket
        .send(&hello_fragment(1, 1, length, 0, &start))
        .unwrap();
    serve_quietly(&mut server);
    socket.send(head).unwrap();
    serve_quietly(&mut server);
    // The client's later fragment continues both: it reaches its own.
    socket.send(tail).unwrap();
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));

    while restarted.is_handshaking() {
        client_reads(&mut restarted, &socket);
    }
    send_all(&mut restarted, &socket);
    server.set_read_timeout(Some(Duration::from_secs(5)));
    assert!(matches!(
        server.next_event().unwrap(),
        ServerEvent::Failed(addr, _) if addr == peer
    ));
    assert!(matches!(server.next_event().unwrap(), ServerEvent::Connected(addr) if addr == peer));
}

#[test]
fn unverified_ech_restarts_are_bounded_and_evicted_like_other_retries() {
    let setup = EchSetup::new(29);
    let mut server = setup.server();
    let (mut first, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut first, &socket);
    client_reads(&mut first, &socket);
    send_all(&mut first, &socket);
    serve_quietly(&mut server);
    finish_connected(&mut server, &mut first, &socket);
    let new = || {
        let name = ServerName::try_from(ECH_INNER).unwrap();
        dtls::ClientConnection::new(setup.enabled(&setup.keys), name).unwrap()
    };

    // A few unverified restarts per address: a fifth one takes the place
    // of the oldest.
    for n in 1..=5 {
        first_hello(&mut server, &mut new(), &socket);
        assert_eq!(server.ech_retries(), n.min(4), "restart {n}");
    }

    // They count as ECH retries, and the oldest make room for a new one
    // from another address.
    server.set_max_ech_retries(4);
    let (mut other, other_socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut other, &other_socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 4));
    server.set_max_ech_retries(1);
    let (mut last, last_socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut last, &last_socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));
    client_reads(&mut last, &last_socket);
    send_all(&mut last, &last_socket);
    serve_quietly(&mut server);
    let peer = finish_connected(&mut server, &mut last, &last_socket);
    assert_eq!(peer, last_socket.local_addr().unwrap());
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

#[test]
fn an_unanswered_ech_retry_expires() {
    let setup = EchSetup::new(24);
    let mut server = setup.server();
    server.set_handshake_timeout(Duration::from_millis(300));
    let (mut client, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut client, &socket);
    assert_eq!(server.ech_retries(), 1);
    thread::sleep(Duration::from_millis(400));
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    // Its HelloRetryRequest is answered in vain.
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

#[test]
fn an_ech_retry_has_its_own_timeout_until_its_second_hello() {
    let setup = EchSetup::new(27);
    let mut server = setup.server();
    // Shorter than the (default, 30-second) handshake timeout.
    server.set_ech_retry_timeout(Duration::from_millis(300));
    let (mut idle, idle_socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut idle, &idle_socket);
    let (mut client, socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut client, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 2));
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 1));
    // The unanswered retry expires; the promoted one now has the handshake
    // timeout, counted from its second ClientHello.
    thread::sleep(Duration::from_millis(400));
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    let peer = finish_connected(&mut server, &mut client, &socket);
    assert_eq!(peer, socket.local_addr().unwrap());
    assert_eq!(client.ech_status(), EchStatus::Accepted);
}

/// `datagram`, the start of a second ClientHello, with the last byte of
/// its cookie changed.
fn forge_cookie(datagram: &[u8]) -> Vec<u8> {
    let mut out = datagram.to_vec();
    // Record and handshake headers, legacy_version and random,
    // legacy_session_id, legacy_cookie, cipher_suites,
    // legacy_compression_methods.
    let mut at = 13 + 12 + 2 + 32;
    at += 1 + usize::from(out[at]);
    at += 1 + usize::from(out[at]);
    at += 2 + usize::from(u16::from_be_bytes([out[at], out[at + 1]]));
    at += 1 + usize::from(out[at]);
    let mut p = at + 2;
    while p + 4 <= out.len() {
        let len = usize::from(u16::from_be_bytes([out[p + 2], out[p + 3]]));
        if out[p..p + 2] == [0, 0x2c] {
            assert!(p + 4 + len <= out.len(), "a cookie in one datagram");
            out[p + 3 + len] ^= 1;
            return out;
        }
        p += 4 + len;
    }
    panic!("no cookie in the first datagram");
}

#[test]
fn only_a_whole_valid_second_hello_verifies_an_ech_retry() {
    let setup = EchSetup::new(28);
    let mut server = setup.server();
    let flight = |client: &mut dtls::ClientConnection| {
        let mut datagrams = Vec::new();
        let mut out = Vec::new();
        while client.write_datagram(&mut out, Duration::ZERO).unwrap() {
            datagrams.push(std::mem::take(&mut out));
        }
        datagrams
    };

    // Part of a second ClientHello verifies nothing yet.
    let (mut partial, partial_socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut partial, &partial_socket);
    client_reads(&mut partial, &partial_socket);
    let second = flight(&mut partial);
    assert!(second.len() > 1, "a second ClientHello in pieces");
    partial_socket.send(&second[0]).unwrap();
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));

    // A second ClientHello with a wrong cookie fails the retry.
    let (mut forger, forger_socket) = ech_peer(setup.enabled(&setup.keys), ECH_INNER, &server);
    first_hello(&mut server, &mut forger, &forger_socket);
    client_reads(&mut forger, &forger_socket);
    let mut second = flight(&mut forger);
    second[0] = forge_cookie(&second[0]);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 2));
    for datagram in &second {
        forger_socket.send(datagram).unwrap();
    }
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 1));
}

#[test]
fn rejected_and_grease_ech_offers_stay_stateless() {
    let setup = EchSetup::new(25);
    let stale = EchSetup::new(26).keys;
    let mut server = setup.server();

    // A stale configuration: the server keeps nothing for the first
    // ClientHello, then runs an ordinary handshake as the public name,
    // which the client aborts.
    let (mut client, socket) = ech_peer(setup.enabled(&stale), ECH_INNER, &server);
    first_hello(&mut server, &mut client, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    let mut buf = vec![0; 65535];
    let rejected = loop {
        let len = socket.recv(&mut buf).unwrap();
        if let Err(err) = client.read_datagram(&mut buf[..len], Duration::ZERO) {
            break err;
        }
    };
    // The retry configurations are the server's current ones.
    match rejected {
        Error::RejectedEch(rejected) => {
            assert_eq!(rejected.retry_configs(), Some(setup.keys.ech_config_list()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(client.ech_status(), EchStatus::Rejected);
    assert!(server.remove(socket.local_addr().unwrap()).is_some());

    // GREASE: stateless too, then a complete handshake.
    let (mut client, socket) = ech_peer(setup.grease(), ECH_OUTER, &server);
    first_hello(&mut server, &mut client, &socket);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
    client_reads(&mut client, &socket);
    send_all(&mut client, &socket);
    serve_quietly(&mut server);
    assert_eq!((server.handshakes(), server.ech_retries()), (1, 0));
    let peer = finish_connected(&mut server, &mut client, &socket);
    let conn = server.connection(peer).unwrap();
    assert_eq!(conn.ech_status(), EchStatus::Rejected);
    assert_eq!(conn.server_name(), Some(ECH_OUTER));
    assert_eq!(client.ech_status(), EchStatus::Grease);
    assert_eq!((server.handshakes(), server.ech_retries()), (0, 0));
}

/// The ClientHello of a client offering ECH holds the ticket's length
/// twice, a GREASE offer included, also when the server has no ECH keys.
#[test]
fn no_ticket_locks_an_ech_client_out() {
    let setup = EchSetup::new(31);
    for (client, keys) in [
        (setup.enabled(&setup.keys), true),
        (setup.grease(), true),
        (setup.grease(), false),
    ] {
        for (len, resumes) in [(64, true), (200, false), (600, false), (5000, false)] {
            let mut client = Arc::unwrap_or_clone(client.clone());
            // Tickets of its own, not those of the length before.
            client.resumption = Resumption::in_memory_sessions(8);
            let mut config = setup.config();
            if !keys {
                config.ech = None;
            }
            let name = ServerName::try_from(ECH_INNER).unwrap();
            let versions = dtls::Versions::default();
            let resumed = reconnects(config, client, name, (versions, len, 3));
            assert_eq!(resumed, [false, resumes, resumes], "{len}, keys {keys}");
        }
    }
}
