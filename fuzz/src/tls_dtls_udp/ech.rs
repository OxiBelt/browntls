//! Encrypted Client Hello through the blocking `UdpServer`: unverified ECH
//! retries (`set_max_ech_retries`, `ech_retries`) next to ordinary
//! handshakes, driven by low-level clients on their own sockets.
//!
//! Input after the header (bit 0: RustCrypto for both sides): the ECH
//! retry limit (modulo 5; 0 is raised to 1), the handshake limit (1 + the
//! byte modulo 3), the number of flooding clients (modulo 7), what the
//! client under test offers (none, the server's keys, stale keys or
//! GREASE), then flags: bit 0 a pending ordinary handshake first, bit 1
//! the first ClientHello sent twice, bit 2 an ECH retry left to expire at
//! the end.
//!
//! Checked properties: only a first ClientHello whose offer the server
//! accepts is kept, as an ECH retry and never as a handshake; ECH retries
//! never exceed their limit and never evict an ordinary handshake, which
//! still completes; a retransmitted first ClientHello is answered again
//! and keeps nothing more; the second ClientHello turns the retry into a
//! handshake under the handshake limit; an evicted retry's second
//! ClientHello is ignored; the handshake completes with the expected ECH
//! status on both sides (the client reports `RejectedEch` for stale keys),
//! and an unanswered retry expires; nothing reports `Failed`.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::Duration;

use browntls_core::dtls::{ClientConnection, ServerEvent, UdpServer};
use browntls_core::ech::EchStatus;
use browntls_core::{ClientConfig, Error};

use super::{BUDGET, loopback, reached};
use crate::input::Input;
use crate::tls_dtls::setup::{self, EchOffer};

/// Flooding clients at most.
const MAX_FLOOD: usize = 6;

/// A low-level client and its socket, connected to the server.
struct Peer {
    conn: ClientConnection,
    socket: UdpSocket,
}

impl Peer {
    fn new(config: &std::sync::Arc<ClientConfig>, server: &UdpServer) -> Self {
        let socket = loopback();
        socket
            .connect(server.socket().local_addr().expect("address"))
            .expect("connect");
        socket.set_read_timeout(Some(BUDGET)).expect("timeout");
        let conn = ClientConnection::new(config.clone(), setup::localhost()).expect("client");
        Self { conn, socket }
    }

    /// Sends what the client queued; returns the datagrams.
    fn send(&mut self) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        let mut out = Vec::new();
        while self
            .conn
            .write_datagram(&mut out, Duration::ZERO)
            .expect("write")
        {
            self.socket.send(&out).expect("send");
            sent.push(std::mem::take(&mut out));
        }
        sent
    }

    /// Reads the server's next datagram.
    fn read(&mut self) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0; super::MAX_DATAGRAM];
        let len = self
            .socket
            .recv(&mut buf)
            .expect("a datagram from the server");
        buf.truncate(len);
        self.conn
            .read_datagram(&mut buf.clone(), Duration::ZERO)
            .map(|_| buf)
    }

    /// Reads until the handshake completes or fails.
    fn finish(&mut self) -> Result<(), Error> {
        while self.conn.is_handshaking() {
            self.read()?;
        }
        Ok(())
    }
}

/// Lets the server read what waits on its socket, expecting no event.
fn pump(server: &mut UdpServer) {
    server.set_read_timeout(Some(Duration::ZERO));
    match server.next_event() {
        Err(err) => assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}"),
        Ok(event) => panic!("unexpected {event:?}"),
    }
}

/// Waits for the handshake of `peer` to complete on the server.
fn connected(server: &mut UdpServer, peer: &Peer) {
    server.set_read_timeout(Some(BUDGET));
    match server.next_event().expect("an event") {
        ServerEvent::Connected(addr) => {
            assert_eq!(addr, peer.socket.local_addr().expect("address"));
        }
        other => panic!("expected the handshake, got {other:?}"),
    }
}

fn counts(server: &UdpServer) -> (usize, usize) {
    (server.handshakes(), server.ech_retries())
}

pub(super) fn exercise(header: u8, input: &mut Input) {
    let rustcrypto = header & 1 != 0;
    let cap = input.choose(5).max(1);
    let max = 1 + input.choose(3);
    let flood = input.choose(MAX_FLOOD + 1);
    let offer = *input.pick(&EchOffer::ALL);
    let flags = input.byte();
    let (accepted, server_config) = setup::ech_configs(rustcrypto, EchOffer::Current);
    let (plain_config, _) = setup::ech_configs(rustcrypto, EchOffer::None);
    let (config, _) = setup::ech_configs(rustcrypto, offer);
    let mut server = UdpServer::new(server_config, loopback()).expect("server");
    server.set_handshake_timeout(BUDGET);
    server.set_ech_retry_timeout(BUDGET);
    server.set_max_handshakes(max);
    server.set_max_ech_retries(0);
    server.set_max_ech_retries(cap);

    // An ordinary handshake past its cookie exchange.
    let mut plain = (flags & 1 != 0).then(|| {
        let mut plain = Peer::new(&plain_config, &server);
        plain.send();
        pump(&mut server);
        assert_eq!(counts(&server), (0, 0));
        plain.read().expect("HelloRetryRequest");
        plain.send();
        pump(&mut server);
        assert_eq!(counts(&server), (1, 0));
        plain
    });
    let ordinary = usize::from(plain.is_some());

    // First ClientHellos with accepted offers from other addresses.
    let mut flooding = Vec::new();
    for n in 0..flood {
        let mut peer = Peer::new(&accepted, &server);
        peer.send();
        pump(&mut server);
        assert_eq!(counts(&server), (ordinary, (n + 1).min(cap)), "flood {n}");
        peer.read().expect("HelloRetryRequest");
        flooding.push(peer);
        reached("ech flood");
    }
    let retries = flood.min(cap);

    // The client under test.
    let mut client = Peer::new(&config, &server);
    let hello = client.send();
    pump(&mut server);
    let kept = offer == EchOffer::Current;
    let retries = if kept {
        (retries + 1).min(cap)
    } else {
        retries
    };
    assert_eq!(counts(&server), (ordinary, retries));
    let retry = client.read().expect("HelloRetryRequest");
    if flags & 2 != 0 {
        for datagram in &hello {
            client.socket.send(datagram).expect("send");
        }
        pump(&mut server);
        let mut again = vec![0; super::MAX_DATAGRAM];
        let len = client.socket.recv(&mut again).expect("a second answer");
        if kept {
            // The kept connection answers with its HelloRetryRequest:
            // only the record sequence number differs. A stateless one
            // seals a fresh cookie.
            assert_eq!(again[13..len], retry[13..]);
        }
        assert_eq!(counts(&server), (ordinary, retries));
        reached("ech retransmitted");
    }
    client.send();
    pump(&mut server);
    let handshakes = (ordinary + 1).min(max);
    let retries = if kept { retries - 1 } else { retries };
    assert_eq!(counts(&server), (handshakes, retries));
    if ordinary + 1 > max {
        reached("ech handshake evicted");
    }
    let outcome = client.finish();
    if offer == EchOffer::Stale {
        assert!(matches!(outcome, Err(Error::RejectedEch(_))), "{outcome:?}");
        assert_eq!(client.conn.ech_status(), EchStatus::Rejected);
        assert!(
            server
                .remove(client.socket.local_addr().expect("a"))
                .is_some()
        );
        reached("ech rejected");
    } else {
        outcome.expect("handshake");
        client.send();
        connected(&mut server, &client);
        let addr = client.socket.local_addr().expect("address");
        let status = server.connection(addr).expect("connected").ech_status();
        let expected = match offer {
            EchOffer::Current => [EchStatus::Accepted, EchStatus::Accepted],
            EchOffer::Grease => [EchStatus::Rejected, EchStatus::Grease],
            _ => [EchStatus::NotOffered, EchStatus::NotOffered],
        };
        assert_eq!([status, client.conn.ech_status()], expected);
        reached(match offer {
            EchOffer::Current => "ech accepted",
            EchOffer::Grease => "ech grease",
            _ => "ech not offered",
        });
    }
    assert_eq!(server.ech_retries(), retries);

    // The pending ordinary handshake completes unless the client under
    // test replaced it at the handshake limit.
    if let Some(plain) = plain.as_mut()
        && max > 1
    {
        plain.finish().expect("ordinary handshake");
        plain.send();
        connected(&mut server, plain);
        reached("ech ordinary handshake kept");
    }

    // An evicted retry's second ClientHello finds nothing.
    if flood > cap {
        let before = counts(&server);
        flooding[0].send();
        pump(&mut server);
        assert_eq!(counts(&server), before);
        reached("ech retry evicted");
    }

    if flags & 4 != 0 {
        server.set_handshake_timeout(Duration::from_millis(20));
        let mut late = Peer::new(&accepted, &server);
        late.send();
        pump(&mut server);
        let before = server.ech_retries();
        assert!(before >= 1);
        std::thread::sleep(Duration::from_millis(40));
        pump(&mut server);
        assert_eq!(server.ech_retries(), before - 1);
        reached("ech retry expired");
    }
}
