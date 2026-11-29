//! Encrypted Client Hello through the Tokio event server and session
//! listener: unverified ECH retries (`set_max_ech_retries`,
//! `ech_retries`) next to pending handshakes, and `UdpSession::ech_status`.
//!
//! The constructor selector picks what the client under test offers (none,
//! the server's keys, stale keys or GREASE) and flag bit 0 RustCrypto for
//! both sides. The input after the MTU byte holds the ECH retry limit
//! (modulo 5; 0 is raised to 1), the handshake limit (1 + the byte modulo
//! 3), the number of flooding clients (modulo 7) and flags: bit 0 a
//! pending handshake without ECH first, bit 1 the first ClientHello sent
//! twice, bit 2 a lowered retry limit at the end, bit 3 an ECH retry left
//! to expire.
//!
//! Checked properties: only a first ClientHello whose offer the server
//! accepts is kept, as an ECH retry and never as a pending handshake; ECH
//! retries never exceed their limit and never evict a pending handshake,
//! which still completes; a retransmitted first ClientHello is answered
//! again and keeps nothing more; the second ClientHello turns the retry
//! into a pending handshake under the handshake limit; a lowered retry
//! limit evicts at once; an unanswered retry expires; the handshake ends
//! with the expected ECH status on the client, the event server and an
//! accepted session (stale keys: `RejectedEch` on the client).

use browntls_core::ech::EchStatus;
use browntls_core::{Error, ServerConfig};
use browntls_tokio::dtls::{SessionLimits, UdpListener};

use super::*;
use crate::tls_dtls::setup::EchOffer;

/// Flooding clients at most.
const MAX_FLOOD: usize = 6;

/// A low-level client and its socket, connected to the server.
struct Peer {
    conn: ClientConnection,
    socket: UdpSocket,
}

impl Peer {
    async fn new(config: &Arc<ClientConfig>, server: &UdpServer) -> Self {
        let socket = connected_socket(server.socket().local_addr().unwrap()).await;
        let conn = ClientConnection::new(config.clone(), setup::localhost()).expect("client");
        Self { conn, socket }
    }

    /// Sends what the client queued; returns the datagrams.
    async fn send(&mut self) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        let mut out = Vec::new();
        while self
            .conn
            .write_datagram(&mut out, Duration::ZERO)
            .expect("write")
        {
            bounded(self.socket.send(&out)).await.expect("send");
            sent.push(std::mem::take(&mut out));
        }
        sent
    }

    async fn recv(&self) -> Vec<u8> {
        let mut buf = vec![0; 65535];
        let len = bounded(self.socket.recv(&mut buf))
            .await
            .expect("a datagram from the server");
        buf.truncate(len);
        buf
    }

    /// Reads the server's next datagram.
    async fn read(&mut self) -> Result<Vec<u8>, Error> {
        let buf = self.recv().await;
        self.conn
            .read_datagram(&mut buf.clone(), Duration::ZERO)
            .map(|_| buf)
    }

    /// Sends what the client queued and reads the server's answer.
    async fn exchange(&mut self, server: &mut UdpServer) -> Result<Vec<u8>, Error> {
        self.send().await;
        alongside(server, self.read()).await
    }

    /// Reads until the handshake completes or fails.
    async fn finish(&mut self, server: &mut UdpServer) -> Result<(), Error> {
        alongside(server, async {
            while self.conn.is_handshaking() {
                self.read().await?;
            }
            Ok(())
        })
        .await
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }
}

/// Runs `client` while the server, which sends one datagram per peer and
/// pass, runs too, expecting no event.
async fn alongside<T>(server: &mut UdpServer, client: impl Future<Output = T>) -> T {
    server.set_read_timeout(None);
    let mut client = pin!(client);
    // Cancelling `next_event` keeps the server's state.
    let mut event = pin!(server.next_event());
    bounded(poll_fn(|cx| {
        if let Poll::Ready(result) = client.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        if let Poll::Ready(event) = event.as_mut().poll(cx) {
            panic!("unexpected {event:?}");
        }
        Poll::Pending
    }))
    .await
}

/// Polls the server for a moment, in which it runs its timers first and
/// reads what waits on its socket, expecting no event.
async fn pump(server: &mut UdpServer) {
    server.set_read_timeout(Some(Duration::from_millis(10)));
    match bounded(server.next_event()).await {
        Err(err) => assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}"),
        Ok(event) => panic!("unexpected {event:?}"),
    }
}

fn counts(server: &UdpServer) -> (usize, usize) {
    (server.handshakes(), server.ech_retries())
}

pub(super) async fn exercise(constructor: usize, flags: u8, mut input: Input<'_>) {
    let rustcrypto = flags & 1 != 0;
    let offer = EchOffer::ALL[constructor % EchOffer::ALL.len()];
    let cap = input.choose(5).max(1);
    let max = 1 + input.choose(3);
    let flood = input.choose(MAX_FLOOD + 1);
    let options = input.byte();
    let (accepted, server_config) = setup::ech_configs(rustcrypto, EchOffer::Current);
    let (plain_config, _) = setup::ech_configs(rustcrypto, EchOffer::None);
    let (config, _) = setup::ech_configs(rustcrypto, offer);
    let mut server = UdpServer::new(server_config.clone(), socket().await).expect("server");
    server.set_handshake_timeout(LIMIT);
    server.set_ech_retry_timeout(LIMIT);
    server.set_max_handshakes(max);
    server.set_max_ech_retries(cap);

    let mut plain = None;
    if options & 1 != 0 {
        let mut peer = Peer::new(&plain_config, &server).await;
        peer.exchange(&mut server).await.expect("HelloRetryRequest");
        assert_eq!(counts(&server), (0, 0));
        peer.exchange(&mut server).await.expect("ServerHello");
        assert_eq!(counts(&server), (1, 0));
        plain = Some(peer);
    }
    let pending = usize::from(plain.is_some());

    let mut flooding = Vec::new();
    for n in 0..flood {
        let mut peer = Peer::new(&accepted, &server).await;
        peer.exchange(&mut server).await.expect("HelloRetryRequest");
        assert_eq!(counts(&server), (pending, (n + 1).min(cap)), "flood {n}");
        flooding.push(peer);
        reached("ech flood");
    }

    let kept = offer == EchOffer::Current;
    let mut client = Peer::new(&config, &server).await;
    let hello = client.send().await;
    let retry = alongside(&mut server, client.read())
        .await
        .expect("HelloRetryRequest");
    let retries = flood.min(cap);
    let retries = if kept {
        (retries + 1).min(cap)
    } else {
        retries
    };
    assert_eq!(counts(&server), (pending, retries));
    if options & 2 != 0 {
        for datagram in &hello {
            bounded(client.socket.send(datagram)).await.expect("send");
        }
        let again = alongside(&mut server, client.recv()).await;
        if kept {
            // Only the record sequence number differs.
            assert_eq!(again[13..], retry[13..]);
        }
        assert_eq!(counts(&server), (pending, retries));
        reached("ech retransmitted");
    }
    // The first datagram of the server's flight.
    let first = client.exchange(&mut server).await;
    let retries = retries - usize::from(kept);
    assert_eq!(counts(&server), ((pending + 1).min(max), retries));
    let outcome = match first {
        Ok(_) => client.finish(&mut server).await,
        Err(err) => Err(err),
    };
    if offer == EchOffer::Stale {
        assert!(matches!(outcome, Err(Error::RejectedEch(_))), "{outcome:?}");
        assert!(server.remove(client.addr()).is_some());
        reached("ech rejected");
    } else {
        outcome.expect("handshake");
        client.send().await;
        connected(next(&mut server).await, client.addr());
        let status = server.connection(client.addr()).unwrap().ech_status();
        assert_eq!(status, server_status(offer));
        assert_eq!(client.conn.ech_status(), client_status(offer));
        reached("ech handshake");
    }
    if let Some(plain) = plain.as_mut()
        && max > 1
    {
        plain.finish(&mut server).await.expect("pending handshake");
        plain.send().await;
        connected(next(&mut server).await, plain.addr());
        reached("ech pending handshake kept");
    }
    if flood > cap {
        let before = counts(&server);
        flooding[0].send().await;
        pump(&mut server).await;
        assert_eq!(counts(&server), before);
        reached("ech retry evicted");
    }
    if options & 4 != 0 {
        server.set_max_ech_retries(1);
        assert!(server.ech_retries() <= 1);
        reached("ech limit lowered");
    }
    if options & 8 != 0 {
        server.set_handshake_timeout(Duration::from_millis(20));
        let mut late = Peer::new(&accepted, &server).await;
        late.exchange(&mut server).await.expect("HelloRetryRequest");
        let before = server.ech_retries();
        assert!(before >= 1);
        tokio::time::sleep(Duration::from_millis(40)).await;
        pump(&mut server).await;
        assert_eq!(server.ech_retries(), before - 1);
        reached("ech retry expired");
    }
    let _ = format!("{server:?}");
    if offer != EchOffer::Stale {
        session(config, server_config, offer).await;
    }
}

async fn next(server: &mut UdpServer) -> ServerEvent {
    server.set_read_timeout(Some(LIMIT));
    bounded(server.next_event()).await.expect("an event")
}

fn server_status(offer: EchOffer) -> EchStatus {
    match offer {
        EchOffer::None => EchStatus::NotOffered,
        EchOffer::Current => EchStatus::Accepted,
        EchOffer::Stale | EchOffer::Grease => EchStatus::Rejected,
    }
}

fn client_status(offer: EchOffer) -> EchStatus {
    match offer {
        EchOffer::None => EchStatus::NotOffered,
        EchOffer::Current => EchStatus::Accepted,
        EchOffer::Stale => EchStatus::Rejected,
        EchOffer::Grease => EchStatus::Grease,
    }
}

/// A session accepted through the listener reports the ECH status.
async fn session(config: Arc<ClientConfig>, server_config: Arc<ServerConfig>, offer: EchOffer) {
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let limits = SessionLimits {
        max_sessions: 1,
        accept_queue: 1,
        receive_queue: 1,
        command_queue: 1,
    };
    let (mut listener, driver) =
        UdpListener::new(server_config, transport, limits).expect("listener");
    let mut client = UdpClient::new(
        config,
        setup::localhost(),
        connected_socket(server_addr).await,
    )
    .expect("client");
    client.set_timeout(Some(LIMIT));
    let mut driver = Box::pin(driver.run());
    sessions::drive(driver.as_mut(), async {
        let (handshake, accepted) = together(client.complete_handshake(), listener.accept()).await;
        handshake.expect("ECH session handshake");
        let session = accepted.expect("session");
        drop(listener);
        assert_eq!(session.ech_status(), server_status(offer));
        assert_eq!(client.connection().ech_status(), client_status(offer));
        bounded(session.close()).await.expect("close");
        reached("ech session");
    })
    .await;
    bounded(driver).await.expect("driver shutdown");
}
