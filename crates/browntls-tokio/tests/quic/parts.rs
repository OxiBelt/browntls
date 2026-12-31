//! Sessions taken apart, and finished by driving the parts by hand.

use browntls_core::quic::{Driver, Event, ServerConnection};
use browntls_core::revocation::RevocationResponse;
use browntls_tokio::quic::SessionParts;

use super::*;

/// What the sessions held when they were taken apart.
#[derive(Debug, Default)]
struct Seen {
    fresh: bool,
    partial_write: bool,
    keys: bool,
    early_keys: bool,
    parameters: bool,
    input: bool,
    complete: bool,
}

impl Seen {
    fn note(&mut self, parts: &SessionParts<Carrier>) {
        match &parts.event {
            // No TLS handshake message starts in the middle of a write.
            Some(Event::Write { level, bytes }) => {
                assert!(!bytes.is_empty());
                self.partial_write |= *level == Level::Initial && !matches!(bytes[0], 1 | 2);
            }
            Some(Event::Keys(Install::ZeroRtt(_))) => self.early_keys = true,
            Some(Event::Keys(_)) => self.keys = true,
            Some(Event::ValidateParameters(_)) => self.parameters = true,
            Some(event) => panic!("held {event:?}"),
            None => (),
        }
        if let Some((_, bytes)) = &parts.input {
            assert!(!bytes.is_empty());
            self.input = true;
        }
        self.fresh |= parts.event.is_none() && parts.io.writes == 0;
        self.complete |= parts.complete;
        assert!(!parts.failed);
    }
}

fn tickets(driver: &Driver) -> Option<u32> {
    match driver.connection() {
        Connection::Client(client) => Some(client.tls13_tickets_received()),
        Connection::Server(_) => None,
    }
}

/// Drives the parts to handshake completion, and to a client's first
/// ticket if `ticket` is set.
async fn finish(mut parts: SessionParts<Carrier>, ticket: bool) -> (Driver, Carrier) {
    let (driver, io) = (&mut parts.driver, &mut parts.io);
    while !parts.complete || (ticket && tickets(driver) == Some(0)) {
        let event = match parts.event.take() {
            Some(event) => event,
            None => driver.next_event().unwrap(),
        };
        match event {
            Event::Read(level) => {
                let (held, bytes) = match parts.input.take() {
                    Some(input) => input,
                    None => {
                        let mut bytes = vec![0; 8192];
                        let n = poll_fn(|cx| io.poll_read(cx, level, &mut bytes))
                            .await
                            .unwrap();
                        bytes.truncate(n);
                        (level, bytes)
                    }
                };
                assert_eq!(held, level);
                if level == Level::Initial && tickets(driver).is_some() {
                    driver.set_version(io.selected_version()).unwrap();
                }
                let n = driver.read(level, &bytes).unwrap();
                if n < bytes.len() {
                    parts.input = Some((level, bytes[n..].to_vec()));
                }
            }
            Event::Write { level, bytes } => {
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    let n = poll_fn(|cx| io.poll_write(cx, level, rest)).await.unwrap();
                    rest = &rest[n..];
                }
            }
            Event::Keys(keys) => {
                poll_fn(|cx| io.poll_ready_keys(cx, &keys)).await.unwrap();
                io.install_keys(keys);
            }
            Event::ValidateParameters(params) => {
                let accept = poll_fn(|cx| io.poll_validate_parameters(cx, &params))
                    .await
                    .unwrap();
                driver.set_version(io.selected_version()).unwrap();
                driver.validate_parameters(accept).unwrap();
            }
            Event::Revocation(query) => driver
                .resolve_peer_revocation(query.id(), RevocationResponse::Unavailable)
                .unwrap(),
            Event::HandshakeComplete => parts.complete = true,
        }
    }
    (parts.driver, parts.io)
}

/// Polls `session` for `steps` steps, or until its handshake completes,
/// and its peer beside it.
async fn steps(session: &mut Session<Carrier>, peer: &mut Session<Carrier>, steps: usize) {
    for _ in 0..steps {
        poll_fn(|cx| {
            if !session.is_complete()
                && let Poll::Ready(result) = session.poll_step(cx)
            {
                result.unwrap();
            }
            if let Poll::Ready(result) = peer.poll_handshake(cx) {
                result.unwrap();
            }
            Poll::Ready(())
        })
        .await;
        // A fresh cooperative budget for each step.
        tokio::task::yield_now().await;
    }
}

/// Takes the first session of `start` apart after every number of steps
/// its handshake has, and finishes by hand each time. `check` sees the
/// result.
async fn every_step(
    start: impl AsyncFn() -> (Session<Carrier>, Session<Carrier>),
    check: impl Fn(&Driver, &Carrier),
) -> Seen {
    let mut seen = Seen::default();
    for count in 0.. {
        assert!(count < 2000, "never completed: {seen:?}");
        let (mut session, mut peer) = start().await;
        steps(&mut session, &mut peer, count).await;
        let parts = session.into_parts();
        seen.note(&parts);
        let last = parts.complete;
        let (driver, io) = timeout(Duration::from_secs(10), async {
            let (parts, peer) = tokio::join!(finish(parts, true), resume(&mut peer));
            peer.unwrap();
            parts
        })
        .await
        .unwrap();
        assert!(!driver.connection().is_handshaking());
        assert_eq!(driver.connection().version(), Version::V2);
        assert_eq!(io.installed, [Level::Handshake, Level::OneRtt]);
        assert_eq!(io.validations.len(), 1);
        exchange(&io, peer.io());
        exchange(peer.io(), &io);
        check(&driver, &io);
        if last {
            break;
        }
    }
    assert!(
        seen.fresh && seen.keys && seen.parameters && seen.complete,
        "{seen:?}"
    );
    seen
}

/// Both sides are taken apart, with fragments that split messages and
/// ones that join a flight.
#[tokio::test]
async fn a_session_can_be_taken_apart_after_any_step() {
    let (connector, config) = configs();
    for (is_client, size) in [(true, 97), (true, 8192), (false, 97)] {
        let start = async || {
            let (mut c, mut s) = pair();
            (c.write_size, s.write_size) = (size, size);
            let client = connector
                .connect(localhost(), Version::V1, vec![1], c)
                .unwrap();
            let server = Acceptor::new(config.clone())
                .accept(Version::V1, vec![2], s)
                .unwrap();
            if is_client {
                (client, server)
            } else {
                (server, client)
            }
        };
        let seen = every_step(start, |_, io| assert_eq!(io.early, 0)).await;
        assert_eq!(seen.partial_write, size == 97, "{seen:?}");
        // The server's flight continues behind its parameters.
        assert!(seen.input || !is_client, "{seen:?}");
        assert!(!seen.early_keys);
    }
}

/// 0-RTT keys that were not installed yet are not lost on either side.
#[tokio::test]
async fn early_keys_survive_taking_a_session_apart() {
    let pki = Pki::new();
    let mut client = pki.client_config(&TLS13);
    client.enable_early_data = true;
    let connector = Connector::new(Arc::new(client));
    let mut server = pki.server_config(&TLS13);
    server.max_early_data_size = u32::MAX;
    let server = Arc::new(server);
    // Tickets are bound to the version negotiated, which is V2 here.
    let sessions = || {
        let (mut c, mut s) = pair();
        (c.write_size, s.write_size) = (97, 97);
        let client = connector
            .connect(localhost(), Version::V2, vec![1], c)
            .unwrap();
        let mut conn = ServerConnection::new(server.clone(), Version::V2, vec![2]).unwrap();
        conn.set_zero_rtt_check(|_| true);
        (client, Session::new(Driver::server(conn).unwrap(), s))
    };
    for is_client in [true, false] {
        let start = async || {
            // Each connection has a new ticket to use.
            let (mut client, mut server) = sessions();
            handshakes(&mut client, &mut server).await.unwrap();
            let _ = finish(client.into_parts(), true).await;
            let (client, server) = sessions();
            if is_client {
                (client, server)
            } else {
                (server, client)
            }
        };
        let seen = every_step(start, |driver, io| {
            assert_eq!(io.early, 1);
            assert!(match driver.connection() {
                Connection::Client(client) => client.is_early_data_accepted(),
                Connection::Server(server) => server.is_early_data_accepted(),
            });
        })
        .await;
        assert!(seen.early_keys, "{seen:?}");
    }
}

/// The query of a dropped lookup is the caller's to answer.
#[cfg(feature = "ocsp")]
#[tokio::test]
async fn an_outstanding_status_query_is_handed_over() {
    use browntls_tokio::revocation::RevocationFetcher;

    let pki = Pki::new();
    let stalled = RevocationFetcher::new(|_, _| std::future::pending());
    let (c, mut s) = pair();
    s.write_size = 8192;
    let mut client = Connector::new(Arc::new(live_status_config(&pki, false)))
        .revocation_fetcher(Arc::new(stalled))
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let mut server = Acceptor::new(Arc::new(pki.server_config(&TLS13)))
        .accept(Version::V1, vec![2], s)
        .unwrap();
    let mut count = 0;
    while client.connection().pending_revocation().is_none() {
        steps(&mut client, &mut server, 1).await;
        count += 1;
        assert!(count < 10_000);
    }
    // One more, for the session to begin the lookup.
    steps(&mut client, &mut server, 1).await;
    let parts = client.into_parts();
    assert!(matches!(parts.event, Some(Event::Revocation(_))));
    assert!(parts.input.is_some());
    let ((driver, io), result) = timeout(Duration::from_secs(10), async {
        // Clients that check revocation are sent no tickets.
        tokio::join!(finish(parts, false), resume(&mut server))
    })
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(
        driver.connection().peer_revocation_status(),
        Some(RevocationStatus::Indeterminate)
    );
    exchange(&io, server.io());
}

/// After a failure the parts hold what closing the connection needs and
/// no unfinished work.
#[tokio::test]
async fn a_failed_session_gives_its_carrier_and_alert() {
    let pki = Pki::new();
    let untrusting = ClientConfig::builder_with_provider(common::provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(browntls_core::RootCertStore::empty())
        .with_no_client_auth();
    let (c, mut s) = pair();
    s.write_size = 8192;
    let mut client = Connector::new(Arc::new(untrusting))
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let mut server = Acceptor::new(Arc::new(pki.server_config(&TLS13)))
        .accept(Version::V1, vec![2], s)
        .unwrap();
    let Err(Error::Tls { alert, .. }) = handshakes(&mut client, &mut server).await else {
        panic!("expected a certificate failure");
    };
    let mut parts = client.into_parts();
    assert!(parts.failed && !parts.complete);
    assert!(parts.event.is_none() && parts.input.is_none());
    assert_eq!(parts.driver.connection().alert(), Some(alert));
    assert!(parts.driver.next_event().is_err());
    assert_eq!(parts.io.installed, [Level::Handshake]);

    // A carrier failure is terminal for the session alone.
    let (connector, _) = configs();
    let (mut c, _) = pair();
    c.write_size = 0;
    let mut client = connector
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    assert!(matches!(client.handshake().await, Err(Error::Io(_))));
    let parts = client.into_parts();
    assert!(parts.failed && parts.event.is_none());
    assert_eq!(parts.driver.connection().alert(), None);
}
