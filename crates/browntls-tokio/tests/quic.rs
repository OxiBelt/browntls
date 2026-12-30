//! The fake carrier exchanges only level-tagged CRYPTO bytes. It takes
//! partial writes, stalls at each handoff and has no Tokio task budget.
#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "quic/clients.rs"]
mod clients;
mod common;
#[path = "quic/custom.rs"]
mod custom;
#[path = "quic/parts.rs"]
mod parts;

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use browntls_core::quic::{Connection, Install, Level, OneRttPacketKeys, PathMode, Version};
use browntls_core::revocation::RevocationStatus;
use browntls_core::version::TLS13;
use browntls_core::{ClientConfig, ServerConfig};
use browntls_tokio::quic::{Acceptor, Connector, CryptoIo, Error, PendingAcceptance, Session};
use common::{Pki, localhost};
use tokio::time::timeout;

#[derive(Default)]
struct Queue {
    frames: VecDeque<(Level, Vec<u8>)>,
    reader: Option<Waker>,
}

type Pipe = Arc<Mutex<Queue>>;

struct Carrier {
    incoming: Pipe,
    outgoing: Pipe,
    installed: Vec<Level>,
    application: Option<Install>,
    early: usize,
    validations: Vec<Vec<u8>>,
    version: Version,
    blocked: bool,
    immediate: bool,
    eku: bool,
    #[cfg(feature = "quic-extended-key-update")]
    generation: u64,
    reject: bool,
    write_size: usize,
    writes: usize,
    key_polls: usize,
    parameter_polls: usize,
}

impl Carrier {
    fn new(incoming: Pipe, outgoing: Pipe, version: Version) -> Self {
        Self {
            incoming,
            outgoing,
            installed: Vec::new(),
            application: None,
            early: 0,
            validations: Vec::new(),
            version,
            blocked: false,
            immediate: false,
            eku: false,
            #[cfg(feature = "quic-extended-key-update")]
            generation: 0,
            reject: false,
            write_size: 7,
            writes: 0,
            key_polls: 0,
            parameter_polls: 0,
        }
    }

    fn stall(&mut self, cx: &Context<'_>) -> bool {
        if self.immediate {
            return false;
        }
        self.blocked = !self.blocked;
        if self.blocked {
            cx.waker().wake_by_ref();
        }
        self.blocked
    }
}

fn pair() -> (Carrier, Carrier) {
    let a = Pipe::default();
    let b = Pipe::default();
    (
        Carrier::new(a.clone(), b.clone(), Version::V2),
        Carrier::new(b, a, Version::V1),
    )
}

impl CryptoIo for Carrier {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut queue = self.incoming.lock().unwrap();
        if let Some((received, bytes)) = queue.frames.pop_front() {
            assert_eq!(received, level);
            out[..bytes.len()].copy_from_slice(&bytes);
            return Poll::Ready(Ok(bytes.len()));
        }
        queue.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(
            level,
            self.installed.last().copied().unwrap_or(Level::Initial)
        );
        assert!(!data.is_empty());
        if self.stall(cx) {
            return Poll::Pending;
        }
        self.writes += 1;
        let n = self.write_size.min(data.len());
        let mut queue = self.outgoing.lock().unwrap();
        queue.frames.push_back((level, data[..n].to_vec()));
        if let Some(waker) = queue.reader.take() {
            waker.wake()
        }
        Poll::Ready(Ok(n))
    }

    fn selected_version(&self) -> Version {
        // V1 is a provisional server hint until validation selects V2.
        assert!(self.version == Version::V2 || !self.validations.is_empty());
        self.version
    }

    fn poll_validate_parameters(
        &mut self,
        cx: &mut Context<'_>,
        params: &[u8],
    ) -> Poll<io::Result<bool>> {
        self.parameter_polls += 1;
        if self.stall(cx) {
            return Poll::Pending;
        }
        self.validations.push(params.to_vec());
        self.version = Version::V2;
        Poll::Ready(Ok(!self.reject))
    }

    fn poll_ready_keys(&mut self, cx: &mut Context<'_>, _: &Install) -> Poll<io::Result<()>> {
        self.key_polls += 1;
        if self.stall(cx) {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn install_keys(&mut self, keys: Install) {
        if matches!(keys, Install::ZeroRtt(_)) {
            assert_eq!(self.installed, []);
            self.early += 1;
            return;
        }
        self.installed.push(match &keys {
            Install::Handshake(_) => Level::Handshake,
            Install::OneRtt { next, .. } => {
                assert_eq!(next.is_none(), self.eku);
                Level::OneRtt
            }
            #[cfg(feature = "quic-extended-key-update")]
            Install::Extended(update) => {
                assert_eq!(self.generation + 1, update.generation);
                self.generation = update.generation;
                Level::OneRtt
            }
            _ => panic!("unexpected key installation"),
        });
        if keys.one_rtt_packet_keys(PathMode::SinglePath).is_some() {
            self.application = Some(keys);
        }
    }
}

fn exchange(sender: &Carrier, receiver: &Carrier) {
    fn keys(io: &Carrier) -> OneRttPacketKeys<'_> {
        let installed = io.application.as_ref().unwrap();
        installed.one_rtt_packet_keys(PathMode::Multipath).unwrap()
    }
    let (send, recv) = (keys(sender), keys(receiver));
    for path in [0, 1] {
        let mut data = b"packet".to_vec();
        let tag = send
            .encrypt_in_place_for_path(path, 0, b"h", &mut data)
            .unwrap();
        data.extend_from_slice(tag.as_ref());
        assert!(
            recv.decrypt_in_place_for_path(path ^ 1, 0, b"h", &mut data.clone())
                .is_err()
        );
        assert_eq!(
            recv.decrypt_in_place_for_path(path, 0, b"h", &mut data)
                .unwrap(),
            b"packet"
        );
    }
}

fn configs() -> (Connector, Arc<ServerConfig>) {
    let pki = Pki::new();
    let mut client = pki.client_config(&TLS13);
    let mut server = pki.server_config(&TLS13);
    client.alpn_protocols = vec![b"h3".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    (Connector::new(Arc::new(client)), Arc::new(server))
}

// Drop and recreate the future on every Pending, including mid-write,
// during parameter validation, and with key ownership outstanding.
async fn resume(session: &mut Session<Carrier>) -> Result<(), Error> {
    poll_fn(|cx| std::pin::pin!(session.handshake()).poll(cx)).await
}

/// A client whose verifier asks for live certificate status, and refuses
/// a certificate without it when `strict`.
fn live_status_config(pki: &Pki, strict: bool) -> ClientConfig {
    use browntls_core::client::WebPkiServerVerifier;
    use browntls_core::revocation::{RevocationDigests, RevocationPolicy};
    use browntls_core::time_provider::DefaultTimeProvider;

    #[cfg(feature = "native")]
    let digests = RevocationDigests::native();
    #[cfg(not(feature = "native"))]
    let digests = RevocationDigests::rustcrypto();
    let policy = RevocationPolicy::new(digests).with_live_ocsp(Arc::new(DefaultTimeProvider));
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(pki.roots()), common::provider())
            .with_revocation_policy(if strict { policy } else { policy.best_effort() })
            .build()
            .unwrap();
    ClientConfig::builder_with_provider(common::provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_webpki_verifier(verifier)
        .with_no_client_auth()
}

/// Drives both sides to completion, or to the first error of either.
async fn handshakes(
    client: &mut Session<Carrier>,
    server: &mut Session<Carrier>,
) -> Result<(), Error> {
    timeout(Duration::from_secs(10), async {
        tokio::try_join!(resume(client), resume(server)).map(|_| ())
    })
    .await
    .unwrap()
}

fn check(session: &Session<Carrier>, expected: u8) {
    assert!(session.is_complete());
    assert_eq!(session.selected_suite_supports_multipath(), Some(true));
    assert_eq!(
        session.connection().fresh_quic_transport_parameters(),
        Some([expected].as_slice())
    );
    assert_eq!(session.connection().original_version(), Version::V1);
    assert_eq!(session.connection().version(), Version::V2);
    assert_eq!(session.io().installed, [Level::Handshake, Level::OneRtt]);
    assert_eq!(session.io().key_polls, 4);
    assert_eq!(session.io().parameter_polls, 2);
    assert_eq!(session.io().validations, [vec![expected]]);
    assert!(session.io().writes > 1);
}

#[tokio::test]
async fn repeated_cancellation_preserves_offsets_and_key_order() {
    let (connector, config) = configs();
    assert!(connector.supports_quic_multipath());
    assert!(Acceptor::new(config.clone()).supports_quic_multipath());
    for lazy in [false, true] {
        let (c, s) = pair();
        let mut client = connector
            .connect(localhost(), Version::V1, vec![1], c)
            .unwrap();
        let server = async {
            let mut session = if lazy {
                let mut pending = PendingAcceptance::new(Version::V1, s);
                poll_fn(|cx| std::pin::pin!(pending.accept()).poll(cx))
                    .await
                    .unwrap();
                pending.accept().await.unwrap();
                let hello = pending.accepted_mut().unwrap();
                assert_eq!(hello.quic_transport_parameters(), [1]);
                hello.reject_early_data();
                assert!(config.supports_quic_multipath());
                pending.into_session(config.clone(), vec![2]).unwrap()
            } else {
                Acceptor::new(config.clone())
                    .accept(Version::V1, vec![2], s)
                    .unwrap()
            };
            session.set_resumption_data(b"opaque").unwrap();
            resume(&mut session).await.unwrap();
            session
        };
        let (client_result, server) = timeout(Duration::from_secs(10), async {
            tokio::join!(resume(&mut client), server)
        })
        .await
        .unwrap();
        client_result.unwrap();
        client.handshake().await.unwrap();
        check(&client, 2);
        check(&server, 1);
        exchange(client.io(), server.io());
        exchange(server.io(), client.io());

        // A post-handshake step can keep driving tickets.
        timeout(Duration::from_secs(10), async {
            while matches!(client.connection(), Connection::Client(c)
                if c.tls13_tickets_received() == 0)
            {
                client.step().await.unwrap();
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn rejected_parameters_stop_before_server_flight() {
    let (connector, config) = configs();
    let (c, mut s) = pair();
    s.reject = true;
    let mut client = connector
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let mut server = Acceptor::new(config)
        .accept(Version::V1, vec![2], s)
        .unwrap();
    let result = timeout(Duration::from_secs(10), async {
        tokio::select! {
            result = client.handshake() => panic!("client finished first: {result:?}"),
            result = server.handshake() => result,
        }
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::ParametersRejected)));
    assert!(matches!(server.step().await, Err(Error::Misuse(_))));
    assert_eq!(server.io().writes, 0);
    assert!(server.io().installed.is_empty());
}

#[tokio::test]
async fn zero_progress_and_terminal_errors_are_not_retried() {
    let (connector, config) = configs();
    let (mut c, s) = pair();
    c.write_size = 0;
    let mut client = connector
        .connect(localhost(), Version::V1, vec![], c)
        .unwrap();
    assert!(
        matches!(client.step().await, Err(Error::Io(e)) if e.kind() == io::ErrorKind::WriteZero)
    );
    assert!(matches!(client.handshake().await, Err(Error::Misuse(_))));
    let mut pending = PendingAcceptance::new(Version::V1, s);
    assert!(
        matches!(pending.accept().await, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
    assert!(matches!(pending.accept().await, Err(Error::Misuse(_))));
    assert!(matches!(
        pending.into_session(config, vec![]),
        Err(Error::Misuse(_))
    ));
}

#[tokio::test]
async fn exhausted_budget_respects_coop_and_full_polls_are_bounded() {
    let (connector, _) = configs();
    let (mut c, _) = pair();
    c.immediate = true;
    c.write_size = 1;
    let mut session = connector
        .connect(localhost(), Version::V1, vec![], c)
        .unwrap();
    tokio::spawn(async move {
        poll_fn(|cx| {
            assert!(common::coop::drain_budget(cx) > 0);
            assert!(session.poll_handshake(cx).is_pending());
            if cfg!(feature = "coop") {
                assert_eq!(session.io().writes, 0);
            } else {
                assert_eq!(session.io().writes, 64);
            }
            Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
        poll_fn(|cx| {
            let before = session.io().writes;
            assert!(session.poll_handshake(cx).is_pending());
            assert_eq!(session.io().writes - before, 64);
            Poll::Ready(())
        })
        .await;
    })
    .await
    .unwrap();
}

#[cfg(feature = "quic-extended-key-update")]
#[tokio::test]
async fn extended_update_after_cancelling_an_idle_read() {
    let pki = Pki::new();
    let mut client_config = pki.client_config(&TLS13);
    let mut server_config = pki.server_config(&TLS13);
    client_config.extended_key_update = true;
    server_config.extended_key_update = true;
    let (mut c, mut s) = pair();
    c.eku = true;
    s.eku = true;
    let mut client = Connector::new(Arc::new(client_config))
        .connect(localhost(), Version::V1, vec![1], c)
        .unwrap();
    let mut server = Acceptor::new(Arc::new(server_config))
        .accept(Version::V1, vec![2], s)
        .unwrap();

    async fn drive(session: &mut Session<Carrier>) {
        while session.io().generation == 0 {
            poll_fn(|cx| std::pin::pin!(session.step()).poll(cx))
                .await
                .unwrap();
        }
    }

    timeout(Duration::from_secs(10), async {
        tokio::try_join!(resume(&mut client), resume(&mut server)).unwrap();
        for session in [&mut client, &mut server] {
            assert!(session.start_extended_key_update().is_err());
            session.confirm_handshake().unwrap();
        }
        poll_fn(|cx| {
            assert!(client.poll_step(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        client.start_extended_key_update().unwrap();
        tokio::join!(drive(&mut client), drive(&mut server));
        exchange(client.io(), server.io());
        server.confirm_extended_key_update(1).unwrap();
        exchange(server.io(), client.io());
        client.confirm_extended_key_update(1).unwrap();
        for session in [&mut client, &mut server] {
            assert!(session.discard_exporter(0));
            assert!(!session.discard_exporter(0));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unavailable_status_keeps_the_verifier_policy() {
    #[cfg(feature = "ocsp")]
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pki = Pki::new();
    for strict in [false, true] {
        let config = live_status_config(&pki, strict);
        let connector = Connector::new(Arc::new(config));
        #[cfg(feature = "ocsp")]
        let fetches = Arc::new(AtomicUsize::new(0));
        #[cfg(feature = "ocsp")]
        let connector = {
            let count = fetches.clone();
            let fetcher = browntls_tokio::revocation::RevocationFetcher::new(move |_, _| {
                count.fetch_add(1, Ordering::SeqCst);
                async {
                    tokio::task::yield_now().await;
                    Err(io::ErrorKind::Unsupported.into())
                }
            });
            connector.revocation_fetcher(Arc::new(fetcher))
        };
        let (c, mut s) = pair();
        // Keep the certificate and Finished together. The adapter must
        // retain their suffix across parameter validation and the fetch.
        s.write_size = 8192;
        let mut client = connector
            .connect(localhost(), Version::V1, vec![1], c)
            .unwrap();
        let mut server = Acceptor::new(Arc::new(pki.server_config(&TLS13)))
            .accept(Version::V1, vec![2], s)
            .unwrap();
        let result = handshakes(&mut client, &mut server).await;
        if strict {
            assert!(matches!(result, Err(Error::Tls { .. })));
            assert!(client.connection().alert().is_some());
            assert!(!client.is_complete());
        } else {
            result.unwrap();
            assert_eq!(
                client.connection().peer_revocation_status(),
                Some(RevocationStatus::Indeterminate)
            );
        }
        #[cfg(feature = "ocsp")]
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }
}
