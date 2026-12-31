//! Poll and cancel QUIC-TLS waits on paired in-memory CRYPTO queues.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use browntls_core::pki_types::{DnsName, ServerName};
use browntls_core::quic::{ClientConnection, Driver, Install, Level, Version};
use browntls_core::svcb::{
    DnsWireName, Lookup, Policy, PreparedAttempt, Progress, Query, RecordType, Resolution,
};
use browntls_core::{ClientConfig, ClientServerIdentity, ReferenceIdentifier, ServiceIdentity};
use browntls_tokio::quic::{Acceptor, Connector, CryptoIo, Error, PendingAcceptance, Session};
use browntls_tokio::revocation::RevocationFetcher;

use crate::input::Input;

type Queue = Rc<RefCell<VecDeque<(Level, Vec<u8>)>>>;

struct End {
    rx: Queue,
    tx: Queue,
    selected: Version,
    chunk: usize,
    pause: bool,
    reject: bool,
    decisions: usize,
    level: Level,
    generation: u64,
    eku: bool,
}

impl End {
    fn wait(&mut self, cx: &Context<'_>) -> bool {
        self.pause = !self.pause;
        if self.pause {
            cx.waker().wake_by_ref();
        }
        self.pause
    }
}

impl CryptoIo for End {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let Some((actual, data)) = self.rx.borrow_mut().pop_front() else {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        assert_eq!(level, actual);
        out[..data.len()].copy_from_slice(&data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        level: Level,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(level, self.level);
        if self.wait(cx) {
            return Poll::Pending;
        }
        let n = self.chunk.min(data.len());
        assert!(n > 0);
        self.tx.borrow_mut().push_back((level, data[..n].to_vec()));
        Poll::Ready(Ok(n))
    }

    fn selected_version(&self) -> Version {
        self.selected
    }

    fn poll_validate_parameters(
        &mut self,
        cx: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<bool>> {
        if self.wait(cx) {
            return Poll::Pending;
        }
        self.decisions += 1;
        Poll::Ready(Ok(!self.reject))
    }

    fn poll_ready_keys(&mut self, cx: &mut Context<'_>, _: &Install) -> Poll<io::Result<()>> {
        if self.wait(cx) {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn install_keys(&mut self, keys: Install) {
        assert_eq!(
            keys.one_rtt_packet_keys(browntls_core::quic::PathMode::SinglePath)
                .is_some(),
            matches!(keys, Install::OneRtt { .. } | Install::Extended(_))
        );
        match keys {
            Install::Handshake(_) => {
                assert_eq!(self.level, Level::Initial);
                self.level = Level::Handshake;
            }
            Install::OneRtt { next, .. } => {
                assert_eq!(self.level, Level::Handshake);
                assert_eq!(next.is_none(), self.eku);
                self.level = Level::OneRtt;
            }
            Install::Extended(update) => {
                assert_eq!(self.level, Level::OneRtt);
                assert_eq!(self.generation + 1, update.generation);
                self.generation = update.generation;
            }
            Install::ZeroRtt(_) => panic!("unexpected 0-RTT handoff"),
        }
    }
}

fn update(cx: &mut Context<'_>, client: &mut Session<End>, server: &mut Session<End>) {
    client.confirm_handshake().unwrap();
    server.confirm_handshake().unwrap();
    client.start_extended_key_update().unwrap();
    for _ in 0..2048 {
        if client.io().generation == 0
            && let Poll::Ready(result) = pin!(client.step()).poll(cx)
        {
            result.unwrap();
        }
        if server.io().generation == 0
            && let Poll::Ready(result) = server.poll_step(cx)
        {
            result.unwrap();
        }
        if client.io().generation == 1 && server.io().generation == 1 {
            for side in [client, server] {
                side.confirm_extended_key_update(1).unwrap();
                assert!(side.discard_exporter(0));
            }
            return;
        }
    }
    panic!("QUIC update stalled")
}

fn identity(name: ServerName<'static>) -> ClientServerIdentity {
    let reference = ReferenceIdentifier::Dns(DnsName::try_from("localhost").unwrap());
    ClientServerIdentity::new(name, ServiceIdentity::new(vec![reference]).unwrap())
}

/// An h3 attempt for `localhost` from one HTTPS record.
fn attempt(config: Arc<ClientConfig>) -> PreparedAttempt {
    let origin = DnsName::try_from("localhost").unwrap();
    let mut resolution =
        Resolution::https(config, origin, 443, None, Policy::new(&|_, _, _| true)).unwrap();
    let name = DnsWireName::from_wire(b"\x09localhost\0").unwrap();
    let query = Query {
        name,
        record_type: RecordType::Https,
    };
    let answer = Lookup::Answer {
        owner: name,
        records: &[b"\0\x01\0\0\x01\0\x03\x02h3\0\x02\0\0"],
    };
    let Progress::Complete(mut plan) = resolution.advance(query, answer).unwrap() else {
        panic!("expected a QUIC attempt");
    };
    plan.alternatives.remove(0)
}

/// Starts the client by its own driver or in one of a connector's ways:
/// plainly, for a service identity, with an ALPN override, with both, or
/// from a prepared attempt. The last three offer h3.
fn start(
    start: u8,
    config: Arc<ClientConfig>,
    fetcher: Arc<RevocationFetcher>,
    io: End,
) -> Session<End> {
    let name = ServerName::try_from("localhost").unwrap();
    let (v, params) = (Version::V1, vec![1]);
    if start == 5 {
        let conn = ClientConnection::new(config, v, name, params).unwrap();
        return Session::new(Driver::client(conn).unwrap(), io).revocation_fetcher(fetcher);
    }
    let connector = Connector::new(config.clone());
    assert!(connector.supports_quic_multipath());
    let connector = connector.revocation_fetcher(fetcher);
    let h3 = vec![b"h3".to_vec()];
    match start {
        0 => connector.connect(name, v, params, io),
        1 => connector.connect_with_identity(identity(name), v, params, io),
        2 => connector.with_alpn(h3).connect(name, v, params, io),
        3 => connector
            .with_alpn(h3)
            .connect_with_identity(identity(name), v, params, io),
        _ => {
            let mut config = config;
            Arc::make_mut(&mut config).alpn_protocols = h3;
            connector.connect_prepared(&attempt(config), v, params, io)
        }
    }
    .unwrap()
}

/// Flags (lazy, EKU, V1, refuse), with the way to start the client in the
/// high bits, then fragment size minus 16.
pub(super) fn run(input: &mut Input<'_>) {
    let flags = input.byte();
    let lazy = flags & 1 != 0;
    let eku = flags & 2 != 0;
    let selected = if flags & 4 != 0 {
        Version::V1
    } else {
        Version::V2
    };
    let reject = flags & 8 != 0;
    let way = (flags >> 4) % 6;
    let h3 = (2..5).contains(&way);
    let chunk = 16 + usize::from(input.byte());
    let (mut client_config, mut server_config) = super::driver::configs();
    Arc::make_mut(&mut client_config).extended_key_update = eku;
    Arc::make_mut(&mut server_config).extended_key_update = eku;
    if h3 {
        Arc::make_mut(&mut server_config).alpn_protocols = vec![b"h3".to_vec()];
    }
    let end = |rx, tx| End {
        rx,
        tx,
        selected,
        chunk,
        pause: false,
        reject: false,
        decisions: 0,
        level: Level::Initial,
        generation: 0,
        eku,
    };
    let (a, b) = (Queue::default(), Queue::default());
    let fetcher = Arc::new(RevocationFetcher::new(|_, _| async {
        Err(io::ErrorKind::Unsupported.into())
    }));
    let mut client = start(
        way,
        client_config,
        fetcher.clone(),
        end(a.clone(), b.clone()),
    );
    let mut cx = Context::from_waker(Waker::noop());
    let io = end(b, a);
    let mut server = if lazy {
        let mut pending = PendingAcceptance::new(Version::V1, io).revocation_fetcher(fetcher);
        assert!(pending.poll_accept(&mut cx).is_pending());
        assert_eq!(pending.io().level, Level::Initial);
        pending.io_mut().reject = reject;
        for _ in 0..2048 {
            assert!(pin!(client.handshake()).poll(&mut cx).is_pending());
            if let Poll::Ready(result) = pin!(pending.accept()).poll(&mut cx) {
                result.unwrap();
                break;
            }
        }
        assert_eq!(
            pending.accepted_mut().unwrap().quic_transport_parameters(),
            [1]
        );
        pending.into_session(server_config, vec![2]).unwrap()
    } else {
        let acceptor = Acceptor::new(server_config);
        assert!(acceptor.supports_quic_multipath());
        acceptor
            .revocation_fetcher(fetcher)
            .accept(Version::V1, vec![2], io)
            .unwrap()
    };
    server.io_mut().reject = reject;
    server.set_resumption_data(b"runtime").unwrap();
    for _ in 0..2048 {
        if let Poll::Ready(result) = pin!(client.handshake()).poll(&mut cx) {
            result.unwrap();
        }
        match server.poll_handshake(&mut cx) {
            Poll::Ready(Err(Error::ParametersRejected)) if reject => {
                assert_eq!(server.io().level, Level::Initial);
                assert!(server.io().tx.borrow().is_empty());
                assert!(matches!(
                    server.poll_step(&mut cx),
                    Poll::Ready(Err(Error::Misuse(_)))
                ));
                return;
            }
            Poll::Ready(result) => result.unwrap(),
            Poll::Pending => (),
        }
        if client.is_complete() && server.is_complete() {
            assert!(!reject);
            for side in [&client, &server] {
                assert_eq!(side.selected_suite_supports_multipath(), Some(true));
                assert_eq!(side.connection().version(), selected);
                assert_eq!(side.io().level, Level::OneRtt);
                assert_eq!(side.io().decisions, 1);
                assert_eq!(side.connection().alpn_protocol().is_some(), h3);
            }
            if eku {
                update(&mut cx, &mut client, &mut server);
            }
            for side in [client, server] {
                let mut parts = side.into_parts();
                assert!(parts.complete && !parts.failed);
                assert!(parts.event.is_none() && parts.input.is_none());
                assert!(!parts.driver.connection().is_handshaking());
                assert!(parts.driver.next_event().is_ok());
            }
            return;
        }
    }
    panic!("QUIC session stalled")
}
