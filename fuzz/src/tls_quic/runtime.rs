//! Poll and cancel QUIC-TLS waits on paired in-memory CRYPTO queues.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use browntls_core::pki_types::ServerName;
use browntls_core::quic::{ClientConnection, Driver, Install, Level, Version};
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

/// Flags (lazy, EKU, V1, refuse, custom client driver) then fragment size
/// minus 16.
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
    let chunk = 16 + usize::from(input.byte());
    let (mut client_config, mut server_config) = super::driver::configs();
    Arc::make_mut(&mut client_config).extended_key_update = eku;
    Arc::make_mut(&mut server_config).extended_key_update = eku;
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
    let name = ServerName::try_from("localhost").unwrap();
    let io = end(a.clone(), b.clone());
    let mut client = if flags & 16 != 0 {
        let conn = ClientConnection::new(client_config, Version::V1, name, vec![1]).unwrap();
        Session::new(Driver::client(conn).unwrap(), io).revocation_fetcher(fetcher.clone())
    } else {
        let connector = Connector::new(client_config);
        assert!(connector.supports_quic_multipath());
        connector
            .revocation_fetcher(fetcher.clone())
            .connect(name, Version::V1, vec![1], io)
            .unwrap()
    };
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
            }
            if eku {
                update(&mut cx, &mut client, &mut server);
            }
            return;
        }
    }
    panic!("QUIC session stalled")
}
