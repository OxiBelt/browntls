//! Split mode through `browntls-tokio` (scenario 6 of the handshake
//! operation): a Tokio client, the client-facing server of
//! `browntls_tokio::ech_split` and a back-end server, over in-memory
//! transports of a fuzz-chosen capacity, on a current-thread runtime with a
//! paused clock, so that a relay or handshake that stops moving shows up as
//! a timeout instead of a hang.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::crypto::native::hpke::ALL_SUPPORTED_SUITES;
use browntls_core::ech::split::ClientFacing;
use browntls_core::ech::{EchConfig, EchGreaseConfig, EchMode, EchServerConfig, EchStatus};
use browntls_core::pki_types::ServerName;
use browntls_core::{Error, ServerConfig};
use browntls_tokio::ech_split::{ClientFacingAcceptor, Decide, Decided};
use browntls_tokio::{TlsAcceptor, TlsConnector, unbuffered};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};

use super::SECRET;
use super::handshake::{NoKeyLogCalls, client_config, server_config};
use super::split::stale_mode;
use crate::input::Input;

/// Far longer than any exchange here takes; the clock only moves when
/// every task waits.
const LIMIT: Duration = Duration::from_secs(600);

/// How the client-facing server completes a local connection.
#[derive(Clone, Copy, Debug)]
enum LocalStream {
    Buffered,
    BufferedWith,
    Unbuffered,
    UnbufferedWith,
}

/// What the client-facing server ended with.
#[derive(Debug)]
enum FrontEnd {
    Forwarded(io::Result<(u64, u64)>),
    Local(EchStatus, io::Result<()>),
    Refused(io::Error),
}

/// Input: variant (accepted, stale, GREASE, no ECH, raw client bytes),
/// transport capacity (16 + byte), local stream, whether to take the decided
/// connection apart and decide it again, and the raw bytes.
pub(super) fn split_tokio(
    input: &mut Input,
    current: &Arc<EchServerConfig>,
    sound: bool,
    hrr: bool,
) {
    let variant = input.choose(5);
    // In-memory transports of 16 bytes or more: smaller ones stall the
    // buffered Tokio handshake on its own, relay or not.
    let capacity = 16 + usize::from(input.byte());
    let local_stream = *input.pick(&[
        LocalStream::Buffered,
        LocalStream::BufferedWith,
        LocalStream::Unbuffered,
        LocalStream::UnbufferedWith,
    ]);
    let reparts = input.bool();
    let raw = input.short_field().to_vec();
    let mode = match variant {
        0 => {
            let Ok(config) = EchConfig::new(current.ech_config_list(), ALL_SUPPORTED_SUITES) else {
                return;
            };
            Some(EchMode::Enable(config))
        }
        1 => Some(stale_mode()),
        2 => Some(EchMode::Grease(
            EchGreaseConfig::generate(ALL_SUPPORTED_SUITES[0]).expect("GREASE"),
        )),
        _ => None,
    };
    if !sound && variant != 4 {
        return;
    }
    // No session tickets: an accept future resolves only once they are
    // written, and over small transports they wait for the client, which
    // writes before it reads.
    let mut backend = (*server_config(None, hrr)).clone();
    backend.ech_backend = true;
    backend.send_tls13_tickets = 0;
    let mut local = (*server_config(Some(current.clone()), hrr)).clone();
    local.send_tls13_tickets = 0;
    let parties = Parties {
        connector: TlsConnector::from(Arc::new(client_config(mode))),
        front: ClientFacingAcceptor::new(current.clone()).with_key_log(Arc::new(NoKeyLogCalls)),
        backend: TlsAcceptor::from(Arc::new(backend)),
        local: Arc::new(local),
        local_stream,
        reparts,
    };
    assert!(Arc::ptr_eq(parties.front.config(), current));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("current-thread runtime");
    let (client, front) = runtime.block_on(async {
        tokio::time::timeout(
            LIMIT,
            parties.run(capacity, (variant == 4).then_some(&raw[..])),
        )
        .await
        .expect("split mode over Tokio stopped moving")
    });
    if !sound {
        return;
    }
    match variant {
        0 => {
            assert_eq!(
                client.as_ref().ok(),
                Some(&EchStatus::Accepted),
                "{client:?}"
            );
            let FrontEnd::Forwarded(Ok((up, down))) = front else {
                panic!("not relayed: {front:?}");
            };
            assert!(up > 0 && down > 0);
        }
        1 => {
            let Err(err) = &client else {
                panic!("stale configuration accepted");
            };
            let Some(Error::RejectedEch(rejected)) = tls_error(err) else {
                panic!("{err:?}");
            };
            assert_eq!(rejected.retry_configs(), Some(current.ech_config_list()));
            assert!(
                matches!(front, FrontEnd::Local(EchStatus::Rejected, Err(_))),
                "{front:?}"
            );
        }
        2 | 3 => {
            let status = if variant == 2 {
                EchStatus::Rejected
            } else {
                EchStatus::NotOffered
            };
            assert!(client.is_ok(), "{client:?}");
            let FrontEnd::Local(seen, Ok(())) = front else {
                panic!("not completed locally: {front:?}");
            };
            assert_eq!(seen, status);
        }
        _ => {
            // Whatever the bytes, the client-facing server settles: a
            // refusal (after its plaintext alert, which the client checks)
            // or bytes that end before a ClientHello is complete.
            if let FrontEnd::Refused(err) = &front {
                assert!(
                    matches!(
                        err.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    ),
                    "{err:?}"
                );
            }
        }
    }
}

/// The `browntls_core::Error` inside an `io::Error`, if any.
fn tls_error(err: &io::Error) -> Option<&Error> {
    err.get_ref()?.downcast_ref()
}

struct Parties {
    connector: TlsConnector,
    front: ClientFacingAcceptor,
    backend: TlsAcceptor,
    local: Arc<ServerConfig>,
    local_stream: LocalStream,
    reparts: bool,
}

impl Parties {
    /// Runs the three parties; the client's result (its ECH status, or the
    /// alert bytes it read for raw input) and the client-facing server's.
    async fn run(&self, capacity: usize, raw: Option<&[u8]>) -> (io::Result<EchStatus>, FrontEnd) {
        let (client_io, front_io) = duplex(capacity);
        let (to_backend, backend_io) = duplex(capacity);
        let client = pin!(self.client(client_io, raw));
        let front = pin!(self.front(front_io, to_backend));
        let backend = pin!(self.backend(backend_io));
        let (mut client, mut front, mut backend) = (
            Done::Pending(client),
            Done::Pending(front),
            Done::Pending(backend),
        );
        poll_fn(|cx| {
            let ready = client.poll(cx) & front.poll(cx) & backend.poll(cx);
            if ready {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        (client.take(), front.take())
    }

    async fn client(&self, mut io: DuplexStream, raw: Option<&[u8]>) -> io::Result<EchStatus> {
        if let Some(raw) = raw {
            io.write_all(raw).await?;
            io.shutdown().await?;
            let mut answer = Vec::new();
            io.read_to_end(&mut answer).await?;
            if let Some(&typ) = answer.first() {
                // A plaintext alert or a server's handshake record.
                assert!(typ == 21 || typ == 22, "{answer:?}");
            }
            return Ok(EchStatus::NotOffered);
        }
        let name = ServerName::try_from(SECRET).expect("name");
        let mut tls = self.connector.connect(name, io).await?;
        let status = tls.get_ref().1.ech_status();
        tls.write_all(b"hidden").await?;
        tls.flush().await?;
        let mut got = [0; 5];
        tls.read_exact(&mut got).await?;
        assert_eq!(&got, b"reply");
        tls.shutdown().await?;
        let mut rest = Vec::new();
        tls.read_to_end(&mut rest).await?;
        assert!(rest.is_empty());
        Ok(status)
    }

    async fn front(&self, io: DuplexStream, backend: DuplexStream) -> FrontEnd {
        let mut decide = self.front.accept(io);
        assert!(decide.get_ref().is_some() && decide.get_mut().is_some());
        let mut decided = match (&mut decide).await {
            Ok(decided) => decided,
            Err(err) => return FrontEnd::Refused(err),
        };
        let _ = format!("{decide:?} {decided:?}");
        if self.reparts {
            // Apart and back together: an already decided client-facing
            // server resolves at once.
            let (front, io): (ClientFacing, DuplexStream) = match decided {
                Decided::Forward(f) => f.into_parts(),
                Decided::Local(l) => l.into_parts(),
                _ => unreachable!(),
            };
            decided = Decide::new(front, io).await.expect("decided again");
        }
        match decided {
            Decided::Forward(mut forward) => {
                assert_eq!(forward.ech_status(), EchStatus::Accepted);
                let _ = (
                    forward.server_name(),
                    forward.client_facing(),
                    forward.get_ref(),
                );
                let _ = forward.get_mut();
                let mut relay = forward.relay(backend);
                let _ = (relay.get_ref(), relay.is_relaying(), format!("{relay:?}"));
                let _ = relay.get_mut();
                FrontEnd::Forwarded(relay.await)
            }
            Decided::Local(mut local) => {
                drop(backend);
                let status = local.ech_status();
                let _ = (local.server_name(), local.client_facing(), local.get_ref());
                let _ = local.get_mut();
                FrontEnd::Local(status, self.local(local).await)
            }
            _ => unreachable!(),
        }
    }

    async fn local(&self, local: browntls_tokio::ech_split::Local<DuplexStream>) -> io::Result<()> {
        match self.local_stream {
            LocalStream::Buffered => {
                serve(
                    local
                        .into_stream(&TlsAcceptor::from(self.local.clone()))
                        .await?,
                )
                .await
            }
            LocalStream::BufferedWith => {
                let acceptor = TlsAcceptor::from(self.local.clone());
                let stream = local.into_stream_with(&acceptor, |conn| {
                    assert_eq!(conn.server_name(), None);
                });
                serve(stream.await?).await
            }
            LocalStream::Unbuffered => {
                let acceptor = unbuffered::TlsAcceptor::from(self.local.clone());
                serve(local.into_unbuffered_stream(&acceptor).await?).await
            }
            LocalStream::UnbufferedWith => {
                let acceptor = unbuffered::TlsAcceptor::from(self.local.clone());
                let stream = local.into_unbuffered_stream_with(&acceptor, |conn| {
                    assert_eq!(conn.server_name(), None);
                });
                serve(stream.await?).await
            }
        }
    }

    async fn backend(&self, io: DuplexStream) {
        if let Ok(tls) = self.backend.accept(io).await {
            assert_eq!(tls.get_ref().1.ech_status(), EchStatus::Accepted);
            let _ = serve(tls).await;
        }
    }
}

/// A future run to completion alongside others, and its output.
enum Done<F: Future + Unpin> {
    Pending(F),
    Ready(Option<F::Output>),
}

impl<F: Future + Unpin> Done<F> {
    /// Polls the future unless it completed: whether it has.
    fn poll(&mut self, cx: &mut Context<'_>) -> bool {
        if let Self::Pending(future) = self
            && let Poll::Ready(output) = Pin::new(future).poll(cx)
        {
            *self = Self::Ready(Some(output));
        }
        matches!(self, Self::Ready(_))
    }

    fn take(&mut self) -> F::Output {
        match self {
            Self::Ready(output) => output.take().expect("taken once"),
            Self::Pending(_) => unreachable!("taken before completion"),
        }
    }
}

/// The server's side of the exchange: reads the client's message, answers,
/// reads to the client's `close_notify` and closes.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut tls: S) -> io::Result<()> {
    let mut got = [0; 6];
    tls.read_exact(&mut got).await?;
    assert_eq!(&got, b"hidden");
    tls.write_all(b"reply").await?;
    tls.flush().await?;
    let mut rest = Vec::new();
    tls.read_to_end(&mut rest).await?;
    tls.shutdown().await
}
