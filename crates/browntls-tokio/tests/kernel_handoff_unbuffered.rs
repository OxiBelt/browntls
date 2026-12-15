//! `into_kernel_handoff` of the streams over unbuffered connections
//! (`browntls_tokio::unbuffered`): a stream is handed to a simulated kernel
//! (the stand-in the `browntls-core` kernel tests use, keyed with the
//! extracted secrets) without losing a byte in either direction, whatever
//! its buffers held: unread plaintext, part of a record, records not yet
//! written, a KeyUpdate to answer, accepted 0-RTT data.

#![cfg(any(feature = "native", feature = "rustcrypto"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[allow(dead_code)]
#[path = "../../browntls-core/tests/cases/kernel/sim.rs"]
mod sim;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::{ClientConfig, ServerConfig, SideData, SupportedProtocolVersion};
use browntls_tokio::kernel::KernelHandoffError;
use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector, TlsStream};
use common::gated::*;
use common::*;
use sim::Offloaded;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

type Client = TlsStream<Gated, UnbufferedClientConnection>;
type Server = TlsStream<DuplexStream, UnbufferedServerConnection>;

/// A connected pair: the client over a gated transport, both
/// configurations with secret extraction on unless `tweak` says otherwise.
struct Ends {
    client: Client,
    server: Server,
    gate: Gate,
}

async fn connect(
    version: &'static SupportedProtocolVersion,
    tweak: impl FnOnce(&mut ClientConfig, &mut ServerConfig),
) -> Ends {
    let pki = Pki::new();
    let mut client_config = pki.client_config(version);
    let mut server_config = pki.server_config(version);
    client_config.enable_secret_extraction = true;
    server_config.enable_secret_extraction = true;
    tweak(&mut client_config, &mut server_config);

    let (c, s) = duplex(1 << 20);
    let gate = Gate::new();
    let c = Gated {
        inner: c,
        gate: gate.clone(),
    };
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(client_config)).connect(localhost(), c),
        TlsAcceptor::from(Arc::new(server_config)).accept(s),
    );
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    // The client reads what the server sent after the handshake (TLS 1.3
    // tickets), so that both ends start with nothing on the way.
    server.write_all(b"!").await.unwrap();
    server.flush().await.unwrap();
    let mut mark = [0u8; 1];
    client.read_exact(&mut mark).await.unwrap();
    Ends {
        client,
        server,
        gate,
    }
}

/// The simulated kernel's side of a handed-over connection: `io` carries
/// its ciphertext.
struct Kernel<IO, Data> {
    io: IO,
    sim: Offloaded<Data>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin, Data: SideData> Kernel<IO, Data> {
    /// Decrypts everything the peer has sent so far, starting where the
    /// connection stopped reading; a record the secrets do not open, or
    /// one cut short, fails the test.
    async fn receive(&mut self) -> Vec<u8> {
        let wire = read_available(&mut self.io).await;
        self.sim.receive(&wire).unwrap();
        self.send_wire().await;
        std::mem::take(&mut self.sim.app_in)
    }

    async fn send(&mut self, data: &[u8]) {
        self.sim.send(data);
        self.send_wire().await;
    }

    async fn send_wire(&mut self) {
        let wire = self.sim.take_wire();
        self.io.write_all(&wire).await.unwrap();
    }
}

async fn client_kernel(
    stream: Client,
) -> (
    Kernel<Gated, browntls_core::client::ClientConnectionData>,
    Vec<u8>,
) {
    let handoff = stream.into_kernel_handoff().await.unwrap();
    assert_eq!(handoff.get_ref().1.kernel_handoff_blocker(), None);
    assert_eq!(handoff.early_data_len(), 0);
    let (io, conn, received) = handoff.into_parts();
    let (secrets, conn) = conn.dangerous_into_kernel_connection().unwrap();
    let sim = Offloaded::new(conn, secrets);
    (Kernel { io, sim }, received)
}

/// The client holds seven bytes of a record when it is handed over: the
/// handoff reads the rest of that record and nothing beyond, the record's
/// plaintext comes back as `received`, and the kernel opens the records
/// that follow with the extracted sequence number.
#[tokio::test]
async fn a_partial_record_is_completed_and_what_follows_is_left_to_the_kernel() {
    for version in versions() {
        let Ends {
            mut client,
            mut server,
            gate,
        } = connect(version, |_, _| ()).await;
        let (a, b, c) = (pattern(3000), pattern(2000), pattern(40_000));
        gate.allow_read(Some(7));
        for part in [&a, &b, &c] {
            server.write_all(part).await.unwrap();
            server.flush().await.unwrap();
        }
        read_stalls(&mut client).await;
        gate.allow_read(None);

        let (mut kernel, received) = timeout(LIMIT, client_kernel(client)).await.unwrap();
        assert_eq!(received, a, "{version:?}");
        let rest = kernel.receive().await;
        assert_eq!(rest, [b, c].concat(), "{version:?}");

        // The other direction: the server opens the kernel's records.
        let up = pattern(50_000);
        kernel.send(&up).await;
        let mut got = vec![0; up.len()];
        timeout(LIMIT, server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, up, "{version:?}");
    }
}

/// The client read ahead: several records are buffered and only ten bytes
/// were read by the application. Every other byte comes back, in order,
/// from `received` and then from the kernel.
#[tokio::test]
async fn plaintext_read_ahead_is_returned_in_order() {
    for version in versions() {
        let Ends {
            mut client,
            mut server,
            ..
        } = connect(version, |_, _| ()).await;
        let down = pattern(100_000);
        for part in down.chunks(7000) {
            server.write_all(part).await.unwrap();
        }
        server.flush().await.unwrap();
        let mut first = [0u8; 10];
        client.read_exact(&mut first).await.unwrap();

        let (mut kernel, mut got) = timeout(LIMIT, client_kernel(client)).await.unwrap();
        assert!(!got.is_empty(), "{version:?}");
        got.extend(kernel.receive().await);
        assert_eq!([&first[..], &got].concat(), down, "{version:?}");
    }
}

/// Records the transport would not take are written before the handover,
/// ahead of what the kernel sends.
#[tokio::test]
async fn queued_records_are_written_first() {
    for version in versions() {
        let Ends {
            mut client,
            mut server,
            gate,
        } = connect(version, |_, _| ()).await;
        let (first, second) = (pattern(30_000), pattern(9000));
        gate.set_write_open(false);
        // The stream takes the plaintext; the records stay in its buffer.
        let taken = client.write(&first).await.unwrap();
        assert!(taken > 0);
        let handoff = client.into_kernel_handoff();
        tokio::pin!(handoff);
        assert!(
            timeout(Duration::from_millis(50), &mut handoff)
                .await
                .is_err(),
            "handed over with records unwritten"
        );
        gate.set_write_open(true);
        let handoff = timeout(LIMIT, handoff).await.unwrap().unwrap();
        let (io, conn, received) = handoff.into_parts();
        assert!(received.is_empty());
        let (secrets, conn) = conn.dangerous_into_kernel_connection().unwrap();
        let mut kernel = Kernel {
            io,
            sim: Offloaded::new(conn, secrets),
        };
        kernel.send(&second).await;
        let mut got = vec![0; taken + second.len()];
        timeout(LIMIT, server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [&first[..taken], &second].concat(), "{version:?}");
    }
}

/// A KeyUpdate request that arrives in pieces is answered in userspace,
/// before the handover, and the kernel starts with the new keys.
#[tokio::test]
async fn a_key_update_in_flight_is_answered_before_the_handover() {
    let Ends {
        mut client,
        mut server,
        gate,
    } = connect(&browntls_core::version::TLS13, |_, _| ()).await;
    let down = pattern(5000);
    gate.allow_read(Some(9));
    server.refresh_traffic_keys().await.unwrap();
    server.write_all(&down).await.unwrap();
    server.flush().await.unwrap();
    read_stalls(&mut client).await;
    gate.allow_read(None);

    let (mut kernel, received) = timeout(LIMIT, client_kernel(client)).await.unwrap();
    let mut got = received;
    got.extend(kernel.receive().await);
    assert_eq!(got, down);
    // The answer went out in userspace, before the handover.
    assert!(kernel.sim.control_sent.is_empty());
    assert_eq!((kernel.sim.tx_rekeys, kernel.sim.rx_rekeys), (0, 0));

    let up = pattern(20_000);
    kernel.send(&up).await;
    let mut got = vec![0; up.len()];
    timeout(LIMIT, server.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, up);
}

/// A complete KeyUpdate that asks for no answer must not make handoff read
/// another record header from an otherwise silent peer.
#[tokio::test]
async fn a_trailing_nonrequesting_key_update_needs_no_further_record() {
    let Ends {
        mut client,
        mut server,
        gate,
    } = connect(&browntls_core::version::TLS13, |_, _| ()).await;

    // The client answers this request, but the server deliberately does not
    // read that answer. Its next refresh must therefore not request another.
    server.refresh_traffic_keys().await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), client.read(&mut [0u8; 1]))
            .await
            .is_err()
    );
    server.write_all(b"x").await.unwrap();
    server.flush().await.unwrap();
    server.refresh_traffic_keys().await.unwrap();
    let mut app = [0u8; 1];
    client.read_exact(&mut app).await.unwrap();
    assert_eq!(&app, b"x");

    // The complete control record is already buffered behind that app read.
    // Any transport read from here is unnecessary and fails the test.
    gate.allow_read(Some(0));
    gate.reset_when_spent();
    let (mut kernel, received) = timeout(LIMIT, client_kernel(client)).await.unwrap();
    assert!(received.is_empty());

    gate.allow_read(None);
    kernel.send(b"up").await;
    let mut up = [0u8; 2];
    timeout(LIMIT, server.read_exact(&mut up))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&up, b"up");
    server.write_all(b"down").await.unwrap();
    server.flush().await.unwrap();
    assert_eq!(kernel.receive().await, b"down");
}

/// Consolidate exactly two TLS records read from TCP into one adapter read.
/// This makes the handoff's read-ahead precondition independent of TCP packet
/// boundaries and leaves no hidden bytes below the TLS adapter at handoff.
struct CoalescingTcp {
    socket: tokio::net::TcpStream,
    buffered: Vec<u8>,
}

impl CoalescingTcp {
    async fn read_two_records(&mut self) -> io::Result<()> {
        for _ in 0..2 {
            let mut header = [0u8; 5];
            self.socket.read_exact(&mut header).await?;
            assert_eq!(header[0], 23, "expected protected TLS traffic");
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            assert!(length <= 16 * 1024 + 256, "oversized TLS test record");
            let at = self.buffered.len();
            self.buffered.extend_from_slice(&header);
            self.buffered.resize(at + 5 + length, 0);
            self.socket.read_exact(&mut self.buffered[at + 5..]).await?;
        }
        Ok(())
    }
}

impl AsyncRead for CoalescingTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.buffered.is_empty() {
            if buf.remaining() < this.buffered.len() {
                return Poll::Ready(Err(io::Error::other(
                    "TLS adapter read buffer is too small for two records",
                )));
            }
            buf.put_slice(&this.buffered);
            this.buffered.clear();
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for CoalescingTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

/// Exercise the same record boundary over a real TCP socket, as the focused
/// Docker check does. The simulated kernel must start after the KeyUpdate.
#[tokio::test]
async fn a_trailing_nonrequesting_key_update_hands_off_over_tcp() {
    let pki = Pki::new();
    let mut client_config = pki.client_config(&browntls_core::version::TLS13);
    let mut server_config = pki.server_config(&browntls_core::version::TLS13);
    client_config.enable_secret_extraction = true;
    server_config.enable_secret_extraction = true;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client_socket, server_socket) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept(),);
    let client_socket = client_socket.unwrap();
    let server_socket = server_socket.unwrap().0;
    client_socket.set_nodelay(true).unwrap();
    server_socket.set_nodelay(true).unwrap();
    let gate = Gate::new();
    let client_socket = Gated {
        inner: CoalescingTcp {
            socket: client_socket,
            buffered: Vec::new(),
        },
        gate: gate.clone(),
    };
    let (client, server) = tokio::join!(
        TlsConnector::from(Arc::new(client_config)).connect(localhost(), client_socket),
        TlsAcceptor::from(Arc::new(server_config)).accept(server_socket),
    );
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    server.write_all(b"!").await.unwrap();
    server.flush().await.unwrap();
    let mut mark = [0u8; 1];
    client.read_exact(&mut mark).await.unwrap();
    assert_eq!(&mark, b"!");

    server.refresh_traffic_keys().await.unwrap();
    assert!(
        timeout(Duration::from_millis(100), client.read(&mut [0u8; 1]))
            .await
            .is_err()
    );
    server.write_all(b"x").await.unwrap();
    server.flush().await.unwrap();
    server.refresh_traffic_keys().await.unwrap();
    timeout(LIMIT, client.get_mut().0.inner.read_two_records())
        .await
        .unwrap()
        .unwrap();
    let mut app = [0u8; 1];
    client.read_exact(&mut app).await.unwrap();
    assert_eq!(&app, b"x");
    assert!(client.get_ref().0.inner.buffered.is_empty());

    gate.allow_read(Some(0));
    gate.reset_when_spent();
    let handoff = timeout(Duration::from_secs(2), client.into_kernel_handoff())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(handoff.get_ref().1.kernel_handoff_blocker(), None);
    let (io, conn, received) = handoff.into_parts();
    assert!(received.is_empty());
    let (secrets, conn) = conn.dangerous_into_kernel_connection().unwrap();
    let mut kernel = Kernel {
        io,
        sim: Offloaded::new(conn, secrets),
    };

    gate.allow_read(None);
    kernel.send(b"up").await;
    let mut up = [0u8; 2];
    timeout(LIMIT, server.read_exact(&mut up))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&up, b"up");
    server.write_all(b"down").await.unwrap();
    server.flush().await.unwrap();
    let down = timeout(LIMIT, async {
        loop {
            let data = kernel.receive().await;
            if !data.is_empty() {
                break data;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(down, b"down");
    assert_eq!(kernel.sim.rx_rekeys, 0, "KeyUpdate reached the kernel");
}

/// A server stream is handed over the same way.
#[tokio::test]
async fn a_server_stream_is_handed_over() {
    for version in versions() {
        let Ends {
            mut client, server, ..
        } = connect(version, |_, _| ()).await;
        let up = pattern(20_000);
        client.write_all(&up[..6000]).await.unwrap();
        client.flush().await.unwrap();

        let handoff = timeout(LIMIT, server.into_kernel_handoff())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(handoff.get_ref().1.kernel_handoff_blocker(), None);
        let (io, conn, received) = handoff.into_parts();
        let (secrets, conn) = conn.dangerous_into_kernel_connection().unwrap();
        let mut kernel = Kernel {
            io,
            sim: Offloaded::new(conn, secrets),
        };
        client.write_all(&up[6000..]).await.unwrap();
        client.flush().await.unwrap();
        let got = [received, kernel.receive().await].concat();
        assert_eq!(got, up, "{version:?}");

        let down = pattern(20_000);
        kernel.send(&down).await;
        let mut got = vec![0; down.len()];
        timeout(LIMIT, client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, down, "{version:?}");
    }
}

/// Without secret extraction the stream comes back untouched and goes on
/// in userspace.
#[tokio::test]
async fn a_stream_that_cannot_be_offloaded_comes_back_whole() {
    for version in versions() {
        let Ends {
            client, mut server, ..
        } = connect(version, |client, _| {
            client.enable_secret_extraction = false;
        })
        .await;
        let down = pattern(3000);
        server.write_all(&down).await.unwrap();
        server.flush().await.unwrap();

        let KernelHandoffError {
            stream: mut client,
            received,
            error,
            ..
        } = client.into_kernel_handoff().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(received.is_empty());
        let mut got = vec![0; down.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, down, "{version:?}");
        client.write_all(b"still here").await.unwrap();
        client.flush().await.unwrap();
        let mut echo = [0u8; 10];
        server.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"still here");
    }
}

/// A ready stream can still go on in userspace (the kernel turned it
/// down): the data set aside, then the stream.
#[tokio::test]
async fn a_ready_stream_can_go_on_in_userspace() {
    for version in versions() {
        let Ends {
            mut client,
            mut server,
            ..
        } = connect(version, |_, _| ()).await;
        let down = pattern(60_000);
        server.write_all(&down[..30_000]).await.unwrap();
        server.flush().await.unwrap();
        let mut first = [0u8; 100];
        client.read_exact(&mut first).await.unwrap();

        let handoff = client.into_kernel_handoff().await.unwrap();
        assert!(!handoff.received().is_empty());
        let (mut client, received) = handoff.into_stream();
        server.write_all(&down[30_000..]).await.unwrap();
        server.flush().await.unwrap();
        let mut rest = vec![0; down.len() - first.len() - received.len()];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!([&first[..], &received, &rest].concat(), down, "{version:?}");

        client.write_all(b"and back").await.unwrap();
        client.flush().await.unwrap();
        let mut echo = [0u8; 8];
        server.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"and back");
    }
}

/// A truncated record fails the handoff as it fails a read, and the data
/// received before it is not lost.
#[tokio::test]
async fn a_transport_that_ends_inside_a_record_fails_the_handoff() {
    const TLS13_OVERHEAD: usize = 5 + 1 + 16;
    let Ends {
        mut client,
        mut server,
        gate,
    } = connect(&browntls_core::version::TLS13, |_, _| ()).await;
    let down = pattern(8000);
    gate.allow_read(Some(TLS13_OVERHEAD + 4000 + 11));
    for part in [&down[..4000], &down[4000..]] {
        server.write_all(part).await.unwrap();
        server.flush().await.unwrap();
    }
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await.unwrap();
    // The rest of the record never arrives.
    gate.cut();

    let err = timeout(LIMIT, client.into_kernel_handoff())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(err.received, &down[1..4000]);
}

/// The connection stops at the peer's `close_notify`. Bytes that follow
/// it would stay unprocessed for good: the handoff fails at once instead
/// of waiting for the rest, and the stream still writes and closes. The
/// peer is a stream over a buffered connection here, which can send
/// `close_notify` without shutting its transport.
#[tokio::test]
async fn data_after_close_notify_fails_the_handoff() {
    for version in versions() {
        for trailing in [&[0x17u8][..], &[0x17, 3, 3, 0, 1, 0]] {
            let pki = Pki::new();
            let mut client_config = pki.client_config(version);
            client_config.enable_secret_extraction = true;
            let (c, s) = duplex(1 << 20);
            let (client, server) = tokio::join!(
                TlsConnector::from(Arc::new(client_config)).connect(localhost(), c),
                browntls_tokio::TlsAcceptor::from(Arc::new(pki.server_config(version))).accept(s),
            );
            let (mut client, mut server) = (client.unwrap(), server.unwrap());
            server.get_mut().1.send_close_notify();
            server.flush().await.unwrap();
            server.get_mut().0.write_all(trailing).await.unwrap();
            // Reads the close_notify and, with it, what follows.
            assert_eq!(client.read(&mut [0u8; 8]).await.unwrap(), 0);

            let err = timeout(Duration::from_secs(5), client.into_kernel_handoff())
                .await
                .expect("the handoff waited for the rest of a record")
                .unwrap_err();
            assert_eq!(err.error.kind(), io::ErrorKind::InvalidData, "{err}");
            assert!(tls_error(&err.error).is_none(), "{err}");
            assert!(err.received.is_empty());
            let mut client = err.stream;
            client.write_all(b"still here").await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"still here");
        }
    }
}

/// 0-RTT data an unbuffered server accepted comes first in `received`, and
/// `early_data_len` tells where it ends: through the early phase of a
/// stream returned before the handshake completed.
#[tokio::test]
async fn accepted_early_data_is_returned_first() {
    use common::server_early::{ALLOWANCE, Setup};

    let setup = Setup::new();
    setup.first_connection().await;

    let (c, s) = duplex(1 << 16);
    let client_side = async {
        let mut client = setup.connector.connect(localhost(), c).await.unwrap();
        client.write_all(b"early request").await.unwrap();
        client.flush().await.unwrap();
        assert!(client.get_ref().1.is_early_data_accepted());
        client.write_all(b" and the rest").await.unwrap();
        client.flush().await.unwrap();
        client
    };
    let server_side = async {
        let mut config = ServerConfig::clone(&setup.server_config(ALLOWANCE, false));
        config.enable_secret_extraction = true;
        let acceptor = TlsAcceptor::from(Arc::new(config)).early_data(true);
        let server = acceptor.accept(s).await.unwrap();
        assert!(server.get_ref().1.is_handshaking());
        let handoff = server.into_kernel_handoff().await.unwrap();
        let early = handoff.early_data_len();
        let (_, _, received) = handoff.into_parts();
        assert_eq!(&received[..early], b"early request");
        assert!(b" and the rest".starts_with(&received[early..]));
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}

/// Without secret extraction a server stream in its early phase comes
/// back before anything is taken from it: neither the 0-RTT data nor the
/// handshake moved.
#[tokio::test]
async fn an_early_phase_without_extraction_comes_back_untouched() {
    use common::server_early::Setup;

    let setup = Setup::new();
    setup.first_connection().await;

    let (c, s) = duplex(1 << 16);
    let client_side = async {
        let mut client = setup.connector.connect(localhost(), c).await.unwrap();
        client.write_all(b"early request").await.unwrap();
        // The server gives up on the connection meanwhile.
        let _ = client.flush().await;
    };
    let server_side = async {
        let server = setup.unbuffered_acceptor(false).accept(s).await.unwrap();
        let err = server.into_kernel_handoff().await.unwrap_err();
        assert_eq!(err.error.kind(), io::ErrorKind::Unsupported, "{err}");
        assert!(err.received.is_empty());
        assert_eq!(err.early_data_len, 0);
        assert!(err.stream.get_ref().1.is_handshaking());
    };
    timeout(LIMIT, async { tokio::join!(client_side, server_side) })
        .await
        .expect("timed out");
}
