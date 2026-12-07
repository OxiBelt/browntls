//! Encrypted Client Hello split mode through the Tokio client-facing
//! server (`ech_split::dtls`): `ClientFacingListener`, its driver, forwards
//! relayed to a back-end event server with `ech_backend`, and local clients
//! on the low-level driver over their datagram pipe.
//!
//! Flag bit 0 picks RustCrypto for both sides. The input after the MTU
//! byte holds the split limits (`max_forwards` 1 + byte modulo 4,
//! `max_unvalidated` and `max_unvalidated_per_source` up to it, the
//! unvalidated and idle timeouts in steps of 50 ms), the queue limits
//! (`max_local` and `accept_queue` 1 + byte modulo 4, `peer_queue` the
//! smallest the listener accepts, one transmission burst of 10, + byte
//! modulo 4), then up to [`MAX_OPS`] operations (first byte modulo 5),
//! none started after [`OPS_BUDGET`]:
//!
//! 0. first ClientHello: source (127.0.0.1 to 127.0.0.4), offer (none,
//!    the server's keys, stale keys, GREASE), from a low-level client; an
//!    accepted offer's forward is kept;
//! 1. forward: source; an accepted offer through `UdpClient` relayed to
//!    the back-end server, one datagram each way, then the relay is
//!    cancelled;
//! 2. local: whether through `into_parts`; a GREASE client through the
//!    pipe and a `ServerDriver`, one datagram each way;
//! 3. relay the kept forwards on silent back-end sockets until they end
//!    (or for 300 ms);
//! 4. junk: whether from a new address, then one shaped datagram.
//!
//! Then the listener and every forward are dropped, and the driver must
//! end. No task is spawned: the driver is polled alongside each operation.
//!
//! Checked properties: nothing panics; the driver runs until the end and
//! then ends without an error; a forward is decided only for an accepted
//! offer from the address that sent it, names `localhost` and is
//! accepted; offers that do not decrypt get the cookie exchange and no
//! forward; a forward whose client never validates its address ends with
//! `TimedOut` or `ConnectionAborted`; a complete handshake through a
//! forward or a local pipe exchanges its data.

use std::io;
use std::pin::Pin;

use browntls_core::dtls::{ClientConnection, Settings};
use browntls_core::ech::EchStatus;
use browntls_core::ech::split::{DtlsClientFacingAcceptor, SplitLimits};
use browntls_tokio::dtls::low_level::ServerDriver;
use browntls_tokio::ech_split::dtls::{ClientFacingListener, Decided, Forward, QueueLimits};

use super::*;
use crate::tls_dtls::setup::EchOffer;
use crate::tls_dtls::shape;

/// Operations per input.
const MAX_OPS: usize = 10;
/// No operation starts after this long. A failed handshake costs up to
/// `with_driver`'s two seconds, op 3 up to 300 ms for each kept forward,
/// and the driver's end two more: all of it fits in the input's ten
/// seconds, with room for sanitizer builds.
const OPS_BUDGET: Duration = Duration::from_secs(4);
/// The smallest `QueueLimits::peer_queue` the listener accepts: one DTLS
/// transmission burst.
const MIN_PEER_QUEUE: usize = 10;

type Run = Pin<Box<dyn Future<Output = io::Result<()>>>>;

/// Polls `operation` to completion while the driver runs too.
async fn with_driver<T>(run: &mut Run, operation: impl Future<Output = T>) -> T {
    let mut operation = pin!(operation);
    bounded(poll_fn(|cx| {
        if let Poll::Ready(result) = run.as_mut().poll(cx) {
            panic!("the driver ended early: {result:?}");
        }
        operation.as_mut().poll(cx)
    }))
    .await
}

fn read_limits(input: &mut Input<'_>) -> SplitLimits {
    let max_forwards = 1 + input.choose(4);
    let max_unvalidated = 1 + input.choose(max_forwards);
    let step = |n: usize| Duration::from_millis(50 * (1 + n as u64));
    let unvalidated = step(input.choose(8));
    SplitLimits {
        max_forwards,
        max_unvalidated,
        max_unvalidated_per_source: 1 + input.choose(max_unvalidated),
        unvalidated_timeout: unvalidated,
        handshake_timeout: Duration::from_secs(2),
        idle_timeout: step(input.choose(8)),
        max_paths: SplitLimits::default().max_paths,
    }
}

async fn socket_from(input: &mut Input<'_>, server: SocketAddr) -> UdpSocket {
    let ip = std::net::Ipv4Addr::new(127, 0, 0, 1 + input.choose(4) as u8);
    let socket = bounded(UdpSocket::bind((ip, 0))).await.expect("socket");
    bounded(socket.connect(server)).await.expect("connect");
    socket
}

fn check(forward: &Forward, from: SocketAddr) {
    assert_eq!(forward.peer_addr(), from);
    assert_eq!(forward.server_name(), Some("localhost"));
    assert_eq!(forward.ech_status(), EchStatus::Accepted);
}

pub(super) async fn exercise(flags: u8, mut input: Input<'_>) {
    let rustcrypto = flags & 1 != 0;
    let (current, _) = setup::ech_server_keys();
    let (_, local) = setup::ech_configs(rustcrypto, EchOffer::None);
    let limits = read_limits(&mut input);
    let queues = QueueLimits {
        max_local: 1 + input.choose(4),
        accept_queue: 1 + input.choose(4),
        peer_queue: MIN_PEER_QUEUE + input.choose(4),
        ..QueueLimits::default()
    };
    let mut backend =
        UdpServer::new(setup::ech_backend_config(rustcrypto), socket().await).expect("back end");
    backend.set_read_timeout(Some(Duration::from_millis(50)));
    let backend_addr = backend.socket().local_addr().unwrap();
    let public = socket().await;
    let server = public.local_addr().unwrap();
    let (mut listener, driver) = ClientFacingListener::new(
        DtlsClientFacingAcceptor::new(current),
        local,
        public,
        Settings::default(),
        limits,
        queues,
    )
    .expect("listener");
    let mut run: Run = Box::pin(driver.run());
    let mut kept = Vec::new();
    let started = std::time::Instant::now();
    for _ in 0..MAX_OPS {
        if input.is_empty() || started.elapsed() >= OPS_BUDGET {
            break;
        }
        match input.choose(5) {
            0 => {
                let socket = socket_from(&mut input, server).await;
                let offer = [
                    EchOffer::None,
                    EchOffer::Current,
                    EchOffer::Stale,
                    EchOffer::Grease,
                ][input.choose(4)];
                let (config, _) = setup::ech_configs(rustcrypto, offer);
                let mut client = ClientConnection::new(config, setup::localhost()).expect("client");
                let mut out = Vec::new();
                while client
                    .write_datagram(&mut out, Duration::ZERO)
                    .expect("write")
                {
                    bounded(socket.send(&out)).await.expect("send");
                    out.clear();
                }
                let from = socket.local_addr().unwrap();
                let decided = with_driver(&mut run, async {
                    timeout(Duration::from_millis(100), listener.accept()).await
                })
                .await;
                match decided {
                    Ok(Ok(Decided::Forward(forward))) => {
                        // Or a late retransmission of an earlier client's.
                        if forward.peer_addr() == from {
                            assert_eq!(offer, EchOffer::Current);
                        }
                        check(&forward, forward.peer_addr());
                        kept.push(forward);
                        reached("split forward decided");
                    }
                    Ok(Ok(other)) => drop(other),
                    Ok(Err(error)) => panic!("{offer:?}: {error:?}"),
                    // Over a limit, or the server's own client.
                    Err(_) => {
                        if offer != EchOffer::Current {
                            let mut buf = vec![0; 65535];
                            with_driver(&mut run, socket.recv(&mut buf))
                                .await
                                .expect("the cookie exchange");
                            reached("split local answered");
                        }
                    }
                }
            }
            1 => {
                forward(
                    &mut input,
                    &mut run,
                    &mut listener,
                    &mut backend,
                    server,
                    backend_addr,
                )
                .await
            }
            2 => serve_local(&mut input, &mut run, &mut listener, server, rustcrypto).await,
            3 => {
                for forward in kept.drain(..) {
                    let silent = socket().await;
                    let backend = connected_socket(silent.local_addr().unwrap()).await;
                    let ended = with_driver(&mut run, async {
                        timeout(Duration::from_millis(300), forward.relay(backend)).await
                    })
                    .await;
                    if let Ok(Err(error)) = ended {
                        assert!(
                            matches!(
                                error.kind(),
                                ErrorKind::TimedOut | ErrorKind::ConnectionAborted
                            ),
                            "{error:?}"
                        );
                        reached("split relay ended");
                    }
                }
            }
            _ => {
                let datagram = if input.bool() {
                    socket().await
                } else {
                    socket_from(&mut input, server).await
                };
                let junk = shape::datagram(&mut input);
                let _ = bounded(datagram.send_to(&junk, server)).await;
                with_driver(&mut run, tokio::time::sleep(Duration::from_millis(10))).await;
                reached("split junk");
            }
        }
    }
    drop((listener, kept));
    bounded(run).await.expect("the driver ends");
    reached("split driver ended");
}

/// A complete handshake through a forward, relayed to the back-end server.
async fn forward(
    input: &mut Input<'_>,
    run: &mut Run,
    listener: &mut ClientFacingListener,
    backend: &mut UdpServer,
    server: SocketAddr,
    backend_addr: SocketAddr,
) {
    let socket = socket_from(input, server).await;
    let from = socket.local_addr().unwrap();
    let (config, _) = setup::ech_configs(input.bool(), EchOffer::Current);
    let mut client = UdpClient::new(config, setup::localhost(), socket).expect("client");
    client.set_timeout(Some(Duration::from_millis(1500)));
    let relayed = connected_socket(backend_addr).await;
    let front = async {
        let Ok(Decided::Forward(forward)) = listener.accept().await else {
            return Err(io::Error::other("no forward"));
        };
        check(&forward, from);
        forward.relay(relayed).await
    };
    let back = async {
        loop {
            if let Ok(ServerEvent::Received(peer, data)) = backend.next_event().await {
                let _ = backend.send_to(&data, peer).await;
            }
        }
    };
    let talk = async {
        client.complete_handshake().await?;
        assert_eq!(client.connection().ech_status(), EchStatus::Accepted);
        client.send(b"split").await?;
        let mut buf = [0; 8];
        let got = client.recv(&mut buf).await?;
        assert_eq!(got, browntls_tokio::dtls::Recv::Data(5));
        Ok::<_, io::Error>(())
    };
    let (mut front, mut back, mut talk) = (pin!(front), pin!(back), pin!(talk));
    let mut front_done = false;
    let talked = with_driver(
        run,
        poll_fn(|cx| {
            if !front_done && front.as_mut().poll(cx).is_ready() {
                front_done = true;
            }
            let _ = back.as_mut().poll(cx);
            talk.as_mut().poll(cx)
        }),
    )
    .await;
    if talked.is_ok() {
        reached("split forward relayed");
        if !front_done {
            // Dropping the relay cancels it.
            reached("split relay cancelled");
        }
    }
}

/// A GREASE client of the client-facing server's own, on its pipe.
async fn serve_local(
    input: &mut Input<'_>,
    run: &mut Run,
    listener: &mut ClientFacingListener,
    server: SocketAddr,
    rustcrypto: bool,
) {
    let parts = input.bool();
    let socket = socket_from(input, server).await;
    let from = socket.local_addr().unwrap();
    let (config, _) = setup::ech_configs(rustcrypto, EchOffer::Grease);
    let mut client = UdpClient::new(config, setup::localhost(), socket).expect("client");
    client.set_timeout(Some(Duration::from_millis(1500)));
    let front = async {
        let Ok(Decided::Local(local)) = listener.accept().await else {
            return Err(io::Error::other("no local client"));
        };
        assert_eq!(local.peer_addr(), from);
        assert!(local.connection().is_handshaking());
        let mut driver = if parts {
            let origin = local.clock_origin();
            let (conn, pipe) = local.into_parts();
            assert_eq!(pipe.peer_addr(), from);
            ServerDriver::with_clock_origin(conn, pipe, origin)
        } else {
            local.into_driver()
        };
        driver.complete_handshake().await?;
        let data = driver.recv().await?.map(|data| data.to_vec());
        if let Some(data) = data {
            driver.send(&data).await?;
        }
        std::future::pending::<io::Result<()>>().await
    };
    let talk = async {
        client.complete_handshake().await?;
        assert_eq!(client.connection().ech_status(), EchStatus::Grease);
        client.send(b"local").await?;
        let mut buf = [0; 8];
        let got = client.recv(&mut buf).await?;
        assert_eq!(got, browntls_tokio::dtls::Recv::Data(5));
        Ok::<_, io::Error>(())
    };
    let (mut front, mut talk) = (pin!(front), pin!(talk));
    let talked = with_driver(
        run,
        poll_fn(|cx| {
            let _ = front.as_mut().poll(cx);
            talk.as_mut().poll(cx)
        }),
    )
    .await;
    if talked.is_ok() {
        reached("split local pipe");
    }
}
