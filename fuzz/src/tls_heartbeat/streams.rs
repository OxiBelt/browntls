//! Heartbeats through `browntls-tokio`: the buffered streams (client,
//! server, the `TlsStream` enum and their write halves), the unbuffered
//! streams (and the client's write half), and the DTLS adapters
//! (`UdpClient`, `UdpServer`, `DtlsDriver`, `UdpSession`) over loopback.
//!
//! A request goes out with a fuzz-chosen payload and padding; it succeeds
//! exactly when the model says the side may ask (with valid padding and
//! size), and then the peer's reads answer it and ours take the response
//! in, which is the payload requested.

use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use browntls_core::dtls::{self, Versions};
use browntls_tokio::dtls::low_level::DtlsDriver;
use browntls_tokio::dtls::{ServerEvent, SessionLimits, UdpClient, UdpListener, UdpServer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::{Choice, request};
use crate::input::{Input, put_short_field};
use crate::tls_conn::setup::server_name;

/// The longest an input may take.
const LIMIT: Duration = Duration::from_secs(5);

/// Requests per input.
const MAX_REQUESTS: usize = 4;

/// A sub-program byte (modulo 5: buffered, buffered halves, unbuffered,
/// DTLS client and server, DTLS driver and session), then up to
/// [`MAX_REQUESTS`] requests, each a side byte (bit 0: the server asks),
/// a payload field and a padding byte.
pub(super) fn run(choice: Choice, input: &mut Input) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let program = input.choose(5);
    let requests: Vec<(bool, Vec<u8>, usize)> = (0..MAX_REQUESTS)
        .map_while(|_| {
            (!input.is_empty()).then(|| {
                let server = input.bool();
                let (payload, padding) = request(input);
                (server, payload, padding)
            })
        })
        .collect();
    runtime.block_on(async {
        let work = async {
            match program {
                0 => buffered(choice, &requests, false).await,
                1 => buffered(choice, &requests, true).await,
                2 => unbuffered(choice, &requests).await,
                3 => udp(choice, &requests).await,
                _ => driver_and_session(choice, &requests).await,
            }
        };
        let _ = timeout(LIMIT, work).await;
    });
}

/// Polls both futures to completion.
async fn join<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut ra, mut rb) = (None, None);
    poll_fn(|cx| {
        if ra.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }
        match (ra.take(), rb.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                (ra, rb) = (a, b);
                Poll::Pending
            }
        }
    })
    .await
}

/// Polls both futures until either completes.
async fn race<A: Future, B: Future>(a: A, b: B) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    poll_fn(|cx| {
        if a.as_mut().poll(cx).is_ready() || b.as_mut().poll(cx).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Whether the model accepts a request of `side` (`true`: the server).
fn accepted(choice: &Choice, server: bool, payload: &[u8], padding: usize) -> bool {
    let may_ask = match server {
        true => choice.server_may_ask(),
        false => choice.client_may_ask(),
    };
    may_ask && padding >= 16 && 3 + payload.len() + padding <= 16_384
}

/// Checks a request's result against the model; `true` when it was sent.
fn sent(
    choice: &Choice,
    server: bool,
    payload: &[u8],
    padding: usize,
    result: io::Result<()>,
) -> bool {
    let want = accepted(choice, server, payload, padding);
    match result {
        Ok(()) => {
            assert!(want);
            true
        }
        Err(err) => {
            assert!(!want || err.kind() == ErrorKind::InvalidInput, "{err}");
            false
        }
    }
}

/// `from` writes a byte that `to` reads, so `to` takes in what came
/// before it.
async fn carry<A, B>(from: &mut A, to: &mut B)
where
    A: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    from.write_all(b"x").await.expect("write");
    from.flush().await.expect("flush");
    let mut buf = [0u8; 1];
    to.read_exact(&mut buf).await.expect("read");
}

/// Buffered streams: the client and the server, or (`halves`) the client
/// through the `TlsStream` enum, split, against a split server.
async fn buffered(choice: Choice, requests: &[(bool, Vec<u8>, usize)], halves: bool) {
    use browntls_tokio::{TlsAcceptor, TlsConnector, TlsStream};

    let connector = TlsConnector::from(Arc::new(choice.client_config()));
    let acceptor = TlsAcceptor::from(Arc::new(choice.server_config()));
    let (c, s) = duplex(64 * 1024);
    let (client, server) = join(connector.connect(server_name(), c), acceptor.accept(s)).await;
    let (Ok(mut client), Ok(mut server)) = (client, server) else {
        return;
    };
    if !halves {
        for (from_server, payload, padding) in requests {
            if *from_server {
                let result = server.send_heartbeat_request(payload, *padding).await;
                if sent(&choice, true, payload, *padding, result) {
                    carry(&mut server, &mut client).await;
                    carry(&mut client, &mut server).await;
                    let response = server.get_mut().1.take_heartbeat_response();
                    assert_eq!(response.as_ref(), Some(payload));
                }
            } else {
                let result = client.send_heartbeat_request(payload, *padding).await;
                if sent(&choice, false, payload, *padding, result) {
                    carry(&mut client, &mut server).await;
                    carry(&mut server, &mut client).await;
                    let response = client.get_mut().1.take_heartbeat_response();
                    assert_eq!(response.as_ref(), Some(payload));
                }
            }
        }
        // The enum, after the last request.
        let mut client = TlsStream::from(client);
        let (payload, padding) = (b"enum", 16);
        let result = client.send_heartbeat_request(payload, padding).await;
        if sent(&choice, false, payload, padding, result) {
            carry(&mut client, &mut server).await;
            carry(&mut server, &mut client).await;
        }
        return;
    }
    let (mut client_rd, mut client_wr) = TlsStream::from(client).into_split();
    let (mut server_rd, mut server_wr) = server.into_split();
    for (from_server, payload, padding) in requests {
        if *from_server {
            let result = server_wr.send_heartbeat_request(payload, *padding).await;
            if sent(&choice, true, payload, *padding, result) {
                carry(&mut server_wr, &mut client_rd).await;
                carry(&mut client_wr, &mut server_rd).await;
                let response = server_wr
                    .with_stream(|s| s.get_mut().1.take_heartbeat_response())
                    .await
                    .expect("server stream");
                assert_eq!(response.as_ref(), Some(payload));
            }
        } else {
            let result = client_wr.send_heartbeat_request(payload, *padding).await;
            if sent(&choice, false, payload, *padding, result) {
                carry(&mut client_wr, &mut server_rd).await;
                carry(&mut server_wr, &mut client_rd).await;
            }
        }
    }
    // A client's own write half.
    let Ok(TlsStream::Client(client)) = client_rd.reunite(client_wr) else {
        return;
    };
    let (_client_rd, mut client_wr) = client.into_split();
    let result = client_wr.send_heartbeat_request(b"half", 16).await;
    sent(&choice, false, b"half", 16, result);
}

/// Unbuffered streams; the client's last request goes through its write
/// half.
async fn unbuffered(choice: Choice, requests: &[(bool, Vec<u8>, usize)]) {
    use browntls_tokio::unbuffered::{TlsAcceptor, TlsConnector};

    let connector = TlsConnector::from(Arc::new(choice.client_config()));
    let acceptor = TlsAcceptor::from(Arc::new(choice.server_config()));
    let (c, s) = duplex(64 * 1024);
    let (client, server) = join(connector.connect(server_name(), c), acceptor.accept(s)).await;
    let (Ok(mut client), Ok(mut server)) = (client, server) else {
        return;
    };
    for (from_server, payload, padding) in requests {
        if *from_server {
            let result = server.send_heartbeat_request(payload, *padding).await;
            if sent(&choice, true, payload, *padding, result) {
                carry(&mut server, &mut client).await;
                carry(&mut client, &mut server).await;
                let response = server.get_mut().1.take_heartbeat_response();
                assert_eq!(response.as_ref(), Some(payload));
            }
        } else {
            let result = client.send_heartbeat_request(payload, *padding).await;
            if sent(&choice, false, payload, *padding, result) {
                carry(&mut client, &mut server).await;
                carry(&mut server, &mut client).await;
                let response = client.get_mut().1.take_heartbeat_response();
                assert_eq!(response.as_ref(), Some(payload));
            }
        }
    }
    let (mut client_rd, mut client_wr) = client.into_split();
    let result = client_wr.send_heartbeat_request(b"half", 16).await;
    if sent(&choice, false, b"half", 16, result) {
        carry(&mut client_wr, &mut server).await;
        carry(&mut server, &mut client_rd).await;
        let response = client_wr
            .with_stream(|s| s.get_mut().1.take_heartbeat_response())
            .await
            .expect("client stream");
        assert_eq!(response.as_deref(), Some(&b"half"[..]));
    }
}

fn versions(choice: &Choice) -> Versions {
    match choice.tls12 {
        true => Versions::V1_2,
        false => Versions::V1_3,
    }
}

/// `UdpClient` and `UdpServer`. A request's response is waited for while
/// the other side runs, for a short while (datagrams may be lost).
async fn udp(choice: Choice, requests: &[(bool, Vec<u8>, usize)]) {
    let Ok(listening) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(remote) = listening.local_addr() else {
        return;
    };
    let config = Arc::new(choice.server_config());
    let Ok(mut server) = UdpServer::new_with_versions(config, listening, versions(&choice)) else {
        return;
    };
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    if socket.connect(remote).await.is_err() {
        return;
    }
    let config = Arc::new(choice.client_config());
    let mut client = UdpClient::new_with_versions(config, server_name(), socket, versions(&choice))
        .expect("client");
    let (handshake, event) = join(client.complete_handshake(), server.next_event()).await;
    let (Ok(()), Ok(ServerEvent::Connected(peer))) = (handshake, event) else {
        return;
    };
    let mut buf = [0u8; 64];
    for (from_server, payload, padding) in requests {
        if *from_server {
            let result = server.send_heartbeat_request(peer, payload, *padding).await;
            if sent(&choice, true, payload, *padding, result) {
                let answer = async {
                    loop {
                        let _ = client.recv(&mut buf).await;
                    }
                };
                let wait = async {
                    for _ in 0..20 {
                        let _ = timeout(Duration::from_millis(5), server.next_event()).await;
                        if let Some(conn) = server.connection_mut(peer)
                            && let Some(response) = conn.take_heartbeat_response()
                        {
                            assert_eq!(&response, payload);
                            return;
                        }
                    }
                };
                race(wait, answer).await;
            }
        } else {
            let result = client.send_heartbeat_request(payload, *padding).await;
            if sent(&choice, false, payload, *padding, result) {
                let serve = async {
                    loop {
                        if let Ok(ServerEvent::Received(from, data)) = server.next_event().await {
                            let _ = server.send_to(&data, from).await;
                        }
                    }
                };
                let ask = async {
                    for _ in 0..20 {
                        if let Some(response) = client.take_heartbeat_response() {
                            assert_eq!(&response, payload);
                            return;
                        }
                        let _ = client.send(b"ping").await;
                        let _ = timeout(Duration::from_millis(5), client.recv(&mut buf)).await;
                    }
                };
                race(ask, serve).await;
            }
        }
    }
    let _ = client.close().await;
    let err = client
        .send_heartbeat_request(b"closed", 16)
        .await
        .expect_err("closed");
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
}

/// A `DtlsDriver` client against a `UdpSession` of a listener.
async fn driver_and_session(choice: Choice, requests: &[(bool, Vec<u8>, usize)]) {
    let Ok(listening) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    let Ok(remote) = listening.local_addr() else {
        return;
    };
    let Ok((mut listener, driver)) = UdpListener::new_with_versions(
        Arc::new(choice.server_config()),
        listening,
        versions(&choice),
        SessionLimits::default(),
    ) else {
        return;
    };
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    if socket.connect(remote).await.is_err() {
        return;
    }
    let conn = dtls::ClientConnection::new_with_versions(
        Arc::new(choice.client_config()),
        server_name(),
        versions(&choice),
    )
    .expect("client");
    let mut client = DtlsDriver::new(conn, socket);
    let application = async {
        let (accepted, handshake) = join(listener.accept(), client.complete_handshake()).await;
        let (Ok(session), Ok(())) = (accepted, handshake) else {
            return;
        };
        for (from_server, payload, padding) in requests {
            if *from_server {
                let result = session.send_heartbeat_request(payload, *padding).await;
                if sent(&choice, true, payload, *padding, result) {
                    let answer = async {
                        loop {
                            let _ = client.recv().await;
                        }
                    };
                    let wait = async {
                        for _ in 0..20 {
                            if let Ok(Some(response)) = session.take_heartbeat_response().await {
                                assert_eq!(&response, payload);
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    };
                    race(wait, answer).await;
                }
            } else {
                let result = client.send_heartbeat_request(payload, *padding).await;
                if sent(&choice, false, payload, *padding, result) {
                    // The session's driver answers by itself.
                    for _ in 0..20 {
                        let _ = timeout(Duration::from_millis(5), client.recv()).await;
                        if let Some(response) = client.get_mut().1.take_heartbeat_response() {
                            assert_eq!(&response, payload);
                            break;
                        }
                    }
                }
            }
        }
        let _ = session.close().await;
    };
    race(application, driver.run()).await;
}

/// Every sub-program over (D)TLS 1.3 and 1.2 with both sides allowed, and
/// over (D)TLS 1.2 with neither allowing requests.
pub(super) fn seeds() -> Vec<Vec<u8>> {
    let ask = |server: u8, payload: &[u8], padding: u8| {
        let mut op = vec![server];
        put_short_field(&mut op, payload);
        op.push(padding);
        op
    };
    let mut seeds = Vec::new();
    for config in [0x0a, 0x0b, 0x15] {
        for program in 0..5u8 {
            let mut seed = vec![5, config, program];
            seed.extend(ask(0, b"client", 4));
            seed.extend(ask(1, b"server", 4));
            seed.extend(ask(0, b"short", 1));
            seeds.push(seed);
        }
    }
    seeds
}
