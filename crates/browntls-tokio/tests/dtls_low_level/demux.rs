//! A server of the test's own on one unconnected UDP socket: a
//! demultiplexer task routes each peer's datagrams by address to a
//! channel, admits new peers through `dtls::Acceptor`, and hands a
//! `ServerDriver` over a channel transport to an echo task per peer.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use browntls_core::dtls::{Accepted, Acceptor, ClientConnection, ServerConnection};
use browntls_tokio::dtls::low_level::{ClientDriver, DatagramTransport, DtlsDriver, ServerDriver};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

use super::common::{Pki, localhost};
use super::{LIMIT, client_config, server_config};

/// How many datagrams wait for one peer's driver before more are dropped,
/// as a full socket buffer would.
const QUEUE: usize = 64;

/// One peer's datagrams from the demultiplexer; sends go straight to the
/// shared socket, addressed to the peer.
struct PeerLink {
    rx: mpsc::Receiver<Vec<u8>>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
}

impl DatagramTransport for PeerLink {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(datagram)) => {
                let len = datagram.len().min(buf.remaining());
                buf.put_slice(&datagram[..len]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, datagram: &[u8]) -> Poll<io::Result<usize>> {
        self.socket.poll_send_to(cx, datagram, self.peer)
    }
}

/// The address encoding the cookies bind: family, address and port.
fn address_bytes(peer: SocketAddr) -> Vec<u8> {
    let mut bytes = match peer {
        SocketAddr::V4(v4) => [&[4][..], &v4.ip().octets()].concat(),
        SocketAddr::V6(v6) => [&[6][..], &v6.ip().octets()].concat(),
    };
    bytes.extend_from_slice(&peer.port().to_be_bytes());
    bytes
}

/// Runs the demultiplexer on `socket`, handing each admitted peer's driver
/// to `accepted`.
async fn demultiplex(
    socket: Arc<UdpSocket>,
    acceptor: Acceptor,
    accepted: mpsc::UnboundedSender<(SocketAddr, ServerDriver<PeerLink>)>,
) {
    let origin = Instant::now();
    let mut peers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0; 65_535];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if let Some(tx) = peers.get(&peer) {
            // A full queue drops the datagram; a gone driver forgets the peer.
            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(buf[..len].to_vec()) {
                peers.remove(&peer);
            }
            continue;
        }
        let mut out = Vec::new();
        let now = origin.elapsed();
        match acceptor.accept(&mut buf[..len], &address_bytes(peer), &mut out, now) {
            Ok(Accepted::Retry) => {
                let _ = socket.send_to(&out, peer).await;
            }
            Ok(Accepted::Connection(conn)) => {
                let (tx, rx) = mpsc::channel(QUEUE);
                peers.insert(peer, tx);
                let link = PeerLink {
                    rx,
                    socket: socket.clone(),
                    peer,
                };
                // The connection's timers run on the clock `accept` used.
                let driver = DtlsDriver::with_clock_origin(*conn, link, origin);
                if accepted.send((peer, driver)).is_err() {
                    return;
                }
            }
            // The configuration has no ECH keys; nothing else is kept.
            Ok(Accepted::EchRetry(_) | Accepted::Ignored) | Err(_) => {}
        }
    }
}

/// Completes an admitted peer's handshake and echoes each of its
/// datagrams reversed, in place, until it closes; returns how many.
async fn echo(mut driver: ServerDriver<PeerLink>) -> io::Result<usize> {
    driver.set_timeout(Some(LIMIT));
    driver.complete_handshake().await?;
    assert!(driver.get_ref().1.is_address_validated());
    let mut echoed = 0;
    while let Some(record) = driver.recv().await? {
        record.reverse();
        let record = record.to_vec();
        driver.send(&record).await?;
        echoed += 1;
    }
    Ok(echoed)
}

#[tokio::test]
async fn a_demultiplexed_server_serves_clients_behind_its_acceptor() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = socket.local_addr().unwrap();
        let acceptor = Acceptor::new(server_config(&pki)).unwrap();
        let (accepted_tx, mut accepted) = mpsc::unbounded_channel();
        let demux = tokio::spawn(demultiplex(socket, acceptor, accepted_tx));
        let servers = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (peer, driver) = accepted.recv().await.unwrap();
                tasks.push((peer, tokio::spawn(echo(driver))));
            }
            tasks
        });

        let mut clients = Vec::new();
        for _ in 0..2 {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(server_addr).await.unwrap();
            let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
            clients.push(ClientDriver::new(conn, socket));
        }
        let addrs: Vec<_> = clients
            .iter()
            .map(|client| client.get_ref().0.local_addr().unwrap())
            .collect();
        let [first, second] = &mut clients[..] else {
            unreachable!()
        };
        let (a, b) = tokio::join!(first.complete_handshake(), second.complete_handshake());
        a.unwrap();
        b.unwrap();
        // Each server echoes only its own peer's datagrams.
        for round in 0..3u8 {
            first.send(&[1, round]).await.unwrap();
            second.send(&[2, round, 9]).await.unwrap();
            assert_eq!(first.recv().await.unwrap().unwrap(), [round, 1]);
            assert_eq!(second.recv().await.unwrap().unwrap(), [9, round, 2]);
        }
        for client in &mut clients {
            client.close().await.unwrap();
        }
        let mut tasks = servers.await.unwrap();
        tasks.sort_by_key(|(peer, _)| *peer);
        let mut expected = addrs.clone();
        expected.sort();
        for ((peer, task), addr) in tasks.into_iter().zip(expected) {
            assert_eq!(peer, addr);
            assert_eq!(task.await.unwrap().unwrap(), 3);
        }
        demux.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connection_without_the_cookie_exchange_drives_like_any_other() {
    timeout(LIMIT, async {
        let pki = Pki::new();
        let (client_socket, server_socket) = super::udp_pair().await;
        let conn =
            ServerConnection::new_without_cookie_exchange(server_config(&pki), b"pinned path")
                .unwrap();
        let mut server = ServerDriver::new(conn, server_socket);
        let conn = ClientConnection::new(client_config(&pki), localhost()).unwrap();
        let mut client = ClientDriver::new(conn, client_socket);
        super::handshake(&mut client, &mut server).await;
        assert!(!server.get_ref().1.answered_with_retry());
        server.send(b"server first").await.unwrap();
        assert_eq!(client.recv().await.unwrap().unwrap(), b"server first");
    })
    .await
    .unwrap();
}
