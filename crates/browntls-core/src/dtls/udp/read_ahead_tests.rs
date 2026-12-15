//! A client whose retransmission timer expired reads at most
//! [`READS_AHEAD`] datagrams that wait on its socket before it acts on the
//! timer, so that a flood cannot hold the timer back.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use alloc::vec::Vec;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{READS_AHEAD, UdpClient};
use crate::dtls::ClientConnection;
use crate::pki_types::ServerName;
use crate::{ClientConfig, RootCertStore};

#[test]
fn a_flood_does_not_hold_an_expired_timer_back() {
    let provider = Arc::new(crate::crypto::native::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&crate::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let mut conn =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    // A first flight lost at time zero: its retransmission is due.
    let mut lost = Vec::new();
    while conn.write_datagram(&mut lost, Duration::ZERO).unwrap() {
        lost.clear();
    }
    let due = conn.next_timeout().unwrap();
    let start = Instant::now()
        .checked_sub(due + Duration::from_secs(1))
        .unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(peer.local_addr().unwrap()).unwrap();
    peer.connect(socket.local_addr().unwrap()).unwrap();
    for _ in 0..READS_AHEAD * 2 {
        peer.send(&[0x2f; 40]).unwrap();
    }
    let mut client = UdpClient::from_connection_with_clock(conn, socket, start);
    assert!(client.wait(None).unwrap());
    // The timer was acted on: the ClientHello went again.
    assert!(client.conn.next_timeout().unwrap() > due);
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0; 2048];
    let len = peer.recv(&mut buf).unwrap();
    assert!(len > 100 && buf[0] == 22, "a ClientHello");
    // At least half remain: the read-ahead limit is respected even if some
    // datagrams arrived after the nonblocking reads on this platform.
    // The socket is back in blocking mode after the read-ahead attempt.
    let wait = Duration::from_millis(200);
    client.socket.set_read_timeout(Some(wait)).unwrap();
    let mut remaining = 0;
    loop {
        let started = Instant::now();
        match client.socket.recv(&mut buf) {
            Ok(len) => {
                assert_eq!(len, 40);
                remaining += 1;
                assert!(remaining <= READS_AHEAD * 2, "unexpected extra datagram");
            }
            Err(_) => {
                assert!(started.elapsed() >= wait / 2, "a non-blocking socket");
                break;
            }
        }
    }
    assert!(remaining >= READS_AHEAD, "read beyond the read-ahead limit");
}
