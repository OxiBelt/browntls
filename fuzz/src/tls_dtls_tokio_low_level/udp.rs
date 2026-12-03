//! The drivers over connected loopback UDP sockets, in real time: the
//! socket transports (`UdpSocket` owned or borrowed, `Arc<UdpSocket>` in a
//! `Box<dyn DatagramTransport>` behind `&mut`) and `ClientDriver::connect`.
//! Up to four fuzzed datagrams go each way, then the client closes. Every
//! wait has a 30-second bound of real time, as in `tls_dtls_udp`, which a
//! loaded runner does not reach; loopback neither loses nor reorders.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::dtls::ServerConnection;
use browntls_tokio::dtls::Recv;
use browntls_tokio::dtls::low_level::{ClientDriver, DatagramTransport, DtlsDriver, ServerDriver};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::{PEER, reached, together};
use crate::input::Input;
use crate::tls_dtls::setup::{self, Choice, Side};

const LIMIT: Duration = Duration::from_secs(30);

async fn bounded<F: Future>(future: F) -> F::Output {
    timeout(LIMIT, future)
        .await
        .expect("loopback DTLS deadline")
}

pub(super) async fn exercise(flags: u8, mut input: Input<'_>) {
    let side = |bit| Side {
        rustcrypto: flags & bit != 0,
        suites: 0xff,
        versions: 0,
    };
    let configs = setup::configs(&Choice {
        client: side(1),
        server: side(2),
        key_type: usize::from((flags >> 2) & 3) % setup::KEY_TYPES,
        server_group: None,
        cookies: true,
        defer: false,
    });
    let (Some(client_config), Some(server_config)) = (configs.client, configs.server) else {
        return;
    };
    let client_socket = bounded(UdpSocket::bind("127.0.0.1:0")).await.expect("bind");
    let server_socket = bounded(UdpSocket::bind("127.0.0.1:0")).await.expect("bind");
    let server_addr = server_socket.local_addr().expect("address");
    assert!(server_addr.ip().is_loopback());
    bounded(client_socket.connect(server_addr))
        .await
        .expect("connect");
    bounded(server_socket.connect(client_socket.local_addr().expect("address")))
        .await
        .expect("connect");

    let mut transport: Box<dyn DatagramTransport + Send> = Box::new(Arc::new(server_socket));
    let conn = ServerConnection::new(server_config, PEER).expect("server connection");
    let mut server = DtlsDriver::new(conn, &mut transport);
    server.set_timeout(Some(LIMIT));
    if flags & 0x10 != 0 {
        let connect = ClientDriver::connect(client_config, setup::localhost(), client_socket);
        let (client, done) = bounded(together(connect, server.complete_handshake())).await;
        done.expect("server handshake");
        let mut client = client.expect("loopback connect");
        reached("udp owned socket");
        exchange(&mut client, &mut server, &mut input).await;
    } else {
        let connect = ClientDriver::connect(client_config, setup::localhost(), &client_socket);
        let (client, done) = bounded(together(connect, server.complete_handshake())).await;
        done.expect("server handshake");
        let mut client = client.expect("loopback connect");
        reached("udp borrowed socket");
        exchange(&mut client, &mut server, &mut input).await;
    }
}

async fn exchange<T: DatagramTransport, U: DatagramTransport>(
    client: &mut ClientDriver<T>,
    server: &mut ServerDriver<U>,
    input: &mut Input<'_>,
) {
    client.set_timeout(Some(LIMIT));
    for _ in 0..4 {
        if input.is_empty() {
            break;
        }
        let body = input.short_field();
        bounded(client.send(body)).await.expect("client send");
        let record = bounded(server.recv()).await.expect("server recv");
        assert_eq!(record.as_deref(), Some(body));
        let reversed: Vec<u8> = body.iter().rev().copied().collect();
        bounded(server.send(&reversed)).await.expect("server send");
        let mut buf = [0; 256];
        let got = bounded(client.recv_into(&mut buf))
            .await
            .expect("client recv");
        assert_eq!(got, Recv::Data(reversed.len()));
        assert_eq!(&buf[..reversed.len()], reversed);
        reached("udp exchange");
    }
    bounded(client.close()).await.expect("close");
    assert!(
        bounded(server.recv())
            .await
            .expect("close notify")
            .is_none()
    );
}
