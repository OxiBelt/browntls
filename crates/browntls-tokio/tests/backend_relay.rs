//! Real-socket coverage for the protected Tokio ECH split backend relay.
#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::ech::split::dtls::{
    BackendTunnel, BackendTunnelClientConfig, BackendTunnelServerConfig,
};
use browntls_core::pki_types::DnsName;
use browntls_tokio::ech_split::dtls::BackendRelay;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

const TEST_DEADLINE: Duration = Duration::from_secs(15);
const RECEIVE_POLL: Duration = Duration::from_millis(50);
const UNAUTHENTICATED_CHECK: Duration = Duration::from_millis(150);

/// Aborts spawned workers on every early return or assertion panic.
struct Tasks(Vec<JoinHandle<()>>);

impl Tasks {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn push(&mut self, task: JoinHandle<()>) {
        self.0.push(task);
    }

    async fn join_all(&mut self) {
        for task in self.0.drain(..) {
            task.await.expect("test worker panicked");
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

fn cookie_sealer() -> Arc<dyn browntls_core::server::ProducesTickets> {
    Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .expect("cookie sealer should initialize"),
    )
}

#[tokio::test]
async fn protected_backend_relay_round_trips_inner_udp_and_cancels() {
    timeout(TEST_DEADLINE, async {
        let provider = Arc::new(browntls_core::crypto::native::default_provider());
        let relay_name = DnsName::try_from("relay.test").unwrap();
        let identity = b"tokio-backend-relay-test".to_vec();
        let psk = vec![0x5a; 32];
        let client_config = BackendTunnelClientConfig::with_psk(
            provider.clone(),
            relay_name.clone(),
            identity.clone(),
            psk.clone(),
        )
        .unwrap();
        let server_config = BackendTunnelServerConfig::with_psks(
            provider,
            relay_name,
            vec![(identity, psk)],
            cookie_sealer(),
        )
        .unwrap();

        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (backend_seen_tx, mut backend_seen_rx) = mpsc::unbounded_channel();
        let (backend_stop_tx, backend_stop_rx) = oneshot::channel();
        let mut tasks = Tasks::new();
        tasks.push(tokio::spawn(async move {
            let mut stop = backend_stop_rx;
            let mut packet = [0_u8; 65_507];
            loop {
                tokio::select! {
                    _ = &mut stop => break,
                    received = backend.recv_from(&mut packet) => {
                        let (length, peer) = received.expect("backend UDP receive failed");
                        let payload = packet[..length].to_vec();
                        backend_seen_tx.send(payload.clone()).expect("backend observer closed");
                        backend.send_to(&payload, peer).await.expect("backend UDP echo failed");
                    }
                }
            }
        }));

        let outer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = outer.local_addr().unwrap();
        let relay = BackendRelay::new(&server_config, outer, backend_addr).unwrap();
        let (relay_stop_tx, relay_stop_rx) = oneshot::channel();
        let relay_task = tokio::spawn(async move {
            relay
                .run(async move {
                    let _ = relay_stop_rx.await;
                })
                .await
                .expect("backend relay failed");
        });
        tasks.push(relay_task);

        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(relay_addr).await.unwrap();
        let mut tunnel = BackendTunnel::client(&client_config).unwrap();

        // A packet that is neither a valid DTLS ClientHello nor an
        // authenticated tunnel record must not reach the fixed backend.
        client_socket
            .send(b"untrusted outer datagram")
            .await
            .unwrap();
        assert!(
            timeout(UNAUTHENTICATED_CHECK, backend_seen_rx.recv())
                .await
                .is_err(),
            "unauthenticated outer packet reached the local backend"
        );

        let origin = Instant::now();
        let payload = b"protected inner UDP echo";
        let mut sent_inner = false;
        let mut received_echo = false;
        let mut packet = [0_u8; 65_507];

        while !received_echo && Instant::now().duration_since(origin) < TEST_DEADLINE {
            let now = Instant::now().duration_since(origin);
            while let Some(datagram) = tunnel.take_outer_datagram(now).unwrap() {
                client_socket.send(&datagram).await.unwrap();
            }

            if tunnel.is_authenticated() && !sent_inner {
                tunnel.send_inner_datagram(payload).unwrap();
                sent_inner = true;
                continue;
            }
            if sent_inner && let Some(echo) = tunnel.take_inner_datagram() {
                assert_eq!(echo, payload);
                received_echo = true;
                break;
            }

            match timeout(RECEIVE_POLL, client_socket.recv(&mut packet)).await {
                Ok(Ok(length)) => tunnel
                    .read_outer_datagram(&packet[..length], Instant::now().duration_since(origin))
                    .unwrap(),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => panic!("client UDP receive failed: {error}"),
                Err(_) => tunnel
                    .handle_timeout(Instant::now().duration_since(origin))
                    .unwrap(),
            }
        }

        assert!(tunnel.is_authenticated(), "PSK tunnel did not authenticate");
        assert!(
            received_echo,
            "inner UDP echo did not return through the relay"
        );
        assert_eq!(
            timeout(RECEIVE_POLL, backend_seen_rx.recv())
                .await
                .expect("authenticated inner datagram did not reach backend")
                .expect("backend observer closed"),
            payload
        );

        relay_stop_tx.send(()).expect("relay task already stopped");
        backend_stop_tx
            .send(())
            .expect("backend task already stopped");
        tasks.join_all().await;
    })
    .await
    .expect("backend relay integration test timed out");
}
