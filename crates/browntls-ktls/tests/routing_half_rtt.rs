//! A fresh half-RTT server must finish its handshake before userspace routing.

#![cfg(all(target_os = "linux", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use browntls_core::crypto::native::accel::load::kernel;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::{CipherSuite, ClientConnection, ProtocolVersion, StreamOwned};
use browntls_ktls::routing::{self, RoutedUnbuffered};
use browntls_ktls::{UnbufferedHandoffError, UnbufferedParts};
use common::{Pki, localhost, offloadable_suites, tcp_pair};

fn route(half_rtt: bool, extraction: bool, active: bool, pki: &Pki) {
    let suite = offloadable_suites()
        .into_iter()
        .find(|suite| suite.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
        .unwrap();
    let (client_tcp, server_tcp) = tcp_pair();
    client_tcp
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    server_tcp
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let client_config = Arc::new(pki.client_config(suite));
    let mut server_config = pki.server_config(suite);
    server_config.send_half_rtt_data = half_rtt;
    server_config.enable_secret_extraction = extraction;
    let server_config = Arc::new(server_config);

    thread::scope(|scope| {
        // Hold the client socket open while the server finishes routing.
        let (done_tx, done_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let client = scope.spawn(move || {
            let conn = ClientConnection::new(client_config, localhost()).unwrap();
            let mut tls = StreamOwned::new(conn, client_tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            while tls.conn.wants_write() {
                tls.conn.write_tls(&mut tls.sock).unwrap();
            }
            done_tx.send(tls.conn.protocol_version()).unwrap();
            release_rx.recv().unwrap();
        });

        let conn = UnbufferedServerConnection::new(server_config).unwrap();
        let routed = RoutedUnbuffered::new(conn, server_tcp, UnbufferedParts::default());
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            Some(ProtocolVersion::TLSv1_3)
        );
        release_tx.send(()).unwrap();
        client.join().unwrap();

        match routed {
            Ok(RoutedUnbuffered::Userspace(stream)) => {
                assert!(!stream.connection().is_handshaking());
                assert_eq!(routing::is_active(), active);
                let refusal = stream.kernel_refusal();
                if active && !extraction {
                    assert_eq!(refusal.unwrap().kind(), io::ErrorKind::Unsupported);
                } else {
                    assert!(refusal.is_none());
                }
            }
            Ok(RoutedUnbuffered::Kernel(_)) => panic!("unexpected kernel placement"),
            Err(UnbufferedHandoffError::Refused { error, .. }) => {
                panic!("routing refused a valid handshake: {error}")
            }
            Err(other) => panic!("routing failed: {other:?}"),
        }
    });
}

#[test]
fn half_rtt_userspace_routing_does_not_need_secret_extraction() {
    routing::deactivate();
    let pki = Pki::new();
    route(false, false, false, &pki);
    route(true, false, false, &pki);
    route(true, true, false, &pki);
    kernel::activate();
    route(true, false, true, &pki);
    routing::deactivate();
}
