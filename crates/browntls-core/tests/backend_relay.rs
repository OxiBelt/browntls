use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use browntls_core::ech::split::dtls::{
    BackendRelay, BackendTunnel, BackendTunnelClientConfig, BackendTunnelServerConfig,
};
use browntls_pki::DnsName;

#[path = "providers/native.rs"]
mod prov;

const IO_TIMEOUT: Duration = Duration::from_millis(40);
const TEST_DEADLINE: Duration = Duration::from_secs(15);

struct Workers {
    stop_echo: Arc<AtomicBool>,
    stop_relay: Arc<AtomicBool>,
    echo: Option<JoinHandle<io::Result<()>>>,
    relay: Option<JoinHandle<io::Result<()>>>,
}

impl Workers {
    fn stop_and_join(&mut self) -> io::Result<()> {
        self.stop_echo.store(true, Ordering::Release);
        self.stop_relay.store(true, Ordering::Release);
        if let Some(echo) = self.echo.take() {
            match echo.join() {
                Ok(result) => result?,
                Err(_) => return Err(io::Error::other("UDP echo worker panicked")),
            }
        }
        if let Some(relay) = self.relay.take() {
            match relay.join() {
                Ok(result) => result?,
                Err(_) => return Err(io::Error::other("backend relay worker panicked")),
            }
        }
        Ok(())
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[test]
fn protected_backend_relay_round_trips_inner_udp_over_real_sockets() {
    let provider = Arc::new(prov::default_provider());
    let relay_name = DnsName::try_from("relay.test").unwrap();
    let identity = b"integration-test-relay".to_vec();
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
        prov::Ticketer::new().unwrap(),
    )
    .unwrap();

    let echo_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    echo_socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let echo_addr = echo_socket.local_addr().unwrap();
    let stop_echo = Arc::new(AtomicBool::new(false));
    let echo_stop = stop_echo.clone();
    let echo = thread::spawn(move || -> io::Result<()> {
        let mut packet = [0_u8; 65_507];
        while !echo_stop.load(Ordering::Acquire) {
            match echo_socket.recv_from(&mut packet) {
                Ok((len, peer)) => {
                    echo_socket.send_to(&packet[..len], peer)?;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    });
    let stop_relay = Arc::new(AtomicBool::new(false));
    let mut workers = Workers {
        stop_echo,
        stop_relay: stop_relay.clone(),
        echo: Some(echo),
        relay: None,
    };

    let invalid_outer = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let rejected = BackendRelay::new(
        &server_config,
        invalid_outer,
        SocketAddr::from(([192, 0, 2, 1], 9000)),
    );
    assert_eq!(rejected.unwrap_err().kind(), io::ErrorKind::InvalidInput);

    let outer = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let relay_addr = outer.local_addr().unwrap();
    let relay = BackendRelay::new(&server_config, outer, echo_addr).unwrap();
    let relay_stop = stop_relay.clone();
    let relay_thread = thread::spawn(move || {
        let mut relay = relay;
        relay.run(&relay_stop)
    });
    workers.relay = Some(relay_thread);

    let client_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    client_socket.connect(relay_addr).unwrap();
    client_socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut tunnel = BackendTunnel::client(&client_config).unwrap();
    let clock = Instant::now();
    let deadline = clock + TEST_DEADLINE;
    let payload = b"protected inner UDP echo";
    let mut sent_inner = false;
    let mut received_echo = false;
    let mut packet = [0_u8; 65_507];

    while !received_echo && Instant::now() < deadline {
        let now = clock.elapsed();
        while let Some(datagram) = tunnel.take_outer_datagram(now).unwrap() {
            client_socket.send(&datagram).unwrap();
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

        match client_socket.recv(&mut packet) {
            Ok(len) => tunnel
                .read_outer_datagram(&packet[..len], clock.elapsed())
                .unwrap(),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                tunnel.handle_timeout(clock.elapsed()).unwrap();
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => panic!("client UDP receive failed: {error}"),
        }
    }

    assert!(
        tunnel.is_authenticated(),
        "tunnel handshake did not authenticate"
    );
    assert!(
        received_echo,
        "inner UDP echo did not return through the tunnel"
    );
    workers.stop_and_join().unwrap();
}
