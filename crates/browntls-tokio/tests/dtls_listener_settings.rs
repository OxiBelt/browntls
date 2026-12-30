//! What a `UdpListener` sets on the event server its driver runs, before
//! and while it runs: the bounds and timeouts of handshakes and of
//! unverified ECH retries, and the connection ID routing key.
#![cfg(all(feature = "dtls", feature = "native"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use browntls_core::crypto::native::hpke::ALL_SUPPORTED_SUITES;
use browntls_core::dtls::{
    ClientConnection, ConnectionIdPolicy, ConnectionIdRoutingKey, Settings, rrc::Selection,
};
use browntls_core::ech::{EchConfig, EchMode, EchServerConfig, EchServerKey, EchStatus};
use browntls_core::{AlertDescription, ClientConfig, Error, version};
use browntls_tokio::dtls::{SessionDriver, SessionLimits, UdpClient, UdpListener};
use common::{Pki, localhost, provider};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

const DEADLINE: Duration = Duration::from_secs(10);
/// Long enough for a loopback exchange that is expected not to happen.
const QUIET: Duration = Duration::from_millis(300);

struct Server {
    pki: Pki,
    keys: Arc<EchServerConfig>,
    addr: SocketAddr,
}

async fn server(settings: Settings) -> (Server, UdpListener, SessionDriver) {
    let pki = Pki::new();
    let key = EchServerKey::generate(7, "public.example", 32, ALL_SUPPORTED_SUITES).unwrap();
    let keys = Arc::new(EchServerConfig::new(vec![key]).unwrap());
    let mut config = pki.server_config(&version::TLS13);
    config.ech = Some(keys.clone());
    config.hello_retry_cookies = Some(Arc::new(
        browntls_core::ticketer::TicketRotator::new(3600, || {
            Ok(Box::new(
                browntls_core::crypto::native::ticketer::AeadTicketProducer::new()?,
            ))
        })
        .unwrap(),
    ));
    config.send_tls13_tickets = 0;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (listener, driver) = UdpListener::new_with_settings(
        Arc::new(config),
        socket,
        settings,
        Selection::Enhanced,
        SessionLimits::default(),
    )
    .unwrap();
    (Server { pki, keys, addr }, listener, driver)
}

impl Server {
    fn client_config(&self, ech: bool) -> Arc<ClientConfig> {
        let mut config = self.pki.client_config(&version::TLS13);
        config.ech_mode = ech.then(|| {
            EchMode::Enable(
                EchConfig::new(self.keys.ech_config_list(), ALL_SUPPORTED_SUITES).unwrap(),
            )
        });
        Arc::new(config)
    }

    async fn socket(&self) -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(self.addr).await.unwrap();
        socket
    }

    /// A client driven by hand, so that it can stop in mid-handshake.
    async fn manual(&self, ech: bool) -> Manual {
        Manual {
            conn: ClientConnection::new(self.client_config(ech), localhost()).unwrap(),
            socket: self.socket().await,
        }
    }

    async fn client(&self, settings: Settings) -> UdpClient {
        let socket = self.socket().await;
        let config = self.client_config(false);
        let mut client =
            UdpClient::new_with_settings(config, localhost(), socket, settings).unwrap();
        client.set_timeout(Some(DEADLINE));
        client
    }
}

struct Manual {
    conn: ClientConnection,
    socket: UdpSocket,
}

impl Manual {
    async fn send(&mut self) {
        let mut out = Vec::new();
        while self.conn.write_datagram(&mut out, Duration::ZERO).unwrap() {
            self.socket.send(&out).await.unwrap();
            out.clear();
        }
    }

    async fn read(&mut self) -> Result<(), Error> {
        let mut buf = vec![0; 65_535];
        let len = timeout(DEADLINE, self.socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        self.conn
            .read_datagram(&mut buf[..len], Duration::ZERO)
            .map(|_| ())
    }

    /// Sends the first ClientHello and reads the HelloRetryRequest.
    async fn first_hello(&mut self) {
        self.send().await;
        self.read().await.unwrap();
    }

    /// Goes on until the server's flight is read: only this side's
    /// Finished, still unsent, is missing.
    async fn until_finished(&mut self) {
        self.send().await;
        while self.conn.is_handshaking() {
            self.read().await.unwrap();
        }
    }
}

/// Runs the driver beside `test`, which drops the listener at its end.
async fn drive(driver: SessionDriver, test: impl Future<Output = ()>) {
    let (result, ()) = timeout(Duration::from_secs(30), async {
        tokio::join!(driver.run(), test)
    })
    .await
    .unwrap();
    result.unwrap();
}

async fn accepts_none(listener: &mut UdpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

#[tokio::test]
async fn a_handshake_limit_set_while_running_evicts_the_oldest() {
    for limited in [false, true] {
        let (server, mut listener, driver) = server(Settings::default()).await;
        drive(driver, async move {
            let mut stalled = server.manual(false).await;
            stalled.first_hello().await;
            stalled.until_finished().await;
            let mut second = server.manual(false).await;
            second.first_hello().await;
            second.until_finished().await;
            if limited {
                // Evicts at once: no further client is needed for it.
                listener.set_max_handshakes(1);
                sleep(QUIET).await;
            }
            stalled.send().await;
            if limited {
                accepts_none(&mut listener).await;
            } else {
                let session = listener.accept().await.unwrap();
                assert_eq!(session.peer_addr(), stalled.socket.local_addr().unwrap());
            }
            second.send().await;
            let session = listener.accept().await.unwrap();
            assert_eq!(session.peer_addr(), second.socket.local_addr().unwrap());
        })
        .await;
    }
}

#[tokio::test]
async fn a_handshake_timeout_set_before_running_drops_a_stalled_handshake() {
    for short in [false, true] {
        let (server, mut listener, driver) = server(Settings::default()).await;
        if short {
            // The latest value counts.
            listener.set_handshake_timeout(Duration::from_secs(60));
            listener.set_handshake_timeout(QUIET);
        }
        drive(driver, async move {
            let mut stalled = server.manual(false).await;
            stalled.first_hello().await;
            stalled.until_finished().await;
            sleep(QUIET * 2).await;
            stalled.send().await;
            if short {
                accepts_none(&mut listener).await;
            } else {
                listener.accept().await.unwrap();
            }
        })
        .await;
    }
}

#[tokio::test]
async fn ech_retry_limits_set_while_running_apply_to_unverified_retries_only() {
    let (server, mut listener, driver) = server(Settings::default()).await;
    drive(driver, async move {
        let mut pending = server.manual(false).await;
        pending.first_hello().await;
        pending.until_finished().await;
        let mut evicted = server.manual(true).await;
        evicted.first_hello().await;
        let mut kept = server.manual(true).await;
        kept.first_hello().await;
        listener.set_max_ech_retries(1);
        sleep(QUIET).await;
        // Its connection, and the HPKE context with it, is gone.
        evicted.send().await;
        assert_eq!(
            evicted.read().await,
            Err(Error::AlertReceived(AlertDescription::IllegalParameter))
        );
        kept.until_finished().await;
        kept.send().await;
        let session = listener.accept().await.unwrap();
        assert_eq!(session.ech_status(), EchStatus::Accepted);

        listener.set_ech_retry_timeout(QUIET);
        sleep(QUIET).await;
        let mut late = server.manual(true).await;
        late.first_hello().await;
        sleep(QUIET * 2).await;
        late.send().await;
        assert_eq!(
            late.read().await,
            Err(Error::AlertReceived(AlertDescription::IllegalParameter))
        );
        // The verified handshake was under neither limit.
        pending.send().await;
        let session = listener.accept().await.unwrap();
        assert_eq!(session.peer_addr(), pending.socket.local_addr().unwrap());
    })
    .await;
}

#[tokio::test]
async fn a_routing_key_set_while_running_applies_to_later_sessions() {
    let key = |byte, id| {
        ConnectionIdRoutingKey::new(&[byte; 32], &provider())
            .unwrap()
            .with_key_id(id)
            .unwrap()
    };
    let (old, new) = (key(1, 1), key(2, 2));
    let policy = ConnectionIdPolicy::new(ConnectionIdRoutingKey::CID_LEN, true).unwrap();
    let settings = Settings::default()
        .with_return_routability_checks(policy)
        .with_connection_id_routing(old.clone());
    let client_settings = || {
        Settings::default()
            .with_return_routability_checks(ConnectionIdPolicy::new(8, true).unwrap())
    };
    let (server, mut listener, driver) = server(settings).await;
    drive(driver, async move {
        let mut first = server.client(client_settings()).await;
        let (handshake, session) = tokio::join!(first.complete_handshake(), listener.accept());
        handshake.unwrap();
        let first_session = session.unwrap();
        let id = first.connection().outbound_connection_id().unwrap();
        let route = old.route_of(id).expect("an ID under the old key");

        listener.set_connection_id_routing(new.clone()).unwrap();
        sleep(QUIET).await;
        let mut second = server.client(client_settings()).await;
        let (handshake, session) = tokio::join!(second.complete_handshake(), listener.accept());
        handshake.unwrap();
        let _second_session = session.unwrap();
        let id = second.connection().outbound_connection_id().unwrap();
        assert!(old.route_of(id).is_none());
        assert!(new.route_of(id).is_some());

        // The first session goes on under the key it began with.
        first.request_connection_ids(1).await.unwrap();
        while first.connection().spare_outbound_connection_ids() == 0 {
            first.set_timeout(Some(Duration::from_millis(20)));
            let err = first.recv(&mut [0; 8]).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        assert!(first.rotate_outbound_connection_id().unwrap());
        let id = first.connection().outbound_connection_id().unwrap();
        assert!(old.route_of(id) == Some(route));
        drop(first_session);
    })
    .await;
}

#[tokio::test]
async fn a_routing_key_needs_connection_ids_of_its_length() {
    let key = ConnectionIdRoutingKey::new(&[3; 32], &provider()).unwrap();
    let short = ConnectionIdPolicy::new(8, true).unwrap();
    for settings in [
        Settings::default(),
        Settings::default().with_return_routability_checks(short),
    ] {
        let (_server, listener, driver) = server(settings).await;
        let refused = listener.set_connection_id_routing(key.clone()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        // Nothing reaches the driver, which still runs and ends normally.
        drive(driver, async move { drop(listener) }).await;
    }
}
