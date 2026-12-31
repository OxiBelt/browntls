//! Caller-polled session programs and reusable public API contracts.
//!
//! The driver is deliberately not polled during cancellation setup, so
//! pending commands cannot execute before their callers are dropped.

use std::io;
use std::pin::Pin;

use browntls_core::ServerConfig;
use browntls_core::dtls::Versions;
use browntls_tokio::dtls::{Recv, SessionLimits, UdpListener, UdpSession};

use super::*;

// Keep one driver future alive across operations without spawning a task.
// Completion is permitted only after the listener and all handles drop.
pub(super) async fn drive<F: Future<Output = io::Result<()>>, A: Future>(
    mut driver: Pin<&mut F>,
    application: A,
) -> A::Output {
    let mut application = pin!(application);
    poll_fn(|cx| {
        if let Poll::Ready(value) = application.as_mut().poll(cx) {
            return Poll::Ready(value);
        }
        if let Poll::Ready(result) = driver.as_mut().poll(cx) {
            panic!("session driver stopped while handles are live: {result:?}");
        }
        Poll::Pending
    })
    .await
}

pub(super) async fn migration(
    config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    constructor: usize,
    flags: u8,
) {
    use browntls_core::dtls::{ConnectionIdPolicy, Settings, rrc::Selection};
    let settings = |len| {
        Settings::default()
            .with_return_routability_checks(ConnectionIdPolicy::new(len, true).unwrap())
    };
    let selection = if constructor & 1 == 0 {
        Selection::Basic
    } else {
        Selection::Enhanced
    };
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let (mut listener, driver) = UdpListener::new_with_settings(
        server_config,
        transport,
        settings(8),
        selection,
        SessionLimits::default(),
    )
    .unwrap();
    let transport = connected_socket(server_addr).await;
    let original = transport.local_addr().unwrap();
    let client = UdpClient::new_with_settings(
        config,
        setup::localhost(),
        transport,
        settings(if constructor & 2 == 0 { 0 } else { 8 }),
    )
    .unwrap();
    let mut driver = Box::pin(driver.run());
    drive(driver.as_mut(), async {
        let mut association = Association::accept(&mut listener, client).await;
        assert_eq!(association.session.original_peer_addr(), original);
        association.send_to_server(b"before migration").await;
        let spares = flags & 0x10 != 0;
        association.calls(spares, constructor & 2 != 0).await;
        let used = association
            .client
            .connection()
            .outbound_connection_id()
            .unwrap()
            .to_vec();
        let replacement = connected_socket(server_addr).await;
        let migrated = replacement.local_addr().unwrap();
        drop(association.client.replace_socket(replacement).unwrap());
        // A spare replaces the ID that the old path used (RFC 9147 §9).
        let fresh = association
            .client
            .connection()
            .outbound_connection_id()
            .unwrap();
        assert_eq!(fresh != used, spares);
        bounded(association.client.send(b"candidate"))
            .await
            .unwrap();
        let ((), ()) = together(
            async {
                assert_eq!(
                    association.session.peer_addr_changed().await.unwrap(),
                    migrated
                );
                assert_eq!(association.session.peer_addr(), migrated);
                assert_eq!(association.session.original_peer_addr(), original);
                association.session.send(b"validated").await.unwrap();
            },
            async {
                let mut buffer = [0; 32];
                assert_eq!(
                    association.client.recv(&mut buffer).await.unwrap(),
                    Recv::Data(9)
                );
                assert_eq!(&buffer[..9], b"validated");
            },
        )
        .await;
        association.send_to_server(b"after migration").await;
        reached("session migration");
    })
    .await;
    drop(listener);
    bounded(driver).await.expect("driver shutdown");
}

pub(super) async fn exercise(
    config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    constructor: usize,
    flags: u8,
    mtu: usize,
    mut input: Input<'_>,
) {
    let limits = SessionLimits {
        max_sessions: 2,
        accept_queue: 2,
        receive_queue: 2 + mtu % 3,
        command_queue: 1 + usize::from(mtu == 512),
    };
    // Exercise the public default without retaining its larger queues.
    let defaults = SessionLimits::default();
    assert!(defaults.accept_queue <= defaults.max_sessions);
    assert!(!format!("{defaults:?}").is_empty());
    if flags & 0x10 != 0 {
        rejected(&server_config, limits).await;
    }
    let transport = socket().await;
    let server_addr = transport.local_addr().unwrap();
    let (mut listener, driver) = if constructor & 1 == 0 {
        let pair = UdpListener::new(server_config, transport, limits).unwrap();
        reached("listener new");
        pair
    } else {
        let pair = UdpListener::new_with_versions(server_config, transport, Versions::V1_3, limits)
            .unwrap();
        reached("listener versions");
        pair
    };
    listener_settings(&listener, flags);
    assert!(format!("{listener:?}").contains("UdpListener"));
    assert!(format!("{driver:?}").contains("SessionDriver"));
    // Cancellation must not consume a future authenticated handle.
    cancel_pending(listener.accept()).await;
    reached("accept cancellation");
    let mut driver = Box::pin(driver.run());
    let client = make_client(
        constructor,
        config.clone(),
        connected_socket(server_addr).await,
        mtu,
    );
    let first = drive(driver.as_mut(), Association::accept(&mut listener, client)).await;
    let mut world = World {
        listener: Some(listener),
        peers: vec![first],
        config,
        server_addr,
        constructor,
        mtu,
        admitted: 1,
    };
    let cancelled = drive(driver.as_mut(), world.program(&mut input)).await;
    if cancelled {
        drop(driver);
        world.driver_gone().await;
        reached("driver cancellation");
    } else {
        drop(world);
        bounded(driver)
            .await
            .expect("driver shutdown after last drop");
        reached("driver shutdown");
    }
}

/// Changes the event server's bounds before the driver runs: none of them
/// may keep the program's two clients out.
fn listener_settings(listener: &UdpListener, flags: u8) {
    use browntls_core::dtls::ConnectionIdRoutingKey;
    listener.set_max_handshakes(usize::from(flags & 0x10 != 0));
    listener.set_max_ech_retries(0);
    listener.set_handshake_timeout(INPUT_LIMIT);
    listener.set_ech_retry_timeout(LIMIT);
    let provider = browntls_core::crypto::native::default_provider();
    let key = ConnectionIdRoutingKey::new(&[flags; 16], &provider).unwrap();
    // These sessions have no connection IDs to issue under it.
    assert_eq!(
        listener.set_connection_id_routing(key).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    reached("listener settings");
}

async fn rejected(config: &Arc<ServerConfig>, valid: SessionLimits) {
    // Validate counts and checked byte accounting before channel allocation.
    for limits in [
        SessionLimits {
            max_sessions: 0,
            ..valid
        },
        SessionLimits {
            max_sessions: 1025,
            ..valid
        },
        SessionLimits {
            accept_queue: 0,
            ..valid
        },
        SessionLimits {
            accept_queue: 3,
            ..valid
        },
        SessionLimits {
            receive_queue: 0,
            ..valid
        },
        SessionLimits {
            receive_queue: usize::MAX,
            ..valid
        },
        SessionLimits {
            receive_queue: 1024,
            ..valid
        },
        SessionLimits {
            command_queue: 0,
            ..valid
        },
        SessionLimits {
            command_queue: usize::MAX,
            ..valid
        },
        SessionLimits {
            command_queue: 64,
            ..valid
        },
    ] {
        assert_eq!(
            UdpListener::new(config.clone(), socket().await, limits)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let destination = socket().await;
    let connected = connected_socket(destination.local_addr().unwrap()).await;
    assert_eq!(
        UdpListener::new(config.clone(), connected, valid)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let mut no_cookies = (**config).clone();
    no_cookies.hello_retry_cookies = None;
    assert!(UdpListener::new(Arc::new(no_cookies), socket().await, valid).is_err());
    reached("session limits rejected");
}

struct Association {
    client: UdpClient,
    session: UdpSession,
}

impl Association {
    async fn accept(listener: &mut UdpListener, mut client: UdpClient) -> Self {
        client.set_timeout(Some(LIMIT));
        let (handshake, accepted) = together(client.complete_handshake(), listener.accept()).await;
        handshake.expect("verified session handshake");
        let session = accepted.expect("authenticated session");
        let association = Self { client, session };
        association.inspect();
        reached("session accepted");
        association
    }

    fn inspect(&self) {
        assert_eq!(
            self.session.peer_addr(),
            self.client.socket().local_addr().unwrap()
        );
        assert!(self.session.peer_addr().ip().is_loopback());
        assert!(!self.client.connection().is_handshaking());
        assert_eq!(
            self.client.connection().protocol_version(),
            Some(ProtocolVersion::DTLSv1_3)
        );
        // The listener's settings store no data with the sessions.
        assert!(
            self.session
                .received_resumption_data()
                .is_none_or(<[u8]>::is_empty)
        );
        assert!(format!("{:?}", self.session).contains("UdpSession"));
        reached("session accessors");
    }

    // Clamp short_field payloads to the client's MTU-dependent limit.
    /// The connection calls of the session (through the command queue) and
    /// of the client: parameters, an exporter, SRTP keys (refused), the MTU
    /// and, with `spares`, spare server CIDs; with `client_cid`, a spare
    /// client CID too.
    async fn calls(&mut self, spares: bool, client_cid: bool) {
        use browntls_core::dtls::ConnectionIdUsage;
        let parameters = bounded(self.session.parameters()).await.unwrap();
        assert_eq!(parameters.protocol_version, Some(ProtocolVersion::DTLSv1_3));
        assert_eq!(parameters.spare_outbound_connection_ids, 0);
        assert!(parameters.handshake_kind.is_some());
        let label = b"Tokio DTLS session fuzz";
        let exported = bounded(self.session.export_keying_material(32, label, None))
            .await
            .unwrap();
        let mut expected = [0; 32];
        let client = self.client.connection();
        client
            .export_keying_material(&mut expected, label, None)
            .unwrap();
        assert_eq!(exported, expected);
        // Neither side enabled DTLS-SRTP (RFC 5764).
        assert_eq!(parameters.srtp_protection_profile, None);
        assert_eq!(parameters.srtp_mki, None);
        let srtp = self.session.srtp_keying_material();
        assert_eq!(
            bounded(srtp).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        let oversized = self.session.export_keying_material(65_536, label, None);
        assert_eq!(
            bounded(oversized).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        bounded(self.session.set_mtu(parameters.mtu)).await.unwrap();
        let refused = self.session.set_mtu(0);
        assert_eq!(
            bounded(refused).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        let mtu = self.client.connection().mtu();
        self.client.set_mtu(mtu).unwrap();
        assert_eq!(
            self.client.set_mtu(0).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert!(!self.client.rotate_outbound_connection_id().unwrap());
        assert!(
            !bounded(self.session.rotate_outbound_connection_id())
                .await
                .unwrap()
        );
        if client_cid {
            let issued = self
                .client
                .issue_connection_ids(1, ConnectionIdUsage::Spare);
            assert_eq!(bounded(issued).await.unwrap(), 1);
            self.send_to_server(b"client spare").await;
        }
        if spares {
            let issue = self
                .session
                .issue_connection_ids(2, ConnectionIdUsage::Spare);
            assert_eq!(bounded(issue).await.unwrap(), 2);
            while self.client.connection().spare_outbound_connection_ids() < 2 {
                self.send_to_client(b"spares").await;
            }
            bounded(self.client.request_connection_ids(1))
                .await
                .unwrap();
            self.send_to_server(b"request").await;
            // The server asks the client in turn, if the client has IDs.
            let asked = bounded(self.session.request_connection_ids(1)).await;
            assert_eq!(asked.is_ok(), client_cid);
            if client_cid {
                self.send_to_client(b"asked").await;
            }
            reached("session connection ids");
        }
        reached("session calls");
    }

    async fn send_to_server(&mut self, data: &[u8]) {
        let max = self.client.connection().max_application_data().unwrap();
        let data = &data[..data.len().min(max)];
        bounded(self.client.send(data)).await.unwrap();
        self.received(data).await;
    }

    async fn received(&mut self, expected: &[u8]) {
        assert_eq!(
            bounded(self.session.recv()).await.unwrap().as_deref(),
            Some(expected)
        );
        reached("session receive");
        if expected.is_empty() {
            reached("session empty receive");
        }
    }

    async fn send_to_client(&mut self, data: &[u8]) {
        bounded(self.session.send(data)).await.unwrap();
        self.receive(data).await;
    }

    async fn receive(&mut self, expected: &[u8]) {
        let mut buffer = [0; 256];
        assert_eq!(
            bounded(self.client.recv(&mut buffer)).await.unwrap(),
            Recv::Data(expected.len())
        );
        assert_eq!(&buffer[..expected.len()], expected);
        reached("session send");
        if expected.is_empty() {
            reached("session empty send");
        }
    }

    async fn datagrams(&mut self, data: &[u8]) {
        // At least two receive slots; no intentional UDP loss in this model.
        let max = self.client.connection().max_application_data().unwrap();
        let client_data = &data[..data.len().min(max)];
        bounded(self.client.send(client_data)).await.unwrap();
        bounded(self.client.send(b"second input")).await.unwrap();
        self.received(client_data).await;
        self.received(b"second input").await;
        bounded(self.session.send(data)).await.unwrap();
        bounded(self.session.send(b"second output")).await.unwrap();
        self.receive(data).await;
        self.receive(b"second output").await;
        reached("session datagram boundaries");
    }

    async fn closed(&mut self, remote: bool) {
        if remote {
            bounded(self.client.send(b"before close")).await.unwrap();
            bounded(self.client.close()).await.unwrap();
            self.received(b"before close").await;
        } else {
            bounded(self.session.close()).await.unwrap();
            assert_eq!(
                bounded(self.client.recv(&mut [])).await.unwrap(),
                Recv::Closed
            );
        }
        assert_eq!(bounded(self.session.recv()).await.unwrap(), None);
        assert_eq!(bounded(self.session.recv()).await.unwrap(), None);
        bounded(self.session.close()).await.unwrap();
        assert_eq!(
            bounded(self.session.send(b"closed"))
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotConnected
        );
        reached(if remote {
            "session remote close"
        } else {
            "session local close"
        });
    }
}

struct World {
    listener: Option<UdpListener>,
    peers: Vec<Association>,
    config: Arc<ClientConfig>,
    server_addr: SocketAddr,
    constructor: usize,
    mtu: usize,
    admitted: usize,
}

impl World {
    // A true result asks the outer owner to drop the driver, then check
    // failure propagation with the still-live listener and sessions.
    async fn program(&mut self, input: &mut Input<'_>) -> bool {
        for _ in 0..MAX_ACTIONS {
            if input.is_empty() {
                break;
            }
            let selector = input.byte();
            let index = usize::from(selector >> 4) % self.peers.len();
            match selector & 15 {
                0 => self.peers[index].send_to_server(input.short_field()).await,
                1 => self.peers[index].send_to_client(input.short_field()).await,
                2 => self.peers[index].datagrams(input.short_field()).await,
                3 => {
                    cancel_pending(self.peers[index].session.recv()).await;
                    if let Some(listener) = &mut self.listener {
                        cancel_pending(listener.accept()).await;
                    }
                    self.peers[index]
                        .send_to_server(b"after cancelled receive")
                        .await;
                    reached("session receive cancellation");
                }
                4 => {
                    // Driver excluded from these polls: one queued send,
                    // followed by a close either queued or awaiting capacity.
                    let session = &self.peers[index].session;
                    cancel_pending(session.send(b"cancelled command")).await;
                    cancel_pending(session.close()).await;
                    self.peers[index]
                        .send_to_client(b"after cancelled commands")
                        .await;
                    self.peers[index].send_to_server(b"still open").await;
                    reached("session command cancellation");
                }
                5 => {
                    assert_eq!(
                        bounded(self.peers[index].session.send(&vec![0; 65_536]))
                            .await
                            .unwrap_err()
                            .kind(),
                        ErrorKind::InvalidInput
                    );
                    self.peers[index]
                        .send_to_client(b"after size rejection")
                        .await;
                    reached("session oversized rejected");
                }
                6 => self.second().await,
                7 => {
                    drop(self.listener.take());
                    self.peers[index]
                        .send_to_client(b"after listener drop")
                        .await;
                    self.peers[index]
                        .send_to_server(b"admissions stopped")
                        .await;
                    reached("listener drop preserves sessions");
                }
                8 | 9 => {
                    self.peers[index].closed(selector & 15 == 8).await;
                    for (other, peer) in self.peers.iter_mut().enumerate() {
                        if other != index {
                            peer.send_to_server(b"unrelated peer").await;
                            peer.send_to_client(b"unrelated reply").await;
                            reached("session close isolation");
                        }
                    }
                    return false;
                }
                10 => return true,
                11 => {
                    drop(self.peers.remove(index));
                    reached("session handle drop");
                    return false;
                }
                12 => self.peers[index].inspect(),
                13 => {
                    // A KeyUpdate first: the client's read acknowledges it,
                    // and the session's read takes the ACK in. Data follows
                    // it, since a client takes only a few update requests
                    // without data between them (TooManyKeyUpdateRequests).
                    bounded(self.peers[index].session.refresh_traffic_keys())
                        .await
                        .expect("session key update");
                    reached("session key update");
                    self.peers[index].send_to_client(b"new keys").await;
                    self.peers[index].send_to_client(b"").await;
                    self.peers[index].send_to_server(b"").await;
                }
                14 => {
                    cancel_pending(self.peers[index].session.close()).await;
                    self.peers[index]
                        .send_to_client(b"after cancelled close")
                        .await;
                    reached("session close cancellation");
                }
                _ => {
                    for peer in &mut self.peers {
                        peer.send_to_server(b"separate association").await;
                        peer.send_to_client(b"separate reply").await;
                    }
                    if self.peers.len() == 2 {
                        reached("session peer isolation");
                    }
                }
            }
        }
        // No datagram is owed. Pump real I/O until the short idle deadline
        // to detect unexpected duplicate output or a delayed cancelled close.
        for peer in &mut self.peers {
            assert!(
                timeout(Duration::from_millis(1), peer.session.recv())
                    .await
                    .is_err()
            );
            peer.client.set_timeout(Some(Duration::from_millis(1)));
            assert_eq!(
                bounded(peer.client.recv(&mut [0; 256]))
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::TimedOut
            );
        }
        false
    }

    async fn second(&mut self) {
        // At most two handshakes in any input, even after handle drops.
        if self.admitted == 2 {
            return;
        }
        if let Some(listener) = &mut self.listener {
            let client = make_client(
                self.constructor,
                self.config.clone(),
                connected_socket(self.server_addr).await,
                self.mtu,
            );
            self.peers.push(Association::accept(listener, client).await);
            self.admitted += 1;
            reached("second session");
        }
    }

    async fn driver_gone(&mut self) {
        for peer in &mut self.peers {
            assert_eq!(
                bounded(peer.session.recv()).await.unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
            assert_eq!(
                bounded(peer.session.send(b"late"))
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::BrokenPipe
            );
            assert_eq!(
                bounded(peer.session.close()).await.unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        }
        if let Some(listener) = &mut self.listener {
            assert_eq!(
                bounded(listener.accept()).await.unwrap_err().kind(),
                ErrorKind::BrokenPipe
            );
        }
    }
}
