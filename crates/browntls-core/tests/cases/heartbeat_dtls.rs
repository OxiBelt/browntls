// Shared cases, included by `tests/heartbeat.rs` and
// `tests/heartbeat_native.rs` after `cases/heartbeat.rs`: the Heartbeat
// extension (RFC 6520) over DTLS 1.2 and DTLS 1.3, on the low-level
// connections with a virtual clock: negotiation, requests and answers,
// retransmission (§3), unanswered requests, and path MTU probes (§5.1).

mod dtls_cases {
    use std::time::Duration;

    use browntls_core::dtls::{self, Versions};

    use super::*;

    const PEER: &[u8] = b"192.0.2.1:4433";

    fn all_versions() -> Vec<Versions> {
        vec![
            Versions::V1_3,
            #[cfg(feature = "tls12")]
            Versions::V1_2,
        ]
    }

    fn server_config_for(chain: &Chain, mode: Option<HeartbeatMode>) -> ServerConfig {
        let mut config = server_config(chain);
        config.hello_retry_cookies = Some(prov::Ticketer::new().unwrap());
        config.ticketer = prov::Ticketer::new().unwrap();
        config.heartbeat = mode;
        config
    }

    fn client_config_for(chain: &Chain, mode: Option<HeartbeatMode>) -> ClientConfig {
        let mut config = client_config(chain);
        config.heartbeat = mode;
        config
    }

    /// Which datagrams a direction loses.
    type Loss = Box<dyn FnMut(&[u8]) -> bool>;

    /// Two connections over a network with a virtual clock.
    struct Net {
        now: Duration,
        client: dtls::ClientConnection,
        server: dtls::ServerConnection,
        to_server_loss: Loss,
        to_client_loss: Loss,
        /// The lengths of the datagrams the client wrote.
        client_sent: Vec<usize>,
    }

    impl Net {
        fn new(
            versions: Versions,
            client_mode: Option<HeartbeatMode>,
            server_mode: Option<HeartbeatMode>,
        ) -> Self {
            let chain = server_chain(KeyType::EcdsaP256);
            let client = dtls::ClientConnection::new_with_versions(
                Arc::new(client_config_for(&chain, client_mode)),
                server_name(),
                versions,
            )
            .unwrap();
            let server = dtls::ServerConnection::new_with_versions(
                Arc::new(server_config_for(&chain, server_mode)),
                PEER,
                versions,
            )
            .unwrap();
            Self {
                now: Duration::from_secs(100),
                client,
                server,
                to_server_loss: Box::new(|_| false),
                to_client_loss: Box::new(|_| false),
                client_sent: Vec::new(),
            }
        }

        fn handshaken(
            versions: Versions,
            client_mode: Option<HeartbeatMode>,
            server_mode: Option<HeartbeatMode>,
        ) -> Self {
            let mut net = Self::new(versions, client_mode, server_mode);
            net.settle().unwrap();
            assert!(!net.client.is_handshaking() && !net.server.is_handshaking());
            net
        }

        /// Delivers datagrams until neither side writes.
        fn pump(&mut self) -> Result<(), Error> {
            loop {
                let mut moved = false;
                let mut out = Vec::new();
                while self.client.write_datagram(&mut out, self.now)? {
                    self.client_sent.push(out.len());
                    if !(self.to_server_loss)(&out) {
                        self.server.read_datagram(&mut out, self.now)?;
                    }
                    out.clear();
                    moved = true;
                }
                while self.server.write_datagram(&mut out, self.now)? {
                    if !(self.to_client_loss)(&out) {
                        self.client.read_datagram(&mut out, self.now)?;
                    }
                    out.clear();
                    moved = true;
                }
                if !moved {
                    return Ok(());
                }
            }
        }

        /// Moves the clock to the next timer and fires it on both sides;
        /// `false` when no timer is armed.
        fn advance(&mut self) -> Result<bool, Error> {
            let next = match (self.client.next_timeout(), self.server.next_timeout()) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => match a.or(b) {
                    Some(t) => t,
                    None => return Ok(false),
                },
            };
            self.now = self.now.max(next);
            self.client.handle_timeout(self.now)?;
            self.server.handle_timeout(self.now)?;
            Ok(true)
        }

        /// Runs until nothing moves and no timer is armed.
        fn settle(&mut self) -> Result<(), Error> {
            for _ in 0..1000 {
                self.pump()?;
                if !self.advance()? {
                    return Ok(());
                }
            }
            panic!("the network did not settle");
        }
    }

    #[test]
    fn dtls_negotiation_matrix() {
        init_logging();
        let modes = [None, Some(ALLOWED), Some(NOT_ALLOWED)];
        for versions in all_versions() {
            for client_mode in modes {
                for server_mode in modes {
                    let net = Net::handshaken(versions, client_mode, server_mode);
                    let both = client_mode.is_some() && server_mode.is_some();
                    let label = format!("{versions:?} {client_mode:?} {server_mode:?}");
                    assert_eq!(
                        net.client.peer_heartbeat_mode(),
                        server_mode.filter(|_| both),
                        "{label}"
                    );
                    assert_eq!(
                        net.server.peer_heartbeat_mode(),
                        client_mode.filter(|_| both),
                        "{label}"
                    );
                }
            }
        }
    }

    #[test]
    fn dtls_requests_are_answered_in_both_directions() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
            net.client.send_heartbeat_request(b"client", 16).unwrap();
            assert!(net.client.wants_write(net.now));
            assert!(net.client.next_timeout().is_none(), "armed once sent");
            net.settle().unwrap();
            assert_eq!(
                net.client.take_heartbeat_response().as_deref(),
                Some(&b"client"[..]),
                "{versions:?}"
            );
            assert!(!net.client.heartbeat_request_in_flight());
            assert_eq!(net.client.next_timeout(), None, "{versions:?}");

            net.server.send_heartbeat_request(b"server", 100).unwrap();
            assert_eq!(
                net.server.send_heartbeat_request(b"again", 16),
                Err(Error::Heartbeat(HeartbeatError::RequestInFlight))
            );
            net.settle().unwrap();
            assert_eq!(
                net.server.take_heartbeat_response().as_deref(),
                Some(&b"server"[..])
            );

            // Application data still flows.
            let mut out = Vec::new();
            net.client.send(b"data", &mut out).unwrap();
            let received = net.server.read_datagram(&mut out, net.now).unwrap();
            assert_eq!(&out[received.app_data()[0].clone()], b"data");
        }
    }

    #[test]
    fn dtls_requests_are_checked() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::new(versions, Some(ALLOWED), Some(ALLOWED));
            assert_eq!(
                net.client.send_heartbeat_request(b"early", 16),
                Err(Error::HandshakeNotComplete)
            );
            net.settle().unwrap();
            assert_eq!(
                net.client.send_heartbeat_request(b"x", 15),
                Err(Error::Heartbeat(HeartbeatError::PaddingTooShort))
            );
            assert_eq!(
                net.client.send_heartbeat_request(&[0; 16_366], 16),
                Err(Error::Heartbeat(HeartbeatError::MessageTooLarge))
            );

            let mut net = Net::handshaken(versions, Some(ALLOWED), None);
            assert_eq!(
                net.client.send_heartbeat_request(b"x", 16),
                Err(Error::Heartbeat(HeartbeatError::NotNegotiated))
            );
            let mut net = Net::handshaken(versions, Some(NOT_ALLOWED), Some(ALLOWED));
            assert_eq!(
                net.server.send_heartbeat_request(b"x", 16),
                Err(Error::Heartbeat(HeartbeatError::PeerRefusesRequests))
            );
            net.client.send_close_notify();
            assert_eq!(
                net.client.send_heartbeat_request(b"x", 16),
                Err(Error::Heartbeat(HeartbeatError::Closed))
            );
        }
    }

    /// RFC 6520 §3: a lost request (or response) is retransmitted on the
    /// DTLS timer.
    #[test]
    fn dtls_lost_requests_and_responses_are_retransmitted() {
        init_logging();
        for versions in all_versions() {
            for lose_response in [false, true] {
                let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
                let mut lost = false;
                let loss: Loss = Box::new(move |_| !std::mem::replace(&mut lost, true));
                if lose_response {
                    net.to_client_loss = loss;
                } else {
                    net.to_server_loss = loss;
                }
                net.client_sent.clear();
                net.client.send_heartbeat_request(b"again", 16).unwrap();
                net.settle().unwrap();
                assert_eq!(
                    net.client.take_heartbeat_response().as_deref(),
                    Some(&b"again"[..]),
                    "{versions:?} {lose_response}"
                );
                assert_eq!(net.client_sent.len(), 2, "{versions:?} {lose_response}");
                assert_eq!(net.client.next_timeout(), None);
            }
        }
    }

    /// RFC 6520 §3: after as many transmissions as a handshake flight gets,
    /// the connection fails.
    #[test]
    fn dtls_unanswered_requests_fail_the_connection() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
            net.to_server_loss = Box::new(|_| true);
            net.client_sent.clear();
            net.client.send_heartbeat_request(b"anyone?", 16).unwrap();
            let start = net.now;
            let err = loop {
                if let Err(err) = net.settle() {
                    break err;
                }
            };
            assert_eq!(err, Error::Heartbeat(HeartbeatError::Unanswered));
            assert_eq!(net.client_sent.len(), 10, "{versions:?}");
            // The timer doubled after each transmission, from the current
            // retransmission timeout (at least 100 ms, RFC 9147 §5.8.2).
            assert!(net.now - start >= Duration::from_millis(100 * 1023));
            // The connection is over.
            assert!(net.client.send(b"x", &mut Vec::new()).is_err());
        }
    }

    /// RFC 6520 §5.1: a request larger than the datagram size is a path
    /// MTU probe. Answered, it shows the path carries it; lost three times,
    /// it is abandoned and the connection carries on.
    #[test]
    fn dtls_path_mtu_probes() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
            assert_eq!(net.client.mtu(), 1200);
            net.client.send_heartbeat_request(b"probe", 1400).unwrap();
            net.client_sent.clear();
            net.settle().unwrap();
            assert!(net.client_sent[0] > 1400, "{:?}", net.client_sent);
            assert_eq!(
                net.client.take_heartbeat_response().as_deref(),
                Some(&b"probe"[..])
            );
            net.client.set_mtu(1450).unwrap();

            // A path that carries no more than 1450 bytes.
            net.to_server_loss = Box::new(|datagram| datagram.len() > 1450);
            net.client_sent.clear();
            net.client.send_heartbeat_request(b"bigger", 2000).unwrap();
            net.settle().unwrap();
            assert_eq!(net.client_sent.len(), 3, "{versions:?}");
            assert!(!net.client.heartbeat_request_in_flight());
            assert_eq!(net.client.take_heartbeat_response(), None);
            // The connection is fine: a request that fits is answered.
            net.client.send_heartbeat_request(b"fits", 16).unwrap();
            net.settle().unwrap();
            assert_eq!(
                net.client.take_heartbeat_response().as_deref(),
                Some(&b"fits"[..])
            );
            assert_eq!(net.client.mtu(), 1450);
        }
    }

    /// A probe the transport refuses as too big is abandoned at once, and
    /// the datagram size of the other output is left alone.
    #[test]
    fn dtls_a_probe_refused_as_too_big_is_abandoned() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
            net.client.send_heartbeat_request(b"probe", 3000).unwrap();
            let mut out = Vec::new();
            assert!(net.client.write_datagram(&mut out, net.now).unwrap());
            assert!(out.len() > 3000);
            assert!(net.client.datagram_too_big(out.len()));
            assert!(!net.client.heartbeat_request_in_flight());
            assert_eq!(net.client.next_timeout(), None);
            assert_eq!(net.client.mtu(), 1200);
            net.client.send_heartbeat_request(b"small", 16).unwrap();
            net.settle().unwrap();
            assert_eq!(
                net.client.take_heartbeat_response().as_deref(),
                Some(&b"small"[..])
            );
        }
    }

    /// A peer that floods requests gets one answer per datagram we write:
    /// an answer not written yet is replaced by the next one.
    #[test]
    fn dtls_answers_do_not_pile_up() {
        init_logging();
        for versions in all_versions() {
            let mut net = Net::handshaken(versions, Some(ALLOWED), Some(ALLOWED));
            let mut requests = Vec::new();
            for i in 0..5u8 {
                // A probe the transport refuses is abandoned at once, so
                // that the next request may go.
                net.client.send_heartbeat_request(&[i], 1400).unwrap();
                let mut out = Vec::new();
                assert!(net.client.write_datagram(&mut out, net.now).unwrap());
                assert!(net.client.datagram_too_big(out.len()));
                assert!(!net.client.heartbeat_request_in_flight());
                requests.push(out);
            }
            // The server reads all five before it writes anything.
            for mut request in requests {
                net.server.read_datagram(&mut request, net.now).unwrap();
            }
            let mut out = Vec::new();
            let mut answers = 0;
            while net.server.write_datagram(&mut out, net.now).unwrap() {
                answers += 1;
                out.clear();
            }
            assert_eq!(answers, 1, "{versions:?}");
        }
    }
}
