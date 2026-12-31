//! ECH split mode over QUIC (RFC 9849 §7.1, RFC 9001): a client, an
//! `ech::split::QuicClientFacing` that decides on the client's Initial
//! CRYPTO data, a QUIC back-end server (`ServerConfig::ech_backend`) for
//! accepted offers, and a local QUIC server for the others, made by
//! `into_server_connection` or from `into_received`. The harness stands in
//! for the QUIC proxy: Initial-level bytes go through the client-facing
//! server, Handshake and 1-RTT bytes pass unchanged. The client's bytes and
//! what reaches the client travel in fuzz-chosen pieces, one of them
//! possibly damaged.
//!
//! Checked for undamaged runs: an accepted offer is forwarded and completes
//! with the back-end server (the hidden name, the client's transport
//! parameters, agreeing keys and exporters); the others complete with, or
//! are rejected by, the local server as in shared mode. Always: no outer
//! ClientHello reaches the back-end server, a client-facing server that
//! fails holds an alert, and nothing panics.

use std::sync::Arc;

use browntls_core::ech::EchStatus;
use browntls_core::ech::split::{ClientFacingDecision, QuicClientFacing};
use browntls_core::pki_types::ServerName;
use browntls_core::quic::{self, Connection, Version};
use browntls_core::{AlertDescription, ClientConfig, Error, HandshakeKind, ServerConfig};

use super::{Mode, PUBLIC, SECRET, fixture};
use crate::input::Input;
use crate::tls_quic::{
    Delivery, End, HANDSHAKE, MAX_ROUNDS, ONE_RTT, check_agreement, handshaking,
};

/// Which party failed first.
#[derive(Debug)]
enum Failure {
    Client(Error),
    Front(Error),
    Server(Error),
    Stalled,
}

/// What the client-facing server reported before a local server took
/// over.
struct Handed {
    status: EchStatus,
    name: Option<String>,
    alert: Option<AlertDescription>,
}

/// The key log of the client-facing server. The fuzz crate builds
/// `browntls-core` without its `key-log` feature, so it is never called.
#[derive(Debug)]
struct NoKeyLogCalls;

impl browntls_core::KeyLog for NoKeyLogCalls {
    fn log(&self, label: &str, _: &[u8], _: &[u8]) {
        panic!("a build without `key-log` logged {label}");
    }

    fn will_log(&self, label: &str) -> bool {
        panic!("a build without `key-log` asked about {label}");
    }
}

pub(super) struct Split {
    client: End,
    /// Taken by a local server.
    front: Option<QuicClientFacing>,
    /// The server completing the handshake, and whether it is the back-end
    /// one.
    server: Option<(End, bool)>,
    handed: Option<Handed>,
    backend_config: Arc<ServerConfig>,
    local_config: Arc<ServerConfig>,
    client_params: Vec<u8>,
    server_params: Vec<u8>,
    /// Make the local server from `into_received` rather than
    /// `into_server_connection`.
    via_received: bool,
}

impl Split {
    /// `flags`: bit 2 gives the client-facing server a key log, bit 3
    /// makes the local server from `into_received`.
    pub(super) fn new(
        client_config: Arc<ClientConfig>,
        mut backend_config: ServerConfig,
        local_config: ServerConfig,
        client_params: &[u8],
        server_params: &[u8],
        flags: u8,
    ) -> Self {
        backend_config.ech_backend = true;
        let client = quic::ClientConnection::new(
            client_config,
            Version::V1,
            ServerName::try_from(SECRET).expect("name"),
            client_params.to_vec(),
        )
        .expect("QUIC client with ECH");
        let mut front = QuicClientFacing::new(fixture().current.clone());
        if flags & 4 != 0 {
            front = front.with_key_log(Arc::new(NoKeyLogCalls));
        }
        Self {
            client: End::new(Connection::Client(client)),
            front: Some(front),
            server: None,
            handed: None,
            backend_config: Arc::new(backend_config),
            local_config: Arc::new(local_config),
            client_params: client_params.to_vec(),
            server_params: server_params.to_vec(),
            via_received: flags & 8 != 0,
        }
    }

    /// Gives a piece of the client's bytes to whoever takes it.
    fn deliver_client(&mut self, initial: bool, piece: &[u8]) -> Result<(), Failure> {
        let local = matches!(self.server, Some((_, false)));
        if initial && !local {
            let front = self.front.as_mut().expect("client-facing server");
            front.read_client(piece).map_err(Failure::Front)?;
            match (front.decision(), self.server.is_some()) {
                (Some(ClientFacingDecision::Forward), false) => {
                    let backend = quic::ServerConnection::new(
                        self.backend_config.clone(),
                        Version::V1,
                        self.server_params.clone(),
                    )
                    .expect("QUIC back-end server");
                    self.server = Some((End::new(Connection::Server(backend)), true));
                }
                (Some(ClientFacingDecision::Local), false) => return self.go_local(),
                _ => {}
            }
            if let Some((backend, true)) = &mut self.server {
                let front = self.front.as_mut().expect("client-facing server");
                let forwarded = front.take_for_backend();
                // The inner ClientHello carries the client's transport
                // parameters, which the input chooses and may spell the
                // public name, also with the length in front of them (0x70
                // is `p`); only then can it appear in forwarded bytes.
                let mut params = (self.client_params.len() as u16).to_be_bytes().to_vec();
                params.extend_from_slice(&self.client_params);
                if !forwarded.is_empty() && !contains(&params, PUBLIC.as_bytes()) {
                    assert!(
                        !contains(&forwarded, PUBLIC.as_bytes()),
                        "an outer ClientHello reached the back-end server"
                    );
                }
                if !forwarded.is_empty() {
                    backend.conn.read_hs(&forwarded).map_err(Failure::Server)?;
                }
            }
            return Ok(());
        }
        match &mut self.server {
            Some((server, _)) => server.conn.read_hs(piece).map_err(Failure::Server),
            None => panic!("the client went past Initial before a decision"),
        }
    }

    /// Hands the connection to a local server.
    fn go_local(&mut self) -> Result<(), Failure> {
        let front = self.front.take().expect("client-facing server");
        self.handed = Some(Handed {
            status: front.ech_status(),
            name: front.server_name().map(str::to_string),
            alert: front.alert(),
        });
        let config = self.local_config.clone();
        let params = self.server_params.clone();
        let (conn, received) = if self.via_received {
            let received = front.into_received();
            let conn = quic::ServerConnection::new(config, Version::V1, params);
            (conn.expect("local server"), received)
        } else {
            front
                .into_server_connection(config, Version::V1, params)
                .expect("local server")
        };
        let mut server = End::new(Connection::Server(conn));
        let result = server.conn.read_hs(&received).map_err(Failure::Server);
        self.server = Some((server, false));
        result
    }

    /// Moves what the client has to send.
    fn client_round(&mut self, delivery: &mut Delivery) -> Result<bool, Failure> {
        let mut moved = false;
        loop {
            let mut buf = Vec::new();
            let change = self.client.conn.write_hs(&mut buf);
            if !buf.is_empty() {
                moved = true;
                let initial = self.client.keys[HANDSHAKE].is_none();
                if initial {
                    self.client.initial_flights += 1;
                }
                for piece in delivery.pieces(buf) {
                    self.deliver_client(initial, &piece)?;
                }
            }
            match change {
                None => return Ok(moved),
                Some(change) => self.client.keep(change),
            }
        }
    }

    /// Moves what the server has to send, its Initial bytes through the
    /// client-facing server if it is the back-end one.
    fn server_round(&mut self, delivery: &mut Delivery) -> Result<bool, Failure> {
        let Some((server, backend)) = &mut self.server else {
            return Ok(false);
        };
        let mut moved = false;
        loop {
            let mut buf = Vec::new();
            let change = server.conn.write_hs(&mut buf);
            if !buf.is_empty() {
                moved = true;
                let bytes = if *backend && server.keys[HANDSHAKE].is_none() {
                    let front = self.front.as_mut().expect("client-facing server");
                    front.read_backend(&buf).map_err(Failure::Front)?;
                    front.take_for_client()
                } else {
                    buf
                };
                if !bytes.is_empty() {
                    for piece in delivery.pieces(bytes) {
                        self.client.conn.read_hs(&piece).map_err(Failure::Client)?;
                    }
                }
            }
            match change {
                None => return Ok(moved),
                Some(change) => server.keep(change),
            }
        }
    }

    fn drive(&mut self, delivery: &mut Delivery) -> Result<(), Failure> {
        for _ in 0..MAX_ROUNDS {
            let c = self.client_round(delivery)?;
            let s = self.server_round(delivery)?;
            if !c && !s {
                break;
            }
        }
        let client = handshaking(&self.client);
        match &self.server {
            Some((server, _)) if !client && !handshaking(server) => Ok(()),
            _ => Err(Failure::Stalled),
        }
    }

    /// Runs the split handshake and checks its outcome; as
    /// [`super::ech`].
    pub(super) fn run(
        mut self,
        mode: Mode,
        mut delivery: Delivery,
        input: &mut Input,
    ) -> Option<(EchStatus, bool)> {
        let result = self.drive(&mut delivery);
        if let Err(Failure::Front(error)) = &result {
            let front = self.front.as_ref().expect("client-facing server");
            let alert = front.alert();
            assert!(
                alert.is_some(),
                "client-facing server failed without an alert: {error:?}"
            );
        }
        if let Err(Failure::Server(error)) = &result {
            assert!(
                !matches!(error, Error::RejectedEch(_)),
                "a server rejected ECH"
            );
        }
        if let Some(alert) = self.client.conn.alert() {
            assert!(quic::alert_from_crypto_error(quic::crypto_error_code(alert)).is_some());
        }
        if delivery.damaged {
            if let Some(front) = &self.front {
                let _ = (front.decision(), front.ech_status(), front.server_name());
                let _ = (front.is_relaying(), front.alert());
            }
            return None;
        }

        let hrr = match self.client.initial_flights {
            1 => false,
            2 => true,
            n => panic!("{n} ClientHellos"),
        };
        if mode == Mode::Stale {
            self.check_rejected(result);
            return Some((EchStatus::Rejected, hrr));
        }
        if let Err(failure) = result {
            panic!("split ECH handshake over QUIC failed: {failure:?} ({mode:?})");
        }
        let Some((server, backend)) = &mut self.server else {
            unreachable!()
        };
        let Connection::Client(client) = &self.client.conn else {
            unreachable!()
        };
        let Connection::Server(conn) = &server.conn else {
            unreachable!()
        };
        let status = client.ech_status();
        if mode == Mode::Offer {
            assert!(*backend, "an accepted offer completed locally");
            assert_eq!(status, EchStatus::Accepted);
            let front = self.front.as_mut().expect("client-facing server");
            assert_eq!(front.decision(), Some(ClientFacingDecision::Forward));
            assert_eq!(front.ech_status(), EchStatus::Accepted);
            assert_eq!(front.server_name(), Some(SECRET));
            assert!(front.is_relaying());
            assert_eq!(front.alert(), None);
            assert!(front.take_for_backend().is_empty() && front.take_for_client().is_empty());
        } else {
            assert!(!*backend, "{mode:?} was forwarded");
            let (offered, local) = match mode {
                Mode::Grease => (EchStatus::Grease, EchStatus::Rejected),
                _ => (EchStatus::NotOffered, EchStatus::NotOffered),
            };
            assert_eq!(status, offered);
            assert_eq!(conn.ech_status(), local);
            let handed = self.handed.as_ref().expect("handed to a local server");
            assert_eq!(handed.status, local);
            assert_eq!(handed.name.as_deref(), Some(SECRET));
            assert_eq!(handed.alert, None);
        }
        assert_eq!(conn.server_name(), Some(SECRET));
        let kind = conn.handshake_kind();
        assert_eq!(client.handshake_kind(), kind);
        assert_eq!(kind == Some(HandshakeKind::FullWithHelloRetryRequest), hrr);
        check_agreement(
            &mut self.client,
            server,
            &self.client_params,
            &self.server_params,
            input,
        );
        Some((status, hrr))
    }

    /// A stale configuration: the local server rejects the offer with the
    /// retry configurations of the client-facing server's keys.
    fn check_rejected(&mut self, result: Result<(), Failure>) {
        let error = match result {
            Err(Failure::Client(error)) => error,
            other => panic!("a rejected split ECH offer ended with {other:?}"),
        };
        let Error::RejectedEch(rejected) = error else {
            panic!("a rejected split ECH offer failed with {error:?}");
        };
        assert_eq!(
            rejected.retry_configs(),
            Some(fixture().current.ech_config_list())
        );
        let handed = self.handed.as_ref().expect("handed to a local server");
        assert_eq!(handed.status, EchStatus::Rejected);
        assert_eq!(handed.name.as_deref(), Some(PUBLIC));
        let (Connection::Client(client), Some((server, false))) = (&self.client.conn, &self.server)
        else {
            panic!("a rejected split ECH offer was forwarded");
        };
        let Connection::Server(server) = &server.conn else {
            unreachable!()
        };
        assert_eq!(client.ech_status(), EchStatus::Rejected);
        assert_eq!(
            client.alert(),
            Some(AlertDescription::EncryptedClientHelloRequired)
        );
        assert_eq!(server.ech_status(), EchStatus::Rejected);
        assert_eq!(server.server_name(), Some(PUBLIC));
        assert!(server.is_handshaking() && server.alert().is_none());
        assert!(self.client.keys[ONE_RTT].is_none());
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
