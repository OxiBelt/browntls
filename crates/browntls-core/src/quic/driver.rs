//! Ordered QUIC-TLS actions for a transport with its own packet engine.

use alloc::vec::Vec;

use super::{
    Accepted, ClientConnection, Connection, DirectionalKeys, KeyChange, Keys, Level, Secrets,
    ServerConnection, Version,
};
use crate::revocation::{RevocationQuery, RevocationResponse};
use crate::sync::Arc;
use crate::{AlertDescription, Error, ServerConfig};

/// Material to install once, after all earlier writes are accepted.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Install {
    /// Original-version early keys. Retire on refusal or HelloRetryRequest.
    ZeroRtt(DirectionalKeys),
    /// Negotiated Handshake keys.
    Handshake(Keys),
    /// Negotiated application keys.
    OneRtt {
        /// Both directions at phase zero.
        keys: Keys,
        /// Ordinary updates only. Absent when EKU is negotiated.
        next: Option<Secrets>,
    },
    /// An experimental update. Preserve the original header keys.
    #[cfg(feature = "quic-extended-key-update")]
    Extended(super::ExtendedKeyUpdate),
}

/// One action in transport order. Finish it before asking for the next.
/// Keep a write or key action across backpressure. It is handed out once.
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// Supply ordered CRYPTO bytes at this level with [`Driver::read`].
    Read(Level),
    /// Send all bytes at this level before installing the next keys.
    Write {
        /// Encryption level of these bytes.
        level: Level,
        /// Unframed TLS handshake data.
        bytes: Vec<u8>,
    },
    /// Transfer these keys to the packet engine.
    Keys(Install),
    /// Check fresh peer parameters, including RFC 9368 version information.
    /// These are unauthenticated until TLS completion. Report the decision
    /// with [`Driver::validate_parameters`].
    ValidateParameters(Vec<u8>),
    /// Resolve certificate status with [`Driver::resolve_peer_revocation`].
    Revocation(RevocationQuery),
    /// TLS is complete. Continue driving tickets and post-handshake work.
    /// QUIC handshake confirmation remains a separate transport decision.
    HandshakeComplete,
}

impl core::fmt::Debug for Event {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(level) => f.debug_tuple("Read").field(level).finish(),
            Self::Write { level, bytes } => f
                .debug_struct("Write")
                .field("level", level)
                .field("len", &bytes.len())
                .finish(),
            Self::Keys(_) => f.write_str("Keys"),
            Self::ValidateParameters(_) => f.write_str("ValidateParameters"),
            Self::Revocation(_) => f.write_str("Revocation"),
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
        }
    }
}

/// Sans-I/O driver over one QUIC-TLS connection.
///
/// Repeatedly call [`Self::next_event`]. Keep the unconsumed input suffix
/// across pauses. The transport handles packet protection, CRYPTO offsets,
/// loss recovery, deadlines and key retirement. It must select the version
/// before the first server CRYPTO byte, authorize effective parameters and
/// enforce any application-specific early-data policy.
#[derive(Debug)]
pub struct Driver {
    conn: Connection,
    output: Level,
    next_keys: Option<Install>,
    early_sent: bool,
    complete: bool,
    reading: bool,
    failed: bool,
}

impl Driver {
    /// Begin with a fresh client, including one from an SVCB attempt.
    pub fn client(mut client: ClientConnection) -> Result<Self, Error> {
        if client.quic().started {
            return Err(Error::general("QUIC client already started"));
        }
        client.quic_mut().managed = true;
        Ok(Self::new(client.into()))
    }

    /// Begin with a fresh server. Install a 0-RTT check on the connection
    /// before this call to allow early data. Without one it is refused.
    pub fn server(mut server: ServerConnection) -> Result<Self, Error> {
        if server.quic().started {
            return Err(Error::general("QUIC server already started"));
        }
        server.require_check();
        server.quic_mut().managed = true;
        Ok(Self::new(server.into()))
    }

    /// Resume dynamic routing after [`super::Acceptor`]. Install a 0-RTT
    /// check on the accepted hello first to allow early data. Even after
    /// inspecting the outer hello, validate the effective parameters.
    pub fn accepted(
        mut hello: Accepted,
        config: Arc<ServerConfig>,
        version: Version,
        params: Vec<u8>,
    ) -> Result<Self, (Error, Option<AlertDescription>)> {
        hello.manage();
        let server = hello.into_connection_with_version(config, version, params)?;
        Ok(Self::new(server.into()))
    }

    fn new(conn: Connection) -> Self {
        Self {
            conn,
            output: Level::Initial,
            next_keys: None,
            early_sent: false,
            complete: false,
            reading: false,
            failed: false,
        }
    }

    /// Inspect the endpoint, its negotiated properties, exporters or alert.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn active(&self) -> Result<(), Error> {
        if self.failed {
            Err(Error::general("QUIC driver stopped"))
        } else {
            Ok(())
        }
    }

    /// See [`Connection::set_version`]. Make the choice before validating
    /// parameters so the decision refers to the final version.
    pub fn set_version(&mut self, version: Version) -> Result<(), Error> {
        self.active()?;
        self.conn.set_version(version)
    }

    /// Set application data to remember on server-issued tickets.
    pub fn set_resumption_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.active()?;
        if data.len() > usize::from(u16::MAX) {
            return Err(Error::general("QUIC resumption data too large"));
        }
        match &mut self.conn {
            Connection::Server(server) if server.is_handshaking() => {
                server.set_resumption_data(data);
                Ok(())
            }
            _ => Err(Error::general("expected a handshaking QUIC server")),
        }
    }

    /// Report a transport decision. Rejection stops this driver without
    /// generating a TLS alert. Close with the appropriate transport error.
    pub fn validate_parameters(&mut self, accept: bool) -> Result<(), Error> {
        self.active()?;
        let q = match &mut self.conn {
            Connection::Client(c) => c.quic_mut(),
            Connection::Server(s) => s.quic_mut(),
        };
        if !q.validate_params {
            return Err(Error::general("no pending QUIC parameters"));
        }
        if !accept {
            q.clear_early_secret();
            match &mut self.conn {
                Connection::Client(c) => c.withdraw_early_exporter(),
                Connection::Server(s) => s.withdraw_early_exporter(),
            }
            self.failed = true;
            return Err(Error::general("QUIC transport parameters rejected"));
        }
        q.lock_version();
        q.validate_params = false;
        self.process(&[]).map(|_| ())
    }

    /// After [`Event::Read`], supply a single level's contiguous bytes.
    /// Returns the exact number consumed. Retain the suffix and request
    /// another event before providing more data.
    pub fn read(&mut self, level: Level, data: &[u8]) -> Result<usize, Error> {
        self.active()?;
        if !self.reading || self.state().read_level != level {
            return Err(Error::general("unexpected QUIC CRYPTO input"));
        }
        self.reading = false;
        self.process(data)
    }

    fn state(&self) -> &super::Quic {
        match &self.conn {
            Connection::Client(c) => c.quic(),
            Connection::Server(s) => s.quic(),
        }
    }

    fn process(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.conn
            .read_hs_partial(data)
            .inspect_err(|_| self.failed = true)
    }

    /// Answer a pending revocation query, preserving verifier policy.
    pub fn resolve_peer_revocation(
        &mut self,
        id: u64,
        response: RevocationResponse,
    ) -> Result<(), Error> {
        self.active()?;
        if self.conn.pending_revocation().map(RevocationQuery::id) != Some(id) {
            return Err(Error::general("no matching QUIC revocation query"));
        }
        self.conn
            .resolve_peer_revocation(id, response)
            .inspect_err(|_| self.failed = true)
    }

    /// Return the next action. Input and decision requests repeat until
    /// satisfied. Writes, key installation and completion are one-shot.
    pub fn next_event(&mut self) -> Result<Event, Error> {
        self.active()?;
        self.reading = false;
        if self.state().validate_params {
            let params = self
                .conn
                .fresh_quic_transport_parameters()
                .ok_or_else(|| Error::general("missing QUIC parameters"))?;
            return Ok(Event::ValidateParameters(params.to_vec()));
        }
        if let Some(query) = self.conn.pending_revocation() {
            return Ok(Event::Revocation(query.clone()));
        }
        if !self.early_sent
            && let Some(keys) = self.conn.zero_rtt_keys()
        {
            self.early_sent = true;
            return Ok(Event::Keys(Install::ZeroRtt(keys)));
        }
        if let Some(keys) = self.next_keys.take() {
            return Ok(Event::Keys(keys));
        }
        let level = self.output;
        let mut bytes = Vec::new();
        if let Some(change) = self.conn.write_hs(&mut bytes) {
            let keys = match change {
                KeyChange::Handshake { keys } => {
                    self.output = Level::Handshake;
                    Install::Handshake(keys)
                }
                KeyChange::OneRtt { keys, next } => {
                    self.output = Level::OneRtt;
                    #[cfg(feature = "quic-extended-key-update")]
                    let next = (!self.conn.is_extended_key_update_negotiated()).then_some(next);
                    #[cfg(not(feature = "quic-extended-key-update"))]
                    let next = Some(next);
                    Install::OneRtt { keys, next }
                }
            };
            if bytes.is_empty() {
                return Ok(Event::Keys(keys));
            }
            self.next_keys = Some(keys);
        }
        if !bytes.is_empty() {
            return Ok(Event::Write { level, bytes });
        }
        #[cfg(feature = "quic-extended-key-update")]
        if let Some(update) = self.conn.take_extended_key_update() {
            return Ok(Event::Keys(Install::Extended(update)));
        }
        if !self.complete && !self.conn.is_handshaking() {
            self.complete = true;
            return Ok(Event::HandshakeComplete);
        }
        self.reading = true;
        Ok(Event::Read(self.state().read_level))
    }
}

#[cfg(feature = "quic-extended-key-update")]
impl Driver {
    /// Report QUIC handshake confirmation for negotiated EKU.
    pub fn confirm_handshake(&mut self) -> Result<(), Error> {
        self.active()?;
        self.conn.confirm_handshake()
    }

    /// Begin an update when the transport permits another phase.
    pub fn start_extended_key_update(&mut self) -> Result<(), Error> {
        self.active()?;
        self.conn.start_extended_key_update()?;
        self.reading = false;
        Ok(())
    }

    /// Report the first authenticated peer packet at this generation
    /// before delivering its CRYPTO bytes.
    pub fn confirm_extended_key_update(&mut self, generation: u64) -> Result<(), Error> {
        self.active()?;
        self.conn.confirm_extended_key_update(generation)
    }

    /// Forget the exporter for one generation.
    pub fn discard_exporter(&mut self, generation: u64) -> bool {
        self.conn.discard_exporter(generation)
    }
}
