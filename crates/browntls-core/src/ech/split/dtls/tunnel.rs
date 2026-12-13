//! An authenticated DTLS 1.3 transport for one ECH split back-end path.
//!
//! The application data of the outer connection contains framed inner UDP
//! datagrams. Neither a handshake record nor 0-RTT data is an inner datagram.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use browntls_pki::DnsName;

use super::tunnel_frame::FrameCodec;
use crate::dtls::{ClientConnection, ServerConnection};
use crate::enums::ProtocolVersion;
use crate::error::Error;

/// The protocol offered only by an ECH split back-end tunnel.
pub(super) const TUNNEL_ALPN: &[u8] = b"browntls-ech-dtls-tunnel/1";

/// The most inner data retained in either direction while its outer
/// connection is waiting for authentication or for the caller to drain it.
const MAX_PENDING_INNER: usize = 128 * 1024;
/// The most sealed datagrams retained before the caller drains them.
const MAX_PENDING_OUTER: usize = 256 * 1024;
const MAX_PENDING_DATAGRAMS: usize = 512;

#[derive(Clone)]
pub(super) enum Authentication {
    Psk(Vec<Vec<u8>>),
    MutualCertificate,
}

enum Connection {
    Client(ClientConnection),
    Server(ServerConnection),
}

impl Connection {
    fn read_datagram(
        &mut self,
        data: &mut [u8],
        now: Duration,
    ) -> Result<crate::dtls::Received, Error> {
        match self {
            Self::Client(conn) => conn.read_datagram(data, now),
            Self::Server(conn) => conn.read_datagram(data, now),
        }
    }

    fn write_datagram(&mut self, out: &mut Vec<u8>, now: Duration) -> Result<bool, Error> {
        match self {
            Self::Client(conn) => conn.write_datagram(out, now),
            Self::Server(conn) => conn.write_datagram(out, now),
        }
    }

    fn send(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.send(data, out),
            Self::Server(conn) => conn.send(data, out),
        }
    }

    fn handle_timeout(&mut self, now: Duration) -> Result<(), Error> {
        match self {
            Self::Client(conn) => conn.handle_timeout(now),
            Self::Server(conn) => conn.handle_timeout(now),
        }
    }

    fn next_timeout(&self) -> Option<Duration> {
        match self {
            Self::Client(conn) => conn.next_timeout(),
            Self::Server(conn) => conn.next_timeout(),
        }
    }

    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(conn) => conn.is_handshaking(),
            Self::Server(conn) => conn.is_handshaking(),
        }
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        match self {
            Self::Client(conn) => conn.protocol_version(),
            Self::Server(conn) => conn.protocol_version(),
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(conn) => conn.alpn_protocol(),
            Self::Server(conn) => conn.alpn_protocol(),
        }
    }

    fn external_psk_identity(&self) -> Option<&[u8]> {
        match self {
            Self::Client(conn) => conn.external_psk_identity(),
            Self::Server(conn) => conn.external_psk_identity(),
        }
    }

    fn has_peer_certificate(&self) -> bool {
        match self {
            Self::Client(conn) => conn.peer_certificates().is_some_and(|c| !c.is_empty()),
            Self::Server(conn) => conn.peer_certificates().is_some_and(|c| !c.is_empty()),
        }
    }

    fn max_application_data(&self) -> Option<usize> {
        match self {
            Self::Client(conn) => conn.max_application_data(),
            Self::Server(conn) => conn.max_application_data(),
        }
    }

    fn server_name(&self) -> Option<&str> {
        match self {
            Self::Client(_) => None,
            Self::Server(conn) => conn.server_name(),
        }
    }
}

/// One outer DTLS association and its bounded inner datagram queues.
pub(super) struct Tunnel {
    connection: Connection,
    authentication: Authentication,
    expected_server_name: Option<DnsName<'static>>,
    codec: FrameCodec,
    ready: bool,
    incoming: VecDeque<Vec<u8>>,
    incoming_bytes: usize,
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    outgoing: VecDeque<Vec<u8>>,
    outgoing_bytes: usize,
    failed: Option<Error>,
}

impl Tunnel {
    pub(super) fn client(conn: ClientConnection, authentication: Authentication) -> Self {
        Self::new(Connection::Client(conn), authentication, None)
    }

    pub(super) fn server(
        conn: ServerConnection,
        authentication: Authentication,
        relay_name: DnsName<'static>,
    ) -> Self {
        Self::new(Connection::Server(conn), authentication, Some(relay_name))
    }

    fn new(
        connection: Connection,
        authentication: Authentication,
        expected_server_name: Option<DnsName<'static>>,
    ) -> Self {
        Self {
            connection,
            authentication,
            expected_server_name,
            codec: FrameCodec::new(),
            ready: false,
            incoming: VecDeque::new(),
            incoming_bytes: 0,
            pending: VecDeque::new(),
            pending_bytes: 0,
            outgoing: VecDeque::new(),
            outgoing_bytes: 0,
            failed: None,
        }
    }

    pub(super) fn is_ready(&self) -> bool {
        self.ready && self.failed.is_none()
    }

    pub(super) fn reassembly_bytes(&self) -> usize {
        self.codec.reassembly_bytes()
    }

    /// Queues one whole inner datagram. It is sealed only after the outer
    /// DTLS connection has completed the required authenticated handshake.
    pub(super) fn send_inner(&mut self, datagram: Vec<u8>) -> Result<(), Error> {
        self.check_failed()?;
        if datagram.len() > 65_507
            || self.pending.len() >= MAX_PENDING_DATAGRAMS
            || self.pending_bytes.saturating_add(datagram.len()) > MAX_PENDING_INNER
        {
            return Err(Error::General(String::from(
                "ECH split tunnel: pending inner datagram limit",
            )));
        }
        self.pending_bytes += datagram.len();
        self.pending.push_back(datagram);
        Ok(())
    }

    /// Processes one outer DTLS datagram. Only authenticated application
    /// records from a completed tunnel can produce inner datagrams.
    pub(super) fn read_outer(&mut self, datagram: &[u8], now: Duration) -> Result<(), Error> {
        self.check_failed()?;
        let result = self.read_outer_inner(datagram, now);
        result.map_err(|error| self.fail(error))
    }

    fn read_outer_inner(&mut self, datagram: &[u8], now: Duration) -> Result<(), Error> {
        if datagram.len() > 65_507 {
            return Err(Error::General(String::from(
                "ECH split tunnel: outer datagram too large",
            )));
        }
        self.codec.expire(now);
        let mut data = datagram.to_vec();
        let received = self.connection.read_datagram(&mut data, now)?;
        if !received.early_data().is_empty() {
            return Err(Error::General(String::from(
                "ECH split tunnel: early data is forbidden",
            )));
        }
        self.check_ready()?;
        if !self.ready && !received.app_data().is_empty() {
            return Err(Error::General(String::from(
                "ECH split tunnel: application data before authentication",
            )));
        }
        for range in received.app_data() {
            if let Some(inner) = self.codec.ingest(&data[range.clone()], now)? {
                if self.incoming.len() >= MAX_PENDING_DATAGRAMS
                    || self.incoming_bytes.saturating_add(inner.len()) > MAX_PENDING_INNER
                {
                    return Err(Error::General(String::from(
                        "ECH split tunnel: received inner datagram limit",
                    )));
                }
                self.incoming_bytes += inner.len();
                self.incoming.push_back(inner);
            }
        }
        self.pump(now)
    }

    pub(super) fn take_inner(&mut self) -> Option<Vec<u8>> {
        if self.failed.is_some() {
            return None;
        }
        let data = self.incoming.pop_front()?;
        self.incoming_bytes -= data.len();
        Some(data)
    }

    /// Returns the next sealed or handshake datagram for the back-end path.
    pub(super) fn take_outer(&mut self, now: Duration) -> Result<Option<Vec<u8>>, Error> {
        self.check_failed()?;
        if let Err(error) = self.pump(now) {
            return Err(self.fail(error));
        }
        let Some(data) = self.outgoing.pop_front() else {
            return Ok(None);
        };
        self.outgoing_bytes -= data.len();
        Ok(Some(data))
    }

    pub(super) fn next_timeout(&self) -> Option<Duration> {
        if self.failed.is_some() {
            return None;
        }
        self.connection
            .next_timeout()
            .into_iter()
            .chain(self.codec.next_expiry())
            .min()
    }

    pub(super) fn handle_timeout(&mut self, now: Duration) -> Result<(), Error> {
        self.check_failed()?;
        let result = self.handle_timeout_inner(now);
        result.map_err(|error| self.fail(error))
    }

    fn handle_timeout_inner(&mut self, now: Duration) -> Result<(), Error> {
        self.codec.expire(now);
        self.connection.handle_timeout(now)?;
        self.pump(now)
    }

    fn check_failed(&self) -> Result<(), Error> {
        match &self.failed {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        self.failed = Some(error.clone());
        self.ready = false;
        self.codec = FrameCodec::new();
        self.pending.clear();
        self.pending_bytes = 0;
        self.incoming.clear();
        self.incoming_bytes = 0;
        self.outgoing.clear();
        self.outgoing_bytes = 0;
        error
    }

    fn check_ready(&mut self) -> Result<(), Error> {
        if self.ready || self.connection.is_handshaking() {
            return Ok(());
        }
        if self.connection.protocol_version() != Some(ProtocolVersion::DTLSv1_3)
            || self.connection.alpn_protocol() != Some(TUNNEL_ALPN)
            || self
                .expected_server_name
                .as_ref()
                .is_some_and(|name| self.connection.server_name() != Some(name.as_ref()))
        {
            return Err(Error::General(String::from(
                "ECH split tunnel: unexpected version or ALPN",
            )));
        }
        let authenticated = match &self.authentication {
            Authentication::Psk(identities) => self
                .connection
                .external_psk_identity()
                .is_some_and(|selected| identities.iter().any(|id| id == selected)),
            Authentication::MutualCertificate => {
                self.connection.has_peer_certificate()
                    && self.connection.external_psk_identity().is_none()
            }
        };
        if !authenticated {
            return Err(Error::General(String::from(
                "ECH split tunnel: peer authentication failed",
            )));
        }
        self.ready = true;
        Ok(())
    }

    fn push_outer(&mut self, data: Vec<u8>) -> Result<(), Error> {
        if self.outgoing.len() >= MAX_PENDING_DATAGRAMS
            || self.outgoing_bytes.saturating_add(data.len()) > MAX_PENDING_OUTER
        {
            return Err(Error::General(String::from(
                "ECH split tunnel: pending outer datagram limit",
            )));
        }
        self.outgoing_bytes += data.len();
        self.outgoing.push_back(data);
        Ok(())
    }

    fn flush_control(&mut self, now: Duration) -> Result<(), Error> {
        for _ in 0..MAX_PENDING_DATAGRAMS {
            let mut out = Vec::new();
            if !self.connection.write_datagram(&mut out, now)? {
                break;
            }
            self.push_outer(out)?;
        }
        Ok(())
    }

    fn pump(&mut self, now: Duration) -> Result<(), Error> {
        self.codec.expire(now);
        self.check_ready()?;
        self.flush_control(now)?;
        if self.ready {
            while let Some(inner) = self.pending.pop_front() {
                self.pending_bytes -= inner.len();
                let max = self.connection.max_application_data().ok_or_else(|| {
                    Error::General(String::from("ECH split tunnel: no application MTU"))
                })?;
                for frame in self.codec.encode(&inner, max)? {
                    let mut out = Vec::new();
                    self.connection.send(&frame, &mut out)?;
                    self.push_outer(out)?;
                }
            }
        }
        self.flush_control(now)
    }
}
