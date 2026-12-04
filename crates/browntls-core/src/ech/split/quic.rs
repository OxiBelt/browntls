//! The client-facing server of ECH split mode over QUIC (RFC 9849 §7.1,
//! RFC 9001).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::{ALERT, handshake_len, record_len};
use super::{ClientFacing, ClientFacingDecision, HANDSHAKE, MAX_FRAGMENT, RECORD_HEADER};
use crate::ech::{EchServerConfig, EchStatus};
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::key_log::KeyLog;
use crate::msgs::handshake::MAX_HANDSHAKE_SIZE;
use crate::quic::{ServerConnection, Version};
use crate::server::ServerConfig;

/// The client-facing server of one QUIC connection in ECH split mode.
///
/// Over QUIC, the ClientHello and the back-end server's ServerHello (or
/// HelloRetryRequest) travel in CRYPTO frames of Initial packets, whose
/// keys anyone can derive from the client's Destination Connection ID
/// (RFC 9001 §5.2). A client-facing server is therefore a QUIC proxy that
/// opens the client's Initial packets, hands the CRYPTO stream to a
/// [`QuicClientFacing`] and sends what it returns to each side in Initial
/// packets of its own, with its own CRYPTO offsets and packet numbers.
/// Everything after the back-end server's ServerHello (Handshake and 1-RTT
/// packets, which the client-facing server cannot open) passes unchanged.
/// Rebuilding Initial packets and their acknowledgements is the proxy's
/// QUIC work (RFC 9000), which browntls does not do. The proxy must keep
/// the connection IDs as they are: the client's Destination and Source
/// Connection IDs towards the back-end server, the back-end server's
/// Source Connection ID towards the client. The transport parameters that
/// authenticate them (RFC 9000 §7.3) travel encrypted in the inner hello
/// and in the back-end server's EncryptedExtensions, and the Handshake and
/// 1-RTT packets that pass unchanged carry them anyway. For the same reason
/// the client-facing server cannot send a Retry of its own: the back-end
/// server would not announce its `retry_source_connection_id`.
///
/// The decisions are those of the TCP [`ClientFacing`], which does the
/// work: the CRYPTO bytes are framed into plaintext handshake records for
/// it, one handshake message at a time, and its records are unframed
/// again.
///
/// Its use:
///
/// 1. Feed the in-order contents of the client's Initial CRYPTO frames to
///    [`Self::read_client`] until [`Self::decision`] is known.
/// 2. On [`ClientFacingDecision::Forward`], open a QUIC connection to the
///    back-end server for [`Self::server_name`] and send it
///    [`Self::take_for_backend`] as the CRYPTO data of its Initial packets;
///    feed the back-end server's Initial CRYPTO data to
///    [`Self::read_backend`] and send [`Self::take_for_client`] to the
///    client in Initial packets. After a HelloRetryRequest, the client's
///    second ClientHello goes through [`Self::read_client`] too. Once
///    [`Self::is_relaying`] holds, no more Initial CRYPTO data is expected
///    from either side; client bytes that come anyway are forwarded, for
///    the back-end server to refuse.
/// 3. On [`ClientFacingDecision::Local`], complete the handshake with
///    [`Self::into_server_connection`].
///
/// On a protocol error the methods return it and [`Self::alert`] holds the
/// TLS alert to send to the client as a QUIC CRYPTO_ERROR
/// ([`crypto_error_code`](crate::quic::crypto_error_code)) before closing
/// both connections.
pub struct QuicClientFacing {
    inner: ClientFacing,
    /// The client's CRYPTO bytes not yet framed: the start of a handshake
    /// message.
    from_client: Vec<u8>,
    /// The back-end server's CRYPTO bytes not yet framed.
    from_backend: Vec<u8>,
    /// Every CRYPTO byte the client sent, for a local server: until the
    /// decision, and after a Local one.
    received: Vec<u8>,
    to_backend: Vec<u8>,
    to_client: Vec<u8>,
    alert: Option<AlertDescription>,
}

impl QuicClientFacing {
    /// A client-facing server for one new QUIC connection, decrypting with
    /// `config`'s keys, as [`ClientFacing::new`].
    pub fn new(config: Arc<EchServerConfig>) -> Self {
        Self {
            inner: ClientFacing::new(config),
            from_client: Vec::new(),
            from_backend: Vec::new(),
            received: Vec::new(),
            to_backend: Vec::new(),
            to_client: Vec::new(),
            alert: None,
        }
    }

    /// Sends the ECH records of the key log (RFC 9850 §2.3) to `key_log`,
    /// as [`ClientFacing::with_key_log`]: for diagnosing test traffic only.
    #[must_use]
    pub fn with_key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.inner = self.inner.with_key_log(key_log);
        self
    }

    /// Processes the client's Initial CRYPTO bytes, in order.
    ///
    /// # Errors
    ///
    /// A fatal protocol error, also returned by every later call; the
    /// alert reporting it is then in [`Self::alert`].
    pub fn read_client(&mut self, crypto: &[u8]) -> Result<(), Error> {
        self.inner.check_failed()?;
        // Kept for a local server until the decision, and after a Local one.
        if self.inner.decision() != Some(ClientFacingDecision::Forward) {
            self.received.extend_from_slice(crypto);
        }
        if self.inner.decision() == Some(ClientFacingDecision::Local) {
            return Ok(());
        }
        self.from_client.extend_from_slice(crypto);
        let records = frame(&mut self.from_client);
        let result = match records.is_empty() {
            true => Ok(()),
            false => self.inner.read_client(&records),
        };
        if self.inner.decision() == Some(ClientFacingDecision::Forward) {
            // The client's bytes went to the back-end server: nothing is
            // kept for a local one.
            self.received = Vec::new();
        }
        self.collect();
        result
    }

    /// Processes the back-end server's Initial CRYPTO bytes, in order.
    ///
    /// # Errors
    ///
    /// [`Error::General`] unless the decision is
    /// [`ClientFacingDecision::Forward`]; an earlier fatal error.
    pub fn read_backend(&mut self, crypto: &[u8]) -> Result<(), Error> {
        if self.inner.decision() != Some(ClientFacingDecision::Forward) {
            // The TCP engine reports this, and any earlier error.
            return self.inner.read_backend(&[]);
        }
        self.inner.check_failed()?;
        self.from_backend.extend_from_slice(crypto);
        let records = frame(&mut self.from_backend);
        let result = self.inner.read_backend(&records);
        self.collect();
        result
    }

    /// The decision, once the first ClientHello is complete.
    pub fn decision(&self) -> Option<ClientFacingDecision> {
        self.inner.decision()
    }

    /// The ECH status, as [`ClientFacing::ech_status`].
    pub fn ech_status(&self) -> EchStatus {
        self.inner.ech_status()
    }

    /// The server name of the ClientHello the decision is about, as
    /// [`ClientFacing::server_name`].
    pub fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }

    /// CRYPTO bytes to send to the back-end server in Initial packets.
    pub fn take_for_backend(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.to_backend)
    }

    /// CRYPTO bytes to send to the client in Initial packets.
    pub fn take_for_client(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.to_client)
    }

    /// Whether the back-end server's ServerHello has passed: neither side
    /// sends Initial CRYPTO data after it, and the rest of the handshake
    /// travels in packets the client-facing server relays unchanged.
    pub fn is_relaying(&self) -> bool {
        self.inner.is_relaying()
    }

    /// The fatal alert of a protocol error, to close the client's
    /// connection with (RFC 9001 §4.8).
    pub fn alert(&self) -> Option<AlertDescription> {
        self.alert
    }

    /// Every CRYPTO byte received from the client so far, for a server that
    /// completes the handshake locally after
    /// [`ClientFacingDecision::Local`].
    pub fn into_received(self) -> Vec<u8> {
        self.received
    }

    /// Completes the handshake locally after
    /// [`ClientFacingDecision::Local`]: a new QUIC server connection with
    /// `config`, `version` and the server's transport parameters `params`,
    /// and every CRYPTO byte received from the client so far, which it has
    /// not read yet.
    ///
    /// Adjust the connection if needed (its resumption data, say), then
    /// pass those bytes to its
    /// [`read_hs`](crate::quic::ConnectionCommon::read_hs), which reports
    /// an error in them with its alert. `config`'s [`ServerConfig::ech`]
    /// should hold the same keys, so that it sends the retry
    /// configurations (RFC 9849 §7.1).
    ///
    /// # Errors
    ///
    /// [`Error::General`] unless the decision is
    /// [`ClientFacingDecision::Local`]; any error from creating the
    /// connection.
    pub fn into_server_connection(
        self,
        config: Arc<ServerConfig>,
        version: Version,
        params: Vec<u8>,
    ) -> Result<(ServerConnection, Vec<u8>), Error> {
        if self.inner.decision() != Some(ClientFacingDecision::Local) {
            return Err(Error::General(
                "ECH client-facing server: the connection is not local".into(),
            ));
        }
        Ok((
            ServerConnection::new(config, version, params)?,
            self.received,
        ))
    }

    /// Moves what the TCP engine produced into CRYPTO bytes for each side.
    fn collect(&mut self) {
        let for_backend = self.inner.take_for_backend();
        unframe(&for_backend, &mut self.to_backend, &mut None);
        let for_client = self.inner.take_for_client();
        let mut alert = None;
        unframe(&for_client, &mut self.to_client, &mut alert);
        if alert.is_some() && self.alert.is_none() {
            self.alert = alert;
        }
    }
}

impl fmt::Debug for QuicClientFacing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicClientFacing")
            .field("decision", &self.decision())
            .field("ech_status", &self.ech_status())
            .field("alert", &self.alert)
            .finish_non_exhaustive()
    }
}

/// Takes the complete handshake messages at the start of `buf` and frames
/// them into plaintext handshake records, never letting a record span two
/// messages: a ClientHello must end at a record boundary. A message
/// longer than a handshake message may be is framed at once, for the TCP
/// engine to refuse.
fn frame(buf: &mut Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some((_, len)) = handshake_len(&buf[at..]) {
        let end = match len > MAX_HANDSHAKE_SIZE as usize {
            true => buf.len(),
            false if buf.len() - at >= 4 + len => at + 4 + len,
            false => break,
        };
        for chunk in buf[at..end].chunks(MAX_FRAGMENT) {
            out.extend_from_slice(&[HANDSHAKE, 3, 3]);
            // A chunk is at most MAX_FRAGMENT (2^14) bytes long.
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        at = end;
    }
    buf.drain(..at);
    out
}

/// Appends the bodies of the handshake records in `records` to `out` and
/// records the description of an alert record in `alert`. The TCP engine
/// only produces complete records of these two types here.
fn unframe(records: &[u8], out: &mut Vec<u8>, alert: &mut Option<AlertDescription>) {
    let mut rest = records;
    while let Some(len) = record_len(rest) {
        let (record, tail) = rest.split_at(len);
        let body = &record[RECORD_HEADER..];
        match record[0] {
            HANDSHAKE => out.extend_from_slice(body),
            ALERT if body.len() == 2 => *alert = Some(AlertDescription::from(body[1])),
            _ => {}
        }
        rest = tail;
    }
    debug_assert!(rest.is_empty(), "the TCP engine left a partial record");
}
