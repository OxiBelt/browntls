//! Choosing a QUIC server's configuration from the client's ClientHello.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use super::{Quic, ServerConnection, Version, ZeroRttAttempt};
use crate::conn::ConnectionCore;
use crate::enums::AlertDescription;
use crate::error::Error;
use crate::server::server_conn::accept::{self, AcceptedHello};
use crate::server::{ClientHello, ServerConfig, ServerConnectionData};
use crate::sync::Arc;

/// Reads a QUIC client's first ClientHello before a [`ServerConfig`] is
/// chosen: the QUIC counterpart of [`server::Acceptor`] and
/// [`server::UnbufferedAcceptor`].
///
/// Feed it the in-order contents of the Initial CRYPTO frames with
/// [`Self::read_hs`] until it returns an [`Accepted`]; choose a
/// configuration and transport parameters from its [`ClientHello`] (server
/// name, ALPN offer, signature schemes, ...) and the client's transport
/// parameters, then turn it into a [`ServerConnection`] with
/// [`Accepted::into_connection`], which goes on as a
/// [`ServerConnection::new`] with that configuration that read the same
/// bytes.
///
/// The QUIC rules on the ClientHello that need no configuration are
/// checked here as there: transport parameters are required (§8.2,
/// `missing_extension`) and a non-empty `legacy_session_id` is a QUIC
/// PROTOCOL_VIOLATION without an alert (§8.4).
///
/// These checks see the ClientHello as sent. With Encrypted Client Hello
/// that is the outer one, so a defect only there is refused here, although
/// a connection created with the ECH keys, which checks only the inner
/// ClientHello it decrypts, would go on; and a hello with both a defect in
/// its ECH extension, which only a configuration with ECH keys checks, and
/// another defect may be refused here for the other one, with another
/// error and alert than such a connection would report. A browntls
/// client's outer
/// ClientHello over QUIC carries the inner one's ALPN offer and transport
/// parameters, but nothing makes another client's do so.
///
/// [`server::Acceptor`]: crate::server::Acceptor
/// [`server::UnbufferedAcceptor`]: crate::server::UnbufferedAcceptor
pub struct Acceptor {
    inner: Option<ConnectionCore<ServerConnectionData>>,
}

impl Acceptor {
    /// An acceptor for a connection of QUIC `version` that has read nothing
    /// yet.
    pub fn new(version: Version) -> Self {
        Self {
            inner: Some(accept::accepting_quic_core(Quic::new(version, Vec::new()))),
        }
    }

    /// Processes in-order handshake bytes received in Initial CRYPTO
    /// frames, and returns the ClientHello once it is complete.
    ///
    /// Returns `Ok(None)` while the ClientHello is incomplete. Bytes that
    /// follow the ClientHello in the same call are kept for the connection:
    /// [`Accepted::into_connection`] reads them after the ClientHello, as
    /// [`ServerConnection`] would. A malformed message, a first message that
    /// is not a ClientHello and a ClientHello that fails the checks that need
    /// no configuration are refused with the error and the alert to send as
    /// a CRYPTO_ERROR ([`super::crypto_error_code`]), or `None` for a QUIC
    /// PROTOCOL_VIOLATION. Once a ClientHello or an error was returned,
    /// every call fails with a `None` alert.
    pub fn read_hs(
        &mut self,
        plaintext: &[u8],
    ) -> Result<Option<Accepted>, (Error, Option<AlertDescription>)> {
        let Some(mut core) = self.inner.take() else {
            return Err((
                Error::general("quic::Acceptor polled after completion"),
                None,
            ));
        };
        match accept::read_quic_client_hello(&mut core, plaintext) {
            Ok(Some((hello, rest))) => Ok(Some(Accepted { core, hello, rest })),
            Ok(None) => {
                self.inner = Some(core);
                Ok(None)
            }
            Err(err) => Err((err, alert(&core))),
        }
    }
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quic::Acceptor")
            .field("done", &self.inner.is_none())
            .finish_non_exhaustive()
    }
}

/// A QUIC ClientHello read by an [`Acceptor`], waiting for a configuration.
pub struct Accepted {
    core: ConnectionCore<ServerConnectionData>,
    hello: AcceptedHello,
    /// Bytes passed with the ClientHello that the joiner had no room for.
    rest: Vec<u8>,
}

impl Accepted {
    pub(super) fn manage(&mut self) {
        if !self.core.data.zero_rtt_check.configured() {
            self.reject_early_data();
        }
        if let Some(q) = self.core.common_state.quic.as_mut() {
            q.managed = true;
            q.validate_params = true;
        }
    }

    /// Like [`Self::into_connection`], selecting the version for the
    /// server flight atomically. Supply matching server parameters and
    /// verify the effective client parameters after ECH before sending.
    /// The acceptor’s original version still governs tickets and 0-RTT.
    pub fn into_connection_with_version(
        self,
        config: Arc<ServerConfig>,
        version: Version,
        params: Vec<u8>,
    ) -> Result<ServerConnection, (Error, Option<AlertDescription>)> {
        let mut conn = self.into_connection(config, params)?;
        conn.set_version(version).map_err(|err| (err, None))?;
        Ok(conn)
    }

    /// The ClientHello, as the client sent it: nothing in it is
    /// authenticated yet.
    ///
    /// With Encrypted Client Hello this is the outer ClientHello (its server
    /// name is the public name): the inner one is only decrypted by
    /// [`Self::into_connection`], with the keys of the configuration chosen.
    pub fn client_hello(&self) -> ClientHello<'_> {
        self.hello.client_hello(&self.core.data)
    }

    /// The client's transport parameters (RFC 9001 §8.2), as opaque bytes
    /// for the QUIC implementation to decode. Like the rest of the
    /// ClientHello they are not authenticated before the handshake
    /// completes.
    ///
    /// With Encrypted Client Hello these are the outer ClientHello's. When
    /// the connection accepts the offer, it uses the inner ClientHello's
    /// instead (its
    /// [`quic_transport_parameters`](super::ConnectionCommon::quic_transport_parameters)
    /// and the 0-RTT check see those).
    pub fn quic_transport_parameters(&self) -> &[u8] {
        self.core
            .common_state
            .quic
            .as_ref()
            .and_then(|quic| quic.peer_params.as_deref())
            .unwrap_or_default()
    }

    /// Refuses 0-RTT on the connection; see
    /// [`ServerConnection::reject_early_data`].
    pub fn reject_early_data(&mut self) {
        self.core.data.reject_early_data();
    }

    /// Lets the QUIC layer decide on 0-RTT; see
    /// [`ServerConnection::set_zero_rtt_check`]. The check runs during
    /// [`Self::into_connection`].
    pub fn set_zero_rtt_check<F>(&mut self, check: F)
    where
        F: FnOnce(&ZeroRttAttempt<'_>) -> bool + Send + Sync + 'static,
    {
        self.core.data.zero_rtt_check.set(Box::new(check));
    }

    /// Continues the handshake with `config`, answering with `params` (the
    /// encoded transport parameters of the QUIC version in use).
    ///
    /// `config` is checked as [`ServerConnection::new`] checks it (TLS 1.3,
    /// a QUIC-capable suite, `max_early_data_size` 0 or `u32::MAX`, and the
    /// checks of every server connection). An encrypted ClientHello is then
    /// decrypted with `config`'s ECH keys, and the ClientHello handled with
    /// `config` (a stateless HelloRetryRequest cookie is opened with its
    /// sealer). The connection returned behaves as a
    /// `ServerConnection::new(config, version, params)` that read the same
    /// bytes (apart from the outer ClientHello checks of [`Acceptor`]): its
    /// [`write_hs`](super::ConnectionCommon::write_hs) gives the server's
    /// first flight. Bytes that came after the ClientHello are
    /// refused as a QUIC PROTOCOL_VIOLATION
    /// ([`PeerMisbehaved::KeyEpochWithPendingFragment`]) when the ClientHello
    /// moved the client to the Handshake level (RFC 9001 §4.1.3).
    ///
    /// On error the alert to send as a CRYPTO_ERROR is returned too: the
    /// handshake's own, `internal_error` when `config` itself is refused, or
    /// `None` for a QUIC PROTOCOL_VIOLATION.
    ///
    /// [`PeerMisbehaved::KeyEpochWithPendingFragment`]: crate::PeerMisbehaved::KeyEpochWithPendingFragment
    pub fn into_connection(
        mut self,
        config: Arc<ServerConfig>,
        params: Vec<u8>,
    ) -> Result<ServerConnection, (Error, Option<AlertDescription>)> {
        match accept::configure_quic(&mut self.core, self.hello, config, params, &self.rest) {
            Ok(()) => {
                let mut conn = ServerConnection::from_core(self.core);
                conn.quic_mut().started = true;
                Ok(conn)
            }
            Err(err) => Err((err, alert(&self.core))),
        }
    }
}

impl fmt::Debug for Accepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quic::Accepted").finish_non_exhaustive()
    }
}

/// The alert a failed QUIC core recorded, if any.
fn alert(core: &ConnectionCore<ServerConnectionData>) -> Option<AlertDescription> {
    core.common_state.quic.as_ref().and_then(|quic| quic.alert)
}
