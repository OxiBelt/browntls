//! The client-facing server of ECH split mode over DTLS 1.3 (RFC 9849
//! §3.1, §7.1; RFC 9147).
//!
//! The datagram twin of [`ClientFacing`](super::ClientFacing), without
//! I/O: [`DtlsClientFacingAcceptor::accept`] classifies the first datagram
//! of a client address without keeping anything, and a
//! [`DtlsClientFacing`] then relays the datagrams between that client and
//! the back-end server chosen by [`DtlsClientFacing::server_name`]:
//!
//! 1. Give the first datagram from a client address the caller has no
//!    forward for to [`DtlsClientFacingAcceptor::accept`].
//! 2. On [`DtlsAccepted::Local`] (no ECH, GREASE, an offer that did not
//!    decrypt, or no whole first ClientHello in the datagram), give the
//!    same datagram to a shared-mode [`dtls::Acceptor`] whose
//!    [`ServerConfig::ech`] holds the same [`EchServerConfig`]: it
//!    completes the handshake as the public name and sends the retry
//!    configurations (§7.1). It decrypts the offer again and reaches the
//!    same result.
//! 3. On [`DtlsAccepted::Forward`], send to the back-end server, from a
//!    socket of its own for this client, every datagram
//!    [`DtlsClientFacing::take_for_backend`] returns, and to the client
//!    every one [`DtlsClientFacing::take_for_client`] returns; feed the
//!    client's datagrams to [`DtlsClientFacing::read_client`] and the
//!    back-end server's to [`DtlsClientFacing::read_backend`].
//!
//! The ClientHelloInner goes to the back-end server as unprotected
//! epoch-0 DTLS handshake fragments under the client's `message_seq` and
//! record numbers, sized to [`DtlsClientFacingAcceptor::with_backend_mtu`].
//! The ClientHelloOuter, which carries the encrypted offer, never reaches
//! the back-end server. Its HelloRetryRequest is relayed to the client,
//! the second ClientHelloOuter is reassembled, decrypted with the HPKE
//! context of the first (§7.1.1) and its inner ClientHello forwarded in
//! turn. A client that retransmits a ClientHello gets the inner one
//! forwarded again from what was kept, without decrypting again. Every
//! other datagram passes unmodified, but for ACKs the back-end server sends
//! before its ServerHello, which number the forwarded records rather than
//! the client's and are dropped, and the client's unprotected handshake
//! records, which are never forwarded. Once the back-end server's
//! ServerHello has come and the client sends records of its handshake
//! keys, nothing more is kept for a retransmission.
//!
//! The first datagram cannot be checked against its source address, which
//! is why an error in it ([`DtlsClientFacingAcceptor::accept`] returning
//! `Err`) is not answered, as the [`dtls::Acceptor`] does not answer a
//! broken first ClientHello. The back-end server's cookie checks the
//! address instead. The back-end server keeps the cookie of its
//! HelloRetryRequest (32 random bytes) with the connection of the socket
//! the caller opened for this client, and this server relays it to the
//! client's address only: a second ClientHello that brings it back, from
//! that address, was sent by someone who received what was sent there.
//! [`DtlsClientFacing::is_address_validated`] holds once the back-end
//! server answered that second ClientHello with its ServerHello. Until
//! then the client is sent at most three times the bytes it sent (RFC 9147
//! §5.1); the back-end server's datagrams over that are dropped, and it
//! retransmits them later.
//!
//! Split mode over DTLS therefore requires the back-end server's cookie
//! exchange: a back-end server that answers the first inner ClientHello
//! with its ServerHello, or with a HelloRetryRequest without a cookie, ends
//! the forward with an `internal_error` alert to both sides, and
//! [`DtlsClientFacing::read_backend`] returns [`Error::General`]. The
//! 0-RTT that skips the cookie exchange
//! ([`dtls::Settings::with_early_data_without_cookie`]) cannot be used
//! through a client-facing server.
//!
//! A protocol error in the second ClientHello (a missing or changed ECH
//! extension, one that does not decrypt, or a malformed inner ClientHello)
//! is returned by [`DtlsClientFacing::read_client`] and reported to both sides
//! with an unprotected fatal alert, which the back-end server accepts
//! before it authenticated its peer and so releases its connection. An
//! unprotected fatal alert from either side during the hello exchange is
//! relayed and ends the forward too. Fragments of a second ClientHello
//! over [`DtlsClientFacingAcceptor::with_max_second_hello`] are dropped,
//! as anyone can forge them: such a ClientHello never completes, and the
//! forward ends when the caller drops it.
//!
//! The I/O adapters, `dtls::UdpServer::set_ech_split` (with `std`) and
//! `browntls_tokio::ech_split::dtls`, keep one socket toward the back-end
//! server per forward and bound the forwards with [`SplitLimits`]. A
//! caller of its own bounds how many forwards it keeps, how many of them
//! have not validated their address, and how long they live: each first
//! datagram with an offer that decrypts costs an HPKE decryption and a
//! forward before its address is checked, and the back-end server keeps a
//! connection for it ([`dtls::Accepted::EchRetry`]).
//!
//! # Migration
//!
//! Forwards are found by client address, and, with
//! [`DtlsClientFacingAcceptor::with_connection_id_routing`], by connection
//! ID too. The back-end servers then issue every connection ID (RFC 9146)
//! under a [`ConnectionIdRoutingKey`] they share with the client-facing
//! server ([`dtls::Settings::with_connection_id_routing`]): eight random
//! bytes, then the connection's route masked by a pseudorandom function of
//! them under the key. The client-facing server learns each forward's route
//! from the back-end ServerHello ([`DtlsClientFacing::connection_id_route`]),
//! and a DTLS 1.3 datagram from an address with no forward whose connection
//! ID names that route ([`DtlsClientFacingAcceptor::connection_id_route`])
//! belongs to it: the adapters give such a client address a path of its
//! own, with a socket of its own toward the back-end server, so that the
//! back-end server sees the client's move (RFC 9853) as a move between two
//! of the client-facing server's sockets and validates the new path with
//! its own return routability check. An observer sees unlinkable
//! connection IDs: without the key, the route is hidden. Anyone who saw
//! one can still copy it: the route only steers a datagram, which the
//! back-end server's record protection, replay window and path validation
//! judge. Paths per forward are bounded ([`SplitLimits::max_paths`]), one
//! that the back-end server does not answer ends, and new paths are rate
//! limited, per forward ([`SplitLimits::path_interval`]) and in all
//! ([`SplitLimits::max_new_paths_per_second`]).
//!
//! The client and the back-end server must both negotiate return
//! routability checks (RFC 9853): without them, the back-end server ignores
//! the new path. Every back-end server holding the key can read the route
//! of every other's connection IDs, so it is for back-end servers that
//! trust each other not to link each other's clients' moves. Each ID
//! carries the ID of the key it was issued under in the clear, so that the
//! client-facing server can hold several keys while the back-end servers
//! change keys ([rotation](ConnectionIdRoutingKey#rotation)). The ID
//! format is browntls's own.
//!
//! [`ServerConfig::ech`]: crate::ServerConfig::ech
//! [`SplitLimits`]: super::SplitLimits
//! [`dtls::Acceptor`]: crate::dtls::Acceptor
//! [`dtls::Accepted::EchRetry`]: crate::dtls::Accepted::EchRetry
//! [`dtls::Settings::with_connection_id_routing`]: crate::dtls::Settings::with_connection_id_routing
//! [`SplitLimits::max_paths`]: super::SplitLimits::max_paths
//! [`SplitLimits::path_interval`]: super::SplitLimits::path_interval
//! [`SplitLimits::max_new_paths_per_second`]: super::SplitLimits::max_new_paths_per_second
//! [`dtls::Settings::with_early_data_without_cookie`]: crate::dtls::Settings::with_early_data_without_cookie

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use self::records::{HelloFragment, Queue, Walked, alert_datagram, parse_hello};
use super::super::server::{
    Accepted, DtlsPrecheck, Fatal, Opened, check_outer_extensions, client_hello,
    dtls_outer_prechecks, open_first, open_retry,
};
use super::super::{EchServerConfig, EchStatus};
use crate::dtls::reassembly::{Fragment, Reassembler};
use crate::dtls::wire::{self, HANDSHAKE_HEADER_LEN, HandshakeHeader, PLAINTEXT_HEADER_LEN};
use crate::dtls::{
    ConnectionIdRoute, ConnectionIdRoutingKey, DEFAULT_MTU, MAX_MTU, MIN_MTU, RoutingKeys,
};
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::key_log::{KeyLog, NoKeyLog};
use crate::msgs::handshake::{
    HELLO_RETRY_REQUEST_RANDOM, HandshakeMessagePayload, HandshakePayload,
};
use crate::msgs::message::{MAX_PLAINTEXT_LEN, Message, MessagePayload};

#[cfg(feature = "std")]
mod backend_relay;
#[cfg(feature = "std")]
mod backend_relay_listener;
mod records;
mod tunnel;
mod tunnel_api;
mod tunnel_config;
mod tunnel_frame;

#[cfg(feature = "std")]
pub use backend_relay::BackendRelaySession;
#[cfg(feature = "std")]
pub use backend_relay_listener::BackendRelay;
pub use tunnel_api::{BackendTunnel, BackendTunnelAccepted, BackendTunnelAcceptor};
pub use tunnel_config::{BackendTunnelClientConfig, BackendTunnelServerConfig};

/// The default of [`DtlsClientFacingAcceptor::with_max_second_hello`].
const DEFAULT_MAX_SECOND_HELLO: usize = 16 * 1024;
/// The largest HelloRetryRequest or ServerHello of the back-end server
/// reassembled to classify it.
const MAX_BACKEND_HELLO: usize = 16 * 1024;
/// How often the inner ClientHello is forwarded again for a client's
/// retransmission of the same ClientHello.
const MAX_RESENDS: u8 = 16;
/// Collects the back-end ServerHello that names a forward's route: the
/// answer to the second ClientHello.
fn route_reassembler() -> Reassembler {
    let mut hello = Reassembler::new(MAX_BACKEND_HELLO, MAX_BACKEND_HELLO);
    hello.set_next_receive_seq(1);
    hello
}

/// RFC 9147 §5.1: what an unvalidated address may be sent, as a multiple
/// of what it sent.
const AMPLIFICATION: u64 = 3;
/// `legacy_version` and `random` of a ServerHello.
const VERSION_AND_RANDOM: usize = 2 + 32;
/// Classifies the first datagram of client addresses for the client-facing
/// server of ECH split mode over DTLS; see the [module documentation](self).
pub struct DtlsClientFacingAcceptor {
    config: Arc<EchServerConfig>,
    key_log: Arc<dyn KeyLog>,
    backend_mtu: usize,
    max_second_hello: usize,
    routing: RoutingKeys,
}

/// What [`DtlsClientFacingAcceptor::accept`] made of a datagram.
#[non_exhaustive]
#[derive(Debug)]
pub enum DtlsAccepted {
    /// Nothing was kept: give the datagram to a shared-mode
    /// [`dtls::Acceptor`](crate::dtls::Acceptor) with the same ECH keys.
    Local,
    /// A first ClientHello whose ECH offer decrypted: the forward to the
    /// back-end server named by [`DtlsClientFacing::server_name`], with the
    /// inner ClientHello waiting in
    /// [`DtlsClientFacing::take_for_backend`]. Keep it for the client's
    /// address.
    Forward(Box<DtlsClientFacing>),
}

impl DtlsClientFacingAcceptor {
    /// An acceptor decrypting with `config`'s keys (matched by
    /// configuration identifier unless
    /// [`EchServerConfig::with_trial_decryption`] is set, and with the
    /// outer server name checked if
    /// [`EchServerConfig::with_public_name_check`] is set), forwarding in
    /// datagrams of at most 1200 bytes, and accepting second ClientHellos
    /// of up to 16 KiB.
    pub fn new(config: Arc<EchServerConfig>) -> Self {
        Self {
            config,
            key_log: Arc::new(NoKeyLog),
            backend_mtu: DEFAULT_MTU,
            max_second_hello: DEFAULT_MAX_SECOND_HELLO,
            routing: RoutingKeys::default(),
        }
    }

    /// Finds forwards by the connection IDs of their back-end servers too
    /// (RFC 9146), with the `key` those servers issue them under
    /// ([`dtls::Settings::with_connection_id_routing`]), so that a client
    /// moving to another address (RFC 9853) keeps its forward: see
    /// [`Self::connection_id_route`] and
    /// [`DtlsClientFacing::connection_id_route`]. Without it a forward is
    /// found by its client's address only.
    ///
    /// Each call adds a key, replacing the one with the same
    /// [key ID](ConnectionIdRoutingKey::key_id): with several, each ID is
    /// read under the key its key ID names, which lets the back-end
    /// servers change keys ([rotation](ConnectionIdRoutingKey#rotation)).
    /// A forward keeps the keys of the acceptor that made it, so add a new
    /// key here at least [`SplitLimits::handshake_timeout`] before the
    /// back-end servers start issuing under it.
    ///
    /// [`dtls::Settings::with_connection_id_routing`]: crate::dtls::Settings::with_connection_id_routing
    /// [`SplitLimits::handshake_timeout`]: super::SplitLimits::handshake_timeout
    #[must_use]
    pub fn with_connection_id_routing(mut self, key: ConnectionIdRoutingKey) -> Self {
        self.routing.insert(key);
        self
    }

    /// Drops the routing key with `key_id`, if any (see
    /// [`Self::with_connection_id_routing`]): connection IDs carrying that
    /// key ID route nowhere any more, and forwards made from now on do not
    /// learn routes under it. Without any key left, forwards are found by
    /// their client's address only.
    #[must_use]
    pub fn without_connection_id_routing(mut self, key_id: u8) -> Self {
        self.routing.remove(key_id);
        self
    }

    /// The key IDs of the routing keys held, in order.
    pub fn connection_id_routing_key_ids(&self) -> impl Iterator<Item = u8> + '_ {
        self.routing.key_ids()
    }

    /// The route named by the connection ID of the first record of
    /// `datagram`, which arrived from an address with no forward, when it
    /// has a DTLS 1.3 unified header with one whose key ID names one of
    /// the keys of [`Self::with_connection_id_routing`]: the forward whose
    /// [`DtlsClientFacing::connection_id_route`] it is gets the datagram,
    /// on a path of its own (see the [module documentation](self)). Any
    /// such ID names some route, and anyone can copy one: a route is a
    /// hint, which only the back-end server's record protection and its
    /// return routability checks confirm.
    pub fn connection_id_route(&self, datagram: &[u8]) -> Option<ConnectionIdRoute> {
        self.routing.route_of_datagram(datagram)
    }

    /// Sends the ECH records of the key log (RFC 9850 §2.3) to `key_log`:
    /// for diagnosing test traffic only, never in production.
    ///
    /// Without this call nothing is logged. It has an effect only with the
    /// `key-log` feature, with HPKE suites of the built-in provider, and
    /// for a sink that takes the labels. `key_log` receives `ECH_SECRET`
    /// and `ECH_CONFIG` once for each first ClientHello handed to
    /// [`accept`](Self::accept) that becomes a
    /// [`DtlsAccepted::Forward`], identified by the outer ClientHello's
    /// random; nothing for a retransmission the forward answers itself, for
    /// a second ClientHello, for [`DtlsAccepted::Local`] or after an error.
    /// The records let a reader of a capture taken between the client and
    /// this server decrypt the inner ClientHello, which this server
    /// forwards in the clear; this server never has the connection's
    /// traffic secrets.
    #[must_use]
    pub fn with_key_log(mut self, key_log: Arc<dyn KeyLog>) -> Self {
        self.key_log = key_log;
        self
    }

    /// The largest datagram sent to the back-end server for an inner
    /// ClientHello (1200 bytes by default): its fragments are sized to fit.
    /// The first inner ClientHello may take a datagram as large as the
    /// client's that carried the outer one, since a back-end server behind
    /// a [`dtls::Acceptor`](crate::dtls::Acceptor) reads a first
    /// ClientHello only whole in one datagram; the inner ClientHello is not
    /// larger than the outer one. The back-end server's datagrams reach the
    /// client unchanged: its own MTU must suit the client's path.
    ///
    /// # Errors
    ///
    /// [`Error::General`] for less than 256 or more than 65,507 bytes.
    pub fn with_backend_mtu(mut self, mtu: usize) -> Result<Self, Error> {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(Error::General(String::from(
                "ECH client-facing server: backend MTU out of range",
            )));
        }
        self.backend_mtu = mtu;
        Ok(self)
    }

    /// The largest second ClientHello reassembled, in bytes of its body
    /// (16 KiB by default; more than 65,535 is never accepted). The
    /// fragments of a larger one are dropped.
    #[must_use]
    pub fn with_max_second_hello(mut self, max: usize) -> Self {
        self.max_second_hello = max;
        self
    }

    /// The ECH keys.
    pub fn config(&self) -> &Arc<EchServerConfig> {
        &self.config
    }

    /// Classifies `datagram`, the first one from a client address there
    /// is no forward for. Nothing is kept unless it returns
    /// [`DtlsAccepted::Forward`]: only a datagram holding a whole first
    /// ClientHello (`message_seq` 0, no cookie) whose ECH offer decrypts.
    ///
    /// # Errors
    ///
    /// A fatal protocol error in such a ClientHello: an ECH extension of
    /// type `inner`, a non-empty `legacy_cookie` next to an ECH extension
    /// (RFC 9147 §5.3), `ech_outer_extensions` in the outer ClientHello,
    /// an outer server name other than the public name when that is
    /// checked, or a malformed inner ClientHello. Nothing is to be sent:
    /// the client's address is not verified. Drop the datagram.
    pub fn accept(&self, datagram: &[u8]) -> Result<DtlsAccepted, Error> {
        let walked = Walked::new(datagram, true);
        if walked.fragments.is_empty() || walked.other_handshake {
            return Ok(DtlsAccepted::Local);
        }
        // A whole message within one datagram is no larger than it.
        let mut reassembler = Reassembler::new(datagram.len(), datagram.len());
        for f in &walked.fragments {
            if f.header.message_seq != 0
                || reassembler.push(&f.header, f.bytes, 0) != Fragment::Accepted
            {
                return Ok(DtlsAccepted::Local);
            }
        }
        let Some((_, bytes)) = reassembler.peek() else {
            return Ok(DtlsAccepted::Local);
        };
        let Ok(message) = parse_hello(bytes) else {
            return Ok(DtlsAccepted::Local);
        };
        let Some((ch, body)) = client_hello(&message) else {
            return Ok(DtlsAccepted::Local);
        };
        let opened = check_outer_extensions(ch)
            .and_then(|()| dtls_outer_prechecks(ch, false))
            .and_then(|precheck| match precheck {
                // A stateless cookie: the `dtls::Acceptor` checks it.
                DtlsPrecheck::Rejected => Ok(Opened::Rejected),
                // The one place this server writes ECH records, and only
                // for an offer it accepts (`open_first`).
                DtlsPrecheck::Open => {
                    open_first(&self.config, ch, body, message.version, &*self.key_log)
                }
            });
        let (accepted, inner) = match opened {
            Ok(Opened::Accepted(accepted, inner)) => (accepted, inner),
            Ok(Opened::NotOffered | Opened::Rejected) => return Ok(DtlsAccepted::Local),
            Err(Fatal(_, error)) => return Err(error),
        };
        let server_name = client_hello(&inner)
            .and_then(|(ch, _)| ch.sni())
            .map(|n| String::from(n.as_ref()));
        let first = &walked.fragments[0];
        let mut forward = DtlsClientFacing {
            stage: Stage::AwaitBackendHello,
            accepted: Some(accepted),
            server_name,
            version: first.version,
            backend_mtu: self.backend_mtu,
            max_second_hello: self.max_second_hello.min(usize::from(u16::MAX)),
            cache: Vec::new(),
            cache_seq: 0,
            resends: 0,
            backend_seq: 0,
            client_seq: 0,
            second: None,
            backend_hellos: Some(Reassembler::new(MAX_BACKEND_HELLO, MAX_BACKEND_HELLO)),
            validated: false,
            received: datagram.len() as u64,
            sent: 0,
            to_backend: Queue::default(),
            to_client: Queue::default(),
            error: None,
            routing: self.routing.clone(),
            route: None,
            route_hello: (!self.routing.is_empty()).then(route_reassembler),
        };
        let base = walked.fragments.iter().map(|f| f.record_seq).min();
        // The inner ClientHello fits where the outer one did.
        let mtu = forward.backend_mtu.max(datagram.len());
        forward.forward_hello(&inner, 0, base.unwrap_or(0), mtu);
        forward.pass_to_backend(datagram, &walked);
        Ok(DtlsAccepted::Forward(Box::new(forward)))
    }
}

impl fmt::Debug for DtlsClientFacingAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsClientFacingAcceptor")
            .field("backend_mtu", &self.backend_mtu)
            .field("max_second_hello", &self.max_second_hello)
            .field(
                "connection_id_routing_key_ids",
                &self.routing.key_ids().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// Where a forward stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The inner first ClientHello was forwarded.
    AwaitBackendHello,
    /// The back-end server's HelloRetryRequest was relayed: reassembling
    /// the second ClientHello.
    SecondHello,
    /// The inner second ClientHello was forwarded.
    AwaitServerHello,
    /// The back-end server's ServerHello came; the client has no
    /// handshake keys in use yet.
    Handshake,
    /// The client sends protected records: nothing is kept for a
    /// retransmission any more.
    Established,
    /// A fatal error ended the forward.
    Failed,
}

/// One client of the client-facing server of ECH split mode over DTLS,
/// forwarded to a back-end server; see the [module documentation](self).
///
/// Its `Debug` output tells whether there is a
/// [`server_name`](Self::server_name), not which: that name is what ECH
/// hides.
pub struct DtlsClientFacing {
    stage: Stage,
    /// The HPKE context for the second ClientHello, until it opened or the
    /// back-end server answered without a HelloRetryRequest.
    accepted: Option<Box<Accepted>>,
    server_name: Option<String>,
    /// The record version of the client's first ClientHello.
    version: ProtocolVersion,
    backend_mtu: usize,
    max_second_hello: usize,
    /// The datagrams of the inner ClientHello forwarded last, with
    /// `message_seq` `cache_seq`, for the client's retransmissions.
    cache: Vec<Vec<u8>>,
    cache_seq: u16,
    resends: u8,
    /// The record numbers of our next unprotected records to each side.
    backend_seq: u64,
    client_seq: u64,
    /// The second ClientHello being reassembled.
    second: Option<Reassembler>,
    /// The back-end server's hello messages being reassembled.
    backend_hellos: Option<Reassembler>,
    validated: bool,
    /// UDP payload bytes received from, and queued for, the client.
    received: u64,
    sent: u64,
    to_backend: Queue,
    to_client: Queue,
    error: Option<Error>,
    /// The keys of [`DtlsClientFacingAcceptor::with_connection_id_routing`].
    routing: RoutingKeys,
    /// The route of the back-end server's connection ID, from its
    /// ServerHello.
    route: Option<ConnectionIdRoute>,
    /// The ServerHello (`message_seq` 1) being reassembled for its
    /// connection ID, with a routing key, until the route is known or the
    /// forward relays.
    route_hello: Option<Reassembler>,
}

impl DtlsClientFacing {
    /// The inner ClientHello's server name: the back-end server to choose.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The route of the connection ID that the back-end server chose in its
    /// ServerHello (RFC 9146), with
    /// [`DtlsClientFacingAcceptor::with_connection_id_routing`], once that
    /// ServerHello came: every connection ID of that server for this
    /// client names it, under the same key. `None` without a key, before
    /// the ServerHello, or when the back-end server chose no connection ID
    /// of the length of routed ones.
    pub fn connection_id_route(&self) -> Option<ConnectionIdRoute> {
        self.route
    }

    /// [`EchStatus::Accepted`]: only an accepted offer is forwarded.
    pub fn ech_status(&self) -> EchStatus {
        EchStatus::Accepted
    }

    /// Processes a datagram received from the client.
    ///
    /// Datagrams that are not part of the handshake as this server sees it
    /// (unparsable records, forged or misplaced handshake fragments) are
    /// dropped without an error.
    ///
    /// # Errors
    ///
    /// A fatal error in the second ClientHello, whose alerts are then in
    /// [`take_for_client`](Self::take_for_client) and
    /// [`take_for_backend`](Self::take_for_backend); a fatal alert the
    /// client sent before its handshake keys, relayed to the back-end
    /// server ([`Error::AlertReceived`]). Every later call returns the
    /// same error: send what is queued, then drop the forward.
    pub fn read_client(&mut self, datagram: &[u8]) -> Result<(), Error> {
        self.check_failed()?;
        self.received = self.received.saturating_add(datagram.len() as u64);
        let walked = Walked::new(datagram, true);
        if self.stage == Stage::Handshake && walked.unified_epoch.is_some_and(|bits| bits != 1) {
            // The client has the back-end server's ServerHello and sends
            // under its handshake keys (epoch 2) or later ones: it
            // retransmits no ClientHello any more.
            self.stage = Stage::Established;
            self.cache = Vec::new();
            // The client has the whole ServerHello, which came through
            // `read_backend` first.
            self.route_hello = None;
        }
        let mut resend = false;
        let mut forwarded = false;
        if self.stage != Stage::Established {
            for f in &walked.fragments {
                if self.stage == Stage::SecondHello && f.header.message_seq == 1 {
                    forwarded |= self.collect_second(f)?;
                } else if f.header.message_seq == self.cache_seq
                    && f.header.fragment_offset == 0
                    && !forwarded
                {
                    // Once for each retransmitted flight, not for each of
                    // its datagrams.
                    resend = true;
                }
            }
        }
        if resend && !self.cache.is_empty() && self.resends < MAX_RESENDS {
            self.resends += 1;
            for datagram in &self.cache {
                self.to_backend.push(datagram.clone());
            }
        }
        self.pass_to_backend(datagram, &walked);
        match walked.fatal_alert {
            Some(alert) if self.stage != Stage::Established => {
                Err(self.end(Error::AlertReceived(alert)))
            }
            _ => Ok(()),
        }
    }

    /// Processes a datagram received from the back-end server.
    ///
    /// # Errors
    ///
    /// An earlier fatal error; an unprotected fatal alert from the
    /// back-end server, relayed to the client ([`Error::AlertReceived`]);
    /// [`Error::General`] when the back-end server answers the first
    /// ClientHello without the cookie exchange, which validates the
    /// client's address: its answer is not relayed, and an
    /// `internal_error` alert goes to both sides instead.
    pub fn read_backend(&mut self, datagram: &[u8]) -> Result<(), Error> {
        self.check_failed()?;
        if matches!(self.stage, Stage::Handshake | Stage::Established) {
            if self.route_hello.is_some() {
                for f in &Walked::new(datagram, false).fragments {
                    self.route_fragment(f);
                }
            }
            self.queue_for_client(datagram.to_vec());
            return Ok(());
        }
        let walked = Walked::new(datagram, false);
        if let Some(seq) = walked.max_plaintext_seq {
            self.client_seq = self.client_seq.max(seq.saturating_add(1));
        }
        for f in &walked.fragments {
            self.route_fragment(f);
            self.backend_fragment(f)?;
        }
        if let Some(kept) = walked.kept_datagram(datagram) {
            self.queue_for_client(kept);
        }
        match walked.fatal_alert {
            Some(alert) => Err(self.end(Error::AlertReceived(alert))),
            None => Ok(()),
        }
    }

    /// The next datagram to send to the back-end server.
    pub fn take_for_backend(&mut self) -> Option<Vec<u8>> {
        self.to_backend.pop()
    }

    /// The next datagram to send to the client.
    pub fn take_for_client(&mut self) -> Option<Vec<u8>> {
        self.to_client.pop()
    }

    /// Whether the back-end server's cookie validated the client's
    /// address: a HelloRetryRequest that carried a cookie was relayed and
    /// the back-end server answered the second ClientHello with its
    /// ServerHello. Until then the client is sent at most three times what
    /// it sent.
    pub fn is_address_validated(&self) -> bool {
        self.validated
    }

    /// Whether the forward only relays: the address is validated, and the
    /// client sends protected records, so nothing is inspected, kept or
    /// limited any more. From then on, once the queued datagrams are sent,
    /// the caller may copy datagrams between the client and the back-end
    /// server without this object.
    pub fn is_relaying(&self) -> bool {
        self.stage == Stage::Established
    }

    /// Whether a fatal error ended the forward; the queued datagrams (the
    /// alerts) are still to be sent.
    pub fn is_failed(&self) -> bool {
        self.stage == Stage::Failed
    }

    fn check_failed(&self) -> Result<(), Error> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// Ends the forward with `error`; returns it.
    fn end(&mut self, error: Error) -> Error {
        self.stage = Stage::Failed;
        self.accepted = None;
        self.cache = Vec::new();
        self.second = None;
        self.backend_hellos = None;
        self.route_hello = None;
        self.error = Some(error.clone());
        error
    }

    /// Ends the forward with a fatal alert to both sides.
    fn fail(&mut self, Fatal(alert, error): Fatal) -> Error {
        let client_seq = self.client_seq;
        let backend_seq = self.backend_seq;
        self.queue_for_client(alert_datagram(alert, client_seq));
        self.to_backend.push(alert_datagram(alert, backend_seq));
        self.end(error)
    }

    /// Queues a datagram for the client, unless it would take the bytes
    /// sent to an unvalidated address over the limit.
    fn queue_for_client(&mut self, datagram: Vec<u8>) {
        let len = datagram.len() as u64;
        if !self.validated
            && self.sent.saturating_add(len) > self.received.saturating_mul(AMPLIFICATION)
        {
            return;
        }
        if self.to_client.push(datagram) {
            self.sent = self.sent.saturating_add(len);
        }
    }

    /// Passes the client's records that are not ClientHello fragments to
    /// the back-end server, unmodified, in a datagram of their own.
    fn pass_to_backend(&mut self, datagram: &[u8], walked: &Walked<'_>) {
        if let Some(kept) = walked.kept_datagram(datagram) {
            self.to_backend.push(kept);
        }
    }

    /// Adds a fragment of the second ClientHello. True when it completed
    /// the message, whose inner ClientHello was then forwarded.
    /// A fragment of a message over `max_second_hello` is dropped by the
    /// reassembler, as one anyone could forge.
    fn collect_second(&mut self, f: &HelloFragment<'_>) -> Result<bool, Error> {
        let Some(second) = &mut self.second else {
            return Ok(false);
        };
        if second.push(&f.header, f.bytes, 0) != Fragment::Accepted {
            return Ok(false);
        }
        let Some((_, bytes)) = second.peek() else {
            return Ok(false);
        };
        let bytes = bytes.to_vec();
        self.second = None;
        self.second_hello(&bytes, f.record_seq)?;
        Ok(true)
    }

    /// Decrypts the complete second ClientHello `bytes` and forwards its
    /// inner ClientHello.
    fn second_hello(&mut self, bytes: &[u8], record_seq: u64) -> Result<(), Error> {
        let Some(mut accepted) = self.accepted.take() else {
            return Err(self.end(Error::General(String::from("no accepted ECH offer"))));
        };
        let inner = match parse_hello(bytes) {
            Ok(message) => match client_hello(&message) {
                Some((ch, body)) => check_outer_extensions(ch)
                    .and_then(|()| dtls_outer_prechecks(ch, true))
                    .and_then(|_| open_retry(&mut accepted, ch, body, message.version)),
                None => Err(Fatal(
                    AlertDescription::UnexpectedMessage,
                    InvalidMessage::InvalidContentType.into(),
                )),
            },
            Err(err) => Err(Fatal(AlertDescription::from(err), err.into())),
        };
        match inner {
            Ok(inner) => {
                self.forward_hello(&inner, 1, record_seq, self.backend_mtu);
                self.stage = Stage::AwaitServerHello;
                Ok(())
            }
            Err(fatal) => Err(self.fail(fatal)),
        }
    }

    /// Queues `inner` for the back-end server, as epoch-0 handshake
    /// fragments with `message_seq`, in records numbered from `first_seq`
    /// (or after those already written), each in a datagram of at most
    /// `mtu` bytes; and keeps the datagrams for retransmissions.
    fn forward_hello(&mut self, inner: &Message<'_>, message_seq: u16, first_seq: u64, mtu: usize) {
        let MessagePayload::Handshake { encoded, .. } = &inner.payload else {
            return;
        };
        let encoded = encoded.bytes();
        let body = encoded.get(4..).unwrap_or_default();
        // No record over 2^14 bytes, which the back-end server drops.
        let room = (mtu - PLAINTEXT_HEADER_LEN).min(MAX_PLAINTEXT_LEN) - HANDSHAKE_HEADER_LEN;
        let mut datagrams = Vec::new();
        let mut seq = first_seq.max(self.backend_seq).min(wire::MAX_SEQ);
        let mut offset = 0;
        loop {
            let chunk = &body[offset..body.len().min(offset + room)];
            let mut out =
                Vec::with_capacity(PLAINTEXT_HEADER_LEN + HANDSHAKE_HEADER_LEN + chunk.len());
            wire::put_plaintext_header(
                &mut out,
                ContentType::Handshake,
                self.version,
                0,
                seq,
                (HANDSHAKE_HEADER_LEN + chunk.len()) as u16,
            );
            let header = HandshakeHeader {
                typ: u8::from(HandshakeType::ClientHello),
                length: body.len() as u32,
                message_seq,
                fragment_offset: offset as u32,
                fragment_length: chunk.len() as u32,
            };
            out.extend_from_slice(&header.encode());
            out.extend_from_slice(chunk);
            datagrams.push(out);
            offset += chunk.len();
            seq = (seq + 1).min(wire::MAX_SEQ);
            if offset >= body.len() {
                break;
            }
        }
        self.backend_seq = self.backend_seq.max(seq);
        for datagram in &datagrams {
            self.to_backend.push(datagram.clone());
        }
        self.cache = datagrams;
        self.cache_seq = message_seq;
        self.resends = 0;
    }

    /// Adds a fragment of the back-end server's ServerHello, which answers
    /// the second ClientHello (`message_seq` 1), to learn the route of its
    /// connection ID.
    fn route_fragment(&mut self, f: &HelloFragment<'_>) {
        let Some(hello) = &mut self.route_hello else {
            return;
        };
        if f.header.message_seq != 1 || hello.push(&f.header, f.bytes, 0) != Fragment::Accepted {
            return;
        }
        let Some((_, bytes)) = hello.peek() else {
            return;
        };
        let route = parse_hello(bytes)
            .ok()
            .and_then(|m| match m.payload {
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(sh)),
                    ..
                } => sh.extensions.connection_id,
                _ => None,
            })
            .and_then(|id| self.routing.route_of(&id.0));
        if route.is_some() {
            self.route_hello = None;
            self.route = route;
        } else {
            // Something else, damaged or forged under that number: wait
            // for the real one (or the end of the hello exchange).
            self.route_hello = Some(route_reassembler());
        }
    }

    /// Classifies the back-end server's hello messages.
    fn backend_fragment(&mut self, f: &HelloFragment<'_>) -> Result<(), Error> {
        // A ServerHello is told apart by its random alone.
        if f.header.fragment_offset == 0
            && f.bytes.len() >= VERSION_AND_RANDOM
            && f.bytes[2..VERSION_AND_RANDOM] != HELLO_RETRY_REQUEST_RANDOM.0
        {
            return self.server_hello(f.header.message_seq);
        }
        let Some(hellos) = &mut self.backend_hellos else {
            return Ok(());
        };
        if hellos.push(&f.header, f.bytes, 0) == Fragment::Accepted {
            return self.drain_backend_hellos();
        }
        Ok(())
    }

    /// Classifies the back-end server's complete hello messages.
    fn drain_backend_hellos(&mut self) -> Result<(), Error> {
        loop {
            let Some(hellos) = &mut self.backend_hellos else {
                return Ok(());
            };
            let Some((_, bytes)) = hellos.peek() else {
                return Ok(());
            };
            let seq = hellos.next_receive_seq();
            let parsed = parse_hello(bytes).ok().map(|m| match m.payload {
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(hrr)),
                    ..
                } => Some(hrr.extensions.cookie.is_some()),
                _ => None,
            });
            hellos.pop();
            match parsed {
                Some(Some(cookie)) => self.hello_retry_request(seq, cookie)?,
                Some(None) => self.server_hello(seq)?,
                None => {}
            }
        }
    }

    /// The back-end server's HelloRetryRequest with `message_seq` `seq`,
    /// which carries a `cookie` or not.
    fn hello_retry_request(&mut self, seq: u16, cookie: bool) -> Result<(), Error> {
        if self.stage != Stage::AwaitBackendHello || seq != 0 {
            // A repetition, or a second one, which the client refuses.
            return Ok(());
        }
        if !cookie {
            return Err(self.without_cookie());
        }
        self.stage = Stage::SecondHello;
        let mut second = Reassembler::new(self.max_second_hello, self.max_second_hello);
        second.set_next_receive_seq(1);
        self.second = Some(second);
        Ok(())
    }

    /// The back-end server's ServerHello with `message_seq` `seq`.
    fn server_hello(&mut self, seq: u16) -> Result<(), Error> {
        match (self.stage, seq) {
            (Stage::AwaitBackendHello, 0) => return Err(self.without_cookie()),
            // The cookie of the HelloRetryRequest came back from the
            // client's address.
            (Stage::AwaitServerHello, 1) => self.validated = true,
            // A repetition, or one that answers nothing forwarded.
            _ => return Ok(()),
        }
        self.stage = Stage::Handshake;
        self.accepted = None;
        self.second = None;
        self.backend_hellos = None;
        Ok(())
    }

    /// Ends the forward of a back-end server that answered the first
    /// ClientHello without the cookie exchange: nothing would ever
    /// validate the client's address.
    fn without_cookie(&mut self) -> Error {
        self.fail(Fatal(
            AlertDescription::InternalError,
            Error::General(String::from(
                "ECH client-facing server: the back-end server answered without \
                 the cookie exchange that validates the client's address",
            )),
        ))
    }
}

impl fmt::Debug for DtlsClientFacing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DtlsClientFacing")
            .field("stage", &self.stage)
            .field("has_server_name", &self.server_name.is_some())
            .field("validated", &self.validated)
            .finish_non_exhaustive()
    }
}
