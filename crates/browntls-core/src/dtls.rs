//! DTLS over datagrams: DTLS 1.3 by default, with explicit DTLS 1.2
//! certificate handshakes when the `tls12` feature is enabled.
//!
//! [`Versions`] is an endpoint policy, intersected with the TLS config and
//! provider suites. Use the `new_with_versions` constructors to allow
//! both versions or only DTLS 1.2. Negotiation prefers 1.3 when both allow
//! it; retransmission never downgrades. DTLS 1.2 requires EMS, uses the
//! existing ECDHE AEAD suites and certificate authentication (including
//! mTLS). DTLS 1.2 resumption is separately enabled by
//! `ServerConfig::enable_dtls12_resumption` with `tls12`, using independent
//! client cache entries and `ServerConfig::dtls12_ticketer`.
//!
//! [`ClientConnection`] and [`ServerConnection`] are the low-level API: they
//! take and produce whole datagrams and leave the transport, and the
//! clock, to the caller. They run the shared handshake with the DTLS
//! record layer: records that carry their own epoch and sequence number,
//! encrypted record numbers, a replay window per epoch, handshake messages
//! that are fragmented, reordered and retransmitted, and acknowledgements.
//!
//! With `std`, [`UdpClient`] and [`UdpServer`] are the high-level API: they
//! drive those connections over a `std::net::UdpSocket`, blocking, with
//! the clock and the retransmissions taken care of. A [`UdpServer`] serves
//! many clients on one socket and keeps no state for a client before it
//! returns the cookie.
//!
//! A server answers a ClientHello without a cookie with a HelloRetryRequest
//! carrying one, bound to the client's address (RFC 9147 §5.1), unless the
//! cookie exchange is turned off. DTLS 1.3 supports post-handshake client
//! authentication (RFC 9147 §5.8.4), Encrypted Client Hello (RFC 9849) in
//! shared mode and in split mode (a back-end server with
//! [`ServerConfig::ech_backend`](crate::ServerConfig::ech_backend), behind
//! the sans-I/O client-facing server
//! [`ech::split::DtlsClientFacing`](crate::ech::split::DtlsClientFacing))
//! and 0-RTT with tickets (epoch 1, RFC 9147 §5.6, §6.1:
//! [`ClientConnection::send_early_data`], [`Received::early_data`]). A
//! server that accepts an ECH offer and asks for a cookie keeps the
//! connection that sent its HelloRetryRequest, which holds the HPKE
//! context ([`Accepted::EchRetry`]), as does a back-end server for an inner
//! ClientHello; [`UdpServer`] keeps those under a
//! separate small bound ([`UdpServer::set_max_ech_retries`]). A server that
//! requires cookies answers 0-RTT without one only when
//! [`Settings::with_early_data_without_cookie`] allows it, for a single-use
//! ticket issued to the same address, and then limits what it sends until
//! that address is validated (§5.1); with it, [`UdpServer`] reports the
//! early data as [`ServerEvent::EarlyData`], and [`UdpClient::send_early_data`]
//! sends it.
//! [`Settings::with_config_resolver`] lets a server choose its configuration
//! from the ClientHello ([`ResolvesServerConfig`]), through [`Acceptor`],
//! [`ServerConnection`] and the UDP servers alike.
//! Connection IDs are opt-in through [`Settings::with_connection_ids`].
//! [`Settings::with_return_routability_checks`] also enables RFC 9853 RRC.
//! The caller owns path validation, send allowances and routing; this engine
//! never changes a transport address or sends a validation action itself.
//! DTLS-SRTP (RFC 5764) is opt-in through [`Settings::with_srtp`]; after
//! the handshake, [`ConnectionCommon::srtp_keying_material`] exports the
//! SRTP master keys.
//!
//! Internally: records and their headers are in `wire`, record protection
//! in `keys`, replay windows in `replay`, handshake reassembly in
//! `reassembly`, epochs and incoming records in `state`, flights,
//! acknowledgements and timers in `flight`, and 0-RTT with the
//! amplification limit in `early_data`.

mod acceptor;
pub(crate) mod cid;
mod config_resolver;
mod connection;
mod early_data;
mod flight;
mod heartbeat;
mod integrity;
mod keys;
mod output_limit;
mod pmtu;
mod post_handshake;
pub(crate) mod reassembly;
mod replay;
mod resumption;
pub mod rrc;
pub(crate) mod rrc_engine;
mod send;
pub(crate) mod srtp;
mod state;
#[cfg(feature = "std")]
pub(crate) mod udp;
#[cfg(feature = "tls12")]
mod v12;
mod versions;
pub(crate) mod wire;
#[cfg(feature = "tls12")]
pub(crate) use v12::{canonical as canonical12, retry_client_hello};
pub use versions::Versions;

pub use acceptor::{Accepted, Acceptor};
pub(crate) use cid::RoutingKeys;
pub use cid::{
    AuthenticatedRecord, ConnectionIdPolicy, ConnectionIdRoute, ConnectionIdRoutingKey,
    ConnectionIdUsage, MAX_CONNECTION_IDS,
};
pub use config_resolver::ResolvesServerConfig;
pub use connection::{ClientConnection, ConnectionCommon, Received, ServerConnection};
pub(crate) use flight::MAX_TICKETS;
pub(crate) use heartbeat::HeartbeatOutput;
pub use resumption::ResumableSession;
pub use srtp::{SrtpKeyingMaterial, SrtpProtectionProfile, SrtpSettings};
pub use state::Settings;
pub(crate) use state::{DEFAULT_MTU, Dtls, MAX_MTU, MIN_MTU};
#[cfg(feature = "std")]
pub use udp::{
    CidDemux, ServerEvent, SplitRoute, UdpClient, UdpPathValidation, UdpServer, is_datagram_too_big,
};

/// How many HelloVerifyRequests a DTLS 1.2 client answers with a new
/// ClientHello in one handshake (RFC 6347 §4.2.1); one more fails the
/// handshake. A server challenges again only when the cookie it issued no
/// longer verifies (its cookie key rotated, the cookie outlived its
/// lifetime, or the client's address changed), which happens at most once
/// or twice in a handshake. The bound keeps a server, or anyone forging
/// HelloVerifyRequests, from keeping the client in the hello exchange
/// forever. The stateless acceptor checks HelloVerifyRequest cookies up to
/// the same `message_seq`.
pub(crate) const MAX_HELLO_VERIFY_REQUESTS: u16 = 4;

/// The `HKDF-Expand-Label` prefix of DTLS 1.3 (RFC 9147 §5.9). It has no
/// trailing space, unlike that of TLS 1.3.
pub(crate) const LABEL_PREFIX: &[u8] = b"dtls13";
