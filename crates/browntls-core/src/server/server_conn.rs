//! Server configuration and connections.

pub(crate) mod accept;
#[cfg(feature = "std")]
mod buffered;
mod client_hello;
mod construct;
mod early_data;
mod resolve_config;
mod unbuffered;
mod unbuffered_acceptor;

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use browntls_pki::{DnsName, UnixTime};

#[cfg(feature = "std")]
pub use buffered::{Accepted, AcceptedAlert, Acceptor, ReadEarlyData, ServerConnection};
pub use client_hello::ClientHello;
pub use unbuffered::UnbufferedServerConnection;
pub use unbuffered_acceptor::{
    UnbufferedAcceptStatus, UnbufferedAccepted, UnbufferedAcceptedAlert, UnbufferedAcceptor,
};

use self::early_data::EarlyDataState;
use crate::builder::{ConfigBuilder, WantsVersions};
use crate::common_state::CommonState;
use crate::compress;
use crate::conn::SideData;
use crate::crypto::{CryptoProvider, SupportedKxGroup};
use crate::delegated_credential::DelegatedCredential;
use crate::enums::{AlertDescription, CipherSuite, ProtocolVersion};
use crate::error::Error;
use crate::key_log::KeyLog;
use crate::sign::CertifiedKey;
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::time_provider::TimeProvider;
use crate::verify::ClientCertVerifier;
use crate::versions::EnabledVersions;

/// Stores server-side session state, keyed by session ID or ticket identifier.
pub trait StoresServerSessions: fmt::Debug + Send + Sync {
    /// Stores `value` under `key`; returns whether it was stored.
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool;

    /// Fetches the value under `key`, leaving it in place.
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;

    /// Reads the protocol version without consuming the stored session.
    ///
    /// RFC 9973 can call this once per distinct offered PSK identity, up to
    /// the server's limit of 16 per ClientHello. The default fetches the value
    /// using [`Self::get`]. Stores can override this method to read version
    /// metadata without fetching the full value.
    fn session_version(&self, key: &[u8]) -> Option<ProtocolVersion> {
        let mut value = self.get(key)?;
        let version = crate::msgs::persist::ServerSessionValue::encoded_version(&value);
        crate::crypto::zeroize_vec(&mut value);
        version
    }

    /// Atomically fetches and removes the value under `key`.
    ///
    /// At most one concurrent taker may receive a stored TLS 1.3 ticket.
    /// This is required for single-use ticket early data.
    fn take(&self, key: &[u8]) -> Option<Vec<u8>>;

    /// Whether `put` can ever succeed.
    fn can_cache(&self) -> bool;
}

/// Encrypts session state into tickets the client holds (RFC 5077,
/// RFC 8446 §4.6.1).
pub trait ProducesTickets: fmt::Debug + Send + Sync {
    /// Whether tickets are issued at all.
    fn enabled(&self) -> bool;

    /// How long tickets are valid, in seconds.
    fn lifetime(&self) -> u32;

    /// Encrypts and authenticates `plain`.
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>>;

    /// Decrypts `cipher`, returning `None` if it is not authentic.
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>>;
}

/// Chooses the server certificate for a connection.
pub trait ResolvesServerCert: fmt::Debug + Send + Sync {
    /// Picks a certificate for `client_hello`, or `None` to abort.
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>>;

    /// Whether the resolver only yields raw public keys (RFC 7250).
    fn only_raw_public_keys(&self) -> bool {
        false
    }
}

/// Configuration shared by all connections a server accepts.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Prefer the server's suite order over the client's.
    pub ignore_client_order: bool,

    /// The maximum record size including header; `None` means the protocol
    /// maximum.
    pub max_fragment_size: Option<usize>,

    /// Where session state is cached.
    pub session_storage: Arc<dyn StoresServerSessions>,

    /// How tickets are produced; disabled by default.
    pub ticketer: Arc<dyn ProducesTickets>,

    /// DTLS 1.2 RFC 5077 tickets, disabled by default. Configure a producer
    /// with independent keys from `ticketer` and `hello_retry_cookies`.
    /// Also call [`Self::enable_dtls12_resumption`] after selecting policy.
    #[cfg(feature = "tls12")]
    pub dtls12_ticketer: Arc<dyn ProducesTickets>,

    #[cfg(feature = "tls12")]
    pub(crate) dtls12_resumption_context: Option<Arc<super::tls12::resumption::Context>>,

    /// Chooses the server certificate.
    pub cert_resolver: Arc<dyn ResolvesServerCert>,

    /// ALPN protocols supported, in preference order.
    pub alpn_protocols: Vec<Vec<u8>>,

    /// Where session secrets are logged (debugging only).
    pub key_log: Arc<dyn KeyLog>,

    /// Whether `dangerous_extract_secrets` is allowed.
    pub enable_secret_extraction: bool,

    /// How much 0-RTT data to accept under resumption; zero disables it.
    /// External PSKs use their own limit, expiry, and
    /// [`Self::external_psk_replay_policy`].
    ///
    /// It also bounds the rejected 0-RTT records skipped during the
    /// handshake: their plaintext, and their number, since each costs at
    /// least one byte. With zero, early data that is offered anyway is
    /// skipped up to 16384 bytes. When the server decrypts with an external
    /// PSK's handshake key, that PSK's own limit applies if larger.
    pub max_early_data_size: u32,

    /// Whether to send application data before the client's Finished.
    pub send_half_rtt_data: bool,

    /// How many TLS 1.3 tickets to send after a handshake.
    ///
    /// A DTLS 1.3 server retains each ticket until the client acknowledges
    /// it, so it sends at most 56 and only as many as fit its retained
    /// handshake output with room left for later messages (see
    /// [`crate::dtls::Settings::with_max_retained_handshake_bytes`]); larger
    /// values send fewer tickets rather than failing the connection. When
    /// the client offered post-handshake authentication, that room includes
    /// the CertificateRequest the server would send for it, with the client
    /// certificate verifier's root hints as they are when the tickets are
    /// issued.
    pub send_tls13_tickets: usize,

    /// Accept experimental Extended Key Update over QUIC. Off by default.
    /// Uses a provisional flag and handshake message number. The handshake
    /// can succeed without negotiation. Enabling this disables ticket
    /// resumption, ticket issuance and 0-RTT over QUIC even on fallback.
    /// External PSKs remain available.
    #[cfg(feature = "quic-extended-key-update")]
    pub extended_key_update: bool,

    /// Whether TLS 1.3 and DTLS 1.3 client authentication is left out of
    /// the handshake when the client offered `post_handshake_auth`, for the
    /// application to request later with
    /// [`ServerConnection::request_client_auth`] (RFC 9846 §4.7.2) or its
    /// DTLS counterpart (RFC 9147 §5.8.4). Off by default. A configuration
    /// shared by TLS and DTLS servers defers client authentication on
    /// both.
    ///
    /// A client that did not offer `post_handshake_auth`, and every TLS 1.2
    /// client, is still asked during the handshake when the client
    /// certificate verifier offers client authentication. With this on,
    /// such a handshake completes without a client certificate even if the
    /// verifier makes it mandatory: the application must request one and
    /// check [`ServerConnection::post_handshake_auth_status`] before it
    /// trusts the client. RFC 8740 forbids post-handshake authentication
    /// over HTTP/2; the library leaves that decision to the application.
    pub request_client_auth_after_handshake: bool,

    /// Whether to accept a TLS 1.3 client authenticating with a delegated
    /// credential (RFC 9345 §4.1.2). Off by default. With it on, every
    /// CertificateRequest, in the handshake and after it, carries a
    /// `delegated_credential` extension listing the client certificate
    /// verifier's TLS 1.3 schemes other than `rsa_pss_rsae_*`.
    ///
    /// The client's certificate chain is verified as usual; then the
    /// credential is validated and CertificateVerify is checked with its
    /// key, through
    /// [`ClientCertVerifier::verify_tls13_signature_with_delegated_key`].
    /// Never with raw public keys (RFC 7250). See
    /// [`ServerConnection::client_delegated_credential`].
    pub enable_delegated_credentials: bool,

    /// Seals the cookie sent in TLS 1.3 HelloRetryRequests (RFC 9846
    /// §4.3.2), which makes the retry stateless; `None` (the default) sends
    /// no cookie.
    ///
    /// The cookie carries, encrypted and authenticated, the hash of the
    /// first ClientHello and the parameters the HelloRetryRequest chose, so
    /// a fresh [`ServerConnection`] (or [`Acceptor`]) whose first message is
    /// the second ClientHello can complete the handshake without the state
    /// of the connection that sent the HelloRetryRequest. Use a dedicated
    /// sealer with its own key, never the [`Self::ticketer`] instance: the
    /// plaintext is domain-separated from tickets, but a separate key keeps
    /// the two kinds of token apart outright. Creating a connection with
    /// the very same `Arc` here and in [`Self::ticketer`] fails; a
    /// separate sealer that shares the ticketer's key cannot be detected.
    /// A cookie is accepted for 60 seconds and only while the sealer still
    /// holds its key.
    pub hello_retry_cookies: Option<Arc<dyn ProducesTickets>>,

    /// Whether TLS 1.2 clients must support the extended master secret
    /// (RFC 7627).
    pub require_ems: bool,

    /// Whether a TLS 1.2 CBC cipher suite may be selected for a client that
    /// did not offer the `encrypt_then_mac` extension (RFC 7366). Off by
    /// default (RFC 9325 §4.2); such a client then gets an AEAD suite or no
    /// connection. Irrelevant unless the provider offers a CBC suite.
    pub allow_mac_then_encrypt: bool,

    /// The clock.
    pub time_provider: Arc<dyn TimeProvider>,

    /// Compressors for our certificate (RFC 8879), in preference order.
    pub cert_compressors: Vec<&'static dyn compress::CertCompressor>,

    /// Cache of compressed certificate messages.
    pub cert_compression_cache: Arc<compress::CompressionCache>,

    /// Decompressors for client certificates (RFC 8879).
    pub cert_decompressors: Vec<&'static dyn compress::CertDecompressor>,

    /// Encrypted Client Hello keys (RFC 9849); `None` (the default)
    /// ignores ECH. The certificate resolver must also hold a certificate
    /// for each key's public name, so clients can authenticate a rejection.
    pub ech: Option<Arc<crate::ech::EchServerConfig>>,
    /// Act as the back-end server of an ECH split-mode deployment
    /// (RFC 9849 §7.2): a client-facing server
    /// ([`ech::split::ClientFacing`](crate::ech::split::ClientFacing))
    /// decrypts the ClientHello and forwards the inner one, which carries
    /// an `inner` ECH extension; this server then confirms acceptance in
    /// its ServerHello (and HelloRetryRequest). An `outer` ECH extension is
    /// refused with `illegal_parameter` (§7), as is an inner ClientHello
    /// that offers TLS 1.2 or below. A ClientHello without ECH is served as
    /// usual. Defaults to `false`; cannot be combined with
    /// [`ech`](Self::ech), which makes the server decrypt itself (shared
    /// mode).
    ///
    /// Over DTLS 1.3 the client-facing server is a
    /// [`DtlsClientFacing`](crate::ech::split::DtlsClientFacing), and the
    /// confirmations use the DTLS 1.3 label. The cookie exchange is
    /// required: a HelloRetryRequest for an inner ClientHello stays
    /// stateful (32 random bytes kept with the connection, as
    /// [`dtls::Accepted::EchRetry`](crate::dtls::Accepted::EchRetry)), and
    /// its cookie, which the client-facing server relays only to the
    /// address it opened this server's socket for, is what validates the
    /// client's address there. A back-end server that answers the first
    /// inner ClientHello without a cookie makes the client-facing server
    /// end the forward, so the 0-RTT that skips the cookie exchange
    /// (`with_early_data_without_cookie` of
    /// [`dtls::Settings`](crate::dtls::Settings)) cannot be used through
    /// it. A second ClientHello with a stateless cookie and an inner ECH
    /// extension is refused. Each forwarded client is such an ECH retry:
    /// size [`UdpServer::set_max_ech_retries`] to the client-facing
    /// server's forwards, and keep the back-end server reachable from the
    /// client-facing server only.
    ///
    /// Over QUIC the client-facing server is a QUIC proxy driving a
    /// [`QuicClientFacing`](crate::ech::split::QuicClientFacing); this
    /// server receives the inner ClientHello in Initial packets, and its
    /// HelloRetryRequest for one stays stateful.
    ///
    /// [`UdpServer::set_max_ech_retries`]: crate::dtls::UdpServer::set_max_ech_retries
    pub ech_backend: bool,
    /// The largest `uncompressed_length` accepted in a peer's
    /// `CompressedCertificate` (RFC 8879 §4), in bytes. Defaults to
    /// [`compress::MAX_DECOMPRESSED_CERTIFICATE_SIZE`] (65,535 bytes), which
    /// also applies to larger values: a message declaring more than that does
    /// not parse and ends the connection with `decode_error`. A message
    /// declaring more than this limit is refused with `bad_certificate`
    /// before anything is decompressed. Zero turns reception off: the
    /// `compress_certificate` extension is then not sent, whatever
    /// `cert_decompressors` holds.
    pub cert_decompression_limit: usize,

    /// Window and history policy for the built-in Zstandard certificate
    /// decompressor, independent of the expanded Certificate body limit.
    #[cfg(feature = "zstd")]
    pub cert_zstd_decompression_limits: compress::ZstdDecompressionLimits,

    /// The `record_size_limit` to answer a client's with (RFC 8449): the
    /// largest record plaintext we accept, counting the content type in TLS
    /// 1.3. `None` ignores the client's extension, so its limit is not
    /// respected either. A value above the protocol maximum (2^14 + 1 for
    /// TLS 1.3, 2^14 for TLS 1.2) is lowered to it; a value below 64 makes
    /// connection creation fail with [`Error::BadRecordSizeLimit`].
    ///
    /// Defaults to `Some(16385)`: no restriction of our own, but a client
    /// that announces a smaller limit has its limit respected. Records we
    /// send are limited by the client's limit and by `max_fragment_size`,
    /// whichever is smaller.
    pub record_size_limit: Option<u16>,

    /// External session and identity binding (RFC 8844): our values to
    /// answer a client's `external_id_hash` and `external_session_id` with,
    /// and the client's values to expect. `None` (the default) ignores both
    /// extensions. The values belong to one connection: clone the
    /// configuration per connection, or choose it from the ClientHello
    /// with an acceptor.
    ///
    /// With a binding the connection accepts no ticket or session ID and
    /// issues none (RFC 8844 §5: nothing of one TLS connection is used in
    /// another, even of the same signaling session); every handshake is a
    /// full one. [`Self::external_psks`] are still accepted. See
    /// [`crate::external_binding`].
    pub external_binding: Option<crate::external_binding::ExternalBinding>,

    /// The Heartbeat extension (RFC 6520) to answer a client's with: the
    /// mode we advertise. `None` (the default) ignores the client's
    /// extension, and heartbeat records are refused as before. Never
    /// answered over QUIC. See [`crate::heartbeat`].
    pub heartbeat: Option<crate::heartbeat::HeartbeatMode>,
    /// Which TLS 1.2 messages are replaced by their fingerprint when the
    /// client offers it with RFC 7924 `cached_info`; none by default. See
    /// [`crate::cached_info`].
    pub cached_info: crate::cached_info::ServerCachedInfoPolicy,

    /// Whether to send GREASE values (RFC 8701 §4.1) in the two TLS 1.3
    /// messages whose extension points a server offers. A
    /// CertificateRequest, during the handshake or after it, then lists a
    /// GREASE signature scheme first in `signature_algorithms` and carries
    /// two GREASE extensions (an empty one first, a one-byte one last); a
    /// NewSessionTicket carries the same two extensions. The values are
    /// random per message. TLS 1.2 messages carry none.
    ///
    /// Off by default, like [`ClientConfig::enable_grease`]: a client
    /// that mishandles unknown values would fail client authentication or
    /// lose its tickets.
    ///
    /// [`ClientConfig::enable_grease`]: crate::ClientConfig::enable_grease
    pub enable_grease: bool,

    /// SRP authentication (RFC 5054); `None` (the default) never selects an
    /// SRP cipher suite. With a configuration, a TLS 1.2 client that sends
    /// the `srp` extension can be authenticated by its password when an
    /// SRP suite of the provider is selected; plain SRP suites need no
    /// certificate. See [`crate::srp`].
    #[cfg(all(feature = "tls12", feature = "native"))]
    pub srp: Option<crate::srp::SrpServerConfig>,

    /// TLS-PWD authentication (RFC 8492); `None` (the default) never
    /// selects a TLS-PWD cipher suite. With a configuration, a TLS 1.2
    /// client that names itself with `pwd_clear` or `pwd_protect` is
    /// authenticated by its password, without a certificate, when a
    /// TLS-PWD suite of the provider is selected. See [`crate::pwd`].
    #[cfg(all(feature = "tls12", feature = "native"))]
    pub pwd: Option<crate::pwd::PwdServerConfig>,

    pub(super) versions: EnabledVersions,
    pub(crate) verifier: Arc<dyn ClientCertVerifier>,
    pub(super) provider: Arc<CryptoProvider>,

    /// Finds the external PSKs (RFC 9846 §4.3.11) clients may offer; `None`
    /// (the default) accepts none. See [`crate::psk`].
    ///
    /// An ordinary TLS 1.3 external-PSK handshake can proceed when
    /// [`Self::cert_resolver`] returns no certificate.
    pub external_psks: Option<Arc<dyn crate::psk::ResolvesExternalPsk>>,

    /// Finds the TLS 1.2 pre-shared keys (RFC 4279) of the PSK cipher
    /// suites; `None` (the default) selects no PSK suite. Such a handshake
    /// needs no certificate. See [`crate::psk::tls12`].
    #[cfg(feature = "tls12")]
    pub tls12_psks: Option<Arc<dyn crate::psk::ResolvesServerTls12Psk>>,

    /// Atomically authorizes external-PSK 0-RTT. Without this policy, the
    /// server declines such early data. Ticket 0-RTT uses session storage.
    pub external_psk_replay_policy: Option<Arc<dyn crate::psk::ExternalPskReplayPolicy>>,

    /// Whether to authenticate with our certificate as well when the
    /// client asks for it with `tls_cert_with_extern_psk` (RFC 9973) and an
    /// external PSK is selected. Off by default.
    pub cert_with_extern_psk: bool,

    /// Require a fresh RFC 9973 handshake on every connection.
    ///
    /// This implies [`Self::cert_with_extern_psk`] and requires a usable
    /// server credential and an external PSK. Client authentication follows
    /// the configured client verifier. The server issues no tickets under
    /// this policy. Off by default.
    pub require_cert_with_extern_psk: bool,

    /// Whether to refuse a client that does not authenticate through one of
    /// [`Self::external_psks`]: the handshake fails unless an external PSK
    /// is selected, or a ticket issued on a connection that used one (and
    /// whose key [`Self::external_psks`] still resolves) is resumed. Other
    /// tickets are passed over, and TLS 1.2 is refused unless a PSK suite
    /// is selected with [`Self::tls12_psks`]: the server then chooses
    /// among the PSK suites alone. Off by default.
    ///
    /// Useful for a server that has a certificate as well as external PSKs
    /// but must serve only clients holding a PSK; without it, check
    /// [`CommonState::external_psk_identity`](crate::CommonState::external_psk_identity)
    /// once the handshake completes.
    pub require_external_psk: bool,

    /// Whether to tell a client that the server does not know the PSK
    /// identity it offered. Off by default: the server hides it, so that a
    /// client cannot probe which identities exist.
    ///
    /// - TLS 1.2 PSK suites ([`Self::tls12_psks`]): hidden, an identity
    ///   the resolver does not know (or refuses for the server name, or
    ///   whose key is too short for the suite) is handled "as if the PSK
    ///   identity existed but the key was incorrect" (RFC 4279 §2): the
    ///   server carries on with a random key and the client's Finished
    ///   fails exactly as under a wrong key (`bad_record_mac`; over DTLS
    ///   the record is dropped). Revealed, the server aborts at once with
    ///   `unknown_psk_identity` (or `insufficient_security` for a short
    ///   key).
    /// - TLS 1.3 external PSKs ([`Self::external_psks`]): a server that
    ///   needs a PSK (without a certificate, or under
    ///   [`Self::require_external_psk`] or
    ///   [`Self::require_cert_with_extern_psk`]) and selects none of those
    ///   the client offered (unknown identities, unusable keys, tickets it
    ///   will not resume) aborts, when hidden, with the alert of a wrong
    ///   key's binder, `decrypt_error` (`illegal_parameter` with an RFC
    ///   9973 offer), and when revealed with `unknown_psk_identity` (RFC
    ///   9846 §6.2 allows either). On a first ClientHello it would answer
    ///   with a HelloRetryRequest, whose suite was chosen to suit the first
    ///   offered PSK it knows, such a server runs PSK selection first (DTLS
    ///   1.3: before the cookie exchange), so that the retry does not tell
    ///   them apart either; a client that holds a key is unaffected. This
    ///   hides identities from clients that hold no key or ticket: one that
    ///   holds one can list a guess before it, which is passed over if
    ///   unknown but fails its binder if known.
    ///   A server that can fall back to its certificate ignores unknown
    ///   identities either way (RFC 9846 §4.3.11), while a known identity
    ///   with a wrong binder aborts the handshake: such a server cannot
    ///   hide which identities exist.
    ///
    /// Hiding covers what the server sends, not how long it takes: make
    /// [`Self::tls12_psks`] and [`Self::external_psks`] take the same time
    /// whether or not an identity exists.
    pub reveal_unknown_psk_identities: bool,

    /// Whether, and under which rules, a TLS 1.2 client may send URLs of its
    /// certificate chain instead of the chain (RFC 6066 §5,
    /// `client_certificate_url`). `None` (the default) never acknowledges
    /// the extension.
    ///
    /// The library never fetches a URL: the handshake pauses and the
    /// application authorizes and performs each fetch (server-side request
    /// forgery, RFC 6066 §11.3). See [`crate::certificate_url`]. Zero limits
    /// or no valid scheme make connection creation fail.
    pub client_certificate_url: Option<crate::certificate_url::ClientCertificateUrlPolicy>,

    /// Whether to answer a TLS 1.2 (or DTLS 1.2) client's
    /// `status_request_v2` extension (RFC 6961). Off by default: the
    /// extension is then ignored, as before, and only `status_request`
    /// (RFC 6066 §8) is answered.
    ///
    /// When on, a full handshake whose client offered the extension
    /// answers the first of the client's status types the certificate has
    /// responses for: `ocsp_multi` with the responses of
    /// [`CertifiedKey::ocsp_for`](crate::sign::CertifiedKey::ocsp_for) for
    /// each certificate of the chain (set with
    /// [`CertifiedKey::set_ocsp_for`](crate::sign::CertifiedKey::set_ocsp_for)),
    /// or `ocsp` with the end entity's. Then `status_request_v2`, not
    /// `status_request`, is acknowledged. With no response to send, or for
    /// a raw public key (RFC 7250), `status_request` is answered as when
    /// off. A malformed `status_request_v2` is refused with `decode_error`.
    /// Resumed handshakes send no certificate and answer neither.
    pub enable_status_request_v2: bool,
    /// Whether to accept a client's user mapping hint (RFC 4681,
    /// `user_mapping`). Off by default.
    ///
    /// When on, a full TLS 1.2 handshake over a stream that sends a
    /// CertificateRequest answers a client's `user_mapping` offer of the
    /// `upn_domain_hint` type, and the client may then send a
    /// [`UpnDomainHint`](crate::supplemental::UpnDomainHint), reported by
    /// [`ServerConnection::user_mapping_hint`](crate::ServerConnection::user_mapping_hint).
    /// Such a session is not resumable. The hint is unauthenticated (RFC
    /// 4681 §5): authenticate the user by the certificate alone.
    pub accept_user_mapping: bool,

    /// Authorization data to send TLS 1.2 clients and formats to take from
    /// them (RFC 5878, `client_authz` and `server_authz`). The default
    /// sends and takes nothing, and answers neither extension.
    ///
    /// In a full TLS 1.2 handshake over a stream, the server answers the
    /// formats of a client's `client_authz` it accepts, and then requires
    /// authorization data of them from the client (`bad_certificate`
    /// without any, RFC 5878 §4), reported by
    /// [`ServerConnection::peer_authorization_data`](crate::ServerConnection::peer_authorization_data);
    /// and the formats of its `server_authz` it provides, whose entries it
    /// sends directly after its ServerHello, before any authentication
    /// (RFC 5878 §6). Such a session is not resumable.
    pub authz: crate::supplemental::AuthzConfig,

    /// OpenPGP certificates for TLS 1.2 (RFC 6091, `cert_type`). `None`
    /// (the default) ignores the extension, as an X.509-only server may
    /// (§3.2). See [`crate::openpgp`].
    #[cfg(feature = "openpgp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "openpgp")))]
    pub openpgp: Option<Arc<crate::openpgp::OpenPgpServerConfig>>,
}

impl ServerConfig {
    /// Starts a builder with the process-default provider and the default
    /// versions ([`DEFAULT_VERSIONS`](crate::DEFAULT_VERSIONS): TLS 1.3).
    #[cfg(feature = "std")]
    pub fn builder() -> ConfigBuilder<Self, crate::WantsVerifier> {
        Self::builder_with_protocol_versions(crate::versions::DEFAULT_VERSIONS)
    }

    /// Starts a builder with the process-default provider and `versions`.
    ///
    /// # Panics
    ///
    /// Panics if no default provider is available, or if the provider has no
    /// usable cipher suites or key exchange groups for `versions` (an empty
    /// `versions` included); use [`Self::builder_with_provider`] to avoid that.
    #[cfg(feature = "std")]
    #[allow(clippy::panic)] // documented: no fallible API exists for this constructor
    pub fn builder_with_protocol_versions(
        versions: &[&'static crate::versions::SupportedProtocolVersion],
    ) -> ConfigBuilder<Self, crate::WantsVerifier> {
        let provider = CryptoProvider::get_default_or_install_from_crate_features()
            .unwrap_or_else(|err| panic!("{err}"));
        Self::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Starts a builder with the process-default provider and TLS 1.3
    /// alone: [`Self::builder_with_protocol_versions`] with
    /// `&[&version::TLS13]`, for an application whose protocol requires
    /// TLS 1.3 (RFC 9852 §4). See [`ConfigBuilder::with_tls13_only`].
    ///
    /// # Panics
    ///
    /// Panics if no default provider is available, or if the provider has no
    /// TLS 1.3 cipher suite or no key exchange groups; use
    /// [`Self::builder_with_provider`] and
    /// [`ConfigBuilder::with_tls13_only`] to avoid that.
    #[cfg(feature = "std")]
    pub fn builder_tls13_only() -> ConfigBuilder<Self, crate::WantsVerifier> {
        Self::builder_with_protocol_versions(&[&crate::versions::TLS13])
    }

    /// Starts a builder with `provider`.
    pub fn builder_with_provider(
        provider: Arc<CryptoProvider>,
    ) -> ConfigBuilder<Self, WantsVersions> {
        #[cfg(feature = "std")]
        let time_provider = Arc::new(crate::time_provider::DefaultTimeProvider);
        #[cfg(not(feature = "std"))]
        let time_provider = Arc::new(NoTime);
        Self::builder_with_details(provider, time_provider)
    }

    /// Starts a builder with `provider` and `time_provider`.
    pub fn builder_with_details(
        provider: Arc<CryptoProvider>,
        time_provider: Arc<dyn TimeProvider>,
    ) -> ConfigBuilder<Self, WantsVersions> {
        ConfigBuilder {
            state: WantsVersions {},
            provider,
            time_provider,
            side: PhantomData,
        }
    }

    /// Whether the configuration only uses FIPS-validated components.
    pub fn fips(&self) -> bool {
        self.provider.fips() && self.require_ems
    }

    /// The provider.
    pub fn crypto_provider(&self) -> &Arc<CryptoProvider> {
        &self.provider
    }

    /// Whether the version list this configuration was built with holds
    /// `version`: the way to check a configuration received from other
    /// code against a policy, for instance that TLS 1.2 is not enabled.
    ///
    /// The list is what the builder was given, so a version of the default
    /// list is reported even when the provider has no cipher suite for it
    /// and it can never be negotiated. Only TLS versions are ever listed:
    /// the answer for a DTLS version is `false`, and what a DTLS endpoint
    /// speaks also depends on its [`dtls::Versions`](crate::dtls::Versions).
    pub fn supports_version(&self, version: ProtocolVersion) -> bool {
        self.versions.contains(version)
    }

    pub(super) fn find_cipher_suite(&self, suite: CipherSuite) -> Option<SupportedCipherSuite> {
        self.provider
            .cipher_suites
            .iter()
            .copied()
            .find(|s| s.suite() == suite)
    }

    /// The part this configuration plays in ECH (RFC 9849 §7).
    pub(crate) fn ech_role(&self) -> crate::ech::server::Role<'_> {
        use crate::ech::server::Role;
        match (&self.ech, self.ech_backend) {
            (Some(ech), _) => Role::Shared(ech),
            (None, true) => Role::Backend,
            (None, false) => Role::Off,
        }
    }

    pub(super) fn check_ech_role(&self) -> Result<(), Error> {
        if self.ech.is_some() && self.ech_backend {
            return Err(Error::General(
                "ech (shared mode) and ech_backend (split mode) exclude each other".into(),
            ));
        }
        Ok(())
    }

    /// Checks this configuration and applies its per-connection settings to
    /// `common`: every server connection goes through here, whether created
    /// with the configuration or given it by an acceptor.
    pub(super) fn apply_to(&self, common: &mut CommonState) -> Result<(), Error> {
        self.check_cookie_sealer()?;
        #[cfg(feature = "tls12")]
        if common.is_dtls()
            && (Arc::ptr_eq(&self.dtls12_ticketer, &self.ticketer)
                || self
                    .hello_retry_cookies
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &self.dtls12_ticketer)))
        {
            return Err(Error::General(
                "DTLS 1.2 tickets need independent keys from TLS tickets and cookies".into(),
            ));
        }
        self.check_ech_role()?;
        common.set_max_fragment_size(self.max_fragment_size)?;
        crate::common_state::check_record_size_limit_config(self.record_size_limit)?;
        crate::certificate_url::check_policy(self.client_certificate_url.as_ref())?;
        common.enable_secret_extraction = self.enable_secret_extraction;
        common.fips = self.fips();
        Ok(())
    }

    /// Refuses a configuration whose HelloRetryRequest cookie sealer is
    /// the ticketer itself: cookies need their own key (RFC 9846 §4.3.2
    /// leaves the cookie format to the server; the key split is ours).
    pub(super) fn check_cookie_sealer(&self) -> Result<(), Error> {
        match &self.hello_retry_cookies {
            Some(sealer) if Arc::ptr_eq(sealer, &self.ticketer) => Err(Error::General(
                "hello_retry_cookies must not be the ticketer: give cookies their own key".into(),
            )),
            _ => Ok(()),
        }
    }

    /// Enables DTLS 1.2 session IDs and configured RFC 5077 tickets under
    /// a fresh server authentication policy context. Clones retain it;
    /// calling this again invalidates previous sessions for this config.
    ///
    /// Call after configuring the client verifier and server credentials.
    /// Replacing either object disables resumption until this is called
    /// again. Mutable policies must rotate this context when they change.
    /// RNG failure leaves the previous context unchanged and returns an error.
    #[cfg(feature = "tls12")]
    pub fn enable_dtls12_resumption(&mut self) -> Result<(), Error> {
        let context = super::tls12::resumption::Context::new(self)?;
        self.dtls12_resumption_context = Some(Arc::new(context));
        Ok(())
    }

    pub(super) fn current_time(&self) -> Result<UnixTime, Error> {
        self.time_provider
            .current_time()
            .ok_or(Error::FailedToGetCurrentTime)
    }

    pub(super) fn kx_groups(&self) -> &[&'static dyn SupportedKxGroup] {
        &self.provider.kx_groups
    }
}

/// A clock for builds without `std`; configurations must replace it.
#[cfg(not(feature = "std"))]
#[derive(Debug)]
struct NoTime;

#[cfg(not(feature = "std"))]
impl TimeProvider for NoTime {
    fn current_time(&self) -> Option<UnixTime> {
        None
    }
}

/// Per-connection server data.
#[derive(Debug, Default)]
pub struct ServerConnectionData {
    pub(super) sni: Option<DnsName<'static>>,
    pub(super) received_resumption_data: Option<Vec<u8>>,
    pub(super) resumption_data: Vec<u8>,
    pub(super) early_data: EarlyDataState,
    /// The absolute expiry of the server delegated credential that
    /// authenticated this TLS 1.3 connection or its resumed ancestor.
    pub(super) delegated_credential_expiry: Option<UnixTime>,
    /// The delegated credential (RFC 9345 §4.1.2) the client's current
    /// identity was authenticated with on this connection.
    pub(crate) client_delegated_credential: Option<DelegatedCredential>,
    /// The absolute expiry of the delegated credential that authenticated
    /// the client's current identity, on this TLS 1.3 connection or its
    /// resumed ancestor.
    pub(super) client_delegated_credential_expiry: Option<UnixTime>,
    /// The original handshake authenticated with an external PSK alone.
    pub(super) certificate_free: bool,
    /// The session cache entry this TLS 1.2 connection resumed or created,
    /// so a fatal error can forget it (tickets are stateless and cannot be
    /// recalled).
    pub(super) tls12_session: Option<(Arc<dyn StoresServerSessions>, Vec<u8>)>,
    #[cfg(feature = "tls12")]
    pub(super) dtls12_session_binding: Option<Vec<u8>>,
    /// What was decided about Encrypted Client Hello.
    pub(crate) ech: crate::ech::server::ServerEch,
    /// State for exported authenticators (RFC 9261).
    pub(crate) authenticators: crate::exported_authenticator::ServerAuthenticatorState,
    /// Whether the TLS 1.3 ClientHello offered `post_handshake_auth`.
    pub(crate) post_handshake_auth_offered: bool,
    /// The most recent post-handshake client authentication, if any.
    pub(crate) post_handshake_auth: Option<PostHandshakeAuthStatus>,
    /// The QUIC layer's say in accepting 0-RTT (RFC 9001 §4.6.3).
    pub(crate) zero_rtt_check: crate::quic::ZeroRttCheck,
    /// The SRP user name (RFC 5054) of a known user, set when its
    /// handshake starts or from the resumed session; reported once the
    /// handshake has completed.
    pub(crate) srp_username: Option<alloc::string::String>,
    /// Supplemental data (RFC 4680) agreed on and received in TLS 1.2.
    #[cfg(feature = "tls12")]
    pub(crate) supplemental: crate::supplemental::handshake::SupplementalState,
    /// The TLS-PWD user name (RFC 8492) of a known user, set when its
    /// handshake starts; reported once the handshake has completed.
    pub(crate) pwd_username: Option<alloc::string::String>,
    /// DTLS: the configuration `dtls::ResolvesServerConfig` returned cannot
    /// serve the connection, which failed for that.
    pub(crate) resolved_config_refused: bool,
}

/// Where the most recent post-handshake client authentication (RFC 9846
/// §4.7.2) stands; see [`ServerConnection::request_client_auth`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostHandshakeAuthStatus {
    /// The CertificateRequest is sent; the client has not completed its
    /// answer yet.
    Requested,
    /// The client presented a certificate that the client certificate
    /// verifier accepted, proved possession of its key and sent a valid
    /// Finished; `peer_certificates` now returns this certificate.
    Authenticated,
    /// The client answered with an empty Certificate and the verifier does
    /// not make client authentication mandatory. `peer_certificates` is
    /// unchanged.
    Declined,
}

impl SideData for ServerConnectionData {
    fn on_fatal_error(&mut self, _negotiated_version: Option<ProtocolVersion>) {
        // RFC 5246 §7.2.2: the session of a connection that failed cannot be
        // resumed.
        if let Some((store, id)) = self.tls12_session.take() {
            store.take(&id);
        }
    }

    fn take_early_data_in_place(&mut self) -> bool {
        self.early_data.take_in_place_pending()
    }

    fn has_unread_early_data(&self) -> bool {
        self.early_data.has_buffered_plaintext()
    }
}

impl crate::kernel::KernelConnection<ServerConnectionData> {
    /// Asks the client for a certificate after the handshake (RFC 9846
    /// §4.7.2), as `ServerConnection::request_client_auth` does: the
    /// CertificateRequest is queued for the kernel, and the client's answer
    /// arrives through [`Self::handle_record`].
    pub fn request_client_auth(&mut self) -> Result<(), Error> {
        self.core.request_client_auth()
    }

    /// The state of the most recent post-handshake authentication, before
    /// or after the handover, or `None` if none was requested.
    pub fn post_handshake_auth_status(&self) -> Option<PostHandshakeAuthStatus> {
        self.core.data.post_handshake_auth
    }

    /// The delegated credential (RFC 9345 §4.1.2) the client authenticated
    /// with, before or after the handover; see
    /// [`ServerConnection::client_delegated_credential`].
    pub fn client_delegated_credential(&self) -> Option<&DelegatedCredential> {
        self.core.data.client_delegated_credential.as_ref()
    }
}

impl ServerConnectionData {
    /// The alert for a client nothing here serves: `unrecognized_name` when
    /// it named a server.
    pub(super) fn unserved_name_alert(&self) -> AlertDescription {
        if self.sni.is_some() {
            AlertDescription::UnrecognisedName
        } else {
            AlertDescription::AccessDenied
        }
    }

    /// The SRP user name, once the handshake is complete.
    pub(crate) fn srp_username(&self, common: &CommonState) -> Option<&str> {
        self.srp_username
            .as_deref()
            .filter(|_| !common.is_handshaking())
    }

    /// The TLS-PWD user name, once the handshake is complete.
    pub(crate) fn pwd_username(&self, common: &CommonState) -> Option<&str> {
        self.pwd_username
            .as_deref()
            .filter(|_| !common.is_handshaking())
    }

    pub(crate) fn server_name(&self) -> Option<&str> {
        self.sni.as_ref().map(|n| n.as_ref())
    }

    pub(crate) fn received_resumption_data(&self) -> Option<&[u8]> {
        self.received_resumption_data.as_deref()
    }

    pub(crate) fn set_resumption_data(&mut self, data: &[u8]) {
        self.resumption_data = data.to_vec();
    }

    /// The application data to store with a session of this connection:
    /// the connection's own, or else what the DTLS settings choose.
    pub(super) fn session_resumption_data(
        &self,
        common: &mut CommonState,
    ) -> Result<Vec<u8>, Error> {
        let source = common
            .dtls
            .as_deref()
            .and_then(crate::dtls::Dtls::resumption_data)
            .filter(|_| self.resumption_data.is_empty());
        let Some(source) = source else {
            return Ok(self.resumption_data.clone());
        };
        let data = source.data_for(&crate::dtls::ResumableSession {
            server_name: self.server_name(),
            alpn_protocol: common.alpn_protocol.as_deref(),
            peer_certificates: common.peer_certificates(),
            received: self.received_resumption_data(),
        });
        data.map_err(|err| common.send_fatal_alert(AlertDescription::InternalError, err))
    }

    pub(crate) fn reject_early_data(&mut self) {
        self.early_data.reject();
    }

    pub(crate) fn early_data_accepted(&self) -> bool {
        self.early_data.was_accepted()
    }
}
