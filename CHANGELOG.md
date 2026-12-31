# Changelog

Changes to the published crates (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls` and `browntls`), which
are versioned together. Each release has one `## X.Y.Z` section, whose text
becomes the notes of its GitHub release; see the
[release process](CONTRIBUTING.md#cratesio-releases).

## 0.3.0

QUIC-TLS gains QUIC v2, multipath packet protection, a Sans-I/O driver and
Tokio sessions. DTLS servers can choose their configuration from the
ClientHello, and the DTLS UDP adapters can run live OCSP lookups. A
connection handed to kernel TLS keeps its exporters and can still
authenticate the client. The public API only gains items: code written for
0.2 needs no change other than the new version requirement
(`browntls = "0.3"`; `"0.2"` does not select this release). Some behavior
changes are listed under "Changed" and "Fixed".

Added for QUIC (`browntls::quic`, and `browntls::tokio::quic` with the
`tokio` feature):

- QUIC v2 (RFC 9369) alongside the default v1. A caller can select a
  compatible version before the first server CRYPTO flight. 0-RTT and the
  choice of a ticket follow the starting version, new tickets the negotiated
  one. The encoding of v1 tickets is unchanged. The caller validates the
  RFC 9368 version information.
- `quic::Driver`, a Sans-I/O driver that puts CRYPTO output, key changes and
  transport-parameter decisions in order, and `read_hs_partial`, which
  reports how much CRYPTO input a connection accepted.
- Tokio sessions (`Session`, `Connector`, `Acceptor`, `PendingAcceptance`)
  over a QUIC transport that implements `CryptoIo`. Clients start with a
  server name, a service identity, their own ALPN list or a prepared DNS
  service binding attempt. `Session::revocation_fetcher` (`ocsp` feature)
  answers live OCSP queries, and `Session::into_parts` gives back the driver,
  the carrier and the unfinished work.
- Path-aware 1-RTT packet keys for Multipath QUIC (RFC 10069), with checks
  for whether a provider, a configuration and the selected suite support
  them, and access to fresh transport parameters as opposed to those
  remembered with a ticket. Existing calls keep using path zero. The caller
  negotiates and manages paths, packet numbers and usage limits.
- Extended Key Update, experimental and off by default: it needs the
  `quic-extended-key-update` feature and a setting on both sides, and
  follows Internet-Drafts whose code points may change. See
  [Architecture][quic-eku-0.3.0].

browntls still has no QUIC transport: the caller supplies packets, streams
and loss recovery. See the [QUIC examples][quic-0.3.0].

Added for DTLS (`browntls::dtls`, and `browntls::tokio::dtls` with the `dtls`
feature):

- `dtls::Settings::with_config_resolver` takes a `ResolvesServerConfig`,
  which picks a `ServerConfig` for each ClientHello or refuses the client.
  The blocking `UdpServer` and the Tokio `UdpServer` and `UdpListener` take
  it through `new_with_settings`.
- `dtls::Settings::with_resumption_data` chooses the application data stored
  with each session by servers that make their connections themselves.
  `UdpSession::received_resumption_data` returns it on a resumed Tokio
  session.
- Live OCSP lookups in the UDP adapters. Blocking:
  `UdpClient::set_revocation_handler`, and `UdpServer::set_revocation_events`
  with `ServerEvent::RevocationPending` and `resolve_peer_revocation`. Tokio,
  with the `ocsp` feature: `set_revocation_fetcher` on `UdpClient`,
  `UdpServer`, `UdpListener` and `DtlsDriver`. Without them a handshake that
  needs a lookup still fails.
- ALPN protocols per client connection: `dtls::ClientConnection` gains
  `new_with_alpn` and `new_with_identity_and_alpn`, both also with explicit
  `Settings`.
- Tokio's `UdpListener` can set the handshake and ECH retry limits, their
  timeouts and the connection ID routing key, before and while its driver
  runs.

Added for DTLS and QUIC connections, as stream TLS connections already had:

- the early exporter for 0-RTT data (`export_early_keying_material`, RFC 9846
  section 7.5) and the `tls-exporter` channel binding
  (`tls_exporter_channel_binding`, RFC 9266), on both sides;
- `delegated_credential`, `peer_transparency_info`,
  `peer_transparency_status` and `early_data_alpn` on clients, and
  `client_delegated_credential` on QUIC servers.

Added for kernel TLS (`browntls::kernel`, and `browntls::ktls` with the `ktls`
feature):

- `KernelConnection` has the exporters, the channel binding, exported
  authenticators (RFC 9261) and the handshake accessors of the userspace
  connections, such as 0-RTT acceptance, ECH status and server name.
- `KtlsStream` and `AsyncKtlsStream` gain `request_client_auth` (server
  streams), `request_authenticator`, `authenticator`,
  `validate_authenticator` and `take_heartbeat_response`.

Changed:

- Servers no longer issue a session ticket that is too long for the client's
  next ClientHello, which a client certificate chain or resumption data can
  cause. Such a client could not connect again while it held the ticket, and
  now makes a full handshake. The bound is 56 KiB over TLS, QUIC and DTLS, or
  28 KiB when the client offers Encrypted Client Hello. Behind a
  `dtls::Acceptor` or a UDP server that allows DTLS 1.3, it is 768 bytes, or
  256 with Encrypted Client Hello. A DTLS 1.3 client with an MTU over 1200
  bytes therefore stops resuming with a longer ticket, for example one that
  holds a certificate chain. The server's session cache, whose tickets are 32
  bytes long, still lets it resume.
- `dtls::Acceptor` accepts a cookie only in the field of its own version. A
  HelloRetryRequest cookie in the DTLS 1.2 field gets a new challenge when
  the server allows DTLS 1.2. Clients that follow the RFCs are unaffected.
- After the handover to kernel TLS, a client certificate that needs a
  revocation lookup ends the connection at once instead of with the client's
  next record.
- The `browntls` tool writes control, line separator and bidirectional
  formatting characters in its processing errors as visible escapes. Exit
  statuses, checksum manifests and binary output are unchanged.

Fixed:

- Buffered and unbuffered Tokio streams report plaintext they accepted when a
  later transport write fails, so that a retry (`write_all` retries
  `Interrupted` by itself) no longer sends it twice. The error is kept for
  the next nonempty write, flush, shutdown or kernel handoff.
- `Stream::flush` and `StreamOwned::flush` flush the transport again when its
  earlier flush would have blocked, and report its errors until a retry
  succeeds. They used to return success while output was still waiting in the
  transport.
- A client that offered 0-RTT with a ticket and also external PSKs drops the
  early exporter and the QUIC 0-RTT keys when the server selects an external
  PSK. A DTLS 1.2 HelloVerifyRequest ends 0-RTT too, and the ClientHello that
  answers it no longer carries `early_data` without a PSK.
- A DTLS connection whose MTU is lowered with `set_mtu` while one of its
  datagrams waits for the socket no longer fails when the socket then refuses
  that datagram as too big. It writes its handshake messages again at the new
  size.

`browntls-crypto` and `browntls-pki` have no code changes; the six crates are
versioned together. The default features, the minimum Rust version (1.101.0)
and the minimum dependency versions are those of 0.2.1.

Status: browntls is in initial development and has not been independently
reviewed or audited; do not rely on it to protect real traffic yet. Before
1.0.0 a minor release may change the API, and only the latest release gets
fixes ([support policy][support-policy-0.3.0]): support for 0.2.1 ends when
0.3.0 is published.

[quic-0.3.0]: https://github.com/OxiBelt/browntls/blob/0.3.0/crates/browntls/README.md#quic-v1-and-v2
[quic-eku-0.3.0]: https://github.com/OxiBelt/browntls/blob/0.3.0/docs/Architecture.md#experimental-extended-key-update-for-quic
[support-policy-0.3.0]: https://github.com/OxiBelt/browntls/blob/0.3.0/SECURITY.md#supported-versions

## 0.2.1

`browntls serve --reply http` now enforces the [16 KiB request-head
limit][http-limit-0.2.1] exactly. Previously, it could accept a longer
head if the final read crossed the limit. The final blank line counts
toward the limit, so a head ending at exactly 16 KiB is accepted. If
the head is still incomplete at that point, the server rejects it
without reading more. Bytes after the first `\r\n\r\n` do not count.

The workspace lockfile updates Tokio to 1.55.1 and `curve25519-dalek` to
5.1.1 and refreshes build, macro and encoding dependencies. The minimum
dependency versions and public Rust APIs are unchanged. All six crates
are released together. The existing `browntls = "0.2"` requirement covers
this release.

browntls is in initial development and has not been independently
reviewed or audited. Do not rely on it to protect real traffic yet. Under
the [support policy][support-policy-0.2.1], only the latest release gets
fixes. Support for 0.2.0 ends when 0.2.1 is published.

[http-limit-0.2.1]: https://github.com/OxiBelt/browntls/blob/0.2.1/crates/browntls/CLI.md#tls-connections
[support-policy-0.2.1]: https://github.com/OxiBelt/browntls/blob/0.2.1/SECURITY.md#supported-versions

## 0.2.0

QUIC servers can choose their configuration from the ClientHello. The public
API only gains items: code written for 0.1.0 needs no change other than the
new version requirement (`browntls = "0.2"`; `"0.1"` does not select this
release).

Added, in `browntls-core` (`browntls::quic` through the facade):

- `quic::Acceptor` reads the client's first ClientHello from the Initial
  CRYPTO bytes before a `ServerConfig` is chosen. The `quic::Accepted` it
  returns shows the ClientHello (server name, ALPN offer, signature schemes)
  and the client's transport parameters, takes the server's 0-RTT options,
  and becomes a `quic::ServerConnection` with the configuration and transport
  parameters picked for that client. With Encrypted Client Hello it shows the
  outer ClientHello; see [Architecture][quic-acceptor].

Changed, in `browntls-core`:

- `server::Acceptor` and `server::UnbufferedAcceptor` refuse a ClientHello
  that carries the `ech_outer_extensions` extension (RFC 9849, section 5.1)
  when they read it, before a configuration is chosen, and no longer in
  `into_connection`. When such a ClientHello has another defect as well, the
  error and alert are now the ones a connection without an acceptor gives.
  Alone, the extension gets the same error and `illegal_parameter` alert as
  before.

The other five crates have no code changes; the six are versioned together.
Requirements, defaults and supported platforms are those of
[0.1.0][release-0.1.0].

Status: browntls is in initial development and has not been independently
reviewed or audited; do not rely on it to protect real traffic yet. Before
1.0.0 a minor release may change the API, and only the latest release gets
fixes ([support policy][support-policy-0.2.0]): 0.1.0 is no longer supported.

[quic-acceptor]: https://github.com/OxiBelt/browntls/blob/0.2.0/docs/Architecture.md#quic-tls-rfc-9001
[release-0.1.0]: https://github.com/OxiBelt/browntls/releases/tag/0.1.0
[support-policy-0.2.0]: https://github.com/OxiBelt/browntls/blob/0.2.0/SECURITY.md#supported-versions

## 0.1.0

The first release of browntls on crates.io: six crates, versioned and
released together.

- `browntls`: the crate applications depend on. It re-exports
  `browntls-core`, adds `browntls-tokio` as `browntls::tokio` and
  `browntls-ktls` as `browntls::ktls` behind the `tokio` and `ktls`
  features, and ships the `browntls` command-line tool behind the
  non-default `cli` feature (`cargo install --locked browntls --features
  cli`).
- `browntls-core`: TLS 1.3 and TLS 1.2, DTLS 1.3, an opt-in DTLS 1.2
  certificate handshake layer and QUIC-TLS (RFC 9001), through buffered and
  unbuffered connection APIs, with a pluggable cryptography provider, the
  built-in `native` provider and an optional RustCrypto provider.
- `browntls-tokio`: asynchronous TLS and DTLS streams for Tokio
  (`TlsConnector`, `TlsAcceptor`), with optional OCSP fetching and
  priority pools for record protection.
- `browntls-ktls`: Linux kernel TLS offload of established connections
  (`KtlsStream`, and `AsyncKtlsStream` with Tokio).
- `browntls-crypto`: the cryptographic primitives of the `native` provider,
  with portable constant-time code and SIMD and hardware backends for
  x86-64, aarch64 and riscv64.
- `browntls-pki`: PKI types, PEM decoding and X.509 path validation.

Defaults: TLS 1.3 only, the three TLS 1.3 AEAD suites and the
X25519MLKEM768 group. TLS 1.2, other suites and classical or other
post-quantum groups are opt-in on the configuration and its provider; the
[facade README][facade-readme] lists the features and the opt-in policies.

Requirements:

- Rust 1.101.0 or later (the minimum supported Rust version).
- Linux (x86-64, aarch64, riscv64), Windows (x86-64, arm64) or macOS on
  Apple silicon ([supported platforms][platforms]).
- On x86-64, x86-64-v3: the build stops with an error without it. Set
  `-C target-cpu=x86-64-v3` (or a later level) in the application's
  `.cargo/config.toml` or `RUSTFLAGS`, also for `cargo install`.
- Kernel TLS offload: Linux with the `tls` module; some options need newer
  kernels ([`browntls-ktls`][ktls-readme]).

Status: browntls is in initial development and has not been independently
reviewed or audited; do not rely on it to protect real traffic yet. Before
1.0.0 a minor release may change the API, and only the latest release gets
fixes ([support policy][support-policy]).

[facade-readme]: https://github.com/OxiBelt/browntls/blob/0.1.0/crates/browntls/README.md
[platforms]: https://github.com/OxiBelt/browntls/blob/0.1.0/docs/Platforms.md
[ktls-readme]: https://github.com/OxiBelt/browntls/blob/0.1.0/crates/browntls-ktls/README.md
[support-policy]: https://github.com/OxiBelt/browntls/blob/0.1.0/SECURITY.md#supported-versions
