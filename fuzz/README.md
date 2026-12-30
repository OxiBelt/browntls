# Fuzz targets

A [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) project for the
untrusted-input surfaces of browntls (message codecs, the record deframer,
certificate decompression, the PKI parsers and path validation, the client and
server handshake state machines) and for the whole public API of four
library crates (`browntls-crypto`, `browntls-pki`, `browntls-core` and
`browntls-tokio`), through API targets grouped by topic. `browntls-ktls` is
not fuzzed, and the facade `browntls` has no function of its own.

The project is not a member of the workspace. It has its own `Cargo.toml` and
`Cargo.lock`, depends on `browntls-core` with the `fuzzing` feature (unstable
entry points into otherwise private codecs, `browntls_core::fuzzing`; not a
supported API) and the `openpgp` feature (for `tls_openpgp`), and on
`rcgen` for certificates generated at start-up. It names the library
crates directly, not through the facade `browntls`, which does not offer
`fuzzing`. It enables both the
`native` and the `rustcrypto` providers, so the library has no implicit default
provider; harnesses call `browntls_fuzz::init()` to install the native one.
The crypto targets also depend on the RustCrypto crates that `browntls-crypto`
uses as test oracles. No private key, corpus or crash artifact is committed;
the ML-DSA seeds read the published RFC 9881 Appendix C examples from the
crates' test data (`crates/browntls-crypto/tests/data/rfc9881/`,
`crates/browntls-pki/tests/data/rfc9881/`), and the `pki_cert` SLH-DSA seeds
the RFC 9909 Appendix C example (`crates/browntls-pki/tests/data/rfc9909/`).

## Targets

| Target | Input | Reaches |
|---|---|---|
| `handshake_message` | version and framing byte, then a handshake message or the body of a selected message type | Every handshake message decoder for TLS 1.2 and TLS 1.3; a decoded message must re-encode to something that decodes, with a stable encoding |
| `deframer` | mode byte, then a byte stream or one record payload | Record headers, handshake reassembly across records, alert and change_cipher_spec decoding |
| `cert_decompress` | limit selector, then a `CompressedCertificate` body | The zlib, Brotli and Zstandard decompressors under the RFC 8879 length rules, then the Certificate decoder; a result longer than the declared or permitted length is a failure |
| `pki_cert` | flags, then length-prefixed end entity, two intermediates, trust anchor, CRL and reference identifier | X.509 parsing, trust anchor extraction, RFC 9525 identity matching, path building with budgets, revocation checking, raw public keys |
| `pki_pem` | PEM text | Section iteration, Base64, every `PemObject` type |
| `pki_crl` | flags, serial number, issuer key, then a CRL | Borrowed and owned CRL parsing, which must agree; entry iteration, serial lookup, signature dispatch |
| `client` | mode, cut, then bytes for the client | `ClientConnection` through `read_tls` and `process_new_packets` |
| `server` | mode, cut, then bytes for the server | `ServerConnection` likewise |

### Public API targets

Each API target is a module `src/<target>.rs` (with private submodules in
`src/<target>/`) exposing `run` and `seeds`. `run` decodes its input with
`src/input.rs` as a short program: an operation selector, then fuzzed
arguments, repeated up to a fixed number of operations. Results are checked,
not only produced: against an independent implementation where one exists
(the RustCrypto crates, `std::net`, a model written in the harness), between
the portable and every accelerated backend the CPU has (`accel` policies,
explicit backends, and `accel::load` routing with a fuzzed share of the calls
fixed on a fuzzed alternate backend), and by round trips, tamper rejection
and re-encoding stability.

| Target | Topic | Reaches |
|---|---|---|
| `crypto_hash` | crypto-symmetric | SHA-1, SHA-2, SHA-3, SHAKE and the 4-way SHAKE, Keccak-f, HMAC, HKDF, the TLS 1.2 PRF; one-shot, chunked and cloned states against the oracles under every acceleration policy |
| `crypto_cipher` | crypto-symmetric | AES (every backend), AES-GCM (also with load-aware routing between its AES backends), AES-CCM (every parameter set, and the AES-128-CCM, AES-256-CCM and CCM_8 types of TLS), ChaCha20, Poly1305, ChaCha20-Poly1305 (also with load-aware routing between its ChaCha20 backends), AES-CBC and the TLS 1.2 CBC record transform; oracle outputs, tamper rejection, wiped buffers on failure |
| `crypto_ecc` | crypto-asymmetric | X25519 (also with load-aware routing between its backends), X448, Ed25519, Ed448, P-256, P-384 and P-521 ECDH and ECDSA (public keys, agreement, signing and verification also with load-aware routing between their backends) and their field, scalar and point arithmetic (against num-bigint and the RustCrypto scalars, points and SEC 1 decoders, on both backends), brainpoolP256r1 and brainpoolP384r1 ECDH and ECDSA (against `bp256`, `bp384` and `ecdsa`); key and signature decoding, agreement and verdicts against the oracles and between backends |
| `crypto_rsa` | crypto-asymmetric | RSA public and private keys (DER, components), PKCS#1 v1.5 and PSS signing and verification on every backend (signing also with load-aware routing between them, for the 2048- and 3072-bit keys of the harness), against a num-bigint reference |
| `crypto_kem` | crypto-asymmetric | ML-KEM-512/768/1024 key generation, encapsulation, decapsulation (implicit rejection) and key parsing against the `ml-kem` oracle, on every backend and with load-aware routing between them; FFDHE peer validation and agreement against num-bigint |
| `crypto_srp` | crypto-asymmetric | SRP-6a over the RFC 5054 groups: group recognition, verifiers, `A`, `B` and both premaster secrets against num-bigint and `sha1`, and the refusal of degenerate peer values, exponents and verifiers |
| `crypto_pwd` | crypto-asymmetric | RFC 8492 dragonfly and RFC 5297 AES-SIV: CMAC and AES-SIV against an implementation over the `aes` crate (tamper rejection, wiped buffers), the salted base against `hmac`, a reference-model known answer, password elements independent of the random source, commits agreeing between two parties, peer scalars and elements refused exactly when out of range or off the curve (against `p256`, `p384`, `p521`) or reflected, and username protection against HKDF and the same oracles |
| `crypto_mldsa` | crypto-asymmetric | ML-DSA-44/65/87 (FIPS 204) against the `ml-dsa` oracle: key generation, deterministic and hedged signing (byte for byte, with fuzzed seed, message, context and `rnd`), verification verdicts on fuzzed and mutated keys and signatures, expanded private keys (a flip outside `K` is refused); the RFC 9881 decoders: PKCS #8 and SPKI on fuzzed and mutated DER and the Appendix C keys (one parameter set at most, documented error kinds, re-encoding to the input or to the harness's own DER, the C.4 keys refused) and on `OneAsymmetricKey` values built from fuzzed choices against a model of the rules |
| `crypto_slhdsa` | crypto-asymmetric | SLH-DSA (FIPS 205), all twelve parameter sets, pure and HashSLH-DSA, against the `slh-dsa` oracle: key generation and deterministic and hedged signing byte for byte (fuzzed seeds, message, context, `opt_rand` and pre-hash function; `M'` formatted by the harness; keys and signatures from the `f` sets), the internal interfaces, private keys with flips (only `SK.prf` may change), a corrupted `PK.root` refusing to sign, verification verdicts on fuzzed keys and signatures of every set and on flipped genuine ones; the RFC 9909 decoders: PKCS #8 and SPKI on fuzzed and mutated DER and the Appendix C keys (documented error kinds, re-encoding to the input or the harness's DER), on values built from fuzzed choices against a model of the rules (NULL parameters, other OIDs, attributes, `publicKey`), and the Appendix C.3 certificate's self-signature with flips |
| `crypto_composite_mldsa` | crypto-asymmetric | Composite ML-DSA (RFC 10073), all eighteen algorithms: the algorithm table against the harness's copy of RFC 10073 §6 and Appendix A, `from_oid` and the message representative `M'` against the harness's own (RustCrypto hashes); private keys built from fuzzed ML-DSA seeds, EC scalars (`ECPrivateKey` with or without the public key, or with a fault), EdDSA seeds and flipped Appendix E RSA keys, accepted exactly as a model with the oracles predicts and re-encoded canonically; hedged, deterministic and failing-source signing checked component by component with the `ml-dsa`, `p256`, `p384`, `p521`, `bp256`, `bp384`, `ed25519-dalek` and `ed448-goldilocks` oracles (deterministic signatures byte for byte), verification verdicts on fuzzed and mutated keys and signatures against the oracles, generation from a fuzzed stream; PKCS #8 and SPKI on fuzzed and mutated DER and on values built with faults against a model, and the Appendix E certificates' self-signatures with flips |
| `crypto_hpke` | crypto-asymmetric | HPKE identifiers, keys and sessions in all four modes (seal, open, export, sequence numbers, PSK refusals, recipients with another mode, PSK or sender key, low-order sender keys) byte for byte against the `hpke` oracle (X448 sessions, which the oracle lacks, and foreign-KEM sender keys for consistency within the library only), with the KEM shared secret that `browntls-crypto`'s `key-log` feature hands out against the oracle's `Decap` (not for X448); the TLS-side HPKE provider, in base mode and through `HpkeModes` in every mode on every suite of `ALL_SUPPORTED_SUITES_WITH_MODES` (export-only included), with `HpkePsk` and the contexts' `export` against the crate |
| `crypto_util` | crypto-util | The DER reader and writer against a reference TLV parser, constant-time helpers, zeroization, random sources, CPU feature detection, acceleration policies, the load-aware routing controls (`accel::load`: configurations, stream status, fixed shares) and kernel TLS in the routing order (`accel::load::kernel`: activation, placement of connections, reported writes, fixed shares) |
| `pki_api` | pki | Server names and IP addresses against `std::net`, times, algorithm identifiers, RSASSA-PSS parameters, DER containers, PEM, certificates and path validation against a model, signatures and CRLs with real providers, the RFC 9881 ML-DSA certificates and signatures with the native classical and ML-DSA tables, certificate extensions, alternative names and X.501 names against an independent DER reading and a model of the `Name` parsing rules, `SignedData` against the algorithm model, path validation and `RawPublicKeyEntity` |
| `pki_revocation` | pki | Signed OCSP and SCT evidence, Clubcard snapshots and ordered deltas, revocation pause and resume over buffered TLS and QUIC, in-memory Tokio connections over both TLS drivers with live lookup, response caching, and staple refresh, RFC 9162 transparency lists, items, SCT v2 and tree head verification, and Merkle proofs, the RFC 9162 `transparency_info` extension and CT 2.0 client policy over buffered and unbuffered TLS 1.2 and 1.3 handshakes, and RFC 6961 `status_request_v2` over TLS 1.2 (fuzzed offers and `ocsp_multi` lists against independent models, intermediate revocation under each policy) |
| `tls_config` | tls-config | Client and server configuration builders, providers and cipher suites, signers (the ML-DSA key loaders of both providers, which are their defaults, and the PKCS #1-only RSA key of RFC 9963 included), the handshake signature verification functions, verifiers and root stores, ticketers, certificate compression, key logs, session caches and certificate resolvers, `trusted_ca_keys` identifiers from fuzzed certificates and its resolver over TLS 1.2 and 1.3 handshakes, and RSA client authentication against a server with or without the RFC 9963 opt-in (fuzz-chosen keys, claimed schemes, signature forms and versions, against a model of RFC 9963 §3) |
| `tls_conn` | tls-connection | An in-process client and server driven by API calls: transfers with damaged bytes, reader and writer, early data, close_notify, key updates, exporters, `complete_io`, `Stream`, `Acceptor`, accessors, secret extraction |
| `tls_tokio` | tls-connection | `browntls-tokio`: connector entry points, acceptor, lazy acceptor (including refusals and `take_io`), fallible futures, client and server streams and their accessors, split halves, their reunion and their `with_stream` (both halves export the same keying material), 0-RTT on resumed connections (read by the server after the handshake, or before its end from a stream returned early, with 0.5-RTT answers), the kernel handoff of a stream (a ready stream has no blocker and its connection's handover succeeds; the plaintext set aside continues what was read, with a server's unread 0-RTT data counted in front; a server's stream returned early has its handshake completed first; refused, abandoned and turned-back streams carry on), over an in-memory transport with fuzzed chunk sizes, `Pending` patterns, damaged, inserted and ended bytes |
| `tls_tokio_unbuffered` | tls-connection | `browntls_tokio::unbuffered`: connector entry points, acceptor, lazy acceptor (`into_stream`, `into_parts` and `from_parts`, refusals, `take_io`), fallible futures, client and server streams against each other and against the buffered streams of the crate root, plain and vectored writes, `poll_read` and `poll_fill_buf`, key updates, post-handshake authentication, 0-RTT data a server accepts, `into_parts` with the connection driven by hand afterwards, the kernel handoff (`into_kernel_handoff`: a ready stream has no blocker and its connection's handover succeeds, or its connection, driven by hand from an empty buffer, still reads everything the peer writes; the plaintext set aside continues what was read; refused, abandoned and turned-back streams carry on), over an in-memory transport with fuzzed chunk sizes, `Pending` patterns, capacity, damaged, inserted and ended bytes and failing reads and writes; optionally with identity record protection, so that forged records (KeyUpdate requests, alerts, data) are accepted. On an undisturbed connection nothing may fail or stall and everything written must arrive; a failure must stay one; what a stream buffers must stay bounded |
| `tls_tokio_pool` | tls-connection | `browntls_tokio::pool`: `SmartQueryPool` queries (acquire, wait, leave before and after the grant, release) against a model of the turns by priority, in either order, with a bounded or unbounded queue; then buffered and unbuffered streams from every connector, acceptor and lazy acceptor with `query_pool`, whose reads and writes wait while the input holds permits, change priority and leave and rejoin the pool, the unbuffered ones borrowing their record buffers from a `SmartContextPool`; between the two, `SmartContextPool` contexts against a model of those it keeps and `SmartPool` queries against fresh contexts. Everything written must arrive; only a full queue may fail an operation; the pool must end idle and idle streams hold no buffer |
| `tls_unbuffered` | tls-connection | The unbuffered API of both sides with fuzzed buffer sizes, damaged delivery, early data, key updates and exporters |
| `tls_kernel` | tls-connection | Kernel TLS offload (`browntls_core::kernel`): handover blockers against the handover's result (buffered and unbuffered API, both sides, both providers, suites with and without a kernel form), `bytes_to_record_boundary` against the record headers, then a `KernelConnection` driven through a stand-in for Linux kernel TLS that protects records with the extracted secrets: data, KeyUpdate, close_notify and post-handshake authentication from the peer, `records_sent` around the confidentiality limit, fuzzed `handle_record` input, exporters and exported authenticators (RFC 9261) against the peer's; output order (RxKeys, owed KeyUpdate then TxKeys), nothing but alerts after a failure, no key in `Debug` |
| `tls_ech` | tls-extensions | ECH configuration lists, server keys, SVCB records, RFC 9934 PEM and PKCS #8, and handshakes (accepted, rejected with retry configurations, GREASE) in shared and split mode (client-facing server fed in fuzz-chosen pieces, back-end server, trial decryption with random identifiers, local servers made by each hand-off: buffered, adjusted before reading, by hand, and unbuffered; and through `browntls_tokio::ech_split` over in-memory transports of fuzzed capacity: the relay, local buffered and unbuffered streams, refused and raw client bytes; and over DTLS 1.3, `ech::split::DtlsClientFacingAcceptor` and `DtlsClientFacing` between a DTLS client and a DTLS back-end server on four links that drop, duplicate, reorder, damage and forge datagrams, where no outer ClientHello may reach the back-end server, an unvalidated client may get at most three times what it sent, queues stay bounded, what is left local must not be accepted by a shared-mode acceptor with the same keys, an undamaged accepted offer must complete with its address validated by the back-end server's cookie, and a back-end server without the cookie exchange must end the forward; with routed connection IDs, the forward and the acceptor must read the route of the client's records, also after the back-end server changed routing keys (a fuzzed key ID, set while serving or in the settings, with the client-facing server holding both keys or only the new one)); every party has a key log that must never be called, the fuzz build being one without `key-log`; caller-fed HTTPS and SVCB resolution with fuzz-chosen DNS ECH policies, client ECH modes and up to 65 records, whose QUIC attempts may carry ECH and must report the client's ECH mode when DNS ECH is off |
| `tls_psk` | tls-extensions | External PSKs, the RFC 9258 importer and RFC 9973, with handshakes using matching and differing PSKs |
| `tls_srp` | tls-extensions | RFC 5054 SRP credentials, verifiers and server configuration, and plain SRP handshakes (known and unknown users, right and wrong passwords) with one flight edited, buffered and unbuffered |
| `tls_pwd` | tls-extensions | RFC 8492 TLS-PWD credentials (with and without username protection), records and server configuration, and TLS-PWD handshakes (known and unknown users, right and wrong passwords, simulated or refused unknown users, clear or protected names, every suite and curve) with one flight edited, buffered and unbuffered |
| `tls_binding` | tls-extensions | RFC 8844 external identity and session binding: decoding and building the hash and session identifier against a model of their lengths, assertion hashes on both providers against an independent SHA-256, and handshakes (TLS 1.2 and 1.3) with fuzzed bindings, whose outcome and reported peer values must match a model of what each side sends and accepts |
| `tls_heartbeat` | tls-extensions | RFC 6520 heartbeats: negotiation with fuzz-chosen modes (TLS 1.2 and 1.3, DTLS 1.2 and 1.3), requests with fuzzed payloads and padding on buffered, unbuffered and DTLS connections, the blocking `UdpClient` and `UdpServer`, and every `browntls-tokio` stream, write half and DTLS adapter, against a model of which requests succeed and with which error; fuzzed heartbeat records given to a kernel-offloaded connection, answered exactly as an independent parser of RFC 6520 §4 says; DTLS loss, timers, path MTU probes and probes refused as too big |
| `tls_supplemental` | tls-extensions | TLS 1.2 SupplementalData (RFC 4680) with `user_mapping` (RFC 4681) and `client_authz`/`server_authz` (RFC 5878): UPN domain hints built from fuzzed names against an independent model of the RFC 4681 §6 syntax; authorization data of every format built from fuzzed objects, URLs, hash algorithms and hashes, and configurations of it, against a model of the RFC 5878 §3.3 rules and the local bounds; buffered or unbuffered TLS 1.2 handshakes with fuzz-chosen hints, client certificates, server acceptance, certificate requests and formats provided and accepted on each side, whose outcome, reported hint and reported authorization data must match a model of the negotiation; a client SupplementalData message replaced by fuzzed bytes must fail the handshake, and a session that carried supplemental data must not resume |
| `tls_quic` | tls-extensions | QUIC-TLS v1 and v2 (RFC 9001 and RFC 9369), compatible switching, parameter decisions, ordered Sans-I/O and Tokio driver actions, cancellation, experimental Extended Key Update (both roles, packet keys, numbered exporters, input pauses and confirmations): Initial keys, packet and header protection, key updates, Retry tags and CRYPTO_ERROR codes against their properties; in-process QUIC handshakes on both providers with fuzzed suites, groups, ALPN, transport parameters, resumption, 0-RTT and the QUIC layer's 0-RTT check (accepting or refusing; it runs at most once, only when TLS would accept, and sees the session's resumption data and the client's transport parameters), split and damaged CRYPTO data, and post-handshake bytes; completed handshakes agree on exporters and the `tls-exporter` channel binding, and on the early exporter exactly when 0-RTT was accepted; the same handshakes with a server that reads the first ClientHello with `quic::Acceptor` before taking its configuration (an undamaged hello is accepted whatever the pieces and shows its server name and transport parameters; an unusable configuration is refused with `internal_error`; a hello the acceptor refuses is refused with the same error and alert by `quic::ServerConnection::new`); Encrypted Client Hello over QUIC on the native provider (accepted, rejected with retry configurations and `ech_required` before any 1-RTT keys, GREASE, no offer; a server with or without keys; with or without a HelloRetryRequest), also in split mode through `ech::split::QuicClientFacing` to a QUIC back-end server (`ech_backend`) that never sees an outer ClientHello, or to a local server made by `into_server_connection` or from `into_received` |
| `tls_dtls` | tls-extensions | DTLS 1.3 (RFC 9147): in-process handshakes on both providers with fuzz-chosen versions, a per-connection ALPN offer or none, suites (CCM_8 refused), key types, groups and datagram sizes, the cookie exchange on or off, the stateless `Acceptor` (also with a cookie from another address, refused with an alert or a fresh HelloVerifyRequest no larger than the ClientHello), the server configuration fixed or returned by a resolver for every ClientHello (nothing else changes) or refused by it (no handshake completes), a deferred revocation check and resumption (with data chosen on the connection or by `Settings::with_resumption_data`), the back-end server of ECH split mode (`ServerConfig::ech_backend`: an inner ClientHello kept as `EchRetry` and completed through a client-facing server, an outer one refused, damaged ones), over a network that drops, duplicates, reorders, damages and forges datagrams with a fuzz-driven clock; then data both ways, key updates, close_notify, exporters, MTU changes, exported authenticators (RFC 9261) in the post-handshake authentication programs, and datagrams shaped like DTLS records (plaintext and unified headers, ACKs, handshake fragments) and replays fed to established connections, and to fresh clients, servers and the `Acceptor`. An undamaged handshake must complete with matching exporters and channel bindings and DTLS 1.3, data must arrive exactly once, datagrams must fit the MTU, and nothing forged or replayed may fail an established connection |
| `tls_dtls_udp` | tls-extensions | The blocking DTLS 1.3 API, `dtls::UdpClient` and `dtls::UdpServer`, over loopback sockets: a server run with short read timeouts in the harness's thread, clients connected with `connect` (the server then on a scoped thread) or with `from_connection` and handshake rounds (also with small MTUs), then data both ways (short buffers, oversized data), close_notify from either side, key updates through `connection_mut`, `remove`, the handshake limit and timeout, read timeouts down to zero, `into_parts` and `from_connection`, a verifier asking for live OCSP (refused, or answered by the client's handler), post-handshake client authentication (`request_client_auth`, `ClientAuthCompleted`), Encrypted Client Hello retries (`set_max_ech_retries`, `ech_retries`), 0-RTT (`send_early_data`, `EarlyData`, the cookie exchange skipped for an address-bound ticket within its amplification limit, replays), and datagrams shaped like DTLS records sent to the server from other sockets and from clients' sockets, and to clients from the server's socket. The server must report events only for connected clients (or, as `EarlyData` and then `Failed` for an abandoned handshake, ones whose early data it accepted) and never `Failed` otherwise, data must arrive intact and once, `handshakes()` and `ech_retries()` must keep to their limits, blocking calls must keep to their read timeout (also under a flood of junk), and junk must never fail a connection |
| `tls_dtls_tokio` | tls-extensions | The real `browntls_tokio::dtls::{UdpClient, UdpServer, UdpListener, SessionLimits, SessionDriver, UdpSession}` public APIs over ephemeral loopback sockets on a bounded current-thread runtime: constructors, authenticated cookie handshakes, separate and empty datagrams, short-buffer retention, oversized rejection, operation deadlines, cancellation and resumption, traffic key updates, close from either side, removal, limits, session isolation, driver lifecycle, accessors, post-handshake client authentication through the event server and a session, exported authenticators (RFC 9261) through the client, the event server and a session (tampered ones included), Encrypted Client Hello retries next to pending handshakes with `UdpSession::ech_status`, and 0-RTT through the event server (`EarlyData`) and sessions (`recv_early_data`); deterministic seed replay checks meaningful paths |
| `tls_dtls_tokio_low_level` | tls-extensions | `browntls_tokio::dtls::low_level::{DtlsDriver, ClientDriver, ServerDriver, DatagramTransport, DriverParts}` over a faulty in-memory link under paused time and over loopback UDP: every constructor, handshakes through `ServerConnection` or an `Acceptor` (with stateless retries and a ClientHello coalesced with early data), DTLS 1.2, lent and copied receives, short buffers, KeyUpdates, cancelled operations, deadlines, held-back sends, junk, datagrams refused as too big, closes, `into_parts` and rebuilt drivers, 0-RTT with `send_early_data` and `recv_early_data`; a model of each direction checks what arrives |
| `tls_auth` | tls-extensions | Delegated credentials (decoding, issuing, validity windows, `validate` against an independent validation, handshakes with a server's credential, and client authentication with a client's credential in or after the handshake, against a buffered or unbuffered server that asks for one or not, with fuzz-chosen schemes, sides and clocks, and resumption) and exported authenticators between connected peers, and client certificate URLs (RFC 6066 §5): PkiPath decoding and encoding, URL entries and lists against a model, TLS 1.2 handshakes whose server pauses for the chain (buffered, unbuffered and the six Tokio acceptors with a fetcher) with fuzz-chosen policies, URLs and answers; a query surfaces exactly when the policy allows every URL, a paused server reads nothing and refuses a wrong id; TLS 1.3 client authentication with ML-DSA (`draft-ietf-tls-mldsa-06`) and RFC 9963 legacy RSA identities, in or after the handshake, with or without ML-DSA or the RFC 9963 opt-in of either provider, against a model of the scheme used and the decline |
| `tls_openpgp` | tls-extensions | OpenPGP certificates (RFC 9580) and RFC 6091: parsing of fuzzed certificates and validation of every key ID they list (a validated key belongs to the certificate, with consistent fingerprints and key IDs), certificates built with fuzz-chosen keys, key flags, expiry, user IDs, subkeys and revocations validated and turned into credentials against a model, tampered built certificates, and TLS 1.2 handshakes with fuzz-chosen OpenPGP settings on both sides (offer, X.509 fallback, credentials, client verifier, mandatory client authentication, fingerprints and resolvers, trust, versions) against a model of the negotiation, optionally with a tampered server flight |
| `tls_codec` | tls-codec | The doc-hidden codec re-exports, record payload types, distinguished names and stored session values |

The `tls_dtls` CID API programs select DTLS 1.2 or 1.3, either provider,
three server construction paths and nonempty or empty CID directions. They
exchange authenticated application records over the bounded simulated network;
DTLS 1.3 also requests and issues IDs and checks immediate rotation. DTLS 1.2
checks the negotiated AEAD capability and exercises CID record protection via
the connection. The blocking server constructor is exercised when a loopback
socket can be bound. These programs use a fixed address and do not model path
migration or return routability checks. They select a valid 128 KiB, 1 MiB or
4 MiB retained-handshake output budget for both peers.

The `tls_dtls` DTLS-SRTP programs (RFC 5764) select DTLS 1.2 or 1.3, either
provider, the cookie exchange or none, and fuzz-chosen profile lists (known
and unknown values, repeats), MKIs and MKI acceptance on each side, or SRTP
off. Settings must refuse exactly the empty, unknown and repeated lists and
MKIs over 255 bytes. An undamaged handshake must complete with the client's
first profile the server supports and the MKI echoed only when accepted;
both sides must then derive equal keys, equal to the exporter with the label
`EXTRACTOR-dtls_srtp` and no context and split as §4.2 lays them out. Other
programs XOR fuzz bytes into the client's offer or, in DTLS 1.2, the
server's answer; a handshake that still completes must end in agreement.
The Tokio session programs check that `UdpSession::srtp_keying_material`
is refused when SRTP was not negotiated.

The `tls_dtls` post-handshake authentication programs (RFC 9147 §5.8.4) pick
either provider, the cookie exchange, no cookie exchange or the `Acceptor`, and
whether the client offers `post_handshake_auth`. They then interleave
requests, fuzz-driven network runs, client data, key updates on either side and
a closing client. A request must succeed exactly when it was offered and none
is unanswered; a run that loses at most three datagrams must complete every
request with the client's certificate, one answer per request and no timer
left, and data sent meanwhile must arrive.

The `tls_dtls` Encrypted Client Hello programs (RFC 9849 over DTLS 1.3) pick
the cookie exchange, no cookie exchange or the `Acceptor`, and an accepted,
rejected (stale keys) or GREASE offer, then run the handshake over the
fuzz-driven network. The `Acceptor` must keep the connection of an accepted
offer and nothing for the others. An undamaged handshake must complete with
the inner hello for an accepted offer and complete for a GREASE one, then
carry data both ways; a rejection must fail the client with the server's
retry configurations.

The `tls_dtls` 0-RTT programs (RFC 9147 §5.6, §6.1) pick either provider,
single-use or stateless tickets, and a server without the cookie exchange,
with it (with or without `Settings::with_early_data_without_cookie`, from
the ticket's address or another one) or an `Acceptor` with that setting.
After a first handshake leaves tickets, the resuming ClientHello and up to
three early data datagrams may first be replayed to another connection, then
go over the fuzz-driven network. An undamaged handshake must complete and
accept early data exactly when a single-use ticket is used once without the
cookie exchange, or with it skipped for the ticket's address. Early data must
arrive at most once over the replay and the real connection together, as sent,
only through `Received::early_data` (or `take_acceptor_early_data`), and the
server must never send more than three times what it received before the
client's address is validated (RFC 9147 §5.1); seeds that lose the server's
flight for a while drive its retransmissions into that limit.

`tls_dtls_udp` header bits 7 and 6 together select a post-handshake
authentication program over loopback (bit 0: RustCrypto, bit 1: a client that
does not offer, bits 2-3: one to three requests, bit 4: the first through
`connection_mut`, bit 5: a live OCSP lookup of each certificate, answered
through `resolve_peer_revocation`): `UdpServer::request_client_auth` on a thread
while a blocking `UdpClient` reads. `tls_dtls_tokio` flag bit 7 selects the same
for the Tokio event server and a `UdpSession` (flag bit 0: RustCrypto, bit 1:
live OCSP lookups through `set_revocation_fetcher`, then the same for a client's
handshake, bit 4: a client that does not offer, the constructor selector: one to
three requests), with `client_auth_completed` also cancelled before any outcome.
Both check that a request for an address that is not a connected client fails
with `NotConnected`, that one succeeds exactly when the client offered and none
is unanswered (a refused one leaving the association usable), and that each is
reported once as `Authenticated`, with the client's certificate, and answered
once. A session's outcome wait fails with `NotConnected` after its close.

`tls_dtls_udp` header bits 7 and 5 (bit 6 clear) select an Encrypted Client
Hello program (`src/tls_dtls_udp/ech.rs`), and `tls_dtls_tokio` flag bits 7
and 5 the same for the Tokio event server (`src/tls_dtls_tokio/ech.rs`, with
the constructor selector as the offer and a final `UdpListener` session that
reports `ech_status`). Low-level clients on their own loopback sockets offer
ECH with the server's keys, with stale keys, as GREASE or not at all
(`setup::ech_configs`, native HPKE, either provider for the rest), next to a
fuzz-chosen ECH retry limit, handshake limit, number of clients flooding
first ClientHellos with accepted offers, an optional pending handshake
without ECH, a retransmitted first ClientHello, an expiring retry and (Tokio)
a lowered retry limit. Only an accepted offer may leave state after the first
ClientHello, as an ECH retry and never as a handshake; `ech_retries()` must
keep to its limit and never evict a pending handshake, which still
completes; a retransmitted first ClientHello must get the same
HelloRetryRequest; the second ClientHello must turn the retry into a
handshake under the handshake limit, while an evicted retry's is ignored; the
handshake must end with the expected ECH status on both sides (`RejectedEch`
on the client for stale keys), and an unanswered retry must expire. Five seeds
per target reach these paths; `tls_dtls_udp::tests::seeds_reach_every_operation`
and `tls_dtls_tokio::tests::ech_seeds_reach_ech_retries` assert it.

With header (flag) bit 1 too, the same bits select ECH split mode through the
client-facing server of each adapter (`src/tls_dtls_udp/ech_split.rs`:
`UdpServer::set_ech_split`; `src/tls_dtls_tokio/ech_split.rs`:
`ech_split::dtls::ClientFacingListener` and its driver), with a back-end server
that echoes. Bit 2 turns connection ID routing on: the back-end server issues
its IDs under a `ConnectionIdRoutingKey` that the client-facing server holds
too, with return routability checks (basic path selection) and fuzzed path
bounds (`max_paths`, `path_interval`, `max_new_paths_per_second`); after a
handshake through a forward, copies of the client's ID are sent from an address
no client has, and the client moves to a new socket under a spare ID. With bit 3
too, the back-end server changes routing keys before serving
(`set_connection_id_routing`) and the client-facing server holds both keys (in
Tokio through `ClientFacingListener::set_acceptor`). Nothing may reach the
copying address, and the address a client moved to must never become a forward
(in Tokio, nor a local client) of its own; whether the move succeeds depends on
the limits (and in Tokio, copies and moves start only in the first second). The
split seeds of `seeds_reach_every_operation` and
`ech_split_seeds_reach_the_split_mode` reach copies and a completed move.

`tls_dtls_udp` header bits 7 and 4 (bits 6 and 5 clear) select a 0-RTT
program (`src/tls_dtls_udp/early.rs`), and `tls_dtls_tokio` flag bits 7 and 6
(bit 5 clear) the same for the Tokio event server and sessions
(`src/tls_dtls_tokio/early.rs`, with the constructor selector as the mode).
A first handshake leaves the client tickets bound to its address
(`setup::early_configs`, an X25519 key share, either provider); then a
resumption sends up to three early datagrams through
`UdpClient::send_early_data`, or as low-level datagrams (also with the early
data in the ClientHello's datagram, which the acceptor keeps), to a server with
`Settings::with_early_data_without_cookie` from the ticket's address, without
it, from another address, or with stateless tickets. Early data must be
possible on the client exactly when its ticket allows it and accepted only in
the first case; the event servers must report it then, once each, in order,
as `EarlyData` before `Connected` and never as `Received`, with the pending
connection available and counted as a handshake; a session must hand it over
only through `recv_early_data`; what a rejected client sends again must arrive
as 1-RTT data; the server must send at most three times what it received
before the client's handshake flight; a replayed ClientHello with early data
must be refused (blocking target), and a handshake that reported early data
and is abandoned must end with `Failed`. Fourteen seeds (`tls_dtls_udp`) and
thirteen (`tls_dtls_tokio`) reach these paths;
`tls_dtls_udp::tests::seeds_reach_every_operation` and
`tls_dtls_tokio::tests::early_seeds_reach_early_data` assert it.

The protocol targets generate certificates and keys once per process and
handshake randomness comes from the operating system, as in the connection
targets below.

`browntls-pki` has no cryptography of its own, so `pki_cert` and `pki_crl`
supply stand-in signature algorithms (ECDSA, RSA, RSASSA-PSS, Ed25519 and
the three ML-DSA identifiers) that accept everything, reject everything, or
decide from a signature byte. Path building therefore runs to
its full depth on forged chains, which real providers would stop at the first
signature.

### Tokio DTLS programs

`tls_dtls_tokio` enables the existing `browntls-tokio/dtls` feature and reuses
`src/tls_dtls/setup.rs` with real providers, generated localhost certificates,
root verification and cookie sealing. Each input creates an event server and
one client, or a session listener/driver with at most two authenticated clients,
on `127.0.0.1:0`. They run in the calling thread with real I/O and monotonic
timers; there are no endpoint tasks or external destinations.
The runtime and all sockets are dropped when the input ends or unwinds.

The three-byte header selects the client constructor modulo four (`new`,
`from_connection`, `connect`, or `new` with handshake cancellation and a
positive API timeout before resumption), provider bits 0 and 1 and certificate
key type in bits 2 and 3 of the second byte, and MTU modulo three (256, 512,
1200, used by `from_connection`). Bit 4 of the second byte first exercises
rejected unconnected client sockets, connected server sockets and a server
configuration without cookies. A maximum of 24 actions follow:

| Selector modulo 16 | Arguments and action |
|---|---|
| 0, 1, 2 | One-byte-length payload: client send, server send, server send followed by a short client receive buffer and a full retry |
| 3 | One byte modulo three: idle client/server API deadlines in milliseconds, including zero, then `None`, cancellation and restoration |
| 4 | Poll and drop pending client receive and server event futures, then exchange data to verify resumption |
| 5 | Server traffic key refresh, then data both ways |
| 6 | Addresses, negotiated version, peers, handshake count, connection accessors and matching exporters |
| 7 | Two bytes: handshake/peer limits modulo four, and handshake lifetime in milliseconds; established traffic must continue |
| 8, 9, 10 | Oversized sends rejected on both sides, unknown-peer operations rejected locally, or repeated handshake completion |
| 11, 12, 13, 14 | Client close, server close, removal, or poll client close once and resume it; these end the program |
| 15 | One-byte-length payload: queue two distinct datagrams each way before receiving them separately |

Client payloads are capped at the negotiated application-data limit, except
for the explicit oversized action. Receives compare each entire record with
its expected bytes; empty records must return `Recv::Data(0)`, and a short
buffer must preserve the record. Unexpected events, duplicate application
records, missing data and failed authentic associations fail the harness.
Each wait has a two-second outer bound and an input a ten-second bound;
these cooperative Tokio timers cannot preempt a synchronous poll that hangs.
The positive API timeout checks elapsed time and the outer bound detects
stalls. No paused-time auto-advance races real socket readiness.

Four fixed seeds cover every selector and the public functions in
`crates/browntls-tokio/src/dtls/{client,server}.rs` by intended call paths,
except `UdpServer::request_client_auth` and the `set_revocation_fetcher`
methods, which the post-handshake authentication seeds reach.
`tls_dtls_tokio::tests::seeds_reach_public_api_sequences` asserts the
constructor, authenticated handshake, data, cancellation, deadline and close
milestones without depending on mutations;
`tls_dtls_tokio::tests::pha_seeds_reach_client_authentication` asserts the
authentication milestones. The shared seed smoke test also
runs their truncations and mutations. Actual public-function coverage is
established by the LLVM coverage command below, after execution.

Migration seeds in `tls_dtls` run a CID update, lookup, and protected RRC
challenge and response on the simulated network. `tls_dtls_udp` runs blocking
loopback rebinding with both path-selection policies and empty or nonempty
client receiving CIDs. Header bit 7 selects this bounded program.
`tls_dtls_tokio` header bit 6 selects a separate listener/session rebinding
program with the same directions; it checks the address-change notification
and stable original peer address. These programs require replay and LLVM
coverage measurement to establish which public function bodies were reached.

Bit 5 of the second header byte selects the session program below. Inputs
with that bit clear retain the existing event-server program and its four
seeds. In session mode, even constructor selectors use `UdpListener::new`;
odd selectors use `new_with_versions` with explicit DTLS 1.3. Clients use
`from_connection` for selector 1 and `new` otherwise. The MTU choice also
selects receive queues of 2--4 datagrams and command queues of 1--2 commands.
Both handle and accept limits are two. `SessionLimits::default` and Debug
implementations are exercised without allocating the default queues. Bit 4
tests zero/oversized counts, overflowing and excessive byte budgets,
connected sockets and configurations without cookies before a valid listener.
Every session program sets the listener's bounds and timeouts before its
driver runs, and is refused a connection ID routing key without IDs.

The session action byte uses its low nibble as the operation and its high
nibble modulo the current peer count as the peer selector. Up to 24 actions
run; at most two handshakes occur, even with repeated admission actions.

| Low nibble | Arguments and session action |
|---|---|
| 0, 1, 2 | One-byte-length payload: client send, session send, or two distinct datagrams each way before separate receives |
| 3 | Cancel pending session receive and listener accept, then prove receive resumes |
| 4 | Cancel a queued send and a queued or capacity-blocked close, then exchange data both ways |
| 5 | Reject a 65,536-byte session send, then prove the session remains usable |
| 6 | Authenticate and accept a second client, if admissions remain open and only one handshake has occurred |
| 7 | Drop the listener, then prove existing sessions still exchange data |
| 8, 9 | Remote or local graceful close; check drained input, repeated EOF/close, send rejection and unrelated peer usability; end the program |
| 10 | Drop the running driver; check `BrokenPipe` from live session operations and listener accept; end the program |
| 11 | Drop the selected handle; end the program and check driver shutdown after all remaining handles drop |
| 12, 13, 14, 15 | Address/Debug accessors, empty datagrams both ways, cancel a queued close then send, or exchange distinct traffic on every live peer |

The driver future is polled alongside application operations without spawning
a task. Cancellation setup polls only the application, ensuring queued
commands cannot execute before cancellation. Shared association contracts
compare entire datagrams, clamp client payloads to its MTU-dependent limit,
and check terminal behavior. Nonterminal program completion pumps I/O through
short idle deadlines to check for unexpected data or a delayed close.
Five additional seeds register through the existing target and corpus
generator; `tls_dtls_tokio::tests::session_seeds_reach_public_api_contracts`
asserts their listener, session, cancellation and driver milestones. The
shared seed smoke test also mutates and truncates these seeds. LLVM coverage
must still establish actual function reachability after execution.

Cancellation is deterministic for pending handshake, receive, event and
session-command futures. The event-server close action polls once and
resumes, but a writable socket may finish the first poll. This target does
not force socket backpressure, cancel a sealed send, saturate session receive
or accept queues, test admission eviction or inject forged traffic. These
are coverage limits, not reasons to exempt public functions.

`tls_dtls_tokio_low_level` drives `browntls_tokio::dtls::low_level`: a
client and a server `DtlsDriver` over an in-memory link of unbounded
channels, in a current-thread runtime with paused time, so that
retransmissions and deadlines advance Tokio's clock instead of waiting.
Configurations, certificates and sealers come from `src/tls_dtls/setup.rs`,
made once per process. The header byte picks the providers (bits 0 and 1),
the key type (bits 2 and 3), a server admitted through `dtls::Acceptor`
(bit 4, else `ServerConnection::new` with its own cookie exchange), DTLS 1.2
(bit 5), the 0-RTT program (bit 6) and the loopback UDP program (bit 7).
The second byte sets the link's drop, duplicate, reorder and corrupt
periods in both directions; the third picks the client's constructor
(`new`, `with_clock_origin`, `connect`, or a handshake polled once and
dropped first), and with bit 7 a client that looks the server's certificate
up (live OCSP, bits 2 and 3: the answer).
Up to 32 actions follow (`src/tls_dtls_tokio_low_level/ops.rs`):
sends, lent and copied receives with fuzzed buffer lengths, KeyUpdates,
operations polled once and dropped, deadlines, a gate that holds one
side's sends back, junk datagrams, closes, `into_parts` with a rebuilt
driver (its unsent datagram sent first, within the link's size limit),
MTUs through `get_mut` with a size limit over which both links refuse
datagrams as too big (`EMSGSIZE`), the accessors and oversized sends.
Every application datagram is numbered, and a model of each direction
requires every record received to be one sent, at most once; without
faults or junk also in order, and, after both sides drain, every confirmed
send. Application data refused as too big fails its operation and is
never confirmed; the drivers go on. The limits stay above the 256-byte
bottom of the handshake output's back-off, so `EMSGSIZE` may fail only a
send, or an operation of a driver that may still hold the datagram of a
cancelled or timed-out send. The 0-RTT program resumes with a ticket from
a first handshake, sends up to three early datagrams, optionally hands the
acceptor the ClientHello and the first of them together, and requires
undisturbed early data to be accepted on both sides and taken whole
through `recv_early_data`. The UDP program runs `connect` over an owned
or borrowed connected socket against a server on an `Arc<UdpSocket>` in a
boxed transport behind `&mut`, in real time with two-second bounds.
`tls_dtls_tokio_low_level::tests::seeds_reach_the_driver_api` asserts that
the seeds reach each of these paths.

### Connection targets

Mutation cannot produce a valid key share, signature or protected record, so
raw bytes alone stop at the first handshake message. The `client` and `server`
harnesses add two devices (`src/connection.rs`):

- A genuine peer in the same process delivers the first zero to three flights
  of a real handshake, optionally with records dropped from the end of the
  last one. The fuzzed bytes follow from that state, including after a
  completed handshake (tickets, KeyUpdate, alerts, application data).
- A provider variant replaces TLS 1.3 record protection with the identity
  transform, so that records written by the fuzzer are accepted as plaintext
  once handshake keys exist. That exposes EncryptedExtensions,
  CertificateRequest, Certificate, CompressedCertificate and post-handshake
  messages. Key exchange, the key schedule, Finished and signatures stay real.

The mode byte selects the provider variant, client authentication, TLS 1.2
only, raw or record-framed input, and the number of genuine flights.
Configurations are fixed for the process. Handshake randomness comes from the
operating system, so the genuine flights differ between executions and inputs
that depend on them do not replay byte for byte; a finding is reported with the
input and the behaviour, and the fuzzed part does reproduce.

TLS 1.2 keeps real record protection: after its ChangeCipherSpec only
undecryptable records can be injected.

## Running

Fuzzing needs a nightly toolchain and `cargo-fuzz`; nothing else in the
repository does.

```sh
cd fuzz
cargo run --example seed_corpus          # writes corpus/<target>/seed-NNN
cargo +nightly fuzz run handshake_message -- -max_total_time=60
```

For `cert_decompress`, add `-malloc_limit_mb=4`: libFuzzer then reports any
single allocation above 4 MiB, which the decompressors must never make
whatever a stream declares.

`cargo fuzz list` prints the targets. Crashes land in `artifacts/<target>/`;
`cargo +nightly fuzz run <target> artifacts/<target>/<file>` replays one. Treat
a crash as a potential vulnerability: follow [SECURITY.md](../SECURITY.md), do
not attach inputs to public issues, and keep evidence in the private
repository named in
[Maintenance](../docs/Maintenance.md#private-security-evidence).

## Checks on the stable toolchain

The harness bodies live in the library (`src/`), the targets in
`fuzz_targets/` are one line each. CI builds everything and runs every harness
over its generated seeds, their truncations and a few mutations with the pinned
stable toolchain, so the harnesses keep compiling and keep reaching a
completed handshake. This is a smoke test, not fuzzing:

```sh
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path fuzz/Cargo.toml --locked
```

## Public API coverage

Together the targets must reach every `pub fn` of `browntls-core`,
`browntls-crypto`, `browntls-pki` and `browntls-tokio`.
`scripts/fuzz/api_coverage.py` checks it: it builds the library tests above with
LLVM source-based coverage, runs them, and fails for any public function
(outside test modules) whose body never ran. A function defined in a macro must
run in every expansion. The facade `browntls` is not in the list: it defines no
`pub fn`, and the functions it re-exports are counted in the crates that define
them.

```sh
rustup component add llvm-tools
python3 scripts/fuzz/api_coverage.py run      # or: list, check <llvm-cov export>
```

A function that cannot be reached from outside the crate goes into
`api-coverage-exemptions.txt` with its reason; an exemption that no longer
matches a missing function fails the check, so the list only shrinks. The
check runs on x86-64; a public function compiled only for another architecture
would be reported as not compiled and need an exemption (there is none today).
Coverage counts everything the tests run, seed generation included, and the
seeds contain certificates with fresh random keys, so a function reached only
through a mutated seed could pass in one run and fail in the next; no such
case is known.

The revocation seeds exercise signed evidence generated once per process,
using a fixed verification time and process-local keys. The Tokio cases run
with the `ocsp` feature, a paused timer, and an in-memory responder.

## Continuous fuzzing

The [Fuzz workflow](../.github/workflows/fuzz.yml) runs the targets as a GitHub
Actions matrix built by `scripts/fuzz/plan.py` from `targets.toml`, which
gives each target a topic and the source files it covers. Every job runs on
one x86-64 runner (`ubuntu-26.04`); fuzzing does not run on Windows or macOS:

- Pull requests fuzz, for two minutes each, the targets whose sources or
  harness changed; a change to the shared fuzz infrastructure selects every
  target.
- A weekly run fuzzes every target for twenty minutes and keeps each target's
  minimized corpus in the Actions cache, which later runs start from. A job
  saves its corpus only when every target it ran and minimized was clean.
- A manual run chooses the targets, the time per target and the
  granularity: one job per target, or one per topic running its targets one
  after another.

Every job builds with AddressSanitizer and debug assertions, which include
overflow checks. The `api-coverage` job runs the coverage check above.

CI therefore fuzzes the x86-64 backends and the portable code only. The
aarch64 and riscv64 backends are compared with the portable code by the
native and QEMU test jobs of the [Rust workflow](../.github/workflows/rust.yml)
instead; to fuzz them, run `scripts/fuzz/run-targets.sh` on such a machine
(`FUZZ_SANITIZER=none` on riscv64, where Rust has no AddressSanitizer
runtime).

`scripts/fuzz/run-targets.sh SECONDS TARGET...` is what each job runs and
works the same locally (set `FUZZ_TOOLCHAIN` to the workflow's nightly). Since
CI logs of this repository are public, a failing target prints only its name,
the kind of finding, libFuzzer's seed, its final statistics and the SHA-256 of
the input. Before fuzzing, the script prints the CPU model, its
crypto-relevant flags and the backend `browntls-crypto` selects for each
algorithm family (`cargo run --example cpu_features`), since runners of the
same label differ in CPU and a finding may depend on the backend that ran.

When `FUZZ_MINIMIZE=1`, minimization is part of a target's success condition.
A nonzero exit, a reported child failure, an inner merge retry or an
unfinished merge attempt, or a new artifact makes the target fail. A zero
`cargo fuzz cmin` exit alone is insufficient: cargo-fuzz 0.13.2 can report a
failed child and exit zero, and libFuzzer's crash-resistant merge can recover
from failed inner processes. The script requests verbose merge diagnostics
and checks them privately before accepting the result.

Before minimizing, the script copies the corpus into a unique
`FUZZ_FINDINGS/<target>/cmin.*/before` directory. The same attempt directory
holds its log, artifacts and merge control file. A failed minimization
keeps that evidence and moves any remaining corpus out of the cache tree;
other targets still run, but the job fails and cannot save its corpus cache.
A successful minimization removes only its own snapshot and diagnostics.
Minimization runs on the normal corpus path so that cargo-fuzz's rename
operations stay on the same filesystem, even when `FUZZ_FINDINGS` is on
another mount. Its temporary corpora under `fuzz/` are outside the cached
`fuzz/corpus` tree.

The seed alone does not replay a run (the starting corpus and the generated
certificates differ), so the workflow keeps a failing job's findings
directory (crash inputs, libFuzzer logs and the quarantined corpus) for the
maintainers, encrypted: `scripts/fuzz/findings-envelope.sh seal` packs it and
encrypts it as CMS AuthEnvelopedData (ECDH P-384, AES-256-GCM) to the
recipient certificate in the Actions variable `FUZZ_FINDINGS_RECIPIENT`
(PEM; an organization variable at present, which GitHub does not pass to
workflows of pull requests from forks), and only the sealed file is
uploaded, as the artifact `fuzz-findings-sealed-<job>-<attempt>`, kept for
14 days. Anyone signed in
can download it; only the private key opens it. The job log shows the
certificate's SHA-256 fingerprint. Without the variable, or in a run that
does not receive it, nothing is uploaded and the findings are lost with the
runner. A maintainer opens a download with

```sh
scripts/fuzz/findings-envelope.sh open KEY CERT findings.cms NEW-DIRECTORY
```

which refuses a modified file before unpacking anything and leaves
`NEW-DIRECTORY` and everything in it accessible to the caller only, whatever
the caller's umask or the modes the archive records (a default ACL on a parent
directory weakens this; see the script's header). Anyone can encrypt
to the public certificate, so treat what it unpacks as untrusted input, keep
it out of public places, and handle a finding as a potential vulnerability,
as described under [Running](#running). The private key is never committed to
this repository; `findings-envelope.sh keygen KEY CERT` makes a new pair
(replace the variable to rotate it). Without the sealed findings, fuzz that
target locally until it reproduces.

The input that fails can be an entry of the corpus the job started from (a
cached corpus or a seed) rather than a new mutation. Pull requests, from forks
too, can restore the Actions cache, so a saved corpus holding that input would
publish what the printed hash identifies. The script therefore moves a failing
target's corpus into `FUZZ_FINDINGS` (`<target>/corpus.XXXXXX/`; locally under
`fuzz/findings/`, where it also helps to reproduce the finding), and the
workflow saves no corpus from a job that failed, was cancelled or timed out.
Once the finding is fixed, the next clean run saves a corpus again.

A topic-granularity run keeps its own corpus, separate from the per-target
corpora of the weekly run.

Record each manual campaign (revision, toolchain, targets, duration, result)
with the change it supports.
