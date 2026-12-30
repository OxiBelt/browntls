# Docker end-to-end tests

These tests run browntls against other TLS implementations over a real
network: every peer runs in its own container on a run-specific Docker network,
and the browntls side is the release build of
[`browntls-e2e`](../../crates/browntls-e2e/src/main.rs), a small command-line
client and server, statically linked for the target architecture. It depends
on the [`browntls`](../../crates/browntls/README.md) facade crate alone, with
the `tokio` and `ktls` features, so the matrix runs the library through the
paths an application uses.
[`e2e.py`](e2e.py) defines the matrix, the scenarios and the checks, and
[`.github/workflows/e2e.yml`](../../.github/workflows/e2e.yml) runs them in CI.

They complement, and do not replace, the in-process handshake suites and the
loopback OpenSSL interop tests in `crates/browntls-core/tests/`. A passing run
is evidence for the configurations listed here only.

## Matrix

Each CI job pairs one architecture with one peer suite.

| Architecture | Runner | browntls build |
|---|---|---|
| `amd64` | GitHub-hosted `ubuntu-26.04` | `x86_64-unknown-linux-musl`, `-C target-cpu=x86-64-v3` (the minimum x86-64 level) |
| `arm64` | GitHub-hosted `ubuntu-26.04-arm` | `aarch64-unknown-linux-musl` |
| `riscv64` | RISE `ubuntu-24.04-riscv` (native RV64GC hardware) | `riscv64gc-unknown-linux-musl` |
| `riscv64-zvk` | `ubuntu-26.04`, browntls under QEMU user-mode emulation (RVV 1.0, VLEN 256, vector crypto) | `riscv64gc-unknown-linux-musl` asserting `v` and the Zvk extensions |

| Suite | Peer |
|---|---|
| `openssl` | OpenSSL 3.5 or later from Alpine 3.25 ([`peer/alpine.Dockerfile`](peer/alpine.Dockerfile)), with the three RFC 10024 hybrids |
| `openssl-3.0` | OpenSSL 3.0 from Ubuntu 24.04 LTS ([`peer/ubuntu.Dockerfile`](peer/ubuntu.Dockerfile)), without post-quantum groups |
| `openssl-ubuntu-26.04` | OpenSSL 3.5 from Ubuntu 26.04 LTS ([`peer/ubuntu-26.04.Dockerfile`](peer/ubuntu-26.04.Dockerfile)), with the three RFC 10024 hybrids; not on `riscv64`, whose runner lacks the RVA23 profile Ubuntu 26.04's riscv64 image requires |
| `gnutls` | GnuTLS 3.8 from Alpine 3.25 |
| `gnutls-heartbeat` | GnuTLS 3.8.14 built from the upstream release with `--enable-heartbeat-support` ([`peer/gnutls-heartbeat.Dockerfile`](peer/gnutls-heartbeat.Dockerfile), tarball checked against its SHA-256): the heartbeat scenarios only, on `amd64` and `arm64` |
| `browntls` | browntls client and server in separate containers |
| `go` | Go 1.27 `crypto/tls` ([`peer/go.Dockerfile`](peer/go.Dockerfile), the program in [`peer/go/`](peer/go/main.go)): Encrypted Client Hello and QUIC-TLS scenarios only |

The matrix runs on Linux runners only. Windows and macOS have no Docker E2E
jobs; their CI coverage is the native Clippy and test jobs of the
[Rust workflow](../../.github/workflows/rust.yml) (see
[supported platforms](../../docs/Platforms.md)).

Peer containers run natively on the runner; only the browntls containers use
the target platform, so in the emulated job the peers are not slowed down.
CI keeps each peer image in the Actions cache per runner label for an ISO week
and until `peer/` changes: runs on `main` save it, every other run restores
it, and a job builds the image (`build-peer`) only when the cache has none. The
distribution archives the peer images install from have been slow enough from
the x86-64 runners to time a build out.
Before the scenarios run, the harness records which acceleration backend
`browntls-e2e info` reports for each algorithm family and fails if an
architecture's expected accelerated families (AES-NI, PCLMULQDQ, AVX2 and
BMI2/ADX on x86-64-v3; AES, PMULL and SHA2 on the Arm runners; Zvkned, Zvkg,
Zvknh and RVV in the emulated RISC-V job) fell back to portable code.

## RFC 10024 hybrid key agreement

The OpenSSL 3.5 suites exercise all three hybrid groups with browntls in
each role. A direct case restricts both peers to the target group. A retry
case offers X25519 as the first client share and restricts the server to
the target hybrid. The harness verifies the negotiated group and
handshake kind and checks data in both directions.

The pinned wolfSSL DTLS 1.3 suite uses the same three groups over UDP in
both roles. These exchanges verify both certificates, retry, negotiated
group, data and clean shutdown.


## Scenarios

`python3 tests/e2e/e2e.py list` prints the scenarios of each suite. Each one
runs with browntls as client against the peer's server and, where the scenario
allows it, with browntls as server against the peer's client:

- both sides on their defaults: X25519MLKEM768 with a post-quantum peer;
  a peer without post-quantum groups must refuse the browntls defaults
  (X25519MLKEM768 alone), and the browntls side must fail for that reason;
- browntls on the opt-in `COMPAT_KX_GROUPS` order and the peer on its
  defaults: X25519MLKEM768 with a post-quantum peer, X25519 otherwise;
- TLS 1.3 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 over X25519,
  P-256, P-384 and the RFC 10024 hybrids, with ECDSA P-256, RSA 2048 and Ed25519
  certificates (and ML-DSA, below);
- a HelloRetryRequest (the server accepts only P-256; the browntls client
  offers the `COMPAT_KX_GROUPS` order and sends no key share for P-256);
- client authentication in TLS 1.3 and TLS 1.2;
- session resumption in TLS 1.3 and TLS 1.2 (browntls client, second
  connection must be resumed);
- TLS 1.2 ECDHE-ECDSA and ECDHE-RSA with AES-GCM, ChaCha20-Poly1305 and AES-CBC
  with Encrypt-then-MAC;
- a TLS 1.2 CBC peer without Encrypt-then-MAC: browntls must refuse it by
  default (and fail for that reason), and must complete the handshake when
  `allow_mac_then_encrypt` is set;
- the optional extensions in TLS 1.3 (also with resumption and with client
  authentication) and TLS 1.2: a `record_size_limit` of 512 (RFC 8449) on
  the browntls side, which a peer implementing it (GnuTLS) must respect;
  GREASE values (RFC 8701) on the browntls side, in the ClientHello of a
  client and in the TLS 1.3 NewSessionTicket and CertificateRequest messages
  of a server (`tls13-optional-extensions-client-auth` has the peer client
  answer a GREASE CertificateRequest with its certificate); and, as a
  browntls client, `ticket_request` (RFC 9149) and a ClientHello padded to
  1024 bytes (RFC 7685);
- focused GnuTLS record-size-limit exchanges in TLS 1.2 and 1.3, in both
  browntls roles, with asymmetric 1024-byte and 512-byte endpoint limits and
  4096 bytes of application data in each direction;
- TLS 1.2 PSK suites (RFC 4279; suites `openssl`, `openssl-3.0`,
  `openssl-ubuntu-26.04` and `browntls`): `ECDHE_PSK` with AES-CBC (RFC
  5489), `PSK` with AES-GCM and AES-CBC (RFC 5487), `PSK` and `ECDHE_PSK`
  with ChaCha20-Poly1305 (RFC 7905, `tls12-psk-chacha20`,
  `tls12-psk-ecdhe-chacha20`) and `PSK` with AES-128/256-CCM and CCM_8
  (RFC 6655, `tls12-psk-aes{128,256}ccm{,8}`; OpenSSL is asked for
  security level 0 for CCM_8, which OpenSSL 3.2 and later rate at 64
  bits), in both roles, the
  browntls server without a certificate (`browntls-e2e --tls12-psk-file`,
  `--tls12-psk-identity`; OpenSSL with `-psk`, `-psk_identity` and, as a
  server, `-nocert`), also through the buffered and unbuffered streams of
  `browntls-tokio`. The key is a fixed test key that `generate_pki` writes
  next to the certificates. browntls must report the key's identity
  (`external_psk_identity`) and no peer certificate. The `ECDHE_PSK`
  AES-GCM and AES-CCM suites of RFC 8442 (`tls12-psk-rfc8442-*`) run
  between two browntls peers here: OpenSSL and GnuTLS do not implement
  them (Botan implements all four and wolfSSL AES-128-GCM, see
  [extension interoperability](#extension-interoperability));
- the asynchronous streams of `browntls-tokio`, reached as `browntls::tokio`
  (`browntls-e2e --async`, a single-threaded Tokio runtime, confirmed by
  `"io":"async"` in the output):
  TLS 1.3 with client authentication and TLS 1.2 in both roles, and TLS 1.3
  resumption as a client;
- 0-RTT and 0.5-RTT data on a browntls server built on the unbuffered streams of
  `browntls-tokio` (`unbuffered-tls13-early-data`, OpenSSL suites, browntls as
  server only): `browntls-e2e server --unbuffered --early-data` issues tickets
  allowing early data and sets `send_half_rtt_data`, and its acceptor returns
  before the handshake completes when a connection accepted early data. The
  OpenSSL client saves the first connection's session (`s_client -sess_out`) and
  resumes it, sending its request only as early data (`-sess_in -early_data`).
  The server reads the request through `early_data_reader` and writes the reply
  before it processes the client's Finished. The harness requires a resumed
  second connection that reports `"io":"tokio-unbuffered"`, `"early_data":true`
  and `"half_rtt":true` (the handshake still in progress after the reply was
  written), a full first connection that reports neither, and the reply printed
  by both client runs. `unbuffered-split-tls13-early-data` repeats it with
  `--split`: the server splits each stream with `into_split`, its read half
  reads the request (through `ReadHalf::early_data_reader` on the resumed
  connection) and its write half sends the reply; both connections must also
  report `"split":true`;
- `buffered-half-rtt-refresh` and
  `buffered-half-rtt-refresh-flush-control` run two browntls
  peers in separate containers with one fresh 32-byte external PSK in the
  run-owned Docker volume. The server accepts early data, wraps its TCP
  transport in a 32 KiB Tokio `BufWriter`, reads the 0-RTT request, queues a
  half-RTT reply and refreshes traffic keys. The low-level client withholds
  EndOfEarlyData and Finished until it has verified that reply. The harness
  checks the event order, completion of the refresh after Finished, and a
  protected post-handshake reply. The control explicitly flushes the queued
  reply before refreshing keys. The PSK stays out of command output and logs;
  the run's labeled volume is removed with the other run resources;
- `routed-unbuffered-half-rtt` and its
  `routed-unbuffered-half-rtt-disabled-control` run a fresh unbuffered TLS 1.3
  browntls server against the ordinary browntls and OpenSSL clients. The
  server calls `browntls::ktls::routing::RoutedUnbuffered::new` before the
  handshake, with routing inactive and secret extraction disabled. The first
  case enables `send_half_rtt_data`; the control leaves it disabled. Both must
  remain in userspace, return with the handshake complete, receive the request
  and send its reversed reply as protected application data. The harness
  checks the configured half-RTT value, routing state, placement, extraction
  setting, handshake state, negotiated TLS 1.3 parameters, certificate
  verification and reply;
- a KeyUpdate that browntls sends after the TLS 1.3 handshake, asking the
  peer to update too (RFC 9846 §4.7.3), through the blocking streams
  (`tls13-key-update`) and the buffered and unbuffered streams of
  `browntls-tokio` (`async-tls13-key-update`, `unbuffered-tls13-key-update`),
  in both roles (`browntls-e2e --key-update`). browntls must report
  `"key_update":true`, which says only that `refresh_traffic_keys`
  succeeded. The evidence that the KeyUpdate went out comes from OpenSSL:
  the peer runs with `-msg` and must log the received KeyUpdate with
  `update_requested`, and as a server also its own answer with
  `update_not_requested`; the request or reply that follows is protected by
  the new keys. Against GnuTLS and between two browntls peers (both sending
  one) the scenarios show only that the exchange still works after the
  call;
- RFC 6520 heartbeats over TLS 1.2 and 1.3 (`tls12-heartbeat`,
  `tls13-heartbeat`; suites `gnutls`, `gnutls-heartbeat` and `browntls`,
  both roles): both sides
  run with `--heartbeat` (`browntls-e2e --heartbeat` advertises
  `peer_allowed_to_send` and, when the peer allows requests, sends one after
  the handshake and waits for its response). The request line is
  `**HEARTBEAT**`, a `gnutls-serv` command: the server sends a request of its
  own, waits for the answer and replies `Successfully executed command`.
  Between two browntls peers each side must report
  `"heartbeat_peer_mode":"peer_allowed_to_send"` and
  `"heartbeat_answered":true`, and so must browntls against
  `gnutls-heartbeat` (GnuTLS answers browntls's request, and in the client
  role browntls answers the one `gnutls-serv` sends). The Alpine GnuTLS is
  built without `--enable-heartbeat-support` (GnuTLS disables heartbeats
  unless configured with it), so its `--heartbeat` neither offers nor
  accepts the extension: against it browntls must report `"none"` and an
  unanswered heartbeat, and the exchange must still work. OpenSSL 1.1.0
  removed heartbeat support, so
  the OpenSSL suites do not run these scenarios;
- TLS 1.3 authentication with ML-DSA certificates (`draft-ietf-tls-mldsa-06`,
  an Internet-Draft; suites `openssl`, `openssl-ubuntu-26.04` and
  `browntls`): `tls13-mldsa44`, `tls13-mldsa65` and `tls13-mldsa87` (CA and
  end entities of one parameter set; ML-DSA-65 in both browntls roles, the
  others with browntls as client) and `tls13-mldsa65-client-auth` (mutual
  authentication, both roles). browntls runs with the native provider's
  defaults, which include ML-DSA (`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`
  and `KEY_PROVIDER_WITH_ML_DSA`), and the OpenSSL peer is restricted to the
  certificate's scheme with `-sigalgs mldsa44|mldsa65|mldsa87`, so a passing
  run used that scheme in every `CertificateVerify` OpenSSL sent or accepted.
  `browntls-e2e` does not report the negotiated signature scheme. GnuTLS and
  the OpenSSL 3.0 and Go peers do not run these scenarios;
  [`peer/gen-pki.sh`](peer/gen-pki.sh) makes the ML-DSA PKI only where the
  peer image's OpenSSL lists the schemes (`openssl list
  -tls-signature-algorithms`, OpenSSL 3.5 or later);
- Encrypted Client Hello (RFC 9849, suites `browntls` and `go`), with keys
  made per run by `browntls-e2e ech-keygen` (X25519, public name
  `ech-public.test`) in both server topologies. Shared mode (`ech-shared*`):
  one server decrypts and terminates; the peer is client or server. Split
  mode (`ech-split*`): a browntls client-facing server
  (`browntls-e2e client-facing`, network alias `tls-server`) decrypts the
  ClientHello and relays the connection to a browntls back-end server
  (`server --ech-backend`, alias `ech-backend`), so these run with the
  peer as client only (Go has no split-mode server). Each topology runs
  accepted, after a HelloRetryRequest (the terminating server accepts only
  P-256), and with a stale configuration the client retries with the
  server's retry configurations; plus GREASE, and in split mode random
  configuration identifiers with trial decryption and the public name check
  (browntls client only). The harness checks the ECH status and handshake
  kind on every side, the server name the terminating server saw (the inner
  one), the client-facing server's decisions (`Forward` for an accepted
  offer, `Local` for a rejection it completes itself as the public name),
  the single rejection before a retry, and the application data. The
  `async-ech-split*` and `unbuffered-ech-split*` scenarios run the
  client-facing server over the buffered and unbuffered streams of
  `browntls-tokio` (`client-facing --async`, `--unbuffered`; its relay and
  local completions from `browntls::tokio::ech_split`), after a
  HelloRetryRequest, with retry configurations and with GREASE; its
  decisions, local connections, `ech_required` refusals and relays must
  report `"io":"async"` or `"io":"tokio-unbuffered"`, and each forwarded
  connection must end with a `relayed` event: bytes both ways, or a reset
  (the Go client closes its socket with the back-end server's
  `close_notify` unread, which the blocking relay also takes as the end);
- QUIC-TLS (RFC 9001, suites `browntls` and `go`; see
  [QUIC-TLS interoperability](#quic-tls-interoperability)): `quic-tls`,
  `quic-tls-v2`, `quic-tls-v2-0rtt`, `quic-tls-aes256`, `quic-tls-multipath`,
  `quic-tls-v2-multipath`,
  `quic-tls-hello-retry-request`,
  `quic-tls-resumption`, `quic-tls-0rtt`, `quic-tls-0rtt-refused`,
  `quic-tls-alpn-mismatch`, `quic-tls-extended-key-update`,
  `quic-tls-ech`, `quic-tls-ech-resumption`, `quic-tls-ech-retry-configs`
  and `quic-tls-ech-grease` (browntls client only: Go sends no GREASE ECH).

For every connection the harness checks the protocol version, cipher suite,
key exchange group and handshake kind the browntls side reports, the
certificates it received, and one line of application data in each direction.
Certificates and keys are generated per run, inside a Docker volume, by
[`peer/gen-pki.sh`](peer/gen-pki.sh) (including the certificate for the ECH
public name) and, for the ECH scenarios, `browntls-e2e ech-keygen`.

## Running locally

Requirements: Docker (rootful or rootless), Python 3.10 or newer, and the
toolchain from `rust-toolchain.toml` with the musl target of the architecture
(for example `rustup target add x86_64-unknown-linux-musl`). The binary is
linked by `rust-lld`, so no C cross toolchain is needed. Running another
architecture's image needs QEMU user-mode emulation registered with
`binfmt_misc`.

```sh
python3 tests/e2e/e2e.py build --arch amd64
python3 tests/e2e/e2e.py run --arch amd64 --suite openssl
python3 tests/e2e/e2e.py run --arch amd64 --suite gnutls --scenario tls13-client-auth
python3 -B tests/e2e/kernel_handoff.py
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
```

On Linux amd64, `kernel_handoff.py` builds the unbuffered Tokio handoff test
for musl and runs its trailing control-record case over TCP loopback inside
a restricted Docker container. It verifies that handoff does not need
another byte from a silent peer and that protected traffic works after the
boundary. Its offload target is a simulated kernel; the check does not
install Linux kernel TLS keys. The runner mounts the built test executable,
so it needs a local Docker daemon and `x86_64-linux-musl-gcc` for the test
dependencies (Ubuntu packages `musl-dev` and `musl-tools`).

`run` builds the suite's peer image first (`--skip-peer-build` uses an existing
one, for example one built by `build-peer --suite S`, which can also `--save`
it) and writes per-scenario logs, `results.json` and `summary.md` to
`--artifact-dir` when given. The harness creates one network, one volume and
short-lived containers per run, all labelled
`org.oxibelt.browntls-e2e.run=<run id>`, and removes exactly those resources
when the run ends, including on failure. It uses no bind mounts, so it also
works with a remote Docker daemon.

## Third-party code and licences

Everything in this directory is test tooling. It lies outside every crate
directory, so no package that `cargo package` or `cargo publish` builds
carries it: the published crates contain none of the harnesses, peer
programs, patches or images described here.

Most peers are upstream releases built or installed unchanged, and the peer
programs under `peer/` that drive them are browntls's own code, under its
licence. Where a peer's upstream code is changed, the change lives in a
directory of its own under `peer/patched/`, one per upstream project, beside a
copy of the upstream licence text and a `NOTICE.md` naming the upstream
project, the pinned release or revision the change applies to, the licence and
the copyright holders. Images apply the patches to the pinned upstream sources
at build time; the upstream sources themselves are not copied into the
repository.
[`check_peer_notices.py`](../scripts/check_peer_notices.py), run by the CI
job `Documentation and workflows`, refuses a `.patch` or `.diff` file
anywhere else and a patched directory without both files.
Each `NOTICE.md` must be a regular file in the checkout, not a symbolic link
or special file, and must be at most 1 MiB. The checker rejects an oversized
notice before parsing its fields.

## ECH PEM interoperability with OpenSSL 4.1.1

Run the standalone [ECH PEM harness](ech_pem.py) from the repository root.
It builds a separate [OpenSSL peer](peer/openssl-ech.Dockerfile) from the
checksum-pinned 4.1.1 release and uses its own image tag.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/ech_pem.py --image browntls-e2e:amd64 --build-peer
```

For each of X25519, X448, P-256, P-384, and P-521, both implementations
generate an RFC 9934 private bundle and public PEM. Each generator's files
drive a TLS 1.3 handshake with browntls as client and another with browntls
as server, for 20 exchanges. The harness checks the advertised DHKEM, ECH
acceptance on both peers, certificate verification against the fixture CA and
inner name, and the request and reply. The browntls side uses Tokio. The
OpenSSL peer emits status and verification results through its ECH and TLS
APIs. The private bundles remain in a run-owned server volume. Client
containers mount a separate volume with the public configurations and CA.
The CI job `Single-peer interoperability` runs it with the amd64 matrix
image.

## TLS 1.3 delegated credentials with BoringSSL

The standalone [delegated-credential harness](boringssl_dc.py) uses a
[pinned BoringSSL server](peer/boringssl-dc.Dockerfile) and a Tokio browntls
client. The test generates a fresh CA, an authorized leaf and a delegated
credential. The client volume contains only the trust anchor. The run checks
that the client verified the fixture DNS identity, accepted the credential
and exchanged the expected payload with the server.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/boringssl_dc.py --image browntls-e2e:amd64 --build-peer
```

This fixture covers TLS 1.3 server authentication with a browntls client;
the `delegated-credential-server` scenario of the
[extension interoperability](#extension-interoperability) runner covers a
browntls server. The CI job `Extension interoperability` runs both. No
implementation sends client credentials: the in-process tests cover them,
DTLS 1.3 and QUIC-TLS.

## QUIC-TLS interoperability

browntls implements the TLS half of QUIC (RFC 9001), not QUIC transport
(RFC 9000), so the `quic-tls*` scenarios of the `go` and `browntls` suites
carry what QUIC would carry over one TCP connection instead of QUIC packets.
`browntls-e2e quic-client` and `quic-server`
([`quic_peer.rs`](../../crates/browntls-e2e/src/quic_peer.rs)) and the Go
peer's `quic-client` and `quic-server` ([`peer/go/quic.go`](peer/go/quic.go),
`tls.QUICClient` and `tls.QUICServer`, standard library only) exchange
frames of a type byte, a big-endian 32-bit length and a body
([`quic_wire.rs`](../../crates/browntls-e2e/src/quic_wire.rs)):

- CRYPTO data at the Initial (0), Handshake (1) and 1-RTT (2) levels. A
  side feeds data at a level only while it holds that level's read keys:
  it drops the Initial keys once it has the Handshake keys and the
  Handshake keys once the handshake is complete, and closes with
  PROTOCOL_VIOLATION (0x0a) otherwise;
- a test packet under the Handshake keys (0x13), each way as soon as a
  side has them, under the 1-RTT keys (0x12), each way (the server reads
  it only once its handshake is complete, RFC 9001 §5.7), and under the
  0-RTT keys (0x11) from a client resuming with early data: a
  short-header packet with a 4-byte, non-zero packet number (0x0102,
  0x1a2b and 7), so that the nonce is the IV XORed with it, sealed with
  the packet key and then header protected (RFC 9001 §5.1, §5.3, §5.4),
  which the receiver unprotects and opens. A server that did not accept
  0-RTT drops the 0-RTT packet, as QUIC does;
- a close (0xff) with the 64-bit QUIC error code, sent by the side whose
  handshake failed: CRYPTO_ERROR `0x0100 + alert` (RFC 9001 §4.8).

Both sides send fixed, distinct transport parameters and use ALPN
`e2e-quic`. For ordinary connections the harness requires the same exporter
value (32 bytes, label `EXPORTER-browntls-e2e-quic`) on both sides, the
negotiated version, suite and ALPN protocol, the other side's transport
parameters, the CRYPTO levels each side received data at (the client
Initial, Handshake and 1-RTT, where the tickets come; the server Initial
and Handshake), the key exchange group of a full handshake (Go reports it
from `ConnectionState.CurveID`) and the opened test packets. browntls
derives the packet and header protection of each test packet with
`browntls::quic`; the Go peer derives it with its own RFC 9001 §5 code
([`peer/go/quicprot.go`](peer/go/quicprot.go)) from the secrets
`crypto/tls` hands out, and checks that code against RFC 9001 Appendix A
(`go-peer selftest`, run when its image is built). The scenarios add a
HelloRetryRequest (the server accepts only P-256), resumption, 0-RTT (the
browntls server's `set_zero_rtt_check` and the Go server's
`QUICResumeSession` event both check the resumption data and the client
transport parameters stored with the session, and the 0-RTT packet must
open), 0-RTT refused by the server (`--refuse-early-data`; the check runs,
then refuses: the client reports `rejected`, the server does not open the
0-RTT packet, and the connection still resumes), a client offering an ALPN
protocol the server lacks (both sides must report the server's close with
`no_application_protocol`, `0x0178`), and ECH over QUIC: accepted, accepted
on a resumed connection, rejected (the client offers a stale configuration,
closes with `ech_required`, `0x0179`, reports retry configurations equal to
the list the server announced, and its retry is accepted), and GREASE. Every
scenario pins an AES-GCM suite on the browntls side: Go cannot restrict its
TLS 1.3 suites and has no public ChaCha20-Poly1305 for the packet check, so
ChaCha20-Poly1305 QUIC packet protection is covered by the in-process
tests against rustls only.

`quic-tls-v2` selects QUIC v2 at both endpoints. `quic-tls-v2-0rtt` also
resumes a v2 session and opens a packet under the 0-RTT keys. Each runs with
browntls as the client and as the server against Go, and between browntls
peers. Both endpoints report their QUIC version separately from TLS 1.3,
and the harness checks the received transport parameters, including the
[RFC 9368 §3](https://www.rfc-editor.org/rfc/rfc9368.html#section-3)
Version Information. Go derives packet and header keys using the v2 labels
and checks them against
[RFC 9369 Appendix A](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A)
when building the peer image. These scenarios use fixed versions over the
test transport. Compatible version switches and QUIC packet framing are
outside the scope of these scenarios.

The multipath test modes exclude 0-RTT so the peers never reuse a
remembered path limit. Resumption is exercised separately.

`quic-tls-multipath` and `quic-tls-v2-multipath` exchange fixed transport
parameters including `initial_max_path_id` set to 1. After the initial
1-RTT exchange each peer sends paired packets on logical paths 0 and 1,
then repeats the check after an ordinary key update. Frame order identifies
each path. Both packets in a pair use the same packet number, header and
payload. Each must open only on its own path, and the original packet key
must reject the updated packets. Both directions retain their original
header keys. The Go image build checks its nonce against the example in
[RFC 10069 §2.4](https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4).
This tests packet protection over a single TCP connection. Path creation,
validation, packet scheduling and QUIC wire interoperability are outside
the scope of this test carrier.

`quic-tls-extended-key-update` opts in on each browntls peer. Two browntls
containers alternate initiating three updates after transport confirmation.
Each generation opens pairs on paths 0 and 1 in both directions with the
original header keys, expected Key Phase bit and increasing packet numbers.
The responder sends a final old-phase pair before it authenticates the
initiator's new-phase pair. Before starting the next exchange, it must
receive a protected acknowledgment naming its first new-phase packet.
This models ACK gating on the ordered test transport. It does not test
QUIC ACK frames, loss recovery or pacing.
Both peers check exporter agreement from
generation 0 onward using digests carried inside protected test packets.
They verify that new-phase packets fail to open with the previous packet
key and that discarded exporters cannot be read. Reports contain the
completed generation count and exporter agreement result.
With Go, the same scenario tests an opted-in browntls client and server
against a peer without the extension. Both roles use an ordinary key
update on the two paths when the extension is unnegotiated.

Run them alone with, for example,
`python3 -B tests/e2e/e2e.py run --arch amd64 --suite go --scenario quic-tls`.

The ECH split relay also tests resumed 0-RTT through the Go client. The
browntls self-peer split case resumed without offering 0-RTT at this
revision, so that separate client path is not qualified by this scenario.
Before its routing decision, `quic-client-facing` accepts Initial CRYPTO
and at most 64 queued 0-RTT test packets totaling 1 MiB; other frame types are
refused. The decision has a 30-second absolute deadline. The relay resolves
configured back-ends before listening, runs at most four connections at
once, and gives each connection 120 seconds from accept through cleanup.
Events retain their connection indexes and may finish out of order. The
Docker harness keeps the listener on its run-specific network without a
published port; its bounded-resource regression alone publishes an ephemeral
loopback port and limits the relay container to 64 MiB:

```sh
python3 -B tests/e2e/quic_relay_limits.py --image browntls-e2e:amd64
```

## TLS 1.3 Zstandard certificate compression with OpenSSL

Build the BrownTLS peer with its Zstandard feature and run the standalone
mutual-authentication interoperability harness:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --zstd --tag browntls-e2e:zstd-amd64
python3 -B tests/e2e/zstd_interop.py --image browntls-e2e:zstd-amd64
```

The peer builds checksum-pinned OpenSSL 4.1.1 with `enable-zstd`.
Both browntls roles and both OpenSSL roles are exercised. Each side
permits only Zstandard, authenticates the peer, and exchanges application
data. Each browntls endpoint presents its leaf followed by the CA
certificate. The single fast level of ruzstd shrinks one fresh P-256 leaf by
only 0 to 8 bytes, depending on its key and validity dates, and browntls
sends the message uncompressed when compression does not shorten it. The
repeated issuer name and key identifier make the two-certificate message
shrink by more than 150 bytes. An OpenSSL
message callback records the algorithm identifier in each transmitted and
received `CompressedCertificate`; the run fails unless it sees Zstandard in
both directions for each role. The peer emits only counts and status fields.
The test tool wraps its Zstandard decompressor with a test-only counter and
reports `zstd_certificate_messages_received` per connection. Each browntls
endpoint must successfully decode at least one compressed certificate. The
CI job `DNS records and Zstandard interoperability` builds that image and
runs the harness.

## TLS key-log interoperability

Build the diagnostic peer image and run the isolated key-log qualification from
the repository root:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --key-log --tag browntls-e2e:key-log
python3 -B tests/e2e/e2e.py build-peer --suite openssl-3.0
python3 -B tests/e2e/key_log.py --image browntls-e2e:key-log
```

The harness runs TLS 1.2 and TLS 1.3 with browntls as client and server against
the existing OpenSSL 3.0 peer image. It verifies the certificate and a
bidirectional application-data exchange, then compares parsed NSS key-log
entries in memory for identical labels, ClientHello randoms, and secrets. It
does not print or persist key-log contents. The fixture uses ephemeral
certificates in the run volume and a run-owned Docker network.

[`key_log_wireshark.py`](key_log_wireshark.py) has Wireshark read the key
logs (RFC 9850):

```sh
python3 -B tests/e2e/key_log_wireshark.py --image browntls-e2e:key-log --build-peer
```

tshark (Wireshark 4.6.4, the release Ubuntu 26.04 packages, built from
its pinned source with a patch,
[`peer/tshark.Dockerfile`](peer/tshark.Dockerfile)) captures one
connection between a browntls client and a browntls server, each writing
its own key log, for TLS 1.3, TLS 1.3 with Encrypted Client Hello (also
after a HelloRetryRequest), TLS 1.2, DTLS 1.3, DTLS 1.3 with ECH (also
after a HelloRetryRequest for the key share) and DTLS 1.2. It then
decrypts the capture with each log in turn and must find the request and
the reply in the application data and the handshake messages that only a
decrypting reader sees ((D)TLS 1.3: from EncryptedExtensions to Finished;
1.2: the Finished). With ECH it must also decrypt the inner ClientHello
from the log's `ECH_SECRET` and `ECH_CONFIG` records and show the inner
server name beside the public name, and the ServerHello's ECH acceptance
confirmation must equal the one Wireshark computes from the inner
transcript. After a HelloRetryRequest (forced over TLS by restricting the
server to P-256; every DTLS 1.3 connection has one, since the browntls
DTLS server always sends a cookie), the request's ECH confirmation must
equal Wireshark's computation too, and an inner ClientHello must decrypt
after it. Once that confirmation matched, Wireshark opens every later
ClientHello with the HPKE context's next nonce, so a retransmitted first
ClientHello does not count; both inner ClientHellos carry the same random,
which does not tell them apart. Wireshark keeps the inner random, under
which the secrets are logged, only if the ServerHello's confirmation
matched. tshark reads in two passes, since it shows its computed
confirmations only on the second. As controls, the same log without the
two ECH records decrypts nothing, since the traffic secrets are logged
under the inner hello's random, and without ECH an empty log decrypts
nothing.

Upstream Wireshark decrypts ECH over TLS only (its DTLS dissector passes
no key log to the ClientHello dissector, in 4.6.4 and on its main branch
as of December 2026). The image applies
[`peer/patched/wireshark/wireshark-dtls-ech.patch`](peer/patched/wireshark/wireshark-dtls-ech.patch)
(GPL-2.0-or-later like the files it changes, used only to build the
image; [notice](peer/patched/wireshark/NOTICE.md)), written from RFC 9849
§5.1-§5.2 and RFC 9147 §5.3: the DTLS dissector passes the key log, and
the inner ClientHello is rebuilt and dissected with the DTLS
`legacy_cookie`. The patch changes nothing that TLS or DTLS without ECH
uses, and Ubuntu's unpatched tshark 4.6.4 passes every case but the two
DTLS ECH ones, which fail with no inner ClientHello decrypted. The image
builds in four to five minutes on four cores (tshark and dumpcap alone,
at `-O1`), so the job does not cache it.

The capture container owns the network namespace and the server's alias,
and the server joins it, so that the capture outlives the server. The CI
job `Key-log interoperability` runs both harnesses on amd64.

## Limitations

- The native RISC-V runners have no RVV 1.0, so they exercise the scalar and
  portable backends; vector and vector-crypto backends are exercised only under
  QEMU, whose `riscv_hwprobe` does not report the vector crypto extensions (the
  `riscv64-zvk` image therefore asserts them at build time).
- Peer package versions follow the pinned base images' distribution
  repositories at build time, which in CI can be up to a week before the run
  (see the cache above); the job summary records the versions used.
- The scenarios cover the default and selected explicit configurations, not
  every suite and group combination; the in-process suites cover those.
- Encrypted Client Hello in split mode has browntls on both server sides:
  no other implementation in the matrix has a client-facing or back-end
  server, so the independent check is the Go client, which verifies the
  back-end server's acceptance confirmations through the browntls relay.
  Go's server is shared mode only, and it neither sends GREASE ECH nor
  randomizes configuration identifiers, so those scenarios have a browntls
  client.
- QUIC-TLS runs over the harness's test transport, not over QUIC: it shows
  that browntls and Go crypto/tls agree on the handshake, the encryption
  level of every CRYPTO message, the exporter and the CRYPTO_ERROR codes,
  and that browntls's Handshake, 0-RTT and 1-RTT packet and header
  protection matches the Go peer's own RFC 9001 §5 derivation from Go's
  secrets (one packet each way per level, not Go's QUIC stack), not
  that a QUIC stack built on browntls interoperates (no packet number
  spaces, loss, key updates or Retry). ECH split mode over QUIC runs with
  `quic-client-facing` (`crates/browntls-e2e/src/quic_client_facing.rs`)
  in front of a `quic-server --ech-backend`: the Go client's Initial
  CRYPTO data passes through `ech::split::QuicClientFacing` each way and
  every other frame unchanged, so the Go client verifies the back-end
  server's acceptance confirmation, handshake and packets through the
  relay (accepted, resumed with 0-RTT, after a HelloRetryRequest, and a
  stale configuration that the client-facing server rejects itself before
  forwarding the retry). The transport has no Initial packets, so their
  reconstruction by a real QUIC proxy is not tested.

<a id="dtls-13-interoperability"></a>

## Features without an external peer

These features are tested between browntls peers only (in process, and
some in the Docker harnesses as browntls against browntls), because no
implementation the project could run has them. The implementations looked
at in December 2026 were OpenSSL 3.x and its main branch, GnuTLS 3.5 to
3.8, wolfSSL 5.9 and its main branch, Mbed TLS 3.6, Go crypto/tls,
BoringSSL, NSS, tlslite-ng, rustls, Botan 3.14, Bouncy Castle's TLS API,
s2n-tls, picotls, Erlang/OTP's `ssl` and TLS-Attacker 7.14; each entry
names what was found instead. None of them implements RFC 7924
`cached_info`, RFC 6066 §5 `client_certificate_url` (Botan and Bouncy
Castle name the CertificateURL message only to refuse it) or RFC 8844
`external_id_hash` and `external_session_id`; those run against Go
`crypto/tls` with patches written for these tests
([below](#extension-interoperability)), as does RFC 9162
`transparency_info`, which Go 1.27.5 lacks. RFC 9261 exported
authenticators and RFC 9345 §4.1.2 client delegated credentials, which
none of them has either, run against Meta's Fizz ([below](#fizz-peer)),
patched where it departs from RFC 9261. RFC 9963 legacy RSA client
signatures run against BoringSSL unpatched
([below](#boringssl-rfc9963-peer)), which has the SHA-256 one of the
three schemes.

- TLS-PWD username protection sent by a browntls client (RFC 8492
  §4.3): the one peer, TLS-Attacker, keeps the NULL padding RFC 8492
  recommends as part of the recovered name; the browntls server side runs
  against it ([above](#extension-interoperability)).
- Accepted ECH over DTLS 1.3: no external peer accepts or completes it.
  wolfSSL sends ECH GREASE over DTLS but does not support ECH there
  ([below](#dtls-interoperability)). Accepted offers between
  browntls endpoints, also after a HelloRetryRequest, have an independent
  passive reader only: a patched Wireshark 4.6.4 decrypts the inner
  ClientHello and the connection with the DTLS `ECH_SECRET` and
  `ECH_CONFIG` key-log records
  ([above](#tls-key-log-interoperability)), which checks the DTLS
  encodings of the inner ClientHello and the outer AAD, the transcript
  and the `dtls13` confirmations against an independent reading of RFC
  9849, but no other implementation's handshake logic.
- ECH split mode over QUIC: the Go client runs through the browntls
  client-facing server on the test transport
  ([above](#quic-tls-interoperability)); the Initial packet work of a
  real QUIC proxy has no test, as it needs a QUIC transport, which
  browntls deliberately lacks (RFC 9000 is out of scope, see
  [Roadmap](../../docs/Roadmap.md)).
- Certificate Transparency 2.0 logs (RFC 9162): no public log serves the
  RFC 9162 formats (the logs in service use RFC 6962), so SCTs, tree heads
  and proofs come from independent Python and OpenSSL artifacts; the
  `transparency_info` extension runs against a patched Go
  ([above](#extension-interoperability)).
- OpenPGP certificates (RFC 6091) beyond version 4 RSA keys: the GnuTLS
  3.5 peer reads version 4 RSA and DSA keys only, and the owner decided in
  December 2026 not to patch it for later key versions: GnuTLS 3.5 has no
  EdDSA, which typical version 6 keys use. browntls-core's unit tests
  (`crates/browntls-core/src/openpgp/tests.rs`) check version 6 parsing
  with the RFC 9580 Appendix A.3 certificate instead: its fingerprint, key
  IDs, Ed25519 direct key signature and subkey binding signature.

## Extension interoperability

[`ext_interop.py`](ext_interop.py) runs TLS extensions and suites that the
peers of the main matrix do not implement against an external peer that
does, each scenario one connection with browntls in one role, on the run's
own network and with the PKI of `peer/gen-pki.sh` (server name
`tls-server.test`). browntls must report the scenario's fields, the
version (TLS 1.2 unless the scenario says otherwise), the request and the
reversed reply; the peer must print its own success
line, which names what it verified. The CI job `Extension
interoperability` runs every scenario on amd64 but Fizz's, which the job
`Extension interoperability (Fizz)` runs with its peer image cached as
the main matrix caches its peers (see [below](#fizz-peer)).

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/ext_interop.py --arch amd64 --list
python3 -B tests/e2e/ext_interop.py --arch amd64
python3 -B -m unittest discover -s tests/e2e -p 'test_ext_interop.py'
```

The wolfSSL peer ([image](peer/wolfssl-tls12.Dockerfile), program in
[`peer/wolfssl-tls12.c`](peer/wolfssl-tls12.c)) is the pinned wolfSSL
5.9.6 of the DTLS tests, built on Ubuntu 26.04 with its TLS extensions,
`renegotiation_info`, PSK suites and `WOLFSSL_REQUIRE_TCA`:

- `trusted_ca_keys` (RFC 6066 §6): the peer derives each identifier itself
  from the CA certificate (SHA-1 of the DER certificate, of the ECDSA
  `subjectPublicKey` or RSA modulus, the DER subject name, or
  `pre_agreed`). As a server it presents the ECDSA chain and lists that
  root's identifier, so that wolfSSL acknowledges a client list that holds
  it: a browntls client listing it must report
  `trusted_ca_keys_acknowledged` (`-acknowledged`, each type), and one
  listing only the RSA root must not (`-unknown-root`). As a client it
  lists the RSA root, trusts that root alone and, built with
  `WOLFSSL_REQUIRE_TCA`, fails a handshake without the acknowledgement: the
  browntls server, whose default chain is the ECDSA one, must pick the RSA
  chain from the list (`--trusted-ca-chain`, which registers it with
  `ResolvesServerCertUsingTrustedCaKeys`) and acknowledge it (`-chosen`,
  each type but `pre_agreed`). The control
  `trusted-ca-keys-unacknowledged-refused` shows that the wolfSSL client
  does refuse (`TCA_ABSENT_ERROR`, -434) a server that does not follow the
  list.
- RFC 8442 (`tls12-psk-rfc8442-aes128gcm-*`):
  `TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256`, the one RFC 8442 suite wolfSSL
  implements, in both roles without certificates, with the fixed TLS 1.2
  PSK and identity of the main matrix. browntls must report the suite and
  the key's identity, and the wolfSSL server checks the identity too.

The Botan peer ([image](peer/botan.Dockerfile), program in
[`peer/botan-tls.cpp`](peer/botan-tls.cpp)) is Botan 3.14.1, built from
its release tag with the TLS 1.2 and TLS 1.3 modules alone, on Ubuntu
26.04. Botan's own policy names the one suite and group of each scenario,
and the program checks the version, key exchange and key it negotiated:

- RFC 8442 (`tls12-psk-rfc8442-*-botan-*`): all four suites (AES-128-GCM,
  AES-256-GCM, AES-128-CCM and AES-128-CCM_8) in both roles, on secp256r1,
  without certificates, with the fixed TLS 1.2 PSK and identity of the main
  matrix. A Botan server acknowledges the `status_request` every browntls
  client offers even with a PSK suite, which RFC 6066 §8 allows, and which
  browntls clients refused until this peer showed it.
- The external PSK importer (RFC 9258, `tls13-psk-importer-*`): both sides
  hold the run's key (SHA-256) only as an importer input, with identity
  `browntls-e2e-rfc9258` and the same context, and use psk_dhe_ke on
  X25519 without certificates (browntls with `--external-psk-plain`, as
  no peer implements RFC 9973). Botan's one suite fixes the target KDF:
  `HKDF_SHA256` with AES-128-GCM, `HKDF_SHA384` with AES-256-GCM, where the
  SHA-256 key is imported for a SHA-384 suite (browntls offers both suites,
  as its importer derives with a configured suite of the key's hash). The
  Botan side decodes the `ImportedIdentity` that was used (external
  identity, context, `target_protocol` 0x0304, `target_kdf`) and uses the
  importer binder label; browntls must report the external identity, which
  it uses only imported. The control
  `tls13-psk-importer-context-mismatch-refused` gives the browntls server
  another context: it must find no key in the Botan client's offer and
  refuse it with `decrypt_error`, the alert of a wrong key, since unknown
  identities are hidden (browntls reports `ExternalPskRequired`).

The TLS-Attacker peer ([image](peer/tlsattacker-pwd.Dockerfile), program
in [`peer/TlsAttackerPwd.java`](peer/TlsAttackerPwd.java)) is TLS-Attacker
7.14.0a, the protocol analysis framework of Ruhr University Bochum, from
Maven Central with each file pinned; it is the one implementation of the
TLS-PWD suites (RFC 8492) the project found. It computes the password
element, the commits and the username protection itself, with fixed
private values from its configuration.

The peer build downloads only the JARs listed in
[`peer/tlsattacker-pwd.artifacts`](peer/tlsattacker-pwd.artifacts). It uses
Maven Central first and switches to the Google-hosted Central mirror on a
temporary download failure. It checks the full file set and all SHA-256
pins before extracting or compiling any Java code. For a deliberate
dependency update, use the reference
[`peer/tlsattacker-pwd.pom.xml`](peer/tlsattacker-pwd.pom.xml) to resolve
the new runtime set, then review the Maven paths, versions, and hashes
together with the pinned source JAR and Java patch.

The Extension interoperability job caches just the JAR bundle by its
manifest digest. It verifies restored bundles and fetches a fresh one if
verification fails. Only `main` saves the cache. To use a verified local
bundle, pass `--tlsattacker-pwd-artifacts DIR` to `ext_interop.py`. The Docker
build verifies the bundle again before use.

7.14.0a departs from RFC 8492 in
four places, which
[`peer/patched/tls-attacker/tlsattacker-pwd.patch`](peer/patched/tls-attacker/tlsattacker-pwd.patch)
corrects in the image (without them, against any peer that follows the
RFC, about every second handshake fails, every secp521r1 one and every
`pwd_protect` one):

- the password element's y-coordinate: Figure 3 keeps (x, y) when
  lsb(y) == lsb(save), the seed's last bit; 7.14.0a negates the point on
  equality and reads the bit of the seed's first octet;
- n = len(p) + 64 bits of the hunting-and-pecking PRF output: 7.14.0a
  rounds down to whole octets, 584 bits instead of 585 for secp521r1;
- the AES-SIV key of `pwd_protect`: RFC 5297 takes the first half as the
  S2V (MAC) key and the second as the CTR key; 7.14.0a swaps them;
- HKDF-extract over Z.x of `pwd_protect`: the coordinate at the field
  length, where 7.14.0a drops leading zero octets.

A fifth is left as it is, as no scenario reaches it: for a secp521r1
protection key 7.14.0a expands 65 octets where §4.3 gives l = 512 bits.
The image's corrections match browntls's readings, so the secp521r1
scenarios cannot confirm the 585 bits (no other implementation exists to
settle it); see
[Architecture](../../docs/Architecture.md#tls-pwd-authentication-rfc-8492).

The scenarios use RFC 8492's example user `fred`, password `barney` and,
on a browntls server, its salt; neither side has a certificate:

- `tls-pwd-*-client` and `tls-pwd-*-server`: each of the four suites
  (AES-128-GCM and AES-128-CCM on secp256r1, AES-256-GCM on secp384r1,
  AES-256-CCM on secp521r1) in both roles with `pwd_clear`. TLS-Attacker
  checks the suite and curve it selected and the peer's Finished; a
  browntls server must report the user (`pwd_username`).
- `tls-pwd-protected-username-server`: the TLS-Attacker client sends the
  name in `pwd_protect` under the browntls server's fixed P-256 test key
  (`--pwd-protect-key`), which must recover it.
- The control `tls-pwd-wrong-password-refused`: a TLS-Attacker client
  with another password must fail against the browntls server, which
  cannot decrypt its Finished.

The GnuTLS peer ([image](peer/gnutls-supplemental.Dockerfile), program in
[`peer/gnutls-supplemental.c`](peer/gnutls-supplemental.c)) is Ubuntu
26.04's GnuTLS 3.8, whose SupplementalData framework sends and receives
the message for types and hello extensions an application registers. No
library implements a type, so the program writes and parses the RFC 4681
and RFC 5878 structures itself, from the RFC text. Both sides present the
ECDSA chain and verify the other's:

- `user_mapping` (RFC 4681): the GnuTLS client's hint
  `alice@example.test,example.test` must reach a browntls server that
  requires a client certificate (`user_mapping_hint`,
  `user-mapping-hint-received`); a browntls client's hint, also one with a
  user principal name alone, must reach the GnuTLS server, which prints it
  (`user-mapping-hint-sent*`).
- `client_authz` and `server_authz` (RFC 5878,
  `authz-data-exchanged-browntls-*`): one handshake in each role carries
  authorization data both ways. The GnuTLS client sends a SAML assertion
  and takes the browntls server's SAML assertion URL; the GnuTLS server
  sends an attribute certificate URL and takes the browntls client's
  attribute certificate. A URL entry's hash is the SHA-256 of the URL
  text, which the GnuTLS side checks; browntls must report each received
  entry (`peer_authorization_data`). Nothing is fetched.

The GnuTLS 3.5 peer ([image](peer/gnutls-openpgp.Dockerfile), program in
[`peer/gnutls-openpgp.c`](peer/gnutls-openpgp.c)) runs OpenPGP
certificates (RFC 6091), which GnuTLS 3.6.0 removed and no maintained
library implements: Ubuntu 18.04 LTS ships the last release, 3.5.18. Both
the release and the distribution are out of support; the container talks
to browntls alone on the run's network. Its OpenSSL 1.1.1 runs
`gen-pki.sh` with a minimal configuration
([`peer/gnutls-openpgp-openssl.cnf`](peer/gnutls-openpgp-openssl.cnf))
so that CA certificates do not carry `basicConstraints` twice. Before the
scenarios, gpg makes the peer's RSA key
([`peer/gnutls-openpgp-keygen.sh`](peer/gnutls-openpgp-keygen.sh)) and
`browntls-e2e openpgp-cert` makes browntls's certificates from the RSA
keys of the PKI (`OpenPgpCertificateBuilder`, user IDs
`tls-server.test` and `tls-client`).

The focused `openpgp_policy.py` regression runs on amd64 with the
browntls-only peer suite:

```sh
python3 -B tests/e2e/openpgp_policy.py --image browntls-e2e:amd64
```

It creates a pinned OpenPGP certificate from the run's RSA key in the
run-owned PKI volume, then uses one X.509-only browntls server for four
connections. In the attack case, the test-only client option
`--openpgp-only-after-first` requires `--openpgp-peer`, TLS 1.2 only and two
connections: the first completes a full mixed-policy X.509 exchange, and the
second clones the client configuration and changes it to OpenPGP-only while
sharing the session store. The second connection must fail with
`IncorrectCertificateTypeExtension`; the server must report
`UnsupportedCertificate`, and neither side may report a second application
data exchange. A second two-connection control uses
`--disable-resumption-after-first` to begin the changed policy with disabled
resumption and expects the same rejection. The CLI flags are test-tool
options, not options of the published `browntls` command. The CI hook runs
this script in the amd64 `browntls` E2E job. This scenario covers these
container and policy combinations only.

- `openpgp-mutual-browntls-*`: GnuTLS allows the OpenPGP type alone, so
  both sides authenticate with OpenPGP keys. GnuTLS verifies the browntls
  key against a keyring that holds only it (and, as a client, the user
  ID against the server name) and prints its user ID; browntls pins the
  GnuTLS key's fingerprint and must report `certificate_type` `OpenPGP`
  and the peer's user ID.
- `*-fingerprint-from-*`: one side sends its key's fingerprint alone
  (`subkey_cert_fingerprint`); browntls finds it in its `--openpgp-peer`
  file, GnuTLS in its keyring. GnuTLS sends one only as a client. Each
  side reports what crossed the wire: GnuTLS reads the key descriptor of
  each Certificate message in a handshake hook and prints whether each
  key came in full or as its fingerprint, and browntls reports
  `openpgp_fingerprint_resolved` when its resolver was asked, which
  must be false in every other scenario.

GnuTLS 3.5 miscomputes the outer length of its OpenPGP Certificate
messages (7 bytes short for a key, 12 bytes long for a fingerprint) and
does not see subpackets marked critical; browntls accepts those two
lengths and builds certificates without critical subpackets (see
[Architecture][openpgp]).
GnuTLS 3.5 can also reject a GnuPG-valid version 4 RSA self-signature whose
canonical MPI occupies fewer octets than the 2048-bit modulus. Before these
scenarios,
the harness makes fresh certificates with both Direct Key and User ID
self-signatures, requires GnuPG to verify both, and checks each with the
exact GnuTLS peer. Only `INVALID | SIGNATURE_FAILURE` with a short Direct
Key MPI and successful keyring check, or the same self-signature result with
a short User ID MPI and GnuTLS's internal keyring error, permits another
candidate creation time, for at most eight candidates. Other failures stop
the run; exhaustion reports the public
certificate for diagnosis. This tests the subset of valid builder output
that the obsolete GnuTLS peer accepts. It does not establish interoperability
of every valid OpenPGP certificate the builder can produce.

[openpgp]: ../../docs/Architecture.md#openpgp-certificates-rfc-6091

The tlslite-ng peer ([image](peer/tlslite-dc.Dockerfile), program in
[`peer/tlslite-dc-client.py`](peer/tlslite-dc-client.py)) is the pinned
tlslite-ng 0.9.0b2 release from PyPI, the first with delegated
credentials (RFC 9345), as a TLS 1.3 client. Before the scenarios
`gen-pki.sh --delegated-credentials` writes a second PKI under `/pki/dc`
whose end-entity certificates carry `DelegationUsage`.

- `delegated-credential-server`: the browntls server
  (`--delegated-credentials`) issues itself an ECDSA P-256 credential.
  tlslite-ng checks its scheme against its offer, verifies it with the
  leaf's key and the CertificateVerify with the credential's key; it does
  not validate paths, so the leaf must be the PKI's server certificate
  byte for byte. The control `-missing-refused` shows that the client
  refuses a server without a credential. BoringSSL checks a browntls
  client ([below](#tls-13-delegated-credentials-with-boringssl)).

<a id="fizz-peer"></a>
The Fizz peer ([image](peer/fizz.Dockerfile), program in
[`peer/fizz-peer.cpp`](peer/fizz-peer.cpp)) is Meta's C++ TLS 1.3
library Fizz with its Folly dependency, both built from their
`v2026.12.07.00` tags (pinned by commit) on Ubuntu 26.04; the image takes
about ten minutes to build on four cores, so CI runs it in a job of its
own and keeps the image in the Actions cache for an ISO week (saved on
`main` only), until `peer/` changes. Fizz implements exported
authenticators (RFC 9261, `fizz/extensions/exportedauth`) and client
delegated credentials (RFC 9345 §4.1.2, `fizz/extensions/delegatedcred`).
All scenarios are TLS 1.3 with `TLS_AES_128_GCM_SHA256` on X25519.

Fizz's exported authenticators depart from RFC 9261 in three places,
which make them fail against an implementation that follows the RFC;
[`peer/patched/fizz/fizz-exported-authenticator.patch`](peer/patched/fizz/fizz-exported-authenticator.patch)
corrects them in the image:

- a request is a handshake message with its type and length (§4), a
  client's a `ClientCertificateRequest` (type 17); Fizz encoded and parsed
  the `CertificateRequest` body alone, and those bytes enter the
  authenticator's transcript (§5.2.2);
- the scheme of an answer must be one of the request's
  `signature_algorithms`, otherwise no authenticator is built (§5.2.2), so
  an empty one answers (§6); Fizz fell back to any scheme of the
  certificate;
- a server's authenticator without a request needs a context unique in
  the connection and unpredictable (§5.2.1) and a scheme the ClientHello
  offered (§5.2.2); Fizz sent an empty context and chose among its own
  schemes.

The patch also lifts a limit of Fizz's API (§7 APIs are informative):
upstream refuses to make a request with an empty context, which §4 and
§7.1 allow (0 to 255 octets), so the
`-browntls-{client,server}-answers-empty-context` scenarios could not
send one.

Two more departures stay in Fizz: its validation checks neither that the
Certificate's context is the request's (§5.2.1) nor that the
CertificateVerify scheme was requested (§5.2.2), and the signature and
Finished cover whatever the sender put there. `fizz-peer` adds these
checks on top of Fizz's validation and names them in its success line: the
context must be its request's, or for a spontaneous authenticator
nonempty (the connection carries only one, so it is unique), and the
scheme one of its request's `signature_algorithms`, or for a spontaneous
authenticator one of those its ClientHello offered. The chain is left to
the application (§7.4), which `fizz-peer` verifies to the run's roots.

Exported authenticators (`exported-authenticator-*`): after the handshake
and before the request line, the two sides exchange the messages as lines
of hex over the connection (`browntls-e2e --ea`, see
[`exported_auth.rs`](../../crates/browntls-e2e/src/exported_auth.rs)). The
handshake uses the ECDSA chains, the authenticators the RSA ones of the
same names (a second identity), and both sides trust both roots. browntls
reports `exported_authenticator` (`validated`, with one certificate that
is not the handshake's, `empty`, `rejected` with the error, `answered`,
`declined` or `sent`); `fizz-peer` checks a validated chain itself (to
the roots, for the sender's role, and a server's for `tls-server.test`)
and the context and scheme as above, and names what it validated or sent.

- `-browntls-{client,server}-requests` and `-answers`: requests both ways,
  a client's `ClientCertificateRequest` and a server's
  `CertificateRequest`, each answered with an RSA-PSS signature and
  validated by the requester (a browntls server needs its client
  verifier, so Fizz also presents a client certificate in the
  handshake).
- `-browntls-{client,server}-requests-empty-context` and
  `-answers-empty-context`: the same with an empty
  `certificate_request_context`, which §4 allows; the answering side
  names it (`empty context`) and Fizz checks it against its request. A
  browntls build from before RFC 9261's 0-octet contexts were accepted
  refuses Fizz's empty request (`IllegalCertificateRequestContext`).
- `-browntls-server-spontaneous` and `-fizz-server-spontaneous`: a
  server's authenticator without a request, validated by the client.
- `-browntls-*-declines` and `-fizz-*-declines`: empty authenticators,
  both ways.
- `-unrequested-scheme-declined`: a browntls request allowing ECDSA alone,
  which Fizz's RSA identity cannot sign, gets an empty authenticator
  (unpatched Fizz signed with RSA-PSS anyway).
- The controls `-unrequested-scheme-rejected` (Fizz signs with RSA-PSS
  anyway, with a valid Finished) and `-corrupt-finished-browntls-*-rejects`
  (the last Finished octet flipped): browntls must report the
  authenticator `rejected` with the error, and the connection goes on.

Client delegated credentials (`client-delegated-credential-*`, on the
`DelegationUsage` PKI of the tlslite-ng scenarios):

- `-browntls-client`: the Fizz server lists `ecdsa_secp256r1_sha256` in
  the `delegated_credential` extension of its CertificateRequest and
  verifies the browntls client's credential through Fizz's
  `DelegatedCredentialFactory`. The controls `-not-requested` (no
  extension) and `-other-scheme` (`ed25519` alone) must get the
  certificate without a credential (§4.1.2).
- `-browntls-server`: the Fizz client generates its own credential with
  Fizz's `DelegatedCredentialUtils` (a fresh P-256 key, 24 hours) and
  sends it, and the browntls server must report `delegated_credential`;
  the control `-not-requested` (a browntls server without
  `--delegated-credentials`) must get none.
The Go peer ([image](peer/go-ext.Dockerfile), program in
[`peer/go-ext/`](peer/go-ext/main.go)) is Go 1.27.5's `crypto/tls`, from the
pinned `golang:1.27-alpine` image, with four extensions that no implementation
the project could run offers, added by the patches in
[`peer/patched/go/`](peer/patched/go/NOTICE.md). The patches were written from
the RFC text for these tests, not taken from a released implementation, so
they show that browntls agrees with a second reading of each RFC on a code
base of its own; a misreading shared by both would not show. Each feature is
off unless a new `Config` field turns it on, and the image runs `go test
-short crypto/tls` on the patched package, including the patches' own tests,
before it builds the peer. The Go side holds the ECDSA chain of the PKI and
checks what it received itself; its success line names it:

- External session and identity binding (RFC 8844,
  `external-binding-*`): both sides send an `external_id_hash` (SHA-256 of
  a synthetic identity assertion) and an `external_session_id` (an SDP
  `tls-id`) and require the other's, in TLS 1.3 (the server's in
  EncryptedExtensions) and TLS 1.2 (in ServerHello), in both roles;
  browntls must report the Go values (`peer_external_id_hash`,
  `peer_external_session_id`). In `-empty-hash-server` the Go client sends
  an empty hash (support without an assertion). Refusals: a browntls
  client that expects another hash sends `illegal_parameter`
  (`ExternalIdHashMismatch`); the Go client refuses a browntls server's
  `tls-id` that differs from the expected one with `illegal_parameter`;
  a browntls client refuses the Go server's 16-octet hash with
  `decode_error`.
- Cached information (RFC 7924, `cached-info-*`, TLS 1.2): these
  scenarios make two connections. The client caches the server's
  Certificate (and, with client authentication, CertificateRequest)
  message on the first and offers their fingerprints on the second, where
  the server sends the fingerprints instead (`cached_info_replaced`, and
  the Go side's own count), in both roles. With a stale cache entry (the
  RSA chain) the server sends the full message, which the client
  verifies; the Go server also reports that the browntls client offered a
  certificate fingerprint which matched nothing (`offered cert (stale)`).
  Refusal: a browntls client refuses with `illegal_parameter`
  (`UnofferedCachedInfoFingerprint`) a Go server that, through a testing
  switch, answers a stale fingerprint as if it matched.
- Client certificate URLs (RFC 6066 §5, `certificate-url-*`, TLS 1.2):
  the client sends CertificateURL in place of its Certificate message,
  `individual_certs` (the client certificate and its CA) or `pkipath`,
  and a CertificateVerify; the server fetches each URL over plain HTTP from
  port 8080 of the client's side, checks the SHA-1 hash, verifies the
  chain and the signature. The Go peer serves the PKI there and fetches
  with `net/http`; the browntls server's fetches are browntls-e2e's own
  HTTP/1.0 GET, restricted to the TCP peer's address
  (`client_certificate_url` reports the chain type and URL count).
  Refusals: an object whose SHA-1 hash differs from the client's is
  `bad_certificate_hash_value`, sent by the Go server to a browntls client
  and by a browntls server to the Go client.
- Transparency information (RFC 9162 `transparency_info`,
  `transparency-info-*`): before the scenarios,
  [`peer/go-ext/ct-logs.py`](peer/go-ext/ct-logs.py) (Python and OpenSSL,
  in the peer image, after the independent fixture producer of
  [`browntls-pki`](../../crates/browntls-pki/tests/data/ct_v2_independent/README.md))
  makes two logs (P-256 and Ed25519) with fresh keys and gives, for the
  run's server certificate, each log's SCT, signed tree head and inclusion
  proof in one TransItemList. The server sends it in TLS 1.3 (in the leaf's
  CertificateEntry) and TLS 1.2 (in ServerHello), in both roles. A browntls
  client trusts both logs and requires two SCTs from two logs with
  inclusion (`transparency` `scts=2,logs=2,inclusion=2`); the Go client
  checks the SCT signatures over the leaf, the tree head signatures and
  the inclusion proofs itself. In `-scts-only-client` the Go server sends
  the two SCTs alone, and a browntls client that requires two SCTs from
  two logs without inclusion counts both (`scts=2,logs=2,inclusion=0`).
  Refusals: with both SCT timestamps changed after signing, the same
  client and options refuse the same list shape with `certificate_unknown`
  and count no SCT (`InsufficientTransparency { counted_scts: 0, ... }`),
  so the refusal comes from the SCT signatures; and the Go client refuses
  that list from a browntls server with `bad_certificate`, which tests the
  Go verifier only (a browntls server sends the list it is given). No
  public log is involved.

<a id="boringssl-rfc9963-peer"></a>
The BoringSSL peer ([image](peer/boringssl-rfc9963.Dockerfile), program in
[`peer/boringssl-rfc9963.c`](peer/boringssl-rfc9963.c)) is BoringSSL at the
commit the delegated credential harness pins, unpatched, built on Ubuntu
26.04. It implements one of the three legacy RSASSA-PKCS1-v1_5 schemes of
RFC 9963, `rsa_pkcs1_sha256_legacy` (0x0420,
`SSL_SIGN_RSA_PKCS1_SHA256_LEGACY`), off by default and for TLS 1.3 client
certificates only; it has neither 0x0520 nor 0x0620. Each side opts in on
its own: the BoringSSL client with signing preferences of 0x0420 alone, as
for a key that cannot sign with RSASSA-PSS; the BoringSSL server with its
default verify preferences (without SHA-1) and 0x0420; browntls with
`--rsa-pkcs1-legacy`
([`rsa_pkcs1_legacy.rs`](../../crates/browntls-e2e/src/rsa_pkcs1_legacy.rs)):
a server's client verifier uses `SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`,
and a client loads its key with `any_rsa_pkcs1_legacy_type`. The clients
present the RSA chain, the servers the ECDSA one; TLS 1.3 with
`TLS_AES_128_GCM_SHA256` on X25519. browntls reports the scheme of the
client's CertificateVerify (`client_signature_scheme`) as its verifier
checked it or its key chose it; the BoringSSL server reports
`SSL_get_peer_signature_algorithm`, and the BoringSSL client whether the
CertificateRequest listed 0x0420 and the scheme of the CertificateVerify it
sent (seen by its message callback):

- `rsa-pkcs1-legacy-browntls-server`: the BoringSSL client signs with
  0x0420 and the opted-in browntls server, whose request lists 0x0620,
  0x0520 and 0x0420, verifies it.
- `rsa-pkcs1-legacy-browntls-client`: BoringSSL's request lists 0x0420
  as the one legacy scheme, and the browntls client's legacy-only key
  signs with it; the BoringSSL server verifies and reports 0x0420.
- The controls `-browntls-server-pss-client` and
  `-browntls-client-pss-key`: a key that can sign with RSASSA-PSS keeps
  doing so when the request lists 0x0420 too (RFC 9963 §3): the BoringSSL
  client with its default preferences signs with `rsa_pss_rsae_sha256`,
  the browntls client with its ordinary RSA key with
  `rsa_pss_rsae_sha512`.
- Refusals: with a browntls server not opted in, the BoringSSL client finds
  no scheme in common with its request
  (`NO_COMMON_SIGNATURE_ALGORITHMS`) and aborts with `handshake_failure`,
  which browntls reports
  (`-browntls-server-not-opted-in-refused`); with a BoringSSL server not
  opted in, the browntls client's legacy-only key has nothing to sign
  with and the client sends no certificate, which the BoringSSL server
  refuses (`PEER_DID_NOT_RETURN_A_CERTIFICATE`) with
  `certificate_required` (`-browntls-client-not-opted-in-refused`).

## DTLS interoperability

Run from the repository root with Docker and the musl Rust target for the
chosen architecture installed. Use a separate image tag for the DTLS peer.

```sh
python3 tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:dtls-amd64
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64
python3 -B -m unittest discover -s tests/e2e -p 'test_dtls.py'
```

The default `--suite all` runs DTLS 1.3 against wolfSSL and DTLS 1.2 against
OpenSSL, plus a GnuTLS client against a browntls server. The GnuTLS case checks
the negotiated RFC 8449 extension in its debug output, uses 512-byte GnuTLS
and 1024-byte browntls limits, and exchanges 480 bytes in both directions.
Select `--suite wolfssl`,
`--suite openssl` or `--suite gnutls` to run one peer only:

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite openssl
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite wolfssl
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite wolfssl-cid
```

The opt-in `wolfssl-cid` suite runs both roles with DTLS 1.2 RFC 9146 and
DTLS 1.3 initial connection IDs. Both peers opt in to nonempty receiving
IDs; wolfSSL requires nonempty negotiated receive and transmit IDs before
the authenticated payload and close exchange. The runner also requires full
mutual certificate authentication and the expected version on both sides.
The suite does not exercise CID rotation, migration, or packet loss. It is
not included in `--suite all`. The browntls `--dtls-cid` switch selects an
eight-byte receiving ID and allows sending the peer's ID.

The `wolfssl-features` suite checks DTLS 1.3 features against wolfSSL in
both browntls roles, with mutual authentication, a full or retried
handshake, both payloads and both close alerts. The CI job runs it; it is not
included in `--suite all`.

- Post-handshake client authentication (RFC 9147 §5.8.4): the client offers
  `post_handshake_auth` and the server completes the handshake without
  asking for a certificate. After the first datagram the server requests
  one, verifies it, and only then replies. A browntls server must report
  `Authenticated`. A browntls client must report one answered request; the
  wolfSSL server must find no client certificate before its request, and
  before replying a verified certificate and a new verified client Finished
  message (`wolfSSL_get_peer_finished`, which the image enables with
  `WOLFSSL_HAVE_TLS_UNIQUE`). wolfSSL keeps the certificate as soon as it
  reads it, before CertificateVerify and Finished.
- Encrypted Client Hello GREASE (RFC 9849 §6.2): the client sends a GREASE
  offer. A browntls server, which holds an ECH key of its own, rejects it
  and must report `Rejected` and the client's server name. A wolfSSL
  server holds no ECH key (wolfSSL 5.9.6 fails a DTLS handshake whose
  server has ECH configurations), so it ignores the offer as a server
  without ECH support does (RFC 9849 §7) and must report no offer and the
  client's server name. A browntls client must report `Grease`, and a
  wolfSSL client its own GREASE status. Retry configurations are not
  checked: a GREASE client ignores them by design (RFC 9849 §6.2.1), and
  wolfSSL discards them without reporting them.
- 0-RTT data (RFC 9147 §5.6): two connections over one client socket. The
  first is a full handshake that hands the client a session ticket; the
  second resumes it and sends the request as early data. The wolfSSL server
  skips its resumption HelloRetryRequest
  (`wolfSSL_dtls13_no_hrr_on_resume`), and the browntls server uses
  `with_early_data_without_cookie`, a session cache ticket and a nonzero
  `max_early_data_size`. browntls must report a full first connection and a
  `Resumed` second one with the early data accepted; as a server it must
  also report the `EarlyData` event's request. wolfSSL must report the
  resumption, the request read as early data, or its early data accepted.
- KeyUpdate (RFC 9147 §8), through the blocking adapters (`key-update`) and
  the Tokio ones (`key-update-tokio`, `"io":"tokio-dtls"`): browntls calls
  `refresh_traffic_keys` after the handshake, before its request or reply,
  and must report `"key_update":true` (the call succeeded). Once that
  payload has arrived, the wolfSSL peer must have processed a KeyUpdate:
  the epoch it expects from its peer moved past 3, the first application
  data epoch, which only a received KeyUpdate raises. It reads that epoch
  from its connection state (`wolfssl/internal.h`), since wolfSSL has no
  public accessor. The KeyUpdate asks wolfSSL to update too; its answer is
  not checked.
- DTLS-SRTP (RFC 5764): browntls offers `SRTP_AES128_CM_HMAC_SHA1_80` and
  `SRTP_AEAD_AES_128_GCM` (`--srtp`), and wolfSSL, built with
  `WOLFSSL_SRTP`, offers or accepts only the latter in DTLS 1.3
  EncryptedExtensions. Both must report `SRTP_AEAD_AES_128_GCM`, the
  same 56 bytes of RFC 5764 §4.2 keying material (exporter label
  `EXTRACTOR-dtls_srtp`, no context) and the same client and server
  master keys and salts split from it in the §4.2 order. wolfSSL exports
  it with `wolfSSL_export_dtls_srtp_keying_material` after
  `wolfSSL_KeepArrays`.

wolfSSL v5.9.6 does not support ECH over DTLS 1.3: a DTLS client with ECH
configurations fails before its first ClientHello (`src/tls.c`,
`TLSX_PopulateExtensions`), and a DTLS server with them fails in
`wolfSSL_accept_TLSv13` (`src/tls13.c`); GREASE offers from its client are
still sent. (Release 5.9.4 tried, but could not complete an accepted offer,
not even with itself.)
Accepted, rejected and retried ECH offers over DTLS are therefore only
tested between browntls endpoints (see [ECH][dtls-ech] in the architecture
notes).

[dtls-ech]: ../../docs/Architecture.md#encrypted-client-hello-rfc-9849

The peer image builds wolfSSL with post-handshake authentication, SNI, HPKE,
ECH, session tickets, early data and `WOLFSSL_DTLS13_NO_HRR_ON_RESUME`. Its
other cases disable the GREASE offer that an ECH-enabled wolfSSL client
sends by default, so they are unchanged. With session tickets a wolfSSL
client parses every NewSessionTicket, and by default it accepts ticket
nonces of at most 8 bytes (`TLS13_TICKET_NONCE_STATIC_SZ` in
`wolfssl/internal.h`, checked in `DoTls13NewSessionTicket` in
`src/tls13.c`). browntls sends 32-byte nonces, which RFC 8446 §4.6.1
allows, so the image also enables `WOLFSSL_TICKET_NONCE_MALLOC`; without it
the wolfSSL client fails every handshake with an `illegal_parameter` alert.

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite wolfssl-features
```

The DTLS 1.2 CBC suites, which browntls negotiates with Encrypt-then-MAC
only (RFC 7366; see [CBC suites][dtls12-cbc]), run with `--cbc` against two
peers, each case in both browntls roles with
mutual ECDSA P-256 authentication, a full handshake, both payloads and both
close alerts. browntls offers or accepts the one suite of the case and must
report it.

[dtls12-cbc]: ../../docs/DTLS12.md#cbc-suites-with-encrypt-then-mac

- `--suite openssl --cbc`: OpenSSL 3.5 with AES-128-CBC-SHA, AES-128-CBC-SHA256
  and AES-256-CBC-SHA384. The OpenSSL peer must negotiate the suite and the
  extended master secret, and must see `encrypt_then_mac` in the
  ServerHello it sent or received (its message callback; OpenSSL has no
  accessor for it).
- `--suite mbedtls --cbc`: Mbed TLS 3.6.8, built from the checksum-pinned
  upstream release ([image](peer/mbedtls-dtls.Dockerfile), program in
  [`peer/mbedtls-dtls.c`](peer/mbedtls-dtls.c)), with
  AES-128-CBC-SHA256 alone and AES-128-CBC-SHA, AES-128-CBC-SHA256 and
  AES-256-CBC-SHA384 with RFC 9146 connection IDs (browntls `--dtls-cid`,
  eight-byte IDs on both sides), plus AES-128-GCM with connection IDs as an
  AEAD reference. Mbed TLS must report the suite, Encrypt-then-MAC in its
  session for a CBC suite and, with connection IDs, a nonempty ID from
  browntls; the records of both directions then carry the IDs and, for a
  CBC suite, the RFC 9146 §5.2 MAC. OpenSSL implements no DTLS connection
  ID, so Mbed TLS is the only external peer for that combination.

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite openssl --cbc
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite mbedtls --cbc
```

The opt-in `pion` suite uses the Pion DTLS implementation pinned in the
[peer's Go module](peer/pion/go.mod), with RFC 9853 path validation enabled.
It checks the following mutually authenticated exchanges over one
association per case.

| Rebinding endpoint | DTLS versions | Validating endpoint |
| --- | --- | --- |
| browntls client | 1.2 and 1.3 | Pion server |
| Pion client | 1.3 | browntls server in basic and enhanced modes |

The runner checks CID and RRC negotiation, pre- and post-rebind
request/reply, and the source-port change from both endpoints. Pion's
local path-switch API applies to DTLS 1.3. The [peer](peer/pion/main.go)
also records module [checksums](peer/pion/go.sum).
The Docker build verifies the module cache, builds with CGO disabled,
and copies the linked modules' licenses into the test image.

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite pion
```

The runner builds the selected peer images and reuses the full mutual
authentication runner and ephemeral PKI generator. Each suite gets its own
run-specific Docker network and PKI volume, cleaned up by the existing
harness. Peers use ECDSA P-256 credentials and run as both client and server,
verify certificates, exchange exact request and reversed reply bytes (without
a newline), and check `close_notify` in each direction. The harness requires
successful exits on both sides, the selected DTLS version, a full handshake,
peer certificates, both payloads and closure. These default exchanges remain
one-shot. Pass `--skip-peer-build` to reuse previously built peer images.

Run the isolated DTLS 1.2 resumption cases explicitly after building an image
with the DTLS 1.2 resumption implementation:

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite openssl --resumption
python3 -B -m unittest discover -s tests/e2e -p 'test_dtls*.py'
```

This selects exactly four cases: RFC 6347 session IDs and RFC 5077 tickets,
each with browntls as client and as server. Each case requires an initial
full mTLS handshake, then both peers must report `Resumed` on a fresh
connection. Each handshake must exchange the exact payloads and complete
bidirectional closure. The harness checks two ordered connection records
from each peer, including the mechanism, version, cipher and retained peer
certificates; OpenSSL additionally checks EMS on each handshake. A second
full handshake fails the case. The existing six default exchanges and the
TLS matrix are unchanged.

Run the DTLS 1.2 SRTP cases against OpenSSL explicitly:

```sh
python3 -B tests/e2e/dtls.py --arch amd64 --image browntls-e2e:dtls-amd64 --suite openssl --srtp
```

This selects four cases: each browntls role with each of two OpenSSL
profiles, while browntls offers or accepts both
`SRTP_AES128_CM_HMAC_SHA1_80` and `SRTP_AEAD_AES_128_GCM`. The OpenSSL
peer's final argument configures `SSL_CTX_set_tlsext_use_srtp` with one
profile: `srtp` with `SRTP_AEAD_AES_128_GCM` (56 bytes of keying
material) and `srtp-cm80` with `SRTP_AES128_CM_HMAC_SHA1_80` (OpenSSL's
`SRTP_AES128_CM_SHA1_80`, 60 bytes). It reports the RFC 5764 name, the
`SSL_export_keying_material` output and its four parts; both sides must
report that profile, equal keying material and equal client and server
master keys and salts.

The browntls peer uses `--tls 1.2 --dtls12-resumption session-id|ticket` with
`--connections 2` as client or `--accept 2` as server. It reuses one client
configuration/cache or server configuration/resumption context. The server
calls `ServerConfig::enable_dtls12_resumption()` after setting credentials
and the client verifier. Ticket mode installs a separate
`ServerConfig::dtls12_ticketer` with independent keys and disables session-ID
storage; ID mode keeps tickets disabled and uses a bounded memory cache.
The client selects `Tls12Resumption::SessionIdOnly` or
`SessionIdOrTickets`; ticket isolation is enforced by disabling ID storage
on the selected server. These APIs must be integrated before compiling.

The OpenSSL peer's optional final argument is `session-id` or `ticket`.
It keeps one `SSL_CTX` across two fresh `SSL` objects and, as client,
retains an `SSL_SESSION` and supplies it to the second handshake with
[`SSL_set_session`][openssl-set-session]. ID mode disables tickets; ticket
mode disables the ID cache. The server sets a fixed per-process mTLS
[session-ID context][openssl-session-context]. Both implementations retain
the UDP endpoint across orderly shutdowns, so the connected OpenSSL socket
continues to serve the same isolated peer without a rebind race. This is a
two-exchange oracle, not a multi-client server.

The browntls peer's existing repeatable `--tls` option selects the DTLS
endpoint policy: `--tls 1.2` uses `dtls::Versions::V1_2`, `--tls 1.3` uses
`V1_3`, and `--tls 1.2 --tls 1.3` uses `V1_2And1_3`. Omitting it preserves
the DTLS 1.3 default. The OpenSSL suite runs four exchanges: each browntls
role with DTLS 1.2 only, then each role explicitly permitting both DTLS 1.2
and 1.3. The mixed cases enable a suite for each version and must negotiate
DTLS 1.2 with OpenSSL.

[`peer/openssl-dtls.c`](peer/openssl-dtls.c) is a small independent OpenSSL
C peer because the OpenSSL CLI does not support `s_server -rev` with DTLS.
[`peer/openssl-dtls.Dockerfile`](peer/openssl-dtls.Dockerfile) uses the same
pinned Alpine 3.25 base as the existing OpenSSL suite. It installs the
distribution's OpenSSL 3.5 packages and builds with warnings treated as
errors; it downloads no separate sources. Build and runtime reject a
different OpenSSL minor version. Distribution package patch versions still
depend on the repositories at build time.

The OpenSSL peer uses a connected UDP datagram BIO, bounds socket I/O and
total runtime, verifies the server's DNS name as a client, and requires a
verified client certificate as a server. It restricts negotiation to DTLS 1.2
and `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` with P-256. After the handshake
it requires [extended master secret][openssl-ems]
and, by default, rejects a reused session before exchanging application data.
Session caching and tickets are disabled in that default mode. Success
requires both authenticated close alerts and a completed bidirectional shutdown.

The mock runner checks need no Docker or Cargo; they validate command
construction and success/failure gates, not a DTLS implementation. Actual
interoperability requires the Docker commands above. This bounded
oracle runs only on the isolated test network; it does not implement a
multi-client server, stateless cookie defense, or packet loss/reordering
testing. This suite is a separate runner; the existing TLS matrix and CI
workflow do not invoke it automatically.

[openssl-ems]: https://docs.openssl.org/3.5/man3/SSL_get_extms_support/
[openssl-set-session]: https://docs.openssl.org/3.5/man3/SSL_set_session/
[openssl-session-context]: https://docs.openssl.org/3.5/man3/SSL_CTX_set_session_id_context/

## SRP (RFC 5054)

Build the browntls peer image, then run the SRP exchanges; `--build-peer`
builds the two SRP peer images, the OpenSSL one (Alpine 3.25, OpenSSL 3.5)
and the GnuTLS one (Ubuntu 22.04, GnuTLS 3.7.3). The Docker E2E workflow
runs the same on amd64 in its `srp` job.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:srp-amd64
python3 -B tests/e2e/srp.py --image browntls-e2e:srp-amd64 --build-peer
python3 -B -m unittest discover -s tests/e2e -p 'test_srp.py'
```

[`srp.py`](srp.py) runs browntls as client and as server against
[`openssl-srp`](peer/openssl-srp.c), a small program over libssl's SRP API,
with each of the four SRP suites (plain and `_RSA_`, AES-128 and AES-256)
across the 2048-, 3072-, 4096- and 8192-bit groups; as server against
`gnutls-cli` (plain and `_RSA_`); and as client against `gnutls-serv
--echo` (plain and `_RSA_`, up to the 8192-bit group). Every exchange must
negotiate the suite in TLS 1.2, report the authenticated user name at a
browntls server and the certificate count at a browntls client, and carry
the request and its reply (reversed, or echoed by `gnutls-serv`, which must
report the user, the key exchange and the cipher). Two refusals are checked
as well: a browntls client refuses the 1024-bit group
(`SrpGroupNotAccepted`), and a wrong password fails at the browntls server's
decryption of the client's Finished.

`openssl s_client -srppass` and `s_server -srpvfile` cannot be used as
peers: both register the address of a function parameter as their SRP
callback argument (`apps/lib/tlssrp_depr.c` in OpenSSL 3.0 and 3.5), so the
client derives its verifier input from whatever that stack slot holds
later and the server crashes; OpenSSL 3.0.13 does both.

GnuTLS 3.8.0 disabled SRP by default, and the GnuTLS 3.8 packages of
Ubuntu 24.04 (checked: no SRP suite, `+SRP` is a priority syntax error) and
Alpine (whose build passes no `--enable-srp-authentication`) have none, so
the GnuTLS peer is [`gnutls-srp.Dockerfile`](peer/gnutls-srp.Dockerfile),
whose build checks for the SRP suites. `gnutls-serv` reads its user from a
tpasswd file, which `srptool` writes only after reading the password from a
terminal; the runner takes the groups from `srptool --create-conf` and
writes the verifier itself, in the Stanford SRP base64 those files use.

All fifteen scenarios passed in Docker with the GnuTLS image above, a
`browntls-e2e` built for the host instead of the static image, and a
stand-in for the OpenSSL image with Ubuntu 24.04's OpenSSL 3.0.13 (Alpine's
package mirror was out of reach); the Alpine OpenSSL 3.5 image itself is
first built in CI.

## Certificate with external PSK (RFC 9973)

Build the browntls peer image and the pinned wolfSSL 5.9.6 independent peer,
then run the four full handshakes:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:psk-amd64
python3 -B tests/e2e/extern_psk.py --image browntls-e2e:psk-amd64 --build-peer
python3 -B -m unittest discover -s tests/e2e -p 'test_extern_psk.py'
```

The runner covers browntls as client and server over TLS 1.3/TCP and
DTLS 1.3/UDP. It requires browntls to report the negotiated
`cert_with_extern_psk` result and peer certificate verification at the client,
checks both application payloads, and requires wolfSSL to complete with an
external PSK and verify the server certificate. TCP runs through
`browntls::tokio`. wolfSSL v5.9.6 is checksum-pinned and built with PSK,
TLS/DTLS 1.3, and certificate-with-external-PSK support (and the DTLS
features above; its client's default ECH GREASE offer is disabled).

The runner creates a uniquely named Docker network and volume and removes
those resources and its exact named containers on exit. A fresh random PSK is
sent through the container's standard input into a temporary volume file; its
bytes are not command-line arguments or log output. The generated CA and
certificates and the PSK are discarded with that volume. The peer image is
kept for reuse; select an unused `--peer-image` tag if you need to avoid
replacing an existing local image. These opt-in cases are not added to the
architecture matrix; the CI job `Single-peer interoperability` runs them with
the amd64 matrix image (the `--tag` above only keeps a local image apart).

## Multiple certificate status requests (RFC 6961)

Build the browntls peer image and the pinned wolfSSL 5.9.6 independent peer
(built with OCSP stapling version 2), then run the four TLS 1.2 cases:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:ocsp-amd64
python3 -B tests/e2e/ocsp_multi.py --image browntls-e2e:ocsp-amd64 --build-peer
python3 -B -m unittest discover -s tests/e2e -p 'test_ocsp_multi.py'
```

`peer/gen-ocsp-pki.sh` makes a root, an intermediate and a server
certificate, and OpenSSL OCSP responses for the server certificate (from the
intermediate) and the intermediate (from the root, good and revoked). The
runner requires:

- a browntls server stapling both responses as an `ocsp_multi` list to the
  `wolfssl-ocsp-multi` client, which verifies them and exchanges data;
- the same with the intermediate's response revoked, which wolfSSL refuses
  with `bad_certificate_status_response`;
- a browntls client with `--status-request-v2` and a revocation policy
  covering the whole chain to report the status `Good` from a wolfSSL server
  that staples both responses (its OCSP lookup callback reads the files);
- the same client without `--status-request-v2` to fail with
  `UnknownRevocationStatus`, since `status_request` alone carries no
  evidence for the intermediate.

The Docker resources are named and removed as for the RFC 9973 cases. These
opt-in cases are not added to the architecture matrix; the CI job
`Single-peer interoperability` runs them with the amd64 matrix image.

## CT with full-chain revocation

The E2E client's `--ct-log` and `--revocation-full-chain` options apply both
policies to the same server certificate verifier. The Docker regression uses a
three-level chain, independently generated CT evidence from two synthetic
logs, and OpenSSL-signed OCSP responses. It checks good, missing, and revoked
intermediate evidence, invalid CT evidence, TLS 1.2 and 1.3, and the blocking,
buffered Tokio, and unbuffered Tokio client paths. The blocking success case
reports both `revocation=Good` and verified transparency evidence. The Tokio
cases require `revocation=Good` for success and reject tampered CT evidence.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/ct_revocation.py --build-peer
python3 -B -m unittest discover -s tests/e2e -p 'test_ct_revocation.py'
```

The extension interoperability CI job reuses its Go peer image only to
generate the per-run OCSP and CT fixtures in a Docker volume; both TLS peers
are browntls containers. The run owns and removes its containers, network,
and volume. Minikube's revocation suite does not configure CT and is not a
qualification of these combined options.

## Digest manifest filename boundaries

Build the CLI and run the GNU checksum compatibility check in the pinned
Ubuntu peer base image:

```sh
cargo build --release --locked -p browntls --features cli \
  --target x86_64-unknown-linux-musl
python3 -B tests/e2e/digest_manifest.py \
  --cli target/x86_64-unknown-linux-musl/release/browntls
```

The network-isolated container checks that a newline-bearing filename cannot
add a second record, and compares the CLI's output for newline, carriage
return, backslash and non-UTF-8 names against GNU `sha256sum`. Strict checksum
verification must accept one record per input. The CLI Docker CI job runs this
check on amd64.

## CLI file error diagnostics

After building the CLI above, run the focused diagnostic check:

```sh
python3 -B tests/e2e/cli_diagnostics.py \
  --cli target/x86_64-unknown-linux-musl/release/browntls
python3 -B -m unittest discover -s tests/e2e -p 'test_cli_diagnostics.py'
```

The check copies the binary into a run-specific image using the pinned Ubuntu
base, so a remote Docker daemon needs no host-path bind mount. A non-root,
network-isolated container processes control-bearing names through actual
arguments and a shell glob over a dangling symlink, a directory read failure,
and an existing output file. Every failure must retain status 2, empty stdout,
one trailing newline, escaped controls and readable ordinary Unicode and
literal backslashes. Diagnostic bytes are reported only as hexadecimal.
The container has a read-only root, dropped capabilities, resource limits and
no-new-privileges; the run removes only its own container and temporary image.
The CLI Docker CI job runs this check on amd64. Successful digest records keep
the separate GNU compatibility check above.

## CRL certificate authentication

Build the statically linked CLI and run the focused amd64 Docker check against
the pinned OpenSSL peer image:

```sh
cargo build --release --locked -p browntls --features cli \
  --target x86_64-unknown-linux-musl
python3 -B tests/e2e/crl_signature.py \
  --cli target/x86_64-unknown-linux-musl/release/browntls --build-peer
```

The run generates two CAs with the same name and different keys, then checks
that `crl create --revoke-cert` rejects a foreign-signed certificate without
writing a CRL. A genuine certificate still produces a valid CRL. A real
OpenSSL TLS handshake accepts that certificate without the CRL and rejects it
when the CRL is used. Keys and certificates exist only in a temporary Docker
container; the run-specific image and container are removed afterwards. This
amd64 job does not establish cross-architecture coverage or revocation-request
authorization.

## OCSP fetch diagnostics

After building the musl CLI and the pinned OpenSSL peer image above, run:

```sh
python3 -B tests/e2e/ocsp_terminal.py \
  --cli target/x86_64-unknown-linux-musl/release/browntls
```

The network-isolated Docker check signs a certificate with an OCSP responder
URI containing terminal controls. It verifies the signature, then requires
`ocsp fetch` to fail with an escaped, single-line diagnostic and no response
file. The existing CLI Docker job runs this check on amd64.

## OCSP cache filesystem isolation

After building the musl CLI and the pinned Alpine peer image, run:

```sh
python3 -B tests/e2e/ocsp_cache_fs.py \
  --cli target/x86_64-unknown-linux-musl/release/browntls
```

The network-isolated Docker check uses separate attacker and victim user IDs
and a genuine locally signed OCSP response. It requires an attacker-writable
cache to fail before an HTTP request, then checks that a linked entry in a
private cache is replaced without changing the link target. The CLI Docker
check also pauses a live fetch after cache lookup and swaps that entry before
the responder replies. The job runs it on amd64. It does not establish
Windows or macOS behavior.

## RFC 9525 service identity references

Build the browntls image and pinned OpenSSL 3.5 peer, then qualify DNS, IP,
URI, and SRV-ID SAN matches plus a CA-trusted DNS mismatch:

```sh
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:identity-amd64
python3 -B tests/e2e/service_identity.py --image browntls-e2e:identity-amd64 --build-peer
python3 -B -m unittest discover -s tests/e2e -p 'test_service_identity.py'
```

The browntls client uses buffered Tokio over TCP. Each positive case checks the
reported service identity match and request/reply data. The negative case
trusts the generated certificate and requires an unrelated DNS reference to
fail authentication. Run-owned containers, network, and volume are cleaned
up; the shared OpenSSL image is retained. The CI job `Single-peer
interoperability` runs it with the amd64 matrix image.

## TLS 1.2 certificate-free suites and explicit service identities

The focused runner uses separate browntls containers to test PSK through
buffered, Tokio, and unbuffered TLS and Tokio DTLS 1.2, plus plain SRP and
TLS-PWD. Each mode first completes a certificate-free exchange without an
explicit identity, then requires an explicit-identity client to fail before
ClientHello with `NoCertificateAuthenticatedCipherSuites`. An Alpine TCP/UDP
observer confirms zero wire bytes for each such refusal. Certificate-backed
SRP-RSA must accept a matching identity and reject a mismatched one. The
runner checks both peers' application-data events. Generated keys stay in its
run-owned Docker volume; its PSK and password are public test data.

```sh
python3 -B tests/e2e/e2e.py build --arch amd64
python3 -B tests/e2e/e2e.py build-peer --suite browntls
python3 -B tests/e2e/tls12_service_identity.py
python3 -B -m unittest discover -s tests/e2e \
  -p 'test_tls12_service_identity.py'
```

The runner compares the image's revision label with checkout HEAD. Build from
a clean checkout to establish exact-revision provenance. The amd64
`browntls` Docker E2E job runs it after the main matrix scenarios. The
OpenPGP variant has native and RustCrypto core regressions. The Kubernetes
revocation suite does not exercise this authentication policy.

## HTTPS/SVCB wire records and DNS-provided ECH

Both harnesses use the official ISC BIND 9 image, pinned by digest in
`svcb_dns.py` (`--bind-image` names another). The oracle uses an
authoritative-only zone in a disposable Docker container and emits the
RDATA returned by `dig +unknownformat`, as JSON or, with `--tsv`, as the
lines the Rust test reads. No host DNS settings are used to obtain the
service bindings.

```sh
python3 -B tests/e2e/svcb_dns.py --tsv > "$DNS_TSV"
BROWNTLS_SVCB_DNS_TSV="$DNS_TSV" cargo test -p browntls-core --lib --locked \
  external_bind_rrsets -- --ignored
python3 -B tests/e2e/e2e.py build-peer --suite go
cargo build --locked -p browntls-e2e
python3 -B tests/e2e/svcb_ech.py --client target/debug/browntls-e2e
```

The Rust check consumes the AliasMode and ServiceMode HTTPS answers and the
generic SVCB answer for DTLS. The Go scenario uses separately generated keys
and certificates, fetches the ECHConfigList through the BIND RR, and requires
ECH acceptance and a reply. A trusted certificate for a different origin
must fail the second attempt.
The CI job `DNS records and Zstandard interoperability` runs all three
steps.

## Protected DTLS ECH split mode

Build the browntls E2E image and run the split-mode qualification on a Linux
Docker host:

```sh
python3 -B -m unittest discover -s tests/e2e -p 'test_dtls_split.py'
python3 -B tests/e2e/e2e.py build --arch amd64 --tag browntls-e2e:dtls-split-local
python3 -B tests/e2e/dtls_split.py --image browntls-e2e:dtls-split-local
```

The harness runs protected ECH forwarding with PSK and mutual-certificate
tunnel authentication, each through the blocking and Tokio adapters. A
run-owned Docker volume contains the generated ECH keys, certificates and
PSK. The backend server binds only to loopback and shares a network namespace
with the relay, which uses that fixed loopback destination. An Alpine UDP
proxy sits between the front and
relay and observes the client-facing datagrams. In the negative case, a second
observer in the backend network namespace records the inner retry and returned
cookie on the loopback hop. Neither observer mounts the credential volume.
Only containers, network and volume bearing the run label are removed.

The negative case forwards the protected tunnel handshake and retry, then
identifies ClientHello 2 by matching its cookie to the client-visible retry.
The loopback observer independently confirms that the backend sent that
retry and received the same cookie. When the front forwards ClientHello 2,
the adversarial proxy injects a raw epoch-zero ServerHello fragment from the
exact tuple used by the front's connected tunnel socket. It also replays a
protected datagram, mutates one and drops later relay replies. The harness
requires the front to remain
unvalidated and measures bytes entering and leaving the client-facing proxy
leg against the 3x pre-validation cap. The proxy checks observed outer UDP
packets for the known inner-name and application-message plaintext markers,
and for clear epoch-zero handshake records after protected records begin.
This is bounded packet observation: the adversarial proxy cannot decrypt the
tunnel, and the trusted loopback observer logs only cookie digests. The attack
sequence is a Docker qualification case, not a fuzzing campaign.

The proxy image reuses the digest-pinned Alpine base from
[`peer/alpine.Dockerfile`](peer/alpine.Dockerfile) and pins its Python package
version. The harness rebuilds it by default; `--skip-proxy-build` requires the
image `browntls-e2e-dtls-split-proxy:local` to exist already. The suite runs
in the amd64 Docker E2E CI job and is outside the cross-architecture matrix.

An opt-in Tokio case verifies ECH split forwarding with backend-routed DTLS
connection IDs. It creates a 32-byte routing key in the run-owned volume,
configures the front and backend with that key, and requires an authenticated
client exchange through the relay:

```sh
python3 -B tests/e2e/dtls_split.py --image browntls-e2e:dtls-split-local --cid-only
```

`e2e.py build --route-probe --tag browntls-e2e:dtls-route-probe` additionally
compiles a test-only front control endpoint. From the front container, use
`browntls-e2e dtls-route-probe-control arm ADDR`, `status`, `cancel ADDR`,
`counters`, or `release` via `docker exec`. The control endpoint binds inside
the run-owned container network only; no host port is published. The separate
`dtls_cid_route_probe.py` case forces source-address reuse, measures the
relay's path opens and refusals, and checks that an old CID cannot delay the
replacement forward's next migration. The image label includes a digest of
the Rust source as well as the Git revision.

## Authenticated DTLS relay retirement latency

The opt-in relay probe uses only the public facade APIs and real UDP sockets
inside a run-owned Docker container. It creates 64 PSK-authenticated malicious
sessions and one authenticated victim, each warmed through a fixed loopback
UDP echo service. A wrong-key handshake must fail before the burst. Each
malicious session sends one AEAD-authenticated application record containing
one malformed tunnel-frame byte. The victim then measures baseline, burst,
and recovery echo latency while the relay stays alive. The same case runs
against the blocking and Tokio relays; the Tokio adapter aborts readers when
sessions are removed.

```sh
python3 tests/e2e/e2e.py build --arch amd64 --relay-starvation-probe \
  --tag browntls-e2e:dtls-relay-starvation-probe
python3 -B tests/e2e/dtls_relay_starvation.py \
  --image browntls-e2e:dtls-relay-starvation-probe
python3 -B -m unittest discover -s tests/e2e -p 'test_dtls_relay_starvation.py'
```

The build uses `cfg(browntls_relay_starvation_probe)` in a separate Cargo target
directory. Ordinary E2E binaries have no probe command. The runner requires
image revision and Rust-source digest labels to match the checkout, publishes
no host port, and removes only its own labelled Docker resources. Per-run PSKs
remain in process memory; logs contain no credentials or plaintext records.
Raw JSON microsecond metrics are printed even when thresholds fail. Baseline
and recovery must be at most 100 ms; the burst must be at most 500 ms. These
are regression thresholds for an idle local Docker host, not performance or
remote network guarantees. Run on native amd64 for comparable latency;
CPU contention or emulation can invalidate qualification.

Existing certificate authentication smoke coverage remains in
[the protected DTLS split suite](dtls_split.py): its normal run includes both
blocking and Tokio mTLS forwarding in addition to PSK cases. Run that suite
separately to qualify certificate authentication; the latency probe itself
uses PSK authentication.
