# Architecture

This document describes the design of browntls: a TLS 1.2 / TLS 1.3 library,
with DTLS over datagrams, written from scratch in Rust, targeting the
feature level of rustls 0.23, with its own cryptographic primitives behind a
pluggable provider interface.
Implementation status is tracked in [Status](#status); the
[contributor guide](../CONTRIBUTING.md) and [security policy](../SECURITY.md)
govern how changes land.

## Crates

```text
browntls-crypto   primitives; no_std (alloc and std optional); arch backends;
                  getrandom on Unix/Windows except Linux x86-64/arm64/riscv64
       ^
       | (feature "native", default)
browntls-core -----> browntls-pki   PKI types, PEM, X.509 path validation;
  crypto::*  (mount point)           no_std + alloc; no cryptography
  crypto::native     (default provider, browntls-crypto)
  crypto::rustcrypto (optional provider, RustCrypto crates)
       ^
       |
browntls-tokio      Tokio AsyncRead/AsyncWrite streams over browntls-core
browntls-ktls       Linux kernel TLS offload of browntls-core connections
       ^
       | (features "tokio" and "ktls"; browntls-core always)
browntls            the crate applications depend on; no code of its own:
                    its root is browntls-core, browntls::tokio is
                    browntls-tokio and browntls::ktls is browntls-ktls
```

| Crate | Role | `unsafe` |
|---|---|---|
| `browntls-crypto` | Hashes, MACs, KDFs, AEADs, key exchange, signatures, KEM, HPKE, CPU detection, OS entropy | Denied crate-wide; allowed only in architecture backend modules, CPU detection, zeroisation and the system-call trampoline |
| `browntls-pki` | Certificate/key/name/time types, PEM, X.509 path building, name and revocation checks | Forbidden |
| `browntls-core` | Record layer, handshake state machines, configuration, provider traits and providers | Forbidden |
| `browntls-tokio` | Asynchronous client and server streams for Tokio over the buffered connection API, and over the unbuffered one (`browntls_tokio::unbuffered`); with `dtls`, DTLS over Tokio UDP sockets and over any datagram transport (`browntls_tokio::dtls::low_level`) | Forbidden |
| `browntls-ktls` | Hands buffered connections to Linux kernel TLS and drives what follows (`KtlsStream`; `AsyncKtlsStream` on Tokio sockets with the `tokio` feature) | Denied crate-wide; allowed only in `src/sys.rs`: the kernel TLS socket options, `sendmsg`/`recvmsg` control messages, `sendfile` and the other system calls listed under [Linux kernel TLS](#linux-kernel-tls-browntls-ktls) |
| `browntls` | The crate applications depend on: re-exports `browntls-core` at its root and, by feature, `browntls-tokio` as `browntls::tokio` and `browntls-ktls` as `browntls::ktls`; no code of its own (see [Facade crate](#facade-crate-browntls)) | Forbidden |
| `browntls` binary | The `browntls` command-line tool, a binary of the `browntls` package behind its `cli` feature (see [Command-line tool](#command-line-tool-cli-feature)) | Forbidden by the workspace lint |

`browntls-pki` performs no cryptography: signatures are checked through the
`SignatureVerificationAlgorithm` trait supplied by the active provider. This
keeps certificate policy independent of any particular primitive library.
An algorithm is selected by its key and signature `AlgorithmIdentifier`s,
compared byte for byte except for `id-RSASSA-PSS`, whose equivalent
parameter encodings (RFC 4055) are first mapped to one canonical constant
(`AlgorithmIdentifier::matches_public_key` and `matches_signature`, used by
path validation and by handshake signature verification alike).
Certificate and CRL parsers also compare supported PSS inner and outer
signature parameters semantically. They retain the original signed bytes.
PSS certificate and signing-key pairing and path loop checks compare the
actual key and its restrictions, including the exact minimum salt length.

For ML-DSA (RFC 9881), `browntls-pki` has the `id-ml-dsa-44`, `-65` and
`-87` identifiers (`alg_id::ML_DSA_*`), each naming both the key and the
signature algorithm with parameters absent, and matches them byte for byte
like any other identifier, so an encoding with parameters (NULL included)
matches no algorithm. It also enforces the RFC 9881 §5 key usage rule: a
`keyUsage` extension on a certificate with an ML-DSA key must assert at
least one of digitalSignature, nonRepudiation, keyCertSign and cRLSign, and
none of keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and
decipherOnly. Path validation checks it for the end entity and every
intermediate (not for trust anchors) and reports
`Error::KeyUsageNotPermittedForPublicKey`; a delegated OCSP responder
certificate that breaks it is refused with `OcspError::DelegateKeyUsage`.
The crate ships no ML-DSA verifier: the signatures are checked by the
provider's algorithms, which in the built-in providers means the native
provider's opt-in table (see
[ML-DSA certificate verification][ml-dsa-verification]).

SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) follow the same
pattern. `browntls-pki` has the twelve pure SLH-DSA identifiers
(`alg_id::SLH_DSA_*`), the twelve HashSLH-DSA ones
(`alg_id::HASH_SLH_DSA_*`) and the eighteen composite ones
(`alg_id::MLDSA44_RSA2048_PSS_SHA256` to `alg_id::MLDSA87_ECDSA_P521_SHA512`),
each naming both the key and the signature algorithm with parameters
absent and matched byte for byte. Exact matching keeps a key labelled pure
SLH-DSA from verifying a HashSLH-DSA signature and the reverse (RFC 9909
§8), and a composite key from verifying another composite's or plain
ML-DSA's signature. The key usage rule above applies unchanged to these
keys (RFC 9909 §6, RFC 10073 §5.2), whatever parameters follow the OID,
with the same errors. The `alg_id` module documentation states what a
verification algorithm for each family must check: pure SLH-DSA or
HashSLH-DSA with the named pre-hash and the empty context over the DER
`tbs`, raw FIPS 205 keys and signatures; and the RFC 10073 §3.3
verification with the empty context (`M' = Prefix || Label || 0x00 ||
PH(tbs)`, the ML-DSA component verified with the label as its context, both
components required), over the raw concatenated keys and signatures. The
native provider verifies both families by default (see
[SLH-DSA and composite ML-DSA certificate verification][pq-verification]),
and so does the RustCrypto provider except the Ed448 composite, which it
leaves unsupported (see [its section][pq-verification-rc]). The
`browntls-pki` tests use RustCrypto-based test
verifiers, the RFC 9909 Appendix C certificate and the RFC 10073 Appendix E
vectors (`crates/browntls-pki/tests/data/rfc10073/testvectors.json`).

CRL issuers follow RFC 10007, which amends RFC 5280 §6.3.3 (f): a CRL counts
only if the issuer's certificate has a `keyUsage` extension asserting
cRLSign. An absent extension no longer permits CRL signing (it still
permits issuing certificates, as RFC 5280 §6.1.4 (n) says). Path validation
reports `Error::IssuerNotCrlSigner`. A delegated OCSP responder cleared by
the issuer's CRL is refused with `OcspError::DelegateCrl` when
`OcspIssuer::from_cert` names that issuer. The rule covers issuer
certificates, which are all v3 here. A trust anchor carries no key usage
(RFC 5280 §6.1.1 (d)), so it still signs CRLs, as does an issuer given to
`OcspIssuer::new` without a certificate.

Unsigned certificates (RFC 9925) carry `id-alg-unsigned` as their signature
algorithm and an empty signature. Every signature check in the crate refuses
that algorithm with `Error::UnsupportedSignatureAlgorithm`, before and
whatever the supplied verification algorithms claim, so an unsigned
certificate is never an end entity or intermediate of a path, nor a CRL,
OCSP response or delegated responder. Trust anchors are accepted from
unsigned certificates as from self-signed ones, since
`anchor_from_trusted_cert` checks no signature. `Cert::is_unsigned` tells
them apart, and the `unsigned` module holds the algorithm and the
placeholder issuer name. `browntls cert unsigned` builds them (without an
authority key identifier, RFC 9925 §3.3).

### Facade crate (`browntls`)

`browntls` is the one dependency of an application. It exists as a separate
crate because of the dependency order above: `browntls-tokio` and
`browntls-ktls` depend on the protocol crate, and a crate that re-exports
them depends on them, so the protocol crate cannot be that crate (Cargo
rejects such a dependency cycle). The protocol crate is therefore
`browntls-core`, and `browntls` sits on top of all three.

Its `src/lib.rs` holds three re-exports and no other public item:

| Path | Is | Present |
|---|---|---|
| `browntls::*` | `browntls_core::*` (`pub use browntls_core::*`) | always |
| `browntls::tokio` | the crate `browntls-tokio` (`pub use browntls_tokio as tokio`) | feature `tokio` |
| `browntls::ktls` | the crate `browntls-ktls` (`pub use browntls_ktls as ktls`) | feature `ktls` |

The items are the ones those crates define, not copies or wrappers:
`browntls::ClientConfig` and `browntls_core::ClientConfig` are one type, and
so are `browntls::tokio::TlsConnector` and `browntls_tokio::TlsConnector`. A
library written against `browntls-core` or `browntls-tokio` therefore works
with an application that depends on `browntls`, as long as both resolve to
the same version of the crate behind. `browntls-tokio` re-exports the
protocol crate itself (`browntls_tokio::browntls`), so
`browntls::tokio::browntls::ClientConfig` is the same type once more
(`crates/browntls/tests/tokio.rs` passes one value through both paths).

Where this document says where code lives it names the crate that defines it
(`browntls_core::kernel`, `browntls_tokio::unbuffered`,
`browntls_ktls::routing`). An application reaches the same items as
`browntls::kernel`, `browntls::tokio::unbuffered` and
`browntls::ktls::routing`.

#### Feature forwarding

Every feature of the three crates behind the facade, except the `fuzzing`
feature of `browntls-core` (see below), exists in it under the same name and
turns that feature on in each of those crates that has it (the table under
[Cargo features](#cargo-features-browntls-core) lists what the features of
`browntls-core` do):

- The facade takes the three crates without their default features, so its
  own feature set alone decides what is built: `default-features = false`
  on `browntls` turns off the defaults of all of them.
- The default set is the one of `browntls-core` (`std`, `native`, `tls12`,
  `logging`, `prefer-post-quantum`) plus `coop`, the one default of
  `browntls-tokio` that `browntls-core` does not have. The defaults of
  `browntls-ktls` (`native`, `tls12`, `logging`) are among them.
- `tokio` and `ktls` enable the optional crates, and `std`, which both need.
  With both, `browntls-ktls` is built with its own `tokio` feature, so
  `browntls::ktls::AsyncKtlsStream` exists exactly then.
- A feature that an optional crate shares (`native`, `rustcrypto`, `tls12`,
  `logging` for both; `prefer-post-quantum`, `openpgp`, `zlib`, `brotli`,
  `zstd` for `browntls-tokio`) reaches that crate only when the crate is
  enabled and does not enable it (`browntls-tokio?/tls12`). The same holds
  for `coop`, which does nothing without `tokio`. `ocsp` is the exception:
  it enables `tokio`, since it is `browntls::tokio::revocation`.
- `alloc` is present because `browntls-core` has it; it gates nothing.

`browntls-core`'s `fuzzing` feature is not offered. It opens unstable entry
points into private codecs for the [fuzz targets](../fuzz/README.md) and is
not a supported API, so the facade has no feature that turns it on, and the
fuzz project depends on `browntls-core` directly. This is not a barrier:
Cargo builds one `browntls-core` for the whole dependency graph, so if any
other package in an application's graph enables `browntls-core/fuzzing`,
the module is also nameable as `browntls::fuzzing` through the glob
re-export.

`tests/scripts/check_facade_features.py` reads the manifests of the facade
and of the three crates behind it and fails when a feature of one of them
is missing from the facade (other than `fuzzing`) or is not passed on, when
the default sets differ, when an optional crate has no feature that enables
it, or when the facade takes a crate with its default features. It also
fails when a facade feature turns on a feature of another name in those
crates or `browntls-core/fuzzing`, when a feature that does not enable an
optional crate names it with a strong reference (`browntls-tokio/tls12`,
which would pull the crate in, instead of `browntls-tokio?/tls12`), and when
a default feature enables an optional crate. A feature is added to the
facade in the change that adds it to one of those crates.

#### The name `browntls::tokio`

The module has the name of the external crate `tokio`, which an application
on Tokio depends on as well. Paths that start at `browntls` and paths that
start at `tokio` do not meet, so this compiles:

```text
use browntls::tokio::TlsConnector;
use tokio::net::TcpStream;
```

Bringing the module itself into scope under its bare name changes what
`tokio` means in that scope. Measured with the pinned toolchain (Rust
1.101.0, edition 2024) in a crate that depends on both:

| In scope | Then | Result |
|---|---|---|
| `use browntls::tokio;` | `use tokio::net::TcpStream;`, `tokio::net::TcpStream` in a type, `#[tokio::main]` | Errors: `tokio` is the module, which has no `net` or `main` (E0432, E0433) |
| `use browntls::*;` | `use tokio::net::TcpStream;`, `#[tokio::main]` | Error E0659: `tokio` is ambiguous between the glob import and the external crate |
| `use browntls::*;` | `tokio::net::TcpStream` in a type | Error E0433: the glob import wins and the module has no `net` |
| `use browntls::*;` | `tokio::TlsConnector` | Compiles, naming `browntls::tokio::TlsConnector` |
| either | `use ::tokio::net::TcpStream;`, `::tokio::runtime::Runtime` in a type (leading `::`) | Compiles: always the external crate |
| either | `#[::tokio::main]` | Errors (E0432 after `use browntls::tokio;`, E0659 after the glob): the code the attribute generates names `tokio` without the leading `::` |
| `use browntls::tokio as tls;` | `tls::TlsConnector`, `use tokio::net::TcpStream;` | Compiles |

An application on Tokio therefore names items by path
(`browntls::tokio::TlsConnector`) or imports the module under another name,
and does not glob-import the crate root. The crate's own tests and the
end-to-end peer follow the first form. `browntls::ktls` has no such
namesake among the project's dependencies.

#### Without `std`

The crate is `#![no_std]`. Without the `std` feature its root is
`browntls-core` built without `std` (the unbuffered API with `alloc`), and
the `tokio` and `ktls` features are off, since each of them enables `std`.
CI lints that configuration on the x86-64 host target with each provider
(`--lib --no-default-features --features native`, and the same with
`rustcrypto`); no job builds
`browntls-core` or the facade for a target without an operating system (the
`Build without std` job covers `browntls-crypto` and `browntls-pki`).

#### Facade tests

- `crates/browntls/tests/facade.rs`: a handshake and application data over
  loopback TCP between a client and a server that name every item through
  `browntls`, and probes of the root's features (`native`, `rustcrypto`,
  `tls12`, `prefer-post-quantum`, the compression features) that fail or
  do not compile when the facade's feature does not reach `browntls-core`.
- `tests/tokio.rs` (feature `tokio`): a handshake through
  `browntls::tokio`, the identity of the types behind both paths, the
  `revocation` module with `ocsp`, and `AsyncKtlsStream` with `ktls`.
- `tests/ktls.rs` (feature `ktls`, Linux): a client hands its connection to
  the running kernel through `browntls::ktls`, or gets it back unharmed
  where the kernel has no `tls` module; the `routing` module with `native`.
- The examples of the crate documentation and of its README are compiled
  as doctests and not run (the README's with `tokio`, `ktls` and `native`
  on Linux).
- CI (`.github/workflows/rust.yml`): the workspace jobs build and test the
  crate with every feature at once, where another crate's features can hide
  one the facade fails to pass on; Clippy also runs with the default set,
  with `tokio` alone, with `ktls` alone, with `tokio` and `openpgp`, with
  `std` and `native` only, with `rustcrypto` in place of `native`, and
  without `std`; the `Facade feature sets` job runs the tests with the
  default set, `tokio`, `ktls`, `tokio,ktls,ocsp`, and `std` and `native`
  only (no TLS 1.2, X25519 first), and the OpenPGP test with `openpgp`,
  with the kernel's `tls` module loaded.
- The [Docker end-to-end](../tests/e2e/README.md) peer `browntls-e2e` depends
  on `browntls` alone (default features off; `std`, `native`, `tls12`,
  `openpgp`, `prefer-post-quantum`, `tokio`, `dtls`, `coop`), so that
  matrix exercises the blocking connections and the Tokio streams through
  the paths an application uses. It does not enable `ktls`.

These tests show that the paths and features of the facade reach the crates
behind it. They are not a second test suite of the protocol, the streams or
the offload: that evidence is the one of the crates behind, listed under
[Testing strategy](#testing-strategy).

#### Where code goes

Nothing in the `browntls` library is implemented in `crates/browntls`; the
package's only code is the command-line tool. New protocol code goes into
`browntls-core`, code that needs Tokio into `browntls-tokio`, code that
needs Linux kernel TLS into `browntls-ktls`; the facade changes only when
one of them gains or loses a feature, or when another crate joins it as a
module. Its `src/lib.rs` carries the crate documentation, the re-exports and
the doctest hook for the README.

### Command-line tool (`cli` feature)

The `cli` feature of the `browntls` package builds the `browntls` binary
(`crates/browntls/src/bin/browntls`), so that `cargo install browntls
--features cli` installs the tool of a release. It is an application of
the libraries, not part of them: the binary uses `browntls-crypto` for
primitives and the facade library for PEM decoding and TLS and DTLS
connections, and the `cli` feature turns on the facade features it needs
(`std`, `native`, `tls12`, `tokio`, `key-log`, `ocsp`, `dtls`) and its own
optional dependencies (`browntls-crypto`, the `tokio` runtime, `clap`,
`clap_complete`). The library does not use those dependencies and the
feature is not a default, so an application that depends on `browntls`
builds none of them. Before it moved into the facade package the tool was
the unpublished crate `browntls-cli`; its tests are
`crates/browntls/tests/cli/`, which need the `cli` feature.
Commands are grouped by object and verb (`browntls key generate`,
`browntls key sign`) with long options parsed by `clap`; inputs default to
standard input, reports print as text or JSON, and `browntls completions`
writes shell completion scripts. [CLI.md](../crates/browntls/CLI.md)
lists the commands, key formats and exit statuses.

- Keys: generation of every signature key type of `browntls-crypto`
  (ECDSA P-256/384/521, Ed25519, Ed448, RSA and RSA-PSS, ML-DSA-44/65/87,
  SLH-DSA at the 24 RFC 9909 identifiers, the 18 composite ML-DSA
  algorithms of RFC 10073), PKCS #8 output (ML-DSA in the RFC 9881 seed
  form), PKCS #8, PKCS #1 and SEC 1 input, `SubjectPublicKeyInfo` output
  and signing and verification of files. Private key files are created
  with mode 0600 and never silently replaced. SLH-DSA and composite keys
  sign requests, certificates, CRLs and OCSP responses; `connect` and
  `serve` refuse them as end-entity keys and as pinned raw public keys,
  since no standardised TLS signature scheme exists for them and
  browntls implements none.
- Certificates: PKCS #10 requests, self-signed and CA-issued
  certificates and their inspection. The X.509 encoders (names, times,
  extensions, signature algorithm identifiers) are part of the tool, not of
  `browntls-pki`, which stays a parser and validator; every certificate
  the tool writes is parsed back with `browntls-pki` before it is
  written.
- Validation: `browntls cert verify` runs `browntls-pki`'s path validation
  with the native provider's signature algorithms and the library's
  revocation options, so that it reports what a TLS connection with the
  default verifier would decide about the same chain (apart from the
  checks of the handshake itself). `browntls crl create` writes version 2
  CRLs for it.
- Digests and randomness: the hashes of `browntls_crypto::hash::DynHash`
  and the operating-system generator (`browntls_crypto::rand::OsRng`).
- TLS: `browntls connect` and `browntls serve` are a client and a server
  over `browntls::tokio` on a one-thread Tokio runtime, with the library's
  defaults (TLS 1.3, X25519MLKEM768, the default verifiers) unless options
  enable TLS 1.2 (AEAD suites only, unless `--all-suites`) or the
  classical groups. They report the negotiated
  session and carry data between the connection and standard I/O (or echo
  it, or answer HTTP requests with the report); they add no protocol
  behaviour of their own. `connect --insecure` replaces the server
  certificate verifier with one that accepts any chain for any name
  through the library's `dangerous()` builder, but still checks the
  handshake signature with the presented certificate's key; it warns on
  standard error and marks the report.
- Session tools: both commands write the RFC 9850 key log through
  `KeyLogFile` (`--keylog`, warned about on standard error), export keying
  material (`--export-label`) and send a TLS 1.3 KeyUpdate after the
  handshake (`--key-update`), all through the library's public API.
- Resumption and keys: `connect --resume` reconnects with the same
  configuration to resume the in-memory session, optionally with 0-RTT
  data (`--early-data`, through `TlsConnector::early_data` with the
  resend-if-same-ALPN policy); `serve --max-early-data` reads the early
  data through `TlsStream::early_data`. TLS 1.3 external PSKs and TLS 1.2
  PSK suites are configured from separate key files; a PSK client sets
  `require_external_psk`.
- OCSP: `browntls ocsp` encodes requests with `browntls-pki`
  (`ocsp::encode_request`), signs test responses with its own encoder
  (`src/cmd/ocsp/`), verifies them with `OcspResponse::verify` and fetches
  them with a minimal HTTP/1.0 client of its own (no redirects, bounded
  answers). `serve --ocsp-response` staples through the `ocsp` field of the
  served `CertifiedKey`; `connect --ocsp` builds the WebPKI verifier
  with a `RevocationPolicy` and, with `--ocsp-fetch`, attaches a
  `RevocationFetcher` (the facade's `ocsp` feature) that uses that
  client.
- Certificate Transparency: `connect --ct-log` adds `CtV2Requirements` to
  the same WebPKI verifier builder and reports
  `peer_transparency_status`; `serve --transparency-info` and `--sct-list`
  set the lists on the served `CertifiedKey`.
- DTLS: `connect --dtls` drives a `browntls::tokio::dtls::UdpClient` and
  `serve --dtls` a `UdpServer` event loop (one task for every
  association, with a cookie key from `TicketRotator`), both with the
  configurations built for TLS; the facade's `dtls` feature.
- Encrypted Client Hello: `browntls ech` makes keys with
  `EchServerKey::generate` and stores them through `EchPem` (RFC 9934,
  `NATIVE_PKCS8_CODEC`); `serve --ech-key` installs
  `EchServerConfig::from_pems` as `ServerConfig::ech`, and
  `connect --ech-config` sets `ClientConfig::ech_mode`. On
  `Error::RejectedEch` the client can save the retry list and retry once.
- Raw public keys (RFC 7250): the library has no ready verifier for them,
  so `src/cmd/tls/rpk.rs` implements one server and client certificate
  verifier that accepts only pinned `SubjectPublicKeyInfo`s (compared
  after re-encoding) and checks signatures with
  `verify_tls1{2,3}_signature_with_raw_key`, and one resolver that
  presents a key's `SubjectPublicKeyInfo` with `only_raw_public_keys`.

### Certificate service identity

For TLS, DTLS and QUIC, the default verifier checks the end-entity SAN
against a caller-supplied reference under RFC 9525. DNS and IP connections
use their existing `ServerName` as a reference. A `ClientServerIdentity`
lets a client choose an ordered `ServiceIdentity` separately from the
routing name. The reference order determines the validated identity when
multiple entries match. DNS and IP identities use their respective SAN
types. URI and SRV identities also match the scheme or service label.
Applications choose which alternatives to include, including any DNS
fallback for a service scoped by URI or SRV. The subject common name is
outside identity verification.

For example, the Tokio buffered client can authenticate an SRV identity
while sending the endpoint name in SNI:

```rust
use browntls::{ClientServerIdentity, ReferenceIdentifier, ServiceIdentity, SrvId};
use browntls::pki_types::ServerName;

let route = ServerName::try_from("edge.example")?;
let service = SrvId::try_from("_imaps.mail.example")?;
let policy = ServiceIdentity::new(vec![ReferenceIdentifier::Srv(service)])?;
let identity = ClientServerIdentity::new(route, policy);
let stream = connector.connect_with_identity(identity, socket).await?;
let matched = stream.get_ref().1.matched_service_identity();
```

The unbuffered and QUIC Tokio connectors and the core TLS, DTLS and QUIC
APIs offer the same policy. Linux kTLS uses the authenticated userspace
result. The low-level `EndEntityCert::verify_service_identity` checks the
leaf SAN and returns the matching reference. Callers using it directly must
also verify the certificate path and the peer's proof of possession.

Existing configurations with underscores in DNS labels need valid DNS names
and corresponding certificates. An underscore is required at the start of
an SRV service label. Caller-supplied Unicode DNS names use nontransitional
UTS #46 with STD3 checks. Certificate and wire identifiers use ASCII
A-labels. Wildcard DNS SANs cover one complete leftmost label and can be
disabled per reference set. URI and SRV DNS portions use exact matching.

URI and SRV path constraints apply to the relevant SAN type throughout a
path. An excluded or unprocessable constrained name rejects the path even
if a different SAN would match the reference. URI constraints use the DNS
authority host, so a bare SIP URI may satisfy identity matching on an
unconstrained path but cannot satisfy URI name constraints.

The client caches the matched identity with certificate-authenticated
sessions and requires the original reference policy, routing name and
configuration binding before resuming or offering early data. A custom
certificate verifier must explicitly support the new verification hook to
authenticate a reference set. TLS 1.2 PSK, plain SRP, TLS-PWD, OpenPGP and
raw-key authentication do not supply that X.509 identity. Clients with an
explicit reference policy omit the certificate-free TLS 1.2 suites and
OpenPGP `cert_type`. An OpenPGP-only policy excludes TLS 1.2, leaving TLS 1.3
eligible; a configuration with no suitable suite fails before ClientHello.

### Certificate inspection

`browntls-pki` parses a certificate once, eagerly: every field and extension
it interprets is decoded and validated before any check runs. That parsed
view is public as `Cert` (the rustls-webpki name), so applications inspect
exactly what path validation sees rather than reparsing the DER with another
library. `Cert::try_from` applies the strict policy used for end entities and
intermediates (strict DER, version 3, no duplicate decoded extension, no
unknown critical extension) to any certificate, CA or not; `EndEntityCert`
dereferences to it and adds the verification methods. Parsing checks no
signature, validity period or trust.

- Extensions: every extension as an undecoded `Extension`, and typed views of
  the ones the parser decodes (basic constraints, key usage, extended key
  usage, subject and authority key identifiers, subject alternative names,
  name constraints, CRL distribution points, and the four policy extensions
  of [Certificate policies][certificate-policies]). Values validated at
  parse time iterate without errors. Two parts that path validation reads
  leniently are parsed strictly on access instead: each CRL distribution
  point, and the issuer names of an authority key identifier. Both report
  `ExtensionValueInvalid`, and both reject empty `GeneralNames`. Changing the
  parser to reject them up front would have changed which certificates path
  validation accepts. The revocation code's extensions are decoded by free
  functions in `browntls_pki::ocsp`: `authorityInfoAccess`
  (`ocsp_responder_uris`, `ca_issuer_uris`), the TLS Feature extension
  (`must_staple`) and `id-pkix-ocsp-nocheck` (`has_ocsp_nocheck`).
- Names: `GeneralName` covers every RFC 5280 choice; the ones the crate does
  not decode keep their tag and contents. `Name` parses an X.501 name (issuer,
  subject, trust anchor subject, `directoryName`, TLS `DistinguishedName`)
  into RDNs and attributes. It checks the structure with DER's minimal
  lengths and rejects empty RDNs, `SET OF` elements out of order (X.690
  §11.6), an attribute repeated within an RDN, value tags of a universal type
  in the wrong form, and names over 64 KiB. Each attribute value is checked
  only as one element (tag, form and minimal outer length): its contents are
  not parsed, so an `INTEGER` or `BOOLEAN` value need not be valid DER of its
  type. A string accessor checks the contents of the UTF-8-compatible string
  types.
  `valid_dns_names` returns the `dNSName`s that server name verification can
  match, which is not a substitute for `verify_is_valid_for_subject_name`.
- Signatures: `SignedData` reads the `SEQUENCE { tbs, AlgorithmIdentifier,
  BIT STRING }` of a certificate, CRL or certification request, or takes a raw
  (message, algorithm, signature) triple, and verifies it against a
  `SubjectPublicKeyInfo` with `SignedData::verify_signature`, which runs the
  signature check path validation uses, including the RSASSA-PSS canonical
  forms. Like path
  validation, it takes the key as a complete `SubjectPublicKeyInfo` or as its
  contents (a trust anchor's form); the two cannot be confused.

Everything returned borrows from the input, and work is linear in input
lengths that the parser already bounds (64 KiB per certificate element, 4 GiB
for a signed structure's `tbs`).

Each path build parses intermediate candidates lazily in input order.
A sole candidate needs no ordering pass or cache. Once all inputs are on
the path, only a trust anchor can extend it. A direct trust-anchor match
also needs no cache allocation.

With multiple candidates the search keeps one result per visited input
position across issuer searches, key identifier passes and backtracking.
Repeated DER at different positions remains distinct. A result holds an
error or an index into a separate vector of parsed certificates that
borrow the input bytes. The cache therefore grows with the visited prefix
and the number of successful parses.

If either vector cannot grow, the search keeps the cached prefix and
parses the remaining positions on each visit. The cache lasts for one
build and stores no trust decisions. Path depth and the budgets for build
calls, signature checks and name constraint comparisons are unchanged.

### Certificate policies (RFC 5280 §6.1, RFC 9618)

Path validation runs the policy processing of RFC 5280 §6.1 on every
candidate path, with the valid policy graph of RFC 9618 in place of the
valid policy tree (`browntls_pki::policy`):

- Parsing: `certificatePolicies`, `policyMappings`, `policyConstraints` and
  `inhibitAnyPolicy` are decoded when an end entity or intermediate is
  parsed. An empty list, a malformed value, a policy listed twice in
  `certificatePolicies` (RFC 5280 §4.2.1.4) or a `policyConstraints` with
  neither field rejects the certificate with `ExtensionValueInvalid`.
  Policy qualifiers are checked for structure only and are not kept (RFC
  9618 §4.2). `SkipCerts` values above 255 read as 255. A trust anchor's
  policy extensions are not decoded: RFC 5280 §6.1.1 (d) takes no policy
  input from the anchor, so a constraint on a root changes nothing.
- Inputs: `verify_for_usage` uses the RFC 5280 §6.1.1 defaults:
  `user-initial-policy-set` is `anyPolicy` and `initial-explicit-policy`,
  `initial-policy-mapping-inhibit` and `initial-any-policy-inhibit` are
  false. With those inputs a path fails only where its own certificates
  require an explicit policy and none is valid, or where an intermediate
  maps `anyPolicy`, as in Go's `crypto/x509` and Chromium's verifier.
  `verify_for_usage_with_policies` takes a `PolicyOptions` with other
  inputs.
- Output: `VerifiedPath::policies` is the user-constrained policy set of RFC
  9618 §5.5, in the trust anchor's policy domain; the caller's
  `PathVerifier` sees it on each candidate path.
- Failures: `Error::RequiredPolicyNotFound` (§6.1.3 (f), §6.1.5) and
  `Error::InvalidPolicyMapping` (§6.1.4 (a)) reject the candidate path only,
  so path building goes on to other issuers. They rank below name
  constraint violations and above path length violations. When another
  candidate path fails a signature check, as the wrong key of a key
  rollover does, that higher-ranked error is the one reported (PKITS 4.9.7
  and 4.11.8 are examples).
- Cost: each level of the graph has at most one node per policy, so the
  graph is linear in the path's policies and mappings, where the tree could
  grow exponentially (CVE-2023-0464). Processing runs only after every
  signature of the candidate path verified (RFC 9618 §6.1), so the
  signature budget also bounds how often it runs.
- Tests: NIST PKITS sections 4.8 to 4.12, all 88 cases as BoringSSL states
  them, with each case's expected user-constrained policy set
  (`crates/browntls-pki/tests/pkits_policies.rs`). PKITS 4.8.6, 4.8.7,
  4.8.8 and 4.12.10 end with a CA certificate as their end entity, which
  path validation refuses (`CaUsedAsEndEntity`), so a unit test also runs
  the processing directly on every case and checks the exact error of the
  invalid ones. Generated chains cover the defaults, trust
  anchors, rejected encodings and path building past a policy failure
  (`tests/policies.rs`), and a unit test maps 100 policies to each other at
  every level of a seven-certificate path.

### Certificate revocation

The built-in server-certificate and client-certificate verifiers accept an
optional `RevocationPolicy`. The policy starts in strict leaf mode.
`check_full_chain` extends coverage to intermediates and `best_effort`
allows an indeterminate result. The connection exposes that result through
`peer_revocation_status`. Configured CRLs continue to apply under their own
depth, freshness, and missing-status rules.

OCSP responses are checked against the certificate and its verified issuer.
A response can be signed by the issuer or a directly issued responder
authorized for OCSP signing. Authenticated revocation takes precedence over
affirmative evidence. The lightweight profile of RFC 9919 is followed:
requests carry one SHA-256 `CertID` and no extensions (SHA-1 is opt-in with
`RevocationPolicy::with_sha1_ocsp_cert_id` and
`ServerStapleResolver::with_sha1_ocsp_cert_id`), are sent by GET when the
URL fits in 255 bytes, and every response, stapled or fetched, must carry
`nextUpdate`. A response without it is no evidence, like a stale one: the
policy's missing-status rule decides, rather than a failed handshake. A
response may answer twice, under SHA-1 and SHA-256, if both entries give
the same status; an entry under a digest the policy lacks is accepted
beside a matching one only when its status agrees. A certificate marked
Must-Staple requires a fresh good staple. TLS 1.2 carries server staples
in CertificateStatus, for the end entity or, with `status_request_v2`,
for the whole chain (see
[RFC 6961](#multiple-certificate-status-requests-rfc-6961)). TLS 1.3
carries per-certificate staples in CertificateEntry, including client
authentication when requested. With the policy enabled, the client offers the
RFC 6962 SCT extension. SCTs from certificates, authenticated OCSP responses,
and negotiated TLS extensions are verified against configured log keys.
Version 2 SCTs (RFC 9162) are not fed into this evaluation or CRLite; they
have their own policy, `browntls::transparency` through the facade (see
[CT 2.0 in TLS](#ct-20-in-tls)).

CRLite reads Mozilla Clubcard V3 and V4 filters. The application authenticates
the source and supplies the full filter, ordered deltas, expiry, generation,
and CT log keys as a unit. A verified timestamp in a covered log interval
allows lookup by the issuer's SPKI hash and certificate serial. Missing
coverage, missing enrollment, and expired data provide no good result. A
snapshot can be atomically replaced through `SharedRevocationData` with
`std`. The application owns distribution, rollback protection across
process restarts, and publisher authentication.

Live OCSP is independently opt-in. Buffered, unbuffered, and QUIC
connections expose `pending_revocation` and `resolve_peer_revocation`.
They verify the path and the peer's proof of possession before requesting
network evidence. The driver supplies DER or reports unavailability and
the verifier makes the authentication decision. The blocking DTLS
adapters pass queries to the application the same way
([DTLS](#dtls-13-rfc-9147)). Drivers must authorize
responder destinations for the verified issuer and refresh their status
cache within signed validity. `browntls-tokio` can drive this step with an
application-provided transport, for its streams and its DTLS adapters.
`ServerStapleResolver` validates and atomically installs server leaf staples
and withholds expired responses.

Revocation-enabled certificate authentication uses a full handshake each
time. Revocation-aware post-handshake authentication exposes the new
identity only after the response and Finished verify. Pending checks and
outstanding revocation-aware authentication block kernel handoff. See
[browntls-tokio](../crates/browntls-tokio/README.md) for application
integration.

### Certificate Transparency 2.0 (RFC 9162)

`browntls_pki::transparency` holds the TLS-independent part of CT 2.0, beside
the RFC 6962 code in `browntls_pki::sct`. Like the rest of `browntls-pki` it
needs only `alloc` and contains no cryptography: SHA-256 and signature
verification are passed in. `browntls-core` negotiates the TLS extension
(`transparency_info`, type 52) on top of it; see
[CT 2.0 in TLS](#ct-20-in-tls) below. Through the facade the TLS side is
`browntls::transparency` and the PKI module `browntls::pki_types::transparency`.

It serves three callers:

- A TLS client creates a `CtV2Verifier` from a `CtV2Policy` (trusted logs,
  optionally trusted tree heads, budgets), the end-entity certificate and the
  issuer's SPKI. It hands over the `TransItemList` of each delivery
  mechanism: `verify_embedded` (certificate extension 1.3.101.75),
  `verify_ocsp_response` (the list `SingleResponse::transparency_info` and
  `VerifiedOcspStatus::transparency_info` return) and
  `verify_tls_extension`. Each call returns a `CtV2Report` of counters;
  `verified` lists the SCTs whose signatures verified with their source and,
  when found, their inclusion evidence. An OCSP response whose single
  response repeats the Transparency Information extension, or holds one
  that is not an `OCTET STRING`, does not parse (as for the RFC 6962 SCT
  list), so it is not usable revocation evidence either.
- A server or submitter parses and encodes lists and items (`TransItemList`,
  `TransItem`) and checks `has_sct` before sending a list (§6.4).
- An auditor verifies tree heads, inclusion proofs and consistency proofs
  standalone through `CtV2Log` and the `merkle` module.

An SCT is accepted when its log is configured, its timestamp lies in the log's
window and no later than the verification time (plus a configurable tolerance),
its extensions are ordered (§4.8) and the log's signature over the `TransItem`
of the reconstructed entry verifies. The entry binds the timestamp, the issuer
key hash and the certificate; for a precertificate the TBSCertificate is rebuilt
without the 1.3.101.75 extension and the RFC 6962 SCT list extension (§8.1.2).
Signatures are ECDSA P-256 with SHA-256 or Ed25519, derived from the log's key.

Inclusion evidence is recorded for a verified SCT when an inclusion proof of the
same log verifies its leaf against a tree head of the proof's tree size with a
timestamp not older than the SCT. The tree head comes from the application
(`trusted_tree_heads`) or from any delivered list, and its signature is verified
only when a proof needs it. The proof, the tree head and the SCT may arrive
through different mechanisms. The tree size is bound only by the signed tree
head: a path of the same shape verifies for other sizes, so evidence is never
recorded without a verified or trusted head. Consistency proofs in lists are
counted as ignored by the verifier; checking them needs two tree heads the
auditor holds.

Merkle verification follows the algorithms of §2.1.3.2 and §2.1.4.2 step by
step. Paths longer than 64 (inclusion) or 65 (consistency) nodes are
rejected before any hashing. The verifier bounds the list length, item count,
extension and signature lengths, signature verifications and hash
operations per instance (`CtV2Options`); exceeding a budget is an error, not
a silent truncation.

§6.3 defines `TransItemList` as non-empty while §6.5 lets a server send an
empty list in the TLS extension. `verify_tls_extension` accepts an empty
extension body or an empty list; the strict parser, the certificate
extension and the OCSP extension reject an empty list.

The PKI tests check the public verifier and auditor APIs against
[Python and OpenSSL fixtures][ct-independent], including both log signature
algorithms and proofs from an independently constructed tree. The fixtures
cover certificates and the CT list extracted from OCSP. Public CT 2.0 log
interoperability, the HTTP API of §5, log operation, monitoring, and the
final STH log parameter (§4.1) remain outside this evidence.

[ct-independent]: ../crates/browntls-pki/tests/data/ct_v2_independent/README.md

#### CT 2.0 in TLS

`browntls_core::transparency` holds the configuration types; the protocol
work is in the handshake and in the WebPKI server verifier (§6.5, §8.1).

- Server: `CertifiedKey::set_transparency_info` installs an encoded
  `TransItemList`, refusing one that does not parse, has no SCT (§6.4) or
  exceeds 65535 octets. The list is sent only when the ClientHello offered
  the extension and the certificate is X.509 (not a raw public key): in the
  TLS 1.2 ServerHello, or on the end entity's TLS 1.3 CertificateEntry.
  A resumed handshake carries none (§6.5).
- Client offer: an empty extension in the ClientHello when
  `ServerCertVerifier::requests_transparency_info` says so (the WebPKI
  verifier does when it has a CT 2.0 policy) or when
  `ClientConfig::request_transparency_info` is set, and never with a
  verifier that requires raw public keys. Whether a server's extension
  was solicited is decided by the ClientHello actually sent. A verifier
  that wraps a CT-enabled WebPKI verifier forwards
  `requests_transparency_info` and `verify_server_cert_with_context`.
  The connection records `transparency_info` and `status_request` from the
  effective ClientHello. A missing offer or lost context returns
  `CertificateError::TransparencyOfferRequired` (`certificate_unknown`)
  before evaluation, as required by §8.1.6.
- Client policy: `ServerCertVerifierBuilder::with_certificate_transparency`
  takes `CtV2Requirements` (trusted logs as `CtV2LogConfig`, trusted tree
  heads, `min_verified_scts`, `min_distinct_logs`, `require_inclusion`,
  `CtV2Options` budgets and the SHA-256 of `RevocationDigests`); `build`
  checks every log key and refuses two logs sharing an ID or a key, the key
  compared in a normalised form (complete `SubjectPublicKeyInfo` or its
  contents, compressed or uncompressed point): an SCT's signature does not
  cover its log ID, so one SCT could otherwise count for two logs. For the
  same reason distinct logs are counted by key. Every SCT signs the hash
  of the end entity's issuer key (§4.7): the first intermediate of the
  validated path, or its trust anchor. Without a revocation policy that
  path is the one the verifier validated; a revocation policy may leave
  several candidate paths to a live query, so the verifier then validates
  the path once more, without revocation, to learn the issuer. It runs
  `CtV2Verifier` over three sources: the certificate's Transparency
  Information extension, the list in a stapled OCSP response
  (only when that response authenticates against the issuer) and the TLS
  extension. Too few SCTs or logs fail with
  `CertificateError::InsufficientTransparency` (`certificate_unknown`); an
  evidence error such as an exceeded budget with
  `InvalidTransparencyEvidence` (`bad_certificate`). Direct callers
  evaluate local evidence with `verify_server_cert_with_context` and
  `ServerCertVerificationContext::LocalEvidence`. Context-free methods
  return `TransparencyOfferRequired` when the verifier has a CT policy.
- What a connection reports: `peer_transparency_info` (the extension body,
  unverified, also without a policy) and `peer_transparency_status`
  (`TransparencyStatus` counts) on `ClientConnection`,
  `UnbufferedClientConnection`, `dtls::ClientConnection` and
  `quic::ClientConnection`. A custom verifier receives the body in
  `CertificateEvidence::transparency_info` and reports a status through
  `ServerCertVerifier::verify_server_cert_with_context`.
- Peer errors: a list that does not parse is `decode_error` in the codec (an
  empty body and an empty list are accepted, §6.5), as is a non-empty body
  in the ClientHello; an extension the client did not offer is
  `unsupported_extension`; one in a resuming TLS 1.2 ServerHello is
  `illegal_parameter` (§8.1.1). In TLS 1.3 only the end entity's entry is
  read; the extension on another entry is ignored.
- Resumption: the certificate is not evaluated again, so a resumed
  connection reports neither items nor a status; the policy held when the
  session was established.
- Client certificates: RFC 9162 defines no CT for them. The extension is
  never requested in a CertificateRequest, and a client Certificate that
  carries it is refused as unsolicited.

Interactions with other features:

- Encrypted Client Hello: the outer ClientHello carries the offer like the
  inner one. When ECH is accepted the policy applies to the hidden name's
  certificate. When it is rejected the policy also applies to the public
  name's certificate that authenticates the rejection, so a client-facing
  server without CT 2.0 evidence makes the client fail with
  `InsufficientTransparency` rather than return its retry configurations:
  they are authenticated by that certificate, and CT is what would reveal
  a mis-issued one.
- QUIC-TLS and DTLS tests check certificate authentication with both
  offers and refusal when the CT offer is absent. DTLS tests include the
  address-bound cookie retry in both versions.
- Early data is sent only on resumption or with an external PSK, before
  any server certificate arrives. A resumption evaluates no certificate;
  an RFC 9973 handshake (certificate with an external PSK) evaluates the
  certificate like a full handshake, after the 0-RTT data was sent.
- Delegated credentials (RFC 9345): the policy covers the end-entity
  certificate that signs the credential; the credential is not logged.
- `Acceptor`, `UnbufferedAcceptor` and the Tokio `LazyConfigAcceptor`: the
  configuration chosen after the ClientHello supplies the list through
  its certificate resolver, and the offer is read from that ClientHello.
- Exported authenticators (RFC 9261) use the `ExportedAuthenticator`
  verification context with live revocation disabled. An entry carrying
  `transparency_info` is refused as unsolicited. Under a CT 2.0 policy an
  authenticator therefore passes only with SCTs embedded in its certificate.

The TLS tests run browntls against itself on both providers through
buffered and unbuffered core and Tokio connections, including the lazy
acceptor. A blocking Linux kTLS test checks the userspace CT decision
before handoff and authenticated data exchange after handoff.

## Crypto provider mount point

`browntls_core::crypto` defines the provider interface, modelled on rustls 0.23
so that existing provider designs map onto it:

- `CryptoProvider`: cipher suites, key-exchange groups, signature
  verification algorithms, secure random source and private-key loader. A
  process default can be installed; configurations can also be built with an
  explicit provider.
- Traits for each capability: hashing, HMAC, HKDF (TLS 1.3), PRF (TLS 1.2),
  record protection (`Tls13AeadAlgorithm`, `Tls12AeadAlgorithm`,
  `Tls12BlockCipherAlgorithm`, `MessageEncrypter`, `MessageDecrypter`), key
  exchange (`SupportedKxGroup`,
  `ActiveKeyExchange`, including hybrid post-quantum groups), signing
  (`SigningKey`, `Signer`), randomness and key loading, plus hooks that export
  traffic secrets for kernel TLS offload.

Extracted secrets (`ExtractedSecrets`) are in the form Linux kernel TLS takes.
TLS 1.2 AES-GCM gives record `seq` the explicit nonce `seed + seq` (modulo
2^64, the seed coming from the key block), and the extracted IV carries the
explicit nonce of the next record: the kernel counts up from the value it is
given, so it continues the library's sequence exactly. TLS 1.3 and
ChaCha20-Poly1305 nonces are the IV XORed with the sequence number on both
sides.

Providers shipped in the `browntls-core` crate:

| Provider | Feature | Backing |
|---|---|---|
| `crypto::native` | `native` (default) | `browntls-crypto` |
| `crypto::rustcrypto` | `rustcrypto` | RustCrypto crates |

A provider is plain data (static trait objects), so applications can build a
mixed provider, for example native AEADs with RustCrypto signatures, or supply
their own implementation of any trait;
`crates/browntls-core/tests/native_mixed.rs` shows the pattern. When exactly one
provider feature is enabled it becomes the implicit default; with both enabled,
the application installs one explicitly.

### Algorithm tiers (native provider)

The defaults are small: TLS 1.3 alone (`DEFAULT_VERSIONS`), its three AEAD
suites `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` and
`TLS_AES_128_GCM_SHA256` (`DEFAULT_CIPHER_SUITES`, in that preference
order) and the
X25519MLKEM768 group alone (`DEFAULT_KX_GROUPS`, RFC 10024). They apply to
TLS, DTLS (DTLS 1.3 alone) and QUIC, with or without client certificates.
Every other version, suite and group is opt-in (see
[Default versions, suites and groups](#default-versions-suites-and-groups)).

Everything RFC 9846 §9.1 makes mandatory or recommended is preferred. The
remaining TLS 1.3 algorithms that RFC 9846 defines form a non-preferred tier:
they come after every other entry of each preference list, so they are only
negotiated when a peer shares nothing earlier.

| Kind | Default | Preferred (opt-in order) | Non-preferred tier (opt-in) | `ALL_*` lists only |
|---|---|---|---|---|
| TLS 1.3 suites | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | AES-128-CCM, then AES-128-CCM-8 (64-bit tag; no kernel TLS export) | |
| TLS 1.2 suites | none (TLS 1.2 is not enabled) | ECDHE with AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305 (ECDSA and RSA) | ECDHE AES-CBC: AES-256-CBC-SHA384, AES-128-CBC-SHA256, then AES-256-CBC-SHA, AES-128-CBC-SHA (ECDSA and RSA; RFC 5289, RFC 8422); Encrypt-then-MAC only by default; no kernel TLS export | |
| Groups | X25519MLKEM768 | X25519MLKEM768, X25519, P-256, P-384 (`COMPAT_KX_GROUPS`) | X448, then FFDHE2048, FFDHE3072, FFDHE4096 (TLS 1.3 only, RFC 10015 §3; `COMPAT_KX_GROUPS`) | FFDHE6144, FFDHE8192 (server cost 10 to 20 ms per handshake); the NIST hybrids, the pure ML-KEM groups (MLKEM768, MLKEM1024, MLKEM512; see [below](#pure-ml-kem-key-agreement-opt-in)) and P-521 |
| Signature schemes | the preferred and non-preferred schemes, then `mldsa44`, `mldsa65`, `mldsa87` (TLS 1.3 only: `SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, see [below](#ml-dsa-tls-13-authentication-default)) | ECDSA, Ed25519, RSA-PSS (rsae), RSA PKCS #1 v1.5 | Ed448, then `rsa_pss_pss_sha512/384/256` (RSASSA-PSS public keys) | `rsa_pkcs1_sha512/384/256_legacy` after every default scheme (a TLS 1.3 client's `CertificateVerify` only: `SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`, see [below](#legacy-rsa-client-authentication-in-tls-13-rfc-9963-opt-in)) |
| Certificate and CRL signatures | the algorithms of the signature schemes above, ML-DSA-44, -65 and -87 included (`ALL_VERIFICATION_ALGS_WITH_ML_DSA`, see [below](#ml-dsa-certificate-verification-native-provider)), then the 18 composite ML-DSA and 24 SLH-DSA algorithms, which have no TLS signature scheme (`DEFAULT_VERIFICATION_ALGS`, see [below](#slh-dsa-and-composite-ml-dsa-certificate-verification-native-provider); the RustCrypto provider has 17 composites, without Ed448) | | | |

A browntls server applies the same ranking whatever the client's order:
within each tier it follows the client's order of suites (or its own with
`ignore_client_order`) and its own order of groups (the first of its groups
the client sent a key share for, otherwise the first both support), but it
picks a non-preferred suite or group only when
no preferred one is mutually supported, and it answers a key share for a
non-preferred group with a HelloRetryRequest when a preferred group is
available (`CipherSuite::is_non_preferred`, `NamedGroup::is_non_preferred`).
With AES-128-CCM-8, a server that rejects 0-RTT fails the handshake once 2^7
records have failed authentication under the client handshake key (RFC 9147
Appendix B.3), including the client's own early-data records.

The RustCrypto provider does not implement the non-preferred tier. Its
defaults are the same three suites and X25519MLKEM768, and its
`COMPAT_KX_GROUPS` holds X25519MLKEM768, X25519, P-256 and P-384.

### Default versions, suites and groups

`DEFAULT_VERSIONS` is `&[&TLS13]`, and each provider's `default_provider()`
takes `DEFAULT_CIPHER_SUITES` (the three TLS 1.3 AEAD suites above) and
`DEFAULT_KX_GROUPS` (X25519MLKEM768 alone). The `tls12` feature only
decides whether TLS 1.2 can be enabled, and the `prefer-post-quantum`
feature no longer changes any list (it is kept so that existing feature
lists build). The signature schemes and certificate algorithms are those
of the table above, ML-DSA included (TLS 1.3 handshake signatures under
`draft-ietf-tls-mldsa-06`, approved by the IESG but not yet an RFC, and
RFC 9881 certificates; see
[ML-DSA TLS 1.3 authentication](#ml-dsa-tls-13-authentication-default)),
and composite ML-DSA (RFC 10073) and SLH-DSA (RFC 9909) for certificates,
CRLs and OCSP responses only (see
[SLH-DSA and composite ML-DSA certificate verification][pq-verification];
the RustCrypto provider has no Ed448 composite).

The defaults hold for every API: buffered and unbuffered connections,
`server::Acceptor`, QUIC, DTLS (whose `dtls::Versions` default is DTLS 1.3
alone, and a configuration without TLS 1.2 never speaks DTLS 1.2), the
Tokio streams and the kernel TLS handoff. Client authentication uses the
same configuration and adds nothing of its own.

With the defaults:

- A client sends one key share, for X25519MLKEM768 (1216 bytes), and lists
  that group alone in `supported_groups`. A server without it answers with
  an alert (usually `handshake_failure`).
- A server answers a ClientHello that does not list X25519MLKEM768 with
  `PeerIncompatible::NoKxGroupsInCommon` and a `handshake_failure` alert,
  and a ClientHello that lists it without a key share with a
  HelloRetryRequest for it.
- A DTLS 1.3 client whose hybrid share does not fit the datagram budget
  offers the group with an empty key share list and sends the share after
  the HelloRetryRequest, in a ClientHello fragmented across datagrams (see
  [below](#post-quantum-hybrid-key-agreement-rfc-10024)).
- Nothing of TLS 1.2 is offered or accepted (see
  [Protocol version policy](#protocol-version-policy-rfc-9852-rfc-9851)).

An application that must reach peers without X25519MLKEM768 or TLS 1.3
opts in on the provider and the builder:

```rust
use browntls::crypto::native;
use browntls::{ALL_VERSIONS, ClientConfig};

let mut provider = native::default_provider();
// Earlier defaults: X25519MLKEM768 first, then the classical groups.
provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
// Only with TLS 1.2: every certificate suite.
provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
let client = ClientConfig::builder_with_provider(provider.into())
    .with_protocol_versions(ALL_VERSIONS)?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

TLS 1.2 needs both opt-ins: with TLS 1.2 suites but X25519MLKEM768 alone
(a TLS 1.3 group), a configuration builds, offers TLS 1.2, and fails every
TLS 1.2 handshake for want of a common group.

### ML-DSA certificate verification (native provider)

`crypto::native::verify` has ML-DSA verification algorithms (`ML_DSA_44`,
`ML_DSA_65`, `ML_DSA_87`, type `MlDsaVerify`) over `browntls_crypto::mldsa`:
pure ML-DSA with the empty context (RFC 9881 §3), the public key being the
FIPS 204 encoding in the `subjectPublicKey` BIT STRING, and both identifiers
the RFC 9881 `id-ml-dsa-*` identifier with absent parameters, matched byte
for byte. A key or signature of the wrong length, and every other failure,
is an invalid signature; verification does not allocate.

They are in the defaults: `default_provider()` verifies with
`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, whose `all` list is
`DEFAULT_VERIFICATION_ALGS`: `ALL_VERIFICATION_ALGS_WITH_ML_DSA` (the
classical `ALL_VERIFICATION_ALGS`, computed at compile time, followed by
`ML_DSA_VERIFICATION_ALGS`) followed by the composite ML-DSA and SLH-DSA
algorithms ([below][pq-verification]). The table also enables TLS 1.3
authentication with ML-DSA keys
([ML-DSA TLS 1.3 authentication][ml-dsa-tls13]). Two other tables have the
classical TLS scheme mapping, `VERIFICATION_ALG_MAPPING`, and so name no
ML-DSA scheme: `SUPPORTED_SIG_ALGS`, which turns ML-DSA off altogether (an
ML-DSA-signed certificate or CRL is then rejected as an unsupported
signature algorithm, alert `bad_certificate` from a TLS 1.3 client, since
the failing signature is inside the chain) together with composite ML-DSA
and SLH-DSA, and `SUPPORTED_SIG_ALGS_WITH_ML_DSA`, whose `all` list is
`ALL_VERIFICATION_ALGS_WITH_ML_DSA` (without composite ML-DSA and
SLH-DSA), for ML-DSA X.509 validation alone. Set as a
provider's `signature_verification_algorithms`, a table with that `all`
list makes ML-DSA signatures verify wherever the library verifies with the
`all` list: certificate paths in
`WebPkiServerVerifier` and `WebPkiClientVerifier` (with or without a
revocation policy), the CRLs checked in them, OCSP response and delegated
responder signatures (stapled responses under a `RevocationPolicy` and the
initial staple of `ServerStapleResolver`, both tested; responses that
resolver installs later, live-fetched responses and those read for the
Certificate Transparency 2.0 requirements use the same list but are not
tested with ML-DSA) and the server chain `ServerStapleResolver`
validates. Certificate Transparency logs cannot have ML-DSA keys (version 1
SCTs name no ML-DSA algorithm, version 2 logs are P-256 or Ed25519).

ML-DSA has a cost per signature: one ML-DSA verification took about 73,
113 and 180 µs for ML-DSA-44, -65 and -87 in a measurement on one x86-64
machine (on the order of 0.1 ms), and path building stays bounded by the
existing budget of 100 signature checks per validation
(`crates/browntls-pki/src/path.rs`).

With `SUPPORTED_SIG_ALGS_WITH_ML_DSA` the TLS side is that of the
classical table. The `signature_algorithms` lists a browntls peer sends
come from the verifier's scheme mapping, which here has no ML-DSA scheme,
so they are those of `SUPPORTED_SIG_ALGS`, and a `CertificateVerify` or
`ServerKeyExchange` signed with an ML-DSA scheme is refused as
unadvertised. Nothing on the wire tells a peer that ML-DSA chains are
accepted. The table is for X.509 validation through the verifiers and
`browntls_pki`: chains with ML-DSA certificates anywhere validate, including
an ML-DSA end entity certificate, but only a classical end entity key can
then authenticate a TLS handshake. The RFC 9881 §5 key usage rules for
ML-DSA keys are enforced by `browntls-pki` whatever the table; a
violation is reported as `CertificateError::Other` (alert
`certificate_unknown`), like other key usage failures. The RustCrypto
provider has the same tables and defaults, described below.

Whichever verifier or algorithm table names the ML-DSA signature
schemes (`mldsa44`, `mldsa65`, `mldsa87`; `draft-ietf-tls-mldsa-06`
specifies them for TLS 1.3 `CertificateVerify` and certificate signatures),
the library uses them for handshake signatures in TLS 1.3 only
(`SignatureScheme::is_ml_dsa`, crate-private, which goes by the code point).
A TLS 1.2 handshake does not list them in a CertificateRequest or pass them
to a certificate resolver or key (a TLS 1.2 ClientHello that names no other
scheme fails with `handshake_failure`), and both sides refuse them in
`ServerKeyExchange` and `CertificateVerify` whatever the cipher suite and
the verifier say (`verify_tls12_signature` and
`verify_tls12_signature_with_raw_key` also reject them before looking at
the table). A key whose signer names one of them in a TLS 1.2 handshake,
against the list it was given, fails the handshake with `internal_error`.
A ClientHello that does not offer TLS 1.3 leaves them out of
`signature_algorithms`. Delegated credentials (RFC 9345) are not issued,
loaded or accepted with an ML-DSA credential key or delegation signature,
and exported authenticators (RFC 9261) do not request, offer or accept the
schemes: no specification defines ML-DSA for either, so the combinations
are not enabled by assumption. All of this is about handshake signatures
and what `signature_algorithms` says. Certificate path signatures are
verified with the table's `all` list in every protocol version, so a chain
with ML-DSA-signed certificates and a classical end entity also validates
in TLS 1.2 with the default table.
`crates/browntls-core/tests/mldsa_tls13_only_rules.rs` checks these rules
with test doubles (verifiers, keys and cipher suites that name the schemes)
and with rewritten handshake messages.

`crates/browntls-core/tests/native_mldsa.rs` checks the algorithms against
the RustCrypto `ml-dsa` crate (signatures of each verified by the other, and
identical deterministic signatures), the RFC 9881 Appendix C certificates,
paths, CRLs, stapled OCSP responses and TLS 1.3 handshakes with both tables.

### SLH-DSA and composite ML-DSA certificate verification (native provider)

`crypto::native::verify` has the 24 SLH-DSA verification algorithms of
RFC 9909 (type `SlhDsaVerify`: `SLH_DSA_SHA2_128S` to `SLH_DSA_SHAKE_256F`
for pure SLH-DSA, `HASH_SLH_DSA_SHA2_128S_SHA256` to
`HASH_SLH_DSA_SHAKE_256F_SHAKE256` for HashSLH-DSA with the pre-hash
RFC 9909 assigns to the set) over `browntls_crypto::slhdsa`, and the 18
composite ML-DSA algorithms of RFC 10073 (type `CompositeMlDsaVerify`:
`MLDSA44_RSA2048_PSS_SHA256` to `MLDSA87_ECDSA_P521_SHA512`) over
`browntls_crypto::composite_mldsa`. Each verifies with the empty context
over the signed `tbs`, takes the raw key of the `subjectPublicKey` BIT
STRING (`PK.seed || PK.root`; the concatenated ML-DSA and traditional
keys) and declares one identifier for key and signature, so exact matching
keeps pure and HashSLH-DSA apart (RFC 9909 §8) and a composite key to its
own composite. A composite signature verifies only when both components
do. A key or signature of the wrong length, a component that does not
decode, and every other failure, is an invalid signature; nothing panics.
SLH-DSA verification does not allocate; composite verification copies the
key and the message representative to the heap.

They are on by default in the native provider, for certificate, CRL and
OCSP signatures only. `COMPOSITE_ML_DSA_VERIFICATION_ALGS` and
`SLH_DSA_VERIFICATION_ALGS` list them; `DEFAULT_VERIFICATION_ALGS`, the
`all` list of `SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13` (and so of
`default_provider()`) and of `SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`, is
`ALL_VERIFICATION_ALGS_WITH_ML_DSA` followed by the composite and then the
SLH-DSA algorithms, computed at compile time. They therefore verify
wherever the ML-DSA section above says the `all` list applies: the default
`WebPkiServerVerifier` and `WebPkiClientVerifier` (built with
`builder_with_provider`, or `builder` with the process default provider),
their CRLs, stapled OCSP responses and delegated responder certificates,
and `ServerStapleResolver`. This changes the default table and the
RFC 9963 opt-in table, whose `all` list was
`ALL_VERIFICATION_ALGS_WITH_ML_DSA`. `SUPPORTED_SIG_ALGS` turns them off
together with ML-DSA; `SUPPORTED_SIG_ALGS_WITH_ML_DSA` keeps ML-DSA
certificate paths and leaves them out. To keep ML-DSA in TLS 1.3 and in
certificates without them, set the provider's table to
`WebPkiSupportedAlgorithms { all: ALL_VERIFICATION_ALGS_WITH_ML_DSA,
mapping: VERIFICATION_ALG_MAPPING_WITH_ML_DSA }`, the default table
before this change.

No standardised TLS signature scheme exists for either family and none is added:
the TLS scheme mappings are unchanged, so nothing on the wire (ClientHello,
CertificateRequest) tells a peer that such chains are accepted. A CA,
intermediate, CRL issuer or OCSP responder may hold such a key; an end
entity certificate with one validates as a path but cannot authenticate a
handshake, because no scheme maps to its key's algorithm. The default key
loader (`KEY_PROVIDER_WITH_ML_DSA`) refuses an SLH-DSA or composite PKCS #8
private key with an error that says no TLS signature scheme is defined for
it. The RFC 9909 §6 and RFC 10073 §5.2 key usage rules are enforced by
`browntls-pki` whatever the table.

SLH-DSA chains are limited by the size of a TLS handshake message:
`browntls-core` refuses a received handshake message over 65535 octets,
the `Certificate` message included, with
`InvalidMessage(HandshakePayloadTooLarge)`. SLH-DSA signatures are 7856 to
49856 octets long, so a chain whose signatures add up to more than about
64,000 octets cannot be sent to a browntls peer: two "192f" or "256f"
signatures, or "256f" with "128f" or "192s". A "128f" root over a "256f"
intermediate, for instance, makes a served chain of about 67,500 octets
that the client refuses. See the SLH-DSA X.509 identifiers row of the
[Roadmap](Roadmap.md#new-rfc-capabilities-by-standing).

Verification costs more than ML-DSA: in one measurement (release build,
one core of a 2.3 GHz Xeon with SHA-NI and AVX-512, a 1000-byte message,
with other builds running on the machine) one SLH-DSA verification took
0.14 to 0.42 ms for the `s` sets and 0.37 to 0.83 ms for the `f` sets, and
one composite verification 0.09 to 0.25 ms with RSA or Ed25519, 0.15 to
0.66 ms with ECDSA and 0.33 ms with Ed448. The cost depends on the
hardware: without the four-way Keccak backends, a SHAKE-256f verification
takes up to about 2.4 ms, so the 100 signature checks path building
allows per validation cost about 0.24 s. Several things bound what a
hostile peer can force. Signatures are checked from the trust anchor
down, stopping at the first failure, so a peer forces an SLH-DSA
verification only with a trusted key: an SLH-DSA anchor, or an SLH-DSA key
in a certificate that already verified under a trusted anchor. A signature
of the wrong length is refused before any SLH-DSA hashing. The 65535-octet
handshake message limit caps the number of SLH-DSA-signed certificates a
peer can send at a handful. Each stapled OCSP response is verified with a
budget of its own.

`crates/browntls-core/tests/native_slhdsa_composite.rs` checks the RFC 10073
Appendix E certificates and signatures (`s` verifies, `sWithContext` does
not) and the RFC 9909 Appendix C.3 certificate through the default
provider, paths with SLH-DSA (every `f` set, pure and HashSLH-DSA, and two
`s` sets) and composite roots and intermediates for servers and clients,
CRLs, stapled OCSP responses and `ServerStapleResolver`, TLS 1.3 handshakes
(server and client authentication), the off switches, pure and HashSLH-DSA
confusion, relabelled and stripped composite signatures and corrupted
signatures.

Interoperability with another implementation. OpenSSL 3.5 and later
implement pure SLH-DSA at all twelve sets, with the RFC 9909 key and
X.509 encodings, but no HashSLH-DSA (OpenSSL's object table names the
HashSLH-DSA identifiers, its providers implement none). The `slhdsa` and
`slhdsa_tls` modules of `crates/browntls-core/tests/openssl_interop.rs`
and `crates/browntls/tests/cli/slh_dsa_openssl.rs` check against it:

* keys and signatures at every set: browntls loads the PKCS #8 keys
  `openssl genpkey` writes and re-encodes them byte for byte, the public
  keys and a deterministic signature with a context string are identical
  in both, each verifies the other's hedged signatures, and OpenSSL loads
  the keys browntls generates;
* certificates: OpenSSL SLH-DSA roots and intermediates (SHA2 and SHAKE,
  `s` and `f`) over ECDSA and ML-DSA end entities validate in the default
  server and client verifiers of both providers and fail with the
  classical table or a corrupted signature; `openssl verify` accepts
  certificates browntls signs at every set (and with a key OpenSSL
  generated) and rejects a corrupted one; `openssl req -verify` accepts
  browntls requests, and OpenSSL issues certificates for them that
  browntls validates;
* TLS 1.3 with `openssl s_server` and `openssl s_client`, with and without
  client authentication, over P-256 and ML-DSA end entities an SLH-DSA CA
  issued. OpenSSL sends the root too when it was given `-CAfile`; with
  "192f" or "256f" roots that `Certificate` message exceeds the 65535-octet
  limit above and browntls refuses it, so the cases use smaller sets.

The cases are skipped without an OpenSSL that lists SLH-DSA, and fail with
`BROWNTLS_OPENSSL_INTEROP=require` when a 3.5 or later binary does not.
The CI test jobs run them with the OpenSSL 3.5 of their Ubuntu 26.04
runners; they also passed with OpenSSL 3.5.5 (Ubuntu 26.04) and with a
local build of OpenSSL 4.1.1, which additionally lists `slhdsa_*` TLS 1.3
signature schemes that browntls does not implement.

No OpenSSL release up to 4.1.1, nor the master branch as of December
2026, implements RFC 10073: its object table (`crypto/objects/objects.txt`)
has no `id-alg` arcs 37 to 54 and its providers no composite ML-DSA
algorithm. The composite evidence from outside this project is therefore
the RFC 10073 Appendix E vectors, which `generate_test_vectors.py` of
`lamps-wg/draft-composite-sigs` produced with pyca/cryptography and
dilithium-py (see `crates/browntls-pki/tests/data/README.md`), and a manual
check against Bouncy Castle 1.87, which is not in CI: for each of the 18
algorithms the `browntls` command validated a Bouncy Castle CA and end
entity, rejected the end entity with one flipped signature bit and loaded
the Bouncy Castle private key, and Bouncy Castle verified a `browntls` CA
and end entity and signed, with the `browntls` private key, a message that
verified under the `browntls` CA's public key.

### ML-DSA certificate verification (RustCrypto provider)

`crypto::rustcrypto::verify` has the same three algorithms (`ML_DSA_44`,
`ML_DSA_65`, `ML_DSA_87`, type `MlDsaVerify`) backed by the RustCrypto
`ml-dsa` crate, an optional dependency enabled by the `rustcrypto` feature
(see [Maintenance](Maintenance.md#rustcrypto-ml-dsa-dependency)): pure
ML-DSA with the empty context, the same identifiers matched byte for byte,
the raw FIPS 204 key, and every failure an invalid signature. Unlike the
native algorithms they allocate (the `ml-dsa` crate keeps the expanded
public matrix and the decoded signature on the heap) and need more stack,
because the matrix is built there first: about 64 to 80 KiB for one
ML-DSA-87 verification against under 32 KiB, measured on one x86-64 host.
The tables mirror the
native ones: `ML_DSA_VERIFICATION_ALGS`, `ALL_VERIFICATION_ALGS_WITH_ML_DSA`
(the `all` list of the classical `SUPPORTED_SIG_ALGS`, computed at compile
time with the helper the native tables use, followed by the ML-DSA
algorithms), `SUPPORTED_SIG_ALGS_WITH_ML_DSA` (X.509 only, with the
classical `mapping`) and `SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, which
`default_provider()` uses
([ML-DSA TLS 1.3 authentication][ml-dsa-tls13]); `SUPPORTED_SIG_ALGS`
turns ML-DSA off. Everything said above about where the tables apply
holds for them too. The provider's default `all` list is its
`DEFAULT_VERIFICATION_ALGS`, which adds the composite ML-DSA and SLH-DSA
algorithms (see [the RustCrypto section on them][pq-verification-rc]).

`crates/browntls-core/tests/rustcrypto_mldsa.rs` checks the RustCrypto
algorithms with signatures by `browntls_crypto::mldsa` and by the `ml-dsa`
crate, signatures with a non-empty context, the RFC 9881 Appendix C
certificates, agreement with the native algorithms on valid and mutated
inputs (including malformed hint encodings) for every parameter set, paths
and a TLS 1.3 handshake with an ML-DSA CA chain and an ECDSA end entity,
with the X.509-only table and with ML-DSA turned off.

### SLH-DSA and composite ML-DSA certificate verification (RustCrypto provider)

`crypto::rustcrypto::verify` mirrors the native algorithms of
[the native section][pq-verification], with the same names and types
(`SlhDsaVerify`, `CompositeMlDsaVerify`), over RustCrypto crates enabled by
the `rustcrypto` feature (see
[Maintenance](Maintenance.md#rustcrypto-slh-dsa-and-brainpool-dependencies)):
the 24 SLH-DSA algorithms of RFC 9909 over the `slh-dsa` crate, and 17 of
the 18 composite ML-DSA algorithms of RFC 10073 over `ml-dsa` and the
crates of the traditional components (`rsa`, `p256`, `p384`, `p521`,
`bp256`, `bp384` with `ecdsa`, and `ed25519-dalek`). The provider has no
Ed448, so `id-MLDSA87-Ed448-SHAKE256` has no algorithm there: a
certificate, CRL or OCSP response signed with it, or with such a key, is
refused as signed with an unsupported algorithm, as with the classical
table. Everything else is as in the native provider: the empty context
over the signed `tbs`, raw keys and signatures, one identifier for key and
signature matched byte for byte, both composite components required, and
every failure an invalid signature without a panic.

HashSLH-DSA builds the M′ of FIPS 205 Algorithms 23/25 (`0x01 || 0x00 ||
OID(PH) || PH(M)` with the pre-hash RFC 9909 assigns to the set) itself and
verifies it with the crate's `slh_verify_internal` (Algorithm 20), which
the crate publishes, hidden from its documentation, for known-answer tests:
`slh-dsa` 0.2 has no HashSLH-DSA verification of its own. Pure SLH-DSA uses
the crate's verification with the empty context. Composite verification
builds `M' = Prefix || Label || 0x00 || PH(tbs)` on the stack and checks
the components as strictly as the native provider: an RSA key must be the
one canonical DER `RSAPublicKey` with a modulus of exactly the named size
and an odd exponent from 3 to `2^33 - 1`, and its signature as long as the
modulus; an ECDSA key the uncompressed point of the named curve (exact
length, leading `0x04`, on the curve) with a DER signature; an Ed25519 key
the canonical encoding of a point not of small order, with a cofactorless
check and `S < L`. The tests compare the provider's table of labels,
identifiers and components with `browntls_crypto::composite_mldsa`'s.

The lists and defaults mirror the native ones:
`COMPOSITE_ML_DSA_VERIFICATION_ALGS` and `SLH_DSA_VERIFICATION_ALGS` list
them, and `DEFAULT_VERIFICATION_ALGS` (the native list without Ed448) is
the `all` list of `SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, and so of
`default_provider()`, and of `SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`.
`SUPPORTED_SIG_ALGS` turns them off and `SUPPORTED_SIG_ALGS_WITH_ML_DSA`
leaves them out; as in the native provider, the provider's
`ALL_VERIFICATION_ALGS_WITH_ML_DSA` with its
`VERIFICATION_ALG_MAPPING_WITH_ML_DSA` keeps ML-DSA in TLS 1.3 and in
certificates without them (the default table before this change). No TLS
signature scheme is added, and `KEY_PROVIDER_WITH_ML_DSA` refuses an
SLH-DSA or composite PKCS #8 private key (Ed448 included) with the native
provider's error. The 65535-octet handshake message limit of the native
section applies to chains verified by this provider too.

Verification is slower than with the native provider, most of all for
the SHAKE sets, for which the native implementation computes four SHAKE
states at once.
In one measurement (release build, one core of a 2.3 GHz Xeon with SHA-NI
and AVX-512, a 1000-byte message, with other builds running on the
machine) one SLH-DSA verification took 0.16 to 0.80 ms for the SHA2 sets
(native 0.13 to 0.74 ms) and 0.65 to 3.7 ms for the SHAKE sets (native
0.19 to 0.98 ms), and one composite verification 0.16 to 0.48 ms with RSA
or Ed25519 (native 0.10 to 0.26 ms) and 0.25 to 0.90 ms with ECDSA (native
0.11 to 0.51 ms). The cost depends on the hardware; at the measured
3.7 ms for the slowest set, the 100 signature checks path building allows
per validation cost about 0.4 s with this provider. The bounds of the
native section hold here too: signatures are checked from the trust
anchor down, so a peer forces an SLH-DSA verification only with a trusted
SLH-DSA key; a signature of the wrong length is refused before any
SLH-DSA hashing (the crate accepts only signatures of the set's length);
the 65535-octet handshake message limit caps the number of
SLH-DSA-signed certificates a peer can send; and each stapled OCSP
response has a budget of its own.

`crates/browntls-core/tests/rustcrypto_slhdsa_composite.rs` checks the
RFC 10073 Appendix E vectors (the 17 supported composites verify, the
Ed448 one is unsupported) and the RFC 9909 Appendix C.3 certificate
through the RustCrypto defaults, paths with SLH-DSA and composite roots and
intermediates, the CRL and OCSP cases of the native test, TLS 1.3
handshakes between the two providers with such chains, and the key loader
refusals. Its differential tests verify with both providers signatures of
`browntls_crypto` for all 24 SLH-DSA and 18 composite algorithms, of the
`slh-dsa` crate for the twelve fast SLH-DSA algorithms, and of the
RustCrypto signing crates for the 17 composites (with the Appendix E
private keys), together with damaged copies of each. The `pki_api` fuzz
target's `pq` operation also runs over the RustCrypto lists and checks
that each composite and SLH-DSA algorithm agrees with the native one.

### ML-DSA TLS 1.3 authentication (default)

TLS 1.3 authentication with ML-DSA keys follows `draft-ietf-tls-mldsa-06`
("Use of ML-DSA in TLS 1.3"), pinned at that revision: an Internet-Draft,
not a published RFC, whose code points `mldsa44` (0x0904), `mldsa65`
(0x0905) and `mldsa87` (0x0906) are registered with "Recommended: N". A
`CertificateVerify` under one of these schemes is pure ML-DSA (FIPS 204
ML-DSA.Sign and ML-DSA.Verify) over the RFC 9846 §4.5.2 content with the
empty FIPS 204 context string, and the end-entity key must be the ML-DSA
key of the same parameter set (§3.2 of the draft). The support is on by
default, in TLS, DTLS 1.3 and QUIC and for client authentication alike,
although the draft is not yet published: it was approved by the IESG and
was still in the RFC Editor queue in December 2026. A later revision or
the published RFC may change the behaviour; the items below are the only
entry points, so an application that turns ML-DSA off depends on nothing
in the draft.

`default_provider()` sets two independent fields, here for the native
provider:

- `native::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13` as
  `signature_verification_algorithms`. Its `all` list is
  `DEFAULT_VERIFICATION_ALGS` (as for certificate paths above; the
  RustCrypto table's is that provider's list, without Ed448) and
  its `mapping` is `VERIFICATION_ALG_MAPPING_WITH_ML_DSA`: the classical
  mapping (`VERIFICATION_ALG_MAPPING`) followed, in a list computed at
  compile time, by `ML_DSA_VERIFICATION_ALG_MAPPING`, which maps each
  scheme to the one algorithm of its parameter set. A verifier built from
  it lists the three
  schemes, after every classical scheme, in the `signature_algorithms` of
  each ClientHello that offers TLS 1.3 and of each TLS 1.3
  CertificateRequest (six more bytes in each), and it accepts
  a TLS 1.3 `CertificateVerify` under one of them. Because a scheme maps
  to one algorithm and algorithms are matched to the key's
  `AlgorithmIdentifier` byte for byte, a signature under `mldsa65` verifies
  only with an `id-ml-dsa-65` end-entity key. A key of another parameter
  set, a classical key or an identifier with parameters is refused as an
  unsupported signature algorithm for that key, and a signature that does
  not verify (one made with a non-empty FIPS 204 context included) as a
  bad signature, both with a `decrypt_error` alert. The browntls peers
  never send `signature_algorithms_cert`, so the one list also states
  which certificate signatures are accepted (RFC 9846 §4.3.3),
  consistently with the `all` list.
- `native::KEY_PROVIDER_WITH_ML_DSA` as `key_provider`. It loads what
  `KEY_PROVIDER` loads and, for a PKCS #8 key that fails there, an ML-DSA
  key (`sign::any_ml_dsa_type`: the RFC 9881 §6 encoding in the `seed`,
  `expandedKey` or `both` form, with the §8.2 consistency check). The key
  (`sign::MlDsaSigningKey`) offers a signer only for the scheme of its own
  parameter set and only when the peer listed it, so the scheme a peer
  signs with is fixed by its key and must have been offered by the
  verifying side; there is no fallback to another scheme. Signing is
  hedged with 32 bytes from the operating system for each signature and
  fails without them (`FailedToGetRandomBytes`, alert `internal_error`).
  HashML-DSA is not used. Signing needs about 42, 66 and 102 KiB of stack
  for ML-DSA-44, -65 and -87 on the thread driving the handshake (release
  builds on x86-64; unoptimised builds need more).

The classical schemes come first, in their own order, and the ML-DSA
schemes after them as `mldsa44`, `mldsa65`, `mldsa87`. A key signs only
with the scheme of its own type, so for a peer with one certificate the
order changes nothing; it matters to a peer that holds a classical and an
ML-DSA certificate and picks by the other side's order, which then keeps
choosing the classical one, as before ML-DSA was a default. The draft's
code points are registered with "Recommended: N" and few peers support
them yet, so the defaults add ML-DSA without moving anything ahead of it.

To turn ML-DSA off, an application sets the classical items:
`SUPPORTED_SIG_ALGS` as `signature_verification_algorithms` (no ML-DSA
scheme offered or accepted, no ML-DSA-signed certificate accepted) and
`KEY_PROVIDER` as `key_provider` (no ML-DSA private key loaded; in the
RustCrypto provider, `RustCrypto`). `SUPPORTED_SIG_ALGS_WITH_ML_DSA` keeps
ML-DSA certificates without the TLS schemes, as above. The RFC 9963 table
`SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY` keeps ML-DSA; no table combines
the legacy schemes with ML-DSA turned off.

```rust
use browntls::crypto::native;

let mut provider = native::default_provider();
provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS;
provider.key_provider = native::KEY_PROVIDER;
```

Either field may also be set alone: a client that only verifies ML-DSA
servers needs the table, a server that only presents an ML-DSA certificate
needs the key provider. The role checks are those of every scheme: a
client accepts a server `CertificateVerify` only under a scheme it offered
in its ClientHello, a server accepts a client `CertificateVerify` only
under a scheme of its CertificateRequest (initial or post-handshake), and
an unoffered scheme is refused with `illegal_parameter` before the
`CertificateVerify` signature is checked. A TLS 1.3 server whose keys can
sign with none of the client's schemes fails with `handshake_failure`
(`NoSignatureSchemesInCommon`), which is what a client with ML-DSA turned
off gets from a server that has only an ML-DSA key.

An ML-DSA key reports `SignatureAlgorithm::Unknown(255)`, a value the
TLS 1.2 `SignatureAlgorithm` registry does not assign, as its key family,
so no TLS 1.2 cipher suite and no TLS 1.2 client certificate type matches
it: a server holding only an ML-DSA key completes no TLS 1.2 handshake
(`NoCipherSuitesInCommon`, alert `handshake_failure`).
Together with the rules of the previous section, ML-DSA appears in
TLS 1.3 handshakes (and so in QUIC and DTLS 1.3) only, never in TLS 1.2 or
DTLS 1.2, in delegated credentials or in exported authenticators. A peer
without ML-DSA fails the handshake with an ML-DSA-only peer as with
any key type it does not support; nothing falls back to another algorithm
unless the application configures a second certified key and a resolver
that chooses by the offered schemes.

The RustCrypto provider has the same defaults under the same names
(`rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`,
`rustcrypto::KEY_PROVIDER_WITH_ML_DSA`, `rustcrypto::sign::any_ml_dsa_type`
and `MlDsaSigningKey`), backed by the RustCrypto `ml-dsa` crate (see
[Maintenance](Maintenance.md#rustcrypto-ml-dsa-dependency)), with the same
table order, scheme binding, hedged signing from the operating system's
random source and TLS 1.2 behaviour. It loads the same RFC 9881 private
keys: the `seed`, `expandedKey` and `both` forms (the `both` form only
when its expanded key is the one its seed derives), from a PKCS #8
structure the provider parses itself, in strict DER, to the same rules as
`browntls_crypto::mldsa`. The crate has no checked decoding of an expanded
key, so the provider checks an `expandedKey` before the crate decodes it
(`crypto/rustcrypto/sign_mldsa/expanded.rs`): the `s1` and `s2`
coefficients are in range, and `t0` and `tr` are the values that `rho`,
`s1` and `s2` determine, recomputed with the provider's own constant-time
arithmetic and the `shake` crate; a key loads only if the crate then
derives the same public key. These are the native provider's checks, and
the loaders are tested and fuzzed for agreement. It differs in two ways.
It needs more stack, above all to load a key: for ML-DSA-87 on x86-64,
about 100 to 145 KiB to sign and 260 to 430 KiB to load a key in
optimised builds, and up to about 512 KiB and 1.25 MiB in an unoptimised
one (the native provider: about 102 KiB and 20 KiB, optimised). And the
crate wipes the stored key
on drop but not the temporaries of key derivation and signing, which the
native implementation wipes (the native one, in turn, does not wipe its
SHAKE states, which the crate does).

A handshake between the two providers works
in both directions; `crates/browntls-core/tests/mldsa_tls13.rs` runs the
same cases as the native target with the RustCrypto provider, and
`tests/rustcrypto_mldsa.rs` checks that both providers load the same keys
to the same `SubjectPublicKeyInfo`, verify each other's signatures and
agree on the RFC 9881 Appendix C keys and on malformed encodings.

The transports that carry the TLS 1.3 handshake use ML-DSA unchanged.
QUIC (RFC 9001) carries the larger flight in CRYPTO frames (about 10, 14
and 19 kB at the Handshake level for an ML-DSA-44, -65 and -87 server
chain of two certificates). DTLS 1.3 fragments and reassembles it (an
ML-DSA-87 mutual handshake is about 22 kB of handshake-epoch datagrams in
each direction at the default MTU, within the reassembly limits) and
retransmits lost fragments; at a small MTU a flight of more than 32
records is acknowledged in parts, which costs extra retransmissions.
DTLS 1.2 follows the TLS 1.2 rules above. The unbuffered API, the Tokio
streams and the `browntls` facade need nothing beyond the provider fields
(a Tokio worker's default 2 MiB stack is ample for either provider), and
kernel TLS offload starts after authentication, a later post-handshake
authentication being handled in user space.
`crates/browntls-core/tests/mldsa_transports.rs`,
`crates/browntls-tokio/tests/mldsa.rs` and `crates/browntls/tests/mldsa.rs`
cover these with the native provider.

Resumption needs nothing specific: a resumed handshake has no
`CertificateVerify`. As with every algorithm, a client's sessions are bound
to its verifier, so a configuration with ML-DSA turned off does not
resume a session made with ML-DSA, while a server resumes a ticket its
ticketer can open whatever table its client verifier has by then. Tickets
issued after mutual authentication carry the client's chain and grow with
it (two tickets take about 35 kB after an ML-DSA-87 chain of two
certificates).

`crates/browntls-core/tests/mldsa_tls13_native.rs` runs the cases of
`tests/cases/mldsa_tls13.rs` with the native provider: server, client and
mutual authentication for every parameter set with the exact scheme of
each `CertificateVerify`, mixed classical and ML-DSA chains, each field
alone, peers with ML-DSA turned off, the library defaults with the plain
builders, keys and signers that break the rules
(another parameter set, a classical scheme for an ML-DSA key and the
reverse, an unoffered scheme, damaged signatures, a non-empty context),
a server with a classical and an ML-DSA key, HelloRetryRequest,
resumption, post-handshake authentication, certificate compression, raw
public keys, and the delegated credential and exported authenticator
refusals.

Interoperability is tested with OpenSSL 3.5 and nothing else:
`crates/browntls-core/tests/openssl_interop.rs` (`mldsa`, skipped where
the `openssl` tool lists no ML-DSA TLS scheme) and the Docker end-to-end
scenarios `tls13-mldsa*` ([end-to-end tests](../tests/e2e/README.md)), in
both roles, with client authentication, with the scheme fixed on the
OpenSSL side, and with the `seed`, `expandedKey` and `both` private key
forms OpenSSL writes (`both` by default). No other implementation has
been tried: the Go peer of the end-to-end tests implements the schemes
but its harness is limited to Encrypted Client Hello and reads only
`seed` keys, and the GnuTLS, wolfSSL, BoringSSL and pion peers there are
not built with ML-DSA authentication. The draft publishes no handshake
test vectors. Encrypted Client Hello with an ML-DSA server, the Tokio
DTLS adapters and a real kernel offload (Linux 7.0) are covered by the
cross-transport tests listed in the
[integration report](RFC-Features-Integration.md#cross-phase-coverage).
Not covered by any test: a failing randomness source during a handshake,
and fuzzing of server authentication with ML-DSA identities (the
`tls_auth` target fuzzes ML-DSA client authentication, in and after the
handshake). The support stays experimental until the draft is published
and these gaps are closed.

### Legacy RSA client authentication in TLS 1.3 (RFC 9963, opt-in)

TLS 1.3 signs handshakes with RSASSA-PSS, which some RSA keys cannot make:
keys in hardware tokens or operating system key stores that offer
RSASSA-PKCS1-v1_5 only.
[RFC 9963](https://www.rfc-editor.org/rfc/rfc9963.html) registers
`rsa_pkcs1_sha256_legacy` (0x0420), `rsa_pkcs1_sha384_legacy` (0x0520) and
`rsa_pkcs1_sha512_legacy` (0x0620), with "Recommended: N", for one use:
the signature in a TLS 1.3 client's `CertificateVerify`. browntls
implements that use, with an `rsaEncryption` certificate key, and refuses
every other. As §3 of the RFC asks, the schemes are off by default:
`default_provider()` lists none of them and its key provider loads no key
that chooses one, so a configuration that names none of the items below
behaves as before.

Each side opts in separately, here for the native provider:

- A server sets `native::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY` as the
  `signature_verification_algorithms` of the provider its client
  certificate verifier is built with. Its `mapping` is
  `VERIFICATION_ALG_MAPPING_WITH_RSA_PKCS1_LEGACY`: the default mapping
  followed by `RSA_PKCS1_LEGACY_VERIFICATION_ALG_MAPPING`, which maps each
  legacy scheme to the RSASSA-PKCS1-v1_5 algorithm of its hash. Its `all`
  list is the default one, ML-DSA included, since the schemes add no
  certificate signature algorithm; the table keeps the ML-DSA schemes, so
  a server that accepts legacy RSA clients still accepts ML-DSA ones. The
  TLS 1.3 CertificateRequest of such a server, in the handshake and in
  post-handshake authentication, lists the three schemes after every
  default scheme (0x0620, 0x0520, 0x0420), so the opt-in is
  visible on the wire, and the server accepts a client `CertificateVerify`
  under one of them. `WebPkiClientVerifier` checks it with
  `crypto::verify_tls13_client_signature`, which a custom
  `ClientCertVerifier` calls for the same behaviour (there is a raw public
  key variant). `verify_tls13_signature`, which checks every other TLS 1.3
  signature, refuses the legacy schemes whatever table it is given.
- A client gives its certificate a key that chooses a legacy scheme.
  `native::sign::any_rsa_pkcs1_legacy_type` loads an `rsaEncryption`
  private key (PKCS #8 or PKCS #1, 2048 to 8192 bits) as an
  `RsaPkcs1LegacySigningKey`, which signs with RSASSA-PKCS1-v1_5 alone:
  in a TLS 1.3 CertificateRequest, `rsa_pkcs1_sha512_legacy`,
  `rsa_pkcs1_sha384_legacy` or `rsa_pkcs1_sha256_legacy`, the first of
  these, in that order, that the request lists; in TLS 1.2,
  `rsa_pkcs1_sha512`, `rsa_pkcs1_sha384` or `rsa_pkcs1_sha256`.
  It stands for a key that cannot do better. A key that lives in a token
  is used through the application's own `SigningKey`, which chooses a
  legacy scheme from the list it is offered by its own rule; browntls adds
  no token or key store interface. No key provider loads the type, so the
  choice is made per key, and the other RSA keys never choose a legacy
  scheme: a key that can make RSASSA-PSS signatures keeps making them
  when the request lists the legacy schemes too (RFC 9963 §3).

The client needs no table and the server no key. A legacy key whose
server did not opt in finds no scheme to sign with, and the client sends
an empty Certificate message, which a server that requires a certificate
answers with `certificate_required`.

The rules hold by code point, whatever a verifier, a resolver or a key
says:

- A ClientHello never lists a legacy scheme, in TLS or DTLS, even when the
  client's server verifier advertises one.
- A client refuses a server `CertificateVerify` under a legacy scheme with
  `illegal_parameter`, before a signature is checked. A TLS 1.3 server's
  key is never offered one, and a server whose key returns a legacy signer
  anyway fails with `internal_error` before it signs. Server
  authentication with an RSA key still requires RSASSA-PSS.
- A server accepts a legacy scheme only if its CertificateRequest listed
  it. A server without the opt-in answers a client that signs with one
  with `illegal_parameter`, before its verifier is called. A browntls
  client sends no such message: a key that names a legacy scheme the
  request did not list is treated as one that cannot sign.
- TLS 1.2 and DTLS 1.2 never use the schemes: no CertificateRequest lists
  them, no key is offered them, and a ServerKeyExchange or
  CertificateVerify under one is refused. Like the ML-DSA schemes they
  are TLS 1.3 only.
- Delegated credentials (RFC 9345) and exported authenticators (RFC 9261)
  never use them, in either role.

A legacy signature verifies only as RSASSA-PKCS1-v1_5 in the encoding of
RFC 8017 §8.2 with the scheme's hash, over the RFC 9846 §4.5.2 content.
The native provider builds the expected encoded message, the DER
`DigestInfo` with its NULL parameters included, and compares it in full
with the one the signature opens to; it parses nothing. With either
provider a `DigestInfo` without the NULL, with a BER length or with
another hash's identifier, a bare digest, and a signature shorter or
longer than the modulus are bad signatures (`decrypt_error`), as are an
RSASSA-PSS signature named as a legacy scheme and the reverse. The
certificate key must be an `rsaEncryption` key: with an `id-RSASSA-PSS`,
ECDSA or EdDSA key the scheme is refused as unsupported for that key.

The RustCrypto provider has the same table under the same names
(`rustcrypto::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY` and the two
mappings), so a server using it accepts legacy clients. It has no key
type, because it does not sign with RSA; a client using it supplies its
own `SigningKey`.

The transports that carry the TLS 1.3 handshake use the opt-in unchanged:
QUIC (RFC 9001), DTLS 1.3 (which retransmits a lost client flight with
its legacy `CertificateVerify`), the unbuffered API, the Tokio streams
and the `browntls` facade need nothing beyond the provider field and the
key. Kernel TLS offload starts after authentication, and a later
post-handshake authentication with a legacy scheme is handled in user
space in either role. DTLS 1.2 follows the TLS 1.2 rules above.
Resumption needs nothing specific: a resumed handshake has no
`CertificateVerify`.
`crates/browntls-core/tests/rsa_pkcs1_legacy_transports.rs`,
`crates/browntls-tokio/tests/rsa_pkcs1_legacy.rs` and
`crates/browntls/tests/rsa_pkcs1_legacy.rs` cover these with the native
provider's key.

`crates/browntls-core/tests/rsa_pkcs1_legacy_rules.rs` drives the rules
with test doubles: verifiers that advertise the legacy schemes, keys that
claim them and handshake messages rewritten on the wire.
In the same directory, `rsa_pkcs1_legacy_native.rs` and
`rsa_pkcs1_legacy.rs` run the cases of `cases/rsa_pkcs1_legacy.rs` with
the native and the RustCrypto provider: each scheme in the handshake and
after it, the CertificateRequest with and without the opt-in, an
unchanged ClientHello, RSASSA-PSS for a capable key and for an RSA server,
the malformed encodings above, scheme and key mismatches, and TLS 1.2. In
the shared cases the client's legacy key is a double on the `rsa` crate,
so the signatures the providers verify are made by an independent RSA
implementation; the native target adds cases with its own key. The fuzz
target `tls_config` checks the key, the verification functions and a
model of client authentication over fuzz-chosen keys, schemes and
signature forms, and `tls_auth` that an exported authenticator refuses
the schemes ([fuzz targets](../fuzz/README.md)).

Interoperability is tested with rustls 0.23, in memory in the same test
targets, and with BoringSSL in Docker. rustls does not implement the
schemes, but it sends whatever scheme a custom signer names, so it is an
independent implementation of the handshake and of the signed content: an
opted-in browntls server accepts a rustls client that signs with 0x0420, a
server without the opt-in refuses it, and browntls clients refuse a rustls
server that signs its own `CertificateVerify` with 0x0420. BoringSSL, at
the revision the delegated credential harness pins, implements
`rsa_pkcs1_sha256_legacy` alone (off by default, TLS 1.3 client
certificates only), and the
[extension interoperability](../tests/e2e/README.md#boringssl-rfc9963-peer)
runner runs it unpatched in both roles: an opted-in browntls server accepts
a BoringSSL client that signs with 0x0420 only, a browntls client with the
native legacy key signs with 0x0420 for a BoringSSL server that lists it,
and BoringSSL verifies it; when one side has not opted in, the BoringSSL
client finds no common scheme and the BoringSSL server refuses the
browntls client's empty Certificate. 0x0520 and 0x0620 have no external
peer. Of the other peers of the
[end-to-end tests](../tests/e2e/README.md), the OpenSSL and Go sources
examined in November 2026 name none of the code points, and GnuTLS and
wolfSSL were not examined. The RFC publishes no test vectors. Not covered by
any test: a key in a real token or key store, and Encrypted Client Hello
with a legacy client. A real kernel offload after legacy client
authentication is tested (`browntls-ktls` `authenticated_handoff`).

### Post-quantum hybrid key agreement (RFC 10024)

Both the native and RustCrypto providers implement the three
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) groups. They work
with TLS 1.3, DTLS 1.3, and TLS 1.3 over QUIC v1 or v2. `X25519MLKEM768` is the
only default group (`DEFAULT_KX_GROUPS`), whatever the
`prefer-post-quantum` feature, and leads `COMPAT_KX_GROUPS`. The P-256 and
P-384 hybrids are opt-in through each provider's `kx_group` module or
`ALL_KX_GROUPS`.

Set `CryptoProvider::kx_groups` before constructing the client and server
configurations. A list containing only hybrid groups, the default
included, requires a hybrid exchange. Include a classical group
(`COMPAT_KX_GROUPS`) if the endpoint may negotiate one.
Buffered and unbuffered connections, QUIC, and Tokio use those same
configurations. kTLS uses the traffic keys derived by the userspace
handshake. The connection's `negotiated_key_exchange_group()` exposes the
result once the exchange completes.

The protocol concatenates the ECDHE and ML-KEM components in the order
defined for each group, then feeds the result into the existing TLS 1.3
key schedule. First-generation Kyber draft identifiers are obsolete.
When an initial DTLS ClientHello with a hybrid share would exceed the
datagram budget, the client offers the group with an empty key-share
list. The HelloRetryRequest selects the group, and the second ClientHello
can carry the share across fragments after the cookie in its first
fragment. This keeps the stateless acceptor's address-validation policy.

### Pure ML-KEM key agreement (opt-in)

Both providers implement the three groups of
[draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/)
(in the RFC Editor queue): `MLKEM512` (0x0200), `MLKEM768` (0x0201) and
`MLKEM1024` (0x0202), each ML-KEM (FIPS 203) used alone, without a
classical component. They are in each provider's `kx_group` module and in
`ALL_KX_GROUPS`, after the RFC 10024 hybrids (ML-KEM-768, then ML-KEM-1024
and ML-KEM-512), and never in `DEFAULT_KX_GROUPS` or `COMPAT_KX_GROUPS`:
an application offers or accepts them only by naming them. The draft's
IANA entries are Recommended N; the hybrids stay the default.

The groups work with TLS 1.3, DTLS 1.3 (the draft marks them DTLS-OK) and
TLS 1.3 over QUIC v1 or v2, using the same configurations as other groups,
so the buffered, unbuffered, QUIC, DTLS and Tokio APIs and the kTLS handoff
reach them. TLS 1.2 cannot use them. The client's key share is the
encapsulation key (800, 1184 or 1568 bytes), the server's the ciphertext
(768, 1088 or 1568 bytes), and the 32-byte ML-KEM shared secret takes the
place of the (EC)DHE secret in the key schedule.

As the draft requires, a server applies the FIPS 203 §7.2 encapsulation key
check and answers a share that fails it, or has the wrong length, with
`illegal_parameter`; a client answers a ciphertext of the wrong length with
`illegal_parameter` and a local decapsulation failure with
`internal_error`. A ciphertext of the right length always decapsulates
(implicit rejection), so a tampered one gives the two sides different
handshake keys and the handshake fails on the first encrypted record.
Both sides draw fresh randomness for every key pair and encapsulation.

A pure ML-KEM share carries no classical component: a client that lists a
pure group first and a classical group second sends only the ML-KEM share,
and a server that accepts only the classical group answers with a
HelloRetryRequest. The `browntls` command-line tool selects groups with
`--group`.

### Protocol version policy (RFC 9852, RFC 9851)

A configuration enables a list of protocol versions, fixed when it is built.
`ClientConfig::builder()`, `ServerConfig::builder()` and
`with_safe_default_protocol_versions()` take `DEFAULT_VERSIONS`: TLS 1.3
alone. `ALL_VERSIONS` is every version of the build, which is TLS 1.3 and,
with the `tls12` feature, TLS 1.2. `builder_with_protocol_versions(&[..])` and
`with_protocol_versions(&[..])` take exactly the versions they are given.
The order of a list means nothing: two peers that both have TLS 1.3
negotiate it.

RFC 9852 §4 requires a new protocol that uses TLS to specify TLS 1.3 as its
default, and lets it name TLS 1.2 as an additional, non-default option. That
is a requirement on the protocol and on the application that implements it.
The browntls default list holds TLS 1.3 alone, so the builders without a
list already give that policy. An application of a new protocol can still
list TLS 1.3 itself, so that its policy does not depend on a library
default:

```rust
use browntls::{ClientConfig, ProtocolVersion, ServerConfig, version};

let client = ClientConfig::builder_with_protocol_versions(&[&version::TLS13])
    .with_root_certificates(roots)
    .with_no_client_auth();
let server = ServerConfig::builder_with_protocol_versions(&[&version::TLS13])
    .with_no_client_auth()
    .with_single_cert(chain, key)?;

// After the handshake, on either side:
assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
```

`with_tls13_only()` on a builder and `ClientConfig::builder_tls13_only()` /
`ServerConfig::builder_tls13_only()` are that list under a name: they do
what `&[&version::TLS13]` does and nothing more. `supports_version()` on
either configuration reports whether its list holds a version, so that code
which receives a configuration can check it against a policy
(`!config.supports_version(ProtocolVersion::TLSv1_2)`). It reports the
list, not what the provider can negotiate: a version of the list is
reported even when the provider has no cipher suite for it.

A protocol that keeps TLS 1.2 as its non-default option lists both versions
(`&[&version::TLS13, &version::TLS12]` or `ALL_VERSIONS`, which need the
`tls12` feature) and gives its provider TLS 1.2 suites and a group TLS 1.2
can use (see [above](#default-versions-suites-and-groups)): TLS 1.3 is
then used with every peer that has it.

The list is the policy; the `tls12` Cargo feature is not. It is a default
feature, and Cargo builds one `browntls-core` with every feature that any
crate of the application asked for, so a dependency can bring TLS 1.2 back
into the `ALL_VERSIONS` of an application that turned the feature off; it
never enters `DEFAULT_VERSIONS`. Turning it off removes the TLS 1.2 code
from a build that nothing else needs it in. What a connection may
negotiate is decided by the list in either build.

With TLS 1.3 alone in the list:

- A client names `0x0304` alone in `supported_versions`, offers the
  provider's TLS 1.3 suites and no TLS 1.2 suite (the signalling value of
  RFC 5746 §3.3 is left out too; a GREASE value still leads the list when
  `enable_grease` is set), sends none of the extensions that only TLS 1.2
  reads, and does not offer a TLS 1.2 session of its resumption store.
- A client that is answered with TLS 1.2 fails with
  `PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig` and a
  `protocol_version` alert.
- A server refuses a ClientHello that does not offer TLS 1.3 with a
  `protocol_version` alert: `PeerIncompatible::Tls12NotOfferedOrEnabled`
  when `supported_versions` lists older versions only,
  `SupportedVersionsExtensionRequired` when the extension is absent and
  `legacy_version` is TLS 1.2 or higher, and `Tls12NotOffered` when it is
  absent and `legacy_version` is lower. The version is checked before
  `TLS_FALLBACK_SCSV`, so a fallback probe gets the same answer, which
  RFC 7507 §3 allows in place of `inappropriate_fallback`.
- Neither side tries again with another version. The refusal is the
  application's error to report, and a retry over TLS 1.2 could only come
  from the application building a second configuration.
- The configuration fields that concern TLS 1.2 alone
  (`allow_mac_then_encrypt`, `require_ems`, `require_secure_renegotiation`,
  `trusted_ca_keys`, client certificate URLs) have no effect on the
  handshake. `require_ems` still enters `fips()`, whatever the list.
- A provider without a TLS 1.3 suite is refused when the configuration is
  built (`no usable cipher suites configured`).

A configuration with both versions keeps the downgrade protection of
RFC 9846 §4.1.3: a client that offered TLS 1.3 and is answered with
TLS 1.2 by a server whose random carries the sentinel fails with
`PeerMisbehaved::AttemptedDowngradeToTls12WhenTls13IsSupported` and an
`illegal_parameter` alert, and a server answers `TLS_FALLBACK_SCSV` in a
hello below its highest version with `inappropriate_fallback`.

The policy belongs to the configuration, wherever it is handed over.
`server::Acceptor` and `browntls_tokio::LazyConfigAcceptor` read a
ClientHello before any configuration exists, so they apply no version
policy themselves: the configuration passed to `into_connection` or
`into_stream` accepts or refuses the hello. The buffered and unbuffered
connections, the Tokio streams and the kernel TLS handoff all run the
handshake of `browntls-core` over the same configuration types. A QUIC
connection offers and accepts TLS 1.3 alone whatever the list holds, and a
configuration without TLS 1.3 cannot be used for one (RFC 9001 §4.2).

Neither RFC covers DTLS. A DTLS endpoint speaks a DTLS version only when
its own `dtls::Versions` policy and the configuration's list both have the
matching TLS version, so a configuration that lists TLS 1.3 alone never
speaks DTLS 1.2 (see [DTLS 1.3](#dtls-13-rfc-9147)).

#### TLS 1.2 compatibility

TLS 1.2 is no longer in the default list. `tls12` remains a default
feature, and an application that uses TLS 1.2 opts in with `ALL_VERSIONS`
(or `&[&version::TLS13, &version::TLS12]`), TLS 1.2 suites in its
provider's `cipher_suites` (`ALL_CIPHER_SUITES`) and a group TLS 1.2 can
use in its `kx_groups` (`COMPAT_KX_GROUPS`); a list of
`&[&version::TLS12]` still makes a TLS 1.2-only configuration. With both
versions enabled, TLS 1.2 is used only with a peer that does not have
TLS 1.3.

RFC 9851 freezes TLS 1.2 in the IETF: apart from urgent security fixes,
new exporter labels and new ALPN protocol IDs, new work is specified and
registered for TLS 1.3 or later. That binds the specifications, not a
library, and browntls takes the same position for its own work: TLS 1.2
support is kept for compatibility and receives security fixes, and new
protocol features are added for TLS 1.3. Of the features here, the hybrid
post-quantum groups (RFC 10024), ML-DSA authentication, Encrypted Client
Hello, delegated credentials and certificate compression are TLS 1.3 only
by their specifications, and external PSKs are implemented for TLS 1.3
alone. An application that needs one of them, or post-quantum key
agreement at all, needs TLS 1.3 with every peer, which is what a
TLS 1.3-only list states.

### TLS 1.2 record protection

TLS 1.2 suites are either `GenericAEADCipher` or `GenericBlockCipher`
(RFC 5246 §6.2.3); `Tls12RecordProtection` names which, and the key block
(RFC 5246 §6.3) is split accordingly (`KeyBlockShape`). Stream ciphers (RC4,
RFC 7465) and the RSA and finite-field Diffie-Hellman key exchanges that
RFC 10015 prohibits in TLS 1.2 are not implemented, in the certificate
suites or in the PSK ones (see [TLS 1.2 pre-shared
keys](#tls-12-pre-shared-keys-rfc-4279-opt-in)).

For the CBC suites the client sends `encrypt_then_mac` (RFC 7366) whenever a
CBC suite is on offer, and the server acknowledges it only when it selects a
CBC suite. By default neither side uses a CBC suite without it (RFC 9325 §4.2):
a server with `allow_mac_then_encrypt` unset does not select a CBC suite for
a client that did not offer the extension, and a client with it unset refuses
a CBC suite the server selected without acknowledging it. DTLS 1.2 uses the
CBC suites with Encrypt-then-MAC only, whatever `allow_mac_then_encrypt`
says, with the RFC 9146 §5.2 MAC for records with a connection ID (see
[DTLS 1.2](DTLS12.md#cbc-suites-with-encrypt-then-mac)). The MAC-then-encrypt
transform is implemented, for the opt-in, in time independent of the padding
(`browntls_crypto::tls_cbc`): a fixed number of hash compressions per record
length and a constant-time padding check, the Lucky Thirteen countermeasure.
In the protocol SHA-1 exists only as the HMAC of the `*_CBC_SHA` suites; no
signature uses it (RFC 9155). Outside it, revocation checking matches OCSP
`CertID`s that use SHA-1 and `byKey` responder identifiers (SHA-1 by RFC
6960); requests use SHA-256 unless an application opts into SHA-1 for a
legacy responder. The explicit per-record IV comes from the operating
system.

A TLS 1.2 client also requires the server to acknowledge
`renegotiation_info` (RFC 5746) unless `require_secure_renegotiation` is
cleared (RFC 9325 §3.5), and neither side ever renegotiates. A connection
that ends with a fatal alert forgets its TLS 1.2 session on both sides
(RFC 5246 §7.2.2), and a TLS 1.2 server honours the client's curves for its
ECDSA certificate as well as for key exchange (RFC 8422 §5.3).

### TLS 1.2-only extensions of RFC 6066

RFC 6066 defines three extensions that TLS 1.3 does not have (the IANA
registry marks them "-" for TLS 1.3): `client_certificate_url` (§5),
`trusted_ca_keys` (§6) and `truncated_hmac` (§7). All three are parsed in
a ClientHello, a ServerHello and TLS 1.3 EncryptedExtensions, so a
malformed body there ends the handshake with `decode_error` whichever
protocol version is negotiated: the first and the last are empty, and
`trusted_ca_keys` holds a list (possibly empty) of `pre_agreed`,
`key_sha1_hash`, `x509_name` and `cert_sha1_hash` entries. An entry of any
other identifier type cannot be skipped, since it carries no length, and is
a `decode_error` too, and so is a list of more than 1024 entries (a local
bound on what an unauthenticated ClientHello may make the server allocate).
Earlier versions ignored these extensions whatever their bodies held, so a
peer that sends a malformed one now fails the handshake. In a TLS 1.3
ServerHello or EncryptedExtensions each of the three is
`illegal_parameter`, as for every TLS 1.2-only extension; a
HelloRetryRequest may carry none of them either, and refuses each with
`illegal_parameter` before its body is looked at.

`trusted_ca_keys`: negotiated in TLS 1.2, off by default. A client sends
the list of `ClientConfig::trusted_ca_keys` (`None` by default; an empty
list claims a set of root keys agreed by other means) only when it offers
TLS 1.2, so never over QUIC nor with an ECH offer, and again after a
HelloRetryRequest. A list of more than 1024 entries, one with an empty
`x509_name`, or one that makes the ClientHello longer than a handshake
message fails connection creation instead of sending a malformed hello.
`TrustedAuthority` builds identifiers from a CA certificate or a trust
anchor with a caller-supplied SHA-1 (`crypto::native::sha1` or
`crypto::rustcrypto::sha1`): the RSA modulus without leading zero bytes,
the `subjectPublicKey` value for ECDSA and DSA keys and, as a local choice
the RFC does not make, for other key types too; `matches_certificate`
compares one with a CA certificate. A certificate resolver reads the list
with `ClientHello::trusted_ca_keys()`, whatever version is negotiated, and
calls `ClientHello::acknowledge_trusted_ca_keys()` when the list guided its
choice; `server::ResolvesServerCertUsingTrustedCaKeys` does both, serving
a registered chain that shares an identifier with the list and signs with
one of the client's schemes, and its fallback resolver otherwise. Since a
name may be shared by several roots (a CA key rollover keeps it), a
certificate hash match wins over a key hash match, which wins over a name
or `pre_agreed` match; among equals the first chain registered wins. The
server answers with the empty extension only in a full TLS 1.2 handshake,
to a client that sent the list, after an acknowledgement: never in TLS 1.3,
never when resuming a session (no chain is sent then), and an `Accepted`
view's acknowledgement does nothing. A client accepts the answer only in
TLS 1.2 and only after sending the list (otherwise `unsupported_extension`
in TLS 1.2 and `illegal_parameter` in TLS 1.3; `decode_error` for a body),
and reports it through `trusted_ca_keys_acknowledged()` on the buffered and
unbuffered client connections. The list travels in the clear and reveals
which roots the client trusts (RFC 6066 §11.4). OpenSSL, GnuTLS and Go
ignore the extension; wolfSSL implements it (`HAVE_TRUSTED_CA`), and the
[extension interoperability](../tests/e2e/README.md#extension-interoperability)
tests run every identifier type against it in both roles: a wolfSSL server
acknowledges a browntls list naming its root, and a wolfSSL client that
requires the acknowledgement gets the chain its list names from
`ResolvesServerCertUsingTrustedCaKeys`. The tests between browntls peers
cover both providers, the Tokio streams and the `browntls` facade.

`client_certificate_url`: negotiated in TLS 1.2 when both sides enable
it; see [client certificate URLs](#client-certificate-urls-rfc-6066-5)
below.

`truncated_hmac`: deliberately not implemented, and not planned.
RFC 9325 §4.6 says implementations MUST NOT use it: its use with the CBC
suites it applies to has been shown to be insecure, and it has no effect on
AEAD suites. A client never sends the extension and so refuses
a ServerHello that carries it (`unsupported_extension`); a server never
acknowledges it, which RFC 6066 §7 allows, and the connection then uses the
full HMAC.

#### Client certificate URLs (RFC 6066 §5)

A constrained TLS 1.2 client may name its certificate chain with URLs and
SHA-1 hashes in a CertificateURL message instead of sending it
(`browntls_core::certificate_url`). Both sides are off by default.

Client: `ClientConfig::enable_client_certificate_url` offers the empty
extension when TLS 1.2 is among the offered versions and the client
certificate resolver has certificates (so never on QUIC or in an ECH
inner hello, which offer TLS 1.3 only). The URLs belong to the
`CertifiedKey` (`set_certificate_url`), built with `UrlAndHash` and
`CertificateUrl` (`individual_certs`, end entity first, or `pkipath`;
`encode_pki_path` writes the DER `PkiPath ::= SEQUENCE OF Certificate`,
issuer first). The key may hold no certificate at all. A CertificateURL
message replaces the Certificate only when a TLS 1.2 server acknowledged
the extension and sent a CertificateRequest; anywhere else, TLS 1.3
included, a key without a chain sends an empty Certificate and no
CertificateVerify. A warning-level `certificate_unobtainable` is logged and
the handshake goes on (RFC 6066 §5); a fatal one ends it with
`Error::AlertReceived`.

Server: `ServerConfig::client_certificate_url` takes a
`ClientCertificateUrlPolicy` (`None` by default) with the caller's SHA-1
function, the allowed URI schemes (only `http` by default, compared
without regard to case), at most 8 URLs, 2048 bytes per URL and 64 KiB
for all fetched objects; zero limits or no valid scheme make connection
creation fail. The server acknowledges the extension only on a full TLS 1.2
handshake (not a resumption), with a policy set, a client certificate
verifier that sends a CertificateRequest, and an X.509 client certificate
(not an RFC 7250 raw public key). It then takes a CertificateURL message
in place of the Certificate, into the transcript as received. Without the
acknowledgement the message is `unexpected_message`, and in TLS 1.3 its
type stays unknown. An unknown chain type, an empty list or URL and
trailing bytes are `decode_error`; a padding byte other than 0x01 and a
`pkipath` list of other than one URL are `illegal_parameter`.

The library never opens a connection to a URL. A client-chosen URL that a
server fetches is a server-side request forgery vector (RFC 6066 §11.3), so
the application, or its fetcher, performs and authorizes every fetch.
Before anything reaches it, URLs beyond the policy's count or length, not
printable ASCII, without a scheme or with one not allowed, without a `//`
authority or with an empty one, with userinfo, a fragment or a backslash
end the handshake with `certificate_unobtainable`. Otherwise the
connection pauses, like the live OCSP pause and independently of it, with
a `ClientCertificateUrlQuery`
(`CommonState::pending_client_certificate_url`,
`IoState::client_certificate_url_pending`,
`ConnectionState::PendingClientCertificateUrl` on the unbuffered API). No
input is processed while it is outstanding: ClientKeyExchange,
CertificateVerify, ChangeCipherSpec and Finished stay buffered, and
`read_tls` returns `WouldBlock`. `resolve_client_certificate_url` answers
it with `ClientCertificateUrlResponse::Fetched` (one object per URL) or
`Unobtainable`; a wrong id is an error that changes nothing, and buffered
input is processed as after `resolve_peer_revocation`.

An unobtainable chain, a wrong number of objects or more bytes than the
limit is `certificate_unobtainable`, always, also when client
authentication is optional. RFC 6066 §5 lets a server that does not
require the certificate continue, but the client still sends a
CertificateVerify that cannot be checked without its key, and this crate
does not go on with an unverified one: a deliberate narrowing. An object
whose SHA-1 differs from the client's is `bad_certificate_hash_value`
(always fatal, also when received as a warning); a malformed `PkiPath`
(not one DER SEQUENCE of 1 to 16 SEQUENCEs with definite, minimal
lengths and nothing after it) is `bad_certificate`. The chain, in TLS
order, then goes through the very path a Certificate message takes: the
client certificate verifier, the revocation hook, then ClientKeyExchange.
Nothing about the client is reported as authenticated before its
CertificateVerify verified.

No peer of the end-to-end matrix implements the extension (OpenSSL,
GnuTLS and Go do not), so the evidence is self-interoperation on both
providers (`crates/browntls-core/tests/client_certificate_url*.rs`,
buffered and unbuffered), the Tokio fetcher tests, and codec and PkiPath
vectors checked with `openssl asn1parse` and Python `hashlib`.

### Legacy optional extensions and suites

The older optional extensions are implemented one by one, each off by
default; their own sections describe them as they land. One is excluded:

- **Kerberos cipher suites (RFC 2712)** are intentionally unsupported.
  Every suite of RFC 2712 encrypts with DES, 3DES, RC4, IDEA or RC2, and
  none has forward secrecy: the premaster secret travels encrypted under a
  Kerberos session key. RC4 is forbidden by RFC 7465, DES and IDEA were
  removed from TLS 1.2 by RFC 5469, export-grade ciphers are forbidden by
  RFC 9325 §4.1, and 3DES (64-bit blocks, Sweet32) is below the 128-bit
  level RFC 9325 §4.1 asks for. The suites are not recognised: a
  ClientHello offering them is treated like any other unknown suite.

#### Multiple certificate status requests (RFC 6961)

The `status_request_v2` extension (17) lets a TLS 1.2 client ask for an
`ocsp_multi` CertificateStatus: one stapled OCSP response per certificate
of the server's chain, so that intermediates can be checked too. RFC 9846
obsoletes RFC 6961 and §4.5.1.1 forbids a TLS 1.3 server to act on the
extension; RFC 9325 lists it as deprecated. It is therefore implemented
for TLS 1.2 and DTLS 1.2 only, off by default on both sides, and the
`tls12` feature builds it.

Client: `ClientConfig::enable_status_request_v2` sends the extension,
`ocsp_multi` then `ocsp`, each with an empty `OCSPStatusRequest` (the
server knows its responders), whenever TLS 1.2 is offered, alongside the
usual `status_request`. An `ocsp` answer feeds the end-entity response
into the existing stapling path; an `ocsp_multi` list gives entry `i` to
certificate `i`, and an empty entry counts as no response (§2.2). The
responses reach the verifier through the per-certificate `PeerEvidence`
of `verify_server_cert_with_context`, so the trait methods are unchanged;
the context's `TlsHandshake` variant gains
`acknowledged_status_request_v2` (code that builds that variant must set
it). The WebPKI verifier checks the intermediates' responses when its
`RevocationPolicy` covers them (`check_full_chain`, see
[Certificate revocation](#certificate-revocation)). After the
acknowledgement it also fails on an authenticated "revoked" response for
any certificate of the path, under any policy, since §2.2 says a client
that receives one aborts; other responses for certificates outside the
policy's coverage (good, unknown, stale or invalid) are ignored as
before. TLS 1.3 and `status_request` keep the configured coverage alone.
Without a policy the responses are not interpreted, as with
`status_request`.

Server: `ServerConfig::enable_status_request_v2` answers the extension
with the responses already on the `CertifiedKey`
(`set_ocsp_for(index, ...)`, the same staples TLS 1.3 sends per
certificate). The server acknowledges `status_request_v2` with an empty
body only when the client offered it, the setting is on, and it has a
response for one of the client's methods, taken in the client's order:
`ocsp_multi` when any certificate has one (entries up to the last
certificate that has one, empty entries for gaps), `ocsp` when the end
entity has one. RFC 6961 sets no precedence between the two extensions;
browntls answers `status_request_v2` when it can and `status_request`
otherwise, never both, so exactly one CertificateStatus follows. Responder
IDs and request extensions are not used, since the staples are fetched
beforehand. An `ocsp_multi` CertificateStatus longer than 65535 bytes,
the handshake message size browntls and other peers accept, is not sent:
the server goes on to the client's next method, then to `status_request`.
A resumed handshake sends no certificate and answers neither extension,
and a server presenting a raw public key (RFC 7250), which has no chain
for the list, declines `status_request_v2` and answers `status_request`
as before.

Alerts: a malformed extension body is `decode_error` at a server that
answers the extension (one with the setting off ignores it as before); a
ServerHello acknowledgement the client did not ask for is
`unsupported_extension`, and one with a body is `decode_error` (§2.2:
empty `extension_data`). A malformed `ocsp_multi` list, or one after
`status_request` alone was acknowledged, is `decode_error`; a list with
more responses than the chain has certificates is `illegal_parameter`
(§2.2: "MUST NOT be more responses"). An invalid response is
`bad_certificate_status_response`, as for `status_request`, and so,
after the acknowledgement, is an authenticated "revoked" response for
any certificate of the path: §2.2 names that alert for a "revoked"
status or any other unacceptable response. The WebPKI verifier reports
it as `CertificateError::RevokedByStapledResponse` rather than
`Revoked`; a certificate that a CRL or CRLite data revokes, with no
stapled response saying so, stays `Revoked` and `certificate_revoked`,
as does a revoked response delivered through `status_request` alone.

With the settings off nothing on the wire changes: the extension bodies
are only parsed when the setting asks for them. One reply changed: a
CertificateStatus of type `ocsp_multi` where no status was negotiated is
now `unexpected_message` rather than `decode_error`.

Tests run browntls against itself on both providers over the buffered,
unbuffered and DTLS 1.2 connections
(`crates/browntls-core/tests/status_request_v2*.rs`), the Tokio streams,
the `browntls` facade and the `pki_revocation` fuzz target. Of the
end-to-end peers only wolfSSL implements the extension (OpenSSL, GnuTLS and
Go have `status_request` alone), so its image is now built with
`WOLFSSL_OCSPSTAPLING_V2` and its opt-in RFC 6961
[cases](../tests/e2e/README.md#multiple-certificate-status-requests-rfc-6961)
run a browntls server stapling to a wolfSSL client (which refuses a revoked
intermediate) and a browntls client with a full-chain policy verifying what
a wolfSSL server staples. A wolfSSL server checks the responses it staples
and refuses to send a revoked one, so the client's handling of a revoked
intermediate is tested between browntls peers only.
### SRP authentication (RFC 5054)

TLS 1.2 clients and servers can authenticate each other with a user name
and password through the Secure Remote Password suites of RFC 5054. SRP is
off by default and exists only in the native provider: an application
adds suites from `crypto::native::cipher_suite::ALL_SRP_CIPHER_SUITES` to
its provider (they are never in `ALL_CIPHER_SUITES` or the defaults) and
sets `ClientConfig::srp` or `ServerConfig::srp`. Without both, nothing on
the wire changes: a client without credentials offers no SRP suite and no
`srp` extension, and a server without `srp` never selects an SRP suite
(it ignores the extension as before).

- **Suites.** `TLS_SRP_SHA_WITH_AES_128_CBC_SHA` (`0xC01D`),
  `TLS_SRP_SHA_WITH_AES_256_CBC_SHA` (`0xC020`) and their `_RSA_` forms
  (`0xC01E`, `0xC021`), whose ServerKeyExchange is signed like an
  ECDHE_RSA one. The 3DES and DSS suites are left out. The records are
  the AES-CBC ones of [TLS 1.2 record protection](#tls-12-record-protection),
  with Encrypt-then-MAC required by default, and EMS as for any suite.
  The suites are in the non-preferred tier with the ECDHE CBC suites: a
  server prefers any shared forward-secret AEAD suite (the TLS 1.2
  `PSK` suites rank last) and follows the client's order
  within the tier, so a client that wants SRP offers SRP suites only. A
  plain SRP server needs no certificate (`ConfigBuilder::with_srp_only`)
  and a client then reports no peer certificates; SRP needs no
  `supported_groups` either. A plain SRP server sends no
  CertificateRequest (RFC 5246 §7.4.4: an anonymous server must not), so a
  configuration that requires client certificates never selects a plain
  SRP suite, and a client refuses a CertificateRequest from a plain SRP
  server with `handshake_failure`.
- **Versions.** SRP exists in TLS 1.2 only. `with_srp_only` enables TLS 1.2
  alone, so a client that also offers TLS 1.3 reaches such a server with
  SRP. A client with credentials and TLS 1.3 enabled offers both versions;
  a server that negotiates TLS 1.3 authenticates with its certificate as
  usual and no SRP takes place, so a client that must use SRP enables
  TLS 1.2 only.
- **Groups.** Only the RFC 5054 Appendix A groups of 2048 to 8192 bits,
  recognised by exact `N` and `g` (leading zeros aside). A client refuses
  any other group, the 1024- and 1536-bit ones included, with
  `insufficient_security` (§2.5.3). The server's group is the one of the
  user's verifier.
- **Arithmetic.** SRP-6a in `browntls_crypto::srp`: `k = SHA1(N |
  PAD(g))`, `u = SHA1(PAD(A) | PAD(B))`, `x = SHA1(s | SHA1(I | ":" |
  P))`, over the constant-time Montgomery exponentiation the RSA and FFDHE
  code use. The secret exponents `a` and `b` are fresh per connection: 256
  to 448 uniformly random bits by group, no bit forced (RFC 5054 §3.1). A
  `B` (checked before the client sends `A`) or `A` outside `[1, N)` aborts
  with `illegal_parameter`: zero is `B % N = 0` or `A % N = 0`, and a value
  of `N` or more is refused rather than reduced. `u = 0` or `S = 0` abort
  the handshake too, and a stored verifier outside `[1, N)` is an internal
  error. Exponents, verifiers, passwords, big-number intermediates and the
  SHA-1 states that hash the password are zeroised; moved-from copies on
  the stack and the SHA-1 compression function's message schedule are
  not.
- **Text.** User names and passwords are prepared with SASLprep (RFC
  4013) as stored strings: non-ASCII spaces become U+0020 and the "mapped
  to nothing" characters are removed (§2.1), the result is normalised to
  NFKC of Unicode 3.2 (§2.2), and prohibited output (§2.3), a failed
  bidirectional check (§2.4, RFC 3454 §6) or a code point unassigned in
  Unicode 3.2 (§2.5, Table A.1) is refused. The tables
  (`crates/browntls-core/src/unicode/`) are generated by
  `scripts/unicode/generate_tables.py` from Python's frozen Unicode 3.2
  database and `stringprep` module; the tests check every scalar value
  against a reference implementation over those, and NFKC against Python
  on the Unicode conformance sequences. U+200B, in both RFC 3454 Table
  C.1.2 and Table B.1, becomes a space here where some implementations
  remove it. A user name has 1 to 255 bytes. GnuTLS and OpenSSL apply no
  preparation, so they agree with browntls on credentials SASLprep leaves
  unchanged (printable ASCII among them).
- **Server.** An `SrpVerifierStore` returns an `SrpVerifier` (group, salt,
  verifier) by user name; `SrpVerifier::new` and `generate` compute one,
  `from_parts` loads a stored one. The salt is used as bytes (§2.4), but
  OpenSSL reads it as a number and drops its leading zero bytes, so an
  OpenSSL client derives another `x` from a salt that starts with a zero
  byte and fails at Finished; `generate` and simulated users therefore
  draw salts whose first byte is 1 to 255. A salt from elsewhere
  (`new`, `from_parts`, an imported store) that starts with a zero byte
  fails with OpenSSL clients and tells any client that the user is real,
  so such verifiers should be made again. Without the `srp` extension
  the server drops the SRP suites whenever another suite remains,
  whatever the client's order, and answers `unknown_psk_identity` only
  when an SRP suite is all it could select (§2.5.1.2).
  An unknown user (or a name that is not UTF-8) is by default simulated
  (§2.5.1.3): the salt and a random-looking verifier are derived with
  HMAC-SHA256 from a server seed and the name, so the salt is stable per
  name and the handshake fails at the client's Finished with
  `bad_record_mac`, exactly as for a wrong password. The seed that
  `SrpServerConfig::new` draws lasts as long as the process, so a restart
  or another server gives an unknown name another salt while a real
  user's stays: deployments keep one seed with `SimulatedUsers::new`.
  `UnknownUsers::Reject`
  answers `unknown_psk_identity` instead, which tells the client that the
  name does not exist. `ServerConnection::srp_username` (also on the
  unbuffered connection) reports the authenticated name once the
  handshake is complete, never before.
- **Resumption.** A session records the SRP user name, which a resumed
  connection reports again (§2.5.1.1); a client only resumes a session of
  the user it is configured with.

Side channels. The exponentiations run in constant time and the store
lookup is the application's (its documentation asks for a constant-time
one). The premaster secret is `S` without its leading zero bytes, as RFC
5054 §2.6 requires, so the length of the PRF input leaks whether `S` has a
leading zero byte; with fresh `a` and `b` on every connection this gives
no foothold for a Raccoon-style attack, as for TLS 1.2 DHE. Simulating an
unknown user costs one HMAC derivation more than a store lookup and is
otherwise the same work; simulated users take the group and salt length
of the configuration, which should match the real users'. The
verifier is a password-equivalent for an offline dictionary attack if the
store leaks, as with any SRP deployment. TLS 1.3, DTLS and the RustCrypto
provider have no SRP.

### Supplemental data (RFC 4680)

RFC 4680 defines the TLS 1.2 SupplementalData handshake message (type 23),
which carries data for the application, not for TLS, in entries of types
that the hello extensions of each type agreed on. TLS 1.3 has no such
message: there the type stays unknown and is `unexpected_message`. The
code lives in `crates/browntls-core/src/supplemental/`, with small hooks in
the TLS 1.2 client and server state machines.

Only full TLS 1.2 handshakes over a stream exchange it: never DTLS 1.2
(RFC 4680 speaks of TLS, and the DTLS flight and retransmission logic
would need its own care for no known user), never QUIC, and never an
abbreviated handshake, which has no place for it. Nor with a suite whose
server sends no Certificate, plain SRP (RFC 5054 §2.7), TLS-PWD (RFC 8492)
or PSK (RFC 4279, RFC 5489): the client would have no state in which to
check the server's SupplementalData, so neither side negotiates
supplemental data for those suites, and a client refuses a ServerHello
that selects one and answers a supplemental data extension with
`unsupported_extension`, as it refuses certificate-related answers with a
PSK suite. A side sends at most one
message (RFC 4680 §3): the server's directly after its ServerHello, the
client's directly after the server's ServerHelloDone and before its
Certificate (or its ClientKeyExchange when no certificate was requested).
An empty message is never sent. The first state after each place decodes
the message only when the hello extensions agreed on a type; otherwise a
SupplementalData message is `unexpected_message` without being decoded, as
is a second one. The trust boundary is the decoder: the body is a
handshake message, so at most 64 KiB; it must hold 1 to 16 entries (more
is `decode_error`, as is any framing error), each of a type agreed on for
this direction (another, known or unknown, is `unexpected_message`, since
RFC 4680 §2 requires an explicit agreement for every type) and none twice
(`illegal_parameter`). A session whose full handshake agreed on any type,
in either direction, is not resumable: neither side caches it and the
server issues no session ID or ticket. RFC 5878 §2 requires a resumed
session to use the authorization data of the original one; refusing to
resume such sessions meets that without storing the data in tickets.

The message travels unencrypted, like the rest of the TLS 1.2 handshake.
RFC 4680 §4 suggests a second handshake inside the first for data that
needs protection; this crate does not renegotiate, so that option is not
available.

#### User mapping (RFC 4681)

The `user_mapping` extension (type 6) lets a client hint which directory
account a certificate belongs to. Its one data type, `upn_domain_hint`
(64), carries a user principal name (`user@domain`), a domain name, or
both. The client offers it only when `ClientConfig::user_mapping_hint` is
set and it holds a client certificate; a server answers it only when
`ServerConfig::accept_user_mapping` is set and it will ask for an X.509
client certificate, so not when OpenPGP (RFC 6091) was selected (RFC 4681
§1 and §3 tie the hint to mapping the client certificate to an account).
The client then sends its hint in a SupplementalData message only when
it sends a non-empty Certificate, after it has verified the server's
certificate; with an empty Certificate it sends none, since there is no
certificate to map, nor with an OpenPGP certificate (RFC 6091): the hint
names the account of an X.509 certificate. The server expects the
message but does not require it: RFC 4681 §4 lets the client decide not
to send it.

`UpnDomainHint::new` refuses a hint without either name, a user
principal name that is not a non-empty UTF-8 user part, `@` and a domain
name, and a domain name that is not ASCII labels of letters, digits and
inner hyphens (RFC 4681 §6 asks for the ASCII form of international
names, RFC 3490); both are bounded (1024 and 253 bytes). A server applies
the same rules to a received hint: a framing error is `decode_error`,
content that breaks them (including a list with two `upn_domain_hint`
entries) is `illegal_parameter`. Entries of unknown `UserMappingType`s in
a received list are skipped, at most 16 entries in all. A client that
sees a server answer list a type it did not offer fails with
`illegal_parameter`, and one that answers `user_mapping` with a PSK,
plain SRP or TLS-PWD suite, which have no client Certificate here, with
`unsupported_extension`; a server never sends user mapping data, and a
client receiving any is `unexpected_message`. The hint is reported by
`ServerConnection::user_mapping_hint` (and the unbuffered equivalent)
only once the handshake is complete and the client authenticated with an
X.509 certificate; a client sees whether it sent one through
`user_mapping_hint_sent`. The hint is not authenticated: RFC 4681 §5
requires the server to check that the account it names holds the
certificate, which is the application's job. The hint may itself be
sensitive (RFC 4681 §5), so the `Debug` output of `UpnDomainHint`, and
thus of the client configuration, shows only the lengths of its names.

Interoperability: no library implements a user mapping type. GnuTLS 3.8
has a generic SupplementalData framework
(`gnutls_session_supplemental_register`, with hello extensions registered
by the application); OpenSSL 3 defines the code points (extension 6,
handshake type 23) but its state machine does not handle them. The
extension-interoperability E2E job therefore runs a GnuTLS peer
(`tests/e2e/peer/gnutls-supplemental.c`) whose RFC 4681 structures are
written from the RFC text, not from this crate: a hint from GnuTLS
reaches a browntls server, and one from a browntls client reaches GnuTLS,
in full TLS 1.2 handshakes with client certificates. The library tests
add wire vectors computed from the RFC.

#### Authorization data (RFC 5878)

`client_authz` (7) and `server_authz` (8) agree on the formats of
authorization data each side sends: X.509 attribute certificates, SAML
assertions, or the URL and hash of either. `AuthzConfig` holds the
`AuthorizationData` entries one side provides and the formats it
accepts, on `ClientConfig::authz` and `ServerConfig::authz`; the default
holds neither and sends and answers no extension. A client offers the
formats of its entries in `client_authz` and the formats it accepts in
`server_authz`. A server that takes part answers each with the client's
list less what it does not accept or provide, in the client's order, and
leaves out an extension that would be empty (RFC 5878 §1.2, §2.1, §2.2).
A server that does not take part never decodes the lists. A client that
sees an answer list a format it did not offer fails with
`illegal_parameter`; malformed lists are `decode_error`.

For every agreed format the provider sends all its entries of that
format (RFC 5878 Figure 1): the server directly after its ServerHello,
before any authentication, and the client after the server's
ServerHelloDone, once it has verified the server's certificate. The
receiver then requires the
data: a SupplementalData message without `authz_data`, or none at all,
is `bad_certificate` (RFC 5878 §4). Our reading of §4 is that at least one
entry must arrive, not one of every agreed format; a peer may well hold
data of only some of the formats it named. The alerts for a received
`AuthorizationData` follow RFC 5878 §4: one that does not parse (an empty
list or object, a cut entry, a URL that is not printable ASCII, a hash
algorithm outside §3.3 whose hash length is unknown) is
`certificate_unknown`, and an entry of a format not agreed on, known or
not, is `unsupported_certificate`. At most 16 entries are accepted.

This crate never parses, validates or fetches the data. It does not
check an attribute certificate against RFC 5755 or its holder against
the peer's certificate (§3.3.1), does not parse SAML (§3.3.2), and never
dereferences a URL (§3.3.3): fetching, the hash comparison and the
`certificate_unobtainable` and `bad_certificate_hash_value` decisions are
the application's, made after the handshake from
`peer_authorization_data()`, which is empty until the handshake is
complete. The URL formats keep the RFC's `URLandHash`, so a URL travels
with the hash of its object. Received hashes may be MD5 or SHA-1: §3.3
lists both and makes SHA-1 mandatory to support. This crate never builds
or sends either. RFC 9155 deprecates both for TLS 1.2 signatures
because collisions can be produced, and a colliding object behind a URL
would match a hash just as well. `AuthorizationData` constructors and
`AuthzConfig::new` refuse them, and outgoing data is bounded to 16 entries
and 60,000 bytes so that the message, with a user mapping hint, fits one
handshake message.

The data is sent in the clear, and the server's goes out before the
client is authenticated (RFC 5878 §6): configure only data that may be
disclosed to any client that offers the format, and to any server whose
certificate the client accepts. Sessions that exchanged authorization
data are not resumable (see above), which satisfies the §2 requirement
that a resumed session use the original authorization. The converse
remains: a session from a full handshake that agreed on nothing (the
peer did not take part then, or the configuration changed since) can
still be resumed by a client and a server that would now agree, and the
resumed connection carries no data. An empty `peer_authorization_data()`
therefore means "not provided", never "provided and empty"; an
application that needs the data must refuse the connection without it.
An answer to either extension in a resumed ServerHello is ignored, as
there is no SupplementalData to agree on (the same holds for
`user_mapping`). The `Debug` output of `AuthorizationData` shows the
lengths of objects and URLs, not their bytes: a bearer SAML assertion is
a credential, and a URL can carry one (user information, a pre-signed
query).

Interoperability: as for user mapping, no library implements RFC 5878
(GnuTLS 3.8 lists no authorization data type of its own; OpenSSL 3
defines the extension code points only), so the same GnuTLS peer writes
and parses the structures itself. One handshake in each role exchanges
data both ways: a SAML assertion and a SAML assertion URL, or an
attribute certificate and an attribute certificate URL, each URL with
the SHA-256 of its text as the hash, which the receiving GnuTLS side
checks. The library tests add the RFC 5878 §3.2 example as a codec
vector.

### TLS-PWD authentication (RFC 8492)

TLS 1.2 clients and servers can authenticate each other with a user name
and password through the dragonfly key exchange of RFC 8492. As with SRP,
TLS-PWD is off by default and exists only in the native provider: an
application adds suites from
`crypto::native::cipher_suite::ALL_PWD_CIPHER_SUITES` to its provider
(never in `ALL_CIPHER_SUITES` or the defaults) and sets `ClientConfig::pwd`
or `ServerConfig::pwd`. Without both, nothing on the wire changes: a
client without credentials offers no TLS-PWD suite and neither
`pwd_clear` nor `pwd_protect`, and a server without `pwd` never selects a
TLS-PWD suite and ignores the extensions. The code is in
`browntls_core::pwd`, the hooks in the client and server handshakes, and
the arithmetic in `browntls_crypto::pwd` and `browntls_crypto::siv`.

- **Suites.** `TLS_ECCPWD_WITH_AES_128_GCM_SHA256` (`0xC0B0`),
  `_256_GCM_SHA384` (`0xC0B1`), `_128_CCM_SHA256` (`0xC0B2`) and
  `_256_CCM_SHA384` (`0xC0B3`). The GCM records are those of RFC 5288;
  the CCM ones (RFC 6655, 16-byte tag) use the same nonce and record
  layout and the TLS 1.2 AES-CCM record protection of the RFC 8442
  suites, with `browntls_crypto::ccm::Aes128Ccm` and `Aes256Ccm`; kernel
  TLS takes the AES-128-CCM keys but has no AES-256-CCM. The CCM
  suites are in the non-preferred tier, as RFC 9846 places AES-CCM; the
  GCM ones follow the client's order. A TLS-PWD server has no
  certificate (`ConfigBuilder::with_pwd_only`), sends no Certificate,
  an unsigned ServerKeyExchange and no CertificateRequest, and a client
  reports no peer certificates. A configuration that requires client
  certificates never selects a TLS-PWD suite. `Tls12CipherSuite::fips`
  is false for a TLS-PWD suite (and for an SRP one), whatever its
  components claim: no FIPS-approved scheme covers either key exchange.
- **Versions and transports.** TLS 1.2 over TLS only: never DTLS (the
  client does not offer the suites, the server does not select them),
  QUIC or an Encrypted Client Hello. `with_pwd_only` enables TLS 1.2
  alone, as `with_srp_only` does. RFC 8492 §4.2 sketches TLS-PWD for
  TLS 1.3, which browntls does not implement: no TLS 1.3 cipher suite
  is defined for it and its hash `H` depends on the suite the server has
  not chosen when the ClientHello is built; the "TLS 1.3 PRF" that
  derives the password element is not defined to give the
  `len(p) + 64` bits hunting and pecking needs; the key shares reuse the
  ECDHE group code points with another structure, and how a server
  answers an ECDHE share with a PWD one, the `password_salt` exchange
  through a HelloRetryRequest and the interplay with PSK resumption are
  left open; and no implementation exists to test against. The
  `pwd_protect`, `pwd_clear` and `password_salt` code points (29 to 31)
  are known to the TLS 1.3 extension table (ClientHello, and for the
  salt also ServerHello and HelloRetryRequest), so a TLS 1.3 peer that
  sends them is checked like any other. This is a deliberate change to
  TLS 1.3 that holds whether or not TLS-PWD is enabled: before, these
  code points were unknown, so in a CertificateRequest or
  NewSessionTicket they were ignored, in EncryptedExtensions or (for
  the two name extensions) a HelloRetryRequest they were
  `unsupported_extension`, and in a CertificateEntry
  `UnknownCertificateExtension`. Now they are `illegal_parameter` (in a
  CertificateEntry, `DisallowedCertificateExtension`), as RFC 9846 §4.3
  requires for a recognised extension in a message not specified for
  it: stricter, never more permissive.
- **Groups.** P-256, P-384 and P-521. The server takes the first of
  `PwdServerConfig::with_curves` (P-256, P-384, P-521 by default) that
  the client lists in `supported_groups`, or P-256 for a client that
  lists none; without a shared curve it does not select TLS-PWD. The
  client accepts only a group whose ECDHE group its provider has, which
  is the list it sent. The default groups hold X25519MLKEM768 alone and
  `COMPAT_KX_GROUPS` has no P-521, so a client adds the curves it wants
  (`SECP256R1`, `SECP384R1`, `SECP521R1`) to its provider's `kx_groups`,
  and enables TLS 1.2 in its versions. Elements
  are uncompressed only (`ec_point_formats` is not consulted). The
  finite-field groups of §3.2.2 and the brainpool curves are not
  implemented.
- **Password element.** Hunting and pecking (§4.4.1) with the suite's
  hash: `base = HMAC-SHA256(salt, username | password)`, then for
  `counter` from 1, `seed = HMAC-H(0, base | counter)` and `pwd-value`
  from the TLS 1.2 PRF with the label "TLS-PWD Hunting And Pecking" over
  both randoms, `len(p) + 64` bits reduced to `[1, p - 1]`. It runs at
  least 40 rounds whatever round succeeds, keeps the first candidate
  with constant-time selection, tests quadratic residuosity on a blinded
  value (multiplied by a random residue or non-residue squared, RFC 8492
  §4.4.2.1), and replaces the base with a random value once the element
  is found, so the number of HMAC, PRF and exponentiation calls and the
  branches do not depend on the password. The `y` coordinate whose
  parity matches the seed's is chosen without branching. The rare
  password that needs more than 40 rounds (about one in 2^40) costs more
  rounds, which RFC 8492 accepts. The RFC's loop condition
  (`counter <= m`) runs `m + 1` rounds at least; browntls runs `m` = 40,
  which gives the same element (only the first candidate counts). For
  P-521 the PRF yields 7 bits more than `len(p) + 64`; browntls keeps the
  top 585 bits, the literal reading of "the first n bits" (as FIPS 186-4
  B.5.1 and hostap's EAP-pwd take bits); TLS-Attacker 7.14.0a, the one
  other TLS-PWD implementation found, takes 584 (see Evidence).
- **Commit and secret.** `scalar = (private + mask) mod q` with
  `private` and `mask` uniform in `[1, q - 1]` (redrawn while the scalar
  is 0 or 1) and `Element = -(mask * PE)`. A peer scalar must be 1 to
  `len(q)` bytes with `1 < scalar < q`, an element an uncompressed point
  on the curve; a commit whose scalar or element equals ours is a
  reflection (§4.5.1.2, §4.5.1.3). Either side aborts with
  `illegal_parameter` (`PeerMisbehaved::InvalidPwdCommit`) before using
  it, the client before it sends its own commit. `z = x(private *
  (s_peer * PE + E_peer))`, and the premaster secret is `z` without its
  leading zero bytes (§4.6), so its length can leak; with fresh
  `private` and `mask` on every connection this gives no foothold for a
  Raccoon-style attack, as for SRP and TLS 1.2 DHE. A wrong password
  fails at the client's Finished (`bad_record_mac`).
- **Salts.** TLS 1.2 passwords are salted (§3.4): a `PwdRecord` holds
  the salt and the base, never the password (`PwdRecord::new`,
  `generate` with a 32-byte salt, `from_parts` for stored ones), and the
  ServerKeyExchange carries the salt. The base is password-equivalent.
- **User names.** `pwd_clear` carries the name; with
  `PwdCredentials::with_username_protection` the client sends
  `pwd_protect` instead (§4.3): an ephemeral `c` with `1 < c < q - 1`,
  `k = HKDF(NULL, x(c * S), "")` (SHA-256 and a 32-byte AES-SIV key on
  P-256, SHA-384 and 48 bytes on P-384, SHA-512 and 64 bytes on P-521)
  and `x(cG) | AES-SIV(k, name padded with zero bytes to 128 bytes)`. A
  second ClientHello repeats the first one's protection. The server
  lifts `x(cG)` to a point, checks it, and treats a name it cannot
  recover (no key, a wrong key, a failed tag) as an unknown user.
  AES-SIV and CMAC (RFC 5297, RFC 4493, SP 800-38B) are in
  `browntls_crypto::siv`, with AES-128, AES-192 (for P-384's
  AES-SIV-CMAC-384) and AES-256, checked against the RFC and SP 800-38B
  vectors and every Wycheproof AES-CMAC and AES-SIV-CMAC vector. AES-192
  is the block cipher alone (`browntls_crypto::aes::Aes192`) and runs on
  every AES backend but the riscv64 vector one, whose code has only ten-
  and fourteen-round paths; there it uses the portable code. Both
  extensions in one ClientHello are `illegal_parameter`. Protection
  stops a passive observer from reading the name, nothing more: the
  ServerKeyExchange carries the user's salt in the clear and the salt is
  stable (a simulated user's too is fixed per name), so a passive
  observer can link one user's handshakes, and an active attacker can
  learn a protected name by probing `pwd_clear` names and comparing the
  salts. This is inherent to RFC 8492 over TLS 1.2.
- **Text.** User names and passwords are enforced with the OpaqueString
  profile (RFC 8265 §4.2): the string must consist of FreeformClass code
  points (RFC 8264 §8), non-ASCII spaces become U+0020, the result is
  normalised to NFC and checked again, with the CONTEXTJ and CONTEXTO
  rules of RFC 5892 Appendix A, and an empty result is refused. The
  derived property, the context rule data and NFC are those of Unicode
  18.0, generated by `scripts/unicode/generate_tables.py` from the
  Unicode Character Database files of a pinned ICU release; NFC is
  checked against the Unicode conformance file (`NormalizationTest.txt`)
  for every scalar value and sequence, and the profile against the
  generator's reference implementation for every scalar value. A code
  point assigned after Unicode 18.0 is refused as unassigned until the
  tables are regenerated.
- **Unknown users.** By default simulated (§4.5.1.1): the salt and base
  come from HMAC-SHA256 of a server seed and the name, so the salt is
  stable per name; the handshake derives the password element and
  commits as for a known user and fails at the client's Finished as for
  a wrong password. Deriving the salt and base costs 2 to 9 HMAC-SHA256
  blocks (by salt length) in place of the store lookup.
  `UnknownUsers::Reject` answers `unknown_psk_identity`
  (`PeerIncompatible::PwdUnknownUser`) instead, which reveals that the
  name has no record. Keep one seed across restarts with
  `SimulatedUsers::new`. `ServerConnection::pwd_username` (also on the
  unbuffered connection) reports the authenticated name once the
  handshake is complete.
- **Resumption.** None: the server issues no session ID or ticket for a
  TLS-PWD handshake and the client stores no session, so every
  connection proves the password again. RFC 8492 does not define what a
  resumed TLS-PWD session would authenticate.

Evidence. A standard-library Python model written from the RFC
(`crates/browntls-crypto/tests/data/rfc8492/generate.py`, AES through
`openssl enc`) reproduces RFC 8492 Appendix A as corrected by verified
erratum 5727 (the published element came from an earlier draft) and
RFC 5297 Appendix A.1, and generates the P-256, P-384 and P-521 vectors
and username-protection vectors that the crypto tests check. None of the
TLS libraries of the Docker E2E matrix implements RFC 8492; TLS-Attacker
7.14.0a, a protocol analysis framework, does, and the
[extension interoperability](../tests/e2e/README.md#extension-interoperability)
tests run all four suites against it in both roles, on all three curves,
and its `pwd_protect` client against a browntls server. It departs from
the RFC in the choice of the element's y-coordinate (negated on equality,
from the seed's first octet), in rounding n down to whole octets on
P-521, in the order of the two AES-SIV keys and in dropping Z.x's leading
zeros before HKDF; the test image patches those four places, so this is
evidence for everything else (the PRF use, salt, commits, premaster
secret, key schedule, messages and extensions), not for the four readings
themselves. The y-coordinate rests on Figure 3 and Appendix A, the key
order on RFC 5297; the 585 bits and the full-length Z.x are browntls's
own readings of the text, which the patched peer matches by construction
(its secp521r1 scenarios cannot confirm n). A browntls client's
`pwd_protect` is not tested against it: TLS-Attacker's server keeps the
padding as part of the name. Nothing slows down online guessing; an
application should count failed authentications.

### TLS 1.3 protocol rules (RFC 9846)

TLS 1.3 follows RFC 9846, which obsoletes RFC 8446; RFC 6066 supplies
`server_name` and `status_request`. The rules that RFC 9846 tightened, and
where they live:

- Extensions are checked against RFC 9846 Table 1 (`tls13::extensions`;
  extensions outside the table follow the TLS 1.3 column of the IANA
  registry, and TLS 1.2-only ones are allowed in a ClientHello alone;
  `record_size_limit` and `ticket_request` may appear in ClientHello and
  EncryptedExtensions only). A
  recognised extension in a message that may not carry it is
  `illegal_parameter`; one that answers nothing we sent is
  `unsupported_extension`. This covers ServerHello, HelloRetryRequest,
  EncryptedExtensions, CertificateRequest, CertificateEntry and
  NewSessionTicket.
- Versions: a ClientHello whose `supported_versions` offers TLS 1.3, and a
  TLS 1.3 ServerHello or HelloRetryRequest, must carry `legacy_version` 0x0303
  (`protocol_version` otherwise); a `supported_versions` value the client did
  not offer, or below TLS 1.3, is `illegal_parameter`.
- HelloRetryRequest: the server remembers the cipher suite and group it
  selected; the second ClientHello must carry exactly one key share, for that
  group, and still offer that suite (`illegal_parameter`). After a
  HelloRetryRequest the client drops a PSK whose hash differs from the
  selected suite's.
- KeyUpdate (`CommonState::key_update_to_send`, `ConnectionCore::
  maybe_send_key_update`): the answer to `update_requested` is sent once,
  after the received flight is processed and before any further application
  data, however many requests arrived; a side that asked does not ask again
  until a KeyUpdate from the peer arrives (a refresh then rotates only its own
  key); no more than 2^48-1 key updates are sent, after which a peer's request
  is ignored and the public `refresh_traffic_keys` fails. A write that reaches
  the confidentiality limit rotates the key before the write returns; when
  the key cannot be rotated yet (a server's half-RTT data before the client's
  Finished), the record layer takes no more data until it can, and plaintext
  buffered before the handshake stays buffered across the rotation. 0-RTT
  data, which cannot be rekeyed, stops short of the limit. No KeyUpdate (and
  no ticket) is sent after our own `close_notify` (§6.1). The limit is not
  enforced on received records. A peer that keeps requesting updates without
  sending non-empty application data in between is cut off after eight
  requests, a local resource bound.
- Record layer: a protected `change_cipher_spec` record, or one whose value
  is not 0x01, is `unexpected_message`.
- Rejected 0-RTT: a server that declines early data skips the client's
  undecryptable records while their plaintext totals at most
  `max_early_data_size`, or 16384 bytes when that is zero (§4.3.10); each
  record is charged its length less
  the suite's tag and content type byte, an upper bound on its plaintext,
  and at least one byte, so the budget also bounds the number of records
  tried (`RecordLayer::doing_trial_decryption`). One byte more fails with
  `bad_record_mac`. After a HelloRetryRequest no key is tried: records are
  charged their length, at least one byte, and the next one past the budget
  is read as the second ClientHello.
- Alerts: `general_error` (117) exists; `user_canceled` is ignored at either
  level in TLS 1.3 (the peer must follow it with `close_notify`), within the
  same bound as TLS 1.2 warning alerts; every other alert except
  `close_notify` ends the connection whatever its level.
- Tickets: a server sends NewSessionTicket only when the ClientHello offered
  `psk_dhe_ke`, announces a lifetime of at most seven days (one day for
  session-cache tickets, the ticketer's otherwise), sends no ticket when that
  lifetime would be zero, and does not resume a PSK older than it. A client
  discards a ticket with a zero lifetime.
- Signatures: in TLS 1.3 an ECDSA scheme binds its curve (a P-384 key
  cannot verify `ecdsa_secp256r1_sha256`); a client's CertificateVerify must
  use a scheme from the server's CertificateRequest list. A signature inside
  the certificate chain that fails, or uses an algorithm not accepted (MD5,
  SHA-1), is `bad_certificate`; `decrypt_error` is kept for handshake
  signatures.
- Server certificates: an empty Certificate message is `decode_error` when it
  arrives; a non-empty `certificate_request_context` is `illegal_parameter`;
  OCSP responses may come with any entry and are associated with the
  certificate they accompany. The revocation policy controls the check depth.
- Key shares come in `supported_groups` order, and a server that would have
  preferred a group other than the one the client's shares allowed lists its
  groups in EncryptedExtensions (RFC 9846 §4.3.7). Key shares are generated
  per connection and never reused.

Not implemented: RFC 6066 `max_fragment_length` (not "Recommended" in
RFC 9846 Table 1; `record_size_limit` and the local `max_fragment_size`
setting cover the use case).

### Client session resumption

A saved client session (TLS 1.2 session ID or ticket, TLS 1.3 ticket) is
bound to the identities of the `Arc`s that established it: the
configuration's server certificate verifier and its client certificate
resolver (`ClientConfig::client_auth_cert_resolver`). A configuration offers a
stored session only when both are the same objects, compared by address and
held weakly, so the store keeps neither alive and a later allocation cannot
reuse the address while the session exists. A session authenticated with a
delegated credential is offered only while `enable_delegated_credentials` is
set.

A `ClientSessionStore` shared between configurations, or a cloned
configuration given another verifier with
`DangerousClientConfig::set_certificate_verifier`, therefore makes a full
handshake under its own verifier rather than resuming a session another
verifier accepted, and does not reuse a TLS 1.2 session whose client identity
another resolver chose. Configurations that share the verifier and resolver
(for example clones) keep resuming each other's sessions. Equivalent but
distinct verifier objects do not match, and a verifier whose own policy
changes at run time keeps its sessions; give such configurations separate
stores.

Configurations sharing a store still share its slots: an incompatible TLS 1.3
ticket is consumed and dropped (no older ticket or TLS 1.2 session is tried
instead), and the next full handshake replaces the single TLS 1.2 session
kept per server name. This costs resumptions, never verification.

### Post-handshake client authentication (RFC 9846 §4.7.2)

A client offers `post_handshake_auth` when `ClientConfig::
enable_post_handshake_auth` is set (off by default) and its certificate
resolver has certificates. Its traffic state then keeps a copy of the
transcript through its Finished and answers every CertificateRequest at
once, in order, from the resolver: Certificate echoing the request's
context, CertificateVerify over `Transcript-Hash(handshake .. client
Finished, CertificateRequest, Certificate)` when it has a usable key (an
empty Certificate otherwise), and a Finished keyed by the current
`client_application_traffic_secret_N`. Each exchange starts from the
handshake transcript, not from earlier exchanges (§4.5). A
CertificateRequest without our offer is `unexpected_message`, one with an
empty `certificate_request_context` is `illegal_parameter` (§4.4.2); its
extensions are checked as in the handshake. Each answer costs a signature,
so a client answers at most eight requests while the server sends no
application data and then aborts with `unexpected_message`, the same local
resource bound as for KeyUpdate requests. On the client only a record with
application data in it renews either budget: a zero-length application data
record (§5.1) gives the application nothing and does not.

A server learns the offer from the ClientHello (`ServerConnection::
post_handshake_auth_offered`). `ServerConnection::request_client_auth`
needs a completed TLS 1.3 handshake, the offer, a verifier that offers
client authentication, no request still unanswered (one at a time,
which bounds the state kept per connection), and no `close_notify` in
either direction (after the client's, nothing it sends is processed, so a
request would stay unanswered). The request's
`certificate_request_context` is an 8-byte request counter followed by 24
random bytes: unique on the connection and unpredictable (§4.4.2). The
answer may come after any amount of application data or KeyUpdates, but
once its Certificate has arrived the CertificateVerify and Finished must
follow with nothing in between (`unexpected_message` otherwise). The
answer goes through the same checks as the handshake's client
authentication (context echo, `ClientCertVerifier`, scheme from our list,
signature), then a constant-time Finished check (`decrypt_error`). Only
after the Finished does `peer_certificates` change and
`post_handshake_auth_status` become `Authenticated`; an empty Certificate
is `Declined` (and `certificate_required` when the verifier makes client
authentication mandatory). A resumed handshake may be followed by
post-handshake authentication, as §4.4.2 allows.

The unbuffered connections have the same methods
(`UnbufferedServerConnection::{post_handshake_auth_offered,
request_client_auth, post_handshake_auth_status}`,
`UnbufferedClientConnection::post_handshake_auth_responses`) over the same
state and checks (`ConnectionCore::request_client_auth`). The request is
queued like any handshake message, so the next `process_tls_records`
offers it through `EncodeTlsData` before anything else, and a client's
answer leaves through `EncodeTlsData` as soon as the request is processed.

With `ServerConfig::request_client_auth_after_handshake` set, a server
leaves client authentication out of a TLS 1.3 handshake whose client
offered `post_handshake_auth`; other clients, and TLS 1.2, are asked in the
handshake as before. The handshake then completes without a client
certificate even when the verifier makes it mandatory, so the application
must request and check it. RFC 8740 forbids post-handshake authentication
over HTTP/2; the library does not tie either setting to ALPN, the
application chooses.

DTLS 1.3 (RFC 9147 §5.8.4) uses the same offer, state and checks through
`dtls::ServerConnection::{post_handshake_auth_offered, request_client_auth,
post_handshake_auth_status, client_delegated_credential}` and
`dtls::ClientConnection::post_handshake_auth_responses`; DTLS 1.2 has no
post-handshake authentication. The blocking `dtls::UdpServer` and the Tokio
`UdpServer` add `request_client_auth(peer)`, which sends the request at once,
and a `ServerEvent::ClientAuthCompleted` per completed request; a Tokio
`UdpSession` has `request_client_auth`, `client_auth_completed` and
`client_auth_status`. Their clients answer while they read (see
[DTLS 1.3](#dtls-13-rfc-9147) and
[Tokio DTLS](../crates/browntls-tokio/README.md#dtls-over-udp)). The
[Docker DTLS suite](../tests/e2e/README.md#dtls-interoperability) checks
both directions against wolfSSL 5.9.6 with the blocking adapters.
The datagram engine adds the reliability
rules of §7.1. The CertificateRequest is retransmitted until the client's
answer arrives: the server drops it once the answer's Certificate is read,
an implicit acknowledgement. An explicit ACK of it also counts. The client
does not ACK a record that held only CertificateRequest fragments when it
answers it at once. A request that arrives again, because the answer is
still on its way, is acknowledged, so the server stops repeating it. The
answer is a post-handshake flight that the server ACKs and the client
retransmits until then. Each category of post-handshake message has its
own state machine (§5.8.4), and datagrams are reordered, so over DTLS
application data and KeyUpdates that arrive in the middle of an answer are
processed as usual instead of failing it. A KeyUpdate and the answer's
Finished take the same order on both sides, from their message sequence
numbers: the Finished uses the application secret current at that point.
One request at a time remains the rule, although §5.8.4 allows several.
`ServerConfig::request_client_auth_after_handshake` applies to DTLS 1.3 as
to TLS 1.3: a configuration shared by TLS and DTLS servers defers client
authentication on both, so a DTLS handshake with a client that offered
`post_handshake_auth` completes without a client certificate even when
the verifier makes it mandatory. While a live revocation lookup of an
answer is pending, the DTLS engine acknowledges handshake records that it
cannot process yet: a close_notify read meanwhile leaves the
authentication unfinished, and data under the keys of a client KeyUpdate
read meanwhile is lost, so lookups should be resolved promptly or the
connection failed.

### Stateless HelloRetryRequest cookies (RFC 9846 §4.3.2)

`ServerConfig::hello_retry_cookies` (default `None`) holds a
`ProducesTickets` sealer, which should be a dedicated instance with its own
key (for example a separate `TicketRotator` over an AEAD ticket producer).
Creating a connection with the `ServerConfig::ticketer` instance itself as
the sealer fails; a separate sealer sharing the ticketer's key cannot be
detected, but the plaintexts stay disjoint (a ticket starts with a 0 or 1
byte, a cookie with its label), which a unit test pins.
When it is set, a HelloRetryRequest carries a cookie that seals
(`server::cookie`):

```text
"browntls hrr ck1" (domain label, 16 bytes) | issued_at u64 (seconds)
| cipher_suite u16 | named_group u16 | Hash(ClientHello1) <1 byte length>
| legacy_session_id <1 byte length> | server_name <1 byte length>
```

The connection that sent the HelloRetryRequest keeps its state and requires
the second ClientHello to echo the cookie byte for byte
(`missing_extension` if absent, `illegal_parameter` if different). A fresh
server connection, or an acceptor (`Acceptor`, `UnbufferedAcceptor`), whose
first ClientHello carries a cookie opens it instead: it must authenticate
under the sealer (a `TicketRotator` accepts its current or previous key),
carry the label, parse exactly and be at most 60 seconds old
(in either direction, for servers sharing a key); the suite and group must
still be configured, the hash length must match the suite's, and the
ClientHello must repeat the session ID and server name. Any failure is
`illegal_parameter` (RFC 9846 names no alert for a bad cookie; RFC 9147
§5.1 uses `illegal_parameter` for DTLS). The connection then rebuilds the
transcript as `message_hash(Hash(ClientHello1))` followed by the
HelloRetryRequest re-encoded from the cookie (§4.5), takes the cookie's
suite and group as the retry's choice, and continues with the usual
second-ClientHello rules. Like the stateful path, it compares the second
ClientHello with the first only through what the cookie carries (suite,
group, session ID, server name) and through `Hash(ClientHello1)` in the
transcript, which the PSK binders and Finished cover. If the clock fails
while a cookie is issued or opened, the handshake aborts with
`internal_error`. Such a connection ignores change_cipher_spec
records before that ClientHello (within the usual bound), as §4.3.2
requires; ahead of any other first ClientHello they stay
`unexpected_message`. Without a sealer no cookie is sent and one in a first
ClientHello is ignored, as before.

No cookie is sent when the first ClientHello offered 0-RTT: the client's
early data records would reach a fresh connection ahead of its second
ClientHello, so that retry stays stateful. Nor, on a server configured for
ECH (`ServerConfig::ech` or `ech_backend`), when it carried an ECH extension
(GREASE included): the HPKE context and the HelloRetryRequest's ECH extension
cannot be rebuilt from a cookie, so such a server's fresh connection refuses a
cookie whose ClientHello offers ECH (`illegal_parameter`). A server without
ECH ignores the extension and keeps the retry stateless. A cookie can be
replayed during
its lifetime by anyone who saw it; that gives no more than replaying the
second ClientHello would, since the handshake still needs the client's key
share and Finished. TLS cookies are not bound to the client's address:
that is fine over TCP, where the handshake itself proves the address. DTLS
1.3 cookies are, and carry a label of their own, so that neither kind opens
as the other (see [DTLS 1.3](#dtls-13-rfc-9147)).

### Exporters

`export_keying_material` is the RFC 9846 §7.5 exporter (RFC 5705 in TLS
1.2, where it requires the extended master secret). `ConnectionCommon::
export_early_keying_material` is the separate early exporter that §7.5
recommends, from `early_exporter_master_secret` (logged as
`EARLY_EXPORTER_SECRET`; checked against RFC 8448 §4). A client has it from
the moment it offers 0-RTT and loses it if the server rejects 0-RTT, also by
selecting another PSK than the first; a server has it once it accepts 0-RTT.
After a fatal error neither side exports anything. Like 0-RTT data it is not
forward secret and replays with the ClientHello.

`tls_exporter_channel_binding` is the RFC 9266 `tls-exporter` channel
binding: 32 bytes under the label `EXPORTER-Channel-Binding` with an empty
context. RFC 9266 §2 defines it for TLS 1.3 and for earlier versions only
with the extended master secret, which the TLS 1.2 exporter requires
anyway; since browntls never renegotiates, the RFC 9266 §4.2 renegotiation
exclusion does not arise.

`UnbufferedConnectionCommon`, `dtls::ConnectionCommon` and
`quic::ConnectionCommon` have the same three, through the same code
(`ConnectionCore::export_keying_material` and
`ConnectionCore::export_early_keying_material`). An unbuffered, DTLS or QUIC
client builds its ClientHello in `new`, so its early exporter is there as soon
as the connection exists when that ClientHello offers 0-RTT.

In DTLS 1.3 both exporters use the `dtls13` label prefix (RFC 9147 §5.9);
QUIC keeps the TLS 1.3 one. A DTLS server accepts 0-RTT, and so has the early
exporter, only without a cookie exchange: the HelloRetryRequest that carries a
cookie rejects 0-RTT and withdraws the client's early exporter, as a DTLS 1.2
HelloVerifyRequest does. DTLS 1.2 has no 0-RTT and no early exporter. A
`quic::Driver` server has it, like the 0-RTT keys, only after the caller
accepted the client's transport parameters; refusing the peer's parameters
withdraws it on either side. With the `key-log` feature the tests compare the
early exporter on both transports with a separate derivation from the logged
`EARLY_EXPORTER_SECRET`.

`KernelConnection` has the same three methods. The exporter secrets stay in
userspace at the handover and no key update changes them, so both sides
still export the same values.

### TLS 1.3 external PSKs

External pre-shared keys (RFC 9846 §4.3.11) live in `browntls_core::psk`. An
`ExternalPsk` carries its identity, key, hash (SHA-256 or SHA-384) and
optional restrictions: one cipher suite, one server name, one ALPN protocol.
A caller may also attach an opaque local key generation with
`with_key_generation`; each endpoint applies its own value independently, and
it is not sent in the handshake.
A client lists its keys in `ClientConfig::external_psks`; a server finds them
through a `ResolvesExternalPsk` in `ServerConfig::external_psks`
(`with_external_psks_only` builds a server without a certificate).

- Key exchange: only `psk_dhe_ke`. The `psk_ke` mode, which gives up forward
  secrecy (RFC 9257), is neither offered nor accepted; a server ignores the
  PSKs of a client that offers only `psk_ke`.
- Client: a resumption ticket comes first, then the external PSKs in
  configuration order, each with an obfuscated ticket age of zero and a
  binder over the hash of the first offered suite it is usable with, under
  the `ext binder` label (`imp binder` for imported keys, `res binder` for
  tickets). After a HelloRetryRequest only the PSKs usable with the selected
  suite are offered again. The key schedule then continues with the
  negotiated suite (which may differ from the binder's in everything but
  the hash).
- Server: the first offered external PSK usable with a suite the server
  could select narrows the suite choice to the suites it is usable with (the
  server "MUST ensure that it selects a compatible PSK (if any) and cipher
  suite"). Of the first 16 identities, the first that names a usable external
  PSK or ticket is selected and only its binder is checked, in constant time;
  a wrong binder is `decrypt_error`. An identity whose binder length is not
  that of the key's hash is passed over. Ordinary external PSK authentication
  uses the key alone. When a TLS 1.3 client offered a `psk_dhe_ke` PSK
  and none was selected, a server without a certificate fails with
  `decrypt_error`, the alert of a wrong binder, or with
  `unknown_psk_identity` under `reveal_unknown_psk_identities` (see below);
  otherwise (no PSK offered, `psk_ke` only, or TLS 1.2)
  it fails as any server without a certificate does, with `unrecognised_name`
  when the client sent a server name and `access_denied` otherwise. A client
  that offers TLS 1.3
  only and a PSK may omit `signature_algorithms` (RFC 9846 §4.3.3); it is
  then served by PSK only. Only servers configured with external PSKs defer
  the missing-certificate failure to after PSK selection.
- 0-RTT: off by default for external PSKs (RFC 9257). `with_early_data`
  enables it per key; the key needs a provisioned suite and must be the first
  offered, and the server checks suite and ALPN protocol against the
  provisioned ones (RFC 9846 §4.3.10). The server also requires a live
  per-credential cutoff and an application-supplied atomic replay policy.
  Missing or uncertain policy declines early data. Deployments sharing a
  credential share the policy's authoritative state and retain its marks
  through the last possible acceptance time. Applications still need
  replay-safe request semantics.
- Importer (RFC 9258): a key configured with `imported(context)` is used
  only through the importer. The client offers one `ImportedIdentity` per
  hash of its TLS 1.3 suites (target protocol TLS 1.3, target KDF
  `HKDF_SHA256` or `HKDF_SHA384`), with `ipskx = HKDF-Expand-Label(
  HKDF-Extract(0, epsk), "derived psk", Hash(ImportedIdentity), L)` under the
  EPSK's hash; the server parses the identity, resolves its external identity
  and requires the same context. The EPSK's hash must be that of one of the
  provider's TLS 1.3 suites, even when the key is imported for another
  hash: a SHA-256 key imported for `HKDF_SHA384` needs a SHA-256 suite in
  the provider beside the SHA-384 one. Stream TLS and QUIC use the TLS 1.3
  target and importer label. DTLS uses the DTLS 1.3 target and `dtls13`
  label. The derivation is checked against independent HMAC computations
  and across providers, and against Botan in the Docker tests. Deployments
  that used browntls's earlier TLS-labelled DTLS importer must upgrade both
  DTLS endpoints together.
- Certificate authentication with an external PSK ([RFC 9973],
  `tls_cert_with_extern_psk`, 0x0021) is opt-in on both sides
  (`cert_with_extern_psk`). The client prefers a fresh handshake when it has
  an eligible key. Its offer excludes resumption tickets and 0-RTT. The
  server refuses an offer with more than 16 distinct identities before any
  session-store lookup or ticket decryption. For an accepted offer it scans
  every distinct identity for recognizable tickets without consuming stateful
  tickets; repeated identities count once. An over-limit offer, a recognizable
  ticket or a bad binder for the selected external PSK triggers
  `illegal_parameter`. External key resolution
  and selection remain limited to the first 16 identities. An opaque identity
  the server cannot recognize is handled as an unknown external identity.
  The in-memory cache reads only the stored version. Custom
  `StoresServerSessions` implementations can override `session_version()`
  to avoid fetching a full value for the scan.
  The extension combines the key exchange and external PSK in the TLS key
  schedule. Server authentication still uses Certificate and CertificateVerify
  with a certificate or configured raw public key. The server can also request
  client authentication. The external PSK contributes to confidentiality.
- With ECH, the real external identity and extension are in the inner
  ClientHello. Without ECH, an observer can associate repeated uses of the
  same identity. Rotate identities as appropriate for the deployment. The
  retry must repeat the extension on the effective hello or fail. Retry cookies
  carry that decision, so an upgrade rejects old in-flight retry cookies.
- For a client that requires fresh RFC 9973 on every connection, set
  `cert_with_extern_psk`, `require_cert_with_extern_psk`, and
  `require_external_psk` to `true` and use
  `client.resumption = Resumption::disabled()`. Set
  `server.require_cert_with_extern_psk = true` to require a fresh handshake
  on the server too. Use a server config with a credential and an external
  key resolver. Strict servers issue no tickets and use the configured
  verifier for any client authentication. Both configs apply through the
  buffered, unbuffered, Tokio, QUIC and DTLS APIs.
- The server's resolver or acceptor can inspect the visible hello with
  `ClientHello::offers_cert_with_extern_psk()`. Treat this as an
  unauthenticated routing signal. On both sides
  `CommonState::negotiated_cert_with_extern_psk()` reports fresh RFC 9973
  after the handshake completes. A resumed connection can report the
  inherited external identity through `external_psk_identity()`.
- `CommonState::external_psk_identity` reports the key used, once the peer's
  Finished has verified (until then the peer has not proven it holds the
  key); such a handshake is `HandshakeKind::Full`. A peer that offers or
  accepts external PSKs may still complete a handshake without one;
  `require_external_psk` (client and server) refuses that with
  `handshake_failure` (`decrypt_error` from a server whose client offered
  PSKs it did not select, see below), otherwise the application must check
  `external_psk_identity` after the handshake. With it, a client offers only
  tickets from external-PSK sessions and a server passes over other tickets;
  TLS 1.2 is refused.
- Tickets: a ticket issued on a connection that used an external PSK records
  the PSK's identity, importer context and a per-ticket verifier derived from
  the raw key, optional key generation and that ticket's resumption secret
  (in the server's encrypted ticket and in the client's
  `Tls13ClientSessionValue`). Resuming it reports the same
  `external_psk_identity` (as `HandshakeKind::Resumed`) and counts for
  `require_external_psk`. The client offers such a ticket only while the PSK
  is configured, usable for the connection and still verifies; the server
  resolves the identity again and applies the same check. Changing either the
  key bytes or the optional generation therefore invalidates existing tickets;
  removing the key does too. Identity-only ticket records from older browntls
  revisions fail closed rather than resuming without a key binding.

[RFC 9973]: https://www.rfc-editor.org/rfc/rfc9973.html

RFC 9257 guidance and what browntls enforces:

- Keys shorter than 128 bits are refused (`ExternalPsk::MIN_KEY_LEN`); the
  entropy of a key cannot be measured, and a low-entropy secret such as a
  password must not be used as a PSK (it needs a PAKE).
- A PSK must be known to exactly two parties, and a node that acts as client
  and as server must use distinct PSKs for the two roles: sharing a key more
  widely lets any holder impersonate any other (including reflection of a
  connection back to its sender). browntls cannot see this; it is a
  provisioning rule for the application.
- Identities are sent in clear and can link connections of one client;
  choose identities that reveal nothing and, where linkability matters, are
  not stable. The resolver receives unauthenticated identities and should
  not leak through timing or errors which identities exist. A server that
  needs a PSK (no certificate, `require_external_psk` or
  `require_cert_with_extern_psk`) hides them by default:
  - When it selects none of the offered PSKs (unknown identities, unusable
    keys, tickets it will not resume) it answers as for a known identity
    with a wrong binder, `decrypt_error` (`illegal_parameter` with an RFC
    9973 offer); RFC 9846 §6.2 lets it send that instead of
    `unknown_psk_identity`. It first computes the first offer's binder with
    a decoy key, so that the work done is similar (not the same: a real key
    may need an import step). A client that offered no PSK still gets
    `handshake_failure`.
  - The first offered PSK it knows narrows the suite choice before any
    binder is checked (RFC 9846 §4.3.11), so the suite of a
    HelloRetryRequest (forced by a key share the server does not take, or
    by a DTLS cookie) would tell a known identity from an unknown one. On a
    first ClientHello that needs a retry, such a server therefore runs PSK
    selection first, taking no ticket from its session cache: a wrong
    binder fails then, and an offer from which nothing would be selected is
    refused then, with the alert above. A client that holds a key sees no
    difference. Before a DTLS 1.3 cookie exchange this costs, per
    ClientHello (whose address is not yet verified), up to 16 ticket
    lookups or decryptions, each followed for a ticket bound to an external
    PSK by a resolver call and a key-tag derivation, possibly a key import,
    and a binder (a hash of the ClientHello and an HMAC).
  - Hiding is against clients that hold no key or ticket for the server. A
    client that holds one can list a guessed identity before it: a known
    guess fails its binder, an unknown one is passed over for the client's
    own key (RFC 9846 §4.3.11 requires both).
  - `ServerConfig::reveal_unknown_psk_identities` answers
    `unknown_psk_identity` instead, and selects only after the retry.

  A server that can fall back to its certificate cannot hide them: an
  unknown identity is passed over for a certificate handshake (RFC 9846
  §4.3.11 says to ignore it), while a known identity with a wrong binder
  must abort the handshake.
- A server that holds an external PSK and a certificate authenticates with
  the PSK when one is offered; the PSK proves only possession of the key,
  not any certificate identity.

### TLS 1.2 pre-shared keys (RFC 4279, opt-in)

The TLS 1.2 PSK cipher suites authenticate both peers with a pre-shared key
instead of certificates: `PSK` (RFC 4279 §2, RFC 5487, RFC 6655 §4, RFC
7905), where the traffic keys come from the key alone, and `ECDHE_PSK` (RFC
5489, RFC 7905, RFC 8442), which adds an ephemeral ECDH exchange and so
forward secrecy. They are off by default and take two opt-ins: the suites
in the provider's `cipher_suites` (no default list has them; the native
provider's `TLS12_PSK_CIPHER_SUITES` has all eighteen, the RustCrypto
provider's its four AES-GCM and two ChaCha20-Poly1305 suites), and keys in
`ClientConfig::tls12_psks` and
`ServerConfig::tls12_psks` (`with_tls12_psks_only` builds a server without
a certificate). The module `browntls_core::psk::tls12` documents the API.

| Suites | Specification | Native | RustCrypto |
|---|---|---|---|
| `TLS_ECDHE_PSK_WITH_AES_{128_GCM_SHA256,256_GCM_SHA384}` | RFC 8442 | yes | yes |
| `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` | RFC 7905 | yes | yes |
| `TLS_ECDHE_PSK_WITH_AES_128_{CCM,CCM_8}_SHA256` | RFC 8442 | yes | no |
| `TLS_ECDHE_PSK_WITH_AES_{128,256}_CBC_{SHA,SHA256/SHA384}` | RFC 5489 | yes | no |
| `TLS_PSK_WITH_AES_{128_GCM_SHA256,256_GCM_SHA384}` | RFC 5487 | yes | yes |
| `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` | RFC 7905 | yes | yes |
| `TLS_PSK_WITH_AES_{128,256}_{CCM,CCM_8}` | RFC 6655 | yes | no |
| `TLS_PSK_WITH_AES_{128_CBC_SHA256,256_CBC_SHA384}` | RFC 5487 | yes | no |

Left out: the `DHE_PSK` and `RSA_PSK` suites of the same RFCs, among them
RFC 6655's `TLS_DHE_PSK_WITH_AES_*_CCM` and `TLS_PSK_DHE_WITH_AES_*_CCM_8`
and RFC 7905's `DHE_PSK` and `RSA_PSK` ChaCha20-Poly1305 suites (RFC 10015
forbids finite-field Diffie-Hellman and RSA key transport in TLS 1.2), and
the `NULL` suites (RFC 9325 §4.1). RFC 6655's certificate suites
(`TLS_RSA_WITH_AES_*_CCM*`, `TLS_DHE_RSA_WITH_AES_*_CCM*`) are not PSK
suites and fall under the same RFC 10015 exclusion.

- Keys: a `Tls12Psk` is a type of its own, not an `ExternalPsk`: RFC 9258
  §1 asks for separate keys for TLS 1.3 and earlier versions. Identities
  are 1 to 65,535 bytes and keys 16 to 1,024 bytes; the key bytes are wiped
  on drop and never shown by `Debug`. A key can be restricted to one server
  name, which the server checks against the client's `server_name`.
- Client: it offers the PSK suites only when it has a key usable for the
  server name (never with ECH, which offers TLS 1.3 only), uses the first
  such key and ignores the server's identity hint (RFC 4279 §5.2). The
  ClientKeyExchange carries the identity, then for `ECDHE_PSK` its ECDH
  share. With a key shorter than 192 bits it offers no AES-256 suite (RFC
  8442 §5, applied to the AES-256 suites of RFC 5487 and RFC 6655 too). The
  ChaCha20-Poly1305 suites take any accepted key: RFC 7905 sets no such
  bound, and its 256-bit cipher key is not held to the AES-256 rule. A
  ServerHello that acknowledges an extension about certificates is refused
  with a PSK suite, as no certificate follows, except `status_request`:
  RFC 6066 §8 lets a server acknowledge it and send no CertificateStatus
  (Botan does so whenever the client offers it), and the PSK states accept
  no CertificateStatus.
- Server: it selects a PSK suite only when TLS 1.2 is negotiated, it has a
  resolver and the client offered one of its PSK suites; a TLS 1.2 client that
  offers PSK suites may leave out `signature_algorithms` (and, for the `PSK`
  suites, `supported_groups`), and is then served only with them. It sends no
  Certificate or CertificateRequest (RFC 4279 §2): the client certificate
  verifier is not consulted. The ServerKeyExchange is sent when the suite is
  `ECDHE_PSK` (the hint, possibly empty, and the ECDH parameters, unsigned) or
  when the resolver gives an identity hint (`PSK`); RFC 4279 §5.2 says not to
  send one unless an application profile asks for it. The identity of the
  ClientKeyExchange is resolved with `ResolvesServerTls12Psk`. A wrong key
  fails at the client's Finished, which does not decrypt (`bad_record_mac`;
  over DTLS the record is dropped and the client's retransmissions go
  unanswered). By default an identity the resolver does not know, a key
  restricted to another server name and a key shorter than 192 bits with an
  AES-256 suite fail the same way: RFC 4279 §2 lets a server "continue the
  protocol as if the PSK identity existed but the key was incorrect", and the
  server does so with a random 256-bit decoy key, so that a client cannot
  probe which identities exist. (RFC 4279 names `decrypt_error` for that
  failure, assuming a Finished that decrypts but does not verify; with an
  AEAD suite a wrong key fails at the record layer, and the point is that
  both cases look alike.) `ServerConfig::reveal_unknown_psk_identities`
  answers the first two with `unknown_psk_identity` and the third with
  `insufficient_security` instead, at once. Either way the resolver should
  take the same time whether or not an identity exists.
- Suite order: a server ranks the `PSK` suites, which have no forward
  secrecy, after every other suite it could select (RFC 9325 §4.1), then
  applies its usual order within each tier, so an `ECDHE_PSK` suite competes
  with the certificate suites and a `PSK` suite is chosen only when nothing
  else is common. A server that enables TLS 1.3 negotiates it with every
  client that offers it; a server without a certificate should enable
  TLS 1.2 alone.
- The premaster secret is `uint16 N, other_secret, uint16 N, psk` (RFC 4279
  §2, RFC 5489 §2), where `other_secret` is N zero bytes for `PSK` and the
  ECDH shared secret for `ECDHE_PSK`; the extended master secret (RFC 7627)
  and Encrypt-then-MAC (RFC 7366) apply as for the certificate suites.
- After the handshake `CommonState::external_psk_identity` names the key
  (once the peer's Finished has verified), and `require_external_psk`, on
  either side, accepts such a handshake. It also narrows TLS 1.2 to the PSK
  suites before one is chosen: the client offers no other TLS 1.2 suite and
  the server chooses among the PSK suites alone, so a certificate suite
  ranked first cannot displace one. Sessions of a PSK suite are not
  resumed: the server issues no session ID or ticket and the client stores
  none, so a removed or replaced key takes effect at once.
- The AES-CCM suites use the explicit nonce of RFC 6655 §3 (the AES-GCM
  layout of RFC 5288), the SHA-256 PRF also with AES-256 (RFC 6655 §4) and
  the integrity limits of RFC 9147 Appendix B (2^7 failed records for every
  CCM_8 suite, whose 64-bit tag sets the bound whatever the key size); the
  AES-128-CCM keys are exported for kernel TLS (`TLS_CIPHER_AES_CCM_128`,
  with the IV at the next record's explicit nonce, as for AES-GCM), the
  CCM_8 and AES-256-CCM keys are not (the kernel has no cipher for them).
  `browntls_crypto::ccm::Aes256Ccm8` is the AEAD_AES_256_CCM_8 of RFC 6655
  §6.2. The ChaCha20-Poly1305 suites use the nonce of RFC 7905 §2 (sequence
  number XOR the key block's 12-byte IV, nothing explicit on the wire), as
  the certificate ChaCha20-Poly1305 suites do, and export their keys for
  kernel TLS. DTLS 1.2 takes the suites too (RFC 6655, RFC 7905 §2 and RFC
  8442 §3 name it).
- What browntls cannot enforce (RFC 9257): a key known to exactly two
  parties, with at least 128 bits of entropy (a password is not a key), and
  identities that reveal nothing private; they are sent in clear and link
  connections.

### Optional ClientHello extensions

- `record_size_limit` (RFC 8449), both sides, TLS 1.3 and 1.2, on by
  default (`ClientConfig::record_size_limit`,
  `ServerConfig::record_size_limit`, default 16385): the client announces
  the configured value, lowered to the protocol maximum (2^14 + 1 when TLS
  1.3 is offered, 2^14 otherwise); a server answers only a client that sent
  it, in EncryptedExtensions (TLS 1.3) or the ServerHello (TLS 1.2), with
  its value lowered to the negotiated version's maximum. Once negotiated,
  records we send carry at most the peer's limit of plaintext (minus one in
  TLS 1.3, whose limit counts the content type) or `max_fragment_size` less
  the header, whichever is smaller (`MessageFragmenter`); protected records
  the peer sends that exceed our limit (TLS 1.3: the whole
  `TLSInnerPlaintext`, including padding) end the connection with
  `record_overflow`. If the server acknowledges the extension, the TLS 1.3
  client checks all authenticated records carrying EncryptedExtensions.
  If the server omits it, the protocol limit applies. A peer value below
  64 is `illegal_parameter`, including when the server declines the
  extension. Higher peer values are capped at the protocol maximum.
  A configured value below 64 fails connection creation
  (`Error::BadRecordSizeLimit`). The new handshake's cap applies to its
  handshake and application keys. Stream TLS 1.3 ticket 0-RTT uses the
  server receive cap from the ticket-issuing connection. Older server
  sessions without the cap can resume without early data. External PSKs
  use the cap provisioned on both peers with
  `ExternalPsk::with_early_data_record_size_limit` (default 16385).
  DTLS 1.2 and 1.3 support the extension through opt-in
  `dtls::Settings::with_record_size_limit`. The effective send cap
  composes with the datagram MTU and CID overhead. Protected handshake
  fragments, acknowledgements and application data share the cap.
  Application sends remain one datagram. An authenticated record over
  the negotiated limit fails with `record_overflow`; DTLS 1.2 CID and
  DTLS 1.3 count the entire inner plaintext.
- `ticket_request` (RFC 9149), TLS 1.3 only: the client sends
  `ClientConfig::tls13_ticket_request` (default none) when it offers TLS
  1.3; the server sends at most `resumption_count` tickets for a resumed
  session and `new_session_count` otherwise, never more than
  `send_tls13_tickets`, and announces that number as `expected_count` in
  EncryptedExtensions. The extension in a ServerHello or HelloRetryRequest
  is `illegal_parameter` (TLS 1.3) or `unsupported_extension` (TLS 1.2).
  A client's requested counts are clamped to
  `max_tls13_tickets_per_connection` (default 8, valid 0–255). The client
  accepts the first that many valid tickets across the entire connection,
  including after kernel handoff, and ignores further valid tickets without
  deriving or storing them. Zero disables ticket storage. Invalid ticket
  messages still fail through the ordinary protocol checks.
- GREASE (RFC 8701, `msgs::grease`), client, opt-in
  (`ClientConfig::enable_grease`, default off until the GnuTLS end-to-end
  scenarios have run with it): random per-connection GREASE values first in
  the cipher suites, `supported_groups`, `key_share` (a one-byte share),
  `supported_versions`, `signature_algorithms` and `psk_key_exchange_modes`,
  plus an empty GREASE extension first and a one-byte one after every other
  extension but `padding` and `pre_shared_key`. A second ClientHello repeats
  the values, but drops the GREASE key share when the HelloRetryRequest
  named a group. The values never enter the lists the server's choices are
  checked against, so a server selecting one fails as for any value not
  offered (`illegal_parameter`, or `unsupported_extension` for an
  extension). ALPN is not GREASEd. A browntls server ignores GREASE values
  like any unknown value.
- GREASE (RFC 8701 §4.1), server, opt-in (`ServerConfig::enable_grease`,
  default off like the client's: a client that mishandles unknown values
  would fail client authentication or lose its tickets). It covers the two
  TLS 1.3 messages whose extension points a server offers. A
  CertificateRequest, in the handshake or after it (also the one an
  offloaded connection hands to kernel TLS), lists a GREASE signature scheme
  first in `signature_algorithms` and carries an empty GREASE extension
  first and a one-byte one last; a NewSessionTicket carries the same two
  extensions. The values are drawn for each message, and the two extension
  types of a message differ. The GREASE scheme is never in the list a client
  CertificateVerify is checked against, so a client signing with it fails as
  for any scheme not offered (`illegal_parameter`); a Certificate entry
  extension of a GREASE type is refused like any unknown one. Nothing goes
  into the ServerHello, HelloRetryRequest, EncryptedExtensions or
  Certificate, where a client must reject GREASE (§3.1), into TLS 1.2
  messages (§4.1 names TLS 1.3 only), or into exported authenticator
  requests (RFC 9261). A browntls client ignores a server's GREASE values
  like any unknown value: unknown extensions of both messages are skipped,
  and an unknown signature scheme is passed on with the others to
  `ResolvesClientCert::resolve` and `SigningKey::choose_scheme`. The
  built-in keys choose only schemes they implement; a custom key must not
  choose a scheme it does not know. The option needs no API of its own
  above the protocol crate: the acceptors of `browntls-tokio` (buffered and
  unbuffered) take the configuration as it is, and the facade re-exports it
  as `browntls::ServerConfig::enable_grease`.
- `padding` (RFC 7685), client: by default
  (`ClientHelloPadding::AvoidProblematicLengths`) a ClientHello handshake
  message of 256 to 511 bytes is padded to 512 bytes, or 513 to 515 bytes
  from 509 to 511 where the four-byte extension header does not fit
  (RFC 7685 §4);
  `AtLeast(n)` pads to at least `n` bytes first; `Disabled` never pads. The
  extension comes right before `pre_shared_key`, which stays last, and is
  sized with the binders in place. A server ignores its content.

### External session and identity binding (RFC 8844)

`browntls_core::external_binding` implements `external_id_hash` (55) and
`external_session_id` (56) on both sides, in TLS 1.2 and 1.3, for
protocols that signal a session out of band (SDP `tls-id`, WebRTC identity
assertions). The module documentation is the reference; in short:

- `ClientConfig::external_binding` and `ServerConfig::external_binding`
  (default `None`, feature off) hold an `ExternalBinding`: our hash and
  `tls-id` to send, the peer's to expect, and `require_peer_support`. The
  values belong to one connection, so the application clones its base
  configuration per connection. A server choosing its configuration finds
  the client's values on the `ClientHello` view of `Acceptor`,
  `UnbufferedAcceptor` and the Tokio `LazyConfigAcceptor`.
- No resumption and no 0-RTT: a connection with a binding neither offers
  nor accepts a ticket or TLS 1.2 session ID, issues no NewSessionTicket,
  ticket or cacheable session ID, and stores nothing it receives, so a
  later connection, bound or not, cannot resume it either. RFC 8844 §5
  forbids using security-sensitive information from one TLS connection in
  another, even of the same signaling session, and a resumed handshake
  would skip the verifier in which applications pin the signaled
  certificate fingerprint (which §3.2 and §4.3 require in addition). A
  bound client sends no early data even with `enable_early_data`: it
  checks the server's answer only in EncryptedExtensions, after the server
  has read the data. External PSKs, provisioned by the application rather
  than left by a connection, keep working (without early data).
- Wire rules: `external_id_hash` is 0 or 32 bytes, `external_session_id`
  20 to 255 bytes; anything else is `decode_error`, for any server, since
  the hello decoder parses both. With a binding configured, a client
  always sends `external_id_hash`, empty without an assertion of its own
  (RFC 8844 §3.2), and `external_session_id` when it has a `tls-id`. The
  server answers only what the client sent, in the TLS 1.2 ServerHello or
  the TLS 1.3 EncryptedExtensions, `external_id_hash` likewise always
  (empty without an assertion); either extension in a TLS 1.3 ServerHello
  is `illegal_parameter`, an unsolicited one in a TLS 1.2 ServerHello
  `unsupported_extension`. After a stateful HelloRetryRequest the second
  ClientHello must repeat the first's values
  (`PeerMisbehaved::ExternalBindingChangedOnRetry`); after a stateless one
  (cookies) the server starts afresh, checks the second ClientHello
  against its expectations, and the first is bound by the transcript hash
  the cookie carries.
- Checks: a mismatch is `illegal_parameter`; an absent extension is
  accepted unless `require_peer_support` is set (`missing_extension` in TLS
  1.3, `handshake_failure` in TLS 1.2). Without an expectation nothing is
  compared, and the application checks the values reported by
  `peer_external_id_hash` and `peer_external_session_id` itself. A client
  that expects the server's `tls-id` without sending its own fails
  connection creation (`Error::InconsistentExternalBinding`).
- ECH: both values go in the ClientHelloInner only. A client checks
  nothing after a rejection; a server checks the ClientHello it answers
  even when it rejects an offer (it cannot tell GREASE from a stale real
  offer), so a server that requires support refuses a stale offer's outer
  hello with `missing_extension` instead of sending retry configurations.
- Security: the extensions bind the connection to the signaling session
  but do not by themselves authenticate the signaling peer. Without
  identity assertions, `external_session_id` prevents the session splicing
  (unknown key-share) attack of RFC 8844 §4, if the signaling channel
  delivers the `tls-id` values with integrity. Session concatenation (§5)
  within one connection is prevented by identity systems (WebRTC or SIP
  identity, that is `external_id_hash` with assertions the application
  verifies), but two back-to-back connections through an attacker remain
  possible; defending against concatenation also requires that peers
  cannot claim other entities' certificate fingerprints (§6). With
  identity assertions, TLS peer identities cannot be misrepresented even
  by an attacker that modifies signaling (§6).

### Cached information (RFC 7924)

`cached_info` (module `browntls_core::cached_info`) lets a TLS 1.2 client
that kept the server's Certificate or CertificateRequest message from an
earlier handshake offer its fingerprint, and a server whose message has that
fingerprint send the fingerprint in its place. Both object types are
implemented: `cert` (1) and `cert_req` (2). TLS 1.3 never uses it: the
extension may appear in a ClientHello offering both versions, a TLS 1.3
server ignores it, and in any TLS 1.3 server message it is
`illegal_parameter` (`tls13/extensions.rs`). Both sides are off by default.

API:

- Client: `ClientConfig::cached_info: Option<Arc<dyn
  ClientCachedInfoStore>>` (default `None`). The trait has `lookup(server
  name, type)`, returning the objects to offer, most preferred first, and
  `insert(server name, object)`. `ClientCachedInfoMemoryCache::new(max
  servers, per server)` is the built-in store (`std`): it evicts the server
  name inserted longest ago, and within a name and type the object inserted
  longest ago; it holds at most `max_servers * per_server * 2` messages of
  at most 64 KiB each. `CachedObject::new(provider, type, message)` builds
  an object from a complete TLS 1.2 handshake message (header included) and
  computes its fingerprint; there is no way to supply a fingerprint, and
  the message must be exactly one well-formed message of the type (a
  Certificate with at least one certificate). Applications may provision
  objects themselves (the constrained-device case of RFC 7924 §1).
- Server: `ServerConfig::cached_info: ServerCachedInfoPolicy`, one switch
  per type (`cert`, `cert_req`), both off by default.
- Both sides and every connection type (buffered, unbuffered,
  `browntls-tokio`): `CommonState::cached_info_replaced()` reports which
  messages of this handshake travelled as fingerprints.
- `cached_info::fingerprint(provider, message)` is the SHA-256 of a complete
  handshake message (RFC 7924 §5, checked against Appendix A), taken from
  the provider's cipher suites.

Rules:

- A ClientHello that offers TLS 1.2, with a store configured, carries at
  most `MAX_OFFERED_PER_TYPE` (4) objects of each type the store returns for
  the server name (not with an ECH offer, nor on QUIC, which offer TLS 1.3
  only); a second ClientHello repeats the first one's offer, and there is no
  extension when the store has none. A TLS 1.2 server that sees an offer
  computes the fingerprint of the Certificate its resolver selected and of
  the CertificateRequest it is about to send, and replaces a message by
  `opaque hash_value<1..255>` (the 32-byte fingerprint) only when its policy
  allows the type and the client offered exactly that fingerprint; it then
  lists the type in its ServerHello. Unknown types, hashes of another length
  and stale fingerprints are skipped: the message goes in full and the type
  is not listed (RFC 7924 §4). A resumed handshake never answers.
- The client accepts in the ServerHello only types it offered objects of,
  each once (otherwise `illegal_parameter`); the extension without an offer
  is `unsupported_extension`; a malformed extension body is
  `decode_error`. In a full handshake an acknowledged Certificate or
  CertificateRequest is read only in its hash form: a full message in its
  place is `decode_error`, and a fingerprint matching no offered object of
  that type, or of another length, is `illegal_parameter`. A hash form the
  server did not acknowledge is parsed as a full message and fails as a
  malformed one (`decode_error`). An acknowledgement in a resumed handshake,
  which has neither message, is ignored; a `cert_req` acknowledgement
  without a CertificateRequest is not an error.
- Transcript: both sides hash each message as it was sent, the hash form
  when replaced (RFC 7924 §7, second paragraph), so Finished, the extended
  master secret session hash and a client CertificateVerify cover the
  fingerprint, not the restored message.
- A restored message is processed exactly as a received one: the restored
  chain is verified at the current time with the configured verifier, as a
  received chain is, becomes `peer_certificates()` and the peer
  chain of the session stored for resumption, and its leaf key verifies the
  ServerKeyExchange signature. A restored CertificateRequest drives client
  certificate selection like a received one.
- The client stores messages received in full only after the handshake
  completed (the server's Finished verified, after the chain): a failed
  handshake stores nothing, and a restored message is never stored again.

Security analysis:

- The server still proves possession of its private key. browntls has no
  TLS 1.2 RSA or static Diffie-Hellman key exchange (RFC 10015): every TLS
  1.2 suite is ECDHE with a signed ServerKeyExchange, which the client
  checks against the leaf key of the restored chain. A server that has not
  the key of the cached certificate cannot complete the handshake, whatever
  fingerprint it sends.
- Being cached never makes a chain trusted: it is verified as if received,
  so a chain that has expired or lost its trust anchor since it was cached
  fails as it would in full. Only the client's own store is consulted, and a
  fingerprint must equal one the client offered, all 32 bytes.
- A wrong, injected or replayed fingerprint can only make the handshake
  fail: it selects among the client's own offered objects (any other is
  `illegal_parameter`), and an attacker who changes the ServerHello or the
  hash form changes the transcript, so Finished fails. An attacker
  substituting one offered object for another still needs the server's
  key for the ServerKeyExchange signature.
- Cache poisoning: only messages received in full in a handshake whose
  Finished verified, after their chain verified, are inserted, so a store
  holds what an authenticated server sent. An application store may return
  anything; offering it is harmless for the same reasons, and objects of
  another type are dropped before the offer.
- Privacy: fingerprints travel in the clear in the ClientHello, so an
  observer can link the client's connections to a server and learn which
  certificate it saw (RFC 7924 §7); the extension is therefore off by
  default and not offered with ECH (a GREASE ECH extension does not
  suppress it, since it hides nothing). The memory store keeps fingerprints
  per server name only in memory.
- Resource bounds: a server compares one fingerprint per type against at
  most the 65535 bytes of the client's list, and hashes at most two of its
  own messages per handshake; the built-in store is bounded as above; a
  client offers at most eight objects.
- Interactions: TLS 1.2 OCSP stapling (CertificateStatus) and SCTs (in the
  ServerHello) are separate messages, never cached; certificate compression,
  delegated credentials and QUIC are TLS 1.3 only; renegotiation is refused;
  kernel TLS handoff happens after the handshake and sees nothing of it.

Testing limits: no other implementation the project tests against (OpenSSL,
GnuTLS, Go crypto/tls, rustls) implements RFC 7924. The one third-party
interoperability test is against Go crypto/tls with a patch written from
the RFC for it ([extension interoperability][ext-interop-7924]: both
roles, both types, a stale cache); otherwise the wire format is checked
against the RFC text and its Appendix A vector (whose printed message
header carries a spurious `00 02`: the vector's hash is that of the
560-byte certificate under the header `0b 00 02 36 00 02 33 00 02 30`).
In-process tests on both providers (`tests/cached_info*.rs`, cases in
`tests/cases/cached_info.rs`) cover buffered and unbuffered peers, client
authentication, stale caches, verification of restored chains, the
malformed server answers above (forged by rewriting the server's flight)
and TLS 1.3; `browntls-tokio` has a test through both stream families
(`tests/cached_info.rs`); the `tls_conn` and `tls_unbuffered` fuzz targets
offer and answer the extension when the client's resumption is disabled.

[ext-interop-7924]: ../tests/e2e/README.md#extension-interoperability

### Heartbeats (RFC 6520)

The Heartbeat extension (module `browntls_core::heartbeat`) is opt-in on
both sides: `ClientConfig::heartbeat` and `ServerConfig::heartbeat` are
`Option<HeartbeatMode>`, `None` by default. With `None` nothing changes on
the wire or in behaviour: the extension is neither sent nor answered, and
a heartbeat record is an `unexpected_message` (TLS, DTLS 1.3) or ends the
datagram (DTLS 1.2), as before. The module documentation is the reference;
this is an overview.

Negotiation (RFC 6520 §2):

- TLS 1.2 and DTLS 1.2 in the ServerHello, TLS 1.3 and DTLS 1.3 in
  EncryptedExtensions; never over QUIC (no record layer). A server
  answers only a client that offered it, with its own mode.
- A server extension the client did not offer is `unsupported_extension`;
  a malformed body or an unknown mode is `illegal_parameter`
  (`PeerMisbehaved::IllegalHeartbeatMode`). The codec keeps the raw body,
  so an unconfigured endpoint parses exactly what it parsed before.
- `HeartbeatMode::PeerAllowedToSend` makes the endpoint answer the peer's
  requests; `PeerNotAllowedToSend` drops them silently. An endpoint sends
  requests only when the peer advertised `PeerAllowedToSend`.

Messages (RFC 6520 §§3-4): heartbeat records are content type 24 (inner
type 24 under TLS 1.3 and DTLS 1.3 protection) and count towards the key
usage limits. A received message is checked first and dropped silently
when its `payload_length` leaves less than 16 bytes of padding (the
Heartbleed check), its type is unknown, it arrives during the handshake,
after our `close_notify`, or in an older DTLS 1.3 epoch, or it is a
response that does not carry the payload of our request in flight. An
answer copies the payload with exactly 16 random bytes of padding, so it
is never larger than the request, and is not sent when it would exceed the
peer's record limit.

API, on every connection type: `CommonState::peer_heartbeat_mode`,
`heartbeat_request_in_flight` and `take_heartbeat_response`;
`send_heartbeat_request(payload, padding)` on the buffered connections
(`ConnectionCommon`, `Connection`), the unbuffered `WriteTraffic` (with
`UnbufferedConnectionCommon::take_heartbeat_response`), the DTLS
connections, the blocking `UdpClient` and `UdpServer`, and in
`browntls-tokio` the buffered client, server and `TlsStream` streams and
their write halves, the unbuffered streams and their write halves,
`UdpClient` (with `take_heartbeat_response`), `UdpServer`, `DtlsDriver`
and `UdpSession` (with `take_heartbeat_response`). A request needs the
handshake complete, the extension negotiated, the peer's permission, no
request in flight (§3), at least 16 bytes of padding and room in one
record; otherwise it fails with `Error::HandshakeNotComplete` or an
`Error::Heartbeat` naming the reason, queueing nothing (`InvalidInput` on
the I/O adapters); only an error of the TLS 1.3 key refresh the request's
record calls for comes after the request was queued, which then stays in
flight. A kernel-offloaded connection answers requests and has no send
API; the response to a request in flight at the handover is matched there
and taken with `KernelConnection::take_heartbeat_response`, or the method of
that name on `KtlsStream` and `AsyncKtlsStream`.

Bounds: a buffered TLS connection stops reading while its queued control
records exceed the send buffer limit (64 KiB), an unbuffered connection
hands each answer to the caller before it reads the next record, and a
DTLS connection keeps one pending answer, the latest. Over TLS a request
stays in flight until answered; TCP retransmits, and an application that
gets no answer ends the connection.

DTLS (RFC 6520 §§3, 5.1): each heartbeat record leaves in a datagram of its
own once other output has gone. A request is retransmitted on the DTLS
timer, from the connection's current retransmission timeout doubling up to
60 seconds; after ten transmissions without an answer (as many as a
handshake flight) the connection fails with `HeartbeatError::Unanswered`.
A request whose datagram exceeds the connection's `mtu()` is a path MTU
probe (RFC 4821): sent at most three times (`MAX_PROBES`) and then
abandoned without failing the connection, and abandoned at once when the
transport refuses it as too big (`datagram_too_big`). A refused datagram
as long as the latest heartbeat datagram written is taken to be that one: above
`mtu()` it is our probe, abandoned, or our answer to the peer's probe (which
copies its payload), simply lost, and the datagram size of other output is
left alone; within `mtu()` other output backs off as for any refusal.
The application reads a probe's outcome from
`heartbeat_request_in_flight` and `take_heartbeat_response` and raises
`set_mtu` itself. Probing measures the path only over a transport that
sets Don't Fragment (`IP_MTU_DISCOVER` with `IP_PMTUDISC_DO`,
`IPV6_DONTFRAG`): otherwise the IP layer fragments an oversized datagram,
which then usually arrives, and `EMSGSIZE` seldom comes. The UDP adapters
of `browntls-core` and `browntls-tokio` set no such option; an application
that probes sets it on the socket it hands them. A record from an older
DTLS 1.3 epoch is dropped whether request or response; after the peer's
KeyUpdate the request's retransmission recovers a lost response. DTLS 1.2
records of type 24 are delimited only on a connection that negotiated the
extension; unnegotiated, their plain header ends the reading of the
datagram, as before.

Security analysis:

- Heartbleed (CVE-2014-0160) was a missing length check: the parser
  (`heartbeat::Message::read`) refuses a `payload_length` beyond the
  record minus 16 bytes of padding before it slices, and copies only the
  checked payload; the TLS, DTLS and kernel paths all go through it.
- No amplification: an answer is at most as large as the request, one
  per request, bounded as above; a request is answered only after the
  handshake, under the connection's keys.
- Off by default, since the extension adds attack surface for a feature
  most applications do not need; renegotiation, which RFC 6520 §3 asks to
  stop retransmissions for, is refused by browntls.

Testing and interoperability: in-process suites on both providers
(`tests/heartbeat*.rs`, cases in `tests/cases/heartbeat*.rs`) cover the
negotiation matrix (off, either mode, both modes; TLS 1.2 and 1.3, DTLS 1.2
and 1.3), the malformed and unsolicited extensions, round trips on
buffered, unbuffered, kernel-offloaded and DTLS connections, Heartbleed
and short-padding messages, requests during the handshake, unsolicited
responses, a second request, `peer_not_allowed_to_send`, DTLS loss and
retransmission, unanswered requests and path MTU probes. In-crate tests
(`heartbeat/conn_tests.rs`, `dtls/heartbeat/tests.rs`) seal records a
well-behaved peer never sends: encrypted heartbeats without negotiation
(TLS 1.2 and 1.3, DTLS 1.2 and 1.3), Heartbleed and short-padding messages
and requests during the handshake on the DTLS wire, a TLS 1.3 request
under the client's handshake keys, DTLS 1.3 requests from an epoch older
than the peer's KeyUpdate, the buffered connection's bound on answers to a
peer that reads nothing, refused answers to the peer's probes, and a
closing connection's request in flight; `browntls-tokio`
has `tests/heartbeat.rs`, the facade `tests/facade.rs`, and the
`tls_heartbeat` fuzz target reaches every public function. The Docker
end-to-end scenarios `tls12-heartbeat` and `tls13-heartbeat` run against
GnuTLS and browntls. GnuTLS 3.8 implements RFC 6520 for TLS 1.2 (ServerHello)
and TLS 1.3 (EncryptedExtensions) but only when configured with
`--enable-heartbeat-support`, which is off by default and not used by the
Alpine or Ubuntu packages: against the stock GnuTLS peer (suite `gnutls`)
the scenarios show that the extension stays unnegotiated and the exchange
works. The suite `gnutls-heartbeat` builds GnuTLS 3.8.14 from the upstream
release with heartbeat support and runs the same scenarios over TLS 1.2
and 1.3 in both roles: the extension must be negotiated, GnuTLS must answer
browntls's requests, and browntls answers the request `gnutls-serv` sends
for its `**HEARTBEAT**` command. OpenSSL removed heartbeat support in
1.1.0, so no OpenSSL peer applies.

### Raw public keys (RFC 7250)

A side whose certificate resolver says `only_raw_public_keys` presents
the `SubjectPublicKeyInfo` of its key, and a verifier that says
`requires_raw_public_keys` expects one from the peer; the types are
negotiated with the `client_certificate_type` and `server_certificate_type`
extensions. The key is carried as a one-entry chain inside the library
(`peer_certificates` returns it). On the wire, TLS 1.3 sends it as the one
`CertificateEntry`; TLS 1.2 and DTLS 1.2 send the key alone behind its
24-bit length, without the `certificate_list` around it (RFC 7250 §3,
`opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>`). A zero length stands for
no key, as for an empty X.509 list: a client asked for a certificate it
does not have sends it, as OpenSSL does. A peer's TLS 1.2 Certificate is
read in that form once a raw key was negotiated for it; RFC 7924 cached
objects may hold either form, decided when one is restored. (Before this
encoding was fixed, browntls wrapped the key in a one-entry list, which
OpenSSL refuses; it no longer reads or writes that form.)

### OpenPGP certificates (RFC 6091)

`browntls_core::openpgp` lets a TLS 1.2 peer authenticate with an OpenPGP
transferable public key (RFC 9580) instead of an X.509 chain. It exists
only with the `openpgp` Cargo feature, which is not a default one: RFC
6091 is a legacy extension (RFC 8447 marks `cert_type` and the OpenPGP
certificate type not recommended, RFC 9846 §4.4.2 forbids the type in
TLS 1.3, and GnuTLS, its last maintained implementation, dropped it in
3.6.0), so a default build carries no OpenPGP parser. Without the
feature the module, the configuration fields and
`CommonState::peer_openpgp` are absent; a client never offers
`cert_type`, a server ignores it as an X.509-only server may (§3.2), and
the handshake's OpenPGP state has no value, so its OpenPGP branches are
never taken (`crates/browntls-core/src/openpgp_off.rs` and the
`openpgp_off.rs` stubs of the client and server `tls12` modules, checked
by `crates/browntls-core/tests/openpgp_off.rs`).

With the feature, both sides are still off by default: with
`ClientConfig::openpgp` and `ServerConfig::openpgp` both `None` (the
default), the wire and the behaviour are those of an X.509-only peer.

Negotiation (RFC 6091 §3.1, §3.2):

- The certificate type travels in the `cert_type` extension (9), not in
  the RFC 7250 `client_certificate_type` and `server_certificate_type`
  extensions. One type applies to both directions.
- A client with an `OpenPgpClientConfig` offers `cert_type` with OpenPGP
  first and, when `offer_x509` (the default), X.509 second, in every
  ClientHello that offers TLS 1.2 over TCP (TLS-only and dual-version
  hellos; not over QUIC, not with an ECH offer, not over DTLS, and not
  when RFC 7250 raw public keys are configured in either direction).
- A server with an `OpenPgpServerConfig` takes the first type of the
  client's list that it can serve: OpenPGP with its credential, X.509 when
  its certificate resolver found a chain. OpenPGP is not selected when the
  X.509 client verifier asks for client authentication and no OpenPGP
  `client_verifier` is configured, so that selecting it never skips client
  authentication. With no type it can serve, `unsupported_certificate`.
  It answers `cert_type` (OpenPGP or X.509) whenever it considered the
  question; not on a resumption or with a suite that sends no
  certificate, and not when the ClientHello also carries an RFC 7250
  extension (the two answers could contradict each other, so `cert_type`
  is then ignored as an X.509-only server may).
- §3.2 asks for a type only with a suite that sends a certificate. When
  the client offers none of the server's (only TLS 1.2 PSK suites, RFC
  4279, plain SRP suites, RFC 5054 §2.7, or TLS-PWD suites, RFC 8492, or
  `require_external_psk` is on), the server ignores `cert_type`: no
  selection, no answer. SRP_RSA suites do send a certificate, so they
  keep the question open.
- OpenPGP is never combined with a PSK, SRP or TLS-PWD suite. The server
  selects OpenPGP only when the client offers one of its suites that is
  none of these and that signs with the OpenPGP key's algorithm, and then
  leaves PSK, SRP and TLS-PWD suites out of the suite choice; otherwise
  it passes OpenPGP over in the client's list as a type it cannot serve
  (an RSA OpenPGP key with only ECDSA suites falls back to X.509). The
  client refuses OpenPGP selected with a PSK, SRP or TLS-PWD suite
  (`illegal_parameter`).
- Both suite checks (`certificate_suite_offered`) run before the suite
  choice and look only at the suites offered and their signature
  algorithm, not at the filters the choice applies afterwards (a common
  key exchange group, encrypt_then_mac for block ciphers, and so on). In
  the rare case that every suite they counted is then filtered out,
  OpenPGP is already selected and the handshake ends in
  `handshake_failure` where a PSK suite would have worked. This fails
  closed: OpenPGP is still never combined with a PSK, SRP or TLS-PWD
  suite.
- With a suite that sends a certificate offered, the question stays open
  even when a PSK suite is offered too: a client listing only OpenPGP,
  with only SRP_RSA and PSK suites to choose from, gets
  `unsupported_certificate` (OpenPGP goes with neither, and X.509 is not
  listed).
- The client refuses an answer it did not ask for
  (`unsupported_extension`), a type it did not offer or OpenPGP on a
  resumption (`illegal_parameter`), and X.509, or no answer, when it did
  not offer X.509 (`unsupported_certificate`); no answer with a PSK,
  plain SRP or TLS-PWD suite is accepted either way. An RFC 7924 `cached_info`
  answer beside OpenPGP is `illegal_parameter`: the server side never
  offers cached information under OpenPGP.
- A client that changes to `offer_x509 = false` does not offer a stored
  X.509-authenticated TLS 1.2 session for resumption. The next handshake
  must authenticate with OpenPGP, or fail if the server cannot select it.
  Certificate-free PSK and SRP suites retain their separate rules.
- TLS 1.3 never uses the type (RFC 9846 §4.4.2 reserves it): a TLS 1.3
  server ignores `cert_type`, and in a TLS 1.3 server message it is
  `illegal_parameter`. DTLS 1.2 could carry it on the wire but is not
  supported: the DTLS 1.2 handshake reader has no hook for the opaque
  OpenPGP Certificate message, so neither side offers or selects it there.

Certificate messages (RFC 6091 §3.3): the TLS 1.2 Certificate message is
read as OpenPGP only once OpenPGP was selected (`openpgp::state`), so the
X.509 path never sees it. Its body is a 24-bit length and one descriptor:
`empty_cert` (1), `subkey_cert` (2: a key ID of 8 bytes and the
transferable public key) or `subkey_cert_fingerprint` (3: a key ID and a
20- or 32-byte primary key fingerprint). GnuTLS 3.5 writes that 24-bit
length wrongly, 7 bytes short for `subkey_cert` and 12 bytes long for
`subkey_cert_fingerprint` (its reader ignores the length); those two
exact values are accepted, and any other disagreement with the structure
is `decode_error`. A peer sends `subkey_cert`, or
`subkey_cert_fingerprint` when the `send_fingerprint` setting says the
other side holds the certificate already. A server that sends its
fingerprint fails, with `certificate_unobtainable`, with every client that
has no resolver holding its certificate, so the server setting suits only
deployments that provision every client. A received fingerprint goes to
the `ResolvesOpenPgpFingerprint` of the settings; without one, or when it
finds nothing, `certificate_unobtainable`. Other descriptors and malformed
bodies are `decode_error`; a key ID the certificate does not hold, or a key
of an unsupported algorithm or without the authentication flag, is
`unsupported_certificate`; a failed signature is `bad_certificate`; a
revoked or expired key is `certificate_revoked` or `certificate_expired`.

Validation (`OpenPgpCertificate::validate`, in house, no OpenPGP
dependency):

- Packets: new and legacy headers, no partial or indeterminate lengths,
  canonical MPIs, at most 65280 bytes (`MAX_CERTIFICATE_LEN`) and 512
  packets. Secret key, encrypted and compressed packets are refused;
  marker, trust and padding packets and unknown non-critical packets are
  skipped. Version 4 and version 6 keys are read (fingerprints of
  RFC 9580 §5.5.4, key IDs from them); version 3 and 5 are not.
- Algorithms: RSA of 2048 to 8192 bits, ECDSA on P-256, P-384 and P-521,
  and Ed25519 (EdDSALegacy, 22, on version 4 keys, and Ed25519, 27). Each
  usable key becomes a DER `SubjectPublicKeyInfo`, and the provider's
  signature verification algorithms verify the OpenPGP signatures over it.
- Self-signatures: the primary key needs a valid direct key signature
  (version 6) or a direct key or user ID self-signature (version 4, from
  a user ID without a valid certification revocation); a subkey needs a
  valid subkey binding signature (0x18). When that binding lets the
  subkey sign or certify, or gives no key flags, it must embed a valid
  primary key binding signature (0x19) made by the subkey (RFC 9580
  §5.2.1); an authentication-only subkey, as GnuPG and Sequoia make them,
  needs none, but one it carries must verify. The embedded signature is
  taken from either subpacket area: it is the subkey's own signature over
  both keys, so it needs no cover from the binding's hash. The governing
  signature is the newest valid one. Hashes are SHA-256, SHA-384 or
  SHA-512 only; an ECDSA signature needs a hash at least as long as its
  curve. A signature older than its issuer key, or more than five minutes
  ahead of the clock, is invalid. Critical unknown subpackets invalidate a
  signature in its hashed area; in the unhashed area, which anyone can
  change, they are ignored.
- Any key revocation (0x20) on the primary key, or subkey revocation (0x28)
  on the selected subkey, refuses it, verified or not: an unverifiable
  revocation is not ignored.
- The governing signature's key expiration and signature expiration are
  checked against the connection's clock.
- The selected key must carry the authentication key flag (0x20). RFC 6091
  §3.3 only recommends it; this library requires it.
- At most 64 signature verifications per validation
  (`MAX_SIGNATURE_VERIFICATIONS`); once they are spent, no further
  candidate is examined. The data a signature covers is built once per key
  or user ID, never copied per signature. User IDs are reported only when
  validly self-certified and not revoked, within that budget.

Trust and signatures: the library validates the certificate, then the
application's `OpenPgpVerifier` decides (`PinnedOpenPgpVerifier` pins
primary key fingerprints; web of trust and user ID matching are the
application's). Whatever it decides, the peer is authenticated only once
its handshake signature (ServerKeyExchange or CertificateVerify) verified
with the selected key: an offered, suite-compatible TLS 1.2 scheme, never a
TLS 1.3-only one, as for X.509 (RFC 9155 rules). The suite follows the key
as with X.509: an RSA key uses the ECDHE_RSA suites, an ECDSA or Ed25519
key the ECDHE_ECDSA suites. The client offers its X.509 verifier's schemes
(`ServerCertVerifier::supported_verify_schemes`) whether or not OpenPGP is
selected, so that verifier must list a scheme the server's OpenPGP key
signs with: the built-in verifiers list every scheme of the provider, a
custom one may not. The server asks OpenPGP clients for the schemes the
provider verifies.

Client authentication (RFC 6091 §3.4, §3.5): a server with an OpenPGP
`client_verifier` sends a CertificateRequest with an empty
certificate_authorities list (a client refuses a non-empty one with
`illegal_parameter`). The client answers with its `credential` when its
key signs with one of the requested schemes and types, `empty_cert`
otherwise; an `empty_cert` is `handshake_failure` when
`client_auth_mandatory`.

API: `OpenPgpCertificate` (`parse`, `fingerprint`, `key_ids`, `validate`),
`OpenPgpPeer` (certificate, fingerprints, key ID, algorithm, user IDs,
`subject_public_key_info`), `OpenPgpCredential::new` (checks the
certificate and that the signing key is the selected key),
`OpenPgpCertificateBuilder` (version 4 certificates for signing keys an
application holds, for tests and provisioning; like GnuPG it marks no
subpacket critical, since GnuTLS 3.5 reads a critical signature creation
time, key expiry or key flags subpacket as unknown and then refuses the
signature or ignores the expiry), `OpenPgpClientConfig`,
`OpenPgpServerConfig`, `OpenPgpHashes` (the hash functions, from the
provider: `crypto::native::OPENPGP_HASHES` and
`crypto::rustcrypto::OPENPGP_HASHES`) and `Fingerprint` and `KeyId`. After
the handshake `CommonState::peer_openpgp()` names the authenticated peer on
every connection type (buffered, unbuffered, `browntls-tokio`, the facade);
`peer_certificates()` stays `None` for it. Sessions authenticated with
OpenPGP are not resumed: the server issues no session ID or ticket that
would resume them, and the client stores none.

Testing: no maintained TLS implementation supports RFC 6091 any more
(GnuTLS removed it in 3.6.0; OpenSSL, Go crypto/tls and rustls never had
it). The extension-interoperability E2E job runs GnuTLS 3.5.18, the last
release with it (Ubuntu 18.04), in both roles with OpenPGP certificates
both ways: each side verifies the other's key (GnuTLS against a keyring
holding only the browntls certificate, and the server's user ID against
the server name; browntls by a pinned fingerprint), and a client or
server sends its fingerprint alone in three more cases, which both sides
confirm from what they received (GnuTLS from the key descriptor in a
handshake hook, browntls from its fingerprint resolver). The first run
found the two GnuTLS 3.5 defects above (the Certificate length and the
critical subpackets), which browntls now tolerates and avoids. Beside it:
self-interoperation on both providers (`crates/browntls-core/tests/openpgp.rs`
and `openpgp_native.rs`, cases in `tests/cases/openpgp.rs`, buffered and
unbuffered, beside the PSK suites and, native only, the SRP suites), the
Tokio streams (`crates/browntls-tokio/tests/openpgp.rs`), the facade
(`crates/browntls/tests/openpgp.rs`), the RFC 9580 Appendix A vectors
(version 4 and version 6 keys and signatures) in the unit tests, and the
`tls_openpgp` fuzz target. Version 6 keys, ECDSA and Ed25519 keys and
subkeys have no peer (GnuTLS 3.5 has version 4 RSA and DSA keys only).

### Connection APIs

Both APIs drive the same handshake state machines through
`ConnectionCore` (`conn.rs`), which deframes and processes one unit at a
time (`ConnectionCore::process_one`) over a `DeframerBuffer`:

- Buffered (`std`): `ClientConnection`/`ServerConnection` own a receive
  buffer (`DeframerVecBuffer`, at most one maximum-size record),
  queue received plaintext and outgoing records, and offer `read_tls`,
  `write_tls`, `reader()` and `writer()`. `write_tls` offers the transport
  up to 64 queued records in one vectored write, and a vectored write to
  `writer()` hands the record layer up to 64 buffers at a time (more are
  taken as consecutive writes); both gather their slices on the stack, so
  neither allocates for the call. The send buffer limit
  (`set_buffer_limit`, 64 KiB by default) caps the application data a
  write takes; control records (handshake messages, alerts, KeyUpdates)
  are queued whatever the limit, but the outgoing queue counts them apart
  (`ChunkVecBuffer::control_len`). Once the handshake is done, while more
  control bytes wait unwritten than the limit allows (capped at 64 KiB),
  `wants_read` is false and `read_tls` fails: a peer that keeps asking for
  answers (KeyUpdate `update_requested`, post-handshake CertificateRequest)
  while it reads nothing cannot grow the queue without bound. The check
  falls between reads: the records one `read_tls` took in (at most one
  maximum-size record's worth) are processed in full, so the queue may pass
  the bound by what they call for (one KeyUpdate, or one post-handshake
  authentication answer per CertificateRequest among them). Reading resumes once
  `write_tls` has taken the backlog; `complete_io` writes before it reads, so it
  never meets the bound. A `complete_io` call that completes the handshake
  also writes what the handshake left queued before it returns (a TLS 1.3
  client's Certificate, CertificateVerify and Finished, a server's
  tickets), as rustls does: a client is no longer handshaking once its last
  flight is queued, and one whose application then reads first (the server
  speaks first) would otherwise leave the server waiting for that flight.
  Until we may send application data, `wants_read` is also false while our
  own handshake records wait to be written, so that
  a caller whose reads block writes them first; `wants_read_while_writing`
  drops that condition (and the backlog bound, which `read_tls` does not
  apply until then either) for callers whose reads never wait, such as the
  Tokio streams.
- Unbuffered (`unbuffered.rs`, no `std` needed):
  `UnbufferedClientConnection`/`UnbufferedServerConnection`.
  `process_tls_records(&mut incoming)` parses records from the front of the
  caller's buffer (`DeframerSliceBuffer`), decrypts them in place and
  returns a `ConnectionState` plus the number of bytes to discard.
  Application data (and a server's accepted 0-RTT data) is returned as a
  slice of the caller's buffer, one record per call: the state machine still
  judges every record, but `CommonState::take_received_plaintext` and the
  server's early-data store only flag it instead of copying it.
  `WriteTraffic::encrypt` encrypts into a caller buffer after checking the
  whole size first (`InsufficientSize` carries the exact requirement, and
  nothing is consumed). Each data record is built in place there
  (`MessageEncrypter::encrypt_into`): the plaintext is copied once behind
  the header and sealed, without a per-record allocation for the built-in
  providers (an encrypter that keeps the provided `encrypt_into` allocates
  one record and copies it). What an encrypter reports is accepted only as
  one application data record within the buffer; otherwise, and when it
  fails, the buffer is zeroed from that record on and the write fails. A
  KeyUpdate that is due (an answer to the peer, or the RFC 9846 §5.5
  refresh) is written into the same buffer in order. Once a record has
  failed to encrypt (`encrypt_failed`), `WriteTraffic` takes no more data
  and makes no `close_notify`: the peer could not read them, and after a
  KeyUpdate that was lost the write key has moved on without the peer (a
  refresh asked for then still queues a KeyUpdate, which the peer rejects,
  before the failure is reported). So a KeyUpdate before the data
  that fails to encrypt fails the write with no data taken, one after the
  data leaves that write's records good and reported, and no `close_notify`
  follows either. (The buffered connection reports the failure at its next
  `process_new_packets` or write; records it encrypts until then are ones
  the peer cannot read and answers with an alert.) At
  the limit, data that cannot be rekeyed (TLS 1.2, 0-RTT) fails with
  `EncryptExhausted`, and a server's half-RTT data fails with the temporary
  `KeyUpdateAwaitsHandshake` until the client's Finished arrives, instead of
  being held back. Should a provider's record turn out longer than its
  `encrypted_payload_len` promised, a KeyUpdate that no longer fits stays
  queued for `EncodeTlsData`, and data records already sequenced are never
  withdrawn.
  Handshake messages, alerts and KeyUpdates produced by the state machine
  are queued as encoded records until `EncodeTlsData::encode` copies them
  out; that queue and the handshake joiner are bounded by the protocol, not
  by application data. After a fatal error the alert is offered through
  `EncodeTlsData` first, then the error is returned on every call. A client
  writes 0-RTT data through `TransmitTlsData::may_encrypt_early_data` right
  after its ClientHello. The connection-specific accessors of the buffered
  types are there too: `ech_status` on both sides, the server's
  post-handshake authentication methods and `client_delegated_credential`,
  and the client's `delegated_credential` and
  `post_handshake_auth_responses`.
- Acceptors read the first ClientHello before a `ServerConfig` is chosen:
  `Acceptor` (buffered, `std`) and `UnbufferedAcceptor` (no `std`; the
  caller's buffer and `discard`, as `process_tls_records`). Both drive one
  `ConnectionCore` parked in a state that handles nothing
  (`server/server_conn/accept.rs`): `first_handshake_message` reads
  plaintext records (only `change_cipher_spec` may come first, for a
  stateless retry), then the ClientHello checks that need no configuration
  run (`hs::process_client_hello`). `into_connection(config)` applies the
  checks and settings of a connection created with `config`
  (`ServerConfig::apply_to`), lets `config`'s ECH keys replace the
  ClientHello with the inner one, and hands it to
  `ExpectClientHello::with_certified_key`, then checks that a ClientHello
  that changed the read key ended its record (RFC 9846 §5.1, the check
  `ConnectionCore::process_one` makes for every handshake message). The same
  core (deframer, joiner, common state) goes on, so the connection behaves as
  one created with `config` that read the same bytes; an unbuffered one
  reports 0-RTT data in place, from the bytes the acceptor did not discard.
  Three differences remain. An alert record ahead of the ClientHello is
  refused by an acceptor (`InappropriateMessage`, `unexpected_message`, as in
  rustls), while a new connection ignores a warning alert there and reports
  a fatal one. With no cookie sealer, a `change_cipher_spec` ahead of the
  ClientHello is `IllegalMiddleboxChangeCipherSpec` through an acceptor and
  `InappropriateMessage` on a new connection (both `unexpected_message`).
  With ECH, the acceptor checks the outer ClientHello before decryption, so a
  defect only there (duplicate key shares or certificate compression
  algorithms, no `signature_algorithms`) is refused, where a new connection
  checks only the inner ClientHello. Every refusal fails the
  core (`ConnectionCore::fail`, which forgets a TLS 1.2 session it resumed)
  and queues a fatal alert, `internal_error` for a refused configuration;
  `AcceptedAlert::write` or `UnbufferedAcceptedAlert::encode` (the
  `EncodeTlsData` size contract) copies it out. A call after completion
  fails with an empty alert.

### Asynchronous streams (`browntls-tokio`)

`browntls-tokio` adapts the buffered API to Tokio's `AsyncRead`,
`AsyncBufRead` and `AsyncWrite`, and the unbuffered API in its `unbuffered`
module (below); it depends only on Tokio's I/O traits (no runtime; the
default `coop` feature adds Tokio's `rt` feature for the task budget, see
below, and the optional `ocsp` feature adds Tokio's `time` for staple
refresh). In the streams at the crate root, each poll pairs the connection with
the transport for its duration (`common::Stream`) and drives `read_tls` and
`write_tls` through adapters that turn the task context's `Pending` into
`WouldBlock`, the design of tokio-rustls:

- `TlsConnector`/`TlsAcceptor` return futures (`Connect`, `Accept`, and
  `into_fallible` variants that hand the transport back on error) that run
  the handshake. While it runs they give the transport (`get_ref`,
  `get_mut`) and the connection (`connection`, `connection_mut`) to a
  caller that polls them by hand; a future that has no connection (it
  could not be created, or a lazily chosen configuration refused the
  ClientHello and only an alert is left to send) gives only the transport.
  A handshake that can neither read nor write while still
  in progress (the peer's `close_notify` mid-handshake) ends with
  `UnexpectedEof` instead of polling forever, the asynchronous counterpart
  of the `complete_io` fix. While the transport holds its flight back,
  the handshake reads anyway (`CommonState::wants_read_while_writing`
  rather than `wants_read`): over a transport that holds a few bytes, a
  TLS 1.3 client with its ChangeCipherSpec queued and a server still
  writing its flight would otherwise both wait to write and neither read
  (`tests/small_transport.rs`). A peer's end of input met that way is
  reported once the flight is out, as before.
- `LazyConfigAcceptor` drives `server::Acceptor` over the transport until
  it yields the ClientHello (`StartHandshake`, which picks the
  `ServerConfig`). A refusal, from the acceptor or from
  `Accepted::into_connection`, writes and flushes the `AcceptedAlert` before
  the future fails; `take_io` returns the transport afterwards.
- With `TlsConnector::early_data(true)` and an eligible TLS 1.3 PSK,
  `Connect` can resolve before the handshake (`IoSession::skip_handshake`).
  The first read, flush, shutdown, or write beyond the allowance completes
  the handshake and flushes the last flight. Automatic resend requires a
  separate policy, a caller-supplied byte cap, and the same concrete ALPN
  as the ticket-issuing connection or provisioned external PSK. The adapter
  retains the outcome through reads and split polls. Write-side operations
  and handoff report unresent bytes until the application acknowledges them.
  A terminal failure remains visible to every later operation.
- Servers read accepted early data through `server::TlsStream::early_data`
  (`EarlyDataReader`, an `AsyncRead` over `ServerConnection::early_data`);
  ordinary reads never return it. By default `Accept` resolves after the
  client's Finished, so the data was sent by a client that completed this
  handshake. With `TlsAcceptor::early_data(true)` or
  `StartHandshake::early_data(true)`, `Accept` resolves while the handshake
  is in progress, once the connection accepted early data and the server's
  flight is written and flushed (`IoSession::returns_early`,
  `early_phase_reached`); other connections are accepted as before. The
  stream then carries an `EarlyPhase`: the reader returns buffered early
  data, else drives the handshake until more arrives, and reaches end of
  file when the handshake is complete (the core does not report
  EndOfEarlyData by itself; a client sends it with its Finished). A stream
  split in this phase reads it through `ReadHalf::early_data`, which checks
  in a turn of the read half that the connection accepted early data and
  returns a `server::SplitEarlyDataReader`: each read is one turn of the
  read half around the same early read. An
  ordinary read, a flush or a shutdown completes the handshake first, and
  flushes the tickets. A write does too, since the connection would only
  hold the plaintext, unless `ServerConfig::send_half_rtt_data` lets the
  connection encrypt it at once (0.5-RTT data); a flush writes and flushes
  such data before it waits for the client. A handshake failure in this
  phase is kept and fails every later operation; the reader returns the
  early data received before it first. Every operation that drives the
  handshake in this phase registers a waker for the other direction's
  parked task as well (reads for a parked writer, as answering reads do;
  writes, flushes and shutdowns for a read waiting in the phase), and so
  does a write that goes out as 0.5-RTT data without ending the phase, so a task
  whose transport registration was taken over is still woken when the
  operation that took it is dropped; whichever operation moves the
  handshake on also wakes a read waiting in the phase. The option adds no
  acceptance rule of its own: the core accepts early data only for a
  session taken out of the session storage (single-use tickets, RFC 9846
  §8.1) or an external PSK that allows it, and bounds it by
  `max_early_data_size`. What the option gives up is the implicit wait for
  the client's Finished, which a replayed first flight cannot produce; the
  documentation of `TlsAcceptor::early_data` says so.
- `StartHandshake::into_stream_with` processes the records the acceptor read
  past the ClientHello (early data in the same flight) before it returns:
  the handshake only processes input after reading from the transport, so
  they would otherwise wait for the client's next flight. A failure there
  is answered like a refused configuration, with what the connection queued
  (`AcceptedAlert::from(ServerConnection)`: its flight, then the alert).
- Reads return plaintext through `Reader::into_first_chunk`, which lends the
  first buffered chunk for the connection's lifetime so `poll_fill_buf` can
  return it. A read whose records queue an answer (an alert, a KeyUpdate
  answer, a post-handshake authentication response) writes and flushes it
  as far as the transport takes it at once, since the peer may wait for it
  (a server awaiting client authentication before it responds); records
  that writes queued are left to them. Such a write may replace a parked
  writer's write-readiness registration in the transport (tokio-rustls's
  crate documentation gives wakeup problems of this kind as its reason for
  not writing during reads), so it registers a waker for both the reading
  and the writing task: writability wakes the writer even if the reader is
  never polled again, and nothing is woken at a mere `Pending`, which would
  spin a task that polls both directions. A write that moved bytes also
  wakes the writer at once. An answer the transport took only in part
  stays the reads' to finish. A read that fails writes and flushes the
  alert and wakes the writer, which then sees the failure. When the
  connection stops reading because the control records it owes are past
  the bound (see the buffered API above), a read writes everything queued,
  the writer's records ahead of the answers included, with the same joint
  waker, and waits for writability instead of taking more input or
  polling itself again. A write, flush or shutdown that takes the
  registration over wakes that read once it moves bytes or fails.
- A write encrypts what the send buffer takes and writes queued records
  until the transport blocks; a write that took nothing returns `Pending`
  only while records wait for the transport, so a retry cannot spin.
- `write_tls` offers the queued records as slices of one vectored write. A
  transport that reports one (`AsyncWrite::is_write_vectored`) gets them as
  they are. Tokio's default `poll_write_vectored` writes only the first
  slice, a write per record, so for any other transport (the report
  decides, not whether `poll_write_vectored` is overridden)
  `common::coalesce` copies whole records into a buffer on the stack (8 KiB,
  no allocation, nothing kept between polls) and writes them together: a
  handshake flight or a run of small records is one write. A record that
  does not fit with those before it starts the next write, and one that
  fits with no other (every full-size record) is written from the queue
  without a copy. Record order and contents do not change.
- `shutdown` queues `close_notify` once and then shuts the transport's write
  side. Writes after it fail with `BrokenPipe` without reaching the
  connection (RFC 9846 §6.1). The peer's `close_notify` is end of file;
  end of file without it is `UnexpectedEof`.
- `refresh_traffic_keys` (`key_update.rs`, on the client, server and
  unified streams and on their write halves) is a write-side operation:
  it ends an early phase as a flush does, refuses after `shutdown`
  (`BrokenPipe`) and on TLS 1.2 (`Unsupported`) before touching the
  connection, calls `ConnectionCommon::refresh_traffic_keys` and then
  flushes. Only the poll that queues the KeyUpdate returns `Ready` for that
  step, so a repeated poll never queues a second one; a future dropped
  after it leaves the KeyUpdate to the next write or flush. A write half
  queues and flushes in two turns with the stream, as a write and a flush
  would.
- TLS errors surface as `io::Error` of kind `InvalidData` wrapping
  `browntls_core::Error`; the alert describing a local failure is written if
  the transport takes it at once.
- With the `coop` feature the streams, the server's `EarlyDataReader` and
  `SplitEarlyDataReader`, the handshake futures and `LazyConfigAcceptor`
  (the unbuffered module's too, below) take part in Tokio's cooperative
  scheduling (`tokio::task::coop`, `common::coop`). Tokio's
  resources take a unit of the task's budget per completed operation and return
  `Pending`, rescheduling the task, once it is spent. A TLS stream completes
  operations the transport never sees (reads of buffered plaintext, writes the
  connection buffers) and may run over a transport that does not count, so it
  counts itself: an operation starts only while budget is left and takes one
  unit when it completes. The unit is taken after the operation, not held across
  it as Tokio's `RestoreOnPending` would be, because a restored unit also
  gives back what the transport took meanwhile. In addition, every read
  from the transport after the first in one poll takes a unit
  (`Stream::read_io`, and the acceptor's read loop), and a spent budget
  looks like a transport that is not ready: the peer decides how many
  records, with or without plaintext, or pieces of a handshake, one poll
  would otherwise work through. A poll of a stream pairs the connection
  with the transport more than once (a read copies chunk after chunk into
  the caller's buffer; a client finishes an early-data handshake and then
  reads, and so does a server stream returned early; a server's early data
  reader drives the handshake step after step), so the stream's state
  carries "this poll has read" from one pairing to the next
  (`StreamState::read_before`, cleared when a poll begins). Writes need no such
  bound: one poll writes only what the caller handed it and what was queued. A
  read wakes its own task and returns `Pending` in two places, both after the
  control records the connection owed filled their backlog, which stops it
  reading until they are written, and the poll wrote them all: in
  `write_before_reading` (the records were queued behind a writer's, and the
  read wrote everything), and at the end of `Stream::poll_fill_buf` (the backlog
  was full when the poll began, or the poll's own reads filled it, and the
  answer the read writes in any case emptied it). In both no transport waker is
  registered, since the last read returned or none was made, and nothing
  is left to write; the next poll reads, so the wake does not repeat. The
  task returns to the scheduler and takes nothing from the budget.
- `into_split` (`split.rs`) gives a `ReadHalf` and a `WriteHalf` for two
  tasks; `reunite` gives the stream back. The connection state is one, so
  the halves do not run in parallel: they share the stream behind a lock
  held for the length of one poll and taken only with `try_lock`. A half
  that finds the stream taken leaves its waker and looks once more (the
  other poll may have ended in between), then returns `Pending`; the poll
  that has the stream unlocks it and then wakes the waiting half, also when
  it panics, after which the lock is poisoned and every operation of either
  half fails (`reunite` still returns the stream, as that poll left it).
  No half waits for the lock inside its poll, so no worker thread is parked
  behind the other half's record protection, which is what the blocking
  lock of `tokio::io::split` does; the lock around the two wakers is held
  for a few instructions. The second look is what rules out a lost wakeup,
  and it relies on `try_lock` failing only while the lock is held. Turns
  are not queued: a waiting half is woken at the end of each poll of the
  other and may find the stream taken again, and a half that is always
  ready may take it again and again until its task yields, which the
  `coop` feature makes it do. The read half is not an
  `AsyncBufRead`, since the stream's buffer cannot be lent out between two
  polls while the other half uses the stream. `with_stream` runs a
  closure on the stream in a turn of either half (the turn is taken as a
  poll's is, and a panic in the closure poisons the lock as one in a poll
  does): the halves' way to the connection, its exporters and its exported
  authenticators.
- `into_kernel_handoff` (`browntls_tokio::kernel`; the streams of
  `browntls_tokio::unbuffered` have it too, see below) readies a client or
  server stream for
  [kernel TLS offload](#kernel-tls-offload-browntls_corekernel) without
  operating system support of its own. `into_inner` would drop what only the
  stream holds (an unfinished 0-RTT phase with the early data to send again, a
  read error kept for the next read), and the connection's handover then fails
  on what is still in flight. The future instead clears the connection's
  `kernel_handoff_blocker` step by step: it ends the 0-RTT phase as any other
  operation would (so `EarlyDataNotResent` is reported and the stream stays
  usable), completes a handshake still in progress, writes and flushes the
  queued records, reads exactly `bytes_to_record_boundary` bytes while a record
  is incomplete and processes them (answering a KeyUpdate received on the way);
  on a server that asked for a client certificate after the handshake and
  checks client certificates for revocation, it reads record by record until
  the client's answer is complete (the kernel cannot check it; at most 64 KiB
  of application data is taken meanwhile, past which it fails); and it moves the
  received plaintext, accepted 0-RTT data first, into a buffer of its own.
  That 0-RTT data can be replayed and is never returned by reads of the
  stream, so `early_data_len` tells where it ends. Every round clears the
  blocker it met, moves bytes or returns, so it cannot spin; bytes after
  the peer's `close_notify`, a whole record or part of one, fail it at once
  (the connection would never process them), as does a connection that has
  failed before, with its own error. A server's stream returned before its
  handshake completed (`TlsAcceptor::early_data`) leaves its early phase
  first, as it does in a flush: 0.5-RTT data is written and flushed, and
  the handshake is completed with the
  0-RTT data left where the stream's reader finds it, so a future given
  up while it waits returns the stream as it was, and a handshake that
  fails, then or before, is kept by the stream and fails its later
  operations too. The generic loop therefore never meets a handshake in
  progress, and refuses one as it refuses any blocker it cannot clear.
  The transport must not read ahead of
  what it is asked for: bytes it held back would never reach the kernel.
  It resolves to a `KernelHandoff` (the transport, the
  connection without a blocker, the plaintext to read first), which can
  also go on in userspace when the kernel declines. A blocker that driving
  the stream cannot clear is `Unsupported`; every failure returns the
  stream and the plaintext already taken (`KernelHandoffError`), and a
  future given up hands both back (`IntoKernelHandoff::into_stream`). The
  future takes no unit of the task's budget for resolving (`coop`): it
  resolves once, and its read towards a record boundary ends with that
  record. A 0-RTT phase or handshake it completes counts its reads as the
  stream's own operations do, every read after the first in one poll. The
  tests (`crates/browntls-tokio/tests/kernel_handoff.rs`) hand streams to
  the kernel stand-in of the `browntls-core` kernel tests, keyed with the
  extracted secrets, over a transport that cuts records short and holds
  writes back: no byte is lost or read twice in either direction with
  unread plaintext, a partial record, records not yet written, a KeyUpdate
  in flight and declined or accepted 0-RTT data; a read error kept for the
  next read, data after `close_notify` and a failed connection fail the
  handoff. `tests/kernel_handoff_early.rs` hands over a server's stream
  returned before its handshake completed: the handshake completed by the
  handoff with the unread 0-RTT data counted in front, 0.5-RTT data sent
  through a buffering transport before the wait, a future given up with
  nothing taken, and a handshake that failed before or fails under the
  handoff reported by it and by the stream afterwards.
- `into_kernel_handoff` of an unbuffered stream (`browntls_tokio::unbuffered`)
  resolves to the same `KernelHandoff`, whose `into_parts` gives the
  unbuffered connection. A configuration without secret extraction is
  refused before anything is taken. Then a flush settles the early phases
  and the handshake and writes every encoded record, and a loop empties the
  stream's own buffers: the plaintext and accepted 0-RTT data it holds are
  taken (0-RTT data in front), records the connection encodes on the way
  are written and flushed, received bytes it has not processed go through
  `process_tls_records`, and a partial record at their end is read up to
  its end and no further (`Incoming::missing` bounds the read). With
  nothing buffered it asks the connection for blockers: a KeyUpdate due is
  encoded and written, a certificate status or client certificate URL
  query is answered through the stream's fetchers, and a server waiting
  for a client's answer to a post-handshake CertificateRequest reads record
  by record, header first, with the same 64 KiB bound; any other blocker is
  `Unsupported`. Bytes behind the peer's `close_notify` fail it with
  `InvalidData`, the stream still writable. The tests
  (`crates/browntls-tokio/tests/kernel_handoff_unbuffered.rs`) hand
  unbuffered streams to the same kernel stand-in with a partial record,
  read-ahead plaintext, unwritten records and a KeyUpdate in flight, a
  server stream, a refused and a turned-back one, a truncated record, data
  after `close_notify`, and a server's early phase with accepted 0-RTT
  data, with and without secret extraction.

The `unbuffered` module drives `UnbufferedClientConnection`,
`UnbufferedServerConnection` and `UnbufferedAcceptor` instead, with its own
`TlsConnector`, `TlsAcceptor`, `LazyConfigAcceptor` and one generic
`TlsStream<IO, C>`. The buffered streams copy the plaintext of a received
record out of the deframer into a chunk allocated for it, which
`poll_fill_buf` lends and `poll_read` copies again into the caller's
buffer (one allocation per record, one or two copies); these allocate
nothing per record and copy plaintext at most once:

- The stream owns the buffers (`unbuffered/buffers.rs`). `Incoming` is one
  allocation of 18 437 bytes (a TLS 1.2 record at its largest), made at the
  first read and never grown (it is larger only when
  `StartHandshake::from_parts` is given more bytes than that).
  `process_tls_records` decrypts the record at its front in place; the
  plaintext stays there, before the bytes not processed yet, until the
  caller has read it, and no TLS bytes are read or moved meanwhile.
  `poll_fill_buf` lends it, one record at a time; `poll_read` copies it
  into the caller's buffer. A partly received record moves to the front
  only when the rest of it, by its header, would not fit behind it
  (ciphertext, moved before it is decrypted). `Outgoing` holds encoded
  records the transport has not taken; it grows to what one write needs
  and is reused.
- One step function (`driver.rs`, `read_step`) maps a `ConnectionState` to
  what the poll functions do next: encode a handshake or control record
  into `Outgoing`, mark it transmitted, lend plaintext, collect early data,
  or ask for input. Write-side operations call `process_tls_records` with
  no input (`write_step`), which never decrypts a record, to reach
  `WriteTraffic` and to encode what the connection has queued (a
  `request_client_auth` the application made through `get_mut`). A
  KeyUpdate the application asks for (`TlsStream::refresh_traffic_keys`,
  and on the write half of either side) is one more write-side operation
  (`driver/key_update.rs`): it ends an early phase, answers a certificate
  status query the connection waits on, calls `refresh_traffic_keys` on
  the `WriteTraffic` it reaches, encodes the KeyUpdate and then flushes.
  Only the poll that queues it returns `Ready`, so a repeated poll never
  queues a second one; a future dropped after it leaves the KeyUpdate to
  the next write or flush.
- The handshake future reads and writes until `is_handshaking` is false
  and checks that before every read, since the call that processes the
  peer's last flight already reports `WriteTraffic`. While its own flight
  waits for the transport it still takes the peer's bytes in (what a
  handshake makes the connection queue is bounded), so a peer that writes
  more before it reads does not deadlock with it. A failure encodes its
  alert, writes it and then fails; later operations fail the same way.
  Early data a server accepts is appended to a buffer the stream keeps
  (`early_data`, `take_early_data`), bounded by
  the configured allowance. By default the connector completes the
  handshake before returning. On opt-in, the client adds early ciphertext
  behind ClientHello using the core transmit grant. It uses the same
  resend and acknowledgement policy as the buffered client.
- With `TlsAcceptor::early_data(true)` or `StartHandshake::early_data(true)` the
  server's handshake future stops once the connection accepted early data
  (`UnbufferedServerConnection::is_early_data_accepted`, true from the
  ClientHello on) and the handshake waits for the client with `Outgoing` written
  and flushed (`driver/server_early.rs`, `ServerEarly`). The stream's
  `early_data_reader` drives the handshake until early data is unread, returns
  it (lent by `AsyncBufRead`, copied by `AsyncRead`) and reaches end of file
  when the handshake is complete. A write probes the connection with no input:
  `WriteTraffic` before the client's Finished
  (`ServerConfig::send_half_rtt_data`) lets it encrypt 0.5-RTT data at once;
  otherwise, like an ordinary read, a flush or a shutdown, it completes the
  handshake first. A failure in the phase is kept and reported by every later
  operation. The handshake's writes may take a parked writer's registration in
  the transport, so the reader registers both tasks and the write side wakes the
  reader, as below. The replay stance is the buffered server's: the option adds
  no acceptance rule and only gives up waiting for the client's Finished.
- A write encrypts at most 65 536 bytes and returns that count; the next
  write first waits for `Outgoing` to drain, so it holds the records of
  one write at most, besides the bounded answers below and `close_notify`. A
  vectored write gathers small slices, up to 16 384 bytes, into one record
  through a scratch buffer that is zeroed afterwards.
- A read that encodes records for the peer (a KeyUpdate answer, a
  post-handshake authentication response, an alert) writes them at once
  with the joint waker described above, and the write side wakes a parked
  reader when it moves bytes or fails. Until the transport has taken and
  flushed them, later reads go on writing and flushing (a transport that
  buffers until flushed must not keep the answer), and the read's waker is
  kept: a write, flush or shutdown polled meanwhile registers it with the
  transport next to its own, so a write future that took the registration
  over and was then dropped (a timeout) does not strand the read. The
  stream counts the bytes of records the connection queued (application
  data aside) since the last application write; while more than 16 KiB of
  them are unwritten, reads take no input and wait for the transport.
  Application data that writes encrypted does not count, so two peers
  that both write before reading do not stop each other.
- `LazyConfigAcceptor` feeds the same `Incoming` to `UnbufferedAcceptor`;
  bytes behind the ClientHello stay in it for the connection
  `StartHandshake::into_stream` builds. A refusal encodes the
  `UnbufferedAcceptedAlert`, writes and flushes it, then fails.
  `StartHandshake::into_parts` and `from_parts` let a caller keep the
  accepted ClientHello and the received bytes across its own decision.
- `TlsStream::into_parts` returns the transport, the connection, the
  unread plaintext and the TLS bytes not processed or not written, to go
  on by hand or to hand the connection to the kernel.
- `TlsStream::into_split`, for both sides, gives the crate's `ReadHalf`
  and `WriteHalf` (`split.rs`, above): the halves take turns with the
  whole stream, so the stream's two wakers and the early phase work as
  they do for one task per direction. A client's halves report and settle
  its early-data outcome. A server stream split in its early phase reads
  the early data through `ReadHalf::early_data_reader`, which checks in a
  turn of the read half that the connection accepted early data, and
  returns a `SplitEarlyDataReader`: each of its reads is one turn of the
  read half around the stream's early read (`poll_fill_early`). It is an
  `AsyncRead` only, as the read half is. The write half writes 0.5-RTT
  data, flushes (completing the handshake) and sends KeyUpdates and
  heartbeat requests, the same operations as on the whole stream.
- With the `coop` feature the module counts against the task budget as
  the buffered adapter does (`unbuffered/driver/budget.rs`): every
  operation of the API (the `AsyncRead`, `AsyncBufRead` and `AsyncWrite`
  methods, the early-data readers, a KeyUpdate or heartbeat request and
  its flush, a client's `finish_early_data`) starts only while budget is
  left and takes one unit when it completes, and so do the handshake
  futures and `LazyConfigAcceptor`. Every read from the transport after
  the first in one poll takes a unit too (`TlsStream::poll_read_in`,
  and the lazy acceptor's read loop), the stream carrying "this poll has
  read" in `read_before`, which an operation clears when it begins. A
  split half's poll is one operation of the stream. The kernel handoff
  clears it as a new poll and takes no unit for resolving, as at the
  crate root.

A TLS 1.2 server connection paused for a client certificate URL query
(RFC 6066 §5) is answered by the acceptor's
`client_certificate_url_fetcher`, an application closure that takes the
query and returns the objects (`browntls_tokio::certificate_url`, no Cargo
feature): `TlsAcceptor`, `LazyConfigAcceptor`, `StartHandshake` and the
unbuffered counterparts take one, and every place that answers
certificate status queries (handshakes, early-data paths, reads, the
unbuffered driver) answers this query first. Without a fetcher it is
answered `Unobtainable` at once. The fetch runs in the poll that met it
and is dropped with the handshake future. The fetcher authorizes every
destination; the module documentation lists what it must check.

#### Priority pools (`browntls_tokio::pool`)

The `pool` module decides which encryption and decryption operations go
first, after the pools of `titanium-press`. A `SmartQueryPool` hands out
permits, at most `max_running` at a time (the number of processors by
default); queries beyond that wait in a `BTreeMap` keyed by their rank and
their arrival, and each permit that comes back goes to the first of them:
the largest priority number (`PriorityOrder::Descending`, the default) or
the smallest (`Ascending`), the earlier arrival among equal numbers. A
waiting query keeps a ticket (a slot for the permit and two wakers), so
that leaving the queue, before or after the grant, never strands a permit:
a grant passes a ticket that left, and a ticket that leaves after its grant
passes the permit on. `max_waiting` bounds the queue: a query that finds
it full is refused with `PoolError::Full`, whatever its priority. No code
of the caller (a waker, a permit's drop) runs under the pool's lock, and a
waker that panics does not stop the permits.

The streams take part through `query_pool(pool, priority)` on the
connectors, acceptors and `StartHandshake` (buffered and unbuffered) and
`set_query_pool`, `set_query_priority` and `query_priority` on the
streams. Each poll of `poll_read`, `poll_fill_buf`, `poll_write` and
`poll_write_vectored` takes a permit first (`pool::turn::QueryTurn`) and
gives it back when it returns, so a stream holds none while it waits for
its transport or for the application, and the records the poll decrypts
or encrypts are those that waited. The order of the records of one
direction never changes: they are protected in the order of their sequence
numbers by the one poll that holds the connection. A stream's reads and
writes share one ticket, with a waker each, so that whichever is polled
after the grant takes the permit; a task that stops polling one of them
(a `select!` that dropped a read) does not keep a permit from the other
operation of the same stream. It does keep it from every other stream:
a granted permit stays with a stream until the stream is polled or
dropped, so a read given up by a timeout on a stream that lives on can
stop a pool of one permit; the module documentation warns about it.
Handshakes, flushes, `shutdown`, `refresh_traffic_keys`, heartbeat
requests and the early-data readers do not wait. A full queue fails the
operation with `QuotaExceeded` before it touches the connection.
Kernel TLS offload is not supported: the kernel protects the records of a
handed-over connection, `into_kernel_handoff` takes the stream out of its
pool, and the handoff futures do not wait.

A `SmartContextPool` keeps AEAD contexts (`pool::Aead`: AES-128/256-GCM,
ChaCha20-Poly1305 and AES-128/256-CCM of `browntls-crypto`), keys expanded
once, so that the next operation with the same key skips the expansion. It
keeps at most `max_idle` contexts not in use, the one used least recently
going first, and one for each key; a context goes back when its
`SmartContext` is dropped, unless the thread is panicking. Keys are
compared in constant time against every kept context, and kept keys and
their expansions are wiped when they are dropped (evicted, `clear`, or
with the pool). Taking a context never waits: how many are in use is up
to the caller.

`SmartPool` puts the two together, as the high-level `Pool` of
`titanium-press` does: `seal` and `open` take the inputs (anything
`AsRef<[u8]>` and `Send`), copy the key, and enter a job into the
`SmartQueryPool` at once; when its permit comes, the job runs on
`spawn_blocking` of the runtime that made the query, with a context from
the `SmartContextPool`, and sends its result to the `SmartQuery` future.
A thread that ends a job runs the next queued jobs of the same runtime for
up to 10 ms before it gives the permit back, so that short messages do
not each pay for a thread hand-off. Dropping a `SmartQuery` takes a job
that waits out of the queue. A job that panics (only the inputs' `as_ref`
can) resumes the panic in its awaiting task; a job whose runtime shut down
is dropped, and its query ends with `PoolError::NotRun`. Permits that
come back while one is being passed on are queued on the thread and
passed on by the outer call, so a long queue of jobs that cannot start
does not grow the stack.

The same `SmartContextPool` lends record buffers to the unbuffered Tokio
streams given it with `context_pool` (connector, acceptor and
`StartHandshake`). The receive buffer (one record, 18 437 bytes) and the
send buffer are borrowed when bytes arrive or are encoded and given back
as soon as they are empty: everything received was processed and its
plaintext read, everything encoded was written. A read that finds the
transport empty gives the buffer back at once, so a connection that waits
for its peer between records holds none (one that has part of a record
keeps it). The receive buffer is wiped on return as far as bytes were
received into it, which covers the plaintext decrypted in place; the send
buffer, as far as it was handed to the encoder, which is no more than a
write needs since it grows by exactly that. The pool keeps up to
`max_idle` buffers whose allocation is at most 80 KiB (the records of the
largest write, four of 16 KiB) and frees the rest.
The buffered streams' buffers live in `browntls-core` and are not lent,
and neither is the gathering buffer of vectored writes nor the 0-RTT
buffer of a server.

### Kernel TLS offload (`browntls_core::kernel`)

Linux can protect the records of a TCP connection itself (kernel TLS):
`setsockopt(TCP_ULP, "tls")`, then the traffic keys with `TLS_TX` and
`TLS_RX`. The handshake stays in browntls. Afterwards a buffered or unbuffered
connection, client or server, is turned into a `KernelConnection` with
`dangerous_into_kernel_connection`, which returns the `ExtractedSecrets` to
install. The core does no system calls; `browntls-ktls` drives the socket.

The kernel decrypts application data for the application and hands every
other record over, decrypted, with its content type. Those records go to
`KernelConnection::handle_record`, which runs them through the same state
machine as in userspace: handshake messages are joined across records and a
KeyUpdate must end its record (RFC 9846 §5.1), TLS 1.3 KeyUpdate and
NewSessionTicket (stored in the client's session store), post-handshake client
authentication in both roles, alerts and `close_notify`, and the TLS 1.2
HelloRequest. Every record the connection would send (a KeyUpdate, an alert, a
post-handshake authentication message) is queued as plaintext instead of being
encrypted, one fragment per record within the negotiated fragment length.
`pop_output` returns, in order, `Record`s to send with the kernel's
`TLS_SET_RECORD_TYPE`, `TxKeys` to install after the KeyUpdate that announced
them and `RxKeys` to install before the next record is read (Linux stops
reading after a TLS 1.3 KeyUpdate until it has them).

Linux decides that a KeyUpdate arrived from the first byte of each handshake
record alone, for either version. A handshake record that starts with the
KeyUpdate type but is not exactly one whole TLS 1.3 KeyUpdate (part of one, a
fragment of another message that happens to start with that byte, any such
record in TLS 1.2) would leave the kernel waiting for keys that never come, so
`handle_record` fails it with `unexpected_message` instead. A KeyUpdate after
other messages in its record is refused too: the kernel would not pause there
and could read on under the old key. Empty handshake
records and other records between the fragments of a handshake message are
refused as the userspace deframer refuses them. Checks against application
data interleaved with a handshake message (RFC 8446 §5.1) cannot be made: the
kernel delivers that data to the application directly.

The handover is refused while something is in flight that the kernel could
not continue: unread received data or accepted 0-RTT
data, received bytes not yet processed or part of a record (the kernel must
start at a record boundary), queued records or plaintext, a KeyUpdate still
owed, or revocation evidence still pending. After our `close_notify`, a fatal
alert or an encryption failure it refuses for good (`Closed`).
`kernel_handoff_blocker` reports which without consuming the connection, so a
driver can drain it first (`dangerous_into_kernel_connection` drops the
connection when it fails);
`dangerous_extract_secrets` refuses the same things in flight. Secret extraction
must be enabled, QUIC connections and suites without a kernel form (TLS 1.2
AES-CBC, AES-128-CCM-8) are refused, and so is a configured `max_fragment_size`
below the smallest payload limit Linux takes (64 bytes, 63 for TLS 1.3).
`dangerous_extract_secrets` refuses disabled extraction and unsupported suites
with its own errors and otherwise adds the in-flight checks, which take
precedence when something is in flight and apply even after our
`close_notify`, a fatal alert, an encryption failure or a `FragmentTooSmall`
refusal, where `kernel_handoff_blocker` reports another reason first; it also
refuses a partly received handshake message, which the kernel handover instead
carries over and completes from the kernel's records.

What needs the handshake but not the record keys stays available on the
`KernelConnection`: the [exporters](#exporters), the RFC 9266 channel
binding, [exported authenticators](#exported-authenticators-rfc-9261) with
the contexts used before the handover still refused, and what the handshake
negotiated (0-RTT acceptance, ECH status, server name, resumption data,
delegated credentials, transparency information, TLS-PWD user name,
`trusted_ca_keys` acknowledgement, user mapping hint and authorization
data).
A server calls `request_client_auth` there (on the
[streams of `browntls-ktls`](#linux-kernel-tls-browntls-ktls), the method of
that name). When the client verifier
answers that request's certificate with a pending revocation check, the
connection fails at once with `internal_error`: no method resolves the check
after the handover. A server that has to wait for revocation evidence
authenticates the client before it.

The library's limits stay in force. The driver reports the application data
records the kernel sent (`records_sent`); at the suite's confidentiality limit
(RFC 9846 §5.5) a TLS 1.3 connection queues a key refresh and a TLS 1.2
connection `close_notify`. The peer's KeyUpdate and post-handshake
authentication requests are bounded per application data received, which the
driver reports (`application_data_received`). `max_tx_payload_len` gives the
fragment length the peer's `record_size_limit` or the configured
`max_fragment_size` asks for, which the kernel must be told
(`TLS_TX_MAX_PAYLOAD_LEN`, Linux 6.19). The kernel does not pad TLS 1.3
records or enforce the record size limit we announced on what it receives.

Tests drive a `KernelConnection` against a userspace stand-in for the kernel
that protects records with the extracted secrets as Linux does
(`crates/browntls-core/tests/cases/kernel.rs`): data in both directions,
KeyUpdate from either side, tickets after the handover, post-handshake
authentication, closure, the blockers, the limits and malformed records, for
every suite with a kernel form on both providers. They also compare the
exporters with the peer's across the handover and exchange exported
authenticators in both directions.

### Key logging

Client and server configurations use `NoKeyLog` by default. The non-default
`key-log` Cargo feature enables the shared RFC 9850 callbacks. It applies to
buffered and unbuffered TLS, DTLS and QUIC-TLS. Tokio uses the core config,
and a kTLS handoff logs only during the userspace handshake. Omit the Cargo
feature for production. To check whether any dependency enables it, use
`cargo tree -e features -i browntls-core` with the production build options.

With `std` and `key-log` on Linux, `KeyLogFile::try_from_path` opens an
explicit path, and `KeyLogFile::new()` reads `SSLKEYLOGFILE` at construction.
The sink requires local Unix ownership, permission, and lock semantics. It
accepts owner-only regular files under trusted directories, rejects links
and shared destination directories, and skips writes during advisory-lock
contention. File errors leave the TLS exchange usable. The file API stays
available as an inactive sink on other platforms. Custom callbacks do not
require `std`.

The log contains TLS 1.2 master secrets and TLS 1.3 traffic and exporter
secrets, and for Encrypted Client Hello the records below. Access can defeat
confidentiality and integrity for recorded and active sessions, including
applications relying on exporters. Use synthetic test traffic and enforce
access control and retention for any sink. This feature is independent of
the ordinary telemetry controlled by `logging`.

#### ECH records (RFC 9850 §2.3)

With `key-log`, a connection that uses Encrypted Client Hello also hands its
sink `ECH_SECRET`, the KEM shared secret of the HPKE context that seals the
inner ClientHello, and `ECH_CONFIG`, the serialized `ECHConfig` that context
is bound to. Both are identified by the random of the outer ClientHello. The
TLS labels keep their identifier: the inner ClientHello's random when ECH is
accepted, the outer one otherwise. Whoever reads `ECH_SECRET` can decrypt the
inner ClientHello of a capture, and so learns the server name that ECH
hides.

| Party | Writes the two records |
|---|---|
| Client | Once, when the ClientHello carrying a real offer is on its way, whatever the server answers. Never for a handshake that fails before that, never for GREASE, and not again for a second ClientHello. |
| Server, shared mode | Once, for an offer it accepts: the payload opened, the outer name matched the public name where that is checked, and the inner ClientHello decoded. The configuration is that of the key that decrypted. Nothing for a candidate that fails (another key, trial decryption, GREASE) or for a second ClientHello. |
| Client-facing server, split mode | Only after `ech::split::ClientFacing::with_key_log` (over DTLS, `DtlsClientFacingAcceptor::with_key_log`: once per first ClientHello it turns into a forward, not for retransmissions it answers itself), and only for a connection it forwards. It has no key-log file configuration and reads no environment variable, so without that call it logs nothing. It never holds the inner connection's traffic secrets; over DTLS it does hold credentials and traffic keys for its separate authenticated outer tunnel. |
| Back-end server, split mode | Never. Its TLS secrets are identified by the inner ClientHello's random. |

The secret leaves the HPKE implementation only when three things hold: the
feature is compiled in (`browntls-core`'s `key-log` enables the feature of
the same name in `browntls-crypto`, without which that crate has no
interface that returns it), the sink answers `will_log("ECH_SECRET")`, and
the suite is the built-in provider's. The hook on `crypto::hpke::Hpke` is
hidden and its trait cannot be named outside the crate, so an HPKE suite of
another library cannot supply a value: such a connection logs `ECH_CONFIG`
alone. Inside the crate the capturing setup takes a `KeyLogAuthorisation`,
which only the sink's answer makes, so no code path reaches it without
asking. The value is the output of the KEM's `Encap` or `Decap`
(`shared_secret` in RFC 9180 §5.1.1), never a key, nonce or exporter secret
of the context. It is a local of the function that writes the record, in a
buffer zeroised on drop; the state kept for the connection does not hold it.

`KeyLogFile` writes `ECH_SECRET` values of 32, 48 or 64 bytes (the `Nsecret`
of the KEMs of RFC 9180) and `ECH_CONFIG` values that are one well-formed
`ECHConfig`. The integration tests read such a file back together with the
captured outer ClientHello and decrypt the inner ClientHello with an HPKE
key schedule written over independent primitives
(`crates/browntls-core/tests/ech_native/key_log_fixture.rs`), for a buffered
connection and one HPKE suite (X25519, HKDF-SHA256, AES-128-GCM). The tests
of the unbuffered, Tokio and facade entry points check the labels and the
identifier, not the values. In the Docker E2E job `Key-log
interoperability`, the logs of the E2E peer are compared with OpenSSL
3.0's for the same TLS 1.2 and 1.3 connections (`tests/e2e/key_log.py`),
and Wireshark 4.6.4 decrypts captured browntls connections with either
side's log, the inner ClientHello from `ECH_SECRET` and `ECH_CONFIG`
included, while the same log without those two records decrypts nothing
(`tests/e2e/key_log_wireshark.py`). Upstream Wireshark decrypts ECH over
TLS only; the test image carries a patch, written from RFC 9849 §5.1-§5.2,
that adds DTLS 1.3, so the DTLS ECH records and the accepted DTLS ECH
handshake (inner ClientHello, both acceptance confirmations, after the
cookie's HelloRetryRequest) have an independent passive reader. No
external DTLS implementation accepts or completes DTLS ECH with browntls.

### Linux kernel TLS (`browntls-ktls`)

`KtlsStream::new` takes a buffered `ClientConnection` or `ServerConnection`
(the sealed `Offload` trait) and a connected TCP socket. It refuses a
connection that cannot be offloaded before touching the socket, then attaches
the `tls` upper layer protocol, which fails without kernel support and
otherwise leaves the bytes alone until keys are installed. It then clears the
transient blockers: it completes the handshake with `complete_io`, writes the
queued records, moves received plaintext and accepted 0-RTT data into its own
buffer (read before anything from the kernel), and reads exactly
`bytes_to_record_boundary` bytes while a record is incomplete, so the kernel
starts at a record boundary. Until here every failure is
`HandoffError::Refused`, which returns the connection, the socket and any
plaintext already taken; the connection can go on in userspace. Then it
installs `TLS_TX`, `TLS_TX_MAX_PAYLOAD_LEN` when the peer asked for smaller
records (after `TLS_TX`, so the kernel applies the TLS 1.3 bound) and
`TLS_RX`; a failure from here on is `HandoffError::Failed`.

`KtlsStream::from_unbuffered` takes an `UnbufferedClientConnection` or
`UnbufferedServerConnection` (the sealed `Handover` trait, which the buffered
types implement too) with `UnbufferedParts`, the buffers the caller's driver
keeps for it. After the same refusal checks and the attachment of the upper
layer protocol it drains the connection through `process_tls_records`:
encoded bytes are written before each call and before a `TransmitTlsData`
is acknowledged, queued records are encoded and written, application data
and accepted 0-RTT data move into the parts, and every read takes at most
the rest of the record at the front of the received bytes (a header first
when none is buffered). It reads while the handshake is blocked, while a
server that sends 0.5-RTT data waits for the client's Finished, and while a
server waits for a client's answer to a post-handshake CertificateRequest
(up to 64 KiB of application data), and it hands over once the connection
reports `WriteTraffic` with every received byte processed and no blocker.
Bytes left behind the peer's `close_notify` are refused, as with buffered
connections; a pending certificate status or client certificate URL query
is refused as `Unsupported`, for the caller to answer and try again. Every
refusal returns the connection, the socket and the parts as the drain left
them (`UnbufferedHandoffError::Refused`). Accepted 0-RTT data comes first
in what the stream returns on both paths, and `KtlsStream::early_data_len`
says how much.

`CryptoInfo` builds the `tls12_crypto_info_*` option values (AES-GCM-128/256,
AES-CCM-128, ChaCha20-Poly1305) byte by byte in the kernel's layout and wipes
them on drop. Reads use `recvmsg` with room for `TLS_GET_RECORD_TYPE`:
application data goes to the caller and is reported with
`application_data_received`; any other record is collected until `MSG_EOR`
(the kernel continues a partly read record on the next call, never mixing
types) and given to `handle_record`. Each output is then carried out in order:
records with `sendmsg` and `TLS_SET_RECORD_TYPE`, new keys with `TLS_TX` or
`TLS_RX` from sequence number zero. The kernel takes a control record within
the payload limit whole or, on a full non-blocking socket, not at all
(`EAGAIN`); the stream then keeps it and the outputs after it in a backlog
that is carried out before anything else is sent, so no application data or
transmit key change overtakes it. New receive keys never wait there: they
are installed at once, and each blocked attempt looks only at the outputs
new since the last one, so the backlog is never scanned whole. Reading does
not wait for room to send while the backlog is small: `read` sends what it
can and goes on, a `write` that sent bytes reports them even if the outputs
it triggered must wait, and `flush` sends what is left (including a fatal
alert after a failure). Once the backlog costs more than 64 KiB (each
output its in-memory size plus a record's payload, the userspace cap on
unwritten control records), `read` takes in no more records and reports
`WouldBlock` until the socket takes it (`AsyncKtlsStream` waits for room),
so a peer that keeps asking for answers it does not read cannot make the
backlog grow without bound. The check falls before each record is read, so
the backlog may pass the bound by what one record calls for. The descriptor's
flags are never changed. Writes are one plain `send` each, which closes its last
record, so `n` bytes make at most `n.div_ceil(max)` records (unless the
kernel closes records early under memory pressure); that bound is reported with
`records_sent`, and a write takes at most 64 records so the confidentiality
limit is met in steps (it can be passed by fewer than 64 records). Bytes sent
on the socket directly (`splice`) must be reported with
`KtlsStream::records_sent`; a file is sent with `sendfile` (below), which
counts for itself. TCP closing without `close_notify` is
`UnexpectedEof`, as is every later call. A refused handover can be retried on
the same socket (an attached `tls` ULP is accepted), and a peer
`record_size_limit` the kernel cannot honour (before Linux 6.19) is refused
before any key is installed. A reduced negotiated receive limit keeps the
connection in userspace because Linux kTLS cannot enforce that limit.
Linux pauses reception whenever a handshake record
starts with the KeyUpdate type byte or holds only part of a KeyUpdate; browntls
then has no keys to install, so the stream fails on `EKEYEXPIRED` instead of
hanging. A close_notify followed by more data before the handover, a whole
record or part of one, is refused without waiting for the rest. On a
non-blocking socket (and, as the kernel's code reads, one with a send
timeout) the kernel may still hold part of a record after a write
returned: `KtlsStream::unsent` tells how much (see the ledger below), and the
caller waits for it to be zero before closing.

What follows the handover lives in one `Engine` (`src/engine.rs`): the
`KernelConnection`, the plaintext from before the handover, a control record
in transit and the backlog. It owns no socket; every call takes the
descriptor, and reports `WouldBlock` only for what it documents (a read when
the kernel has no record or the backlog is over its bound, a write or flush
when the socket has no room).
`KtlsStream` is that engine with a socket.

Both streams lend the `KernelConnection` read only: a caller that took its
outputs or reported records to it would part it from the socket. What needs
it mutably is a method of the stream (`src/post_handshake.rs`, one macro for
both). `request_client_auth` on server streams sends the CertificateRequest
as `refresh_traffic_keys` sends a KeyUpdate, waiting in the backlog when the
socket is full; a refusal is `InvalidData` and changes nothing. The reads
process the client's answer. `request_authenticator`, `authenticator` and
`validate_authenticator` (RFC 9261) and `take_heartbeat_response` do no I/O;
the first three fail once the engine has recorded a failure, which may be
one of the socket that the `KernelConnection` does not know.

The engine also keeps a ledger (`src/ledger.rs`) of what the kernel was given
to send, because the kernel does not say when it has sent it. On a
non-blocking socket Linux reports a write as done once the record is
encrypted, even when TCP had no room for all of it (`tls_sw_sendmsg` does not
pass on the `EAGAIN` of its push), and sends the rest from a work item when
room appears; a FIN or a close before that drops what is left, and the peer
sees a truncated stream. Nothing reports that work, but two counters tell how
far it has come. The transmit record sequence number, read back with
`getsockopt(TLS_TX)`, counts the records made (exactly: the kernel may close
records earlier than the stream can predict); the buffer is wiped after the
read, since the kernel returns the key with it. TCP's count of the bytes it
has taken is `tcpi_bytes_acked` (`TCP_INFO`) plus the unacknowledged bytes it
holds (`SIOCOUTQ`); the two come from two calls, so the acknowledged count,
which only grows, is read on both sides of the other and the reading repeated
while it moved, and a reading that never settles is a lower bound. The ledger
takes TCP's count when the transmit keys are installed, adds up the plaintext
the engine hands over (application data and control records) and the records
made under each set of keys (the kernel counts from zero after a key update),
and knows what a record adds to its plaintext (22 bytes in TLS 1.3; 29 in
TLS 1.2 with AES-GCM, 21 with ChaCha20-Poly1305). The records' bytes on the
wire less what TCP has taken since the handover is what the kernel still
holds: `unsent()` on both streams, which may read high while
acknowledgements arrive and never low. When the counters cannot be read at
the handover, or bytes were sent on the socket directly
(`records_sent`), there is no ledger and `unsent()` says so
(`Unsupported`). A FIN takes a sequence number, so the count no longer fits
once the write side is shut.

`sendfile` on either stream sends part of a regular file as application data
with `sendfile(2)`, the kernel making the records from the file's pages. It
goes through the engine like a write (the outputs that wait first, at most 64
records' worth a call, the plaintext entered in the ledger), with three
differences.

The engine never asks for more than the file holds behind the offset
(`fstat`; anything but a regular file is refused). Asked for what is there or
less, the kernel closes the last record like a write. When it finds the end of
the file before the count, having sent something, it sends what it holds
without `MSG_DONTWAIT` (`tls_sw_splice_eof`), and the call waits for TCP to
take all of it, on a non-blocking socket too. A file that holds less than the
size it reports (cut short between the two calls, or on a file system that
reports sizes it does not have) can still bring that about.

The records are counted by the kernel's record sequence number, read on both
sides of the call, plus one. A call cut short (no room on a non-blocking
socket, a signal on a blocking one) leaves its last bytes in a record that a
later call closes, and the kernel may close a record early (too many pieces of
pages in it, or memory pressure), so the bytes sent do not bound the records
made. The bytes of an open record go out with whatever is sent next, are in
`unsent()` until then, and are lost if the stream is dropped first. Without the
kernel's counters the engine reports a record for every 4096 bytes on top of
those the bytes alone make.

`sendfile(2)` has no flag against `SIGPIPE`, which a peer could otherwise
bring upon a process that does not ignore the signal by resetting the
connection. Kernel TLS raises it in two places: during a `sendfile` on a
connection closed for sending, even when the call reports bytes as sent
(`tls_sw_sendmsg_locked` returns what it copied and raises the signal for the
error behind it), and when the socket is closed, where the records the kernel
still holds are sent with the flags of the calls that made them. Both are
answered with `sys::HeldSigpipe`, which blocks the signal for the calling
thread and, when dropped, takes a `SIGPIPE` that became pending meanwhile
(`sigtimedwait`) before it unblocks the signal again, if the caller had not
blocked it; one that was pending before is left alone, and one sent to the
process by something else meanwhile cannot be told from the kernel's and is
taken too. `sys::sendfile` holds it for the length of the call. A stream that
sent a file holds it while it is dropped (`src/quiet_close.rs`): the stream's
`Drop` takes the hold, and the field that keeps it is declared right behind
the socket, so that the socket, and nothing else, is dropped under the hold.
The kernel sends the held records when the last reference to the socket goes,
in whichever task drops it. A socket the stream does not own (a borrowed or
shared one), a duplicate, and a descriptor inherited by a child process (which
closes it at `exec` if it is close-on-exec, and whenever it does otherwise,
possibly after the parent dropped the stream) are closed elsewhere, and that
closer has to see to the signal itself:
nothing in userspace can discard the records.

`AsyncKtlsStream::sendfile` runs the same call when Tokio reports the socket
writable; only the socket is waited for, not the file's storage. The tests
(`tests/sendfile.rs`, `tests/tokio_zero_copy.rs`, and unit tests in
`src/sys.rs` and `src/sigpipe_tests.rs`) count the records on the wire, drive
KeyUpdates with a suite whose keys last for 100 records, fill a non-blocking
socket, and show that a count past the end of the file does not wait for a
peer that is not reading. A handler counts the `SIGPIPE`s delivered to the
test process: none from `sendfile` on plain TCP and on kernel TLS sockets of
both streams whose write side was closed, and none from dropping those
streams.

`set_tx_zerocopy_sendfile` on either stream sets `TLS_TX_ZEROCOPY_RO` (Linux
5.19; off after the handover), which lets a network device that encrypts the
records itself send the pages of a `sendfile` without a copy; the file must
then not change until its bytes are acknowledged, or a retransmission carries
a record that does not authenticate. With software encryption in the kernel
the option changes nothing. The tests (`tests/zero_copy.rs`,
`tests/tokio_zero_copy.rs`) read it back on the running kernel.

`set_rx_expect_no_pad` sets `TLS_RX_EXPECT_NO_PAD`: TLS 1.3 records are
decrypted straight into the reader's buffer on the promise that the peer does
not pad. A record that is padded after all, or is not application data, is
decrypted a second time into a buffer of the kernel's and copied out, so the
peer decides how often the work is done twice, and the option is the
application's to set. Before Linux 7.2 `tls_decrypt_sw` does not take back the
reader's position the first attempt advanced: the copy lands behind the first
attempt's output, and a peer that pads corrupts what the application reads.
The engine therefore sets the option only when `uname` reports release 7.2 or
later, and refuses it (`Unsupported`) on anything older or that it cannot
parse, including older kernels that carry the correction and the release
candidates of 7.2 (the correction came with 7.2-rc7); when `uname` itself
fails, its error is returned and the option stays off. The release is the
only evidence: a kernel built from a 7.2 pre-release source whose release
does not name a release candidate is taken for 7.2. While the option is set,
every read zeroes its buffer for up to a record's length behind the bytes it
reports (and all of that length after an error, `WouldBlock` included, before
which a padded record without content may have been decrypted there): the
first attempt writes there the plaintext of a control record that follows the
data, a padded record's padding, or the output for a record that then fails to
authenticate. `tests/zero_copy.rs` reads against a userspace peer that pads two
records of three (a wrapper around the suite's encrypter) and checks every
read's buffer; on an older kernel the tests check the refusal instead.

`AsyncKtlsStream` (feature `tokio`) is the engine with a
`tokio::net::TcpStream`, implementing `AsyncRead` and `AsyncWrite`. Each
system call runs inside `TcpStream::try_io`, so a call that finds the socket
not ready clears Tokio's readiness and the task is woken when it changes;
plaintext from before the handover, the peer's closure and a failure are
reported without the socket. `AsyncKtlsStream::from_client` and `from_server`
take a `browntls-tokio` stream over a `TcpStream`: they refuse what driving
cannot clear and attach the `tls` upper layer protocol before anything is
taken from the stream, ready it with
[`into_kernel_handoff`](#asynchronous-streams-browntls-tokio), check the
record size and install the keys. Until the keys go in, every failure returns
the stream and the plaintext taken (`StreamHandoffError::Refused`), so it can
go on in userspace. 0-RTT data a server had accepted and not read is the
front of the plaintext the stream returns first; the stream and the refusal
carry its length (`early_data_len`), because it can be replayed and a
`browntls-tokio` stream would have returned it through `early_data()` only.
`from_unbuffered_client` and `from_unbuffered_server` take the streams of
`browntls_tokio::unbuffered` the same way, through their own
`into_kernel_handoff`. `AsyncKtlsStream::new` takes a connection already at
rest, buffered or unbuffered (`Handover`), and its socket. A
read that owes the peer something (a KeyUpdate answer) and finds the socket
full registers for writability as well as readability.
Tokio keeps one waker per direction, and the stream may be split into halves
on two tasks, so the reader and a parked writer register a waker that wakes
both: neither can lose its wakeup to the other's registration. `poll_shutdown`
queues `close_notify` once, sends what waits, waits until the ledger shows
that TCP has taken every record, and shuts the socket's write side. While
the kernel holds records, the stream waits for the socket to have room: the
kernel schedules its work item when room appears, just before it wakes the
socket's waiters. That the socket has no room is something `poll` shows and
Tokio's cached readiness does not, so the stream asks the kernel. Once there
is room and the ledger still shows records held, the work item is under way
and nothing reports its end, so the stream looks again after a pause
(`src/drain.rs`): four times it only yields to the runtime, then a clock
thread wakes it after pauses from a quarter of a millisecond to eight
milliseconds. Yielding longer was not seen to help: on one Linux 7.0 host,
in four runs, records still held after two looks stayed held through 315 to
393 more within a millisecond and were gone after the first pause (the work
item, queued on the task's own processor, may not run until the thread
blocks or the scheduler's next tick; a reading, not shown). That thread is
one for the whole process, started with the first alarm and gone
five seconds after the last; where it cannot be started the task goes on
yielding. The pauses use no timer of the runtime, which may have none. The
wait ends with an error when the socket hangs up or has an error pending
while records are held (they will not be sent; `POLLERR` alone is not taken
for that, since the socket's error queue raises it too), when the counters
cannot be read or do not fit, and with `TimedOut` when the same records have
been held for five seconds although the socket had room and TCP had nothing
in flight whose acknowledgement would make the kernel send. Only where there
is no ledger (`Unsupported`) does the stream wait for room alone, as it did
before the ledger existed: that narrows the window without closing it. A test of
that earlier wait, which shut down straight after writing a megabyte
into 4096-byte socket buffers, failed in one of six kernel CI jobs: the
kernel end's read after its shutdown failed with `BrokenPipe`. The likely cause,
from reading the kernel and not shown by the log, is the kernel's late send
meeting the FIN (`EPIPE`, which the kernel then leaves on the socket as its
error). The wait for room (ask the kernel, stay pending without room, be woken
when room appears), the pauses and the five-second limit are tested without
kernel TLS (`src/tokio_stream.rs`, `src/drain.rs`), as is TCP's count on plain
TCP (`src/ledger.rs`). The other tests
(`crates/browntls-ktls/tests/tokio_offload.rs`) run on the running kernel
like those of `KtlsStream`: both ends offloaded for every
suite with KeyUpdates, data in flight at the handover kept in order, an
offloaded server against a userspace client (tickets, KeyUpdate, closure), a
KeyUpdate answered by a read while the socket is full (the answer seen on the
wire by a relay), split halves across key updates, a client still in its
0-RTT phase (with the server's count of accepted 0-RTT data), truncation, a
megabyte written through small socket buffers and shut down at once, a
shutdown that stays pending while the kernel holds records a peer does not
read (and the count of them), a peer that closed TCP before the handover (the
kernel attaches the upper layer protocol to an established connection only,
`ENOTCONN`; the stream goes on in userspace), and refusals that return the
stream.

`src/sys.rs` is the crate's only `unsafe` code, an exception to the workspace's
`unsafe_code = "deny"`: `setsockopt`, `getsockopt`, `poll` on one descriptor
without waiting, `ioctl(SIOCOUTQ)`, `uname`, `sendfile` (whose only pointer is
to the offset) with `fstat` and the calling thread's signal mask around it,
`sendmsg`/`recvmsg` with one control message, plain `send`, and
`clock_gettime(CLOCK_THREAD_CPUTIME_ID)` for the routing's write timing. Its
invariants are listed at its top: borrowed descriptors,
pointers only into live values with their lengths, the thread's signal mask
left as it was, control messages built and
read through the libc `CMSG_*` functions within a `cmsghdr`-aligned buffer
sized with `CMSG_SPACE`, and no value created from kernel output but plain
integers. The tests (`crates/browntls-ktls/tests/offload.rs`) run over
loopback TCP against the running kernel: both ends offloaded for every suite
with KeyUpdates from both sides (and, on these blocking sockets, the ledger
at zero to the byte after every call), an offloaded end against a userspace
peer in
each role (tickets, a KeyUpdate from the userspace end, data that arrived with
the Finished, closure, and the recorded TLS 1.2 explicit nonces, which must
never repeat), a peer's smaller `record_size_limit`, truncation, and a refused
handover. They are skipped without the `tls` module unless
`BROWNTLS_KTLS_REQUIRED=1`, which the x86-64 and aarch64 CI jobs and the
Tokio lower bound job set after `modprobe tls` (the riscv64 job does not, so
there they may be skipped).

### Delegated credentials (RFC 9345)

`browntls_core::delegated_credential` holds the `DelegatedCredential` codec,
signing (`DelegatedCredential::issue`) and validation (`validate`, the
check both sides run on a received credential, public for callers that
handle credentials below the handshake); the native provider
adds `crypto::native::delegated_credential::generate`, which creates an
ECDSA (P-256/384/521), Ed25519 or Ed448 credential key and has the
certificate's key sign the credential. A credential is issued for the side
that authenticates with it (the signed context string differs, §4) and
attached to a `CertifiedKey` for that side: `with_delegated_credential` for a
server, `with_client_delegated_credential` for a client. Pass the configured
`CryptoProvider` to either attachment method or a
`DelegatedCredentialKey` constructor. The provider verifies the issuer
signature against the exact leaf and role; the leaf must carry
`DelegationUsage` and the `digitalSignature` key usage. Key association
uses the delegated signer's SPKI or a one-time signature when the signer
cannot export it. Attachment checks that the credential expires strictly
inside its parent's validity period and accepts staged credentials.
`check_usable_at` checks activation at a caller-supplied time, and
presentation uses the connection clock. `DelegatedCredential::to_bytes`
returns a `Result` and checks the enclosing extension length. Use the
fixed-identity config builders `with_single_certified_key` and
`with_client_auth_certified_key` to install a prepared key, or return it
from a certificate resolver. A side only presents credentials attached for
it, so one `CertifiedKey` can serve both roles. Credential keys
may not be `rsaEncryption` keys (§4): the
`rsa_pss_rsae_*` schemes are never issued, attached, offered or accepted
(`rsa_pss_pss_*` is allowed). `CertifiedKey` keeps its credentials in a
private field (`delegated_credentials()` reads them), so it can no longer
be built with a struct literal; `CertifiedKey::new` remains.

- Server: when the ClientHello carries `delegated_credential` and a
  credential is unexpired, has at most seven days left and expires before
  its certificate, uses a `dc_cert_verify_algorithm` the client listed in
  both `delegated_credential` and `signature_algorithms` (which governs
  CertificateVerify) and is signed with a scheme in its
  `signature_algorithms`, the credential goes on the end-entity
  CertificateEntry and its key signs CertificateVerify. Otherwise the
  certificate key signs, as before. Never with raw public keys or TLS 1.2.
- Client: off unless `ClientConfig::enable_delegated_credentials`. The
  chain is verified as usual; then the credential is validated (offered
  schemes, not expired, at most seven days left and not beyond the
  certificate's `notAfter`, CertificateVerify scheme equal to
  `dc_cert_verify_algorithm`, `DelegationUsage` and `digitalSignature`,
  signature by the certificate key) and CertificateVerify is verified with
  its key through
  `ServerCertVerifier::verify_tls13_signature_with_delegated_key` (the
  default implementation refuses). `delegated_credential` on
  `ClientConnection`, `UnbufferedClientConnection`, `dtls::ClientConnection`
  and `quic::ClientConnection` returns the credential used by a full
  handshake; it remains `None` on a resumed connection.
- Client credentials (§4.1.2) mirror this with the roles exchanged. A
  server asks for them only while `ServerConfig::enable_delegated_credentials`
  is set: its CertificateRequests, in the handshake and after it
  (`request_client_auth`), then carry `delegated_credential` with the client
  certificate verifier's TLS 1.3 schemes other than `rsa_pss_rsae_*`. A
  client whose resolved `CertifiedKey` has a client credential the request
  accepts (same conditions as for a server, by the client's clock) puts it
  on its end-entity CertificateEntry and signs CertificateVerify with its
  key; otherwise the certificate key signs. The credential is tried first,
  so a client whose certificate key cannot sign (kept offline) still
  authenticates when the server accepts credentials. The server verifies
  the chain as usual, validates the credential when CertificateVerify
  arrives using the real signature and delegated-credential schemes sent
  in that specific CertificateRequest, and checks the signature with the
  credential's key through
  `ClientCertVerifier::verify_tls13_signature_with_delegated_key` (the
  default implementation refuses; `WebPkiClientVerifier` implements it). It
  checks the credential's expiry again when the client's Finished arrives.
  `client_delegated_credential` on `ServerConnection`,
  `UnbufferedServerConnection`, `dtls::ServerConnection`,
  `quic::ServerConnection` and the server's `KernelConnection` returns
  the credential of the client's current identity: that of the full
  handshake, replaced (or cleared) by each successful post-handshake
  authentication (a declined one leaves it, like `peer_certificates`);
  `None` on a resumed connection. Never with raw public keys
  or TLS 1.2. `browntls-tokio` streams reach the accessors through
  `get_ref`.
- Resumption: the client and server save the absolute expiry of the delegated
  credential that authenticated the original full handshake. A ticket is not
  offered or accepted, including for 0-RTT, when the current time is at or
  after that deadline. The client checks again after the resumed server
  Finished so a handshake that crossed the deadline cannot complete. Every
  descendant ticket carries the original deadline unchanged; the server also
  caps its advertised ticket lifetime to the remaining credential lifetime
  and sends no ticket when none remains. This is independent of an RFC 9973
  external-PSK binding; both properties are retained when both authenticated
  the session. A server keeps the deadline of a client's credential the same
  way, next to its own: a ticket is passed over at or after either deadline,
  or when the session's client used a credential and the configuration no
  longer enables them, the ticket lifetime is capped by both, and the
  resumed handshake is aborted if the deadline passes before the client's
  Finished.
- Persistence: the private client session value carries the deadline without
  changing `ClientSessionStore`. The server session encoding has a mandatory
  tagged deadline field. Because the encoding from before server credentials
  cannot distinguish sessions authenticated with a delegated credential, the
  change that added the field deliberately rejects every server session value
  written before it (TLS 1.3 and TLS 1.2); old and new members of a
  mixed-version fleet therefore cold-miss each other's cached sessions and
  tickets rather than resuming ambiguous authentication state. Client
  credentials later made the tag a bit mask (1: the server credential's
  deadline follows, 2: the client credential's). Values with that field
  written before client credentials (tag 0 or 1) still decode; a server
  from before client credentials rejects a value that carries a client
  deadline, so it never resumes a session whose client authentication it
  cannot bound.
- Alerts (§4.1.1 to §4.1.3), the same on both sides: an invalid credential
  is `illegal_parameter`; one the receiver did not ask for is
  `unexpected_message`; one on an entry other than the end entity's is
  `illegal_parameter`; a CertificateVerify that fails under the
  credential's key gets the same alert as one that fails under a
  certificate key (`decrypt_error` for a bad signature).
- Exported authenticators (RFC 9261) do not carry delegated credentials: an
  authenticator's Certificate entry with one is refused.
  External peers: BoringSSL sends a server credential to a browntls
  client, tlslite-ng accepts a browntls server's, and Fizz exchanges client
  credentials (§4.1.2) with browntls in both roles, generating its own
  ([extension
  interoperability](../tests/e2e/README.md#extension-interoperability)).

### Exported authenticators (RFC 9261)

`browntls_core::exported_authenticator` adds `request_authenticator`,
`authenticator` and `validate_authenticator` to `ClientConnection` and
`ServerConnection` (with `std`) and to `UnbufferedClientConnection` and
`UnbufferedServerConnection` (also without `std`), to the
`KernelConnection` either becomes (also without `std`) and to the DTLS
`dtls::ClientConnection` and `dtls::ServerConnection` (RFC 9261 §1 covers
DTLS 1.2 and later; the DTLS 1.3 exporter differs from TLS 1.3's only in
its HKDF label prefix, and DTLS 1.2 handshakes always negotiate the
extended master secret that the TLS 1.2 exporter requires). The blocking
`dtls::UdpClient` and `dtls::UdpServer` and the Tokio event server reach
them through `connection_mut`; the Tokio `dtls::UdpClient` has the three
methods itself (making or validating an authenticator completes the
handshake first), and a Tokio `UdpSession` has them as calls through the
driver's command queue, each charged as one datagram (larger input,
request extensions included, is `InvalidInput`; a client authenticator
with a chain that large has to be validated through the event server),
with the result on a channel of its own. QUIC connections do not have
them. The
`browntls-tokio` streams, buffered and unbuffered, reach
them through `get_mut`, and their split halves through `with_stream`; the
methods do no I/O, so the streams add none of their own. One macro per
side defines the methods, with the same signatures and documentation, on
the buffered and the unbuffered type, and their
bodies call the same code on the `ConnectionCore` both APIs drive (the
exporter, the context lists, the request digests, the verifier calls and
the clock). Without `std` the default time provider has no clock, so
validation fails with `FailedToGetCurrentTime` unless the configuration
has one. The messages are carried by the application protocol,
not the record layer. A client request is a `ClientCertificateRequest`
(type 17), a server request a TLS 1.3 `CertificateRequest`; the answer is
TLS 1.3 `Certificate`, `CertificateVerify` and `Finished` messages, or a lone
`Finished` over an empty certificate list to decline (also when no key can
sign with a requested scheme). A server may authenticate spontaneously with
a random 32-byte context.

- Keys: the exporter with the labels `EXPORTER-client authenticator
  handshake context` / `... finished key` (`server` for server
  authenticators), a zero-length context (§5.1; in TLS 1.2 its two length
  octets enter the RFC 5705 seed, in TLS 1.3 it equals no context) and the
  length of the connection's hash. TLS 1.3 and TLS 1.2 with the extended
  master secret (the TLS 1.2 exporter refuses sessions without it); for
  TLS 1.2 the HMAC comes from a TLS 1.3 suite of the provider with the
  same hash.
- Validation: the request must be one this side made and not yet answered
  (recognised by a digest of its bytes); framing is bounded by the
  handshake message limit; request type and context are checked;
  `Finished` is compared in constant time before any certificate or
  signature is verified; the CertificateVerify scheme must be one the
  request offered (for a spontaneous authenticator, one the client's
  verifier supports); then the chain and signature go through the
  configured `ServerCertVerifier` (with the connection's server name, the
  SNI; no secondary host names) or `ClientCertVerifier`. Entry extensions
  are refused.
- Contexts: a request's context has 0 to 255 bytes (RFC 9261 §4 and §7.1;
  an empty one is valid but predictable, so applications should choose a
  random one). A spontaneous authenticator's context must be nonempty:
  §5.2.1 requires it to be unpredictable, and the empty one certainly is
  not (other fixed values cannot be told apart from random ones); ours are
  32 random bytes. A context of one side's requests is not used in the
  other side's (§4): a side refuses to request a context it answered, and
  to answer a context it requested.
- Local policy: contexts are used once per connection
  (a reused context is `PeerMisbehaved::ReusedAuthenticatorContext`). Each
  side keeps three lists of at most 256 entries, capped separately:
  requests it made, authenticators it made, and spontaneous authenticators
  it validated. A full list makes further requests, authenticators or
  spontaneous validations fail; answers to its own requests are recorded
  on the request, so a peer cannot use up the room they need. A request's
  `signature_algorithms` is required; `certificate_authorities` may be set,
  `server_name`, `oid_filters` and `status_request` are not supported.
- Errors are returned to the caller; no alert is sent and the connection
  continues, since the messages are outside the TLS record layer.
- Fizz is the one external peer: the Docker [extension
  interoperability](../tests/e2e/README.md#extension-interoperability)
  scenarios exchange
  requests, authenticators and empty authenticators with it in both roles
  over TLS 1.3, and spontaneous server authenticators both ways, and check
  that browntls rejects a corrupted Finished and an unrequested scheme.
  Fizz departs from RFC 9261 in three places (requests without their
  handshake header, a fallback to unrequested schemes, an empty
  spontaneous context), which a patch in the peer image corrects; the
  patch also lets Fizz make a request with an empty context, which the
  scenarios exchange both ways. TLS 1.2
  and DTLS are tested browntls to browntls only. The Tokio
  tests (`crates/browntls-tokio/tests/exported_authenticators.rs`) run
  every sequence through each kind of stream and half, carry the messages
  over the connection from two tasks, and show that a stream returned
  before its handshake (0-RTT) exports only once a flush completed it.
  The DTLS tests (`dtls_exported_authenticators.rs` and
  `dtls_udp_exported_authenticators.rs` in
  `crates/browntls-core/tests/cases/`) run every sequence over DTLS 1.3
  and DTLS 1.2 on the simulated network and over loopback UDP, across
  KeyUpdates and lossy handshakes, and show that an authenticator binds to
  its connection; `crates/browntls-tokio/tests/dtls_exported_authenticators.rs`
  runs them through the Tokio client, event server and session.

### Encrypted Client Hello (RFC 9849)

`browntls_core::ech` implements ECH on top of the HPKE traits in `crypto::hpke`
(`Hpke`, `HpkeSealer`, `HpkeOpener`); the native provider implements them in
`crypto::native::hpke` for every `browntls_crypto::hpke` suite. The
RustCrypto provider has no HPKE, so the client and the servers that decrypt
need the native provider or another implementation of the traits; the
back-end server of split mode decrypts nothing and works with either
provider. Both server topologies of RFC 9849 §3.1 are implemented: shared
mode, where one server decrypts and terminates the connection, and split
mode, where a client-facing server decrypts and relays the connection to a
back-end server that terminates it.

- Client (`ClientConfig::ech_mode`): `EchConfig::new` picks the first
  configuration in an `ECHConfigList` with RFC 9849's version, no unknown
  mandatory extension, a public name that is an LDH host name not ending in a
  numeric or `0x` label, and a cipher suite the given HPKE suites cover. The
  handshake state machine builds the inner ClientHello (TLS 1.3 only, an
  `inner` ECH extension, no 0-RTT, and no TLS 1.2 session: TLS 1.2 sessions
  are not even looked up, so the `legacy_session_id` both hellos share is
  always fresh random and never one a TLS 1.2 server issued for the hidden
  name), then
  `ech::client` seals it into the outer one: a fresh random, the public name
  as SNI, no ALPN (over QUIC the inner hello's ALPN offer, below), a GREASE
  `pre_shared_key` mirroring the inner PSK, the
  longest run of extensions identical in both replaced by
  `ech_outer_extensions`, and the §6.1.3 padding. With RFC 8701 GREASE on,
  both hellos carry the same GREASE values; RFC 7685 `padding` goes only into
  the outer hello (the inner one is padded by §6.1.3), sized for the outer
  hello and covered by its AAD. An inner PSK, a ticket or an external PSK, is
  mirrored by a GREASE one in the outer hello. Both transcripts are kept
  until the ServerHello (or the HelloRetryRequest's ECH extension) shows
  whether the server confirmed acceptance; on rejection the handshake
  continues with the outer hello, authenticates the public name, answers a
  CertificateRequest with an empty Certificate, and after Finished sends
  `ech_required` and fails with `Error::RejectedEch`, which carries the
  retry configurations. A HelloRetryRequest that confirmed acceptance
  followed by a ServerHello that does not is `illegal_parameter`. GREASE
  (`EchMode::Grease`) sends a random `config_id`, a real `enc` and a payload
  sized like a padded inner hello, and ignores the server's ECH answers.
- Server in shared mode (`ServerConfig::ech`, `EchServerConfig`): keys are
  matched by `config_id` (several keys may share one) and trial-decrypted;
  with `EchServerConfig::with_trial_decryption` every key is tried whatever
  the identifier (§7.1, the second method, for clients that randomize it;
  §10.4 allows it only when configured, since each ClientHello that does
  not decrypt then costs one decapsulation per key and suite). With
  `EchServerConfig::with_public_name_check`, an extension that decrypts
  under a configuration whose public name differs from the outer
  `server_name` (ignoring ASCII case) is `illegal_parameter`; only the
  configuration that decrypted is compared, so keys shared between
  configurations with different public names cause no spurious failure. The
  inner
  hello is rebuilt in linear time (one cursor into the outer extensions;
  missing, repeated, out-of-order or ECH references, and non-zero padding,
  are `illegal_parameter`), must carry an `inner` ECH extension and offer
  nothing below TLS 1.3, and replaces the outer ClientHello for the rest of
  the handshake (also through either acceptor, using the configuration
  passed to `into_connection`). The ServerHello random and, after a
  HelloRetryRequest, its ECH extension carry the acceptance confirmations.
  The second ClientHello must repeat the `config_id` and cipher suite with an
  empty `enc` and decrypt with the same HPKE context (`missing_extension`,
  `illegal_parameter`, `decrypt_error`). An extension that does not decrypt
  (GREASE included) leaves the outer hello in use; EncryptedExtensions then
  carries the server's `ECHConfigList` as retry configurations, and a
  HelloRetryRequest carries 8 random bytes in place of a confirmation. An
  `ech_outer_extensions` extension, or an ECH extension of type `inner` or of
  an unknown type, in a ClientHello as received is `illegal_parameter`.
- Client-facing server of split mode (`ech::split::ClientFacing`, §7.1):
  a sans-I/O object per connection, fed the client's and the back-end
  server's bytes. It reassembles the first ClientHello (plaintext handshake
  records, at most 64 KiB, nothing else in the records) and decrypts it with
  the shared-mode code, then decides: `Forward` when ECH is accepted (the
  inner ClientHello, re-framed in records of the client's record version, is
  queued for the back-end server chosen by its `server_name`), `Local`
  otherwise (no extension, GREASE, stale keys, or input that is not a
  ClientHello or does not parse as one). A ClientHello whose framing is
  wrong (an empty handshake record, more than 64 KiB, or more handshake data
  after it in its record) is a fatal error instead, because a local server
  would decrypt and answer it before noticing; refusing empty records also
  bounds what is buffered before the decision. After `Local`, the bytes
  received so far go to an ordinary shared-mode server connection with the
  same keys, which decrypts again, reaches the same result, authenticates
  as the public name and sends the retry configurations:
  `into_server_connection` (or `into_server_connection_with`, which lets
  the caller adjust the connection before it reads) makes a buffered
  `ServerConnection` that has read them; `into_unbuffered_server_connection`
  makes an `UnbufferedServerConnection` (also without `std`) and returns
  them as the start of the caller's incoming buffer; `into_received` gives
  them alone. `browntls_tokio::ech_split` drives it over Tokio
  transports: `ClientFacingAcceptor` reads up to the decision, `Forward`
  relays to the back-end transport the application opens (inspecting
  until `is_relaying`, then copying, each direction reading only once
  what it read before was written, with half-closes passed on), and
  `Local` continues on a buffered or unbuffered Tokio server stream over
  the same transport. After `Forward`, client records are forwarded whole
  until the back-end server's first handshake message: a
  HelloRetryRequest (recognised by its random) makes the client-facing
  server decrypt the second ClientHelloOuter with the first one's HPKE
  context (§7.1.1, the same checks and alerts as shared mode) and forward
  its inner ClientHello; a ServerHello, an alert or anything else switches
  both directions to unmodified relaying (`is_relaying`). An `inner` or
  unknown ECH type, `ech_outer_extensions`, or a malformed inner
  ClientHello is a fatal error with a plaintext alert for the client
  (`take_for_client`). The client-facing server never holds traffic keys.
  It buffers one partial record per direction, one ClientHello, a copy of
  the client's bytes until the decision (for a local hand-off), and what it
  queues for each side until the caller takes it. It issues no
  HelloRetryRequest cookie (§7.1.1), so it keeps its state for the whole
  handshake.
- Back-end server of split mode (`ServerConfig::ech_backend`, §7.2): a
  ClientHello with an `inner` ECH extension (as the client-facing server
  forwards it) is confirmed in the ServerHello random and, after a
  HelloRetryRequest, in its ECH extension, with the same code as shared
  mode; the HelloRetryRequest stays stateful, as in shared mode. An `outer`
  or unknown type is `illegal_parameter` (§7), as is an inner ClientHello
  offering TLS 1.2 or below (stricter than §7.2, which only forbids
  confirming when TLS 1.2 is negotiated; a conforming client-facing server
  never forwards such a hello, §7.1); after a
  HelloRetryRequest the second ClientHello must carry `inner` again
  (`missing_extension` otherwise), and one that adds it is
  `illegal_parameter`. A ClientHello without ECH is served as usual.
  `ech_backend` and `ech` exclude each other (connection creation and the
  acceptors' `into_connection` fail).
- Client with a random identifier (`EchConfig::with_random_config_id`,
  §10.4): one random `config_id`, repeated after a HelloRetryRequest, for
  servers known to use trial decryption.
- `ech::svcb` reads the `ech` SvcParam (RFC 9848) from SVCB/HTTPS record
  data or its Base64 presentation form; the crate does no DNS lookups.

Callers that want endpoint selection can use `browntls::svcb`. Its
`Resolution` consumes complete, caller-approved HTTPS or SVCB RRsets and
returns the next AliasMode query or a `ConnectionPlan`. Resolve and validate
each lookup with the application's DNS policy. Keep the verified origin
separate from the alternative endpoint, and check destination policy again
against each resolved address before dialing.

Use `PreparedAttempt` with buffered or unbuffered TLS, QUIC-TLS, low-level
DTLS, the Tokio TLS, DTLS and QUIC-TLS adapters, or the blocking UDP client.
On Linux, the prepared userspace TLS connection can use the existing kTLS
handoff.
Each attempt carries its own `ClientConfig`: a copy of the configuration
given to `Resolution`, of which only the ECH mode, session resumption, 0-RTT
and the ALPN list differ. The adapters' `connect_prepared` and
`new_prepared` methods and `browntls_ktls::ech::prepare_client_from_attempt`
use that configuration, never the connector's own (versions, verifier,
provider, client certificates and key log all come from the `Resolution`).
The Tokio connectors still apply their own early-data write,
rejected-early-data and revocation fetcher settings, and the DTLS clients
their `Settings`.

HTTPS supplies the HTTP ALPN mapping. An HTTPS client without configured
ALPN is taken to speak HTTP/1.1 over TLS without sending ALPN: it uses a
ServiceMode record whose ALPN set (RFC 9460 §7.1.2, which includes
`http/1.1` unless `no-default-alpn` is present) contains `http/1.1`, and
falls back over TLS. A client whose ALPN list holds IDs that map to TLS
(`h2`, say) falls back over TLS offering them; one whose list holds none
(only `h3`) has no authority fallback. Other SVCB schemes specify their own
ALPN, transport and mandatory-key mapping. At most keys 0 to 6 are
understood (the address hints only with `use_address_hints`, `ech` only with
DNS ECH): a record that lists another key in `mandatory` is skipped, and
the values of unknown keys reach no plan. Address hints are opt-in and
subordinate to A/AAAA answers. The application also owns DNS expiry and
connection scheduling. It should request fresh discovery before retrying
with expired answers.

`Policy::new` fails closed: it is SVCB-reliant and returns no fallback
attempts. RFC 9460 §3 requires HTTPS clients to be SVCB-optional, and §3.1
requires fallback after the alias hop limit (loops are treated alike), so a
conforming HTTPS caller sets `Policy::allow_fallback`.

A prepared discovered connection disables session resumption and 0-RTT.
Optional authority fallback retains the caller's session policy. DNS ECH
requires explicit HPKE suites and a choice of preservation or override for
a preconfigured setting. Fallback is blocked after a protected DNS failure
and for ECH-only eligible alternatives, including when no transport matches
an otherwise ECH-only set. The application receives the existing ECH retry
error from the handshake. Stream TLS, DTLS 1.3 and QUIC-TLS can apply
ECH. The API forwards handshake errors to
the application, which should abandon the plan on authentication failure.

Tests: shared and split mode in-process
(`crates/browntls-core/tests/ech_native.rs`: acceptance with and without a
HelloRetryRequest, input fed byte by byte, an inner ClientHello spanning
records, resumption, rejection completed locally with retry configurations and
the retry forwarded, GREASE and non-ECH connections kept local, every error path
of the client-facing and back-end servers, trial decryption with random
identifiers, a back-end server on the RustCrypto provider; local
connections completed through an unbuffered server in
`ech_native/split_local.rs`), the Tokio client-facing server
(`crates/browntls-tokio/tests/ech_split.rs`: relays with and without a
HelloRetryRequest over small and partial transports, local buffered and
unbuffered streams, refusals with their alert), the `tls_ech` fuzz target
(split mode in fuzz-chosen pieces, and over Tokio), and the Docker E2E
matrix (`ech-*` scenarios: browntls in every role, and Go crypto/tls 1.27 as
client and shared-mode server, also as the client of the browntls split-mode
servers; `async-ech-split*` and `unbuffered-ech-split*` run the client-facing
server over the Tokio streams).

Over DTLS 1.3 (RFC 9849 §§5.1-5.2, §7.2) shared mode works with the same
configuration: the encoded inner ClientHello is a DTLS 1.3 ClientHello, with
its empty `legacy_cookie` and DTLS versions, the outer AAD is the DTLS
ClientHello body without the 12-byte DTLS handshake header, and both
acceptance confirmations use the `dtls13` label prefix. A server that asks
for a cookie (RFC 9147 §5.1) cannot put an accepted offer's HPKE context in
the cookie (§7.1), so the connection that confirmed the offer in its
HelloRetryRequest keeps it and checks a random cookie of its own;
`dtls::Acceptor::accept` hands that connection back as `Accepted::EchRetry`
before the address is verified. A rejected or GREASE offer stays stateless:
the DTLS cookie records the rejection and the HelloRetryRequest's random
ECH extension. The connection that continues from the second ClientHello
does not decrypt its offer (§7.1.1) but takes it as rejected, which the
cookie must confirm, rebuilds the transcript exactly and sends the retry
configurations in its encrypted extensions. The cookie format changed with
this (its label too), so servers sharing a cookie sealer should not mix
versions across an upgrade: a cookie from the other version is refused with
`illegal_parameter`: a browntls client's handshake fails with that alert,
and the application may start a new one. A DTLS client that offers
ECH sizes its first ClientHello by the outer one, dropping key shares (and
shortening a GREASE payload to match) when it would not fit one datagram,
and a rejecting DTLS client
sends `ech_required` under its handshake keys without its last flight,
which a DTLS fatal alert would stop anyway. Tests:
`crates/browntls-core/tests/cases/dtls_ech.rs` (native provider) and the
`tls_dtls` fuzz target's ECH programs. Against wolfSSL 5.9.6 the
[Docker DTLS suite](../tests/e2e/README.md#dtls-interoperability) checks
GREASE offers in both roles: a browntls server's ECH key rejects them, and a
wolfSSL server, which holds no ECH key, ignores them (retry configurations
are not checked). wolfSSL does not support ECH over DTLS 1.3, so no
independent peer checks the DTLS encodings of an accepted offer yet.

Such a kept connection is the one exception to stateless DTLS admission, so the
blocking `dtls::UdpServer` and the Tokio `dtls::UdpServer` (and with it
`UdpListener`) hold these unverified ECH retries in a separate small bound
(`set_max_ech_retries`, 16 by default, oldest evicted first, counted by
`ech_retries`) that never counts against or evicts pending handshakes, so a
flood of spoofed ECH first ClientHellos cannot displace handshakes the cookie
exchange has verified. A retry expires after 10 seconds
(`set_ech_retry_timeout`), or the handshake timeout if shorter: that survives
three lost datagrams of a client retransmitting from a one-second timer while
keeping unverified state short-lived. Datagrams from its address go to its
connection, which answers a retransmitted first ClientHello with the same
HelloRetryRequest. The second ClientHello of an evicted or expired retry reaches
the `dtls::Acceptor`, which cannot check its cookie and refuses it with
`illegal_parameter` (RFC 9147 §5.1). So an off-path attacker who spoofs an
accepted ECH first ClientHello from a client's address and port makes that
client's own handshake fail until the retry expires (inherent in keeping the RFC
9849 §7.1 state; a retry timeout bounds it). Once that connection has read the
second ClientHello (`ServerConnection::answered_with_retry` turns false), the
address is verified and the entry becomes an ordinary pending handshake under
the handshake limit, its eviction rule and the full handshake timeout.
`UdpSession::ech_status` reports the outcome to Tokio applications. Tests:
`crates/browntls-core/tests/cases/dtls_udp_ech.rs`,
`crates/browntls-tokio/tests/dtls_ech.rs`, and the ECH programs of the
`tls_dtls_udp` and `tls_dtls_tokio` fuzz targets.

Split mode over DTLS 1.3 has the same two ECH roles; the core is sans-I/O.
Blocking and Tokio adapters drive the client-facing role over UDP, and a
separate relay carries authenticated traffic to the back-end server (below).

- Back-end server: a `dtls::ServerConnection` or `dtls::Acceptor` with
  `ServerConfig::ech_backend`, which confirms acceptance with the `dtls13`
  label and refuses an `outer` extension and an inner ClientHello offering
  DTLS 1.2, as over TLS. It keeps the cookie exchange: its
  HelloRetryRequest for an inner ClientHello is stateful, as in shared mode
  (`Accepted::EchRetry`, a random 32-byte cookie, never a sealed one, which
  would also carry the inner server name), and a second ClientHello that
  brings a stateless cookie with an inner extension is `illegal_parameter`
  (`EchChangedOnRetry`). Each forwarded client is such a retry, so its
  `set_max_ech_retries` bound should match the client-facing server's
  forwards. Run the back-end service on the relay's fixed same-host or
  same-pod loopback target; direct local access can keep a retry per forged
  inner ClientHello, within those bounds.
- Client-facing server (`ech::split::DtlsClientFacingAcceptor`,
  `DtlsClientFacing`): `accept` classifies the first datagram of a client
  address statelessly. Only a whole first ClientHello in that one datagram
  (`message_seq` 0, no cookie, the shared-mode DTLS pre-checks, which live
  in one function both servers call) whose offer decrypts becomes a
  `Forward`; anything else is `Local` and goes to a shared-mode
  `dtls::Acceptor` with the same keys, which sends the retry
  configurations, decrypting a rejected or GREASE offer a second time.
  A fatal error in that first ClientHello is returned without an alert,
  since the address is not verified, as the `dtls::Acceptor` does. A
  `Forward` is initially unrouted. The blocking adapter requires a
  `BackendRoute` with a relay address and authenticated tunnel
  configuration; the sans-I/O and Tokio callers select the same protected
  route before forwarding. A forward puts the inner ClientHello into the
  protected tunnel as inner epoch-0 handshake fragments under the client's
  `message_seq` and record numbers, sized to `with_backend_mtu` (1200 bytes
  by default, records of at most 2^14 bytes; the first one may take a
  datagram as large as the client's, since a back-end server behind a
  `dtls::Acceptor` reads a first ClientHello
  only whole in one datagram and the inner ClientHello is not larger than
  the outer one), and keeps those datagrams: a client's retransmitted
  ClientHello (its fragment at offset 0) is answered from them, at most 16
  times, without decrypting or logging again. It reassembles and parses the
  back-end server's first complete handshake message, including the
  HelloRetryRequest cookie, then reassembles the second ClientHelloOuter
  (at most `with_max_second_hello`, 16 KiB by default), opens it with the
  first one's HPKE context (§7.1.1) and forwards its inner ClientHello
  with `message_seq` 1, in records numbered after those
  it already wrote. Fragments of a second ClientHello over the bound are
  dropped, as anyone could forge them. Its errors (as in shared mode) send
  an unprotected fatal alert to both sides; the back-end server
  accepts it before it authenticated its peer and so releases its kept
  connection. Other client records (alerts, ACKs, every unified-header
  record, also with a connection ID) retain their inner bytes and travel
  through the tunnel to the back-end server, in a datagram of their own
  when they shared one with ClientHello fragments; the client's
  unprotected handshake records never do, so no outer ClientHello reaches
  the back-end server; an epoch-0 handshake record whose fragments cannot
  be delimited ends the walk of its
  datagram, and nothing after it is passed on. The back-end server's inner
  datagrams reach the client after tunnel authentication, unmodified but
  for its epoch-0 ACKs before its ServerHello, which number the records
  the client-facing server wrote.
  Once the back-end server's ServerHello has come and a client record of
  epoch 2 or later arrives, nothing is kept for retransmissions.
- Address validation: the client-facing server cannot issue a cookie of its
  own (§7.1.1), so the back-end server's does the work. The back-end server
  keeps its cookie, 32 random bytes, with the connection of the relay's
  dedicated loopback socket for this client. The authenticated outer tunnel
  carries its complete HelloRetryRequest to the client-facing server,
  which relays it to that client's address only. With one relay loopback
  socket per path, the front sends the cookie only to that address.
  The decrypted second inner ClientHello must return that exact cookie;
  a missing one raises `missing_extension`, and a different one raises
  `illegal_parameter`. Only after a complete parsed ServerHello answers it
  through the authenticated tunnel does `is_address_validated` hold. Until
  then the client is sent at most three times the bytes it sent
  (RFC 9147 §5.1): back-end datagrams over that are dropped, and the
  back-end server retransmits them. Split mode over DTLS therefore requires
  the back-end server's cookie exchange: a back-end server that answers
  the first inner ClientHello with its ServerHello, or with a
  HelloRetryRequest without a cookie, ends the forward with
  `internal_error` to both sides and `Error::General` from
  `read_backend_tunnel`, rather than leaving the client limited and losing
  data for the whole connection. The 0-RTT that skips
  the cookie exchange (`Settings::with_early_data_without_cookie`) cannot
  be used through a client-facing server. `is_inner_relaying` holds once
  the client sends protected records after the validating ServerHello;
  it ends inner handshake inspection, while every back-end datagram still
  passes through the authenticated tunnel. There is no raw-copy or
  plaintext fallback. The `Debug` output of a forward hides the inner
  server name.
- Protected relay: each active client path uses a distinct outer DTLS 1.3
  tunnel to a relay, configured with an explicit external PSK (at least
  32 bytes) or mutual certificate authentication. The tunnel uses the fixed
  `browntls-ech-dtls-tunnel/1` ALPN, disables resumption and 0-RTT, and
  requires a server cookie sealer. The PSK is bound to the relay's DNS name
  and ALPN; mutual certificates verify both peers against configured roots.
  Inner datagrams wait for tunnel authentication. The tunnel frames complete
  inner UDP datagrams in application records; the relay forwards them only
  to its configured same-host or same-pod loopback UDP target. The peer
  cannot choose that target. The relay has a dedicated connected loopback
  socket per tunnel and keeps separate pending and active peer bounds.
  Provision and rotate tunnel PSKs or certificate chains and trust roots,
  as well as cookie-sealing keys, without allowing a plaintext fallback.
  The PSK server accepts multiple distinct identities for overlap during
  rotation; retire old credentials after existing tunnels drain.
- Resources: each first datagram whose offer decrypts costs an HPKE
  decryption and a forward before its address is checked. A forward keeps
  at most one inner ClientHello's datagrams, one second ClientHello, one
  back-end hello of 16 KiB and 128 KiB queued per direction. The tunnel
  bounds pending inner data at 128 KiB, sealed output at 256 KiB, and
  incomplete datagrams at 128 KiB per tunnel; the client-facing adapters
  share a 16 MiB incomplete-datagram budget across tunnels. The back-end
  relay also bounds pending peers (64), active peers (256), and aggregate
  reassembly (16 MiB). The adapters bound the rest with
  `ech::split::SplitLimits` (checked by `validate`): at most `max_forwards`
  forwards (256 by default, at most 4096), of which
  `max_unvalidated` (64) have not validated their address, a new one over
  either bound replacing the oldest unvalidated forward;
  `max_unvalidated_per_source` (4) of them per source, an IPv4 address or
  an IPv6 /64 (`same_source`), so that one host cannot replace everyone's;
  and three timeouts: 10 seconds to validate, 30 seconds from creation to
  relaying, and 120 seconds without a datagram once relaying (the
  client-facing server cannot see the protected `close_notify`, so the
  idle timeout is how a finished forward ends). A first ClientHello over
  the per-source bound, or over `max_forwards` with every forward
  validated, is dropped, and the client retransmits it. An evicted or
  expired forward stops counting at once. Eviction is oldest first and
  nothing limits the rate of ClientHellos, by design: an attacker sending
  about `max_unvalidated` spoofed first ClientHellos (from enough
  sources) per honest round trip can evict honest unvalidated forwards
  before their cookie returns, though never a validated one. When the
  forwards are nearly all validated, the free unvalidated slots (at most
  `max_forwards` minus the validated forwards) per round trip are
  enough. A rate limiter in front of the server is the operator's. A
  first ClientHello from an address that has a forward belongs to that
  forward (which answers it as a retransmission), never to a new one.
  Every end of a forward (an error or alert of either side, a timeout, an
  eviction, a socket error, cancellation) releases its state and its
  protected relay socket. An eviction sends the back-end server nothing,
  so its own state for that forward (an ECH retry, say) lasts until its own
  timeout.
- Connection IDs and migration: forwards are found by client address, and
  connection IDs pass through untouched. Without more, a datagram from a new
  address belongs to no forward (it goes to the local acceptor, which drops it),
  and a client that moves loses its forward, which then ends on its idle
  timeout. Keyed routing (`dtls::ConnectionIdRoutingKey`) lets a DTLS 1.3 client
  move: the back-end servers (`dtls::Settings::with_connection_id_routing`,
  which needs 16-byte receiving IDs) and the client-facing server
  (`DtlsClientFacingAcceptor::with_connection_id_routing`) share a secret of at
  least 16 bytes, from which HKDF-Extract with SHA-256 (the provider's TLS 1.3
  SHA-256 suite) derives a key. Each back-end connection draws an 8-byte route
  at random, and issues every ID, its first and each `NewConnectionId`, as 8
  bytes `r` followed by the route XOR the first 8 bytes of HKDF-Expand(key,
  label || `r`), where the top three bits of `r` are the key's ID (0 to 7,
  `ConnectionIdRoutingKey::with_key_id`) and the other 61 are random: an
  observer without the key cannot link two IDs of one connection (RFC 9146 §8,
  RFC 9853 §9), while the client-facing server unmasks the route of any of them.
  It learns a forward's route from the `connection_id` extension of the back-end
  ServerHello it relays (`DtlsClientFacing::connection_id_route`; should two
  forwards draw the same route, the first keeps it). A datagram from an unknown
  address, whose first record has a unified header with a connection ID that
  names a forward's route, and that no local connection claims, goes to that
  forward once it relays, on a new path: the adapters give the address a
  connected socket and distinct authenticated tunnel to the same protected
  relay. That relay gives the path a separate connected loopback socket;
  only authenticated inner replies return to the new address. The back-end
  server thus sees the client's move as a move from one relay loopback
  socket to another, and runs its own return routability check (RFC 9853)
  before it sends there or moves: the route is only a hint, which anyone
  who saw an ID can copy, and the back-end server's record protection,
  replay window and path validation are what authenticate the move. Paths
  per forward are bounded by
  `SplitLimits::max_paths` (3 by default, the first address included); a new one
  replaces the oldest path the back-end server never answered, or else the one
  quiet for longest (the oldest in the Tokio adapter), so that copies of an ID
  sent from other addresses replace only each other while the client's answered
  path stays. A path with no authenticated inner reply within
  `unvalidated_timeout` (a copied datagram the back-end server drops) ends, and
  so does one without a datagram either way for `idle_timeout`; there are at
  most `max_forwards` paths in all (so as many threads and sockets more in the
  blocking adapter), and a path that cannot open evicts nobody (so there may be
  one more for a moment). Datagrams on a path the back-end server never answered
  do not keep the forward alive. An address that is a local client's or a
  forward's is never taken as a path, and a ClientHello from an unanswered
  path's address ends that path and goes to the acceptor, so that a copied ID
  does not keep a victim address from a handshake of its own. New paths are rate
  limited too: a forward opens at most one per `SplitLimits::path_interval` (1 s
  by default), and all forwards together at most `max_new_paths_per_second` (64
  by default, a token bucket with a burst of as many); a datagram over either is
  dropped and the client tries again with its next one. The per-forward interval
  bounds how fast copies of one forward's IDs churn its paths, at the cost of
  delaying the client's own new path by up to the interval when a copy from
  another address came first; the global rate bounds the churn of sockets and
  threads that copies of many forwards' IDs can cause. Neither makes migration
  robust against an on-path copier: one that keeps sending copies of a client's
  IDs from new addresses can keep that client from moving, and one sender can
  spend the shared budget and hold back every other client's move until it
  refills. Both the client and the back-end server must negotiate RFC 9853
  checks, or the back-end server ignores the new address. Every back-end server
  holding the key reads the routes of the others' IDs, so they must trust each
  other not to link each other's clients across moves. Keys rotate through the
  key ID, carried in the clear like the configuration rotation bits of QUIC load
  balancers: the client-facing server holds up to eight keys, one per key ID,
  and reads each ID under the key its key ID names (`with_connection_id_routing`
  once per key, `without_connection_id_routing` to drop one); the back-end
  servers switch the key that new connections issue under while serving
  (`dtls::Acceptor::set_connection_id_routing`, the blocking and Tokio
  `UdpServer::set_connection_id_routing` and Tokio's
  `UdpListener::set_connection_id_routing`), and a connection keeps issuing
  under the key it began with. The client-facing adapters take a new acceptor
  while serving (`UdpServer::set_ech_split` again,
  `ClientFacingListener::set_acceptor` in Tokio); learned routes stay. A forward
  learns its route under the keys of the acceptor that made it, so the new key
  must reach the client-facing server at least `handshake_timeout` before the
  back-end servers issue under it. During a rotation an observer can tell the
  connections of the old key from those of the new one. The route is learnt from
  the first complete back-end message numbered 1 that parses as a ServerHello
  with a routed ID after tunnel authentication; anything else under that number
  is dropped and the next one awaited. Routed IDs are browntls's own format, so
  the back-end servers must be browntls (or follow it); the client needs nothing
  beyond RFC 9146 and RFC 9853. DTLS 1.2 records (whose connection ID length the
  client-facing server cannot know without state) are not routed.
- Blocking adapter: `dtls::UdpServer::set_ech_split` (with
  `set_split_limits`, `forwards` and the events `Forwarded`,
  `ForwardValidated` and `ForwardEnded`) turns the server into a
  client-facing server on its one public socket. Its own configuration's
  `ServerConfig::ech` must hold the same keys (it checks the configuration
  lists), and its acceptor, cookie exchange, limits, timers and events
  serve the local clients unchanged. Datagrams from an address with a
  forward go to the forward before anything else; the first datagram of an
  unknown address (without a connection ID) goes to the
  `DtlsClientFacingAcceptor` first. A route callback maps the inner server
  name to a `BackendRoute`: the protected relay's address and tunnel
  credentials (`None` drops the ClientHello). Each forward gets its own
  socket, bound to an ephemeral port and connected to that relay, and one
  thread that blocks on it: the thread authenticates the outer tunnel
  datagrams before feeding inner replies to the forward (behind a mutex),
  sends what it queues to the client through a clone of the public
  socket, enforces the forward's timeouts and reports validation and the
  end over a channel, which `next_event` drains at least every 50
  milliseconds while forwards exist. The server's thread feeds the
  client's datagrams to the forward. Threads were chosen over polling the
  protected relay sockets from `next_event`: `std` offers no readiness wait
  over several sockets without `unsafe`, and polling them would delay every
  back-end datagram by the polling period and cost a system call per
  forward per period, while a blocked thread costs nothing until a
  datagram arrives. A forward the server's thread ends (an eviction, or
  an error in a client's datagram; the timeouts end in the relay thread)
  stops counting against `max_forwards` at once; its
  thread is woken by an empty datagram the relay socket, connected to
  itself, sends to itself (nothing more reaches the protected relay), and
  looks at its stop flag every 100 milliseconds should that fail. At most
  `max_unvalidated` such forwards may wait for their thread, beyond which
  new ClientHellos are dropped, so there are at most `max_forwards +
  max_unvalidated` relay threads, each with a 1 MiB stack (of which only
  the pages used are committed); dropping the server wakes, stops and
  joins them. A new forward's thread starts before
  anything else, so that a failed start evicts no one. A forward's ended
  ephemeral port may serve a later forward to the same relay; a late
  outer datagram of the old tunnel cannot authenticate under the new one.
  A datagram with one of the server's own connection IDs goes to its local
  association even from an address a forward holds (a local client that
  migrated there).
  As a defence in depth, the server completes no local handshake with ECH
  accepted (a ClientHello that only a back-end server may serve is
  dropped), and a ClientHello whose offer decrypts from the address of a
  connected local client is ignored rather than restarting its
  association.
- Tokio adapter: `browntls_tokio::ech_split::dtls`.
  `ClientFacingListener::new` wraps the public socket and returns a
  `ClientFacingDriver`, its sole reader, which the caller polls
  (`run`); no task is spawned, as in the other DTLS adapters. The driver
  routes datagrams by source address into bounded per-client queues
  (`QueueLimits`: 64 datagrams each, and no fewer than one transmission
  burst of 10, since the driver reads a whole burst before the client's
  forward or pipe runs and a smaller queue would drop part of every
  flight, retransmissions included; a byte budget of 16 MiB for all,
  charged per datagram, and at most 1 MiB per client or 64 KiB per
  unvalidated forward; a full queue drops; the accept queue holds at most
  69,632 decisions), classifies new addresses,
  answers the local cookie exchange of a shared-mode `dtls::Acceptor`
  itself (with `try_send_to`, never waiting), and hands out
  `Decided::Forward` and `Decided::Local` through a bounded accept queue.
  `Forward::relay` takes a socket connected to the protected relay
  (`InvalidInput` otherwise) and its tunnel configuration, selected for
  this forward only. It authenticates and relays until an error, an alert
  during the hello exchange, a timeout (`TimedOut`; `Ok` for the idle
  timeout), the driver dropping it (`ConnectionAborted`: an eviction, or
  the driver gone), a tunnel or reassembly-budget failure, or cancellation.
  `Local` holds the connection after the cookie exchange and a
  `DatagramPipe`, a `low_level::DatagramTransport` on which
  `low_level::DtlsDriver` runs it (`into_driver`); `max_local` bounds the
  local clients, which last until their pipe is dropped. The driver
  forgets a client when its forward or pipe is dropped, and drops a
  forward that stays unvalidated past its timeout (and a second of grace)
  even if no relay runs. With connection ID routing, a datagram from an unknown
  address whose ID names the route of a relaying forward (each relay publishes
  its route, with its forward, once the engine learnt it, and the driver takes
  it up only for that same forward) gets an entry that shares the forward's
  queue and byte budget and a path state shared with the relay (answered,
  ended), and `Forward::relay` opens the new path's socket (bound to port 0
  of the application's relay socket's local address, connected to the same
  protected relay) and a distinct tunnel, then polls it with the forward's.
  A learned route belongs to that forward's first-address entry only; the
  driver discards it when that entry ends or the address is reused by another
  forward or a migration path.
  The back-end relay gives this tunnel a distinct loopback socket. The
  driver keeps at most `max_paths - 1` extra addresses per forward, gives
  a new one the place of the oldest unanswered path or else the oldest,
  keeps at most `max_forwards` paths in all, and frees the address of a path
  the relay ended (or that the
  back-end server never answered, when a ClientHello comes from it) for
  classification.

Tests of migration through a client-facing server:
`crates/browntls-core/tests/cases/dtls_udp_ech_split_migration.rs`
(blocking: a DTLS 1.3 client with RFC 9853 checks and spare connection
IDs moves to a new socket, the back-end server validates and adopts the
path, the rotated ID differs from the first and both name one route, and
data flows from the new address; a routing setup without 16-byte IDs is
refused) and `a_forward_follows_its_client_to_a_new_address` in
`crates/browntls-tokio/tests/dtls_ech_split.rs`, with
`copied_connection_ids_move_nothing_and_hold_no_address` there and
`ech_split_copied_connection_ids_move_nothing_and_hold_no_address` in the
blocking cases (the same move over Tokio; and forged records under a
forward's ID from another address, which the back-end server never answers,
reach nothing and do not keep a handshake from that address).

Tests of the adapters: `crates/browntls-core/tests/cases/dtls_udp_ech_split.rs`
(loopback, blocking: a client through the split `UdpServer` to a back-end
`UdpServer` with its cookie exchange, data both ways and the events,
GREASE and stale offers completed locally with retry configurations, a
restart with an offer that decrypts ignored, also when appended records
make the parsers disagree, the total and per-source bounds over several
loopback addresses, the eviction of the oldest unvalidated forward when
either bound is reached, a full table of validated forwards dropping new
ClientHellos, the unvalidated timeout, a back-end server without
the cookie exchange, and the configuration checks) and
`crates/browntls-tokio/tests/dtls_ech_split.rs` (a forward relayed to a
Tokio back-end server, local clients on their pipe, the limits, eviction,
cancellation and the timeout); the `tls_dtls_udp` and `tls_dtls_tokio`
fuzz targets run both adapters. IPv6 sources are covered by the unit tests
of `SplitLimits` only.

Tests: `crates/browntls-core/tests/cases/dtls_ech_split.rs` (a client, the
client-facing server and a back-end server on four simulated lossy links:
acceptance with the back-end server's cookie and no outer ClientHello
toward it, every single loss, duplication and reordering, a second
ClientHello fragmented at 256 bytes out of order, a small back-end MTU,
local classification with retry configurations from a shared-mode
acceptor, second ClientHello failures alerting both sides, an `inner`
extension from the client, a forged oversized second ClientHello dropped,
back-end servers without the cookie exchange refused, the back-end
checks, the key log, connection IDs), and the `tls_ech` (client-facing
server) and `tls_dtls` (back-end server) fuzz targets.

The loopback adapter cases use an authenticated relay with a fixed
loopback back-end target. The simulated core cases also cover a changed
cookie from another authenticated retry and an incomplete ServerHello
that cannot lift the 3x amplification cap. Docker E2E and minikube
validation of the protected split topology remain pending; these source
tests alone do not establish production readiness.

Over QUIC (RFC 9001), `ech::split::QuicClientFacing` makes the same
decisions on the CRYPTO data of Initial packets: it frames each handshake
message into plaintext records for the TCP engine and unframes what that
returns, so the inner ClientHello goes to the back-end server as Initial
CRYPTO data, the back-end server's ServerHello or HelloRetryRequest comes
back the same way, and a protocol error leaves its alert in `alert` for a
CRYPTO_ERROR instead of an alert record. The back-end server is a QUIC
server with `ServerConfig::ech_backend`; after `Local`,
`into_server_connection` hands back a QUIC server connection and the
CRYPTO bytes it has yet to read. The client-facing server is a QUIC proxy:
it opens the client's Initial packets (their keys derive from the
Destination Connection ID), sends each side's bytes in Initial packets of
its own with its own CRYPTO offsets (the inner and outer ClientHellos
differ in length) and packet numbers, and relays Handshake and 1-RTT
packets unchanged. It keeps every connection ID as it is, since the
transport parameters that authenticate them (RFC 9000 §7.3) travel
encrypted end to end, and so cannot send a Retry of its own. That packet
work is QUIC transport (RFC 9000), which
browntls does not implement. Tests:
`crates/browntls-core/tests/cases/quic_ech_split.rs`
(accepted with and without a HelloRetryRequest, GREASE, no offer, a stale
configuration completed locally and its retry configurations then
forwarded, byte-by-byte input, a handshake message too long, a message
that is no ClientHello), the `tls_quic` fuzz target, and the Docker E2E
scenarios `quic-tls-ech-split*`, where the Go crypto/tls client connects
through `browntls-e2e quic-client-facing` (Initial CRYPTO data through
`QuicClientFacing`, everything else relayed unchanged, over the matrix's
test transport rather than QUIC packets) to a browntls back-end server.

Not implemented: migration (RFC 9146, RFC 9853) through a
client-facing server over DTLS, and a client-facing server that inspects
anything after the back-end server's ServerHello (by design: it relays the
encrypted handshake unmodified).

### ECH configuration files (RFC 9934)

`ech::pem::EchPem` reads an ordered ECHConfigList with an optional matching
PKCS #8 key. Use `to_public_pem` or `ech_config_list` for material shared with
clients or published in DNS. Protect private files and any copy of their
contents like the TLS server's certificate private key. The native key codec
supports X25519, X448, P-256, P-384 and P-521. It reads BER and DER and writes
DER. NIST keys with the ECDH-only PKCS #8 algorithm identifier retain that
restriction on export. Applications without the native provider may supply
a PKCS #8 codec, and public-only parsing requires only the allocator.

For a shared server, put an `EchServerConfig::from_pems` result in
`ServerConfig::ech`. A split-mode client-facing server uses the same
configuration for decryption and for its local TLS fallback. Pass decryption
bundles and advertised retry lists separately. This allows a retiring key to
continue decrypting existing client offers while the retry list advertises
only current configs. A public-only retry config may identify a key on
another instance if clients can reach it using the original deployment's
retry routing. Clients with a public file select a config using
`EchConfig::from_pem`.

Tokio's buffered and unbuffered connectors and acceptors also accept parsed
PEM inputs through `from_ech_pem`. Linux kTLS helpers prepare the userspace
connection. The existing handoff APIs still manage kernel offload and fallback
with explicit opt-in to traffic secret extraction.

### QUIC-TLS (RFC 9001)

`browntls_core::quic` is the TLS half of QUIC, shaped like `rustls::quic`: a
QUIC implementation feeds the contents of CRYPTO frames to `read_hs`, takes the
bytes to send from `write_hs`, and receives the keys of each encryption level
as a `KeyChange`. Packets, frames, transport parameters, loss recovery and
the choice of packet number space stay with the QUIC implementation; browntls
does not implement QUIC transport (RFC 9000). QUIC v1 remains the
default. QUIC v2 (RFC 9369) uses a different Initial salt, Retry key and
nonce, and the `quicv2` packet protection and update labels.

The transport exchanges and validates `version_information` (RFC 9368),
including the effective ClientHello after ECH, and owns Retry, NEW_TOKEN
and Initial key lifetimes. Pass the starting version to the constructor.
Select a compatible version once with `set_version` before the first byte
of server CRYPTO is read by the client or written by the server, including
HelloRetryRequest. For dynamic selection use
`Accepted::into_connection_with_version` and matching server parameters.
`original_version()` governs ticket selection and 0-RTT. `version()`
governs Handshake, 1-RTT, both update mechanisms and new tickets.

The server ticket format marks v2 with bit 4 in its optional flags.
Unmarked TLS 1.3 and v1 tickets keep their existing sharing behavior.
Older servers reject the new marker and fall back to a full handshake.
Clients skip up to eight incompatible tickets and restore their order.
A version mismatch cannot resume a session or authorize early data.

- Ordered Sans-I/O. `quic::Driver` owns a fresh connection or converts
  an accepted hello. Handle each `next_event()` in order, retaining
  outgoing data across backpressure and installing keys after the
  preceding bytes. Use bounded Initial chunks with the acceptor and
  bound reassembly at the transport. `Read` takes one level at a time.
  Retain unconsumed suffixes across validation, revocation and EKU.
  Approve fresh peer parameters explicitly, including after ECH. The
  driver refuses 0-RTT without a preinstalled compatibility check.
  Continue after TLS completion for session tickets and key updates.
- Asynchronous integration. `browntls::tokio::quic::Session` drives the
  same events over a caller-provided `CryptoIo`. Await `handshake()`, then
  use `step()` for tickets and updates. Keep the session across cancelled
  waits. The carrier supplies the selected version before the client
  processes server CRYPTO and when the server accepts peer parameters.
  With the `ocsp` feature a session answers its verifier's certificate
  status queries through a `RevocationFetcher`, whether a connector, an
  acceptor or `Session::new` made it. The verifier still decides.
  `Session::into_parts` returns the driver and the carrier with the
  unfinished action and the unread CRYPTO bytes, because the driver hands
  out each write and key change once.
  See the [Tokio integration](../crates/browntls-tokio/README.md#quic-tls).
- Input backpressure. `read_hs_partial` reports the prefix accepted up to
  a pause, including any incomplete message it buffered. Retain the suffix
  and resubmit it after resolving the pause. A zero count means no input
  was consumed. `read_hs` instead retains the suffix in the bounded
  handshake buffer and fails the connection if it does not fit.
- Connections: `quic::ClientConnection` and `quic::ServerConnection` share
  the TLS 1.3 state machines through `CommonState::quic`. In that mode
  handshake messages are queued with the level that protects them (Initial,
  Handshake or 1-RTT) instead of being written as records; no record layer
  keys are installed, no ChangeCipherSpec is sent (§8.4), no EndOfEarlyData
  is sent or expected (§8.3) and `legacy_session_id` is empty.
- Choosing the configuration from the ClientHello: `quic::Acceptor` is the
  QUIC counterpart of the stream `Acceptor` and `UnbufferedAcceptor` and
  shares their code (`server_conn/accept.rs`). It takes Initial CRYPTO
  bytes with `read_hs` until the first ClientHello is complete and runs
  the checks that need no configuration, the QUIC ones included (§8.2
  transport parameters, §8.4 empty session ID). The `quic::Accepted` it
  returns shows the ClientHello (server name, ALPN offer, signature
  schemes, groups, ...) and the client's transport parameters, takes the
  0-RTT options a server must have before the ClientHello is processed
  (`reject_early_data`, `set_zero_rtt_check`), and becomes a
  `quic::ServerConnection` with `into_connection(config, params)`: the
  configuration is checked as `ServerConnection::new` checks it
  (`internal_error` when refused), ECH is decrypted with its keys and the
  ClientHello handled with it, so the connection goes on as one created
  with that configuration and those transport parameters. Bytes that
  followed the ClientHello in the same `read_hs` are kept and judged as a
  connection would (a PROTOCOL_VIOLATION once the client moved to the
  Handshake level, §4.1.3). Errors carry the alert for CRYPTO_ERROR, or
  `None` for a PROTOCOL_VIOLATION. As for the stream acceptors, the
  checks run on the ClientHello as sent, in a connection's order
  (`ech_outer_extensions` first): with ECH that is the outer one, so a
  defect only there is refused, where a connection with the ECH keys that
  checks only the decrypted inner hello would go on, and a hello with a
  defect in its ECH extension (checked only with ECH keys) and another one
  may be refused for the other. A browntls client's
  outer hello over QUIC keeps the ALPN offer and transport parameters
  (below), but `Accepted::quic_transport_parameters` gives the outer
  hello's, and the connection uses the inner one's once it accepts ECH.
  Tests: `crates/browntls-core/tests/cases/quic/accept.rs`
  (choice by ALPN with different certificates and transport parameters,
  byte-by-byte input, HelloRetryRequest, 0-RTT decided on the accepted
  hello, refusals), an ECH case in `quic_ech.rs`, and the `tls_quic` fuzz
  target.
- Levels: `write_hs` emits one level's bytes per call and returns the next
  level's keys once they exist; the bytes written by that call belong to the
  previous level. `read_hs` refuses bytes that continue past a message that
  changes the peer's level (§4.1.3, `KeyEpochWithPendingFragment`).
- Packet protection: each TLS 1.3 suite names a `quic::Algorithm` in its
  `quic` field: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 on both
  providers, AES-128-CCM on the native one; TLS_AES_128_CCM_8_SHA256 has none
  (§5.3) and is never offered. The RustCrypto provider computes the ChaCha20
  header protection block itself, since the `chacha20` crate refuses block
  counter 0xffffffff, peer-controlled. V1 keys come from "quic key", "quic
  iv" and "quic hp" (§5.1); Initial keys from the client's Destination
  Connection ID (§5.2). Header protection masks the packet number without
  branching on its length (§9.5). Each packet key reports the §6.6
  confidentiality and integrity limits; counting packets is the QUIC
  implementation's job.
- Key update: `Secrets::next_packet_keys` derives the next phase with
  "quic ku" (§6) or "quicv2 ku" (RFC 9369 §3.3). A TLS KeyUpdate message
  is `unexpected_message`.
- Other TLS extensions: `record_size_limit` is neither offered nor
  acknowledged, since QUIC has no TLS records. An external PSK can
  authenticate a QUIC handshake but never carries 0-RTT, because 0-RTT
  needs the transport parameters remembered with a ticket (RFC 9000
  §7.4.1).
- Encrypted Client Hello (RFC 9849): a QUIC client offers ECH (or GREASE)
  from `ClientConfig::ech_mode` and a QUIC server decrypts it with
  `ServerConfig::ech`, as over TCP. Every QUIC handshake needs ALPN (§8.1)
  and transport parameters (§8.2), the one with the outer ClientHello that
  only authenticates a rejection included, so over QUIC the outer
  ClientHello keeps the inner hello's ALPN offer and transport parameters
  (the inner hello refers to both with `ech_outer_extensions`), as does a
  second ClientHello after a HelloRetryRequest that rejected ECH. Go
  crypto/tls and rustls build their outer hellos the same way. The ALPN
  list is therefore visible to an observer, as the QUIC version and port
  usually make the application protocol anyway; the server name and
  everything else in the inner hello stay hidden. A client that sees ECH
  rejected fails with `Error::RejectedEch` as soon as the server's Finished
  verifies, before producing its own flight, so it never has 1-RTT keys;
  `alert` is then `ech_required`, sent as CRYPTO_ERROR `0x0179` at the
  Handshake level. `quic::ClientConnection::ech_status` and
  `quic::ServerConnection::ech_status` report the outcome. In split mode
  the back-end server is a QUIC server with `ServerConfig::ech_backend`
  and the client-facing server a QUIC proxy driving
  `ech::split::QuicClientFacing` (see
  [Encrypted Client Hello](#encrypted-client-hello-rfc-9849)). Tests:
  `crates/browntls-core/tests/cases/quic_ech.rs`
  (accepted, rejected with working retry configurations, GREASE, after a
  HelloRetryRequest accepting or rejecting ECH, resumption inside the inner
  hello) and the `tls_quic` fuzz target.
- Post-handshake client authentication (§4.4): a QUIC client never offers
  `post_handshake_auth`, and a QUIC server ignores the offer, so
  `request_client_auth_after_handshake` does not defer client
  authentication there. A post-handshake CertificateRequest is a
  PROTOCOL_VIOLATION, without an alert.
- Transport parameters: the `quic_transport_parameters` extension (0x39) is
  required in QUIC (`missing_extension`) and refused by a TLS server
  (`unsupported_extension`); the pre-RFC code point 0xffa5 is not recognised.
  A client keeps the server's parameters with its ticket for 0-RTT.
- ALPN: if either side configures protocols and none is agreed, the
  handshake fails with `no_application_protocol` (§8.1).
- 0-RTT: a server allows it only with `max_early_data_size` 0 or `u32::MAX`
  (§4.6.1), and a client refuses a ticket announcing any other early data
  size. A server exposes 0-RTT keys only when it accepted early data; a
  client drops them after a HelloRetryRequest or a refusal. 0-RTT needs
  stateful session storage, as for TLS. The QUIC layer has the last word
  (§4.6.2, §4.6.3): `quic::ServerConnection::set_zero_rtt_check` takes a
  closure that runs once, while the ClientHello is processed and only when
  TLS would accept 0-RTT, with a `quic::ZeroRttAttempt` holding the
  resumption data stored with the session (where the QUIC implementation
  keeps the transport parameters and application settings that 0-RTT
  depends on, RFC 9000 §7.4.1), the client's transport parameters, the
  ALPN protocol and the server name; returning false rejects 0-RTT and the
  resumption goes on without it. `reject_early_data` still refuses before
  anything is known.
- Errors: the first fatal alert is available from `alert`, and
  `crypto_error_code` maps it to CRYPTO_ERROR `0x0100 + alert` (§4.8).
  The violations RFC 9001 makes a PROTOCOL_VIOLATION (data left over at a
  level change, a ticket without the 0-RTT sentinel, a ClientHello with a
  session ID) fail without an alert, so `alert` stays `None`.
- `read_hs` takes no encryption level: apart from level changes, the QUIC
  implementation checks which level CRYPTO data may arrive at.
- Retry: `retry_integrity_tag` and `verify_retry_integrity` compute and check
  the §5.8 tag with a provider's TLS_AES_128_GCM_SHA256 suite (any other
  suite is refused).
- Interoperability: in process with rustls's QUIC API in both directions
  (`crates/browntls-core/tests/cases/quic/interop.rs`), and in the
  [Docker end-to-end tests](../tests/e2e/README.md#quic-tls-interoperability)
  with Go crypto/tls (`tls.QUICClient`, `tls.QUICServer`) and browntls in
  separate containers, in both directions: `browntls-e2e quic-client` and
  `quic-server` carry CRYPTO data by encryption level, protected test
  packets and CRYPTO_ERROR closes over TCP, since browntls has no QUIC
  transport. Both sides must agree on an exporter value, the ALPN protocol,
  the suite, the group and each other's transport parameters. Each side
  sends one test packet at the Handshake and 1-RTT levels (and the client
  one at 0-RTT), whose packet and header protection browntls derives with
  `browntls_core::quic` and the Go peer with its own RFC 9001 §5 code from
  the secrets crypto/tls hands out. The image checks the Go derivations
  against Appendix A of RFC 9001 and RFC 9369. Both roles exercise v2
  and v2 resumption with 0-RTT. The v1 matrix uses
  an AES-GCM suite, because Go has no public ChaCha20-Poly1305, for a full
  handshake, a HelloRetryRequest, resumption, 0-RTT accepted and refused
  by the server (the client reports the rejection and still resumes), a
  failed ALPN negotiation (`0x0178` on both sides), and ECH accepted and
  rejected with retry configurations (the client closes with `0x0179`)
  then retried; and GREASE, with a browntls client only.

#### Multipath QUIC packet protection

[RFC 10069 §2.4](https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4)
defines packet protection for multiple paths in QUIC v1. The same API also
works with the v2 key schedule, including after a compatible switch.
Multipath is a transport choice. No browntls feature or default enables it
on the wire.

1. Before encoding local parameters, check `supports_quic_multipath()` on
   the chosen configuration, Tokio connector or acceptor. Both native and
   RustCrypto support all their QUIC suites. A custom provider must opt in
   on every eligible algorithm and implement both path operations. An empty
   set fails preflight. A server choosing its configuration dynamically
   checks that configuration before constructing its response.
2. The carrier validates the fresh, effective transport parameters,
   including `initial_max_path_id` and the connection ID requirements in
   [§2.1](https://www.rfc-editor.org/rfc/rfc10069.html#section-2.1).
   Use `fresh_quic_transport_parameters()` or the driver's validation
   event. Ignore remembered path limits on resumption. The ECH outer
   ClientHello alone cannot authorize paths. Parameters become
   authenticated only on successful TLS completion.
3. Check `selected_suite_supports_multipath()` once a suite is known.
   This reports local capability only. Keep `PathMode::SinglePath` unless
   both peers negotiated the extension. Reject an incompatible negotiated
   suite at the transport layer. Wait for handshake completion and path
   authorization before using additional paths.
4. Borrow `one_rtt_packet_keys(mode)` from `KeyChange`, an installed
   `Install` or the updated `PacketKeySet`. The view seals with the local
   key and opens with the remote key. Low-level transports can use the
   corresponding `PacketKey` methods directly. Restrict them to 1-RTT.
   Initial, Handshake, 0-RTT, Retry and header protection are unchanged.

The nonce is the 12-byte IV XORed with the network-order path ID (four
bytes) followed by the reconstructed packet number (eight bytes). The
new packet operations reject numbers outside the 62-bit range and
unsupported paths with `Error::General` before modifying the buffer.
A wrong supported path fails authentication. Discard the buffer on error.
Path zero shares the existing nonce space, including across API calls.

The transport owns packet numbers, authorized path IDs, replay handling,
key phase transitions and retirement. Never reuse a path and packet number
pair under a sending key. Count confidentiality usage per key across all
paths and authentication failures across the connection's lifetime.
Retain the original header keys on ordinary and extended updates. See
[RFC 10069 §2.5](https://www.rfc-editor.org/rfc/rfc10069.html#section-2.5)
for update pacing using the largest path probe timeout.

#### Experimental Extended Key Update for QUIC

This implementation pins [TLS EKU draft 14][eku-tls],
[QUIC EKU draft 03][eku-quic] and [TLS Flags draft 17][eku-flags].
Use it only with controlled peers. The [extension registry][eku-iana]
lists `tls_flags` as 62. Flag 63 and handshake type 253 are experimental
choices and may collide with other assignments. Recheck the registries
before changing this profile. There is no probing of other values.

Enable the `quic-extended-key-update` Cargo feature on the facade or core
and set `extended_key_update = true` on each participating configuration.
The option affects QUIC v1 and v2. It defaults to false. A client offers the
flag in ClientHello, inside the encrypted inner hello for real ECH. A
server that accepts it returns the flag in EncryptedExtensions. A retry
preserves all flags, including with a sealed retry cookie. Unknown offered
flags are ignored. Invalid encodings and unsolicited acknowledgments cause
`illegal_parameter`.

Enabling EKU disables NewSessionTicket resumption, ticket storage and
issuance, and QUIC 0-RTT even when the peer declines. It leaves previously
stored tickets alone. External PSKs remain available. A peer that declines
the offer can complete an ordinary QUIC handshake. Applications requiring
EKU must check the result before using the connection.

**Transport responsibilities**

1. Check `is_extended_key_update_negotiated()` when receiving
   `KeyChange::OneRtt`. If true, install the initial keys and immediately
   drop `next`. Never call `next_packet_keys` for this connection. TLS
   KeyUpdate remains forbidden. An unexplained authenticated phase change
   is a QUIC `KEY_UPDATE_ERROR` (0x0e).
2. Call `confirm_handshake()` after TLS completion and QUIC confirmation
   (RFC 9001 §4.1.2). Before initiating subsequent updates, require an ACK
   for the current phase. Enforce per-connection update frequency, handshake
   and exchange deadlines, packet number ordering and AEAD usage limits.
   Close if an update cannot finish safely within those limits.
3. Either side can call `start_extended_key_update()`. Exchange the bytes
   from `write_hs` as ordered 1-RTT CRYPTO data under the old keys. The
   transport owns retransmission. The response is the last EKU message.
   There is no TLS finish subtype on QUIC.
4. Input pauses at a message that produces packet keys. A responder drains
   the response with `write_hs` first. Take the `ExtendedKeyUpdate` once
   with `take_extended_key_update()`. Resume with the unconsumed suffix of
   `read_hs_partial` or `read_hs(&[])` for bytes buffered by `read_hs`.
   Drain this old input before confirming the new phase. An overlapping
   request is fatal. A pause never authorizes unlimited buffering.
5. Keep the header protection keys. Install new read keys alongside the old
   ones. The initiator switches write keys and toggles the phase at handoff.
   The responder waits until it authenticates a packet in the new phase.
   Each side calls `confirm_extended_key_update(generation)` upon that
   first successful decryption, before delivering new-phase CRYPTO data.
   Retire old read keys after the reordering window. Never reuse packet
   numbers or switch back to an old write key.

**Secret lifecycle**

Use the negotiated group for every fresh exchange. The initiator generates
the KEM encapsulation key even when it was the TLS server. Both providers
support their existing named formats. An unknown configured TLS 1.3 group
prevents opting in. For simultaneous requests the greater public share
wins. Equality aborts. Only the winning request and its response enter the
next digest, with their handshake headers, after the prior digest. The
first digest covers the effective handshake through client Finished.

The TLS layer retains the next derived salt and digest and drops its
obsolete secrets. Provider-internal copies and packet keys held by the
transport follow their owners' lifetimes. The static TLS exporter stays
available. `export_keying_material_at` uses a separate generation zero
derived through server Finished with the label `exporter eku`. Subsequent
exporters become active at the local write switch. Only the active and
preceding generations are exportable. A responder can also hold one
inaccessible pending exporter. `discard_exporter` erases exactly the
specified available generation, including the active one if requested.

With `key-log`, a sink used for the handshake can receive numbered client
and server traffic secrets and exporter secrets from generation one.
These logs defeat secret erasure for the values recorded. Use only for
controlled tests. An update does not reauthenticate a peer and cannot
defend against an adversary that retains endpoint access.

[eku-tls]: https://www.ietf.org/archive/id/draft-ietf-tls-extended-key-update-14.html
[eku-quic]: https://www.ietf.org/archive/id/draft-ietf-quic-extended-key-update-03.html
[eku-flags]: https://datatracker.ietf.org/doc/html/draft-ietf-tls-tlsflags-17
[eku-iana]: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml

### DTLS 1.3 (RFC 9147)

`browntls_core::dtls` runs the TLS 1.3 handshake over datagrams. It is a
low-level, sans-I/O API: `dtls::ClientConnection` and
`dtls::ServerConnection` take each received datagram with `read_datagram`
(which decrypts application data in place and returns its ranges), produce
whole datagrams with `write_datagram`, and leave the socket and the clock to
the caller, who passes a monotonic time to every call and fires
`handle_timeout` once `next_timeout` has passed. DTLS 1.3 is the default.
Explicit endpoint policy can enable DTLS 1.2 certificate handshakes and
separately configured session ID or RFC 5077 ticket resumption with the
`tls12` feature; see [DTLS 1.2](DTLS12.md) for the APIs, policy and transport
separation, protocol boundaries and outstanding qualification. The following
record and handshake details describe DTLS 1.3.

- Handshake: the TLS 1.3 state machines with the DTLS hello encoding
  (`legacy_cookie`, DTLS version numbers, an empty session ID that is never
  echoed), no ChangeCipherSpec and no EndOfEarlyData. A configuration must
  allow TLS 1.3 and hold a suite with DTLS record protection: every TLS 1.3
  suite but TLS_AES_128_CCM_8_SHA256 (§4.5.3), which is never offered.
  Tickets are kept apart from TLS ones, so a DTLS connection never resumes
  a TLS session or the reverse; resumption with a ticket works as in TLS.
- ALPN: a client offers its configuration's `alpn_protocols`, or the list
  given to `dtls::ClientConnection::new_with_alpn` (and its variants with a
  service identity and `Settings`) for that connection alone, as on TLS and
  QUIC clients. The list replaces the configured one; an empty one offers no
  ALPN.
- Records: unified headers with encrypted record numbers (§4.2.3), a
  replay window of 128 records per epoch, and at most four keyed receiving
  epochs kept for reordered records. Records that do not authenticate, are
  replayed or cannot be delimited are dropped silently (§4.5.2).
  Unprotected input, which anyone who knows an address can forge, counts
  for little: unprotected ACKs are ignored; unprotected alerts end the
  handshake only before the peer has authenticated, and only fatal error
  alerts (not close_notify or user_canceled); unprotected handshake
  fragments are buffered only as the peer's hello at the next expected
  message sequence, while no handshake read keys are installed, and
  otherwise only signal a retransmission, which they earn at most once per
  timeout.
  When failed decryptions under the current receiving keys reach half the
  suite's integrity limit, a KeyUpdate of ours with `update_requested`
  asks the peer for new keys (§4.5.3; once no earlier KeyUpdate of ours
  awaits its ACK, and not past the KeyUpdate cap); when they exceed the
  limit the connection fails. Keys the peer has already replaced are
  retired at their limit instead, as §4.5.3 allows. The confidentiality
  limit triggers a KeyUpdate with an eighth of it left; for every suite
  it is at most the 2^48 record numbers of an epoch (§4.2.1), so that
  ChaCha20-Poly1305, whose AEAD sets no limit, updates its keys before
  the sequence number would wrap. DTLS 1.2 has no KeyUpdate: the record
  that leaves one sequence number is followed by a close_notify under
  it, and `send` refuses more. Connection IDs require explicit DTLS
  settings (below).
- Handshake messages are fragmented to the datagram size (256 to 65507 bytes,
  1200 by default: `dtls::Settings::with_mtu` from the start, which servers
  admitted by `dtls::Acceptor` also get, or `set_mtu` later), reassembled out of
  order within bounded windows, acknowledged per §7 and retransmitted on a timer
  that starts at one second (`Settings::with_initial_retransmission_timeout`:
  100 ms to 60 seconds; §5.8.2 recommends 400 ms for DTLS-SRTP), doubles up to
  60 seconds and gives up after nine retransmissions. Once a flight or
  post-handshake message is acknowledged without having been retransmitted
  (Karn's rule), the time from its last first transmission to the
  acknowledgement is a round-trip time sample (`rtt_estimate`, at most 60
  seconds), and the timer of what follows starts at 1.5 times it, within 100 ms
  and 60 seconds (§5.8.2); after an exchange that needed retransmissions the
  timer keeps its doubled value until a clean one. Only protected
  acknowledgements give samples: an ACK record, or the peer's next flight of the
  main handshake under record protection. A sample includes the peer's time to
  answer: a DTLS 1.3 server's sample from the client's final flight includes the
  client's certificate processing. A client's Certificate answering a
  post-handshake CertificateRequest gives none, as it may wait for the
  application. A partial ACK restarts the timer (RFC 6298 §5.3). One
  transmission (a new message, a timer expiry, an ACK that acknowledges
  something) carries at most ten records of handshake fragments (§5.8.3); the
  rest waits for the next ACK, which a browntls peer sends for a partial flight
  after a quarter of its timer, or the next expiry. An expiry that only releases
  what was held back retransmits nothing: it neither doubles the timer nor
  counts towards giving up or backing off. Such expiries happen at most once per
  ten records of the flight between counted ones, which retransmit everything
  unacknowledged (ten records at first). After the peer's repetition (which
  anyone can forge) made us send the flight again, the next expiry counts in any
  case, so repetitions cannot keep a flight from failing; a repetition that our
  new flight answers does not count as one. DTLS 1.2, which has no ACK, a flight
  of unprotected messages only (which no protected ACK can acknowledge), a last
  flight sent once after the peer's close_notify, and a flight that a queued
  close_notify must follow are not limited. Compatibility: a sans-I/O caller
  must therefore read the peer's datagrams and call `handle_timeout` on an
  advancing clock for a flight of more than ten records to complete; looping
  over `write_datagram` alone at a fixed time stops after the first ten.
  This holds after the handshake too: a client's handshake is complete once
  its final flight is queued, and a large client certificate chain (two
  ML-DSA-87 certificates and a signature take about eighteen records) leaves
  the rest of that flight to the server's ACK. `final_flight_unsent` reports
  it until every part went out once (parts due for retransmission do not
  count); the blocking and Tokio clients and the low-level driver return
  from their handshake calls once it is false (the Tokio ones also when
  data or the server's close arrives first), so that a client that only
  sends afterwards does not stall the server's handshake. From
  the third retransmission of a flight on, each one backs off to a smaller
  datagram (RFC 9147 §4.4, RFC 6347 §4.1.1.1): 1200 bytes, then 548 (the
  576-byte IPv4 datagram less its headers), then 256, never below what a
  selected peer CID needs. A flight that holds a ClientHello keeps its size,
  since a stateless server may not reassemble a fragmented one.
  `datagram_too_big(len)` takes the transport's "too big" indication for a
  datagram it produced and backs off below it at once, writing everything
  unacknowledged again, fragmented to the new size, under new record numbers and
  the same message sequence numbers; it returns `false` at 256 bytes. A datagram
  written before `set_mtu` or a back-off made the output smaller says nothing
  about the current size, which then stays while everything unacknowledged is
  written again. A back-off applies to everything `write_datagram` produces for
  the rest of the connection, until `set_mtu` sets a size again; `mtu`,
  `max_application_data` and `send` keep the configured size, since a back-off
  on timeouts only guesses at the path. A peer CID that no longer fits the
  smaller size moves the back-off up to the next size that has room, or ends
  it. After `datagram_too_big`, the first ACK of a renumbered record can
  schedule the refused records once more, which costs one duplicate
  transmission. Each
  connection retains at most 64 outgoing handshake messages and 1 MiB of their
  bodies by default. `dtls::Settings::with_max_retained_handshake_bytes` accepts
  128 KiB through 4 MiB. This limit includes DTLS 1.2 CCS and is independent of
  `set_buffer_limit`.
  A new message that exceeds either ceiling fails the connection with
  `DtlsHandshakeOutputLimitExceeded` and a fatal `internal_error` alert
  where an alert can be sent; the blocking and Tokio UDP adapters send
  that alert even when the limit is met while writing. A DTLS 1.3
  server's session tickets never meet a ceiling: it sends at most 56,
  and stops before one that would leave less than 8 messages or 8 KiB
  of the budget free for later messages (`send_tls13_tickets`); the
  RFC 9149 `ticket_request` count it reports is capped at 56 but not
  lowered when the byte budget stops tickets earlier. The reserve fits
  a KeyUpdate and a NewConnectionId. When the client offered
  post-handshake authentication, the tickets also leave room for the
  CertificateRequest the server would send (its exact size, which the
  verifier's root hints can make larger than 8 KiB), so a request made
  before the client acknowledged the tickets does not meet the ceiling.
  Partial
  ACKs and retransmission keep the full body charged until every
  fragment is acknowledged or the flight is abandoned. This bounds
  retained flight output per connection, not total process memory or
  the number of connections. The keys of a
  KeyUpdate are used only once it is acknowledged (§8), and no second
  KeyUpdate is sent meanwhile. Nothing
  sent after a close_notify is read (RFC 9846 §6.1). A close_notify of
  ours is sent after everything queued before it, and nothing is
  retransmitted after it, except a client's last flight: it is
  retransmitted with close_notify after it until acknowledged, or
  quietly given up after nine retransmissions, so that the server
  completes its handshake. Once the peer's close_notify arrives nothing
  more is retransmitted, but a client whose last flight is not
  completely sent yet sends it once; an ACK still owed and our own
  close_notify are sent, and application data can still be, under the
  current keys. Closing before our Finished is queued cancels the
  handshake: the peer, which ignores an unprotected close_notify, gives
  up on its own timer. A server that closes before its handshake
  completes may never complete it, with no timer left, so nothing should
  wait for the handshake after `send_close_notify`.
- Application data is never fragmented: `send` seals one record into one
  datagram and refuses data longer than `max_application_data`.
- Cookies: `ServerConnection::new` answers a ClientHello without a valid
  cookie with a HelloRetryRequest whose cookie is bound to the
  caller-provided address of the client (opaque bytes, §5.1), so that a
  spoofed address costs the server one small datagram and one connection
  object; `dtls::Acceptor` (below) keeps no state at all. The blocking UDP
  server and Tokio `UdpServer` encode a socket peer using its address family,
  IP octets, IPv6 scope ID, and port, so IPv6 peers with the same IP and port
  but different scopes have distinct cookies. Callers of the low-level
  `ServerConnection` and `Acceptor` APIs provide opaque address bytes and must
  include the scope ID when it is part of the peer identity; an IP-only value
  does not distinguish scoped IPv6 peers. The blocking adapter's former
  IPv6 encoding omitted four scope bytes, so old and new instances reject
  each other's in-flight cookies even when they share sealing keys. Keep a
  retry on an instance with the same encoding during a rolling upgrade, or
  restart the handshake. Numeric scope IDs are local to each host; shared
  keys do not make link-local retries portable across differing interface
  indices. The cookie mechanism needs
  `ServerConfig::hello_retry_cookies`; the exchange is on by default and
  `new_without_cookie_exchange` turns it off for paths whose address is
  already verified. `dtls::Acceptor` answers first ClientHellos without
  keeping any state and returns a connection only for a ClientHello that
  comes back with a valid cookie for its address. A second ClientHello
  that spans several datagrams must carry the cookie in its first
  fragment (browntls clients send it first), which is checked before
  anything is kept. A cookie that is not valid for the address (forged,
  expired, sealed under a key the server no longer has, or issued to
  another address) is answered, still without state, by one datagram no
  larger than the ClientHello's (`Accepted::Rejected` and
  `Accepted::Retry`): a DTLS 1.3 HelloRetryRequest cookie by an
  unprotected fatal `illegal_parameter` alert (§5.1 MUST; a second
  HelloRetryRequest would be no answer, RFC 9846 §4.1.4 makes the client
  abort on one; the alert fails a browntls client's handshake with an
  error, and a new handshake, if the application starts one, begins
  without a cookie), a
  DTLS 1.2 HelloVerifyRequest cookie by a fresh HelloVerifyRequest
  (RFC 6347 §4.2.1 treats it as no cookie, which recovers from a cookie
  key change). A ClientHello whose cookie verified the address but which
  then fails gets the alert of that failure; one without a verified
  address gets nothing. The blocking and Tokio UDP servers send what the
  acceptor returns. A DTLS 1.2 client answers up to four
  HelloVerifyRequests with the same ClientHello and the new cookie, none
  of them in the transcript, and fails on a fifth. The TLS 1.3 PSK offer and
  0-RTT are not repeated, but a client that offered 0-RTT still refuses DTLS
  1.2 (RFC 9846 §4.3.10), as TLS does; the acceptor checks
  HelloVerifyRequest cookies up to the same `message_seq` and continues
  the handshake under it.
- Choosing the configuration from the ClientHello:
  `dtls::Settings::with_config_resolver` takes a
  `dtls::ResolvesServerConfig`, whose `resolve` gets the `ClientHello`
  (server name, ALPN offer, signature schemes, groups, ...) and returns the
  `ServerConfig` to answer it with. It is a callback, unlike the stream and
  QUIC acceptors, because the server sees several ClientHellos per
  handshake and keeps nothing of the first: `resolve` runs for the hello
  that is answered with a HelloRetryRequest or HelloVerifyRequest, again
  for the one that returns the cookie, and for retransmissions of the
  former. Only a DTLS 1.3 connection kept across its HelloRetryRequest
  (`ServerConnection` without an acceptor, or `Accepted::EchRetry`) asks
  once: the second ClientHello must repeat the server name and is bound to
  the first by the transcript. Nothing binds the ClientHello after a
  HelloVerifyRequest to the one before, so a kept DTLS 1.2 connection asks
  again; otherwise a client could name one server to get its configuration
  and another for the handshake. For the same reason the acceptor takes a
  cookie only from the field of its own version. It sends the
  HelloVerifyRequests for an invalid cookie, and on a DTLS 1.2-only endpoint
  for a fragmented first ClientHello, without asking. The two answers
  must agree on the cipher suite and group that the HelloRetryRequest
  chose, or the handshake fails with `illegal_parameter`; a choice by
  server name does.
  The configuration given to the constructor is then the default one: it is
  checked at construction, makes the connection IDs and checks the
  acceptor's cookies. Each resolved one gets the same checks and, where
  cookies are required, must hold the same `hello_retry_cookies` object;
  otherwise the connection fails with `internal_error`, a warning is logged
  and `Acceptor::accept` returns the error for a first ClientHello.
  Not checked: the configurations' clocks must agree, as one checks the
  cookies another made, and configurations that share a `ticketer` or
  `session_storage` resume each other's DTLS 1.3 sessions for the same
  server name, so those that differ in client authentication need their
  own.
  `None` refuses the client with `unrecognized_name`, or `access_denied`
  when it named no server; an acceptor sends that only to an address its
  cookie verified and otherwise ignores the hello.
  The checks that need no configuration run first, those of the stream
  acceptors (`server_conn/accept.rs`), on the ClientHello as sent. With ECH
  that is the outer one: the resolver sees the public name, the inner hello
  is decrypted with the keys of the configuration it returns, and a defect
  only in the outer hello is refused although a connection with a fixed
  configuration that decrypts the inner one would go on.
  Nothing the resolver sees is authenticated, and before the cookie the
  address is not verified either, so it should do little work and keep
  nothing per call. Tests:
  `crates/browntls-core/tests/cases/dtls_config_resolver.rs` and
  `dtls_config_resolver_ech.rs`, and the `tls_dtls` fuzz target.
- Connection IDs: opt-in through `dtls::Settings::with_connection_ids` and
  the low-level client/server `new_with_settings` constructors.
  Servers on already verified paths can instead use
  `new_without_cookie_exchange_with_settings`.
  `ConnectionIdPolicy::new(receive_len, allow_sending)` selects a fixed
  local receiving length of 8 to 32 bytes, or zero for the empty receiving
  direction, independently of permission to send nonempty peer IDs. A server
  declines an offer that requires forbidden sending; a client fails a
  selection forbidden by its policy. Local IDs come from the configured
  provider's random source; peer IDs may have any wire length, including
  zero. A selected CID that leaves no room for handshake fragments or a
  one-record ACK at the configured MTU makes output fail explicitly until
  the MTU is raised.
  Negotiation uses ClientHello and ServerHello (RFC 9146), never
  EncryptedExtensions, stream TLS or QUIC. All protected records carry the
  selected nonempty CID in their authenticated unified header. A missing
  or wrong receiving CID discards the rest of the datagram (RFC 9147 §4).
  `Received::authenticated_records` reports only records that passed
  association, traffic-key authentication and replay checks. Path
  migration also requires an independent return-routability check.
  `local_connection_ids` supplies wrapper lookup IDs,
  including those in pending updates, after negotiation.
  Wrappers must detect collisions when registering IDs across associations;
  local generation checks uniqueness only within its own association.
  `issue_connection_ids` and `request_connection_ids` implement RFC 9147 §9
  only after the handshake. Each message type permits one outstanding
  transmission until ACK; a request also waits for a response, which may
  contain no IDs. Requests receive spare IDs, with one coalesced response
  while an earlier update awaits ACK; excess requests fail with
  `too_many_cids_requested`. At most 16 local IDs are ever issued per
  association, including its initial ID, with four generation attempts per
  ID to avoid reuse. All issued IDs remain valid until the association
  ends. Peer spare
  storage is capped at 16 and duplicates are coalesced. Immediate updates
  select the first provided ID; spare updates retain the current one.
  When the local quota is exhausted, spare responses contain no IDs and
  local immediate issuance fails. `spare_outbound_connection_ids` counts
  the peer's spares and `rotate_outbound_connection_id` (DTLS 1.3, after
  the handshake) retires the current peer ID for the next spare, in the
  order the peer gave them (RFC 9147 §9); it returns `false` without a
  spare and keeps the current ID when the spare leaves no room at the MTU.
  The peer keeps accepting every ID it issued. DTLS 1.2 uses the RFC 9146
  type-25 header and AEAD authentication data (§5.3), or the
  Encrypt-then-MAC MAC input of §5.2 for the native provider's CBC suites,
  without connection ID rotation. Both built-in providers support either
  CID direction for DTLS 1.2.
- Path validation: `Settings::with_return_routability_checks` opts into
  RFC 9853 with CID. A new address can become active after a fresh,
  authenticated record advances the receiving sequence and the peer
  answers a protected challenge on that address. Enhanced validation
  probes the existing path first. Candidate responses and probes share a
  three-times received-byte limit. Transport adapters keep ordinary output
  on the validated address and discard candidate application input while
  validation is pending. Blocking and Tokio clients can replace a
  connected local UDP socket while retaining the association and clock;
  `replace_socket` sends with the server's next spare CID when it has one,
  so the two paths are not linked by the ID the client sends (RFC 9147
  §11, RFC 9853 §9), and keeps reading the old socket for three seconds,
  answering a challenge there with `path_drop` (RFC 9853 §5.2, through
  `UdpPathValidation::input_on_old_path`) so that a server validating
  its old path first moves to the new one at once. That reply carries the
  CID that the old path used when the socket was replaced, so no ID used
  since appears on the old path; nothing is sent once the server made
  that ID invalid with an immediate update, or if it differs in length
  from the current one. A Tokio client sends ciphertext sealed before the
  rotation on the old socket or drops it. The other direction works the
  same way once the client gave the server spare IDs of its own
  (`issue_connection_ids` with `ConnectionIdUsage::Spare`): a server's
  `UdpPathValidation` takes the first spare client ID of the length in
  use for the candidate address, sends its probes and its answers to the
  client's challenges there under it alone, and sends with it once the
  candidate is adopted, while the old address (its probes in enhanced
  validation and all ordinary output until then) keeps the ID it saw. An
  ID taken for a candidate that is given up is not used again, so each
  failed, kept or stalled candidate costs the client a spare, which the
  server does not ask to be replaced: once the spares run out, it sends
  with the ID in use again. A reservation belongs to the connection, not
  to one candidate: drop a `UdpPathValidation` only with its connection,
  or the next one's candidate gets the same ID. A server application that
  also rotates on `PeerAddressChanged` (`rotate_outbound_connection_id`)
  spends a second spare. A Tokio server sends a datagram sealed before
  the switch to the old address, best-effort (a failure there does not
  end the association); the blocking server seals at send time and has
  none. Without a spare client ID the server sends with the ID in use on
  both paths, which links them, and a path probed before the client
  issued spares has seen the ID in use already.
  A connected client socket receives only from the server, so a client
  never has a peer address to select and has no path selection setting.
  A single-socket server responds to a valid probe on its preferred
  local socket independently of validation of the peer's address.
  A server handle stays bound to the originally admitted address and its
  current validated address is reported separately. See
  [Tokio DTLS](../crates/browntls-tokio/README.md#dtls-over-udp).
- Post-handshake client authentication works over DTLS 1.3 (see
  [its section](#post-handshake-client-authentication-rfc-9846-472)), and
  so does Encrypted Client Hello in shared mode (see
  [its section](#encrypted-client-hello-rfc-9849)), and so does 0-RTT.

DTLS 1.3 supports 0-RTT through the low-level API (RFC 9147 §5.6, §6.1: no
EndOfEarlyData, early data in epoch 1): `ClientConnection::send_early_data`,
`max_early_data`, `early_data_bytes_left` and `is_early_data_accepted`, and
`Received::early_data` on the server, apart from the 1-RTT `app_data`. A server
accepts early data under the TLS 1.3 rules: the first PSK, a fresh ticket from
the stateful single-use cache (stateless tickets and external PSKs never
qualify, which is the anti-replay protection across connections, apart from the
per-epoch record replay window), the same version, suite and ALPN, and a nonzero
`max_early_data_size`. Early records carry an empty connection ID, so early data
is refused when the server selects a nonempty receiving CID. Early data is
limited to `max_early_data_size`, never acknowledged, and dropped once the
client's Finished is processed. The client never retransmits early data and
discards its epoch 1 keys on rejection, on a HelloRetryRequest, or after the
server's Finished; the client early traffic secret is key-logged. Each ticket
records the peer address it was issued to. With the opt-in
`Settings::with_early_data_without_cookie` (RFC 9147 §5.1), a server that
otherwise requires a cookie skips the HelloRetryRequest for a ClientHello that
offers early data with a first PSK from the cache bound to the current address,
and `dtls::Acceptor::accept` returns that connection at once
(`Accepted::Connection`), keeping early data that shared the ClientHello's
datagram for `ServerConnection::take_acceptor_early_data`; if the ticket taken
turns out not to qualify, the cookie exchange takes place after all and the
ticket stays used up. The cookie is skipped on these conditions alone, before
the early data decision: a qualifying offer whose early data is then rejected (a
connection ID the server selects, a stale ticket age, another suite or ALPN
protocol) still resumes without the cookie exchange, under the same limit. Until
the client's address is validated, by its first authenticated record in epoch 2
or later or by the handshake completing, such a server sends at most three times
the bytes it received, retransmissions and half-RTT data included; meanwhile
writes wait, and the retransmission timer backs off rather than spinning.
Half-RTT data waits for the handshake flight: `send` refuses it while the flight
or a retransmission of it is still to be written, so it cannot use up the
allowance first. Tests: `crates/browntls-core/tests/cases/dtls_early_data.rs`
(loss, duplication and reordering, replayed and stateless tickets, another
address, a selected connection ID, the amplification limit with half-RTT data,
the `Acceptor`), a unit test pinning that a stateless ticket gets neither early
data nor the cookie skip, and the `tls_dtls` fuzz target's early data program,
whose network model checks the three-times limit. With that setting, the
blocking and Tokio UDP adapters deliver early data (without it every 0-RTT offer
gets a HelloRetryRequest, as before): `dtls::UdpServer` and the Tokio
`UdpServer` report each accepted record as `ServerEvent::EarlyData` as it
arrives, records that shared the ClientHello's datagram first, before
`Connected` and apart from `Received`; they count such a connection as a pending
handshake (the single-use, address-bound ticket bounds how many an attacker can
open) and report `Failed` if its handshake ends before `Connected`.
`UdpSession::recv_early_data` hands early data over once the handshake
completes. `UdpClient::send_early_data` (blocking and Tokio) sends it after the
ClientHello, and `is_early_data_accepted` reports the outcome; rejected early
data is not sent again automatically. Tests:
`crates/browntls-core/tests/cases/dtls_udp_early.rs`,
`crates/browntls-tokio/tests/dtls_early_data.rs`, and the `tls_dtls_udp` and
`tls_dtls_tokio` fuzz programs. The
[Docker DTLS suite](../tests/e2e/README.md#dtls-interoperability) checks 0-RTT
with the blocking adapters against wolfSSL 5.9.6 in both roles: a browntls
client's early data accepted by a wolfSSL server that skips its resumption
HelloRetryRequest, and a wolfSSL client's early data accepted by a browntls
server with `with_early_data_without_cookie`.

With the `std` feature, `dtls::UdpClient` and `dtls::UdpServer` run these
connections over `std::net::UdpSocket` with blocking calls. While a call
blocks it retransmits and acknowledges as the connections ask, on a clock
that starts when the object is made, unless a client retains an existing
clock origin.

Between timers a call waits for the next datagram. It sets a read timeout
(`SO_RCVTIMEO`) on the socket and receives, except on Windows: there a
blocking receive that times out leaves the socket in an indeterminate
state (Microsoft's `SOL_SOCKET` option reference). With such receives the
adapters' tests on the Windows CI runners intermittently timed out waiting
for a datagram, and receives now and then failed with `ERROR_IO_PENDING`
(os error 997). On Windows the adapters (and the ECH split forwarder's
back-end sockets) instead wait with `WSAPoll`, through `rustix`, and then
receive in non-blocking mode, so that no receive times out; the socket is
back in blocking mode when the call returns and keeps whatever read timeout
it had (`dtls/udp/recv_wait.rs`).

- `UdpClient` holds one connection over a socket connected to its server.
  `connect` returns once the handshake completes (`from_connection` pairs a
  connection configured beforehand, for example its MTU, with a socket, and
  `complete_handshake` runs the handshake). Each `send` is one datagram of
  application data and each `recv` returns one; `recv` skips empty
  datagrams and returns 0 once the server sent close_notify.
  `refresh_traffic_keys` completes the handshake if needed and sends a
  KeyUpdate at once (DTLS 1.3 only: `Unsupported` on DTLS 1.2, and
  `BrokenPipe` after `close`, `InvalidData` when the connection refuses,
  with the fatal alert of an exhausted retained-output budget sent first);
  `recv` retransmits it until the server acknowledges it. `connection_mut`
  reaches the connection, and `into_parts` returns it with the socket,
  dropping what was received and not yet returned. `from_connection` starts
  a clock at zero and is for a connection not yet driven. To rewrap an
  in-progress connection, use `into_parts_with_clock` and
  `from_connection_with_clock`: they transfer the original `Instant`, so
  retained retransmission and acknowledgement deadlines include time spent
  outside the wrapper. Low-level I/O between
  wrappers must use durations measured as `start.elapsed()`. Neither parts
  method transfers the read timeout or buffered application data. A client
  that offers post-handshake authentication answers the server's
  CertificateRequest as it reads it: the call that read it sends the answer,
  or the next call doing I/O when the first returns with data from the same
  datagram, and calls retransmit it until the server acknowledges it.
- `UdpServer` holds many clients on one socket and tells them apart by their
  address only. `next_event` returns the next `ServerEvent`, and only for
  clients that completed a handshake: `Connected`, `Received` (one datagram of
  application data, empty ones included), `Closed` (the client's close_notify;
  the connection is gone), `Failed` (likewise) or `ClientAuthCompleted`.
  `send_to`, `request_client_auth`, `close` (close_notify, then the connection
  is forgotten), `remove` (forgotten without a word) and `connection_mut` act on
  a connected client. For any other peer `send_to` and `request_client_auth`
  fail with `io::ErrorKind::NotConnected`, `close` does nothing, and `remove`
  and `connection_mut` return `None`.
  `request_client_auth` sends a post-handshake CertificateRequest at once, and
  `ClientAuthCompleted` reports, once per request, when the connection's status
  leaves `Requested` (`Authenticated` or `Declined`), also for a request made
  through `connection_mut`; a refused answer ends the connection with `Failed`.
  A request the connection refuses (no offer from the client, or one still
  unanswered) fails with `io::ErrorKind::InvalidData` and changes nothing.
  `refresh_traffic_keys(peer)` sends a KeyUpdate to a connected client at
  once, as `request_client_auth` does a request, and `next_event`
  retransmits it until the client acknowledges it. DTLS 1.2 has no
  KeyUpdate (`Unsupported`); a refusal of the connection (the KeyUpdate
  limit, or a failed connection) is `InvalidData` and changes nothing,
  except an exhausted retained-output budget, which fails the association
  and sends its fatal alert. The Tokio `UdpServer` has the same call, the
  Tokio `UdpClient` one like the blocking client's, and a `UdpSession`
  sends its KeyUpdate through the command queue. A `UdpSession` reaches
  its connection the same way, each call charged as one datagram:
  `parameters` (a `SessionParameters` snapshot of the version, suite,
  ALPN, client certificates, handshake kind, server name, MTU and CIDs),
  `export_keying_material` (output, and label with context, up to 65,535
  bytes each, otherwise `InvalidInput`), `set_mtu`,
  `issue_connection_ids`, `request_connection_ids` and
  `rotate_outbound_connection_id`. The Tokio `UdpClient` has the last
  four of its own; the CID calls complete the handshake and send what
  they queue before they return.
- Restarts: a ClientHello from the address of a connected client that is
  still on it, such as a client restarted on the same port, goes to
  `Acceptor::accept_restart`, which always asks for a cookie (also for
  0-RTT), so a forged ClientHello costs one datagram no larger than its
  own and keeps nothing (RFC 9147 §5.11, RFC 6347 §4.2.8), unless the
  server accepts its Encrypted Client Hello offer: as for a new client,
  that connection is kept unverified, counted as an ECH retry under
  `set_max_ech_retries` and the ECH retry timeout. Once the address is
  verified, the new handshake runs beside the association, which keeps
  working: datagrams go to the association first and to the handshake only
  when no record in them authenticates; ClientHellos with that handshake's
  `random` (`Acceptor::client_hello_random`), later fragments of the
  ClientHello it is reassembling (the same `message_seq` and length:
  `ServerConnection::continues_client_hello`), and datagrams with a CID
  that no association owns go to the handshake. A fragment without a
  random goes to every handshake whose reassembly it continues, since an
  attacker's own unverified handshake can hold a matching start too; any
  other is dropped, also one that arrives before its own first fragment
  (the client's retransmission recovers). A forged fragment thus cannot
  start a message under a length of its choosing in the client's
  handshake, but one that matches the real partial message can still spoil
  that attempt if it arrives first (the first bytes received win), as for
  any fragmented handshake. The handshake ignores unprotected alerts,
  which anyone who knows the address could forge to end it; it ends on a
  protected alert, an error or the handshake timeout. The cost is that a
  real client's unprotected failure alert (DTLS 1.3 before handshake keys,
  DTLS 1.2 before ChangeCipherSpec) leaves the handshake in place until
  the handshake timeout, or the ECH retry timeout while unverified, one
  verified handshake per association at most. The setting stays with a
  handshake that carries on after its association ends, which is harmless.
  There is at most one verified handshake per association, beyond the
  handshake limit, under the handshake timeout. A ClientHello with another
  random goes through the cookie exchange again, and once its cookie comes
  back takes the place of the unfinished handshake, so a handshake someone
  else started cannot hold it; that includes a second ClientHello replayed
  by someone who can send but not receive at the address, which can thus
  restart a pending handshake (not the association) but not finish it.
  Unverified ECH connections never take the place of a verified one: up to
  four are kept per association, one per `random`, all counted as ECH
  retries and evicted like other ECH retries, oldest first. At the bound
  per association, a fifth takes the place of the oldest (not of the one
  that read least recently, which an attacker could keep fresh with free
  replays): one forged offer does not displace the client's own, but four
  created after its first ClientHello, or a flood of ECH retries, can. A
  retransmitted first ClientHello makes such a handshake send its
  HelloRetryRequest again: reflection, without amplification. The one
  whose second ClientHello verifies the address drops the others. When its
  Finished arrives the old association is abandoned: `Failed` (unless its
  `Closed` is queued), then `Connected` and the data that came with the
  Finished, under the same handle; the old CIDs leave the lookup and the
  new ones join it. Applications should check the new connection's
  identity again: without client authentication, whoever completes a
  handshake from that address takes it over. If the association ends
  first, the handshake carries on as an ordinary one, admitted under the
  limits. Restarts come only from the admission address: an association
  that migrated keeps that address reserved, as before. The Tokio event
  server and listener do the same; a `UdpSession` of the replaced
  association ends with the error and the listener accepts a new one.
- Events: queued events precede
  further socket or timer work. If Finished, data and close_notify arrive
  together, the connection remains available through `Connected` and
  `Received`, and is removed when `Closed` is returned. Closing a retained
  connection discards its queued events. `remove` also discards queued
  events for an address whose connection has already been removed.
- Cookies: every datagram from an address without a connection goes to a
  `dtls::Acceptor`, so the server configuration needs
  `hello_retry_cookies`, and a client costs nothing but one
  HelloRetryRequest until it answers from the same address with a valid
  cookie.
- Choosing configurations: `new_with_settings` with a resolver
  (`Settings::with_config_resolver`, above) serves each client with the
  configuration chosen from its ClientHello, a client that restarts on a
  connected address included. The Tokio `UdpServer` and `UdpListener` do
  the same. A client refused before its cookie verified its address gets no
  answer, keeps nothing and causes no event; one refused after gets the
  alert. The resolver runs within the server's operations and must not
  block: a choice that takes time can refuse the first ClientHello and be
  ready for its retransmission. In the client-facing mode of ECH split
  mode, resolved configurations should hold the ECH keys of the default
  one, which that mode compares with its own. Tests:
  `crates/browntls-core/tests/cases/dtls_udp_config_resolver.rs` and
  `crates/browntls-tokio/tests/dtls_config_resolver.rs`, over loopback.
- Bounds: at most 256 handshakes run at once (`set_max_handshakes`), and a
  new one replaces the oldest; lowering the limit drops nothing until the
  next handshake starts. The limit counts addresses, so one host using many
  ports can displace other hosts' handshakes. A handshake that does not
  complete within 30 seconds (`set_handshake_timeout`, from the next
  handshake on) is dropped; a timeout shorter than the gap between the
  datagrams of a client's second flight drops every handshake (a second
  ClientHello often takes two datagrams). Connected clients are not
  bounded: they stay until they close or fail, or the application closes
  or removes them. The timers of all connections share one queue, rebuilt
  from the connections once it holds more than twice as many entries
  as there are connections, plus 64.
- Datagrams too big: a datagram of the connection's own output that the
  socket refuses with `EMSGSIZE` ("message too long",
  `dtls::is_datagram_too_big`, which reads the raw OS error number, as Rust
  maps it to no stable `io::ErrorKind`) goes to `datagram_too_big`, and the
  connection's output continues at the smaller size at once, in the
  blocking and Tokio adapters and the low-level Tokio driver. When nothing
  smaller is left, the error fails the client's call, or the server's
  connection with that client; the low-level driver, client or server,
  fails the operation and keeps the connection, whose later operations
  meet the same refusal until the retransmission limit fails it (for a
  flight or KeyUpdate that never gets through). The refused datagram is
  lost, with any ACK or alert it carried.
  Application data never goes this way: refused as too big, it fails
  `send` (or `send_to`), and the Tokio adapters drop that datagram instead
  of retrying it; the connection, or the Tokio server's association,
  stays. A datagram of a cancelled Tokio send that a later operation
  sends fails that operation on the client and the low-level driver, and
  is dropped silently on the server. Other send errors are unchanged: the
  blocking server treats the datagram as lost, the Tokio server fails
  that peer, the clients fail the call.
- Read timeouts: none by default, so `connect`, `complete_handshake`,
  `recv` and `next_event` wait as long as the connection does (a handshake
  the server never answers fails once its retransmissions run out, after
  about five minutes). With `set_read_timeout` they fail with
  `io::ErrorKind::TimedOut` once it passes, but still read what arrives
  within a millisecond of each look, up to 64 datagrams: even a zero
  timeout takes a datagram that is waiting, and a stream of junk cannot
  hold the timeout off. A handshake that timed out continues with the next
  call.
- Live OCSP checks (`browntls_core::revocation`) are the application's to
  transport, as everywhere. `UdpClient::set_revocation_handler` takes a
  function that answers each query while the handshake call waits for it.
  `UdpServer::set_revocation_events` turns on `RevocationPending(peer,
  query)`, reported once per query, which `resolve_peer_revocation(peer, id,
  response)` answers: other clients are served meanwhile. An identifier that
  no connection waits for is refused (`NotFound`), so an answer that comes
  after a timeout, a close or a replacement changes nothing. The handshake
  timeout keeps running; an established client waits, usable, until the
  application answers or drops it. Its later handshake messages wait too:
  data that a client sends under new keys after a KeyUpdate is dropped until
  the answer, so every lookup needs a deadline. The handshake of a restarted
  client is checked the same way beside the association it would replace. The
  server drops the application data that a DTLS 1.3 client sends while its
  handshake waits, as if lost. By default nothing would answer: a client's
  handshake then fails with `io::ErrorKind::Unsupported`, a server's is
  dropped, and a connected client whose post-handshake authentication would
  wait fails with `Failed` and is forgotten without an alert. Tests:
  `crates/browntls-core/tests/cases/dtls_udp_revocation.rs`.

Evidence: in-memory handshakes between browntls endpoints over a simulated
network with loss, duplication, reordering, corruption and small datagrams
on both providers (`crates/browntls-core/tests/cases/dtls.rs`), unit tests
of the record, reassembly, replay and hello codecs, and the `tls_dtls` fuzz
target ([`fuzz/`](../fuzz/README.md)). The blocking API has tests over IPv4
and IPv6 loopback sockets on both providers
(`crates/browntls-core/tests/cases/dtls_udp.rs`). Shared DTLS 1.3 and 1.2
cookie cases distinguish IPv6 peers with the same address and port but
different scope IDs; Tokio has a matching serializer regression. These are
deterministic identity and cookie tests, not a multi-interface socket test.
The `tls_dtls_udp` fuzz
target drives a server and several clients over loopback through fuzz-chosen
calls and junk datagrams. Targeted blocking regressions
cover combined Finished/data/close events, explicit peer removal and a
retained overdue retransmission after client rewrapping; the IPv6 test
asserts the cookie contains the source address, scope ID and port.
`dtls_udp_restart.rs` and `crates/browntls-tokio/tests/dtls_restart.rs`
cover a client restarted on its address (DTLS 1.3 and 1.2, with and
without CIDs), a foreign handshake from a connected address that leaves
the association working, a forged unprotected alert that leaves a restart
going, spare-CID rotation and `path_drop` on socket replacement, CID
requests through the adapters, the session's connection calls, and DTLS
1.2 resumption over the adapters. `dtls_udp_ech.rs` and the Tokio
`dtls_ech.rs` cover unverified ECH restarts side by side, their bound per
address, their eviction as ECH retries, and a fragmented second
ClientHello whose later fragment reaches only its own handshake, past
forged fragments.
Post-handshake authentication through both blocking adapters is tested on
both providers (`crates/browntls-core/tests/cases/dtls_udp_pha.rs`): repeated
requests, one made through `connection_mut`, a declined request, requests
refused for an unknown address, a handshake under way and a client that did
not offer, a refused certificate and a live OCSP lookup that nobody answers.
Loopback neither loses nor reorders datagrams;
broader loss recovery is exercised by the simulated network of the
sans-I/O tests. The
[Docker DTLS suite](../tests/e2e/README.md#dtls-13-interoperability)
covers mutually authenticated full DTLS 1.3 handshakes against wolfSSL in
both roles, with ECDSA P-256, application data and `close_notify`, and with
post-handshake client authentication, ECH GREASE offers and 0-RTT data on a
resumed connection.
The opt-in Pion suite checks RFC 9853 rebind after mutual authentication and
an application exchange on one association. The simulated network checks
ACK loss and ordering, timeout, epoch rollover and replay independently
of peer support for those scenarios.

A Tokio `UdpListener` changes the bounds of the event server its driver owns
through shared memory with one slot per setting, before and while the driver
runs: `set_max_handshakes`, `set_handshake_timeout`, `set_max_ech_retries`,
`set_ech_retry_timeout` and `set_connection_id_routing`, which mean what they
mean on `UdpServer`. The calls return at once and the driver applies the
latest values before its next step. They never interrupt a session's send or
close under way, unlike a dropped handle. A routing key is checked against
the listener's settings by the call itself (`InvalidInput`). Tests:
`crates/browntls-tokio/tests/dtls_listener_settings.rs`.

The Tokio DTLS adapters answer live OCSP queries with the `RevocationFetcher`
that `set_revocation_fetcher` gives them (feature `ocsp`). The fetch belongs to
the connection that waits: `next_event`, or the client's or driver's operation,
polls it beside the socket and the timers, a cancelled operation leaves it for
the next one, and dropping, evicting or timing out the connection drops it. The
event server asks only after the client proved possession of its key, once per
query, and at most once per handshake slot or established peer at a time; the
fetcher bounds how many fetches run at once. A restarted client's handshake
waits beside the association it would replace. Without a fetcher a client fails
with `Unsupported` and a server drops the peer, as `Failed` if it had connected.
Tests: `crates/browntls-tokio/tests/dtls_revocation.rs`.

A DTLS server stores application data with the sessions its clients may resume.
The UDP servers, the listener and the `Acceptor` make their connections
themselves, so `ServerConnection::set_resumption_data` comes too late there: a
DTLS 1.2 server renews a ticket in the same call that processes the
ClientHello. `Settings::with_resumption_data` therefore takes a function that
the state machine calls exactly where it makes a session value, with the server
name, ALPN protocol, client certificates and the data of the session just
resumed (`ResumableSession`). Nonempty data set on the connection itself takes
precedence, and data over 65,535 bytes fails the handshake with
`internal_error`. `UdpSession::received_resumption_data` returns what a resumed
session carried. A ticket too long for the ClientHello that returns it would
lock its client out, so it is not issued (`server/ticket_len.rs`): over 56 KiB
in TLS, QUIC and DTLS, or 28 KiB with ECH or GREASE ECH, whose client sends its
length twice (RFC 9849 §6.1.2, §6.2), and over 768 bytes, or 256 with ECH, on a
connection from a `dtls::Acceptor` that allows DTLS 1.3 and so answers a first
ClientHello only whole in one datagram. The next handshake is then a full one.
The two short bounds assume datagrams of 1200 bytes, since the server does not
know the client's MTU: a client with a smaller one, with a server name of over
200 bytes, or whose ECH configuration pads names to 255 bytes, can still hold a
ticket it cannot return. Longer sessions belong in the server's session cache.
Tests:
`crates/browntls-core/tests/cases/dtls_resumption_data.rs`,
`dtls_udp_resumption_data.rs` beside it and
`crates/browntls-tokio/tests/dtls_resumption_data.rs`.

DTLS has the same four API levels as TLS: the sans-I/O connections
(`browntls_core::dtls`), the blocking `UdpClient` and `UdpServer`, the
Tokio `dtls::UdpClient`, `UdpServer` and `UdpListener` with `UdpSession`
(which own a `tokio::net::UdpSocket` and, on the server, demultiplexing,
cookies, admission bounds and path validation), and the asynchronous
low-level `browntls_tokio::dtls::low_level`, the counterpart of
`browntls_tokio::unbuffered`. Its generic `DtlsDriver<T, C>`
(`ClientDriver`, `ServerDriver`) drives one `dtls::ClientConnection` or
`dtls::ServerConnection` over a `DatagramTransport`: a trait of two poll
methods that carry one whole datagram each, implemented for a connected
Tokio `UdpSocket` (owned, borrowed or in an `Arc`) and for `&mut T` and
`Box<T>`, and simple to implement over the channels of a demultiplexer, a
non-UDP datagram link, a socket shared with another protocol or a test
network.

- The transport is bound to one peer; the trait carries no address. The
  caller owns demultiplexing (by address, or by connection ID with
  `dtls::CidDemux`), admission (a server makes a driver from each
  `dtls::Acceptor` connection with `with_clock_origin`, giving the origin
  of the `now` it passed to `accept`, and sends `accept`'s own replies),
  bounds on peers, and any change of address: the driver runs no RFC 9853
  path validation, so a transport must not follow a datagram from
  elsewhere. The core never answers path challenges, so once return
  routability checks are negotiated every operation but `close` fails with
  `Unsupported`.
- It keeps the Tokio `UdpClient`'s invariants and shares its operation
  deadline and wakeup (`dtls/wait.rs`) and its whole-datagram send rule.
  Its poll loop (`dtls/low_level/poll.rs`) is that of `UdpClient` without
  path validation, generic over the transport and the connection: a
  separate copy, so that `UdpClient` is unchanged. One sealed datagram is
  owned by the driver until the transport accepts all of it, never
  resealed; cancellation and operation timeouts keep it, the protocol
  state and received plaintext; protocol failures are terminal with the
  alert sent best effort; core time is Tokio time from one fixed origin;
  each poll does at most 32 units of work.
- Datagrams too big are handled as on `UdpClient` (`poll_send_output` in
  `dtls/mod.rs`). A transport reports one as the platform's `EMSGSIZE`
  (what a `UdpSocket` returns, and what `dtls::is_datagram_too_big`
  recognises); the driver then drops that datagram rather than offering
  it again. The connection's own output, from `write_datagram`, goes to
  `datagram_too_big` and is written again at the smaller size within the
  same operation. A sealed datagram of application (or 0-RTT) data
  cannot shrink: its error fails the operation that flushes it (`send`,
  or the next operation after a cancelled send), and the connection
  stays. Output with nothing smaller left (256 bytes, or what a peer CID
  needs) is lost, with any ACK or alert in it: the operation fails with
  `EMSGSIZE`, on a `ServerDriver` too, the connection stays, and later
  operations repeat this until the retransmission limit ends the
  connection (for a flight or KeyUpdate that never gets through).
  `into_parts` says which kind its unsent datagram is
  (`unsent_is_protocol`). Any other error leaves the datagram pending.
- `recv` lends the plaintext of one record where `read_datagram` decrypted
  it, in the driver's 65,535-byte receive buffer; no datagram is read while
  plaintext of the last one remains, and the poll loop refuses to read
  rather than overwrite such plaintext. `recv_into` copies. A server copies
  0-RTT data out as it arrives (within `max_early_data_size`; a 257th
  unread record fails the driver rather than being dropped) and hands it
  over through `recv_early_data`, after what an `Acceptor` connection kept
  from the ClientHello's datagram.
  `send`, `send_early_data`, `refresh_traffic_keys` (DTLS 1.3 only) and
  `close` behave as on `UdpClient`; post-handshake authentication is
  answered by the client while it receives and requested through the
  server's connection (`get_mut`). `into_parts` returns the connection,
  the transport, the clock origin, the unsent datagram and the unread
  plaintext and early data.

Evidence: `crates/browntls-tokio/tests/dtls_low_level.rs` with its
submodules runs both sides over connected loopback sockets (owned,
borrowed, `Arc` and boxed transports), a server behind a test
demultiplexer built on `dtls::Acceptor` with channel transports serving
two clients, DTLS 1.2, and pairs on an in-memory network under paused
time: loss, duplication and reordering with KeyUpdates, handshakes, sends
and receives cancelled at arbitrary polls (the pending datagram offered
again byte for byte), operation timeouts, several records and a
`close_notify` in one datagram, `into_parts`, a failed handshake, 0-RTT
with a ticket through an `Acceptor` (also with the early data in the
ClientHello's datagram), post-handshake authentication, and a transport
that refuses datagrams over a size with `EMSGSIZE` (a handshake that
backs off and completes, and application data refused with an error
while the connection goes on, also after a cancelled send). The
`tls_dtls_tokio_low_level` fuzz target drives the same API through
fuzz-chosen programs over a faulty in-memory link, which can also refuse
datagrams over a size as too big, and over loopback UDP
([`fuzz/`](../fuzz/README.md)).

### DTLS-SRTP (RFC 5764)

DTLS-SRTP (`use_srtp`) negotiates an SRTP protection profile in the DTLS
handshake and derives the SRTP master keys and salts from the exporter. It
is implemented for DTLS 1.2 and 1.3 only and off by default: an endpoint
enables it with `dtls::Settings::with_srtp(dtls::SrtpSettings)`, next to the
other DTLS endpoint settings, so stream TLS and QUIC-TLS configurations have
no way to offer it. Without it nothing on the wire changes.

- Settings: `SrtpSettings::new` takes the profiles in preference order and
  refuses an empty list, unknown values and repeats; `with_mki` sets the
  client's MKI (at most 255 bytes, §4.1.1); `with_mki_accepted` makes a
  server echo it. Known profiles are the four of RFC 5764 §4.1.2 and the two
  AES-GCM ones of RFC 7714 §14.2. The NULL profiles are never chosen unless
  listed.
- Client: offers its profiles and MKI in the ClientHello, in the clear;
  with Encrypted Client Hello they are in the outer ClientHello too, which
  copies the inner one, so an observer sees them. It accepts an
  answer only with exactly one profile it offered, else `illegal_parameter`
  (`PeerMisbehaved::SelectedUnofferedSrtpProfile`, §4.1.1), and only with an
  empty MKI or its own, else `illegal_parameter` (`SrtpMkiMismatch`,
  §4.1.3). A malformed body is `decode_error`. No answer means no SRTP.
- Server: selects the client's first offered profile that it supports (client
  preference, as GnuTLS and wolfSSL do; OpenSSL prefers its own order, which
  §4.1.1 also allows). A server that rejects an ECH offer answers the outer
  ClientHello's `use_srtp`. Without a shared profile it does not answer and
  the handshake continues without SRTP (§4.1.1). It echoes the MKI only when
  configured to, and otherwise answers an empty one (§4.1.3). The answer goes
  in the ServerHello in DTLS 1.2 and in EncryptedExtensions in DTLS 1.3 (RFC
  9846 §4.2). A malformed offer is `decode_error`.
- Every handshake selects afresh, resumed or not: a resumption inherits
  nothing from the earlier connection.
- Keys: `ConnectionCommon::srtp_keying_material` returns an
  `SrtpKeyingMaterial` of `2 * (key + salt)` bytes from the exporter with the
  label `EXTRACTOR-dtls_srtp` and no context (§4.2): the TLS 1.2 exporter
  (RFC 5705) over DTLS 1.2, the TLS 1.3 exporter over DTLS 1.3. It splits
  them into the client and server master keys and salts in the §4.2 order
  and overwrites them with zeros when dropped; its `Debug` output shows the
  profile only. `srtp_protection_profile` and `srtp_mki` report the
  outcome. The blocking `UdpClient` and `UdpServer` reach these through
  their connections; the Tokio `UdpSession` has `srtp_keying_material` and
  `SessionParameters::srtp_protection_profile` and `srtp_mki`.

Trust boundary: the peer's `use_srtp` body is untrusted input. An endpoint
that did not enable DTLS-SRTP never parses it: a server ignores it, even
malformed, and a client treats it as unsolicited (`unsupported_extension`
in a DTLS 1.2 ServerHello or DTLS 1.3 EncryptedExtensions), exactly as
before. In a DTLS 1.3 ServerHello it is `illegal_parameter` whether
offered or not (RFC 9846 §4.2). An enabled endpoint parses it with the
bounds of §4.1.1 and keeps only a profile it listed and an MKI of at most
255 bytes. The keys are only as trustworthy as the handshake: they come
from the exporter after both Finished messages, and a forged answer fails
the transcript. The offer and the MKI are not secret, also not under ECH.

Limits:

- browntls does no SRTP itself: packet protection, the demultiplexing of
  SRTP, DTLS and STUN on one port (§5.1.2, RFC 7983) and the SRTP key
  lifetimes (§4.4) are the application's. So is §3's rule that once
  SRTP is negotiated, RTP and RTCP go only in SRTP and never in DTLS
  application data: browntls does not refuse such data.
- There is no renegotiation, so rekeying (§5.2) needs a new DTLS
  connection; a DTLS 1.3 KeyUpdate does not change the exporter or the
  SRTP keys.
- A server cannot require SRTP: without a shared profile the handshake
  completes without it (§4.1.1), and an application that needs SRTP checks
  `srtp_protection_profile` and closes the connection itself.
- The NULL profiles use 16-byte master keys and 14-byte master salts, as
  libsrtp (`srtp_profile_get_master_key_length`), the usual consumer of
  these keys, and GnuTLS do: RFC 5764 §4.1.2 gives them cipher key and
  salt lengths of 0, but SRTP still derives their authentication keys
  from a master key (RFC 3711 §4.3). wolfSSL exports 0-byte keys and
  14-byte salts for them, so implementations disagree on the key material
  of these profiles.

Evidence: `crates/browntls-core/src/dtls/srtp/tests.rs` (codec vectors,
selection and validation rules),
`crates/browntls-core/tests/cases/dtls_srtp.rs` (every profile and the
negotiation matrix over DTLS 1.2 and 1.3 on both providers, keys equal on both
sides and to a direct exporter call, the MKI rules, loss, resumption, forged
answers, `use_srtp` in a DTLS 1.3 ServerHello and malformed offers),
`cases/dtls_ech_srtp.rs` (accepted, GREASE and rejected ECH offers, the offer
visible in the outer ClientHello), `cases/srtp_stream.rs` (stream TLS never
offers and is unchanged), `cases/dtls_udp_srtp.rs` (blocking adapters),
`crates/browntls-tokio/tests/dtls_srtp.rs` and the facade's
`crates/browntls/tests/dtls_srtp.rs`. The `tls_dtls` fuzz target runs
DTLS-SRTP programs ([`fuzz/`](../fuzz/README.md)). The end-to-end matrix
compares the profile and the exported keys with OpenSSL over DTLS 1.2
(`SRTP_AEAD_AES_128_GCM` and `SRTP_AES128_CM_HMAC_SHA1_80`) and with wolfSSL
over DTLS 1.3, in both roles ([`tests/e2e`](../tests/e2e/README.md)); the
peer programs also cut the keys at the §4.2 offsets, which checks browntls's
split against the RFC layout, not against another library's.

### Cargo features (`browntls-core`)

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Buffered connections and I/O helpers (`Stream`, `KeyLogFile`), default session caches, system time; the unbuffered API needs only `alloc`; enables `alloc` |
| `alloc` | yes (through `std`) | Currently gates nothing: the crate always links `alloc` |
| `native` | yes | Provider backed by `browntls-crypto` |
| `rustcrypto` | no | Provider backed by RustCrypto crates (RSA verification only) |
| `tls12` | yes | TLS 1.2 support |
| `openpgp` | no | OpenPGP certificates for TLS 1.2 (RFC 6091): the `openpgp` module, `ClientConfig::openpgp`, `ServerConfig::openpgp`, `CommonState::peer_openpgp` and the providers' `OPENPGP_HASHES`; enables `tls12`. Without it no OpenPGP parser is built and the wire is that of an X.509-only peer ([OpenPGP certificates](#openpgp-certificates-rfc-6091)) |
| `logging` | yes | `log` crate diagnostics |
| `key-log` | no | RFC 9850 key-log callbacks, including the ECH records, and, on Linux, the explicit-path file sink; enables `browntls-crypto`'s `key-log` |
| `prefer-post-quantum` | yes | No effect since X25519MLKEM768 became the only default group; kept so that existing feature lists build |
| `zlib` | no | zlib certificate compression (RFC 8879), `miniz_oxide` |
| `brotli` | no | Brotli certificate compression (RFC 8879), `brotli`; enables `std` |
| `zstd` | no | Zstandard certificate compression (RFC 8879), `ruzstd` |
| `fuzzing` | no | Unstable entry points for the [fuzz targets](../fuzz/README.md); not a supported API |

An application sets these features on `browntls`, which has each of them
except `fuzzing` under the same name, and `tokio`, `ktls`, `coop` and `ocsp`
besides (see [Facade crate](#facade-crate-browntls)).

### Certificate compression (RFC 8879)

`browntls_core::compress` defines the `CertCompressor` and `CertDecompressor`
traits and, behind the `zlib`, `brotli` and `zstd` features, one built-in
pair per RFC 8879 algorithm (`compress::ZLIB`, `BROTLI`, `ZSTD`). Enabled
built-ins are the default compressor and decompressor lists of new client and
server configurations, in the order Brotli, zlib, Zstandard; without those
features the lists are empty and the extension is neither offered nor
accepted. Compression applies in both directions in TLS 1.3, DTLS 1.3,
and QUIC-TLS: a server
compresses its Certificate with its first compressor the ClientHello offered,
a client its own with the first one the CertificateRequest offered, and a
built-in compressor sends uncompressed a message that compression would not
make smaller (a `CertCompressor` of your own decides this itself). With
`std`, servers and clients cache compressed messages (`CompressionCache`,
`ServerConfig::cert_compression_cache`, `ClientConfig::cert_compression_cache`).

On receipt (`compress::receive_compressed_certificate`, used by both sides):

- an algorithm that was not offered is `illegal_parameter`;
- `uncompressed_length` must be non-zero and at most the configuration's
  `cert_decompression_limit`, itself capped at 65,535 bytes
  (`compress::MAX_DECOMPRESSED_CERTIFICATE_SIZE`, the same handshake body
  limit as for an uncompressed Certificate); the codec rejects a length above
  that cap with `decode_error`, anything else over a limit is
  `bad_certificate`, in both cases before any decompression;
- the output buffer is allocated once at the declared length and the
  decompressor must fill it exactly: shorter, longer, truncated or trailing
  input is `bad_certificate` (RFC 8879 §4), as is a decompressed message that
  is not a well-formed Certificate.

A `cert_decompression_limit` of zero turns reception off: the client does
not send the extension, the server leaves it out of its CertificateRequest,
and a compressed message is then an algorithm that was not offered.

The built-in decoders use memory besides that buffer, bounded by the expected
length and the format, never by what the stream declares:

| Algorithm | Working memory besides the output buffer | Refused before decoding |
|---|---|---|
| zlib | Fixed decoder state (about 11 KiB); the output buffer is the window | |
| Brotli | A window of at most the expected length rounded up to a power of two (the decoder's byte allocator refuses larger requests, so a stream announcing more fails without the allocation), context maps up to 16 KiB, prefix code tables (at most 256 per category) | Large-window streams |
| Zstandard | At most 128 KiB of retained history and bounded block scratch, including temporary growth during a rejected block | Skippable frames, a nonzero dictionary ID, and windows or blocks outside the limits |

With `zstd` enabled, `ClientConfig::cert_zstd_decompression_limits` and
`ServerConfig::cert_zstd_decompression_limits` govern the built-in decoder
independently of the expanded body limit. The defaults accept advertised
windows up to 8 MiB and cap decoder history at 128 KiB. For a large
advertised window the decoder uses at most 128 KiB when the longest
acceptable frame output fits in that history. The decoder handles up to
64 concatenated data frames and verifies any checksum. Each declared
content size and the aggregate expanded length must match exactly.

Callers can set stricter limits with `ZstdDecompressionLimits::new`, or
pass them to `ZSTD.decompress_with_limits` for direct use. Both configs flow
through the buffered, unbuffered, Tokio, DTLS and QUIC-TLS entry points.
Stream post-handshake client authentication uses the same receiving
policy. Linux kTLS inherits the authenticated connection after the userspace
handshake. Zstandard compression uses the single level implemented by
`ruzstd`.


## Primitive backends

Each primitive has a portable, constant-time implementation that is the
reference for testing, plus accelerated backends selected at run time.

| Family | x86-64 | aarch64 | riscv64 |
|---|---|---|---|
| SHA-1 (HMAC-SHA1 for TLS 1.2 `*_CBC_SHA` suites only, never signatures) | SHA-NI | FEAT_SHA1 | Zbb scalar |
| SHA-2 | SHA-NI (SHA-256), x86-64-v3 (SHA-256 and SHA-512; no SHA512 extension backend) | FEAT_SHA256, FEAT_SHA512 | Zvknha/Zvknhb, Zknh |
| SHA-3 / SHAKE | BMI1/BMI2 (one state); AVX2, AVX-512VL (four states) | portable (one state); NEON, FEAT_SHA3 (four states) | Zbb (one state); RVV, RVV + Zvkb (four states) |
| AES-GCM | AES-NI + PCLMULQDQ, VAES + VPCLMULQDQ (YMM, and ZMM with a fused CTR+GHASH loop) | FEAT_AES + FEAT_PMULL | Zvkned + Zvkg / Zvbc, Zkne + Zbc/Zbkc |
| AES decryption (CBC) | AES-NI, VAES (YMM) | FEAT_AES | Zvkned, Zknd |
| ChaCha20-Poly1305 | AVX2, AVX-512 | NEON | RVV |
| X25519 / Ed25519 | AVX-512 IFMA four-lane ladder and fixed-base comb (X25519 only), BMI2 + ADX field arithmetic (X25519 ladder only); Ed25519 portable | portable 64-bit | portable 64-bit (an RVV four-lane X25519 ladder exists for explicit selection only, unmeasured on hardware) |
| X448 / Ed448 | portable 64-bit (Karatsuba field multiplication, precomputed fixed-base comb) | portable 64-bit | portable 64-bit |
| P-256 / P-384 / P-521 | BMI2 + ADX field arithmetic (per-curve kernels; the same specialised reductions in portable code elsewhere) | portable 64-bit | portable 64-bit |
| brainpoolP256r1 / brainpoolP384r1 | portable 64-bit (generic CIOS Montgomery; no SIMD or BMI2/ADX backend) | portable 64-bit | portable 64-bit |
| RSA | BMI2 + ADX Montgomery kernel, AVX-512 IFMA exponentiation | portable 64-bit | portable 64-bit |
| FFDHE (RFC 7919) | RSA BMI2 + ADX Montgomery kernel | portable 64-bit | portable 64-bit |
| ML-KEM | AVX2 NTT and rejection sampling | NEON NTT and rejection sampling | RVV NTT and rejection sampling |
| ML-DSA (FIPS 204) | AVX-512 (preferred), AVX2 | NEON | RVV |
| SLH-DSA (FIPS 205) | the SHA-2 backends (one compression per `F`, `H`, `PRF`); SHAKE four-way | as SHA-2; SHAKE four-way | as SHA-2; SHAKE four-way |
| Composite ML-DSA (RFC 10073) | its components above (ML-DSA with RSA, ECDSA, Ed25519 or Ed448) | as the components | as the components |

ML-DSA (`browntls_crypto::mldsa`: ML-DSA-44, -65 and -87, key generation,
hedged and deterministic signing with a context string, verification and the
FIPS 204 key and signature encodings) runs its polynomial arithmetic (NTT
and inverse, pointwise products, reductions, the rounding and hint steps,
the `SampleInBall` swap and the `ExpandA` rejection filter) on the backend
`mldsa::Backend::detect` selects under the ML-DSA policy, bit for bit like
the portable code, and draws `ExpandA`, `ExpandS` and `ExpandMask` four
SHAKE instances at a time. AVX-512 is preferred over AVX2 where both run
([Performance](Performance.md#ml-dsa-backends)). Key
generation, signing and verification take part in load-aware routing. It
also reads and writes the
RFC 9881 key encodings: `VerifyingKey::{from_spki_der, to_spki_der}` for the
`SubjectPublicKeyInfo` (§4), and `SigningKey::{from_pkcs8_der,
to_pkcs8_der}` for the PKCS #8 `OneAsymmetricKey` (§6) in strict DER, with
the private key in the `seed`, `expandedKey` or `both` form (a `both` key
whose expanded key is not the one its seed derives, or a `publicKey` that
is not the key's, is refused; §8.2). Comparing a loaded key's
`SubjectPublicKeyInfo` with a certificate's associates the two
(`crates/browntls-core/tests/native_mldsa_keys.rs` does so for the RFC 9881
Appendix C keys and certificates). The `crypto_mldsa` fuzz target checks
these decoders and the primitive against the RustCrypto `ml-dsa` crate
([fuzz targets](../fuzz/README.md)). The native provider uses ML-DSA by
default for certificate and CRL signature verification (see
[ML-DSA certificate verification][ml-dsa-verification]) and for TLS 1.3
handshake signatures: verification with
`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13` and hedged signing with keys loaded
by `KEY_PROVIDER_WITH_ML_DSA` (see
[ML-DSA TLS 1.3 authentication][ml-dsa-tls13]). The classical
`KEY_PROVIDER` loads no ML-DSA private key, and the RustCrypto provider
does not use this module (it uses the RustCrypto `ml-dsa` crate). HashML-DSA is
not implemented. Its module documentation states which operations are constant
time, the stack use and the key sizes.

SLH-DSA (`browntls_crypto::slhdsa`, FIPS 205) covers the twelve parameter
sets (SHA2 and SHAKE, 128, 192 and 256 bits, small `s` and fast `f`): key
generation, pure SLH-DSA and HashSLH-DSA signing (hedged by default,
deterministic on request) and verification with a context string, and the
internal Algorithms 18 to 20 for known-answer tests. Keys carry their
`Algorithm` (parameter set and, for HashSLH-DSA, the pre-hash function), so
a key identified as pure is never used for HashSLH-DSA and the reverse (RFC
9909 §8). `Algorithm::hash_with` accepts every FIPS 205 pre-hash
function with every set, also those below the `8 n` bits of collision
resistance §10.2.2 asks for (the ACVP vectors use such pairs);
`PreHash::is_adequate_for` tells them apart, and the RFC 9909 pairs of
`Algorithm::hash` are all adequate. The RFC 9909 encodings use the same
API as ML-DSA: `VerifyingKey::{from_spki_der, to_spki_der}` (§5) and
`SigningKey::{from_pkcs8_der, to_pkcs8_der}` (§7) for the 24 OIDs, with
absent parameters; loading a private key recomputes `PK.root` and compares
it in constant time, which costs one top-layer tree (as much as key
generation). The tree code is generic over the hash family and takes the
parameter set at run time. The SHA2 sets precompute the chaining value of
the `PK.seed` block, so `F`, `H` and `PRF` cost one compression each on the
SHA-2 backends; the SHAKE sets run four independent calls at a time on the
four-way Keccak backends, with the one-call path kept and tested against it.
Nothing allocates (`sign_into` writes into a caller buffer; `sign` returns a
`Vec` with `alloc`). Tests: trimmed NIST ACVP vectors
(`crates/browntls-crypto/tests/data/acvp-slhdsa/`), the RFC 9909 Appendix C
key and certificate, and differential tests against the RustCrypto
`slh-dsa` crate in both directions; the `crypto_slhdsa` fuzz target checks
the primitive and the decoders against that crate
([fuzz targets](../fuzz/README.md)). No provider, `browntls-pki` or TLS
code uses SLH-DSA yet. The module documentation states the security notes
(the 2^64 signature limit, fault and side-channel attacks), the
constant-time and zeroisation scope, the stack use and timings.

Composite ML-DSA (`browntls_crypto::composite_mldsa`, RFC 10073, with the
`alloc` feature) implements the eighteen algorithms of RFC 10073 §6 (OIDs
1.3.6.1.5.5.7.6.37 to .54) on the crate's own components: pure ML-DSA with
the algorithm's label as context, and RSASSA-PSS or RSASSA-PKCS1-v1_5 (with
the modulus size and the PSS parameters of §6.1), ECDSA on P-256, P-384,
P-521, brainpoolP256r1 or brainpoolP384r1, Ed25519 or Ed448, both over the
message representative `Prefix || Label || len(ctx) || ctx || PH(M)`.
`Algorithm` carries the table (name, label, ML-DSA parameter set, pre-hash,
traditional component); `VerifyingKey` reads the raw composite key (§4.1)
and validates both components (an RSA modulus of exactly the named size,
an uncompressed point on the named curve, a canonical EdDSA key) and the
`SubjectPublicKeyInfo` with absent parameters (§5); `SigningKey` generates
fresh components (§3.1), reads and writes the raw private key (§4.2: the
ML-DSA seed, then `RSAPrivateKey`, an `ECPrivateKey` with `namedCurve`
and no public key, or the raw EdDSA key) and the PKCS #8
`OneAsymmetricKey`, and signs hedged (or, except with RSASSA-PSS,
deterministically). Verification accepts a signature only when both
components verify. Tests: all RFC 10073 Appendix E vectors
(`crates/browntls-crypto/tests/data/rfc10073/`: keys, both signatures,
re-encoding byte for byte, and the self-signed certificates), the
Appendix D message representatives, negative and label-binding tests, and
component-wise differential tests against RustCrypto `ml-dsa`, `p256`,
`p384`, `ecdsa` (brainpoolP256r1), `ed25519-dalek` and `ed448-goldilocks`
in both directions; the `crypto_composite_mldsa` fuzz target
([fuzz targets](../fuzz/README.md)) checks the API against those oracles
and a model of the encodings. No provider, `browntls-pki` or TLS code uses
it yet. The module documentation states the RFC 10073 §9 security notes
(no component key reuse, non-separability, no strong unforgeability), the
RSA exponent policy, the side-channel and zeroisation scope, and timings.

[certificate-policies]: #certificate-policies-rfc-5280-61-rfc-9618
[ml-dsa-verification]: #ml-dsa-certificate-verification-native-provider
[ml-dsa-tls13]: #ml-dsa-tls-13-authentication-default
[pq-verification]: #slh-dsa-and-composite-ml-dsa-certificate-verification-native-provider
[pq-verification-rc]: #slh-dsa-and-composite-ml-dsa-certificate-verification-rustcrypto-provider

The hybrid key-exchange groups (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024) combine the rows above. Four-lane X25519 ladders (the
four field elements of a ladder step in four lanes, three four-way
multiplications per step) are faster than BMI2 + ADX only with AVX-512
IFMA; the AVX2 and NEON versions (radix 2^25.5) measured 2.2 to 2.5 times
slower than the scalar ladders and are not provided, and P-256 and P-384
keep their scalar kernels on every architecture (see
[Performance](Performance.md#hybrid-key-exchange-groups)).

GHASH is also available on its own as `browntls_crypto::gcm::Ghash` (SP
800-38D section 6.4, keyed by the hash subkey `H`, the counterpart of the
RustCrypto `ghash` crate's `GHash`), in the way `chacha::Poly1305` exposes
Poly1305. It runs on the GHASH backends of the AES-GCM row, chosen when the
value is created (the one selected under the GHASH policy; differential tests
can name one, with the portable backend as the fallback), and does not take
part in load-aware routing. Input can be streamed, given as whole blocks or
zero-padded to a block boundary as GCM pads its additional data and
ciphertext; there is no length limit. The key material, the accumulator and a
buffered partial block are zeroised on drop. It is not a MAC by itself: its
values must be masked before release, as GCM does with `E_K(J0)`.

AES-CCM (TLS 1.3 `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256`) runs
on the AES backends of this table: counter mode uses each backend's
pipelined keystream, and CBC-MAC encrypts one block at a time.

AES-CBC without padding (`browntls_crypto::cbc`, for the TLS 1.2 CBC suites
with AES-128 and AES-256) also follows the AES backend selection and
acceleration policy. Encryption is serial and encrypts one block at a time;
decryption pipelines eight blocks per iteration (AES-NI, FEAT_AES), sixteen
(VAES, also on the AVX-512 tier) or `VLEN/32` (Zvkned). The portable inverse
cipher is bitsliced like the forward one. The scalar riscv64 tier decrypts
with Zknd when present and with the portable code on Zkne-only CPUs.

`browntls_crypto::tls_cbc` implements the TLS 1.2 CBC record transform
(RFC 5246 MAC-then-encrypt and RFC 7366 encrypt-then-MAC, with HMAC-SHA1,
HMAC-SHA256 or HMAC-SHA384) over a `CbcBlockCipher` trait.
`RecordKey::seal_prefixed` and `open_prefixed` run encrypt-then-MAC with a
caller-built MAC input in place of `seq_num || type || version`, for DTLS
1.2 records with a connection ID (RFC 9146 §5.2); they refuse
MAC-then-encrypt keys. For
MAC-then-encrypt, the padding check and the record MAC are constant time with
respect to the padding (the Lucky Thirteen countermeasure): the number of hash
compressions depends only on the record length.

`browntls_crypto::hpke` implements RFC 9180 Hybrid Public Key Encryption:
DHKEM over X25519, X448, P-256, P-384 and P-521, HKDF-SHA256/384/512, and
AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 or export-only. It composes the
crate's own primitives (and therefore their accelerated backends), adds no
`unsafe`, and stays allocation-free: `seal`/`open` returning vectors exist
only with `alloc`. NIST public keys must be uncompressed points on the
curve, X25519/X448 all-zero shared secrets are rejected, and a failed `open`
leaves the sequence number unchanged.

All four modes of RFC 9180 §5.1 are implemented, each with its own pair of
setup functions on `Suite`: base (`setup_sender`, `setup_recipient`), PSK
(`setup_sender_psk`, `setup_recipient_psk`), Auth (`setup_sender_auth`,
`setup_recipient_auth`) and AuthPSK (`setup_sender_auth_psk`,
`setup_recipient_auth_psk`). Encrypted Client Hello uses base mode only, and
so does the `key-log` feature's KEM-secret capture. The other three modes
are offered to applications as independent primitives (Phase 6 of the
[RFC features plan](RFC-Features-Delivery.md), where the maintainer chose
all three); no protocol inside browntls uses them. The contracts:

- A `Psk` borrows a key of at least 32 bytes and a non-empty identifier, so
  RFC 9180's `VerifyPSKInputs` holds by construction and the key is never
  copied out of the caller's buffer. The length is a floor, not an entropy
  check: §9.5 rules out passwords, since HKDF does not slow a dictionary
  attack.
- The authenticated modes use the DHKEM's `AuthEncap`/`AuthDecap` (§4.1):
  `DH(skE, pkR) || DH(skS, pkR)` over the KEM context `enc || pkRm || pkSm`,
  in a zeroised buffer. A sender key of another KEM is refused and an
  all-zero result of either exchange fails the setup. They authenticate the
  sender's key pair only; an identity belongs in `info` (§5.1.3). Holding
  the recipient's private key suffices to forge Auth-mode messages, and the
  PSK as well in AuthPSK mode (key-compromise impersonation, §9.1.1).
- A wrong PSK, sender key or mode is never reported at setup: the setup
  succeeds, the first `open` fails without advancing the sequence number,
  and exports differ.
- The proposed successor of RFC 9180, `draft-ietf-hpke-hpke-06`, specifies
  base and PSK only. It reserves the identifiers of Auth and AuthPSK for the
  RFC 9180 variants and states that it does not deprecate them, so browntls
  follows RFC 9180 for those two.

In `browntls-core` (and so the `browntls` facade), `crypto::hpke::HpkeModes`
extends the ECH-facing `Hpke` trait with `setup_sealer_with_mode` and
`setup_opener_with_mode`, which take an `HpkeSealMode` or `HpkeOpenMode`
(base, PSK with an `HpkePsk`, Auth with the sender's private or public key,
AuthPSK with both). `HpkeSealer` and `HpkeOpener` gain a provided `export`
(RFC 9180 §5.3) that fails unless the implementation overrides it, as the
native one does. `native::hpke::ALL_SUPPORTED_SUITES_WITH_MODES` lists the
45 suites of `ALL_SUPPORTED_SUITES`, in the same order, and then the 15
export-only suites that ECH cannot use. ECH keeps taking `&dyn Hpke` and
calls only the base-mode setups; a test opens a real ClientHelloOuter
payload with a base-mode recipient and checks that PSK, Auth and AuthPSK
recipients with the same server key cannot. The RustCrypto provider still
has no HPKE.

The tests are the RFC 9180 Appendix A vectors of all four modes for the
supported suites (32 per mode, X448 included; the CFRG file at commit
`5f503c56`), differential runs against the `hpke` crate in both directions
for every mode and every X25519 and NIST suite (the crate has no X448), and
mismatch, foreign-key and all-zero cases.

`browntls_crypto::nist::{p256, p384, p521}` expose, besides keys, ECDH and
ECDSA, the curves' arithmetic for other protocols, named after the RustCrypto
`primeorder` / `elliptic-curve` 0.14 types without implementing their
traits: `FieldElement` (integers modulo `p`), `Scalar` (integers modulo the
group order `n`), `AffinePoint` (with the identity as a flag and SEC 1
encoding to and from `Sec1Point`, the identity as `00`) and
`ProjectivePoint`, which convert to and from `PublicKey`. Values stay in the
Montgomery form of the curve code, always fully reduced; decoders reject
values at or above the modulus and points off the curve
(`Scalar::from_bytes_reduced` reduces up to twice the scalar length on
request). Arithmetic, inversion (safegcd), square roots (`p = 3 mod 4`),
comparisons, the group law (the complete RCB formulas, total on every
input), scalar multiplication (`mul`: signed fixed windows over a table
built by complete additions, so any point including the identity;
`mul_by_generator`: the comb table) and normalisation are constant time; an
`Option` or `Result` reveals only whether a value was zero, a root exists or
an encoding was canonical. SEC 1 decoding is variable time, for public
encodings, and `ProjectivePoint::mul_by_generator_and_mul_add_vartime` is
the verification's variable-time double multiplication, for public inputs.
Field and point operations run on the backend the curve's policy selects at
each call (BMI2/ADX or portable) and are not routed by `accel::load`;
scalar arithmetic is the portable Montgomery code on every backend.
`Scalar` is zeroised on drop; field elements, points and `Sec1Point`
encodings (which may encode a secret point) are `Copy` and implement
`Zeroize` for callers that hold secret ones; `Debug` prints none of their
values, encodings included (`Sec1Point::as_bytes` gives the bytes).

`browntls_crypto::brainpool::{bp256, bp384}` provide ECDSA and ECDH on
brainpoolP256r1 and brainpoolP384r1 (RFC 5639), the curves of the RFC 10073
composite ML-DSA algorithms `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` and
`id-MLDSA87-ECDSA-brainpoolP384r1-SHA512`, with the API of the NIST modules
(same names and signatures; the arithmetic types are not offered). They are
the NIST generic code instantiated with the Brainpool parameters: since
their `a` is not `-3`, the curve trait carries `a` and selects at compile
time the general-`a` complete formulas of Renes, Costello and Batina
(algorithms 1–3) and the Jacobian doubling `alpha = 3 X^2 + a Z^4`, so the
NIST curves run exactly the code they ran before. Field and scalar
multiplication is the generic CIOS Montgomery code (the Brainpool primes
have no special form), inversion is safegcd, fixed-base multiplication uses
committed width-4, interleave-4 comb tables, and signing, key generation,
public key derivation and ECDH are constant time as on the NIST curves;
verification and point decoding are variable time on public inputs. Every
curve module, NIST and Brainpool, writes RFC 5915 `ECPrivateKey`s with the
`namedCurve` parameter and either with the public key (`to_sec1_der`) or
without it (`to_sec1_der_without_public_key`, the RFC 10073 section 4 form).
The tests are the RFC 7027 and RFC 6932 key exchange vectors, the
Wycheproof ECDH and ECDSA (DER and P1363) files, byte-identical RFC 6979
signatures and encodings against the RustCrypto `bp256` / `bp384` crates,
a group-law test of the new formulas against an affine `num-bigint`
reference, and the `crypto_ecc` fuzz target. The curves have no TLS groups
or signature schemes (RFC 8734) and no load-aware routing.

The table states the design target; [Status](#status) records what has been
implemented and executed.

### Supported platforms

Operating systems, CI coverage, entropy sources and the Linux-only features are
listed in [Supported platforms](Platforms.md); this section covers processors.

- **x86-64**: x86-64-v3 (AVX2, BMI1/2, FMA, MOVBE and the rest of the level)
  is required: `browntls-crypto` and `browntls-pki` stop any hosted x86-64
  build without those target features with a `compile_error!`
  ([x86-64-v3 baseline](Platforms.md#x86-64-v3-baseline)); the repository's
  `.cargo/config.toml` sets `-C target-cpu=x86-64-v3`. Backends, the v3 ones
  included, are still selected after `CPUID`/`XGETBV` detection; AES-NI,
  PCLMULQDQ, SHA, SHA512, VAES, VPCLMULQDQ, ADX and AVX-512 are optional
  extensions. Soft-float targets without SSE2 (`x86_64-unknown-none`,
  `x86_64-unknown-uefi`) are exempt from the check.
- **aarch64**: Advanced SIMD (NEON) is assumed; the Cryptographic Extension
  features (AES, PMULL, SHA2, SHA3, SHA512) are detected through `std`, or
  taken from compile-time target features without `std`.
- **riscv64**: RVV 1.0 and the vector cryptography extensions (Zvkned,
  Zvknha/Zvknhb, Zvkg, Zvbc, Zvbb, Zvkb) plus scalar Zbb/Zbc/Zbkb/Zbkc/Zknh/
  Zkne/Zknd are detected with the Linux `riscv_hwprobe` system call. RVV
  intrinsics are not available on stable Rust, so vector code uses inline
  assembly with `.option arch` directives and is written to be correct for any
  VLEN from 128 to 1024 bits. Processors that implement only RVV 0.7.1
  (XTheadVector), such as the T-Head TH1520, report no vector support and use
  the scalar paths. Builds may assert extensions that a kernel or emulator does
  not report with `--cfg browntls_assume_riscv="<ext>"`.

`--cfg browntls_force_soft` disables every SIMD and hardware backend.

### Acceleration policy and status

Accelerated backends use one or both kinds of hardware support:

| Kind | Instructions |
|---|---|
| SIMD | AVX2, AVX-512, NEON, RVV vector units |
| Dedicated | AES-NI, PCLMULQDQ, SHA, Armv8 AES/PMULL/SHA2/SHA512/SHA3, RISC-V Zk\*/Zvk\*/Zbc/Zbkc, and scalar multi-precision or bit-manipulation extensions (BMI1/BMI2/ADX, Zbb) |

For example AES-NI and SHA-NI are dedicated, ChaCha20 AVX2 and the ML-KEM
NTTs are SIMD, and VAES, RISC-V Zvkned/Zvkg/Zvknh\* and the x86-64-v3 SHA-2
schedule (AVX2 with BMI2) use both.

At run time, `browntls_crypto::accel` (re-exported as
`browntls_core::crypto::native::accel`) holds a process-wide `Policy` per
algorithm family (SHA-1, SHA-256, SHA-512, Keccak, four-way Keccak, AES, GHASH,
ChaCha20, Poly1305, X25519, P-256, RSA, ML-KEM, P-384, P-521, ML-DSA) with
one level per kind:

| Level | Behaviour for that kind |
|---|---|
| `Preferred` (default) | Backends using it may be selected; the best available one wins |
| `Required` | The selected backend must use it; setting fails with `Unsupported` if no available backend qualifies |
| `None` | Backends using it are never selected |

`accel::set_policy`, `set_policy_all`, `set_kind`, `set_kind_all` and
`native::default_provider_with_acceleration` set levels; `accel::status_all`,
`accelerated` and `accelerated_by(kind)` report, per family, the policy, the
kinds the CPU offers, and the selected backend with the kinds it uses.
Keyed objects (AES-GCM, ML-KEM, ML-DSA and RSA private keys) keep the
backend chosen when they were created or loaded. Hardware feature checks
that guard `unsafe` code are independent of the policy.

### Load-aware backend routing

The policy's choice is static: one backend per family, the *primary*.
`accel::load` (off by default, `load::enable(Config)`; needs the `std`
feature for its clock and per-thread state) can move part of a family's
work to another backend while the primary runs slower than it usually does.
The premise is that a processor's hardware for one kind of instruction is a
fixed resource, so when other work is using it, calls that depend on it take
longer, and instructions of another kind may then be the faster way to the
same result.

Work is grouped in *streams*, one per homogeneous kind of work of a family
(for example the records of an AEAD), and each stream runs this loop:

| Phase | What happens |
|---|---|
| Steady | Everything runs on the primary. Some calls are timed (about one record of at least 4096 bytes in sixteen; every key exchange, encapsulation and signature operation), giving a short-term average cost and a baseline, the cost in normal operation. The baseline follows slow drift (weight 1/1024 upwards, 1/256 downwards) but not a run of slow calls |
| Probing | The short-term cost exceeded the baseline by `threshold_percent` (default 25, at least 20) and five of the last eight timed calls were each that slow. One call in eight goes to the next permitted backend in preference order, until at least four of them and sixteen calls of the primary were timed |
| Shifting | The probed backend measured at least 5% cheaper than the congested primary. Every eight timed calls of the primary its share grows by 1/16 of the work while that holds (up to `max_shift_percent`, default 90), or shrinks by as much when the primary has recovered to within half the threshold of its baseline or the alternate is the slower one |

When no alternate is cheaper, the present cost is accepted as the baseline
(at most doubling it per episode). An episode that moved nothing, or that
ended with nothing left on the alternate while the primary was still slow,
is followed by a pause of 256 timed calls of the primary, doubled for each
such episode up to 65536; a doubling is forgotten after 4096 uneventful
timed calls. A probe or a shift that ends because the primary recovered is
followed by a quarter of that pause. `load::status_all` reports, per
stream, the phase, both backends, the shifted share and the costs;
`load::set_fixed` pins a share by hand for experiments.

Which calls are timed, probed or shifted is decided by a per-thread call
counter mixed (SplitMix64) with a per-thread random key, using separate bits
for the three choices. No state is shared between threads on that path, and
a peer cannot tell in advance where a call will run.

Properties this design keeps:

- Every backend of a family computes the same function bit for bit (the
  differential tests compare each with the portable one), so routing never
  changes an output, a negotiated parameter or a record on the wire.
- Alternates are the backends the family's `Policy` permits and the CPU can
  run, so `Acceleration::None` and `Required` bind shifted work too.
  `Config::portable` says whether the portable backend is one of them.
- Decisions use call counters, input lengths and measured durations, never
  secret values. The durations are those of code written to run in constant
  time; if a backend's time did depend on a secret, routing could make that
  dependence visible in which backend runs later, so it adds no leak of its
  own but relies on the backends as much as their direct use does.
- An alternate takes work only while its timed calls are cheaper than the
  primary's. Load that slows every backend alike moves little: it costs a
  few probes per alternate and then the growing pause. In simulations of
  such load (steady, random and periodic bursts) under 1% of the calls ran
  on an alternate, and the time lost stayed under 1% even with an
  alternate three times slower.
- A keyed object is routed only while the policy still selects the backend
  it was created for, and one created with explicit backends never is.
- An ML-KEM key, an ML-DSA key and an RSA private key hold nothing that
  depends on the backend their arithmetic runs on (the ML-KEM and ML-DSA
  backends each share one representation of the key polynomials; an RSA
  key's Montgomery constants are the same for every multiplication
  kernel), so a routed call uses the
  key as it is: nothing is added to a key, and it does not matter when the
  key was created. An RSA signature moves only to a backend below the
  key's own; the AVX-512 IFMA backend's per-key constants are used by that
  backend alone.
- A keyed object whose key is expanded per backend (an AES-GCM key) is
  routable only if it was created while routing was enabled. It then keeps
  a copy of the AES key in a small allocation and expands it for the
  alternates when one of its records is first routed to one; until then it
  costs nothing else, and a key created earlier or with explicit backends
  never enters the routing code. Each alternate AES backend runs with the
  GHASH backend of its own instruction class (VAES with VPCLMULQDQ of the
  same width, AES-NI with PCLMULQDQ, and so on), so a moved record leaves
  the primary's instructions for both halves of the work; where the GHASH
  policy forbids that backend or the CPU lacks it, the next permitted one
  in GHASH preference order is used, and without one that AES backend is
  not an alternate. On x86-64 an expanded AES-GCM key takes 1664 bytes,
  which is the size of the key types with or without routing; each
  alternate of an expanded key adds as much on the heap (4992 bytes per key
  for the three alternates of AVX-512 VAES). The alternates are listed once,
  under the configuration and policies of that moment, and their storage is
  sized for that list before any key is expanded into it, so it is never
  moved while it holds key material. The key copy and the whole of the
  alternates' storage are zeroised on drop.

Limits:

- Costs are wall-clock times. A slowdown that hits every backend alike (too
  few cores, a descheduled virtual machine) is probed and then accepted as
  the baseline. Pauses are counted in timed calls, so a stream with little
  traffic pauses for long.
- The baseline settles somewhat below the mean of a jittery cost. Very
  noisy timings, or timed calls that alternate between two cost levels,
  cause fruitless episodes and long pauses; an alternate that is nearly as
  slow as the congested primary is given up when timings are noisy.
- Someone able to slow the primary's calls but not the alternate's moves
  work to the alternate, which may be slower than an undisturbed primary
  (by at most the factor of the slowdown). Contention for the primary's
  instructions does exactly that, which is the case routing exists for;
  doing it call by call would need the schedule, which is keyed with a
  non-cryptographic mixing function.
- Records shorter than 4096 bytes are too short to time and always run on
  the primary, unless a share was fixed by hand. A record whose additional
  data exceeds 1/64 of its length is routed but not timed.
- A key exchange or signature stream is meant to hold calls of one cost.
  Calls that do not fit are left out of the measurements and still routed:
  - a rejected signature and a ciphertext of the wrong length (a peer
    chooses how many of those it sends);
  - an ECDSA signature with another hash than the curve's TLS hash, whose
    RFC 6979 nonce derivation costs differently (P-256 with SHA-512
    measured 28% above P-256 with SHA-256 on one machine);
  - an ECDSA verification that did less work than random inputs cause.
    Verification runs in variable time on public values, and whoever
    supplies both the key and the signature can make it cost a tenth
    (measured on P-256), which would drag the stream's baseline down.
    Verifications that pass this check vary by under a tenth.

  When such calls land on a probe they yield no sample, so a stream of them
  can keep a probe from completing. What remains varies within the
  threshold but is partly in other hands: an ML-KEM public key chosen for
  it raises the cost of encapsulating to it by up to 10%, and an RSA key's
  public exponent changes its signing cost by 4% (3 against 65537) to 17%
  (the largest accepted), through the two public-exponent exponentiations
  of blinding and the fault check.
- Only the polynomial arithmetic of an ML-KEM or ML-DSA operation moves;
  its Keccak permutations follow their own policies and are not routed.
- The cost per byte depends somewhat on the record length (about 10%
  between 4096 and 16384 bytes for ChaCha20-Poly1305 on one machine), which
  is why the threshold cannot be set below 20%.
- The controller's constants were chosen by reasoning and simulation (the
  `accel::load` unit tests drive the state machine with synthetic costs,
  including the fixed-capacity model of the premise with jitter of up to
  20%, where it stays within a few percent of the best fixed split for
  alternates that help by a fifth or more); they were not tuned on
  contended hardware.
- `load::status` exposes average durations of recent calls, including
  secret-key operations; it is diagnostic data for the operator.

Routed so far: ChaCha20-Poly1305 records (ChaCha20 backends), AES-GCM
records (AES backends, each with its GHASH companion; one stream per key
size, since 256-bit keys cost more per byte), the X25519 ladder, P-256,
P-384 and P-521 (four streams per curve: public key derivation, ECDH, ECDSA
signing and accepted ECDSA verifications), ML-KEM (nine streams: key
generation, encapsulation and decapsulation of each parameter set), ML-DSA
(nine streams: key generation with the expanded-key check, signing and
accepted verifications of each parameter set; signing costs are per
iteration of the rejection loop, unit `iteration`) and RSA
signatures, that is the private-key operation with its blinding and fault
check, of 2048-, 3072- and 4096-bit keys (one stream per size; keys of
other sizes are not routed). That includes their uses by the native TLS
provider once an application calls `load::enable`; for AES-GCM that means
keys created after the call. AES-CCM, AES-CBC, the AES block types, RSA
verification, FFDHE, X448, Ed25519, Ed448, the hash functions and the
public NIST arithmetic types (`FieldElement`, `Scalar`, `AffinePoint`,
`ProjectivePoint`) are not routed.

#### Kernel TLS at the head of the order

Linux kernel TLS is another place where the records of a connection can be
protected, but it takes whole connections and does not give them back, so it
cannot be one more backend of a record stream. `accel::load::kernel` puts it
in front of the backends instead, for the record work the kernel can take
(AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 records), and the choice is
made once per connection, when it is ready to be handed over:

| Kernel TLS | `accel::load` | Where a new connection's records are protected (`kernel::place`) |
|---|---|---|
| not active | either | In userspace, by the family's backends, routed between them record by record as above |
| active | disabled | By the kernel |
| active | enabled | By the kernel, unless the stream of that record work keeps the connection in userspace (below), where the backends take it as above |

So while kernel TLS is active the order is kernel TLS, then the family's
backends in their preference order (for AES-GCM those with dedicated AES
instructions, widest first; for ChaCha20-Poly1305 the SIMD backends; the
portable code last; a unit test pins that no backend with SIMD alone comes
before one with dedicated instructions in these families). While it is not
active, nothing differs from the order above. A driver activates it once it
knows that the running kernel takes connections
(`browntls_ktls::routing::activate`, which asks the kernel to attach the
`tls` upper layer protocol to a loopback socket).

With routing enabled, each of the three kinds of record work has one more
stream, with two channels, the kernel (the primary) and userspace (its one
alternate), run by the controller described above. Two things differ because
a connection is placed as a whole and stays where it was put:

- While the kernel is probed, the first 64 new connections all stay in
  userspace until four of its writes were timed, then one in eight. A probe
  that waited for one placement in eight would often run out first (it is
  given up after 64 timed writes of the primary), since connections can be
  rare next to writes.
- Placements end what samples do not. A probe is given up after 4096 new
  connections, whatever was timed by then, and a shift ends after 4096 new
  connections without a timed write of the kernel's (the baseline stays,
  so congestion is looked for again after the pause). The connections kept
  in userspace may make no write long enough to time, and so may the
  kernel's once those it had are done; without these bounds such a process
  would keep its new connections in userspace for good. A process with
  many connections and few long writes is in effect not routed by load:
  its connections go to the kernel.
- A shifted share is a share of the new connections. Connections the kernel
  has stay with it, and those in userspace stay there, so a shift acts as
  fast as connections come and go.

The crypto crate does not see the socket, so the driver reports the costs
(`kernel::sample`, `Sample::done`): for one write in sixteen of at least
4096 bytes (every such write of a userspace connection while the kernel is
probed, until four were timed), the bytes of application data the socket
accepted and what that took. Both places are measured alike, from the plaintext
to the bytes TCP has taken: for the kernel that is the `send` that encrypts
(`Engine::write`, so `KtlsStream` and `AsyncKtlsStream` however they were
made), for userspace the encryption by a backend and the `send`
(`UserspaceStream`, `AsyncUserspaceStream`). `browntls-ktls` measures
processor time of the calling thread (`clock_gettime` with
`CLOCK_THREAD_CPUTIME_ID`), so that waiting for the peer or for room in the
socket counts for neither place. `kernel::status` and `status_all` report
the streams in the form of the backends' reports (primary `kernel TLS`,
alternate `userspace`, costs per byte written) and `kernel::set_fixed` pins
the share of new connections kept in userspace; the backends' own reports
(`load::status_all`, `lanes`) are unchanged.

`browntls_ktls::routing::RoutedStream::new` follows the placement for a
buffered connection: it completes the handshake, asks `kernel::place` for
the negotiated suite's record work, and returns the connection as a
`KtlsStream` or, in userspace, as a `UserspaceStream` (a
`browntls_core::Stream` that reports its writes). A connection that was placed
with the kernel and that the kernel cannot take (no `tls` module, a suite
or a configuration without a kernel form, a cipher the running kernel
lacks) stays in userspace with the refusal recorded, and the application
data a refused handover had taken is read first; I/O failures and
`WouldBlock` are returned as `KtlsStream::new` returns them. A kernel
with the `tls` module can still lack a cipher (built without it, or
restricted to approved algorithms), and it says so only when it is given
keys, after the connection's secrets were extracted. So the kernel is
asked once per cipher and protocol version, with keys of zeros on a
loopback socket that carries no data, before the first such connection is
handed over. `AsyncRoutedStream::from_client` and `from_server` do the
same for `browntls-tokio` streams (`from_unbuffered_client` and
`from_unbuffered_server` for those over unbuffered connections, which
`AsyncKtlsStream::from_unbuffered_client` and `from_unbuffered_server`
hand over), whose handshake is done before they are placed, except for a
stream returned early for 0-RTT data: a server has its suite by then and is
placed by it, and a client, which has none yet, follows the order alone.
Such a client may end with any suite it offered, so the kernel is asked
about its cipher only once the handover has completed the handshake,
before the keys are given; a refusal then leaves the stream in userspace
with what the handover took, as a refused handover does.
An `AsyncUserspaceStream` times a write one poll
at a time, and not before the handshake is complete. A suite whose records
have no stream (TLS 1.3 AES-128-CCM) follows the order alone.

`RoutedUnbuffered::new` does the same for a connection of the unbuffered
API and the buffers of its driver (`UnbufferedParts`). It completes the
handshake first, reading record by record as the handover's drain does, so
that the connection is placed by its negotiated suite and a kernel
handover can follow. The application drives such a connection itself, so
in userspace there is no stream to return: the connection, its socket and
the parts go back to the driver (`UnbufferedUserspace`), untouched after
the handshake when the routing kept the connection there and as the drain
left them after a kernel refusal. What the drain does not clear (a server
waiting for a client's answer to a post-handshake CertificateRequest)
keeps the connection in userspace without a wait, as for a buffered
connection. `AsyncRoutedStream` does not wait for revocation evidence
either (that answer, or a status query), although the Tokio handover it
would call waits for it. The routing cannot time the driver's writes on
its own; the driver does, with a `WriteMeter` made from the connection
once its handshake is complete (`WriteMeter::start` before the
encryption, `WriteTiming::done` once the socket took the records).

Limits, beyond those of the routing as a whole:

- Only new connections move. A process with a few long-lived connections
  is never rebalanced.
- Userspace is measured by the connections that are there: those kept back
  to measure it and those the kernel refused (an unbuffered one only if
  its driver uses the `WriteMeter`). If none of them makes a write long
  enough to time while the kernel is probed, the probe ends without a
  comparison and the kernel's present cost is accepted as its
  baseline.
- Only writes are timed; a connection is placed for both directions by what
  sending costs.
- The costs include the kernel's network stack for both places. Load on it
  slows both alike, which the controller probes and then accepts.
- Processor time of the calling thread does not include encryption that the
  kernel hands to another context (asynchronous crypto drivers, a network
  device that encrypts); such a kernel measures cheap and keeps its
  connections, which is the intended outcome but not a measured one.
- What only the kernel can do (`sendfile` without a copy to userspace) is
  no part of a cost per byte written. An application that depends on it
  hands its connections over with `KtlsStream::new` and does not ask the
  routing.
- 0-RTT data that a server accepted and had not read when it asked the
  routing is delivered differently by place on the synchronous path: with
  the kernel it is the first data the stream returns, not told from the
  rest (as with `KtlsStream::new`), in userspace it stays in the
  connection's `early_data()`. Such a server reads it before it asks. The
  Tokio streams report how much of what they return first is 0-RTT data
  (`early_data_len`).
- A kernel refusal that comes after the handover took application data out
  of the connection (a peer's `record_size_limit` on a kernel before 6.19)
  is covered by unit tests of the streams' reads only; no test provokes it
  through a kernel.
- A userspace write that found no room in a non-blocking socket (a
  `UserspaceStream` on such a socket, a poll of an `AsyncUserspaceStream`)
  encrypts without sending all of it and is reported cheaper than it is;
  the time between two polls is not counted.
- The placement was exercised with synthetic costs
  (`crates/browntls-crypto/tests/accel_load_kernel.rs`) and with fixed
  shares on real sockets (`crates/browntls-ktls/tests/routing.rs`,
  `tests/tokio_routing.rs`); no test drives the automatic controller
  through real timings, and whether a shift away from the kernel ever pays
  on real hardware is not measured.

Where a connection's records are protected changes no byte on the wire.
The placement is a function of call counters, lengths of writes and
measured durations; the kernel holds the traffic keys of the connections
placed with it, as with any kernel TLS handover.

### Operating-system interface

On Linux x86-64, aarch64 and riscv64, `browntls-crypto` issues `getrandom(2)`
and `riscv_hwprobe(2)` without libc through a single naked, C-variadic
`syscall(nr, ...)` trampoline (stable since Rust 1.99). The other Unix and
Windows targets (macOS, Windows, the BSDs, Linux on other architectures)
obtain entropy from the `getrandom` crate, a dependency of `browntls-crypto`
on exactly those targets; bare-metal and WebAssembly builds can opt in to it
with the `getrandom` feature and a backend of their own (see
[Supported platforms](Platforms.md#operating-system-entropy)).

## Toolchain and dependency policy

- Rust 1.101.0 is pinned in `rust-toolchain.toml` and is the MSRV
  (`rust-version`). Toolchain upgrades are explicit changes.
- `Cargo.lock` is committed and CI builds with `--locked`.
- Runtime dependencies: none for `browntls-pki`; `getrandom` (on Unix and
  Windows targets other than Linux x86-64, aarch64 and riscv64, or with the
  `getrandom` feature) for `browntls-crypto`; `log`
  (optional), the RustCrypto crates (only with `rustcrypto`) and the
  pure-Rust compression crates `miniz_oxide`, `brotli` and `ruzstd` (only
  with `zlib`, `brotli`, `zstd`) for `browntls-core`; `tokio` (I/O traits,
  plus `rt` with the default `coop` feature and `time` with `ocsp`) for
  `browntls-tokio`; `libc` (Linux only) for `browntls-ktls`, plus
  `tokio` with `net` (adding `mio` and `socket2`) and `browntls-tokio` with
  its `tokio` feature; none of its own for `browntls`, whose dependencies
  are the three crates it re-exports. Independent implementations (RustCrypto,
  rustls with ring, tokio-rustls, rcgen) are dev-dependencies used as test
  oracles.
- `deny.toml` defines advisory, license, ban and source policy, enforced with
  a checksum-pinned cargo-deny in CI.

## Testing strategy

| Layer | Evidence |
|---|---|
| Primitives | RFC/NIST known-answer tests, Wycheproof vectors, differential tests against RustCrypto, and every available backend compared with the portable one |
| Platforms | Native Clippy and workspace tests on GitHub-hosted Windows Server 2025 (x86-64), Windows 11 arm64 and macOS 27 arm64 (Xcode 27) runners ([Supported platforms](Platforms.md)); native x86-64 (x86-64-v3 and portable-only builds) and aarch64 (dispatch and portable-only builds) on GitHub-hosted Ubuntu 26.04 runners (the Arm runner implements every Armv8 extension the backends use) and riscv64 tests cross-built on Ubuntu 24.04 x86-64 and run on the RISE runner, plus QEMU user-mode profiles for the x86-64 SHA-NI/VAES tier and every RISC-V tier (static musl binaries, since the Ubuntu 26.04 riscv64 glibc requires RVA23) (scalar, Zk, RVV with VLEN 128 with and without vector crypto, and VLEN 256 and 1024 with vector crypto); the x86-64 and aarch64 musl targets natively in Alpine Linux containers (Clippy, workspace tests, crate packages) and riscv64 musl tests cross-built in Alpine on x86-64 and run in Alpine on the RISE runner ([Supported platforms](Platforms.md#linux-musl)) |
| PKI | Run-time generated certificate chains, curated public test certificates, malformed-input robustness |
| TLS | Codec round trips and rejection tests, in-memory handshakes across suites, groups, signature schemes and versions (Encrypted Client Hello: accepted, after a HelloRetryRequest, with resumption, rejected with retry configurations, GREASE, and tampered second ClientHellos, `crates/browntls-core/tests/ech_native.rs`), DTLS 1.3 handshakes between browntls endpoints over a simulated lossy, reordering and corrupting network (`crates/browntls-core/tests/cases/dtls.rs` and the Docker wolfSSL peer), interoperability with rustls in both directions (TLS and QUIC-TLS; asynchronous streams against tokio-rustls over loopback TCP, `crates/browntls-tokio/tests/interop.rs`), RFC 9001 Appendix A packet protection vectors, and with the OpenSSL 3 command-line tool over loopback TCP in both directions, with and without client authentication, plus `s_client` answering post-handshake authentication and following a stateless HelloRetryRequest onto a fresh connection, and, with OpenSSL 3.5 or later, ML-DSA authentication and SLH-DSA keys, signatures, certificates and SLH-DSA-issued chains (`crates/browntls-core/tests/openssl_interop.rs`, required in the native x86-64 and aarch64 CI jobs) |
| Entropy | Millions of samples per public generator (OS entropy and both providers' `secure_random`, every key-generation function, HPKE, key-exchange groups, ticket keys and nonces, and full TLS 1.3 and 1.2 handshakes for randoms, session IDs, key shares and traffic secrets), each checked for duplicates, bit and byte bias with per-byte min-entropy and Shannon floors, window collision entropy, repeated blocks and serial correlation at a 10^-9 false-alarm level, on x86-64, and at smoke size on aarch64 and riscv64 ([`crates/browntls-entropy/`](../crates/browntls-entropy/README.md)); detects visible low entropy only, not a well-hashed small seed |
| Fuzzing | cargo-fuzz targets for the message codecs, deframer, certificate decompression, PKI parsers and path validation, both connection state machines, and API-sequence targets grouped by topic that together reach every public function of `browntls-crypto`, `browntls-pki`, `browntls-core` and `browntls-tokio` (`browntls-ktls` is not fuzzed; `browntls` defines no function of its own) ([`fuzz/`](../fuzz/README.md)); CI runs generated seeds on the stable toolchain, checks public API coverage, and fuzzes the targets as a GitHub Actions matrix on one x86-64 runner on pull requests and weekly |
| Facade | `browntls` adds paths and features, no behaviour: a handshake through each of its three paths (the root, `browntls::tokio`, and `browntls::ktls` against the running kernel), probes that the forwarded features reach the crates behind it, the feature sets an application picks in their own CI job, and a manifest check of the feature tables (`crates/browntls/tests/`, `tests/scripts/check_facade_features.py`; see [Facade crate](#facade-tests)) |
| End-to-end | Release builds of the `browntls-e2e` client and server (built on the `browntls` facade alone) in containers on a Docker network against OpenSSL 3.5 (Alpine and Ubuntu 26.04, the latter not on native riscv64), OpenSSL 3.0 (Ubuntu 24.04), GnuTLS 3.8, Go `crypto/tls` (Encrypted Client Hello and QUIC-TLS scenarios only; QUIC-TLS over a test transport on TCP) and browntls itself, for x86-64-v3, aarch64, native riscv64 and riscv64 with vector crypto under QEMU: TLS 1.3 and 1.2 suites and groups including X25519MLKEM768, HelloRetryRequest, client authentication, resumption, Encrypt-then-MAC required by default (`tests/e2e/`, [Docker end-to-end tests](../tests/e2e/README.md)) |

Test certificates and keys are generated at run time; no private keys are
committed. Successful CI is evidence for the tested configurations only and
is not a security assessment.

The [RFC hardening integration report](RFC-Hardening-Integration.md) maps
the Phase 0–5 requirements to public APIs, the tested provider and feature
configurations, and native Linux peer and Service runs.

## Status

The first implementation milestone establishes the crates, the provider mount
point, primitive backends and the TLS state machines. Measured throughput
against OpenSSL is recorded in [Performance](Performance.md). Coverage, gaps and
deferred features are listed in the [roadmap](Roadmap.md).
