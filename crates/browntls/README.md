# browntls

The crate applications depend on: the TLS 1.2 and TLS 1.3 library of the
[browntls](https://github.com/OxiBelt/browntls) project, with its
asynchronous Tokio streams and its Linux kernel TLS offload behind features.

> **Status.** browntls is in initial development and has not been
> independently reviewed or audited. Before 1.0.0 a minor release (0.x) may
> change the API, and only the latest release gets fixes (see the
> [support policy](../../SECURITY.md#supported-versions)).

The library has no code of its own. Its root is
`browntls-core` (the protocol, DTLS 1.3 in `browntls::dtls` as a low-level
datagram API and blocking `UdpClient` and `UdpServer` over
`std::net::UdpSocket`, the crypto provider mount point and the built-in
providers), and two features add the project's other library crates as
modules:

| Feature | Module | Crate |
|---|---|---|
| (always) | the crate root | `browntls-core` |
| `tokio` | `browntls::tokio` | [`browntls-tokio`](../browntls-tokio/README.md): `TlsConnector`, `TlsAcceptor` and their streams |
| `ktls` | `browntls::ktls` | [`browntls-ktls`](../browntls-ktls/README.md): `KtlsStream`, and `AsyncKtlsStream` together with `tokio` |

```toml
[dependencies]
browntls = { version = "0.3", features = ["tokio", "ktls"] }
# The runtime stays the application's own dependency.
tokio = { version = "1.53", features = ["rt-multi-thread", "macros", "net", "io-util"] }
```

On x86-64 the crates require x86-64-v3 (AVX2, BMI1/2, FMA, MOVBE and the
rest of the level) and stop the build with an error without it. Set the
level in the application's `.cargo/config.toml` (or with
`RUSTFLAGS='-C target-cpu=x86-64-v3'`):

```toml
[target.'cfg(all(target_arch = "x86_64", target_feature = "sse2"))']
rustflags = ["-C", "target-cpu=x86-64-v3"]
```

(`target_feature = "sse2"` leaves soft-float targets such as
`x86_64-unknown-none` alone, which browntls exempts.)

The items are the ones those crates define, not copies:
`browntls::ClientConfig` and `browntls_core::ClientConfig` are one type, so a
library written against `browntls-core` or `browntls-tokio` works with an
application that depends on `browntls`.

## TLS 1.3 only

RFC 9852 requires a new protocol that uses TLS to make TLS 1.3 its default.
The browntls defaults are TLS 1.3 alone (DTLS 1.3 alone for DTLS), the
three TLS 1.3 AEAD suites (`TLS_AES_256_GCM_SHA384`,
`TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) and the
X25519MLKEM768 key exchange group alone (RFC 10024), with or without client
certificates. `ClientConfig::builder()` already gives that policy; an
application can also list the version itself, so that its policy does not
depend on a library default:

```rust,no_run
use browntls::pki_types::{CertificateDer, PrivateKeyDer};
use browntls::{ClientConfig, RootCertStore, ServerConfig, version};

# fn configure(
#     roots: RootCertStore,
#     chain: Vec<CertificateDer<'static>>,
#     key: PrivateKeyDer<'static>,
# ) -> Result<(ClientConfig, ServerConfig), browntls::Error> {
let client = ClientConfig::builder_with_protocol_versions(&[&version::TLS13])
    .with_root_certificates(roots)
    .with_no_client_auth();
let server = ServerConfig::builder_with_protocol_versions(&[&version::TLS13])
    .with_no_client_auth()
    .with_single_cert(chain, key)?;
# Ok((client, server))
# }
```

`ClientConfig::builder_tls13_only()`, `ServerConfig::builder_tls13_only()`
and `with_tls13_only()` after `builder_with_provider(..)` are the same list
under a name, and `config.supports_version(ProtocolVersion::TLSv1_2)` tells
whether a configuration built elsewhere still enables TLS 1.2.

A handshake with a peer that has TLS 1.2 alone then fails, and nothing
falls back: a browntls server answers with a `protocol_version` alert, and
a client reports the alert of the server that refused it. After a
handshake, `protocol_version()` on the connection is
`Some(ProtocolVersion::TLSv1_3)`. The list is the policy: turning the
`tls12` feature off is not, because another dependency can turn it on
again through Cargo feature unification. The same configurations serve the
Tokio streams and the handshake before a kTLS handoff. See
[Protocol version policy][version-policy] for what a TLS 1.3-only hello
holds, the errors of each refusal, and how to enable TLS 1.2.

A peer without X25519MLKEM768 shares no group with the defaults. To reach
one, and for TLS 1.2, opt in on the provider:

```rust,no_run
use browntls::crypto::native;
use browntls::{ALL_VERSIONS, ClientConfig, RootCertStore};

# fn configure(roots: RootCertStore) -> Result<ClientConfig, browntls::Error> {
let mut provider = native::default_provider();
// X25519MLKEM768 first, then X25519, P-256, P-384 and the optional groups.
provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
// Every certificate suite, the TLS 1.2 ones included.
provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
let client = ClientConfig::builder_with_provider(provider.into())
    .with_protocol_versions(ALL_VERSIONS)?
    .with_root_certificates(roots)
    .with_no_client_auth();
# Ok(client)
# }
```

[version-policy]: ../../docs/Architecture.md#protocol-version-policy-rfc-9852-rfc-9851

## Key logging

Configurations discard key-log events by default. For test traffic, enable
the non-default `key-log` feature and install a sink. Omit `key-log` from the
resolved Cargo feature graph in production. Another dependency can enable it
through Cargo feature unification.

On Linux, `KeyLogFile::try_from_path` opens an explicit path. The directory
must already exist and prevent writes by other users. `KeyLogFile::new()`
is the best-effort constructor that reads `SSLKEYLOGFILE`. Custom `KeyLog`
implementations also work on other platforms and with `alloc` alone.

```rust,no_run
use std::sync::Arc;

use browntls::{ClientConfig, KeyLogFile};

# fn configure(mut config: ClientConfig) -> std::io::Result<ClientConfig> {
// Use an existing private directory controlled by your diagnostic program.
config.key_log = Arc::new(KeyLogFile::try_from_path("private/session.keys")?);
# Ok(config)
# }
```

The same configuration applies to core and Tokio TLS, QUIC-TLS, DTLS, and
the userspace handshake before kTLS handoff. Treat the diagnostic file as
secret material. Access can compromise both old and active connections.

A connection that uses Encrypted Client Hello also logs `ECH_SECRET` and
`ECH_CONFIG` (RFC 9850 §2.3), which let a reader of a capture decrypt the
inner ClientHello and so see the server name that ECH hides. A client logs
them for an offer and a shared-mode server for an offer it accepts;
`ECH_SECRET` comes only from the built-in HPKE suites. The client-facing
server of split mode has no configuration to take a sink from: it logs only
after `ech::split::ClientFacing::with_key_log`, and the back-end server
never logs them. See
[Architecture](../../docs/Architecture.md#ech-records-rfc-9850-23).

## HTTPS and SVCB service binding

browntls does no DNS lookups. An application that already resolves HTTPS
or SVCB records (RFC 9460) under its own DNS policy hands each complete,
validated RRset to a `svcb::Resolution`, which answers with the next
AliasMode question or a plan of prepared connection attempts. Every
attempt authenticates the original origin, whatever name the DNS points
at:

```rust,no_run
use std::sync::Arc;

use browntls::ClientConfig;
use browntls::pki_types::DnsName;
use browntls::svcb::{DnsWireName, Lookup, Policy, Progress, Query, Resolution, Transport};

# fn plan(
#     config: Arc<ClientConfig>,
#     resolve: impl Fn(&[u8]) -> Vec<Vec<u8>>,
# ) -> Result<(), Box<dyn std::error::Error>> {
// A real policy refuses names, ports and transports the application must
// not reach.
let allow = |_name: DnsWireName<'_>, _port: u16, _transport: Transport| true;
let mut policy = Policy::new(&allow);
// RFC 9460 §3: HTTPS clients fall back to the origin when discovery
// fails. `Policy::new` alone fails closed.
policy.allow_fallback = true;
let origin = DnsName::try_from("example.com".to_owned())?;
let mut resolution = Resolution::https(config, origin, 443, None, policy)?;
let plan = loop {
    let question = resolution.query().expect("a question is outstanding");
    let (name, record_type) = (question.name.as_wire().to_vec(), question.record_type);
    // Resolve and validate under the application's DNS policy.
    let rdata = resolve(&name);
    let records: Vec<&[u8]> = rdata.iter().map(Vec::as_slice).collect();
    let name = DnsWireName::from_wire(&name)?;
    let query = Query { name, record_type };
    // `owner` is the RRset's canonical owner after CNAME traversal (the
    // question's name here); answer `Lookup::NoData` or a failure variant
    // when there is no RRset.
    let answer = Lookup::Answer { owner: name, records: &records };
    match resolution.advance(query, answer)? {
        Progress::LookupAlias => continue,
        Progress::Complete(plan) => break plan,
    }
};
// Stop at the first connection that completes. Move on only after a
// connectivity failure, never after a TLS authentication or ECH error.
let attempts = plan.alternatives.iter().chain(&plan.alias_addresses);
for attempt in attempts.chain(&plan.authority) {
    // This client speaks TCP only; QUIC and DTLS attempts have
    // `quic_connection` and `dtls_connection`.
    if attempt.endpoint().transport == Transport::Tls {
        // Resolve `attempt.endpoint().name()`, check the address, dial
        // `attempt.endpoint().port` and drive this connection.
        let _connection = attempt.client_connection()?;
    }
}
# Ok(())
# }
```

Discovered attempts never resume a session or send 0-RTT. The attempt
carries the resolution's configuration, and a Tokio connector's
`connect_prepared` (TLS, or `browntls::tokio::quic::Connector` for QUIC
attempts) uses it instead of the connector's own. ECH
configurations from DNS are used only with `Policy::ech`. See
[Architecture](../../docs/Architecture.md#encrypted-client-hello-rfc-9849)
for fallback, ECH and the keys a generic SVCB scheme can use.

## ML-DSA and opt-in signatures

Three signature families need a closer look, field by field of the
provider:

- ML-DSA in TLS 1.3 (`mldsa44`, `mldsa65`, `mldsa87`) follows
  `draft-ietf-tls-mldsa-06`, an Internet-Draft approved by the IESG but not
  yet an RFC, and is on by default: `default_provider()` verifies ML-DSA
  peers and certificates and offers the schemes, after the classical ones,
  with `native::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, and loads ML-DSA
  keys with `native::KEY_PROVIDER_WITH_ML_DSA`, for servers and clients
  (mutual TLS), over TLS 1.3, DTLS 1.3 and QUIC. To turn it off, set the
  classical `native::SUPPORTED_SIG_ALGS` and `native::KEY_PROVIDER` (the
  `rustcrypto` provider has the same items, with `rustcrypto::RustCrypto`
  as its classical key loader).
- SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073) signatures on
  certificates, CRLs and OCSP responses verify by default in the native
  provider (`native::DEFAULT_VERIFICATION_ALGS`, the certificate list of
  `native::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`), so CAs and OCSP
  responders may use them. No standardised TLS signature scheme exists for them:
  an end entity with such a key cannot authenticate a handshake, and its private
  key does not load. `native::SUPPORTED_SIG_ALGS` turns them off with
  ML-DSA. The `rustcrypto` provider verifies them by default too
  (`rustcrypto::DEFAULT_VERIFICATION_ALGS`), except the Ed448 composite
  (`id-MLDSA87-Ed448-SHAKE256`), which it refuses as an unsupported
  algorithm ([RustCrypto details][pq-certs-rc]).
- The RFC 9963 legacy RSA PKCS #1 schemes are off unless a server opts in.
  They are for a TLS 1.3 client's `CertificateVerify` only, for keys that
  cannot make RSA-PSS signatures. A server that accepts them sets
  `native::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`, which keeps ML-DSA. A
  client signs with such a key through
  `native::sign::any_rsa_pkcs1_legacy_type` or its own `SigningKey`, and
  needs no table.

```rust
# #[cfg(feature = "native")] {
use std::sync::Arc;

use browntls::crypto::native;

let mut provider = native::default_provider();
// Neither verify nor offer ML-DSA, and refuse certificates signed with
// ML-DSA, composite ML-DSA or SLH-DSA.
provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS;
// Load no ML-DSA private key.
provider.key_provider = native::KEY_PROVIDER;
let provider = Arc::new(provider);
# let _ = provider;
# }
```

Changed: the default table and the RFC 9963 opt-in table now also verify
SLH-DSA and composite ML-DSA certificate signatures. To keep ML-DSA in
TLS 1.3 and in certificates without them (the default table before that
change), pair the ML-DSA lists:

```rust
# #[cfg(feature = "native")] {
use browntls::crypto::{WebPkiSupportedAlgorithms, native};

let mut provider = native::default_provider();
provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
    all: native::ALL_VERIFICATION_ALGS_WITH_ML_DSA,
    mapping: native::VERIFICATION_ALG_MAPPING_WITH_ML_DSA,
};
# let _ = provider;
# }
```

A received TLS handshake message is limited to 65535 octets, so a chain
whose SLH-DSA signatures add up to more than about 64,000 octets (two
"192f" or "256f" signatures, or "256f" with "128f" or "192s") fails the
handshake with `InvalidMessage(HandshakePayloadTooLarge)`; see the
[native section][pq-certs].

Pass the provider to `ClientConfig::builder_with_provider` or
`ServerConfig::builder_with_provider`. None of these handshake signatures
reaches TLS 1.2, DTLS 1.2, delegated credentials or exported
authenticators. See [ML-DSA authentication][mldsa-tls],
[SLH-DSA and composite ML-DSA certificates][pq-certs] and
[legacy RSA client authentication][legacy-rsa] in Architecture.

[mldsa-tls]: ../../docs/Architecture.md#ml-dsa-tls-13-authentication-default
[pq-certs]: ../../docs/Architecture.md#slh-dsa-and-composite-ml-dsa-certificate-verification-native-provider
[pq-certs-rc]: ../../docs/Architecture.md#slh-dsa-and-composite-ml-dsa-certificate-verification-rustcrypto-provider
[legacy-rsa]: ../../docs/Architecture.md#legacy-rsa-client-authentication-in-tls-13-rfc-9963-opt-in

## Tokio

The module `browntls::tokio` has the name of the Tokio crate. Name its items
by path, as below, or import it under another name
(`use browntls::tokio as tls;`). After `use browntls::tokio;` or
`use browntls::*;` the name `tokio` means this module in that scope, and
`tokio::net::TcpStream` or `#[tokio::main]` no longer compile there.

```rust,no_run
use std::sync::Arc;

use browntls::pki_types::ServerName;
use browntls::tokio::TlsConnector;
use browntls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

# async fn run(roots: RootCertStore) -> std::io::Result<()> {
let config = ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
let connector = TlsConnector::from(Arc::new(config));

let tcp = TcpStream::connect("example.com:443").await?;
let name = ServerName::try_from("example.com").expect("valid DNS name");
let mut tls = connector.connect(name, tcp).await?;

tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await?;
tls.flush().await?;
let mut response = Vec::new();
tls.read_to_end(&mut response).await?;
# Ok(())
# }
```


## Choosing a post-quantum hybrid group

Both built-in providers support the three RFC 10024 groups. To require
`SecP384r1MLKEM1024`, set the provider's group list before building each
endpoint's configuration. This example uses the native provider.

```rust
use std::sync::Arc;
use browntls::{ClientConfig, ServerConfig, crypto::native, version::TLS13};

let mut provider = native::default_provider();
provider.kx_groups = vec![native::kx_group::SECP384R1MLKEM1024];
let provider = Arc::new(provider);

let client = ClientConfig::builder_with_provider(provider.clone())
    .with_protocol_versions(&[&TLS13]).unwrap();
let server = ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&TLS13]).unwrap();
// Complete the builders with the usual verifier and certificate settings.
```

The same group policy applies through the core, Tokio and DTLS APIs, the
QUIC v1 or v2 handshake, and the handshake before a kTLS handoff. Use
`negotiated_key_exchange_group()` on the connection to inspect the result.
The matching RustCrypto provider and group are in `crypto::rustcrypto`.
The opt-in pure ML-KEM groups of draft-ietf-tls-mlkem
(`kx_group::MLKEM512`, `MLKEM768` and `MLKEM1024`, TLS 1.3 and DTLS 1.3
only) are chosen the same way; no default list holds them.


## Kernel TLS (Linux)

The handshake runs in userspace; the kernel then encrypts and decrypts
application data. The configuration must set `enable_secret_extraction`.

```rust,no_run
use std::io::{Read, Write};
use std::sync::Arc;

use browntls::ktls::KtlsStream;
use browntls::{ClientConfig, ClientConnection};

# fn run(config: Arc<ClientConfig>) -> Result<(), Box<dyn std::error::Error>> {
let tcp = std::net::TcpStream::connect("example.com:443")?;
let conn = ClientConnection::new(config, "example.com".try_into()?)?;
// Completes the handshake, then hands the connection to the kernel.
let mut tls = KtlsStream::new(conn, tcp).map_err(|e| e.into_io_error())?;
tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
let mut response = Vec::new();
tls.read_to_end(&mut response)?;
# Ok(())
# }
```

## QUIC v1 and v2

Use `browntls::quic` for the low-level connections and the ordered
Sans-I/O driver. The `tokio` feature adds `browntls::tokio::quic` for
asynchronous sessions over a caller-provided `CryptoIo` carrier.
QUIC v1 remains the default. For v2 the transport must exchange and
validate RFC 9368 version information. It also owns packet handling,
reassembly, Retry, token policy, key retirement and loss recovery.

Run the in-memory examples from the repository root. Both switch from
v1 to v2, validate fixed transport parameters and drive a ticket after
the handshake. They also offer multipath, retain 1-RTT keys and protect
a payload on each of two logical paths. They omit packet framing and
network I/O.

Before advertising multipath, check `supports_quic_multipath()` on both
local configurations used in the example. A real transport checks its
own configuration, validates fresh peer parameters and authorizes paths.
Use `one_rtt_packet_keys(PathMode::Multipath)` after successful negotiation.
Path zero shares the legacy packet number space. Aggregate usage across
paths and never reuse a packet number on the same path with the same key.
See [Multipath QUIC packet protection][paths].

[paths]: ../../docs/Architecture.md#multipath-quic-packet-protection

```sh
cargo run -p browntls --example quic_v2
cargo run -p browntls --features tokio --example quic_v2_tokio
```

## QUIC Extended Key Update example

Run the example from the repository root.

```sh
cargo run -p browntls --example quic_eku --features quic-extended-key-update
```

Two in-memory peers negotiate the experimental
profile, exchange new packet keys and confirm both directions. Use only
with controlled peers. This requires transport integration and disables
ticket resumption and 0-RTT even on fallback.

## Features

Every feature turns on the feature of the same name in the crates behind
this one that have it. The default set is `browntls-core`'s plus `coop`.

| Feature | Default | Effect |
|---|---|---|
| `std` | yes | Buffered I/O helpers, `KeyLogFile`, in-memory session caches, the process-wide default provider |
| `alloc` | with `std` | Present for symmetry with `browntls-core`, which always needs `alloc` |
| `native` | yes | The built-in provider backed by `browntls-crypto` |
| `rustcrypto` | no | A provider backed by the RustCrypto crates. Together with `native` there is no implicit process default: install or pass a provider |
| `tls12` | yes | TLS 1.2 |
| `openpgp` | no | OpenPGP certificates for TLS 1.2 (RFC 6091, `browntls::openpgp`), a legacy extension; enables `tls12` in `browntls-core` |
| `logging` | yes | Debug logging through the `log` crate |
| `quic-extended-key-update` | no | Experimental [QUIC Extended Key Update](../../docs/Architecture.md#experimental-extended-key-update-for-quic), also requires runtime opt-in and transport support |
| `key-log` | no | Opt-in RFC 9850 traffic-secret and ECH callbacks and supported file sink |
| `prefer-post-quantum` | yes | No effect: X25519MLKEM768 is the only default group; kept so that existing feature lists build |
| `zlib`, `brotli`, `zstd` | no | Built-in certificate compression (RFC 8879); `brotli` enables `std` |
| `tokio` | no | `browntls::tokio`; enables `std` |
| `coop` | yes | With `tokio`: take part in Tokio's cooperative scheduling. Without `tokio` it does nothing |
| `ocsp` | no | `browntls::tokio::revocation`; enables `tokio` |
| `ktls` | no | `browntls::ktls`; enables `std`. Linux only: elsewhere the module holds the kernel-independent types alone |
| `cli` | no | Builds the `browntls` command-line tool (below); enables `std`, `native`, `tls12`, `tokio`, `key-log`, `ocsp` and `dtls`, and the tool's own dependencies, which the library does not use |

`browntls-core`'s `fuzzing` feature (unstable entry points for the fuzz
targets) is deliberately not offered here. Cargo builds one `browntls-core`
for a whole dependency graph, so its items appear at this crate's root as
well if another package enables that feature.

Without `std` the crate is `#![no_std]` with `alloc`, as `browntls-core` is.

## Command-line tool

The package also holds `browntls`, a command-line tool for keys,
certification requests, certificates, CRLs, OCSP, ECH keys, digests,
random bytes, and TLS and DTLS test connections, built on this library and
`browntls-crypto`. It needs the `cli` feature, which is not a default, so a
library dependency on `browntls` builds none of the tool's dependencies:

```sh
cargo install --locked browntls --features cli
browntls key generate --algorithm p256 -o key.pem
browntls connect example.com --handshake-only
```

[CLI.md](CLI.md) describes the commands, the key formats and the exit
statuses.

## License

[Apache-2.0](LICENSE).
