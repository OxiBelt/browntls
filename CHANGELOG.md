# Changelog

Changes to the published crates (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls` and `browntls`), which
are versioned together. Each release has one `## X.Y.Z` section, whose text
becomes the notes of its GitHub release; see the
[release process](CONTRIBUTING.md#cratesio-releases).

## Unreleased

- `browntls-tokio` (`browntls::tokio`) has a `pool` module whose
  `SmartQueryPool` decides which encryption and decryption operations go
  first: each takes a permit, and waiting ones get theirs by a priority
  number, largest or smallest first. The buffered and unbuffered streams
  wait for a permit in each read and write once given a pool
  (`query_pool` on the connectors and acceptors, `set_query_pool` and
  `set_query_priority` on the streams). Connections handed to kernel TLS
  are not covered.
- `browntls_tokio::pool` also has a `SmartContextPool`, which keeps AEAD
  contexts (expanded AES-GCM, ChaCha20-Poly1305 and AES-CCM keys) for
  reuse and wipes them when they go, and a `SmartPool`, which seals and
  opens whole messages on Tokio's threads for blocking work in the order
  of their priorities, on top of the two other pools.
- `SmartPool` wipes an abandoned output even when its work completed before
  the query was canceled; awaiting the query still transfers its output to
  the caller.
- Unbuffered Tokio streams can borrow their record buffers from a
  `SmartContextPool` (`context_pool` on `unbuffered::TlsConnector`,
  `TlsAcceptor` and `StartHandshake`): a stream holds a receive or send
  buffer only while it has bytes there, and gives it back wiped, so idle
  connections hold none.
- crates.io release automation with Trusted Publishing (OpenID Connect):
  the release workflows stage a signed version tag, build every crate from
  its archive, and upload the crates in dependency order without a stored
  registry token.
- The `browntls` command-line tool moved from the unpublished
  `browntls-cli` crate into the `browntls` package, behind the non-default
  `cli` feature: `cargo install browntls --features cli` installs it. The
  tool is now built with the facade's default features as well (adding
  `logging`, `prefer-post-quantum` and `coop` to the ones it used); its
  behaviour does not change, since it installs no logger and X25519MLKEM768
  is already the only default group.
- Windows (x86-64 and arm64) and macOS on Apple silicon are supported
  platforms, tested natively in CI ([supported platforms](docs/Platforms.md)).
  `browntls-crypto` now takes operating-system entropy from the `getrandom`
  crate on every Unix and Windows target other than Linux x86-64, aarch64
  and riscv64, without the `getrandom` feature, which bare-metal and
  WebAssembly builds still use.
- Breaking: hosted x86-64 builds require x86-64-v3. `browntls-crypto` and
  `browntls-pki` stop the build with an error when the target lacks any
  x86-64-v3 feature; build with `-C target-cpu=x86-64-v3` or later, for
  example in the application's `.cargo/config.toml`
  ([x86-64-v3 baseline](docs/Platforms.md#x86-64-v3-baseline)). Soft-float
  targets without SSE2 (`x86_64-unknown-none`, `x86_64-unknown-uefi`) are
  exempt.
- On Windows the blocking DTLS adapters (`dtls::UdpClient`,
  `dtls::UdpServer` and the ECH split forwarder) wait for datagrams with
  `WSAPoll` instead of receiving under a read timeout, which on Windows
  leaves a socket in an indeterminate state; `browntls-core` depends on
  `rustix` there for it.
- The minimum supported Rust version is 1.101.0.
- `IpAddr`, `UriId` and `SrvId` of `browntls-pki` implement `FromStr`, so
  `str::parse` reads them as their `TryFrom<&str>` does.
