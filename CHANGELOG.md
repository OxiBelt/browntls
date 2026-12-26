# Changelog

Changes to the published crates (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls` and `browntls`), which
are versioned together. Each release has one `## X.Y.Z` section, whose text
becomes the notes of its GitHub release; see the
[release process](CONTRIBUTING.md#cratesio-releases).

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
