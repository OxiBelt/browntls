# browntls

A modern TLS library written in Rust with intended kernel-level integration.

browntls is in initial development. The workspace contains:

- `crates/browntls-crypto`: cryptographic primitives with portable,
  SIMD and hardware-accelerated backends for x86-64 (x86-64-v3 baseline),
  aarch64 (NEON and the Cryptographic Extension) and riscv64 (RVV 1.0 and the
  vector cryptography extensions).
- `crates/browntls-pki`: PKI types, PEM decoding and X.509 path validation.
- `crates/browntls`: the crate applications depend on. It re-exports
  `browntls-core` and, with the `tokio` and `ktls` features, `browntls-tokio`
  (`browntls::tokio`) and `browntls-ktls` (`browntls::ktls`)
  ([README](crates/browntls/README.md)).
- `crates/browntls-core`: the TLS 1.2 / TLS 1.3 protocol, DTLS 1.3 and an
  explicit [DTLS 1.2 certificate handshake layer](docs/DTLS12.md) through a
  low-level datagram API and a blocking UDP API (`UdpClient`, `UdpServer`),
  the crypto provider mount point, and the built-in providers.
- `crates/browntls-tokio`: asynchronous TLS streams for Tokio
  ([README](crates/browntls-tokio/README.md)).
- `crates/browntls-ktls`: Linux kernel TLS offload of browntls connections
  ([README](crates/browntls-ktls/README.md)).
- The `browntls` command-line tool for keys, certificates, OCSP, ECH keys,
  digests, random bytes and TLS and DTLS test connections, a binary of the
  `browntls` package behind its `cli` feature
  ([CLI.md](crates/browntls/CLI.md)).
- `crates/browntls-e2e` and `crates/browntls-entropy`: unpublished test tools
  (the [Docker end-to-end](tests/e2e/README.md) peer and the
  [entropy checks](crates/browntls-entropy/README.md)).

See [Architecture](docs/Architecture.md) for the design and
[Roadmap](docs/Roadmap.md) for implementation status and gaps. The code has not
been independently reviewed or audited, and there are no production-readiness
claims. The six library crates are released together on crates.io from
0.1.0, from a signed tag (see the
[release process](CONTRIBUTING.md#cratesio-releases)); before 1.0.0 a minor
release may change the API, and only the latest release is supported (see
the [support policy](SECURITY.md#supported-versions)). Kernel integration
starts with Linux kernel TLS offload; other kernel mechanisms remain to be
designed.

Rust 1.101.0 is required (pinned in `rust-toolchain.toml`). browntls supports
Linux (x86-64, aarch64, riscv64), Windows (x86-64, arm64) and macOS on Apple
silicon; kernel TLS offload is Linux-only. x86-64 builds require x86-64-v3
(`-C target-cpu=x86-64-v3`, which `.cargo/config.toml` sets in a checkout).
See [Supported platforms](docs/Platforms.md).

## Contributing

- [Contributor workflow and checks](CONTRIBUTING.md)
- [Agent guidance](AGENTS.md)
- [Maintenance and release prerequisites](docs/Maintenance.md)
- [Security policy and private reporting](SECURITY.md)

The contributor workflow takes inspiration from
[OxiBelt](https://github.com/OxiBelt/OxiBelt), adapted to this library's current
stage. Proxy, WAF, browser, and container-release machinery are not part of
this initialization; Kubernetes is used only for the
[revocation test](tests/kubernetes/README.md).

## License

[Apache-2.0](LICENSE). Patched third-party code used only by the Docker
end-to-end tests keeps its upstream licence; each directory under
`tests/e2e/peer/patched/` names it in its `NOTICE.md`.
