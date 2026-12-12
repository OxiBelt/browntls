# Changelog

Changes to the published crates (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls` and `browntls`), which
are versioned together. Each release has one `## X.Y.Z` section, whose text
becomes the notes of its GitHub release; see the
[release process](CONTRIBUTING.md#cratesio-releases).

## Unreleased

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
- On Windows the blocking DTLS adapters (`dtls::UdpClient`,
  `dtls::UdpServer` and the ECH split forwarder) wait for datagrams with
  `WSAPoll` instead of receiving under a read timeout, which on Windows
  leaves a socket in an indeterminate state; `browntls-core` depends on
  `rustix` there for it.
