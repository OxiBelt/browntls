# browntls-core

The TLS 1.2 and TLS 1.3 protocol implementation of
[browntls](../../README.md), with DTLS, QUIC-TLS (RFC 9001) and a pluggable
cryptography provider.

> **Status.** browntls and this crate are in initial development and have
> not been independently reviewed or audited. Do not rely on them to protect
> real traffic yet.

Applications normally depend on the facade crate
[`browntls`](../browntls/README.md) instead. Its root re-exports everything
here (`browntls::ClientConfig` is `browntls_core::ClientConfig`), and it
adds the Tokio streams (`browntls::tokio`) and Linux kernel TLS offload
(`browntls::ktls`) behind features of the same names. Depend on this crate
directly to write a library that does not need either of them.

The crate is `no_std` with `alloc`. Its default features are `std`,
`native` (the built-in provider on `browntls-crypto`), `tls12`, `logging`
and `prefer-post-quantum`; the facade's
[feature table](../browntls/README.md#features) describes them and the
opt-in features, which have the same names there. The `fuzzing` feature is
for the project's fuzz targets only and is not a supported API.

Rust: the workspace's pinned toolchain, Rust 1.101.0.

## License

[Apache-2.0](LICENSE).

## Multipath QUIC

Use `supports_quic_multipath()` before offering multiple paths. After
the transport validates fresh parameters and TLS completes, borrow the
1-RTT keys with `one_rtt_packet_keys` or use the path-aware `PacketKey`
methods directly. See the
[packet protection contract][paths].

[paths]: ../../docs/Architecture.md#multipath-quic-packet-protection
