# browntls-pki

PKI types and X.509 certificate path validation for
[browntls](../../README.md): DER containers for certificates, keys, CRLs
and trust anchors, PEM decoding, server names, path building to a trust
anchor (RFC 5280 §6, with certificate policies per RFC 9618), RFC 9525
service identity verification, CRLs and unsigned certificates (RFC 9925).

> **Status.** browntls and this crate are in initial development and have
> not been independently reviewed or audited. Do not rely on them to protect
> real traffic yet.

Applications normally reach these types through the facade crate
[`browntls`](../browntls/README.md), which re-exports them as
`browntls::pki_types` and uses them for certificate verification.

The crate contains no cryptographic primitives: a cryptography provider
verifies signatures through `SignatureVerificationAlgorithm`. All input is
treated as untrusted: parsing is strict DER with eager validation, work is
bounded by explicit budgets, and nothing here panics on malformed input. The
crate is `no_std`, needs `alloc` and forbids `unsafe` code; its default
`std` feature adds conversions from and to `std::net` addresses and PEM
reading from files.

Rust: the workspace's pinned toolchain, Rust 1.100.0.

## License

[Apache-2.0](LICENSE).
