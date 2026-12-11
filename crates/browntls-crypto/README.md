# browntls-crypto

The cryptographic primitives of [browntls](../../README.md): hashes, MACs,
AEADs, key exchange, signatures, ML-KEM, ML-DSA, SLH-DSA and HPKE, each with
a portable constant-time Rust implementation and, where it pays off, SIMD
and hardware-accelerated backends for x86-64, aarch64 and riscv64 chosen at
run time. The crate documentation lists the algorithms and their backends.

> **Status.** browntls and this crate are in initial development and have
> not been independently reviewed or audited. Do not rely on them to protect
> real traffic yet.

Applications normally do not depend on this crate. It is the built-in
cryptography provider (`native`) of `browntls-core`, which applications reach
through the facade crate [`browntls`](../browntls/README.md).

The crate is `no_std` and allocation-free without its default features:

| Feature | Default | Adds |
|---|---|---|
| `alloc` | yes | The allocating APIs (HPKE `seal`/`open`, SLH-DSA `sign`, composite ML-DSA) |
| `std` | yes | `alloc`, runtime CPU feature detection on aarch64 and load-aware routing |
| `getrandom` | no | Operating-system entropy through the `getrandom` crate on targets that get neither the built-in Linux system call nor the crate by default (bare metal, WebAssembly; the application configures the crate's backend). Windows, macOS and the other Unix targets use the crate without this feature |
| `key-log` | no | Diagnostic only: the KEM shared secret of an HPKE setup, for an SSLKEYLOGFILE writer |

Unsafe code is denied crate-wide and allowed only in the architecture
backend modules, CPU detection and the system-call trampoline, each with
documented safety invariants.

Rust: the workspace's pinned toolchain, Rust 1.100.0.

## License

[Apache-2.0](LICENSE).
