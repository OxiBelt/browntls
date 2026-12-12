# Supported platforms

This page lists the operating systems and processors browntls builds and is
tested on, what each one gets, and what stays Linux-only. The CPU features each
accelerated backend uses are in
[Architecture, supported platforms](Architecture.md#supported-platforms).

## Tiers

| Platform | Rust target | Status | CI |
|---|---|---|---|
| Linux x86-64 | `x86_64-unknown-linux-gnu`, `-musl` | Supported | Clippy, tests (three backend variants), QEMU, Docker end-to-end, kernel TLS, fuzzing, entropy |
| Linux aarch64 | `aarch64-unknown-linux-gnu`, `-musl` | Supported | Clippy (cross), native tests, Docker end-to-end, kernel TLS |
| Linux riscv64 | `riscv64gc-unknown-linux-gnu`, `-musl` | Supported | Clippy (cross), native tests (RISE), QEMU vector profiles, Docker end-to-end |
| Windows 11 / Server 2025, x86-64 | `x86_64-pc-windows-msvc` | Supported | Native Clippy and tests on `windows-2025` |
| Windows 11, arm64 | `aarch64-pc-windows-msvc` | Supported | Native Clippy and tests on `windows-11-arm` |
| macOS 27, Apple silicon | `aarch64-apple-darwin` | Supported | Native Clippy and tests on `xcode-27` |
| Bare metal (`no_std`) | `x86_64-unknown-none`, `aarch64-unknown-none`, `riscv64gc-unknown-none-elf` | `browntls-crypto` and `browntls-pki` only | Build |

Other hosted targets (Linux on further architectures, the BSDs, other Apple
platforms) are expected to build, because nothing outside the Linux-only
pieces below is specific to an operating system, but nothing runs them in CI.
x86-64 macOS is not tested.

The native test jobs on Windows and macOS run the whole workspace
(`cargo test --workspace --all-features`), including the OpenSSL
interoperability tests against the OpenSSL that the runner image ships, and
Clippy with every target and feature. The Docker end-to-end matrix, kernel
TLS, the QEMU profiles, fuzzing, the entropy workflow and the Kubernetes
revocation test run on Linux only.

A few DTLS ECH split-mode tests bind clients to `127.0.0.2` and `127.0.0.3`.
Linux and Windows route all of `127.0.0.0/8` to the loopback interface;
macOS answers only `127.0.0.1` until the other two are added as aliases, as
the macOS CI job does:

```sh
sudo ifconfig lo0 alias 127.0.0.2 up
sudo ifconfig lo0 alias 127.0.0.3 up
```

On Windows the blocking DTLS adapters (`dtls::UdpClient`, `dtls::UdpServer`
and the ECH split forwarder) wait for datagrams with `WSAPoll`, through the
`rustix` crate, and never receive under a read timeout (`SO_RCVTIMEO`): a
timed-out blocking receive leaves a Windows socket in an indeterminate
state, and with such receives their tests on the Windows runners
intermittently timed out (see
[Architecture](Architecture.md#dtls-13-rfc-9147)). `rustix` is a dependency
of `browntls-core` on Windows for that reason.

## Operating-system entropy

`browntls_crypto::rand::OsRng`, which the built-in providers use for every key,
nonce and random value, draws from:

| Platform | Source |
|---|---|
| Linux x86-64, aarch64, riscv64 | `getrandom(2)`, issued directly (no libc) |
| Windows 10 and later | `ProcessPrng` (`bcryptprimitives.dll`), through the `getrandom` crate (`RtlGenRandom` on the `*-win7-windows-msvc` targets) |
| macOS and the other Apple platforms | `CCRandomGenerateBytes`, through the `getrandom` crate |
| Other Unix targets (Linux on other architectures, the BSDs, Emscripten) | The `getrandom` crate's backend for the target |
| WASI | The `getrandom` crate, with the `browntls-crypto` feature `getrandom` |
| Bare metal, `wasm32-unknown-unknown` | The `getrandom` crate, only with the feature `getrandom` and a backend the application configures for that crate (for example `wasm_js` or `custom`) |

Without a source, `OsRng` does not implement `SecureRandom` and the native
provider of `browntls-core` does not build. The `getrandom` crate is an
ordinary dependency of `browntls-crypto` on every Unix and Windows target
except the three Linux architectures above, so no feature needs to be turned
on there; a Unix target that the crate does not support fails to build
`browntls-crypto`. An application that sets the crate's
`--cfg getrandom_backend="..."` (for example `rdrand`) replaces the source
listed here on those targets.

## Processor feature detection

| Platform | How backends are chosen |
|---|---|
| x86-64, every operating system | `CPUID` and `XGETBV`, and the target features the build enables |
| aarch64 with `std` | `std::arch::is_aarch64_feature_detected!` (Linux `HWCAP`, Windows `IsProcessorFeaturePresent`, macOS `sysctl`) |
| aarch64 without `std` | The target features the build enables |
| riscv64 on Linux | The `riscv_hwprobe` system call, plus `--cfg browntls_assume_riscv` |
| riscv64 elsewhere | Scalar code unless the build asserts extensions with `--cfg browntls_assume_riscv` |

Windows on Arm and macOS on Apple silicon take the Armv8 Cryptographic
Extension backends that the processor reports, as Linux aarch64 does.

## Linux-only features

| Feature | Crate | Off Linux |
|---|---|---|
| Kernel TLS offload (`KtlsStream`, `AsyncKtlsStream`, kTLS routing) | `browntls-ktls`, `browntls::ktls` | The crate builds empty; the facade `ktls` feature adds nothing |
| SSLKEYLOGFILE file sink (`KeyLogFile`, feature `key-log`) | `browntls-core` | `KeyLogFile` is inert and `try_from_path` returns `Unsupported`; a custom `KeyLog` implementation still receives the secrets |
| `riscv_hwprobe` | `browntls-crypto` | See processor feature detection |

The protocol, the Sans-IO and buffered APIs, DTLS, QUIC-TLS, the Tokio
streams and the `browntls` command-line tool are the same on every supported
platform.
