# Supported platforms

This page lists the operating systems and processors browntls builds and is
tested on, what each one gets, and what stays Linux-only. The CPU features each
accelerated backend uses are in
[Architecture, supported platforms](Architecture.md#supported-platforms).

## Tiers

| Platform | Rust target | Status | CI |
|---|---|---|---|
| Linux x86-64 | `x86_64-unknown-linux-gnu`, `-musl` | Supported | Clippy, tests (v3 and portable-only), QEMU, Docker end-to-end, kernel TLS, fuzzing, entropy; musl: native Clippy, tests and crate packages in Alpine, release preflight |
| Linux aarch64 | `aarch64-unknown-linux-gnu`, `-musl` | Supported | Clippy (cross), native tests, Docker end-to-end, kernel TLS; musl: native Clippy, tests and crate packages in Alpine, release preflight |
| Linux riscv64 | `riscv64gc-unknown-linux-gnu`, `-musl` | Supported | Clippy (cross), tests cross-built on x86-64 (Ubuntu 24.04) and run on RISE, QEMU vector profiles, Docker end-to-end; musl: tests cross-built in Alpine on x86-64 and run in Alpine on RISE, crate packages built for riscv64 |
| Windows 11 / Server 2025, x86-64 | `x86_64-pc-windows-msvc` | Supported | Native Clippy and tests on `windows-2025` |
| Windows 11, arm64 | `aarch64-pc-windows-msvc` | Supported | Native Clippy and tests on `windows-11-arm` |
| macOS 27, Apple silicon | `aarch64-apple-darwin` | Supported | Native Clippy and tests on `xcode-27` |
| Bare metal (`no_std`) | `x86_64-unknown-none`, `x86_64-unknown-uefi`, `aarch64-unknown-none`, `riscv64gc-unknown-none-elf` | `browntls-crypto` and `browntls-pki` only | Build |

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

## Linux musl

The three Linux musl targets are Tier 2 with host tools in Rust's platform
support, so the pinned toolchain runs natively on them. The Rust workflow
runs them inside an Alpine Linux container of the runner's architecture
(`scripts/ci/musl-container.sh`, image `scripts/ci/musl.Dockerfile`).

- x86-64 and aarch64 (`test-musl`), natively on the x86-64 and Arm runners:
  Clippy with every target and feature, the workspace tests (OpenSSL
  interoperability against Alpine's OpenSSL, kernel TLS through the runner's
  kernel, both required) and the crate packages built from their archives.
- riscv64: building the workspace tests on the RISE runner takes longer than
  four hours, so `build-musl-riscv64` cross-compiles them in the x86-64
  container (static, linked by rust-lld; Clang compiles ring, a test-only C
  dependency) and builds the crate packages for riscv64 from their archives,
  and `test-musl-riscv64` runs the test executables in a riscv64 Alpine
  container on the RISE runner (`scripts/ci/cross-tests.py`). Doctests
  and Clippy for riscv64 musl are left to the jobs above and the glibc
  cross Clippy.

The musl that ships with Rust's riscv64 musl target (1.2.5) starts new
threads with the stack pointer only 8-byte aligned whenever the executable's
thread-local storage makes it so; the RISC-V psABI requires 16 bytes, and
LLVM's code relies on it. Code running in such a thread can silently write
to the wrong stack bytes: in these tests, ring produced wrong AES-GCM tags
for rustls. musl 1.2.6 fixes `__clone`; until the Rust target ships it,
`build-musl-riscv64` links `scripts/ci/musl-riscv64-clone-align.s` with
`--wrap=__clone`. Applications built for `riscv64gc-unknown-linux-musl`
with that musl, browntls among them, need the same fix or a C library
that has it.

The release preflight stages the tagged crates again in that container on
x86-64 and aarch64 and requires the same archive bytes as its glibc staging,
which are the bytes that get published; riscv64 is covered there by the
required `main` CI run, so that a release does not wait on the RISE runners.
The published crates do not depend on the target: these checks do not change
what is uploaded. The Docker end-to-end images also run static musl builds
of the command-line tool and the test peer.

## x86-64-v3 baseline

x86-64-v3 is the minimum x86-64 level on every operating system: AVX, AVX2,
BMI1, BMI2, FMA, F16C, LZCNT, MOVBE and XSAVE on top of x86-64-v2 (SSE4.2,
POPCNT, CMPXCHG16B). `browntls-crypto` and `browntls-pki`, one of which every
browntls crate builds, stop a hosted x86-64 build with a `compile_error!`
unless the compiler targets all of those features, so code built for older
processors cannot be produced by accident, in this repository or in an
application:

```text
error: browntls requires x86-64-v3 (AVX2, BMI1, BMI2, FMA, MOVBE and the rest
of the level) on x86-64: build with RUSTFLAGS="-C target-cpu=x86-64-v3" ...
```

Any of these satisfies it:

- `-C target-cpu=x86-64-v3`, `x86-64-v4`, a named processor of that level or
  later, or `native` on such a machine, in `RUSTFLAGS` or in Cargo
  configuration. An application can set it in its own `.cargo/config.toml`:

  ```toml
  [target.'cfg(all(target_arch = "x86_64", target_feature = "sse2"))']
  rustflags = ["-C", "target-cpu=x86-64-v3"]
  ```

- `cargo install`:

  ```sh
  RUSTFLAGS='-C target-cpu=x86-64-v3' \
    cargo install --locked browntls --features cli
  ```

This repository's `.cargo/config.toml` sets the level for every x86-64 target
with SSE2, so `cargo build` and `cargo test` in a checkout need no flags. Cargo
ignores the `rustflags` of its configuration files once `RUSTFLAGS` is set,
so a `RUSTFLAGS` must name the level itself, as the CI variants, the QEMU and
fuzzing scripts do; and a matching `target` entry such as this one makes
Cargo ignore `build.rustflags`.
The documentation on docs.rs is built with the flag
(`package.metadata.docs.rs.rustc-args`).

Exempt are soft-float targets without SSE2 (`x86_64-unknown-none` and
`x86_64-unknown-uefi`, for kernels and firmware, whose ABI excludes the
vector registers), which keep run-time detection, and rustdoc's own
documentation and doctest passes. The backends themselves are still chosen at
run time with `CPUID` and `XGETBV`, the v3 ones included; what v3 changes is
the code the compiler generates everywhere else. Extensions above v3
(AES-NI, PCLMULQDQ, SHA, VAES, VPCLMULQDQ, GFNI, ADX, AVX-512) are used where
the processor has them, so one v3 binary serves every v3 processor;
`--cfg browntls_force_soft` still selects the portable code (on a v3 build).
aarch64 and riscv64 have no such floor beyond their targets' defaults.

## Size-optimized builds

An application that sets `opt-level = "s"` or `"z"` for its whole build also
compiles the cryptography that way, which slows it down considerably. Keep
`browntls-crypto` at `opt-level = 3` in that case. Cargo reads profiles only
from the root manifest of the application's workspace, so browntls cannot
set this itself:

```toml
[profile.release]
opt-level = "s"

[profile.release.package.browntls-crypto]
opt-level = 3
```

The package setting also applies when `browntls-crypto` is an indirect
dependency, as it is through `browntls`. Measured on one x86-64 machine with
AVX-512, for an application that runs the `speed` example of
`browntls-crypto` and so links every algorithm, without link-time
optimization (LTO):

| Application `opt-level` | `browntls-crypto` | Relative speed | Code size |
|---|---|---:|---:|
| `3` | `3` | 1.00 | 2.48 MB |
| `"s"` | `"s"` | 0.65 | 1.80 MB |
| `"s"` | `3` | 0.99 | 2.43 MB |
| `"z"` | `"z"` | 0.49 | 1.48 MB |
| `"z"` | `3` | 0.99 | 2.42 MB |

The relative speed is the geometric mean over the 75 operations and message
lengths of that example. Single algorithms lose more: with `"s"` throughout,
X25519 ran at 0.18 and AES-GCM at 0.37 of their full speed. With
`lto = "thin"` in an `"s"` build, the package setting reached 0.97 on
average, but only about 0.82 for X25519 and Ed25519. aarch64 and riscv64 were
not measured.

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
| x86-64, every operating system | `CPUID` and `XGETBV` (with SSE2, the build guarantees a v3 processor) |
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
