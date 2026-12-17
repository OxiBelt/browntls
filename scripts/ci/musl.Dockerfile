# Build and test environment for the *-unknown-linux-musl jobs
# (scripts/ci/musl-container.sh): Alpine Linux, whose C library is musl, for
# the runner's architecture (x86-64, aarch64 or riscv64). The Rust toolchain
# pinned in rust-toolchain.toml is installed when the container starts. The C
# compiler builds the test-only C dependencies (ring via rcgen), OpenSSL is
# the interoperability peer, Git and Python run the release contract
# (scripts/release/release_contract.py), and GNU coreutils give
# scripts/ci/install-rust.sh the `sha256sum --check --strict` that BusyBox
# lacks.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache bash coreutils curl gcc git musl-dev openssl python3
