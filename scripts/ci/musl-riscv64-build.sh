#!/usr/bin/env bash
# Build the riscv64gc-unknown-linux-musl workspace tests on x86-64, inside the
# Alpine container of scripts/ci/musl-container.sh, and pack them for the
# RISE riscv64 runner (scripts/ci/musl-cross-tests.py). Building on the RISE
# runner itself takes longer than four hours.
#
# Usage (in the container, from /work): scripts/ci/musl-riscv64-build.sh <archive>
#
# The executables are linked statically by rust-lld against the musl that
# ships with the Rust target, as in scripts/cross-test.sh. Clang compiles the
# only C code, ring's (a test-only dependency, through rcgen), for riscv64;
# ring needs no more of the C library than the container's musl headers.
# The published crates are then also packaged and built from their archives
# for the target (scripts/release/release_contract.py).
set -euo pipefail

archive="${1:?usage: $0 <archive>}"
target=riscv64gc-unknown-linux-musl

apk add --no-cache clang
rustup target add "${target}"

export CC_riscv64gc_unknown_linux_musl=clang
export CFLAGS_riscv64gc_unknown_linux_musl="--target=riscv64-unknown-linux-musl -march=rv64gc -mabi=lp64d"
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
# Without symbols the executables shrink tenfold (from about 18 GB), which
# the artifact for the RISE runner needs; a failing test still reports its
# name and the file and line of the panic.
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C strip=symbols"

cargo test --workspace --all-features --locked --no-run --target "${target}" \
  --message-format=json-render-diagnostics > /tmp/riscv64-tests.json
python3 -B scripts/ci/musl-cross-tests.py pack /tmp/riscv64-tests.json "${archive}"

python3 -B scripts/release/release_contract.py package-check \
  --build-target "${target}" \
  --stage-dir /tmp/release-stage \
  --target-dir /tmp/crate-target \
  --digest-output /tmp/crates.sha256
