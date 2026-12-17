#!/usr/bin/env bash
# Run CI steps in an Alpine Linux (musl) container on the runner's own
# architecture, with the toolchain pinned in rust-toolchain.toml installed for
# the matching *-unknown-linux-musl host: x86_64-unknown-linux-musl,
# aarch64-unknown-linux-musl or riscv64gc-unknown-linux-musl.
#
# Usage:
#   scripts/ci/musl-container.sh start [--no-rust]
#   scripts/ci/musl-container.sh exec <command> [arguments...]
#   scripts/ci/musl-container.sh copy-in <runner file> <container path>
#   scripts/ci/musl-container.sh copy-out <container path> <runner file>
#   scripts/ci/musl-container.sh stop
#
# `start` builds the image (scripts/ci/musl.Dockerfile), starts the container,
# copies the checkout (mounted read-only at /src) to /work, where every
# command then runs, and installs Rust unless `--no-rust` is given (for a
# container that only runs executables built elsewhere). Working on a copy keeps files owned by
# the container's root user out of the runner's checkout. The container
# shares the runner's network, so that the tests see its loopback addresses
# (IPv6 included) and can hand sockets to its kernel TLS module.
#
# `exec` passes the runner's CARGO_TERM_COLOR, CARGO_INCREMENTAL,
# RUST_BACKTRACE, RUSTFLAGS, RUSTDOCFLAGS, GITHUB_REPOSITORY, GITHUB_REF and
# BROWNTLS_* variables on to the command, where they are set.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image=browntls-ci-musl
container=browntls-ci-musl

forwarded_env() {
  local name
  while IFS= read -r name; do
    case "${name}" in
      CARGO_TERM_COLOR | CARGO_INCREMENTAL | RUST_BACKTRACE | RUSTFLAGS | RUSTDOCFLAGS \
        | GITHUB_REPOSITORY | GITHUB_REF | BROWNTLS_*)
        printf '%s\n' --env "${name}"
        ;;
    esac
  done < <(compgen -e)
}

case "${1:-}" in
  start)
    # The daemon of a self-hosted runner can still be starting when the job
    # begins (.github/workflows/e2e.yml).
    for _ in $(seq 60); do
      if timeout 10 docker version --format '{{.Server.Version}}' > /dev/null 2>&1; then
        break
      fi
      sleep 2
    done
    timeout 10 docker version --format 'Docker {{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})'

    docker build --tag "${image}" --file "${root}/scripts/ci/musl.Dockerfile" "${root}/scripts/ci"
    docker run --detach --init --name "${container}" --network host \
      --volume "${root}:/src:ro" --workdir /work \
      --env PATH=/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      "${image}" sleep infinity
    docker exec "${container}" sh -c 'cp -R /src/. /work'

    case "$(docker exec "${container}" uname -m)" in
      x86_64) host=x86_64-unknown-linux-musl ;;
      aarch64) host=aarch64-unknown-linux-musl ;;
      riscv64) host=riscv64gc-unknown-linux-musl ;;
      *) echo "no musl host toolchain for this architecture" >&2; exit 1 ;;
    esac
    docker exec "${container}" cat /etc/alpine-release
    if [[ "${2:-}" != --no-rust ]]; then
      docker exec --env RUST_HOST="${host}" "${container}" scripts/ci/install-rust.sh
    fi
    ;;
  exec)
    shift
    mapfile -t env_args < <(forwarded_env)
    docker exec "${env_args[@]}" "${container}" "$@"
    ;;
  copy-in)
    docker cp "${2:?}" "${container}:${3:?}"
    ;;
  copy-out)
    docker cp "${container}:${2:?}" "${3:?}"
    ;;
  stop)
    docker rm --force "${container}" > /dev/null 2>&1 || true
    ;;
  *)
    echo "usage: $0 start [--no-rust] | exec <command> [arguments...] | copy-in | copy-out | stop" >&2
    exit 2
    ;;
esac
