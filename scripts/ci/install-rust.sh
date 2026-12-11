#!/usr/bin/env bash
# Ensure rustup and the toolchain pinned in rust-toolchain.toml are installed.
#
# If rustup is missing, download the official rustup-init for the host and
# verify it against the SHA-256 published next to it on static.rust-lang.org
# before running it. Extra arguments are rustup target triples to add;
# RUST_HOST, when set, is the host triple the toolchain must be built for.
set -euo pipefail

if ! command -v rustup >/dev/null 2>&1; then
  exe=""
  case "$(uname -s)" in
    Linux)
      case "$(uname -m)" in
        x86_64) host=x86_64-unknown-linux-gnu ;;
        aarch64) host=aarch64-unknown-linux-gnu ;;
        riscv64) host=riscv64gc-unknown-linux-gnu ;;
        *) echo "unsupported host $(uname -m)" >&2; exit 1 ;;
      esac
      ;;
    Darwin)
      case "$(uname -m)" in
        arm64) host=aarch64-apple-darwin ;;
        *) echo "unsupported host $(uname -m)" >&2; exit 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      # PROCESSOR_ARCHITECTURE describes this process, which may run under
      # emulation (PROCESSOR_ARCHITEW6432 names the machine for 32-bit
      # processes); set RUST_HOST to be sure of a native toolchain.
      arch="${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-}}"
      case "${arch}" in
        AMD64) host=x86_64-pc-windows-msvc ;;
        ARM64) host=aarch64-pc-windows-msvc ;;
        *) echo "unsupported host ${arch}" >&2; exit 1 ;;
      esac
      exe=".exe"
      ;;
    *) echo "unsupported host $(uname -s)" >&2; exit 1 ;;
  esac
  host="${RUST_HOST:-${host}}"
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' EXIT
  base="https://static.rust-lang.org/rustup/dist/${host}"
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    "${base}/rustup-init${exe}" --output "${tmp}/rustup-init${exe}"
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
    "${base}/rustup-init${exe}.sha256" --output "${tmp}/rustup-init.sha256"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256=(sha256sum)
  else
    sha256=(shasum -a 256)
  fi
  printf '%s  %s\n' "$(cut -d' ' -f1 < "${tmp}/rustup-init.sha256")" "${tmp}/rustup-init${exe}" \
    | "${sha256[@]}" --check --strict
  chmod +x "${tmp}/rustup-init${exe}"
  "${tmp}/rustup-init${exe}" -y --no-modify-path --profile minimal --default-toolchain none
  export PATH="${HOME}/.cargo/bin:${PATH}"
  if [[ -n "${GITHUB_PATH:-}" ]]; then
    if command -v cygpath >/dev/null 2>&1; then
      cygpath --windows "${HOME}/.cargo/bin" >> "${GITHUB_PATH}"
    else
      echo "${HOME}/.cargo/bin" >> "${GITHUB_PATH}"
    fi
  fi
fi

# RUST_HOST (optional) names the host triple the toolchain must be built for,
# also when rustup was already installed for another one.
if [[ -n "${RUST_HOST:-}" ]]; then
  rustup set default-host "${RUST_HOST}"
fi

# Installs the channel, components and targets listed in rust-toolchain.toml.
rustup toolchain install
for target in "$@"; do
  rustup target add "${target}"
done
rustc --version --verbose
if [[ -n "${RUST_HOST:-}" ]]; then
  version="$(rustc --version --verbose | tr -d '\r')"
  if ! grep -qx "host: ${RUST_HOST}" <<< "${version}"; then
    echo "rustc is not built for ${RUST_HOST}" >&2
    exit 1
  fi
fi
