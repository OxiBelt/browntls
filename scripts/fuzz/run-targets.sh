#!/usr/bin/env bash
# Build and run fuzz targets for a fixed time each, as the fuzz workflow does.
#
#   scripts/fuzz/run-targets.sh SECONDS TARGET...
#
# Environment:
#   FUZZ_TOOLCHAIN   toolchain for cargo-fuzz (default: nightly)
#   FUZZ_SANITIZER   cargo-fuzz sanitizer: address (default) or none
#   FUZZ_FINDINGS    directory for crash inputs and logs (default: fuzz/findings)
#   FUZZ_MINIMIZE    1 to minimize each corpus after a clean run (cargo fuzz
#                    cmin), for runs that keep their corpus; default 0
#
# Runs from the repository root. Seeds come from `cargo run --example
# seed_corpus` (fuzz/corpus/<target>/, merged with whatever corpus is already
# there). Every target runs even if an earlier one fails; the exit status is
# non-zero if any failed.
#
# A crash is a potential vulnerability (SECURITY.md): libFuzzer's output and
# the crashing input stay in FUZZ_FINDINGS and are not printed, because CI
# logs of this repository are public (on a CI runner they are discarded with
# the runner unless the workflow seals them with
# scripts/fuzz/findings-envelope.sh). Only the target, the exit status, the
# kind of finding, libFuzzer's random seed, its final statistics and the
# input's SHA-256 are printed, besides the CPU model, its crypto-relevant
# flags and the backends browntls-crypto selects on it.
#
# A failing input may be an entry of the target's corpus (restored from an
# earlier run or generated as a seed) rather than a new mutation, so a failing
# target's corpus is moved into FUZZ_FINDINGS too (<target>/corpus.XXXXXX/),
# and nothing that later publishes fuzz/corpus, such as the fuzz workflow's
# corpus cache, can carry the input. Only targets that ran clean keep a corpus
# under fuzz/corpus. Minimization is part of the same success condition;
# its original corpus, diagnostics and artifacts stay private on failure.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 SECONDS TARGET..." >&2
  exit 2
fi
seconds="$1"
shift
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
sanitizer="${FUZZ_SANITIZER:-address}"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
findings="${FUZZ_FINDINGS:-${repo}/fuzz/findings}"
mkdir -p "${findings}"
cd "${repo}/fuzz"
# cargo-fuzz passes its own flags in RUSTFLAGS, which replaces the x86-64-v3
# level that .cargo/config.toml sets, so add the level here
# (docs/Platforms.md). A caller's own target-cpu (native, x86-64-v4) wins.
if [[ "$(uname -m)" == x86_64 && "${RUSTFLAGS:-}" != *target-cpu* ]]; then
  export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C target-cpu=x86-64-v3"
fi
cpu_flags_of_interest='avx2|avx512(f|vl|bw|dq|ifma|vbmi)|vaes|vpclmulqdq|gfni|sha_ni|sha512|aes|pclmulqdq|bmi2|adx'

# Debug assertions also enable overflow checks in the fuzzed code.
build=(cargo "+${toolchain}" fuzz build --release --debug-assertions --sanitizer "${sanitizer}")

echo "::group::Generate seeds"
cargo "+${toolchain}" run --locked --example seed_corpus
echo "::endgroup::"

# The machine and the crypto backends it selects, so that a finding can be
# matched to the code paths that ran (runners differ in CPU). Not sensitive.
cpu_model="unknown CPU"
if [[ -r /proc/cpuinfo ]]; then
  cpu_model="$(sed -n '/^model name/{s/^model name[[:space:]]*: //p;q}' /proc/cpuinfo)"
  cpu_model="${cpu_model:-unknown CPU}"
  cpu_flags="$(sed -n '/^flags/{s/^flags[[:space:]]*: //p;q}' /proc/cpuinfo)"
  echo "CPU: ${cpu_model} ($(nproc) logical CPUs)"
  echo "CPU flags (crypto-relevant): $(tr ' ' '\n' <<< "${cpu_flags}" \
    | { grep -xE "${cpu_flags_of_interest}" || true; } | sort | tr '\n' ' ')"
fi
cargo "+${toolchain}" run --locked --quiet --example cpu_features

failed=()
for target in "$@"; do
  echo "::group::Build ${target}"
  "${build[@]}" "${target}"
  echo "::endgroup::"

  read -r -a extra <<< "$(python3 -B "${repo}/scripts/fuzz/plan.py" matrix --args "${target}")"
  log="${findings}/${target}.log"
  artifacts="${findings}/${target}/"
  failure_artifacts="${artifacts}"
  phase="fuzz run"
  minimize=""
  mkdir -p "${artifacts}"
  echo "Fuzzing ${target} for ${seconds}s"
  set +e
  cargo "+${toolchain}" fuzz run --release --debug-assertions --sanitizer "${sanitizer}" \
    "${target}" "corpus/${target}" -- \
    -max_total_time="${seconds}" \
    -timeout=60 \
    -rss_limit_mb=2048 \
    -print_final_stats=1 \
    -artifact_prefix="${artifacts}" \
    "${extra[@]}" > "${log}" 2>&1
  status=$?
  set -e

  # Statistics are safe to show; the rest of the log is not.
  grep -E '^(INFO: Seed:|stat::|#[0-9]+[[:space:]]+DONE)' "${log}" || true
  if [[ ${status} -eq 0 && "${FUZZ_MINIMIZE:-0}" == 1 ]]; then
    echo "::group::Minimize the ${target} corpus"
    phase="corpus minimization"
    minimize="$(mktemp -d "${artifacts}cmin.XXXXXX")"
    failure_artifacts="${minimize}/artifacts/"
    mkdir -p "${failure_artifacts}"
    # The crash-resistant merge can replace the corpus even after an inner
    # process failed. Keep its original inputs until every check passes.
    # Run on the normal path: cargo-fuzz renames through a tempdir in fuzz/,
    # which need not share a filesystem with FUZZ_FINDINGS.
    if cp -R -- "corpus/${target}" "${minimize}/before" > "${minimize}/copy.log" 2>&1; then
      set +e
      cargo "+${toolchain}" fuzz cmin --release --debug-assertions --sanitizer "${sanitizer}" \
        "${target}" "corpus/${target}" -- -timeout=60 -rss_limit_mb=2048 "${extra[@]}" \
        -verbosity=1 -artifact_prefix="${failure_artifacts}" \
        -merge_control_file="${minimize}/merge-control" > "${minimize}/minimize.log" 2>&1
      status=$?
      set -e
      # cargo-fuzz 0.13.2 reports a failed child but exits zero. libFuzzer's
      # merge can also retry a failed inner process and then exit zero.
      # Keep these diagnostics private, and do not call either case clean.
      if [[ ${status} -eq 0 ]]; then
        if grep -qE '^Failed to minimize corpus:|^MERGE-OUTER: attempt ([2-9]|[1-9][0-9]+)$' \
          "${minimize}/minimize.log" \
          || compgen -G "${failure_artifacts}*" > /dev/null; then
          status=1
        elif grep -q '^MERGE-OUTER: attempt ' "${minimize}/minimize.log" \
          && ! grep -q '^MERGE-OUTER: successful in 1 attempt(s)$' "${minimize}/minimize.log"; then
          status=1
        fi
      fi
    else
      status=$?
    fi
    echo "::endgroup::"
  fi
  if [[ ${status} -eq 0 ]]; then
    rm -f -- "${log}"
    if [[ -n "${minimize}" ]]; then
      rm -rf -- "${minimize}"
    fi
    rmdir "${artifacts}" 2>/dev/null || true
    continue
  fi

  failed+=("${target}")
  kind="unknown"
  for prefix in crash oom timeout leak slow-unit; do
    if compgen -G "${failure_artifacts}${prefix}-*" > /dev/null; then
      kind="${prefix}"
      break
    fi
  done
  echo "::error title=Fuzz finding in ${target}::${target} failed during ${phase} (exit ${status}, ${kind}) on ${cpu_model}. The input and log are withheld from the public log; see fuzz/README.md, Continuous fuzzing."
  # A failed cargo-fuzz rename may already have removed the corpus path.
  # The private pre-minimization snapshot still preserves its inputs.
  if [[ -e "corpus/${target}" || -L "corpus/${target}" ]]; then
    quarantine="$(mktemp -d "${artifacts}corpus.XXXXXX")"
    mv "corpus/${target}" "${quarantine}/"
    echo "The ${target} corpus was moved to the findings directory."
  fi
  for input in "${failure_artifacts}"*; do
    [[ -f "${input}" ]] && echo "input SHA-256: $(sha256sum "${input}" | cut -d' ' -f1)"
  done
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo "Failed targets: ${failed[*]}" >&2
  exit 1
fi
