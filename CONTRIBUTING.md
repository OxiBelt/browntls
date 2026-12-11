# Contributing to browntls

browntls is a Rust TLS library project in initial development. Its crates are
unreleased and have no stable API or support commitment yet. This document is
the source of truth for contributor workflow; [AGENTS.md](AGENTS.md) provides
agent orientation and [Architecture](docs/Architecture.md) the design.

## Repository layout

Root documents describe the project and its policies. Rust crates live in
`crates/`, technical documentation in `docs/`, cross-testing and CI helpers in
`scripts/`, portable repository checks in `tests/scripts/`, the Docker
end-to-end harness in `tests/e2e/`, the Kubernetes revocation test in
`tests/kubernetes/`, cargo-fuzz targets in `fuzz/`, and GitHub automation in
`.github/`. Do not create empty runtime directories to imply an
architecture.

Use repository-relative paths in documentation and contribution descriptions.
State explicitly when a command must run outside the repository root.

## Contribution workflow

1. Identify the affected behavior and applicable policies before editing.
2. Make the smallest coherent change. Discuss architecture separately from
   this repository's initial maintenance setup.
3. Add regression coverage for changed behavior, especially security-sensitive
   checks. Do not remove or suppress tests merely to make CI pass.
4. Update documentation for behavior, compatibility, tooling, and workflow
   changes.
5. Run applicable checks and report failures, omissions, and environmental
   limits.
6. Clean up generated files and resources; review the complete diff before
   landing.

Contributors normally use a branch and pull request. Maintainers may land
explicitly authorized work directly on `main`; the same signing, attribution,
review, and validation rules apply. No automatic merge or publication is
implied.

## Local checks

Run from the repository root with Python 3.11 or newer, Git, and
[actionlint](https://github.com/rhysd/actionlint) 1.7.12 installed:

```sh
python3 -B -m unittest discover -s tests/scripts -p 'test_*.py'
python3 -B tests/scripts/check_markdown_links.py --repo-root .
python3 -B tests/scripts/check_line_width.py --repo-root .
python3 -B tests/scripts/check_rust_line_count.py --repo-root .
python3 -B tests/scripts/check_facade_features.py --repo-root .
python3 -B tests/scripts/check_peer_notices.py --repo-root .
actionlint -shellcheck= -pyflakes=
git diff --check
git diff --cached --check
git show --format= --check HEAD
```

The Markdown check examines Git-tracked files, including newly staged files.
Stage intended additions before checking their links. The checker covers inline
and explicit reference links, images, relative targets, and Markdown anchors;
it is not a complete CommonMark parser. External HTTP(S) and mail links are not
fetched. Each destination is checked once per file, diagnostics quote at most
200 characters of a Markdown value with backslashes and non-printable
characters escaped, and the first 1000 diagnostics found are printed, followed
by the total error count. CI runs the same checks (whitespace with
`git show --check` on the checked-out commit) and pins the downloaded
actionlint archive by SHA-256. Optional shellcheck and pyflakes integrations
are disabled so the documented actionlint result does not depend on
host-installed analyzers.

The line width check fails when a line of a Git-tracked Markdown file, or a
full-line `//`, `///` or `//!` comment of a Git-tracked `.rs` file, is wider
than 80 characters and could be wrapped. A longer line passes when it holds a
single word after its indentation and list marker, such as a long URL or
intra-doc link. YAML front matter, fenced code blocks (also in doc comments),
table rows, headings and link reference definitions are not checked, since
wrapping them would change what renders. Rust code and trailing comments stay
with rustfmt, whose `wrap_comments` option is not available on the stable
toolchain.

The line count check fails when a Git-tracked `.rs` file has more than 1000
lines. It counts every line, including comments, blank lines, tests and
generated tables, and has no exceptions: split a file that would grow past the
limit. CI enforces the limit on every push and pull request in the
`Rust file line limit` job of the repository checks workflow.

The facade feature check reads the manifests of `crates/browntls` and of the
crates it re-exports (`browntls-core`, `browntls-tokio`, `browntls-ktls`) and
fails when a feature of one of them is missing from the facade, is not passed
on, or when the default sets differ. It also fails when a facade feature turns
on a feature of another name in those crates or one the facade deliberately
does not offer (`fuzzing`), when a feature that does not enable `tokio` or
`ktls` names their crate without the `?` of a weak reference
(`browntls-tokio/tls12` instead of `browntls-tokio?/tls12`), and when a
default feature enables an optional crate. Add a feature to the facade in the
same change that adds it to one of those crates.

These checks validate repository maintenance files, not TLS correctness.

Rust checks (the toolchain is pinned by `rust-toolchain.toml`):

```sh
cargo fmt --all --check
rustfmt --edition 2024 --check crates/browntls-core/tests/cases/*.rs crates/browntls-core/tests/cases/*/*.rs
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTFLAGS='--cfg browntls_force_soft' cargo test -p browntls-crypto --locked
```

Accelerated backends for other CPUs are exercised under QEMU user-mode
emulation with `scripts/cross-test.sh <profile> -p browntls-crypto`; the script
header lists the profiles and the Ubuntu packages it needs. CI additionally
runs native aarch64 and riscv64 jobs, `no_std` builds and `cargo deny`.

The entropy checks draw millions of private keys, seeds, nonces, key shares and
handshake secrets from the public generators and test each stream for low
entropy (duplicates, biased bits, per-byte min-entropy and Shannon entropy,
collision entropy, repeated blocks, serial correlation). `cargo test` runs them
at smoke size; CI runs every topic with millions of samples per generator on
x86-64. See [entropy checks](crates/browntls-entropy/README.md):

```sh
BROWNTLS_ENTROPY_SAMPLES=4194304 \
  cargo test -p browntls-entropy --test os_rng -- --nocapture --test-threads=1
```

The Docker end-to-end matrix runs browntls against OpenSSL, GnuTLS, itself and
Go `crypto/tls` (Encrypted Client Hello)
in separate containers for x86-64-v3, aarch64 and riscv64 (natively and under
QEMU with vector crypto). It needs Docker and the musl target of the
architecture; see [Docker end-to-end tests](tests/e2e/README.md):

```sh
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
python3 tests/e2e/e2e.py build --arch amd64
python3 tests/e2e/e2e.py run --arch amd64 --suite openssl
```

The revocation Kubernetes job exercises Tokio clients and a private OCSP
responder. Run the same suite locally with
`python3 -B tests/kubernetes/revocation.py`. See the
[minikube test prerequisites](tests/kubernetes/README.md).

## Commit messages and signatures

All contribution commits must be cryptographically signed. Use Conventional
Commits with an imperative summary:

```text
<type>(<scope>): <subject>
```

Types: `feat`, `fix`, `chore`, `docs`, `ci`, `refactor`, `security`, `tests`,
or `perf`. Choose a responsibility-based scope. Put literal identifiers, paths,
and commands in inline code spans when used in prose. Keep messages portable,
sanitized, and understandable without session-specific artifacts.

```sh
git commit -S
git verify-commit HEAD
```

Verify hosted signatures after pushing. Release tags must also be signed and
verified; see the
[release prerequisites](docs/Maintenance.md#release-prerequisites).

## Portable public references

Keep public contribution records, including commits, issues, pull requests,
comments, and reviews, portable and repository-relevant. Do not reference
session-specific command aliases, absolute host paths, local-only environment
data or artifacts, or private evidence links. Describe the reproducible result
and any validation limits instead of inaccessible execution details.

When supporting context is useful, prefer stable sources that readers can
access publicly: tracked repository files, public GitHub projects, issues,
pull requests, and commits, published security advisories, and official
documentation. If no suitable public source exists, explain the necessary
context inline without citing inaccessible local or private material.
Sanitize all references and descriptions; never expose secrets, personal
data, or undisclosed vulnerability details. Follow [SECURITY.md](SECURITY.md)
for private vulnerability reporting and coordinated disclosure.

## LLM assistance notices

If any LLM agent participated in preparing or reviewing a contribution, disclose
that assistance on each affected commit, issue, comment, pull request, review,
or other account-authored contribution. Review by a person does not remove the
notice requirement. Identify the actual agent; never attribute another tool's
work to Codex.

For every Codex-assisted commit, append this trailer after a blank line:

```text
Assisted-by: Codex <codex@openai.com>
```

For other agents, use an `Assisted-by` trailer identifying the agent, without
inventing an email identity. For comments, PR descriptions, and other prose,
include an equivalent visible notice, such as `Assisted-by: Codex
<codex@openai.com>`. Keep the notice when editing an existing contribution.

## Security requirements

Follow [SECURITY.md](SECURITY.md) for undisclosed findings. Do not expose an
unpatched vulnerability through public issues, PRs, logs, or commit
descriptions.

Treat peer-controlled TLS data and caller-controlled configuration as untrusted.
For relevant changes, describe the trust boundary, attacker-controlled inputs,
failure behavior, compatibility effects, and remaining risks. Preserve
certificate and peer verification, key isolation, protocol state, and bounded
resource use. Never weaken a security default without explicit review, tests,
and documentation.

Do not add externally reachable panics or silently ignore security-sensitive
errors. Split Rust modules by responsibility, keep protocol policy separate from
OS effects, and review files above 750 lines as an advisory signal. No `.rs`
file may exceed 1000 lines; the [local checks](#local-checks) enforce that hard
limit. Do not introduce allocation, dispatch, or synchronization solely to split
a hot path.

First-party Rust must deny unsafe code by default when introduced. Any unsafe,
FFI, or kernel boundary needs a documented narrow exception, safety invariants,
a named non-author reviewer, and relevant Miri, sanitizer, fuzz, or syscall
evidence with applicability limits. Architecture and supported platforms must be
established before claiming those boundaries are safe.

Review direct and transitive dependencies, features, sources, build scripts,
licenses, maintenance, and unsafe code. Security-critical additions and
exceptions need a named owner and tracking issue. Exceptions must be exact,
justified, and time-bounded. Never invent cargo-vet audits or use wildcard
exemptions.

## Independent review

Before landing substantive behavior or safety changes to cryptography, PKI,
parsing, protocol state, concurrency, resource limits, or unsafe/FFI/kernel
boundaries, obtain review by a capable, named non-author person or separate
agent. This applies to behavior-changing mechanical edits too; ordinary prose,
comments, and formatting do not trigger this gate.

The reviewer must inspect the actual diff and materially affected surrounding
code against the intended contract and safety invariants. A separate agent
using the same model is acceptable; changing providers alone establishes
neither independence nor correctness. Record reviewer identity, the reviewed
commit or reproducible diff, findings, verification, and remaining limits in the
task report. Keep public contribution messages portable and sanitized.

Resolve blocking findings and obtain review of material follow-up changes
before landing. If an eligible reviewer is unavailable, continue useful local
preparation and testing, report the gap, and leave affected changes unlanded.
Self-review does not satisfy the gate. Boundary-specific evidence and exception
requirements above still apply.

For delegated work, use the
[subagent delegation skill](.agents/skills/subagent-delegation/SKILL.md).
It defines bounded ownership, evidence reports, model selection, and escalation;
it does not waive contribution, review, signing, or disclosure requirements.

## Tests and temporary resources

Generate test certificates, keys, configurations, and logs per run in temporary
directories. Clean them up on failure where practical. Do not commit real
secrets, generated private keys, build artifacts, or security scan evidence.

Docker and Kubernetes checks must be reproducible
locally and in CI. Rootful and rootless Docker may be used where available;
do not assume that both exist. Account for remote-daemon mount paths, use
run-specific names or labels, and clean up only resources created by the run.
Never use broad prune commands or delete unrelated minikube workloads.

## Pull request checklist

- Explain the behavior change, affected area, and compatibility implications.
- Use signed Conventional Commits and disclose every LLM-assisted contribution.
- Include relevant tests, documentation, and exact validation results or limits.
- Describe security boundaries and independent review for high-risk changes.
- Review dependency, unsafe-code, and release requirements when applicable.
- Remove temporary artifacts and confirm resource cleanup.

Public contributions are made under the repository's
[Apache-2.0 license](LICENSE). The exception is a change to patched
third-party code under `tests/e2e/peer/patched/`: it is made under the
upstream licence that the directory's `NOTICE.md` names.
