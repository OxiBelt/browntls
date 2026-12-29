# Contributing to browntls

browntls is a Rust TLS library project in initial development. Its crates are
released on crates.io as 0.x versions without a stable API; the
[support policy](SECURITY.md#supported-versions) covers the latest release
only. This document is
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
limit. CI enforces the limit in the `Rust file line limit` job of the
repository checks workflow.

The facade feature check reads the manifests of `crates/browntls` and of the
crates it re-exports (`browntls-core`, `browntls-tokio`, `browntls-ktls`) and
fails when a feature of one of them is missing from the facade, is not passed
on, or when the default sets differ. It also fails when a facade feature turns
on a feature of another name in those crates or one the facade deliberately
does not offer (`fuzzing`), when a feature that does not enable `tokio` or
`ktls` names their crate without the `?` of a weak reference
(`browntls-tokio/tls12` instead of `browntls-tokio?/tls12`), and when a
default feature enables an optional crate. The `cli` feature of the
command-line tool is the one facade feature of its own: the optional
dependencies only it enables (`clap`, the `tokio` runtime and others) are
the tool's, not crates behind the facade, and it must not be a default. Add
a feature to the facade in the same change that adds it to one of those
crates.

These checks validate repository maintenance files, not TLS correctness.
The five Python repository checks bound each input file to 1 MiB and each
check's total file input to 64 MiB. Git-tracked path inventories are limited
to 10,000 entries and 4 MiB. Oversized or nonregular inputs fail the check;
line-width and Rust line-count checks continue to skip deleted files and
symlinks. Diagnostics are limited to the first 1,000 entries, with an omitted
count where applicable. These rules apply to a static checkout; do not change
files concurrently while running the checks.

Rust checks (the toolchain is pinned by `rust-toolchain.toml`):

```sh
cargo fmt --all --check
rustfmt --edition 2024 --check crates/browntls-core/tests/cases/*.rs crates/browntls-core/tests/cases/*/*.rs
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
RUSTFLAGS='-C target-cpu=x86-64-v3 --cfg browntls_force_soft' cargo test -p browntls-crypto --locked
```

`.cargo/config.toml` builds x86-64 with `-C target-cpu=x86-64-v3`, the
minimum level that browntls-crypto and browntls-pki accept
([supported platforms](docs/Platforms.md)). An explicit `RUSTFLAGS` replaces
that setting, so it must name the level itself on x86-64, as above (drop the
`-C` option on aarch64 and riscv64).

Accelerated backends for other CPUs are exercised under QEMU user-mode
emulation with `scripts/cross-test.sh <profile> -p browntls-crypto`; the script
header lists the profiles and the Ubuntu packages it needs. CI additionally
runs native aarch64 and riscv64 jobs, native Clippy and test jobs on Windows
(x86-64 and arm64) and macOS (Apple silicon), `no_std` builds and
`cargo deny` ([supported platforms](docs/Platforms.md)).

The entropy checks draw millions of private keys, seeds, nonces, key shares and
handshake secrets from the public generators and test each stream for low
entropy (duplicates, biased bits, per-byte min-entropy and Shannon entropy,
collision entropy, repeated blocks, serial correlation). `cargo test` runs them
at smoke size; CI runs every topic with millions of samples per generator on
Linux x86-64 only. On Windows and macOS, whose `OsRng` reads the system
generator through the `getrandom` crate, they run at smoke size only, in the
Rust workflow's native test jobs. See
[entropy checks](crates/browntls-entropy/README.md):

```sh
BROWNTLS_ENTROPY_SAMPLES=4194304 \
  cargo test -p browntls-entropy --test os_rng -- --nocapture --test-threads=1
```

The Docker end-to-end matrix runs browntls against OpenSSL, GnuTLS, itself and
Go `crypto/tls` (Encrypted Client Hello)
in separate containers for x86-64-v3, aarch64 and riscv64 (natively and under
QEMU with vector crypto), on Linux runners only; it does not run on Windows or
macOS, whose CI coverage is the Rust workflow's native Clippy and test jobs.
It needs a Linux host with Docker and the musl target of the architecture; see
[Docker end-to-end tests](tests/e2e/README.md):

```sh
python3 -B -m unittest discover -s tests/e2e -p 'test_*.py'
python3 tests/e2e/e2e.py build --arch amd64
python3 tests/e2e/e2e.py run --arch amd64 --suite openssl
```

The revocation Kubernetes job exercises Tokio clients and a private OCSP
responder, on a Linux x86-64 runner only. Run the same suite locally with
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
The CLI's Windows OCSP cache has one exception: its private-directory creation
module uses `CreateDirectory2W` with a protected owner ACL and path-redirection
rejection in the same operation. It retains the returned no-delete guard while
opening and checking the operational directory handle.
Where that API is unavailable, it calls `CreateDirectoryW` only under a
strictly checked creation parent. It keeps the descriptor and UTF-16 path
alive for each call, rejects both reported `CreateDirectory2W` failure-handle
values, and retains open ancestor handles. The CLI otherwise denies unsafe
code.
Maintainer `piquark6046` owns this exception and will re-evaluate it by
2027-03-31; its tracking record is private under the security policy.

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

## Crates.io releases

Publishing is reserved to maintainers and needs an explicit decision to
release; permission to commit or push is not one. The published crates are
the six library crates, `browntls-crypto`, `browntls-pki`, `browntls-core`,
`browntls-tokio`, `browntls-ktls` and the facade `browntls`, which also
ships the command-line tool (`CRATES` in
[`scripts/release/release_contract.py`](scripts/release/release_contract.py),
in dependency order). They are versioned together and upload from GitHub
Actions with crates.io
[Trusted Publishing](https://crates.io/docs/trusted-publishing): crates.io
exchanges the workflow's OpenID Connect identity for a token that lasts
30 minutes, and no registry token is stored in the repository.

Git always holds the fixed development version `0.0.0-dev` and
`publish = false`; the release version comes from the tag alone. The release
workflows stage the tagged version in a disposable worktree instead: they
replace `0.0.0-dev` with the tag's version in the root manifest and
`Cargo.lock`, set `publish = ["crates-io"]` in the manifests of the
published crates only, and package them there. In the Rust workflow, the
`Development version of the pull request's commits` job checks every commit of
a pull request for that contract, and the
`Release contract and crate packages` job packages and builds the crates from
their archives the way a release does.

1. Prepare a release pull request with one `## X.Y.Z` (or
   `## X.Y.Z-alpha.N`, `-beta.N`, `-rc.N`) section in
   [CHANGELOG.md](CHANGELOG.md), named after the version to release. Its
   text becomes the release notes.
2. Merge it and wait for successful `push` runs on its exact `main` commit
   of Repository checks, Rust, Docker E2E and Revocation Kubernetes.
3. Push a signed annotated tag named after the version, without a `v`:
   `git tag -s X.Y.Z -m X.Y.Z && git push origin X.Y.Z`. A tag is
   immutable: fix a mistake with a new version, never a retag.
4. The `Prepare release draft` workflow (`prepare-release-draft.yml`) runs
   the preflight (`release-preflight.yml`): GitHub must verify the tag's
   signature, the CI runs above must have passed, and the crates must
   stage, package and build from their archives with all features, on
   glibc and again in Alpine Linux (musl) containers on x86-64 and
   aarch64, where the archives must be byte for byte the glibc ones. It
   then creates a draft GitHub release with the changelog section; its job
   summary lists the SHA-256 of every crate archive.
5. Review the draft and publish it, then approve the `crates-io`
   deployment of the run that starts. Together they are the approval to
   upload.
   `Publish crates` (`publish-crates.yml`) runs the preflight again,
   checks that the release is immutable and matches the tag and changelog,
   reproduces the archives and compares their digests with the preflight's
   before it asks crates.io for a token, and uploads the crates that the
   official index does not have yet, in dependency order. It then waits for
   every crate's index checksum to equal the staged archive's.

Use **Re-run all jobs** after a transient failure: a version already in the
index with the same checksum counts as published and is skipped, so a
re-run finishes a partial upload. Wait a few minutes first: the index can
lag behind an upload, and a crate it does not show yet is uploaded again
and refused as existing. A version in the index with another
checksum, or yanked, fails the run and needs investigation.

### Repository and crates.io settings

These settings live outside the repository and are made by a maintainer:

- GitHub environment `crates-io` (Settings, Environments), with deployment
  limited to tags matching `[0-9]*.[0-9]*.[0-9]*` and the maintainers as
  required reviewers. Anyone with write access can publish a draft
  release, so the reviewers are what keeps the upload to maintainers.
- Immutable releases enabled (Settings, General, Releases). The publish
  workflow refuses a release that is not immutable.
- A tag ruleset for `[0-9]*` that restricts creation to maintainers and
  blocks updates and deletions.
- On crates.io, for each published crate, a Trusted Publisher (the crate's
  Settings, Trusted Publishing, Add, GitHub) with owner `OxiBelt`,
  repository `browntls`, workflow filename `publish-crates.yml` and
  environment `crates-io`, and then **Trusted Publishing only**, which
  stops API tokens from publishing new versions of the crate.

### First release

crates.io does not let Trusted Publishing create a crate: the first upload of
each crate needs an API token, and a Trusted Publisher can only be added to a
crate that exists. crates.io also accepts at most five new crates in a burst
and one more every ten minutes, so the sixth crate waits. For the first
release, after the draft exists (step 4), from a clean Linux checkout of the
tag with the canonical `origin` and a current `origin/main`:

```sh
version=0.1.0
release_tmp="$(mktemp -d)"
python3 -B scripts/release/release_contract.py stage "$version" \
  "$(git rev-parse HEAD)" --local \
  --stage-dir "$release_tmp/stage" --target-dir "$release_tmp/target" \
  --notes-output "$release_tmp/notes.md" \
  --digest-output "$release_tmp/crates.sha256"
cat "$release_tmp/crates.sha256"
```

Compare the digests with the draft's job summary; they must be equal. Create
a crates.io API token with the `publish-new` and `publish-update` scopes,
limited to `browntls` and `browntls-*`, that expires within a day, and
upload from the staging directory:

```sh
cd "$release_tmp/stage"
CARGO_REGISTRY_TOKEN=... cargo publish --locked --allow-dirty --no-verify \
  --registry crates-io --target-dir "$release_tmp/target" \
  -p browntls-crypto -p browntls-pki -p browntls-core -p browntls-tokio \
  -p browntls-ktls
# Ten minutes later (the new-crate limit):
CARGO_REGISTRY_TOKEN=... cargo publish --locked --allow-dirty --no-verify \
  --registry crates-io --target-dir "$release_tmp/target" -p browntls
```

Revoke the token, remove the worktree with
`git worktree remove --force "$release_tmp/stage"`, add the Trusted
Publishers and turn on Trusted Publishing only (above), and publish the
draft. The workflow finds every crate in the index with the same checksum
and uploads nothing; the next release is the first OIDC upload.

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
