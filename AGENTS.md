# Agent guidance

browntls is an independent Rust TLS library project with intended kernel
integration. Its architecture is described in
[Architecture](docs/Architecture.md) and its status in
[Roadmap](docs/Roadmap.md). browntls does not depend on rustls at run time
(rustls is only an interoperability test oracle). Linux kernel TLS offload
exists (`browntls_core::kernel`, `browntls-ktls`); no other kernel mechanism has
been designed yet.

## Source of truth

[CONTRIBUTING.md](CONTRIBUTING.md) governs contribution workflow, validation,
security requirements, signed commits, and LLM assistance notices. Follow it
when this orientation file diverges. See [maintenance](docs/Maintenance.md) for
dependency and release prerequisites and [SECURITY.md](SECURITY.md) for
reporting and disclosure.

Current layout:

- Root Markdown files: project and contributor guidance.
- `crates/browntls-crypto/`: primitives and architecture backends (`unsafe`
  confined to backend, CPU-detection, zeroisation and system-call modules).
- `crates/browntls-pki/`: PKI types and certificate path validation.
- `crates/browntls/`: the facade applications depend on; its library has no
  code of its own. It re-exports `browntls-core` and, by feature,
  `browntls-tokio` (`browntls::tokio`) and `browntls-ktls` (`browntls::ktls`).
  Its `cli` feature builds the `browntls` command-line tool
  (`src/bin/browntls/`; keys, certificates, OCSP, ECH keys, digests, random
  bytes, a TLS and DTLS client and server) over `browntls-crypto` and the
  facade, so that `cargo install browntls --features cli` installs it.
- `crates/browntls-core/`: TLS protocol, provider mount point and providers.
- `crates/browntls-tokio/`: asynchronous Tokio streams over `browntls-core`
  (`TlsConnector`, `TlsAcceptor`).
- `crates/browntls-ktls/`: Linux kernel TLS offload of `browntls-core`
  connections (`KtlsStream`); its `src/sys.rs` is the only other place `unsafe`
  is permitted for kernel TLS system calls. The CLI's Windows OCSP cache
  directory creation has a separate narrow FFI exception documented in
  `CONTRIBUTING.md`.
- `crates/browntls-e2e/`: command-line TLS peer for the Docker end-to-end tests
  (test tooling, not published).
- `crates/browntls-entropy/`: statistical entropy checks of generated keys,
  nonces and handshake secrets (test tooling, not published).
- `docs/`: technical and maintenance documentation.
- `scripts/`: QEMU cross-testing, CI, fuzzing and crates.io release helpers,
  and the OpenSSL benchmark comparison.
- `tests/scripts/`: portable repository checks and their regression tests.
- `tests/e2e/`: Docker end-to-end interoperability matrix and its harness tests.
- `tests/kubernetes/`: certificate revocation test on minikube.
- `fuzz/`: cargo-fuzz targets (own manifest, outside the workspace).
- `.agents/` (linked from `.claude/`): agent skills.
- `.github/`: workflows, contribution templates, and update automation.

## Working principles

Inspect the affected code and policies before editing. Make bounded changes,
preserve documented behavior, and update tests and documentation together.
Report evidence separately from inference, including skipped checks and limits.
Never present successful documentation CI as validation of a TLS implementation.

Delegate only when useful tools are available and the task has a clear boundary.
Parallelize independent investigation; give write tasks non-overlapping
ownership. Require concise evidence and verification from workers. Apply the
mandatory [independent review gate](CONTRIBUTING.md#independent-review) to
substantive behavior or safety changes in sensitive areas. If a suitable
reviewer is unavailable, continue useful preparation and testing but leave
those changes unlanded; report the gap rather than inventing a reviewer.

Use the [subagent delegation skill](.agents/skills/subagent-delegation/SKILL.md)
when delegation materially helps. It supports GPT and Claude workers in the
same application and is also discoverable by Codex and Claude Code. Keep roles
capability-based; resolve permitted model choices against the active runtime
rather than assuming particular model names or subscription capabilities exist.

Start security review from a trustworthy baseline and cover the change plus
affected surrounding surfaces. Expand coverage when evidence warrants it;
record gaps explicitly. Do not run a monolithic repository scan by default.

## Attribution and disclosure

Every LLM-assisted commit and account-authored issue, comment, PR, or review
needs the assistance notice required by CONTRIBUTING.md. Keep commit context
portable: no absolute host paths, session aliases, private evidence links,
credentials, or undisclosed vulnerability details. When additional context is
useful, prefer publicly accessible tracked repository files, GitHub projects,
issues, pull requests and commits, published security advisories, and official
documentation. If no suitable public reference exists, explain the context
inline without citing inaccessible local or private material. Follow the full
[public reference policy](CONTRIBUTING.md#portable-public-references).

For validated report-worthy vulnerabilities, use one private repository advisory
per finding until disclosure is authorized. Preview the exact payload and obtain
explicit approval before submitting or publishing an advisory. Verify identity,
repository, immutable source revision, duplicates, permissions, and visibility;
read back writes. Do not request a CVE unless explicitly authorized. If private
reporting is unavailable, stop that submission rather than using a public issue.
