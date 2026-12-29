# Maintenance

## Current baseline

browntls has a Cargo workspace (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls`, the facade `browntls` that
re-exports the last three and ships the `browntls` command-line tool behind
its `cli` feature, and the unpublished test tools `browntls-e2e` and
`browntls-entropy`) described in [Architecture](Architecture.md). The six
library crates are released together on crates.io from 0.1.0 by the release
workflows (see
[release prerequisites](#release-prerequisites)).
The [contributor guide](../CONTRIBUTING.md) owns workflow and commit rules;
the [security policy](../SECURITY.md) owns disclosure and support.

These conventions adapt [OxiBelt](https://github.com/OxiBelt/OxiBelt)'s
separation of contributor policy, agent orientation, technical documentation,
and evidence. They do not import its proxy, WAF, image, or beta-promotion
contracts.

## Routine maintenance

Review dependency and GitHub Actions updates weekly. Dependabot covers GitHub
Actions, the Cargo workspace, and the digest-pinned base images of the
[Docker end-to-end](../tests/e2e/README.md) peers, of the
[Kubernetes revocation test](../tests/kubernetes/README.md) and of the Alpine
container of the musl CI jobs (`scripts/ci/musl.Dockerfile`). The Ubuntu peers
cover the two current LTS releases, 24.04 (for its OpenSSL 3.0) and 26.04, and
receive digest updates only; a new LTS release is added by hand.
The end-to-end peers install the distribution's current OpenSSL and GnuTLS
packages when built, so their exact versions can change between runs; each job
summary records them. Review generated changes before merging; there is no
automatic merge policy.

Run repository checks for every change. Review weekly scheduled failures, update
documentation when tools or workflows change, and report unrun checks
accurately. Use independent qualified batches rather than letting an unrelated
blocker hide completed work. Keep exact deferred versions, reasons, owners, and
tracking issues.

Pin third-party Actions to full commit SHAs with release comments. Pin
downloaded tools to explicit versions and verified SHA-256 checksums from
official upstream releases. Review workflow permissions and PR input handling;
do not expose secrets or use privileged PR execution for untrusted changes.

GitHub private vulnerability reporting must be enabled before advertising its
reporting link. Recheck it after repository setting changes. Hosted branch rules
and other security features require a separate decision; these documents do not
claim they are configured.

### Workflow triggers

A commit of a branch in this repository is tested once, by its `push` run, even
when a pull request is open for it. Repository checks, Rust, Docker E2E,
DTLS CID route Kubernetes, QUIC multipath Kubernetes and Revocation Kubernetes
also start on `pull_request`, but there each job skips itself unless the pull
request comes from a fork, whose pushes do not run here:

```yaml
if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name != github.repository
```

Give every new job of a workflow with both triggers this condition. A job with
`needs` is skipped together with the job it needs and does not repeat it.

- A push run tests the branch as pushed, not merged with its base. Bring a
  branch up to date with `main` when changes there could interact with it; the
  `push` run on `main` tests the merged result.
- The jobs that need the pull request itself still run on that event only: the
  Fuzz workflow, and the Rust workflow's
  `Development version of the pull request's commits`.
- Entropy is the other way round. It has a path filter, and a branch push does
  not compare with the pull request's base, so it can miss the pull request's
  changes. Entropy therefore runs on every matching pull request, and on pushes
  to `main` and tags only.
- GitHub reports a skipped job as successful. Before making one of these jobs a
  required status check, make sure that the skipped `pull_request` job cannot
  satisfy it ahead of the `push` job of the same name.

## Rust workspace requirements

The workspace was introduced with the toolchain pin (now Rust 1.101.0, also the
MSRV), a committed `Cargo.lock` used with `--locked`, format/Clippy/test/doc
CI, QEMU and native multi-architecture test jobs, `no_std` builds, and
`cargo deny` (advisories, licenses, bans, sources) with a checksum-pinned
binary. `cargo deny` reads the same RustSec database as `cargo audit`; a
separate `cargo audit` job is not added because no upstream-published checksum
is available for its release binaries. Outstanding items are tracked in the
[roadmap](Roadmap.md#governance-gaps): `cargo vet` admission, continuous
fuzzing, and named independent review of `unsafe` code and cryptography.

### Independent manifests and lockfiles

| Manifest | Lockfile | Checked by |
|---|---|---|
| `Cargo.toml` (workspace) | `Cargo.lock` | Every Rust CI job with `--locked`; `cargo deny` |
| `fuzz/Cargo.toml` (cargo-fuzz project, outside the workspace) | `fuzz/Cargo.lock` | The stable fuzz-harness CI job and the Fuzz workflow with `--locked`; `cargo deny` with the same `deny.toml` |

Dependabot covers both. The fuzz project's extra dependencies (`libfuzzer-sys`
and its build-time `cc`, `arbitrary`, `rcgen`, and the RustCrypto crates the
crypto targets use as differential oracles, the same set as
`browntls-crypto`'s dev-dependencies) are development tooling:
`safe-to-run` is the bar once `cargo vet` is adopted. `libfuzzer-sys` carries
LLVM's libFuzzer (C++, NCSA licence), which `deny.toml` admits for the exact
locked version of that crate only; the exception is due for review by
2027-05-15 and has to be revisited whenever the version changes.

### Optional compression dependencies

The `zlib`, `brotli` and `zstd` features of `browntls-core` pull in
`miniz_oxide` (with `adler2`), `brotli` (with `brotli-decompressor`,
`alloc-no-stdlib`, `alloc-stdlib`) and `ruzstd` (with `twox-hash` for the
Zstandard content checksum). All are pure Rust from
crates.io, have no build script and no native code, and carry licences already
on the allow list. As used here, `miniz_oxide`, `adler2`, `brotli-decompressor`
and the two `alloc-*` crates forbid `unsafe`, and the `brotli` encoder has none
outside its unused FFI module; `ruzstd` contains `unsafe` in its decoder ring
buffer. The optional `twox-hash` dependency is MIT-licensed and uses unsafe
for fixed-width byte views and unaligned reads. Only its `xxhash64` feature
is enabled. The codecs parse peer-controlled data during the handshake, so
they are
runtime dependencies (`safe-to-deploy`), are reached only when a feature is
enabled, and run under the length limits described in
[Architecture](Architecture.md#certificate-compression-rfc-8879) and under the
`cert_decompress` fuzz target. None has a `cargo vet` audit yet.

### Command-line tool dependencies

The `browntls` binary (the `cli` feature of the `browntls` package) parses
its command line with `clap` (with `clap_builder`,
`clap_lex`, `strsim` for suggestions, the `anstream`/`anstyle` family and
`colorchoice` for coloured help, `is_terminal_polyfill`, `utf8parse`,
`once_cell_polyfill`, and `anstyle-wincon` on Windows), derives the parser
with the `clap_derive` procedural macro (`heck`, and the `proc-macro2`,
`quote` and `syn` crates the workspace already uses), and writes completion
scripts with `clap_complete`. All are MIT or Apache-2.0 (`strsim` MIT
only), from crates.io, and on the allow list; the `wrap_help` feature is
left off so that `terminal_size` and its system-call layer are not pulled
in. They are optional dependencies that only the `cli` feature turns on,
which is not a default: the library does not use them, an application that
depends on `browntls` does not build them, and they handle the tool's own
arguments, not peer or file data. They reach users of
`cargo install browntls --features cli` as runtime dependencies of the tool
(`safe-to-deploy` for the binary). The `browntls` binary reads keys and
other inputs with the workspace's own parsers (`browntls-crypto`,
`browntls-pki`). None has a `cargo vet` audit yet.

`browntls connect` and `browntls serve` add `tokio` (with `rt`, `net`,
`io-util`, `io-std`, `time`, `macros` and `sync`) and the facade's `tokio`
and `tls12` features. Tokio and its macro crate are already in the
workspace through `browntls-tokio` and its tests, so the lock file gains no
new package.

### RustCrypto ML-DSA dependency

The `rustcrypto` feature of `browntls-core` makes `ml-dsa` (FIPS 204, from
the RustCrypto signatures repository, `Apache-2.0 OR MIT`, locked at 0.1.2)
an optional runtime dependency. It backs the RustCrypto provider's
ML-DSA verification of certificate, CRL and OCSP signatures (RFC 9881; see
[Architecture](Architecture.md#ml-dsa-certificate-verification-rustcrypto-provider))
and, through `rustcrypto::KEY_PROVIDER_WITH_ML_DSA` and
`rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`, the signing and
verification of TLS 1.3 handshake signatures (`draft-ietf-tls-mldsa-06`),
so it handles private keys. Both are in the RustCrypto provider's
defaults. The default `native`
provider uses `browntls_crypto::mldsa` for both and does not use the crate
at run time; it stays a dev-dependency there as the independent oracle of
the native tests, with or without `rustcrypto`.

It is used with default features off and with `alloc`, `rand_core` and
`zeroize`. `alloc` stores the decoded keys (with the expanded public
matrix, up to 56 KiB for ML-DSA-87) and the decoded signature on the heap;
`rand_core` enables hedged signing, which takes its 32 random bytes from
the operating system (`getrandom`) through an adapter in the provider and
fails without them. `pkcs8` and
`getrandom` stay off: the crate's PKCS #8 support reads only the `seed`
form of RFC 9881 private keys, so the provider parses the RFC 9881 encoding
itself. It loads the `seed`, `expandedKey` and `both` forms (the `both`
key only when its expanded key is the one its seed derives), as the native
provider does.

The crate offers no checked decoding of an expanded key: its deprecated
`from_expanded` accepts any `t0` and `tr` and panics on out-of-range
coefficients. The provider therefore checks an `expandedKey` before it
calls that decoder (`crypto/rustcrypto/sign_mldsa/expanded.rs`): the range
of the `s1` and `s2` coefficients, and `t0` and `tr` against the values
recomputed from `rho`, `s1` and `s2`. That is about 300 lines of ML-DSA
arithmetic of the provider's own (the NTT, `ExpandA`, `Power2Round` and
the bit packing of FIPS 204), written without branches, memory accesses
or divisions that depend on the secret values (its masks pass through a
best-effort value barrier; the generated code has not been inspected), and
a second user of the deprecated decoder's contract: re-review both when
the `ml-dsa` version changes (a release with a checked decoder would
replace them). Three things hold it to the other implementations. A key
loads only if the public key the crate derives from it equals the one the
provider computed. The provider's unit tests recompute the `t0` and `tr`
of keys the crate generated and, with the native provider enabled, compare
the two loaders on keys that no seed yields (other coefficients, in range
or not, with `t0` and `tr` to match). And the cross-provider tests and the
`tls_config` fuzz target compare the two loaders on generated keys, the
RFC 9881 examples and damaged copies of them.

The checks hash with `shake` (SHAKE128 for the matrix, SHAKE256 for `tr`;
`MIT OR Apache-2.0`, from the RustCrypto XOFs repository, locked at
0.1.0), which is now a direct optional dependency of the `rustcrypto`
feature, with default features off. It was already in that feature's
runtime tree as the hash of `ml-dsa` and `ml-kem`, so the direct
dependency adds no crate and changes no version (`Cargo.lock` gains one
edge).

Two properties of the crate are weaker than those of
`browntls_crypto::mldsa` and are documented on
`rustcrypto::sign::MlDsaSigningKey`. Zeroisation is partial: `zeroize`
wipes the stored signing key on drop, the seed a key is derived from and
the SHAKE states, but not the temporaries of key derivation and signing
(`rho'`, the per-signature randomness, `rho''`, the mask `y` and others),
and loading moves the expanded key by value on the stack; the native
implementation wipes its signing temporaries (though not its SHAKE
states). And the crate builds its
values on the stack: in measurements of ML-DSA-87 on x86-64 hosts, one
verification needed about 64 to 80 KiB of stack (the native verifier
needs under 32 KiB), signing about 100 to 145 KiB in optimised builds and
up to about 512 KiB in an unoptimised one, and loading a key between
about 260 and 430 KiB optimised and up to about 1.25 MiB unoptimised.
Targets without stack guard pages do not detect an overflow.
The crate is pure Rust with no build script and contains no `unsafe` code
(its manifest forbids it). Its dependencies
(`crypto-common`, `ctutils`, `hybrid-array`, `module-lattice`, `shake` with
`keccak`, `signature`, and with these features `rand_core` and `zeroize`)
are already in the `rustcrypto` runtime tree through `ml-kem`, `sha3` and
the other RustCrypto crates, so `ml-dsa` is the only crate the feature adds
(`cargo tree -e normal` with `std,rustcrypto`, before and after; enabling
the signing features added no crate). As the provider's other RustCrypto
crates, it is a runtime dependency of that feature only (`safe-to-deploy`)
and has no `cargo vet` audit yet.

Owner: the project owner, who approved the addition and asked for the
`expandedKey` checks. Track both in
[issue #236](https://github.com/OxiBelt/browntls/issues/236), which lists
the open review items (`cargo vet`, re-review of the crate and of the
provider's checks on version changes).

### RustCrypto SLH-DSA and brainpool dependencies

The `rustcrypto` feature of `browntls-core` also makes `slh-dsa` (FIPS 205,
from the RustCrypto signatures repository, locked at 0.2.0), `bp256` and
`bp384` (brainpoolP256r1 and brainpoolP384r1, from the RustCrypto
elliptic-curves repository, locked at 0.14.0) and `ecdsa` (locked at
0.17.0) optional runtime dependencies, all `Apache-2.0 OR MIT`. They back
the RustCrypto provider's verification of RFC 9909 SLH-DSA and RFC 10073
composite ML-DSA certificate, CRL and OCSP signatures, which is in that
provider's defaults (see
[Architecture](Architecture.md#slh-dsa-and-composite-ml-dsa-certificate-verification-rustcrypto-provider)):
`slh-dsa` for the 24 SLH-DSA algorithms, and the brainpool crates for the
two composites with a brainpool ECDSA component. The provider only
verifies with them, so they never handle private keys. The default
`native` provider does not use them at run time; they were already
dev-dependencies of `browntls-crypto` (and `slh-dsa` of `browntls-pki`), as
test oracles.

`slh-dsa` is used with default features off: no `alloc` (it verifies on
the stack), no `pkcs8` encoding (the provider takes the raw key from the
certificate) and no `zeroize`. Pure SLH-DSA uses the crate's verification
with a context; HashSLH-DSA has no verification in version 0.2, so the
provider builds the M′ of FIPS 205 Algorithms 23/25 itself and calls
`slh_verify_internal` (Algorithm 20), which the crate publishes, hidden from
its documentation, for known-answer tests. Re-check that function when the
version changes (a release with HashSLH-DSA verification would replace
it); the provider's unit tests and the differential tests against
`browntls_crypto::slhdsa` catch a change in its behaviour. The brainpool
crates are used with `arithmetic` and `ecdsa` only (no `pkcs8`, `std` or
signing digests). They do not re-export the generic ECDSA verifying key,
so `ecdsa` is named directly, with `algorithm` and `der`; it was already
in the `rustcrypto` runtime tree through `p256`, `p384` and `p521`, at the
same version.

`cargo tree -e normal` with `std,rustcrypto`, before and after, shows five
added crates: `slh-dsa`, `bp256`, `bp384`, and `zerocopy` with its
procedural macro `zerocopy-derive` (0.8.66, `BSD-2-Clause OR Apache-2.0 OR
MIT`), which `slh-dsa` uses to lay out its hash addresses. Both `zerocopy`
crates were already in `Cargo.lock` through other packages, so the lock
files gain only the `browntls-core` dependency edges and no version.
`zerocopy` contains `unsafe` code (its purpose is checked transmutation)
and has a build script that detects the compiler version; `slh-dsa`,
`bp256`, `bp384` and `ecdsa` contain none (the elliptic-curve crates and
`ecdsa` forbid it), and `slh-dsa` has no build script. `slh-dsa` also turns
on the `db` feature of `const-oid` (a table of named object identifiers,
already a dependency at the same version). As the provider's other
RustCrypto crates, they are runtime dependencies of that feature only
(`safe-to-deploy`) and have no `cargo vet` audit yet.

### Tokio dependency

The workspace requires `tokio` 1.53 or later (`[workspace.dependencies]` in
the root manifest; the fuzz project repeats the bound). The lower bound is the
newest of Tokio's long-term support lines, which receive backported fixes for
at least a year: 1.53.x is supported until September 2027 (1.51.x until March
2027; 1.47.x ended in September 2026). Raise the bound when Tokio names a
newer LTS line, and before the line it names ends. `Cargo.lock` holds the
newest release, so CI's `Tokio lower bound` job also builds and tests
`browntls-tokio` and `browntls-ktls` (its `tokio` feature) against the first
release of the bound.

`browntls-tokio` uses `tokio`'s I/O traits (`AsyncRead`, `AsyncWrite`,
`AsyncBufRead`, `ReadBuf`), which need no `tokio` feature, and the runtime is
the application's. Its default `coop` feature enables `tokio`'s `rt` feature
for the task budget (`tokio::task::coop`); `rt` compiles the runtime's code
but adds no dependency. Either build of `tokio` pulls in
`pin-project-lite` only (MIT, and Apache-2.0 OR MIT); both are pure Rust, and
`tokio` contains `unsafe` code (none of it reached by browntls data parsing,
which stays in `browntls-core`). It is a runtime dependency (`safe-to-deploy`)
of `browntls-tokio`, and of `browntls-ktls` with its `tokio` feature (below),
with no `cargo vet` audit yet. The test-only
features (`rt`, `rt-multi-thread`, `macros`, `net`, `io-util`, `time`,
`test-util`, adding `mio`, `socket2`,
`bytes` and `tokio-macros`) and `tokio-rustls` with rustls's `ring` provider
are dev-dependencies (`safe-to-run`). The optional `tokio` feature of
`browntls-ktls` (`AsyncKtlsStream`, Linux only) enables Tokio's `net`, which
adds `mio` (MIT) and `socket2` (MIT OR Apache-2.0), both on `libc`, as runtime
dependencies of that feature alone, also without a `cargo vet` audit yet.
`browntls-ktls` itself depends on `libc` (MIT OR Apache-2.0, Linux only, without
default features) for its kernel TLS system calls (`src/sys.rs`), a runtime
dependency whatever its features, also without a `cargo vet` audit yet.
Each of the two crates' manifests carries the
metadata a crates.io release needs (description, documentation, readme,
keywords, categories, an `include` list and the licence file). Like the
rest of the workspace they keep `publish = false` in Git; the release
workflows publish them from a staged copy (below).

### Facade crate

`browntls` (`crates/browntls`) is the crate applications depend on. Its
library has no code of its own and, without the `cli` feature of the
command-line tool ([above](#command-line-tool-dependencies)), no
dependency outside the workspace: it re-exports
`browntls-core` and, by feature, `browntls-tokio` and `browntls-ktls`
([Architecture](Architecture.md#facade-crate-browntls)), so its dependency
graph is theirs and it adds no crate to the dependency review. With the
`tokio` feature it brings in what `browntls-tokio` needs, with `ktls` what
`browntls-ktls` needs, and with both also `browntls-ktls`'s `tokio`
feature (above). Its dev-dependencies (`tokio` with test features, `rcgen`)
are ones other workspace crates already use (`safe-to-run`).

- Keep its feature table in step with the crates behind it:
  `tests/scripts/check_facade_features.py` fails in the repository checks
  otherwise ([contributor guide](../CONTRIBUTING.md#local-checks)).
- A new library crate that applications should reach joins the facade as an
  optional dependency and a module, with its features forwarded; it does
  not become a second crate for applications to add.
- The workspace crates depend on each other by exact version
  (`=0.0.0-dev` in `[workspace.dependencies]` in Git, the release version in
  a published crate), so one version of `browntls` resolves to exactly one
  version of each crate behind it, and a fix in one of those crates reaches
  applications only through a new version of `browntls`. The six library
  crates are versioned together.
- Its manifest carries the same crates.io metadata as the two crates above,
  and so do those of `browntls-core`, `browntls-crypto` and `browntls-pki`.
  The `include` lists keep tests and test vectors out of the packages: with
  them `browntls-crypto` came to 15 MB, over the 10 MB crates.io upload
  limit.

### Fuzzing

[`fuzz/`](../fuzz/README.md) holds cargo-fuzz targets for the handshake
message codecs, the record deframer, certificate decompression, PEM, X.509
path validation, CRLs and the client and server connections, and API-sequence
targets grouped by topic of the public API, which together must reach every
public function of the library crates other than `browntls-ktls` (and other than
the facade `browntls`, which defines none; checked in CI by
`scripts/fuzz/api_coverage.py`; the few exemptions are listed with their reasons
in `fuzz/api-coverage-exemptions.txt`). CI builds the harnesses with the pinned
stable toolchain and runs them over generated seeds; the Fuzz workflow fuzzes
the targets as a matrix with a pinned nightly toolchain: briefly on pull
requests for the targets whose sources changed, and weekly for twenty minutes
per target on one x86-64 runner, keeping corpora in the Actions cache. The
nightly toolchain and `cargo-fuzz` versions are pinned in the workflow and
upgraded explicitly. Longer campaigns are still run by hand and recorded with
the change they support: revision, toolchain, targets, duration and outcome. A
crash is handled as a potential vulnerability under
[SECURITY.md](../SECURITY.md); inputs and reports go to the private evidence
repository below, never to public issues, logs or CI artifacts in plaintext,
which is why a failing CI job prints only the target, the kind of finding and
the input's hash, uploads its findings only encrypted to the maintainers'
recipient certificate (`FUZZ_FINDINGS_RECIPIENT`, see
[fuzz/README.md](../fuzz/README.md#continuous-fuzzing)), and saves no corpus to
the Actions cache, which pull requests can read (the failing input may be a
corpus entry).

### Unicode tables

The text preparation of SRP (SASLprep, Unicode 3.2) and TLS-PWD (the PRECIS
OpaqueString profile, current Unicode) reads tables in
`crates/browntls-core/src/unicode/` that
`scripts/unicode/generate_tables.py` generates, with the test oracles beside
them. The Unicode 3.2 tables come from Python's frozen `ucd_3_2_0` database
and `stringprep` module. The current-version tables come from the Unicode
Character Database files of a pinned ICU release, fetched from GitHub and
checked against SHA-256 digests in the script; they are Unicode 18.0 (ICU
79.1). Regenerate them for a new Unicode version: update the release tag,
the version and the digests, run the script, and review the changed code
points, since a newly assigned code point stops being refused as unassigned.

The original prerequisites, which remain the bar for each new crate or
boundary:

- Public purpose and layout, supported platforms, feature matrix, MSRV, and
  pinned Rust toolchain. Keep toolchain and dependency upgrades explicit.
- A documented lockfile policy and reproducible resolution for CI. Inventory
  every independent manifest, lockfile, vendored source, and native dependency.
- Runnable format, Clippy, unit, integration, and documentation checks. Test the
  MSRV and supported feature combinations; add fuzzing for untrusted parsers and
  protocol state before exposing them as supported behavior.
- `cargo audit`, `cargo deny` advisory/license/source checks, and `cargo vet`
  admission with real evidence. Use `safe-to-deploy` for runtime dependencies
  and `safe-to-run` for development/build-only dependencies. Define exact
  exception ownership and expiry instead of broad bypasses.
- Unsafe-code policy and independent review appropriate to the implemented
  kernel, FFI, crypto, or syscall boundaries. Add platform integration gates
  alongside those implementations; minikube availability alone is not coverage.
- Cargo update automation for each actual dependency graph. Add other
  ecosystems, container images, or vendored sources when introduced.

In the current maintainer environment, run Cargo or pnpm commands through the
privileged command channel when using local caches. Set `CARGO_TARGET_DIR` to
`/tmp/rust/target`. This is an execution-environment convention, not a
dependency on that host path in source code or CI; CI must use its own temporary
directory.

## Release prerequisites

Publishing needs an explicit decision to release and a maintainer who can
push a version tag and publish a GitHub release. Do not infer permission to
publish from permission to commit or push source. The release automation
(`scripts/release/`, `release-preflight.yml`, `prepare-release-draft.yml`,
`publish-crates.yml`; see the
[release process](../CONTRIBUTING.md#cratesio-releases)) encodes the
checks below that a program can make: the dependency order, the signed
annotated tag at a commit of `main` whose CI passed, the changelog section,
packages built from their archives with their provenance and SHA-256
checked before and after the upload, and a publish job that alone holds
`id-token: write` and gets a 30-minute crates.io token through Trusted
Publishing. The rest stays a maintainer's review.

Before the first release:

1. Establish versioning, package ownership, supported targets, feature coverage,
   and the crate publication/artifact verification process. A crate can be
   published only after the crates it depends on, so the order is
   `browntls-crypto` and `browntls-pki`, then `browntls-core`, then
   `browntls-tokio`, then `browntls-ktls` (its `tokio` feature depends on
   `browntls-tokio`), and the facade `browntls` last. With the exact version
   pins between them, a new version of one crate reaches applications only
   through new versions of the crates above it.
2. Add a changelog and compatibility or migration notes, including rollback
   limits. Record API, protocol, provider, feature, MSRV, and
   kernel requirements.
3. Validate the exact candidate revision with all applicable checks and security
   review. Document evidence gaps and affected surrounding surfaces.
4. Create and verify a signed annotated SemVer tag at that exact revision. Tags
   become immutable once pushed; fix mistakes with a new version, never a retag.
5. Review package contents, provenance, dependency inventory, and checksums for
   the actual artifacts. Obtain explicit authorization to publish and verify the
   resulting registry/release artifacts after publication.

The support policy is in
[SECURITY.md](../SECURITY.md#supported-versions): before 1.0.0 only the
latest release is supported, without backports. There is no
beta/stable soak interval or promotion automation in this initial baseline;
pre-release versions (`-alpha.N`, `-beta.N`, `-rc.N`) are published as
pre-releases on GitHub and crates.io.

## Private security evidence

Store security scan results and tracking evidence only in the private repository
`OxiBelt/browntls-private-resources`. Before writing, verify that destination
and its private visibility. Do not store security findings in public CI
artifacts.

Record immutable source revisions, tool versions, scope, findings, validation,
coverage gaps, and limitations. Sanitize credentials and personal data; hash
retained evidence and use signed commits with the required assistance notice.
Keep each finding independently traceable. Read back hosted writes and verify
signatures. Keep undisclosed findings out of public commit messages and links.

No security scan was performed as part of the documentation bootstrap. Current
CI is not a security assessment of a TLS implementation.
