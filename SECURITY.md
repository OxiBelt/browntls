# Security policy

## Scope and support

browntls is an independent Rust TLS library project with intended kernel
integration. It is in initial development: the TLS implementation, primitives
and PKI code are unaudited and carry no production-readiness claim. Public
APIs may change between 0.x minor releases. Kernel integration so far is
Linux kernel TLS offload (`browntls_core::kernel`, `browntls-ktls`); other
kernel mechanisms remain undecided. No cryptographic certification is
claimed.

### Supported versions

The six crates published to crates.io (`browntls-crypto`, `browntls-pki`,
`browntls-core`, `browntls-tokio`, `browntls-ktls` and the facade `browntls`)
are versioned and released together, so one version number names all six.
Before 1.0.0:

- Only the latest published release is supported. A security fix ships as a
  new release of all six crates: a patch release (for example 0.1.1) when the
  fix keeps the public API, otherwise the next minor release (0.2.0).
- A release stops being supported when a newer one is published. There are
  no backports to earlier releases or earlier 0.x minor lines, and no fixed
  end-of-support date: upgrading to the latest release is the remedy.
- A pre-release (`-alpha.N`, `-beta.N`, `-rc.N`) is supported only until the
  next release or pre-release.
- Maintainers may yank an affected version from crates.io once a fixed
  release is out. A yank stops new lock files from choosing that version; it
  does not remove it from existing ones or from the registry.

`main` is the development branch for triage and fixes; it is not a release.
Fixes land there first and reach users through the next release. A longer
support commitment, if any, will be set before 1.0.0.

Reports affecting repository code, documentation, dependency choices, build and
CI configuration, or official future artifacts are in scope when they establish
a realistic unsafe outcome. A dependency issue matters when browntls's use is
affected. There are no blanket finding-class exclusions or accepted-risk
waivers.

## Threat boundaries and security requirements

These are requirements for design and review, not claims that the controls
are implemented or verified:

- Treat peer-controlled protocol bytes, certificates, extensions, and
  negotiation state as untrusted. Preserve authentication and protocol state;
  reject invalid data safely and bound CPU, memory, buffering, and other
  attacker-driven work.
- Protect private keys, session secrets, randomness, and sensitive plaintext.
  Do not expose them through logs, errors, serialization, or test evidence.
- Validate caller-controlled configuration and provider selection. Security
  failures must produce safe errors rather than silent verification bypasses,
  fallback to weaker policy, or externally reachable panics.
- Review privilege, ownership, memory, lifetime, concurrency, and cleanup across
  userspace/kernel, syscall, FFI, and unsafe-code boundaries: Linux kernel TLS
  offload and its system calls (`browntls-ktls`), the `unsafe` backend,
  CPU-detection and system-call modules of `browntls-crypto`, and any
  introduced later.
- Preserve build and release integrity across dependencies, native code, build
  scripts, Actions, tool downloads, signing, and publication credentials.

Severity depends on demonstrated reachability, attacker prerequisites, supported
configuration, and impact. Missing future functionality alone does not establish
a vulnerability; insecure implemented behavior or misleading guidance can.
Development status is not a blanket reason to suppress meaningful findings.

## Private reporting

Use [GitHub private vulnerability
reporting](https://github.com/OxiBelt/browntls/security/advisories/new). Do not
disclose an unpatched vulnerability in public issues, discussions, pull
requests, commits, or CI artifacts. If private reporting is unavailable, do not
substitute a public channel containing vulnerability details; wait for
maintainers to restore a private reporting route.

Include the affected immutable revision or release, relevant configuration and
platform, attacker prerequisites, impact, and a minimal safe reproduction when
available. Sanitize logs and never submit production credentials or secret keys.
This policy does not authorize testing systems you do not own or operate.

## Response and disclosure

Maintainers validate reports, assess affected boundaries and upstream
dependencies, and coordinate remediation privately. There are no guaranteed
response deadlines. Credit reporters with their consent. Coordinate
cryptographic and provider issues with affected upstreams when appropriate.

Keep one repository security advisory per validated report-worthy finding. Keep
reports in private triage or draft state until a supported fix or actionable
mitigation is verified and publication is explicitly authorized. Obtain explicit
approval of each exact advisory submission or publication payload, verify its
visibility and duplicates, and read it back after writing. Do not request a CVE
unless explicitly authorized. There is no fixed embargo period; maintainers
coordinate timing based on remediation, upstream dependencies, and exposure.

Store scan results and tracking evidence only in the private repository
`OxiBelt/browntls-private-resources`, with source revisions, checksums,
sanitized evidence, and coverage limitations. Follow the contribution signing
and LLM assistance requirements. Do not put undisclosed details or private
evidence links in public contribution messages.

## Current limitations

Repository documentation and workflow checks do not establish TLS correctness,
kernel safety, cryptographic assurance, or a completed security assessment.
Review and test each implemented trust boundary as it is introduced. Report
unreviewed surfaces and unrun checks explicitly rather than claiming coverage.
