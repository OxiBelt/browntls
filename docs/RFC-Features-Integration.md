# New RFC capabilities integration

Phase 9 qualifies Phases 1–8 of the new RFC capabilities work together.
The [baseline](RFC-Features-Baseline.md) and the
[standards matrix](RFC-Features-Standards.md) record where the work
started, and the [delivery plan](RFC-Features-Delivery.md) sets the
review gates. The integration starts from
`27d1930ba314ccec1df2689e7497e2c1bf690af6`, which holds all eight phases
and the two DTLS output-limit fixes that followed Phase 8 (#291, #292).
The [Roadmap](Roadmap.md#new-rfc-capabilities-by-standing) classes each
capability as RFC-complete, draft-only, partial, experimental or
intentionally unsupported.

## Standards recheck

The [RFC Editor errata index][errata] was checked again on 2026-12-01
UTC. No entry was added for a phase since its own check: RFCs 9848,
9849, 9850, 9851, 9852, 9853 and 9963 have none; RFC 9460 has three
rejected reports; RFC 9881 keeps verified errata 8699 and 8700; RFC 9180
keeps its verified and held items; RFC 9147 keeps verified 8100 and its
reported items. RFC 9149, whose `ticket_request` count the DTLS ticket
fix below caps, has one item held for document update (8996, the alert a
client sends for a server's `ticket_request`), which this work does not
touch. The `tlswg/tls-mldsa` repository still has no tag after
`draft-ietf-tls-mldsa-06`; the Datatracker could not be reached from the
test environment, so the draft's queue state was not rechecked there.

[errata]: https://www.rfc-editor.org/errata.json

## Cross-phase coverage

Each phase tested its own feature on the transports that existed when it
landed. Phases 7 and 8 added transports and paths that the earlier
features had not met. These combinations are now covered:

| Combination | Tests | Observation |
| --- | --- | --- |
| RFC 9850 ECH records over DTLS 1.3 | Core `dtls_ech_key_log` (in `dtls_native`) | One `ECH_SECRET` and one `ECH_CONFIG` per side under the outer random for an accepted offer, also after a lost first hello or HelloRetryRequest and through the `Acceptor`'s `EchRetry`; client records only for a rejected offer or a failed trial decryption; none for GREASE. The `Acceptor` logs a pair for every accepted first hello it is handed, before the address is validated (pinned). |
| DTLS ECH with resumption, 0-RTT and post-handshake authentication | Core `dtls_ech_combos` | A client that offers ECH sends no 0-RTT data, by design, and keeps the cookie exchange; a stale key on resumption fails with `RejectedEch`; post-handshake authentication works on an ECH connection; an ECH client refused by a DTLS 1.2-only server. |
| DTLS post-handshake authentication with ML-DSA and RFC 9963 keys | `mldsa_transports/dtls.rs`, `rsa_pkcs1_legacy_transports/dtls.rs` | ML-DSA-87 and legacy RSA answers over 256-byte datagrams with a loss; declined when the verifier has ML-DSA turned off or lacks the RFC 9963 opt-in. |
| DTLS post-handshake authentication after resumption, 0-RTT and an RFC 9853 rebind | Core `dtls_pha_combos`, `dtls_udp_pha` | A resumed connection carries no client certificate from an earlier post-handshake authentication (pinned). `UdpServer::request_client_auth` names the client by its admitted address after a move. |
| DTLS 1.2 opt-in boundaries | Core `dtls12_combos` | `request_client_auth` refused, no early data from DTLS 1.3 tickets, which a later DTLS 1.3 client still uses. |
| ML-DSA and RFC 9963 post-handshake authentication | `mldsa_transports/unbuffered_auth.rs`, `rsa_pkcs1_legacy_transports/unbuffered_auth.rs`, Tokio `mldsa` and `rsa_pkcs1_legacy` | Unbuffered ends, a buffered client answering an unbuffered server, and the buffered and unbuffered Tokio streams; declined or refused when the verifier has ML-DSA turned off or lacks the RFC 9963 opt-in. |
| ML-DSA and RFC 9963 across providers | `mldsa_transports/cross_provider.rs`, `rsa_pkcs1_legacy_transports/cross_provider.rs`, the QUIC files of both | RustCrypto key loaders and verifier tables against native peers over buffered, unbuffered and QUIC connections. |
| HTTPS/SVCB attempts and earlier policies | `svcb/resolution_tests.rs`, Tokio `svcb` | An attempt keeps the resolution's versions, key log, client-auth resolver and provider; a TLS 1.3-only resolution stays TLS 1.3-only behind a connector configured for TLS 1.2; discovered attempts send no 0-RTT while the authority fallback keeps the caller's session policy. |
| HTTPS/SVCB malformed and limit inputs | `svcb/wire.rs`, `svcb/resolution_negative_tests.rs` | Every SvcParam encoding rule, alias hop limit and loops, priorities and tie shuffles, record and byte budgets, `PreserveConfigured` with GREASE, and the RustCrypto provider. |
| ECH with an ML-DSA server, on the post-quantum defaults | `mldsa_transports/ech.rs`, `mldsa_transports/dtls_ech.rs` | Accepted ECH with an ML-DSA server of each parameter set over TLS 1.3, and with mutual ML-DSA-87 authentication over TLS 1.3 and DTLS 1.3 (HelloRetryRequest for the hybrid share, 512-byte datagrams, a lost fragment); a rejected offer is authenticated with the public name's ML-DSA key and fails with `RejectedEch`. |
| ML-DSA over the Tokio DTLS adapters | Tokio `mldsa_dtls`, core `mldsa_transports/dtls_udp.rs` | Every parameter set through the event server and `UdpClient`, and ML-DSA-87 through the session listener and the low-level drivers, with post-handshake authentication through each; a send-only ML-DSA-87 client completes the server's handshake. |
| Kernel TLS after ML-DSA and RFC 9963 authentication | `browntls-ktls` `authenticated_handoff` | Handoff after mutual ML-DSA authentication (every set, blocking; ML-DSA-87 through the buffered and unbuffered Tokio streams) and after an ML-DSA-87 or legacy RSA client certificate asked for after the handshake; the kernel connection keeps the client's certificates. Run on Linux 7.0 with the `tls` module. |
| DTLS post-handshake CertificateRequest beside many tickets | `mldsa_transports/dtls_request_room.rs` | 56 tickets after an ML-DSA-87 mutual handshake under a 128 KiB budget, then a request with more than 12 kB of root hints. |
| Fuzzing | `tls_ech` (`service_binding`), `tls_auth` (`client_auth::identity`) | The SVCB program chooses DNS ECH policies, client ECH modes and up to 65 records; `tls_ech` is now planned for changes under `svcb`. The client-authentication program chooses ML-DSA and legacy RSA identities. |

## Defects found and fixed

- **DTLS 1.3 servers with many tickets.** After #291 bounded retained
  handshake output to 64 messages, a server configured for more than
  64 tickets failed every handshake. Tickets are now capped at 56 and
  stop before the message or byte reserve (8 messages, 8 KiB) would be
  used. The RFC 9149 count is capped at 56 as well.
- **Lost alerts at the output limit.** When the limit failed a
  connection while it was writing, the blocking and Tokio UDP adapters
  did not send the queued fatal alert. They now send it, the blocking
  server reports the connection's own error, and the Tokio client
  reports the failure to every later flush.
- **HTTPS clients without ALPN.** Such a client skipped every
  ServiceMode record but fell back as HTTP/1.1 over TLS. It now uses
  records whose ALPN set holds `http/1.1` (RFC 9460 §§7.1.2, 9), and an
  `h3`-only client no longer falls back to TLS without ALPN.
- **DTLS CertificateRequest beside tickets.** A post-handshake
  CertificateRequest sent before the client acknowledged the server's
  tickets had to fit the 8 KiB reserve, but its root hints have no size
  bound. After an ML-DSA-87 mutual handshake each ticket is about 15 kB,
  so 56 tickets and 13 kB of root hints failed the connection at a
  128 KiB budget. The server now keeps room for the request it would send
  beside the reserve and issues fewer tickets.
- **A DTLS client's unsent final flight.** A DTLS 1.3 client stops
  handshaking once its final flight is queued, but sends at most ten
  records of it before the server's ACK (RFC 9147 §5.8.3). An ML-DSA-87
  client's flight takes about eighteen, and the blocking and Tokio
  clients returned from their handshake calls with the rest unsent, so a
  client that only sent afterwards stalled the server's handshake. They
  now wait until `final_flight_unsent` is false.
- **`complete_io` and the last flight.** The buffered `complete_io`
  returned as soon as the handshake completed, leaving a TLS 1.3
  client's Finished queued; a client that read first left the server
  waiting. It now writes the queued records before returning, as rustls
  does.
- **A test that hid an error.** The Tokio DTLS ECH test discarded a
  rejected handshake's error, which was a certificate name mismatch
  rather than the ECH rejection it meant to show.

## Review record

All reviewers were separate Claude Opus 5.5 agents, not the authors of
the code they reviewed and not human reviewers.

| Scope | Revision | Outcome |
| --- | --- | --- |
| Phase 8 landing review (#285–#289, #291, #292), whose PRs had recorded it as pending | `27d1930` | No blocking defect. Should-fix: the ticket limit and ALPN items above, both fixed. Nits: the lost alert (fixed), the fail-closed default against RFC 9460 §3 and generic keys above 6 (documented). |
| `fix(dtls): fit session tickets within the retained-output bound` | The commit before review fixes | Approved with required fixes: rustfmt of an included test, the typed `Failed` error, the Tokio client's later operations, the documented reserve. All fixed by the author; the fixes were not reviewed again. No test reaches the Tokio write-time alert path. |
| `fix(svcb): select HTTP/1.1 records for HTTPS clients without ALPN` | The commit before review fixes | Approved with one required fix, the `h3`-only fallback, fixed with a test; wording nits applied, and the fuzz program now builds connections for the first eight attempts of a plan. The fixes were not reviewed again. |
| `test(dtls): cover DTLS 1.3 features in combination` and `test(tls): cover ML-DSA and RFC 9963 client authentication across transports` | Both commits before review fixes | Approved with one should-fix, the `EchRetry` address rustdoc, fixed; the pinned behaviours are documented on `Accepted::EchRetry` and `request_client_auth`, and the fuzz seed classifier skips mode 3. Not done: counting resumed handshakes in the fuzz seed test, and stronger loss and chain assertions in three tests. |
| Post-quantum combination stack: the CertificateRequest room, final-flight and `complete_io` fixes and their tests | The six commits before this report's update and the review fixes | No blocking defect. Should-fix: after the handshake, a blocking `send` or `recv` (and a Tokio `send`) could wait on a retransmitted final flight, and time out with data queued; fixed: only the first transmission counts, and the blocking `recv` returns queued data first. Nits applied: the accessor's DTLS 1.2 scope, a named header length. Left: the low-level driver change has no test that fails without it. The fixes were not reviewed again. |
| This report, the Roadmap standings and the README examples | The commit before review fixes | Changes requested, none blocking: ML-DSA's OpenSSL peer, the Standards note, missing gaps, the review record, the qualification list and README comments. All applied. |

## Qualification

The x86-64 build matrix of the `Rust` workflow ran on a Linux 7.0 host
with the kernel `tls` module loaded and `BROWNTLS_KTLS_REQUIRED=1`, on
tree `fbc20fc8dc2516f7a3acb585f50feb9fe0d8961f` (the stack before the
review fixes, which changed rustdoc, one fuzz seed test, documentation
and the README examples; those were rerun as listed below):

| Run | Result |
| --- | --- |
| Formatting | `cargo fmt` and rustfmt of the included test cases passed. |
| Clippy | Workspace with all features, `browntls-core` without `tls12`, `browntls-tokio` without `coop`, and the seven facade feature sets passed with `-D warnings`. |
| Documentation | `cargo doc --workspace --all-features` passed with `-D warnings`. |
| Workspace tests, all features | 3,975 passed, 0 failed and 18 ignored with `-C target-cpu=x86-64-v3` and with no flags; 3,973 passed, 0 failed and 18 ignored with `--cfg browntls_force_soft`, which compiles out two CPU-detection tests. |
| Facade feature sets | Default 25, `tokio` 36, `ktls` 29, `tokio,ktls,ocsp` 50 and `std,native` 23 passed, none failed. |
| Fuzz harnesses | Formatting and Clippy passed; 51 stable harness tests passed, including every target over its seeds. |
| Python | 105 repository script tests passed. |

After the review fixes, in the development container: the fuzz seed test
of `tls_auth`, rustdoc of `browntls-core`, `browntls` and
`browntls-tokio` with `-D warnings`, the eleven facade README doctests
(`--features tokio,ktls,key-log`), formatting, Markdown links, line width
and Rust line count passed.

Not run for this report: the aarch64 and riscv64 jobs, QEMU, Docker E2E,
minikube, the entropy checks, a fuzzing campaign and the fuzz public-API
coverage run (no public function was added). The GitHub Actions runs of
the pull requests are the authoritative full check.

## Remaining gaps

- Accepted ECH over DTLS 1.3 and RFC 9963 legacy client signatures have
  no external peer; ML-DSA TLS authentication has been tested with
  OpenSSL 3.5 alone. RFC 9850 records are not compared with Wireshark or
  another implementation's log.
- Not tested: ECH with an RFC 9963 legacy client.
- The RFC 9149 count a DTLS server reports is not lowered when the
  byte budget stops its tickets early.
- The Tokio adapters' write-time alert path has no test: no public API
  fills the retained output while writing.
- The DTLS `Acceptor` writes ECH key-log records for each accepted first
  hello before the address is validated, so a sender can add records to
  the key log of a build with the `key-log` feature and a configured sink
  (RFC 9850 §1.1 forbids such builds in production).
- `UdpServer::request_client_auth` takes the client's admitted address
  after a move, as `UdpServer` documents.
- An `Accepted::EchRetry` connection reports its address as validated
  before the second ClientHello returns the cookie; until then it sends
  only its HelloRetryRequest (again for each retransmitted first
  ClientHello) and at most a fatal alert.
- HTTPS/SVCB keeps `Policy::new` fail-closed; an HTTPS client that
  follows RFC 9460 §3 sets `allow_fallback`.
