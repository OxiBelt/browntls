# DTLS 1.2 handshakes and resumption

DTLS endpoints default to DTLS 1.3. The existing `tls12` compile feature
also enables the DTLS 1.2 certificate handshake adapter. It uses the shared
TLS 1.2 certificate verification and ECDHE handshake states and the selected
provider's AES-GCM or ChaCha20-Poly1305 record algorithms, and the native
provider's ECDHE AES-CBC suites with Encrypt-then-MAC only (see
[CBC suites](#cbc-suites-with-encrypt-then-mac)). It adds no primitive,
dependency or unsafe code.

An endpoint opts in through `dtls::Versions`:

| Policy | Allowed versions |
| --- | --- |
| `V1_3` (default) | DTLS 1.3 |
| `V1_2And1_3` | DTLS 1.3, then DTLS 1.2 in negotiation preference |
| `V1_2` | DTLS 1.2 |

Use `dtls::ClientConnection::new_with_versions` or
`dtls::ServerConnection::new_with_versions`. The server constructor retains
the address cookie requirement. `dtls::Acceptor::new_with_versions` provides
stateless acceptance under the same policy. Blocking UDP endpoints expose
`dtls::UdpClient::connect_with_versions` and
`dtls::UdpServer::new_with_versions`.

The endpoint policy intersects the versions and suites in the supplied TLS
configuration. It does not change the configuration, provider, QUIC policy,
or TLS stream behavior. Both endpoints permitting DTLS 1.3 negotiate 1.3.
A timeout retransmits the same flight; it never switches versions.
`CommonState::protocol_version` reports `DTLSv1_2` when 1.2 is selected.

DTLS 1.2 uses the following protocol boundaries:

- Full certificate authentication, including requested or required client
  certificates, retains the shared verifier and signature checks. EMS is
  required on both endpoints, even when the shared TLS configuration allows
  a stream handshake without EMS.
- An address-bound, sealed HelloVerifyRequest cookie uses a distinct domain
  and a bounded lifetime. The configured `hello_retry_cookies` capability
  seals it. The stateless acceptor checks the cookie before retaining a
  connection, and answers a ClientHello whose cookie it cannot verify
  (expired, sealed under a rotated key, or issued to another address) with
  a fresh HelloVerifyRequest, as RFC 6347 §4.2.1 recommends. The client
  answers up to four HelloVerifyRequests in one handshake, each with the
  same ClientHello and the latest cookie, and fails on a fifth. Blocking
  UDP and Tokio socket transports bind the cookie to the peer's IPv6
  scope ID as well as its IP and port. Low-level callers supply
  opaque peer identity bytes and must preserve the scope ID themselves when
  it distinguishes the peer. The HelloVerifyRequest version field does not
  select the negotiated version.
- Finished, EMS and CertificateVerify use canonical twelve-byte DTLS
  handshake headers with the original message sequence. Fragment offsets
  are zero and lengths describe the complete message. The first
  ClientHellos and HelloVerifyRequests are excluded after a cookie retry.
- CCS is an epoch-zero record retained with its flight. Read activation
  waits for the shared handshake state to expect CCS, including after
  certificate verification pauses. The protected Finished uses epoch one.
- Record protection passes `(epoch << 48) | record_sequence` and the wire
  DTLS version to the existing AEAD or CBC interface. Sequence consumption,
  confidentiality limits, failed authentication limits, replay rejection,
  datagram MTU limits and bounded handshake reassembly remain explicit.
  `dtls::Settings::with_record_size_limit` optionally limits protected
  records in each direction, independently of MTU. With a connection ID it
  covers the inner content type and any padding.
  DTLS 1.2 closes on key exhaustion; it has no KeyUpdate. The last
  sequence number the keys allow is kept for that close_notify, which
  follows the record of data before it; `send` refuses data after it.
- Whole-flight acknowledgement waits for a ClientHello, ServerHelloDone or
  in-order Finished boundary. The server sends and retains the final flight
  in a full handshake; the client does so in an abbreviated handshake.
  Authenticated application data acknowledges it. Final-flight retention
  expires after the bounded retransmission schedule, including after an
  immediate local close.
- Retransmission follows the DTLS 1.3 rules for the datagram size and the
  timer: from the third unanswered retransmission on, flights back off to
  smaller datagrams (RFC 6347 §4.1.1.1), `datagram_too_big` fragments them
  again at once, and a flight implicitly acknowledged by the peer's
  protected Finished gives a round-trip time sample. Application data that
  acknowledges a last flight gives none: it comes whenever the peer's
  application sends. Without
  ACKs, a flight is never limited to ten records per transmission: the peer
  could not ask for the rest.

## CBC suites with Encrypt-then-MAC

The ECDHE AES-CBC suites of TLS 1.2 (AES-128 and AES-256 with HMAC-SHA1,
HMAC-SHA256 or HMAC-SHA384, ECDSA and RSA) are also DTLS 1.2 suites, with
Encrypt-then-MAC (RFC 7366) and nothing else. They exist in the native
provider only; the RustCrypto provider has no CBC suite, so its DTLS 1.2
stays AEAD-only. They keep the non-preferred tier of the TLS 1.2 list: a
browntls server picks one only when the client shares no AEAD suite,
whatever the client's order. Remove them from the provider's
`cipher_suites` to rule them out.

- Negotiation: a DTLS 1.2 client offering a CBC suite sends
  `encrypt_then_mac`. A server selects a CBC suite only for a client that
  sent it, and acknowledges it then. A client fails a handshake whose
  ServerHello selects a CBC suite without it (`handshake_failure`,
  `PeerIncompatible::EncryptThenMacExtensionRequired`). A server that has
  only CBC suites in common with a client that did not send it fails with
  `PeerIncompatible::NoCipherSuitesInCommon`. `allow_mac_then_encrypt` has
  no effect on DTLS: MAC-then-encrypt is never used, so neither are the
  RFC 6347 MAC-then-encrypt record nor the RFC 9146 §5.1 MAC.
- Resumption: the suite of a resumed session is selected again under the
  same rule, so a resumed CBC session uses Encrypt-then-MAC as its full
  handshake did; renegotiation is never performed.
- Records: each record carries a fresh random IV, then the ciphertext of
  the content and its block padding, then the MAC over
  `epoch || sequence_number || type || version || length || IV ||
  ciphertext`, where `length` is that of `IV || ciphertext` (RFC 6347
  §4.1.2.1, RFC 7366 §3 as corrected by its verified erratum 4212). With a
  connection ID, the `DTLSCiphertext.length` of RFC 9146 §5.2 is read the
  same way, without the MAC, as mbedTLS does. The MAC is checked before
  decryption, in constant time, and the padding check is constant time too.
  A record that fails either check, or is too short, misaligned or longer than
  2^14 + 2048 bytes, is discarded silently (RFC 6347 §4.1.2.7) and counts
  toward the same failure ceiling as an AEAD record; only an authenticated
  record enters the replay window. The keys allow 2^24 records, the last
  kept for the close_notify.
- Connection IDs: a type-25 record encrypts the `DTLSInnerPlaintext`
  (content, real type, zero padding) and its MAC input is that of RFC 9146
  §5.2: eight `0xff` bytes, `tls12_cid`, the CID length, `tls12_cid`,
  version, epoch, sequence number, CID, the length of `IV || ciphertext`,
  then the IV and ciphertext. The inner plaintext is at most 2^14 bytes.
  An empty CID means none: such records keep the RFC 6347 MAC.
- Datagram room: block padding makes a record grow in 16-byte steps, so
  `max_application_data` finds the largest content whose record fits the
  datagram size.

## Session resumption

Server resumption is opt-in. After selecting the client verifier and server
credential resolver, call `ServerConfig::enable_dtls12_resumption()`. It
creates a fresh random policy context and returns an error if randomness is
unavailable. Cloned configurations keep the context. Calling it again on a
configuration gives that configuration a fresh context and invalidates its
old sessions. Replacing either authentication object disables DTLS 1.2
resumption until the method is called again. Mutable policy objects must
rotate the context when their authentication decisions change.

The default client memory cache supports separate DTLS 1.2 entries. The
existing `Resumption::tls12_resumption` setting also controls DTLS 1.2:
`Disabled`, `SessionIdOnly`, or `SessionIdOrTickets`. Custom
`ClientSessionStore` implementations can opt in through
`set_dtls12_session`, `dtls12_session`, and `remove_dtls12_session`; their
default methods store nothing and return no session, so existing
implementations remain source-compatible. These operations never use or
invalidate the stream TLS 1.2 slot or the DTLS 1.3 ticket queue. Returned
`Tls12ClientSessionValue` objects carry a `protocol_version()` tag, checked
even when a custom store files an entry in the wrong slot.

Session IDs use the configured server cache under a DTLS-specific key
namespace. RFC 5077 stateless tickets use `ServerConfig::dtls12_ticketer`,
disabled by default. Give it independently generated keys from both
`ticketer` and `hello_retry_cookies`; reusing either `Arc` is rejected.
Separate producer objects sharing secret keys cannot be detected, so key
separation is also the caller's responsibility. The ordinary `ticketer`
continues to serve stream TLS and DTLS 1.3.

Both cached values and ticket plaintext retain the negotiated `DTLSv1_2`
tag, the server policy context, the selected server certificate chain hash,
and the selected certificate types and client-authentication requirements.
Resumption requires the same SNI, ALPN, suite and EMS state. The client
retains its existing verifier and credential-resolver identity checks;
the server restores only the client identity authenticated under its bound
policy. A required client certificate cannot be inherited from an
unauthenticated session. Revocation policies requiring fresh certificate
checks and RFC 8844 external authentication bindings keep full handshakes
and issue no resumable state.

Cookie validation precedes cache lookup and ticket decryption on unvalidated
paths, including through the stateless acceptor. Full handshakes send the
client's CCS/Finished first; abbreviated handshakes send the server's
ServerHello, optional NewSessionTicket, CCS and Finished first. Each CCS is
sent at epoch zero and activates epoch one for the sender; the receiving
state must expect CCS before activating its read epoch. An empty-ID ticket
offer is distinguished from a full handshake by the next server message.
A dual-version client can offer its cached pre-1.3 ID, but DTLS 1.3
ServerHello and HelloRetryRequest responses always have an empty ID.

DTLS server entries expire after at most seven days; stateless tickets are
also bounded by the configured producer lifetime. Clients enforce advertised
ticket lifetimes. A renewal replaces the ticket only after Finished verifies;
without a replacement, the original credential and expiry are retained.
Fatal errors invalidate only the connection's own DTLS 1.2 cache entry;
stateless tickets cannot be recalled individually. Existing stream and DTLS
1.3 persistence formats are unchanged, and neither accepts a DTLS 1.2 value.

Cached-information (RFC 7924) and CertificateURL (RFC 6066 §5) extensions are
not negotiated over DTLS in this layer: a DTLS client never offers them, and a
DTLS 1.2 server ignores an offer and refuses a CertificateURL message as
unexpected, so certificates and requests are sent in full. It supports opt-in
connection IDs and RFC 9853 path validation on both providers. Renegotiation,
0-RTT, ECH and post-handshake authentication are out of scope.

The deterministic public-path cases are in
`crates/browntls-core/tests/cases/dtls12.rs`, included by both provider DTLS
test targets. They cover endpoint policy, all existing ECDHE AEAD suites,
mTLS, fragmentation, loss, reordering, duplication, stateless cookies,
replay rejection, repeated full handshakes and timeout behavior. The added
`dtls12_resumption.rs`, `dtls12_resumption_auth.rs`, and
`dtls12_resumption_cache.rs` cases cover session IDs, tickets, mTLS across
suites, policy binding, cross-transport cache separation and invalidation,
legacy custom stores, expiry, cookie ordering, mixed-version negotiation,
empty-ID ticket acceptance and decline, failed ticket renewal, deterministic
abbreviated-flight loss/reordering, immediate client closure, and connection
IDs negotiated afresh in each resumed handshake (RFC 9146 §3: none carries
over from the session). A DTLS 1.3-capable client refuses a DTLS 1.2
ServerHello whose random ends with the RFC 8446 §4.1.3 downgrade sentinel
(`illegal_parameter`), which a dual-version server sets for a DTLS 1.2-only
client. Session ID and ticket resumption also run over the blocking UDP
adapters (`dtls_udp_restart.rs`) and the Tokio adapters
(`crates/browntls-tokio/tests/dtls_restart.rs`), as does a DTLS 1.2 client
restarted on its address, which replaces its association once its new
handshake completes (RFC 6347 §4.2.8).
The extensions shared with TLS are tested over DTLS in
`crates/browntls-core/tests/cases/dtls/ext_*.rs` (both providers, DTLS 1.2 and
1.3 where the extension applies, the unprotected hellos read off the simulated
network): the RFC 7924 and RFC 6066 §5 exclusion above, RFC 6066 §6
`trusted_ca_keys` (acknowledged in DTLS 1.2 only, reported by
`dtls::ClientConnection::trusted_ca_keys_acknowledged`), RFC 8844 external
bindings, RFC 9149 `ticket_request` (DTLS 1.3, within the DTLS ticket cap), RFC
9258 imported PSKs (DTLS 1.3, identities bound to the DTLS 1.3 target protocol),
RFC 7250 raw public keys and RFC 8701 GREASE from either side. The ClientHello
that answers a HelloVerifyRequest repeats the first one byte for byte with the
cookie added, GREASE and other unknown extensions included; only the TLS 1.3
`pre_shared_key` and `psk_key_exchange_modes` extensions are left out.
`dtls12_cbc.rs` covers every CBC suite with and without connection IDs,
the record layout, the datagram room, damaged and truncated records,
resumption, the AEAD preference and the refusals without
`encrypt_then_mac`; on the RustCrypto target it checks that the provider
has no CBC suite. Unit tests in the native provider check the record MACs
against independently built inputs. Existing
DTLS 1.3 cases remain in both targets. On a DTLS 1.2-only endpoint the stateless
acceptor can challenge an initial ClientHello split across datagrams before
allocating peer state. This supports large certificate-bound session tickets.
A mixed endpoint needs the first ClientHello in one datagram for version
selection.

The
[Docker interoperability tests](../tests/e2e/README.md#dtls-interoperability)
cover mutual certificate authentication with OpenSSL in both roles, with
1.2-only and mixed-version browntls endpoints, ECDSA P-256, AES-128-GCM,
application data and authenticated closure. Additional cases exercise
OpenSSL session IDs and tickets and bilateral CID negotiation with wolfSSL.
The CBC suites run against OpenSSL 3.5 (AES-128-CBC with SHA-1 and
SHA-256, AES-256-CBC with SHA-384) and Mbed TLS 3.6, which also runs them
with RFC 9146 connection IDs, in both roles (see
[DTLS interoperability](../tests/e2e/README.md#dtls-interoperability)).

Protocol references: [RFC 6347](https://www.rfc-editor.org/rfc/rfc6347),
[RFC 5077](https://www.rfc-editor.org/rfc/rfc5077),
[RFC 7366](https://www.rfc-editor.org/rfc/rfc7366),
[RFC 7627](https://www.rfc-editor.org/rfc/rfc7627),
[RFC 7905](https://www.rfc-editor.org/rfc/rfc7905), and
[RFC 9146](https://www.rfc-editor.org/rfc/rfc9146).
