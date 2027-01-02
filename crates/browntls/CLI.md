# The browntls command-line tool

`browntls`, the command-line tool of the browntls project, is a binary of
the `browntls` package behind its `cli` feature. It works with
keys, certification requests, certificates, OCSP messages, ECH keys,
digests and random bytes, and makes and accepts TLS and DTLS connections,
through the project's own libraries: `browntls-crypto` for every primitive
and the `browntls` facade for PEM decoding, certificate parsing, TLS and
DTLS (`browntls::tokio`). `cargo install --locked browntls --features cli`
installs the tool of a crates.io release; from a checkout,
`cargo run -p browntls --features cli -- <command>` runs it. On x86-64 the
build needs x86-64-v3 (see
[supported platforms](../../docs/Platforms.md#x86-64-v3-baseline)), which
a checkout sets in `.cargo/config.toml`; for `cargo install`:

```sh
RUSTFLAGS='-C target-cpu=x86-64-v3' \
  cargo install --locked browntls --features cli
```

The commands are grouped by the object they act on and take long options,
in the style of current command-line tools rather than OpenSSL's
single-dash options:

```sh
browntls key generate --algorithm p256 -o key.pem --public-out key.pub
browntls key inspect key.pem --format json
browntls key sign --key key.pem message.txt -o message.sig
browntls key verify --key key.pub --signature message.sig message.txt
browntls cert self-signed --key ca.key --subject "CN=Example Root" --ca -o ca.pem
browntls csr create --key key.pem --subject CN=example.com \
    --san example.com,www.example.com -o req.csr
browntls cert issue --csr req.csr --ca-cert ca.pem --ca-key ca.key --days 90 -o cert.pem
browntls cert inspect cert.pem
browntls cert verify cert.pem --roots ca.pem --hostname example.com
browntls crl create --ca-cert ca.pem --ca-key ca.key --revoke-cert cert.pem -o ca.crl
browntls ocsp respond --cert cert.pem --ca-cert ca.pem --ca-key ca.key -o good.der
browntls ocsp fetch --cert cert.pem --issuer ca.pem --save response.der
browntls ech generate --public-name public.example -o ech.pem --public-out ech.pub
browntls digest --algorithm sha3-256 file.iso
browntls rand 32 --encoding base64
browntls connect example.com --handshake-only
browntls serve --listen [::]:8443 --cert cert.pem --key key.pem --reply http
browntls completions bash > /etc/bash_completion.d/browntls
```

`browntls help <command>` and `browntls <command> --help` describe every
option. A path of `-` (the default for inputs) means standard input or
output.

| Command | What it does |
|---|---|
| `key generate` | P-256 (default), P-384, P-521, Ed25519, Ed448, RSA and RSA-PSS (2048, 3072 or 4096 bits), ML-DSA-44, -65 and -87, SLH-DSA (all twelve parameter sets, pure and HashSLH-DSA) and the eighteen composite ML-DSA algorithms; writes PKCS #8 PEM |
| `key public` | The `SubjectPublicKeyInfo` of a key, as PEM or `--der` |
| `key inspect` | Private or public; type and size; SHA-256 of the `SubjectPublicKeyInfo` in hexadecimal and Base64 (the form of an HTTP public key pin) |
| `key sign`, `key verify` | ECDSA (DER signature), Ed25519, Ed448, RSA PKCS #1 v1.5 and PSS, ML-DSA, SLH-DSA, composite ML-DSA; `--hash`, `--rsa-padding`, `--context` |
| `csr create`, `csr inspect` | PKCS #10 requests with a subject and subject alternative names; inspection checks the signature |
| `cert self-signed` | A root CA (`--ca`, `--path-len`) or a self-signed leaf |
| `cert issue` | A certificate for a request, signed by a CA certificate and key |
| `cert unsigned` | An unsigned certificate (RFC 9925) for a key, such as a trust anchor; `--placeholder-issuer` |
| `cert inspect` | Names, validity, key, extensions and fingerprint of one certificate or, with `--all`, of every one in a file |
| `cert verify` | Path validation to `--roots` with `browntls-pki` (the verifier of TLS connections): signatures, validity at now or `--at`, constraints, purpose, `--hostname`, and revocation with `--crl` |
| `crl create`, `crl inspect` | Version 2 CRLs signed by a CA; inspection checks the signature and the cRLSign key usage of `--ca-cert` |
| `ocsp request`, `ocsp respond` | The OCSP request for a certificate, and a response about it signed by its CA (good, revoked or unknown), both DER |
| `ocsp check`, `ocsp fetch` | Verify an OCSP response for a certificate (signature, signer, freshness) and show its status, from a file or from the certificate's responder over HTTP |
| `ech generate` | A server's Encrypted Client Hello key and configuration (X25519, P-256, P-384, P-521 or X448 KEM) as an RFC 9934 PEM file |
| `ech public`, `ech inspect` | The public `ECHConfigList` of an ECH file as PEM, Base64 (the DNS HTTPS record form) or binary; its configurations |
| `digest` | SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512 in the `sha256sum` output format |
| `rand` | Random bytes from the operating system as hexadecimal, Base64 or binary |
| `connect` | A TLS client: reports the session, then carries standard input to the server and its data to standard output |
| `serve` | A TLS server that echoes, answers HTTP requests with a session report, or relays standard I/O |
| `completions` | Completion scripts for bash, zsh, fish, PowerShell and Elvish |

`digest` uses GNU checksum filename escaping: a filename containing a
backslash, newline or carriage return is escaped as `\\`, `\n` or `\r`, and
the record starts with a backslash. On Unix, the output preserves filename
bytes even when they are not UTF-8. On other platforms, unrepresentable
filenames are errors rather than lossy manifest entries.

## Keys

`key generate --algorithm` takes `p256`, `p384`, `p521`, `ed25519`,
`ed448`, `rsa`, `rsa-pss`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` and
names derived from the post-quantum algorithms' own names, in lower case
(`--help` and the completion scripts list all of them):

- pure SLH-DSA (FIPS 205, RFC 9909 `id-slh-dsa-*`): the FIPS 205 name,
  `slh-dsa-sha2-128s` to `slh-dsa-shake-256f`;
- HashSLH-DSA with the pre-hash function RFC 9909 assigns to the set
  (`id-hash-slh-dsa-*-with-*`): `hash-`, the pure name and the function,
  such as `hash-slh-dsa-sha2-128s-sha256`,
  `hash-slh-dsa-sha2-256f-sha512` or `hash-slh-dsa-shake-192s-shake256`;
- composite ML-DSA (RFC 10073): the identifier name without `id-`, such
  as `mldsa44-ecdsa-p256-sha256`, `mldsa65-ecdsa-brainpoolp256r1-sha512`
  or `mldsa87-ed448-shake256`. The RSA modulus size is part of the
  algorithm (`mldsa44-rsa2048-pss-sha256` has a 2048-bit modulus,
  `mldsa65-rsa4096-pkcs15-sha512` a 4096-bit one), so `--bits` is
  ignored for the composite RSA algorithms, as it is for every key type
  other than `rsa` and `rsa-pss`.

SLH-DSA signing takes tens to hundreds of milliseconds at the `s` sets,
and RSA-4096 key generation for a composite key seconds. Reports name
these keys `SLH-DSA-SHA2-128s`, `HashSLH-DSA-SHA2-128s with SHA-256` or
`MLDSA65-ECDSA-P256-SHA512`, and give no `Bits`.

Keys are read as PKCS #8 (`PRIVATE KEY`), PKCS #1 (`RSA PRIVATE KEY`) or
SEC 1 (`EC PRIVATE KEY`, with its named curve) PEM, or PKCS #8 DER, and are
always written as PKCS #8. ML-DSA keys are written in the RFC 9881 §6 seed
form, SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073 §5.3) keys as
PKCS #8 version 1 with the raw private key and no public key. Encrypted
private keys (`ENCRYPTED PRIVATE KEY`) are refused with a message saying
so. An RSA-PSS key whose parameters leave a field at its
SHA-1 default is refused, as by the library (`RsaKeyAlgorithm`); OpenSSL's
`genpkey -algorithm rsa-pss -pkeyopt rsa_pss_keygen_md:sha384` writes such
a key.

A private key, ECH key, or random bytes written to a file get a new file
with mode 0600 on Unix, subject to umask. Windows uses inherited directory
permissions; use a private output directory. No output, public or secret,
overwrites an existing file unless `--force` is given.

Forced secret output first writes and synchronizes a temporary file in the
destination directory, then replaces the named entry with that complete
file. The new file does not inherit the old file's mode. Preparation errors
leave the old contents, permissions and link entry intact. Ordinary errors
remove the temporary file; a cleanup error reports its path for removal.
Unlinking is not secure erasure. A forced replacement changes the named
symlink or hard-link entry, leaving other linked targets untouched. If the
filesystem cannot replace an entry atomically, the command fails without a
delete-and-copy fallback. Directory symlinks or junctions on Windows may
not support this operation.

On Unix, the parent directory must also be readable: it is opened before
preparation and synchronized after replacement. If that final synchronization
fails, exit status 2 explicitly reports `replacement installed; durability
uncertain`; the complete new file remains installed, with no rollback.
Windows synchronizes the file before replacement but does not synchronize
the directory. These operations do not guarantee survival of power loss on
every filesystem or storage device. Use a directory you control throughout
the command; concurrent replacement of parent directories is not protected.
Concurrent forced writers can replace each other's complete outputs.

Key and ECH public outputs are written only after the secret output succeeds.
There is no transaction across those files: a later public-output error can
leave a new secret installed, and a directory-sync error skips the public
output even though the secret was installed. Non-forced output and standard
streams retain their existing direct-write behavior.

Key material read or written is wiped from
the tool's buffers when it is dropped (best effort, as everywhere in
`browntls-crypto`): key files and certificate files (which may also hold
a key) are read into wiped buffers that grow without leaving copies
behind, key sections of a PEM file that a command skips are wiped, and
a buffer is wiped in full, past its length too (defence in
depth: the key encoders write nothing past it). On Unix, a key read
from standard input or written to standard output bypasses the standard
library's stream buffers, which are never wiped. Not covered: copies a
move of a key value leaves on the stack, and the operating system's pipe
and page buffers.

Signatures use the key's natural scheme unless options say otherwise:
ECDSA with the curve's hash (SHA-256, SHA-384, SHA-512), RSA with PKCS #1
v1.5 and SHA-256, an RSA-PSS key with PSS and its bound hash. An option
that does not apply to the key (`--rsa-padding` for an EC key, `--hash`
for EdDSA, ML-DSA, SLH-DSA and composite ML-DSA, `--context` for anything
but Ed448, ML-DSA, SLH-DSA and composite ML-DSA) is an error, not ignored.
An SLH-DSA key signs with the algorithm of its identifier only: a key
generated as `slh-dsa-*` makes pure SLH-DSA signatures, one generated as
`hash-slh-dsa-*` HashSLH-DSA signatures (RFC 9909 §8).

## Certificates

The encoders are the tool's own (`src/x509/`): `browntls-pki` parses and
validates certificates but builds none. Before a certificate is written it
is parsed back with `browntls-pki`'s strict certificate parser; before a
request is written it is parsed back by the request reader of `csr
inspect`, signature included.

- Names are given as `CN=example.com, O=Example, C=US` and encoded in that
  order, one attribute per RDN (OpenSSL's `-subj` order, not the reversed
  order of an RFC 4514 string). The types are CN, C, ST, L, O, OU, DC, UID,
  serialNumber and emailAddress; `C` and `serialNumber` are
  `PrintableString`, `DC` and `emailAddress` `IA5String`, the others
  `UTF8String`. Control characters are refused.
- Subject alternative names are `dns:`, `ip:`, `email:` or `uri:` values
  (a bare value is a DNS name or IP address). DNS names must be in A-label
  form; a leading `*.` is allowed. A non-CA certificate given no SAN gets
  its common name as one when that is a DNS name or IP address, since TLS
  clients match the SANs only.
- Profiles: a CA gets a critical `basicConstraints` with cA (and
  `--path-len`) and a critical `keyUsage` of digitalSignature,
  keyCertSign and cRLSign; another certificate a critical `keyUsage` of
  digitalSignature and the extended key usages serverAuth and clientAuth
  unless `--ext-key-usage` says otherwise. Neither asserts an encipherment
  or agreement bit, so both satisfy the key usage rules of RFC 9881 §5,
  RFC 9909 §6 and RFC 10073 §5.2 for ML-DSA, SLH-DSA and composite
  subject keys; no option asks for other bits, and a request's keyUsage
  is not copied. Every certificate gets a subject
  key identifier (RFC 7093 method 1: the first 160 bits of the SHA-256 of
  the key) and an authority key identifier (the issuer's subject key
  identifier, or the same computation on its key).
- Serial numbers are 16 random octets, positive. Validity starts now and
  lasts `--days` (default 365, or 3650 for a CA), never beyond 9999-12-31;
  an issued certificate's default validity is cut to end with the CA's, and
  an explicit `--days` that would outlive the CA is an error.
- `cert issue` checks the request's signature, that `--ca-key` belongs to
  `--ca-cert`, that the CA certificate has cA and, if it has a key usage,
  keyCertSign, that a CA below one with a path length gets a smaller one
  (by default one less; none below a path length of 0), and that the new
  certificate does not outlive the CA's. Of the request it uses the
  subject, the key and the subject alternative names (`--subject` and
  `--san` replace them); the subject must pass the checks of `--subject`
  (string values without control characters, within their string type),
  and other requested extensions are shown by `csr inspect` but not
  copied.
- Signature algorithms: ECDSA with SHA-256/384/512, RSA PKCS #1 v1.5 and
  PSS with SHA-256/384/512, Ed25519, Ed448, ML-DSA-44/65/87 (RFC 9881),
  the 24 SLH-DSA and HashSLH-DSA identifiers (RFC 9909) and the 18
  composite ML-DSA identifiers (RFC 10073), chosen from the signing key as
  for `key sign` (`--hash`, `--rsa-padding`). The same keys sign requests,
  CRLs and OCSP responses, and any of them can be a CA key or a subject
  key.
- `cert unsigned` makes an unsigned certificate (RFC 9925): signature
  algorithm `id-alg-unsigned`, an empty signature, and no authority key
  identifier. `--key` may be a public key, since nothing is signed. The
  issuer repeats the subject, or with `--placeholder-issuer` (or an empty
  subject) is the placeholder name `1.3.6.1.5.5.7.25.1=#0C00`. Such a
  certificate serves as a `--roots` trust anchor (its key can issue with
  `cert issue`), but `cert verify` refuses it anywhere else in a path;
  `cert inspect` shows `Unsigned: yes`.

## Validation and revocation

`cert verify` builds a path from the first certificate of its input to one
of the `--roots`, using the other certificates of the input and of
`--intermediates` as candidate issuers, with
`browntls_pki::EndEntityCert::verify_for_usage` and the signature
algorithms of the native provider's defaults (ML-DSA, SLH-DSA and
composite ML-DSA included). It checks what TLS
connections check, with the RFC 5280 §6.1 policy processing defaults;
`--purpose` names the extended key usage (server and client also accept a
certificate without the extension), and `--hostname` matches subject
alternative names only, never the common name. It reports the path, or the
library's error with exit status 1.

With `--crl`, revocation is checked for every certificate of the path
except the root (`--crl-depth end-entity` for the leaf only); a
certificate that no given CRL covers fails unless `--allow-unknown-status`
is given, and expired CRLs are used unless `--enforce-crl-expiry` is
given. These are the library's revocation options.

`crl create` writes a version 2 CRL with the `authorityKeyIdentifier` and
`cRLNumber` extensions (the number defaults to the current Unix time, so it
increases), revocation entries without reason codes, and a `nextUpdate`
`--days` ahead (default 7). It checks that `--ca-key` belongs to
`--ca-cert`, that the CA has a key usage extension including cRLSign
(RFC 10007 requires it of CRL issuers; `browntls-pki` still lets a trust
anchor without one sign CRLs, since an anchor carries no key usage, but
the tool does not tell a root apart from another CA). For each
`--revoke-cert` certificate it checks the issuer name and verifies the
certificate's signature with `--ca-cert` under the native provider's
certificate-signature policy before copying its serial exactly as encoded.
Expired certificates remain eligible for revocation; this check does not
authenticate the requester's authority to revoke a serial. The explicit
`--revoke` option takes a serial without a certificate, so operators must
confirm issuance and authorization separately when using it. The result is
parsed back and its signature verified before it is written. The `cert verify`
report says which revocation policy was applied.

## OCSP

The commands follow the lightweight OCSP profile of RFC 9919, which
obsoletes RFC 5019. `ocsp request --cert C --issuer I` writes the request
for `C` (DER, one certificate, no nonce or other extension; the
certificate identifier uses SHA-256 as RFC 9919 requires, or SHA-1 with
`--id-hash sha1` for a responder that only knows RFC 5019). `ocsp respond`
signs a response with the CA's own key, naming it by key hash (`byKey`),
stating `--status good` (the default), `revoked` (with `--revoked-at`,
default thisUpdate, and `--reason`) or `unknown`, valid for `--days` (7)
from now or from `--this-update`; it is verified with `browntls-pki`
before it is written. It exists for tests and for
stapling with `serve --ocsp-response`: the tool runs no responder.

`ocsp check RESPONSE --cert C --issuer I` verifies a response with
`browntls-pki` (`OcspResponse::verify`): signed by the issuer or by a
responder certificate the issuer delegated to, about `C`, and fresh under
the policy for a stapled response (at most ten days old), or with
`--fetched` the policy for a fetched one (until `nextUpdate`); both
require `nextUpdate`, and a response may answer under SHA-1 and SHA-256
at once if both agree. `--at` checks at another time. It reports the
status and validity times and exits with 0 for a good certificate and 1
for a revoked or unknown one or a response that does not verify.

`ocsp fetch` first checks that the certificate's signature verifies with
the issuer's key and that it has not expired, and refuses otherwise
(RFC 9919 §4.2). It then sends the request to `--url` or to the first
`http://` responder the certificate names over HTTP/1.0, with no
redirects and a bounded answer: by `GET` with the request base64 and URL
encoded in the path when the whole URL fits in 255 bytes, by `POST`
otherwise (§6). A `GET` answer that is authentic but stale may come from
a cache on the way, so it is asked once more with `Pragma: no-cache` and
`Cache-Control: no-cache` (§7.2). The answer is verified and reported as
`check --fetched` does; `--save` keeps it. With `--cache DIR`, verified
responses are kept in `DIR` (one file per certificate identifier) and
answer later fetches until their `nextUpdate` without a request (§7.1);
the tool keeps no cache without it.
The cache directory must belong to the invoking user and must not allow
another user to change its entries. The tool creates missing directories
privately, rejects linked directory components before contacting the
responder, and keeps one checked directory open throughout the fetch. On Unix,
ancestor ownership and permissions must also prevent untrusted changes
(root-owned sticky ancestors are allowed); on macOS, neither the cache
directory nor an ancestor may carry an extended ACL entry other than a deny
entry. On Windows, existing ancestors are pinned by open handles; a new
directory receives a protected owner ACL during creation. Windows 11 24H2 and
Server 2025 support that creation under shared parents. On older Windows, the
immediate parent must pass the strict ACL check or the command fails before
contacting the responder.
Linked, non-regular, oversized and invalid cache entries count as misses;
replacement changes the cache entry without writing through a link. An unsafe
cache path is an error, not a request without caching.
Responder URLs are escaped in fetch errors so certificate text cannot change
how a terminal displays the diagnostic.

`cert self-signed` and `cert issue` take `--ocsp-url URL` (the
authority information access extension) and `--must-staple` (the TLS
feature extension of RFC 7633); `cert inspect` shows both.

## TLS connections

`connect` and `serve` use `browntls::tokio` with the library's defaults:
TLS 1.3 only, the three TLS 1.3 AEAD suites and the X25519MLKEM768 key
exchange only. `--tls-version 1.2,1.3` adds TLS 1.2 with its AEAD suites
(AES-GCM and ChaCha20-Poly1305) and the classical groups, which it needs;
`--all-suites` also enables the provider's non-preferred suites (TLS 1.3
AES-CCM and AES-CCM-8, and the TLS 1.2 AES-CBC suites, HMAC-SHA1
included) for testing old peers; `--compat-groups` adds the
classical groups (X25519, P-256, P-384, X448, FFDHE) to TLS 1.3, for peers
without post-quantum key exchange (OpenSSL before 3.5, for example).
`--group` names the key exchange groups instead, in preference order and
comma-separated (`--group X25519MLKEM768,X25519`); it is the only way to
offer the opt-in pure ML-KEM groups `MLKEM512`, `MLKEM768` and `MLKEM1024`
(draft-ietf-tls-mlkem, TLS 1.3 and DTLS 1.3 only). It replaces the classical
groups `--tls-version 1.2` would add, so with TLS 1.2 name at least one
classical group (`X25519`, `secp256r1`, ...).
`--alpn` offers or accepts application protocols in preference order.

No standardised TLS signature scheme exists for SLH-DSA or composite
ML-DSA and browntls implements none, so such a key cannot be the
end-entity key of `serve --key`, `connect --key` or `--raw-key`, nor a
pinned peer key of `connect --server-public-key` or
`serve --client-public-key`; the tool refuses it with an error saying so
(status 2).
Certificates signed with these algorithms work in the chains both sides
verify, through the default provider.

`connect HOST[:PORT]` (port 443 by default; `[::1]:443` for IPv6) checks
the server's certificate against `--roots`, or against `SSL_CERT_FILE` or
the first system CA bundle found, and the host name (or `--server-name`)
against its subject alternative names. `--insecure` skips that check
(chain, validity and name) for testing: anyone on the network path can
then impersonate the server. The server's handshake signature is still
checked against the key of the certificate it sent, a warning is printed
to standard error (also with `-q`), and the report says the certificate
was not verified. A client certificate given with `--cert` is then
presented to whoever answers, impersonator included. Trust a private CA
with `--roots` where possible;
`--insecure` and `--roots` exclude each other. `--cert` and
`--key` present a client certificate. After the handshake it prints the
session report (protocol, cipher suite, key exchange, ALPN, handshake kind
and the peer's certificates) to standard error, or with `--handshake-only`
to standard output and closes; `--save-certs` writes the server's chain as
PEM. In data mode the end of standard input sends `close_notify`, and the
command ends when the server's `close_notify` arrives, which it answers
with its own even while standard input is still open; a server that
closes the connection without one is reported as an error, since the data
may be truncated. `--timeout` bounds connecting and the handshake.

`serve` listens on `--listen` (default `127.0.0.1:4433`; port 0 picks one)
and prints `listening on ADDRESS` to standard error, then a line for each
connection: its address and the negotiated version, suite and ALPN, or why
it failed. `--client-ca` requires client certificates issued under the
given roots (`--client-auth-optional` also accepts clients without one).
`--reply echo` (the default) sends back what it receives, `--reply http`
answers one HTTP/1.1 request with the session report as plain text, and
`--reply stdio` relays standard I/O for a single connection. With `--once`
it serves one connection and exits with its result; otherwise it serves up
to `--max-connections` at a time. `--timeout` (10 seconds by default)
bounds each handshake and `--idle-timeout` (60 seconds by default, at
most a day) the wait for the client after it: each read or write of an
echo connection, and the whole request head of an HTTP one, so that a
client sending a byte at a time cannot hold an HTTP connection open. An
echo connection that keeps sending within the idle timeout keeps its
slot; `--max-connections` bounds how many such clients are served. A
connection that times out is closed without `close_notify`. Standard I/O
relaying has no idle limit.

HTTP request heads are limited to 16 KiB, including the final blank line
(`\r\n\r\n`). Bytes after that delimiter do not count toward the head
limit. An incomplete head that fills the limit is rejected without reading
more bytes.

A handshake that fails because the peer's certificate was refused exits
with status 1, like `cert verify`; other failures exit with status 2.

### Session secrets, exporters and KeyUpdate

Both commands take the same session options:

- `--keylog FILE` appends the session secrets to `FILE` in the
  SSLKEYLOGFILE format (RFC 9850) for tools such as Wireshark, through the
  library's `KeyLogFile` (the facade's `key-log` feature; Linux only). A
  new file is readable by its owner only. Anyone who can read it can
  decrypt the sessions, so a warning is printed to standard error. The
  `SSLKEYLOGFILE` environment variable is not read: the file is always
  named on the command line.
- `--export-label LABEL --export-length N [--export-context HEX]` derives
  `N` bytes (1 to 1024) of keying material (RFC 5705, RFC 9846 §7.5) once
  the handshake completes. `connect` reports it as "Exported keying
  material" and `serve` adds `export HEX` to its log line and to the HTTP
  report, so the two sides can be compared. Without `--export-context`
  no context is used, which TLS 1.2 distinguishes from an empty one.
- `--key-update` sends a TLS 1.3 KeyUpdate that asks the peer to update
  its keys too, right after the handshake and before any data; with TLS
  1.2 it is an error.

### Resumption, 0-RTT and pre-shared keys

`connect --resume` makes a full handshake, closes it (reading the
server's tickets), and connects again with the same configuration, so
that the second connection resumes the session (a TLS 1.3 ticket, or a
TLS 1.2 session ID or ticket). The session is kept in memory only: the
library has no session serialization, so nothing is written to disk. The
report describes the second connection and adds "First handshake".
`--early-data FILE` sends the file as TLS 1.3 0-RTT data on the second
connection, as far as the server's ticket allows, and reports whether the
server accepted it; data the server declines is sent again after the
handshake (unless the ALPN protocol changed, which the report shows as
dropped bytes). Early data can be replayed by an attacker.

`serve` resumes sessions from its in-memory cache and sends `--tickets`
TLS 1.3 tickets (2 by default, at most 16). `--max-early-data BYTES`
accepts that much 0-RTT data from resuming clients; it is read before the
other data of the connection (echoed, relayed, or taken as the start of an
HTTP request), and its size is logged. Its log line names the handshake
kind (`Full` or `Resumed`).

Pre-shared keys are given as a file of hexadecimal (at least 16 bytes),
never on the command line, with separate options for TLS 1.3 and TLS 1.2
as RFC 9258 §1 asks:

- `--psk-identity ID --psk-key FILE [--psk-hash sha256|sha384]`: a TLS
  1.3 external PSK (RFC 9846 §4.3.11), always combined with an (EC)DHE
  exchange.
- `--tls12-psk-identity ID --tls12-psk-key FILE` (needs `--tls-version`
  with 1.2): the TLS 1.2 PSK suites (RFC 4279), ECDHE_PSK and PSK with
  AES-GCM and ChaCha20-Poly1305, or every PSK suite of the provider with
  `--all-suites`.

A client with a key requires the server to authenticate with it
(`require_external_psk`), and without `--roots` refuses any server
certificate. A server with a key and no `--cert` serves only clients with
the key; with both, it serves either. The identity of the key that
authenticated the session is reported ("PSK identity") and logged. A PSK
handshake replaces the certificate checks, so `serve --client-ca` is
refused together with a PSK rather than silently skipped.

### OCSP in TLS

`serve --ocsp-response FILE` staples a DER OCSP response for its
certificate to the handshakes of clients that ask for one; the file must
parse as a response, but its status and freshness are not checked.
`connect --ocsp require` checks the server's certificate with the
library's `RevocationPolicy`: it needs fresh, authenticated evidence that
the certificate is not revoked, or the handshake fails with status 1;
`--ocsp best-effort` continues without it and reports the status as
indeterminate. Either way an authenticated "revoked" fails, and a
certificate with Must-Staple needs a stapled response.
`--ocsp-full-chain` covers the intermediate CA certificates too. With
`--ocsp-fetch`, a certificate without usable stapled evidence is checked
by asking its `http://` responder during the handshake (at most 5
seconds), through the `browntls::tokio` revocation fetcher and the HTTP
client of `ocsp fetch` (`GET` or `POST` as above, a SHA-256
identifier). The responder's address comes from the server's
certificate, so the server chooses where the tool connects; the option is
off by default for that reason. The report adds "Revocation" (good or
indeterminate). `--ocsp` is refused with a PSK, whose handshake has no
server certificate.

### Certificate Transparency

`connect --ct-log OID=FILE` (repeatable) requires Certificate
Transparency 2.0 (RFC 9162) evidence for the server's certificate: SCTs
from the logs given by their log ID (a dotted OID) and public key (P-256
or Ed25519), found in the `transparency_info` extension, a stapled OCSP
response or the certificate. `--ct-min-scts` and `--ct-min-logs` (both 1
by default) set how many verified SCTs, from how many distinct logs, are
needed; with fewer the handshake fails with status 1. The report adds
"Transparency" (verified SCTs, distinct logs, and SCTs whose inclusion
was proven). `--request-transparency` asks for the extension without a
policy, and `--save-transparency-info FILE` writes the `TransItemList`
the server sent (to a new file). `connect` does not check RFC 6962
(version 1) SCTs, and refuses `--ct-log` with a PSK, whose handshake has
no server certificate.

`serve --transparency-info FILE` sends a binary RFC 9162 `TransItemList`
to clients that offer `transparency_info`, and `serve --sct-list FILE` an
RFC 6962 `SignedCertificateTimestampList` to clients that ask for SCTs.
Both must parse; the SCTs in them are not verified.

### DTLS

`connect --dtls` and `serve --dtls` use DTLS over UDP instead of TLS
over TCP: DTLS 1.3 (RFC 9147), or DTLS 1.2 (RFC 6347) with
`--tls-version 1.2` (both with `--tls-version 1.3,1.2`). They take the
same certificate, raw key, PSK, ECH, key log, exporter and KeyUpdate
options as TLS, through `browntls::tokio::dtls`. Each read of standard
input is sent as one datagram and each datagram received is written out
whole; the echo server returns every datagram. After the end of its
standard input the client waits for the server's last datagrams until
one second (`--dtls-linger`) passes without one, then closes. The server
checks each client's address with a HelloRetryRequest cookie first. The
DTLS event server reports nothing for a handshake that does not complete
(a refused certificate, a client that gives up): such failures are not
logged, and `serve --dtls --once` serves the first client whose
handshake completes. Not available over DTLS: `--resume`,
`--early-data`, `--max-early-data`, `--ocsp-fetch`, `--ech-retry`,
`--save-ech-retry`, the Certificate Transparency options of `connect`
and `--reply http`.

### Encrypted Client Hello

`browntls ech generate --public-name NAME` makes a server's ECH key
(RFC 9849) and its configuration, written as an RFC 9934 PEM file with
the private key; `--public-out` (or `ech public`) writes the public
`ECHConfigList` for clients, and `ech public --encoding base64` gives the
value of the `ech` parameter of a DNS HTTPS record (RFC 9848).

`serve --ech-key FILE` (repeatable) accepts ECH with these keys (shared
mode); the certificate must also cover each key's public name, which a
client authenticates when the server rejects ECH. A rejected client is
sent the keys' configurations, or those of `--ech-retry-config`. The log
line adds the ECH outcome and the server name, which is the hidden inner
name when ECH was accepted.

`connect --ech-config FILE` offers ECH (TLS 1.3 only) with the first
usable configuration in a PEM, Base64 or binary list: `--server-name`
travels in the encrypted inner ClientHello and the configuration's public
name in clear. The report adds "ECH" (accepted, or GREASE). If the server
rejects ECH the handshake fails with status 1; `--save-ech-retry FILE`
writes the retry configurations the server sent to a new file, and `--ech-retry`
connects once more with them (RFC 9849 §6.1.6; not with `--resume`).
`--ech-grease` sends a GREASE ECH extension instead.

### Raw public keys

`serve --raw-key FILE` presents the public key of a private key as an RFC
7250 raw public key instead of a certificate chain, and
`connect --server-public-key FILE` accepts only a server presenting that
key (a public or private key file; repeatable to accept any of several).
A raw key carries no name: `--server-name` is still sent in SNI but not
checked. For client authentication, `connect --raw-key FILE` presents the
client's key and `serve --client-public-key FILE` requires one of the
given keys. Both work in TLS 1.3 and 1.2; a side that expects raw keys
refuses certificates and the reverse. The report shows "Peer raw public
key" with the key type and the SHA-256 of its `SubjectPublicKeyInfo` (as
`key inspect` prints it), and `--save-certs` writes the key as a `PUBLIC
KEY` PEM block; a key that is not pinned fails the handshake with status
1. Pinned keys are refused together with a PSK, whose handshake would
skip them.

## Output and exit status

Reports print `name: value` lines, or one JSON object with
`--format json` (member names are the lower-case labels with `_` between
words). Text taken from input files has control characters and the
bidirectional formatting characters escaped, in both formats.

Processing errors from commands print one line to standard error, with
control characters, Unicode line/paragraph separators and bidirectional
formatting characters written as `\u{hex}`. Text report values use the same
escaping; JSON reports use JSON escapes. Ordinary Unicode and existing
backslash escapes remain readable in diagnostics. The argument parser keeps
its own help and usage layout. Check the exit status when automating the CLI.
Checksum manifests and binary outputs retain their command-specific formats.

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | A check ran and came out negative (`key verify`, `cert verify`, `crl inspect --ca-cert`, a request signature in `csr inspect`, a revoked or unknown certificate or an unusable response in `ocsp check` and `ocsp fetch`, a refused peer certificate or raw key, or a rejected ECH offer, in `connect`, and a refused client certificate in `serve` over TLS) |
| 2 | The command failed (invalid command line, unreadable input, unsupported key, I/O error) |

## Testing

`cargo test -p browntls --features cli --test cli_diagnostics` checks file
open, read and output errors through the built CLI, including single-line
diagnostics, failure status and empty standard output. Unix tests include
dangling symlinks and existing output files; Linux also covers non-UTF-8
filenames. The shared formatter has unit tests for message/context escaping
and formatter errors.

`cargo test -p browntls --features cli` runs unit tests of the encoders and
report writer, and `tests/cli/key.rs`, which runs the built binary: every
key type through generate, inspect, public, sign and verify (also from
standard input and with Base64 signatures), a private key through standard
output and
back through standard input (with a growing buffer and the size limit),
the scheme options, private file permissions,
malformed and encrypted keys, digest known answers and the random output
encodings. `tests/cli/cert.rs` builds a CA and issues a certificate for every
signing key type, checks the profiles, overrides, DER output and bundles,
and the refusals of `cert issue`; where an `openssl` binary is installed
(as on the CI runners) it also checks requests with `openssl req -verify`
and chains with `openssl verify` (ML-DSA only with an OpenSSL that knows
it), and has OpenSSL make a request that browntls issues. `tests/cli/verify.rs`
validates a root, intermediate and leaf chain (host names, purposes,
validity time), a chain for every signature algorithm, and revocation with
CRLs at both depths, with unknown status, and against `openssl crl`,
and unsigned trust anchors (with and without the placeholder issuer) and
the refusal of an unsigned certificate in a path.
`tests/cli/tls.rs` runs `connect` against `serve --once` over loopback: echo
with the defaults, a TLS 1.2 handshake report with ALPN and a saved chain,
required and optional client authentication with the HTTP reply, refused
server and client certificates (status 1), `--insecure` against a
server it could not verify, standard I/O relaying closed
from either side, the TLS 1.2 suite selection (against `openssl s_client`
where installed), the idle timeout of an echo connection and of an HTTP
request head sent a byte at a time (which also has `connect` see a server
close without `close_notify`, reported as an error) and option errors.
`tests/cli/tls_session.rs` checks that both sides export the same keying
material in TLS 1.3 and 1.2 (with and without a context, and an empty
context against none), that data passes after a KeyUpdate from each side,
that `--key-update` fails with TLS 1.2, and, on Linux, that both sides
log the same secrets to private key log files. `tests/cli/tls_resume.rs`
resumes TLS 1.3 and TLS 1.2 sessions, sends 0-RTT data that the server
accepts and echoes and early data that a session allows none of, connects
with a TLS 1.3 PSK to a server without a certificate (and fails with a
wrong key or identity), with a SHA-384 PSK to a server that also has a
certificate, and with a TLS 1.2 PSK suite, and checks the option errors.
`tests/cli/ocsp.rs` checks good, revoked and unknown responses, one about
another certificate, an expired one and a tampered one; the request and
response examples of RFC 9919 Appendix B (the request byte for byte, the
response verified at a time in its validity); `ocsp fetch` against a
responder on loopback (a `GET` carrying the request `ocsp request`
writes, the cache, and the refusals before asking); stapling in TLS 1.3
and 1.2, a stapled "revoked" in both modes, a missing staple in both
modes, Must-Staple, and `connect --ocsp-fetch` with good and revoked
answers. Where `openssl` is installed it checks that `openssl ocsp` writes
the same SHA-256 and SHA-1 requests and verifies the good and revoked
responses.
`tests/cli/slh_dsa_composite.rs` covers SLH-DSA and composite ML-DSA keys:
every one of the 24 SLH-DSA and 18 composite algorithms through generate,
public, inspect, sign and verify (with and without a context, and the
refused hash and padding options); requests, a self-signed CA, a leaf it
issues and its path, and a leaf for the key issued by an Ed25519 root, with
the key usage of each, for every composite and every `f` SLH-DSA
algorithm and two `s` ones; an SLH-DSA root over a composite intermediate
with CRLs and OCSP responses signed by both; a TLS 1.3 handshake over such
a chain and the refusal of these keys as TLS end-entity keys; the RFC
10073 Appendix E certificates and keys, and the RFC 9909 Appendix C
certificate and key issuing a leaf; and the names in `--help` and the
completion scripts. No OpenSSL check covers these algorithms yet (OpenSSL
3.0 has neither).

The tool does not change library behaviour; its evidence is the one of the
crates it uses. Interoperability of its keys and signatures with OpenSSL
(PKCS #8, SEC 1 and PKCS #1 keys made by OpenSSL; ECDSA, EdDSA and RSA
signatures verified by OpenSSL) and of `connect` and `serve` with OpenSSL's
`s_server` and `s_client` was checked by hand when it was written and is
not part of CI.
