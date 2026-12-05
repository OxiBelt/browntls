# browntls-cli

`browntls`, the command-line tool of the browntls project. It works with
keys, digests and random bytes through the project's own libraries:
`browntls-crypto` for every primitive and the `browntls` facade for PEM
decoding. It is unpublished, like the rest of the workspace.

The commands are grouped by the object they act on and take long options,
in the style of current command-line tools rather than OpenSSL's
single-dash options:

```sh
browntls key generate --algorithm p256 -o key.pem --public-out key.pub
browntls key inspect key.pem --format json
browntls key sign --key key.pem message.txt -o message.sig
browntls key verify --key key.pub --signature message.sig message.txt
browntls digest --algorithm sha3-256 file.iso
browntls rand 32 --encoding base64
browntls completions bash > /etc/bash_completion.d/browntls
```

`browntls help <command>` and `browntls <command> --help` describe every
option. A path of `-` (the default for inputs) means standard input or
output.

| Command | What it does |
|---|---|
| `key generate` | P-256 (default), P-384, P-521, Ed25519, Ed448, RSA and RSA-PSS (2048, 3072 or 4096 bits), ML-DSA-44, -65 and -87; writes PKCS #8 PEM |
| `key public` | The `SubjectPublicKeyInfo` of a key, as PEM or `--der` |
| `key inspect` | Private or public; type and size; SHA-256 of the `SubjectPublicKeyInfo` in hexadecimal and Base64 (the form of an HTTP public key pin) |
| `key sign`, `key verify` | ECDSA (DER signature), Ed25519, Ed448, RSA PKCS #1 v1.5 and PSS, ML-DSA; `--hash`, `--rsa-padding`, `--context` |
| `digest` | SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512 in the `sha256sum` output format |
| `rand` | Random bytes from the operating system as hexadecimal, Base64 or binary |
| `completions` | Completion scripts for bash, zsh, fish, PowerShell and Elvish |

## Keys

Keys are read as PKCS #8 (`PRIVATE KEY`), PKCS #1 (`RSA PRIVATE KEY`) or
SEC 1 (`EC PRIVATE KEY`, with its named curve) PEM, or PKCS #8 DER, and are
always written as PKCS #8. ML-DSA keys are written in the RFC 9881 §6 seed
form. Encrypted private keys (`ENCRYPTED PRIVATE KEY`) are refused with a
message saying so. An RSA-PSS key whose parameters leave a field at its
SHA-1 default is refused, as by the library (`RsaKeyAlgorithm`); OpenSSL's
`genpkey -algorithm rsa-pss -pkeyopt rsa_pss_keygen_md:sha384` writes such
a key.

A private key, or random bytes, written to a file get a new file readable
by its owner only (mode 0600 on Unix). No output, public or secret,
overwrites an existing file unless `--force` is given; a secret output's
old file is then removed first, so the new key does not inherit wider
permissions. Key material read or written is wiped from
the tool's buffers when it is dropped (best effort, as everywhere in
`browntls-crypto`).

Signatures use the key's natural scheme unless options say otherwise:
ECDSA with the curve's hash (SHA-256, SHA-384, SHA-512), RSA with PKCS #1
v1.5 and SHA-256, an RSA-PSS key with PSS and its bound hash. An option
that does not apply to the key (`--rsa-padding` for an EC key, `--hash`
for EdDSA or ML-DSA, `--context` for anything but Ed448 and ML-DSA) is an
error, not ignored.

## Output and exit status

Reports print `name: value` lines, or one JSON object with
`--format json` (member names are the lower-case labels with `_` between
words). Text taken from input files has control characters and the
bidirectional formatting characters escaped, in both formats.

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | A check ran and came out negative (`key verify`) |
| 2 | The command failed (invalid command line, unreadable input, unsupported key, I/O error) |

## Testing

`cargo test -p browntls-cli` runs unit tests of the encoders and report
writer, and `tests/key.rs`, which runs the built binary: every key type
through generate, inspect, public, sign and verify (also from standard input
and with Base64 signatures), the scheme options, private file permissions,
malformed and encrypted keys, digest known answers and the random output
encodings.

The tool does not change library behaviour; its evidence is the one of the
crates it uses. Interoperability of its keys and signatures with OpenSSL
(PKCS #8, SEC 1 and PKCS #1 keys made by OpenSSL; ECDSA, EdDSA and RSA
signatures verified by OpenSSL) was checked by hand when it was written and
is not part of CI.
