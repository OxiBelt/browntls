# Test certificates and CRLs

Public test vectors used by the `browntls-pki` integration tests. Nothing in
this directory is a private key, except the published example keys of the
RFC 10073 test vectors (`rfc10073/`, below) and of one NIST ACVP signing
case (`acvp/`, below); the tests that need signing
keys generate them at run time with `rcgen` or, for ML-DSA, SLH-DSA and
composite ML-DSA, from fixed labels with the `ml-dsa`, `slh-dsa` and `p256`
crates.

## `webpki/`

A curated subset of the `tests/` directory of
[rustls/webpki](https://github.com/rustls/webpki), copied from commit
`4657021e5bd53b4393a3050cde52609b43b63f31` of the `main` branch. The files
are redistributed under that project's ISC-style licence:

> Copyright 2015 Brian Smith.
> Copyright 2023-2026 The rustls-webpki authors.
>
> Permission to use, copy, modify, and/or distribute this software for any
> purpose with or without fee is hereby granted, provided that the above
> copyright notice and this permission notice appear in all copies.
>
> THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHORS DISCLAIM ALL WARRANTIES
> WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
> MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR
> ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
> WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
> ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
> OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

Only DER files, signature vectors and the message they sign were copied; the
generator scripts and annotation files were not. Directory names match the
upstream layout:

| Directory | Contents |
| --- | --- |
| `misc/` | serial-number edge cases, SAN edge cases, unique identifiers, custom EKU chain |
| `critical_extensions/` | a chain whose end entity carries an unknown extension, critical or not |
| `custom_ekus/` | end entities with no EKU or with both TLS EKUs |
| `crls/` | well-formed and deliberately malformed CRLs |
| `crl_distrib_point/` | certificates with unusual `cRLDistributionPoints` |
| `client_auth_revocation/` | chains and CRLs with distribution point variants |
| `ed25519/`, `wpt/`, `netflix/`, `sanofi/`, `cloudflare_dns/` | real or generated chains |
| `signatures/` | key and signature vectors for ECDSA with non-default hashes, plus an RSA certificate |
| `cert_v1.der`, `cert_with*_extensions.der` | version and extension-list edge cases |

The public certificates under `netflix/`, `sanofi/` and `cloudflare_dns/`
were issued to their respective owners and are included, as upstream does,
only as interoperability samples.

## `rfc9881/`

The example ML-DSA public keys and certificates of
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) ("Internet X.509
Public Key Infrastructure -- Algorithm Identifiers for the Module-Lattice-Based
Digital Signature Algorithm (ML-DSA)"), Appendix C.2 (public keys) and
Appendix C.3 (certificates). They are specification examples, stored as the
DER that the RFC prints in the textual encoding of RFC 7468 (the Base64
lines decoded, nothing else changed). The RFC text is
"Copyright (c) 2025 IETF Trust and the persons identified as the document
authors" and is subject to BCP 78 and the IETF Trust's Legal Provisions
Relating to IETF Documents (<https://trustee.ietf.org/license-info>).

| File | Source |
| --- | --- |
| `ml-dsa-{44,65,87}-public-key.der` | Appendix C.2, `SubjectPublicKeyInfo` |
| `ml-dsa-{44,65,87}-certificate.der` | Appendix C.3, self-signed CA |

The certificates are self-signed v3 CA certificates for
"O=IETF, CN=LAMPS WG", valid from 2020-02-03T04:32:10Z to
2040-01-29T04:32:10Z, with critical `keyUsage` (digitalSignature,
keyCertSign, cRLSign), critical `basicConstraints` (cA TRUE) and a subject
key identifier. The Appendix C.1 private keys (seeds and expanded keys) were
deliberately not copied.

## `rfc9909/`

The example SLH-DSA public key and certificate of
[RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html) ("Internet X.509
Public Key Infrastructure: Algorithm Identifiers for SLH-DSA"), Appendix C.1
(public key) and Appendix C.3 (certificate), both `id-slh-dsa-sha2-128s`.
They are specification examples, stored as the DER that the RFC prints in
the textual encoding of RFC 7468 (the Base64 lines decoded, nothing else
changed). The certificate's signature equals the hexadecimal "Signature
Value" the RFC prints beside it, and the key's last 32 octets equal the C.1
dump. The RFC text is "Copyright (c) 2025 IETF Trust and the persons
identified as the document authors" and is subject to BCP 78 and the IETF
Trust's Legal Provisions Relating to IETF Documents
(<https://trustee.ietf.org/license-info>).

| File | Source | SHA-256 |
| --- | --- | --- |
| `slh-dsa-sha2-128s-public-key.der` | Appendix C.1, `SubjectPublicKeyInfo` | `9ca44295c8d84ebe17e701e73812733f6d3e6cd717f5786f920fdb69ec427dae` |
| `slh-dsa-sha2-128s-certificate.der` | Appendix C.3, self-signed CA | `a193f351fb6adda8d2d273fdeac4d01ad17a4774d59de9e1afadcca0544900b0` |

The certificate is a self-signed v3 CA certificate for
"C=FR, L=Paris, O=Bogus SLH-DSA-SHA2-128s CA", valid from
2024-10-16T13:42:12Z to 2034-10-14T13:42:12Z, with subject and authority
key identifiers, critical `basicConstraints` (cA TRUE) and critical
`keyUsage` (keyCertSign, cRLSign). The Appendix C.2 private key was
deliberately not copied.

## `rfc10073/`

`testvectors.json` holds the test vectors of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) ("Composite
Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509
Public Key Infrastructure"), Appendix E: for each of the eighteen composite
algorithms and the three pure ML-DSA ones, the public key `pk`, a
self-signed certificate `x5c`, the private key `sk` and `sk_pkcs8`, and
signatures `s` (empty context) and `sWithContext` over a fixed message.

The file is `src/testvectors.json` of
[lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs)
at commit `f0627ab34acfe1aee0abce4bee91ed2b577eab76` (the RFC's
`[TestVectors]` reference, "commit f0627ab"), unchanged, SHA-256
`a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0` (also
asserted by `tests/composite_rfc10073.rs`). It equals the JSON printed in
Appendix E of the RFC once that is unwrapped: removing the page headers
and footers and all whitespace from the RFC text and from the file gives
the same 490481 octets (no value in the file contains whitespace), and both
parse to the same JSON value, so the file carries exactly the content the
RFC publishes. The RFC text is "Copyright (c) 2026 IETF Trust and the
persons identified as the document authors" and is subject to BCP 78 and
the IETF Trust's Legal Provisions Relating to IETF Documents
(<https://trustee.ietf.org/license-info>).

The `sk` and `sk_pkcs8` values are published example keys, not secrets.
`crates/browntls-crypto/tests/data/rfc10073/testvectors.json` is an
identical copy (same SHA-256) that the `browntls-crypto` tests use.

## `acvp/`

`SLH-DSA-SHA2-128f-HashSLH-DSA-SHA256.json` holds two HashSLH-DSA test
cases of the NIST Automated Cryptographic Validation Protocol server, used by
`tests/slh_dsa_acvp.rs` to check the HashSLH-DSA message construction of the
test helper `tests/common/slh_dsa.rs` (FIPS 205 Algorithms 23 and 25 with a
SHA-256 pre-hash and a non-empty context) against an outside source. Both
are SLH-DSA-SHA2-128f with the `external` interface and the `SHA2-256`
pre-hash.

- Upstream repository: <https://github.com/usnistgov/ACVP-Server>
- Commit: `975de31eb83d87039ec88934fdc47d8c312b892d`
- Source files (`internalProjection.json`, which holds the prompts together
  with the expected results), with the SHA-256 of each:
  - `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json`,
    `62b42e7c27fda5de8a94aba2943ae413b59b6ea08141f3bc035b1eceae235dba`
  - `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`,
    `a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792`
- Local file SHA-256:
  `f229cbd28e08052abca6dc6002f4981703dba2b0de40d4c081b25426ae6239b5`

The file keeps, under a `sigGen` and a `sigVer` key, each upstream file's
`vsId`, `algorithm`, `mode` and `revision`, and one test group with all of
its fields but with a single test case: `sigGen` tcId 14 (deterministic,
224-octet context; all fields) and `sigVer` tcId 25 (a valid signature,
68-octet context; all fields except `sk`, which verification does not use).
Values are unchanged (trimmed in December 2026). The `sk` of the sigGen
case is a published test key, not a secret. The file is reproduced exactly
with Python 3, given the upstream sigGen and sigVer files and the output
path as arguments:

```python
import json, pathlib, sys

gen = json.loads(pathlib.Path(sys.argv[1]).read_text())
ver = json.loads(pathlib.Path(sys.argv[2]).read_text())

def pick(data, tc_id, drop):
    for group in data["testGroups"]:
        for t in group["tests"]:
            if t["tcId"] == tc_id:
                g = {k: v for k, v in group.items() if k != "tests"}
                t = {k: v for k, v in t.items() if k not in drop}
                return dict(g, tests=[t])
    raise SystemExit(f"tcId {tc_id} not found")

out = {
    "sigGen": dict(
        {k: gen[k] for k in ("vsId", "algorithm", "mode", "revision")},
        testGroups=[pick(gen, 14, ())],
    ),
    "sigVer": dict(
        {k: ver[k] for k in ("vsId", "algorithm", "mode", "revision")},
        testGroups=[pick(ver, 25, ("sk",))],
    ),
}
pathlib.Path(sys.argv[3]).write_text(json.dumps(out, indent=1) + "\n")
```

The upstream repository states the NIST software licence in its `README.md`
(it has no separate licence file); the notice is reproduced here in full, as
it requires:

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. You may improve, modify, and
> create derivative works of the software or any portion of the software, and
> you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should note
> the date and nature of any such change. Please explicitly acknowledge the
> National Institute of Standards and Technology as the source of the
> software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO
> WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF
> LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST
> NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE
> UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST
> DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE
> SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE
> CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and
> distributing the software and you assume all risks associated with its use,
> including but not limited to the risks and costs of program errors,
> compliance with applicable laws, damage to or loss of data, programs or
> equipment, and the unavailability or interruption of operation. This
> software is not intended to be used in any situation where a failure could
> cause risk of injury or damage to property. The software developed by NIST
> employees is not subject to copyright protection within the United States.

The vectors are the work of the National Institute of Standards and
Technology; the trimming described above is the only change.

## `pkits/`

The certificates of NIST's Public Key Interoperability Test Suite (PKITS,
the 2011 edition that uses SHA-256 and 2048-bit RSA keys) that sections 4.8
to 4.12 use (certificate policies, require explicit policy, policy
mappings, inhibit policy mapping, inhibit any policy), with the trust
anchor. They are the DER files of BoringSSL's `pki/testdata/nist-pkits/certs/`
at commit `1008a51a02ec2201d94231580b76781de5dd4eed`, unchanged. PKITS is
published by NIST's PKI Testing project
(<https://csrc.nist.gov/projects/pki-testing>) as a U.S. Government work.

`policy_cases.txt` restates, one line per case, the inputs and expected
results of those sections as BoringSSL's generated
`pki/testdata/nist-pkits/pkits_testcases-inl.h` (same commit) gives them,
including its subparts and its expected user-constrained policy sets. The
file header describes the format and the cases whose end entity is a CA
certificate (4.8.6, 4.8.7, 4.8.8 and 4.12.10), which path validation
refuses for that reason.

## `rfc9919/`

The examples of [RFC 9919](https://www.rfc-editor.org/rfc/rfc9919.html)
("The Lightweight Online Certificate Status Protocol (OCSP) Profile for
High-Volume Environments"), Appendix B, stored as the DER that the RFC
prints in Base64 (the Base64 lines decoded, nothing else changed). The RFC
text is "Copyright (c) 2026 IETF Trust and the persons identified as the
document authors" and is subject to BCP 78 and the IETF Trust's Legal
Provisions Relating to IETF Documents
(<https://trustee.ietf.org/license-info>).

| File | Source |
| --- | --- |
| `ca.der` | B.1, the issuing CA (P-521, self-signed) |
| `ee.der` | B.2, the end entity whose status is asked (P-256) |
| `responder.der` | B.3, the delegated responder (P-384, `id-pkix-ocsp-nocheck`) |
| `request.der` | B.4, the `OCSPRequest` for `ee.der` (SHA-256 `CertID`) |
| `response.der` | B.5, the `OCSPResponse` signed by `responder.der` (`byKey`) |

All three certificates are valid from 2024-04-02T12:37:47Z to
2025-04-02T12:37:47Z. The response is good for `ee.der`, with `thisUpdate`
2024-04-03T12:37:47Z and `nextUpdate` 2024-04-10T12:37:47Z.
