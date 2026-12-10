# RFC 10073 composite ML-DSA test vectors

`testvectors.json` holds the test vectors of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) ("Composite
Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509
Public Key Infrastructure"), Appendix E: for each of the eighteen composite
algorithms and the three pure ML-DSA ones, the public key `pk`, a
self-signed certificate `x5c`, the private key `sk` and `sk_pkcs8`, and
signatures `s` (empty context) and `sWithContext` over a fixed message. They
are used by `tests/composite_mldsa/` and the `crypto_composite_mldsa` fuzz
target.

The file is `src/testvectors.json` of
[lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs)
at commit `f0627ab34acfe1aee0abce4bee91ed2b577eab76` (the RFC's
`[TestVectors]` reference, "commit f0627ab"), unchanged, SHA-256
`a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0` (also
asserted by `tests/composite_mldsa/main.rs`). It equals the JSON printed in
Appendix E of the RFC once that is unwrapped: removing the page headers and
footers and all whitespace from the RFC text
(<https://www.rfc-editor.org/rfc/rfc10073.txt>, SHA-256
`f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0`) and from
the file gives the same 490481 octets (no value in the file contains
whitespace), and both parse to the same JSON value, so the file carries
exactly the content the RFC publishes. The RFC text is
"Copyright (c) 2026 IETF Trust and the persons identified as the document
authors" and is subject to BCP 78 and the IETF Trust's Legal Provisions
Relating to IETF Documents (<https://trustee.ietf.org/license-info>).

The `sk` and `sk_pkcs8` values are published example keys, not secrets. Do
not use them outside tests.
