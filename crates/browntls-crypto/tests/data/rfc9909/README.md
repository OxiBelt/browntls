# RFC 9909 SLH-DSA key and certificate examples

The SLH-DSA-SHA2-128s examples of
[RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html) ("Internet X.509
Public Key Infrastructure: Algorithm Identifiers for SLH-DSA"), Appendix C,
used by `tests/slhdsa_pkcs8.rs` and the `crypto_slhdsa` fuzz target. They
are specification examples, stored as the DER that the RFC prints in the
textual encoding of RFC 7468 (the Base64 lines decoded, nothing else
changed), taken from
<https://www.rfc-editor.org/rfc/rfc9909.txt> (SHA-256
`2c77519a6eeff691a2931a86643b0c9346ce7018303316d864cad1e585a5a50b`). The
RFC text is "Copyright (c) 2025 IETF Trust and the persons identified as the
document authors" and is subject to BCP 78 and the IETF Trust's Legal
Provisions Relating to IETF Documents
(<https://trustee.ietf.org/license-info>).

The private key is a published example, not a secret. Do not use it outside
tests.

| File | Source | SHA-256 |
| --- | --- | --- |
| `slh-dsa-sha2-128s-public-key.der` | Appendix C.1, `SubjectPublicKeyInfo` | `9ca44295c8d84ebe17e701e73812733f6d3e6cd717f5786f920fdb69ec427dae` |
| `slh-dsa-sha2-128s-private-key.der` | Appendix C.2, PKCS #8 | `c36429d25b24f76c57b795eeae6c881f47cb641ec321fd81ce25d00b9750991f` |
| `slh-dsa-sha2-128s-certificate.der` | Appendix C.3, self-signed certificate | `a193f351fb6adda8d2d273fdeac4d01ad17a4774d59de9e1afadcca0544900b0` |

The private key is PKCS #8 version 1 (`version` 0) without attributes or
public key; its public key is the Appendix C.1 key, and the certificate is
signed with it (pure SLH-DSA, empty context).
