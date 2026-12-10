# Wycheproof test vectors

Test vectors from Project Wycheproof, used by the known-answer tests of this
crate.

## ML-DSA

The `mldsa_*` files are unmodified copies of the files of the same name in
`testvectors_v1/` of the upstream repository:

- Upstream repository: <https://github.com/C2SP/wycheproof>
- Commit: `65ca494727a52944c204441c860b039e6786b99b`
- Files: `mldsa_{44,65,87}_verify_test.json`,
  `mldsa_{44,65,87}_sign_seed_test.json` and
  `mldsa_{44,65,87}_sign_noseed_test.json`.
- Licence: Apache License 2.0 (the upstream `LICENSE` at that commit).

They are used by `src/mldsa/kat_tests.rs`.

## AES-CMAC and AES-SIV-CMAC

`aes_cmac_test.json` and `aes_siv_cmac_test.json` are unmodified copies of the
files of the same name in `testvectors_v1/` at the same upstream commit
(`65ca494727a52944c204441c860b039e6786b99b`), under the same licence. They
are used by `tests/siv_wycheproof.rs`.

## Brainpool ECDH and ECDSA

The `ecdh_brainpoolP*` and `ecdsa_brainpoolP*` files are unmodified copies
of the files of the same name in `testvectors_v1/` at the same upstream
commit (`65ca494727a52944c204441c860b039e6786b99b`), under the same licence.
They are used by `tests/brainpool_wycheproof.rs`. SHA-256 of each file:

| File | SHA-256 |
|---|---|
| `ecdh_brainpoolP256r1_test.json` | `8502c0259d85813d93cba5a664245b2d5ad1cdd3480a77337f3b377b8d63ccf4` |
| `ecdh_brainpoolP384r1_test.json` | `f32542f287664e337e1cc516e879de201ac023b6759a0d0637a4b687e96fd04f` |
| `ecdsa_brainpoolP256r1_sha256_test.json` | `0c1bb62a715cf20a0de88d5e81d05dbd8d0b439e4e8edd88d2229e98961583d4` |
| `ecdsa_brainpoolP256r1_sha256_p1363_test.json` | `beddd2f5367292929411830de16995dd8afd9a14e811a3d9f8a041d024c6fe35` |
| `ecdsa_brainpoolP384r1_sha384_test.json` | `b7338b35a71d3269abde4c2548ea6f95dff17f80ba5f34c20f9821da37963694` |
| `ecdsa_brainpoolP384r1_sha384_p1363_test.json` | `d3a1c429a56c4e26daf10a7db148653edb2588076b506839d73e254272aca7e0` |

## Other files

The other files in this directory were added before this note was written,
and their upstream commit was not recorded. They come from the same
upstream project.
