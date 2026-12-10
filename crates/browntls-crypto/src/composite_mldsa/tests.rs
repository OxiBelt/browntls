//! Unit tests: the RFC 10073 Appendix D message representatives, the §6
//! algorithm table and the Appendix A sizes.

use alloc::vec::Vec;

use super::*;
use crate::hash::HashAlgorithm::{Sha256, Sha384, Sha512};

fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    s.chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap_or("zz"), 16).unwrap_or(0))
        .collect()
}

/// RFC 10073 Appendix D, both examples (id-MLDSA65-ECDSA-P256-SHA512).
#[test]
fn appendix_d_message_representatives() {
    let alg = Algorithm::MlDsa65EcdsaP256Sha512;
    let msg = unhex("00010203040506070809");
    let ph = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f\
              9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f90353\
              3";
    assert_eq!(
        unhex("436f6d706f73697465416c676f726974686d5369676e61747572657332303235"),
        PREFIX
    );

    let without = unhex(
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323\
         5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132\
         000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2\
         02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
    );
    let m = alg.message_representative(&msg, b"").unwrap_or_default();
    assert_eq!(m, without);
    assert_eq!(&m[m.len() - 64..], unhex(ph).as_slice());

    let ctx = unhex("0813061205162623");
    let with = unhex(
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323\
         5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132\
         0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c\
         3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85\
         4c342f903533",
    );
    assert_eq!(
        alg.message_representative(&msg, &ctx).unwrap_or_default(),
        with
    );
}

#[test]
fn message_representative_layout() {
    for alg in Algorithm::ALL {
        let label = alg.label().as_bytes();
        for ctx_len in [0usize, 1, 255] {
            let ctx: Vec<u8> = (0..ctx_len).map(|i| i as u8).collect();
            let m = alg.message_representative(b"msg", &ctx).unwrap_or_default();
            let ph = alg.pre_hash().output_len();
            assert_eq!(m.len(), 32 + label.len() + 1 + ctx_len + ph);
            assert_eq!(&m[..32], PREFIX);
            assert_eq!(&m[32..32 + label.len()], label);
            assert_eq!(usize::from(m[32 + label.len()]), ctx_len);
            assert_eq!(
                &m[33 + label.len()..33 + label.len() + ctx_len],
                ctx.as_slice()
            );
        }
        assert_eq!(
            alg.message_representative(b"msg", &[0; 256]),
            Err(Error::InvalidLength)
        );
    }
    // The three pre-hash functions on the message "abc".
    let tail = |alg: Algorithm| {
        let m = alg.message_representative(b"abc", b"").unwrap_or_default();
        m[m.len() - alg.pre_hash().output_len()..].to_vec()
    };
    assert_eq!(
        tail(Algorithm::MlDsa44EcdsaP256Sha256),
        unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        tail(Algorithm::MlDsa44Ed25519Sha512),
        unhex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    assert_eq!(
        tail(Algorithm::MlDsa87Ed448Shake256),
        unhex(
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
             d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
        )
    );
}

/// The RFC 10073 §6 table, spelled out independently of the macro.
#[test]
fn algorithm_table() {
    use EcdsaCurve::*;
    use MlDsaLevel::*;
    use Traditional::*;
    let pss = |modulus_bits, hash| RsaPss { modulus_bits, hash };
    let pkcs = |modulus_bits, hash| RsaPkcs1v15 { modulus_bits, hash };
    let ec = |curve, hash| Ecdsa { curve, hash };
    #[rustfmt::skip]
    let table: [(&str, &str, MlDsaLevel, PreHash, Traditional); 18] = [
        ("id-MLDSA44-RSA2048-PSS-SHA256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", MlDsa44, PreHash::Sha256, pss(2048, Sha256)),
        ("id-MLDSA44-RSA2048-PKCS15-SHA256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", MlDsa44, PreHash::Sha256, pkcs(2048, Sha256)),
        ("id-MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA44-Ed25519-SHA512", MlDsa44, PreHash::Sha512, Ed25519),
        ("id-MLDSA44-ECDSA-P256-SHA256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", MlDsa44, PreHash::Sha256, ec(P256, Sha256)),
        ("id-MLDSA65-RSA3072-PSS-SHA512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", MlDsa65, PreHash::Sha512, pss(3072, Sha256)),
        ("id-MLDSA65-RSA3072-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", MlDsa65, PreHash::Sha512, pkcs(3072, Sha256)),
        ("id-MLDSA65-RSA4096-PSS-SHA512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", MlDsa65, PreHash::Sha512, pss(4096, Sha384)),
        ("id-MLDSA65-RSA4096-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", MlDsa65, PreHash::Sha512, pkcs(4096, Sha384)),
        ("id-MLDSA65-ECDSA-P256-SHA512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", MlDsa65, PreHash::Sha512, ec(P256, Sha256)),
        ("id-MLDSA65-ECDSA-P384-SHA512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", MlDsa65, PreHash::Sha512, ec(P384, Sha384)),
        ("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", MlDsa65, PreHash::Sha512, ec(BrainpoolP256r1, Sha256)),
        ("id-MLDSA65-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512", MlDsa65, PreHash::Sha512, Ed25519),
        ("id-MLDSA87-ECDSA-P384-SHA512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", MlDsa87, PreHash::Sha512, ec(P384, Sha384)),
        ("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", MlDsa87, PreHash::Sha512, ec(BrainpoolP384r1, Sha384)),
        ("id-MLDSA87-Ed448-SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256", MlDsa87, PreHash::Shake256, Ed448),
        ("id-MLDSA87-RSA3072-PSS-SHA512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", MlDsa87, PreHash::Sha512, pss(3072, Sha256)),
        ("id-MLDSA87-RSA4096-PSS-SHA512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", MlDsa87, PreHash::Sha512, pss(4096, Sha384)),
        ("id-MLDSA87-ECDSA-P521-SHA512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512", MlDsa87, PreHash::Sha512, ec(P521, Sha512)),
    ];
    for (i, (alg, (name, label, level, ph, trad))) in
        Algorithm::ALL.into_iter().zip(table).enumerate()
    {
        assert_eq!(alg.name(), name);
        assert_eq!(alg.label(), label);
        assert_eq!(alg.ml_dsa(), level);
        assert_eq!(alg.pre_hash(), ph);
        assert_eq!(alg.traditional(), trad);
        // 1.3.6.1.5.5.7.6.(37 + i)
        let oid = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 37 + i as u8];
        assert_eq!(alg.oid(), oid);
        assert_eq!(Algorithm::from_oid(&oid), Some(alg));
    }
    assert_eq!(Algorithm::from_oid(&[0x2b, 6, 1, 5, 5, 7, 6, 36]), None);
    assert_eq!(Algorithm::from_oid(&[0x2b, 6, 1, 5, 5, 7, 6, 55]), None);
    assert_eq!(Algorithm::from_oid(&[0x2b, 6, 1, 5, 5, 7, 6]), None);
    assert_eq!(Algorithm::from_oid(&[]), None);
    assert_eq!(P256.oid(), crate::nist::p256::OID);
    assert_eq!(MlDsa65.name(), "ML-DSA-65");
}

/// RFC 10073 Appendix A, the signature column (the maxima marked with an
/// asterisk for ECDSA, exact values otherwise) and the fixed public key
/// sizes.
#[test]
fn appendix_a_sizes() {
    let sig: [usize; 18] = [
        2676, 2676, 2484, 2492, 3693, 3693, 3821, 3821, 3381, 3413, 3381, 3373, 4731, 4731, 4741,
        5011, 5139, 4766,
    ];
    for (alg, max) in Algorithm::ALL.into_iter().zip(sig) {
        assert_eq!(alg.max_signature_len(), max, "{}", alg.name());
        let pk = alg.ml_dsa().public_key_len();
        let fixed = match alg.traditional() {
            Traditional::Ecdsa { curve, .. } => Some(curve.public_key_len()),
            Traditional::Ed25519 => Some(32),
            Traditional::Ed448 => Some(57),
            _ => None,
        };
        let expected = match alg.name() {
            "id-MLDSA44-Ed25519-SHA512" => Some(1344),
            "id-MLDSA44-ECDSA-P256-SHA256" => Some(1377),
            "id-MLDSA65-ECDSA-P256-SHA512" | "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512" => {
                Some(2017)
            }
            "id-MLDSA65-ECDSA-P384-SHA512" => Some(2049),
            "id-MLDSA65-Ed25519-SHA512" => Some(1984),
            "id-MLDSA87-ECDSA-P384-SHA512" | "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512" => {
                Some(2689)
            }
            "id-MLDSA87-Ed448-SHAKE256" => Some(2649),
            "id-MLDSA87-ECDSA-P521-SHA512" => Some(2725),
            _ => None,
        };
        assert_eq!(fixed.map(|t| pk + t), expected, "{}", alg.name());
    }
}

#[test]
fn short_inputs_are_rejected() {
    for alg in Algorithm::ALL {
        let pk_len = alg.ml_dsa().public_key_len();
        let zeros = alloc::vec![0u8; pk_len + 1];
        for len in [0, pk_len, pk_len + 1] {
            assert!(matches!(
                VerifyingKey::from_bytes(alg, &zeros[..len]),
                Err(Error::InvalidKey)
            ));
        }
        for len in [0, 31, 32, 33] {
            assert!(matches!(
                SigningKey::from_bytes(alg, &[0x30; 33][..len]),
                Err(Error::InvalidKey)
            ));
        }
    }
}
