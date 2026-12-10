//! Unit tests of the native provider's lists and defaults.

use super::*;
use crate::{CipherSuite, NamedGroup};

/// FIPS 180-4 example: SHA-1("abc").
#[test]
fn sha1_of_abc() {
    assert_eq!(
        sha1(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
        ]
    );
}

#[test]
fn provider_is_consistent() {
    let p = default_provider();
    // The three TLS 1.3 AEAD suites, and X25519MLKEM768 alone, whatever
    // the features.
    let suites: alloc::vec::Vec<_> = p.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        suites,
        [
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ]
    );
    assert!(ALL_CIPHER_SUITES.starts_with(&p.cipher_suites));
    let groups: alloc::vec::Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
    assert!(!p.fips());
    let mut buf = [0u8; 32];
    p.secure_random.fill(&mut buf).unwrap();
    assert_ne!(buf, [0u8; 32]);
    // The verification table with ML-DSA for TLS 1.3 and X.509, and
    // composite ML-DSA and SLH-DSA for X.509.
    let algs = p.signature_verification_algorithms;
    assert_eq!(algs.all.len(), DEFAULT_VERIFICATION_ALGS.len());
    assert!(
        algs.all
            .iter()
            .zip(DEFAULT_VERIFICATION_ALGS)
            .all(|(a, b)| {
                core::ptr::addr_eq(
                    *a as *const dyn SignatureVerificationAlgorithm,
                    *b as *const dyn SignatureVerificationAlgorithm,
                ) && a.public_key_alg_id() == b.public_key_alg_id()
            })
    );
    assert_eq!(
        algs.supported_schemes(),
        SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13.supported_schemes()
    );
    // The classical schemes first, in their order, then mldsa44,
    // mldsa65 and mldsa87.
    let schemes = algs.supported_schemes();
    let classical = SUPPORTED_SIG_ALGS.supported_schemes();
    assert_eq!(schemes[..classical.len()], classical[..]);
    assert_eq!(
        schemes[classical.len()..],
        [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    );
}

#[test]
fn mapping_only_references_listed_algorithms() {
    for (_, algs) in VERIFICATION_ALG_MAPPING {
        for alg in *algs {
            for list in [
                ALL_VERIFICATION_ALGS,
                ALL_VERIFICATION_ALGS_WITH_ML_DSA,
                DEFAULT_VERIFICATION_ALGS,
            ] {
                assert!(list.iter().any(|a| core::ptr::addr_eq(
                    *a as *const dyn SignatureVerificationAlgorithm,
                    *alg as *const dyn SignatureVerificationAlgorithm
                )));
            }
            // No TLS scheme maps to ML-DSA.
            assert!(!is_ml_dsa(*alg), "{alg:?}");
        }
    }
    // The opt-in changes the path algorithms only: the schemes (what
    // the library advertises and accepts in handshakes) are the same.
    assert_eq!(
        SUPPORTED_SIG_ALGS_WITH_ML_DSA.supported_schemes(),
        SUPPORTED_SIG_ALGS.supported_schemes()
    );
    // Every scheme in the TLS 1.2 suite lists has a verifier.
    let schemes = SUPPORTED_SIG_ALGS.supported_schemes();
    #[cfg(feature = "tls12")]
    for scheme in crate::tls12::TLS12_ECDSA_SCHEMES
        .iter()
        .chain(crate::tls12::TLS12_RSA_SCHEMES)
    {
        assert!(schemes.contains(scheme), "{scheme:?}");
    }
    assert_eq!(schemes.len(), 14);
    // The optional schemes come last (non-preferred): ed448, then the
    // RSASSA-PSS public key schemes.
    assert_eq!(
        schemes[schemes.len() - 4..],
        [
            SignatureScheme::ED448,
            SignatureScheme::RSA_PSS_PSS_SHA512,
            SignatureScheme::RSA_PSS_PSS_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA256,
        ]
    );
}

fn is_ml_dsa(alg: &dyn SignatureVerificationAlgorithm) -> bool {
    use browntls_pki::alg_id::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    [ML_DSA_44, ML_DSA_65, ML_DSA_87]
        .iter()
        .any(|id| alg.public_key_alg_id() == *id || alg.signature_alg_id() == *id)
}

/// The tables that turn ML-DSA off, and the X.509-only one, name no
/// ML-DSA scheme.
#[test]
fn classical_tables_exclude_ml_dsa() {
    assert!(!ALL_VERIFICATION_ALGS.iter().any(|a| is_ml_dsa(*a)));
    assert!(!SUPPORTED_SIG_ALGS.all.iter().any(|a| is_ml_dsa(*a)));
    let ml_dsa: alloc::vec::Vec<_> = ALL_VERIFICATION_ALGS_WITH_ML_DSA
        .iter()
        .filter(|a| is_ml_dsa(**a))
        .collect();
    assert_eq!(ml_dsa.len(), 3);
    for schemes in [
        SUPPORTED_SIG_ALGS.supported_schemes(),
        SUPPORTED_SIG_ALGS_WITH_ML_DSA.supported_schemes(),
    ] {
        for scheme in [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ] {
            assert!(!schemes.contains(&scheme), "{scheme:?}");
        }
    }
}

#[test]
fn optional_algorithms_are_non_preferred() {
    // The lists end with exactly the entries the server ranks last
    // (`is_non_preferred`), so list order and selection agree.
    for list in [COMPAT_KX_GROUPS, ALL_KX_GROUPS] {
        let flags: alloc::vec::Vec<bool> =
            list.iter().map(|g| g.name().is_non_preferred()).collect();
        let first = flags.iter().position(|f| *f).unwrap();
        assert!(flags[first..].iter().all(|f| *f), "{flags:?}");
    }
    assert!(
        DEFAULT_CIPHER_SUITES
            .iter()
            .all(|s| !s.suite().is_non_preferred())
    );
    assert!(
        DEFAULT_KX_GROUPS
            .iter()
            .all(|g| !g.name().is_non_preferred())
    );
    let tls13: alloc::vec::Vec<bool> = ALL_CIPHER_SUITES
        .iter()
        .filter(|s| s.tls13().is_some())
        .map(|s| s.suite().is_non_preferred())
        .collect();
    let first = tls13.iter().position(|f| *f).unwrap();
    assert!(tls13[first..].iter().all(|f| *f), "{tls13:?}");
    // X448, then FFDHE, follow every mandatory and recommended group.
    for list in [COMPAT_KX_GROUPS, ALL_KX_GROUPS] {
        let pos = |n: NamedGroup| list.iter().position(|g| g.name() == n).unwrap();
        let x448 = pos(NamedGroup::X448);
        assert!(x448 < pos(NamedGroup::FFDHE2048));
        for n in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert!(pos(n) < x448, "{n:?}");
        }
    }
    // ed448 follows every mandatory and recommended scheme.
    let schemes = SUPPORTED_SIG_ALGS.supported_schemes();
    let pos = |s: SignatureScheme| schemes.iter().position(|x| *x == s).unwrap();
    for s in [
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
    ] {
        assert!(pos(s) < pos(SignatureScheme::ED448), "{s:?}");
    }
    // Identified by key type: the EdDSA verifiers are zero-sized, so
    // their addresses do not tell them apart.
    let ed448 = ALL_VERIFICATION_ALGS
        .iter()
        .position(|a| a.public_key_alg_id() == browntls_pki::alg_id::ED448)
        .unwrap();
    let existing = [
        browntls_pki::alg_id::ECDSA_P256,
        browntls_pki::alg_id::ECDSA_P384,
        browntls_pki::alg_id::ECDSA_P521,
        browntls_pki::alg_id::ED25519,
        browntls_pki::alg_id::RSA_ENCRYPTION,
    ];
    for (i, alg) in ALL_VERIFICATION_ALGS.iter().enumerate() {
        if existing.contains(&alg.public_key_alg_id()) {
            assert!(i < ed448, "{alg:?}");
        }
    }
}

#[test]
fn kx_group_names_are_unique() {
    for (i, a) in ALL_KX_GROUPS.iter().enumerate() {
        for b in &ALL_KX_GROUPS[i + 1..] {
            assert_ne!(a.name(), b.name());
        }
    }
}
