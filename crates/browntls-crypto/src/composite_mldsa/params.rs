//! The eighteen composite ML-DSA algorithms of RFC 10073 §6 and their
//! components (§6.1, Appendix B).

use crate::Error;
use crate::hash::HashAlgorithm;
use crate::mldsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use crate::{brainpool, nist};

/// The ML-DSA component of a composite algorithm (FIPS 204 parameter set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaLevel {
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

impl MlDsaLevel {
    /// The FIPS 204 name (`"ML-DSA-65"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => MlDsa44::NAME,
            Self::MlDsa65 => MlDsa65::NAME,
            Self::MlDsa87 => MlDsa87::NAME,
        }
    }

    /// Length of the ML-DSA public key, the prefix of every composite public
    /// key (RFC 10073 §4.1, Table 1).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => MlDsa44::VERIFYING_KEY_LEN,
            Self::MlDsa65 => MlDsa65::VERIFYING_KEY_LEN,
            Self::MlDsa87 => MlDsa87::VERIFYING_KEY_LEN,
        }
    }

    /// Length of the ML-DSA signature, the prefix of every composite
    /// signature (RFC 10073 §4.3, Table 1).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => MlDsa44::SIGNATURE_LEN,
            Self::MlDsa65 => MlDsa65::SIGNATURE_LEN,
            Self::MlDsa87 => MlDsa87::SIGNATURE_LEN,
        }
    }
}

/// The pre-hash function `PH` of a composite algorithm (RFC 10073 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreHash {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-512 (64 bytes).
    Sha512,
    /// SHAKE256 with 64 bytes of output (`SHAKE256(M, 512)`, as Ed448ph).
    Shake256,
}

impl PreHash {
    /// Output length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 | Self::Shake256 => 64,
        }
    }
}

/// The elliptic curve of an ECDSA component (RFC 10073 Appendix B, Table 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EcdsaCurve {
    /// secp256r1 (P-256).
    P256,
    /// secp384r1 (P-384).
    P384,
    /// secp521r1 (P-521).
    P521,
    /// brainpoolP256r1.
    BrainpoolP256r1,
    /// brainpoolP384r1.
    BrainpoolP384r1,
}

impl EcdsaCurve {
    /// DER contents of the curve's `namedCurve` OBJECT IDENTIFIER.
    #[must_use]
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::P256 => nist::p256::OID,
            Self::P384 => nist::p384::OID,
            Self::P521 => nist::p521::OID,
            Self::BrainpoolP256r1 => brainpool::bp256::OID,
            Self::BrainpoolP384r1 => brainpool::bp384::OID,
        }
    }

    /// Length of an uncompressed X9.62 point (`04 || X || Y`), the form of
    /// the traditional public key (RFC 10073 §4).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::P256 => nist::p256::UNCOMPRESSED_LEN,
            Self::P384 => nist::p384::UNCOMPRESSED_LEN,
            Self::P521 => nist::p521::UNCOMPRESSED_LEN,
            Self::BrainpoolP256r1 => brainpool::bp256::UNCOMPRESSED_LEN,
            Self::BrainpoolP384r1 => brainpool::bp384::UNCOMPRESSED_LEN,
        }
    }

    /// Maximum length of a DER `Ecdsa-Sig-Value` (RFC 10073 Appendix A):
    /// two INTEGERs below the group order `n`. The orders of the 256- and
    /// 384-bit curves have their top bit set, so an INTEGER can need a sign
    /// octet (72 and 104 octets); the 521-bit order needs none (139).
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 72,
            Self::P384 | Self::BrainpoolP384r1 => 104,
            Self::P521 => 139,
        }
    }
}

/// The traditional component of a composite algorithm (RFC 10073 §6 and
/// §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Traditional {
    /// RSASSA-PSS (`id-RSASSA-PSS`) with a modulus of exactly
    /// `modulus_bits` bits: `hash` is the message hash and the MGF1 hash,
    /// the salt is as long as its output and the trailer field is 1
    /// (RFC 10073 Tables 2 and 3).
    RsaPss {
        /// Modulus size in bits.
        modulus_bits: usize,
        /// Hash and MGF1 hash.
        hash: HashAlgorithm,
    },
    /// RSASSA-PKCS1-v1_5 (`sha256WithRSAEncryption` or
    /// `sha384WithRSAEncryption`) with a modulus of exactly
    /// `modulus_bits` bits.
    RsaPkcs1v15 {
        /// Modulus size in bits.
        modulus_bits: usize,
        /// Hash of the `DigestInfo`.
        hash: HashAlgorithm,
    },
    /// ECDSA (`ecdsa-with-SHA*`) on `curve` with `hash`.
    Ecdsa {
        /// The curve.
        curve: EcdsaCurve,
        /// The message hash.
        hash: HashAlgorithm,
    },
    /// Ed25519 (`id-Ed25519`, pure, RFC 8032).
    Ed25519,
    /// Ed448 (`id-Ed448`, pure with an empty context, RFC 8032).
    Ed448,
}

impl Traditional {
    /// Maximum length of the traditional signature.
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::RsaPss { modulus_bits, .. } | Self::RsaPkcs1v15 { modulus_bits, .. } => {
                modulus_bits / 8
            }
            Self::Ecdsa { curve, .. } => curve.max_signature_len(),
            Self::Ed25519 => crate::curve25519::ed25519::SIGNATURE_LEN,
            Self::Ed448 => crate::curve448::ed448::SIGNATURE_LEN,
        }
    }
}

/// The arc `id-alg` (1.3.6.1.5.5.7.6) under which RFC 10073 registers its
/// algorithms: DER contents without the last arc.
const ID_ALG: [u8; 7] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06];

/// Length of the longest signature label, bounding the message
/// representative `M'`.
pub(super) const MAX_LABEL_LEN: usize = 40;

macro_rules! algorithms {
    ($(
        $(#[$m:meta])*
        $variant:ident = $arc:literal, $name:literal, $label:literal,
        $level:ident, $ph:ident, $trad:expr;
    )*) => {
        /// A composite ML-DSA algorithm of RFC 10073 (§6): an ML-DSA parameter
        /// set, a traditional signature algorithm, a pre-hash function and a
        /// signature label, identified by one OBJECT IDENTIFIER
        /// (1.3.6.1.5.5.7.6.37 to .54) for public keys, private keys and
        /// signatures alike.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Algorithm {
            $($(#[$m])* $variant,)*
        }

        impl Algorithm {
            /// The eighteen algorithms in OID order.
            pub const ALL: [Self; 18] = [$(Self::$variant,)*];

            /// The last arc of the OBJECT IDENTIFIER (37 to 54).
            const fn arc(self) -> u8 {
                match self {
                    $(Self::$variant => $arc,)*
                }
            }

            /// The RFC 10073 name of the OBJECT IDENTIFIER
            /// (`"id-MLDSA65-ECDSA-P256-SHA512"`), also the `tcId` of the
            /// Appendix E test vectors.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// The ASCII signature label
            /// (`"COMPSIG-MLDSA65-ECDSA-P256-SHA512"`), bound into the
            /// message representative and used as the ML-DSA context string
            /// (RFC 10073 §2.2, §3.2).
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)*
                }
            }

            /// The ML-DSA parameter set.
            #[must_use]
            pub const fn ml_dsa(self) -> MlDsaLevel {
                match self {
                    $(Self::$variant => MlDsaLevel::$level,)*
                }
            }

            /// The pre-hash function `PH`.
            #[must_use]
            pub const fn pre_hash(self) -> PreHash {
                match self {
                    $(Self::$variant => PreHash::$ph,)*
                }
            }

            /// The traditional component.
            #[must_use]
            pub const fn traditional(self) -> Traditional {
                match self {
                    $(Self::$variant => $trad,)*
                }
            }
        }
    };
}

use HashAlgorithm::{Sha256, Sha384, Sha512};
use Traditional::{Ecdsa, Ed448, Ed25519, RsaPkcs1v15, RsaPss};

algorithms! {
    /// `id-MLDSA44-RSA2048-PSS-SHA256`.
    MlDsa44Rsa2048PssSha256 = 37, "id-MLDSA44-RSA2048-PSS-SHA256",
        "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", MlDsa44, Sha256,
        RsaPss { modulus_bits: 2048, hash: Sha256 };
    /// `id-MLDSA44-RSA2048-PKCS15-SHA256`.
    MlDsa44Rsa2048Pkcs15Sha256 = 38, "id-MLDSA44-RSA2048-PKCS15-SHA256",
        "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", MlDsa44, Sha256,
        RsaPkcs1v15 { modulus_bits: 2048, hash: Sha256 };
    /// `id-MLDSA44-Ed25519-SHA512`.
    MlDsa44Ed25519Sha512 = 39, "id-MLDSA44-Ed25519-SHA512",
        "COMPSIG-MLDSA44-Ed25519-SHA512", MlDsa44, Sha512, Ed25519;
    /// `id-MLDSA44-ECDSA-P256-SHA256`.
    MlDsa44EcdsaP256Sha256 = 40, "id-MLDSA44-ECDSA-P256-SHA256",
        "COMPSIG-MLDSA44-ECDSA-P256-SHA256", MlDsa44, Sha256,
        Ecdsa { curve: EcdsaCurve::P256, hash: Sha256 };
    /// `id-MLDSA65-RSA3072-PSS-SHA512`.
    MlDsa65Rsa3072PssSha512 = 41, "id-MLDSA65-RSA3072-PSS-SHA512",
        "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", MlDsa65, Sha512,
        RsaPss { modulus_bits: 3072, hash: Sha256 };
    /// `id-MLDSA65-RSA3072-PKCS15-SHA512` (with `sha256WithRSAEncryption`).
    MlDsa65Rsa3072Pkcs15Sha512 = 42, "id-MLDSA65-RSA3072-PKCS15-SHA512",
        "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", MlDsa65, Sha512,
        RsaPkcs1v15 { modulus_bits: 3072, hash: Sha256 };
    /// `id-MLDSA65-RSA4096-PSS-SHA512`.
    MlDsa65Rsa4096PssSha512 = 43, "id-MLDSA65-RSA4096-PSS-SHA512",
        "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", MlDsa65, Sha512,
        RsaPss { modulus_bits: 4096, hash: Sha384 };
    /// `id-MLDSA65-RSA4096-PKCS15-SHA512` (with `sha384WithRSAEncryption`).
    MlDsa65Rsa4096Pkcs15Sha512 = 44, "id-MLDSA65-RSA4096-PKCS15-SHA512",
        "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", MlDsa65, Sha512,
        RsaPkcs1v15 { modulus_bits: 4096, hash: Sha384 };
    /// `id-MLDSA65-ECDSA-P256-SHA512` (with `ecdsa-with-SHA256`).
    MlDsa65EcdsaP256Sha512 = 45, "id-MLDSA65-ECDSA-P256-SHA512",
        "COMPSIG-MLDSA65-ECDSA-P256-SHA512", MlDsa65, Sha512,
        Ecdsa { curve: EcdsaCurve::P256, hash: Sha256 };
    /// `id-MLDSA65-ECDSA-P384-SHA512` (with `ecdsa-with-SHA384`).
    MlDsa65EcdsaP384Sha512 = 46, "id-MLDSA65-ECDSA-P384-SHA512",
        "COMPSIG-MLDSA65-ECDSA-P384-SHA512", MlDsa65, Sha512,
        Ecdsa { curve: EcdsaCurve::P384, hash: Sha384 };
    /// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (with `ecdsa-with-SHA256`).
    MlDsa65EcdsaBrainpoolP256r1Sha512 = 47, "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", MlDsa65, Sha512,
        Ecdsa { curve: EcdsaCurve::BrainpoolP256r1, hash: Sha256 };
    /// `id-MLDSA65-Ed25519-SHA512`.
    MlDsa65Ed25519Sha512 = 48, "id-MLDSA65-Ed25519-SHA512",
        "COMPSIG-MLDSA65-Ed25519-SHA512", MlDsa65, Sha512, Ed25519;
    /// `id-MLDSA87-ECDSA-P384-SHA512` (with `ecdsa-with-SHA384`).
    MlDsa87EcdsaP384Sha512 = 49, "id-MLDSA87-ECDSA-P384-SHA512",
        "COMPSIG-MLDSA87-ECDSA-P384-SHA512", MlDsa87, Sha512,
        Ecdsa { curve: EcdsaCurve::P384, hash: Sha384 };
    /// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (with `ecdsa-with-SHA384`).
    MlDsa87EcdsaBrainpoolP384r1Sha512 = 50, "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
        "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", MlDsa87, Sha512,
        Ecdsa { curve: EcdsaCurve::BrainpoolP384r1, hash: Sha384 };
    /// `id-MLDSA87-Ed448-SHAKE256`.
    MlDsa87Ed448Shake256 = 51, "id-MLDSA87-Ed448-SHAKE256",
        "COMPSIG-MLDSA87-Ed448-SHAKE256", MlDsa87, Shake256, Ed448;
    /// `id-MLDSA87-RSA3072-PSS-SHA512`.
    MlDsa87Rsa3072PssSha512 = 52, "id-MLDSA87-RSA3072-PSS-SHA512",
        "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", MlDsa87, Sha512,
        RsaPss { modulus_bits: 3072, hash: Sha256 };
    /// `id-MLDSA87-RSA4096-PSS-SHA512`.
    MlDsa87Rsa4096PssSha512 = 53, "id-MLDSA87-RSA4096-PSS-SHA512",
        "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", MlDsa87, Sha512,
        RsaPss { modulus_bits: 4096, hash: Sha384 };
    /// `id-MLDSA87-ECDSA-P521-SHA512` (with `ecdsa-with-SHA512`).
    MlDsa87EcdsaP521Sha512 = 54, "id-MLDSA87-ECDSA-P521-SHA512",
        "COMPSIG-MLDSA87-ECDSA-P521-SHA512", MlDsa87, Sha512,
        Ecdsa { curve: EcdsaCurve::P521, hash: Sha512 };
}

/// DER contents of every algorithm's OBJECT IDENTIFIER, in [`Algorithm::ALL`]
/// order.
static OIDS: [[u8; 8]; 18] = {
    let mut out = [[0u8; 8]; 18];
    let mut i = 0;
    while i < 18 {
        let mut j = 0;
        while j < ID_ALG.len() {
            out[i][j] = ID_ALG[j];
            j += 1;
        }
        out[i][7] = Algorithm::ALL[i].arc();
        i += 1;
    }
    out
};

// The table is in OID order without gaps, every label fits the bound of the
// message representative, and labels are ASCII.
const _: () = {
    let mut i = 0;
    while i < 18 {
        let alg = Algorithm::ALL[i];
        assert!(alg.arc() as usize == 37 + i);
        let label = alg.label().as_bytes();
        assert!(label.len() <= MAX_LABEL_LEN);
        let mut j = 0;
        while j < label.len() {
            assert!(label[j].is_ascii_graphic());
            j += 1;
        }
        i += 1;
    }
};

impl Algorithm {
    /// DER contents of the OBJECT IDENTIFIER (1.3.6.1.5.5.7.6.37 to .54).
    #[must_use]
    pub fn oid(self) -> &'static [u8] {
        &OIDS[usize::from(self.arc() - 37)]
    }

    /// The algorithm with OBJECT IDENTIFIER contents `oid`, if any.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.oid() == oid)
    }

    /// Maximum length of a composite signature: the ML-DSA signature and the
    /// longest traditional signature (RFC 10073 Appendix A).
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        self.ml_dsa().signature_len() + self.traditional().max_signature_len()
    }

    /// Checks the length of an application context string (RFC 10073 §3.2
    /// and §3.3 step 1).
    pub(super) fn check_context(ctx: &[u8]) -> Result<u8, Error> {
        u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength)
    }
}
