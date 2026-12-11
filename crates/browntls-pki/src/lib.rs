//! PKI types and X.509 certificate path validation for browntls.
//!
//! This crate is the browntls counterpart of a "PKI types + WebPKI" layer:
//!
//! * [`types`]: DER containers for certificates, public keys, private keys,
//!   CRLs and trust anchors; [`server_name`]: TLS server names; [`time`]:
//!   validation time; [`pem`]: PEM decoding; [`alg_id`]: standard
//!   `AlgorithmIdentifier`s, including the RFC 9881 ML-DSA, RFC 9909
//!   SLH-DSA and RFC 10073 composite ML-DSA ones.
//! * [`EndEntityCert`]: certificate parsing, path building to a
//!   [`TrustAnchor`] (RFC 5280 §6), server name matching ([`ServerName`]) and
//!   handshake signature verification. Use [`ServiceIdentity`] and
//!   [`EndEntityCert::verify_service_identity`] for RFC 9525 DNS-ID, IP-ID,
//!   URI-ID and SRV-ID verification. [`crl`]: certificate revocation lists.
//!   [`policy`]: certificate policies (RFC 5280 §6.1, RFC 9618).
//! * Inspection of any certificate with the same strict parser: [`Cert`]
//!   (which `EndEntityCert` dereferences to) with its [`extensions`] and
//!   subject alternative names ([`GeneralName`]); [`Name`]: X.501
//!   distinguished names; [`SignedData`]: signatures of certificates, CRLs,
//!   certification requests and other signed messages, verified like path
//!   validation verifies them.
//! * [`unsigned`]: unsigned certificates (RFC 9925), accepted as trust
//!   anchors and refused wherever a signature is checked.
//! * [`SignatureVerificationAlgorithm`]: the seam through which a
//!   cryptography provider verifies signatures. This crate contains no
//!   cryptographic primitives.
//!
//! All input is treated as untrusted: parsing is strict DER with eager
//! validation, work is bounded by explicit budgets, and nothing here panics
//! on malformed input.
//!
//! The crate forbids `unsafe` code and requires `alloc`.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

// x86-64-v3 is the minimum x86-64 level (docs/Platforms.md). A copy of the
// check in browntls-crypto, here so that builds without that crate (the
// RustCrypto provider alone) enforce it too. Keep the two identical.
// Soft-float targets (no SSE2: `x86_64-unknown-none`, `x86_64-unknown-uefi`,
// kernels and firmware) are exempt: their ABI excludes the vector registers,
// and they keep run-time detection. rustdoc's documentation and doctest passes
// are exempt so that it needs no flag; they generate no code of this crate.
// (Passing `--cfg doc` to rustc would also skip the check.)
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    not(doc),
    not(doctest),
    not(all(
        target_feature = "avx",
        target_feature = "avx2",
        target_feature = "bmi1",
        target_feature = "bmi2",
        target_feature = "cmpxchg16b",
        target_feature = "f16c",
        target_feature = "fma",
        target_feature = "lzcnt",
        target_feature = "movbe",
        target_feature = "popcnt",
        target_feature = "sse3",
        target_feature = "sse4.1",
        target_feature = "sse4.2",
        target_feature = "ssse3",
        target_feature = "xsave"
    ))
))]
compile_error!(
    "browntls requires x86-64-v3 (AVX2, BMI1, BMI2, FMA, MOVBE and the rest \
     of the level) on x86-64: build with RUSTFLAGS=\"-C target-cpu=x86-64-v3\" \
     (or a later level, or `native` on such a machine), or add \
     `[target.'cfg(all(target_arch = \"x86_64\", target_feature = \"sse2\"))'] \
     rustflags = [\"-C\", \"target-cpu=x86-64-v3\"]` to .cargo/config.toml"
);

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod alg_id;
mod asn1_time;
mod cert;
pub mod crl;
mod crl_der;
pub mod crlite;
mod der;
mod error;
pub mod extensions;
pub mod name;
pub mod ocsp;
mod path;
pub mod pem;
pub mod policy;
mod revocation;
mod rsassa_pss;
pub mod sct;
pub mod server_name;
mod service_identity;
mod signed_data;
pub mod time;
pub mod transparency;
pub mod types;
pub mod unsigned;
mod verify;

pub use alg_id::AlgorithmIdentifier;
pub use cert::Cert;
pub use crl::{
    BorrowedCertRevocationList, BorrowedRevokedCert, CertRevocationList, CrlsRequired,
    ExpirationPolicy, OwnedCertRevocationList, OwnedRevokedCert, RevocationCheckDepth,
    RevocationOptions, RevocationOptionsBuilder, RevocationReason, RevokedCerts,
    UnknownStatusPolicy,
};
pub use error::Error;
pub use extensions::Extension;
pub use name::{AttributeTypeAndValue, GeneralName, Name, RelativeDistinguishedName};
pub use policy::{PathPolicies, PolicyOptions};
pub use server_name::{DnsName, InvalidDnsNameError, IpAddr, ServerName};
pub use service_identity::{
    InvalidServiceIdentity, ReferenceIdentifier, ServiceIdentity, SrvId, UriId, WildcardPolicy,
};
pub use signed_data::{SignedData, subject_public_keys_match};
pub use time::UnixTime;
pub use types::{
    CertificateDer, CertificateRevocationListDer, CertificateSigningRequestDer, Der,
    EchConfigListBytes, InvalidSignature, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
    PrivateSec1KeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, TrustAnchor,
};
pub use verify::{
    EndEntityCert, KeyUsage, PathVerifier, RawPublicKeyEntity, VerifiedPath,
    anchor_from_trusted_cert,
};
