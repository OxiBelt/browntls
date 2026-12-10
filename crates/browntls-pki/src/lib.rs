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
