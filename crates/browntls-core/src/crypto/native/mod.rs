//! The default [`CryptoProvider`], backed by `browntls-crypto`.
//!
//! Everything here is plain static data, so any item can be combined with
//! items from another provider (or an application's own implementation) to
//! build a mixed provider:
//!
//! ```
//! # #[cfg(feature = "rustcrypto")] {
//! use browntls_core::crypto::{native, rustcrypto};
//!
//! // Native record protection, hashing and key exchange, with RustCrypto
//! // certificate and handshake signature verification and key loading.
//! let mut provider = native::default_provider();
//! provider.signature_verification_algorithms = rustcrypto::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13;
//! provider.key_provider = rustcrypto::KEY_PROVIDER_WITH_ML_DSA;
//! # let _ = provider;
//! # }
//! ```
//!
//! | Item | Backing |
//! |---|---|
//! | [`cipher_suite`] | SHA-2, HMAC, HKDF, the TLS 1.2 PRF, AES-GCM, ChaCha20-Poly1305 and AES-CCM from `browntls_crypto::{hash, hmac, hkdf, tls12_prf, gcm, chacha, ccm}`; TLS 1.2 AES-CBC with HMAC-SHA1/SHA-256/SHA-384 from `browntls_crypto::{cbc, tls_cbc}` |
//! | [`kx_group`] | `browntls_crypto::{curve25519::x25519, curve448::x448, nist, mlkem, ffdhe}` |
//! | [`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`] (default) | `browntls_crypto::{nist, curve25519::ed25519, curve448::ed448, rsa, mldsa}` |
//! | [`KEY_PROVIDER_WITH_ML_DSA`] (default; [`sign`]) | ECDSA, Ed25519, Ed448, RSA and ML-DSA signing keys from `browntls-crypto` |
//! | [`SUPPORTED_SIG_ALGS`], [`KEY_PROVIDER`] (ML-DSA turned off) | the above without `browntls_crypto::mldsa` |
//! | [`SUPPORTED_SIG_ALGS_WITH_ML_DSA`] | ML-DSA certificate paths without the TLS 1.3 ML-DSA schemes |
//! | [`SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`], [`sign::RsaPkcs1LegacySigningKey`] (opt-in) | `browntls_crypto::rsa` for the RFC 9963 legacy schemes of a TLS 1.3 client |
//! | [`SECURE_RANDOM`] | `browntls_crypto::rand::OsRng` |
//! | [`ticketer`] | AES-256-GCM from `browntls_crypto::gcm` |
//!
//! The random source, `browntls_crypto::rand::OsRng`, issues `getrandom(2)`
//! directly on Linux x86-64, aarch64 and riscv64. Other targets need
//! `browntls-crypto`'s `getrandom` feature.
//!
//! Nothing here claims FIPS validation.
//!
//! # ML-DSA in TLS 1.3 (default)
//!
//! [`default_provider`] authenticates with ML-DSA keys in TLS 1.3, as
//! `draft-ietf-tls-mldsa-06` ("Use of ML-DSA in TLS 1.3") specifies, and
//! verifies ML-DSA certificate paths (RFC 9881). The draft is approved by
//! the IESG but not yet a published RFC, and its code points are
//! registered with "Recommended: N": a peer may well not support them. The
//! schemes `mldsa44`, `mldsa65` and `mldsa87` (0x0904 to 0x0906) sign
//! `CertificateVerify` with pure ML-DSA and the empty context string,
//! under an end-entity key of the same parameter set. Two provider fields
//! carry it, each of which can be changed on its own:
//!
//! * `signature_verification_algorithms` is
//!   [`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`]: a peer's ML-DSA
//!   `CertificateVerify` and ML-DSA-signed certificates and CRLs verify,
//!   and the three schemes are listed, after the classical ones, in the
//!   `signature_algorithms` of every ClientHello that offers TLS 1.3 and
//!   every TLS 1.3 CertificateRequest the configuration sends.
//! * `key_provider` is [`KEY_PROVIDER_WITH_ML_DSA`]: ML-DSA private keys
//!   (RFC 9881 PKCS #8) load, so that a certified key signs with its
//!   scheme when the peer offers it ([`sign::MlDsaSigningKey`]), as a
//!   server or as a client (mutual TLS).
//!
//! The classical schemes stay ahead of the ML-DSA ones, so a peer that
//! offers both and holds both kinds of certificate keeps choosing as
//! before; a certified key signs only with the scheme of its own type, so
//! for a single key the order changes nothing. The schemes are used in
//! TLS 1.3 (and with it QUIC and DTLS 1.3) only: never in a TLS 1.2 or
//! DTLS 1.2 handshake, whichever side holds the key, and never in
//! delegated credentials (RFC 9345) or exported authenticators
//! (RFC 9261), for which no specification defines them. ML-DSA-signed
//! certificate paths validate in every protocol version. A peer without
//! ML-DSA fails the handshake with an ML-DSA-only peer as it would with
//! any unsupported key type; nothing falls back to another algorithm
//! unless the application configures another certified key.
//!
//! ## Turning ML-DSA off
//!
//! The classical items are kept: [`SUPPORTED_SIG_ALGS`] verifies and
//! advertises no ML-DSA, [`KEY_PROVIDER`] loads no ML-DSA key. Between the
//! two, [`SUPPORTED_SIG_ALGS_WITH_ML_DSA`] verifies ML-DSA certificate
//! paths but adds no TLS signature scheme;
//! [`ALL_VERIFICATION_ALGS_WITH_ML_DSA`] lists exactly which signatures the
//! ML-DSA tables cover.
//!
//! ```
//! use std::sync::Arc;
//!
//! use browntls_core::crypto::native;
//! use browntls_core::{ClientConfig, RootCertStore};
//!
//! let mut provider = native::default_provider();
//! // Neither offer nor accept ML-DSA handshake signatures, and refuse
//! // ML-DSA-signed certificates.
//! provider.signature_verification_algorithms = native::SUPPORTED_SIG_ALGS;
//! // Load no ML-DSA private key (`with_single_cert`,
//! // `with_client_auth_cert`, `CertifiedKey::from_der`).
//! provider.key_provider = native::KEY_PROVIDER;
//! let provider = Arc::new(provider);
//!
//! # let roots = Arc::new(RootCertStore::empty());
//! // `with_root_certificates` builds a `WebPkiServerVerifier` with the
//! // provider's algorithms, as `WebPkiServerVerifier::builder_with_provider`
//! // and `WebPkiClientVerifier::builder_with_provider` do.
//! let config = ClientConfig::builder_with_provider(provider)
//!     .with_safe_default_protocol_versions()?
//!     .with_root_certificates(roots)
//!     .with_no_client_auth();
//! # let _ = config;
//! # Ok::<(), browntls_core::Error>(())
//! ```
//!
//! # Legacy RSA client authentication in TLS 1.3 (opt-in)
//!
//! TLS 1.3 signs handshakes with RSASSA-PSS, which some RSA keys cannot
//! do: keys in hardware tokens or operating system key stores that offer
//! RSASSA-PKCS1-v1_5 only. RFC 9963 defines `rsa_pkcs1_sha256_legacy`,
//! `rsa_pkcs1_sha384_legacy` and `rsa_pkcs1_sha512_legacy` (0x0420,
//! 0x0520, 0x0620) so that such a key can still authenticate a TLS 1.3
//! *client*, and for nothing else. As its §3 asks, they are disabled by
//! default, and each side opts in separately:
//!
//! * A server sets [`SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`] as the
//!   `signature_verification_algorithms` of the provider its client
//!   certificate verifier is built with. Its TLS 1.3 CertificateRequest
//!   then lists the three schemes after the others, and it accepts a
//!   client's `CertificateVerify` signed with one, in the handshake or in
//!   post-handshake authentication: the opt-in is visible on the wire.
//! * A client gives its certificate a key that chooses these schemes:
//!   [`sign::RsaPkcs1LegacySigningKey`], loaded by
//!   [`sign::any_rsa_pkcs1_legacy_type`], for key material in memory, or
//!   its own `SigningKey` for a key held elsewhere. [`KEY_PROVIDER`] and
//!   the other RSA keys never choose them, so a key that can sign with
//!   RSASSA-PSS keeps doing so.
//!
//! Nothing else changes, whatever is configured. A ClientHello never lists
//! the schemes, no server signs with them and no client accepts them from
//! a server, so server authentication with an RSA key still requires
//! RSASSA-PSS. TLS 1.2 handshakes, delegated credentials (RFC 9345) and
//! exported authenticators (RFC 9261) never use them. A signature verifies
//! only in the exact encoding of RFC 8017 §8.2, `DigestInfo` with its
//! NULL parameters.
//!
//! ```
//! use std::sync::Arc;
//!
//! use browntls_core::crypto::native;
//!
//! // A server that also accepts clients whose RSA key signs with
//! // RSASSA-PKCS1-v1_5 only: build its `WebPkiClientVerifier` with this
//! // provider (`builder_with_provider`).
//! let mut provider = native::default_provider();
//! provider.signature_verification_algorithms =
//!     native::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY;
//! let provider = Arc::new(provider);
//! # let _ = provider;
//!
//! // A client whose RSA key must not be asked for RSASSA-PSS.
//! # fn client(
//! #     chain: Vec<browntls_core::pki_types::CertificateDer<'static>>,
//! #     der: browntls_core::pki_types::PrivateKeyDer<'static>,
//! # ) -> Result<(), browntls_core::Error> {
//! let key = native::sign::any_rsa_pkcs1_legacy_type(&der)?;
//! let certified = browntls_core::sign::CertifiedKey::new(chain, key);
//! // ... `.with_client_auth_certified_key(certified)` on the builder.
//! # let _ = certified;
//! # Ok(())
//! # }
//! ```
//!
//! # Hardware acceleration
//!
//! The primitives select accelerated backends at run time under a
//! process-wide policy per algorithm family, re-exported here as [`accel`].
//! Acceleration comes in two kinds, each with its own level (`Required`,
//! `Preferred` (default) or `None`):
//!
//! * SIMD: AVX2/AVX-512, NEON, RVV vector units.
//! * Dedicated instructions: AES-NI, PCLMULQDQ, SHA, Armv8 AES/PMULL/SHA,
//!   RISC-V Zk\*/Zvk\*, and scalar multi-precision extensions (BMI2/ADX).
//!
//! [`accel::status_all`], [`accel::accelerated`] and
//! [`accel::accelerated_by`] report what is in use.
//!
//! ```
//! use browntls_core::crypto::native::{self, accel::{self, Acceleration, Algorithm, Kind, Policy}};
//!
//! // Which algorithms run accelerated right now, and how?
//! for s in accel::accelerated() {
//!     println!("{s}"); // e.g. "AES: AES-NI [uses dedicated] (...)"
//! }
//!
//! // Never use the SIMD units, but keep dedicated instructions such as AES-NI.
//! let provider = native::default_provider_with_acceleration(Policy::new(
//!     Acceleration::None,
//!     Acceleration::Preferred,
//! ))?;
//! # let _ = provider;
//!
//! // Require dedicated AES instructions, or fail at start-up.
//! if accel::set_kind(Algorithm::Aes, Kind::Dedicated, Acceleration::Required).is_err() {
//!     // No AES instructions on this CPU: decide what to do (here: continue).
//! }
//! # accel::set_policy_all(Policy::PREFERRED).unwrap();
//! # Ok::<(), browntls_core::Error>(())
//! ```
//!
//! ## Load-aware routing
//!
//! The policy picks one backend per family. With the `std` feature,
//! [`accel::load`] can also move part of a family's work to another
//! permitted backend while the selected one runs slower than it usually
//! does, for example because other work is using the same instructions.
//! It is off by default and process-wide. Enable it before creating
//! connections: AES-GCM keys are only routed if they were created while it
//! was enabled. Nothing a peer can observe changes, since every backend
//! computes the same results.
//!
//! Routed: AES-GCM and ChaCha20-Poly1305 records of at least 4096 bytes,
//! X25519, P-256, P-384, P-521 and ML-KEM key exchange (also inside the
//! hybrid groups), ECDSA signatures and verifications on those curves, and
//! RSA signatures with 2048-, 3072- and 4096-bit keys.
//!
//! ```
//! use browntls_core::crypto::native::accel::load;
//!
//! # #[cfg(feature = "std")] {
//! // Shift when a backend is 25% slower than usual (the default).
//! load::enable(load::Config::DEFAULT).expect("built with `std`");
//!
//! // Later: what is each kind of work doing?
//! for s in load::status_all() {
//!     println!("{s}"); // e.g. "AES records (256-bit key): steady on AES-NI (...)"
//! }
//! # load::disable();
//! # }
//! ```
//!
//! Linux kernel TLS can be the first place for a connection's records,
//! ahead of the backends: see [`accel::load::kernel`] and the `routing`
//! module of the `browntls-ktls` crate, which places connections by it.
//!
//! Whether routing helps depends on the machine: work only moves to a
//! backend that measures faster than the congested one at that moment.
//! See [`accel::load`] for the mechanism, its security considerations and
//! its limits, and `docs/Performance.md` for measurements.
//!
//! Keys select their backend when created, so set policies before building
//! configurations and connections.

use browntls_crypto::rand::{OsRng, SecureRandom as _};
use browntls_pki::{PrivateKeyDer, SignatureVerificationAlgorithm};

use crate::Error;
use crate::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SupportedKxGroup};
use crate::enums::SignatureScheme;
use crate::sign::SigningKey;
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::webpki::WebPkiSupportedAlgorithms;

pub mod aead;
pub mod delegated_credential;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
#[cfg(feature = "tls12")]
pub mod prf;
pub mod quic;
pub mod sign;
pub mod ticketer;
pub mod verify;

pub(crate) mod ccm;
pub(crate) mod kx;
mod rsa_pkcs1_legacy;
mod sign_mldsa;
#[cfg(feature = "tls12")]
pub(crate) mod tls12;
#[cfg(feature = "tls12")]
pub(crate) mod tls12_cbc;
#[cfg(feature = "tls12")]
mod tls12_ccm;
#[cfg(feature = "tls12")]
mod tls12_psk;
#[cfg(feature = "tls12")]
pub(crate) mod tls12_pwd;
#[cfg(feature = "tls12")]
pub(crate) mod tls12_srp;
pub(crate) mod tls13;
mod verify_mldsa;

pub use rsa_pkcs1_legacy::{
    RSA_PKCS1_LEGACY_VERIFICATION_ALG_MAPPING, SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY,
    VERIFICATION_ALG_MAPPING_WITH_RSA_PKCS1_LEGACY,
};
pub use sign_mldsa::{
    KEY_PROVIDER_WITH_ML_DSA, ML_DSA_VERIFICATION_ALG_MAPPING, NativeWithMlDsa,
    SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13, VERIFICATION_ALG_MAPPING_WITH_ML_DSA,
};
pub use verify_mldsa::{
    ALL_VERIFICATION_ALGS_WITH_ML_DSA, ML_DSA_VERIFICATION_ALGS, SUPPORTED_SIG_ALGS_WITH_ML_DSA,
};

/// The provider with [`DEFAULT_CIPHER_SUITES`], [`DEFAULT_KX_GROUPS`],
/// [`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`], [`SECURE_RANDOM`] and
/// [`KEY_PROVIDER_WITH_ML_DSA`]: ML-DSA certificates and TLS 1.3 ML-DSA
/// authentication are enabled (see the
/// [module documentation](self#ml-dsa-in-tls-13-default)).
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13,
        secure_random: SECURE_RANDOM,
        key_provider: KEY_PROVIDER_WITH_ML_DSA,
    }
}

/// [`default_provider`] with every certificate suite
/// ([`ALL_CIPHER_SUITES`]) and [`COMPAT_KX_GROUPS`]: the lists the unit tests
/// of TLS 1.2 and of the classical groups need.
#[cfg(test)]
pub(crate) fn compat_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: COMPAT_KX_GROUPS.to_vec(),
        ..default_provider()
    }
}

/// SHA-1 of `data` (FIPS 180-4), in one call.
///
/// For the identifiers that older specifications define with SHA-1 and
/// that only name a key or a certificate: OCSP certificate identifiers
/// (RFC 5019) and the hashes of RFC 6066 (`trusted_ca_keys`,
/// `client_certificate_url`). Nothing is signed or authenticated with it.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    use browntls_crypto::hash::{HashFunction, Sha1};
    let mut out = [0u8; 20];
    out.copy_from_slice(Sha1::digest(data).as_ref());
    out
}

/// SHA-1 and SHA-2 for OpenPGP fingerprints and signatures
/// ([`crate::openpgp`]).
pub const OPENPGP_HASHES: crate::openpgp::OpenPgpHashes = crate::openpgp::OpenPgpHashes {
    sha1,
    sha256: |data| one_shot::<browntls_crypto::hash::Sha256, 32>(data),
    sha384: |data| one_shot::<browntls_crypto::hash::Sha384, 48>(data),
    sha512: |data| one_shot::<browntls_crypto::hash::Sha512, 64>(data),
};

fn one_shot<H: browntls_crypto::hash::HashFunction, const N: usize>(data: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(H::digest(data).as_ref());
    out
}

/// Acceleration policy and status of the primitives behind this provider
/// (`browntls_crypto::accel`).
pub use browntls_crypto::accel;

/// [`default_provider`] after applying `policy` (SIMD and dedicated-
/// instruction levels) to every algorithm family of [`accel`].
///
/// The policy is process-wide and also affects other users of
/// `browntls-crypto` in the process. To set levels for selected families
/// only, use [`accel::set_policy`] or [`accel::set_kind`].
///
/// # Errors
///
/// When a kind is [`accel::Acceleration::Required`], returns
/// [`Error::General`] and changes no policy unless every family has an
/// available backend satisfying `policy` (see [`accel::status_all`]).
pub fn default_provider_with_acceleration(policy: accel::Policy) -> Result<CryptoProvider, Error> {
    accel::set_policy_all(policy).map_err(|_| {
        Error::General(alloc::string::String::from(
            "the requested hardware acceleration is not available for every algorithm",
        ))
    })?;
    Ok(default_provider())
}

/// The provider's random source and private key loader.
#[derive(Debug)]
pub struct Native;

/// The random source: the operating system's (`browntls_crypto::rand::OsRng`).
pub static SECURE_RANDOM: &dyn SecureRandom = &Native;

/// Loads ECDSA (P-256, P-384, P-521; PKCS #8 or SEC 1), Ed25519 and Ed448
/// (PKCS #8) and RSA (PKCS #8 or PKCS #1; in PKCS #8 also RSASSA-PSS keys)
/// private keys; see [`sign::any_supported_type`]. No ML-DSA key: this is
/// the loader without ML-DSA, the default being
/// [`KEY_PROVIDER_WITH_ML_DSA`].
pub static KEY_PROVIDER: &dyn KeyProvider = &Native;

impl SecureRandom for Native {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        OsRng.fill(buf).map_err(|_| GetRandomFailed)
    }
}

impl KeyProvider for Native {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        sign::any_supported_type(&key_der)
    }
}

/// The cipher suites enabled by [`default_provider`], in preference order:
/// the three TLS 1.3 AEAD suites `TLS13_AES_256_GCM_SHA384`,
/// `TLS13_CHACHA20_POLY1305_SHA256` and `TLS13_AES_128_GCM_SHA256`, which
/// also open [`ALL_CIPHER_SUITES`] in that order.
///
/// Every other suite is opt-in: add it to the provider's `cipher_suites`
/// from [`ALL_CIPHER_SUITES`] or [`cipher_suite`].
///
/// The RFC 9846 optional suites form the non-preferred tier of
/// [`ALL_CIPHER_SUITES`] after every AES-GCM and ChaCha20-Poly1305 suite:
/// `TLS13_AES_128_CCM_SHA256`, then `TLS13_AES_128_CCM_8_SHA256`. A browntls
/// server picks them only when the client shares nothing preferred, whatever
/// the client's order. `TLS13_AES_128_CCM_8_SHA256` has a 64-bit tag: a key
/// accepts at most 2^7 failed authentications (RFC 9147 Appendix B.3), and
/// its keys cannot be exported for kernel TLS.
///
/// The TLS 1.2 suites need TLS 1.2 in the configuration's versions and a
/// key exchange group TLS 1.2 can use ([`COMPAT_KX_GROUPS`]). The TLS 1.2
/// part of [`ALL_CIPHER_SUITES`] ends with its own non-preferred tier: the
/// ECDHE AES-CBC suites of RFC 5246, RFC 5289 and RFC 8422
/// (`GenericBlockCipher`), which a browntls
/// peer uses only with the `encrypt_then_mac` extension (RFC 7366) unless
/// `allow_mac_then_encrypt` is set (never over DTLS 1.2), and only when no
/// AEAD suite is shared. Their keys cannot be exported for kernel TLS.
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    tls13::TLS13_AES_128_GCM_SHA256,
];

/// Every certificate-authenticated cipher suite this provider implements,
/// in preference order. The TLS 1.2 PSK suites are opt-in and listed
/// apart, in [`TLS12_PSK_CIPHER_SUITES`].
///
/// The TLS 1.3 suites of RFC 9846's optional, non-preferred tier,
/// `TLS13_AES_128_CCM_SHA256` and `TLS13_AES_128_CCM_8_SHA256`, follow every
/// AES-GCM and ChaCha20-Poly1305 suite. The TLS 1.2 AES-CBC suites follow
/// every TLS 1.2 AEAD suite: HMAC-SHA256/SHA384 suites first, then the
/// HMAC-SHA1 suites (SHA-1 is used as an HMAC only, never for signatures;
/// RFC 9155).
///
/// The RFC 5054 SRP suites are deliberately absent, as from
/// [`DEFAULT_CIPHER_SUITES`]: they authenticate with a password and need
/// configuration of their own ([`crate::srp`]), so an application adds
/// them explicitly from [`cipher_suite::ALL_SRP_CIPHER_SUITES`]. So are the
/// RFC 8492 TLS-PWD suites ([`crate::pwd`],
/// [`cipher_suite::ALL_PWD_CIPHER_SUITES`]).
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    tls13::TLS13_AES_128_GCM_SHA256,
    tls13::TLS13_AES_128_CCM_SHA256,
    tls13::TLS13_AES_128_CCM_8_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    #[cfg(feature = "tls12")]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
];

/// The TLS 1.2 cipher suites authenticated by a pre-shared key instead of a
/// certificate, in preference order; in no default list.
///
/// To use them, add them to the provider's `cipher_suites` and configure
/// keys: [`ClientConfig::tls12_psks`](crate::ClientConfig::tls12_psks),
/// [`ServerConfig::tls12_psks`](crate::ServerConfig::tls12_psks). See
/// [`crate::psk::tls12`].
///
/// The `ECDHE_PSK` suites (RFC 5489, RFC 8442) come first: AES-GCM, then
/// the non-preferred AES-CCM and AES-CBC tier. The `PSK` suites (RFC 5487)
/// follow; they lack forward secrecy, and a browntls server picks them only
/// when nothing else is shared ([`CipherSuite::lacks_forward_secrecy`]).
/// `TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256` has a 64-bit tag, and the
/// AES-CCM-8 and AES-CBC suites' keys cannot be exported for kernel TLS.
///
/// [`CipherSuite::lacks_forward_secrecy`]: crate::CipherSuite::lacks_forward_secrecy
#[cfg(feature = "tls12")]
pub static TLS12_PSK_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA,
    tls12_psk::TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA,
    tls12_psk::TLS_PSK_WITH_AES_256_GCM_SHA384,
    tls12_psk::TLS_PSK_WITH_AES_128_GCM_SHA256,
    tls12_psk::TLS_PSK_WITH_AES_256_CBC_SHA384,
    tls12_psk::TLS_PSK_WITH_AES_128_CBC_SHA256,
];

/// The individual cipher suites.
pub mod cipher_suite {
    #[cfg(feature = "tls12")]
    pub use super::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    #[cfg(feature = "tls12")]
    pub use super::tls12_cbc::{
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    };
    #[cfg(feature = "tls12")]
    pub use super::tls12_psk::{
        TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA, TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
        TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256, TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256,
        TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256, TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384, TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384,
        TLS_PSK_WITH_AES_128_CBC_SHA256, TLS_PSK_WITH_AES_128_GCM_SHA256,
        TLS_PSK_WITH_AES_256_CBC_SHA384, TLS_PSK_WITH_AES_256_GCM_SHA384,
    };
    /// The RFC 8492 TLS-PWD suites, in no default list (see [`crate::pwd`]).
    #[cfg(feature = "tls12")]
    pub use super::tls12_pwd::{
        ALL_PWD_CIPHER_SUITES, TLS_ECCPWD_WITH_AES_128_CCM_SHA256,
        TLS_ECCPWD_WITH_AES_128_GCM_SHA256, TLS_ECCPWD_WITH_AES_256_CCM_SHA384,
        TLS_ECCPWD_WITH_AES_256_GCM_SHA384,
    };
    /// The RFC 5054 SRP suites, in no default list (see [`crate::srp`]).
    #[cfg(feature = "tls12")]
    pub use super::tls12_srp::{
        ALL_SRP_CIPHER_SUITES, TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
        TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA, TLS_SRP_SHA_WITH_AES_128_CBC_SHA,
        TLS_SRP_SHA_WITH_AES_256_CBC_SHA,
    };
    pub use super::tls13::{
        TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_SHA256, TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
}

/// The individual key exchange groups.
pub mod kx_group {
    pub use super::kx::{
        FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192, MLKEM768, MLKEM1024, SECP256R1,
        SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, SECP384R1MLKEM1024_CODEPOINT, SECP521R1,
        X448, X25519, X25519MLKEM768,
    };
}

/// The key exchange groups enabled by [`default_provider`]: X25519MLKEM768
/// (RFC 10024) alone.
///
/// The hybrid is a TLS 1.3 (and DTLS 1.3) group. A peer without it gets a
/// `handshake_failure`, and TLS 1.2 cannot use it. An application that
/// must reach such peers, or enables TLS 1.2, sets the provider's
/// `kx_groups` to [`COMPAT_KX_GROUPS`], to a list from [`kx_group`], or to
/// [`ALL_KX_GROUPS`].
///
/// The `prefer-post-quantum` feature no longer changes this list.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[kx::X25519MLKEM768];

/// The key exchange groups of earlier browntls defaults, in preference
/// order: X25519MLKEM768, then the classical groups for peers without it
/// and for TLS 1.2. Opt-in.
///
/// The RFC 9846 optional groups follow as a non-preferred tier, behind every
/// other group: X448 (RFC 7748), then the RFC 7919 finite-field groups,
/// usable for TLS 1.3 only (RFC 10015 §3). A client never sends their key
/// shares first; a server selects one only when the client supports no
/// earlier group (a key share for an optional group is answered with a
/// HelloRetryRequest for a preferred group the client supports).
///
/// FFDHE6144 and FFDHE8192 are left out (they remain in [`ALL_KX_GROUPS`]):
/// a server spends about 10 and 20 ms per handshake on them, more than 100
/// times X25519, which a client offering only those groups could exploit.
/// FFDHE2048 to FFDHE4096 cost about 1 to 5 ms.
pub static COMPAT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    kx::X25519,
    kx::SECP256R1,
    kx::SECP384R1,
    kx::X448,
    kx::FFDHE2048,
    kx::FFDHE3072,
    kx::FFDHE4096,
];

/// Every key exchange group this provider implements, in preference order.
///
/// As in [`COMPAT_KX_GROUPS`], the RFC 9846 optional groups come last as a
/// non-preferred tier: X448, then FFDHE2048 to FFDHE8192 (TLS 1.3 only).
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    kx::SECP256R1MLKEM768,
    kx::SECP384R1MLKEM1024,
    kx::MLKEM768,
    kx::MLKEM1024,
    kx::X25519,
    kx::SECP256R1,
    kx::SECP384R1,
    kx::SECP521R1,
    kx::X448,
    kx::FFDHE2048,
    kx::FFDHE3072,
    kx::FFDHE4096,
    kx::FFDHE6144,
    kx::FFDHE8192,
];

/// Every signature verification algorithm this provider implements, used
/// for certificate path signatures.
///
/// The non-preferred tier at the end holds the optional algorithms of
/// RFC 9846 §4.3.3: Ed448, then RSASSA-PSS with RSASSA-PSS public keys
/// (`rsa_pss_pss_*`, RFC 4055), for keys without parameters and for keys
/// restricted to one hash.
///
/// ML-DSA is not included; [`ALL_VERIFICATION_ALGS_WITH_ML_DSA`] adds it.
pub static ALL_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &verify::ECDSA_P256_SHA256,
    &verify::ECDSA_P256_SHA384,
    &verify::ECDSA_P256_SHA512,
    &verify::ECDSA_P384_SHA256,
    &verify::ECDSA_P384_SHA384,
    &verify::ECDSA_P384_SHA512,
    &verify::ECDSA_P521_SHA256,
    &verify::ECDSA_P521_SHA384,
    &verify::ECDSA_P521_SHA512,
    &verify::ED25519,
    &verify::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    &verify::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    &verify::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    &verify::RSA_PKCS1_2048_8192_SHA256,
    &verify::RSA_PKCS1_2048_8192_SHA384,
    &verify::RSA_PKCS1_2048_8192_SHA512,
    &verify::ED448,
    &verify::RSA_PSS_PSS_2048_8192_SHA512,
    &verify::RSA_PSS_PSS_2048_8192_SHA512_RESTRICTED,
    &verify::RSA_PSS_PSS_2048_8192_SHA384,
    &verify::RSA_PSS_PSS_2048_8192_SHA384_RESTRICTED,
    &verify::RSA_PSS_PSS_2048_8192_SHA256,
    &verify::RSA_PSS_PSS_2048_8192_SHA256_RESTRICTED,
];

/// How each TLS signature scheme maps onto [`ALL_VERIFICATION_ALGS`], in
/// preference order. An ECDSA scheme names a hash; in TLS 1.2 it does not bind
/// the curve, so each maps to every curve with that hash (the key's own curve
/// first). The optional RFC 9846 schemes form the non-preferred tier at the
/// end: ed448, then the `rsa_pss_pss_*` schemes, each mapping to the
/// RSASSA-PSS key without parameters and to the key restricted to the
/// scheme's hash.
#[allow(clippy::type_complexity)]
pub static VERIFICATION_ALG_MAPPING: &[(
    SignatureScheme,
    &[&dyn SignatureVerificationAlgorithm],
)] = &[
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[
            &verify::ECDSA_P384_SHA384,
            &verify::ECDSA_P256_SHA384,
            &verify::ECDSA_P521_SHA384,
        ],
    ),
    (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[
            &verify::ECDSA_P256_SHA256,
            &verify::ECDSA_P384_SHA256,
            &verify::ECDSA_P521_SHA256,
        ],
    ),
    (
        SignatureScheme::ECDSA_NISTP521_SHA512,
        &[
            &verify::ECDSA_P521_SHA512,
            &verify::ECDSA_P384_SHA512,
            &verify::ECDSA_P256_SHA512,
        ],
    ),
    (SignatureScheme::ED25519, &[&verify::ED25519]),
    (
        SignatureScheme::RSA_PSS_SHA512,
        &[&verify::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
    ),
    (
        SignatureScheme::RSA_PSS_SHA384,
        &[&verify::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
    ),
    (
        SignatureScheme::RSA_PSS_SHA256,
        &[&verify::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA512,
        &[&verify::RSA_PKCS1_2048_8192_SHA512],
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA384,
        &[&verify::RSA_PKCS1_2048_8192_SHA384],
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA256,
        &[&verify::RSA_PKCS1_2048_8192_SHA256],
    ),
    (SignatureScheme::ED448, &[&verify::ED448]),
    (
        SignatureScheme::RSA_PSS_PSS_SHA512,
        &[
            &verify::RSA_PSS_PSS_2048_8192_SHA512,
            &verify::RSA_PSS_PSS_2048_8192_SHA512_RESTRICTED,
        ],
    ),
    (
        SignatureScheme::RSA_PSS_PSS_SHA384,
        &[
            &verify::RSA_PSS_PSS_2048_8192_SHA384,
            &verify::RSA_PSS_PSS_2048_8192_SHA384_RESTRICTED,
        ],
    ),
    (
        SignatureScheme::RSA_PSS_PSS_SHA256,
        &[
            &verify::RSA_PSS_PSS_2048_8192_SHA256,
            &verify::RSA_PSS_PSS_2048_8192_SHA256_RESTRICTED,
        ],
    ),
];

/// The classical signature verification algorithms and their TLS scheme
/// mapping, without ML-DSA: the table that turns ML-DSA off.
/// [`default_provider`] uses [`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`],
/// which is this table followed by the three ML-DSA schemes.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: ALL_VERIFICATION_ALGS,
    mapping: VERIFICATION_ALG_MAPPING,
};

#[cfg(test)]
mod tests {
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
        // The verification table with ML-DSA for TLS 1.3 and X.509.
        let algs = p.signature_verification_algorithms;
        assert_eq!(algs.all.len(), ALL_VERIFICATION_ALGS_WITH_ML_DSA.len());
        assert!(
            algs.all
                .iter()
                .zip(ALL_VERIFICATION_ALGS_WITH_ML_DSA)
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
                for list in [ALL_VERIFICATION_ALGS, ALL_VERIFICATION_ALGS_WITH_ML_DSA] {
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
}
