//! OpenPGP certificates for TLS 1.2 authentication (RFC 6091).
//!
//! RFC 6091 lets a TLS 1.2 peer authenticate with an OpenPGP transferable
//! public key instead of an X.509 chain. The client lists the certificate
//! types it supports in the `cert_type` extension (9); the server picks one
//! for both directions and answers with it. A Certificate message then
//! carries the key and the key ID of the (sub)key that signs the handshake.
//! TLS 1.3 removed the type (RFC 9846 §4.4.2): it is never offered or
//! accepted there, and DTLS does not use it either.
//!
//! This module exists only with the `openpgp` Cargo feature, which is not
//! a default one: RFC 6091 is a legacy extension (RFC 8447 marks it not
//! recommended), so a default build carries no OpenPGP parser, and its
//! client never offers `cert_type` while its server ignores it.
//!
//! With the feature, everything is still off by default. A client offers
//! OpenPGP only with an [`OpenPgpClientConfig`] in
//! [`ClientConfig::openpgp`](crate::ClientConfig::openpgp), whose
//! [`OpenPgpVerifier`] decides whether to trust a server key; a server
//! selects it only with an [`OpenPgpServerConfig`] in
//! [`ServerConfig::openpgp`](crate::ServerConfig::openpgp), holding its
//! [`OpenPgpCredential`]. With neither, the wire and the behaviour are
//! those of an X.509-only peer.
//!
//! Being TLS 1.2, OpenPGP also needs TLS 1.2 in the configuration's
//! versions (the default versions are TLS 1.3 alone), TLS 1.2 suites in the
//! provider's `cipher_suites` and a key exchange group TLS 1.2 can use, such
//! as one of the providers' `COMPAT_KX_GROUPS` (the default X25519MLKEM768
//! is TLS 1.3-only).
//!
//! # What the library checks
//!
//! [`OpenPgpCertificate::parse`] decodes a transferable public key (RFC 9580
//! §10.1, version 4 and version 6 keys) with strict bounds and computes the
//! fingerprints; [`OpenPgpCertificate::validate`] then checks the key named
//! by the peer's key ID for TLS use:
//!
//! * the key exists, uses a supported algorithm (RSA of 2048 to 8192 bits,
//!   ECDSA on P-256, P-384 or P-521, Ed25519) and is not revoked: any key
//!   revocation signature (0x20) on the primary key, or subkey revocation
//!   (0x28) on the selected subkey, refuses it, verified or not;
//! * the primary key carries a valid self-signature (a direct key
//!   signature for a version 6 key, as RFC 9580 §5.2.3.10 requires; a
//!   direct key or user ID self-signature for a version 4 key, from a user
//!   ID that is not revoked), and a selected subkey a valid subkey binding
//!   signature (0x18); when that binding lets the subkey sign or certify,
//!   or gives no key flags, it must embed a valid primary key binding
//!   signature (0x19) made by the subkey (RFC 9580 §5.2.1), and one an
//!   authentication-only subkey carries must verify too;
//! * no signature is older than its issuer key or more than five minutes
//!   ahead of the clock; critical unknown subpackets void a signature in
//!   its hashed area and are ignored in the unhashed one, which anyone can
//!   change;
//! * the governing self-signature (the most recent valid one) has not
//!   expired, gives the key no expired validity, and has the
//!   authentication key flag (0x20): RFC 6091 §3.3 only recommends the
//!   flag, this library requires it;
//! * every signature it verifies uses SHA-256, SHA-384 or SHA-512 (MD5,
//!   SHA-1, RIPEMD-160 and SHA-224 are refused, as RFC 9155 refuses them
//!   for TLS 1.2 signatures), and its left 16 bits of the digest match.
//!
//! Trust is the application's: an [`OpenPgpVerifier`] sees the result, an
//! [`OpenPgpPeer`], and accepts or refuses it. [`PinnedOpenPgpVerifier`]
//! accepts a fixed set of primary key fingerprints. Whatever the verifier
//! says, the peer's handshake signature (ServerKeyExchange or
//! CertificateVerify) is verified with the selected key under the TLS 1.2
//! signature rules. After the handshake,
//! [`CommonState::peer_openpgp`](crate::CommonState::peer_openpgp)
//! names the authenticated peer; `peer_certificates` stays `None`.
//!
//! # Limits
//!
//! A certificate is at most [`MAX_CERTIFICATE_LEN`] bytes and
//! [`MAX_PACKETS`] packets. At most [`MAX_SIGNATURE_VERIFICATIONS`]
//! signatures are verified for one validation. Sessions authenticated with
//! OpenPGP are not resumed.

mod builder;
mod cert;
mod config;
mod key;
mod packet;
mod signature;
pub(crate) mod state;
#[cfg(feature = "tls12")]
pub(crate) mod wire;

#[cfg(test)]
mod tests;

use core::fmt;

pub use builder::OpenPgpCertificateBuilder;
pub use cert::{OpenPgpCertificate, OpenPgpPeer};
pub use config::{
    OpenPgpClientConfig, OpenPgpCredential, OpenPgpServerConfig, OpenPgpVerifier,
    PinnedOpenPgpVerifier, ResolvesOpenPgpFingerprint,
};

use crate::error::{CertificateError, Error};

/// The largest certificate accepted: a TLS 1.2 Certificate message is at
/// most 2^16 - 1 bytes in this library.
pub const MAX_CERTIFICATE_LEN: usize = 0xff00;

/// The most packets a certificate may have.
pub const MAX_PACKETS: usize = 512;

/// The most signatures one validation verifies; a certificate that needs
/// more is refused as [`OpenPgpError::TooLarge`].
pub const MAX_SIGNATURE_VERIFICATIONS: usize = 64;

/// An OpenPGP key ID (RFC 9580 §5.5.4): the low 64 bits of a version 4
/// fingerprint, the high 64 bits of a version 6 one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; 8]);

impl AsRef<[u8]> for KeyId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyId(")?;
        hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// An OpenPGP fingerprint (RFC 9580 §5.5.4): 20 bytes (SHA-1) for a
/// version 4 key, 32 bytes (SHA-256) for a version 6 key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    bytes: [u8; 32],
    len: u8,
}

impl Fingerprint {
    /// A version 4 fingerprint.
    pub const fn v4(bytes: [u8; 20]) -> Self {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 20 {
            out[i] = bytes[i];
            i += 1;
        }
        Self {
            bytes: out,
            len: 20,
        }
    }

    /// A version 6 fingerprint.
    pub const fn v6(bytes: [u8; 32]) -> Self {
        Self { bytes, len: 32 }
    }

    /// Reads a fingerprint of either length; `None` for any other length.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            20 => <[u8; 20]>::try_from(bytes).ok().map(Self::v4),
            32 => <[u8; 32]>::try_from(bytes).ok().map(Self::v6),
            _ => None,
        }
    }

    /// The key ID this fingerprint determines.
    pub(crate) fn key_id(&self) -> KeyId {
        let mut id = [0u8; 8];
        match self.len {
            20 => id.copy_from_slice(&self.bytes[12..20]),
            _ => id.copy_from_slice(&self.bytes[..8]),
        }
        KeyId(id)
    }
}

impl AsRef<[u8]> for Fingerprint {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fingerprint(")?;
        hex(f, self.as_ref())?;
        f.write_str(")")
    }
}

fn hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02X}")?;
    }
    Ok(())
}

/// The public-key algorithm of an OpenPGP key, as far as TLS can use it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    /// RSA (algorithm 1) with a modulus of this many bits.
    Rsa(u16),
    /// ECDSA (algorithm 19) on NIST P-256.
    EcdsaP256,
    /// ECDSA (algorithm 19) on NIST P-384.
    EcdsaP384,
    /// ECDSA (algorithm 19) on NIST P-521.
    EcdsaP521,
    /// Ed25519: EdDSALegacy with Ed25519Legacy (algorithm 22, version 4
    /// keys) or Ed25519 (algorithm 27).
    Ed25519,
    /// Any other algorithm or curve, by its OpenPGP algorithm ID. Such a
    /// key can be part of a certificate but cannot authenticate TLS.
    Other(u8),
}

/// SHA-1 and SHA-2 in one call each, for fingerprints and OpenPGP
/// signature digests.
///
/// SHA-1 only computes version 4 fingerprints, which name keys (RFC 9580
/// §5.5.4.2); no signature made with SHA-1 is accepted. The providers of
/// this crate supply a value: `crypto::native::OPENPGP_HASHES` and
/// `crypto::rustcrypto::OPENPGP_HASHES`.
#[derive(Clone, Copy)]
pub struct OpenPgpHashes {
    /// SHA-1 (FIPS 180-4).
    pub sha1: fn(&[u8]) -> [u8; 20],
    /// SHA-256 (FIPS 180-4).
    pub sha256: fn(&[u8]) -> [u8; 32],
    /// SHA-384 (FIPS 180-4).
    pub sha384: fn(&[u8]) -> [u8; 48],
    /// SHA-512 (FIPS 180-4).
    pub sha512: fn(&[u8]) -> [u8; 64],
}

impl fmt::Debug for OpenPgpHashes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenPgpHashes").finish_non_exhaustive()
    }
}

/// Why a certificate cannot be used.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPgpError {
    /// The bytes are not a well-formed transferable public key; the text
    /// names what is wrong.
    Malformed(&'static str),
    /// The certificate exceeds a limit of this module.
    TooLarge,
    /// A key or signature version other than 4 and 6.
    UnsupportedVersion,
    /// The selected key's algorithm, curve or size is not usable.
    UnsupportedAlgorithm,
    /// A signature uses a hash algorithm that is refused (MD5, SHA-1,
    /// RIPEMD-160, SHA-224) or unknown.
    WeakHash,
    /// No key, or more than one, has the key ID.
    UnknownKeyId,
    /// No valid self-signature on the primary key.
    MissingSelfSignature,
    /// No valid subkey binding signature on the selected subkey.
    MissingBindingSignature,
    /// The subkey binding signature has no valid embedded primary key
    /// binding signature made by the subkey.
    MissingBackSignature,
    /// A revocation signature covers the selected key.
    Revoked,
    /// The selected key, or the primary key, has expired.
    Expired,
    /// The selected key lacks the authentication key flag (0x20).
    NotForAuthentication,
    /// A credential's signing key is not the selected key.
    KeyMismatch,
}

impl fmt::Display for OpenPgpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed OpenPGP certificate: {what}"),
            other => write!(f, "unusable OpenPGP certificate: {other:?}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OpenPgpError {}

impl From<OpenPgpError> for Error {
    /// The certificate error, and so the alert, for each case: a
    /// malformed or oversized certificate is bad_certificate; one whose
    /// key cannot serve (RFC 6091 §3.3) unsupported_certificate; a bad or
    /// missing self-signature bad_certificate; revocation and expiry their
    /// own alerts.
    fn from(e: OpenPgpError) -> Self {
        match e {
            OpenPgpError::Malformed(_) | OpenPgpError::TooLarge => CertificateError::BadEncoding,
            OpenPgpError::UnsupportedVersion
            | OpenPgpError::UnsupportedAlgorithm
            | OpenPgpError::UnknownKeyId
            | OpenPgpError::NotForAuthentication => CertificateError::InvalidPurpose,
            OpenPgpError::WeakHash
            | OpenPgpError::MissingSelfSignature
            | OpenPgpError::MissingBindingSignature
            | OpenPgpError::MissingBackSignature => CertificateError::BadSignature,
            OpenPgpError::Revoked => CertificateError::Revoked,
            OpenPgpError::Expired => CertificateError::Expired,
            OpenPgpError::KeyMismatch => {
                return Error::InconsistentKeys(crate::error::InconsistentKeys::KeyMismatch);
            }
        }
        .into()
    }
}
