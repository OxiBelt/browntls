//! Supplemental data (RFC 4680): the TLS 1.2 SupplementalData handshake
//! message, which carries data for the application that the hello
//! extensions of each supplemental data type agreed on.
//!
//! The message exists in TLS 1.2 and earlier only (TLS 1.3 has no
//! SupplementalData), and this crate exchanges it over TLS 1.2 streams,
//! never over DTLS 1.2. It is sent at most once by each side of a full
//! handshake (RFC 4680 §3): the server's directly after its ServerHello,
//! the client's directly after the server's ServerHelloDone, before its
//! Certificate. An abbreviated (resumed) handshake has neither.
//!
//! Received messages are bounded: a SupplementalData message is a
//! handshake message and thus at most 64 KiB, and it may carry at most
//! [`MAX_SUPPLEMENTAL_DATA_ENTRIES`] entries, each of a type the hello
//! extensions agreed on and none twice. A session whose full handshake
//! agreed on any supplemental data is not resumable, so every connection
//! that reports supplemental data received it in its own handshake.
//!
//! The data travels unencrypted, like the rest of the TLS 1.2 handshake,
//! and is not authenticated by anything but the handshake's Finished
//! messages: whatever it claims, the application must verify.
//!
//! # User mapping (RFC 4681)
//!
//! A client with [`ClientConfig::user_mapping_hint`] set (and a client
//! certificate) offers the `user_mapping` extension with the
//! `upn_domain_hint` type. A server with
//! [`ServerConfig::accept_user_mapping`] that asks for a client certificate
//! answers it, and the client then sends its [`UpnDomainHint`] before its
//! certificate, if it sends one: never with an empty Certificate. The
//! server reports it with `ServerConnection::user_mapping_hint` once the
//! handshake is complete and the client authenticated with a certificate.
//! The hint is a claim of the client, not an identity: the server must
//! authenticate the user by the certificate alone (RFC 4681 §5).
//!
//! # Authorization data (RFC 5878)
//!
//! [`ClientConfig::authz`] and [`ServerConfig::authz`] hold an
//! [`AuthzConfig`]: the [`AuthorizationData`] one side provides and the
//! [`AuthzDataFormat`]s it accepts. The client offers both lists in
//! `client_authz` and `server_authz`; the server keeps the formats it
//! accepts and provides. Each side then sends its entries of the agreed
//! formats, and the other requires at least one (`bad_certificate`
//! otherwise) and reports them with `peer_authorization_data` once the
//! handshake is complete. Nothing is parsed, validated or fetched: the
//! application decides what the data proves, and fetches and checks the
//! objects behind URLs itself.
//!
//! [`ClientConfig::user_mapping_hint`]: crate::ClientConfig::user_mapping_hint
//! [`ClientConfig::authz`]: crate::ClientConfig::authz
//! [`ServerConfig::authz`]: crate::ServerConfig::authz
//! [`ServerConfig::accept_user_mapping`]: crate::ServerConfig::accept_user_mapping

use core::fmt;

mod authz;
mod connection;
pub(crate) mod extensions;
mod user_mapping;

pub use authz::{
    AuthorizationData, AuthzConfig, AuthzDataFormat, MAX_AUTHORIZATION_DATA_ENTRIES,
    MAX_AUTHORIZATION_DATA_LEN,
};
pub use user_mapping::{MAX_DOMAIN_NAME_LEN, MAX_USER_PRINCIPAL_NAME_LEN, UpnDomainHint};

#[cfg(feature = "tls12")]
pub(crate) mod client;
#[cfg(feature = "tls12")]
pub(crate) mod codec;
#[cfg(feature = "tls12")]
pub(crate) mod handshake;
#[cfg(feature = "tls12")]
pub(crate) mod server;
#[cfg(all(test, feature = "tls12"))]
mod tests;

/// The most entries (`SupplementalDataEntry`) a received SupplementalData
/// message may hold; a message with more is a `decode_error`. Every entry
/// must be of a distinct, negotiated type, so a valid message never comes
/// near this bound.
pub const MAX_SUPPLEMENTAL_DATA_ENTRIES: usize = 16;

/// Why supplemental data could not be built or was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SupplementalDataError {
    /// A [`UpnDomainHint`] with neither a user principal name nor a domain
    /// name (RFC 4681 §6).
    EmptyUpnDomainHint,
    /// A user principal name that is not `user@domain` (RFC 4681 §6), or
    /// is too long.
    InvalidUserPrincipalName,
    /// A domain name that is not one in the usual text form (RFC 4681 §6),
    /// or is too long.
    InvalidDomainName,
    /// A `UserMappingDataList` with two UPN domain hints.
    DuplicateUpnDomainHint,
    /// A server's `user_mapping` listed a type the client did not offer
    /// (RFC 4681 §2).
    UnofferedUserMappingType,
    /// [`AuthorizationData`] without an object (RFC 5878 §3.3: at least
    /// one byte).
    EmptyAuthorizationData,
    /// [`AuthorizationData`] or an [`AuthzConfig`] larger than
    /// [`MAX_AUTHORIZATION_DATA_LEN`] bytes or
    /// [`MAX_AUTHORIZATION_DATA_ENTRIES`] entries.
    AuthorizationDataTooLarge,
    /// An authorization data URL that is empty or not printable ASCII.
    InvalidAuthzUrl,
    /// A hash algorithm RFC 5878 §3.3 does not list for `URLandHash`
    /// (`none` or an unknown one).
    UnsupportedAuthzHash,
    /// An MD5 or SHA-1 hash in authorization data to send.
    WeakAuthzHash,
    /// A hash whose length is not that of its algorithm.
    InvalidAuthzHashLength,
    /// A server's `client_authz` or `server_authz` listed a format the
    /// client did not offer (RFC 5878 §2.1, §2.2).
    UnofferedAuthzDataFormat,
}

impl fmt::Display for SupplementalDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyUpnDomainHint => "a UPN domain hint needs a user principal name or a domain",
            Self::InvalidUserPrincipalName => "invalid user principal name",
            Self::InvalidDomainName => "invalid domain name",
            Self::DuplicateUpnDomainHint => "two UPN domain hints",
            Self::UnofferedUserMappingType => "a user mapping type that was not offered",
            Self::EmptyAuthorizationData => "empty authorization data",
            Self::AuthorizationDataTooLarge => "authorization data too large",
            Self::InvalidAuthzUrl => "invalid authorization data URL",
            Self::UnsupportedAuthzHash => "unsupported authorization data hash algorithm",
            Self::WeakAuthzHash => "MD5 or SHA-1 hash in authorization data to send",
            Self::InvalidAuthzHashLength => "authorization data hash of the wrong length",
            Self::UnofferedAuthzDataFormat => "an authorization data format that was not offered",
        })
    }
}

impl core::error::Error for SupplementalDataError {}
