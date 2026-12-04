//! Authorization data (RFC 5878): the `client_authz` and `server_authz`
//! extensions, which agree on the formats of authorization data each side
//! may send, and the `authz_data` supplemental data type that carries it.
//!
//! ```text
//! enum {
//!    x509_attr_cert(0), saml_assertion(1), x509_attr_cert_url(2),
//!    saml_assertion_url(3), (255)
//! } AuthzDataFormat;
//!
//! AuthzDataFormats authz_format_list<1..2^8-1>;   /* both extensions */
//!
//! struct {
//!    AuthorizationDataEntry authz_data_list<1..2^16-1>;
//! } AuthorizationData;                            /* authz_data(16386) */
//!
//! struct {
//!    AuthzDataFormat authz_format;
//!    select (AuthzDataFormat) {
//!       case x509_attr_cert:         X509AttrCert;  /* opaque <1..2^16-1> */
//!       case saml_assertion:         SAMLAssertion; /* opaque <1..2^16-1> */
//!       case x509_attr_cert_url:     URLandHash;
//!       case saml_assertion_url:     URLandHash;
//!    }
//! } AuthorizationDataEntry;
//!
//! struct {
//!    opaque url<1..2^16-1>;
//!    HashAlgorithm hash_alg;
//!    select (hash_alg) { ... } hash;              /* fixed length */
//! } URLandHash;
//! ```

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::SupplementalDataError;
use crate::crypto::hash::HashAlgorithm;

/// The most bytes the authorization data of one side may take on the wire
/// (its `authz_data_list`), so that a SupplementalData message with it and
/// a user mapping hint stays within one handshake message.
pub const MAX_AUTHORIZATION_DATA_LEN: usize = 60_000;

/// The most `AuthorizationDataEntry`s a received `AuthorizationData` may
/// hold, and an [`AuthzConfig`] may provide.
pub const MAX_AUTHORIZATION_DATA_ENTRIES: usize = 16;

/// A format of authorization data (RFC 5878 §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthzDataFormat {
    /// A DER X.509 attribute certificate (RFC 5755), `x509_attr_cert(0)`.
    X509AttrCert,
    /// A SAML assertion, `saml_assertion(1)`.
    SamlAssertion,
    /// The URL and hash of an X.509 attribute certificate,
    /// `x509_attr_cert_url(2)`.
    X509AttrCertUrl,
    /// The URL and hash of a SAML assertion, `saml_assertion_url(3)`.
    SamlAssertionUrl,
}

impl AuthzDataFormat {
    /// The four formats, in code order.
    pub(crate) const ALL: [Self; 4] = [
        Self::X509AttrCert,
        Self::SamlAssertion,
        Self::X509AttrCertUrl,
        Self::SamlAssertionUrl,
    ];

    /// The code of the format (RFC 5878 §5).
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::X509AttrCert => 0,
            Self::SamlAssertion => 1,
            Self::X509AttrCertUrl => 2,
            Self::SamlAssertionUrl => 3,
        }
    }

    /// The format with `code`, if this crate knows it.
    pub(crate) fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.code() == code)
    }

    /// Whether the data is a URL and a hash rather than the object.
    fn is_url(self) -> bool {
        matches!(self, Self::X509AttrCertUrl | Self::SamlAssertionUrl)
    }
}

/// One piece of authorization data (an `AuthorizationDataEntry`, RFC 5878
/// §3.3): an attribute certificate or a SAML assertion, or the URL and
/// hash of one.
///
/// This crate never parses, validates or fetches what it carries: an X.509
/// attribute certificate is not checked against RFC 5755 or linked to the
/// peer's certificate (RFC 5878 §3.3.1), a SAML assertion is not parsed
/// (§3.3.2), and a URL is never dereferenced (§3.3.3). Received data is
/// only reported; the application decides what it proves, and must not
/// grant anything for data it has not verified. With a URL format it is
/// the application that fetches the object and compares its hash, and
/// sends `certificate_unobtainable` or `bad_certificate_hash_value` by
/// closing the connection as it sees fit.
///
/// Its `Debug` output shows the length of an object or a URL, not its
/// bytes: a bearer SAML assertion is a credential (RFC 5878 §3.3.2), and a
/// URL can carry one too (user information, a pre-signed query).
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationData {
    format: AuthzDataFormat,
    body: Body,
}

impl fmt::Debug for AuthorizationData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("AuthorizationData");
        out.field("format", &self.format);
        match &self.body {
            Body::Object(data) => out.field("object_len", &data.len()),
            Body::Url {
                url,
                hash_algorithm,
                hash,
            } => out
                .field("url_len", &url.len())
                .field("hash_algorithm", hash_algorithm)
                .field("hash", &crate::msgs::base::PayloadU8::new(hash.clone())),
        };
        out.finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Body {
    /// The object itself.
    Object(Vec<u8>),
    /// `URLandHash`.
    Url {
        url: String,
        hash_algorithm: HashAlgorithm,
        hash: Vec<u8>,
    },
}

impl AuthorizationData {
    /// A DER X.509 attribute certificate (`x509_attr_cert`), not checked.
    pub fn x509_attr_cert(der: &[u8]) -> Result<Self, SupplementalDataError> {
        Self::object_of(AuthzDataFormat::X509AttrCert, der)
    }

    /// A SAML assertion (`saml_assertion`), not checked.
    pub fn saml_assertion(xml: &[u8]) -> Result<Self, SupplementalDataError> {
        Self::object_of(AuthzDataFormat::SamlAssertion, xml)
    }

    /// The URL of an X.509 attribute certificate and its hash
    /// (`x509_attr_cert_url`).
    ///
    /// The URL must be printable ASCII (RFC 3986). The hash must be SHA-224,
    /// SHA-256, SHA-384 or SHA-512 and of that length: MD5 and SHA-1, which
    /// RFC 5878 §2.3 lists, are refused for sending, since a collision
    /// would let one hash vouch for a second object (RFC 9155 deprecates
    /// both in TLS 1.2 signatures for that reason). They are accepted from
    /// a peer.
    pub fn x509_attr_cert_url(
        url: &str,
        hash_algorithm: HashAlgorithm,
        hash: &[u8],
    ) -> Result<Self, SupplementalDataError> {
        Self::url_of(
            AuthzDataFormat::X509AttrCertUrl,
            url,
            hash_algorithm,
            hash,
            false,
        )
    }

    /// The URL of a SAML assertion and its hash (`saml_assertion_url`),
    /// under the rules of [`Self::x509_attr_cert_url`].
    pub fn saml_assertion_url(
        url: &str,
        hash_algorithm: HashAlgorithm,
        hash: &[u8],
    ) -> Result<Self, SupplementalDataError> {
        Self::url_of(
            AuthzDataFormat::SamlAssertionUrl,
            url,
            hash_algorithm,
            hash,
            false,
        )
    }

    /// The format.
    pub fn format(&self) -> AuthzDataFormat {
        self.format
    }

    /// The attribute certificate or SAML assertion, for the formats that
    /// carry the object itself.
    pub fn object(&self) -> Option<&[u8]> {
        match &self.body {
            Body::Object(data) => Some(data),
            Body::Url { .. } => None,
        }
    }

    /// The URL, for the URL formats.
    pub fn url(&self) -> Option<&str> {
        match &self.body {
            Body::Url { url, .. } => Some(url),
            Body::Object(_) => None,
        }
    }

    /// The hash algorithm and the hash of the object at the URL, for the
    /// URL formats. MD5 and SHA-1 can appear only in received data.
    pub fn hash(&self) -> Option<(HashAlgorithm, &[u8])> {
        match &self.body {
            Body::Url {
                hash_algorithm,
                hash,
                ..
            } => Some((*hash_algorithm, hash)),
            Body::Object(_) => None,
        }
    }

    fn object_of(format: AuthzDataFormat, data: &[u8]) -> Result<Self, SupplementalDataError> {
        if data.is_empty() {
            return Err(SupplementalDataError::EmptyAuthorizationData);
        }
        if data.len() > MAX_AUTHORIZATION_DATA_LEN {
            return Err(SupplementalDataError::AuthorizationDataTooLarge);
        }
        Ok(Self {
            format,
            body: Body::Object(data.to_vec()),
        })
    }

    fn url_of(
        format: AuthzDataFormat,
        url: &str,
        hash_algorithm: HashAlgorithm,
        hash: &[u8],
        weak_allowed: bool,
    ) -> Result<Self, SupplementalDataError> {
        if url.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SupplementalDataError::InvalidAuthzUrl);
        }
        if url.len() > MAX_AUTHORIZATION_DATA_LEN {
            return Err(SupplementalDataError::AuthorizationDataTooLarge);
        }
        let Some(len) = hash_len(hash_algorithm) else {
            return Err(SupplementalDataError::UnsupportedAuthzHash);
        };
        if !weak_allowed && is_weak(hash_algorithm) {
            return Err(SupplementalDataError::WeakAuthzHash);
        }
        if hash.len() != len {
            return Err(SupplementalDataError::InvalidAuthzHashLength);
        }
        Ok(Self {
            format,
            body: Body::Url {
                url: url.to_string(),
                hash_algorithm,
                hash: hash.to_vec(),
            },
        })
    }

    /// Whether this crate would send it: no MD5 or SHA-1 hash.
    fn sendable(&self) -> Result<(), SupplementalDataError> {
        match &self.body {
            Body::Url { hash_algorithm, .. } if is_weak(*hash_algorithm) => {
                Err(SupplementalDataError::WeakAuthzHash)
            }
            _ => Ok(()),
        }
    }

    /// The length of the entry on the wire.
    fn encoded_len(&self) -> usize {
        1 + match &self.body {
            Body::Object(data) => 2 + data.len(),
            Body::Url { url, hash, .. } => 2 + url.len() + 1 + hash.len(),
        }
    }
}

/// The length of a hash of `alg` in `URLandHash`, for the algorithms RFC
/// 5878 §3.3 lists.
fn hash_len(alg: HashAlgorithm) -> Option<usize> {
    match alg {
        HashAlgorithm::MD5 => Some(16),
        HashAlgorithm::SHA1 => Some(20),
        HashAlgorithm::SHA224 => Some(28),
        HashAlgorithm::SHA256 => Some(32),
        HashAlgorithm::SHA384 => Some(48),
        HashAlgorithm::SHA512 => Some(64),
        _ => None,
    }
}

/// MD5 and SHA-1: accepted from a peer, never sent.
fn is_weak(alg: HashAlgorithm) -> bool {
    matches!(alg, HashAlgorithm::MD5 | HashAlgorithm::SHA1)
}

/// Authorization data (RFC 5878) one side of a TLS 1.2 connection provides
/// and accepts. The default provides and accepts nothing: no extension is
/// sent or answered.
///
/// On a client, `provide` is offered in `client_authz` (the formats of its
/// entries) and `accept` in `server_authz`. On a server, `accept` decides
/// which offered `client_authz` formats it answers and `provide` which
/// offered `server_authz` formats. For every format both sides agree on,
/// the providing side sends each of its entries of that format in its
/// SupplementalData message and the receiving side requires at least one
/// entry: a handshake that agreed on authorization data without any
/// arriving fails with `bad_certificate` (RFC 5878 §4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthzConfig {
    provide: Vec<AuthorizationData>,
    accept: Vec<AuthzDataFormat>,
}

impl AuthzConfig {
    /// Data to provide, in the order it is sent, and formats to accept.
    ///
    /// Refuses more than [`MAX_AUTHORIZATION_DATA_ENTRIES`] entries, more
    /// than [`MAX_AUTHORIZATION_DATA_LEN`] bytes of them on the wire, and
    /// entries with an MD5 or SHA-1 hash (see
    /// [`AuthorizationData::x509_attr_cert_url`]). Repeated formats in
    /// `accept` count once.
    pub fn new(
        provide: Vec<AuthorizationData>,
        accept: &[AuthzDataFormat],
    ) -> Result<Self, SupplementalDataError> {
        if provide.len() > MAX_AUTHORIZATION_DATA_ENTRIES {
            return Err(SupplementalDataError::AuthorizationDataTooLarge);
        }
        let mut len = 0;
        for entry in &provide {
            entry.sendable()?;
            len += entry.encoded_len();
        }
        if len > MAX_AUTHORIZATION_DATA_LEN {
            return Err(SupplementalDataError::AuthorizationDataTooLarge);
        }
        let mut formats = Vec::new();
        for format in accept {
            if !formats.contains(format) {
                formats.push(*format);
            }
        }
        Ok(Self {
            provide,
            accept: formats,
        })
    }

    /// The data provided, in sending order.
    pub fn provide(&self) -> &[AuthorizationData] {
        &self.provide
    }

    /// The formats accepted, each once.
    pub fn accept(&self) -> &[AuthzDataFormat] {
        &self.accept
    }

    /// The formats of the data provided, each once, in order of first use.
    pub(crate) fn provided_formats(&self) -> Vec<AuthzDataFormat> {
        let mut formats = Vec::new();
        for entry in &self.provide {
            if !formats.contains(&entry.format) {
                formats.push(entry.format);
            }
        }
        formats
    }
}

#[cfg(feature = "tls12")]
pub(crate) use wire::*;

/// The wire forms, TLS 1.2 only.
#[cfg(feature = "tls12")]
mod wire;

#[cfg(all(test, feature = "tls12"))]
mod tests;
