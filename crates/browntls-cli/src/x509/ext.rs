//! Certificate extensions: subject alternative names from the command
//! line, and the encoders of the extensions the tool writes.

use std::net::IpAddr;

use browntls::pki_types::extensions::oid as ext_oid;
use browntls_crypto::hash::{DynHash, HashAlgorithm};
use clap::ValueEnum;

use crate::der;
use crate::error::{Error, Result};

/// A subject alternative name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum San {
    /// `dNSName`.
    Dns(String),
    /// `iPAddress`.
    Ip(IpAddr),
    /// `rfc822Name`.
    Email(String),
    /// `uniformResourceIdentifier`.
    Uri(String),
}

impl San {
    /// Parses `dns:example.com`, `ip:192.0.2.1`, `email:a@example.com` or
    /// `uri:https://example.com/`; without a prefix, an IP address or a DNS
    /// name.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let bad = |why: &str| Error::new(format!("subject alternative name {text:?}: {why}"));
        let (kind, value) = match text.split_once(':') {
            Some((k, v))
                if ["dns", "ip", "email", "uri"].contains(&k.to_ascii_lowercase().as_str()) =>
            {
                (k.to_ascii_lowercase(), v)
            }
            _ => match text.parse::<IpAddr>() {
                Ok(ip) => return Ok(Self::Ip(ip)),
                Err(_) => ("dns".to_owned(), text),
            },
        };
        if value.is_empty() || !value.is_ascii() || value.bytes().any(|b| b.is_ascii_control()) {
            return Err(bad("must be non-empty printable ASCII"));
        }
        match kind.as_str() {
            "dns" => {
                let host = value.strip_prefix("*.").unwrap_or(value);
                let valid = host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                }) && value.len() <= 253;
                if !valid {
                    return Err(bad(
                        "not a DNS name (internationalised names must be in A-label form)",
                    ));
                }
                Ok(Self::Dns(value.to_ascii_lowercase()))
            }
            "ip" => value
                .parse()
                .map(Self::Ip)
                .map_err(|_| bad("not an IP address")),
            "email" => {
                if value.split('@').count() != 2 || value.starts_with('@') || value.ends_with('@') {
                    return Err(bad("not an email address"));
                }
                Ok(Self::Email(value.to_owned()))
            }
            _ => {
                if !value.contains(':') || value.contains(' ') {
                    return Err(bad("not an absolute URI"));
                }
                Ok(Self::Uri(value.to_owned()))
            }
        }
    }

    /// The `GeneralName` encoding.
    fn to_der(&self) -> Vec<u8> {
        match self {
            Self::Email(v) => der::tlv(0x81, v.as_bytes()),
            Self::Dns(v) => der::tlv(0x82, v.as_bytes()),
            Self::Uri(v) => der::tlv(0x86, v.as_bytes()),
            Self::Ip(IpAddr::V4(a)) => der::tlv(0x87, &a.octets()),
            Self::Ip(IpAddr::V6(a)) => der::tlv(0x87, &a.octets()),
        }
    }
}

impl std::fmt::Display for San {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dns(v) => write!(f, "dns:{v}"),
            Self::Ip(v) => write!(f, "ip:{v}"),
            Self::Email(v) => write!(f, "email:{v}"),
            Self::Uri(v) => write!(f, "uri:{v}"),
        }
    }
}

/// An extended key usage purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Purpose {
    /// TLS server authentication (`id-kp-serverAuth`).
    Server,
    /// TLS client authentication (`id-kp-clientAuth`).
    Client,
    /// Code signing (`id-kp-codeSigning`).
    CodeSigning,
    /// Email protection (`id-kp-emailProtection`).
    Email,
    /// Time stamping (`id-kp-timeStamping`).
    TimeStamping,
    /// OCSP response signing (`id-kp-OCSPSigning`).
    OcspSigning,
}

/// `id-kp` (1.3.6.1.5.5.7.3) and the last arc of each purpose.
const ID_KP: [u8; 7] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03];

/// The known purposes, by the last arc of their OID.
pub(crate) const PURPOSES: [(u8, &str); 6] = [
    (1, "serverAuth"),
    (2, "clientAuth"),
    (3, "codeSigning"),
    (4, "emailProtection"),
    (8, "timeStamping"),
    (9, "OCSPSigning"),
];

impl Purpose {
    fn oid(self) -> Vec<u8> {
        let arc = match self {
            Self::Server => 1,
            Self::Client => 2,
            Self::CodeSigning => 3,
            Self::Email => 4,
            Self::TimeStamping => 8,
            Self::OcspSigning => 9,
        };
        let mut oid = ID_KP.to_vec();
        oid.push(arc);
        oid
    }
}

/// The name of an extended key usage OID.
pub(crate) fn purpose_name(oid: &[u8]) -> String {
    match oid.split_last() {
        Some((arc, prefix)) if prefix == ID_KP => PURPOSES
            .iter()
            .find(|(a, _)| a == arc)
            .map_or_else(|| super::oid_string(oid), |(_, n)| (*n).to_owned()),
        _ => super::oid_string(oid),
    }
}

/// An `Extension`: OID, criticality and the DER value.
fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let crit = if critical {
        der::tlv(0x01, &[0xff])
    } else {
        Vec::new()
    };
    der::sequence(&[&der::oid(oid), &crit, &der::octet_string(value)])
}

/// `subjectAltName` (RFC 5280 §4.2.1.6); critical when the subject is
/// empty, as the RFC requires.
pub(crate) fn subject_alt_name(names: &[San], empty_subject: bool) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = names.iter().map(San::to_der).collect();
    let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    extension(
        ext_oid::SUBJECT_ALT_NAME,
        empty_subject,
        &der::sequence(&refs),
    )
}

/// `basicConstraints` (RFC 5280 §4.2.1.9), critical.
pub(crate) fn basic_constraints(ca: bool, path_len: Option<u8>) -> Vec<u8> {
    let mut fields = Vec::new();
    if ca {
        fields.push(der::tlv(0x01, &[0xff]));
        if let Some(n) = path_len {
            fields.push(der::unsigned_integer(&[n]));
        }
    }
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    extension(ext_oid::BASIC_CONSTRAINTS, true, &der::sequence(&refs))
}

/// `keyUsage` (RFC 5280 §4.2.1.3), critical: digitalSignature, and for a
/// CA also keyCertSign and cRLSign.
pub(crate) fn key_usage(ca: bool) -> Vec<u8> {
    // Bits 0 (digitalSignature), 5 (keyCertSign), 6 (cRLSign); DER drops
    // trailing zero bits and states how many are unused.
    let value = if ca {
        der::tlv(0x03, &[0x01, 0x86])
    } else {
        der::tlv(0x03, &[0x07, 0x80])
    };
    extension(ext_oid::KEY_USAGE, true, &value)
}

/// `extKeyUsage` (RFC 5280 §4.2.1.12), not critical.
pub(crate) fn ext_key_usage(purposes: &[Purpose]) -> Vec<u8> {
    let oids: Vec<Vec<u8>> = purposes.iter().map(|p| der::oid(&p.oid())).collect();
    let refs: Vec<&[u8]> = oids.iter().map(Vec::as_slice).collect();
    extension(ext_oid::EXT_KEY_USAGE, false, &der::sequence(&refs))
}

/// The key identifier of a `SubjectPublicKeyInfo`: the leftmost 160 bits
/// of the SHA-256 hash of its `subjectPublicKey` bits (RFC 7093 §2,
/// method 1).
pub(crate) fn key_identifier(spki: &[u8]) -> Result<Vec<u8>> {
    let bits = spki_key_bits(spki).ok_or_else(|| Error::new("malformed SubjectPublicKeyInfo"))?;
    let hash = DynHash::digest(HashAlgorithm::Sha256, bits);
    Ok(hash.as_ref()[..20].to_vec())
}

pub(crate) fn spki_key_bits(spki: &[u8]) -> Option<&[u8]> {
    let mut outer = browntls_crypto::der::Reader::new(spki);
    let mut seq = outer.read_sequence().ok()?;
    seq.read_sequence().ok()?;
    seq.read_bit_string_octets().ok()
}

/// `subjectKeyIdentifier` (RFC 5280 §4.2.1.2), not critical.
pub(crate) fn subject_key_identifier(id: &[u8]) -> Vec<u8> {
    extension(
        ext_oid::SUBJECT_KEY_IDENTIFIER,
        false,
        &der::octet_string(id),
    )
}

/// `authorityKeyIdentifier` with `keyIdentifier` only (RFC 5280
/// §4.2.1.1), not critical.
pub(crate) fn authority_key_identifier(id: &[u8]) -> Vec<u8> {
    extension(
        ext_oid::AUTHORITY_KEY_IDENTIFIER,
        false,
        &der::sequence(&[&der::tlv(0x80, id)]),
    )
}

/// `authorityInfoAccess` (RFC 5280 §4.2.2.1).
const OID_AUTHORITY_INFO_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
/// `id-ad-ocsp` (RFC 5280 §4.2.2.1).
const OID_AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
/// The TLS feature extension (RFC 7633 §6).
const OID_TLS_FEATURE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];

/// `authorityInfoAccess` naming OCSP responders by URI, not critical (RFC
/// 5280 §4.2.2.1 forbids marking it critical).
pub(crate) fn ocsp_responders(urls: &[String]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = urls
        .iter()
        .map(|url| der::sequence(&[&der::oid(OID_AD_OCSP), &der::tlv(0x86, url.as_bytes())]))
        .collect();
    let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    extension(OID_AUTHORITY_INFO_ACCESS, false, &der::sequence(&refs))
}

/// The TLS feature extension listing `status_request` ("OCSP
/// Must-Staple", RFC 7633), not critical as RFC 7633 §4.2 recommends.
pub(crate) fn must_staple() -> Vec<u8> {
    // Features ::= SEQUENCE OF INTEGER; status_request is 5.
    extension(
        OID_TLS_FEATURE,
        false,
        &der::sequence(&[&der::unsigned_integer(&[5])]),
    )
}

/// Checks a URL for `authorityInfoAccess`: `http://` (RFC 9919 §6: OCSP
/// over HTTP), printable ASCII without spaces.
pub(crate) fn check_ocsp_url(url: &str) -> Result<()> {
    let rest = url.strip_prefix("http://").unwrap_or("");
    if rest.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::new(format!(
            "{url:?} is not an http:// URL (OCSP is served over HTTP)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sans() {
        let parse = |s: &str| San::parse(s).ok();
        assert_eq!(parse("example.com"), Some(San::Dns("example.com".into())));
        assert_eq!(
            parse("DNS:*.Example.com"),
            Some(San::Dns("*.example.com".into()))
        );
        assert_eq!(parse("192.0.2.1"), "192.0.2.1".parse().ok().map(San::Ip));
        assert_eq!(parse("ip:::1"), "::1".parse().ok().map(San::Ip));
        assert_eq!(
            parse("email:a@example.com"),
            Some(San::Email("a@example.com".into()))
        );
        assert_eq!(
            parse("uri:spiffe://example/x"),
            Some(San::Uri("spiffe://example/x".into()))
        );
        for bad in [
            "",
            "-a.com",
            "a..com",
            "ex ample.com",
            "ip:1.2.3",
            "email:a",
            "uri:x",
            "dns:\u{e9}.com",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn key_usage_bits() {
        // BIT STRING with 7 unused bits, digitalSignature only.
        assert!(key_usage(false).ends_with(&[0x04, 0x04, 0x03, 0x02, 0x07, 0x80]));
        // 1 unused bit: bits 0, 5 and 6.
        assert!(key_usage(true).ends_with(&[0x04, 0x04, 0x03, 0x02, 0x01, 0x86]));
    }
}
