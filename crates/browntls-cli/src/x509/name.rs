//! Distinguished names: parsing `CN=example.com,O=Example` from the
//! command line into a DER `Name`, and printing a parsed `Name`.

use browntls::pki_types::Name;
use browntls::pki_types::name::attribute_type as at;

use super::oid_string;
use crate::der;
use crate::error::{Error, Result};

/// `UTF8String`, `PrintableString` and `IA5String` tags.
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const IA5_STRING: u8 = 0x16;

/// `userId` (RFC 4519 §2.39).
const USER_ID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01];

/// The attribute types a name on the command line may use: the short
/// name, the OID and the string type of the value.
const ATTRIBUTES: [(&str, &[u8], u8); 10] = [
    ("CN", at::COMMON_NAME, UTF8_STRING),
    ("C", at::COUNTRY_NAME, PRINTABLE_STRING),
    ("ST", at::STATE_OR_PROVINCE_NAME, UTF8_STRING),
    ("L", at::LOCALITY_NAME, UTF8_STRING),
    ("O", at::ORGANIZATION_NAME, UTF8_STRING),
    ("OU", at::ORGANIZATIONAL_UNIT_NAME, UTF8_STRING),
    ("DC", at::DOMAIN_COMPONENT, IA5_STRING),
    ("UID", USER_ID, UTF8_STRING),
    ("serialNumber", at::SERIAL_NUMBER, PRINTABLE_STRING),
    ("emailAddress", at::EMAIL_ADDRESS, IA5_STRING),
];

/// The upper bound RFC 5280 appendix A gives most of these attributes
/// (`ub-common-name` and others are at most 128 or 64; 256 leaves room).
const MAX_VALUE_LEN: usize = 256;

/// A parsed command-line name: the DER `Name` and the common name, if
/// any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedName {
    /// The DER encoding (`SEQUENCE OF RelativeDistinguishedName`).
    pub(crate) der: Vec<u8>,
    /// The last `CN` value.
    pub(crate) common_name: Option<String>,
}

/// Splits `text` at unescaped commas and unescapes `\,`, `\=`, `\+`,
/// `\\` and the other RFC 4514 special characters.
fn split(text: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => {
                    current.push('\\');
                    current.push(next);
                }
                None => return Err(Error::new("name ends with a lone backslash")),
            },
            ',' => parts.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    parts.push(current);
    Ok(parts)
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses `CN=example.com, O=Example, C=US`: comma-separated `type=value`
/// pairs, one attribute per RDN, encoded in the order given (as OpenSSL's
/// `-subj` does, not reversed as in an RFC 4514 string). An empty string
/// is the empty name.
pub(crate) fn parse(text: &str) -> Result<ParsedName> {
    let mut rdns = Vec::new();
    let mut common_name = None;
    if text.trim().is_empty() {
        return Ok(ParsedName {
            der: der::sequence(&[]),
            common_name,
        });
    }
    for part in split(text)? {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| Error::new(format!("name part {part:?} is not type=value")))?;
        let key = key.trim();
        let value = unescape(value.trim());
        let (_, oid, tag) = ATTRIBUTES
            .iter()
            .find(|(name, _, _)| {
                name.eq_ignore_ascii_case(key) || (key == "E" && *name == "emailAddress")
            })
            .ok_or_else(|| {
                let known: Vec<&str> = ATTRIBUTES.iter().map(|a| a.0).collect();
                Error::new(format!(
                    "unknown name attribute {key:?} (known: {})",
                    known.join(", ")
                ))
            })?;
        check_value(key, &value, *tag, oid)?;
        if *oid == at::COMMON_NAME {
            common_name = Some(value.clone());
        }
        let atv = der::sequence(&[&der::oid(oid), &der::tlv(*tag, value.as_bytes())]);
        rdns.push(der::tlv(0x31, &atv));
    }
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    Ok(ParsedName {
        der: der::sequence(&refs),
        common_name,
    })
}

fn check_value(key: &str, value: &str, tag: u8, oid: &[u8]) -> Result<()> {
    let bad = |why: &str| Err(Error::new(format!("name attribute {key}: {why}")));
    if value.is_empty() {
        return bad("empty value");
    }
    if value.len() > MAX_VALUE_LEN {
        return bad("value too long");
    }
    if value.chars().any(char::is_control) {
        return bad("control characters are not allowed");
    }
    match tag {
        PRINTABLE_STRING
            if !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b)) =>
        {
            bad("only letters, digits, space and '()+,-./:=? are allowed")
        }
        IA5_STRING if !value.is_ascii() => bad("only ASCII is allowed"),
        _ if oid == at::COUNTRY_NAME
            && !(value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase())) =>
        {
            bad("a country is two upper-case letters (ISO 3166)")
        }
        _ => Ok(()),
    }
}

/// Checks every attribute of a DER `Name` made elsewhere (a request's
/// subject) as [`parse`] checks the attributes it encodes: string values
/// only, without control characters, and within the rules of their string
/// type.
pub(crate) fn check_der(der: &[u8]) -> Result<()> {
    let name = Name::from_der(der).map_err(|e| Error::new(format!("malformed name: {e:?}")))?;
    for atv in name.attributes() {
        let key = attribute_name(atv.oid());
        let Some(value) = atv.as_str() else {
            return Err(Error::new(format!(
                "name attribute {key}: the value is not a supported string"
            )));
        };
        check_value(&key, value, atv.value_tag(), atv.oid())?;
    }
    Ok(())
}

/// The short name of an attribute type, or its dotted OID.
fn attribute_name(oid: &[u8]) -> String {
    ATTRIBUTES
        .iter()
        .find(|a| a.1 == oid)
        .map_or_else(|| oid_string(oid), |a| a.0.to_owned())
}

/// Escapes the characters [`parse`] treats specially.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, ',' | '+' | '\\' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Prints a DER `Name` in the form [`parse`] reads, in encoded order;
/// values that are not strings print as `#` and hexadecimal, and RDNs
/// with several attributes join them with `+`.
pub(crate) fn format(der: &[u8]) -> String {
    match Name::from_der(der) {
        Ok(name) => format_name(&name),
        Err(_) => format!("(malformed name {})", crate::encoding::hex(der)),
    }
}

/// The last common name of a DER `Name`, if it is a string.
pub(crate) fn common_name(der: &[u8]) -> Option<String> {
    let name = Name::from_der(der).ok()?;
    name.attributes()
        .filter(|atv| atv.oid() == at::COMMON_NAME)
        .filter_map(|atv| atv.as_str().map(str::to_owned))
        .last()
}

/// As [`format()`], for the contents of the `Name` SEQUENCE (as
/// `Cert::subject` and `Cert::issuer` return them).
pub(crate) fn format_contents(contents: &[u8]) -> String {
    match Name::from_contents(contents) {
        Ok(name) => format_name(&name),
        Err(_) => format!("(malformed name {})", crate::encoding::hex(contents)),
    }
}

fn format_name(name: &Name<'_>) -> String {
    let rdns: Vec<String> = name
        .iter()
        .map(|rdn| {
            let atvs: Vec<String> = rdn
                .iter()
                .map(|atv| {
                    let value = match atv.as_str() {
                        Some(s) => escape(s),
                        None => format!("#{}", crate::encoding::hex(atv.value())),
                    };
                    format!("{}={value}", attribute_name(atv.oid()))
                })
                .collect();
            atvs.join("+")
        })
        .collect();
    rdns.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let parsed = parse("CN=example.com, O=Ex\\, Inc., C=US, DC=com").ok();
        let parsed = parsed.unwrap_or_else(|| unreachable!());
        assert_eq!(parsed.common_name.as_deref(), Some("example.com"));
        assert_eq!(
            format(&parsed.der),
            "CN=example.com, O=Ex\\, Inc., C=US, DC=com"
        );
        assert_eq!(parse("").ok().map(|p| p.der), Some(vec![0x30, 0x00]));
        assert_eq!(common_name(&parsed.der).as_deref(), Some("example.com"));
    }

    #[test]
    fn exact_encoding() {
        // SEQUENCE { SET { SEQUENCE { OID 2.5.4.6, PrintableString "US" } } }
        let parsed = parse("C=US").ok().map(|p| p.der);
        let expected = [
            0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, b'U',
            b'S',
        ];
        assert_eq!(parsed.as_deref(), Some(&expected[..]));
    }

    #[test]
    fn rejected() {
        for bad in [
            "CN",
            "XX=1",
            "C=USA",
            "C=us",
            "CN=",
            "CN=a\u{1b}b",
            "DC=\u{e9}",
            "CN=a\\",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
