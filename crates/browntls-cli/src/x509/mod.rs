//! X.509 encoding for the certificate commands: names, times, extensions,
//! signature algorithm identifiers, PKCS #10 requests and certificates.
//!
//! `browntls-pki` parses and validates certificates but builds none; the
//! encoders here are the tool's own and are checked by parsing their
//! output back with `browntls-pki` (and, in the tests, by OpenSSL where it
//! is installed).

pub(crate) mod build;
pub(crate) mod csr;
pub(crate) mod ext;
pub(crate) mod name;
pub(crate) mod sigalg;
pub(crate) mod time;

use std::fmt::Write as _;

/// The dotted-decimal form of DER OBJECT IDENTIFIER contents; malformed
/// contents print as hexadecimal.
pub(crate) fn oid_string(contents: &[u8]) -> String {
    let mut arcs: Vec<u128> = Vec::new();
    let mut value: u128 = 0;
    for (i, &b) in contents.iter().enumerate() {
        if value == 0 && b == 0x80 || value > u128::MAX >> 7 {
            return format!("(malformed OID {})", crate::encoding::hex(contents));
        }
        value = (value << 7) | u128::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = value.min(80) / 40;
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        } else if i + 1 == contents.len() {
            return format!("(malformed OID {})", crate::encoding::hex(contents));
        }
    }
    let mut out = String::new();
    for (i, arc) in arcs.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        let _ = write!(out, "{arc}");
    }
    out
}

/// The DER OBJECT IDENTIFIER contents of dotted-decimal `text` (at least
/// two arcs, the first 0 to 2 and, below 2, the second at most 39).
pub(crate) fn oid_from_dotted(text: &str) -> Option<Vec<u8>> {
    let arcs: Vec<u64> = text
        .split('.')
        .map(|arc| {
            if arc.is_empty() || (arc.len() > 1 && arc.starts_with('0')) {
                None
            } else {
                arc.parse().ok()
            }
        })
        .collect::<Option<_>>()?;
    let (&first, rest) = arcs.split_first()?;
    let (&second, rest) = rest.split_first()?;
    if first > 2 || (first < 2 && second > 39) {
        return None;
    }
    let mut out = Vec::new();
    for arc in
        std::iter::once(first.checked_mul(40)?.checked_add(second)?).chain(rest.iter().copied())
    {
        let mut groups = vec![(arc & 0x7f) as u8];
        let mut value = arc >> 7;
        while value > 0 {
            groups.push((value & 0x7f) as u8 | 0x80);
            value >>= 7;
        }
        out.extend(groups.iter().rev());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_oids() {
        for text in ["2.5.4.3", "1.2.840.113549.1.1.11", "2.999", "1.3.101.80.7"] {
            let der = oid_from_dotted(text).unwrap_or_default();
            assert_eq!(oid_string(&der), text);
        }
        for bad in ["", "1", "3.1", "1.40", "1..2", "1.02", "a.b", "1.2."] {
            assert_eq!(oid_from_dotted(bad), None, "{bad}");
        }
    }

    #[test]
    fn oids() {
        assert_eq!(oid_string(&[0x55, 0x04, 0x03]), "2.5.4.3");
        assert_eq!(
            oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(oid_string(&[0x88, 0x37]), "2.999");
        assert!(oid_string(&[0x2a, 0x86]).starts_with("(malformed"));
        assert!(oid_string(&[0x2a, 0x80, 0x01]).starts_with("(malformed"));
    }
}
