use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

/// An absolute, uncompressed DNS name, including its terminating root label.
///
/// Labels are DNS octets and need not be valid TLS hostnames. Comparison
/// ignores ASCII letter case as required for DNS names.
#[derive(Clone, Copy, Debug)]
pub struct DnsWireName<'a>(pub(super) &'a [u8]);

impl<'a> DnsWireName<'a> {
    /// Read a complete DNS name in wire format.
    pub fn from_wire(wire: &'a [u8]) -> Result<Self, WireError> {
        let (name, remainder) = Self::split(wire)?;
        if !remainder.is_empty() {
            return Err(WireError::Name);
        }
        Ok(name)
    }

    pub(crate) fn split(wire: &'a [u8]) -> Result<(Self, &'a [u8]), WireError> {
        let mut offset = 0;
        loop {
            let length = usize::from(*wire.get(offset).ok_or(WireError::Name)?);
            offset += 1;
            if length > 63 || offset + length > 255 || offset + length > wire.len() {
                return Err(WireError::Name);
            }
            if length == 0 {
                return Ok((Self(&wire[..offset]), &wire[offset..]));
            }
            offset += length;
        }
    }

    /// The original wire encoding.
    pub fn as_wire(self) -> &'a [u8] {
        self.0
    }

    /// Whether the name denotes the DNS root.
    pub fn is_root(self) -> bool {
        self.0 == [0]
    }
}

impl PartialEq for DnsWireName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for DnsWireName<'_> {}

/// An HTTPS or SVCB RDATA decoding error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    /// A name is compressed, incomplete, overlong, or has trailing bytes.
    Name,
    /// A field or record is truncated or exceeds the DNS RDATA size limit.
    Length,
    /// A key is reserved, duplicated, or out of order.
    Key,
    /// A known key's value is malformed.
    Value(u16),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => f.write_str("invalid SVCB DNS name"),
            Self::Length => f.write_str("invalid SVCB wire length"),
            Self::Key => f.write_str("invalid SVCB parameter key sequence"),
            Self::Value(key) => write!(f, "invalid value for SVCB parameter {key}"),
        }
    }
}

impl core::error::Error for WireError {}

/// A parsed HTTPS or SVCB record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Record<'a> {
    /// AliasMode. Parameters have no meaning in this mode.
    Alias(DnsWireName<'a>),
    /// ServiceMode.
    Service {
        /// Nonzero priority. Lower values take precedence.
        priority: u16,
        /// The alternative endpoint name, or the root for the RRset owner.
        target: DnsWireName<'a>,
        /// Parameters in wire key order.
        params: Vec<SvcParam<'a>>,
    },
}

/// A service parameter from RFC 9460 or RFC 9848.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SvcParam<'a> {
    /// Mandatory keys in wire order.
    Mandatory(Vec<u16>),
    /// Additional advertised ALPN IDs.
    Alpn(Vec<&'a [u8]>),
    /// Exclude the scheme's default ALPN IDs.
    NoDefaultAlpn,
    /// Alternative endpoint port.
    Port(u16),
    /// IPv4 hints.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// Validated ECHConfigList, including its length prefix.
    Ech(&'a [u8]),
    /// IPv6 hints.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// An unrecognized key and its untouched value.
    Unknown(u16, &'a [u8]),
}

impl SvcParam<'_> {
    /// IANA SvcParamKey.
    pub fn key(&self) -> u16 {
        match self {
            Self::Mandatory(_) => 0,
            Self::Alpn(_) => 1,
            Self::NoDefaultAlpn => 2,
            Self::Port(_) => 3,
            Self::Ipv4Hint(_) => 4,
            Self::Ech(_) => 5,
            Self::Ipv6Hint(_) => 6,
            Self::Unknown(key, _) => *key,
        }
    }
}

impl<'a> Record<'a> {
    /// Decode one wire-format RDATA field (RFC 9460 §2.2).
    ///
    /// RRset compatibility and policy are evaluated separately.
    pub fn from_rdata(rdata: &'a [u8]) -> Result<Self, WireError> {
        if rdata.len() > usize::from(u16::MAX) {
            return Err(WireError::Length);
        }
        let (priority, tail) = rdata.split_first_chunk().ok_or(WireError::Length)?;
        let priority = u16::from_be_bytes(*priority);
        let (target, mut tail) = DnsWireName::split(tail)?;
        let mut params = Vec::new();
        let mut previous = None;
        while !tail.is_empty() {
            let (header, rest) = tail.split_first_chunk::<4>().ok_or(WireError::Length)?;
            let key = u16::from_be_bytes([header[0], header[1]]);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if key == u16::MAX || previous.is_some_and(|old| old >= key) {
                return Err(WireError::Key);
            }
            let (value, rest) = rest.split_at_checked(length).ok_or(WireError::Length)?;
            if priority != 0 {
                params.push(parse_param(key, value).ok_or(WireError::Value(key))?);
            }
            previous = Some(key);
            tail = rest;
        }
        if priority == 0 {
            Ok(Self::Alias(target))
        } else {
            Ok(Self::Service {
                priority,
                target,
                params,
            })
        }
    }
}

fn parse_param(key: u16, value: &[u8]) -> Option<SvcParam<'_>> {
    Some(match key {
        0 => {
            let (keys, []) = value.as_chunks::<2>() else {
                return None;
            };
            let keys: Vec<_> = keys.iter().copied().map(u16::from_be_bytes).collect();
            if keys.is_empty()
                || keys.contains(&0)
                || keys.contains(&u16::MAX)
                || !keys.windows(2).all(|pair| pair[0] < pair[1])
            {
                return None;
            }
            SvcParam::Mandatory(keys)
        }
        1 => {
            let mut tail = value;
            let mut protocols = Vec::new();
            while let Some((&length, rest)) = tail.split_first() {
                if length == 0 {
                    return None;
                }
                let (id, rest) = rest.split_at_checked(usize::from(length))?;
                protocols.push(id);
                tail = rest;
            }
            if protocols.is_empty() {
                return None;
            }
            SvcParam::Alpn(protocols)
        }
        2 if value.is_empty() => SvcParam::NoDefaultAlpn,
        2 => return None,
        3 => SvcParam::Port(u16::from_be_bytes(value.try_into().ok()?)),
        4 => {
            let (ips, []) = value.as_chunks::<4>() else {
                return None;
            };
            if ips.is_empty() {
                return None;
            }
            SvcParam::Ipv4Hint(ips.iter().copied().map(Ipv4Addr::from).collect())
        }
        5 => {
            crate::ech::config::read_config_list(value).ok()?;
            SvcParam::Ech(value)
        }
        6 => {
            let (ips, []) = value.as_chunks::<16>() else {
                return None;
            };
            if ips.is_empty() {
                return None;
            }
            SvcParam::Ipv6Hint(ips.iter().copied().map(Ipv6Addr::from).collect())
        }
        _ => SvcParam::Unknown(key, value),
    })
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn wire_name_boundaries() {
        assert!(DnsWireName::from_wire(&[0]).unwrap().is_root());
        let a = DnsWireName::from_wire(b"\x04_foo\x07EXAMPLE\0").unwrap();
        assert_eq!(a, DnsWireName::from_wire(b"\x04_FOO\x07example\0").unwrap());
        assert_eq!(a.as_wire(), b"\x04_foo\x07EXAMPLE\0");
        assert_eq!(DnsWireName::from_wire(&[0xc0, 0x0c]), Err(WireError::Name));
        assert_eq!(DnsWireName::from_wire(b"\x01a"), Err(WireError::Name));
        let mut name = Vec::new();
        for size in [63, 63, 63, 61] {
            name.push(size);
            name.extend(core::iter::repeat_n(b'a', usize::from(size)));
        }
        name.push(0);
        assert!(DnsWireName::from_wire(&name).is_ok());
        name[192] = 62;
        name.push(0);
        assert_eq!(DnsWireName::from_wire(&name), Err(WireError::Name));
    }

    #[test]
    fn resolves_known_wire_fields() {
        let rdata = b"\0\x01\0\0\0\0\x02\0\x03\0\x01\0\x03\x02h2\0\x03\0\x02\x01\xbb";
        let Record::Service {
            priority,
            target,
            params,
        } = Record::from_rdata(rdata).unwrap()
        else {
            panic!("expected ServiceMode");
        };
        assert_eq!(priority, 1);
        assert!(target.is_root());
        assert_eq!(
            params,
            [
                SvcParam::Mandatory(alloc::vec![3]),
                SvcParam::Alpn(alloc::vec![b"h2"]),
                SvcParam::Port(443)
            ]
        );
        assert_eq!(
            params.iter().map(SvcParam::key).collect::<Vec<_>>(),
            [0, 1, 3]
        );
    }

    #[test]
    fn rejects_truncated_duplicate_or_invalid_values() {
        for (rdata, err) in [
            (&b"\0\x01\0\0\x03\0"[..], WireError::Length),
            (&b"\0\x01\0\0\x02\0\0\0\x02\0\0"[..], WireError::Key),
            (&b"\0\x01\0\0\x01\0\x01\0"[..], WireError::Value(1)),
            (&b"\0\x01\0\0\x05\0\x02\0\0"[..], WireError::Value(5)),
        ] {
            assert_eq!(Record::from_rdata(rdata), Err(err));
        }
        assert!(matches!(
            Record::from_rdata(b"\0\0\0\0\x05\0\x02\0\0"),
            Ok(Record::Alias(_))
        ));
    }

    /// A ServiceMode record for the owner with one parameter.
    fn single(key: u16, value: &[u8]) -> Vec<u8> {
        let mut rdata = alloc::vec![0, 1, 0];
        rdata.extend(key.to_be_bytes());
        rdata.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        rdata.extend_from_slice(value);
        rdata
    }

    #[test]
    fn rejects_malformed_known_values() {
        let cases: &[(u16, &[u8])] = &[
            // mandatory: key 0, unsorted, duplicated, empty, odd length
            (0, b"\0\0\0\x01"),
            (0, b"\0\x03\0\x01"),
            (0, b"\0\x01\0\x01"),
            (0, b""),
            (0, b"\0\x01\0"),
            (0, b"\xff\xff"),
            // alpn: empty ID, truncated ID, empty value
            (1, b"\x02h2\0"),
            (1, b"\x03h2"),
            (1, b""),
            // no-default-alpn with a value
            (2, b"\0"),
            // port of 1 and 3 bytes
            (3, b"\x01"),
            (3, b"\x01\xbb\0"),
            // address hints of 0, 5 and 15 bytes
            (4, b""),
            (4, &[192, 0, 2, 1, 0]),
            (6, b""),
            (6, &[0; 5]),
            (6, &[0; 15]),
            // not an ECHConfigList
            (5, b""),
            (5, b"\0\x04\xfe\x0d\0"),
        ];
        for &(key, value) in cases {
            assert_eq!(
                Record::from_rdata(&single(key, value)),
                Err(WireError::Value(key)),
                "key {key} value {value:02x?}"
            );
        }
    }

    #[test]
    fn rejects_reserved_key_and_compressed_target() {
        assert_eq!(
            Record::from_rdata(&single(u16::MAX, b"")),
            Err(WireError::Key)
        );
        // A compression pointer to offset 12 instead of a TargetName.
        assert_eq!(Record::from_rdata(b"\0\x01\xc0\x0c"), Err(WireError::Name));
        assert_eq!(
            Record::from_rdata(b"\0\x01\x01a\xc0\x0c"),
            Err(WireError::Name)
        );
    }

    #[test]
    fn accepts_unknown_ech_version_and_unknown_keys() {
        // RFC 9849 §4: clients skip configurations of unknown versions, so
        // the list stays well formed.
        let list = b"\0\x08\xfe\x0e\0\x04abcd";
        assert_eq!(
            Record::from_rdata(&single(5, list)),
            Ok(Record::Service {
                priority: 1,
                target: DnsWireName(&[0]),
                params: alloc::vec![SvcParam::Ech(list)],
            })
        );
        let unknown = single(7, b"\x01");
        let Ok(Record::Service { params, .. }) = Record::from_rdata(&unknown) else {
            panic!("expected ServiceMode");
        };
        assert_eq!(params, [SvcParam::Unknown(7, b"\x01")]);
        assert!(matches!(
            Record::from_rdata(&single(0, b"\0\x07")),
            Ok(Record::Service { .. })
        ));
    }
}
