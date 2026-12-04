//! OpenPGP packet framing (RFC 9580 §4.2) and multiprecision integers
//! (§3.2), read with strict bounds.

use alloc::vec::Vec;

use super::{MAX_CERTIFICATE_LEN, MAX_PACKETS, OpenPgpError};

/// Packet type IDs (RFC 9580 §5).
pub(super) mod tag {
    pub(crate) const SIGNATURE: u8 = 2;
    pub(crate) const SECRET_KEY: u8 = 5;
    pub(crate) const PUBLIC_KEY: u8 = 6;
    pub(crate) const SECRET_SUBKEY: u8 = 7;
    pub(crate) const MARKER: u8 = 10;
    pub(crate) const TRUST: u8 = 12;
    pub(crate) const USER_ID: u8 = 13;
    pub(crate) const PUBLIC_SUBKEY: u8 = 14;
    pub(crate) const USER_ATTRIBUTE: u8 = 17;
    pub(crate) const PADDING: u8 = 21;
}

/// One packet: its type and its body, as a range of the input.
#[derive(Clone, Copy, Debug)]
pub(super) struct Packet {
    pub(super) tag: u8,
    pub(super) start: usize,
    pub(super) end: usize,
}

/// Splits `data` into packets. A partial body length (§4.2.1.4: data
/// packets only) or an indeterminate legacy length is malformed here.
pub(super) fn split(data: &[u8]) -> Result<Vec<Packet>, OpenPgpError> {
    if data.len() > MAX_CERTIFICATE_LEN {
        return Err(OpenPgpError::TooLarge);
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        if out.len() == MAX_PACKETS {
            return Err(OpenPgpError::TooLarge);
        }
        let mut r = Cursor::new(&data[at..]);
        let first = r.u8()?;
        if first & 0x80 == 0 {
            return Err(OpenPgpError::Malformed("packet header"));
        }
        let (tag, len) = if first & 0x40 != 0 {
            (first & 0x3f, read_length(&mut r, "packet length")?)
        } else {
            let len = match first & 0x03 {
                0 => usize::from(r.u8()?),
                1 => usize::from(r.u16()?),
                2 => r.u32_len()?,
                _ => return Err(OpenPgpError::Malformed("indeterminate packet length")),
            };
            ((first >> 2) & 0x0f, len)
        };
        let start = at + r.consumed();
        let end = start
            .checked_add(len)
            .filter(|end| *end <= data.len())
            .ok_or(OpenPgpError::Malformed("packet length"))?;
        out.push(Packet { tag, start, end });
        at = end;
    }
    Ok(out)
}

/// A one-, two- or five-octet length (§4.2.1), as packets and signature
/// subpackets encode it; partial lengths are refused.
pub(super) fn read_length(r: &mut Cursor<'_>, what: &'static str) -> Result<usize, OpenPgpError> {
    let first = r.u8()?;
    match first {
        0..=191 => Ok(usize::from(first)),
        192..=223 => {
            let second = r.u8()?;
            Ok(((usize::from(first) - 192) << 8) + usize::from(second) + 192)
        }
        255 => r.u32_len(),
        _ => Err(OpenPgpError::Malformed(what)),
    }
}

/// A bounds-checked reader over a byte string.
pub(super) struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub(super) fn consumed(&self) -> usize {
        self.at
    }

    pub(super) fn is_empty(&self) -> bool {
        self.at == self.data.len()
    }

    pub(super) fn rest(&mut self) -> &'a [u8] {
        let rest = &self.data[self.at..];
        self.at = self.data.len();
        rest
    }

    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8], OpenPgpError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|end| *end <= self.data.len())
            .ok_or(OpenPgpError::Malformed("truncated"))?;
        let out = &self.data[self.at..end];
        self.at = end;
        Ok(out)
    }

    pub(super) fn u8(&mut self) -> Result<u8, OpenPgpError> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn u16(&mut self) -> Result<u16, OpenPgpError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(super) fn u32(&mut self) -> Result<u32, OpenPgpError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A four-octet length, which must fit a certificate.
    pub(super) fn u32_len(&mut self) -> Result<usize, OpenPgpError> {
        usize::try_from(self.u32()?)
            .ok()
            .filter(|len| *len <= MAX_CERTIFICATE_LEN)
            .ok_or(OpenPgpError::TooLarge)
    }

    /// A multiprecision integer (§3.2): its big-endian octets. The bit
    /// count must start at the most significant set bit, for every key
    /// and signature version (§3.2 requires it of version 6 only).
    pub(super) fn mpi(&mut self) -> Result<&'a [u8], OpenPgpError> {
        let bits = usize::from(self.u16()?);
        let bytes = self.take(bits.div_ceil(8))?;
        let canonical = match bytes.first() {
            None => bits == 0,
            Some(&top) => {
                top != 0 && (bytes.len() - 1) * 8 + (8 - top.leading_zeros() as usize) == bits
            }
        };
        if !canonical {
            return Err(OpenPgpError::Malformed("multiprecision integer length"));
        }
        Ok(bytes)
    }
}

/// Appends `value` as a multiprecision integer, leading zeros stripped.
pub(super) fn write_mpi(out: &mut Vec<u8>, value: &[u8]) {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let value = &value[start..];
    let bits = match value.first() {
        Some(top) => (value.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
        None => 0,
    };
    // Callers write key and signature values, far below 2^16 bits.
    out.extend_from_slice(&u16::try_from(bits).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(value);
}

/// Appends a packet in the OpenPGP format (§4.2.1) with a one-, two- or
/// five-octet length.
pub(super) fn write_packet(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(0xc0 | tag);
    write_length(out, body.len());
    out.extend_from_slice(body);
}

/// Appends a one-, two- or five-octet length.
pub(super) fn write_length(out: &mut Vec<u8>, len: usize) {
    if len < 192 {
        out.push(len as u8);
    } else if len < 8384 {
        let v = len - 192;
        out.push(((v >> 8) as u8) + 192);
        out.push(v as u8);
    } else {
        out.push(0xff);
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    }
}
