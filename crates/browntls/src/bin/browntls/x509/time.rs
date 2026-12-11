//! Calendar arithmetic for certificate validity: Unix seconds to and from
//! UTC dates, the X.509 `Time` encoding and RFC 3339 text.

use crate::der;
use crate::error::{Error, Result};

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard
/// Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day count from 1970-01-01 (`civil_from_days`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A UTC date and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DateTime {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
}

impl DateTime {
    /// The date and time of `secs` seconds after the Unix epoch.
    pub(crate) fn from_unix(secs: u64) -> Self {
        let days = (secs / 86_400) as i64;
        let rem = (secs % 86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: rem / 3600,
            minute: rem / 60 % 60,
            second: rem % 60,
        }
    }

    /// Seconds after the Unix epoch, if the date is not before it.
    pub(crate) fn to_unix(self) -> Option<u64> {
        let days = days_from_civil(self.year, self.month, self.day);
        let secs = days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        u64::try_from(secs).ok()
    }

    /// Parses RFC 3339 text in UTC (`2026-12-05T06:00:00Z`; seconds
    /// required, no fraction, no other offset).
    pub(crate) fn parse_rfc3339(text: &str) -> Result<Self> {
        let bad = || {
            Error::new(format!(
                "{text:?} is not a UTC time such as 2026-12-05T06:00:00Z"
            ))
        };
        let b = text.as_bytes();
        if b.len() != 20
            || b[4] != b'-'
            || b[7] != b'-'
            || !matches!(b[10], b'T' | b't')
            || b[13] != b':'
            || b[16] != b':'
            || !matches!(b[19], b'Z' | b'z')
        {
            return Err(bad());
        }
        let num = |range: std::ops::Range<usize>| -> Result<u32> {
            let s = &text[range];
            if !s.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad());
            }
            s.parse().map_err(|_| bad())
        };
        let t = Self {
            year: i64::from(num(0..4)?),
            month: num(5..7)?,
            day: num(8..10)?,
            hour: num(11..13)?,
            minute: num(14..16)?,
            second: num(17..19)?,
        };
        // A date that does not survive the round trip does not exist
        // (such as February 30).
        let valid = t.hour < 24
            && t.minute < 60
            && t.second < 60
            && (1..=12).contains(&t.month)
            && t.day >= 1;
        match t.to_unix() {
            Some(secs) if valid && Self::from_unix(secs) == t => Ok(t),
            _ => Err(bad()),
        }
    }

    /// RFC 3339 text in UTC (`2026-12-05T06:00:00Z`).
    pub(crate) fn rfc3339(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// The X.509 `Time` (RFC 5280 §4.1.2.5): `UTCTime` for the years 1950
    /// to 2049, `GeneralizedTime` otherwise.
    pub(crate) fn to_der(self) -> Result<Vec<u8>> {
        if !(0..=9999).contains(&self.year) {
            return Err(Error::new(
                "a certificate date must be in the years 0 to 9999",
            ));
        }
        let rest = format!(
            "{:02}{:02}{:02}{:02}{:02}Z",
            self.month, self.day, self.hour, self.minute, self.second
        );
        Ok(if (1950..2050).contains(&self.year) {
            let text = format!("{:02}{rest}", self.year % 100);
            der::tlv(0x17, text.as_bytes())
        } else {
            let text = format!("{:04}{rest}", self.year);
            der::tlv(0x18, text.as_bytes())
        })
    }
}

impl DateTime {
    /// A `GeneralizedTime` without fraction, as OCSP (RFC 6960) and RFC
    /// 5280 §4.1.2.5.2 write it: `YYYYMMDDHHMMSSZ`.
    pub(crate) fn to_generalized_der(self) -> Result<Vec<u8>> {
        if !(0..=9999).contains(&self.year) {
            return Err(Error::new("a date must be in the years 0 to 9999"));
        }
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        );
        Ok(der::tlv(0x18, text.as_bytes()))
    }
}

/// The `notAfter` value RFC 5280 §4.1.2.5 gives a certificate with no
/// well-defined expiration date: 9999-12-31T23:59:59Z.
pub(crate) const NO_EXPIRY: u64 = 253_402_300_799;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        let t = DateTime::from_unix(0);
        assert_eq!(t.rfc3339(), "1970-01-01T00:00:00Z");
        let t = DateTime::from_unix(951_782_400);
        assert_eq!(t.rfc3339(), "2000-02-29T00:00:00Z");
        let t = DateTime::from_unix(NO_EXPIRY);
        assert_eq!(t.rfc3339(), "9999-12-31T23:59:59Z");
        for secs in [0, 951_782_400, 1_764_910_000, 4_102_444_800, NO_EXPIRY] {
            assert_eq!(DateTime::from_unix(secs).to_unix(), Some(secs));
        }
    }

    #[test]
    fn rfc3339_parsing() {
        let t = DateTime::parse_rfc3339("2000-02-29T12:34:56Z").ok();
        assert_eq!(
            t.map(DateTime::rfc3339).as_deref(),
            Some("2000-02-29T12:34:56Z")
        );
        for bad in [
            "2001-02-29T00:00:00Z",
            "2000-13-01T00:00:00Z",
            "2000-01-01T24:00:00Z",
            "2000-01-01T00:00:00+01:00",
            "2000-01-01 00:00:00Z",
            "1969-12-31T23:59:59Z",
            "+000-01-01T00:00:00Z",
        ] {
            assert!(DateTime::parse_rfc3339(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn time_encodings() {
        let utc = DateTime::from_unix(1_764_910_000).to_der().ok();
        assert_eq!(utc.as_deref(), Some(&b"\x17\x0d251205044640Z"[..]));
        // 2050-01-01: the first GeneralizedTime.
        let generalized = DateTime::from_unix(2_524_608_000).to_der().ok();
        assert_eq!(
            generalized.as_deref(),
            Some(&b"\x18\x0f20500101000000Z"[..])
        );
    }
}
