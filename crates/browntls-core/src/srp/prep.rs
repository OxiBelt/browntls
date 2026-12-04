//! The table-free part of SASLprep (RFC 4013) for SRP user names and
//! passwords (RFC 5054 §2.3); see the [module documentation](super).

use alloc::string::String;

use crate::error::Error;

/// Maps and checks `input`: RFC 4013 §2.1 mapping (non-ASCII spaces to
/// U+0020, RFC 3454 Table B.1 removed) and §2.3 prohibition, without NFKC,
/// bidirectional or unassigned code point checks.
pub(super) fn prepare(input: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        let c = if non_ascii_space(c) { ' ' } else { c };
        if mapped_to_nothing(c) {
            continue;
        }
        if prohibited(c) {
            return Err(Error::General(
                "SRP credentials hold a character SASLprep prohibits".into(),
            ));
        }
        out.push(c);
    }
    Ok(out)
}

/// RFC 3454 Table C.1.2.
fn non_ascii_space(c: char) -> bool {
    matches!(
        c,
        '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200b}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// RFC 3454 Table B.1. U+200B is in this table and in Table C.1.2; RFC
/// 4013 §2.1 maps non-ASCII spaces to U+0020, which is applied first, so it
/// becomes a space here. Implementations that remove it (Table B.1 first)
/// disagree on credentials holding it, as on those NFKC would change; see
/// the [module documentation](super).
fn mapped_to_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{1806}'
            | '\u{180b}'..='\u{180d}'
            | '\u{200c}'
            | '\u{200d}'
            | '\u{2060}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
    )
}

/// RFC 4013 §2.3: RFC 3454 Tables C.2.1, C.2.2, C.3, C.4, C.6, C.7, C.8
/// and C.9 (C.1.2 was mapped away, C.5 surrogates cannot occur in a
/// `str`).
fn prohibited(c: char) -> bool {
    let u = u32::from(c);
    // C.4: the last two code points of every plane are non-characters.
    if u & 0xfffe == 0xfffe {
        return true;
    }
    matches!(
        c,
        // C.2.1 ASCII control characters.
        '\u{0000}'..='\u{001f}' | '\u{007f}'
        // C.2.2 non-ASCII control characters.
        | '\u{0080}'..='\u{009f}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{180e}'
        | '\u{200c}'
        | '\u{200d}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{2060}'..='\u{2063}'
        | '\u{206a}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffc}'
        | '\u{1d173}'..='\u{1d17a}'
        // C.3 private use.
        | '\u{e000}'..='\u{f8ff}'
        | '\u{f0000}'..='\u{ffffd}'
        | '\u{100000}'..='\u{10fffd}'
        // C.4 non-character code points (besides the plane ends above).
        | '\u{fdd0}'..='\u{fdef}'
        // C.6 inappropriate for plain text.
        | '\u{fffd}'
        // C.7 inappropriate for canonical representation.
        | '\u{2ff0}'..='\u{2ffb}'
        // C.8 change display properties or deprecated.
        | '\u{0340}'
        | '\u{0341}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{202a}'..='\u{202e}'
        // C.9 tagging characters.
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4013_examples() {
        // RFC 4013 §3 examples that need no NFKC.
        assert_eq!(prepare("I\u{00ad}X").unwrap(), "IX");
        assert_eq!(prepare("user").unwrap(), "user");
        assert_eq!(prepare("USER").unwrap(), "USER");
        assert!(prepare("\u{0007}").is_err());
        // Spaces and things mapped to nothing.
        assert_eq!(prepare("a\u{00a0}b\u{3000}c").unwrap(), "a b c");
        assert_eq!(prepare("a\u{200b}b").unwrap(), "a b");
        assert_eq!(prepare("\u{feff}pass\u{fe0f}").unwrap(), "pass");
        // Printable ASCII is unchanged.
        let ascii: String = (0x20u8..0x7f).map(char::from).collect();
        assert_eq!(prepare(&ascii).unwrap(), ascii);
        // Prohibited code points.
        for bad in [
            "\u{7f}",
            "\u{85}",
            "\u{e000}",
            "\u{fffe}",
            "\u{1fffe}",
            "\u{fdd0}",
            "\u{fffd}",
            "\u{2ff0}",
            "\u{200e}",
            "\u{202e}",
            "\u{e0001}",
            "\u{2028}",
            "\u{10fffd}",
        ] {
            assert!(prepare(bad).is_err(), "{bad:?}");
        }
        assert_eq!(prepare("Ünïcødé").unwrap(), "Ünïcødé");
    }
}
