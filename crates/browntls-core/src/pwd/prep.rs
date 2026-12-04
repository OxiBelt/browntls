//! The table-free part of the OpaqueString profile (RFC 8265 §4.2) for
//! TLS-PWD user names and passwords (RFC 8492 §3.4, §4.3.1); see the
//! [module documentation](super).

use alloc::string::String;

use crate::error::Error;

/// Maps and checks `input`: non-ASCII space characters (Unicode `Zs`) to
/// U+0020 (RFC 8265 §4.2.1, additional mapping rule), and refuses control
/// characters and default-ignorable code points, which the FreeformClass
/// disallows (RFC 8264 §9.11, §9.13), and an empty result (RFC 8265
/// §4.2.2). No NFC normalisation, no unassigned or Old Hangul Jamo check.
pub(super) fn prepare(input: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        let c = if non_ascii_space(c) { ' ' } else { c };
        if control(c) || default_ignorable(c) {
            return Err(Error::General(
                "TLS-PWD credentials hold a character OpaqueString disallows".into(),
            ));
        }
        out.push(c);
    }
    if out.is_empty() {
        return Err(Error::General(
            "TLS-PWD credentials must not be empty".into(),
        ));
    }
    Ok(out)
}

/// The `Zs` characters other than U+0020.
fn non_ascii_space(c: char) -> bool {
    matches!(
        c,
        '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `Cc`.
fn control(c: char) -> bool {
    matches!(c, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}')
}

/// `Default_Ignorable_Code_Point` (Unicode `DerivedCoreProperties.txt`).
fn default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_string_subset() {
        assert_eq!(prepare("fred").unwrap(), "fred");
        assert_eq!(prepare("Fred Flintstone").unwrap(), "Fred Flintstone");
        // RFC 8265 §4.2.1: non-ASCII spaces become U+0020; case and other
        // characters are kept.
        assert_eq!(prepare("a\u{00a0}b\u{3000}C").unwrap(), "a b C");
        assert_eq!(prepare("πßå").unwrap(), "πßå");
        let ascii: String = (0x20u8..0x7f).map(char::from).collect();
        assert_eq!(prepare(&ascii).unwrap(), ascii);
        for bad in [
            "",
            "\u{0}",
            "a\u{7}",
            "\u{7f}",
            "\u{85}",
            "a\u{200b}b",
            "\u{feff}x",
            "\u{00ad}",
            "x\u{e0001}",
            "\u{fe0f}",
        ] {
            assert!(prepare(bad).is_err(), "{bad:?}");
        }
    }
}
