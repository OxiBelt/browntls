//! The OpaqueString profile of PRECIS (RFC 8265 §4.2) for TLS-PWD user
//! names and passwords (RFC 8492 §3.4, §4.3.1); see the
//! [module documentation](super).

use alloc::string::String;

use crate::error::Error;
use crate::unicode::{Class, JoiningType, NFC, Script, SecretChars, SecretString, freeform};

/// Enforces the OpaqueString profile on `input`: the string consists of
/// FreeformClass code points (RFC 8265 §4.2.1); non-ASCII space characters
/// (Unicode `Zs`) become U+0020 (additional mapping rule) and the result
/// is normalised to NFC (§4.2.2); the result must still consist of
/// FreeformClass code points, with the context rules of the CONTEXTJ and
/// CONTEXTO ones met (RFC 8264 §9.16, §9.17, RFC 5892 Appendix A), and
/// must not be empty. Width, case and directionality rules: none.
pub(super) fn prepare(input: &str) -> Result<String, Error> {
    if input.chars().any(|c| {
        matches!(
            freeform::class(c),
            Some(Class::Unassigned | Class::Disallowed)
        )
    }) {
        return Err(disallowed());
    }
    // Space mapping only preserves or shortens each input character's UTF-8.
    let mut mapped = SecretString::with_capacity(input.len());
    for c in input.chars() {
        mapped.push(if freeform::non_ascii_space(c) { ' ' } else { c });
    }
    let out = SecretString::new(NFC.normalize(&mapped));
    if out.is_empty() {
        return Err(Error::General(
            "TLS-PWD credentials must not be empty".into(),
        ));
    }
    let chars = SecretChars::from_str(&out);
    let whole = Whole::of(&chars);
    for (at, &c) in chars.iter().enumerate() {
        let allowed = match freeform::class(c) {
            None => true,
            Some(Class::Unassigned | Class::Disallowed) => false,
            Some(Class::ContextJ) => context_j(&chars, at),
            Some(Class::ContextO) => context_o(&chars, at, &whole),
        };
        if !allowed {
            return Err(disallowed());
        }
    }
    Ok(out.into_string())
}

fn disallowed() -> Error {
    Error::General("TLS-PWD credentials hold a character OpaqueString disallows".into())
}

/// The canonical combining class of a virama.
const VIRAMA: u8 = 9;

/// RFC 5892 Appendix A.1 (ZERO WIDTH NON-JOINER) and A.2 (ZERO WIDTH
/// JOINER).
fn context_j(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).map(|i| chars[i]);
    if before.is_some_and(|c| NFC.combining_class(u32::from(c)) == VIRAMA) {
        return true;
    }
    if chars[at] != '\u{200c}' {
        return false;
    }
    // (Joining_Type:{L,D})(Joining_Type:T)*‌(Joining_Type:T)*
    // (Joining_Type:{R,D})
    let transparent = |c: &&char| freeform::joining_type(**c) == Some(JoiningType::T);
    let left = chars[..at].iter().rev().find(|c| !transparent(c));
    let right = chars[at + 1..].iter().find(|c| !transparent(c));
    let joins_left = left.is_some_and(|&c| {
        matches!(
            freeform::joining_type(c),
            Some(JoiningType::L | JoiningType::D)
        )
    });
    let joins_right = right.is_some_and(|&c| {
        matches!(
            freeform::joining_type(c),
            Some(JoiningType::R | JoiningType::D)
        )
    });
    joins_left && joins_right
}

/// What the CONTEXTO rules that look at the whole string need, found in
/// one pass so that a string of such characters costs linear time.
struct Whole {
    /// A Hiragana, Katakana or Han character (A.7).
    kana_or_han: bool,
    /// An ARABIC-INDIC DIGIT (A.8, A.9).
    arabic_indic: bool,
    /// An EXTENDED ARABIC-INDIC DIGIT (A.8, A.9).
    extended_arabic_indic: bool,
}

impl Whole {
    fn of(chars: &[char]) -> Self {
        let mut whole = Self {
            kana_or_han: false,
            arabic_indic: false,
            extended_arabic_indic: false,
        };
        for &c in chars {
            match c {
                '\u{0660}'..='\u{0669}' => whole.arabic_indic = true,
                '\u{06f0}'..='\u{06f9}' => whole.extended_arabic_indic = true,
                _ => {}
            }
            whole.kana_or_han |= matches!(
                freeform::script(c),
                Some(Script::Hiragana | Script::Katakana | Script::Han)
            );
        }
        whole
    }
}

/// RFC 5892 Appendix A.3 to A.9.
fn context_o(chars: &[char], at: usize, whole: &Whole) -> bool {
    let before = at.checked_sub(1).map(|i| chars[i]);
    let after = chars.get(at + 1).copied();
    let script_is = |c: Option<char>, script| c.and_then(freeform::script) == Some(script);
    match chars[at] {
        // MIDDLE DOT, between two 'l' (Catalan).
        '\u{00b7}' => before == Some('l') && after == Some('l'),
        // GREEK LOWER NUMERAL SIGN (KERAIA), before a Greek character.
        '\u{0375}' => script_is(after, Script::Greek),
        // HEBREW PUNCTUATION GERESH and GERSHAYIM, after a Hebrew one.
        '\u{05f3}' | '\u{05f4}' => script_is(before, Script::Hebrew),
        // KATAKANA MIDDLE DOT, with a Hiragana, Katakana or Han character.
        '\u{30fb}' => whole.kana_or_han,
        // ARABIC-INDIC and EXTENDED ARABIC-INDIC DIGITS do not mix.
        '\u{0660}'..='\u{0669}' => !whole.extended_arabic_indic,
        '\u{06f0}'..='\u{06f9}' => !whole.arabic_indic,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_string() {
        assert_eq!(prepare("fred").unwrap(), "fred");
        assert_eq!(prepare("Fred Flintstone").unwrap(), "Fred Flintstone");
        // RFC 8265 §4.2.1: non-ASCII spaces become U+0020; case and other
        // characters are kept.
        assert_eq!(prepare("a\u{00a0}b\u{3000}C").unwrap(), "a b C");
        assert_eq!(prepare("πßå").unwrap(), "πßå");
        let ascii: String = (0x20u8..0x7f).map(char::from).collect();
        assert_eq!(prepare(&ascii).unwrap(), ascii);
        // NFC, not NFKC: compatibility characters are kept.
        assert_eq!(prepare("e\u{0301}").unwrap(), "\u{00e9}");
        assert_eq!(prepare("\u{2126}").unwrap(), "\u{03a9}");
        assert_eq!(prepare("\u{fb01}").unwrap(), "\u{fb01}");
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
            // Private use, unassigned, Old Hangul Jamo, a line separator,
            // a non-character.
            "\u{e000}",
            "\u{0378}",
            "\u{1100}",
            "\u{2028}",
            "\u{fdd0}",
        ] {
            assert!(prepare(bad).is_err(), "{bad:?}");
        }
        // Kirat Rai vowel signs share Grapheme_Cluster_Break=V with the
        // Hangul vowel jamo but are not jamo: valid.
        assert_eq!(prepare("\u{16d63}").unwrap(), "\u{16d63}");
        assert!(prepare("\u{1160}").is_err());
    }

    #[test]
    fn context_rules() {
        // Middle dot between two 'l' only.
        assert!(prepare("l\u{00b7}l").is_ok());
        assert!(prepare("a\u{00b7}l").is_err());
        assert!(prepare("l\u{00b7}").is_err());
        // Keraia before a Greek letter.
        assert!(prepare("\u{0375}\u{03b1}").is_ok());
        assert!(prepare("\u{0375}a").is_err());
        // Geresh after a Hebrew letter.
        assert!(prepare("\u{05d0}\u{05f3}").is_ok());
        assert!(prepare("a\u{05f4}").is_err());
        // Katakana middle dot with Hiragana, Katakana or Han.
        assert!(prepare("\u{30fb}\u{3042}").is_ok());
        assert!(prepare("\u{30fb}a").is_err());
        // Arabic-Indic digits of one kind.
        assert!(prepare("\u{0661}\u{0662}").is_ok());
        assert!(prepare("\u{0661}\u{06f2}").is_err());
        assert!(prepare("\u{06f1}\u{06f2}").is_ok());
        assert!(prepare("\u{06f1}x\u{0662}").is_err());
        // ZWJ and ZWNJ after a virama.
        assert!(prepare("\u{0915}\u{094d}\u{200d}").is_ok());
        assert!(prepare("\u{0915}\u{094d}\u{200c}").is_ok());
        assert!(prepare("a\u{200d}").is_err());
        // ZWNJ between joining letters, transparent marks around it.
        assert!(prepare("\u{0628}\u{200c}\u{0628}").is_ok());
        assert!(prepare("\u{0628}\u{064b}\u{200c}\u{064b}\u{0628}").is_ok());
        assert!(prepare("\u{0627}\u{200c}\u{0628}").is_err());
        assert!(prepare("a\u{200c}b").is_err());
    }

    /// Every scalar value alone, against the generator's reference
    /// implementation.
    #[test]
    fn every_scalar_value() {
        assert_eq!(
            crate::unicode::tests::digest(prepare),
            crate::unicode::expected::OPAQUE_STRING_ALL
        );
    }
}
