//! SASLprep (RFC 4013) for SRP user names and passwords (RFC 5054 §2.3);
//! see the [module documentation](super).

use alloc::string::String;

use crate::error::Error;
use crate::unicode::{NFKC_3_2, SecretString, sasl};

/// Prepares `input` with the SASLprep profile of stringprep (RFC 3454) as
/// a stored string: the mapping of RFC 4013 §2.1 (Table C.1.2 to U+0020,
/// then Table B.1 removed), NFKC of Unicode 3.2 (§2.2), the prohibited
/// output of §2.3, the bidirectional rules of RFC 3454 §6 (§2.4), and no
/// unassigned code point of Table A.1 (§2.5, RFC 3454 §7).
///
/// Table C.1.2 is applied before Table B.1, as RFC 4013 §2.1 lists them,
/// so ZERO WIDTH SPACE (U+200B, in both) becomes a space.
pub(super) fn prepare(input: &str) -> Result<String, Error> {
    // Mapping only preserves or shortens each input character's UTF-8.
    let mut mapped = SecretString::with_capacity(input.len());
    for c in input.chars() {
        let c = if sasl::mapped_to_space(c) { ' ' } else { c };
        if !sasl::mapped_to_nothing(c) {
            mapped.push(c);
        }
    }
    let out = SecretString::new(NFKC_3_2.normalize(&mapped));
    if out
        .chars()
        .any(|c| sasl::prohibited(c) || sasl::unassigned(c))
    {
        return Err(Error::General(
            "SRP credentials hold a character SASLprep prohibits".into(),
        ));
    }
    // RFC 3454 §6: a string with right-to-left characters has no
    // left-to-right ones, and starts and ends with right-to-left ones.
    if out.chars().any(sasl::rand_al_cat) {
        let ends = out.chars().next().zip(out.chars().next_back());
        let bracketed =
            ends.is_some_and(|(first, last)| sasl::rand_al_cat(first) && sasl::rand_al_cat(last));
        if out.chars().any(sasl::l_cat) || !bracketed {
            return Err(Error::General(
                "SRP credentials fail the SASLprep bidirectional rules".into(),
            ));
        }
    }
    Ok(out.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4013_examples() {
        // RFC 4013 §3.
        assert_eq!(prepare("I\u{00ad}X").unwrap(), "IX");
        assert_eq!(prepare("user").unwrap(), "user");
        assert_eq!(prepare("USER").unwrap(), "USER");
        assert_eq!(prepare("\u{00aa}").unwrap(), "a");
        assert_eq!(prepare("\u{2168}").unwrap(), "IX");
        assert!(prepare("\u{0007}").is_err());
        // Bidirectional check: U+0627 is RandALCat, U+0031 neither.
        assert!(prepare("\u{0627}\u{0031}").is_err());
        assert_eq!(prepare("\u{0627}1\u{0628}").unwrap(), "\u{0627}1\u{0628}");
        assert!(prepare("\u{0627}a\u{0628}").is_err());
        assert_eq!(prepare("\u{05d0}").unwrap(), "\u{05d0}");
        // Spaces and things mapped to nothing.
        assert_eq!(prepare("a\u{00a0}b\u{3000}c").unwrap(), "a b c");
        assert_eq!(prepare("a\u{200b}b").unwrap(), "a b");
        assert_eq!(prepare("\u{feff}pass\u{fe0f}").unwrap(), "pass");
        // NFKC: compatibility characters and composition.
        assert_eq!(prepare("\u{ff21}\u{fb01}").unwrap(), "Afi");
        assert_eq!(prepare("e\u{0301}").unwrap(), "\u{00e9}");
        // Printable ASCII is unchanged.
        let ascii: String = (0x20u8..0x7f).map(char::from).collect();
        assert_eq!(prepare(&ascii).unwrap(), ascii);
        // Prohibited output, and code points unassigned in Unicode 3.2.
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
            "\u{0221}",
            "\u{1f600}",
        ] {
            assert!(prepare(bad).is_err(), "{bad:?}");
        }
        assert_eq!(prepare("Ünïcødé").unwrap(), "Ünïcødé");
    }

    /// Every scalar value alone, against the generator's reference
    /// implementation over Python's `stringprep` and `ucd_3_2_0`.
    #[test]
    fn every_scalar_value() {
        assert_eq!(
            crate::unicode::tests::digest(prepare),
            crate::unicode::expected::SASLPREP_ALL
        );
    }
}
