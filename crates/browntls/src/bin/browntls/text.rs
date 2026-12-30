//! Escaping for human-facing diagnostic and report values.

use std::fmt::{self, Write as _};

/// Text with control, line-separator and bidi formatting characters escaped.
/// Printable Unicode and existing backslash escapes are preserved.
#[derive(Debug)]
pub(crate) struct EscapedText<'a>(pub(crate) &'a str);

impl fmt::Display for EscapedText<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            if needs_escape(c) {
                write!(out, "\\u{{{:x}}}", u32::from(c))?;
            } else {
                out.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// C0, DEL and C1 controls, Unicode line/paragraph separators, and bidi
/// formatting characters can change the layout or direction of nearby text.
pub(crate) fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_display_controls_without_escaping_readable_text() {
        let input = "é 한글 \\u{1b} \0\t\n\r\x1b\x7f\u{85}\u{9b}\u{2028}\u{2029}\u{202e}\u{2066}";
        assert_eq!(
            EscapedText(input).to_string(),
            "é 한글 \\u{1b} \\u{0}\\u{9}\\u{a}\\u{d}\\u{1b}\\u{7f}\\u{85}\\u{9b}\\u{2028}\\u{2029}\\u{202e}\\u{2066}"
        );
    }

    #[test]
    fn propagates_output_failure() {
        struct Refuse;
        impl fmt::Write for Refuse {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        assert!(write!(&mut Refuse, "{}", EscapedText("ordinary")).is_err());
        assert!(write!(&mut Refuse, "{}", EscapedText("\x1b")).is_err());
    }
}
