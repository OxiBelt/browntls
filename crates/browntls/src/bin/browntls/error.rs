//! The error every command returns: a message for standard error and the
//! exit status that goes with it.

use std::fmt;

use crate::text::EscapedText;

/// A failed command.
#[derive(Debug)]
pub(crate) struct Error {
    message: String,
    status: u8,
}

/// Exit status of a processing error; the same as that of a usage error,
/// which the argument parser reports.
const FAILURE: u8 = 2;
/// Exit status of a check that ran and came out negative, such as a
/// signature that does not verify (as `grep` and `cmp` use 1).
const NEGATIVE: u8 = 1;

impl Error {
    /// A failure described by `message`.
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: FAILURE,
        }
    }

    /// A check that ran to completion and did not pass.
    pub(crate) fn negative(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: NEGATIVE,
        }
    }

    /// Prefixes the message with `context`.
    pub(crate) fn context(self, context: impl fmt::Display) -> Self {
        Self {
            message: format!("{context}: {}", self.message),
            status: self.status,
        }
    }

    /// The process exit status.
    pub(crate) fn status(&self) -> u8 {
        self.status
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Context and underlying errors may both contain external text.
        // Escape once at the display boundary, after all context is added.
        write!(f, "{}", EscapedText(&self.message))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.to_string())
    }
}

impl From<browntls_crypto::Error> for Error {
    fn from(e: browntls_crypto::Error) -> Self {
        Self::new(e.to_string())
    }
}

/// The result of a command step.
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Adds context to the error of a result.
pub(crate) trait Context<T> {
    /// Prefixes an error with `context`.
    fn context(self, context: impl fmt::Display) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, context: impl fmt::Display) -> Result<T> {
        self.map_err(|e| e.into().context(context))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_nested_context_and_underlying_error() {
        let error = Error::from(std::io::Error::other("reason\x1b\n"))
            .context("name\u{202e}")
            .context("parent\t");
        assert_eq!(
            error.to_string(),
            r"parent\u{9}: name\u{202e}: reason\u{1b}\u{a}"
        );
        assert_eq!(error.status(), 2);
    }

    #[test]
    fn retains_negative_status_and_existing_escapes() {
        let error = Error::negative("é \\u{1b}\n");
        assert_eq!(error.to_string(), "é \\u{1b}\\u{a}");
        assert_eq!(error.status(), 1);
    }
}
