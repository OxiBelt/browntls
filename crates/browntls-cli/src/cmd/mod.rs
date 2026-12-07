//! The subcommands.

pub(crate) mod cert;
pub(crate) mod certinfo;
pub(crate) mod crl;
pub(crate) mod csr;
pub(crate) mod digest;
pub(crate) mod ech;
pub(crate) mod key;
pub(crate) mod ocsp;
pub(crate) mod rand;
pub(crate) mod tls;
pub(crate) mod verify;

use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::encoding;
use crate::error::{Error, Result};

/// How binary data is written or read as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Encoding {
    /// The bytes themselves.
    Binary,
    /// Lower-case hexadecimal.
    Hex,
    /// Standard Base64 with padding (RFC 4648 §4).
    Base64,
}

impl Encoding {
    /// Encodes `bytes`; text forms end with a newline.
    pub(crate) fn encode(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Binary => bytes.to_vec(),
            Self::Hex => format!("{}\n", encoding::hex(bytes)).into_bytes(),
            Self::Base64 => format!("{}\n", encoding::base64(bytes)).into_bytes(),
        }
    }

    /// Decodes `data` written in this encoding (surrounding whitespace is
    /// ignored in the text forms).
    pub(crate) fn decode(self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Binary => Ok(data.to_vec()),
            Self::Hex => std::str::from_utf8(data)
                .ok()
                .and_then(encoding::decode_hex)
                .ok_or_else(|| Error::new("invalid hexadecimal")),
            Self::Base64 => browntls::pki_types::pem::base64_decode(data.trim_ascii())
                .map_err(|_| Error::new("invalid Base64")),
        }
    }
}

/// Where a command writes its result.
#[derive(Args, Clone, Debug)]
pub(crate) struct OutputArgs {
    /// Write to this file instead of standard output.
    #[arg(short, long, value_name = "FILE")]
    pub(crate) output: Option<PathBuf>,
    /// Replace an existing output file.
    #[arg(long)]
    pub(crate) force: bool,
}

impl OutputArgs {
    /// The output.
    pub(crate) fn output(&self) -> crate::io::Output {
        crate::io::Output::new(self.output.clone(), self.force)
    }
}
