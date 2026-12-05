//! `browntls rand`: random bytes from the operating system.

use std::io::Write as _;

use browntls_crypto::rand::{OsRng, SecureRandom};
use clap::Args;

use super::{Encoding, OutputArgs};
use crate::error::{Error, Result};

/// The most bytes one call produces (1 GiB).
const MAX_LEN: u64 = 1 << 30;

/// Bytes generated per step; a multiple of 3 so that Base64 chunks join
/// without padding in between.
const CHUNK: usize = 48 * 1024;

/// Arguments of `browntls rand`.
#[derive(Args, Debug)]
pub(crate) struct RandArgs {
    /// Number of bytes (at most 1 GiB).
    #[arg(value_name = "BYTES")]
    len: u64,
    /// How the bytes are written.
    #[arg(short, long, value_enum, default_value_t = Encoding::Hex)]
    encoding: Encoding,
    #[command(flatten)]
    output: OutputArgs,
}

/// Runs `browntls rand`.
pub(crate) fn run(args: &RandArgs) -> Result<()> {
    if args.len > MAX_LEN {
        return Err(Error::new(format!("at most {MAX_LEN} bytes per call")));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut left = usize::try_from(args.len).map_err(|_| Error::new("length too large"))?;
    let mut buf = vec![0u8; CHUNK];
    while left > 0 {
        let n = left.min(CHUNK);
        OsRng.fill(&mut buf[..n])?;
        let mut text = args.encoding.encode(&buf[..n]);
        if args.encoding != Encoding::Binary {
            // One line for the whole output.
            text.pop();
        }
        out.write_all(&text)?;
        left -= n;
    }
    buf.fill(0);
    if args.encoding != Encoding::Binary {
        out.push(b'\n');
    }
    // Random bytes may be used as a secret: a file is created like a key.
    let result = args.output.output().write_secret(&out);
    out.fill(0);
    result
}
