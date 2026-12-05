//! `browntls digest`: message digests of files, in the format of
//! `sha256sum` and its siblings.

use std::io::Read as _;
use std::path::PathBuf;

use browntls_crypto::hash::DynHash;
use clap::Args;

use crate::encoding;
use crate::error::{Context, Result};
use crate::hash::HashArg;
use crate::io;

/// Arguments of `browntls digest`.
#[derive(Args, Debug)]
pub(crate) struct DigestArgs {
    /// The hash function.
    #[arg(short, long, value_enum, default_value_t = HashArg::Sha256)]
    algorithm: HashArg,
    /// Files to hash (`-` or none: standard input).
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
}

/// Runs `browntls digest`.
pub(crate) fn run(args: &DigestArgs) -> Result<()> {
    let stdin = [PathBuf::from("-")];
    let files = if args.files.is_empty() {
        &stdin[..]
    } else {
        &args.files[..]
    };
    let mut out = String::new();
    for path in files {
        let digest = digest_file(args.algorithm, path)?;
        out.push_str(&encoding::hex(&digest));
        out.push_str("  ");
        out.push_str(&path.display().to_string());
        out.push('\n');
    }
    io::write_stdout(out.as_bytes())
}

/// The digest of the file at `path`, read in chunks.
fn digest_file(algorithm: HashArg, path: &std::path::Path) -> Result<Vec<u8>> {
    let mut input = io::open(path)?;
    let mut hash = DynHash::new(algorithm.algorithm());
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf).context(path.display())?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize().as_ref().to_vec())
}
