//! `browntls digest`: message digests of files, in the format of
//! `sha256sum` and its siblings.

use std::io::Read as _;
use std::path::{Path, PathBuf};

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
    let mut out = Vec::new();
    for path in files {
        let name = filename_bytes(path)?;
        let digest = digest_file(args.algorithm, path)?;
        append_record(&mut out, &digest, name);
    }
    io::write_stdout(&out)
}

/// The filename bytes to place in a checksum record.
#[cfg(unix)]
fn filename_bytes(path: &Path) -> Result<&[u8]> {
    use std::os::unix::ffi::OsStrExt as _;

    Ok(path.as_os_str().as_bytes())
}

/// Other platforms have no portable raw-byte path representation.
#[cfg(not(unix))]
fn filename_bytes(path: &Path) -> Result<&[u8]> {
    path.to_str().map(str::as_bytes).ok_or_else(|| {
        crate::error::Error::new(format!(
            "{}: filename cannot be represented in a digest manifest",
            path.display()
        ))
    })
}

/// GNU checksum records escape these three filename bytes and mark the line.
fn append_record(out: &mut Vec<u8>, digest: &[u8], name: &[u8]) {
    if name.contains(&b'\\') || name.contains(&b'\n') || name.contains(&b'\r') {
        out.push(b'\\');
    }
    out.extend_from_slice(encoding::hex(digest).as_bytes());
    out.extend_from_slice(b"  ");
    for &byte in name {
        match byte {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            _ => out.push(byte),
        }
    }
    out.push(b'\n');
}

/// The digest of the file at `path`, read in chunks.
fn digest_file(algorithm: HashArg, path: &Path) -> Result<Vec<u8>> {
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
