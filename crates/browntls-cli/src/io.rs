//! Reading inputs and writing outputs: a path, or `-` for the standard
//! streams.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use browntls_crypto::zeroize::Zeroizing;

use crate::error::{Context, Error, Result};

/// The largest key, certificate or similar object read whole into memory.
/// Larger inputs are refused rather than buffered.
pub(crate) const MAX_OBJECT_LEN: u64 = 16 << 20;

/// Whether `path` names a standard stream.
fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == "-"
}

/// A readable input: a file, or standard input for `-`.
pub(crate) fn open(path: &Path) -> Result<Box<dyn Read>> {
    if is_stdio(path) {
        return Ok(Box::new(io::stdin().lock()));
    }
    let file = File::open(path).context(path.display())?;
    Ok(Box::new(file))
}

/// Reads all of `path` (at most [`MAX_OBJECT_LEN`] bytes), an input that
/// holds no secret: a certificate, request, CRL or signature. Key files go
/// through [`read_secret`].
pub(crate) fn read_object(path: &Path) -> Result<Vec<u8>> {
    let hint = if is_stdio(path) {
        0
    } else {
        fs::metadata(path).map_or(0, |m| m.len().min(MAX_OBJECT_LEN))
    };
    let mut out = Vec::with_capacity(usize::try_from(hint).unwrap_or(0) + 1);
    open(path)?
        .take(MAX_OBJECT_LEN + 1)
        .read_to_end(&mut out)
        .context(path.display())?;
    if out.len() as u64 > MAX_OBJECT_LEN {
        return Err(Error::new(format!(
            "{}: larger than {MAX_OBJECT_LEN} bytes",
            path.display()
        )));
    }
    Ok(out)
}

/// The first buffer of [`read_secret`] for standard input.
const FIRST_SECRET_BUFFER: usize = 16 * 1024;

/// Reads all of `path` (at most [`MAX_OBJECT_LEN`] bytes) for a key file,
/// leaving no copy behind: the buffer is wiped when dropped, it grows by
/// copying into a larger buffer and wiping the old one (a file is sized
/// from its length first, so it usually does not grow), and on Unix
/// standard input is read through a duplicate of its descriptor, past the
/// standard library's own input buffer, which is never wiped.
pub(crate) fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let (mut reader, first): (Box<dyn Read>, usize) = if is_stdio(path) {
        (raw_stdin()?, FIRST_SECRET_BUFFER)
    } else {
        let file = File::open(path).context(path.display())?;
        let len = file.metadata().map_or(0, |m| m.len().min(MAX_OBJECT_LEN));
        // One byte more, to see the end of the file without growing.
        (Box::new(file), usize::try_from(len).unwrap_or(0) + 1)
    };
    let limit = usize::try_from(MAX_OBJECT_LEN).unwrap_or(usize::MAX);
    let mut buf = Zeroizing(vec![0u8; first]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            if len > limit {
                return Err(Error::new(format!(
                    "{}: larger than {MAX_OBJECT_LEN} bytes",
                    path.display()
                )));
            }
            // The old buffer is wiped as it is dropped.
            let mut bigger = Zeroizing(vec![0u8; (len * 2).min(limit + 1)]);
            bigger[..len].copy_from_slice(&buf[..len]);
            buf = bigger;
        }
        match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::from(e).context(path.display())),
        }
    }
    if len > limit {
        return Err(Error::new(format!(
            "{}: larger than {MAX_OBJECT_LEN} bytes",
            path.display()
        )));
    }
    // What lies past the length is wiped with the rest on drop.
    buf.truncate(len);
    Ok(buf)
}

/// Standard input without the standard library's buffer: a duplicate of
/// its descriptor on Unix.
#[cfg(unix)]
fn raw_stdin() -> Result<Box<dyn Read>> {
    use std::os::fd::AsFd;
    let fd = io::stdin().as_fd().try_clone_to_owned()?;
    Ok(Box::new(File::from(fd)))
}

/// Standard input (buffered by the standard library elsewhere than on
/// Unix).
#[cfg(not(unix))]
fn raw_stdin() -> Result<Box<dyn Read>> {
    Ok(Box::new(io::stdin().lock()))
}

/// Where a command writes its result.
#[derive(Clone, Debug)]
pub(crate) struct Output {
    path: Option<PathBuf>,
    force: bool,
}

impl Output {
    /// `path` (standard output when absent or `-`); `force` lets the
    /// output replace an existing file.
    pub(crate) fn new(path: Option<PathBuf>, force: bool) -> Self {
        let path = path.filter(|p| !is_stdio(p));
        Self { path, force }
    }

    /// Writes public data. An existing file is replaced only with
    /// `--force`, so that a mistyped `-o` cannot overwrite a key.
    pub(crate) fn write(&self, data: &[u8]) -> Result<()> {
        let Some(path) = &self.path else {
            return write_stdout(data);
        };
        if self.force {
            return fs::write(path, data).context(path.display());
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| exists_error(path, e))?;
        file.write_all(data).context(path.display())
    }

    /// Writes secret data. A new file is readable by its owner only (mode
    /// 0600 on Unix); an existing file is replaced only with `--force`, and
    /// then removed first so that it does not keep wider permissions.
    pub(crate) fn write_secret(&self, data: &[u8]) -> Result<()> {
        let Some(path) = &self.path else {
            return write_stdout_secret(data);
        };
        if self.force {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::from(e).context(path.display())),
            }
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| exists_error(path, e))?;
        file.write_all(data).context(path.display())?;
        file.sync_all().context(path.display())
    }
}

/// Writes public data to a new file, never replacing one (for outputs of
/// commands without `--force`).
pub(crate) fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Error::new(format!("{}: already exists", path.display()))
            } else {
                Error::from(e).context(path.display())
            }
        })?;
    file.write_all(data).context(path.display())
}

/// The error of creating `path`, with a hint when it already exists.
fn exists_error(path: &Path, e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::AlreadyExists {
        Error::new(format!(
            "{}: already exists (pass --force to replace it)",
            path.display()
        ))
    } else {
        Error::from(e).context(path.display())
    }
}

/// Writes secret `data` to standard output. On Unix it bypasses the
/// standard library's output buffer, which keeps a copy of what passes
/// through it and is never wiped, by writing to a duplicate of the
/// descriptor (after flushing what is already buffered).
#[cfg(unix)]
fn write_stdout_secret(data: &[u8]) -> Result<()> {
    use std::os::fd::AsFd;
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    lock.flush()?;
    let mut out = File::from(lock.as_fd().try_clone_to_owned()?);
    out.write_all(data)?;
    Ok(())
}

/// Writes secret `data` to standard output (through the standard
/// library's buffer elsewhere than on Unix).
#[cfg(not(unix))]
fn write_stdout_secret(data: &[u8]) -> Result<()> {
    write_stdout(data)
}

/// Writes `data` to standard output.
pub(crate) fn write_stdout(data: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(data)?;
    out.flush()?;
    Ok(())
}
