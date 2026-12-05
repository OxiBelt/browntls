//! Reading inputs and writing outputs: a path, or `-` for the standard
//! streams.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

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

/// Reads all of `path` (at most [`MAX_OBJECT_LEN`] bytes). The buffer is
/// sized from the file's length first, so that reading a key file does not
/// leave freed copies of it behind as the buffer grows (standard input
/// cannot be sized this way).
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
            return write_stdout(data);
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

/// Writes `data` to standard output.
pub(crate) fn write_stdout(data: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(data)?;
    out.flush()?;
    Ok(())
}
