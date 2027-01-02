//! Prepare a complete secret file before replacing its directory entry.
//!
//! The caller must control the parent directory throughout the operation.
//! Paths do not protect against another process replacing that directory.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use browntls_crypto::rand::{OsRng, SecureRandom};

use crate::encoding;
use crate::error::{Context, Error, Result};

const CREATE_ATTEMPTS: usize = 16;

pub(super) fn replace(path: &Path, data: &[u8]) -> Result<()> {
    replace_with(path, data, &Filesystem)
}

/// A small, statically dispatched seam for exercising actual files with
/// failures at each publication boundary. Production always uses Filesystem.
trait Operations {
    fn random(&self) -> Result<[u8; 16]> {
        let mut bytes = [0; 16];
        OsRng.fill(&mut bytes)?;
        Ok(bytes)
    }

    fn create(&self, path: &Path) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options.open(path)
    }

    fn write(&self, file: &mut File, data: &[u8]) -> io::Result<()> {
        file.write_all(data)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    #[cfg(unix)]
    fn open_parent(&self, path: &Path) -> io::Result<File> {
        File::open(path)
    }

    #[cfg(unix)]
    fn sync_parent(&self, directory: &File) -> io::Result<()> {
        directory.sync_all()
    }
}

struct Filesystem;
impl Operations for Filesystem {}

/// Owns only the entry we exclusively created, never a colliding entry.
struct Pending<'a, O: Operations> {
    path: PathBuf,
    operations: &'a O,
    armed: bool,
}

impl<O: Operations> Pending<'_, O> {
    fn cleanup(&mut self, error: Error) -> Error {
        // Do not retry from Drop: a failed cleanup must remain visible, and
        // a second attempt could target an entry another writer installed.
        self.armed = false;
        match self.operations.remove(&self.path) {
            Ok(()) => error,
            Err(cleanup) => error.context(format!(
                "temporary file {} could not be removed ({cleanup})",
                self.path.display()
            )),
        }
    }
}

impl<O: Operations> Drop for Pending<'_, O> {
    fn drop(&mut self) {
        if self.armed {
            // Unwinding is best effort; ordinary errors use cleanup above.
            let _ = self.operations.remove(&self.path);
        }
    }
}

fn create_pending<'a, O: Operations>(
    parent: &Path,
    target: &Path,
    operations: &'a O,
) -> Result<(Pending<'a, O>, File)> {
    for _ in 0..CREATE_ATTEMPTS {
        let random = operations
            .random()
            .context("temporary filename randomness")?;
        let name = format!(".browntls-secret-{}.tmp", encoding::hex(&random));
        // Also exclude the destination on case-insensitive filesystems.
        // Windows ignores trailing spaces and dots in ordinary filenames.
        let target_name = target
            .file_name()
            .ok_or_else(|| Error::new("no filename"))?;
        let target_bytes = target_name.as_encoded_bytes();
        let end = target_bytes
            .iter()
            .rposition(|byte| !matches!(*byte, b' ' | b'.'))
            .map_or(0, |index| index + 1);
        if target_bytes[..end].eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        let path = parent.join(name);
        match operations.create(&path) {
            Ok(file) => {
                return Ok((
                    Pending {
                        path,
                        operations,
                        armed: true,
                    },
                    file,
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(Error::from(error).context("create temporary file")),
        }
    }
    Err(Error::new(
        "cannot create a distinct temporary file after 16 attempts",
    ))
}

fn replace_with(path: &Path, data: &[u8], operations: &impl Operations) -> Result<()> {
    replace_inner(path, data, operations).context(path.display())
}

fn replace_inner(path: &Path, data: &[u8], operations: &impl Operations) -> Result<()> {
    if path.file_name().is_none() {
        return Err(Error::new("secret output must name a file"));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    // Open before publication so failure here still leaves the old entry.
    #[cfg(unix)]
    let directory = operations
        .open_parent(parent)
        .context("open parent directory")?;
    let (mut pending, mut file) = create_pending(parent, path, operations)?;
    let prepared = operations
        .write(&mut file, data)
        .context("write temporary file")
        .and_then(|()| operations.sync_file(&file).context("sync temporary file"));
    // Closing before cleanup or rename also works with Windows sharing rules.
    drop(file);
    if let Err(error) = prepared {
        return Err(pending.cleanup(error));
    }
    if let Err(error) = operations.rename(&pending.path, path) {
        return Err(pending.cleanup(Error::from(error).context("replace secret file")));
    }
    // There is no rollback after this point, including when directory sync
    // fails. In particular, Drop must not delete the newly installed file.
    pending.armed = false;
    #[cfg(unix)]
    operations
        .sync_parent(&directory)
        .context("replacement installed; durability uncertain: sync parent directory")?;
    Ok(())
}

#[cfg(test)]
mod tests;
