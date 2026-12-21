//! The sole unsafe boundary of the CLI: atomic private-directory creation.

use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

use windows_permissions::{LocalBox, SecurityDescriptor};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

/// Create with the final protected DACL, before the name is visible to peers.
/// The caller retains every ancestor directory handle without delete sharing,
/// so `path` cannot be redirected between validation and this call.
pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
    let user = win_custody::current_user_sid_string()?;
    let descriptor: LocalBox<SecurityDescriptor> =
        format!("O:{user}D:P(A;OICI;FA;;;{user})").parse()?;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        lpSecurityDescriptor: (&*descriptor as *const SecurityDescriptor)
            .cast_mut()
            .cast(),
        bInheritHandle: 0,
    };
    // SAFETY: `wide` is a live NUL-terminated UTF-16 path with no interior
    // NUL; `attributes` and its parsed, live security descriptor remain valid
    // for this synchronous call. The parent handles retained by the caller
    // prevent a path-component rename during creation. The function owns no
    // returned pointer; Windows copies the descriptor for the new directory.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
