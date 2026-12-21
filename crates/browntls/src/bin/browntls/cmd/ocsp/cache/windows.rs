//! The sole unsafe boundary of the CLI: atomic private-directory creation.

use std::io;
use std::mem::{size_of, transmute};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::path::Path;

use windows_permissions::{LocalBox, SecurityDescriptor};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_LIST_DIRECTORY, FILE_SHARE_READ, SYNCHRONIZE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

type CreateDirectory2 =
    unsafe extern "system" fn(*const u16, u32, u32, u32, *const SECURITY_ATTRIBUTES) -> HANDLE;

fn private_descriptor() -> io::Result<LocalBox<SecurityDescriptor>> {
    let user = win_custody::current_user_sid_string()?;
    format!("O:{user}D:P(A;OICI;FA;;;{user})").parse()
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    Ok(wide)
}

fn attributes(descriptor: &SecurityDescriptor) -> io::Result<SECURITY_ATTRIBUTES> {
    Ok(SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        lpSecurityDescriptor: (descriptor as *const SecurityDescriptor).cast_mut().cast(),
        bInheritHandle: 0,
    })
}

/// Create a directory with a handle that pins its name until the caller has
/// opened and checked a separate operational handle. Returns `None` on older
/// Windows versions without `CreateDirectory2W`.
pub(super) fn create_private_directory_pinned(path: &Path) -> io::Result<Option<OwnedHandle>> {
    // SAFETY: kernel32 is loaded in every Win32 process; the literal is a
    // NUL-terminated module name. No ownership of its handle is acquired.
    let module = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr().cast()) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the literal is a NUL-terminated export name; `module` is live.
    let Some(symbol) = (unsafe { GetProcAddress(module, c"CreateDirectory2W".as_ptr().cast()) })
    else {
        return Ok(None);
    };
    // SAFETY: Microsoft fileapi.h declares this export with exactly the five
    // arguments and system ABI represented by `CreateDirectory2`.
    let create: CreateDirectory2 = unsafe { transmute(symbol) };
    let descriptor = private_descriptor()?;
    let wide = wide_path(path)?;
    let attributes = attributes(&descriptor)?;
    const DISALLOW_PATH_REDIRECTS: u32 = 1;
    // SAFETY: the path and security descriptor remain live for this call.
    // The flag rejects reparse/symlink path redirection, the DACL is applied
    // during creation, and the returned handle omits FILE_SHARE_DELETE. Use
    // the documented access and share values; the operational handle opens
    // while this guard is still live.
    let raw = unsafe {
        create(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ,
            DISALLOW_PATH_REDIRECTS,
            &attributes,
        )
    };
    // Microsoft references disagree on NULL versus INVALID_HANDLE_VALUE on
    // failure. Neither is a valid owned handle; reject both.
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("CreateDirectory2W: {error}"),
        ));
    }
    // SAFETY: a non-null, non-invalid handle returned by a successful
    // CreateDirectory2W call is uniquely owned here and closed on Drop.
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok(Some(owned))
}

/// Older Windows fallback, used only with a strictly checked parent handle.
pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
    let descriptor = private_descriptor()?;
    let wide = wide_path(path)?;
    let attributes = attributes(&descriptor)?;
    // SAFETY: `wide` and the parsed security descriptor are live for the
    // synchronous call. The caller retains checked ancestor handles, and the
    // protected owner ACL is installed before the new name becomes visible.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
