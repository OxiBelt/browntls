//! Filesystem boundary for the opt-in OCSP response cache.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use browntls_crypto::rand::{OsRng, SecureRandom};
use cap_fs_ext::OpenOptionsSyncExt as _;
use cap_fs_ext::{DirExt as _, FollowSymlinks, MetadataExt as _, OpenOptionsFollowExt as _};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use crate::encoding;
use crate::error::{Context, Error, Result};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

/// A checked directory held open across cache lookup and responder I/O.
pub(super) struct CacheDir {
    dir: Dir,
    path: PathBuf,
}

impl CacheDir {
    /// Resolve and create `path` one component at a time without following
    /// directory links. No cache read or network request precedes this check.
    pub(super) fn open(path: &Path) -> Result<Self> {
        let (root, names) = components(path).context(path.display())?;
        let mut dir = Dir::open_ambient_dir(&root, ambient_authority()).context(path.display())?;
        let mut current_path = root;
        #[cfg(windows)]
        let mut ancestors = Vec::new();
        for name in &names {
            #[cfg(windows)]
            check_windows_directory(&dir, false, false).context(current_path.display())?;
            #[cfg(not(windows))]
            check_directory(&dir, false).context(current_path.display())?;
            let child = match dir.open_dir_nofollow(name) {
                Ok(child) => child,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    create_private(&dir, name, &current_path.join(name))
                        .context(current_path.join(name).display())?
                }
                Err(err) => {
                    return Err(Error::from(err).context(current_path.join(name).display()));
                }
            };
            current_path.push(name);
            let previous = std::mem::replace(&mut dir, child);
            #[cfg(windows)]
            ancestors.push(previous);
            #[cfg(not(windows))]
            drop(previous);
        }
        check_directory(&dir, true).context(current_path.display())?;
        Ok(Self {
            dir,
            path: path.to_path_buf(),
        })
    }

    /// Invalid, linked, oversized, or unreadable entries are cache misses.
    pub(super) fn read(&self, name: &OsStr, max_len: usize) -> Option<Vec<u8>> {
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let mut file = self.dir.open_with(name, &options).ok()?;
        let metadata = file.metadata().ok()?;
        #[cfg(windows)]
        {
            use cap_fs_ext::OsMetadataExt as _;
            if metadata.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > max_len as u64 {
            return None;
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        (&mut file)
            .take(max_len as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() <= max_len).then_some(bytes)
    }

    /// Replace a directory entry, never its symlink or hard-link target.
    pub(super) fn replace(&self, name: &OsStr, response: &[u8]) -> Result<()> {
        let mut random = [0u8; 16];
        OsRng.fill(&mut random)?;
        let temp = format!(".ocsp-{}.tmp", encoding::hex(&random));
        let result = (|| {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = self.dir.open_with(&temp, &options)?;
            file.write_all(response)?;
            drop(file);
            self.dir.rename(&temp, &self.dir, name)
        })();
        if result.is_err() {
            let _ = self.dir.remove_file_or_symlink(&temp);
        }
        result.context(self.path.display())
    }
}

/// Normalize `.` and `..` lexically before opening every surviving component.
fn components(path: &Path) -> io::Result<(PathBuf, Vec<OsString>)> {
    let absolute = std::path::absolute(path)?;
    let mut root = PathBuf::new();
    let mut names = Vec::new();
    for part in absolute.components() {
        match part {
            Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            Component::RootDir => root.push(part.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                names.pop().ok_or(io::ErrorKind::InvalidInput)?;
            }
            Component::Normal(name) => names.push(name.to_os_string()),
        }
    }
    if root.as_os_str().is_empty() || names.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((root, names))
}

#[cfg(unix)]
fn create_private(parent: &Dir, name: &OsStr, _full_path: &Path) -> io::Result<Dir> {
    use cap_std::fs::DirBuilderExt as _;
    let mut builder = cap_std::fs::DirBuilder::new();
    builder.mode(0o700);
    parent.create_dir_with(name, &builder)?;
    parent.open_dir_nofollow(name)
}

#[cfg(windows)]
fn create_private(parent: &Dir, name: &OsStr, full_path: &Path) -> io::Result<Dir> {
    match windows::create_private_directory_pinned(full_path)? {
        Some(_guard) => {
            let child = parent.open_dir_nofollow(name).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("opening created cache directory: {error}"),
                )
            })?;
            check_directory(&child, true).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("validating created cache directory: {error}"),
                )
            })?;
            Ok(child)
        }
        None => {
            // Older Windows versions lack the path-redirection-safe API.
            // Their parent must be trusted before the pathname fallback.
            let parent_path = full_path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            check_windows_directory(parent, false, true).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("creation parent {}: {error}", parent_path.display()),
                )
            })?;
            windows::create_private_directory(full_path)?;
            let child = parent.open_dir_nofollow(name)?;
            check_directory(&child, true)?;
            Ok(child)
        }
    }
}

#[cfg(unix)]
fn check_directory(dir: &Dir, leaf: bool) -> io::Result<()> {
    use cap_std::fs::MetadataExt as _;
    let meta = dir.dir_metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    let owner = meta.uid();
    let mode = meta.mode();
    let writable_by_others = mode & 0o022 != 0;
    let trusted_sticky = !leaf && owner == 0 && mode & 0o1000 != 0;
    let trusted_owner = if leaf {
        owner == uid
    } else {
        owner == uid || owner == 0
    };
    if !trusted_owner || (writable_by_others && !trusted_sticky) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsFd as _;
        let acl = calcifer_macos_acl::read_acl(dir.as_fd())?;
        if acl
            .entries
            .iter()
            .any(|entry| entry.tag != calcifer_macos_acl::TAG_DENY)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn check_directory(dir: &Dir, leaf: bool) -> io::Result<()> {
    check_windows_directory(dir, leaf, false)
}

#[cfg(windows)]
fn check_windows_directory(dir: &Dir, leaf: bool, creating_child: bool) -> io::Result<()> {
    use cap_fs_ext::OsMetadataExt as _;
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::wrappers::{
        ConvertSecurityDescriptorToStringSecurityDescriptor, GetSecurityInfo,
    };

    const REPARSE_POINT: u32 = 0x400;
    if dir.dir_metadata()?.file_attributes() & REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Existing ancestors are pinned against rename while held. Only a
    // creation parent or the final cache directory needs ACL admission.
    if !leaf && !creating_child {
        return Ok(());
    }
    let user = canonical_sddl_sid(&win_custody::current_user_sid_string()?)?;
    let descriptor = GetSecurityInfo(
        dir,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )?;
    let sddl = ConvertSecurityDescriptorToStringSecurityDescriptor(
        &descriptor,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )?;
    check_sddl(&sddl.to_string_lossy(), &user, leaf, creating_child)
}

/// SDDL can shorten a numeric current-user SID (for example, the local
/// Administrator SID becomes `LA`). Compare in the same form as the queried
/// security descriptor, including ACE trustees.
#[cfg(windows)]
fn canonical_sddl_sid(sid: &str) -> io::Result<String> {
    use windows_permissions::constants::SecurityInformation;
    use windows_permissions::wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor;
    use windows_permissions::{LocalBox, SecurityDescriptor};

    let descriptor: LocalBox<SecurityDescriptor> = format!("O:{sid}").parse()?;
    let text = ConvertSecurityDescriptorToStringSecurityDescriptor(
        &descriptor,
        SecurityInformation::Owner,
    )?;
    text.to_string_lossy()
        .strip_prefix("O:")
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(any(test, windows))]
fn check_sddl(sddl: &str, user: &str, leaf: bool, creating_child: bool) -> io::Result<()> {
    let (owner, dacl) = sddl
        .strip_prefix("O:")
        .and_then(|text| text.split_once("D:"))
        .ok_or_else(|| cache_denied("cache directory ACL format is unsupported"))?;
    let trusted_owner = if leaf {
        owner == user
    } else {
        [user, "SY", "BA"].contains(&owner)
    };
    if !trusted_owner {
        return Err(cache_denied("cache directory owner is not trusted"));
    }
    if leaf && !dacl.starts_with('P') {
        return Err(cache_denied("cache directory ACL is not protected"));
    }
    let entries = dacl
        .find('(')
        .ok_or_else(|| cache_denied("cache directory ACL has no usable entries"))?;
    let flags = &dacl[..entries];
    if !flags.chars().all(|c| matches!(c, 'P' | 'A' | 'I' | 'R')) {
        return Err(cache_denied("cache directory ACL flags are unsupported"));
    }
    let mut rest = &dacl[entries..];
    while !rest.is_empty() {
        let content = rest
            .strip_prefix('(')
            .ok_or_else(|| cache_denied("cache directory ACL entry is malformed"))?;
        let (ace, tail) = content
            .split_once(')')
            .ok_or_else(|| cache_denied("cache directory ACL entry is malformed"))?;
        let fields: Vec<_> = ace.split(';').collect();
        if fields.len() != 6 || !["A", "D"].contains(&fields[0]) {
            return Err(cache_denied(
                "cache directory ACL entry type is unsupported",
            ));
        }
        if fields[0] == "A"
            && ![user, "SY", "BA"].contains(&fields[5])
            && !(fields[5] == "CO" && fields[1].contains("IO"))
            && rights_are_dangerous(fields[2], leaf || creating_child)?
        {
            return Err(cache_denied("cache directory ACL grants other writers"));
        }
        rest = tail;
    }
    Ok(())
}

#[cfg(any(test, windows))]
fn cache_denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[cfg(any(test, windows))]
fn rights_are_dangerous(rights: &str, leaf: bool) -> io::Result<bool> {
    let bits = if let Some(hex) = rights.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).map_err(|_| io::ErrorKind::PermissionDenied)?
    } else {
        let mut bits = 0u32;
        let (tokens, remainder) = rights.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        for token in tokens {
            bits |= match token {
                b"FA" => 0x001f_01ff,
                b"FR" => 0x0012_0089,
                b"FW" => 0x0012_0116,
                b"FX" => 0x0012_00a0,
                b"GA" => 0x1000_0000,
                b"GR" => 0x8000_0000,
                b"GW" => 0x4000_0000,
                b"GX" => 0x2000_0000,
                b"SD" => 0x0001_0000,
                b"RC" => 0x0002_0000,
                b"WD" => 0x0004_0000,
                b"WO" => 0x0008_0000,
                b"CC" => 0x0000_0001,
                b"DC" => 0x0000_0002,
                b"LC" => 0x0000_0004,
                b"SW" => 0x0000_0008,
                b"RP" => 0x0000_0010,
                b"WP" => 0x0000_0020,
                b"DT" => 0x0000_0040,
                b"LO" => 0x0000_0080,
                b"CR" => 0x0000_0100,
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            };
        }
        bits
    };
    let forbidden = 0x500d_0040 | if leaf { 0x0000_0116 } else { 0 };
    Ok(bits & forbidden != 0)
}

#[cfg(test)]
mod sddl_tests {
    use super::check_sddl;

    const USER: &str = "S-1-5-21-123";

    #[test]
    fn private_leaf_and_readable_ancestor() {
        assert!(
            check_sddl(
                "O:S-1-5-21-123D:P(A;OICI;FA;;;S-1-5-21-123)",
                USER,
                true,
                false
            )
            .is_ok()
        );
        assert!(check_sddl("O:BAD:AI(A;;FA;;;BA)(A;;FR;;;BU)", USER, false, false).is_ok());
        assert!(check_sddl("O:LAD:P(A;OICI;FA;;;LA)", "LA", true, false).is_ok());
    }

    #[test]
    fn rejects_unprotected_or_writable_directory() {
        assert!(check_sddl("O:S-1-5-21-123D:(A;;FA;;;S-1-5-21-123)", USER, true, false).is_err());
        assert!(check_sddl("O:BAD:AI(A;;FA;;;WD)", USER, false, false).is_err());
        assert!(check_sddl("O:BAD:AI(A;;0x00000040;;;WD)", USER, false, false).is_err());
        assert!(check_sddl("O:S-1-5-21-123D:P(A;;FW;;;BU)", USER, true, false).is_err());
        assert!(check_sddl("O:S-1-5-21-123D:NO_ACCESS_CONTROL", USER, true, false).is_err());
        assert!(check_sddl("O:BAD:AI(A;;0x00000002;;;BU)", USER, false, true).is_err());
        assert!(check_sddl("O:BAD:AI(A;;0x00000100;;;BU)", USER, false, true).is_err());
        assert!(check_sddl("O:BAD:AI(A;;0x00040000;;;BU)", USER, false, true).is_err());
    }

    #[test]
    fn creation_parent_rejects_other_identities_mutating_entries() {
        for right in [0x2, 0x40, 0x100, 0x4_0000, 0x8_0000] {
            let sddl = format!("O:{USER}D:AI(A;;0x{right:08x};;;BU)");
            assert!(check_sddl(&sddl, USER, false, true).is_err(), "{sddl}");
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::fs;

    use super::*;

    #[test]
    fn existing_ancestor_checks_reparse_without_acl_admission() {
        let (root, _) = components(Path::new(".")).unwrap();
        let dir = Dir::open_ambient_dir(root, ambient_authority()).unwrap();
        check_windows_directory(&dir, false, false).unwrap();
    }

    #[test]
    fn private_cache_creates_and_replaces_entries() {
        let mut random = [0u8; 16];
        OsRng.fill(&mut random).unwrap();
        let cache_path =
            std::env::temp_dir().join(format!("browntls-ocsp-cache-{}", encoding::hex(&random)));
        let victim = cache_path.with_extension("victim");
        fs::write(&victim, b"untouched").unwrap();
        let cache = CacheDir::open(&cache_path).unwrap();
        match windows::create_private_directory_pinned(&cache_path) {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::AlreadyExists),
            Ok(None) => assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "the hosted Windows runners must expose CreateDirectory2W"
            ),
            Ok(Some(_)) => panic!("duplicate private directory creation succeeded"),
        }
        assert!(
            fs::remove_dir(&cache_path).is_err(),
            "the live cache handle must block directory removal"
        );
        let name = OsStr::new("entry.ocsp");
        cache.replace(name, b"response").unwrap();
        assert_eq!(cache.read(name, 32).unwrap(), b"response");
        let linked = OsStr::new("linked.ocsp");
        fs::hard_link(&victim, cache_path.join(linked)).unwrap();
        assert!(cache.read(linked, 32).is_none());
        cache.replace(linked, b"replacement").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(cache.read(linked, 32).unwrap(), b"replacement");
        drop(cache);
        fs::remove_dir_all(cache_path).unwrap();
        fs::remove_file(victim).unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn replaces_entries_without_writing_through_links() {
        let mut random = [0u8; 16];
        OsRng.fill(&mut random).unwrap();
        let root =
            std::env::temp_dir().join(format!("browntls-ocsp-cache-{}", encoding::hex(&random)));
        fs::create_dir(&root).unwrap();
        // macOS spells the temporary root through `/var`, a system symlink.
        let root = fs::canonicalize(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let cache_path = root.join("cache");
        let cache = CacheDir::open(&cache_path).unwrap();
        assert_eq!(
            fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let victim = root.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let name = OsStr::new("entry.ocsp");
        symlink(&victim, cache_path.join(name)).unwrap();
        assert!(cache.read(name, 32).is_none());
        cache.replace(name, b"signed response").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(cache.read(name, 32).unwrap(), b"signed response");
        assert!(!cache_path.join(name).is_symlink());

        let hardlink = OsStr::new("linked.ocsp");
        fs::hard_link(&victim, cache_path.join(hardlink)).unwrap();
        assert!(cache.read(hardlink, 32).is_none());
        cache.replace(hardlink, b"replacement").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(cache.read(hardlink, 32).unwrap(), b"replacement");

        fs::write(cache_path.join("large.ocsp"), [0u8; 33]).unwrap();
        assert!(cache.read(OsStr::new("large.ocsp"), 32).is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_a_shared_or_linked_cache_directory() {
        let mut random = [0u8; 16];
        OsRng.fill(&mut random).unwrap();
        let root =
            std::env::temp_dir().join(format!("browntls-ocsp-cache-{}", encoding::hex(&random)));
        fs::create_dir(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let shared = root.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let shared_error = CacheDir::open(&shared).err().unwrap();
        assert!(
            shared_error
                .to_string()
                .starts_with(&format!("{}:", shared.display())),
            "{shared_error}"
        );
        let alias = root.join("alias");
        symlink(&shared, &alias).unwrap();
        let alias_error = CacheDir::open(&alias).err().unwrap();
        assert!(
            alias_error
                .to_string()
                .starts_with(&format!("{}:", alias.display())),
            "{alias_error}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    use super::*;

    /// Change a directory's extended ACL with the system `chmod`, so that the
    /// entries under test come from the operating system, not from this crate.
    fn chmod_acl(args: &[&str], path: &Path) {
        let status = Command::new("/bin/chmod")
            .args(args)
            .arg(path)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "chmod {args:?} {}: {status}",
            path.display()
        );
    }

    fn acl_tags(path: &Path) -> Vec<u32> {
        let dir = fs::File::open(path).unwrap();
        let acl = calcifer_macos_acl::read_acl(dir.as_fd()).unwrap();
        acl.entries.iter().map(|entry| entry.tag).collect()
    }

    fn private_root() -> PathBuf {
        let mut random = [0u8; 16];
        OsRng.fill(&mut random).unwrap();
        let root =
            std::env::temp_dir().join(format!("browntls-ocsp-acl-{}", encoding::hex(&random)));
        fs::create_dir(&root).unwrap();
        // macOS spells the temporary root through `/var`, a system symlink.
        let root = fs::canonicalize(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(acl_tags(&root).is_empty(), "{} has an ACL", root.display());
        root
    }

    fn assert_refused(path: &Path, refused: &Path) {
        let error = CacheDir::open(path).err().unwrap();
        assert!(
            error
                .to_string()
                .starts_with(&format!("{}:", refused.display())),
            "{error}"
        );
    }

    #[test]
    fn refuses_a_cache_directory_with_an_allow_acl_entry() {
        let root = private_root();
        let cache_path = root.join("cache");
        drop(CacheDir::open(&cache_path).unwrap());

        // Deny entries only take rights away, so they stay admitted.
        chmod_acl(&["+a", "group:everyone deny delete"], &cache_path);
        assert_eq!(acl_tags(&cache_path), [calcifer_macos_acl::TAG_DENY]);
        drop(CacheDir::open(&cache_path).unwrap());

        // Mode 0700 alone would pass: only the allow entry grants others
        // the right to add and remove cache entries.
        chmod_acl(
            &["+a", "group:everyone allow add_file,delete_child"],
            &cache_path,
        );
        assert!(acl_tags(&cache_path).contains(&calcifer_macos_acl::TAG_ALLOW));
        assert_eq!(
            fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_refused(&cache_path, &cache_path);

        // A read-only allow entry is refused too: any non-deny entry is.
        chmod_acl(&["-N"], &cache_path);
        chmod_acl(&["+a", "group:everyone allow list"], &cache_path);
        assert_refused(&cache_path, &cache_path);

        chmod_acl(&["-N"], &cache_path);
        assert!(acl_tags(&cache_path).is_empty());
        drop(CacheDir::open(&cache_path).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_an_ancestor_with_an_allow_acl_entry_before_creating() {
        let root = private_root();
        let shared = root.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
        chmod_acl(
            &["+a", "group:everyone allow add_subdirectory,delete_child"],
            &shared,
        );
        assert!(acl_tags(&shared).contains(&calcifer_macos_acl::TAG_ALLOW));

        let cache_path = shared.join("cache");
        assert_refused(&cache_path, &shared);
        assert!(
            !cache_path.exists(),
            "a refused ancestor must not get a cache directory"
        );

        chmod_acl(&["-N"], &shared);
        drop(CacheDir::open(&cache_path).unwrap());
        fs::remove_dir_all(root).unwrap();
    }
}
