//! Deterministic publication failures with disposable, non-secret data.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::{Cell, RefCell};
use std::ffi::OsString;

use super::*;

const OLD: &[u8] = b"the existing non-secret marker";
const NEW: &[u8] = b"the complete replacement marker, longer than eight bytes";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        for _ in 0..16 {
            let mut random = [0; 16];
            OsRng.fill(&mut random).unwrap();
            let path = std::env::temp_dir()
                .join(format!("browntls-secret-test-{}", encoding::hex(&random)));
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create test directory: {error}"),
            }
        }
        panic!("test directory collisions exhausted");
    }

    fn target(&self) -> PathBuf {
        self.0.join("output marker")
    }

    fn existing(&self) -> PathBuf {
        let target = self.target();
        fs::write(&target, OLD).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        }
        target
    }

    fn names(&self) -> Vec<OsString> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    None,
    Random,
    Create,
    Write(usize),
    SyncFile,
    Rename,
    #[cfg(unix)]
    OpenParent,
    #[cfg(unix)]
    SyncParent,
}

struct TestOps {
    failure: Failure,
    cleanup_fails: bool,
    repeated_name: bool,
    random_calls: Cell<usize>,
    events: RefCell<Vec<&'static str>>,
    create_paths: RefCell<Vec<PathBuf>>,
}

impl TestOps {
    fn new(failure: Failure) -> Self {
        Self {
            failure,
            cleanup_fails: false,
            repeated_name: false,
            random_calls: Cell::new(0),
            events: RefCell::new(Vec::new()),
            create_paths: RefCell::new(Vec::new()),
        }
    }

    fn event(&self, event: &'static str, failure: Failure) -> io::Result<()> {
        self.events.borrow_mut().push(event);
        if self.failure == failure {
            Err(io::Error::other(format!("injected {event} failure")))
        } else {
            Ok(())
        }
    }
}

impl Operations for TestOps {
    fn random(&self) -> Result<[u8; 16]> {
        self.event("random", Failure::Random)?;
        let count = self.random_calls.get();
        self.random_calls.set(count + 1);
        Ok([if self.repeated_name { 0 } else { count as u8 }; 16])
    }

    fn create(&self, path: &Path) -> io::Result<File> {
        self.create_paths.borrow_mut().push(path.to_path_buf());
        self.event("create", Failure::Create)?;
        let file = Filesystem.create(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(file.metadata()?.permissions().mode() & 0o177, 0);
        }
        Ok(file)
    }

    fn write(&self, file: &mut File, data: &[u8]) -> io::Result<()> {
        self.events.borrow_mut().push("write");
        if let Failure::Write(length) = self.failure {
            file.write_all(&data[..length])?;
            return Err(io::Error::other("injected write failure"));
        }
        Filesystem.write(file, data)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        self.event("sync_file", Failure::SyncFile)?;
        Filesystem.sync_file(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.event("rename", Failure::Rename)?;
        Filesystem.rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.events.borrow_mut().push("remove");
        if self.cleanup_fails {
            return Err(io::Error::other("cleanup\nfailed\u{1b}"));
        }
        Filesystem.remove(path)
    }

    #[cfg(unix)]
    fn open_parent(&self, path: &Path) -> io::Result<File> {
        self.event("open_parent", Failure::OpenParent)?;
        Filesystem.open_parent(path)
    }

    #[cfg(unix)]
    fn sync_parent(&self, directory: &File) -> io::Result<()> {
        self.event("sync_parent", Failure::SyncParent)?;
        Filesystem.sync_parent(directory)
    }
}

fn temporary_name(byte: u8) -> String {
    format!(".browntls-secret-{}.tmp", encoding::hex(&[byte; 16]))
}

fn assert_old(target: &Path) {
    assert_eq!(fs::read(target).unwrap(), OLD);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}

#[test]
fn preparation_failures_preserve_bytes_permissions_and_clean_up() {
    let failures = [
        Failure::Random,
        Failure::Create,
        Failure::Write(0),
        Failure::Write(8),
        Failure::SyncFile,
        Failure::Rename,
        #[cfg(unix)]
        Failure::OpenParent,
    ];
    for (failure, exists) in failures
        .into_iter()
        .flat_map(|failure| [false, true].map(|exists| (failure, exists)))
    {
        let dir = TempDir::new();
        let target = if exists { dir.existing() } else { dir.target() };
        let before = dir.names();
        let operations = TestOps::new(failure);
        let error = replace_with(&target, NEW, &operations).unwrap_err();
        assert_eq!(error.status(), 2, "{failure:?}");
        assert!(error.to_string().contains("injected"), "{error}");
        if exists {
            assert_old(&target);
        } else {
            assert!(!target.exists());
        }
        assert_eq!(dir.names(), before, "{failure:?}");
        let events = operations.events.borrow();
        assert!(!events.contains(&"sync_parent"));
        if matches!(
            failure,
            Failure::Write(_) | Failure::SyncFile | Failure::Rename
        ) {
            assert_eq!(events.last(), Some(&"remove"));
            assert_eq!(events.iter().filter(|event| **event == "remove").count(), 1);
        } else {
            assert!(!events.contains(&"remove"));
        }
        if failure != Failure::Rename {
            assert!(!events.contains(&"rename"));
        }
    }
}

#[test]
fn success_and_absent_target_publish_complete_data_in_order() {
    for exists in [false, true] {
        let dir = TempDir::new();
        let target = if exists { dir.existing() } else { dir.target() };
        #[cfg(unix)]
        let expected_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            let reference = dir.0.join("permission control");
            let file = Filesystem.create(&reference).unwrap();
            let mode = file.metadata().unwrap().permissions().mode() & 0o777;
            drop(file);
            fs::remove_file(reference).unwrap();
            mode
        };
        let operations = TestOps::new(Failure::None);
        replace_with(&target, NEW, &operations).unwrap();
        assert_eq!(fs::read(&target).unwrap(), NEW);
        assert_eq!(
            dir.names(),
            vec![target.file_name().unwrap().to_os_string()]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                expected_mode
            );
        }
        let expected = vec![
            #[cfg(unix)]
            "open_parent",
            "random",
            "create",
            "write",
            "sync_file",
            "rename",
            #[cfg(unix)]
            "sync_parent",
        ];
        assert_eq!(*operations.events.borrow(), expected);
    }
}

#[test]
fn collision_retry_preserves_the_unowned_entry() {
    let dir = TempDir::new();
    let target = dir.existing();
    let collision = dir.0.join(temporary_name(0));
    fs::write(&collision, b"unrelated collision marker").unwrap();
    let before = dir.names();
    let operations = TestOps::new(Failure::None);
    replace_with(&target, NEW, &operations).unwrap();
    assert_eq!(operations.random_calls.get(), 2);
    assert_eq!(fs::read(collision).unwrap(), b"unrelated collision marker");
    assert_eq!(fs::read(target).unwrap(), NEW);
    assert_eq!(dir.names(), before);
    assert!(!operations.events.borrow().contains(&"remove"));
}

#[test]
fn exhausted_collisions_preserve_both_entries() {
    let dir = TempDir::new();
    let target = dir.existing();
    let collision = dir.0.join(temporary_name(0));
    fs::write(&collision, b"unrelated collision marker").unwrap();
    let before = dir.names();
    let mut operations = TestOps::new(Failure::None);
    operations.repeated_name = true;
    let error = replace_with(&target, NEW, &operations).unwrap_err();
    assert_eq!(error.status(), 2);
    assert!(error.to_string().contains("16 attempts"), "{error}");
    assert_eq!(operations.random_calls.get(), CREATE_ATTEMPTS);
    assert_old(&target);
    assert_eq!(fs::read(collision).unwrap(), b"unrelated collision marker");
    assert_eq!(dir.names(), before);
    assert!(!operations.events.borrow().contains(&"remove"));
}

#[test]
fn native_rename_failure_preserves_an_existing_directory() {
    let dir = TempDir::new();
    let target = dir.target();
    fs::create_dir(&target).unwrap();
    let child = target.join("unrelated marker");
    fs::write(&child, OLD).unwrap();
    let before = dir.names();
    let operations = TestOps::new(Failure::None);
    let error = replace_with(&target, NEW, &operations).unwrap_err();
    assert_eq!(error.status(), 2);
    assert!(error.to_string().contains("replace secret file"), "{error}");
    assert_eq!(fs::read(child).unwrap(), OLD);
    assert_eq!(dir.names(), before);
    let events = operations.events.borrow();
    assert!(events.ends_with(&["rename", "remove"]));
}

#[test]
fn target_name_and_windows_aliases_are_never_created_as_temporaries() {
    for target_name in [
        temporary_name(0),
        temporary_name(0).to_ascii_uppercase(),
        format!("{} .", temporary_name(0)),
    ] {
        let dir = TempDir::new();
        let target = dir.0.join(target_name);
        let operations = TestOps::new(Failure::None);
        let (mut pending, file) = create_pending(&dir.0, &target, &operations).unwrap();
        assert_eq!(operations.random_calls.get(), 2);
        assert_eq!(
            *operations.create_paths.borrow(),
            vec![dir.0.join(temporary_name(1))]
        );
        drop(file);
        let _ = pending.cleanup(Error::new("test finished"));
        assert!(dir.names().is_empty());
    }
}

#[test]
fn cleanup_failure_retains_primary_error_and_escapes_path_and_cause() {
    for (failure, stage, leftover) in [
        (Failure::Write(8), "write", &NEW[..8]),
        (Failure::SyncFile, "sync_file", NEW),
        (Failure::Rename, "rename", NEW),
    ] {
        let dir = TempDir::new();
        let parent = dir.0.join("escaped\u{202e}");
        fs::create_dir(&parent).unwrap();
        let target = parent.join("output");
        fs::write(&target, OLD).unwrap();
        let mut operations = TestOps::new(failure);
        operations.cleanup_fails = true;
        let error = replace_with(&target, NEW, &operations).unwrap_err();
        assert_eq!(error.status(), 2);
        let text = error.to_string();
        assert!(
            text.contains(&format!("injected {stage} failure")),
            "{text}"
        );
        assert!(text.contains("could not be removed"), "{text}");
        assert!(text.contains(&temporary_name(0)), "{text}");
        assert!(text.contains(r"escaped\u{202e}"), "{text}");
        assert!(text.contains(r"cleanup\u{a}failed\u{1b}"), "{text}");
        assert!(!text.contains(['\n', '\u{1b}', '\u{202e}']));
        assert_eq!(fs::read(target).unwrap(), OLD);
        assert_eq!(fs::read(parent.join(temporary_name(0))).unwrap(), leftover);
        assert_eq!(
            operations
                .events
                .borrow()
                .iter()
                .filter(|event| **event == "remove")
                .count(),
            1
        );
    }
}

#[cfg(unix)]
#[test]
fn directory_sync_failure_reports_installed_output_without_cleanup() {
    let dir = TempDir::new();
    let target = dir.existing();
    let before = dir.names();
    let operations = TestOps::new(Failure::SyncParent);
    let error = replace_with(&target, NEW, &operations).unwrap_err();
    assert_eq!(error.status(), 2);
    assert!(
        error
            .to_string()
            .contains("replacement installed; durability uncertain")
    );
    assert_eq!(fs::read(target).unwrap(), NEW);
    assert_eq!(dir.names(), before);
    let events = operations.events.borrow();
    assert_eq!(events.last(), Some(&"sync_parent"));
    assert!(!events.contains(&"remove"));
}
