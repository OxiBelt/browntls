//! File publication through the real command-line entry points.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_browntls");
const OLD: &[u8] = b"existing disposable non-secret marker";
const KINDS: [&str; 3] = ["key", "ech", "rand"];

fn arguments(kind: &str, force: bool) -> Vec<&str> {
    let mut args = match kind {
        "key" => vec!["key", "generate", "-a", "ed25519", "--public-out", "public"],
        "ech" => vec![
            "ech",
            "generate",
            "--public-name",
            "public.example",
            "--config-id",
            "7",
            "--public-out",
            "public",
        ],
        "rand" => vec!["rand", "64", "-e", "binary"],
        _ => panic!("unknown test caller"),
    };
    args.extend(["-o", "secret"]);
    if force {
        args.push("--force");
    }
    args
}

fn invoke(dir: &Path, args: &[&str]) -> Output {
    Command::new(CLI)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn status(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn names(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

fn seed(dir: &Path) {
    fs::write(dir.join("secret"), OLD).unwrap();
    fs::write(dir.join("public"), OLD).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir.join("secret"), fs::Permissions::from_mode(0o644)).unwrap();
    }
}

fn assert_complete(dir: &Path, kind: &str) {
    let secret = fs::read(dir.join("secret")).unwrap();
    // Do not put generated secret contents in assertion diagnostics.
    assert!(!secret.is_empty() && secret != OLD);
    if kind == "rand" {
        assert_eq!(secret.len(), 64);
    } else {
        status(&invoke(dir, &[kind, "inspect", "secret"]), 0);
        assert!(fs::read(dir.join("public")).unwrap() != OLD);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(dir.join("secret"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o177, 0);
    }
}

#[test]
fn callers_create_replace_and_refuse_overwrite() {
    for kind in KINDS {
        for force in [false, true] {
            let tmp = TempDir::new("output-create");
            status(&invoke(tmp.dir(), &arguments(kind, force)), 0);
            assert_complete(tmp.dir(), kind);
            let before = fs::read(tmp.path("secret")).unwrap();
            let entries = names(tmp.dir());
            let refused = invoke(tmp.dir(), &arguments(kind, false));
            status(&refused, 2);
            assert!(String::from_utf8_lossy(&refused.stderr).contains("already exists"));
            assert!(fs::read(tmp.path("secret")).unwrap() == before);
            assert_eq!(names(tmp.dir()), entries);
            status(&invoke(tmp.dir(), &arguments(kind, true)), 0);
            assert_complete(tmp.dir(), kind);
            assert_eq!(names(tmp.dir()), entries);
        }
    }
}

#[test]
fn replacement_in_unicode_parent_keeps_restrictive_permissions() {
    let tmp = TempDir::new("output-path");
    let directory = tmp.path("a directory with spaces-é");
    fs::create_dir(&directory).unwrap();
    seed(&directory);
    let entries = names(&directory);
    status(&invoke(&directory, &arguments("key", true)), 0);
    assert_complete(&directory, "key");
    assert_eq!(names(&directory), entries);
}

#[test]
fn public_output_error_does_not_undo_installed_secret() {
    for kind in ["key", "ech"] {
        let tmp = TempDir::new("output-public-error");
        fs::write(tmp.path("secret"), OLD).unwrap();
        fs::create_dir(tmp.path("public")).unwrap();
        status(&invoke(tmp.dir(), &arguments(kind, true)), 2);
        assert!(fs::read(tmp.path("secret")).unwrap() != OLD);
        status(&invoke(tmp.dir(), &[kind, "inspect", "secret"]), 0);
        assert!(tmp.path("public").is_dir());
        assert_eq!(names(tmp.dir()), ["public", "secret"]);
    }
}

#[test]
fn directory_destination_is_preserved() {
    let tmp = TempDir::new("output-directory");
    fs::create_dir(tmp.path("secret")).unwrap();
    fs::write(tmp.path("secret/marker"), OLD).unwrap();
    status(&invoke(tmp.dir(), &arguments("rand", true)), 2);
    assert_eq!(fs::read(tmp.path("secret/marker")).unwrap(), OLD);
    assert_eq!(names(tmp.dir()), ["secret"]);
}

#[test]
fn hard_link_replacement_preserves_other_links() {
    let tmp = TempDir::new("output-hard-link");
    fs::write(tmp.path("referent"), OLD).unwrap();
    fs::hard_link(tmp.path("referent"), tmp.path("secret")).unwrap();
    status(&invoke(tmp.dir(), &arguments("rand", true)), 0);
    assert_complete(tmp.dir(), "rand");
    assert_eq!(fs::read(tmp.path("referent")).unwrap(), OLD);
    assert_eq!(names(tmp.dir()), ["referent", "secret"]);
}

#[cfg(any(unix, windows))]
#[test]
fn file_symlink_replacement_preserves_referent() {
    for dangling in [false, true] {
        let tmp = TempDir::new("output-symlink");
        if !dangling {
            fs::write(tmp.path("referent"), OLD).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path("referent"), tmp.path("secret")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(tmp.path("referent"), tmp.path("secret")).unwrap();
        status(&invoke(tmp.dir(), &arguments("rand", false)), 2);
        assert!(
            fs::symlink_metadata(tmp.path("secret"))
                .unwrap()
                .is_symlink()
        );
        status(&invoke(tmp.dir(), &arguments("rand", true)), 0);
        assert_complete(tmp.dir(), "rand");
        assert!(
            !fs::symlink_metadata(tmp.path("secret"))
                .unwrap()
                .is_symlink()
        );
        if dangling {
            assert!(!tmp.path("referent").exists());
        } else {
            assert_eq!(fs::read(tmp.path("referent")).unwrap(), OLD);
        }
    }
}

#[cfg(windows)]
#[test]
fn locked_windows_destination_is_preserved() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let tmp = TempDir::new("output-locked");
    seed(tmp.dir());
    let before = names(tmp.dir());
    let _guard = fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ, without FILE_SHARE_DELETE.
        .open(tmp.path("secret"))
        .unwrap();
    status(&invoke(tmp.dir(), &arguments("rand", true)), 2);
    assert!(fs::read(tmp.path("secret")).unwrap() == OLD);
    assert_eq!(names(tmp.dir()), before);
}

#[cfg(windows)]
#[test]
fn windows_directory_links_preserve_target_on_success_or_refusal() {
    for junction in [false, true] {
        let tmp = TempDir::new("output-directory-link");
        fs::create_dir(tmp.path("referent")).unwrap();
        fs::write(tmp.path("referent/marker"), OLD).unwrap();
        if junction {
            let output = Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(tmp.path("secret"))
                .arg(tmp.path("referent"))
                .output()
                .unwrap();
            status(&output, 0);
        } else {
            std::os::windows::fs::symlink_dir(tmp.path("referent"), tmp.path("secret")).unwrap();
        }
        let before = fs::read_link(tmp.path("secret")).unwrap();
        let output = invoke(tmp.dir(), &arguments("rand", true));
        if output.status.success() {
            assert_complete(tmp.dir(), "rand");
        } else {
            status(&output, 2);
            assert_eq!(fs::read_link(tmp.path("secret")).unwrap(), before);
        }
        assert_eq!(fs::read(tmp.path("referent/marker")).unwrap(), OLD);
        assert_eq!(names(tmp.dir()), ["referent", "secret"]);
    }
}

#[test]
fn simultaneous_forced_writers_publish_one_complete_key() {
    let tmp = TempDir::new("output-concurrent");
    let children: Vec<_> = (0..8)
        .map(|i| {
            Command::new(CLI)
                .args([
                    "key", "generate", "-a", "ed25519", "--force", "-o", "secret",
                ])
                .arg("--public-out")
                .arg(format!("public-{i}"))
                .current_dir(tmp.dir())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        status(&child.wait_with_output().unwrap(), 0);
    }
    let public = invoke(tmp.dir(), &["key", "public", "secret"]);
    status(&public, 0);
    assert!((0..8).any(|i| fs::read(tmp.path(&format!("public-{i}"))).unwrap() == public.stdout));
    assert_eq!(names(tmp.dir()).len(), 9);
}

#[cfg(unix)]
#[test]
fn restrictive_umask_is_preserved() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = TempDir::new("output-umask");
    let output = Command::new("/bin/sh")
        .args(["-c", "umask 277; exec \"$@\"", "browntls-umask", CLI])
        .args(arguments("rand", true))
        .current_dir(tmp.dir())
        .output()
        .unwrap();
    status(&output, 0);
    assert_eq!(
        fs::metadata(tmp.path("secret"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    assert_eq!(fs::read(tmp.path("secret")).unwrap().len(), 64);
}

#[cfg(unix)]
#[test]
fn real_write_failures_preserve_every_callers_destination() {
    for kind in KINDS {
        for (limit, force) in [(0, true), (8, true), (0, false)] {
            let tmp = TempDir::new("output-limit");
            seed(tmp.dir());
            let before = names(tmp.dir());
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "rlimit_child", "--ignored", "--nocapture"])
                .env("BROWNTLS_OUTPUT_LIMIT", limit.to_string())
                .env("BROWNTLS_OUTPUT_KIND", kind)
                .env("BROWNTLS_OUTPUT_FORCE", if force { "yes" } else { "no" })
                .current_dir(tmp.dir())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            status(&output, 2);
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(diagnostic.contains(if force {
                "File too large"
            } else {
                "already exists"
            }));
            assert!(fs::read(tmp.path("secret")).unwrap() == OLD);
            assert!(fs::read(tmp.path("public")).unwrap() == OLD);
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(tmp.path("secret"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
            assert_eq!(names(tmp.dir()), before);
        }
    }
}

/// This test executable becomes the CLI; limits and signal disposition
/// never change in the parallel parent test runner.
#[cfg(unix)]
#[test]
#[ignore = "subprocess helper for isolated file-size limits"]
fn rlimit_child() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    use std::os::unix::process::CommandExt as _;
    let limit = std::env::var("BROWNTLS_OUTPUT_LIMIT")
        .unwrap()
        .parse()
        .unwrap();
    let kind = std::env::var("BROWNTLS_OUTPUT_KIND").unwrap();
    let force = std::env::var("BROWNTLS_OUTPUT_FORCE").unwrap() == "yes";
    let inherited = getrlimit(Resource::Fsize);
    setrlimit(
        Resource::Fsize,
        Rlimit {
            current: Some(limit),
            maximum: inherited.maximum,
        },
    )
    .unwrap();
    let error = Command::new("/bin/sh")
        .args(["-c", "trap '' XFSZ; exec \"$@\"", "browntls-limit", CLI])
        .args(arguments(&kind, force))
        .exec();
    panic!("cannot execute limit helper: {error}");
}
