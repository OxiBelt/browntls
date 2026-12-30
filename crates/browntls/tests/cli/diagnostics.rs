//! Processing errors retain their status and print one escaped line.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Output};

use common::TempDir;

fn failure(out: Output, expected_path: &str) {
    assert_eq!(out.status.code(), Some(2), "{:?}", out.stderr);
    assert!(out.stdout.is_empty(), "{:?}", out.stdout);
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.starts_with("browntls: "), "{error:?}");
    assert!(error.contains(expected_path), "{error:?}");
    let line = error.strip_suffix('\n').expect("trailing newline");
    assert!(!line.chars().any(char::is_control), "{error:?}");
}

#[test]
fn missing_input_diagnostics_escape_controls_and_preserve_readable_text() {
    let tmp = TempDir::new("diagnostic-input");
    let cases = [
        ("ordinary-é-한글", "ordinary-é-한글"),
        (r"literal-\u{1b}", r"literal-\u{1b}"),
        (
            "line\nreturn\r\t\x1b[2J",
            r"line\u{a}return\u{d}\u{9}\u{1b}[2J",
        ),
        ("del\x7fc1\u{85}\u{9b}", r"del\u{7f}c1\u{85}\u{9b}"),
        (
            "bidi-\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}",
            r"bidi-\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}",
        ),
        ("lines-\u{2028}\u{2029}", r"lines-\u{2028}\u{2029}"),
    ];
    for (name, escaped) in cases {
        failure(
            Command::new(env!("CARGO_BIN_EXE_browntls"))
                .args(["digest", "--", name])
                .current_dir(tmp.dir())
                .output()
                .unwrap(),
            escaped,
        );
    }
}

#[cfg(unix)]
#[test]
fn dangling_link_diagnostic_escapes_the_directory_entry() {
    let tmp = TempDir::new("diagnostic-link");
    let name = "link-\x1b[2J\x1b[H\nline";
    std::os::unix::fs::symlink("absent", tmp.path(name)).unwrap();
    failure(
        Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(["digest", "--", name])
            .current_dir(tmp.dir())
            .output()
            .unwrap(),
        r"link-\u{1b}[2J\u{1b}[H\u{a}line",
    );
}

#[cfg(unix)]
#[test]
fn read_failure_after_open_escapes_the_path() {
    let tmp = TempDir::new("diagnostic-read");
    let name = "directory-\n\u{202e}";
    std::fs::create_dir(tmp.path(name)).unwrap();
    failure(
        Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(["digest", "--", name])
            .current_dir(tmp.dir())
            .output()
            .unwrap(),
        r"directory-\u{a}\u{202e}",
    );
}

#[cfg(unix)]
#[test]
fn output_failure_escapes_the_path_and_preserves_existing_file() {
    let tmp = TempDir::new("diagnostic-output");
    let name = "existing-\n\u{202e}";
    std::fs::write(tmp.path(name), b"keep this content").unwrap();
    failure(
        Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(["rand", "0", "-o", name])
            .current_dir(tmp.dir())
            .output()
            .unwrap(),
        r"existing-\u{a}\u{202e}",
    );
    assert_eq!(std::fs::read(tmp.path(name)).unwrap(), b"keep this content");
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_utf8_filename_does_not_hide_following_controls() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    let tmp = TempDir::new("diagnostic-bytes");
    let name = OsString::from_vec(b"invalid-\xff\x1b".to_vec());
    failure(
        Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(["digest", "--"])
            .arg(name)
            .current_dir(tmp.dir())
            .output()
            .unwrap(),
        "invalid-\u{fffd}\\u{1b}",
    );
}
