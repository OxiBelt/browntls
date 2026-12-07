//! Helpers shared by the command-line tests: a per-test temporary
//! directory and a runner for the `browntls` binary.

#![allow(dead_code, unreachable_pub)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod tls;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

/// A temporary directory removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new, empty directory under the system temporary directory, private
    /// to the user on Unix whatever the umask (`--keylog` refuses a
    /// directory others may write to).
    pub fn new(name: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("browntls-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        }
        Self(dir)
    }

    /// The path of `name` in the directory.
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `browntls` with the whitespace-separated arguments of `line` in
/// `dir`, feeding `stdin`.
pub fn run_in(dir: &Path, line: &str, stdin: &[u8]) -> Output {
    use std::io::Write as _;
    let args: Vec<&str> = line.split_whitespace().collect();
    let mut child = Command::new(env!("CARGO_BIN_EXE_browntls"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn browntls: {e}"));
    let mut input = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
    input
        .write_all(stdin)
        .unwrap_or_else(|e| panic!("write stdin: {e}"));
    drop(input);
    child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait for browntls: {e}"))
}

/// Runs `browntls` and requires success; returns standard output.
pub fn ok(dir: &Path, line: &str) -> Vec<u8> {
    ok_with_stdin(dir, line, b"")
}

/// As [`ok`], feeding `stdin`.
pub fn ok_with_stdin(dir: &Path, line: &str, stdin: &[u8]) -> Vec<u8> {
    let out = run_in(dir, line, stdin);
    assert!(
        out.status.success(),
        "browntls {line} failed with {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Runs `browntls`, requires exit status `code`, and returns standard
/// error.
pub fn fails(dir: &Path, line: &str, code: i32) -> String {
    let out = run_in(dir, line, b"");
    assert_eq!(
        out.status.code(),
        Some(code),
        "browntls {line}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Standard output as text.
pub fn text(out: Vec<u8>) -> String {
    String::from_utf8(out).unwrap_or_else(|e| panic!("output is not UTF-8: {e}"))
}
