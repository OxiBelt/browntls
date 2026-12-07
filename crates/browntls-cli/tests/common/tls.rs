//! The certificates and the `browntls serve` child shared by the TLS
//! tests.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::ok;

/// Writes the standard output of `line` to `name` in `dir`.
pub fn ok_to(dir: &Path, name: &str, line: &str) {
    std::fs::write(dir.join(name), ok(dir, line)).unwrap();
}

/// A root, a server certificate for localhost and 127.0.0.1, a client
/// certificate, and an unrelated root.
pub fn pki(dir: &Path) {
    ok(dir, "key generate -a ed25519 -o root.key");
    ok(dir, "key generate -o server.key");
    ok(dir, "key generate -a ed25519 -o client.key");
    ok(dir, "key generate -o other.key");
    ok_to(
        dir,
        "root.pem",
        "cert self-signed -k root.key -s CN=Root --ca",
    );
    ok_to(
        dir,
        "other.pem",
        "cert self-signed -k other.key -s CN=Other --ca",
    );
    ok(
        dir,
        "csr create -k server.key -s CN=localhost --san localhost,127.0.0.1 -o server.csr",
    );
    ok_to(
        dir,
        "server.pem",
        "cert issue --csr server.csr --ca-cert root.pem --ca-key root.key",
    );
    ok(dir, "csr create -k client.key -s CN=client -o client.csr");
    ok_to(
        dir,
        "client.pem",
        "cert issue --csr client.csr --ca-cert root.pem --ca-key root.key --ext-key-usage client",
    );
}

/// A `browntls serve --once` child and the address it listens on.
pub struct Server {
    /// The child, until a method that waits for it takes it (and killed
    /// on drop otherwise, so that a failed test leaves no server behind).
    child: Option<Child>,
    pub addr: String,
    log: Option<std::thread::JoinHandle<String>>,
}

impl Server {
    /// Starts `browntls serve --listen 127.0.0.1:0 --once` with `extra`.
    pub fn start(dir: &Path, extra: &str) -> Self {
        Self::start_with_stdin(dir, extra, b"")
    }

    /// As [`Server::start`], with `stdin` as the server's standard input
    /// (then closed).
    pub fn start_with_stdin(dir: &Path, extra: &str, stdin: &[u8]) -> Self {
        let mut server = Self::start_holding_stdin(dir, extra);
        let mut input = server.child.as_mut().unwrap().stdin.take().unwrap();
        input.write_all(stdin).unwrap();
        server
    }

    /// As [`Server::start`], with the server's standard input held open
    /// until [`Server::finish_with_output`] closes it.
    pub fn start_holding_stdin(dir: &Path, extra: &str) -> Self {
        Self::spawn(
            dir,
            &format!("--once --cert server.pem --key server.key {extra}"),
        )
    }

    /// `browntls serve --listen 127.0.0.1:0` with `args` and nothing else
    /// (no `--once` unless given; stop it with [`Server::stop`]).
    pub fn spawn(dir: &Path, args: &str) -> Self {
        let line = format!("serve --listen 127.0.0.1:0 {args}");
        let mut child = Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(line.split_whitespace())
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        // Warnings may come first; they are kept in the log.
        let mut before = String::new();
        let addr = loop {
            let mut line = String::new();
            stderr.read_line(&mut line).unwrap();
            // "listening on ADDRESS", perhaps followed by a note.
            if let Some(rest) = line.trim().strip_prefix("listening on ") {
                break rest.split_whitespace().next().unwrap().to_owned();
            }
            assert!(
                line.starts_with("warning: "),
                "unexpected line {line:?} before the address"
            );
            before.push_str(&line);
        };
        let log = std::thread::spawn(move || {
            let mut rest = before;
            let _ = stderr.read_to_string(&mut rest);
            rest
        });
        Self {
            child: Some(child),
            addr,
            log: Some(log),
        }
    }

    /// Waits for the server; returns its exit status and log.
    pub fn finish(self) -> (Option<i32>, String) {
        let (code, _, log) = self.finish_with_output();
        (code, log)
    }

    /// Closes the server's standard input if still open, waits for the
    /// server and returns its exit status, standard output and log.
    pub fn finish_with_output(mut self) -> (Option<i32>, Vec<u8>, String) {
        let out = self.child.take().unwrap().wait_with_output().unwrap();
        let log = self.log.take().unwrap().join().unwrap();
        (out.status.code(), out.stdout, log)
    }

    /// Kills the server and returns its log.
    pub fn stop(mut self) -> String {
        let mut child = self.child.take().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        self.log.take().unwrap().join().unwrap()
    }

    /// Waits up to `limit` for the server to exit by itself; kills it and
    /// returns `None` if it does not.
    pub fn wait_at_most(mut self, limit: std::time::Duration) -> Option<i32> {
        let child = self.child.as_mut().unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < limit {
            if let Some(status) = child.try_wait().unwrap() {
                return status.code();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        None
    }

    /// Waits for the server and returns its exit status.
    pub fn wait(self) -> Option<i32> {
        self.finish().0
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The value of `"name":"…"` in a JSON report.
pub fn json_str<'a>(report: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\":\"");
    let start = report
        .find(&key)
        .unwrap_or_else(|| panic!("no {name} in {report}"))
        + key.len();
    let len = report[start..].find('"').unwrap();
    &report[start..start + len]
}
