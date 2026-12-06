//! The session options of `connect` and `serve`: the key log, keying
//! material exporters and KeyUpdate.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::tls::{Server, pki};
use common::{TempDir, fails, ok, run_in, text};

/// The value of `"name":"…"` in a JSON report.
fn json_str<'a>(report: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\":\"");
    let start = report
        .find(&key)
        .unwrap_or_else(|| panic!("no {name} in {report}"))
        + key.len();
    let len = report[start..].find('"').unwrap();
    &report[start..start + len]
}

/// The hexadecimal after `export ` in a server log.
fn logged_export(log: &str) -> &str {
    let start = log
        .find(" export ")
        .unwrap_or_else(|| panic!("no export in {log}"))
        + " export ".len();
    log[start..].split_whitespace().next().unwrap()
}

#[test]
fn both_sides_export_the_same_keying_material() {
    let tmp = TempDir::new("tls-export");
    let dir = tmp.dir();
    pki(dir);
    let export = "--export-label EXPERIMENTAL-browntls --export-length 48";
    for version in ["1.3", "1.2"] {
        let mut values = Vec::new();
        for context in ["", "--export-context 0102ff"] {
            let server = Server::start(dir, &format!("--tls-version {version} {export} {context}"));
            let line = format!(
                "connect {} --server-name localhost --roots root.pem --tls-version {version} \
                 {export} {context} --handshake-only --format json",
                server.addr
            );
            let report = text(ok(dir, &line));
            let client = json_str(&report, "exported_keying_material").to_owned();
            assert_eq!(client.len(), 96, "{report}");
            let (code, log) = server.finish();
            assert_eq!(code, Some(0), "{log}");
            assert_eq!(logged_export(&log), client, "{version} {context}: {log}");
            values.push(client);
        }
        assert_ne!(values[0], values[1], "the context changes the output");
    }
}

#[test]
fn empty_and_absent_contexts_differ_in_tls12() {
    let tmp = TempDir::new("tls-export-empty");
    let dir = tmp.dir();
    pki(dir);
    let mut values = Vec::new();
    for context in [None, Some("")] {
        let server = Server::start(dir, "--tls-version 1.2");
        let mut args = vec![
            "connect".to_owned(),
            server.addr.clone(),
            "--server-name=localhost".to_owned(),
            "--roots=root.pem".to_owned(),
            "--tls-version=1.2".to_owned(),
            "--export-label=EXPERIMENTAL-browntls".to_owned(),
            "--export-length=16".to_owned(),
            "--handshake-only".to_owned(),
            "--format=json".to_owned(),
        ];
        if let Some(context) = context {
            args.push(format!("--export-context={context}"));
        }
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_browntls"))
            .args(&args)
            .current_dir(dir)
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        values.push(json_str(&report, "exported_keying_material").to_owned());
        assert_eq!(server.wait(), Some(0));
    }
    assert_ne!(values[0], values[1]);
}

#[test]
fn key_updates_from_both_sides_keep_the_data_flowing() {
    let tmp = TempDir::new("tls-key-update");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--key-update");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --key-update",
        server.addr
    );
    // Less than a pipe buffer: the runner writes all input before
    // reading the output.
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let out = run_in(dir, &line, &data);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(out.stdout, data);
    assert!(stderr.contains("KeyUpdate: sent"), "{stderr}");
    let (code, log) = server.finish();
    assert_eq!(code, Some(0), "{log}");
    assert!(log.contains("KeyUpdate sent"), "{log}");
}

#[test]
fn key_update_needs_tls13() {
    let tmp = TempDir::new("tls-key-update-12");
    let dir = tmp.dir();
    pki(dir);
    let server = Server::start(dir, "--tls-version 1.2");
    let line = format!(
        "connect {} --server-name localhost --roots root.pem --tls-version 1.2 \
         --key-update --handshake-only",
        server.addr
    );
    let err = fails(dir, &line, 2);
    assert!(err.contains("KeyUpdate needs TLS 1.3"), "{err}");
    let _ = server.wait();
}

#[cfg(target_os = "linux")]
#[test]
fn both_sides_log_the_same_secrets() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new("tls-keylog");
    let dir = tmp.dir();
    pki(dir);
    for version in ["1.3", "1.2"] {
        let _ = std::fs::remove_file(dir.join("client.log"));
        let _ = std::fs::remove_file(dir.join("server.log"));
        let server = Server::start(dir, &format!("--tls-version {version} --keylog server.log"));
        let line = format!(
            "connect {} --server-name localhost --roots root.pem --tls-version {version} \
             --keylog client.log --handshake-only",
            server.addr
        );
        let out = run_in(dir, &line, b"");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(stderr.contains("warning: --keylog"), "{stderr}");
        let (code, log) = server.finish();
        assert_eq!(code, Some(0), "{log}");
        assert!(log.contains("warning: --keylog"), "{log}");
        let mut client: Vec<String> = std::fs::read_to_string(dir.join("client.log"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let mut server: Vec<String> = std::fs::read_to_string(dir.join("server.log"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        client.sort();
        server.sort();
        assert_eq!(client, server, "{version}");
        let expected = if version == "1.3" {
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET "
        } else {
            "CLIENT_RANDOM "
        };
        assert!(
            client.iter().any(|l| l.starts_with(expected)),
            "{version}: {client:?}"
        );
        let mode = std::fs::metadata(dir.join("client.log"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the key log is private: {mode:o}");
    }
}

#[test]
fn session_option_errors() {
    let tmp = TempDir::new("tls-session-errors");
    let dir = tmp.dir();
    pki(dir);
    for (line, message) in [
        (
            "connect localhost:1 --export-label x --handshake-only",
            "--export-length",
        ),
        (
            "connect localhost:1 --export-length 0 --export-label x",
            "--export-length",
        ),
        (
            "connect localhost:1 --export-length 2000 --export-label x",
            "--export-length",
        ),
        (
            "connect localhost:1 --export-label x --export-length 8 --export-context zz",
            "not hexadecimal",
        ),
    ] {
        let err = fails(dir, line, 2);
        assert!(err.contains(message), "{line}: {err}");
    }
}
