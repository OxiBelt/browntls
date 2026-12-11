//! `connect` and `serve` with Certificate Transparency: SCTs of a log made
//! by the test (its key from `browntls key generate`, its signatures from
//! `browntls key sign`) over the server's certificate, the RFC 9162
//! structures encoded here from the RFC's presentation language.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use common::tls::{Server, pki};
use common::{TempDir, fails, ok, ok_with_stdin, run_in, text};

/// The log ID of the test's first log, 1.3.101.80.1 (contents octets).
const LOG_ID: &[u8] = &[0x2b, 0x65, 0x50, 0x01];

fn vec8(out: &mut Vec<u8>, data: &[u8]) {
    out.push(u8::try_from(data.len()).unwrap());
    out.extend_from_slice(data);
}

fn vec16(out: &mut Vec<u8>, data: &[u8]) {
    out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256(dir: &Path, data: &[u8]) -> Vec<u8> {
    let out = text(ok_with_stdin(dir, "digest", data));
    hex(out.split_whitespace().next().unwrap())
}

/// The contents of the first PEM block of `pem`.
fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in body.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// The length of the DER header at `der[0..]` and of its contents.
fn header(der: &[u8]) -> (usize, usize) {
    match der[1] {
        n @ 0..=0x7f => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        n => panic!("unexpected DER length octet {n:#x}"),
    }
}

/// The `tbsCertificate` of a DER certificate, header included.
fn tbs(cert: &[u8]) -> Vec<u8> {
    let (outer, _) = header(cert);
    let inner = &cert[outer..];
    let (head, len) = header(inner);
    inner[..head + len].to_vec()
}

fn now_ms() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    (secs - 3600) * 1000
}

/// An `x509_sct_v2` (RFC 9162 §4.8) of the log whose key is `log_key`
/// over `server.pem` issued by `root.key`, as a `TransItemList` (§6.3).
fn trans_item_list(dir: &Path, log_key: &str) -> Vec<u8> {
    let cert = pem_der(&std::fs::read_to_string(dir.join("server.pem")).unwrap());
    let tbs = tbs(&cert);
    let issuer_spki = ok(dir, "key public root.key --der");
    let ts = now_ms();

    // x509_entry_v2 (§4.7), what the SCT signs.
    let mut entry = vec![1, 0];
    entry.extend(ts.to_be_bytes());
    vec8(&mut entry, &sha256(dir, &issuer_spki));
    entry.extend(&u32::try_from(tbs.len()).unwrap().to_be_bytes()[1..]);
    entry.extend_from_slice(&tbs);
    vec16(&mut entry, &[]);
    let signature = ok_with_stdin(dir, &format!("key sign -k {log_key}"), &entry);

    let mut sct = vec![1, 2];
    vec8(&mut sct, LOG_ID);
    sct.extend(ts.to_be_bytes());
    vec16(&mut sct, &[]);
    vec16(&mut sct, &signature);
    let mut items = Vec::new();
    vec16(&mut items, &sct);
    let mut list = Vec::new();
    vec16(&mut list, &items);
    list
}

/// The test PKI plus two P-256 logs and an SCT of the first over the
/// server certificate in `info.bin`.
fn setup(dir: &Path) {
    pki(dir);
    ok(dir, "key generate -a p256 -o log.key");
    ok(dir, "key public log.key -o log.pub");
    ok(dir, "key generate -a p256 -o other-log.key");
    ok(dir, "key public other-log.key -o other-log.pub");
    std::fs::write(dir.join("info.bin"), trans_item_list(dir, "log.key")).unwrap();
}

fn connect(addr: &str, extra: &str) -> String {
    format!("connect {addr} --server-name localhost --roots root.pem --handshake-only {extra}")
}

#[test]
fn sct_from_a_trusted_log_is_verified() {
    let tmp = TempDir::new("ct-verified");
    let dir = tmp.dir();
    setup(dir);
    for version in ["1.3", "1.2"] {
        let server = Server::start(
            dir,
            &format!("--tls-version {version} --transparency-info info.bin"),
        );
        let report = text(ok(
            dir,
            &connect(
                &server.addr,
                &format!("--tls-version {version} --ct-log 1.3.101.80.1=log.pub"),
            ),
        ));
        assert!(
            report.contains("Transparency: 1 verified SCTs from 1 logs"),
            "{version}: {report}"
        );
        assert!(report.contains("Transparency info: "), "{report}");
        assert_eq!(server.wait(), Some(0));
    }
}

#[test]
fn missing_or_untrusted_scts_fail_the_handshake() {
    let tmp = TempDir::new("ct-refused");
    let dir = tmp.dir();
    setup(dir);
    let cases = [
        // No SCT at all.
        ("", "--ct-log 1.3.101.80.1=log.pub"),
        // An SCT from a log the client does not know by that key.
        (
            "--transparency-info info.bin",
            "--ct-log 1.3.101.80.1=other-log.pub",
        ),
        // An SCT from an unknown log ID.
        (
            "--transparency-info info.bin",
            "--ct-log 1.3.101.80.2=log.pub",
        ),
        // Fewer distinct logs than required.
        (
            "--transparency-info info.bin",
            "--ct-log 1.3.101.80.1=log.pub --ct-log 1.3.101.80.2=other-log.pub \
             --ct-min-scts 2 --ct-min-logs 2",
        ),
    ];
    for (serve, client) in cases {
        let server = Server::start(dir, serve);
        let out = run_in(dir, &connect(&server.addr, client), b"");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{serve} / {client}: {stderr}");
        let _ = server.wait();
    }

    let err = fails(
        dir,
        "connect localhost:1 --insecure --ct-log 1.2.3=log.pub",
        2,
    );
    assert!(err.contains("--ct-log"), "{err}");
    let err = fails(
        dir,
        "connect localhost:1 --roots root.pem --ct-log 1.3.101.80.1",
        2,
    );
    assert!(err.contains("OID=FILE"), "{err}");
    let err = fails(
        dir,
        "connect localhost:1 --roots root.pem --ct-log x.y=log.pub",
        2,
    );
    assert!(err.contains("dotted OID"), "{err}");
    let err = fails(
        dir,
        "connect localhost:1 --roots root.pem --ct-log 1.3.101.80.1=log.pub --ct-min-logs 2",
        2,
    );
    assert!(err.contains("--ct-min-logs"), "{err}");
    let err = fails(
        dir,
        "connect localhost:1 --roots root.pem --ct-min-scts 3",
        2,
    );
    assert!(err.contains("--ct-log"), "{err}");
    std::fs::write(dir.join("psk.hex"), "00112233445566778899aabbccddeeff\n").unwrap();
    let err = fails(
        dir,
        "connect localhost:1 --ct-log 1.3.101.80.1=log.pub --psk-identity c --psk-key psk.hex",
        2,
    );
    assert!(err.contains("--ct-log"), "{err}");
    let err = fails(
        dir,
        "serve --cert server.pem --key server.key --transparency-info log.pub",
        2,
    );
    assert!(err.contains("log.pub"), "{err}");
}

#[test]
fn transparency_info_is_reported_and_saved() {
    let tmp = TempDir::new("ct-saved");
    let dir = tmp.dir();
    setup(dir);
    let server = Server::start(dir, "--transparency-info info.bin");
    let report = text(ok(
        dir,
        &connect(&server.addr, "--save-transparency-info saved.bin"),
    ));
    assert!(!report.contains("Transparency: "), "{report}");
    assert!(report.contains("Transparency info: "), "{report}");
    assert_eq!(server.wait(), Some(0));
    assert_eq!(
        std::fs::read(dir.join("saved.bin")).unwrap(),
        std::fs::read(dir.join("info.bin")).unwrap()
    );

    // An existing file is not replaced.
    let server = Server::start(dir, "--transparency-info info.bin");
    let err = fails(
        dir,
        &connect(&server.addr, "--save-transparency-info saved.bin"),
        2,
    );
    assert!(err.contains("already exists"), "{err}");
    let _ = server.wait();

    let server = Server::start(dir, "");
    let report = text(ok(dir, &connect(&server.addr, "--request-transparency")));
    assert!(report.contains("Transparency info: (none)"), "{report}");
    assert_eq!(server.wait(), Some(0));
}

fn have_openssl() -> bool {
    Command::new("openssl").arg("version").output().is_ok()
}

/// An RFC 6962 `SignedCertificateTimestampList` with one (unverifiable)
/// SCT, which `openssl s_client -ct` lists.
fn sct_list_v1() -> Vec<u8> {
    let mut sct = vec![0];
    sct.extend([0x42; 32]);
    sct.extend(now_ms().to_be_bytes());
    vec16(&mut sct, &[]);
    sct.extend([4, 3]);
    vec16(&mut sct, &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    let mut items = Vec::new();
    vec16(&mut items, &sct);
    let mut list = Vec::new();
    vec16(&mut list, &items);
    list
}

#[test]
fn openssl_receives_the_served_sct_list() {
    let tmp = TempDir::new("ct-sct-list");
    let dir = tmp.dir();
    pki(dir);
    std::fs::write(dir.join("scts.bin"), sct_list_v1()).unwrap();
    std::fs::write(dir.join("bad.bin"), [0, 1]).unwrap();
    let err = fails(
        dir,
        "serve --cert server.pem --key server.key --sct-list bad.bin",
        2,
    );
    assert!(err.contains("SignedCertificateTimestampList"), "{err}");
    if !have_openssl() {
        eprintln!("skipped: no openssl");
        return;
    }
    // `-ct` loads a log list; an empty one keeps the SCTs unvalidated.
    std::fs::write(dir.join("ct.cnf"), "enabled_logs = \n").unwrap();
    for version in ["1.3", "1.2"] {
        let server = Server::start(
            dir,
            &format!("--tls-version {version} --compat-groups --sct-list scts.bin"),
        );
        let flag = if version == "1.3" {
            "-tls1_3"
        } else {
            "-tls1_2"
        };
        let out = Command::new("openssl")
            .args(["s_client", "-connect", &server.addr, "-ct", flag])
            .args(["-servername", "localhost"])
            .env("CTLOG_FILE", dir.join("ct.cnf"))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("SCTs present (1)"), "{version}: {stdout}");
        let _ = server.wait();
    }
}
