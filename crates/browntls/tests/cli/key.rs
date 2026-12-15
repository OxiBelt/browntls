//! `browntls key`, `digest`, `rand` and `completions` end to end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{TempDir, fails, ok, ok_with_stdin, text};

const ALGORITHMS: [&str; 10] = [
    "p256",
    "p384",
    "p521",
    "ed25519",
    "ed448",
    "rsa",
    "rsa-pss",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
];

#[test]
fn generate_sign_verify_every_algorithm() {
    let tmp = TempDir::new("keys");
    let dir = tmp.dir();
    std::fs::write(tmp.path("msg"), b"signed message").unwrap();
    std::fs::write(tmp.path("other"), b"another message").unwrap();
    for alg in ALGORITHMS {
        let generate = format!("key generate -a {alg} --bits 2048 -o k.pem --public-out k.pub");
        ok(dir, &format!("{generate} --force"));
        let pem = text(std::fs::read(tmp.path("k.pem")).unwrap());
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{alg}");

        // The public key from the private key equals the one written by
        // `generate`, and a DER copy of it is accepted too.
        let derived = ok(dir, "key public k.pem");
        assert_eq!(derived, std::fs::read(tmp.path("k.pub")).unwrap(), "{alg}");
        ok(dir, "key public k.pem --der -o pub.der --force");

        let report = text(ok(dir, "key inspect k.pem"));
        assert!(report.starts_with("Private: yes\n"), "{alg}: {report}");
        let public_report = text(ok(dir, "key inspect pub.der"));
        assert!(public_report.starts_with("Private: no\n"), "{alg}");
        // Same key, same fingerprint.
        assert_eq!(
            report.split_once('\n').map(|r| r.1),
            public_report.split_once('\n').map(|r| r.1)
        );

        ok(dir, "key sign -k k.pem msg -o k.sig --force");
        assert_eq!(
            text(ok(dir, "key verify -k k.pub -s k.sig msg")),
            "Signature OK\n"
        );
        let err = fails(dir, "key verify -k k.pub -s k.sig other", 1);
        assert!(
            err.contains("signature verification failed"),
            "{alg}: {err}"
        );

        // A signature in Base64, verified from standard input.
        let b64 = ok(dir, "key sign -k k.pem -e base64 msg");
        std::fs::write(tmp.path("sig.b64"), b64).unwrap();
        let line = "key verify -k pub.der -s sig.b64 -e base64";
        ok_with_stdin(dir, line, b"signed message");
    }
}

#[test]
fn scheme_options() {
    let tmp = TempDir::new("scheme");
    let dir = tmp.dir();
    std::fs::write(tmp.path("msg"), b"m").unwrap();
    ok(dir, "key generate -a rsa --bits 2048 -o rsa.pem");
    ok(dir, "key generate -a rsa-pss --bits 2048 -o pss.pem");
    ok(dir, "key generate -a ed448 -o ed448.pem");
    ok(dir, "key generate -o p256.pem");

    // RSA: PSS with SHA-384 verifies only with the same choices.
    let scheme = "--rsa-padding pss --hash sha384";
    ok(
        dir,
        &format!("key sign -k rsa.pem msg -o rsa.sig --force {scheme}"),
    );
    ok(
        dir,
        &format!("key verify -k rsa.pem -s rsa.sig msg {scheme}"),
    );
    fails(dir, "key verify -k rsa.pem -s rsa.sig msg", 1);

    // An RSA-PSS key refuses PKCS #1 v1.5.
    let err = fails(dir, "key sign -k pss.pem --rsa-padding pkcs1 msg", 2);
    assert!(err.contains("pss only"), "{err}");

    // Options that do not fit the key are refused, not ignored.
    let err = fails(dir, "key sign -k p256.pem --rsa-padding pss msg", 2);
    assert!(err.contains("does not apply"), "{err}");
    fails(dir, "key sign -k p256.pem --context x msg", 2);
    fails(dir, "key sign -k ed448.pem --hash sha256 msg", 2);

    // Ed448 contexts are part of the signature.
    ok(dir, "key sign -k ed448.pem --context a msg -o ed.sig");
    ok(dir, "key verify -k ed448.pem --context a -s ed.sig msg");
    fails(dir, "key verify -k ed448.pem --context b -s ed.sig msg", 1);
}

#[cfg(unix)]
#[test]
fn private_key_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = TempDir::new("files");
    let dir = tmp.dir();
    let mode = || {
        std::fs::metadata(tmp.path("k.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    ok(dir, "key generate -o k.pem");
    assert_eq!(mode(), 0o600);
    let before = std::fs::read(tmp.path("k.pem")).unwrap();
    let err = fails(dir, "key generate -o k.pem", 2);
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(std::fs::read(tmp.path("k.pem")).unwrap(), before);

    // --force replaces a world-readable file with a private one.
    let open = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(tmp.path("k.pem"), open).unwrap();
    ok(dir, "key generate -o k.pem --force");
    assert_eq!(mode(), 0o600);
    assert_ne!(std::fs::read(tmp.path("k.pem")).unwrap(), before);

    // A public output does not replace an existing file (here the key)
    // without --force either, and cannot name the key's own file.
    let key = std::fs::read(tmp.path("k.pem")).unwrap();
    let err = fails(dir, "key sign -k k.pem k.pem -o k.pem", 2);
    assert!(err.contains("already exists"), "{err}");
    let err = fails(dir, "key generate -o new.pem --public-out new.pem", 2);
    assert!(err.contains("the same file"), "{err}");
    assert_eq!(std::fs::read(tmp.path("k.pem")).unwrap(), key);
    assert!(!tmp.path("new.pem").exists());
}

#[test]
fn private_keys_through_the_standard_streams() {
    let tmp = TempDir::new("key-stdio");
    let dir = tmp.dir();
    // Written to standard output (past its buffer, on Unix).
    let pem = ok(dir, "key generate -a ed25519");
    let pem_text = String::from_utf8(pem.clone()).unwrap();
    assert!(pem_text.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(pem_text.ends_with("-----END PRIVATE KEY-----\n"));
    std::fs::write(tmp.path("k.pem"), &pem).unwrap();
    let from_file = text(ok(dir, "key inspect k.pem"));
    // Read from standard input behind 40 KiB of text, so that the
    // buffer grows twice.
    let mut input = vec![b'#'; 40 * 1024];
    input.push(b'\n');
    input.extend_from_slice(&pem);
    let from_stdin = text(ok_with_stdin(dir, "key inspect -", &input));
    assert_eq!(from_stdin, from_file);
    // More than 16 MiB is refused.
    let big = vec![b'#'; (16 << 20) + 1];
    let out = common::run_in(dir, "key inspect -", &big);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("larger than"), "{stderr}");
}

#[test]
fn bad_inputs() {
    let tmp = TempDir::new("bad");
    let dir = tmp.dir();
    std::fs::write(tmp.path("junk"), b"\x30\x03\x02\x01").unwrap();
    let encrypted = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n\
                      -----END ENCRYPTED PRIVATE KEY-----\n";
    std::fs::write(tmp.path("enc.pem"), encrypted).unwrap();
    fails(dir, "key inspect junk", 2);
    let err = fails(dir, "key sign -k enc.pem junk", 2);
    assert!(
        err.contains("encrypted private keys are not supported"),
        "{err}"
    );
    fails(dir, "key inspect missing.pem", 2);
    fails(dir, "key generate -a rsa --bits 1024", 2);
    // Usage errors are the argument parser's, with the same status.
    fails(dir, "key generate -a dsa", 2);
}

#[test]
fn json_report() {
    let tmp = TempDir::new("json");
    let dir = tmp.dir();
    ok(dir, "key generate -a ed25519 -o k.pem");
    let json = text(ok(dir, "key inspect k.pem --format json"));
    let start = "{\"private\":true,\"key\":{\"algorithm\":\"Ed25519\",\"bits\":256,";
    assert!(json.starts_with(start), "{json}");
    assert!(json.ends_with("}}\n"), "{json}");
}

#[test]
fn digest_vectors() {
    let tmp = TempDir::new("digest");
    let dir = tmp.dir();
    std::fs::write(tmp.path("abc"), b"abc").unwrap();
    // FIPS 180-4 and FIPS 202 example values for "abc".
    let out = text(ok(dir, "digest abc"));
    let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(out, format!("{sha256}  abc\n"));
    let out = text(ok(dir, "digest -a sha3-256 abc"));
    let sha3 = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
    assert_eq!(out, format!("{sha3}  abc\n"));
    let out = text(ok_with_stdin(dir, "digest -a sha512", b"abc"));
    assert!(
        out.starts_with("ddaf35a193617aba") && out.ends_with("  -\n"),
        "{out}"
    );
}

#[cfg(unix)]
#[test]
fn digest_escapes_manifest_filenames() {
    use std::process::Command;

    let tmp = TempDir::new("digest-escaped");
    let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let cases = [
        (format!("a\n{sha256}  b"), format!("a\\n{sha256}  b")),
        ("carriage\rreturn".into(), "carriage\\rreturn".into()),
        ("back\\slash".into(), "back\\\\slash".into()),
        ("mixed\n\r\\name".into(), "mixed\\n\\r\\\\name".into()),
    ];
    for (name, escaped) in cases {
        std::fs::write(tmp.path(&name), b"abc").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_browntls"))
            .arg("digest")
            .arg(&name)
            .current_dir(tmp.dir())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{name:?}: {:?}", out.stderr);
        assert_eq!(out.stdout, format!("\\{sha256}  {escaped}\n").as_bytes());
    }
}

// macOS rejects non-UTF-8 filenames before the CLI can read them.
#[cfg(target_os = "linux")]
#[test]
fn digest_preserves_non_utf8_filename_bytes() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::process::Command;

    let tmp = TempDir::new("digest-non-utf8");
    let name = OsString::from_vec(b"invalid-\xff".to_vec());
    std::fs::write(tmp.dir().join(&name), b"abc").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_browntls"))
        .arg("digest")
        .arg(&name)
        .current_dir(tmp.dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let mut expected =
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  invalid-".to_vec();
    expected.extend_from_slice(b"\xff\n");
    assert_eq!(out.stdout, expected);
}

#[test]
fn digest_does_not_write_partial_manifest_after_input_error() {
    use std::process::Command;

    let tmp = TempDir::new("digest-error");
    std::fs::write(tmp.path("valid"), b"abc").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_browntls"))
        .args(["digest", "valid", "missing"])
        .current_dir(tmp.dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn rand_encodings() {
    let tmp = TempDir::new("rand");
    let dir = tmp.dir();
    let hex = text(ok(dir, "rand 32"));
    assert_eq!(hex.len(), 65);
    assert!(hex[..64].bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(hex, text(ok(dir, "rand 32")));
    let b64 = text(ok(dir, "rand 100000 -e base64"));
    assert_eq!(b64.len(), 100_000usize.div_ceil(3) * 4 + 1);
    assert!(!b64[..b64.len() - 1].contains('\n'));
    assert_eq!(ok(dir, "rand 7 -e binary").len(), 7);
    assert_eq!(ok(dir, "rand 0"), b"\n");
    fails(dir, "rand 2000000000", 2);
}

#[test]
fn completions() {
    let tmp = TempDir::new("completions");
    let out = text(ok(tmp.dir(), "completions bash"));
    assert!(out.contains("browntls"));
    let out = text(ok(tmp.dir(), "--version"));
    assert!(out.starts_with("browntls "));
}
