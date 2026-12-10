//! SLH-DSA (FIPS 205) keys, signatures and X.509 certificates (RFC 9909)
//! against OpenSSL 3.5 or later, an independent implementation.
//!
//! * Keys and signatures, at all twelve parameter sets: browntls loads the
//!   PKCS #8 private keys `openssl genpkey` writes and re-encodes them byte
//!   for byte, its public key encoding equals OpenSSL's, a deterministic
//!   signature (`opt_rand = PK.seed`) with a context string is identical
//!   in both, and each side verifies the other's hedged signatures; OpenSSL
//!   loads the private keys browntls generates.
//! * Certificate paths: OpenSSL issues SLH-DSA roots and intermediates over
//!   ECDSA P-256 and ML-DSA end entities, which browntls validates with
//!   the native provider's defaults (server and client verifiers) and
//!   refuses with the classical table or a corrupted signature. browntls
//!   (`browntls_crypto::slhdsa` and the test certificate builder) signs
//!   certificates and certification requests that `openssl verify` and
//!   `openssl req -verify` accept, also with a key OpenSSL generated, and
//!   OpenSSL issues a certificate for a browntls request.
//! * TLS 1.3 (`slhdsa_tls.rs`): handshakes with `openssl s_server` and
//!   `openssl s_client` whose certificates an SLH-DSA CA issued.
//!
//! Only pure SLH-DSA is covered: OpenSSL (3.5 to 4.1) implements no
//! HashSLH-DSA, whose RFC 9909 identifiers it names but cannot sign or
//! verify with.
//!
//! The cases need an OpenSSL that lists the twelve SLH-DSA algorithms in
//! `openssl list -signature-algorithms` (3.5 or later). Otherwise they are
//! skipped with a message, except that with `BROWNTLS_OPENSSL_INTEROP=require`
//! a binary that reports version 3.5 or later without them is a failure.

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::client::danger::ServerCertVerifier as _;
use browntls_core::pki_types::UnixTime;
use browntls_core::{CertificateError, Error};
use browntls_crypto::rand::OsRng;
use browntls_crypto::slhdsa::{Algorithm, ParameterSet, SigningKey, VerifyingKey};
use browntls_pki::AlgorithmIdentifier;

use super::mldsa::{Case, classical_provider, ml_dsa_provider, report, run_all};
use super::*;
use crate::ml_dsa::Key;
use crate::x509::{CertSpec, SignKey, Signed, flip, name, seq, spki_of, tlv};

/// The context string of the signature cases (FIPS 205 `ctx`).
const CONTEXT: &str = "browntls OpenSSL interop";

/// The message the signature cases sign.
const MESSAGE: &[u8] = b"SLH-DSA between browntls and OpenSSL";

// ------------------------------------------------------------- capability

/// The OpenSSL binary when it implements the twelve SLH-DSA parameter
/// sets, or `None` after reporting the skip (see the module documentation
/// for when that is a failure instead).
pub(super) fn openssl_with_slh_dsa_or_skip() -> Option<&'static Path> {
    let openssl = openssl_or_skip()?;
    // `Ok(version)` when the algorithms are listed, `Err(version)` otherwise.
    static PROBE: OnceLock<Result<String, String>> = OnceLock::new();
    let probe = PROBE.get_or_init(|| {
        let version = Command::new(openssl)
            .arg("version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        let listed = Command::new(openssl)
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|o| {
                let names = String::from_utf8_lossy(&o.stdout).into_owned();
                o.status.success()
                    && ParameterSet::ALL
                        .iter()
                        .all(|set| names.contains(&format!(" {} ", set.name())))
            });
        if listed {
            report(&format!(
                "OpenSSL SLH-DSA interop cases run with {}: {version}",
                openssl.display()
            ));
            Ok(version)
        } else {
            report(&format!(
                "skipping OpenSSL SLH-DSA interop: {version:?} does not list the \
                 SLH-DSA signature algorithms (OpenSSL 3.5 or later)"
            ));
            Err(version)
        }
    });
    match probe {
        Ok(_) => Some(openssl),
        Err(version) => {
            let required = std::env::var("BROWNTLS_OPENSSL_INTEROP").is_ok_and(|v| v == "require");
            assert!(
                !(required && major_minor(version).is_some_and(|v| v >= (3, 5))),
                "{version} does not list the SLH-DSA signature algorithms"
            );
            None
        }
    }
}

// ---------------------------------------------------------------- helpers

/// Runs `openssl` with `args` in `dir`; returns whether it succeeded and
/// its standard output and error.
fn try_run(openssl: &Path, dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(openssl)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// Writes `der` as `name` (DER) in `dir` and converts it to `name.pem`
/// with `openssl <command>` (`x509` or `req`).
fn write_pem(openssl: &Path, dir: &Path, command: &str, file: &str, der: &[u8]) {
    std::fs::write(dir.join(file), der).unwrap();
    let pem = format!("{file}.pem");
    run(
        openssl,
        dir,
        &[command, "-inform", "DER", "-in", file, "-out", &pem],
    );
}

/// An SLH-DSA signing key of browntls as a certificate builder key:
/// pure SLH-DSA, hedged, with the empty context (RFC 9909 §1).
struct Slh(Box<SigningKey>);

impl Slh {
    fn generate(set: ParameterSet) -> Self {
        Self(Box::new(
            SigningKey::generate(Algorithm::pure(set), &OsRng).unwrap(),
        ))
    }

    /// The RFC 9909 `AlgorithmIdentifier` contents: the OID alone.
    fn alg_id(&self) -> AlgorithmIdentifier {
        let oid = self.0.algorithm().oid().unwrap();
        let der = [&[0x06, u8::try_from(oid.len()).unwrap()][..], oid].concat();
        AlgorithmIdentifier::from_slice(Box::leak(der.into_boxed_slice()))
    }
}

impl SignKey for Slh {
    fn key_alg(&self) -> AlgorithmIdentifier {
        self.alg_id()
    }
    fn sig_alg(&self) -> AlgorithmIdentifier {
        self.alg_id()
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().as_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign(msg, b"", &OsRng).unwrap()
    }
}

/// The `SubjectPublicKeyInfo` browntls encodes for `vk`.
fn spki_der(vk: &VerifyingKey) -> Vec<u8> {
    let mut out = vec![0u8; vk.spki_len()];
    let len = vk.to_spki_der(&mut out).unwrap();
    out.truncate(len);
    out
}

/// The PKCS #8 encoding browntls writes for `sk`.
fn pkcs8_der(sk: &SigningKey) -> Vec<u8> {
    let mut out = vec![0u8; sk.pkcs8_len()];
    let len = sk.to_pkcs8_der(&mut out).unwrap();
    out.truncate(len);
    out
}

/// The DER of the private key OpenSSL wrote as `file` (PEM).
fn openssl_pkcs8(dir: &Path, file: &str) -> Vec<u8> {
    let key = PrivateKeyDer::from_pem_file(dir.join(file)).unwrap();
    key.secret_der().to_vec()
}

/// A PKCS #10 certification request for `cn` signed by `key`.
fn csr(cn: &str, key: &dyn SignKey) -> Vec<u8> {
    let info = seq(&[
        &[0x02, 0x01, 0x00],
        &name(cn),
        &spki_of(key),
        &tlv(0xa0, &[]),
    ]);
    Signed::new(info, key.sig_alg().as_bytes().to_vec(), key).der()
}

// ------------------------------------------------------ keys and signatures

/// One parameter set against OpenSSL: keys in both directions, an
/// identical deterministic signature, and hedged signatures both ways.
fn keys_and_signatures(openssl: &Path, set: ParameterSet) -> Result<(), String> {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    std::fs::write(d.join("msg"), MESSAGE).unwrap();
    let ctx = format!("context-string:{CONTEXT}");
    let sign = |key: &str, out: &str, deterministic: bool| {
        let mut args = vec![
            "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", "msg", "-out", out, "-pkeyopt",
            &ctx,
        ];
        if deterministic {
            args.extend_from_slice(&["-pkeyopt", "deterministic:1"]);
        }
        run(openssl, d, &args);
        std::fs::read(d.join(out)).unwrap()
    };

    // An OpenSSL key in browntls.
    run(
        openssl,
        d,
        &["genpkey", "-algorithm", set.name(), "-out", "o.key"],
    );
    run(
        openssl,
        d,
        &[
            "pkey", "-in", "o.key", "-pubout", "-outform", "DER", "-out", "o.spki",
        ],
    );
    let pkcs8 = openssl_pkcs8(d, "o.key");
    let sk = SigningKey::from_pkcs8_der(&pkcs8).map_err(|e| format!("PKCS #8: {e:?}"))?;
    if sk.algorithm() != Algorithm::pure(set) {
        return Err(format!("loaded as {:?}", sk.algorithm()));
    }
    if pkcs8_der(&sk) != pkcs8 {
        return Err("browntls re-encodes the OpenSSL private key differently".into());
    }
    let vk = sk.verifying_key();
    if spki_der(vk) != std::fs::read(d.join("o.spki")).unwrap() {
        return Err("the public keys differ".into());
    }
    let ours = sk.sign_deterministic(MESSAGE, CONTEXT.as_bytes()).unwrap();
    if sign("o.key", "o.det", true) != ours {
        return Err("the deterministic signatures differ".into());
    }
    let hedged = sign("o.key", "o.sig", false);
    vk.verify(MESSAGE, CONTEXT.as_bytes(), &hedged)
        .map_err(|e| format!("OpenSSL signature: {e:?}"))?;
    if vk.verify(MESSAGE, b"", &hedged).is_ok() {
        return Err("verified under the wrong context".into());
    }

    // A browntls key in OpenSSL.
    let sk = SigningKey::generate(Algorithm::pure(set), &OsRng).unwrap();
    std::fs::write(d.join("b.p8"), pkcs8_der(&sk)).unwrap();
    run(
        openssl,
        d,
        &["pkey", "-inform", "DER", "-in", "b.p8", "-out", "b.key"],
    );
    run(
        openssl,
        d,
        &[
            "pkey", "-in", "b.key", "-pubout", "-outform", "DER", "-out", "b.spki",
        ],
    );
    run(
        openssl,
        d,
        &["pkey", "-in", "b.key", "-pubout", "-out", "b.pub"],
    );
    if spki_der(sk.verifying_key()) != std::fs::read(d.join("b.spki")).unwrap() {
        return Err("OpenSSL derives another public key from the browntls key".into());
    }
    let sig = sk.sign(MESSAGE, CONTEXT.as_bytes(), &OsRng).unwrap();
    for (file, sig, expected) in [
        ("b.sig", sig.clone(), true),
        ("b.bad", flip(sig, 100), false),
    ] {
        std::fs::write(d.join(file), sig).unwrap();
        let (ok, out) = try_run(
            openssl,
            d,
            &[
                "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "b.pub", "-in", "msg",
                "-sigfile", file, "-pkeyopt", &ctx,
            ],
        );
        if ok != expected {
            return Err(format!("OpenSSL verify of {file}: {ok}\n{out}"));
        }
    }
    Ok(())
}

/// Runs [`keys_and_signatures`] for `sets`.
fn keys_and_signatures_for(sets: impl Iterator<Item = ParameterSet>) {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    run_all(
        sets.map(|set| {
            let run: Box<dyn FnOnce() -> Result<(), String>> =
                Box::new(move || keys_and_signatures(openssl, set));
            (set.name().to_owned(), run)
        })
        .collect(),
    );
}

/// The six SHA2 parameter sets.
#[test]
fn openssl_slh_dsa_sha2_keys_and_signatures() {
    keys_and_signatures_for(ParameterSet::ALL.into_iter().take(6));
}

/// The six SHAKE parameter sets.
#[test]
fn openssl_slh_dsa_shake_keys_and_signatures() {
    keys_and_signatures_for(ParameterSet::ALL.into_iter().skip(6));
}

// ------------------------------------------------- OpenSSL issues, browntls

/// A hierarchy OpenSSL generates: an SLH-DSA root `ca` with the subject
/// [`CA_SUBJECT`], an optional SLH-DSA intermediate `int`, and server and
/// client end entities of type `ee` (as in [`make_pki`]) issued by the
/// intermediate, or by the root without one.
pub(super) fn openssl_pki(
    openssl: &Path,
    root: ParameterSet,
    int: Option<ParameterSet>,
    ee: KeyType,
) -> Pki {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    run(
        openssl,
        d,
        &["genpkey", "-algorithm", root.name(), "-out", "ca.key"],
    );
    run(
        openssl,
        d,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "ca.key",
            "-subj",
            CA_SUBJECT,
            "-days",
            "2",
            "-out",
            "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    std::fs::write(
        d.join("ca.ext"),
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    std::fs::write(
        d.join("ee.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost\n",
    )
    .unwrap();
    let issue = |csr: &str, issuer: &str, serial: &str, ext: &str, out: &str| {
        let (cert, key) = (format!("{issuer}.pem"), format!("{issuer}.key"));
        run(
            openssl,
            d,
            &[
                "x509",
                "-req",
                "-in",
                csr,
                "-CA",
                &cert,
                "-CAkey",
                &key,
                "-set_serial",
                serial,
                "-days",
                "2",
                "-extfile",
                ext,
                "-out",
                out,
            ],
        );
    };
    let mut issuer = "ca";
    if let Some(int) = int {
        run(
            openssl,
            d,
            &["genpkey", "-algorithm", int.name(), "-out", "int.key"],
        );
        run(
            openssl,
            d,
            &[
                "req",
                "-new",
                "-key",
                "int.key",
                "-subj",
                "/CN=browntls interop intermediate",
                "-out",
                "int.csr",
            ],
        );
        issue("int.csr", "ca", "1", "ca.ext", "int.pem");
        issuer = "int";
    }
    for (who, serial) in [("server", "2"), ("client", "3")] {
        let (key, csr, pem) = (
            format!("{who}.key"),
            format!("{who}.csr"),
            format!("{who}.pem"),
        );
        let mut args = vec!["genpkey"];
        args.extend_from_slice(ee.genpkey());
        args.extend_from_slice(&["-out", &key]);
        run(openssl, d, &args);
        run(
            openssl,
            d,
            &[
                "req",
                "-new",
                "-key",
                &key,
                "-subj",
                "/CN=localhost",
                "-out",
                &csr,
            ],
        );
        issue(&csr, issuer, serial, "ee.ext", &pem);
    }
    let ca = CertificateDer::from_pem_file(d.join("ca.pem")).unwrap();
    Pki { dir, ca }
}

/// The intermediate of `pki`, if it has one.
fn intermediates(pki: &Pki) -> Vec<CertificateDer<'static>> {
    let int = pki.dir.0.join("int.pem");
    if int.exists() {
        vec![CertificateDer::from_pem_file(int).unwrap()]
    } else {
        Vec::new()
    }
}

/// Validates `ee` up to the root of `pki` with `provider`, as a server
/// (`localhost`) or client certificate.
fn validate(
    pki: &Pki,
    ee: &CertificateDer<'_>,
    provider: Arc<CryptoProvider>,
    client: bool,
) -> Result<(), Error> {
    let ints = intermediates(pki);
    let now = UnixTime::now();
    if client {
        WebPkiClientVerifier::builder_with_provider(pki.roots(), provider)
            .build()
            .unwrap()
            .verify_client_cert(ee, &ints, now)
            .map(|_| ())
    } else {
        WebPkiServerVerifier::builder_with_provider(pki.roots(), provider)
            .build()
            .unwrap()
            .verify_server_cert(
                ee,
                &ints,
                &ServerName::try_from("localhost").unwrap(),
                &[],
                now,
            )
            .map(|_| ())
    }
}

/// OpenSSL SLH-DSA roots and intermediates (SHA2 and SHAKE, small and
/// fast sets) over ECDSA and ML-DSA end entities: the native provider's
/// defaults (and, with the `rustcrypto` feature, the RustCrypto
/// provider's) validate them as server and client certificates, the
/// classical table refuses them as unsupported, and a flipped bit in the
/// end entity's SLH-DSA signature is a bad signature.
#[test]
fn openssl_slh_dsa_chains_validate_in_browntls() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    use ParameterSet as P;
    let cases = [
        (P::Sha2_128s, Some(P::Shake128f), KeyType::EcdsaP256),
        (P::Shake128s, Some(P::Sha2_192f), KeyType::MlDsa65),
        (P::Sha2_256f, None, KeyType::EcdsaP256),
        (P::Shake256f, Some(P::Sha2_256s), KeyType::MlDsa44),
    ];
    run_all(
        cases
            .into_iter()
            .map(|(root, int, ee)| {
                let name = format!("{} / {:?} / {ee:?}", root.name(), int.map(P::name));
                let run: Box<dyn FnOnce() -> Result<(), String>> = Box::new(move || {
                    let pki = openssl_pki(openssl, root, int, ee);
                    let ca = pki.path("ca.pem");
                    let mut verify = vec!["verify", "-CAfile", &ca];
                    let int_pem = pki.path("int.pem");
                    if int.is_some() {
                        verify.extend_from_slice(&["-untrusted", &int_pem]);
                    }
                    verify.push("server.pem");
                    run(openssl, &pki.dir.0, &verify);
                    for (who, client) in [("server", false), ("client", true)] {
                        let ee =
                            CertificateDer::from_pem_file(pki.path(&format!("{who}.pem"))).unwrap();
                        validate(&pki, &ee, ml_dsa_provider(), client)
                            .map_err(|e| format!("{who}: {e}"))?;
                        // The RustCrypto provider's defaults (`slh-dsa`).
                        #[cfg(feature = "rustcrypto")]
                        {
                            use browntls_core::crypto::rustcrypto;
                            let provider = Arc::new(rustcrypto::default_provider());
                            validate(&pki, &ee, provider, client)
                                .map_err(|e| format!("{who}, RustCrypto provider: {e}"))?;
                        }
                        let unsupported = Error::InvalidCertificate(
                            CertificateError::UnsupportedSignatureAlgorithm,
                        );
                        match validate(&pki, &ee, classical_provider(), client) {
                            Err(e) if e == unsupported => {}
                            other => return Err(format!("{who}, classical: {other:?}")),
                        }
                        // The signature is the end of the certificate.
                        let bad = CertificateDer::from(flip(ee.to_vec(), ee.len() - 40));
                        let bad_signature =
                            Error::InvalidCertificate(CertificateError::BadSignature);
                        match validate(&pki, &bad, ml_dsa_provider(), client) {
                            Err(e) if e == bad_signature => {}
                            other => return Err(format!("{who}, flipped: {other:?}")),
                        }
                    }
                    Ok(())
                });
                (name, run)
            })
            .collect(),
    );
}

// ------------------------------------------------- browntls issues, OpenSSL

/// browntls SLH-DSA roots at every parameter set, each issuing an ECDSA
/// end entity, and one chain with an SLH-DSA intermediate: `openssl
/// verify` accepts them and rejects the end entity with a flipped bit in
/// its signature.
#[test]
fn browntls_slh_dsa_certificates_verify_in_openssl() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    let check = |root: &Slh, int: Option<&Slh>| -> Result<(), String> {
        let dir = TempDir::new();
        let d = dir.0.as_path();
        let ee_key = Key::p256();
        write_pem(
            openssl,
            d,
            "x509",
            "root",
            &CertSpec::ca("root", "root", root).sign(root),
        );
        let mut args = vec!["verify", "-CAfile", "root.pem"];
        let issuer: (&str, &dyn SignKey) = match int {
            Some(int) => {
                let der = CertSpec::ca("intermediate", "root", int).sign(root);
                write_pem(openssl, d, "x509", "int", &der);
                args.extend_from_slice(&["-untrusted", "int.pem"]);
                ("intermediate", int)
            }
            None => ("root", root),
        };
        let ee = CertSpec::ee("end entity", issuer.0, &ee_key).sign(issuer.1);
        let len = ee.len();
        write_pem(openssl, d, "x509", "ee", &ee);
        write_pem(openssl, d, "x509", "bad", &flip(ee, len - 40));
        let (ok, out) = try_run(openssl, d, &[&args[..], &["ee.pem"][..]].concat());
        if !ok {
            return Err(format!("openssl verify: {out}"));
        }
        let (ok, out) = try_run(openssl, d, &[&args[..], &["bad.pem"][..]].concat());
        if ok || !out.contains("signature failure") {
            return Err(format!("openssl verify of a bad signature: {ok}\n{out}"));
        }
        Ok(())
    };
    let mut cases: Vec<Case<'_>> = ParameterSet::ALL
        .into_iter()
        .map(|set| {
            let run: Box<dyn FnOnce() -> Result<(), String>> =
                Box::new(move || check(&Slh::generate(set), None));
            (set.name().to_owned(), run)
        })
        .collect();
    cases.push((
        "SHAKE-128f root / SHA2-128s intermediate".into(),
        Box::new(move || {
            check(
                &Slh::generate(ParameterSet::Shake128f),
                Some(&Slh::generate(ParameterSet::Sha2_128s)),
            )
        }),
    ));
    run_all(cases);
}

/// Certification requests both ways and a mixed chain: OpenSSL verifies
/// browntls SLH-DSA requests and issues a certificate for one under an
/// OpenSSL SLH-DSA root, which browntls validates; browntls signs with the
/// OpenSSL root's private key a certificate `openssl verify` accepts.
#[test]
fn slh_dsa_requests_and_mixed_issuers() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    use ParameterSet as P;
    let cases = [(P::Sha2_128f, P::Shake192f), (P::Shake128f, P::Sha2_128s)];
    run_all(
        cases
            .into_iter()
            .map(|(root, leaf)| {
                let name = format!("{} root, {} request", root.name(), leaf.name());
                let run: Box<dyn FnOnce() -> Result<(), String>> = Box::new(move || {
                    let pki = openssl_pki(openssl, root, None, KeyType::EcdsaP256);
                    let d = pki.dir.0.as_path();

                    // A browntls request, verified and issued by OpenSSL.
                    let leaf_key = Slh::generate(leaf);
                    write_pem(openssl, d, "req", "b.csr", &csr("localhost", &leaf_key));
                    let (ok, out) = try_run(
                        openssl,
                        d,
                        &["req", "-in", "b.csr.pem", "-verify", "-noout"],
                    );
                    if !ok {
                        return Err(format!("openssl req -verify: {out}"));
                    }
                    run(
                        openssl,
                        d,
                        &[
                            "x509",
                            "-req",
                            "-in",
                            "b.csr.pem",
                            "-CA",
                            "ca.pem",
                            "-CAkey",
                            "ca.key",
                            "-set_serial",
                            "4",
                            "-days",
                            "2",
                            "-extfile",
                            "ee.ext",
                            "-out",
                            "b.pem",
                        ],
                    );
                    let issued = CertificateDer::from_pem_file(pki.path("b.pem")).unwrap();
                    if !issued
                        .as_ref()
                        .windows(leaf_key.public_key().len())
                        .any(|w| w == leaf_key.public_key())
                    {
                        return Err("the issued certificate lacks the browntls key".into());
                    }
                    validate(&pki, &issued, ml_dsa_provider(), false)
                        .map_err(|e| format!("browntls validation: {e}"))?;

                    // The OpenSSL root's key signs in browntls.
                    let ca_key = SigningKey::from_pkcs8_der(&openssl_pkcs8(d, "ca.key"))
                        .map_err(|e| format!("CA key: {e:?}"))?;
                    let ca_key = Slh(Box::new(ca_key));
                    // The OpenSSL root's subject is `CA_SUBJECT`.
                    let issuer = CA_SUBJECT.trim_start_matches("/CN=");
                    let ee_key = Key::p256();
                    let ee = CertSpec::ee("browntls leaf", issuer, &ee_key).sign(&ca_key);
                    write_pem(openssl, d, "x509", "mixed", &ee);
                    let (ok, out) =
                        try_run(openssl, d, &["verify", "-CAfile", "ca.pem", "mixed.pem"]);
                    if !ok {
                        return Err(format!("openssl verify: {out}"));
                    }
                    Ok(())
                });
                (name, run)
            })
            .collect(),
    );
}
