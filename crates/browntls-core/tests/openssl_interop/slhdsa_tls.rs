//! TLS 1.3 against `openssl s_server` and `openssl s_client` with
//! certificates an SLH-DSA CA issued (RFC 9909), through the native
//! provider's defaults: OpenSSL generates the SLH-DSA root and the ECDSA
//! P-256 or ML-DSA end entities, browntls validates the server's or the
//! client's path up to the SLH-DSA root, and OpenSSL validates the
//! browntls peer's. The end entities sign the handshake; browntls
//! implements no SLH-DSA TLS signature scheme.
//!
//! The cases need SLH-DSA in OpenSSL and are skipped like those of
//! `slhdsa.rs`.

use browntls_core::{CertificateError, Error};
use browntls_crypto::slhdsa::ParameterSet;

use super::mldsa::{
    Case, Side, browntls_client, classical_provider, openssl_client, refused, run_all,
};
use super::slhdsa::{openssl_pki, openssl_with_slh_dsa_or_skip};
use super::*;

/// The SLH-DSA root and end-entity key type of each hierarchy.
///
/// With `-CAfile`, OpenSSL sends the root after the end entity, and a
/// TLS 1.3 `Certificate` message holds two SLH-DSA signatures (17 KB each
/// at SLH-DSA-SHA2-128f, 36 KB at -192f, 50 KB at -256f). browntls accepts
/// handshake messages of at most 64 KiB, so the sets here keep the
/// message below that; at -192f and -256f the handshake fails with
/// `HandshakePayloadTooLarge`.
const CASES: [(ParameterSet, KeyType); 3] = [
    (ParameterSet::Sha2_128f, KeyType::EcdsaP256),
    (ParameterSet::Shake128s, KeyType::MlDsa44),
    (ParameterSet::Sha2_192s, KeyType::MlDsa65),
];

/// One hierarchy per case, shared by every test in the process.
fn slh_pki(openssl: &Path, root: ParameterSet, ee: KeyType) -> Arc<Pki> {
    type Cache = Vec<((ParameterSet, KeyType), Arc<Pki>)>;
    static CACHE: Mutex<Cache> = Mutex::new(Vec::new());
    let mut cache = CACHE.lock().unwrap();
    if let Some((_, p)) = cache.iter().find(|(k, _)| *k == (root, ee)) {
        return p.clone();
    }
    let p = Arc::new(openssl_pki(openssl, root, None, ee));
    cache.push(((root, ee), p.clone()));
    p
}

/// The name of a case.
fn case_name(root: ParameterSet, ee: KeyType, client_auth: bool) -> String {
    format!(
        "{} CA, {ee:?} end entities, client_auth={client_auth}",
        root.name()
    )
}

/// browntls client (defaults) against `s_server` with and without client
/// authentication.
#[test]
fn browntls_client_with_openssl_server_slh_dsa_ca() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    let mut cases: Vec<Case<'_>> = Vec::new();
    for (root, ee) in CASES {
        for client_auth in [false, true] {
            cases.push((
                case_name(root, ee, client_auth),
                Box::new(move || {
                    let pki = slh_pki(openssl, root, ee);
                    let ca = pki.path("ca.pem");
                    let mut extra = Vec::new();
                    if client_auth {
                        extra.extend_from_slice(&[
                            "-Verify",
                            "1",
                            "-verify_return_error",
                            "-CAfile",
                            &ca,
                        ]);
                    }
                    let (result, _, _) =
                        browntls_client(openssl, &pki, &extra, &Side::opt_in(client_auth));
                    result
                }),
            ));
        }
    }
    run_all(cases);
}

/// `s_client` against a browntls server (defaults) with and without
/// client authentication.
#[test]
fn openssl_client_with_browntls_server_slh_dsa_ca() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    let mut cases: Vec<Case<'_>> = Vec::new();
    for (root, ee) in CASES {
        for client_auth in [false, true] {
            cases.push((
                case_name(root, ee, client_auth),
                Box::new(move || {
                    let pki = slh_pki(openssl, root, ee);
                    let (cert, key) = (pki.path("client.pem"), pki.path("client.key"));
                    let mut extra = Vec::new();
                    if client_auth {
                        extra.extend_from_slice(&["-cert", &cert, "-key", &key]);
                    }
                    let server_key = pki.chain("server").1;
                    let (result, _) = openssl_client(
                        openssl,
                        &pki,
                        server_key,
                        &extra,
                        &Side::opt_in(client_auth),
                    );
                    result
                }),
            ));
        }
    }
    run_all(cases);
}

/// With the classical verification table, a browntls client refuses the
/// server's path as unsupported.
#[test]
fn slh_dsa_ca_turned_off_is_refused() {
    let Some(openssl) = openssl_with_slh_dsa_or_skip() else {
        return;
    };
    let (root, ee) = CASES[0];
    let pki = slh_pki(openssl, root, ee);
    let side = Side {
        provider: classical_provider(),
        ..Side::opt_in(false)
    };
    let (result, _, tls_error) = browntls_client(openssl, &pki, &[], &side);
    refused(result, "UnsupportedSignatureAlgorithm");
    assert_eq!(
        tls_error,
        Some(Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithm
        ))
    );
}
