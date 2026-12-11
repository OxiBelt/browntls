//! Stapled responses produced and served by OpenSSL.
//!
//! OpenSSL 3.6 and later staple a configured response only when one of its
//! `SingleResponse`s names the served certificate's serial number and issuer
//! name hash (`ossl_get_ocsp_response`), and otherwise send no status at all.
//! A response for another serial number therefore never reaches browntls
//! there; the client then has no staple and fails closed. The look-alike
//! issuer case keeps a mismatched response on the wire with every OpenSSL
//! version: it names the served serial number under an issuer with the same
//! name but another key, which that check cannot tell apart and browntls
//! must reject by the issuer key hash.

use browntls_core::client::WebPkiServerVerifier;
use browntls_core::revocation::{RevocationDigests, RevocationPolicy, RevocationStatus};
use browntls_core::{CertificateError, Error};

use super::{
    Arc, CA_SUBJECT, ClientConfig, ClientConnection, KeyType, STEP, ServerName,
    SupportedProtocolVersion, TcpStream, TempDir, compat_provider, finish, openssl_major_minor,
    openssl_or_skip, pki, run, start_s_server, version,
};

/// Which certificate the OpenSSL-generated response names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    /// The served certificate.
    Served,
    /// The client certificate: same issuer, another serial number.
    OtherSerial,
    /// The served serial number under a look-alike issuer: a self-signed CA
    /// with the real CA's subject name and another key. The real CA signs
    /// the response, so only the `CertID` issuer key hash is wrong.
    LookalikeIssuer,
}

fn stapled(version: &'static SupportedProtocolVersion, tls_arg: &str, named: Named) {
    let Some(openssl) = openssl_or_skip() else {
        return;
    };
    let issuer = pki(openssl, KeyType::EcdsaP256);
    let tmp = TempDir::new();
    let ca = issuer.path("ca.pem");
    let ca_key = issuer.path("ca.key");
    let server = issuer.path("server.pem");
    let server_key = issuer.path("server.key");
    let (response_cert, serial) = match named {
        Named::Served | Named::LookalikeIssuer => (server.clone(), "02"),
        Named::OtherSerial => (issuer.path("client.pem"), "03"),
    };
    let response_issuer = if named == Named::LookalikeIssuer {
        let mut genpkey = vec!["genpkey"];
        genpkey.extend_from_slice(KeyType::EcdsaP256.genpkey());
        genpkey.extend_from_slice(&["-out", "lookalike.key"]);
        run(openssl, &tmp.0, &genpkey);
        let mut req = vec![
            "req",
            "-x509",
            "-new",
            "-key",
            "lookalike.key",
            "-subj",
            CA_SUBJECT,
            "-days",
            "2",
            "-out",
            "lookalike.pem",
        ];
        req.extend_from_slice(KeyType::EcdsaP256.sign_args());
        run(openssl, &tmp.0, &req);
        tmp.0.join("lookalike.pem").to_str().unwrap().to_owned()
    } else {
        ca.clone()
    };
    std::fs::write(
        tmp.0.join("index"),
        format!("V\t490101000000Z\t\t{serial}\tunknown\t/CN=localhost\n"),
    )
    .unwrap();
    run(
        openssl,
        &tmp.0,
        &[
            "ocsp",
            "-index",
            "index",
            "-rsigner",
            &ca,
            "-rkey",
            &ca_key,
            "-CA",
            &response_issuer,
            "-issuer",
            &response_issuer,
            "-cert",
            &response_cert,
            "-ndays",
            "1",
            "-respout",
            "response.der",
        ],
    );
    let response = tmp.0.join("response.der").to_str().unwrap().to_owned();
    let (child, rx, port) = start_s_server(
        openssl,
        &|accept| {
            [
                "s_server",
                "-accept",
                accept,
                "-naccept",
                "1",
                "-rev",
                "-cert",
                &server,
                "-key",
                &server_key,
                "-status_file",
                &response,
                tls_arg,
            ]
            .into_iter()
            .map(String::from)
            .collect()
        },
        &[],
    )
    .unwrap();

    let provider = Arc::new(compat_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(issuer.roots(), provider.clone())
        .with_revocation_policy(RevocationPolicy::new(RevocationDigests::native()))
        .build()
        .unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut conn =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut socket = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    socket.set_read_timeout(Some(STEP)).unwrap();
    socket.set_write_timeout(Some(STEP)).unwrap();
    let result = conn.complete_io(&mut socket);
    let status = conn.peer_revocation_status();
    if result.is_ok() {
        conn.send_close_notify();
        let _ = conn.complete_io(&mut socket);
    }
    drop(socket);
    let (_, out, err) = finish(child, Some(rx));
    // OpenSSL 3.6 and later withhold a response for another serial number
    // (see the module documentation), so no staple arrives.
    let withheld =
        named == Named::OtherSerial && openssl_major_minor(openssl).is_some_and(|v| v >= (3, 6));
    let expected = match named {
        Named::Served => {
            assert!(result.is_ok(), "{result:?}\n{out}\n{err}");
            assert_eq!(status, Some(RevocationStatus::Good));
            return;
        }
        _ if withheld => CertificateError::UnknownRevocationStatus,
        Named::OtherSerial | Named::LookalikeIssuer => CertificateError::InvalidOcspResponse,
    };
    let tls = result.unwrap_err();
    assert_eq!(
        tls.get_ref().and_then(|err| err.downcast_ref::<Error>()),
        Some(&Error::InvalidCertificate(expected)),
        "{tls:?}\n{out}\n{err}",
    );
}

#[test]
fn openssl_generated_tls13_staple() {
    stapled(&version::TLS13, "-tls1_3", Named::Served);
}

#[cfg(feature = "tls12")]
#[test]
fn openssl_generated_tls12_staple() {
    stapled(&version::TLS12, "-tls1_2", Named::Served);
}

#[test]
fn openssl_generated_staple_for_another_certificate_is_rejected() {
    stapled(&version::TLS13, "-tls1_3", Named::OtherSerial);
}

#[test]
fn openssl_generated_staple_from_a_lookalike_issuer_is_rejected() {
    stapled(&version::TLS13, "-tls1_3", Named::LookalikeIssuer);
}

#[cfg(feature = "tls12")]
#[test]
fn openssl_generated_tls12_staple_from_a_lookalike_issuer_is_rejected() {
    stapled(&version::TLS12, "-tls1_2", Named::LookalikeIssuer);
}
