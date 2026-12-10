//! Exported authenticators (RFC 9261) on the blocking `client` and `server`
//! streams, right after the handshake and before the request line.
//!
//! ```text
//! --ea request|answer|decline|spontaneous|receive
//! --ea-cert FILE --ea-key FILE   (the authenticator's identity)
//! --ea-scheme NAME               (repeatable: our request's
//!                                 signature_algorithms, browntls `Debug`
//!                                 names; the verifier's otherwise)
//! --ea-empty-context             (our request's context is empty, which
//!                                 RFC 9261 §4 allows; random otherwise)
//! ```
//!
//! Each message travels as one line of lowercase hex over the TLS
//! connection:
//!
//! - `request`: send a request (a client's `ClientCertificateRequest`, a
//!   server's `CertificateRequest`) with a fresh random context (empty
//!   with `--ea-empty-context`), read the peer's authenticator and validate
//!   it;
//! - `answer`: read the peer's request and answer it with `--ea-cert`;
//! - `decline`: answer the peer's request with an empty authenticator;
//! - `spontaneous` (server): send an authenticator without a request;
//! - `receive` (client): validate the server's spontaneous authenticator.
//!
//! The `connection` event then reports `exported_authenticator`:
//! `validated` (with `exported_authenticator_certificates` and whether the
//! end entity is the handshake's, `exported_authenticator_handshake_cert`),
//! `empty` (the peer declined), `rejected` (with the error as
//! `exported_authenticator_error`; the connection goes on), `answered`,
//! `declined` or `sent`.

use std::io::Write;
use std::net::TcpStream;

use browntls::exported_authenticator::AuthenticatorRequestExtensions;
use browntls::pki_types::pem::PemObject;
use browntls::pki_types::{CertificateDer, PrivateKeyDer};
use browntls::sign::CertifiedKey;
use browntls::{
    ClientConnection, ConnectionCommon, ServerConnection, SideData, SignatureScheme, StreamOwned,
};

use super::output::Value;
use super::{Options, Result, read_line};

/// The schemes `--ea-scheme` names.
const SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::ED25519,
    SignatureScheme::ED448,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// The length of the contexts of our requests.
const CONTEXT_LEN: usize = 32;

type Fields = Vec<(&'static str, Value)>;

pub(crate) fn parse_scheme(name: &str) -> Result<SignatureScheme> {
    SCHEMES
        .iter()
        .find(|s| format!("{s:?}") == name)
        .copied()
        .ok_or_else(|| format!("unknown signature scheme {name:?}"))
}

/// Checks the `--ea` options of `command` and the streams they need.
pub(crate) fn check(o: &Options, command: &str) -> Result<()> {
    let Some(mode) = o.ea.as_deref() else {
        if o.ea_cert.is_some() || !o.ea_schemes.is_empty() || o.ea_empty_context {
            return Err("--ea-cert, --ea-scheme and --ea-empty-context need --ea".into());
        }
        return Ok(());
    };
    let known = match command {
        "client" => ["request", "answer", "decline", "receive"].contains(&mode),
        "server" => ["request", "answer", "decline", "spontaneous"].contains(&mode),
        _ => false,
    };
    if !known {
        return Err(format!("{command} --ea {mode} is not supported"));
    }
    if matches!(mode, "answer" | "spontaneous") != o.ea_cert.is_some() {
        return Err("--ea-cert and --ea-key go with --ea answer|spontaneous only".into());
    }
    if o.ea_cert.is_some() != o.ea_key.is_some() {
        return Err("--ea-cert and --ea-key go together".into());
    }
    if (!o.ea_schemes.is_empty() || o.ea_empty_context) && mode != "request" {
        return Err("--ea-scheme and --ea-empty-context go with --ea request".into());
    }
    if o.async_io || o.unbuffered_io {
        return Err("--ea needs the blocking streams".into());
    }
    Ok(())
}

fn identity(o: &Options) -> Result<CertifiedKey> {
    let (Some(cert), Some(key)) = (&o.ea_cert, &o.ea_key) else {
        return Err("--ea-cert and --ea-key are required".into());
    };
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e:?}"))?;
    CertifiedKey::from_der(super::certs(cert)?, key, &o.provider()).map_err(|e| e.to_string())
}

fn context(o: &Options) -> Result<Vec<u8>> {
    if o.ea_empty_context {
        return Ok(Vec::new());
    }
    let mut context = vec![0u8; CONTEXT_LEN];
    o.provider()
        .secure_random
        .fill(&mut context)
        .map_err(|e| format!("random context: {e:?}"))?;
    Ok(context)
}

fn extensions(o: &Options) -> AuthenticatorRequestExtensions {
    AuthenticatorRequestExtensions {
        signature_schemes: (!o.ea_schemes.is_empty()).then(|| o.ea_schemes.clone()),
        certificate_authorities: None,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(line: &str) -> Result<Vec<u8>> {
    if !line.len().is_multiple_of(2) || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("exported authenticator: not a hex line".into());
    }
    (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn send<C, S>(tls: &mut StreamOwned<C, TcpStream>, message: &[u8]) -> Result<()>
where
    C: std::ops::DerefMut + std::ops::Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    tls.write_all(format!("{}\n", to_hex(message)).as_bytes())
        .and_then(|()| tls.flush())
        .map_err(|e| format!("exported authenticator: write: {e}"))
}

fn receive<C, S>(tls: &mut StreamOwned<C, TcpStream>) -> Result<Vec<u8>>
where
    C: std::ops::DerefMut + std::ops::Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    from_hex(&read_line(tls).map_err(|e| format!("exported authenticator: {e}"))?)
}

fn handshake<C, S>(tls: &mut StreamOwned<C, TcpStream>) -> Result<()>
where
    C: std::ops::DerefMut + std::ops::Deref<Target = ConnectionCommon<S>>,
    S: SideData,
{
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake: {e}"))?;
    }
    Ok(())
}

/// The fields of a validation's outcome; a failed validation is reported,
/// not returned as an error.
fn validated(
    result: std::result::Result<Option<Vec<CertificateDer<'static>>>, browntls::Error>,
    handshake: Option<&CertificateDer<'_>>,
) -> Fields {
    match result {
        Ok(Some(chain)) => vec![
            ("exported_authenticator", "validated".into()),
            (
                "exported_authenticator_certificates",
                Value::Num(chain.len()),
            ),
            (
                "exported_authenticator_handshake_cert",
                Value::Bool(chain.first() == handshake),
            ),
        ],
        Ok(None) => vec![("exported_authenticator", "empty".into())],
        Err(e) => vec![
            ("exported_authenticator", "rejected".into()),
            ("exported_authenticator_error", e.to_string().into()),
        ],
    }
}

/// The client's exchange (none without `--ea`).
pub(crate) fn client(
    o: &Options,
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
) -> Result<Fields> {
    let Some(mode) = o.ea.as_deref() else {
        return Ok(Vec::new());
    };
    handshake(tls)?;
    let peer = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .cloned();
    Ok(match mode {
        "request" => {
            let request = tls
                .conn
                .request_authenticator(&context(o)?, &extensions(o))
                .map_err(|e| format!("authenticator request: {e}"))?;
            send(tls, &request)?;
            let authenticator = receive(tls)?;
            let result = tls
                .conn
                .validate_authenticator(Some(&request), &authenticator);
            validated(result, peer.as_ref())
        }
        "receive" => {
            let authenticator = receive(tls)?;
            let result = tls.conn.validate_authenticator(None, &authenticator);
            validated(result, peer.as_ref())
        }
        _ => {
            let request = receive(tls)?;
            let key = if mode == "answer" {
                Some(identity(o)?)
            } else {
                None
            };
            let authenticator = tls
                .conn
                .authenticator(&request, key.as_ref())
                .map_err(|e| format!("authenticator: {e}"))?;
            send(tls, &authenticator)?;
            vec![(
                "exported_authenticator",
                if key.is_some() {
                    "answered"
                } else {
                    "declined"
                }
                .into(),
            )]
        }
    })
}

/// The server's exchange (none without `--ea`).
pub(crate) fn server(
    o: &Options,
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
) -> Result<Fields> {
    let Some(mode) = o.ea.as_deref() else {
        return Ok(Vec::new());
    };
    handshake(tls)?;
    let peer = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .cloned();
    Ok(match mode {
        "request" => {
            let request = tls
                .conn
                .request_authenticator(&context(o)?, &extensions(o))
                .map_err(|e| format!("authenticator request: {e}"))?;
            send(tls, &request)?;
            let authenticator = receive(tls)?;
            let result = tls.conn.validate_authenticator(&request, &authenticator);
            validated(result, peer.as_ref())
        }
        "spontaneous" => {
            let authenticator = tls
                .conn
                .authenticator(None, Some(&identity(o)?))
                .map_err(|e| format!("authenticator: {e}"))?;
            send(tls, &authenticator)?;
            vec![("exported_authenticator", "sent".into())]
        }
        _ => {
            let request = receive(tls)?;
            let key = if mode == "answer" {
                Some(identity(o)?)
            } else {
                None
            };
            let authenticator = tls
                .conn
                .authenticator(Some(&request), key.as_ref())
                .map_err(|e| format!("authenticator: {e}"))?;
            send(tls, &authenticator)?;
            vec![(
                "exported_authenticator",
                if key.is_some() {
                    "answered"
                } else {
                    "declined"
                }
                .into(),
            )]
        }
    })
}
