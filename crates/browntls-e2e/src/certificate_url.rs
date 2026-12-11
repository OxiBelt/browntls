//! Client certificate URLs (RFC 6066 §5), TLS 1.2.
//!
//! ```text
//! client --certificate-url URL=PEM      (repeatable) individual_certs:
//!                                       URL names the DER of the first
//!                                       certificate in PEM
//!        --certificate-url-pkipath URL=PEM[,PEM...]
//!                                       pkipath: URL names the PkiPath of
//!                                       the chain (end entity first)
//! server --accept-certificate-url       acknowledge, fetch and verify
//! ```
//!
//! A client with URLs sends a CertificateURL message in place of its
//! `--cert` chain to a server that acknowledged the extension; the hashes
//! are the SHA-1 of the objects as read here.
//!
//! The library fetches nothing: a server pauses with a query, and this
//! module fetches each URL itself with a minimal HTTP/1.0 GET, restricted
//! to what the run needs: the `http` scheme, a host that is the IP address
//! of the connection's own peer (the client publishes its chain at its
//! own address on the run's network), no redirects, a 5-second deadline
//! and the policy's size bound. Anything else is unobtainable. Its
//! `connection` event reports `client_certificate_url`
//! (`individual_certs:N` or `pkipath:1` for the URLs fetched, or `none`).
//!
//! The fetch leaves the port free and ignores the response's
//! Content-Type (RFC 6066 §5 says an HTTP response carries
//! `application/pkix-cert` or `application/pkix-pkipath`): the SHA-1 hash
//! and the chain checks decide.
//! That is enough for test tooling on the run's own Docker network; it is
//! not a fetcher for an application to copy.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use browntls::certificate_url::{
    CertChainType, CertificateUrl, ClientCertificateUrlPolicy, ClientCertificateUrlResponse,
    UrlAndHash, encode_pki_path,
};
use browntls::crypto::native;
use browntls::pki_types::{CertificateDer, PrivateKeyDer};
use browntls::sign::{CertifiedKey, SingleCertAndKey};
use browntls::{ServerConfig, ServerConnection, StreamOwned};

use super::output::Value;
use super::{Options, Result, certs};

const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn enabled(o: &Options) -> bool {
    !o.certificate_urls.is_empty() || o.certificate_url_pkipath.is_some()
}

/// The client's credential: `--cert`/`--key` with the URLs.
pub(super) fn client_resolver(
    o: &Options,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<SingleCertAndKey>> {
    let split = |value: &str| {
        value
            .split_once('=')
            .map(|(url, files)| (url.to_owned(), files.to_owned()))
            .ok_or_else(|| format!("{value:?}: expected URL=PEM"))
    };
    let urls = if let Some(value) = &o.certificate_url_pkipath {
        let (url, files) = split(value)?;
        let mut path = Vec::new();
        for file in files.split(',') {
            path.extend(certs(file)?.into_iter().take(1));
        }
        let object = encode_pki_path(&path).map_err(|e| e.to_string())?;
        CertificateUrl::pkipath(
            UrlAndHash::for_object(url, &object, native::sha1).map_err(|e| e.to_string())?,
        )
    } else {
        let mut entries = Vec::new();
        for value in &o.certificate_urls {
            let (url, file) = split(value)?;
            let cert = certs(&file)?.remove(0);
            entries
                .push(UrlAndHash::for_object(url, &cert, native::sha1).map_err(|e| e.to_string())?);
        }
        CertificateUrl::individual_certs(entries)
    }
    .map_err(|e| e.to_string())?;
    let mut certified =
        CertifiedKey::from_der(chain, key, &o.provider()).map_err(|e| e.to_string())?;
    certified.set_certificate_url(Some(urls));
    Ok(Arc::new(SingleCertAndKey::from(certified)))
}

pub(super) fn server(o: &Options, config: &mut ServerConfig) {
    if o.accept_certificate_url {
        config.client_certificate_url = Some(ClientCertificateUrlPolicy::new(native::sha1));
    }
}

/// Completes a server's handshake, answering a client certificate URL
/// query with the objects fetched. Returns what was fetched, for
/// [`fields`].
pub(super) fn complete_handshake(
    o: &Options,
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
) -> Result<Option<String>> {
    if !o.accept_certificate_url {
        return Ok(None);
    }
    let peer = tls.sock.peer_addr().map_err(|e| e.to_string())?.ip();
    let mut fetched = None;
    while tls.conn.is_handshaking() {
        match tls.conn.complete_io(&mut tls.sock) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let query = tls
                    .conn
                    .pending_client_certificate_url()
                    .ok_or_else(|| format!("handshake: {e}"))?
                    .clone();
                let kind = match query.chain_type() {
                    CertChainType::PkiPath => "pkipath",
                    _ => "individual_certs",
                };
                let objects = query
                    .entries()
                    .iter()
                    .map(|entry| fetch(entry.url(), peer))
                    .collect::<Result<Vec<_>>>();
                let response = match &objects {
                    Ok(objects) => ClientCertificateUrlResponse::Fetched(objects.clone()),
                    Err(_) => ClientCertificateUrlResponse::Unobtainable,
                };
                let resolved = tls
                    .conn
                    .resolve_client_certificate_url(query.id(), response);
                if let Err(err) = resolved {
                    // The alert the library queued.
                    let _ = tls.conn.write_tls(&mut tls.sock);
                    let why = objects
                        .err()
                        .map_or_else(String::new, |e| format!(" ({e})"));
                    return Err(format!("{err}{why}"));
                }
                fetched = Some(format!("{kind}:{}", query.entries().len()));
            }
            Err(e) => return Err(format!("handshake: {e}")),
        }
    }
    Ok(fetched)
}

/// One HTTP/1.0 GET of `url`, from `peer` only.
fn fetch(url: &str, peer: IpAddr) -> Result<Vec<u8>> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("{url}: not an http URL"))?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let addr: SocketAddr = authority
        .parse()
        .or_else(|_| format!("{authority}:80").parse())
        .map_err(|_| format!("{url}: the host is not an IP address"))?;
    if addr.ip() != peer {
        return Err(format!("{url}: refusing a host other than the peer {peer}"));
    }
    let path = if path.is_empty() { "/" } else { path };
    let mut sock =
        TcpStream::connect_timeout(&addr, FETCH_TIMEOUT).map_err(|e| format!("{url}: {e}"))?;
    sock.set_read_timeout(Some(FETCH_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(FETCH_TIMEOUT)))
        .map_err(|e| e.to_string())?;
    sock.write_all(format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\n\r\n").as_bytes())
        .map_err(|e| format!("{url}: {e}"))?;
    // The policy's default bound on the objects, and room for headers.
    let limit = ClientCertificateUrlPolicy::new(native::sha1).max_fetched_len + 4096;
    let mut response = Vec::new();
    sock.take(limit as u64 + 1)
        .read_to_end(&mut response)
        .map_err(|e| format!("{url}: {e}"))?;
    if response.len() > limit {
        return Err(format!("{url}: response too large"));
    }
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("{url}: malformed HTTP response"))?;
    let status = response[..split]
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default();
    // No redirects (RFC 6066 §5): only 200 is an object.
    if !(status.starts_with(b"HTTP/1.0 200") || status.starts_with(b"HTTP/1.1 200")) {
        return Err(format!(
            "{url}: {}",
            String::from_utf8_lossy(status).trim_end()
        ));
    }
    Ok(response[split + 4..].to_vec())
}

/// The `connection` event's field of a server with the extension.
pub(super) fn fields(o: &Options, fetched: Option<String>) -> Vec<(&'static str, Value)> {
    if !o.accept_certificate_url {
        return Vec::new();
    }
    vec![(
        "client_certificate_url",
        fetched.unwrap_or_else(|| "none".to_owned()).into(),
    )]
}
