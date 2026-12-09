//! `browntls connect` and `browntls serve`: a TLS client and server for
//! trying out peers and configurations, over Tokio and `browntls::tokio`.

pub(crate) mod connect;
mod dtls;
mod ech;
mod insecure;
mod psk;
mod resume;
mod revocation;
mod rpk;
pub(crate) mod serve;
mod session;
mod transparency;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use browntls::crypto::{CryptoProvider, SupportedKxGroup, native};
use browntls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use browntls::{CommonState, RootCertStore, SupportedProtocolVersion, version};
use clap::{Args, ValueEnum};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::certinfo;
use crate::error::{Context, Error, Result};
use crate::output::Report;
use crate::x509::name;

/// A TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum TlsVersion {
    /// TLS 1.2 (RFC 5246).
    #[value(name = "1.2")]
    Tls12,
    /// TLS 1.3 (RFC 9846).
    #[value(name = "1.3")]
    Tls13,
}

/// A key exchange group of the native provider by its TLS name, ignoring
/// case: the `NamedGroup` name (`secp384r1MLKEM1024`) or the IANA
/// description (`SecP384r1MLKEM1024`).
fn parse_group(name: &str) -> std::result::Result<&'static dyn SupportedKxGroup, String> {
    native::ALL_KX_GROUPS
        .iter()
        .copied()
        .find(|g| format!("{:?}", g.name()).eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            let known: Vec<String> = native::ALL_KX_GROUPS
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect();
            format!(
                "unknown key exchange group {name:?} (known: {})",
                known.join(", ")
            )
        })
}

/// Protocol choices shared by `connect` and `serve`.
#[derive(Args, Debug)]
pub(crate) struct TlsArgs {
    /// Protocol versions to enable, comma-separated (default: 1.3, the
    /// library's default).
    #[arg(
        long = "tls-version",
        value_enum,
        value_delimiter = ',',
        value_name = "VERSION"
    )]
    versions: Vec<TlsVersion>,
    /// Also offer the classical key exchange groups (X25519, P-256, P-384,
    /// X448, FFDHE) after X25519MLKEM768, the only default group.
    #[arg(long, conflicts_with = "groups")]
    compat_groups: bool,
    /// Key exchange groups in preference order, comma-separated, in place
    /// of the default list: any group of the provider by its TLS name
    /// (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512,
    /// MLKEM768, MLKEM1024, X25519, secp256r1, ...; case-insensitive). The
    /// pure ML-KEM groups are offered only this way.
    #[arg(
        long = "group",
        value_delimiter = ',',
        value_name = "GROUP",
        value_parser = parse_group
    )]
    groups: Vec<&'static dyn SupportedKxGroup>,
    /// Enable every certificate-authenticated suite of the provider,
    /// including the non-preferred ones: TLS 1.3 AES-CCM and AES-CCM-8
    /// (64-bit tag) and, with TLS 1.2, the AES-CBC suites (HMAC-SHA1
    /// included). Without it, TLS 1.2 gets its AEAD suites only.
    #[arg(long)]
    all_suites: bool,
    /// Application protocols (ALPN) in preference order, comma-separated.
    #[arg(long, value_delimiter = ',', value_name = "PROTOCOL")]
    alpn: Vec<String>,
}

impl TlsArgs {
    /// The versions to enable.
    fn versions(&self) -> Vec<&'static SupportedProtocolVersion> {
        if self.versions.is_empty() {
            return browntls::DEFAULT_VERSIONS.to_vec();
        }
        let mut out = Vec::new();
        for v in [TlsVersion::Tls13, TlsVersion::Tls12] {
            if self.versions.contains(&v) {
                out.push(match v {
                    TlsVersion::Tls12 => &version::TLS12,
                    TlsVersion::Tls13 => &version::TLS13,
                });
            }
        }
        out
    }

    /// Whether TLS 1.2 was asked for.
    fn tls12(&self) -> bool {
        self.versions.contains(&TlsVersion::Tls12)
    }

    /// The DTLS versions matching the TLS versions chosen.
    fn dtls_versions(&self) -> browntls::dtls::Versions {
        dtls::versions(
            self.tls12(),
            self.versions.is_empty() || self.versions.contains(&TlsVersion::Tls13),
        )
    }

    /// The native provider with the suites and groups the options ask
    /// for: TLS 1.2 brings its AEAD suites and the classical groups, which
    /// it needs (it has no hybrid group), unless `--group` names the
    /// groups, and `tls12_psk` the TLS 1.2 PSK suites.
    fn provider(&self, tls12_psk: bool) -> Arc<CryptoProvider> {
        use browntls::crypto::native::cipher_suite as cs;
        let mut provider = native::default_provider();
        if self.all_suites {
            provider.cipher_suites = native::ALL_CIPHER_SUITES.to_vec();
        } else if self.versions.contains(&TlsVersion::Tls12) {
            provider.cipher_suites.extend([
                cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ]);
        }
        if tls12_psk {
            provider
                .cipher_suites
                .extend(psk::tls12_suites(self.all_suites));
        }
        if !self.groups.is_empty() {
            provider.kx_groups.clone_from(&self.groups);
        } else if self.compat_groups || self.versions.contains(&TlsVersion::Tls12) {
            provider.kx_groups = native::COMPAT_KX_GROUPS.to_vec();
        }
        Arc::new(provider)
    }

    /// The ALPN protocol names.
    fn alpn(&self) -> Result<Vec<Vec<u8>>> {
        self.alpn
            .iter()
            .map(|p| {
                if p.is_empty() || p.len() > 255 {
                    Err(Error::new(format!(
                        "ALPN protocol {p:?} must be 1 to 255 bytes"
                    )))
                } else {
                    Ok(p.as_bytes().to_vec())
                }
            })
            .collect()
    }
}

/// CA bundles of common systems, tried in order when no `--roots` is
/// given and `SSL_CERT_FILE` is not set.
const SYSTEM_BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
];

/// The trust anchors from `paths`, or from the system's CA bundle.
fn roots(paths: &[PathBuf]) -> Result<RootCertStore> {
    let paths: Vec<PathBuf> = if !paths.is_empty() {
        paths.to_vec()
    } else if let Some(file) = std::env::var_os("SSL_CERT_FILE") {
        vec![PathBuf::from(file)]
    } else {
        let found = SYSTEM_BUNDLES.iter().map(Path::new).find(|p| p.is_file());
        match found {
            Some(p) => vec![p.to_path_buf()],
            None => {
                return Err(Error::new(
                    "no system CA bundle found; give --roots (or set SSL_CERT_FILE)",
                ));
            }
        }
    };
    let mut store = RootCertStore::empty();
    let mut usable = 0;
    for path in &paths {
        for der in certinfo::load_certs(path)? {
            // A bundle may hold a certificate the parser refuses; skip it
            // as other clients do, but fail if none is usable.
            if store.add(CertificateDer::from(der)).is_ok() {
                usable += 1;
            }
        }
    }
    if usable == 0 {
        return Err(Error::new("no usable root certificate"));
    }
    Ok(store)
}

/// A certificate chain file and its private key, in the form the
/// configuration takes.
fn chain_and_key(
    cert: &Path,
    key: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain: Vec<CertificateDer<'static>> = certinfo::load_certs(cert)?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let private = super::key::load_private_key(key)?;
    private.check_tls_usable(key)?;
    let mut pkcs8 = private.to_pkcs8_der()?;
    // Move the encoding rather than copy it: the configuration's key
    // wipes it when dropped (after the provider has loaded it).
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut pkcs8.0)));
    Ok((chain, key))
}

/// A report on the negotiated session and the peer's certificates.
fn session_report(state: &CommonState) -> Report {
    let mut report = Report::new()
        .str(
            "Protocol",
            state
                .protocol_version()
                .map_or_else(|| "(none)".to_owned(), |v| format!("{v:?}")),
        )
        .str(
            "Cipher suite",
            state
                .negotiated_cipher_suite()
                .map_or_else(|| "(none)".to_owned(), |s| format!("{:?}", s.suite())),
        )
        .str(
            "Key exchange",
            state
                .negotiated_key_exchange_group()
                .map_or_else(|| "(none)".to_owned(), |g| format!("{:?}", g.name())),
        )
        .str(
            "ALPN",
            state.alpn_protocol().map_or_else(
                || "(none)".to_owned(),
                |p| String::from_utf8_lossy(p).into_owned(),
            ),
        )
        .str(
            "Handshake",
            state
                .handshake_kind()
                .map_or_else(|| "(none)".to_owned(), |k| format!("{k:?}")),
        );
    let certs = state.peer_certificates().unwrap_or_default();
    // A raw public key (RFC 7250) arrives as a lone SubjectPublicKeyInfo.
    if let [only] = certs
        && certinfo::parse(only).is_err()
        && let Ok(key) = crate::key::PublicKey::from_spki_der(only)
    {
        let sha256 = browntls_crypto::hash::DynHash::digest(
            browntls_crypto::hash::HashAlgorithm::Sha256,
            only,
        );
        return report.str(
            "Peer raw public key",
            format!(
                "{} (SPKI SHA-256 {})",
                key.describe(),
                crate::encoding::colon_hex(sha256.as_ref())
            ),
        );
    }
    report = report.strs(
        "Peer certificates",
        certs.iter().map(|der| match certinfo::parse(der) {
            Ok(cert) => format!(
                "{} (issuer: {})",
                name::format_contents(cert.subject()),
                name::format_contents(cert.issuer())
            ),
            Err(_) => "(unparsable certificate)".to_owned(),
        }),
    );
    report
}

/// Writes the peer's certificates as PEM to `path`.
fn save_peer_certs(state: &CommonState, path: &Path) -> Result<()> {
    let mut pem = String::new();
    let certs = state.peer_certificates().unwrap_or_default();
    for der in certs {
        // A raw public key (RFC 7250) is a lone SubjectPublicKeyInfo.
        let label = if certs.len() == 1
            && certinfo::parse(der).is_err()
            && crate::key::PublicKey::from_spki_der(der).is_ok()
        {
            "PUBLIC KEY"
        } else {
            "CERTIFICATE"
        };
        pem.push_str(&crate::encoding::pem(label, der.as_ref()));
    }
    std::fs::write(path, pem).context(path.display())
}

/// A current-thread Tokio runtime.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("cannot start the I/O runtime: {e}")))
}

/// The error of a failed handshake; a refused peer certificate is a
/// negative result (status 1) rather than a failure.
fn handshake_error(e: &std::io::Error) -> Error {
    let tls = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<browntls::Error>());
    match tls {
        Some(err @ (browntls::Error::InvalidCertificate(_) | browntls::Error::RejectedEch(_))) => {
            Error::negative(format!("handshake failed: {err}"))
        }
        _ => Error::new(format!("handshake failed: {e}")),
    }
}

/// Time allowed for the closing exchange.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Sends `close_notify` and drains what the peer still sends (its own
/// `close_notify`) for a short while.
async fn close<S: AsyncRead + AsyncWrite + Unpin>(tls: &mut S) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, tls.shutdown()).await;
    let mut sink = [0u8; 4096];
    let drain = async { while matches!(tls.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, drain).await;
}

/// Carries standard input to `tls` and `tls` to standard output. The end
/// of standard input sends `close_notify` and keeps reading; the peer's
/// `close_notify` is answered with ours and ends the exchange, even while
/// standard input is still open. A peer that closes the connection
/// without `close_notify` is an error: the data may be truncated.
async fn pump<S: AsyncRead + AsyncWrite + Unpin>(tls: S) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(tls);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut up = vec![0u8; 16 * 1024];
    let mut down = vec![0u8; 16 * 1024];
    let send_error = |e: std::io::Error| Error::new(format!("cannot send: {e}"));
    let mut sending = true;
    loop {
        // Both reads are cancel-safe: a read that loses the race has
        // consumed nothing.
        tokio::select! {
            read = stdin.read(&mut up), if sending => {
                let n = read.map_err(|e| Error::new(format!("standard input: {e}")))?;
                if n == 0 {
                    sending = false;
                    writer.shutdown().await.map_err(send_error)?;
                } else {
                    writer.write_all(&up[..n]).await.map_err(send_error)?;
                    writer.flush().await.map_err(send_error)?;
                }
            }
            read = reader.read(&mut down) => match read {
                Ok(0) => {
                    stdout.flush().await?;
                    if sending {
                        // The peer may already have closed the transport.
                        let _ = tokio::time::timeout(CLOSE_TIMEOUT, writer.shutdown()).await;
                    }
                    return Ok(());
                }
                Ok(n) => {
                    stdout.write_all(&down[..n]).await?;
                    stdout.flush().await?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(Error::new(
                        "the peer closed the connection without close_notify; \
                         the data may be truncated",
                    ));
                }
                Err(e) => return Err(Error::new(format!("cannot receive: {e}"))),
            },
        }
    }
}
