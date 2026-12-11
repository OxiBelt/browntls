//! OCSP for `connect` (checking the server's certificate) and `serve`
//! (stapling a response).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use browntls::CommonState;
use browntls::client::ServerCertVerifierBuilder;
use browntls::pki_types::ocsp::OcspResponse;
use browntls::revocation::{
    OcspHttpRequest, RevocationDigests, RevocationPolicy, RevocationQuery, RevocationStatus,
};
use browntls::time_provider::DefaultTimeProvider;
use browntls::tokio::TlsConnector;
use browntls::tokio::revocation::{FetchLimits, RevocationFetcher};
use clap::{Args, ValueEnum};

use crate::cmd::ocsp::http;
use crate::error::{Context, Error, Result};
use crate::output::Report;

/// How the server certificate's revocation is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum OcspMode {
    /// Fail the handshake without fresh, authenticated evidence that the
    /// certificate is not revoked.
    Require,
    /// Continue without such evidence, and report the status as
    /// indeterminate. A response saying "revoked" still fails.
    BestEffort,
}

/// The OCSP options of `connect`.
#[derive(Args, Debug)]
pub(crate) struct OcspClientArgs {
    /// Check that the server's certificate is not revoked, with the OCSP
    /// response the server staples (or, with `--ocsp-fetch`, one fetched
    /// from its responder). A certificate with the TLS feature
    /// "Must-Staple" needs a stapled response in either mode. Not with a
    /// PSK, whose handshake has no server certificate to check.
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        conflicts_with_all = ["insecure", "psk_identity", "tls12_psk_identity"]
    )]
    ocsp: Option<OcspMode>,
    /// With `--ocsp`, check the intermediate CA certificates too.
    #[arg(long, requires = "ocsp")]
    ocsp_full_chain: bool,
    /// With `--ocsp`, ask the certificate's OCSP responder (`http://`
    /// only, at most 5 seconds) during the handshake when the server
    /// staples no usable response. The responder's address comes from the
    /// server's certificate: the server chooses where this tool connects.
    #[arg(long, requires = "ocsp")]
    ocsp_fetch: bool,
}

impl OcspClientArgs {
    /// Whether a revocation policy is configured.
    pub(super) fn enabled(&self) -> bool {
        self.ocsp.is_some()
    }

    /// Adds the revocation policy of the options to `builder`.
    pub(super) fn apply(&self, builder: ServerCertVerifierBuilder) -> ServerCertVerifierBuilder {
        let Some(mode) = self.ocsp else {
            return builder;
        };
        let mut policy = RevocationPolicy::new(RevocationDigests::native());
        if mode == OcspMode::BestEffort {
            policy = policy.best_effort();
        }
        if self.ocsp_full_chain {
            policy = policy.check_full_chain();
        }
        if self.ocsp_fetch {
            policy = policy.with_live_ocsp(Arc::new(DefaultTimeProvider));
        }
        builder.with_revocation_policy(policy)
    }

    /// `connector`, answering OCSP queries with the HTTP client when
    /// `--ocsp-fetch` is given.
    pub(super) fn connector(&self, connector: TlsConnector) -> TlsConnector {
        if !self.ocsp_fetch {
            return connector;
        }
        let fetcher = RevocationFetcher::builder(|query: RevocationQuery, limits: FetchLimits| {
            let url = query
                .responder_urls()
                .iter()
                .find(|url| url.starts_with("http://"))
                .cloned();
            let body = query.request_der().to_vec();
            // GET when the URL fits in 255 bytes (RFC 9919 §6).
            let method = url.as_deref().map(|url| match query.http_request(url) {
                Ok(OcspHttpRequest::Get { url }) => Ok(http::Method::Get(url)),
                Ok(_) => Ok(http::Method::Post),
                Err(error) => Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
            });
            async move {
                let (Some(url), Some(method)) = (url, method) else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "the certificate names no http:// OCSP responder",
                    ));
                };
                let method = method?;
                eprintln!("fetching an OCSP response from {}", url.escape_debug());
                http::fetch_ocsp(
                    &url,
                    &method,
                    &body,
                    false,
                    limits.max_response_len,
                    limits.deadline,
                )
                .await
            }
        })
        .deadline(Duration::from_secs(5))
        .build();
        connector.revocation_fetcher(Arc::new(fetcher))
    }
}

/// Adds the revocation status established for the peer, if a policy ran.
pub(super) fn report(report: Report, state: &CommonState) -> Report {
    match state.peer_revocation_status() {
        Some(RevocationStatus::Good) => report.str("Revocation", "good"),
        Some(RevocationStatus::Indeterminate) => {
            report.str("Revocation", "indeterminate (best effort)")
        }
        Some(other) => report.str("Revocation", format!("{other:?}")),
        None => report,
    }
}

/// The OCSP option of `serve`.
#[derive(Args, Debug)]
pub(crate) struct OcspServerArgs {
    /// Staple this DER OCSP response for the end-entity certificate to
    /// handshakes whose client asks for one (`status_request`). It is
    /// checked to parse, not to be current or about the certificate.
    #[arg(long, value_name = "FILE", requires = "cert")]
    ocsp_response: Option<PathBuf>,
}

impl OcspServerArgs {
    /// The response to staple, read and parsed, or empty.
    pub(super) fn response(&self) -> Result<Vec<u8>> {
        let Some(path) = &self.ocsp_response else {
            return Ok(Vec::new());
        };
        read_response(path)
    }
}

/// Reads a DER OCSP response and checks that it parses.
fn read_response(path: &Path) -> Result<Vec<u8>> {
    let der = crate::io::read_object(path)?;
    OcspResponse::from_der(&der)
        .map_err(|e| Error::new(format!("not an OCSP response: {e:?}")))
        .context(path.display())?;
    Ok(der)
}
