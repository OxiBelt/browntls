//! `browntls cert verify`: certificate path validation with
//! `browntls-pki`, the verifier TLS connections use.

use std::path::PathBuf;

use browntls::pki_types::pem::{self, SectionKind};
use browntls::pki_types::{
    BorrowedCertRevocationList, CertRevocationList, CertificateDer, EndEntityCert,
    ExpirationPolicy, KeyUsage, RevocationCheckDepth, RevocationOptionsBuilder, ServerName,
    TrustAnchor, UnixTime, UnknownStatusPolicy, anchor_from_trusted_cert,
};
use clap::{Args, ValueEnum};

use super::certinfo;
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::{Format, Report};
use crate::x509::ext::Purpose;
use crate::x509::name;
use crate::x509::time::DateTime;

/// How far revocation is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CrlDepth {
    /// The end-entity certificate only.
    EndEntity,
    /// Every certificate of the path except the trust anchor.
    Chain,
}

/// Arguments of `browntls cert verify`.
#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    /// The certificate to verify; further certificates in the same file
    /// are used as intermediates (`-` for standard input).
    #[arg(value_name = "CERT", default_value = "-")]
    cert: PathBuf,
    /// Trusted root certificates (PEM bundle or DER); repeatable.
    #[arg(long = "roots", value_name = "FILE", required = true)]
    roots: Vec<PathBuf>,
    /// Untrusted intermediate certificates; repeatable.
    #[arg(long, value_name = "FILE")]
    intermediates: Vec<PathBuf>,
    /// Also require the certificate to be valid for this DNS name or IP
    /// address (subject alternative names only).
    #[arg(long, value_name = "NAME")]
    hostname: Option<String>,
    /// The extended key usage the certificate must allow (server and
    /// client accept a certificate without the extension).
    #[arg(long, value_enum, default_value_t = Purpose::Server)]
    purpose: Purpose,
    /// Certificate revocation lists to check against; repeatable.
    #[arg(long, value_name = "FILE")]
    crl: Vec<PathBuf>,
    /// Which certificates the CRLs must cover.
    #[arg(long, value_enum, default_value_t = CrlDepth::Chain, requires = "crl")]
    crl_depth: CrlDepth,
    /// Accept a certificate that no given CRL covers.
    #[arg(long, requires = "crl")]
    allow_unknown_status: bool,
    /// Refuse CRLs whose nextUpdate has passed.
    #[arg(long, requires = "crl")]
    enforce_crl_expiry: bool,
    /// Validate at this UTC time (such as 2026-12-05T06:00:00Z) instead of
    /// now.
    #[arg(long, value_name = "TIME")]
    at: Option<String>,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// The required usage for `purpose`.
fn usage(purpose: Purpose) -> KeyUsage {
    const fn kp(arc: u8) -> [u8; 8] {
        [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, arc]
    }
    static CODE_SIGNING: [u8; 8] = kp(3);
    static EMAIL: [u8; 8] = kp(4);
    static TIME_STAMPING: [u8; 8] = kp(8);
    static OCSP_SIGNING: [u8; 8] = kp(9);
    match purpose {
        Purpose::Server => KeyUsage::server_auth(),
        Purpose::Client => KeyUsage::client_auth(),
        Purpose::CodeSigning => KeyUsage::required(&CODE_SIGNING),
        Purpose::Email => KeyUsage::required(&EMAIL),
        Purpose::TimeStamping => KeyUsage::required(&TIME_STAMPING),
        Purpose::OcspSigning => KeyUsage::required(&OCSP_SIGNING),
    }
}

/// Reads the CRLs of a file: `X509 CRL` PEM blocks, or one DER CRL.
pub(crate) fn load_crls(path: &std::path::Path) -> Result<Vec<Vec<u8>>> {
    let data = io::read_object(path)?;
    if !crate::key::is_pem(&data) {
        return Ok(vec![data]);
    }
    let mut out = Vec::new();
    for section in pem::sections(&data) {
        let (kind, der) = section
            .map_err(|e| Error::new(format!("PEM: {e}")))
            .context(path.display())?;
        if kind == SectionKind::Crl {
            out.push(der);
        }
    }
    if out.is_empty() {
        return Err(Error::new("no X509 CRL found").context(path.display()));
    }
    Ok(out)
}

/// Runs `browntls cert verify`.
pub(crate) fn run(args: &VerifyArgs) -> Result<()> {
    let time = match &args.at {
        Some(text) => {
            let t = DateTime::parse_rfc3339(text)?;
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(t.to_unix().unwrap_or(0)))
        }
        None => UnixTime::now(),
    };

    let mut chain = certinfo::load_certs(&args.cert)?;
    let leaf = chain.remove(0);
    for path in &args.intermediates {
        chain.extend(certinfo::load_certs(path)?);
    }
    let intermediates: Vec<CertificateDer<'_>> = chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();

    let mut root_ders = Vec::new();
    for path in &args.roots {
        root_ders.extend(certinfo::load_certs(path)?);
    }
    let root_wrapped: Vec<CertificateDer<'_>> = root_ders
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let anchors: Vec<TrustAnchor<'_>> = root_wrapped
        .iter()
        .map(|c| {
            anchor_from_trusted_cert(c)
                .map_err(|e| Error::new(format!("invalid root certificate: {e}")))
        })
        .collect::<Result<_>>()?;

    let mut crl_ders = Vec::new();
    for path in &args.crl {
        crl_ders.extend(load_crls(path)?);
    }
    let crls: Vec<CertRevocationList<'_>> = crl_ders
        .iter()
        .map(|der| {
            BorrowedCertRevocationList::from_der(der)
                .map(CertRevocationList::from)
                .map_err(|e| Error::new(format!("invalid CRL: {e}")))
        })
        .collect::<Result<_>>()?;
    let crl_refs: Vec<&CertRevocationList<'_>> = crls.iter().collect();
    let revocation = match RevocationOptionsBuilder::new(&crl_refs) {
        Ok(builder) => Some(
            builder
                .with_depth(match args.crl_depth {
                    CrlDepth::EndEntity => RevocationCheckDepth::EndEntity,
                    CrlDepth::Chain => RevocationCheckDepth::Chain,
                })
                .with_status_policy(if args.allow_unknown_status {
                    UnknownStatusPolicy::Allow
                } else {
                    UnknownStatusPolicy::Deny
                })
                .with_expiration_policy(if args.enforce_crl_expiry {
                    ExpirationPolicy::Enforce
                } else {
                    ExpirationPolicy::Ignore
                })
                .build(),
        ),
        Err(_) => None,
    };

    let leaf_der = CertificateDer::from(leaf.as_slice());
    let ee = EndEntityCert::try_from(&leaf_der)
        .map_err(|e| Error::new(format!("invalid certificate: {e}")))?;
    let provider = browntls::crypto::native::default_provider();
    let algs = provider.signature_verification_algorithms.all;
    let path = ee
        .verify_for_usage(
            algs,
            &anchors,
            &intermediates,
            time,
            usage(args.purpose),
            revocation,
            None,
        )
        .map_err(|e| Error::negative(format!("verification failed: {e}")))?;
    if let Some(host) = &args.hostname {
        let name = ServerName::try_from(host.as_str())
            .map_err(|_| Error::new(format!("{host:?} is not a DNS name or IP address")))?;
        ee.verify_is_valid_for_subject_name(&name)
            .map_err(|e| Error::negative(format!("verification failed: {host}: {e}")))?;
    }

    let mut subjects = vec![name::format_contents(ee.subject())];
    for der in path.intermediate_certificates() {
        let cert = certinfo::parse(der)?;
        subjects.push(name::format_contents(cert.subject()));
    }
    subjects.push(name::format_contents(path.anchor().subject.as_ref()));
    let report = Report::new()
        .str("Status", "OK")
        .str("Checked at", DateTime::from_unix(time.as_secs()).rfc3339())
        .strs("Path", subjects)
        .str("Revocation", revocation_policy(args, crl_refs.is_empty()));
    io::write_stdout(report.render(args.format).as_bytes())
}

/// What the revocation check required, for the report: with
/// `--allow-unknown-status` a certificate that no CRL covers passes, so
/// "checked" alone would claim more than was shown.
fn revocation_policy(args: &VerifyArgs, no_crls: bool) -> &'static str {
    if no_crls {
        return "not checked (no --crl)";
    }
    match (args.crl_depth, args.allow_unknown_status) {
        (CrlDepth::Chain, false) => {
            "not revoked (every certificate below the root covered by a CRL)"
        }
        (CrlDepth::EndEntity, false) => "not revoked (the end entity covered by a CRL)",
        (CrlDepth::Chain, true) => "not revoked by the CRLs given (unknown status allowed)",
        (CrlDepth::EndEntity, true) => {
            "end entity not revoked by the CRLs given (unknown status allowed)"
        }
    }
}
