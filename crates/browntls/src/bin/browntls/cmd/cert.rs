//! `browntls cert`: creating, issuing and inspecting X.509 certificates.

use std::path::PathBuf;

use browntls::pki_types::extensions::KeyUsageBit;
use browntls::pki_types::{CertificateDer, UnixTime, subject_public_keys_match, unsigned};
use clap::{Args, Subcommand};

use super::csr::{SubjectArgs, write_object};
use super::key::{HashPaddingArgs, load_private_key, load_public_key};
use super::{OutputArgs, certinfo};
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::Format;
use crate::x509::build::{self, CertFields};
use crate::x509::ext::{self, Purpose, San};
use crate::x509::name;
use crate::x509::time::NO_EXPIRY;

/// `browntls cert` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum CertCommand {
    /// Create a self-signed certificate (a root CA, or a leaf for testing).
    SelfSigned(SelfSignedArgs),
    /// Issue a certificate for a request, signed by a CA certificate's key.
    Issue(IssueArgs),
    /// Create an unsigned certificate (RFC 9925), such as a trust anchor.
    Unsigned(UnsignedArgs),
    /// Show the contents of certificates.
    Inspect(InspectArgs),
    /// Validate a certificate path to trusted roots, as TLS clients do.
    Verify(super::verify::VerifyArgs),
}

/// Default validity of a certificate that is not a CA's, in days.
const DEFAULT_DAYS: u32 = 365;
/// Default validity of a CA certificate, in days.
const DEFAULT_CA_DAYS: u32 = 3650;

/// What a certificate may be used for.
#[derive(Args, Clone, Debug)]
pub(crate) struct ProfileArgs {
    /// Validity in days from now (default: 365, or 3650 for a CA; an
    /// issued certificate's default ends with the CA's at the latest).
    #[arg(long, value_name = "DAYS")]
    days: Option<u32>,
    /// Make a CA certificate (basicConstraints cA, keyCertSign and
    /// cRLSign).
    #[arg(long)]
    ca: bool,
    /// For a CA: the most intermediate CAs allowed below it (when
    /// issuing, below the issuer's limit; default one less than it).
    #[arg(long, value_name = "N", requires = "ca")]
    path_len: Option<u8>,
    /// Extended key usages, comma-separated (default for a non-CA
    /// certificate: server,client; none for a CA).
    #[arg(long, value_enum, value_delimiter = ',', value_name = "PURPOSE")]
    ext_key_usage: Vec<Purpose>,
    /// OCSP responder URL (`http://`) to name in the authority
    /// information access extension; repeatable.
    #[arg(long, value_name = "URL")]
    ocsp_url: Vec<String>,
    /// Require a stapled OCSP response in TLS ("OCSP Must-Staple", the TLS
    /// feature extension of RFC 7633).
    #[arg(long)]
    must_staple: bool,
}

/// Arguments of `browntls cert self-signed`.
#[derive(Args, Debug)]
pub(crate) struct SelfSignedArgs {
    /// The private key of the subject, which also signs.
    #[arg(short, long, value_name = "KEY")]
    key: PathBuf,
    #[command(flatten)]
    subject: SubjectArgs,
    #[command(flatten)]
    profile: ProfileArgs,
    #[command(flatten)]
    scheme: HashPaddingArgs,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls cert issue`.
#[derive(Args, Debug)]
pub(crate) struct IssueArgs {
    /// The certification request (its signature is checked).
    #[arg(long, value_name = "CSR")]
    csr: PathBuf,
    /// The issuing CA certificate.
    #[arg(long, value_name = "CERT")]
    ca_cert: PathBuf,
    /// The issuing CA's private key.
    #[arg(long, value_name = "KEY")]
    ca_key: PathBuf,
    /// Replace the requested subject and subject alternative names (by
    /// default the request's are used).
    #[command(flatten)]
    subject: SubjectArgs,
    #[command(flatten)]
    profile: ProfileArgs,
    #[command(flatten)]
    scheme: HashPaddingArgs,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls cert unsigned`.
#[derive(Args, Debug)]
pub(crate) struct UnsignedArgs {
    /// The subject's key: a public key, or the public half of a private
    /// key. Nothing is signed with it.
    #[arg(short, long, value_name = "KEY")]
    key: PathBuf,
    #[command(flatten)]
    subject: SubjectArgs,
    #[command(flatten)]
    profile: ProfileArgs,
    /// Name the placeholder issuer of RFC 9925 section 3.2
    /// (`1.3.6.1.5.5.7.25.1=#0C00`) instead of repeating the subject
    /// (always done for an empty subject).
    #[arg(long)]
    placeholder_issuer: bool,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls cert inspect`.
#[derive(Args, Debug)]
pub(crate) struct InspectArgs {
    /// The certificate file, PEM or DER (`-` for standard input).
    #[arg(value_name = "CERT", default_value = "-")]
    cert: PathBuf,
    /// Show every certificate of a PEM file, not only the first.
    #[arg(long)]
    all: bool,
    /// The report format (with --all and json: one object per line).
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls cert`.
pub(crate) fn run(command: &CertCommand) -> Result<()> {
    match command {
        CertCommand::SelfSigned(args) => self_signed(args),
        CertCommand::Issue(args) => issue(args),
        CertCommand::Unsigned(args) => unsigned(args),
        CertCommand::Inspect(args) => inspect(args),
        CertCommand::Verify(args) => super::verify::run(args),
    }
}

/// The validity period of `days` days from now (the profile's default
/// when absent).
fn validity(days: Option<u32>, ca: bool) -> Result<(u64, u64)> {
    let days = days.unwrap_or(if ca { DEFAULT_CA_DAYS } else { DEFAULT_DAYS });
    if days == 0 {
        return Err(Error::new("--days must be at least 1"));
    }
    let now = UnixTime::now().as_secs();
    let end = now.saturating_add(u64::from(days) * 86_400);
    Ok((now, end.min(NO_EXPIRY)))
}

/// The subject alternative names to use: the given ones, or for a
/// non-CA certificate without any, the common name when it is a DNS name
/// or an IP address (TLS clients match names against the SANs only).
fn effective_sans(sans: Vec<San>, common_name: Option<&str>, ca: bool) -> Vec<San> {
    if !sans.is_empty() || ca {
        return sans;
    }
    common_name
        .and_then(|cn| San::parse(cn).ok())
        .filter(|san| matches!(san, San::Dns(_) | San::Ip(_)))
        .into_iter()
        .collect()
}

/// The extensions of a certificate with `profile` for the key `spki`,
/// issued by the key `authority_id` names (none for an unsigned
/// certificate, RFC 9925 section 3.3).
fn extensions(
    profile: &ProfileArgs,
    sans: &[San],
    empty_subject: bool,
    spki: &[u8],
    authority_id: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    if profile.ca {
        out.push(ext::basic_constraints(true, profile.path_len));
    }
    out.push(ext::key_usage(profile.ca));
    let purposes = if profile.ext_key_usage.is_empty() && !profile.ca {
        vec![Purpose::Server, Purpose::Client]
    } else {
        profile.ext_key_usage.clone()
    };
    if !purposes.is_empty() {
        out.push(ext::ext_key_usage(&purposes));
    }
    if !sans.is_empty() {
        out.push(ext::subject_alt_name(sans, empty_subject));
    } else if empty_subject {
        return Err(Error::new(
            "a certificate needs a --subject or at least one --san",
        ));
    }
    out.push(ext::subject_key_identifier(&ext::key_identifier(spki)?));
    if let Some(id) = authority_id {
        out.push(ext::authority_key_identifier(id));
    }
    if !profile.ocsp_url.is_empty() {
        for url in &profile.ocsp_url {
            ext::check_ocsp_url(url)?;
        }
        out.push(ext::ocsp_responders(&profile.ocsp_url));
    }
    if profile.must_staple {
        out.push(ext::must_staple());
    }
    Ok(out)
}

/// Parses the certificate just built, as a relying party would, and
/// writes it.
fn finish(der: &[u8], output: &OutputArgs, as_der: bool) -> Result<()> {
    certinfo::parse(&CertificateDer::from(der))
        .context("internal error: the certificate does not parse")?;
    write_object(output, "CERTIFICATE", der, as_der)
}

fn self_signed(args: &SelfSignedArgs) -> Result<()> {
    let key = load_private_key(&args.key)?;
    let (subject, sans) = args.subject.parse()?;
    let spki = key.public_key().to_spki_der()?;
    let sans = effective_sans(sans, subject.common_name.as_deref(), args.profile.ca);
    let id = ext::key_identifier(&spki)?;
    let (not_before, not_after) = validity(args.profile.days, args.profile.ca)?;
    let fields = CertFields {
        extensions: extensions(
            &args.profile,
            &sans,
            subject.der.len() <= 2,
            &spki,
            Some(&id),
        )?,
        issuer: subject.der.clone(),
        subject: subject.der,
        serial: build::random_serial()?,
        not_before,
        not_after,
        spki,
    };
    let der = build::certificate(&fields, &key, &args.scheme.options())?;
    finish(&der, &args.output, args.der)
}

fn issue(args: &IssueArgs) -> Result<()> {
    let request = super::csr::load_for_use(&args.csr)?;
    let ca_key = load_private_key(&args.ca_key)?;
    let ca_certs = certinfo::load_certs(&args.ca_cert)?;
    let ca_der = CertificateDer::from(ca_certs[0].as_slice());
    let ca = certinfo::parse(&ca_der).context(args.ca_cert.display())?;

    // The CA certificate must be one, and must belong to the key given.
    let ca_spki = ca.subject_public_key_info();
    let own_spki = ca_key.public_key().to_spki_der()?;
    if !subject_public_keys_match(ca_spki.as_ref(), &own_spki).unwrap_or(false) {
        return Err(Error::new("--ca-key is not the key of --ca-cert"));
    }
    let constraints = ca.basic_constraints();
    if !constraints.is_some_and(|b| b.ca) {
        return Err(Error::new(
            "--ca-cert is not a CA certificate (no basicConstraints cA)",
        ));
    }
    if ca
        .key_usage()
        .is_some_and(|ku| !ku.contains(KeyUsageBit::KeyCertSign))
    {
        return Err(Error::new(
            "--ca-cert's key usage does not include keyCertSign",
        ));
    }
    let mut profile = args.profile.clone();
    if let (true, Some(limit)) = (profile.ca, constraints.and_then(|b| b.path_len_constraint)) {
        // A CA below one with path length `limit` can allow at most
        // `limit - 1` more below itself (RFC 5280 §4.2.1.9).
        let Some(most) = limit.checked_sub(1) else {
            return Err(Error::new(
                "--ca-cert allows no intermediate CA below it (path length 0)",
            ));
        };
        if *profile.path_len.get_or_insert(most) > most {
            return Err(Error::new(format!(
                "--path-len must be at most {most} below --ca-cert (path length {limit})"
            )));
        }
    }

    let (subject_der, sans) = if args.subject.subject.is_some() || !args.subject.sans.is_empty() {
        let (subject, sans) = args.subject.parse()?;
        let subject_der = if args.subject.subject.is_some() {
            subject.der
        } else {
            request.subject.clone()
        };
        (
            subject_der,
            if sans.is_empty() {
                request.sans.clone()
            } else {
                sans
            },
        )
    } else {
        (request.subject.clone(), request.sans.clone())
    };
    if args.subject.subject.is_none() {
        // The request's subject goes into the certificate as it is, so it
        // must pass the checks of --subject.
        name::check_der(&subject_der)
            .context("the request's subject (replace it with --subject)")?;
    }
    let common_name = name::common_name(&subject_der);
    let sans = effective_sans(sans, common_name.as_deref(), args.profile.ca);
    let (not_before, mut not_after) = validity(profile.days, profile.ca)?;
    let ca_not_after = ca.not_after().as_secs();
    if not_after > ca_not_after {
        if profile.days.is_some() {
            return Err(Error::new(
                "the certificate would outlive --ca-cert; use fewer --days",
            ));
        }
        // The default validity ends with the CA's.
        not_after = ca_not_after;
        if not_after <= not_before {
            return Err(Error::new("--ca-cert has expired"));
        }
    }
    let authority_id = match ca.subject_key_identifier() {
        Some(id) => id.to_vec(),
        None => ext::key_identifier(ca_spki.as_ref())?,
    };
    let fields = CertFields {
        extensions: extensions(
            &profile,
            &sans,
            subject_der.len() <= 2,
            &request.spki,
            Some(&authority_id),
        )?,
        issuer: crate::der::tlv(crate::der::tag::SEQUENCE, ca.subject()),
        subject: subject_der,
        serial: build::random_serial()?,
        not_before,
        not_after,
        spki: request.spki.clone(),
    };
    let der = build::certificate(&fields, &ca_key, &args.scheme.options())?;
    finish(&der, &args.output, args.der)
}

fn unsigned(args: &UnsignedArgs) -> Result<()> {
    let key = load_public_key(&args.key)?;
    let (subject, sans) = args.subject.parse()?;
    let spki = key.to_spki_der()?;
    let sans = effective_sans(sans, subject.common_name.as_deref(), args.profile.ca);
    let (not_before, not_after) = validity(args.profile.days, args.profile.ca)?;
    // RFC 9925 section 3.2: the issuer repeats a non-empty subject or is
    // the placeholder name (an empty issuer is never allowed).
    let issuer = if args.placeholder_issuer || subject.der.len() <= 2 {
        unsigned::PLACEHOLDER_ISSUER.to_vec()
    } else {
        subject.der.clone()
    };
    let fields = CertFields {
        extensions: extensions(&args.profile, &sans, subject.der.len() <= 2, &spki, None)?,
        issuer,
        subject: subject.der,
        serial: build::random_serial()?,
        not_before,
        not_after,
        spki,
    };
    let der = build::unsigned_certificate(&fields)?;
    finish(&der, &args.output, args.der)
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let certs = certinfo::load_certs(&args.cert)?;
    let shown = if args.all { &certs[..] } else { &certs[..1] };
    let mut out = String::new();
    for (i, der) in shown.iter().enumerate() {
        let report = certinfo::report(der).context(format!("certificate {}", i + 1))?;
        if i > 0 && args.format == Format::Text {
            out.push('\n');
        }
        out.push_str(&report.render(args.format));
    }
    io::write_stdout(out.as_bytes())
}
