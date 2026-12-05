//! `browntls csr`: PKCS #10 certification requests.

use std::path::{Path, PathBuf};

use browntls::pki_types::pem::{self, SectionKind};
use clap::{Args, Subcommand};

use super::OutputArgs;
use super::key::{HashPaddingArgs, load_private_key};
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::{Format, Report, Value};
use crate::x509::ext::{self, San};
use crate::x509::{build, csr, name, sigalg};

/// `browntls csr` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum CsrCommand {
    /// Create a certification request signed by a private key.
    Create(CreateArgs),
    /// Check a request's signature and show what it asks for.
    Inspect(InspectArgs),
}

/// The subject of a request or certificate.
#[derive(Args, Debug)]
pub(crate) struct SubjectArgs {
    /// Distinguished name, such as "CN=example.com, O=Example, C=US"
    /// (types CN, C, ST, L, O, OU, DC, UID, serialNumber, emailAddress;
    /// encoded in the order given; `\,` escapes a comma).
    #[arg(short, long, value_name = "NAME")]
    pub(crate) subject: Option<String>,
    /// Subject alternative names: dns:NAME, ip:ADDRESS, email:ADDRESS or
    /// uri:URI (a bare value is a DNS name or IP address); repeat the
    /// option or separate names with commas.
    #[arg(long = "san", value_name = "NAME", value_delimiter = ',')]
    pub(crate) sans: Vec<String>,
}

impl SubjectArgs {
    /// The parsed subject name and subject alternative names.
    pub(crate) fn parse(&self) -> Result<(name::ParsedName, Vec<San>)> {
        let subject = name::parse(self.subject.as_deref().unwrap_or(""))?;
        let sans = self
            .sans
            .iter()
            .map(|s| San::parse(s))
            .collect::<Result<Vec<_>>>()?;
        Ok((subject, sans))
    }
}

/// Arguments of `browntls csr create`.
#[derive(Args, Debug)]
pub(crate) struct CreateArgs {
    /// The private key of the subject.
    #[arg(short, long, value_name = "KEY")]
    key: PathBuf,
    #[command(flatten)]
    subject: SubjectArgs,
    #[command(flatten)]
    scheme: HashPaddingArgs,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls csr inspect`.
#[derive(Args, Debug)]
pub(crate) struct InspectArgs {
    /// The request, PEM or DER (`-` for standard input).
    #[arg(value_name = "CSR", default_value = "-")]
    csr: PathBuf,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls csr`.
pub(crate) fn run(command: &CsrCommand) -> Result<()> {
    match command {
        CsrCommand::Create(args) => create(args),
        CsrCommand::Inspect(args) => inspect(args),
    }
}

/// Writes `der` as `label` PEM, or as DER.
pub(crate) fn write_object(
    output: &OutputArgs,
    label: &str,
    der: &[u8],
    as_der: bool,
) -> Result<()> {
    let out = output.output();
    if as_der {
        out.write(der)
    } else {
        out.write(crate::encoding::pem(label, der).as_bytes())
    }
}

fn create(args: &CreateArgs) -> Result<()> {
    let key = load_private_key(&args.key)?;
    let (subject, sans) = args.subject.parse()?;
    if subject.der.len() <= 2 && sans.is_empty() {
        return Err(Error::new(
            "a request needs a --subject or at least one --san",
        ));
    }
    let mut extensions = Vec::new();
    if !sans.is_empty() {
        extensions.push(ext::subject_alt_name(&sans, subject.der.len() <= 2));
    }
    let der = build::request(&subject.der, &extensions, &key, &args.scheme.options())?;
    // The request must read back as one, signature included.
    csr::parse(&der).context("internal error: the request does not parse")?;
    write_object(&args.output, "CERTIFICATE REQUEST", &der, args.der)
}

/// Reads the request at `path` (PEM `CERTIFICATE REQUEST` or DER) and
/// checks its signature.
pub(crate) fn load(path: &Path) -> Result<csr::Request> {
    let data = io::read_object(path)?;
    let der = if crate::key::is_pem(&data) {
        pem::sections(&data)
            .filter_map(std::result::Result::ok)
            .find(|(kind, _)| *kind == SectionKind::Csr)
            .map(|(_, der)| der)
            .ok_or_else(|| Error::new("no CERTIFICATE REQUEST found"))
            .context(path.display())?
    } else {
        data
    };
    csr::parse(&der).context(path.display())
}

/// As [`load`], for a request to be used: one whose signature does not
/// verify is an error (status 2), not a negative result.
pub(crate) fn load_for_use(path: &Path) -> Result<csr::Request> {
    load(path).map_err(|e| Error::new(e.to_string()))
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let request = load(&args.csr)?;
    let mut report = Report::new()
        .str("Subject", name::format(&request.subject))
        .str(
            "Signature algorithm",
            sigalg::describe(&request.signature_algorithm),
        )
        .str("Signature", "valid")
        .field(
            "Public key",
            Value::Obj(super::key::key_report(&request.public_key)?),
        )
        .strs(
            "Subject alternative names",
            request.sans.iter().map(ToString::to_string),
        );
    if !request.other_extensions.is_empty() {
        report = report.strs(
            "Other requested extensions",
            request
                .other_extensions
                .iter()
                .map(|o| crate::x509::oid_string(o)),
        );
    }
    io::write_stdout(report.render(args.format).as_bytes())
}
