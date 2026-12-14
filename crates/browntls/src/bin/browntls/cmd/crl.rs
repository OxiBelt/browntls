//! `browntls crl`: certificate revocation lists.

use std::path::PathBuf;

use browntls::pki_types::extensions::KeyUsageBit;
use browntls::pki_types::{
    BorrowedCertRevocationList, Cert, CertRevocationList, CertificateDer, SignedData, UnixTime,
    subject_public_keys_match,
};
use clap::{Args, Subcommand};

use super::csr::write_object;
use super::key::{HashPaddingArgs, load_private_key};
use super::{OutputArgs, certinfo};
use crate::encoding;
use crate::error::{Context, Error, Result};
use crate::io;
use crate::output::{Format, Report, Value};
use crate::x509::build::{self, CrlFields};
use crate::x509::time::{DateTime, NO_EXPIRY};
use crate::x509::{ext, name, sigalg};

/// The most entries `crl create` writes and `crl inspect` lists.
const MAX_ENTRIES: usize = 100_000;

/// `browntls crl` subcommands.
#[derive(Subcommand, Debug)]
pub(crate) enum CrlCommand {
    /// Create a CRL signed by a CA.
    Create(CreateArgs),
    /// Show the contents of a CRL and, given its issuer, check its
    /// signature.
    Inspect(InspectArgs),
}

/// Arguments of `browntls crl create`.
#[derive(Args, Debug)]
pub(crate) struct CreateArgs {
    /// The issuing CA certificate.
    #[arg(long, value_name = "CERT")]
    ca_cert: PathBuf,
    /// The issuing CA's private key.
    #[arg(long, value_name = "KEY")]
    ca_key: PathBuf,
    /// Serial numbers to list as revoked, in hexadecimal (colons allowed);
    /// repeat the option or separate them with commas.
    #[arg(long, value_name = "SERIAL", value_delimiter = ',')]
    revoke: Vec<String>,
    /// Certificates signed by --ca-cert to list as revoked; repeatable.
    #[arg(long, value_name = "CERT")]
    revoke_cert: Vec<PathBuf>,
    /// Days until nextUpdate.
    #[arg(long, default_value_t = 7)]
    days: u32,
    /// The CRL number (default: the current Unix time, which increases
    /// from one CRL to the next).
    #[arg(long)]
    number: Option<u64>,
    #[command(flatten)]
    scheme: HashPaddingArgs,
    /// Write DER instead of PEM.
    #[arg(long)]
    der: bool,
    #[command(flatten)]
    output: OutputArgs,
}

/// Arguments of `browntls crl inspect`.
#[derive(Args, Debug)]
pub(crate) struct InspectArgs {
    /// The CRL, PEM or DER (`-` for standard input).
    #[arg(value_name = "CRL", default_value = "-")]
    crl: PathBuf,
    /// The issuer's certificate: check the CRL's signature with its key.
    #[arg(long, value_name = "CERT")]
    ca_cert: Option<PathBuf>,
    /// The report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

/// Runs `browntls crl`.
pub(crate) fn run(command: &CrlCommand) -> Result<()> {
    match command {
        CrlCommand::Create(args) => create(args),
        CrlCommand::Inspect(args) => inspect(args),
    }
}

/// Parses a serial number written in hexadecimal, with or without colons,
/// into the contents of its DER INTEGER (a positive number).
fn parse_serial(text: &str) -> Result<Vec<u8>> {
    let hex: String = text.chars().filter(|&c| c != ':').collect();
    let hex = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex
    };
    match encoding::decode_hex(&hex) {
        Some(bytes) if !bytes.is_empty() && bytes.len() <= 20 && bytes.iter().any(|&b| b != 0) => {
            // The INTEGER encoding, less its tag and (one-octet) length.
            Ok(crate::der::unsigned_integer(&bytes)[2..].to_vec())
        }
        _ => Err(Error::new(format!(
            "{text:?} is not a serial number (1 to 20 octets in hexadecimal)"
        ))),
    }
}

/// Whether relying parties accept CRLs signed with `cert`'s key: its key
/// usage extension must be present and assert cRLSign (RFC 5280 §6.3.3 (f)
/// as amended by RFC 10007; every certificate parsed here is v3).
fn may_sign_crls(cert: &Cert<'_>) -> bool {
    cert.key_usage()
        .is_some_and(|ku| ku.contains(KeyUsageBit::CrlSign))
}

fn create(args: &CreateArgs) -> Result<()> {
    let ca_key = load_private_key(&args.ca_key)?;
    let ca_certs = certinfo::load_certs(&args.ca_cert)?;
    let ca_der = CertificateDer::from(ca_certs[0].as_slice());
    let ca = certinfo::parse(&ca_der).context(args.ca_cert.display())?;
    let own_spki = ca_key.public_key().to_spki_der()?;
    if !subject_public_keys_match(ca.subject_public_key_info().as_ref(), &own_spki).unwrap_or(false)
    {
        return Err(Error::new("--ca-key is not the key of --ca-cert"));
    }
    if !may_sign_crls(&ca) {
        return Err(Error::new(
            "--ca-cert has no key usage extension with cRLSign (RFC 10007)",
        ));
    }
    if args.days == 0 {
        return Err(Error::new("--days must be at least 1"));
    }

    let now = UnixTime::now().as_secs();
    let provider = browntls::crypto::native::default_provider();
    let mut serials: Vec<Vec<u8>> = args
        .revoke
        .iter()
        .map(|s| parse_serial(s))
        .collect::<Result<_>>()?;
    for path in &args.revoke_cert {
        for der in certinfo::load_certs(path)? {
            let wrapped = CertificateDer::from(der.as_slice());
            let cert = certinfo::parse(&wrapped).context(path.display())?;
            if cert.issuer() != ca.subject() {
                return Err(Error::new(format!(
                    "{}: not issued by --ca-cert",
                    path.display()
                )));
            }
            cert.signed_data()
                .verify_signature(
                    provider.signature_verification_algorithms.all,
                    ca.subject_public_key_info().as_ref(),
                )
                .map_err(|e| {
                    Error::new(format!(
                        "certificate signature does not verify with --ca-cert: {e}"
                    ))
                })
                .context(path.display())?;
            // Kept as encoded, even a negative or non-minimal serial that
            // the parser accepts: relying parties compare the octets.
            serials.push(cert.serial().to_vec());
        }
    }
    // Both forms are DER INTEGER contents; drop duplicates.
    serials.sort();
    serials.dedup();
    if serials.len() > MAX_ENTRIES {
        return Err(Error::new(format!(
            "at most {MAX_ENTRIES} revoked certificates"
        )));
    }

    let number = args.number.unwrap_or(now).to_be_bytes().to_vec();
    let authority_key_id = match ca.subject_key_identifier() {
        Some(id) => id.to_vec(),
        None => ext::key_identifier(ca.subject_public_key_info().as_ref())?,
    };
    let fields = CrlFields {
        issuer: crate::der::tlv(crate::der::tag::SEQUENCE, ca.subject()),
        this_update: now,
        next_update: now
            .saturating_add(u64::from(args.days) * 86_400)
            .min(NO_EXPIRY),
        revoked: serials.into_iter().map(|s| (s, now)).collect(),
        number,
        authority_key_id,
    };
    let der = build::crl(&fields, &ca_key, &args.scheme.options())?;
    // Read it back as a relying party does, signature included.
    let parsed = BorrowedCertRevocationList::from_der(&der)
        .map(CertRevocationList::from)
        .map_err(|e| Error::new(format!("internal error: the CRL does not parse: {e}")))?;
    parsed
        .verify_signature(provider.signature_verification_algorithms.all, &own_spki)
        .map_err(|e| {
            Error::new(format!(
                "internal error: the CRL signature does not verify: {e}"
            ))
        })?;
    write_object(&args.output, "X509 CRL", &der, args.der)
}

fn inspect(args: &InspectArgs) -> Result<()> {
    let ders = super::verify::load_crls(&args.crl)?;
    let der = &ders[0];
    let borrowed = BorrowedCertRevocationList::from_der(der)
        .map_err(|e| Error::new(format!("invalid CRL: {e}")))
        .context(args.crl.display())?;
    let mut entries = Vec::new();
    for entry in &borrowed {
        let entry = entry.map_err(|e| Error::new(format!("invalid CRL entry: {e}")))?;
        if entries.len() == MAX_ENTRIES {
            return Err(Error::new(format!("more than {MAX_ENTRIES} entries")));
        }
        let mut item = Report::new()
            .str("Serial", encoding::colon_hex(entry.serial_number))
            .str(
                "Revoked",
                DateTime::from_unix(entry.revocation_date.as_secs()).rfc3339(),
            );
        if let Some(reason) = entry.reason_code {
            item = item.str("Reason", format!("{reason:?}"));
        }
        entries.push(Value::Obj(item));
    }
    let list = CertRevocationList::from(borrowed);
    let signed = SignedData::from_der(der).map_err(|e| Error::new(format!("invalid CRL: {e}")))?;
    let mut report = Report::new()
        .str("Issuer", name::format_contents(list.issuer()))
        .str(
            "This update",
            DateTime::from_unix(list.this_update().as_secs()).rfc3339(),
        )
        .str(
            "Next update",
            DateTime::from_unix(list.next_update().as_secs()).rfc3339(),
        )
        .str("Signature algorithm", sigalg::describe(signed.algorithm()));
    if let Some(path) = &args.ca_cert {
        let certs = certinfo::load_certs(path)?;
        let wrapped = CertificateDer::from(certs[0].as_slice());
        let ca = certinfo::parse(&wrapped).context(path.display())?;
        let provider = browntls::crypto::native::default_provider();
        let valid = ca.subject() == list.issuer()
            && list
                .verify_signature(
                    provider.signature_verification_algorithms.all,
                    ca.subject_public_key_info().as_ref(),
                )
                .is_ok();
        if !valid {
            return Err(Error::negative(
                "the CRL's signature does not verify with --ca-cert",
            ));
        }
        if !may_sign_crls(&ca) {
            return Err(Error::negative(
                "--ca-cert has no key usage extension with cRLSign (RFC 10007)",
            ));
        }
        report = report.str("Signature", "valid");
    }
    let report = report.field("Revoked certificates", Value::List(entries));
    io::write_stdout(report.render(args.format).as_bytes())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn serials_become_positive_integer_contents() {
        assert_eq!(parse_serial("01").unwrap(), [0x01]);
        assert_eq!(parse_serial("00:00:7f").unwrap(), [0x7f]);
        assert_eq!(parse_serial("80").unwrap(), [0x00, 0x80]);
        assert_eq!(parse_serial("abc").unwrap(), [0x0a, 0xbc]);
        for bad in ["", "00", "xyz", &"11".repeat(21)] {
            assert!(parse_serial(bad).is_err(), "{bad}");
        }
    }
}
