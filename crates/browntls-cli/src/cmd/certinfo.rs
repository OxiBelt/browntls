//! Loading certificates and describing them, shared by the certificate
//! commands.

use std::path::Path;

use browntls::pki_types::extensions::KeyUsageBit;
use browntls::pki_types::pem::{self, SectionKind};
use browntls::pki_types::{Cert, CertificateDer, GeneralName, ocsp};
use browntls_crypto::hash::{DynHash, HashAlgorithm};

use crate::encoding;
use crate::error::{Context, Error, Result};
use crate::io;
use crate::key::PublicKey;
use crate::output::{Report, Value};
use crate::x509::{ext, name, sigalg, time::DateTime};

/// The most certificates read from one file.
const MAX_CERTS: usize = 1000;

/// Reads every certificate of a PEM file (`CERTIFICATE` blocks), or the
/// one certificate of a DER file.
pub(crate) fn load_certs(path: &Path) -> Result<Vec<Vec<u8>>> {
    // The file may also hold the private key (a combined PEM file).
    let data = io::read_secret(path)?;
    certs_from_bytes(&data).context(path.display())
}

/// As [`load_certs`], from bytes.
pub(crate) fn certs_from_bytes(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    if !crate::key::is_pem(data) {
        return Ok(vec![data.to_vec()]);
    }
    let mut out = Vec::new();
    for section in pem::sections(data) {
        let (kind, der) = section.map_err(|e| Error::new(format!("PEM: {e}")))?;
        if kind == SectionKind::Certificate {
            if out.len() == MAX_CERTS {
                return Err(Error::new(format!("more than {MAX_CERTS} certificates")));
            }
            out.push(der);
        } else {
            // Possibly a private key of a combined file: wipe it.
            drop(browntls_crypto::zeroize::Zeroizing(der));
        }
    }
    if out.is_empty() {
        return Err(Error::new("no certificate found"));
    }
    Ok(out)
}

/// Parses `der` with `browntls-pki`'s strict certificate parser.
pub(crate) fn parse<'a>(der: &'a CertificateDer<'a>) -> Result<Cert<'a>> {
    Cert::try_from(der).map_err(|e| Error::new(format!("invalid certificate: {e}")))
}

/// The subject alternative names of `cert` as `kind:value` strings.
pub(crate) fn san_strings(cert: &Cert<'_>) -> Vec<String> {
    let Some(names) = cert.subject_alt_names() else {
        return Vec::new();
    };
    names
        .map(|n| match n {
            Err(_) => "(malformed name)".to_owned(),
            Ok(n) => match n {
                GeneralName::DnsName(v) => format!("dns:{}", v.escape_ascii()),
                GeneralName::Rfc822Name(v) => format!("email:{}", v.escape_ascii()),
                GeneralName::UniformResourceIdentifier(v) => format!("uri:{}", v.escape_ascii()),
                GeneralName::IpAddress(v) => match v.len() {
                    4 => format!(
                        "ip:{}",
                        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(v).unwrap_or_default())
                    ),
                    16 => format!(
                        "ip:{}",
                        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(v).unwrap_or_default())
                    ),
                    _ => format!("ip:#{}", encoding::hex(v)),
                },
                GeneralName::DirectoryName(v) => format!("dirname:{}", name::format(v)),
                GeneralName::Other { tag, value } => {
                    format!("other[{tag}]:#{}", encoding::hex(value))
                }
                _ => "unknown".to_owned(),
            },
        })
        .collect()
}

/// The names of the key usage bits `cert` asserts, if it has the
/// extension.
fn key_usage_names(cert: &Cert<'_>) -> Option<Vec<String>> {
    let flags = cert.key_usage()?;
    let names = [
        (KeyUsageBit::DigitalSignature, "digitalSignature"),
        (KeyUsageBit::NonRepudiation, "nonRepudiation"),
        (KeyUsageBit::KeyEncipherment, "keyEncipherment"),
        (KeyUsageBit::DataEncipherment, "dataEncipherment"),
        (KeyUsageBit::KeyAgreement, "keyAgreement"),
        (KeyUsageBit::KeyCertSign, "keyCertSign"),
        (KeyUsageBit::CrlSign, "cRLSign"),
        (KeyUsageBit::EncipherOnly, "encipherOnly"),
        (KeyUsageBit::DecipherOnly, "decipherOnly"),
    ];
    Some(
        names
            .iter()
            .filter(|(bit, _)| flags.contains(*bit))
            .map(|(_, n)| (*n).to_owned())
            .collect(),
    )
}

/// The SHA-256 fingerprint of `der`, upper-case hexadecimal with colons.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    encoding::colon_hex(DynHash::digest(HashAlgorithm::Sha256, der).as_ref())
}

/// Whether `cert` is signed by its own key.
fn self_signed(cert: &Cert<'_>, key: Option<&PublicKey>) -> bool {
    let Some(key) = key else {
        return false;
    };
    let signed = cert.signed_data();
    sigalg::options_for(signed.algorithm(), key)
        .and_then(|o| key.verify(signed.message(), signed.signature(), &o))
        .is_ok()
}

/// A report describing the certificate `der`.
pub(crate) fn report(der: &[u8]) -> Result<Report> {
    let wrapped = CertificateDer::from(der);
    let cert = parse(&wrapped)?;
    let spki = cert.subject_public_key_info();
    let key = PublicKey::from_spki_der(spki.as_ref()).ok();
    let key_value = match &key {
        Some(k) => Value::Obj(crate::cmd::key::key_report(k)?),
        None => Value::Str("(unsupported key type)".to_owned()),
    };
    let mut report = Report::new()
        .str("Subject", name::format_contents(cert.subject()))
        .str("Issuer", name::format_contents(cert.issuer()))
        .str("Serial", encoding::colon_hex(cert.serial()))
        .str(
            "Not before",
            DateTime::from_unix(cert.not_before().as_secs()).rfc3339(),
        )
        .str(
            "Not after",
            DateTime::from_unix(cert.not_after().as_secs()).rfc3339(),
        )
        .str(
            "Signature algorithm",
            sigalg::describe(cert.signed_data().algorithm()),
        )
        .field("Public key", key_value)
        .strs("Subject alternative names", san_strings(&cert));
    let bc = cert.basic_constraints();
    report = report.bool("CA", bc.is_some_and(|b| b.ca));
    if let Some(len) = bc.and_then(|b| b.path_len_constraint) {
        report = report.num("Path length", u64::from(len));
    }
    if let Some(usages) = key_usage_names(&cert) {
        report = report.strs("Key usage", usages);
    }
    if let Some(purposes) = cert.extended_key_usage() {
        report = report.strs("Extended key usage", purposes.map(ext::purpose_name));
    }
    if let Some(id) = cert.subject_key_identifier() {
        report = report.str("Subject key ID", encoding::colon_hex(id));
    }
    if let Some(id) = cert
        .authority_key_identifier()
        .and_then(|a| a.key_identifier())
    {
        report = report.str("Authority key ID", encoding::colon_hex(id));
    }
    if let Ok(uris) = ocsp::ocsp_responder_uris(&cert) {
        let uris: Vec<String> = uris.map(str::to_owned).collect();
        if !uris.is_empty() {
            report = report.strs("OCSP responders", uris);
        }
    }
    if ocsp::must_staple(&cert).unwrap_or(false) {
        report = report.bool("Must-Staple", true);
    }
    if cert.is_unsigned() {
        report = report.bool("Unsigned", true);
    }
    Ok(report
        .bool("Self-signed", self_signed(&cert, key.as_ref()))
        .str("SHA-256 fingerprint", fingerprint(der)))
}
