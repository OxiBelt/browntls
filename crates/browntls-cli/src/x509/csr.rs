//! Reading PKCS #10 certification requests (RFC 2986).

use browntls::pki_types::SignedData;
use browntls::pki_types::extensions::oid as ext_oid;
use browntls_crypto::der::Reader;

use super::build::OID_EXTENSION_REQUEST;
use super::ext::San;
use super::sigalg;
use crate::error::{Error, Result};
use crate::key::PublicKey;

/// A parsed request whose signature has been checked.
#[derive(Debug)]
pub(crate) struct Request {
    /// The DER subject `Name`.
    pub(crate) subject: Vec<u8>,
    /// The DER `SubjectPublicKeyInfo`.
    pub(crate) spki: Vec<u8>,
    /// The subject's public key.
    pub(crate) public_key: PublicKey,
    /// The requested subject alternative names.
    pub(crate) sans: Vec<San>,
    /// The OIDs of other requested extensions (not honoured).
    pub(crate) other_extensions: Vec<Vec<u8>>,
    /// The signature `AlgorithmIdentifier` contents.
    pub(crate) signature_algorithm: Vec<u8>,
}

fn malformed<T>(_: T) -> Error {
    Error::new("malformed certification request")
}

/// The complete TLV the reader is positioned at, and advances past it.
fn next_tlv<'a>(r: &mut Reader<'a>) -> Result<&'a [u8]> {
    let before = r.remaining();
    r.read_any().map_err(malformed)?;
    Ok(&before[..before.len() - r.remaining().len()])
}

/// Parses DER `der` and verifies its self-signature.
pub(crate) fn parse(der: &[u8]) -> Result<Request> {
    let signed = SignedData::from_der(der).map_err(malformed)?;
    let mut outer = Reader::new(signed.message());
    let mut info = outer.read_sequence().map_err(malformed)?;
    if info.read_small_integer().map_err(malformed)? != 0 {
        return Err(Error::new("unsupported certification request version"));
    }
    let subject = next_tlv(&mut info)?.to_vec();
    browntls::pki_types::Name::from_der(&subject).map_err(malformed)?;
    let spki = next_tlv(&mut info)?.to_vec();
    let public_key = PublicKey::from_spki_der(&spki)?;
    let attributes = info.read(0xa0).map_err(malformed)?;
    info.finish().map_err(malformed)?;

    let mut sans = Vec::new();
    let mut other_extensions = Vec::new();
    let mut attrs = Reader::new(attributes);
    while !attrs.is_empty() {
        let mut attr = attrs.read_sequence().map_err(malformed)?;
        let oid = attr.read_oid().map_err(malformed)?;
        let values = attr.read(0x31).map_err(malformed)?;
        if oid != OID_EXTENSION_REQUEST {
            continue;
        }
        let mut values = Reader::new(values);
        let mut exts = values.read_sequence().map_err(malformed)?;
        while !exts.is_empty() {
            let mut ext = exts.read_sequence().map_err(malformed)?;
            let ext_id = ext.read_oid().map_err(malformed)?;
            ext.read_optional(0x01).map_err(malformed)?;
            let value = ext.read_octet_string().map_err(malformed)?;
            if ext_id == ext_oid::SUBJECT_ALT_NAME {
                sans.extend(parse_general_names(value)?);
            } else {
                other_extensions.push(ext_id.to_vec());
            }
        }
    }

    let options = sigalg::options_for(signed.algorithm(), &public_key)?;
    public_key
        .verify(signed.message(), signed.signature(), &options)
        .map_err(|_| Error::negative("the request's signature does not verify"))?;
    Ok(Request {
        subject,
        spki,
        public_key,
        sans,
        other_extensions,
        signature_algorithm: signed.algorithm().to_vec(),
    })
}

/// The DNS, IP, email and URI names of a `GeneralNames` value; other kinds
/// are refused, since they would be dropped silently otherwise.
fn parse_general_names(value: &[u8]) -> Result<Vec<San>> {
    let mut outer = Reader::new(value);
    let mut names = outer.read_sequence().map_err(malformed)?;
    outer.finish().map_err(malformed)?;
    let mut out = Vec::new();
    while !names.is_empty() {
        let (tag, contents) = names.read_any().map_err(malformed)?;
        let text = || {
            std::str::from_utf8(contents)
                .map(str::to_owned)
                .map_err(|_| Error::new("non-ASCII name in request"))
        };
        out.push(match tag {
            0x81 => San::Email(text()?),
            0x82 => San::Dns(text()?),
            0x86 => San::Uri(text()?),
            0x87 => match contents.len() {
                4 => San::Ip(std::net::IpAddr::from(
                    <[u8; 4]>::try_from(contents).map_err(malformed)?,
                )),
                16 => San::Ip(std::net::IpAddr::from(
                    <[u8; 16]>::try_from(contents).map_err(malformed)?,
                )),
                _ => return Err(Error::new("malformed IP address in request")),
            },
            _ => {
                return Err(Error::new(
                    "unsupported subject alternative name kind in request",
                ));
            }
        });
    }
    // Re-validate through the command-line parser, so that a request
    // cannot smuggle a name the tool would refuse on its command line.
    out.iter().map(|san| San::parse(&san.to_string())).collect()
}
