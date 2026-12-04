//! The wire forms of RFC 5878, TLS 1.2 only.

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    AuthorizationData, AuthzConfig, AuthzDataFormat, Body, MAX_AUTHORIZATION_DATA_ENTRIES,
    SupplementalDataError, hash_len,
};
use crate::crypto::hash::HashAlgorithm;
use crate::error::InvalidMessage;
use crate::msgs::base::{PayloadU8, PayloadU16};
use crate::msgs::codec::{Codec, ListLength, Reader, read_list_prefix};

/// Why received RFC 5878 data was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthzReceiveError {
    /// The framing of an extension body (`decode_error`), or of an
    /// `AuthorizationData` (`certificate_unknown`, RFC 5878 §4).
    Decode(InvalidMessage),
    /// Content that breaks RFC 5878 §3.3: an empty object, a URL that is
    /// not printable ASCII, an unknown hash algorithm
    /// (`certificate_unknown`); in a ServerHello, a format the client did
    /// not offer (`illegal_parameter`).
    Illegal(SupplementalDataError),
    /// An `AuthorizationDataEntry` of a format the hello extensions did not
    /// agree on, known or not (`unsupported_certificate`, RFC 5878 §3.3,
    /// §4).
    Unnegotiated(u8),
}

impl From<InvalidMessage> for AuthzReceiveError {
    fn from(err: InvalidMessage) -> Self {
        Self::Decode(err)
    }
}

/// An `authz_format_list` extension body.
pub(crate) fn encode_format_list(formats: &[AuthzDataFormat]) -> Vec<u8> {
    let codes: Vec<u8> = formats.iter().map(|f| f.code()).collect();
    let mut out = Vec::new();
    PayloadU8::new(codes).encode(&mut out);
    out
}

/// The codes of a received `authz_format_list` (`<1..2^8-1>`), known or
/// not.
pub(crate) fn read_format_list(body: &[u8]) -> Result<Vec<u8>, InvalidMessage> {
    let mut r = Reader::init(body);
    let codes = PayloadU8::read(&mut r)?.0;
    r.expect_empty("AuthzDataFormats")?;
    if codes.is_empty() {
        return Err(InvalidMessage::IllegalEmptyList("AuthzDataFormats"));
    }
    Ok(codes)
}

/// The formats of a client's offer that we take, in the client's order,
/// each once (RFC 5878 §2.1, §2.2: unacceptable ones are removed).
pub(crate) fn select_formats(offer: &[u8], ours: &[AuthzDataFormat]) -> Vec<AuthzDataFormat> {
    let mut selected = Vec::new();
    for format in offer.iter().filter_map(|c| AuthzDataFormat::from_code(*c)) {
        if ours.contains(&format) && !selected.contains(&format) {
            selected.push(format);
        }
    }
    selected
}

/// The formats of a server's answer, every one of which we offered.
pub(crate) fn read_answer(
    body: &[u8],
    offered: &[AuthzDataFormat],
) -> Result<Vec<AuthzDataFormat>, AuthzReceiveError> {
    let mut agreed = Vec::new();
    for code in read_format_list(body)? {
        match AuthzDataFormat::from_code(code) {
            Some(format) if offered.contains(&format) => {
                if !agreed.contains(&format) {
                    agreed.push(format);
                }
            }
            _ => {
                return Err(AuthzReceiveError::Illegal(
                    SupplementalDataError::UnofferedAuthzDataFormat,
                ));
            }
        }
    }
    Ok(agreed)
}

/// The `AuthorizationData` of the entries of `config` in `formats`, if
/// there are any.
pub(crate) fn encode_data(config: &AuthzConfig, formats: &[AuthzDataFormat]) -> Option<Vec<u8>> {
    let mut list = Vec::new();
    for entry in config
        .provide()
        .iter()
        .filter(|e| formats.contains(&e.format))
    {
        list.push(entry.format.code());
        match &entry.body {
            Body::Object(data) => PayloadU16::encode_slice(data, &mut list),
            Body::Url {
                url,
                hash_algorithm,
                hash,
            } => {
                PayloadU16::encode_slice(url.as_bytes(), &mut list);
                hash_algorithm.encode(&mut list);
                list.extend_from_slice(hash);
            }
        }
    }
    if list.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    PayloadU16::encode_slice(&list, &mut out);
    Some(out)
}

/// The entries of a received `AuthorizationData`, every one of a format in
/// `agreed` (RFC 5878 §3.3).
pub(crate) fn read_data(
    data: &[u8],
    agreed: &[AuthzDataFormat],
) -> Result<Vec<AuthorizationData>, AuthzReceiveError> {
    let mut r = Reader::init(data);
    let mut list = read_list_prefix(ListLength::U16, &mut r)?;
    r.expect_empty("AuthorizationData")?;
    if !list.any_left() {
        return Err(InvalidMessage::IllegalEmptyList("AuthorizationData").into());
    }
    let mut entries = Vec::new();
    while list.any_left() {
        if entries.len() >= MAX_AUTHORIZATION_DATA_ENTRIES {
            return Err(InvalidMessage::MessageTooLarge.into());
        }
        let code = u8::read(&mut list)?;
        let format = AuthzDataFormat::from_code(code)
            .filter(|f| agreed.contains(f))
            .ok_or(AuthzReceiveError::Unnegotiated(code))?;
        entries.push(read_entry(format, &mut list)?);
    }
    Ok(entries)
}

/// The body of one `AuthorizationDataEntry` of `format`.
fn read_entry(
    format: AuthzDataFormat,
    r: &mut Reader<'_>,
) -> Result<AuthorizationData, AuthzReceiveError> {
    let illegal = AuthzReceiveError::Illegal;
    if !format.is_url() {
        let object = PayloadU16::read(r)?.0;
        if object.is_empty() {
            return Err(illegal(SupplementalDataError::EmptyAuthorizationData));
        }
        return Ok(AuthorizationData {
            format,
            body: Body::Object(object),
        });
    }
    let url = PayloadU16::read(r)?.0;
    let hash_algorithm = HashAlgorithm::read(r)?;
    // The hash has no length of its own: an algorithm we do not know
    // leaves the rest unreadable.
    let len =
        hash_len(hash_algorithm).ok_or(illegal(SupplementalDataError::UnsupportedAuthzHash))?;
    let hash = r
        .take(len)
        .ok_or(InvalidMessage::MissingData("URLandHash"))?;
    if url.is_empty() || !url.iter().all(u8::is_ascii_graphic) {
        return Err(illegal(SupplementalDataError::InvalidAuthzUrl));
    }
    Ok(AuthorizationData {
        format,
        body: Body::Url {
            url: String::from_utf8(url)
                .map_err(|_| illegal(SupplementalDataError::InvalidAuthzUrl))?,
            hash_algorithm,
            hash: hash.to_vec(),
        },
    })
}

/// The authorization data part of one side's supplemental data state.
#[derive(Debug, Default)]
pub(crate) struct AuthzState {
    /// The formats we agreed to send (our `provide` formats the peer took).
    pub(crate) send: Vec<AuthzDataFormat>,
    /// The formats we agreed to receive.
    pub(crate) receive: Vec<AuthzDataFormat>,
    /// What the peer sent.
    pub(crate) received: Vec<AuthorizationData>,
}

impl AuthzState {
    /// Whether anything was agreed in either direction.
    pub(crate) fn negotiated(&self) -> bool {
        !self.send.is_empty() || !self.receive.is_empty()
    }
}
