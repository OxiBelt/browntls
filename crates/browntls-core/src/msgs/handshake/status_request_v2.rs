//! The `status_request_v2` extension and the `ocsp_multi` CertificateStatus
//! of RFC 6961 §2.2 (TLS 1.2 only).
//!
//! ```text
//! struct {
//!     CertificateStatusType status_type;
//!     uint16 request_length; /* Length of request field in bytes */
//!     select (status_type) {
//!         case ocsp: OCSPStatusRequest;
//!         case ocsp_multi: OCSPStatusRequest;
//!     } request;
//! } CertificateStatusRequestItemV2;
//!
//! struct {
//!     ResponderID responder_id_list<0..2^16-1>;
//!     Extensions request_extensions;
//! } OCSPStatusRequest;
//! opaque ResponderID<1..2^16-1>;
//! opaque Extensions<0..2^16-1>;
//!
//! struct {
//!     CertificateStatusRequestItemV2
//!         certificate_status_req_list<1..2^16-1>;
//! } CertificateStatusRequestListV2;
//!
//! struct {
//!     CertificateStatusType status_type;
//!     select (status_type) {
//!         case ocsp: OCSPResponse;
//!         case ocsp_multi: OCSPResponseList;
//!     } response;
//! } CertificateStatus;
//! opaque OCSPResponse<0..2^24-1>;
//! struct {
//!     OCSPResponse ocsp_response_list<1..2^24-1>;
//! } OCSPResponseList;
//! ```

use alloc::vec::Vec;

use super::{CertificateStatus, HandshakePayload};
use crate::enums::ProtocolVersion;
use crate::error::InvalidMessage;
use crate::msgs::base::{Payload, PayloadU24};
use crate::msgs::codec::{Codec, LengthPrefixedBuffer, ListLength, Reader, u24};
use crate::msgs::enums::CertificateStatusType;

/// One `CertificateStatusRequestItemV2`. The request of an `ocsp` or
/// `ocsp_multi` item is checked to be a well-formed `OCSPStatusRequest`
/// when read; that of another type is kept opaque, which its
/// `request_length` allows (RFC 6961 §2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusRequestItemV2 {
    pub(crate) status_type: CertificateStatusType,
    pub(crate) request: Payload<'static>,
}

impl StatusRequestItemV2 {
    /// An item of `status_type` whose `OCSPStatusRequest` names no
    /// responder (the server knows them) and carries no request extensions.
    pub(crate) fn ocsp_default(status_type: CertificateStatusType) -> Self {
        Self {
            status_type,
            request: Payload::new(alloc::vec![0, 0, 0, 0]),
        }
    }
}

impl Codec<'_> for StatusRequestItemV2 {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.status_type.encode(bytes);
        let nested = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        nested.buf.extend_from_slice(self.request.bytes());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let status_type = CertificateStatusType::read(r)?;
        let len = usize::from(u16::read(r)?);
        let request = r.take(len).ok_or(InvalidMessage::MessageTooShort)?;
        if matches!(
            status_type,
            CertificateStatusType::OCSP | CertificateStatusType::OCSPMulti
        ) {
            check_ocsp_status_request(request)?;
        }
        Ok(Self {
            status_type,
            request: Payload::new(request),
        })
    }
}

/// Checks that `body` is exactly one `OCSPStatusRequest`, without
/// allocating: every `ResponderID` non-empty and inside the list, the
/// extensions inside the body, nothing after them.
fn check_ocsp_status_request(body: &[u8]) -> Result<(), InvalidMessage> {
    let mut r = Reader::init(body);
    let ids_len = usize::from(u16::read(&mut r)?);
    let mut ids = r.sub(ids_len)?;
    while ids.any_left() {
        let len = usize::from(u16::read(&mut ids)?);
        if len == 0 {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        ids.take(len).ok_or(InvalidMessage::MessageTooShort)?;
    }
    let extensions_len = usize::from(u16::read(&mut r)?);
    r.take(extensions_len)
        .ok_or(InvalidMessage::MessageTooShort)?;
    r.expect_empty("OCSPStatusRequest")
}

/// The client's `status_request_v2` extension body: its items in the
/// client's order of preference, favourite first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateStatusRequestListV2(pub(crate) Vec<StatusRequestItemV2>);

impl CertificateStatusRequestListV2 {
    /// What a browntls client offers: `ocsp_multi`, then `ocsp`.
    pub(crate) fn offer() -> Self {
        Self(alloc::vec![
            StatusRequestItemV2::ocsp_default(CertificateStatusType::OCSPMulti),
            StatusRequestItemV2::ocsp_default(CertificateStatusType::OCSP),
        ])
    }

    /// The status types offered, in the client's order, unknown ones
    /// included.
    pub(crate) fn status_types(&self) -> impl Iterator<Item = CertificateStatusType> + '_ {
        self.0.iter().map(|item| item.status_type)
    }
}

impl Codec<'_> for CertificateStatusRequestListV2 {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let nested = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        for item in &self.0 {
            item.encode(nested.buf);
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let len = usize::from(u16::read(r)?);
        let mut sub = r.sub(len)?;
        let mut items = Vec::new();
        while sub.any_left() {
            items.push(StatusRequestItemV2::read(&mut sub)?);
        }
        if items.is_empty() {
            return Err(InvalidMessage::IllegalEmptyList(
                "CertificateStatusRequestListV2",
            ));
        }
        Ok(Self(items))
    }
}

/// A CertificateStatus of type `ocsp_multi`: one `OCSPResponse` per
/// certificate of the server's Certificate message, in its order, possibly
/// fewer, an empty one standing for a certificate without a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OcspResponseList<'a>(pub(crate) Vec<PayloadU24<'a>>);

impl<'a> OcspResponseList<'a> {
    pub(crate) fn new(responses: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self(
            responses
                .into_iter()
                .map(|response| PayloadU24(Payload::Borrowed(response)))
                .collect(),
        )
    }

    /// The responses, an empty one as `None`.
    pub(crate) fn responses(&self) -> impl Iterator<Item = Option<&[u8]>> + '_ {
        self.0
            .iter()
            .map(|response| Some(response.0.bytes()).filter(|bytes| !bytes.is_empty()))
    }

    pub(crate) fn into_owned(self) -> OcspResponseList<'static> {
        OcspResponseList(self.0.into_iter().map(PayloadU24::into_owned).collect())
    }

    /// The length of the message body this list encodes to.
    pub(crate) fn encoded_len(&self) -> usize {
        self.0.iter().fold(4, |len, response| {
            len.saturating_add(3 + response.0.bytes().len())
        })
    }
}

impl<'a> Codec<'a> for OcspResponseList<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        CertificateStatusType::OCSPMulti.encode(bytes);
        let nested = LengthPrefixedBuffer::new(
            ListLength::U24 {
                max: usize::MAX,
                error: InvalidMessage::MessageTooLarge,
            },
            bytes,
        );
        for response in &self.0 {
            response.encode(nested.buf);
        }
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        match CertificateStatusType::read(r)? {
            CertificateStatusType::OCSPMulti => Self::read_after_type(r),
            _ => Err(InvalidMessage::InvalidCertificateStatusType),
        }
    }
}

impl<'a> OcspResponseList<'a> {
    /// Reads `ocsp_response_list`, the status type already read.
    fn read_after_type(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        let len = usize::from(u24::read(r)?);
        let mut sub = r.sub(len)?;
        let mut responses = Vec::new();
        while sub.any_left() {
            responses.push(PayloadU24::read(&mut sub)?);
        }
        if responses.is_empty() {
            return Err(InvalidMessage::IllegalEmptyList("OCSPResponseList"));
        }
        Ok(Self(responses))
    }
}

/// Reads a CertificateStatus message body. TLS 1.2 (and DTLS 1.2) also
/// knows the `ocsp_multi` form (RFC 6961 §2.2); TLS 1.3 has no
/// CertificateStatus message, and there the `ocsp` form alone is read, as
/// before.
pub(super) fn read_certificate_status<'a>(
    vers: ProtocolVersion,
    r: &mut Reader<'a>,
) -> Result<HandshakePayload<'a>, InvalidMessage> {
    match CertificateStatusType::read(r)? {
        CertificateStatusType::OCSP => Ok(HandshakePayload::CertificateStatus(CertificateStatus {
            ocsp_response: PayloadU24::read(r)?,
        })),
        #[cfg(feature = "tls12")]
        CertificateStatusType::OCSPMulti if vers != ProtocolVersion::TLSv1_3 => {
            OcspResponseList::read_after_type(r).map(HandshakePayload::CertificateStatusMulti)
        }
        _ => {
            let _ = vers;
            Err(InvalidMessage::InvalidCertificateStatusType)
        }
    }
}

#[cfg(test)]
mod tests;
