//! Certificate, CertificateRequest and CertificateStatus messages.

use alloc::vec::Vec;

use browntls_pki::CertificateDer;

use super::extensions::{encode_extension, read_extensions};
use super::{DistinguishedName, MAX_CERTIFICATE_SIZE_LIMIT};
use crate::delegated_credential::{AttachmentError, DelegatedCredential, EXTENSION_HEADER_LEN};
use crate::enums::{CertificateCompressionAlgorithm, SignatureScheme};
use crate::error::InvalidMessage;
use crate::msgs::base::{Payload, PayloadU8, PayloadU16, PayloadU24};
use crate::msgs::codec::{
    Codec, LengthPrefixedBuffer, ListLength, Reader, encode_vec_u8, encode_vec_u16, encode_vec_u24,
    read_nonempty_vec_u16, read_vec_u8, read_vec_u16, read_vec_u24, u24,
};
use crate::msgs::enums::{CertificateStatusType, ClientCertificateType, ExtensionType};

mod evidence;
mod transparency;

/// A TLS 1.2 certificate chain: the end entity first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CertificateChain<'a>(pub(crate) Vec<CertificateDer<'a>>);

impl CertificateChain<'_> {
    pub(crate) fn into_owned(self) -> CertificateChain<'static> {
        CertificateChain(self.0.into_iter().map(CertificateDer::into_owned).collect())
    }
}

impl<'a> Codec<'a> for CertificateChain<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        encode_vec_u24(bytes, &self.0);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        read_vec_u24(
            r,
            MAX_CERTIFICATE_SIZE_LIMIT,
            InvalidMessage::CertificatePayloadTooLarge,
        )
        .map(Self)
    }
}

/// A TLS 1.2 Certificate body once an RFC 7250 raw public key was
/// negotiated for its sender. RFC 7250 §3 replaces `certificate_list` there
/// with one `opaque ASN.1_subjectPublicKeyInfo<1..2^24-1>`: a 24-bit length
/// and the DER SubjectPublicKeyInfo, with no list around it. (TLS 1.3 keeps
/// its entry list, the key being the one entry.)
///
/// A zero length, which that vector excludes, stands for no key: what a
/// client without one sends when asked for a certificate, the same bytes as
/// an empty X.509 list (OpenSSL reads and writes it so). The key is carried
/// as a one-entry [`CertificateChain`], as for TLS 1.3, and no key as an
/// empty one.
pub(crate) fn read_tls12_raw_key<'a>(
    r: &mut Reader<'a>,
) -> Result<CertificateChain<'a>, InvalidMessage> {
    let len = usize::from(u24::read(r)?);
    if len > MAX_CERTIFICATE_SIZE_LIMIT {
        return Err(InvalidMessage::CertificatePayloadTooLarge);
    }
    let key = r
        .take(len)
        .ok_or(InvalidMessage::MissingData("ASN.1_subjectPublicKeyInfo"))?;
    r.expect_empty("ASN.1_subjectPublicKeyInfo")?;
    Ok(CertificateChain(match key.is_empty() {
        true => Vec::new(),
        false => alloc::vec![CertificateDer::from_slice(key)],
    }))
}

/// Encodes `key`, a SubjectPublicKeyInfo, or no key, as
/// [`read_tls12_raw_key`] reads them.
#[cfg(feature = "tls12")]
pub(crate) fn encode_tls12_raw_key(key: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = Vec::new();
    match key {
        Some(key) => CertificateDer::from_slice(key).encode(&mut bytes),
        None => u24(0).encode(&mut bytes),
    }
    bytes
}

/// The client's `status_request` extension (RFC 6066 §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CertificateStatusRequest {
    Ocsp {
        responder_ids: Vec<PayloadU16>,
        extensions: PayloadU16,
    },
    Unknown((CertificateStatusType, Payload<'static>)),
}

impl CertificateStatusRequest {
    pub(crate) fn build_ocsp() -> Self {
        Self::Ocsp {
            responder_ids: Vec::new(),
            extensions: PayloadU16::empty(),
        }
    }
}

impl Codec<'_> for CertificateStatusRequest {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Ocsp {
                responder_ids,
                extensions,
            } => {
                CertificateStatusType::OCSP.encode(bytes);
                encode_vec_u16(bytes, responder_ids);
                extensions.encode(bytes);
            }
            Self::Unknown((typ, payload)) => {
                typ.encode(bytes);
                payload.encode(bytes);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let typ = CertificateStatusType::read(r)?;
        match typ {
            CertificateStatusType::OCSP => Ok(Self::Ocsp {
                responder_ids: read_vec_u16(r)?,
                extensions: PayloadU16::read(r)?,
            }),
            _ => Ok(Self::Unknown((typ, Payload::read(r).into_owned()))),
        }
    }
}

/// A CertificateStatus message (RFC 6066 §8), carrying an OCSP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateStatus<'a> {
    pub(crate) ocsp_response: PayloadU24<'a>,
}

impl<'a> CertificateStatus<'a> {
    pub(crate) fn new(ocsp: &'a [u8]) -> Self {
        Self {
            ocsp_response: PayloadU24(Payload::Borrowed(ocsp)),
        }
    }

    pub(crate) fn into_owned(self) -> CertificateStatus<'static> {
        CertificateStatus {
            ocsp_response: self.ocsp_response.into_owned(),
        }
    }
}

impl<'a> Codec<'a> for CertificateStatus<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        CertificateStatusType::OCSP.encode(bytes);
        self.ocsp_response.encode(bytes);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        match CertificateStatusType::read(r)? {
            CertificateStatusType::OCSP => Ok(Self {
                ocsp_response: PayloadU24::read(r)?,
            }),
            _ => Err(InvalidMessage::InvalidCertificateStatusType),
        }
    }
}

/// One entry of a TLS 1.3 Certificate message (RFC 8446 §4.4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateEntry<'a> {
    pub(crate) cert: CertificateDer<'a>,
    pub(crate) status: Option<CertificateStatus<'a>>,
    pub(crate) sct_list: Option<Payload<'a>>,
    /// RFC 9162 §6.5: the `TransItemList` of a server's entry.
    pub(crate) transparency_info: Option<Payload<'a>>,
    /// RFC 9345 §4.1.1: only meaningful on the end-entity entry.
    pub(crate) delegated_credential: Option<DelegatedCredential>,
}

impl<'a> CertificateEntry<'a> {
    pub(crate) fn new(cert: CertificateDer<'a>) -> Self {
        Self {
            cert,
            status: None,
            sct_list: None,
            transparency_info: None,
            delegated_credential: None,
        }
    }

    pub(crate) fn set_delegated_credential(
        &mut self,
        credential: &DelegatedCredential,
    ) -> Result<(), crate::Error> {
        let status = self.status.as_ref().map_or(0, |status| {
            // Extension header, status type, and three-byte response length.
            EXTENSION_HEADER_LEN + 4 + status.ocsp_response.0.bytes().len()
        });
        let opaque_extension = |payload: &Payload<'_>| EXTENSION_HEADER_LEN + payload.bytes().len();
        let total = credential.encoded_extension_len()?
            + status
            + self.sct_list.as_ref().map_or(0, opaque_extension)
            + self.transparency_info.as_ref().map_or(0, opaque_extension);
        if total > usize::from(u16::MAX) {
            return Err(AttachmentError::InvalidEncoding.into());
        }
        self.delegated_credential = Some(credential.clone());
        Ok(())
    }

    pub(crate) fn into_owned(self) -> CertificateEntry<'static> {
        CertificateEntry {
            cert: self.cert.into_owned(),
            status: self.status.map(CertificateStatus::into_owned),
            sct_list: self.sct_list.map(Payload::into_owned),
            transparency_info: self.transparency_info.map(Payload::into_owned),
            delegated_credential: self.delegated_credential,
        }
    }
}

impl<'a> Codec<'a> for CertificateEntry<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.cert.encode(bytes);
        let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        if let Some(status) = &self.status {
            encode_extension(ExtensionType::StatusRequest, list.buf, |b| status.encode(b));
        }
        if let Some(scts) = &self.sct_list {
            encode_extension(ExtensionType::SCT, list.buf, |b| scts.encode(b));
        }
        if let Some(info) = &self.transparency_info {
            encode_extension(ExtensionType::TransparencyInfo, list.buf, |b| {
                info.encode(b)
            });
        }
        if let Some(dc) = &self.delegated_credential {
            encode_extension(ExtensionType::DelegatedCredential, list.buf, |b| {
                dc.encode(b)
            });
        }
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        let cert = CertificateDer::read(r)?;
        let mut status = None;
        let mut sct_list = None;
        let mut transparency_info = None;
        let mut delegated_credential = None;
        read_extensions(r, |typ, body| {
            match typ {
                ExtensionType::StatusRequest => status = Some(CertificateStatus::read(body)?),
                // RFC 6962 §3.3: a well-formed, non-empty list. Whether we
                // asked for it is checked by the handshake.
                ExtensionType::SCT => {
                    let list = body.rest();
                    evidence::validate_sct_list(list)?;
                    sct_list = Some(Payload::Borrowed(list));
                }
                // RFC 9162 §6.5: a well-formed list, or an empty one.
                // Whether we asked for it is checked by the handshake.
                ExtensionType::TransparencyInfo => {
                    let list = body.rest();
                    transparency::validate(list)?;
                    transparency_info = Some(Payload::Borrowed(list));
                }
                // Whether we offered it is checked by the handshake.
                ExtensionType::DelegatedCredential => {
                    delegated_credential = Some(DelegatedCredential::read(body)?);
                }
                // No supported flag can be acknowledged in a certificate.
                #[cfg(feature = "quic-extended-key-update")]
                ExtensionType::TLS_FLAGS => {
                    return Err(InvalidMessage::UnsolicitedCertificateFlags);
                }
                // RFC 9846 §4.3: a recognised extension that may not
                // appear in a CertificateEntry is illegal_parameter; any
                // other one cannot answer anything we sent.
                other
                    if crate::tls13::extensions::allowed_in(
                        other,
                        crate::tls13::extensions::Tls13Message::Certificate,
                    ) == Some(false) =>
                {
                    return Err(InvalidMessage::DisallowedCertificateExtension);
                }
                _ => return Err(InvalidMessage::UnknownCertificateExtension),
            }
            Ok(())
        })?;
        Ok(Self {
            cert,
            status,
            sct_list,
            transparency_info,
            delegated_credential,
        })
    }
}

/// A TLS 1.3 Certificate message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CertificatePayloadTls13<'a> {
    pub(crate) context: PayloadU8,
    pub(crate) entries: Vec<CertificateEntry<'a>>,
}

impl<'a> CertificatePayloadTls13<'a> {
    pub(crate) fn new(
        certs: impl Iterator<Item = &'a CertificateDer<'a>>,
        ocsp: Option<&'a [u8]>,
    ) -> Self {
        let mut entries: Vec<CertificateEntry<'a>> = certs
            .map(|c| CertificateEntry::new(CertificateDer::from_slice(c.as_ref())))
            .collect();
        if let (Some(first), Some(ocsp)) = (entries.first_mut(), ocsp)
            && !ocsp.is_empty()
        {
            first.status = Some(CertificateStatus::new(ocsp));
        }
        Self {
            context: PayloadU8::empty(),
            entries,
        }
    }

    pub(crate) fn into_owned(self) -> CertificatePayloadTls13<'static> {
        CertificatePayloadTls13 {
            context: self.context,
            entries: self
                .entries
                .into_iter()
                .map(CertificateEntry::into_owned)
                .collect(),
        }
    }

    /// The first entry's OCSP response.
    #[cfg(test)]
    pub(crate) fn end_entity_ocsp(&self) -> Vec<u8> {
        self.entries
            .first()
            .and_then(|e| e.status.as_ref())
            .map(|s| s.ocsp_response.0.bytes().to_vec())
            .unwrap_or_default()
    }

    /// The end entity's delegated credential (RFC 9345), if any.
    pub(crate) fn end_entity_delegated_credential(&self) -> Option<&DelegatedCredential> {
        self.entries
            .first()
            .and_then(|e| e.delegated_credential.as_ref())
    }

    /// Whether an entry other than the end entity's carries a delegated
    /// credential (RFC 9345 §4.1.1).
    pub(crate) fn delegated_credential_on_non_end_entity(&self) -> bool {
        self.entries
            .iter()
            .skip(1)
            .any(|e| e.delegated_credential.is_some())
    }

    pub(crate) fn into_certificate_chain(self) -> CertificateChain<'a> {
        CertificateChain(self.entries.into_iter().map(|e| e.cert).collect())
    }
}

impl<'a> Codec<'a> for CertificatePayloadTls13<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.context.encode(bytes);
        encode_vec_u24(bytes, &self.entries);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            context: PayloadU8::read(r)?,
            entries: read_vec_u24(
                r,
                MAX_CERTIFICATE_SIZE_LIMIT,
                InvalidMessage::CertificatePayloadTooLarge,
            )?,
        })
    }
}

/// A CompressedCertificate message (RFC 8879 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompressedCertificatePayload<'a> {
    pub(crate) alg: CertificateCompressionAlgorithm,
    pub(crate) uncompressed_len: u32,
    pub(crate) compressed: PayloadU24<'a>,
}

impl CompressedCertificatePayload<'_> {
    pub(crate) fn into_owned(self) -> CompressedCertificatePayload<'static> {
        CompressedCertificatePayload {
            alg: self.alg,
            uncompressed_len: self.uncompressed_len,
            compressed: self.compressed.into_owned(),
        }
    }
}

impl<'a> Codec<'a> for CompressedCertificatePayload<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.alg.encode(bytes);
        u24(self.uncompressed_len).encode(bytes);
        self.compressed.encode(bytes);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        let alg = CertificateCompressionAlgorithm::read(r)?;
        let uncompressed_len = u24::read(r)?.0;
        if uncompressed_len > super::MAX_HANDSHAKE_SIZE {
            return Err(InvalidMessage::CertificatePayloadTooLarge);
        }
        let compressed = PayloadU24::read(r)?;
        if compressed.0.bytes().is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self {
            alg,
            uncompressed_len,
            compressed,
        })
    }
}

/// A TLS 1.2 CertificateRequest (RFC 5246 §7.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateRequestPayload {
    pub(crate) certtypes: Vec<ClientCertificateType>,
    pub(crate) sigschemes: Vec<SignatureScheme>,
    pub(crate) canames: Vec<DistinguishedName>,
}

impl Codec<'_> for CertificateRequestPayload {
    fn encode(&self, bytes: &mut Vec<u8>) {
        encode_vec_u8(bytes, &self.certtypes);
        encode_vec_u16(bytes, &self.sigschemes);
        encode_vec_u16(bytes, &self.canames);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        // RFC 5246 §7.4.4: certificate_types<1..2^8-1>.
        let certtypes = read_vec_u8(r)?;
        if certtypes.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        let sigschemes = read_vec_u16::<SignatureScheme>(r)?;
        if sigschemes.is_empty() {
            return Err(InvalidMessage::NoSignatureSchemes);
        }
        let canames = read_vec_u16(r)?;
        Ok(Self {
            certtypes,
            sigschemes,
            canames,
        })
    }
}

/// The extensions of a TLS 1.3 CertificateRequest (RFC 8446 §4.3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CertificateRequestExtensions {
    pub(crate) signature_algorithms: Option<Vec<SignatureScheme>>,
    pub(crate) signature_algorithms_cert: Option<Vec<SignatureScheme>>,
    pub(crate) authorities: Option<Vec<DistinguishedName>>,
    pub(crate) certificate_compression: Option<Vec<CertificateCompressionAlgorithm>>,
    pub(crate) unknown: Vec<ExtensionType>,
    #[cfg(feature = "quic-extended-key-update")]
    pub(crate) invalid_tls_flags: bool,
    /// RFC 9345 §4.1.2: the schemes the server accepts for a client's
    /// delegated credential.
    pub(crate) delegated_credential: Option<Vec<SignatureScheme>>,
    /// RFC 8446 §4.4.2.1: an empty `status_request`, asking the client to
    /// staple OCSP responses to its Certificate entries.
    pub(crate) status_request: Option<()>,
    /// An empty `signed_certificate_timestamp` (RFC 6962 §3.3.1, permitted
    /// in CertificateRequest by RFC 8446 §4.2), asking the client for SCTs.
    pub(crate) sct_request: Option<()>,
    /// RFC 8701 §4.1: an empty GREASE extension of this type, encoded
    /// first. Only for encoding; a GREASE extension reads back as an
    /// unknown one.
    pub(crate) grease_first: Option<u16>,
    /// RFC 8701 §4.1: a one-byte GREASE extension of this type, encoded
    /// last. Only for encoding.
    pub(crate) grease_last: Option<u16>,
}

impl Codec<'_> for CertificateRequestExtensions {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        let out = &mut *list.buf;
        if let Some(grease) = self.grease_first {
            encode_extension(ExtensionType::Unknown(grease), out, |_| {});
        }
        if let Some(s) = &self.signature_algorithms {
            encode_extension(ExtensionType::SignatureAlgorithms, out, |b| {
                encode_vec_u16(b, s)
            });
        }
        if let Some(s) = &self.signature_algorithms_cert {
            encode_extension(ExtensionType::SignatureAlgorithmsCert, out, |b| {
                encode_vec_u16(b, s);
            });
        }
        if let Some(cas) = &self.authorities {
            encode_extension(ExtensionType::CertificateAuthorities, out, |b| {
                encode_vec_u16(b, cas);
            });
        }
        if let Some(algs) = &self.certificate_compression {
            encode_extension(ExtensionType::CompressCertificate, out, |b| {
                encode_vec_u8(b, algs)
            });
        }
        if let Some(schemes) = &self.delegated_credential {
            encode_extension(ExtensionType::DelegatedCredential, out, |b| {
                encode_vec_u16(b, schemes)
            });
        }
        if self.status_request.is_some() {
            encode_extension(ExtensionType::StatusRequest, out, |_| {});
        }
        if self.sct_request.is_some() {
            encode_extension(ExtensionType::SCT, out, |_| {});
        }
        if let Some(grease) = self.grease_last {
            // RFC 8701 §4.1: extensions "with varying length and contents".
            encode_extension(ExtensionType::Unknown(grease), out, |b| b.push(0));
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let mut out = Self::default();
        read_extensions(r, |typ, body| {
            match typ {
                ExtensionType::SignatureAlgorithms => {
                    out.signature_algorithms =
                        Some(read_nonempty_vec_u16(body, "SignatureSchemes")?);
                }
                ExtensionType::SignatureAlgorithmsCert => {
                    out.signature_algorithms_cert =
                        Some(read_nonempty_vec_u16(body, "SignatureSchemesCert")?);
                }
                ExtensionType::CertificateAuthorities => {
                    out.authorities = Some(read_nonempty_vec_u16(body, "CertificateAuthorities")?);
                }
                ExtensionType::CompressCertificate => {
                    out.certificate_compression = Some(crate::msgs::codec::read_nonempty_vec_u8(
                        body,
                        "CertificateCompressionAlgorithms",
                    )?);
                }
                ExtensionType::DelegatedCredential => {
                    out.delegated_credential =
                        Some(read_nonempty_vec_u16(body, "DelegatedCredentialSchemes")?);
                }
                // Both must be empty here: `read_extensions` rejects any
                // body left unread.
                ExtensionType::StatusRequest => out.status_request = Some(()),
                ExtensionType::SCT => out.sct_request = Some(()),
                #[cfg(feature = "quic-extended-key-update")]
                ExtensionType::TLS_FLAGS => {
                    out.invalid_tls_flags = crate::tls13::flags::invalid_proposal(body.rest());
                }
                other => {
                    out.unknown.push(other);
                    body.rest();
                }
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// A TLS 1.3 CertificateRequest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateRequestPayloadTls13 {
    pub(crate) context: PayloadU8,
    pub(crate) extensions: CertificateRequestExtensions,
}

impl Codec<'_> for CertificateRequestPayloadTls13 {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.context.encode(bytes);
        self.extensions.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            context: PayloadU8::read(r)?,
            extensions: CertificateRequestExtensions::read(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls13_certificate_roundtrip() {
        let certs = [
            CertificateDer::from_slice(&[1, 2, 3]),
            CertificateDer::from_slice(&[4, 5]),
        ];
        let ocsp = [7u8, 8];
        let msg = CertificatePayloadTls13::new(certs.iter(), Some(&ocsp));
        let enc = msg.get_encoding();
        let back = CertificatePayloadTls13::read_bytes(&enc).unwrap();
        assert_eq!(back, msg);
        assert_eq!(back.end_entity_ocsp(), ocsp);
        assert_eq!(back.into_certificate_chain().0, certs);
    }

    #[test]
    fn certificate_entry_rejects_unknown_extension() {
        // cert [1] with an extension of type 0x0000 (server_name) and empty
        // body: recognised, but not allowed in a CertificateEntry.
        let bytes = [0, 0, 1, 1, 0, 4, 0, 0, 0, 0];
        assert_eq!(
            CertificateEntry::read_bytes(&bytes),
            Err(InvalidMessage::DisallowedCertificateExtension)
        );
        let bytes = [0, 0, 1, 1, 0, 4, 0, 33, 0, 0];
        assert_eq!(
            CertificateEntry::read_bytes(&bytes),
            Err(InvalidMessage::DisallowedCertificateExtension)
        );
        // An extension type this crate does not know.
        let bytes = [0, 0, 1, 1, 0, 4, 0x12, 0x34, 0, 0];
        assert_eq!(
            CertificateEntry::read_bytes(&bytes),
            Err(InvalidMessage::UnknownCertificateExtension)
        );
    }

    #[test]
    fn certificate_chain_limit() {
        let bytes = [0x01, 0, 1];
        assert_eq!(
            CertificateChain::read_bytes(&bytes),
            Err(InvalidMessage::CertificatePayloadTooLarge)
        );
        let chain = CertificateChain(alloc::vec![CertificateDer::from_slice(&[1])]);
        assert_eq!(
            CertificateChain::read_bytes(&chain.get_encoding()).unwrap(),
            chain
        );
    }

    #[test]
    fn certificate_status() {
        let cs = CertificateStatus::new(&[1, 2, 3]);
        assert_eq!(cs.get_encoding(), [1, 0, 0, 3, 1, 2, 3]);
        assert_eq!(
            CertificateStatus::read_bytes(&[1, 0, 0, 3, 1, 2, 3]).unwrap(),
            cs
        );
        assert_eq!(
            CertificateStatus::read_bytes(&[2, 0, 0, 0]),
            Err(InvalidMessage::InvalidCertificateStatusType)
        );
        let req = CertificateStatusRequest::build_ocsp();
        assert_eq!(
            CertificateStatusRequest::read_bytes(&req.get_encoding()).unwrap(),
            req
        );
    }

    #[test]
    fn certificate_requests() {
        let cr = CertificateRequestPayload {
            certtypes: alloc::vec![ClientCertificateType::ECDSASign],
            sigschemes: alloc::vec![SignatureScheme::ECDSA_NISTP256_SHA256],
            canames: alloc::vec![DistinguishedName::in_sequence(&[1])],
        };
        assert_eq!(
            CertificateRequestPayload::read_bytes(&cr.get_encoding()).unwrap(),
            cr
        );
        let empty_schemes = [1, 0x40, 0, 0, 0, 0];
        assert_eq!(
            CertificateRequestPayload::read_bytes(&empty_schemes),
            Err(InvalidMessage::NoSignatureSchemes)
        );

        let cr13 = CertificateRequestPayloadTls13 {
            context: PayloadU8::empty(),
            extensions: CertificateRequestExtensions {
                signature_algorithms: Some(alloc::vec![SignatureScheme::ED25519]),
                authorities: Some(alloc::vec![DistinguishedName::in_sequence(&[1])]),
                ..Default::default()
            },
        };
        assert_eq!(
            CertificateRequestPayloadTls13::read_bytes(&cr13.get_encoding()).unwrap(),
            cr13
        );

        // GREASE extensions (RFC 8701 §4.1) go first and last, and read
        // back as unknown ones, as a GREASE signature scheme does.
        let mut greased = cr13.clone();
        greased.extensions.signature_algorithms = Some(alloc::vec![
            SignatureScheme::Unknown(0x3a3a),
            SignatureScheme::ED25519
        ]);
        greased.extensions.grease_first = Some(0x1a1a);
        greased.extensions.grease_last = Some(0x2a2a);
        let enc = greased.get_encoding();
        assert_eq!(enc[3..7], [0x1a, 0x1a, 0, 0]);
        assert_eq!(enc[enc.len() - 5..], [0x2a, 0x2a, 0, 1, 0]);
        let read = CertificateRequestPayloadTls13::read_bytes(&enc).unwrap();
        assert_eq!(
            read.extensions.unknown,
            [
                ExtensionType::Unknown(0x1a1a),
                ExtensionType::Unknown(0x2a2a)
            ]
        );
        assert_eq!(
            read.extensions.signature_algorithms,
            greased.extensions.signature_algorithms
        );
        assert_eq!(read.extensions.authorities, cr13.extensions.authorities);
    }

    #[test]
    fn compressed_certificate() {
        let cc = CompressedCertificatePayload {
            alg: CertificateCompressionAlgorithm::Zlib,
            uncompressed_len: 10,
            compressed: PayloadU24(Payload::Borrowed(&[1, 2])),
        };
        assert_eq!(
            CompressedCertificatePayload::read_bytes(&cc.get_encoding()).unwrap(),
            cc
        );
        let at_limit = [0, 1, 0, 0xff, 0xff, 0, 0, 1, 0];
        assert_eq!(
            CompressedCertificatePayload::read_bytes(&at_limit)
                .unwrap()
                .uncompressed_len,
            super::super::MAX_HANDSHAKE_SIZE
        );
        let too_big = [0, 1, 1, 0, 0, 0, 0, 1, 0];
        assert_eq!(
            CompressedCertificatePayload::read_bytes(&too_big),
            Err(InvalidMessage::CertificatePayloadTooLarge)
        );
    }
}
