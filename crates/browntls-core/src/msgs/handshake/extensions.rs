//! Extension payload building blocks and the extensions a server sends.

use alloc::vec::Vec;
use core::fmt;

use browntls_pki::DnsName;

use super::MAX_EXTENSIONS;
use crate::enums::{CertificateType, ProtocolVersion};
use crate::error::InvalidMessage;
use crate::external_binding::{ExternalIdHash, ExternalSessionId};
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::{
    Codec, LengthPrefixedBuffer, ListLength, Reader, encode_vec_u8, read_list_prefix,
    read_nonempty_vec_u8,
};
use crate::msgs::enums::{ECPointFormat, ExtensionType, NamedGroup, ServerNameType};

/// Iterates over an extension block (`Extension extensions<..>`), calling
/// `handler` for each entry. Duplicate extension types and over-long blocks
/// are rejected before `handler` sees them.
pub(crate) fn read_extensions<'a>(
    r: &mut Reader<'a>,
    mut handler: impl FnMut(ExtensionType, &mut Reader<'a>) -> Result<(), InvalidMessage>,
) -> Result<Vec<ExtensionType>, InvalidMessage> {
    let mut seen = Vec::new();
    let mut sub = read_list_prefix(ListLength::U16, r)?;
    while sub.any_left() {
        if seen.len() >= MAX_EXTENSIONS {
            return Err(InvalidMessage::MessageTooLarge);
        }
        let typ = ExtensionType::read(&mut sub)?;
        if seen.contains(&typ) {
            return Err(InvalidMessage::DuplicateExtension(u16::from(typ)));
        }
        let len = usize::from(u16::read(&mut sub)?);
        let mut body = sub.sub(len)?;
        handler(typ, &mut body)?;
        body.expect_empty("extension")?;
        seen.push(typ);
    }
    Ok(seen)
}

/// Writes one extension: type, u16 length, body produced by `f`.
pub(crate) fn encode_extension(
    typ: ExtensionType,
    bytes: &mut Vec<u8>,
    f: impl FnOnce(&mut Vec<u8>),
) {
    typ.encode(bytes);
    let nested = LengthPrefixedBuffer::new(ListLength::U16, bytes);
    f(nested.buf);
}

/// The `server_name` extension (RFC 6066 §3): exactly one `host_name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServerNamePayload<'a> {
    /// A single, syntactically valid DNS name.
    SingleDnsName(DnsName<'a>),
    /// The server's empty acknowledgement.
    Empty,
}

impl ServerNamePayload<'_> {
    pub(crate) fn into_owned(self) -> ServerNamePayload<'static> {
        match self {
            Self::SingleDnsName(d) => ServerNamePayload::SingleDnsName(d.to_owned()),
            Self::Empty => ServerNamePayload::Empty,
        }
    }

    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::SingleDnsName(name) => {
                let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
                ServerNameType::HostName.encode(list.buf);
                PayloadU16::encode_slice(name.as_ref().as_bytes(), list.buf);
            }
            Self::Empty => {}
        }
    }

    /// Parses the client's form: a non-empty list with exactly one host name.
    pub(crate) fn read_client(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let mut list = read_list_prefix(ListLength::U16, r)?;
        let mut name = None;
        while list.any_left() {
            let typ = ServerNameType::read(&mut list)?;
            let value = PayloadU16::read(&mut list)?;
            match typ {
                ServerNameType::HostName => {
                    if name.is_some() {
                        // RFC 6066 §3: at most one name of each type.
                        return Err(InvalidMessage::InvalidServerName);
                    }
                    let s = core::str::from_utf8(&value.0)
                        .map_err(|_| InvalidMessage::InvalidServerName)?;
                    let dns = DnsName::try_from_ascii(s)
                        .map_err(|_| InvalidMessage::InvalidServerName)?;
                    name = Some(dns.to_owned());
                }
                _ => {
                    // Unknown name types are ignored, as RFC 6066 permits.
                }
            }
        }
        match name {
            Some(name) => Ok(Self::SingleDnsName(name)),
            None => Err(InvalidMessage::InvalidServerName),
        }
    }
}

/// An ALPN protocol name: 1..=255 bytes.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProtocolName(PayloadU8);

impl ProtocolName {
    pub(crate) fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

impl From<Vec<u8>> for ProtocolName {
    fn from(v: Vec<u8>) -> Self {
        Self(PayloadU8::new(v))
    }
}

impl fmt::Debug for ProtocolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.as_ref()) {
            Ok(s) if !s.chars().any(char::is_control) => write!(f, "{s:?}"),
            _ => self.0.fmt(f),
        }
    }
}

impl Codec<'_> for ProtocolName {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.0.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let p = PayloadU8::read(r)?;
        if p.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self(p))
    }
}

/// A `KeyShareEntry` (RFC 8446 §4.2.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyShareEntry {
    pub(crate) group: NamedGroup,
    pub(crate) payload: PayloadU16,
}

impl KeyShareEntry {
    pub(crate) fn new(group: NamedGroup, payload: &[u8]) -> Self {
        Self {
            group,
            payload: PayloadU16::new(payload.to_vec()),
        }
    }
}

impl Codec<'_> for KeyShareEntry {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.group.encode(bytes);
        self.payload.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let group = NamedGroup::read(r)?;
        let payload = PayloadU16::read(r)?;
        if payload.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self { group, payload })
    }
}

/// A `PskIdentity` (RFC 8446 §4.2.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresharedKeyIdentity {
    pub(crate) identity: PayloadU16,
    pub(crate) obfuscated_ticket_age: u32,
}

impl PresharedKeyIdentity {
    pub(crate) fn new(identity: Vec<u8>, obfuscated_ticket_age: u32) -> Self {
        Self {
            identity: PayloadU16::new(identity),
            obfuscated_ticket_age,
        }
    }
}

impl Codec<'_> for PresharedKeyIdentity {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.identity.encode(bytes);
        self.obfuscated_ticket_age.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let identity = PayloadU16::read(r)?;
        if identity.0.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self {
            identity,
            obfuscated_ticket_age: u32::read(r)?,
        })
    }
}

/// A `PskBinderEntry`: 32..=255 bytes of HMAC output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresharedKeyBinder(pub(crate) PayloadU8);

impl PresharedKeyBinder {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(PayloadU8::new(bytes))
    }

    pub(crate) fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

impl Codec<'_> for PresharedKeyBinder {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.0.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let p = PayloadU8::read(r)?;
        if p.0.len() < 32 {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        Ok(Self(p))
    }
}

/// The client's `pre_shared_key` extension body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PresharedKeyOffer {
    pub(crate) identities: Vec<PresharedKeyIdentity>,
    pub(crate) binders: Vec<PresharedKeyBinder>,
}

impl PresharedKeyOffer {
    #[cfg(test)]
    pub(crate) fn new(id: PresharedKeyIdentity, binder: Vec<u8>) -> Self {
        Self {
            identities: alloc::vec![id],
            binders: alloc::vec![PresharedKeyBinder::new(binder)],
        }
    }

    /// The length of the encoded binders list, which the binder computation
    /// excludes from the transcript (RFC 8446 §4.2.11.2).
    pub(crate) fn binders_encoded_len(&self) -> usize {
        2 + self
            .binders
            .iter()
            .map(|b| 1 + b.as_ref().len())
            .sum::<usize>()
    }
}

impl Codec<'_> for PresharedKeyOffer {
    fn encode(&self, bytes: &mut Vec<u8>) {
        crate::msgs::codec::encode_vec_u16(bytes, &self.identities);
        crate::msgs::codec::encode_vec_u16(bytes, &self.binders);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            identities: crate::msgs::codec::read_nonempty_vec_u16(r, "PskIdentities")?,
            binders: crate::msgs::codec::read_nonempty_vec_u16(r, "PskBinders")?,
        })
    }
}

/// The client's `session_ticket` extension (RFC 5077 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ClientSessionTicket {
    /// An empty extension requesting a ticket.
    Request,
    /// A previously issued ticket.
    Offer(Payload<'static>),
}

/// The client's `ticket_request` extension body (RFC 9149 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientTicketRequest {
    /// Tickets wanted when the server negotiates a new session.
    pub(crate) new_session_count: u8,
    /// Tickets wanted when the server resumes the offered session.
    pub(crate) resumption_count: u8,
}

impl Codec<'_> for ClientTicketRequest {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.new_session_count.encode(bytes);
        self.resumption_count.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            new_session_count: u8::read(r)?,
            resumption_count: u8::read(r)?,
        })
    }
}

/// The extensions a server may send in ServerHello or EncryptedExtensions.
///
/// Which of these are permitted in which message is decided by the handshake
/// state machine; the codec only guarantees well-formedness and uniqueness.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServerExtensions {
    /// RFC 9146: DTLS ServerHello only, never EncryptedExtensions.
    pub(crate) connection_id: Option<PayloadU8>,
    /// RFC 9853: empty RRC indication, DTLS hello messages only.
    pub(crate) return_routability_check: Option<()>,
    /// RFC 5764 `UseSRTPData` (DTLS 1.2 ServerHello, DTLS 1.3
    /// EncryptedExtensions), kept as received: only a client that offered
    /// it parses it (`dtls::srtp`); to others it is unsolicited.
    pub(crate) use_srtp: Option<Payload<'static>>,
    pub(crate) server_name_ack: Option<()>,
    pub(crate) alpn: Option<ProtocolName>,
    pub(crate) ec_point_formats: Option<Vec<ECPointFormat>>,
    pub(crate) extended_master_secret: Option<()>,
    /// RFC 7366: an empty `encrypt_then_mac` extension.
    pub(crate) encrypt_then_mac: Option<()>,
    /// RFC 6066 §5: an empty `client_certificate_url` extension (TLS 1.2
    /// ServerHello): the server accepts a CertificateURL message.
    pub(crate) client_certificate_url: Option<()>,
    /// RFC 6066 §6: an empty `trusted_ca_keys` extension (TLS 1.2
    /// ServerHello): the client's list guided the certificate choice.
    pub(crate) trusted_ca_keys_ack: Option<()>,
    /// RFC 6066 §7: an empty `truncated_hmac` extension. Parsed so that a
    /// client can tell it from an extension it does not know; never sent,
    /// and never offered, so receiving it is always unsolicited (RFC 9325
    /// §4.6).
    pub(crate) truncated_hmac: Option<()>,
    pub(crate) session_ticket_ack: Option<()>,
    pub(crate) status_request_ack: Option<()>,
    /// RFC 6961 §2.2: the TLS 1.2 ServerHello's `status_request_v2`, whose
    /// body must be empty. Kept as received, so that a client that did not
    /// offer the extension refuses it as unsolicited whatever its body.
    pub(crate) status_request_v2_ack: Option<Payload<'static>>,
    pub(crate) sct_list: Option<Payload<'static>>,
    /// RFC 9162 §6.5, TLS 1.2 ServerHello: a `TransItemList`, an empty
    /// list or nothing, checked when parsed.
    pub(crate) transparency_info: Option<Payload<'static>>,
    pub(crate) renegotiation_info: Option<PayloadU8>,
    pub(crate) key_share: Option<KeyShareEntry>,
    pub(crate) pre_shared_key: Option<u16>,
    pub(crate) supported_versions: Option<ProtocolVersion>,
    pub(crate) early_data: Option<()>,
    pub(crate) transport_parameters: Option<Payload<'static>>,
    #[cfg(feature = "quic-extended-key-update")]
    pub(crate) tls_flags: Option<crate::tls13::flags::Flags>,
    pub(crate) client_certificate_type: Option<CertificateType>,
    pub(crate) server_certificate_type: Option<CertificateType>,
    /// RFC 6091 §3.2: the certificate type for both directions (TLS 1.2
    /// ServerHello), as the body of the extension. It is read only by a
    /// client that offered `cert_type` (`openpgp::wire::read_answer`); an
    /// unsolicited one is refused before, whatever its body.
    pub(crate) cert_type: Option<Payload<'static>>,
    /// TLS 1.3 EncryptedExtensions only: the server's groups, in preference
    /// order (RFC 9846 §4.3.7). Informational for the client.
    pub(crate) supported_groups: Option<Vec<NamedGroup>>,
    /// TLS 1.3 EncryptedExtensions only: the server's ECH retry
    /// configurations, an `ECHConfigList` with its length prefix (RFC 9849
    /// §5). Checked to be well formed when parsed.
    pub(crate) encrypted_client_hello: Option<Vec<u8>>,
    /// RFC 8449: the largest record the server is willing to receive (TLS
    /// 1.2 ServerHello, TLS 1.3 EncryptedExtensions).
    pub(crate) record_size_limit: Option<u16>,
    /// RFC 9149 §3: TLS 1.3 EncryptedExtensions only, the number of
    /// tickets the server expects to send (`expected_count`).
    pub(crate) ticket_request: Option<u8>,
    /// RFC 8844 §3.2: TLS 1.2 ServerHello, TLS 1.3 EncryptedExtensions.
    pub(crate) external_id_hash: Option<ExternalIdHash>,
    /// RFC 8844 §4.3: TLS 1.2 ServerHello, TLS 1.3 EncryptedExtensions.
    pub(crate) external_session_id: Option<ExternalSessionId>,
    /// RFC 7924 §3: the cached information types the TLS 1.2 ServerHello
    /// acknowledges.
    pub(crate) cached_info: Option<crate::cached_info::ServerHelloCachedInfo>,
    /// RFC 6520 §2: TLS 1.2 ServerHello, TLS 1.3 EncryptedExtensions; the
    /// body as received, checked only when configured.
    pub(crate) heartbeat: Option<crate::heartbeat::handshake::HeartbeatExtension>,
    /// Extension types that were present but not understood, in order.
    pub(crate) unknown: Vec<ExtensionType>,
    /// RFC 9973 `tls_cert_with_extern_psk` (ServerHello): an empty extension.
    pub(crate) cert_with_extern_psk: Option<()>,
    /// RFC 4681, RFC 5878: the extensions that negotiate supplemental data
    /// (TLS 1.2 ServerHello), bodies as received.
    pub(crate) supplemental: crate::supplemental::extensions::SupplementalExtensions,
}

impl ServerExtensions {
    /// The types of every extension present, for unsolicited-extension checks.
    pub(crate) fn present_types(&self) -> Vec<ExtensionType> {
        let mut out = Vec::new();
        let mut add = |present: bool, typ: ExtensionType| {
            if present {
                out.push(typ);
            }
        };
        add(self.connection_id.is_some(), ExtensionType::ConnectionId);
        add(
            self.return_routability_check.is_some(),
            ExtensionType::ReturnRoutabilityCheck,
        );
        add(self.use_srtp.is_some(), ExtensionType::UseSRTP);
        add(self.server_name_ack.is_some(), ExtensionType::ServerName);
        add(self.alpn.is_some(), ExtensionType::ALProtocolNegotiation);
        add(
            self.ec_point_formats.is_some(),
            ExtensionType::ECPointFormats,
        );
        add(
            self.extended_master_secret.is_some(),
            ExtensionType::ExtendedMasterSecret,
        );
        add(
            self.encrypt_then_mac.is_some(),
            ExtensionType::EncryptThenMac,
        );
        add(
            self.client_certificate_url.is_some(),
            ExtensionType::ClientCertificateUrl,
        );
        add(
            self.trusted_ca_keys_ack.is_some(),
            ExtensionType::TrustedCAKeys,
        );
        add(self.truncated_hmac.is_some(), ExtensionType::TruncatedHMAC);
        add(
            self.session_ticket_ack.is_some(),
            ExtensionType::SessionTicket,
        );
        add(
            self.status_request_ack.is_some(),
            ExtensionType::StatusRequest,
        );
        add(
            self.status_request_v2_ack.is_some(),
            ExtensionType::StatusRequestV2,
        );
        add(self.sct_list.is_some(), ExtensionType::SCT);
        add(
            self.transparency_info.is_some(),
            ExtensionType::TransparencyInfo,
        );
        add(
            self.renegotiation_info.is_some(),
            ExtensionType::RenegotiationInfo,
        );
        add(self.key_share.is_some(), ExtensionType::KeyShare);
        add(self.pre_shared_key.is_some(), ExtensionType::PreSharedKey);
        add(
            self.supported_versions.is_some(),
            ExtensionType::SupportedVersions,
        );
        add(self.early_data.is_some(), ExtensionType::EarlyData);
        add(
            self.transport_parameters.is_some(),
            ExtensionType::TransportParameters,
        );
        add(
            self.client_certificate_type.is_some(),
            ExtensionType::ClientCertificateType,
        );
        add(
            self.server_certificate_type.is_some(),
            ExtensionType::ServerCertificateType,
        );
        add(self.cert_type.is_some(), ExtensionType::CertificateType);
        add(
            self.supported_groups.is_some(),
            ExtensionType::EllipticCurves,
        );
        add(
            self.encrypted_client_hello.is_some(),
            ExtensionType::EncryptedClientHello,
        );
        add(
            self.record_size_limit.is_some(),
            ExtensionType::RecordSizeLimit,
        );
        add(self.ticket_request.is_some(), ExtensionType::TicketRequest);
        #[cfg(feature = "quic-extended-key-update")]
        add(self.tls_flags.is_some(), ExtensionType::TLS_FLAGS);
        add(self.cached_info.is_some(), ExtensionType::CachedInfo);
        add(self.heartbeat.is_some(), ExtensionType::Heartbeat);
        add(
            self.external_id_hash.is_some(),
            ExtensionType::ExternalIdHash,
        );
        add(
            self.external_session_id.is_some(),
            ExtensionType::ExternalSessionId,
        );
        add(
            self.cert_with_extern_psk.is_some(),
            ExtensionType::TlsCertWithExternPsk,
        );
        out.extend(self.supplemental.types());
        out.extend(self.unknown.iter().copied());
        out
    }
}

impl Codec<'_> for ServerExtensions {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        let out = &mut *list.buf;
        if self.return_routability_check.is_some() {
            encode_extension(ExtensionType::ReturnRoutabilityCheck, out, |_| {});
        }
        if let Some(cid) = &self.connection_id {
            encode_extension(ExtensionType::ConnectionId, out, |b| cid.encode(b));
        }
        if let Some(srtp) = &self.use_srtp {
            encode_extension(ExtensionType::UseSRTP, out, |b| srtp.encode(b));
        }
        if self.server_name_ack.is_some() {
            encode_extension(ExtensionType::ServerName, out, |_| {});
        }
        if let Some(alpn) = &self.alpn {
            encode_extension(ExtensionType::ALProtocolNegotiation, out, |b| {
                crate::msgs::codec::encode_vec_u16(b, core::slice::from_ref(alpn));
            });
        }
        if let Some(formats) = &self.ec_point_formats {
            encode_extension(ExtensionType::ECPointFormats, out, |b| {
                encode_vec_u8(b, formats)
            });
        }
        if self.extended_master_secret.is_some() {
            encode_extension(ExtensionType::ExtendedMasterSecret, out, |_| {});
        }
        if self.encrypt_then_mac.is_some() {
            encode_extension(ExtensionType::EncryptThenMac, out, |_| {});
        }
        if self.client_certificate_url.is_some() {
            encode_extension(ExtensionType::ClientCertificateUrl, out, |_| {});
        }
        if self.trusted_ca_keys_ack.is_some() {
            encode_extension(ExtensionType::TrustedCAKeys, out, |_| {});
        }
        if self.truncated_hmac.is_some() {
            encode_extension(ExtensionType::TruncatedHMAC, out, |_| {});
        }
        self.supplemental.encode(out);
        if self.session_ticket_ack.is_some() {
            encode_extension(ExtensionType::SessionTicket, out, |_| {});
        }
        if self.status_request_ack.is_some() {
            encode_extension(ExtensionType::StatusRequest, out, |_| {});
        }
        if let Some(body) = &self.status_request_v2_ack {
            encode_extension(ExtensionType::StatusRequestV2, out, |b| body.encode(b));
        }
        if let Some(sct) = &self.sct_list {
            encode_extension(ExtensionType::SCT, out, |b| sct.encode(b));
        }
        if let Some(list) = &self.transparency_info {
            encode_extension(ExtensionType::TransparencyInfo, out, |b| list.encode(b));
        }
        if let Some(ri) = &self.renegotiation_info {
            encode_extension(ExtensionType::RenegotiationInfo, out, |b| ri.encode(b));
        }
        if let Some(ks) = &self.key_share {
            encode_extension(ExtensionType::KeyShare, out, |b| ks.encode(b));
        }
        if let Some(psk) = &self.pre_shared_key {
            encode_extension(ExtensionType::PreSharedKey, out, |b| psk.encode(b));
        }
        if let Some(v) = &self.supported_versions {
            encode_extension(ExtensionType::SupportedVersions, out, |b| v.encode(b));
        }
        if self.early_data.is_some() {
            encode_extension(ExtensionType::EarlyData, out, |_| {});
        }
        if let Some(tp) = &self.transport_parameters {
            encode_extension(ExtensionType::TransportParameters, out, |b| tp.encode(b));
        }
        if let Some(ct) = &self.client_certificate_type {
            encode_extension(ExtensionType::ClientCertificateType, out, |b| ct.encode(b));
        }
        if let Some(ct) = &self.server_certificate_type {
            encode_extension(ExtensionType::ServerCertificateType, out, |b| ct.encode(b));
        }
        if let Some(body) = &self.cert_type {
            encode_extension(ExtensionType::CertificateType, out, |b| body.encode(b));
        }
        if let Some(groups) = &self.supported_groups {
            encode_extension(ExtensionType::EllipticCurves, out, |b| {
                crate::msgs::codec::encode_vec_u16(b, groups)
            });
        }
        if let Some(list) = &self.encrypted_client_hello {
            encode_extension(ExtensionType::EncryptedClientHello, out, |b| {
                b.extend_from_slice(list);
            });
        }
        if let Some(limit) = self.record_size_limit {
            encode_extension(ExtensionType::RecordSizeLimit, out, |b| limit.encode(b));
        }
        if let Some(count) = self.ticket_request {
            encode_extension(ExtensionType::TicketRequest, out, |b| count.encode(b));
        }
        #[cfg(feature = "quic-extended-key-update")]
        if let Some(flags) = &self.tls_flags {
            encode_extension(ExtensionType::TLS_FLAGS, out, |b| flags.encode(b));
        }
        if let Some(hash) = &self.external_id_hash {
            encode_extension(ExtensionType::ExternalIdHash, out, |b| hash.encode(b));
        }
        if let Some(id) = &self.external_session_id {
            encode_extension(ExtensionType::ExternalSessionId, out, |b| id.encode(b));
        }
        if let Some(cached) = &self.cached_info {
            encode_extension(ExtensionType::CachedInfo, out, |b| cached.encode(b));
        }
        if let Some(heartbeat) = &self.heartbeat {
            encode_extension(ExtensionType::Heartbeat, out, |b| {
                b.extend_from_slice(&heartbeat.0);
            });
        }
        if self.cert_with_extern_psk.is_some() {
            encode_extension(ExtensionType::TlsCertWithExternPsk, out, |_| {});
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let mut out = Self::default();
        read_extensions(r, |typ, body| {
            match typ {
                ExtensionType::ReturnRoutabilityCheck => {
                    out.return_routability_check = Some(());
                }
                ExtensionType::ConnectionId => {
                    out.connection_id = Some(PayloadU8::read(body)?);
                }
                ExtensionType::UseSRTP => out.use_srtp = Some(Payload::read(body).into_owned()),
                ExtensionType::ServerName => out.server_name_ack = Some(()),
                ExtensionType::ALProtocolNegotiation => {
                    let mut names: Vec<ProtocolName> =
                        crate::msgs::codec::read_nonempty_vec_u16(body, "ProtocolNameList")?;
                    if names.len() != 1 {
                        return Err(InvalidMessage::TrailingData("ProtocolNameList"));
                    }
                    out.alpn = names.pop();
                }
                ExtensionType::ECPointFormats => {
                    out.ec_point_formats = Some(read_nonempty_vec_u8(body, "ECPointFormatList")?);
                }
                ExtensionType::ExtendedMasterSecret => out.extended_master_secret = Some(()),
                ExtensionType::EncryptThenMac => out.encrypt_then_mac = Some(()),
                ExtensionType::ClientCertificateUrl => out.client_certificate_url = Some(()),
                ExtensionType::TrustedCAKeys => out.trusted_ca_keys_ack = Some(()),
                ExtensionType::TruncatedHMAC => out.truncated_hmac = Some(()),
                ExtensionType::UserMapping
                | ExtensionType::ClientAuthz
                | ExtensionType::ServerAuthz => out.supplemental.read(typ, body)?,
                ExtensionType::SessionTicket => out.session_ticket_ack = Some(()),
                ExtensionType::StatusRequest => out.status_request_ack = Some(()),
                ExtensionType::StatusRequestV2 => {
                    out.status_request_v2_ack = Some(Payload::read(body).into_owned());
                }
                ExtensionType::SCT => out.sct_list = Some(Payload::read(body).into_owned()),
                ExtensionType::TransparencyInfo => {
                    let list = body.rest();
                    super::CertificatePayloadTls13::validate_transparency_info(list)?;
                    out.transparency_info = Some(Payload::new(list.to_vec()));
                }
                ExtensionType::RenegotiationInfo => {
                    out.renegotiation_info = Some(PayloadU8::read(body)?);
                }
                ExtensionType::KeyShare => out.key_share = Some(KeyShareEntry::read(body)?),
                ExtensionType::PreSharedKey => out.pre_shared_key = Some(u16::read(body)?),
                ExtensionType::SupportedVersions => {
                    out.supported_versions = Some(ProtocolVersion::read(body)?);
                }
                ExtensionType::EarlyData => out.early_data = Some(()),
                // RFC 9001 §8.2 only; the pre-RFC draft code point 0xffa5 is
                // left unrecognised.
                ExtensionType::TransportParameters => {
                    out.transport_parameters = Some(Payload::read(body).into_owned());
                }
                ExtensionType::ClientCertificateType => {
                    out.client_certificate_type = Some(CertificateType::read(body)?);
                }
                ExtensionType::ServerCertificateType => {
                    out.server_certificate_type = Some(CertificateType::read(body)?);
                }
                ExtensionType::CertificateType => {
                    out.cert_type = Some(Payload::read(body).into_owned());
                }
                ExtensionType::EllipticCurves => {
                    out.supported_groups = Some(crate::msgs::codec::read_nonempty_vec_u16(
                        body,
                        "NamedGroups",
                    )?);
                }
                ExtensionType::EncryptedClientHello => {
                    // RFC 9849 §6.1.6: a malformed list is decode_error.
                    let list = body.rest();
                    crate::ech::config::read_config_list(list)?;
                    out.encrypted_client_hello = Some(list.to_vec());
                }
                ExtensionType::RecordSizeLimit => {
                    out.record_size_limit = Some(u16::read(body)?);
                }
                ExtensionType::TicketRequest => out.ticket_request = Some(u8::read(body)?),
                #[cfg(feature = "quic-extended-key-update")]
                ExtensionType::TLS_FLAGS => {
                    out.tls_flags = Some(crate::tls13::flags::Flags::read(body.rest()));
                }
                ExtensionType::ExternalIdHash => {
                    out.external_id_hash = Some(ExternalIdHash::read(body)?);
                }
                ExtensionType::ExternalSessionId => {
                    out.external_session_id = Some(ExternalSessionId::read(body)?);
                }
                ExtensionType::CachedInfo => {
                    out.cached_info = Some(crate::cached_info::ServerHelloCachedInfo::read(body)?);
                }
                ExtensionType::Heartbeat => {
                    out.heartbeat = Some(crate::heartbeat::handshake::HeartbeatExtension(
                        body.rest().to_vec(),
                    ));
                }
                ExtensionType::TlsCertWithExternPsk => out.cert_with_extern_psk = Some(()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_loop_rejects_duplicates_and_overrun() {
        // two ServerName extensions
        let bytes = [0, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        let err = read_extensions(&mut Reader::init(&bytes), |_, _| Ok(())).unwrap_err();
        assert_eq!(err, InvalidMessage::DuplicateExtension(0));
        // body length overruns the block
        let bytes = [0, 4, 0, 0, 0, 5];
        let err = read_extensions(&mut Reader::init(&bytes), |_, _| Ok(())).unwrap_err();
        assert_eq!(err, InvalidMessage::MessageTooShort);
        // handler leaves bytes unread
        let bytes = [0, 5, 0, 0, 0, 1, 7];
        let err = read_extensions(&mut Reader::init(&bytes), |_, _| Ok(())).unwrap_err();
        assert_eq!(err, InvalidMessage::TrailingData("extension"));
    }

    #[test]
    fn server_name_payload() {
        let name = ServerNamePayload::SingleDnsName(DnsName::try_from("example.com").unwrap());
        let mut bytes = Vec::new();
        name.encode(&mut bytes);
        assert_eq!(
            bytes,
            [
                0, 14, 0, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'
            ]
        );
        let back = ServerNamePayload::read_client(&mut Reader::init(&bytes)).unwrap();
        assert_eq!(back, name);
        // IP literal is not a valid host_name
        let bad = [0, 10, 0, 0, 7, b'1', b'.', b'2', b'.', b'3', b'.', b'4'];
        assert_eq!(
            ServerNamePayload::read_client(&mut Reader::init(&bad)),
            Err(InvalidMessage::InvalidServerName)
        );
        // two host names
        let mut two = Vec::new();
        two.extend([0, 12, 0, 0, 1, b'a', 0, 0, 1, b'b', 0, 0, 1, b'c']);
        assert_eq!(
            ServerNamePayload::read_client(&mut Reader::init(&two)),
            Err(InvalidMessage::InvalidServerName)
        );
        // no host name entry at all
        assert_eq!(
            ServerNamePayload::read_client(&mut Reader::init(&[0, 0])),
            Err(InvalidMessage::InvalidServerName)
        );
    }

    #[test]
    fn server_extensions_roundtrip() {
        let exts = ServerExtensions {
            server_name_ack: Some(()),
            alpn: Some(ProtocolName::from(b"h2".to_vec())),
            key_share: Some(KeyShareEntry::new(NamedGroup::X25519, &[1; 32])),
            pre_shared_key: Some(0),
            supported_versions: Some(ProtocolVersion::TLSv1_3),
            ..Default::default()
        };
        let enc = exts.get_encoding();
        let back = ServerExtensions::read_bytes(&enc).unwrap();
        assert_eq!(back, exts);
        assert_eq!(
            back.present_types(),
            [
                ExtensionType::ServerName,
                ExtensionType::ALProtocolNegotiation,
                ExtensionType::KeyShare,
                ExtensionType::PreSharedKey,
                ExtensionType::SupportedVersions
            ]
        );
        assert!(ServerExtensions::default().present_types().is_empty());
        assert_eq!(alloc::format!("{:?}", exts.alpn.unwrap()), "\"h2\"");
    }

    #[test]
    fn server_rfc6066_legacy_extensions() {
        let exts = ServerExtensions {
            client_certificate_url: Some(()),
            trusted_ca_keys_ack: Some(()),
            truncated_hmac: Some(()),
            ..Default::default()
        };
        let enc = exts.get_encoding();
        assert_eq!(enc, [0, 12, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0]);
        let back = ServerExtensions::read_bytes(&enc).unwrap();
        assert_eq!(back, exts);
        assert!(back.unknown.is_empty());
        assert_eq!(
            back.present_types(),
            [
                ExtensionType::ClientCertificateUrl,
                ExtensionType::TrustedCAKeys,
                ExtensionType::TruncatedHMAC
            ]
        );
        // RFC 6066 §5, §6, §7: each is empty in a ServerHello.
        for typ in [2, 3, 4] {
            assert_eq!(
                ServerExtensions::read_bytes(&[0, 5, 0, typ, 0, 1, 0]),
                Err(InvalidMessage::TrailingData("extension"))
            );
        }
    }

    #[test]
    fn server_alpn_must_have_one_name() {
        // ALPN extension with two protocol names
        let bytes = [0, 10, 0, 0x10, 0, 6, 0, 4, 1, b'a', 1, b'b'];
        assert_eq!(
            ServerExtensions::read_bytes(&bytes),
            Err(InvalidMessage::TrailingData("ProtocolNameList"))
        );
    }

    #[test]
    fn binder_too_short() {
        assert_eq!(
            PresharedKeyBinder::read_bytes(&[2, 1, 2]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
        let offer = PresharedKeyOffer::new(
            PresharedKeyIdentity::new(alloc::vec![1], 5),
            alloc::vec![0; 32],
        );
        assert_eq!(offer.binders_encoded_len(), 2 + 33);
        assert_eq!(
            PresharedKeyOffer::read_bytes(&offer.get_encoding()).unwrap(),
            offer
        );
    }
}
