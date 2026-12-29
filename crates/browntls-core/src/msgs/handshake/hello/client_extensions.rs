//! The extensions of a ClientHello: their fields, encoding and parsing.

use alloc::vec::Vec;

use super::super::extensions::{encode_extension, read_extensions};
use super::super::{
    CertificateStatusRequest, ClientSessionTicket, ClientTicketRequest, DistinguishedName,
    KeyShareEntry, PresharedKeyOffer, ProtocolName, ServerNamePayload, TrustedAuthority,
    encode_trusted_authorities, read_trusted_authorities,
};
use super::dtls;
use crate::ech::codec::EchClientHello;
use crate::enums::ProtocolVersion;
use crate::enums::{CertificateCompressionAlgorithm, CertificateType, SignatureScheme};
use crate::error::InvalidMessage;
use crate::external_binding::{ExternalIdHash, ExternalSessionId};
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::{
    Codec, LengthPrefixedBuffer, ListLength, Reader, encode_vec_u8, encode_vec_u16,
    read_nonempty_vec_u8, read_nonempty_vec_u16,
};
use crate::msgs::enums::{ECPointFormat, ExtensionType, NamedGroup, PskKeyExchangeMode};

/// The extensions a client may send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientExtensions {
    /// RFC 9146: the CID to receive, including an empty CID (DTLS only).
    pub(crate) connection_id: Option<PayloadU8>,
    /// RFC 9853: empty RRC indication, DTLS hello messages only.
    pub(crate) return_routability_check: Option<()>,
    /// RFC 5764 `UseSRTPData`, kept as received: only a DTLS server that
    /// enabled DTLS-SRTP parses it (`dtls::srtp`); others ignore it.
    pub(crate) use_srtp: Option<Payload<'static>>,
    pub(crate) server_name: Option<ServerNamePayload<'static>>,
    pub(crate) named_groups: Option<Vec<NamedGroup>>,
    pub(crate) ec_point_formats: Option<Vec<ECPointFormat>>,
    pub(crate) signature_schemes: Option<Vec<SignatureScheme>>,
    pub(crate) signature_schemes_cert: Option<Vec<SignatureScheme>>,
    pub(crate) protocols: Option<Vec<ProtocolName>>,
    pub(crate) certificate_status_request: Option<CertificateStatusRequest>,
    /// RFC 6961 §2.2: the `status_request_v2` body, a
    /// `CertificateStatusRequestListV2` (TLS 1.2). Kept as received and
    /// parsed only by a server that answers the extension, so that one
    /// that does not ignores it as it ignores an unknown extension.
    pub(crate) status_request_v2: Option<Payload<'static>>,
    pub(crate) sct_request: Option<()>,
    /// RFC 9162 §6.5: an empty `transparency_info` extension.
    pub(crate) transparency_info: Option<()>,
    pub(crate) extended_master_secret: Option<()>,
    /// RFC 7366: an empty `encrypt_then_mac` extension.
    pub(crate) encrypt_then_mac: Option<()>,
    /// RFC 6066 §5: an empty `client_certificate_url` extension (TLS 1.2).
    pub(crate) client_certificate_url: Option<()>,
    /// RFC 6066 §6: the root keys the client says it possesses (TLS 1.2).
    /// The list may be empty.
    pub(crate) trusted_ca_keys: Option<Vec<TrustedAuthority>>,
    /// RFC 6066 §7: an empty `truncated_hmac` extension. Parsed so that a
    /// malformed one is refused; never sent and never acknowledged
    /// (RFC 9325 §4.6).
    pub(crate) truncated_hmac: Option<()>,
    /// RFC 5054 §2.8.1: the `srp` extension body (`srp_I<1..2^8-1>`), kept
    /// raw so that a server without SRP ignores it as before; a server
    /// with SRP decodes it when it selects an SRP suite.
    pub(crate) srp: Option<Payload<'static>>,
    /// RFC 8492 §4.3: the `pwd_protect` and `pwd_clear` extension bodies
    /// (`pwd_name<1..2^8-1>`), kept raw as `srp` is.
    pub(crate) pwd_protect: Option<Payload<'static>>,
    pub(crate) pwd_clear: Option<Payload<'static>>,
    pub(crate) session_ticket: Option<ClientSessionTicket>,
    pub(crate) supported_versions: Option<Vec<ProtocolVersion>>,
    pub(crate) key_shares: Option<Vec<KeyShareEntry>>,
    pub(crate) psk_modes: Option<Vec<PskKeyExchangeMode>>,
    pub(crate) early_data: Option<()>,
    /// RFC 9846 §4.3.6: an empty `post_handshake_auth` extension.
    pub(crate) post_handshake_auth: Option<()>,
    pub(crate) cookie: Option<PayloadU16>,
    pub(crate) renegotiation_info: Option<PayloadU8>,
    pub(crate) certificate_authorities: Option<Vec<DistinguishedName>>,
    pub(crate) certificate_compression: Option<Vec<CertificateCompressionAlgorithm>>,
    pub(crate) client_certificate_types: Option<Vec<CertificateType>>,
    pub(crate) server_certificate_types: Option<Vec<CertificateType>>,
    /// RFC 6091 §3.1: the certificate types for both directions, in
    /// preference order (TLS 1.2), as the body of the extension. It is
    /// read only by a server with OpenPGP settings
    /// (`openpgp::wire::read_offer`), so that without them a malformed one
    /// is ignored as any unknown extension is.
    pub(crate) cert_type: Option<Payload<'static>>,
    pub(crate) transport_parameters: Option<Payload<'static>>,
    #[cfg(feature = "quic-extended-key-update")]
    pub(crate) tls_flags: Option<crate::tls13::flags::Flags>,
    /// Only ever valid inside an EncodedClientHelloInner (RFC 9849 §5.1);
    /// parsed so a server can reject it anywhere else.
    pub(crate) ech_outer_extensions: Option<Vec<ExtensionType>>,
    /// RFC 9849 §5: encoded after every other extension but the GREASE
    /// extension, `padding` and `pre_shared_key`.
    pub(crate) encrypted_client_hello: Option<EchClientHello>,
    /// RFC 9345 §4.1.1: the schemes accepted for a delegated credential.
    pub(crate) delegated_credential: Option<Vec<SignatureScheme>>,
    /// RFC 8449: the largest record we are willing to receive.
    pub(crate) record_size_limit: Option<u16>,
    /// RFC 9149: how many TLS 1.3 tickets we would like.
    pub(crate) ticket_request: Option<ClientTicketRequest>,
    /// RFC 8844 §3.2: the hash of our identity assertion, or empty.
    pub(crate) external_id_hash: Option<ExternalIdHash>,
    /// RFC 8844 §4.3: our external session identifier (SDP `tls-id`).
    pub(crate) external_session_id: Option<ExternalSessionId>,
    /// RFC 7924: the fingerprints of cached messages (TLS 1.2).
    pub(crate) cached_info: Option<crate::cached_info::ClientHelloCachedInfo>,
    /// RFC 6520 §2: the body as received, checked only when configured.
    pub(crate) heartbeat: Option<crate::heartbeat::handshake::HeartbeatExtension>,
    /// RFC 8701: an empty GREASE extension of this type, encoded first.
    /// Never part of `present_types`.
    pub(crate) grease_first: Option<u16>,
    /// RFC 8701: a one-byte GREASE extension of this type, encoded after
    /// every other extension but `padding` and `pre_shared_key`. Never part
    /// of `present_types`.
    pub(crate) grease_last: Option<u16>,
    /// RFC 7685: the length of the all-zero `padding` body, encoded just
    /// before `pre_shared_key`. Never part of `present_types`: a server
    /// must not echo it.
    pub(crate) padding: Option<usize>,
    /// Extension types present but not understood, in order.
    pub(crate) unknown: Vec<ExtensionType>,
    /// Always encoded last (RFC 8446 §4.2.11).
    pub(crate) preshared_key: Option<PresharedKeyOffer>,
    /// RFC 9973 `tls_cert_with_extern_psk`: an empty extension.
    pub(crate) cert_with_extern_psk: Option<()>,
    /// RFC 4681, RFC 5878: the extensions that negotiate supplemental data
    /// (TLS 1.2), bodies as received.
    pub(crate) supplemental: crate::supplemental::extensions::SupplementalExtensions,
}

impl ClientExtensions {
    /// The types of every extension present, for unsolicited-extension checks.
    pub(crate) fn present_types(&self) -> Vec<ExtensionType> {
        let mut out = Vec::new();
        let mut add = |p: bool, t: ExtensionType| {
            if p {
                out.push(t);
            }
        };
        add(self.connection_id.is_some(), ExtensionType::ConnectionId);
        add(
            self.return_routability_check.is_some(),
            ExtensionType::ReturnRoutabilityCheck,
        );
        add(self.use_srtp.is_some(), ExtensionType::UseSRTP);
        add(self.server_name.is_some(), ExtensionType::ServerName);
        add(self.named_groups.is_some(), ExtensionType::EllipticCurves);
        add(
            self.ec_point_formats.is_some(),
            ExtensionType::ECPointFormats,
        );
        add(
            self.signature_schemes.is_some(),
            ExtensionType::SignatureAlgorithms,
        );
        add(
            self.signature_schemes_cert.is_some(),
            ExtensionType::SignatureAlgorithmsCert,
        );
        add(
            self.protocols.is_some(),
            ExtensionType::ALProtocolNegotiation,
        );
        add(
            self.certificate_status_request.is_some(),
            ExtensionType::StatusRequest,
        );
        add(
            self.status_request_v2.is_some(),
            ExtensionType::StatusRequestV2,
        );
        add(self.sct_request.is_some(), ExtensionType::SCT);
        add(
            self.transparency_info.is_some(),
            ExtensionType::TransparencyInfo,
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
        add(self.trusted_ca_keys.is_some(), ExtensionType::TrustedCAKeys);
        add(self.srp.is_some(), ExtensionType::SRP);
        add(self.pwd_protect.is_some(), ExtensionType::PwdProtect);
        add(self.pwd_clear.is_some(), ExtensionType::PwdClear);
        add(self.truncated_hmac.is_some(), ExtensionType::TruncatedHMAC);
        add(self.session_ticket.is_some(), ExtensionType::SessionTicket);
        add(
            self.supported_versions.is_some(),
            ExtensionType::SupportedVersions,
        );
        add(self.key_shares.is_some(), ExtensionType::KeyShare);
        add(self.psk_modes.is_some(), ExtensionType::PSKKeyExchangeModes);
        add(self.early_data.is_some(), ExtensionType::EarlyData);
        add(
            self.post_handshake_auth.is_some(),
            ExtensionType::PostHandshakeAuth,
        );
        add(self.cookie.is_some(), ExtensionType::Cookie);
        add(
            self.renegotiation_info.is_some(),
            ExtensionType::RenegotiationInfo,
        );
        add(
            self.certificate_authorities.is_some(),
            ExtensionType::CertificateAuthorities,
        );
        add(
            self.certificate_compression.is_some(),
            ExtensionType::CompressCertificate,
        );
        add(
            self.client_certificate_types.is_some(),
            ExtensionType::ClientCertificateType,
        );
        add(
            self.server_certificate_types.is_some(),
            ExtensionType::ServerCertificateType,
        );
        add(self.cert_type.is_some(), ExtensionType::CertificateType);
        add(
            self.transport_parameters.is_some(),
            ExtensionType::TransportParameters,
        );
        add(
            self.delegated_credential.is_some(),
            ExtensionType::DelegatedCredential,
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
        add(
            self.ech_outer_extensions.is_some(),
            ExtensionType::EncryptedClientHelloOuterExtensions,
        );
        add(
            self.encrypted_client_hello.is_some(),
            ExtensionType::EncryptedClientHello,
        );
        for typ in self.supplemental.types() {
            add(true, typ);
        }
        for unknown in &self.unknown {
            add(true, *unknown);
        }
        add(self.preshared_key.is_some(), ExtensionType::PreSharedKey);
        out
    }
}

impl ClientExtensions {
    /// Encodes the extension block, the DTLS 1.3 way when `dtls`: the
    /// `cookie` extension first, so that a stateless server finds it in
    /// the first fragment (RFC 9147 §5.1), and DTLS versions in
    /// `supported_versions` (RFC 9147 §5.3).
    pub(crate) fn encode_with(&self, bytes: &mut Vec<u8>, dtls: bool) {
        let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        let out = &mut *list.buf;
        let cookie_first = dtls && self.cookie.is_some();
        if cookie_first && let Some(cookie) = &self.cookie {
            encode_extension(ExtensionType::Cookie, out, |b| cookie.encode(b));
        }
        if dtls && self.return_routability_check.is_some() {
            encode_extension(ExtensionType::ReturnRoutabilityCheck, out, |_| {});
        }
        if dtls && let Some(cid) = &self.connection_id {
            encode_extension(ExtensionType::ConnectionId, out, |b| cid.encode(b));
        }
        if let Some(srtp) = &self.use_srtp {
            encode_extension(ExtensionType::UseSRTP, out, |b| srtp.encode(b));
        }
        if let Some(grease) = self.grease_first {
            encode_extension(ExtensionType::Unknown(grease), out, |_| {});
        }
        if let Some(sn) = &self.server_name {
            encode_extension(ExtensionType::ServerName, out, |b| sn.encode(b));
        }
        if let Some(groups) = &self.named_groups {
            encode_extension(ExtensionType::EllipticCurves, out, |b| {
                encode_vec_u16(b, groups)
            });
        }
        if let Some(formats) = &self.ec_point_formats {
            encode_extension(ExtensionType::ECPointFormats, out, |b| {
                encode_vec_u8(b, formats)
            });
        }
        if let Some(schemes) = &self.signature_schemes {
            encode_extension(ExtensionType::SignatureAlgorithms, out, |b| {
                encode_vec_u16(b, schemes);
            });
        }
        if let Some(schemes) = &self.signature_schemes_cert {
            encode_extension(ExtensionType::SignatureAlgorithmsCert, out, |b| {
                encode_vec_u16(b, schemes);
            });
        }
        if let Some(protocols) = &self.protocols {
            encode_extension(ExtensionType::ALProtocolNegotiation, out, |b| {
                encode_vec_u16(b, protocols);
            });
        }
        if let Some(csr) = &self.certificate_status_request {
            encode_extension(ExtensionType::StatusRequest, out, |b| csr.encode(b));
        }
        if let Some(list) = &self.status_request_v2 {
            encode_extension(ExtensionType::StatusRequestV2, out, |b| list.encode(b));
        }
        if self.sct_request.is_some() {
            encode_extension(ExtensionType::SCT, out, |_| {});
        }
        if self.transparency_info.is_some() {
            encode_extension(ExtensionType::TransparencyInfo, out, |_| {});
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
        if let Some(authorities) = &self.trusted_ca_keys {
            encode_extension(ExtensionType::TrustedCAKeys, out, |b| {
                encode_trusted_authorities(authorities, b);
            });
        }
        if self.truncated_hmac.is_some() {
            encode_extension(ExtensionType::TruncatedHMAC, out, |_| {});
        }
        if let Some(srp) = &self.srp {
            encode_extension(ExtensionType::SRP, out, |b| srp.encode(b));
        }
        self.supplemental.encode(out);
        if let Some(name) = &self.pwd_protect {
            encode_extension(ExtensionType::PwdProtect, out, |b| name.encode(b));
        }
        if let Some(name) = &self.pwd_clear {
            encode_extension(ExtensionType::PwdClear, out, |b| name.encode(b));
        }
        if let Some(ticket) = &self.session_ticket {
            encode_extension(ExtensionType::SessionTicket, out, |b| match ticket {
                ClientSessionTicket::Request => {}
                ClientSessionTicket::Offer(t) => t.encode(b),
            });
        }
        if let Some(versions) = &self.supported_versions {
            encode_extension(ExtensionType::SupportedVersions, out, |b| {
                if dtls {
                    let wire: Vec<ProtocolVersion> =
                        versions.iter().copied().map(dtls::swap_version).collect();
                    encode_vec_u8(b, &wire);
                } else {
                    encode_vec_u8(b, versions);
                }
            });
        }
        if let Some(shares) = &self.key_shares {
            encode_extension(ExtensionType::KeyShare, out, |b| encode_vec_u16(b, shares));
        }
        if let Some(modes) = &self.psk_modes {
            encode_extension(ExtensionType::PSKKeyExchangeModes, out, |b| {
                encode_vec_u8(b, modes)
            });
        }
        if self.early_data.is_some() {
            encode_extension(ExtensionType::EarlyData, out, |_| {});
        }
        if self.post_handshake_auth.is_some() {
            encode_extension(ExtensionType::PostHandshakeAuth, out, |_| {});
        }
        if let Some(cookie) = &self.cookie
            && !cookie_first
        {
            encode_extension(ExtensionType::Cookie, out, |b| cookie.encode(b));
        }
        if let Some(ri) = &self.renegotiation_info {
            encode_extension(ExtensionType::RenegotiationInfo, out, |b| ri.encode(b));
        }
        if let Some(cas) = &self.certificate_authorities {
            encode_extension(ExtensionType::CertificateAuthorities, out, |b| {
                encode_vec_u16(b, cas);
            });
        }
        if let Some(algs) = &self.certificate_compression {
            encode_extension(ExtensionType::CompressCertificate, out, |b| {
                encode_vec_u8(b, algs)
            });
        }
        if let Some(types) = &self.client_certificate_types {
            encode_extension(ExtensionType::ClientCertificateType, out, |b| {
                encode_vec_u8(b, types);
            });
        }
        if let Some(types) = &self.server_certificate_types {
            encode_extension(ExtensionType::ServerCertificateType, out, |b| {
                encode_vec_u8(b, types);
            });
        }
        if let Some(body) = &self.cert_type {
            encode_extension(ExtensionType::CertificateType, out, |b| body.encode(b));
        }
        if let Some(tp) = &self.transport_parameters {
            encode_extension(ExtensionType::TransportParameters, out, |b| tp.encode(b));
        }
        if let Some(schemes) = &self.delegated_credential {
            encode_extension(ExtensionType::DelegatedCredential, out, |b| {
                encode_vec_u16(b, schemes);
            });
        }
        if let Some(limit) = self.record_size_limit {
            encode_extension(ExtensionType::RecordSizeLimit, out, |b| limit.encode(b));
        }
        if let Some(request) = &self.ticket_request {
            encode_extension(ExtensionType::TicketRequest, out, |b| request.encode(b));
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
        if let Some(types) = &self.ech_outer_extensions {
            encode_extension(
                ExtensionType::EncryptedClientHelloOuterExtensions,
                out,
                |b| {
                    encode_vec_u8(b, types);
                },
            );
        }
        if let Some(ech) = &self.encrypted_client_hello {
            encode_extension(ExtensionType::EncryptedClientHello, out, |b| ech.encode(b));
        }
        if let Some(grease) = self.grease_last {
            // RFC 8701 §3: the second GREASE extension is not empty.
            encode_extension(ExtensionType::Unknown(grease), out, |b| b.push(0));
        }
        if let Some(len) = self.padding {
            // RFC 7685 §3: the body is all zeros.
            encode_extension(ExtensionType::Padding, out, |b| {
                b.resize(b.len() + len, 0);
            });
        }
        if let Some(psk) = &self.preshared_key {
            encode_extension(ExtensionType::PreSharedKey, out, |b| psk.encode(b));
        }
    }
}

impl Codec<'_> for ClientExtensions {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.encode_with(bytes, false);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let mut out = Self::default();
        let seen = read_extensions(r, |typ, body| {
            match typ {
                ExtensionType::ReturnRoutabilityCheck => {
                    out.return_routability_check = Some(());
                }
                ExtensionType::ConnectionId => {
                    out.connection_id = Some(PayloadU8::read(body)?);
                }
                ExtensionType::UseSRTP => out.use_srtp = Some(Payload::read(body).into_owned()),
                ExtensionType::ServerName => {
                    out.server_name = Some(ServerNamePayload::read_client(body)?.into_owned());
                }
                ExtensionType::EllipticCurves => {
                    out.named_groups = Some(read_nonempty_vec_u16(body, "NamedGroups")?);
                }
                ExtensionType::ECPointFormats => {
                    out.ec_point_formats = Some(read_nonempty_vec_u8(body, "ECPointFormats")?);
                }
                ExtensionType::SignatureAlgorithms => {
                    out.signature_schemes = Some(read_nonempty_vec_u16(body, "SignatureSchemes")?);
                }
                ExtensionType::SignatureAlgorithmsCert => {
                    out.signature_schemes_cert =
                        Some(read_nonempty_vec_u16(body, "SignatureSchemesCert")?);
                }
                ExtensionType::ALProtocolNegotiation => {
                    out.protocols = Some(read_nonempty_vec_u16(body, "ProtocolNameList")?);
                }
                ExtensionType::StatusRequest => {
                    out.certificate_status_request = Some(CertificateStatusRequest::read(body)?);
                }
                ExtensionType::StatusRequestV2 => {
                    out.status_request_v2 = Some(Payload::read(body).into_owned());
                }
                ExtensionType::SCT => out.sct_request = Some(()),
                // RFC 9162 §6.5: the body must be empty, which
                // `read_extensions` enforces (decode_error otherwise).
                ExtensionType::TransparencyInfo => out.transparency_info = Some(()),
                ExtensionType::ExtendedMasterSecret => out.extended_master_secret = Some(()),
                ExtensionType::EncryptThenMac => out.encrypt_then_mac = Some(()),
                ExtensionType::ClientCertificateUrl => out.client_certificate_url = Some(()),
                ExtensionType::TrustedCAKeys => {
                    out.trusted_ca_keys = Some(read_trusted_authorities(body)?);
                }
                ExtensionType::TruncatedHMAC => out.truncated_hmac = Some(()),
                ExtensionType::SRP => out.srp = Some(Payload::read(body).into_owned()),
                ExtensionType::UserMapping
                | ExtensionType::ClientAuthz
                | ExtensionType::ServerAuthz => out.supplemental.read(typ, body)?,
                ExtensionType::PwdProtect => {
                    out.pwd_protect = Some(Payload::read(body).into_owned());
                }
                ExtensionType::PwdClear => out.pwd_clear = Some(Payload::read(body).into_owned()),
                ExtensionType::SessionTicket => {
                    out.session_ticket = Some(if body.any_left() {
                        ClientSessionTicket::Offer(Payload::read(body).into_owned())
                    } else {
                        ClientSessionTicket::Request
                    });
                }
                ExtensionType::SupportedVersions => {
                    out.supported_versions = Some(read_nonempty_vec_u8(body, "SupportedVersions")?);
                }
                ExtensionType::KeyShare => {
                    out.key_shares = Some(crate::msgs::codec::read_vec_u16(body)?);
                }
                ExtensionType::PSKKeyExchangeModes => {
                    out.psk_modes = Some(read_nonempty_vec_u8(body, "PskKeyExchangeModes")?);
                }
                ExtensionType::EarlyData => out.early_data = Some(()),
                ExtensionType::PostHandshakeAuth => out.post_handshake_auth = Some(()),
                ExtensionType::Cookie => {
                    let cookie = PayloadU16::read(body)?;
                    if cookie.0.is_empty() {
                        return Err(InvalidMessage::IllegalEmptyValue);
                    }
                    out.cookie = Some(cookie);
                }
                ExtensionType::RenegotiationInfo => {
                    out.renegotiation_info = Some(PayloadU8::read(body)?);
                }
                ExtensionType::CertificateAuthorities => {
                    out.certificate_authorities =
                        Some(read_nonempty_vec_u16(body, "CertificateAuthorities")?);
                }
                ExtensionType::CompressCertificate => {
                    out.certificate_compression = Some(read_nonempty_vec_u8(
                        body,
                        "CertificateCompressionAlgorithms",
                    )?);
                }
                ExtensionType::ClientCertificateType => {
                    out.client_certificate_types =
                        Some(read_nonempty_vec_u8(body, "ClientCertificateTypes")?);
                }
                ExtensionType::ServerCertificateType => {
                    out.server_certificate_types =
                        Some(read_nonempty_vec_u8(body, "ServerCertificateTypes")?);
                }
                ExtensionType::CertificateType => {
                    out.cert_type = Some(Payload::read(body).into_owned());
                }
                // RFC 9001 §8.2 only; the pre-RFC draft code point 0xffa5 is
                // left unrecognised.
                ExtensionType::TransportParameters => {
                    out.transport_parameters = Some(Payload::read(body).into_owned());
                }
                ExtensionType::RecordSizeLimit => {
                    out.record_size_limit = Some(u16::read(body)?);
                }
                ExtensionType::TicketRequest => {
                    out.ticket_request = Some(ClientTicketRequest::read(body)?);
                }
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
                    out.cached_info = Some(crate::cached_info::ClientHelloCachedInfo::read(body)?);
                }
                ExtensionType::Heartbeat => {
                    out.heartbeat = Some(crate::heartbeat::handshake::HeartbeatExtension(
                        body.rest().to_vec(),
                    ));
                }
                ExtensionType::Padding => {
                    // RFC 7685 §3: the server ignores the content.
                    out.padding = Some(body.rest().len());
                }
                ExtensionType::PreSharedKey => {
                    out.preshared_key = Some(PresharedKeyOffer::read(body)?);
                }
                ExtensionType::EncryptedClientHelloOuterExtensions => {
                    out.ech_outer_extensions = Some(read_nonempty_vec_u8(body, "OuterExtensions")?);
                }
                ExtensionType::EncryptedClientHello => {
                    out.encrypted_client_hello = Some(EchClientHello::read(body)?);
                }
                ExtensionType::DelegatedCredential => {
                    // SignatureSchemeList:
                    // supported_signature_algorithm<2..2^16-2>.
                    out.delegated_credential =
                        Some(read_nonempty_vec_u16(body, "DelegatedCredentialSchemes")?);
                }
                ExtensionType::TlsCertWithExternPsk => out.cert_with_extern_psk = Some(()),
                other => {
                    out.unknown.push(other);
                    body.rest();
                }
            }
            Ok(())
        })?;
        if out.preshared_key.is_some() && seen.last() != Some(&ExtensionType::PreSharedKey) {
            return Err(InvalidMessage::PreSharedKeyIsNotFinalExtension);
        }
        Ok(out)
    }
}
