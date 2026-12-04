//! ClientHello, ServerHello and HelloRetryRequest.

use alloc::vec::Vec;

pub(crate) use self::client_extensions::ClientExtensions;
use super::extensions::{encode_extension, read_extensions};
use super::{
    HandshakePayload, KeyShareEntry, MAX_HANDSHAKE_SIZE, ProtocolName, Random, ServerExtensions,
    ServerNamePayload, SessionId, read_payload,
};
use crate::enums::{CipherSuite, HandshakeType, ProtocolVersion, SignatureScheme};
use crate::error::InvalidMessage;
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::{
    Codec, LengthPrefixedBuffer, ListLength, Reader, encode_vec_u8, encode_vec_u16,
    read_nonempty_vec_u8, read_nonempty_vec_u16, u24,
};
use crate::msgs::enums::{Compression, ExtensionType, NamedGroup};

/// The special `Random` value that marks a HelloRetryRequest (RFC 8446 §4.1.3).
pub(crate) static HELLO_RETRY_REQUEST_RANDOM: Random = Random([
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

/// A ClientHello message (RFC 8446 §4.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHelloPayload {
    pub(crate) client_version: ProtocolVersion,
    pub(crate) random: Random,
    pub(crate) session_id: SessionId,
    /// DTLS 1.3 only (RFC 9147 §5.3): `legacy_cookie`, which follows
    /// `legacy_session_id`. `Some` selects the DTLS encoding, whose
    /// versions (held here in their TLS form) are DTLS ones on the wire.
    pub(crate) legacy_cookie: Option<PayloadU8>,
    pub(crate) cipher_suites: Vec<CipherSuite>,
    pub(crate) compression_methods: Vec<Compression>,
    pub(crate) extensions: ClientExtensions,
}

impl Codec<'_> for ClientHelloPayload {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let dtls = self.legacy_cookie.is_some();
        dtls::on_wire(self.client_version, dtls).encode(bytes);
        self.random.encode(bytes);
        self.session_id.encode(bytes);
        if let Some(cookie) = &self.legacy_cookie {
            cookie.encode(bytes);
        }
        encode_vec_u16(bytes, &self.cipher_suites);
        encode_vec_u8(bytes, &self.compression_methods);
        self.extensions.encode_with(bytes, dtls);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Self::read_with(r, false)
    }
}

impl ClientHelloPayload {
    /// Reads a ClientHello, in the DTLS 1.3 encoding when `dtls` (see
    /// `legacy_cookie`).
    fn read_with(r: &mut Reader<'_>, dtls: bool) -> Result<Self, InvalidMessage> {
        let client_version = dtls::on_wire(ProtocolVersion::read(r)?, dtls);
        let random = Random::read(r)?;
        let session_id = SessionId::read(r)?;
        let legacy_cookie = match dtls {
            true => Some(PayloadU8::read(r)?),
            false => None,
        };
        let cipher_suites = read_nonempty_vec_u16(r, "CipherSuites")?;
        let compression_methods = read_nonempty_vec_u8(r, "CompressionMethods")?;
        // RFC 5246 §7.4.1.2: the extensions block is optional for TLS 1.2
        // clients. Accept its absence; every TLS 1.3 client sends it.
        let mut extensions = if r.any_left() {
            ClientExtensions::read(r)?
        } else {
            ClientExtensions::default()
        };
        if dtls && let Some(versions) = &mut extensions.supported_versions {
            for version in versions.iter_mut() {
                *version = dtls::swap_version(*version);
            }
        }
        Ok(Self {
            client_version,
            random,
            session_id,
            legacy_cookie,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }

    /// Whether this is the DTLS 1.3 encoding (see `legacy_cookie`).
    pub(crate) fn is_dtls(&self) -> bool {
        self.legacy_cookie.is_some()
    }

    /// `legacy_version` as it goes on the wire.
    pub(crate) fn wire_version(&self) -> ProtocolVersion {
        dtls::on_wire(self.client_version, self.is_dtls())
    }

    /// The ALPN protocols offered, if any.
    pub(crate) fn alpn_protocols(&self) -> Option<&[ProtocolName]> {
        self.extensions.protocols.as_deref()
    }

    /// The signature schemes offered, if any.
    pub(crate) fn signature_schemes(&self) -> Option<&[SignatureScheme]> {
        self.extensions.signature_schemes.as_deref()
    }

    /// The key shares offered, if any.
    pub(crate) fn key_shares(&self) -> Option<&[KeyShareEntry]> {
        self.extensions.key_shares.as_deref()
    }

    /// The named groups offered, if any.
    pub(crate) fn named_groups(&self) -> Option<&[NamedGroup]> {
        self.extensions.named_groups.as_deref()
    }

    /// The SNI host name, if a valid one was sent.
    pub(crate) fn sni(&self) -> Option<&browntls_pki::DnsName<'static>> {
        match &self.extensions.server_name {
            Some(ServerNamePayload::SingleDnsName(d)) => Some(d),
            _ => None,
        }
    }

    pub(crate) fn ems_support_offered(&self) -> bool {
        self.extensions.extended_master_secret.is_some()
    }

    pub(crate) fn early_data_offered(&self) -> bool {
        self.extensions.early_data.is_some()
    }

    /// Whether any two key shares name the same group (RFC 8446 §4.2.8).
    pub(crate) fn has_duplicate_key_share(&self) -> bool {
        let Some(shares) = self.key_shares() else {
            return false;
        };
        for (i, a) in shares.iter().enumerate() {
            if shares[i + 1..].iter().any(|b| b.group == a.group) {
                return true;
            }
        }
        false
    }

    /// Whether any two certificate compression algorithms repeat.
    pub(crate) fn has_duplicate_certificate_compression(&self) -> bool {
        let Some(algs) = &self.extensions.certificate_compression else {
            return false;
        };
        for (i, a) in algs.iter().enumerate() {
            if algs[i + 1..].contains(a) {
                return true;
            }
        }
        false
    }
}

/// A ServerHello message (RFC 8446 §4.1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerHelloPayload {
    pub(crate) legacy_version: ProtocolVersion,
    pub(crate) random: Random,
    pub(crate) session_id: SessionId,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) compression_method: Compression,
    pub(crate) extensions: ServerExtensions,
    /// DTLS 1.3 (RFC 9147 §5.4): the versions, held here in their TLS
    /// form, are DTLS ones on the wire.
    pub(crate) dtls: bool,
}

/// The result of parsing a ServerHello-shaped message.
// Short-lived: `HandshakePayload::read` converts it at once, so boxing the
// larger variant would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ServerHelloOrRetry {
    Hello(ServerHelloPayload),
    Retry(HelloRetryRequest),
}

impl ServerHelloPayload {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        dtls::on_wire(self.legacy_version, self.dtls).encode(bytes);
        self.random.encode(bytes);
        self.session_id.encode(bytes);
        self.cipher_suite.encode(bytes);
        self.compression_method.encode(bytes);
        if self.dtls {
            let mut extensions = self.extensions.clone();
            extensions.supported_versions = extensions.supported_versions.map(dtls::swap_version);
            extensions.encode(bytes);
        } else {
            self.extensions.encode(bytes);
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<ServerHelloOrRetry, InvalidMessage> {
        let legacy_version = ProtocolVersion::read(r)?;
        let random = Random::read(r)?;
        let session_id = SessionId::read(r)?;
        let cipher_suite = CipherSuite::read(r)?;
        let compression_method = Compression::read(r)?;
        if random == HELLO_RETRY_REQUEST_RANDOM {
            let extensions = HelloRetryRequestExtensions::read(r)?;
            return Ok(ServerHelloOrRetry::Retry(HelloRetryRequest {
                legacy_version,
                session_id,
                cipher_suite,
                compression_method,
                extensions,
                dtls: false,
            }));
        }
        // RFC 5246 §7.4.1.3: the extensions block may be absent.
        let extensions = if r.any_left() {
            ServerExtensions::read(r)?
        } else {
            ServerExtensions::default()
        };
        Ok(ServerHelloOrRetry::Hello(Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
            dtls: false,
        }))
    }

    /// Whether the random ends with one of the downgrade sentinels.
    pub(crate) fn has_downgrade_sentinel(&self) -> bool {
        let tail = &self.random.0[24..];
        tail == super::DOWNGRADE_SENTINEL_TLS12 || tail == super::DOWNGRADE_SENTINEL_TLS11
    }
}

/// The extensions permitted in a HelloRetryRequest (RFC 8446 §4.1.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HelloRetryRequestExtensions {
    pub(crate) key_share: Option<NamedGroup>,
    pub(crate) cookie: Option<PayloadU16>,
    pub(crate) supported_versions: Option<ProtocolVersion>,
    /// RFC 9849 §5: the server's `hrr_accept_confirmation`.
    pub(crate) encrypted_client_hello: Option<[u8; 8]>,
    /// Present only when an unknown extension was seen; the handshake will
    /// reject the message, but the codec records it for diagnostics.
    pub(crate) unknown: Vec<ExtensionType>,
}

impl Codec<'_> for HelloRetryRequestExtensions {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let list = LengthPrefixedBuffer::new(ListLength::U16, bytes);
        let out = &mut *list.buf;
        if let Some(group) = &self.key_share {
            encode_extension(ExtensionType::KeyShare, out, |b| group.encode(b));
        }
        if let Some(cookie) = &self.cookie {
            encode_extension(ExtensionType::Cookie, out, |b| cookie.encode(b));
        }
        if let Some(v) = &self.supported_versions {
            encode_extension(ExtensionType::SupportedVersions, out, |b| v.encode(b));
        }
        if let Some(conf) = &self.encrypted_client_hello {
            encode_extension(ExtensionType::EncryptedClientHello, out, |b| {
                b.extend_from_slice(conf);
            });
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let mut out = Self::default();
        read_extensions(r, |typ, body| {
            match typ {
                ExtensionType::EncryptedClientHello => {
                    // RFC 9849 §6.1.4: any length but 8 is decode_error.
                    let conf = body
                        .take(8)
                        .ok_or(InvalidMessage::MissingData("ECHHelloRetryRequest"))?;
                    let mut out_conf = [0u8; 8];
                    out_conf.copy_from_slice(conf);
                    out.encrypted_client_hello = Some(out_conf);
                }
                ExtensionType::KeyShare => out.key_share = Some(NamedGroup::read(body)?),
                ExtensionType::Cookie => {
                    let cookie = PayloadU16::read(body)?;
                    if cookie.0.is_empty() {
                        return Err(InvalidMessage::IllegalEmptyValue);
                    }
                    out.cookie = Some(cookie);
                }
                ExtensionType::SupportedVersions => {
                    out.supported_versions = Some(ProtocolVersion::read(body)?);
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

/// A HelloRetryRequest message (RFC 8446 §4.1.4), encoded as a ServerHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HelloRetryRequest {
    pub(crate) legacy_version: ProtocolVersion,
    pub(crate) session_id: SessionId,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) compression_method: Compression,
    pub(crate) extensions: HelloRetryRequestExtensions,
    /// DTLS 1.3, as for [`ServerHelloPayload::dtls`].
    pub(crate) dtls: bool,
}

impl HelloRetryRequest {
    pub(crate) fn encode(&self, bytes: &mut Vec<u8>) {
        dtls::on_wire(self.legacy_version, self.dtls).encode(bytes);
        HELLO_RETRY_REQUEST_RANDOM.encode(bytes);
        self.session_id.encode(bytes);
        self.cipher_suite.encode(bytes);
        self.compression_method.encode(bytes);
        if self.dtls {
            let mut extensions = self.extensions.clone();
            extensions.supported_versions = extensions.supported_versions.map(dtls::swap_version);
            extensions.encode(bytes);
        } else {
            self.extensions.encode(bytes);
        }
    }
}

/// A complete handshake message: type, length and body.
#[derive(Debug)]
pub struct HandshakeMessagePayload<'a>(pub(crate) HandshakePayload<'a>);

impl<'a> HandshakeMessagePayload<'a> {
    /// The message type.
    pub(crate) fn typ(&self) -> HandshakeType {
        self.0.handshake_type()
    }

    /// Encodes the message: type, 24-bit length, body. A HelloRetryRequest is
    /// written as a ServerHello.
    pub fn encode(&self, bytes: &mut Vec<u8>) {
        let typ = match self.0 {
            HandshakePayload::HelloRetryRequest(_) => HandshakeType::ServerHello,
            _ => self.typ(),
        };
        typ.encode(bytes);
        let nested = LengthPrefixedBuffer::new(
            ListLength::U24 {
                max: usize::MAX,
                error: InvalidMessage::MessageTooLarge,
            },
            bytes,
        );
        self.0.encode(nested.buf);
    }

    /// Parses a message whose version-dependent fields follow `vers`.
    pub fn read_version(r: &mut Reader<'a>, vers: ProtocolVersion) -> Result<Self, InvalidMessage> {
        let typ = HandshakeType::read(r)?;
        let len = u24::read(r)?.0;
        if len > MAX_HANDSHAKE_SIZE {
            return Err(InvalidMessage::HandshakePayloadTooLarge);
        }
        let mut sub = r.sub(len as usize)?;
        let payload = read_payload(typ, vers, &mut sub)?;
        Ok(Self(payload))
    }

    /// Builds the synthetic `message_hash` message used to replace the first
    /// ClientHello in the transcript after a HelloRetryRequest
    /// (RFC 8446 §4.4.1).
    pub(crate) fn build_handshake_hash(hash: &[u8]) -> HandshakeMessagePayload<'static> {
        HandshakeMessagePayload(HandshakePayload::MessageHash(Payload::new(hash.to_vec())))
    }

    /// The encoding of this ClientHello with the PSK binders removed, for the
    /// binder HMAC (RFC 8446 §4.2.11.2).
    pub(crate) fn encoding_for_binder_signing(&self) -> Vec<u8> {
        let mut encoded = Vec::new();
        self.encode(&mut encoded);
        encoded.truncate(encoded.len().saturating_sub(self.total_binder_length()));
        encoded
    }

    /// The encoded length of a ClientHello's PSK binders: zero for any other
    /// message, or for a ClientHello without a PSK offer.
    pub(crate) fn total_binder_length(&self) -> usize {
        match &self.0 {
            HandshakePayload::ClientHello(ch) => ch
                .extensions
                .preshared_key
                .as_ref()
                .map_or(0, |psk| psk.binders_encoded_len()),
            _ => 0,
        }
    }

    /// Converts into an owned message.
    pub(crate) fn into_owned(self) -> HandshakeMessagePayload<'static> {
        HandshakeMessagePayload(self.0.into_owned())
    }
}

impl<'a> Codec<'a> for HandshakeMessagePayload<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        Self::encode(self, bytes);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Self::read_version(r, ProtocolVersion::TLSv1_2)
    }
}

mod client_extensions;
mod dtls;

#[cfg(test)]
mod tests;
