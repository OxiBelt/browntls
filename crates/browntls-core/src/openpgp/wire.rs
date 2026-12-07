//! The TLS 1.2 Certificate message of RFC 6091 §3.3, and the steps both
//! sides share: sending ours, and turning the peer's into an accepted
//! [`OpenPgpPeer`].

use alloc::vec::Vec;

use browntls_pki::{ServerName, UnixTime};

use super::config::{OpenPgpCredential, OpenPgpVerifier, ResolvesOpenPgpFingerprint};
use super::{Fingerprint, KeyId, OpenPgpCertificate, OpenPgpError, OpenPgpHashes, OpenPgpPeer};
use crate::common_state::CommonState;
use crate::enums::{AlertDescription, CertificateType, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::hash_hs::HandshakeHash;
use crate::log::debug;
use crate::msgs::base::Payload;
use crate::msgs::codec::{
    Codec, LengthPrefixedBuffer, ListLength, Reader, encode_vec_u8, read_nonempty_vec_u8, u24,
};
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{Message, MessagePayload};
use crate::webpki::WebPkiSupportedAlgorithms;

/// The body of a ClientHello `cert_type` (RFC 6091 §3.1) offering `types`.
pub(crate) fn encode_offer(types: &[CertificateType]) -> Payload<'static> {
    let mut body = Vec::new();
    encode_vec_u8(&mut body, types);
    Payload::new(body)
}

/// The certificate types a ClientHello `cert_type` body offers:
/// `CertificateType certificate_types<1..2^8-1>`, nothing after it.
pub(crate) fn read_offer(body: &[u8]) -> Result<Vec<CertificateType>, InvalidMessage> {
    let mut r = Reader::init(body);
    let types = read_nonempty_vec_u8(&mut r, "CertificateTypes")?;
    r.expect_empty("CertificateTypes")?;
    Ok(types)
}

/// The certificate type a ServerHello `cert_type` body selects: one
/// `CertificateType`, nothing after it.
pub(crate) fn read_answer(body: &[u8]) -> Result<CertificateType, InvalidMessage> {
    let mut r = Reader::init(body);
    let typ = CertificateType::read(&mut r)?;
    r.expect_empty("CertificateType")?;
    Ok(typ)
}

/// `OpenPGPCertDescriptorType` (RFC 6091 §3.3).
const EMPTY_CERT: u8 = 1;
const SUBKEY_CERT: u8 = 2;
const SUBKEY_CERT_FINGERPRINT: u8 = 3;

/// The body of a Certificate message carrying an OpenPGP certificate.
///
/// The `Certificate` structure of §3.3 travels inside a 24-bit length, as
/// the X.509 `certificate_list` does. That outer length is not in the
/// RFC's structure; it is what GnuTLS, the one implementation, sent and
/// expected: `gen_openpgp_certificate` and `_gnutls_proc_openpgp_server_crt`
/// in `lib/auth/cert.c` of GnuTLS 3.5 (the last series with OpenPGP)
/// write and read a 24-bit length, the descriptor type, the key ID with
/// an 8-bit length and the key with a 24-bit length (or, for
/// `empty_cert`, a 24-bit zero). An empty body (outer length 0), which
/// GnuTLS also read as no certificate, is read as `empty_cert` too.
///
/// GnuTLS 3.5 computes that outer length wrongly for a certificate (7
/// bytes short) and for a fingerprint (12 bytes long), and its reader
/// ignores it; this crate sends the right length and accepts those two
/// exact wrong ones, and no other mismatch (checked with GnuTLS 3.5.18 in
/// the extension-interoperability end-to-end tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpenPgpCertificatePayload {
    /// `empty_cert`: a client without a certificate (§3.5).
    Empty,
    /// `subkey_cert`: `OpenPGPKeyID<8..255>`, `OpenPGPCert<0..2^24-1>`.
    SubkeyCert { key_id: Vec<u8>, cert: Vec<u8> },
    /// `subkey_cert_fingerprint`: `OpenPGPKeyID<8..255>`,
    /// `OpenPGPCertFingerprint<20..255>`.
    SubkeyCertFingerprint {
        key_id: Vec<u8>,
        fingerprint: Vec<u8>,
    },
}

impl Codec<'_> for OpenPgpCertificatePayload {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let outer = LengthPrefixedBuffer::new(
            ListLength::U24 {
                max: usize::MAX,
                error: InvalidMessage::CertificatePayloadTooLarge,
            },
            bytes,
        );
        let out = &mut *outer.buf;
        match self {
            Self::Empty => {
                out.push(EMPTY_CERT);
                u24(0).encode(out);
            }
            Self::SubkeyCert { key_id, cert } => {
                out.push(SUBKEY_CERT);
                out.push(u8::try_from(key_id.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(key_id);
                u24(u32::try_from(cert.len()).unwrap_or(u32::MAX)).encode(out);
                out.extend_from_slice(cert);
            }
            Self::SubkeyCertFingerprint {
                key_id,
                fingerprint,
            } => {
                out.push(SUBKEY_CERT_FINGERPRINT);
                out.push(u8::try_from(key_id.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(key_id);
                out.push(u8::try_from(fingerprint.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(fingerprint);
            }
        }
    }

    /// Reads the structure from the rest of `r`, which must be the whole
    /// Certificate message body: the outer length is checked against what
    /// follows it rather than used to frame it, so that the two lengths
    /// GnuTLS 3.5 gets wrong can be told apart from other mismatches (see
    /// [`GNUTLS_SUBKEY_CERT_SHORTFALL`]).
    ///
    /// Unlike other `Codec` types it consumes everything left in `r`, so
    /// it must not be read from inside a larger structure.
    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let declared = usize::from(u24::read(r)?);
        let mut sub = Reader::init(r.rest());
        let actual = sub.left();
        if actual == 0 {
            return match declared {
                0 => Ok(Self::Empty),
                _ => Err(InvalidMessage::MissingData("OpenPGP Certificate")),
            };
        }
        let key_id = |sub: &mut Reader<'_>| -> Result<Vec<u8>, InvalidMessage> {
            let len = usize::from(u8::read(sub)?);
            if len < 8 {
                return Err(InvalidMessage::MissingData("OpenPGPKeyID"));
            }
            Ok(sub
                .take(len)
                .ok_or(InvalidMessage::MissingData("OpenPGPKeyID"))?
                .to_vec())
        };
        let out = match u8::read(&mut sub)? {
            EMPTY_CERT => {
                if u24::read(&mut sub)?.0 != 0 {
                    return Err(InvalidMessage::TrailingData("OpenPGPEmptyCert"));
                }
                Self::Empty
            }
            SUBKEY_CERT => {
                let key_id = key_id(&mut sub)?;
                let len = usize::from(u24::read(&mut sub)?);
                let cert = sub
                    .take(len)
                    .ok_or(InvalidMessage::MissingData("OpenPGPCert"))?
                    .to_vec();
                Self::SubkeyCert { key_id, cert }
            }
            SUBKEY_CERT_FINGERPRINT => {
                let key_id = key_id(&mut sub)?;
                let len = usize::from(u8::read(&mut sub)?);
                if len < 20 {
                    return Err(InvalidMessage::MissingData("OpenPGPCertFingerprint"));
                }
                let fingerprint = sub
                    .take(len)
                    .ok_or(InvalidMessage::MissingData("OpenPGPCertFingerprint"))?
                    .to_vec();
                Self::SubkeyCertFingerprint {
                    key_id,
                    fingerprint,
                }
            }
            _ => {
                return Err(InvalidMessage::UnexpectedMessage(
                    "OpenPGPCertDescriptorType",
                ));
            }
        };
        sub.expect_empty("OpenPGP Certificate")?;
        if declared == actual || out.is_gnutls_3_5_length(declared, actual) {
            Ok(out)
        } else if declared > actual {
            Err(InvalidMessage::MissingData("OpenPGP Certificate"))
        } else {
            Err(InvalidMessage::TrailingData("OpenPGP Certificate"))
        }
    }
}

/// How much shorter than the structure the outer length of a GnuTLS 3.5
/// `subkey_cert` is. `gen_openpgp_certificate` starts its total at 7 (the
/// outer length, the descriptor type and the key's length), overwrites it
/// with the return value of the key ID lookup (0), adds the key ID with
/// its length and the key, and writes the total less 3: the descriptor
/// type and the key's 3-byte length go uncounted, and the outer length is
/// subtracted although it no longer is in the total.
const GNUTLS_SUBKEY_CERT_SHORTFALL: usize = 7;

/// How much longer than the structure the outer length of a GnuTLS 3.5
/// `subkey_cert_fingerprint` is: `gen_openpgp_certificate_fpr` counts the
/// key ID as long as the 20-byte fingerprint, though it sends the 8-byte
/// key ID.
const GNUTLS_FINGERPRINT_EXCESS: usize = 12;

impl OpenPgpCertificatePayload {
    /// Whether `declared` is the outer length GnuTLS 3.5 sends for a
    /// structure of `actual` bytes like this one, with a version 4 key ID
    /// (8 bytes) and fingerprint (20 bytes), the only ones it sends. Its
    /// reader never checks that length, so GnuTLS peers interoperate with
    /// each other; accepting exactly these two values, and no other
    /// mismatch, changes nothing about what the structure says.
    fn is_gnutls_3_5_length(&self, declared: usize, actual: usize) -> bool {
        match self {
            Self::SubkeyCert { key_id, .. } => {
                key_id.len() == 8 && declared + GNUTLS_SUBKEY_CERT_SHORTFALL == actual
            }
            Self::SubkeyCertFingerprint {
                key_id,
                fingerprint,
            } => {
                key_id.len() == 8
                    && fingerprint.len() == 20
                    && declared == actual + GNUTLS_FINGERPRINT_EXCESS
            }
            Self::Empty => false,
        }
    }
}

/// Sends our Certificate message: `credential` as `subkey_cert`, or
/// `empty_cert` without one.
pub(crate) fn emit_certificate(
    transcript: &mut HandshakeHash,
    common: &mut CommonState,
    credential: Option<&OpenPgpCredential>,
    send_fingerprint: bool,
) {
    let payload = certificate_payload(credential, send_fingerprint);
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Unknown((
            HandshakeType::Certificate,
            Payload::new(payload.get_encoding()),
        )))),
    };
    common.hash_tls12(transcript, &m);
    common.send_msg(m, false);
}

/// What a Certificate message carries for `credential`: `subkey_cert`, or
/// `subkey_cert_fingerprint` when `send_fingerprint`; `empty_cert` without
/// a credential.
pub(crate) fn certificate_payload(
    credential: Option<&OpenPgpCredential>,
    send_fingerprint: bool,
) -> OpenPgpCertificatePayload {
    match credential {
        Some(c) if send_fingerprint => OpenPgpCertificatePayload::SubkeyCertFingerprint {
            key_id: c.key_id().0.to_vec(),
            fingerprint: c.fingerprint.as_ref().to_vec(),
        },
        Some(c) => OpenPgpCertificatePayload::SubkeyCert {
            key_id: c.key_id().0.to_vec(),
            cert: c.certificate().to_vec(),
        },
        None => OpenPgpCertificatePayload::Empty,
    }
}

/// Reads the peer's Certificate message (kept opaque by
/// [`super::state::read_handshake`]); a malformed one is decode_error.
pub(crate) fn read_certificate(
    common: &mut CommonState,
    m: &Message<'_>,
) -> Result<OpenPgpCertificatePayload, Error> {
    match &m.payload {
        MessagePayload::Handshake {
            parsed:
                HandshakeMessagePayload(HandshakePayload::Unknown((HandshakeType::Certificate, body))),
            ..
        } => {
            // The body starts with the `Certificate` structure's own
            // 24-bit length.
            let framed = body.bytes();
            OpenPgpCertificatePayload::read_bytes(framed)
                .map_err(|e| common.send_fatal_alert(AlertDescription::DecodeError, e))
        }
        payload => Err(crate::check::inappropriate_handshake_message(
            payload,
            &[crate::enums::ContentType::Handshake],
            &[HandshakeType::Certificate],
        )),
    }
}

/// What a side needs to accept the peer's certificate.
pub(crate) struct Acceptance<'a> {
    pub(crate) verifier: &'a dyn OpenPgpVerifier,
    pub(crate) resolver: Option<&'a dyn ResolvesOpenPgpFingerprint>,
    pub(crate) hashes: &'a OpenPgpHashes,
    pub(crate) algorithms: &'a WebPkiSupportedAlgorithms,
    pub(crate) server_name: Option<&'a ServerName<'static>>,
    pub(crate) now: UnixTime,
}

/// Turns a `subkey_cert` or `subkey_cert_fingerprint` into a peer the
/// verifier accepted, sending the alert for a failure: decode_error for a
/// key ID or fingerprint of a size RFC 4880 does not give them,
/// certificate_unobtainable for a fingerprint nothing resolves (RFC 6091
/// §3.3), unsupported_certificate for a key ID the certificate does not
/// hold, and the certificate error's alert otherwise.
pub(crate) fn accept(
    common: &mut CommonState,
    payload: OpenPgpCertificatePayload,
    with: &Acceptance<'_>,
) -> Result<OpenPgpPeer, Error> {
    let (key_id, cert, expected) = match payload {
        OpenPgpCertificatePayload::Empty => return Err(Error::NoCertificatesPresented),
        OpenPgpCertificatePayload::SubkeyCert { key_id, cert } => (key_id, cert, None),
        OpenPgpCertificatePayload::SubkeyCertFingerprint {
            key_id,
            fingerprint,
        } => {
            let fingerprint = Fingerprint::from_slice(&fingerprint).ok_or_else(|| {
                common.send_fatal_alert(
                    AlertDescription::DecodeError,
                    InvalidMessage::MissingData("OpenPGPCertFingerprint"),
                )
            })?;
            let cert = with
                .resolver
                .and_then(|r| r.resolve(&fingerprint))
                .ok_or_else(|| {
                    common.send_fatal_alert(
                        AlertDescription::CertificateUnobtainable,
                        Error::General("OpenPGP certificate fingerprint not resolved".into()),
                    )
                })?;
            (key_id, cert, Some(fingerprint))
        }
    };
    let key_id = <[u8; 8]>::try_from(key_id.as_slice())
        .map(KeyId)
        .map_err(|_| {
            common.send_fatal_alert(
                AlertDescription::DecodeError,
                InvalidMessage::MissingData("OpenPGPKeyID"),
            )
        })?;
    let validated = OpenPgpCertificate::parse(&cert, with.hashes).and_then(|parsed| {
        if expected.is_some_and(|f| f != parsed.fingerprint()) {
            return Err(OpenPgpError::Malformed("resolved certificate fingerprint"));
        }
        parsed.validate(key_id, with.algorithms, with.hashes, Some(with.now))
    });
    let peer = validated.map_err(|e| {
        debug!("OpenPGP certificate refused: {e}");
        crate::client::tls13::send_cert_path_error_alert(common, e.into())
    })?;
    with.verifier
        .verify_peer(
            &peer,
            with.server_name.map(|n| n as &ServerName<'_>),
            with.now,
        )
        .map_err(|e| crate::client::tls13::send_cert_path_error_alert(common, e))?;
    Ok(peer)
}
