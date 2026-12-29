//! Which extensions may appear in which TLS 1.3 handshake message.
//!
//! RFC 9846 §4.3 (Table 1) lists, for each extension marked "Recommended",
//! the messages it may appear in, and requires: "If an implementation
//! receives an extension which it recognizes and which is not specified for
//! the message in which it appears, it MUST abort the handshake with an
//! `illegal_parameter` alert." Extensions outside Table 1 follow the TLS 1.3
//! column of the IANA "TLS ExtensionType Values" registry; extensions
//! defined only for TLS 1.2 and earlier ("-" in that column) may appear in no
//! TLS 1.3 message except a ClientHello that also offers TLS 1.2.

use crate::msgs::enums::ExtensionType;

/// A TLS 1.3 handshake message that carries extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tls13Message {
    ClientHello,
    ServerHello,
    HelloRetryRequest,
    EncryptedExtensions,
    CertificateRequest,
    Certificate,
    NewSessionTicket,
}

/// Whether `ext` may appear in `msg` in TLS 1.3.
///
/// Returns `None` for an extension this crate does not recognise; an
/// unrecognised extension is never `illegal_parameter` (it is ignored, or it
/// is an unsolicited response, depending on the message).
pub(crate) fn allowed_in(ext: ExtensionType, msg: Tls13Message) -> Option<bool> {
    use ExtensionType as E;
    use Tls13Message::*;

    let allowed: &[Tls13Message] = match ext {
        // RFC 9846 Table 1.
        E::ServerName => &[ClientHello, EncryptedExtensions, CertificateRequest],
        E::StatusRequest => &[ClientHello, CertificateRequest, Certificate],
        E::EllipticCurves => &[ClientHello, EncryptedExtensions],
        E::SignatureAlgorithms => &[ClientHello, CertificateRequest],
        E::UseSRTP => &[ClientHello, EncryptedExtensions],
        E::Heartbeat => &[ClientHello, EncryptedExtensions],
        E::ALProtocolNegotiation => &[ClientHello, EncryptedExtensions],
        E::ClientCertificateType => &[ClientHello, EncryptedExtensions],
        E::ServerCertificateType => &[ClientHello, EncryptedExtensions],
        E::Padding => &[ClientHello],
        E::CompressCertificate => &[ClientHello, CertificateRequest],
        E::PreSharedKey => &[ClientHello, ServerHello],
        E::EarlyData => &[ClientHello, EncryptedExtensions, NewSessionTicket],
        E::SupportedVersions => &[ClientHello, ServerHello, HelloRetryRequest],
        E::Cookie => &[ClientHello, HelloRetryRequest],
        E::PSKKeyExchangeModes => &[ClientHello],
        E::CertificateAuthorities => &[ClientHello, CertificateRequest],
        E::OIDFilters => &[CertificateRequest],
        E::PostHandshakeAuth => &[ClientHello],
        E::SignatureAlgorithmsCert => &[ClientHello, CertificateRequest],
        E::KeyShare => &[ClientHello, ServerHello, HelloRetryRequest],
        E::TransportParameters => &[ClientHello, EncryptedExtensions],
        E::EncryptedClientHelloOuterExtensions => &[ClientHello],
        E::EncryptedClientHello => &[ClientHello, HelloRetryRequest, EncryptedExtensions],

        // Not "Recommended", so outside Table 1; IANA registry TLS 1.3 column.
        E::MaxFragmentLength => &[ClientHello, EncryptedExtensions],
        E::SCT => &[ClientHello, CertificateRequest, Certificate],
        E::TransportParametersDraft => &[ClientHello, EncryptedExtensions],
        // RFC 9973 §5.
        E::TlsCertWithExternPsk => &[ClientHello, ServerHello],
        // DTLS admits these in ServerHello through its CID and RRC hooks.
        // Stream TLS and QUIC must never select it.
        E::ConnectionId | E::ReturnRoutabilityCheck => &[ClientHello],

        // Defined by RFCs outside RFC 9846; IANA registry TLS 1.3 column.
        // RFC 8449 §4: the server answers in EncryptedExtensions.
        E::RecordSizeLimit => &[ClientHello, EncryptedExtensions],
        // RFC 9149 §3: the server's `expected_count` goes in
        // EncryptedExtensions; in a ServerHello or HelloRetryRequest it is
        // `illegal_parameter`.
        E::TicketRequest => &[ClientHello, EncryptedExtensions],
        // RFC 9345 §4.1.1 and RFC 9162 §6.
        E::DelegatedCredential | E::TransparencyInfo => {
            &[ClientHello, CertificateRequest, Certificate]
        }
        // RFC 8844 §3.
        E::ExternalIdHash | E::ExternalSessionId => &[ClientHello, EncryptedExtensions],
        // RFC 8492 §6 (TLS-PWD; browntls implements it in TLS 1.2 only, so
        // it never sends these in TLS 1.3 and a ServerHello or
        // HelloRetryRequest that carries `password_salt` answers nothing it
        // sent: unsupported_extension).
        E::PwdProtect | E::PwdClear => &[ClientHello],
        E::PasswordSalt => &[ClientHello, ServerHello, HelloRetryRequest],

        // Defined for TLS 1.2 and earlier only ("-" in the TLS 1.3 column).
        E::ClientCertificateUrl
        | E::TrustedCAKeys
        | E::TruncatedHMAC
        | E::UserMapping
        | E::ClientAuthz
        | E::ServerAuthz
        | E::CertificateType
        | E::ECPointFormats
        | E::SRP
        | E::StatusRequestV2
        | E::TokenBinding
        | E::CachedInfo
        | E::EncryptThenMac
        | E::ExtendedMasterSecret
        | E::SessionTicket
        | E::TicketEarlyDataInfo
        | E::NextProtocolNegotiation
        | E::ChannelId
        | E::RenegotiationInfo => &[ClientHello],

        E::Unknown(_) => return None,
    };
    Some(allowed.contains(&msg))
}

/// The first recognised extension in `received` that RFC 9846 §4.3 does
/// not allow in `msg`, if any. Such an extension MUST be answered with
/// `illegal_parameter`.
pub(crate) fn first_disallowed(
    received: impl IntoIterator<Item = ExtensionType>,
    msg: Tls13Message,
) -> Option<ExtensionType> {
    received
        .into_iter()
        .find(|ext| allowed_in(*ext, msg) == Some(false))
}

/// Validate tickets before deriving any PSK, including when local policy
/// discards every ticket. The connection maps these errors to
/// illegal_parameter or the RFC 9001 §4.6.1 QUIC PROTOCOL_VIOLATION.
pub(crate) fn validate_ticket(
    nst: &crate::msgs::handshake::NewSessionTicketPayloadTls13,
    quic: bool,
) -> Result<(), crate::Error> {
    use crate::error::PeerMisbehaved;

    #[cfg(feature = "quic-extended-key-update")]
    if quic && nst.exts.invalid_tls_flags {
        return Err(PeerMisbehaved::DisallowedNewSessionTicketExtension.into());
    }
    // RFC 9846 §4.3 and §4.7.1: ignore unknown extensions.
    if first_disallowed(
        nst.exts.unknown.iter().copied(),
        Tls13Message::NewSessionTicket,
    )
    .is_some()
    {
        return Err(PeerMisbehaved::DisallowedNewSessionTicketExtension.into());
    }
    if quic
        && nst
            .exts
            .max_early_data_size
            .is_some_and(|size| size != u32::MAX)
    {
        return Err(PeerMisbehaved::InvalidMaxEarlyDataSize.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_1_samples() {
        use Tls13Message::*;
        assert_eq!(allowed_in(ExtensionType::KeyShare, ServerHello), Some(true));
        assert_eq!(
            allowed_in(ExtensionType::KeyShare, EncryptedExtensions),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::StatusRequest, Certificate),
            Some(true)
        );
        assert_eq!(
            allowed_in(ExtensionType::StatusRequest, EncryptedExtensions),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::EllipticCurves, EncryptedExtensions),
            Some(true)
        );
        assert_eq!(
            allowed_in(ExtensionType::EarlyData, NewSessionTicket),
            Some(true)
        );
        assert_eq!(
            allowed_in(ExtensionType::ServerName, ServerHello),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::Cookie, HelloRetryRequest),
            Some(true)
        );
        assert_eq!(allowed_in(ExtensionType::Cookie, ServerHello), Some(false));
        assert_eq!(
            allowed_in(ExtensionType::ExtendedMasterSecret, EncryptedExtensions),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::ExtendedMasterSecret, ClientHello),
            Some(true)
        );
        assert_eq!(
            allowed_in(ExtensionType::Unknown(0x1234), EncryptedExtensions),
            None
        );
    }

    #[test]
    fn delegated_credential() {
        use Tls13Message::*;
        for msg in [ClientHello, CertificateRequest, Certificate] {
            assert_eq!(
                allowed_in(ExtensionType::DelegatedCredential, msg),
                Some(true)
            );
        }
        for msg in [
            ServerHello,
            HelloRetryRequest,
            EncryptedExtensions,
            NewSessionTicket,
        ] {
            assert_eq!(
                allowed_in(ExtensionType::DelegatedCredential, msg),
                Some(false)
            );
        }
    }

    #[test]
    fn later_rfcs() {
        use Tls13Message::*;
        for ext in [ExtensionType::RecordSizeLimit, ExtensionType::TicketRequest] {
            assert_eq!(allowed_in(ext, ClientHello), Some(true));
            assert_eq!(allowed_in(ext, EncryptedExtensions), Some(true));
            for msg in [
                ServerHello,
                HelloRetryRequest,
                CertificateRequest,
                Certificate,
                NewSessionTicket,
            ] {
                assert_eq!(allowed_in(ext, msg), Some(false), "{ext:?} in {msg:?}");
            }
        }
        assert_eq!(allowed_in(ExtensionType::Padding, ClientHello), Some(true));
        assert_eq!(
            allowed_in(ExtensionType::Padding, EncryptedExtensions),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::StatusRequestV2, EncryptedExtensions),
            Some(false)
        );
        assert_eq!(
            allowed_in(ExtensionType::DelegatedCredential, Certificate),
            Some(true)
        );
        // A GREASE value (RFC 8701) is never recognised.
        assert_eq!(
            allowed_in(ExtensionType::Unknown(0x3a3a), ServerHello),
            None
        );
    }

    #[test]
    fn tls_pwd_extensions() {
        // RFC 8492 §6 and the IANA TLS 1.3 column: recognised whether or not
        // TLS-PWD is enabled, so a misplaced one is `illegal_parameter`.
        use Tls13Message::*;
        let all = [
            ClientHello,
            ServerHello,
            HelloRetryRequest,
            EncryptedExtensions,
            CertificateRequest,
            Certificate,
            NewSessionTicket,
        ];
        for (ext, allowed) in [
            (ExtensionType::PwdProtect, &[ClientHello][..]),
            (ExtensionType::PwdClear, &[ClientHello][..]),
            (
                ExtensionType::PasswordSalt,
                &[ClientHello, ServerHello, HelloRetryRequest][..],
            ),
        ] {
            for msg in all {
                assert_eq!(
                    allowed_in(ext, msg),
                    Some(allowed.contains(&msg)),
                    "{ext:?} in {msg:?}"
                );
            }
        }
        assert_eq!(u16::from(ExtensionType::PwdProtect), 29);
        assert_eq!(u16::from(ExtensionType::PwdClear), 30);
        assert_eq!(u16::from(ExtensionType::PasswordSalt), 31);
    }

    #[test]
    fn first_disallowed_skips_unknown() {
        assert_eq!(
            first_disallowed(
                [
                    ExtensionType::Unknown(0xfafa),
                    ExtensionType::ALProtocolNegotiation,
                    ExtensionType::KeyShare,
                ],
                Tls13Message::EncryptedExtensions,
            ),
            Some(ExtensionType::KeyShare)
        );
        assert_eq!(
            first_disallowed(
                [ExtensionType::Unknown(0xfafa)],
                Tls13Message::EncryptedExtensions
            ),
            None
        );
    }
}
