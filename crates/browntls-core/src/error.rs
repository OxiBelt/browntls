//! Error types.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use browntls_pki::{ServerName, UnixTime};

use crate::enums::{AlertDescription, ContentType, HandshakeType};
use crate::msgs::handshake::KeyExchangeAlgorithm;
use crate::rand::GetRandomFailed;

/// The top-level error type.
#[non_exhaustive]
#[derive(Debug, PartialEq, Clone)]
pub enum Error {
    /// A record of an unexpected content type arrived.
    InappropriateMessage {
        /// The content types that were acceptable.
        expect_types: Vec<ContentType>,
        /// The content type that arrived.
        got_type: ContentType,
    },

    /// A handshake message of an unexpected type arrived.
    InappropriateHandshakeMessage {
        /// The handshake message types that were acceptable.
        expect_types: Vec<HandshakeType>,
        /// The handshake message type that arrived.
        got_type: HandshakeType,
    },

    /// A message could not be decoded.
    InvalidMessage(InvalidMessage),

    /// The peer sent no certificates where one was required.
    NoCertificatesPresented,

    /// The configured server name type is not supported (e.g. an IP address
    /// with SNI).
    UnsupportedNameType,

    /// A record failed to decrypt.
    DecryptError,

    /// A record could not be encrypted (e.g. encryption not yet set up).
    EncryptError,

    /// The configured DTLS retained-handshake byte limit is outside its range.
    BadDtlsHandshakeOutputLimit,

    /// A DTLS connection reached its retained-handshake output budget.
    DtlsHandshakeOutputLimitExceeded,

    /// The peer does not support a feature we require.
    PeerIncompatible(PeerIncompatible),

    /// The peer violated the protocol.
    PeerMisbehaved(PeerMisbehaved),

    /// The peer sent a fatal alert.
    AlertReceived(AlertDescription),

    /// A certificate was rejected.
    InvalidCertificate(CertificateError),

    /// A certificate revocation list was rejected.
    InvalidCertRevocationList(CertRevocationListError),

    /// A catch-all error with a message.
    General(String),

    /// The time source failed.
    FailedToGetCurrentTime,

    /// The random source failed.
    FailedToGetRandomBytes,

    /// An operation needing a completed handshake was attempted too early.
    HandshakeNotComplete,

    /// The peer sent a record larger than permitted.
    PeerSentOversizedRecord,

    /// ALPN negotiation found no common protocol.
    NoApplicationProtocol,

    /// `max_fragment_size` is outside the allowed range.
    BadMaxFragmentSize,

    /// A configured `record_size_limit` is below 64 (RFC 8449 §4).
    BadRecordSizeLimit,

    /// The configured TLS 1.3 ticket limit exceeds 255.
    BadTls13TicketLimit,

    /// A local delegated credential is malformed or unusable.
    InvalidDelegatedCredential(crate::delegated_credential::AttachmentError),

    /// The private key does not match the certificate.
    InconsistentKeys(InconsistentKeys),

    /// An error from a provider or other extension point.
    Other(OtherError),

    /// The server rejected Encrypted Client Hello (RFC 9849 §6.1.6).
    ///
    /// The handshake with the server's public name completed, so the
    /// rejection is authentic, but the connection is not usable: the client
    /// sent `ech_required`. The error carries the server's retry
    /// configurations, if any, for a new connection.
    RejectedEch(crate::ech::RejectedEch),

    /// A value given to
    /// [`ExternalSessionId::new`](crate::external_binding::ExternalSessionId::new)
    /// is not 20 to 255 bytes long (RFC 8844 §4.3).
    BadExternalSessionIdLength,

    /// A client [`ExternalBinding`](crate::external_binding::ExternalBinding)
    /// expects the server's `external_session_id` without a `session_id` of
    /// its own: the server only answers an extension the client sent, so
    /// the expectation could never be met.
    InconsistentExternalBinding,

    /// The client certificate chain named by URL could not be used (RFC 6066
    /// §5).
    CertificateUrl(crate::certificate_url::CertificateUrlError),
}

/// Reasons a private key and certificate may not go together.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InconsistentKeys {
    /// The key's public half differs from the certificate's.
    KeyMismatch,
    /// The key does not expose its public half, so no check was possible.
    Unknown,
}

impl From<InconsistentKeys> for Error {
    fn from(e: InconsistentKeys) -> Self {
        Self::InconsistentKeys(e)
    }
}

/// A message was syntactically invalid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidMessage {
    /// A certificate payload exceeded the size limit.
    CertificatePayloadTooLarge,
    /// A handshake payload exceeded the size limit.
    HandshakePayloadTooLarge,
    /// A ChangeCipherSpec body was not exactly `0x01`.
    InvalidCcs,
    /// An unknown record content type.
    InvalidContentType,
    /// An unknown certificate status type.
    InvalidCertificateStatusType,
    /// A malformed CertificateRequest.
    InvalidCertRequest,
    /// Malformed Diffie-Hellman parameters.
    InvalidDhParams,
    /// A payload that must be non-empty was empty.
    InvalidEmptyPayload,
    /// A malformed KeyUpdate.
    InvalidKeyUpdate,
    /// A malformed server name.
    InvalidServerName,
    /// A message exceeded a length bound.
    MessageTooLarge,
    /// A message ended early.
    MessageTooShort,
    /// A field was missing (names the field).
    MissingData(&'static str),
    /// A key exchange message was missing.
    MissingKeyExchange,
    /// No signature schemes were listed.
    NoSignatureSchemes,
    /// Data remained after a complete structure (names the structure).
    TrailingData(&'static str),
    /// A message of this type was not expected here.
    UnexpectedMessage(&'static str),
    /// An unknown protocol version.
    UnknownProtocolVersion,
    /// A compression method other than null.
    UnsupportedCompression,
    /// An EC curve type other than named curve.
    UnsupportedCurveType,
    /// A key exchange algorithm this library does not implement.
    UnsupportedKeyExchangeAlgorithm(KeyExchangeAlgorithm),
    /// An empty session ticket.
    EmptyTicketValue,
    /// A list that must be non-empty was empty (names the list).
    IllegalEmptyList(&'static str),
    /// A value that must be non-empty was empty.
    IllegalEmptyValue,
    /// An extension appeared twice.
    DuplicateExtension(u16),
    /// `pre_shared_key` was not the last ClientHello extension.
    PreSharedKeyIsNotFinalExtension,
    /// A HelloRetryRequest carried an extension that is not permitted there.
    UnknownHelloRetryRequestExtension,
    /// A certificate entry carried an extension we did not solicit.
    UnknownCertificateExtension,
    /// A certificate entry carried a recognised extension that RFC 9846
    /// §4.3 does not allow there.
    DisallowedCertificateExtension,
    /// A malformed `ECHConfigList` or `ECHConfig` (RFC 9849 §4).
    InvalidEchConfig,
    /// An `external_id_hash` whose hash is neither empty nor 32 bytes long
    /// (RFC 8844 §3.2).
    InvalidExternalIdHash,
    /// An `external_session_id` outside 20 to 255 bytes (RFC 8844 §4.3).
    InvalidExternalSessionId,
    /// A `transparency_info` extension whose body is not a well-formed
    /// `TransItemList` (RFC 9162 §6.3, §6.5).
    InvalidTransItemList,
    /// A `trusted_ca_keys` entry of an identifier type RFC 6066 §6 does not
    /// define. Such an entry has no length of its own and cannot be skipped.
    UnknownTrustedAuthorityType,
    /// A CertificateURL of a `CertChainType` RFC 6066 §5 does not define.
    UnknownCertChainType,
    /// A CertificateURL `padding` byte other than 0x01 (RFC 6066 §5).
    IllegalCertificateUrlPadding,
    /// A `pkipath` CertificateURL with other than one URL (RFC 6066 §5).
    IllegalPkiPathUrlCount,
}

impl From<InvalidMessage> for Error {
    fn from(e: InvalidMessage) -> Self {
        Self::InvalidMessage(e)
    }
}

impl From<InvalidMessage> for AlertDescription {
    fn from(e: InvalidMessage) -> Self {
        match e {
            InvalidMessage::PreSharedKeyIsNotFinalExtension
            | InvalidMessage::DuplicateExtension(_) => Self::IllegalParameter,
            InvalidMessage::UnknownHelloRetryRequestExtension => Self::UnsupportedExtension,
            // RFC 9846 §4.3: recognised but not allowed in the message.
            InvalidMessage::DisallowedCertificateExtension => Self::IllegalParameter,
            // RFC 9846 §4.3: a response to an extension we never sent.
            InvalidMessage::UnknownCertificateExtension => Self::UnsupportedExtension,
            // RFC 5246 §6, RFC 8446 §5: an unknown record type.
            InvalidMessage::InvalidContentType => Self::UnexpectedMessage,
            // RFC 9846 §5: a change_cipher_spec record whose value is not
            // 0x01 MUST abort the handshake with unexpected_message.
            InvalidMessage::InvalidCcs => Self::UnexpectedMessage,
            InvalidMessage::IllegalCertificateUrlPadding
            | InvalidMessage::IllegalPkiPathUrlCount => Self::IllegalParameter,
            _ => Self::DecodeError,
        }
    }
}

/// The peer violated the protocol in a way that is not a syntax error.
#[non_exhaustive]
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone)]
pub enum PeerMisbehaved {
    AttemptedDowngradeToTls12WhenTls13IsSupported,
    /// No longer produced: OCSP responses are accepted on any certificate
    /// entry (RFC 9846 §4.5.1).
    BadCertChainExtensions,
    CipherSuiteDifferedOnRetry,
    DelegatedCredentialBadSignature,
    DelegatedCredentialExpired,
    DelegatedCredentialNotOnEndEntity,
    DelegatedCredentialSchemeMismatch,
    DelegatedCredentialValidityTooLong,
    DelegatedCredentialWithUnofferedScheme,
    DelegatedCredentialWithoutDelegationUsage,
    DisallowedCertificateRequestExtension,
    DisallowedEncryptedExtension,
    DisallowedHelloRetryRequestExtension,
    DisallowedNewSessionTicketExtension,
    DuplicateClientHelloExtensions,
    DuplicateEncryptedExtensions,
    EncryptThenMacWithAeadCipherSuite,
    InappropriateFallback,
    DuplicateHelloRetryRequestExtensions,
    DuplicateNewSessionTicketExtensions,
    DuplicateServerHelloExtensions,
    DuplicateServerNameTypes,
    /// The second ClientHello changed the ECH configuration, cipher suite
    /// or `enc` (RFC 9849 §7.1.1).
    EchChangedOnRetry,
    /// The second ClientHello's ECH payload did not decrypt (RFC 9849 §7.1.1).
    EchDecryptionFailedOnRetry,
    /// An `ech_outer_extensions` extension in a ClientHello as sent, or one
    /// referencing outer extensions illegally (RFC 9849 §5.1).
    IllegalEchOuterExtensions,
    /// A decrypted ClientHelloInner without an `inner` ECH extension, or
    /// one offering TLS 1.2 (RFC 9849 §7.1).
    IllegalEchInnerClientHello,
    /// An ECH extension of type `inner` or an unknown type in a
    /// ClientHello as sent (RFC 9849 §7).
    IllegalEchClientHelloType,
    /// Non-zero padding after an EncodedClientHelloInner (RFC 9849 §5.1).
    IllegalEchPadding,
    /// The HelloRetryRequest confirmed ECH but the ServerHello did not
    /// (RFC 9849 §6.1.5).
    EchAcceptanceVariedAfterRetry,
    /// The outer ClientHello's server name is not the public name of the
    /// ECH configuration that decrypted it, and the server checks it
    /// (RFC 9849 §7.1).
    EchPublicNameMismatch,
    EarlyDataAttemptedInSecondClientHello,
    EarlyDataExtensionWithoutResumption,
    EarlyDataOfferedWithVariedCipherSuite,
    HandshakeHashVariedAfterRetry,
    IllegalHelloRetryRequestWithEmptyCookie,
    IllegalHelloRetryRequestWithNoChanges,
    IllegalHelloRetryRequestWithOfferedGroup,
    IllegalHelloRetryRequestWithUnofferedCipherSuite,
    IllegalHelloRetryRequestWithUnofferedNamedGroup,
    IllegalHelloRetryRequestWithUnsupportedVersion,
    IllegalHelloRetryRequestWithWrongSessionId,
    IllegalCertificateRequestContext,
    IllegalClientHelloLegacyVersion,
    IllegalMiddleboxChangeCipherSpec,
    IllegalProtectedChangeCipherSpec,
    /// A `record_size_limit` below 64 (RFC 8449 §4).
    IllegalRecordSizeLimit,
    IllegalServerHelloLegacyVersion,
    IllegalTlsInnerPlaintext,
    IncorrectBinder,
    InvalidCertCompression,
    /// A second ClientHello carried a cookie that is not one we issued, or
    /// no longer valid (RFC 9846 §4.3.2).
    InvalidHelloRetryRequestCookie,
    InvalidMaxEarlyDataSize,
    InvalidKeyShare,
    KeyEpochWithPendingFragment,
    KeyUpdateReceivedInQuicConnection,
    MessageInterleavedWithHandshakeMessage,
    /// Another message came between the messages of a post-handshake
    /// authentication response (RFC 9846 §4.7.2).
    MessageInterleavedWithPostHandshakeAuthentication,
    MissingBinderInPskExtension,
    /// A second ClientHello did not echo our HelloRetryRequest's cookie
    /// (RFC 9846 §4.3.2).
    MissingCookieInSecondClientHello,
    /// The first ClientHello offered ECH and the server accepted it, but
    /// the second carries no ECH extension (RFC 9849 §7.1.1).
    MissingEchExtensionInSecondClientHello,
    MissingKeyShare,
    MissingPskExtensionInSecondClientHello,
    MissingPskModesExtension,
    MissingQuicTransportParameters,
    NonEmptySessionIdInQuicClientHello,
    OfferedDuplicateCertificateCompressions,
    OfferedDuplicateKeyShares,
    OfferedEarlyDataWithOldProtocolVersion,
    OfferedEmptyApplicationProtocol,
    OfferedIncorrectCompressions,
    PskExtensionMustBeLast,
    PskExtensionWithMismatchedIdsAndBinders,
    QuicTransportParametersWithoutQuic,
    RefusedToFollowHelloRetryRequest,
    RejectedEarlyDataInterleavedWithHandshakeMessage,
    ResumptionAttemptedWithVariedEms,
    ResumptionOfferedWithVariedCipherSuite,
    ResumptionOfferedWithVariedEms,
    ResumptionOfferedWithIncompatibleCipherSuite,
    ReusedAuthenticatorContext,
    SelectedDifferentCipherSuiteAfterRetry,
    SelectedInvalidPsk,
    SelectedTls12UsingTls13VersionExtension,
    SelectedUnofferedApplicationProtocol,
    SelectedUnofferedCertCompression,
    SelectedUnofferedCipherSuite,
    SelectedUnofferedCompression,
    SelectedUnofferedKxGroup,
    SelectedUnofferedPsk,
    SelectedUnofferedVersion,
    SelectedUnusableCipherSuiteForVersion,
    ServerEchoedCompatibilitySessionId,
    ServerHelloMustOfferUncompressedEcPoints,
    ServerNameDifferedOnRetry,
    ServerNameMustContainOneHostName,
    SignedKxWithWrongAlgorithm,
    SignedHandshakeWithUnadvertisedSigScheme,
    TooManyEmptyFragments,
    TooManyKeyUpdateRequests,
    TooManyPostHandshakeCertificateRequests,
    TooManyRenegotiationRequests,
    TooManyWarningAlertsReceived,
    TooMuchEarlyDataReceived,
    UnexpectedCleartextExtension,
    UnsolicitedCertExtension,
    UnsolicitedDelegatedCredential,
    /// An ECH extension in a HelloRetryRequest when we sent none, or ECH
    /// retry configurations after the server accepted ECH (RFC 9849 §5).
    UnsolicitedEchExtension,
    UnsolicitedEncryptedExtension,
    /// A post-handshake CertificateRequest reached a client that did not
    /// offer `post_handshake_auth` (RFC 9846 §4.7.2).
    UnsolicitedPostHandshakeCertificateRequest,
    UnsolicitedSctList,
    /// A `transparency_info` extension the client did not offer, in a
    /// CertificateEntry (RFC 9162 §6.5).
    UnsolicitedTransparencyInfo,
    /// A TLS 1.2 ServerHello resuming a session carried
    /// `transparency_info` (RFC 9162 §6.5, §8.1.1).
    TransparencyInfoOnResumption,
    UnsolicitedServerHelloExtension,
    WrongGroupForKeyShare,
    /// The server accepted 0-RTT although it did not select the first PSK
    /// we offered (RFC 9846 §4.3.10).
    EarlyDataAcceptedWithOtherPsk,
    /// The server selected an external PSK and an ALPN protocol other than
    /// the one the key is restricted to.
    SelectedExternalPskWithOtherAlpn,
    /// The server negotiated `tls_cert_with_extern_psk` (RFC 9973) without
    /// selecting an external PSK.
    CertWithExternPskWithoutExternalPsk,
    /// RFC 9973 was offered with early data or without the required mode.
    InvalidCertWithExternPskOffer,
    /// A required companion to the RFC 9973 ClientHello offer was absent.
    MissingCertWithExternPskCompanion,
    /// The RFC 9973 offer changed between the two effective ClientHellos.
    CertWithExternPskChangedOnRetry,
    /// An RFC 9973 ClientHello offered a recognizable resumption ticket.
    ResumptionPskOfferedWithCertWithExternPsk,
    /// An RFC 9973 offer exceeded the server's distinct-identity work limit.
    TooManyCertWithExternPskIdentities,
    /// A DTLS 1.3 ClientHello whose `legacy_cookie` is not empty (RFC 9147
    /// §5.3).
    IllegalDtlsLegacyCookie,
    /// The peer's `external_id_hash` differs from the one expected
    /// (RFC 8844 §3.2).
    ExternalIdHashMismatch,
    /// The peer's `external_session_id` differs from the one expected
    /// (RFC 8844 §4.3).
    ExternalSessionIdMismatch,
    /// The second ClientHello changed, added or dropped an RFC 8844
    /// extension of the first (RFC 9846 §4.1.2).
    ExternalBindingChangedOnRetry,
    /// The server's `cached_info` listed a type we offered no object of, or
    /// a type twice (RFC 7924 §4).
    SelectedUnofferedCachedInfo,
    /// A Certificate or CertificateRequest in hash form carried a hash we
    /// did not offer (RFC 7924 §4.1, §4.2).
    UnofferedCachedInfoFingerprint,
}

impl From<PeerMisbehaved> for Error {
    fn from(e: PeerMisbehaved) -> Self {
        Self::PeerMisbehaved(e)
    }
}

/// The peer lacks a capability we require, so no connection is possible.
#[non_exhaustive]
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Clone)]
pub enum PeerIncompatible {
    EcPointsExtensionRequired,
    EncryptThenMacExtensionRequired,
    ExtendedMasterSecretExtensionRequired,
    IncorrectCertificateTypeExtension,
    KeyShareExtensionRequired,
    NamedGroupsExtensionRequired,
    NoCertificateRequestSignatureSchemesInCommon,
    NoCipherSuitesInCommon,
    NoEcPointFormatsInCommon,
    NoKxGroupsInCommon,
    NoSignatureSchemesInCommon,
    NullCompressionRequired,
    SecureRenegotiationExtensionRequired,
    ServerDoesNotSupportTls12Or13,
    ServerSentHelloRetryRequestWithUnknownExtension,
    ServerTlsVersionIsDisabledByOurConfig,
    SignatureAlgorithmsExtensionRequired,
    SupportedVersionsExtensionRequired,
    Tls12NotOffered,
    Tls12NotOfferedOrEnabled,
    Tls13RequiredForQuic,
    UncompressedEcPointsRequired,
    UnsolicitedCertificateTypeExtension,
    /// The client offered neither a PSK we could use nor anything a server
    /// without a certificate could authenticate with.
    NoUsablePskForServerWithoutCertificate,
    /// The peer would complete a handshake without the fresh certificate
    /// and external PSK combination (RFC 9973) required by our policy.
    CertWithExternPskRequired,
    /// The peer completed (or would complete) the handshake without the
    /// external PSK our configuration requires (`require_external_psk`).
    ExternalPskRequired,
    /// The client named a TLS 1.2 PSK identity we have no usable key for
    /// (RFC 4279 §2).
    UnknownPskIdentity,
    /// The TLS 1.2 PSK is shorter than an AES-256 suite needs (RFC 8442
    /// §5, `Tls12Psk::MIN_AES_256_KEY_LEN`).
    PskTooShortForCipherSuite,
    /// The default DTLS endpoint policy requires DTLS 1.3.
    Tls13RequiredForDtls,
    /// The peer selected a version disabled by explicit DTLS endpoint policy.
    DtlsVersionDisabledByEndpoint,
    /// The peer sent no `external_id_hash` although one is expected and
    /// [`ExternalBinding::require_peer_support`] is set (RFC 8844 §3.2).
    ///
    /// [`ExternalBinding::require_peer_support`]: crate::external_binding::ExternalBinding::require_peer_support
    ExternalIdHashExtensionRequired,
    /// The peer sent no `external_session_id` although one is expected and
    /// [`ExternalBinding::require_peer_support`] is set (RFC 8844 §4.3).
    ///
    /// [`ExternalBinding::require_peer_support`]: crate::external_binding::ExternalBinding::require_peer_support
    ExternalSessionIdExtensionRequired,
}

impl From<PeerIncompatible> for Error {
    fn from(e: PeerIncompatible) -> Self {
        Self::PeerIncompatible(e)
    }
}

/// Why a certificate was rejected.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum CertificateError {
    /// The certificate is malformed.
    BadEncoding,
    /// The certificate has expired.
    Expired,
    /// The certificate has expired, with the times involved.
    ExpiredContext {
        /// The validation time.
        time: UnixTime,
        /// The certificate's `notAfter`.
        not_after: UnixTime,
    },
    /// The certificate is not yet valid.
    NotValidYet,
    /// The certificate is not yet valid, with the times involved.
    NotValidYetContext {
        /// The validation time.
        time: UnixTime,
        /// The certificate's `notBefore`.
        not_before: UnixTime,
    },
    /// The certificate was revoked.
    Revoked,
    /// The certificate has an unknown critical extension.
    UnhandledCriticalExtension,
    /// No path to a trust anchor exists.
    UnknownIssuer,
    /// The revocation status could not be determined.
    UnknownRevocationStatus,
    /// The CRL covering the certificate has expired.
    ExpiredRevocationList,
    /// The CRL covering the certificate has expired, with the times involved.
    ExpiredRevocationListContext {
        /// The validation time.
        time: UnixTime,
        /// The CRL's `nextUpdate`.
        next_update: UnixTime,
    },
    /// A signature in the path is invalid.
    BadSignature,
    /// A signature algorithm in the path is not supported.
    UnsupportedSignatureAlgorithm,
    /// The certificate is not valid for the requested name.
    NotValidForName,
    /// The certificate is not valid for the requested name, with context.
    NotValidForNameContext {
        /// The requested name.
        expected: ServerName<'static>,
        /// The names the certificate is valid for.
        presented: Vec<String>,
    },
    /// The certificate is not valid for its intended purpose.
    InvalidPurpose,
    /// A stapled OCSP response is invalid.
    InvalidOcspResponse,
    /// An application-level verifier rejected the certificate.
    ApplicationVerificationFailure,
    /// Some other reason.
    Other(OtherError),
    /// The certificate's Certificate Transparency 2.0 evidence (RFC 9162
    /// §8.1.6) does not meet the verifier's requirements: too few SCTs
    /// counted, or from too few distinct logs. When the requirements ask
    /// for inclusion, only SCTs with proven inclusion are counted.
    InsufficientTransparency {
        /// The SCTs that counted.
        counted_scts: usize,
        /// The distinct logs of the SCTs that counted.
        distinct_logs: usize,
    },
    /// Certificate Transparency 2.0 evidence (RFC 9162) could not be
    /// verified: a list is malformed or too large, or verification went
    /// over one of its budgets.
    InvalidTransparencyEvidence(browntls_pki::transparency::TransparencyError),
    /// CT policy requires a ClientHello that offered both
    /// `transparency_info` and `status_request` (RFC 9162 §8.1.6).
    TransparencyOfferRequired,
}

impl From<CertificateError> for AlertDescription {
    fn from(e: CertificateError) -> Self {
        use CertificateError::*;
        match e {
            BadEncoding
            | UnhandledCriticalExtension
            | NotValidForName
            | NotValidForNameContext { .. } => Self::BadCertificate,
            Expired | ExpiredContext { .. } | NotValidYet | NotValidYetContext { .. } => {
                Self::CertificateExpired
            }
            Revoked => Self::CertificateRevoked,
            UnknownIssuer
            | UnknownRevocationStatus
            | ExpiredRevocationList
            | ExpiredRevocationListContext { .. } => Self::UnknownCA,
            InvalidOcspResponse => Self::BadCertificateStatusResponse,
            BadSignature | UnsupportedSignatureAlgorithm => Self::DecryptError,
            InvalidPurpose => Self::UnsupportedCertificate,
            ApplicationVerificationFailure => Self::AccessDenied,
            InvalidTransparencyEvidence(_) => Self::BadCertificate,
            Other(..) | InsufficientTransparency { .. } | TransparencyOfferRequired => {
                Self::CertificateUnknown
            }
        }
    }
}

impl From<CertificateError> for Error {
    fn from(e: CertificateError) -> Self {
        Self::InvalidCertificate(e)
    }
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpiredContext { time, not_after } => write!(
                f,
                "certificate expired: verification time {} (UNIX), not valid after {}",
                time.as_secs(),
                not_after.as_secs()
            ),
            Self::NotValidYetContext { time, not_before } => write!(
                f,
                "certificate not valid yet: verification time {} (UNIX), not valid before {}",
                time.as_secs(),
                not_before.as_secs()
            ),
            Self::ExpiredRevocationListContext { time, next_update } => write!(
                f,
                "certificate revocation list expired: verification time {} (UNIX), next update {}",
                time.as_secs(),
                next_update.as_secs()
            ),
            Self::NotValidForNameContext {
                expected,
                presented,
            } => {
                write!(f, "certificate not valid for name {expected}; ")?;
                match presented.as_slice() {
                    [] => f.write_str("it is not valid for any names"),
                    [one] => write!(f, "it is only valid for {one}"),
                    many => write!(f, "it is only valid for {}", many.join(", ")),
                }
            }
            other => write!(f, "{other:?}"),
        }
    }
}

/// Why a certificate revocation list was rejected.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum CertRevocationListError {
    /// The CRL signature is invalid.
    BadSignature,
    /// The CRL signature algorithm is unsupported.
    UnsupportedSignatureAlgorithm,
    /// The CRL number is invalid.
    InvalidCrlNumber,
    /// A revoked serial number is invalid.
    InvalidRevokedCertSerialNumber,
    /// The CRL issuer may not sign CRLs.
    IssuerInvalidForCrl,
    /// Some other reason.
    Other(OtherError),
    /// The CRL could not be parsed.
    ParseError,
    /// The CRL has an unsupported critical extension.
    UnsupportedCriticalExtension,
    /// The CRL is a delta CRL.
    UnsupportedDeltaCrl,
    /// The CRL is an indirect CRL.
    UnsupportedIndirectCrl,
    /// The CRL has an unsupported revocation reason.
    UnsupportedRevocationReason,
    /// The CRL version is unsupported.
    UnsupportedCrlVersion,
}

impl From<CertRevocationListError> for Error {
    fn from(e: CertRevocationListError) -> Self {
        Self::InvalidCertRevocationList(e)
    }
}

/// An error from outside the library (a provider, verifier, or resolver).
///
/// Equality is by pointer identity of the inner error when `std` is enabled.
#[derive(Debug, Clone)]
pub struct OtherError(
    /// The underlying error.
    #[cfg(feature = "std")]
    pub alloc::sync::Arc<dyn std::error::Error + Send + Sync>,
);

impl PartialEq<Self> for OtherError {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "std")]
        {
            alloc::sync::Arc::ptr_eq(&self.0, &other.0)
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = other;
            true
        }
    }
}

impl From<OtherError> for Error {
    fn from(value: OtherError) -> Self {
        Self::Other(value)
    }
}

impl fmt::Display for OtherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "std")]
        {
            write!(f, "{}", self.0)
        }
        #[cfg(not(feature = "std"))]
        {
            f.write_str("no further information available")
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OtherError {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InappropriateMessage {
                expect_types,
                got_type,
            } => write!(
                f,
                "received unexpected message: got {got_type:?} when expecting {}",
                join::<ContentType>(expect_types)
            ),
            Self::InappropriateHandshakeMessage {
                expect_types,
                got_type,
            } => write!(
                f,
                "received unexpected handshake message: got {got_type:?} when expecting {}",
                join::<HandshakeType>(expect_types)
            ),
            Self::InvalidMessage(e) => write!(f, "received corrupt message of type {e:?}"),
            Self::PeerIncompatible(e) => write!(f, "peer is incompatible: {e:?}"),
            Self::PeerMisbehaved(e) => write!(f, "peer misbehaved: {e:?}"),
            Self::AlertReceived(a) => write!(f, "received fatal alert: {a:?}"),
            Self::InvalidCertificate(e) => write!(f, "invalid peer certificate: {e}"),
            Self::InvalidCertRevocationList(e) => {
                write!(f, "invalid certificate revocation list: {e:?}")
            }
            Self::NoCertificatesPresented => f.write_str("peer sent no certificates"),
            Self::UnsupportedNameType => f.write_str("presented server name type wasn't supported"),
            Self::DecryptError => f.write_str("cannot decrypt peer's message"),
            Self::EncryptError => f.write_str("cannot encrypt message"),
            Self::BadDtlsHandshakeOutputLimit => {
                f.write_str("the DTLS retained-handshake byte limit is outside 128 KiB..=4 MiB")
            }
            Self::DtlsHandshakeOutputLimitExceeded => {
                f.write_str("DTLS retained-handshake output limit exceeded")
            }
            Self::PeerSentOversizedRecord => f.write_str("peer sent excess record size"),
            Self::HandshakeNotComplete => f.write_str("handshake not complete"),
            Self::NoApplicationProtocol => f.write_str("peer doesn't support any known protocol"),
            Self::FailedToGetCurrentTime => f.write_str("failed to get current time"),
            Self::FailedToGetRandomBytes => f.write_str("failed to get random bytes"),
            Self::BadMaxFragmentSize => {
                f.write_str("the supplied max_fragment_size was too small or large")
            }
            Self::BadRecordSizeLimit => {
                f.write_str("the supplied record_size_limit was smaller than 64")
            }
            Self::BadTls13TicketLimit => {
                f.write_str("the supplied TLS 1.3 ticket limit exceeds 255")
            }
            Self::InvalidDelegatedCredential(why) => write!(f, "delegated credential: {why}"),
            Self::BadExternalSessionIdLength => {
                f.write_str("the supplied external_session_id is not 20 to 255 bytes long")
            }
            Self::InconsistentExternalBinding => {
                f.write_str("a client expecting the server's external_session_id must send its own")
            }
            Self::InconsistentKeys(why) => write!(f, "keys may not be consistent: {why:?}"),
            Self::General(err) => write!(f, "unexpected error: {err}"),
            Self::Other(err) => write!(f, "other error: {err}"),
            Self::CertificateUrl(e) => write!(f, "client certificate URL: {e}"),
            Self::RejectedEch(r) => write!(
                f,
                "server rejected encrypted client hello ({})",
                if r.can_retry() {
                    "retry configurations available"
                } else {
                    "no usable retry configurations"
                }
            ),
        }
    }
}

fn join<T: fmt::Debug>(items: &[T]) -> String {
    items
        .iter()
        .map(|x| format!("{x:?}"))
        .collect::<Vec<String>>()
        .join(" or ")
}

impl core::error::Error for Error {}

impl From<GetRandomFailed> for Error {
    fn from(_: GetRandomFailed) -> Self {
        Self::FailedToGetRandomBytes
    }
}

#[cfg(feature = "std")]
impl From<std::time::SystemTimeError> for Error {
    fn from(_: std::time::SystemTimeError) -> Self {
        Self::FailedToGetCurrentTime
    }
}

impl Error {
    pub(crate) fn general(msg: &str) -> Self {
        Self::General(String::from(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_informative() {
        let e = Error::InappropriateMessage {
            expect_types: alloc::vec![ContentType::Alert, ContentType::Handshake],
            got_type: ContentType::ApplicationData,
        };
        assert_eq!(
            format!("{e}"),
            "received unexpected message: got ApplicationData when expecting Alert or Handshake"
        );
        let e = Error::from(InvalidMessage::MissingData("x"));
        assert_eq!(
            format!("{e}"),
            "received corrupt message of type MissingData(\"x\")"
        );
        let e = Error::from(CertificateError::ExpiredContext {
            time: UnixTime::since_unix_epoch(core::time::Duration::from_secs(10)),
            not_after: UnixTime::since_unix_epoch(core::time::Duration::from_secs(5)),
        });
        assert_eq!(
            format!("{e}"),
            "invalid peer certificate: certificate expired: verification time 10 (UNIX), not valid after 5"
        );
        let e = Error::from(CertificateError::NotValidForNameContext {
            expected: ServerName::try_from("a.example").unwrap().to_owned(),
            presented: alloc::vec![String::from("b.example"), String::from("c.example")],
        });
        assert_eq!(
            format!("{e}"),
            "invalid peer certificate: certificate not valid for name a.example; it is only valid for b.example, c.example"
        );
    }

    #[test]
    fn alert_mapping() {
        assert_eq!(
            AlertDescription::from(InvalidMessage::DuplicateExtension(1)),
            AlertDescription::IllegalParameter
        );
        assert_eq!(
            AlertDescription::from(InvalidMessage::MessageTooShort),
            AlertDescription::DecodeError
        );
        assert_eq!(
            AlertDescription::from(CertificateError::Revoked),
            AlertDescription::CertificateRevoked
        );
        // RFC 9846 §5: a change_cipher_spec value other than 0x01.
        assert_eq!(
            AlertDescription::from(InvalidMessage::InvalidCcs),
            AlertDescription::UnexpectedMessage
        );
        // RFC 9846 §4.3: recognised but not allowed, versus unsolicited.
        assert_eq!(
            AlertDescription::from(InvalidMessage::DisallowedCertificateExtension),
            AlertDescription::IllegalParameter
        );
        assert_eq!(
            AlertDescription::from(InvalidMessage::UnknownCertificateExtension),
            AlertDescription::UnsupportedExtension
        );
    }

    #[test]
    fn general_error_code_point() {
        // RFC 9846 §6.2 / IANA: general_error(117).
        assert_eq!(u8::from(AlertDescription::GeneralError), 117);
        assert_eq!(
            AlertDescription::from(117u8),
            AlertDescription::GeneralError
        );
    }

    #[test]
    fn conversions() {
        assert_eq!(Error::from(GetRandomFailed), Error::FailedToGetRandomBytes);
        assert_eq!(
            Error::from(InconsistentKeys::KeyMismatch),
            Error::InconsistentKeys(InconsistentKeys::KeyMismatch)
        );
    }
}
