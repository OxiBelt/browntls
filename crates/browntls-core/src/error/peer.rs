//! Errors that blame the peer: protocol violations that are not syntax
//! errors, and missing capabilities we require.

use super::Error;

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
    /// A heartbeat extension whose body is not one known `HeartbeatMode`
    /// (RFC 6520 §2).
    IllegalHeartbeatMode,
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
    /// An `ocsp_multi` CertificateStatus with more responses than the
    /// server's Certificate message has certificates (RFC 6961 §2.2).
    TooManyOcspResponses,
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
    /// A SupplementalData entry of a type the hello extensions did not
    /// agree on (RFC 4680 §2).
    UnnegotiatedSupplementalDataType,
    /// A SupplementalData message with two entries of one type.
    DuplicateSupplementalDataType,
    /// A `user_mapping` extension or `UserMappingDataList` that breaks RFC
    /// 4681: a type the client did not offer, an invalid or a second UPN
    /// domain hint.
    InvalidUserMappingData,
    /// A server's `client_authz` or `server_authz` listed a format the
    /// client did not offer (RFC 5878 §2.1, §2.2).
    SelectedUnofferedAuthzDataFormat,
    /// An `AuthorizationDataEntry` of a format the hello extensions did
    /// not agree on (RFC 5878 §3.3).
    UnnegotiatedAuthzDataFormat,
    /// The hello extensions agreed on authorization data, and none arrived
    /// (RFC 5878 §4, `bad_certificate`).
    MissingAuthorizationData,
    /// `AuthorizationData` that could not be parsed (RFC 5878 §4,
    /// `certificate_unknown`).
    InvalidAuthorizationData,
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
    /// The server's `use_srtp` named no single profile we offered (RFC
    /// 5764 §4.1.1).
    SelectedUnofferedSrtpProfile,
    /// The server's `use_srtp` carried an MKI other than ours (RFC 5764
    /// §4.1.3).
    SrtpMkiMismatch,
    /// An SRP public value `A` or `B` that is zero (RFC 5054 §2.5.3,
    /// §2.5.4), not below `N`, or longer than `N`.
    InvalidSrpPublicValue,
    /// A server without a certificate (plain SRP, RFC 5054 §2.7) sent a
    /// CertificateRequest: RFC 5246 §7.4.4 forbids it for an anonymous
    /// server, and a plain SRP server is treated as one (as OpenSSL does).
    CertificateRequestWithoutServerCertificate,
    /// A TLS-PWD commit whose scalar is not in `(1, q)` or whose element
    /// is not an uncompressed point of the curve, one that reflects ours,
    /// or a ServerKeyExchange whose curve type is not `named_curve`
    /// (RFC 8492 §4.5.1.2, §4.5.1.3).
    InvalidPwdCommit,
    /// A ClientHello with both `pwd_protect` and `pwd_clear` (RFC 8492
    /// §4.3).
    InvalidPwdNameExtensions,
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
    /// The client offered an SRP cipher suite the server would select
    /// without the `srp` extension (RFC 5054 §2.5.1.2).
    SrpExtensionRequired,
    /// The server has no SRP verifier for the client's user name and its
    /// configuration says so (RFC 5054 §2.5.1.3).
    SrpUnknownUser,
    /// The server's SRP group is not one of the RFC 5054 groups of at least
    /// 2048 bits (RFC 5054 §2.5.3, RFC 9325 §4.1).
    SrpGroupNotAccepted,
    /// The server has no TLS-PWD record for the client's user name (or
    /// cannot recover a protected one) and its configuration says so
    /// (RFC 8492 §4.5.1.1).
    PwdUnknownUser,
}

impl From<PeerIncompatible> for Error {
    fn from(e: PeerIncompatible) -> Self {
        Self::PeerIncompatible(e)
    }
}
