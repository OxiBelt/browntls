//! Tests of the error types.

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
    // RFC 6961 §2.2.
    assert_eq!(
        AlertDescription::from(CertificateError::RevokedByStapledResponse),
        AlertDescription::BadCertificateStatusResponse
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
