// Malformed, unsolicited and misplaced status_request_v2 data, with the
// alert each one draws.

const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

const CERTIFICATE_STATUS: u8 = 22;

/// A server with `enable` sees a ClientHello whose `status_request_v2`
/// body is `body`.
fn server_reads(body: &[u8], enable: bool) -> (Result<(), Error>, Option<u8>) {
    let pki = Pki::new();
    let (mut c, mut s) = connect(
        client(Recording::new(pki.webpki(None)), TLS12, true),
        server(pki.key(&responses(true, true)), TLS12, enable),
    );
    let mut hello = take_flight(&mut c);
    assert!(remove_hello_extension(
        &mut hello,
        true,
        EXT_STATUS_REQUEST_V2
    ));
    add_hello_extension(&mut hello, true, EXT_STATUS_REQUEST_V2, body);
    give(&mut s, &hello);
    let result = s.process_new_packets().map(|_| ());
    let alert = result.is_err().then(|| alert_sent(&mut s)).flatten();
    (result, alert)
}

/// A malformed `status_request_v2` is a decode_error for a server that
/// answers the extension, and ignored, as before, by one that does not.
#[test]
fn a_malformed_offer_is_refused_only_when_enabled() {
    let malformed: [&[u8]; 6] = [
        // Empty body.
        &[],
        // Empty item list.
        &[0, 0],
        // A zero-length ResponderID.
        &[0, 9, 2, 0, 6, 0, 2, 0, 0, 0, 0],
        // request_length overruns the list.
        &[0, 5, 2, 0, 4, 0, 0],
        // Bytes after the OCSPStatusRequest.
        &[0, 8, 1, 0, 5, 0, 0, 0, 0, 9],
        // Bytes after the list.
        &[0, 7, 1, 0, 4, 0, 0, 0, 0, 0],
    ];
    for body in malformed {
        let (result, alert) = server_reads(body, true);
        assert!(
            matches!(result, Err(Error::InvalidMessage(_))),
            "{body:?}: {result:?}"
        );
        assert_eq!(alert, Some(ALERT_DECODE_ERROR), "{body:?}");
        let (result, _) = server_reads(body, false);
        assert_eq!(result, Ok(()), "{body:?}");
    }
}

/// A ServerHello `status_request_v2` that the client did not offer is
/// unsupported_extension, whatever its body.
#[test]
fn an_unsolicited_acknowledgement_is_refused() {
    for body in [&[][..], &[1, 2, 3][..]] {
        let pki = Pki::new();
        let (mut c, mut s) = connect(
            client(Recording::new(pki.webpki(None)), TLS12, false),
            server(pki.key(&responses(true, true)), TLS12, true),
        );
        let (client_result, _) = run_edited(
            &mut c,
            &mut s,
            |_| {},
            |messages| {
                messages[0] = edit_hello(&messages[0], |hello| {
                    add_hello_extension(hello, false, EXT_STATUS_REQUEST_V2, body);
                });
            },
        );
        assert_eq!(
            client_result,
            Err(Error::PeerMisbehaved(
                PeerMisbehaved::UnsolicitedServerHelloExtension
            ))
        );
        assert_eq!(alert_sent(&mut c), Some(ALERT_UNSUPPORTED_EXTENSION));
    }
}

/// RFC 6961 §2.2: the acknowledgement has empty `extension_data`.
#[test]
fn a_non_empty_acknowledgement_is_a_decode_error() {
    let pki = Pki::new();
    let (mut c, mut s) = connect(
        client(Recording::new(pki.webpki(None)), TLS12, true),
        server(pki.key(&responses(true, true)), TLS12, true),
    );
    let (client_result, _) = run_edited(
        &mut c,
        &mut s,
        |_| {},
        |messages| {
            messages[0] = edit_hello(&messages[0], |hello| {
                assert!(remove_hello_extension(hello, false, EXT_STATUS_REQUEST_V2));
                add_hello_extension(hello, false, EXT_STATUS_REQUEST_V2, &[0]);
            });
        },
    );
    assert!(matches!(
        client_result,
        Err(Error::InvalidMessage(InvalidMessage::TrailingData(_)))
    ));
    assert_eq!(alert_sent(&mut c), Some(ALERT_DECODE_ERROR));
}

/// Replaces the server's CertificateStatus (inserting one after the
/// Certificate if there is none) with `status` and returns the client's
/// result and alert.
fn client_reads_status(client_on: bool, server_on: bool, status: Vec<u8>) -> (Error, Option<u8>) {
    let pki = Pki::new();
    let (mut c, mut s) = connect(
        client(Recording::new(pki.webpki(None)), TLS12, client_on),
        server(pki.key(&responses(true, true)), TLS12, server_on),
    );
    let (client_result, _) = run_edited(
        &mut c,
        &mut s,
        |_| {},
        |messages| {
            match messages.iter().position(|m| m[0] == CERTIFICATE_STATUS) {
                Some(at) => messages[at] = status,
                None => messages.insert(2, status),
            };
        },
    );
    (client_result.unwrap_err(), alert_sent(&mut c))
}

/// RFC 6961 §2.2: "there MUST NOT be more responses than there were
/// certificates".
#[test]
fn a_list_longer_than_the_chain_is_illegal_parameter() {
    let (error, alert) = client_reads_status(true, true, ocsp_multi(&[LEAF, INTERMEDIATE, b"x"]));
    assert_eq!(
        error,
        Error::PeerMisbehaved(PeerMisbehaved::TooManyOcspResponses)
    );
    assert_eq!(alert, Some(ALERT_ILLEGAL_PARAMETER));
    // As long as the chain is fine, with empty entries too.
    let (error, alert) = client_reads_status(true, true, ocsp_multi(&[&[], &[], &[]]));
    assert_eq!(
        error,
        Error::PeerMisbehaved(PeerMisbehaved::TooManyOcspResponses)
    );
    assert_eq!(alert, Some(ALERT_ILLEGAL_PARAMETER));
}

/// Malformed `ocsp_multi` messages are decode_error.
#[test]
fn a_malformed_list_is_a_decode_error() {
    let bodies: [&[u8]; 4] = [
        // Empty ocsp_response_list.
        &[2, 0, 0, 0],
        // An entry overrunning the list.
        &[2, 0, 0, 4, 0, 0, 2, 7],
        // The list overrunning the message.
        &[2, 0, 0, 9, 0, 0, 1, 7],
        // Bytes after the list.
        &[2, 0, 0, 3, 0, 0, 0, 9],
    ];
    for body in bodies {
        let (error, alert) = client_reads_status(true, true, message(CERTIFICATE_STATUS, body));
        assert!(
            matches!(error, Error::InvalidMessage(_)),
            "{body:?}: {error:?}"
        );
        assert_eq!(alert, Some(ALERT_DECODE_ERROR), "{body:?}");
    }
}

/// An `ocsp_multi` list after `status_request` alone was acknowledged is
/// the decode_error it always was; a CertificateStatus after neither was
/// acknowledged is unexpected_message.
#[test]
fn an_unsolicited_list_is_refused() {
    // The client offered status_request_v2 but the server answered
    // status_request.
    let (error, alert) = client_reads_status(true, false, ocsp_multi(&[LEAF]));
    assert_eq!(
        error,
        Error::InvalidMessage(InvalidMessage::InvalidCertificateStatusType)
    );
    assert_eq!(alert, Some(ALERT_DECODE_ERROR));
    // The client did not offer it.
    let (error, alert) = client_reads_status(false, true, ocsp_multi(&[LEAF]));
    assert_eq!(
        error,
        Error::InvalidMessage(InvalidMessage::InvalidCertificateStatusType)
    );
    assert_eq!(alert, Some(ALERT_DECODE_ERROR));

    // Neither extension acknowledged: no CertificateStatus may follow.
    let pki = Pki::new();
    for status in [
        ocsp_multi(&[LEAF]),
        message(CERTIFICATE_STATUS, &[1, 0, 0, 1, 7]),
    ] {
        let (mut c, mut s) = connect(
            client(Recording::new(pki.webpki(None)), TLS12, true),
            server(pki.key(&[]), TLS12, true),
        );
        let (client_result, _) = run_edited(
            &mut c,
            &mut s,
            |_| {},
            |messages| messages.insert(2, status.clone()),
        );
        assert!(
            matches!(
                client_result,
                Err(Error::InappropriateHandshakeMessage { .. })
            ),
            "{client_result:?}"
        );
        assert_eq!(alert_sent(&mut c), Some(ALERT_UNEXPECTED_MESSAGE));
    }
}

/// The alert numbers used here are those of the protocol enum.
#[test]
fn alert_numbers() {
    assert_eq!(
        u8::from(AlertDescription::BadCertificateStatusResponse),
        113
    );
    assert_eq!(u8::from(AlertDescription::DecodeError), ALERT_DECODE_ERROR);
    assert_eq!(
        u8::from(AlertDescription::IllegalParameter),
        ALERT_ILLEGAL_PARAMETER
    );
}
