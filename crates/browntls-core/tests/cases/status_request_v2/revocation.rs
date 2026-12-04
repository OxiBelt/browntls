// The built-in WebPKI verifier checks the stapled responses of the
// intermediates when its revocation policy covers them
// (`RevocationPolicy::check_full_chain`).

/// A handshake between a client with the WebPKI verifier under `policy`
/// and a server stapling `responses`; both sides on unless `client_on`
/// says otherwise.
fn verify_with(
    pki: &Pki,
    policy: RevocationPolicy,
    responses: &[Option<Vec<u8>>],
    client_on: bool,
) -> (Result<(), Error>, Option<u8>, ClientConnection) {
    let (mut c, mut s) = connect(
        client(Recording::new(pki.webpki(Some(policy))), TLS12, client_on),
        server(pki.key(responses), TLS12, true),
    );
    let (result, server_result) = do_handshake_until_error(&mut c, &mut s);
    // The client's alert reached the server.
    let alert = match server_result {
        Err(Error::AlertReceived(description)) => Some(u8::from(description)),
        _ => None,
    };
    (result, alert, c)
}

fn full_chain() -> RevocationPolicy {
    RevocationPolicy::new(digests()).check_full_chain()
}

fn alert(description: AlertDescription) -> Option<u8> {
    Some(u8::from(description))
}

/// Good responses for both certificates satisfy a policy that covers the
/// whole chain.
#[test]
fn good_responses_for_the_chain_pass_a_full_chain_policy() {
    let pki = Pki::new();
    let good = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, false))];
    let (result, _, c) = verify_with(&pki, full_chain(), &good, true);
    assert_eq!(result, Ok(()));
    assert_eq!(
        c.peer_revocation_status(),
        Some(browntls_core::revocation::RevocationStatus::Good)
    );
}

/// A revoked intermediate fails the handshake with certificate_revoked.
#[test]
fn a_revoked_intermediate_fails_the_handshake() {
    let pki = Pki::new();
    let revoked = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, true))];
    let (result, sent, _) = verify_with(&pki, full_chain(), &revoked, true);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(CertificateError::Revoked))
    );
    assert_eq!(sent, alert(AlertDescription::CertificateRevoked));

    // A policy for the end entity alone does not look at it.
    let (result, _, _) = verify_with(&pki, RevocationPolicy::new(digests()), &revoked, true);
    assert_eq!(result, Ok(()));
}

/// A revoked end entity in an `ocsp_multi` list fails as with
/// `status_request`.
#[test]
fn a_revoked_end_entity_fails_the_handshake() {
    let pki = Pki::new();
    let revoked = [Some(pki.ocsp(0, true)), Some(pki.ocsp(1, false))];
    for policy in [RevocationPolicy::new(digests()), full_chain()] {
        let (result, sent, _) = verify_with(&pki, policy, &revoked, true);
        assert_eq!(
            result,
            Err(Error::InvalidCertificate(CertificateError::Revoked))
        );
        assert_eq!(sent, alert(AlertDescription::CertificateRevoked));
    }
}

/// Without the intermediate's response, or without `status_request_v2`
/// (which leaves the client the end entity's response only), a strict
/// full-chain policy has no evidence for the intermediate.
#[test]
fn a_full_chain_policy_needs_the_intermediates_response() {
    let pki = Pki::new();
    let leaf_only = [Some(pki.ocsp(0, false)), None];
    let (result, sent, _) = verify_with(&pki, full_chain(), &leaf_only, true);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
    assert_eq!(sent, alert(AlertDescription::UnknownCA));

    let good = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, false))];
    let (result, _, _) = verify_with(&pki, full_chain(), &good, false);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
    // Best effort lets it through as indeterminate.
    let (result, _, c) = verify_with(&pki, full_chain().best_effort(), &good, false);
    assert_eq!(result, Ok(()));
    assert_eq!(
        c.peer_revocation_status(),
        Some(browntls_core::revocation::RevocationStatus::Indeterminate)
    );
}

/// A response for the intermediate that is not a valid OCSP response, or
/// is about another certificate, is bad_certificate_status_response.
#[test]
fn an_invalid_intermediate_response_fails_the_handshake() {
    let pki = Pki::new();
    for wrong in [b"not an OCSP response".to_vec(), pki.ocsp(0, false)] {
        let responses = [Some(pki.ocsp(0, false)), Some(wrong)];
        let (result, sent, _) = verify_with(&pki, full_chain(), &responses, true);
        assert_eq!(
            result,
            Err(Error::InvalidCertificate(
                CertificateError::InvalidOcspResponse
            ))
        );
        assert_eq!(sent, alert(AlertDescription::BadCertificateStatusResponse));
    }
}
