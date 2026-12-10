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

/// RFC 6961 §2.2: a client that receives a "revoked" response aborts with
/// bad_certificate_status_response. After `status_request_v2` an
/// authenticated revoked staple for the intermediate fails the handshake
/// that way under any revocation policy, also one that covers the end
/// entity alone.
#[test]
fn a_revoked_intermediate_fails_under_any_policy() {
    let pki = Pki::new();
    let revoked = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, true))];
    for policy in [
        RevocationPolicy::new(digests()),
        RevocationPolicy::new(digests()).best_effort(),
        full_chain(),
        full_chain().best_effort(),
    ] {
        let (result, sent, _) = verify_with(&pki, policy, &revoked, true);
        assert_eq!(
            result,
            Err(Error::InvalidCertificate(
                CertificateError::RevokedByStapledResponse
            ))
        );
        assert_eq!(sent, alert(AlertDescription::BadCertificateStatusResponse));
    }
}

/// Outside an end-entity policy's coverage, only an authenticated revoked
/// staple counts: a good one, one that is not an OCSP response, and a
/// revoked one about another certificate leave the decision to the policy.
#[test]
fn other_intermediate_staples_follow_an_end_entity_policy() {
    let pki = Pki::new();
    for intermediate in [
        pki.ocsp(1, false),
        b"not an OCSP response".to_vec(),
        pki.ocsp(0, true),
    ] {
        let responses = [Some(pki.ocsp(0, false)), Some(intermediate)];
        let (result, _, c) = verify_with(&pki, RevocationPolicy::new(digests()), &responses, true);
        assert_eq!(result, Ok(()));
        assert_eq!(
            c.peer_revocation_status(),
            Some(browntls_core::revocation::RevocationStatus::Good)
        );
    }
}

/// Without `status_request_v2` nothing changes: `status_request` carries no
/// intermediate response in TLS 1.2, and in TLS 1.3 an end-entity policy
/// still ignores the intermediate's stapled response, revoked or not.
#[test]
fn a_revoked_intermediate_is_ignored_without_status_request_v2() {
    let pki = Pki::new();
    let revoked = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, true))];
    let (result, _, _) = verify_with(&pki, RevocationPolicy::new(digests()), &revoked, false);
    assert_eq!(result, Ok(()));

    let verifier = Recording::new(pki.webpki(Some(RevocationPolicy::new(digests()))));
    let (mut c, mut s) = connect(
        client(verifier.clone(), BOTH, true),
        server(pki.key(&revoked), BOTH, true),
    );
    assert_eq!(do_handshake_until_error(&mut c, &mut s).0, Ok(()));
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(verifier.only()[1], revoked[1]);
}

/// A revoked end entity in an `ocsp_multi` list fails with
/// bad_certificate_status_response too (RFC 6961 §2.2), where the same
/// response through `status_request` alone is certificate_revoked.
#[test]
fn a_revoked_end_entity_fails_the_handshake() {
    let pki = Pki::new();
    let revoked = [Some(pki.ocsp(0, true)), Some(pki.ocsp(1, false))];
    for policy in [RevocationPolicy::new(digests()), full_chain()] {
        let (result, sent, _) = verify_with(&pki, policy, &revoked, true);
        assert_eq!(
            result,
            Err(Error::InvalidCertificate(
                CertificateError::RevokedByStapledResponse
            ))
        );
        assert_eq!(sent, alert(AlertDescription::BadCertificateStatusResponse));
    }

    let (result, sent, _) = verify_with(&pki, RevocationPolicy::new(digests()), &revoked, false);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(CertificateError::Revoked))
    );
    assert_eq!(sent, alert(AlertDescription::CertificateRevoked));
}

/// A certificate a CRL revokes stays certificate_revoked after
/// `status_request_v2`, with good responses stapled: §2.2 is about the
/// responses.
#[test]
fn a_crl_revocation_stays_certificate_revoked() {
    let pki = Pki::new();
    let crl = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(2100, 1, 1),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(LEAF_SERIAL.to_vec()),
            revocation_time: rcgen::date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&pki.intermediate)
    .unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(pki.roots(), provider())
        .with_crls([
            browntls_core::pki_types::CertificateRevocationListDer::from(crl.der().to_vec()),
        ])
        .only_check_end_entity_revocation()
        .with_revocation_policy(full_chain())
        .build()
        .unwrap();
    let good = [Some(pki.ocsp(0, false)), Some(pki.ocsp(1, false))];
    let (mut c, mut s) = connect(
        client(Recording::new(verifier), TLS12, true),
        server(pki.key(&good), TLS12, true),
    );
    let (result, server_result) = do_handshake_until_error(&mut c, &mut s);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(CertificateError::Revoked))
    );
    assert_eq!(
        server_result,
        Err(Error::AlertReceived(AlertDescription::CertificateRevoked))
    );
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

/// RFC 9919 section 5: a staple without `nextUpdate` is no evidence. It is
/// ignored like a stale one rather than failing the handshake as a bad
/// response: a strict policy finds no status, a best-effort one lets the
/// handshake through as indeterminate.
#[test]
fn a_staple_without_next_update_is_no_evidence() {
    let pki = Pki::new();
    let responses = [Some(pki.ocsp_with(0, false, false)), None];
    let (result, sent, _) = verify_with(&pki, RevocationPolicy::new(digests()), &responses, true);
    assert_eq!(
        result,
        Err(Error::InvalidCertificate(
            CertificateError::UnknownRevocationStatus
        ))
    );
    assert_eq!(sent, alert(AlertDescription::UnknownCA));

    let policy = RevocationPolicy::new(digests()).best_effort();
    let (result, _, c) = verify_with(&pki, policy, &responses, true);
    assert_eq!(result, Ok(()));
    assert_eq!(
        c.peer_revocation_status(),
        Some(browntls_core::revocation::RevocationStatus::Indeterminate)
    );
}
