// Which status request is answered, and what reaches the verifier. The
// verifier here has no revocation policy, so the responses are opaque.

const LEAF: &[u8] = b"leaf status";
const INTERMEDIATE: &[u8] = b"intermediate status";

/// What one handshake showed on the wire.
struct Observed {
    /// The ClientHello's extensions.
    client_hello: Vec<(u16, Vec<u8>)>,
    /// The ServerHello's extension types and bodies.
    server_hello: Vec<(u16, Vec<u8>)>,
    /// The CertificateStatus message, if one was sent.
    status: Option<Vec<u8>>,
}

impl Observed {
    fn client_offers(&self, typ: u16) -> Option<&[u8]> {
        self.client_hello
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| &body[..])
    }

    fn server_acks(&self, typ: u16) -> Option<&[u8]> {
        self.server_hello
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| &body[..])
    }
}

/// Runs a TLS handshake to completion, looking at the hellos and the
/// CertificateStatus on the way.
fn observe(client: &mut ClientConnection, server: &mut ServerConnection) -> Observed {
    let hello = take_flight(client);
    let client_hello = hello_extensions(&first_handshake_message(&hello), true);
    give(server, &hello);
    server.process_new_packets().unwrap();
    let flight = take_flight(server);
    let messages = handshake_messages(&flight);
    let server_hello = hello_extensions(&flight_of(&messages[..1]), false);
    let status = messages.iter().find(|m| m[0] == 22).cloned();
    // In pieces: a large CertificateStatus outgrows the receive buffer.
    let mut rest = &flight[..];
    while !rest.is_empty() {
        client.read_tls(&mut rest).unwrap();
        client.process_new_packets().unwrap();
    }
    do_handshake(client, server).unwrap();
    Observed {
        client_hello,
        server_hello,
        status,
    }
}

fn responses(leaf: bool, intermediate: bool) -> Vec<Option<Vec<u8>>> {
    vec![
        leaf.then(|| LEAF.to_vec()),
        intermediate.then(|| INTERMEDIATE.to_vec()),
    ]
}

/// Both sides on, responses for the whole chain: `status_request_v2` alone
/// is acknowledged and the list reaches the verifier in chain order.
#[test]
fn both_on_staples_the_whole_chain() {
    init_logging();
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&responses(true, true)), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.client_offers(EXT_STATUS_REQUEST_V2), Some(OFFER));
    // RFC 6066 status_request is still offered, as always.
    assert!(seen.client_offers(EXT_STATUS_REQUEST).is_some());
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), Some(&[][..]));
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST), None);
    assert_eq!(
        seen.status.unwrap(),
        ocsp_multi(&[LEAF, INTERMEDIATE]),
        "ocsp_multi with one response per certificate"
    );
    assert_eq!(
        verifier.only(),
        [Some(LEAF.to_vec()), Some(INTERMEDIATE.to_vec())]
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
}

/// An intermediate's response without the end entity's: an empty first
/// entry, which the client takes as no response (RFC 6961 §2.2).
#[test]
fn a_missing_end_entity_response_is_an_empty_entry() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&responses(false, true)), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), Some(&[][..]));
    assert_eq!(seen.status.unwrap(), ocsp_multi(&[&[], INTERMEDIATE]));
    assert_eq!(verifier.only(), [None, Some(INTERMEDIATE.to_vec())]);
}

/// The end entity's response alone: a list of one, shorter than the chain.
#[test]
fn trailing_certificates_without_responses_are_left_out() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&responses(true, false)), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), Some(&[][..]));
    assert_eq!(seen.status.unwrap(), ocsp_multi(&[LEAF]));
    assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);
}

/// Off on the client: the ClientHello is as before and `status_request`
/// is answered with the end entity's response.
#[test]
fn client_off_sends_nothing_new() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, false),
        server(pki.key(&responses(true, true)), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.client_offers(EXT_STATUS_REQUEST_V2), None);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST), Some(&[][..]));
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), None);
    assert_eq!(seen.status.unwrap()[4], 1, "an ocsp CertificateStatus");
    assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);

    // The ClientHello of a client with the setting off is the one of a
    // default configuration, extension for extension.
    let default = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(TLS12)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Recording::new(pki.webpki(None)))
        .with_no_client_auth();
    assert!(!default.enable_status_request_v2);
    let mut d = ClientConnection::new(Arc::new(default), server_name()).unwrap();
    let types = |exts: &[(u16, Vec<u8>)]| exts.iter().map(|(t, _)| *t).collect::<Vec<_>>();
    assert_eq!(
        hello_extension_types(&first_handshake_message(&take_flight(&mut d)), true),
        types(&seen.client_hello)
    );
}

/// Off on the server: the extension is ignored and `status_request` is
/// answered as before.
#[test]
fn server_off_ignores_the_extension() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&responses(true, true)), TLS12, false),
    );
    let seen = observe(&mut c, &mut s);
    assert!(seen.client_offers(EXT_STATUS_REQUEST_V2).is_some());
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST), Some(&[][..]));
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), None);
    assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);
}

/// A server without responses acknowledges neither extension and sends
/// no CertificateStatus.
#[test]
fn a_server_without_responses_answers_neither() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&[]), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST), None);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), None);
    assert!(seen.status.is_none());
    assert_eq!(verifier.only(), Vec::<Option<Vec<u8>>>::new());
}

/// A client that offers only an `ocsp` item gets an `ocsp`
/// CertificateStatus for `status_request_v2`; one offering only unknown
/// types gets `status_request` answered instead. The server takes the
/// client's order: `ocsp` first wins over `ocsp_multi`.
#[test]
fn the_server_follows_the_clients_items() {
    let pki = Pki::new();
    let cases: [(&[u8], bool, u8); 3] = [
        // ocsp only.
        (&[0, 7, 1, 0, 4, 0, 0, 0, 0], true, 1),
        // ocsp before ocsp_multi.
        (&[0, 14, 1, 0, 4, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0], true, 1),
        // An unknown type only.
        (&[0, 5, 9, 0, 2, 0xab, 0xcd], false, 1),
    ];
    for (body, v2, status_type) in cases {
        let verifier = Recording::new(pki.webpki(None));
        let (mut c, mut s) = connect(
            client(verifier.clone(), TLS12, true),
            server(pki.key(&responses(true, true)), TLS12, true),
        );
        let mut hello = take_flight(&mut c);
        assert!(remove_hello_extension(
            &mut hello,
            true,
            EXT_STATUS_REQUEST_V2
        ));
        add_hello_extension(&mut hello, true, EXT_STATUS_REQUEST_V2, body);
        give(&mut s, &hello);
        s.process_new_packets().unwrap();
        let messages = handshake_messages(&take_flight(&mut s));
        let types = hello_extension_types(&flight_of(&messages[..1]), false);
        assert_eq!(types.contains(&EXT_STATUS_REQUEST_V2), v2, "{body:?}");
        assert_eq!(types.contains(&EXT_STATUS_REQUEST), !v2, "{body:?}");
        let status = messages.iter().find(|m| m[0] == 22).unwrap();
        assert_eq!(status[4], status_type, "{body:?}");
        // The client (whose transcript differs) reads the status before
        // failing on the server's Finished; the response was delivered.
        give(&mut c, &flight_of(&messages));
        c.process_new_packets().unwrap();
        let _ = do_handshake_until_error(&mut c, &mut s);
        assert_eq!(verifier.only(), [Some(LEAF.to_vec())], "{body:?}");
    }
}

/// A client that sent `status_request_v2` without `status_request` is
/// answered through `status_request_v2`.
#[test]
fn status_request_v2_alone_is_answered() {
    let pki = Pki::new();
    let (mut c, mut s) = connect(
        client(Recording::new(pki.webpki(None)), TLS12, true),
        server(pki.key(&responses(true, true)), TLS12, true),
    );
    let mut hello = take_flight(&mut c);
    assert!(remove_hello_extension(&mut hello, true, EXT_STATUS_REQUEST));
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    let messages = handshake_messages(&take_flight(&mut s));
    let types = hello_extension_types(&flight_of(&messages[..1]), false);
    assert!(types.contains(&EXT_STATUS_REQUEST_V2));
    assert!(!types.contains(&EXT_STATUS_REQUEST));
    assert!(messages.contains(&ocsp_multi(&[LEAF, INTERMEDIATE])));
}

/// TLS 1.3: the extension is offered beside TLS 1.2 but plays no part;
/// TLS 1.3 staples per certificate entry. A TLS 1.3-only hello leaves it
/// out.
#[test]
fn tls13_ignores_the_extension() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), BOTH, true),
        server(pki.key(&responses(true, true)), BOTH, true),
    );
    let hello = take_flight(&mut c);
    assert!(
        hello_extension_types(&first_handshake_message(&hello), true)
            .contains(&EXT_STATUS_REQUEST_V2)
    );
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        verifier.only(),
        [Some(LEAF.to_vec()), Some(INTERMEDIATE.to_vec())]
    );

    let mut c = ClientConnection::new(
        Arc::new(client(
            Recording::new(pki.webpki(None)),
            &[&version::TLS13],
            true,
        )),
        server_name(),
    )
    .unwrap();
    assert!(
        !hello_extension_types(&first_handshake_message(&take_flight(&mut c)), true)
            .contains(&EXT_STATUS_REQUEST_V2)
    );
}

/// A resumed TLS 1.2 handshake sends no certificate and acknowledges
/// neither status request.
#[test]
fn resumption_answers_neither() {
    let pki = Pki::new();
    let verifier = Recording::new(pki.webpki(None));
    let client_config = Arc::new(client(verifier.clone(), TLS12, true));
    let server_config = Arc::new(server(pki.key(&responses(true, true)), TLS12, true));
    let mut c = ClientConnection::new(client_config.clone(), server_name()).unwrap();
    let mut s = ServerConnection::new(server_config.clone()).unwrap();
    do_handshake(&mut c, &mut s).unwrap();

    let mut c = ClientConnection::new(client_config, server_name()).unwrap();
    let mut s = ServerConnection::new(server_config).unwrap();
    let hello = take_flight(&mut c);
    assert!(
        hello_extension_types(&first_handshake_message(&hello), true)
            .contains(&EXT_STATUS_REQUEST_V2)
    );
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    let flight = take_flight(&mut s);
    let messages = handshake_messages(&flight[..5 + first_record(&flight).unwrap().1.len()]);
    let types = hello_extension_types(&flight_of(&messages[..1]), false);
    assert!(!types.contains(&EXT_STATUS_REQUEST_V2));
    assert!(!types.contains(&EXT_STATUS_REQUEST));
    give(&mut c, &flight);
    c.process_new_packets().unwrap();
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        verifier.seen().len(),
        1,
        "the resumed handshake verifies nothing"
    );
}

/// A raw public key (RFC 7250) has no chain for an `ocsp_multi` list: a
/// server presenting one declines `status_request_v2` and, as before this
/// extension, answers `status_request` with the key's end-entity response.
#[test]
fn a_raw_public_key_server_declines_status_request_v2() {
    let chain = server_chain(KeyType::EcdsaP256);
    let verifier = Recording::new(PinnedServerVerifier::raw_public_key(&chain));
    let key = provider()
        .key_provider
        .load_private_key(chain.private_key())
        .unwrap();
    let mut key = CertifiedKey::new(
        vec![CertificateDer::from(chain.end_entity_spki.clone())],
        key,
    );
    key.set_ocsp_for(0, Some(LEAF.to_vec())).unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(TLS12)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(RawKeyResolver(Arc::new(key))));
    config.enable_status_request_v2 = true;
    let (mut c, mut s) = connect(client(verifier.clone(), TLS12, true), config);
    let seen = observe(&mut c, &mut s);
    assert!(seen.client_offers(EXT_STATUS_REQUEST_V2).is_some());
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), None);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST), Some(&[][..]));
    assert_eq!(seen.status.unwrap()[4], 1);
    assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);
}

/// An `ocsp_multi` CertificateStatus longer than a handshake message may be
/// (65535 bytes, which browntls peers enforce) is not sent: the server goes
/// on to the client's `ocsp` item, then to `status_request`, and answers
/// neither without an end-entity response.
#[test]
fn an_oversized_list_falls_back_to_the_end_entity_response() {
    let pki = Pki::new();
    // The CertificateStatus body: type, list length, two entries.
    let fill = |body_len: usize| vec![0x30; body_len - 4 - 3 - 3 - LEAF.len()];
    let staples =
        |intermediate: Vec<u8>, leaf: bool| [leaf.then(|| LEAF.to_vec()), Some(intermediate)];

    // At the limit the list is sent and read.
    let verifier = Recording::new(pki.webpki(None));
    let at_limit = staples(fill(0xffff), true);
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&at_limit), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.status.unwrap()[4], 2);
    assert_eq!(verifier.only(), at_limit);

    // One byte more: `ocsp`, the client's second item, for the end entity.
    let verifier = Recording::new(pki.webpki(None));
    let (mut c, mut s) = connect(
        client(verifier.clone(), TLS12, true),
        server(pki.key(&staples(fill(0x1_0000), true)), TLS12, true),
    );
    let seen = observe(&mut c, &mut s);
    assert_eq!(seen.server_acks(EXT_STATUS_REQUEST_V2), Some(&[][..]));
    assert_eq!(seen.status.unwrap()[4], 1);
    assert_eq!(verifier.only(), [Some(LEAF.to_vec())]);

    // A client offering `ocsp_multi` alone gets `status_request` answered,
    // and nothing without the end entity's response.
    for (leaf, answered) in [(true, Some(EXT_STATUS_REQUEST)), (false, None)] {
        let (mut c, mut s) = connect(
            client(Recording::new(pki.webpki(None)), TLS12, true),
            // Over the limit also without the end entity's entry.
            server(
                pki.key(&staples(fill(0x1_0000 + LEAF.len()), leaf)),
                TLS12,
                true,
            ),
        );
        let mut hello = take_flight(&mut c);
        assert!(remove_hello_extension(
            &mut hello,
            true,
            EXT_STATUS_REQUEST_V2
        ));
        add_hello_extension(
            &mut hello,
            true,
            EXT_STATUS_REQUEST_V2,
            &[0, 7, 2, 0, 4, 0, 0, 0, 0],
        );
        give(&mut s, &hello);
        s.process_new_packets().unwrap();
        let messages = handshake_messages(&take_flight(&mut s));
        let types = hello_extension_types(&flight_of(&messages[..1]), false);
        assert!(!types.contains(&EXT_STATUS_REQUEST_V2));
        assert_eq!(types.contains(&EXT_STATUS_REQUEST), answered.is_some());
        let status = messages.iter().find(|m| m[0] == 22);
        assert_eq!(status.map(|m| m[4]), answered.map(|_| 1));
    }
}
