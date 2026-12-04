//! Hostile TLS-PWD values on the wire. The ServerKeyExchange is unsigned
//! and the ClientKeyExchange unprotected, so a test rewrites them between
//! the peers.

use browntls_core::{AlertDescription, Error, PeerMisbehaved};

use super::*;
use crate::common::hello_wire::{
    add_hello_extension, client_hello_cipher_suites, fatal_alert, give, hello_extensions,
    remove_hello_extension, take_flight,
};

/// The handshake messages of the plaintext handshake records at the start
/// of `flight` (headers included), and the rest of the flight.
fn split(flight: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut payload = Vec::new();
    let mut at = 0;
    while at < flight.len() && flight[at] == 22 {
        let len = usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
        payload.extend_from_slice(&flight[at + 5..at + 5 + len]);
        at += 5 + len;
    }
    let mut messages = Vec::new();
    let mut m = 0;
    while m < payload.len() {
        let len = (usize::from(payload[m + 1]) << 16)
            | usize::from(u16::from_be_bytes([payload[m + 2], payload[m + 3]]));
        messages.push(payload[m..m + 4 + len].to_vec());
        m += 4 + len;
    }
    (messages, flight[at..].to_vec())
}

/// `messages`, one per TLS 1.2 handshake record, then `rest`.
fn join(messages: &[Vec<u8>], rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&(message.len() as u16).to_be_bytes());
        out.extend_from_slice(message);
    }
    out.extend_from_slice(rest);
    out
}

/// A handshake message of type `typ` around `body`.
fn message(typ: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = vec![typ];
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

fn u8_vec(out: &mut Vec<u8>, value: &[u8]) {
    out.push(value.len() as u8);
    out.extend_from_slice(value);
}

/// `ServerECPWDParams` (RFC 8492 §4.5.1.2).
#[derive(Clone, Debug, PartialEq)]
struct Params {
    salt: Vec<u8>,
    curve_type: u8,
    group: u16,
    element: Vec<u8>,
    scalar: Vec<u8>,
}

fn take_u8<'a>(body: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(body[0]);
    let value = &body[1..1 + len];
    *body = &body[1 + len..];
    value
}

impl Params {
    fn read(mut body: &[u8]) -> Self {
        let salt = take_u8(&mut body).to_vec();
        let curve_type = body[0];
        let group = u16::from_be_bytes([body[1], body[2]]);
        body = &body[3..];
        let element = take_u8(&mut body).to_vec();
        let scalar = take_u8(&mut body).to_vec();
        assert!(body.is_empty());
        Self {
            salt,
            curve_type,
            group,
            element,
            scalar,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        u8_vec(&mut out, &self.salt);
        out.push(self.curve_type);
        out.extend_from_slice(&self.group.to_be_bytes());
        u8_vec(&mut out, &self.element);
        u8_vec(&mut out, &self.scalar);
        out
    }
}

/// The P-256 group order.
const Q256: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn pair(server_config: PwdServerConfig) -> (ClientConnection, ServerConnection) {
    connect(
        client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, PASSWORD)),
        ),
        server(&pwd_suites(), Some(server_config), None),
    )
}

/// The server's first flight as messages, with the ServerKeyExchange
/// decoded.
fn server_flight(c: &mut ClientConnection, s: &mut ServerConnection) -> (Vec<Vec<u8>>, Params) {
    give(s, &take_flight(c));
    s.process_new_packets().unwrap();
    let (messages, rest) = split(&take_flight(s));
    assert!(rest.is_empty());
    let types: Vec<u8> = messages.iter().map(|m| m[0]).collect();
    // ServerHello, ServerKeyExchange, ServerHelloDone: no Certificate.
    assert_eq!(types, [2, 12, 14]);
    let params = Params::read(&messages[1][4..]);
    (messages, params)
}

/// Runs the server's first flight through `edit` into the client; returns
/// the client's result and what it sent.
fn tamper_server_kx(edit: impl FnOnce(&mut Params)) -> (Result<(), Error>, Vec<u8>) {
    let (mut c, mut s) = pair(pwd_config());
    let (mut messages, mut params) = server_flight(&mut c, &mut s);
    edit(&mut params);
    messages[1] = message(12, &params.encode());
    give(&mut c, &join(&messages, &[]));
    let res = c.process_new_packets().map(|_| ());
    (res, take_flight(&mut c))
}

fn assert_refused((res, sent): (Result<(), Error>, Vec<u8>), err: Error, alert: AlertDescription) {
    assert_eq!(res, Err(err));
    assert_eq!(fatal_alert(&sent), Some(u8::from(alert)));
}

fn invalid_commit() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidPwdCommit)
}

#[test]
fn server_kx_is_well_formed() {
    let (mut c, mut s) = pair(pwd_config());
    let (_, params) = server_flight(&mut c, &mut s);
    assert_eq!(params.curve_type, 3);
    assert_eq!(params.group, 0x0017);
    assert_eq!(params.salt.len(), 32);
    assert_eq!(params.element.len(), 65);
    assert_eq!(params.element[0], 4);
    assert_eq!(params.scalar.len(), 32);
}

#[test]
fn server_kx_carries_the_stored_salt() {
    let store = Arc::new(Store(HashMap::from([(
        USER.to_string(),
        PwdRecord::new(USER, PASSWORD, b"pinch of salt").unwrap(),
    )])));
    let (mut c, mut s) = pair(PwdServerConfig::new(store).unwrap());
    let (messages, params) = server_flight(&mut c, &mut s);
    assert_eq!(params.salt, b"pinch of salt");
    give(&mut c, &join(&messages, &[]));
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.pwd_username(), Some(USER));
}

#[test]
fn client_refuses_invalid_scalars() {
    let q = unhex(Q256);
    let mut q_plus = q.clone();
    q_plus[31] += 1;
    for scalar in [vec![0], vec![1], vec![0, 0, 1], q, q_plus, vec![0xff; 33]] {
        assert_refused(
            tamper_server_kx(|p| p.scalar = scalar.clone()),
            invalid_commit(),
            AlertDescription::IllegalParameter,
        );
    }
}

#[test]
fn client_refuses_invalid_elements() {
    let edits: [fn(&mut Params); 4] = [
        |p| p.element[64] ^= 1,      // off the curve
        |p| p.element[0] = 2,        // compressed tag
        |p| p.element.truncate(33),  // compressed length
        |p| p.element = vec![0; 65], // not a point
    ];
    for edit in edits {
        assert_refused(
            tamper_server_kx(edit),
            invalid_commit(),
            AlertDescription::IllegalParameter,
        );
    }
}

#[test]
fn client_refuses_unoffered_or_explicit_curves() {
    assert_refused(
        tamper_server_kx(|p| p.group = 0x0018),
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup),
        AlertDescription::IllegalParameter,
    );
    assert_refused(
        tamper_server_kx(|p| p.group = 0x001d),
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup),
        AlertDescription::IllegalParameter,
    );
    assert_refused(
        tamper_server_kx(|p| p.curve_type = 1),
        invalid_commit(),
        AlertDescription::IllegalParameter,
    );
}

#[test]
fn client_refuses_empty_or_truncated_params() {
    for body in [&[][..], &[0][..], &[1, 9, 3, 0, 0x17, 0][..]] {
        let (mut c, mut s) = pair(pwd_config());
        let (mut messages, _) = server_flight(&mut c, &mut s);
        messages[1] = message(12, body);
        give(&mut c, &join(&messages, &[]));
        assert!(c.process_new_packets().is_err());
        assert_eq!(
            fatal_alert(&take_flight(&mut c)),
            Some(u8::from(AlertDescription::DecodeError))
        );
    }
}

/// Runs the handshake to the client's flight and replaces its
/// ClientKeyExchange body; returns the server's result and alert.
fn tamper_client_kx(edit: impl FnOnce(&Params, &[u8]) -> Vec<u8>) -> (Result<(), Error>, Vec<u8>) {
    let (mut c, mut s) = pair(pwd_config());
    let (messages, params) = server_flight(&mut c, &mut s);
    give(&mut c, &join(&messages, &[]));
    c.process_new_packets().unwrap();
    let (mut flight, rest) = split(&take_flight(&mut c));
    assert_eq!(flight[0][0], 16);
    flight[0] = message(16, &edit(&params, &flight[0][4..]));
    give(&mut s, &join(&flight, &rest));
    let res = s.process_new_packets().map(|_| ());
    (res, take_flight(&mut s))
}

/// A new ClientKeyExchange body from the server's params and ours.
type ClientKxEdit = fn(&Params, &[u8]) -> Vec<u8>;

fn client_kx(element: &[u8], scalar: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    u8_vec(&mut out, element);
    u8_vec(&mut out, scalar);
    out
}

#[test]
fn server_refuses_a_reflected_commit() {
    // The server's own commit, or its scalar or element alone.
    let edits: [ClientKxEdit; 3] = [
        |p, _| client_kx(&p.element, &p.scalar),
        |p, ours| client_kx(&ours[1..66], &p.scalar),
        |p, ours| client_kx(&p.element, &ours[67..]),
    ];
    for edit in edits {
        assert_refused(
            tamper_client_kx(edit),
            invalid_commit(),
            AlertDescription::IllegalParameter,
        );
    }
}

#[test]
fn server_refuses_invalid_client_commits() {
    let edits: [ClientKxEdit; 4] = [
        |_, ours| client_kx(&ours[1..66], &[1]),
        |_, ours| client_kx(&ours[1..66], &unhex(Q256)),
        |_, ours| {
            let mut element = ours[1..66].to_vec();
            element[64] ^= 1;
            client_kx(&element, &ours[67..])
        },
        |_, ours| client_kx(&[4; 65], &ours[67..]),
    ];
    for edit in edits {
        assert_refused(
            tamper_client_kx(edit),
            invalid_commit(),
            AlertDescription::IllegalParameter,
        );
    }
    for body in [vec![], vec![0, 0], vec![1, 4]] {
        let (res, sent) = tamper_client_kx(|_, _| body.clone());
        assert!(matches!(res, Err(Error::InvalidMessage(_))), "{res:?}");
        assert_eq!(
            fatal_alert(&sent),
            Some(u8::from(AlertDescription::DecodeError))
        );
    }
}

#[test]
fn server_refuses_both_name_extensions() {
    let (mut c, mut s) = pair(pwd_config());
    let mut hello = take_flight(&mut c);
    add_hello_extension(&mut hello, true, 29, &[3, b'b', b'o', b'b']);
    give(&mut s, &hello);
    assert_eq!(
        s.process_new_packets().map(|_| ()),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::InvalidPwdNameExtensions
        ))
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut s)),
        Some(u8::from(AlertDescription::IllegalParameter))
    );
}

#[test]
fn server_refuses_a_malformed_name() {
    let (mut c, mut s) = pair(pwd_config());
    let hello = take_flight(&mut c);
    let exts = hello_extensions(&hello, true);
    let (_, clear) = exts.iter().find(|(t, _)| *t == 30).unwrap();
    assert_eq!(clear, &[4, b'f', b'r', b'e', b'd']);
    // Rewrite the body in place: a length past the end.
    let at = hello
        .windows(clear.len())
        .position(|w| w == &clear[..])
        .unwrap();
    let mut hello = hello;
    hello[at] = 9;
    give(&mut s, &hello);
    assert!(s.process_new_packets().is_err());
    assert_eq!(
        fatal_alert(&take_flight(&mut s)),
        Some(u8::from(AlertDescription::DecodeError))
    );
}

#[test]
fn unknown_users_look_like_known_ones() {
    let flight = |user: &str| {
        let (mut c, mut s) = connect(
            client(
                &pwd_suites(),
                &[Curve::P256],
                Some(credentials(user, PASSWORD)),
            ),
            server(&pwd_suites(), Some(pwd_config()), None),
        );
        let (messages, params) = server_flight(&mut c, &mut s);
        (messages[0].len(), params)
    };
    let (hello_len, known) = flight(USER);
    let (mallory_len, mallory) = flight("mallory");
    let (_, mallory_again) = flight("mallory");
    let (_, trudy) = flight("trudy");
    assert_eq!(hello_len, mallory_len);
    assert_eq!(known.salt.len(), mallory.salt.len());
    assert_eq!(known.group, mallory.group);
    assert_eq!(mallory.salt, mallory_again.salt);
    assert_ne!(mallory.salt, trudy.salt);
    assert_ne!(mallory.element, mallory_again.element);
}

#[test]
fn client_refuses_pwd_it_did_not_offer() {
    // A server's TLS-PWD ServerHello, given to a client without
    // credentials (whose provider has the suites but did not offer them).
    let (mut a, mut s) = pair(pwd_config());
    give(&mut s, &take_flight(&mut a));
    s.process_new_packets().unwrap();
    let server_flight = take_flight(&mut s);

    let mut suites = ecdhe_suites();
    suites.extend(pwd_suites());
    let mut b = ClientConnection::new(
        Arc::new(client(&suites, &[Curve::P256], None)),
        server_name(),
    )
    .unwrap();
    let hello = take_flight(&mut b);
    assert!(
        client_hello_cipher_suites(&hello)
            .iter()
            .all(|s| !(0xc0b0..=0xc0b3).contains(s))
    );
    give(&mut b, &server_flight);
    assert_eq!(
        b.process_new_packets().map(|_| ()),
        Err(Error::PeerMisbehaved(
            PeerMisbehaved::SelectedUnofferedCipherSuite
        ))
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut b)),
        Some(u8::from(AlertDescription::IllegalParameter))
    );
}

#[test]
fn server_without_a_shared_curve_does_not_select_pwd() {
    let config = pwd_config().with_curves(&[Curve::P521]).unwrap();
    let (mut c, mut s) = pair(config);
    let (client_res, server_res) = do_handshake_until_error(&mut c, &mut s);
    assert!(server_res.is_err());
    // Without a certificate either, a named server's alert is
    // unrecognized_name (RFC 6066 §3).
    assert_eq!(
        client_res,
        Err(Error::AlertReceived(AlertDescription::UnrecognisedName))
    );
}

#[test]
fn server_selects_pwd_past_tls13_only_signature_schemes() {
    // A TLS 1.2 handshake drops the TLS 1.3-only schemes (here ML-DSA-65)
    // and a TLS-PWD suite signs nothing, so an empty remainder does not
    // refuse it.
    let (mut c, mut s) = pair(pwd_config());
    let mut hello = take_flight(&mut c);
    assert!(remove_hello_extension(&mut hello, true, 0x000d));
    add_hello_extension(&mut hello, true, 0x000d, &[0x00, 0x02, 0x09, 0x05]);
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    let (messages, _) = split(&take_flight(&mut s));
    let types: Vec<u8> = messages.iter().map(|m| m[0]).collect();
    assert_eq!(types, [2, 12, 14]);
}

/// Supplemental data (RFC 4680) needs the server's Certificate as the
/// point where the client checks the server's SupplementalData. A TLS-PWD
/// server sends none, so neither side negotiates it, and a client refuses
/// an answer that comes with a TLS-PWD suite.
#[test]
fn supplemental_data_never_with_pwd() {
    use crate::common::hello_wire::hello_extension_types;
    use browntls_core::supplemental::{AuthorizationData, AuthzConfig, AuthzDataFormat};
    let saml = AuthorizationData::saml_assertion(b"<Assertion/>").unwrap();
    let ac = AuthorizationData::x509_attr_cert(&[0x30, 0x00]).unwrap();
    let configs = || {
        let mut client_config = client(
            &pwd_suites(),
            &[Curve::P256],
            Some(credentials(USER, PASSWORD)),
        );
        client_config.authz =
            AuthzConfig::new(vec![saml.clone()], &[AuthzDataFormat::X509AttrCert]).unwrap();
        let mut server_config = server(&pwd_suites(), Some(pwd_config()), Some(chain()));
        server_config.authz =
            AuthzConfig::new(vec![ac.clone()], &[AuthzDataFormat::SamlAssertion]).unwrap();
        (client_config, server_config)
    };
    for typ in [6, 7, 8] {
        let (client_config, server_config) = configs();
        let (mut c, mut s) = connect(client_config, server_config);
        give(&mut s, &take_flight(&mut c));
        s.process_new_packets().unwrap();
        let mut flight = take_flight(&mut s);
        add_hello_extension(&mut flight, false, typ, &[1, 1]);
        give(&mut c, &flight);
        assert_eq!(
            c.process_new_packets().unwrap_err(),
            Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedServerHelloExtension)
        );
        assert_eq!(
            fatal_alert(&take_flight(&mut c)),
            Some(u8::from(AlertDescription::UnsupportedExtension))
        );
    }
    let (client_config, server_config) = configs();
    let (mut c, mut s) = connect(client_config, server_config);
    let offered = take_flight(&mut c);
    let types = hello_extension_types(&offered, true);
    assert!(types.contains(&7) && types.contains(&8));
    give(&mut s, &offered);
    s.process_new_packets().unwrap();
    let flight = take_flight(&mut s);
    assert!(
        !hello_extension_types(&flight, false)
            .iter()
            .any(|t| [7, 8].contains(t))
    );
    // ServerHello, ServerKeyExchange, ServerHelloDone: no SupplementalData.
    let (messages, _) = split(&flight);
    assert_eq!(
        messages.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 12, 14]
    );
    give(&mut c, &flight);
    do_handshake(&mut c, &mut s).unwrap();
    assert_eq!(s.pwd_username(), Some(USER));
    assert!(c.peer_authorization_data().is_empty());
    assert!(s.peer_authorization_data().is_empty());
}
