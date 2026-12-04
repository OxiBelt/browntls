//! Hostile SRP values on the wire. The plain SRP ServerKeyExchange is
//! unsigned and the ClientKeyExchange unprotected, so a test rewrites them
//! between the peers; under SRP_RSA the signature catches a rewrite.

use browntls_core::srp::Group;
use browntls_core::{AlertDescription, Error, PeerIncompatible, PeerMisbehaved, ServerConnection};

use super::*;
use crate::common::hello_wire::{
    client_hello_cipher_suites, fatal_alert, give, hello_extension_types, remove_hello_extension,
    take_flight,
};

/// RFC 5054 Appendix A.1: the 1024-bit prime, which browntls refuses.
const PRIME_1024: &str = concat!(
    "EEAF0AB9ADB38DD69C33F80AFA8FC5E860726187",
    "75FF3C0B9EA2314C9C256576D674DF7496EA81D3",
    "383B4813D692C6E0E0D5D8E250B98BE48E495C1D",
    "6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D49",
    "82559B297BCF1885C529F566660E57EC68EDBC3C",
    "05726CC02FD4CBF4976EAA9AFD5138FE8376435B",
    "9FC61D2FC0EB06E3",
);

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The handshake messages of the plaintext handshake records at the start
/// of `flight` (headers included), and the rest of the flight.
pub(crate) fn split(flight: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut payload = Vec::new();
    let mut at = 0;
    while at < flight.len() && flight[at] == 22 {
        let len = usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
        payload.extend_from_slice(&flight[at + 5..at + 5 + len]);
        at += 5 + len;
        // An encrypted Finished follows a ChangeCipherSpec: stop there.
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
pub(crate) fn join(messages: &[Vec<u8>], rest: &[u8]) -> Vec<u8> {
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
pub(crate) fn message(typ: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = vec![typ];
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

fn u16_vec(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// `ServerSRPParams` (RFC 5054 §2.8.2): `N`, `g`, `s` and `B`, then the
/// signature of an SRP_RSA ServerKeyExchange (empty for plain SRP).
struct Params {
    n: Vec<u8>,
    g: Vec<u8>,
    s: Vec<u8>,
    b: Vec<u8>,
    signed: Vec<u8>,
}

impl Params {
    fn read(body: &[u8]) -> Self {
        let mut at = 0;
        let mut take = |len_bytes: usize| {
            let len = match len_bytes {
                1 => usize::from(body[at]),
                _ => usize::from(u16::from_be_bytes([body[at], body[at + 1]])),
            };
            let value = body[at + len_bytes..at + len_bytes + len].to_vec();
            at += len_bytes + len;
            value
        };
        let (n, g, s, b) = (take(2), take(2), take(1), take(2));
        let signed = body[at..].to_vec();
        Self { n, g, s, b, signed }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        u16_vec(&mut out, &self.n);
        u16_vec(&mut out, &self.g);
        out.push(self.s.len() as u8);
        out.extend_from_slice(&self.s);
        u16_vec(&mut out, &self.b);
        out.extend_from_slice(&self.signed);
        out
    }
}

/// A plain SRP client and server for `alice`, `user` and `password` on the
/// client side.
fn pair(user: &str, password: &str) -> (ClientConnection, ServerConnection) {
    let chain = server_chain(KeyType::EcdsaP256);
    connect(
        client(&chain, &plain_suites(), Some((user, password))),
        server(&plain_suites(), Some(srp_config(Group::Srp2048)), None),
    )
}

/// Runs the server's first flight through `edit` (on the ServerKeyExchange
/// params) into the client; returns the client's result and what it sent.
fn tamper_server_kx(edit: impl FnOnce(&mut Params)) -> (Result<(), Error>, Vec<u8>) {
    tamper_flight(pair(USER, PASSWORD), edit)
}

/// [`tamper_server_kx`] for any client and server.
fn tamper_flight(
    (mut c, mut s): (ClientConnection, ServerConnection),
    edit: impl FnOnce(&mut Params),
) -> (Result<(), Error>, Vec<u8>) {
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    let (mut messages, rest) = split(&take_flight(&mut s));
    let kx = messages.iter().position(|m| m[0] == 12).unwrap();
    let mut params = Params::read(&messages[kx][4..]);
    edit(&mut params);
    messages[kx] = message(12, &params.encode());
    give(&mut c, &join(&messages, &rest));
    let res = c.process_new_packets().map(|_| ());
    (res, take_flight(&mut c))
}

#[test]
fn client_refuses_groups_outside_appendix_a() {
    let small = unhex(PRIME_1024);
    for edit in [
        // The 1024-bit group of RFC 5054 Appendix A.1.
        Box::new(|p: &mut Params| p.n = small.clone()) as Box<dyn FnOnce(&mut Params)>,
        // The 2048-bit prime with another generator.
        Box::new(|p: &mut Params| p.g = vec![5]),
        // A prime one bit off.
        Box::new(|p: &mut Params| *p.n.last_mut().unwrap() ^= 2),
    ] {
        let (res, sent) = tamper_server_kx(edit);
        assert_eq!(
            res,
            Err(Error::PeerIncompatible(
                PeerIncompatible::SrpGroupNotAccepted
            ))
        );
        assert_eq!(
            fatal_alert(&sent),
            Some(u8::from(AlertDescription::InsufficientSecurity))
        );
    }

    // Leading zeros on N and g are tolerated (the value is what counts).
    let (res, _) = tamper_server_kx(|p| {
        p.n.insert(0, 0);
        p.g.insert(0, 0);
    });
    assert_eq!(res, Ok(()));
}

#[test]
fn client_refuses_b_outside_the_group() {
    // RFC 5054 §2.5.3: B % N = 0 aborts with illegal_parameter, and so
    // does a B of N or more.
    let n = Params::read_n(Group::Srp2048);
    let [plus_one, all_ones] = above_n(&n);
    for b in [vec![0], vec![0; 256], n.clone(), plus_one, all_ones] {
        let (res, sent) = tamper_server_kx(|p| p.b = b.clone());
        assert_eq!(
            res,
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidSrpPublicValue))
        );
        assert_eq!(
            fatal_alert(&sent),
            Some(u8::from(AlertDescription::IllegalParameter))
        );
    }
    // B longer than N (2N, say) is refused too.
    let (res, sent) = tamper_server_kx(|p| p.b = [&[1][..], &n].concat());
    assert!(res.is_err());
    assert!(fatal_alert(&sent).is_some());
}

impl Params {
    /// The prime `N` of `group`, as a server sends it.
    fn read_n(group: Group) -> Vec<u8> {
        Self::of(group).n
    }

    /// The parameters a plain SRP server of `group` sends.
    fn of(group: Group) -> Self {
        let chain = server_chain(KeyType::EcdsaP256);
        let pair = connect(
            client(&chain, &plain_suites(), Some((USER, PASSWORD))),
            server(&plain_suites(), Some(srp_config(group)), None),
        );
        let mut params = None;
        let _ = tamper_flight(pair, |p| {
            params = Some(Self {
                n: p.n.clone(),
                g: p.g.clone(),
                s: p.s.clone(),
                b: p.b.clone(),
                signed: p.signed.clone(),
            });
        });
        params.unwrap()
    }
}

/// `N + 1` and `2^bits - 1`: values of `N`'s length that are not below it.
fn above_n(n: &[u8]) -> [Vec<u8>; 2] {
    let mut plus_one = n.to_vec();
    *plus_one.last_mut().unwrap() += 1;
    [plus_one, vec![0xff; n.len()]]
}

#[test]
fn srp_rsa_signature_covers_the_params() {
    // RFC 5054 §2.8: under SRP_RSA the ServerKeyExchange is signed, so a
    // rewritten salt, B or N (another accepted group here) fails the
    // signature with decrypt_error before the client sends A.
    let chain = server_chain(KeyType::Rsa2048);
    let other = Params::of(Group::Srp3072);
    type Edit = Box<dyn FnOnce(&mut Params)>;
    let edits: [Edit; 3] = [
        Box::new(|p: &mut Params| p.s[0] ^= 1),
        Box::new(|p: &mut Params| *p.b.last_mut().unwrap() ^= 1),
        Box::new(move |p: &mut Params| (p.n, p.g) = (other.n, other.g)),
    ];
    for edit in edits {
        let pair = connect(
            client(&chain, &rsa_suites(), Some((USER, PASSWORD))),
            server(
                &rsa_suites(),
                Some(srp_config(Group::Srp2048)),
                Some(&chain),
            ),
        );
        let (res, sent) = tamper_flight(pair, |p| {
            assert!(!p.signed.is_empty());
            edit(p);
        });
        assert!(res.is_err());
        assert_eq!(
            fatal_alert(&sent),
            Some(u8::from(AlertDescription::DecryptError))
        );
        // Only the alert went out: no ClientKeyExchange.
        assert_eq!(sent.len(), 7, "{sent:?}");
    }
    // Untouched, the same flight completes.
    let pair = connect(
        client(&chain, &rsa_suites(), Some((USER, PASSWORD))),
        server(
            &rsa_suites(),
            Some(srp_config(Group::Srp2048)),
            Some(&chain),
        ),
    );
    assert_eq!(tamper_flight(pair, |_| {}).0, Ok(()));
}

#[test]
fn client_refuses_empty_or_truncated_params() {
    let (res, sent) = tamper_server_kx(|p| p.s.clear());
    assert!(res.is_err());
    assert_eq!(
        fatal_alert(&sent),
        Some(u8::from(AlertDescription::DecodeError))
    );
}

/// Runs a handshake up to the client's second flight, rewrites `A` in its
/// ClientKeyExchange and gives it to the server.
fn tamper_client_kx(a: &[u8]) -> (Result<(), Error>, Vec<u8>) {
    let (mut c, mut s) = pair(USER, PASSWORD);
    give(&mut s, &take_flight(&mut c));
    s.process_new_packets().unwrap();
    give(&mut c, &take_flight(&mut s));
    c.process_new_packets().unwrap();
    let (mut messages, rest) = split(&take_flight(&mut c));
    assert_eq!(messages[0][0], 16, "ClientKeyExchange");
    let mut body = Vec::new();
    u16_vec(&mut body, a);
    messages[0] = message(16, &body);
    give(&mut s, &join(&messages, &rest));
    let res = s.process_new_packets().map(|_| ());
    (res, take_flight(&mut s))
}

#[test]
fn server_refuses_a_outside_the_group() {
    let n = Params::read_n(Group::Srp2048);
    let [plus_one, all_ones] = above_n(&n);
    for a in [vec![0], vec![0; 256], n, plus_one, all_ones] {
        let (res, sent) = tamper_client_kx(&a);
        assert_eq!(
            res,
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidSrpPublicValue))
        );
        assert_eq!(
            fatal_alert(&sent),
            Some(u8::from(AlertDescription::IllegalParameter))
        );
    }
    // A longer than N is malformed.
    let (res, sent) = tamper_client_kx(&[1; 257]);
    assert!(res.is_err());
    assert!(fatal_alert(&sent).is_some());
}

#[test]
fn server_requires_the_srp_extension() {
    // RFC 5054 §2.5.1.2: a client offering only SRP suites without the
    // extension is refused with unknown_psk_identity.
    let (mut c, mut s) = pair(USER, PASSWORD);
    let mut hello = take_flight(&mut c);
    assert!(remove_hello_extension(&mut hello, true, 0x000c));
    give(&mut s, &hello);
    assert_eq!(
        s.process_new_packets().map(|_| ()),
        Err(Error::PeerIncompatible(
            PeerIncompatible::SrpExtensionRequired
        ))
    );
    assert_eq!(
        fatal_alert(&take_flight(&mut s)),
        Some(u8::from(AlertDescription::UnknownPSKIdentity))
    );
}

#[test]
fn server_accepts_a_client_without_supported_groups() {
    // SRP needs no elliptic curve group; a client offering only SRP may
    // omit supported_groups (RFC 8422 §4).
    let (mut c, mut s) = pair(USER, PASSWORD);
    let mut hello = take_flight(&mut c);
    assert!(remove_hello_extension(&mut hello, true, 0x000a));
    remove_hello_extension(&mut hello, true, 0x000b);
    give(&mut s, &hello);
    s.process_new_packets().unwrap();
    let (messages, _) = split(&take_flight(&mut s));
    let types: Vec<u8> = messages.iter().map(|m| m[0]).collect();
    assert_eq!(types, [2, 12, 14]);
}

#[test]
fn unknown_users_look_like_known_ones() {
    // The first flights for a known and for an unknown user are the same
    // messages with the same N, g and salt length; an unknown user's salt
    // is the same on every connection and differs between names.
    let flight = |user: &str| {
        let (mut c, mut s) = pair(user, PASSWORD);
        let hello = take_flight(&mut c);
        assert!(hello_extension_types(&hello, true).contains(&0x000c));
        give(&mut s, &hello);
        s.process_new_packets().unwrap();
        let (messages, rest) = split(&take_flight(&mut s));
        assert!(rest.is_empty());
        let types: Vec<u8> = messages.iter().map(|m| m[0]).collect();
        assert_eq!(types, [2, 12, 14]);
        (messages[0].len(), Params::read(&messages[1][4..]))
    };
    let (hello_len, known) = flight(USER);
    let (mallory_len, mallory) = flight("mallory");
    let (_, mallory_again) = flight("mallory");
    let (_, trudy) = flight("trudy");
    assert_eq!(hello_len, mallory_len);
    assert_eq!(known.n, mallory.n);
    assert_eq!(known.g, mallory.g);
    assert_eq!(known.s.len(), mallory.s.len());
    assert_eq!(mallory.s, mallory_again.s);
    assert_ne!(mallory.s, trudy.s);
    assert_ne!(mallory.b, mallory_again.b);
    // B is a full-length element up to its stripped leading zeros.
    assert!(mallory.b.len() > 240 && mallory.b.len() <= 256);
}

#[test]
fn client_refuses_srp_it_did_not_offer() {
    // A server's SRP ServerHello, given to a client without credentials
    // (whose provider has the SRP suites but did not offer them).
    let chain = server_chain(KeyType::EcdsaP256);
    let (mut a, mut s) = pair(USER, PASSWORD);
    give(&mut s, &take_flight(&mut a));
    s.process_new_packets().unwrap();
    let server_flight = take_flight(&mut s);

    let mut suites = ecdhe_suites();
    suites.extend(plain_suites());
    let mut b =
        ClientConnection::new(Arc::new(client(&chain, &suites, None)), server_name()).unwrap();
    let hello = take_flight(&mut b);
    assert!(
        client_hello_cipher_suites(&hello)
            .iter()
            .all(|s| !(0xc01a..=0xc022).contains(s))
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
