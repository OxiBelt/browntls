//! `browntls-core`: SRP authentication for TLS 1.2 (RFC 5054, `srp`).
//!
//! The input is a program of up to [`MAX_OPS`] operations:
//!
//! - Credentials and verifiers: fuzzed user names, passwords and salts
//!   through `SrpCredentials`, `SrpVerifier` (`new`, `from_parts`,
//!   `generate`, accessors), `SimulatedUsers` and `SrpServerConfig`;
//!   whatever is accepted obeys the documented limits.
//! - Handshakes between a plain SRP client and a `with_srp_only` server
//!   (known or unknown user, right or wrong password, unknown users
//!   simulated or refused), with one fuzzed edit (a byte flipped, the
//!   flight cut short, fuzzed bytes appended) to one of the first three
//!   flights. Neither side may panic; a completed handshake must have
//!   authenticated the right user with the right password, and
//!   `srp_username` is `None` until then.
//! - The same handshake through the unbuffered API.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::CryptoProvider;
use browntls_core::server::UnbufferedServerConnection;
use browntls_core::srp::{
    Group, SimulatedUsers, SrpCredentials, SrpServerConfig, SrpVerifier, SrpVerifierStore,
    UnknownUsers,
};
use browntls_core::unbuffered::{ConnectionState, UnbufferedConnectionCommon};
use browntls_core::{
    ClientConfig, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection, SideData,
    version,
};

use crate::input::{Input, put_short_field};

/// Operations per input.
const MAX_OPS: usize = 4;

const OP_CREDENTIALS: u8 = 0;
const OP_HANDSHAKE: u8 = 1;
const OP_UNBUFFERED: u8 = 2;
const OPS: usize = 3;

const USER: &str = "alice";
const PASSWORD: &str = "password123";

#[derive(Debug)]
struct Store(HashMap<String, SrpVerifier>);

impl SrpVerifierStore for Store {
    fn lookup(&self, username: &str) -> Option<SrpVerifier> {
        self.0.get(username).cloned()
    }
}

fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(CryptoProvider {
                cipher_suites: browntls_core::crypto::native::cipher_suite::ALL_SRP_CIPHER_SUITES
                    .iter()
                    .copied()
                    .filter(|s| !format!("{:?}", s.suite()).contains("_RSA_"))
                    .collect(),
                ..browntls_core::crypto::native::default_provider()
            })
        })
        .clone()
}

/// `alice`'s verifier, computed once.
fn store() -> Arc<Store> {
    static STORE: OnceLock<Arc<Store>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let verifier =
                SrpVerifier::new(Group::Srp2048, USER, PASSWORD, b"fixed salt").expect("verifier");
            Arc::new(Store(HashMap::from([(USER.to_string(), verifier)])))
        })
        .clone()
}

fn credentials(input: &mut Input<'_>) {
    let username = String::from_utf8_lossy(input.short_field()).into_owned();
    let password = String::from_utf8_lossy(input.short_field()).into_owned();
    let salt = input.short_field().to_vec();
    match SrpCredentials::new(&username, &password) {
        Ok(creds) => {
            let len = creds.username().len();
            assert!((1..=browntls_core::srp::MAX_USERNAME_LEN).contains(&len));
        }
        Err(_) => {
            assert!(SrpVerifier::new(Group::Srp2048, &username, &password, b"s").is_err());
        }
    }
    if input.bool() {
        match SrpVerifier::new(Group::Srp2048, &username, &password, &salt) {
            Ok(v) => {
                assert_eq!(v.group(), Group::Srp2048);
                assert_eq!(v.salt(), &salt[..]);
                assert_eq!(v.verifier().len(), 256);
                let again =
                    SrpVerifier::from_parts(v.group(), v.salt().to_vec(), v.verifier().to_vec())
                        .expect("a computed verifier");
                assert_eq!(again.verifier(), v.verifier());
            }
            Err(_) => {
                assert!(salt.is_empty() || SrpCredentials::new(&username, &password).is_err())
            }
        }
    }
    let raw = input.field().to_vec();
    let res = SrpVerifier::from_parts(Group::Srp2048, salt.clone(), raw.clone());
    assert_eq!(
        res.is_ok(),
        (1..=255).contains(&salt.len()) && (1..=256).contains(&raw.len())
    );
    let salt_len = usize::from(input.byte());
    let seed = input.array::<32>();
    let simulated = SimulatedUsers::new(seed, Group::Srp3072, salt_len);
    assert_eq!(simulated.is_ok(), salt_len != 0);
    if input.bool() {
        let v = SrpVerifier::generate(Group::Srp2048, USER, PASSWORD).expect("OS randomness");
        assert_eq!(v.salt().len(), browntls_core::srp::DEFAULT_SALT_LEN);
    }
    if let Ok(simulated) = simulated {
        let config = SrpServerConfig::new(store())
            .expect("OS randomness")
            .with_unknown_users(UnknownUsers::Simulate(simulated));
        let _ = format!("{config:?}");
    }
}

/// The handshake's configurations: which user, whether the password is
/// right, and the unknown-user policy.
struct Setup {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    genuine: bool,
}

impl Setup {
    fn new(input: &mut Input<'_>) -> Self {
        let known = input.bool();
        let right = input.bool();
        let simulate = input.bool();
        let user = if known { USER } else { "mallory" };
        let password = if right { PASSWORD } else { "wrong" };
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        client.srp = Some(SrpCredentials::new(user, password).expect("credentials"));
        let policy = if simulate {
            UnknownUsers::Simulate(
                SimulatedUsers::new([3; 32], Group::Srp2048, 10).expect("salt length"),
            )
        } else {
            UnknownUsers::Reject
        };
        let srp = SrpServerConfig::new(store())
            .expect("OS randomness")
            .with_unknown_users(policy);
        let server = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2")
            .with_no_client_auth()
            .with_srp_only(srp);
        Self {
            client: Arc::new(client),
            server: Arc::new(server),
            genuine: known && right,
        }
    }
}

/// One fuzzed edit of a flight.
fn edit(input: &mut Input<'_>, flight: &mut Vec<u8>) {
    match input.choose(3) {
        0 if !flight.is_empty() => {
            let at = usize::from(input.u16()) % flight.len();
            flight[at] ^= input.byte() | 1;
        }
        1 => {
            let keep = usize::from(input.u16()) % (flight.len() + 1);
            flight.truncate(keep);
        }
        _ => flight.extend_from_slice(input.short_field()),
    }
}

fn take<D: SideData>(conn: &mut browntls_core::ConnectionCommon<D>) -> Vec<u8> {
    let mut buf = Vec::new();
    while conn.wants_write() {
        if conn.write_tls(&mut buf).is_err() {
            break;
        }
    }
    buf
}

fn give<D: SideData>(conn: &mut browntls_core::ConnectionCommon<D>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        match conn.read_tls(&mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// Returns whether the handshake completed.
fn handshake(input: &mut Input<'_>) -> bool {
    let setup = Setup::new(input);
    let target = input.choose(4);
    let mut client =
        ClientConnection::new(setup.client.clone(), "localhost".try_into().expect("name"))
            .expect("client");
    let mut server = ServerConnection::new(setup.server.clone()).expect("server");
    let mut failed = false;
    for flight in 0..8 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        assert!(server.srp_username().is_none() || !server.is_handshaking());
        let to_server = flight % 2 == 0;
        let mut bytes = if to_server {
            take(&mut client)
        } else {
            take(&mut server)
        };
        if flight == target {
            edit(input, &mut bytes);
        }
        let res = if to_server {
            give(&mut server, &bytes);
            server.process_new_packets().map(|_| ())
        } else {
            give(&mut client, &bytes);
            client.process_new_packets().map(|_| ())
        };
        if res.is_err() {
            failed = true;
            break;
        }
    }
    let completed = !failed && !client.is_handshaking() && !server.is_handshaking();
    if completed {
        assert!(setup.genuine, "a handshake completed without the password");
        assert_eq!(server.srp_username(), Some(USER));
    }
    completed
}

/// Runs `conn` until it needs input; returns whether the handshake is
/// done, or the error.
fn run_unbuffered<D: SideData>(
    conn: &mut UnbufferedConnectionCommon<D>,
    incoming: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<bool, Error> {
    for _ in 0..32 {
        let status = conn.process_tls_records(incoming);
        let discard = status.discard;
        let done = match status.state? {
            ConnectionState::EncodeTlsData(mut e) => {
                let mut buf = vec![0u8; 1 << 16];
                if let Ok(n) = e.encode(&mut buf) {
                    out.extend_from_slice(&buf[..n]);
                }
                None
            }
            ConnectionState::TransmitTlsData(t) => {
                t.done();
                None
            }
            ConnectionState::WriteTraffic(_) => Some(true),
            ConnectionState::ReadTraffic(_) => None,
            _ => Some(false),
        };
        incoming.drain(..discard);
        if let Some(done) = done {
            return Ok(done);
        }
    }
    Ok(false)
}

/// Returns whether the handshake completed.
fn unbuffered(input: &mut Input<'_>) -> bool {
    let setup = Setup::new(input);
    let target = input.choose(4);
    let mut client = UnbufferedClientConnection::new(
        setup.client.clone(),
        "localhost".try_into().expect("name"),
    )
    .expect("client");
    let mut server = UnbufferedServerConnection::new(setup.server.clone()).expect("server");
    let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
    let mut done = (false, false);
    for flight in 0..8 {
        let mut sent = Vec::new();
        match run_unbuffered(&mut client, &mut to_client, &mut sent) {
            Ok(d) => done.0 = d,
            Err(_) => return false,
        }
        if flight == target {
            edit(input, &mut sent);
        }
        to_server.extend(sent);
        let mut sent = Vec::new();
        match run_unbuffered(&mut server, &mut to_server, &mut sent) {
            Ok(d) => done.1 = d,
            Err(_) => return false,
        }
        if !done.1 {
            assert!(server.srp_username().is_none());
        }
        to_client.extend(sent);
        if done == (true, true) {
            break;
        }
    }
    if done == (true, true) {
        assert!(setup.genuine, "a handshake completed without the password");
        assert_eq!(server.srp_username(), Some(USER));
    }
    done == (true, true)
}

/// The `tls_srp` fuzz target.
pub fn run(data: &[u8]) {
    crate::init();
    let mut input = Input::new(data);
    for _ in 0..MAX_OPS {
        if input.is_empty() {
            break;
        }
        match u8::try_from(input.choose(OPS)).unwrap_or(0) {
            OP_CREDENTIALS => credentials(&mut input),
            OP_HANDSHAKE => {
                handshake(&mut input);
            }
            _ => {
                unbuffered(&mut input);
            }
        }
    }
}

/// Starting inputs for `tls_srp`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (user, password, salt) in [
        (&b"alice"[..], &b"password123"[..], &b"salt"[..]),
        (b"", b"pw", b"s"),
        (b"al\xc2\xa0ice", b"pass\xc2\xadword", b""),
        (b"bell\x07", b"x", b"s"),
    ] {
        let mut s = vec![OP_CREDENTIALS];
        put_short_field(&mut s, user);
        put_short_field(&mut s, password);
        put_short_field(&mut s, salt);
        s.extend_from_slice(&[1, 0, 2, 0xab, 0xcd, 16]);
        s.extend_from_slice(&[7; 32]);
        s.push(0);
        seeds.push(s);
    }
    for op in [OP_HANDSHAKE, OP_UNBUFFERED] {
        // Every combination of user, password and policy, unedited (an
        // edit past the last flight).
        for flags in 0..8u8 {
            seeds.push(vec![op, flags & 1, flags >> 1 & 1, flags >> 2 & 1, 3, 2, 0]);
        }
        // An edit of each of the first three flights: a flip, a cut, more.
        for target in 0..3u8 {
            seeds.push(vec![op, 1, 1, 1, target, 0, 0, 40, 0x55]);
            seeds.push(vec![op, 1, 1, 1, target, 1, 0, 60]);
            seeds.push(vec![op, 1, 1, 1, target, 2, 3, 22, 3, 3]);
        }
    }
    seeds
}

#[cfg(test)]
mod tests {
    use crate::input::Input;

    #[test]
    fn genuine_peers_complete_and_others_do_not() {
        for flags in 0..8u8 {
            let args = [flags & 1, flags >> 1 & 1, flags >> 2 & 1, 3, 2, 0];
            let genuine = flags & 3 == 3;
            assert_eq!(super::handshake(&mut Input::new(&args)), genuine);
            assert_eq!(super::unbuffered(&mut Input::new(&args)), genuine);
        }
    }

    #[test]
    fn seeds_run() {
        for seed in super::seeds() {
            super::run(&seed);
        }
    }
}
