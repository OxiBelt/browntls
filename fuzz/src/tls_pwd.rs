//! `browntls-core`: TLS-PWD for TLS 1.2 (RFC 8492, `pwd`).
//!
//! The input is a program of up to [`MAX_OPS`] operations:
//!
//! - Credentials and records: fuzzed user names, passwords and salts
//!   through `PwdCredentials` (with and without username protection),
//!   `PwdRecord` (`new`, `from_parts`, `generate`, accessors),
//!   `SimulatedUsers` and `PwdServerConfig` (curves, protection key);
//!   whatever is accepted obeys the documented limits.
//! - Handshakes between a TLS-PWD client and a `with_pwd_only` server
//!   (known or unknown user, right or wrong password, unknown users
//!   simulated or refused, the name in the clear or protected, a fuzzed
//!   suite and curve), with one fuzzed edit (a byte flipped, the flight
//!   cut short, fuzzed bytes appended) to one of the first three flights.
//!   Neither side may panic; a completed handshake must have authenticated
//!   the right user with the right password, and `pwd_username` is `None`
//!   until then.
//! - The same handshake through the unbuffered API.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use browntls_core::client::UnbufferedClientConnection;
use browntls_core::crypto::CryptoProvider;
use browntls_core::crypto::native::cipher_suite::ALL_PWD_CIPHER_SUITES;
use browntls_core::crypto::native::kx_group;
use browntls_core::pwd::{
    Curve, ProtectionKey, PwdCredentials, PwdRecord, PwdServerConfig, PwdStore, SimulatedUsers,
    UnknownUsers,
};
use browntls_core::server::UnbufferedServerConnection;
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

const USER: &str = "fred";
const PASSWORD: &str = "barney";
const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

#[derive(Debug)]
struct Store(HashMap<String, PwdRecord>);

impl PwdStore for Store {
    fn lookup(&self, username: &str) -> Option<PwdRecord> {
        self.0.get(username).cloned()
    }
}

/// The TLS-PWD suite `suite` (or all of them) with the three curves.
fn provider(suite: Option<usize>) -> Arc<CryptoProvider> {
    static PROVIDERS: OnceLock<Vec<Arc<CryptoProvider>>> = OnceLock::new();
    let providers = PROVIDERS.get_or_init(|| {
        let with = |suites: Vec<_>| {
            Arc::new(CryptoProvider {
                cipher_suites: suites,
                kx_groups: vec![
                    kx_group::X25519,
                    kx_group::SECP256R1,
                    kx_group::SECP384R1,
                    kx_group::SECP521R1,
                ],
                ..browntls_core::crypto::native::default_provider()
            })
        };
        let mut all = vec![with(ALL_PWD_CIPHER_SUITES.to_vec())];
        all.extend(ALL_PWD_CIPHER_SUITES.iter().map(|s| with(vec![*s])));
        all
    });
    providers[suite.map_or(0, |s| 1 + s % ALL_PWD_CIPHER_SUITES.len())].clone()
}

/// `fred`'s record, computed once.
fn store() -> Arc<Store> {
    static STORE: OnceLock<Arc<Store>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let record = PwdRecord::new(USER, PASSWORD, b"fixed salt").expect("record");
            Arc::new(Store(HashMap::from([(USER.to_string(), record)])))
        })
        .clone()
}

fn protection_key() -> ProtectionKey {
    ProtectionKey::from_secret_bytes(Curve::P256, &[0x42; 32]).expect("key")
}

fn credentials(input: &mut Input<'_>) {
    let username = String::from_utf8_lossy(input.short_field()).into_owned();
    let password = String::from_utf8_lossy(input.short_field()).into_owned();
    let salt = input.short_field().to_vec();
    match PwdCredentials::new(&username, &password) {
        Ok(creds) => {
            let len = creds.username().len();
            assert!((1..=browntls_core::pwd::MAX_USERNAME_LEN).contains(&len));
            assert!(!creds.protects_username());
            let curve = *input.pick(&CURVES);
            let key = match input.bool() {
                true => protection_key().public_key().to_vec(),
                false => input.field().to_vec(),
            };
            match creds.with_username_protection(curve, &key) {
                Ok(protected) => {
                    assert!(protected.protects_username());
                    assert!(len <= browntls_core::pwd::max_protected_username_len(curve));
                    assert_ne!(curve, Curve::P384);
                }
                Err(_) => assert!(
                    curve == Curve::P384
                        || key.len() != curve.element_len()
                        || len > browntls_core::pwd::max_protected_username_len(curve)
                        || key[0] != 4
                        || key != protection_key().public_key()
                ),
            }
        }
        Err(_) => {
            assert!(PwdRecord::new(&username, &password, b"s").is_err());
        }
    }
    if input.bool() {
        match PwdRecord::new(&username, &password, &salt) {
            Ok(r) => {
                assert_eq!(r.salt(), &salt[..]);
                let again =
                    PwdRecord::from_parts(r.salt().to_vec(), *r.base()).expect("a computed record");
                assert_eq!(again.base(), r.base());
            }
            Err(_) => assert!(
                salt.is_empty()
                    || salt.len() > 255
                    || PwdCredentials::new(&username, &password).is_err()
            ),
        }
    }
    let res = PwdRecord::from_parts(salt.clone(), input.array::<32>());
    assert_eq!(res.is_ok(), (1..=255).contains(&salt.len()));
    let salt_len = usize::from(input.byte());
    let seed = input.array::<32>();
    let simulated = SimulatedUsers::new(seed, salt_len);
    assert_eq!(simulated.is_ok(), salt_len != 0);
    if input.bool() {
        let r = PwdRecord::generate(USER, PASSWORD).expect("OS randomness");
        assert_eq!(r.salt().len(), browntls_core::pwd::SALT_LEN);
    }
    let curves: Vec<Curve> = (0..input.choose(4)).map(|_| *input.pick(&CURVES)).collect();
    if let Ok(simulated) = simulated {
        let config = PwdServerConfig::new(store())
            .expect("OS randomness")
            .with_unknown_users(UnknownUsers::Simulate(simulated))
            .with_protection_key(protection_key());
        let config = config.with_curves(&curves);
        assert_eq!(config.is_ok(), !curves.is_empty());
        let _ = format!("{config:?}");
    }
}

/// The handshake's configurations: which user, whether the password is
/// right, the unknown-user policy, the name's protection, the suite and
/// the client's curve.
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
        let protect = input.bool();
        let suite = input.choose(5).checked_sub(1);
        let curve = *input.pick(&CURVES);
        let user = if known { USER } else { "mallory" };
        let password = if right { PASSWORD } else { "wilma" };
        let mut creds = PwdCredentials::new(user, password).expect("credentials");
        if protect {
            creds = creds
                .with_username_protection(Curve::P256, protection_key().public_key())
                .expect("protection");
        }
        let mut client = ClientConfig::builder_with_provider(provider(suite))
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        client.pwd = Some(creds);
        let policy = if simulate {
            UnknownUsers::Simulate(SimulatedUsers::new([3; 32], 10).expect("salt length"))
        } else {
            UnknownUsers::Reject
        };
        let pwd = PwdServerConfig::new(store())
            .expect("OS randomness")
            .with_unknown_users(policy)
            .with_curves(&[curve])
            .expect("curves")
            .with_protection_key(protection_key());
        let server = ServerConfig::builder_with_provider(provider(None))
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2")
            .with_no_client_auth()
            .with_pwd_only(pwd);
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
        assert!(server.pwd_username().is_none() || !server.is_handshaking());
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
        assert_eq!(server.pwd_username(), Some(USER));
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
            assert!(server.pwd_username().is_none());
        }
        to_client.extend(sent);
        if done == (true, true) {
            break;
        }
    }
    if done == (true, true) {
        assert!(setup.genuine, "a handshake completed without the password");
        assert_eq!(server.pwd_username(), Some(USER));
    }
    done == (true, true)
}

/// The `tls_pwd` fuzz target.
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

/// Starting inputs for `tls_pwd`.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (user, password, salt) in [
        (&b"fred"[..], &b"barney"[..], &b"salt"[..]),
        (b"", b"pw", b"s"),
        (b"fr\xe3\x80\x80ed", b"bar ney", b""),
        (b"bell\x07", b"x", b"s"),
    ] {
        for (curve, own_key) in [(0u8, 1u8), (1, 1), (2, 0)] {
            let mut s = vec![OP_CREDENTIALS];
            put_short_field(&mut s, user);
            put_short_field(&mut s, password);
            put_short_field(&mut s, salt);
            s.extend_from_slice(&[curve, own_key]);
            if own_key == 0 {
                crate::input::put_field(&mut s, &[4; 133]);
            }
            s.push(1);
            s.extend_from_slice(&[9; 32]);
            s.push(16);
            s.extend_from_slice(&[7; 32]);
            s.extend_from_slice(&[0, 2, 0, 1]);
            seeds.push(s);
        }
    }
    for op in [OP_HANDSHAKE, OP_UNBUFFERED] {
        // Every combination of user, password, policy and protection,
        // unedited (an edit past the last flight), over the suites and
        // curves.
        for flags in 0..16u8 {
            let suite = flags % 5;
            let curve = flags % 3;
            seeds.push(vec![
                op,
                flags & 1,
                flags >> 1 & 1,
                flags >> 2 & 1,
                flags >> 3 & 1,
                suite,
                curve,
                3,
                2,
                0,
            ]);
        }
        // An edit of each of the first three flights: a flip, a cut, more.
        for target in 0..3u8 {
            seeds.push(vec![op, 1, 1, 1, 1, 0, 0, target, 0, 0, 40, 0x55]);
            seeds.push(vec![op, 1, 1, 1, 0, 1, 1, target, 1, 0, 60]);
            seeds.push(vec![op, 1, 1, 1, 0, 2, 2, target, 2, 3, 22, 3, 3]);
        }
    }
    seeds
}

#[cfg(test)]
mod tests {
    use crate::input::Input;

    #[test]
    fn genuine_peers_complete_and_others_do_not() {
        for flags in 0..32u8 {
            let args = [
                flags & 1,
                flags >> 1 & 1,
                flags >> 2 & 1,
                flags >> 3 & 1,
                flags >> 4,
                flags % 3,
                3,
                2,
                0,
            ];
            let genuine = flags & 3 == 3;
            assert_eq!(
                super::handshake(&mut Input::new(&args)),
                genuine,
                "{args:?}"
            );
            assert_eq!(
                super::unbuffered(&mut Input::new(&args)),
                genuine,
                "{args:?}"
            );
        }
    }

    #[test]
    fn seeds_run() {
        for seed in super::seeds() {
            super::run(&seed);
        }
    }
}
