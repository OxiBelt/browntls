//! The TLS-PWD wire structures (RFC 8492 §4.3, §4.5) and the key
//! exchanges that the TLS 1.2 handshake drives through
//! [`ActiveKeyExchange`].
//!
//! Scalars are sent in the field length with any leading zeros (as
//! [`Commit::scalar`] gives them); received ones may be shorter. Elements
//! are uncompressed points.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use browntls_crypto::hash::HashAlgorithm as CryptoHash;
use browntls_crypto::pwd::{Commit, Curve, MAX_FIELD_LEN, PasswordElement, salted_base};
use browntls_crypto::rand::OsRng;

use super::{PROTECTED_PADDING, PwdCredentials, PwdRecord, PwdServerConfig, UnknownUsers};
use crate::common_state::{CommonState, ConnectionRandoms};
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm, SharedSecret};
use crate::enums::AlertDescription;
use crate::error::{Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::msgs::base::{Payload, PayloadU8};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::{ExtensionType, HashAlgorithm, NamedGroup};
use crate::msgs::handshake::{ClientExtensions, ServerKeyExchangePayload};
use crate::suites::SupportedCipherSuite;
use crate::tls12::Tls12CipherSuite;
use crate::versions::SupportedProtocolVersion;

/// `ECCurveType.named_curve` (RFC 8422 §5.4).
const NAMED_CURVE: u8 = 3;

/// Appends `opaque value<0..2^8-1>`; every caller's value is shorter
/// than 256 bytes by construction.
/// Appends `value` with a one-byte length (`opaque<1..2^8-1>` and the
/// like); fails for a value longer than 255 bytes.
fn put_u8(value: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let len = u8::try_from(value.len())
        .map_err(|_| Error::General("a TLS-PWD field is longer than 255 bytes".into()))?;
    out.push(len);
    out.extend_from_slice(value);
    Ok(())
}

/// The curve of a named group, for the three TLS-PWD supports.
pub(crate) fn curve_of(group: NamedGroup) -> Option<Curve> {
    match group {
        NamedGroup::secp256r1 => Some(Curve::P256),
        NamedGroup::secp384r1 => Some(Curve::P384),
        NamedGroup::secp521r1 => Some(Curve::P521),
        _ => None,
    }
}

/// The named group of a curve.
pub(crate) fn group_of(curve: Curve) -> NamedGroup {
    match curve {
        Curve::P256 => NamedGroup::secp256r1,
        Curve::P384 => NamedGroup::secp384r1,
        Curve::P521 => NamedGroup::secp521r1,
    }
}

/// The suite's hash, `H` of RFC 8492 §3.3 and the PRF of §4.4.1.
fn suite_hash(suite: &Tls12CipherSuite) -> Result<CryptoHash, Error> {
    match suite.common.hash_provider.algorithm() {
        HashAlgorithm::SHA256 => Ok(CryptoHash::Sha256),
        HashAlgorithm::SHA384 => Ok(CryptoHash::Sha384),
        // RFC 8492 §5 defines suites with SHA-256 and SHA-384 only; a
        // custom suite with another hash is refused, not run with SHA-256.
        _ => Err(Error::General(
            "a TLS-PWD suite must use SHA-256 or SHA-384".into(),
        )),
    }
}

/// Whether `suite` is a TLS-PWD suite.
pub(crate) fn is_pwd(suite: &SupportedCipherSuite) -> bool {
    matches!(suite, SupportedCipherSuite::Tls12(s) if s.kx == KeyExchangeAlgorithm::ECCPWD)
}

/// Whether a client offers `suite`: a TLS-PWD suite only with credentials
/// and never over DTLS.
pub(crate) fn client_offers(
    credentials: Option<&PwdCredentials>,
    suite: &SupportedCipherSuite,
    dtls: bool,
) -> bool {
    !is_pwd(suite) || (credentials.is_some() && !dtls)
}

/// `pwd_protect` (RFC 8492 §4.3.1) of `username`: the name padded with
/// zero bytes to [`PROTECTED_PADDING`], protected with a fresh ephemeral
/// key, as a `pwd_name` body.
pub(super) fn protect(
    username: &str,
    curve: Curve,
    server_public_key: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut plaintext = username.as_bytes().to_vec();
    if plaintext.len() < PROTECTED_PADDING {
        plaintext.resize(PROTECTED_PADDING, 0);
    }
    let mut protected = vec![0u8; browntls_crypto::pwd::protected_len(curve, plaintext.len())];
    browntls_crypto::pwd::protect_username(
        curve,
        server_public_key,
        &plaintext,
        &OsRng,
        &mut protected,
    )
    .map_err(|err| Error::General(alloc::format!("TLS-PWD username protection: {err:?}")))?;
    let mut body = Vec::with_capacity(1 + protected.len());
    put_u8(&protected, &mut body)?;
    Ok(body)
}

/// The extension that names the client: `pwd_protect` with a fresh
/// protection of the name, or `pwd_clear`.
pub(crate) fn client_extension(
    credentials: &PwdCredentials,
) -> Result<(ExtensionType, Payload<'static>), Error> {
    Ok(match &credentials.protection {
        Some((curve, key)) => (
            ExtensionType::PwdProtect,
            Payload::new(protect(&credentials.username, *curve, key)?),
        ),
        None => {
            let mut body = Vec::new();
            put_u8(credentials.username.as_bytes(), &mut body)?;
            (ExtensionType::PwdClear, Payload::new(body))
        }
    })
}

/// A `pwd_name<1..2^8-1>` extension body.
pub(crate) fn read_pwd_name(body: &[u8]) -> Result<Vec<u8>, InvalidMessage> {
    let mut r = Reader::init(body);
    let name = PayloadU8::read(&mut r)?;
    r.expect_empty("pwd_name")?;
    if name.0.is_empty() {
        return Err(InvalidMessage::IllegalEmptyValue);
    }
    Ok(name.0)
}

/// The server's group: the first of its curves that the client lists, or
/// P-256 (if the server has it) for a client that lists none.
pub(crate) fn choose_curve(
    config: &PwdServerConfig,
    client_groups: Option<&[NamedGroup]>,
) -> Option<Curve> {
    match client_groups {
        Some(groups) => config
            .curves
            .iter()
            .copied()
            .find(|curve| groups.contains(&group_of(*curve))),
        None => config.curves.contains(&Curve::P256).then_some(Curve::P256),
    }
}

/// `ServerECPWDParams` (RFC 8492 §4.5.1.2): the salt, the group, and the
/// server's commit.
#[derive(Clone, Debug)]
pub(crate) struct ServerPwdParams {
    pub(crate) curve: Curve,
    salt: Vec<u8>,
    element: Vec<u8>,
    scalar: Vec<u8>,
}

impl ServerPwdParams {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        put_u8(&self.salt, out)?;
        out.push(NAMED_CURVE);
        group_of(self.curve).encode(out);
        put_u8(&self.element, out)?;
        put_u8(&self.scalar, out)
    }

    /// The ServerKeyExchange body (unsigned: TLS-PWD has no certificate).
    ///
    /// # Errors
    ///
    /// Fails for a field longer than 255 bytes, which neither a decoded
    /// message nor [`server_start`] produces.
    pub(crate) fn server_kx(&self) -> Result<Payload<'static>, Error> {
        let mut body = Vec::new();
        self.encode(&mut body)?;
        Ok(Payload::new(body))
    }
}

fn read_nonempty_u8(r: &mut Reader<'_>) -> Result<Vec<u8>, InvalidMessage> {
    let value = PayloadU8::read(r)?;
    if value.0.is_empty() {
        return Err(InvalidMessage::IllegalEmptyValue);
    }
    Ok(value.0)
}

/// The salt, group, element and scalar of a ServerKeyExchange.
type RawServerParams = (Vec<u8>, NamedGroup, Vec<u8>, Vec<u8>);

fn read_server_params(body: &[u8]) -> Result<RawServerParams, Error> {
    let mut r = Reader::init(body);
    let salt = read_nonempty_u8(&mut r)?;
    let curve_type = u8::read(&mut r)?;
    let group = NamedGroup::read(&mut r)?;
    let element = read_nonempty_u8(&mut r)?;
    let scalar = read_nonempty_u8(&mut r)?;
    r.expect_empty("ServerKeyExchange")?;
    if curve_type != NAMED_CURVE {
        return Err(PeerMisbehaved::InvalidPwdCommit.into());
    }
    Ok((salt, group, element, scalar))
}

/// Decodes the TLS-PWD ServerKeyExchange. Alerts: `decode_error` for a
/// malformed message, `illegal_parameter` for a curve type other than
/// `named_curve` or a group the client did not offer (`offered`).
pub(crate) fn decode_server_kx(
    common: &mut CommonState,
    payload: &ServerKeyExchangePayload,
    offered: impl Fn(NamedGroup) -> bool,
) -> Result<ServerPwdParams, Error> {
    let ServerKeyExchangePayload::Unknown(body) = payload else {
        return Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::UnsupportedKeyExchangeAlgorithm(KeyExchangeAlgorithm::ECCPWD),
        ));
    };
    let (salt, group, element, scalar) =
        read_server_params(body.bytes()).map_err(|err| match err {
            Error::PeerMisbehaved(_) => {
                common.send_fatal_alert(AlertDescription::IllegalParameter, err)
            }
            other => common.send_fatal_alert(AlertDescription::DecodeError, other),
        })?;
    let curve = curve_of(group).filter(|_| offered(group)).ok_or_else(|| {
        common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SelectedUnofferedKxGroup,
        )
    })?;
    Ok(ServerPwdParams {
        curve,
        salt,
        element,
        scalar,
    })
}

/// `ClientECPWDParams` (RFC 8492 §4.5.1.3): the client's element and
/// scalar.
pub(crate) fn read_client_kx(body: &[u8]) -> Result<(Vec<u8>, Vec<u8>), InvalidMessage> {
    let mut r = Reader::init(body);
    let element = read_nonempty_u8(&mut r)?;
    let scalar = read_nonempty_u8(&mut r)?;
    r.expect_empty("ClientKeyExchange")?;
    Ok((element, scalar))
}

fn context(randoms: &ConnectionRandoms) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&randoms.client);
    out[32..].copy_from_slice(&randoms.server);
    out
}

fn derive_element(
    curve: Curve,
    suite: &Tls12CipherSuite,
    base: &[u8; 32],
    randoms: &ConnectionRandoms,
) -> Result<Commit, Error> {
    let pe = PasswordElement::derive(curve, suite_hash(suite)?, base, &context(randoms), &OsRng)
        .map_err(|_| Error::General("TLS-PWD password element derivation failed".into()))?;
    Commit::generate(&pe, &OsRng).map_err(|_| Error::General("TLS-PWD commit failed".into()))
}

/// The premaster secret: `z` without its leading zeros (RFC 8492 §4.6).
fn premaster(
    commit: &Commit,
    peer_scalar: &[u8],
    peer_element: &[u8],
) -> Result<SharedSecret, Error> {
    let mut z = [0u8; MAX_FIELD_LEN];
    let result = commit.shared_secret(peer_scalar, peer_element, &mut z);
    let secret = match result {
        Ok(len) => {
            let zeros = z[..len].iter().take_while(|b| **b == 0).count();
            Ok(SharedSecret::from(&z[zeros..len]))
        }
        // A scalar or element out of range, off the curve, reflected, or
        // a secret point at infinity (RFC 8492 §4.5.1.2, §4.5.1.3).
        Err(_) => Err(PeerMisbehaved::InvalidPwdCommit.into()),
    };
    browntls_crypto::zeroize::zeroize_bytes(&mut z);
    secret
}

fn encode_commit(commit: &Commit) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    put_u8(commit.element(), &mut out)?;
    put_u8(commit.scalar(), &mut out)?;
    Ok(out)
}

/// The client's side: the commit and the premaster secret, which is
/// computed before the commit is sent so that a bad server commit aborts
/// the handshake first.
pub(crate) struct PwdClientKx {
    secret: Option<SharedSecret>,
    body: Vec<u8>,
}

impl PwdClientKx {
    /// Derives the password element with the server's salt, commits, and
    /// computes the premaster secret.
    ///
    /// # Errors
    ///
    /// `PeerMisbehaved::InvalidPwdCommit` for an invalid or reflected
    /// server commit.
    pub(crate) fn start(
        credentials: &PwdCredentials,
        params: &ServerPwdParams,
        suite: &Tls12CipherSuite,
        randoms: &ConnectionRandoms,
    ) -> Result<Box<Self>, Error> {
        let base = salted_base(
            &params.salt,
            credentials.username.as_bytes(),
            credentials.password(),
        );
        let commit = derive_element(params.curve, suite, &base, randoms)?;
        let secret = premaster(&commit, &params.scalar, &params.element)?;
        Ok(Box::new(Self {
            secret: Some(secret),
            body: encode_commit(&commit)?,
        }))
    }

    /// The `ClientKeyExchange` body.
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
}

impl ActiveKeyExchange for PwdClientKx {
    /// The premaster secret [`Self::start`] computed.
    fn complete(mut self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        self.secret
            .take()
            .ok_or_else(|| Error::General("TLS-PWD secret already taken".into()))
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        _tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        self.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.body
    }

    fn group(&self) -> NamedGroup {
        // The group is the curve's, but this is no ECDHE exchange.
        NamedGroup::Unknown(0)
    }
}

/// The server's side: its commit, completed with the client's
/// `ClientKeyExchange` body.
pub(crate) struct PwdServerKx {
    commit: Commit,
    body: Vec<u8>,
}

impl ActiveKeyExchange for PwdServerKx {
    /// `peer_pub_key` is the whole `ClientKeyExchange` body, which the
    /// handshake has already decoded once.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (element, scalar) = read_client_kx(peer_pub_key)?;
        premaster(&self.commit, &scalar, &element)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        _tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        self.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.body
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::Unknown(0)
    }
}

/// What a server starts a TLS-PWD handshake with.
pub(crate) struct ServerStart {
    pub(crate) kx: Box<PwdServerKx>,
    /// The ServerKeyExchange body.
    pub(crate) server_kx: Payload<'static>,
    /// The user name, for a user the store knows; `None` for a simulated
    /// one, whose handshake cannot complete.
    pub(crate) username: Option<String>,
}

/// The client's name: from `pwd_clear`, or recovered from `pwd_protect`
/// (with its zero padding removed). `None` when the protected name cannot
/// be recovered, which RFC 8492 §4.3.2 treats as an unknown user; the
/// bytes are then what simulation derives the record from.
fn client_name(config: &PwdServerConfig, protected: bool, body: Vec<u8>) -> (Vec<u8>, bool) {
    if !protected {
        return (body, true);
    }
    let Some(key) = &config.protection else {
        return (body, false);
    };
    let mut out = vec![0u8; body.len()];
    match key.recover(&body, &mut out) {
        Ok(len) => {
            out.truncate(len);
            while out.last() == Some(&0) {
                out.pop();
            }
            (out, true)
        }
        Err(_) => (body, false),
    }
}

/// Looks the client's user name up, derives the password element and
/// commits (RFC 8492 §4.5.1.1, §4.5.1.2). Alerts: `decode_error` for a
/// malformed name extension, `illegal_parameter` for both name
/// extensions, and `unknown_psk_identity` for an unknown user under
/// [`UnknownUsers::Reject`].
pub(crate) fn server_start(
    common: &mut CommonState,
    config: &PwdServerConfig,
    extensions: &ClientExtensions,
    curve: Curve,
    suite: &Tls12CipherSuite,
    randoms: &ConnectionRandoms,
) -> Result<ServerStart, Error> {
    let (protected, body) = match (&extensions.pwd_protect, &extensions.pwd_clear) {
        (Some(_), Some(_)) => {
            return Err(common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::InvalidPwdNameExtensions,
            ));
        }
        (Some(body), None) => (true, body),
        (None, Some(body)) => (false, body),
        (None, None) => {
            return Err(common.send_fatal_alert(
                AlertDescription::UnknownPSKIdentity,
                PeerIncompatible::PwdUnknownUser,
            ));
        }
    };
    let name = read_pwd_name(body.bytes())
        .map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?;
    let (name, recovered) = client_name(config, protected, name);
    // A name that is not UTF-8 cannot be in the store: it is unknown.
    let username = core::str::from_utf8(&name).ok().filter(|_| recovered);
    let known = username.and_then(|name| config.store.lookup(name));
    let (record, username): (PwdRecord, _) = match (known, &config.unknown_users) {
        (Some(record), _) => (record, username.map(String::from)),
        (None, UnknownUsers::Simulate(simulated)) => (simulated.record(&name), None),
        (None, UnknownUsers::Reject) => {
            return Err(common.send_fatal_alert(
                AlertDescription::UnknownPSKIdentity,
                PeerIncompatible::PwdUnknownUser,
            ));
        }
    };
    let commit = derive_element(curve, suite, record.base(), randoms)
        .map_err(|err| common.send_fatal_alert(AlertDescription::InternalError, err))?;
    let params = ServerPwdParams {
        curve,
        salt: record.salt().to_vec(),
        element: commit.element().to_vec(),
        scalar: commit.scalar().to_vec(),
    };
    let encoded = params
        .server_kx()
        .and_then(|server_kx| Ok((server_kx, encode_commit(&commit)?)));
    let (server_kx, body) =
        encoded.map_err(|err| common.send_fatal_alert(AlertDescription::InternalError, err))?;
    Ok(ServerStart {
        kx: Box::new(PwdServerKx { commit, body }),
        server_kx,
        username,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8492 §4.6: the TLS 1.2 premaster secret is `z` without its
    /// leading zero bytes. A P-521 known answer whose `z` starts with two
    /// zero bytes, computed by the reference model
    /// (`browntls-crypto/tests/data/rfc8492/generate.py`) from its
    /// secp521r1/SHA-256 vector with the client's `private` 132 and
    /// `mask` 3.
    #[test]
    fn premaster_strips_leading_zeros() {
        let base: [u8; 32] =
            unhex("3d0cc2c7f4c9fa72824b6fd7f8702805df4984f5185cbe2a9dd7942a16c44e1d")
                .try_into()
                .unwrap();
        let context = unhex(
            "4d38db1ea612fc48df26ba5f05ff454287606e81644852e0cc86a2b57ae8a62d\
             4396ca85bc6b3846ca28691056bf84c3f81523a479f0acf9ebda9cf7d9639bb8",
        );
        let pe = PasswordElement::derive(Curve::P521, CryptoHash::Sha256, &base, &context, &OsRng)
            .unwrap();
        let server = Commit::from_private_and_mask(
            &pe,
            &unhex(
                "00b7436e540e1326960649b11fe3a5a17fa878dd6e794949b19e9e030a21ff52\
                 1286c95c34bbd57c1388c7adf7cbc75d9546291a1ce83a2e73dd5c727f88e41e\
                 5562",
            ),
            &unhex(
                "0013c2c4dd9003ba454faecd18cd01ca31f17ce4e60539e449d45f647ccfa7f7\
                 e1d305114afa254c515e6c15f2dc63665f7102741eda16ad7351b1a8835cc025\
                 b51f",
            ),
        )
        .unwrap();
        let mut private = [0u8; 66];
        private[65] = 132;
        let mut mask = [0u8; 66];
        mask[65] = 3;
        let client = Commit::from_private_and_mask(&pe, &private, &mask).unwrap();
        let expected = unhex(
            "104d30ba2806984d92deb1ace5e859e839c0579d25521176cc19437afa65d4a0\
             1ccfc06a068a6427962b20e9aed07c29c36b6b7d44e15d6b8222a15e9eb566d0",
        );
        assert_eq!(expected.len(), 64);
        let at_server = premaster(&server, client.scalar(), client.element()).unwrap();
        let at_client = premaster(&client, server.scalar(), server.element()).unwrap();
        assert_eq!(at_server.secret_bytes(), &expected[..]);
        assert_eq!(at_client.secret_bytes(), &expected[..]);
    }

    #[test]
    fn pwd_name_codec() {
        assert_eq!(read_pwd_name(&[3, b'b', b'o', b'b']).unwrap(), b"bob");
        assert_eq!(read_pwd_name(&[0]), Err(InvalidMessage::IllegalEmptyValue));
        assert!(read_pwd_name(&[]).is_err());
        assert!(read_pwd_name(&[2, b'a']).is_err());
        assert!(read_pwd_name(&[1, b'a', b'b']).is_err());
    }

    #[test]
    fn client_kx_codec() {
        assert_eq!(
            read_client_kx(&[1, 4, 2, 0, 9]).unwrap(),
            (vec![4], vec![0, 9])
        );
        assert_eq!(
            read_client_kx(&[0, 1, 1]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
        assert_eq!(
            read_client_kx(&[1, 4, 0]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
        assert!(read_client_kx(&[1, 4, 1, 1, 7]).is_err());
        assert!(read_client_kx(&[1, 4]).is_err());
    }

    #[test]
    fn server_params_codec() {
        let params = ServerPwdParams {
            curve: Curve::P384,
            salt: vec![9; 3],
            element: vec![4, 1, 2],
            scalar: vec![0, 5],
        };
        let body = params.server_kx().unwrap();
        assert_eq!(body.bytes(), &[3, 9, 9, 9, 3, 0, 0x18, 3, 4, 1, 2, 2, 0, 5]);
        let (salt, group, element, scalar) = read_server_params(body.bytes()).unwrap();
        assert_eq!(salt, params.salt);
        assert_eq!(group, NamedGroup::secp384r1);
        assert_eq!(element, params.element);
        assert_eq!(scalar, params.scalar);
        // An explicit curve, an empty salt, trailing bytes.
        let mut explicit = body.bytes().to_vec();
        explicit[4] = 1;
        assert_eq!(
            read_server_params(&explicit).err(),
            Some(PeerMisbehaved::InvalidPwdCommit.into())
        );
        assert!(read_server_params(&[0, 3, 0, 0x17, 1, 4, 1, 1]).is_err());
        let mut long = body.bytes().to_vec();
        long.push(0);
        assert!(read_server_params(&long).is_err());
    }

    #[test]
    fn groups() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            assert_eq!(curve_of(group_of(curve)), Some(curve));
        }
        assert_eq!(curve_of(NamedGroup::X25519), None);
    }
}
