//! The SRP wire structures (RFC 5054 §2.8) and the key exchanges that the
//! TLS 1.2 handshake drives through [`ActiveKeyExchange`].
//!
//! Integers are sent with the "implicit conversion" of RFC 5054 §2.1, with
//! no leading zero byte; received ones may have leading zeros.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use browntls_crypto::rand::OsRng;
use browntls_crypto::srp::{Client, MAX_ELEMENT_LEN, Server};

use super::{Group, SrpCredentials, SrpServerConfig, UnknownUsers};
use crate::common_state::CommonState;
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm, SharedSecret};
use crate::enums::AlertDescription;
use crate::error::{Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::msgs::base::{Payload, PayloadU8, PayloadU16};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::NamedGroup;
use crate::msgs::handshake::ServerKeyExchangePayload;
use crate::suites::SupportedCipherSuite;
use crate::tls12::Tls12CipherSuite;
use crate::verify::DigitallySignedStruct;
use crate::versions::SupportedProtocolVersion;

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    &bytes[zeros..]
}

/// Whether a client offers `suite`: an SRP suite only with credentials.
pub(crate) fn client_offers(
    credentials: Option<&SrpCredentials>,
    suite: &SupportedCipherSuite,
) -> bool {
    match suite {
        SupportedCipherSuite::Tls12(suite) if suite.kx == KeyExchangeAlgorithm::SRP => {
            credentials.is_some()
        }
        _ => true,
    }
}

/// The body of the `srp` extension, `opaque srp_I<1..2^8-1>`
/// (RFC 5054 §2.8.1).
pub(crate) fn read_extension(body: &[u8]) -> Result<Vec<u8>, InvalidMessage> {
    let mut r = Reader::init(body);
    let name = PayloadU8::read(&mut r)?;
    r.expect_empty("srp")?;
    if name.0.is_empty() {
        return Err(InvalidMessage::IllegalEmptyValue);
    }
    Ok(name.0)
}

/// `ServerSRPParams` (RFC 5054 §2.8.2), for a group we accept, with the
/// bytes it arrived as (which a signature covers).
#[derive(Clone, Debug)]
pub(crate) struct ServerSrpParams {
    group: Group,
    salt: Vec<u8>,
    public: Vec<u8>,
    encoded: Vec<u8>,
}

impl ServerSrpParams {
    fn new(group: Group, salt: &[u8], public: &[u8]) -> Self {
        let mut encoded = Vec::new();
        PayloadU16::encode_slice(group.prime_be(), &mut encoded);
        PayloadU16::encode_slice(&[group.generator()], &mut encoded);
        PayloadU8::new(salt.to_vec()).encode(&mut encoded);
        PayloadU16::encode_slice(strip_leading_zeros(public), &mut encoded);
        Self {
            group,
            salt: salt.to_vec(),
            public: public.to_vec(),
            encoded,
        }
    }

    /// The parameters as sent, which the ServerKeyExchange signature covers
    /// (RFC 5246 §7.4.3).
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// The server's public value `B`.
    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }
}

fn read_nonempty_u16(r: &mut Reader<'_>) -> Result<Vec<u8>, InvalidMessage> {
    let value = PayloadU16::read(r)?;
    if value.0.is_empty() {
        return Err(InvalidMessage::IllegalEmptyValue);
    }
    Ok(value.0)
}

/// Decodes a ServerKeyExchange for an SRP suite: the parameters, then a
/// signature exactly when the suite authenticates with a certificate.
/// Alerts: `decode_error` for a malformed message, `insufficient_security`
/// for a group that is not one of [`Group::ALL`] (RFC 5054 §2.5.3, §2.9).
pub(crate) fn decode_server_kx(
    common: &mut CommonState,
    suite: &Tls12CipherSuite,
    payload: &ServerKeyExchangePayload,
) -> Result<(ServerSrpParams, Option<DigitallySignedStruct>), Error> {
    let ServerKeyExchangePayload::Unknown(body) = payload else {
        return Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::UnsupportedKeyExchangeAlgorithm(KeyExchangeAlgorithm::SRP),
        ));
    };
    let decoded = (|| {
        let mut r = Reader::init(body.bytes());
        let prime = read_nonempty_u16(&mut r)?;
        let generator = read_nonempty_u16(&mut r)?;
        let salt = PayloadU8::read(&mut r)?.0;
        if salt.is_empty() {
            return Err(InvalidMessage::IllegalEmptyValue);
        }
        let public = read_nonempty_u16(&mut r)?;
        let encoded = body.bytes()[..r.used()].to_vec();
        let dss = if suite.sign.is_empty() {
            None
        } else {
            Some(DigitallySignedStruct::read(&mut r)?)
        };
        r.expect_empty("ServerKeyExchange")?;
        Ok((prime, generator, salt, public, encoded, dss))
    })();
    let (prime, generator, salt, public, encoded, dss) =
        decoded.map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?;
    let Some(group) = Group::from_params(&prime, &generator) else {
        return Err(common.send_fatal_alert(
            AlertDescription::InsufficientSecurity,
            PeerIncompatible::SrpGroupNotAccepted,
        ));
    };
    Ok((
        ServerSrpParams {
            group,
            salt,
            public,
            encoded,
        },
        dss,
    ))
}

/// The ServerKeyExchange body for `params`, signed or not.
pub(crate) fn encode_server_kx(
    params: &ServerSrpParams,
    dss: Option<&DigitallySignedStruct>,
) -> Payload<'static> {
    let mut body = params.encoded.clone();
    if let Some(dss) = dss {
        dss.encode(&mut body);
    }
    Payload::new(body)
}

/// `ClientSRPPublic` (RFC 5054 §2.8.3): `opaque srp_A<1..2^16-1>`.
pub(crate) fn read_client_public(body: &[u8]) -> Result<Vec<u8>, InvalidMessage> {
    let mut r = Reader::init(body);
    let public = read_nonempty_u16(&mut r)?;
    r.expect_empty("ClientKeyExchange")?;
    Ok(public)
}

/// The premaster secret from a left-padded `S`, without its leading zeros.
fn premaster(
    result: Result<usize, browntls_crypto::Error>,
    padded: &mut [u8; MAX_ELEMENT_LEN],
    n: usize,
) -> Result<SharedSecret, Error> {
    let secret = match result {
        Ok(len) => Ok(SharedSecret::from(&padded[n - len..n])),
        // B or A zero (RFC 5054 §2.5.3, §2.5.4) or not below N, or the
        // degenerate u = 0 or S = 0.
        Err(_) => Err(PeerMisbehaved::InvalidSrpPublicValue.into()),
    };
    browntls_crypto::zeroize::zeroize_bytes(padded);
    secret
}

/// The client's side: `A` and the premaster secret, which is computed
/// before `A` is sent so that a bad `B` aborts the handshake first.
pub(crate) struct SrpClientKx {
    secret: Option<SharedSecret>,
    public: Vec<u8>,
}

impl SrpClientKx {
    /// Draws `a` and computes `A` and the premaster secret for the server's
    /// `params`.
    ///
    /// # Errors
    ///
    /// `PeerMisbehaved::InvalidSrpPublicValue` for a `B` outside `[1, N)`
    /// (RFC 5054 §2.5.3) or a degenerate `u` or `S`.
    pub(crate) fn start(
        credentials: &SrpCredentials,
        params: &ServerSrpParams,
    ) -> Result<Box<Self>, Error> {
        let client = Client::generate(params.group, &OsRng)
            .map_err(|_| Error::General("SRP key generation failed".into()))?;
        let mut padded = [0u8; MAX_ELEMENT_LEN];
        let n = params.group.element_len();
        client
            .public_key(&mut padded[..n])
            .map_err(|_| Error::General("SRP key generation failed".into()))?;
        let public = strip_leading_zeros(&padded[..n]).to_vec();
        let result = client.premaster_secret(
            &params.public,
            credentials.username().as_bytes(),
            credentials.password(),
            &params.salt,
            &mut padded[..n],
        );
        let secret = premaster(result, &mut padded, n)?;
        Ok(Box::new(Self {
            secret: Some(secret),
            public,
        }))
    }

    /// The `ClientKeyExchange` body.
    pub(crate) fn encode_public(&self) -> Vec<u8> {
        let mut out = Vec::new();
        PayloadU16::encode_slice(&self.public, &mut out);
        out
    }
}

impl ActiveKeyExchange for SrpClientKx {
    /// The premaster secret [`Self::start`] computed; `peer_pub_key` is the
    /// `B` it was computed from.
    fn complete(mut self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        self.secret
            .take()
            .ok_or_else(|| Error::General("SRP secret already taken".into()))
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        _tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        self.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        // SRP groups have no NamedGroup; nothing asks for it.
        NamedGroup::Unknown(0)
    }
}

/// The server's side: `v`, `b` and `B`.
pub(crate) struct SrpServerKx {
    server: Server,
    public: Vec<u8>,
}

impl ActiveKeyExchange for SrpServerKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let n = self.server.group().element_len();
        let mut padded = [0u8; MAX_ELEMENT_LEN];
        let result = self.server.premaster_secret(peer_pub_key, &mut padded[..n]);
        premaster(result, &mut padded, n)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        _tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        self.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::Unknown(0)
    }
}

/// What a server starts an SRP handshake with.
pub(crate) struct ServerStart {
    pub(crate) kx: Box<SrpServerKx>,
    pub(crate) params: ServerSrpParams,
    /// The user name, for a user the store knows; `None` for a simulated
    /// one, whose handshake cannot complete.
    pub(crate) username: Option<String>,
}

/// Looks the client's user name up and computes `B` (RFC 5054 §2.5.1,
/// §2.5.3). Alerts: `unknown_psk_identity` without an `srp` extension or,
/// under [`UnknownUsers::Reject`], for an unknown user; `decode_error` for
/// a malformed extension.
pub(crate) fn server_start(
    common: &mut CommonState,
    config: &SrpServerConfig,
    extension: Option<&Payload<'static>>,
) -> Result<ServerStart, Error> {
    let Some(extension) = extension else {
        return Err(common.send_fatal_alert(
            AlertDescription::UnknownPSKIdentity,
            PeerIncompatible::SrpExtensionRequired,
        ));
    };
    let name = read_extension(extension.bytes())
        .map_err(|err| common.send_fatal_alert(AlertDescription::DecodeError, err))?;
    // A name that is not UTF-8 cannot be in the store: it is unknown.
    let username = core::str::from_utf8(&name).ok();
    let known = username.and_then(|name| config.store.lookup(name));
    let (record, username) = match (known, &config.unknown_users) {
        (Some(record), _) => (record, username.map(String::from)),
        (None, UnknownUsers::Simulate(simulated)) => (simulated.verifier(&name), None),
        (None, UnknownUsers::Reject) => {
            return Err(common.send_fatal_alert(
                AlertDescription::UnknownPSKIdentity,
                PeerIncompatible::SrpUnknownUser,
            ));
        }
    };
    let group = record.group();
    // `b` and `v` go straight into the box rather than through a named
    // local, to keep the number of moved-from (not zeroised) copies of
    // them on the stack down; Rust gives no in-place guarantee.
    let mut kx = Box::new(SrpServerKx {
        server: Server::generate(group, record.verifier(), &OsRng).map_err(|_| {
            common.send_fatal_alert(
                AlertDescription::InternalError,
                Error::General("unusable SRP verifier".into()),
            )
        })?,
        public: Vec::new(),
    });
    let mut padded = [0u8; MAX_ELEMENT_LEN];
    let n = group.element_len();
    kx.server
        .public_key(&mut padded[..n])
        .map_err(|_| Error::General("SRP key generation failed".into()))?;
    let params = ServerSrpParams::new(group, record.salt(), &padded[..n]);
    kx.public = params.public.clone();
    Ok(ServerStart {
        kx,
        params,
        username,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_codec() {
        assert_eq!(
            read_extension(&[5, b'a', b'l', b'i', b'c', b'e']).unwrap(),
            b"alice"
        );
        assert_eq!(read_extension(&[0]), Err(InvalidMessage::IllegalEmptyValue));
        assert!(read_extension(&[]).is_err());
        assert!(read_extension(&[2, b'a']).is_err());
        assert!(read_extension(&[1, b'a', b'b']).is_err());
    }

    #[test]
    fn client_public_codec() {
        assert_eq!(read_client_public(&[0, 2, 1, 2]).unwrap(), [1, 2]);
        assert_eq!(
            read_client_public(&[0, 0]),
            Err(InvalidMessage::IllegalEmptyValue)
        );
        assert!(read_client_public(&[0, 2, 1]).is_err());
        assert!(read_client_public(&[0, 1, 1, 9]).is_err());
        assert!(read_client_public(&[]).is_err());
    }

    #[test]
    fn server_params_strip_leading_zeros() {
        let params = ServerSrpParams::new(Group::Srp2048, &[9; 4], &[0, 0, 7, 8]);
        let enc = params.encoded();
        assert_eq!(&enc[..2], &[1, 0]);
        assert_eq!(&enc[2..258], Group::Srp2048.prime_be());
        assert_eq!(&enc[258..261], &[0, 1, 2]);
        assert_eq!(&enc[261..266], &[4, 9, 9, 9, 9]);
        assert_eq!(&enc[266..], &[0, 2, 7, 8]);
        assert_eq!(params.public(), &[0, 0, 7, 8]);
    }
}
