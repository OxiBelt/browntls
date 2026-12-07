//! Connection IDs that a server shares a secret about with a stateless
//! router in front of it, such as the client-facing server of ECH split
//! mode, so that the router can find the association of any of its IDs,
//! including the spares a client moves to on a new path, while the IDs
//! still link nothing for anyone without the secret (RFC 9147 §9, RFC 9853
//! §9).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;

use crate::crypto::hash::HashAlgorithm;
use crate::crypto::tls13::HkdfExpander;
use crate::crypto::{CryptoProvider, SecureRandom};
use crate::error::Error;

/// The length of the bytes that name an association, its route.
const TAG_LEN: usize = 8;
/// The length of the part of each ID that the pad is derived from: the
/// key ID in the top three bits of the first byte, then 61 random bits.
const NONCE_LEN: usize = 8;
/// How far the key ID is shifted in the first byte of each ID.
const KEY_ID_SHIFT: u32 = 5;
/// The largest key ID.
const MAX_KEY_ID: u8 = 7;
/// What every derived pad is bound to.
const LABEL: &[u8] = b"browntls dtls cid route";

/// What a router and the servers behind it share to route DTLS 1.3
/// connection IDs (RFC 9146, RFC 9147 §9): see
/// [`Settings::with_connection_id_routing`](super::super::Settings::with_connection_id_routing).
///
/// A server with this key gives each association a random 8-byte route
/// and issues every receiving ID of it, the one in its ServerHello and
/// every one of its NewConnectionId messages, as 16 bytes: 8 bytes `r`,
/// whose first byte carries the key's [ID](Self::key_id) in its top three
/// bits and whose other 61 bits are random, then the route XORed with the
/// first 8 bytes of `HKDF-Expand(PRK, "browntls dtls cid route" || r,
/// 32)`, where `PRK` is `HKDF-Extract("browntls dtls cid route", secret)`
/// with SHA-256. Whoever holds the key reads the route of any of these
/// IDs; to anyone else two IDs of one association look like two random
/// strings with the same key ID.
///
/// # Rotation
///
/// The key ID, in the clear like the configuration rotation bits of QUIC
/// load balancers, tells a router which of its keys an ID was issued
/// under. To change keys without losing a client: give the router the new
/// key under another ID too
/// ([`DtlsClientFacingAcceptor::with_connection_id_routing`] once per key),
/// wait at least the router's handshake timeout
/// ([`SplitLimits::handshake_timeout`]), then have the servers issue under
/// the new key for new connections
/// ([`dtls::Acceptor::set_connection_id_routing`] and the servers built on
/// it), and drop the old key from the router
/// ([`DtlsClientFacingAcceptor::without_connection_id_routing`]) once no
/// connection that began under it needs to move any more. A connection
/// keeps issuing under the key it began with. While both keys are in use,
/// an observer can tell the connections of one from those of the other.
/// The wait matters because a forward learns its route under the keys of
/// the acceptor that made it: a forward made before the router had the new
/// key, whose server answers under that key, never learns a route, and its
/// client cannot move.
///
/// [`DtlsClientFacingAcceptor::with_connection_id_routing`]: crate::ech::split::DtlsClientFacingAcceptor::with_connection_id_routing
/// [`DtlsClientFacingAcceptor::without_connection_id_routing`]: crate::ech::split::DtlsClientFacingAcceptor::without_connection_id_routing
/// [`dtls::Acceptor::set_connection_id_routing`]: crate::dtls::Acceptor::set_connection_id_routing
/// [`SplitLimits::handshake_timeout`]: crate::ech::split::SplitLimits::handshake_timeout
///
/// The route is a routing hint only. It authenticates nothing: anyone who
/// saw an ID can send a datagram with it, from any address, and only the
/// server's record protection and its return routability checks (RFC 9853)
/// tell a real client on a new path from a copy.
///
/// Its `Debug` output shows nothing of the key.
#[derive(Clone)]
pub struct ConnectionIdRoutingKey {
    expander: Arc<dyn HkdfExpander>,
    key_id: u8,
}

/// The route of an association behind a [`ConnectionIdRoutingKey`]: an
/// opaque key for the router's table. Its `Debug` output shows nothing of
/// it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionIdRoute([u8; TAG_LEN]);

impl ConnectionIdRoutingKey {
    /// The length of every connection ID issued under a routing key: the
    /// receiving CID length to choose in
    /// [`ConnectionIdPolicy::new`](super::ConnectionIdPolicy::new).
    pub const CID_LEN: u8 = (NONCE_LEN + TAG_LEN) as u8;

    /// A key with [key ID](Self::key_id) 0 from `secret` (at least 16
    /// bytes, random, the same on the router and on every server behind
    /// it), with the HKDF of `provider`'s first TLS 1.3 cipher suite whose
    /// hash is SHA-256.
    ///
    /// # Errors
    ///
    /// [`Error::General`] for a shorter secret, or a provider without a
    /// TLS 1.3 cipher suite with SHA-256.
    pub fn new(secret: &[u8], provider: &CryptoProvider) -> Result<Self, Error> {
        if secret.len() < 16 {
            return Err(Error::General(
                "a DTLS CID routing secret needs at least 16 bytes".into(),
            ));
        }
        let hkdf = provider
            .cipher_suites
            .iter()
            .filter_map(|suite| suite.tls13())
            .find(|suite| suite.common.hash_provider.algorithm() == HashAlgorithm::SHA256)
            .map(|suite| suite.hkdf_provider)
            .ok_or_else(|| {
                Error::General("DTLS CID routing needs a TLS 1.3 suite with SHA-256".into())
            })?;
        let expander: Box<dyn HkdfExpander> = hkdf.extract_from_secret(Some(LABEL), secret);
        Ok(Self {
            expander: Arc::from(expander),
            key_id: 0,
        })
    }

    /// This key under key ID `key_id` (0 to 7), which every ID it issues
    /// carries in the clear (see [rotation](Self#rotation)). The router and
    /// the servers must use the same ID for the same secret.
    ///
    /// # Errors
    ///
    /// [`Error::General`] for a key ID over 7.
    pub fn with_key_id(mut self, key_id: u8) -> Result<Self, Error> {
        if key_id > MAX_KEY_ID {
            return Err(Error::General(
                "a DTLS CID routing key ID is at most 7".into(),
            ));
        }
        self.key_id = key_id;
        Ok(self)
    }

    /// The key ID that every connection ID issued under this key carries:
    /// 0 unless set with [`Self::with_key_id`].
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    /// The key ID that `id` carries, if it has the length of the IDs
    /// issued under a routing key.
    pub(crate) fn key_id_of(id: &[u8]) -> Option<u8> {
        if id.len() != usize::from(Self::CID_LEN) {
            return None;
        }
        Some(id[0] >> KEY_ID_SHIFT)
    }

    /// A fresh random route for an association.
    pub(crate) fn new_route(&self, random: &dyn SecureRandom) -> Result<ConnectionIdRoute, Error> {
        let mut route = [0; TAG_LEN];
        random
            .fill(&mut route)
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        Ok(ConnectionIdRoute(route))
    }

    /// A fresh ID of [`Self::CID_LEN`] bytes naming `route`.
    pub(crate) fn issue(
        &self,
        route: &ConnectionIdRoute,
        random: &dyn SecureRandom,
    ) -> Result<alloc::vec::Vec<u8>, Error> {
        let mut id = alloc::vec![0; usize::from(Self::CID_LEN)];
        random
            .fill(&mut id[..NONCE_LEN])
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        id[0] = (self.key_id << KEY_ID_SHIFT) | (id[0] & ((1 << KEY_ID_SHIFT) - 1));
        let pad = self.pad(&id[..NONCE_LEN]);
        for ((out, route), pad) in id[NONCE_LEN..].iter_mut().zip(route.0).zip(pad) {
            *out = route ^ pad;
        }
        Ok(id)
    }

    /// The route that `id` names, if it has the length of the IDs issued
    /// under a routing key and carries this key's ID. Any such 16 bytes
    /// name some route: only a table lookup tells whether it is one of the
    /// router's.
    pub fn route_of(&self, id: &[u8]) -> Option<ConnectionIdRoute> {
        if Self::key_id_of(id)? != self.key_id {
            return None;
        }
        let (nonce, masked) = id.split_at(NONCE_LEN);
        let mut route = [0; TAG_LEN];
        for ((out, masked), pad) in route.iter_mut().zip(masked).zip(self.pad(nonce)) {
            *out = masked ^ pad;
        }
        Some(ConnectionIdRoute(route))
    }

    /// The route of the connection ID of the first record in `datagram`,
    /// if that record has a DTLS 1.3 unified header with a connection ID
    /// (RFC 9147 §4), which then has [`Self::CID_LEN`] bytes and carries
    /// this key's ID.
    pub fn route_of_datagram(&self, datagram: &[u8]) -> Option<ConnectionIdRoute> {
        self.route_of(datagram_id(datagram)?)
    }

    fn pad(&self, nonce: &[u8]) -> [u8; TAG_LEN] {
        let block = self.expander.expand_block(&[LABEL, nonce]);
        let mut pad = [0; TAG_LEN];
        pad.copy_from_slice(&block.as_ref()[..TAG_LEN]);
        pad
    }
}

/// The would-be routed connection ID of the first record in `datagram`, if
/// that record has a DTLS 1.3 unified header with a connection ID (RFC
/// 9147 §4).
fn datagram_id(datagram: &[u8]) -> Option<&[u8]> {
    let first = *datagram.first()?;
    // 001CSLEE with the C bit set.
    if first & 0xe0 != 0x20 || first & 0x10 == 0 {
        return None;
    }
    datagram.get(1..1 + usize::from(ConnectionIdRoutingKey::CID_LEN))
}

impl fmt::Debug for ConnectionIdRoutingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionIdRoutingKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// The routing keys of a router, at most one per key ID, in key ID order:
/// the IDs issued under any of them are read with the one their key ID
/// names.
#[derive(Clone, Default)]
pub(crate) struct RoutingKeys(alloc::vec::Vec<ConnectionIdRoutingKey>);

impl RoutingKeys {
    /// Adds `key`, replacing the one with its key ID.
    pub(crate) fn insert(&mut self, key: ConnectionIdRoutingKey) {
        match self.0.binary_search_by_key(&key.key_id, |k| k.key_id) {
            Ok(at) => self.0[at] = key,
            Err(at) => self.0.insert(at, key),
        }
    }

    /// Drops the key with `key_id`, if any.
    pub(crate) fn remove(&mut self, key_id: u8) {
        self.0.retain(|key| key.key_id != key_id);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The key IDs held, in order.
    pub(crate) fn key_ids(&self) -> impl Iterator<Item = u8> + '_ {
        self.0.iter().map(|key| key.key_id)
    }

    /// The route `id` names under the key its key ID names, if held.
    pub(crate) fn route_of(&self, id: &[u8]) -> Option<ConnectionIdRoute> {
        let key_id = ConnectionIdRoutingKey::key_id_of(id)?;
        self.0.iter().find(|key| key.key_id == key_id)?.route_of(id)
    }

    /// [`ConnectionIdRoutingKey::route_of_datagram`] under the key the
    /// connection ID's key ID names.
    pub(crate) fn route_of_datagram(&self, datagram: &[u8]) -> Option<ConnectionIdRoute> {
        self.route_of(datagram_id(datagram)?)
    }
}

impl fmt::Debug for ConnectionIdRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionIdRoute(..)")
    }
}
