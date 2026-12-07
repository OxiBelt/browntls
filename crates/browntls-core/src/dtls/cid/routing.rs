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
/// The length of the random part of each ID.
const NONCE_LEN: usize = 8;
/// What every derived pad is bound to.
const LABEL: &[u8] = b"browntls dtls cid route";

/// What a router and the servers behind it share to route DTLS 1.3
/// connection IDs (RFC 9146, RFC 9147 §9): see
/// [`Settings::with_connection_id_routing`](super::super::Settings::with_connection_id_routing).
///
/// A server with this key gives each association a random 8-byte route
/// and issues every receiving ID of it, the one in its ServerHello and
/// every one of its NewConnectionId messages, as 16 bytes: 8 random bytes
/// `r`, then the route XORed with the first 8 bytes of
/// `HKDF-Expand(PRK, "browntls dtls cid route" || r, 32)`, where `PRK` is
/// `HKDF-Extract("browntls dtls cid route", secret)` with SHA-256. Whoever
/// holds the key reads the route of any of these IDs; to anyone else
/// two IDs of one association look like two random strings.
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

    /// A key from `secret` (at least 16 bytes, random, the same on the
    /// router and on every server behind it), with the HKDF of `provider`'s
    /// first TLS 1.3 cipher suite whose hash is SHA-256.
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
        })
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
        let pad = self.pad(&id[..NONCE_LEN]);
        for ((out, route), pad) in id[NONCE_LEN..].iter_mut().zip(route.0).zip(pad) {
            *out = route ^ pad;
        }
        Ok(id)
    }

    /// The route that `id` names, if it has the length of the IDs issued
    /// under a routing key. Any 16 bytes name some route: only a table
    /// lookup tells whether it is one of the router's.
    pub fn route_of(&self, id: &[u8]) -> Option<ConnectionIdRoute> {
        if id.len() != usize::from(Self::CID_LEN) {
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
    /// (RFC 9147 §4), which then has [`Self::CID_LEN`] bytes.
    pub fn route_of_datagram(&self, datagram: &[u8]) -> Option<ConnectionIdRoute> {
        let first = *datagram.first()?;
        // 001CSLEE with the C bit set.
        if first & 0xe0 != 0x20 || first & 0x10 == 0 {
            return None;
        }
        self.route_of(datagram.get(1..1 + usize::from(Self::CID_LEN))?)
    }

    fn pad(&self, nonce: &[u8]) -> [u8; TAG_LEN] {
        let block = self.expander.expand_block(&[LABEL, nonce]);
        let mut pad = [0; TAG_LEN];
        pad.copy_from_slice(&block.as_ref()[..TAG_LEN]);
        pad
    }
}

impl fmt::Debug for ConnectionIdRoutingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionIdRoutingKey")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ConnectionIdRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionIdRoute(..)")
    }
}
