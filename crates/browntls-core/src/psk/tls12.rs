//! TLS 1.2 pre-shared keys (RFC 4279) for the PSK cipher suites of RFC 5487
//! and RFC 6655 (`PSK`), RFC 5489 and RFC 8442 (`ECDHE_PSK`) and RFC 7905
//! (both).
//!
//! Off by default, and opt-in in two steps: add the suites to the crypto
//! provider's `cipher_suites` (they are in no default list; see the
//! providers' `TLS12_PSK_CIPHER_SUITES`), and configure keys,
//! [`ClientConfig::tls12_psks`](crate::ClientConfig::tls12_psks) and
//! [`ServerConfig::tls12_psks`](crate::ServerConfig::tls12_psks). Being
//! TLS 1.2, they also need TLS 1.2 in the configuration's versions (the
//! default is TLS 1.3 alone) and, on a client, a key exchange group TLS 1.2
//! can use (the default X25519MLKEM768 is TLS 1.3-only), such as one from
//! the providers' `COMPAT_KX_GROUPS`. The
//! `DHE_PSK` and `RSA_PSK` suites are not implemented (RFC 10015 forbids
//! finite-field Diffie-Hellman and RSA key transport in TLS 1.2), nor are
//! suites without encryption (RFC 9325 §4.1).
//!
//! A [`Tls12Psk`] is a type of its own, not an
//! [`ExternalPsk`](super::ExternalPsk): RFC 9258 §1 asks applications to
//! provision separate keys for TLS 1.3 and earlier versions.
//!
//! The key authenticates both peers: there is no server certificate, no
//! CertificateRequest (RFC 4279 §2), and the client certificate verifier is
//! not consulted. After the handshake,
//! [`CommonState::external_psk_identity`](crate::CommonState::external_psk_identity)
//! names the key, and `require_external_psk`, on either side, accepts such a
//! TLS 1.2 handshake and narrows TLS 1.2 to the PSK suites.
//! A client with an explicit
//! [`ClientServerIdentity`](crate::ClientServerIdentity) never offers these
//! certificate-free suites; if no certificate suite remains,
//! connection creation returns
//! [`Error::NoCertificateAuthenticatedCipherSuites`](crate::Error::NoCertificateAuthenticatedCipherSuites).
//!
//! - A client offers the PSK suites only when it has a key usable for the
//!   server name (never with ECH, which offers TLS 1.3 only). It uses the
//!   first such key and ignores the server's identity hint (RFC 4279
//!   §5.2).
//! - A server looks the identity of the ClientKeyExchange up with its
//!   [`ResolvesServerTls12Psk`]. An identity it does not know fails, by
//!   default, as a wrong key does, at the client's Finished, so that a
//!   client cannot probe which identities exist (RFC 4279 §2); see
//!   [`ServerConfig::reveal_unknown_psk_identities`](crate::ServerConfig::reveal_unknown_psk_identities)
//!   for `unknown_psk_identity` instead.
//! - The `PSK` suites have no forward secrecy: a server ranks them after
//!   every other suite ([`CipherSuite::lacks_forward_secrecy`]).
//! - AES-256 suites need a key of at least 192 bits (RFC 8442 §5,
//!   [`Tls12Psk::MIN_AES_256_KEY_LEN`]; applied to the AES-256 suites of RFC
//!   5487 and RFC 6655 too): a client with a shorter key does not offer
//!   them, and a server refuses such a key with them (as an unknown
//!   identity, unless it reveals those). The ChaCha20-Poly1305
//!   suites take any accepted key, as RFC 7905 sets no such bound.
//! - Sessions established with a PSK suite are not resumed: the server
//!   issues no session ID or ticket and the client stores none, so a
//!   removed or replaced key takes effect on the next connection.
//!
//! What browntls cannot enforce is the caller's responsibility (RFC 9257):
//! a key is shared by exactly two parties and has at least 128 bits of
//! entropy (a password is not a key), and the identity, sent in clear in
//! the ClientKeyExchange, reveals nothing private and lets an observer link
//! connections.
//!
//! [`CipherSuite::lacks_forward_secrecy`]: crate::CipherSuite::lacks_forward_secrecy

use alloc::vec::Vec;
use core::fmt;

use browntls_pki::{DnsName, ServerName};

use crate::crypto::cipher::Tls12RecordProtection;
use crate::enums::CipherSuite;
use crate::error::Error;
use crate::msgs::base::PayloadU16;
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;

/// A TLS 1.2 pre-shared key and its identity.
///
/// The key material is wiped when the value is dropped.
pub struct Tls12Psk {
    identity: Vec<u8>,
    key: Vec<u8>,
    server_name: Option<DnsName<'static>>,
}

impl Tls12Psk {
    /// The shortest key accepted, in bytes (128 bits, as for TLS 1.3
    /// external PSKs; RFC 9257).
    pub const MIN_KEY_LEN: usize = 16;

    /// The shortest key used with an AES-256 suite, in bytes: RFC 8442 §5
    /// asks for at least 192-bit security.
    pub const MIN_AES_256_KEY_LEN: usize = 24;

    /// The longest key accepted, in bytes (a local bound).
    pub const MAX_KEY_LEN: usize = 1024;

    /// A key named `identity`. The identity must be 1 to 65535 bytes long
    /// (RFC 4279 §5.1 makes it a UTF-8 string, which is not checked) and
    /// the key [`Self::MIN_KEY_LEN`] to [`Self::MAX_KEY_LEN`] bytes.
    pub fn new(identity: Vec<u8>, mut key: Vec<u8>) -> Result<Self, Error> {
        let problem = if identity.is_empty() || identity.len() > usize::from(u16::MAX) {
            Some("TLS 1.2 PSK identity must be 1 to 65535 bytes")
        } else if key.len() < Self::MIN_KEY_LEN {
            Some("TLS 1.2 PSK shorter than 128 bits")
        } else if key.len() > Self::MAX_KEY_LEN {
            Some("TLS 1.2 PSK longer than 1024 bytes")
        } else {
            None
        };
        if let Some(problem) = problem {
            // The rejected key is still key material: wipe it.
            crate::crypto::zeroize_vec(&mut key);
            return Err(Error::general(problem));
        }
        Ok(Self {
            identity,
            key,
            server_name: None,
        })
    }

    /// Restricts the key to connections for `server_name`: a client uses it
    /// only with that name, a server accepts it only from a client that
    /// indicated that name.
    pub fn with_server_name(mut self, server_name: DnsName<'static>) -> Self {
        self.server_name = Some(server_name);
        self
    }

    /// The identity that names the key.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// The server name the key is restricted to, if any.
    pub fn server_name(&self) -> Option<&DnsName<'static>> {
        self.server_name.as_ref()
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }

    /// Whether a client may use the key on a connection to `server_name`.
    pub(crate) fn usable_by_client(&self, server_name: &ServerName<'_>) -> bool {
        match (&self.server_name, server_name) {
            (None, _) => true,
            (Some(ours), ServerName::DnsName(theirs)) => ours == theirs,
            (Some(_), _) => false,
        }
    }

    /// Whether a server may accept the key from a client that indicated
    /// `sni`.
    pub(crate) fn usable_by_server(&self, sni: Option<&DnsName<'static>>) -> bool {
        self.server_name
            .as_ref()
            .is_none_or(|ours| sni.is_some_and(|theirs| ours == theirs))
    }

    /// Whether the key is long enough for `suite`: at least 192 bits for
    /// the AES-256 suites (RFC 8442 §5). ChaCha20's 256-bit key is not held
    /// to that bound: RFC 7905 sets none.
    pub(crate) fn strong_enough_for(&self, suite: &Tls12CipherSuite) -> bool {
        let enc_key_len = match suite.record {
            Tls12RecordProtection::Aead(alg) => alg.key_block_shape().enc_key_len,
            Tls12RecordProtection::BlockCipher(alg) => alg.key_block_shape().enc_key_len,
        };
        let chacha = matches!(
            suite.common.suite,
            CipherSuite::TLS_PSK_WITH_CHACHA20_POLY1305_SHA256
                | CipherSuite::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256
        );
        chacha || enc_key_len < 32 || self.key.len() >= Self::MIN_AES_256_KEY_LEN
    }
}

impl Drop for Tls12Psk {
    fn drop(&mut self) {
        crate::crypto::zeroize_vec(&mut self.key);
    }
}

impl fmt::Debug for Tls12Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12Psk")
            .field("identity", &PayloadU16::new(self.identity.clone()))
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

/// Finds a server's TLS 1.2 PSK by the identity a client sent.
pub trait ResolvesServerTls12Psk: fmt::Debug + Send + Sync {
    /// The key whose [`Tls12Psk::identity`] is `identity`, if any.
    /// `identity` comes from the peer and is unauthenticated until the
    /// client's Finished message verifies.
    fn resolve(&self, identity: &[u8]) -> Option<Arc<Tls12Psk>>;

    /// The identity hint for the ServerKeyExchange; none by default. RFC
    /// 4279 §5.2: servers should not send one unless an application
    /// profile says otherwise. A hint longer than 65535 bytes is not sent.
    fn identity_hint(&self) -> Option<&[u8]> {
        None
    }
}

/// A fixed set of keys, searched in order.
impl ResolvesServerTls12Psk for Vec<Arc<Tls12Psk>> {
    fn resolve(&self, identity: &[u8]) -> Option<Arc<Tls12Psk>> {
        self.iter().find(|psk| psk.identity() == identity).cloned()
    }
}

/// The key a client uses on a connection to `server_name`: the first of
/// `psks` usable there.
pub(crate) fn client_key<'a>(
    psks: &'a [Arc<Tls12Psk>],
    server_name: &ServerName<'_>,
) -> Option<&'a Arc<Tls12Psk>> {
    psks.iter().find(|psk| psk.usable_by_client(server_name))
}

#[cfg(test)]
mod tests;
