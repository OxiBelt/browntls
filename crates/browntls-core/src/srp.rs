//! Secure Remote Password authentication for TLS 1.2 (RFC 5054).
//!
//! SRP lets a client and a server that share a password authenticate each
//! other without a certificate and without the password, or anything an
//! eavesdropper could test guesses against, crossing the wire. The server
//! keeps a *verifier* per user ([`SrpVerifier`]), from which the password
//! cannot be read back directly (an attacker holding a verifier can still
//! try passwords offline, RFC 5054 §3.3).
//!
//! # Off by default
//!
//! Nothing here happens unless an application asks for it twice over:
//!
//! - the provider's `cipher_suites` must hold SRP suites, which are in no
//!   default list
//!   ([`ALL_SRP_CIPHER_SUITES`](crate::crypto::native::cipher_suite::ALL_SRP_CIPHER_SUITES),
//!   built-in provider only); and
//! - a client needs [`ClientConfig::srp`](crate::ClientConfig::srp), a
//!   server [`ServerConfig::srp`](crate::ServerConfig::srp).
//!
//! Being TLS 1.2, the suites also need the configuration to enable TLS 1.2
//! (the default versions are TLS 1.3 alone) and, on a client, a key
//! exchange group TLS 1.2 can use in the provider's `kx_groups`, such as
//! [`COMPAT_KX_GROUPS`](crate::crypto::native::COMPAT_KX_GROUPS): with the
//! default X25519MLKEM768 alone, a client with TLS 1.2 alone cannot build
//! its ClientHello.
//!
//! A client without credentials offers no SRP suite and no `srp`
//! extension, and refuses a server that selects an SRP suite; a server
//! without an SRP configuration never selects one.
//!
//! # Suites
//!
//! `TLS_SRP_SHA_WITH_AES_{128,256}_CBC_SHA`, in which the verifier alone
//! authenticates the server (no Certificate is sent), and
//! `TLS_SRP_SHA_RSA_WITH_AES_{128,256}_CBC_SHA`, in which the server also
//! signs its ServerKeyExchange with an RSA certificate key that the client
//! verifies as for ECDHE_RSA (RFC 5054 §2.5.2, §2.7). The 3DES suites
//! (64-bit block, RFC 9325 §4.1) and the DSS suites are not implemented.
//! An explicit [`ClientServerIdentity`](crate::ClientServerIdentity) excludes
//! plain SRP because its password proof supplies no certificate identity.
//! SRP_RSA remains eligible and its certificate must match that identity.
//! They are TLS 1.2 only, never offered or accepted over DTLS, QUIC or in
//! an Encrypted Client Hello, and use the AES-CBC record protection of the
//! ECDHE CBC suites: Encrypt-then-MAC unless `allow_mac_then_encrypt`. They
//! form part of the non-preferred tier, with the ECDHE CBC suites: a server
//! picks one only when the client shares no AEAD suite, and then follows
//! the client's order within the tier (unless `ignore_client_order`), so a
//! client that needs SRP authentication should offer SRP suites only.
//!
//! # Versions
//!
//! RFC 5054 defines SRP for TLS 1.2 only. A server configured with
//! [`ConfigBuilder::with_srp_only`](crate::ConfigBuilder::with_srp_only)
//! enables TLS 1.2 alone, so a client that also offers TLS 1.3 reaches it
//! with SRP. A client with credentials and TLS 1.3 enabled offers both
//! versions; a server that negotiates TLS 1.3 (one with a certificate)
//! then authenticates with its certificate as usual, no SRP takes place,
//! and the client's certificate verifier decides (with an empty root store
//! the handshake fails). A client that must authenticate with SRP enables
//! TLS 1.2 only (`with_protocol_versions(&[&TLS12])`).
//!
//! # Groups
//!
//! The SRP-6a arithmetic is
//! [`browntls_crypto::srp`], over the RFC 5054
//! Appendix A groups of at least 2048 bits ([`Group`]). A client refuses
//! any other `(N, g)` with `insufficient_security` (RFC 5054 §2.5.3, §2.9;
//! the 1024- and 1536-bit groups are below RFC 9325 §4.1's floor), and a
//! public value `B` (or `A` on the server) outside `[1, N)` with
//! `illegal_parameter`: zero is `B % N = 0` (RFC 5054 §2.5.3, §2.5.4), and
//! a value of `N` or more is refused rather than reduced.
//!
//! # Text preparation
//!
//! RFC 5054 §2.3 prepares user names and passwords with SASLprep (RFC
//! 4013), which browntls applies to client credentials and to
//! [`SrpVerifier::new`] alike, as to stored strings: non-ASCII space
//! characters are mapped to U+0020 and the characters "commonly mapped to
//! nothing" (RFC 3454 Table B.1) removed (RFC 4013 §2.1), the result is
//! normalised to NFKC of Unicode 3.2 (§2.2), and prohibited output
//! (control, private use, non-character, change-display and tagging code
//! points, §2.3), a string that fails the bidirectional rules of RFC 3454
//! §6 (§2.4) and a code point unassigned in Unicode 3.2 (§2.5) are refused.
//! ZERO WIDTH SPACE (U+200B) is in RFC 3454 Table C.1.2 and is mapped to
//! U+0020 as a non-ASCII space (RFC 4013 §2.1), as the RFC text says; some
//! SASLprep implementations take it from Table B.1 and remove it instead,
//! so a credential containing it can differ between peers. Printable ASCII
//! strings are unchanged by SASLprep, and are what other implementations
//! (GnuTLS, OpenSSL, which apply no preparation) agree on.
//!
//! # Unknown users
//!
//! A server without a verifier for the client's user name either refuses
//! with `unknown_psk_identity`, which tells anyone which names exist, or
//! (the default) carries on with a salt and verifier derived from a secret
//! seed, so that the same name always gets the same salt, and refuses the
//! client's Finished as for a wrong password (RFC 5054 §2.5.1.3). See
//! [`UnknownUsers`]. [`SrpServerConfig::new`] draws that seed when it is
//! called, so a restarted process, or another server of the same
//! deployment, gives an unknown name a different salt while a real user
//! keeps theirs: an observer who asks twice across a restart can tell them
//! apart. Keep one seed for every server and across restarts with
//! [`SimulatedUsers::new`]. Nothing slows down password guessing: an
//! application should limit authentication attempts (RFC 5054 §3.3).
//!
//! # A missing `srp` extension
//!
//! A client that offers SRP suites without the `srp` extension is served
//! with another suite whenever the server has one in common with it,
//! whatever the client's order; only when an SRP suite is all that remains
//! does it get `unknown_psk_identity` (RFC 5054 §2.5.1.2, which says the
//! server SHOULD send that alert if it would like to select an SRP suite).
//!
//! # After the handshake
//!
//! The server reports the authenticated user name through
//! [`ServerConnection::srp_username`](crate::server::ServerConnection::srp_username).
//! A resumed session carries the name it was established with, whatever
//! the `srp` extension of the resuming ClientHello says (RFC 5054
//! §2.5.1.1); a client offers an SRP session only with the same user name.
//! The user name travels in the clear in the ClientHello (RFC 5054 §3.3).

mod exchange;
mod prep;
mod simulate;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use browntls_crypto::srp::Group;
pub(crate) use exchange::{
    ServerSrpParams, ServerStart, SrpClientKx, client_offers, decode_server_kx, encode_server_kx,
    read_client_public, server_start,
};

use crate::crypto::zeroize_vec;
use crate::error::Error;
use crate::sync::Arc;
use browntls_crypto::zeroize::Zeroize;

/// The longest user name the `srp` extension carries (`srp_I<1..2^8-1>`).
pub const MAX_USERNAME_LEN: usize = 255;

/// The length of the salt [`SrpVerifier::generate`] draws.
pub const DEFAULT_SALT_LEN: usize = 16;

/// A client's SRP user name and password. The stored password is zeroised on
/// drop and never printed. Library-owned preparation scratch is wiped before
/// release; the borrowed input remains the caller's responsibility.
#[derive(Clone)]
pub struct SrpCredentials {
    username: String,
    password: Vec<u8>,
}

impl SrpCredentials {
    /// Prepares `username` and `password` (see the
    /// [module documentation](self)).
    ///
    /// # Errors
    ///
    /// Fails if SASLprep refuses either (a prohibited or unassigned
    /// character, or a failed bidirectional check), or if the prepared
    /// user name is empty or longer than [`MAX_USERNAME_LEN`] bytes.
    pub fn new(username: &str, password: &str) -> Result<Self, Error> {
        let username = prepare_username(username)?;
        let password = prep::prepare(password)?.into_bytes();
        Ok(Self { username, password })
    }

    /// The prepared user name, as sent in the `srp` extension.
    pub fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn password(&self) -> &[u8] {
        &self.password
    }
}

impl Drop for SrpCredentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for SrpCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrpCredentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

fn prepare_username(username: &str) -> Result<String, Error> {
    let username = prep::prepare(username)?;
    if username.is_empty() || username.len() > MAX_USERNAME_LEN {
        return Err(Error::General(
            "an SRP user name must have 1 to 255 bytes".into(),
        ));
    }
    Ok(username)
}

/// What a server stores for one user: the group, the salt `s` and the
/// verifier `v = g^x % N` (RFC 5054 §2.4). The verifier is zeroised on drop.
#[derive(Clone)]
pub struct SrpVerifier {
    group: Group,
    salt: Vec<u8>,
    verifier: Vec<u8>,
}

impl SrpVerifier {
    /// Computes the verifier of `username` and `password` with `salt`,
    /// after preparing both strings as the client does.
    ///
    /// The salt is used as the bytes given (RFC 5054 §2.4). OpenSSL
    /// treats it as a number and drops leading zero bytes, so an OpenSSL
    /// client computes another `x` from a salt that starts with a zero
    /// byte and the handshake fails at Finished. Such a salt also tells
    /// a client that the user is real, since simulated users never get
    /// one. [`Self::generate`] never draws such a salt; a salt chosen
    /// elsewhere should not start with a zero byte either, and a stored
    /// verifier whose salt does should be made again.
    ///
    /// # Errors
    ///
    /// Fails for credentials [`SrpCredentials::new`] refuses, or a salt that
    /// is empty or longer than 255 bytes (`srp_s<1..2^8-1>`).
    pub fn new(group: Group, username: &str, password: &str, salt: &[u8]) -> Result<Self, Error> {
        let creds = SrpCredentials::new(username, password)?;
        check_salt(salt)?;
        let mut verifier = alloc::vec![0u8; group.element_len()];
        browntls_crypto::srp::verifier(
            group,
            creds.username.as_bytes(),
            &creds.password,
            salt,
            &mut verifier,
        )
        .map_err(|_| Error::General("SRP verifier computation failed".into()))?;
        Ok(Self {
            group,
            salt: salt.to_vec(),
            verifier,
        })
    }

    /// [`Self::new`] with a fresh random salt of [`DEFAULT_SALT_LEN`]
    /// bytes from the operating system, whose first byte is not zero (see
    /// [`Self::new`]).
    ///
    /// # Errors
    ///
    /// As [`Self::new`], or if no random bytes are available.
    pub fn generate(group: Group, username: &str, password: &str) -> Result<Self, Error> {
        let salt = draw_salt(|salt| crate::crypto::native::SECURE_RANDOM.fill(salt))?;
        Self::new(group, username, password, &salt)
    }

    /// A verifier as stored earlier: `verifier` is big-endian, at most the
    /// group's element length.
    ///
    /// A salt that starts with a zero byte fails with OpenSSL clients and
    /// sets the user apart from simulated ones (see [`Self::new`]).
    ///
    /// # Errors
    ///
    /// Fails for a salt [`Self::new`] refuses or a verifier longer than `N`
    /// (one not below `N` is refused when it is used).
    pub fn from_parts(group: Group, salt: Vec<u8>, verifier: Vec<u8>) -> Result<Self, Error> {
        check_salt(&salt)?;
        if verifier.is_empty() || verifier.len() > group.element_len() {
            return Err(Error::General("SRP verifier longer than N".into()));
        }
        Ok(Self {
            group,
            salt,
            verifier,
        })
    }

    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }

    /// The salt.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The verifier, big-endian.
    pub fn verifier(&self) -> &[u8] {
        &self.verifier
    }
}

/// Maps the first byte of a drawn salt into 1 to 255, so that OpenSSL,
/// which drops leading zero bytes of the salt, derives the same `x`.
/// Simulated users' salts go through the same map, so their first bytes
/// are distributed as a real user's.
pub(crate) fn no_leading_zero(salt: &mut [u8]) {
    if let Some(first) = salt.first_mut() {
        *first = 1 + *first % 255;
    }
}

/// A salt for [`SrpVerifier::generate`] from `fill`, which writes random
/// bytes, with its first byte mapped by [`no_leading_zero`].
fn draw_salt(
    fill: impl FnOnce(&mut [u8]) -> Result<(), crate::rand::GetRandomFailed>,
) -> Result<[u8; DEFAULT_SALT_LEN], Error> {
    let mut salt = [0u8; DEFAULT_SALT_LEN];
    fill(&mut salt)?;
    no_leading_zero(&mut salt);
    Ok(salt)
}

fn check_salt(salt: &[u8]) -> Result<(), Error> {
    if salt.is_empty() || salt.len() > 255 {
        return Err(Error::General(
            "an SRP salt must have 1 to 255 bytes".into(),
        ));
    }
    Ok(())
}

impl Drop for SrpVerifier {
    fn drop(&mut self) {
        zeroize_vec(&mut self.verifier);
    }
}

impl fmt::Debug for SrpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrpVerifier")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// Where a server finds the verifier of a user name.
///
/// The name has been prepared by the client (or not, by an implementation
/// that does no preparation); store names prepared as [`SrpVerifier::new`]
/// prepares them. A lookup should take the same time whether or not the
/// name exists, or the timing reveals which names do.
pub trait SrpVerifierStore: fmt::Debug + Send + Sync {
    /// The verifier for `username`, or `None` for an unknown user.
    fn lookup(&self, username: &str) -> Option<SrpVerifier>;
}

/// What a server does for a user name its store does not know
/// (RFC 5054 §2.5.1.3).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum UnknownUsers {
    /// Abort with `unknown_psk_identity`, which reveals that the name has
    /// no verifier.
    Reject,
    /// Carry on with a simulated salt and verifier and fail at the
    /// client's Finished (`bad_record_mac`, as for a wrong password), so
    /// the handshake looks the same whether or not the name exists.
    Simulate(SimulatedUsers),
}

/// How unknown users are simulated: a secret seed, and the group and salt
/// length real users have, so that simulated ones look alike.
///
/// The salt of a simulated user is derived from the seed and the name with
/// HMAC-SHA256 (RFC 5054 §2.5.1.3 suggests HMAC-SHA1), so it is the same
/// on every connection; the verifier is derived likewise. Keep the seed
/// across restarts and use the group and salt length of the real users,
/// or the change gives the simulation away.
#[derive(Clone)]
pub struct SimulatedUsers {
    seed: [u8; 32],
    group: Group,
    salt_len: usize,
}

impl SimulatedUsers {
    /// Simulates users of `group` with salts of `salt_len` bytes from
    /// `seed`.
    ///
    /// # Errors
    ///
    /// Fails for a salt length outside 1 to 255.
    pub fn new(seed: [u8; 32], group: Group, salt_len: usize) -> Result<Self, Error> {
        if !(1..=255).contains(&salt_len) {
            return Err(Error::General(
                "an SRP salt must have 1 to 255 bytes".into(),
            ));
        }
        Ok(Self {
            seed,
            group,
            salt_len,
        })
    }

    pub(crate) fn verifier(&self, username: &[u8]) -> SrpVerifier {
        simulate::verifier(&self.seed, self.group, self.salt_len, username)
    }
}

impl Drop for SimulatedUsers {
    fn drop(&mut self) {
        browntls_crypto::zeroize::zeroize_bytes(&mut self.seed);
    }
}

impl fmt::Debug for SimulatedUsers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulatedUsers")
            .field("group", &self.group)
            .field("salt_len", &self.salt_len)
            .finish_non_exhaustive()
    }
}

/// A server's SRP configuration: where verifiers come from, and what to
/// do for unknown users.
#[derive(Clone, Debug)]
pub struct SrpServerConfig {
    pub(crate) store: Arc<dyn SrpVerifierStore>,
    pub(crate) unknown_users: UnknownUsers,
}

impl SrpServerConfig {
    /// Uses `store`, simulating unknown users of the 2048-bit group with
    /// [`DEFAULT_SALT_LEN`]-byte salts from a seed drawn now (so a restart
    /// changes simulated salts; see [`Self::with_unknown_users`]).
    ///
    /// # Errors
    ///
    /// Fails if no random bytes are available.
    pub fn new(store: Arc<dyn SrpVerifierStore>) -> Result<Self, Error> {
        let mut seed = [0u8; 32];
        crate::crypto::native::SECURE_RANDOM.fill(&mut seed)?;
        let simulated = SimulatedUsers::new(seed, Group::Srp2048, DEFAULT_SALT_LEN)?;
        browntls_crypto::zeroize::zeroize_bytes(&mut seed);
        Ok(Self {
            store,
            unknown_users: UnknownUsers::Simulate(simulated),
        })
    }

    /// Replaces the unknown-user policy.
    #[must_use]
    pub fn with_unknown_users(mut self, policy: UnknownUsers) -> Self {
        self.unknown_users = policy;
        self
    }
}

#[cfg(test)]
mod tests;
