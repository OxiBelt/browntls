//! TLS-PWD: secure password cipher suites for TLS 1.2 (RFC 8492).
//!
//! TLS-PWD authenticates a client and a server that share a password with
//! the dragonfly exchange: each side derives a secret *password element*
//! from the password, commits to it with a scalar and an element, and
//! proves knowledge of it through the Finished messages. Neither the
//! password nor anything an eavesdropper could test guesses against
//! crosses the wire: an attacker gets one guess per active handshake
//! (RFC 8492 §1.2, §7). No certificate is involved.
//! An explicit [`ClientServerIdentity`](crate::ClientServerIdentity) excludes
//! TLS-PWD suites because they cannot authenticate a certificate identity.
//! A TLS-PWD-only client then fails before sending ClientHello with
//! [`Error::NoCertificateAuthenticatedCipherSuites`].
//!
//! The arithmetic is [`browntls_crypto::pwd`]: P-256, P-384 and P-521,
//! constant-time hunting and pecking with at least 40 rounds and blinded
//! residuosity tests, validation of the peer's scalar and element, and
//! refusal of a reflected commit.
//!
//! # Off by default
//!
//! Nothing here happens unless an application asks for it twice over:
//!
//! - the provider's `cipher_suites` must hold TLS-PWD suites, which are in
//!   no default list
//!   ([`ALL_PWD_CIPHER_SUITES`](crate::crypto::native::cipher_suite::ALL_PWD_CIPHER_SUITES),
//!   built-in provider only); and
//! - a client needs [`ClientConfig::pwd`](crate::ClientConfig::pwd), a
//!   server [`ServerConfig::pwd`](crate::ServerConfig::pwd).
//!
//! Being TLS 1.2, the suites also need the configuration to enable TLS 1.2
//! (the default versions are TLS 1.3 alone) and, on a client, a key
//! exchange group TLS 1.2 can use in the provider's `kx_groups`, such as
//! [`COMPAT_KX_GROUPS`](crate::crypto::native::COMPAT_KX_GROUPS): with the
//! default X25519MLKEM768 alone, a client with TLS 1.2 alone cannot build
//! its ClientHello, and the TLS-PWD curves below are not listed.
//!
//! A client without credentials offers no TLS-PWD suite and no `pwd_clear`
//! or `pwd_protect` extension, and refuses a server that selects a TLS-PWD
//! suite; a server without a configuration never selects one, and ignores
//! the extensions as before.
//!
//! # Suites and groups
//!
//! `TLS_ECCPWD_WITH_AES_{128_GCM_SHA256,256_GCM_SHA384,128_CCM_SHA256,256_CCM_SHA384}`
//! (RFC 8492 §5), with the AES-GCM (RFC 5288) and AES-CCM (RFC 6655,
//! 16-byte tag) record protection of TLS 1.2. The suite's hash is the
//! random function `H` and the PRF of the password element derivation.
//! The server picks the group: the first of
//! [`PwdServerConfig::with_curves`] (P-256, P-384, P-521 by default) that
//! the client lists in `supported_groups` (P-256 for a client that sends
//! none); the client accepts only a group it listed, that is a group of
//! its provider's `kx_groups`. None of the three curves is in the default
//! list, and P-521 (`SECP521R1`) is not in `COMPAT_KX_GROUPS` either: a
//! client adds the curves it wants to its provider's `kx_groups`. The
//! P-521 password element keeps the top 585 bits of the PRF output
//! (`len(p) + 64` read literally); no other implementation exists to test
//! that reading against. The finite-field
//! groups of RFC 8492 §3.2.2 are not implemented (browntls implements no
//! TLS 1.2 finite-field key exchange), nor are the brainpool curves of the
//! RFC's example. Elements are sent and accepted uncompressed only.
//!
//! The suites are TLS 1.2 only and never used over DTLS, QUIC or in an
//! Encrypted Client Hello. RFC 8492 §4.2 also sketches TLS-PWD for TLS
//! 1.3; browntls does not implement it (see `docs/Architecture.md`).
//!
//! # Passwords and salts
//!
//! In TLS 1.2 the password SHALL be salted (RFC 8492 §3.4): the server
//! stores `{ username, base, salt }` ([`PwdRecord`]) with
//! `base = HMAC-SHA256(salt, username | password)`, never the password,
//! and sends the salt in its ServerKeyExchange; the client computes the
//! base from its password and that salt. The base is a password
//! equivalent: anyone who holds it can authenticate as the user (§7), so
//! store it as carefully as a password.
//!
//! # Text preparation
//!
//! RFC 8492 prepares user names and passwords with the OpaqueString
//! profile (RFC 8265 §4.2), which browntls enforces on client credentials
//! and on [`PwdRecord::new`] alike: every code point must belong to the
//! PRECIS FreeformClass (RFC 8264; so no control, default-ignorable,
//! private-use, unassigned or Old Hangul Jamo code point), non-ASCII space
//! characters are mapped to U+0020, the result is normalised to NFC and
//! checked again, with the context rules of ZERO WIDTH JOINER and
//! NON-JOINER and the other CONTEXTO code points (RFC 5892 Appendix A),
//! and must not be empty. The tables are those of Unicode 18.0. Printable
//! ASCII is unchanged.
//!
//! # User names
//!
//! The client names itself in the ClientHello: in the clear with
//! `pwd_clear`, or, given the server's username-protection public key
//! ([`PwdCredentials::with_username_protection`]), encrypted with
//! `pwd_protect` (RFC 8492 §4.3: static-ephemeral Diffie-Hellman, HKDF and
//! AES-SIV, the name padded with zero bytes to 128 bytes). The server
//! holds the key pair ([`PwdServerConfig::with_protection_key`]) on
//! P-256 (mandatory in the RFC), P-384 or P-521.
//!
//! Protection keeps the name from a passive observer's reading only. It
//! does not hide the user from an active attacker, nor stop linking: the
//! TLS 1.2 ServerKeyExchange carries the user's salt in the clear, and the
//! salt is stable (a simulated unknown user's too is fixed per name). A
//! passive observer can link one user's handshakes by their salt, and an
//! active attacker can learn a protected name by sending `pwd_clear`
//! guesses to the server and comparing the salts it answers with. This
//! is inherent to RFC 8492 over TLS 1.2.
//!
//! # Unknown users
//!
//! A server without a record for the client's name (or one that cannot
//! recover a protected name) either refuses with `unknown_psk_identity`,
//! which tells anyone which names exist, or (the default) carries on with
//! a salt and base derived from a secret seed, so that the same name
//! always gets the same salt, and refuses the client's Finished with
//! `bad_record_mac` as for a wrong password (RFC 8492 §4.5.1.1). The
//! simulated handshake derives the password element and commits as a real
//! one does; deriving the salt and base costs 2 to 9 more HMAC-SHA256
//! blocks (depending on the salt length) in place of the store lookup,
//! whose own cost the application controls. See [`UnknownUsers`]; as
//! for SRP, keep the seed across restarts with [`SimulatedUsers::new`].
//! Nothing slows down online guessing: an application should count failed
//! authentications, per user and overall (RFC 8492 §7, §9).
//!
//! # After the handshake
//!
//! The server reports the authenticated user name through
//! [`ServerConnection::pwd_username`](crate::server::ServerConnection::pwd_username).
//! TLS-PWD sessions are not resumable: the server issues no session ID or
//! ticket for them and the client stores none, so every connection proves
//! the password again.

mod exchange;
mod prep;
mod simulate;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use browntls_crypto::pwd::{Curve, ProtectionKey};
pub(crate) use exchange::{
    PwdClientKx, ServerPwdParams, ServerStart, choose_curve, client_extension, client_offers,
    decode_server_kx, is_pwd, read_client_kx, server_start,
};

use crate::error::Error;
use crate::sync::Arc;
use browntls_crypto::zeroize::Zeroize;

/// The longest name the `pwd_clear` extension carries
/// (`pwd_name<1..2^8-1>`); with username protection the limit is lower
/// ([`max_protected_username_len`]).
pub const MAX_USERNAME_LEN: usize = 255;

/// The length of the salt [`PwdRecord::generate`] draws (RFC 8492 §3.4: a
/// 32-octet random number).
pub const SALT_LEN: usize = 32;

/// The length to which a protected user name is padded with zero bytes
/// (RFC 8492 §4.3.1 recommends at least 128 bytes).
pub const PROTECTED_PADDING: usize = 128;

/// The longest user name that fits a `pwd_protect` extension for a
/// protection key on `curve`: the x-coordinate and the synthetic IV take
/// the rest of the 255 bytes.
#[must_use]
pub const fn max_protected_username_len(curve: Curve) -> usize {
    MAX_USERNAME_LEN - browntls_crypto::pwd::protected_len(curve, 0)
}

/// A client's TLS-PWD user name and password, and optionally the server's
/// username-protection key. The stored password is zeroised on drop, and
/// library-owned preparation scratch is wiped before release. The borrowed
/// input remains the caller's responsibility. Neither password nor user name
/// is printed (`Debug` shows the name's length).
#[derive(Clone)]
pub struct PwdCredentials {
    username: String,
    password: Vec<u8>,
    protection: Option<(Curve, Vec<u8>)>,
}

impl PwdCredentials {
    /// Prepares `username` and `password` (see the
    /// [module documentation](self)); the user name will be sent in the
    /// clear (`pwd_clear`).
    ///
    /// # Errors
    ///
    /// Fails if OpaqueString refuses either (empty, or a disallowed or
    /// unassigned character, or a context rule unmet), or if the user name
    /// is longer than [`MAX_USERNAME_LEN`] bytes.
    pub fn new(username: &str, password: &str) -> Result<Self, Error> {
        let username = prepare_username(username)?;
        let password = prep::prepare(password)?.into_bytes();
        Ok(Self {
            username,
            password,
            protection: None,
        })
    }

    /// Protects the user name (`pwd_protect`, RFC 8492 §4.3) with the
    /// server's protection public key `server_public_key` (uncompressed
    /// SEC 1) on `curve`.
    ///
    /// # Errors
    ///
    /// Fails for a key that is not a point of the curve, or for a user
    /// name longer than [`max_protected_username_len`].
    pub fn with_username_protection(
        mut self,
        curve: Curve,
        server_public_key: &[u8],
    ) -> Result<Self, Error> {
        if self.username.len() > max_protected_username_len(curve) {
            return Err(Error::General(
                "the user name is too long to be protected".into(),
            ));
        }
        // Protect once now, so that an unusable key fails here.
        exchange::protect(&self.username, curve, server_public_key)?;
        self.protection = Some((curve, server_public_key.to_vec()));
        Ok(self)
    }

    /// The prepared user name.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Whether the user name is sent protected.
    pub fn protects_username(&self) -> bool {
        self.protection.is_some()
    }

    pub(crate) fn password(&self) -> &[u8] {
        &self.password
    }
}

impl Drop for PwdCredentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for PwdCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the password nor the user name, which `pwd_protect` may
        // be keeping private: only the name's length.
        f.debug_struct("PwdCredentials")
            .field("username_len", &self.username.len())
            .field("protected", &self.protection.is_some())
            .finish_non_exhaustive()
    }
}

fn prepare_username(username: &str) -> Result<String, Error> {
    let username = prep::prepare(username)?;
    if username.len() > MAX_USERNAME_LEN {
        return Err(Error::General(
            "a TLS-PWD user name must have at most 255 bytes".into(),
        ));
    }
    Ok(username)
}

/// What a server stores for one user (RFC 8492 §3.4): the salt and the
/// base `HMAC-SHA256(salt, username | password)`. The base is a password
/// equivalent; it is zeroised on drop and never printed.
#[derive(Clone)]
pub struct PwdRecord {
    salt: Vec<u8>,
    base: [u8; browntls_crypto::pwd::BASE_LEN],
}

impl PwdRecord {
    /// Computes the base of `username` and `password` with `salt`, after
    /// preparing both strings as the client does.
    ///
    /// # Errors
    ///
    /// Fails for credentials [`PwdCredentials::new`] refuses, or a salt
    /// that is empty or longer than 255 bytes (`salt<1..2^8-1>`).
    pub fn new(username: &str, password: &str, salt: &[u8]) -> Result<Self, Error> {
        let creds = PwdCredentials::new(username, password)?;
        check_salt(salt)?;
        let base =
            browntls_crypto::pwd::salted_base(salt, creds.username.as_bytes(), &creds.password);
        Ok(Self {
            salt: salt.to_vec(),
            base: *base,
        })
    }

    /// [`Self::new`] with a fresh random salt of [`SALT_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], or if no random bytes are available.
    pub fn generate(username: &str, password: &str) -> Result<Self, Error> {
        let mut salt = [0u8; SALT_LEN];
        crate::crypto::native::SECURE_RANDOM.fill(&mut salt)?;
        Self::new(username, password, &salt)
    }

    /// A record as stored earlier.
    ///
    /// # Errors
    ///
    /// Fails for a salt [`Self::new`] refuses.
    pub fn from_parts(salt: Vec<u8>, base: [u8; 32]) -> Result<Self, Error> {
        check_salt(&salt)?;
        Ok(Self { salt, base })
    }

    /// The salt.
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// The base (a password equivalent).
    pub fn base(&self) -> &[u8; 32] {
        &self.base
    }
}

fn check_salt(salt: &[u8]) -> Result<(), Error> {
    if salt.is_empty() || salt.len() > 255 {
        return Err(Error::General(
            "a TLS-PWD salt must have 1 to 255 bytes".into(),
        ));
    }
    Ok(())
}

impl Drop for PwdRecord {
    fn drop(&mut self) {
        browntls_crypto::zeroize::zeroize_bytes(&mut self.base);
    }
}

impl fmt::Debug for PwdRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PwdRecord")
            .field("salt_len", &self.salt.len())
            .finish_non_exhaustive()
    }
}

/// Where a server finds the record of a user name.
///
/// The name has been prepared by the client (or not, by an implementation
/// that does no preparation); store names prepared as [`PwdRecord::new`]
/// prepares them. A lookup should take the same time whether or not the
/// name exists, or the timing reveals which names do.
pub trait PwdStore: fmt::Debug + Send + Sync {
    /// The record for `username`, or `None` for an unknown user.
    fn lookup(&self, username: &str) -> Option<PwdRecord>;
}

/// What a server does for a user name its store does not know, or a
/// protected name it cannot recover (RFC 8492 §4.5.1.1).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum UnknownUsers {
    /// Abort with `unknown_psk_identity`, which reveals that the name has
    /// no record.
    Reject,
    /// Carry on with a simulated salt and base and fail at the client's
    /// Finished (`bad_record_mac`, as for a wrong password), so the
    /// handshake looks the same whether or not the name exists.
    Simulate(SimulatedUsers),
}

/// How unknown users are simulated: a secret seed, and the salt length
/// real users have, so that simulated ones look alike.
///
/// The salt and base of a simulated user are derived from the seed and
/// the name with HMAC-SHA256, so they are the same on every connection.
/// Keep the seed across restarts and use the salt length of the real
/// users, or the change gives the simulation away.
#[derive(Clone)]
pub struct SimulatedUsers {
    seed: [u8; 32],
    salt_len: usize,
}

impl SimulatedUsers {
    /// Simulates users with salts of `salt_len` bytes from `seed`.
    ///
    /// # Errors
    ///
    /// Fails for a salt length outside 1 to 255.
    pub fn new(seed: [u8; 32], salt_len: usize) -> Result<Self, Error> {
        if !(1..=255).contains(&salt_len) {
            return Err(Error::General(
                "a TLS-PWD salt must have 1 to 255 bytes".into(),
            ));
        }
        Ok(Self { seed, salt_len })
    }

    pub(crate) fn record(&self, username: &[u8]) -> PwdRecord {
        simulate::record(&self.seed, self.salt_len, username)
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
            .field("salt_len", &self.salt_len)
            .finish_non_exhaustive()
    }
}

/// A server's TLS-PWD configuration: where records come from, what to do
/// for unknown users, the groups to use and the username-protection key.
#[derive(Clone, Debug)]
pub struct PwdServerConfig {
    pub(crate) store: Arc<dyn PwdStore>,
    pub(crate) unknown_users: UnknownUsers,
    pub(crate) curves: Vec<Curve>,
    pub(crate) protection: Option<Arc<ProtectionKey>>,
}

impl PwdServerConfig {
    /// Uses `store`, the groups P-256, P-384 and P-521 in that order of
    /// preference, no username protection, and simulates unknown users
    /// with [`SALT_LEN`]-byte salts from a seed drawn now (so a restart
    /// changes simulated salts; see [`Self::with_unknown_users`]).
    ///
    /// # Errors
    ///
    /// Fails if no random bytes are available.
    pub fn new(store: Arc<dyn PwdStore>) -> Result<Self, Error> {
        // Wiped on every path, a failing `SimulatedUsers::new` included.
        let mut seed = browntls_crypto::zeroize::Zeroizing([0u8; 32]);
        crate::crypto::native::SECURE_RANDOM.fill(&mut *seed)?;
        let simulated = SimulatedUsers::new(*seed, SALT_LEN)?;
        Ok(Self {
            store,
            unknown_users: UnknownUsers::Simulate(simulated),
            curves: alloc::vec![Curve::P256, Curve::P384, Curve::P521],
            protection: None,
        })
    }

    /// Replaces the unknown-user policy.
    #[must_use]
    pub fn with_unknown_users(mut self, policy: UnknownUsers) -> Self {
        self.unknown_users = policy;
        self
    }

    /// Replaces the groups, in order of preference.
    ///
    /// # Errors
    ///
    /// Fails for an empty list.
    pub fn with_curves(mut self, curves: &[Curve]) -> Result<Self, Error> {
        if curves.is_empty() {
            return Err(Error::General("no TLS-PWD group".into()));
        }
        self.curves = curves.to_vec();
        Ok(self)
    }

    /// Recovers protected user names (`pwd_protect`, RFC 8492 §4.3) with
    /// `key`, whose public key and curve clients are provisioned with.
    #[must_use]
    pub fn with_protection_key(mut self, key: ProtectionKey) -> Self {
        self.protection = Some(Arc::new(key));
        self
    }
}

#[cfg(test)]
mod tests;
