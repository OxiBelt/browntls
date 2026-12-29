//! QUIC-TLS: TLS 1.3 as the cryptographic handshake of QUIC (RFC 9001).
//!
//! This module is the TLS side of the RFC 9001 interface and nothing more.
//! It does not parse or build QUIC packets, frames or transport parameters
//! (RFC 9000); a QUIC implementation supplies those and drives a connection
//! through this API:
//!
//! * Versions. V1 is the default. For V2 (RFC 9369) the transport must
//!   exchange and validate version_information (RFC 9368), including the
//!   effective parameters after ECH. It handles version negotiation packets,
//!   Retry, NEW_TOKEN and the Initial keys for each version. Use
//!   [`ConnectionCommon::set_version`] for a compatible switch.
//! * Handshake bytes. [`ConnectionCommon::read_hs`] takes the in-order
//!   contents of CRYPTO frames; [`ConnectionCommon::write_hs`] returns the
//!   bytes to send in CRYPTO frames at the current sending encryption level,
//!   and a [`KeyChange`] when the next level's keys become available. TLS
//!   records are not used: no record protection, no ChangeCipherSpec (RFC 9001
//!   §8.4) and no EndOfEarlyData (§8.3).
//! * Packet protection. [`Keys::initial`] derives the Initial keys from the
//!   client's Destination Connection ID (§5.2); handshake, 0-RTT and 1-RTT
//!   keys come from the TLS key schedule (§5.1). Each direction has a
//!   [`PacketKey`] (AEAD, §5.3) and a [`HeaderProtectionKey`] (§5.4).
//! * Multipath (RFC 10069 §2.4). Check
//!   [`crate::ClientConfig::supports_quic_multipath`] or
//!   [`crate::ServerConfig::supports_quic_multipath`] before advertising
//!   support. The transport negotiates and authorizes paths. After TLS
//!   completion use [`Install::one_rtt_packet_keys`] or
//!   [`KeyChange::one_rtt_packet_keys`] with the resulting [`PathMode`].
//!   Initial, Handshake, 0-RTT and Retry protection remain unchanged.
//! * Key update. [`Secrets::next_packet_keys`] derives the next 1-RTT packet
//!   keys with the version-specific label. TLS KeyUpdate is refused.
//! * Experimental Extended Key Update. With the non-default
//!   `quic-extended-key-update` feature, both configurations can set
//!   `extended_key_update`. This disables ticket resumption and 0-RTT
//!   even on fallback. If negotiated, discard the ordinary `next`
//!   secrets and use `take_extended_key_update` instead. Flag 63 and
//!   message 253 are experimental. Use only with controlled peers.
//! * Errors. A TLS alert is reported by [`ConnectionCommon::alert`] and maps
//!   to a QUIC CRYPTO_ERROR code with [`crypto_error_code`] (§4.8).
//! * The `quic_transport_parameters` extension (§8.2) carries opaque bytes
//!   supplied by, and returned to, the QUIC implementation.
//! * 0-RTT (§4.6). A server announces it in tickets with the sentinel size,
//!   and lets the QUIC layer refuse it with what it remembered with the
//!   session ([`ServerConnection::set_zero_rtt_check`]).
//! * Choosing the server configuration from the ClientHello. [`Acceptor`]
//!   reads the client's first ClientHello before a [`ServerConfig`] is
//!   chosen; [`Accepted`] shows it and becomes a [`ServerConnection`] with
//!   the configuration and transport parameters picked for it.
//!
//! [`ServerConfig`]: crate::ServerConfig
//!
//! The QUIC implementation remains responsible for everything RFC 9001
//! assigns to QUIC: which packets carry which encryption level, discarding
//! keys (§4.9), buffering out-of-order CRYPTO data, counting packets against
//! the AEAD limits (§6.6), handshake confirmation and the key-phase bit.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

pub use crate::common_state::Side;
use crate::crypto::cipher::{AeadKey, Iv, NONCE_LEN};
use crate::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock};
use crate::enums::{AlertDescription, CipherSuite};
use crate::error::Error;
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::{hkdf_expand_label, hkdf_expand_label_block};

mod accept;
mod connection;
mod driver;
mod multipath;
pub use driver::{Driver, Event, Install};
pub use multipath::{OneRttPacketKeys, PathMode};
pub use state::Level;
#[cfg(feature = "quic-extended-key-update")]
pub(crate) mod eku;
#[cfg(feature = "quic-extended-key-update")]
pub use eku::{ExtendedKeyUpdate, ExtendedKeyUpdateError};
mod state;
pub(crate) mod tls;
mod zero_rtt;

pub use accept::{Accepted, Acceptor};
pub use connection::{ClientConnection, Connection, ConnectionCommon, ServerConnection};
pub(crate) use state::Quic;
pub use zero_rtt::ZeroRttAttempt;
pub(crate) use zero_rtt::ZeroRttCheck;

/// The QUIC versions whose use of TLS this module implements.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// QUIC version 1 (RFC 9000, RFC 9001).
    #[default]
    V1,
    /// QUIC version 2 (RFC 9369).
    V2,
}

/// Local version selection and wire identifier errors.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// This wire identifier has no supported TLS mapping.
    Unsupported(u32),
    /// A different version was already selected or server CRYPTO began.
    Locked,
}

impl From<Version> for u32 {
    fn from(version: Version) -> Self {
        match version {
            Version::V1 => 1,
            Version::V2 => 0x6b33_43cf,
        }
    }
}

impl TryFrom<u32> for Version {
    type Error = VersionError;

    fn try_from(id: u32) -> Result<Self, Self::Error> {
        match id {
            1 => Ok(Self::V1),
            0x6b33_43cf => Ok(Self::V2),
            _ => Err(VersionError::Unsupported(id)),
        }
    }
}

impl Version {
    /// RFC 9001 §5.2: the salt for the Initial secret.
    fn initial_salt(self) -> &'static [u8] {
        match self {
            Self::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    /// RFC 9001 §5.1 and §6.1: the HKDF-Expand-Label labels.
    fn labels(self) -> Labels {
        match self {
            Self::V1 => Labels {
                key: b"quic key",
                iv: b"quic iv",
                hp: b"quic hp",
                ku: b"quic ku",
            },
            Self::V2 => Labels {
                key: b"quicv2 key",
                iv: b"quicv2 iv",
                hp: b"quicv2 hp",
                ku: b"quicv2 ku",
            },
        }
    }

    /// RFC 9001 §5.8: the fixed AEAD_AES_128_GCM key and nonce of the Retry
    /// Integrity Tag.
    fn retry_key_and_nonce(self) -> ([u8; 16], [u8; NONCE_LEN]) {
        match self {
            Self::V1 => (
                [
                    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3,
                    0x68, 0xc8, 0x4e,
                ],
                [
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            Self::V2 => (
                [
                    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad,
                    0x7c, 0xcc, 0x92,
                ],
                [
                    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
                ],
            ),
        }
    }
}

#[derive(Clone, Copy)]
struct Labels {
    key: &'static [u8],
    iv: &'static [u8],
    hp: &'static [u8],
    ku: &'static [u8],
}

/// An AEAD and its header protection cipher, as QUIC packet protection uses
/// them (RFC 9001 §5.3, §5.4).
///
/// A [`Tls13CipherSuite`] usable with QUIC names one in its `quic` field;
/// TLS_AES_128_CCM_8_SHA256 has none (RFC 9001 §5.3).
pub trait Algorithm: Send + Sync {
    /// A packet protection key from the version-specific key and IV.
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey>;

    /// A header protection key from the version-specific hp output.
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey>;

    /// The AEAD key length, which is also the header protection key length.
    fn aead_key_len(&self) -> usize;

    /// Whether the implementation is FIPS validated.
    fn fips(&self) -> bool {
        false
    }

    /// Whether the packet keys protect packets of every path
    /// ([`PacketKey::encrypt_in_place_for_path`]).
    ///
    /// A QUIC implementation offers multiple paths only if this is true for
    /// all cipher suites that the handshake may choose.
    fn supports_multipath(&self) -> bool {
        false
    }
}

/// The length of the header protection sample and of every QUIC AEAD tag
/// defined so far (RFC 9001 §5.3, §5.4.2).
pub const SAMPLE_LEN: usize = 16;

/// A header protection key (RFC 9001 §5.4).
///
/// Implementations provide the mask computation; the masking of the first
/// byte and of the Packet Number field is common to every algorithm and
/// provided here.
pub trait HeaderProtectionKey: Send + Sync {
    /// The five-byte mask for `sample` (RFC 9001 §5.4.1: `mask[0..5]`).
    ///
    /// Fails if `sample` is not [`Self::sample_len`] bytes long.
    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], Error>;

    /// The number of ciphertext bytes sampled (16 for every algorithm
    /// defined in RFC 9001).
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }

    /// Applies header protection to an unprotected header.
    ///
    /// `first` is the packet's first byte; `packet_number` starts at the
    /// Packet Number field and holds at least the encoded packet number,
    /// whose length the (unprotected) first byte gives. Only that many bytes
    /// are masked.
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.mask(sample)?;
        apply_header_mask(&mask, first, packet_number, false)
    }

    /// Removes header protection.
    ///
    /// `packet_number` should be the four bytes starting at the Packet
    /// Number field (RFC 9001 §5.4.2 guarantees they exist when the sample
    /// does). Only the encoded packet number, whose length is read from the
    /// unmasked first byte, is unmasked, without branching on that length.
    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        let mask = self.mask(sample)?;
        apply_header_mask(&mask, first, packet_number, true)
    }
}

/// RFC 9001 §5.4.1: masks (or unmasks, when `protected`) the low bits of the
/// first byte and the packet number bytes.
fn apply_header_mask(
    mask: &[u8; 5],
    first: &mut u8,
    packet_number: &mut [u8],
    protected: bool,
) -> Result<(), Error> {
    // Long headers protect four bits of the first byte, short headers five.
    // The header form bit itself is never protected.
    let bits = if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
    let first_mask = mask[0] & bits;
    let unprotected_first = if protected {
        *first ^ first_mask
    } else {
        *first
    };
    let pn_len = usize::from(unprotected_first & 0x03) + 1;
    if packet_number.len() < pn_len {
        return Err(Error::General(
            "QUIC packet number field shorter than its encoded length".into(),
        ));
    }
    // RFC 9001 §9.5: no branch or memory access depends on the packet
    // number length; every byte up to four is visited and masked or not.
    for (i, (byte, m)) in packet_number
        .iter_mut()
        .take(4)
        .zip(mask[1..].iter())
        .enumerate()
    {
        let active = u8::from(i < pn_len).wrapping_neg();
        *byte ^= m & active;
    }
    *first ^= first_mask;
    Ok(())
}

/// A QUIC packet protection key (RFC 9001 §5.3).
pub trait PacketKey: Send + Sync {
    /// Encrypts `payload` in place for packet `packet_number`, with `header`
    /// (the unprotected header up to and including the packet number) as
    /// associated data, and returns the tag to append.
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error>;

    /// Decrypts `payload` (ciphertext followed by the tag) in place and
    /// returns the plaintext part.
    ///
    /// On failure nothing of `payload` is to be trusted.
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error>;

    /// Encrypts like [`Self::encrypt_in_place`], for a 1-RTT packet on path
    /// `path_id` of a connection that negotiated multiple paths (RFC 10069).
    ///
    /// The nonce contains the path ID, because every path numbers its packets
    /// from zero. For path 0 the result is that of `encrypt_in_place`. No pair
    /// of path ID and packet number may be used twice with one key.
    ///
    /// Implementations must reject packet numbers outside the 62-bit QUIC
    /// range and unsupported paths with [`Error::General`] before modifying
    /// the payload. The default supports only path zero. Check
    /// [`Algorithm::supports_multipath`] before offering multipath.
    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        check_packet_number(packet_number)?;
        if path_id != 0 {
            return Err(no_multipath());
        }
        self.encrypt_in_place(packet_number, header, payload)
    }

    /// Decrypts like [`Self::decrypt_in_place`] what
    /// [`Self::encrypt_in_place_for_path`] encrypted. The same input bounds
    /// apply. A valid but incorrect path ID fails authentication with
    /// [`Error::DecryptError`]. Discard the payload on any error.
    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        check_packet_number(packet_number)?;
        if path_id != 0 {
            return Err(no_multipath());
        }
        self.decrypt_in_place(packet_number, header, payload)
    }

    /// The tag length in bytes.
    fn tag_len(&self) -> usize;

    /// How many packets may be encrypted with this key (RFC 9001 §6.6), those
    /// of all paths together.
    fn confidentiality_limit(&self) -> u64;

    /// How many packets may fail authentication across the connection for
    /// this AEAD before the connection must close (RFC 9001 §6.6).
    fn integrity_limit(&self) -> u64;
}

pub(crate) fn check_packet_number(number: u64) -> Result<(), Error> {
    if number >= 1 << 62 {
        return Err(Error::general("QUIC packet number exceeds 62 bits"));
    }
    Ok(())
}

fn no_multipath() -> Error {
    Error::General("this QUIC packet key supports only path 0".into())
}

/// An AEAD authentication tag.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tag([u8; SAMPLE_LEN]);

impl From<[u8; SAMPLE_LEN]> for Tag {
    fn from(bytes: [u8; SAMPLE_LEN]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tag(..)")
    }
}

/// The AEAD nonce for `packet_number`: the IV XORed with the left-padded
/// packet number (RFC 9001 §5.3).
pub fn nonce_for(iv: &Iv, packet_number: u64) -> [u8; NONCE_LEN] {
    crate::crypto::cipher::Nonce::new(iv, packet_number).0
}

/// The AEAD nonce for `packet_number` on path `path_id`: the IV XORed with the
/// path ID, 32 bits, and the packet number, 64 bits (RFC 10069 §2.4). For path
/// 0 it is that of [`nonce_for`]. The caller must supply a reconstructed
/// packet number below 2^62. This helper never masks or truncates it.
pub fn nonce_for_path(iv: &Iv, path_id: u32, packet_number: u64) -> [u8; NONCE_LEN] {
    crate::crypto::cipher::Nonce::for_path(iv, path_id, packet_number).0
}

/// A cipher suite with the QUIC algorithm that goes with it.
#[derive(Clone, Copy)]
pub struct Suite {
    /// The TLS 1.3 cipher suite.
    pub suite: &'static Tls13CipherSuite,
    /// Its QUIC packet and header protection.
    pub quic: &'static dyn Algorithm,
}

impl Suite {
    /// The Initial keys for `client_dst_connection_id` (RFC 9001 §5.2).
    ///
    /// RFC 9001 uses TLS_AES_128_GCM_SHA256 for Initial packets.
    pub fn keys(&self, client_dst_connection_id: &[u8], side: Side, version: Version) -> Keys {
        Keys::initial(
            version,
            self.suite,
            self.quic,
            client_dst_connection_id,
            side,
        )
    }
}

impl fmt::Debug for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suite")
            .field("suite", &self.suite.common.suite)
            .finish_non_exhaustive()
    }
}

/// Packet and header protection keys for one direction.
pub struct DirectionalKeys {
    /// Header protection.
    pub header: Box<dyn HeaderProtectionKey>,
    /// Packet protection.
    pub packet: Box<dyn PacketKey>,
}

impl DirectionalKeys {
    /// Derives both keys from a traffic secret (RFC 9001 §5.1).
    pub fn new(
        suite: &'static Tls13CipherSuite,
        quic: &'static dyn Algorithm,
        secret: &OkmBlock,
        version: Version,
    ) -> Self {
        let builder = KeyBuilder::new(secret, version, suite.hkdf_provider, quic);
        Self {
            header: builder.header_protection_key(),
            packet: builder.packet_key(),
        }
    }
}

impl fmt::Debug for DirectionalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectionalKeys(..)")
    }
}

/// Keys for both directions at one encryption level.
pub struct Keys {
    /// Protects packets we send.
    pub local: DirectionalKeys,
    /// Protects packets we receive.
    pub remote: DirectionalKeys,
}

impl Keys {
    /// The Initial keys (RFC 9001 §5.2): derived from the Destination
    /// Connection ID of the client's first Initial packet with the version's
    /// salt.
    ///
    /// RFC 9001 specifies TLS_AES_128_GCM_SHA256 for Initial packets; pass
    /// that suite and its QUIC algorithm.
    pub fn initial(
        version: Version,
        suite: &'static Tls13CipherSuite,
        quic: &'static dyn Algorithm,
        client_dst_connection_id: &[u8],
        side: Side,
    ) -> Self {
        let initial_secret = suite
            .hkdf_provider
            .extract_from_secret(Some(version.initial_salt()), client_dst_connection_id);
        let secrets = Secrets {
            client: hkdf_expand_label_block(&*initial_secret, b"client in", &[]),
            server: hkdf_expand_label_block(&*initial_secret, b"server in", &[]),
            suite,
            quic,
            side,
            version,
        };
        Self::new(&secrets)
    }

    fn new(secrets: &Secrets) -> Self {
        let (local, remote) = secrets.local_remote();
        Self {
            local: DirectionalKeys::new(secrets.suite, secrets.quic, local, secrets.version),
            remote: DirectionalKeys::new(secrets.suite, secrets.quic, remote, secrets.version),
        }
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys(..)")
    }
}

/// Packet protection keys for both directions, without header protection
/// (which a key update leaves unchanged, RFC 9001 §6).
pub struct PacketKeySet {
    /// Protects packets we send.
    pub local: Box<dyn PacketKey>,
    /// Protects packets we receive.
    pub remote: Box<dyn PacketKey>,
}

impl PacketKeySet {
    fn new(secrets: &Secrets) -> Self {
        let (local, remote) = secrets.local_remote();
        let hkdf = secrets.suite.hkdf_provider;
        Self {
            local: KeyBuilder::new(local, secrets.version, hkdf, secrets.quic).packet_key(),
            remote: KeyBuilder::new(remote, secrets.version, hkdf, secrets.quic).packet_key(),
        }
    }
}

impl fmt::Debug for PacketKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PacketKeySet(..)")
    }
}

/// The 1-RTT secrets, from which the packet keys of later key phases derive
/// (RFC 9001 §6).
pub struct Secrets {
    client: OkmBlock,
    server: OkmBlock,
    suite: &'static Tls13CipherSuite,
    quic: &'static dyn Algorithm,
    side: Side,
    version: Version,
}

impl Secrets {
    /// Secrets of the current key phase, from the client and server
    /// application traffic secrets of `suite` (or of a later key phase).
    pub fn new(
        client: OkmBlock,
        server: OkmBlock,
        suite: &'static Tls13CipherSuite,
        quic: &'static dyn Algorithm,
        side: Side,
        version: Version,
    ) -> Self {
        Self {
            client,
            server,
            suite,
            quic,
            side,
            version,
        }
    }

    /// The packet keys of the next key phase, advancing these secrets
    /// with "quic ku" (RFC 9001 §6.1) or "quicv2 ku" (RFC 9369 §3.3).
    ///
    /// The `next` secrets of [`KeyChange::OneRtt`] are already one phase
    /// ahead of the keys returned with it, so the first call yields the keys
    /// for key phase 1.
    pub fn next_packet_keys(&mut self) -> PacketKeySet {
        let keys = PacketKeySet::new(self);
        self.update();
        keys
    }

    fn update(&mut self) {
        let ku = self.version.labels().ku;
        let next = |secret: &OkmBlock| {
            let expander = self.suite.hkdf_provider.expander_for_okm(secret);
            hkdf_expand_label_block(&*expander, ku, &[])
        };
        let client = next(&self.client);
        let server = next(&self.server);
        self.client = client;
        self.server = server;
    }

    fn local_remote(&self) -> (&OkmBlock, &OkmBlock) {
        match self.side {
            Side::Client => (&self.client, &self.server),
            Side::Server => (&self.server, &self.client),
        }
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secrets")
            .field("suite", &self.suite.common.suite)
            .field("side", &self.side)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// New keys from [`ConnectionCommon::write_hs`]: the bytes written by that
/// call belong to the previous encryption level, everything after to this one.
#[allow(clippy::large_enum_variant)]
pub enum KeyChange {
    /// The Handshake keys.
    Handshake {
        /// Keys for both directions.
        keys: Keys,
    },
    /// The 1-RTT keys, and the secrets for later key updates.
    OneRtt {
        /// Keys for both directions, key phase 0.
        keys: Keys,
        /// The secrets of ordinary key phase 1 onwards. When Extended
        /// Key Update is negotiated, drop this value immediately. Derive
        /// no packet keys from it, even speculatively.
        next: Secrets,
    },
}

impl fmt::Debug for KeyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake { .. } => f.write_str("KeyChange::Handshake"),
            Self::OneRtt { .. } => f.write_str("KeyChange::OneRtt"),
        }
    }
}

/// Derives packet and header protection keys from one secret.
struct KeyBuilder {
    expander: Box<dyn HkdfExpander>,
    labels: Labels,
    quic: &'static dyn Algorithm,
}

impl KeyBuilder {
    fn new(
        secret: &OkmBlock,
        version: Version,
        hkdf: &'static dyn Hkdf,
        quic: &'static dyn Algorithm,
    ) -> Self {
        Self {
            expander: hkdf.expander_for_okm(secret),
            labels: version.labels(),
            quic,
        }
    }

    fn aead_key(&self, label: &[u8]) -> AeadKey {
        let len = self.quic.aead_key_len().min(AeadKey::MAX_LEN);
        let mut buf = [0u8; AeadKey::MAX_LEN];
        hkdf_expand_label(&*self.expander, label, &[], &mut buf[..len]);
        let key = AeadKey::new(&buf[..len]);
        crate::crypto::zeroize_slice(&mut buf);
        key
    }

    fn packet_key(&self) -> Box<dyn PacketKey> {
        let key = self.aead_key(self.labels.key);
        let mut iv = [0u8; NONCE_LEN];
        hkdf_expand_label(&*self.expander, self.labels.iv, &[], &mut iv);
        self.quic.packet_key(key, Iv::new(iv))
    }

    fn header_protection_key(&self) -> Box<dyn HeaderProtectionKey> {
        self.quic
            .header_protection_key(self.aead_key(self.labels.hp))
    }
}

/// The QUIC CRYPTO_ERROR code for a TLS alert: `0x0100 + AlertDescription`
/// (RFC 9001 §4.8).
pub fn crypto_error_code(alert: AlertDescription) -> u64 {
    0x0100 + u64::from(u8::from(alert))
}

/// The TLS alert a QUIC CRYPTO_ERROR code (0x0100-0x01ff) stands for, or
/// `None` for codes outside that range.
pub fn alert_from_crypto_error(code: u64) -> Option<AlertDescription> {
    match code {
        0x0100..=0x01ff => Some(AlertDescription::from((code - 0x0100) as u8)),
        _ => None,
    }
}

/// The Retry Integrity Tag of a Retry packet (RFC 9001 §5.8).
///
/// `aes_128_gcm` is a provider's TLS_AES_128_GCM_SHA256 suite, whose AEAD
/// the tag uses; any other suite is an error. `retry_without_tag` is the Retry
/// packet up to, not including, the tag; `original_dst_connection_id` is the
/// Destination Connection ID of the client's Initial packet that the Retry
/// answers (at most 20 bytes).
pub fn retry_integrity_tag(
    version: Version,
    aes_128_gcm: &Suite,
    original_dst_connection_id: &[u8],
    retry_without_tag: &[u8],
) -> Result<Tag, Error> {
    if aes_128_gcm.suite.common.suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
        return Err(Error::General(
            "the Retry Integrity Tag needs AEAD_AES_128_GCM".into(),
        ));
    }
    let odcid_len = u8::try_from(original_dst_connection_id.len())
        .ok()
        .filter(|len| *len <= 20)
        .ok_or_else(|| Error::General("connection ID longer than 20 bytes".into()))?;
    let (key, nonce) = version.retry_key_and_nonce();
    let mut pseudo_packet =
        Vec::with_capacity(1 + original_dst_connection_id.len() + retry_without_tag.len());
    pseudo_packet.push(odcid_len);
    pseudo_packet.extend_from_slice(original_dst_connection_id);
    pseudo_packet.extend_from_slice(retry_without_tag);
    // Packet number zero leaves the fixed nonce as it is.
    aes_128_gcm
        .quic
        .packet_key(AeadKey::new(&key), Iv::new(nonce))
        .encrypt_in_place(0, &pseudo_packet, &mut [])
}

/// Whether `retry_packet` (with its trailing 16-byte tag) carries a valid
/// Retry Integrity Tag for `original_dst_connection_id` (RFC 9001 §5.8).
pub fn verify_retry_integrity(
    version: Version,
    aes_128_gcm: &Suite,
    original_dst_connection_id: &[u8],
    retry_packet: &[u8],
) -> bool {
    let Some(body_len) = retry_packet.len().checked_sub(SAMPLE_LEN) else {
        return false;
    };
    let (body, tag) = retry_packet.split_at(body_len);
    match retry_integrity_tag(version, aes_128_gcm, original_dst_connection_id, body) {
        Ok(expected) => crate::ct::constant_time_eq(expected.as_ref(), tag),
        Err(_) => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    struct XorMask([u8; 5]);

    impl HeaderProtectionKey for XorMask {
        fn mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
            if sample.len() != SAMPLE_LEN {
                return Err(Error::General("bad sample".into()));
            }
            Ok(self.0)
        }
    }

    #[test]
    fn header_mask_long_and_short() {
        let key = XorMask([0xff, 1, 2, 3, 4]);
        let sample = [0u8; SAMPLE_LEN];

        // Long header, 2-byte packet number: four first-byte bits.
        let (mut first, mut pn) = (0xc1u8, [0xaa, 0xbb, 0xcc, 0xdd]);
        key.encrypt_in_place(&sample, &mut first, &mut pn).unwrap();
        assert_eq!(first, 0xce);
        assert_eq!(pn, [0xab, 0xb9, 0xcc, 0xdd]);
        key.decrypt_in_place(&sample, &mut first, &mut pn).unwrap();
        assert_eq!((first, pn), (0xc1, [0xaa, 0xbb, 0xcc, 0xdd]));

        // Short header, 4-byte packet number: five first-byte bits.
        let (mut first, mut pn) = (0x43u8, [0u8; 4]);
        key.encrypt_in_place(&sample, &mut first, &mut pn).unwrap();
        assert_eq!(first, 0x5c);
        assert_eq!(pn, [1, 2, 3, 4]);
        key.decrypt_in_place(&sample, &mut first, &mut pn).unwrap();
        assert_eq!((first, pn), (0x43, [0; 4]));

        // A packet number slice shorter than the encoded length.
        let mut first = 0x43u8;
        assert!(
            key.encrypt_in_place(&sample, &mut first, &mut [0u8; 3])
                .is_err()
        );
        assert!(key.mask(&[0u8; 15]).is_err());
    }

    /// The example of RFC 10069 §2.4.
    #[test]
    fn multipath_nonce_vector() {
        let iv = Iv::new([
            0x6b, 0x26, 0x11, 0x4b, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0xdd, 0x4f,
        ]);
        let nonce = [
            0x6b, 0x26, 0x11, 0x48, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0x09, 0x7e,
        ];
        assert_eq!(nonce_for_path(&iv, 3, 54321), nonce);
        assert_eq!(nonce_for_path(&iv, 0, 54321), nonce_for(&iv, 54321));
    }

    /// For every algorithm of a provider, the packet keys tell paths apart.
    #[cfg(any(feature = "native", feature = "rustcrypto"))]
    pub(crate) fn check_multipath(algorithm: &dyn Algorithm) {
        assert!(algorithm.supports_multipath());
        let key = AeadKey::new(&[7; 32][..algorithm.aead_key_len()]);
        let key = algorithm.packet_key(key, Iv::new([9; NONCE_LEN]));
        let mut buf = [0x55; 32];
        for n in [1 << 62, u64::MAX] {
            for path in [0, 1] {
                assert!(matches!(
                    key.encrypt_in_place_for_path(path, n, b"h", &mut buf),
                    Err(Error::General(_))
                ));
                assert!(matches!(
                    key.decrypt_in_place_for_path(path, n, b"h", &mut buf),
                    Err(Error::General(_))
                ));
                assert_eq!(buf, [0x55; 32]);
            }
            let mut old = b"old".to_vec();
            let tag = key.encrypt_in_place(n, b"h", &mut old).unwrap();
            old.extend_from_slice(tag.as_ref());
            assert_eq!(key.decrypt_in_place(n, b"h", &mut old).unwrap(), b"old");
        }
        let invalid = algorithm.packet_key(AeadKey::new(&[7; 1]), Iv::new([9; NONCE_LEN]));
        for path in [0, 1] {
            assert!(
                invalid
                    .encrypt_in_place_for_path(path, 0, b"h", &mut buf)
                    .is_err()
            );
            assert!(
                invalid
                    .decrypt_in_place_for_path(path, 0, b"h", &mut buf)
                    .is_err()
            );
        }
        let seal = |path_id| {
            let mut packet = b"payload".to_vec();
            let tag = key.encrypt_in_place_for_path(path_id, 5, b"header", &mut packet);
            packet.extend_from_slice(tag.unwrap().as_ref());
            packet
        };
        let mut single = b"payload".to_vec();
        let tag = key.encrypt_in_place(5, b"header", &mut single).unwrap();
        single.extend_from_slice(tag.as_ref());
        assert_eq!(seal(0), single);

        for path_id in [0, 1, 3, u32::MAX] {
            let packet = seal(path_id);
            for other in [0, 1, 3, u32::MAX] {
                let mut packet = packet.clone();
                let opened = key.decrypt_in_place_for_path(other, 5, b"header", &mut packet);
                if other == path_id {
                    assert_eq!(opened.unwrap(), b"payload");
                } else {
                    assert!(matches!(opened, Err(Error::DecryptError)));
                    assert_eq!(&packet[..7], &[0; 7]);
                }
            }
            let result = key
                .decrypt_in_place(5, b"header", &mut packet.clone())
                .is_ok();
            assert_eq!(result, path_id == 0);
        }
    }

    #[test]
    fn crypto_error_codes() {
        // RFC 9001 §4.8 and §8: the codes the RFC names.
        assert_eq!(
            crypto_error_code(AlertDescription::NoApplicationProtocol),
            0x0178
        );
        assert_eq!(
            crypto_error_code(AlertDescription::MissingExtension),
            0x016d
        );
        assert_eq!(
            crypto_error_code(AlertDescription::HandshakeFailure),
            0x0128
        );
        assert_eq!(
            crypto_error_code(AlertDescription::UnexpectedMessage),
            0x010a
        );
        assert_eq!(
            alert_from_crypto_error(0x0178),
            Some(AlertDescription::NoApplicationProtocol)
        );
        assert_eq!(alert_from_crypto_error(0x00ff), None);
        assert_eq!(alert_from_crypto_error(0x0200), None);
    }
}
