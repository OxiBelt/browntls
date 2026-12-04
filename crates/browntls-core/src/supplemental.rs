//! Supplemental data (RFC 4680): the TLS 1.2 SupplementalData handshake
//! message, which carries data for the application that the hello
//! extensions of each supplemental data type agreed on.
//!
//! The message exists in TLS 1.2 and earlier only (TLS 1.3 has no
//! SupplementalData), and this crate exchanges it over TLS 1.2 streams,
//! never over DTLS 1.2. It is sent at most once by each side of a full
//! handshake (RFC 4680 §3): the server's directly after its ServerHello,
//! the client's directly after the server's ServerHelloDone, before its
//! Certificate. An abbreviated (resumed) handshake has neither.
//!
//! Received messages are bounded: a SupplementalData message is a
//! handshake message and thus at most 64 KiB, and it may carry at most
//! `MAX_SUPPLEMENTAL_DATA_ENTRIES` entries, each of a type the hello
//! extensions agreed on and none twice.

#[cfg(feature = "tls12")]
pub(crate) mod client;
#[cfg(feature = "tls12")]
pub(crate) mod codec;
#[cfg(feature = "tls12")]
pub(crate) mod handshake;
#[cfg(feature = "tls12")]
pub(crate) mod server;
#[cfg(all(test, feature = "tls12"))]
mod tests;

/// The most entries (`SupplementalDataEntry`) a received SupplementalData
/// message may hold; a message with more is a `decode_error`. Every entry
/// must be of a distinct, negotiated type, so a valid message never comes
/// near this bound.
pub(crate) const MAX_SUPPLEMENTAL_DATA_ENTRIES: usize = 16;
