// Shared cases, included by `tests/supplemental_data.rs` (RustCrypto
// provider) and `tests/supplemental_data_native.rs` (native provider): the
// SupplementalData message (RFC 4680) in TLS 1.2 and the extensions that
// use it. Provider items are reached through the including target's `prov`
// module.

use std::sync::Arc;

use browntls_core::client::ResolvesClientCert;
use browntls_core::sign::CertifiedKey;
use browntls_core::supplemental::UpnDomainHint;
use browntls_core::{
    ClientConfig, ClientConnection, Error, HandshakeKind, HandshakeType, PeerMisbehaved,
    ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion, version,
};
use common::hello_wire::*;
use common::*;

const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_UNSUPPORTED_EXTENSION: u8 = 110;

/// `user_mapping` (RFC 4681 §2).
const EXT_USER_MAPPING: u16 = 6;
/// Handshake message types (RFC 5246 §7.4).
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const CLIENT_KEY_EXCHANGE: u8 = 16;

static TLS12: [&SupportedProtocolVersion; 1] = [&version::TLS12];
static TLS13: [&SupportedProtocolVersion; 1] = [&version::TLS13];
static BOTH: [&SupportedProtocolVersion; 2] = [&version::TLS13, &version::TLS12];

include!("supplemental_data/wire.rs");
include!("supplemental_data/plumbing.rs");
include!("supplemental_data/user_mapping.rs");
include!("supplemental_data/authz.rs");
