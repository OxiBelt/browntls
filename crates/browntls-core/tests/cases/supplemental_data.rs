// Shared cases, included by `tests/supplemental_data.rs` (RustCrypto
// provider) and `tests/supplemental_data_native.rs` (native provider): the
// SupplementalData message (RFC 4680) in TLS 1.2 and the extensions that
// use it. Provider items are reached through the including target's `prov`
// module.

use std::sync::Arc;

use browntls_core::{
    ClientConfig, ClientConnection, Error, HandshakeType, ServerConfig, ServerConnection,
    SupportedProtocolVersion, version,
};
use common::hello_wire::*;
use common::*;

const ALERT_UNEXPECTED_MESSAGE: u8 = 10;

static TLS12: [&SupportedProtocolVersion; 1] = [&version::TLS12];

include!("supplemental_data/wire.rs");
include!("supplemental_data/plumbing.rs");
