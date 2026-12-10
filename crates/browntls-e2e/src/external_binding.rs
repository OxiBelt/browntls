//! External session and identity binding (RFC 8844): the
//! `external_id_hash` and `external_session_id` extensions.
//!
//! ```text
//! both --external-id-hash HEX|empty          own hash (empty by default)
//!      --external-session-id TEXT            own tls-id
//!      --peer-external-id-hash HEX|empty     the peer's expected hash
//!      --peer-external-session-id TEXT       the peer's expected tls-id
//!      --external-binding-required           refuse a peer without them
//! ```
//!
//! Any of these options gives the configuration an `ExternalBinding`.
//! `HEX` is the 32-octet SHA-256 of an identity assertion. The blocking
//! `connection` events then report `peer_external_id_hash` (`none`,
//! `empty` or the hash in hex) and `peer_external_session_id` (`none` or
//! the text).

use browntls::external_binding::{ExternalBinding, ExternalIdHash, ExternalSessionId};
use browntls::{ClientConfig, CommonState, ServerConfig};

use super::output::Value;
use super::{Options, Result};

/// The options of this module, in [`Options`].
#[derive(Debug, Default)]
pub(crate) struct BindingOptions {
    pub(crate) id_hash: Option<String>,
    pub(crate) session_id: Option<String>,
    pub(crate) peer_id_hash: Option<String>,
    pub(crate) peer_session_id: Option<String>,
    pub(crate) required: bool,
}

impl BindingOptions {
    fn enabled(&self) -> bool {
        self.id_hash.is_some()
            || self.session_id.is_some()
            || self.peer_id_hash.is_some()
            || self.peer_session_id.is_some()
            || self.required
    }
}

/// Lower-case hex of `bytes`.
pub(super) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of a hex string, `None` if it is not one.
pub(super) fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn id_hash(flag: &str, value: &str) -> Result<ExternalIdHash> {
    if value == "empty" {
        return Ok(ExternalIdHash::EMPTY);
    }
    let bytes = from_hex(value).ok_or_else(|| format!("{flag}: not hex"))?;
    let digest: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{flag}: a SHA-256 hash has 32 octets"))?;
    Ok(ExternalIdHash::from_sha256(digest))
}

fn session_id(flag: &str, value: &str) -> Result<ExternalSessionId> {
    ExternalSessionId::new(value.as_bytes()).map_err(|e| format!("{flag}: {e}"))
}

fn binding(o: &Options) -> Result<Option<ExternalBinding>> {
    let b = &o.external_binding;
    if !b.enabled() {
        return Ok(None);
    }
    let mut binding = ExternalBinding::default();
    if let Some(v) = &b.id_hash {
        binding.id_hash = Some(id_hash("--external-id-hash", v)?);
    }
    if let Some(v) = &b.session_id {
        binding.session_id = Some(session_id("--external-session-id", v)?);
    }
    if let Some(v) = &b.peer_id_hash {
        binding.peer_id_hash = Some(id_hash("--peer-external-id-hash", v)?);
    }
    if let Some(v) = &b.peer_session_id {
        binding.peer_session_id = Some(session_id("--peer-external-session-id", v)?);
    }
    binding.require_peer_support = b.required;
    Ok(Some(binding))
}

pub(super) fn client(o: &Options, config: &mut ClientConfig) -> Result<()> {
    config.external_binding = binding(o)?;
    Ok(())
}

pub(super) fn server(o: &Options, config: &mut ServerConfig) -> Result<()> {
    config.external_binding = binding(o)?;
    Ok(())
}

/// The `connection` event's fields, with a binding.
pub(super) fn fields(o: &Options, conn: &CommonState) -> Vec<(&'static str, Value)> {
    if !o.external_binding.enabled() {
        return Vec::new();
    }
    let hash = match conn.peer_external_id_hash() {
        None => "none".to_owned(),
        Some(h) if h.is_empty() => "empty".to_owned(),
        Some(h) => to_hex(h.as_bytes()),
    };
    let id = conn.peer_external_session_id().map_or_else(
        || "none".to_owned(),
        |id| String::from_utf8_lossy(id.as_bytes()).into_owned(),
    );
    vec![
        ("peer_external_id_hash", hash.into()),
        ("peer_external_session_id", id.into()),
    ]
}
