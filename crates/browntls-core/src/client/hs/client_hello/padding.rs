//! The ClientHello `padding` extension (RFC 7685).

use super::super::super::ClientHelloPadding;

/// The four-byte handshake message header: type and 24-bit length.
pub(super) const HANDSHAKE_HEADER_LEN: usize = 4;

/// The length of the `padding` extension body (RFC 7685) for a ClientHello
/// handshake message of `unpadded` bytes, or `None` for no extension.
///
/// Lengths of 256 to 511 bytes are padded to 512, the workaround RFC 7685
/// §4 was written for; an `AtLeast` target is reached first. The extension
/// itself takes four bytes of header.
pub(super) fn padding_len(policy: ClientHelloPadding, unpadded: usize) -> Option<usize> {
    const PROBLEMATIC: core::ops::Range<usize> = 256..512;
    let mut body = match policy {
        ClientHelloPadding::Disabled => return None,
        ClientHelloPadding::AtLeast(target) if unpadded < usize::from(target) => {
            Some((usize::from(target) - unpadded).saturating_sub(4))
        }
        _ => None,
    };
    let padded = unpadded + body.map_or(0, |b| 4 + b);
    if PROBLEMATIC.contains(&padded) {
        let missing = PROBLEMATIC.end - padded;
        body = Some(match body {
            Some(b) => b + missing,
            None => missing.saturating_sub(4),
        });
    }
    body
}
