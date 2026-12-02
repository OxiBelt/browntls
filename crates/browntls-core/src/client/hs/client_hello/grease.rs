//! The GREASE values of a ClientHello (RFC 8701 §3).

use alloc::vec::Vec;

use crate::enums::{CipherSuite, ProtocolVersion, SignatureScheme};
use crate::msgs::enums::{NamedGroup, PskKeyExchangeMode};
use crate::msgs::grease::GreaseValues;
use crate::msgs::handshake::{ClientExtensions, HelloRetryRequest, KeyShareEntry};

/// Puts the GREASE values (RFC 8701 §3) into the ClientHello, each first in
/// its list. After a HelloRetryRequest that names a group, the key share
/// list must hold exactly one share for that group (RFC 9846 §4.2.2), so no
/// GREASE share goes into that second ClientHello.
pub(super) fn add_grease(
    grease: &GreaseValues,
    retryreq: Option<&HelloRetryRequest>,
    cipher_suites: &mut Vec<CipherSuite>,
    exts: &mut ClientExtensions,
) {
    cipher_suites.insert(0, CipherSuite::Unknown(grease.cipher_suite));
    if let Some(groups) = &mut exts.named_groups {
        groups.insert(0, NamedGroup::Unknown(grease.group));
    }
    let hrr_named_group = retryreq.is_some_and(|rr| rr.extensions.key_share.is_some());
    if let Some(shares) = &mut exts.key_shares
        && !hrr_named_group
    {
        // RFC 8701 §3: a GREASE key share carries a single byte.
        shares.insert(
            0,
            KeyShareEntry::new(NamedGroup::Unknown(grease.group), &[0]),
        );
    }
    if let Some(schemes) = &mut exts.signature_schemes {
        schemes.insert(0, SignatureScheme::Unknown(grease.signature_scheme));
    }
    if let Some(versions) = &mut exts.supported_versions {
        versions.insert(0, ProtocolVersion::Unknown(grease.version));
    }
    if let Some(modes) = &mut exts.psk_modes {
        modes.insert(0, PskKeyExchangeMode::Unknown(grease.psk_mode));
    }
    exts.grease_first = Some(grease.first_extension);
    exts.grease_last = Some(grease.last_extension);
}
