//! `--srtp PROFILE[,PROFILE...]` of `dtls-client` and `dtls-server`:
//! DTLS-SRTP (RFC 5764), offered in that order of preference or accepted.
//! Each `connection` event then reports `srtp_profile` (or `none`) and,
//! once negotiated, `srtp_keying_material`: the hex exporter output of
//! RFC 5764 §4.2, as `openssl s_client -keymatexport EXTRACTOR-dtls_srtp`
//! prints it.

use browntls::SideData;
use browntls::dtls::{ConnectionCommon, SrtpProtectionProfile, SrtpSettings};

use super::{Options, Result, Value};

const PROFILES: [SrtpProtectionProfile; 6] = [
    SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80,
    SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_32,
    SrtpProtectionProfile::SRTP_NULL_HMAC_SHA1_80,
    SrtpProtectionProfile::SRTP_NULL_HMAC_SHA1_32,
    SrtpProtectionProfile::SRTP_AEAD_AES_128_GCM,
    SrtpProtectionProfile::SRTP_AEAD_AES_256_GCM,
];

/// The `--srtp` settings, if any.
pub(super) fn settings(options: &Options) -> Result<Option<SrtpSettings>> {
    let Some(list) = &options.srtp else {
        return Ok(None);
    };
    let profiles = list
        .split(',')
        .map(|name| {
            PROFILES
                .into_iter()
                .find(|p| format!("{p:?}") == name)
                .ok_or_else(|| format!("unknown SRTP profile {name:?}"))
        })
        .collect::<Result<Vec<_>>>()?;
    SrtpSettings::new(&profiles)
        .map(Some)
        .map_err(|error| error.to_string())
}

/// The `connection` event fields of `--srtp`, read before the connection
/// closes.
pub(super) fn fields<D: SideData>(
    conn: &ConnectionCommon<D>,
    options: &Options,
) -> Result<Vec<(&'static str, Value)>> {
    if options.srtp.is_none() {
        return Ok(Vec::new());
    }
    let Some(profile) = conn.srtp_protection_profile() else {
        return Ok(vec![("srtp_profile", "none".into())]);
    };
    let keys = conn
        .srtp_keying_material()
        .map_err(|error| format!("SRTP keys: {error}"))?;
    Ok(vec![
        ("srtp_profile", format!("{profile:?}").into()),
        (
            "srtp_keying_material",
            super::quic_wire::hex(keys.as_bytes()).into(),
        ),
    ])
}
