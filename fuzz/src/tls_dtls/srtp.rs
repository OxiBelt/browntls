//! DTLS-SRTP (RFC 5764) programs: fuzz-chosen profile lists and MKIs on
//! both sides, a DTLS 1.2 or 1.3 handshake, and optionally damaged
//! `use_srtp` bodies in the client's offer or (DTLS 1.2, where it is in the
//! clear) the server's answer.
//!
//! Checked properties: settings refuse empty, unknown or repeated profiles
//! and MKIs over 255 bytes; an undamaged handshake completes and selects
//! the client's first profile the server supports (§4.1.1), with the MKI
//! echoed only when the server accepts it (§4.1.3); both sides then derive
//! the same keys, equal to the exporter with the label
//! `EXTRACTOR-dtls_srtp` and no context, split as §4.2 lays them out; a
//! damaged body never panics, and any handshake that still completes ends
//! with both sides in agreement.

use browntls_core::dtls::{self, SrtpKeyingMaterial, SrtpProtectionProfile, SrtpSettings};
use browntls_core::{Error, ProtocolVersion, SideData};

use super::{PEER, START, setup};
use crate::input::Input;

pub(super) const PREFIX: &[u8] = b"\xffSRTP\0";

/// The registry (RFC 5764 §4.1.2, RFC 7714 §14.2), then an unknown value.
const PROFILES: [SrtpProtectionProfile; 6] = [
    SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_80,
    SrtpProtectionProfile::SRTP_AES128_CM_HMAC_SHA1_32,
    SrtpProtectionProfile::SRTP_NULL_HMAC_SHA1_80,
    SrtpProtectionProfile::SRTP_NULL_HMAC_SHA1_32,
    SrtpProtectionProfile::SRTP_AEAD_AES_128_GCM,
    SrtpProtectionProfile::SRTP_AEAD_AES_256_GCM,
];

/// The master key and salt lengths of each profile in [`PROFILES`].
const LENGTHS: [(usize, usize); 6] = [(16, 14), (16, 14), (16, 14), (16, 14), (16, 12), (32, 12)];

const LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

pub(super) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for version in 0..2 {
        for provider in 0..2 {
            for damage in 0..3 {
                let mut seed = PREFIX.to_vec();
                // Version, provider, cookies, damage; the client offers
                // AEAD_256 then CM_80 with a 2-byte MKI, the server
                // supports CM_80 and AEAD_256 and accepts the MKI; then
                // the damage mask.
                seed.extend_from_slice(&[version, provider, 1, damage]);
                seed.extend_from_slice(&[1, 2, 5, 0, 2, 0xab, 0xcd]);
                seed.extend_from_slice(&[1, 2, 0, 5, 0, 1]);
                seed.extend_from_slice(&[0x80, 0x01, 0x40]);
                seeds.push(seed);
            }
        }
    }
    // No profile in common; NULL profiles; SRTP off on either side; a
    // repeated profile, which the settings refuse.
    for (client, server) in [
        (&[1, 1, 1, 0][..], &[1, 1, 0, 0, 0][..]),
        (&[1, 1, 2, 0], &[1, 2, 2, 3, 0, 0]),
        (&[0], &[1, 1, 0, 0, 0]),
        (&[1, 1, 0, 0], &[0]),
        (&[1, 2, 0, 0], &[1, 1, 0, 0, 0]),
    ] {
        let mut seed = PREFIX.to_vec();
        seed.extend_from_slice(&[0, 0, 0, 0]);
        seed.extend_from_slice(client);
        seed.extend_from_slice(server);
        seeds.push(seed);
    }
    seeds
}

/// One side's settings and what they hold (the settings keep their fields
/// private).
struct Chosen {
    srtp: SrtpSettings,
    profiles: Vec<SrtpProtectionProfile>,
    mki: Vec<u8>,
    accepted: bool,
}

/// Fuzz-chosen settings, or `None` with SRTP off. A list the settings
/// refuse (repeats, an unknown value) leaves SRTP off too.
fn settings(input: &mut Input, server: bool) -> Option<Chosen> {
    if !input.bool() {
        return None;
    }
    let count = input.choose(PROFILES.len() + 1);
    let mut profiles = Vec::with_capacity(count);
    for _ in 0..count {
        let index = input.choose(PROFILES.len() + 1);
        profiles.push(match PROFILES.get(index) {
            Some(profile) => *profile,
            None => SrtpProtectionProfile::from(input.u16()),
        });
    }
    let distinct = profiles
        .iter()
        .enumerate()
        .all(|(i, p)| !profiles[..i].contains(p));
    let known = profiles.iter().all(|p| PROFILES.contains(p));
    let valid = !profiles.is_empty() && known && distinct;
    let srtp = match SrtpSettings::new(&profiles) {
        Ok(srtp) => {
            assert!(valid, "{profiles:?} accepted");
            srtp
        }
        Err(Error::General(_)) => {
            assert!(!valid, "{profiles:?} refused");
            return None;
        }
        Err(other) => panic!("{other:?}"),
    };
    assert!(srtp.clone().with_mki(&[0; 256]).is_err());
    let mki = input.short_field().to_vec();
    let srtp = srtp.with_mki(&mki).expect("an MKI of at most 255 bytes");
    let accepted = server && input.bool();
    Some(Chosen {
        srtp: srtp.with_mki_accepted(accepted),
        profiles,
        mki,
        accepted,
    })
}

pub(super) fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let v12 = input.bool();
    let rustcrypto = input.bool();
    let cookies = input.bool();
    let mode = input.choose(3);
    let client_srtp = settings(&mut input, false);
    let server_srtp = settings(&mut input, true);
    let side = setup::Side {
        rustcrypto,
        suites: 0xff,
        versions: if v12 { 2 } else { 0 },
    };
    let choice = setup::Choice {
        client: side,
        server: side,
        key_type: 0,
        server_group: None,
        cookies: true,
        defer: false,
    };
    let configs = setup::configs(&choice);
    let (Some(client_config), Some(server_config)) = (configs.client, configs.server) else {
        panic!("DTLS configurations");
    };
    let version = match v12 {
        true => dtls::Versions::V1_2,
        false => dtls::Versions::V1_3,
    };
    let with = |chosen: &Option<Chosen>| {
        let settings = dtls::Settings::default().with_versions(version);
        match chosen {
            Some(chosen) => settings.with_srtp(chosen.srtp.clone()),
            None => settings,
        }
    };
    let mut client = dtls::ClientConnection::new_with_settings(
        client_config,
        setup::localhost(),
        with(&client_srtp),
    )
    .unwrap();
    let mut server = match cookies {
        true => dtls::ServerConnection::new_with_settings(server_config, PEER, with(&server_srtp)),
        false => dtls::ServerConnection::new_without_cookie_exchange_with_settings(
            server_config,
            PEER,
            with(&server_srtp),
        ),
    }
    .unwrap();
    assert!(matches!(
        client.srtp_keying_material(),
        Err(Error::HandshakeNotComplete)
    ));
    assert_eq!(client.srtp_protection_profile(), None);
    assert_eq!(client.srtp_mki(), None);
    // The extensions as each side encodes them: the offer, and the answer
    // an undamaged handshake carries.
    let expected = select(client_srtp.as_ref(), server_srtp.as_ref());
    let offer = client_srtp.as_ref().map(|c| extension(&c.profiles, &c.mki));
    let answer = expected.as_ref().map(|(p, mki)| extension(&[*p], mki));
    let (mut to_server, mut to_client) = (None, None);
    match (mode, offer, answer) {
        (1, Some(offer), _) => to_server = Some((offer, input.bytes(64).to_vec())),
        (2, _, Some(answer)) if v12 => to_client = Some((answer, input.bytes(64).to_vec())),
        _ => {}
    }
    let damaged = to_server.is_some() || to_client.is_some();
    let completed = handshake(&mut client, &mut server, &to_server, &to_client);
    if !damaged {
        assert!(completed, "an undamaged DTLS-SRTP handshake");
        let expected_version = match v12 {
            true => ProtocolVersion::DTLSv1_2,
            false => ProtocolVersion::DTLSv1_3,
        };
        assert_eq!(client.protocol_version(), Some(expected_version));
        let (profile, mki) = expected.unzip();
        assert_eq!(client.srtp_protection_profile(), profile);
        assert_eq!(server.srtp_protection_profile(), profile);
        let mki = mki.filter(|mki| !mki.is_empty());
        assert_eq!(client.srtp_mki(), mki.as_deref());
        assert_eq!(server.srtp_mki(), mki.as_deref());
    }
    if !completed {
        return;
    }
    assert_eq!(
        client.srtp_protection_profile(),
        server.srtp_protection_profile()
    );
    assert_eq!(client.srtp_mki(), server.srtp_mki());
    let (keys, server_keys) = match (client.srtp_keying_material(), server.srtp_keying_material()) {
        (Ok(keys), Ok(server_keys)) => (keys, server_keys),
        (Err(Error::General(_)), Err(Error::General(_))) => {
            assert_eq!(client.srtp_protection_profile(), None);
            return;
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(keys.as_bytes(), server_keys.as_bytes());
    check(&client, &keys);
    check(&server, &server_keys);
}

/// What RFC 5764 §4.1.1 and §4.1.3 make the server select: the client's
/// first profile it supports, and the client's MKI if it accepts it.
fn select(
    client: Option<&Chosen>,
    server: Option<&Chosen>,
) -> Option<(SrtpProtectionProfile, Vec<u8>)> {
    let (client, server) = (client?, server?);
    let profile = client
        .profiles
        .iter()
        .find(|profile| server.profiles.contains(profile))?;
    let mki = match server.accepted {
        true => client.mki.clone(),
        false => Vec::new(),
    };
    Some((*profile, mki))
}

/// A `use_srtp` extension as it appears on the wire (RFC 5764 §4.1.1).
fn extension(profiles: &[SrtpProtectionProfile], mki: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&(2 * profiles.len() as u16).to_be_bytes());
    for profile in profiles {
        data.extend_from_slice(&u16::from(*profile).to_be_bytes());
    }
    data.push(mki.len() as u8);
    data.extend_from_slice(mki);
    let mut extension = vec![0, 14];
    extension.extend_from_slice(&(data.len() as u16).to_be_bytes());
    extension.extend_from_slice(&data);
    extension
}

/// XORs `mask` into the body of every copy of `extension` in `datagram`.
fn damage(datagram: &mut [u8], damage: &Option<(Vec<u8>, Vec<u8>)>) {
    let Some((extension, mask)) = damage else {
        return;
    };
    let mut at = 0;
    while let Some(found) = datagram[at..]
        .windows(extension.len())
        .position(|w| w == &extension[..])
    {
        let start = at + found + 4;
        for (byte, mask) in datagram[start..at + found + extension.len()]
            .iter_mut()
            .zip(mask)
        {
            *byte ^= mask;
        }
        at += found + extension.len();
    }
}

/// Runs the handshake over a lossless network, damaging datagrams on their
/// way; whether it completed on both sides.
fn handshake(
    client: &mut dtls::ClientConnection,
    server: &mut dtls::ServerConnection,
    to_server: &Option<(Vec<u8>, Vec<u8>)>,
    to_client: &Option<(Vec<u8>, Vec<u8>)>,
) -> bool {
    let now = START;
    for _ in 0..32 {
        let mut moved = false;
        let mut out = Vec::new();
        while client.write_datagram(&mut out, now).unwrap() {
            damage(&mut out, to_server);
            if server.read_datagram(&mut out, now).is_err() {
                return false;
            }
            out.clear();
            moved = true;
        }
        while server.write_datagram(&mut out, now).unwrap() {
            damage(&mut out, to_client);
            if client.read_datagram(&mut out, now).is_err() {
                return false;
            }
            out.clear();
            moved = true;
        }
        if !moved {
            break;
        }
    }
    !client.is_handshaking() && !server.is_handshaking()
}

/// The keys of one side: the exporter's output, split per RFC 5764 §4.2.
fn check<D: SideData>(conn: &dtls::ConnectionCommon<D>, keys: &SrtpKeyingMaterial) {
    let profile = keys.profile();
    assert_eq!(Some(profile), conn.srtp_protection_profile());
    assert!(!format!("{keys:?}").contains(&format!("{:?}", keys.as_bytes())));
    let index = PROFILES.iter().position(|p| *p == profile).unwrap();
    let (key, salt) = LENGTHS[index];
    let mut direct = vec![0; 2 * (key + salt)];
    conn.export_keying_material(&mut direct, LABEL, None)
        .unwrap();
    assert_eq!(keys.as_bytes(), direct);
    let parts = [
        keys.client_write_master_key(),
        keys.server_write_master_key(),
        keys.client_write_master_salt(),
        keys.server_write_master_salt(),
    ];
    assert_eq!(parts.map(<[u8]>::len), [key, key, salt, salt]);
    assert_eq!(parts.concat(), direct);
    assert!(!profile.as_str().unwrap_or_default().is_empty());
    assert_eq!(profile.to_array(), u16::from(profile).to_be_bytes());
}

#[cfg(test)]
mod tests {
    #[test]
    fn srtp_seeds_replay() {
        let seeds = super::seeds();
        assert_eq!(seeds.len(), 17);
        for seed in seeds {
            super::super::run(&seed);
        }
    }
}
