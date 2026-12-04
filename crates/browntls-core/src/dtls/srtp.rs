//! The DTLS extension that establishes keys for SRTP (`use_srtp`, RFC
//! 5764), for DTLS 1.2 and DTLS 1.3.
//!
//! Off by default: [`Settings::with_srtp`] enables it on one DTLS
//! connection. A client offers its profiles, in preference order, and an
//! optional MKI in every ClientHello; a server that shares a profile picks
//! the first of the client's list that it supports and answers in the
//! ServerHello (DTLS 1.2) or EncryptedExtensions (DTLS 1.3, as the
//! extensions table of RFC 9846 §4.2 places it). Stream TLS and QUIC never
//! send the extension, and a server that has not enabled it ignores it as
//! before. The client's offer, MKI included, is in the clear, also in the
//! outer ClientHello of an Encrypted Client Hello offer.
//!
//! The extension is negotiated afresh in every handshake, resumed or not:
//! nothing of it is stored with a session. After the handshake,
//! [`ConnectionCommon::srtp_keying_material`] exports the SRTP master keys
//! and salts with the exporter label `EXTRACTOR-dtls_srtp` and no context
//! (RFC 5764 §4.2). SRTP itself, and the demultiplexing of SRTP, DTLS and
//! STUN on one port (RFC 7983), are the application's.
//!
//! [`ConnectionCommon::srtp_keying_material`]: super::ConnectionCommon::srtp_keying_material

use alloc::vec::Vec;
use core::fmt;

use super::state::Settings;
use crate::common_state::CommonState;
use crate::enums::AlertDescription;
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::msgs::base::Payload;
use crate::msgs::codec::{Codec, Reader, encode_vec_u16, read_vec_u16};

/// The exporter label of RFC 5764 §4.2.
pub(crate) const EXPORTER_LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

/// The longest MKI the extension carries (`srtp_mki<0..255>`).
const MAX_MKI_LEN: usize = 255;

/// The most profiles a configuration lists: every one registered, once.
const MAX_PROFILES: usize = 6;

enum_builder! {
    /// An SRTP protection profile (IANA "DTLS-SRTP Protection Profiles"):
    /// RFC 5764 §4.1.2 and RFC 7714 §14.2.
    #[repr(u16)]
    #[allow(non_camel_case_types)]
    pub enum SrtpProtectionProfile {
        /// AES-128 counter mode, HMAC-SHA1 with an 80-bit tag.
        SRTP_AES128_CM_HMAC_SHA1_80 => 0x0001,
        /// AES-128 counter mode, HMAC-SHA1 with a 32-bit SRTP tag.
        SRTP_AES128_CM_HMAC_SHA1_32 => 0x0002,
        /// No encryption, HMAC-SHA1 with an 80-bit tag.
        SRTP_NULL_HMAC_SHA1_80 => 0x0005,
        /// No encryption, HMAC-SHA1 with a 32-bit SRTP tag.
        SRTP_NULL_HMAC_SHA1_32 => 0x0006,
        /// AEAD_AES_128_GCM (RFC 7714).
        SRTP_AEAD_AES_128_GCM => 0x0007,
        /// AEAD_AES_256_GCM (RFC 7714).
        SRTP_AEAD_AES_256_GCM => 0x0008,
    }
}

impl SrtpProtectionProfile {
    /// The SRTP master key and master salt lengths in bytes, `None` for a
    /// profile this library does not know.
    ///
    /// RFC 5764 §4.1.2 gives the NULL profiles a cipher key and salt of
    /// zero bits, but the SRTP key derivation (RFC 3711 §4.3) still needs a
    /// master key and salt for the authentication key. Those profiles
    /// therefore export the 128-bit key and 112-bit salt of the AES-CM
    /// ones, which is what the SRTP stack consuming them expects: libsrtp
    /// (`srtp_profile_get_master_key_length` and
    /// `srtp_profile_get_master_salt_length`) and GnuTLS use the same
    /// lengths. This departs from the RFC's table, and wolfSSL, which
    /// exports no key for them, derives different material.
    pub(crate) fn master_lengths(self) -> Option<(usize, usize)> {
        match self {
            Self::SRTP_AES128_CM_HMAC_SHA1_80
            | Self::SRTP_AES128_CM_HMAC_SHA1_32
            | Self::SRTP_NULL_HMAC_SHA1_80
            | Self::SRTP_NULL_HMAC_SHA1_32 => Some((16, 14)),
            // RFC 7714 §14.2: 128- or 256-bit keys, 96-bit salts.
            Self::SRTP_AEAD_AES_128_GCM => Some((16, 12)),
            Self::SRTP_AEAD_AES_256_GCM => Some((32, 12)),
            Self::Unknown(_) => None,
        }
    }
}

/// What a DTLS endpoint offers (client) or accepts (server) of RFC 5764.
///
/// A client offers [`Self::new`]'s profiles in that order of preference,
/// and the MKI of [`Self::with_mki`], if any. A server selects the first
/// profile of the client's list that it lists too, whatever its own order,
/// and answers a client's MKI with the same value only after
/// [`Self::with_mki_accepted`] (RFC 5764 §4.1.3), otherwise with an empty
/// one. NULL-cipher profiles are offered or accepted only when listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrtpSettings {
    profiles: Vec<SrtpProtectionProfile>,
    mki: Vec<u8>,
    mki_accepted: bool,
}

impl SrtpSettings {
    /// Lists the profiles: at least one, each known to this library and
    /// listed once.
    pub fn new(profiles: &[SrtpProtectionProfile]) -> Result<Self, Error> {
        if profiles.is_empty() {
            return Err(local_error("DTLS-SRTP needs at least one profile"));
        }
        for (i, profile) in profiles.iter().enumerate() {
            if profile.master_lengths().is_none() {
                return Err(local_error("unknown DTLS-SRTP protection profile"));
            }
            if profiles[..i].contains(profile) {
                return Err(local_error("DTLS-SRTP profile listed twice"));
            }
        }
        // Every known profile is distinct, so the list is short.
        debug_assert!(profiles.len() <= MAX_PROFILES);
        Ok(Self {
            profiles: profiles.to_vec(),
            mki: Vec::new(),
            mki_accepted: false,
        })
    }

    /// A client's SRTP master key identifier, at most 255 bytes; empty (the
    /// default) for none. RFC 5764 §4.1.3 asks the client to choose a value
    /// that differs from the one of its previous handshake.
    pub fn with_mki(mut self, mki: &[u8]) -> Result<Self, Error> {
        if mki.len() > MAX_MKI_LEN {
            return Err(local_error("a DTLS-SRTP MKI is at most 255 bytes"));
        }
        self.mki = mki.to_vec();
        Ok(self)
    }

    /// Whether a server echoes the client's MKI, saying that the client's
    /// SRTP packets will carry it; by default it answers with an empty MKI.
    pub fn with_mki_accepted(mut self, accepted: bool) -> Self {
        self.mki_accepted = accepted;
        self
    }
}

impl Settings {
    /// Enables DTLS-SRTP (RFC 5764) on this connection. The default settings
    /// neither offer nor accept the extension.
    pub fn with_srtp(mut self, srtp: SrtpSettings) -> Self {
        self.srtp = Some(srtp);
        self
    }
}

/// What a handshake negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) profile: SrtpProtectionProfile,
    /// Empty when no MKI is in use.
    pub(crate) mki: Vec<u8>,
}

/// `UseSRTPData` (RFC 5764 §4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UseSrtpData {
    pub(crate) profiles: Vec<SrtpProtectionProfile>,
    pub(crate) mki: Vec<u8>,
}

impl Codec<'_> for UseSrtpData {
    fn encode(&self, bytes: &mut Vec<u8>) {
        encode_vec_u16(bytes, &self.profiles);
        debug_assert!(self.mki.len() <= MAX_MKI_LEN);
        bytes.push(self.mki.len() as u8);
        bytes.extend_from_slice(&self.mki);
    }

    /// Reads a whole extension body: a list of profiles of at least one
    /// (`<2..2^16-1>`, so never an odd length), an MKI, nothing more.
    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let profiles = read_vec_u16::<SrtpProtectionProfile>(r)?;
        if profiles.is_empty() {
            return Err(InvalidMessage::IllegalEmptyList("SRTPProtectionProfiles"));
        }
        let len = usize::from(u8::read(r)?);
        let mki = r
            .take(len)
            .ok_or(InvalidMessage::MissingData("srtp_mki"))?
            .to_vec();
        r.expect_empty("UseSRTPData")?;
        Ok(Self { profiles, mki })
    }
}

impl UseSrtpData {
    fn parse(body: &Payload<'_>) -> Result<Self, InvalidMessage> {
        Self::read(&mut Reader::init(body.bytes()))
    }
}

/// The client's `use_srtp` extension body, on a DTLS connection that
/// enabled it.
pub(crate) fn client_offer(common: &CommonState) -> Option<Payload<'static>> {
    let srtp = common.dtls.as_deref()?.settings.srtp.as_ref()?;
    let data = UseSrtpData {
        profiles: srtp.profiles.clone(),
        mki: srtp.mki.clone(),
    };
    Some(Payload::new(data.get_encoding()))
}

/// A server's choice from the client's offer, in the handshake of either
/// DTLS version; nothing unless this connection enabled the extension.
/// The extension is selected afresh in every handshake, resumed or not.
pub(crate) fn server_select(
    common: &mut CommonState,
    offer: Option<&Payload<'_>>,
) -> Result<(), Error> {
    let Some(dtls) = common.dtls.as_deref_mut() else {
        return Ok(());
    };
    dtls.srtp = None;
    let (Some(srtp), Some(offer)) = (&dtls.settings.srtp, offer) else {
        return Ok(());
    };
    let offer = match UseSrtpData::parse(offer) {
        Ok(offer) => offer,
        Err(err) => return Err(common.send_fatal_alert(AlertDescription::DecodeError, err)),
    };
    // RFC 5764 §4.1.1: a profile the client offered; without one in
    // common, no answer and the handshake goes on without SRTP.
    let Some(profile) = offer
        .profiles
        .iter()
        .find(|p| srtp.profiles.contains(p))
        .copied()
    else {
        return Ok(());
    };
    // §4.1.3: echo the MKI to use it, or answer an empty one.
    let mki = match srtp.mki_accepted {
        true => offer.mki,
        false => Vec::new(),
    };
    dtls.srtp = Some(Negotiated { profile, mki });
    Ok(())
}

/// The server's `use_srtp` extension body, once it selected a profile.
pub(crate) fn server_answer(common: &CommonState) -> Option<Payload<'static>> {
    let chosen = common.dtls.as_deref()?.srtp.as_ref()?;
    let data = UseSrtpData {
        profiles: alloc::vec![chosen.profile],
        mki: chosen.mki.clone(),
    };
    Some(Payload::new(data.get_encoding()))
}

/// Checks the server's answer (DTLS 1.2 ServerHello, DTLS 1.3
/// EncryptedExtensions) against what the client offered. `unsolicited` is
/// the error of an answer to no offer, for the message that carried it.
pub(crate) fn client_check(
    common: &mut CommonState,
    answer: Option<&Payload<'_>>,
    unsolicited: PeerMisbehaved,
) -> Result<(), Error> {
    let Some(answer) = answer else {
        if let Some(dtls) = common.dtls.as_deref_mut() {
            dtls.srtp = None;
        }
        return Ok(());
    };
    let Some(srtp) = common
        .dtls
        .as_deref()
        .and_then(|dtls| dtls.settings.srtp.as_ref())
    else {
        // Not offered: the generic unsolicited extension checks of both
        // messages run first, so this is a second line of defence.
        return Err(common.send_fatal_alert(AlertDescription::UnsupportedExtension, unsolicited));
    };
    let answer = match UseSrtpData::parse(answer) {
        Ok(answer) => answer,
        Err(err) => return Err(common.send_fatal_alert(AlertDescription::DecodeError, err)),
    };
    // RFC 5764 §4.1.1: a single profile, one we offered.
    let profile = match answer.profiles.as_slice() {
        [profile] if srtp.profiles.contains(profile) => *profile,
        _ => {
            return Err(common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::SelectedUnofferedSrtpProfile,
            ));
        }
    };
    // §4.1.3: an empty MKI, or ours.
    if !answer.mki.is_empty() && answer.mki != srtp.mki {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SrtpMkiMismatch,
        ));
    }
    let mki = answer.mki;
    if let Some(dtls) = common.dtls.as_deref_mut() {
        dtls.srtp = Some(Negotiated { profile, mki });
    }
    Ok(())
}

/// The SRTP master keys and salts of both directions (RFC 5764 §4.2),
/// overwritten with zeros when dropped.
pub struct SrtpKeyingMaterial {
    profile: SrtpProtectionProfile,
    key_len: usize,
    salt_len: usize,
    /// `client_write_SRTP_master_key`, `server_write_SRTP_master_key`,
    /// `client_write_SRTP_master_salt`, `server_write_SRTP_master_salt`.
    material: Vec<u8>,
}

impl SrtpKeyingMaterial {
    /// Splits the `2 * (key_len + salt_len)` bytes of the exporter.
    pub(crate) fn new(
        profile: SrtpProtectionProfile,
        export: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let (key_len, salt_len) = profile
            .master_lengths()
            .ok_or_else(|| local_error("unknown DTLS-SRTP protection profile"))?;
        let mut out = Self {
            profile,
            key_len,
            salt_len,
            material: alloc::vec![0; 2 * (key_len + salt_len)],
        };
        export(&mut out.material)?;
        Ok(out)
    }

    /// The negotiated protection profile these keys are for.
    pub fn profile(&self) -> SrtpProtectionProfile {
        self.profile
    }

    /// The master key that protects the client's SRTP packets.
    pub fn client_write_master_key(&self) -> &[u8] {
        &self.material[..self.key_len]
    }

    /// The master key that protects the server's SRTP packets.
    pub fn server_write_master_key(&self) -> &[u8] {
        &self.material[self.key_len..2 * self.key_len]
    }

    /// The master salt of the client's SRTP packets.
    pub fn client_write_master_salt(&self) -> &[u8] {
        let start = 2 * self.key_len;
        &self.material[start..start + self.salt_len]
    }

    /// The master salt of the server's SRTP packets.
    pub fn server_write_master_salt(&self) -> &[u8] {
        &self.material[2 * self.key_len + self.salt_len..]
    }

    /// The whole exporter output, in the order of RFC 5764 §4.2 (as
    /// `openssl s_client -keymatexport EXTRACTOR-dtls_srtp` prints it).
    pub fn as_bytes(&self) -> &[u8] {
        &self.material
    }
}

impl Drop for SrtpKeyingMaterial {
    fn drop(&mut self) {
        crate::crypto::zeroize_vec(&mut self.material);
    }
}

impl fmt::Debug for SrtpKeyingMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrtpKeyingMaterial")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

fn local_error(message: &'static str) -> Error {
    Error::General(message.into())
}

#[cfg(test)]
mod tests;
