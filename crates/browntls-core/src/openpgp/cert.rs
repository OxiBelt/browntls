//! Transferable public keys (RFC 9580 §10.1): their structure and the
//! validation of one key for TLS authentication.

use alloc::vec::Vec;

use browntls_pki::{SubjectPublicKeyInfoDer, UnixTime};

use super::key::Key;
use super::packet::{self, tag};
use super::signature::{FLAG_AUTHENTICATE, Signature, sig_type};
use super::{
    Fingerprint, KeyId, MAX_SIGNATURE_VERIFICATIONS, OpenPgpError, OpenPgpHashes,
    PublicKeyAlgorithm,
};
use crate::webpki::WebPkiSupportedAlgorithms;

/// A transferable public key, parsed: every key packet decoded and
/// fingerprinted, the packet sequence checked against RFC 9580 §10.1. No
/// signature has been verified; see [`Self::validate`].
#[derive(Clone, Debug)]
pub struct OpenPgpCertificate {
    raw: Vec<u8>,
    primary: Key,
    /// Signatures directly after the primary key (revocations, direct key
    /// signatures), as body ranges of `raw`.
    primary_sigs: Vec<(usize, usize)>,
    user_ids: Vec<Component>,
    subkeys: Vec<(Key, Vec<(usize, usize)>)>,
}

/// A user ID with its signatures.
#[derive(Clone, Debug)]
struct Component {
    data: (usize, usize),
    sigs: Vec<(usize, usize)>,
}

impl OpenPgpCertificate {
    /// Parses `bytes` (the binary format, not ASCII armor), computing the
    /// fingerprints with `hashes`.
    ///
    /// The first packet must be a version 4 or 6 public key; then come its
    /// signatures, user IDs and user attributes with theirs, and public
    /// subkeys with theirs (§10.1). Trust, marker and padding packets and
    /// unknown non-critical packets (types 40 to 63, §4.3) are skipped;
    /// secret key packets and any other packet type are malformed. User
    /// attributes are skipped with their signatures.
    pub fn parse(bytes: &[u8], hashes: &OpenPgpHashes) -> Result<Self, OpenPgpError> {
        let packets = packet::split(bytes)?;
        let mut packets = packets.iter();
        let first = packets
            .next()
            .filter(|p| p.tag == tag::PUBLIC_KEY)
            .ok_or(OpenPgpError::Malformed("no primary public key"))?;
        let primary = Key::parse(&bytes[first.start..first.end], hashes)?;
        let mut out = Self {
            raw: bytes.to_vec(),
            primary,
            primary_sigs: Vec::new(),
            user_ids: Vec::new(),
            subkeys: Vec::new(),
        };
        // Where the next signature belongs.
        enum Into {
            Primary,
            UserId,
            Skipped,
            Subkey,
        }
        let mut into = Into::Primary;
        for p in packets {
            let range = (p.start, p.end);
            match p.tag {
                tag::SIGNATURE => match into {
                    Into::Primary => out.primary_sigs.push(range),
                    Into::UserId => {
                        if let Some(uid) = out.user_ids.last_mut() {
                            uid.sigs.push(range);
                        }
                    }
                    Into::Subkey => {
                        if let Some((_, sigs)) = out.subkeys.last_mut() {
                            sigs.push(range);
                        }
                    }
                    Into::Skipped => {}
                },
                tag::USER_ID | tag::USER_ATTRIBUTE => {
                    if !out.subkeys.is_empty() {
                        return Err(OpenPgpError::Malformed("user ID after a subkey"));
                    }
                    if p.tag == tag::USER_ID {
                        out.user_ids.push(Component {
                            data: range,
                            sigs: Vec::new(),
                        });
                        into = Into::UserId;
                    } else {
                        into = Into::Skipped;
                    }
                }
                tag::PUBLIC_SUBKEY => {
                    let key = Key::parse(&bytes[p.start..p.end], hashes)?;
                    // §10.1.5: subkeys share the primary key's version.
                    if key.version != out.primary.version {
                        return Err(OpenPgpError::Malformed("subkey version"));
                    }
                    out.subkeys.push((key, Vec::new()));
                    into = Into::Subkey;
                }
                tag::TRUST | tag::MARKER | tag::PADDING | 40..=63 => {}
                tag::SECRET_KEY | tag::SECRET_SUBKEY => {
                    return Err(OpenPgpError::Malformed("secret key material"));
                }
                _ => return Err(OpenPgpError::Malformed("unexpected packet")),
            }
        }
        Ok(out)
    }

    /// The certificate as parsed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The primary key's fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.primary.fingerprint
    }

    /// The key IDs of the primary key and every subkey, in order.
    pub fn key_ids(&self) -> Vec<KeyId> {
        core::iter::once(self.primary.key_id)
            .chain(self.subkeys.iter().map(|(k, _)| k.key_id))
            .collect()
    }

    /// Checks the key `key_id` names for TLS authentication, at `now`
    /// (`None` skips every expiry check), verifying signatures with
    /// `algorithms`. See the [module documentation](super) for the rules.
    pub fn validate(
        &self,
        key_id: KeyId,
        algorithms: &WebPkiSupportedAlgorithms,
        hashes: &OpenPgpHashes,
        now: Option<UnixTime>,
    ) -> Result<OpenPgpPeer, OpenPgpError> {
        let mut v = Validation {
            cert: self,
            algs: algorithms.all,
            hashes,
            now: now.map(|t| t.as_secs()),
            budget: MAX_SIGNATURE_VERIFICATIONS,
        };
        let primary = &self.primary;
        let subkey = match (
            primary.key_id == key_id,
            self.subkeys
                .iter()
                .filter(|(k, _)| k.key_id == key_id)
                .count(),
        ) {
            (true, 0) => None,
            (false, 1) => self.subkeys.iter().find(|(k, _)| k.key_id == key_id),
            _ => return Err(OpenPgpError::UnknownKeyId),
        };
        let selected = subkey.map_or(primary, |(k, _)| k);
        let spki = selected
            .spki
            .clone()
            .ok_or(OpenPgpError::UnsupportedAlgorithm)?;

        // Revocations end everything, verified or not.
        if self
            .sigs(&self.primary_sigs)?
            .iter()
            .any(|s| s.sig_type == sig_type::KEY_REVOCATION)
        {
            return Err(OpenPgpError::Revoked);
        }
        let governing = v.primary_self_signature()?;
        v.check_key_expiry(primary, &governing)?;

        let flags = match subkey {
            None => governing.key_flags,
            Some((key, sigs)) => {
                let sigs = self.sigs(sigs)?;
                if sigs
                    .iter()
                    .any(|s| s.sig_type == sig_type::SUBKEY_REVOCATION)
                {
                    return Err(OpenPgpError::Revoked);
                }
                let binding = v.subkey_binding(key, &sigs)?;
                v.check_key_expiry(key, &binding)?;
                binding.key_flags
            }
        };
        if flags.is_none_or(|f| f & FLAG_AUTHENTICATE == 0) {
            return Err(OpenPgpError::NotForAuthentication);
        }
        // Last, within what is left of the budget: a user ID it cannot
        // check is left out, never reported unchecked.
        let user_ids = v.bound_user_ids();
        Ok(OpenPgpPeer {
            certificate: self.raw.clone(),
            fingerprint: primary.fingerprint,
            key_id,
            key_fingerprint: selected.fingerprint,
            algorithm: selected.algorithm,
            user_ids,
            spki,
        })
    }

    fn sigs(&self, ranges: &[(usize, usize)]) -> Result<Vec<Signature<'_>>, OpenPgpError> {
        ranges
            .iter()
            .map(|(start, end)| Signature::parse(&self.raw[*start..*end]))
            .collect()
    }
}

/// Signature checks for one validation, within a verification budget.
struct Validation<'a> {
    cert: &'a OpenPgpCertificate,
    algs: &'a [&'static dyn browntls_pki::SignatureVerificationAlgorithm],
    hashes: &'a OpenPgpHashes,
    now: Option<u64>,
    budget: usize,
}

impl<'a> Validation<'a> {
    /// Verifies `sig` by `issuer` over `data`, counting it against the
    /// budget.
    fn verify(
        &mut self,
        sig: &Signature<'_>,
        issuer: &Key,
        data: &[u8],
    ) -> Result<(), OpenPgpError> {
        if self.budget == 0 {
            return Err(OpenPgpError::TooLarge);
        }
        self.budget -= 1;
        if sig.expired_or_undated(self.now) {
            return Err(OpenPgpError::Malformed("signature expired or undated"));
        }
        sig.verify(issuer, data, self.algs, self.hashes)
    }

    /// The most recent valid signature among `candidates`, or the error to
    /// report: a refused hash when that is why none is valid, the budget
    /// when it ran out, `missing` otherwise.
    fn newest_valid<'s>(
        &mut self,
        candidates: impl Iterator<Item = (&'s Signature<'a>, Vec<u8>, &'s Key)>,
        missing: OpenPgpError,
    ) -> Result<&'s Signature<'a>, OpenPgpError>
    where
        'a: 's,
    {
        let mut best: Option<&'s Signature<'a>> = None;
        let mut error = missing;
        for (sig, data, issuer) in candidates {
            match self.verify(sig, issuer, &data) {
                Ok(()) => {
                    if best.is_none_or(|b| b.creation_time <= sig.creation_time) {
                        best = Some(sig);
                    }
                }
                Err(e @ (OpenPgpError::TooLarge | OpenPgpError::WeakHash)) => error = e,
                Err(_) => {}
            }
        }
        best.ok_or(error)
    }

    /// The primary key's governing self-signature: its most recent valid
    /// direct key signature, or (version 4 only) its most recent valid
    /// user ID self-certification.
    fn primary_self_signature(&mut self) -> Result<Signature<'a>, OpenPgpError> {
        let cert = self.cert;
        let primary = &cert.primary;
        let mut key_data = Vec::new();
        primary.hash_prefix(&mut key_data);
        let direct = cert.sigs(&cert.primary_sigs)?;
        let found = self
            .newest_valid(
                direct
                    .iter()
                    .filter(|s| s.sig_type == sig_type::DIRECT_KEY && s.may_be_issued_by(primary))
                    .map(|s| (s, key_data.clone(), primary)),
                OpenPgpError::MissingSelfSignature,
            )
            .cloned();
        match found {
            Ok(sig) => return Ok(sig),
            Err(OpenPgpError::MissingSelfSignature) if primary.version == 4 => {}
            Err(e) => return Err(e),
        }
        let mut uid_sigs = Vec::new();
        for uid in &cert.user_ids {
            let data = user_id_data(&key_data, &cert.raw[uid.data.0..uid.data.1]);
            for sig in cert.sigs(&uid.sigs)? {
                uid_sigs.push((sig, data.clone()));
            }
        }
        self.newest_valid(
            uid_sigs
                .iter()
                .filter(|(s, _)| is_certification(s.sig_type) && s.may_be_issued_by(primary))
                .map(|(s, data)| (s, data.clone(), primary)),
            OpenPgpError::MissingSelfSignature,
        )
        .cloned()
    }

    /// The user IDs with a valid self-certification and no valid
    /// certification revocation by the primary key, as far as the budget
    /// reaches.
    fn bound_user_ids(&mut self) -> Vec<Vec<u8>> {
        let cert = self.cert;
        let primary = &cert.primary;
        let mut key_data = Vec::new();
        primary.hash_prefix(&mut key_data);
        let mut out = Vec::new();
        for uid in &cert.user_ids {
            let value = &cert.raw[uid.data.0..uid.data.1];
            let data = user_id_data(&key_data, value);
            let Ok(sigs) = cert.sigs(&uid.sigs) else {
                continue;
            };
            let ours = |s: &&Signature<'_>| s.may_be_issued_by(primary);
            let mut revoked = false;
            for sig in sigs
                .iter()
                .filter(ours)
                .filter(|s| s.sig_type == sig_type::CERTIFICATION_REVOCATION)
            {
                revoked |= self.verify(sig, primary, &data).is_ok();
            }
            if revoked {
                continue;
            }
            let certified = self.newest_valid(
                sigs.iter()
                    .filter(ours)
                    .filter(|s| is_certification(s.sig_type))
                    .map(|s| (s, data.clone(), primary)),
                OpenPgpError::MissingSelfSignature,
            );
            match certified {
                Ok(_) => out.push(value.to_vec()),
                Err(OpenPgpError::TooLarge) => break,
                Err(_) => {}
            }
        }
        out
    }

    /// The most recent valid subkey binding signature of `subkey`, which
    /// must embed a valid primary key binding signature by the subkey.
    fn subkey_binding(
        &mut self,
        subkey: &Key,
        sigs: &[Signature<'a>],
    ) -> Result<Signature<'a>, OpenPgpError> {
        let cert = self.cert;
        let primary = &cert.primary;
        let mut data = Vec::new();
        primary.hash_prefix(&mut data);
        subkey.hash_prefix(&mut data);
        let binding = self
            .newest_valid(
                sigs.iter()
                    .filter(|s| {
                        s.sig_type == sig_type::SUBKEY_BINDING && s.may_be_issued_by(primary)
                    })
                    .map(|s| (s, data.clone(), primary)),
                OpenPgpError::MissingBindingSignature,
            )?
            .clone();
        let back = binding
            .embedded
            .map(Signature::parse)
            .transpose()
            .ok()
            .flatten()
            .filter(|s| s.sig_type == sig_type::PRIMARY_KEY_BINDING)
            .ok_or(OpenPgpError::MissingBackSignature)?;
        match self.verify(&back, subkey, &data) {
            Ok(()) => Ok(binding),
            Err(e @ (OpenPgpError::TooLarge | OpenPgpError::WeakHash)) => Err(e),
            Err(_) => Err(OpenPgpError::MissingBackSignature),
        }
    }

    /// Refuses `key` if its governing signature gives it an expiry that
    /// has passed (§5.2.3.13: seconds after the key's creation).
    fn check_key_expiry(&self, key: &Key, governing: &Signature<'_>) -> Result<(), OpenPgpError> {
        match (self.now, governing.key_expiration) {
            (Some(now), Some(validity))
                if validity != 0 && now >= u64::from(key.created) + u64::from(validity) =>
            {
                Err(OpenPgpError::Expired)
            }
            _ => Ok(()),
        }
    }
}

fn is_certification(t: u8) -> bool {
    (sig_type::CERTIFICATION_MIN..=sig_type::CERTIFICATION_MAX).contains(&t)
}

/// The data a user ID certification hashes after the key (§5.2.4): 0xB4,
/// a four-octet length, the user ID.
fn user_id_data(key_data: &[u8], user_id: &[u8]) -> Vec<u8> {
    let mut data = key_data.to_vec();
    data.push(0xb4);
    data.extend_from_slice(
        &u32::try_from(user_id.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    data.extend_from_slice(user_id);
    data
}

/// A peer's OpenPGP certificate that passed [`OpenPgpCertificate::validate`]:
/// what an [`OpenPgpVerifier`](super::OpenPgpVerifier) decides on and what
/// [`CommonState::peer_openpgp`](crate::CommonState::peer_openpgp)
/// reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpPeer {
    certificate: Vec<u8>,
    fingerprint: Fingerprint,
    key_id: KeyId,
    key_fingerprint: Fingerprint,
    algorithm: PublicKeyAlgorithm,
    user_ids: Vec<Vec<u8>>,
    spki: Vec<u8>,
}

impl OpenPgpPeer {
    /// The transferable public key as received (or as resolved from its
    /// fingerprint).
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The primary key's fingerprint: the identity to pin.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The key ID of the key that signs the handshake.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The fingerprint of the key that signs the handshake.
    pub fn key_fingerprint(&self) -> Fingerprint {
        self.key_fingerprint
    }

    /// The algorithm of the key that signs the handshake.
    pub fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    /// The user IDs bound to the primary key by a valid self-signature,
    /// as sent (RFC 9580 §5.11: UTF-8 by convention, not checked).
    pub fn user_ids(&self) -> &[Vec<u8>] {
        &self.user_ids
    }

    /// The key that signs the handshake, as a `SubjectPublicKeyInfo`.
    pub fn subject_public_key_info(&self) -> SubjectPublicKeyInfoDer<'_> {
        SubjectPublicKeyInfoDer::from_slice(&self.spki)
    }
}
