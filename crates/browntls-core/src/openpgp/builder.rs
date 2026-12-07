//! Making a version 4 certificate for signing keys an application holds.

use alloc::vec::Vec;

use browntls_pki::UnixTime;

use super::key::{Key, der_value, material_from_spki};
use super::packet::{tag, write_length, write_mpi, write_packet};
use super::signature::{FLAG_AUTHENTICATE, hash, sig_type};
use super::{OpenPgpError, OpenPgpHashes, PublicKeyAlgorithm};
use crate::enums::SignatureScheme;
use crate::error::Error;
use crate::sign::SigningKey;
use crate::sync::Arc;

/// Key flags: certify, sign, authenticate (RFC 9580 §5.2.3.29).
const FLAGS_PRIMARY: u8 = 0x01 | 0x02 | FLAG_AUTHENTICATE;

/// Builds a version 4 transferable public key (RFC 9580 §10.1.3) from
/// signing keys: a primary key with a direct key self-signature, user IDs
/// with positive self-certifications, and subkeys with binding signatures
/// that embed the subkey's primary key binding signature.
///
/// Every self-signature is dated `created` and uses
/// SHA-256 (SHA-384 for P-384, SHA-512 for P-521). The keys must expose
/// their public half ([`SigningKey::public_key`]) and be RSA, ECDSA on
/// P-256, P-384 or P-521, or Ed25519 (written as EdDSALegacy, algorithm
/// 22, as version 4 keys usually are).
///
/// This makes a certificate to present with an
/// [`OpenPgpCredential`](super::OpenPgpCredential), not a general OpenPGP
/// tool: there is no
/// secret key export and no version 6 output.
#[derive(Debug)]
pub struct OpenPgpCertificateBuilder {
    primary: Arc<dyn SigningKey>,
    created: u32,
    primary_flags: u8,
    expiration: Option<u32>,
    user_ids: Vec<Vec<u8>>,
    subkeys: Vec<(Arc<dyn SigningKey>, u8, bool)>,
    revoked: bool,
}

impl OpenPgpCertificateBuilder {
    /// Starts a certificate for `primary`, created at `created`. The
    /// primary key may certify, sign and authenticate.
    pub fn new(primary: Arc<dyn SigningKey>, created: UnixTime) -> Self {
        Self {
            primary,
            created: u32::try_from(created.as_secs()).unwrap_or(u32::MAX),
            primary_flags: FLAGS_PRIMARY,
            expiration: None,
            user_ids: Vec::new(),
            subkeys: Vec::new(),
            revoked: false,
        }
    }

    /// Replaces the primary key's key flags (RFC 9580 §5.2.3.29, first
    /// octet).
    pub fn primary_key_flags(mut self, flags: u8) -> Self {
        self.primary_flags = flags;
        self
    }

    /// Makes every key expire `seconds` after its creation.
    pub fn key_expiration(mut self, seconds: u32) -> Self {
        self.expiration = Some(seconds);
        self
    }

    /// Adds a user ID.
    pub fn user_id(mut self, user_id: impl Into<Vec<u8>>) -> Self {
        self.user_ids.push(user_id.into());
        self
    }

    /// Adds a subkey with these key flags; `0x20` lets it authenticate.
    pub fn subkey(mut self, key: Arc<dyn SigningKey>, flags: u8) -> Self {
        self.subkeys.push((key, flags, false));
        self
    }

    /// Adds a key revocation signature (type 0x20) for the primary key, or
    /// a subkey revocation signature (type 0x28) for the subkey added
    /// `subkey` (0-based) when given.
    pub fn revoke(mut self, subkey: Option<usize>) -> Self {
        match subkey.and_then(|i| self.subkeys.get_mut(i)) {
            Some(entry) => entry.2 = true,
            None => self.revoked = true,
        }
        self
    }

    /// Makes the certificate, computing fingerprints with `hashes`.
    pub fn build(&self, hashes: &OpenPgpHashes) -> Result<Vec<u8>, Error> {
        let primary = key_packet(&*self.primary, self.created, hashes)?;
        let mut out = Vec::new();
        write_packet(&mut out, tag::PUBLIC_KEY, &primary.body);
        let mut key_data = Vec::new();
        primary.hash_prefix(&mut key_data);
        let self_sig = |typ: u8, flags: Option<u8>, data: &[u8], embedded: Option<&[u8]>| {
            sign(
                &*self.primary,
                &primary,
                typ,
                self.created,
                flags,
                self.expiration,
                data,
                embedded,
                hashes,
            )
        };
        if self.revoked {
            write_packet(
                &mut out,
                tag::SIGNATURE,
                &self_sig(sig_type::KEY_REVOCATION, None, &key_data, None)?,
            );
        }
        write_packet(
            &mut out,
            tag::SIGNATURE,
            &self_sig(
                sig_type::DIRECT_KEY,
                Some(self.primary_flags),
                &key_data,
                None,
            )?,
        );
        for uid in &self.user_ids {
            write_packet(&mut out, tag::USER_ID, uid);
            let mut data = key_data.clone();
            data.push(0xb4);
            data.extend_from_slice(&u32::try_from(uid.len()).unwrap_or(u32::MAX).to_be_bytes());
            data.extend_from_slice(uid);
            write_packet(
                &mut out,
                tag::SIGNATURE,
                &self_sig(0x13, Some(self.primary_flags), &data, None)?,
            );
        }
        for (key, flags, revoked) in &self.subkeys {
            let sub = key_packet(&**key, self.created, hashes)?;
            write_packet(&mut out, tag::PUBLIC_SUBKEY, &sub.body);
            let mut data = key_data.clone();
            sub.hash_prefix(&mut data);
            if *revoked {
                write_packet(
                    &mut out,
                    tag::SIGNATURE,
                    &self_sig(sig_type::SUBKEY_REVOCATION, None, &data, None)?,
                );
            }
            let back = sign(
                &**key,
                &sub,
                sig_type::PRIMARY_KEY_BINDING,
                self.created,
                None,
                None,
                &data,
                None,
                hashes,
            )?;
            write_packet(
                &mut out,
                tag::SIGNATURE,
                &self_sig(sig_type::SUBKEY_BINDING, Some(*flags), &data, Some(&back))?,
            );
        }
        Ok(out)
    }
}

/// The version 4 key packet for `key`, parsed back.
pub(super) fn key_packet(
    key: &dyn SigningKey,
    created: u32,
    hashes: &OpenPgpHashes,
) -> Result<Key, Error> {
    let spki = key
        .public_key()
        .ok_or_else(|| Error::General("OpenPGP: the key does not expose its public half".into()))?;
    let (algorithm, material) = material_from_spki(spki.as_ref(), 4)
        .ok_or_else(|| Error::General("OpenPGP: unsupported key type".into()))?;
    let mut body = alloc::vec![4];
    body.extend_from_slice(&created.to_be_bytes());
    body.push(algorithm);
    body.extend_from_slice(&material);
    Ok(Key::parse(&body, hashes)?)
}

/// A version 4 signature packet body of type `typ` by `signer` (whose key
/// packet is `issuer`) over `data`.
#[allow(clippy::too_many_arguments)]
pub(super) fn sign(
    signer: &dyn SigningKey,
    issuer: &Key,
    typ: u8,
    created: u32,
    flags: Option<u8>,
    expiration: Option<u32>,
    data: &[u8],
    embedded: Option<&[u8]>,
    hashes: &OpenPgpHashes,
) -> Result<Vec<u8>, Error> {
    let (hash_alg, scheme) = match issuer.algorithm {
        PublicKeyAlgorithm::Rsa(_) => (hash::SHA256, SignatureScheme::RSA_PKCS1_SHA256),
        PublicKeyAlgorithm::EcdsaP256 => (hash::SHA256, SignatureScheme::ECDSA_NISTP256_SHA256),
        PublicKeyAlgorithm::EcdsaP384 => (hash::SHA384, SignatureScheme::ECDSA_NISTP384_SHA384),
        PublicKeyAlgorithm::EcdsaP521 => (hash::SHA512, SignatureScheme::ECDSA_NISTP521_SHA512),
        PublicKeyAlgorithm::Ed25519 => (hash::SHA256, SignatureScheme::ED25519),
        PublicKeyAlgorithm::Other(_) => return Err(OpenPgpError::UnsupportedAlgorithm.into()),
    };
    // Not marked critical, as GnuPG writes them: RFC 9580 §5.2.3.11 only
    // recommends it for the creation time, and GnuTLS 3.5, the one RFC
    // 6091 peer, reads a subpacket type with the critical bit as an
    // unknown type, so it would see no creation time (and refuse every
    // signature), no expiry and no key flags.
    let mut hashed = Vec::new();
    subpacket(&mut hashed, 2, &created.to_be_bytes());
    if let Some(seconds) = expiration.filter(|_| flags.is_some()) {
        subpacket(&mut hashed, 9, &seconds.to_be_bytes());
    }
    if let Some(flags) = flags {
        subpacket(&mut hashed, 27, &[flags]);
    }
    let mut fpr = alloc::vec![4];
    fpr.extend_from_slice(issuer.fingerprint.as_ref());
    subpacket(&mut hashed, 33, &fpr);
    if let Some(embedded) = embedded {
        subpacket(&mut hashed, 32, embedded);
    }
    let mut body = alloc::vec![4, typ, issuer.algorithm_id, hash_alg];
    body.extend_from_slice(
        &u16::try_from(hashed.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    body.extend_from_slice(&hashed);

    let mut message = data.to_vec();
    message.extend_from_slice(&body);
    message.extend_from_slice(&[4, 0xff]);
    message.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    let digest = super::signature::digest(hash_alg, &message, hashes);

    let mut unhashed = Vec::new();
    subpacket(&mut unhashed, 16, issuer.key_id.as_ref());
    body.extend_from_slice(
        &u16::try_from(unhashed.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    body.extend_from_slice(&unhashed);
    body.extend_from_slice(&digest[..2]);

    let signer = signer
        .choose_scheme(&[scheme])
        .filter(|s| s.scheme() == scheme)
        .ok_or_else(|| Error::General("OpenPGP: the key cannot sign".into()))?;
    match issuer.algorithm {
        PublicKeyAlgorithm::Rsa(_) => write_mpi(&mut body, &signer.sign(&message)?),
        PublicKeyAlgorithm::Ed25519 => {
            let sig = signer.sign(&digest)?;
            if sig.len() != 64 {
                return Err(Error::General("OpenPGP: bad Ed25519 signature".into()));
            }
            write_mpi(&mut body, &sig[..32]);
            write_mpi(&mut body, &sig[32..]);
        }
        _ => {
            let sig = signer.sign(&message)?;
            let (r, s) = der_value(&sig, 0x30)
                .filter(|(_, rest)| rest.is_empty())
                .and_then(|(seq, _)| {
                    let (r, rest) = der_value(seq, 0x02)?;
                    let (s, rest) = der_value(rest, 0x02)?;
                    rest.is_empty().then_some((r, s))
                })
                .ok_or_else(|| Error::General("OpenPGP: bad ECDSA signature".into()))?;
            write_mpi(&mut body, r);
            write_mpi(&mut body, s);
        }
    }
    Ok(body)
}

fn subpacket(out: &mut Vec<u8>, typ: u8, data: &[u8]) {
    write_length(out, data.len() + 1);
    out.push(typ);
    out.extend_from_slice(data);
}
