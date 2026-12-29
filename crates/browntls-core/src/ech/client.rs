//! The client side of ECH (RFC 9849 §6).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use browntls_pki::DnsName;

use super::codec::{
    EchClientHello, EchOuter, find_extension, raw_extensions, server_hello_extensions_offset,
};
use super::{
    ACCEPT_LABEL, EchConfig, EchGreaseConfig, EchMode, EchStatus, HRR_ACCEPT_LABEL,
    accept_confirmation, hpke_info,
};
use crate::crypto::SecureRandom;
use crate::crypto::hpke::{HpkeSealer, HpkeSymmetricCipherSuite};
use crate::ct::constant_time_eq;
use crate::error::Error;
use crate::hash_hs::HandshakeHashBuffer;
use crate::key_log::KeyLog;
use crate::msgs::base::{PayloadU8, PayloadU16};
use crate::msgs::codec::{Codec, encode_vec_u8, encode_vec_u16};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientExtensions, ClientHelloPayload, PresharedKeyBinder, PresharedKeyIdentity,
    PresharedKeyOffer, Random, ServerNamePayload, SessionId,
};
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::Protocol;

const ECH: u16 = 0xfe0d;
const OUTER_EXTENSIONS: u16 = 0xfd00;
const PRE_SHARED_KEY: u16 = 41;

/// A real ECH offer awaiting the server's answer.
pub(crate) struct EchOffer {
    pub(crate) config: EchConfig,
    /// The identifier sent: the configuration's, or a random one kept for
    /// a second ClientHello (§10.4).
    config_id: u8,
    sealer: Box<dyn HpkeSealer>,
    enc: Vec<u8>,
    /// The outer ClientHello's own random (§6.1: never the inner one's).
    pub(crate) outer_random: Random,
    /// The transcript as the server sees it if it rejects ECH.
    pub(crate) outer_transcript: HandshakeHashBuffer,
    /// The extensions of the last outer ClientHello.
    pub(crate) outer_sent_extensions: Vec<ExtensionType>,
    /// The first outer ClientHello's ECH extension, which a second
    /// ClientHello repeats when the HelloRetryRequest rejected ECH.
    pub(crate) first_outer_ext: Option<EchClientHello>,
    /// The HelloRetryRequest confirmed acceptance, so the ServerHello must
    /// too (§6.1.5).
    pub(crate) accepted_at_retry: bool,
    /// A QUIC handshake: the outer ClientHello keeps the ALPN offer, which
    /// RFC 9001 §8.1 requires of every QUIC handshake, the rejected one
    /// included.
    pub(crate) quic: bool,
}

/// The client's ECH state while the hello is being negotiated.
pub(crate) enum ClientEch {
    /// GREASE configured; the extension is built for the first ClientHello.
    GreasePending(EchGreaseConfig),
    /// GREASE sent; a second ClientHello repeats the extension (§6.2).
    Grease(EchClientHello),
    /// A real offer: the ClientHello built is the inner one.
    Offer(Box<EchOffer>),
    /// The HelloRetryRequest rejected ECH: the second ClientHello follows
    /// the outer one, repeating its ECH extension.
    RejectedAtRetry {
        outer_ext: Option<EchClientHello>,
        public_name: DnsName<'static>,
    },
}

/// The key log records owed for an offer (RFC 9850 §2.3: `ECH_SECRET` and
/// `ECH_CONFIG`, under the outer ClientHello's random).
///
/// [`ClientEch::offer`] fills it and the function that starts the handshake
/// writes it out once the ClientHello carrying the offer is on its way: a
/// client that offered nothing logs nothing. It stays a local of that
/// function, so the offer that outlives it, and with it the connection,
/// never holds the KEM secret. Without the `key-log` feature it is empty.
pub(crate) struct OfferKeyLogRecords {
    #[cfg(feature = "key-log")]
    kem_secret: crate::crypto::hpke::KemSecret,
    /// The outer random, once an offer was made.
    #[cfg(feature = "key-log")]
    outer_random: Option<[u8; 32]>,
}

impl OfferKeyLogRecords {
    /// Nothing to write.
    pub(crate) const fn new() -> Self {
        Self {
            #[cfg(feature = "key-log")]
            kem_secret: crate::crypto::hpke::KemSecret::empty(),
            #[cfg(feature = "key-log")]
            outer_random: None,
        }
    }

    /// Whether an offer left records to write.
    #[cfg(feature = "key-log")]
    pub(crate) const fn is_pending(&self) -> bool {
        self.outer_random.is_some()
    }

    /// Writes the records of the offer made under `mode`, if one was made.
    #[cfg(feature = "key-log")]
    pub(crate) fn emit(&self, key_log: &dyn KeyLog, mode: Option<&EchMode>) {
        if let (Some(outer_random), Some(EchMode::Enable(config))) = (&self.outer_random, mode) {
            super::key_log::emit(key_log, outer_random, &self.kem_secret, &config.encoded);
        }
    }
}

impl ClientEch {
    /// The ECH state of a new handshake under `mode`: an offer, GREASE, or
    /// none. The other arguments are those of [`offer`](Self::offer).
    ///
    /// # Errors
    ///
    /// RFC 9849 §6.1: an offer needs TLS 1.3 (`supports_tls13`).
    pub(crate) fn start(
        mode: Option<&EchMode>,
        supports_tls13: bool,
        quic: bool,
        rng: &dyn SecureRandom,
        client_auth_enabled: bool,
        key_log: &dyn KeyLog,
        records: &mut OfferKeyLogRecords,
    ) -> Result<Option<Self>, Error> {
        match mode {
            Some(EchMode::Enable(_)) if !supports_tls13 => Err(Error::general(
                "Encrypted Client Hello requires TLS 1.3 to be enabled",
            )),
            Some(EchMode::Enable(config)) => {
                Self::offer(config, quic, rng, client_auth_enabled, key_log, records).map(Some)
            }
            Some(EchMode::Grease(grease)) => Ok(Some(Self::GreasePending(grease.clone()))),
            None => Ok(None),
        }
    }

    /// Starts an offer with `config`: sets up the HPKE context.
    ///
    /// With the `key-log` feature, `records` receives what `key_log` is
    /// owed for the offer: the KEM secret, if the sink takes it and the
    /// suite can hand it out, and the outer ClientHello's random. The
    /// caller writes them after sending the ClientHello. A GREASE extension
    /// is not an offer and comes from elsewhere ([`grease_extension`]).
    fn offer(
        config: &EchConfig,
        quic: bool,
        rng: &dyn SecureRandom,
        client_auth_enabled: bool,
        key_log: &dyn KeyLog,
        records: &mut OfferKeyLogRecords,
    ) -> Result<Self, Error> {
        let info = hpke_info(&config.encoded);
        let public_key =
            crate::crypto::hpke::HpkePublicKey(config.contents.key_config.public_key.0.clone());
        #[cfg(feature = "key-log")]
        let (enc, sealer) = super::key_log::setup_sealer(
            config.hpke,
            key_log,
            &info,
            &public_key,
            &mut records.kem_secret,
        )?;
        #[cfg(not(feature = "key-log"))]
        let (enc, sealer) = {
            let _ = (key_log, records);
            config.hpke.setup_sealer(&info, &public_key)?
        };
        let mut outer_transcript = HandshakeHashBuffer::new();
        if client_auth_enabled {
            outer_transcript.set_client_auth_enabled();
        }
        let config_id = if config.random_config_id {
            let mut id = [0u8; 1];
            rng.fill(&mut id)?;
            id[0]
        } else {
            config.contents.key_config.config_id
        };
        let outer_random = Random::new(rng)?;
        #[cfg(feature = "key-log")]
        {
            records.outer_random = Some(outer_random.0);
        }
        Ok(Self::Offer(Box::new(EchOffer {
            config: config.clone(),
            config_id,
            sealer,
            enc: enc.0,
            outer_random,
            outer_transcript,
            outer_sent_extensions: Vec::new(),
            first_outer_ext: None,
            accepted_at_retry: false,
            quic,
        })))
    }

    /// The status to report before the server answers.
    pub(crate) fn initial_status(&self) -> EchStatus {
        match self {
            Self::GreasePending(_) | Self::Grease(_) => EchStatus::Grease,
            Self::Offer(_) => EchStatus::Offered,
            Self::RejectedAtRetry { .. } => EchStatus::Rejected,
        }
    }

    /// Whether the ClientHello must offer TLS 1.3 only (§6.1): true for a
    /// real offer and for what follows its rejection.
    pub(crate) fn restricts_to_tls13(&self) -> bool {
        matches!(self, Self::Offer(_) | Self::RejectedAtRetry { .. })
    }

    /// Shortens a GREASE payload sized for a ClientHello (`exts`) that has
    /// since lost `removed` bytes of key shares, to within 32 bytes of what
    /// [`grease_extension`] would have made without them (the padded
    /// length is all it keeps): a DTLS first ClientHello does so to fit one
    /// datagram (RFC 9147 §5.1).
    pub(crate) fn shrink_grease(&mut self, exts: &mut ClientExtensions, removed: usize) {
        let Self::Grease(EchClientHello::Outer(outer)) = self else {
            return;
        };
        let tag_len = outer.cipher_suite.aead_id.tag_len().unwrap_or(16);
        let len = outer.payload.0.len().saturating_sub(tag_len);
        // Still a multiple of 32 (§6.1.3), and not empty.
        let len = len.saturating_sub(removed).max(1).div_ceil(32) * 32;
        outer.payload.0.truncate(len + tag_len);
        exts.encrypted_client_hello = Some(EchClientHello::Outer(outer.clone()));
    }

    /// Adds this state's extensions to a ClientHello about to be built.
    /// `other_len` is the length of everything but the extensions, for
    /// sizing a GREASE payload. On `quic`, a ClientHello that follows the
    /// outer one keeps its ALPN offer (RFC 9001 §8.1).
    pub(crate) fn prepare(
        &mut self,
        exts: &mut ClientExtensions,
        other_len: usize,
        quic: bool,
        rng: &dyn SecureRandom,
    ) -> Result<(), Error> {
        match self {
            Self::GreasePending(grease) => {
                let ext = grease_extension(grease, exts, other_len, rng)?;
                exts.encrypted_client_hello = Some(ext.clone());
                *self = Self::Grease(ext);
            }
            Self::Grease(ext) => exts.encrypted_client_hello = Some(ext.clone()),
            Self::Offer(_) => exts.encrypted_client_hello = Some(EchClientHello::Inner),
            Self::RejectedAtRetry {
                outer_ext,
                public_name,
            } => {
                exts.encrypted_client_hello = outer_ext.clone();
                exts.server_name = Some(ServerNamePayload::SingleDnsName(public_name.clone()));
                if !quic {
                    exts.protocols = None;
                }
                #[cfg(feature = "quic-extended-key-update")]
                {
                    exts.tls_flags = None;
                }
                crate::external_binding::handshake::strip_from_outer(exts);
            }
        }
        Ok(())
    }
}

impl EchOffer {
    /// Builds the outer ClientHello for `inner` (complete, PSK binder
    /// included) and seals `inner` into it (§6.1.1). After a
    /// HelloRetryRequest, `enc` is empty and the HPKE context continues.
    pub(crate) fn seal_outer(
        &mut self,
        inner: &ClientHelloPayload,
        retry: bool,
        padding: impl FnOnce(usize) -> Option<usize>,
        rng: &dyn SecureRandom,
    ) -> Result<ClientHelloPayload, Error> {
        let (mut outer, encoded_inner, mut ech) =
            self.unsealed_outer(inner, retry, padding, rng)?;
        let payload_len = ech.payload.0.len();
        let aad = outer.get_encoding();
        let payload = self.sealer.seal(&aad, &encoded_inner)?;
        if payload.len() != payload_len {
            return Err(Error::general("ECH ciphertext has an unexpected length"));
        }
        ech.payload = PayloadU16::new(payload);
        let ext = EchClientHello::Outer(ech);
        if !retry {
            self.first_outer_ext = Some(ext.clone());
        }
        outer.extensions.encrypted_client_hello = Some(ext);
        self.outer_sent_extensions = outer.extensions.present_types();
        Ok(outer)
    }

    /// The encoded length of the outer ClientHello that [`Self::seal_outer`]
    /// would build for `inner`, without sealing anything.
    pub(crate) fn outer_len(
        &self,
        inner: &ClientHelloPayload,
        retry: bool,
        padding: impl FnOnce(usize) -> Option<usize>,
        rng: &dyn SecureRandom,
    ) -> Result<usize, Error> {
        Ok(self
            .unsealed_outer(inner, retry, padding, rng)?
            .0
            .get_encoding()
            .len())
    }

    /// The outer ClientHello for `inner` with a zeroed ECH payload (its
    /// AAD), the EncodedClientHelloInner to seal into it, and its ECH
    /// extension.
    fn unsealed_outer(
        &self,
        inner: &ClientHelloPayload,
        retry: bool,
        padding: impl FnOnce(usize) -> Option<usize>,
        rng: &dyn SecureRandom,
    ) -> Result<(ClientHelloPayload, Vec<u8>, EchOuter), Error> {
        let mut outer = inner.clone();
        outer.random = self.outer_random;
        let exts = &mut outer.extensions;
        exts.server_name = Some(ServerNamePayload::SingleDnsName(
            self.config.public_name.clone(),
        ));
        // Sensitive, and not needed to authenticate a rejection over TCP.
        // QUIC requires ALPN in every handshake (RFC 9001 §8.1), so a QUIC
        // server that rejects ECH needs it to complete the handshake that
        // delivers the retry configurations: there it stays, as do the
        // transport parameters (§8.2), and the inner hello refers to both
        // with `ech_outer_extensions`.
        if !self.quic {
            exts.protocols = None;
        }
        exts.early_data = None;
        // RFC 9973: says that the inner hello offers an external PSK.
        exts.cert_with_extern_psk = None;
        // The experimental EKU offer belongs only in the inner hello.
        #[cfg(feature = "quic-extended-key-update")]
        {
            exts.tls_flags = None;
        }
        // RFC 8844: they identify the signaling session.
        crate::external_binding::handshake::strip_from_outer(exts);
        exts.encrypted_client_hello = None;
        // §6.1.2: a PSK in the inner hello is mirrored by a GREASE one.
        exts.preshared_key = match &inner.extensions.preshared_key {
            Some(psk) => Some(grease_psk(psk, rng)?),
            None => None,
        };

        let encoded_inner = encode_inner(
            inner,
            &outer.extensions,
            self.config.contents.maximum_name_length,
        );
        let tag_len = self
            .config
            .cipher_suite
            .aead_id
            .tag_len()
            .ok_or_else(|| Error::general("ECH AEAD has no known tag length"))?;
        let payload_len = encoded_inner.len() + tag_len;
        let enc = if retry { Vec::new() } else { self.enc.clone() };
        let ech = EchOuter {
            cipher_suite: self.config.cipher_suite,
            config_id: self.config_id,
            enc: PayloadU16::new(enc),
            payload: PayloadU16::new(vec![0; payload_len]),
        };
        outer.extensions.encrypted_client_hello = Some(EchClientHello::Outer(ech.clone()));
        // RFC 7685 padding, if any, applies to the outer hello as sent; it
        // is part of the AAD, so it is decided before sealing.
        outer.extensions.padding = None;
        outer.extensions.padding = padding(outer.get_encoding().len());
        Ok((outer, encoded_inner, ech))
    }
}

/// `EncodedClientHelloInner` (§5.1): `inner` with an empty session ID, the
/// longest run of extensions identical in `outer` replaced by
/// `ech_outer_extensions`, and padding (§6.1.3). A DTLS `inner` is
/// encoded as a DTLS 1.3 ClientHello, with its (empty) `legacy_cookie`
/// and the DTLS encoding of its extensions (RFC 9849 §5.1).
pub(super) fn encode_inner(
    inner: &ClientHelloPayload,
    outer: &ClientExtensions,
    maximum_name_length: u8,
) -> Vec<u8> {
    let dtls = inner.is_dtls();
    let mut inner_block = Vec::new();
    inner.extensions.encode_with(&mut inner_block, dtls);
    let mut outer_block = Vec::new();
    outer.encode_with(&mut outer_block, dtls);
    let inner_exts = raw_extensions(&inner_block).unwrap_or_default();
    let outer_exts = raw_extensions(&outer_block).unwrap_or_default();

    let compressible: Vec<bool> = inner_exts
        .iter()
        .map(|e| {
            e.typ != ECH
                && e.typ != PRE_SHARED_KEY
                && outer_exts
                    .iter()
                    .any(|o| inner_block[e.whole.clone()] == outer_block[o.whole.clone()])
        })
        .collect();
    // The longest contiguous run, by bytes saved; OuterExtensions holds at
    // most 127 types.
    let mut best: Option<(usize, usize)> = None;
    let mut best_bytes = 0;
    let mut i = 0;
    while i < inner_exts.len() {
        if !compressible[i] {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut bytes = 0;
        while j < inner_exts.len() && compressible[j] && j - i < 127 {
            bytes += inner_exts[j].whole.len();
            j += 1;
        }
        if bytes > best_bytes && bytes > 4 + 1 + 2 * (j - i) {
            best = Some((i, j));
            best_bytes = bytes;
        }
        i = j;
    }

    let mut out = Vec::new();
    inner.wire_version().encode(&mut out);
    inner.random.encode(&mut out);
    SessionId::empty().encode(&mut out);
    if let Some(cookie) = &inner.legacy_cookie {
        cookie.encode(&mut out);
    }
    encode_vec_u16(&mut out, &inner.cipher_suites);
    encode_vec_u8(&mut out, &inner.compression_methods);
    let mut block = Vec::new();
    let mut k = 0;
    while k < inner_exts.len() {
        if let Some((start, end)) = best
            && k == start
        {
            let types: Vec<u8> = inner_exts[start..end]
                .iter()
                .flat_map(|e| e.typ.to_be_bytes())
                .collect();
            block.extend_from_slice(&OUTER_EXTENSIONS.to_be_bytes());
            block.extend_from_slice(&((types.len() + 1) as u16).to_be_bytes());
            block.push(types.len() as u8);
            block.extend_from_slice(&types);
            k = end;
            continue;
        }
        block.extend_from_slice(&inner_block[inner_exts[k].whole.clone()]);
        k += 1;
    }
    out.extend_from_slice(&(block.len() as u16).to_be_bytes());
    out.extend_from_slice(&block);

    let name_len = inner.sni().map(|n| n.as_ref().len());
    let padding = padding_len(out.len(), name_len, maximum_name_length);
    out.resize(out.len() + padding, 0);
    out
}

/// The recommended padding (§6.1.3): up to `maximum_name_length` for the
/// server name, then up to a multiple of 32.
fn padding_len(len: usize, name_len: Option<usize>, maximum_name_length: u8) -> usize {
    let max = usize::from(maximum_name_length);
    let name_padding = match name_len {
        Some(d) => max.saturating_sub(d),
        None => max + 9,
    };
    let total = len + name_padding;
    name_padding + (31 - ((total - 1) % 32))
}

/// A GREASE `pre_shared_key` shaped like `psk` (§6.1.2).
fn grease_psk(psk: &PresharedKeyOffer, rng: &dyn SecureRandom) -> Result<PresharedKeyOffer, Error> {
    let mut identities = Vec::with_capacity(psk.identities.len());
    for id in &psk.identities {
        let mut identity = vec![0u8; id.identity.0.len()];
        rng.fill(&mut identity)?;
        let mut age = [0u8; 4];
        rng.fill(&mut age)?;
        identities.push(PresharedKeyIdentity::new(identity, u32::from_be_bytes(age)));
    }
    let mut binders = Vec::with_capacity(psk.binders.len());
    for binder in &psk.binders {
        let mut bytes = vec![0u8; binder.as_ref().len()];
        rng.fill(&mut bytes)?;
        binders.push(PresharedKeyBinder(PayloadU8::new(bytes)));
    }
    Ok(PresharedKeyOffer {
        identities,
        binders,
    })
}

/// A GREASE ECH extension (§6.2.1): a random `config_id`, a real `enc` and
/// a random payload as long as a padded inner ClientHello would make it.
fn grease_extension(
    grease: &EchGreaseConfig,
    exts: &ClientExtensions,
    other_len: usize,
    rng: &dyn SecureRandom,
) -> Result<EchClientHello, Error> {
    let suite = grease.hpke.suite();
    let (enc, _) = grease.hpke.setup_sealer(&[], &grease.placeholder_key)?;
    let mut config_id = [0u8; 1];
    rng.fill(&mut config_id)?;
    let name_len = match &exts.server_name {
        Some(ServerNamePayload::SingleDnsName(name)) => Some(name.as_ref().len()),
        _ => None,
    };
    // The inner hello would carry an `inner` ECH extension (4 + 1 bytes)
    // and an empty session ID.
    let len = other_len + exts.get_encoding().len() + 5;
    let len = len + padding_len(len, name_len, 0);
    let mut payload = vec![0u8; len + suite.sym.aead_id.tag_len().unwrap_or(16)];
    rng.fill(&mut payload)?;
    Ok(EchClientHello::Outer(EchOuter {
        cipher_suite: HpkeSymmetricCipherSuite {
            kdf_id: suite.sym.kdf_id,
            aead_id: suite.sym.aead_id,
        },
        config_id: config_id[0],
        enc: PayloadU16::new(enc.0),
        payload: PayloadU16::new(payload),
    }))
}

/// Whether `server_hello` (the whole handshake message) confirms ECH
/// (§6.1.4): its random ends with `accept_confirmation` over the inner
/// transcript and the ServerHello with those bytes zeroed.
pub(crate) fn server_hello_accepts(
    inner_transcript: &HandshakeHashBuffer,
    suite: &'static Tls13CipherSuite,
    inner_random: &Random,
    server_hello: &[u8],
    protocol: Protocol,
) -> bool {
    // Handshake header (4), legacy_version (2), random (32).
    const CONF: core::ops::Range<usize> = 4 + 2 + 24..4 + 2 + 32;
    let Some(received) = server_hello.get(CONF) else {
        return false;
    };
    let mut zeroed = server_hello.to_vec();
    zeroed[CONF].fill(0);
    let hash = inner_transcript.hash_given(suite.common.hash_provider, &zeroed);
    let expected = accept_confirmation(
        suite.hkdf_provider,
        &inner_random.0,
        ACCEPT_LABEL,
        hash.as_ref(),
        protocol,
    );
    constant_time_eq(&expected, received)
}

/// Whether a HelloRetryRequest (the whole handshake message) confirms ECH
/// (§6.1.4), given the inner transcript after the first ClientHello was
/// replaced by its hash.
pub(crate) fn retry_request_accepts(
    inner_transcript: &HandshakeHashBuffer,
    suite: &'static Tls13CipherSuite,
    inner_random: &Random,
    hrr: &[u8],
    protocol: Protocol,
) -> bool {
    let Some(body) = hrr.get(4..) else {
        return false;
    };
    let Some(range) = find_extension(body, server_hello_extensions_offset, ECH) else {
        return false;
    };
    if range.len() != 8 {
        return false;
    }
    let range = 4 + range.start..4 + range.end;
    let mut zeroed = hrr.to_vec();
    zeroed[range.clone()].fill(0);
    let hash = inner_transcript.hash_given(suite.common.hash_provider, &zeroed);
    let expected = accept_confirmation(
        suite.hkdf_provider,
        &inner_random.0,
        HRR_ACCEPT_LABEL,
        hash.as_ref(),
        protocol,
    );
    constant_time_eq(&expected, &hrr[range])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_rounds_to_32() {
        // No name padding: just round up.
        assert_eq!(padding_len(1, Some(5), 0), 31);
        assert_eq!(padding_len(32, Some(5), 0), 0);
        assert_eq!(padding_len(33, Some(5), 0), 31);
        // A short name pads to the maximum name length first.
        assert_eq!(padding_len(100, Some(10), 20), 10 + 18);
        // No name: L + 9.
        assert_eq!(padding_len(100, None, 20), 29 + 31);
        for len in 1..200 {
            for name in [None, Some(3), Some(40)] {
                assert_eq!((len + padding_len(len, name, 32)) % 32, 0);
            }
        }
    }
}
