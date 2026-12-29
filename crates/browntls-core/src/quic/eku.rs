//! QUIC Extended Key Update, draft-ietf-quic-extended-key-update-03.
use super::{PacketKeySet, Secrets, Side, Version};
use crate::common_state::CommonState;
use crate::conn::{Context, State};
use crate::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use crate::enums::{AlertDescription, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::key_log::KeyLog;
use crate::msgs::enums::NamedGroup;
use crate::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
use crate::msgs::message::{Message, MessagePayload};
use crate::sync::Arc;
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::{EkuExporter, EkuSchedule, KeyScheduleTraffic};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::mem;

// Experimental, unassigned. Keep opaque to the shared TLS codec.
const EKU: u8 = 253;
const REQUEST: u8 = 0;
const RESPONSE: u8 = 1;

/// Local misuse or configuration failure for QUIC Extended Key Update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtendedKeyUpdateError {
    /// A configured TLS 1.3 group has no supported EKU wire format.
    UnsupportedGroup,
    /// The handshake did not negotiate EKU.
    NotNegotiated,
    /// QUIC has not confirmed the handshake.
    HandshakeUnconfirmed,
    /// An exchange or its packet phase transition is outstanding.
    InProgress,
    /// A phase confirmation has no matching handed-off generation.
    IncorrectGeneration,
    /// The requested exporter is pending, expired or discarded.
    ExporterUnavailable,
    /// The generation counter cannot advance further.
    GenerationExhausted,
}
impl From<ExtendedKeyUpdateError> for Error {
    fn from(reason: ExtendedKeyUpdateError) -> Self {
        Self::ExtendedKeyUpdate(reason)
    }
}

/// One negotiated generation of QUIC 1-RTT packet keys.
///
/// Install read keys alongside prior read keys. An initiator switches
/// its write keys immediately. A responder keeps sending with old keys
/// until authenticating the initiator's new key phase. Keep the original
/// header protection keys throughout the connection.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExtendedKeyUpdate {
    /// Fresh packet keys for the two directions.
    pub keys: PacketKeySet,
    /// Whether our request won (including a crossed request).
    pub initiated: bool,
    /// The new generation, starting at one.
    pub generation: u64,
}

// KEM roles follow the EKU initiator and responder, independently of
// the original TLS roles. These are request and response lengths.
fn sizes(group: NamedGroup) -> Option<(usize, usize)> {
    use NamedGroup::*;
    Some(match group {
        X25519 => (32, 32),
        X448 => (56, 56),
        secp256r1 => (65, 65),
        secp384r1 => (97, 97),
        secp521r1 => (133, 133),
        FFDHE2048 => (256, 256),
        FFDHE3072 => (384, 384),
        FFDHE4096 => (512, 512),
        FFDHE6144 => (768, 768),
        FFDHE8192 => (1024, 1024),
        MLKEM512 => (800, 768),
        MLKEM768 => (1184, 1088),
        MLKEM1024 => (1568, 1568),
        X25519MLKEM768 => (1216, 1120),
        secp256r1MLKEM768 => (1249, 1153),
        secp384r1MLKEM1024 => (1665, 1665),
        Unknown(_) => return None,
    })
}

pub(crate) fn check_groups(groups: &[&'static dyn SupportedKxGroup]) -> Result<(), Error> {
    if groups
        .iter()
        .any(|g| g.usable_for_version(ProtocolVersion::TLSv1_3) && sizes(g.name()).is_none())
    {
        return Err(ExtendedKeyUpdateError::UnsupportedGroup.into());
    }
    Ok(())
}

struct Request {
    kx: Box<dyn ActiveKeyExchange>,
    encoded: Vec<u8>,
    sent: bool,
    crossed: bool,
}

enum Phase {
    Idle,
    Requested(Request),
    Ready {
        response: Option<Vec<u8>>,
        update: ExtendedKeyUpdate,
        exporter: EkuExporter,
    },
    AwaitingPeer {
        responder_exporter: Option<EkuExporter>,
    },
}

pub(crate) struct Exchange {
    confirmed: bool,
    phase: Phase,
    group: &'static dyn SupportedKxGroup,
    suite: &'static Tls13CipherSuite,
    version: Version,
    side: Side,
    schedule: EkuSchedule,
    log: Arc<dyn KeyLog>,
    generation: u64,
    exporters: [Option<(u64, EkuExporter)>; 2],
}

/// Only the legacy exporter survives from the ordinary TLS schedule.
pub(crate) struct Traffic(EkuExporter);

impl Traffic {
    pub(crate) fn new(
        common: &mut CommonState,
        keys: KeyScheduleTraffic,
        final_hash: &[u8],
        suite: &'static Tls13CipherSuite,
        log: Arc<dyn KeyLog>,
    ) -> Result<Box<Self>, Error> {
        let group = common
            .negotiated_key_exchange_group()
            .ok_or(ExtendedKeyUpdateError::UnsupportedGroup)?;
        let quic = common
            .quic
            .as_mut()
            .ok_or(ExtendedKeyUpdateError::NotNegotiated)?;
        let (schedule, legacy, initial) = keys.into_eku(final_hash)?;
        quic.eku = Some(Box::new(Exchange {
            confirmed: false,
            phase: Phase::Idle,
            group,
            suite,
            version: quic.version,
            side: common.side,
            schedule,
            log,
            generation: 0,
            exporters: [Some((0, initial)), None],
        }));
        Ok(Box::new(Self(legacy)))
    }
}

fn unexpected(common: &mut CommonState) -> Error {
    common.send_fatal_alert(
        AlertDescription::UnexpectedMessage,
        InvalidMessage::UnexpectedMessage("QUIC ExtendedKeyUpdate"),
    )
}

impl<Data> State<Data> for Traffic {
    fn handle(
        self: Box<Self>,
        cx: &mut Context<'_, Data>,
        message: Message<'_>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        match message.payload {
            MessagePayload::Handshake {
                parsed:
                    HandshakeMessagePayload(HandshakePayload::Unknown((HandshakeType::Unknown(EKU), _))),
                encoded,
            } => {
                let mut exchange = cx
                    .common
                    .quic
                    .as_mut()
                    .and_then(|q| q.eku.take())
                    .ok_or(ExtendedKeyUpdateError::NotNegotiated)?;
                exchange.receive(cx.common, encoded.bytes())?;
                if let Some(quic) = &mut cx.common.quic {
                    quic.eku = Some(exchange);
                }
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::NewSessionTicketTls13(nst)),
                ..
            } if cx.common.side == Side::Client => {
                crate::tls13::flags::validate_quic_ticket(&nst)?;
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(_)),
                ..
            } if cx.common.side == Side::Client => {
                return Err(PeerMisbehaved::UnsolicitedPostHandshakeCertificateRequest.into());
            }
            _ => return Err(unexpected(cx.common)),
        }
        Ok(self)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.0.export_keying_material(output, label, context)
    }
}

impl Exchange {
    pub(super) fn confirm_handshake(&mut self) {
        self.confirmed = true;
    }

    pub(crate) fn paused(&self) -> bool {
        matches!(self.phase, Phase::Ready { .. })
    }

    fn sizes(&self) -> Result<(usize, usize), Error> {
        sizes(self.group.name()).ok_or_else(|| ExtendedKeyUpdateError::UnsupportedGroup.into())
    }

    // Check provider output too, before encoding fixed-width lengths.
    fn encode(&self, subtype: u8, group: NamedGroup, share: &[u8]) -> Result<Vec<u8>, Error> {
        let (req, resp) = self.sizes()?;
        if group != self.group.name() || share.len() != if subtype == REQUEST { req } else { resp }
        {
            return Err(Error::general("invalid EKU provider output"));
        }
        let len = u16::try_from(share.len()).map_err(|_| Error::general("oversize EKU share"))?;
        let mut encoded = Vec::with_capacity(9 + share.len());
        encoded.extend_from_slice(&[EKU, 0]);
        encoded.extend_from_slice(&(len + 5).to_be_bytes());
        encoded.push(subtype);
        encoded.extend_from_slice(&group.to_array());
        encoded.extend_from_slice(&len.to_be_bytes());
        encoded.extend_from_slice(share);
        Ok(encoded)
    }

    pub(super) fn start(&mut self) -> Result<(), Error> {
        if !self.confirmed {
            return Err(ExtendedKeyUpdateError::HandshakeUnconfirmed.into());
        }
        if !matches!(self.phase, Phase::Idle) {
            return Err(ExtendedKeyUpdateError::InProgress.into());
        }
        next_generation(self.generation)?;
        let kx = self.group.start()?;
        let encoded = self.encode(REQUEST, kx.group(), kx.pub_key())?;
        self.phase = Phase::Requested(Request {
            kx,
            encoded,
            sent: false,
            crossed: false,
        });
        Ok(())
    }

    pub(super) fn write(&mut self, buf: &mut Vec<u8>) {
        match &mut self.phase {
            Phase::Requested(req) if !req.sent => {
                buf.extend_from_slice(&req.encoded);
                req.sent = true;
            }
            Phase::Ready { response, .. } => {
                if let Some(bytes) = response.take() {
                    buf.extend_from_slice(&bytes);
                }
            }
            _ => {}
        }
    }

    fn receive(&mut self, common: &mut CommonState, encoded: &[u8]) -> Result<(), Error> {
        let Some(&subtype) = encoded.get(4) else {
            return Err(InvalidMessage::MessageTooShort.into());
        };
        match (&self.phase, subtype) {
            (Phase::Idle, REQUEST) => {}
            (Phase::Requested(req), REQUEST) if !req.crossed => {}
            (Phase::Requested(req), RESPONSE) if req.sent => {}
            _ => return Err(unexpected(common)),
        }
        let [_, _, _, _, _, gh, gl, lh, ll, share @ ..] = encoded else {
            return Err(InvalidMessage::MessageTooShort.into());
        };
        let (req_len, resp_len) = self.sizes()?;
        if [*gh, *gl] != self.group.name().to_array()
            || usize::from(u16::from_be_bytes([*lh, *ll])) != share.len()
            || share.len()
                != if subtype == REQUEST {
                    req_len
                } else {
                    resp_len
                }
        {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }

        if subtype == RESPONSE {
            let Phase::Requested(req) = mem::replace(&mut self.phase, Phase::Idle) else {
                return Err(unexpected(common));
            };
            let secret = req
                .kx
                .complete_for_tls_version(share, &crate::version::TLS13)?;
            return self.advance(&secret, &req.encoded, encoded, true);
        }

        if let Phase::Requested(local) = &mut self.phase {
            // Only a request already handed off can have crossed in flight.
            if local.sent {
                match local.kx.pub_key().cmp(share) {
                    Ordering::Equal => return Err(unexpected(common)),
                    Ordering::Greater => {
                        local.crossed = true;
                        return Ok(());
                    }
                    Ordering::Less => {}
                }
            }
            self.phase = Phase::Idle;
        }
        next_generation(self.generation)?;
        let completed = self.group.start_and_complete(share)?;
        let response = self.encode(RESPONSE, completed.group, &completed.pub_key)?;
        self.advance(&completed.secret, encoded, &response, false)
    }

    fn advance(
        &mut self,
        secret: &SharedSecret,
        request: &[u8],
        response: &[u8],
        initiated: bool,
    ) -> Result<(), Error> {
        let generation = next_generation(self.generation)?;
        let algorithm = self
            .suite
            .quic
            .ok_or_else(|| Error::general("missing QUIC algorithm"))?;
        let (client, server, exporter) = self
            .schedule
            .advance(secret, request, response, generation, &*self.log);
        let secrets = Secrets::new(
            client,
            server,
            self.suite,
            algorithm,
            self.side,
            self.version,
        );
        let keys = PacketKeySet::new(&secrets);
        self.generation = generation;
        self.phase = Phase::Ready {
            update: ExtendedKeyUpdate {
                keys,
                initiated,
                generation,
            },
            response: (!initiated).then(|| response.to_vec()),
            exporter,
        };
        Ok(())
    }

    fn activate(&mut self, exporter: EkuExporter) {
        self.exporters[1] = self.exporters[0].take();
        self.exporters[0] = Some((self.generation, exporter));
    }

    pub(super) fn take(&mut self) -> Option<ExtendedKeyUpdate> {
        if !matches!(self.phase, Phase::Ready { response: None, .. }) {
            return None;
        }
        let Phase::Ready {
            update, exporter, ..
        } = mem::replace(&mut self.phase, Phase::Idle)
        else {
            return None;
        };
        let responder_exporter = if update.initiated {
            self.activate(exporter);
            None
        } else {
            Some(exporter)
        };
        self.phase = Phase::AwaitingPeer { responder_exporter };
        Some(update)
    }

    pub(super) fn confirm(&mut self, generation: u64) -> Result<(), Error> {
        if generation != self.generation || !matches!(self.phase, Phase::AwaitingPeer { .. }) {
            return Err(ExtendedKeyUpdateError::IncorrectGeneration.into());
        }
        if let Phase::AwaitingPeer {
            responder_exporter: Some(exporter),
        } = mem::replace(&mut self.phase, Phase::Idle)
        {
            self.activate(exporter);
        }
        Ok(())
    }

    pub(super) fn discard(&mut self, generation: u64) -> bool {
        for slot in &mut self.exporters {
            if slot.as_ref().is_some_and(|(g, _)| *g == generation) {
                *slot = None;
                return true;
            }
        }
        false
    }

    pub(super) fn export(
        &self,
        generation: u64,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        let (_, exporter) = self
            .exporters
            .iter()
            .flatten()
            .find(|(g, _)| *g == generation)
            .ok_or(ExtendedKeyUpdateError::ExporterUnavailable)?;
        exporter.export_keying_material(out, label, context)
    }
}

fn next_generation(generation: u64) -> Result<u64, Error> {
    generation
        .checked_add(1)
        .ok_or_else(|| ExtendedKeyUpdateError::GenerationExhausted.into())
}

#[test]
fn eku_generation_never_wraps() {
    assert_eq!(next_generation(u64::MAX - 1), Ok(u64::MAX));
    assert_eq!(
        next_generation(u64::MAX),
        Err(ExtendedKeyUpdateError::GenerationExhausted.into())
    );
}
