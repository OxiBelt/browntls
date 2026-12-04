//! Records coming in: their protection, replay and epoch checks, and the
//! handshake fragments, alerts and acknowledgements they carry.

use alloc::vec::Vec;
use core::ops::Range;

use super::super::cid::AuthenticatedRecord;
use super::super::early_data::EARLY_EPOCH;
use super::super::reassembly::Fragment;
use super::super::wire::{self, HandshakeHeader, Header, RecordNumber};
use super::{APPLICATION_EPOCH, Dtls, HANDSHAKE_EPOCH, Incoming, MAX_ACKS};
use crate::common_state::Side;
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage};
use crate::log::trace;
use crate::msgs::enums::AlertLevel;
use crate::msgs::message::MAX_PLAINTEXT_LEN;

impl Dtls {
    /// Reads the record at `*at` in `datagram` and moves `*at` past it.
    ///
    /// Records that do not authenticate, are replayed, or arrive in an
    /// epoch that cannot carry them are dropped (RFC 9147 §4.5.2). An
    /// error is returned only for a record that authenticated but breaks
    /// the protocol, or when too many records failed to authenticate
    /// (RFC 9147 §4.5.3).
    pub(crate) fn read_record(
        &mut self,
        datagram: &mut [u8],
        at: &mut usize,
        handshaking: bool,
    ) -> Result<Incoming, Error> {
        self.authenticated_record = None;
        let base = *at;
        let Some(rest) = datagram.get(base..) else {
            return Ok(Incoming::End);
        };
        let Some(record) = wire::parse_record_with(
            rest,
            self.cid.receive_len(),
            self.heartbeat && self.is_v12(),
        ) else {
            *at = datagram.len();
            return Ok(Incoming::End);
        };
        *at = base + record.body.end;
        let body = base + record.body.start..base + record.body.end;
        match record.header {
            Header::Plaintext {
                typ,
                version,
                epoch,
                seq,
                cid,
            } => {
                #[cfg(not(feature = "tls12"))]
                let _ = (version, cid, base);
                // Unprotected records exist only in epoch 0; others are
                // DTLS 1.2 records or noise.
                #[cfg(feature = "tls12")]
                if self.is_v12() {
                    if epoch != 0
                        && !self
                            .cid
                            .matches(cid.clone().map(|r| &datagram[base + r.start..base + r.end]))
                    {
                        if cid.is_some() {
                            *at = datagram.len();
                            return Ok(Incoming::End);
                        }
                        return Ok(Incoming::Handled);
                    }
                    return self.read_v12(
                        typ,
                        version,
                        epoch,
                        seq,
                        datagram,
                        base..body.start,
                        cid,
                        body,
                        handshaking,
                    );
                }
                if epoch != 0 || body.len() > MAX_PLAINTEXT_LEN {
                    return Ok(Incoming::Handled);
                }
                let number = RecordNumber { epoch: 0, seq };
                self.read_plaintext(typ, number, &datagram[body], handshaking)
            }
            Header::Unified {
                epoch_bits,
                seq,
                cid,
            } => {
                let id = cid
                    .as_ref()
                    .map(|range| &datagram[base + range.start..base + range.end]);
                if !self.cid.matches(id) {
                    // RFC 9147 §4: another association in this datagram
                    // makes all remaining records unusable.
                    *at = datagram.len();
                    return Ok(Incoming::End);
                }
                let record_end = base + record.body.end;
                let incoming = self.read_protected(
                    &mut datagram[base..record_end],
                    epoch_bits,
                    seq,
                    record.body,
                    base,
                    handshaking,
                )?;
                if let Some(metadata) = &mut self.authenticated_record {
                    let id = cid.map(|range| &datagram[base + range.start..base + range.end]);
                    metadata.set_connection_id(id.unwrap_or_default());
                }
                Ok(incoming)
            }
        }
    }

    pub(in crate::dtls) fn read_plaintext(
        &mut self,
        typ: ContentType,
        number: RecordNumber,
        body: &[u8],
        handshaking: bool,
    ) -> Result<Incoming, Error> {
        match typ {
            ContentType::Handshake if self.accepts_plaintext_handshake(handshaking) => {
                // An unprotected record proves nothing: a malformed one is
                // dropped, not an error.
                let _ = self.read_handshake_fragments(body, number, false);
                Ok(Incoming::Handled)
            }
            // A peer that cannot complete the handshake may say so before
            // it has keys. Only fatal error alerts count: an unprotected
            // warning, close_notify or user_canceled (at any level), which
            // anyone can forge, would otherwise end a handshake that then
            // never fails.
            ContentType::Alert if !self.peer_authenticated && !self.ignore_unprotected_alerts => {
                Ok(match body {
                    [level, description]
                        if AlertLevel::from(*level) == AlertLevel::Fatal
                            && !matches!(
                                AlertDescription::from(*description),
                                AlertDescription::CloseNotify | AlertDescription::UserCanceled
                            ) =>
                    {
                        Incoming::Alert(AlertLevel::Fatal, AlertDescription::from(*description))
                    }
                    _ => Incoming::Handled,
                })
            }
            _ => Ok(Incoming::Handled),
        }
    }

    /// Whether unprotected handshake records are still read: until the
    /// handshake completed and our last flight was acknowledged (until
    /// then the peer's retransmissions tell us to retransmit).
    fn accepts_plaintext_handshake(&self, handshaking: bool) -> bool {
        handshaking || self.out.has_flight()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_protected(
        &mut self,
        record: &mut [u8],
        epoch_bits: u8,
        seq: Range<usize>,
        body: Range<usize>,
        base: usize,
        handshaking: bool,
    ) -> Result<Incoming, Error> {
        // The newest keyed epoch with these low bits; with at most four
        // retained there is at most one.
        let Some(index) = self
            .read
            .iter()
            .rposition(|r| r.epoch & 3 == u64::from(epoch_bits))
        else {
            return Ok(Incoming::Handled);
        };
        let latest_epoch = self.read.len() - 1 == index;
        let read = &mut self.read[index];
        if body.len() > read.keys.max_ciphertext_len() {
            return Ok(Incoming::Handled);
        }
        let expected = read.window.highest().map_or(0, |h| h.saturating_add(1));
        let Some(opened) = read.keys.open(record, seq, body, expected) else {
            return self.authentication_failed(index);
        };
        if !read.window.is_new(opened.seq) {
            return Ok(Incoming::Handled);
        }
        self.check_inbound_record_size_limit(opened.plaintext_len)?;
        let read = &mut self.read[index];
        read.window.mark(opened.seq);
        let number = RecordNumber {
            epoch: read.epoch,
            seq: opened.seq,
        };
        self.peer_authenticated = true;
        if number.epoch >= HANDSHAKE_EPOCH {
            // Keys that derive from our ServerHello: the client got it.
            self.early.address_validated();
        }
        self.authenticated_record = Some(AuthenticatedRecord::new(
            base..base + record.len(),
            number,
            Vec::new(),
            latest_epoch && read.window.highest() == Some(opened.seq),
        ));
        let content = opened.content;
        trace!("DTLS read {:?} {:?}", number, opened.typ);
        match opened.typ {
            typ if number.epoch == EARLY_EPOCH => {
                self.read_early_record(typ, base + content.start..base + content.end)
            }
            ContentType::ReturnRoutabilityCheck
                if self.rrc_negotiated && !handshaking && number.epoch >= APPLICATION_EPOCH =>
            {
                if let Some(metadata) = &mut self.authenticated_record {
                    metadata.set_rrc_payload(base + content.start..base + content.end);
                }
                Ok(Incoming::Handled)
            }
            ContentType::Handshake => {
                self.read_handshake_fragments(&record[content], number, true)?;
                Ok(Incoming::Handled)
            }
            ContentType::Heartbeat if self.heartbeat => {
                Ok(if self.reads_heartbeat(number.epoch, latest_epoch) {
                    Incoming::Heartbeat(base + content.start..base + content.end)
                } else {
                    Incoming::Handled
                })
            }
            ContentType::Ack => {
                let numbers =
                    wire::read_ack(&record[content]).ok_or(InvalidMessage::MessageTooShort)?;
                self.on_ack(numbers);
                Ok(Incoming::Handled)
            }
            ContentType::Alert => match &record[content] {
                [level, description] => Ok(Incoming::Alert(
                    AlertLevel::from(*level),
                    AlertDescription::from(*description),
                )),
                _ => Err(InvalidMessage::MessageTooShort.into()),
            },
            // RFC 9147 §5.8.1: application data only follows the Finished
            // that installs its keys, in epoch 3 or later.
            ContentType::ApplicationData if number.epoch >= APPLICATION_EPOCH => Ok(
                Incoming::ApplicationData(base + content.start..base + content.end),
            ),
            typ => Err(Error::InappropriateMessage {
                expect_types: alloc::vec![
                    ContentType::Handshake,
                    ContentType::Alert,
                    ContentType::Ack,
                    ContentType::ApplicationData,
                ],
                got_type: typ,
            }),
        }
    }

    /// Hands the fragments of a handshake record to the reassembler, and
    /// notes what the record calls for: an acknowledgement, or (for a
    /// retransmission of something already delivered) a retransmission
    /// of ours.
    pub(in crate::dtls) fn read_handshake_fragments(
        &mut self,
        mut body: &[u8],
        number: RecordNumber,
        authenticated: bool,
    ) -> Result<(), Error> {
        let mut accepted = false;
        let mut old = false;
        let mut dropped = false;
        let mut only_requests = authenticated && number.epoch >= APPLICATION_EPOCH;
        while !body.is_empty() {
            let Some((header, fragment, rest)) = HandshakeHeader::read(body) else {
                return Err(InvalidMessage::MessageTooShort.into());
            };
            body = rest;
            only_requests &= header.typ == u8::from(HandshakeType::CertificateRequest);
            if !authenticated && !self.buffers_plaintext(&header) {
                // At most a sign that the peer repeats what we have.
                if self.reassembler.is_old(header.message_seq) {
                    old = true;
                }
                dropped = true;
                continue;
            }
            let client_hello = header.typ == u8::from(HandshakeType::ClientHello);
            match self.reassembler.push(&header, fragment, number.epoch) {
                Fragment::Accepted => {
                    accepted = true;
                    if !authenticated && client_hello && !fragment.is_empty() {
                        self.note_client_hello_seq(number.seq);
                    }
                }
                Fragment::Old => old = true,
                Fragment::Dropped => dropped = true,
            }
        }
        // RFC 9147 §7 acknowledges records only when every fragment was
        // processed or buffered. An unprotected repetition proves nothing.
        if !dropped && (accepted || (old && authenticated)) {
            self.saw_handshake = true;
            self.note_ack(number);
            if accepted && !old && only_requests {
                self.note_request_record(number);
            }
        }
        if old {
            self.saw_retransmission = true;
        }
        Ok(())
    }

    /// Whether an unprotected fragment may be buffered: only the peer's
    /// hello (RFC 9147 §6.1), only as the next message we expect, and only
    /// until protected records arrive, so that forged fragments cannot
    /// take the place of protected messages or fill the buffer. A forged
    /// hello that wins the race against the real one can still stall the
    /// handshake until it times out, as with any unprotected hello.
    fn buffers_plaintext(&self, header: &HandshakeHeader) -> bool {
        if self.is_v12() {
            return self.read_epoch() == 0 && header.typ != u8::from(HandshakeType::Finished);
        }
        if self.side == Side::Client
            && self.allows(ProtocolVersion::TLSv1_2)
            && self.read_epoch() == 0
            && header.typ == u8::from(HandshakeType::HelloVerifyRequest)
        {
            return header.message_seq == self.reassembler.next_receive_seq();
        }
        let hello = match self.side {
            Side::Client => HandshakeType::ServerHello,
            Side::Server => HandshakeType::ClientHello,
        };
        self.read_epoch() == 0
            && header.typ == u8::from(hello)
            && header.message_seq == self.reassembler.next_receive_seq()
    }

    /// Notes the record number of a fragment of the ClientHello we are
    /// about to answer: our unprotected records continue after it. Only
    /// until we sent one, so that later input, which may be forged, never
    /// moves our numbers.
    fn note_client_hello_seq(&mut self, seq: u64) {
        let unsent = self
            .write
            .iter()
            .find(|w| w.epoch == 0)
            .is_none_or(|w| w.next_seq == 0);
        // Capped, so that a forged number leaves plenty to send with.
        let seq = seq.min(wire::MAX_SEQ / 2);
        if self.side == Side::Server && unsent {
            self.client_hello_seq = Some(self.client_hello_seq.map_or(seq, |s| s.max(seq)));
        }
    }

    /// Records `number` to acknowledge, keeping the list ordered and
    /// bounded (the oldest are dropped first).
    fn note_ack(&mut self, number: RecordNumber) {
        if let Err(at) = self.acks.binary_search(&number) {
            self.acks.insert(at, number);
            if self.acks.len() > MAX_ACKS {
                self.acks.remove(0);
            }
        }
    }
}
