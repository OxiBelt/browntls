//! The records of the datagrams a [`DtlsClientFacing`] relays, as far as
//! it reads them, and its queues.
//!
//! [`DtlsClientFacing`]: super::DtlsClientFacing

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::Range;

use crate::dtls::wire::{self, HandshakeHeader, Header, PLAINTEXT_HEADER_LEN};
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::InvalidMessage;
use crate::msgs::base::Payload;
use crate::msgs::codec::Reader;
use crate::msgs::enums::AlertLevel;
use crate::msgs::handshake::HandshakeMessagePayload;
use crate::msgs::message::{Message, MessagePayload};

/// The most datagrams, and bytes, waiting in each direction.
const MAX_QUEUED: usize = 512;
const MAX_QUEUED_BYTES: usize = 128 * 1024;
/// The version of the unprotected records we write ourselves.
const RECORD_VERSION: ProtocolVersion = ProtocolVersion::DTLSv1_2;
/// The version the hello messages are parsed with, as by a DTLS server
/// before it negotiated one.
const HELLO_VERSION: ProtocolVersion = ProtocolVersion::TLSv1_2;

/// Datagrams waiting to be sent, bounded like a socket's buffer: what does
/// not fit is dropped.
#[derive(Default)]
pub(super) struct Queue {
    datagrams: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl Queue {
    /// Queues `datagram`; false if it was dropped.
    pub(super) fn push(&mut self, datagram: Vec<u8>) -> bool {
        if self.datagrams.len() >= MAX_QUEUED
            || self.bytes.saturating_add(datagram.len()) > MAX_QUEUED_BYTES
        {
            return false;
        }
        self.bytes += datagram.len();
        self.datagrams.push_back(datagram);
        true
    }

    pub(super) fn pop(&mut self) -> Option<Vec<u8>> {
        let datagram = self.datagrams.pop_front()?;
        self.bytes -= datagram.len();
        Some(datagram)
    }
}

/// A hello fragment found in a datagram.
pub(super) struct HelloFragment<'a> {
    pub(super) header: HandshakeHeader,
    pub(super) bytes: &'a [u8],
    /// The number and version of the record it came in.
    pub(super) record_seq: u64,
    pub(super) version: ProtocolVersion,
}

/// What a datagram holds, as far as its records can be delimited.
pub(super) struct Walked<'a> {
    /// Epoch-0 hello fragments: ClientHello fragments from the client,
    /// ServerHello (and HelloRetryRequest) fragments from the back-end
    /// server.
    pub(super) fragments: Vec<HelloFragment<'a>>,
    /// An epoch-0 handshake fragment of another type, or a malformed one.
    pub(super) other_handshake: bool,
    /// The byte ranges that pass to the other side.
    kept: Vec<Range<usize>>,
    /// The epoch bits of the first record with a unified header.
    pub(super) unified_epoch: Option<u8>,
    /// An unprotected fatal alert among the kept records.
    pub(super) fatal_alert: Option<AlertDescription>,
    /// The largest record number of the epoch-0 records.
    pub(super) max_plaintext_seq: Option<u64>,
}

impl<'a> Walked<'a> {
    /// Walks the records of `datagram` from the client (`from_client`) or
    /// from the back-end server.
    ///
    /// From the client, epoch-0 handshake records are never kept (only
    /// their ClientHello fragments are read), nor are records that cannot
    /// be delimited or have no place in DTLS 1.3; epoch-0 alerts and ACKs,
    /// and everything from the first unified header on, are. A record that
    /// cannot be delimited, or an epoch-0 handshake record whose fragments
    /// cannot, ends the walk: what follows it, which may be part of a
    /// ClientHelloOuter, is not kept. From the
    /// back-end server everything is kept but epoch-0 ACKs, which number
    /// the records the client-facing server wrote rather than the client's.
    pub(super) fn new(datagram: &'a [u8], from_client: bool) -> Self {
        let mut walked = Self {
            fragments: Vec::new(),
            other_handshake: false,
            kept: Vec::new(),
            unified_epoch: None,
            fatal_alert: None,
            max_plaintext_seq: None,
        };
        let hello = match from_client {
            true => u8::from(HandshakeType::ClientHello),
            false => u8::from(HandshakeType::ServerHello),
        };
        let mut at = 0;
        while let Some(&first) = datagram.get(at) {
            let rest = &datagram[at..];
            if first & 0xe0 == 0x20 {
                // A unified header (RFC 9147 §4): protected records, whose
                // connection ID length only the endpoints know. The rest
                // of the datagram passes as it is.
                walked.unified_epoch = Some(first & 0x03);
                walked.kept.push(at..datagram.len());
                break;
            }
            let Some(record) = wire::parse_record(rest, 0) else {
                if !from_client {
                    walked.kept.push(at..datagram.len());
                }
                break;
            };
            let range = at..at + record.body.end;
            let body = &rest[record.body.clone()];
            at = range.end;
            let Header::Plaintext {
                typ,
                version,
                epoch,
                seq,
                ..
            } = record.header
            else {
                break;
            };
            if epoch == 0 {
                walked.max_plaintext_seq =
                    Some(walked.max_plaintext_seq.map_or(seq, |m| m.max(seq)));
            }
            match (typ, epoch) {
                (ContentType::Handshake, 0) => {
                    let whole = walked.hello_fragments(body, hello, seq, version);
                    if !from_client {
                        walked.kept.push(range);
                    } else if !whole {
                        break;
                    }
                }
                (ContentType::Ack, 0) if !from_client => {}
                (ContentType::Alert, 0) => {
                    walked.note_alert(body);
                    walked.kept.push(range);
                }
                (ContentType::Ack, 0) => walked.kept.push(range),
                _ if !from_client => walked.kept.push(range),
                _ => {}
            }
        }
        walked
    }

    /// Notes an unprotected fatal alert. As a DTLS endpoint before it
    /// authenticated its peer, only fatal error alerts count: anyone can
    /// forge an unprotected warning, close_notify or user_canceled.
    fn note_alert(&mut self, body: &[u8]) {
        if let [level, description] = body
            && AlertLevel::from(*level) == AlertLevel::Fatal
            && !matches!(
                AlertDescription::from(*description),
                AlertDescription::CloseNotify | AlertDescription::UserCanceled
            )
        {
            self.fatal_alert
                .get_or_insert(AlertDescription::from(*description));
        }
    }

    /// Reads the fragments of an epoch-0 handshake record's `body`; false
    /// if they cannot all be delimited.
    fn hello_fragments(
        &mut self,
        mut body: &'a [u8],
        hello: u8,
        seq: u64,
        version: ProtocolVersion,
    ) -> bool {
        while !body.is_empty() {
            let Some((header, bytes, rest)) = HandshakeHeader::read(body) else {
                self.other_handshake = true;
                return false;
            };
            body = rest;
            if header.typ != hello {
                self.other_handshake = true;
                continue;
            }
            self.fragments.push(HelloFragment {
                header,
                bytes,
                record_seq: seq,
                version,
            });
        }
        true
    }

    /// The kept records as a datagram: `datagram` itself when nothing was
    /// left out, `None` when nothing was kept.
    pub(super) fn kept_datagram(&self, datagram: &[u8]) -> Option<Vec<u8>> {
        match self.kept.as_slice() {
            [] => None,
            [only] if *only == (0..datagram.len()) => Some(datagram.to_vec()),
            ranges => {
                let mut out = Vec::new();
                for range in ranges {
                    out.extend_from_slice(datagram.get(range.clone()).unwrap_or_default());
                }
                (!out.is_empty()).then_some(out)
            }
        }
    }
}

/// Parses a reassembled hello message (in the TLS encoding of RFC 9147
/// §5.2).
pub(super) fn parse_hello(bytes: &[u8]) -> Result<Message<'static>, InvalidMessage> {
    let mut r = Reader::init(bytes);
    let parsed = HandshakeMessagePayload::read_dtls(&mut r, HELLO_VERSION)?;
    r.expect_empty("hello")?;
    Ok(Message {
        version: HELLO_VERSION,
        payload: MessagePayload::Handshake {
            parsed: parsed.into_owned(),
            encoded: Payload::Owned(bytes.to_vec()),
        },
    })
}

/// An unprotected fatal alert in a datagram of its own.
pub(super) fn alert_datagram(alert: AlertDescription, seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(PLAINTEXT_HEADER_LEN + 2);
    wire::put_plaintext_header(
        &mut out,
        ContentType::Alert,
        RECORD_VERSION,
        0,
        seq.min(wire::MAX_SEQ),
        2,
    );
    out.extend_from_slice(&[u8::from(AlertLevel::Fatal), u8::from(alert)]);
    out
}
