//! Framing for complete UDP datagrams inside authenticated DTLS records.

use alloc::vec::Vec;
use core::time::Duration;

use crate::error::Error;

const VERSION: u8 = 1;
const HEADER_LEN: usize = 13;
const MAX_DATAGRAM_LEN: usize = 65_507;
const MAX_INCOMPLETE: usize = 4;
const MAX_REASSEMBLY_BYTES: usize = 128 * 1024;
const EXPIRY: Duration = Duration::from_secs(2);

/// Encodes outbound datagrams and reassembles inbound fragments.
///
/// One codec is intended per direction. Its caller must only pass application
/// data from authenticated DTLS records and provide monotonic `now` values.
pub(super) struct FrameCodec {
    next_id: Option<u64>,
    incomplete: Vec<Incomplete>,
    allocated: usize,
}

struct Incomplete {
    id: u64,
    total: usize,
    started: Duration,
    bytes: Vec<u8>,
    received: Vec<u8>,
    received_count: usize,
    allocation: usize,
}

impl FrameCodec {
    pub(super) fn new() -> Self {
        Self {
            next_id: Some(0),
            incomplete: Vec::new(),
            allocated: 0,
        }
    }

    /// Splits one complete datagram into frames no larger than
    /// `max_record_data`, including each frame's header.
    pub(super) fn encode(
        &mut self,
        datagram: &[u8],
        max_record_data: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        if datagram.len() > MAX_DATAGRAM_LEN {
            return Err(invalid("UDP datagram exceeds the maximum size"));
        }
        let id = self
            .next_id
            .ok_or_else(|| invalid("datagram identifier space exhausted"))?;
        if max_record_data < HEADER_LEN {
            return Err(invalid(
                "record data limit is smaller than the frame header",
            ));
        }

        let fragment_limit = max_record_data - HEADER_LEN;
        if !datagram.is_empty() && fragment_limit == 0 {
            return Err(invalid("record data limit leaves no fragment space"));
        }
        let count = if datagram.is_empty() {
            1
        } else {
            1 + (datagram.len() - 1) / fragment_limit
        };
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(count)
            .map_err(|_| allocation_error())?;

        let mut offset = 0usize;
        loop {
            let fragment_len = if datagram.is_empty() {
                0
            } else {
                (datagram.len() - offset).min(fragment_limit)
            };
            let frame_len = HEADER_LEN
                .checked_add(fragment_len)
                .ok_or_else(|| invalid("frame length overflow"))?;
            let mut frame = Vec::new();
            frame
                .try_reserve_exact(frame_len)
                .map_err(|_| allocation_error())?;
            frame.push(VERSION);
            frame.extend_from_slice(&id.to_be_bytes());
            frame.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
            frame.extend_from_slice(&(offset as u16).to_be_bytes());
            frame.extend_from_slice(&datagram[offset..offset + fragment_len]);
            frames.push(frame);

            offset += fragment_len;
            if offset == datagram.len() {
                break;
            }
        }

        self.next_id = id.checked_add(1);
        Ok(frames)
    }

    /// Adds one authenticated frame, returning a datagram only when complete.
    pub(super) fn ingest(&mut self, frame: &[u8], now: Duration) -> Result<Option<Vec<u8>>, Error> {
        self.expire(now);
        if frame.len() < HEADER_LEN || frame[0] != VERSION {
            return Err(invalid("malformed tunnel frame"));
        }
        let id = u64::from_be_bytes(
            frame[1..9]
                .try_into()
                .map_err(|_| invalid("malformed tunnel frame"))?,
        );
        let total = usize::from(u16::from_be_bytes([frame[9], frame[10]]));
        let offset = usize::from(u16::from_be_bytes([frame[11], frame[12]]));
        let fragment = &frame[HEADER_LEN..];
        let end = offset
            .checked_add(fragment.len())
            .ok_or_else(|| invalid("fragment range overflow"))?;
        if total > MAX_DATAGRAM_LEN
            || end > total
            || (total == 0 && (offset != 0 || !fragment.is_empty()))
            || (total != 0 && fragment.is_empty())
        {
            return Err(invalid("malformed tunnel fragment range"));
        }
        if total == 0 {
            return Ok(Some(Vec::new()));
        }

        let existing = self.incomplete.iter().position(|entry| entry.id == id);
        let index = match existing {
            Some(index) if self.incomplete[index].total != total => {
                self.remove(index);
                return Err(invalid("inconsistent tunnel datagram length"));
            }
            Some(index) => index,
            None => {
                if self.incomplete.len() >= MAX_INCOMPLETE {
                    return Err(invalid("too many incomplete tunnel datagrams"));
                }
                let bitmap_len = total
                    .checked_add(7)
                    .ok_or_else(|| invalid("reassembly bitmap length overflow"))?
                    / 8;
                let allocation = total
                    .checked_add(bitmap_len)
                    .ok_or_else(|| invalid("reassembly allocation overflow"))?;
                let new_allocated = self
                    .allocated
                    .checked_add(allocation)
                    .ok_or_else(|| invalid("reassembly budget overflow"))?;
                if new_allocated > MAX_REASSEMBLY_BYTES {
                    return Err(invalid("tunnel reassembly budget exceeded"));
                }

                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(total)
                    .map_err(|_| allocation_error())?;
                bytes.resize(total, 0);
                let mut received = Vec::new();
                received
                    .try_reserve_exact(bitmap_len)
                    .map_err(|_| allocation_error())?;
                received.resize(bitmap_len, 0);
                self.incomplete
                    .try_reserve(1)
                    .map_err(|_| allocation_error())?;
                self.incomplete.push(Incomplete {
                    id,
                    total,
                    started: now,
                    bytes,
                    received,
                    received_count: 0,
                    allocation,
                });
                self.allocated = new_allocated;
                self.incomplete.len() - 1
            }
        };

        let entry = &mut self.incomplete[index];
        for (relative, value) in fragment.iter().copied().enumerate() {
            let position = offset + relative;
            let mask = 1u8 << (position % 8);
            let slot = &mut entry.received[position / 8];
            if *slot & mask != 0 {
                if entry.bytes[position] != value {
                    self.remove(index);
                    return Err(invalid("conflicting tunnel fragment overlap"));
                }
            } else {
                *slot |= mask;
                entry.bytes[position] = value;
                entry.received_count += 1;
            }
        }
        if entry.received_count == entry.total {
            let complete = self.incomplete.remove(index);
            self.allocated -= complete.allocation;
            return Ok(Some(complete.bytes));
        }
        Ok(None)
    }

    /// Removes incomplete datagrams that have reached their two-second age.
    pub(super) fn expire(&mut self, now: Duration) {
        let mut index = 0;
        while index < self.incomplete.len() {
            if now.saturating_sub(self.incomplete[index].started) >= EXPIRY {
                self.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// The next deadline at which an incomplete datagram expires.
    pub(super) fn next_expiry(&self) -> Option<Duration> {
        self.incomplete
            .iter()
            .filter_map(|entry| entry.started.checked_add(EXPIRY))
            .min()
    }

    pub(super) fn reassembly_bytes(&self) -> usize {
        self.allocated
    }

    fn remove(&mut self, index: usize) {
        let entry = self.incomplete.remove(index);
        self.allocated -= entry.allocation;
    }
}

fn invalid(message: &'static str) -> Error {
    Error::General(message.into())
}

fn allocation_error() -> Error {
    invalid("tunnel frame allocation failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u64, total: u16, offset: u16, bytes: &[u8]) -> Vec<u8> {
        let mut result = Vec::with_capacity(HEADER_LEN + bytes.len());
        result.push(VERSION);
        result.extend_from_slice(&id.to_be_bytes());
        result.extend_from_slice(&total.to_be_bytes());
        result.extend_from_slice(&offset.to_be_bytes());
        result.extend_from_slice(bytes);
        result
    }

    #[test]
    fn splits_reorders_and_accepts_identical_duplicates() {
        let mut sender = FrameCodec::new();
        let frames = sender.encode(b"abcdefgh", 17).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(u64::from_be_bytes(frames[0][1..9].try_into().unwrap()), 0);
        let next = sender.encode(b"x", 14).unwrap();
        assert_eq!(u64::from_be_bytes(next[0][1..9].try_into().unwrap()), 1);
        let mut receiver = FrameCodec::new();
        assert_eq!(receiver.ingest(&frames[0], Duration::ZERO).unwrap(), None);
        assert_eq!(receiver.ingest(&frames[0], Duration::ZERO).unwrap(), None);
        assert_eq!(
            receiver.ingest(&frames[1], Duration::ZERO).unwrap(),
            Some(b"abcdefgh".to_vec())
        );
    }

    #[test]
    fn rejects_malformed_and_conflicting_frames() {
        let mut codec = FrameCodec::new();
        assert!(codec.ingest(&[], Duration::ZERO).is_err());
        let mut wrong_version = frame(1, 2, 0, b"a");
        wrong_version[0] = 2;
        assert!(codec.ingest(&wrong_version, Duration::ZERO).is_err());
        assert!(codec.ingest(&frame(1, 2, 2, b"a"), Duration::ZERO).is_err());
        assert_eq!(
            codec.ingest(&frame(3, 2, 0, b"a"), Duration::ZERO).unwrap(),
            None
        );
        assert!(codec.ingest(&frame(3, 2, 0, b"b"), Duration::ZERO).is_err());
        assert_eq!(
            codec.ingest(&frame(4, 2, 0, b"a"), Duration::ZERO).unwrap(),
            None
        );
        assert!(codec.ingest(&frame(4, 3, 1, b"b"), Duration::ZERO).is_err());
    }

    #[test]
    fn enforces_incomplete_count_and_memory_budget() {
        let mut codec = FrameCodec::new();
        for id in 0..4 {
            assert_eq!(
                codec
                    .ingest(&frame(id, 2, 0, b"a"), Duration::ZERO)
                    .unwrap(),
                None
            );
        }
        assert!(codec.ingest(&frame(5, 2, 0, b"a"), Duration::ZERO).is_err());

        let mut codec = FrameCodec::new();
        assert_eq!(
            codec
                .ingest(&frame(1, 65_507, 0, b"x"), Duration::ZERO)
                .unwrap(),
            None
        );
        assert!(
            codec
                .ingest(&frame(2, 65_507, 0, b"x"), Duration::ZERO)
                .is_err()
        );
    }

    #[test]
    fn expires_at_two_seconds_and_reports_next_deadline() {
        let mut codec = FrameCodec::new();
        assert_eq!(
            codec
                .ingest(&frame(1, 2, 0, b"a"), Duration::from_secs(3))
                .unwrap(),
            None
        );
        assert_eq!(codec.next_expiry(), Some(Duration::from_secs(5)));
        codec.expire(Duration::from_millis(4_999));
        assert!(codec.next_expiry().is_some());
        codec.expire(Duration::from_secs(5));
        assert_eq!(codec.next_expiry(), None);
        assert_eq!(codec.allocated, 0);
    }

    #[test]
    fn handles_empty_and_maximum_udp_datagrams() {
        let mut sender = FrameCodec::new();
        let empty = sender.encode(&[], HEADER_LEN).unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].len(), HEADER_LEN);
        let mut receiver = FrameCodec::new();
        assert_eq!(
            receiver.ingest(&empty[0], Duration::ZERO).unwrap(),
            Some(Vec::new())
        );

        let datagram = alloc::vec![0x5a; MAX_DATAGRAM_LEN];
        let frames = sender.encode(&datagram, 1200).unwrap();
        assert!(frames.iter().all(|part| part.len() <= 1200));
        let mut receiver = FrameCodec::new();
        let mut complete = None;
        for part in frames.iter().rev() {
            let output = receiver.ingest(part, Duration::ZERO).unwrap();
            if output.is_some() {
                complete = output;
            }
        }
        assert_eq!(complete.as_deref(), Some(datagram.as_slice()));
    }

    #[test]
    fn identifier_exhaustion_fails_without_wrapping() {
        let mut codec = FrameCodec::new();
        codec.next_id = Some(u64::MAX);
        assert!(codec.encode(&[], HEADER_LEN).is_ok());
        assert!(codec.encode(&[], HEADER_LEN).is_err());
    }
}
