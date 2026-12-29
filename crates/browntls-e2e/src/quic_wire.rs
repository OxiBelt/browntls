//! The test transport of the QUIC-TLS commands (`quic-client`,
//! `quic-server`): what QUIC would carry, over one TCP connection, without
//! QUIC itself (RFC 9000 is out of scope for browntls).
//!
//! Every frame is a type byte, a big-endian `u32` length and that many
//! bytes:
//!
//! * types 0, 1 and 2: CRYPTO data at the Initial, Handshake and 1-RTT
//!   encryption levels (0-RTT carries no CRYPTO data, RFC 9001 §4.1.4);
//! * type 0x11: one test packet protected with the 0-RTT keys, client to
//!   server;
//! * type 0x12: test packets protected with the 1-RTT keys, each way;
//! * type 0x13: one test packet protected with the Handshake keys, each way,
//!   sent as soon as a side has them;
//! * type 0xff: a close, whose body is the `u64` QUIC error code (a
//!   CRYPTO_ERROR `0x0100 + alert`, RFC 9001 §4.8, or PROTOCOL_VIOLATION
//!   0x0a), sent by the side whose handshake failed.
//!
//! A test packet is a short-header packet with a 4-byte packet number
//! ([`header`]), unique per path and direction at each encryption level.
//! Paired 1-RTT frames reuse the same number on different paths, in order
//! of path ID, with the RFC 10069 §2.4 nonce. The payload is sealed with the
//! packet key and the header as associated data, then the header protection
//! of RFC 9001 §5.4 is applied. The receiver removes the header protection,
//! checks the header and opens the payload. browntls derives these keys
//! with `browntls::quic`. The Go peer (`tests/e2e/peer/go/quic.go`) derives
//! them with its own RFC 9001 §5 code from the secrets crypto/tls hands out, so
//! an opened packet shows that both derivations agree on the secrets of that
//! level (the Go code checks itself against RFC 9001 Appendix A when its
//! image is built).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use browntls::quic::{DirectionalKeys, HeaderProtectionKey, PacketKey};

use super::Result;

/// CRYPTO data levels, as the frame types that carry them.
pub(super) const INITIAL: u8 = 0;
pub(super) const HANDSHAKE: u8 = 1;
pub(super) const ONE_RTT: u8 = 2;
/// A test packet under the 0-RTT keys.
pub(super) const ZERO_RTT_PACKET: u8 = 0x11;
/// A test packet under the 1-RTT keys.
pub(super) const ONE_RTT_PACKET: u8 = 0x12;
/// A test packet under the Handshake keys.
pub(super) const HANDSHAKE_PACKET: u8 = 0x13;
/// A close with a QUIC error code.
const CLOSE: u8 = 0xff;

/// QUIC PROTOCOL_VIOLATION (RFC 9000 §20.1): what a side sends when the
/// peer broke a transport rule, such as CRYPTO data at a level it holds no
/// keys for.
pub(super) const PROTOCOL_VIOLATION: u64 = 0x0a;

/// The transport parameters each side sends: opaque to TLS, so any fixed
/// bytes do, as long as the two differ.
pub(super) const CLIENT_PARAMS: &[u8] = b"browntls-e2e client transport parameters";
pub(super) const SERVER_PARAMS: &[u8] = b"browntls-e2e server transport parameters";

/// QUIC v2 parameters with distinct test connection IDs and RFC 9368 §3
/// Version Information (0x11): chosen v2, available v2.
pub(super) const V2_CLIENT_PARAMS: &[u8] = b"\x0f\x01\x01\x11\x08\x6b\x33\x43\xcf\x6b\x33\x43\xcf";
pub(super) const V2_SERVER_PARAMS: &[u8] =
    b"\x00\x01\x03\x0f\x01\x02\x11\x08\x6b\x33\x43\xcf\x6b\x33\x43\xcf";

/// The exporter both sides print (RFC 8446 §7.5 as RFC 9846 §7.5 keeps it).
pub(super) const EXPORTER_LABEL: &[u8] = b"EXPORTER-browntls-e2e-quic";
pub(super) const EXPORTER_CONTEXT: &[u8] = b"quic-tls";
pub(super) const EXPORTER_LEN: usize = 32;

/// The payload of each side's test packet.
pub(super) const CLIENT_PAYLOAD: &[u8] = b"quic-tls e2e 1-RTT payload from the client";
pub(super) const SERVER_PAYLOAD: &[u8] = b"quic-tls e2e 1-RTT payload from the server";
pub(super) const EARLY_PAYLOAD: &[u8] = b"quic-tls e2e 0-RTT payload from the client";
pub(super) const CLIENT_HANDSHAKE_PAYLOAD: &[u8] =
    b"quic-tls e2e Handshake payload from the client";
pub(super) const SERVER_HANDSHAKE_PAYLOAD: &[u8] =
    b"quic-tls e2e Handshake payload from the server";

/// The packet number of the test packet at each level.
pub(super) const ZERO_RTT_PN: u32 = 7;
pub(super) const HANDSHAKE_PN: u32 = 0x0102;
pub(super) const ONE_RTT_PN: u32 = 0x1a2b;

/// A short test packet header with the Key Phase bit, an 8-byte connection
/// ID and a 4-byte packet number.
fn header(pn: u32, key_phase: bool) -> [u8; SAMPLE_OFFSET] {
    let mut header = *b"\x43quic-e2e\x00\x00\x00\x00";
    header[0] |= u8::from(key_phase) << 2;
    header[PN_OFFSET..].copy_from_slice(&pn.to_be_bytes());
    header
}

/// Where the packet number starts in [`header`].
const PN_OFFSET: usize = 9;
/// RFC 9001 §5.4.2: the sample starts four bytes after the packet number
/// offset, here at the first byte after the header.
const SAMPLE_OFFSET: usize = PN_OFFSET + 4;

/// The largest frame either side accepts.
const MAX_FRAME: usize = 1 << 16;

/// A frame of the test transport.
#[derive(Debug)]
pub(super) enum Frame {
    /// CRYPTO data at a level.
    Crypto(u8, Vec<u8>),
    /// A protected test packet ([`ZERO_RTT_PACKET`], [`ONE_RTT_PACKET`] or
    /// [`HANDSHAKE_PACKET`]).
    Packet(u8, Vec<u8>),
    /// The peer closed with this error code.
    Close(u64),
}

/// One TCP connection carrying frames.
#[derive(Debug)]
pub(super) struct Wire {
    sock: TcpStream,
    deadline: Option<Instant>,
}

impl Wire {
    pub(super) fn new(sock: TcpStream) -> Self {
        Self {
            sock,
            deadline: None,
        }
    }

    pub(super) fn with_deadline(sock: TcpStream, deadline: Instant) -> Self {
        Self {
            sock,
            deadline: Some(deadline),
        }
    }

    pub(super) fn cancel(&self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }

    fn remaining(deadline: Instant) -> std::io::Result<Duration> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "QUIC relay deadline"))
    }

    fn read_one(&mut self, buf: &mut [u8], deadline: Option<Instant>) -> std::io::Result<usize> {
        loop {
            if let Some(deadline) = deadline {
                self.sock
                    .set_read_timeout(Some(Self::remaining(deadline)?))?;
            }
            match self.sock.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }

    fn read_all(&mut self, mut buf: &mut [u8], deadline: Option<Instant>) -> std::io::Result<()> {
        if deadline.is_none() {
            return self.sock.read_exact(buf);
        }
        while !buf.is_empty() {
            let size = self.read_one(buf, deadline)?;
            if size == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            buf = &mut buf[size..];
        }
        Ok(())
    }

    pub(super) fn send(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        let len = u32::try_from(body.len()).map_err(|_| "frame too long".to_owned())?;
        let mut frame = Vec::with_capacity(5 + body.len());
        frame.push(kind);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(body);
        if let Some(deadline) = self.deadline {
            let mut rest = frame.as_slice();
            while !rest.is_empty() {
                let remaining = Self::remaining(deadline).map_err(|e| format!("send: {e}"))?;
                self.sock
                    .set_write_timeout(Some(remaining))
                    .map_err(|e| format!("send: {e}"))?;
                match self.sock.write(rest) {
                    Ok(0) => return Err("send: zero-length write".into()),
                    Ok(n) => rest = &rest[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(format!("send: {e}")),
                }
            }
            Ok(())
        } else {
            self.sock
                .write_all(&frame)
                .and_then(|()| self.sock.flush())
                .map_err(|e| format!("send: {e}"))
        }
    }

    /// Sends a close with `code`; a failure to do so is not reported, as
    /// the connection is ending anyway.
    pub(super) fn close(&mut self, code: u64) {
        let _ = self.send(CLOSE, &code.to_be_bytes());
    }

    pub(super) fn recv(&mut self) -> Result<Frame> {
        self.recv_or_end()?
            .ok_or_else(|| "receive: the peer ended the connection".to_owned())
    }

    pub(super) fn recv_before(&mut self, deadline: Instant) -> Result<Frame> {
        self.recv_or_end_before(Some(deadline))?
            .ok_or_else(|| "receive: the peer ended the connection".to_owned())
    }

    /// The next frame, or `None` once the peer has ended the connection
    /// between frames.
    pub(super) fn recv_or_end(&mut self) -> Result<Option<Frame>> {
        self.recv_or_end_before(None)
    }

    fn recv_or_end_before(&mut self, deadline: Option<Instant>) -> Result<Option<Frame>> {
        let deadline = match (self.deadline, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let mut head = [0u8; 5];
        let first = self
            .read_one(&mut head[..1], deadline)
            .map_err(|e| format!("receive: {e}"))?;
        if first == 0 {
            return Ok(None);
        }
        self.read_all(&mut head[1..], deadline)
            .map_err(|e| format!("receive: {e}"))?;
        let [kind, len @ ..] = head;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_FRAME {
            return Err(format!("frame of {len} bytes"));
        }
        let mut body = vec![0u8; len];
        self.read_all(&mut body, deadline)
            .map_err(|e| format!("receive: {e}"))?;
        match kind {
            INITIAL | HANDSHAKE | ONE_RTT => Ok(Some(Frame::Crypto(kind, body))),
            ZERO_RTT_PACKET | ONE_RTT_PACKET | HANDSHAKE_PACKET => {
                Ok(Some(Frame::Packet(kind, body)))
            }
            CLOSE => {
                let code: [u8; 8] = body
                    .try_into()
                    .map_err(|_| "close frame without a 64-bit code".to_owned())?;
                Ok(Some(Frame::Close(u64::from_be_bytes(code))))
            }
            _ => Err(format!("unknown frame type {kind:#04x}")),
        }
    }

    /// Sends `frame` as it was received: what a relay passes unchanged.
    pub(super) fn forward(&mut self, frame: &Frame) -> Result<()> {
        match frame {
            Frame::Crypto(kind, body) | Frame::Packet(kind, body) => self.send(*kind, body),
            Frame::Close(code) => self.send(CLOSE, &code.to_be_bytes()),
        }
    }

    /// A second handle on the same connection, for a relay's other
    /// direction.
    pub(super) fn try_clone(&self) -> Result<Self> {
        let sock = self.sock.try_clone().map_err(|e| format!("socket: {e}"))?;
        Ok(Self {
            sock,
            deadline: self.deadline,
        })
    }

    /// Half-closes the connection: nothing more is sent on it.
    pub(super) fn end(&self) {
        let _ = self.sock.shutdown(Shutdown::Write);
    }

    /// Ends the connection: half-closes it and drains what the peer still
    /// sends, so that its last frames are not lost to a reset.
    pub(super) fn finish(mut self) {
        let _ = self.sock.shutdown(Shutdown::Write);
        let mut sink = [0u8; 4096];
        if let Some(deadline) = self.deadline {
            let deadline = deadline.min(Instant::now() + Duration::from_secs(2));
            while matches!(self.read_one(&mut sink, Some(deadline)), Ok(n) if n > 0) {}
        } else {
            let _ = self.sock.set_read_timeout(Some(Duration::from_secs(2)));
            while matches!(self.sock.read(&mut sink), Ok(n) if n > 0) {}
        }
    }
}

/// Protects `payload` as test packet `pn` with `keys`.
pub(super) fn seal(keys: &DirectionalKeys, pn: u32, payload: &[u8]) -> Result<Vec<u8>> {
    seal_phase(&*keys.header, &*keys.packet, pn, false, None, payload)
}

/// Protects the packet while retaining the original header protection key.
pub(super) fn seal_phase(
    header_key: &dyn HeaderProtectionKey,
    packet_key: &dyn PacketKey,
    pn: u32,
    key_phase: bool,
    path: Option<u32>,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let header = header(pn, key_phase);
    let mut packet = header.to_vec();
    let mut body = payload.to_vec();
    let tag = match path {
        Some(id) => packet_key.encrypt_in_place_for_path(id, pn.into(), &header, &mut body),
        None => packet_key.encrypt_in_place(pn.into(), &header, &mut body),
    }
    .map_err(|e| format!("packet protection: {e}"))?;
    body.extend_from_slice(tag.as_ref());
    packet.extend_from_slice(&body);
    let (header, rest) = packet.split_at_mut(SAMPLE_OFFSET);
    let sample = rest
        .get(..header_key.sample_len())
        .ok_or("test packet too short to sample")?;
    let (first, pn_bytes) = header.split_at_mut(PN_OFFSET);
    header_key
        .encrypt_in_place(sample, &mut first[0], pn_bytes)
        .map_err(|e| format!("header protection: {e}"))?;
    Ok(packet)
}

/// Removes the protection of test packet `pn` with `keys`: checks the
/// header and returns the payload.
pub(super) fn open(keys: &DirectionalKeys, pn: u32, packet: &[u8]) -> Result<Vec<u8>> {
    open_phase(&*keys.header, &*keys.packet, pn, false, None, packet)
}

/// Opens a packet with the original header key and expected Key Phase bit.
pub(super) fn open_phase(
    header_key: &dyn HeaderProtectionKey,
    packet_key: &dyn PacketKey,
    pn: u32,
    key_phase: bool,
    path: Option<u32>,
    packet: &[u8],
) -> Result<Vec<u8>> {
    let mut packet = packet.to_vec();
    if packet.len() < SAMPLE_OFFSET {
        return Err("test packet shorter than its header".into());
    }
    let (header, rest) = packet.split_at_mut(SAMPLE_OFFSET);
    let sample = rest
        .get(..header_key.sample_len())
        .ok_or("test packet too short to sample")?;
    let (first, pn_bytes) = header.split_at_mut(PN_OFFSET);
    header_key
        .decrypt_in_place(sample, &mut first[0], pn_bytes)
        .map_err(|e| format!("header protection: {e}"))?;
    if *header != self::header(pn, key_phase) {
        return Err(format!(
            "test packet header {} after removing header protection",
            hex(header)
        ));
    }
    let (header, body) = packet.split_at_mut(SAMPLE_OFFSET);
    match path {
        Some(id) => packet_key.decrypt_in_place_for_path(id, pn.into(), header, body),
        None => packet_key.decrypt_in_place(pn.into(), header, body),
    }
    .map(<[u8]>::to_vec)
    .map_err(|e| format!("test packet does not open: {e}"))
}

/// Lower-case hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The name of a CRYPTO level, as both peers report it.
pub(super) fn level_name(level: u8) -> &'static str {
    match level {
        INITIAL => "Initial",
        HANDSHAKE => "Handshake",
        _ => "OneRtt",
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn partial_frame_progress_does_not_extend_deadline() -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut sender = TcpStream::connect(listener.local_addr()?)?;
        let (receiver, _) = listener.accept()?;
        let writer = std::thread::spawn(move || {
            let mut frame = vec![ZERO_RTT_PACKET, 0, 0, 0, 32];
            frame.extend_from_slice(&[0; 32]);
            for byte in frame {
                if sender.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let mut wire = Wire::new(receiver);
        let deadline = Instant::now() + Duration::from_millis(100);
        assert!(wire.recv_before(deadline).is_err());
        drop(wire);
        assert!(writer.join().is_ok());
        Ok(())
    }

    #[test]
    fn connection_deadline_carries_through_a_clone() -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let _sender = TcpStream::connect(listener.local_addr()?)?;
        let (receiver, _) = listener.accept()?;
        let mut wire = Wire::with_deadline(receiver, Instant::now());
        assert!(wire.recv().is_err());
        let mut clone = wire.try_clone().map_err(std::io::Error::other)?;
        assert!(clone.send(ZERO_RTT_PACKET, &[]).is_err());
        Ok(())
    }

    #[test]
    fn final_drain_stops_at_connection_deadline() -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut sender = TcpStream::connect(listener.local_addr()?)?;
        let (receiver, _) = listener.accept()?;
        let writer = std::thread::spawn(move || {
            while sender.write_all(&[0]).is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let start = Instant::now();
        Wire::with_deadline(receiver, start + Duration::from_millis(100)).finish();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(writer.join().is_ok());
        Ok(())
    }
}
