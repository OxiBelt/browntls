//! Handing a connection's datagrams to the socket, and the transport's
//! "too big" indication (RFC 9147 §4.4).

use alloc::vec::Vec;
use core::time::Duration;
use std::io;

use super::io_error;
use crate::conn::SideData;
use crate::dtls::ConnectionCommon;
use crate::log::debug;

/// The `EMSGSIZE` ("message too long") error number of the target, without
/// a `libc` dependency: Rust maps it to no stable [`io::ErrorKind`] (as of
/// Rust 1.100 it is `Uncategorized`), so only the raw number tells it.
const EMSGSIZE: Option<i32> = if cfg!(windows) {
    Some(10040) // WSAEMSGSIZE
} else if cfg!(any(target_os = "linux", target_os = "android")) {
    if cfg!(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
    )) {
        Some(97)
    } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
        Some(40)
    } else {
        Some(90)
    }
} else if cfg!(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
)) {
    Some(40)
} else if cfg!(any(target_os = "illumos", target_os = "solaris")) {
    Some(97)
} else {
    None
};

/// Whether `err`, from sending a datagram, says that the datagram was too
/// big for the socket or the path (`EMSGSIZE`, "message too long"). Pass
/// the size of such a datagram to
/// [`ConnectionCommon::datagram_too_big`]. The blocking and Tokio UDP
/// adapters do so for the handshake output of their connections, which
/// then backs off to a smaller size at once (RFC 9147 §4.4).
///
/// Recognized on Linux, Android, Apple platforms, the BSDs, illumos,
/// Solaris and Windows; elsewhere it is always `false`.
pub fn is_datagram_too_big(err: &io::Error) -> bool {
    EMSGSIZE.is_some_and(|code| err.raw_os_error() == Some(code))
}

/// Hands each datagram `conn` has queued to `send`. A datagram `send`
/// refuses as too big makes `conn` back off to a smaller size and write
/// its handshake output again; when it cannot, the error is returned.
pub(super) fn flush<Data: SideData>(
    conn: &mut ConnectionCommon<Data>,
    out: &mut Vec<u8>,
    now: Duration,
    mut send: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        out.clear();
        match conn.write_datagram(out, now) {
            Ok(true) => match send(out) {
                Err(err) if is_datagram_too_big(&err) && conn.datagram_too_big(out.len()) => {
                    debug!("DTLS: a datagram of {} bytes was too big", out.len());
                }
                result => result?,
            },
            Ok(false) => return Ok(()),
            Err(err) => {
                // The connection failed while writing (its output limit,
                // say) and queued its fatal alert: send that, then report.
                out.clear();
                while let Ok(true) = conn.write_datagram(out, now) {
                    if send(out).is_err() {
                        break;
                    }
                    out.clear();
                }
                return Err(io_error(err));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_too_long_is_recognized() {
        let code = EMSGSIZE.expect("EMSGSIZE is known on the test targets");
        assert!(is_datagram_too_big(&io::Error::from_raw_os_error(code)));
        assert!(!is_datagram_too_big(&io::Error::from_raw_os_error(
            code + 1
        )));
        assert!(!is_datagram_too_big(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "message too long"
        )));
    }

    /// The kernel refuses a UDP datagram larger than the largest payload.
    #[test]
    fn the_kernel_reports_message_too_long() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(socket.local_addr().unwrap()).unwrap();
        let err = socket.send(&alloc::vec![0; 70_000]).unwrap_err();
        assert!(is_datagram_too_big(&err), "{err:?}");
    }
}
