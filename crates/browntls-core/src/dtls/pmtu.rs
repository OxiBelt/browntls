//! The datagram size (RFC 9147 §4.4, RFC 6347 §4.1.1.1): the configured
//! path MTU, and the smaller size handshake output falls back to when its
//! retransmissions go unanswered or the transport refuses a datagram as
//! too big.
//!
//! Back-off steps go down a short ladder of sizes that common paths carry:
//! 1200 bytes (the default, which leaves room for the IPv6 and UDP headers
//! and some tunnelling within the 1280-byte IPv6 minimum MTU), 548 bytes
//! (the 576-byte datagram every IPv4 host accepts, less its 28 bytes of
//! headers), then the 256-byte minimum. Each step applies to everything
//! [`ConnectionCommon::write_datagram`] produces: handshake fragments,
//! ACKs and alerts. It stays for the rest of the connection, as later
//! flights would meet the same path, until [`ConnectionCommon::set_mtu`]
//! sets a size again; a peer CID selected or changed since, which leaves
//! the smaller size no room, moves it up the ladder or ends it.
//! Application data is not affected: [`Settings`] and
//! [`ConnectionCommon::set_mtu`] alone decide its size and
//! [`ConnectionCommon::max_application_data`], as a back-off on timeouts
//! only guesses that the path is smaller (the loss may have had another
//! cause) and data already sized to the old limit must not start failing.

use super::connection::ConnectionCommon;
use super::state::{DEFAULT_MTU, Dtls, MAX_MTU, MIN_MTU, Settings};
use crate::conn::SideData;
use crate::error::Error;

/// The sizes handshake output backs off to, largest first.
const BACK_OFF: [usize; 3] = [DEFAULT_MTU, 548, MIN_MTU];

/// How many retransmissions of a flight go unanswered before the next one
/// is smaller: RFC 6347 §4.1.1.1 finds two or three appropriate. A flight
/// that holds a ClientHello keeps its size: a stateless server (RFC 9147
/// §5.1) may not reassemble a fragmented ClientHello, and an absent
/// server, rather than a small path, is the usual reason for silence.
pub(super) const BACK_OFF_AFTER: u32 = 2;

impl Settings {
    /// Sets the largest datagram a connection sends from the start: the
    /// path MTU less the IP and UDP headers. The default, 1200 bytes, suits
    /// any IPv6 path; 256 to 65507 bytes are accepted. A server that
    /// [`super::Acceptor`] admits starts with it too.
    /// [`ConnectionCommon::set_mtu`] changes it later.
    pub fn with_mtu(mut self, mtu: usize) -> Result<Self, Error> {
        check_mtu(mtu)?;
        self.mtu = mtu;
        Ok(self)
    }
}

fn check_mtu(mtu: usize) -> Result<(), Error> {
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(Error::General(alloc::format!(
            "DTLS datagram size {mtu} is outside {MIN_MTU}..={MAX_MTU}"
        )));
    }
    Ok(())
}

impl<Data: SideData> ConnectionCommon<Data> {
    /// Tells the connection that the transport refused a datagram it
    /// produced, `len` bytes long, as too big (an `EMSGSIZE` error, or an
    /// ICMP "packet too big" the caller trusts). Handshake output then
    /// backs off to a smaller size at once (RFC 9147 §4.4), and everything
    /// unacknowledged is written again, fragmented to it, for
    /// [`Self::write_datagram`]. The size stays smaller for the rest of the
    /// connection; [`Self::mtu`] and [`Self::max_application_data`] keep the
    /// configured size.
    ///
    /// A datagram larger than what the connection writes by now, written
    /// before [`Self::set_mtu`] or a back-off made it smaller, says nothing
    /// about the current size: that stays, and everything unacknowledged
    /// is written again with it.
    ///
    /// Once heartbeats are negotiated, the refused datagram may be a
    /// heartbeat one larger than [`Self::mtu`] (RFC 6520 §5.1): our path
    /// MTU probe, which is then abandoned, or our answer to the peer's
    /// probe, which is lost. The size is left alone and this returns `true`
    /// (see [`crate::heartbeat`]).
    ///
    /// Call this once for each refused datagram, the one that
    /// [`Self::write_datagram`] produced most recently, before the next
    /// one: which heartbeat datagram is meant is told from that state, not
    /// from `len` alone, and each call may send a flight again.
    ///
    /// Returns `false` when nothing smaller is possible: the size is
    /// already 256 bytes, or a selected peer CID needs more. The refused
    /// datagram itself is always lost, as is any ACK or alert it carried.
    pub fn datagram_too_big(&mut self, len: usize) -> bool {
        let heartbeat = self.wrote_heartbeat_of(len);
        if heartbeat && len > self.mtu() {
            self.abandon_refused_heartbeat(len);
            return true;
        }
        let dtls = self.dtls_mut();
        // A heartbeat datagram is not sized to the output, so that its
        // length does not tell when it was written.
        let current = heartbeat || len <= dtls.output_mtu();
        if current && !dtls.back_off_mtu(len) {
            return false;
        }
        dtls.out.retransmit_all();
        true
    }
}

impl Dtls {
    pub(crate) fn mtu(&self) -> usize {
        self.settings.mtu
    }

    pub(crate) fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        check_mtu(mtu)?;
        self.check_cid_mtu(mtu)?;
        self.settings.mtu = mtu;
        self.out.backed_off_mtu = None;
        Ok(())
    }

    /// The largest datagram of handshake output, ACKs and alerts: the
    /// configured MTU, or less after a back-off.
    pub(super) fn output_mtu(&self) -> usize {
        self.out
            .backed_off_mtu
            .map_or(self.settings.mtu, |mtu| mtu.min(self.settings.mtu))
    }

    /// Moves a back-off whose size leaves no room for a handshake fragment
    /// or an ACK with the peer CID selected or changed since up to the
    /// smallest larger size of the ladder that has room, or ends it: the
    /// configured MTU, which the same check covers, applies again.
    pub(super) fn fit_backed_off_mtu(&mut self) {
        let Some(current) = self.out.backed_off_mtu else {
            return;
        };
        if self.check_cid_mtu(self.output_mtu()).is_ok() {
            return;
        }
        self.out.backed_off_mtu = BACK_OFF
            .into_iter()
            .rev()
            .filter(|&size| size > current && size < self.settings.mtu)
            .find(|&size| self.check_cid_mtu(size).is_ok());
    }

    /// Steps handshake output down to the next size of the ladder below
    /// both `below` and the current size. Returns whether it did: not at
    /// the bottom, nor when a selected peer CID leaves no room for a
    /// handshake fragment or an ACK in the smaller size.
    pub(super) fn back_off_mtu(&mut self, below: usize) -> bool {
        let limit = below.min(self.output_mtu());
        let Some(next) = BACK_OFF.into_iter().find(|&size| size < limit) else {
            return false;
        };
        if self.check_cid_mtu(next).is_err() {
            return false;
        }
        crate::log::debug!("DTLS handshake output backs off to {next} bytes");
        self.out.backed_off_mtu = Some(next);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common_state::Side;

    #[test]
    fn back_off_walks_down_the_ladder() {
        let mut dtls = Dtls::new(Side::Client, Settings::default().with_mtu(1400).unwrap());
        assert_eq!(dtls.output_mtu(), 1400);
        assert!(dtls.back_off_mtu(usize::MAX));
        assert_eq!(dtls.output_mtu(), 1200);
        assert!(dtls.back_off_mtu(usize::MAX));
        assert_eq!(dtls.output_mtu(), 548);
        assert!(dtls.back_off_mtu(usize::MAX));
        assert_eq!(dtls.output_mtu(), 256);
        assert!(!dtls.back_off_mtu(usize::MAX));
        assert_eq!(dtls.output_mtu(), 256);
        // The configured size is unchanged, until set again.
        assert_eq!(dtls.mtu(), 1400);
        dtls.set_mtu(1000).unwrap();
        assert_eq!(dtls.output_mtu(), 1000);
        // A refused datagram smaller than the current size goes below it.
        assert!(dtls.back_off_mtu(600));
        assert_eq!(dtls.output_mtu(), 548);
    }

    #[test]
    fn settings_check_the_mtu() {
        assert!(Settings::default().with_mtu(255).is_err());
        assert!(Settings::default().with_mtu(65_508).is_err());
        let settings = Settings::default().with_mtu(256).unwrap();
        assert_eq!(Dtls::new(Side::Server, settings).mtu(), 256);
        let settings = Settings::default().with_mtu(65_507).unwrap();
        assert_eq!(Dtls::new(Side::Server, settings).mtu(), 65_507);
        assert_eq!(Dtls::new(Side::Server, Settings::default()).mtu(), 1200);
    }
}
