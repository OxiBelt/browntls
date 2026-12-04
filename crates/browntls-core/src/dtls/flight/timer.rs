//! The retransmission timer (RFC 9147 §5.8.2): where it starts, and the
//! round-trip time it follows once an exchange went through cleanly.
//!
//! The timer starts at the configured initial value (one second by
//! default) and doubles on every retransmission, up to 60 seconds. Once a
//! flight, or a post-handshake message, is acknowledged without having
//! been sent twice, the time from its last first transmission to the
//! acknowledgement is a round-trip time sample (Karn's rule), and the
//! timer of what follows starts at 1.5 times that, within 100 ms and 60
//! seconds. After an exchange that needed retransmissions the timer keeps
//! its (doubled) value until a clean one (RFC 9147 §5.8.2).
//!
//! Samples come only from protected acknowledgements: an ACK record, or
//! the peer's next flight of the main handshake when it arrives under
//! record protection. An attacker who can forge unprotected records (a
//! ServerHello, an unprotected ACK) therefore cannot shorten the timer to
//! make this endpoint retransmit faster. A sample includes the time the
//! peer took to answer: a DTLS 1.3 server's sample from the client's next
//! flight includes the client's processing of the server's flight, such as
//! certificate verification and selection. The post-handshake answer that
//! may wait for the application (a client's Certificate answering a
//! CertificateRequest), and DTLS 1.2 application data acknowledging a
//! last flight, give no sample; ACKs of other post-handshake messages do.

use core::time::Duration;

use super::Outgoing;
use crate::conn::SideData;
use crate::dtls::{ConnectionCommon, Settings};
use crate::error::Error;

/// The first retransmission timeout by default (RFC 9147 §5.8.2).
pub(in crate::dtls) const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// The retransmission timeout doubles up to this (RFC 9147 §5.8.2).
pub(super) const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// The shortest retransmission timeout, configured or measured.
const MIN_TIMEOUT: Duration = Duration::from_millis(100);

impl Settings {
    /// Sets the first retransmission timeout of each flight (RFC 9147
    /// §5.8.2). The default is one second; 100 ms through 60 seconds are
    /// accepted. Profiles may choose another value: RFC 9147 recommends
    /// 400 ms for DTLS-SRTP (RFC 5764) when the round-trip time is
    /// unknown. The timeout doubles on every expiry, up to 60 seconds.
    ///
    /// Once an exchange is acknowledged without a retransmission, the
    /// timeout of what follows is 1.5 times its measured round-trip time
    /// instead (see [`ConnectionCommon::rtt_estimate`]).
    pub fn with_initial_retransmission_timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        if !(MIN_TIMEOUT..=MAX_TIMEOUT).contains(&timeout) {
            return Err(Error::General(alloc::format!(
                "DTLS retransmission timeout {timeout:?} is outside \
                 {MIN_TIMEOUT:?}..={MAX_TIMEOUT:?}"
            )));
        }
        self.initial_timeout = timeout;
        Ok(self)
    }
}

impl<Data: SideData> ConnectionCommon<Data> {
    /// The round-trip time of the last exchange acknowledged without a
    /// retransmission (RFC 9147 §5.8.2), under record protection, if there
    /// was one. The retransmission timeout follows it.
    ///
    /// It is measured on the caller's clock, from when the last part of a
    /// flight or message was first written to when the protected record
    /// acknowledging it was read, so it includes any delay the peer took to
    /// acknowledge or answer (a DTLS 1.3 server's sample from the client's
    /// final flight includes the client's certificate processing). It is at
    /// most 60 seconds. Callers may use it, for example, for the RFC 9853
    /// path validation timeout (three times the round-trip time).
    pub fn rtt_estimate(&self) -> Option<Duration> {
        self.dtls().out.rtt
    }
}

impl Outgoing {
    /// Fragments went out at `now`: while nothing was sent twice, they
    /// were sent for the first time.
    pub(super) fn note_sent(&mut self, now: Duration) {
        if self.clean {
            self.sent_at = Some(now);
        }
    }

    /// Everything was acknowledged: an acknowledgement under record
    /// protection (`sample`) of what was sent once measures the round-trip
    /// time, and the next timeout starts from it, or from the initial value
    /// while nothing was measured. After retransmissions the current
    /// timeout stays (RFC 9147 §5.8.2).
    pub(super) fn settle_timer(&mut self, sample: bool) {
        if !self.clean {
            self.sent_at = None;
            self.clean = true;
            return;
        }
        if sample && let Some(sent_at) = self.sent_at {
            self.rtt = Some(self.now.saturating_sub(sent_at).min(MAX_TIMEOUT));
        }
        self.timeout = match self.rtt {
            Some(rtt) => (rtt.saturating_mul(3) / 2).clamp(MIN_TIMEOUT, MAX_TIMEOUT),
            None => self.initial_timeout,
        };
        self.sent_at = None;
        self.clean = true;
    }
}
