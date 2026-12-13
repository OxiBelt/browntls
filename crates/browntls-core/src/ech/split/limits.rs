//! The bounds the I/O adapters of ECH split mode over DTLS put on their
//! forwards.

use core::net::IpAddr;
use core::time::Duration;

use alloc::string::String;

use crate::error::Error;

/// The most forwards [`SplitLimits::validate`] allows: each one holds a
/// socket of its own toward the authenticated back-end relay (and, in the
/// blocking adapter, a thread).
const MAX_FORWARDS: usize = 4096;

/// The most paths [`SplitLimits::validate`] allows per forward.
const MAX_PATHS: usize = 16;

/// The highest rate of new paths [`SplitLimits::validate`] allows, per
/// second.
const MAX_NEW_PATHS_PER_SECOND: usize = 4096;

/// The longest timeout [`SplitLimits::validate`] allows: a day.
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// How many forwards an I/O adapter of ECH split mode over DTLS 1.3
/// keeps, and for how long; see the [`dtls`](super::dtls) module.
///
/// Each first ClientHello whose ECH offer decrypts costs an HPKE
/// decryption, a forward and a protected relay socket before anything checks
/// the client's address. The relay opens its loopback connection after outer
/// authentication. A forward is *unvalidated* until the authenticated
/// back-end cookie matches the decrypted second inner ClientHello and a
/// complete ServerHello arrives ([`DtlsClientFacing::is_address_validated`]).
/// The defaults:
///
/// | Field | Default |
/// |---|---|
/// | [`max_forwards`](Self::max_forwards) | 256 |
/// | [`max_unvalidated`](Self::max_unvalidated) | 64 |
/// | [`max_unvalidated_per_source`](Self::max_unvalidated_per_source) | 4 |
/// | [`unvalidated_timeout`](Self::unvalidated_timeout) | 10 s |
/// | [`handshake_timeout`](Self::handshake_timeout) | 30 s |
/// | [`idle_timeout`](Self::idle_timeout) | 120 s |
/// | [`max_paths`](Self::max_paths) | 3 |
/// | [`path_interval`](Self::path_interval) | 1 s |
/// | [`max_new_paths_per_second`](Self::max_new_paths_per_second) | 64 |
///
/// Eviction is oldest first, and nothing limits the rate of ClientHellos:
/// an attacker that sends about `max_unvalidated` spoofed first
/// ClientHellos, from enough sources, per round trip of honest clients can
/// evict their unvalidated forwards before the back-end server's cookie
/// comes back. When the forwards are nearly all validated, the free
/// unvalidated slots (at most `max_forwards` minus the validated
/// forwards) per round trip are enough. Validated forwards are never
/// evicted. A rate limiter in front of the server is the operator's, by
/// design. An eviction sends the back-end server nothing: its own state
/// for the forward (an ECH retry, say) lasts until its own timeout.
///
/// The fields are public, without `#[non_exhaustive]`, like the
/// `SessionLimits` of the Tokio DTLS server: a configuration builds on
/// [`SplitLimits::default`] with struct update syntax, which keeps working
/// when a field with a default is added (before a first release).
///
/// [`DtlsClientFacing::is_address_validated`]: super::DtlsClientFacing::is_address_validated
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitLimits {
    /// The most forwards kept at once, validated or not. A first
    /// ClientHello that would need one more replaces the oldest
    /// unvalidated forward, which ends; with every forward validated, it
    /// is dropped. A forward that ended stops counting at once, even
    /// while its socket (or its thread, or the application's task) has
    /// not finished yet.
    pub max_forwards: usize,
    /// The most unvalidated forwards kept at once. A new one replaces the
    /// oldest unvalidated forward, which ends.
    pub max_unvalidated: usize,
    /// The most unvalidated forwards of one source: an IPv4 address, or
    /// an IPv6 /64 prefix (IPv4-mapped IPv6 addresses count as IPv4). A
    /// first ClientHello that would need one more is dropped: one host
    /// cannot replace everyone else's forwards.
    pub max_unvalidated_per_source: usize,
    /// How long a forward may stay unvalidated after it was created.
    pub unvalidated_timeout: Duration,
    /// How long a forward may take, from its creation, until it only
    /// relays the inner DTLS handshake
    /// ([`DtlsClientFacing::is_inner_relaying`]).
    ///
    /// [`DtlsClientFacing::is_inner_relaying`]: super::DtlsClientFacing::is_inner_relaying
    pub handshake_timeout: Duration,
    /// How long a forward that only relays may go without a datagram from
    /// either side. The client-facing server cannot read the protected
    /// `close_notify`, so this is how a finished connection's forward
    /// ends.
    pub idle_timeout: Duration,
    /// The most client addresses (paths) one forward relays at once, its
    /// first included, each with a protected tunnel toward the back-end
    /// server (and, in the blocking adapter, a thread), when forwards are
    /// found by connection ID too
    /// ([`DtlsClientFacingAcceptor::with_connection_id_routing`]): a
    /// client that moves to another address (RFC 9853) gets a new one.
    /// When there are as many already, it replaces the oldest path the
    /// back-end server never sent on, or else the one quiet for longest
    /// (the blocking adapter) or the oldest (the Tokio one):
    /// a copied datagram, which the back-end server does not answer,
    /// never replaces a path it answered while an unanswered one is
    /// there. A path the back-end server sends nothing on within
    /// [`unvalidated_timeout`](Self::unvalidated_timeout) ends, and so
    /// does one without a datagram from either side for
    /// [`idle_timeout`](Self::idle_timeout). There are at most
    /// [`max_forwards`](Self::max_forwards) further paths in all; a new
    /// address of a forward that has room is dropped beyond that. 1 turns
    /// migration off. New paths are rate limited too
    /// ([`path_interval`](Self::path_interval),
    /// [`max_new_paths_per_second`](Self::max_new_paths_per_second)).
    ///
    /// [`DtlsClientFacingAcceptor::with_connection_id_routing`]: super::DtlsClientFacingAcceptor::with_connection_id_routing
    pub max_paths: usize,
    /// The shortest time between two new paths of one forward (see
    /// [`max_paths`](Self::max_paths)): a datagram from a further address
    /// of a forward that opened a path less than this long ago is dropped,
    /// and the client's next datagram from there tries again. Each path
    /// costs a socket toward the protected relay (and, in the blocking
    /// adapter, a thread), and anyone who saw one of a forward's
    /// connection IDs can send from new addresses: this bounds how fast
    /// one forward's paths are opened and replaced. The cost: when a copy
    /// of the connection ID from another address came first, the client's
    /// own new path waits this long, and someone who sees the client's
    /// connection IDs and keeps sending copies from new addresses can keep
    /// the client from moving at all (even with no interval, copies keep
    /// replacing the client's new path before the back-end server answers
    /// it): migration through the client-facing server is not robust
    /// against an on-path copier. Zero turns it off.
    pub path_interval: Duration,
    /// The most new paths opened per second across all forwards, in a
    /// burst of as many after a quiet second (a token bucket): a datagram
    /// that would open one more is dropped. It bounds the churn of sockets
    /// (and threads) that copies of many forwards' connection IDs can
    /// cause. The budget is shared: one sender (a client of its own
    /// connection moving fast, or an observer copying IDs) can spend it,
    /// and the other clients' moves are then dropped until it refills.
    pub max_new_paths_per_second: usize,
}

impl Default for SplitLimits {
    fn default() -> Self {
        Self {
            max_forwards: 256,
            max_unvalidated: 64,
            max_unvalidated_per_source: 4,
            unvalidated_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(120),
            max_paths: 3,
            path_interval: Duration::from_secs(1),
            max_new_paths_per_second: 64,
        }
    }
}

impl SplitLimits {
    /// Checks the limits and returns them.
    ///
    /// # Errors
    ///
    /// [`Error::General`] unless `1 <= max_unvalidated_per_source <=
    /// max_unvalidated <= max_forwards <= 4096`, `1 <= max_paths <= 16`,
    /// `1 <= max_new_paths_per_second <= 4096`, every timeout is nonzero
    /// and at most a day, `path_interval` is at most a day, and
    /// `unvalidated_timeout <= handshake_timeout`.
    pub fn validate(self) -> Result<Self, Error> {
        let counts = 1 <= self.max_unvalidated_per_source
            && self.max_unvalidated_per_source <= self.max_unvalidated
            && self.max_unvalidated <= self.max_forwards
            && self.max_forwards <= MAX_FORWARDS
            && (1..=MAX_PATHS).contains(&self.max_paths)
            && (1..=MAX_NEW_PATHS_PER_SECOND).contains(&self.max_new_paths_per_second);
        let times = !self.unvalidated_timeout.is_zero()
            && !self.idle_timeout.is_zero()
            && self.unvalidated_timeout <= self.handshake_timeout
            && self.handshake_timeout <= MAX_TIMEOUT
            && self.idle_timeout <= MAX_TIMEOUT
            && self.path_interval <= MAX_TIMEOUT;
        match counts && times {
            true => Ok(self),
            false => Err(Error::General(String::from(
                "ECH split limits out of range",
            ))),
        }
    }

    /// Whether `a` and `b` are the same source for
    /// [`max_unvalidated_per_source`](Self::max_unvalidated_per_source):
    /// the same IPv4 address, or the same IPv6 /64 prefix.
    pub fn same_source(a: IpAddr, b: IpAddr) -> bool {
        source(a) == source(b)
    }
}

/// The source group of `ip`: an IPv4 address, or an IPv6 /64 prefix.
fn source(ip: IpAddr) -> [u8; 9] {
    let mut group = [0; 9];
    match ip.to_canonical() {
        IpAddr::V4(v4) => group[1..5].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => {
            group[0] = 6;
            group[1..].copy_from_slice(&v6.octets()[..8]);
        }
    }
    group
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_validated() {
        let limits = SplitLimits::default();
        assert_eq!(limits.validate(), Ok(limits));
        let bad = [
            SplitLimits {
                max_unvalidated_per_source: 0,
                ..limits
            },
            SplitLimits {
                max_unvalidated_per_source: 65,
                ..limits
            },
            SplitLimits {
                max_unvalidated: 257,
                ..limits
            },
            SplitLimits {
                max_forwards: 4097,
                max_unvalidated: 4097,
                ..limits
            },
            SplitLimits {
                unvalidated_timeout: Duration::ZERO,
                ..limits
            },
            SplitLimits {
                idle_timeout: Duration::ZERO,
                ..limits
            },
            SplitLimits {
                unvalidated_timeout: Duration::from_secs(31),
                ..limits
            },
            SplitLimits {
                idle_timeout: Duration::from_secs(86_401),
                ..limits
            },
            SplitLimits {
                handshake_timeout: Duration::MAX,
                ..limits
            },
            SplitLimits {
                max_paths: 0,
                ..limits
            },
            SplitLimits {
                max_paths: 17,
                ..limits
            },
            SplitLimits {
                max_new_paths_per_second: 0,
                ..limits
            },
            SplitLimits {
                max_new_paths_per_second: 4097,
                ..limits
            },
            SplitLimits {
                path_interval: Duration::from_secs(86_401),
                ..limits
            },
        ];
        for limits in bad {
            assert!(limits.validate().is_err(), "{limits:?}");
        }
        let tight = SplitLimits {
            max_forwards: 1,
            max_unvalidated: 1,
            max_unvalidated_per_source: 1,
            ..limits
        };
        assert_eq!(tight.validate(), Ok(tight));
        let unlimited = SplitLimits {
            path_interval: Duration::ZERO,
            max_new_paths_per_second: 4096,
            ..limits
        };
        assert_eq!(unlimited.validate(), Ok(unlimited));
    }

    #[test]
    fn sources_group_ipv6_by_64_bits() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(SplitLimits::same_source(ip("192.0.2.1"), ip("192.0.2.1")));
        assert!(!SplitLimits::same_source(ip("192.0.2.1"), ip("192.0.2.2")));
        assert!(SplitLimits::same_source(
            ip("2001:db8:1:2::1"),
            ip("2001:db8:1:2:ffff::9")
        ));
        assert!(!SplitLimits::same_source(
            ip("2001:db8:1:2::1"),
            ip("2001:db8:1:3::1")
        ));
        assert!(SplitLimits::same_source(
            ip("::ffff:192.0.2.1"),
            ip("192.0.2.1")
        ));
        assert!(!SplitLimits::same_source(ip("::"), ip("0.0.0.0")));
    }
}
