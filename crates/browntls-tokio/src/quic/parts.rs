//! Taking a session apart without losing its outstanding work.

use std::fmt;

use browntls_core::quic::{Driver, Event, Level};

use super::Session;

/// What [`Session::into_parts`] returns: the driver, the carrier and the
/// work the session had not finished.
///
/// To carry on with the driver, finish `event` first, then ask
/// [`Driver::next_event`] for more, and do what the session did for each:
///
/// * [`Event::Read`]: answer it from `input` before reading the carrier
///   again. On a client, give [`Driver::set_version`] the carrier's
///   selected version before each [`Driver::read`] at [`Level::Initial`].
/// * [`Event::ValidateParameters`]: once the carrier accepted the
///   parameters, give [`Driver::set_version`] its selected version, then
///   call [`Driver::validate_parameters`]. A rejection stops the driver.
/// * [`Event::Keys`]: reserve capacity and install the keys together, as
///   [`CryptoIo`](super::CryptoIo) describes.
///
/// Without the version the driver keeps the original one, and its keys
/// then differ from those of a peer that changed it. The parts do not make
/// a session again: [`Session::new`] takes an unpolled driver only.
#[must_use = "the parts may hold unfinished work"]
#[non_exhaustive]
pub struct SessionParts<I> {
    /// The TLS driver.
    pub driver: Driver,
    /// The carrier.
    pub io: I,
    /// An action the driver handed out and the session had not finished.
    /// The driver does not repeat a write or a key handoff. A write holds
    /// only the bytes the carrier has not accepted yet. The carrier has
    /// neither installed nor reserved capacity for keys held here.
    pub event: Option<Event>,
    /// CRYPTO bytes taken from the carrier and not consumed by the driver
    /// yet, with their level. They are never empty. If the driver asks for
    /// another level while any are left, the peer broke RFC 9001 §4.1.3:
    /// close the connection with a PROTOCOL_VIOLATION.
    pub input: Option<(Level, Vec<u8>)>,
    /// Whether the driver already reported [`Event::HandshakeComplete`],
    /// which it does once.
    pub complete: bool,
    /// Whether the session had failed. The failed action is lost, so do
    /// not drive the driver any further, even if it does not refuse. Close
    /// the connection through the carrier with the alert of the driver's
    /// connection, if TLS raised one, or else with a code chosen from the
    /// [`Error`](super::Error) the session returned.
    pub failed: bool,
}

/// Lengths only for the CRYPTO bytes, and nothing of the carrier.
impl<I> fmt::Debug for SessionParts<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("quic::SessionParts")
            .field("event", &self.event)
            .field(
                "input",
                &self.input.as_ref().map(|(level, data)| (level, data.len())),
            )
            .field("complete", &self.complete)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<I> Session<I> {
    /// Take the session apart without losing what it holds, at any point:
    /// to drive the [`Driver`] in another way, or to get the carrier back
    /// after a failure. See [`SessionParts`].
    ///
    /// A certificate status lookup in progress is dropped. Its query is in
    /// [`SessionParts::event`] for the caller to answer.
    pub fn into_parts(self) -> SessionParts<I> {
        let mut event = self.event;
        if let Some(Event::Write { bytes, .. }) = &mut event {
            bytes.drain(..self.written);
        }
        let mut input = self.input;
        let input = match input.level {
            Some(level) if !self.failed => {
                input.bytes.drain(..input.offset);
                Some((level, input.bytes))
            }
            _ => None,
        };
        SessionParts {
            driver: self.driver,
            io: self.io,
            event,
            input,
            complete: self.complete,
            failed: self.failed,
        }
    }
}
