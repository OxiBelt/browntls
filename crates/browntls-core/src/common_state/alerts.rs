//! Alerts: sending them, and handling those the peer sends (RFC 9846 §6,
//! RFC 5246 §7.2), and the other handshake-time messages a peer may send
//! only a bounded number of times.

use super::{CommonState, MAX_IGNORED_HELLO_REQUESTS, MAX_MIDDLEBOX_CCS, MAX_WARNING_ALERTS};
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::log::{debug, trace, warning};
use crate::msgs::alert::AlertMessagePayload;
use crate::msgs::enums::AlertLevel;
use crate::msgs::message::Message;

impl CommonState {
    /// Sends a fatal alert (once) and returns `err` for the caller to surface.
    pub(crate) fn send_fatal_alert(
        &mut self,
        desc: AlertDescription,
        err: impl Into<Error>,
    ) -> Error {
        if !self.sent_fatal_alert {
            debug!("Sending fatal alert {:?}", desc);
            self.send_alert(AlertLevel::Fatal, desc);
            self.sent_fatal_alert = true;
        }
        err.into()
    }

    pub(crate) fn send_warning_alert(&mut self, desc: AlertDescription) {
        debug!("Sending warning alert {:?}", desc);
        self.send_warning_alert_no_log(desc);
    }

    pub(super) fn send_warning_alert_no_log(&mut self, desc: AlertDescription) {
        self.send_alert(AlertLevel::Warning, desc);
    }

    fn send_alert(&mut self, level: AlertLevel, desc: AlertDescription) {
        let m = Message::build_alert(level, desc);
        let encrypt = self.record_layer.is_encrypting();
        self.send_msg(m, encrypt);
    }

    /// Handles an incoming alert (RFC 9846 §6).
    pub(crate) fn process_alert(&mut self, alert: &AlertMessagePayload) -> Result<(), Error> {
        if alert.description == AlertDescription::CloseNotify {
            self.has_received_close_notify = true;
            return Ok(());
        }

        // TLS 1.3 removed warning alerts: every other alert is fatal
        // regardless of its level (RFC 9846 §6). In TLS 1.2 most alerts are
        // fatal by definition whatever level the peer wrote (RFC 5246
        // §7.2.2), and only the rest may be shrugged off as warnings.
        if alert.level == AlertLevel::Warning
            && !self.is_tls13()
            && !is_always_fatal(alert.description)
        {
            self.received_warning_alerts += 1;
            if self.received_warning_alerts > MAX_WARNING_ALERTS {
                return Err(self.send_fatal_alert(
                    AlertDescription::UnexpectedMessage,
                    PeerMisbehaved::TooManyWarningAlertsReceived,
                ));
            }
            warning!("TLS alert warning received: {:?}", alert);
            return Ok(());
        }

        // RFC 9846 §6.1: user_canceled is a closure alert that MUST be
        // followed by close_notify, and receivers SHOULD keep reading until
        // that close_notify arrives. In TLS 1.3 the alert level carries no
        // meaning (§6), so the alert is ignored whatever level it arrived
        // with; in TLS 1.2 only a warning-level user_canceled is benign.
        if alert.description == AlertDescription::UserCanceled
            && (self.is_tls13() || alert.level == AlertLevel::Warning)
        {
            self.received_warning_alerts += 1;
            if self.received_warning_alerts > MAX_WARNING_ALERTS {
                return Err(self.send_fatal_alert(
                    AlertDescription::UnexpectedMessage,
                    PeerMisbehaved::TooManyWarningAlertsReceived,
                ));
            }
            return Ok(());
        }

        Err(Error::AlertReceived(alert.description))
    }

    /// Ignores a HelloRequest that arrives while the client is already
    /// handshaking (RFC 5246 §7.4.1.1), within reason.
    pub(crate) fn process_hello_request_during_handshake(&mut self) -> Result<(), Error> {
        if self.ignored_hello_requests >= MAX_IGNORED_HELLO_REQUESTS {
            return Err(self.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::TooManyRenegotiationRequests,
            ));
        }
        self.ignored_hello_requests += 1;
        trace!("Ignoring HelloRequest during handshake");
        Ok(())
    }

    /// Accepts an unprotected TLS 1.3 ChangeCipherSpec during the handshake.
    pub(crate) fn process_middlebox_ccs(&mut self) -> Result<(), Error> {
        if !self.is_handshaking() || self.received_middlebox_ccs >= MAX_MIDDLEBOX_CCS {
            return Err(self.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::IllegalMiddleboxChangeCipherSpec,
            ));
        }
        self.received_middlebox_ccs += 1;
        trace!("Dropping CCS");
        Ok(())
    }

    pub(crate) fn missing_extension(&mut self, why: PeerMisbehaved) -> Error {
        self.send_fatal_alert(AlertDescription::MissingExtension, why)
    }
}

/// Whether RFC 5246 §7.2.2 defines `desc` as always fatal, so a warning
/// level on it is the peer's mistake, not a reason to carry on.
fn is_always_fatal(desc: AlertDescription) -> bool {
    matches!(
        desc,
        AlertDescription::UnexpectedMessage
            | AlertDescription::BadRecordMac
            | AlertDescription::DecryptionFailed
            | AlertDescription::RecordOverflow
            | AlertDescription::DecompressionFailure
            | AlertDescription::HandshakeFailure
            | AlertDescription::IllegalParameter
            | AlertDescription::UnknownCA
            | AlertDescription::AccessDenied
            | AlertDescription::DecodeError
            | AlertDescription::DecryptError
            | AlertDescription::ExportRestriction
            | AlertDescription::ProtocolVersion
            | AlertDescription::InsufficientSecurity
            | AlertDescription::InternalError
            | AlertDescription::InappropriateFallback
            | AlertDescription::UnsupportedExtension
            // RFC 6066 §5: "This alert is always fatal."
            | AlertDescription::BadCertificateHashValue
    )
}
