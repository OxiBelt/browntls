//! Post-handshake client authentication over DTLS 1.3 (RFC 9147 §5.8.4,
//! §7.1): the server's CertificateRequest needs no ACK, as the client's
//! answer acknowledges it; the answer itself is acknowledged as usual.

use super::state::Dtls;
use super::wire::RecordNumber;
use crate::common_state::Side;
use crate::enums::HandshakeType;

/// How many CertificateRequest records a client remembers until it
/// answers; more than one only for a request split over several records.
const MAX_REQUEST_RECORDS: usize = super::state::MAX_ACKS;

impl Dtls {
    /// A client read a new post-handshake record holding only
    /// CertificateRequest fragments: if it answers, it does not ACK it.
    pub(super) fn note_request_record(&mut self, number: RecordNumber) {
        if self.side != Side::Client {
            return;
        }
        self.request_records.push(number);
        if self.request_records.len() > MAX_REQUEST_RECORDS {
            self.request_records.remove(0);
        }
    }

    /// A client answered the CertificateRequests read so far: the answer
    /// acknowledges their records, so no ACK of ours lists them (RFC 9147
    /// §7.1: "ACKs SHOULD NOT be sent for these flights"). A request that
    /// arrives again is acknowledged, so that a server whose copy of the
    /// answer is still on its way stops repeating the request.
    pub(crate) fn skip_acks_of_answered_requests(&mut self) {
        let answered = core::mem::take(&mut self.request_records);
        self.acks.retain(|number| !answered.contains(number));
    }

    /// A server read the first message of the client's answer to its
    /// CertificateRequest: the request is acknowledged, and a KeyUpdate of
    /// ours that waited for it may take effect.
    pub(crate) fn drop_answered_certificate_requests(&mut self) {
        self.out
            .acknowledged_implicitly(HandshakeType::CertificateRequest);
        self.switch_write_epoch_when_acknowledged();
        self.prune_write_epochs();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtls::state::Settings;

    #[test]
    fn an_answer_acknowledges_only_pure_request_records() {
        let mut dtls = Dtls::new(Side::Client, Settings::default());
        let ticket = RecordNumber { epoch: 3, seq: 0 };
        let request = RecordNumber { epoch: 3, seq: 1 };
        dtls.acks = alloc::vec![ticket, request];
        dtls.note_request_record(request);
        dtls.skip_acks_of_answered_requests();
        assert_eq!(dtls.acks, [ticket]);
        assert!(dtls.request_records.is_empty());

        // A server never skips the ACK of a record.
        let mut dtls = Dtls::new(Side::Server, Settings::default());
        dtls.acks = alloc::vec![request];
        dtls.note_request_record(request);
        dtls.skip_acks_of_answered_requests();
        assert_eq!(dtls.acks, [request]);
    }
}
