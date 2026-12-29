//! draft-ietf-tls-tlsflags-17 §§2–3, for QUIC Extended Key Update.

use alloc::vec::Vec;

use crate::common_state::CommonState;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::enums::ExtensionType;

// Keep this extension unrecognised when the feature is off. The enum
// builder has no support for conditionally compiled code points.
impl ExtensionType {
    pub(crate) const TLS_FLAGS: Self = Self::Unknown(62);
}

// Experimental flag 63. Flags are numbered from the least significant bit
// of the first octet, so the sole flag sets the high bit of octet eight.
const EKU: &[u8] = &[8, 0, 0, 0, 0, 0, 0, 0, 0x80];

/// The complete, minimally encoded extension body, at most 256 bytes.
/// An empty value marks a malformed encoding until the QUIC handshake
/// can raise illegal_parameter. Other transports still ignore the offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Flags(Vec<u8>);

impl Flags {
    pub(crate) fn eku() -> Self {
        Self(EKU.to_vec())
    }

    pub(crate) fn read(body: &[u8]) -> Self {
        if let Some((&len, bits)) = body.split_first()
            && bits.len() == usize::from(len)
            && bits.last().is_some_and(|last| *last != 0)
        {
            Self(body.to_vec())
        } else {
            Self(Vec::new())
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    pub(crate) fn is_invalid(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn offers_eku(&self) -> bool {
        self.0.get(8).is_some_and(|octet| octet & 0x80 != 0)
    }
}

/// CertificateRequest and NewSessionTicket may propose unfamiliar flags,
/// but Extended Key Update may only be proposed in ClientHello.
pub(crate) fn invalid_proposal(body: &[u8]) -> bool {
    let flags = Flags::read(body);
    flags.is_invalid() || flags.offers_eku()
}

/// Check the effective ClientHello, including every bit of a repeated
/// offer on a stateful or stateless retry.
pub(crate) fn check_offer(
    common: &mut CommonState,
    offer: Option<&Flags>,
    retry: bool,
    previous: Option<&Flags>,
) -> Result<(), Error> {
    if !common.is_quic() {
        return Ok(());
    }
    if offer.is_some_and(Flags::is_invalid) {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            Error::general("invalid tls_flags extension"),
        ));
    }
    if retry && previous != offer {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::RefusedToFollowHelloRetryRequest,
        ));
    }
    Ok(())
}

/// The sole supported response is the exact flag we offered in the
/// effective ClientHello. An omitted extension declines the offer.
pub(crate) fn check_answer(
    common: &mut CommonState,
    sent: &[ExtensionType],
    answer: Option<&Flags>,
) -> Result<(), Error> {
    if let Some(quic) = &mut common.quic {
        if let Some(flags) = answer
            && (!sent.contains(&ExtensionType::TLS_FLAGS) || flags.0 != EKU)
        {
            return Err(common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::DisallowedEncryptedExtension,
            ));
        }
        quic.eku_negotiated = answer.is_some();
    }
    Ok(())
}

/// A negotiated connection still checks the syntax of discarded tickets.
pub(crate) fn validate_quic_ticket(
    nst: &crate::msgs::handshake::NewSessionTicketPayloadTls13,
) -> Result<(), Error> {
    super::extensions::validate_ticket(nst, true)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;
    use crate::common_state::Side;
    use crate::msgs::codec::Codec;
    use crate::msgs::handshake::{
        CertificateRequestExtensions, ClientExtensions, NewSessionTicketPayloadTls13,
        ServerExtensions,
    };
    use crate::quic::{Quic, Version};

    fn quic(side: Side) -> CommonState {
        let mut common = CommonState::new(side);
        common.quic = Some(Box::new(Quic::new(Version::V1, Vec::new())));
        common
    }

    #[test]
    fn flag_63_wire_encoding() {
        let block = [0, 13, 0, 62, 0, 9, 8, 0, 0, 0, 0, 0, 0, 0, 128];
        let offer = ClientExtensions::read_bytes(&block).unwrap();
        let answer = ServerExtensions::read_bytes(&block).unwrap();
        assert_eq!(offer.tls_flags, Some(Flags::eku()));
        assert_eq!(answer.tls_flags, offer.tls_flags);
        assert_eq!(offer.get_encoding(), block);
        assert_eq!(answer.get_encoding(), block);
        assert_eq!(offer.present_types(), [ExtensionType::TLS_FLAGS]);
        assert_eq!(answer.present_types(), offer.present_types());
        let mut client = quic(Side::Client);
        check_answer(
            &mut client,
            &offer.present_types(),
            answer.tls_flags.as_ref(),
        )
        .unwrap();
        assert!(client.quic.unwrap().eku_negotiated);
    }

    #[test]
    fn malformed_flags_and_unsolicited_answers() {
        let sent = [ExtensionType::TLS_FLAGS];
        for body in [
            &[][..],
            &[0],
            &[1],
            &[1, 0],
            &[2, 1, 0],
            &[1, 1, 1],
            &[3, 1, 2],
        ] {
            let bad = Flags::read(body);
            assert!(check_offer(&mut quic(Side::Server), Some(&bad), false, None).is_err());
            assert!(check_answer(&mut quic(Side::Client), &sent, Some(&bad)).is_err());
            assert!(invalid_proposal(body));
        }
        let mut client = quic(Side::Client);
        check_answer(&mut client, &sent, None).unwrap();
        assert!(!client.quic.unwrap().eku_negotiated);
        assert!(check_answer(&mut quic(Side::Client), &[], Some(&Flags::eku())).is_err());
        let mut max = [255; 256];
        let multiple = Flags::read(&max);
        assert!(multiple.offers_eku());
        check_offer(&mut quic(Side::Server), Some(&multiple), false, None).unwrap();
        assert!(check_answer(&mut quic(Side::Client), &sent, Some(&multiple)).is_err());
        max[8] = 127;
        let unknown = Flags::read(&max);
        assert!(!unknown.offers_eku());
        assert!(!invalid_proposal(&max));
        assert!(check_answer(&mut quic(Side::Client), &sent, Some(&unknown)).is_err());
    }

    #[test]
    fn retries_require_exact_flag_repetition() {
        let first = Flags::eku();
        let more = Flags::read(&[8, 1, 0, 0, 0, 0, 0, 0, 128]);
        let retry = |offer, previous| check_offer(&mut quic(Side::Server), offer, true, previous);
        retry(Some(&first), Some(&first)).unwrap();
        retry(None, None).unwrap();
        assert!(retry(Some(&more), Some(&first)).is_err());
        assert!(retry(None, Some(&first)).is_err());
        assert!(retry(Some(&first), None).is_err());
    }

    #[test]
    fn independent_proposals_and_discarded_tickets() {
        for (body, invalid) in [(EKU, true), (&[1, 0], true), (&[1, 1], false)] {
            let mut block = vec![0, (body.len() + 4) as u8, 0, 62, 0, body.len() as u8];
            block.extend_from_slice(body);
            let request = CertificateRequestExtensions::read_bytes(&block).unwrap();
            assert_eq!(request.invalid_tls_flags, invalid);
            let mut bytes = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1];
            bytes.extend_from_slice(&block);
            let nst = NewSessionTicketPayloadTls13::read_bytes(&bytes).unwrap();
            assert_eq!(validate_quic_ticket(&nst).is_err(), invalid);
            super::super::extensions::validate_ticket(&nst, false).unwrap();
        }
        let mut nst = NewSessionTicketPayloadTls13::new(1, 0, Vec::new(), vec![1]);
        nst.exts.max_early_data_size = Some(u32::MAX);
        validate_quic_ticket(&nst).unwrap();
        nst.exts.max_early_data_size = Some(1);
        assert_eq!(
            validate_quic_ticket(&nst),
            Err(PeerMisbehaved::InvalidMaxEarlyDataSize.into())
        );
        nst.exts.unknown.push(ExtensionType::KeyShare);
        assert_eq!(
            validate_quic_ticket(&nst),
            Err(PeerMisbehaved::DisallowedNewSessionTicketExtension.into())
        );
    }
}
