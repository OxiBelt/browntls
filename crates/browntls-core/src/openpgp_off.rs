//! OpenPGP certificates (RFC 6091) without the `openpgp` feature: the
//! connection state the handshake checks for, with no value.
//!
//! [`state::OpenPgpState`] has no variants, so `CommonState::openpgp` is
//! always `None`: a client never offers `cert_type`, a server ignores it
//! as an X.509-only server may (RFC 6091 §3.2), and no OpenPGP parser is
//! built. The handshake's OpenPGP branches stay in place and are never
//! taken.

pub(crate) mod state {
    use crate::enums::ProtocolVersion;
    use crate::error::InvalidMessage;
    use crate::msgs::handshake::HandshakeMessagePayload;

    /// Never constructed: OpenPGP is never negotiated.
    #[derive(Debug)]
    pub(crate) enum OpenPgpState {}

    /// The record reader's hook: no message is read differently.
    pub(crate) fn read_handshake<'a>(
        _bytes: &'a [u8],
        _vers: ProtocolVersion,
        state: Option<&OpenPgpState>,
    ) -> Option<Result<HandshakeMessagePayload<'a>, InvalidMessage>> {
        match state {
            Some(state) => match *state {},
            None => None,
        }
    }
}
