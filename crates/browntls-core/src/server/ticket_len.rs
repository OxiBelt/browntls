//! How long a session ticket may be. The application chooses how much data
//! a session holds, and a client certificate chain is in it too, but a
//! client whose ClientHello grows too long with the ticket cannot connect
//! at all: a ticket over the bound is not issued, and the client's next
//! handshake is a full one.

use super::hs::ServerContext;
use crate::ech::server::ServerEch;

/// NewSessionTicket and ClientHello are handshake messages of at most
/// 65,535 bytes: 8 KiB stay free for the rest of the ClientHello, key
/// shares above all.
const MAX_LEN: usize = 56 * 1024;

/// A client offering ECH sends the ticket's length twice: as a GREASE PSK in
/// the outer ClientHello (RFC 9849 §6.1.2) and inside the encrypted one,
/// whose length a GREASE offer imitates (§6.2). One that did not offer
/// either here is taken not to do so next time.
const MAX_LEN_WITH_ECH: usize = MAX_LEN / 2;

/// For a client that has to fit its first ClientHello into one datagram.
/// Its size is the client's to know: this assumes the usual 1200 bytes, and
/// leaves over 300 of them for the rest of the ClientHello.
const MAX_LEN_IN_DATAGRAM: usize = 768;

/// The same with ECH, whose ClientHello also holds the encapsulated key
/// and padding.
const MAX_LEN_IN_DATAGRAM_WITH_ECH: usize = 256;

/// The longest ticket to issue on this connection.
pub(super) fn max_ticket_len(cx: &ServerContext<'_>) -> usize {
    // The client-facing server in front of a back-end server takes a first
    // ClientHello only whole in one datagram, as an `Acceptor` does.
    let in_datagram =
        cx.common.dtls.as_deref().is_some_and(|dtls| {
            dtls.needs_whole_hello || matches!(cx.data.ech, ServerEch::Backend)
        });
    match (in_datagram, cx.common.ech_offered) {
        (false, false) => MAX_LEN,
        (false, true) => MAX_LEN_WITH_ECH,
        (true, false) => MAX_LEN_IN_DATAGRAM,
        (true, true) => MAX_LEN_IN_DATAGRAM_WITH_ECH,
    }
}
