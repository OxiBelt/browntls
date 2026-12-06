//! Reads the unprotected handshake messages of DTLS datagrams (RFC 9147
//! §4 and §5.2, RFC 6347 §4.1 and §4.2.2): the hellos and what else travels
//! at epoch 0, so that a test can see the extensions a DTLS endpoint sends.

fn u16_at(buf: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([buf[at], buf[at + 1]]))
}

fn u24_at(buf: &[u8], at: usize) -> usize {
    usize::from(buf[at]) << 16 | u16_at(buf, at + 1)
}

/// The DTLSPlaintext records at the start of `datagram`, those with the
/// full thirteen-byte header: content type, epoch and fragment. Parsing
/// stops at the first record in the unified header form (RFC 9147 §4).
pub fn plaintext_records(datagram: &[u8]) -> Vec<(u8, u16, &[u8])> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while rest.len() >= 13 && (20..=25).contains(&rest[0]) {
        let len = u16_at(rest, 11);
        let epoch = u16::from_be_bytes([rest[3], rest[4]]);
        out.push((rest[0], epoch, &rest[13..13 + len]));
        rest = &rest[13 + len..];
    }
    out
}

/// One handshake message being reassembled.
struct Partial {
    seq: usize,
    typ: u8,
    len: usize,
    body: Vec<u8>,
}

/// The handshake messages that `datagrams` (one direction) carry at epoch
/// 0, reassembled from in-order fragments, in message sequence order and
/// each once (a retransmission repeats its sequence number): type and
/// body.
pub fn epoch0_messages<'a>(datagrams: impl IntoIterator<Item = &'a Vec<u8>>) -> Vec<(u8, Vec<u8>)> {
    let mut messages: Vec<Partial> = Vec::new();
    for datagram in datagrams {
        for (typ, epoch, mut fragment) in plaintext_records(datagram) {
            if typ != 22 || epoch != 0 {
                continue;
            }
            while fragment.len() >= 12 {
                let len = u24_at(fragment, 1);
                let seq = u16_at(fragment, 4);
                let offset = u24_at(fragment, 6);
                let frag_len = u24_at(fragment, 9);
                let body = &fragment[12..12 + frag_len];
                let at = match messages.iter().position(|m| m.seq == seq) {
                    Some(at) => at,
                    None => {
                        messages.push(Partial {
                            seq,
                            typ: fragment[0],
                            len,
                            body: Vec::new(),
                        });
                        messages.len() - 1
                    }
                };
                if offset == messages[at].body.len() {
                    messages[at].body.extend_from_slice(body);
                }
                fragment = &fragment[12 + frag_len..];
            }
        }
    }
    messages.sort_by_key(|m| m.seq);
    messages
        .into_iter()
        .filter(|m| m.body.len() == m.len)
        .map(|m| (m.typ, m.body))
        .collect()
}

/// The bodies of the messages of type `typ` among `messages`.
pub fn bodies_of(messages: &[(u8, Vec<u8>)], typ: u8) -> Vec<&[u8]> {
    messages
        .iter()
        .filter(|(t, _)| *t == typ)
        .map(|(_, body)| &body[..])
        .collect()
}

/// The extensions of the block at `at` (its length prefix), which ends
/// `body`: type and body.
fn extensions_from(body: &[u8], mut at: usize) -> Vec<(u16, Vec<u8>)> {
    let end = at + 2 + u16_at(body, at);
    assert_eq!(end, body.len(), "the extensions end the hello");
    at += 2;
    let mut out = Vec::new();
    while at < end {
        let len = u16_at(body, at + 2);
        out.push((u16_at(body, at) as u16, body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    assert_eq!(at, end);
    out
}

/// Where the cipher suites of a DTLS ClientHello body start (at their
/// length): after the version, random, session ID and cookie.
fn client_hello_suites_at(body: &[u8]) -> usize {
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    at += 1 + usize::from(body[at]);
    at
}

/// The cipher suites of a DTLS ClientHello body.
pub fn client_hello_suites(body: &[u8]) -> Vec<u16> {
    let at = client_hello_suites_at(body);
    let len = u16_at(body, at);
    (0..len / 2)
        .map(|i| u16_at(body, at + 2 + 2 * i) as u16)
        .collect()
}

/// The cookie of a DTLS ClientHello body (RFC 6347 §4.2.1; empty in DTLS
/// 1.3, whose cookie is an extension).
pub fn client_hello_cookie(body: &[u8]) -> &[u8] {
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    &body[at + 1..at + 1 + usize::from(body[at])]
}

/// The extensions of a DTLS ClientHello body.
pub fn client_hello_extensions(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut at = client_hello_suites_at(body);
    at += 2 + u16_at(body, at);
    at += 1 + usize::from(body[at]);
    extensions_from(body, at)
}

/// The extensions of a DTLS ServerHello (or HelloRetryRequest) body.
pub fn server_hello_extensions(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut at = 2 + 32;
    at += 1 + usize::from(body[at]);
    // Cipher suite and compression method.
    at += 3;
    extensions_from(body, at)
}

/// The types of `extensions`, in order.
pub fn types(extensions: &[(u16, Vec<u8>)]) -> Vec<u16> {
    extensions.iter().map(|(typ, _)| *typ).collect()
}

/// The body of the extension of type `typ` in `extensions`.
pub fn find(extensions: &[(u16, Vec<u8>)], typ: u16) -> Option<&[u8]> {
    extensions
        .iter()
        .find(|(t, _)| *t == typ)
        .map(|(_, body)| &body[..])
}

/// Appends an extension of type `typ` with `body` to the ClientHello that
/// fills the first record of `datagram`, unfragmented, and fixes the
/// lengths of the extension block, the message, its fragment and the
/// record. (Any transcript that already holds the ClientHello no longer
/// matches it.)
pub fn add_client_hello_extension(datagram: &mut Vec<u8>, typ: u16, body: &[u8]) {
    let record_len = u16_at(datagram, 11);
    assert_eq!(datagram[0], 22, "not a handshake record");
    assert_eq!(datagram[13], 1, "not a ClientHello");
    let message_len = u24_at(datagram, 14);
    assert_eq!(u24_at(datagram, 19), 0, "a fragment");
    assert_eq!(u24_at(datagram, 22), message_len, "a fragment");
    assert_eq!(record_len, 12 + message_len, "more than the ClientHello");
    let hello = &datagram[25..25 + message_len];
    let mut at = client_hello_suites_at(hello);
    at += 2 + u16_at(hello, at);
    at += 1 + usize::from(hello[at]);
    let block = 25 + at;
    let grow = 4 + body.len();
    let mut added = typ.to_be_bytes().to_vec();
    added.extend_from_slice(&(body.len() as u16).to_be_bytes());
    added.extend_from_slice(body);
    let end = 13 + record_len;
    datagram.splice(end..end, added);
    let set16 = |buf: &mut Vec<u8>, at: usize, v: usize| {
        buf[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes());
    };
    let set24 = |buf: &mut Vec<u8>, at: usize, v: usize| {
        buf[at..at + 3].copy_from_slice(&(v as u32).to_be_bytes()[1..]);
    };
    let block_len = u16_at(datagram, block);
    set16(datagram, block, block_len + grow);
    set24(datagram, 14, message_len + grow);
    set24(datagram, 22, message_len + grow);
    set16(datagram, 11, record_len + grow);
}
