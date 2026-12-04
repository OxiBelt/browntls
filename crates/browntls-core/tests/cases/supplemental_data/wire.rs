// Included by `cases/supplemental_data.rs`: building and placing
// SupplementalData messages on the wire.

/// The SupplementalData handshake message type (RFC 4680 §2).
const SUPPLEMENTAL_DATA: u8 = 23;

/// The records at the start of `buf`, each whole.
fn records(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= buf.len() {
        let len = usize::from(u16::from_be_bytes([buf[at + 3], buf[at + 4]]));
        out.push(buf[at..at + 5 + len].to_vec());
        at += 5 + len;
    }
    assert_eq!(at, buf.len(), "a record is cut");
    out
}

/// A TLS 1.2 handshake record holding one message of type `typ`.
fn handshake_record(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![typ];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(body);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend_from_slice(&message);
    record
}

/// A SupplementalData body: entries of type and data.
fn supplemental_body(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (typ, data) in entries {
        list.extend_from_slice(&typ.to_be_bytes());
        list.extend_from_slice(&(data.len() as u16).to_be_bytes());
        list.extend_from_slice(data);
    }
    let mut body = (list.len() as u32).to_be_bytes()[1..].to_vec();
    body.extend_from_slice(&list);
    body
}

/// `flight` with `record` placed before its record number `index`.
fn insert_record(flight: &[u8], index: usize, record: &[u8]) -> Vec<u8> {
    let mut parts = records(flight);
    parts.insert(index, record.to_vec());
    parts.concat()
}

/// The handshake message types of the unprotected records of `flight`, in
/// order; each record holds one message.
fn handshake_types(flight: &[u8]) -> Vec<u8> {
    records(flight)
        .iter()
        .take_while(|record| record[0] == 22)
        .map(|record| record[5])
        .collect()
}

/// How a handshake driven by hand ended on the side that failed.
#[derive(Debug)]
struct Failure {
    error: Error,
    alert: Option<u8>,
}

/// Gives `bytes` to `conn` and processes them, expecting an error; returns
/// it with the alert `conn` sent.
fn fails_with<D: browntls_core::SideData>(
    conn: &mut browntls_core::ConnectionCommon<D>,
    bytes: &[u8],
) -> Failure {
    give(conn, bytes);
    let error = conn
        .process_new_packets()
        .expect_err("the connection accepted the flight");
    let alert = fatal_alert(&take_flight(conn));
    Failure { error, alert }
}
