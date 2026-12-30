//! Post-handshake client authentication after the handover to the kernel:
//! a verifier must settle the revocation status itself there.

use browntls_core::ContentType;
use browntls_core::kernel::KernelOutput;

use super::*;
use sim::Offloaded;

#[path = "../cases/kernel/sim.rs"]
#[allow(dead_code)]
mod sim;

/// The server, handed to the kernel, has read the client's answer to its
/// post-handshake request, without the last record (the Finished) if
/// `withheld`; the result, and the server.
fn answered(
    script: Script,
    withheld: bool,
) -> (Result<(), Error>, Offloaded<impl browntls_core::SideData>) {
    let setup = Setup::new();
    let mut config = setup.server(setup.revocation_verifier(true, script));
    config.request_client_auth_after_handshake = true;
    config.enable_secret_extraction = true;
    let client = Arc::new(setup.client(&version::TLS13, true));
    let (mut client, mut server) = connect(&client, &Arc::new(config));
    drive(&mut client, &mut server).unwrap();
    deliver_tickets(&mut client, &mut server);

    let (secrets, conn) = server.dangerous_into_kernel_connection().unwrap();
    let mut off = Offloaded::new(conn, secrets);
    off.conn.request_client_auth().unwrap();
    off.flush();
    let request = off.take_wire();
    client.read_tls(&mut &request[..]).unwrap();
    client.process_new_packets().unwrap();
    let mut answer = take_tls(&mut client);
    if withheld {
        let mut last = 0;
        let mut at = 0;
        while at < answer.len() {
            last = at;
            at += 5 + usize::from(u16::from_be_bytes([answer[at + 3], answer[at + 4]]));
        }
        assert_ne!(last, 0, "the answer is one record");
        answer.truncate(last);
    }
    let result = off.receive(&answer);
    let expected = match result {
        Ok(()) => PostHandshakeAuthStatus::Authenticated,
        Err(_) => PostHandshakeAuthStatus::Requested,
    };
    assert_eq!(off.conn.post_handshake_auth_status(), Some(expected));
    (result, off)
}

#[test]
fn a_status_settled_locally_authenticates() {
    let (result, off) = answered(Script::Local, false);
    result.unwrap();
    assert_eq!(
        off.conn.common_state().peer_revocation_status(),
        Some(RevocationStatus::Good)
    );
}

/// There is no way to answer a query on a kernel connection: it ends, and
/// the client's identity is never reported.
#[test]
fn a_status_lookup_ends_the_connection() {
    // At once: a client that withholds its Finished gains no time.
    for withheld in [false, true] {
        lookup_ends_the_connection(withheld);
    }
}

fn lookup_ends_the_connection(withheld: bool) {
    let (result, mut off) = answered(Script::Lookup, withheld);
    assert!(result.is_err());
    assert!(off.conn.common_state().pending_revocation().is_none());
    assert!(off.conn.common_state().peer_certificates().is_none());
    assert!(!off.conn.may_send_application_data());
    let (typ, alert) = off.control_sent.last().unwrap();
    assert_eq!(*typ, ContentType::Alert);
    assert_eq!(alert[1], u8::from(AlertDescription::InternalError));
    assert!(!matches!(
        off.conn.pop_output(),
        Some(KernelOutput::Record { .. })
    ));
}
