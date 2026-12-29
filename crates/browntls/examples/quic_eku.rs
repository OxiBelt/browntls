//! Two in-memory QUIC-TLS endpoints. The harness models ordered CRYPTO
//! delivery, confirmation and ACKs. Only the packet payloads below are
//! encrypted. A real transport protects the CRYPTO frames as well.
use std::sync::Arc;

use browntls::crypto::native;
use browntls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use browntls::quic::{
    ClientConnection, Connection, KeyChange, Keys, PacketKey, ServerConnection, Version,
};
use browntls::{ClientConfig, RootCertStore, ServerConfig, version};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn peers() -> Result<(Connection, Connection)> {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = CertificateDer::from(identity.cert.der().to_vec());
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone())?;
    let provider = Arc::new(native::default_provider());
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    client.alpn_protocols = vec![b"eku-demo".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    client.extended_key_update = true;
    server.extended_key_update = true;
    let client = ClientConnection::new(
        Arc::new(client),
        Version::V1,
        ServerName::try_from("localhost")?,
        vec![],
    )?;
    let server = ServerConnection::new(Arc::new(server), Version::V1, vec![])?;
    Ok((client.into(), server.into()))
}

// Each call to write_hs supplies one encryption level. A change returned
// with bytes takes effect after sending those bytes at the old level.
fn deliver(from: &mut Connection, to: &mut Connection, keys: &mut Option<Keys>) -> Result<()> {
    loop {
        let mut bytes = Vec::new();
        let change = from.write_hs(&mut bytes);
        if !bytes.is_empty() && to.read_hs_partial(&bytes)? != bytes.len() {
            // The example sends exactly one EKU message per flight. A
            // general adapter retains the suffix and resumes after take.
            return Err("unexpected trailing CRYPTO input".into());
        }
        match change {
            Some(KeyChange::Handshake { .. }) => {}
            Some(KeyChange::OneRtt {
                keys: initial,
                next,
            }) => {
                if !from.is_extended_key_update_negotiated() {
                    return Err("this example requires EKU".into());
                }
                drop(next);
                *keys = Some(initial);
            }
            None => return Ok(()),
        }
    }
}

// Model one short-header packet after header protection is removed.
// The expected Key Phase bit and packet number are authenticated.
fn packet(write: &dyn PacketKey, read: &dyn PacketKey, number: u8, phase: bool) -> Result<()> {
    let header = [0x40 | (u8::from(phase) << 2), number];
    let mut body = b"phase confirmation".to_vec();
    let tag = write.encrypt_in_place(u64::from(number), &header, &mut body)?;
    body.extend_from_slice(tag.as_ref());
    read.decrypt_in_place(u64::from(number), &header, &mut body)?;
    Ok(())
}

fn main() -> Result<()> {
    let (mut client, mut server) = peers()?;
    let (mut c, mut s) = (None, None);
    // A bounded pump suffices for this synchronous transport. A network
    // adapter also needs handshake and exchange deadlines.
    for _ in 0..8 {
        deliver(&mut client, &mut server, &mut c)?;
        deliver(&mut server, &mut client, &mut s)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    let mut c = c.ok_or("missing client keys")?;
    let mut s = s.ok_or("missing server keys")?;
    // Simulate HANDSHAKE_DONE and confirmation after TLS completion.
    packet(&*s.local.packet, &*c.remote.packet, 0, false)?;
    server.confirm_handshake()?;
    client.confirm_handshake()?;

    // One update only. For further updates, pace starts and require an
    // ACK for the current phase. Account for AEAD limits independently.
    client.start_extended_key_update()?;
    deliver(&mut client, &mut server, &mut None)?;
    deliver(&mut server, &mut client, &mut None)?;
    let a = client
        .take_extended_key_update()
        .ok_or("missing response")?;
    let b = server.take_extended_key_update().ok_or("missing request")?;
    if !a.initiated || b.initiated || a.generation != b.generation {
        return Err("unexpected exchange".into());
    }
    // Only packet keys change. Keep the previous read keys until the
    // transport decides delayed packets no longer need them.
    c.local.packet = a.keys.local;
    packet(&*c.local.packet, &*b.keys.remote, 1, true)?;
    server.confirm_extended_key_update(b.generation)?;
    s.local.packet = b.keys.local;
    packet(&*s.local.packet, &*a.keys.remote, 1, true)?;
    client.confirm_extended_key_update(a.generation)?;
    let label = b"EXPORTER-application";
    if client.export_keying_material_at(a.generation, [0; 32], label, None)?
        != server.export_keying_material_at(b.generation, [0; 32], label, None)?
    {
        return Err("exporter disagreement".into());
    }
    // All old packets and application messages have arrived in this demo.
    c.remote.packet = a.keys.remote;
    s.remote.packet = b.keys.remote;
    client.discard_exporter(0);
    server.discard_exporter(0);
    println!("Both peers confirmed generation {}", a.generation);
    Ok(())
}
