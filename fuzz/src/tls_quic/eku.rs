//! Exercise the transport handoff and replay post-handshake fragments.
use super::{Connection, Input, Packet, check_packet_keys};

pub(super) fn exercise(c: &mut Connection, s: &mut Connection, packet: &Packet, input: &mut Input) {
    for peer in [&mut *c, &mut *s] {
        assert!(peer.start_extended_key_update().is_err());
        peer.confirm_handshake().unwrap();
    }
    let (a, b) = if input.bool() { (s, c) } else { (c, s) };
    a.start_extended_key_update().unwrap();
    let mut request = Vec::new();
    assert!(a.write_hs(&mut request).is_none());
    let split = input.choose(request.len());
    assert_eq!(b.read_hs_partial(&request[..split]).unwrap(), split);
    b.read_hs(&request[split..]).unwrap();
    assert_eq!(b.read_hs_partial(&request).unwrap(), 0);
    assert!(b.take_extended_key_update().is_none());
    let mut response = Vec::new();
    assert!(b.write_hs(&mut response).is_none());
    let y = b.take_extended_key_update().unwrap();
    a.read_hs(&response).unwrap();
    let x = a.take_extended_key_update().unwrap();
    assert!(x.initiated && !y.initiated);
    assert_eq!((x.generation, y.generation), (1, 1));
    check_packet_keys(&*x.keys.local, &*y.keys.remote, packet, input);
    check_packet_keys(&*y.keys.local, &*x.keys.remote, packet, input);
    for peer in [&mut *a, &mut *b] {
        peer.confirm_extended_key_update(1).unwrap();
        assert!(peer.discard_exporter(0));
        assert!(!peer.discard_exporter(0));
    }
    assert_eq!(
        a.export_keying_material_at(1, [0; 32], b"EKU", None)
            .unwrap(),
        b.export_keying_material_at(1, [0; 32], b"EKU", None)
            .unwrap()
    );
    // Mutate an otherwise valid request on an established connection.
    if input.bool() {
        let i = input.choose(request.len());
        request[i] ^= input.byte();
        let _ = b.read_hs_partial(&request);
    }
}
