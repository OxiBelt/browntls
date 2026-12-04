//! The RFC 6091 §3.3 Certificate message codec.

use alloc::vec;

use super::super::wire::OpenPgpCertificatePayload as P;
use crate::msgs::codec::Codec;

#[test]
fn round_trips() {
    for (payload, wire) in [
        (P::Empty, vec![0, 0, 4, 1, 0, 0, 0]),
        (
            P::SubkeyCert {
                key_id: vec![9; 8],
                cert: vec![0xc6, 0],
            },
            [&[0, 0, 15, 2, 8][..], &[9; 8], &[0, 0, 2, 0xc6, 0]].concat(),
        ),
        (
            P::SubkeyCertFingerprint {
                key_id: vec![9; 8],
                fingerprint: vec![7; 20],
            },
            [&[0, 0, 31, 3, 8][..], &[9; 8], &[20], &[7; 20]].concat(),
        ),
    ] {
        assert_eq!(payload.get_encoding(), wire);
        assert_eq!(P::read_bytes(&wire).unwrap(), payload);
    }
    // An empty structure is read as empty_cert.
    assert_eq!(P::read_bytes(&[0, 0, 0]).unwrap(), P::Empty);
}

#[test]
fn malformed() {
    for wire in [
        &[][..],
        &[0, 0],
        &[0, 0, 5, 1, 0, 0, 0],
        &[0, 0, 4, 1, 0, 0, 1],
        &[0, 0, 4, 4, 0, 0, 0],
        &[0, 0, 4, 2, 7, 0, 0],
        &[0, 0, 13, 2, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 1],
        &[0, 0, 14, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 19, 0, 0, 0, 0],
        &[0, 0, 4, 1, 0, 0, 0, 0],
    ] {
        assert!(P::read_bytes(wire).is_err(), "{wire:?}");
    }
}
