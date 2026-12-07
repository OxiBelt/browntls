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

/// GnuTLS 3.5 sends a `subkey_cert` with an outer length 7 bytes short and
/// a `subkey_cert_fingerprint` with one 12 bytes long; those two exact
/// values are read, nothing else that disagrees with the structure.
#[test]
fn gnutls_3_5_outer_lengths() {
    let cert = |declared: u8, key_id: usize| {
        let len = u8::try_from(key_id).unwrap();
        [
            &[0, 0, declared, 2, len][..],
            &vec![9; key_id],
            &[0, 0, 2, 0xc6, 0],
        ]
        .concat()
    };
    // The structure is 15 bytes with an 8-byte key ID; GnuTLS says 8.
    assert_eq!(
        P::read_bytes(&cert(8, 8)).unwrap(),
        P::SubkeyCert {
            key_id: vec![9; 8],
            cert: vec![0xc6, 0],
        }
    );
    // One byte either way, the right length's neighbours with a 9-byte key
    // ID (GnuTLS sends 8), and the shortfall with a 9-byte key ID.
    for (declared, key_id) in [(7, 8), (9, 8), (16, 8), (9, 9)] {
        assert!(
            P::read_bytes(&cert(declared, key_id)).is_err(),
            "{declared} {key_id}"
        );
    }
    let fingerprint = |declared: u8, len: u8| {
        [
            &[0, 0, declared, 3, 8][..],
            &[9; 8],
            &[len],
            &vec![7; usize::from(len)],
        ]
        .concat()
    };
    // The structure is 31 bytes with a 20-byte fingerprint; GnuTLS says 43.
    assert_eq!(
        P::read_bytes(&fingerprint(43, 20)).unwrap(),
        P::SubkeyCertFingerprint {
            key_id: vec![9; 8],
            fingerprint: vec![7; 20],
        }
    );
    for (declared, len) in [(42, 20), (44, 20), (19, 20), (44, 21)] {
        assert!(
            P::read_bytes(&fingerprint(declared, len)).is_err(),
            "{declared} {len}"
        );
    }
    // A 9-byte key ID makes the fingerprint form 32 bytes: GnuTLS's length
    // for it (32 + 12) is refused, as GnuTLS only sends 8-byte IDs.
    let nine = [&[0, 0, 44, 3, 9][..], &[9; 9], &[20], &[7; 20]].concat();
    assert!(P::read_bytes(&nine).is_err());
    // A byte after the key, with GnuTLS's length for the key without it.
    let mut trailing = cert(8, 8);
    trailing.push(0);
    assert!(P::read_bytes(&trailing).is_err());
    // empty_cert has no GnuTLS variant.
    for wire in [
        &[0, 0, 0, 1, 0, 0, 0][..],
        &[0, 0, 11, 1, 0, 0, 0],
        &[0, 0, 1],
    ] {
        assert!(P::read_bytes(wire).is_err(), "{wire:?}");
    }
}
