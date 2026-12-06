use super::*;

fn h(s: &str) -> std::vec::Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

/// RFC 4493 §4 (AES-128) and NIST SP 800-38B Appendix D.2 (AES-192) and
/// D.3 (AES-256).
#[test]
fn cmac_vectors() {
    let m = h(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let k128 = h("2b7e151628aed2a6abf7158809cf4f3c");
    for (len, tag) in [
        (0, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ] {
        assert_eq!(hex::encode(aes_cmac(&k128, &m[..len]).unwrap()), tag);
    }
    let k192 = h("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
    for (len, tag) in [
        (0, "d17ddf46adaacde531cac483de7a9367"),
        (16, "9e99a7bf31e710900662f65e617c5184"),
        (40, "8a1de5be2eb31aad089a82e6ee908b0e"),
        (64, "a1d5df0eed790f794d77589659f39a11"),
    ] {
        assert_eq!(hex::encode(aes_cmac(&k192, &m[..len]).unwrap()), tag);
    }
    let k256 = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    for (len, tag) in [
        (0, "028962f61b7bf89efc6b551f4667d983"),
        (16, "28a7023f452e8f82bd4bf28d8c37c35c"),
        (40, "aaf3d8f1de5640c232f5b169b9c911e6"),
        (64, "e1992190549f6ed5696a2c056c315410"),
    ] {
        assert_eq!(hex::encode(aes_cmac(&k256, &m[..len]).unwrap()), tag);
    }
    assert_eq!(aes_cmac(&[0; 20], b"x"), Err(Error::InvalidKey));
}

/// Streaming CMAC agrees with one-shot CMAC whatever the split.
#[test]
fn cmac_streaming_splits() {
    let key = [7u8; 16];
    let cipher = Cipher::new(&key).unwrap();
    let data: std::vec::Vec<u8> = (0..70u8).collect();
    let whole = aes_cmac(&key, &data).unwrap();
    for split in 0..data.len() {
        let mut mac = Cmac::new(&cipher);
        mac.update(&data[..split]);
        mac.update(&data[split..]);
        assert_eq!(mac.finish(), whole, "split {split}");
    }
}

/// RFC 5297 Appendix A.1: deterministic AES-SIV-CMAC-256.
#[test]
fn rfc5297_a1() {
    let siv = AesSiv::new(&h(
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    ))
    .unwrap();
    let ad = h("101112131415161718191a1b1c1d1e1f2021222324252627");
    let mut buf = h("112233445566778899aabbccddee");
    let v = siv.seal_in_place(&[&ad], &mut buf).unwrap();
    assert_eq!(hex::encode(v), "85632d07c6e8f37f950acd320a2ecc93");
    assert_eq!(hex::encode(&buf), "40c02b9690c4dc04daef7f6afe5c");
    siv.open_in_place(&[&ad], &v, &mut buf).unwrap();
    assert_eq!(hex::encode(&buf), "112233445566778899aabbccddee");
}

/// RFC 5297 Appendix A.2: two AD components and a nonce.
#[test]
fn rfc5297_a2() {
    let siv = AesSiv::new(&h(
        "7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f",
    ))
    .unwrap();
    let ad1 = h(
        "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa9988\
         7766554433221100",
    );
    let ad2 = h("102030405060708090a0");
    let nonce = h("09f911029d74e35bd84156c5635688c0");
    let pt = h(
        "7468697320697320736f6d6520706c61696e7465787420746f20656e63727970\
         74207573696e67205349562d414553",
    );
    let mut buf = pt.clone();
    let v = siv.seal_in_place(&[&ad1, &ad2, &nonce], &mut buf).unwrap();
    assert_eq!(hex::encode(v), "7bdb6e3b432667eb06f4d14bff2fbd0f");
    assert_eq!(
        hex::encode(&buf),
        "cb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829\
         ea64ad544a272e9c485b62a3fd5c0d"
    );
    siv.open_in_place(&[&ad1, &ad2, &nonce], &v, &mut buf)
        .unwrap();
    assert_eq!(buf, pt);
}

/// A changed tag, ciphertext or AD fails and wipes the buffer.
#[test]
fn open_rejects_tampering() {
    for key_len in [32, 48, 64] {
        let siv = AesSiv::new(&std::vec![3u8; key_len]).unwrap();
        for len in [0, 1, 15, 16, 17, 130] {
            let pt = std::vec![0x5au8; len];
            let mut ct = pt.clone();
            let v = siv.seal_in_place(&[], &mut ct).unwrap();
            let mut good = ct.clone();
            siv.open_in_place(&[], &v, &mut good).unwrap();
            assert_eq!(good, pt);
            let mut bad_v = v;
            bad_v[15] ^= 1;
            let mut buf = ct.clone();
            assert_eq!(
                siv.open_in_place(&[], &bad_v, &mut buf),
                Err(Error::DecryptFailed)
            );
            assert!(buf.iter().all(|b| *b == 0));
            if len > 0 {
                let mut buf = ct.clone();
                buf[0] ^= 0x80;
                assert_eq!(
                    siv.open_in_place(&[], &v, &mut buf),
                    Err(Error::DecryptFailed)
                );
            }
            let mut buf = ct.clone();
            assert_eq!(
                siv.open_in_place(&[b"ad"], &v, &mut buf),
                Err(Error::DecryptFailed)
            );
        }
    }
}

#[test]
fn key_and_component_limits() {
    for len in [0, 16, 24, 31, 47, 63, 65] {
        assert_eq!(
            AesSiv::new(&std::vec![0u8; len]).err(),
            Some(Error::InvalidKey)
        );
    }
    let siv = AesSiv::new(&[0u8; 32]).unwrap();
    let ad: std::vec::Vec<&[u8]> = std::vec![&b""[..]; MAX_AD_COMPONENTS + 1];
    let mut buf = [0u8; 4];
    assert_eq!(siv.seal_in_place(&ad, &mut buf), Err(Error::InvalidLength));
    assert_eq!(
        siv.open_in_place(&ad, &[0; 16], &mut buf),
        Err(Error::InvalidLength)
    );
    assert!(
        siv.seal_in_place(&ad[..MAX_AD_COMPONENTS], &mut buf)
            .is_ok()
    );
}
