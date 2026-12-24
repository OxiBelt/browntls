#![allow(clippy::unwrap_used)]

use std::panic::AssertUnwindSafe;

use super::*;

const ALL: [Aead; 5] = [
    Aead::Aes128Gcm,
    Aead::Aes256Gcm,
    Aead::ChaCha20Poly1305,
    Aead::Aes128Ccm,
    Aead::Aes256Ccm,
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn known_answers() {
    // AES-128-GCM, test case 2 of the GCM specification (McGrew and
    // Viega): a zero key, nonce and block.
    let contexts = SmartContextPool::new(2);
    let gcm = contexts.context(Aead::Aes128Gcm, &[0; 16]).unwrap();
    let sealed = gcm.seal(&[0; 12], b"", &[0; 16]).unwrap();
    assert_eq!(
        sealed,
        hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    );
    // ChaCha20-Poly1305, RFC 8439 §2.8.2.
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";
    let chacha = contexts.context(Aead::ChaCha20Poly1305, &key).unwrap();
    let sealed = chacha.seal(&nonce, &aad, plaintext).unwrap();
    assert_eq!(&sealed[..16], hex("d31a8d34648e60db7b86afbc53ef7ec2"));
    assert_eq!(
        &sealed[sealed.len() - 16..],
        hex("1ae10b594f09e26a7e902ecbd0600691")
    );
    assert_eq!(chacha.open(&nonce, &aad, &sealed).unwrap(), plaintext);
}

#[test]
fn every_algorithm_opens_what_it_sealed_and_refuses_the_rest() {
    let contexts = SmartContextPool::new(8);
    for algorithm in ALL {
        let key = vec![0x5a; algorithm.key_len()];
        let context = contexts.context(algorithm, &key).unwrap();
        assert_eq!(context.algorithm(), algorithm);
        let sealed = context.seal(&[3; 12], b"aad", b"message").unwrap();
        assert_eq!(sealed.len(), 7 + TAG_LEN);
        assert_eq!(context.open(&[3; 12], b"aad", &sealed).unwrap(), b"message");
        for at in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[at] ^= 1;
            assert_eq!(
                context.open(&[3; 12], b"aad", &bad),
                Err(PoolError::Decrypt)
            );
        }
        assert_eq!(
            context.open(&[3; 12], b"aab", &sealed),
            Err(PoolError::Decrypt)
        );
        assert_eq!(
            context.open(&[4; 12], b"aad", &sealed),
            Err(PoolError::Decrypt)
        );
        assert_eq!(
            context.open(&[3; 12], b"aad", &sealed[..TAG_LEN - 1]),
            Err(PoolError::Decrypt)
        );
        // A failed open releases nothing.
        let mut in_out = sealed[..7].to_vec();
        let tag = [0; TAG_LEN];
        let result = context.open_in_place(&[3; 12], b"aad", &mut in_out, &tag);
        assert_eq!(result, Err(PoolError::Decrypt));
        assert_eq!(in_out, [0; 7]);
        assert_eq!(
            contexts.context(algorithm, &key[1..]).unwrap_err(),
            PoolError::InvalidKey
        );
    }
}

#[test]
fn ccm_refuses_messages_beyond_its_limit() {
    let contexts = SmartContextPool::new(1);
    let context = contexts.context(Aead::Aes128Ccm, &[1; 16]).unwrap();
    let mut long = vec![0; 1 << 24];
    let result = context.seal_in_place(&[0; 12], b"", &mut long);
    assert_eq!(result, Err(PoolError::InvalidLength));
}

#[test]
fn contexts_come_back_by_key() {
    let contexts = SmartContextPool::new(2);
    let leases: Vec<_> = (0..3u8)
        .map(|i| contexts.context(Aead::Aes128Gcm, &[i; 16]).unwrap())
        .collect();
    assert_eq!(contexts.idle(), 0);
    drop(leases);
    // The least recently used one made room.
    assert_eq!(contexts.idle(), 2);
    let kept = |key: u8| {
        lock(&contexts.shared.idle)
            .iter()
            .any(|c| c.is(Aead::Aes128Gcm, &[key; 16]))
    };
    assert!(!kept(0) && kept(1) && kept(2));
    // A kept key is taken out, another algorithm or key is new.
    let one = contexts.context(Aead::Aes128Gcm, &[1; 16]).unwrap();
    assert_eq!(contexts.idle(), 1);
    let other = contexts.context(Aead::Aes128Ccm, &[2; 16]).unwrap();
    assert_eq!(contexts.idle(), 1);
    drop((one, other));
    assert_eq!(contexts.idle(), 2);
    assert!(kept(1) && !kept(2));
    // Two contexts of one key: one is kept.
    let twins = [
        contexts.context(Aead::Aes256Gcm, &[7; 32]).unwrap(),
        contexts.context(Aead::Aes256Gcm, &[7; 32]).unwrap(),
    ];
    drop(twins);
    let sevens = lock(&contexts.shared.idle)
        .iter()
        .filter(|c| c.is(Aead::Aes256Gcm, &[7; 32]))
        .count();
    assert_eq!(sevens, 1);
    contexts.clear();
    assert_eq!(contexts.idle(), 0);
    assert_eq!(contexts.max_idle(), 2);
    assert!(format!("{contexts:?}").contains("max_idle: 2"));
}

#[test]
fn a_pool_of_nothing_keeps_nothing() {
    let contexts = SmartContextPool::new(0);
    drop(contexts.context(Aead::ChaCha20Poly1305, &[0; 32]).unwrap());
    assert_eq!(contexts.idle(), 0);
    assert!(SmartContextPool::default().max_idle() >= 1);
}

#[test]
fn a_context_used_in_a_panic_is_not_kept() {
    let contexts = SmartContextPool::new(1);
    let context = contexts.context(Aead::Aes128Gcm, &[0; 16]).unwrap();
    let result = std::panic::catch_unwind(AssertUnwindSafe(move || {
        let _context = context;
        std::panic::panic_any(());
    }));
    assert!(result.is_err());
    assert_eq!(contexts.idle(), 0);
}
