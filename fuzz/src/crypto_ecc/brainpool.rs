//! brainpoolP256r1 and brainpoolP384r1 operations of the `crypto_ecc`
//! target, checked against the RustCrypto `bp256` and `bp384` crates (with
//! the generic `ecdsa` crate for signatures).
//!
//! Each curve gets the five operations of the NIST curves (`nist.rs`):
//! keys (raw, generated; ECDH; SEC 1 with and without the public key, and
//! PKCS #8), public keys (SEC 1 points; SPKI; ECDH), DER (fuzzed SEC 1,
//! PKCS #8 and SPKI documents), signing (deterministic, hedged, prehashed;
//! encodings) and verification of fuzzed signatures. The Brainpool curves
//! have one backend and no load-aware routing, so the operations take no
//! routing bytes.

macro_rules! brainpool_ops {
    ($m:ident, $rc:ident, $rc_curve:ident, $fl:literal, $order:literal) => {
        pub mod $m {
            use ::$rc::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
            use ::$rc::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
            use ::ecdsa::signature::Signer as _;
            use ::ecdsa::signature::hazmat::PrehashVerifier as _;
            use browntls_crypto::Error;
            use browntls_crypto::brainpool::$m as ours;
            use browntls_crypto::rand::FixedRng;

            use crate::crypto_ecc::nist::{HASHES, digest, order_minus, pkcs8_v2_as_v1};
            use crate::crypto_ecc::{edit, flip_bit, message};
            use crate::input::Input;

            const FL: usize = $fl;
            type Curve = ::$rc::$rc_curve;
            type TheirSecret = ::$rc::r1::SecretKey;
            type TheirPublic = ::$rc::elliptic_curve::PublicKey<Curve>;
            type TheirSignature = ::ecdsa::Signature<Curve>;

            /// A scalar: fuzzed bytes, small, `n - small`, or of a fuzzed
            /// length.
            fn scalar(input: &mut Input<'_>) -> Vec<u8> {
                match input.choose(4) {
                    0 => {
                        let mut d = input.bytes(FL).to_vec();
                        d.resize(FL, 0);
                        d
                    }
                    1 => {
                        let mut d = vec![0u8; FL - 2];
                        d.extend_from_slice(&input.u16().to_be_bytes());
                        d
                    }
                    2 => order_minus($order, u64::from(input.u16()), FL),
                    _ => input.short_field().to_vec(),
                }
            }

            /// A valid key from a fuzzed scalar, or `None`.
            fn secret(input: &mut Input<'_>) -> Option<ours::SecretKey> {
                ours::SecretKey::from_bytes(&scalar(input)).ok()
            }

            /// The oracle's key for a valid one of ours.
            fn their_secret(key: &ours::SecretKey) -> TheirSecret {
                TheirSecret::from_slice(&key.to_bytes()[..]).expect("valid scalar")
            }

            fn their_verifying_key(key: &ours::PublicKey) -> ::ecdsa::VerifyingKey<Curve> {
                ::ecdsa::VerifyingKey::<Curve>::from_sec1_bytes(&key.to_uncompressed())
                    .expect("valid point")
            }

            /// ECDH of `key` with `peer` matches the oracle.
            fn check_ecdh(key: &ours::SecretKey, peer: &ours::PublicKey) -> [u8; FL] {
                let shared = key.diffie_hellman(peer).expect("validated peer");
                let theirs = ::$rc::elliptic_curve::ecdh::diffie_hellman(
                    their_secret(key).to_nonzero_scalar(),
                    TheirPublic::from_sec1_bytes(&peer.to_uncompressed())
                        .expect("valid point")
                        .as_affine(),
                );
                assert_eq!(&shared[..], &theirs.raw_secret_bytes()[..], "ECDH");
                shared
            }

            /// Op: private keys from scalars and byte sources; public key
            /// derivation; ECDH; SEC 1 (with and without the public key)
            /// and PKCS #8 encodings.
            pub fn keys(input: &mut Input<'_>) {
                let d = scalar(input);
                let result = ours::SecretKey::from_bytes(&d);
                if d.len() == FL {
                    let theirs = TheirSecret::from_slice(&d);
                    assert_eq!(result.is_ok(), theirs.is_ok(), "scalar acceptance");
                }
                let key = match result {
                    Ok(key) => key,
                    Err(e) => {
                        assert_eq!(e, Error::InvalidKey);
                        // A key from a fuzzed byte source instead.
                        let raw = input.short_field();
                        let generated = if input.bool() {
                            ours::SecretKey::generate(&FixedRng::new(raw))
                        } else {
                            ours::SigningKey::generate(&FixedRng::new(raw))
                                .map(|k| k.secret_key().clone())
                        };
                        match generated {
                            Ok(key) => key,
                            Err(e) => {
                                assert_eq!(e, Error::RandomFailure);
                                return;
                            }
                        }
                    }
                };
                let bytes = key.to_bytes();
                let theirs = their_secret(&key);
                let public = key.public_key();
                assert_eq!(
                    &public.to_uncompressed()[..],
                    &theirs.public_key().to_sec1_bytes()[..],
                    "public key"
                );
                let signer = ours::SigningKey::new(key.clone());
                assert_eq!(signer.secret_key().to_bytes()[..], bytes[..]);
                assert_eq!(signer.verifying_key(), public);
                // Agreement with a second key is symmetric.
                if let Some(peer) = secret(input) {
                    let ab = check_ecdh(&key, &peer.public_key());
                    assert_eq!(peer.diffie_hellman(&public), Ok(ab), "ECDH symmetry");
                }
                // SEC 1: ours and the oracle's are identical and load both
                // ways; a fuzzed buffer size.
                let mut buf = [0u8; ours::SEC1_PRIVATE_MAX_LEN];
                let n = key.to_sec1_der(&mut buf).expect("full buffer");
                let theirs_sec1 = theirs.to_sec1_der().expect("oracle SEC 1");
                assert_eq!(&buf[..n], &theirs_sec1[..], "SEC 1 encoding");
                let back = ours::SecretKey::from_sec1_der(&buf[..n]).expect("own SEC 1");
                assert_eq!(back.to_bytes()[..], bytes[..]);
                let size = input.choose(ours::SEC1_PRIVATE_MAX_LEN + 8);
                let mut out = vec![0u8; size];
                match key.to_sec1_der(&mut out) {
                    Ok(m) => assert_eq!(out[..m], buf[..n]),
                    Err(e) => assert_eq!(e, Error::InvalidLength),
                }
                // Without the public key (RFC 10073): loads both ways.
                let mut short = [0u8; ours::SEC1_PRIVATE_MAX_LEN];
                let m = key.to_sec1_der_without_public_key(&mut short).expect("full buffer");
                assert!(m < n);
                let back = ours::SecretKey::from_sec1_der(&short[..m]).expect("own SEC 1");
                assert_eq!(back.public_key(), public);
                let back = TheirSecret::from_sec1_der(&short[..m]).expect("oracle SEC 1");
                assert_eq!(back.to_bytes()[..], bytes[..]);
                match key.to_sec1_der_without_public_key(&mut out) {
                    Ok(k) => assert_eq!(out[..k], short[..m]),
                    Err(e) => assert_eq!(e, Error::InvalidLength),
                }
                let pkcs8 = theirs.to_pkcs8_der().expect("oracle PKCS #8");
                let back = ours::SecretKey::from_pkcs8_der(pkcs8.as_bytes()).expect("PKCS #8");
                assert_eq!(back.to_bytes()[..], bytes[..]);
            }

            /// A SEC 1 point: raw bytes, a valid point (either form) with an
            /// edit, or random coordinates behind a fuzzed tag.
            fn point(input: &mut Input<'_>) -> Vec<u8> {
                match input.choose(3) {
                    0 => input.short_field().to_vec(),
                    1 => {
                        let Some(key) = secret(input) else {
                            return Vec::new();
                        };
                        let unc = key.public_key().to_uncompressed();
                        let mut v = if input.bool() {
                            unc.to_vec()
                        } else {
                            let mut c = vec![2 | (unc[2 * FL] & 1)];
                            c.extend_from_slice(&unc[1..=FL]);
                            c
                        };
                        edit(&mut v, input);
                        v
                    }
                    _ => {
                        let tag = input.choose(8) as u8;
                        let mut v = vec![tag];
                        let mut x = input.bytes(FL).to_vec();
                        x.resize(FL, 0);
                        v.extend_from_slice(&x);
                        if tag >= 4 {
                            let mut y = input.bytes(FL).to_vec();
                            y.resize(FL, 0);
                            v.extend_from_slice(&y);
                        }
                        v
                    }
                }
            }

            /// Op: public keys from fuzzed SEC 1 points; SPKI; ECDH.
            pub fn public(input: &mut Input<'_>) {
                let bytes = point(input);
                let ours = ours::PublicKey::from_sec1_bytes(&bytes);
                let theirs = TheirPublic::from_sec1_bytes(&bytes);
                if matches!(bytes.first(), Some(2..=4)) {
                    assert_eq!(ours.is_ok(), theirs.is_ok(), "point acceptance");
                } else {
                    assert!(ours.is_err());
                }
                let Ok(public) = ours else {
                    let e = ours.expect_err("checked");
                    assert!(matches!(e, Error::InvalidEncoding | Error::InvalidKey), "{e:?}");
                    return;
                };
                let theirs = theirs.expect("checked");
                let unc = public.to_uncompressed();
                assert_eq!(&unc[..], &theirs.to_sec1_bytes()[..], "decoded point");
                assert_eq!(ours::PublicKey::from_sec1_bytes(&unc), Ok(public));
                // SPKI: identical to the oracle's; round trip; fuzzed size.
                let mut buf = [0u8; ours::SPKI_MAX_LEN];
                let n = public.to_spki_der(&mut buf).expect("full buffer");
                let their_spki = theirs.to_public_key_der().expect("oracle SPKI");
                assert_eq!(&buf[..n], their_spki.as_bytes(), "SPKI encoding");
                assert_eq!(ours::PublicKey::from_spki_der(&buf[..n]), Ok(public));
                let mut out = vec![0u8; input.choose(ours::SPKI_MAX_LEN + 8)];
                match public.to_spki_der(&mut out) {
                    Ok(m) => assert_eq!(out[..m], buf[..n]),
                    Err(e) => assert_eq!(e, Error::InvalidLength),
                }
                if let Some(key) = secret(input) {
                    check_ecdh(&key, &public);
                }
            }

            /// Op: fuzzed SEC 1 private keys (with or without the public
            /// key), PKCS #8 private keys and SPKIs.
            pub fn der(input: &mut Input<'_>) {
                let kind = input.choose(3);
                let (bytes, unedited) = if input.bool() {
                    (input.field().iter().take(400).copied().collect::<Vec<u8>>(), false)
                } else {
                    let Some(key) = secret(input) else {
                        return;
                    };
                    let mut v = match kind {
                        0 => {
                            let mut buf = [0u8; ours::SEC1_PRIVATE_MAX_LEN];
                            let n = if input.bool() {
                                key.to_sec1_der(&mut buf)
                            } else {
                                key.to_sec1_der_without_public_key(&mut buf)
                            };
                            buf[..n.expect("full buffer")].to_vec()
                        }
                        1 => their_secret(&key).to_pkcs8_der().expect("PKCS #8").as_bytes().to_vec(),
                        _ => {
                            let mut buf = [0u8; ours::SPKI_MAX_LEN];
                            let n = key.public_key().to_spki_der(&mut buf).expect("full buffer");
                            buf[..n].to_vec()
                        }
                    };
                    let changed = edit(&mut v, input);
                    (v, !changed)
                };
                match kind {
                    0 | 1 => {
                        let (ours, theirs) = if kind == 0 {
                            (
                                ours::SecretKey::from_sec1_der(&bytes),
                                TheirSecret::from_sec1_der(&bytes).ok(),
                            )
                        } else {
                            (
                                ours::SecretKey::from_pkcs8_der(&bytes),
                                TheirSecret::from_pkcs8_der(&bytes).ok().or_else(|| {
                                    let v1 = pkcs8_v2_as_v1(&bytes)?;
                                    TheirSecret::from_pkcs8_der(&v1).ok()
                                }),
                            )
                        };
                        let key = match ours {
                            Ok(key) => key,
                            Err(e) => {
                                assert!(!unedited, "valid encoding rejected: {e:?}");
                                assert!(matches!(e, Error::InvalidEncoding | Error::InvalidKey));
                                return;
                            }
                        };
                        let theirs = theirs.expect("key accepted by browntls but not by the oracle");
                        assert_eq!(&key.to_bytes()[..], &theirs.to_bytes()[..]);
                        let mut buf = [0u8; ours::SEC1_PRIVATE_MAX_LEN];
                        let n = key.to_sec1_der(&mut buf).expect("full buffer");
                        let back = ours::SecretKey::from_sec1_der(&buf[..n]).expect("own SEC 1");
                        assert_eq!(back.to_bytes()[..], key.to_bytes()[..]);
                        assert_eq!(back.public_key(), key.public_key());
                    }
                    _ => {
                        let public = match ours::PublicKey::from_spki_der(&bytes) {
                            Ok(public) => public,
                            Err(e) => {
                                assert!(!unedited, "valid encoding rejected: {e:?}");
                                return;
                            }
                        };
                        let theirs = TheirPublic::from_public_key_der(&bytes)
                            .expect("SPKI accepted by browntls but not by the oracle");
                        assert_eq!(&public.to_uncompressed()[..], &theirs.to_sec1_bytes()[..]);
                        let mut buf = [0u8; ours::SPKI_MAX_LEN];
                        let n = public.to_spki_der(&mut buf).expect("full buffer");
                        assert_eq!(ours::PublicKey::from_spki_der(&buf[..n]), Ok(public));
                    }
                }
            }

            /// Op: signing (deterministic, hedged, prehashed) and its
            /// round trips, against the oracle.
            pub fn sign(input: &mut Input<'_>) {
                let Some(key) = secret(input) else {
                    return;
                };
                let hash = *input.pick(&HASHES);
                let msg = message(input);
                let public = key.public_key();
                let signer = ours::SigningKey::new(key);
                let digest = digest(hash, msg);
                let sig = signer.sign_deterministic(hash, msg).expect("RFC 6979 nonce");
                assert_eq!(signer.sign_prehashed(hash, &digest, None), Ok(sig));
                // The oracle's RFC 6979 with the curve's own hash agrees.
                if hash == ours::TLS_HASH {
                    let their_signer =
                        ::ecdsa::SigningKey::<Curve>::from(&their_secret(signer.secret_key()));
                    let theirs: TheirSignature = their_signer.sign(msg);
                    assert_eq!(&sig.fixed()[..], &theirs.to_bytes()[..], "RFC 6979 signature");
                    assert_eq!(sig.as_der(), theirs.to_der().as_bytes());
                }
                // Encodings.
                assert!(sig.as_der().len() <= ours::SIGNATURE_DER_MAX_LEN);
                assert_eq!(ours::Signature::from_der(sig.as_der()), Ok(sig));
                assert_eq!(ours::Signature::from_fixed(sig.fixed()), Ok(sig));
                // Every verification path, here and in the oracle.
                assert_eq!(ours::verify(&public, hash, msg, sig.as_der()), Ok(()));
                assert_eq!(ours::verify_fixed(&public, hash, msg, sig.fixed()), Ok(()));
                assert_eq!(ours::verify_prehashed(&public, &digest, sig.as_der()), Ok(()));
                let vk = their_verifying_key(&public);
                let their_sig = TheirSignature::from_slice(sig.fixed()).expect("r, s");
                assert!(vk.verify_prehash(&digest, &their_sig).is_ok());
                // A flipped bit fails everywhere.
                let bad = flip_bit(sig.fixed(), input);
                assert_eq!(
                    ours::verify_fixed(&public, hash, msg, &bad),
                    Err(Error::InvalidSignature)
                );
                if let Ok(their_bad) = TheirSignature::from_slice(&bad) {
                    assert!(vk.verify_prehash(&digest, &their_bad).is_err());
                }
                // Hedged signing with fuzzed randomness.
                let rng = input.short_field();
                let hedged = signer.sign(hash, msg, &FixedRng::new(rng));
                let prehashed = signer.sign_prehashed(hash, &digest, Some(&FixedRng::new(rng)));
                assert_eq!(hedged, prehashed);
                match hedged {
                    Ok(hedged) => {
                        assert!(rng.len() >= 32);
                        assert_ne!(hedged, sig, "hedging changed nothing");
                        assert_eq!(ours::verify(&public, hash, msg, hedged.as_der()), Ok(()));
                    }
                    Err(e) => {
                        assert_eq!(e, Error::RandomFailure);
                        assert!(rng.len() < 32);
                    }
                }
                // A digest of the wrong length.
                let mut wrong = digest.clone();
                edit(&mut wrong, input);
                if wrong.len() != hash.output_len() {
                    assert_eq!(
                        signer.sign_prehashed(hash, &wrong, None),
                        Err(Error::InvalidLength)
                    );
                }
            }

            /// Op: fuzzed signatures in fixed and DER form, against the
            /// oracle.
            pub fn verify(input: &mut Input<'_>) {
                let Some(key) = secret(input) else {
                    return;
                };
                let hash = *input.pick(&HASHES);
                let msg = message(input);
                let public = key.public_key();
                let digest = digest(hash, msg);
                let vk = their_verifying_key(&public);
                let signer = ours::SigningKey::new(key);
                let valid = signer.sign_deterministic(hash, msg).expect("RFC 6979 nonce");
                let (bytes, der) = match input.choose(5) {
                    0 => (input.bytes(2 * FL).to_vec(), false),
                    1 => (input.short_field().to_vec(), true),
                    2 => {
                        let mut v = valid.fixed().to_vec();
                        let mask: [u8; 4] = input.array();
                        let at = usize::from(input.byte());
                        for (i, m) in mask.iter().enumerate() {
                            v[(at + i) % (2 * FL)] ^= m;
                        }
                        (v, false)
                    }
                    3 => {
                        let mut v = valid.as_der().to_vec();
                        edit(&mut v, input);
                        (v, true)
                    }
                    _ => {
                        // (r, n - s) is the other valid signature.
                        let s = num_bigint::BigUint::from_bytes_be(&valid.fixed()[FL..]);
                        let n = num_bigint::BigUint::parse_bytes($order.as_bytes(), 16).expect("n");
                        let neg = (n - s).to_bytes_be();
                        let mut v = valid.fixed()[..FL].to_vec();
                        v.resize(2 * FL - neg.len(), 0);
                        v.extend_from_slice(&neg);
                        let der = input.bool();
                        if der {
                            let parsed = ours::Signature::from_fixed(&v).expect("r, n - s");
                            v = parsed.as_der().to_vec();
                        }
                        (v, der)
                    }
                };
                let (ours_ok, theirs_ok) = if der {
                    let parsed = ours::Signature::from_der(&bytes);
                    let their_parsed = TheirSignature::from_der(&bytes);
                    assert_eq!(parsed.is_ok(), their_parsed.is_ok(), "DER signature acceptance");
                    if let (Ok(p), Ok(t)) = (&parsed, &their_parsed) {
                        assert_eq!(p.as_der(), &bytes[..], "DER is not canonical");
                        assert_eq!(&p.fixed()[..], &t.to_bytes()[..]);
                        assert_eq!(ours::Signature::from_fixed(p.fixed()).as_ref(), Ok(p));
                    }
                    let ok = ours::verify(&public, hash, msg, &bytes);
                    assert_eq!(ours::verify_prehashed(&public, &digest, &bytes), ok);
                    let theirs = their_parsed.is_ok_and(|s| vk.verify_prehash(&digest, &s).is_ok());
                    (ok, theirs)
                } else {
                    let parsed = ours::Signature::from_fixed(&bytes);
                    let their_parsed = TheirSignature::from_slice(&bytes);
                    assert_eq!(parsed.is_ok(), their_parsed.is_ok(), "fixed signature acceptance");
                    let ok = ours::verify_fixed(&public, hash, msg, &bytes);
                    if let Ok(p) = &parsed {
                        assert_eq!(&p.fixed()[..], &bytes[..]);
                        assert_eq!(ours::verify(&public, hash, msg, p.as_der()), ok);
                    }
                    let theirs = their_parsed.is_ok_and(|s| vk.verify_prehash(&digest, &s).is_ok());
                    (ok, theirs)
                };
                assert!(matches!(ours_ok, Ok(()) | Err(Error::InvalidSignature)));
                assert_eq!(ours_ok.is_ok(), theirs_ok, "ECDSA verdict");
            }
        }
    };
}

brainpool_ops!(
    bp256,
    bp256,
    BrainpoolP256r1,
    32,
    "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7"
);
brainpool_ops!(
    bp384,
    bp384,
    BrainpoolP384r1,
    48,
    "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565"
);
