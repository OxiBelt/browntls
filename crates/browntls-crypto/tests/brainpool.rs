#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_lossless
)]
//! Brainpool curves: RFC 5639 / RFC 7027 / RFC 6932 known answers,
//! differential tests against the RustCrypto `bp256` / `bp384` crates (with
//! the generic `ecdsa` crate), encoding round trips, API edge cases and an
//! ignored throughput measurement. Wycheproof vectors are in
//! `brainpool_wycheproof.rs`.

use browntls_crypto::brainpool::{bp256, bp384};
use browntls_crypto::hash::{DynHash, HashAlgorithm};
use browntls_crypto::rand::{FixedRng, OsRng, SecureRandom};

/// One Diffie-Hellman test vector: `(dA, x_qA, y_qA, dB, x_qB, y_qB, x_Z)`.
type Ecdh = [&'static str; 7];

/// RFC 7027 appendix A.1 and RFC 6932 appendix A.2 (brainpoolP256r1).
const BP256_ECDH: &[Ecdh] = &[
    [
        "81DB1EE100150FF2EA338D708271BE38300CB54241D79950F77B063039804F1D",
        "44106E913F92BC02A1705D9953A8414DB95E1AAA49E81D9E85F929A8E3100BE5",
        "8AB4846F11CACCB73CE49CBDD120F5A900A69FD32C272223F789EF10EB089BDC",
        "55E40BC41E37E3E2AD25C3C6654511FFA8474A91A0032087593852D3E7D76BD3",
        "8D2D688C6CF93E1160AD04CC4429117DC2C41825E1E9FCA0ADDD34E6F1B39F7B",
        "990C57520812BE512641E47034832106BC7D3E8DD0E4C7F1136D7006547CEC6A",
        "89AFC39D41D3B327814B80940B042590F96556EC91E6AE7939BCE31F3A18BF2B",
    ],
    [
        "041EB8B1E2BC681BCE8E39963B2E9FC415B05283313DD1A8BCC055F11AE49699",
        "78028496B5ECAAB3C8B6C12E45DB1E02C9E4D26B4113BC4F015F60C5CCC0D206",
        "A2AE1762A3831C1D20F03F8D1E3C0C39AFE6F09B4D44BBE80CD100987B05F92B",
        "06F5240EACDB9837BC96D48274C8AA834B6C87BA9CC3EEDD81F99A16B8D804D3",
        "8E07E219BA588916C5B06AA30A2F464C2F2ACFC1610A3BE2FB240B635341F0DB",
        "148EA1D7D1E7E54B9555B6C9AC90629C18B63BEE5D7AA6949EBBF47B24FDE40D",
        "05E940915549E9F6A4A75693716E37466ABA79B4BF2919877A16DD2CC2E23708",
    ],
];

/// RFC 7027 appendix A.2 and RFC 6932 appendix A.3 (brainpoolP384r1).
const BP384_ECDH: &[Ecdh] = &[
    [
        "1E20F5E048A5886F1F157C74E91BDE2B98C8B52D58E5003D57053FC4B0BD65D6F15EB5D1EE1610DF870795143627D042",
        "68B665DD91C195800650CDD363C625F4E742E8134667B767B1B476793588F885AB698C852D4A6E77A252D6380FCAF068",
        "55BC91A39C9EC01DEE36017B7D673A931236D2F1F5C83942D049E3FA20607493E0D038FF2FD30C2AB67D15C85F7FAA59",
        "032640BC6003C59260F7250C3DB58CE647F98E1260ACCE4ACDA3DD869F74E01F8BA5E0324309DB6A9831497ABAC96670",
        "4D44326F269A597A5B58BBA565DA5556ED7FD9A8A9EB76C25F46DB69D19DC8CE6AD18E404B15738B2086DF37E71D1EB4",
        "62D692136DE56CBE93BF5FA3188EF58BC8A3A0EC6C1E151A21038A42E9185329B5B275903D192F8D4E1F32FE9CC78C48",
        "0BD9D3A7EA0B3D519D09D8E48D0785FB744A6B355E6304BC51C229FBBCE239BBADF6403715C35D4FB2A5444F575D4F42",
    ],
    [
        "014EC0755B78594BA47FB0A56F6173045B4331E74BA1A6F47322E70D79D828D97E095884CA72B73FDABD5910DF0FA76A",
        "45CB26E4384DAF6FB776885307B9A38B7AD1B5C692E0C32F0125332778F3B8D3F50CA358099B30DEB5EE69A95C058B4E",
        "8173A1C54AFFA7E781D0E1E1D12C0DC2B74F4DF58E4A4E3AF7026C5D32DC530A2CD89C859BB4B4B768497F49AB8CC859",
        "6B461CB79BD0EA519A87D6828815D8CE7CD9B3CAA0B5A8262CBCD550A015C90095B976F3529957506E1224A861711D54",
        "01BF92A92EE4BE8DED1A911125C209B03F99E3161CFCC986DC7711383FC30AF9CE28CA3386D59E2C8D72CE1E7B4666E8",
        "3289C4A3A4FEE035E39BDB885D509D224A142FF9FBCC5CFE5CCBB30268EE47487ED8044858D31D848F7A95C635A347AC",
        "04CC4FF3DCCCB07AF24E0ACC529955B36D7C807772B92FCBE48F3AFE9A2F370A1F98D3FA73FD0C0747C632E12F1423EC",
    ],
];

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// A small deterministic byte source for reproducible "random" scalars.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Big-endian `a - b` (no underflow expected).
fn be_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = u8::try_from(d).unwrap();
    }
    assert_eq!(borrow, 0);
    out
}

/// `m * 2^bit` as `len` big-endian bytes, if it fits.
fn shifted(m: u8, bit: usize, len: usize) -> Option<Vec<u8>> {
    let mut k = vec![0u8; len];
    let wide = u16::from(m) << (bit % 8);
    for (o, b) in wide.to_le_bytes().iter().enumerate() {
        let byte = bit / 8 + o;
        if byte < len {
            k[len - 1 - byte] |= b;
        } else if *b != 0 {
            return None;
        }
    }
    Some(k)
}

macro_rules! curve_tests {
    (
        $curve:ident, $rc:ident, $rc_curve:ident, $fl:literal, $hash:ident, $vectors:ident,
        oid = $oid:literal, p = $p:literal, n = $order:literal, gx = $gx:literal, gy = $gy:literal,
        known = $known_test:ident, differential = $diff_test:ident,
        comb = $comb_test:ident, encodings = $enc_test:ident, edge = $edge_test:ident
    ) => {
        /// The RFC Diffie-Hellman vectors: both public keys, the shared
        /// secret from both sides; and the RFC 5639 generator.
        #[test]
        fn $known_test() {
            for v in $vectors {
                let a = $curve::SecretKey::from_bytes(&unhex(v[0])).unwrap();
                let b = $curve::SecretKey::from_bytes(&unhex(v[3])).unwrap();
                let pa = unhex(&format!("04{}{}", v[1], v[2]));
                let pb = unhex(&format!("04{}{}", v[4], v[5]));
                assert_eq!(a.public_key().to_uncompressed().as_slice(), pa.as_slice());
                assert_eq!(b.public_key().to_uncompressed().as_slice(), pb.as_slice());
                let pa = $curve::PublicKey::from_sec1_bytes(&pa).unwrap();
                let pb = $curve::PublicKey::from_sec1_bytes(&pb).unwrap();
                assert_eq!(a.diffie_hellman(&pb).unwrap().as_slice(), unhex(v[6]));
                assert_eq!(b.diffie_hellman(&pa).unwrap().as_slice(), unhex(v[6]));
            }
            let mut one = vec![0u8; $fl];
            one[$fl - 1] = 1;
            let g = $curve::SecretKey::from_bytes(&one).unwrap().public_key();
            assert_eq!(
                hex::encode(g.to_uncompressed()),
                format!("04{}{}", $gx, $gy)
            );
            // The namedCurve OID: RFC 5639 section 4.1, as RustCrypto has it.
            let theirs = <::$rc::r1::$rc_curve as ::$rc::pkcs8::AssociatedOid>::OID;
            assert_eq!(theirs.to_string(), $oid);
            assert_eq!($curve::OID, theirs.as_bytes());
        }

        #[test]
        fn $diff_test() {
            use ::ecdsa::signature::hazmat::PrehashVerifier;
            use ::ecdsa::signature::{Signer, Verifier};
            type Curve = ::$rc::r1::$rc_curve;
            let mut rng = XorShift(0x0123_4567_89ab_cdef);
            let n = unhex($order);
            let mut scalars: Vec<Vec<u8>> = vec![
                shifted(1, 0, $fl).unwrap(),
                shifted(2, 0, $fl).unwrap(),
                be_sub(&n, &shifted(1, 0, $fl).unwrap()),
                be_sub(&n, &shifted(2, 0, $fl).unwrap()),
            ];
            for _ in 0..16 {
                let mut d = vec![0u8; $fl];
                for b in &mut d {
                    *b = rng.next() as u8;
                }
                scalars.push(d);
            }
            let msgs: [&[u8]; 3] = [b"", b"browntls", &[0xabu8; 1000]];
            let mut checked = 0;
            for d in &scalars {
                let Ok(theirs) = ::$rc::r1::SecretKey::from_slice(d) else {
                    assert!($curve::SecretKey::from_bytes(d).is_err());
                    continue;
                };
                checked += 1;
                let ours = $curve::SecretKey::from_bytes(d).unwrap();
                assert_eq!(ours.to_bytes().as_slice(), d.as_slice());
                // Public keys agree.
                let their_pk = theirs.public_key();
                assert_eq!(
                    ours.public_key().to_uncompressed().as_slice(),
                    &their_pk.to_sec1_bytes()[..]
                );
                // ECDH agrees in both directions.
                let other = $curve::SecretKey::generate(&OsRng).unwrap();
                let other_theirs = ::$rc::r1::SecretKey::from_slice(&other.to_bytes()[..]).unwrap();
                let shared_ours = ours.diffie_hellman(&other.public_key()).unwrap();
                let shared_theirs = ::$rc::elliptic_curve::ecdh::diffie_hellman(
                    theirs.to_nonzero_scalar(),
                    other_theirs.public_key().as_affine(),
                );
                assert_eq!(
                    &shared_ours[..],
                    shared_theirs.raw_secret_bytes().as_slice()
                );
                assert_eq!(
                    shared_ours,
                    other.diffie_hellman(&ours.public_key()).unwrap()
                );
                // Deterministic signatures are bit-identical (RFC 6979 with
                // the curve's hash).
                let their_signer = ::ecdsa::SigningKey::<Curve>::from(&theirs);
                let their_vk = ::ecdsa::VerifyingKey::<Curve>::from(&their_signer);
                let our_signer = $curve::SigningKey::new(ours.clone());
                for msg in msgs {
                    let theirs_sig: ::ecdsa::Signature<Curve> = their_signer.sign(msg);
                    let ours_sig = our_signer
                        .sign_deterministic(HashAlgorithm::$hash, msg)
                        .unwrap();
                    assert_eq!(
                        ours_sig.fixed().as_slice(),
                        theirs_sig.to_bytes().as_slice()
                    );
                    assert_eq!(ours_sig.as_der(), theirs_sig.to_der().as_bytes());
                    // Our hedged signature verifies with theirs.
                    let hedged = our_signer.sign(HashAlgorithm::$hash, msg, &OsRng).unwrap();
                    assert_ne!(hedged, ours_sig);
                    let parsed = ::ecdsa::Signature::<Curve>::from_slice(hedged.fixed()).unwrap();
                    their_vk.verify(msg, &parsed).unwrap();
                    // Their signature verifies with ours (DER, fixed and
                    // prehashed).
                    let pk = ours.public_key();
                    let der = theirs_sig.to_der();
                    $curve::verify(&pk, HashAlgorithm::$hash, msg, der.as_bytes()).unwrap();
                    $curve::verify_fixed(&pk, HashAlgorithm::$hash, msg, &theirs_sig.to_bytes())
                        .unwrap();
                    let digest = DynHash::digest(HashAlgorithm::$hash, msg);
                    $curve::verify_prehashed(&pk, digest.as_ref(), der.as_bytes()).unwrap();
                    // Other hashes (digests longer and shorter than the
                    // field), checked through prehash in both directions.
                    for alg in [
                        HashAlgorithm::Sha512,
                        HashAlgorithm::Sha224,
                        HashAlgorithm::Sha3_256,
                    ] {
                        let sig = our_signer.sign(alg, msg, &OsRng).unwrap();
                        let digest = DynHash::digest(alg, msg);
                        let parsed = ::ecdsa::Signature::<Curve>::from_slice(sig.fixed()).unwrap();
                        their_vk.verify_prehash(digest.as_ref(), &parsed).unwrap();
                        $curve::verify(&pk, alg, msg, sig.as_der()).unwrap();
                        let theirs_sig: ::ecdsa::Signature<Curve> =
                            ::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(
                                &their_signer,
                                digest.as_ref(),
                            )
                            .unwrap();
                        $curve::verify_fixed(&pk, alg, msg, &theirs_sig.to_bytes()).unwrap();
                        let digest_bad = DynHash::digest(alg, b"other");
                        assert!(
                            $curve::verify_prehashed(
                                &pk,
                                digest_bad.as_ref(),
                                theirs_sig.to_der().as_bytes()
                            )
                            .is_err()
                        );
                    }
                }
            }
            assert!(checked >= 12, "too few valid scalars");
        }

        /// Every entry of the width-4, interleave-4 comb (`m * 2^(4 i)`,
        /// `m <= 8`), positive and negated (`n - k`), against RustCrypto.
        #[test]
        fn $comb_test() {
            let n = unhex($order);
            let mut count = 0;
            for i in 0..=(8 * $fl / 4) {
                for m in 1u8..=8 {
                    let Some(k) = shifted(m, 4 * i, $fl) else {
                        continue;
                    };
                    if k.as_slice() >= n.as_slice() {
                        continue;
                    }
                    for d in [k.clone(), be_sub(&n, &k)] {
                        let theirs = ::$rc::r1::SecretKey::from_slice(&d).unwrap();
                        let ours = $curve::SecretKey::from_bytes(&d).unwrap();
                        assert_eq!(
                            ours.public_key().to_uncompressed().as_slice(),
                            &theirs.public_key().to_sec1_bytes()[..],
                            "i = {i}, m = {m}"
                        );
                        count += 1;
                    }
                }
            }
            assert!(count > 8 * 8 * $fl / 4);
        }

        #[test]
        fn $enc_test() {
            use ::$rc::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
            let ours = $curve::SecretKey::generate(&OsRng).unwrap();
            let theirs = ::$rc::r1::SecretKey::from_slice(&ours.to_bytes()[..]).unwrap();
            // Their encodings load into ours.
            let sec1 = theirs.to_sec1_der().unwrap();
            let loaded = $curve::SecretKey::from_sec1_der(&sec1).unwrap();
            assert_eq!(&loaded.to_bytes()[..], &ours.to_bytes()[..]);
            let pkcs8 = theirs.to_pkcs8_der().unwrap();
            let loaded = $curve::SecretKey::from_pkcs8_der(pkcs8.as_bytes()).unwrap();
            assert_eq!(&loaded.to_bytes()[..], &ours.to_bytes()[..]);
            let spki = theirs.public_key().to_public_key_der().unwrap();
            let pk = $curve::PublicKey::from_spki_der(spki.as_bytes()).unwrap();
            assert_eq!(pk, ours.public_key());
            // Ours load into theirs, and the SEC 1 encodings are identical.
            let mut buf = [0u8; $curve::SEC1_PRIVATE_MAX_LEN];
            let n = ours.to_sec1_der(&mut buf).unwrap();
            assert_eq!(n, $curve::SEC1_PRIVATE_MAX_LEN);
            let back = ::$rc::r1::SecretKey::from_sec1_der(&buf[..n]).unwrap();
            assert_eq!(back.to_bytes().as_slice(), ours.to_bytes().as_slice());
            assert_eq!(&buf[..n], sec1.as_slice());
            let mut buf = [0u8; $curve::SPKI_MAX_LEN];
            let n = ours.public_key().to_spki_der(&mut buf).unwrap();
            assert_eq!(&buf[..n], spki.as_bytes());
            assert_eq!(
                ::$rc::elliptic_curve::PublicKey::<::$rc::r1::$rc_curve>::from_public_key_der(
                    &buf[..n]
                )
                .unwrap(),
                theirs.public_key()
            );
            // RFC 10073 section 4: `ECPrivateKey` with the namedCurve
            // parameter and without the publicKey field, byte for byte.
            let mut buf = [0u8; $curve::SEC1_PRIVATE_MAX_LEN];
            let n = ours.to_sec1_der_without_public_key(&mut buf).unwrap();
            let oid = $curve::OID;
            let mut want = vec![0x30, (3 + 2 + $fl + 4 + oid.len()) as u8, 0x02, 0x01, 0x01];
            want.extend_from_slice(&[0x04, $fl]);
            want.extend_from_slice(&ours.to_bytes()[..]);
            want.extend_from_slice(&[0xa0, (2 + oid.len()) as u8, 0x06, oid.len() as u8]);
            want.extend_from_slice(oid);
            assert_eq!(&buf[..n], want.as_slice());
            let loaded = $curve::SecretKey::from_sec1_der(&buf[..n]).unwrap();
            assert_eq!(&loaded.to_bytes()[..], &ours.to_bytes()[..]);
            assert_eq!(loaded.public_key(), ours.public_key());
            let back = ::$rc::r1::SecretKey::from_sec1_der(&buf[..n]).unwrap();
            assert_eq!(back.to_bytes().as_slice(), ours.to_bytes().as_slice());
            assert_eq!(
                ours.to_sec1_der_without_public_key(&mut buf[..n - 1]),
                Err(browntls_crypto::Error::InvalidLength)
            );
            // Tampering with the embedded public key is detected.
            let mut bad = sec1.to_vec();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!($curve::SecretKey::from_sec1_der(&bad).is_err());
            // A different but valid public key is detected too.
            let other = $curve::SecretKey::generate(&OsRng).unwrap();
            let mut mixed = sec1.to_vec();
            let pk_len = 1 + 2 * $fl;
            let at = mixed.len() - pk_len;
            mixed[at..].copy_from_slice(&other.public_key().to_uncompressed());
            assert_eq!(
                $curve::SecretKey::from_sec1_der(&mixed).unwrap_err(),
                browntls_crypto::Error::InvalidKey
            );
            // Signatures: DER <-> fixed round trip.
            let sig = $curve::SigningKey::new(ours.clone())
                .sign(HashAlgorithm::$hash, b"x", &OsRng)
                .unwrap();
            let from_fixed = $curve::Signature::from_fixed(sig.fixed()).unwrap();
            assert_eq!(from_fixed.as_der(), sig.as_der());
            assert_eq!($curve::Signature::from_der(sig.as_der()).unwrap(), sig);
            assert!(sig.as_der().len() <= $curve::SIGNATURE_DER_MAX_LEN);
        }

        #[test]
        fn $edge_test() {
            let n = unhex($order);
            let p = unhex($p);
            // Zero, n and wrong lengths are not valid scalars; n - 1 is.
            assert!($curve::SecretKey::from_bytes(&[0u8; $fl]).is_err());
            assert!($curve::SecretKey::from_bytes(&[1u8; $fl - 1]).is_err());
            assert!($curve::SecretKey::from_bytes(&[1u8; $fl + 1]).is_err());
            assert!($curve::SecretKey::from_bytes(&n).is_err());
            assert!($curve::SecretKey::from_bytes(&[0xffu8; $fl]).is_err());
            let n_minus_1 = be_sub(&n, &shifted(1, 0, $fl).unwrap());
            let sk = $curve::SecretKey::from_bytes(&n_minus_1).unwrap();
            // (n - 1) G = -G: x of G, y = p - y(G).
            let pk = sk.public_key().to_uncompressed();
            assert_eq!(hex::encode(&pk[1..1 + $fl]), $gx);
            assert_eq!(pk[1 + $fl..], be_sub(&p, &unhex($gy))[..]);
            // Public key validation: identity, empty, off-curve, x >= p,
            // hybrid, truncated, compressed x without a square root.
            assert!($curve::PublicKey::from_sec1_bytes(&[0]).is_err());
            assert!($curve::PublicKey::from_sec1_bytes(&[]).is_err());
            let mut off = pk;
            off[2 * $fl] ^= 1;
            assert_eq!(
                $curve::PublicKey::from_sec1_bytes(&off).unwrap_err(),
                browntls_crypto::Error::InvalidKey
            );
            let mut big = pk;
            big[1..1 + $fl].copy_from_slice(&p);
            assert!($curve::PublicKey::from_sec1_bytes(&big).is_err());
            let mut big_y = pk;
            big_y[1 + $fl..].copy_from_slice(&p);
            assert!($curve::PublicKey::from_sec1_bytes(&big_y).is_err());
            let mut hybrid = pk;
            hybrid[0] = 0x06 | (pk[pk.len() - 1] & 1);
            assert!($curve::PublicKey::from_sec1_bytes(&hybrid).is_err());
            assert!($curve::PublicKey::from_sec1_bytes(&pk[..pk.len() - 1]).is_err());
            let mut no_root = 0;
            for x in 1u8..=40 {
                let mut c = vec![0x02u8; 1 + $fl];
                c[1..].fill(0);
                c[$fl] = x;
                if $curve::PublicKey::from_sec1_bytes(&c).is_err() {
                    no_root += 1;
                }
            }
            assert!(no_root > 0, "every small x had a square root");
            // Compressed points decode to the uncompressed key (both
            // parities).
            for d in 1u8..=8 {
                let k = $curve::SecretKey::from_bytes(&shifted(d, 0, $fl).unwrap()).unwrap();
                let u = k.public_key().to_uncompressed();
                let mut c = vec![0x02 | (u[2 * $fl] & 1)];
                c.extend_from_slice(&u[1..1 + $fl]);
                assert_eq!(
                    $curve::PublicKey::from_sec1_bytes(&c).unwrap(),
                    k.public_key()
                );
                c[0] ^= 1;
                assert_ne!(
                    $curve::PublicKey::from_sec1_bytes(&c).unwrap(),
                    k.public_key()
                );
            }
            // A failing RNG surfaces as RandomFailure for generation and
            // hedged signing.
            assert_eq!(
                $curve::SecretKey::generate(&FixedRng::new(&[])).unwrap_err(),
                browntls_crypto::Error::RandomFailure
            );
            let signer = $curve::SigningKey::new(sk.clone());
            assert_eq!(signer.secret_key().to_bytes()[..], sk.to_bytes()[..]);
            assert_eq!(signer.verifying_key(), sk.public_key());
            assert_eq!(
                signer
                    .sign(HashAlgorithm::$hash, b"m", &FixedRng::new(&[1; 8]))
                    .unwrap_err(),
                browntls_crypto::Error::RandomFailure
            );
            // Deterministic signing is reproducible and message-dependent;
            // hedged signing with fixed randomness is reproducible and
            // differs from the deterministic signature.
            let a = signer
                .sign_deterministic(HashAlgorithm::$hash, b"m")
                .unwrap();
            let b = signer
                .sign_deterministic(HashAlgorithm::$hash, b"m")
                .unwrap();
            assert_eq!(a, b);
            let c = signer
                .sign_deterministic(HashAlgorithm::$hash, b"n")
                .unwrap();
            assert_ne!(a, c);
            let digest = DynHash::digest(HashAlgorithm::$hash, b"m");
            let pre = signer
                .sign_prehashed(HashAlgorithm::$hash, digest.as_ref(), None)
                .unwrap();
            assert_eq!(pre, a);
            let extra = [7u8; 32];
            let h1 = signer
                .sign(HashAlgorithm::$hash, b"m", &FixedRng::new(&extra))
                .unwrap();
            let h2 = signer
                .sign(HashAlgorithm::$hash, b"m", &FixedRng::new(&extra))
                .unwrap();
            assert_eq!(h1, h2);
            assert_ne!(h1, a);
            assert_ne!(
                signer.sign(HashAlgorithm::$hash, b"m", &OsRng).unwrap(),
                signer.sign(HashAlgorithm::$hash, b"m", &OsRng).unwrap()
            );
            assert_eq!(
                signer
                    .sign_prehashed(HashAlgorithm::$hash, &[0; 7], None)
                    .unwrap_err(),
                browntls_crypto::Error::InvalidLength
            );
            // Signature parsing and verification: r or s zero or >= n,
            // trailing byte, wrong length fixed form, empty DER.
            let pk = sk.public_key();
            let der = a.as_der();
            assert!($curve::Signature::from_der(&[der, &[0]].concat()).is_err());
            let fixed = a.fixed().to_vec();
            let mut cases = Vec::new();
            for (at, value) in [(0, vec![0u8; $fl]), ($fl, vec![0u8; $fl])] {
                let mut s = fixed.clone();
                s[at..at + $fl].copy_from_slice(&value);
                cases.push(s);
            }
            for at in [0, $fl] {
                let mut s = fixed.clone();
                s[at..at + $fl].copy_from_slice(&n);
                cases.push(s);
                let mut s = fixed.clone();
                s[at..at + $fl].fill(0xff);
                cases.push(s);
            }
            for bad in &cases {
                assert!($curve::Signature::from_fixed(bad).is_err());
                assert_eq!(
                    $curve::verify_fixed(&pk, HashAlgorithm::$hash, b"m", bad).unwrap_err(),
                    browntls_crypto::Error::InvalidSignature
                );
            }
            assert!($curve::Signature::from_fixed(&a.fixed()[1..]).is_err());
            assert!($curve::verify(&pk, HashAlgorithm::$hash, b"m", &[]).is_err());
            $curve::verify(&pk, HashAlgorithm::$hash, b"m", der).unwrap();
            assert!($curve::verify(&pk, HashAlgorithm::$hash, b"n", der).is_err());
            assert!($curve::verify(&pk, HashAlgorithm::Sha512, b"m", der).is_err());
            let other = $curve::SecretKey::generate(&OsRng).unwrap().public_key();
            assert!($curve::verify(&other, HashAlgorithm::$hash, b"m", der).is_err());
            // -s verifies too (ECDSA is malleable; no low-s rule here, as in
            // the NIST modules), and is a different signature.
            let neg_s = be_sub(&n, &a.fixed()[$fl..]);
            let mut malleated = a.fixed()[..$fl].to_vec();
            malleated.extend_from_slice(&neg_s);
            $curve::verify_fixed(&pk, HashAlgorithm::$hash, b"m", &malleated).unwrap();
            // Short output buffers.
            let mut tiny = [0u8; 8];
            assert_eq!(
                sk.to_sec1_der(&mut tiny),
                Err(browntls_crypto::Error::InvalidLength)
            );
            assert_eq!(
                pk.to_spki_der(&mut tiny),
                Err(browntls_crypto::Error::InvalidLength)
            );
            // A key generated from a fixed RNG is deterministic.
            let seed = vec![0x42u8; $fl];
            let k1 = $curve::SecretKey::generate(&FixedRng::new(&seed)).unwrap();
            let k2 = $curve::SecretKey::generate(&FixedRng::new(&seed)).unwrap();
            assert_eq!(&k1.to_bytes()[..], &seed[..]);
            assert_eq!(&k1.to_bytes()[..], &k2.to_bytes()[..]);
            let k3 = $curve::SigningKey::generate(&OsRng).unwrap();
            let s = k3.sign(HashAlgorithm::$hash, b"m", &OsRng).unwrap();
            $curve::verify(&k3.verifying_key(), HashAlgorithm::$hash, b"m", s.as_der()).unwrap();
        }
    };
}

curve_tests!(
    bp256,
    bp256,
    BrainpoolP256r1,
    32,
    Sha256,
    BP256_ECDH,
    oid = "1.3.36.3.3.2.8.1.1.7",
    p = "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
    n = "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
    gx = "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
    gy = "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
    known = bp256_known_answers,
    differential = bp256_matches_rustcrypto,
    comb = bp256_comb_entries_match_rustcrypto,
    encodings = bp256_encodings_interoperate,
    edge = bp256_edge_cases
);
curve_tests!(
    bp384,
    bp384,
    BrainpoolP384r1,
    48,
    Sha384,
    BP384_ECDH,
    oid = "1.3.36.3.3.2.8.1.1.11",
    p = "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
    n = "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
    gx = "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
    gy = "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
    known = bp384_known_answers,
    differential = bp384_matches_rustcrypto,
    comb = bp384_comb_entries_match_rustcrypto,
    encodings = bp384_encodings_interoperate,
    edge = bp384_edge_cases
);

/// Keys of one curve do not load on another, Brainpool or NIST, and a NIST
/// `ECPrivateKey` without the public key does not load on a Brainpool curve.
#[test]
fn curve_mismatch_is_rejected() {
    use ::bp256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use browntls_crypto::nist::{p256, p384};
    let k = bp256::SecretKey::generate(&OsRng).unwrap();
    let theirs = ::bp256::r1::SecretKey::from_slice(&k.to_bytes()[..]).unwrap();
    let pkcs8 = theirs.to_pkcs8_der().unwrap();
    assert!(bp384::SecretKey::from_pkcs8_der(pkcs8.as_bytes()).is_err());
    assert!(p256::SecretKey::from_pkcs8_der(pkcs8.as_bytes()).is_err());
    let sec1 = theirs.to_sec1_der().unwrap();
    assert!(p256::SecretKey::from_sec1_der(&sec1).is_err());
    assert!(bp384::SecretKey::from_sec1_der(&sec1).is_err());
    let spki = theirs.public_key().to_public_key_der().unwrap();
    assert!(p256::PublicKey::from_spki_der(spki.as_bytes()).is_err());
    assert!(bp384::PublicKey::from_spki_der(spki.as_bytes()).is_err());
    // The same 32-byte scalar on P-256: its encodings name P-256.
    let nist = p256::SecretKey::from_bytes(&k.to_bytes()[..]).unwrap();
    let mut buf = [0u8; p256::SEC1_PRIVATE_MAX_LEN];
    let n = nist.to_sec1_der_without_public_key(&mut buf).unwrap();
    assert_eq!(
        bp256::SecretKey::from_sec1_der(&buf[..n]).unwrap_err(),
        browntls_crypto::Error::InvalidKey
    );
    let mut buf = [0u8; p256::SPKI_MAX_LEN];
    let n = nist.public_key().to_spki_der(&mut buf).unwrap();
    assert!(bp256::PublicKey::from_spki_der(&buf[..n]).is_err());
    // A point of one curve is (almost surely) not on the other.
    let q = p256::SecretKey::generate(&OsRng).unwrap().public_key();
    assert!(bp256::PublicKey::from_sec1_bytes(&q.to_uncompressed()).is_err());
    let q = bp384::SecretKey::generate(&OsRng).unwrap().public_key();
    assert!(p384::PublicKey::from_sec1_bytes(&q.to_uncompressed()).is_err());
}

/// Rough operation rates on the host (release build recommended):
/// `cargo test --release -p browntls-crypto --test brainpool -- --ignored
/// --nocapture throughput`
#[test]
#[ignore = "throughput measurement"]
fn throughput() {
    macro_rules! bench {
        ($curve:ident, $hash:ident, $iters:literal) => {{
            let a = $curve::SecretKey::generate(&OsRng).unwrap();
            let b = $curve::SecretKey::generate(&OsRng).unwrap();
            let pk_b = b.public_key();
            let signer = $curve::SigningKey::new(a.clone());
            let msg = [0x5au8; 64];
            let sig = signer.sign(HashAlgorithm::$hash, &msg, &OsRng).unwrap();
            let rate = |f: &mut dyn FnMut()| {
                let t = std::time::Instant::now();
                for _ in 0..$iters {
                    f();
                }
                f64::from($iters) / t.elapsed().as_secs_f64()
            };
            let ecdh = rate(&mut || {
                std::hint::black_box(a.diffie_hellman(&pk_b).unwrap());
            });
            let keygen = rate(&mut || {
                std::hint::black_box($curve::SecretKey::generate(&OsRng).unwrap());
            });
            let sign = rate(&mut || {
                std::hint::black_box(signer.sign(HashAlgorithm::$hash, &msg, &OsRng).unwrap());
            });
            let verify = rate(&mut || {
                $curve::verify(&a.public_key(), HashAlgorithm::$hash, &msg, sig.as_der()).unwrap();
            });
            println!(
                "{:>5}: ecdh {ecdh:8.0}/s  keygen {keygen:8.0}/s  sign {sign:8.0}/s  \
                 verify {verify:8.0}/s",
                stringify!($curve)
            );
        }};
    }
    let mut probe = [0u8; 1];
    OsRng.fill(&mut probe).unwrap();
    bench!(bp256, Sha256, 2000);
    bench!(bp384, Sha384, 500);
}
