use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::Digest;

use super::{Class, NFC, NFKC_3_2, expected, freeform, sasl};

const FIXTURE: &str = include_str!("../../tests/fixtures/unicode/normalization.txt");

/// The digest of the generator's `digest`: each input's UTF-8, then 0xff
/// for an error, or the result's length (u32, big-endian) and UTF-8.
pub(crate) fn digest<E>(mut prepare: impl FnMut(&str) -> Result<String, E>) -> String {
    let mut hash = sha2::Sha256::new();
    let mut buf = [0u8; 4];
    for c in (0..=0x10_ffff).filter_map(char::from_u32) {
        let source = c.encode_utf8(&mut buf);
        hash.update(source.as_bytes());
        match prepare(source) {
            Ok(result) => {
                let len = u32::try_from(result.len()).unwrap();
                hash.update(len.to_be_bytes());
                hash.update(result.as_bytes());
            }
            Err(_) => hash.update([0xff]),
        }
    }
    hex::encode(hash.finalize())
}

fn decode(column: &str) -> String {
    column
        .split_whitespace()
        .map(|cp| char::from_u32(u32::from_str_radix(cp, 16).unwrap()).unwrap())
        .collect()
}

/// Parts 0 and 2 to 5 of NormalizationTest.txt: form C of the current
/// version, and form KC of Unicode 3.2 as Python's `ucd_3_2_0` gives it.
#[test]
fn normalization_sequences() {
    let (mut count, mut count32) = (0, 0);
    for line in FIXTURE.lines().filter(|l| !l.starts_with('#')) {
        let columns: Vec<&str> = line.split(';').collect();
        let [source, nfc, nfkc32] = columns.as_slice() else {
            panic!("bad line {line}");
        };
        let (source, nfc) = (decode(source), decode(nfc));
        assert_eq!(NFC.normalize(&source), nfc, "{line}");
        // Normalising twice changes nothing.
        assert_eq!(NFC.normalize(&nfc), nfc, "{line}");
        count += 1;
        // Only for sources assigned in Unicode 3.2.
        if *nfkc32 != "-" {
            let nfkc32 = decode(nfkc32);
            assert_eq!(NFKC_3_2.normalize(&source), nfkc32, "{line}");
            assert_eq!(NFKC_3_2.normalize(&nfkc32), nfkc32, "{line}");
            count32 += 1;
        }
    }
    assert!(count > 2500 && count32 > 1000, "{count} {count32}");
}

/// Every scalar value alone: form C against Part 1 of NormalizationTest.txt
/// and form KC against `ucd_3_2_0`, through the generator's digests.
#[test]
fn normalization_of_every_scalar_value() {
    assert_eq!(digest(|s| Ok::<_, ()>(NFC.normalize(s))), expected::NFC_ALL);
    assert_eq!(
        digest(|s| Ok::<_, ()>(NFKC_3_2.normalize(s))),
        expected::NFKC32_ALL
    );
}

#[test]
fn hangul() {
    // U+D4DB = U+1111 U+1171 U+11B6 (UAX #15 §3.12 example).
    assert_eq!(NFC.normalize("\u{1111}\u{1171}\u{11b6}"), "\u{d4db}");
    assert_eq!(NFC.normalize("\u{d4db}"), "\u{d4db}");
    // An LV syllable takes a trailing jamo; an LVT one does not.
    assert_eq!(NFC.normalize("\u{ac00}\u{11a8}"), "\u{ac01}");
    assert_eq!(NFC.normalize("\u{ac01}\u{11a8}"), "\u{ac01}\u{11a8}");
    // U+11A7 is not a trailing consonant.
    assert_eq!(NFC.normalize("\u{ac00}\u{11a7}"), "\u{ac00}\u{11a7}");
}

#[test]
fn ordering_many_short_and_one_long_run() {
    let short = "q\u{0315}\u{0300}".repeat(128);
    assert_eq!(NFC.normalize(&short), "q\u{0300}\u{0315}".repeat(128));

    let long = format!("q{}", "\u{0315}\u{0300}".repeat(40));
    let ordered = format!("q{}{}", "\u{0300}".repeat(40), "\u{0315}".repeat(40));
    assert_eq!(NFC.normalize(&long), ordered);
}

#[test]
fn tables() {
    assert!(sasl::mapped_to_space('\u{00a0}'));
    assert!(!sasl::mapped_to_space(' '));
    assert!(sasl::mapped_to_nothing('\u{00ad}'));
    assert!(sasl::prohibited('\u{0007}'));
    assert!(sasl::prohibited('\u{e000}'));
    assert!(!sasl::prohibited('a'));
    // U+0221 was assigned in Unicode 4.0.
    assert!(sasl::unassigned('\u{0221}'));
    assert!(!sasl::unassigned('a'));
    assert!(sasl::rand_al_cat('\u{05d0}'));
    assert!(sasl::rand_al_cat('\u{0627}'));
    assert!(sasl::l_cat('a'));
    assert!(!sasl::l_cat('1'));

    assert_eq!(freeform::class('a'), None);
    assert_eq!(freeform::class(' '), None);
    assert_eq!(freeform::class('\u{0007}'), Some(Class::Disallowed));
    assert_eq!(freeform::class('\u{e000}'), Some(Class::Disallowed));
    assert_eq!(freeform::class('\u{1100}'), Some(Class::Disallowed));
    assert_eq!(freeform::class('\u{200d}'), Some(Class::ContextJ));
    assert_eq!(freeform::class('\u{00b7}'), Some(Class::ContextO));
    assert_eq!(freeform::class('\u{0378}'), Some(Class::Unassigned));
    assert_eq!(freeform::class('\u{fdd0}'), Some(Class::Disallowed));
    assert!(freeform::non_ascii_space('\u{3000}'));
    assert!(!freeform::non_ascii_space(' '));
    assert!(!freeform::non_ascii_space('\u{200b}'));
}
