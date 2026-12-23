//! Starting inputs for each target, generated rather than committed: they
//! contain certificates and handshake flights made at run time.
//!
//! `cargo test` runs every harness over its seeds on the stable toolchain;
//! `cargo run --example seed_corpus` writes them to `corpus/<target>/` for
//! `cargo fuzz`.

use std::sync::Arc;

use browntls_core::compress::{CertCompressor, CompressionLevel};
use browntls_core::pki_types::ServerName;
use browntls_core::{ClientConfig, ClientConnection, RootCertStore};

use crate::connection::Identity;

/// A target name, its harness and its seeds.
pub type Target = (&'static str, fn(&[u8]), fn() -> Vec<Vec<u8>>);

/// Every fuzz target.
pub const TARGETS: &[Target] = &[
    (
        "handshake_message",
        crate::handshake_message,
        handshake_message,
    ),
    ("deframer", crate::deframer, deframer),
    ("client", crate::client, connection),
    ("server", crate::server, connection),
    ("pki_cert", crate::pki_cert, pki_cert),
    ("pki_pem", crate::pki_pem, pki_pem),
    ("pki_crl", crate::pki_crl, pki_crl),
    ("cert_decompress", crate::cert_decompress, cert_decompress),
    (
        "crypto_hash",
        crate::crypto_hash::run,
        crate::crypto_hash::seeds,
    ),
    (
        "crypto_cipher",
        crate::crypto_cipher::run,
        crate::crypto_cipher::seeds,
    ),
    (
        "crypto_ecc",
        crate::crypto_ecc::run,
        crate::crypto_ecc::seeds,
    ),
    (
        "crypto_rsa",
        crate::crypto_rsa::run,
        crate::crypto_rsa::seeds,
    ),
    (
        "crypto_kem",
        crate::crypto_kem::run,
        crate::crypto_kem::seeds,
    ),
    (
        "crypto_srp",
        crate::crypto_srp::run,
        crate::crypto_srp::seeds,
    ),
    (
        "crypto_pwd",
        crate::crypto_pwd::run,
        crate::crypto_pwd::seeds,
    ),
    (
        "crypto_mldsa",
        crate::crypto_mldsa::run,
        crate::crypto_mldsa::seeds,
    ),
    (
        "crypto_slhdsa",
        crate::crypto_slhdsa::run,
        crate::crypto_slhdsa::seeds,
    ),
    (
        "crypto_composite_mldsa",
        crate::crypto_composite_mldsa::run,
        crate::crypto_composite_mldsa::seeds,
    ),
    (
        "crypto_hpke",
        crate::crypto_hpke::run,
        crate::crypto_hpke::seeds,
    ),
    (
        "crypto_util",
        crate::crypto_util::run,
        crate::crypto_util::seeds,
    ),
    ("pki_api", crate::pki_api::run, crate::pki_api::seeds),
    (
        "pki_revocation",
        crate::pki_revocation::run,
        crate::pki_revocation::seeds,
    ),
    (
        "tls_config",
        crate::tls_config::run,
        crate::tls_config::seeds,
    ),
    ("tls_conn", crate::tls_conn::run, crate::tls_conn::seeds),
    (
        "tls_unbuffered",
        crate::tls_unbuffered::run,
        crate::tls_unbuffered::seeds,
    ),
    ("tls_ech", crate::tls_ech::run, crate::tls_ech::seeds),
    (
        "tls_kernel",
        crate::tls_kernel::run,
        crate::tls_kernel::seeds,
    ),
    ("tls_psk", crate::tls_psk::run, crate::tls_psk::seeds),
    ("tls_srp", crate::tls_srp::run, crate::tls_srp::seeds),
    ("tls_pwd", crate::tls_pwd::run, crate::tls_pwd::seeds),
    (
        "tls_binding",
        crate::tls_binding::run,
        crate::tls_binding::seeds,
    ),
    (
        "tls_heartbeat",
        crate::tls_heartbeat::run,
        crate::tls_heartbeat::seeds,
    ),
    (
        "tls_supplemental",
        crate::tls_supplemental::run,
        crate::tls_supplemental::seeds,
    ),
    ("tls_quic", crate::tls_quic::run, crate::tls_quic::seeds),
    ("tls_dtls", crate::tls_dtls::run, crate::tls_dtls::seeds),
    (
        "tls_dtls_tokio",
        crate::tls_dtls_tokio::run,
        crate::tls_dtls_tokio::seeds,
    ),
    (
        "tls_dtls_tokio_low_level",
        crate::tls_dtls_tokio_low_level::run,
        crate::tls_dtls_tokio_low_level::seeds,
    ),
    (
        "tls_dtls_udp",
        crate::tls_dtls_udp::run,
        crate::tls_dtls_udp::seeds,
    ),
    ("tls_auth", crate::tls_auth::run, crate::tls_auth::seeds),
    (
        "tls_openpgp",
        crate::tls_openpgp::run,
        crate::tls_openpgp::seeds,
    ),
    ("tls_codec", crate::tls_codec::run, crate::tls_codec::seeds),
    ("tls_tokio", crate::tls_tokio::run, crate::tls_tokio::seeds),
    (
        "tls_tokio_unbuffered",
        crate::tls_tokio_unbuffered::run,
        crate::tls_tokio_unbuffered::seeds,
    ),
    (
        "tls_tokio_pool",
        crate::tls_tokio_pool::run,
        crate::tls_tokio_pool::seeds,
    ),
];

fn identity() -> Identity {
    Identity::generate("localhost", rcgen::ExtendedKeyUsagePurpose::ServerAuth)
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The first flight of a real client: one ClientHello record.
fn client_hello_record() -> Vec<u8> {
    crate::init();
    // Both versions: the hello carries what TLS 1.2 servers read too.
    let config = ClientConfig::builder_with_protocol_versions(browntls_core::ALL_VERSIONS)
        .with_root_certificates(Arc::new(RootCertStore::empty()))
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
    let mut out = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut out).expect("write");
    }
    out
}

fn handshake_message() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // every message type, both versions, empty and one-byte bodies
    for selector in 0..20u8 {
        for tls13 in 0..2u8 {
            seeds.push(vec![2 | tls13, selector]);
            seeds.push(vec![2 | tls13, selector, 0]);
        }
    }
    // a real ClientHello, with its header and as a bare body
    let record = client_hello_record();
    let message = &record[5..];
    for tls13 in 0..2u8 {
        seeds.push([&[tls13][..], message].concat());
        seeds.push([&[2 | tls13, 1][..], &message[4..]].concat());
    }
    // RFC 7924 cached_info: a ClientHello offering two fingerprints, and a
    // TLS 1.2 ServerHello body acknowledging both types
    seeds.push([&[0u8][..], &cached_info_hello()[5..]].concat());
    let mut server_hello = vec![2u8, 2, 3, 3];
    server_hello.extend_from_slice(&[7; 32]);
    server_hello.extend_from_slice(&[0, 0xc0, 0x2b, 0, 0, 8, 0, 0x19, 0, 4, 0, 2, 1, 2]);
    seeds.push(server_hello);

    // a TLS 1.2 CertificateURL body (RFC 6066 §5): individual_certs, one
    // URL and its hash
    let mut url = vec![0u8];
    let entry = [&[0, 8][..], b"http://a", &[1], &[7; 20]].concat();
    url.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    url.extend_from_slice(&entry);
    seeds.push([&[2, 19][..], &url].concat());
    seeds
}

/// A ClientHello offering the fingerprints of a provisioned Certificate and
/// CertificateRequest (RFC 7924 `cached_info`).
fn cached_info_hello() -> Vec<u8> {
    use browntls_core::cached_info::{
        CachedInformationType, CachedObject, ClientCachedInfoMemoryCache, ClientCachedInfoStore,
    };

    crate::init();
    // `cached_info` is a TLS 1.2 extension: the hello must offer TLS 1.2.
    let mut config = ClientConfig::builder_with_protocol_versions(browntls_core::ALL_VERSIONS)
        .with_root_certificates(Arc::new(RootCertStore::empty()))
        .with_no_client_auth();
    let store = ClientCachedInfoMemoryCache::new(1, 1);
    let name = ServerName::try_from("localhost").expect("name");
    for (typ, message) in [
        (
            CachedInformationType::Cert,
            &[11u8, 0, 0, 7, 0, 0, 4, 0, 0, 1, 0xaa][..],
        ),
        (
            CachedInformationType::CertReq,
            &[13, 0, 0, 8, 1, 64, 0, 2, 8, 7, 0, 0],
        ),
    ] {
        let object = CachedObject::new(config.crypto_provider(), typ, message.to_vec())
            .expect("cached object");
        store.insert(name.clone(), Arc::new(object));
    }
    config.cached_info = Some(Arc::new(store));
    let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
    let mut out = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut out).expect("write");
    }
    out
}

fn deframer() -> Vec<Vec<u8>> {
    let record = client_hello_record();
    let mut seeds = vec![[&[0u8][..], &record].concat()];
    // the same message fragmented across two records
    let (head, tail) = record[5..].split_at(20);
    let mut split = vec![0u8];
    for part in [head, tail] {
        split.extend_from_slice(&[0x16, 3, 3]);
        split.extend_from_slice(&(part.len() as u16).to_be_bytes());
        split.extend_from_slice(part);
    }
    seeds.push(split);
    // single payloads: alert, change_cipher_spec, handshake, application data
    seeds.push(vec![1, 2, 40]);
    seeds.push(vec![1 | 1 << 2, 1]);
    seeds.push([&[1 | 2 << 2][..], &record[5..]].concat());
    seeds.push(vec![1 | 3 << 2, b'x']);
    seeds
}

/// The client and server targets share an input format.
fn connection() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // a protected KeyUpdate, a protected alert and an unprotected alert
    let mut framed = Vec::new();
    field(&mut framed, &[0x80, 0x18, 0, 0, 1, 0]);
    field(&mut framed, &[0x81, 1, 0]);
    field(&mut framed, &[0x01, 2, 40]);
    for mode in 0..8u8 {
        for flights in 0..4u8 {
            for cut in 0..3u8 {
                seeds.push(vec![mode | flights << 4, cut]);
                seeds.push([&[mode | 8 | flights << 4, cut][..], &framed].concat());
            }
        }
    }
    seeds.push([&[0u8, 0][..], &client_hello_record()].concat());
    seeds
}

fn pki_cert() -> Vec<Vec<u8>> {
    let identity = identity();
    let mut seeds = Vec::new();
    let ordinary = [0u8, 1, 2, 3, 4, 8, 16, 16 | 32, 16 | 64, 16 | 128]
        .map(|flags| (flags, b"localhost".as_slice()));
    let service_ids = [
        b"sip:localhost".as_slice(),
        b"sip:alice@localhost;transport=tcp",
        b"service://localhost/path",
        b"_xmpp-client.localhost",
        b"127.0.0.1",
        "bücher.example".as_bytes(),
    ]
    .map(|name| (0, name));
    for (flags, name) in ordinary.into_iter().chain(service_ids) {
        let mut seed = vec![flags];
        field(&mut seed, identity.chain[0].as_ref());
        field(&mut seed, identity.ca.as_ref());
        field(&mut seed, &[]);
        field(&mut seed, identity.ca.as_ref());
        field(&mut seed, &identity.crl);
        field(&mut seed, name);
        seed.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        seeds.push(seed);
    }
    // RFC 9881 Appendix C.3: a self-signed ML-DSA CA certificate as end
    // entity and trust anchor, with an ML-DSA CRL of the same issuer;
    // the Appendix C.2 public key as a raw public key.
    for (set, cert) in ML_DSA_CERTS.iter().enumerate() {
        for flags in [0u8, 2, 4, 4 | 16 | 32] {
            let mut seed = vec![flags];
            field(&mut seed, cert);
            field(&mut seed, &[]);
            field(&mut seed, &[]);
            field(&mut seed, cert);
            field(&mut seed, &ml_dsa_crl(set));
            field(&mut seed, b"localhost");
            seed.extend_from_slice(&[0x5a; 64]);
            seeds.push(seed);
        }
        let mut seed = vec![0];
        field(&mut seed, ML_DSA_SPKIS[set]);
        for _ in 0..4 {
            field(&mut seed, &[]);
        }
        field(&mut seed, b"localhost");
        seeds.push(seed);
    }
    // RFC 9909 Appendix C.3: a self-signed SLH-DSA-SHA2-128s CA
    // certificate as end entity and trust anchor; the Appendix C.1 public
    // key as a raw public key.
    for flags in [0u8, 2, 4] {
        let mut seed = vec![flags];
        field(&mut seed, SLH_DSA_CERT);
        field(&mut seed, &[]);
        field(&mut seed, &[]);
        field(&mut seed, SLH_DSA_CERT);
        field(&mut seed, &[]);
        field(&mut seed, b"localhost");
        seed.extend_from_slice(&[0x5a; 64]);
        seeds.push(seed);
    }
    let mut seed = vec![0];
    field(&mut seed, SLH_DSA_SPKI);
    for _ in 0..4 {
        field(&mut seed, &[]);
    }
    field(&mut seed, b"localhost");
    seeds.push(seed);
    seeds
}

/// The RFC 9909 Appendix C.3 certificate and C.1 public key
/// (`id-slh-dsa-sha2-128s`).
const SLH_DSA_CERT: &[u8] = include_bytes!(concat!(
    "../../crates/browntls-pki/tests/data/rfc9909/",
    "slh-dsa-sha2-128s-certificate.der"
));
const SLH_DSA_SPKI: &[u8] = include_bytes!(concat!(
    "../../crates/browntls-pki/tests/data/rfc9909/",
    "slh-dsa-sha2-128s-public-key.der"
));

macro_rules! rfc9881 {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../crates/browntls-pki/tests/data/rfc9881/",
            $file
        ))
    };
}

/// The RFC 9881 Appendix C.3 certificates (ML-DSA-44, -65, -87).
const ML_DSA_CERTS: [&[u8]; 3] = [
    rfc9881!("ml-dsa-44-certificate.der"),
    rfc9881!("ml-dsa-65-certificate.der"),
    rfc9881!("ml-dsa-87-certificate.der"),
];

/// The RFC 9881 Appendix C.2 public keys.
const ML_DSA_SPKIS: [&[u8]; 3] = [
    rfc9881!("ml-dsa-44-public-key.der"),
    rfc9881!("ml-dsa-65-public-key.der"),
    rfc9881!("ml-dsa-87-public-key.der"),
];

/// A DER TLV (contents shorter than 64 KiB).
fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(contents);
    out
}

/// A v2 CRL in the name of the Appendix C.3 issuer (`O=IETF, CN=LAMPS
/// WG`), with the `id-ml-dsa-*` signature algorithm of `set`, revoking
/// serial number 7b040506, and a signature of the right length that the
/// `pki_crl` stand-in algorithms accept (its last byte is even).
fn ml_dsa_crl(set: usize) -> Vec<u8> {
    let oid = [
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x03,
        0x11 + set as u8,
    ];
    let alg = der(0x30, &der(0x06, &oid));
    let rdn = |attr: u8, value: &[u8]| {
        der(
            0x31,
            &der(
                0x30,
                &[der(0x06, &[0x55, 0x04, attr]), der(0x13, value)].concat(),
            ),
        )
    };
    let issuer = der(0x30, &[rdn(0x0a, b"IETF"), rdn(0x03, b"LAMPS WG")].concat());
    let entry = der(
        0x30,
        &[der(0x02, &[0x7b, 4, 5, 6]), der(0x17, b"261001000000Z")].concat(),
    );
    let crl_number = der(
        0x30,
        &[der(0x06, &[0x55, 0x1d, 0x14]), der(0x04, &der(0x02, &[1]))].concat(),
    );
    let tbs = der(
        0x30,
        &[
            der(0x02, &[1]),
            alg.clone(),
            issuer,
            der(0x17, b"261101000000Z"),
            der(0x17, b"271101000000Z"),
            der(0x30, &entry),
            der(0xa0, &der(0x30, &crl_number)),
        ]
        .concat(),
    );
    let sig_len = [2420, 3309, 4627][set];
    let signature = der(0x03, &[&[0u8][..], &vec![0x5a; sig_len]].concat());
    der(0x30, &[tbs, alg, signature].concat())
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(3).enumerate() {
        if i != 0 && i % 16 == 0 {
            out.push('\n');
        }
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for j in 0..4 {
            if j <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * j)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn pki_pem() -> Vec<Vec<u8>> {
    let identity = identity();
    let section = |label: &str, der: &[u8]| {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64(der)
        )
    };
    let certificate = section("CERTIFICATE", identity.chain[0].as_ref());
    let crl = section("X509 CRL", &identity.crl);
    vec![
        certificate.clone().into_bytes(),
        format!("{certificate}text between sections\n{crl}").into_bytes(),
        section("UNKNOWN", b"abc").into_bytes(),
        section("PRIVATE KEY", &[0x30, 0x00]).into_bytes(),
    ]
}

fn pki_crl() -> Vec<Vec<u8>> {
    let identity = identity();
    let mut seeds: Vec<Vec<u8>> = [0u8, 1]
        .into_iter()
        .map(|flags| {
            let mut seed = vec![flags];
            field(&mut seed, &[0x7b, 4, 5, 6]);
            field(&mut seed, &[]);
            seed.extend_from_slice(&identity.crl);
            seed
        })
        .collect();
    // An ML-DSA CRL with its issuer's RFC 9881 key (and with another
    // set's key).
    for set in 0..3 {
        for (flags, key) in [(0u8, set), (1, set), (0, (set + 1) % 3)] {
            let mut seed = vec![flags];
            field(&mut seed, &[0x7b, 4, 5, 6]);
            field(&mut seed, ML_DSA_SPKIS[key]);
            seed.extend_from_slice(&ml_dsa_crl(set));
            seeds.push(seed);
        }
    }
    seeds
}

fn cert_decompress() -> Vec<Vec<u8>> {
    // a TLS 1.3 Certificate message body: empty context, the certificate
    // twice, so that every compressor shrinks it whatever random key the
    // certificate has (a compressor that cannot shrink its input fails)
    let identity = identity();
    let cert = identity.chain[0].as_ref();
    let mut message = vec![0u8];
    let entry_len = cert.len() + 5;
    message.extend_from_slice(&(2 * entry_len as u32).to_be_bytes()[1..]);
    for _ in 0..2 {
        message.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(cert);
        message.extend_from_slice(&[0, 0]);
    }

    let compressors: [&dyn CertCompressor; 3] = [
        &browntls_core::compress::ZLIB,
        &browntls_core::compress::BROTLI,
        &browntls_core::compress::ZSTD,
    ];
    let mut seeds = Vec::new();
    let encode = |limit, algorithm: u16, compressed: &[u8]| {
        let mut seed = vec![limit];
        seed.extend_from_slice(&algorithm.to_be_bytes());
        seed.extend_from_slice(&(message.len() as u32).to_be_bytes()[1..]);
        seed.extend_from_slice(&(compressed.len() as u32).to_be_bytes()[1..]);
        seed.extend_from_slice(compressed);
        seed
    };
    for compressor in compressors {
        let compressed = compressor
            .compress(message.clone(), CompressionLevel::Interactive)
            .expect("compressible");
        for limit in 0..4u8 {
            seeds.push(encode(
                limit,
                u16::from(compressor.algorithm()),
                &compressed,
            ));
        }
    }
    // Two dictionary-free data frames with a large advertised window, each
    // carrying half of the expanded Certificate body.
    let mut frames = Vec::new();
    for part in [&message[..message.len() / 2], &message[message.len() / 2..]] {
        frames.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0x68]);
        frames.extend_from_slice(&(((part.len() as u32) << 3) | 1).to_le_bytes()[..3]);
        frames.extend_from_slice(part);
    }
    seeds.push(encode(2, 3, &frames));
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift64*: deterministic, so failures reproduce.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    /// Every harness accepts its seeds, their truncations and a few
    /// mutations of each without panicking.
    #[test]
    fn harnesses_run_over_their_seeds() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for (name, harness, seeds) in TARGETS {
            let seeds = seeds();
            assert!(!seeds.is_empty(), "{name}");
            harness(&[]);
            for seed in &seeds {
                harness(seed);
                for _ in 0..8 {
                    let mut mutated = seed.clone();
                    if mutated.is_empty() {
                        continue;
                    }
                    let at = rng.next() as usize % mutated.len();
                    match rng.next() % 3 {
                        0 => mutated[at] ^= 1 << (rng.next() % 8),
                        1 => mutated.truncate(at),
                        _ => mutated.insert(at, rng.next() as u8),
                    }
                    harness(&mutated);
                }
            }
        }
    }

    /// The seeds reach what they are meant to reach: a genuine handshake
    /// completes inside the connection harnesses' configurations.
    #[test]
    fn genuine_peers_complete_a_handshake() {
        assert_eq!(crate::connection::self_test(), 8);
    }
}
