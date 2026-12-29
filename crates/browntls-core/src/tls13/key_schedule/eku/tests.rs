//! Synthetic vectors calculated separately with Python's hashlib, hmac and
//! struct. Each HKDF expansion here takes one block. The info bytes are the
//! big-endian output length, then the length-prefixed "tls13 " label and
//! context. The synthetic wire type is an input to this test alone.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::common_state::{CommonState, Side};
use crate::quic::{Quic, Version};
use crate::tls13::key_schedule::{KeySchedulePreHandshake, Protocol};

const RANDOM: [u8; 32] = [0xcc; 32];

fn traffic(
    suite: &'static Tls13CipherSuite,
    negotiated: bool,
    log: &dyn KeyLog,
) -> KeyScheduleTraffic {
    let mut common = CommonState::new(Side::Client);
    let mut quic = Quic::new(Version::V1, Vec::new());
    quic.eku_negotiated = negotiated;
    common.quic = Some(alloc::boxed::Box::new(quic));
    let hash = suite.common.hash_provider;
    KeySchedulePreHandshake::new(suite, Protocol::Tls13)
        .into_handshake_with_shared_secret(&SharedSecret::from(vec![0x11; 32]))
        .derive_client_handshake_secrets(
            false,
            hash.hash(b"hello").as_ref(),
            log,
            &RANDOM,
            &mut common,
        )
        .into_traffic_with_client_finished_pending(
            hash.hash(b"hello server finished").as_ref(),
            log,
            &RANDOM,
            &mut common,
        )
        .into_traffic(&mut common)
}

fn message(subtype: u8, share: u8) -> Vec<u8> {
    let mut encoded = vec![0xfd, 0, 0, 37, subtype, 0, 29, 0, 32];
    encoded.extend_from_slice(&[share; 32]);
    encoded
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn exported(exporter: &EkuExporter) -> String {
    let mut output = [0; 24];
    assert_eq!(
        exporter.export_keying_material(&mut output, b"test", Some(b"context")),
        Ok(())
    );
    hex(&output)
}

struct Vector {
    legacy: &'static str,
    initial: &'static str,
    initial_salt: &'static str,
    updates: [Update; 2],
}

struct Update {
    digest: &'static str,
    salt: &'static str,
    client: &'static str,
    server: &'static str,
    exporter: &'static str,
    output: &'static str,
}

#[allow(clippy::panic)]
fn check(suite: &'static Tls13CipherSuite, expected: &Vector) {
    let final_hash = suite
        .common
        .hash_provider
        .hash(b"hello server finished client finished");
    let log = crate::NoKeyLog;
    assert!(
        traffic(suite, false, &log)
            .into_eku(final_hash.as_ref())
            .is_err()
    );
    assert!(traffic(suite, true, &log).into_eku(&[]).is_err());
    let Ok((mut schedule, legacy, initial)) =
        traffic(suite, true, &log).into_eku(final_hash.as_ref())
    else {
        panic!("negotiated schedule missing");
    };
    assert_eq!(hex(schedule.salt.as_ref()), expected.initial_salt);
    assert_eq!(exported(&legacy), expected.legacy);
    assert_eq!(exported(&initial), expected.initial);
    assert_ne!(expected.initial, expected.legacy);

    for (n, update) in [1u8, 2].into_iter().zip(&expected.updates) {
        let (client, server, exporter) = schedule.advance(
            &SharedSecret::from(vec![0x11 + n; 32]),
            &message(0, 0x20 + n),
            &message(1, 0x30 + n),
            u64::from(n),
            &log,
        );
        assert_eq!(hex(schedule.transcript.as_ref()), update.digest);
        assert_eq!(hex(schedule.salt.as_ref()), update.salt);
        assert_eq!(hex(client.as_ref()), update.client);
        assert_eq!(hex(server.as_ref()), update.server);
        assert_eq!(hex(exporter.secret.as_ref()), update.exporter);
        assert_eq!(exported(&exporter), update.output);
        assert_eq!(exported(&legacy), expected.legacy);
    }
}

#[cfg(feature = "native")]
#[test]
fn native_two_generations() {
    use crate::crypto::native::cipher_suite::*;
    check(TLS13_AES_128_GCM_SHA256.tls13().unwrap(), &SHA256);
    check(TLS13_AES_256_GCM_SHA384.tls13().unwrap(), &SHA384);
}

#[cfg(feature = "rustcrypto")]
#[test]
fn rustcrypto_two_generations() {
    use crate::crypto::rustcrypto::cipher_suite::*;
    check(TLS13_AES_128_GCM_SHA256.tls13().unwrap(), &SHA256);
    check(TLS13_AES_256_GCM_SHA384.tls13().unwrap(), &SHA384);
}

#[cfg(feature = "native")]
#[test]
fn logging_requires_a_handshake_callback_and_per_label_consent() {
    use crate::crypto::native::cipher_suite::TLS13_AES_128_GCM_SHA256;

    #[derive(Debug)]
    struct Sink {
        allow: &'static str,
        labels: std::sync::Mutex<Vec<String>>,
    }
    impl KeyLog for Sink {
        fn will_log(&self, label: &str) -> bool {
            label == self.allow || matches!(label, "SERVER_TRAFFIC_SECRET_1" | "EXPORTER_SECRET_1")
        }

        fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
            assert_eq!(random, RANDOM);
            assert_eq!(secret.len(), 32);
            match label {
                "SERVER_TRAFFIC_SECRET_1" => assert_eq!(hex(secret), SHA256.updates[0].server),
                "EXPORTER_SECRET_1" => assert_eq!(hex(secret), SHA256.updates[0].exporter),
                _ => assert_eq!(label, self.allow),
            }
            self.labels.lock().unwrap().push(label.into());
        }
    }

    let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
    let digest = suite
        .common
        .hash_provider
        .hash(b"hello server finished client finished");
    for allow in [
        "",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ] {
        let log = Sink {
            allow,
            labels: std::sync::Mutex::new(Vec::new()),
        };
        let (mut schedule, _, _) = traffic(suite, true, &log)
            .into_eku(digest.as_ref())
            .unwrap();
        schedule.advance(
            &SharedSecret::from(vec![0x12; 32]),
            &message(0, 0x21),
            &message(1, 0x31),
            1,
            &log,
        );
        let labels = log.labels.into_inner().unwrap();
        if allow.is_empty() || !cfg!(feature = "key-log") {
            assert!(labels.is_empty());
        } else {
            assert_eq!(
                labels,
                [allow, "SERVER_TRAFFIC_SECRET_1", "EXPORTER_SECRET_1"]
            );
        }
    }
}

const SHA256: Vector = Vector {
    legacy: "a877c91d41fc1438c7835a4a26d40d5a24a51a8542a47417",
    initial: "6be428c4f07ad7af34a81897202ff9a1dbf7ffee534ac6f3",
    initial_salt: "6636d259cf3d96410fd4de4e9a0a1a3ef1cf5fd144c4ded68562aa2ab5cfe8b9",
    updates: [
        Update {
            digest: "193c5588abd7d25fa22027bbbd887e9b1f2a1a9970ad26f126b694b8637649f7",
            salt: "7f81cc7928ddb0a94cd0802c9782f0faf96e9c088e1cda642d1378154add0752",
            client: "a17a6396068af3d21b2b21f2ff0793005ca3d8b7c5606d47527aa86895810bce",
            server: "5ef1275a376d2eeb89ed9f7fb881d743d936e72ef5796ba418ac87c4dd27128b",
            exporter: "20de87173f11fe0ef42251802d714d64ad8a52fd3145de8e7d5db294ea5488b6",
            output: "8129d30757ec90f94d73ca24e38d1f7c97f338e94487bcc3",
        },
        Update {
            digest: "2d109a1fb6b765ca59e3a1990b0b6a138d0c574506a0a98ee340672ef14fbd9d",
            salt: "d55349ce6fcfd9237792083dc26d4809194c613d3a2adb33b99f73fe3914bb18",
            client: "c489d994aad912053bf26d85ee1f35b4f887271cc38796f0951ef8a868538d6f",
            server: "8b681771d950233d6c103183e65d0f2c3de60703ba2f9d8d52f3c2620b4eb499",
            exporter: "eaa9d477006ca9a30b710ed86e63dd753584620a33c20717d04d7babea54e036",
            output: "db6ee5c88da8f6fa0b19bda9b0b3df92c662aed9ccbb56ba",
        },
    ],
};

const SHA384: Vector = Vector {
    legacy: "393fc1a996a381611cdbd5542e1e0ed98f933a4794c152b6",
    initial: "e9e8be1e81cb4b523c6728e8f2f8ece82e65a27f3ec1af6a",
    initial_salt: "b28e7861f7cd9e991a65f085ef727191ee3fe59bf806ad53961888b28bdfb454a8b27f19b1e66076ddacccbc5d9310d2",
    updates: [
        Update {
            digest: "a1b8571f77700d2b3ddffa034cb7e22d42150203a8938bf73906ab2ec9468609423ec45922cb4758b9157edae6b11a51",
            salt: "e1afecf742d76197a831cceda4cb1b97fa12022a512458e6fa3bf99cbd803b5f8534f6f7a27c2146528b2e27282b208d",
            client: "5de32b70c62ef9314b997bd3dedc4a633bd574d14c9a649779dec8277e1dc7c2f4c023c183b2301e02e908f7870181a3",
            server: "bad87edbbb55976b102b00efd4b5c57a41a9070dc224a9d4b29532369b6da2ebfbe6a1ba8711cecd18f7a1a8d1548b00",
            exporter: "27f1313bcf9a97ca9b96a5cb7848ab832838edb73c257e1b20380cf30d9768e04f94919ab5a845cf42b43dabafe85ca5",
            output: "84214f7b2d1845f89be395dc21ebc72e1302f352d24109c0",
        },
        Update {
            digest: "ee54aea7ce16430eaa45fb47b8589a9de4da58a3db09249fe4a9e627301638a6323e4f6cb93e4f09e5c3d915e23c19a4",
            salt: "d3c4ee36b34ca8ef0bd92708afc88476d7b7174981a110794c71111a35e133303ea32cf9fe608b1a25458ceafad25ab4",
            client: "1d54499c4b0c3eeff2ac9460869892eb575fadc3404d9e426c1df48082a0200483fbcec72fe6231cc7cdc4f31dc1a026",
            server: "2c8c664badc81de128f60a8f81dd72f66433a79b6dca7c984b21613bba66b5e8d6b3a59b443d865fbcaddcb4ea22f04a",
            exporter: "39461c5be6a5a6b4719e886d89adb9833d7bbba3e51e30c031b0cfa4ec84189ff8997ad95a2516d3d959d6e1ca5c14af",
            output: "6b008ca1e02998bf5eb523ff8627c3e023f2416a4d08bac1",
        },
    ],
};
