//! Timing (`cargo test --release -p browntls-crypto --test composite_mldsa
//! -- --ignored --nocapture`).

use std::hint::black_box;
use std::time::{Duration, Instant};

use browntls_crypto::composite_mldsa::{Algorithm, SigningKey, Traditional, VerifyingKey};
use browntls_crypto::rand::OsRng;

use crate::vectors;

/// Milliseconds per call of `f`, over at least three calls and `budget`.
fn per_op(budget: Duration, mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut n = 0u32;
    while n < 3 || start.elapsed() < budget {
        f();
        n += 1;
    }
    start.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
}

#[test]
#[ignore = "timing measurement"]
fn composite_mldsa_timing() {
    let budget = Duration::from_millis(500);
    let v = vectors();
    for alg in Algorithm::ALL {
        let case = v.case(alg);
        let rsa = matches!(
            alg.traditional(),
            Traditional::RsaPss { .. } | Traditional::RsaPkcs1v15 { .. }
        );
        // RSA key generation is slow and highly variable; it is measured
        // over a longer budget.
        let keygen_budget = if rsa { budget * 8 } else { budget };
        let keygen = per_op(keygen_budget, || {
            black_box(SigningKey::generate(alg, &OsRng).unwrap());
        });
        let load = per_op(budget, || {
            black_box(SigningKey::from_bytes(alg, black_box(&case.sk)).unwrap());
        });
        let sk = SigningKey::from_bytes(alg, &case.sk).unwrap();
        let mut sig = Vec::new();
        let sign = per_op(budget, || {
            sig = sk.sign(black_box(&v.m), b"", &OsRng).unwrap();
        });
        let vk_load = per_op(budget, || {
            black_box(VerifyingKey::from_bytes(alg, black_box(&case.pk)).unwrap());
        });
        let vk = sk.verifying_key();
        let verify = per_op(budget, || {
            vk.verify(&v.m, b"", black_box(&sig)).unwrap();
        });
        println!(
            "{:<40} keygen {keygen:>8.3} ms  load {load:>7.3} ms  \
             sign {sign:>7.3} ms  pk-load {vk_load:>7.3} ms  \
             verify {verify:>7.3} ms",
            alg.name()
        );
    }
}
