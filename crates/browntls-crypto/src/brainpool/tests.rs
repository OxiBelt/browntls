//! Internal tests of the Brainpool parameter sets: constants, inversions,
//! the general-`a` group law against an affine reference in `num-bigint`,
//! scalar multiplication, the Jacobian formulas, and the committed tables.

use num_bigint::BigUint;
use std::vec::Vec;

use super::params::{BrainpoolP256r1, BrainpoolP384r1};
use crate::nist::curve::{
    self, Affine, Curve, Fe, Projective, a_is_minus_3, fe_from_canonical, fe_to_canonical,
    is_on_curve, to_affine,
};
use crate::nist::{jacobian, mont, params, scalar_mul, table};

fn xorshift(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn to_big<const N: usize>(a: &[u64; N]) -> BigUint {
    let mut bytes = Vec::with_capacity(8 * N);
    for l in a {
        bytes.extend_from_slice(&l.to_le_bytes());
    }
    BigUint::from_bytes_le(&bytes)
}

fn from_big<const N: usize>(a: &BigUint) -> [u64; N] {
    let mut out = [0u64; N];
    for (i, d) in a.to_u64_digits().iter().enumerate() {
        out[i] = *d;
    }
    out
}

fn hex_big(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

/// A random scalar in `[0, n)`.
fn random_scalar<C: Curve<N>, const N: usize>(seed: &mut u64) -> [u64; N] {
    let k: [u64; N] = core::array::from_fn(|_| xorshift(seed));
    from_big::<N>(&(to_big(&k) % to_big(&C::ORDER)))
}

/// An affine point of the reference, `None` for the identity.
type RefPoint = Option<(BigUint, BigUint)>;

/// The textbook affine group law over `GF(p)` with `num-bigint`, for any
/// `a` (the reference the projective formulas are compared with).
struct Reference {
    p: BigUint,
    a: BigUint,
}

impl Reference {
    fn new<C: Curve<N>, const N: usize>() -> Self {
        Self {
            p: to_big(&C::P),
            a: to_big(&fe_to_canonical::<C, N>(&C::A)),
        }
    }

    fn inv(&self, v: &BigUint) -> BigUint {
        v.modpow(&(&self.p - 2u32), &self.p)
    }

    fn sub(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x + &self.p - y % &self.p) % &self.p
    }

    fn add(&self, p: &RefPoint, q: &RefPoint) -> RefPoint {
        let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
            return p.clone().or_else(|| q.clone());
        };
        let lambda = if x1 == x2 {
            if (y1 + y2) % &self.p == BigUint::ZERO {
                return None;
            }
            // (3 x^2 + a) / (2 y)
            (3u32 * x1 * x1 + &self.a) * self.inv(&(2u32 * y1)) % &self.p
        } else {
            self.sub(y2, y1) * self.inv(&self.sub(x2, x1)) % &self.p
        };
        let x3 = self.sub(&self.sub(&(&lambda * &lambda), x1), x2);
        let y3 = self.sub(&(&lambda * self.sub(x1, &x3)), y1);
        Some((x3, y3))
    }

    fn mul(&self, p: &RefPoint, k: &BigUint) -> RefPoint {
        let mut acc = None;
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if k.bit(i) {
                acc = self.add(&acc, p);
            }
        }
        acc
    }
}

fn affine_to_ref<C: Curve<N>, const N: usize>(a: Option<Affine<N>>) -> RefPoint {
    a.map(|a| {
        (
            to_big(&fe_to_canonical::<C, N>(&a.x)),
            to_big(&fe_to_canonical::<C, N>(&a.y)),
        )
    })
}

fn ref_to_affine<C: Curve<N>, const N: usize>(p: &RefPoint) -> Affine<N> {
    let (x, y) = p.as_ref().unwrap();
    Affine {
        x: fe_from_canonical::<C, N>(&from_big(x)),
        y: fe_from_canonical::<C, N>(&from_big(y)),
    }
}

/// A random non-zero field element in Montgomery form.
fn random_fe<C: Curve<N>, const N: usize>(seed: &mut u64) -> Fe<N> {
    loop {
        let v: [u64; N] = core::array::from_fn(|_| xorshift(seed));
        if mont::lt(&v, &C::P) != 0 && mont::is_zero(&v) == 0 {
            return v;
        }
    }
}

/// A projective representative `(x Z : y Z : Z)` with a random `Z`, or a
/// representative `(0 : Y : 0)` of the identity with a random `Y`.
fn rescale<C: Curve<N>, const N: usize>(p: &RefPoint, seed: &mut u64) -> Projective<N> {
    let z = random_fe::<C, N>(seed);
    match p {
        None => Projective {
            x: [0; N],
            y: z,
            z: [0; N],
        },
        Some(_) => {
            let a = ref_to_affine::<C, N>(p);
            Projective {
                x: C::mul(&a.x, &z),
                y: C::mul(&a.y, &z),
                z,
            }
        }
    }
}

fn proj_to_ref<C: Curve<N>, const N: usize>(p: &Projective<N>) -> RefPoint {
    affine_to_ref::<C, N>(to_affine::<C, N>(p))
}

/// The complete projective formulas (addition, mixed addition, doubling)
/// agree with the affine reference on random points, the identity, `P = Q`
/// and `P = -Q`, from random projective representatives, and satisfy
/// associativity; the scalar multiplications agree with the reference.
fn group_law<C: Curve<N>, const N: usize>(seed: u64) {
    assert!(!a_is_minus_3::<C, N>());
    let r = Reference::new::<C, N>();
    let mut seed = seed;
    let g: RefPoint = affine_to_ref::<C, N>(Some(C::G));
    let order = to_big(&C::ORDER);
    // The reference itself: n G is the identity, (n - 1) G = -G.
    assert_eq!(r.mul(&g, &order), None);
    let neg_g = r.mul(&g, &(&order - 1u32));
    let (gx, gy) = g.clone().unwrap();
    assert_eq!(neg_g, Some((gx, &r.p - gy)));
    let mut points: Vec<RefPoint> = Vec::new();
    for _ in 0..6 {
        let k = random_scalar::<C, N>(&mut seed);
        points.push(r.mul(&g, &to_big(&k)));
    }
    points.push(g.clone());
    points.push(neg_g);
    points.push(None);
    for p in &points {
        if p.is_some() {
            assert!(is_on_curve::<C, N>(&ref_to_affine::<C, N>(p)));
        }
        for q in &points {
            let want = r.add(p, q);
            let pp = rescale::<C, N>(p, &mut seed);
            let qq = rescale::<C, N>(q, &mut seed);
            assert_eq!(proj_to_ref::<C, N>(&curve::add::<C, N>(&pp, &qq)), want);
            if q.is_some() {
                let qa = ref_to_affine::<C, N>(q);
                let got = curve::add_mixed::<C, N>(&pp, &qa);
                assert_eq!(proj_to_ref::<C, N>(&got), want);
            }
        }
        let pp = rescale::<C, N>(p, &mut seed);
        let want = r.add(p, p);
        assert_eq!(proj_to_ref::<C, N>(&curve::double::<C, N>(&pp)), want);
        // P + (-P) is the identity.
        if let Some((x, y)) = p {
            let neg = Some((x.clone(), r.sub(&BigUint::ZERO, y)));
            let nn = rescale::<C, N>(&neg, &mut seed);
            assert_eq!(proj_to_ref::<C, N>(&curve::add::<C, N>(&pp, &nn)), None);
        }
    }
    // Associativity on projective values (no affine round trip between the
    // operations).
    for w in points.windows(3) {
        let [a, b, c] = [&w[0], &w[1], &w[2]].map(|p| rescale::<C, N>(p, &mut seed));
        let left = curve::add::<C, N>(&curve::add::<C, N>(&a, &b), &c);
        let right = curve::add::<C, N>(&a, &curve::add::<C, N>(&b, &c));
        assert_eq!(proj_to_ref::<C, N>(&left), proj_to_ref::<C, N>(&right));
        let sum = r.add(&r.add(&w[0], &w[1]), &w[2]);
        assert_eq!(proj_to_ref::<C, N>(&left), sum);
    }
    // Scalar multiplication against the reference.
    for _ in 0..4 {
        let k = random_scalar::<C, N>(&mut seed);
        let want = r.mul(&g, &to_big(&k));
        let fixed = scalar_mul::mul_base::<C, N>(&k);
        assert_eq!(proj_to_ref::<C, N>(&fixed), want);
        let var = scalar_mul::mul::<C, N>(&C::G, &k);
        assert_eq!(proj_to_ref::<C, N>(&var), want);
    }
}

#[test]
fn bp256_group_law_matches_reference() {
    group_law::<BrainpoolP256r1, 4>(0x0123_4567_89ab_cdef);
}

#[test]
fn bp384_group_law_matches_reference() {
    group_law::<BrainpoolP384r1, 6>(0xfedc_ba98_7654_3210);
}

/// The constants derived at compile time agree with the RFC 5639 values and
/// pass the generic checks shared with the NIST curves; `p = 3 mod 4` (the
/// square root of point decompression).
#[test]
fn parameters() {
    fn check<C: Curve<N>, const N: usize>(a: &str, b: &str) {
        params::tests::check::<C, N>();
        let p = to_big(&C::P);
        assert_eq!(&p % 4u32, BigUint::from(3u32));
        assert!(!a_is_minus_3::<C, N>());
        assert_eq!(to_big(&fe_to_canonical::<C, N>(&C::A)), hex_big(a));
        assert_eq!(to_big(&fe_to_canonical::<C, N>(&C::B)), hex_big(b));
        assert_eq!(
            to_big(&fe_to_canonical::<C, N>(&C::B3)),
            3u32 * hex_big(b) % &p
        );
    }
    check::<BrainpoolP256r1, 4>(
        "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
        "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
    );
    check::<BrainpoolP384r1, 6>(
        "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f\
         8aa5814a503ad4eb04a8c7dd22ce2826",
        "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d5\
         7cb4390295dbc9943ab78696fa504c11",
    );
    // The NIST curves keep the a = -3 formulas: their default `A` is -3.
    use crate::nist::params::{P256, P384, P521};
    const {
        assert!(
            a_is_minus_3::<P256, 4>() && a_is_minus_3::<P384, 6>() && a_is_minus_3::<P521, 9>()
        );
    };
    let a = to_big(&fe_to_canonical::<P256, 4>(&P256::A));
    assert_eq!(a + 3u32, to_big(&P256::P));
    let a = to_big(&fe_to_canonical::<P384, 6>(&P384::A));
    assert_eq!(a + 3u32, to_big(&P384::P));
    let a = to_big(&fe_to_canonical::<P521, 9>(&P521::A));
    assert_eq!(a + 3u32, to_big(&P521::P));
}

#[test]
fn inversions_match_fermat() {
    params::tests::wide_inversions_match_fermat::<BrainpoolP256r1, 4>();
    params::tests::wide_inversions_match_fermat::<BrainpoolP384r1, 6>();
}

#[test]
fn scalar_multiplications_agree() {
    scalar_mul::tests::agree::<BrainpoolP256r1, 4>();
    scalar_mul::tests::agree::<BrainpoolP384r1, 6>();
}

#[test]
fn jacobian_formulas() {
    jacobian::tests::check::<BrainpoolP256r1, 4>();
    jacobian::tests::check::<BrainpoolP384r1, 6>();
}

/// Jacobian doubling with `a != -3` agrees with the complete projective
/// doubling on random multiples of `G`.
#[test]
fn jacobian_doubling_matches_complete_doubling() {
    fn check<C: Curve<N>, const N: usize>() {
        let mut seed = 0x5bd1_e995_0000_0001u64;
        for _ in 0..16 {
            let k = random_scalar::<C, N>(&mut seed);
            let p = scalar_mul::mul_base::<C, N>(&k);
            let j = jacobian::from_projective_ct::<C, N>(&p);
            let twice = jacobian::to_projective::<C, N>(&jacobian::double::<C, N>(&j));
            assert_eq!(
                to_affine::<C, N>(&twice),
                to_affine::<C, N>(&curve::double::<C, N>(&p))
            );
        }
    }
    check::<BrainpoolP256r1, 4>();
    check::<BrainpoolP384r1, 6>();
}

/// Recomputes every committed table entry from the base point.
#[test]
fn tables_match_generator() {
    table::tests::check::<BrainpoolP256r1, 4>();
    table::tests::check::<BrainpoolP384r1, 6>();
}

/// Rewrites `src/brainpool/tables/*.rs`. Run manually after changing the
/// table layout; `tables_match_generator` must pass afterwards:
///
/// ```text
/// cargo test -p browntls-crypto --lib brainpool::tests::regenerate_tables -- --ignored
/// ```
#[test]
#[ignore = "rewrites generated source files"]
fn regenerate_tables() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/brainpool/tables");
    let (t, a) = ("brainpool::tests", "crate::nist::curve::Affine");
    let bp256 = table::generate::render::<BrainpoolP256r1, 4>("brainpoolP256r1", t, a);
    std::fs::write(dir.join("bp256.rs"), bp256).unwrap();
    let bp384 = table::generate::render::<BrainpoolP384r1, 6>("brainpoolP384r1", t, a);
    std::fs::write(dir.join("bp384.rs"), bp384).unwrap();
}
