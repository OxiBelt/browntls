//! Complete projective formulas for curves whose coefficient `a` is not `-3`
//! (the Brainpool `r1` curves): Renes, Costello and Batina, "Complete
//! addition formulas for prime order elliptic curves" (EUROCRYPT 2016),
//! algorithms 1 (addition, 12M + 3 m_a + 2 m_3b), 2 (mixed addition,
//! 11M + 3 m_a + 2 m_3b) and 3 (doubling, 8M + 3S + 3 m_a + 2 m_3b), with
//! `m_a` a multiplication by [`Curve::A`] and `m_3b` one by [`Curve::B3`].
//!
//! Like the `a = -3` formulas in `curve`, they hold for every pair of points
//! of a prime-order curve, the identity `(0 : 1 : 0)` included (mixed
//! addition needs an affine, hence non-identity, `q`). They contain no
//! branches and no data-dependent memory accesses, so they are constant
//! time. `curve::add`, `curve::add_mixed` and `curve::double` select them
//! when [`a_is_minus_3`](super::curve::a_is_minus_3) is false; the step
//! numbers in the comments are those of the paper.

use super::curve::{Affine, Curve, Projective, fe_add, fe_sub};

/// Complete projective addition (RCB algorithm 1).
pub(crate) fn add<C: Curve<N>, const N: usize>(
    p: &Projective<N>,
    q: &Projective<N>,
) -> Projective<N> {
    let t0 = C::mul(&p.x, &q.x); // 1
    let t1 = C::mul(&p.y, &q.y); // 2
    let t2 = C::mul(&p.z, &q.z); // 3
    let t3 = fe_add::<C, N>(&p.x, &p.y); // 4
    let t4 = fe_add::<C, N>(&q.x, &q.y); // 5
    let t3 = C::mul(&t3, &t4); // 6
    let t4 = fe_add::<C, N>(&t0, &t1); // 7
    let t3 = fe_sub::<C, N>(&t3, &t4); // 8
    let t4 = fe_add::<C, N>(&p.x, &p.z); // 9
    let t5 = fe_add::<C, N>(&q.x, &q.z); // 10
    let t4 = C::mul(&t4, &t5); // 11
    let t5 = fe_add::<C, N>(&t0, &t2); // 12
    let t4 = fe_sub::<C, N>(&t4, &t5); // 13
    let t5 = fe_add::<C, N>(&p.y, &p.z); // 14
    let x3 = fe_add::<C, N>(&q.y, &q.z); // 15
    let t5 = C::mul(&t5, &x3); // 16
    let x3 = fe_add::<C, N>(&t1, &t2); // 17
    let t5 = fe_sub::<C, N>(&t5, &x3); // 18
    let z3 = C::mul(&C::A, &t4); // 19
    let x3 = C::mul(&C::B3, &t2); // 20
    let z3 = fe_add::<C, N>(&x3, &z3); // 21
    let x3 = fe_sub::<C, N>(&t1, &z3); // 22
    let z3 = fe_add::<C, N>(&t1, &z3); // 23
    let y3 = C::mul(&x3, &z3); // 24
    let t1 = fe_add::<C, N>(&t0, &t0); // 25
    let t1 = fe_add::<C, N>(&t1, &t0); // 26
    let t2 = C::mul(&C::A, &t2); // 27
    let t4 = C::mul(&C::B3, &t4); // 28
    let t1 = fe_add::<C, N>(&t1, &t2); // 29
    let t2 = fe_sub::<C, N>(&t0, &t2); // 30
    let t2 = C::mul(&C::A, &t2); // 31
    let t4 = fe_add::<C, N>(&t4, &t2); // 32
    let t0 = C::mul(&t1, &t4); // 33
    let y3 = fe_add::<C, N>(&y3, &t0); // 34
    let t0 = C::mul(&t5, &t4); // 35
    let x3 = C::mul(&t3, &x3); // 36
    let x3 = fe_sub::<C, N>(&x3, &t0); // 37
    let t0 = C::mul(&t3, &t1); // 38
    let z3 = C::mul(&t5, &z3); // 39
    let z3 = fe_add::<C, N>(&z3, &t0); // 40
    Projective {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Complete mixed addition with an affine `q` (RCB algorithm 2).
pub(crate) fn add_mixed<C: Curve<N>, const N: usize>(
    p: &Projective<N>,
    q: &Affine<N>,
) -> Projective<N> {
    let t0 = C::mul(&p.x, &q.x); // 1
    let t1 = C::mul(&p.y, &q.y); // 2
    let t3 = fe_add::<C, N>(&q.x, &q.y); // 3
    let t4 = fe_add::<C, N>(&p.x, &p.y); // 4
    let t3 = C::mul(&t3, &t4); // 5
    let t4 = fe_add::<C, N>(&t0, &t1); // 6
    let t3 = fe_sub::<C, N>(&t3, &t4); // 7
    let t4 = C::mul(&q.x, &p.z); // 8
    let t4 = fe_add::<C, N>(&t4, &p.x); // 9
    let t5 = C::mul(&q.y, &p.z); // 10
    let t5 = fe_add::<C, N>(&t5, &p.y); // 11
    let z3 = C::mul(&C::A, &t4); // 12
    let x3 = C::mul(&C::B3, &p.z); // 13
    let z3 = fe_add::<C, N>(&x3, &z3); // 14
    let x3 = fe_sub::<C, N>(&t1, &z3); // 15
    let z3 = fe_add::<C, N>(&t1, &z3); // 16
    let y3 = C::mul(&x3, &z3); // 17
    let t1 = fe_add::<C, N>(&t0, &t0); // 18
    let t1 = fe_add::<C, N>(&t1, &t0); // 19
    let t2 = C::mul(&C::A, &p.z); // 20
    let t4 = C::mul(&C::B3, &t4); // 21
    let t1 = fe_add::<C, N>(&t1, &t2); // 22
    let t2 = fe_sub::<C, N>(&t0, &t2); // 23
    let t2 = C::mul(&C::A, &t2); // 24
    let t4 = fe_add::<C, N>(&t4, &t2); // 25
    let t0 = C::mul(&t1, &t4); // 26
    let y3 = fe_add::<C, N>(&y3, &t0); // 27
    let t0 = C::mul(&t5, &t4); // 28
    let x3 = C::mul(&t3, &x3); // 29
    let x3 = fe_sub::<C, N>(&x3, &t0); // 30
    let t0 = C::mul(&t3, &t1); // 31
    let z3 = C::mul(&t5, &z3); // 32
    let z3 = fe_add::<C, N>(&z3, &t0); // 33
    Projective {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Complete doubling (RCB algorithm 3).
pub(crate) fn double<C: Curve<N>, const N: usize>(p: &Projective<N>) -> Projective<N> {
    let t0 = C::sqr(&p.x); // 1
    let t1 = C::sqr(&p.y); // 2
    let t2 = C::sqr(&p.z); // 3
    let t3 = C::mul(&p.x, &p.y); // 4
    let t3 = fe_add::<C, N>(&t3, &t3); // 5
    let z3 = C::mul(&p.x, &p.z); // 6
    let z3 = fe_add::<C, N>(&z3, &z3); // 7
    let x3 = C::mul(&C::A, &z3); // 8
    let y3 = C::mul(&C::B3, &t2); // 9
    let y3 = fe_add::<C, N>(&x3, &y3); // 10
    let x3 = fe_sub::<C, N>(&t1, &y3); // 11
    let y3 = fe_add::<C, N>(&t1, &y3); // 12
    let y3 = C::mul(&x3, &y3); // 13
    let x3 = C::mul(&t3, &x3); // 14
    let z3 = C::mul(&C::B3, &z3); // 15
    let t2 = C::mul(&C::A, &t2); // 16
    let t3 = fe_sub::<C, N>(&t0, &t2); // 17
    let t3 = C::mul(&C::A, &t3); // 18
    let t3 = fe_add::<C, N>(&t3, &z3); // 19
    let z3 = fe_add::<C, N>(&t0, &t0); // 20
    let t0 = fe_add::<C, N>(&z3, &t0); // 21
    let t0 = fe_add::<C, N>(&t0, &t2); // 22
    let t0 = C::mul(&t0, &t3); // 23
    let y3 = fe_add::<C, N>(&y3, &t0); // 24
    let t2 = C::mul(&p.y, &p.z); // 25
    let t2 = fe_add::<C, N>(&t2, &t2); // 26
    let t0 = C::mul(&t2, &t3); // 27
    let x3 = fe_sub::<C, N>(&x3, &t0); // 28
    let z3 = C::mul(&t2, &t1); // 29
    let z3 = fe_add::<C, N>(&z3, &z3); // 30
    let z3 = fe_add::<C, N>(&z3, &z3); // 31
    Projective {
        x: x3,
        y: y3,
        z: z3,
    }
}
