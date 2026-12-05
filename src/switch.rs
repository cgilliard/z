//! Ring switching: what turns a claim about the bits of a committed
//! polynomial into a claim about its elements, which is what a
//! commitment can be opened for (after Diamond and Posen, in a form
//! whose every step is a sum, a product or a square of elements).
//!
//! # What is switched
//!
//! An element `f_p` of the committed polynomial holds 128 bits, the
//! bit `b` at `x^b`: write `W[p, b]` for it. A proof comes to a claim
//! about the bits, as a polynomial of their own: its value `V` at a
//! point, which is the bits each under the weight of the point at its
//! corner. The weight of the bit `b` of the element `p` is a product,
//! `y_p e_b`: `e_b` for the seven coordinates that say which bit, and
//! `y_p` for the rest, which say which element. So
//!
//! ```text
//! V = the sum over p and b of y_p e_b W[p, b]
//! ```
//!
//! # How
//!
//! The prover sends 128 elements, `s_b`, said to be the sum over `p`
//! of `y_p W[p, b]` ([`sums`]). The verifier checks that the sum over
//! `b` of `e_b s_b` is `V`, draws a challenge `omega`, and is left with
//! a claim about the elements themselves:
//!
//! ```text
//! the sum over p of phi(y_p) f_p  =  the sum over b of x^b phi(s_b)
//!
//! phi(y) = the sum over t < 128 of omega^t y^(2^t)
//! ```
//!
//! - **True sums pass.** To square is to add, in this field: the
//!   square of a sum is the sum of the squares. So `phi` of a sum is
//!   the sum of `phi`, and since a bit is zero or one, `phi(s_b)` is
//!   the sum of `phi(y_p)` over the elements that have the bit `b`.
//!   Under `x^b`, over all the bits, each element's bits make the
//!   element.
//! - **False sums do not.** If the sums are off by `d_b`, not all
//!   zero, the two sides differ by a polynomial in `omega` of degree
//!   127 at most, whose coefficient of `omega^t` is the sum over `b`
//!   of `x^b d_b^(2^t)`. Were all 128 of those zero, then, taking
//!   roots, the sum over `b` of `(x^b)^(2^j) d_b` would be zero for
//!   every `j`: and the matrix of those powers has an inverse, the
//!   `x^b` being independent over the two-element field (it is
//!   Moore's matrix). So the polynomial is not nothing, and `omega` is
//!   one of its 127 roots at most.
//!
//! # The weights that are left
//!
//! `phi(y_p)` is a weight that whoever checks can work out at a point,
//! as an opening needs ([`weight_at`]): `y_p` is `eq` of a point at
//! the corner `p`, and since a corner is bits, that raised to `2^t` is
//! `eq` of the point with each coordinate raised to it. So the weights
//! are 128 `eq`s, under the powers of `omega`.
//!
//! # Several polynomials
//!
//! The sums of several are added, each under a challenge of its own
//! that is drawn after all the sums are sent, and the map is applied
//! once to what they come to. Each challenge then goes inside the map
//! with its polynomial's weights: `phi(scale y_p)`. Sums that are
//! false for any one of them leave what is added false, but for one
//! chance among all the elements.

use crate::alg::{self, Alg, Field};
use crate::field::F;
use crate::multilinear::{by_bytes, under_bits};
use crate::par;

/// How many bits an element holds.
pub const BITS: usize = 128;
/// The same, as a power of two: how many coordinates say which bit.
pub const LOG_BITS: usize = 7;

/// The first 128 powers of `omega`, from one.
fn powers<A: Alg>(alg: &mut A, omega: &A::V) -> Vec<A::V> {
	let mut powers = vec![alg.one()];
	for at in 1..BITS {
		powers.push(alg.mul(&powers[at - 1], omega));
	}
	powers
}

/// `phi(y)`, when `powers` are the powers of the challenge.
fn phi_by<A: Alg>(alg: &mut A, powers: &[A::V], y: &A::V) -> A::V {
	let (mut value, mut squared) = (alg.zero(), y.clone());
	for (at, power) in powers.iter().enumerate() {
		value = alg.add_mul(&value, power, &squared);
		if at + 1 < BITS {
			squared = alg.square(&squared);
		}
	}
	value
}

/// `phi(y)`, with `omega` for the challenge: by what it is.
pub fn phi(omega: F, y: F) -> F {
	let alg = &mut Field;
	let powers = powers(alg, &omega);
	phi_by(alg, &powers, &y)
}

/// The sums that the prover sends: for each bit `b`, the weights `y` of
/// the elements of `packed` that have the bit, added.
pub fn sums(packed: &[F], y: &[F]) -> Vec<F> {
	let parts = par::ranges(packed.len().min(y.len()), 1 << 12, |part| {
		// An element's weight is wanted at each of its set bits. It is
		// first put with all that have the same byte in the same
		// place: sixteen sums an element, where its bits are some
		// sixty.
		let mut held = vec![[F::ZERO; 256]; BITS / 8];
		for at in part {
			for (byte, held) in held.iter_mut().enumerate() {
				held[(packed[at].0 >> (8 * byte)) as usize & 0xff] += y[at];
			}
		}
		// And then what each value of a byte holds is each of its set
		// bits'.
		let mut sums = vec![F::ZERO; BITS];
		for (byte, held) in held.iter().enumerate() {
			for (value, sum) in held.iter().enumerate() {
				let mut left = value;
				while left != 0 {
					sums[8 * byte + left.trailing_zeros() as usize] += *sum;
					left &= left - 1;
				}
			}
		}
		sums
	});
	let mut sums = vec![F::ZERO; BITS];
	for part in parts {
		for (sum, more) in sums.iter_mut().zip(part) {
			*sum += more;
		}
	}
	sums
}

/// What the claim about the elements is to come to: the sum over `b` of
/// `x^b phi(sums[b])`. It is written over any arithmetic.
///
/// It is not worked out as it is written, which would be the map
/// applied 128 times. A power `2^t` of a sum is the sum of the powers:
/// so the part of it all that has `omega^t` is one sum of the 128
/// `sums`, each multiplied by an element that is known beforehand, and
/// that sum raised to `2^t`. And those 128 parts are added, each under
/// its power of `omega`, by squaring and adding one at a time from the
/// last: with `omega` itself raised to the powers that undo the
/// squarings that come after.
pub fn claim<A: Alg>(alg: &mut A, omega: &A::V, sums: &[A::V]) -> A::V {
	assert!(sums.len() == BITS, "sums of another number");
	// `x^b` raised to each power `2^j`: raised to `2^(128 - t)` it is
	// the element that, raised to `2^t`, is `x^b` again.
	let mut raised: Vec<Vec<F>> = vec![(0..BITS).map(|bit| F(1 << bit)).collect()];
	for j in 1..BITS {
		raised.push(raised[j - 1].iter().map(|e| e.square()).collect());
	}
	// And `omega` likewise.
	let mut rooted = vec![omega.clone()];
	for j in 1..BITS {
		rooted.push(alg.square(&rooted[j - 1]));
	}
	let mut claim = alg.zero();
	for t in (0..BITS).rev() {
		let by = &raised[(BITS - t) % BITS];
		let mut part = alg.zero();
		for (sum, by) in sums.iter().zip(by) {
			let by = alg.constant(*by);
			part = alg.add_mul(&part, &by, sum);
		}
		// What is had so far is squared, and comes under `omega` once
		// more: as it will be when it has been squared `t` times.
		let squared = alg.square(&claim);
		claim = alg.add_mul(&part, &rooted[(BITS - t) % BITS], &squared);
	}
	claim
}

/// The weights that the elements are left under: for each `y`,
/// `phi(scale y)`.
pub fn weights(omega: F, scale: F, y: &[F]) -> Vec<F> {
	// `phi` of a sum is the sum of `phi`: so it is known everywhere by
	// what it is on `scale x^b`, of which an element is a sum.
	let images: Vec<F> = (0..BITS)
		.map(|bit| phi(omega, scale * F(1 << bit)))
		.collect();
	let tables = by_bytes(&images);
	par::made(y.len(), 1 << 12, |at| under_bits(&tables, y[at].0))
}

/// Those weights, as a polynomial of the corners, at the point `r`:
/// when each `y` is `eq` of the point `z` at its corner. It is written
/// over any arithmetic.
pub fn weight_at<A: Alg>(alg: &mut A, omega: &A::V, scale: &A::V, z: &[A::V], r: &[A::V]) -> A::V {
	let powers = powers(alg, omega);
	let (mut value, mut scale, mut z) = (alg.zero(), scale.clone(), z.to_vec());
	for (at, power) in powers.iter().enumerate() {
		let here = alg::eq(alg, &z, r);
		let scaled = alg.mul(&scale, &here);
		value = alg.add_mul(&value, power, &scaled);
		if at + 1 < BITS {
			scale = alg.square(&scale);
			for coordinate in &mut z {
				*coordinate = alg.square(coordinate);
			}
		}
	}
	value
}

#[cfg(test)]
mod test {
	use crate::alg::Field;
	use crate::field::F;
	use crate::multilinear::{eq_table, evaluate};
	use crate::switch::{BITS, LOG_BITS, claim, phi, sums, weight_at, weights};
	use crate::testing::elements;

	/// The elements of `packed`, each under its weight, added.
	fn under(packed: &[F], weights: &[F]) -> F {
		let terms = packed.iter().zip(weights).map(|(f, g)| *f * *g);
		terms.fold(F::ZERO, |sum, term| sum + term)
	}

	#[test]
	fn switch_phi() {
		assert_eq!(1 << LOG_BITS, BITS);
		let omega = F(0x1357_9bdf);
		// It is the powers `2^t` of its argument, under the powers of
		// the challenge.
		let y = F(0xabc_def0_1234);
		let mut direct = F::ZERO;
		let (mut power, mut squared) = (F::ONE, y);
		for _ in 0..128 {
			direct += power * squared;
			power *= omega;
			squared = squared * squared;
		}
		assert_eq!(phi(omega, y), direct);
		// Of a sum it is the sum, and of nothing, nothing: but it is
		// not the same when its argument is multiplied through.
		let (a, b) = (F(77), F(0x9999_0000_1111_2222));
		assert_eq!(phi(omega, a + b), phi(omega, a) + phi(omega, b));
		assert_eq!(phi(omega, F::ZERO), F::ZERO);
		assert_ne!(phi(omega, a * b), a * phi(omega, b));
		// With a challenge of nothing it is its argument.
		assert_eq!(phi(F::ZERO, y), y);
	}

	#[test]
	fn switch_claim() {
		// The claim, as it is worked out, is what it is written as: the
		// map of each sum, under the power of `x` of its bit.
		for seed in 0..3 {
			let sent = elements(30 + seed, 128);
			let omega = elements(40 + seed, 1)[0];
			let terms = sent
				.iter()
				.enumerate()
				.map(|(bit, sum)| F(1 << bit) * phi(omega, *sum));
			let direct = terms.fold(F::ZERO, |sum, term| sum + term);
			assert_eq!(claim(&mut Field, &omega, &sent), direct);
		}
		assert_eq!(claim(&mut Field, &F(5), &[F::ZERO; 128]), F::ZERO);
	}

	#[test]
	#[should_panic(expected = "sums of another number")]
	fn switch_claim_length() {
		claim(&mut Field, &F(5), &[F::ONE; 127]);
	}

	#[test]
	fn switch_holds() {
		// With the true sums, the two sides are the same: for one
		// polynomial, with any scale.
		let packed = elements(1, 32);
		let z = elements(2, 5);
		let y = eq_table(&z);
		let sent = sums(&packed, &y);
		assert_eq!(sent.len(), 128);
		for (omega, scale) in [(F(3), F::ONE), (F(0xdead_beef_0bad_cafe), F(0x1111_2222))] {
			let scaled: Vec<F> = sent.iter().map(|sum| scale * *sum).collect();
			let g = weights(omega, scale, &y);
			assert_eq!(under(&packed, &g), claim(&mut Field, &omega, &scaled));
		}
		// And what the sums are of is the bits: under the weights of
		// the bits, they come to the bits' polynomial at the point.
		let low = elements(3, 7);
		let e = eq_table(&low);
		let value = under(&sent, &e);
		let bits: Vec<F> = packed
			.iter()
			.flat_map(|f| (0..128).map(|bit| F(f.0 >> bit & 1)))
			.collect();
		let point: Vec<F> = low.iter().chain(&z).copied().collect();
		assert_eq!(value, evaluate(&bits, &point));
	}

	#[test]
	fn switch_two() {
		// Two polynomials of unlike lengths, their sums added under a
		// challenge and the map applied once.
		let (first, second) = (elements(4, 16), elements(5, 4));
		let (y, y2) = (eq_table(&elements(6, 4)), eq_table(&elements(7, 2)));
		let (omega, theta) = (F(0x0123_4567_89ab_cdef), F(0xfeed_f00d));
		let (s, s2) = (sums(&first, &y), sums(&second, &y2));
		let added: Vec<F> = s.iter().zip(&s2).map(|(a, b)| *a + theta * *b).collect();
		let left = under(&first, &weights(omega, F::ONE, &y))
			+ under(&second, &weights(omega, theta, &y2));
		assert_eq!(left, claim(&mut Field, &omega, &added));
	}

	#[test]
	fn switch_false() {
		// Sums that are off, in any one place, are found out.
		let packed = elements(8, 8);
		let y = eq_table(&elements(9, 3));
		let omega = F(0x5555_aaaa_3333_cccc);
		let sent = sums(&packed, &y);
		let left = under(&packed, &weights(omega, F::ONE, &y));
		assert_eq!(left, claim(&mut Field, &omega, &sent));
		for bit in [0, 1, 63, 64, 127] {
			let mut altered = sent.clone();
			altered[bit] += F::ONE;
			assert_ne!(left, claim(&mut Field, &omega, &altered), "bit {}", bit);
		}
		// Even off so that the bits' own check would pass: two sums
		// that are off by the same, under weights that are the same.
		let mut altered = sent.clone();
		altered[3] += F(9);
		altered[4] += F(9);
		assert_ne!(left, claim(&mut Field, &omega, &altered));
	}

	#[test]
	fn switch_weight_at() {
		// The weights are a polynomial of the corners, and at a point
		// it is what is worked out from the point alone.
		for variables in 0..5 {
			let z = elements(10 + variables as u8, variables);
			let r = elements(20 + variables as u8, variables);
			for (omega, scale) in [(F(2), F::ONE), (F(0x1f2e_3d4c_5b6a), F(0x99))] {
				let g = weights(omega, scale, &eq_table(&z));
				assert_eq!(
					weight_at(&mut Field, &omega, &scale, &z, &r),
					evaluate(&g, &r)
				);
			}
		}
	}
}
