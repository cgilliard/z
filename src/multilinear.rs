//! Multilinear polynomials over the field: polynomials of several
//! variables in which no variable is squared. They are what a proof
//! commits to and what its sums are over.
//!
//! One of `n` variables is known by its `2^n` values on the cube, the
//! points whose every coordinate is zero or one: any `2^n` values are
//! those of one such polynomial and no other. So a polynomial here is
//! its values, as a slice of `2^n` elements. Bit `i` of a value's place
//! in the slice is coordinate `i` of its point: the value at `(1, 0, 1)`
//! is at place `0b101`.
//!
//! Away from the cube the polynomial is found from those values. In
//! one variable it is the line through its two values: at `r` it is
//! the value at zero and `r` times what the two differ by. In several,
//! that is done to one variable at a time, the lowest first ([`fold`]),
//! and each time leaves a polynomial of one variable fewer with half
//! as many values. When none is left the one value is the polynomial
//! at the point ([`evaluate`]).
//!
//! # `eq`
//!
//! The same can be said the other way about: the polynomial at a point
//! `z` is the sum of its values on the cube, each multiplied by how
//! much of `z` there is at its corner. That weight is [`eq`]: at two
//! corners it is one if they are the same corner and zero if not, and
//! it is multilinear in both. A sum of a polynomial's values under the
//! weights of a point ([`eq_table`]) is what a proof's claims about a
//! value at a point are turned into.
//!
//! Adding and taking away are one thing in this field, so one less `r`
//! is `1 + r`, and what two values differ by is their sum.

use crate::field::F;
use crate::par::{self, LEAST};

/// How many variables a polynomial of `len` values has. A number of
/// values that is not that of any cube is a mistake of whoever calls.
pub fn variables(len: usize) -> usize {
	assert!(len.is_power_of_two(), "values that are not a cube's");
	len.trailing_zeros() as usize
}

/// How much of the point `a` there is at the point `b`, both of as many
/// coordinates: the product, over the coordinates, of what is one where
/// the two are the same bit and zero where they are unlike bits. Of no
/// coordinates it is one.
pub fn eq(a: &[F], b: &[F]) -> F {
	assert!(a.len() == b.len(), "points of unlike lengths");
	// For one coordinate it is `a b + (1 + a)(1 + b)`, in which the two
	// products of `a` and `b` are one thing twice, and so nothing.
	let each = a.iter().zip(b).map(|(a, b)| F::ONE + *a + *b);
	each.fold(F::ONE, |product, one| product * one)
}

/// [`eq`] of `point` at every corner of the cube, as the values of a
/// polynomial are laid out: `2^n` of them for a point of `n`
/// coordinates. They come to one in all.
pub fn eq_table(point: &[F]) -> Vec<F> {
	let mut table = Vec::with_capacity(1 << point.len());
	table.push(F::ONE);
	// A coordinate at a time: each weight that there is becomes two,
	// that of the corner with a zero there and that of the corner with
	// a one, which share it as the coordinate says.
	for coordinate in point {
		let len = table.len();
		table.resize(2 * len, F::ZERO);
		let (zeros, ones) = table.split_at_mut(len);
		par::pairs(zeros, ones, LEAST, |_, zeros, ones| {
			for (zero, one) in zeros.iter_mut().zip(ones) {
				*one = *zero * *coordinate;
				*zero += *one;
			}
		});
	}
	table
}

/// Sets the lowest variable of the polynomial `values` to `r`: what is
/// left is a polynomial of the other variables, in half as many
/// values, where the first half of these were. The rest of the memory
/// is kept, for whatever is next put there.
pub fn fold(values: &mut Vec<F>, r: F) {
	assert!(values.len() >= 2, "no variable to set");
	variables(values.len());
	// The two values that differ in the lowest coordinate alone lie
	// side by side: what they come to is put where the first was, and
	// then all are moved down together.
	par::chunks(values, 2, 2 * LEAST, |_, part| {
		for two in part.chunks_exact_mut(2) {
			two[0] += r * (two[0] + two[1]);
		}
	});
	let half = values.len() / 2;
	for corner in 1..half {
		values[corner] = values[2 * corner];
	}
	values.truncate(half);
}

/// The polynomial `values` at `point`, which has a coordinate for each
/// of its variables.
pub fn evaluate(values: &[F], point: &[F]) -> F {
	assert!(
		variables(values.len()) == point.len(),
		"a point of another length"
	);
	let mut left = values.to_vec();
	for coordinate in point {
		fold(&mut left, *coordinate);
	}
	left[0]
}

/// For each byte of some bits that are under `weights`, a weight to a
/// bit: what each value of the byte comes to, the weights of its set
/// bits added.
pub fn by_bytes(weights: &[F]) -> Vec<[F; 256]> {
	let mut tables = Vec::with_capacity(weights.len().div_ceil(8));
	for eight in weights.chunks(8) {
		let mut table = [F::ZERO; 256];
		for value in 1..256usize {
			// A value is its lowest set bit, and the rest: which is a
			// lesser value.
			let lowest = eight.get(value.trailing_zeros() as usize);
			table[value] = table[value & (value - 1)] + lowest.copied().unwrap_or(F::ZERO);
		}
		tables.push(table);
	}
	tables
}

/// The weights of the set bits of `bits`, added: by the tables of
/// [`by_bytes`].
pub fn under_bits(tables: &[[F; 256]], bits: u128) -> F {
	let bytes = tables.iter().enumerate();
	bytes.fold(F::ZERO, |sum, (at, table)| {
		sum + table[(bits >> (8 * at)) as usize & 0xff]
	})
}

#[cfg(test)]
mod test {
	use crate::field::F;
	use crate::multilinear::{eq, eq_table, evaluate, fold, variables};
	use crate::testing::elements;

	/// The corner of the cube of `n` coordinates whose place among a
	/// polynomial's values is `place`.
	fn corner(place: usize, n: usize) -> Vec<F> {
		(0..n).map(|i| F((place >> i & 1) as u128)).collect()
	}

	#[test]
	fn multilinear_variables() {
		assert_eq!(variables(1), 0);
		assert_eq!(variables(2), 1);
		assert_eq!(variables(1 << 20), 20);
	}

	#[test]
	#[should_panic(expected = "values that are not a cube's")]
	fn multilinear_not_a_cube() {
		variables(6);
	}

	#[test]
	#[should_panic(expected = "values that are not a cube's")]
	fn multilinear_no_values() {
		variables(0);
	}

	#[test]
	fn multilinear_eq() {
		// At two corners: one for the same corner, zero for another.
		for a in 0..8 {
			for b in 0..8 {
				let same = F((a == b) as u128);
				assert_eq!(eq(&corner(a, 3), &corner(b, 3)), same);
			}
		}
		// It is the same either way about, and of no coordinates is
		// one.
		let points = elements(1, 8);
		assert_eq!(
			eq(&points[..4], &points[4..]),
			eq(&points[4..], &points[..4])
		);
		assert_eq!(eq(&[], &[]), F::ONE);
		// And in one coordinate it is the line through its two values.
		let (a, b) = (points[0], points[1]);
		assert_eq!(eq(&[a], &[b]), a * b + (F::ONE + a) * (F::ONE + b));
	}

	#[test]
	#[should_panic(expected = "points of unlike lengths")]
	fn multilinear_eq_unlike() {
		eq(&[F::ONE], &[]);
	}

	#[test]
	fn multilinear_eq_table() {
		assert_eq!(eq_table(&[]), [F::ONE]);
		for n in 1..6 {
			let point = elements(n as u8, n);
			let table = eq_table(&point);
			assert_eq!(table.len(), 1 << n);
			// Each is the weight of its corner, and they come to one.
			for (place, weight) in table.iter().enumerate() {
				assert_eq!(*weight, eq(&point, &corner(place, n)), "{} of {}", place, n);
			}
			let sum = table.iter().fold(F::ZERO, |sum, weight| sum + *weight);
			assert_eq!(sum, F::ONE);
		}
		// Of a corner, the table is one at that corner and nothing
		// elsewhere.
		let table = eq_table(&corner(5, 3));
		let ones: Vec<usize> = (0..8).filter(|place| table[*place] == F::ONE).collect();
		assert_eq!(ones, [5]);
		assert_eq!(table.iter().filter(|weight| **weight == F::ZERO).count(), 7);
	}

	#[test]
	fn multilinear_evaluate() {
		// Of no variables, the polynomial is its one value.
		assert_eq!(evaluate(&[F(9)], &[]), F(9));
		for n in 1..6 {
			let values = elements(10 + n as u8, 1 << n);
			// On the cube it is its values.
			for (place, value) in values.iter().enumerate() {
				assert_eq!(evaluate(&values, &corner(place, n)), *value);
			}
			// Off it, it is the sum of them under the weights of the
			// point.
			let point = elements(20 + n as u8, n);
			let weighed = values.iter().zip(eq_table(&point));
			let sum = weighed.fold(F::ZERO, |sum, (value, weight)| sum + *value * weight);
			assert_eq!(evaluate(&values, &point), sum);
			// And along any one variable it is a line: what it is at the
			// point is between what it is with a zero there and with a
			// one, as far along as the coordinate says.
			for i in 0..n {
				let (mut zero, mut one) = (point.clone(), point.clone());
				(zero[i], one[i]) = (F::ZERO, F::ONE);
				let (at_zero, at_one) = (evaluate(&values, &zero), evaluate(&values, &one));
				assert_eq!(
					evaluate(&values, &point),
					at_zero + point[i] * (at_zero + at_one)
				);
			}
		}
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn multilinear_evaluate_unlike() {
		evaluate(&[F::ONE, F::ZERO], &[]);
	}

	#[test]
	fn multilinear_fold() {
		// A line, at a point along it.
		let mut line = vec![F(4), F(6)];
		fold(&mut line, F(3));
		assert_eq!(line, [F(4) + F(3) * (F(4) + F(6))]);
		// At zero and at one the lowest variable is set to a bit: what
		// is left is the values at the places with that bit.
		let values = elements(30, 16);
		for bit in 0..2 {
			let mut left = values.clone();
			fold(&mut left, F(bit as u128));
			let kept: Vec<F> = (0..8).map(|place| values[2 * place + bit]).collect();
			assert_eq!(left, kept);
		}
		// What is left, at a point, is the whole at that point with the
		// coordinate before it: and the memory is kept.
		let point = elements(31, 4);
		let mut left = values.clone();
		fold(&mut left, point[0]);
		assert_eq!(left.len(), 8);
		assert!(left.capacity() >= 16);
		assert_eq!(evaluate(&left, &point[1..]), evaluate(&values, &point));
	}

	#[test]
	#[should_panic(expected = "no variable to set")]
	fn multilinear_fold_nothing() {
		fold(&mut vec![F::ONE], F::ONE);
	}

	#[test]
	#[should_panic(expected = "values that are not a cube's")]
	fn multilinear_fold_not_a_cube() {
		fold(&mut vec![F::ONE; 6], F::ONE);
	}
}
