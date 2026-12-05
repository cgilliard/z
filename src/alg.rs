//! What the code that checks a proof is written over, so that it is
//! written once and does two things: checks a proof, and makes the
//! tables whose proof shows that a proof was checked.
//!
//! To check a proof is to add and multiply what the proof holds and
//! the challenges, and to find some of what that comes to the same as
//! some other: with hashing, for the challenges and for the trees.
//! None of that needs to know what a value *is*. So the checking code
//! names two things and is given them:
//!
//! - **An arithmetic** ([`Alg`]): values, that are added, multiplied
//!   and found to be the same.
//! - **A transcript** ([`Script`]): what takes in what the prover
//!   sends, and gives challenges.
//!
//! Here are those two, and the first kind of each: the field's own
//! ([`Field`]), whose values are elements, with the transcript of
//! [`crate::transcript`]. Over these the checking code checks. The
//! other kind, whose values are rows of a table, is built on top of
//! everything that a verifier is made of, and nothing here knows of
//! it.
//!
//! # A value is not had until it is taken in
//!
//! What a proof holds is elements, as they were sent. They become
//! values of the arithmetic by being taken into the transcript
//! ([`Script::absorb_elements`]), and no other way. So nothing that
//! the prover sent is computed with unless every challenge after it
//! was drawn in the knowledge of it.

use crate::field::F;
use crate::hash::Digest;
use crate::transcript::Transcript;

/// An arithmetic: values that can be added, multiplied, and found to
/// be the same.
pub trait Alg {
	/// A value: an element of the field, or what stands for one.
	type V: Clone;

	/// The value that the element `value` is, whatever is proven.
	fn constant(&mut self, value: F) -> Self::V;
	/// `a + b`.
	fn add(&mut self, a: &Self::V, b: &Self::V) -> Self::V;
	/// `a b`.
	fn mul(&mut self, a: &Self::V, b: &Self::V) -> Self::V;
	/// That `a` and `b` are the same: there is nothing if they are
	/// known not to be.
	fn same(&mut self, a: &Self::V, b: &Self::V) -> Option<()>;
	/// The 32 lowest bits of `word`, each a value that is zero or one:
	/// if this arithmetic can take a value apart.
	fn bits(&mut self, word: &Self::V) -> Option<Vec<Self::V>>;

	/// Nothing.
	fn zero(&mut self) -> Self::V {
		self.constant(F::ZERO)
	}

	/// One.
	fn one(&mut self) -> Self::V {
		self.constant(F::ONE)
	}

	/// `a` multiplied by the element `by`.
	fn scale(&mut self, a: &Self::V, by: F) -> Self::V {
		let by = self.constant(by);
		self.mul(a, &by)
	}

	/// `a` multiplied by itself.
	fn square(&mut self, a: &Self::V) -> Self::V {
		self.mul(a, a)
	}

	/// `a + b c`.
	fn add_mul(&mut self, a: &Self::V, b: &Self::V, c: &Self::V) -> Self::V {
		let product = self.mul(b, c);
		self.add(a, &product)
	}

	/// `(a + d + k) b + c`, with `k` an element: all that one row of
	/// the machine does ([`crate::machine`]). What is written by it
	/// costs a verifier that is tables one row, where by sums and
	/// products it would cost several.
	fn fused(&mut self, a: &Self::V, d: &Self::V, k: F, b: &Self::V, c: &Self::V) -> Self::V {
		let k = self.constant(k);
		let sum = self.add(a, d);
		let sum = self.add(&sum, &k);
		self.add_mul(c, &sum, b)
	}
}

/// The arithmetic of the field: a value is an element.
pub struct Field;

impl Alg for Field {
	type V = F;

	fn constant(&mut self, value: F) -> F {
		value
	}

	fn add(&mut self, a: &F, b: &F) -> F {
		*a + *b
	}

	fn mul(&mut self, a: &F, b: &F) -> F {
		*a * *b
	}

	fn same(&mut self, a: &F, b: &F) -> Option<()> {
		(a == b).then_some(())
	}

	fn bits(&mut self, word: &F) -> Option<Vec<F>> {
		Some((0..32).map(|bit| F(word.0 >> bit & 1)).collect())
	}
}

/// A transcript, for the arithmetic `A`: its challenges are values.
pub trait Script<A: Alg> {
	/// The root of a tree, as this transcript has one.
	type Root: Clone;
	/// A place among some leaves that the transcript chose.
	type Index: Clone;

	/// Takes in `bytes` that are fixed for the kind of proof that this
	/// is: its sizes, and nothing that a prover says. It is done before
	/// anything else is taken in, or not at all.
	fn absorb(&mut self, alg: &mut A, bytes: &[u8]);
	/// Takes in the root `root`.
	fn absorb_root(&mut self, alg: &mut A, root: &Self::Root);
	/// Takes in a root that the prover sends, and gives it as a root.
	fn root(&mut self, alg: &mut A, sent: &Digest) -> Self::Root;
	/// Takes in elements that the prover sends, and gives them as
	/// values.
	fn absorb_elements(&mut self, alg: &mut A, sent: &[F]) -> Vec<A::V>;
	/// A challenge.
	fn challenge(&mut self, alg: &mut A) -> A::V;
	/// A challenge that is worked for by `bits` bits, with the number
	/// `nonce` that the prover sends for it: if the number does the
	/// work. With no bits asked, it is a challenge like another and no
	/// number is looked at.
	fn ground(
		&mut self,
		alg: &mut A,
		bits: u32,
		nonce: impl FnOnce() -> Option<u64>,
	) -> Option<A::V>;
	/// A place among `2^bits`.
	fn index(&mut self, alg: &mut A, bits: u32) -> Self::Index;
}

impl Script<Field> for Transcript {
	type Root = Digest;
	type Index = u64;

	fn absorb(&mut self, _: &mut Field, bytes: &[u8]) {
		Transcript::absorb(self, bytes);
	}

	fn absorb_root(&mut self, _: &mut Field, root: &Digest) {
		Transcript::absorb(self, root);
	}

	fn root(&mut self, _: &mut Field, sent: &Digest) -> Digest {
		Transcript::absorb(self, sent);
		*sent
	}

	fn absorb_elements(&mut self, _: &mut Field, sent: &[F]) -> Vec<F> {
		Transcript::absorb_elements(self, sent);
		sent.to_vec()
	}

	fn challenge(&mut self, _: &mut Field) -> F {
		Transcript::challenge(self)
	}

	fn ground(
		&mut self,
		_: &mut Field,
		bits: u32,
		nonce: impl FnOnce() -> Option<u64>,
	) -> Option<F> {
		match bits {
			0 => Some(Transcript::challenge(self)),
			bits => Transcript::ground(self, bits, nonce()?),
		}
	}

	fn index(&mut self, _: &mut Field, bits: u32) -> u64 {
		Transcript::index(self, bits)
	}
}

/// The values of `values`, added.
pub fn sum<A: Alg>(alg: &mut A, values: &[A::V]) -> A::V {
	let zero = alg.zero();
	values.iter().fold(zero, |sum, value| alg.add(&sum, value))
}

/// `a` and `b`, each of `a` multiplied by the one of `b` that is at
/// its place, and all added.
pub fn dot<A: Alg>(alg: &mut A, a: &[A::V], b: &[A::V]) -> A::V {
	let zero = alg.zero();
	a.iter()
		.zip(b)
		.fold(zero, |sum, (a, b)| alg.add_mul(&sum, a, b))
}

/// How much of the point `a` there is at the point `b`
/// ([`crate::multilinear::eq`]).
pub fn eq<A: Alg>(alg: &mut A, a: &[A::V], b: &[A::V]) -> A::V {
	assert!(a.len() == b.len(), "points of unlike lengths");
	let (one, nothing) = (alg.one(), alg.zero());
	// For one coordinate it is `1 + a + b`.
	let each = a.iter().zip(b);
	each.fold(one, |product, (a, b)| {
		alg.fused(a, b, F::ONE, &product, &nothing)
	})
}

/// The weights of `point` at every corner of the cube
/// ([`crate::multilinear::eq_table`]).
pub fn eq_table<A: Alg>(alg: &mut A, point: &[A::V]) -> Vec<A::V> {
	let mut table = vec![alg.one()];
	for coordinate in point {
		for corner in 0..table.len() {
			let one = alg.mul(&table[corner], coordinate);
			table[corner] = alg.add(&table[corner], &one);
			table.push(one);
		}
	}
	table
}

/// The polynomial `values` at `point`
/// ([`crate::multilinear::evaluate`]).
pub fn evaluate<A: Alg>(alg: &mut A, values: &[A::V], point: &[A::V]) -> A::V {
	assert!(
		values.len() == 1 << point.len(),
		"a point of another length"
	);
	let mut left = values.to_vec();
	for coordinate in point {
		for corner in 0..left.len() / 2 {
			// The line through the two values, at the coordinate: the
			// first, and what the two differ by as far along as that.
			let (zero, one) = (&left[2 * corner], &left[2 * corner + 1]);
			left[corner] = alg.fused(zero, one, F::ZERO, coordinate, zero);
		}
		left.truncate(left.len() / 2);
	}
	left.swap_remove(0)
}

/// A point of `variables` coordinates, each a challenge.
pub fn point<A: Alg, S: Script<A>>(alg: &mut A, script: &mut S, variables: usize) -> Vec<A::V> {
	(0..variables).map(|_| script.challenge(alg)).collect()
}

/// `count` values of which the first is one and the rest challenges:
/// what several claims are made one by.
pub fn scales<A: Alg, S: Script<A>>(alg: &mut A, script: &mut S, count: usize) -> Vec<A::V> {
	let first = (count > 0).then(|| alg.one());
	let rest: Vec<A::V> = (1..count).map(|_| script.challenge(alg)).collect();
	first.into_iter().chain(rest).collect()
}

#[cfg(test)]
mod test {
	use crate::alg::{Alg, Field, Script, dot, eq, eq_table, evaluate, point, scales, sum};
	use crate::field::F;
	use crate::multilinear;
	use crate::testing::elements;
	use crate::transcript::Transcript;

	#[test]
	fn alg_field() {
		// The field's arithmetic is the field's.
		let (a, b) = (F(0x1234), F(0xabcd_ef01));
		let alg = &mut Field;
		assert_eq!(alg.constant(a), a);
		assert_eq!(alg.add(&a, &b), a + b);
		assert_eq!(alg.mul(&a, &b), a * b);
		assert_eq!(alg.scale(&a, b), a * b);
		assert_eq!(alg.square(&a), a * a);
		assert_eq!(alg.add_mul(&a, &b, &b), a + b * b);
		assert_eq!(alg.fused(&a, &b, F(7), &b, &a), (a + b + F(7)) * b + a);
		assert_eq!((alg.zero(), alg.one()), (F::ZERO, F::ONE));
		assert_eq!(alg.same(&a, &a), Some(()));
		assert_eq!(alg.same(&a, &b), None);
		let bits = alg.bits(&F(0x8000_0005)).unwrap();
		let ones: Vec<usize> = (0..32).filter(|bit| bits[*bit] == F::ONE).collect();
		assert_eq!((bits.len(), ones), (32, vec![0, 2, 31]));
	}

	#[test]
	fn alg_script() {
		// The transcript's steps, by this name, are its own.
		let mut by_name = Transcript::new(b"script");
		let mut own = by_name.clone();
		let alg = &mut Field;
		Script::absorb(&mut by_name, alg, b"sizes");
		own.absorb(b"sizes");
		by_name.absorb_root(alg, &[7; 32]);
		own.absorb(&[7; 32]);
		assert_eq!(by_name.root(alg, &[9; 32]), [9; 32]);
		own.absorb(&[9; 32]);
		let sent = elements(1, 3);
		assert_eq!(Script::absorb_elements(&mut by_name, alg, &sent), sent);
		own.absorb_elements(&sent);
		assert_eq!(Script::challenge(&mut by_name, alg), own.challenge());
		assert_eq!(Script::index(&mut by_name, alg, 9), own.index(9));
		assert_eq!(by_name, own);
		// A challenge that is worked for: with no bits, no number is
		// asked for, and with some, one that does the work is.
		let none = || -> Option<u64> { panic!("no number is looked at") };
		assert_eq!(
			Script::ground(&mut by_name, alg, 0, none),
			Some(own.challenge())
		);
		let (nonce, challenge) = own.clone().grind(6);
		assert_eq!(
			Script::ground(&mut by_name.clone(), alg, 6, || Some(nonce)),
			Some(challenge)
		);
		assert_eq!(Script::ground(&mut by_name.clone(), alg, 6, || None), None);
		let wrong = (0..).find(|n| own.clone().ground(6, *n).is_none()).unwrap();
		assert_eq!(Script::ground(&mut by_name, alg, 6, || Some(wrong)), None);
	}

	#[test]
	fn alg_polynomials() {
		// Over the field, these are what the field's own are.
		let alg = &mut Field;
		let (a, b) = (elements(2, 4), elements(3, 4));
		assert_eq!(eq(alg, &a, &b), multilinear::eq(&a, &b));
		assert_eq!(eq(alg, &[], &[]), F::ONE);
		assert_eq!(eq_table(alg, &a), multilinear::eq_table(&a));
		assert_eq!(eq_table(alg, &[]), [F::ONE]);
		let values = elements(4, 16);
		assert_eq!(
			evaluate(alg, &values, &a),
			multilinear::evaluate(&values, &a)
		);
		assert_eq!(evaluate(alg, &[F(5)], &[]), F(5));
		assert_eq!(sum(alg, &a), a[0] + a[1] + a[2] + a[3]);
		assert_eq!(sum(alg, &[]), F::ZERO);
		let direct = a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3];
		assert_eq!(dot(alg, &a, &b), direct);
	}

	#[test]
	fn alg_challenges() {
		let mut script = Transcript::new(b"challenges");
		let mut own = script.clone();
		let alg = &mut Field;
		let drawn = point(alg, &mut script, 3);
		assert_eq!(drawn, [own.challenge(), own.challenge(), own.challenge()]);
		// The first of what makes claims one is one, and costs no
		// challenge.
		let drawn = scales(alg, &mut script, 3);
		assert_eq!(drawn, [F::ONE, own.challenge(), own.challenge()]);
		assert!(scales(alg, &mut script, 0).is_empty());
		assert_eq!(scales(alg, &mut script, 1), [F::ONE]);
		assert_eq!(script, own);
	}

	#[test]
	#[should_panic(expected = "points of unlike lengths")]
	fn alg_eq_unlike() {
		eq(&mut Field, &[F::ONE], &[]);
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn alg_evaluate_unlike() {
		evaluate(&mut Field, &[F::ONE, F::ZERO], &[]);
	}
}
