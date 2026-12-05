//! Grand products: the proof that all the elements of a table,
//! multiplied together, come to what is claimed, with nothing
//! committed to but the table (the protocol of Goldwasser, Kalai and
//! Rothblum on a tree of products, as Thaler gives it).
//!
//! It is what a proof's bus is checked by: all that is sent on it,
//! multiplied together, must be all that is received.
//!
//! # The tree
//!
//! The table is the leaves of a tree, `2^d` of them. A node is the
//! product of the two under it, which lie side by side in the level
//! below: the node at place `j` has those at `2j` and `2j + 1`. So each
//! level is half as long as the one below, and at the top is one
//! element, the product of them all, which the prover names.
//!
//! # A level
//!
//! Each level is a multilinear polynomial by its values, and the
//! lowest variable of the level below says which of the two a node
//! there is. A claim that the level `V` is `v` at a point `z` is a
//! claim about the level below it, `V'`:
//!
//! ```text
//! the sum over x of eq(z, x) V'(0, x) V'(1, x) = v
//! ```
//!
//! since at each corner `x` the product is `V` there, and `V` at `z`
//! is its corners under the weights of `z`. A sumcheck
//! ([`crate::sumcheck`]) brings that to a point `r`. The prover sends
//! `V'(0, r)` and `V'(1, r)`; their product must be the claim that the
//! sumcheck left. Then a challenge `t` picks a point on the line
//! between the two: the claim is now of `V'` at `(t, r)`, one level
//! down, and of one value where it was of two.
//!
//! At the top the point has no coordinates, and the claim is the
//! product that the prover named. At the bottom it is a claim about
//! the table itself at a point, which is for whoever called to check.
//!
//! # Several tables
//!
//! Tables of one length are proven together, and cost little more
//! than one. At each level a challenge for each table after the first
//! makes their claims one, so there is one sumcheck a level; and all
//! of them share the points, so what is left at the bottom is each
//! table at the same point.
//!
//! # How it can go wrong
//!
//! A prover whose product is false must, at some level, be let by: by
//! a challenge of a sumcheck's round (two chances in the `2^128`
//! elements that there are), by those that make the claims one (one
//! chance), or by the point on the line (one chance). There are `d (d
//! - 1) / 2` rounds for `2^d` leaves.

use crate::alg::{self, Alg, Field, Script};
use crate::field::F;
use crate::multilinear::variables;
use crate::par::{self, LEAST};
use crate::sumcheck::{self, Round, Sum};
use crate::transcript::Transcript;

/// What is sent for a level: the rounds of its sumcheck, and for each
/// table the two values of the level below that the sumcheck ends at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Level {
	pub rounds: Vec<Round>,
	pub ends: Vec<[F; 2]>,
}

/// The proof of the products of some tables: what each table comes to,
/// and a level for each level of the trees but the leaves', from the
/// top.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof {
	pub products: Vec<F>,
	pub levels: Vec<Level>,
}

impl Proof {
	/// A proof of the shape that one of `tables` tables of `2^depth`
	/// elements has, with nothing in it: what stands in a proof's place
	/// where only its shape is wanted.
	pub fn shaped(depth: usize, tables: usize) -> Self {
		let level = |above: usize| Level {
			rounds: vec![[F::ZERO; 2]; above],
			ends: vec![[F::ZERO; 2]; tables],
		};
		Self {
			products: vec![F::ZERO; tables],
			levels: (0..depth).map(level).collect(),
		}
	}
}

/// What each table's claim is multiplied through by, to make them one:
/// one for the first, and a challenge for each of the others.
fn scales(tables: usize, transcript: &mut Transcript) -> Vec<F> {
	let others = (1..tables).map(|_| transcript.challenge());
	std::iter::once(F::ONE).chain(others).collect()
}

/// The point one level down: `t` along the line between the two that
/// each node is the product of, and `r` for which node.
fn down(t: F, r: Vec<F>) -> Vec<F> {
	std::iter::once(t).chain(r).collect()
}

/// Proves what each of `tables`, which are all of one length, comes to
/// when its elements are multiplied together. With the proof is the
/// point that it leaves a claim at for each table: the verifier is
/// left to find each table at that point.
pub fn prove(tables: &[Vec<F>], transcript: &mut Transcript) -> (Proof, Vec<F>) {
	let first = tables.first().expect("no table to multiply");
	let depth = variables(first.len());
	assert!(
		tables.iter().all(|table| table.len() == first.len()),
		"tables of unlike lengths"
	);
	// Each tree, from its leaves up to the product.
	let grown = |table: &Vec<F>| {
		let mut levels = vec![table.clone()];
		for _ in 0..depth {
			let under = &levels[levels.len() - 1];
			let over = par::made(under.len() / 2, LEAST, |at| {
				under[2 * at] * under[2 * at + 1]
			});
			levels.push(over);
		}
		levels
	};
	let trees: Vec<Vec<Vec<F>>> = tables.iter().map(grown).collect();
	let mut proof = Proof {
		products: trees.iter().map(|levels| levels[depth][0]).collect(),
		levels: Vec::with_capacity(depth),
	};
	transcript.absorb_elements(&proof.products);
	let mut point = Vec::new();
	for under in (0..depth).rev() {
		// The level below, of each tree, as the two polynomials that a
		// node is the product of: those at the even places and those at
		// the odd.
		let scales = scales(tables.len(), transcript);
		let halves = |(scale, levels): (&F, &Vec<Vec<F>>)| {
			let (even, odd) = levels[under].chunks(2).map(|two| (two[0], two[1])).unzip();
			(*scale, even, odd)
		};
		let sum = Sum {
			products: scales.iter().zip(&trees).map(halves).collect(),
			singles: Vec::new(),
		};
		let (rounds, r, ends) = sumcheck::prove(sum, Some(&point), transcript);
		transcript.absorb_elements(ends.products.as_flattened());
		point = down(transcript.challenge(), r);
		proof.levels.push(Level {
			rounds,
			ends: ends.products,
		});
	}
	(proof, point)
}

/// Checks the proof `proof` of the products of `tables` tables of
/// `2^depth` elements each. What is given is a point, and for each
/// table what it must be at that point for the products that the proof
/// names to be true: which is for whoever calls to check, and until it
/// has, nothing is shown. With them are the products that the proof
/// names. There is nothing if the proof is not one.
///
/// It is written over any arithmetic and its transcript
/// ([`crate::alg`]): [`verify`] is this over the field's.
#[allow(clippy::type_complexity)]
pub fn check<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	depth: usize,
	tables: usize,
	proof: &Proof,
) -> Option<(Vec<A::V>, Vec<A::V>, Vec<A::V>)> {
	assert!(tables > 0, "no table to multiply");
	if proof.products.len() != tables || proof.levels.len() != depth {
		return None;
	}
	let products = script.absorb_elements(alg, &proof.products);
	let mut claims = products.clone();
	let mut point = Vec::new();
	for level in &proof.levels {
		if level.ends.len() != tables {
			return None;
		}
		let scales = alg::scales(alg, script, tables);
		let claim = alg::dot(alg, &scales, &claims);
		let (r, left) =
			sumcheck::check(alg, script, point.len(), Some(&point), claim, &level.rounds)?;
		// What the sumcheck leaves is the products of the two values
		// that are sent, as they were made one.
		let ends = script.absorb_elements(alg, level.ends.as_flattened());
		let mut made = alg.zero();
		for (scale, two) in scales.iter().zip(ends.chunks_exact(2)) {
			let product = alg.mul(&two[0], &two[1]);
			made = alg.add_mul(&made, scale, &product);
		}
		alg.same(&made, &left)?;
		let t = script.challenge(alg);
		// Each claim is now of one value: that at `t` on the line
		// through the two.
		claims.clear();
		for two in ends.chunks_exact(2) {
			let rise = alg.add(&two[0], &two[1]);
			claims.push(alg.add_mul(&two[0], &t, &rise));
		}
		point = std::iter::once(t).chain(r).collect();
	}
	Some((point, claims, products))
}

/// [`check`], over the field: the point, and each table's value there.
pub fn verify(
	depth: usize,
	tables: usize,
	proof: &Proof,
	transcript: &mut Transcript,
) -> Option<(Vec<F>, Vec<F>)> {
	let (point, claims, _) = check(&mut Field, transcript, depth, tables, proof)?;
	Some((point, claims))
}

#[cfg(test)]
mod test {
	use crate::field::F;
	use crate::multilinear::evaluate;
	use crate::product::{Proof, prove, verify};
	use crate::testing::elements;
	use crate::transcript::Transcript;

	/// `count` tables of `2^depth` elements.
	fn tables_of(seed: u8, depth: usize, count: usize) -> Vec<Vec<F>> {
		let all = elements(seed, count << depth);
		all.chunks(1 << depth).map(|table| table.to_vec()).collect()
	}

	/// The elements of `table`, multiplied together one by one.
	fn product(table: &[F]) -> F {
		table.iter().fold(F::ONE, |product, e| product * *e)
	}

	/// What checking `proof` leaves: the point, and each table's value
	/// there.
	fn checked(depth: usize, tables: usize, proof: &Proof) -> Option<(Vec<F>, Vec<F>)> {
		verify(depth, tables, proof, &mut Transcript::new(b"product"))
	}

	#[test]
	fn product_proves() {
		for depth in 0..6 {
			for count in 1..4 {
				let tables = tables_of((depth * 4 + count) as u8, depth, count);
				let mut prover = Transcript::new(b"product");
				let (proof, point) = prove(&tables, &mut prover);
				// The products are the products.
				let products: Vec<F> = tables.iter().map(|table| product(table)).collect();
				assert_eq!(proof.products, products);
				// A level for each but the leaves', with a round for
				// each variable of the level above it.
				assert_eq!(proof.levels.len(), depth);
				for (above, level) in proof.levels.iter().enumerate() {
					assert_eq!(level.rounds.len(), above);
					assert_eq!(level.ends.len(), count);
				}
				let mut verifier = Transcript::new(b"product");
				let (at, claims) = verify(depth, count, &proof, &mut verifier).unwrap();
				assert_eq!(at, point);
				assert_eq!(at.len(), depth);
				// What is left is each table at the point.
				let values: Vec<F> = tables.iter().map(|table| evaluate(table, &at)).collect();
				assert_eq!(claims, values, "depth {} of {}", depth, count);
				assert_eq!(prover, verifier);
			}
		}
	}

	#[test]
	fn product_shaped() {
		// What stands in a proof's place has a proof's shape.
		let (proof, _) = prove(&tables_of(9, 4, 3), &mut Transcript::new(b"product"));
		let shaped = Proof::shaped(4, 3);
		assert_eq!(shaped.products.len(), proof.products.len());
		assert_eq!(shaped.levels.len(), proof.levels.len());
		for (shaped, level) in shaped.levels.iter().zip(&proof.levels) {
			assert_eq!(shaped.rounds.len(), level.rounds.len());
			assert_eq!(shaped.ends.len(), level.ends.len());
		}
		assert_eq!(Proof::shaped(0, 1).levels.len(), 0);
	}

	#[test]
	fn product_one_leaf() {
		// Of one element, the product is the element: nothing is sent
		// but it, and the claim is of the table at the point of no
		// coordinates, which is the element.
		let (proof, point) = prove(&[vec![F(7)]], &mut Transcript::new(b"product"));
		assert_eq!(proof.products, [F(7)]);
		assert!(proof.levels.is_empty() && point.is_empty());
		assert_eq!(checked(0, 1, &proof), Some((vec![], vec![F(7)])));
	}

	#[test]
	fn product_zero() {
		// A table with a zero in it comes to nothing, and is proven to.
		let mut tables = tables_of(1, 3, 2);
		tables[1][5] = F::ZERO;
		let (proof, _) = prove(&tables, &mut Transcript::new(b"product"));
		assert_eq!(proof.products[1], F::ZERO);
		let (point, claims) = checked(3, 2, &proof).unwrap();
		assert_eq!(claims[1], evaluate(&tables[1], &point));
	}

	#[test]
	fn product_false() {
		// The same elements in another order come to the same, and are
		// another table: the claim that is left is not of it.
		let tables = tables_of(2, 4, 2);
		let (proof, _) = prove(&tables, &mut Transcript::new(b"product"));
		let (point, claims) = checked(4, 2, &proof).unwrap();
		let mut turned = tables[0].clone();
		turned.swap(3, 9);
		assert_eq!(product(&turned), proof.products[0]);
		assert_eq!(claims[0], evaluate(&tables[0], &point));
		assert_ne!(claims[0], evaluate(&turned, &point));

		// A product that is not the table's is not proven: to name
		// another is to be refused at the top.
		let mut named = proof.clone();
		named.products[1] += F::ONE;
		assert!(checked(4, 2, &named).is_none());

		// Nor is anything that is sent to be changed: each change is
		// refused, or leaves a claim that is not of the tables.
		let holds = |proof: &Proof| {
			checked(4, 2, proof).is_some_and(|(point, claims)| {
				let values = tables.iter().map(|table| evaluate(table, &point));
				claims == values.collect::<Vec<F>>()
			})
		};
		assert!(holds(&proof));
		for level in 0..4 {
			for table in 0..2 {
				for which in 0..2 {
					let mut altered = proof.clone();
					altered.levels[level].ends[table][which] += F(3);
					assert!(!holds(&altered), "level {} end", level);
				}
			}
			for round in 0..level {
				for which in 0..2 {
					let mut altered = proof.clone();
					altered.levels[level].rounds[round][which] += F(3);
					assert!(!holds(&altered), "level {} round {}", level, round);
				}
			}
		}
	}

	#[test]
	fn product_shapes() {
		// A proof that is not of the shape that is said is none.
		let tables = tables_of(3, 3, 2);
		let (proof, _) = prove(&tables, &mut Transcript::new(b"product"));
		assert!(checked(3, 2, &proof).is_some());
		assert!(checked(2, 2, &proof).is_none());
		assert!(checked(4, 2, &proof).is_none());
		assert!(checked(3, 1, &proof).is_none());
		assert!(checked(3, 3, &proof).is_none());
		let mut short = proof.clone();
		short.levels[2].ends.pop();
		assert!(checked(3, 2, &short).is_none());
		let mut short = proof.clone();
		short.levels[2].rounds.pop();
		assert!(checked(3, 2, &short).is_none());
		let mut long = proof.clone();
		long.levels[1].rounds.push([F::ONE; 2]);
		assert!(checked(3, 2, &long).is_none());
		assert!(checked(3, 2, &Proof::default()).is_none());
	}

	#[test]
	#[should_panic(expected = "no table to multiply")]
	fn product_no_tables() {
		prove(&[], &mut Transcript::new(b"product"));
	}

	#[test]
	#[should_panic(expected = "no table to multiply")]
	fn product_verify_no_tables() {
		checked(0, 0, &Proof::default());
	}

	#[test]
	#[should_panic(expected = "tables of unlike lengths")]
	fn product_unlike() {
		let tables = [vec![F::ONE; 4], vec![F::ONE; 2]];
		prove(&tables, &mut Transcript::new(b"product"));
	}
}
