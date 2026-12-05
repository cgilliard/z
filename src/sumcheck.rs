//! The sumcheck: the proof that the values of a polynomial on the
//! cube, all added, come to what is claimed, which leaves whoever
//! checks it with one value of the polynomial to find, at one point
//! (Lund, Fortnow, Karloff and Nisan's).
//!
//! # What is summed
//!
//! A sum of products of two multilinear polynomials, each product
//! multiplied through by an element, and of multilinear polynomials by
//! themselves, each likewise ([`Sum`]):
//!
//! ```text
//! h(x) = scale f(x) g(x) + ..  +  scale l(x) + ..
//! ```
//!
//! and the claim is of the sum of `h` over the cube, or of that sum
//! with each corner weighed by how much of a point `z` is there: the
//! sum of `eq(z, x) h(x)`. The second is how a claim that something
//! holds at every corner is made one claim, and how a claim about a
//! value at a point is brought down to the polynomials that the value
//! is made of.
//!
//! # A round
//!
//! There is a round for each variable, the lowest first. With the
//! variables before it set to the challenges so far, and those after
//! it summed over, what is left is a polynomial of the round's one
//! variable, of degree two, since no variable is squared in `f` or in
//! `g`: `c0 + c1 X + c2 X^2`. What the claim is so far must be what
//! that polynomial is at zero and at one together. The prover sends
//! it, the verifier draws a challenge `r`, and the claim becomes the
//! polynomial at `r`: about one variable fewer. After the last round
//! the claim is `h` at the challenges, which whoever called is to
//! check, from what it knows or is told of `f`, `g` and `l` there.
//!
//! A prover that began from a false claim has to send, in some round,
//! a polynomial that is not the true one: and two polynomials of
//! degree two agree at two points at most, of all that a challenge may
//! be.
//!
//! # What is sent
//!
//! Two of the three coefficients. The third is what the claim makes
//! it, so there is nothing for the verifier to check in a round, and
//! nothing that it can be sent wrongly.
//!
//! - With no weights, zero and one together give `c1 + c2`, twice `c0`
//!   being nothing in this field. `c0` and `c2` are sent, and `c1` is
//!   the claim and `c2`.
//! - Under the weights of `z`, the weight of the round's own variable
//!   is left out of the polynomial that is sent, as both sides know
//!   it: it is `1 + z_i` at zero and `z_i` at one. So the claim is `c0 +
//!   z_i (c1 + c2)`: `c1` and `c2` are sent, and `c0` follows with
//!   nothing divided. The polynomial is then of degree two, where
//!   with the weight in it there would be three. The weights of the
//!   rounds gone by are left out too, so the claim at the end is `h`
//!   at the challenges and no weight with it.
//!
//! The claim itself is not taken into the transcript here: it is for
//! whoever calls to have it follow from what the transcript has.
//!
//! # Polynomials of bits
//!
//! Where every value on the cube is a bit, a polynomial is kept as
//! bits, 32 to a word, and not as an element for each
//! ([`prove_bits`]): which is a hundred and twenty-eighth of the
//! room. The first rounds are worked out from the bits as they are.
//! With the lowest `i` variables set to challenges, a polynomial's
//! value at a corner of the rest is the sum of the weights of those
//! challenges over `2^i` bits that lie together: a few looks into
//! tables of such sums, a byte of the bits at a time. Where the bits
//! that a value is made of are few, the values that there can be are
//! few too, and so are their products: which are then made once each
//! and not once for every corner. After seven rounds each `2^7` bits
//! have come to one element, and the rest goes as any sum does. What
//! is sent is the same, round for round.

use crate::alg::{Alg, Field, Script};
use crate::field::F;
use crate::multilinear::{by_bytes, eq_table, fold, under_bits, variables};
use crate::par::{self, LEAST};
use crate::transcript::Transcript;

/// What a round sends: two coefficients of its polynomial. Which two
/// goes by whether the sum is under weights.
pub type Round = [F; 2];

/// What is summed: each product as what it is multiplied through by
/// and its two polynomials, and each polynomial that is alone as what
/// it is multiplied through by and itself. All are of the same
/// variables, each by its values on the cube.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sum {
	pub products: Vec<(F, Vec<F>, Vec<F>)>,
	pub singles: Vec<(F, Vec<F>)>,
}

/// The polynomials of a [`Sum`] at one point: for each product its
/// two, and each that is alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ends {
	pub products: Vec<[F; 2]>,
	pub singles: Vec<F>,
}

impl Sum {
	/// Every polynomial of the sum.
	fn tables(&mut self) -> impl Iterator<Item = &mut Vec<F>> {
		let pairs = self.products.iter_mut().flat_map(|(_, f, g)| [f, g]);
		pairs.chain(self.singles.iter_mut().map(|(_, l)| l))
	}

	/// How many variables the sum is over. Polynomials that are not all
	/// of the same, or none at all, are a mistake of whoever calls.
	pub fn variables(&mut self) -> usize {
		let mut lens = self.tables().map(|table| table.len());
		let len = lens.next().expect("nothing to sum");
		assert!(
			lens.all(|other| other == len),
			"polynomials of unlike variables"
		);
		variables(len)
	}

	/// What is summed, when `ends` is its polynomials at a point: the
	/// value of `h` there, which the claim that a sumcheck ends with is
	/// to be.
	pub fn value(scales: &[F], ends: &Ends) -> F {
		let (of_products, of_singles) = scales.split_at(ends.products.len());
		let products = of_products.iter().zip(&ends.products);
		let singles = of_singles.iter().zip(&ends.singles);
		let sum = products.fold(F::ZERO, |sum, (scale, [f, g])| sum + *scale * *f * *g);
		singles.fold(sum, |sum, (scale, l)| sum + *scale * *l)
	}
}

/// What the parts of some work each made of three sums, added.
fn added(parts: Vec<[F; 3]>) -> [F; 3] {
	let add = |sum: [F; 3], part: [F; 3]| [sum[0] + part[0], sum[1] + part[1], sum[2] + part[2]];
	parts.into_iter().fold([F::ZERO; 3], add)
}

/// `value` multiplied by the weight of the place `at`, where there are
/// weights.
fn weighed(weights: &Option<Vec<F>>, at: usize, value: F) -> F {
	match weights {
		Some(weights) => weights[at] * value,
		None => value,
	}
}

/// Proves what `sum` comes to over the cube: under the weights of the
/// point `under`, if there is one. What it comes to is not asked for,
/// as nothing that is sent goes by it. The rounds are given, to be
/// sent; and with them the challenges, which are the point that the
/// claim is left at, and the sum's polynomials there.
pub fn prove(
	mut sum: Sum,
	under: Option<&[F]>,
	transcript: &mut Transcript,
) -> (Vec<Round>, Vec<F>, Ends) {
	let variables = sum.variables();
	assert!(
		under.is_none_or(|z| z.len() == variables),
		"a point of another length"
	);
	// The weights of the corners of the variables after the round's
	// own: of those after the first, to begin with.
	let mut weights = under.filter(|z| !z.is_empty()).map(|z| eq_table(&z[1..]));
	let mut rounds = Vec::with_capacity(variables);
	let mut point = Vec::with_capacity(variables);
	for round in 0..variables {
		let half = 1 << (variables - round - 1);
		// The round's polynomial at zero and at one, and its highest
		// coefficient: each a sum over the corners of the variables
		// after.
		let (mut at_zero, mut at_one, mut leading) = (F::ZERO, F::ZERO, F::ZERO);
		for (scale, f, g) in &sum.products {
			let parts = par::ranges(half, LEAST, |corners| {
				let (mut zero, mut one, mut high) = (F::ZERO, F::ZERO, F::ZERO);
				for corner in corners {
					let (f0, f1) = (f[2 * corner], f[2 * corner + 1]);
					let (g0, g1) = (g[2 * corner], g[2 * corner + 1]);
					// Each of the two is a line in the round's variable,
					// and the highest coefficient of their product is
					// the product of what each rises by.
					zero += weighed(&weights, corner, f0 * g0);
					high += weighed(&weights, corner, (f0 + f1) * (g0 + g1));
					// At one it is wanted only for the coefficient that
					// is sent where there are weights.
					if weights.is_some() {
						one += weighed(&weights, corner, f1 * g1);
					}
				}
				[zero, one, high]
			});
			let [zero, one, high] = added(parts);
			at_zero += *scale * zero;
			at_one += *scale * one;
			leading += *scale * high;
		}
		for (scale, l) in &sum.singles {
			let parts = par::ranges(half, LEAST, |corners| {
				let (mut zero, mut one) = (F::ZERO, F::ZERO);
				for corner in corners {
					zero += weighed(&weights, corner, l[2 * corner]);
					one += weighed(&weights, corner, l[2 * corner + 1]);
				}
				[zero, one, F::ZERO]
			});
			let [zero, one, _] = added(parts);
			at_zero += *scale * zero;
			at_one += *scale * one;
		}
		// At one the polynomial is its three coefficients together.
		let sent = match &weights {
			Some(_) => [at_zero + at_one + leading, leading],
			None => [at_zero, leading],
		};
		transcript.absorb_elements(&sent);
		let r = transcript.challenge();
		rounds.push(sent);
		point.push(r);
		// The round's variable is set, in every polynomial: and the
		// next one's weight is left out of the weights, where the two
		// corners that differ in it come to one weight.
		for table in sum.tables() {
			fold(table, r);
		}
		if let Some(weights) = &mut weights {
			for corner in 0..half / 2 {
				weights[corner] = weights[2 * corner] + weights[2 * corner + 1];
			}
			weights.truncate(half / 2);
		}
	}
	let ends = Ends {
		products: sum.products.iter().map(|(_, f, g)| [f[0], g[0]]).collect(),
		singles: sum.singles.iter().map(|(_, l)| l[0]).collect(),
	};
	(rounds, point, ends)
}

/// How many of the lowest variables are set while the polynomials are
/// still kept as bits, at the most: `2^7` bits, four words, then come
/// to one element.
const CHUNK: usize = 7;
/// How many variables say which bit of a word a bit is.
const LOG_WORD: usize = 5;

/// Three polynomials of bits, as [`prove_bits`] goes over them: some
/// words at a time, each time under the weight of where those words
/// lie, which is the weight of the lower half of that and the weight
/// of the upper.
struct Bits<'a> {
	sides: &'a [[u32; 3]],
	/// How many words are taken at a time.
	per: usize,
	/// The weights of the lower halves, and how many bits such a half
	/// is: and those of the upper.
	lows: Vec<F>,
	split: usize,
	highs: Vec<F>,
}

impl Bits<'_> {
	/// The bits of the three that are taken together, at the place
	/// `at`.
	fn taken(&self, at: usize) -> [u128; 3] {
		let mut all = [0u128; 3];
		for words in self.sides[self.per * at..self.per * (at + 1)].iter().rev() {
			for (all, word) in all.iter_mut().zip(words) {
				*all = *all << 32 | u128::from(*word);
			}
		}
		all
	}

	/// How few of the upper halves a thread is begun for.
	fn least(&self) -> usize {
		(256 / self.lows.len()).max(1)
	}

	/// Three sums over all the places: of what `own` makes of the bits
	/// at a place, under the weight of the place. Each thread has some
	/// of the upper halves, and every lower half of each.
	fn weighed(&self, own: impl Fn([u128; 3]) -> [F; 3] + Sync) -> [F; 3] {
		let parts = par::ranges(self.highs.len(), self.least(), |upper| {
			let mut whole = [F::ZERO; 3];
			for high in upper {
				let mut part = [F::ZERO; 3];
				for (low, weight) in self.lows.iter().enumerate() {
					let own = own(self.taken(low + (high << self.split)));
					for (sum, own) in part.iter_mut().zip(own) {
						*sum += *weight * own;
					}
				}
				for (sum, part) in whole.iter_mut().zip(part) {
					*sum += self.highs[high] * part;
				}
			}
			whole
		});
		added(parts)
	}

	/// The first round. Nothing is set yet, and every value is a bit:
	/// so each of the three sums is the weights of the corners where a
	/// bit is one, and nothing is multiplied.
	fn of_bits(&self, inner: &[F]) -> [F; 3] {
		self.weighed(|[a, b, c]| {
			let even = u128::MAX / 3;
			let held = (a & b) ^ c;
			let rise = (a ^ a >> 1) & (b ^ b >> 1);
			let mut own = [F::ZERO; 3];
			for (sum, bits) in own.iter_mut().zip([held, held >> 1, rise]) {
				let mut left = bits & even;
				while left != 0 {
					*sum += inner[left.trailing_zeros() as usize / 2];
					left &= left - 1;
				}
			}
			own
		})
	}

	/// A round in which a value is the weights of two bits, or of
	/// four. There are then few values that the two of a product can
	/// be, together: sixteen pairs, or 256. So nothing is multiplied
	/// as the bits are gone over. For each corner within the bits
	/// taken together, the weight of the place is added to what is
	/// held for the pair that is found there; and at the end each pair
	/// is multiplied once, by all that is held for it.
	fn of_few(&self, round: usize, inner: &[F], so_far: &[[F; 256]]) -> [F; 3] {
		let width = 1usize << round;
		let (narrow, wide) = (1usize << width, 1usize << (2 * width));
		let run = (1u128 << width) - 1;
		// What is held for a corner: for each pair, at zero, at one,
		// and of what the two rise by; and for each value of the third
		// polynomial, at zero and at one.
		let each = 3 * wide + 2 * narrow;
		let parts = par::ranges(self.highs.len(), self.least(), |upper| {
			let mut all = vec![F::ZERO; inner.len() * each];
			let mut held = vec![F::ZERO; inner.len() * each];
			for high in upper {
				for (low, weight) in self.lows.iter().enumerate() {
					let [a, b, c] = self.taken(low + (high << self.split));
					for (corner, held) in held.chunks_exact_mut(each).enumerate() {
						let from = corner << (round + 1);
						let at =
							|bits: u128, one: usize| (bits >> (from + one * width) & run) as usize;
						let (a0, a1, b0, b1) = (at(a, 0), at(a, 1), at(b, 0), at(b, 1));
						held[a0 << width | b0] += *weight;
						held[wide + (a1 << width | b1)] += *weight;
						held[2 * wide + ((a0 ^ a1) << width | (b0 ^ b1))] += *weight;
						held[3 * wide + at(c, 0)] += *weight;
						held[3 * wide + narrow + at(c, 1)] += *weight;
					}
				}
				// The weights of the lower halves were added as they
				// are: the upper half's is put on all of them at once.
				for (all, held) in all.iter_mut().zip(&mut held) {
					*all += self.highs[high] * *held;
					*held = F::ZERO;
				}
			}
			all
		});
		let mut all = vec![F::ZERO; inner.len() * each];
		for part in parts {
			for (sum, more) in all.iter_mut().zip(part) {
				*sum += more;
			}
		}
		// Each pair, and each value alone, by what is held for it.
		let alone: Vec<F> = (0..narrow)
			.map(|bits| under_bits(so_far, bits as u128))
			.collect();
		let mut whole = [F::ZERO; 3];
		for (weight, held) in inner.iter().zip(all.chunks_exact(each)) {
			let mut own = [F::ZERO; 3];
			for (x, first) in alone.iter().enumerate() {
				for (y, second) in alone.iter().enumerate() {
					let (pair, product) = (x << width | y, *first * *second);
					for (side, sum) in own.iter_mut().enumerate() {
						*sum += product * held[side * wide + pair];
					}
				}
				own[0] += *first * held[3 * wide + x];
				own[1] += *first * held[3 * wide + narrow + x];
			}
			for (sum, own) in whole.iter_mut().zip(own) {
				*sum += *weight * own;
			}
		}
		whole
	}

	/// A round in which a value is the weights of eight bits: the
	/// products of every two such values are made once, and looked up.
	fn of_bytes(&self, inner: &[F], so_far: &[[F; 256]]) -> [F; 3] {
		let alone: Vec<F> = (0..256).map(|bits| under_bits(so_far, bits)).collect();
		let products = par::made(1 << 16, LEAST, |pair| alone[pair >> 8] * alone[pair & 0xff]);
		self.weighed(|[a, b, c]| {
			let mut own = [F::ZERO; 3];
			for (corner, weight) in inner.iter().enumerate() {
				let at = |bits: u128, one: usize| (bits >> (16 * corner + 8 * one)) as usize & 0xff;
				let (a0, a1, b0, b1) = (at(a, 0), at(a, 1), at(b, 0), at(b, 1));
				own[0] += *weight * (products[a0 << 8 | b0] + alone[at(c, 0)]);
				own[1] += *weight * (products[a1 << 8 | b1] + alone[at(c, 1)]);
				own[2] += *weight * products[(a0 ^ a1) << 8 | (b0 ^ b1)];
			}
			own
		})
	}

	/// A later round: each value is worked out from its bits, and the
	/// products are made as they are come to.
	fn of_runs(&self, round: usize, inner: &[F], so_far: &[[F; 256]]) -> [F; 3] {
		let width = 1u32 << round;
		let run = (1u128 << width) - 1;
		self.weighed(|[a, b, c]| {
			let mut own = [F::ZERO; 3];
			for (corner, weight) in inner.iter().enumerate() {
				let from = (corner as u32) << (round + 1);
				let at_zero = |bits: u128| under_bits(so_far, bits >> from & run);
				let at_one = |bits: u128| under_bits(so_far, bits >> (from + width) & run);
				let (f0, f1) = (at_zero(a), at_one(a));
				let (g0, g1) = (at_zero(b), at_one(b));
				own[0] += *weight * (f0 * g0 + at_zero(c));
				own[1] += *weight * (f1 * g1 + at_one(c));
				own[2] += *weight * ((f0 + f1) * (g0 + g1));
			}
			own
		})
	}
}

/// Proves what `a b + c` comes to over the cube, under the weights of
/// the point `under`: where `a`, `b` and `c` are three polynomials
/// whose every value on the cube is a bit, the bits 32 to a word and
/// the lowest first, and `sides` has a word of each together. It is
/// [`prove`], of the product of the first two and the third alone, and
/// gives what that gives: but the bits are not made elements, and of
/// the weights there are never more than the root of their number.
pub fn prove_bits(
	sides: &[[u32; 3]],
	under: &[F],
	transcript: &mut Transcript,
) -> (Vec<Round>, Vec<F>, Ends) {
	let variables = under.len();
	assert!(variables >= LOG_WORD, "less than a word");
	let words = 1usize << (variables - LOG_WORD);
	assert!(sides.len() == words, "polynomials of unlike variables");
	// The bits are taken some words at a time: as many as come to one
	// element when the first rounds are done. The weights of a corner
	// of the variables after those are the weight of its lower half
	// and that of its upper, each from a table of its own.
	let first = variables.min(CHUNK);
	let outer = &under[first..];
	let split = outer.len() / 2;
	let bits = Bits {
		sides,
		per: 1 << (first - LOG_WORD),
		lows: eq_table(&outer[..split]),
		split,
		highs: eq_table(&outer[split..]),
	};
	let mut rounds = Vec::with_capacity(variables);
	let mut point: Vec<F> = Vec::with_capacity(variables);
	for round in 0..first {
		// Within the bits taken together: the weights of the corners of
		// the variables after the round's own, and what a run of bits
		// comes to with the variables before it set.
		let inner = eq_table(&under[round + 1..first]);
		let so_far = by_bytes(&eq_table(&point));
		// The round's polynomial at zero and at one, and its highest
		// coefficient.
		let [at_zero, at_one, leading] = match round {
			0 => bits.of_bits(&inner),
			1 | 2 => bits.of_few(round, &inner, &so_far),
			3 => bits.of_bytes(&inner, &so_far),
			_ => bits.of_runs(round, &inner, &so_far),
		};
		let sent = [at_zero + at_one + leading, leading];
		transcript.absorb_elements(&sent);
		point.push(transcript.challenge());
		rounds.push(sent);
	}
	// The bits that were taken together are now one element: and the
	// rest is a sum as any other.
	let so_far = by_bytes(&eq_table(&point));
	let chunks = words / bits.per;
	let folded =
		|side: usize| par::made(chunks, 1024, |at| under_bits(&so_far, bits.taken(at)[side]));
	let sum = Sum {
		products: vec![(F::ONE, folded(0), folded(1))],
		singles: vec![(F::ONE, folded(2))],
	};
	let (rest, at, ends) = prove(sum, Some(outer), transcript);
	rounds.extend(rest);
	point.extend(at);
	(rounds, point, ends)
}

/// Checks the rounds `rounds` of a sumcheck over `variables` variables,
/// of a sum that is claimed to come to `claim`: under the weights of
/// the point `under`, if there is one. What is given is the point that
/// the challenges are and what the sum's `h` must be there for the
/// claim to be true, which is for whoever calls to check: until it
/// has, nothing is shown. There is nothing only if the rounds are not
/// as many as the variables.
///
/// It is written over any arithmetic and its transcript
/// ([`crate::alg`]): [`verify`] is this over the field's.
pub fn check<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	variables: usize,
	under: Option<&[A::V]>,
	claim: A::V,
	rounds: &[Round],
) -> Option<(Vec<A::V>, A::V)> {
	assert!(
		under.is_none_or(|z| z.len() == variables),
		"a point of another length"
	);
	if rounds.len() != variables {
		return None;
	}
	let mut claim = claim;
	let mut point = Vec::with_capacity(variables);
	for (round, sent) in rounds.iter().enumerate() {
		let sent = script.absorb_elements(alg, sent);
		let r = script.challenge(alg);
		// The coefficient that is not sent is what the claim makes it.
		let [c0, c1, c2] = match under {
			Some(z) => {
				let both = alg.add(&sent[0], &sent[1]);
				[
					alg.add_mul(&claim, &z[round], &both),
					sent[0].clone(),
					sent[1].clone(),
				]
			}
			None => [sent[0].clone(), alg.add(&claim, &sent[1]), sent[1].clone()],
		};
		let rest = alg.add_mul(&c1, &r, &c2);
		claim = alg.add_mul(&c0, &r, &rest);
		point.push(r);
	}
	Some((point, claim))
}

/// [`check`], over the field.
pub fn verify(
	variables: usize,
	under: Option<&[F]>,
	claim: F,
	rounds: &[Round],
	transcript: &mut Transcript,
) -> Option<(Vec<F>, F)> {
	check(&mut Field, transcript, variables, under, claim, rounds)
}

#[cfg(test)]
mod test {
	use crate::field::F;
	use crate::multilinear::{by_bytes, under_bits};
	use crate::multilinear::{eq_table, evaluate};
	use crate::random::Rng;
	use crate::sumcheck::{Ends, Sum, prove, prove_bits, verify};
	use crate::testing::elements;
	use crate::transcript::Transcript;

	/// A sum of `products` products and `singles` polynomials alone, of
	/// `variables` variables, and what each is multiplied through by.
	fn sum_of(seed: u8, variables: usize, products: usize, singles: usize) -> (Sum, Vec<F>) {
		let len = 1 << variables;
		let all = elements(seed, (2 * products + singles) * len + products + singles);
		let (scales, values) = all.split_at(products + singles);
		let mut tables = values.chunks(len).map(|table| table.to_vec());
		let mut sum = Sum::default();
		for scale in &scales[..products] {
			let (f, g) = (tables.next().unwrap(), tables.next().unwrap());
			sum.products.push((*scale, f, g));
		}
		for scale in &scales[products..] {
			sum.singles.push((*scale, tables.next().unwrap()));
		}
		(sum, scales.to_vec())
	}

	/// Polynomials of bits, of `variables` variables: three, of no
	/// pattern, of which the third is the first two multiplied if
	/// `holds`.
	fn bits_of(seed: u8, variables: usize, holds: bool) -> [Vec<u32>; 3] {
		let mut rng = Rng::from_seed(&[seed; 32]);
		let words = 1usize << (variables - 5);
		let mut of = |_| -> Vec<u32> {
			(0..words)
				.map(|_| u32::from_le_bytes(rng.bytes()))
				.collect()
		};
		let [a, b, mut c] = [0, 1, 2].map(&mut of);
		if holds {
			for ((c, a), b) in c.iter_mut().zip(&a).zip(&b) {
				*c = a & b;
			}
		}
		[a, b, c]
	}

	/// The bits `words`, an element to each.
	fn spread(words: &[u32]) -> Vec<F> {
		let bits = |word: u32| (0..32).map(move |bit| F(u128::from(word >> bit & 1)));
		words.iter().copied().flat_map(bits).collect()
	}

	#[test]
	fn sumcheck_bits() {
		// The sum of bits, kept as bits, is proven as it is with an
		// element to a bit: the same rounds, the same point, the same
		// ends. Whether or not the three are such that it is nothing.
		for (variables, holds) in [
			(5, true),
			(6, false),
			(7, true),
			(8, false),
			(11, true),
			(12, false),
		] {
			let [a, b, c] = bits_of(variables as u8, variables, holds);
			let under = elements(40 + variables as u8, variables);
			let sum = Sum {
				products: vec![(F::ONE, spread(&a), spread(&b))],
				singles: vec![(F::ONE, spread(&c))],
			};
			let (mut ours, mut theirs) = (Transcript::new(b"bits"), Transcript::new(b"bits"));
			let sides: Vec<[u32; 3]> = (0..a.len()).map(|at| [a[at], b[at], c[at]]).collect();
			let as_bits = prove_bits(&sides, &under, &mut ours);
			let as_elements = prove(sum, Some(&under), &mut theirs);
			assert_eq!(as_bits, as_elements, "{} variables", variables);
			assert_eq!(ours, theirs);
			// And it is taken, for what it comes to.
			let claim = match holds {
				true => F::ZERO,
				false => {
					let sum = Sum {
						products: vec![(F::ONE, spread(&a), spread(&b))],
						singles: vec![(F::ONE, spread(&c))],
					};
					total(&sum, Some(&under), variables)
				}
			};
			let mut checking = Transcript::new(b"bits");
			let (rounds, point, ends) = as_bits;
			let (at, left) =
				verify(variables, Some(&under), claim, &rounds, &mut checking).unwrap();
			assert_eq!(at, point);
			assert_eq!(left, Sum::value(&[F::ONE, F::ONE], &ends));
		}
	}

	#[test]
	fn sumcheck_by_bytes() {
		// The weights of the set bits of some bits, from tables: what
		// they are added one at a time.
		for len in [1usize, 2, 4, 8, 16, 128] {
			let weights = elements(len as u8, len);
			let tables = by_bytes(&weights);
			assert_eq!(tables.len(), len.div_ceil(8));
			let mut rng = Rng::from_seed(&[len as u8; 32]);
			for _ in 0..20 {
				let mut bits = u128::from_le_bytes(rng.bytes());
				if len < 128 {
					bits &= (1 << len) - 1;
				}
				let set = (0..len).filter(|at| bits >> at & 1 == 1);
				let slow = set.fold(F::ZERO, |sum, at| sum + weights[at]);
				assert_eq!(under_bits(&tables, bits), slow);
			}
			assert_eq!(under_bits(&tables, 0), F::ZERO);
		}
	}

	#[test]
	#[should_panic(expected = "less than a word")]
	fn sumcheck_bits_few() {
		prove_bits(&[], &[F::ONE; 4], &mut Transcript::new(b"bits"));
	}

	#[test]
	#[should_panic(expected = "polynomials of unlike variables")]
	fn sumcheck_bits_unlike() {
		prove_bits(&[[1, 1, 1]], &[F::ONE; 6], &mut Transcript::new(b"bits"));
	}

	/// What is summed, at the corner `at`.
	fn h(sum: &Sum, at: usize) -> F {
		let products = sum
			.products
			.iter()
			.map(|(scale, f, g)| *scale * f[at] * g[at]);
		let singles = sum.singles.iter().map(|(scale, l)| *scale * l[at]);
		products
			.chain(singles)
			.fold(F::ZERO, |sum, term| sum + term)
	}

	/// What `sum` comes to over the cube, corner by corner: under the
	/// weights of `under`, if there is one.
	fn total(sum: &Sum, under: Option<&[F]>, variables: usize) -> F {
		let weights = under.map(eq_table);
		let weight = |at: usize| weights.as_ref().map_or(F::ONE, |weights| weights[at]);
		(0..1 << variables).fold(F::ZERO, |total, at| total + weight(at) * h(sum, at))
	}

	/// The sum's polynomials at `point`.
	fn ends_at(sum: &Sum, point: &[F]) -> Ends {
		let pair = |(_, f, g): &(F, Vec<F>, Vec<F>)| [evaluate(f, point), evaluate(g, point)];
		Ends {
			products: sum.products.iter().map(pair).collect(),
			singles: sum
				.singles
				.iter()
				.map(|(_, l)| evaluate(l, point))
				.collect(),
		}
	}

	#[test]
	fn sumcheck_proves() {
		// Sums of every make-up, with weights and without, over from
		// no variables to five.
		for variables in 0..6 {
			for (products, singles) in [(1, 0), (0, 1), (2, 0), (1, 1), (3, 2)] {
				for weighed in [false, true] {
					let seed = (variables * 16 + products * 4 + singles) as u8;
					let (mut sum, scales) = sum_of(seed, variables, products, singles);
					assert_eq!(sum.variables(), variables);
					let z = elements(seed ^ 0x80, variables);
					let under = weighed.then_some(&z[..]);
					let claim = total(&sum, under, variables);

					let mut prover = Transcript::new(b"sum");
					let (rounds, point, ends) = prove(sum.clone(), under, &mut prover);
					assert_eq!(rounds.len(), variables);
					// The ends are the polynomials at the challenges.
					assert_eq!(ends, ends_at(&sum, &point));

					let mut verifier = Transcript::new(b"sum");
					let checked = verify(variables, under, claim, &rounds, &mut verifier);
					let (at, last) = checked.unwrap();
					assert_eq!(at, point);
					// The claim that is left is `h` at the challenges,
					// and no weight with it.
					assert_eq!(last, Sum::value(&scales, &ends), "{} variables", variables);
					// And the two have taken the same steps.
					assert_eq!(prover, verifier);
				}
			}
		}
	}

	#[test]
	fn sumcheck_rounds() {
		// What a round sends is two coefficients of the polynomial that
		// the round is of, which is known by its values at three
		// points: here at zero, at one, and at `x`.
		let (sum, _) = sum_of(1, 3, 2, 1);
		let z = elements(2, 3);
		for under in [None, Some(&z[..])] {
			let mut transcript = Transcript::new(b"round");
			let (rounds, _, _) = prove(sum.clone(), under, &mut transcript);
			// The first round's: the lowest variable is the lowest bit
			// of a corner, and the others are summed over, under their
			// weights where there are weights.
			let after = under.map(|z| eq_table(&z[1..]));
			let weight = |rest: usize| after.as_ref().map_or(F::ONE, |w| w[rest]);
			let fixed = |at: F| {
				// `h` with the lowest variable at `at`: each polynomial
				// is a line in it.
				let line = |table: &Vec<F>, rest: usize| {
					table[2 * rest] + at * (table[2 * rest] + table[2 * rest + 1])
				};
				(0..4).fold(F::ZERO, |total, rest| {
					let products = sum.products.iter();
					let products = products.map(|(s, f, g)| *s * line(f, rest) * line(g, rest));
					let singles = sum.singles.iter().map(|(s, l)| *s * line(l, rest));
					let h = products.chain(singles).fold(F::ZERO, |h, term| h + term);
					total + weight(rest) * h
				})
			};
			let (zero, one, two) = (fixed(F::ZERO), fixed(F::ONE), fixed(F(2)));
			// From those, the coefficients: `c0` is the value at zero,
			// and the three together are the value at one.
			let c0 = zero;
			let together = zero + one;
			// At `x`: `c0 + c1 x + c2 x^2`, with `c1 + c2` known.
			let x = F(2);
			let c2 = (two + c0 + together * x) * (x * x + x).inv();
			let c1 = together + c2;
			match under {
				None => assert_eq!(rounds[0], [c0, c2]),
				Some(_) => assert_eq!(rounds[0], [c1, c2]),
			}
		}
	}

	#[test]
	fn sumcheck_false() {
		// A claim that is not what the sum comes to leaves, at the end,
		// a claim that is not `h` at the challenges: whatever the
		// prover does, short of guessing a challenge.
		for weighed in [false, true] {
			let (sum, scales) = sum_of(3, 4, 2, 1);
			let z = elements(4, 4);
			let under = weighed.then_some(&z[..]);
			let claim = total(&sum, under, 4);
			let (rounds, _, ends) = prove(sum.clone(), under, &mut Transcript::new(b"sum"));
			let last = |claim: F, rounds: &[[F; 2]]| {
				let mut verifier = Transcript::new(b"sum");
				let (point, last) = verify(4, under, claim, rounds, &mut verifier).unwrap();
				(last, Sum::value(&scales, &ends_at(&sum, &point)))
			};
			let (left, wanted) = last(claim, &rounds);
			assert_eq!(left, wanted);
			assert_eq!(wanted, Sum::value(&scales, &ends));
			// Another claim, with the honest rounds.
			let (left, wanted) = last(claim + F::ONE, &rounds);
			assert_ne!(left, wanted);
			// The true claim, with any one coefficient of any round
			// another than it was.
			for round in 0..4 {
				for which in 0..2 {
					let mut altered = rounds.clone();
					altered[round][which] += F(5);
					let (left, wanted) = last(claim, &altered);
					assert_ne!(left, wanted, "round {} coefficient {}", round, which);
				}
			}
		}
	}

	#[test]
	fn sumcheck_rounds_counted() {
		// Rounds that are not as many as the variables are no proof.
		let (sum, _) = sum_of(5, 3, 1, 0);
		let (rounds, _, _) = prove(sum, None, &mut Transcript::new(b"sum"));
		let mut verifier = Transcript::new(b"sum");
		assert!(verify(3, None, F::ONE, &rounds[..2], &mut verifier).is_none());
		assert!(verify(2, None, F::ONE, &rounds, &mut verifier).is_none());
		assert!(verify(4, None, F::ONE, &rounds, &mut verifier).is_none());
		// And nothing was taken into the transcript for them.
		assert_eq!(verifier, Transcript::new(b"sum"));
	}

	#[test]
	fn sumcheck_value() {
		// What is summed, from its polynomials at a point.
		let ends = Ends {
			products: vec![[F(2), F(3)], [F(4), F(5)]],
			singles: vec![F(7)],
		};
		let scales = [F(1), F(2), F(3)];
		let expected = F(2) * F(3) + F(2) * F(4) * F(5) + F(3) * F(7);
		assert_eq!(Sum::value(&scales, &ends), expected);
		assert_eq!(Sum::value(&[], &Ends::default()), F::ZERO);
	}

	#[test]
	#[should_panic(expected = "nothing to sum")]
	fn sumcheck_nothing() {
		Sum::default().variables();
	}

	#[test]
	#[should_panic(expected = "polynomials of unlike variables")]
	fn sumcheck_unlike() {
		let mut sum = Sum::default();
		sum.products
			.push((F::ONE, vec![F::ONE; 4], vec![F::ONE; 2]));
		sum.variables();
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn sumcheck_prove_point() {
		let (sum, _) = sum_of(6, 2, 1, 0);
		prove(sum, Some(&[F::ONE]), &mut Transcript::new(b"sum"));
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn sumcheck_verify_point() {
		verify(
			2,
			Some(&[F::ONE]),
			F::ONE,
			&[],
			&mut Transcript::new(b"sum"),
		);
	}
}
