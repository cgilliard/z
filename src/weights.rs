//! What a circuit's checks come to, as sums over the bits of a row's
//! words: the step between a claim about what a circuit computes and a
//! claim about the words that are committed to.
//!
//! Everything that a circuit says is said of things made from words by
//! XOR and by adding in the field: the three sides of a constraint,
//! the three of a multiplication, what is sent and received on the
//! bus ([`crate::circuit`]). In this field those are one operation, and
//! a bit is an element that is zero or one. So each such thing, under
//! whatever weights a proof has come to put on it, is a sum of the
//! bits of the words that it names, each bit multiplied by an element
//! that follows from the circuit and the weights and from nothing
//! else: with a constant. Those elements are a [`Weights`]. There is
//! one for each bit of a row's words, of the row before's, of the
//! program's and of the public values.
//!
//! So a claim about one of those things, at a point, is a claim that
//! the rows' bits, under the weights and the rows under the point's,
//! come to so much: which the proof goes on from
//! ([`crate::argument`]). Whoever proves and whoever checks make the
//! same weights, by the same code.
//!
//! # At a point, without the whole
//!
//! Whoever proves needs the weights, all of them. Whoever checks needs
//! less: what the weights are, as a polynomial of which bit and which
//! word, at one point; and what the sum has that is the same on every
//! row. A [`Form`] is a check's side as that is had: it goes through
//! the circuit a word at a time and adds each word's part, with a
//! product for each word that a constraint names. It is written over
//! any arithmetic ([`crate::alg`]), since a verifier that is tables
//! does this as one that is a program does.
//!
//! # The bits of a word
//!
//! The bit `bit` of the word `word` is at the place `32 word + bit`. A
//! term of a constraint reads a word turned, and perhaps first moved
//! up a bit: so the bit `j` of what it gives is some other bit of the
//! word, or none, and it is that bit which takes the weight of `j`.

use crate::alg::Alg;
use crate::circuit::{Circuit, Constraint, Expr, Mul, Source, Sum, Term};
use crate::field::F;
use std::collections::BTreeMap;

/// How many bits a word has.
pub const WORD: usize = 32;

/// The least power of two that is `count` or more, as a power: what a
/// list of `count` things is filled out to.
pub fn log_of(count: usize) -> usize {
	count.next_power_of_two().trailing_zeros() as usize
}

/// An element for each bit that a row can name, and a constant: a sum
/// over those bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weights {
	/// For the bits of the row's own words.
	pub row: Vec<F>,
	/// For those of the row before.
	pub before: Vec<F>,
	/// For those of the program's words at the row.
	pub program: Vec<F>,
	/// For those of the public values.
	pub public: Vec<F>,
	pub constant: F,
}

impl Weights {
	/// Weights that are all nothing, for the rows of `circuit`.
	pub fn none(circuit: &Circuit) -> Self {
		Self {
			row: vec![F::ZERO; WORD << circuit.log_cols],
			before: vec![F::ZERO; WORD << circuit.log_cols],
			program: vec![F::ZERO; WORD * circuit.program_cols],
			public: vec![F::ZERO; WORD * circuit.public_words],
			constant: F::ZERO,
		}
	}

	/// The weights of the bits of the words of `source`.
	fn of(&mut self, source: Source) -> &mut Vec<F> {
		match source {
			Source::Row => &mut self.row,
			Source::Before => &mut self.before,
			Source::Program => &mut self.program,
			Source::Public => &mut self.public,
		}
	}

	/// Adds the bits of `expr`, the bit `j` under `scale` times
	/// `bits[j]`.
	pub fn add_expr(&mut self, expr: &Expr, scale: F, bits: &[F]) {
		// The weight of each bit of what the expression gives: made
		// once, since every word of it takes the same.
		let scaled: Vec<F> = bits.iter().map(|weight| scale * *weight).collect();
		self.constant += over(&scaled, expr.constant);
		for term in &expr.terms {
			let weights = self.of(term.source);
			for (j, weight) in scaled.iter().enumerate() {
				// The bit `j` of the word once turned is the bit this
				// many places up, round the top: and of a word that was
				// moved up first, the bit below that, if there is one.
				let turned = (j + term.rot as usize) % WORD;
				let bit = match term.shifted {
					false => Some(turned),
					true => turned.checked_sub(1),
				};
				if let Some(bit) = bit {
					weights[WORD * term.word + bit] += *weight;
				}
			}
		}
	}

	/// Adds the element that `sum` is, under `scale`.
	pub fn add_sum(&mut self, sum: &Sum, scale: F) {
		self.constant += scale * sum.constant;
		for element in &sum.elements {
			let weights = self.of(element.source);
			// The bit `bit` of an element's word `i` is `x` to the
			// power of its place among the element's bits.
			for at in 0..WORD * element.words {
				weights[WORD * element.word + at] += scale * F(1 << at);
			}
		}
	}

	/// Adds `other`, all of it under `scale`.
	pub fn add(&mut self, other: &Weights, scale: F) {
		let pairs = [
			(&mut self.row, &other.row),
			(&mut self.before, &other.before),
			(&mut self.program, &other.program),
			(&mut self.public, &other.public),
		];
		for (ours, theirs) in pairs {
			for (weight, more) in ours.iter_mut().zip(theirs) {
				*weight += scale * *more;
			}
		}
		self.constant += scale * other.constant;
	}

	/// What the sum comes to on a row, when `word` gives each word that
	/// the row can name.
	pub fn value(&self, word: impl Fn(Source, usize) -> u32) -> F {
		let sources = [
			(Source::Row, &self.row),
			(Source::Before, &self.before),
			(Source::Program, &self.program),
			(Source::Public, &self.public),
		];
		let mut value = self.constant;
		for (source, weights) in sources {
			for (at, bits) in weights.chunks_exact(WORD).enumerate() {
				value += over(bits, word(source, at));
			}
		}
		value
	}

	/// The part of the sum that is the same on every row: the constant,
	/// and what the public values `public` come to.
	pub fn fixed(&self, public: &[u32]) -> F {
		let words = self.public.chunks_exact(WORD).zip(public);
		words.fold(self.constant, |value, (bits, word)| {
			value + over(bits, *word)
		})
	}
}

/// The sum of `weights` over the bits that `word` has.
pub fn over(weights: &[F], word: u32) -> F {
	let (mut sum, mut left) = (F::ZERO, word);
	while left != 0 {
		sum += weights[left.trailing_zeros() as usize];
		left &= left - 1;
	}
	sum
}

/// The sides of a constraint, in the order they are proven in.
pub const SIDES: [fn(&Constraint) -> &Expr; 3] = [|c| &c.a, |c| &c.b, |c| &c.c];

/// The sides of a multiplication, in the order they are proven in.
pub const FACTORS: [fn(&Mul) -> &Sum; 3] = [|m| &m.x, |m| &m.y, |m| &m.z];

/// The sum that one side of all the constraints of `circuit` is: the
/// bit `j` of the side `side` of the constraint `k`, under `each[k]`
/// times `bits[j]`.
pub fn of_constraints(
	circuit: &Circuit,
	side: fn(&Constraint) -> &Expr,
	each: &[F],
	bits: &[F],
) -> Weights {
	let mut weights = Weights::none(circuit);
	for (constraint, scale) in circuit.constraints.iter().zip(each) {
		weights.add_expr(side(constraint), *scale, bits);
	}
	weights
}

/// The sum that one side of all the multiplications of `circuit` is:
/// the side `side` of the multiplication `l`, under `each[l]`.
pub fn of_muls(circuit: &Circuit, side: fn(&Mul) -> &Sum, each: &[F]) -> Weights {
	let mut weights = Weights::none(circuit);
	for (mul, scale) in circuit.muls.iter().zip(each) {
		weights.add_sum(side(mul), *scale);
	}
	weights
}

/// What one of `lists` is on the bus, as one element: `gamma`, and
/// each of its elements under a power of `alpha`, the first under
/// one. A list of nothing but zeros is `gamma`.
///
/// Nothing of it says how long the list is: a list, and the same list
/// with zeros after it, are one element, and a list of zeros is the
/// element of no list at all. So the circuits that are proven together
/// are to be such that no two lists of different lengths can be the
/// same but for zeros: which they are where the first word of every
/// list is its kind, never nothing in a list that is something, and
/// all the lists of a kind are of one length ([`crate::ask`]), or
/// where every list is of one length. Tests hold the circuits of a
/// chain's proofs to that (`leaf::test::kinds_hold`,
/// `node::test::node_lists`): the bus itself does not.
///
/// The sum that is given is that of all the lists, the list `s` under
/// `each[s]`: where `each` is for more lists than there are, and comes
/// to one in all, as the weights of a point do.
pub fn of_bus(circuit: &Circuit, lists: &[Vec<Sum>], each: &[F], gamma: F, alpha: F) -> Weights {
	let mut weights = Weights::none(circuit);
	// Every list has `gamma`, those that are not there too: and the
	// weights of them all come to one.
	weights.constant = gamma;
	for (list, scale) in lists.iter().zip(each) {
		let mut power = *scale;
		for sum in list {
			weights.add_sum(sum, power);
			power *= alpha;
		}
	}
	weights
}

/// What the list `list` is on the bus, on a row, as one element.
pub fn fingerprint(list: &[Sum], gamma: F, alpha: F, word: impl Fn(Source, usize) -> u32) -> F {
	let mut power = F::ONE;
	let mut value = gamma;
	for sum in list {
		value += power * sum.value(&word);
		power *= alpha;
	}
	value
}

/// The bit of a word that the bit `j` of the term `term` is, if it is
/// one: the word turned, and perhaps first moved up.
fn bit_of(term: &Term, j: usize) -> Option<usize> {
	let turned = (j + term.rot as usize) % WORD;
	match term.shifted {
		false => Some(turned),
		true => turned.checked_sub(1),
	}
}

/// One side of a check, with the weights that a proof has come to put
/// on it: as whoever checks has it, to work out what its weights are at
/// a point.
pub enum Form<'a, V> {
	/// A side of the constraints: the bit `j` of that side of the
	/// constraint `k`, under `each[k]` times `bits[j]`.
	Constraint {
		side: fn(&Constraint) -> &Expr,
		each: Vec<V>,
		bits: Vec<V>,
	},
	/// A side of the multiplications: that of the multiplication `l`,
	/// under `each[l]`.
	Mul {
		side: fn(&Mul) -> &Sum,
		each: Vec<V>,
	},
	/// What is sent on the bus, or what is received: the list `s`, made
	/// one element by `gamma` and `alpha`, under `each[s]`.
	Bus {
		lists: &'a [Vec<Sum>],
		each: Vec<V>,
		gamma: V,
		alpha: V,
	},
}

impl<V: Clone> Form<'_, V> {
	/// What the sum has that is the same on every row: its constant,
	/// and what the public values come to, when `public` has a value
	/// for each word of them.
	pub fn fixed<A: Alg<V = V>>(&self, alg: &mut A, circuit: &Circuit, public: &[V]) -> V {
		match self {
			Form::Constraint { side, each, bits } => {
				let mut fixed = alg.zero();
				for (constraint, scale) in circuit.constraints.iter().zip(each) {
					let expr = side(constraint);
					let mut own = alg.zero();
					for (j, weight) in bits.iter().enumerate() {
						if expr.constant >> j & 1 == 1 {
							own = alg.add(&own, weight);
						}
					}
					for term in expr
						.terms
						.iter()
						.filter(|term| term.source == Source::Public)
					{
						// A public value that a constraint reads is read
						// by its bits, which not every arithmetic has.
						let word = alg.bits(&public[term.word]);
						let word = word.expect("public values that are read by their bits");
						for (j, weight) in bits.iter().enumerate() {
							if let Some(bit) = bit_of(term, j) {
								own = alg.add_mul(&own, weight, &word[bit]);
							}
						}
					}
					fixed = alg.add_mul(&fixed, scale, &own);
				}
				fixed
			}
			Form::Mul { side, each } => {
				let mut fixed = alg.zero();
				for (mul, scale) in circuit.muls.iter().zip(each) {
					let own = sum_fixed(alg, side(mul), public);
					fixed = alg.add_mul(&fixed, scale, &own);
				}
				fixed
			}
			Form::Bus {
				lists,
				each,
				gamma,
				alpha,
			} => {
				let mut fixed = gamma.clone();
				for (list, scale) in lists.iter().zip(each) {
					let mut power = scale.clone();
					for sum in list {
						let own = sum_fixed(alg, sum, public);
						fixed = alg.add_mul(&fixed, &power, &own);
						power = alg.mul(&power, alpha);
					}
				}
				fixed
			}
		}
	}

	/// The weights of the bits of the words of `source`, as a
	/// polynomial of which bit and which word, at a point: `bit` is the
	/// weights of the point at each bit, and `word` at each word.
	pub fn at<A: Alg<V = V>>(
		&self,
		alg: &mut A,
		circuit: &Circuit,
		source: Source,
		bit: &[V],
		word: &[V],
	) -> V {
		match self {
			Form::Constraint { side, each, bits } => {
				// The words of a constraint that are turned one way are
				// added, two to a step, before anything is multiplied:
				// and what each way has, over all the constraints, is
				// multiplied by what that way is once. So a word that a
				// constraint names costs half a step, and not a product.
				let (one, nothing) = (alg.one(), alg.zero());
				let mut ways: BTreeMap<(bool, u32), V> = BTreeMap::new();
				for (constraint, scale) in circuit.constraints.iter().zip(each) {
					let mut named: BTreeMap<(bool, u32), Vec<&V>> = BTreeMap::new();
					let terms = side(constraint).terms.iter();
					for term in terms.filter(|term| term.source == source) {
						let way = (term.shifted, term.rot);
						named.entry(way).or_default().push(&word[term.word]);
					}
					for (way, words) in named {
						let mut sum = nothing.clone();
						for two in words.chunks(2) {
							let second = two.get(1).copied().unwrap_or(&nothing);
							sum = alg.fused(two[0], second, F::ZERO, &one, &sum);
						}
						let so_far = ways.entry(way).or_insert_with(|| nothing.clone());
						*so_far = alg.add_mul(so_far, scale, &sum);
					}
				}
				// What a word that is turned one way has, whichever
				// word it is.
				let mut at = alg.zero();
				for ((shifted, rot), sum) in ways {
					let term = Term {
						source,
						word: 0,
						shifted,
						rot,
					};
					let mut turned = alg.zero();
					for (j, weight) in bits.iter().enumerate() {
						if let Some(place) = bit_of(&term, j) {
							turned = alg.add_mul(&turned, weight, &bit[place]);
						}
					}
					at = alg.add_mul(&at, &sum, &turned);
				}
				at
			}
			Form::Mul { side, each } => {
				let places = places(alg, bit);
				let mut at = alg.zero();
				for (mul, scale) in circuit.muls.iter().zip(each) {
					let own = sum_at(alg, side(mul), source, word, &places);
					at = alg.add_mul(&at, scale, &own);
				}
				at
			}
			Form::Bus {
				lists, each, alpha, ..
			} => {
				let places = places(alg, bit);
				let mut at = alg.zero();
				for (list, scale) in lists.iter().zip(each) {
					let mut power = scale.clone();
					for sum in list {
						let own = sum_at(alg, sum, source, word, &places);
						at = alg.add_mul(&at, &power, &own);
						power = alg.mul(&power, alpha);
					}
				}
				at
			}
		}
	}
}

/// What a list that a table sends of its public values is on the bus,
/// as one element ([`fingerprint`]): when `public` has a value for
/// each word of them.
pub fn fingerprint_of<A: Alg>(
	alg: &mut A,
	list: &[Sum],
	gamma: &A::V,
	alpha: &A::V,
	public: &[A::V],
) -> A::V {
	let mut power = alg.one();
	let mut value = gamma.clone();
	for sum in list {
		let own = sum_fixed(alg, sum, public);
		value = alg.add_mul(&value, &power, &own);
		power = alg.mul(&power, alpha);
	}
	value
}

/// What each of the four words of an element has, at the point whose
/// weights of the bits are `bit`: its bits are `x` to the powers of
/// their places among the element's.
fn places<A: Alg>(alg: &mut A, bit: &[A::V]) -> Vec<A::V> {
	let mut first = alg.zero();
	for (at, weight) in bit.iter().enumerate() {
		let scaled = alg.scale(weight, F(1 << at));
		first = alg.add(&first, &scaled);
	}
	(0..4)
		.map(|word| alg.scale(&first, F(1 << (WORD * word))))
		.collect()
}

/// The part of `sum` that is words of `source`, at a point: `word` is
/// the weights of the point at each word, and `places` what each word
/// of an element has.
fn sum_at<A: Alg>(alg: &mut A, sum: &Sum, source: Source, word: &[A::V], places: &[A::V]) -> A::V {
	let mut at = alg.zero();
	for element in sum
		.elements
		.iter()
		.filter(|element| element.source == source)
	{
		for (i, place) in places.iter().enumerate().take(element.words) {
			at = alg.add_mul(&at, &word[element.word + i], place);
		}
	}
	at
}

/// The part of `sum` that is the same on every row: its constant, and
/// its public values.
fn sum_fixed<A: Alg>(alg: &mut A, sum: &Sum, public: &[A::V]) -> A::V {
	let mut fixed = alg.constant(sum.constant);
	for element in sum
		.elements
		.iter()
		.filter(|element| element.source == Source::Public)
	{
		for i in 0..element.words {
			let word = alg.scale(&public[element.word + i], F(1 << (WORD * i)));
			fixed = alg.add(&fixed, &word);
		}
	}
	fixed
}

#[cfg(test)]
mod test {
	use crate::alg::Field;
	use crate::circuit::{Circuit, Ctx, Expr, Source, Sum, Symbolic};
	use crate::field::F;
	use crate::multilinear::eq_table;
	use crate::multilinear::evaluate;
	use crate::random::Rng;
	use crate::testing::elements;
	use crate::weights::{
		FACTORS, Form, SIDES, WORD, Weights, fingerprint, fingerprint_of, log_of, of_bus,
		of_constraints, of_muls, over,
	};

	/// A circuit that names words every way that one can be named: of
	/// eight words a row, two of the program and two public.
	fn circuit() -> Circuit {
		let mut c = Symbolic::new();
		let (a, b) = (c.free(), c.free());
		let before = c.of(Source::Before, 1);
		let program = c.of(Source::Program, 1);
		let public = c.of(Source::Public, 0);
		let sum = c.add(&a, &b);
		let and = c.and(&sum.rotr(7), &before.xor(&program));
		let kept = c.checkpoint(&and.xor(&public).xor(&Expr::constant(0x8000_0401)));
		let more = c.add(&kept, &a.rotr(31));
		c.zero(&more.xor(&more));
		let (first, second) = (c.place(&a), c.place(&kept));
		let whole = Sum::of(Source::Row, first, 4);
		let half = Sum::of(Source::Before, second, 2).plus(&Sum::constant(F(9)));
		let fixed = Sum::of(Source::Program, 0, 2).plus(&Sum::of(Source::Public, 1, 1));
		c.mul(whole.clone(), half.clone(), fixed.clone());
		c.mul(half.clone(), fixed.clone(), whole.clone().plus(&half));
		c.send(vec![fixed.clone(), whole.clone()]);
		c.send(vec![half.clone()]);
		c.send(vec![whole.clone(), half.clone(), fixed.clone()]);
		c.receive(vec![half, fixed]);
		c.finish(2, 2)
	}

	/// Words of no pattern for a row, the row before it, its program
	/// and the public values, and what gives each by its name.
	fn row(seed: u8) -> impl Fn(Source, usize) -> u32 {
		let mut rng = Rng::from_seed(&[seed; 32]);
		let words: Vec<u32> = (0..20).map(|_| u32::from_le_bytes(rng.bytes())).collect();
		move |source, word| match source {
			Source::Row => words[word],
			Source::Before => words[8 + word],
			Source::Program => words[16 + word],
			Source::Public => words[18 + word],
		}
	}

	#[test]
	fn weights_log_of() {
		let logs: Vec<usize> = [0, 1, 2, 3, 4, 5, 448, 512, 513].map(log_of).to_vec();
		assert_eq!(logs, [0, 0, 1, 2, 2, 3, 9, 9, 10]);
	}

	#[test]
	fn weights_over() {
		let weights = elements(1, 32);
		assert_eq!(over(&weights, 0), F::ZERO);
		assert_eq!(over(&weights, 1 << 5), weights[5]);
		assert_eq!(
			over(&weights, 0x8000_0003),
			weights[0] + weights[1] + weights[31]
		);
	}

	#[test]
	fn weights_constraints() {
		// A side of all the constraints, under the weights of a point,
		// is on any row the bits of that side of each, under them.
		let circuit = circuit();
		assert_eq!(circuit.constraints.len(), 5);
		let each = eq_table(&elements(2, 3));
		let bits = eq_table(&elements(3, 5));
		for (which, side) in SIDES.into_iter().enumerate() {
			let weights = of_constraints(&circuit, side, &each, &bits);
			for seed in 0..4 {
				let word = row(seed);
				let mut direct = F::ZERO;
				for (constraint, scale) in circuit.constraints.iter().zip(&each) {
					let value = side(constraint).value(&word);
					direct += *scale * over(&bits, value);
				}
				assert_eq!(weights.value(&word), direct, "side {} row {}", which, seed);
			}
		}
	}

	#[test]
	fn weights_terms() {
		// A word turned, and one that is moved up first: each bit of
		// what is given is the bit of the word that it is.
		let bits = eq_table(&elements(4, 5));
		for rot in [0, 1, 7, 31] {
			for shifted in [false, true] {
				let mut expr = Expr::word(Source::Row, 2);
				expr.terms[0].shifted = shifted;
				let expr = expr.rotr(rot);
				let mut weights = Weights::none(&circuit());
				weights.add_expr(&expr, F(5), &bits);
				for bit in 0..32 {
					let word = |_, at: usize| if at == 2 { 1u32 << bit } else { 0 };
					let value = expr.value(word);
					assert_eq!(weights.value(word), F(5) * over(&bits, value));
					// One bit of the word is one bit of what is given,
					// or none: the highest, when it is moved up.
					assert_eq!(value.count_ones(), u32::from(!(shifted && bit == 31)));
				}
			}
		}
	}

	#[test]
	fn weights_muls() {
		let circuit = circuit();
		let each = eq_table(&elements(5, 1));
		for (which, side) in FACTORS.into_iter().enumerate() {
			let weights = of_muls(&circuit, side, &each);
			for seed in 0..4 {
				let word = row(seed);
				let muls = circuit.muls.iter().zip(&each);
				let direct = muls.fold(F::ZERO, |sum, (mul, scale)| {
					sum + *scale * side(mul).value(&word)
				});
				assert_eq!(weights.value(&word), direct, "side {} row {}", which, seed);
			}
		}
	}

	#[test]
	fn weights_bus() {
		// The lists that are sent, three of them, under the weights of
		// a point of four places: the place that has no list is as a
		// list of zeros, which is `gamma`.
		let circuit = circuit();
		let each = eq_table(&elements(6, 2));
		let (gamma, alpha) = (F(0x1234_5678_9abc), F(0xfedc_ba98));
		for lists in [&circuit.sends, &circuit.receives] {
			let weights = of_bus(&circuit, lists, &each, gamma, alpha);
			for seed in 0..4 {
				let word = row(seed);
				let mut direct = F::ZERO;
				for (s, scale) in each.iter().enumerate() {
					let list = lists.get(s).map_or(&[][..], |list| &list[..]);
					direct += *scale * fingerprint(list, gamma, alpha, &word);
				}
				assert_eq!(weights.value(&word), direct, "row {}", seed);
			}
		}
		// A list is `gamma` and its elements under the powers of
		// `alpha`: and one that is all zeros is `gamma` alone.
		let word = row(7);
		let list = &circuit.sends[0];
		let (first, second) = (list[0].value(&word), list[1].value(&word));
		assert_eq!(
			fingerprint(list, gamma, alpha, &word),
			gamma + first + alpha * second
		);
		assert_eq!(fingerprint(&[], gamma, alpha, &word), gamma);
		let nothing = vec![Sum::of(Source::Row, 0, 4), Sum::of(Source::Row, 4, 2)];
		assert_eq!(fingerprint(&nothing, gamma, alpha, |_, _| 0), gamma);
	}

	/// That `form` is `weights`, as whoever checks has it: the same at
	/// a point, for the words of each kind, and the same in what does
	/// not go by the row.
	fn same(circuit: &Circuit, form: &Form<F>, weights: &Weights, seed: u8) {
		let alg = &mut Field;
		let word = row(seed);
		let public = [
			F(word(Source::Public, 0).into()),
			F(word(Source::Public, 1).into()),
		];
		let words = [word(Source::Public, 0), word(Source::Public, 1)];
		assert_eq!(form.fixed(alg, circuit, &public), weights.fixed(&words));
		let sources = [
			(Source::Row, &weights.row),
			(Source::Before, &weights.before),
			(Source::Program, &weights.program),
		];
		for (source, dense) in sources {
			let point = elements(seed ^ 0x40, 5 + log_of(dense.len() / WORD));
			let (bit, word) = (eq_table(&point[..5]), eq_table(&point[5..]));
			let at = form.at(alg, circuit, source, &bit, &word);
			assert_eq!(at, evaluate(dense, &point), "{:?}", source);
		}
	}

	#[test]
	fn weights_forms() {
		// A side of a check, as whoever checks has it, is the weights
		// that whoever proves makes: at any point.
		let circuit = circuit();
		let bits = eq_table(&elements(20, 5));
		let each = eq_table(&elements(21, 3));
		for (seed, side) in SIDES.into_iter().enumerate() {
			let weights = of_constraints(&circuit, side, &each, &bits);
			let form = Form::Constraint {
				side,
				each: each.clone(),
				bits: bits.clone(),
			};
			same(&circuit, &form, &weights, seed as u8);
		}
		let each = eq_table(&elements(22, 1));
		for (seed, side) in FACTORS.into_iter().enumerate() {
			let weights = of_muls(&circuit, side, &each);
			let form = Form::Mul {
				side,
				each: each.clone(),
			};
			same(&circuit, &form, &weights, 10 + seed as u8);
		}
		let each = eq_table(&elements(23, 2));
		let (gamma, alpha) = (F(0x7777_1234), F(0xabcd_0000_1111));
		for (seed, lists) in [&circuit.sends, &circuit.receives].into_iter().enumerate() {
			let weights = of_bus(&circuit, lists, &each, gamma, alpha);
			let form = Form::Bus {
				lists,
				each: each.clone(),
				gamma,
				alpha,
			};
			same(&circuit, &form, &weights, 20 + seed as u8);
		}
	}

	#[test]
	fn weights_fingerprint_of() {
		// A list of public values, as one element: by the values as
		// whoever checks has them, a value for each word.
		let list = vec![
			Sum::constant(F(7)),
			Sum::of(Source::Public, 0, 2),
			Sum::of(Source::Public, 1, 1).plus(&Sum::constant(F(3))),
		];
		let word = row(30);
		let public = [
			F(word(Source::Public, 0).into()),
			F(word(Source::Public, 1).into()),
		];
		let (gamma, alpha) = (F(0x55_0000_aaaa), F(0x1234_5678_9abc_def0));
		let made = fingerprint_of(&mut Field, &list, &gamma, &alpha, &public);
		assert_eq!(made, fingerprint(&list, gamma, alpha, &word));
		assert_eq!(
			fingerprint_of(&mut Field, &[], &gamma, &alpha, &public),
			gamma
		);
	}

	#[test]
	fn weights_add_and_fixed() {
		let circuit = circuit();
		let bits = eq_table(&elements(8, 5));
		let a = of_constraints(&circuit, SIDES[0], &eq_table(&elements(9, 3)), &bits);
		let b = of_muls(&circuit, FACTORS[2], &eq_table(&elements(10, 1)));
		let mut both = a.clone();
		both.add(&b, F(11));
		let word = row(12);
		assert_eq!(both.value(&word), a.value(&word) + F(11) * b.value(&word));
		// What is the same on every row is the constant and the public
		// values: the rest is what the other words bring.
		let public = [word(Source::Public, 0), word(Source::Public, 1)];
		let rest = |source, at| match source {
			Source::Public => 0,
			other => word(other, at),
		};
		let without = Weights {
			constant: F::ZERO,
			..both.clone()
		};
		assert_eq!(both.fixed(&public) + without.value(rest), both.value(&word));
		assert_eq!(Weights::none(&circuit).value(&word), F::ZERO);
		assert_eq!(Weights::none(&circuit).row.len(), WORD * 8);
	}
}
