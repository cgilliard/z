//! The chains of a one-time signature, as a table: each chain taken
//! from where the signature has it to its end, and the ends taken in
//! to the one hash that stands for the one-time key
//! ([`crate::signature`]). It is done for whoever asks
//! ([`crate::ask`]), and asks in its turn: every hash is the
//! compression table's to make ([`crate::compression`]).
//!
//! # The rows of a signature
//!
//! Sixteen rows a chain, and 67 chains: fifteen rows for the steps that
//! a chain has, and one that takes its end in. A row asks for a
//! compression only where there is a step to do. A chain's digit says
//! where the signature has it: the rows before that do nothing, the
//! row at it has the signature's value, and each row after has what
//! the row before was given. A digit of fifteen has no step, and the
//! signature's value is the end.
//!
//! So a signature is 1,072 rows here, and of compressions only as many
//! as its digits leave to do: some 570, and never more than 1,072.
//!
//! # What holds a row to its place
//!
//! There is no program: the prover says where a signature begins and
//! ends, and a row is held by the row before.
//!
//! - **Which row of a chain.** A word has one bit, which moves up two
//!   places a row and so is where it was after sixteen: at the bottom
//!   it is a chain's first row, at the bit thirty the row that takes
//!   the end in. That word is also what a step's tweak says the step
//!   is.
//! - **Which chain.** A count, one more at each chain's first row.
//!   The last row of a signature is where it is 66 and the end is
//!   taken in.
//! - **The digit.** What is signed is 64 digits, and three more that
//!   whoever makes the rows gives: all together are moved down four
//!   bits at each chain's first row, and the chain's digit is the
//!   lowest. A row is in use from the row whose number in its chain is
//!   the digit, and not before: and once in use, it is to the chain's
//!   end.
//! - **The check.** What each of the first 64 digits is short of
//!   fifteen is added up, and at the last row is what the three were
//!   given as.
//!
//! The last row receives the list that says the signature's chains:
//! whose key, which leaf, what was signed, and the hash of the
//! one-time key that the ends come to. What a signature *is* (the
//! value that each chain is entered with) is said nowhere: any values
//! come to some one-time key, and it is for whoever asked to find it
//! to be the right one.

use crate::ask::{self, CHAINS as KIND, COMPRESSION};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::compression::{Call, Compressions};
use crate::field::F;
use crate::hash::Digest;
use crate::signature::{CHAIN, CHAINS, END, MARKER, STEPS, digits, tweak};

/// The flags of a hash of one block that is all of what is hashed.
const FLAGS: u32 = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;

/// How many rows a chain is: its steps, and the taking in of its end.
const ROWS: usize = STEPS + 1;

/// Where the words of a row are that the row after reads, or a list
/// names: they are the first of the row, in this order.
mod at {
	/// Whether the row is in use, is the first of a signature, is the
	/// last, and has a hash to ask for: each all ones or nothing.
	pub const ON: usize = 0;
	pub const ACTIVE: usize = 3;
	/// The one bit that says which row of its chain the row is.
	pub const STEP: usize = 4;
	/// Which chain, and which row of it, as numbers.
	pub const CHAIN: usize = 8;
	pub const COUNT: usize = 9;
	/// The key's seed, four words, and the leaf.
	pub const SEED: usize = 10;
	pub const LEAF: usize = 14;
	/// What was signed, eight words.
	pub const DIGEST: usize = 15;
	/// The digits that are still to come, nine words: and what the
	/// three of the check were given as.
	pub const LEFT: usize = 23;
	pub const CLAIMED: usize = 32;
	/// What the digits so far are short of fifteen by.
	pub const SUM: usize = 33;
	/// What the ends taken in so far have come to.
	pub const SO_FAR: usize = 34;
	/// The block that is hashed, and what it is given as.
	pub const BLOCK: usize = 42;
	pub const GIVEN: usize = 58;
	/// How many words there are that the prover gives, of these.
	pub const FREE: usize = 66;
}

/// What a row computes, as it is run: the words that its lists name,
/// which are not at fixed places.
struct Row<V> {
	/// The kind, the length and the flags of what is asked of the
	/// compression table: and the tweak, eight words.
	asked: [V; 3],
	tweak: [V; 8],
	/// What the last row says: the kind and the leaf, the seed, what
	/// was signed, and the one-time key.
	said: [V; 2],
	seed: [V; 4],
	digest: [V; 8],
	key: [V; 8],
}

/// A row, written once.
fn row<C: Ctx>(c: &mut C) -> Row<C::V> {
	let free = |c: &mut C, count: usize| -> Vec<C::V> { (0..count).map(|_| c.free()).collect() };
	let masks = free(c, 4);
	let (on, first, last, active) = (&masks[0], &masks[1], &masks[2], &masks[3]);
	let step = c.free();
	let derived = free(c, 3);
	let (begins, takes, late) = (&derived[0], &derived[1], &derived[2]);
	let (chain, count) = (c.free(), c.free());
	let (seed, leaf) = (free(c, 4), c.free());
	let (digest, left) = (free(c, 8), free(c, 9));
	let (claimed, sum) = (c.free(), c.free());
	let (so_far, block, given) = (free(c, 8), free(c, 16), free(c, 8));
	let before = |c: &mut C, word: usize| c.of(Source::Before, word);
	let (ones, one) = (c.constant(!0), c.constant(1));
	let not = |c: &mut C, mask: &C::V| c.xor(mask, &ones);
	// That `word` is `to_be` where `mask` is set.
	let held = |c: &mut C, word: &C::V, to_be: &C::V, mask: &C::V| {
		let differs = c.xor(word, to_be);
		c.disjoint(&differs, mask);
	};

	// Each mask is one bit in every place. A row that is not in use is
	// none of the things that a row may be.
	for mask in masks.iter().chain(&derived) {
		let turned = c.rotr(mask, 1);
		let uneven = c.xor(mask, &turned);
		c.zero(&uneven);
	}
	let off = not(c, on);
	for word in [first, last, active, &step] {
		c.disjoint(word, &off);
	}
	// A row that is in use and is not the first of a signature goes on
	// from the row before: which must be in use.
	let goes = c.xor(on, first);
	let before_on = before(c, at::ON);
	let before_off = not(c, &before_on);
	c.disjoint(&goes, &before_off);

	// Which row of its chain: one bit, at the bottom in the first row
	// of a signature, and two places up each row. At the bottom the
	// chain begins; at the bit thirty its end is taken in.
	held(c, &step, &one, first);
	let was = before(c, at::STEP);
	let moved = c.rotr(&was, 30);
	held(c, &step, &moved, &goes);
	held(c, begins, &step, &one);
	let high = c.rotr(&step, 30);
	held(c, takes, &high, &one);
	// The last row of a signature takes an end in, and is of the chain
	// 66. The row that takes an end in always has a hash to ask for.
	let takes_not = not(c, takes);
	c.disjoint(last, &takes_not);
	let chains = c.constant(CHAINS as u32 - 1);
	held(c, &chain, &chains, last);
	let idle = not(c, active);
	c.disjoint(takes, &idle);

	// Which chain: nothing at first, and one more where a chain begins.
	let begun = c.and(begins, &one);
	let was = before(c, at::CHAIN);
	let next = c.add(&was, &begun);
	held(c, &chain, &next, &goes);
	c.disjoint(&chain, first);
	// The chains from 64 on are those of the check.
	let sixth = c.rotr(&chain, 6);
	held(c, late, &sixth, &one);
	// Which row of the chain, as a number: nothing where it begins.
	let within = c.xor(on, begins);
	let was = before(c, at::COUNT);
	let next = c.add(&was, &one);
	held(c, &count, &next, &within);
	c.disjoint(&count, begins);

	// The same key, the same leaf, the same thing signed and the same
	// three digits given, all through a signature.
	let same = |c: &mut C, word: &C::V, at: usize, mask: &C::V| {
		let was = before(c, at);
		held(c, word, &was, mask);
	};
	for (word, own) in seed.iter().enumerate() {
		same(c, own, at::SEED + word, &goes);
	}
	same(c, &leaf, at::LEAF, &goes);
	for (word, own) in digest.iter().enumerate() {
		same(c, own, at::DIGEST + word, &goes);
	}
	same(c, &claimed, at::CLAIMED, &goes);

	// The digits still to come: at first, all of what was signed and
	// then the three given. Within a chain they are as they were; and
	// where a chain begins they are moved down by a digit, each word's
	// lowest coming in at the top of the word below, and nothing at
	// the top of all.
	let moves = c.xor(begins, first);
	let upper = c.constant(!15);
	let moves_upper = c.and(&moves, &upper);
	let moves_lower = c.xor(&moves, &moves_upper);
	for word in 0..9 {
		let whole = if word < 8 { &digest[word] } else { &claimed };
		held(c, &left[word], whole, first);
		same(c, &left[word], at::LEFT + word, &within);
		let was = before(c, at::LEFT + word);
		let turned = c.rotr(&left[word], 28);
		held(c, &was, &turned, &moves_upper);
		match word {
			8 => c.disjoint(&turned, &moves_lower),
			_ => {
				let above = before(c, at::LEFT + word + 1);
				held(c, &turned, &above, &moves_lower);
			}
		}
	}

	// A row has a hash to ask for from the row whose number is the
	// chain's digit. Once it has, so has every row to the chain's end.
	let before_active = before(c, at::ACTIVE);
	let both = c.and(active, &before_active);
	held(c, &before_active, &both, &within);
	// It goes on from the row before where both have, in one chain:
	// and otherwise it is where the chain is entered, at its digit.
	let on_from = c.and(&both, &within);
	let entered = c.xor(active, &on_from);
	let fifteen = c.constant(15);
	let entered_digit = c.and(&entered, &fifteen);
	held(c, &count, &left[0], &entered_digit);

	// What the first 64 digits are short of fifteen by, added up: and
	// at the last row it is what the three were given as.
	let message = not(c, late);
	let counted = c.and(begins, &message);
	let counted = c.and(&counted, &fifteen);
	let short = c.xor(&left[0], &fifteen);
	let short = c.and(&counted, &short);
	let was = before(c, at::SUM);
	let next = c.add(&was, &short);
	held(c, &sum, &next, &goes);
	held(c, &sum, &short, first);
	held(c, &sum, &claimed, last);

	// What the ends so far have come to: nothing at first, the same
	// within a chain, and where the next begins, what the row before
	// was given, which took the last end in.
	for (word, own) in so_far.iter().enumerate() {
		c.disjoint(own, first);
		same(c, own, at::SO_FAR + word, &within);
		same(c, own, at::GIVEN + word, &moves);
	}

	// The block. A step hashes the chain's value and nothing after it:
	// the value is what the row before was given, where it goes on.
	// The row that takes an end in hashes what the ends so far have
	// come to and the end: which is what the row before was given,
	// where it goes on. A row with nothing to ask for has no block.
	let on_step = c.and(&on_from, &takes_not);
	let on_take = c.xor(&on_from, &on_step);
	let steps = c.xor(on, takes);
	for word in 0..8 {
		let (lower, upper) = (&block[word], &block[8 + word]);
		same(c, lower, at::GIVEN + word, &on_step);
		same(c, upper, at::GIVEN + word, &on_take);
		held(c, lower, &so_far[word], takes);
		c.disjoint(upper, &steps);
		c.disjoint(lower, &idle);
	}

	// What is asked of the compression table, where there is a hash to
	// ask for: 32 bytes for a step and 64 where an end is taken in,
	// under the tweak of the key, the leaf, the chain and the row, and
	// of which of the two it is.
	let stepping = c.xor(active, takes);
	let kind = c.constant(COMPRESSION);
	let kind = c.and(active, &kind);
	let len = c.free();
	for (bytes, mask) in [(32, &stepping), (64, takes)] {
		let bytes = c.constant(bytes);
		held(c, &len, &bytes, mask);
	}
	c.disjoint(&len, &idle);
	let flags = c.constant(FLAGS);
	let flags = c.and(active, &flags);
	let parts = seed.iter().chain([&leaf, &chain, &step]);
	let mut tweak: Vec<C::V> = parts.map(|word| c.and(active, word)).collect();
	let what = c.free();
	for (tag, mask) in [(MARKER | CHAIN, &stepping), (MARKER | END, takes)] {
		let tag = c.constant(tag);
		held(c, &what, &tag, mask);
	}
	c.disjoint(&what, &idle);
	tweak.push(what);

	// And what the last row says: each word of it, or nothing.
	let asked = c.constant(KIND);
	let said = [&asked, &leaf].map(|word| c.and(last, word));
	let seed: Vec<C::V> = seed.iter().map(|word| c.and(last, word)).collect();
	let digest: Vec<C::V> = digest.iter().map(|word| c.and(last, word)).collect();
	let key: Vec<C::V> = given.iter().map(|word| c.and(last, word)).collect();
	Row {
		asked: [kind, len, flags],
		tweak: std::array::from_fn(|at| tweak[at].clone()),
		said,
		seed: std::array::from_fn(|at| seed[at].clone()),
		digest: std::array::from_fn(|at| digest[at].clone()),
		key: std::array::from_fn(|at| key[at].clone()),
	}
}

/// The table's circuit.
pub fn circuit() -> Circuit {
	let mut symbolic = Symbolic::new();
	let made = row(&mut symbolic);
	let four = |word: usize| Sum::of(Source::Row, word, 4);
	let halves = |symbolic: &Symbolic, words: &[_; 8]| {
		let first = symbolic.place(&words[0]);
		[four(first), four(first + 4)]
	};
	// A row asks for its hash.
	let asked = Sum::of(Source::Row, symbolic.place(&made.asked[0]), 3);
	let block = [0, 4, 8, 12].map(|word| four(at::BLOCK + word));
	let given = [0, 4].map(|word| four(at::GIVEN + word));
	let tweak = halves(&symbolic, &made.tweak);
	symbolic.send(ask::compression(asked, tweak, block, given));
	// And the last row of a signature is asked for its chains.
	let said = Sum::of(Source::Row, symbolic.place(&made.said[0]), 2);
	let seed = four(symbolic.place(&made.seed[0]));
	let (digest, key) = (
		halves(&symbolic, &made.digest),
		halves(&symbolic, &made.key),
	);
	symbolic.receive(ask::chains(said, seed, digest, key));
	symbolic.finish(0, 0)
}

/// The words of `digest`, four bytes to a word.
fn words(digest: &[u8]) -> Vec<u32> {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	digest.chunks_exact(4).map(word).collect()
}

/// The list that says a signature's chains, as it is on the bus: of the
/// key whose seed is `seed` and its leaf `leaf`, for `digest` signed,
/// to the one-time key `key`.
pub fn said(seed: &[u8; 16], leaf: u32, digest: &Digest, key: &Digest) -> Vec<F> {
	let element = |words: &[u32]| {
		let whole = words.iter().rev();
		F(whole.fold(0, |whole, word| whole << 32 | u128::from(*word)))
	};
	let halves = |digest: &Digest| {
		let words = words(digest);
		[element(&words[..4]), element(&words[4..])]
	};
	let mut list = vec![element(&[KIND, leaf]), element(&words(seed))];
	list.extend(halves(digest));
	list.extend(halves(key));
	list
}

/// The chains of the signatures of a proof, as they are gathered: each
/// signature is 1,072 rows of the table.
#[derive(Clone, Debug, Default)]
pub struct Chains {
	/// For each row, the words of it that the prover gives.
	rows: Vec<Vec<u32>>,
	/// The fewest rows that the table is to have, as a power of two.
	least: usize,
}

impl Chains {
	pub fn new() -> Self {
		Self::default()
	}

	/// How many rows are in use.
	pub fn len(&self) -> usize {
		self.rows.len()
	}

	/// Whether none is.
	pub fn is_empty(&self) -> bool {
		self.rows.is_empty()
	}

	/// One more signature's chains: of the key whose seed is `seed`,
	/// by its leaf `leaf`, of `digest`, where `values` are what the
	/// signature has each chain as. The compressions that it asks for
	/// are put with `asked`, and the hash of the one-time key that the
	/// chains come to is given.
	pub fn push(
		&mut self,
		seed: &[u8; 16],
		leaf: u32,
		digest: &Digest,
		values: &[Digest],
		asked: &mut Compressions,
	) -> Digest {
		assert!(values.len() == CHAINS, "chains of another number");
		let all = digits(digest);
		let claimed: u32 = (0..3).map(|at| (all[64 + at] as u32) << (4 * at)).sum();
		// The digits still to come, as nine words: what was signed, and
		// then the three given.
		let mut left: Vec<u32> = words(digest);
		left.push(claimed);
		let (mut sum, mut so_far) = (0u32, [0u32; 8]);
		let mut given = [0u32; 8];
		for (chain, (value, digit)) in values.iter().zip(all).enumerate() {
			if chain > 0 {
				// Down by a digit.
				for word in 0..9 {
					let above = left.get(word + 1).copied().unwrap_or(0);
					left[word] = left[word] >> 4 | above << 28;
				}
				so_far = given;
			}
			if chain < 64 {
				sum += (STEPS - digit) as u32;
			}
			let mut along: [u32; 8] = std::array::from_fn(|at| words(value)[at]);
			for count in 0..ROWS {
				let (first, last) = (
					chain == 0 && count == 0,
					chain == CHAINS - 1 && count == STEPS,
				);
				let (active, takes) = (count >= digit, count == STEPS);
				let mask = |set: bool| if set { !0 } else { 0 };
				let mut free = vec![!0, mask(first), mask(last), mask(active)];
				free.push(1 << (2 * count));
				free.extend([mask(count == 0), mask(takes), mask(chain >= 64)]);
				free.extend([chain as u32, count as u32]);
				free.extend(words(seed));
				free.push(leaf);
				free.extend(words(digest));
				free.extend(&left);
				free.extend([claimed, sum]);
				free.extend(so_far);
				let mut call = Call::default();
				if active {
					let what = if takes { END } else { CHAIN };
					call.cv = tweak(seed, leaf, chain as u32, count as u32, what);
					call.flags = FLAGS;
					match takes {
						true => {
							call.block[..8].copy_from_slice(&so_far);
							call.block[8..].copy_from_slice(&along);
							call.len = 64;
						}
						false => {
							call.block[..8].copy_from_slice(&along);
							call.len = 32;
						}
					}
					given = asked.push(call);
					along = given;
				} else {
					given = [0; 8];
				}
				free.extend(call.block);
				free.extend(given);
				// And the two words that are given after the rest: the
				// length, and what the tweak says the hash is for.
				free.extend([call.len, call.cv[7]]);
				self.rows.push(free);
			}
		}
		let mut key = [0; 32];
		for (four, word) in key.chunks_exact_mut(4).zip(given) {
			four.copy_from_slice(&word.to_le_bytes());
		}
		key
	}

	/// Has the table be of `2^log_rows` rows at the least.
	pub fn at_least(&mut self, log_rows: usize) {
		self.least = log_rows;
	}

	/// How many rows the table has, as a power of two: with rows that
	/// are not in use to fill it out.
	pub fn log_rows(&self) -> usize {
		let needed = self.rows.len().next_power_of_two().trailing_zeros() as usize;
		needed.max(self.least)
	}

	/// The rows of the table.
	pub fn rows(&self, circuit: &Circuit) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let count = 1usize << self.log_rows();
		let mut words = vec![0u32; cols * count];
		let idle = vec![0u32; at::FREE + 2];
		// The row before the first is the last: of which a row that
		// does not go on from it reads nothing that matters, but what
		// it reads is in what it computes.
		let mut before = vec![0u32; cols];
		for pass in 0..2 {
			for at in 0..count {
				let free = self.rows.get(at).unwrap_or(&idle);
				let mut concrete = Concrete::new(free, &before, &[], &[]);
				row(&mut concrete);
				let made = concrete.words;
				before[..made.len()].copy_from_slice(&made);
				if pass == 1 {
					words[cols * at..][..made.len()].copy_from_slice(&made);
				}
			}
		}
		words
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, prove, verify};
	use crate::chains::{Chains, ROWS, at, circuit, said};
	use crate::circuit::{Circuit, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::commit::Params;
	use crate::compression::{self, Compressions};
	use crate::field::F;
	use crate::hash::Digest;
	use crate::signature::{CHAINS, Secret, Signature, digest, digits};
	use crate::transcript::Transcript;
	use std::sync::OnceLock;

	/// The circuits, made once for all the tests: of the chains, and
	/// of compressions.
	fn shared() -> &'static [Circuit; 2] {
		static CIRCUITS: OnceLock<[Circuit; 2]> = OnceLock::new();
		CIRCUITS.get_or_init(|| [circuit(), compression::circuit()])
	}

	/// A table that asks for chains: a row sends the list that says a
	/// signature's, and nothing else is said of its words.
	fn asker() -> Circuit {
		let mut symbolic = Symbolic::new();
		for _ in 0..2 + 4 * 5 {
			symbolic.free();
		}
		let rest = (0..5).map(|at| Sum::of(Source::Row, 2 + 4 * at, 4));
		let list = std::iter::once(Sum::of(Source::Row, 0, 2)).chain(rest);
		symbolic.send(list.collect());
		symbolic.finish(0, 0)
	}

	/// The rows of such a table, that ask for `lists`.
	fn asking(circuit: &Circuit, lists: &[Vec<F>]) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let mut words = vec![0u32; cols * lists.len().next_power_of_two()];
		for (list, row) in lists.iter().zip(words.chunks_exact_mut(cols)) {
			let mut all = (0..2)
				.map(|at| (list[0].0 >> (32 * at)) as u32)
				.collect::<Vec<u32>>();
			for element in &list[1..] {
				all.extend((0..4).map(|at| (element.0 >> (32 * at)) as u32));
			}
			row[..all.len()].copy_from_slice(&all);
		}
		words
	}

	/// A table, with no program and nothing stated.
	fn table<'a>(circuit: &'a Circuit, words: &'a [u32]) -> Table<'a> {
		Table {
			circuit,
			words,
			program: &[],
			public: &[],
		}
	}

	/// A key and a signature by it, for the tests: and what was signed,
	/// as the key signs it.
	fn signed(of: u8) -> ([u8; 16], Signature, Digest, Digest) {
		static KEY: OnceLock<Secret> = OnceLock::new();
		let secret = KEY.get_or_init(|| Secret::new(&[3; 32], 1));
		let (seed, message) = (secret.public().seed, [of; 32]);
		let signature = secret.sign(u32::from(of & 1), &message);
		let signed = digest(&seed, signature.leaf, &signature.randomizer, &message);
		(seed, signature, signed, message)
	}

	/// The chains of one signature, gathered: with the compressions
	/// that they ask for, and the list that says them.
	fn gathered(of: u8) -> (Chains, Compressions, Vec<F>) {
		let (seed, signature, signed, message) = signed(of);
		let (mut chains, mut asked) = (Chains::new(), Compressions::new());
		let key = chains.push(
			&seed,
			signature.leaf,
			&signed,
			&signature.chains,
			&mut asked,
		);
		assert_eq!(key, signature.one_time(&seed, &message));
		let list = said(&seed, signature.leaf, &signed, &key);
		(chains, asked, list)
	}

	/// What the chains of a signature are proven with: the rows of the
	/// compressions that they ask for, made once, and the table that
	/// asks for the chains.
	struct Rest {
		done: Vec<u32>,
		asker: Circuit,
	}

	impl Rest {
		fn new(asked: &Compressions) -> Self {
			Self {
				done: asked.rows(&shared()[1]),
				asker: asker(),
			}
		}

		/// Whether what the rows `rows` of the chains send and receive
		/// is what the rest receive and send, when `lists` are asked
		/// for.
		fn balanced(&self, rows: &[u32], lists: &[Vec<F>]) -> bool {
			let [chains, compressions] = shared();
			let asks = asking(&self.asker, lists);
			let tables = [
				table(chains, rows),
				table(compressions, &self.done),
				table(&self.asker, &asks),
			];
			balanced(&tables)
		}

		/// Whether the rows hold besides.
		fn holds(&self, rows: &[u32], lists: &[Vec<F>]) -> bool {
			table(&shared()[0], rows).broken().is_none() && self.balanced(rows, lists)
		}
	}

	#[test]
	fn chains_circuit() {
		// A row is within 128 words, with no program: it asks for one
		// hash, and is asked for one thing.
		let [circuit, _] = shared();
		assert_eq!((circuit.log_cols, circuit.program_cols), (7, 0));
		assert!(circuit.muls.is_empty() && circuit.public_sends.is_empty());
		assert_eq!((circuit.sends.len(), circuit.receives.len()), (1, 1));
		assert_eq!((circuit.sends[0].len(), circuit.receives[0].len()), (9, 6));
		assert_eq!(circuit.constraints.len(), SIZE);
	}

	/// How many constraints a row has.
	const SIZE: usize = 192;

	#[test]
	fn chains_signature() {
		// The chains of a signature: rows that hold, that ask for a
		// hash where there is one to make and nowhere else, and that
		// say the one-time key that the signature is of.
		for of in [1] {
			let (chains, asked, list) = gathered(of);
			assert_eq!(chains.len(), CHAINS * ROWS);
			// A hash for each step that a digit leaves, and one for
			// each end.
			let (_, _, signed, _) = signed(of);
			let steps: usize = digits(&signed).iter().map(|digit| 15 - digit).sum();
			assert_eq!(asked.len(), steps + CHAINS);
			let rows = chains.rows(&shared()[0]);
			let rest = Rest::new(&asked);
			assert!(table(&shared()[1], &rest.done).broken().is_none());
			assert!(
				rest.holds(&rows, std::slice::from_ref(&list)),
				"signature {}",
				of
			);
			// It is asked for as what it is, and as nothing else:
			// another key's, another leaf's, of something else signed,
			// or to another one-time key.
			for part in 0..6 {
				let mut other = list.clone();
				other[part] += F(1 << 40);
				assert!(!rest.balanced(&rows, &[other]), "part {}", part);
			}
			// And if it is not asked for, it is not done.
			assert!(!rest.balanced(&rows, &[]));
		}
	}

	#[test]
	fn chains_forged() {
		// A value of a chain that is not the signature's: the rows
		// hold, as any values are the chains of some one-time key, and
		// the key that they come to is another.
		let (seed, signature, signed, message) = signed(1);
		let mut forged = signature.clone();
		forged.chains[5][0] ^= 1;
		let (mut chains, mut asked) = (Chains::new(), Compressions::new());
		let key = chains.push(&seed, forged.leaf, &signed, &forged.chains, &mut asked);
		assert_ne!(key, signature.one_time(&seed, &message));
		let list = said(&seed, forged.leaf, &signed, &key);
		assert!(Rest::new(&asked).holds(&chains.rows(&shared()[0]), &[list]));
	}

	/// The rows of a signature's chains with the word `word` of the row
	/// `row` other than it was: whether they still hold, there and in
	/// the row after, and are balanced with what they were balanced
	/// with.
	fn altered(rows: &[u32], rest: &Rest, lists: &[Vec<F>], row: usize, word: usize) -> bool {
		let mut rows = rows.to_vec();
		rows[(row << 7) + word] ^= 1;
		let chains = table(&shared()[0], &rows);
		let after = (row + 1) % chains.rows();
		chains.broken_at(row).is_none()
			&& chains.broken_at(after).is_none()
			&& rest.balanced(&rows, lists)
	}

	#[test]
	fn chains_bound() {
		// No word that the prover gives can be other than it is, in a
		// row of each kind: a chain's first, the row where it is
		// entered, a step, the row that takes its end in, and the
		// first and the last of the signature.
		let (chains, asked, list) = gathered(1);
		let (_, _, signed, _) = signed(1);
		let digits = digits(&signed);
		let rows = chains.rows(&shared()[0]);
		let (rest, lists) = (Rest::new(&asked), [list]);
		assert!(rest.holds(&rows, &lists));
		// A chain that is entered neither at its first row nor where
		// its end is taken in.
		let chain = (1..60)
			.find(|chain| (2..14).contains(&digits[*chain]))
			.unwrap();
		let entered = ROWS * chain + digits[chain];
		let picked = [
			0,
			ROWS * chain,
			entered - 1,
			entered,
			entered + 1,
			ROWS * chain + 15,
			CHAINS * ROWS - 1,
		];
		for row in picked {
			for word in 0..at::FREE {
				let still = altered(&rows, &rest, &lists, row, word);
				assert!(!still, "row {} word {}", row, word);
			}
		}
	}

	#[test]
	fn chains_refuses() {
		// What a prover might try: each is rows that do not hold.
		let (chains, _, _) = gathered(1);
		let (_, _, signed, _) = signed(1);
		let digits = digits(&signed);
		let chain = (1..60)
			.find(|chain| (2..14).contains(&digits[*chain]))
			.unwrap();
		let entered = ROWS * chain + digits[chain];
		let broken = |spoil: &dyn Fn(&mut Chains)| {
			let mut other = chains.clone();
			spoil(&mut other);
			let [circuit, _] = shared();
			let rows = other.rows(circuit);
			table(circuit, &rows).broken().is_some()
		};
		assert!(!broken(&|_| {}));
		// A chain entered a row late, as if its digit were greater:
		// which is the forgery that the digits are there to stop.
		assert!(broken(&|chains| chains.rows[entered][at::ACTIVE] = 0));
		// One entered a row early.
		assert!(broken(&|chains| chains.rows[entered - 1][at::ACTIVE] = !0));
		// One that stops before its end.
		assert!(broken(&|chains| chains.rows[entered + 1][at::ACTIVE] = 0));
		// An end that is not taken in.
		assert!(broken(
			&|chains| chains.rows[ROWS * chain + 15][at::ACTIVE] = 0
		));
		// Three digits given that are not the check of the rest.
		assert!(broken(&|chains| {
			for row in &mut chains.rows {
				row[at::CLAIMED] ^= 1;
			}
			chains.rows[0][at::LEFT + 8] ^= 1;
		}));
		// A signature cut short: said to end at a chain before the
		// last.
		assert!(broken(&|chains| chains.rows[ROWS * 10 + 15][2] = !0));
		// One that begins where no chain begins, or twice.
		assert!(broken(&|chains| chains.rows[3][1] = !0));
		assert!(broken(&|chains| chains.rows[ROWS][1] = !0));
		// A row that says it is another row of its chain than it is.
		assert!(broken(&|chains| chains.rows[entered][at::STEP] = 1));
		// Another key or another leaf, part of the way through.
		assert!(broken(&|chains| chains.rows[entered][at::SEED] ^= 1));
		assert!(broken(&|chains| chains.rows[entered][at::LEAF] ^= 1));
		// The ends so far put aside.
		assert!(broken(&|chains| chains.rows[ROWS * chain][at::SO_FAR] ^= 1));
		// And rows that are not in use, before the first of a
		// signature, are nothing of one.
		let mut late = Chains::new();
		late.rows.push(vec![0; at::FREE + 2]);
		late.rows.extend(chains.rows.iter().cloned());
		let [circuit, _] = shared();
		assert!(table(circuit, &late.rows(circuit)).broken().is_none());
		late.rows[1][1] = 0;
		assert!(table(circuit, &late.rows(circuit)).broken().is_some());
	}

	#[test]
	fn chains_at_least() {
		let (mut chains, _, _) = gathered(2);
		assert_eq!(chains.log_rows(), 11);
		chains.at_least(12);
		assert_eq!(chains.log_rows(), 12);
		let [circuit, _] = shared();
		assert_eq!(chains.rows(circuit).len(), 128 << 12);
		assert!(Chains::new().is_empty());
	}

	#[test]
	#[ignore = "slow: a signature's chains, and the hashes that they ask for, proven"]
	fn chains_proven() {
		let (chains, asked, list) = gathered(2);
		let [circuit, compressions] = shared();
		let (rows, rest) = (chains.rows(circuit), Rest::new(&asked));
		let template = Params {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 4,
			query_bits: 0,
			round_bits: 0,
		};
		let proven = |list: &Vec<F>| {
			let asks = asking(&rest.asker, std::slice::from_ref(list));
			let tables = [
				table(compressions, &rest.done),
				table(circuit, &rows),
				table(&rest.asker, &asks),
			];
			let mut transcript = Transcript::new(b"chains");
			let proof = prove(&template, &tables, None, &mut transcript);
			let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
			let mut transcript = Transcript::new(b"chains");
			verify(&template, &stated, None, &proof, &mut transcript)
		};
		assert!(proven(&list));
		// It is no proof of chains that come to another one-time key.
		let mut other = list.clone();
		other[5] += F::ONE;
		assert!(!proven(&other));
	}

	#[test]
	#[should_panic(expected = "chains of another number")]
	fn chains_few() {
		Chains::new().push(
			&[0; 16],
			0,
			&[0; 32],
			&[[0; 32]; 3],
			&mut Compressions::new(),
		);
	}
}
