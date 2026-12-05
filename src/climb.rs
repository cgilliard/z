//! The ways up a tree, as tables: the **climb**, which goes from a leaf
//! to a root, and the **change**, which goes from the leaf that was at
//! a place and from the leaf that is put there, to the root before
//! and the root after ([`crate::tree`]). Each is done for whoever asks
//! ([`crate::ask`]), and asks in its turn: a row is one level, and the
//! hash of that level is the compression table's to make
//! ([`crate::compression`]).
//!
//! # A row
//!
//! A level of a way up: the two hashes under a node, of which one is
//! from the level below and the other is beside the way, and the hash
//! of the node, which the row asks for. Which of the two is from below
//! is the bit of the leaf's place that the level is. A change has two
//! such in a row, the old and the new, with the same hash beside both:
//! so the root after is of the tree that the root before is of, with
//! that one leaf other than it was and nothing else.
//!
//! # A way
//!
//! The rows of a way lie one after another, from the leaf up. The
//! first says that it is the first, and the last that it is the last:
//! both are the prover's to say, as how many ways there are, and how
//! long each, is no part of any program. So a table has no program,
//! and does ways of any length for trees in any domain. What holds it
//! together is what each row is held to by the row before:
//!
//! - a row that is not the first has, from below, what the row before
//!   was given; the same leaf, place and domain as it; what is left of
//!   the place, one bit less; and a count that is one more. The row
//!   before must itself be in use;
//! - the first has, from below, the leaf, with all of the place left,
//!   and counts one;
//! - the last has nothing left of the place above the bit that it
//!   used: so a place is within the tree, and one place is not two.
//!
//! The last row receives the list that says the way: how many levels,
//! in which domain, the leaf, the place, the root. It is true of
//! whatever rows led to it. A way cut short says fewer levels, and one
//! that goes on past a root says more, of a root that is that many
//! levels up: neither is the list that whoever asked sent.
//!
//! # A row that is not in use
//!
//! It says that it is not, and then nothing that it holds is asked for
//! or said: what it would ask for or say is made nothing by that.

use crate::ask::{self, CHANGE, CLIMB, COMPRESSION};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::compression::{Call, Compressions};
use crate::field::F;
use crate::hash::{Digest, Domain};

/// The flags of a hash of one block that is all of what is hashed.
const FLAGS: u32 = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;

/// Where the words of a row are that the row after reads, or a list
/// names: they are the first of the row, in this order.
mod at {
	/// Whether the row is in use, is the first of a way, is the last:
	/// each all ones or nothing.
	pub const ON: usize = 0;
	/// Whether the hash from below is the second of the two.
	#[cfg(test)]
	pub const SIDE: usize = 3;
	/// The number of the tree's domain.
	pub const DOMAIN: usize = 4;
	/// How many levels the way has come, this one with them.
	pub const COUNT: usize = 5;
	/// The place of the leaf, four words: and what is left of it.
	pub const PLACE: usize = 6;
	pub const LEFT: usize = 10;
	/// The first of a way's words: there are so many for each way that
	/// a row holds, one after another.
	pub const WAYS: usize = 14;
	pub const WAY: usize = 32;
	/// Within a way's words: the leaf, the two hashes under the node,
	/// and what the node is given as.
	pub const LEAF: usize = 0;
	pub const BLOCK: usize = 8;
	pub const GIVEN: usize = 24;
}

/// What a row computes, as it is run: the words that its lists name,
/// which are not at fixed places.
struct Row<V> {
	/// The kind, the length and the flags of what is asked of the
	/// compression table.
	asked: [V; 3],
	/// The kind, the count and the domain, as the last row says them.
	said: [V; 3],
	/// For each way, the leaf and the root as the last row says them.
	leaves: Vec<[V; 8]>,
	place: [V; 4],
	roots: Vec<[V; 8]>,
}

/// A row, written once: of `ways` ways side by side, one for a climb
/// and two for a change, which is the work of the kind `kind`.
fn row<C: Ctx>(c: &mut C, ways: usize, kind: u32) -> Row<C::V> {
	let free = |c: &mut C, count: usize| -> Vec<C::V> { (0..count).map(|_| c.free()).collect() };
	let masks = free(c, 4);
	let (on, starts, ends, side) = (&masks[0], &masks[1], &masks[2], &masks[3]);
	let (domain, count) = (c.free(), c.free());
	let (place, left) = (free(c, 4), free(c, 4));
	let held: Vec<Vec<C::V>> = (0..ways).map(|_| free(c, at::WAY)).collect();
	let before = |c: &mut C, word: usize| c.of(Source::Before, word);
	let (ones, one) = (c.constant(!0), c.constant(1));

	// Each of the four is one bit in every place. A row that is not in
	// use is neither first nor last, and is of no domain.
	for mask in &masks {
		let turned = c.rotr(mask, 1);
		let uneven = c.xor(mask, &turned);
		c.zero(&uneven);
	}
	let off = c.xor(on, &ones);
	for word in [starts, ends, &domain] {
		c.disjoint(word, &off);
	}

	// A row that is in use and is not the first goes on from the row
	// before: which must be in use.
	let goes = c.xor(on, starts);
	let before_on = before(c, at::ON);
	let before_off = c.xor(&before_on, &ones);
	c.disjoint(&goes, &before_off);
	// Its lowest bit alone, where it goes on: and the rest, and the
	// highest alone.
	let goes_low = c.and(&goes, &one);
	let goes_rest = c.xor(&goes, &goes_low);
	let goes_top = c.rotr(&goes_low, 1);

	// The same domain and the same place, all the way up.
	let same = |c: &mut C, word: &C::V, at: usize, mask: &C::V| {
		let was = before(c, at);
		let differs = c.xor(word, &was);
		c.disjoint(&differs, mask);
	};
	same(c, &domain, at::DOMAIN, &goes);
	for (word, own) in place.iter().enumerate() {
		same(c, own, at::PLACE + word, &goes);
	}
	// The count is one at the first, and one more each row.
	let counted = before(c, at::COUNT);
	let next = c.add(&counted, &one);
	for (to_be, mask) in [(&next, &goes), (&one, starts)] {
		let differs = c.xor(&count, to_be);
		c.disjoint(&differs, mask);
	}
	// What is left of the place is all of it at the first, and one bit
	// less each row: each word moved down by one, the lowest bit of
	// the word above coming in at the top, and nothing at the top of
	// all.
	for word in 0..4 {
		let differs = c.xor(&left[word], &place[word]);
		c.disjoint(&differs, starts);
		let was = before(c, at::LEFT + word);
		let moved = c.up(&left[word]);
		let differs = c.xor(&was, &moved);
		c.disjoint(&differs, &goes_rest);
		match word {
			3 => c.disjoint(&left[3], &goes_top),
			_ => {
				let above = before(c, at::LEFT + word + 1);
				let top = c.rotr(&left[word], 31);
				let differs = c.xor(&top, &above);
				c.disjoint(&differs, &goes_low);
			}
		}
	}
	// The side is the lowest bit that is left.
	let differs = c.xor(side, &left[0]);
	c.disjoint(&differs, &one);
	// And at the last, nothing is left above that bit.
	let ends_low = c.and(ends, &one);
	let ends_rest = c.xor(ends, &ends_low);
	c.disjoint(&left[0], &ends_rest);
	for word in &left[1..] {
		c.disjoint(word, ends);
	}

	// Which of the two under the node is from below: by whether the
	// row is the first, and by the side.
	let starts_right = c.and(starts, side);
	let starts_left = c.xor(starts, &starts_right);
	let goes_right = c.and(&goes, side);
	let goes_left = c.xor(&goes, &goes_right);
	for (way, held) in held.iter().enumerate() {
		let first = at::WAYS + at::WAY * way;
		let (leaf, block) = (&held[at::LEAF..at::BLOCK], &held[at::BLOCK..at::GIVEN]);
		for word in 0..8 {
			same(c, &leaf[word], first + at::LEAF + word, &goes);
			let below = before(c, first + at::GIVEN + word);
			let from = [
				(&block[word], &leaf[word], &starts_left),
				(&block[8 + word], &leaf[word], &starts_right),
				(&block[word], &below, &goes_left),
				(&block[8 + word], &below, &goes_right),
			];
			for (own, to_be, mask) in from {
				let differs = c.xor(own, to_be);
				c.disjoint(&differs, mask);
			}
		}
	}
	// Every way of the row has the same hash beside it.
	let right = c.xor(&starts_right, &goes_right);
	let left_side = c.xor(&starts_left, &goes_left);
	for other in held.iter().skip(1) {
		for word in 0..8 {
			let pairs = [(8 + word, &left_side), (word, &right)];
			for (beside, mask) in pairs {
				let differs = c.xor(&held[0][at::BLOCK + beside], &other[at::BLOCK + beside]);
				c.disjoint(&differs, mask);
			}
		}
	}

	// What is asked of the compression table, by a row that is in use:
	// a hash of one block of 64 bytes, in the tree's domain.
	let asked = [COMPRESSION, 64, FLAGS].map(|word| {
		let word = c.constant(word);
		c.and(on, &word)
	});
	// And what the last row says: each word of it, or nothing.
	let kind = c.constant(kind);
	let said = [&kind, &count, &domain].map(|word| c.and(ends, word));
	let last = |c: &mut C, words: &[C::V]| -> Vec<C::V> {
		words.iter().map(|word| c.and(ends, word)).collect()
	};
	let eight = |words: Vec<C::V>| -> [C::V; 8] { std::array::from_fn(|at| words[at].clone()) };
	let leaves = held
		.iter()
		.map(|held| eight(last(c, &held[at::LEAF..at::BLOCK])))
		.collect();
	let place = last(c, &place);
	let roots = held
		.iter()
		.map(|held| eight(last(c, &held[at::GIVEN..])))
		.collect();
	Row {
		asked,
		said,
		leaves,
		place: std::array::from_fn(|at| place[at].clone()),
		roots,
	}
}

/// The circuit of a table of ways: of one way a row, or of two.
fn circuit_of(ways: usize, kind: u32) -> Circuit {
	let mut symbolic = Symbolic::new();
	let made = row(&mut symbolic, ways, kind);
	let four = |word: usize| Sum::of(Source::Row, word, 4);
	let halves = |symbolic: &Symbolic, words: &[_; 8]| {
		let first = symbolic.place(&words[0]);
		[four(first), four(first + 4)]
	};
	// Each way asks for its node's hash.
	let asked = Sum::of(Source::Row, symbolic.place(&made.asked[0]), 3);
	for way in 0..ways {
		let first = at::WAYS + at::WAY * way;
		let cv = [Sum::of(Source::Row, at::DOMAIN, 1), Sum::default()];
		let block = [0, 4, 8, 12].map(|word| four(first + at::BLOCK + word));
		let given = [0, 4].map(|word| four(first + at::GIVEN + word));
		symbolic.send(ask::compression(asked.clone(), cv, block, given));
	}
	// And the last row is asked for the way.
	let said = Sum::of(Source::Row, symbolic.place(&made.said[0]), 3);
	let place = four(symbolic.place(&made.place[0]));
	let leaves: Vec<[Sum; 2]> = made
		.leaves
		.iter()
		.map(|leaf| halves(&symbolic, leaf))
		.collect();
	let roots: Vec<[Sum; 2]> = made
		.roots
		.iter()
		.map(|root| halves(&symbolic, root))
		.collect();
	let list = match ways {
		1 => ask::climb(said, leaves[0].clone(), place, roots[0].clone()),
		_ => {
			let (leaves, roots) = (
				[leaves[0].clone(), leaves[1].clone()],
				[roots[0].clone(), roots[1].clone()],
			);
			ask::change(said, leaves, place, roots)
		}
	};
	symbolic.receive(list);
	symbolic.finish(0, 0)
}

/// The circuit of the table of climbs.
pub fn climbs() -> Circuit {
	circuit_of(1, CLIMB)
}

/// The circuit of the table of changes.
pub fn changes() -> Circuit {
	circuit_of(2, CHANGE)
}

/// The words of `digest`, four bytes to a word.
fn words(digest: &Digest) -> [u32; 8] {
	std::array::from_fn(|at| {
		let four = &digest[4 * at..4 * at + 4];
		u32::from_le_bytes([four[0], four[1], four[2], four[3]])
	})
}

/// The list that says a way, as it is on the bus: of `kind`, up `height`
/// levels in `domain`, from `leaves` at `place` to `roots`. One leaf
/// and one root is a climb; two of each, a change.
pub fn said(
	kind: u32,
	height: usize,
	domain: Domain,
	leaves: &[Digest],
	place: u128,
	roots: &[Digest],
) -> Vec<F> {
	let element = |words: &[u32]| {
		let whole = words.iter().rev();
		F(whole.fold(0, |whole, word| whole << 32 | u128::from(*word)))
	};
	let halves = |digest: &Digest| {
		let words = words(digest);
		[element(&words[..4]), element(&words[4..])]
	};
	let mut list = vec![element(&[kind, height as u32, domain as u32])];
	list.extend(leaves.iter().flat_map(halves));
	list.push(F(place));
	list.extend(roots.iter().flat_map(halves));
	list
}

/// The ways that are asked for in a proof, as they are gathered: each
/// level of each is a row of the table.
#[derive(Clone, Debug)]
pub struct Ways {
	ways: usize,
	kind: u32,
	/// For each row, the words of it that are free.
	rows: Vec<Vec<u32>>,
	/// The fewest rows that the table is to have, as a power of two.
	least: usize,
}

impl Ways {
	/// The climbs of a proof, none yet.
	pub fn climbs() -> Self {
		Self {
			ways: 1,
			kind: CLIMB,
			rows: Vec::new(),
			least: 0,
		}
	}

	/// The changes of a proof, none yet.
	pub fn changes() -> Self {
		Self {
			ways: 2,
			kind: CHANGE,
			..Self::climbs()
		}
	}

	/// The table's circuit.
	pub fn circuit(&self) -> Circuit {
		circuit_of(self.ways, self.kind)
	}

	/// How many rows are in use: a row for each level of each way.
	pub fn len(&self) -> usize {
		self.rows.len()
	}

	/// Whether none is.
	pub fn is_empty(&self) -> bool {
		self.rows.is_empty()
	}

	/// One more way: from each of `leaves` at `place`, with `beside`
	/// the hashes beside the way, the lowest first, in a tree whose
	/// nodes are hashed in `domain`. There is one leaf for a climb, and
	/// for a change the leaf that was there and the leaf that is put
	/// there. The compressions that it asks for are put with `asked`,
	/// and the roots that it comes to are given.
	pub fn push(
		&mut self,
		domain: Domain,
		place: u128,
		leaves: &[Digest],
		beside: &[Digest],
		asked: &mut Compressions,
	) -> Vec<Digest> {
		assert!(leaves.len() == self.ways, "leaves of another number");
		assert!(!beside.is_empty(), "a way of no levels");
		let within = beside.len() >= 128 || place >> beside.len() == 0;
		assert!(within, "a place that the tree has not");
		let place_words: [u32; 4] = std::array::from_fn(|at| (place >> (32 * at)) as u32);
		let mut below: Vec<[u32; 8]> = leaves.iter().map(words).collect();
		for (level, other) in beside.iter().enumerate() {
			let left = place >> level;
			let (first, last) = (level == 0, level + 1 == beside.len());
			let mask = |set: bool| if set { !0 } else { 0 };
			let mut free = vec![!0, mask(first), mask(last), mask(left & 1 == 1)];
			free.extend([domain as u32, level as u32 + 1]);
			free.extend(place_words);
			free.extend((0..4).map(|at| (left >> (32 * at)) as u32));
			for (leaf, below) in leaves.iter().zip(&mut below) {
				let (under, other) = (*below, words(other));
				let (left_half, right_half) = match left & 1 {
					0 => (under, other),
					_ => (other, under),
				};
				let call = Call {
					cv: [domain as u32, 0, 0, 0, 0, 0, 0, 0],
					block: std::array::from_fn(|at| {
						if at < 8 {
							left_half[at]
						} else {
							right_half[at - 8]
						}
					}),
					len: 64,
					flags: FLAGS,
				};
				*below = asked.push(call);
				free.extend(words(leaf));
				free.extend(call.block);
				free.extend(*below);
			}
			self.rows.push(free);
		}
		let digest = |words: &[u32; 8]| {
			let mut digest = [0; 32];
			for (four, word) in digest.chunks_exact_mut(4).zip(words) {
				four.copy_from_slice(&word.to_le_bytes());
			}
			digest
		};
		below.iter().map(digest).collect()
	}

	/// Puts the ways of `other` with these, which are of the same
	/// kind: one table then does both.
	pub fn append(&mut self, other: &Ways) {
		assert!(self.kind == other.kind, "ways of another kind");
		self.rows.extend(other.rows.iter().cloned());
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

	/// The rows of the table, for its circuit `circuit`.
	pub fn rows(&self, circuit: &Circuit) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let count = 1usize << self.log_rows();
		let mut words = vec![0u32; cols * count];
		let idle = vec![0u32; at::WAYS + at::WAY * self.ways];
		// The row before the first is the last.
		let mut before = vec![0u32; cols];
		for pass in 0..2 {
			for at in 0..count {
				let free = self.rows.get(at).unwrap_or(&idle);
				let mut concrete = Concrete::new(free, &before, &[], &[]);
				row(&mut concrete, self.ways, self.kind);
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
	use crate::ask::{CHANGE, CLIMB};
	use crate::circuit::{Circuit, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::climb::{Ways, at, changes, climbs, said};
	use crate::commit::Params;
	use crate::compression::{self, Compressions};
	use crate::field::F;
	use crate::hash::{Digest, Domain};
	use crate::transcript::Transcript;
	use crate::tree::{EMPTY, Tree, climb};
	use std::sync::OnceLock;

	/// The three circuits, made once for all the tests: of climbs, of
	/// changes, and of compressions.
	fn shared() -> &'static [Circuit; 3] {
		static CIRCUITS: OnceLock<[Circuit; 3]> = OnceLock::new();
		CIRCUITS.get_or_init(|| [climbs(), changes(), compression::circuit()])
	}

	/// How many constraints a row of climbs has, and a row of changes.
	const SIZES: (usize, usize) = (103, 175);

	/// A table that asks for ways: a row sends a list of `elements`
	/// elements, the first of three words and the rest of four, and
	/// nothing else is said of its words.
	fn asker(elements: usize) -> Circuit {
		let mut symbolic = Symbolic::new();
		for _ in 0..3 + 4 * (elements - 1) {
			symbolic.free();
		}
		let rest = (0..elements - 1).map(|at| Sum::of(Source::Row, 3 + 4 * at, 4));
		let list = std::iter::once(Sum::of(Source::Row, 0, 3)).chain(rest);
		symbolic.send(list.collect());
		symbolic.finish(0, 0)
	}

	/// The rows of such a table, that ask for `lists`.
	fn asking(circuit: &Circuit, lists: &[Vec<F>]) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let mut words = vec![0u32; cols * lists.len().next_power_of_two()];
		for (list, row) in lists.iter().zip(words.chunks_exact_mut(cols)) {
			let mut all = (0..3)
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

	/// A tree of `height` levels with some leaves in it.
	fn grown(height: usize) -> Tree {
		let mut tree = Tree::new(height, Domain::Outputs);
		for at in 0..5u8 {
			let place = u128::from(at) * 0x1234_5678_9abc_def1 % (1 << height.min(100));
			tree.put(place, [at + 1; 32]);
		}
		tree
	}

	/// Whether the ways `ways`, with the compressions `asked` that
	/// they ask for, are tables that hold: and are balanced with a
	/// table that asks for `lists`.
	fn holds(ways: &Ways, asked: &Compressions, lists: &[Vec<F>]) -> bool {
		let [climbs, changes, compressions] = shared();
		let circuit = if ways.ways == 1 { climbs } else { changes };
		let (rows, done) = (ways.rows(circuit), asked.rows(compressions));
		let asker = asker(lists.first().map_or(6, |list| list.len()));
		let asks = asking(&asker, lists);
		let tables = [
			table(circuit, &rows),
			table(compressions, &done),
			table(&asker, &asks),
		];
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn climb_circuits() {
		// A row of either is within 128 words, with no program: and
		// asks once for each way that it holds.
		let [climbs, changes, _] = shared();
		for (circuit, ways, elements) in [(climbs, 1, 6), (changes, 2, 10)] {
			assert_eq!((circuit.log_cols, circuit.program_cols), (7, 0));
			assert!(circuit.muls.is_empty() && circuit.public_sends.is_empty());
			assert_eq!(circuit.sends.len(), ways);
			assert!(circuit.sends.iter().all(|list| list.len() == 9));
			assert_eq!(circuit.receives.len(), 1);
			assert_eq!(circuit.receives[0].len(), elements);
		}
		// How many constraints a row of each has: a fifth of a
		// compression's, and a third.
		assert_eq!((climbs.constraints.len(), changes.constraints.len()), SIZES);
		// The ways that are gathered know their own circuit.
		let own = [Ways::climbs().circuit(), Ways::changes().circuit()];
		assert_eq!(
			own.map(|circuit| circuit.constraints.len()),
			[SIZES.0, SIZES.1]
		);
	}

	#[test]
	fn climb_climbs() {
		// A way up from a leaf, and from an empty place, in trees of
		// several heights: the rows hold, ask for a hash a level, and
		// say the way that whoever asks is to send.
		for height in [1, 2, 5, 41] {
			let tree = grown(height);
			let (mut ways, mut asked) = (Ways::climbs(), Compressions::new());
			let mut lists = Vec::new();
			for place in [
				0u128,
				1,
				(1 << height) - 1,
				0x1234_5678_9abc_def1 % (1 << height),
			] {
				let leaf = tree.leaf(place);
				let roots = ways.push(
					Domain::Outputs,
					place,
					&[leaf],
					&tree.beside(place),
					&mut asked,
				);
				assert_eq!(roots, [tree.root()]);
				lists.push(said(CLIMB, height, Domain::Outputs, &[leaf], place, &roots));
			}
			assert_eq!((ways.len(), asked.len()), (4 * height, 4 * height));
			assert!(holds(&ways, &asked, &lists), "{} levels", height);
			if height > 5 {
				continue;
			}
			// What is asked for must be what was done: not another
			// root, another leaf, another place, another height or
			// another domain.
			let leaf = tree.leaf(0);
			let others = [
				said(CLIMB, height, Domain::Outputs, &[leaf], 0, &[[7; 32]]),
				said(
					CLIMB,
					height,
					Domain::Outputs,
					&[[7; 32]],
					0,
					&[tree.root()],
				),
				said(
					CLIMB,
					height,
					Domain::Outputs,
					&[leaf],
					1 << height,
					&[tree.root()],
				),
				said(
					CLIMB,
					height + 1,
					Domain::Outputs,
					&[leaf],
					0,
					&[tree.root()],
				),
				said(CLIMB, height, Domain::Names, &[leaf], 0, &[tree.root()]),
				said(CHANGE, height, Domain::Outputs, &[leaf], 0, &[tree.root()]),
			];
			for other in others {
				let mut wrong = lists.clone();
				wrong[0] = other;
				assert!(!holds(&ways, &asked, &wrong));
			}
		}
		// None at all.
		assert!(holds(&Ways::climbs(), &Compressions::new(), &[]));
		assert!(Ways::climbs().is_empty());
	}

	#[test]
	fn climb_wide() {
		// A place of all 128 bits, in a tree of as many levels.
		let mut tree = Tree::new(128, Domain::Names);
		let place = 0x8000_0001_ffff_0000_1234_5678_9abc_def1u128;
		tree.put(place, [3; 32]);
		tree.put(place ^ (1 << 127), [4; 32]);
		let (mut ways, mut asked) = (Ways::climbs(), Compressions::new());
		let roots = ways.push(
			Domain::Names,
			place,
			&[[3; 32]],
			&tree.beside(place),
			&mut asked,
		);
		assert_eq!(roots, [tree.root()]);
		let list = said(CLIMB, 128, Domain::Names, &[[3; 32]], place, &roots);
		assert!(holds(&ways, &asked, &[list]));
	}

	#[test]
	fn climb_changes() {
		// A leaf put in, changed and taken out: each a change, from
		// the root before to the root after, by the same hashes
		// beside the way.
		let mut tree = grown(6);
		let (mut ways, mut asked) = (Ways::changes(), Compressions::new());
		let mut lists = Vec::new();
		for (place, new) in [(9u128, [8; 32]), (9, [9; 32]), (9, EMPTY), (63, [5; 32])] {
			let (old, before) = (tree.leaf(place), tree.root());
			let beside = tree.beside(place);
			tree.put(place, new);
			let roots = ways.push(Domain::Outputs, place, &[old, new], &beside, &mut asked);
			assert_eq!(roots, [before, tree.root()]);
			lists.push(said(CHANGE, 6, Domain::Outputs, &[old, new], place, &roots));
		}
		assert_eq!((ways.len(), asked.len()), (24, 48));
		assert!(holds(&ways, &asked, &lists));
		// The roots, the other way about: nothing does that.
		let mut wrong = lists.clone();
		wrong[0].swap(6, 8);
		wrong[0].swap(7, 9);
		assert!(!holds(&ways, &asked, &wrong));
	}

	/// The rows of `ways` and of what they ask, with the word `word`
	/// of the row `row` of the ways other than it was: whether they
	/// still hold, and are balanced with what asks for `lists`.
	fn altered(
		ways: &Ways,
		asked: &Compressions,
		lists: &[Vec<F>],
		row: usize,
		word: usize,
		by: u32,
	) -> bool {
		let [climbs, changes, compressions] = shared();
		let circuit = if ways.ways == 1 { climbs } else { changes };
		let (mut rows, done) = (ways.rows(circuit), asked.rows(compressions));
		rows[(row << circuit.log_cols) + word] ^= by;
		let asker = asker(lists[0].len());
		let asks = asking(&asker, lists);
		let tables = [
			table(circuit, &rows),
			table(compressions, &done),
			table(&asker, &asks),
		];
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn climb_bound() {
		// No word of a row in use can be other than it is: not what
		// the prover says of it, nor what it holds.
		let tree = grown(4);
		for kind in [CLIMB, CHANGE] {
			let (mut ways, mut asked) = match kind {
				CLIMB => (Ways::climbs(), Compressions::new()),
				_ => (Ways::changes(), Compressions::new()),
			};
			let leaves: Vec<Digest> = match kind {
				CLIMB => vec![tree.leaf(5)],
				_ => vec![tree.leaf(5), [6; 32]],
			};
			let roots = ways.push(Domain::Outputs, 5, &leaves, &tree.beside(5), &mut asked);
			let lists = [said(kind, 4, Domain::Outputs, &leaves, 5, &roots)];
			assert!(holds(&ways, &asked, &lists));
			let held = at::WAYS + at::WAY * leaves.len();
			for row in 0..4 {
				for word in 0..held {
					for by in [1, 1 << 31] {
						let still = altered(&ways, &asked, &lists, row, word, by);
						assert!(!still, "row {} word {}", row, word);
					}
				}
			}
		}
	}

	#[test]
	fn climb_refuses() {
		// What a prover might try: each is rows that do not hold.
		let tree = grown(4);
		let leaf = tree.leaf(5);
		let made = |spoil: &dyn Fn(&mut Ways)| {
			let (mut ways, mut asked) = (Ways::climbs(), Compressions::new());
			// Rows that are not in use come first, so that the way has
			// one before it.
			ways.rows.push(vec![0; at::WAYS + at::WAY]);
			let roots = ways.push(Domain::Outputs, 5, &[leaf], &tree.beside(5), &mut asked);
			spoil(&mut ways);
			let [climbs, _, _] = shared();
			let rows = ways.rows(climbs);
			(table(climbs, &rows).broken().is_some(), roots)
		};
		assert!(!made(&|_| {}).0);
		// A way that does not begin: its first row goes on from a row
		// that is not in use.
		assert!(made(&|ways| ways.rows[1][1] = 0).0);
		// A way that begins twice.
		assert!(made(&|ways| ways.rows[2][1] = !0).0);
		// One cut short: its place has a bit above where it ends.
		assert!(made(&|ways| ways.rows[2][2] = !0).0);
		// One that counts as it likes.
		assert!(made(&|ways| ways.rows[3][at::COUNT] = 7).0);
		// One that takes another side than its place's bit.
		assert!(made(&|ways| ways.rows[1][at::SIDE] = 0).0);
		// A row that is first or last, and not in use.
		assert!(made(&|ways| ways.rows[0][1] = !0).0);
		assert!(made(&|ways| ways.rows[0][2] = !0).0);
		// A place that goes beyond the tree: a bit of it is still left
		// at the last row.
		let (mut ways, mut asked) = (Ways::climbs(), Compressions::new());
		ways.push(Domain::Outputs, 5, &[leaf], &tree.beside(5), &mut asked);
		for row in &mut ways.rows {
			row[at::PLACE] |= 1 << 4;
		}
		for (level, row) in ways.rows.iter_mut().enumerate() {
			row[at::LEFT] |= (1 << 4) >> level;
		}
		let [climbs, _, _] = shared();
		assert!(table(climbs, &ways.rows(climbs)).broken().is_some());
		// And a change whose two ways have unlike hashes beside them.
		let (mut ways, mut asked) = (Ways::changes(), Compressions::new());
		ways.push(
			Domain::Outputs,
			5,
			&[leaf, [6; 32]],
			&tree.beside(5),
			&mut asked,
		);
		let [_, changes, _] = shared();
		assert!(table(changes, &ways.rows(changes)).broken().is_none());
		let beside = at::WAYS + at::WAY + at::BLOCK;
		ways.rows[0][beside] ^= 1;
		assert!(table(changes, &ways.rows(changes)).broken().is_some());
	}

	#[test]
	fn climb_at_least() {
		let tree = grown(3);
		let (mut ways, mut asked) = (Ways::climbs(), Compressions::new());
		let roots = ways.push(
			Domain::Outputs,
			2,
			&[tree.leaf(2)],
			&tree.beside(2),
			&mut asked,
		);
		assert_eq!(ways.log_rows(), 2);
		ways.at_least(4);
		assert_eq!(ways.log_rows(), 4);
		let list = said(CLIMB, 3, Domain::Outputs, &[tree.leaf(2)], 2, &roots);
		assert!(holds(&ways, &asked, &[list]));
		assert_eq!(
			roots[0],
			climb(Domain::Outputs, &tree.leaf(2), 2, &tree.beside(2))
		);
	}

	#[test]
	fn climb_proven() {
		// A climb and a change, what they ask of the compression
		// table, and what asks for them: proven together.
		let mut tree = grown(3);
		let (mut up, mut swap, mut asked) = (Ways::climbs(), Ways::changes(), Compressions::new());
		let leaf = tree.leaf(4);
		let roots = up.push(Domain::Outputs, 4, &[leaf], &tree.beside(4), &mut asked);
		let climbed = said(CLIMB, 3, Domain::Outputs, &[leaf], 4, &roots);
		let beside = tree.beside(6);
		let old = tree.leaf(6);
		tree.put(6, [7; 32]);
		let roots = swap.push(Domain::Outputs, 6, &[old, [7; 32]], &beside, &mut asked);
		assert_eq!(roots[1], tree.root());
		let changed = said(CHANGE, 3, Domain::Outputs, &[old, [7; 32]], 6, &roots);
		let [climbs, changes, compressions] = shared();
		let (askers, rows) = ([asker(6), asker(10)], [up.rows(climbs), swap.rows(changes)]);
		let done = asked.rows(compressions);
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
		let proven = |climbed: &Vec<F>, changed: &Vec<F>| {
			let asks = [
				asking(&askers[0], std::slice::from_ref(climbed)),
				asking(&askers[1], std::slice::from_ref(changed)),
			];
			let tables = [
				table(compressions, &done),
				table(climbs, &rows[0]),
				table(changes, &rows[1]),
				table(&askers[0], &asks[0]),
				table(&askers[1], &asks[1]),
			];
			let mut transcript = Transcript::new(b"ways");
			let proof = prove(&template, &tables, None, &mut transcript);
			let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
			let mut transcript = Transcript::new(b"ways");
			verify(&template, &stated, None, &proof, &mut transcript)
		};
		assert!(proven(&climbed, &changed));
		// It is no proof of a change to another root.
		let mut other = changed.clone();
		other[9] += F::ONE;
		assert!(!proven(&climbed, &other));
	}

	#[test]
	#[should_panic(expected = "leaves of another number")]
	fn climb_leaves() {
		Ways::climbs().push(
			Domain::Outputs,
			0,
			&[EMPTY; 2],
			&[EMPTY],
			&mut Compressions::new(),
		);
	}

	#[test]
	#[should_panic(expected = "a way of no levels")]
	fn climb_no_levels() {
		Ways::climbs().push(Domain::Outputs, 0, &[EMPTY], &[], &mut Compressions::new());
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn climb_no_place() {
		Ways::climbs().push(
			Domain::Outputs,
			2,
			&[EMPTY],
			&[EMPTY],
			&mut Compressions::new(),
		);
	}
}
