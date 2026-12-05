//! The work of a header, as tables ([`crate::work`]): the text, the
//! steps of the items that the work reads, and the mixing of them.
//!
//! # The text, read as a memory
//!
//! A table of one row for each window, whose program is the text: a
//! row's program has the window's number and its words. Whoever reads
//! a window receives it from the bus and sends it back, and with it a
//! count of how many times it has been read, which the reader makes
//! one more. The text's own row sends each window with a count of
//! nothing, and receives it with whatever count it comes to: which is
//! the one word of the row that anything is said of, and the prover's
//! to say.
//!
//! So a window that is read is the text's. What a reader receives was
//! sent by the text's row, or by a reader that received the same
//! words with a count one less: and a run of such readers that began
//! from no row of the text would have to go round every count that a
//! word can be, which is more rows than a table has.
//!
//! # The steps
//!
//! A row is one step of an item: a key, the window that the key's
//! second word picks, and the key after, which is the hash of the
//! window under the key and is asked of the compression table. The
//! rows of an item lie one after another, as the levels of a way up a
//! tree do ([`crate::climb`]): the first says that it is the first,
//! and has the key that the item's number begins from; each other has
//! the key that the row before came to; and the last, which is as
//! many steps from the first as an item is, says the item on the bus:
//! its number, the key that it came to, and the key before.
//!
//! # The mixing
//!
//! A row is one read: the mix as it is, the two items and the window
//! that it picks, and the mix after. The items are received from the
//! steps' table, by their numbers, and the window from the text. The
//! rows of one header's work lie one after another: the first has the
//! mix that the seed begins, each other the mix that the row before
//! left, and the last, which is as many reads from the first as the
//! work has, says what was mixed: among which pairs of items, from
//! what seed, and the mix. What the seed is the hash of, and what the
//! mix is hashed to, is for whoever receives that.
//!
//! A word is multiplied by FNV's prime as three additions and three
//! parts moved up: the prime is `3 + 16 + 3 * 128 + 2^24`.
//!
//! # A row that is not in use
//!
//! It says that it is not, and all of it is then nothing.

use crate::ask::{COMPRESSION, ITEM, Lists, MIXED, Part, TEXT};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::compression::{Call, Compressions};
use crate::field::F;
use crate::hash::Domain;
use crate::work::{Item, MIX, Params, WINDOWS, begun, first, mixed, picked, picks, window};

/// The flags of a hash of one block that is all of what is hashed.
const FLAGS: u32 = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;

/// How many words of program a row of the text has: what says that it
/// is a window, the window's number, and its sixteen words, which are
/// eighteen of them. A program is a power of two of words a row.
pub const PROGRAM: usize = 32;

/// How many words a row of the text is: the count, and no more that
/// anything is said of. A row is no less than an element.
const TEXT_ROW: usize = 4;

/// The circuit of the text.
pub fn text() -> Circuit {
	let mut symbolic = Symbolic::new();
	for _ in 0..TEXT_ROW {
		symbolic.free();
	}
	let list = |count: Sum| -> Vec<Sum> {
		let window = (0..4).map(|at| Sum::of(Source::Program, 2 + 4 * at, 4));
		[Sum::of(Source::Program, 0, 2), count]
			.into_iter()
			.chain(window)
			.collect()
	};
	symbolic.send(list(Sum::constant(F::ZERO)));
	symbolic.receive(list(Sum::of(Source::Row, 0, 1)));
	symbolic.finish(PROGRAM, 0)
}

/// The program of the text: for each window, that it is one, its
/// number and its words.
pub fn program() -> Vec<u32> {
	let mut words = Vec::with_capacity(PROGRAM * WINDOWS);
	for at in 0..WINDOWS {
		words.extend([TEXT, at as u32]);
		words.extend(window(at));
		words.resize(PROGRAM * (at + 1), 0);
	}
	words
}

/// Where the words of a step's row are that the row after reads: they
/// are the first of the row, in this order.
mod step {
	/// Whether the row is in use, is the first of an item, is the
	/// last: each all ones or nothing.
	pub const ON: usize = 0;
	/// How many steps the item has come, this one with them.
	pub const COUNT: usize = 3;
	/// The item's number.
	pub const INDEX: usize = 4;
	/// The key, and the key after.
	#[cfg(test)]
	pub const KEY: usize = 5;
	pub const NEXT: usize = 13;
	/// The window, and how many times it had been read, before this
	/// read and after.
	#[cfg(test)]
	pub const WINDOW: usize = 21;
	#[cfg(test)]
	pub const READ: usize = 37;
	pub const FREE: usize = 39;
}

/// Where the words of a mixing row are, likewise.
mod mix {
	/// How many reads came before this one.
	pub const COUNT: usize = 3;
	/// What leaves the pairs of items that are picked among.
	pub const MASK: usize = 4;
	pub const SEED: usize = 5;
	/// The mix as the read finds it.
	#[cfg(test)]
	pub const MIX: usize = 13;
	/// The two items, the window, and how many times it had been
	/// read.
	#[cfg(test)]
	pub const ITEMS: usize = 45;
	/// The mix as the read leaves it.
	pub const OUT: usize = 95;
	pub const FREE: usize = 127;
}

/// What every row of a run of rows has: whether it is in use, is the
/// first of its run, is the last, and whether it goes on from the row
/// before.
struct Run<V> {
	on: V,
	starts: V,
	ends: V,
	goes: V,
}

/// `count` words that the prover gives.
fn free<C: Ctx>(c: &mut C, count: usize) -> Vec<C::V> {
	(0..count).map(|_| c.free()).collect()
}

/// That `word` is `to_be`, where `mask` is set.
fn held<C: Ctx>(c: &mut C, word: &C::V, to_be: &C::V, mask: &C::V) {
	let differs = c.xor(word, to_be);
	c.disjoint(&differs, mask);
}

/// The first three words of a row of a run, and what holds them: each
/// is one bit in every place; a row that is not in use is neither
/// first nor last; and one that is in use and is not the first goes
/// on from the row before, which must be in use.
fn run<C: Ctx>(c: &mut C) -> Run<C::V> {
	let masks = free(c, 3);
	for mask in &masks {
		let turned = c.rotr(mask, 1);
		let uneven = c.xor(mask, &turned);
		c.zero(&uneven);
	}
	let [on, starts, ends] = [0, 1, 2].map(|at| masks[at].clone());
	let ones = c.constant(!0);
	let off = c.xor(&on, &ones);
	c.disjoint(&starts, &off);
	c.disjoint(&ends, &off);
	let goes = c.xor(&on, &starts);
	let before_on = c.of(Source::Before, step::ON);
	let before_off = c.xor(&before_on, &ones);
	c.disjoint(&goes, &before_off);
	Run {
		on,
		starts,
		ends,
		goes,
	}
}

/// That `count`, which is the word `at` of the row, is `from` at the
/// first row of a run, one more each row, and `to` at the last.
fn counted<C: Ctx>(c: &mut C, run: &Run<C::V>, count: &C::V, at: usize, from: u32, to: u32) {
	let (one, from, to) = (c.constant(1), c.constant(from), c.constant(to));
	let was = c.of(Source::Before, at);
	let next = c.add(&was, &one);
	held(c, count, &next, &run.goes);
	held(c, count, &from, &run.starts);
	held(c, count, &to, &run.ends);
}

/// A read of the text: the window that the low bits of `by` pick is
/// `window`, which had been read `read[0]` times, and has now been
/// read `read[1]`: one more, in a row that is in use.
fn read<C: Ctx>(
	c: &mut C,
	lists: &mut Lists<C::V>,
	on: &C::V,
	by: &C::V,
	read: &[C::V],
	window: &[C::V],
) {
	let (kind, low, one) = (
		c.constant(TEXT),
		c.constant(WINDOWS as u32 - 1),
		c.constant(1),
	);
	let head = vec![c.and(on, &kind), c.and(by, &low)];
	let one = c.and(on, &one);
	let after = c.add(&read[0], &one);
	let differs = c.xor(&read[1], &after);
	c.zero(&differs);
	let parts = || window.chunks(4).map(|four| four.to_vec());
	let list = |count: &C::V| -> Vec<Part<C::V>> {
		[head.clone(), vec![count.clone()]]
			.into_iter()
			.chain(parts())
			.collect()
	};
	lists.receives.push(list(&read[0]));
	lists.sends.push(list(&read[1]));
}

/// Each of `words`, or nothing where `mask` is not set: as words of
/// the row, one after another.
fn masked<C: Ctx>(c: &mut C, mask: &C::V, words: &[C::V]) -> Vec<C::V> {
	words.iter().map(|word| c.and(mask, word)).collect()
}

/// `words` as parts of four.
fn parts<V: Clone>(words: &[V]) -> impl Iterator<Item = Part<V>> + '_ {
	words.chunks(4).map(|four| four.to_vec())
}

/// A step of an item, of which an item is `steps`.
fn step_row<C: Ctx>(c: &mut C, steps: u32) -> Lists<C::V> {
	let run = run(c);
	let (count, index) = (c.free(), c.free());
	let (key, next, window, reads) = (free(c, 8), free(c, 8), free(c, 16), free(c, 2));
	let mut lists = Lists::default();
	counted(c, &run, &count, step::COUNT, 1, steps);
	// The same item all the way: and the key is the one that the row
	// before came to, or at the first, the one that the item's number
	// begins from.
	let was = c.of(Source::Before, step::INDEX);
	held(c, &index, &was, &run.goes);
	let (domain, nothing) = (c.constant(Domain::WorkItem as u32), c.constant(0));
	for (at, word) in key.iter().enumerate() {
		let was = c.of(Source::Before, step::NEXT + at);
		held(c, word, &was, &run.goes);
		let begins = [&domain, &index].get(at).copied().unwrap_or(&nothing);
		held(c, word, begins, &run.starts);
	}
	// The window that the key picks, and its hash under the key.
	read(c, &mut lists, &run.on, &key[1], &reads, &window);
	let asked = [COMPRESSION, 64, FLAGS].map(|word| c.constant(word));
	let asked = masked(c, &run.on, &asked);
	let hash = [asked]
		.into_iter()
		.chain(parts(&key))
		.chain(parts(&window))
		.chain(parts(&next));
	lists.sends.push(hash.collect());
	// And at the last, the item: its number, the key that it came to
	// and the key before.
	let kind = c.constant(ITEM);
	let head = masked(c, &run.ends, &[kind, index]);
	let (last, before) = (masked(c, &run.ends, &next), masked(c, &run.ends, &key));
	lists.sends.push(
		[head]
			.into_iter()
			.chain(parts(&last))
			.chain(parts(&before))
			.collect(),
	);
	lists
}

/// `a` times FNV's prime, what is carried out of the top lost: of a
/// word of the row as it is.
fn times_prime<C: Ctx>(c: &mut C, a: &C::V) -> C::V {
	// `of` moved up by `by` bits: turned, and what came round to the
	// bottom left out.
	let up = |c: &mut C, of: &C::V, by: u32| {
		let (turned, kept) = (c.rotr(of, 32 - by), c.constant(!0 << by));
		c.and(&turned, &kept)
	};
	let twice = c.up(a);
	let thrice = c.add(a, &twice);
	let sum = up(c, a, 4);
	let sum = c.add(&thrice, &sum);
	let more = up(c, &thrice, 7);
	let sum = c.add(&sum, &more);
	let more = up(c, a, 24);
	c.add(&sum, &more)
}

/// A read of a header's work, of which the work is `reads`.
fn mix_row<C: Ctx>(c: &mut C, reads: u32) -> Lists<C::V> {
	let run = run(c);
	let (count, mask) = (c.free(), c.free());
	let (seed, mix, items, window) = (free(c, 8), free(c, MIX), free(c, 32), free(c, 16));
	let (read_counts, out) = (free(c, 2), free(c, MIX));
	let mut lists = Lists::default();
	counted(c, &run, &count, mix::COUNT, 0, reads - 1);
	// The same pairs and the same seed all the way: and the mix is
	// what the row before left, or at the first, what the seed begins.
	let was = c.of(Source::Before, mix::MASK);
	held(c, &mask, &was, &run.goes);
	for (at, word) in seed.iter().enumerate() {
		let was = c.of(Source::Before, mix::SEED + at);
		held(c, word, &was, &run.goes);
	}
	for (at, word) in mix.iter().enumerate() {
		let was = c.of(Source::Before, mix::OUT + at);
		held(c, word, &was, &run.goes);
		held(c, word, &seed[at % 8], &run.starts);
	}
	// What the read picks: a pair of items, and a window.
	let picked: Vec<C::V> = [(0, 0), (1, 16)]
		.into_iter()
		.map(|(of_seed, of_mix)| {
			let numbered = c.xor(&count, &seed[of_seed]);
			let numbered = c.checkpoint(&numbered);
			let product = times_prime(c, &numbered);
			c.xor(&product, &mix[of_mix])
		})
		.collect();
	let pair = c.and(&picked[0], &mask);
	let (kind, one) = (c.constant(ITEM), c.constant(1));
	let one = c.and(&run.on, &one);
	for (which, item) in items.chunks(16).enumerate() {
		// The first of the pair is twice the pair's number, and the
		// second is one more.
		let mut index = c.up(&pair);
		if which == 1 {
			index = c.xor(&index, &one);
		}
		let head = vec![c.and(&run.on, &kind), c.checkpoint(&index)];
		lists
			.receives
			.push([head].into_iter().chain(parts(item)).collect());
	}
	read(c, &mut lists, &run.on, &picked[1], &read_counts, &window);
	// The mix after: each word times the prime, with a word of the
	// items and a word of the window.
	for (at, word) in mix.iter().enumerate() {
		let product = times_prime(c, word);
		let with = c.xor(&items[at], &window[at % 16]);
		let after = c.xor(&product, &with);
		let differs = c.xor(&out[at], &after);
		c.zero(&differs);
	}
	// And at the last, what was mixed.
	let kind = c.constant(MIXED);
	let head = masked(c, &run.ends, &[kind, mask]);
	let (from, last) = (masked(c, &run.ends, &seed), masked(c, &run.ends, &out));
	lists.sends.push(
		[head]
			.into_iter()
			.chain(parts(&from))
			.chain(parts(&last))
			.collect(),
	);
	lists
}

/// The circuit of the steps of items that are `steps` steps each.
pub fn steps(steps: u32) -> Circuit {
	let mut symbolic = Symbolic::new();
	let lists = step_row(&mut symbolic, steps);
	lists.put(&mut symbolic);
	symbolic.finish(0, 0)
}

/// The circuit of the mixing of work that is `reads` reads.
pub fn mixing(reads: u32) -> Circuit {
	assert!(reads > 0, "work of no reads");
	let mut symbolic = Symbolic::new();
	let lists = mix_row(&mut symbolic, reads);
	lists.put(&mut symbolic);
	symbolic.finish(0, 0)
}

/// The rows of a table of runs, when `given` is what the prover gives
/// each row that is in use, of `count` words, and `row` makes a row:
/// as many rows as a power of two, and `2^least` at the least.
fn rows(
	circuit: &Circuit,
	given: &[Vec<u32>],
	count: usize,
	least: usize,
	row: impl Fn(&mut Concrete),
) -> Vec<u32> {
	let cols = 1usize << circuit.log_cols;
	let rows = given.len().next_power_of_two().max(1 << least);
	let mut words = vec![0u32; cols * rows];
	let idle = vec![0u32; count];
	// The row before the first is the last: so they are gone through
	// twice, and the second time each has the row before it.
	let mut before = vec![0u32; cols];
	for pass in 0..2 {
		for at in 0..rows {
			let mut concrete = Concrete::new(given.get(at).unwrap_or(&idle), &before, &[], &[]);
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

/// The work of some headers, as it is gathered for a proof: each step
/// of each item and each read a row, with the hashes that the steps
/// ask for put with the table that does them, and each window's reads
/// counted.
pub struct Work {
	params: Params,
	steps: Vec<Vec<u32>>,
	mixes: Vec<Vec<u32>>,
	/// How many times each window has been read.
	read: Vec<u32>,
	pub asked: Compressions,
	/// The fewest rows that the steps' table is to have, as a power of
	/// two.
	least: usize,
}

impl Work {
	/// No work yet, of the kind that `params` says.
	pub fn new(params: Params) -> Self {
		Self {
			params,
			steps: Vec::new(),
			mixes: Vec::new(),
			read: vec![0; WINDOWS],
			asked: Compressions::new(),
			least: 0,
		}
	}

	/// How many steps of items there are, and how many reads.
	pub fn counts(&self) -> (usize, usize) {
		(self.steps.len(), self.mixes.len())
	}

	/// A read of the window `at`: how many times it had been read, and
	/// has been now.
	fn read(&mut self, at: usize) -> [u32; 2] {
		self.read[at] += 1;
		[self.read[at] - 1, self.read[at]]
	}

	/// The item of the number `index`, each step of it a row.
	fn item(&mut self, index: u32) -> Item {
		let mask = |set: bool| if set { !0 } else { 0 };
		let (mut before, mut key) = ([0; 8], first(index));
		for count in 1..=self.params.steps {
			let at = picked(key[1]);
			let call = Call {
				cv: key,
				block: window(at),
				len: 64,
				flags: FLAGS,
			};
			let next = self.asked.push(call);
			let mut free = vec![
				!0,
				mask(count == 1),
				mask(count == self.params.steps),
				count,
				index,
			];
			free.extend(key);
			free.extend(next);
			free.extend(call.block);
			free.extend(self.read(at));
			self.steps.push(free);
			(before, key) = (key, next);
		}
		std::array::from_fn(|at| if at < 8 { key[at] } else { before[at - 8] })
	}

	/// The mixing of one header's work, which begins from `seed`,
	/// among the pairs of items that `mask` leaves
	/// ([`crate::work::mixing`]): each read a row, and each item that
	/// is read made, a step a row. The mix that it comes to is given.
	pub fn push(&mut self, mask: u32, seed: &[u32; 8]) -> [u32; MIX] {
		let set = |set: bool| if set { !0 } else { 0 };
		let mut mix = begun(seed);
		for read in 0..self.params.reads {
			let (index, at) = picks(read, seed, &mix, mask);
			let (first, second) = (self.item(index), self.item(index + 1));
			let text = window(at);
			let after = mixed(&mix, [&first, &second], &text);
			let mut free = vec![
				!0,
				set(read == 0),
				set(read + 1 == self.params.reads),
				read,
				mask,
			];
			free.extend(seed);
			free.extend(mix);
			free.extend(first);
			free.extend(second);
			free.extend(text);
			free.extend(self.read(at));
			free.extend(after);
			self.mixes.push(free);
			mix = after;
		}
		mix
	}

	/// Has the steps' table be of `2^log_rows` rows at the least.
	pub fn at_least(&mut self, log_rows: usize) {
		self.least = log_rows;
	}

	/// The rows of the text's table: for each window, how many times
	/// it was read.
	pub fn text(&self) -> Vec<u32> {
		let row = |count: &u32| std::iter::once(*count).chain([0; TEXT_ROW - 1]);
		self.read.iter().flat_map(row).collect()
	}

	/// The rows of the steps' table.
	pub fn steps(&self, circuit: &Circuit) -> Vec<u32> {
		let steps = self.params.steps;
		rows(circuit, &self.steps, step::FREE, self.least, |concrete| {
			step_row(concrete, steps);
		})
	}

	/// The rows of the mixing's table.
	pub fn mixing(&self, circuit: &Circuit) -> Vec<u32> {
		let reads = self.params.reads;
		rows(circuit, &self.mixes, mix::FREE, 0, |concrete| {
			mix_row(concrete, reads);
		})
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, commit_programs, prove, verify};
	use crate::ask::{Lists, MIXED, TEXT};
	use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::commit::Params as Commitment;
	use crate::compression;
	use crate::transcript::Transcript;
	use crate::work::{self, MIX, PRIME, Params, WINDOWS, item, picked, window};
	use crate::worked::{
		PROGRAM, Work, mix, mix_row, mixing, program, read, step, step_row, steps, text,
		times_prime,
	};
	use std::sync::OnceLock;

	/// Work that is quick: few steps, few reads, a small table.
	const SMALL: Params = Params {
		steps: 5,
		reads: 3,
		log_items: 6,
		log_most: 8,
		epoch: 10,
	};

	/// What is the same for every test, made once: the circuits of the
	/// text, the steps, the mixing and the compressions, of what takes
	/// what was mixed, and the text's program.
	struct Shared {
		text: Circuit,
		steps: Circuit,
		mixing: Circuit,
		compressions: Circuit,
		taker: Circuit,
		program: Vec<u32>,
	}

	fn shared() -> &'static Shared {
		static MADE: OnceLock<Shared> = OnceLock::new();
		MADE.get_or_init(|| Shared {
			text: text(),
			steps: steps(SMALL.steps),
			mixing: mixing(SMALL.reads),
			compressions: compression::circuit(),
			taker: taker(),
			program: program(),
		})
	}

	/// A table that takes what was mixed: its one row receives the
	/// list that says so, and nothing else is said of its words.
	fn taker() -> Circuit {
		let mut symbolic = Symbolic::new();
		for _ in 0..2 + 8 + MIX {
			symbolic.free();
		}
		let rest = (0..10).map(|at| Sum::of(Source::Row, 2 + 4 * at, 4));
		symbolic.receive(
			std::iter::once(Sum::of(Source::Row, 0, 2))
				.chain(rest)
				.collect(),
		);
		symbolic.finish(0, 0)
	}

	/// The row of that table, which takes that `mix` was mixed from
	/// `seed` among the pairs that `mask` leaves.
	fn taken(mask: u32, seed: &[u32; 8], mix: &[u32; MIX]) -> Vec<u32> {
		let mut words = vec![MIXED, mask];
		words.extend(seed);
		words.extend(mix);
		words.resize(64, 0);
		words
	}

	const SEED: [u32; 8] = [0x1234_5678, 0x9abc_def0, 3, 4, 5, 6, 7, 0xffff_ffff];

	/// The work of one header, gathered: and the mix that it came to.
	fn gathered() -> (Work, [u32; MIX]) {
		let mut work = Work::new(SMALL);
		let mix = work.push(31, &SEED);
		(work, mix)
	}

	/// The text's table with only the windows that `work` read, which
	/// is as good as the whole of it for what is sent and received,
	/// and quicker to look through: its rows, and its program.
	fn short(work: &Work) -> (Vec<u32>, Vec<u32>) {
		let whole = &shared().program;
		let read: Vec<usize> = (0..WINDOWS).filter(|at| work.read[*at] > 0).collect();
		let rows = read.iter().flat_map(|at| [work.read[*at], 0, 0, 0]);
		let program = read.iter().flat_map(|at| &whole[PROGRAM * at..][..PROGRAM]);
		(rows.collect(), program.copied().collect())
	}

	/// The rows of every table: the text, the steps, the mixing, the
	/// compressions, and what takes the mix. And last, the text's
	/// program.
	fn rows(work: &Work, taken: Vec<u32>) -> [Vec<u32>; 6] {
		let shared = shared();
		let (text, program) = short(work);
		[
			text,
			work.steps(&shared.steps),
			work.mixing(&shared.mixing),
			work.asked.rows(&shared.compressions),
			taken,
			program,
		]
	}

	/// Those rows as tables.
	fn tables(rows: &[Vec<u32>; 6]) -> Vec<Table<'_>> {
		let shared = shared();
		let circuits = [
			&shared.text,
			&shared.steps,
			&shared.mixing,
			&shared.compressions,
			&shared.taker,
		];
		let mut tables = Vec::with_capacity(5);
		for (at, (circuit, words)) in circuits.into_iter().zip(rows).enumerate() {
			let program: &[u32] = if at == 0 { &rows[5] } else { &[] };
			tables.push(Table {
				circuit,
				words,
				program,
				public: &[],
			});
		}
		tables
	}

	/// Whether every table holds, and what they send is what they
	/// receive.
	fn holds(rows: &[Vec<u32>; 6]) -> bool {
		let tables = tables(rows);
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn worked_circuits() {
		// The text is a word a row, with its program; a step is a
		// narrow row, and a read a wide one, for its 34 products.
		let shared = shared();
		let sizes = [&shared.text, &shared.steps, &shared.mixing]
			.map(|circuit| (circuit.log_cols, circuit.constraints.len()));
		assert_eq!(sizes, [(2, 0), (7, 53), (9, 408)]);
		assert_eq!(
			(shared.text.program_cols, shared.program.len()),
			(PROGRAM, PROGRAM * WINDOWS)
		);
		assert_eq!(&shared.program[PROGRAM * 9..][..2], &[TEXT, 9]);
		assert_eq!(shared.program[PROGRAM * 9 + 2..][..16], window(9));
		// A step reads the text, asks for a hash and says an item; a
		// read receives two items, reads the text, and says the mix.
		let traffic = [&shared.text, &shared.steps, &shared.mixing]
			.map(|circuit| (circuit.sends.len(), circuit.receives.len()));
		assert_eq!(traffic, [(1, 1), (3, 1), (2, 3)]);
		for circuit in [&shared.steps, &shared.mixing] {
			assert!(circuit.muls.is_empty() && circuit.public_sends.is_empty());
			assert_eq!((circuit.program_cols, circuit.public_words), (0, 0));
		}
	}

	#[test]
	fn worked_prime() {
		// A word times the prime, as the row makes it.
		for a in [
			0,
			1,
			2,
			0x8000_0000,
			0xffff_ffff,
			0x1234_5678,
			0x00ff_ff00,
			PRIME,
		] {
			let free = [a];
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			let word = concrete.free();
			assert_eq!(
				times_prime(&mut concrete, &word),
				a.wrapping_mul(PRIME),
				"{:#x}",
				a
			);
		}
	}

	#[test]
	fn worked_work() {
		// A header's work, each step and each read a row: the mix is
		// the work's, every table holds, and what they send is what
		// they receive.
		let (work, mix) = gathered();
		assert_eq!(
			mix,
			work::mixing(SMALL.reads, 31, &SEED, |index| item(SMALL.steps, index))
		);
		// Two items a read, and a hash a step.
		assert_eq!(work.counts(), (2 * 3 * 5, 3));
		assert_eq!(work.asked.len(), 30);
		// Each window that was read is counted: a step each, and a
		// read each.
		assert_eq!(work.text().iter().sum::<u32>(), 30 + 3);
		let all = rows(&work, taken(31, &SEED, &mix));
		assert_eq!((all[1].len(), all[2].len()), (32 * 128, 4 * 512));
		assert!(holds(&all));
		// What was mixed is that mix, from that seed, among those
		// pairs: and nothing else.
		let mut other = mix;
		other[31] ^= 1;
		let mut seed = SEED;
		seed[7] ^= 1;
		for taken in [
			taken(31, &SEED, &other),
			taken(31, &seed, &mix),
			taken(63, &SEED, &mix),
		] {
			assert!(!balanced(&tables(&rows(&work, taken))));
		}
		// Nor is the work of another header's seed what was mixed
		// from this one.
		let mut two = Work::new(SMALL);
		let first = two.push(31, &SEED);
		let second = two.push(63, &seed);
		assert_eq!(first, mix);
		assert_ne!(second, mix);
		assert_eq!(two.counts(), (60, 6));
		// Two headers' work in one set of tables, with the whole of
		// the text: each is said, and one of them is not both.
		let mut both = taken(31, &SEED, &first);
		both.extend(taken(63, &seed, &second));
		let mut all = rows(&two, both);
		(all[0], all[5]) = (two.text(), shared().program.clone());
		assert_eq!(all[0].len(), 4 * WINDOWS);
		assert!(holds(&all));
		let mut one = all.clone();
		one[4].truncate(64);
		assert!(!balanced(&tables(&one)));
	}

	/// How many words of a row are used, when `row` makes it.
	fn used(row: impl Fn(&mut Concrete)) -> usize {
		let nothing = vec![0; 512];
		let mut concrete = Concrete::new(&nothing, &nothing, &[], &[]);
		row(&mut concrete);
		concrete.words.len()
	}

	/// What the one row `row` of a table of `circuit` sends and
	/// receives, each list as numbers, and sorted.
	fn traffic(circuit: &Circuit, row: &[u32]) -> [Vec<Vec<u128>>; 2] {
		let table = Table {
			circuit,
			words: row,
			program: &[],
			public: &[],
		};
		let (sends, receives) = table.traffic();
		[sends, receives].map(|lists| {
			let mut lists: Vec<Vec<u128>> = lists
				.iter()
				.map(|list| list.iter().map(|element| element.0).collect())
				.collect();
			lists.sort();
			lists
		})
	}

	/// Whether no word of the row `row` of the table `which` can be
	/// other than it is: with a bit of it turned, the row no longer
	/// holds, or the row after does not, or what it sends and receives
	/// is other than it was.
	fn bound(all: &[Vec<u32>; 6], which: usize, row: usize, used: usize) -> Result<(), usize> {
		let circuit = tables(all)[which].circuit;
		let cols = 1usize << circuit.log_cols;
		let own = |rows: &[Vec<u32>; 6]| rows[which][cols * row..][..cols].to_vec();
		let before = traffic(circuit, &own(all));
		for word in 0..used {
			let mut altered = all.clone();
			altered[which][cols * row + word] ^= 1;
			let tables = tables(&altered);
			let broken = tables[which].broken_at(row).is_some()
				|| tables[which].broken_at(row + 1).is_some();
			if !broken && traffic(circuit, &own(&altered)) == before {
				return Err(word);
			}
		}
		Ok(())
	}

	#[test]
	fn worked_bound() {
		// No word of a step or of a read can be other than it is: of
		// the first row of a run, of one within it, and of the last.
		let (work, mix) = gathered();
		let all = rows(&work, taken(31, &SEED, &mix));
		assert!(holds(&all));
		let words = used(|concrete| drop(step_row(concrete, SMALL.steps)));
		assert!(words > step::FREE && words <= 128);
		for row in [0, 2, 4, 5] {
			assert_eq!(bound(&all, 1, row, words), Ok(()), "step {}", row);
		}
		let words = used(|concrete| drop(mix_row(concrete, SMALL.reads)));
		assert!(words > mix::FREE && words <= 512);
		for row in 0..3 {
			assert_eq!(bound(&all, 2, row, words), Ok(()), "read {}", row);
		}
	}

	/// The work of one header with `change` made to what the prover
	/// gives the steps' rows, or the reads': whether the tables that
	/// the rows are of still hold.
	fn forced(change: impl Fn(&mut Work)) -> bool {
		let (mut work, _) = gathered();
		change(&mut work);
		let shared = shared();
		let (steps, mixing) = (work.steps(&shared.steps), work.mixing(&shared.mixing));
		let table = |circuit: &'static Circuit, words: &'_ [u32]| {
			let table = Table {
				circuit,
				words,
				program: &[],
				public: &[],
			};
			table.broken().is_none()
		};
		table(&shared.steps, &steps) && table(&shared.mixing, &mixing)
	}

	#[test]
	fn worked_rules() {
		// What holds the rows of an item together, and of a header's
		// work: each tried by a prover who gives whatever might get by.
		assert!(forced(|_| {}));
		// An item cut short, or that goes on past its steps.
		assert!(!forced(|work| {
			work.steps[3][2] = !0;
			work.steps[4][1] = !0;
			work.steps[4][2] = 0;
		}));
		// One whose last row does not say that it is: the rows hold,
		// and the item is said by nothing, so the read that wants it
		// has it from nowhere. As a window that is not the text's is
		// no matter of the rows, and is not what the text sends.
		for change in [
			|work: &mut Work| work.steps[4][2] = 0,
			|work: &mut Work| work.steps[1][step::WINDOW] ^= 1,
		] {
			assert!(forced(change));
			let (mut work, mix) = gathered();
			change(&mut work);
			assert!(!balanced(&tables(&rows(&work, taken(31, &SEED, &mix)))));
		}
		assert!(!forced(|work| {
			work.steps[4][2] = 0;
			work.steps[5][1] = 0;
		}));
		// One that does not begin from its number's key: of another
		// number all the way, or with a key of the prover's own.
		assert!(!forced(|work| work.steps[..5]
			.iter_mut()
			.for_each(|row| row[step::INDEX] ^= 1)));
		assert!(!forced(|work| work.steps[0][step::KEY + 5] = 1));
		assert!(!forced(|work| work.steps[0][step::KEY] = 0));
		// One that changes its number on the way, or whose key is not
		// the key that the row before came to.
		assert!(!forced(|work| work.steps[2][step::INDEX] ^= 1));
		assert!(!forced(|work| work.steps[2][step::KEY + 3] ^= 1));
		// A count that does not go up by one, or begins elsewhere.
		assert!(!forced(|work| work.steps[2][step::COUNT] = 2));
		assert!(!forced(|work| work.steps[0][step::COUNT] = 0));
		// A row that goes on from one that is not in use: the first
		// of the table, when the row before it is the last.
		assert!(!forced(|work| work.steps[0][1] = 0));
		// A read that is not counted as one more.
		assert!(!forced(|work| work.steps[1][step::READ + 1] += 1));
		// A row that is not in use and says that it begins an item.
		assert!(!forced(|work| work
			.steps
			.push([vec![0, !0], vec![0; step::FREE - 2]].concat())));
		// A mask that is not one bit in every place.
		assert!(!forced(|work| work.steps[1][0] = 1));

		// Work that begins from other than its seed, or that reads on
		// from other than what the read before left.
		assert!(!forced(|work| work.mixes[0][mix::MIX + 9] ^= 1));
		assert!(!forced(|work| work.mixes[1][mix::MIX + 9] ^= 1));
		// That changes its seed or its pairs on the way.
		assert!(!forced(|work| work.mixes[2][mix::SEED + 2] ^= 1));
		assert!(!forced(|work| work.mixes[2][mix::MASK] = 63));
		// That ends a read early, or does not number its reads.
		assert!(!forced(|work| work.mixes[1][2] = !0));
		assert!(!forced(|work| work.mixes[1][mix::COUNT] = 2));
		// Whose mix after a read is not the items mixed in.
		assert!(!forced(|work| work.mixes[1][mix::OUT + 20] ^= 1 << 31));
		// The items themselves are the bus's to hold: a read with
		// another item still holds as a row, and is not what the steps
		// said.
		let another = |work: &mut Work| {
			work.mixes[0][mix::ITEMS + 3] ^= 1;
			work.mixes[0][mix::OUT + 3] ^= 1;
			work.mixes[1][mix::MIX + 3] ^= 1;
		};
		let (mut work, mix) = gathered();
		another(&mut work);
		let shared = shared();
		let mixing = work.mixing(&shared.mixing);
		let table = Table {
			circuit: &shared.mixing,
			words: &mixing,
			program: &[],
			public: &[],
		};
		assert!(table.broken_at(0).is_none());
		assert!(!balanced(&tables(&rows(&work, taken(31, &SEED, &mix)))));
	}

	/// A table that reads the text and does nothing else: a row is
	/// whether it is in use, a word that picks a window, the counts
	/// before and after, and the window.
	fn reader() -> Circuit {
		let mut symbolic = Symbolic::new();
		let words: Vec<_> = (0..20).map(|_| symbolic.free()).collect();
		let mut lists = Lists::default();
		read(
			&mut symbolic,
			&mut lists,
			&words[0],
			&words[1],
			&words[2..4],
			&words[4..],
		);
		lists.put(&mut symbolic);
		symbolic.finish(0, 0)
	}

	/// Whether the text, read as `reads` says, each a word that picks,
	/// the count before and the window, is balanced with the text's
	/// own table when that says each window was read `counted` times.
	fn read_as(reads: &[(u32, u32, [u32; 16])], counted: &[(usize, u32)]) -> bool {
		let circuit = reader();
		let cols = 1usize << circuit.log_cols;
		let mut words = vec![0u32; cols * reads.len().next_power_of_two()];
		for ((by, count, window), row) in reads.iter().zip(words.chunks_exact_mut(cols)) {
			let mut free = vec![!0, *by, *count, *count + 1];
			free.extend(window);
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			let taken: Vec<u32> = (0..20).map(|_| concrete.free()).collect();
			read(
				&mut concrete,
				&mut Lists::default(),
				&taken[0],
				&taken[1],
				&taken[2..4],
				&taken[4..],
			);
			row[..concrete.words.len()].copy_from_slice(&concrete.words);
		}
		// Of the text, the windows that are spoken of: the rest are
		// read by nothing, and say nothing.
		let shared = shared();
		let mut spoken: Vec<usize> = reads.iter().map(|(by, ..)| picked(*by)).collect();
		spoken.extend(counted.iter().map(|(at, _)| at));
		spoken.sort();
		spoken.dedup();
		let count = |at: &usize| {
			counted
				.iter()
				.find(|(of, _)| of == at)
				.map_or(0, |(_, count)| *count)
		};
		let counts: Vec<u32> = spoken.iter().flat_map(|at| [count(at), 0, 0, 0]).collect();
		let program: Vec<u32> = spoken
			.iter()
			.flat_map(|at| &shared.program[PROGRAM * at..][..PROGRAM])
			.copied()
			.collect();
		let readers = Table {
			circuit: &circuit,
			words: &words,
			program: &[],
			public: &[],
		};
		let text = Table {
			circuit: &shared.text,
			words: &counts,
			program: &program,
			public: &[],
		};
		readers.broken().is_none() && balanced(&[text, readers])
	}

	#[test]
	fn worked_text() {
		// The text read as a memory: a window that is read is the
		// text's, and each read is counted.
		assert!(read_as(&[], &[(3, 0)]));
		let (seven, last) = (window(7), window(WINDOWS - 1));
		// A window is picked by the low bits of a word.
		assert!(read_as(&[(7, 0, seven)], &[(7, 1)]));
		assert!(read_as(&[(0xabcd_8007, 0, seven)], &[(7, 1)]));
		assert!(read_as(&[(0xffff_ffff, 0, last)], &[(WINDOWS - 1, 1)]));
		// Three reads of one window and one of another, in any order
		// of rows.
		let reads = [
			(7, 1, seven),
			(0x7fff, 0, last),
			(7, 0, seven),
			(7, 2, seven),
		];
		assert!(read_as(&reads, &[(7, 3), (WINDOWS - 1, 1)]));
		// A read that the text does not count, or counts twice.
		assert!(!read_as(&[(7, 0, seven)], &[]));
		assert!(!read_as(&[(7, 0, seven)], &[(7, 2)]));
		// Two reads that are both the first.
		assert!(!read_as(&[(7, 0, seven), (7, 0, seven)], &[(7, 2)]));
		assert!(!read_as(&[(7, 0, seven), (7, 0, seven)], &[(7, 1)]));
		// A window that is another window's words, or no window's.
		assert!(!read_as(&[(7, 0, last)], &[(7, 1)]));
		let mut other = seven;
		other[15] ^= 1 << 31;
		assert!(!read_as(&[(7, 0, other)], &[(7, 1)]));
		// Such a window read round and round, from no row of the text:
		// the count never comes back to where it began.
		assert!(!read_as(
			&[(7, 5, other), (7, 6, other), (7, 7, other)],
			&[]
		));
		// A row that is not in use reads nothing, whatever it holds.
		let circuit = reader();
		let mut junk = vec![0u32; 1 << circuit.log_cols];
		junk[1..20].fill(9);
		junk[21] = 9;
		let table = Table {
			circuit: &circuit,
			words: &junk,
			program: &[],
			public: &[],
		};
		let (sends, receives) = table.traffic();
		assert_eq!(sends, receives);
	}

	#[test]
	#[should_panic(expected = "work of no reads")]
	fn worked_no_reads() {
		mixing(0);
	}

	#[test]
	fn worked_at_least() {
		let (mut work, mix) = gathered();
		work.at_least(7);
		let all = rows(&work, taken(31, &SEED, &mix));
		assert_eq!(all[1].len(), 128 * 128);
		assert!(holds(&all));
	}

	/// A commitment for the tests: of no strength, and quick.
	fn template() -> Commitment {
		Commitment {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 4,
			query_bits: 0,
			round_bits: 0,
		}
	}

	/// Proves `tables`, of which the first is the text, and gives
	/// whether the proof is taken: and whether it is taken by one who
	/// has another text. The text's program is committed to with the
	/// rows, and is to be no more than they are: so this is for work
	/// of the chain's size, whose tables are greater than the text.
	fn proven(tables: &[Table]) -> (bool, bool) {
		let programs = commit_programs(&template(), tables);
		let mut transcript = Transcript::new(b"worked");
		let proof = prove(&template(), tables, Some(&programs), &mut transcript);
		let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
		let takes = |root: &[u8; 32]| {
			let mut transcript = Transcript::new(b"worked");
			verify(&template(), &stated, Some(root), &proof, &mut transcript)
		};
		let mut other = tables[0].program.to_vec();
		other[PROGRAM * 5 + 3] ^= 1;
		let mut altered = tables.to_vec();
		altered[0].program = &other;
		let another = commit_programs(&template(), &altered).root();
		(takes(&programs.root()), takes(&another))
	}

	#[test]
	#[ignore = "slow: a header's work as the chain has it, proven"]
	fn worked_main() {
		// 128 items of 254 steps: 32,512 rows of steps, and as many
		// hashes, in tables of 32,768.
		let params = Params::MAIN;
		let mut work = Work::new(params);
		let mask = params.mask_at(0);
		let mix = work.push(mask, &SEED);
		assert_eq!(
			mix,
			work::mixing(params.reads, mask, &SEED, |index| item(params.steps, index))
		);
		assert_eq!(work.counts(), (32_512, 64));
		assert_eq!(work.asked.len(), 32_512);
		let (steps, mixing) = (steps(params.steps), mixing(params.reads));
		let shared = shared();
		let rows = [
			work.text(),
			work.steps(&steps),
			work.mixing(&mixing),
			work.asked.rows(&shared.compressions),
			taken(mask, &SEED, &mix),
			shared.program.clone(),
		];
		assert_eq!((rows[1].len() >> 7, rows[3].len() >> 9), (32_768, 32_768));
		let mut tables = tables(&rows);
		(tables[1].circuit, tables[2].circuit) = (&steps, &mixing);
		assert!(tables.iter().all(|table| table.broken().is_none()) && balanced(&tables));
		assert_eq!(proven(&tables), (true, false));
		// And not of another mix.
		let mut other = mix;
		other[0] ^= 1;
		let other = taken(mask, &SEED, &other);
		tables[4].words = &other;
		assert!(!proven(&tables).0);
	}
}
