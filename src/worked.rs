//! The work of a header, as tables ([`crate::work`]): the text and
//! the cache, the items that the work reads and the steps that they
//! are made by, and the mixing of them.
//!
//! # The text and the cache, read as memories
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
//! The cache is a table of the same circuit, whose program is the
//! cache: a row for each entry.
//!
//! # The steps
//!
//! A row is one step of an item: the item's mix as the step finds it,
//! the entry of the cache and the window of the text that the mix
//! picks, and the mix as the step leaves it. The rows of an item lie
//! one after another, as the levels of a way up a tree do
//! ([`crate::climb`]): the first says that it is the first, and
//! receives the mix that the item begins with; each other has the mix
//! that the row before left; and the last, which is as many steps
//! from the first as an item is, says the mix that it leaves, with
//! the item's number.
//!
//! # The items
//!
//! A row is one item, where it begins and where it ends. It reads the
//! window that the item's number picks, has it hashed under the
//! number's key, and says the mix that the item begins with, which is
//! that hash twice over: the first of the item's steps receives it.
//! And it receives what the last of them leaves, has that hashed under
//! the item's two keys, and says the item on the bus: its number, and
//! the two hashes.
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

use crate::ask::{BEGINS, CACHE, COMPRESSION, ITEM, Lists, MIXED, Part, STEPPED, TEXT};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::compression::{Call, Compressions};
use crate::field::F;
use crate::hash::Domain;
use crate::work::{
	ENTRY, Item, MIX, Params, WINDOWS, begun, cache, end_key, first, mixed, picked, picks,
	step_picks, stepped, window,
};

/// The flags of a hash of one block that is all of what is hashed.
const FLAGS: u32 = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;

/// How many words of program a row of the text has: what says that it
/// is a window, the window's number, and its sixteen words, which are
/// eighteen of them. A program is a power of two of words a row.
pub const PROGRAM: usize = 32;

/// How many words a row of the text is: the count, and no more that
/// anything is said of. A row is no less than an element.
const TEXT_ROW: usize = 4;

/// The circuit of the text: and of the cache, which is read in the
/// same way, and is a table of this circuit with a program of its
/// own.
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

/// The program of the cache of `2^log` entries: for each entry, that
/// it is one, its number and its words. It is a program of the text's
/// circuit, as the cache's table is a table of it.
pub fn cache_program(log: u32) -> Vec<u32> {
	let cache = cache(log);
	let mut words = Vec::with_capacity(PROGRAM << log);
	for at in 0..1usize << log {
		words.extend([CACHE, at as u32]);
		words.extend(cache.entry(at));
		words.resize(PROGRAM * (at + 1), 0);
	}
	words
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
	/// The item's mix as the step finds it.
	#[cfg(test)]
	pub const MIX: usize = 5;
	/// The entry of the cache, and how many times it had been read,
	/// before this read and after.
	#[cfg(test)]
	pub const ENTRY: usize = 21;
	#[cfg(test)]
	pub const LOOKED: usize = 37;
	/// The window, and how many times it had been read.
	#[cfg(test)]
	pub const WINDOW: usize = 39;
	#[cfg(test)]
	pub const READ: usize = 55;
	/// The mix as the step leaves it.
	pub const OUT: usize = 57;
	pub const FREE: usize = 73;
}

/// Where the words of an item's row are.
mod made {
	/// The item's number: after whether the row is in use.
	#[cfg(test)]
	pub const INDEX: usize = 1;
	/// The key that the item begins under, the window that its number
	/// picks with how many times it had been read, and the hash.
	#[cfg(test)]
	pub const KEY: usize = 2;
	#[cfg(test)]
	pub const WINDOW: usize = 10;
	#[cfg(test)]
	pub const HASH: usize = 28;
	/// The mix that the steps leave.
	#[cfg(test)]
	pub const MIX: usize = 36;
	/// The two keys that it is hashed under, and the two hashes.
	#[cfg(test)]
	pub const KEYS: usize = 52;
	#[cfg(test)]
	pub const HALVES: usize = 68;
	pub const FREE: usize = 84;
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

/// A read of a memory, the text or the cache: `of` is the kind of its
/// rows on the bus, and how many of them there are. The row that the
/// low bits of `by` pick is `words`, which had been read `read[0]`
/// times, and has now been read `read[1]`: one more, in a row that is
/// in use.
fn read<C: Ctx>(
	c: &mut C,
	lists: &mut Lists<C::V>,
	on: &C::V,
	of: (u32, usize),
	by: &C::V,
	read: &[C::V],
	words: &[C::V],
) {
	let (kind, low, one) = (c.constant(of.0), c.constant(of.1 as u32 - 1), c.constant(1));
	let head = vec![c.and(on, &kind), c.and(by, &low)];
	let one = c.and(on, &one);
	let after = c.add(&read[0], &one);
	let differs = c.xor(&read[1], &after);
	c.zero(&differs);
	let parts = || words.chunks(4).map(|four| four.to_vec());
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

/// A step of an item, of which an item is `steps`, made from a cache
/// of `2^log_cache` entries ([`crate::work::stepped`]).
fn step_row<C: Ctx>(c: &mut C, steps: u32, log_cache: u32) -> Lists<C::V> {
	let run = run(c);
	let (count, index) = (c.free(), c.free());
	let (mix, entry, looked) = (free(c, ENTRY), free(c, ENTRY), free(c, 2));
	let (window, reads, out) = (free(c, 16), free(c, 2), free(c, ENTRY));
	let mut lists = Lists::default();
	counted(c, &run, &count, step::COUNT, 1, steps);
	// The same item all the way: and the mix is what the row before
	// left, or at the first, what the item begins with, which is
	// received.
	let was = c.of(Source::Before, step::INDEX);
	held(c, &index, &was, &run.goes);
	for (at, word) in mix.iter().enumerate() {
		let was = c.of(Source::Before, step::OUT + at);
		held(c, word, &was, &run.goes);
	}
	let kind = c.constant(BEGINS);
	let head = masked(c, &run.starts, &[kind, index.clone()]);
	let begun = masked(c, &run.starts, &mix);
	lists
		.receives
		.push([head].into_iter().chain(parts(&begun)).collect());
	// What the mix picks: an entry of the cache by its first word, and
	// a window of the text by its tenth.
	read(
		c,
		&mut lists,
		&run.on,
		(CACHE, 1 << log_cache),
		&mix[0],
		&looked,
		&entry,
	);
	read(
		c,
		&mut lists,
		&run.on,
		(TEXT, WINDOWS),
		&mix[9],
		&reads,
		&window,
	);
	// The mix after: each word is the word after it times the prime,
	// with a word of the entry and a word of the window.
	for (at, word) in out.iter().enumerate() {
		let product = times_prime(c, &mix[(at + 1) % ENTRY]);
		let with = c.xor(&entry[at], &window[at]);
		let after = c.xor(&product, &with);
		let differs = c.xor(word, &after);
		c.zero(&differs);
	}
	// And at the last, what the steps leave.
	let kind = c.constant(STEPPED);
	let head = masked(c, &run.ends, &[kind, index]);
	let left = masked(c, &run.ends, &out);
	lists
		.sends
		.push([head].into_iter().chain(parts(&left)).collect());
	lists
}

/// An item, where it begins and where it ends
/// ([`crate::work::item_begun`], [`crate::work::item_ended`]).
fn item_row<C: Ctx>(c: &mut C) -> Lists<C::V> {
	let on = c.free();
	let turned = c.rotr(&on, 1);
	let uneven = c.xor(&on, &turned);
	c.zero(&uneven);
	let index = c.free();
	let (key, window, reads, hash) = (free(c, 8), free(c, 16), free(c, 2), free(c, 8));
	let (mix, keys, halves) = (free(c, ENTRY), free(c, 16), free(c, 16));
	let mut lists = Lists::default();
	// The three keys: the item's number under the domain's, and which
	// of the three it is.
	let (domain, nothing) = (c.constant(Domain::WorkItem as u32), c.constant(0));
	for (which, key) in [&key[..], &keys[..8], &keys[8..]].into_iter().enumerate() {
		let which = c.constant(which as u32);
		for (at, word) in key.iter().enumerate() {
			let to_be = [&domain, &index, &which]
				.get(at)
				.copied()
				.unwrap_or(&nothing);
			held(c, word, to_be, &on);
		}
	}
	// The window that the number picks, hashed under the first key:
	// and the mix that the item begins with, which is that twice over.
	read(c, &mut lists, &on, (TEXT, WINDOWS), &index, &reads, &window);
	let asked = [COMPRESSION, 64, FLAGS].map(|word| c.constant(word));
	let asked = masked(c, &on, &asked);
	let hashed = |key: &[C::V], block: &[C::V], given: &[C::V]| -> Vec<Part<C::V>> {
		[asked.clone()]
			.into_iter()
			.chain(parts(key))
			.chain(parts(block))
			.chain(parts(given))
			.collect()
	};
	lists.sends.push(hashed(&key, &window, &hash));
	let kind = c.constant(BEGINS);
	let head = masked(c, &on, &[kind, index.clone()]);
	let twice = parts(&hash).chain(parts(&hash));
	lists.sends.push([head].into_iter().chain(twice).collect());
	// What the steps leave, hashed under the other two: the item.
	let kind = c.constant(STEPPED);
	let head = masked(c, &on, &[kind, index.clone()]);
	lists
		.receives
		.push([head].into_iter().chain(parts(&mix)).collect());
	lists.sends.push(hashed(&keys[..8], &mix, &halves[..8]));
	lists.sends.push(hashed(&keys[8..], &mix, &halves[8..]));
	let kind = c.constant(ITEM);
	let head = masked(c, &on, &[kind, index]);
	lists
		.sends
		.push([head].into_iter().chain(parts(&halves)).collect());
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
	let text = (TEXT, WINDOWS);
	read(
		c,
		&mut lists,
		&run.on,
		text,
		&picked[1],
		&read_counts,
		&window,
	);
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

/// The circuit of the steps of items that are `steps` steps each, made
/// from a cache of `2^log_cache` entries.
pub fn steps(steps: u32, log_cache: u32) -> Circuit {
	let mut symbolic = Symbolic::new();
	let lists = step_row(&mut symbolic, steps, log_cache);
	lists.put(&mut symbolic);
	symbolic.finish(0, 0)
}

/// The circuit of the items: where each begins, and ends.
pub fn items() -> Circuit {
	let mut symbolic = Symbolic::new();
	let lists = item_row(&mut symbolic);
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

/// The work of some headers, as it is gathered for a proof: each item
/// a row, each step of it and each read a row, with the hashes that
/// the items ask for put with the table that does them, and each
/// window's reads counted, and each entry's of the cache.
pub struct Work {
	params: Params,
	items: Vec<Vec<u32>>,
	steps: Vec<Vec<u32>>,
	mixes: Vec<Vec<u32>>,
	/// How many times each window has been read, and each entry of
	/// the cache.
	read: Vec<u32>,
	looked: Vec<u32>,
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
			items: Vec::new(),
			steps: Vec::new(),
			mixes: Vec::new(),
			read: vec![0; WINDOWS],
			looked: vec![0; 1 << params.log_cache],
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

	/// A read of the entry `at` of the cache, likewise.
	fn looked(&mut self, at: usize) -> [u32; 2] {
		self.looked[at] += 1;
		[self.looked[at] - 1, self.looked[at]]
	}

	/// A hash of one block under `key`, asked for: what it is.
	fn hashed(&mut self, key: [u32; 8], block: [u32; 16]) -> [u32; 8] {
		self.asked.push(Call {
			cv: key,
			block,
			len: 64,
			flags: FLAGS,
		})
	}

	/// The item of the number `index`: a row, and each step of it a
	/// row.
	fn item(&mut self, index: u32) -> Item {
		let mask = |set: bool| if set { !0 } else { 0 };
		let cache = cache(self.params.log_cache);
		// Where it begins.
		let (key, at) = (first(index), picked(index));
		let text = window(at);
		let hash = self.hashed(key, text);
		let mut row = vec![!0, index];
		row.extend(key);
		row.extend(text);
		row.extend(self.read(at));
		row.extend(hash);
		// Its steps.
		let mut mix: [u32; ENTRY] = std::array::from_fn(|at| hash[at % 8]);
		for count in 1..=self.params.steps {
			let (entry, at) = step_picks(&mix, self.params.log_cache);
			let (entry_words, text) = (*cache.entry(entry), window(at));
			let after = stepped(&mix, &entry_words, &text);
			let mut free = vec![
				!0,
				mask(count == 1),
				mask(count == self.params.steps),
				count,
				index,
			];
			free.extend(mix);
			free.extend(entry_words);
			free.extend(self.looked(entry));
			free.extend(text);
			free.extend(self.read(at));
			free.extend(after);
			self.steps.push(free);
			mix = after;
		}
		// And where it ends.
		let keys = [end_key(index, false), end_key(index, true)];
		let halves = keys.map(|key| self.hashed(key, mix));
		row.extend(mix);
		row.extend(keys.concat());
		row.extend(halves.concat());
		self.items.push(row);
		std::array::from_fn(|at| halves[at / 8][at % 8])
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

	/// The rows of the cache's table: for each entry, how many times
	/// it was read.
	pub fn cache(&self) -> Vec<u32> {
		let row = |count: &u32| std::iter::once(*count).chain([0; TEXT_ROW - 1]);
		self.looked.iter().flat_map(row).collect()
	}

	/// The rows of the items' table.
	pub fn items(&self, circuit: &Circuit) -> Vec<u32> {
		rows(circuit, &self.items, made::FREE, 0, |concrete| {
			item_row(concrete);
		})
	}

	/// The rows of the steps' table.
	pub fn steps(&self, circuit: &Circuit) -> Vec<u32> {
		let (steps, log_cache) = (self.params.steps, self.params.log_cache);
		rows(circuit, &self.steps, step::FREE, self.least, |concrete| {
			step_row(concrete, steps, log_cache);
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
	use crate::ask::{CACHE, Lists, MIXED, TEXT};
	use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::commit::Params as Commitment;
	use crate::compression;
	use crate::transcript::Transcript;
	use crate::work::{self, MIX, PRIME, Params, WINDOWS, item, picked, window};
	use crate::worked::{
		PROGRAM, Work, cache_program, item_row, items, made, mix, mix_row, mixing, program, read,
		step, step_row, steps, text, times_prime,
	};

	/// How many rules hold an item's row, and a step's.
	const ITEM_RULES: usize = 39;
	const STEP_RULES: usize = 201;
	use std::sync::OnceLock;

	/// Work that is quick: few steps, few reads, a small table.
	const SMALL: Params = Params {
		steps: 5,
		reads: 3,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	/// What is the same for every test, made once: the circuits of the
	/// text, the items, the steps, the mixing and the compressions, of
	/// what takes what was mixed, and the programs of the text and of
	/// the cache.
	struct Shared {
		text: Circuit,
		items: Circuit,
		steps: Circuit,
		mixing: Circuit,
		compressions: Circuit,
		taker: Circuit,
		program: Vec<u32>,
		cache: Vec<u32>,
	}

	fn shared() -> &'static Shared {
		static MADE: OnceLock<Shared> = OnceLock::new();
		MADE.get_or_init(|| Shared {
			text: text(),
			items: items(),
			steps: steps(SMALL.steps, SMALL.log_cache),
			mixing: mixing(SMALL.reads),
			compressions: compression::circuit(),
			taker: taker(),
			program: program(),
			cache: cache_program(SMALL.log_cache),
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

	/// How many tables there are, and which each is.
	const TABLES: usize = 7;
	const CACHE_AT: usize = 1;
	const ITEMS_AT: usize = 2;
	const STEPS_AT: usize = 3;
	const MIXING_AT: usize = 4;
	const TAKEN_AT: usize = 6;

	/// The rows of every table: the text, the cache, the items, the
	/// steps, the mixing, the compressions, and what takes the mix.
	/// And last, the programs of the text and of the cache.
	type Rows = [Vec<u32>; TABLES + 2];

	fn rows(work: &Work, taken: Vec<u32>) -> Rows {
		let shared = shared();
		let (text, program) = short(work);
		[
			text,
			work.cache(),
			work.items(&shared.items),
			work.steps(&shared.steps),
			work.mixing(&shared.mixing),
			work.asked.rows(&shared.compressions),
			taken,
			program,
			shared.cache.clone(),
		]
	}

	/// Those rows as tables.
	fn tables(rows: &Rows) -> Vec<Table<'_>> {
		let shared = shared();
		let circuits = [
			&shared.text,
			&shared.text,
			&shared.items,
			&shared.steps,
			&shared.mixing,
			&shared.compressions,
			&shared.taker,
		];
		let mut tables = Vec::with_capacity(TABLES);
		for (at, (circuit, words)) in circuits.into_iter().zip(rows).enumerate() {
			let program: &[u32] = match at {
				0 => &rows[TABLES],
				CACHE_AT => &rows[TABLES + 1],
				_ => &[],
			};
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
	fn holds(rows: &Rows) -> bool {
		let tables = tables(rows);
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn worked_circuits() {
		// The text is a word a row, with its program, and so is the
		// cache; an item is a narrow row, a step a wider one, for its
		// sixteen products, and a read the widest, for its 34.
		let shared = shared();
		let sizes = [&shared.text, &shared.items, &shared.steps, &shared.mixing]
			.map(|circuit| (circuit.log_cols, circuit.constraints.len()));
		assert_eq!(sizes, [(2, 0), (7, ITEM_RULES), (8, STEP_RULES), (9, 408)]);
		assert_eq!(
			(shared.text.program_cols, shared.program.len()),
			(PROGRAM, PROGRAM * WINDOWS)
		);
		assert_eq!(&shared.program[PROGRAM * 9..][..2], &[TEXT, 9]);
		assert_eq!(shared.program[PROGRAM * 9 + 2..][..16], window(9));
		// The cache's program is of the same kind: an entry a row.
		assert_eq!(shared.cache.len(), PROGRAM << SMALL.log_cache);
		assert_eq!(&shared.cache[PROGRAM * 9..][..2], &[CACHE, 9]);
		let entry = work::cache(SMALL.log_cache).entry(9);
		assert_eq!(shared.cache[PROGRAM * 9 + 2..][..16], entry[..]);
		assert!(
			shared.cache[PROGRAM * 9 + 18..PROGRAM * 10]
				.iter()
				.all(|word| *word == 0)
		);
		// An item reads the text, asks for three hashes, and says how
		// it begins and what it is, having received what its steps
		// left. A step receives how the item begins, at the first,
		// reads the cache and the text, and says what it leaves, at
		// the last. A read receives two items, reads the text, and
		// says the mix.
		let traffic = [&shared.text, &shared.items, &shared.steps, &shared.mixing]
			.map(|circuit| (circuit.sends.len(), circuit.receives.len()));
		assert_eq!(traffic, [(1, 1), (6, 2), (3, 3), (2, 3)]);
		for circuit in [&shared.items, &shared.steps, &shared.mixing] {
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
			work::mixing(SMALL.reads, 31, &SEED, |index| item(&SMALL, index))
		);
		// Two items a read, each of five steps: and three hashes an
		// item.
		assert_eq!(work.counts(), (2 * 3 * 5, 3));
		assert_eq!(work.asked.len(), 6 * 3);
		// Each window that was read is counted: one where each item
		// begins, a step each, and a read each. And each entry of the
		// cache: a step each.
		assert_eq!(work.text().iter().sum::<u32>(), 6 + 30 + 3);
		assert_eq!(work.cache().iter().sum::<u32>(), 30);
		assert_eq!(work.cache().len(), 4 << SMALL.log_cache);
		let all = rows(&work, taken(31, &SEED, &mix));
		let sizes = [ITEMS_AT, STEPS_AT, MIXING_AT].map(|at| all[at].len());
		assert_eq!(sizes, [8 * 128, 32 * 256, 4 * 512]);
		assert!(holds(&all));
		// An entry of the cache that is counted as read once more, or
		// once less, than it was.
		let read = all[CACHE_AT].iter().position(|count| *count > 0).unwrap();
		for count in [0, 9] {
			let mut other = all.clone();
			other[CACHE_AT][read] = count;
			assert!(!balanced(&tables(&other)));
		}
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
		assert_eq!(two.asked.len(), 12 * 3);
		// Two headers' work in one set of tables, with the whole of
		// the text: each is said, and one of them is not both.
		let mut both = taken(31, &SEED, &first);
		both.extend(taken(63, &seed, &second));
		let mut all = rows(&two, both);
		(all[0], all[TABLES]) = (two.text(), shared().program.clone());
		assert_eq!(all[0].len(), 4 * WINDOWS);
		assert!(holds(&all));
		let mut one = all.clone();
		one[TAKEN_AT].truncate(64);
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
	fn bound(all: &Rows, which: usize, row: usize, used: usize) -> Result<(), usize> {
		let circuit = tables(all)[which].circuit;
		let cols = 1usize << circuit.log_cols;
		let own = |rows: &Rows| rows[which][cols * row..][..cols].to_vec();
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
		// No word of an item, of a step or of a read can be other than
		// it is: of the first row of a run, of one within it, and of
		// the last.
		let (work, mix) = gathered();
		let all = rows(&work, taken(31, &SEED, &mix));
		assert!(holds(&all));
		let words = used(|concrete| drop(item_row(concrete)));
		assert!(words > made::FREE && words <= 128, "{}", words);
		for row in 0..3 {
			assert_eq!(bound(&all, ITEMS_AT, row, words), Ok(()), "item {}", row);
		}
		let words = used(|concrete| drop(step_row(concrete, SMALL.steps, SMALL.log_cache)));
		assert!(words > step::FREE && words <= 256, "{}", words);
		for row in [0, 2, 4, 5] {
			assert_eq!(bound(&all, STEPS_AT, row, words), Ok(()), "step {}", row);
		}
		let words = used(|concrete| drop(mix_row(concrete, SMALL.reads)));
		assert!(words > mix::FREE && words <= 512);
		for row in 0..3 {
			assert_eq!(bound(&all, MIXING_AT, row, words), Ok(()), "read {}", row);
		}
	}

	/// The work of one header with `change` made to what the prover
	/// gives the items' rows, the steps' or the reads': whether the
	/// tables that the rows are of still hold.
	fn forced(change: impl Fn(&mut Work)) -> bool {
		let (mut work, _) = gathered();
		change(&mut work);
		let shared = shared();
		let (steps, mixing) = (work.steps(&shared.steps), work.mixing(&shared.mixing));
		let items = work.items(&shared.items);
		let table = |circuit: &'static Circuit, words: &'_ [u32]| {
			let table = Table {
				circuit,
				words,
				program: &[],
				public: &[],
			};
			table.broken().is_none()
		};
		table(&shared.items, &items)
			&& table(&shared.steps, &steps)
			&& table(&shared.mixing, &mixing)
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
		// and what its steps leave is said by nothing, so the item
		// that wants it has it from nowhere. As a window that is not
		// the text's is no matter of the rows, and is not what the
		// text sends: nor is an entry that is not the cache's.
		for change in [
			|work: &mut Work| work.steps[4][2] = 0,
			|work: &mut Work| work.items[0][made::WINDOW] ^= 1,
			|work: &mut Work| {
				work.steps[4][step::ENTRY] ^= 1;
				work.steps[4][step::OUT] ^= 1;
			},
			|work: &mut Work| {
				work.steps[4][step::WINDOW + 2] ^= 1;
				work.steps[4][step::OUT + 2] ^= 1;
			},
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
		// Steps that are of another number all the way hold as rows:
		// and receive how no item begins.
		let renumbered = |work: &mut Work| {
			work.steps[..5]
				.iter_mut()
				.for_each(|row| row[step::INDEX] ^= 1);
		};
		assert!(forced(renumbered));
		let (mut work, mix) = gathered();
		renumbered(&mut work);
		assert!(!balanced(&tables(&rows(&work, taken(31, &SEED, &mix)))));
		// An item that does not begin under its number's key, or end
		// under its two: with a key of the prover's own, or another
		// number's, or the same key twice.
		assert!(!forced(|work| work.items[0][made::KEY + 5] = 1));
		assert!(!forced(|work| work.items[0][made::KEY] = 0));
		assert!(!forced(|work| work.items[0][made::KEY + 1] ^= 1));
		assert!(!forced(|work| work.items[0][made::KEY + 2] = 1));
		assert!(!forced(|work| work.items[1][made::KEYS + 1] ^= 1));
		assert!(!forced(|work| work.items[1][made::KEYS + 2] = 2));
		assert!(!forced(|work| work.items[1][made::KEYS + 8 + 2] = 1));
		assert!(!forced(|work| work.items[1][made::KEYS + 8 + 7] = 1));
		// What it begins with is the bus's to hold, and what its steps
		// left, and its hashes: an item with another holds as a row,
		// and is not what was said.
		for at in [
			made::INDEX,
			made::HASH + 3,
			made::MIX + 9,
			made::HALVES + 12,
		] {
			let change = |work: &mut Work| work.items[2][at] ^= 1;
			let (mut work, mix) = gathered();
			change(&mut work);
			let items = work.items(&shared().items);
			let table = Table {
				circuit: &shared().items,
				words: &items,
				program: &[],
				public: &[],
			};
			assert_eq!(table.broken().is_none(), at != made::INDEX, "word {}", at);
			assert!(!balanced(&tables(&rows(&work, taken(31, &SEED, &mix)))));
		}
		// A step that changes its number on the way, or whose mix is
		// not what the row before left.
		assert!(!forced(|work| work.steps[2][step::INDEX] ^= 1));
		assert!(!forced(|work| work.steps[2][step::MIX + 3] ^= 1));
		// Or that leaves other than the mix with the entry and the
		// window mixed in: each word from the word after it.
		assert!(!forced(|work| work.steps[1][step::OUT + 5] ^= 1));
		assert!(!forced(|work| work.steps[4][step::OUT + 15] ^= 1 << 31));
		assert!(!forced(|work| work.steps[4][step::ENTRY + 7] ^= 1));
		// A count that does not go up by one, or begins elsewhere.
		assert!(!forced(|work| work.steps[2][step::COUNT] = 2));
		assert!(!forced(|work| work.steps[0][step::COUNT] = 0));
		// A row that goes on from one that is not in use: the first
		// of the table, when the row before it is the last.
		assert!(!forced(|work| work.steps[0][1] = 0));
		// A read that is not counted as one more: of the text, or of
		// the cache.
		assert!(!forced(|work| work.steps[1][step::READ + 1] += 1));
		assert!(!forced(|work| work.steps[1][step::LOOKED + 1] += 1));
		assert!(!forced(|work| work.items[1][made::WINDOW + 17] += 1));
		// A row that is not in use and says that it begins an item.
		assert!(!forced(|work| work
			.steps
			.push([vec![0, !0], vec![0; step::FREE - 2]].concat())));
		// A mask that is not one bit in every place.
		assert!(!forced(|work| work.steps[1][0] = 1));
		assert!(!forced(|work| work.items[1][0] = 1));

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
			(TEXT, WINDOWS),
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
				(TEXT, WINDOWS),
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
		assert_eq!(all[STEPS_AT].len(), 128 * 256);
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
		// Nor with another cache.
		let mut cache = tables[CACHE_AT].program.to_vec();
		cache[PROGRAM * 5 + 3] ^= 1;
		let mut recached = tables.to_vec();
		recached[CACHE_AT].program = &cache;
		let recached = commit_programs(&template(), &recached).root();
		assert!(!takes(&recached));
		let another = commit_programs(&template(), &altered).root();
		(takes(&programs.root()), takes(&another))
	}

	#[test]
	#[ignore = "slow: a header's work as the chain has it, proven"]
	fn worked_main() {
		// 128 items of 512 steps: 65,536 rows of steps, in a table that
		// they fill, and three hashes an item.
		let params = Params::MAIN;
		let mut work = Work::new(params);
		let mask = params.mask_at(0);
		let mix = work.push(mask, &SEED);
		assert_eq!(
			mix,
			work::mixing(params.reads, mask, &SEED, |index| item(&params, index))
		);
		assert_eq!(work.counts(), (128 * params.steps as usize, 64));
		assert_eq!(work.asked.len(), 384);
		let steps = steps(params.steps, params.log_cache);
		let mixing = mixing(params.reads);
		let shared = shared();
		let rows: Rows = [
			work.text(),
			work.cache(),
			work.items(&shared.items),
			work.steps(&steps),
			work.mixing(&mixing),
			work.asked.rows(&shared.compressions),
			taken(mask, &SEED, &mix),
			shared.program.clone(),
			cache_program(params.log_cache),
		];
		let sizes = (
			rows[STEPS_AT].len() >> 8,
			rows[5].len() >> 9,
			rows[CACHE_AT].len() >> 2,
		);
		assert_eq!(sizes, (128 * params.steps as usize, 512, 1 << 18));
		let mut tables = tables(&rows);
		(tables[STEPS_AT].circuit, tables[MIXING_AT].circuit) = (&steps, &mixing);
		assert!(tables.iter().all(|table| table.broken().is_none()) && balanced(&tables));
		assert_eq!(proven(&tables), (true, false));
		// And not of another mix.
		let mut other = mix;
		other[0] ^= 1;
		let other = taken(mask, &SEED, &other);
		tables[TAKEN_AT].words = &other;
		assert!(!proven(&tables).0);
	}
}
