//! The hash table: a table whose every row is one use of BLAKE3's
//! compression function. It is what the hashing of a verifier is made
//! rows of, when a proof is to be checked inside another: the steps of
//! its transcript, and the leaves and the ways up of the trees that it
//! is shown ([`crate::alg`], [`crate::machine`]).
//!
//! # A row
//!
//! One compression ([`crate::circuit::compress`]), of a chaining value
//! and a block of sixteen words. What a row is for is its program's to
//! say ([`Plan`]), by a few words that are all ones or nothing:
//!
//! | | set, it says |
//! |---|---|
//! | `chain` | the chaining value is what the row before gave: the next block of something longer than a block. Clear, a hash begins here, from the key of its domain, which the program holds |
//! | `left` | the first half of the block is what the row before gave: a step of a transcript, which begins with the state |
//! | `node` | the block is two hashes, of which one is what the row before gave: a step up a tree |
//!
//! With them the program says how long the block is, the flags that
//! BLAKE3 has for it, and which words of the block are beyond the end
//! of what is hashed, and so are nothing.
//!
//! # A place among the leaves
//!
//! A row has a word, its **place**: for a leaf's rows, which leaf; for
//! each row up the tree from it, that place less its lowest bit, which
//! said on which side of the block the hash from below lies. The place
//! comes off the bus at a leaf's first row and is held to be the same
//! through its other rows. Its highest bit is never set, so that what
//! is cut off the bottom is all that changes.
//!
//! # What a row puts on the bus
//!
//! What the arithmetic computes with is in these rows, and goes to it
//! on the bus under addresses that the program names, each a number and
//! an element:
//!
//! | | |
//! |---|---|
//! | the four elements of the block | what a transcript's step took in; the entries of a leaf |
//! | the two halves of what the row gives | a challenge; the root that a way up comes to |
//! | the low bits of what the row gives | a place that the transcript chose |
//! | the place, twice | once for the arithmetic, and once for the row that next begins from it |
//!
//! Each is sent or not as the program says, and what is not sent is
//! nothing: an element by a product with a bit of the program, a word
//! by a mask.
//!
//! # What this holds a prover to
//!
//! Every step of a transcript takes the state that the step before
//! left. Every leaf is hashed in the domain of leaves and climbed from
//! by its place in the domain of nodes. The program is committed to, so
//! which row does which, and what it sends where, is not the prover's
//! to choose. That the top of a way up is the root that was taken in,
//! and that a place is the one that was chosen, is for whoever reads
//! what the rows send to say: the arithmetic.

use crate::blake3::{self, CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic, compress};
use crate::hash::{Digest, Domain};

/// How many words of the program there are for a row.
pub const PROGRAM: usize = 64;

/// Where the parts of a row are that the row after reads: the block is
/// its first sixteen words, and the place the next.
mod row {
	pub const INDEX: usize = 16;
}

/// Where the parts of a row's program are. Each is a word.
mod program {
	pub const TAG: usize = 0;
	pub const CHAIN: usize = 1;
	pub const LEFT: usize = 2;
	pub const NODE: usize = 3;
	/// All but the lowest bit, where the place is the one before less
	/// its lowest bit.
	pub const SHIFT: usize = 4;
	pub const KEEP: usize = 5;
	pub const FIRST: usize = 6;
	/// The bits of what the row gives that are a place chosen.
	pub const PICK: usize = 7;
	/// All ones where the place is passed to a row, and where it is
	/// shown to the arithmetic.
	pub const PASS: usize = 8;
	pub const SHOW: usize = 9;
	/// The bits of the last two words given that are to be nothing: a
	/// challenge that is worked for.
	pub const GRIND: usize = 10;
	pub const LEN: usize = 12;
	pub const FLAGS: usize = 13;
	/// For each word of the block, all ones where it is beyond the end.
	pub const PAD: usize = 14;
	/// The addresses: of the block's four elements, of the two halves
	/// given, where the place is taken from, passed to and shown, and
	/// where a place chosen is sent.
	pub const SENDS: usize = 30;
	pub const OUTS: usize = 34;
	pub const TAKE: usize = 36;
	pub const PASSES: usize = 37;
	pub const SHOWS: usize = 38;
	pub const PICKS: usize = 39;
	/// Whether each of the block's elements and of the halves given is
	/// sent: one, or nothing.
	pub const GATES: usize = 40;
}

/// What a row computes, as it is run: the parts that the rest of the
/// circuit names.
struct Row<V> {
	block: [V; 16],
	taken: V,
	picked: V,
	passed: V,
	shown: V,
	/// The block's four elements and the two halves given, each itself
	/// or nothing: four words each.
	gated: [[V; 4]; 6],
}

/// A row, written once: `kept` is where the row keeps the sixteen
/// words that it ends its compression with, which the row after reads.
fn row<C: Ctx>(c: &mut C, kept: usize) -> Row<C::V> {
	let of = |c: &mut C, at| c.of(Source::Program, at);
	let block: [C::V; 16] = std::array::from_fn(|_| c.free());
	let (index, dir, taken) = (c.free(), c.free(), c.free());
	// What the row before gave: its first eight words.
	let before: [C::V; 8] = std::array::from_fn(|i| {
		let (low, high) = (
			c.of(Source::Before, kept + i),
			c.of(Source::Before, kept + 8 + i),
		);
		c.xor(&low, &high)
	});
	let before_index = c.of(Source::Before, row::INDEX);

	// The chaining value: the key of the domain, or what the row before
	// gave. The key is the domain's number and seven words of nothing.
	let (tag, chain) = (of(c, program::TAG), of(c, program::CHAIN));
	let cv: [C::V; 8] = std::array::from_fn(|i| match i {
		0 => {
			let differs = c.xor(&before[0], &tag);
			let taken = c.and(&differs, &chain);
			c.xor(&tag, &taken)
		}
		_ => c.and(&before[i], &chain),
	});

	// The half of the block that is what the row before gave: the
	// first, in a step of a transcript; and up a tree, the first or
	// the second as the lowest bit of the place before says.
	let (left, node) = (of(c, program::LEFT), of(c, program::NODE));
	let right = c.and(&node, &dir);
	let first = c.xor(&left, &node);
	let first = c.xor(&first, &right);
	for i in 0..8 {
		let differs = c.xor(&block[i], &before[i]);
		c.disjoint(&differs, &first);
		let differs = c.xor(&block[8 + i], &before[i]);
		c.disjoint(&differs, &right);
	}
	// The side is one bit, in every place of its word.
	let turned = c.rotr(&dir, 1);
	let uneven = c.xor(&dir, &turned);
	c.zero(&uneven);
	let one = c.constant(1);
	let differs = c.xor(&dir, &before_index);
	c.disjoint(&differs, &one);

	// The place: never with its highest bit; the one before less its
	// lowest bit, up a tree; the one before, within a leaf; and what
	// was taken off the bus, where a leaf begins.
	let top = c.constant(1 << 31);
	c.disjoint(&index, &top);
	let moved = c.up(&index);
	let differs = c.xor(&moved, &before_index);
	let mask = of(c, program::SHIFT);
	c.disjoint(&differs, &mask);
	let differs = c.xor(&index, &before_index);
	let mask = of(c, program::KEEP);
	c.disjoint(&differs, &mask);
	let differs = c.xor(&taken, &index);
	let mask = of(c, program::FIRST);
	c.disjoint(&differs, &mask);

	// What is beyond the end of what is hashed is nothing.
	for (at, word) in block.iter().enumerate() {
		let mask = of(c, program::PAD + at);
		c.disjoint(word, &mask);
	}

	let nothing = c.constant(0);
	let (len, flags) = (of(c, program::LEN), of(c, program::FLAGS));
	let out = compress(c, &cv, &block, &[nothing.clone(), nothing, len, flags]);

	// A challenge that is worked for ends in zeros: they are the
	// highest bits of the last words given.
	for (word, at) in [(6, program::GRIND), (7, program::GRIND + 1)] {
		let mask = of(c, at);
		c.disjoint(&out[word], &mask);
	}
	let mask = of(c, program::PICK);
	let picked = c.and(&out[0], &mask);
	let mask = of(c, program::PASS);
	let passed = c.and(&index, &mask);
	let mask = of(c, program::SHOW);
	let shown = c.and(&index, &mask);
	let gated = std::array::from_fn(|_| std::array::from_fn(|_| c.free()));
	Row {
		block,
		taken,
		picked,
		passed,
		shown,
		gated,
	}
}

/// Where a row keeps the sixteen words that it ends its compression
/// with: found by running it.
fn kept() -> usize {
	// What the compression gives first is two of those words, of which
	// one is the first of them.
	let mut probe = Symbolic::new();
	let cv: [_; 8] = std::array::from_fn(|_| probe.free());
	let block: [_; 16] = std::array::from_fn(|_| probe.free());
	let tail: [_; 4] = std::array::from_fn(|_| probe.free());
	let ends = compress(&mut probe, &cv, &block, &tail)[0].terms[0].word;
	// The row has, before its compression, what that had and no more:
	// the block, the place and two with it, and nine words of the
	// chaining value and the side.
	ends - (8 + 16 + 4) + (16 + 3 + 9)
}

/// The hash table's circuit.
pub fn circuit() -> Circuit {
	let kept = kept();
	let mut symbolic = Symbolic::new();
	let made = row(&mut symbolic, kept);
	let word = |at| Sum::of(Source::Program, at, 1);
	// What is sent of the block and of what the row gives is itself or
	// nothing, by a bit of the program. What the row gives is two of
	// the words that it keeps, added: so is each half of it.
	let halves = [0, 4]
		.map(|at| Sum::of(Source::Row, kept + at, 4).plus(&Sum::of(Source::Row, kept + 8 + at, 4)));
	let elements = [0, 4, 8, 12].map(|at| Sum::of(Source::Row, symbolic.place(&made.block[at]), 4));
	let whole = elements.into_iter().chain(halves);
	let mut sent = Vec::with_capacity(6);
	for (at, (whole, gated)) in whole.zip(&made.gated).enumerate() {
		let gated = Sum::of(Source::Row, symbolic.place(&gated[0]), 4);
		symbolic.mul(whole, word(program::GATES + at), gated.clone());
		sent.push(gated);
	}
	for (at, sent) in sent.into_iter().enumerate() {
		symbolic.send(vec![word(program::SENDS + at), sent]);
	}
	let one = |symbolic: &Symbolic, value| Sum::of(Source::Row, symbolic.place(value), 1);
	symbolic.send(vec![word(program::PASSES), one(&symbolic, &made.passed)]);
	symbolic.send(vec![word(program::SHOWS), one(&symbolic, &made.shown)]);
	symbolic.send(vec![word(program::PICKS), one(&symbolic, &made.picked)]);
	symbolic.receive(vec![word(program::TAKE), one(&symbolic, &made.taken)]);
	symbolic.finish(PROGRAM, 0)
}

/// What a row is for: its program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Plan {
	/// The number of the domain that a hash which begins here is in.
	pub tag: u32,
	pub chain: bool,
	pub left: bool,
	pub node: bool,
	/// The place is the one before: the next row of a leaf.
	pub keep: bool,
	/// The place is taken off the bus, at the address `take`: a leaf
	/// begins.
	pub first: bool,
	/// How many bytes of the block are hashed, and BLAKE3's flags.
	pub len: u32,
	pub flags: u32,
	/// How many of the lowest bits given are a place chosen, sent at
	/// the address `picks`.
	pub pick: u32,
	/// How many zero bits what is given must end in.
	pub grind: u32,
	/// The addresses: nothing is sent, or taken, at an address of
	/// nothing.
	pub sends: [u32; 4],
	pub outs: [u32; 2],
	pub take: u32,
	pub pass: u32,
	pub show: u32,
	pub picks: u32,
}

impl Plan {
	/// The words of the program for the row.
	fn words(&self) -> [u32; PROGRAM] {
		let mask = |set: bool| if set { !0 } else { 0 };
		let mut words = [0; PROGRAM];
		words[program::TAG] = self.tag;
		words[program::CHAIN] = mask(self.chain);
		words[program::LEFT] = mask(self.left);
		words[program::NODE] = mask(self.node);
		words[program::SHIFT] = mask(self.node) & !1;
		words[program::KEEP] = mask(self.keep);
		words[program::FIRST] = mask(self.first);
		words[program::PICK] = 1u32.checked_shl(self.pick).map_or(!0, |bit| bit - 1);
		words[program::PASS] = mask(self.pass != 0);
		words[program::SHOW] = mask(self.show != 0);
		// The zeros are at the end of the last eight bytes given: the
		// highest bits of the last word, and then of the one before.
		let zeros = !(u64::MAX.checked_shr(self.grind).unwrap_or(0));
		words[program::GRIND] = zeros as u32;
		words[program::GRIND + 1] = (zeros >> 32) as u32;
		words[program::LEN] = self.len;
		words[program::FLAGS] = self.flags;
		for (at, word) in words[program::PAD..program::PAD + 16]
			.iter_mut()
			.enumerate()
		{
			*word = mask(4 * at as u32 >= self.len);
		}
		words[program::SENDS..program::SENDS + 4].copy_from_slice(&self.sends);
		words[program::OUTS..program::OUTS + 2].copy_from_slice(&self.outs);
		words[program::TAKE] = self.take;
		words[program::PASSES] = self.pass;
		words[program::SHOWS] = self.show;
		words[program::PICKS] = self.picks;
		let sent = self.sends.iter().chain(&self.outs);
		for (at, address) in sent.enumerate() {
			words[program::GATES + at] = u32::from(*address != 0);
		}
		words
	}
}

/// What is sent of a transcript's step, by address: nothing where the
/// address is nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
	/// For the two halves of the state that the step begins from, when
	/// it does not take it from the row before.
	pub state: [u32; 2],
	/// For each whole element of what the step takes in.
	pub data: Vec<u32>,
	/// For the two halves of the state that the step leaves: the first
	/// is the challenge.
	pub out: [u32; 2],
	/// For a place chosen: how many bits of it, and its address.
	pub pick: (u32, u32),
	/// How many zero bits the state that is left must end in.
	pub grind: u32,
}

/// What is sent and taken of a leaf and the way up from it, by address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opened {
	/// Where the leaf's place is taken from.
	pub take: u32,
	/// Whether the place is taken from nowhere: it is then whichever
	/// the rows have, and nothing says which. So it is found that some
	/// leaf of a tree is this one, and not which.
	pub anywhere: bool,
	/// For each entry of the leaf.
	pub entries: Vec<u32>,
	/// For the place, with so many of its lowest bits cut off, as the
	/// arithmetic is shown it: the number of bits, and the address.
	pub shows: Vec<(usize, u32)>,
	/// The same, as a row that begins another leaf takes it.
	pub passes: Vec<(usize, u32)>,
	/// For the two halves of the root that the way up comes to.
	pub root: [u32; 2],
}

/// The rows of a hash table, as they are made: each with its program,
/// its block and its place.
#[derive(Clone, Debug, Default)]
pub struct Trace {
	rows: Vec<(Plan, [u32; 16], u32)>,
	/// What the last row gave: its first eight words.
	last: [u32; 8],
	/// The fewest rows that the table is to have, as a power of two.
	least: usize,
}

/// The words of `bytes`, four bytes to a word, the lowest first.
fn words_of(bytes: &[u8]) -> Vec<u32> {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	bytes.chunks_exact(4).map(word).collect()
}

/// The bytes of `words`.
fn digest_of(words: &[u32; 8]) -> Digest {
	let mut digest = [0; 32];
	for (four, word) in digest.chunks_exact_mut(4).zip(words) {
		four.copy_from_slice(&word.to_le_bytes());
	}
	digest
}

impl Trace {
	pub fn new() -> Self {
		Self::default()
	}

	/// How many rows there are.
	pub fn len(&self) -> usize {
		self.rows.len()
	}

	/// Whether there are none.
	pub fn is_empty(&self) -> bool {
		self.rows.is_empty()
	}

	/// Adds a row, of the program `plan`, the block `block` and the
	/// place `index`: what it gives is given, its first eight words.
	fn push(&mut self, plan: Plan, block: [u32; 16], index: u32) -> [u32; 8] {
		let mut cv = [0; 8];
		match plan.chain {
			true => cv = self.last,
			false => cv[0] = plan.tag,
		}
		let out = blake3::compress(&cv, &block, 0, plan.len, plan.flags);
		self.last.copy_from_slice(&out[..8]);
		self.rows.push((plan, block, index));
		self.last
	}

	/// A step of a transcript, in `domain`: the state gives way to the
	/// hash of itself and `data`. The state is that which the row
	/// before left, unless `fresh` is one to begin from: which nothing
	/// here holds to be any state in particular, and whoever reads what
	/// is sent of it must. The state that is left is given.
	pub fn step(
		&mut self,
		domain: Domain,
		fresh: Option<&Digest>,
		data: &[u8],
		sent: &Sent,
	) -> Digest {
		assert!(
			data.len().is_multiple_of(4) && data.len() <= 1024 - 32,
			"no such step"
		);
		let state = fresh.copied().unwrap_or(digest_of(&self.last));
		let input: Vec<u8> = state.iter().chain(data).copied().collect();
		let blocks = input.len().div_ceil(64);
		for (at, bytes) in input.chunks(64).enumerate() {
			let mut block = [0u32; 16];
			for (word, value) in block.iter_mut().zip(words_of(bytes)) {
				*word = value;
			}
			let last = at + 1 == blocks;
			let mut plan = Plan {
				tag: domain as u32,
				chain: at > 0,
				left: at == 0 && fresh.is_none(),
				len: bytes.len() as u32,
				flags: KEYED_HASH,
				..Plan::default()
			};
			if at == 0 {
				plan.flags |= CHUNK_START;
			}
			if last {
				plan.flags |= CHUNK_END | ROOT;
				plan.outs = sent.out;
				(plan.pick, plan.picks) = sent.pick;
				plan.grind = sent.grind;
			}
			// The elements of this block: the first two of the first
			// are the state, and the rest are what is taken in.
			for (element, address) in plan.sends.iter_mut().enumerate() {
				let whole = 4 * at + element;
				*address = match whole {
					0 | 1 if fresh.is_some() => sent.state[whole],
					0 | 1 => 0,
					_ => sent.data.get(whole - 2).copied().unwrap_or(0),
				};
			}
			self.push(plan, block, 0);
		}
		digest_of(&self.last)
	}

	/// A leaf and the way up from it: the leaf's entries are the words
	/// `entries`, four to an entry; its place is `index`; and `siblings`
	/// are the hashes beside the way up, the lowest first. The root
	/// that it comes to is given.
	pub fn opening(
		&mut self,
		entries: &[u32],
		index: u32,
		siblings: &[Digest],
		opened: &Opened,
	) -> Digest {
		assert!(
			!entries.is_empty() && entries.len().is_multiple_of(4),
			"no such leaf"
		);
		assert!(
			index >> siblings.len() == 0,
			"a place that the tree has not"
		);
		let at_level = |pairs: &[(usize, u32)], level: usize| {
			let found = pairs.iter().find(|(bits, _)| *bits == level);
			found.map_or(0, |(_, address)| *address)
		};
		let blocks = entries.len().div_ceil(16);
		for (at, words) in entries.chunks(16).enumerate() {
			let mut block = [0u32; 16];
			block[..words.len()].copy_from_slice(words);
			let mut plan = Plan {
				tag: Domain::Leaf as u32,
				chain: at > 0,
				keep: at > 0,
				first: at == 0 && !opened.anywhere,
				len: 4 * words.len() as u32,
				flags: KEYED_HASH,
				..Plan::default()
			};
			if at == 0 {
				plan.flags |= CHUNK_START;
				plan.take = opened.take;
				plan.show = at_level(&opened.shows, 0);
				plan.pass = at_level(&opened.passes, 0);
			}
			if at + 1 == blocks {
				plan.flags |= CHUNK_END | ROOT;
				if siblings.is_empty() {
					plan.outs = opened.root;
				}
			}
			for (element, address) in plan.sends.iter_mut().enumerate() {
				*address = opened.entries.get(4 * at + element).copied().unwrap_or(0);
			}
			self.push(plan, block, index);
		}
		for (level, sibling) in siblings.iter().enumerate() {
			// The hash from below is on the side that the lowest bit of
			// the place below says.
			let below = digest_of(&self.last);
			let (first, second) = match index >> level & 1 {
				0 => (below, *sibling),
				_ => (*sibling, below),
			};
			let both: Vec<u8> = first.iter().chain(&second).copied().collect();
			let mut block = [0u32; 16];
			block.copy_from_slice(&words_of(&both));
			let mut plan = Plan {
				tag: Domain::Node as u32,
				node: true,
				len: 64,
				flags: KEYED_HASH | CHUNK_START | CHUNK_END | ROOT,
				show: at_level(&opened.shows, level + 1),
				pass: at_level(&opened.passes, level + 1),
				..Plan::default()
			};
			if level + 1 == siblings.len() {
				plan.outs = opened.root;
			}
			self.push(plan, block, index >> (level + 1));
		}
		digest_of(&self.last)
	}

	/// How many rows the table has, as a power of two: with rows that
	/// do nothing to fill it out.
	pub fn log_rows(&self) -> usize {
		let needed = self.rows.len().next_power_of_two().trailing_zeros() as usize;
		needed.max(self.least)
	}

	/// Has the table be of `2^log_rows` rows at the least.
	pub fn at_least(&mut self, log_rows: usize) {
		self.least = log_rows;
	}

	/// The program of the table: it goes by what each row is for, and
	/// by nothing that a row hashes.
	pub fn program(&self) -> Vec<u32> {
		let mut words = vec![0u32; PROGRAM << self.log_rows()];
		for ((plan, _, _), words) in self.rows.iter().zip(words.chunks_exact_mut(PROGRAM)) {
			words.copy_from_slice(&plan.words());
		}
		words
	}

	/// The rows of the table.
	pub fn rows(&self, circuit: &Circuit) -> Vec<u32> {
		let kept = kept();
		let cols = 1usize << circuit.log_cols;
		let program = self.program();
		let mut words = vec![0u32; cols << self.log_rows()];
		// A row that does nothing has a block of nothing and the place
		// nothing: it is a compression all the same.
		let idle = (Plan::default(), [0u32; 16], 0u32);
		let mut before = vec![0u32; cols];
		let mut gave = [0u32; 8];
		// The row before the first is the last: of which the first
		// reads only the place, for the side that it does not use.
		let last = (1usize << self.log_rows()) - 1;
		let mut index_before = self.rows.get(last).map_or(0, |(_, _, index)| *index);
		for (at, made) in words.chunks_exact_mut(cols).enumerate() {
			let (plan, block, index) = self.rows.get(at).unwrap_or(&idle);
			// What the row gives, for the halves of it that are sent.
			let mut cv = [0; 8];
			match plan.chain {
				true => cv = gave,
				false => cv[0] = plan.tag,
			}
			let out = blake3::compress(&cv, block, 0, plan.len, plan.flags);
			gave.copy_from_slice(&out[..8]);
			let mut free = block.to_vec();
			// The side is the lowest bit of the place before, in every
			// place of its word: and what is taken off the bus is the
			// place, where a leaf begins.
			let dir = if index_before & 1 == 1 { !0 } else { 0 };
			let taken = if plan.first { *index } else { 0 };
			free.extend([*index, dir, taken]);
			for (element, address) in plan.sends.iter().enumerate() {
				let sent = &block[4 * element..4 * element + 4];
				free.extend(
					sent.iter()
						.map(|word| if *address != 0 { *word } else { 0 }),
				);
			}
			for (half, address) in plan.outs.iter().enumerate() {
				let sent = &out[4 * half..4 * half + 4];
				free.extend(
					sent.iter()
						.map(|word| if *address != 0 { *word } else { 0 }),
				);
			}
			let held = &program[PROGRAM * at..PROGRAM * (at + 1)];
			let mut concrete = Concrete::new(&free, &before, held, &[]);
			row(&mut concrete, kept);
			made[..concrete.words.len()].copy_from_slice(&concrete.words);
			before.copy_from_slice(made);
			index_before = *index;
		}
		words
	}
}

#[cfg(test)]
mod test {
	use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
	use crate::circuit::{Circuit, Table};
	use crate::field::F;
	use crate::hash::{Digest, Domain};
	use crate::hashes::{Opened, PROGRAM, Plan, Sent, Trace, circuit, kept, row};
	use crate::merkle::{self, Tree};
	use crate::testing::elements;
	use crate::transcript::Transcript;
	use std::sync::OnceLock;

	/// The circuit, made once for all the tests.
	fn shared() -> &'static Circuit {
		static CIRCUIT: OnceLock<Circuit> = OnceLock::new();
		CIRCUIT.get_or_init(circuit)
	}

	/// The rows of `trace`, and its program.
	fn made(trace: &Trace) -> (Vec<u32>, Vec<u32>) {
		(trace.rows(shared()), trace.program())
	}

	/// Whether the rows `words` satisfy the circuit, with `program`.
	fn holds(words: &[u32], program: &[u32]) -> bool {
		let table = Table {
			circuit: shared(),
			words,
			program,
			public: &[],
		};
		table.broken().is_none()
	}

	/// What the rows put on the bus, and what they take off it: each a
	/// number and an element.
	#[allow(clippy::type_complexity)]
	fn traffic(words: &[u32], program: &[u32]) -> (Vec<(u32, F)>, Vec<(u32, F)>) {
		let table = Table {
			circuit: shared(),
			words,
			program,
			public: &[],
		};
		let pairs = |lists: Vec<Vec<F>>| {
			lists
				.into_iter()
				.map(|list| (list[0].0 as u32, list[1]))
				.collect()
		};
		let (sent, received) = table.traffic();
		(pairs(sent), pairs(received))
	}

	/// The bytes of `sent`, as they are taken into a transcript.
	fn bytes(sent: &[F]) -> Vec<u8> {
		sent.iter().flat_map(|e| e.to_bytes()).collect()
	}

	/// The two halves of `digest`, as elements.
	fn halves(digest: &Digest) -> [F; 2] {
		let half = |at: usize| F(u128::from_le_bytes(digest[at..at + 16].try_into().unwrap()));
		[half(0), half(16)]
	}

	#[test]
	fn hashes_circuit() {
		let circuit = shared();
		// A row is one compression and what goes with it: it fits the
		// 512 words and 512 constraints of a row.
		assert_eq!((circuit.log_cols, circuit.program_cols), (9, PROGRAM));
		assert_eq!(circuit.constraints.len(), 448 + 52);
		assert_eq!(circuit.muls.len(), 6);
		assert_eq!((circuit.sends.len(), circuit.receives.len()), (9, 1));
		// The words that a row is left with are where the row after
		// looks for them.
		let mut probe = crate::circuit::Symbolic::new();
		let made = row(&mut probe, kept());
		assert_eq!(probe.place(&made.block[0]), 0);
		assert_eq!(
			probe.place(&made.gated[5][3]),
			16 + 3 + 9 + 448 + 3 + 24 - 1
		);
		assert_eq!(kept(), 16 + 3 + 9 + 6 * 64 + 48);
		assert_eq!(probe.place(&made.picked), kept() + 16);
	}

	#[test]
	fn hashes_transcript() {
		// The steps of a transcript, as rows: each state is the
		// transcript's own, and what is sent is what was taken in and
		// the challenges that were given.
		let mut native = Transcript::new(b"hashes");
		let begun = native.state();
		let mut trace = Trace::new();
		let sent = elements(1, 12);

		// Two elements: one block, with the state.
		native.absorb_elements(&sent[..2]);
		let first = Sent {
			state: [900, 901],
			data: vec![1, 2],
			..Sent::default()
		};
		let state = trace.step(Domain::Absorb, Some(&begun), &bytes(&sent[..2]), &first);
		assert_eq!(state, native.state());
		// A challenge: nothing is taken in.
		let challenge = native.challenge();
		let second = Sent {
			out: [3, 0],
			..Sent::default()
		};
		let state = trace.step(Domain::Challenge, None, &[], &second);
		assert_eq!((state, halves(&state)[0]), (native.state(), challenge));
		// Seven elements: three blocks, of which the last is not full.
		native.absorb_elements(&sent[2..9]);
		let third = Sent {
			data: vec![4, 5, 6, 0, 7, 8, 9],
			..Sent::default()
		};
		let state = trace.step(Domain::Absorb, None, &bytes(&sent[2..9]), &third);
		assert_eq!(state, native.state());
		// A hash, as a root is taken in: and a place chosen.
		native.absorb(&[0x5a; 32]);
		let state = trace.step(Domain::Absorb, None, &[0x5a; 32], &Sent::default());
		assert_eq!(state, native.state());
		let place = native.index(13);
		let fourth = Sent {
			pick: (13, 10),
			..Sent::default()
		};
		assert_eq!(
			trace.step(Domain::Challenge, None, &[], &fourth),
			native.state()
		);
		// A challenge that is worked for: the number goes in with it.
		let (nonce, worked) = native.grind(9);
		let fifth = Sent {
			out: [11, 12],
			grind: 9,
			..Sent::default()
		};
		let state = trace.step(Domain::Ground, None, &nonce.to_le_bytes(), &fifth);
		assert_eq!((state, halves(&state)[0]), (native.state(), worked));
		assert_eq!(trace.len(), 1 + 1 + 3 + 1 + 1 + 1);
		assert!(!trace.is_empty() && Trace::new().is_empty());

		let (words, program) = made(&trace);
		assert!(holds(&words, &program));
		let (put, taken) = traffic(&words, &program);
		let state = halves(&begun);
		let expected = vec![
			(900, state[0]),
			(901, state[1]),
			(1, sent[0]),
			(2, sent[1]),
			(3, challenge),
			(4, sent[2]),
			(5, sent[3]),
			(6, sent[4]),
			(7, sent[6]),
			(8, sent[7]),
			(9, sent[8]),
			(10, F(u128::from(place))),
			(11, worked),
			(12, halves(&native.state())[1]),
		];
		assert_eq!(put, expected);
		assert!(taken.is_empty());
	}

	#[test]
	fn hashes_transcript_bound() {
		// A step takes the state that the step before left: one that
		// begins from another is rows that do not hold, for the program
		// that says it follows.
		let begun = Transcript::new(b"bound").state();
		let data = bytes(&elements(2, 3));
		let mut trace = Trace::new();
		trace.step(Domain::Absorb, Some(&begun), &data, &Sent::default());
		trace.step(Domain::Challenge, None, &[], &Sent::default());
		let (words, program) = made(&trace);
		assert!(holds(&words, &program));
		let mut other = Trace::new();
		other.step(Domain::Absorb, Some(&begun), &data, &Sent::default());
		other.step(Domain::Challenge, Some(&[7; 32]), &[], &Sent::default());
		let (rows, own) = made(&other);
		assert!(holds(&rows, &own));
		assert!(!holds(&rows, &program));

		// And it hashes nothing beyond what it takes in: a block with
		// something after its end is rows that do not hold.
		let plan = Plan {
			tag: Domain::Absorb as u32,
			len: 16,
			flags: KEYED_HASH | CHUNK_START | CHUNK_END | ROOT,
			..Plan::default()
		};
		let mut block = [0u32; 16];
		block[..4].copy_from_slice(&[1, 2, 3, 4]);
		for (beyond, good) in [(None, true), (Some(4), false), (Some(15), false)] {
			let mut block = block;
			if let Some(at) = beyond {
				block[at] = 9;
			}
			let mut trace = Trace::new();
			trace.push(plan, block, 0);
			let (rows, program) = made(&trace);
			assert_eq!(holds(&rows, &program), good, "{:?}", beyond);
		}
	}

	#[test]
	fn hashes_ground() {
		// A number that does not do the work leaves rows that do not
		// satisfy the circuit.
		let native = Transcript::new(b"work");
		let (nonce, _) = native.clone().grind(7);
		let wrong = (0..)
			.find(|n| native.clone().ground(7, *n).is_none())
			.unwrap();
		let ground = Sent {
			grind: 7,
			..Sent::default()
		};
		for (number, good) in [(nonce, true), (wrong, false)] {
			let mut trace = Trace::new();
			trace.step(
				Domain::Ground,
				Some(&native.state()),
				&number.to_le_bytes(),
				&ground,
			);
			let (words, program) = made(&trace);
			assert_eq!(holds(&words, &program), good);
		}
	}

	/// A tree of `2^height` leaves of `entries` entries each, a leaf of
	/// it, and what shows the leaf to be of it.
	fn tree(height: usize, entries: usize, index: usize) -> (Digest, Vec<u32>, Vec<Digest>) {
		let word = elements(height as u8, entries << height);
		let tree = Tree::new(&word, entries);
		let leaf = &word[entries * index..entries * (index + 1)];
		let words = leaf
			.iter()
			.flat_map(|e| (0..4).map(move |i| (e.0 >> (32 * i)) as u32));
		(tree.root(), words.collect(), tree.open(&[index]))
	}

	#[test]
	fn hashes_opening() {
		// A leaf and the way up from it, as rows: it comes to the
		// tree's root, and what is sent is the leaf's entries, its
		// place as often as asked, and the root.
		for (height, entries, index) in [(5, 16, 19), (3, 1, 6), (0, 4, 0), (4, 5, 0), (2, 64, 3)] {
			let (top, words, siblings) = tree(height, entries, index);
			let opened = Opened {
				take: 50,
				anywhere: false,
				entries: (100..100 + entries as u32).collect(),
				shows: (0..=height).map(|bits| (bits, 200 + bits as u32)).collect(),
				passes: vec![(height / 2, 300)],
				root: [400, 401],
			};
			let mut trace = Trace::new();
			let root = trace.opening(&words, index as u32, &siblings, &opened);
			assert_eq!(root, top, "height {}", height);
			assert_eq!(trace.len(), entries.div_ceil(4) + height);
			let (made, program) = made(&trace);
			assert!(holds(&made, &program));
			let (put, taken) = traffic(&made, &program);
			assert_eq!(taken, [(50, F(index as u128))]);
			// Each entry of the leaf, at its address.
			for (at, entry) in words.chunks(4).enumerate() {
				let entry = F(entry.iter().rev().fold(0, |e, w| e << 32 | u128::from(*w)));
				assert!(put.contains(&(100 + at as u32, entry)), "entry {}", at);
			}
			// The place, less so many of its lowest bits.
			for bits in 0..=height {
				let shown = (200 + bits as u32, F((index >> bits) as u128));
				// A place of nothing is still at its address: but a
				// list that is all zeros is not counted.
				assert!(put.contains(&shown), "{} bits", bits);
			}
			assert!(put.contains(&(300, F((index >> (height / 2)) as u128))));
			let top = halves(&root);
			assert!(put.contains(&(400, top[0])) && put.contains(&(401, top[1])));
			assert_eq!(put.len(), entries + height + 1 + 1 + 2);
		}
	}

	#[test]
	fn hashes_opening_bound() {
		// Nothing of a way up is the prover's to choose but the hashes
		// beside it: not the side that each is on, nor the place.
		let (top, words, siblings) = tree(4, 8, 11);
		let mut trace = Trace::new();
		let opened = Opened {
			take: 1,
			root: [2, 3],
			..Opened::default()
		};
		trace.opening(&words, 11, &siblings, &opened);
		let (made, program) = made(&trace);
		assert!(holds(&made, &program));
		let root = halves(&top);
		assert!(traffic(&made, &program).0.contains(&(2, root[0])));
		// Another hash beside the way: the rows hold, and come to
		// another root.
		let mut other = siblings.clone();
		other[2][0] ^= 1;
		let mut trace = Trace::new();
		let reached = trace.opening(&words, 11, &other, &opened);
		assert_ne!(reached, top);
		let (rows, _) = self::made(&trace);
		assert!(holds(&rows, &program));
		assert!(!traffic(&rows, &program).0.contains(&(2, root[0])));
		// The place, at any row, or the side, or what was taken for
		// the place: the rows do not hold.
		for row in 0..6 {
			for word in [16, 17] {
				let mut altered = made.clone();
				altered[512 * row + word] ^= 1;
				assert!(!holds(&altered, &program), "row {} word {}", row, word);
				let mut altered = made.clone();
				altered[512 * row + word] ^= 4;
				assert!(!holds(&altered, &program), "row {} word {}", row, word);
			}
		}
		let mut altered = made.clone();
		altered[18] ^= 1;
		assert!(!holds(&altered, &program));
		// The same leaf and the same hashes beside the way, from the
		// place beside it: the rows hold, and come to another root.
		let mut trace = Trace::new();
		assert_ne!(trace.opening(&words, 10, &siblings, &opened), top);
		// And a place with its highest bit.
		let mut altered = made.clone();
		altered[16] ^= 1 << 31;
		altered[18] ^= 1 << 31;
		assert!(!holds(&altered, &program));
	}

	#[test]
	fn hashes_opening_anywhere() {
		// A way up from a place that is taken from nowhere: the rows
		// hold for whichever place the leaf is at, with one program,
		// and take nothing off the bus.
		let opened = Opened {
			anywhere: true,
			entries: vec![5, 6],
			root: [2, 3],
			..Opened::default()
		};
		let mut programs = Vec::new();
		for index in [0usize, 11, 15] {
			let (top, words, siblings) = tree(4, 2, index);
			let mut trace = Trace::new();
			assert_eq!(trace.opening(&words, index as u32, &siblings, &opened), top);
			let (made, program) = made(&trace);
			assert!(holds(&made, &program));
			let (put, taken) = traffic(&made, &program);
			assert!(taken.is_empty());
			let root = halves(&top);
			assert!(put.contains(&(2, root[0])) && put.contains(&(3, root[1])));
			// The side that each hash is on still goes by the place.
			let mut altered = made.clone();
			altered[512 + 17] ^= !0;
			assert!(!holds(&altered, &program));
			programs.push(program);
		}
		assert!(programs.windows(2).all(|two| two[0] == two[1]));
		// From another place the same hashes come to another root.
		let (top, words, siblings) = tree(4, 2, 11);
		let mut trace = Trace::new();
		assert_ne!(trace.opening(&words, 10, &siblings, &opened), top);
	}

	#[test]
	fn hashes_at_least() {
		// A table that is to have more rows than it has a use for: the
		// rest do nothing, and all hold.
		let mut trace = Trace::new();
		trace.step(Domain::Absorb, Some(&[7; 32]), &[1; 64], &Sent::default());
		assert_eq!(trace.log_rows(), 1);
		trace.at_least(3);
		assert_eq!(trace.log_rows(), 3);
		let (made, program) = made(&trace);
		assert_eq!((made.len(), program.len()), (8 * 512, 8 * PROGRAM));
		assert!(holds(&made, &program));
		trace.at_least(0);
		assert_eq!(trace.log_rows(), 1);
	}

	#[test]
	fn hashes_program() {
		// The program goes by what the rows are for, and by nothing
		// that they hash: another transcript of the same steps, and
		// another leaf at another place, have the same.
		let build = |seed: u8, index: u32| {
			let begun = Transcript::new(&[seed]).state();
			let mut trace = Trace::new();
			let data = bytes(&elements(seed, 5));
			trace.step(Domain::Absorb, Some(&begun), &data, &Sent::default());
			let pick = Sent {
				pick: (4, 77),
				..Sent::default()
			};
			trace.step(Domain::Challenge, None, &[], &pick);
			let (_, words, siblings) = tree(4, 4, index as usize);
			trace.opening(&words, index, &siblings, &Opened::default());
			trace.program()
		};
		assert_eq!(build(1, 3), build(2, 12));
		assert_eq!(build(1, 3).len(), PROGRAM * 8);
	}

	#[test]
	fn hashes_leaf_is_merkle() {
		// A leaf of entries is hashed as a tree of hashes hashes one.
		let entries = elements(9, 4);
		let words: Vec<u32> = entries
			.iter()
			.flat_map(|e| (0..4).map(move |i| (e.0 >> (32 * i)) as u32))
			.collect();
		let mut trace = Trace::new();
		assert_eq!(
			trace.opening(&words, 0, &[], &Opened::default()),
			merkle::leaf(&entries)
		);
	}

	#[test]
	#[should_panic(expected = "no such step")]
	fn hashes_step_long() {
		Trace::new().step(Domain::Absorb, None, &[0; 996], &Sent::default());
	}

	#[test]
	#[should_panic(expected = "no such step")]
	fn hashes_step_odd() {
		Trace::new().step(Domain::Absorb, None, &[0; 6], &Sent::default());
	}

	#[test]
	#[should_panic(expected = "no such leaf")]
	fn hashes_no_leaf() {
		Trace::new().opening(&[], 0, &[], &Opened::default());
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn hashes_no_place() {
		Trace::new().opening(&[0; 4], 2, &[[0; 32]], &Opened::default());
	}
}
