//! The items of a block's logic, as tables: the head of a transaction,
//! an input, and an output ([`crate::logic`]). Each kind is a table of
//! its own, and an item is one row of it.
//!
//! # The thread
//!
//! A row receives the registers as the item before left them, and
//! sends them as it leaves them, each as a list on the bus that says
//! what it is ([`crate::ask`]): the number of the item, and the
//! registers, four words to an element. The number goes up by one. So
//! the items of a block are a thread through the tables, in the
//! block's own order, with nothing that says which table comes next:
//! the row that receives a list is the one that the list was sent to.
//! Whatever begins a thread sends the first list, and whatever ends it
//! receives the last.
//!
//! The registers that an item does not change are the same words in
//! what it receives and what it sends. Those that it changes it has
//! twice, and is held to how the second is made from the first: which
//! is the item's rule, and all of it. What may follow what is not a
//! rule of its own: it is what each item finds in the counts that it
//! receives.
//!
//! # What a row asks for
//!
//! Every hash is the compression table's ([`crate::compression`]): the
//! row has the words that are hashed and the words that the hash is
//! given as, and sends the list that says so. An input also asks for a
//! way up the tree of what is known to be signed ([`crate::climb`]),
//! from the entry that says its key signed the transaction's id, to
//! the root that the registers hold.
//!
//! # A row that is not in use
//!
//! It says that it is not, and what it would say on the bus is then
//! nothing: the kind of each list is made nothing by that, and the
//! rest of a list that has no kind is nothing, or it is a list that
//! nothing else has.
//!
//! # Written once
//!
//! A row is written as a function over any [`Ctx`], with the words that
//! the prover gives asked for by name ([`Named`]): run for its
//! constraints, it leaves the order that the names came in, and run
//! for a row it is given the words in that order. So whoever makes a
//! row says what each named thing is, and not where it lies.

use crate::ask::{
	self, CHANGE, CLIMB, COMPRESSION, LOGIC, Lists, MIXED, OUTPUTS, Part, REACH, STATED,
};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::chain::{GIVEN, HIGHEST};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::climb::Ways;
use crate::compression::Compressions;
use crate::field::F;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::logic::{PUT, Refused, Registers, TAKEN, WORDS};
use crate::outputs::{self, Kept};
use crate::payment::{self, MEMO, Output};
use crate::reach::Reach;
use crate::signature::entry;
use crate::tree::{EMPTY, Tree};
use crate::work::Params;
use std::collections::BTreeMap;

/// How many levels the tree of all that is known to be signed has.
pub const SIGNED: usize = 21;

/// The flags of a hash of one block that is all of what is hashed: of
/// the first block of more than one, and of the last.
const WHOLE: u32 = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;
const FIRST: u32 = KEYED_HASH | CHUNK_START;
const LAST: u32 = KEYED_HASH | CHUNK_END | ROOT;

/// Where the registers are among the sixteen elements that they are
/// said as: each a hash is two.
mod at {
	pub const ID: usize = 0;
	pub const BODY: usize = 2;
	/// How many inputs, policies, outputs and operations are to come.
	pub const COUNTS: usize = 4;
	/// How many outputs are covered, the height, and the next position.
	pub const MISC: usize = 5;
	pub const SPENT: usize = 6;
	pub const MADE: usize = 7;
	pub const SPENDS: usize = 8;
	pub const MAKES: usize = 10;
	pub const TREE: usize = 12;
	pub const SIGNED: usize = 14;
}

/// The words that the prover gives a row, by name, in the order that
/// the row asks for them.
type Order = Vec<(&'static str, usize)>;

/// The words that the prover gives one row: each named thing.
pub type Values = BTreeMap<&'static str, Vec<u32>>;

/// The registers as a row holds them: the item's number, and sixteen
/// elements of four words.
struct Held<V> {
	number: V,
	parts: Vec<Part<V>>,
}

/// A row as it is written: over any [`Ctx`], with the words that the
/// prover gives asked for by name, and the lists that the row puts on
/// the bus gathered as it goes.
struct Named<'a, C: Ctx> {
	c: &'a mut C,
	/// Whether the row is in use: all ones or nothing.
	on: C::V,
	order: Order,
	lists: Lists<C::V>,
}

impl<'a, C: Ctx> Named<'a, C> {
	fn new(c: &'a mut C) -> Self {
		let on = c.free();
		let turned = c.rotr(&on, 1);
		let uneven = c.xor(&on, &turned);
		c.zero(&uneven);
		Self {
			c,
			on,
			order: vec![("on", 1)],
			lists: Lists::default(),
		}
	}

	/// Words that the prover gives, `count` of them, as `name`.
	fn free(&mut self, name: &'static str, count: usize) -> Vec<C::V> {
		self.order.push((name, count));
		(0..count).map(|_| self.c.free()).collect()
	}

	/// The constant `value`, or nothing in a row that is not in use.
	fn gated(&mut self, value: u32) -> C::V {
		let value = self.c.constant(value);
		self.c.and(&self.on, &value)
	}

	/// That `a` is `b`, in a row that is in use.
	fn same(&mut self, a: &C::V, b: &C::V) {
		let differs = self.c.xor(a, b);
		self.c.disjoint(&differs, &self.on);
	}

	/// That each word of `a` is the word of `b` at its place.
	fn all_same(&mut self, a: &[C::V], b: &[C::V]) {
		for (a, b) in a.iter().zip(b) {
			self.same(a, b);
		}
	}

	/// That `a` is less than `2^31`: so that one added to it, or to it
	/// and another such, is not carried out of the top.
	fn small(&mut self, a: &C::V) {
		let top = self.c.constant(1 << 31);
		self.c.disjoint(a, &top);
	}

	/// `a` and one.
	fn next(&mut self, a: &C::V) -> C::V {
		let one = self.c.constant(1);
		self.c.add(a, &one)
	}

	/// `a + b`, of numbers that are more than a word, the lowest word
	/// first: `b` may be the shorter. Nothing is carried out of the
	/// top.
	fn sum(&mut self, a: &[C::V], b: &[C::V]) -> Vec<C::V> {
		let one = self.c.constant(1);
		let mut carry: Option<C::V> = None;
		let mut sum = Vec::with_capacity(a.len());
		for (at, own) in a.iter().enumerate() {
			// A word is its own, the other's and what was carried: of
			// the two additions, one at most carries out.
			let mut value = own.clone();
			let mut out: Option<C::V> = None;
			for more in b.get(at).into_iter().chain(&carry) {
				let (added, carries) = self.c.carried(&value, more);
				value = added;
				out = Some(match out {
					Some(before) => self.c.xor(&before, &carries),
					None => carries,
				});
			}
			sum.push(value);
			carry = out.map(|carries| {
				let top = self.c.rotr(&carries, 31);
				self.c.and(&top, &one)
			});
		}
		if let Some(carry) = carry {
			self.c.zero(&carry);
		}
		sum
	}

	/// Asks for a compression: of `block`, of which `len` bytes are
	/// hashed, from `cv`, with `flags`. What it is given as is words
	/// that the prover gives, as `name`.
	fn hash(
		&mut self,
		name: &'static str,
		len: u32,
		flags: u32,
		cv: [Part<C::V>; 2],
		block: [Part<C::V>; 4],
	) -> Vec<C::V> {
		let head = vec![self.gated(COMPRESSION), self.gated(len), self.gated(flags)];
		let given = self.free(name, 8);
		let [low, high] = halves(&given);
		let parts = cv.into_iter().chain(block).chain([low, high]);
		self.lists
			.sends
			.push(std::iter::once(head).chain(parts).collect());
		given
	}

	/// The number of `domain`, or nothing in a row that is not in use,
	/// as the whole of where a hash begins from: the key of the domain.
	fn domain(&mut self, domain: Domain) -> [Part<C::V>; 2] {
		[vec![self.gated(domain as u32)], Vec::new()]
	}

	/// The registers that the row receives: of the thread `thread`,
	/// which are `count` words with the number.
	fn taken(&mut self, thread: u32, count: usize) -> Held<C::V> {
		let kind = self.gated(thread);
		let words = self.free("taken", count);
		let held = Held {
			number: words[0].clone(),
			parts: words[1..].chunks(4).map(|four| four.to_vec()).collect(),
		};
		let head = vec![kind, held.number.clone()];
		let list = std::iter::once(head).chain(held.parts.iter().cloned());
		self.lists.receives.push(list.collect());
		held
	}

	/// The registers that the row sends, of the thread `thread`:
	/// `parts`, with a number one more than that of those it received.
	fn left(&mut self, thread: u32, taken: &Held<C::V>, parts: Vec<Part<C::V>>) {
		let kind = self.gated(thread);
		let number = self.free("number", 1).swap_remove(0);
		let next = self.next(&taken.number);
		self.same(&number, &next);
		let list = std::iter::once(vec![kind, number]).chain(parts);
		self.lists.sends.push(list.collect());
	}
}

/// The two halves of a hash of eight words, each a part.
fn halves<V: Clone>(words: &[V]) -> [Part<V>; 2] {
	[words[..4].to_vec(), words[4..].to_vec()]
}

/// The kinds of item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	Head,
	Input,
	Output,
	/// A thing done to the tree of outputs: which is of another
	/// thread than the three before it.
	Done,
	/// The two ends of the logic's thread, and of the thread of what
	/// is done to the tree of outputs.
	LogicEnds,
	OutputsEnds,
	/// The work of the header before a block's: what it was mixed to,
	/// and so the header's id.
	Worked,
	/// The root of a block's proof, for work of this kind.
	Root(Params),
}

/// The head of a transaction. Nothing of the transaction before is
/// still to come, and its parts came to the id that its head said.
/// The counts and the id are then this one's, and its parts so far are
/// the hash of the counts.
fn head<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	for word in &taken.parts[at::COUNTS] {
		n.c.zero(word);
	}
	for half in 0..2 {
		let (id, body) = (
			taken.parts[at::ID + half].clone(),
			taken.parts[at::BODY + half].clone(),
		);
		n.all_same(&body, &id);
	}
	// The counts: and no more of the outputs are covered than there
	// are.
	let counts = n.free("counts", 4);
	let misc = n.free("misc", 4);
	n.all_same(&misc[1..], &taken.parts[at::MISC][1..]);
	let gap = n.free("gap", 1).swap_remove(0);
	let covered = n.c.add(&misc[0], &gap);
	n.same(&counts[2], &covered);
	n.small(&misc[0]);
	n.small(&gap);
	let id = n.free("id", 8);
	let from = n.domain(Domain::Head);
	let block = [
		counts.clone(),
		vec![misc[0].clone()],
		Vec::new(),
		Vec::new(),
	];
	let body = n.hash("body", 20, WHOLE, from, block);
	let mut parts = taken.parts.clone();
	[parts[at::ID], parts[at::ID + 1]] = halves(&id);
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	(parts[at::COUNTS], parts[at::MISC]) = (counts, misc);
	n.left(LOGIC, &taken, parts);
}

/// An output's bytes, its amount and a height, which lie together: the
/// last four words are an element of the leaf that is hashed, and the
/// first three of those an element of the item.
struct Lain<V> {
	memo: Vec<V>,
	amount: Vec<V>,
	height: V,
}

impl<V: Clone> Lain<V> {
	fn free<C: Ctx<V = V>>(n: &mut Named<C>) -> Self {
		Self {
			memo: n.free("memo", 5),
			amount: n.free("amount", 2),
			height: n.free("made", 1).swap_remove(0),
		}
	}

	/// The block that an output's leaf is the hash of: its commitment,
	/// its bytes, its amount and the height.
	fn leaf(&self, commitment: &[V]) -> [Part<V>; 4] {
		let [low, high] = halves(commitment);
		let last = vec![
			self.memo[4].clone(),
			self.amount[0].clone(),
			self.amount[1].clone(),
			self.height.clone(),
		];
		[low, high, self.memo[..4].to_vec(), last]
	}
}

/// An input. One is still to come, and is then one fewer. The output
/// that it spends was made before this block. Its commitment is taken
/// into the transaction's parts, with its position; its amount is
/// added to what is spent; its position is taken into the hash of all
/// that the block spends, and its leaf into the hash of all that is
/// done to the tree. And its key signed the transaction's id: the
/// entry that says so is in the set of what is known to be signed.
fn input<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let key = n.free("key", 8);
	let lain = Lain::free(n);
	let (id, body) = (
		&taken.parts[at::ID..at::ID + 2],
		&taken.parts[at::BODY..at::BODY + 2],
	);
	// Made before this block: the height that it was made at, some
	// number, and one, are the block's height.
	let gap = n.free("gap", 1).swap_remove(0);
	let after = n.c.add(&lain.height, &gap);
	let after = n.next(&after);
	n.same(&taken.parts[at::MISC][1], &after);
	n.small(&lain.height);
	n.small(&gap);

	// The commitment and the leaf of what is spent.
	let [key_low, key_high] = halves(&key);
	let from = n.domain(Domain::Commitment);
	let block = [
		key_low.clone(),
		key_high.clone(),
		lain.amount.clone(),
		Vec::new(),
	];
	let commitment = n.hash("commitment", 40, WHOLE, from, block);
	let from = n.domain(Domain::Output);
	let leaf = n.hash("leaf", 64, WHOLE, from, lain.leaf(&commitment));
	// Into the transaction's parts, numbered by the position.
	let mut numbered = vec![n.gated(Domain::Input as u32)];
	let position = n.free("position", 2);
	numbered.extend(position.iter().cloned());
	let [low, high] = halves(&commitment);
	let block = [body[0].clone(), body[1].clone(), low, high];
	let parts_after = n.hash("body", 64, WHOLE, [numbered, Vec::new()], block);
	// The entry that says the key signed the id, with some leaf: and
	// the way up from it to the root of what is known to be signed.
	let from = n.domain(Domain::Entry);
	let block = [key_low, key_high, id[0].clone(), id[1].clone()];
	let half = n.hash("half", 64, FIRST, from, block);
	let index = n.free("index", 1);
	let signed = n.hash(
		"entry",
		4,
		LAST,
		halves(&half),
		[index, Vec::new(), Vec::new(), Vec::new()],
	);
	let head = vec![
		n.gated(CLIMB),
		n.gated(SIGNED as u32),
		n.gated(Domain::Signed as u32),
	];
	let place = n.free("place", 1);
	let [low, high] = halves(&signed);
	let root = [
		taken.parts[at::SIGNED].clone(),
		taken.parts[at::SIGNED + 1].clone(),
	];
	let [root_low, root_high] = root;
	n.lists
		.sends
		.push(vec![head, low, high, place, root_low, root_high]);
	// The position into the hash of what is spent.
	let from = n.domain(Domain::Spends);
	let spends = &taken.parts[at::SPENDS..at::SPENDS + 2];
	let block = [
		spends[0].clone(),
		spends[1].clone(),
		position.clone(),
		Vec::new(),
	];
	let spends = n.hash("spends", 40, WHOLE, from, block);
	// And the leaf, taken out at that position, into the hash of what
	// is done to the tree: the position is said again, to lie where
	// that hash's number is.
	let mut numbered = vec![n.gated(Domain::Tree as u32)];
	let again = n.free("position again", 2);
	n.all_same(&again, &position);
	numbered.extend(again);
	numbered.push(n.gated(TAKEN));
	let tree = &taken.parts[at::TREE..at::TREE + 2];
	let [low, high] = halves(&leaf);
	let block = [tree[0].clone(), tree[1].clone(), low, high];
	let tree = n.hash("tree", 64, WHOLE, [numbered, Vec::new()], block);

	// One input fewer to come: so there was one.
	let counts = n.free("counts", 4);
	let before = n.next(&counts[0]);
	n.same(&taken.parts[at::COUNTS][0], &before);
	n.small(&counts[0]);
	n.all_same(&counts[1..], &taken.parts[at::COUNTS][1..]);
	// And its amount spent.
	let spent = n.free("spent", 4);
	let sum = n.sum(&taken.parts[at::SPENT], &lain.amount);
	n.all_same(&spent, &sum);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&parts_after);
	(parts[at::COUNTS], parts[at::SPENT]) = (counts, spent);
	[parts[at::SPENDS], parts[at::SPENDS + 1]] = halves(&spends);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	n.left(LOGIC, &taken, parts);
}

/// An output. No input is still to come, and an output is: which is
/// then one fewer. It has an amount. Its item is taken into the
/// transaction's parts and into the hash of all that the block makes;
/// its amount is added to what is made; and its leaf, with the block's
/// height, is put at the next position, which is then one more: that
/// is taken into the hash of all that is done to the tree.
fn output<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let key = n.free("key", 8);
	let lain = Lain::free(n);
	let (misc_before, counts_before) = (&taken.parts[at::MISC], &taken.parts[at::COUNTS]);
	n.same(&lain.height, &misc_before[1]);
	// An amount: one less than it, and one, are it.
	let less = n.free("less", 2);
	let one = [n.c.constant(1)];
	let amount = n.sum(&less, &one);
	n.all_same(&lain.amount, &amount);

	let [key_low, key_high] = halves(&key);
	let from = n.domain(Domain::Commitment);
	let block = [key_low, key_high, lain.amount.clone(), Vec::new()];
	let commitment = n.hash("commitment", 40, WHOLE, from, block);
	// The item is of the leaf's block, less the height.
	let mut block = lain.leaf(&commitment);
	block[3].pop();
	let from = n.domain(Domain::Item);
	let item = n.hash("item", 64, WHOLE, from, block);
	let from = n.domain(Domain::Output);
	let leaf = n.hash("leaf", 64, WHOLE, from, lain.leaf(&commitment));
	// The item into the transaction's parts, and into the hash of
	// what is made.
	let [item_low, item_high] = halves(&item);
	let body = &taken.parts[at::BODY..at::BODY + 2];
	let from = n.domain(Domain::Made);
	let block = [
		body[0].clone(),
		body[1].clone(),
		item_low.clone(),
		item_high.clone(),
	];
	let body = n.hash("body", 64, WHOLE, from, block);
	let makes = &taken.parts[at::MAKES..at::MAKES + 2];
	let from = n.domain(Domain::Makes);
	let block = [makes[0].clone(), makes[1].clone(), item_low, item_high];
	let makes = n.hash("makes", 64, WHOLE, from, block);
	// The leaf, put in at the next position, into the hash of what is
	// done to the tree: the position is said again, to lie where that
	// hash's number is.
	let mut numbered = vec![n.gated(Domain::Tree as u32)];
	let position = n.free("position", 2);
	n.all_same(&position, &misc_before[2..]);
	numbered.extend(position.iter().cloned());
	numbered.push(n.gated(PUT));
	let tree = &taken.parts[at::TREE..at::TREE + 2];
	let [low, high] = halves(&leaf);
	let block = [tree[0].clone(), tree[1].clone(), low, high];
	let tree = n.hash("tree", 64, WHOLE, [numbered, Vec::new()], block);

	// There is a position for it, and the next is one more.
	let beyond = n.c.constant(!0x1ff);
	n.c.disjoint(&position[1], &beyond);
	let misc = n.free("misc", 4);
	n.all_same(&misc[..2], &misc_before[..2]);
	let next = n.sum(&position, &one);
	n.all_same(&misc[2..], &next);
	// No input is to come, and one output fewer: so there was one.
	let counts = n.free("counts", 4);
	n.c.zero(&counts_before[0]);
	n.c.zero(&counts_before[1]);
	let before = n.next(&counts[2]);
	n.same(&counts_before[2], &before);
	n.small(&counts[2]);
	for word in [0, 1, 3] {
		n.same(&counts[word], &counts_before[word]);
	}
	// And its amount made.
	let made = n.free("sum", 4);
	let sum = n.sum(&taken.parts[at::MADE], &lain.amount);
	n.all_same(&made, &sum);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	(parts[at::COUNTS], parts[at::MISC], parts[at::MADE]) = (counts, misc, made);
	[parts[at::MAKES], parts[at::MAKES + 1]] = halves(&makes);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	n.left(LOGIC, &taken, parts);
}

/// A thing done to the tree of outputs ([`crate::outputs::Kept`]): a
/// leaf taken out at a position, or put in there. The root is made
/// anew by a change of that one leaf, to nothing or from nothing, which
/// the row asks for; and what was done is taken into the hash of all
/// that is, as the logic takes in what it asks.
fn done<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(OUTPUTS, outputs::WORDS);
	let (root, tree) = (&taken.parts[..2], &taken.parts[2..4]);
	let leaf = n.free("leaf", 8);
	// Whether the leaf is taken out: all ones, or nothing. A row that
	// is in use and does not take one out puts one in.
	let takes = n.free("takes", 1).swap_remove(0);
	let turned = n.c.rotr(&takes, 1);
	let uneven = n.c.xor(&takes, &turned);
	n.c.zero(&uneven);
	let ones = n.c.constant(!0);
	let off = n.c.xor(&n.on, &ones);
	n.c.disjoint(&takes, &off);
	let puts = n.c.xor(&n.on, &takes);
	// What was there, and what is there after: the leaf or nothing.
	let old: Vec<C::V> = leaf.iter().map(|word| n.c.and(&takes, word)).collect();
	let new: Vec<C::V> = leaf.iter().map(|word| n.c.and(&puts, word)).collect();
	// Into the hash of what is done, numbered by the position and by
	// which of the two it is.
	let mut numbered = vec![n.gated(Domain::Tree as u32)];
	let position = n.free("position", 2);
	numbered.extend(position.iter().cloned());
	let what = n.free("what", 1).swap_remove(0);
	let (taken_out, put_in) = (n.c.constant(TAKEN), n.c.constant(PUT));
	let (taken_out, put_in) = (n.c.and(&takes, &taken_out), n.c.and(&puts, &put_in));
	let either = n.c.xor(&taken_out, &put_in);
	n.same(&what, &either);
	numbered.push(what);
	let [low, high] = halves(&leaf);
	let block = [tree[0].clone(), tree[1].clone(), low, high];
	let tree = n.hash("tree", 64, WHOLE, [numbered, Vec::new()], block);
	// The change, and the root that it leaves.
	let head = vec![
		n.gated(CHANGE),
		n.gated(outputs::HEIGHT as u32),
		n.gated(Domain::Outputs as u32),
	];
	let after = n.free("root", 8);
	let mut list = vec![head];
	list.extend(halves(&old));
	list.extend(halves(&new));
	list.push(position);
	list.extend([root[0].clone(), root[1].clone()]);
	list.extend(halves(&after));
	n.lists.sends.push(list);
	let parts: Vec<Part<C::V>> = halves(&after).into_iter().chain(halves(&tree)).collect();
	n.left(OUTPUTS, &taken, parts);
}

/// The names of what each block of a thread's first registers is
/// hashed to, and of its last: the last of each is the hash.
const BEGIN: [&str; 5] = ["begin 0", "begin 1", "begin 2", "begin 3", "begin 4"];
const END: [&str; 5] = ["end 0", "end 1", "end 2", "end 3", "end 4"];

/// The hash of the registers `words`, the number with them, as a
/// thread's end is stated ([`Registers::hash`]): a compression for
/// each sixteen words, which are asked for under `names`.
fn stated<C: Ctx>(n: &mut Named<C>, names: &[&'static str; 5], words: &[C::V]) -> Vec<C::V> {
	let blocks: Vec<&[C::V]> = words.chunks(16).collect();
	let mut from = n.domain(Domain::Thread);
	let mut given = Vec::new();
	for (at, block) in blocks.iter().enumerate() {
		let mut flags = KEYED_HASH;
		if at == 0 {
			flags |= CHUNK_START;
		}
		if at + 1 == blocks.len() {
			flags |= CHUNK_END | ROOT;
		}
		let mut parts = block.chunks(4).map(|four| four.to_vec());
		let parts = std::array::from_fn(|_| parts.next().unwrap_or_default());
		given = n.hash(names[at], 4 * block.len() as u32, flags, from, parts);
		from = halves(&given);
	}
	given
}

/// The two ends of a thread, in one row: the registers that the first
/// item receives, which the row sends, and those that the last item
/// sends, which it receives. Each is hashed, and the table states the
/// two hashes: it is asked for them by itself, once, as its public
/// values. Nothing is said here of what the registers are to be at
/// either end: that is for whoever takes the proof to hold the two
/// hashes to.
fn ends<C: Ctx>(n: &mut Named<C>, thread: u32, count: usize) {
	let whole = |kind: C::V, words: &[C::V]| -> Vec<Part<C::V>> {
		let head = vec![kind, words[0].clone()];
		let rest = words[1..].chunks(4).map(|four| four.to_vec());
		std::iter::once(head).chain(rest).collect()
	};
	let kind = n.gated(thread);
	let first = n.free("first", count);
	n.lists.sends.push(whole(kind, &first));
	let kind = n.gated(thread);
	let last = n.free("last", count);
	n.lists.receives.push(whole(kind, &last));
	let begin = stated(n, &BEGIN, &first);
	let end = stated(n, &END, &last);
	let head = vec![n.gated(STATED), n.gated(thread)];
	let hashes = halves(&begin).into_iter().chain(halves(&end));
	n.lists
		.receives
		.push(std::iter::once(head).chain(hashes).collect());
}

/// The work of a header ([`crate::work`]), in one row: from what the
/// work was done on and the nonce, the seed; what was mixed from that
/// seed, which the mixing's table says ([`crate::worked`]); the hash
/// of that, which is the mix that a header holds; and so the header's
/// id. The table states the id, and which pairs of items the work
/// picked among: it is asked for them by itself, once, as its public
/// values. So a header of that id was worked as the work is done, if
/// those are the pairs that a header of its height picks among: which
/// is for whoever takes the proof to see, as whether the work meets
/// its target is.
fn work<C: Ctx>(n: &mut Named<C>) {
	let four = |words: &[C::V]| -> [Part<C::V>; 4] {
		std::array::from_fn(|at| words[4 * at..][..4].to_vec())
	};
	let on = n.free("work", 8);
	let nonce = n.free("nonce", 8);
	let block = four(&[on, nonce].concat());
	let from = n.domain(Domain::WorkSeed);
	let seed = n.hash("seed", 64, WHOLE, from, block.clone());
	// What was mixed from that seed, among which pairs.
	let kind = n.gated(MIXED);
	let mask = n.free("mask", 1).swap_remove(0);
	let mix = n.free("mix", 32);
	let rest = halves(&seed)
		.into_iter()
		.chain(mix.chunks(4).map(|part| part.to_vec()));
	n.lists
		.receives
		.push([vec![kind, mask.clone()]].into_iter().chain(rest).collect());
	// The mix that the header holds, and the header's id.
	let from = n.domain(Domain::WorkMix);
	let half = n.hash("mixed half", 64, FIRST, from, four(&mix[..16]));
	let mixed = n.hash("mixed", 64, LAST, halves(&half), four(&mix[16..]));
	let from = n.domain(Domain::Header);
	let half = n.hash("id half", 64, FIRST, from, block);
	let [low, high] = halves(&mixed);
	let id = n.hash(
		"id",
		32,
		LAST,
		halves(&half),
		[low, high, Vec::new(), Vec::new()],
	);
	let head = vec![n.gated(STATED), n.gated(MIXED)];
	n.lists.receives.push(
		[head]
			.into_iter()
			.chain(halves(&id))
			.chain([vec![mask]])
			.collect(),
	);
}

/// Masks, one for each of `ranges`: of which, in a row that is in use,
/// the one is set whose range `value` is within, and no other. Each
/// range is its least and its greatest, and they and `value` are less
/// than `2^31`. The masks are asked for as `names[0]`, and with them,
/// as `names[1]`, how far `value` is from each end of its range.
fn within<C: Ctx>(
	n: &mut Named<C>,
	names: [&'static str; 2],
	value: &C::V,
	ranges: &[(u32, u32)],
) -> Vec<C::V> {
	let masks = n.free(names[0], ranges.len());
	let gaps = n.free(names[1], 2);
	// Each one bit in every place, no two set, and one set in a row
	// that is in use.
	let mut any = n.c.constant(0);
	for (at, mask) in masks.iter().enumerate() {
		let turned = n.c.rotr(mask, 1);
		let uneven = n.c.xor(mask, &turned);
		n.c.zero(&uneven);
		for other in &masks[..at] {
			n.c.disjoint(mask, other);
		}
		any = n.c.xor(&any, mask);
	}
	let differs = n.c.xor(&any, &n.on);
	n.c.zero(&differs);
	// The ends of the range that is chosen: the value is no less than
	// the one, and no greater than the other.
	let least: Vec<u32> = ranges.iter().map(|range| range.0).collect();
	let greatest: Vec<u32> = ranges.iter().map(|range| range.1).collect();
	let (least, greatest) = (chosen(n, &masks, &least), chosen(n, &masks, &greatest));
	let from = n.c.add(&least, &gaps[0]);
	let differs = n.c.xor(&from, value);
	n.c.zero(&differs);
	let to = n.c.add(value, &gaps[1]);
	let differs = n.c.xor(&to, &greatest);
	n.c.zero(&differs);
	n.small(&gaps[0]);
	n.small(&gaps[1]);
	masks
}

/// The one of `values` whose mask among `masks` is set: nothing, if
/// none is.
fn chosen<C: Ctx>(n: &mut Named<C>, masks: &[C::V], values: &[u32]) -> C::V {
	let mut chosen = n.c.constant(0);
	for (mask, value) in masks.iter().zip(values) {
		let value = n.c.constant(*value);
		let masked = n.c.and(mask, &value);
		chosen = n.c.xor(&chosen, &masked);
	}
	chosen
}

/// The registers of the thread `thread` that a row receives, `count`
/// words with the number, asked for as `name`.
fn received<C: Ctx>(n: &mut Named<C>, name: &'static str, thread: u32, count: usize) -> Held<C::V> {
	let kind = n.gated(thread);
	let words = n.free(name, count);
	let held = Held {
		number: words[0].clone(),
		parts: words[1..].chunks(4).map(|four| four.to_vec()).collect(),
	};
	let head = vec![kind, held.number.clone()];
	n.lists.receives.push(
		std::iter::once(head)
			.chain(held.parts.iter().cloned())
			.collect(),
	);
	held
}

/// The ranges of heights at which a block is given each amount, and
/// those at which work is of each size of table: with the amounts, and
/// with what leaves the pairs of each table.
fn eras() -> (Vec<(u32, u32)>, Vec<u64>) {
	GIVEN
		.iter()
		.map(|(least, greatest, given)| ((*least, *greatest), *given))
		.unzip()
}

fn ages(work: &Params) -> (Vec<(u32, u32)>, Vec<u32>) {
	let sizes = work.log_most - work.log_items;
	let age = |age: u32| {
		let greatest = match age == sizes {
			true => HIGHEST,
			false => (age + 1) * work.epoch - 1,
		};
		(
			(age * work.epoch, greatest),
			(1u32 << (work.log_items + age - 1)) - 1,
		)
	};
	(0..=sizes).map(age).unzip()
}

/// The root of a block's proof: the one row that holds all of it to
/// how far the chain has come ([`crate::reach`]), before the block and
/// after. The table states the hashes of the two, as its public
/// values, and is asked for them by itself.
///
/// From how far the chain had come, which the prover gives and the
/// first hash is of:
///
/// - the logic begins as a block of the next height does, with what
///   such a block is given, at the next position, and from the set of
///   what is signed: which is the set that the signatures' table says,
///   or with no signature, the set with nothing in it. The row sends
///   the first registers of the logic's thread, and receives the last:
///   with no transaction in hand, and as much made as was spent and
///   given;
/// - the tree of outputs begins at the root that the chain had, and
///   has done to it what the logic asked: the row sends what is kept
///   of it at first, and receives what is kept at last;
/// - the header before the block's goes on from the header that the
///   chain held, states the hash that this proof begins from, and was
///   worked, among the pairs of its height: its id is made here, from
///   what its work mixed.
///
/// And how far the chain has come with the block is the next height,
/// the outputs as they were left, and that header's id: of which the
/// second hash is.
fn root<C: Ctx>(n: &mut Named<C>, work: &Params) {
	let four = |words: &[C::V]| -> [Part<C::V>; 4] {
		std::array::from_fn(|at| words[4 * at..][..4].to_vec())
	};
	let nothing = Vec::new;
	// How far the chain had come: its height, its next position, the
	// root of its outputs, and the header that it held.
	let came = n.free("came", 3);
	let (outputs, tip) = (n.free("outputs", 8), n.free("tip", 8));
	n.small(&came[0]);
	let from = n.domain(Domain::Reach);
	let block = [
		came.clone(),
		outputs[..4].to_vec(),
		outputs[4..].to_vec(),
		tip[..4].to_vec(),
	];
	let half = n.hash("begin half", 64, FIRST, from, block);
	let begin = n.hash(
		"begin",
		16,
		LAST,
		halves(&half),
		[tip[4..].to_vec(), nothing(), nothing(), nothing()],
	);

	// The logic's first registers: nothing behind it and nothing in
	// hand, the next height and the chain's next position, what a
	// block of that height is given, and the set.
	let kind = n.gated(LOGIC);
	let first = n.free("first", 4);
	n.c.zero(&first[0]);
	let height = n.next(&came[0]);
	n.same(&first[1], &height);
	n.all_same(&first[2..], &came[1..]);
	let given = n.free("given", 2);
	let signed = n.free("signed", 8);
	let (heights, amounts) = eras();
	let era = within(n, ["era", "era gaps"], &first[1], &heights);
	for (word, own) in given.iter().enumerate() {
		let amounts: Vec<u32> = amounts
			.iter()
			.map(|amount| (amount >> (32 * word)) as u32)
			.collect();
		let to_be = chosen(n, &era, &amounts);
		n.same(own, &to_be);
	}
	let mut list = vec![vec![kind]];
	list.extend((0..5).map(|_| nothing()));
	list.extend([first.clone(), given.clone()]);
	list.extend((0..7).map(|_| nothing()));
	list.extend(halves(&signed));
	n.lists.sends.push(list);
	// And its last: no transaction in hand, and as much made as was
	// spent and given.
	let last = received(n, "last", LOGIC, WORDS);
	for word in &last.parts[at::COUNTS] {
		n.c.zero(word);
	}
	for half in 0..2 {
		let (id, body) = (
			last.parts[at::ID + half].clone(),
			last.parts[at::BODY + half].clone(),
		);
		n.all_same(&body, &id);
	}
	let (spent, made) = (last.parts[at::SPENT].clone(), last.parts[at::MADE].clone());
	n.all_same(&made, &spent);

	// The tree of outputs: from the root that the chain had, with
	// nothing done to it, to where what the logic asked leaves it.
	let kind = n.gated(OUTPUTS);
	let kept = vec![
		vec![kind],
		outputs[..4].to_vec(),
		outputs[4..].to_vec(),
		nothing(),
		nothing(),
	];
	n.lists.sends.push(kept);
	let kept = received(n, "kept", OUTPUTS, outputs::WORDS);
	for half in 0..2 {
		let (done, asked) = (
			kept.parts[2 + half].clone(),
			last.parts[at::TREE + half].clone(),
		);
		n.all_same(&done, &asked);
	}

	// The set of what is signed: the signatures' table is asked for
	// it, if there is any signature, and with none it is the set that
	// has nothing in it.
	let has = n.free("has", 1).swap_remove(0);
	let turned = n.c.rotr(&has, 1);
	let uneven = n.c.xor(&has, &turned);
	n.c.zero(&uneven);
	let none = n.c.xor(&n.on, &has);
	let ones = n.c.constant(!0);
	let off = n.c.xor(&n.on, &ones);
	n.c.disjoint(&has, &off);
	let kind = n.c.constant(ask::SIGNED);
	let kind = n.c.and(&has, &kind);
	let said: Vec<C::V> = signed.iter().map(|word| n.c.and(&has, word)).collect();
	n.lists
		.sends
		.push(vec![vec![kind], said[..4].to_vec(), said[4..].to_vec()]);
	let empty = words(&Tree::new(SIGNED, Domain::Signed).root());
	for (word, empty) in signed.iter().zip(empty) {
		let empty = n.c.constant(empty);
		let differs = n.c.xor(word, &empty);
		n.c.disjoint(&differs, &none);
	}

	// The header before the block's: what its work was done on is the
	// hash of the header that the chain held, of the hash that this
	// proof begins from, and of the rest of it, which is the prover's
	// to give.
	let (rest, nonce) = (n.free("rest", 8), n.free("nonce", 8));
	let from = n.domain(Domain::HeaderWork);
	let half = n.hash(
		"work half",
		64,
		FIRST,
		from,
		four(&[tip.clone(), begin.clone()].concat()),
	);
	let [low, high] = halves(&rest);
	let worked = n.hash(
		"work",
		32,
		LAST,
		halves(&half),
		[low, high, nothing(), nothing()],
	);
	let block = four(&[worked, nonce].concat());
	let from = n.domain(Domain::WorkSeed);
	let seed = n.hash("seed", 64, WHOLE, from, block.clone());
	// What was mixed from that seed, among which pairs: and so the
	// header's mix, and its id.
	let kind = n.gated(MIXED);
	let mask = n.free("mask", 1).swap_remove(0);
	let mix = n.free("mix", 32);
	let mixing = halves(&seed)
		.into_iter()
		.chain(mix.chunks(4).map(|part| part.to_vec()));
	n.lists.receives.push(
		[vec![kind, mask.clone()]]
			.into_iter()
			.chain(mixing)
			.collect(),
	);
	let from = n.domain(Domain::WorkMix);
	let half = n.hash("mixed half", 64, FIRST, from, four(&mix[..16]));
	let mixed = n.hash("mixed", 64, LAST, halves(&half), four(&mix[16..]));
	let from = n.domain(Domain::Header);
	let half = n.hash("id half", 64, FIRST, from, block);
	let [low, high] = halves(&mixed);
	let id = n.hash(
		"id",
		32,
		LAST,
		halves(&half),
		[low, high, nothing(), nothing()],
	);
	// The pairs are those of that header's height.
	let (heights, masks) = ages(work);
	let age = within(n, ["age", "age gaps"], &came[0], &heights);
	let to_be = chosen(n, &age, &masks);
	n.same(&mask, &to_be);

	// How far the chain has come with the block: the next height, the
	// position that the logic left, the root that the tree was left
	// with, and that header's id.
	let after = n.free("after", 3);
	n.same(&after[0], &first[1]);
	n.all_same(&after[1..], &last.parts[at::MISC][2..]);
	let from = n.domain(Domain::Reach);
	let block = [
		after,
		kept.parts[0].clone(),
		kept.parts[1].clone(),
		id[..4].to_vec(),
	];
	let half = n.hash("end half", 64, FIRST, from, block);
	let end = n.hash(
		"end",
		16,
		LAST,
		halves(&half),
		[id[4..].to_vec(), nothing(), nothing(), nothing()],
	);
	let head = vec![n.gated(STATED), n.gated(REACH)];
	let hashes = halves(&begin).into_iter().chain(halves(&end));
	n.lists
		.receives
		.push(std::iter::once(head).chain(hashes).collect());
}

/// A row of the kind `kind`, written once.
fn written<C: Ctx>(kind: Kind, n: &mut Named<C>) {
	match kind {
		Kind::Head => head(n),
		Kind::Input => input(n),
		Kind::Output => output(n),
		Kind::Done => done(n),
		Kind::LogicEnds => ends(n, LOGIC, WORDS),
		Kind::OutputsEnds => ends(n, OUTPUTS, outputs::WORDS),
		Kind::Worked => work(n),
		Kind::Root(params) => root(n, &params),
	}
}

/// A kind of item, as a table: its circuit, and the order that a row
/// of it wants its words in.
pub struct Item {
	kind: Kind,
	pub circuit: Circuit,
	order: Order,
}

impl Item {
	/// The table of the items of the kind `kind`.
	pub fn new(kind: Kind) -> Self {
		let mut symbolic = Symbolic::new();
		let mut named = Named::new(&mut symbolic);
		written(kind, &mut named);
		let (order, lists) = (named.order, named.lists);
		lists.put(&mut symbolic);
		// The ends of a thread state their two hashes: the table asks
		// its own row for them.
		let thread = match kind {
			Kind::LogicEnds => Some(LOGIC),
			Kind::OutputsEnds => Some(OUTPUTS),
			_ => None,
		};
		let mut public = 0;
		if kind == Kind::Worked {
			// The work states a header's id, and the pairs.
			let head = Sum::constant(F(u128::from(STATED) | u128::from(MIXED) << 32));
			let id = [0, 4].map(|at| Sum::of(Source::Public, at, 4));
			let list = [head]
				.into_iter()
				.chain(id)
				.chain([Sum::of(Source::Public, 8, 1)]);
			symbolic.send_public(list.collect());
			public = 9;
		}
		if matches!(kind, Kind::Root(_)) {
			// The root states how far the chain had come, and has.
			let head = Sum::constant(F(u128::from(STATED) | u128::from(REACH) << 32));
			let hashes = (0..4).map(|at| Sum::of(Source::Public, 4 * at, 4));
			symbolic.send_public(std::iter::once(head).chain(hashes).collect());
			public = 16;
		}
		if let Some(thread) = thread {
			let head = Sum::constant(F(u128::from(STATED) | u128::from(thread) << 32));
			let hashes = (0..4).map(|at| Sum::of(Source::Public, 4 * at, 4));
			symbolic.send_public(std::iter::once(head).chain(hashes).collect());
			public = 16;
		}
		Self {
			kind,
			circuit: symbolic.finish(0, public),
			order,
		}
	}

	/// How many words of a row are used: those that the prover gives,
	/// and those that are made from them.
	pub fn used(&self) -> usize {
		let given: usize = self.order.iter().map(|(_, count)| count).sum();
		let nothing = vec![0; given];
		let mut concrete = Concrete::new(&nothing, &[], &[], &[]);
		written(self.kind, &mut Named::new(&mut concrete));
		concrete.words.len()
	}

	/// The rows of the table, when `given` are the words that the
	/// prover gives each row that is in use: as many rows as a power
	/// of two, and `2^least` at the least.
	pub fn rows(&self, given: &[Values], least: usize) -> Vec<u32> {
		let cols = 1usize << self.circuit.log_cols;
		let count = given.len().next_power_of_two().max(1 << least);
		let mut words = vec![0u32; cols * count];
		let wanted: usize = self.order.iter().map(|(_, count)| count).sum();
		for (at, made) in words.chunks_exact_mut(cols).enumerate() {
			let mut free = Vec::with_capacity(wanted);
			match given.get(at) {
				Some(values) => {
					for (name, count) in &self.order {
						let own = values
							.get(name)
							.unwrap_or_else(|| panic!("a row with no {name}"));
						assert!(own.len() == *count, "{name} of another length");
						free.extend(own);
					}
				}
				None => free.resize(wanted, 0),
			}
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			written(self.kind, &mut Named::new(&mut concrete));
			made[..concrete.words.len()].copy_from_slice(&concrete.words);
		}
		words
	}
}

/// The words of `hash`, four bytes to a word.
fn words(hash: &[u8]) -> Vec<u32> {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	hash.chunks_exact(4).map(word).collect()
}

/// The words of `value`, the lowest first: `count` of them.
fn wide(value: u128, count: usize) -> Vec<u32> {
	(0..count).map(|at| (value >> (32 * at)) as u32).collect()
}

/// The logic of a block, as it is gathered for a proof: each item a
/// row of its kind's table, with the work that the rows ask for put
/// with the tables that do it.
pub struct Logic {
	/// The registers as the last item left them.
	pub registers: Registers,
	/// The rows of each kind: the heads, the inputs and the outputs.
	pub rows: [Vec<Values>; 3],
	pub climbs: Ways,
	pub asked: Compressions,
}

impl Logic {
	/// The logic of a block that begins from `registers`, with no
	/// item yet.
	pub fn begin(registers: Registers) -> Self {
		Self {
			registers,
			rows: [Vec::new(), Vec::new(), Vec::new()],
			climbs: Ways::climbs(),
			asked: Compressions::new(),
		}
	}

	/// What every row has: that it is in use, the registers that it
	/// receives, and the number that it sends.
	fn row(&self, after: &Registers) -> Values {
		let mut values = Values::new();
		values.insert("on", vec![!0]);
		values.insert("taken", self.registers.words().to_vec());
		values.insert("number", vec![after.number]);
		values
	}

	/// The counts that are still to come, and the other four words
	/// that lie with them, as `registers` has them.
	fn counts(registers: &Registers) -> (Vec<u32>, Vec<u32>) {
		let counts = vec![
			registers.inputs,
			registers.policies,
			registers.outputs,
			registers.operations,
		];
		let next = registers.next;
		(
			counts,
			vec![
				registers.covered,
				registers.height,
				next as u32,
				(next >> 32) as u32,
			],
		)
	}

	/// The head of a transaction ([`Registers::head`]).
	pub fn head(&mut self, counts: [u32; 5], id: Digest) -> Result<(), Refused> {
		let after = self.registers.head(counts, id)?;
		let mut values = self.row(&after);
		let (left, misc) = Self::counts(&after);
		values.insert("counts", left);
		values.insert("misc", misc);
		values.insert("gap", vec![after.outputs - after.covered]);
		values.insert("id", words(&id));
		let bytes: Vec<u8> = counts
			.iter()
			.flat_map(|count| count.to_le_bytes())
			.collect();
		let body = self.asked.hash(Domain::Head, &bytes);
		debug_assert!(body == after.body);
		values.insert("body", words(&body));
		self.rows[0].push(values);
		self.registers = after;
		Ok(())
	}

	/// An input ([`Registers::input`]), whose key signed the
	/// transaction's id with its leaf `index`: the entry that says so
	/// is at `place` in the tree of what is known to be signed, with
	/// `beside` the hashes beside its way up. The leaf that is taken
	/// out of the tree of outputs is given.
	#[allow(clippy::too_many_arguments)]
	pub fn input(
		&mut self,
		key: &Digest,
		amount: u64,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
		index: u32,
		place: u128,
		beside: &[Digest],
	) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.input(key, amount, memo, made, position)?;
		assert!(
			beside.len() == SIGNED,
			"a way of another length than the set's"
		);
		let mut values = self.row(&after);
		let commitment = payment::commitment(key, amount);
		values.insert("key", words(key));
		values.insert("memo", words(memo));
		values.insert("amount", wide(u128::from(amount), 2));
		values.insert("made", vec![made]);
		values.insert("gap", vec![before.height - made - 1]);
		let place_words = wide(u128::from(position), 2);
		values.insert("position", place_words.clone());
		values.insert("position again", place_words.clone());
		// The hashes, each asked for as it is made.
		let spent = amount.to_le_bytes();
		self.asked
			.hash(Domain::Commitment, &[&key[..], &spent].concat());
		self.asked.hash(
			Domain::Output,
			&[&commitment[..], memo, &spent, &made.to_le_bytes()].concat(),
		);
		let numbers = [place_words[0], place_words[1], 0];
		self.asked
			.hash_numbered(Domain::Input, numbers, &[before.body, commitment].concat());
		let first = self.asked.len();
		let signed = self.asked.hash(
			Domain::Entry,
			&[&key[..], &before.id, &index.to_le_bytes()].concat(),
		);
		debug_assert!(signed == entry(key, &before.id, index));
		self.asked.hash(
			Domain::Spends,
			&[&before.spends[..], &position.to_le_bytes()].concat(),
		);
		let numbers = [place_words[0], place_words[1], TAKEN];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, leaf].concat());
		values.insert("commitment", words(&commitment));
		values.insert("leaf", words(&leaf));
		values.insert("body", words(&after.body));
		values.insert("half", self.asked.given(first).to_vec());
		values.insert("index", vec![index]);
		values.insert("entry", words(&signed));
		values.insert("spends", words(&after.spends));
		values.insert("tree", words(&after.tree));
		// The way up from the entry.
		values.insert("place", vec![place as u32]);
		self.climbs
			.push(Domain::Signed, place, &[signed], beside, &mut self.asked);
		values.insert("counts", Self::counts(&after).0);
		values.insert("spent", wide(after.spent, 4));
		self.rows[1].push(values);
		self.registers = after;
		Ok(leaf)
	}

	/// An output ([`Registers::output`]). The leaf that is put into the
	/// tree of outputs is given.
	pub fn output(&mut self, output: &Output) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.output(output)?;
		let mut values = self.row(&after);
		let (commitment, item) = (output.commitment(), output.item());
		values.insert("key", words(&output.key));
		values.insert("memo", words(&output.memo));
		values.insert("amount", wide(u128::from(output.amount), 2));
		values.insert("made", vec![before.height]);
		values.insert("less", wide(u128::from(output.amount - 1), 2));
		let place_words = wide(u128::from(before.next), 2);
		values.insert("position", place_words.clone());
		let amount = output.amount.to_le_bytes();
		self.asked
			.hash(Domain::Commitment, &[&output.key[..], &amount].concat());
		let block = [&commitment[..], &output.memo, &amount].concat();
		self.asked
			.hash(Domain::Item, &[&block[..], &[0; 4]].concat());
		self.asked.hash(
			Domain::Output,
			&[&block[..], &before.height.to_le_bytes()].concat(),
		);
		self.asked.hash(Domain::Made, &[before.body, item].concat());
		self.asked
			.hash(Domain::Makes, &[before.makes, item].concat());
		let numbers = [place_words[0], place_words[1], PUT];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, leaf].concat());
		values.insert("commitment", words(&commitment));
		values.insert("item", words(&item));
		values.insert("leaf", words(&leaf));
		values.insert("body", words(&after.body));
		values.insert("makes", words(&after.makes));
		values.insert("tree", words(&after.tree));
		let (counts, misc) = Self::counts(&after);
		values.insert("counts", counts);
		values.insert("misc", misc);
		values.insert("sum", wide(after.made, 4));
		self.rows[2].push(values);
		self.registers = after;
		Ok(leaf)
	}
}

/// The row of the work that was done on `work` with the nonce `nonce`
/// among the pairs that `mask` leaves, and was mixed to `mix`: and what
/// the table then states, as its public values, which is the id of the
/// header whose work that is, and the mask. The compressions that the
/// row asks for are put with `asked`.
pub fn worked(
	work: &Digest,
	nonce: &Digest,
	mask: u32,
	mix: &[u32],
	asked: &mut Compressions,
) -> (Values, Vec<u32>) {
	let mut values = Values::new();
	values.insert("on", vec![!0]);
	values.insert("work", words(work));
	values.insert("nonce", words(nonce));
	values.insert("mask", vec![mask]);
	values.insert("mix", mix.to_vec());
	let seed = asked.hash(Domain::WorkSeed, &[&work[..], nonce].concat());
	values.insert("seed", words(&seed));
	let bytes: Vec<u8> = mix.iter().flat_map(|word| word.to_le_bytes()).collect();
	let from = asked.len();
	let mixed = asked.hash(Domain::WorkMix, &bytes);
	values.insert("mixed half", asked.given(from).to_vec());
	values.insert("mixed", words(&mixed));
	let from = asked.len();
	let id = asked.hash(Domain::Header, &[&work[..], nonce, &mixed].concat());
	values.insert("id half", asked.given(from).to_vec());
	values.insert("id", words(&id));
	let public = words(&id).into_iter().chain([mask]).collect();
	(values, public)
}

/// What the root's row is made from.
pub struct Rooted<'a> {
	/// How far the chain had come before the block.
	pub came: &'a Reach,
	/// The header before the block's, and what its work mixed.
	pub before: &'a Header,
	pub mix: &'a [u32],
	/// The logic's last registers, and what is kept of the tree at
	/// last.
	pub last: &'a Registers,
	pub kept: &'a Kept,
	/// The root of the set of what is signed, if anything is.
	pub signed: Option<Digest>,
}

/// Which of `ranges` `value` is within, as masks, and how far it is
/// from each end of that range: all nothing, if it is within none.
fn ranged(value: u32, ranges: &[(u32, u32)]) -> (Vec<u32>, Vec<u32>) {
	let holds = |range: &&(u32, u32)| range.0 <= value && value <= range.1;
	let found = ranges.iter().find(holds);
	let masks = ranges
		.iter()
		.map(|range| if Some(range) == found { !0 } else { 0 });
	let gaps = found.map_or(vec![0, 0], |range| vec![value - range.0, range.1 - value]);
	(masks.collect(), gaps)
}

/// The row of the root of a block's proof, made from `of`, for work of
/// the kind `work`: and what the table then states, as its public
/// values, which is the hashes of how far the chain had come and of
/// how far it has come with the block. The compressions that the row
/// asks for are put with `asked`.
pub fn rooted(of: &Rooted, work: &Params, asked: &mut Compressions) -> (Values, Vec<u32>) {
	let (came, before, last) = (of.came, of.before, of.last);
	let after = Reach {
		height: came.height.wrapping_add(1),
		next: last.next,
		outputs: of.kept.root,
		tip: before.id(),
	};
	let bytes =
		|words: &[u32]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
	// A hash of more than a block, with the half of it that the first
	// block comes to.
	let mut values = Values::new();
	fn hashed(
		asked: &mut Compressions,
		values: &mut Values,
		names: [&'static str; 2],
		domain: Domain,
		data: &[u8],
	) -> Digest {
		let from = asked.len();
		let hash = asked.hash(domain, data);
		values.insert(names[0], asked.given(from).to_vec());
		values.insert(names[1], words(&hash));
		hash
	}
	let reach = |reach: &Reach| -> Vec<u8> {
		let all = reach.words();
		[&bytes(&all[..3])[..], &[0; 4], &bytes(&all[3..])].concat()
	};
	values.insert("on", vec![!0]);
	values.insert("came", came.words()[..3].to_vec());
	values.insert("outputs", words(&came.outputs));
	values.insert("tip", words(&came.tip));
	let begin = hashed(
		asked,
		&mut values,
		["begin half", "begin"],
		Domain::Reach,
		&reach(came),
	);
	values.insert(
		"first",
		vec![0, after.height, came.next as u32, (came.next >> 32) as u32],
	);
	let (heights, amounts) = eras();
	let (era, gaps) = ranged(after.height, &heights);
	let given = era
		.iter()
		.zip(&amounts)
		.find(|(mask, _)| **mask != 0)
		.map_or(0, |(_, amount)| *amount);
	values.insert("given", wide(u128::from(given), 2));
	values.insert("era", era);
	values.insert("era gaps", gaps);
	let empty = Tree::new(SIGNED, Domain::Signed).root();
	values.insert("signed", words(&of.signed.unwrap_or(empty)));
	values.insert("has", vec![if of.signed.is_some() { !0 } else { 0 }]);
	values.insert("last", last.words().to_vec());
	values.insert("kept", of.kept.words().to_vec());
	// The header before, from the rest of it on.
	values.insert("rest", words(&before.rest()));
	values.insert("nonce", words(&before.nonce));
	let on = hashed(
		asked,
		&mut values,
		["work half", "work"],
		Domain::HeaderWork,
		&[&came.tip[..], &begin, &before.rest()].concat(),
	);
	let seed = asked.hash(Domain::WorkSeed, &[&on[..], &before.nonce].concat());
	values.insert("seed", words(&seed));
	let (heights, masks) = ages(work);
	let (age, gaps) = ranged(came.height, &heights);
	let mask = age
		.iter()
		.zip(&masks)
		.find(|(set, _)| **set != 0)
		.map_or(0, |(_, mask)| *mask);
	values.insert("mask", vec![mask]);
	values.insert("age", age);
	values.insert("age gaps", gaps);
	values.insert("mix", of.mix.to_vec());
	let mixed = hashed(
		asked,
		&mut values,
		["mixed half", "mixed"],
		Domain::WorkMix,
		&bytes(of.mix),
	);
	let id = hashed(
		asked,
		&mut values,
		["id half", "id"],
		Domain::Header,
		&[&on[..], &before.nonce, &mixed].concat(),
	);
	values.insert("after", after.words()[..3].to_vec());
	let after = Reach { tip: id, ..after };
	let end = hashed(
		asked,
		&mut values,
		["end half", "end"],
		Domain::Reach,
		&reach(&after),
	);
	let public = words(&begin).into_iter().chain(words(&end)).collect();
	(values, public)
}

/// The row of the ends of a thread that runs from the registers whose
/// words are `first` to those whose words are `last`, and what the
/// table then states: the hashes of the two, as its public values. The
/// compressions that the hashes are made of are put with `asked`.
pub fn ended(first: &[u32], last: &[u32], asked: &mut Compressions) -> (Values, Vec<u32>) {
	let mut values = Values::new();
	values.insert("on", vec![!0]);
	let mut public = Vec::with_capacity(16);
	for (name, names, registers) in [("first", &BEGIN, first), ("last", &END, last)] {
		values.insert(name, registers.to_vec());
		let bytes: Vec<u8> = registers
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		let from = asked.len();
		let hash = asked.hash(Domain::Thread, &bytes);
		debug_assert!(hash == hash_in(Domain::Thread, &[&bytes]));
		for (at, name) in names.iter().enumerate().take(asked.len() - from) {
			values.insert(name, asked.given(from + at).to_vec());
		}
		public.extend(words(&hash));
	}
	(values, public)
}

/// What a block does to the tree of outputs, as it is gathered for a
/// proof: each thing a row, with the work that the rows ask for put
/// with the tables that do it.
pub struct Doing {
	/// What is kept, as the last thing done left it.
	pub kept: Kept,
	pub rows: Vec<Values>,
	pub changes: Ways,
	pub asked: Compressions,
}

impl Doing {
	/// What is done to a tree that begins as `kept` says, with nothing
	/// done yet.
	pub fn begin(kept: Kept) -> Self {
		Self {
			kept,
			rows: Vec::new(),
			changes: Ways::changes(),
			asked: Compressions::new(),
		}
	}

	/// One thing done ([`Kept::step`]).
	pub fn step(
		&mut self,
		what: u32,
		position: u64,
		leaf: &Digest,
		beside: &[Digest],
	) -> Result<(), Refused> {
		let before = self.kept;
		let after = before.step(what, position, leaf, beside)?;
		let place_words = wide(u128::from(position), 2);
		let mut values = Values::new();
		values.insert("on", vec![!0]);
		values.insert("taken", before.words().to_vec());
		values.insert("number", vec![after.number]);
		values.insert("leaf", words(leaf));
		values.insert("takes", vec![if what == TAKEN { !0 } else { 0 }]);
		values.insert("position", place_words.clone());
		values.insert("what", vec![what]);
		let numbers = [place_words[0], place_words[1], what];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, *leaf].concat());
		values.insert("tree", words(&after.tree));
		values.insert("root", words(&after.root));
		let leaves = match what {
			TAKEN => [*leaf, EMPTY],
			_ => [EMPTY, *leaf],
		};
		self.changes.push(
			Domain::Outputs,
			u128::from(position),
			&leaves,
			beside,
			&mut self.asked,
		);
		self.rows.push(values);
		self.kept = after;
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::ask::{LOGIC, OUTPUTS};
	use crate::chain::subsidy;
	use crate::circuit::{Circuit, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::climb;
	use crate::compression::{self, Compressions};
	use crate::field::F;
	use crate::hash::{Digest, Domain};
	use crate::header::Header;
	use crate::items::{Doing, Item, Kind, Logic, Rooted, SIGNED, Values, ended, rooted, words};
	use crate::logic::{PUT, Refused, Registers, TAKEN};
	use crate::outputs::{self, Kept};
	use crate::payment::{Output, Transaction, commitment};
	use crate::reach::Reach;
	use crate::signature::entry;
	use crate::tree::{EMPTY, Tree};
	use crate::work::{self, Params};
	use std::sync::OnceLock;

	/// The tables of the three kinds of item, and the circuits of the
	/// work that they ask for, made once for all the tests: climbs,
	/// and compressions.
	fn shared() -> &'static ([Item; 4], [Circuit; 3]) {
		static MADE: OnceLock<([Item; 4], [Circuit; 3])> = OnceLock::new();
		MADE.get_or_init(|| {
			let items = [Kind::Head, Kind::Input, Kind::Output, Kind::Done].map(Item::new);
			(
				items,
				[climb::climbs(), compression::circuit(), climb::changes()],
			)
		})
	}

	/// A table that begins a thread and ends it: its one row sends the
	/// registers that the first item receives, and receives those that
	/// the last sends.
	fn ends() -> Circuit {
		let mut symbolic = Symbolic::new();
		for _ in 0..2 * 66 {
			symbolic.free();
		}
		let list = |from: usize| -> Vec<Sum> {
			let rest = (0..16).map(|at| Sum::of(Source::Row, from + 2 + 4 * at, 4));
			std::iter::once(Sum::of(Source::Row, from, 2))
				.chain(rest)
				.collect()
		};
		symbolic.send(list(0));
		symbolic.receive(list(66));
		symbolic.finish(0, 0)
	}

	/// The row of that table, for a thread from `first` to `last`.
	fn stood(first: &Registers, last: &Registers) -> Vec<u32> {
		let mut words = vec![0u32; 256];
		for (from, registers) in [(0, first), (66, last)] {
			words[from] = LOGIC;
			words[from + 1..from + 66].copy_from_slice(&registers.words());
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

	/// An output for the tests.
	fn output(of: u8) -> Output {
		Output {
			key: [of; 32],
			amount: 1000 + u64::from(of),
			memo: [of + 1; 20],
		}
	}

	/// What the tests spend: each a key's hash, an amount, the bytes,
	/// the height that it was made at, and its position.
	type Spent = (Digest, u64, [u8; 20], u32, u64);

	/// A block of the height 9, gathered: the transactions `blocks`,
	/// each some outputs spent and some made. With it, the registers
	/// that it began from.
	fn gathered(transactions: &[(Vec<Spent>, Vec<Output>)]) -> (Logic, Registers) {
		// All that is known to be signed: every input's entry.
		let mut set = Tree::new(SIGNED, Domain::Signed);
		let mut entries = Vec::new();
		for (spent, outputs) in transactions {
			let named: Vec<_> = spent
				.iter()
				.map(|(key, amount, _, _, position)| (commitment(key, *amount), *position))
				.collect();
			let id = Transaction::id_of(&named, outputs);
			for (at, (key, ..)) in spent.iter().enumerate() {
				let place = 3 * entries.len() as u128 + 1;
				set.put(place, entry(key, &id, at as u32));
				entries.push(place);
			}
		}
		let begun = Registers::begin(9, 100, 50, set.root()).unwrap();
		let mut logic = Logic::begin(begun);
		let mut places = entries.into_iter();
		for (spent, outputs) in transactions {
			let named: Vec<_> = spent
				.iter()
				.map(|(key, amount, _, _, position)| (commitment(key, *amount), *position))
				.collect();
			let id = Transaction::id_of(&named, outputs);
			logic
				.head([spent.len() as u32, 0, outputs.len() as u32, 0, 0], id)
				.unwrap();
			for (at, (key, amount, memo, made, position)) in spent.iter().enumerate() {
				let place = places.next().unwrap();
				let beside = set.beside(place);
				logic
					.input(
						key, *amount, memo, *made, *position, at as u32, place, &beside,
					)
					.unwrap();
			}
			for output in outputs {
				logic.output(output).unwrap();
			}
		}
		(logic, begun)
	}

	/// The rows of every table of `logic`: the three kinds of item, the
	/// climbs, the compressions, and the ends of the thread from
	/// `first`.
	fn rows(logic: &Logic, first: &Registers) -> Vec<Vec<u32>> {
		let (items, [climbs, compressions, _]) = shared();
		let items = &items[..3];
		let mut all: Vec<Vec<u32>> = items
			.iter()
			.zip(&logic.rows)
			.map(|(item, rows)| item.rows(rows, 0))
			.collect();
		all.push(logic.climbs.rows(climbs));
		all.push(logic.asked.rows(compressions));
		all.push(stood(first, &logic.registers));
		all
	}

	/// Those rows as tables: whether they hold, and are balanced.
	fn holds(all: &[Vec<u32>]) -> bool {
		let (items, [climbs, compressions, _]) = shared();
		let items = &items[..3];
		let ends = ends();
		let circuits = items
			.iter()
			.map(|item| &item.circuit)
			.chain([climbs, compressions, &ends]);
		let tables: Vec<Table> = circuits
			.zip(all)
			.map(|(circuit, rows)| table(circuit, rows))
			.collect();
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	/// Two transactions: one that spends two outputs and makes two, and
	/// one that spends nothing and makes one.
	fn block() -> Vec<(Vec<Spent>, Vec<Output>)> {
		let spent = vec![
			([9; 32], 700, [3; 20], 4, 17),
			([8; 32], (1 << 40) + 5, [4; 20], 8, (1 << 40) + 99),
		];
		vec![
			(spent, vec![output(1), output(2)]),
			(Vec::new(), vec![output(3)]),
		]
	}

	#[test]
	fn items_circuits() {
		// Each kind is a narrow table with no program: it receives the
		// registers and sends them, and asks for its hashes.
		let (items, _) = shared();
		let sizes: Vec<_> = items
			.iter()
			.map(|item| (item.circuit.log_cols, item.circuit.constraints.len()))
			.collect();
		assert_eq!(sizes, SIZES);
		let asks = [1, 7 + 1, 6];
		for (item, asks) in items.iter().zip(asks) {
			let circuit = &item.circuit;
			assert_eq!((circuit.program_cols, circuit.public_words), (0, 0));
			assert!(circuit.muls.is_empty());
			assert_eq!((circuit.receives.len(), circuit.sends.len()), (1, asks + 1));
			assert_eq!(circuit.receives[0].len(), 17);
		}
	}

	/// How many words a row of each kind has, as a power of two, and
	/// how many constraints.
	const SIZES: [(usize, usize); 4] = [(7, 28), (8, 63), (8, 72), (7, 33)];

	#[test]
	fn items_block() {
		// A block's items, each a row of its kind's table: every table
		// holds, and the thread runs from the registers that the block
		// began from to those that the steps come to.
		let (logic, begun) = gathered(&block());
		assert!(logic.registers.whole());
		assert_eq!(logic.registers.number, 7);
		assert_eq!(
			(
				logic.rows[0].len(),
				logic.rows[1].len(),
				logic.rows[2].len()
			),
			(2, 2, 3)
		);
		// A hash for the head, seven for an input and six for an
		// output: and for an input, a way up the set.
		assert_eq!(logic.asked.len(), 2 + 2 * (7 + SIGNED) + 3 * 6);
		let all = rows(&logic, &begun);
		assert!(holds(&all));
		// The thread ends where the steps do, and nowhere else: nor
		// does it begin elsewhere than it did.
		let mut other = logic.registers;
		other.made += 1;
		let mut wrong = all.clone();
		wrong[5] = stood(&begun, &other);
		assert!(!holds(&wrong));
		let mut other = begun;
		other.next += 1;
		wrong[5] = stood(&other, &logic.registers);
		assert!(!holds(&wrong));
		// Nor without one of its items.
		for kind in 0..3 {
			let mut fewer = all.clone();
			let cols = fewer[kind].len() / logic.rows[kind].len().next_power_of_two();
			fewer[kind][..cols].fill(0);
			assert!(!holds(&fewer), "kind {}", kind);
		}
	}

	#[test]
	fn items_bound() {
		// No word of a row of any kind can be other than it is.
		let (logic, begun) = gathered(&block());
		let all = rows(&logic, &begun);
		assert!(holds(&all));
		let (items, [climbs, compressions, _]) = shared();
		let items = &items[..3];
		let ends = ends();
		let circuits: Vec<&Circuit> = items
			.iter()
			.map(|item| &item.circuit)
			.chain([climbs, compressions, &ends])
			.collect();
		for (kind, item) in items.iter().enumerate() {
			let used: usize = item.used();
			for word in 0..used {
				let mut altered = all.clone();
				altered[kind][word] ^= 1;
				let tables: Vec<Table> = circuits
					.iter()
					.zip(&altered)
					.map(|(circuit, rows)| table(circuit, rows))
					.collect();
				let still = tables[kind].broken_at(0).is_none() && balanced(&tables);
				assert!(!still, "kind {} word {}", kind, word);
			}
		}
	}

	/// The first row of the kind `kind` of a block, with `change` made
	/// to what the prover gives it: whether it still holds, by itself.
	fn forced(kind: usize, change: &dyn Fn(&mut Values)) -> bool {
		let (logic, _) = gathered(&block());
		let mut values = logic.rows[kind][0].clone();
		change(&mut values);
		let item = &shared().0[kind];
		let rows = item.rows(&[values], 0);
		table(&item.circuit, &rows).broken().is_none()
	}

	/// Where the counts are among the words of the registers that a row
	/// receives: inputs, policies, outputs and operations to come.
	const COUNTS: usize = 17;

	#[test]
	fn items_rules() {
		// Each rule of the logic, tried on a row by a prover who gives
		// it whatever might get by: the row does not hold.
		assert!(forced(0, &|_| {}) && forced(1, &|_| {}) && forced(2, &|_| {}));
		// A head, with something of the transaction before to come:
		// each count in turn.
		for count in 0..4 {
			assert!(!forced(0, &|values| values.get_mut("taken").unwrap()
				[COUNTS + count] = 1));
		}
		// Or whose parts did not come to its id.
		assert!(!forced(0, &|values| values.get_mut("taken").unwrap()[1] ^= 1));
		assert!(!forced(0, &|values| values.get_mut("taken").unwrap()[9 + 7] ^= 1));
		// A head whose policies are held to more outputs than it has.
		assert!(!forced(0, &|values| {
			values.insert("misc", vec![3, 9, 100, 0]);
			values.insert("gap", vec![u32::MAX]);
		}));
		// A head that changes the height, or the next position.
		assert!(!forced(0, &|values| values.get_mut("misc").unwrap()[1] = 8));
		assert!(!forced(0, &|values| values.get_mut("misc").unwrap()[2] = 99));

		// An input when none is to come: one fewer than none.
		assert!(!forced(1, &|values| {
			values.get_mut("taken").unwrap()[COUNTS] = 0;
			values.get_mut("counts").unwrap()[0] = u32::MAX;
		}));
		// An input that does not count itself, or counts for two.
		assert!(!forced(1, &|values| values.get_mut("counts").unwrap()[0] = 2));
		assert!(!forced(1, &|values| values.get_mut("counts").unwrap()[0] = 0));
		// One that spends what this block made, or a later one: there
		// is no number to give for how much earlier it was made.
		for (made, gap) in [(9, u32::MAX), (10, u32::MAX - 1), (9, 0)] {
			assert!(!forced(1, &|values| {
				values.insert("made", vec![made]);
				values.insert("gap", vec![gap]);
			}));
		}
		// One whose amount is not what is added to what is spent.
		assert!(!forced(1, &|values| values.get_mut("spent").unwrap()[0] += 1));
		// One that says its position twice, and not the same.
		assert!(!forced(1, &|values| values
			.get_mut("position again")
			.unwrap()[1] ^= 1));

		// An output while an input is to come, or one under a policy.
		for count in 0..2 {
			assert!(!forced(2, &|values| {
				values.get_mut("taken").unwrap()[COUNTS + count] = 1;
				values.get_mut("counts").unwrap()[count] = 1;
			}));
		}
		// An output when none is to come.
		assert!(!forced(2, &|values| {
			values.get_mut("taken").unwrap()[COUNTS + 2] = 0;
			values.get_mut("counts").unwrap()[2] = u32::MAX;
		}));
		// An output of no amount: one less than nothing.
		assert!(!forced(2, &|values| {
			values.insert("amount", vec![0, 0]);
			values.insert("less", vec![u32::MAX, u32::MAX]);
		}));
		// One with no position left for it.
		assert!(!forced(2, &|values| {
			values.get_mut("taken").unwrap()[23] = 0;
			values.get_mut("taken").unwrap()[24] = 1 << 9;
			values.insert("position", vec![0, 1 << 9]);
			values.insert("misc", vec![0, 9, 1, 1 << 9]);
		}));
		// One that takes another position than the next, or leaves
		// the next as it was; one made at another height than the
		// block's.
		assert!(!forced(2, &|values| values.get_mut("position").unwrap()[0] = 7));
		assert!(!forced(2, &|values| values.get_mut("misc").unwrap()[2] = 100));
		assert!(!forced(2, &|values| values.get_mut("made").unwrap()[0] = 8));
		// And the last position of all is taken: the next is then
		// beyond them, where the words go from one to the other.
		assert!(forced(2, &|values| {
			values.get_mut("taken").unwrap()[23] = u32::MAX;
			values.insert("position", vec![u32::MAX, 0]);
			values.insert("misc", vec![0, 9, 0, 1]);
		}));
	}

	/// A table that begins the thread of what is done to the tree of
	/// outputs, and ends it: as [`ends`] is of the logic's.
	fn tree_ends() -> Circuit {
		let mut symbolic = Symbolic::new();
		for _ in 0..2 * 18 {
			symbolic.free();
		}
		let list = |from: usize| -> Vec<Sum> {
			let rest = (0..4).map(|at| Sum::of(Source::Row, from + 2 + 4 * at, 4));
			std::iter::once(Sum::of(Source::Row, from, 2))
				.chain(rest)
				.collect()
		};
		symbolic.send(list(0));
		symbolic.receive(list(18));
		symbolic.finish(0, 0)
	}

	/// The row of that table, for a thread from `first` to `last`.
	fn tree_ended(first: &Kept, last: &Kept) -> Vec<u32> {
		let mut words = vec![0u32; 64];
		for (from, kept) in [(0, first), (18, last)] {
			words[from] = OUTPUTS;
			words[from + 1..from + 18].copy_from_slice(&kept.words());
		}
		words
	}

	/// Some things done to a tree of outputs that has a few leaves:
	/// one put in, two taken out, one put in. With what was kept at
	/// the beginning.
	fn doing() -> (Doing, Kept) {
		let mut tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		for place in [3u128, 17, 1 << 40] {
			tree.put(place, [place as u8 + 1; 32]);
		}
		let begun = Kept::begin(tree.root());
		let mut doing = Doing::begin(begun);
		let steps = [
			(PUT, 18u64, [9; 32]),
			(TAKEN, 3, [4; 32]),
			(TAKEN, 1 << 40, [1; 32]),
			(PUT, 19, [8; 32]),
		];
		for (what, position, leaf) in steps {
			let place = u128::from(position);
			doing
				.step(what, position, &leaf, &tree.beside(place))
				.unwrap();
			tree.put(place, if what == PUT { leaf } else { EMPTY });
			assert_eq!(doing.kept.root, tree.root());
		}
		(doing, begun)
	}

	/// The rows of every table of `doing`: the things done, the
	/// changes, the compressions, and the ends of the thread from
	/// `first` to `last`.
	fn tree_rows(doing: &Doing, first: &Kept, last: &Kept) -> Vec<Vec<u32>> {
		let (items, [_, compressions, changes]) = shared();
		let done = items[3].rows(&doing.rows, 0);
		vec![
			done,
			doing.changes.rows(changes),
			doing.asked.rows(compressions),
			tree_ended(first, last),
		]
	}

	/// Those rows as tables: whether they hold, if that is asked, and
	/// are balanced.
	fn tree_checked(all: &[Vec<u32>], hold: bool) -> bool {
		let (items, [_, compressions, changes]) = shared();
		let ends = tree_ends();
		let circuits = [&items[3].circuit, changes, compressions, &ends];
		let tables: Vec<Table> = circuits
			.into_iter()
			.zip(all)
			.map(|(circuit, rows)| table(circuit, rows))
			.collect();
		(!hold || tables.iter().all(|table| table.broken().is_none())) && balanced(&tables)
	}

	fn tree_holds(all: &[Vec<u32>]) -> bool {
		tree_checked(all, true)
	}

	#[test]
	fn items_done() {
		// What is done to the tree, each thing a row: every table
		// holds, and the thread runs from the root that it began with
		// to the root that the steps leave.
		let (doing, begun) = doing();
		assert_eq!((doing.kept.number, doing.rows.len()), (4, 4));
		// A hash for each thing done, and two for each level of each
		// change.
		assert_eq!(doing.asked.len(), 4 * (1 + 2 * outputs::HEIGHT));
		let all = tree_rows(&doing, &begun, &doing.kept);
		assert!(tree_holds(&all));
		// To another root, or of another hash of what was done: no.
		for other in [
			Kept {
				root: [1; 32],
				..doing.kept
			},
			Kept {
				tree: [1; 32],
				..doing.kept
			},
		] {
			assert!(!tree_holds(&tree_rows(&doing, &begun, &other)));
		}
		// No word of a row can be other than it is.
		let item = &shared().0[3];
		let cols = 1usize << item.circuit.log_cols;
		for word in 0..item.used() {
			let mut altered = all.clone();
			altered[0][cols + word] ^= 1;
			let still = table(&item.circuit, &altered[0]).broken_at(1).is_none()
				&& tree_checked(&altered, false);
			assert!(!still, "word {}", word);
		}
		// A step that the tree refuses is not gathered.
		let (mut doing, _) = self::doing();
		let before = doing.rows.len();
		assert_eq!(doing.step(TAKEN, 5, &[1; 32], &[]), Err(Refused::NotThere));
		assert_eq!(doing.rows.len(), before);
	}

	#[test]
	fn items_done_rules() {
		// A row that says it takes a leaf out and hashes that it put
		// one in, or the other way about: it does not hold.
		let (doing, _) = doing();
		let item = &shared().0[3];
		let forced = |row: usize, change: &dyn Fn(&mut Values)| {
			let mut values = doing.rows[row].clone();
			change(&mut values);
			let rows = item.rows(&[values], 0);
			table(&item.circuit, &rows).broken().is_none()
		};
		assert!(forced(0, &|_| {}) && forced(1, &|_| {}));
		assert!(!forced(0, &|values| values.get_mut("what").unwrap()[0] = TAKEN));
		assert!(!forced(1, &|values| values.get_mut("what").unwrap()[0] = PUT));
		assert!(!forced(1, &|values| values.get_mut("what").unwrap()[0] = 3));
		// Nor one that takes out by halves.
		assert!(!forced(1, &|values| values.get_mut("takes").unwrap()[0] = 1));
	}

	#[test]
	fn items_both() {
		// A block's logic and what is done to the tree for it: each
		// thing that the logic asks of the tree is done, and the two
		// hashes of it are one.
		let (logic, begun) = gathered(&block());
		let mut tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		let spent = &block()[0].0;
		for (key, amount, memo, made, position) in spent {
			let leaf = crate::payment::leaf(&commitment(key, *amount), memo, *amount, *made);
			tree.put(u128::from(*position), leaf);
		}
		let mut doing = Doing::begin(Kept::begin(tree.root()));
		for (key, amount, memo, made, position) in spent {
			let leaf = crate::payment::leaf(&commitment(key, *amount), memo, *amount, *made);
			let place = u128::from(*position);
			doing
				.step(TAKEN, *position, &leaf, &tree.beside(place))
				.unwrap();
			tree.put(place, EMPTY);
		}
		for (at, made) in [output(1), output(2), output(3)].iter().enumerate() {
			let place = 100 + at as u128;
			doing
				.step(PUT, 100 + at as u64, &made.leaf(9), &tree.beside(place))
				.unwrap();
			tree.put(place, made.leaf(9));
		}
		assert_eq!(doing.kept.tree, logic.registers.tree);
		assert_eq!(doing.kept.root, tree.root());
		assert_eq!(begun.next + 3, logic.registers.next);
	}

	#[test]
	fn items_ends() {
		// The ends of each thread, as tables: the thread runs from the
		// one to the other, and the table states the hashes of the
		// registers at each.
		let (logic, begun) = gathered(&block());
		let (doing, kept) = doing();
		let (items, [climbs, compressions, changes]) = shared();
		let made = [Kind::LogicEnds, Kind::OutputsEnds].map(Item::new);
		// The registers out and in, and what states their hashes: with
		// five compressions for each hash of the logic's, and two of
		// the tree's.
		let sizes = [(8, 1 + 2 * 5), (7, 1 + 2 * 2)];
		for (item, (log_cols, sends)) in made.iter().zip(sizes) {
			let circuit = &item.circuit;
			assert_eq!(circuit.log_cols, log_cols);
			assert_eq!((circuit.public_words, circuit.public_sends.len()), (16, 1));
			assert_eq!((circuit.sends.len(), circuit.receives.len()), (sends, 2));
		}

		// The logic's.
		let mut asked = logic.asked.clone();
		let (values, public) = ended(&begun.words(), &logic.registers.words(), &mut asked);
		let stated: Vec<u32> = [begun.hash(), logic.registers.hash()]
			.iter()
			.flat_map(|hash| words(hash))
			.collect();
		assert_eq!(public, stated);
		let mut all: Vec<Vec<u32>> = items[..3]
			.iter()
			.zip(&logic.rows)
			.map(|(item, rows)| item.rows(rows, 0))
			.collect();
		all.extend([
			logic.climbs.rows(climbs),
			asked.rows(compressions),
			made[0].rows(&[values], 0),
		]);
		let circuits: Vec<&Circuit> = items[..3]
			.iter()
			.map(|item| &item.circuit)
			.chain([climbs, compressions, &made[0].circuit])
			.collect();
		let checked = |public: &[u32]| {
			let mut tables: Vec<Table> = circuits
				.iter()
				.zip(&all)
				.map(|(circuit, rows)| table(circuit, rows))
				.collect();
			tables[5].public = public;
			tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
		};
		assert!(checked(&public));
		// It states those two hashes, and no others: not the two the
		// other way about.
		for word in [0, 7, 8, 15] {
			let mut other = public.clone();
			other[word] ^= 1;
			assert!(!checked(&other), "word {}", word);
		}
		let swapped: Vec<u32> = public[8..].iter().chain(&public[..8]).copied().collect();
		assert!(!checked(&swapped));
		// No word of the row can be other than it is.
		let used = made[0].used();
		for word in 0..used {
			let mut altered = all.clone();
			altered[5][word] ^= 1;
			let mut tables: Vec<Table> = circuits
				.iter()
				.zip(&altered)
				.map(|(circuit, rows)| table(circuit, rows))
				.collect();
			tables[5].public = &public;
			let still = tables[5].broken().is_none() && balanced(&tables);
			assert!(!still, "word {}", word);
		}

		// And the tree's.
		let mut asked = doing.asked.clone();
		let (values, public) = ended(&kept.words(), &doing.kept.words(), &mut asked);
		let stated: Vec<u32> = [kept.hash(), doing.kept.hash()]
			.iter()
			.flat_map(|hash| words(hash))
			.collect();
		assert_eq!(public, stated);
		let all = [
			items[3].rows(&doing.rows, 0),
			doing.changes.rows(changes),
			asked.rows(compressions),
			made[1].rows(&[values], 0),
		];
		let circuits = [&items[3].circuit, changes, compressions, &made[1].circuit];
		let checked = |public: &[u32]| {
			let mut tables: Vec<Table> = circuits
				.iter()
				.zip(&all)
				.map(|(circuit, rows)| table(circuit, rows))
				.collect();
			tables[3].public = public;
			tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
		};
		assert!(checked(&public));
		let mut other = public.clone();
		other[9] ^= 1;
		assert!(!checked(&other));
		// The logic's ends are not the tree's: what the one states,
		// the other does not.
		let (_, logic_public) = ended(
			&begun.words(),
			&logic.registers.words(),
			&mut Compressions::new(),
		);
		assert!(!checked(&logic_public));
	}

	/// Work that is quick, for the root's tests.
	const WORK: Params = Params {
		steps: 2,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	/// What a root's row is made from, for a block after a chain that
	/// had come to the height `height`: the block makes one output, of
	/// what it is given.
	struct Scene {
		came: Reach,
		before: Header,
		mix: Vec<u32>,
		first: Registers,
		last: Registers,
		kept: Kept,
	}

	fn scene(height: u32) -> Scene {
		let tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		let came = Reach {
			height,
			next: 100,
			outputs: tree.root(),
			tip: [7; 32],
		};
		// The header before: which names the header that the chain
		// held, states how far the chain had come, and was worked.
		let mut before = Header {
			before: came.tip,
			height,
			time: 1_800_000_000,
			body: [2; 32],
			state: [3; 32],
			statement: came.hash(),
			aux: [5; 32],
			mix: [0; 32],
			nonce: [6; 32],
		};
		let seed = work::seed(&before.work(), &before.nonce);
		let mix = work::mixing(WORK.reads, WORK.mask_at(height), &seed, |index| {
			work::item(&WORK, index)
		});
		before.mix = work::ended(&mix, &seed).mix;
		// The block: one output, of what a block of the next height is
		// given.
		let given = subsidy(height + 1).max(1);
		let empty = Tree::new(SIGNED, Domain::Signed).root();
		let first = Registers::begin(height + 1, 100, subsidy(height + 1), empty).unwrap();
		let paid = Output {
			key: [1; 32],
			amount: given,
			memo: [2; 20],
		};
		let (last, kept) = match subsidy(height + 1) {
			0 => (first, Kept::begin(came.outputs)),
			_ => {
				let id = Transaction::id_of(&[], std::slice::from_ref(&paid));
				let (last, leaf) = first
					.head([0, 0, 1, 0, 0], id)
					.unwrap()
					.output(&paid)
					.unwrap();
				let kept = Kept::begin(came.outputs)
					.step(PUT, 100, &leaf, &tree.beside(100))
					.unwrap();
				(last, kept)
			}
		};
		Scene {
			came,
			before,
			mix: mix.to_vec(),
			first,
			last,
			kept,
		}
	}

	/// The root's row of `scene`, with `change` made to what the
	/// prover gives it: the table's circuit, its row, and what it then
	/// states.
	fn rooted_with(
		scene: &Scene,
		signed: Option<Digest>,
		change: &dyn Fn(&mut Values),
	) -> (&'static Item, Vec<u32>, Vec<u32>) {
		static ROOT: OnceLock<Item> = OnceLock::new();
		let item = ROOT.get_or_init(|| Item::new(Kind::Root(WORK)));
		let of = Rooted {
			came: &scene.came,
			before: &scene.before,
			mix: &scene.mix,
			last: &scene.last,
			kept: &scene.kept,
			signed,
		};
		let (mut values, public) = rooted(&of, &WORK, &mut Compressions::new());
		change(&mut values);
		(item, item.rows(&[values], 0), public)
	}

	/// Whether that row holds.
	fn root_holds(scene: &Scene, signed: Option<Digest>, change: &dyn Fn(&mut Values)) -> bool {
		let (item, rows, public) = rooted_with(scene, signed, change);
		let table = Table {
			circuit: &item.circuit,
			words: &rows,
			program: &[],
			public: &public,
		};
		table.broken().is_none()
	}

	/// A list of the thread `kind`, of the registers whose words are
	/// `words`, as it is on the bus.
	fn threaded(kind: u32, words: &[u32]) -> Vec<u128> {
		let element = |words: &[u32]| {
			words
				.iter()
				.rev()
				.fold(0u128, |whole, word| whole << 32 | u128::from(*word))
		};
		let head = u128::from(kind) | u128::from(words[0]) << 32;
		std::iter::once(head)
			.chain(words[1..].chunks(4).map(element))
			.collect()
	}

	#[test]
	fn items_root() {
		// The root's row: it holds, states how far the chain had come
		// and has, and says on the bus what the rest of the proof is
		// held to.
		let scene = scene(12);
		let (item, rows, public) = rooted_with(&scene, None, &|_| {});
		let circuit = &item.circuit;
		assert_eq!((circuit.log_cols, circuit.constraints.len()), ROOT_SIZE);
		assert_eq!((circuit.public_words, circuit.public_sends.len()), (16, 1));
		assert!(item.used() <= 512);
		let after = Reach {
			height: 13,
			next: 101,
			outputs: scene.kept.root,
			tip: scene.before.id(),
		};
		assert!(scene.before.worked(&WORK).is_some());
		let stated: Vec<u32> = [scene.came.hash(), after.hash()]
			.iter()
			.flat_map(|hash| words(hash))
			.collect();
		assert_eq!(public, stated);
		let table = Table {
			circuit,
			words: &rows,
			program: &[],
			public: &public,
		};
		assert!(table.broken().is_none());
		let (sends, receives) = table.traffic();
		let numbers = |lists: &[Vec<F>]| -> Vec<Vec<u128>> {
			lists
				.iter()
				.map(|list| list.iter().map(|element| element.0).collect())
				.collect()
		};
		let (sends, receives) = (numbers(&sends), numbers(&receives));
		// It sends the logic's first registers, as a block of that
		// height begins, and what is kept of the tree at first: and
		// receives the last of each.
		assert!(sends.contains(&threaded(LOGIC, &scene.first.words())));
		assert!(sends.contains(&threaded(OUTPUTS, &Kept::begin(scene.came.outputs).words())));
		assert!(receives.contains(&threaded(LOGIC, &scene.last.words())));
		assert!(receives.contains(&threaded(OUTPUTS, &scene.kept.words())));
		// Eleven hashes: two for each reach, two for what the work
		// was done on, the seed, two for the mix and two for the id.
		// It asks no set of the signatures' table, having none. And
		// with what the row sends, what the table itself does: the
		// two hashes that it states.
		assert_eq!(sends.len(), 2 + 11 + 1);
		assert_eq!(receives.len(), 2 + 1 + 1);
		// With a set, it asks for that set.
		let (_, rows, public) = rooted_with(&scene, Some([9; 32]), &|_| {});
		let table = Table {
			circuit,
			words: &rows,
			program: &[],
			public: &public,
		};
		assert!(table.broken().is_none());
		let said = vec![
			u128::from(crate::ask::SIGNED),
			u128::from_le_bytes([9; 16]),
			u128::from_le_bytes([9; 16]),
		];
		assert!(numbers(&table.traffic().0).contains(&said));
	}

	/// How many words a row of the root has, as a power of two, and
	/// how many constraints.
	const ROOT_SIZE: (usize, usize) = (9, 157);

	#[test]
	fn items_root_heights() {
		// At each height where what a block is given changes, and
		// where the work's table does: the row holds with what is so
		// there, and with nothing else.
		let span = 183_960;
		for height in [
			0,
			1,
			8,
			9,
			10,
			19,
			20,
			21,
			5000,
			span - 1,
			span,
			2 * span - 1,
			2 * span,
			2 * span + 52_560_000 - 1,
			2 * span + 52_560_000,
		] {
			let scene = scene(height);
			assert!(root_holds(&scene, None, &|_| {}), "height {}", height);
			assert_eq!(scene.first.spent, u128::from(subsidy(height + 1)));
			// Given a coin more, or the pairs of another table.
			assert!(
				!root_holds(&scene, None, &|values| values.get_mut("given").unwrap()
					[0] ^= 1),
				"height {}",
				height
			);
			assert!(
				!root_holds(&scene, None, &|values| values.get_mut("mask").unwrap()
					[0] ^= 64),
				"height {}",
				height
			);
		}
		// Said to be of another span than its height is in: there is
		// no telling how far it is from the ends of that.
		let scene = scene(12);
		let other = |values: &mut Values| {
			values.insert("era", vec![0, !0, 0, 0]);
			values.insert(
				"given",
				vec![
					(500 * crate::chain::COIN) as u32,
					((500 * crate::chain::COIN) >> 32) as u32,
				],
			);
			values.insert(
				"era gaps",
				vec![13u32.wrapping_sub(span + 1), 2 * span - 13],
			);
		};
		assert!(!root_holds(&scene, None, &other));
		let other = |values: &mut Values| {
			values.insert("age", vec![!0, 0, 0]);
			values.insert("mask", vec![31]);
			values.insert("age gaps", vec![12, 9u32.wrapping_sub(12)]);
		};
		assert!(!root_holds(&scene, None, &other));
		// Of two spans at once, or of none.
		assert!(!root_holds(&scene, None, &|values| drop(
			values.insert("era", vec![!0, !0, 0, 0])
		)));
		assert!(!root_holds(&scene, None, &|values| drop(
			values.insert("era", vec![0; 4])
		)));
		assert!(!root_holds(&scene, None, &|values| drop(
			values.insert("age", vec![0, !0, !0])
		)));
		assert!(!root_holds(&scene, None, &|values| drop(
			values.insert("age", vec![0, 1, 0])
		)));
	}

	#[test]
	fn items_root_rules() {
		// Each thing that the root holds a block's proof to, tried by
		// a prover who gives whatever might get by.
		let scene = scene(12);
		let fails = |change: &dyn Fn(&mut Values)| !root_holds(&scene, None, change);
		let set = |name: &'static str, at: usize, to: u32| {
			move |values: &mut Values| values.get_mut(name).unwrap()[at] = to
		};
		let turned = |name: &'static str, at: usize| {
			move |values: &mut Values| values.get_mut(name).unwrap()[at] ^= 1
		};
		assert!(!fails(&|_| {}));
		// A logic that begins at another height than the next, at
		// another position than the chain's, or with outputs covered.
		assert!(fails(&set("first", 1, 12)));
		assert!(fails(&set("first", 1, 14)));
		assert!(fails(&turned("first", 2)));
		assert!(fails(&turned("first", 3)));
		assert!(fails(&set("first", 0, 1)));
		// One that ends with something of a transaction to come, with
		// parts that did not come to its id, or with more made than was
		// spent and given, or less.
		for count in 0..4 {
			assert!(fails(&set("last", 17 + count, 1)), "count {}", count);
		}
		assert!(fails(&turned("last", 1)));
		assert!(fails(&turned("last", 9 + 7)));
		assert!(fails(&turned("last", 25)));
		assert!(fails(&turned("last", 29 + 3)));
		// A tree that had other things done to it than the logic
		// asked.
		assert!(fails(&turned("kept", 9)));
		assert!(fails(&turned("kept", 16)));
		// With no signature, a set that has something in it: and a
		// mark of whether there is any that is neither.
		assert!(fails(&turned("signed", 0)));
		assert!(fails(&set("has", 0, 1)));
		// With one, the set is whatever the signatures' table says.
		assert!(root_holds(&scene, Some([9; 32]), &|_| {}));
		// How far the chain has come, said to be other than the next
		// height and the position that the logic left.
		assert!(fails(&turned("after", 0)));
		assert!(fails(&turned("after", 1)));
		assert!(fails(&turned("after", 2)));
		// A height that is more than a height may be.
		let high = self::scene(12);
		assert!(!root_holds(&high, None, &|values| {
			values.get_mut("came").unwrap()[0] = 1 << 31;
			values.get_mut("first").unwrap()[1] = (1 << 31) + 1;
		}));
	}

	#[test]
	fn items_refused() {
		// What the logic refuses, the gathering of it refuses: and
		// nothing is put with the tables for it.
		let (mut logic, _) = gathered(&block());
		let before = (logic.asked.len(), logic.rows[2].len());
		assert_eq!(logic.output(&output(1)), Err(Refused::NoneLeft));
		assert_eq!(
			logic.input(&[1; 32], 5, &[0; 20], 1, 3, 0, 0, &[]),
			Err(Refused::NoneLeft)
		);
		assert_eq!((logic.asked.len(), logic.rows[2].len()), before);
		logic.head([1, 0, 0, 0, 0], [1; 32]).unwrap();
		assert_eq!(logic.head([0; 5], [0; 32]), Err(Refused::NotWhole));
	}

	#[test]
	#[should_panic(expected = "a way of another length than the set's")]
	fn items_short_way() {
		let (mut logic, _) = gathered(&block());
		logic.head([1, 0, 0, 0, 0], [1; 32]).unwrap();
		let _ = logic.input(&[1; 32], 5, &[0; 20], 1, 3, 0, 0, &[]);
	}

	#[test]
	#[should_panic(expected = "a row with no key")]
	fn items_no_word() {
		let (logic, _) = gathered(&block());
		let mut values = logic.rows[1][0].clone();
		values.remove("key");
		shared().0[1].rows(&[values], 0);
	}

	#[test]
	#[should_panic(expected = "key of another length")]
	fn items_short_word() {
		let (logic, _) = gathered(&block());
		let mut values = logic.rows[1][0].clone();
		values.insert("key", vec![1; 7]);
		shared().0[1].rows(&[values], 0);
	}

	#[test]
	fn items_at_least() {
		let (logic, _) = gathered(&block());
		let item = &shared().0[2];
		let rows = item.rows(&logic.rows[2], 3);
		assert_eq!(rows.len(), 8 << item.circuit.log_cols);
		assert!(table(&item.circuit, &rows).broken().is_none());
		// With no item at all, one row that is not in use.
		let none = item.rows(&[], 0);
		assert_eq!(none.len(), 1 << item.circuit.log_cols);
		assert!(none.iter().all(|word| *word == 0));
		let _ = Symbolic::new().free();
	}
}
