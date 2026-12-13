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
//! # An input under a policy
//!
//! It is an item of the logic's thread, as an input is
//! ([`crate::policy`]): and it is held to the conditions of the leaf
//! that it shows, which are rows of another table, on a thread of
//! their own that the input's row begins and ends. What that thread
//! says is what the conditions are held to, and the leaf that those
//! which have come make: so the row that ends it has the leaf, of
//! exactly the conditions that were held. A condition that keys sign
//! begins a third thread in the same way, and ends it, with a row of
//! a third table for each of its keys. Neither thread leaves the part
//! of a block's proof that the input is in.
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
	self, CHANGE, CLIMB, COMPRESSION, KEYS, LOGIC, Lists, MIXED, NAMES, OUTPUTS, POLICY, Part,
	REACH, STATED,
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
use crate::name::{
	self, COMMIT, COMMITS, REVEAL, REVEAL_FROM, REVEAL_UNTIL, REVEALS, Record, SWEEP, UPDATE,
};
use crate::names::{self, to_names};
use crate::outputs::{self, Kept};
use crate::payment::{self, MEMO, Output};
use crate::policy::{self, Condition, DEPTH, SIGNERS, Shown, Spend};
use crate::reach::{Reach, Within};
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

/// Where the registers are among the twenty-one elements that they
/// are said as: each a hash is two.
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
	/// The hash of what is done to the tree of names: and after it,
	/// one element, of how many commits and reveals the block has
	/// had. The set is last.
	pub const NAMES: usize = 14;
	pub const BLOCK: usize = 16;
	/// The hash of the covered outputs that are still to come.
	pub const COVER: usize = 17;
	pub const SIGNED: usize = 19;
}

/// The words that the prover gives a row, by name, in the order that
/// the row asks for them.
type Order = Vec<(&'static str, usize)>;

/// The words that the prover gives one row: each named thing.
pub type Values = BTreeMap<&'static str, Vec<u32>>;

/// The registers as a row holds them: the item's number, and
/// twenty-one elements of four words.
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
	/// The root of a block's proof, for work of this kind: or of the
	/// first part of it.
	Root(Params),
	/// What holds a part of a block's proof that is not the first to
	/// how far the block has come.
	Part,
	/// The operations on names: each a kind of item of the logic's
	/// thread.
	Commit,
	Reveal,
	Update,
	Sweep,
	/// A thing done to the tree of names: which is of a thread of its
	/// own, as a thing done to the tree of outputs is.
	Named,
	/// An input under a policy: an item of the logic's thread.
	Spend,
	/// A condition of the leaf that such an input shows, and a key of
	/// a condition: each of a thread of its own.
	Condition,
	Key,
}

/// A mark that the prover gives, as `name`: all ones or nothing, and
/// nothing in a row that is not in use.
fn mark<C: Ctx>(n: &mut Named<C>, name: &'static str) -> C::V {
	let mark = n.free(name, 1).swap_remove(0);
	let turned = n.c.rotr(&mark, 1);
	let uneven = n.c.xor(&mark, &turned);
	n.c.zero(&uneven);
	let ones = n.c.constant(!0);
	let off = n.c.xor(&n.on, &ones);
	n.c.disjoint(&mark, &off);
	mark
}

/// The head of a transaction. Nothing of the transaction before is
/// still to come, and its parts came to the id that its head said.
/// The counts and the id are then this one's, and its parts so far are
/// the hash of the counts.
///
/// No more of its inputs are under policies than it has, and no more
/// of its outputs are covered than it has. The hash of the covered
/// outputs is the prover's to say here, and each of them is held to
/// it as it comes ([`output`]): with none covered, it is nothing.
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
	let by_keys = n.free("by keys", 1).swap_remove(0);
	let inputs = n.c.add(&counts[1], &by_keys);
	n.same(&counts[0], &inputs);
	n.small(&counts[1]);
	n.small(&by_keys);
	// Whether any output is covered: one fewer than there are is a
	// number then, and there are none otherwise. With none, the hash
	// is nothing.
	let cover = n.free("cover", 8);
	let covers = mark(n, "covers");
	let fewer = n.c.add(&misc[0], &covers);
	n.small(&fewer);
	let none = n.c.xor(&covers, &n.on);
	n.c.disjoint(&misc[0], &none);
	for word in &cover {
		n.c.disjoint(word, &none);
	}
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
	[parts[at::COVER], parts[at::COVER + 1]] = halves(&cover);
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

	// One input fewer to come: so there was one. And it was not one
	// under a policy, which come after the others: there are no
	// fewer still to come than those.
	let counts = n.free("counts", 4);
	let before = n.next(&counts[0]);
	n.same(&taken.parts[at::COUNTS][0], &before);
	n.small(&counts[0]);
	n.all_same(&counts[1..], &taken.parts[at::COUNTS][1..]);
	let by_keys = n.free("by keys", 1).swap_remove(0);
	let left = n.c.add(&counts[1], &by_keys);
	n.same(&counts[0], &left);
	n.small(&by_keys);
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
///
/// If covered outputs are still to come, it is one: the hash that the
/// registers have of them is the hash of its item and of the hash of
/// those after it ([`crate::policy::covered`]), which is the prover's
/// to give, and is what the registers have then. After the last of
/// them that is nothing.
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
	let block = [
		makes[0].clone(),
		makes[1].clone(),
		item_low.clone(),
		item_high.clone(),
	];
	let makes = n.hash("makes", 64, WHOLE, from, block);
	// Whether it is covered: it is if any is to come, and the hash of
	// those is then of it and of the rest.
	let held = mark(n, "held");
	let free = n.c.xor(&held, &n.on);
	n.c.disjoint(&misc_before[0], &free);
	let rest = n.free("rest", 8);
	let from = n.domain(Domain::Covered);
	let [low, high] = halves(&rest);
	let said = n.hash("covered", 64, WHOLE, from, [item_low, item_high, low, high]);
	let before = &taken.parts[at::COVER..at::COVER + 2];
	for (said, before) in said.iter().zip(before.iter().flatten()) {
		let differs = n.c.xor(said, before);
		n.c.disjoint(&differs, &held);
	}
	let cover: Vec<C::V> = rest.iter().map(|word| n.c.and(&held, word)).collect();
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
	n.same(&misc[1], &misc_before[1]);
	let next = n.sum(&position, &one);
	n.all_same(&misc[2..], &next);
	// One covered output fewer to come, if it is one: and when none
	// is, the hash of them is nothing.
	let fewer = n.c.add(&misc_before[0], &held);
	n.same(&misc[0], &fewer);
	n.small(&misc[0]);
	let more = mark(n, "more");
	let left = n.c.add(&misc[0], &more);
	n.small(&left);
	let none = n.c.xor(&more, &n.on);
	n.c.disjoint(&misc[0], &none);
	for word in &cover {
		n.c.disjoint(word, &none);
	}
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
	[parts[at::COVER], parts[at::COVER + 1]] = halves(&cover);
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

/// What every operation on names is held to, of the registers
/// `taken` that it receives: no input is still to come and no output,
/// and an operation is, which is then one fewer. The counts are given
/// as the row leaves them.
fn operated<C: Ctx>(n: &mut Named<C>, taken: &Held<C::V>) -> Vec<C::V> {
	let before = &taken.parts[at::COUNTS];
	for word in &before[..3] {
		n.c.zero(word);
	}
	let counts = n.free("counts", 4);
	let was = n.next(&counts[3]);
	n.same(&before[3], &was);
	n.small(&counts[3]);
	for word in 0..3 {
		n.same(&counts[word], &before[word]);
	}
	counts
}

/// One more of the things that a block has only so many of: the
/// commits, with `which` nothing, or the reveals, with it one. There
/// are then no more than `most`. The block's counts are given as the
/// row leaves them.
fn counted<C: Ctx>(n: &mut Named<C>, taken: &Held<C::V>, which: usize, most: u32) -> Vec<C::V> {
	let before = &taken.parts[at::BLOCK];
	let block = n.free("block", 4);
	let more = n.next(&before[which]);
	n.same(&block[which], &more);
	for word in (0..4).filter(|word| *word != which) {
		n.same(&block[word], &before[word]);
	}
	// What it is short of the most, and it, are the most.
	let room = n.free("room", 1).swap_remove(0);
	let all = n.c.add(&block[which], &room);
	let most = n.c.constant(most);
	n.same(&all, &most);
	n.small(&block[which]);
	n.small(&room);
	block
}

/// A transaction's parts so far, `body`, with an operation taken in
/// ([`payment::with_operation`]): of the kind `what`, with the hash
/// `of`, and numbered by `position`, if it is by any.
fn operation<C: Ctx>(
	n: &mut Named<C>,
	body: &[Part<C::V>],
	what: u32,
	position: Option<&[C::V]>,
	of: [Part<C::V>; 2],
) -> Vec<C::V> {
	let mut numbered = vec![n.gated(Domain::Operation as u32), n.gated(what)];
	if let Some(position) = position {
		// Said again, to lie where the hash's number is.
		let again = n.free("position of", 2);
		n.all_same(&again, position);
		numbered.extend(again);
	}
	let [low, high] = of;
	let block = [body[0].clone(), body[1].clone(), low, high];
	n.hash("body", 64, WHOLE, [numbered, Vec::new()], block)
}

/// The hash of all that a block spends, `spends`, with the position
/// `position` taken in.
fn spent<C: Ctx>(n: &mut Named<C>, spends: &[Part<C::V>], position: &[C::V]) -> Vec<C::V> {
	let from = n.domain(Domain::Spends);
	let block = [
		spends[0].clone(),
		spends[1].clone(),
		position.to_vec(),
		Vec::new(),
	];
	n.hash("spends", 40, WHOLE, from, block)
}

/// The hash of all that is done to the tree of outputs, `tree`, with
/// one thing more taken in: the leaf `leaf` at `position`, taken out
/// or put in as `what` says.
fn to_tree<C: Ctx>(
	n: &mut Named<C>,
	tree: &[Part<C::V>],
	what: u32,
	position: &[C::V],
	leaf: &[C::V],
) -> Vec<C::V> {
	let mut numbered = vec![n.gated(Domain::Tree as u32)];
	let again = n.free("position in", 2);
	n.all_same(&again, position);
	numbered.extend(again);
	numbered.push(n.gated(what));
	let [low, high] = halves(leaf);
	let block = [tree[0].clone(), tree[1].clone(), low, high];
	n.hash("tree", 64, WHOLE, [numbered, Vec::new()], block)
}

/// The hash of all that is done to the tree of names, `names`, with
/// one thing more taken in ([`to_names`]): at `place`, the leaf `new`
/// put where `old` was, or where nothing was.
fn to_named<C: Ctx>(
	n: &mut Named<C>,
	names: &[Part<C::V>],
	place: Part<C::V>,
	old: Option<&[C::V]>,
	new: &[C::V],
) -> Vec<C::V> {
	let from = n.domain(Domain::Named);
	let block = [names[0].clone(), names[1].clone(), place, Vec::new()];
	let half = n.hash("names half", 64, FIRST, from, block);
	let [old_low, old_high] = old.map_or([Vec::new(), Vec::new()], halves);
	let [low, high] = halves(new);
	n.hash(
		"names",
		64,
		LAST,
		halves(&half),
		[old_low, old_high, low, high],
	)
}

/// The hash of the record of a name whose hash is `name`, with the
/// owner `owner`, the value `value` and the bytes `memo`: asked for
/// under `names`.
fn record<C: Ctx>(
	n: &mut Named<C>,
	names: [&'static str; 2],
	name: &[C::V],
	[owner, value, memo]: [&[C::V]; 3],
) -> Vec<C::V> {
	let from = n.domain(Domain::Record);
	let ([name_low, name_high], [low, high]) = (halves(name), halves(owner));
	let half = n.hash(names[0], 64, FIRST, from, [name_low, name_high, low, high]);
	let ([low, high], [memo_low, memo_high]) = (halves(value), halves(memo));
	let block = [low, high, memo_low, memo_high];
	n.hash(names[1], 64, LAST, halves(&half), block)
}

/// That the thirty-two bytes `name` are a name's: each a small
/// letter, a digit or `_`, or nothing; nothing after the first that
/// is nothing; and the first not nothing. Which of the four each byte
/// is, is a mask that the prover gives, a byte of ones for each byte
/// of the name's.
fn is_name<C: Ctx>(n: &mut Named<C>, name: &[C::V]) {
	let kinds = [
		n.free("letters", 8),
		n.free("digits", 8),
		n.free("lines", 8),
		n.free("ends", 8),
	];
	let ones = n.c.constant(!0);
	let bytes = |n: &mut Named<C>, byte: u32| n.c.constant(byte * 0x0101_0101);
	for (at, word) in name.iter().enumerate() {
		let [letter, digit, line, end] = [0, 1, 2, 3].map(|kind| kinds[kind][at].clone());
		// Each mask is of whole bytes, no two have a byte in common,
		// and every byte is of one, in a row that is in use.
		let within = bytes(n, 0x7f);
		let mut any = n.c.constant(0);
		for (kind, mask) in [&letter, &digit, &line, &end].into_iter().enumerate() {
			let turned = n.c.rotr(mask, 1);
			let uneven = n.c.xor(mask, &turned);
			n.c.disjoint(&uneven, &within);
			for other in &kinds[..kind] {
				n.c.disjoint(mask, &other[at]);
			}
			any = n.c.xor(&any, mask);
		}
		let differs = n.c.xor(&any, &n.on);
		n.c.zero(&differs);
		// Nothing, where it is said to be: and `_`.
		n.c.disjoint(word, &end);
		let is = bytes(n, u32::from(b'_'));
		let differs = n.c.xor(word, &is);
		n.c.disjoint(&differs, &line);
		// A digit: its upper half is a three, and its lower is no
		// more than nine, so that six more is carried no further.
		let (is, upper) = (bytes(n, 0x30), bytes(n, 0xf0));
		let differs = n.c.xor(word, &is);
		let differs = n.c.and(&differs, &upper);
		n.c.disjoint(&differs, &digit);
		let (lower, six, over) = (bytes(n, 0x0f), bytes(n, 6), bytes(n, 0x10));
		let low = n.c.and(word, &lower);
		let more = n.c.add(&low, &six);
		let more = n.c.and(&more, &over);
		n.c.disjoint(&more, &digit);
		// A letter: its upper three bits are those of `a`, and its
		// lower five are from one to twenty-six: five more is carried
		// no further, and thirty-one more is.
		let (is, upper) = (bytes(n, 0x60), bytes(n, 0xe0));
		let differs = n.c.xor(word, &is);
		let differs = n.c.and(&differs, &upper);
		n.c.disjoint(&differs, &letter);
		let (lower, five, all, over) =
			(bytes(n, 0x1f), bytes(n, 5), bytes(n, 0x1f), bytes(n, 0x20));
		let low = n.c.and(word, &lower);
		let more = n.c.add(&low, &five);
		let more = n.c.and(&more, &over);
		n.c.disjoint(&more, &letter);
		let most = n.c.add(&low, &all);
		let short = n.c.xor(&most, &over);
		let short = n.c.and(&short, &over);
		n.c.disjoint(&short, &letter);
		// Nothing after what is nothing: within the word, and from
		// the last byte of the word before.
		let after = n.c.rotr(&end, 8);
		let more = n.c.xor(&after, &ones);
		let more = n.c.and(&end, &more);
		let three = n.c.constant(0x00ff_ffff);
		n.c.disjoint(&more, &three);
		if at > 0 {
			let before = n.c.rotr(&kinds[3][at - 1], 24);
			let more = n.c.xor(&end, &ones);
			let more = n.c.and(&before, &more);
			let first = n.c.constant(0xff);
			n.c.disjoint(&more, &first);
		}
	}
	// And the first is not nothing.
	let first = n.c.constant(0xff);
	n.c.disjoint(&kinds[3][0], &first);
}

/// That the hashes `a` and `b` are not one: the prover says which
/// word they differ in, by a mask for each, and gives what that
/// word's difference is short of a whole word: the two are carried
/// out of the top, as nothing and anything are not.
fn differ<C: Ctx>(n: &mut Named<C>, a: &[C::V], b: &[C::V]) {
	let picks = n.free("differs at", a.len());
	let (mut any, mut word) = (n.c.constant(0), n.c.constant(0));
	for (at, pick) in picks.iter().enumerate() {
		let turned = n.c.rotr(pick, 1);
		let uneven = n.c.xor(pick, &turned);
		n.c.zero(&uneven);
		for other in &picks[..at] {
			n.c.disjoint(pick, other);
		}
		any = n.c.xor(&any, pick);
		let differs = n.c.xor(&a[at], &b[at]);
		let picked = n.c.and(pick, &differs);
		word = n.c.xor(&word, &picked);
	}
	let none = n.c.xor(&any, &n.on);
	n.c.zero(&none);
	let short = n.free("differs by", 1).swap_remove(0);
	let (sum, carries) = n.c.carried(&word, &short);
	n.c.zero(&sum);
	let top = n.c.constant(1 << 31);
	let carried = n.c.and(&carries, &top);
	let to_be = n.gated(1 << 31);
	n.same(&carried, &to_be);
}

/// A commit ([`Registers::commit`]). No input or output is still to
/// come, and an operation is: which is then one fewer. A block has no
/// more than it may. The commitment is made an output of no amount,
/// with the block's height, at the next position, which is then one
/// more: its item is taken into the transaction's parts, under the
/// kind of the operation, and into the hash of all that the block
/// makes, and its leaf into the hash of all that is done to the tree.
fn commit<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let commit = n.free("commit", 8);
	let lain = Lain::free(n);
	let misc_before = &taken.parts[at::MISC];
	n.same(&lain.height, &misc_before[1]);
	for word in &lain.amount {
		n.c.zero(word);
	}
	// The item is of the leaf's block, less the height.
	let mut block = lain.leaf(&commit);
	block[3].pop();
	let from = n.domain(Domain::Item);
	let item = n.hash("item", 64, WHOLE, from, block);
	let from = n.domain(Domain::Output);
	let leaf = n.hash("leaf", 64, WHOLE, from, lain.leaf(&commit));
	let body = operation(
		n,
		&taken.parts[at::BODY..at::BODY + 2],
		COMMIT,
		None,
		halves(&item),
	);
	let makes = &taken.parts[at::MAKES..at::MAKES + 2];
	let from = n.domain(Domain::Makes);
	let [low, high] = halves(&item);
	let block = [makes[0].clone(), makes[1].clone(), low, high];
	let makes = n.hash("makes", 64, WHOLE, from, block);
	let position = n.free("position", 2);
	n.all_same(&position, &misc_before[2..]);
	let tree = to_tree(
		n,
		&taken.parts[at::TREE..at::TREE + 2],
		PUT,
		&position,
		&leaf,
	);
	// There is a position for it, and the next is one more.
	let beyond = n.c.constant(!0x1ff);
	n.c.disjoint(&position[1], &beyond);
	let misc = n.free("misc", 4);
	n.all_same(&misc[..2], &misc_before[..2]);
	let one = [n.c.constant(1)];
	let next = n.sum(&position, &one);
	n.all_same(&misc[2..], &next);
	let counts = operated(n, &taken);
	let block = counted(n, &taken, 0, COMMITS);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	(parts[at::COUNTS], parts[at::MISC], parts[at::BLOCK]) = (counts, misc, block);
	[parts[at::MAKES], parts[at::MAKES + 1]] = halves(&makes);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	n.left(LOGIC, &taken, parts);
}

/// A reveal ([`Registers::reveal`]). No input or output is still to
/// come, and an operation is: which is then one fewer. A block has no
/// more than it may. The name is a name; its record is hashed, and its
/// commitment made, from the salt and the record's hash. The
/// output of that commitment, of no amount, was made in an earlier
/// block and no more blocks ago than it may be: its position is taken
/// into the hash of all that the block spends, and its leaf into the
/// hash of all that is done to the tree of outputs. The record's hash
/// is taken into the transaction's parts, into the hash of all that
/// the block makes, and into the hash of all that is done to the tree
/// of names: where it is put at the name's place, which had nothing.
fn reveal<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let chars = n.free("name", 8);
	is_name(n, &chars);
	let [low, high] = halves(&chars);
	let from = n.domain(Domain::Name);
	let name = n.hash(
		"name hash",
		32,
		WHOLE,
		from,
		[low, high, Vec::new(), Vec::new()],
	);
	let (owner, value) = (n.free("owner", 8), n.free("value", 8));
	let bytes = n.free("bytes", 8);
	let hash = record(
		n,
		["record half", "record"],
		&name,
		[&owner, &value, &bytes],
	);
	// The commitment: of the salt and the record's hash, and so of all
	// that the record says.
	let salt = n.free("salt", 8);
	let from = n.domain(Domain::NameCommit);
	let ([low, high], [record_low, record_high]) = (halves(&salt), halves(&hash));
	let commit = n.hash(
		"commit",
		64,
		WHOLE,
		from,
		[low, high, record_low, record_high],
	);
	// Its output: of no amount, made so many blocks before this one
	// at the least, and no more than so many.
	let lain = Lain::free(n);
	for word in &lain.amount {
		n.c.zero(word);
	}
	let gap = n.free("gap", 1).swap_remove(0);
	let after = n.c.add(&lain.height, &gap);
	let from = n.c.constant(REVEAL_FROM);
	let after = n.c.add(&after, &from);
	n.same(&taken.parts[at::MISC][1], &after);
	let back = n.free("back", 1).swap_remove(0);
	let all = n.c.add(&gap, &back);
	let most = n.c.constant(REVEAL_UNTIL - REVEAL_FROM);
	n.same(&all, &most);
	n.small(&lain.height);
	n.small(&gap);
	n.small(&back);
	let from = n.domain(Domain::Output);
	let leaf = n.hash("leaf", 64, WHOLE, from, lain.leaf(&commit));
	let position = n.free("position", 2);
	let spends = spent(n, &taken.parts[at::SPENDS..at::SPENDS + 2], &position);
	let tree = to_tree(
		n,
		&taken.parts[at::TREE..at::TREE + 2],
		TAKEN,
		&position,
		&leaf,
	);
	// The record: into the transaction's parts, into what the block
	// makes, and asked of the tree of names.
	let body = operation(
		n,
		&taken.parts[at::BODY..at::BODY + 2],
		REVEAL,
		None,
		halves(&hash),
	);
	let makes = &taken.parts[at::MAKES..at::MAKES + 2];
	let from = n.domain(Domain::Makes);
	let [low, high] = halves(&hash);
	let block = [makes[0].clone(), makes[1].clone(), low, high];
	let makes = n.hash("makes", 64, WHOLE, from, block);
	let place = name[..4].to_vec();
	let names = to_named(
		n,
		&taken.parts[at::NAMES..at::NAMES + 2],
		place,
		None,
		&hash,
	);
	let counts = operated(n, &taken);
	let block = counted(n, &taken, 1, REVEALS);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	(parts[at::COUNTS], parts[at::BLOCK]) = (counts, block);
	[parts[at::SPENDS], parts[at::SPENDS + 1]] = halves(&spends);
	[parts[at::MAKES], parts[at::MAKES + 1]] = halves(&makes);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	[parts[at::NAMES], parts[at::NAMES + 1]] = halves(&names);
	n.left(LOGIC, &taken, parts);
}

/// An update ([`Registers::update`]). No input or output is still to
/// come, and an operation is: which is then one fewer. The name's
/// record as it was and as it is to be are each hashed, from the
/// name's hash; they have not one owner; and the key of the owner
/// that was signed what the record is to become: the entry that says
/// so is in the set of what is known to be signed. The record's hash
/// is taken into the transaction's parts, into the hash of all that
/// the block makes, and into the hash of all that is done to the tree
/// of names: where it is put at the name's place, which had the other.
fn update<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let name = n.free("named", 8);
	let old = [
		n.free("owner was", 8),
		n.free("value was", 8),
		n.free("bytes were", 8),
	];
	let was = record(n, ["was half", "was"], &name, [&old[0], &old[1], &old[2]]);
	let (owner, value) = (n.free("owner", 8), n.free("value", 8));
	let bytes = n.free("bytes", 8);
	let hash = record(
		n,
		["record half", "record"],
		&name,
		[&owner, &value, &bytes],
	);
	differ(n, &old[0], &owner);
	// What the owner's key signed, and the entry that says so: with
	// the way up from it to the root of what is known to be signed.
	let from = n.domain(Domain::NameUpdate);
	let ([was_low, was_high], [low, high]) = (halves(&was), halves(&hash));
	let signing = n.hash("signing", 64, WHOLE, from, [was_low, was_high, low, high]);
	let from = n.domain(Domain::Entry);
	let ([key_low, key_high], [low, high]) = (halves(&old[0]), halves(&signing));
	let half = n.hash("half", 64, FIRST, from, [key_low, key_high, low, high]);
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
	let body = operation(
		n,
		&taken.parts[at::BODY..at::BODY + 2],
		UPDATE,
		None,
		halves(&hash),
	);
	let makes = &taken.parts[at::MAKES..at::MAKES + 2];
	let from = n.domain(Domain::Makes);
	let [low, high] = halves(&hash);
	let block = [makes[0].clone(), makes[1].clone(), low, high];
	let makes = n.hash("makes", 64, WHOLE, from, block);
	let at_name = name[..4].to_vec();
	let names = to_named(
		n,
		&taken.parts[at::NAMES..at::NAMES + 2],
		at_name,
		Some(&was),
		&hash,
	);
	let counts = operated(n, &taken);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	parts[at::COUNTS] = counts;
	[parts[at::MAKES], parts[at::MAKES + 1]] = halves(&makes);
	[parts[at::NAMES], parts[at::NAMES + 1]] = halves(&names);
	n.left(LOGIC, &taken, parts);
}

/// A sweep ([`Registers::sweep`]). No input or output is still to
/// come, and an operation is: which is then one fewer. The output is
/// of no amount, which is a commitment's, and was made more blocks
/// ago than a commitment may be revealed after. Its position is taken
/// into the transaction's parts, under the kind of the operation, and
/// into the hash of all that the block spends; and its leaf into the
/// hash of all that is done to the tree of outputs.
fn sweep<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let commitment = n.free("commitment", 8);
	let lain = Lain::free(n);
	for word in &lain.amount {
		n.c.zero(word);
	}
	// Made, some number, and one more than the blocks that a
	// commitment may be revealed in, are the block's height.
	let gap = n.free("gap", 1).swap_remove(0);
	let after = n.c.add(&lain.height, &gap);
	let until = n.c.constant(REVEAL_UNTIL + 1);
	let after = n.c.add(&after, &until);
	n.same(&taken.parts[at::MISC][1], &after);
	n.small(&lain.height);
	n.small(&gap);
	let from = n.domain(Domain::Output);
	let leaf = n.hash("leaf", 64, WHOLE, from, lain.leaf(&commitment));
	let position = n.free("position", 2);
	let body = operation(
		n,
		&taken.parts[at::BODY..at::BODY + 2],
		SWEEP,
		Some(&position),
		[Vec::new(), Vec::new()],
	);
	let spends = spent(n, &taken.parts[at::SPENDS..at::SPENDS + 2], &position);
	let tree = to_tree(
		n,
		&taken.parts[at::TREE..at::TREE + 2],
		TAKEN,
		&position,
		&leaf,
	);
	let counts = operated(n, &taken);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	parts[at::COUNTS] = counts;
	[parts[at::SPENDS], parts[at::SPENDS + 1]] = halves(&spends);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	n.left(LOGIC, &taken, parts);
}

/// A thing done to the tree of names ([`names::Kept::step`]): at a
/// place, a leaf put where another was, or where nothing was. The
/// change of the tree's root is the changes' table's to see to, which
/// the row asks for; and what was done is taken into the hash of all
/// that is, as the logic takes in what it asks.
fn named<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(NAMES, names::WORDS);
	let (root, done) = (&taken.parts[..2], &taken.parts[2..4]);
	let (old, new) = (n.free("old", 8), n.free("new", 8));
	let place = n.free("place", 4);
	let done = to_named(n, done, place.clone(), Some(&old), &new);
	// The change, and the root that it leaves.
	let head = vec![
		n.gated(CHANGE),
		n.gated(name::HEIGHT as u32),
		n.gated(Domain::Names as u32),
	];
	let after = n.free("root", 8);
	let mut list = vec![head];
	list.extend(halves(&old));
	list.extend(halves(&new));
	list.push(place);
	list.extend([root[0].clone(), root[1].clone()]);
	list.extend(halves(&after));
	n.lists.sends.push(list);
	let parts: Vec<Part<C::V>> = halves(&after).into_iter().chain(halves(&done)).collect();
	n.left(NAMES, &taken, parts);
}

/// The names of what each block of a thread's first registers is
/// hashed to, and of its last: the last of each is the hash.
const BEGIN: [&str; 6] = [
	"begin 0", "begin 1", "begin 2", "begin 3", "begin 4", "begin 5",
];
const END: [&str; 6] = ["end 0", "end 1", "end 2", "end 3", "end 4", "end 5"];

/// The hash of the registers `words`, the number with them, as a
/// thread's end is stated ([`Registers::hash`]): a compression for
/// each sixteen words, which are asked for under `names`.
fn stated<C: Ctx>(n: &mut Named<C>, names: &[&'static str; 6], words: &[C::V]) -> Vec<C::V> {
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

/// The names of what each block of how far a block had come is hashed
/// to, where a part of it begins: and of how far it has come, where
/// the part ends. The last of each is the hash.
const FROM: [&str; 8] = [
	"from 0", "from 1", "from 2", "from 3", "from 4", "from 5", "from 6", "from 7",
];
const TO: [&str; 8] = [
	"to 0", "to 1", "to 2", "to 3", "to 4", "to 5", "to 6", "to 7",
];

/// The hash in `domain` of `parts`, each of which is hashed as sixteen
/// bytes: a compression for each four of them, which are asked for
/// under `names`.
fn hashed<C: Ctx>(
	n: &mut Named<C>,
	domain: Domain,
	names: &[&'static str],
	parts: &[Part<C::V>],
) -> Vec<C::V> {
	let blocks: Vec<&[Part<C::V>]> = parts.chunks(4).collect();
	let mut from = n.domain(domain);
	let mut given = Vec::new();
	for (at, block) in blocks.iter().enumerate() {
		let mut flags = KEYED_HASH;
		if at == 0 {
			flags |= CHUNK_START;
		}
		if at + 1 == blocks.len() {
			flags |= CHUNK_END | ROOT;
		}
		let mut parts = block.iter().cloned();
		let parts = std::array::from_fn(|_| parts.next().unwrap_or_default());
		given = n.hash(names[at], 16 * block.len() as u32, flags, from, parts);
		from = halves(&given);
	}
	given
}

/// The hash of how far a block has come ([`Within`]): when the logic's
/// registers are `registers`, what is kept of the tree of outputs is
/// `kept[0]` and of the tree of names `kept[1]`, and the id of the
/// header before the block's is `tip`. The set of what is signed,
/// which the registers have last, is not hashed.
fn so_far<C: Ctx>(
	n: &mut Named<C>,
	names: &[&'static str; 8],
	registers: &Held<C::V>,
	kept: [&Held<C::V>; 2],
	tip: &[C::V],
) -> Vec<C::V> {
	let mut parts = vec![vec![registers.number.clone()]];
	parts.extend(registers.parts[..at::SIGNED].iter().cloned());
	for kept in kept {
		parts.push(vec![kept.number.clone()]);
		parts.extend(kept.parts.iter().cloned());
	}
	parts.extend(halves(tip));
	hashed(n, Domain::Within, names, &parts)
}

/// The set of what is signed, whose root is `signed`: the signatures'
/// table is asked for it, if there is any signature, and with none it
/// is the set that has nothing in it. Which of the two is a mark that
/// the prover gives.
fn set<C: Ctx>(n: &mut Named<C>, signed: &[C::V]) {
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
}

/// Whether the row ends its block: a mark that the prover gives, all
/// ones or nothing, and nothing in a row that is not in use. One that
/// does not is followed by a part of the same block.
fn closes<C: Ctx>(n: &mut Named<C>) -> C::V {
	let closes = n.free("closes", 1).swap_remove(0);
	let turned = n.c.rotr(&closes, 1);
	let uneven = n.c.xor(&closes, &turned);
	n.c.zero(&uneven);
	let ones = n.c.constant(!0);
	let off = n.c.xor(&n.on, &ones);
	n.c.disjoint(&closes, &off);
	closes
}

/// What a block is held to where it ends, in a row for which `closes`
/// is set: the logic's last registers, `last`, have no transaction in
/// hand, and as much made as was spent and given; and the tree of
/// outputs, of which `kept[0]` is kept, had done to it what the logic
/// asked, as had the tree of names, of which `kept[1]` is.
fn closed<C: Ctx>(n: &mut Named<C>, closes: &C::V, last: &Held<C::V>, kept: [&Held<C::V>; 2]) {
	let same = |n: &mut Named<C>, a: &[C::V], b: &[C::V]| {
		for (a, b) in a.iter().zip(b) {
			let differs = n.c.xor(a, b);
			n.c.disjoint(&differs, closes);
		}
	};
	for word in &last.parts[at::COUNTS] {
		n.c.disjoint(word, closes);
	}
	for half in 0..2 {
		same(n, &last.parts[at::BODY + half], &last.parts[at::ID + half]);
		same(n, &kept[0].parts[2 + half], &last.parts[at::TREE + half]);
		same(n, &kept[1].parts[2 + half], &last.parts[at::NAMES + half]);
	}
	same(n, &last.parts[at::MADE], &last.parts[at::SPENT]);
}

/// What a row states that it ends with: how far the chain has come
/// with the block, whose hash is `reach`, if the row ends its block;
/// and how far the block has come, whose hash is `within`, if it does
/// not.
fn said<C: Ctx>(n: &mut Named<C>, closes: &C::V, reach: &[C::V], within: &[C::V]) -> Vec<C::V> {
	let more = n.c.xor(&n.on, closes);
	let said = n.free("said", 8);
	for (at, said) in said.iter().enumerate() {
		let (ends, goes) = (n.c.and(closes, &reach[at]), n.c.and(&more, &within[at]));
		let either = n.c.xor(&ends, &goes);
		n.same(said, &either);
	}
	said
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
///
/// A block that is more than one proof holds is proven in parts, and
/// this is then the root of the first: by a mark that the prover
/// gives, the row does not end its block. The logic's last registers
/// are then whatever the items of this part left, with nothing held
/// of them; and the second hash is of how far the block has come
/// ([`Within`]), which the next part begins from ([`part`]).
fn root<C: Ctx>(n: &mut Named<C>, work: &Params) {
	let four = |words: &[C::V]| -> [Part<C::V>; 4] {
		std::array::from_fn(|at| words[4 * at..][..4].to_vec())
	};
	let nothing = Vec::new;
	// How far the chain had come: its height, its next position, the
	// root of its outputs, the header that it held, and the root of
	// its names.
	let came = n.free("came", 3);
	let (outputs, tip) = (n.free("outputs", 8), n.free("tip", 8));
	let names = n.free("names", 8);
	n.small(&came[0]);
	let from = n.domain(Domain::Reach);
	let block = [
		came.clone(),
		outputs[..4].to_vec(),
		outputs[4..].to_vec(),
		tip[..4].to_vec(),
	];
	let half = n.hash("begin half", 64, FIRST, from, block);
	let [low, high] = halves(&names);
	let begin = n.hash(
		"begin",
		48,
		LAST,
		halves(&half),
		[tip[4..].to_vec(), low, high, nothing()],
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
	list.extend((at::MADE..at::SIGNED).map(|_| nothing()));
	list.extend(halves(&signed));
	n.lists.sends.push(list);
	// And its last: with no transaction in hand, and as much made as
	// was spent and given, where the block ends here.
	let last = received(n, "last", LOGIC, WORDS);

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
	// The tree of names: from the root that the chain had, in the
	// same way. In a proof with no table that does anything to that
	// tree, what the row receives is what it sent.
	let kind = n.gated(NAMES);
	let [low, high] = halves(&names);
	let sent = vec![vec![kind], low, high, nothing(), nothing()];
	n.lists.sends.push(sent);
	let named = received(n, "named", NAMES, names::WORDS);
	let closes = closes(n);
	closed(n, &closes, &last, [&kept, &named]);

	// The set of what is signed.
	set(n, &signed);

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
		48,
		LAST,
		halves(&half),
		[
			id[4..].to_vec(),
			named.parts[0].clone(),
			named.parts[1].clone(),
			nothing(),
		],
	);
	// Or how far the block has come, if it does not end here.
	let within = so_far(n, &TO, &last, [&kept, &named], &id);
	let said = said(n, &closes, &end, &within);
	let head = vec![n.gated(STATED), n.gated(REACH)];
	let hashes = halves(&begin).into_iter().chain(halves(&said));
	n.lists
		.receives
		.push(std::iter::once(head).chain(hashes).collect());
}

/// What holds a part of a block's proof that is not the first to how
/// far the block has come ([`Within`]), before the part and after:
/// one row. The table states two hashes, as its public values, and is
/// asked for them by itself.
///
/// The first is of how far the block had come, which the prover
/// gives: the logic's registers, what is kept of the tree of outputs,
/// and the id of the header before the block's. The row sends those
/// registers as the first of the logic's thread, with the set of what
/// is signed in this part, which is the set that the signatures'
/// table says, or the set with nothing in it; and what is kept as the
/// first of the tree's thread. It receives the last of each.
///
/// If the block ends here, by a mark that the prover gives, it ends
/// as a block does ([`closed`]), and the second hash is of how far
/// the chain has come with it: the block's height and the position
/// that the logic left, the root that the tree was left with, and
/// that header's id. If it does not, the second hash is of how far
/// the block has come, with the registers and what is kept as they
/// were left.
///
/// Nothing of the header before is looked at here, nor what a block
/// is given: the first part of the block saw to those ([`root`]), and
/// this one is of the same block if it begins from what that one, or
/// a part after it, ends with.
fn part<C: Ctx>(n: &mut Named<C>) {
	let nothing = Vec::new;
	// The logic's thread: from the registers that the block had come
	// to, with this part's set, to those that its items leave.
	let kind = n.gated(LOGIC);
	let words = n.free("first", WORDS - 8);
	let first = Held {
		number: words[0].clone(),
		parts: words[1..].chunks(4).map(|four| four.to_vec()).collect(),
	};
	let signed = n.free("signed", 8);
	let mut list = vec![vec![kind, first.number.clone()]];
	list.extend(first.parts.iter().cloned());
	list.extend(halves(&signed));
	n.lists.sends.push(list);
	let last = received(n, "last", LOGIC, WORDS);
	// The tree's: from what was kept of it, to what is.
	let kind = n.gated(OUTPUTS);
	let words = n.free("kept first", outputs::WORDS);
	let began = Held {
		number: words[0].clone(),
		parts: words[1..].chunks(4).map(|four| four.to_vec()).collect(),
	};
	let mut list = vec![vec![kind, began.number.clone()]];
	list.extend(began.parts.iter().cloned());
	n.lists.sends.push(list);
	let kept = received(n, "kept", OUTPUTS, outputs::WORDS);
	// And the tree of names', the same way: what the row receives is
	// what it sent, in a part with no table that does anything to
	// that tree.
	let kind = n.gated(NAMES);
	let words = n.free("named first", names::WORDS);
	let naming = Held {
		number: words[0].clone(),
		parts: words[1..].chunks(4).map(|four| four.to_vec()).collect(),
	};
	let mut list = vec![vec![kind, naming.number.clone()]];
	list.extend(naming.parts.iter().cloned());
	n.lists.sends.push(list);
	let named = received(n, "named", NAMES, names::WORDS);
	set(n, &signed);
	// How far the block had come.
	let tip = n.free("tip", 8);
	let begin = so_far(n, &FROM, &first, [&began, &naming], &tip);
	// Where it ends, if it ends here: and how far the chain has then
	// come.
	let closes = closes(n);
	closed(n, &closes, &last, [&kept, &named]);
	let from = n.domain(Domain::Reach);
	let block = [
		last.parts[at::MISC][1..].to_vec(),
		kept.parts[0].clone(),
		kept.parts[1].clone(),
		tip[..4].to_vec(),
	];
	let half = n.hash("end half", 64, FIRST, from, block);
	let end = n.hash(
		"end",
		48,
		LAST,
		halves(&half),
		[
			tip[4..].to_vec(),
			named.parts[0].clone(),
			named.parts[1].clone(),
			nothing(),
		],
	);
	// Or how far the block has come.
	let within = so_far(n, &TO, &last, [&kept, &named], &tip);
	let said = said(n, &closes, &end, &within);
	let head = vec![n.gated(STATED), n.gated(REACH)];
	let hashes = halves(&begin).into_iter().chain(halves(&said));
	n.lists
		.receives
		.push(std::iter::once(head).chain(hashes).collect());
}

/// An input under a policy ([`Registers::spend`]). Every input by a
/// key has come, and one under a policy is still to come: which is
/// then one fewer, as the inputs are. The output that it spends was
/// made before this block, and is paid to the root of a policy: its
/// commitment is taken into the transaction's parts, with its
/// position, its amount is added to what is spent, its position is
/// taken into the hash of all that the block spends, and its leaf
/// into the hash of all that is done to the tree, as an input's are.
///
/// The root is where the way up from a leaf of the policy comes to,
/// which is asked for. That leaf is what its conditions come to: the
/// row begins their thread, with what they are held to (the
/// transaction's id, the hash of its covered outputs and how many
/// there are, the set of what is signed, the block's height, the
/// height that the output was made at, and the state that the spend
/// says), and ends it, with the leaf that the conditions made of
/// themselves ([`condition`]). There is one condition at the least and
/// four at the most, and no more keys sign for all of them than may.
fn spend<C: Ctx>(n: &mut Named<C>) {
	let taken = n.taken(LOGIC, WORDS);
	let root = n.free("policy", 8);
	let lain = Lain::free(n);
	let misc = &taken.parts[at::MISC];
	// Made before this block.
	let gap = n.free("gap", 1).swap_remove(0);
	let after = n.c.add(&lain.height, &gap);
	let after = n.next(&after);
	n.same(&misc[1], &after);
	n.small(&lain.height);
	n.small(&gap);
	// The commitment and the leaf of what is spent.
	let [root_low, root_high] = halves(&root);
	let from = n.domain(Domain::Commitment);
	let block = [
		root_low.clone(),
		root_high.clone(),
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
	let body = &taken.parts[at::BODY..at::BODY + 2];
	let [low, high] = halves(&commitment);
	let block = [body[0].clone(), body[1].clone(), low, high];
	let body = n.hash("body", 64, WHOLE, [numbered, Vec::new()], block);
	let spends = spent(n, &taken.parts[at::SPENDS..at::SPENDS + 2], &position);
	let tree = to_tree(
		n,
		&taken.parts[at::TREE..at::TREE + 2],
		TAKEN,
		&position,
		&leaf,
	);

	// What the conditions are held to: said at the first of their
	// thread, and again at the last, with what they came to.
	let id = &taken.parts[at::ID..at::ID + 2];
	let cover = &taken.parts[at::COVER..at::COVER + 2];
	let signed = &taken.parts[at::SIGNED..at::SIGNED + 2];
	let kind = n.gated(POLICY);
	let held = n.free("held to", 4);
	n.small(&held[0]);
	n.same(&held[1], &misc[1]);
	n.same(&held[2], &lain.height);
	n.same(&held[3], &misc[0]);
	let held_to = |head: Part<C::V>| -> Vec<Part<C::V>> {
		let parts = [id, cover, signed].into_iter().flatten().cloned();
		std::iter::once(head)
			.chain(parts)
			.chain([held.clone()])
			.collect()
	};
	let mut first = held_to(vec![kind]);
	first.extend([Vec::new(), Vec::new(), Vec::new()]);
	n.lists.sends.push(first);
	let kind = n.gated(POLICY);
	let count = n.free("conditions", 1).swap_remove(0);
	let shown = n.free("shown", 8);
	let signers = n.free("signers", 1).swap_remove(0);
	let mut last = held_to(vec![kind, count.clone()]);
	last.extend(halves(&shown));
	last.push(vec![signers.clone()]);
	n.lists.receives.push(last);
	// One condition at the least, and four at the most: one fewer
	// has no bit above the second.
	let fewer = n.free("fewer", 1).swap_remove(0);
	let all = n.next(&fewer);
	n.same(&count, &all);
	let above = n.c.constant(!3);
	n.c.disjoint(&fewer, &above);
	// And no more keys signing than may: what they are short of
	// that, and they, are that.
	let room = n.free("room", 1).swap_remove(0);
	let all = n.c.add(&signers, &room);
	let most = n.c.constant(SIGNERS);
	n.same(&all, &most);
	n.small(&signers);
	n.small(&room);
	// The way up from the leaf to the policy's root.
	let head = vec![
		n.gated(CLIMB),
		n.gated(DEPTH as u32),
		n.gated(Domain::Policy as u32),
	];
	let index = n.free("index", 1);
	let [low, high] = halves(&shown);
	n.lists
		.sends
		.push(vec![head, low, high, index, root_low, root_high]);

	// Every input by a key has come: as many inputs are to come as
	// are under policies. One fewer of each: so there was one.
	let before = &taken.parts[at::COUNTS];
	n.same(&before[0], &before[1]);
	let counts = n.free("counts", 4);
	let was = n.next(&counts[1]);
	n.same(&before[1], &was);
	n.small(&counts[1]);
	n.same(&counts[0], &counts[1]);
	n.all_same(&counts[2..], &before[2..]);
	// And its amount spent.
	let sum = n.free("spent", 4);
	let spent = n.sum(&taken.parts[at::SPENT], &lain.amount);
	n.all_same(&sum, &spent);

	let mut parts = taken.parts.clone();
	[parts[at::BODY], parts[at::BODY + 1]] = halves(&body);
	(parts[at::COUNTS], parts[at::SPENT]) = (counts, sum);
	[parts[at::SPENDS], parts[at::SPENDS + 1]] = halves(&spends);
	[parts[at::TREE], parts[at::TREE + 1]] = halves(&tree);
	n.left(LOGIC, &taken, parts);
}

/// Where the things of a condition's thread are among the words that
/// a row receives of it, after the kind: how many conditions have
/// come; the transaction's id, the hash of its covered outputs, and
/// the set of what is signed; the state that the spend says, the
/// block's height, the height that the output was made at, and how
/// many outputs are covered; the leaf that the conditions have come
/// to; and how many keys sign for them.
mod held {
	pub const COUNT: usize = 0;
	pub const ID: usize = 1;
	pub const COVER: usize = 9;
	pub const SIGNED: usize = 17;
	pub const STATE: usize = 25;
	pub const HEIGHT: usize = 26;
	pub const MADE: usize = 27;
	pub const COVERED: usize = 28;
	pub const LEAF: usize = 29;
	pub const SIGNERS: usize = 37;
	pub const WORDS: usize = 38;
}

/// A condition of the leaf that an input under a policy shows
/// ([`crate::policy::Condition`]): one row, of whichever kind, which
/// the prover says by a mark for each. The condition is hashed as its
/// kind, its two numbers and its hash, and is taken into the leaf
/// that the thread has come to: so the conditions that hold are those
/// of the leaf, and no others. What its kind asks is held to what the
/// thread says of the spend:
///
/// - a height: the block's is no less;
/// - an age: the block's height is no less than that many more than
///   the height that the output was made at;
/// - a state: the spend's is above it;
/// - a lock: its hash is the hash of what the prover shows;
/// - outputs: its hash is the hash of the covered outputs, of which
///   there are some;
/// - keys that sign, and a channel's: the row begins a thread of the
///   keys ([`key`]), with what they are to have signed and how many
///   of how many are to, and ends it with the hash that the keys came
///   to, which is the condition's. They sign the transaction's id:
///   or, a channel's, the hash of the channel, the covered outputs
///   and the state, each with the one-time key of the state's number.
///
/// What a kind has no use for is nothing: its numbers, its hash, and
/// what the prover gives for another kind's rule.
fn condition<C: Ctx>(n: &mut Named<C>) {
	let kind = n.gated(POLICY);
	let job = n.free("held to", held::WORDS);
	let mut list = vec![vec![kind, job[held::COUNT].clone()]];
	list.extend(job[held::ID..held::SIGNERS].chunks(4).map(<[C::V]>::to_vec));
	list.push(vec![job[held::SIGNERS].clone()]);
	n.lists.receives.push(list);
	let (id, cover) = (&job[held::ID..][..8], &job[held::COVER..][..8]);
	let (state, height) = (&job[held::STATE], &job[held::HEIGHT]);
	let (made, covered) = (&job[held::MADE], &job[held::COVERED]);

	// Which kind it is: one mark of the seven.
	let is = n.free("is", 7);
	let mut any = n.c.constant(0);
	for (at, mark) in is.iter().enumerate() {
		let turned = n.c.rotr(mark, 1);
		let uneven = n.c.xor(mark, &turned);
		n.c.zero(&uneven);
		for other in &is[..at] {
			n.c.disjoint(mark, other);
		}
		any = n.c.xor(&any, mark);
	}
	let differs = n.c.xor(&any, &n.on);
	n.c.zero(&differs);
	let of = |kind: u32| is[kind as usize - 1].clone();
	let keyed = n.c.xor(&of(policy::SIGNED), &of(policy::REBIND));
	let unkeyed = n.c.xor(&keyed, &n.on);
	let numbered = n.c.xor(&of(policy::AFTER), &of(policy::OLDER));
	let numbered = n.c.xor(&numbered, &of(policy::STATE));
	let hashed = n.c.xor(&of(policy::LOCK), &of(policy::OUTPUTS));

	// The condition, as it is hashed: and into the leaf.
	let mut key = vec![n.gated(Domain::Condition as u32)];
	let said = n.free("said", 3);
	key.extend(said.iter().cloned());
	for (at, mark) in is.iter().enumerate() {
		let kind = n.c.constant(at as u32 + 1);
		let differs = n.c.xor(&said[0], &kind);
		n.c.disjoint(&differs, mark);
	}
	let (first, second) = (&said[1], &said[2]);
	let hash = n.free("of", 8);
	let [low, high] = halves(&hash);
	let block = [low, high, Vec::new(), Vec::new()];
	let condition = n.hash("condition", 32, WHOLE, [key, Vec::new()], block);
	let from = n.domain(Domain::PolicyLeaf);
	let leaf = &job[held::LEAF..][..8];
	let ([leaf_low, leaf_high], [low, high]) = (halves(leaf), halves(&condition));
	let leaf = n.hash("leaf", 64, WHOLE, from, [leaf_low, leaf_high, low, high]);

	// What a lock is of what is shown: and what a channel's keys
	// sign, of the channel, the covered outputs and the state.
	let opens = n.free("opens", 8);
	let from = n.domain(Domain::Lock);
	let [low, high] = halves(&opens);
	let lock = n.hash("lock", 32, WHOLE, from, [low, high, Vec::new(), Vec::new()]);
	let mut key = vec![n.gated(Domain::Rebind as u32)];
	let state_of = n.free("state of", 1);
	n.same(&state_of[0], state);
	key.extend(state_of);
	let channel = n.free("channel", 8);
	let ([low, high], [cover_low, cover_high]) = (halves(&channel), halves(cover));
	let block = [low, high, cover_low, cover_high];
	let rebind = n.hash("rebind", 64, WHOLE, [key, Vec::new()], block);

	// The numbers: each less than a height may be. One of them and a
	// gap that the prover gives are what the kind says they are to
	// be: the block's height; with the height that the output was
	// made at, the block's height; with one, the spend's state; and
	// of keys that sign, how many there are.
	n.small(first);
	n.small(second);
	let gap = n.free("gap", 1).swap_remove(0);
	n.small(&gap);
	let sum = n.c.add(first, &gap);
	let differs = n.c.xor(&sum, height);
	n.c.disjoint(&differs, &of(policy::AFTER));
	let aged = n.c.add(made, &sum);
	let differs = n.c.xor(&aged, height);
	n.c.disjoint(&differs, &of(policy::OLDER));
	let above = n.next(&sum);
	let differs = n.c.xor(&above, state);
	n.c.disjoint(&differs, &of(policy::STATE));
	let differs = n.c.xor(&sum, second);
	n.c.disjoint(&differs, &keyed);
	n.c.disjoint(&gap, &hashed);
	// What a kind has not is nothing.
	n.c.disjoint(second, &unkeyed);
	n.c.disjoint(first, &hashed);
	for word in &hash {
		n.c.disjoint(word, &numbered);
	}
	// A lock, and the outputs.
	for ((word, lock), cover) in hash.iter().zip(&lock).zip(cover) {
		let differs = n.c.xor(word, lock);
		n.c.disjoint(&differs, &of(policy::LOCK));
		let differs = n.c.xor(word, cover);
		n.c.disjoint(&differs, &of(policy::OUTPUTS));
	}
	// Outputs are covered, where a condition is of them: one fewer
	// than there are is a number.
	let of_outputs = n.c.xor(&of(policy::OUTPUTS), &of(policy::REBIND));
	let fewer = n.free("fewer", 1).swap_remove(0);
	n.small(&fewer);
	let all = n.next(&fewer);
	let differs = n.c.xor(&all, covered);
	n.c.disjoint(&differs, &of_outputs);
	let other = n.c.xor(&of_outputs, &n.on);
	n.c.disjoint(&fewer, &other);
	// Keys: one signs at the least, and there are thirty-two at the
	// most.
	let less = n.free("less", 1).swap_remove(0);
	n.small(&less);
	let by = n.next(&less);
	let differs = n.c.xor(&by, first);
	n.c.disjoint(&differs, &keyed);
	n.c.disjoint(&less, &unkeyed);
	let room = n.free("room", 1).swap_remove(0);
	n.small(&room);
	let all = n.c.add(second, &room);
	let most = n.c.constant(policy::KEYS as u32);
	let differs = n.c.xor(&all, &most);
	n.c.disjoint(&differs, &keyed);
	n.c.disjoint(&room, &unkeyed);

	// What the keys sign: the id, or what a channel's do.
	let message = n.free("message", 8);
	let plain = n.c.xor(&of(policy::REBIND), &n.on);
	for ((word, rebind), id) in message.iter().zip(&rebind).zip(id) {
		let differs = n.c.xor(word, rebind);
		n.c.disjoint(&differs, &of(policy::REBIND));
		let differs = n.c.xor(word, id);
		n.c.disjoint(&differs, &plain);
	}
	// The keys' thread: from nothing, or from the channel, with all
	// of them to come and so many to sign; to the condition's hash,
	// with none. The thread says throughout what it is to come to,
	// so that the keys of one condition are held to that condition's
	// count, and not to another's of as many keys. A condition that
	// no key signs has no key, and says at the last what it said at
	// the first: which is as if nothing was said.
	let kind = n.gated(KEYS);
	let left = n.free("keys", 1).swap_remove(0);
	let signing = n.c.and(&keyed, first);
	n.same(&left, second);
	let begun: Vec<C::V> = (channel.iter())
		.map(|word| n.c.and(&of(policy::REBIND), word))
		.collect();
	let ended: Vec<C::V> = hash.iter().map(|word| n.c.and(&keyed, word)).collect();
	let mode = n.free("mode", 2);
	n.same(&mode[0], &of(policy::REBIND));
	n.same(&mode[1], state);
	let signed = &job[held::SIGNED..][..8];
	let between: Vec<Part<C::V>> = (halves(&message).into_iter())
		.chain(halves(signed))
		.collect();
	let mut first_of = vec![vec![kind, left, signing.clone()]];
	first_of.extend(between.iter().cloned());
	first_of.extend(halves(&begun));
	first_of.extend(halves(&ended));
	first_of.push(mode.clone());
	n.lists.sends.push(first_of);
	let mut last_of = vec![vec![n.gated(KEYS)]];
	last_of.extend(between);
	last_of.extend(halves(&ended));
	last_of.extend(halves(&ended));
	last_of.push(mode);
	n.lists.receives.push(last_of);

	// One condition more, and its keys that sign with the others.
	let kind = n.gated(POLICY);
	let count = n.free("count", 1).swap_remove(0);
	let signers = n.free("signers", 1).swap_remove(0);
	let more = n.next(&job[held::COUNT]);
	n.same(&count, &more);
	let all = n.c.add(&job[held::SIGNERS], &signing);
	n.same(&signers, &all);
	n.small(&signers);
	let mut list = vec![vec![kind, count]];
	list.extend(job[held::ID..held::LEAF].chunks(4).map(<[C::V]>::to_vec));
	list.extend(halves(&leaf));
	list.push(vec![signers]);
	n.lists.sends.push(list);
}

/// A key of a condition that keys sign: one row. The hash of its
/// key is taken into the hash that the keys before it came to, and
/// one fewer is to come. What the keys are to come to in all is said
/// with them, and is the row's to pass on. If it signs, which is a mark that the prover
/// gives, one fewer is to sign: and the entry that says the key signed
/// what the thread says, with some one-time key, is in the set of
/// what is known to be signed. Of a channel's keys, that one-time key
/// is the one of the state's number.
fn key<C: Ctx>(n: &mut Named<C>) {
	let kind = n.gated(KEYS);
	let taken = n.free("taken", 36);
	let (left, signing) = (&taken[0], &taken[1]);
	let (message, signed) = (&taken[2..10], &taken[10..18]);
	let (so_far, mode) = (&taken[18..26], &taken[34..36]);
	let mut list = vec![vec![kind, left.clone(), signing.clone()]];
	list.extend(taken[2..34].chunks(4).map(<[C::V]>::to_vec));
	list.push(mode.to_vec());
	n.lists.receives.push(list);

	let key = n.free("key", 8);
	let [key_low, key_high] = halves(&key);
	let from = n.domain(Domain::Keys);
	let [low, high] = halves(so_far);
	let block = [low, high, key_low.clone(), key_high.clone()];
	let keys = n.hash("keys", 64, WHOLE, from, block);
	// The entry that says the key signed, with some one-time key.
	let from = n.domain(Domain::Entry);
	let [low, high] = halves(message);
	let half = n.hash("half", 64, FIRST, from, [key_low, key_high, low, high]);
	let index = n.free("index", 1);
	let entry = n.hash(
		"entry",
		4,
		LAST,
		halves(&half),
		[index.clone(), Vec::new(), Vec::new(), Vec::new()],
	);
	// Whether it signs: the way up from the entry is asked for if it
	// does, and nothing is if it does not.
	let signs = mark(n, "signs");
	let head: Vec<C::V> = [CLIMB, SIGNED as u32, Domain::Signed as u32]
		.iter()
		.map(|value| {
			let value = n.c.constant(*value);
			n.c.and(&signs, &value)
		})
		.collect();
	let leaf: Vec<C::V> = entry.iter().map(|word| n.c.and(&signs, word)).collect();
	let place = n.free("place", 1);
	let none = n.c.xor(&signs, &n.on);
	n.c.disjoint(&place[0], &none);
	let root: Vec<C::V> = signed.iter().map(|word| n.c.and(&signs, word)).collect();
	let ([low, high], [root_low, root_high]) = (halves(&leaf), halves(&root));
	n.lists
		.sends
		.push(vec![head, low, high, place, root_low, root_high]);
	// A channel's key signs with the one-time key of the state's
	// number.
	let bound = n.c.and(&mode[0], &signs);
	let differs = n.c.xor(&index[0], &mode[1]);
	n.c.disjoint(&differs, &bound);

	// One key fewer to come: and one fewer to sign, if it signs.
	let kind = n.gated(KEYS);
	let after = n.free("left", 2);
	let was = n.next(&after[0]);
	n.same(left, &was);
	n.small(&after[0]);
	let fewer = n.c.add(signing, &signs);
	n.same(&after[1], &fewer);
	n.small(&after[1]);
	let mut list = vec![vec![kind, after[0].clone(), after[1].clone()]];
	list.extend(taken[2..18].chunks(4).map(<[C::V]>::to_vec));
	list.extend(halves(&keys));
	list.extend(taken[26..34].chunks(4).map(<[C::V]>::to_vec));
	list.push(mode.to_vec());
	n.lists.sends.push(list);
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
		Kind::Part => part(n),
		Kind::Commit => commit(n),
		Kind::Reveal => reveal(n),
		Kind::Update => update(n),
		Kind::Sweep => sweep(n),
		Kind::Named => named(n),
		Kind::Spend => spend(n),
		Kind::Condition => condition(n),
		Kind::Key => key(n),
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
		if matches!(kind, Kind::Root(_) | Kind::Part) {
			// The root states how far the chain had come, and has:
			// and a part, how far the block had, and has.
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

/// A mark: all ones if `set`, and nothing if not.
fn mask(set: bool) -> u32 {
	if set { !0 } else { 0 }
}

/// The words of `value`, the lowest first: `count` of them.
fn wide(value: u128, count: usize) -> Vec<u32> {
	(0..count).map(|at| (value >> (32 * at)) as u32).collect()
}

/// What the thread of a leaf's conditions has come to: how many
/// conditions, the leaf that they are, and how many keys sign for
/// them.
struct Come {
	count: u32,
	leaf: Digest,
	signers: u32,
}

/// The logic of a block, as it is gathered for a proof: each item a
/// row of its kind's table, with the work that the rows ask for put
/// with the tables that do it.
pub struct Logic {
	/// The registers as the last item left them.
	pub registers: Registers,
	/// The rows of each kind: the heads, the inputs and the outputs;
	/// the commits, the reveals, the updates and the sweeps; and the
	/// inputs under policies, their conditions, and the conditions'
	/// keys.
	pub rows: [Vec<Values>; 10],
	pub climbs: Ways,
	pub asked: Compressions,
}

impl Logic {
	/// The logic of a block that begins from `registers`, with no
	/// item yet.
	pub fn begin(registers: Registers) -> Self {
		Self {
			registers,
			rows: std::array::from_fn(|_| Vec::new()),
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

	/// The head of a transaction ([`Registers::head`]), whose covered
	/// outputs have the hash `cover`.
	pub fn head(&mut self, counts: [u32; 5], id: Digest, cover: &Digest) -> Result<(), Refused> {
		let after = self.registers.head(counts, id, cover)?;
		let mut values = self.row(&after);
		let (left, misc) = Self::counts(&after);
		values.insert("counts", left);
		values.insert("misc", misc);
		values.insert("gap", vec![after.outputs - after.covered]);
		values.insert("by keys", vec![after.inputs - after.policies]);
		values.insert("cover", words(cover));
		values.insert("covers", vec![mask(after.covered != 0)]);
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
		values.insert("by keys", vec![after.inputs - after.policies]);
		values.insert("spent", wide(after.spent, 4));
		self.rows[1].push(values);
		self.registers = after;
		Ok(leaf)
	}

	/// An output that is not covered ([`Registers::output`]). The
	/// leaf that is put into the tree of outputs is given.
	pub fn output(&mut self, output: &Output) -> Result<Digest, Refused> {
		self.made(output, None)
	}

	/// An output that is covered ([`Registers::held`]): when `rest` is
	/// the hash of the covered outputs after it. The leaf that is put
	/// into the tree of outputs is given.
	pub fn held(&mut self, output: &Output, rest: &Digest) -> Result<Digest, Refused> {
		self.made(output, Some(rest))
	}

	/// An output: covered, with the hash of those after it, or not.
	fn made(&mut self, output: &Output, rest: Option<&Digest>) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = match rest {
			Some(rest) => before.held(output, rest)?,
			None => before.output(output)?,
		};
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
		// Whether it is covered: the hash is asked for either way,
		// and is of nothing after the item where it is not.
		let after_it = rest.copied().unwrap_or(EMPTY);
		let covered = self.asked.hash(Domain::Covered, &[item, after_it].concat());
		values.insert("held", vec![mask(rest.is_some())]);
		values.insert("rest", words(&after_it));
		values.insert("covered", words(&covered));
		values.insert("more", vec![mask(after.covered != 0)]);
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

	/// An input under a policy ([`Registers::spend`]), which spends an
	/// output with the bytes `memo`, made at the height `made`: with
	/// a row for each condition of the leaf that it shows, and for
	/// each key of a condition that keys sign. For each key that
	/// signs, in the conditions' order, `ways` has where the entry
	/// that says so lies in the tree of what is known to be signed,
	/// and the hashes beside its way up. The leaf that is taken out
	/// of the tree of outputs is given.
	pub fn spend(
		&mut self,
		spend: &Spend,
		memo: &[u8; MEMO],
		made: u32,
		ways: &[(u128, Vec<Digest>)],
	) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.spend(spend, memo, made)?;
		let (root, commitment) = (spend.root(), spend.commitment());
		let (amount, position) = (spend.amount, spend.position);
		let mut values = self.row(&after);
		values.insert("policy", words(&root));
		values.insert("memo", words(memo));
		values.insert("amount", wide(u128::from(amount), 2));
		values.insert("made", vec![made]);
		values.insert("gap", vec![before.height - made - 1]);
		let place_words = wide(u128::from(position), 2);
		values.insert("position", place_words.clone());
		values.insert("position in", place_words.clone());
		let spent = amount.to_le_bytes();
		self.asked
			.hash(Domain::Commitment, &[&root[..], &spent].concat());
		self.asked.hash(
			Domain::Output,
			&[&commitment[..], memo, &spent, &made.to_le_bytes()].concat(),
		);
		let numbers = [place_words[0], place_words[1], 0];
		self.asked
			.hash_numbered(Domain::Input, numbers, &[before.body, commitment].concat());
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
		values.insert("spends", words(&after.spends));
		values.insert("tree", words(&after.tree));

		// The conditions, each a row: the thread goes from nothing
		// to the leaf that they are.
		let held = [spend.state, before.height, made, before.covered];
		let mut thread = Come {
			count: 0,
			leaf: EMPTY,
			signers: 0,
		};
		let mut ways = ways.iter();
		for (condition, shown) in spend.conditions.iter().zip(&spend.shown) {
			thread = self.condition(&held, &thread, condition, shown, &mut ways);
		}
		assert!(ways.next().is_none(), "more ways than keys that sign");
		values.insert("held to", held.to_vec());
		values.insert("conditions", vec![thread.count]);
		values.insert("shown", words(&thread.leaf));
		values.insert("signers", vec![thread.signers]);
		values.insert("fewer", vec![thread.count - 1]);
		values.insert("room", vec![SIGNERS - thread.signers]);
		values.insert("index", vec![spend.index]);
		let place = u128::from(spend.index);
		let leaves = [thread.leaf];
		self.climbs.push(
			Domain::Policy,
			place,
			&leaves,
			&spend.beside,
			&mut self.asked,
		);
		values.insert("counts", Self::counts(&after).0);
		values.insert("spent", wide(after.spent, 4));
		self.rows[7].push(values);
		self.registers = after;
		Ok(leaf)
	}

	/// A condition of a leaf, as a row: when its thread has come to
	/// `thread`, and the spend is held to `held` (its state, the
	/// block's height, the height that its output was made at, and how
	/// many outputs are covered). With a row for each of its keys, if
	/// keys sign for it. What its thread comes to is given.
	fn condition<'a>(
		&mut self,
		held: &[u32; 4],
		thread: &Come,
		condition: &Condition,
		shown: &Shown,
		ways: &mut impl Iterator<Item = &'a (u128, Vec<Digest>)>,
	) -> Come {
		let registers = self.registers;
		let (kind, [first, second], hash) = condition.said();
		let [state, height, made, covered] = *held;
		let mut values = Values::new();
		values.insert("on", vec![!0]);
		let mut to: Vec<u32> = vec![thread.count];
		for of in [&registers.id, &registers.cover, &registers.signed] {
			to.extend(words(of));
		}
		to.extend(held);
		to.extend(words(&thread.leaf));
		to.push(thread.signers);
		values.insert("held to", to);
		values.insert("is", (1..=7).map(|of| mask(of == kind)).collect());
		values.insert("said", vec![kind, first, second]);
		values.insert("of", words(&hash));
		let numbers = [kind, first, second];
		let hashed = self.asked.hash_numbered(Domain::Condition, numbers, &hash);
		debug_assert!(hashed == condition.hash());
		values.insert("condition", words(&hashed));
		let leaf = self
			.asked
			.hash(Domain::PolicyLeaf, &[thread.leaf, hashed].concat());
		values.insert("leaf", words(&leaf));
		// What opens a lock, and a channel: nothing, of another kind.
		let opens = match shown {
			Shown::Opened(opens) => *opens,
			_ => EMPTY,
		};
		values.insert("opens", words(&opens));
		let lock = self.asked.hash(Domain::Lock, &opens);
		values.insert("lock", words(&lock));
		let (keys, channel) = match condition {
			Condition::Signed { keys, .. } => (&keys[..], EMPTY),
			Condition::Rebind { keys, channel, .. } => (&keys[..], *channel),
			_ => (&[][..], EMPTY),
		};
		values.insert("state of", vec![state]);
		values.insert("channel", words(&channel));
		let numbers = [state, 0, 0];
		let block = [channel, registers.cover].concat();
		let rebind = self.asked.hash_numbered(Domain::Rebind, numbers, &block);
		values.insert("rebind", words(&rebind));
		// What the prover gives for the kind's rule, and nothing for
		// another's.
		let keyed = matches!(kind, policy::SIGNED | policy::REBIND);
		let gap = match kind {
			policy::AFTER => height - first,
			policy::OLDER => height - made - first,
			policy::STATE => state - first - 1,
			policy::SIGNED | policy::REBIND => second - first,
			_ => 0,
		};
		values.insert("gap", vec![gap]);
		let of_outputs = matches!(kind, policy::OUTPUTS | policy::REBIND);
		values.insert("fewer", vec![if of_outputs { covered - 1 } else { 0 }]);
		values.insert("less", vec![if keyed { first - 1 } else { 0 }]);
		let room = policy::KEYS as u32 - second;
		values.insert("room", vec![if keyed { room } else { 0 }]);
		let rebound = kind == policy::REBIND;
		let message = if rebound { rebind } else { registers.id };
		values.insert("message", words(&message));
		values.insert("keys", vec![second]);
		values.insert("mode", vec![mask(rebound), state]);
		let signing = if keyed { first } else { 0 };
		let after = Come {
			count: thread.count + 1,
			leaf,
			signers: thread.signers + signing,
		};
		values.insert("count", vec![after.count]);
		values.insert("signers", vec![after.signers]);
		self.rows[8].push(values);

		// The keys, each a row: from nothing, or from the channel,
		// to the condition's hash.
		let Shown::Signers(signers) = shown else {
			return after;
		};
		let (mut so_far, mut left, mut to_sign) = (channel, second, first);
		for (key, signer) in keys.iter().zip(signers) {
			let mut values = Values::new();
			values.insert("on", vec![!0]);
			let mut taken = vec![left, to_sign];
			for of in [&message, &registers.signed, &so_far, &hash] {
				taken.extend(words(of));
			}
			taken.extend([mask(rebound), state]);
			values.insert("taken", taken);
			values.insert("key", words(key));
			so_far = self.asked.hash(Domain::Keys, &[so_far, *key].concat());
			values.insert("keys", words(&so_far));
			let index = signer.as_ref().map_or(0, |(_, signature)| signature.leaf);
			let first_of = self.asked.len();
			let signed = self.asked.hash(
				Domain::Entry,
				&[&key[..], &message, &index.to_le_bytes()].concat(),
			);
			debug_assert!(signed == entry(key, &message, index));
			values.insert("half", self.asked.given(first_of).to_vec());
			values.insert("index", vec![index]);
			values.insert("entry", words(&signed));
			values.insert("signs", vec![mask(signer.is_some())]);
			let mut place = 0;
			if signer.is_some() {
				let (at, beside) = ways.next().expect("a way for each key that signs");
				assert!(
					beside.len() == SIGNED,
					"a way of another length than the set's"
				);
				self.climbs
					.push(Domain::Signed, *at, &[signed], beside, &mut self.asked);
				place = *at as u32;
				to_sign -= 1;
			}
			left -= 1;
			values.insert("place", vec![place]);
			values.insert("left", vec![left, to_sign]);
			self.rows[9].push(values);
		}
		debug_assert!(so_far == hash && left == 0 && to_sign == 0);
		after
	}

	/// A commit ([`Registers::commit`]). The leaf that is put into the
	/// tree of outputs is given.
	pub fn commit(&mut self, commit: &Digest, memo: &[u8; MEMO]) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.commit(commit, memo)?;
		let mut values = self.row(&after);
		let item = payment::item(commit, memo, 0);
		values.insert("commit", words(commit));
		values.insert("memo", words(memo));
		values.insert("amount", vec![0, 0]);
		values.insert("made", vec![before.height]);
		let block = [&commit[..], memo, &[0; 8]].concat();
		self.asked
			.hash(Domain::Item, &[&block[..], &[0; 4]].concat());
		let height = before.height.to_le_bytes();
		self.asked
			.hash(Domain::Output, &[&block[..], &height].concat());
		self.asked.hash_numbered(
			Domain::Operation,
			[COMMIT, 0, 0],
			&[before.body, item].concat(),
		);
		self.asked
			.hash(Domain::Makes, &[before.makes, item].concat());
		let place_words = wide(u128::from(before.next), 2);
		let numbers = [place_words[0], place_words[1], PUT];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, leaf].concat());
		values.insert("item", words(&item));
		values.insert("leaf", words(&leaf));
		values.insert("body", words(&after.body));
		values.insert("makes", words(&after.makes));
		values.insert("position", place_words.clone());
		values.insert("position in", place_words);
		values.insert("tree", words(&after.tree));
		let (counts, misc) = Self::counts(&after);
		values.insert("counts", counts);
		values.insert("misc", misc);
		values.insert("block", vec![after.commits, after.reveals, 0, 0]);
		values.insert("room", vec![COMMITS - after.commits]);
		self.rows[3].push(values);
		self.registers = after;
		Ok(leaf)
	}

	/// For each byte of `name`, which it is: a letter, a digit, `_`,
	/// or nothing. Four masks for each word, a byte of ones where the
	/// name's byte is of that kind.
	fn kinds(name: &[u8; name::MOST]) -> [Vec<u32>; 4] {
		let mut kinds: [Vec<u32>; 4] = std::array::from_fn(|_| vec![0; 8]);
		for (at, byte) in name.iter().enumerate() {
			let kind = match byte {
				b'a'..=b'z' => 0,
				b'0'..=b'9' => 1,
				b'_' => 2,
				_ => 3,
			};
			kinds[kind][at / 4] |= 0xff << (8 * (at % 4));
		}
		kinds
	}

	/// A reveal ([`Registers::reveal`]). The leaf that is taken out of
	/// the tree of outputs is given.
	pub fn reveal(
		&mut self,
		record: &Record,
		salt: &Digest,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
	) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.reveal(record, salt, memo, made, position)?;
		let mut values = self.row(&after);
		let chars = record.name.bytes();
		values.insert("name", words(chars));
		let [letters, digits, lines, ends] = Self::kinds(chars);
		values.insert("letters", letters);
		values.insert("digits", digits);
		values.insert("lines", lines);
		values.insert("ends", ends);
		let name = self.asked.hash(Domain::Name, chars);
		values.insert("name hash", words(&name));
		values.insert("owner", words(&record.owner));
		values.insert("value", words(&record.value));
		values.insert("bytes", words(&record.memo));
		let from = self.asked.len();
		let hash = self.asked.hash(
			Domain::Record,
			&[name, record.owner, record.value, record.memo].concat(),
		);
		debug_assert!(hash == record.hash());
		values.insert("record half", self.asked.given(from).to_vec());
		values.insert("record", words(&hash));
		values.insert("salt", words(salt));
		let commit = self.asked.hash(Domain::NameCommit, &[*salt, hash].concat());
		debug_assert!(commit == record.commit(salt));
		values.insert("commit", words(&commit));
		values.insert("memo", words(memo));
		values.insert("amount", vec![0, 0]);
		values.insert("made", vec![made]);
		let gap = before.height - made - REVEAL_FROM;
		values.insert("gap", vec![gap]);
		values.insert("back", vec![REVEAL_UNTIL - REVEAL_FROM - gap]);
		let block = [&commit[..], memo, &[0; 8], &made.to_le_bytes()].concat();
		self.asked.hash(Domain::Output, &block);
		values.insert("leaf", words(&leaf));
		let place_words = wide(u128::from(position), 2);
		values.insert("position", place_words.clone());
		self.asked.hash(
			Domain::Spends,
			&[&before.spends[..], &position.to_le_bytes()].concat(),
		);
		values.insert("spends", words(&after.spends));
		let numbers = [place_words[0], place_words[1], TAKEN];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, leaf].concat());
		values.insert("position in", place_words);
		values.insert("tree", words(&after.tree));
		self.asked.hash_numbered(
			Domain::Operation,
			[REVEAL, 0, 0],
			&[before.body, hash].concat(),
		);
		values.insert("body", words(&after.body));
		self.asked
			.hash(Domain::Makes, &[before.makes, hash].concat());
		values.insert("makes", words(&after.makes));
		let place = record.name.place();
		let from = self.asked.len();
		let done = self.asked.hash(
			Domain::Named,
			&named_bytes(&before.names, place, &EMPTY, &hash),
		);
		debug_assert!(done == to_names(&before.names, place, &EMPTY, &hash));
		values.insert("names half", self.asked.given(from).to_vec());
		values.insert("names", words(&after.names));
		values.insert("counts", Self::counts(&after).0);
		values.insert("block", vec![after.commits, after.reveals, 0, 0]);
		values.insert("room", vec![REVEALS - after.reveals]);
		self.rows[4].push(values);
		self.registers = after;
		Ok(leaf)
	}

	/// An update ([`Registers::update`]) to `record` of a name that is
	/// registered as `old`, whose owner's key signed what the record
	/// is to become with its leaf `index`: the entry that says so is
	/// at `place` in the tree of what is known to be signed, with
	/// `beside` the hashes beside its way up.
	pub fn update(
		&mut self,
		record: &Record,
		old: &Record,
		index: u32,
		place: u128,
		beside: &[Digest],
	) -> Result<(), Refused> {
		let before = self.registers;
		let after = before.update(record, old)?;
		assert!(
			beside.len() == SIGNED,
			"a way of another length than the set's"
		);
		let mut values = self.row(&after);
		let name = record.name.hash();
		values.insert("named", words(&name));
		let mut hashes = Vec::with_capacity(2);
		for (names, record) in [
			(
				["owner was", "value was", "bytes were", "was half", "was"],
				old,
			),
			(["owner", "value", "bytes", "record half", "record"], record),
		] {
			values.insert(names[0], words(&record.owner));
			values.insert(names[1], words(&record.value));
			values.insert(names[2], words(&record.memo));
			let from = self.asked.len();
			let hash = self.asked.hash(
				Domain::Record,
				&[name, record.owner, record.value, record.memo].concat(),
			);
			values.insert(names[3], self.asked.given(from).to_vec());
			values.insert(names[4], words(&hash));
			hashes.push(hash);
		}
		let (was, hash) = (hashes[0], hashes[1]);
		// The first word that the two owners differ in, and what
		// their difference there is short of a whole word.
		let (owners, others) = (words(&old.owner), words(&record.owner));
		let differs = owners.iter().zip(&others).position(|(a, b)| a != b);
		let at = differs.expect("owners that are not one");
		let picks = (0..8).map(|word| if word == at { !0 } else { 0 });
		values.insert("differs at", picks.collect());
		let short = 0u32.wrapping_sub(owners[at] ^ others[at]);
		values.insert("differs by", vec![short]);
		// What was signed, and the entry that says so.
		let signing = self.asked.hash(Domain::NameUpdate, &[was, hash].concat());
		debug_assert!(signing == record.to_sign(&was));
		values.insert("signing", words(&signing));
		let first = self.asked.len();
		let signed = self.asked.hash(
			Domain::Entry,
			&[&old.owner[..], &signing, &index.to_le_bytes()].concat(),
		);
		debug_assert!(signed == entry(&old.owner, &signing, index));
		values.insert("half", self.asked.given(first).to_vec());
		values.insert("index", vec![index]);
		values.insert("entry", words(&signed));
		values.insert("place", vec![place as u32]);
		self.climbs
			.push(Domain::Signed, place, &[signed], beside, &mut self.asked);
		self.asked.hash_numbered(
			Domain::Operation,
			[UPDATE, 0, 0],
			&[before.body, hash].concat(),
		);
		values.insert("body", words(&after.body));
		self.asked
			.hash(Domain::Makes, &[before.makes, hash].concat());
		values.insert("makes", words(&after.makes));
		let at_name = record.name.place();
		let from = self.asked.len();
		self.asked.hash(
			Domain::Named,
			&named_bytes(&before.names, at_name, &was, &hash),
		);
		values.insert("names half", self.asked.given(from).to_vec());
		values.insert("names", words(&after.names));
		values.insert("counts", Self::counts(&after).0);
		self.rows[5].push(values);
		self.registers = after;
		Ok(())
	}

	/// A sweep ([`Registers::sweep`]). The leaf that is taken out of
	/// the tree of outputs is given.
	pub fn sweep(
		&mut self,
		commitment: &Digest,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
	) -> Result<Digest, Refused> {
		let before = self.registers;
		let (after, leaf) = before.sweep(commitment, memo, made, position)?;
		let mut values = self.row(&after);
		values.insert("commitment", words(commitment));
		values.insert("memo", words(memo));
		values.insert("amount", vec![0, 0]);
		values.insert("made", vec![made]);
		values.insert("gap", vec![before.height - made - REVEAL_UNTIL - 1]);
		let block = [&commitment[..], memo, &[0; 8], &made.to_le_bytes()].concat();
		self.asked.hash(Domain::Output, &block);
		values.insert("leaf", words(&leaf));
		let place_words = wide(u128::from(position), 2);
		values.insert("position", place_words.clone());
		values.insert("position of", place_words.clone());
		let numbers = [SWEEP, place_words[0], place_words[1]];
		self.asked
			.hash_numbered(Domain::Operation, numbers, &[before.body, EMPTY].concat());
		values.insert("body", words(&after.body));
		self.asked.hash(
			Domain::Spends,
			&[&before.spends[..], &position.to_le_bytes()].concat(),
		);
		values.insert("spends", words(&after.spends));
		let numbers = [place_words[0], place_words[1], TAKEN];
		self.asked
			.hash_numbered(Domain::Tree, numbers, &[before.tree, leaf].concat());
		values.insert("position in", place_words);
		values.insert("tree", words(&after.tree));
		values.insert("counts", Self::counts(&after).0);
		self.rows[6].push(values);
		self.registers = after;
		Ok(leaf)
	}
}

/// What is hashed for the hash of all that is done to the tree of
/// names, with one thing more taken in ([`to_names`]).
fn named_bytes(so_far: &Digest, place: u128, old: &Digest, new: &Digest) -> Vec<u8> {
	[&so_far[..], &place.to_le_bytes(), &[0; 16], old, new].concat()
}

/// What a block does to the tree of names, as it is gathered for a
/// proof: each thing a row, with the work that the rows ask for put
/// with the tables that do it.
pub struct Naming {
	/// What is kept, as the last thing done left it.
	pub kept: names::Kept,
	pub rows: Vec<Values>,
	pub changes: Ways,
	pub asked: Compressions,
}

impl Naming {
	/// What is done to a tree that begins as `kept` says, with nothing
	/// done yet.
	pub fn begin(kept: names::Kept) -> Self {
		Self {
			kept,
			rows: Vec::new(),
			changes: Ways::changes(),
			asked: Compressions::new(),
		}
	}

	/// One thing done ([`names::Kept::step`]).
	pub fn step(
		&mut self,
		place: u128,
		old: &Digest,
		new: &Digest,
		beside: &[Digest],
	) -> Result<(), Refused> {
		let before = self.kept;
		let after = before.step(place, old, new, beside)?;
		let mut values = Values::new();
		values.insert("on", vec![!0]);
		values.insert("taken", before.words().to_vec());
		values.insert("number", vec![after.number]);
		values.insert("old", words(old));
		values.insert("new", words(new));
		values.insert("place", wide(place, 4));
		let from = self.asked.len();
		self.asked
			.hash(Domain::Named, &named_bytes(&before.done, place, old, new));
		values.insert("names half", self.asked.given(from).to_vec());
		values.insert("names", words(&after.done));
		values.insert("root", words(&after.root));
		self.changes
			.push(Domain::Names, place, &[*old, *new], beside, &mut self.asked);
		self.rows.push(values);
		self.kept = after;
		Ok(())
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
	/// What is kept of the tree of names at last.
	pub named: &'a names::Kept,
	/// The root of the set of what is signed, if anything is.
	pub signed: Option<Digest>,
	/// Whether the block does not end with this proof: there is more
	/// of it, in parts that follow.
	pub more: bool,
}

/// What the row of a part is made from ([`parted`]).
pub struct Parted<'a> {
	/// How far the block had come: the logic's registers, with the
	/// set of what is signed in this part, what is kept of the tree
	/// of outputs and of the tree of names, and the id of the header
	/// before the block's.
	pub first: &'a Registers,
	pub began: &'a Kept,
	pub naming: &'a names::Kept,
	pub tip: &'a Digest,
	/// The logic's last registers, and what is kept of the two trees
	/// at last.
	pub last: &'a Registers,
	pub kept: &'a Kept,
	pub named: &'a names::Kept,
	/// The root of the set of what is signed in this part, if
	/// anything is.
	pub signed: Option<Digest>,
	/// Whether the block does not end with this part.
	pub more: bool,
}

/// The hash in `domain` of `data`, which is asked of `asked`: with
/// what each block of it comes to put in `values` under `names`, the
/// hash last.
fn hashed_as(
	asked: &mut Compressions,
	values: &mut Values,
	names: &[&'static str],
	domain: Domain,
	data: &[u8],
) -> Digest {
	let from = asked.len();
	let hash = asked.hash(domain, data);
	assert!(asked.len() - from == names.len(), "a hash of other blocks");
	for (at, name) in names.iter().enumerate() {
		values.insert(name, asked.given(from + at).to_vec());
	}
	hash
}

/// The bytes of `words`, the lowest of each first.
fn bytes_of(words: &[u32]) -> Vec<u8> {
	words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// A reach as it is hashed: with a word of nothing after the
/// position.
fn reach_bytes(reach: &Reach) -> Vec<u8> {
	let all = reach.words();
	[&bytes_of(&all[..3])[..], &[0; 4], &bytes_of(&all[3..])].concat()
}

/// The row of a part of a block's proof that is not the first, made
/// from `of`: and what the table then states, as its public values,
/// which is the hash of how far the block had come, and of how far it
/// has, or of how far the chain has with the block, if it ends here.
/// The compressions that the row asks for are put with `asked`.
pub fn parted(of: &Parted, asked: &mut Compressions) -> (Values, Vec<u32>) {
	let mut values = Values::new();
	values.insert("on", vec![!0]);
	values.insert("first", of.first.words()[..WORDS - 8].to_vec());
	let empty = Tree::new(SIGNED, Domain::Signed).root();
	values.insert("signed", words(&of.signed.unwrap_or(empty)));
	values.insert("has", vec![if of.signed.is_some() { !0 } else { 0 }]);
	values.insert("last", of.last.words().to_vec());
	values.insert("kept first", of.began.words().to_vec());
	values.insert("kept", of.kept.words().to_vec());
	values.insert("named first", of.naming.words().to_vec());
	values.insert("named", of.named.words().to_vec());
	values.insert("tip", words(of.tip));
	let had = Within {
		registers: *of.first,
		kept: *of.began,
		named: *of.naming,
		tip: *of.tip,
	};
	let begin = hashed_as(
		asked,
		&mut values,
		&FROM,
		Domain::Within,
		&bytes_of(&had.words()),
	);
	values.insert("closes", vec![if of.more { 0 } else { !0 }]);
	let after = Reach {
		height: of.last.height,
		next: of.last.next,
		outputs: of.kept.root,
		names: of.named.root,
		tip: *of.tip,
	};
	let names = ["end half", "end"];
	let end = hashed_as(
		asked,
		&mut values,
		&names,
		Domain::Reach,
		&reach_bytes(&after),
	);
	let has = Within {
		registers: *of.last,
		kept: *of.kept,
		named: *of.named,
		tip: *of.tip,
	};
	let within = hashed_as(
		asked,
		&mut values,
		&TO,
		Domain::Within,
		&bytes_of(&has.words()),
	);
	let said = if of.more { within } else { end };
	values.insert("said", words(&said));
	let public = words(&begin).into_iter().chain(words(&said)).collect();
	(values, public)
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
		names: of.named.root,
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
	values.insert("names", words(&came.names));
	values.insert("named", of.named.words().to_vec());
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
	// Or how far the block has come, if it does not end here.
	values.insert("closes", vec![if of.more { 0 } else { !0 }]);
	let has = Within {
		registers: *last,
		kept: *of.kept,
		named: *of.named,
		tip: id,
	};
	let within = hashed_as(
		asked,
		&mut values,
		&TO,
		Domain::Within,
		&bytes_of(&has.words()),
	);
	let said = if of.more { within } else { end };
	values.insert("said", words(&said));
	let public = words(&begin).into_iter().chain(words(&said)).collect();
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
	use crate::ask::{LOGIC, NAMES, OUTPUTS};
	use crate::chain::subsidy;
	use crate::circuit::{Circuit, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::climb;
	use crate::compression::{self, Compressions};
	use crate::field::F;
	use crate::hash::{Digest, Domain};
	use crate::header::Header;
	use crate::items::{
		Doing, Item, Kind, Logic, Naming, Parted, Rooted, SIGNED, Values, ended, parted, rooted,
		words,
	};
	use crate::logic::{PUT, Refused, Registers, TAKEN, WORDS};
	use crate::name::{Name, Op, Record};
	use crate::names;
	use crate::outputs::{self, Kept};
	use crate::payment::{Output, Transaction, commitment};
	use crate::policy::{self, Condition, Policy, SIGNERS, Shown, Spend};
	use crate::reach::{Reach, Within};
	use crate::signature::{Public, Signature, entry};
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
		for _ in 0..2 * (1 + WORDS) {
			symbolic.free();
		}
		let list = |from: usize| -> Vec<Sum> {
			let rest = (0..WORDS / 4).map(|at| Sum::of(Source::Row, from + 2 + 4 * at, 4));
			std::iter::once(Sum::of(Source::Row, from, 2))
				.chain(rest)
				.collect()
		};
		symbolic.send(list(0));
		symbolic.receive(list(1 + WORDS));
		symbolic.finish(0, 0)
	}

	/// The row of that table, for a thread from `first` to `last`.
	fn stood(first: &Registers, last: &Registers) -> Vec<u32> {
		let mut words = vec![0u32; 256];
		for (from, registers) in [(0, first), (1 + WORDS, last)] {
			words[from] = LOGIC;
			words[from + 1..from + 1 + WORDS].copy_from_slice(&registers.words());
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
				.head(
					[spent.len() as u32, 0, outputs.len() as u32, 0, 0],
					id,
					&EMPTY,
				)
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
		let asks = [1, 7 + 1, 7];
		for (item, asks) in items.iter().zip(asks) {
			let circuit = &item.circuit;
			assert_eq!((circuit.program_cols, circuit.public_words), (0, 0));
			assert!(circuit.muls.is_empty());
			assert_eq!((circuit.receives.len(), circuit.sends.len()), (1, asks + 1));
			assert_eq!(circuit.receives[0].len(), 22);
		}
	}

	/// How many words a row of each kind has, as a power of two, and
	/// how many constraints.
	const SIZES: [(usize, usize); 4] = [(8, 45), (8, 66), (8, 110), (7, 33)];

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
		// A hash for the head, seven for an input and seven for an
		// output: and for an input, a way up the set.
		assert_eq!(logic.asked.len(), 2 + 2 * (7 + SIGNED) + 3 * 7);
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
		// six compressions for each hash of the logic's, and two of
		// the tree's.
		let sizes = [(9, 1 + 2 * 6), (7, 1 + 2 * 2)];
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
		named: names::Kept,
	}

	fn scene(height: u32) -> Scene {
		let tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		let came = Reach {
			height,
			next: 100,
			outputs: tree.root(),
			names: names::Names::new().root(),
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
					.head([0, 0, 1, 0, 0], id, &EMPTY)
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
			named: names::Kept::begin(came.names),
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
		rooted_of(scene, signed, false, change)
	}

	/// The same, of a block that ends with that row, or has more to
	/// it.
	fn rooted_of(
		scene: &Scene,
		signed: Option<Digest>,
		more: bool,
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
			named: &scene.named,
			signed,
			more,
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
		assert!(item.used() <= 520);
		let after = Reach {
			height: 13,
			next: 101,
			outputs: scene.kept.root,
			names: scene.came.names,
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
		// And of the tree of names, the same: which here is what it
		// sent, there being nothing done to that tree.
		let named = threaded(NAMES, &scene.named.words());
		assert!(sends.contains(&named) && receives.contains(&named));
		// Nineteen hashes: two for each reach, two for what the work
		// was done on, the seed, two for the mix, two for the id, and
		// eight for how far the block has come, which it would state if
		// the block did not end here. It asks no set of the
		// signatures' table, having none. And with what the row
		// sends, what the table itself does: the two hashes that it
		// states.
		assert_eq!(sends.len(), 3 + 19 + 1);
		assert_eq!(receives.len(), 3 + 1 + 1);
		assert_eq!(crate::leaf::ROOT_HASHES, 19);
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
	const ROOT_SIZE: (usize, usize) = (10, 218);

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

	/// Whether a table of the one row `rows` holds, and what it then
	/// says on the bus: nothing, if it does not hold.
	type Traffic = (Vec<Vec<u128>>, Vec<Vec<u128>>);
	fn spoken(item: &Item, rows: &[u32], public: &[u32]) -> Option<Traffic> {
		let table = Table {
			circuit: &item.circuit,
			words: rows,
			program: &[],
			public,
		};
		if table.broken().is_some() {
			return None;
		}
		let numbers = |lists: Vec<Vec<F>>| -> Vec<Vec<u128>> {
			lists
				.iter()
				.map(|list| list.iter().map(|element| element.0).collect())
				.collect()
		};
		let (sends, receives) = table.traffic();
		Some((numbers(sends), numbers(receives)))
	}

	/// A scene whose block does not end with its first part: a
	/// transaction of two outputs, of which the one has come.
	fn scene_more() -> (Scene, Output) {
		let mut scene = scene(12);
		let paid = |amount: u64, memo: u8| Output {
			key: [1; 32],
			amount,
			memo: [memo; 20],
		};
		let outputs = [paid(1000, 2), paid(subsidy(13) - 1000, 3)];
		let id = Transaction::id_of(&[], &outputs);
		let tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		let head = scene.first.head([0, 0, 2, 0, 0], id, &EMPTY).unwrap();
		let (last, leaf) = head.output(&outputs[0]).unwrap();
		scene.last = last;
		scene.kept = Kept::begin(scene.came.outputs)
			.step(PUT, 100, &leaf, &tree.beside(100))
			.unwrap();
		(scene, outputs[1])
	}

	#[test]
	fn items_root_more() {
		// The root of the first part of a block that is more than one
		// proof holds: it ends with whatever its items left, and states
		// how far the block has come, in the stead of how far the
		// chain has.
		let (scene, _) = scene_more();
		assert!(!scene.last.whole() && scene.last.made != scene.last.spent);
		let (item, rows, public) = rooted_of(&scene, None, true, &|_| {});
		let within = Within {
			registers: scene.last,
			kept: scene.kept,
			named: scene.named,
			tip: scene.before.id(),
		};
		let stated: Vec<u32> = [scene.came.hash(), within.hash()]
			.iter()
			.flat_map(|hash| words(hash))
			.collect();
		assert_eq!(public, stated);
		let (sends, receives) = spoken(item, &rows, &public).unwrap();
		assert!(sends.contains(&threaded(LOGIC, &scene.first.words())));
		assert!(receives.contains(&threaded(LOGIC, &scene.last.words())));
		assert!(receives.contains(&threaded(OUTPUTS, &scene.kept.words())));
		// It is not the end of a block: said to be, the row does not
		// hold, whatever it is said to state.
		let ends = |values: &mut Values| {
			values.insert("closes", vec![!0]);
			let end = values["end"].clone();
			values.insert("said", end);
		};
		let (item, rows, _) = rooted_of(&scene, None, true, &ends);
		assert!(spoken(item, &rows, &public).is_none());
		let ends = |values: &mut Values| drop(values.insert("closes", vec![!0]));
		let (item, rows, _) = rooted_of(&scene, None, true, &ends);
		assert!(spoken(item, &rows, &public).is_none());
		// Nor does it state how far the chain has come while it says
		// that there is more: nor is the mark anything between.
		let reach = |values: &mut Values| {
			let end = values["end"].clone();
			values.insert("said", end);
		};
		let (item, rows, _) = rooted_of(&scene, None, true, &reach);
		assert!(spoken(item, &rows, &public).is_none());
		let half = |values: &mut Values| drop(values.insert("closes", vec![1]));
		let (item, rows, _) = rooted_of(&scene, None, true, &half);
		assert!(spoken(item, &rows, &public).is_none());
		// And a block that ends does not state how far it has come.
		let whole = self::scene(12);
		let within = |values: &mut Values| {
			let within = values["to 7"].clone();
			values.insert("said", within);
		};
		let (item, rows, public) = rooted_of(&whole, None, false, &within);
		assert!(spoken(item, &rows, &public).is_none());
		let (item, rows, public) = rooted_of(&whole, None, false, &|_| {});
		assert!(spoken(item, &rows, &public).is_some());
		// No word of the row can be other than it is, either way: the
		// row no longer holds, or says another thing on the bus.
		for (scene, more) in [(&scene, true), (&whole, false)] {
			let (item, mut rows, public) = rooted_of(scene, None, more, &|_| {});
			let said = spoken(item, &rows, &public).unwrap();
			for word in 0..item.used() {
				rows[word] ^= 1;
				assert_ne!(
					spoken(item, &rows, &public),
					Some(said.clone()),
					"word {}",
					word
				);
				rows[word] ^= 1;
			}
		}
	}

	/// A part of a block: the second output of the transaction that
	/// [`scene_more`] left in hand, which ends the block. What its row
	/// is made from, with `change` made to what the prover gives it
	/// and `more` for whether the block is said to go on: the table,
	/// its row, and what it then states.
	struct Later {
		first: Registers,
		began: Kept,
		naming: names::Kept,
		last: Registers,
		kept: Kept,
		named: names::Kept,
		tip: Digest,
	}

	fn later() -> Later {
		let (scene, second) = scene_more();
		let mut tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		let was = scene
			.first
			.head([0, 0, 2, 0, 0], scene.last.id, &EMPTY)
			.unwrap();
		let paid = Output {
			key: [1; 32],
			amount: 1000,
			memo: [2; 20],
		};
		tree.put(100, was.output(&paid).unwrap().1);
		let (last, leaf) = scene.last.output(&second).unwrap();
		let kept = scene.kept.step(PUT, 101, &leaf, &tree.beside(101)).unwrap();
		Later {
			first: scene.last,
			began: scene.kept,
			naming: scene.named,
			last,
			kept,
			named: scene.named,
			tip: scene.before.id(),
		}
	}

	fn parted_with(
		later: &Later,
		signed: Option<Digest>,
		more: bool,
		change: &dyn Fn(&mut Values),
	) -> (&'static Item, Vec<u32>, Vec<u32>) {
		static PART: OnceLock<Item> = OnceLock::new();
		let item = PART.get_or_init(|| Item::new(Kind::Part));
		let of = Parted {
			first: &later.first,
			began: &later.began,
			naming: &later.naming,
			tip: &later.tip,
			last: &later.last,
			kept: &later.kept,
			named: &later.named,
			signed,
			more,
		};
		let (mut values, public) = parted(&of, &mut Compressions::new());
		change(&mut values);
		(item, item.rows(&[values], 0), public)
	}

	/// How many words a row of a part has, as a power of two, and how
	/// many constraints.
	const PART_SIZE: (usize, usize) = (9, 143);

	#[test]
	fn items_part() {
		// The row of a part that ends its block: it holds, states how
		// far the block had come and how far the chain has with it,
		// and says on the bus what the rest of the part is held to.
		let later = later();
		assert!(later.last.whole() && later.last.made == later.last.spent);
		assert_eq!(later.last.tree, later.kept.tree);
		let (item, rows, public) = parted_with(&later, None, false, &|_| {});
		let circuit = &item.circuit;
		assert_eq!((circuit.log_cols, circuit.constraints.len()), PART_SIZE);
		assert_eq!((circuit.public_words, circuit.public_sends.len()), (16, 1));
		assert!(item.used() <= 512);
		let had = Within {
			registers: later.first,
			kept: later.began,
			named: later.naming,
			tip: later.tip,
		};
		let after = Reach {
			height: 13,
			next: 102,
			outputs: later.kept.root,
			names: later.named.root,
			tip: later.tip,
		};
		let stated = |hashes: [Digest; 2]| -> Vec<u32> {
			hashes.iter().flat_map(|hash| words(hash)).collect()
		};
		assert_eq!(public, stated([had.hash(), after.hash()]));
		let (sends, receives) = spoken(item, &rows, &public).unwrap();
		// It sends the registers that the block had come to, with the
		// set of this part, and what was kept of the tree: and
		// receives the last of each.
		let empty = Tree::new(SIGNED, Domain::Signed).root();
		let first = Registers {
			signed: empty,
			..later.first
		};
		assert!(sends.contains(&threaded(LOGIC, &first.words())));
		assert!(sends.contains(&threaded(OUTPUTS, &later.began.words())));
		assert!(receives.contains(&threaded(LOGIC, &later.last.words())));
		assert!(receives.contains(&threaded(OUTPUTS, &later.kept.words())));
		let named = threaded(NAMES, &later.named.words());
		assert!(sends.contains(&named) && receives.contains(&named));
		// Eighteen hashes: eight for how far the block had come, two
		// for how far the chain has, and eight for how far the block
		// has, which it would state if the block went on. And what
		// the table itself sends: the two hashes that it states.
		assert_eq!((sends.len(), receives.len()), (3 + 18 + 1, 3 + 1));
		assert_eq!(crate::leaf::PART_HASHES, 18);
		// With a set, it asks the signatures' table for that set, and
		// the logic begins from it: the set is no part of how far the
		// block had come.
		let (_, rows, with) = parted_with(&later, Some([9; 32]), false, &|_| {});
		assert_eq!(with, public);
		let (sends, _) = spoken(item, &rows, &public).unwrap();
		let said = vec![
			u128::from(crate::ask::SIGNED),
			u128::from_le_bytes([9; 16]),
			u128::from_le_bytes([9; 16]),
		];
		assert!(sends.contains(&said));
		let first = Registers {
			signed: [9; 32],
			..later.first
		};
		assert!(sends.contains(&threaded(LOGIC, &first.words())));

		// A part that does not end its block: of the first output
		// alone, as one that began where the block's head left it.
		let (scene, _) = scene_more();
		let head = scene
			.first
			.head([0, 0, 2, 0, 0], scene.last.id, &EMPTY)
			.unwrap();
		let middle = Later {
			first: head,
			began: Kept::begin(scene.came.outputs),
			last: scene.last,
			kept: scene.kept,
			..later
		};
		let (item, rows, public) = parted_with(&middle, None, true, &|_| {});
		let began = Within {
			registers: middle.first,
			kept: middle.began,
			named: middle.naming,
			tip: middle.tip,
		};
		// It ends where the part after it begins.
		assert_eq!(public, stated([began.hash(), had.hash()]));
		assert!(spoken(item, &rows, &public).is_some());
		// And a part with no item ends where it begins.
		let none = Later {
			last: later.first,
			kept: later.began,
			..later
		};
		let (item, rows, public) = parted_with(&none, None, true, &|_| {});
		assert_eq!(public, stated([had.hash(), had.hash()]));
		assert!(spoken(item, &rows, &public).is_some());
	}

	#[test]
	fn items_part_rules() {
		// Each thing that a part's row holds the part to, tried by a
		// prover who gives whatever might get by.
		let later = later();
		let holds = |later: &Later, more: bool, change: &dyn Fn(&mut Values)| {
			let (item, rows, public) = parted_with(later, None, more, change);
			spoken(item, &rows, &public).is_some()
		};
		assert!(holds(&later, false, &|_| {}));
		assert!(holds(&later, true, &|_| {}));
		// A block that is said to end with something of a transaction
		// to come, with parts that did not come to its id, with more
		// made than was spent and given or less, or with a tree that
		// had other things done to it than the logic asked. Each is
		// what it is said to be, and states the hash of that: and does
		// not hold. Said to go on, it holds.
		let mut others = Vec::new();
		for count in 0..4 {
			let mut other = later.last;
			match count {
				0 => other.inputs = 1,
				1 => other.policies = 1,
				2 => other.outputs = 1,
				_ => other.operations = 1,
			}
			others.push((other, later.kept));
		}
		let mut other = later.last;
		other.body[0] ^= 1;
		others.push((other, later.kept));
		other = later.last;
		other.id[31] ^= 1;
		others.push((other, later.kept));
		other = later.last;
		other.made += 1;
		others.push((other, later.kept));
		other = later.last;
		other.spent += 1 << 64;
		others.push((other, later.kept));
		let mut kept = later.kept;
		kept.tree[0] ^= 1;
		others.push((later.last, kept));
		other = later.last;
		other.tree[31] ^= 1;
		others.push((other, later.kept));
		// Or a tree of names that had done to it what the logic did
		// not ask: here nothing, where the logic asked something.
		other = later.last;
		other.names[0] ^= 1;
		others.push((other, later.kept));
		for (at, (last, kept)) in others.into_iter().enumerate() {
			let other = Later {
				last,
				kept,
				..later
			};
			assert!(!holds(&other, false, &|_| {}), "other {}", at);
			assert!(holds(&other, true, &|_| {}), "other {}", at);
		}
		// What it states is by the mark: how far the chain has come,
		// of a block that ends, and how far the block has, of one
		// that does not. And the mark is all or nothing.
		let reach = |values: &mut Values| {
			let end = values["end"].clone();
			values.insert("said", end);
		};
		let within = |values: &mut Values| {
			let within = values["to 7"].clone();
			values.insert("said", within);
		};
		assert!(!holds(&later, true, &reach));
		assert!(!holds(&later, false, &within));
		assert!(!holds(&later, false, &|values| drop(
			values.insert("closes", vec![1])
		)));
		assert!(!holds(&later, true, &|values| drop(
			values.insert("closes", vec![1 << 31])
		)));
		// With no signature, a set that has something in it: and a
		// mark of whether there is any that is neither.
		assert!(!holds(&later, false, &|values| values
			.get_mut("signed")
			.unwrap()[0] ^= 1));
		assert!(!holds(&later, false, &|values| drop(
			values.insert("has", vec![1])
		)));
		// No word of the row can be other than it is, whether the
		// block ends or goes on: the row no longer holds, or says
		// another thing on the bus. So what it begins from is what
		// it states that it does, each word of it, and so with what
		// it ends with.
		for more in [false, true] {
			let (item, mut rows, public) = parted_with(&later, None, more, &|_| {});
			let said = spoken(item, &rows, &public).unwrap();
			for word in 0..item.used() {
				rows[word] ^= 1;
				assert_ne!(
					spoken(item, &rows, &public),
					Some(said.clone()),
					"word {}",
					word
				);
				rows[word] ^= 1;
			}
		}
		// A row that is not in use says nothing.
		let item = Item::new(Kind::Part);
		let rows = item.rows(&[], 0);
		let table = Table {
			circuit: &item.circuit,
			words: &rows,
			program: &[],
			public: &[0; 16],
		};
		assert!(table.broken().is_none());
		assert!(table.traffic().1.iter().all(|list| list[0].0 == 0));
	}

	/// The tables of the operations on names, and of what is done to
	/// the tree of names: made once for the tests.
	fn operations() -> &'static [Item; 5] {
		static MADE: OnceLock<[Item; 5]> = OnceLock::new();
		MADE.get_or_init(|| {
			[
				Kind::Commit,
				Kind::Reveal,
				Kind::Update,
				Kind::Sweep,
				Kind::Named,
			]
			.map(Item::new)
		})
	}

	fn record(name: &str, owner: u8) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: [4; 32],
		}
	}

	/// A transaction of an output and four operations on names, one
	/// of each kind, gathered: its logic, with the registers that it
	/// began from; and what it asks of the tree of names, done, with
	/// what was kept of that tree at first.
	fn operated() -> &'static (Logic, Registers, Naming, names::Kept) {
		static MADE: OnceLock<(Logic, Registers, Naming, names::Kept)> = OnceLock::new();
		MADE.get_or_init(operated_once)
	}

	fn operated_once() -> (Logic, Registers, Naming, names::Kept) {
		// The owner that the name is handed to is other than the one
		// that it has in one word, and no other.
		let (alice, carol) = (record("alice", 1), record("carol", 2));
		let mut later = record("carol", 2);
		later.owner[0] = 5;
		let (salt, memo) = ([8; 32], [6; 20]);
		let commit = record("bob", 1).commit(&salt);
		// The names: one that is registered, to be updated. And all
		// that is known to be signed: the entry of that update.
		let mut registered = names::Names::new();
		registered.put(carol);
		let mut set = Tree::new(SIGNED, Domain::Signed);
		set.put(5, entry(&carol.owner, &later.to_sign(&carol.hash()), 3));
		let secret = crate::signature::Secret::new(&[6; 32], 2);
		let transaction = Transaction {
			inputs: Vec::new(),
			outputs: vec![output(1)],
			operations: vec![
				Op::Commit { commit, memo },
				Op::Reveal {
					record: alice,
					salt,
					position: 55,
				},
				Op::Update {
					record: later,
					was: carol.hash(),
					key: secret.public(),
					signature: secret.sign(0, &later.to_sign(&carol.hash())),
				},
				Op::Sweep { position: 56 },
			],
			..Transaction::default()
		};
		let begun = Registers::begin(400, 100, 1001, set.root()).unwrap();
		let mut logic = Logic::begin(begun);
		logic
			.head([0, 0, 1, 4, 0], transaction.id(), &EMPTY)
			.unwrap();
		logic.output(&output(1)).unwrap();
		logic.commit(&commit, &memo).unwrap();
		logic.reveal(&alice, &salt, &memo, 394, 55).unwrap();
		logic.update(&later, &carol, 3, 5, &set.beside(5)).unwrap();
		logic.sweep(&commit, &memo, 111, 56).unwrap();
		assert!(logic.registers.whole());
		// The same things, done to the tree of names.
		let first = names::Kept::begin(registered.root());
		let mut naming = Naming::begin(first);
		for (old, new) in [(None, alice), (Some(carol), later)] {
			let place = new.name.place();
			let was = old.map_or(EMPTY, |old| old.hash());
			let beside = registered.beside(place);
			naming.step(place, &was, &new.hash(), &beside).unwrap();
			registered.put(new);
			assert_eq!(naming.kept.root, registered.root());
		}
		(logic, begun, naming, first)
	}

	/// How many words a row of each of those has, as a power of two,
	/// and how many constraints.
	const OPERATIONS: [(usize, usize); 5] = [(8, 62), (9, 334), (9, 108), (8, 43), (7, 15)];

	#[test]
	fn items_operations() {
		// The operations on names, as rows of the logic's thread: with
		// the head and the output before them, they hold, and what
		// they send is what they receive.
		let (logic, begun, naming, first) = operated();
		let (begun, first) = (*begun, *first);
		let (items, [climbs, compressions, changes]) = shared();
		let made = operations();
		let sizes: Vec<_> = made
			.iter()
			.map(|item| (item.circuit.log_cols, item.circuit.constraints.len()))
			.collect();
		assert_eq!(sizes, OPERATIONS);
		assert_eq!(naming.kept.done, logic.registers.names);
		assert_eq!((logic.registers.commits, logic.registers.reveals), (1, 1));
		let counts: Vec<usize> = logic.rows.iter().map(Vec::len).collect();
		assert_eq!(counts, [1, 0, 1, 1, 1, 1, 1, 0, 0, 0]);
		// A commit asks for five hashes, a reveal for eleven, an update
		// for eleven and the way up from its entry, and a sweep for
		// four: each sends its registers on besides.
		for (item, asks) in made.iter().zip([5, 11, 11 + 1, 4]) {
			let circuit = &item.circuit;
			assert_eq!((circuit.program_cols, circuit.public_words), (0, 0));
			assert_eq!((circuit.receives.len(), circuit.sends.len()), (1, asks + 1));
			assert_eq!(circuit.receives[0].len(), 22);
		}
		let all = |logic: &Logic| -> Vec<Vec<u32>> {
			let kinds = [&items[0], &items[2], &made[0], &made[1], &made[2], &made[3]];
			let rows = [0, 2, 3, 4, 5, 6].map(|kind| &logic.rows[kind]);
			let mut all: Vec<Vec<u32>> = kinds
				.iter()
				.zip(rows)
				.map(|(item, rows)| item.rows(rows, 0))
				.collect();
			all.push(logic.climbs.rows(climbs));
			all.push(logic.asked.rows(compressions));
			all.push(stood(&begun, &logic.registers));
			all
		};
		let ends = ends();
		let holds = |all: &[Vec<u32>]| {
			let kinds = [&items[0], &items[2], &made[0], &made[1], &made[2], &made[3]];
			let circuits =
				kinds
					.iter()
					.map(|item| &item.circuit)
					.chain([climbs, compressions, &ends]);
			let tables: Vec<Table> = circuits
				.zip(all)
				.map(|(circuit, rows)| table(circuit, rows))
				.collect();
			tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
		};
		let rows = all(logic);
		assert!(holds(&rows));
		// Without the rows of one of them, the thread is broken.
		for without in 2..6 {
			let mut fewer = rows.clone();
			let cols = fewer[without].len();
			fewer[without] = vec![0; cols];
			assert!(!holds(&fewer), "without {}", without);
		}

		// What is done to the tree of names is a thread of its own:
		// which holds, with the changes that it asks for.
		let named = made[4].rows(&naming.rows, 0);
		let mut stood = vec![0u32; 64];
		for (from, kept) in [(0, &first), (18, &naming.kept)] {
			stood[from] = NAMES;
			stood[from + 1..from + 18].copy_from_slice(&kept.words());
		}
		let circuit = &made[4].circuit;
		assert_eq!(
			(circuit.receives.len(), circuit.sends.len()),
			(1, 2 + 1 + 1)
		);
		let thread = tree_ends();
		let rows = [
			named,
			naming.changes.rows(changes),
			naming.asked.rows(compressions),
			stood,
		];
		let tables: Vec<Table> = [circuit, changes, compressions, &thread]
			.into_iter()
			.zip(&rows)
			.map(|(circuit, rows)| table(circuit, rows))
			.collect();
		assert!(tables.iter().all(|table| table.broken().is_none()));
		assert!(balanced(&tables));
		// 128 levels a change, and two compressions a level: with two
		// more for each thing taken into the hash of what was done.
		assert_eq!(naming.changes.len(), 2 * 128);
		assert_eq!(naming.asked.len(), 2 * (2 * 128 + 2));
	}

	/// Whether a row of the kind `kind` of [`operations`] holds, with
	/// `change` made to what the prover gives it: and what it then
	/// says on the bus.
	fn operation_with(kind: usize, change: &dyn Fn(&mut Values)) -> Option<Traffic> {
		let (logic, _, naming, _) = operated();
		let mut values = match kind {
			4 => naming.rows[1].clone(),
			kind => logic.rows[3 + kind][0].clone(),
		};
		change(&mut values);
		let item = &operations()[kind];
		let rows = item.rows(&[values], 0);
		spoken(item, &rows, &[])
	}

	#[test]
	fn items_operation_rules() {
		// Each rule of the operations on names, tried by a prover who
		// gives whatever might get by.
		let fails =
			|kind: usize, change: &dyn Fn(&mut Values)| operation_with(kind, change).is_none();
		let set = |name: &'static str, at: usize, to: u32| {
			move |values: &mut Values| values.get_mut(name).unwrap()[at] = to
		};
		for kind in 0..5 {
			assert!(!fails(kind, &|_| {}), "kind {}", kind);
		}
		// No operation with an input, a policy or an output still to
		// come, nor with none of its own: nor one that leaves another
		// count than one fewer.
		for kind in 0..4 {
			for count in 0..3 {
				assert!(
					fails(kind, &set("taken", COUNTS + count, 1)),
					"{} {}",
					kind,
					count
				);
			}
			assert!(fails(kind, &set("taken", COUNTS + 3, 0)), "kind {}", kind);
			let left = operation_with(kind, &|_| {}).is_some();
			assert!(left && fails(kind, &|values| values.get_mut("counts").unwrap()[3] += 1));
		}
		// A commit: of no amount, at the block's height and the next
		// position; and a block has one.
		assert!(fails(0, &set("amount", 0, 1)));
		assert!(fails(0, &set("amount", 1, 1)));
		assert!(fails(0, &set("made", 0, 399)));
		assert!(fails(0, &set("position", 0, 102)));
		assert!(fails(0, &|values| values.get_mut("misc").unwrap()[2] += 1));
		let again = |values: &mut Values| {
			values.get_mut("taken").unwrap()[BLOCK] = 1;
			values.insert("block", vec![2, 0, 0, 0]);
			values.insert("room", vec![u32::MAX]);
		};
		assert!(fails(0, &again));
		assert!(fails(0, &set("room", 0, 1)));
		assert!(fails(0, &set("block", 1, 1)));
		// A reveal: of an output of no amount, made six blocks before
		// at the least and 288 at the most; and a block has five.
		assert!(fails(1, &set("amount", 0, 1)));
		let made = |made: u32, gap: u32, back: u32| {
			move |values: &mut Values| {
				values.insert("made", vec![made]);
				values.insert("gap", vec![gap]);
				values.insert("back", vec![back]);
			}
		};
		assert!(!fails(1, &made(394, 0, 282)));
		assert!(!fails(1, &made(112, 282, 0)));
		assert!(fails(1, &made(111, 283, u32::MAX)));
		assert!(fails(1, &made(395, u32::MAX, 283)));
		assert!(fails(1, &made(399, u32::MAX - 4, 287)));
		assert!(fails(1, &made(400, u32::MAX - 5, 288)));
		let fifth = |had: u32| {
			move |values: &mut Values| {
				values.get_mut("taken").unwrap()[BLOCK + 1] = had;
				values.insert("block", vec![1, had + 1, 0, 0]);
				values.insert("room", vec![4u32.wrapping_sub(had)]);
			}
		};
		// (The commit before it is still counted: the reveal's own
		// count is what is tried.)
		assert!(!fails(1, &fifth(4)));
		assert!(fails(1, &fifth(5)));
		assert!(fails(1, &set("block", 0, 0)));
		// An update: the owners are not one. Said to differ in a word
		// in which they do not, in two words, or in none: or by what
		// is not their difference.
		assert!(fails(2, &|values| drop(
			values.insert("differs at", vec![0, !0, 0, 0, 0, 0, 0, 0])
		)));
		assert!(!fails(2, &|_| {}));
		assert!(fails(2, &|values| drop(
			values.insert("differs at", vec![0; 8])
		)));
		assert!(fails(2, &|values| drop(
			values.insert("differs at", vec![!0, !0, 0, 0, 0, 0, 0, 0])
		)));
		assert!(fails(2, &set("differs at", 0, 1)));
		assert!(fails(2, &|values| values.get_mut("differs by").unwrap()[0] ^= 1));
		let same = |values: &mut Values| {
			let owner = values["owner was"].clone();
			values.insert("owner", owner);
			values.insert("differs by", vec![0]);
		};
		assert!(fails(2, &same));
		// A sweep: of an output of no amount, made more than 288
		// blocks before.
		assert!(fails(3, &set("amount", 0, 1)));
		let made = |made: u32, gap: u32| {
			move |values: &mut Values| {
				values.insert("made", vec![made]);
				values.insert("gap", vec![gap]);
			}
		};
		assert!(!fails(3, &made(111, 0)));
		assert!(!fails(3, &made(0, 111)));
		assert!(fails(3, &made(112, u32::MAX)));
		assert!(fails(3, &made(400, 0u32.wrapping_sub(289))));
		// No word of any of the rows can be other than it is: the row
		// no longer holds, or says another thing on the bus.
		for kind in 0..5 {
			let (logic, _, naming, _) = operated();
			let values = match kind {
				4 => naming.rows[1].clone(),
				kind => logic.rows[3 + kind][0].clone(),
			};
			let item = &operations()[kind];
			let mut rows = item.rows(&[values], 0);
			let said = spoken(item, &rows, &[]).unwrap();
			for word in 0..item.used() {
				rows[word] ^= 1;
				assert_ne!(
					spoken(item, &rows, &[]),
					Some(said.clone()),
					"{} {}",
					kind,
					word
				);
				rows[word] ^= 1;
			}
			// And a row that is not in use says nothing.
			let rows = item.rows(&[], 0);
			let table = table(&item.circuit, &rows);
			assert!(table.broken().is_none());
			let (sends, receives) = table.traffic();
			assert!(sends.iter().chain(&receives).all(|list| list[0].0 == 0));
		}
	}

	/// Where the block's counts of commits and reveals are among the
	/// words of the registers that a row receives.
	const BLOCK: usize = 65;

	/// The tables of an input under a policy, of a condition, and of
	/// a condition's key.
	fn policies() -> &'static [Item; 3] {
		static MADE: OnceLock<[Item; 3]> = OnceLock::new();
		MADE.get_or_init(|| [Kind::Spend, Kind::Condition, Kind::Key].map(Item::new))
	}

	/// A key for the tests, by a number: and a signature by it of
	/// which only the one-time key is said, which is all that the
	/// rows have of a signature.
	fn signer(of: u8, leaf: u32) -> (Public, Signature) {
		let key = Public {
			root: [of; 32],
			seed: [of; 16],
			height: 5,
		};
		let signature = Signature {
			leaf,
			randomizer: [0; 32],
			chains: Vec::new(),
			beside: Vec::new(),
		};
		(key, signature)
	}

	/// A transaction of an input by a key and two under policies,
	/// which between them show a condition of each kind, and of three
	/// outputs, of which two are covered: gathered, with the registers
	/// that it began from.
	fn policed() -> &'static (Logic, Registers) {
		static MADE: OnceLock<(Logic, Registers)> = OnceLock::new();
		MADE.get_or_init(policed_once)
	}

	fn policed_once() -> (Logic, Registers) {
		let keys: Vec<Digest> = (1..=3).map(|of| signer(of, 0).0.hash()).collect();
		let outputs = [output(1), output(2), output(3)];
		let cover = policy::cover(&outputs[..2]);
		let (opens, channel) = ([9; 32], [7; 32]);
		let first = Policy(vec![
			vec![
				Condition::Signed {
					by: 2,
					keys: keys.clone(),
				},
				Condition::Lock(policy::lock(&opens)),
				Condition::After(390),
				Condition::Older(10),
			],
			vec![Condition::After(1)],
		]);
		let second = Policy(vec![
			vec![Condition::After(1)],
			vec![
				Condition::Rebind {
					by: 1,
					keys: keys[..2].to_vec(),
					channel,
				},
				Condition::State(4),
				Condition::Outputs(cover),
			],
		]);
		let spends = [
			Spend {
				shown: vec![
					Shown::Signers(vec![Some(signer(1, 2)), None, Some(signer(3, 0))]),
					Shown::Opened(opens),
					Shown::Nothing,
					Shown::Nothing,
				],
				..Spend::of(&first, 0, 700, 17).unwrap()
			},
			Spend {
				state: 5,
				shown: vec![
					Shown::Signers(vec![None, Some(signer(2, 5))]),
					Shown::Nothing,
					Shown::Nothing,
				],
				..Spend::of(&second, 1, 800, 18).unwrap()
			},
		];
		let by_key = [9u8; 32];
		let named = [
			(commitment(&by_key, 600), 16),
			(spends[0].commitment(), 17),
			(spends[1].commitment(), 18),
		];
		let id = Transaction::id_under(&named, 2, &outputs, 2, &[]);
		// All that is known to be signed: the entry of the input by
		// a key, and of each key that signs for a condition.
		let message = policy::rebind(&channel, &cover, 5);
		let entries = [
			entry(&by_key, &id, 1),
			entry(&keys[0], &id, 2),
			entry(&keys[2], &id, 0),
			entry(&keys[1], &message, 5),
		];
		let places = [3u128, 4, 9, 11];
		let mut set = Tree::new(SIGNED, Domain::Signed);
		for (place, entry) in places.iter().zip(entries) {
			set.put(*place, entry);
		}
		let way = |at: usize| (places[at], set.beside(places[at]));
		let begun = Registers::begin(400, 100, 50, set.root()).unwrap();
		let mut logic = Logic::begin(begun);
		logic.head([3, 2, 3, 0, 2], id, &cover).unwrap();
		logic
			.input(&by_key, 600, &[3; 20], 8, 16, 1, places[0], &way(0).1)
			.unwrap();
		logic
			.spend(&spends[0], &[4; 20], 380, &[way(1), way(2)])
			.unwrap();
		logic.spend(&spends[1], &[5; 20], 399, &[way(3)]).unwrap();
		let rest = policy::cover(&outputs[1..2]);
		logic.held(&outputs[0], &rest).unwrap();
		logic.held(&outputs[1], &EMPTY).unwrap();
		logic.output(&outputs[2]).unwrap();
		assert!(logic.registers.whole());
		(logic, begun)
	}

	/// How many words a row of each of those has, as a power of two,
	/// and how many constraints.
	const POLICIES: [(usize, usize); 3] = [(8, 70), (8, 148), (7, 44)];

	/// Which of the gatherer's rows the tables of [`policed`] are of:
	/// the head, the input, the output, and the three of policies.
	const POLICED: [usize; 6] = [0, 1, 2, 7, 8, 9];

	#[test]
	fn items_policies() {
		// An input under a policy, as rows: its own, of the logic's
		// thread; one for each condition of the leaf that it shows;
		// and one for each key of a condition that keys sign. With
		// the head, the input by a key and the outputs, they hold,
		// and what they send is what they receive.
		let (logic, begun) = policed();
		let (items, [climbs, compressions, _]) = shared();
		let made = policies();
		let sizes: Vec<_> = made
			.iter()
			.map(|item| (item.circuit.log_cols, item.circuit.constraints.len()))
			.collect();
		assert_eq!(sizes, POLICIES);
		let counts: Vec<usize> = logic.rows.iter().map(Vec::len).collect();
		assert_eq!(counts, [1, 1, 3, 0, 0, 0, 0, 2, 7, 5]);
		// What each says. An input under a policy asks for five
		// hashes and the way up its policy: and begins its
		// conditions' thread, and ends it. A condition asks for four
		// hashes, begins its keys' thread and ends it, and sends its
		// own thread on. A key asks for three hashes, and for the way
		// up from its entry, and sends its thread on.
		let said = [(2, 5 + 1 + 1 + 1), (2, 4 + 1 + 1), (1, 3 + 1 + 1)];
		for (item, said) in made.iter().zip(said) {
			let circuit = &item.circuit;
			assert_eq!((circuit.program_cols, circuit.public_words), (0, 0));
			assert_eq!((circuit.receives.len(), circuit.sends.len()), said);
			assert!(circuit.muls.is_empty());
		}
		let kinds = [
			&items[0], &items[1], &items[2], &made[0], &made[1], &made[2],
		];
		let mut rows: Vec<Vec<u32>> = kinds
			.iter()
			.zip(POLICED)
			.map(|(item, kind)| item.rows(&logic.rows[kind], 0))
			.collect();
		rows.push(logic.climbs.rows(climbs));
		rows.push(logic.asked.rows(compressions));
		rows.push(stood(begun, &logic.registers));
		let ends = ends();
		let holds = |all: &[Vec<u32>]| {
			let circuits =
				kinds
					.iter()
					.map(|item| &item.circuit)
					.chain([climbs, compressions, &ends]);
			let tables: Vec<Table> = circuits
				.zip(all)
				.map(|(circuit, rows)| table(circuit, rows))
				.collect();
			tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
		};
		assert!(holds(&rows));
		// Without the rows of one of them, a thread is broken: the
		// logic's, the conditions', or the keys'.
		for without in 3..6 {
			let mut fewer = rows.clone();
			let cols = fewer[without].len();
			fewer[without] = vec![0; cols];
			assert!(!holds(&fewer), "without {}", without);
		}
		// Nor without one condition's row, or one key's: though each
		// row that is left holds by itself.
		for (table, row) in [(4, 2), (4, 6), (5, 1), (5, 4)] {
			let mut fewer = rows.clone();
			let cols = 1 << kinds[table].circuit.log_cols;
			fewer[table][cols * row..cols * (row + 1)].fill(0);
			assert!(!holds(&fewer), "without {} of {}", row, table);
		}
		// The way up a policy is four levels, and the way up from an
		// entry twenty-one: of the input by a key, and of the three
		// keys that sign.
		assert_eq!(logic.climbs.len(), 2 * 4 + 4 * SIGNED);
	}

	/// Whether a row of [`policed`] holds, with `change` made to what
	/// the prover gives it: the row `row` of the rows `kind` of the
	/// gatherer's. And what it then says on the bus.
	fn policed_with(kind: usize, row: usize, change: &dyn Fn(&mut Values)) -> Option<Traffic> {
		let (logic, _) = policed();
		let mut values = logic.rows[kind][row].clone();
		change(&mut values);
		let item = match kind {
			0..3 => &shared().0[kind],
			kind => &policies()[kind - 7],
		};
		let rows = item.rows(&[values], 0);
		spoken(item, &rows, &[])
	}

	#[test]
	fn items_policy_rules() {
		// Each rule of the inputs under policies and of the covered
		// outputs, tried by a prover who gives whatever might get by.
		let fails = |kind: usize, row: usize, change: &dyn Fn(&mut Values)| {
			policed_with(kind, row, change).is_none()
		};
		let set = |name: &'static str, at: usize, to: u32| {
			move |values: &mut Values| values.get_mut(name).unwrap()[at] = to
		};
		let (logic, _) = policed();
		for kind in POLICED {
			for row in 0..logic.rows[kind].len() {
				assert!(!fails(kind, row, &|_| {}), "{} {}", kind, row);
			}
		}
		// A head: no more inputs under policies than inputs. And a
		// hash of covered outputs only where some are covered: which
		// the mark says truly.
		assert!(fails(0, 0, &|values| {
			values.get_mut("counts").unwrap()[1] = 4;
			values.insert("by keys", vec![u32::MAX]);
		}));
		assert!(fails(0, 0, &set("covers", 0, 0)));
		let none = |cover: u32, covers: u32| {
			move |values: &mut Values| {
				values.get_mut("misc").unwrap()[0] = 0;
				values.insert("gap", vec![3]);
				values.insert("cover", vec![cover; 8]);
				values.insert("covers", vec![covers]);
			}
		};
		assert!(!fails(0, 0, &none(0, 0)));
		assert!(fails(0, 0, &none(1, 0)));
		assert!(fails(0, 0, &none(0, !0)) && fails(0, 0, &none(1, !0)));
		// An input by a key, when only those under policies are to
		// come.
		assert!(fails(1, 0, &|values| {
			values.get_mut("taken").unwrap()[COUNTS + 1] = 3;
			values.get_mut("counts").unwrap()[1] = 3;
			values.insert("by keys", vec![u32::MAX]);
		}));
		assert!(fails(1, 0, &set("by keys", 0, 1)));

		// A covered output: it is held to the hash, and is one fewer
		// to come. That it is covered is not the prover's to say.
		assert!(fails(2, 0, &set("held", 0, 0)));
		assert!(fails(2, 0, &|values| values.get_mut("covered").unwrap()[3] ^= 1));
		assert!(fails(2, 0, &|values| values.get_mut("misc").unwrap()[0] = 2));
		assert!(fails(2, 0, &set("more", 0, 0)));
		// After the last there is nothing: and one that is not
		// covered is not held to anything.
		assert!(fails(2, 1, &set("more", 0, !0)));
		assert!(fails(2, 1, &set("rest", 5, 1)));
		assert!(fails(2, 2, &set("held", 0, !0)));
		assert!(fails(2, 2, &set("more", 0, !0)));

		// An input under a policy: when every input by a key has
		// come, and one of its own is to; of an output made before
		// this block; with one condition to four, and no more keys
		// signing than may; held to the block's height, the output's,
		// how many outputs are covered, and a state that is a number.
		assert!(fails(7, 0, &set("taken", COUNTS, 3)));
		assert!(fails(7, 0, &|values| {
			values.get_mut("taken").unwrap()[COUNTS] = 0;
			values.get_mut("taken").unwrap()[COUNTS + 1] = 0;
			values.insert("counts", vec![u32::MAX, u32::MAX, 3, 0]);
		}));
		assert!(fails(7, 0, &|values| values.get_mut("counts").unwrap()[0] = 2));
		for (made, gap) in [(400, u32::MAX), (401, u32::MAX - 1)] {
			assert!(fails(7, 0, &|values| {
				values.insert("made", vec![made]);
				values.insert("gap", vec![gap]);
				values.get_mut("held to").unwrap()[2] = made;
			}));
		}
		let count = |count: u32| {
			move |values: &mut Values| {
				values.insert("conditions", vec![count]);
				values.insert("fewer", vec![count.wrapping_sub(1)]);
			}
		};
		assert!(!fails(7, 0, &count(1)) && !fails(7, 0, &count(4)));
		assert!(fails(7, 0, &count(0)) && fails(7, 0, &count(5)));
		let signing = |signers: u32| {
			move |values: &mut Values| {
				values.insert("signers", vec![signers]);
				values.insert("room", vec![SIGNERS.wrapping_sub(signers)]);
			}
		};
		assert!(!fails(7, 0, &signing(0)) && !fails(7, 0, &signing(SIGNERS)));
		assert!(fails(7, 0, &signing(SIGNERS + 1)));
		assert!(fails(7, 0, &set("held to", 0, 1 << 31)));
		assert!(fails(7, 0, &set("held to", 1, 399)));
		assert!(fails(7, 0, &set("held to", 2, 381)));
		assert!(fails(7, 0, &set("held to", 3, 1)));
		assert!(fails(7, 0, &|values| values.get_mut("spent").unwrap()[0] += 1));

		// A condition is of one kind, which is the kind that it is
		// hashed as.
		assert!(fails(8, 2, &|values| drop(values.insert("is", vec![0; 7]))));
		assert!(fails(8, 2, &|values| values.get_mut("is").unwrap()[3] = !0));
		assert!(fails(8, 2, &|values| {
			values.insert("is", vec![0, 0, 0, !0, 0, 0, 0]);
		}));
		assert!(fails(8, 2, &set("said", 0, 4)));
		// A height: the block's is no less.
		let held = |at: usize, to: u32, gap: u32| {
			move |values: &mut Values| {
				values.get_mut("held to").unwrap()[at] = to;
				values.insert("gap", vec![gap]);
			}
		};
		assert!(!fails(8, 2, &held(26, 390, 0)));
		assert!(fails(8, 2, &held(26, 389, u32::MAX)));
		assert!(fails(8, 2, &set("gap", 0, 9)));
		// An age: the output was made that many blocks before.
		assert!(!fails(8, 3, &held(27, 390, 0)));
		assert!(fails(8, 3, &held(27, 391, u32::MAX)));
		// A state: the spend's is above it.
		let state = |state: u32, gap: u32| {
			move |values: &mut Values| {
				values.get_mut("held to").unwrap()[25] = state;
				values.insert("state of", vec![state]);
				values.get_mut("mode").unwrap()[1] = state;
				values.insert("gap", vec![gap]);
			}
		};
		assert!(!fails(8, 5, &state(9, 4)));
		assert!(fails(8, 5, &state(4, u32::MAX)));
		assert!(fails(8, 5, &state(3, u32::MAX - 1)));
		// A lock, and the outputs: the hash that the condition has.
		assert!(fails(8, 1, &|values| values.get_mut("lock").unwrap()[2] ^= 1));
		assert!(fails(8, 6, &|values| values.get_mut("held to").unwrap()[9] ^= 1));
		assert!(fails(8, 6, &|values| {
			values.get_mut("held to").unwrap()[28] = 0;
			values.insert("fewer", vec![u32::MAX]);
		}));
		// What a kind has not is nothing: a second number, a hash, a
		// first number; and what the prover gives for another's rule.
		assert!(fails(8, 2, &set("said", 2, 1)));
		assert!(fails(8, 2, &set("of", 0, 1)));
		assert!(fails(8, 1, &set("said", 1, 1)));
		assert!(fails(8, 1, &set("gap", 0, 1)));
		for name in ["fewer", "less", "room"] {
			assert!(fails(8, 2, &set(name, 0, 1)), "{}", name);
		}
		// Keys: one signs at the least, no more than there are, and
		// there are thirty-two at the most.
		let keyed = |by: u32, keys: u32| {
			move |values: &mut Values| {
				values.insert("said", vec![policy::SIGNED, by, keys]);
				values.insert("keys", vec![keys]);
				values.insert("gap", vec![keys.wrapping_sub(by)]);
				values.insert("less", vec![by.wrapping_sub(1)]);
				values.insert("room", vec![32u32.wrapping_sub(keys)]);
				let signers = values["held to"][37] + by;
				values.insert("signers", vec![signers]);
			}
		};
		assert!(!fails(8, 0, &keyed(1, 32)) && !fails(8, 0, &keyed(32, 32)));
		assert!(fails(8, 0, &keyed(0, 3)));
		assert!(fails(8, 0, &keyed(4, 3)));
		assert!(fails(8, 0, &keyed(1, 33)));
		// What they sign is the transaction's id: or, a channel's,
		// what a channel's keys sign, with the one-time key of the
		// state's number. And a channel's keys sign outputs.
		assert!(fails(8, 0, &|values| values.get_mut("message").unwrap()[0] ^= 1));
		assert!(fails(8, 4, &|values| {
			let id = values["held to"][1..9].to_vec();
			values.insert("message", id);
		}));
		assert!(fails(8, 4, &set("mode", 0, 0)));
		assert!(fails(8, 4, &set("mode", 1, 4)));
		assert!(fails(8, 0, &set("mode", 0, !0)));
		assert!(fails(8, 4, &|values| {
			values.get_mut("held to").unwrap()[28] = 0;
			values.insert("fewer", vec![u32::MAX]);
		}));
		// One condition more, and its keys with the others'.
		assert!(fails(8, 0, &set("count", 0, 2)));
		assert!(fails(8, 0, &set("signers", 0, 3)));
		assert!(fails(8, 1, &set("signers", 0, 3)));

		// A key: one fewer to come, and one fewer to sign if it
		// signs. Whether it signs is said by what is left to: one
		// that does not asks for no way, and one that does, of a
		// channel's, signs with the one-time key of the state's
		// number.
		assert!(fails(9, 0, &set("left", 0, 3)));
		assert!(fails(9, 0, &set("left", 1, 2)));
		assert!(fails(9, 1, &set("signs", 0, !0)));
		assert!(fails(9, 1, &set("place", 0, 1)));
		assert!(fails(9, 0, &set("signs", 0, 0)));
		assert!(fails(9, 4, &set("index", 0, 4)));
		assert!(!fails(9, 0, &set("index", 0, 4)));
		// None to come, or none to sign: one fewer than none.
		assert!(fails(9, 0, &|values| {
			values.get_mut("taken").unwrap()[0] = 0;
			values.insert("left", vec![u32::MAX, 1]);
		}));
		assert!(fails(9, 0, &|values| {
			values.get_mut("taken").unwrap()[1] = 0;
			values.insert("left", vec![2, u32::MAX]);
		}));

		// No word of any of the rows can be other than it is: the row
		// no longer holds, or says another thing on the bus.
		for kind in [0, 2, 7, 8, 9] {
			for (row, values) in logic.rows[kind].iter().enumerate() {
				let item = match kind {
					0..3 => &shared().0[kind],
					kind => &policies()[kind - 7],
				};
				let values = values.clone();
				let mut rows = item.rows(&[values], 0);
				let said = spoken(item, &rows, &[]).unwrap();
				for word in 0..item.used() {
					rows[word] ^= 1;
					let other = spoken(item, &rows, &[]);
					assert_ne!(other, Some(said.clone()), "{} {} {}", kind, row, word);
					rows[word] ^= 1;
				}
			}
		}
		// And a row that is not in use says nothing.
		for item in policies() {
			let rows = item.rows(&[], 0);
			let table = table(&item.circuit, &rows);
			assert!(table.broken().is_none());
			let (sends, receives) = table.traffic();
			assert!(sends.iter().chain(&receives).all(|list| list[0].0 == 0));
		}
	}

	#[test]
	fn items_names() {
		// What a reveal's row takes for a name: one to thirty-two
		// bytes, each a small letter, a digit or `_`, with nothing
		// after them. The prover says which each byte is.
		let holds = |chars: &[u8; 32]| {
			let claimed = |byte: u8| match byte {
				0 => 3,
				b'_' => 2,
				0x30..=0x3f => 1,
				_ => 0,
			};
			let mut kinds = [[0u32; 8]; 4];
			for (at, byte) in chars.iter().enumerate() {
				kinds[claimed(*byte)][at / 4] |= 0xff << (8 * (at % 4));
			}
			let change = |values: &mut Values| {
				values.insert("name", words(chars));
				for (name, kind) in ["letters", "digits", "lines", "ends"].iter().zip(kinds) {
					values.insert(name, kind.to_vec());
				}
			};
			operation_with(1, &change).is_some()
		};
		let named = |name: &[u8]| {
			let mut chars = [0; 32];
			chars[..name.len()].copy_from_slice(name);
			chars
		};
		for name in [
			"a",
			"z",
			"0",
			"9",
			"_",
			"alice",
			"a_b_c",
			"abcd",
			"abcde",
			"x0123456789",
		] {
			assert!(holds(&named(name.as_bytes())), "{}", name);
			assert!(Name::new(name).is_some());
		}
		assert!(holds(&[b'q'; 32]) && holds(&named(b"abcdefghijklmnopqrstuvwxyz_")));
		// Every byte, as the second of a name and as the first: taken
		// if it is a name's, and as the second, if it is nothing.
		for byte in 0..=255u8 {
			let is = byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
			assert_eq!(
				holds(&named(&[b'a', byte])),
				is || byte == 0,
				"byte {}",
				byte
			);
			assert_eq!(holds(&named(&[byte])), is, "first byte {}", byte);
		}
		// Nothing after what is nothing: within a word, and from one
		// word to the next.
		for name in [&b"a\0b"[..], b"abc\0e", b"abcd\0f", b"abcdefg\0i", b"\0a"] {
			assert!(!holds(&named(name)), "{:?}", name);
		}
		let mut late = [b'a'; 32];
		late[30] = 0;
		assert!(!holds(&late));
		late[31] = 0;
		assert!(holds(&late));
		// And each byte is said to be of one kind, and is of that: a
		// letter that is said to be a digit is not one.
		let lies = |values: &mut Values| {
			let letters = values["letters"].clone();
			values.insert("digits", letters);
			values.insert("letters", vec![0; 8]);
		};
		assert!(operation_with(1, &lies).is_none());
		let both = |values: &mut Values| {
			let letters = values["letters"].clone();
			values.insert("lines", letters);
		};
		assert!(operation_with(1, &both).is_none());
		let part = |values: &mut Values| values.get_mut("letters").unwrap()[0] ^= 1;
		assert!(operation_with(1, &part).is_none());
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
		logic.head([1, 0, 0, 0, 0], [1; 32], &EMPTY).unwrap();
		assert_eq!(logic.head([0; 5], [0; 32], &EMPTY), Err(Refused::NotWhole));
	}

	#[test]
	#[should_panic(expected = "a way of another length than the set's")]
	fn items_short_way() {
		let (mut logic, _) = gathered(&block());
		logic.head([1, 0, 0, 0, 0], [1; 32], &EMPTY).unwrap();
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
