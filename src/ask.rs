//! Asking: how one table of a proof has work done by another.
//!
//! A table that does a kind of work receives, for each piece of it, a
//! list on the bus ([`crate::circuit`]) that says the work: what kind
//! it is, what goes in, and what comes out. A table that wants the
//! work done sends that list, from words of its own. What is sent must
//! be what is received, as often: so what was asked for was done, and
//! came to what whoever asked has it as.
//!
//! Nothing says where. A list is matched by being the same list, so
//! there are no addresses, and whoever asks need not know which row
//! does the work, nor whoever works who asked. Two that ask for the
//! same thing are two lists, and two rows do it.
//!
//! # The kind
//!
//! The first word of a list is the kind of work: one of the numbers
//! here, each a single bit, and each the number of one kind and never
//! of another. A row that asks for nothing, or does nothing, has a
//! list that is nothing, which the bus does not count: so a word that
//! is the kind or nothing is also whether the row is in use.

use crate::circuit::{Expr, Source, Sum, Symbolic};

/// One use of BLAKE3's compression ([`crate::compression`]).
pub const COMPRESSION: u32 = 1 << 0;

/// A way up a tree from a leaf to a root ([`crate::climb`]).
pub const CLIMB: u32 = 1 << 1;
/// A leaf of a tree changed for another: the root before and the root
/// after ([`crate::climb`]).
pub const CHANGE: u32 = 1 << 2;

/// The chains of a one-time signature, to the one-time key that they
/// come to ([`crate::chains`]).
pub const CHAINS: u32 = 1 << 3;

/// A set of what is known to be signed, by the root of its tree
/// ([`crate::signed`]).
pub const SIGNED: u32 = 1 << 4;

/// The registers of a block's logic, as one item leaves them for the
/// next ([`crate::items`]).
pub const LOGIC: u32 = 1 << 5;

/// What is kept of the tree of outputs, as one thing done to it
/// leaves it for the next ([`crate::items`]).
pub const OUTPUTS: u32 = 1 << 6;

/// What a table states of a thread: the hashes of the registers that
/// it begins from and ends with ([`crate::items`]).
pub const STATED: u32 = 1 << 7;

/// A window of the text that work reads, with how many times it has
/// been read ([`crate::worked`]).
pub const TEXT: u32 = 1 << 8;

/// An item of the table that work reads: its number, and the item.
pub const ITEM: u32 = 1 << 9;

/// What work mixed: among which pairs of items, from what seed, and
/// the mix.
pub const MIXED: u32 = 1 << 10;

/// How far a chain has come, before a block and after: what the root
/// of a block's proof states ([`crate::items`]).
pub const REACH: u32 = 1 << 11;

/// An entry of the cache that items are made from, with how many
/// times it has been read ([`crate::worked`]).
pub const CACHE: u32 = 1 << 12;

/// The mix that an item begins with: the item's number, and the mix.
pub const BEGINS: u32 = 1 << 13;

/// The mix that an item's steps leave: the item's number, and the
/// mix.
pub const STEPPED: u32 = 1 << 14;

/// What is kept of the tree of names, from one thing done to it to
/// the next ([`crate::names::Kept`]): a thread, as the logic's
/// registers are.
pub const NAMES: u32 = 1 << 15;

/// What the conditions of a policy's leaf are held to, and what they
/// have come to, from one condition to the next ([`crate::items`]): a
/// thread, which an input under a policy begins and ends.
pub const POLICY: u32 = 1 << 16;

/// The keys of a condition, from one key to the next: how many are
/// still to come and still to sign, and what they have come to. A
/// thread, which a condition begins and ends.
pub const KEYS: u32 = 1 << 17;

/// The list that says one compression. `head` is three words as one
/// element: the kind, how many bytes of the block are hashed, and
/// BLAKE3's flags. Then the chaining value, the block, and the first
/// eight words of what is given, four words to an element.
pub fn compression(head: Sum, cv: [Sum; 2], block: [Sum; 4], given: [Sum; 2]) -> Vec<Sum> {
	let parts = cv.into_iter().chain(block).chain(given);
	std::iter::once(head).chain(parts).collect()
}

/// The list that says a way up a tree. `head` is three words as one
/// element: the kind, how many levels the tree has, and the number of
/// the domain that its nodes are hashed in. Then the leaf, its place
/// among the leaves, and the root that the way comes to.
pub fn climb(head: Sum, leaf: [Sum; 2], place: Sum, root: [Sum; 2]) -> Vec<Sum> {
	let parts = leaf.into_iter().chain([place]).chain(root);
	std::iter::once(head).chain(parts).collect()
}

/// The list that says a leaf of a tree changed. `head` is as a climb's.
/// Then the leaf that was there and the leaf that is put there, their
/// place, and the root before and the root after.
pub fn change(head: Sum, leaves: [[Sum; 2]; 2], place: Sum, roots: [[Sum; 2]; 2]) -> Vec<Sum> {
	let (leaves, roots) = (leaves.into_iter().flatten(), roots.into_iter().flatten());
	let parts = leaves.chain([place]).chain(roots);
	std::iter::once(head).chain(parts).collect()
}

/// The list that says a signature's chains. `head` is two words as one
/// element: the kind, and which leaf of the key signed. Then the key's
/// seed, what was signed, and the hash of the one-time key that the
/// chains come to.
pub fn chains(head: Sum, seed: Sum, digest: [Sum; 2], key: [Sum; 2]) -> Vec<Sum> {
	let parts = std::iter::once(seed).chain(digest).chain(key);
	std::iter::once(head).chain(parts).collect()
}

/// The list that says a set of what is known to be signed: the kind,
/// and the root of the set's tree.
pub fn signed(kind: Sum, root: [Sum; 2]) -> Vec<Sum> {
	std::iter::once(kind).chain(root).collect()
}

/// A part of a list, as a row has it: some words that lie one after
/// another, up to four, which are one element. None is nothing.
pub type Part<V> = Vec<V>;

/// The lists that a row sends and receives, as the row is written:
/// each a list of parts.
pub struct Lists<V> {
	pub sends: Vec<Vec<Part<V>>>,
	pub receives: Vec<Vec<Part<V>>>,
}

impl<V> Default for Lists<V> {
	fn default() -> Self {
		Self {
			sends: Vec::new(),
			receives: Vec::new(),
		}
	}
}

impl Lists<Expr> {
	/// Puts the lists on the bus of the circuit that `symbolic` is
	/// making. The words of a part must be words of the row, one after
	/// another: that they are is looked at here.
	pub fn put(self, symbolic: &mut Symbolic) {
		let element = |symbolic: &Symbolic, part: &Part<Expr>| {
			let Some(first) = part.first() else {
				return Sum::default();
			};
			let at = symbolic.place(first);
			let follow = part
				.iter()
				.enumerate()
				.all(|(after, word)| symbolic.place(word) == at + after);
			assert!(follow && part.len() <= 4, "words that are not one element");
			Sum::of(Source::Row, at, part.len())
		};
		for list in self.sends {
			let list = list.iter().map(|part| element(symbolic, part)).collect();
			symbolic.send(list);
		}
		for list in self.receives {
			let list = list.iter().map(|part| element(symbolic, part)).collect();
			symbolic.receive(list);
		}
	}
}
