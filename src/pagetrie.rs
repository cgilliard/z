//! A trie of pages over keys that is also the tree of hashes of what it
//! holds ([`crate::tree`]): the shape that the state's outputs and its
//! names are kept in, on the pages of a [`PageFile`].
//!
//! The outputs and the names are different trees. Their keys are of
//! different lengths and their records of different sizes, their nodes
//! are hashed in different domains, and a new output always takes the
//! next key where a new name falls anywhere. What they share is here,
//! written once over a description of the tree ([`Tree`]): how the
//! records lie in pages, how a batch of changes is made in one pass, and
//! how the hashes follow. The hashes are those of [`crate::tree`] and of
//! no other rule: the root of a trie is the root of the
//! [`crate::tree::Tree`] of the same leaves, and so is every part of it,
//! and every way up ([`OutputTree`], [`NameTree`]).
//!
//! # Shape
//!
//! A node covers the keys of one prefix, and has up to [`FANOUT`] slots,
//! each covering those with [`BITS`] more bits fixed. The slots of every
//! node lie at a level that is a multiple of [`BITS`]: so the node at the
//! top of a tree whose height is not such a multiple has fewer slots, as
//! many as the bits that are over can say (the outputs' top node has
//! two). A slot is empty, or holds another node, or is under a leaf: a
//! page of records. A leaf covers one slot, or a run of two, four or
//! eight of them that is one part of the tree (its `span`), whichever
//! holds as many records as fit a page: so pages are mostly more than
//! half full, however thinly or thickly the keys lie. Beside each child
//! the node keeps the hash of the child's part, so that a node's own
//! hash follows from its page alone, and the hashes beside a key's way
//! up from the pages on the way down to it.
//!
//! ```text
//! node page := height (1) | children (1) | child ...
//! child     := slot (1) | kind, span and flags (1) | hash (32) | page (6) | leaf's
//! leaf's    := records (1) | live (8) | expired (8)
//! leaf page := records (1) | record ...
//! record    := distance from the key before (varint) | the tree's record
//! ```
//!
//! # A record can be dead
//!
//! Which records of a leaf count in the tree is a bit each in the node
//! above (`live`). A record that dies has its bit cleared, and the hashes
//! above it change: the nodes on the way are written anew, as they must
//! be, and the page of records is left as it is. A dead record is still
//! there to be had, and comes back with its bit.
//!
//! A dead record that nothing will want back again is said to be expired,
//! by a bit of its own beside the leaf (`expired`): as the state's are
//! once the block that spent them is one that can no longer be undone
//! ([`Edits::expire`]). That too is a change to the node above alone, and
//! one that changes no hash. A sweep ([`sweep`]) tells by the bits,
//! without reading the page, when so much of a leaf has expired that it
//! is to be written anew without it ([`SHED`]): each record is let go
//! once its own time is past, however lately others of its leaf died.
//!
//! # Changes
//!
//! A batch of changes is made in one pass in key order ([`update`]):
//! each page on the way is read once, and written once when the pass
//! leaves it. Nothing is changed in place; the pages replaced are named
//! to the transaction, and the new root is returned, to be committed with
//! it. A pass that changes much is split among threads where the trie
//! branches: the parts under a node share nothing, so each is a pass of
//! its own, and what a batch costs is mostly their hashing. What a pass
//! makes does not go by how it was split.

use crate::backend::Backend;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain};
use crate::name::{self, MOST, Name};
use crate::outputs;
use crate::pagefile::{Extent, PageFile, ReadPages, Txn, UNIT};
use crate::par;
use crate::sparse::{self, Empty};
use crate::tree::{EMPTY, Reads};
use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many bits of a key a node fixes.
pub const BITS: u32 = 4;
/// How many slots a node has, at the most.
pub const FANOUT: usize = 1 << BITS;
/// The most records that a leaf holds: a bit each in its `live`.
pub const LEAF_RECORDS: usize = 64;
/// The most units that a leaf's page takes: enough for a leaf of
/// outputs that are one after another to hold all sixty-four.
pub const LEAF_UNITS: u32 = 9;
/// The most bytes of a leaf page's payload.
const LEAF_BYTES: usize = Extent::capacity(LEAF_UNITS);
/// What a page is read into: as long as the longest page there is.
const PAGE: usize = LEAF_UNITS as usize * UNIT;
/// The most bytes of a node page's payload.
const NODE_BYTES: usize = 2 + FANOUT * (1 + CHILD_BYTES);
const _: () = assert!(Extent::units_for(NODE_BYTES) <= LEAF_UNITS);
/// A pass with fewer keys to change than this stays on one thread.
pub const SPLIT: usize = 512;
/// A leaf is written anew without what has expired in it once that is
/// this share of it or more: one in eight. Each rewrite of a page is so
/// many records let go, and what is kept that has expired is under a
/// seventh of what is live.
pub const SHED: u32 = 8;
/// Leaves whose records together number no more than this are made one
/// when a pass is by: well under a full page, so that the one leaf does
/// not at once become several again.
const MERGE: usize = LEAF_RECORDS * 3 / 4;

/// The error of a page that is not what the trie wrote.
fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// `x` shifted down by `n` bits, which may be all of them.
fn shr(x: u128, n: u32) -> u128 {
	x.checked_shr(n).unwrap_or(0)
}

/// `x` shifted up by `n` bits, which may be all of them.
fn shl(x: u128, n: u32) -> u128 {
	x.checked_shl(n).unwrap_or(0)
}

/// The last key of the part of `height` levels from `base`. (Not the key
/// after it: a tree of 128 levels has none.)
pub fn last_key(base: u128, height: u32) -> u128 {
	base | u128::MAX.checked_shr(128 - height).unwrap_or(0)
}

/// The level of the slots of a node of `height` levels: the multiple of
/// [`BITS`] below it.
pub const fn below(height: u32) -> u32 {
	match height % BITS {
		0 => height.saturating_sub(BITS),
		over => height - over,
	}
}

/// Why a change cannot be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
	/// The record to mark dead is not there, or is dead already.
	NotLive,
	/// The record to bring back is not there, or is not dead.
	NotDead,
	/// A record to insert has a key that is taken.
	Present,
	/// A record to replace or remove is not there.
	Absent,
	/// Keys that do not ascend, or a run that does not come after every
	/// record there is.
	Order,
	/// A key past the last that the tree has.
	Outside,
}

/// A tree that the trie can hold: its keys, its records, and how its
/// leaves are hashed. The nodes are those of [`crate::tree`], in the
/// tree's domain.
pub trait Tree {
	/// How many levels the tree has: how many bits a key is.
	const HEIGHT: u32;
	/// The domain that the tree's nodes are hashed in.
	const DOMAIN: Domain;
	/// A key as the tree's users give it.
	type Key: Copy + Into<u128> + Send + Sync;
	type Record: Copy + PartialEq + fmt::Debug + Send + Sync;

	/// How many bytes [`Tree::write_record`] writes for `r`.
	fn record_len(r: &Self::Record) -> usize;
	fn write_record(r: &Self::Record, out: &mut Vec<u8>);
	/// Reads a record from the front of `b`, and returns the rest.
	fn read_record(b: &[u8]) -> Result<(Self::Record, &[u8]), Error>;
	/// The leaf of a live record at `key`.
	fn leaf(key: u128, r: &Self::Record) -> Digest;

	/// The hashes of the tree's empty parts.
	fn empty() -> &'static Empty {
		Empty::of(Self::DOMAIN)
	}

	/// What a record weighs: a pass adds up the weights of those that it
	/// marks dead. A tree with nothing to add up weighs nothing.
	fn weight(_: &Self::Record) -> u64 {
		0
	}

	/// What a change that cannot be made is refused with: by default, as
	/// a fault of whoever asked for it.
	fn refuse(_key: u128, _fault: Fault) -> Error {
		Code::Fault.into()
	}
}

/// A child of a node, or the root: a part of the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Child {
	/// No record under it, live or dead.
	Empty,
	/// A node's page. `part` is its hash, or none if nothing under it is
	/// live.
	Node { page: Extent, part: Option<Digest> },
	/// A page of records.
	Leaf {
		page: Extent,
		part: Option<Digest>,
		/// How many records the page holds.
		records: u8,
		/// Which of them are live, the first the lowest bit.
		live: u64,
		/// Which of them are dead and expired: none of those that are
		/// live.
		expired: u64,
		/// It covers `2^span` of its node's slots, from its own.
		span: u8,
	},
}

/// How many bytes a child is, less its slot: the longest, a leaf's.
pub const CHILD_BYTES: usize = 1 + 32 + 6 + 17;
const KIND: u8 = 0x0f;
const SPAN: u8 = 0x30;
/// The flag of a child with nothing live under it, whose hash is none.
const VOID: u8 = 0x40;

fn put_extent(out: &mut Vec<u8>, e: Extent) {
	// Five bytes of where and one of how long: a file of 2^40 units,
	// which no disk holds.
	assert!(
		e.start < 1 << 40 && e.units < 256,
		"a page past what a child can say of one"
	);
	out.extend_from_slice(&e.start.to_le_bytes()[..5]);
	out.push(e.units as u8);
}

fn get_extent(b: &[u8]) -> Extent {
	let mut start = [0u8; 8];
	start[..5].copy_from_slice(&b[..5]);
	Extent {
		start: u64::from_le_bytes(start),
		units: b[5] as u32,
	}
}

impl Child {
	/// The hash of the part: none if nothing in it is live.
	pub fn part(&self) -> Option<Digest> {
		match self {
			Child::Empty => None,
			Child::Node { part, .. } | Child::Leaf { part, .. } => *part,
		}
	}

	/// The page it is, if it is one.
	pub fn page(&self) -> Option<Extent> {
		match self {
			Child::Empty => None,
			Child::Node { page, .. } | Child::Leaf { page, .. } => Some(*page),
		}
	}

	/// Writes the child, as a node or a root record has it: no more than
	/// [`CHILD_BYTES`].
	pub fn write(&self, out: &mut Vec<u8>) {
		let (kind, page, part) = match self {
			Child::Empty => return out.push(0),
			Child::Node { page, part } => (1, page, part),
			Child::Leaf {
				page, part, span, ..
			} => (2 | span << 4, page, part),
		};
		out.push(kind | if part.is_none() { VOID } else { 0 });
		out.extend_from_slice(&part.unwrap_or(EMPTY));
		put_extent(out, *page);
		if let Child::Leaf {
			records,
			live,
			expired,
			..
		} = self
		{
			out.push(*records);
			out.extend_from_slice(&live.to_le_bytes());
			out.extend_from_slice(&expired.to_le_bytes());
		}
	}

	/// Reads a child from the front of `b`, and returns the rest.
	pub fn read(b: &[u8]) -> Result<(Child, &[u8]), Error> {
		let (&tag, b) = b.split_first().ok_or_else(corrupt)?;
		if tag == 0 {
			return Ok((Child::Empty, b));
		}
		let (kind, span, flags) = (tag & KIND, (tag & SPAN) >> 4, tag & !(KIND | SPAN));
		let (head, b) = b.split_at_checked(38).ok_or_else(corrupt)?;
		let hash: Digest = head[..32].try_into().unwrap();
		let part = match flags {
			VOID if hash == EMPTY => None,
			0 => Some(hash),
			_ => return Err(corrupt()),
		};
		let page = get_extent(&head[32..]);
		if page.units == 0 {
			return Err(corrupt());
		}
		match kind {
			1 if span == 0 => Ok((Child::Node { page, part }, b)),
			2 => {
				let (tail, b) = b.split_at_checked(17).ok_or_else(corrupt)?;
				let records = tail[0];
				let live = u64::from_le_bytes(tail[1..9].try_into().unwrap());
				let expired = u64::from_le_bytes(tail[9..].try_into().unwrap());
				let over = (live | expired).checked_shr(records as u32).unwrap_or(0);
				// (What has expired is dead.)
				if records == 0
					|| records as usize > LEAF_RECORDS
					|| over != 0
					|| live & expired != 0
				{
					return Err(corrupt());
				}
				// A leaf with nothing live has no hash, and one with has.
				if (live == 0) != part.is_none() {
					return Err(corrupt());
				}
				let leaf = Child::Leaf {
					page,
					part,
					records,
					live,
					expired,
					span,
				};
				Ok((leaf, b))
			}
			_ => Err(corrupt()),
		}
	}
}

/// The hash of the whole tree whose root is `root`.
pub fn root_hash<T: Tree>(root: &Child) -> Digest {
	root.part().unwrap_or(*T::empty().at(T::HEIGHT))
}

/// A node's children, read from its page.
pub fn read_node(payload: &[u8], height: u32) -> Result<[Child; FANOUT], Error> {
	let (head, mut b) = payload.split_at_checked(2).ok_or_else(corrupt)?;
	if head[0] as u32 != height || height == 0 {
		return Err(corrupt());
	}
	let mut children = [Child::Empty; FANOUT];
	let slots = 1usize << (height - below(height));
	// The first slot that no child given so far covers.
	let mut free = 0;
	for _ in 0..head[1] {
		let (&slot, rest) = b.split_first().ok_or_else(corrupt)?;
		let (child, rest) = Child::read(rest)?;
		let (slot, span) = (slot as usize, span_of(child));
		// Slots ascend past what is covered, none is given as empty, and
		// a leaf's run of slots is one part, short of the whole node.
		if slot < free
			|| child == Child::Empty
			|| (span > 0 && (1usize << span >= slots || slot % (1 << span) != 0))
			|| slot + (1 << span) > slots
		{
			return Err(corrupt());
		}
		children[slot] = child;
		(free, b) = (slot + (1 << span), rest);
	}
	if !b.is_empty() || free == 0 {
		return Err(corrupt());
	}
	Ok(children)
}

/// Writes the page of a node of `height` levels with `children` into
/// `out`, which is emptied first.
pub fn write_node(children: &[Child; FANOUT], height: u32, out: &mut Vec<u8>) {
	out.clear();
	out.push(height as u8);
	out.push(children.iter().filter(|c| **c != Child::Empty).count() as u8);
	for (slot, c) in children.iter().enumerate() {
		if *c != Child::Empty {
			out.push(slot as u8);
			c.write(out);
		}
	}
}

/// How many of its node's slots a child covers, as a power of two.
pub fn span_of(child: Child) -> u32 {
	match child {
		Child::Leaf { span, .. } => span as u32,
		_ => 0,
	}
}

/// The child that covers `slot` of a node of `height` levels: where it
/// begins, and its span. (An empty slot is its own, of no span.)
pub fn group_of(children: &[Child; FANOUT], height: u32, slot: usize) -> (usize, u32) {
	for span in (1..height - below(height)).rev() {
		let start = slot & !((1 << span) - 1);
		if span_of(children[start]) == span {
			return (start, span);
		}
	}
	(slot, 0)
}

/// The parts under a node that are not empty, at each level from its
/// slots' up to its own: `at(0)` those at the slots' level, `at(1)` the
/// level above, to the node's one part (or none) at the top.
pub struct Levels {
	parts: [[(u128, Digest); FANOUT]; BITS as usize + 1],
	len: [usize; BITS as usize + 1],
}

impl Levels {
	/// The parts at `up` levels above the slots', ascending by place.
	pub fn at(&self, up: u32) -> &[(u128, Digest)] {
		&self.parts[up as usize][..self.len[up as usize]]
	}

	/// The hash of the part whose place is `place` at `up` levels above
	/// the slots', if it is not empty.
	pub fn find(&self, up: u32, place: u128) -> Option<Digest> {
		self.at(up).iter().find(|p| p.0 == place).map(|p| p.1)
	}
}

/// The parts under the node of `children`, of `height` levels from
/// `base`, level by level: each child's part comes in at the level of
/// the part of the tree that it covers, and each level is lifted to the
/// next. A leaf that covers several slots is no part of the levels under
/// its own.
pub fn levels<T: Tree>(children: &[Child; FANOUT], height: u32, base: u128) -> Levels {
	let low = below(height);
	let top = height - low;
	let none = (0u128, EMPTY);
	let mut out = Levels {
		parts: [[none; FANOUT]; BITS as usize + 1],
		len: [0; BITS as usize + 1],
	};
	let mut cur = [none; FANOUT];
	let mut n = 0;
	for up in 0..=top {
		for (k, c) in children.iter().enumerate().take(1 << top) {
			if let Some(part) = c.part().filter(|_| span_of(*c) == up) {
				cur[n] = (shr(base, low + up) + shr(k as u128, up), part);
				n += 1;
			}
		}
		cur[..n].sort_unstable_by_key(|p| p.0);
		out.parts[up as usize][..n].copy_from_slice(&cur[..n]);
		out.len[up as usize] = n;
		if up < top {
			n = sparse::level_up(T::empty(), low + up, &mut cur[..n]);
		}
	}
	out
}

/// The hash of the node of `children`, none if nothing under it is live.
fn node_part<T: Tree>(children: &[Child; FANOUT], height: u32, base: u128) -> Option<Digest> {
	let levels = levels::<T>(children, height, base);
	levels.at(height - below(height)).first().map(|p| p.1)
}

/// A record of a leaf, with its key, whether it is live, and whether,
/// dead, it has expired.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Slot<R> {
	pub key: u128,
	pub record: R,
	pub live: bool,
	pub expired: bool,
}

impl<R> Slot<R> {
	/// A live record at `key`.
	fn live(key: u128, record: R) -> Self {
		Slot {
			key,
			record,
			live: true,
			expired: false,
		}
	}
}

fn put_varint(out: &mut Vec<u8>, mut x: u128) {
	while x >= 0x80 {
		out.push(x as u8 | 0x80);
		x >>= 7;
	}
	out.push(x as u8);
}

fn varint_len(x: u128) -> usize {
	(128 - x.leading_zeros()).div_ceil(7).max(1) as usize
}

fn get_varint(b: &[u8]) -> Option<(u128, &[u8])> {
	let (mut x, mut shift) = (0u128, 0);
	for (i, &byte) in b.iter().enumerate().take(19) {
		// The nineteenth byte holds the last two bits of 128.
		if shift == 126 && byte > 3 {
			return None;
		}
		x |= u128::from(byte & 0x7f) << shift;
		shift += 7;
		if byte < 0x80 {
			return Some((x, &b[i + 1..]));
		}
	}
	None
}

/// A leaf page's records, put after what `out` has: those of the leaf
/// whose part of `height` levels begins at `base`, which are live and
/// expired as the bits `(live, expired)` say.
pub fn read_leaf<T: Tree>(
	payload: &[u8],
	base: u128,
	height: u32,
	records: u8,
	(live, expired): (u64, u64),
	out: &mut Vec<Slot<T::Record>>,
) -> Result<(), Error> {
	let (&count, mut b) = payload.split_first().ok_or_else(corrupt)?;
	if count != records {
		return Err(corrupt());
	}
	let last = last_key(base, height);
	let mut key = base;
	for i in 0..count as usize {
		let (delta, rest) = get_varint(b).ok_or_else(corrupt)?;
		// Keys ascend, and stay under the leaf.
		if i > 0 && delta == 0 {
			return Err(corrupt());
		}
		key = key
			.checked_add(delta)
			.filter(|k| *k <= last)
			.ok_or_else(corrupt)?;
		let (record, rest) = T::read_record(rest)?;
		out.push(Slot {
			key,
			record,
			live: live >> i & 1 == 1,
			expired: expired >> i & 1 == 1,
		});
		b = rest;
	}
	if !b.is_empty() {
		return Err(corrupt());
	}
	Ok(())
}

/// Writes the page of a leaf of `slots`, whose part begins at `base`,
/// into `out`, which is emptied first.
pub fn write_leaf<T: Tree>(slots: &[Slot<T::Record>], base: u128, out: &mut Vec<u8>) {
	out.clear();
	out.push(slots.len() as u8);
	let mut prev = base;
	for s in slots {
		put_varint(out, s.key - prev);
		T::write_record(&s.record, out);
		prev = s.key;
	}
}

/// Whether `slots`, under one part that begins at `base`, fit a leaf.
fn fits<T: Tree>(slots: &[Slot<T::Record>], base: u128) -> bool {
	if slots.len() > LEAF_RECORDS {
		return false;
	}
	let mut bytes = 1;
	let mut prev = base;
	for s in slots {
		bytes += varint_len(s.key - prev) + T::record_len(&s.record);
		prev = s.key;
	}
	bytes <= LEAF_BYTES
}

/// The hash of a part of `height` levels from its records, of which only
/// the live count: none if none is.
pub fn leaf_part<T: Tree>(slots: &[Slot<T::Record>], height: u32) -> Option<Digest> {
	let mut leaves = [(0u128, EMPTY); LEAF_RECORDS];
	let mut n = 0;
	for s in slots.iter().filter(|s| s.live) {
		leaves[n] = (s.key, T::leaf(s.key, &s.record));
		n += 1;
	}
	sparse::part(T::empty(), 0, height, &mut leaves[..n])
}

fn live_bits<R>(slots: &[Slot<R>]) -> u64 {
	slots
		.iter()
		.enumerate()
		.fold(0, |bits, (i, s)| bits | (s.live as u64) << i)
}

fn expired_bits<R>(slots: &[Slot<R>]) -> u64 {
	slots
		.iter()
		.enumerate()
		.fold(0, |bits, (i, s)| bits | (s.expired as u64) << i)
}

/// What one pass changes. Each list is in key order, each key in it
/// once, and it is cut down to a part's keys as the pass goes down, at
/// no cost. In a leaf the changes are made in this order: what is after
/// `truncate` taken away, then `removes`, `puts`, the `run`, `dead`,
/// `back` and `expire`; so a record put may die in the same pass, and one
/// that dies may expire in it.
pub struct Edits<'a, T: Tree> {
	/// Keys whose records are taken away.
	pub removes: &'a [T::Key],
	/// Records put at their keys, live: with `true`, in the stead of the
	/// record there, which there must be, and with `false` where there
	/// must be none.
	pub puts: &'a [(T::Key, T::Record, bool)],
	/// New records, live, at the keys from `run_from` on, one after
	/// another: they come after every record there is.
	pub run: &'a [T::Record],
	pub run_from: u128,
	/// Keys whose live records die.
	pub dead: &'a [T::Key],
	/// Keys whose dead records come back.
	pub back: &'a [T::Key],
	/// Keys whose dead records expire: nothing will want them back, and
	/// the sweep is to let them go. No hash changes by it.
	pub expire: &'a [T::Key],
	/// Every record at this key or after it is taken away.
	pub truncate: Option<u128>,
}

impl<T: Tree> Clone for Edits<'_, T> {
	fn clone(&self) -> Self {
		*self
	}
}

impl<T: Tree> Copy for Edits<'_, T> {}

impl<'a, T: Tree> Edits<'a, T> {
	/// No change.
	pub fn none() -> Edits<'a, T> {
		Edits {
			removes: &[],
			puts: &[],
			run: &[],
			run_from: 0,
			dead: &[],
			back: &[],
			expire: &[],
			truncate: None,
		}
	}

	/// The part of it that falls in the part of `height` levels from
	/// `base`.
	fn within(&self, base: u128, height: u32) -> Edits<'a, T> {
		let last = last_key(base, height);
		let cut = |keys: &'a [T::Key]| -> &'a [T::Key] {
			let from = keys.partition_point(|k| (*k).into() < base);
			let to = keys.partition_point(|k| (*k).into() <= last);
			&keys[from..to]
		};
		let run_end = self.run_from + self.run.len() as u128;
		let lo = self.run_from.max(base).min(run_end);
		let hi = run_end.min(last.saturating_add(1)).max(lo);
		let from = self.puts.partition_point(|p| p.0.into() < base);
		let to = self.puts.partition_point(|p| p.0.into() <= last);
		Edits {
			removes: cut(self.removes),
			puts: &self.puts[from..to],
			run: &self.run[(lo - self.run_from) as usize..(hi - self.run_from) as usize],
			run_from: lo,
			dead: cut(self.dead),
			back: cut(self.back),
			expire: cut(self.expire),
			truncate: self.truncate,
		}
	}

	/// How much there is to do: how many keys it names.
	fn weight(&self) -> usize {
		self.removes.len()
			+ self.puts.len()
			+ self.run.len()
			+ self.dead.len()
			+ self.back.len()
			+ self.expire.len()
	}

	/// Whether it changes no hash: it only has records expire.
	fn hashless(&self) -> bool {
		self.weight() == self.expire.len() && self.truncate.is_none()
	}

	/// Whether there is nothing to do under `child`, of `height` levels
	/// from `base`: nothing of it falls there, or all that does is the
	/// taking away of what an empty part has not.
	fn idle(&self, child: Child, base: u128, height: u32) -> bool {
		let cut = self.truncate.is_some_and(|t| t <= last_key(base, height));
		(self.weight() == 0 && !cut) || (child == Child::Empty && self.weight() == 0)
	}

	/// The keys it names, as the places of the parts at `level` that they
	/// fall in: ascending, each once. (Not those that only expire: no
	/// part's hash changes by them.)
	fn touched(&self, level: u32) -> Vec<u128> {
		let keys = self.removes.iter().chain(self.dead).chain(self.back);
		let mut touched: Vec<u128> = keys.map(|k| shr((*k).into(), level)).collect();
		touched.extend(self.puts.iter().map(|p| shr(p.0.into(), level)));
		if !self.run.is_empty() {
			let last = self.run_from + self.run.len() as u128 - 1;
			touched.extend(shr(self.run_from, level)..=shr(last, level));
		}
		touched.sort_unstable();
		touched.dedup();
		touched
	}

	/// Whether every list is in key order with each key once, and every
	/// key is one that the tree has.
	fn check(&self) -> Result<(), Error> {
		let last = last_key(0, T::HEIGHT);
		let ascend = |keys: &mut dyn Iterator<Item = u128>| -> Result<(), Error> {
			let mut prev: Option<u128> = None;
			for key in keys {
				if key > last {
					return Err(T::refuse(key, Fault::Outside));
				}
				if prev.is_some_and(|p| p >= key) {
					return Err(T::refuse(key, Fault::Order));
				}
				prev = Some(key);
			}
			Ok(())
		};
		ascend(&mut self.removes.iter().map(|k| (*k).into()))?;
		ascend(&mut self.puts.iter().map(|p| p.0.into()))?;
		ascend(&mut self.dead.iter().map(|k| (*k).into()))?;
		ascend(&mut self.back.iter().map(|k| (*k).into()))?;
		// (What expires is named by the store, not by whoever asks for a
		// change: so what is wrong with it is the store's fault.)
		ascend(&mut self.expire.iter().map(|k| (*k).into())).map_err(|_| corrupt())?;
		if !self.run.is_empty() {
			let end = self.run_from.checked_add(self.run.len() as u128 - 1);
			if end.is_none_or(|end| end > last) {
				return Err(T::refuse(self.run_from, Fault::Outside));
			}
		}
		Ok(())
	}
}

/// How a pass is made.
#[derive(Clone, Copy, Debug)]
pub struct Options {
	/// How many threads it may be split among.
	pub threads: usize,
	/// A part with fewer keys to change than this is not split.
	pub split: usize,
	/// A level below the root's, whose parts that the pass changes are
	/// kept as they were before it ([`Updated::before`]): one at which
	/// nodes' slots lie, or one within the nodes.
	pub keep: Option<u32>,
}

impl Default for Options {
	/// As many threads as the node works with, split at [`SPLIT`], and
	/// nothing kept.
	fn default() -> Self {
		Self {
			threads: crate::par::threads(),
			split: SPLIT,
			keep: None,
		}
	}
}

/// What a pass came to.
#[derive(Clone, Debug)]
pub struct Updated {
	/// The root of the trie after it.
	pub root: Child,
	/// The change in how many records are live.
	pub count: i64,
	/// The weights of the records that it marked dead, added up.
	pub weight: u128,
	/// The hash of each part at the level kept ([`Options::keep`]) that
	/// the pass reached, as it was before it, by its place, ascending:
	/// none where it was empty. What takes a tree's parts back to the
	/// state before the pass.
	pub before: Vec<(u128, Option<Digest>)>,
	/// How many times the pass was split among threads.
	pub splits: usize,
}

/// A sweep under way.
struct Sweep {
	/// The key it has reached.
	from: u128,
	/// Whether it has gone past the last key there is.
	ended: bool,
	/// How many records it may still look at.
	budget: usize,
}

impl Sweep {
	/// Whether the sweep is past the part whose last key is `last`.
	fn past(&self, last: u128) -> bool {
		self.ended || last < self.from
	}

	/// Has the sweep go on from after `last`.
	fn reach(&mut self, last: u128) {
		match last.checked_add(1) {
			Some(next) => self.from = next,
			None => self.ended = true,
		}
	}
}

/// What becomes of a run of a node's slots when records are placed in
/// it: a leaf over the whole run, or (of a single slot) a node below.
struct Placed {
	slot: usize,
	span: u32,
	/// The records, as a range of those placed.
	from: usize,
	to: usize,
}

/// One pass over the trie, inside a transaction.
struct Pass<'t, 'f, T: Tree, B: Backend> {
	txn: &'t Txn<'f, B>,
	split: usize,
	/// The change in the number of live records.
	count: i64,
	/// The weights of the records marked dead.
	weight: u128,
	splits: usize,
	slots: Vec<Slot<T::Record>>,
	out: Vec<u8>,
	/// The level whose parts are kept as they were before the pass
	/// changed them, if any is.
	capture: Option<u32>,
	/// Those parts, by place at that level: none where there was nothing.
	before: Vec<(u128, Option<Digest>)>,
}

/// What a worker of a split pass hands back: its counts, the parts that
/// it kept, and what it made of each child it took.
type Made<R> = ((i64, u128, usize), Vec<(u128, Option<Digest>)>, Vec<R>);

impl<'t, 'f, T: Tree, B: Backend> Pass<'t, 'f, T, B> {
	fn new(txn: &'t Txn<'f, B>, split: usize, capture: Option<u32>) -> Self {
		Pass {
			txn,
			split,
			count: 0,
			weight: 0,
			splits: 0,
			slots: Vec::new(),
			out: Vec::new(),
			capture,
			before: Vec::new(),
		}
	}

	/// What a worker of this pass is: the same, with nothing counted.
	fn worker(&self) -> Self {
		Pass::new(self.txn, self.split, self.capture)
	}

	/// Takes in what a worker counted and kept.
	fn join(
		&mut self,
		(count, weight, splits): (i64, u128, usize),
		before: Vec<(u128, Option<Digest>)>,
	) {
		self.count += count;
		self.weight += weight;
		self.splits += splits;
		self.before.extend(before);
	}

	/// Keeps the parts at the level kept that `edits` reach in a leaf (or
	/// an empty part) of `covers` levels from `at`, whose records are
	/// `slots`, as they are before the edits. `whole` is the leaf's own
	/// hash, which is the answer when it is one such part.
	fn keep_before(
		&mut self,
		slots: &[Slot<T::Record>],
		covers: u32,
		whole: Option<Digest>,
		edits: Edits<'_, T>,
	) {
		let Some(level) = self.capture.filter(|l| covers >= *l) else {
			return;
		};
		for place in edits.touched(level) {
			let part = if covers == level {
				whole
			} else {
				let from = slots.partition_point(|s| shr(s.key, level) < place);
				let to = slots.partition_point(|s| shr(s.key, level) <= place);
				leaf_part::<T>(&slots[from..to], level)
			};
			self.before.push((place, part));
		}
	}

	/// Keeps the parts at the level kept that `edits` reach, where that
	/// level is within the node of `children` (of `height` levels from
	/// `base`), between its slots' and its own: from the node's levels,
	/// as they are before the edits. A part that lies within one leaf
	/// is not of the levels, and is kept by that leaf's own
	/// ([`Pass::keep_before`]).
	fn keep_within(
		&mut self,
		children: &[Child; FANOUT],
		height: u32,
		base: u128,
		edits: Edits<'_, T>,
	) {
		let low = below(height);
		let Some(level) = self.capture.filter(|l| low < *l && *l < height) else {
			return;
		};
		let levels = levels::<T>(children, height, base);
		for place in edits.touched(level) {
			let slot = ((shl(place, level) - base) >> low) as usize;
			let (_, span) = group_of(children, height, slot);
			if low + span < level {
				self.before.push((place, levels.find(level - low, place)));
			}
		}
	}

	/// The part `child` (of `height` levels from `base`) after `edits`,
	/// on up to `threads` threads.
	fn update(
		&mut self,
		child: Child,
		height: u32,
		base: u128,
		edits: Edits<'_, T>,
		threads: usize,
	) -> Result<Child, Error> {
		if edits.idle(child, base, height) {
			return Ok(child);
		}
		let Child::Node { page, .. } = child else {
			return self.update_leaf(child, height, base, edits, threads);
		};
		let mut children = load_node(self.txn, page, height)?;
		self.keep_within(&children, height, base, edits);
		let touched = self.update_children(&mut children, height, base, edits, threads)?;
		self.txn.free(page);
		// Where pages were written, leaves that have become few are made
		// one.
		let top = height - below(height);
		if let Some(leaf) = self.compact(&mut children, 0, top, touched, height, base)? {
			return Ok(leaf);
		}
		if children.iter().all(|c| *c == Child::Empty) {
			return Ok(Child::Empty);
		}
		// (Where records only expired, the hash is as it was, and is not
		// made again.)
		match edits.hashless() {
			true => self.write_node_as(&children, height, child.part()),
			false => self.write_node(&children, height, base),
		}
	}

	/// Updates each child of a node that `edits` reach. Returns which
	/// slots had pages written, a bit each.
	fn update_children(
		&mut self,
		children: &mut [Child; FANOUT],
		height: u32,
		base: u128,
		edits: Edits<'_, T>,
		threads: usize,
	) -> Result<u32, Error> {
		let low = below(height);
		let slots = 1usize << (height - low);
		// The children that there is something to do under.
		let mut groups: [(usize, u32); FANOUT] = [(0, 0); FANOUT];
		let mut n = 0;
		let mut k = 0;
		while k < slots {
			let span = span_of(children[k]);
			let at = base + ((k as u128) << low);
			if !edits
				.within(at, low + span)
				.idle(children[k], at, low + span)
			{
				groups[n] = (k, span);
				n += 1;
			}
			k += 1 << span;
		}
		let groups = &groups[..n];
		let mut touched = 0u32;
		// Split where the node branches widely, so that every thread has
		// a child to itself: where it does not, the children are taken in
		// turn and the split is left to the nodes below.
		if threads >= 2 && n >= threads.min(FANOUT / 2) && edits.weight() >= self.split {
			let workers = threads.min(n);
			let next = AtomicUsize::new(0);
			let kids = &*children;
			let made: Vec<Made<_>> = std::thread::scope(|scope| {
				let handles: Vec<_> = (0..workers)
					.map(|_| {
						let mut pass = self.worker();
						let next = &next;
						scope.spawn(move || {
							let mut made = Vec::new();
							while let Some(&(k, span)) =
								groups.get(next.fetch_add(1, Ordering::Relaxed))
							{
								let mut mine = *kids;
								let did = pass.update_group(
									&mut mine,
									k,
									span,
									height,
									base,
									edits,
									threads / workers,
								);
								made.push((k, span, did.map(|wrote| (mine, wrote))));
							}
							((pass.count, pass.weight, pass.splits), pass.before, made)
						})
					})
					.collect();
				let joined = handles.into_iter().map(|h| h.join());
				joined
					.map(|made| made.expect("a pass does not panic"))
					.collect()
			});
			self.splits += 1;
			// The first refusal in key order is the one given, as when one
			// thread does it all.
			let mut all = Vec::with_capacity(n);
			for (counts, before, part) in made {
				self.join(counts, before);
				all.extend(part);
			}
			all.sort_by_key(|m| m.0);
			for (k, span, did) in all {
				let (mine, wrote) = did?;
				let run = k..k + (1 << span);
				children[run.clone()].copy_from_slice(&mine[run]);
				touched |= (wrote as u32) << k;
			}
		} else {
			for &(k, span) in groups {
				let wrote = self.update_group(children, k, span, height, base, edits, threads)?;
				touched |= (wrote as u32) << k;
			}
		}
		Ok(touched)
	}

	/// Updates the child at the slot `k` of a node (of `height` levels from
	/// `base`), which covers `2^span` slots: only those slots of `children`
	/// are changed. Returns whether a page was written there.
	#[allow(clippy::too_many_arguments)]
	fn update_group(
		&mut self,
		children: &mut [Child; FANOUT],
		k: usize,
		span: u32,
		height: u32,
		base: u128,
		edits: Edits<'_, T>,
		threads: usize,
	) -> Result<bool, Error> {
		let low = below(height);
		let (at, covers) = (base + ((k as u128) << low), low + span);
		let edits = edits.within(at, covers);
		if let Child::Node { .. } = children[k] {
			if self.capture == Some(low) {
				self.before.push((shr(at, low), children[k].part()));
			}
			children[k] = self.update(children[k], low, at, edits, threads)?;
			return Ok(true);
		}
		let mut slots = std::mem::take(&mut self.slots);
		let done = (|| {
			let was = children[k].part();
			let old = self.gather(children[k], covers, at, &mut slots)?;
			self.keep_before(&slots, covers, was, edits);
			let rewrite = self.edit(&mut slots, edits)?;
			if let (Some(page), false) = (old, rewrite) {
				// Only bits changed: the page stands.
				children[k] = Child::Leaf {
					page,
					part: match edits.hashless() {
						true => was,
						false => leaf_part::<T>(&slots, covers),
					},
					records: slots.len() as u8,
					live: live_bits(&slots),
					expired: expired_bits(&slots),
					span: span as u8,
				};
				return Ok(false);
			}
			if let Some(page) = old {
				self.txn.free(page);
			}
			children[k] = Child::Empty;
			self.place(children, k, span, &slots, height, base, threads)?;
			Ok(true)
		})();
		self.slots = slots;
		done
	}

	/// The records of the leaf `child` (of `height` levels from `base`)
	/// into `slots`, which is emptied first; and its page, if it is a
	/// leaf.
	fn gather(
		&mut self,
		child: Child,
		height: u32,
		base: u128,
		slots: &mut Vec<Slot<T::Record>>,
	) -> Result<Option<Extent>, Error> {
		slots.clear();
		let Child::Leaf {
			page,
			records,
			live,
			expired,
			..
		} = child
		else {
			return Ok(None);
		};
		let mut buf = [0u8; PAGE];
		read_leaf::<T>(
			self.txn.read(page, &mut buf)?,
			base,
			height,
			records,
			(live, expired),
			slots,
		)?;
		Ok(Some(page))
	}

	fn write_node(
		&mut self,
		children: &[Child; FANOUT],
		height: u32,
		base: u128,
	) -> Result<Child, Error> {
		let part = node_part::<T>(children, height, base);
		self.write_node_as(children, height, part)
	}

	/// Writes the node of `children`, of `height` levels, whose hash is
	/// known to be `part`.
	fn write_node_as(
		&mut self,
		children: &[Child; FANOUT],
		height: u32,
		part: Option<Digest>,
	) -> Result<Child, Error> {
		write_node(children, height, &mut self.out);
		let page = self.txn.write(&self.out)?;
		Ok(Child::Node { page, part })
	}

	/// A leaf that is the whole of its part (the root's), or an empty
	/// part, after `edits`.
	fn update_leaf(
		&mut self,
		child: Child,
		height: u32,
		base: u128,
		edits: Edits<'_, T>,
		threads: usize,
	) -> Result<Child, Error> {
		let mut slots = std::mem::take(&mut self.slots);
		let done = (|| {
			let old = self.gather(child, height, base, &mut slots)?;
			self.keep_before(&slots, height, child.part(), edits);
			let rewrite = self.edit(&mut slots, edits)?;
			if let (Some(page), false) = (old, rewrite) {
				return Ok(Child::Leaf {
					page,
					part: match edits.hashless() {
						true => child.part(),
						false => leaf_part::<T>(&slots, height),
					},
					records: slots.len() as u8,
					live: live_bits(&slots),
					expired: expired_bits(&slots),
					span: 0,
				});
			}
			if let Some(page) = old {
				self.txn.free(page);
			}
			self.build(&slots, height, base, threads)
		})();
		self.slots = slots;
		done
	}

	/// Makes `edits` to the records of one leaf. Returns whether its page
	/// is to be written anew: anything but bits changed.
	fn edit(
		&mut self,
		slots: &mut Vec<Slot<T::Record>>,
		edits: Edits<'_, T>,
	) -> Result<bool, Error> {
		let mut rewrite = false;
		if let Some(truncate) = edits.truncate {
			let keep = slots.partition_point(|s| s.key < truncate);
			if keep < slots.len() {
				self.count -= slots[keep..].iter().filter(|s| s.live).count() as i64;
				slots.truncate(keep);
				rewrite = true;
			}
		}
		for k in edits.removes {
			let key: u128 = (*k).into();
			let i = slots
				.binary_search_by_key(&key, |s| s.key)
				.map_err(|_| T::refuse(key, Fault::Absent))?;
			self.count -= slots.remove(i).live as i64;
			rewrite = true;
		}
		for (k, record, replace) in edits.puts {
			let key: u128 = (*k).into();
			match (slots.binary_search_by_key(&key, |s| s.key), replace) {
				(Ok(i), true) => {
					self.count += !slots[i].live as i64;
					slots[i] = Slot::live(key, *record);
				}
				(Err(i), false) => {
					slots.insert(i, Slot::live(key, *record));
					self.count += 1;
				}
				(Ok(_), false) => return Err(T::refuse(key, Fault::Present)),
				(Err(_), true) => return Err(T::refuse(key, Fault::Absent)),
			}
			rewrite = true;
		}
		if !edits.run.is_empty() {
			if slots.last().is_some_and(|s| s.key >= edits.run_from) {
				return Err(T::refuse(edits.run_from, Fault::Order));
			}
			let from = edits.run_from;
			slots.extend(
				(edits.run.iter().enumerate()).map(|(i, r)| Slot::live(from + i as u128, *r)),
			);
			self.count += edits.run.len() as i64;
			rewrite = true;
		}
		for k in edits.dead {
			let key: u128 = (*k).into();
			match slots.binary_search_by_key(&key, |s| s.key) {
				Ok(i) if slots[i].live => {
					slots[i].live = false;
					self.count -= 1;
					self.weight += T::weight(&slots[i].record) as u128;
				}
				_ => return Err(T::refuse(key, Fault::NotLive)),
			}
		}
		// (One that has expired is wanted back by nothing, and does not
		// come back.)
		for k in edits.back {
			let key: u128 = (*k).into();
			match slots.binary_search_by_key(&key, |s| s.key) {
				Ok(i) if !slots[i].live && !slots[i].expired => {
					slots[i].live = true;
					self.count += 1;
				}
				_ => return Err(T::refuse(key, Fault::NotDead)),
			}
		}
		for k in edits.expire {
			let key: u128 = (*k).into();
			match slots.binary_search_by_key(&key, |s| s.key) {
				Ok(i) if !slots[i].live && !slots[i].expired => slots[i].expired = true,
				_ => return Err(corrupt()),
			}
		}
		Ok(rewrite)
	}

	/// Writes a leaf of `slots`, which fit one, covering `2^span` slots.
	fn write_leaf(
		&mut self,
		slots: &[Slot<T::Record>],
		height: u32,
		base: u128,
		span: u32,
	) -> Result<Child, Error> {
		self.write_leaf_as(slots, base, span, leaf_part::<T>(slots, height))
	}

	/// Writes a leaf of `slots`, as [`Pass::write_leaf`] does, whose hash
	/// is known to be `part`.
	fn write_leaf_as(
		&mut self,
		slots: &[Slot<T::Record>],
		base: u128,
		span: u32,
		part: Option<Digest>,
	) -> Result<Child, Error> {
		write_leaf::<T>(slots, base, &mut self.out);
		let page = self.txn.write(&self.out)?;
		Ok(Child::Leaf {
			page,
			part,
			records: slots.len() as u8,
			live: live_bits(slots),
			expired: expired_bits(slots),
			span: span as u8,
		})
	}

	/// How `slots` (all under the `2^span` slots from `slot` of a node of
	/// `height` levels from `base`) are to lie there: as one leaf over the
	/// run if they fit one, else halved and halved again, down to a node
	/// below a single slot. `offset` is where `slots` begin among the
	/// records being placed.
	#[allow(clippy::too_many_arguments)]
	fn plan(
		slots: &[Slot<T::Record>],
		offset: usize,
		slot: usize,
		span: u32,
		height: u32,
		base: u128,
		out: &mut Vec<Placed>,
	) {
		if slots.is_empty() {
			return;
		}
		let low = below(height);
		let at = base + ((slot as u128) << low);
		if span == 0 || fits::<T>(slots, at) {
			return out.push(Placed {
				slot,
				span,
				from: offset,
				to: offset + slots.len(),
			});
		}
		let half = slot + (1 << (span - 1));
		let mid = slots.partition_point(|s| s.key < base + ((half as u128) << low));
		Self::plan(&slots[..mid], offset, slot, span - 1, height, base, out);
		Self::plan(
			&slots[mid..],
			offset + mid,
			half,
			span - 1,
			height,
			base,
			out,
		);
	}

	/// Places `slots` in the `2^span` slots from `slot` of a node, which
	/// are empty: as few leaves as hold them, and nodes below where one
	/// slot's records are more than a leaf's. Many records are placed on
	/// up to `threads` threads.
	#[allow(clippy::too_many_arguments)]
	fn place(
		&mut self,
		children: &mut [Child; FANOUT],
		slot: usize,
		span: u32,
		slots: &[Slot<T::Record>],
		height: u32,
		base: u128,
		threads: usize,
	) -> Result<(), Error> {
		let mut plan = Vec::new();
		Self::plan(slots, 0, slot, span, height, base, &mut plan);
		let low = below(height);
		let make = |pass: &mut Self, p: &Placed, threads: usize| -> Result<Child, Error> {
			let (part, at) = (&slots[p.from..p.to], base + ((p.slot as u128) << low));
			if fits::<T>(part, at) {
				pass.write_leaf(part, low + p.span, at, p.span)
			} else {
				pass.build(part, low, at, threads)
			}
		};
		if threads >= 2 && plan.len() >= 2 && slots.len() >= 8 * self.split {
			let workers = threads.min(plan.len());
			let next = AtomicUsize::new(0);
			let plan = &plan;
			let made: Vec<Made<_>> = std::thread::scope(|scope| {
				let handles: Vec<_> = (0..workers)
					.map(|_| {
						let mut pass = self.worker();
						let (next, make) = (&next, &make);
						scope.spawn(move || {
							let mut made = Vec::new();
							while let Some(p) = plan.get(next.fetch_add(1, Ordering::Relaxed)) {
								made.push((p.slot, make(&mut pass, p, threads / workers)));
							}
							((pass.count, pass.weight, pass.splits), pass.before, made)
						})
					})
					.collect();
				let joined = handles.into_iter().map(|h| h.join());
				joined
					.map(|made| made.expect("a pass does not panic"))
					.collect()
			});
			self.splits += 1;
			let mut all = Vec::with_capacity(plan.len());
			for (counts, before, part) in made {
				self.join(counts, before);
				all.extend(part);
			}
			all.sort_by_key(|m| m.0);
			for (k, child) in all {
				children[k] = child?;
			}
		} else {
			for p in &plan {
				children[p.slot] = make(self, p, threads)?;
			}
		}
		Ok(())
	}

	/// The part of `height` levels from `base` that holds `slots`, all of
	/// it written anew: a leaf if they fit one, else a node.
	fn build(
		&mut self,
		slots: &[Slot<T::Record>],
		height: u32,
		base: u128,
		threads: usize,
	) -> Result<Child, Error> {
		if slots.is_empty() {
			return Ok(Child::Empty);
		}
		if fits::<T>(slots, base) {
			return self.write_leaf(slots, height, base, 0);
		}
		// Keys differ, so a part of one key always fits.
		assert!(height > 0, "records of one key do not fit a page");
		let low = below(height);
		let top = height - low;
		let mut children = [Child::Empty; FANOUT];
		// The two halves of the node, each placed as it fits.
		let half = 1usize << (top - 1);
		let mid = slots.partition_point(|s| s.key < base + ((half as u128) << low));
		if top == 1 {
			// A node of two slots: each is a node or a leaf of its own.
			children[0] = self.build(&slots[..mid], low, base, threads)?;
			let at = base + (1u128 << low);
			children[1] = self.build(&slots[mid..], low, at, threads)?;
		} else {
			let (lower, upper) = slots.split_at(mid);
			self.place(&mut children, 0, top - 1, lower, height, base, threads)?;
			self.place(&mut children, half, top - 1, upper, height, base, threads)?;
		}
		self.write_node(&children, height, base)
	}

	/// Makes one leaf of the leaves in the `2^span` slots from `slot`,
	/// where a slot in `touched` is among them and their records are few
	/// enough; else looks at each half. If the whole node (`span` its
	/// every slot) becomes one leaf, that leaf is returned, to stand in
	/// the node's stead; else the slots are changed.
	fn compact(
		&mut self,
		children: &mut [Child; FANOUT],
		slot: usize,
		span: u32,
		touched: u32,
		height: u32,
		base: u128,
	) -> Result<Option<Child>, Error> {
		let run = slot..slot + (1 << span);
		if touched >> slot & ((1u32 << (1 << span)) - 1) == 0 {
			return Ok(None);
		}
		let (mut leaves, mut records, mut blocked) = (0, 0usize, false);
		for c in &children[run.clone()] {
			match c {
				Child::Empty => {}
				Child::Leaf { records: n, .. } => {
					leaves += 1;
					records += *n as usize;
				}
				Child::Node { .. } => blocked = true,
			}
		}
		let low = below(height);
		let top = height - low;
		let at = base + ((slot as u128) << low);
		if !blocked && records <= MERGE && (leaves >= 2 || (leaves == 1 && span == top)) {
			// Their records, in key order.
			let mut all: Vec<Slot<T::Record>> = Vec::with_capacity(records);
			let mut buf = [0u8; PAGE];
			let mut k = slot;
			while k < run.end {
				let child = children[k];
				if let Child::Leaf {
					page,
					records,
					live,
					expired,
					span: s,
					..
				} = child
				{
					let leaf_at = base + ((k as u128) << low);
					let payload = self.txn.read(page, &mut buf)?;
					let (covers, bits) = (low + s as u32, (live, expired));
					read_leaf::<T>(payload, leaf_at, covers, records, bits, &mut all)?;
				}
				k += 1 << span_of(child);
			}
			if fits::<T>(&all, at) {
				for c in &mut children[run] {
					if let Child::Leaf { page, .. } = *c {
						self.txn.free(page);
					}
					*c = Child::Empty;
				}
				if span == top {
					return self.write_leaf(&all, height, base, 0).map(Some);
				}
				children[slot] = self.write_leaf(&all, low + span, at, span)?;
				return Ok(None);
			}
		}
		if span > 0 {
			self.compact(children, slot, span - 1, touched, height, base)?;
			self.compact(
				children,
				slot + (1 << (span - 1)),
				span - 1,
				touched,
				height,
				base,
			)?;
		}
		Ok(None)
	}

	/// Sweeps the part `child` from the key the sweep has reached, while
	/// its budget lasts. Returns the part after it.
	fn sweep(
		&mut self,
		child: Child,
		height: u32,
		base: u128,
		sweep: &mut Sweep,
	) -> Result<Child, Error> {
		let last = last_key(base, height);
		if sweep.past(last) || sweep.budget == 0 {
			return Ok(child);
		}
		match child {
			Child::Empty => {
				sweep.reach(last);
				Ok(child)
			}
			// A leaf with no node above it.
			Child::Leaf { .. } => match self.sweep_leaf(child, height, base, sweep)? {
				Some(slots) => {
					let built = match fits::<T>(&slots, base) && !slots.is_empty() {
						true => self.write_leaf_as(&slots, base, 0, child.part()),
						false => self.build(&slots, height, base, 1),
					};
					self.slots = slots;
					built
				}
				None => Ok(child),
			},
			Child::Node { page, .. } => {
				let mut children = load_node(self.txn, page, height)?;
				let low = below(height);
				let top = height - low;
				let mut touched = 0u32;
				let mut k = 0;
				while k < 1 << top {
					let (c, span) = (children[k], span_of(children[k]));
					let at = base + ((k as u128) << low);
					match c {
						Child::Leaf { .. } => {
							if let Some(slots) = self.sweep_leaf(c, low + span, at, sweep)? {
								children[k] = Child::Empty;
								// (Where what is left is one leaf in the same
								// place, its hash is the one it had.)
								let placed = match fits::<T>(&slots, at) && !slots.is_empty() {
									true => {
										self.write_leaf_as(&slots, at, span, c.part()).map(|leaf| {
											children[k] = leaf;
										})
									}
									false => {
										self.place(&mut children, k, span, &slots, height, base, 1)
									}
								};
								self.slots = slots;
								placed?;
								touched |= 1 << k;
							}
						}
						_ => {
							let swept = self.sweep(c, low, at, sweep)?;
							touched |= ((swept != c) as u32) << k;
							children[k] = swept;
						}
					}
					k += 1 << span;
				}
				// Swept to its end, a node's leaves that have thinned are
				// made fewer, and a node thinned to one page becomes it.
				if sweep.past(last) {
					let before = children;
					if let Some(leaf) =
						self.compact(&mut children, 0, top, u32::MAX, height, base)?
					{
						self.txn.free(page);
						return Ok(leaf);
					}
					touched |= (before != children) as u32;
				}
				if touched == 0 {
					return Ok(child);
				}
				self.txn.free(page);
				if children.iter().all(|c| *c == Child::Empty) {
					return Ok(Child::Empty);
				}
				self.write_node(&children, height, base)
			}
		}
	}

	/// Looks at one leaf (of `height` levels from `base`) for the sweep.
	/// If what has expired in it is to be let go, its page is freed and
	/// the rest of its records are returned (none, if there is no rest),
	/// to be written anew by the caller; else none, and the leaf stands.
	fn sweep_leaf(
		&mut self,
		child: Child,
		height: u32,
		base: u128,
		sweep: &mut Sweep,
	) -> Result<Option<Vec<Slot<T::Record>>>, Error> {
		let Child::Leaf {
			page,
			records,
			live,
			expired,
			..
		} = child
		else {
			return Ok(None);
		};
		let last = last_key(base, height);
		if sweep.past(last) || sweep.budget == 0 {
			return Ok(None);
		}
		sweep.budget = sweep.budget.saturating_sub(records as usize);
		sweep.reach(last);
		// Enough has expired to be worth a page: or all of it has.
		let gone = expired.count_ones();
		if gone == 0 || (gone * SHED < records as u32 && gone < records as u32) {
			return Ok(None);
		}
		let mut slots = std::mem::take(&mut self.slots);
		slots.clear();
		if gone < records as u32 {
			let mut buf = [0u8; PAGE];
			read_leaf::<T>(
				self.txn.read(page, &mut buf)?,
				base,
				height,
				records,
				(live, expired),
				&mut slots,
			)?;
			slots.retain(|s| !s.expired);
		}
		self.txn.free(page);
		Ok(Some(slots))
	}
}

/// The trie of root `root` after `edits`, as [`Options::default`] has
/// it.
pub fn update<T: Tree, B: Backend>(
	txn: &Txn<'_, B>,
	root: Child,
	edits: Edits<'_, T>,
) -> Result<Updated, Error> {
	update_with(txn, root, edits, Options::default())
}

/// [`update`], made as `options` say. What it makes does not go by how
/// many threads it is split among. A change that cannot be made is
/// refused ([`Tree::refuse`]), and the transaction is then to be dropped.
pub fn update_with<T: Tree, B: Backend>(
	txn: &Txn<'_, B>,
	root: Child,
	edits: Edits<'_, T>,
	options: Options,
) -> Result<Updated, Error> {
	edits.check()?;
	if let Some(level) = options.keep {
		assert!(
			level < T::HEIGHT,
			"parts are kept at a level below the root's"
		);
		assert!(
			edits.truncate.is_none(),
			"a pass that takes a tail away keeps nothing"
		);
	}
	let mut pass = Pass::<T, B>::new(txn, options.split.max(1), options.keep);
	let edits = edits.within(0, T::HEIGHT);
	let root = pass.update(root, T::HEIGHT, 0, edits, options.threads.max(1))?;
	let mut before = pass.before;
	before.sort_unstable_by_key(|b| b.0);
	Ok(Updated {
		root,
		count: pass.count,
		weight: pass.weight,
		before,
		splits: pass.splits,
	})
}

/// Sweeps part of the trie: from the key `from`, looks at leaves that
/// hold up to `budget` records in all, and lets go of what has expired in
/// them if it is an eighth of the leaf or more ([`SHED`]); and where
/// leaves have thinned, makes fewer of them. Returns the root, whose hash
/// is as it was, and the key to go on from: none once the end is
/// reached.
pub fn sweep<T: Tree, B: Backend>(
	txn: &Txn<'_, B>,
	root: Child,
	from: u128,
	budget: usize,
) -> Result<(Child, Option<u128>), Error> {
	let mut pass = Pass::<T, B>::new(txn, SPLIT, None);
	let mut state = Sweep {
		from,
		ended: false,
		budget,
	};
	let swept = pass.sweep(root, T::HEIGHT, 0, &mut state)?;
	debug_assert_eq!(swept.part(), root.part(), "a sweep changes no hash");
	let ended = state.ended || state.from > last_key(0, T::HEIGHT);
	Ok((swept, (!ended).then_some(state.from)))
}

/// The children of the node in `page`, of `height` levels.
pub fn load_node(
	pages: &impl ReadPages,
	page: Extent,
	height: u32,
) -> Result<[Child; FANOUT], Error> {
	let mut buf = [0u8; PAGE];
	read_node(pages.read_page(page, &mut buf)?, height)
}

/// The records of the leaf `child`, of `height` levels from `base`; none
/// if it is not a leaf.
pub fn load_leaf<T: Tree>(
	pages: &impl ReadPages,
	child: Child,
	height: u32,
	base: u128,
) -> Result<Vec<Slot<T::Record>>, Error> {
	let Child::Leaf {
		page,
		records,
		live,
		expired,
		..
	} = child
	else {
		return Ok(Vec::new());
	};
	let mut slots = Vec::with_capacity(records as usize);
	let mut buf = [0u8; PAGE];
	read_leaf::<T>(
		pages.read_page(page, &mut buf)?,
		base,
		height,
		records,
		(live, expired),
		&mut slots,
	)?;
	Ok(slots)
}

/// A step of the way down to a key.
pub enum Step<'a, T: Tree> {
	/// A node of `height` levels from `base`, and its children.
	Node {
		height: u32,
		base: u128,
		children: &'a [Child; FANOUT],
	},
	/// The leaf that the way ends in, of `height` levels from `base`, and
	/// its records.
	Leaf {
		height: u32,
		base: u128,
		slots: &'a [Slot<T::Record>],
	},
	/// The empty part that the way ends in.
	Empty { height: u32, base: u128 },
}

/// Whether `key` is one that the tree has: refused if not.
fn within<T: Tree>(key: u128) -> Result<(), Error> {
	match key <= last_key(0, T::HEIGHT) {
		true => Ok(()),
		false => Err(T::refuse(key, Fault::Outside)),
	}
}

/// Goes down from `root` to `key`, calling `f` with each step.
pub fn walk_to<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	key: u128,
	f: &mut dyn FnMut(Step<'_, T>),
) -> Result<(), Error> {
	within::<T>(key)?;
	let (mut child, mut height, mut base) = (root, T::HEIGHT, 0u128);
	loop {
		match child {
			Child::Empty => {
				f(Step::Empty { height, base });
				return Ok(());
			}
			Child::Node { page, .. } => {
				let children = load_node(pages, page, height)?;
				f(Step::Node {
					height,
					base,
					children: &children,
				});
				let low = below(height);
				let (k, span) = group_of(&children, height, ((key - base) >> low) as usize);
				child = children[k];
				base += (k as u128) << low;
				height = low + span;
			}
			Child::Leaf { .. } => {
				let slots = load_leaf::<T>(pages, child, height, base)?;
				f(Step::Leaf {
					height,
					base,
					slots: &slots,
				});
				return Ok(());
			}
		}
	}
}

/// The record at `key`, and whether it is live; none if none is kept.
pub fn get<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	key: u128,
) -> Result<Option<(T::Record, bool)>, Error> {
	let mut found = None;
	walk_to::<T>(pages, root, key, &mut |step| {
		if let Step::Leaf { slots, .. } = step {
			found = slots
				.iter()
				.find(|s| s.key == key)
				.map(|s| (s.record, s.live));
		}
	})?;
	Ok(found)
}

/// The way up from `key`: its leaf ([`EMPTY`] if no live record is
/// there), and the hashes beside the way, the lowest first, as
/// [`crate::tree::Tree::beside`] gives them; with which
/// [`crate::tree::climb`] comes to the root.
pub fn path<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	key: u128,
) -> Result<(Digest, Vec<Digest>), Error> {
	let empty = T::empty();
	let mut beside = vec![EMPTY; T::HEIGHT as usize];
	let mut leaf = EMPTY;
	walk_to::<T>(pages, root, key, &mut |step| match step {
		// Nothing below: the hashes beside are those of empty parts.
		Step::Empty { height, .. } => {
			for (level, hash) in beside[..height as usize].iter_mut().enumerate() {
				*hash = *empty.at(level as u32);
			}
		}
		// From the level of the child that the key is under up to the
		// node's own: below that they are the child's.
		Step::Node {
			height,
			base,
			children,
		} => {
			let low = below(height);
			let levels = levels::<T>(children, height, base);
			let (_, span) = group_of(children, height, ((key - base) >> low) as usize);
			for up in span..height - low {
				let level = low + up;
				let other = shr(key, level) ^ 1;
				beside[level as usize] = levels.find(up, other).unwrap_or(*empty.at(level));
			}
		}
		Step::Leaf { height, slots, .. } => {
			let mut leaves = [(0u128, EMPTY); LEAF_RECORDS];
			let mut n = 0;
			for s in slots.iter().filter(|s| s.live) {
				leaves[n] = (s.key, T::leaf(s.key, &s.record));
				if s.key == key {
					leaf = leaves[n].1;
				}
				n += 1;
			}
			let way = Some((key, &mut beside[..height as usize]));
			sparse::root_with_path(empty, 0, height, &mut leaves[..n], way);
		}
	})?;
	Ok((leaf, beside))
}

/// A part of the way down to some of the keys of [`ways`]: a child, of
/// `height` levels from `base`, and the keys under it, by where they are
/// among all of them.
struct Down {
	child: Child,
	height: u32,
	base: u128,
	keys: Range<usize>,
}

/// A part of the way down as it is gone through, with its page: what is
/// found of its keys, and the parts under it that the way goes on to.
struct Going<'a, R> {
	down: Down,
	page: &'a [u8],
	found: &'a mut [Option<(R, bool)>],
	/// The hashes beside the ways up from its keys, one way after
	/// another: none, if they are not wanted.
	ways: &'a mut [Digest],
	next: Vec<Down>,
	failed: Option<Error>,
}

/// How few parts of the way down a thread is begun for: a leaf is some
/// hundred hashes.
const WAYS_LEAST: usize = 16;

/// What is kept at each of `keys`, which ascend, and whether it is live;
/// and if `beside`, the hashes beside the way up from each: as [`get`]
/// and [`path`] give them a key at a time, but all in one walk down.
/// Each page on the ways is read once, all of those of a level side by
/// side ([`ReadPages::read_pages`]); and the hashes of each node and
/// leaf are made once for all the keys under it, on as many threads as
/// there are.
pub fn ways<T: Tree>(
	pages: &(impl ReadPages + Sync),
	root: Child,
	keys: &[u128],
	beside: bool,
) -> Result<Reads<T::Record>, Error> {
	if let Some(at) = keys.windows(2).position(|two| two[0] >= two[1]) {
		return Err(T::refuse(keys[at + 1], Fault::Order));
	}
	if let Some(last) = keys.last() {
		within::<T>(*last)?;
	}
	// (The ways in one piece, a tree's height of hashes to each key.)
	let high = T::HEIGHT as usize;
	let mut all = Reads::of(keys.len(), high, beside);
	let mut level = match keys.is_empty() {
		true => Vec::new(),
		false => vec![Down {
			child: root,
			height: T::HEIGHT,
			base: 0,
			keys: 0..keys.len(),
		}],
	};
	while !level.is_empty() {
		// The pages of the level, read side by side.
		let paged: Vec<Extent> = level.iter().filter_map(|down| down.child.page()).collect();
		let mut bufs = vec![0u8; paged.len() * PAGE];
		let mut asked: Vec<(Extent, &mut [u8])> =
			paged.iter().copied().zip(bufs.chunks_mut(PAGE)).collect();
		pages.read_pages(&mut asked)?;
		drop(asked);
		// Each part of the way with its page and its keys' share of what
		// is found: the parts' keys are apart, and in their order.
		let mut raw = paged.iter().zip(bufs.chunks(PAGE));
		let (mut rest, mut rest_ways) = all.parts();
		let mut from = 0;
		let each = if beside { high } else { 0 };
		let mut going = Vec::with_capacity(level.len());
		for down in level {
			let page = match down.child.page() {
				Some(_) => {
					let (e, raw) = raw.next().expect("a page for each part that has one");
					e.payload(raw)?
				}
				None => &[],
			};
			let (before, count) = (down.keys.start - from, down.keys.len());
			let (_, after) = std::mem::take(&mut rest).split_at_mut(before);
			let (own, after) = after.split_at_mut(count);
			let (_, ways_after) = std::mem::take(&mut rest_ways).split_at_mut(before * each);
			let (own_ways, ways_after) = ways_after.split_at_mut(count * each);
			(rest, rest_ways, from) = (after, ways_after, down.keys.end);
			going.push(Going {
				down,
				page,
				found: own,
				ways: own_ways,
				next: Vec::new(),
				failed: None,
			});
		}
		par::chunks(&mut going, 1, WAYS_LEAST, |_, part| {
			// (What a leaf's page says, read into the same room for each
			// leaf of the part: and not into room of its own for every
			// leaf that is gone through, of which a full block has tens
			// of thousands.)
			let mut slots = Vec::new();
			for going in part {
				going.failed = go_down::<T>(going, keys, &mut slots).err();
			}
		});
		level = Vec::new();
		for going in going {
			if let Some(err) = going.failed {
				return Err(err);
			}
			level.extend(going.next);
		}
	}
	Ok(all)
}

/// Goes through one part of the way down of [`ways`]: what its page
/// says of its keys is put in what is found of them, and the parts under
/// it that the way goes on to are noted.
fn go_down<T: Tree>(
	going: &mut Going<'_, T::Record>,
	keys: &[u128],
	slots: &mut Vec<Slot<T::Record>>,
) -> Result<(), Error> {
	let empty = T::empty();
	let (child, height, base) = (going.down.child, going.down.height, going.down.base);
	let from = going.down.keys.start;
	let under = &keys[going.down.keys.clone()];
	let beside = !going.ways.is_empty();
	let high = T::HEIGHT as usize;
	match child {
		// Nothing below: the hashes beside are those of empty parts.
		Child::Empty => {
			for way in going.ways.chunks_mut(high) {
				for (level, hash) in way[..height as usize].iter_mut().enumerate() {
					*hash = *empty.at(level as u32);
				}
			}
		}
		// As in [`path`]: from the level of the child that a key is under
		// up to the node's own, of the node's levels, made once.
		Child::Node { .. } => {
			let children = read_node(going.page, height)?;
			let low = below(height);
			let levels = beside.then(|| levels::<T>(&children, height, base));
			for (at, key) in under.iter().enumerate() {
				let (k, span) = group_of(&children, height, ((key - base) >> low) as usize);
				let way = going.ways.chunks_mut(high).nth(at);
				if let (Some(levels), Some(way)) = (&levels, way) {
					for up in span..height - low {
						let level = low + up;
						let other = shr(*key, level) ^ 1;
						way[level as usize] = levels.find(up, other).unwrap_or(*empty.at(level));
					}
				}
				// The keys under one child are one after another.
				let (at, base) = (from + at, base + ((k as u128) << low));
				match going.next.last_mut() {
					Some(next) if next.base == base && next.keys.end == at => {
						next.keys.end = at + 1
					}
					_ => going.next.push(Down {
						child: children[k],
						height: low + span,
						base,
						keys: at..at + 1,
					}),
				}
			}
		}
		// As in [`path`], but the leaf's hashes are made once, and each
		// level's lifted once, for all of its keys.
		Child::Leaf {
			records,
			live,
			expired,
			..
		} => {
			slots.clear();
			read_leaf::<T>(going.page, base, height, records, (live, expired), slots)?;
			for (key, read) in under.iter().zip(going.found.iter_mut()) {
				let at = slots.binary_search_by_key(key, |slot| slot.key).ok();
				*read = at.map(|at| (slots[at].record, slots[at].live));
			}
			if !beside {
				return Ok(());
			}
			let mut parts = [(0u128, EMPTY); LEAF_RECORDS];
			let mut n = 0;
			for slot in slots.iter().filter(|slot| slot.live) {
				parts[n] = (slot.key, T::leaf(slot.key, &slot.record));
				n += 1;
			}
			for level in 0..height {
				for (key, way) in under.iter().zip(going.ways.chunks_mut(high)) {
					let other = shr(*key, level) ^ 1;
					let hash = match parts[..n].binary_search_by_key(&other, |part| part.0) {
						Ok(at) => parts[at].1,
						Err(_) => *empty.at(level),
					};
					way[level as usize] = hash;
				}
				n = sparse::level_up(empty, level, &mut parts[..n]);
			}
		}
	}
	Ok(())
}

/// The hash of the part at `level` whose place there is `place`, as
/// [`crate::tree::Tree`] has it: of an empty part, if nothing in it is
/// live. Any level, from the leaves' to the root's.
pub fn part<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	level: u32,
	place: u128,
) -> Result<Digest, Error> {
	assert!(level <= T::HEIGHT, "a level that the tree has not");
	let from = shl(place, level);
	if shr(place, T::HEIGHT - level) != 0 {
		return Err(T::refuse(place, Fault::Outside));
	}
	let empty = T::empty();
	let (mut child, mut height, mut base) = (root, T::HEIGHT, 0u128);
	loop {
		if height == level {
			return Ok(child.part().unwrap_or(*empty.at(level)));
		}
		match child {
			Child::Empty => return Ok(*empty.at(level)),
			// A leaf over more than the part: of those of its records that
			// are in it.
			Child::Leaf { .. } => {
				let slots = load_leaf::<T>(pages, child, height, base)?;
				let last = last_key(from, level);
				let a = slots.partition_point(|s| s.key < from);
				let b = slots.partition_point(|s| s.key <= last);
				return Ok(leaf_part::<T>(&slots[a..b], level).unwrap_or(*empty.at(level)));
			}
			Child::Node { page, .. } => {
				let children = load_node(pages, page, height)?;
				let low = below(height);
				let (k, span) = group_of(&children, height, ((from - base) >> low) as usize);
				// The part is above the child that its first key is under,
				// and within the node: of the node's levels.
				if level > low + span {
					let levels = levels::<T>(&children, height, base);
					return Ok(levels.find(level - low, place).unwrap_or(*empty.at(level)));
				}
				(child, height, base) = (children[k], low + span, base + ((k as u128) << low));
			}
		}
	}
}

/// Calls `f` with the hash of every part at `level` that is not empty,
/// in key order: its place there, and its hash. Any level, from the
/// leaves' to the root's. Reads the nodes above the level, and the
/// leaves that are over more than one such part.
pub fn parts_at<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	level: u32,
	f: &mut dyn FnMut(u128, Digest),
) -> Result<(), Error> {
	fn walk<T: Tree>(
		pages: &impl ReadPages,
		child: Child,
		height: u32,
		base: u128,
		level: u32,
		f: &mut dyn FnMut(u128, Digest),
	) -> Result<(), Error> {
		match child {
			Child::Empty => Ok(()),
			_ if height == level => {
				if let Some(part) = child.part() {
					f(shr(base, level), part);
				}
				Ok(())
			}
			// A leaf over several of them: each from its own records.
			Child::Leaf { .. } => {
				let slots = load_leaf::<T>(pages, child, height, base)?;
				for group in slots.chunk_by(|a, b| shr(a.key, level) == shr(b.key, level)) {
					if let Some(part) = leaf_part::<T>(group, level) {
						f(shr(group[0].key, level), part);
					}
				}
				Ok(())
			}
			Child::Node { page, .. } => {
				let children = load_node(pages, page, height)?;
				let low = below(height);
				if level <= low {
					for (k, c) in children.iter().enumerate() {
						let at = base + ((k as u128) << low);
						walk::<T>(pages, *c, low + span_of(*c), at, level, f)?;
					}
					return Ok(());
				}
				// The level is within the node: the parts that its levels
				// lift to it, and those of the leaves that cover more than
				// one part there, which no level has, in their order.
				let up = level - low;
				let levels = levels::<T>(&children, height, base);
				let mut lifted = levels.at(up).iter().peekable();
				for (k, c) in children.iter().enumerate() {
					if span_of(*c) <= up {
						continue;
					}
					let at = base + ((k as u128) << low);
					while let Some((place, hash)) = lifted.next_if(|p| p.0 < shr(at, level)) {
						f(*place, *hash);
					}
					walk::<T>(pages, *c, low + span_of(*c), at, level, f)?;
				}
				lifted.for_each(|(place, hash)| f(*place, *hash));
				Ok(())
			}
		}
	}
	assert!(level <= T::HEIGHT, "a level that the tree has not");
	walk::<T>(pages, root, T::HEIGHT, 0, level, f)
}

/// Calls `f` with every record kept whose key is from `from` to `last`,
/// both counted, in key order, while it says to go on: its key, the
/// record and whether it is live. Returns whether it was stopped.
fn scan<T: Tree>(
	pages: &impl ReadPages,
	child: Child,
	height: u32,
	base: u128,
	(from, last): (u128, u128),
	f: &mut dyn FnMut(u128, &T::Record, bool) -> bool,
) -> Result<bool, Error> {
	if last_key(base, height) < from || base > last {
		return Ok(false);
	}
	match child {
		Child::Empty => Ok(false),
		Child::Leaf { .. } => {
			for s in load_leaf::<T>(pages, child, height, base)? {
				if (from..=last).contains(&s.key) && !f(s.key, &s.record, s.live) {
					return Ok(true);
				}
			}
			Ok(false)
		}
		Child::Node { page, .. } => {
			let children = load_node(pages, page, height)?;
			let low = below(height);
			for (k, c) in children.iter().enumerate() {
				let at = base + ((k as u128) << low);
				if scan::<T>(pages, *c, low + span_of(*c), at, (from, last), f)? {
					return Ok(true);
				}
			}
			Ok(false)
		}
	}
}

/// Calls `f` with every record kept whose key is from `from` to `last`,
/// both counted, in key order: its key, the record, and whether it is
/// live. Only the pages that hold such keys, and those above them, are
/// read.
pub fn range<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	from: u128,
	last: u128,
	f: &mut dyn FnMut(u128, &T::Record, bool),
) -> Result<(), Error> {
	let mut each = |key: u128, record: &T::Record, live: bool| {
		f(key, record, live);
		true
	};
	scan::<T>(pages, root, T::HEIGHT, 0, (from, last), &mut each).map(|_| ())
}

/// As [`range`], for as long as `f` says to go on: what is after the
/// record at which it says to stop is not read.
pub fn range_while<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	from: u128,
	last: u128,
	f: &mut dyn FnMut(u128, &T::Record, bool) -> bool,
) -> Result<(), Error> {
	scan::<T>(pages, root, T::HEIGHT, 0, (from, last), f).map(|_| ())
}

/// Calls `f` with every record kept, in key order: its key, the record,
/// and whether it is live.
pub fn for_each<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	f: &mut dyn FnMut(u128, &T::Record, bool),
) -> Result<(), Error> {
	range::<T>(pages, root, 0, u128::MAX, f)
}

/// Calls `f` with every record kept in the part at `level` whose place
/// there is `place`, in key order: its key, the record, and whether it
/// is live.
pub fn for_each_in<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	level: u32,
	place: u128,
	f: &mut dyn FnMut(u128, &T::Record, bool),
) -> Result<(), Error> {
	let from = shl(place, level);
	range::<T>(pages, root, from, last_key(from, level), f)
}

/// The least key kept, live or dead, that is `from` or after it.
pub fn next_key<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	from: u128,
) -> Result<Option<u128>, Error> {
	let mut found = None;
	let mut first = |key: u128, _: &T::Record, _: bool| {
		found = Some(key);
		false
	};
	scan::<T>(pages, root, T::HEIGHT, 0, (from, u128::MAX), &mut first)?;
	Ok(found)
}

/// Calls `f` with every page of the trie under `root`, nodes and leaves.
/// Reads the nodes, and not the leaves.
pub fn each_page<T: Tree>(
	pages: &impl ReadPages,
	root: Child,
	f: &mut dyn FnMut(Extent),
) -> Result<(), Error> {
	fn under(
		pages: &impl ReadPages,
		child: Child,
		height: u32,
		f: &mut dyn FnMut(Extent),
	) -> Result<(), Error> {
		if let Some(page) = child.page() {
			f(page);
		}
		if let Child::Node { page, .. } = child {
			for c in load_node(pages, page, height)? {
				under(pages, c, below(height), f)?;
			}
		}
		Ok(())
	}
	under(pages, root, T::HEIGHT, f)
}

/// Marks every page of the trie in `file`'s map of free space, as is to
/// be done when the file is opened. Reads the nodes and not the leaves,
/// and reads them many at a time: a large trie has millions.
pub fn mark<T: Tree, B: Backend>(file: &PageFile<B>, root: Child) -> Result<(), Error> {
	/// How many nodes are read together.
	const BATCH: usize = 1024;
	/// What a node's page is read into.
	const NODE: usize = Extent::units_for(NODE_BYTES) as usize * UNIT;
	// Nodes still to read, the deepest last: taken from the end, so that
	// the list stays short however many nodes there are.
	let mut todo: Vec<(Extent, u32)> = Vec::new();
	let see = |child: Child, height: u32, todo: &mut Vec<(Extent, u32)>| -> Result<(), Error> {
		match child {
			Child::Empty => Ok(()),
			Child::Leaf { page, .. } => file.mark(page),
			Child::Node { page, .. } => {
				todo.push((page, height));
				file.mark(page)
			}
		}
	};
	see(root, T::HEIGHT, &mut todo)?;
	let mut bufs = vec![0u8; BATCH * NODE];
	while !todo.is_empty() {
		let batch: Vec<(Extent, u32)> = todo.split_off(todo.len().saturating_sub(BATCH));
		let mut reads: Vec<(Extent, &mut [u8])> = batch
			.iter()
			.zip(bufs.chunks_mut(NODE))
			.map(|((e, _), buf)| (*e, buf))
			.collect();
		file.read_many(&mut reads)?;
		for ((e, height), buf) in batch.iter().zip(bufs.chunks(NODE)) {
			for c in read_node(e.payload(buf)?, *height)? {
				see(c, below(*height), &mut todo)?;
			}
		}
	}
	Ok(())
}

/// Frees every page of the trie under `root`: the tree is no more. The
/// nodes are read, and the leaves are not.
pub fn free<T: Tree, B: Backend>(txn: &Txn<'_, B>, root: Child) -> Result<(), Error> {
	let mut all = Vec::new();
	each_page::<T>(txn, root, &mut |page| all.push(page))?;
	all.into_iter().for_each(|page| txn.free(page));
	Ok(())
}

/// The tree of the chain's outputs ([`crate::outputs`]): keyed by
/// position, of [`outputs::HEIGHT`] levels, with an output's leaf
/// ([`outputs::Record::leaf`]) at its position while it is not spent. A
/// spent output is a dead record; what it weighs is its amount.
pub struct OutputTree;

impl Tree for OutputTree {
	const HEIGHT: u32 = outputs::HEIGHT as u32;
	const DOMAIN: Domain = Domain::Outputs;
	type Key = u64;
	type Record = outputs::Record;

	fn record_len(_: &outputs::Record) -> usize {
		outputs::Record::BYTES
	}

	fn write_record(r: &outputs::Record, out: &mut Vec<u8>) {
		out.extend_from_slice(&r.to_bytes());
	}

	fn read_record(b: &[u8]) -> Result<(outputs::Record, &[u8]), Error> {
		let (record, rest) = b
			.split_at_checked(outputs::Record::BYTES)
			.ok_or_else(corrupt)?;
		Ok((
			outputs::Record::from_bytes(record).ok_or_else(corrupt)?,
			rest,
		))
	}

	fn leaf(_: u128, r: &outputs::Record) -> Digest {
		r.leaf()
	}

	fn weight(r: &outputs::Record) -> u64 {
		r.amount
	}
}

/// The tree of the names ([`crate::names`]): keyed by a name's place
/// ([`Name::place`]), of [`name::HEIGHT`] levels, with the hash of its
/// record ([`name::Record::hash`]) at its place. A record is kept as the
/// name's characters, with how many there are first, and then the owner,
/// the value and the bytes.
pub struct NameTree;

impl Tree for NameTree {
	const HEIGHT: u32 = name::HEIGHT as u32;
	const DOMAIN: Domain = Domain::Names;
	type Key = u128;
	type Record = name::Record;

	fn record_len(r: &name::Record) -> usize {
		1 + r.name.len() + 3 * 32
	}

	fn write_record(r: &name::Record, out: &mut Vec<u8>) {
		let len = r.name.len();
		out.push(len as u8);
		out.extend_from_slice(&r.name.bytes()[..len]);
		for part in [&r.owner, &r.value, &r.memo] {
			out.extend_from_slice(part);
		}
	}

	fn read_record(b: &[u8]) -> Result<(name::Record, &[u8]), Error> {
		let (&len, b) = b.split_first().ok_or_else(corrupt)?;
		let len = len as usize;
		if len > MOST {
			return Err(corrupt());
		}
		let (chars, b) = b.split_at_checked(len).ok_or_else(corrupt)?;
		let mut held = [0u8; MOST];
		held[..len].copy_from_slice(chars);
		let name = Name::from_bytes(&held)
			.filter(|name| name.len() == len)
			.ok_or_else(corrupt)?;
		let (rest, b) = b.split_at_checked(3 * 32).ok_or_else(corrupt)?;
		let part = |at: usize| -> Digest { rest[32 * at..][..32].try_into().unwrap() };
		let record = name::Record {
			name,
			owner: part(0),
			value: part(1),
			memo: part(2),
		};
		Ok((record, b))
	}

	fn leaf(_: u128, r: &name::Record) -> Digest {
		r.hash()
	}
}

#[cfg(test)]
mod test {
	use crate::backend::Backend;
	use crate::error::{Code, Error};
	use crate::hash::Digest;
	use crate::name::{self, Name};
	use crate::names::Names;
	use crate::outputs::{self, Outputs};
	use crate::pagefile::{Extent, HEADER_UNITS, PageFile, ReadPages};
	use crate::pagetest::{Lost, MemBackend, Rng};
	use crate::pagetrie::{
		BITS, CHILD_BYTES, Child, Edits, LEAF_RECORDS, NameTree, Options, OutputTree, SPLIT, Tree,
		Updated, below, each_page, for_each, for_each_in, get, last_key, load_node, mark, next_key,
		part, parts_at, path, range, read_node, root_hash, shr, span_of, sweep, update_with, ways,
	};
	use crate::tree::{self, EMPTY, Read, climb};
	use std::collections::{BTreeMap, BTreeSet};

	/// Each record kept, by its key, and whether it is live.
	type Model<R> = BTreeMap<u128, (R, bool)>;

	fn digest(rng: &mut Rng) -> Digest {
		let mut d = [0u8; 32];
		for eight in d.chunks_exact_mut(8) {
			eight.copy_from_slice(&rng.next_u64().to_le_bytes());
		}
		d
	}

	fn output(rng: &mut Rng) -> outputs::Record {
		let n = rng.next_u64();
		outputs::Record {
			commitment: digest(rng),
			memo: [n as u8; 20],
			amount: n % 5000,
			made: (n >> 32) as u32 % 1000,
		}
	}

	/// A name's record, of a name of some length, at its place.
	fn named(rng: &mut Rng) -> (u128, name::Record) {
		let n = rng.next_u64();
		let prefix = &"a_name_of_some_length"[..(n % 18) as usize];
		let record = name::Record {
			name: Name::new(&format!("{prefix}{:x}", n >> 8)).unwrap(),
			owner: digest(rng),
			value: digest(rng),
			memo: digest(rng),
		};
		(record.name.place(), record)
	}

	/// One thread, and the split as it is.
	fn one() -> Options {
		Options {
			threads: 1,
			split: SPLIT,
			keep: None,
		}
	}

	/// The trie's root, as the root record of `file` has it.
	fn root_of<B: Backend>(file: &PageFile<B>) -> Result<Child, Error> {
		let root = file.root();
		match root.payload().is_empty() {
			true => Ok(Child::Empty),
			false => Ok(Child::read(root.payload())?.0),
		}
	}

	/// A pass of `edits` over the trie of `file`, committed.
	fn commit<T: Tree, B: Backend>(
		file: &PageFile<B>,
		edits: Edits<'_, T>,
		options: Options,
	) -> Result<Updated, Error> {
		let txn = file.begin()?;
		let done = update_with::<T, B>(&txn, root_of(file)?, edits, options)?;
		let mut out = Vec::new();
		done.root.write(&mut out);
		assert!(out.len() <= CHILD_BYTES);
		txn.commit(&out)?;
		Ok(done)
	}

	/// The tree of hashes of the live records of `model`.
	fn tree_of<T: Tree>(model: &Model<T::Record>) -> tree::Tree {
		let mut tree = tree::Tree::new(T::HEIGHT as usize, T::DOMAIN);
		for (key, (record, live)) in model {
			if *live {
				tree.put(*key, T::leaf(*key, record));
			}
		}
		tree
	}

	/// What the trie holds.
	fn contents<T: Tree>(pages: &impl ReadPages, root: Child) -> Model<T::Record> {
		let mut all = Model::new();
		for_each::<T>(pages, root, &mut |key, record, live| {
			assert!(all.insert(key, (*record, live)).is_none());
		})
		.unwrap();
		all
	}

	/// The trie of `file` holds what `model` does, has the root `hash`,
	/// and reaches every page that is in use, and no other.
	fn check<T: Tree, B: Backend>(file: &PageFile<B>, model: &Model<T::Record>, hash: &Digest) {
		let root = root_of(file).unwrap();
		assert_eq!(root_hash::<T>(&root), *hash);
		check_pages::<T, B>(file, model);
	}

	/// The trie of `file` holds what `model` does, and reaches every page
	/// that is in use, and no other.
	fn check_pages<T: Tree, B: Backend>(file: &PageFile<B>, model: &Model<T::Record>) {
		let root = root_of(file).unwrap();
		assert_eq!(contents::<T>(file, root), *model);
		let mut units = 0;
		each_page::<T>(file, root, &mut |e| units += e.units as u64).unwrap();
		assert_eq!(
			file.space().0,
			HEADER_UNITS + units,
			"the trie's pages are those in use"
		);
	}

	/// The trie's hashes are the tree's: the ways up from `keys`, the
	/// parts over them at `levels`, and all of the parts at `whole`.
	fn check_hashes<T: Tree>(
		pages: &impl ReadPages,
		root: Child,
		tree: &tree::Tree,
		keys: &[u128],
		(levels, whole): (&[u32], &[u32]),
	) {
		let empty = T::empty();
		for key in keys {
			let (leaf, beside) = path::<T>(pages, root, *key).unwrap();
			assert_eq!(
				(leaf, &beside),
				(tree.leaf(*key), &tree.beside(*key)),
				"key {key}"
			);
			assert_eq!(climb(T::DOMAIN, &leaf, *key, &beside), tree.root());
			for level in levels.iter().copied() {
				let place = shr(*key, level);
				let want = tree
					.kept_at(level as usize, place)
					.unwrap_or(*empty.at(level));
				assert_eq!(
					part::<T>(pages, root, level, place).unwrap(),
					want,
					"key {key} at {level}"
				);
			}
		}
		for level in whole {
			let mut got = Vec::new();
			parts_at::<T>(pages, root, *level, &mut |place, hash| {
				got.push((place, hash))
			})
			.unwrap();
			let want: Vec<(u128, Digest)> = tree
				.parts()
				.filter(|((l, _), _)| *l == *level as usize)
				.map(|((_, place), hash)| (place, hash))
				.collect();
			assert_eq!(got, want, "the parts at {level}");
		}
	}

	/// A page of the trie as it is, less where it lies: so that two tries
	/// can be held to be the same.
	#[derive(Debug, PartialEq)]
	struct Seen {
		height: u32,
		base: u128,
		child: Child,
		bytes: Vec<u8>,
	}

	fn shape<T: Tree>(
		pages: &impl ReadPages,
		child: Child,
		height: u32,
		base: u128,
		out: &mut Vec<Seen>,
	) {
		let mut bytes = Vec::new();
		let mut seen = child;
		match &mut seen {
			Child::Empty => return,
			Child::Node { page, .. } => {
				let children = load_node(pages, *page, height).unwrap();
				let low = below(height);
				for (k, c) in children.iter().enumerate() {
					shape::<T>(
						pages,
						*c,
						low + span_of(*c),
						base + ((k as u128) << low),
						out,
					);
				}
				*page = Extent { start: 0, units: 1 };
			}
			Child::Leaf { page, .. } => {
				let mut buf = vec![0u8; page.bytes()];
				bytes = pages.read_page(*page, &mut buf).unwrap().to_vec();
				*page = Extent { start: 0, units: 1 };
			}
		}
		out.push(Seen {
			height,
			base,
			child: seen,
			bytes,
		});
	}

	/// The leaves of the trie: the height of each, and how many records it
	/// holds.
	fn leaves<T: Tree>(pages: &impl ReadPages, root: Child) -> Vec<(u32, u8)> {
		let mut seen = Vec::new();
		shape::<T>(pages, root, T::HEIGHT, 0, &mut seen);
		let leaf = |s: &Seen| match s.child {
			Child::Leaf { records, .. } => Some((s.height, records)),
			_ => None,
		};
		seen.iter().filter_map(leaf).collect()
	}

	#[test]
	fn pagetrie_children_are_written_and_read() {
		let page = Extent {
			start: 77,
			units: 9,
		};
		let children = [
			Child::Empty,
			Child::Node { page, part: None },
			Child::Node {
				page,
				part: Some([3; 32]),
			},
			Child::Leaf {
				page,
				part: Some([4; 32]),
				records: 64,
				live: u64::MAX,
				expired: 0,
				span: 3,
			},
			Child::Leaf {
				page,
				part: None,
				records: 5,
				live: 0,
				expired: 0b10110,
				span: 0,
			},
			Child::Leaf {
				page,
				part: Some([5; 32]),
				records: 64,
				live: 1,
				expired: u64::MAX - 1,
				span: 1,
			},
		];
		for child in children {
			let mut out = vec![];
			child.write(&mut out);
			assert!(out.len() <= CHILD_BYTES);
			out.push(0xee);
			assert_eq!(Child::read(&out).unwrap(), (child, &[0xee][..]));
		}
		// What is not one is refused: a leaf with a live bit past its
		// records, or with no hash and something live, or cut short.
		let mut out = vec![];
		children[3].write(&mut out);
		for (at, value) in [(0, 0x83u8), (39, 0), (39, 65), (0, 0x42)] {
			let mut bad = out.clone();
			bad[at] = value;
			let code = Child::read(&bad).err().map(|err| err.code());
			assert_eq!(code, Some(Code::StoreCorrupt), "byte {at}");
		}
		assert!(Child::read(&out[..CHILD_BYTES - 1]).is_err());
		// A node's page is read only as the node of its height.
		let mut node = vec![];
		let mut kids = [Child::Empty; 16];
		kids[2] = children[2];
		super::write_node(&kids, 8, &mut node);
		assert_eq!(read_node(&node, 8).unwrap(), kids);
		assert!(read_node(&node, 12).is_err());
		// The levels of the slots: every fourth, from the top down.
		assert_eq!(
			[below(41), below(40), below(128), below(4), below(3)],
			[40, 36, 124, 0, 0]
		);
	}

	/// Random outputs, some of them spent, thick and thin over the whole
	/// of the positions: the trie's root is the root of the outputs, every
	/// way up is the outputs', every part is the tree's, and every output
	/// is read back.
	#[test]
	fn pagetrie_random_outputs() {
		for seed in 0..2u64 {
			let mut rng = Rng::new(0x0e7 + seed);
			let mut model = Model::new();
			let thick = 200 + rng.next_u64() % 300;
			for position in 0..thick {
				if !rng.next_u64().is_multiple_of(8) {
					model.insert(u128::from(position), (output(&mut rng), true));
				}
			}
			for _ in 0..100 {
				let position = match rng.next_u64() % 3 {
					0 => rng.next_u64() % (1 << 16),
					1 => rng.next_u64() % (1 << 41),
					_ => (1 << 41) - 1 - rng.next_u64() % 300,
				};
				model.insert(u128::from(position), (output(&mut rng), true));
			}
			for end in [0, (1 << 41) - 1] {
				model.insert(end, (output(&mut rng), true));
			}
			let puts: Vec<(u64, outputs::Record, bool)> = model
				.iter()
				.map(|(k, (r, _))| (*k as u64, *r, false))
				.collect();
			let file = PageFile::create(MemBackend::new()).unwrap();
			let edits = Edits {
				puts: &puts,
				..Edits::none()
			};
			let done = commit::<OutputTree, _>(&file, edits, one()).unwrap();
			assert_eq!(done.count, model.len() as i64);
			// A tenth of them spent.
			let dead: Vec<u64> = model
				.keys()
				.filter(|_| rng.next_u64().is_multiple_of(10))
				.map(|k| *k as u64)
				.collect();
			let edits = Edits {
				dead: &dead,
				..Edits::none()
			};
			let done = commit::<OutputTree, _>(&file, edits, one()).unwrap();
			let mut weight = 0;
			for key in &dead {
				let entry = model.get_mut(&u128::from(*key)).unwrap();
				entry.1 = false;
				weight += u128::from(entry.0.amount);
			}
			assert_eq!((done.count, done.weight), (-(dead.len() as i64), weight));
			let tree = tree_of::<OutputTree>(&model);
			check::<OutputTree, _>(&file, &model, &tree.root());

			// The outputs, all in mind, have the same root and ways up.
			let live: Vec<(&u128, &(outputs::Record, bool))> =
				model.iter().filter(|(_, (_, live))| *live).collect();
			let mut bytes = Vec::new();
			bytes.extend((1u64 << 41).to_le_bytes());
			bytes.extend((live.len() as u64).to_le_bytes());
			for (position, (record, _)) in &live {
				bytes.extend((**position as u64).to_le_bytes());
				bytes.extend(record.commitment);
				bytes.extend(record.memo);
				bytes.extend(record.amount.to_le_bytes());
				bytes.extend(record.made.to_le_bytes());
			}
			let outputs = Outputs::from_bytes(&bytes).unwrap();
			let root = root_of(&file).unwrap();
			assert_eq!(root_hash::<OutputTree>(&root), outputs.root());
			let mut keys: Vec<u128> = model.keys().copied().step_by(37).collect();
			keys.extend([0, 1, thick as u128, 1 << 40, (1 << 41) - 1, (1 << 41) - 2]);
			for key in &keys {
				let (leaf, beside) = path::<OutputTree>(&file, root, *key).unwrap();
				assert_eq!(beside, outputs.beside(*key as u64));
				let leaf_of = outputs.record(*key as u64).map_or(EMPTY, |r| r.leaf());
				assert_eq!(leaf, leaf_of);
			}
			let every: Vec<u32> = (0..=OutputTree::HEIGHT).collect();
			let whole = [0, 1, 5, 8, 13, 40, 41];
			check_hashes::<OutputTree>(&file, root, &tree, &keys[..3], (&every, &whole));

			// Every output is read back, and so is what is not there.
			for (key, (record, live)) in model.iter().step_by(7) {
				assert_eq!(
					get::<OutputTree>(&file, root, *key).unwrap(),
					Some((*record, *live))
				);
			}
			for key in [thick as u128 + 7, 1 << 40, (1 << 41) - 400] {
				let want = model.get(&key).copied();
				assert_eq!(get::<OutputTree>(&file, root, key).unwrap(), want);
			}
			// And all at once, in one walk down, as they are one by one:
			// those that are there, live and dead, those that are not, and
			// several under one leaf.
			let mut many: Vec<u128> = model.keys().copied().step_by(3).collect();
			many.extend(&keys);
			many.extend([thick as u128 + 7, 1 << 40, (1 << 41) - 400]);
			many.sort_unstable();
			many.dedup();
			let found = ways::<OutputTree>(&file, root, &many, true).unwrap().each();
			for (key, read) in many.iter().zip(&found) {
				assert_eq!(read.record, get::<OutputTree>(&file, root, *key).unwrap());
				let (_, beside) = path::<OutputTree>(&file, root, *key).unwrap();
				assert_eq!(read.beside.as_ref(), Some(&beside), "{key}");
			}
			let bare = ways::<OutputTree>(&file, root, &many, false)
				.unwrap()
				.each();
			let alike = |(bare, read): (&Read<_>, &Read<_>)| bare.record == read.record;
			assert!(bare.iter().zip(&found).all(alike));
			assert!(bare.iter().all(|bare| bare.beside.is_none()));
			assert!(
				ways::<OutputTree>(&file, root, &[], true)
					.unwrap()
					.is_empty()
			);
			// Keys that do not ascend, or that the tree has not, are refused.
			for keys in [&[5, 4][..], &[5, 5], &[5, 1 << 41]] {
				assert!(ways::<OutputTree>(&file, root, keys, true).is_err());
			}
			// And by ranges, and by parts.
			for (from, last) in [
				(0u128, 9u128),
				(5, thick as u128),
				(1 << 20, 1 << 40),
				(100, 100),
				(0, u128::MAX),
			] {
				let mut got = Vec::new();
				range::<OutputTree>(&file, root, from, last, &mut |key, _, _| got.push(key))
					.unwrap();
				let want: Vec<u128> = model.range(from..=last).map(|(k, _)| *k).collect();
				assert_eq!(got, want, "{from} to {last}");
				let next = next_key::<OutputTree>(&file, root, from).unwrap();
				assert_eq!(next, model.range(from..).next().map(|(k, _)| *k));
			}
			for (level, place) in [(6u32, 1u128), (13, 0), (41, 0), (40, 1), (0, 3)] {
				let mut got = Vec::new();
				for_each_in::<OutputTree>(&file, root, level, place, &mut |key, _, _| {
					got.push(key)
				})
				.unwrap();
				let from = place << level;
				let want: Vec<u128> = model
					.range(from..=last_key(from, level))
					.map(|(k, _)| *k)
					.collect();
				assert_eq!(got, want);
			}
		}
	}

	/// Random names: the trie's root is the names' root, and so are its
	/// ways up and its parts.
	#[test]
	fn pagetrie_random_names() {
		let mut rng = Rng::new(0x4a3e);
		let mut model = Model::new();
		let mut names = Names::new();
		for _ in 0..70 {
			let (place, record) = named(&mut rng);
			model.insert(place, (record, true));
			names.put(record);
		}
		let puts: Vec<(u128, name::Record, bool)> =
			model.iter().map(|(k, (r, _))| (*k, *r, false)).collect();
		let file = PageFile::create(MemBackend::new()).unwrap();
		let edits = Edits {
			puts: &puts,
			..Edits::none()
		};
		commit::<NameTree, _>(&file, edits, one()).unwrap();
		check::<NameTree, _>(&file, &model, &names.root());
		let root = root_of(&file).unwrap();
		assert!(
			matches!(root, Child::Node { .. }),
			"more than a page of names"
		);
		let empty = NameTree::empty();
		let mut keys: Vec<u128> = model.keys().copied().step_by(30).collect();
		keys.extend([0, u128::MAX, 1 << 127]);
		for key in &keys {
			let (leaf, beside) = path::<NameTree>(&file, root, *key).unwrap();
			assert_eq!((leaf, &beside), (names.leaf(*key), &names.beside(*key)));
			for level in [0u32, 100, 124, 127, 128] {
				let place = shr(*key, level);
				let want = names
					.node(level as usize, place)
					.unwrap_or(*empty.at(level));
				assert_eq!(part::<NameTree>(&file, root, level, place).unwrap(), want);
			}
			let (name, _) = (model.get(key).map(|(r, _)| r.name), ());
			let read = get::<NameTree>(&file, root, *key)
				.unwrap()
				.map(|(r, _)| r.name);
			assert_eq!(read, name);
		}
		// And all at once, in one walk down.
		let mut many: Vec<u128> = model.keys().copied().step_by(2).collect();
		many.extend(&keys);
		many.sort_unstable();
		many.dedup();
		let found = ways::<NameTree>(&file, root, &many, true).unwrap().each();
		for (key, read) in many.iter().zip(&found) {
			assert_eq!(read.record, get::<NameTree>(&file, root, *key).unwrap());
			assert_eq!(read.beside.as_ref(), Some(&names.beside(*key)));
		}
		let tree = tree_of::<NameTree>(&model);
		let levels = [0, 1, 64, 120, 123, 124, 125, 127, 128];
		check_hashes::<NameTree>(&file, root, &tree, &keys[..1], (&levels, &levels));
	}

	/// A random workload of batches on the tree `T`: records put, dead,
	/// back, replaced and taken away, in each batch; now and then a run
	/// after the last (`fresh_run`), a tail taken away, a sweep, or a
	/// batch that is refused. After each commit the trie is what a model
	/// in mind is, with the tree's root, and the parts it kept are those
	/// the tree had.
	fn workload<T: Tree>(
		seed: u64,
		steps: u32,
		fresh: &dyn Fn(&mut Rng) -> (u128, T::Record),
		key: fn(u128) -> T::Key,
		(run, most): (bool, u64),
	) {
		let mut rng = Rng::new(seed);
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut model: Model<T::Record> = Model::new();
		let mut tree = tree::Tree::new(T::HEIGHT as usize, T::DOMAIN);
		let (mut refused, mut swept, mut splits) = (0, 0, 0);
		// Which of the dead have expired.
		let mut expired: BTreeSet<u128> = BTreeSet::new();
		for height in 1..=steps {
			let roll = match height % 12 {
				3 | 10 => 0,
				6 => 1,
				8 => 2,
				_ => 3,
			};
			let before = (root_of(&file).unwrap(), file.space());
			if roll == 0 && !model.is_empty() {
				// Refused: and the trie is as it was.
				let some = *model
					.keys()
					.nth(rng.next_u64() as usize % model.len())
					.unwrap();
				let (record, live) = model[&some];
				let absent = (0..)
					.map(|_| fresh(&mut rng).0)
					.find(|k| !model.contains_key(k))
					.unwrap();
				let (puts, removes, dead, back) = match rng.next_u64() % 4 {
					0 => (vec![(key(some), record, false)], vec![], vec![], vec![]),
					1 => (vec![], vec![key(absent)], vec![], vec![]),
					2 => (
						vec![],
						vec![],
						vec![key(if live { absent } else { some })],
						vec![],
					),
					_ => (
						vec![],
						vec![],
						vec![],
						vec![key(if live { some } else { absent })],
					),
				};
				let edits = Edits {
					puts: &puts,
					removes: &removes,
					dead: &dead,
					back: &back,
					..Edits::none()
				};
				let err = commit::<T, _>(&file, edits, one()).err();
				assert_eq!(err.map(|err| err.code()), Some(Code::Fault));
				assert_eq!((root_of(&file).unwrap(), file.space()), before);
				refused += 1;
				continue;
			}
			if roll == 1 && run && !model.is_empty() {
				// The tail taken away, as a block's outputs are undone.
				let last = *model.keys().next_back().unwrap();
				let cut = last.saturating_sub(rng.next_u64() as u128 % 40);
				let edits = Edits {
					truncate: Some(cut),
					..Edits::none()
				};
				let done = commit::<T, _>(&file, edits, one()).unwrap();
				let gone = model.split_off(&cut);
				let live = gone.values().filter(|(_, live)| *live).count() as i64;
				assert_eq!(done.count, -live);
				for (k, (_, live)) in gone {
					if live {
						tree.put(k, EMPTY);
					}
				}
				check::<T, _>(&file, &model, &tree.root());
				continue;
			}
			if roll == 2 {
				// Swept, in pieces: the hash is as it was, the live records
				// too, and the dead that have not expired; and some of what
				// has expired is let go.
				let mut from = Some(0u128);
				let mut root = root_of(&file).unwrap();
				while let Some(at) = from {
					let txn = file.begin().unwrap();
					let budget = 1 + rng.next_u64() as usize % 200;
					let (after, next) = sweep::<T, _>(&txn, root, at, budget).unwrap();
					assert_eq!(root_hash::<T>(&after), root_hash::<T>(&root));
					let mut out = Vec::new();
					after.write(&mut out);
					txn.commit(&out).unwrap();
					assert!(next.is_none_or(|next| next > at));
					(root, from) = (after, next);
				}
				let now = contents::<T>(&file, root);
				let kept = |m: &Model<T::Record>| {
					m.iter()
						.filter(|(_, (_, l))| *l)
						.map(|(k, v)| (*k, *v))
						.collect::<Vec<_>>()
				};
				assert_eq!(kept(&now), kept(&model));
				assert!(now.iter().all(|(k, v)| model.get(k) == Some(v)));
				let stays = |k: &u128| now.contains_key(k) || expired.contains(k);
				assert!(model.keys().all(stays), "only what expired is let go");
				swept += model.len() - now.len();
				expired.retain(|k| now.contains_key(k));
				model = now;
				check::<T, _>(&file, &model, &tree.root());
				continue;
			}
			// A batch of everything.
			let (mut removes, mut puts, mut dead, mut back) = (vec![], vec![], vec![], vec![]);
			let mut expire = vec![];
			for (k, (_, live)) in &model {
				let r = rng.next_u64() % 100;
				let gone = expired.contains(k);
				match (live, r) {
					(true, 0..6) => dead.push(*k),
					(true, 6..9) => removes.push(*k),
					(true, 9..11) => puts.push((*k, fresh(&mut rng).1, true)),
					(false, 0..20) if !gone => back.push(*k),
					(false, 20..30) => removes.push(*k),
					(false, 30..33) => puts.push((*k, fresh(&mut rng).1, true)),
					(false, 33..60) if !gone => expire.push(*k),
					_ => {}
				}
			}
			let mut new = BTreeSet::new();
			for _ in 0..rng.next_u64() % most {
				let (k, record) = fresh(&mut rng);
				if !model.contains_key(&k) && new.insert(k) {
					puts.push((k, record, false));
					// Some die as soon as they are put.
					if rng.next_u64().is_multiple_of(8) {
						dead.push(k);
					}
				}
			}
			puts.sort_by_key(|p| p.0);
			dead.sort();
			let mut appended = Vec::new();
			let last = model.keys().next_back().copied().max(new.last().copied());
			let from = last.map_or(0, |last| last + 1);
			if run && rng.next_u64().is_multiple_of(3) && from + 100 < 1 << T::HEIGHT {
				appended = (0..rng.next_u64() % 100)
					.map(|_| fresh(&mut rng).1)
					.collect();
			}
			// What the tree had where the batch falls, at a level of slots
			// or one within the nodes.
			let level = match rng.next_u64() % 2 {
				0 => BITS * (rng.next_u64() as u32 % (T::HEIGHT / BITS)),
				_ => rng.next_u64() as u32 % T::HEIGHT,
			};
			let mut touched: BTreeSet<u128> = BTreeSet::new();
			let keys = removes
				.iter()
				.chain(&dead)
				.chain(&back)
				.chain(puts.iter().map(|p| &p.0));
			touched.extend(keys.map(|k| shr(*k, level)));
			touched.extend((0..appended.len() as u128).map(|i| shr(from + i, level)));
			let kept_before: Vec<(u128, Option<Digest>)> = touched
				.iter()
				.map(|place| (*place, tree.kept_at(level as usize, *place)))
				.collect();
			let live_before = model.values().filter(|(_, live)| *live).count() as i64;
			let typed = |keys: &[u128]| keys.iter().map(|k| key(*k)).collect::<Vec<_>>();
			let (t_removes, t_dead, t_back) = (typed(&removes), typed(&dead), typed(&back));
			let t_expire = typed(&expire);
			let t_puts: Vec<(T::Key, T::Record, bool)> =
				puts.iter().map(|(k, r, b)| (key(*k), *r, *b)).collect();
			let edits = Edits {
				removes: &t_removes,
				puts: &t_puts,
				run: &appended,
				run_from: from,
				dead: &t_dead,
				back: &t_back,
				expire: &t_expire,
				truncate: None,
			};
			let threads = 1 + rng.next_u64() as usize % 3;
			let options = Options {
				threads,
				split: 1 + rng.next_u64() as usize % 64,
				keep: Some(level),
			};
			let done = commit::<T, _>(&file, edits, options).unwrap();
			splits += done.splits;
			// The model, as the batch's order has it.
			let mut weight = 0;
			for k in &removes {
				model.remove(k);
			}
			for (k, r, _) in &puts {
				model.insert(*k, (*r, true));
			}
			for (i, r) in appended.iter().enumerate() {
				model.insert(from + i as u128, (*r, true));
			}
			for k in &dead {
				let entry = model.get_mut(k).unwrap();
				entry.1 = false;
				weight += u128::from(T::weight(&entry.0));
			}
			for k in &back {
				model.get_mut(k).unwrap().1 = true;
			}
			for k in removes.iter().chain(puts.iter().map(|p| &p.0)) {
				expired.remove(k);
			}
			expired.extend(&expire);
			let changed = removes
				.iter()
				.chain(&dead)
				.chain(&back)
				.chain(puts.iter().map(|p| &p.0))
				.copied();
			for k in changed.chain((0..appended.len() as u128).map(|i| from + i)) {
				let leaf = model
					.get(&k)
					.filter(|(_, live)| *live)
					.map_or(EMPTY, |(r, _)| T::leaf(k, r));
				tree.put(k, leaf);
			}
			let live_after = model.values().filter(|(_, live)| *live).count() as i64;
			assert_eq!(
				(done.count, done.weight),
				(live_after - live_before, weight)
			);
			assert_eq!(done.before, kept_before, "the parts at {level} before");
			check::<T, _>(&file, &model, &tree.root());
		}
		assert!(
			refused > 0 && splits > 0,
			"{refused} refused, {splits} splits"
		);
		assert!(swept > 0 || !run, "{swept} swept");
		// And at the end, as it all is: by the ways up and the parts.
		let root = root_of(&file).unwrap();
		let keys: Vec<u128> = model.keys().copied().step_by(97).take(3).collect();
		let levels = [0, 4, 8, T::HEIGHT];
		check_hashes::<T>(&file, root, &tree, &keys, (&levels, &levels));
		// Opened again: the same, with every page marked once.
		let again =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		mark::<T, _>(&again, root_of(&again).unwrap()).unwrap();
		again.seal();
		check::<T, _>(&again, &model, &tree.root());
	}

	#[test]
	fn pagetrie_batches_of_outputs() {
		let fresh = |rng: &mut Rng| {
			let position = match rng.next_u64() % 20 {
				0 => rng.next_u64() % (1 << 41),
				_ => rng.next_u64() % 3000,
			};
			(u128::from(position), output(rng))
		};
		workload::<OutputTree>(0xba7c, 32, &fresh, |k| k as u64, (true, 60));
	}

	#[test]
	fn pagetrie_batches_of_names() {
		workload::<NameTree>(0x2a3e, 20, &named, |k| k, (false, 16));
	}

	/// The same pass on one thread and on several makes the same trie:
	/// the same pages, holding the same, the same root and the same counts.
	/// A run placed from nothing, and a batch over the whole of a trie.
	#[test]
	fn pagetrie_threads_make_the_same_trie() {
		let mut rng = Rng::new(0x7e4d);
		let run: Vec<outputs::Record> = (0..1500).map(|_| output(&mut rng)).collect();
		let mut puts: Vec<(u64, outputs::Record, bool)> = Vec::new();
		let mut keys = BTreeSet::new();
		while keys.len() < 700 {
			let position = match rng.next_u64() % 3 {
				0 => 1500 + rng.next_u64() % 3000,
				_ => rng.next_u64() % (1 << 41),
			};
			keys.insert(position);
		}
		for position in keys {
			puts.push((position, output(&mut rng), false));
		}
		let dead: Vec<u64> = (0..1500)
			.filter(|_| rng.next_u64().is_multiple_of(4))
			.collect();
		let removes: Vec<u64> = (0..1500)
			.filter(|p| p % 97 == 5 && dead.binary_search(p).is_err())
			.collect();
		let mut made = Vec::new();
		for threads in [1, 4] {
			let file = PageFile::create(MemBackend::new()).unwrap();
			let options = Options {
				threads,
				split: 16,
				keep: None,
			};
			let placed = Edits {
				run: &run,
				..Edits::none()
			};
			let first = commit::<OutputTree, _>(&file, placed, options).unwrap();
			let batch = Edits {
				puts: &puts,
				dead: &dead,
				removes: &removes,
				..Edits::none()
			};
			let second = commit::<OutputTree, _>(
				&file,
				batch,
				Options {
					keep: Some(8),
					..options
				},
			)
			.unwrap();
			let mut seen = Vec::new();
			shape::<OutputTree>(
				&file,
				root_of(&file).unwrap(),
				OutputTree::HEIGHT,
				0,
				&mut seen,
			);
			made.push((first, second, seen, file.space().0));
		}
		let (one, many) = (&made[0], &made[1]);
		assert_eq!((one.0.splits, one.1.splits), (0, 0));
		assert!(
			many.0.splits > 0 && many.1.splits > 0,
			"split: {} and {}",
			many.0.splits,
			many.1.splits
		);
		assert_eq!(
			root_hash::<OutputTree>(&one.1.root),
			root_hash::<OutputTree>(&many.1.root)
		);
		for (a, b) in [(&one.0, &many.0), (&one.1, &many.1)] {
			assert_eq!(
				(a.count, a.weight, &a.before),
				(b.count, b.weight, &b.before)
			);
		}
		assert!(one.2.len() > 40, "{} pages", one.2.len());
		assert_eq!(one.2, many.2, "the same pages");
		assert_eq!(one.3, many.3, "the same space");
	}

	/// One batch of changes, to be made again the same.
	#[derive(Clone, Default)]
	struct Batch {
		puts: Vec<(u64, outputs::Record, bool)>,
		run: Vec<outputs::Record>,
		run_from: u128,
		dead: Vec<u64>,
		back: Vec<u64>,
		expire: Vec<u64>,
		removes: Vec<u64>,
	}

	impl Batch {
		fn edits(&self) -> Edits<'_, OutputTree> {
			Edits {
				removes: &self.removes,
				puts: &self.puts,
				run: &self.run,
				run_from: self.run_from,
				dead: &self.dead,
				back: &self.back,
				expire: &self.expire,
				truncate: None,
			}
		}

		/// What it does to `model`.
		fn apply(&self, model: &mut Model<outputs::Record>) {
			for k in &self.removes {
				model.remove(&u128::from(*k));
			}
			for (k, r, _) in &self.puts {
				model.insert(u128::from(*k), (*r, true));
			}
			for (i, r) in self.run.iter().enumerate() {
				model.insert(self.run_from + i as u128, (*r, true));
			}
			for k in &self.dead {
				model.get_mut(&u128::from(*k)).unwrap().1 = false;
			}
			for k in &self.back {
				model.get_mut(&u128::from(*k)).unwrap().1 = true;
			}
		}
	}

	/// Four batches of outputs, of sizes as `scale` says, and what the
	/// trie is after each.
	fn batches(scale: usize) -> (Vec<Batch>, Vec<(Model<outputs::Record>, Digest)>) {
		let mut rng = Rng::new(0xc4a5);
		let mut model = Model::new();
		let mut tree = tree_of::<OutputTree>(&model);
		let mut states = vec![(model.clone(), tree.root())];
		let mut all = Vec::new();
		let pick =
			|rng: &mut Rng, model: &Model<outputs::Record>, live: bool, one_in: u64| -> Vec<u64> {
				let keys = model
					.iter()
					.filter(|(_, (_, l))| *l == live)
					.map(|(k, _)| *k as u64);
				keys.filter(|_| rng.next_u64().is_multiple_of(one_in))
					.collect()
			};
		for step in 0..4 {
			let mut batch = Batch::default();
			match step {
				0 => batch.run = (0..70 * scale).map(|_| output(&mut rng)).collect(),
				1 => {
					let mut keys = BTreeSet::new();
					while keys.len() < 25 * scale {
						keys.insert(300 + rng.next_u64() % (1 << 30));
					}
					batch.puts = keys
						.into_iter()
						.map(|k| (k, output(&mut rng), false))
						.collect();
					batch.dead = pick(&mut rng, &model, true, 5);
				}
				2 => {
					batch.back = pick(&mut rng, &model, false, 2);
					let back = batch.back.clone();
					let others = pick(&mut rng, &model, true, 9);
					batch.removes = others
						.into_iter()
						.filter(|k| back.binary_search(k).is_err())
						.collect();
					batch.run_from = 1 << 30;
					batch.run = (0..20 * scale).map(|_| output(&mut rng)).collect();
				}
				_ => {
					let live = pick(&mut rng, &model, true, 3);
					for (i, k) in live.into_iter().enumerate() {
						match i % 3 {
							0 => batch.dead.push(k),
							1 => batch.puts.push((k, output(&mut rng), true)),
							_ => batch.removes.push(k),
						}
					}
				}
			}
			batch.apply(&mut model);
			let run = (0..batch.run.len() as u128).map(|i| batch.run_from + i);
			let named = batch
				.removes
				.iter()
				.chain(&batch.dead)
				.chain(&batch.back)
				.map(|k| u128::from(*k));
			let put = batch.puts.iter().map(|p| u128::from(p.0));
			for k in named.chain(put).chain(run) {
				let live = model.get(&k).filter(|(_, live)| *live);
				tree.put(k, live.map_or(EMPTY, |(r, _)| r.leaf()));
			}
			states.push((model.clone(), tree.root()));
			all.push(batch);
		}
		(all, states)
	}

	/// Power lost at every write and every sync of four batches of
	/// outputs (of sizes as `scale` says), with the writes not made
	/// durable lost, kept, or kept in part (the first `losses` of those):
	/// the trie opened after is the last one committed, or the one being
	/// committed, whole and readable, with every page marked once; and it
	/// can be gone on from. Returns how many times the commit under way
	/// was lost, and how many times it was kept.
	fn crash_anywhere(scale: usize, losses: usize) -> [u32; 2] {
		let (batches, states) = batches(scale);
		let file = PageFile::create(MemBackend::new()).unwrap();
		for (i, batch) in batches.iter().enumerate() {
			commit::<OutputTree, _>(&file, batch.edits(), one()).unwrap();
			let (model, hash) = &states[i + 1];
			check::<OutputTree, _>(&file, model, hash);
		}
		let ops = file.backend().ops();
		assert!(ops > 16, "{ops} writes and syncs");
		let mut outcomes = [0u32; 2];
		// (The first three are the making of the file.)
		for crash_at in 4..=ops {
			let backend = MemBackend::new();
			backend.crash_at(crash_at);
			let file = PageFile::create(backend).unwrap();
			let mut committed = 0;
			for (i, batch) in batches.iter().enumerate() {
				match commit::<OutputTree, _>(&file, batch.edits(), one()) {
					Ok(_) => committed = i + 1,
					Err(_) => break,
				}
			}
			assert!(file.backend().crashed(), "crash {crash_at} of {ops}");
			let all = [Lost::Some(crash_at), Lost::All, Lost::None];
			for (n, lost) in all.into_iter().take(losses).enumerate() {
				let what = format!("crash at {crash_at} of {ops}, {lost:?}");
				let image = MemBackend::from_image(file.backend().image(lost));
				let opened = PageFile::open(image).expect(&what);
				let seq = opened.root().seq as usize;
				assert!(
					seq == committed || seq == committed + 1,
					"{what}: {seq} after {committed}"
				);
				outcomes[seq - committed] += 1;
				let root = root_of(&opened).expect(&what);
				mark::<OutputTree, _>(&opened, root).expect(&what);
				opened.seal();
				let (model, hash) = &states[seq];
				check::<OutputTree, _>(&opened, model, hash);
				if let Some((key, _)) = model.iter().find(|(_, (_, live))| *live) {
					let (leaf, beside) = path::<OutputTree>(&opened, root, *key).unwrap();
					assert_eq!(climb(OutputTree::DOMAIN, &leaf, *key, &beside), *hash);
				}
				// Gone on from: the next batch after it, or (when there is
				// time) all of them.
				let next = if scale > 1 { batches.len() } else { seq + 1 };
				if n > 0 || seq == batches.len() {
					continue;
				}
				for batch in batches.iter().take(next).skip(seq) {
					commit::<OutputTree, _>(&opened, batch.edits(), one()).expect(&what);
				}
				let (model, hash) = &states[next];
				check::<OutputTree, _>(&opened, model, hash);
			}
		}
		outcomes
	}

	#[test]
	fn pagetrie_crash_anywhere() {
		let outcomes = crash_anywhere(1, 1);
		assert!(outcomes[0] > 10 && outcomes[1] > 1, "{outcomes:?}");
	}

	#[test]
	#[ignore = "slow: power lost at each write and sync of larger batches"]
	fn pagetrie_crash_anywhere_long() {
		let outcomes = crash_anywhere(5, 3);
		assert!(outcomes[0] > 30 && outcomes[1] > 4, "{outcomes:?}");
	}

	/// The first and the last of the outputs' positions: the top node of
	/// two slots, and nothing past it.
	#[test]
	fn pagetrie_shape_ends() {
		let mut rng = Rng::new(0xe2d5);
		let last = (1u64 << 41) - 1;
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut model = Model::new();
		let ends = [
			(0, output(&mut rng), false),
			(last, output(&mut rng), false),
		];
		let edits = Edits {
			puts: &ends,
			..Edits::none()
		};
		commit::<OutputTree, _>(&file, edits, one()).unwrap();
		for (k, r, _) in ends {
			model.insert(u128::from(k), (r, true));
		}
		let tree = tree_of::<OutputTree>(&model);
		check::<OutputTree, _>(&file, &model, &tree.root());
		let root = root_of(&file).unwrap();
		assert!(
			matches!(
				root,
				Child::Leaf {
					records: 2,
					span: 0,
					..
				}
			),
			"{root:?}"
		);
		let every: Vec<u32> = (0..=OutputTree::HEIGHT).collect();
		let keys = [0, 1, 1 << 40, (1 << 40) - 1, u128::from(last)];
		check_hashes::<OutputTree>(&file, root, &tree, &keys, (&every, &[0, 40, 41]));
		// A page's worth beside each: the top node is of two slots, both
		// of them taken.
		let mut puts = Vec::new();
		for k in (1..=80).chain(last - 80..last) {
			puts.push((k, output(&mut rng), false));
		}
		let edits = Edits {
			puts: &puts,
			..Edits::none()
		};
		commit::<OutputTree, _>(&file, edits, one()).unwrap();
		for (k, r, _) in &puts {
			model.insert(u128::from(*k), (*r, true));
		}
		let tree = tree_of::<OutputTree>(&model);
		check::<OutputTree, _>(&file, &model, &tree.root());
		let root = root_of(&file).unwrap();
		let Child::Node { page, .. } = root else {
			panic!("{root:?}");
		};
		let top = load_node(&file, page, OutputTree::HEIGHT).unwrap();
		assert!(top[0] != Child::Empty && top[1] != Child::Empty);
		assert!(top[2..].iter().all(|c| *c == Child::Empty));
		check_hashes::<OutputTree>(&file, root, &tree, &keys, (&every, &[0, 6, 36, 40, 41]));
		// Nothing past the last position: refused, and asked for, refused.
		let past = [(1u64 << 41, output(&mut rng), false)];
		let edits = Edits {
			puts: &past,
			..Edits::none()
		};
		let refused = commit::<OutputTree, _>(&file, edits, one()).err();
		assert_eq!(refused.map(|err| err.code()), Some(Code::Fault));
		assert!(path::<OutputTree>(&file, root, 1 << 41).is_err());
		assert!(get::<OutputTree>(&file, root, 1 << 41).is_err());
		assert!(part::<OutputTree>(&file, root, 41, 1).is_err());
		assert!(part::<OutputTree>(&file, root, 0, 1 << 41).is_err());
		// A run up to the last position, and not past it.
		let fresh = PageFile::create(MemBackend::new()).unwrap();
		let three = [output(&mut rng), output(&mut rng), output(&mut rng)];
		for (len, ok) in [(3, false), (2, true)] {
			let edits = Edits {
				run: &three[..len],
				run_from: u128::from(last) - 1,
				..Edits::none()
			};
			assert_eq!(commit::<OutputTree, _>(&fresh, edits, one()).is_ok(), ok);
		}
		let got = get::<OutputTree>(&fresh, root_of(&fresh).unwrap(), u128::from(last)).unwrap();
		assert_eq!(got, Some((three[1], true)));
	}

	/// An empty trie is the empty tree, of either kind; and a trie made
	/// empty again, by taking away or by a sweep, is one, with no page.
	#[test]
	fn pagetrie_shape_empty() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let root = Child::Empty;
		let outputs = tree::Tree::new(OutputTree::HEIGHT as usize, OutputTree::DOMAIN);
		let names = tree::Tree::new(NameTree::HEIGHT as usize, NameTree::DOMAIN);
		assert_eq!(root_hash::<OutputTree>(&root), outputs.root());
		assert_eq!(root_hash::<NameTree>(&root), names.root());
		for key in [0, 77, (1 << 41) - 1] {
			assert_eq!(
				path::<OutputTree>(&file, root, key).unwrap(),
				(EMPTY, outputs.beside(key))
			);
			assert_eq!(get::<OutputTree>(&file, root, key).unwrap(), None);
		}
		assert_eq!(
			path::<NameTree>(&file, root, u128::MAX).unwrap(),
			(EMPTY, names.beside(u128::MAX))
		);
		check_hashes::<OutputTree>(
			&file,
			root,
			&outputs,
			&[0, 5],
			(&[0, 3, 40, 41], &[0, 3, 40, 41]),
		);
		check_hashes::<NameTree>(&file, root, &names, &[9], (&[0, 127, 128], &[0, 128]));
		assert_eq!(next_key::<OutputTree>(&file, root, 0).unwrap(), None);
		assert!(contents::<NameTree>(&file, root).is_empty());
		// Nothing done to nothing: nothing written.
		let done = commit::<OutputTree, _>(&file, Edits::none(), one()).unwrap();
		assert_eq!(
			(done.root, done.count, file.space().0),
			(Child::Empty, 0, HEADER_UNITS)
		);
		let none = [5u64];
		let edits = Edits {
			dead: &none,
			..Edits::none()
		};
		let refused = commit::<OutputTree, _>(&file, edits, one()).err();
		assert_eq!(refused.map(|err| err.code()), Some(Code::Fault));
		// Put, and taken away: nothing again.
		let mut rng = Rng::new(0xe3);
		let puts: Vec<(u64, outputs::Record, bool)> =
			(0..200).map(|k| (k * 3, output(&mut rng), false)).collect();
		let keys: Vec<u64> = puts.iter().map(|p| p.0).collect();
		let edits = Edits {
			puts: &puts,
			..Edits::none()
		};
		commit::<OutputTree, _>(&file, edits, one()).unwrap();
		let edits = Edits {
			removes: &keys,
			..Edits::none()
		};
		let done = commit::<OutputTree, _>(&file, edits, one()).unwrap();
		assert_eq!(
			(done.root, done.count, file.space().0),
			(Child::Empty, -200, HEADER_UNITS)
		);
		// Put, all of it dead, and swept: nothing again.
		let edits = Edits {
			puts: &puts,
			..Edits::none()
		};
		commit::<OutputTree, _>(&file, edits, one()).unwrap();
		let edits = Edits {
			dead: &keys,
			..Edits::none()
		};
		let done = commit::<OutputTree, _>(&file, edits, one()).unwrap();
		assert_eq!(
			(done.root.part(), root_hash::<OutputTree>(&done.root)),
			(None, outputs.root())
		);
		let txn = file.begin().unwrap();
		let early = sweep::<OutputTree, _>(&txn, done.root, 0, usize::MAX).unwrap();
		assert_eq!(early, (done.root, None), "not before it has expired");
		drop(txn);
		let edits = Edits {
			expire: &keys,
			..Edits::none()
		};
		let done = commit::<OutputTree, _>(&file, edits, one()).unwrap();
		assert_eq!((done.root.part(), done.count), (None, 0));
		let txn = file.begin().unwrap();
		let (swept, next) = sweep::<OutputTree, _>(&txn, done.root, 0, usize::MAX).unwrap();
		assert_eq!((swept, next), (Child::Empty, None));
		txn.commit(&[0]).unwrap();
		assert_eq!(file.space().0, HEADER_UNITS);
	}

	/// A single record: a leaf at the root, whose page stands while only
	/// its bit changes.
	#[test]
	fn pagetrie_shape_single() {
		let mut rng = Rng::new(0x51);
		let file = PageFile::create(MemBackend::new()).unwrap();
		let (key, record) = named(&mut rng);
		let put = [(key, record, false)];
		let edits = Edits {
			puts: &put,
			..Edits::none()
		};
		commit::<NameTree, _>(&file, edits, one()).unwrap();
		let mut names = Names::new();
		names.put(record);
		let root = root_of(&file).unwrap();
		let Child::Leaf {
			page,
			records: 1,
			live: 1,
			span: 0,
			..
		} = root
		else {
			panic!("{root:?}");
		};
		assert_eq!(root_hash::<NameTree>(&root), names.root());
		let tree = tree_of::<NameTree>(&[(key, (record, true))].into());
		let levels = [0, 1, 2, 64, 126, 127, 128];
		check_hashes::<NameTree>(
			&file,
			root,
			&tree,
			&[key, key ^ 1, !key],
			(&levels, &levels),
		);
		// Dead, and back: the same page.
		let one_key = [key];
		let edits = Edits {
			dead: &one_key,
			..Edits::none()
		};
		let done = commit::<NameTree, _>(&file, edits, one()).unwrap();
		assert_eq!(
			(done.root.page(), done.root.part(), done.count),
			(Some(page), None, -1)
		);
		assert_eq!(root_hash::<NameTree>(&done.root), Names::new().root());
		assert_eq!(
			get::<NameTree>(&file, done.root, key).unwrap(),
			Some((record, false))
		);
		let edits = Edits {
			back: &one_key,
			..Edits::none()
		};
		let done = commit::<NameTree, _>(&file, edits, one()).unwrap();
		assert_eq!(
			(done.root.page(), root_hash::<NameTree>(&done.root)),
			(Some(page), names.root())
		);
		// Put again in its stead: a new page.
		let (_, other) = named(&mut rng);
		let put = [(key, other, true)];
		let edits = Edits {
			puts: &put,
			..Edits::none()
		};
		let done = commit::<NameTree, _>(&file, edits, one()).unwrap();
		assert_ne!(done.root.page(), Some(page));
		assert_eq!(done.count, 0);
		let tree = tree_of::<NameTree>(&[(key, (other, true))].into());
		check::<NameTree, _>(&file, &[(key, (other, true))].into(), &tree.root());
	}

	/// Leaves split as they fill, each holding as many as a page does, and
	/// are made one again as they empty, up to a leaf at the root.
	#[test]
	fn pagetrie_shape_split_merge() {
		let mut rng = Rng::new(0x5b1);
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut model = Model::new();
		let mut next = 0u128;
		let mut kinds = Vec::new();
		while next < 512 {
			let run: Vec<outputs::Record> = (0..16).map(|_| output(&mut rng)).collect();
			let edits = Edits {
				run: &run,
				run_from: next,
				..Edits::none()
			};
			commit::<OutputTree, _>(&file, edits, one()).unwrap();
			for (i, r) in run.iter().enumerate() {
				model.insert(next + i as u128, (*r, true));
			}
			next += 16;
			let root = root_of(&file).unwrap();
			kinds.push(matches!(root, Child::Leaf { .. }));
		}
		// A leaf at the root while there are no more than a page holds.
		assert_eq!(
			kinds.iter().filter(|leaf| **leaf).count(),
			LEAF_RECORDS / 16
		);
		assert!(kinds[LEAF_RECORDS / 16..].iter().all(|leaf| !leaf));
		let root = root_of(&file).unwrap();
		assert_eq!(
			leaves::<OutputTree>(&file, root),
			vec![(6, 64); 8],
			"full pages"
		);
		check::<OutputTree, _>(&file, &model, &tree_of::<OutputTree>(&model).root());
		// Emptied from the end, and from here and there: fewer leaves, and
		// at last one at the root.
		let mut counts = Vec::new();
		while model.len() > 40 {
			let keys: Vec<u128> = model.keys().copied().collect();
			let cut = keys.len().saturating_sub(60).max(40);
			let mut removes: Vec<u64> = keys[cut..].iter().map(|k| *k as u64).collect();
			removes.extend(
				keys[..cut]
					.iter()
					.filter(|_| rng.next_u64().is_multiple_of(9))
					.map(|k| *k as u64),
			);
			removes.sort();
			let edits = Edits {
				removes: &removes,
				..Edits::none()
			};
			commit::<OutputTree, _>(&file, edits, one()).unwrap();
			for k in &removes {
				model.remove(&u128::from(*k));
			}
			check_pages::<OutputTree, _>(&file, &model);
			let all = leaves::<OutputTree>(&file, root_of(&file).unwrap());
			let held: usize = all.iter().map(|(_, n)| *n as usize).sum();
			assert_eq!(held, model.len());
			counts.push(all.len());
		}
		assert!(counts.windows(2).all(|w| w[1] <= w[0]), "{counts:?}");
		let root = root_of(&file).unwrap();
		assert!(matches!(root, Child::Leaf { span: 0, .. }), "{root:?}");
		check::<OutputTree, _>(&file, &model, &tree_of::<OutputTree>(&model).root());
		// Names, whose records are longer: fewer to a page, and every page
		// as full as its part lets it be.
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut puts: Vec<(u128, name::Record, bool)> = (0..100)
			.map(|_| named(&mut rng))
			.map(|(k, r)| (k, r, false))
			.collect();
		puts.sort_by_key(|p| p.0);
		let edits = Edits {
			puts: &puts,
			..Edits::none()
		};
		commit::<NameTree, _>(&file, edits, one()).unwrap();
		let all = leaves::<NameTree>(&file, root_of(&file).unwrap());
		assert!(
			all.len() >= 4 && all.iter().all(|(_, n)| (1..=40).contains(n)),
			"{all:?}"
		);
		assert_eq!(all.iter().map(|(_, n)| *n as usize).sum::<usize>(), 100);
	}
}
