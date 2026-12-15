//! A tree of hashes over places that are mostly empty: the tree of the
//! chain's outputs, by their positions, and of its names, by their
//! keys.
//!
//! The tree has a fixed number of levels, and so a leaf for every
//! place that so many bits can say: `2^41` for the outputs, `2^128` for
//! the names. Nearly all are empty. An empty leaf is 32 bytes of
//! nothing, and a node is the hash of the two under it, in the tree's
//! own domain ([`crate::hash`]): so a part of the tree with nothing in
//! it has a hash that goes by its height alone, and only what leads to
//! a leaf that is there has to be kept.
//!
//! A place's bits say the way up from its leaf, the lowest first: at
//! each level, a bit that is nothing says that the hash from below is
//! the first of the two, and a bit that is one, the second. The hashes
//! beside the way, with the leaf and the place, are enough to make the
//! root ([`climb`]): which is how a leaf is shown to be in a tree, and
//! how the root is made anew when one leaf is changed, with no other
//! part of the tree to hand.
//!
//! # In mind, and under
//!
//! A tree may be all in mind: every hash that is not of an empty part
//! is kept here. That is the tree of whoever proves, and of the tests.
//!
//! Or it may be **over** another, which is not in mind: the tree as a
//! store has it ([`Nodes`]). Then only the hashes that are other than
//! what is under are kept here, each with when it was put, and a part
//! that is not here is read from under. A part that has become empty
//! is kept as such, since what is under may have it otherwise. When
//! what is under has caught up with what was put up to some time, the
//! tree is set over that, and lets go of what it kept up to then
//! ([`Tree::rebase`]).

use crate::hash::{Digest, Domain, hash_in};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// A leaf that is not there.
pub const EMPTY: Digest = [0; 32];

/// The most levels that a tree has: a place is no more than 128 bits.
pub const HEIGHT_MOST: usize = 128;

/// The hash of a node over `left` and `right`, in a tree whose domain
/// is `domain`.
pub fn node(domain: Domain, left: &Digest, right: &Digest) -> Digest {
	hash_in(domain, &[left, right])
}

/// The root that the way up from `leaf` at `place` comes to, when
/// `beside` are the hashes beside the way, the lowest first. A way of
/// more levels than a tree has ([`HEIGHT_MOST`]) is to the left above
/// them: a place has no more bits.
pub fn climb(domain: Domain, leaf: &Digest, place: u128, beside: &[Digest]) -> Digest {
	let mut below = *leaf;
	for (level, other) in beside.iter().enumerate() {
		let bit = match level < HEIGHT_MOST {
			true => place >> level & 1,
			false => 0,
		};
		below = match bit {
			0 => node(domain, &below, other),
			_ => node(domain, other, &below),
		};
	}
	below
}

/// Where a part of a tree is, as the parts in mind are kept by it: its
/// level, and its place among the parts of that level, in seventeen
/// bytes that lie one after another with nothing between.
type At = [u8; 17];

fn at_of(level: usize, place: u128) -> At {
	let mut at = [0; 17];
	at[0] = level as u8;
	at[1..].copy_from_slice(&place.to_be_bytes());
	at
}

fn of_at(at: &At) -> (usize, u128) {
	let place = u128::from_be_bytes(at[1..].try_into().expect("sixteen bytes"));
	(usize::from(at[0]), place)
}

/// A part that is in mind: its hash, and when it was put, as bytes, so
/// that it too lies with nothing after it.
#[derive(Clone, Copy)]
struct Part {
	hash: Digest,
	stamp: [u8; 8],
}

impl Part {
	fn new(hash: Digest, stamp: u64) -> Self {
		Self {
			hash,
			stamp: stamp.to_le_bytes(),
		}
	}

	fn stamp(&self) -> u64 {
		u64::from_le_bytes(self.stamp)
	}
}

/// A tree, kept as the hashes of its parts that are not empty.
#[derive(Clone)]
pub struct Tree {
	height: usize,
	domain: Domain,
	/// The hash of each part that is in mind, with when it was put: by
	/// its level, a leaf's being nothing, and by its place among the
	/// parts of that level ([`At`], [`Part`]). (Shared with the copies
	/// of the tree, until one of them is put to: so that a copy is no
	/// more to make, or to keep, than the name of it, however much is in
	/// mind.)
	///
	/// They are in one table, which is one piece of memory however many
	/// they are, and not a piece to each few of them: a full block puts
	/// some hundreds of thousands, and what gives out memory keeps for
	/// itself what many small pieces leave behind when they are let go,
	/// and gives one large piece back.
	parts: Arc<HashMap<At, Part>>,
	/// The hash of an empty part of each height.
	empty: Vec<Digest>,
	/// What the tree is over, if it is not all in mind.
	under: Option<Arc<dyn Nodes>>,
	/// Whether a part that is empty is kept in mind as one: as it is
	/// to be where what is under has it otherwise, or may come to.
	marks: bool,
	/// When what is put now is put: a number that whoever has the tree
	/// gives it.
	stamp: u64,
}

/// The hashes of a tree that is not in mind: as a store has them.
pub trait Nodes: Send + Sync {
	/// The hash of the part at `place` of the level `level`: none, for
	/// one that is empty.
	fn node(&self, level: usize, place: u128) -> Option<Digest>;
	/// The hashes beside the way up from the leaf at `place`, the lowest
	/// first, if they can be had at once: as a store that has the tree
	/// in pages has them, by one walk down, where each by itself would
	/// be a walk of its own. None, and they are asked for one by one.
	fn beside(&self, _place: u128) -> Option<Vec<Digest>> {
		None
	}
}

/// What is read of a place from what a tree is over, before it is asked
/// for: the record kept there, if one is, and whether it is in the tree
/// (an output that is spent is kept a while, and is not); and the
/// hashes beside the way up from it, as [`Nodes::beside`] gives them,
/// if they were wanted.
#[derive(Clone, Debug, PartialEq)]
pub struct Read<R> {
	pub record: Option<(R, bool)>,
	pub beside: Option<Vec<Digest>>,
}

/// What is kept at a place, if anything is: the record, and whether it
/// is in the tree.
pub type Kept<R> = Option<(R, bool)>;

/// What is read of many places at once ([`Read`], of each): the records,
/// and the hashes beside the way up from each, if they were wanted, one
/// way after another, each of as many hashes as the tree has levels.
///
/// The ways are in one piece of memory, and not a piece to each place: a
/// full block asks for those of tens of thousands of places, and what
/// gives out memory keeps for itself what so many small pieces leave
/// behind when they are let go.
#[derive(Clone, Debug, PartialEq)]
pub struct Reads<R> {
	records: Vec<Option<(R, bool)>>,
	ways: Vec<Digest>,
	height: usize,
}

impl<R: Copy> Reads<R> {
	/// Nothing read, of no place.
	pub fn none() -> Self {
		Self::of(0, 0, false)
	}

	/// Of `count` places of a tree of `height` levels, with nothing at
	/// any of them, and if `ways`, the way up from each as from a tree
	/// that has nothing: to be filled in ([`Reads::parts`]).
	pub fn of(count: usize, height: usize, ways: bool) -> Self {
		Self {
			records: vec![None; count],
			ways: vec![EMPTY; if ways { count * height } else { 0 }],
			height,
		}
	}

	/// Of how many places.
	pub fn len(&self) -> usize {
		self.records.len()
	}

	pub fn is_empty(&self) -> bool {
		self.records.is_empty()
	}

	/// What is kept at the place that is `at` among them.
	pub fn record(&self, at: usize) -> Option<(R, bool)> {
		self.records.get(at).copied().flatten()
	}

	/// The way up from the place that is `at` among them, if the ways
	/// were wanted.
	pub fn way(&self, at: usize) -> Option<&[Digest]> {
		let from = at.checked_mul(self.height)?;
		self.ways
			.get(from..from + self.height)
			.filter(|_| self.height > 0)
	}

	/// The records and the ways, to be filled in: the ways as they lie,
	/// `height` hashes to each place, and none if they were not wanted.
	pub fn parts(&mut self) -> (&mut [Kept<R>], &mut [Digest]) {
		(&mut self.records, &mut self.ways)
	}

	/// How many hashes the way up from each place is of.
	pub fn height(&self) -> usize {
		self.height
	}

	/// With `count` more places after these, of which nothing is read:
	/// no record, and the way up as from a tree that has nothing.
	pub fn and_none(mut self, count: usize) -> Self {
		let ways = !self.ways.is_empty() || self.records.is_empty();
		self.records.extend((0..count).map(|_| None));
		if ways && self.height > 0 {
			self.ways.extend((0..count * self.height).map(|_| EMPTY));
		}
		self
	}

	/// With each record that is there told of as `live` says.
	pub fn told(mut self, live: impl Fn(bool) -> bool) -> Self {
		for record in self.records.iter_mut().flatten() {
			record.1 = live(record.1);
		}
		self
	}

	/// Each as by itself ([`Read`]): for the tests, which look at one
	/// and another.
	pub fn each(&self) -> Vec<Read<R>> {
		let read = |at: usize| Read {
			record: self.record(at),
			beside: self.way(at).map(<[Digest]>::to_vec),
		};
		(0..self.len()).map(read).collect()
	}
}

/// What was read ahead of many places, for a run of what a block does:
/// by their places, which ascend. What is in mind is still to be looked
/// at first, as what is other than what is under.
pub struct Ahead<R> {
	places: Vec<u128>,
	read: Reads<R>,
}

impl<R: Copy> Ahead<R> {
	/// Nothing read ahead: each place is asked for when it is wanted.
	pub fn none() -> Self {
		Self {
			places: Vec::new(),
			read: Reads::none(),
		}
	}

	/// What was read of a place, if it was: the record there, if one is.
	pub fn get(&self, place: u128) -> Option<Option<(R, bool)>> {
		let at = self.places.binary_search(&place).ok()?;
		Some(self.read.record(at))
	}

	/// The way up from a place, if it was read ([`Tree::beside_with`]).
	pub fn way(&self, place: u128) -> Option<&[Digest]> {
		let at = self.places.binary_search(&place).ok()?;
		self.read.way(at)
	}
}

/// How few places are read ahead, on a thread of their own: fewer are
/// asked for one by one, as a transaction of a pool's is. (Where the
/// build is not optimised, as the tests' is, fewer still: so that their
/// blocks are read ahead.)
const AHEAD_LEAST: usize = if cfg!(debug_assertions) { 8 } else { 64 };

/// How a run of places is read from what a tree is over, all at once:
/// as [`crate::outputs::Under::read_ahead`] does, of places that ascend.
pub type ReadMany<R> = Arc<dyn Fn(&[u128]) -> Option<Reads<R>> + Send + Sync>;

/// Reads ahead, a run at a time, what a block will ask of what a tree is
/// over: each run on a thread of its own, while the run before it is
/// gone through ([`Reader::next_run`]). A store reads many places side
/// by side far sooner than one after another, and a run is no more
/// than so many, so that what is read is not all in mind at once.
pub struct Reader<R: Send + 'static> {
	read: Option<ReadMany<R>>,
	runs: std::vec::IntoIter<Vec<u128>>,
	coming: Option<JoinHandle<Ahead<R>>>,
}

impl<R: Copy + Send + 'static> Reader<R> {
	/// What reads `runs`, in their order, by `read`: or nothing, where
	/// there is nothing under to read from.
	pub fn new(read: Option<ReadMany<R>>, runs: Vec<Vec<u128>>) -> Self {
		let mut reader = Self {
			read,
			runs: runs.into_iter(),
			coming: None,
		};
		reader.begin();
		reader
	}

	/// Begins to read the next run, if it is one of enough places.
	fn begin(&mut self) {
		let (Some(read), Some(mut places)) = (&self.read, self.runs.next()) else {
			return;
		};
		places.sort_unstable();
		places.dedup();
		if places.len() < AHEAD_LEAST {
			return;
		}
		let read = Arc::clone(read);
		self.coming = Some(thread::spawn(move || {
			let found = read(&places);
			match found.filter(|found| found.len() == places.len()) {
				Some(read) => Ahead { places, read },
				None => Ahead::none(),
			}
		}));
	}

	/// What was read of the next run: and the one after it is begun.
	pub fn next_run(&mut self) -> Ahead<R> {
		let read = match self.coming.take() {
			Some(coming) => coming
				.join()
				.unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
			None => Ahead::none(),
		};
		self.begin();
		read
	}
}

impl<R: Send + 'static> Drop for Reader<R> {
	/// A run that is still being read, as when a block is refused before
	/// it comes to the run, is waited for: so that no thread is left
	/// reading what nobody wants.
	fn drop(&mut self) {
		if let Some(coming) = self.coming.take() {
			let _ = coming.join();
		}
	}
}

impl fmt::Debug for Tree {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let over = if self.under.is_some() {
			"over another"
		} else {
			"all in mind"
		};
		write!(
			f,
			"a tree of {} levels, {}, {} hashes in mind",
			self.height,
			over,
			self.parts.len()
		)
	}
}

impl Tree {
	/// A tree of `height` levels, all of whose leaves are empty, with
	/// nodes hashed in `domain`.
	pub fn new(height: usize, domain: Domain) -> Self {
		assert!(height <= HEIGHT_MOST, "more levels than a place has bits");
		let mut empty = vec![EMPTY];
		for level in 0..height {
			empty.push(node(domain, &empty[level], &empty[level]));
		}
		Self {
			height,
			domain,
			parts: Arc::default(),
			empty,
			under: None,
			marks: false,
			stamp: 0,
		}
	}

	/// A tree of `height` levels in `domain` that is over `under`, and
	/// as it is until something is put.
	pub fn over(height: usize, domain: Domain, under: Arc<dyn Nodes>) -> Self {
		let mut tree = Self::new(height, domain);
		(tree.under, tree.marks) = (Some(under), true);
		tree
	}

	/// Has a part that becomes empty be kept in mind as one, from now:
	/// for a tree that is to be set over another later.
	pub fn mark(&mut self) {
		self.marks = true;
	}

	/// Has what is put from now be put at the time `stamp`.
	pub fn stamp(&mut self, stamp: u64) {
		self.stamp = stamp;
	}

	/// Has all that is in mind be as if put at the time `stamp`.
	pub fn restamp(&mut self, stamp: u64) {
		self.stamp = stamp;
		Arc::make_mut(&mut self.parts)
			.values_mut()
			.for_each(|part| *part = Part::new(part.hash, stamp));
	}

	/// Sets the tree over `under`, which has all that was put in this
	/// one up to the time `upto`: what was put up to then is let go,
	/// and is read from under.
	pub fn rebase(&mut self, under: Arc<dyn Nodes>, upto: u64) {
		(self.under, self.marks) = (Some(under), true);
		// (Those that are kept, in a table of their own that is as large
		// as they are, and no larger: the one that held them all is let
		// go, and given back. Not made, where none is let go.)
		let kept = |part: &&Part| part.stamp() > upto;
		let count = self.parts.values().filter(kept).count();
		if count < self.parts.len() {
			let mut parts = HashMap::with_capacity(count);
			let kept = self.parts.iter().filter(|(_, part)| part.stamp() > upto);
			parts.extend(kept.map(|(at, part)| (*at, *part)));
			self.parts = Arc::new(parts);
		}
	}

	/// How many hashes are in mind, empty parts that are kept as such
	/// among them.
	pub fn in_mind(&self) -> usize {
		self.parts.len()
	}

	/// Every part that is in mind, with its level and its place: its
	/// hash, or nothing for one that is empty.
	pub fn minded(&self) -> impl Iterator<Item = ((usize, u128), Option<Digest>)> + '_ {
		// (By their levels, and their places in each: as they are kept
		// in no order.)
		let mut all: Vec<((usize, u128), Digest)> = (self.parts.iter())
			.map(|(at, part)| (of_at(at), part.hash))
			.collect();
		all.sort_unstable_by_key(|(at, _)| *at);
		let full = |((level, place), hash): ((usize, u128), Digest)| {
			(
				(level, place),
				Some(hash).filter(|hash| *hash != self.empty[level]),
			)
		};
		all.into_iter().map(full)
	}

	/// How many levels the tree has.
	pub fn height(&self) -> usize {
		self.height
	}

	/// The domain that its nodes are hashed in.
	pub fn domain(&self) -> Domain {
		self.domain
	}

	/// The hash of the part at `place` of the level `level`.
	fn part(&self, level: usize, place: u128) -> Digest {
		if let Some(part) = self.parts.get(&at_of(level, place)) {
			return part.hash;
		}
		let under = self
			.under
			.as_ref()
			.and_then(|under| under.node(level, place));
		under.unwrap_or(self.empty[level])
	}

	/// Whether the tree has the place `place`.
	fn has(&self, place: u128) -> bool {
		self.height == HEIGHT_MOST || place >> self.height == 0
	}

	/// The root: the hash of the whole tree.
	pub fn root(&self) -> Digest {
		self.part(self.height, 0)
	}

	/// The leaf at `place`: [`EMPTY`], if none is there.
	pub fn leaf(&self, place: u128) -> Digest {
		assert!(self.has(place), "a place that the tree has not");
		self.part(0, place)
	}

	/// The hashes beside the way up from the leaf at `place`, the
	/// lowest first.
	pub fn beside(&self, place: u128) -> Vec<Digest> {
		self.beside_with(place, None)
	}

	/// The same, where `read` is the way up from `place` as what is
	/// under has it, if it was read from there already ([`Read`]): it
	/// is not asked for again, and what is in mind is put in its stead
	/// as ever. (Of a tree that is over nothing, it is not looked at.)
	pub fn beside_with(&self, place: u128, read: Option<&[Digest]>) -> Vec<Digest> {
		let mut beside = Vec::new();
		self.beside_into(place, read, &mut beside);
		beside
	}

	/// The same, put in `into` in the stead of what was there: so that
	/// whoever asks for the hashes beside many places, one after
	/// another, as a block's are asked for, has room for them once.
	pub fn beside_into(&self, place: u128, read: Option<&[Digest]>, into: &mut Vec<Digest>) {
		assert!(self.has(place), "a place that the tree has not");
		let read = read.filter(|read| read.len() == self.height && self.under.is_some());
		// What is under gives the whole way at once, if it can: and what
		// is in mind is put in its stead. (Not asked, where all of it is
		// in mind.)
		let minded = |level: usize| self.parts.contains_key(&at_of(level, (place >> level) ^ 1));
		let wanted = self
			.under
			.as_ref()
			.filter(|_| read.is_none() && !(0..self.height).all(minded));
		let asked = wanted.and_then(|under| under.beside(place));
		let asked = asked.filter(|under| under.len() == self.height);
		let under = read.or(asked.as_deref());
		let other = |level: usize| {
			let at = (place >> level) ^ 1;
			match (self.parts.get(&at_of(level, at)), under) {
				(Some(part), _) => part.hash,
				(None, Some(under)) => under[level],
				(None, None) => self.part(level, at),
			}
		};
		into.clear();
		into.extend((0..self.height).map(other));
	}

	/// Puts `leaf` at `place`, in the stead of what was there: an empty
	/// one takes a leaf out.
	pub fn put(&mut self, place: u128, leaf: Digest) {
		self.put_with(place, leaf, None);
	}

	/// The same, where `read` is the way up from `place` as what is
	/// under has it, if it was read already ([`Tree::beside_with`]).
	pub fn put_with(&mut self, place: u128, leaf: Digest, read: Option<&[Digest]>) {
		// Over what is under, the way is had at once ([`Tree::beside`]).
		match self.under.is_some() {
			true => {
				let beside = self.beside_with(place, read);
				self.put_as(place, leaf, Some(&beside));
			}
			false => self.put_as(place, leaf, None),
		}
	}

	/// The same, where `beside` are the hashes beside the way up from
	/// `place` as the tree has them now ([`Tree::beside`]): which
	/// whoever puts the leaf had to have, and which are not looked
	/// for again. Where the tree is over a store, looking for them is
	/// most of what putting a leaf costs.
	pub fn put_beside(&mut self, place: u128, leaf: Digest, beside: &[Digest]) {
		assert!(beside.len() == self.height, "the hashes of another tree");
		self.put_as(place, leaf, Some(beside));
	}

	fn put_as(&mut self, place: u128, leaf: Digest, beside: Option<&[Digest]>) {
		assert!(self.has(place), "a place that the tree has not");
		let mut below = leaf;
		for level in 0..=self.height {
			let at = if level == HEIGHT_MOST {
				0
			} else {
				place >> level
			};
			// What is empty is not kept: unless it is to be known as
			// empty, where what is under may have it otherwise.
			match below == self.empty[level] && !self.marks {
				true => Arc::make_mut(&mut self.parts).remove(&at_of(level, at)),
				false => {
					let part = Part::new(below, self.stamp);
					Arc::make_mut(&mut self.parts).insert(at_of(level, at), part)
				}
			};
			if level < self.height {
				let other = match beside {
					Some(beside) => beside[level],
					None => self.part(level, at ^ 1),
				};
				below = match at & 1 {
					0 => node(self.domain, &below, &other),
					_ => node(self.domain, &other, &below),
				};
			}
		}
	}

	/// How many hashes are kept in mind of parts that are not empty:
	/// nothing, for a tree with no leaf that is all in mind.
	pub fn kept(&self) -> usize {
		self.parts().count()
	}

	/// The hash of the part at the level `level` and the place `at`
	/// among the parts of that level: none, for one that is empty.
	pub fn kept_at(&self, level: usize, at: u128) -> Option<Digest> {
		Some(self.part(level, at)).filter(|hash| *hash != self.empty[level])
	}

	/// Every hash that is in mind of a part that is not empty, with
	/// its level and its place: all of the tree's, if it is all in
	/// mind.
	pub fn parts(&self) -> impl Iterator<Item = ((usize, u128), Digest)> + '_ {
		self.minded().filter_map(|(at, hash)| Some((at, hash?)))
	}

	/// A tree of `height` levels in `domain` whose hashes are `parts`,
	/// as another tree kept them ([`Tree::parts`]): none is made
	/// again, and that they are a tree's is for whoever kept them to
	/// know.
	pub fn of_parts(
		height: usize,
		domain: Domain,
		parts: impl IntoIterator<Item = ((usize, u128), Digest)>,
	) -> Self {
		let mut tree = Self::new(height, domain);
		tree.parts = Arc::new(
			parts
				.into_iter()
				.map(|((level, place), hash)| (at_of(level, place), Part::new(hash, 0)))
				.collect(),
		);
		tree
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::hash::Domain;
	use crate::tree::{EMPTY, Nodes, Tree, climb, node};
	use std::collections::BTreeMap;
	use std::sync::Arc;

	#[test]
	fn tree_empty() {
		// A tree with no leaf is the hash of nothing, as many levels
		// up as it has: and nothing of it is kept.
		for height in [0, 1, 5, 41, 128] {
			let tree = Tree::new(height, Domain::Outputs);
			let mut root = EMPTY;
			for _ in 0..height {
				root = node(Domain::Outputs, &root, &root);
			}
			assert_eq!(tree.root(), root, "{} levels", height);
			assert_eq!((tree.kept(), tree.height()), (0, height));
			assert_eq!(tree.leaf(0), EMPTY);
			assert_eq!(tree.beside(0).len(), height);
			assert_eq!(climb(Domain::Outputs, &EMPTY, 0, &tree.beside(0)), root);
		}
		// The domain is in every hash.
		let (outputs, names) = (Tree::new(3, Domain::Outputs), Tree::new(3, Domain::Names));
		assert_ne!(outputs.root(), names.root());
		assert_eq!(names.domain(), Domain::Names);
	}

	#[test]
	fn tree_leaves() {
		// Leaves put in, each found by its way up: and taken out, the
		// tree is as it was.
		for (height, places) in [
			(3, vec![0u128, 5, 7]),
			(41, vec![1, 1 << 40, (1 << 41) - 1]),
			(128, vec![3, 1 << 127, u128::MAX]),
		] {
			let mut tree = Tree::new(height, Domain::Names);
			let empty = tree.root();
			let mut roots = vec![empty];
			for (at, place) in places.iter().enumerate() {
				let leaf = [at as u8 + 1; 32];
				// The way up from the empty place comes to the root as
				// it is, and from the leaf to the root as it is then.
				let beside = tree.beside(*place);
				assert_eq!(climb(Domain::Names, &EMPTY, *place, &beside), tree.root());
				tree.put(*place, leaf);
				assert_eq!(climb(Domain::Names, &leaf, *place, &beside), tree.root());
				assert_eq!(tree.leaf(*place), leaf);
				assert!(!roots.contains(&tree.root()));
				roots.push(tree.root());
			}
			// Each is still found, by a way that the others are beside.
			for (at, place) in places.iter().enumerate() {
				let leaf = [at as u8 + 1; 32];
				assert_eq!(
					climb(Domain::Names, &leaf, *place, &tree.beside(*place)),
					tree.root()
				);
				// And not at another place, nor as another leaf.
				let other = climb(Domain::Names, &leaf, *place ^ 1, &tree.beside(*place));
				assert_ne!(other, tree.root());
				let other = climb(Domain::Names, &[9; 32], *place, &tree.beside(*place));
				assert_ne!(other, tree.root());
			}
			// Taken out in another order, the roots go back the way
			// that they came where the order is the same, and to the
			// empty tree in any.
			for place in places.iter().rev() {
				assert_eq!(tree.root(), roots.pop().unwrap());
				tree.put(*place, EMPTY);
			}
			assert_eq!((tree.root(), tree.kept()), (empty, 0));
		}
	}

	#[test]
	fn tree_order() {
		// The same leaves, however they came to be there, are the same
		// tree.
		let leaves: Vec<(u128, [u8; 32])> = (0..20u8)
			.map(|at| (u128::from(at) * 977 % 512, [at + 1; 32]))
			.collect();
		let mut forward = Tree::new(9, Domain::Outputs);
		let mut backward = Tree::new(9, Domain::Outputs);
		for (place, leaf) in &leaves {
			forward.put(*place, *leaf);
		}
		for (place, leaf) in leaves.iter().rev() {
			backward.put(*place, [0xee; 32]);
			backward.put(*place, *leaf);
		}
		assert_eq!(forward.root(), backward.root());
		assert_eq!(forward.kept(), backward.kept());
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_place() {
		Tree::new(3, Domain::Outputs).put(8, [1; 32]);
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_leaf() {
		Tree::new(3, Domain::Outputs).leaf(8);
	}

	#[test]
	#[should_panic(expected = "a place that the tree has not")]
	fn tree_no_way() {
		Tree::new(3, Domain::Outputs).beside(8);
	}

	#[test]
	#[should_panic(expected = "more levels than a place has bits")]
	fn tree_too_high() {
		Tree::new(129, Domain::Outputs);
	}

	#[test]
	fn tree_parts() {
		// A tree is kept as the hashes of its parts that are not
		// empty, and is the same tree made of them again.
		let mut tree = Tree::new(41, Domain::Outputs);
		assert_eq!(tree.parts().count(), 0);
		for place in [0u128, 5, 6, 1 << 30] {
			tree.put(place, [place as u8 + 1; 32]);
		}
		tree.put(5, EMPTY);
		assert_eq!(tree.parts().count(), tree.kept());
		assert_eq!(tree.kept_at(0, 6), Some([7; 32]));
		assert_eq!(tree.kept_at(41, 0), Some(tree.root()));
		assert_eq!((tree.kept_at(0, 5), tree.kept_at(3, 9)), (None, None));
		let again = Tree::of_parts(41, Domain::Outputs, tree.parts());
		assert_eq!((again.root(), again.kept()), (tree.root(), tree.kept()));
		for place in [0u128, 5, 6, 7, 1 << 30] {
			assert_eq!(again.leaf(place), tree.leaf(place));
			assert_eq!(again.beside(place), tree.beside(place));
		}
		// And goes on as the other does.
		let mut both = [tree, again];
		for tree in &mut both {
			tree.put(9, [9; 32]);
			tree.put(0, EMPTY);
		}
		assert_eq!(both[0].root(), both[1].root());
		assert!(both[0].parts().eq(both[1].parts()));
	}

	/// A tree's hashes, as something that is not in mind has them.
	struct Under(BTreeMap<(usize, u128), Digest>);

	impl Nodes for Under {
		fn node(&self, level: usize, place: u128) -> Option<Digest> {
			self.0.get(&(level, place)).copied()
		}
	}

	#[test]
	fn tree_put_beside() {
		// A leaf put with the hashes beside its way, which were had
		// already, is put as any is: in a tree that is all in mind,
		// and in one that is over another.
		let mut whole = Tree::new(41, Domain::Outputs);
		for place in [0u128, 5, 6, 1 << 30] {
			whole.put(place, [place as u8 + 1; 32]);
		}
		let under = Arc::new(Under(whole.parts().collect()));
		let mut over = Tree::over(41, Domain::Outputs, under);
		let mut given = (whole.clone(), over.clone());
		for (place, leaf) in [
			(9u128, [9; 32]),
			(5, EMPTY),
			(6, [7; 32]),
			(1 << 40, [8; 32]),
		] {
			whole.put(place, leaf);
			over.put(place, leaf);
			for tree in [&mut given.0, &mut given.1] {
				let beside = tree.beside(place);
				tree.put_beside(place, leaf, &beside);
			}
			assert_eq!(given.0.root(), whole.root());
			assert_eq!(given.1.root(), whole.root());
			assert_eq!(given.0.beside(place), whole.beside(place));
			assert_eq!(given.1.beside(place), over.beside(place));
			assert_eq!(given.1.in_mind(), over.in_mind());
		}
	}

	#[test]
	fn tree_over() {
		// A tree over another is the same tree as one that is all in
		// mind: with only what was put since in mind, and what became
		// empty kept as empty.
		let mut whole = Tree::new(41, Domain::Outputs);
		for place in [0u128, 5, 6, 1 << 30] {
			whole.put(place, [place as u8 + 1; 32]);
		}
		let under = || Arc::new(Under(whole.parts().collect()));
		let mut over = Tree::over(41, Domain::Outputs, under());
		assert_eq!((over.root(), over.in_mind()), (whole.root(), 0));
		let same = |over: &Tree, whole: &Tree| {
			assert_eq!(over.root(), whole.root());
			for place in [0u128, 1, 5, 6, 7, 9, 1 << 30] {
				assert_eq!(over.leaf(place), whole.leaf(place));
				assert_eq!(over.beside(place), whole.beside(place));
			}
			for (level, at) in [(0, 5u128), (1, 2), (3, 0), (41, 0), (30, 1), (7, 9)] {
				assert_eq!(over.kept_at(level, at), whole.kept_at(level, at));
			}
		};
		same(&over, &whole);
		// A leaf put, and a leaf taken out: which what is under still
		// has.
		let mut later = whole.clone();
		for tree in [&mut over, &mut later] {
			tree.stamp(1);
			tree.put(9, [9; 32]);
			tree.stamp(2);
			tree.put(5, EMPTY);
		}
		same(&over, &later);
		// Two ways up, of 42 hashes each, that are one from the fifth
		// level.
		assert_eq!(over.in_mind(), 2 * 42 - 38);
		assert_eq!(over.kept_at(0, 5), None);
		assert!(
			over.minded()
				.any(|(at, hash)| at == (0, 5) && hash.is_none())
		);
		assert!(over.parts().all(|(at, _)| at != (0, 5)));
		// Set over what has all that was put up to the first time:
		// what was put then is let go, and the rest is still in mind.
		let first = {
			let mut first = whole.clone();
			first.put(9, [9; 32]);
			Arc::new(Under(first.parts().collect()))
		};
		let mut rebased = over.clone();
		rebased.rebase(first, 1);
		same(&rebased, &later);
		assert_eq!(rebased.in_mind(), 42);
		// And over what has all of it: nothing is in mind.
		rebased.rebase(Arc::new(Under(later.parts().collect())), 2);
		same(&rebased, &later);
		assert_eq!(rebased.in_mind(), 0);
		// A tree that is all in mind, and marks what is empty, is set
		// over another the same way: what was taken out of it since
		// is not taken from under.
		let mut marked = Tree::new(41, Domain::Outputs);
		marked.mark();
		marked.put(3, [3; 32]);
		marked.put(4, [4; 32]);
		marked.restamp(5);
		let kept = Arc::new(Under(marked.parts().collect()));
		marked.stamp(6);
		marked.put(3, EMPTY);
		marked.rebase(kept, 5);
		assert_eq!((marked.leaf(3), marked.leaf(4)), (EMPTY, [4; 32]));
		assert_eq!(marked.in_mind(), 42);
		let mut plain = Tree::new(41, Domain::Outputs);
		plain.put(4, [4; 32]);
		assert_eq!(marked.root(), plain.root());
	}
}
