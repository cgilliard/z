//! The chain's outputs: those that are not spent, as a tree of their
//! leaves by position ([`crate::tree`]), and what a block does to
//! them, as it is outside any proof.
//!
//! # The tree
//!
//! A position for each output that was ever made, in the order that
//! they were made: 41 bits of them. An output's leaf is put at the
//! next position when it is made, and taken out when it is spent, so
//! that the place is empty again: and stays so, as positions are not
//! used twice. The root of the tree is what a block's header says the
//! outputs are, after it.
//!
//! # What a block does to it
//!
//! One thing at a time, each a step from what is [`Kept`] to what is
//! kept after: a leaf taken out, which must be there, or a leaf put
//! in, where none is. The step makes the root anew, by the hashes
//! beside the leaf's way up, and takes what it did into a hash. The
//! logic of the block makes the same hash, of what its inputs and
//! outputs ask of the tree ([`crate::logic`]): so what was asked is
//! what was done, and nothing else was. In a proof a step is a row,
//! and the two hashes are held to be one.
//!
//! [`Outputs::apply`] is the whole of it for a block of payments: the
//! logic's steps and the tree's, together.

use crate::hash::{Digest, Domain, hash_in};
use crate::logic::{CAPACITY, PUT, Refused, Registers, TAKEN, to_tree};
use crate::name::{self, Op, REVEAL_UNTIL};
use crate::names::{self, Names};
use crate::payment::{self, MEMO, Transaction};
use crate::policy;
use crate::tree::{self, Ahead, EMPTY, Nodes, ReadMany, Reader, Reads, Tree};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// How many bytes an output is, where all of them are written.
const RECORD: usize = 72;

/// How many levels the tree of outputs has.
pub const HEIGHT: usize = 41;

/// An output that is not spent, as whoever keeps the tree has it: all
/// that its leaf is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
	pub commitment: Digest,
	pub memo: [u8; MEMO],
	pub amount: u64,
	/// The height of the block that made it.
	pub made: u32,
}

impl Record {
	/// How many bytes a record is, as it is kept.
	pub const BYTES: usize = 64;

	pub fn leaf(&self) -> Digest {
		payment::leaf(&self.commitment, &self.memo, self.amount, self.made)
	}

	/// The record as it is kept: what it is paid to, its bytes, its
	/// amount and the height that it was made at, numbers the lowest
	/// byte first.
	pub fn to_bytes(&self) -> [u8; Self::BYTES] {
		let mut bytes = [0; Self::BYTES];
		bytes[..32].copy_from_slice(&self.commitment);
		bytes[32..52].copy_from_slice(&self.memo);
		bytes[52..60].copy_from_slice(&self.amount.to_le_bytes());
		bytes[60..].copy_from_slice(&self.made.to_le_bytes());
		bytes
	}

	/// The record that `bytes` are: none, if they are not so many.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let bytes: &[u8; Self::BYTES] = bytes.try_into().ok()?;
		Some(Self {
			commitment: bytes[..32].try_into().ok()?,
			memo: bytes[32..52].try_into().ok()?,
			amount: u64::from_le_bytes(bytes[52..60].try_into().ok()?),
			made: u32::from_le_bytes(bytes[60..].try_into().ok()?),
		})
	}
}

/// What a step on the tree leaves for the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
	/// How many steps there have been.
	pub number: u32,
	/// The root of the tree.
	pub root: Digest,
	/// The hash of all that has been done to it.
	pub tree: Digest,
}

/// How many words what is kept is, as it is on the bus and as it is
/// hashed.
pub const WORDS: usize = 17;

impl Kept {
	/// What a block begins from, when the tree has the root `root`.
	pub fn begin(root: Digest) -> Self {
		Self {
			number: 0,
			root,
			tree: [0; 32],
		}
	}

	/// What is kept as words, in the order that they are on the bus.
	pub fn words(&self) -> [u32; WORDS] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let hashes = self.root.chunks_exact(4).chain(self.tree.chunks_exact(4));
		let words: Vec<u32> = std::iter::once(self.number)
			.chain(hashes.map(word))
			.collect();
		words.try_into().expect("so many words")
	}

	/// The hash of what is kept: what a proof states of where a run of
	/// steps begins, or ends.
	pub fn hash(&self) -> Digest {
		let bytes: Vec<u8> = self
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		hash_in(Domain::Thread, &[&bytes])
	}

	/// One thing done: the leaf `leaf` taken out at `position`, or put
	/// in there, as `what` says, where `beside` are the hashes beside
	/// its way up. It is refused if the tree is not, there, what the
	/// step is to find: the leaf, to take it out, or nothing, to put
	/// it in.
	pub fn step(
		&self,
		what: u32,
		position: u64,
		leaf: &Digest,
		beside: &[Digest],
	) -> Result<Self, Refused> {
		let (old, new) = match what {
			TAKEN => (*leaf, EMPTY),
			_ => (EMPTY, *leaf),
		};
		let shaped = beside.len() == HEIGHT && position < CAPACITY;
		let place = u128::from(position);
		if !shaped || tree::climb(Domain::Outputs, &old, place, beside) != self.root {
			return Err(Refused::NotThere);
		}
		Ok(Self {
			number: self.number + 1,
			root: tree::climb(Domain::Outputs, &new, place, beside),
			tree: to_tree(&self.tree, what, position, leaf),
		})
	}
}

/// The outputs that are not spent.
///
/// They may be all in mind, as whoever proves has them, and the tests.
/// Or they may be **over** outputs that are not in mind, as a store
/// has them ([`Under`]): then only the outputs that are other than
/// what is under are kept here, each with when it was put, and one
/// that is not here is read from under, as the hashes of the tree are
/// ([`Tree`]). An output that was spent is kept as spent, since what
/// is under may have it still. When what is under has caught up, the
/// outputs are set over that, and let go of what they kept
/// ([`Outputs::rebase`]). So a copy is of what is in mind and no
/// more: which is little, where the rest is under.
#[derive(Clone)]
pub struct Outputs {
	tree: Tree,
	/// The position that the next output takes.
	next: u64,
	/// Each output that is in mind, or that it is spent, with when it
	/// was put.
	/// (Shared with the copies, until one of them is put to: as the
	/// tree's hashes are.)
	records: Arc<BTreeMap<u64, (Option<Record>, u64)>>,
	/// What the outputs are over, if they are not all in mind.
	under: Option<Arc<dyn Under>>,
	/// Whether an output that is spent is kept in mind as spent.
	marks: bool,
	stamp: u64,
	/// What a trial put, where the outputs are only tried
	/// ([`Outputs::tried`]): read before all else, and put to in the stead
	/// of what is in mind, which is then not copied for each that is tried.
	scratch: Option<BTreeMap<u64, Option<Record>>>,
}

/// Outputs that are not in mind: as a store has them.
pub trait Under: Send + Sync {
	/// The output at `position`, if one is there and not spent.
	fn record(&self, position: u64) -> Option<Record>;
	/// The hash of the part of the tree at `place` of the level
	/// `level`: none, for one that is empty.
	fn node(&self, level: usize, place: u64) -> Option<Digest>;
	/// Gives `visit` every output whose position is `from` or after
	/// and before `until`, with its position, in the order of the
	/// positions.
	fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record));
	/// The hashes beside the way up from `position`, the lowest first,
	/// if they can be had at once ([`Nodes::beside`]).
	fn beside(&self, _position: u64) -> Option<Vec<Digest>> {
		None
	}
	/// The output that was at `position` and is spent, if it is kept
	/// still: as a state keeps what the blocks that it can undo spent.
	fn spent(&self, _position: u64) -> Option<Record> {
		None
	}
	/// Gives `visit` each output of no amount, which is a commitment
	/// to a name, with its position and the height that it was made
	/// at: in the order of the positions, for as long as it says to
	/// go on.
	fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool);
	/// What is kept at each of `positions`, which ascend: the output,
	/// and whether it is unspent ([`Under::record`], [`Under::spent`]);
	/// and if `ways`, the hashes beside the way up from each
	/// ([`Under::beside`]). All of them at once, as a store that has
	/// them in pages reads many far sooner than one after another. None,
	/// if they cannot be had so: and each is asked for by itself, when
	/// it is wanted.
	fn read_ahead(&self, _positions: &[u64], _ways: bool) -> Option<Reads<Record>> {
		None
	}
}

/// How many positions are read ahead at a time, for a block ([`Reader`]):
/// their ways up are some megabytes. (Where the build is not optimised,
/// as the tests' is, fewer: so that the blocks of the tests are read in
/// several runs. What is read does not go by how many are read at once.)
const AHEAD: usize = if cfg!(debug_assertions) { 256 } else { 4096 };

/// What a block that was applied did, to take it back by: each output
/// that it spent, with its position; and what the names had at each
/// place that it put a record at, before it ([`Names::was`]).
pub type Done = (Vec<(u64, Record)>, Vec<(u128, Option<name::Record>)>);

/// The tree of outputs that are under, for the tree that is over it.
struct Beneath(Arc<dyn Under>);

impl Nodes for Beneath {
	fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.0.node(level, u64::try_from(place).ok()?)
	}

	fn beside(&self, place: u128) -> Option<Vec<Digest>> {
		self.0.beside(u64::try_from(place).ok()?)
	}
}

impl fmt::Debug for Outputs {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"outputs to the position {}, {:?}, {} in mind",
			self.next,
			self.tree,
			self.records.len()
		)
	}
}

impl Default for Outputs {
	fn default() -> Self {
		Self::new()
	}
}

/// How a block is applied: with the signatures of its transactions
/// taken for checked, or not; and with the tree gone through, or not.
#[derive(Clone, Copy)]
struct How {
	signed: bool,
	trees: bool,
}

/// What a block of payments came to: the registers that its logic
/// ended with, and what was kept of the tree at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
	pub logic: Registers,
	pub kept: Kept,
	/// What was kept of the tree of names at the end.
	pub named: names::Kept,
}

impl Outputs {
	/// No outputs yet.
	pub fn new() -> Self {
		Self {
			tree: Tree::new(HEIGHT, Domain::Outputs),
			next: 0,
			records: Arc::default(),
			under: None,
			marks: false,
			stamp: 0,
			scratch: None,
		}
	}

	/// The outputs that `under` has, whose next position is `next`:
	/// with none of them in mind.
	pub fn over(next: u64, under: Arc<dyn Under>) -> Self {
		let beneath = Arc::new(Beneath(Arc::clone(&under)));
		Self {
			tree: Tree::over(HEIGHT, Domain::Outputs, beneath),
			next,
			records: Arc::default(),
			under: Some(under),
			marks: true,
			stamp: 0,
			scratch: None,
		}
	}

	/// Has an output that is spent be kept in mind as spent, from now,
	/// and a part of the tree that becomes empty as empty: for outputs
	/// that are to be set over others later.
	pub fn marked(mut self) -> Self {
		self.marks = true;
		self.tree.mark();
		self
	}

	/// Has what is put from now be put at the time `stamp`: a number
	/// that whoever has the outputs gives them.
	pub fn stamp(&mut self, stamp: u64) {
		self.stamp = stamp;
		self.tree.stamp(stamp);
	}

	/// Has all that is in mind be as if put at the time `stamp`.
	pub fn restamp(&mut self, stamp: u64) {
		self.stamp = stamp;
		self.tree.restamp(stamp);
		Arc::make_mut(&mut self.records)
			.values_mut()
			.for_each(|record| record.1 = stamp);
	}

	/// Sets the outputs over `under`, which has all that was put in
	/// these up to the time `upto`: what was put up to then is let go,
	/// and is read from under.
	pub fn rebase(&mut self, under: Arc<dyn Under>, upto: u64) {
		self.tree
			.rebase(Arc::new(Beneath(Arc::clone(&under))), upto);
		(self.under, self.marks) = (Some(under), true);
		match Arc::get_mut(&mut self.records) {
			Some(records) => records.retain(|_, record| record.1 > upto),
			None => {
				let kept = self.records.iter().filter(|(_, record)| record.1 > upto);
				self.records = Arc::new(kept.map(|(at, record)| (*at, *record)).collect());
			}
		}
	}

	/// How many outputs and hashes of the tree are in mind: those that
	/// are kept as spent, or as empty, among them.
	pub fn in_mind(&self) -> usize {
		self.records.len() + self.tree.in_mind()
	}

	/// Puts `record` at `position`, or has nothing be there.
	fn set(&mut self, position: u64, record: Option<Record>) {
		if let Some(put) = self.scratch.as_mut() {
			put.insert(position, record);
			return;
		}
		match record.is_none() && !self.marks {
			true => {
				Arc::make_mut(&mut self.records).remove(&position);
			}
			false => drop(Arc::make_mut(&mut self.records).insert(position, (record, self.stamp))),
		}
	}

	/// The root of the tree.
	pub fn root(&self) -> Digest {
		self.tree.root()
	}

	/// The tree.
	pub fn tree(&self) -> &Tree {
		&self.tree
	}

	/// The position that the next output takes.
	pub fn next(&self) -> u64 {
		self.next
	}

	/// The output at `position`, if one is there and not spent.
	pub fn record(&self, position: u64) -> Option<Record> {
		match self.records.get(&position) {
			Some((record, _)) => *record,
			None => self.under.as_ref()?.record(position),
		}
	}

	/// The output that was at `position` and was spent by a block that
	/// can still be taken back, as what is under keeps it ([`Under::spent`]).
	pub fn taken(&self, position: u64) -> Option<Record> {
		self.under.as_ref()?.spent(position)
	}

	/// The same of each of `positions`, in their order: read ahead from
	/// under, a run at a time, as a block's are.
	pub fn taken_all(&self, positions: &[u64]) -> Vec<Option<Record>> {
		let mut reader = self.reader(positions, false);
		let mut ahead = Ahead::none();
		let mut taken = Vec::with_capacity(positions.len());
		for (at, position) in positions.iter().enumerate() {
			if at % AHEAD == 0 {
				ahead = reader.next_run();
			}
			let read = ahead.get(u128::from(*position));
			let spent = |(record, live): (Record, bool)| (!live).then_some(record);
			taken.push(match read {
				Some(record) => record.and_then(spent),
				None => self.taken(*position),
			});
		}
		taken
	}

	/// What reads ahead from under the outputs at `positions`, and the
	/// ways up from them if `ways`, a run of [`AHEAD`] of them at a time,
	/// in their order: nothing is, where the outputs are all in mind.
	fn reader(&self, positions: &[u64], ways: bool) -> Reader<Record> {
		self.reader_of(positions.chunks(AHEAD).map(<[u64]>::to_vec).collect(), ways)
	}

	/// The same, of runs that are as they are given.
	fn reader_of(&self, runs: Vec<Vec<u64>>, ways: bool) -> Reader<Record> {
		let read = self.under.clone().map(|under| -> ReadMany<Record> {
			Arc::new(move |places: &[u128]| {
				let positions: Vec<u64> = places.iter().map(|place| *place as u64).collect();
				under.read_ahead(&positions, ways)
			})
		});
		let run = |run: Vec<u64>| run.into_iter().map(u128::from).collect();
		Reader::new(read, runs.into_iter().map(run).collect())
	}

	/// The output at `position`, as [`Outputs::record`] has it, where
	/// `ahead` is what was read ahead from under: what is in mind is
	/// what is other than that.
	fn record_in(&self, ahead: &Ahead<Record>, position: u64) -> Option<Record> {
		if let Some(put) = self.scratch.as_ref().and_then(|put| put.get(&position)) {
			return *put;
		}
		let read = || ahead.get(u128::from(position));
		match (self.records.get(&position), read()) {
			(Some((record, _)), _) => *record,
			(None, Some(read)) => read.filter(|(_, live)| *live).map(|(record, _)| record),
			(None, None) => self.under.as_ref()?.record(position),
		}
	}

	/// The hashes beside the way up from `position`, as
	/// [`Outputs::beside`] has them, where `ahead` is what was read ahead.
	fn beside_in(&self, ahead: &Ahead<Record>, position: u64) -> Vec<Digest> {
		let mut beside = Vec::new();
		self.beside_into(ahead, position, &mut beside);
		beside
	}

	/// The same, put in `into` in the stead of what was there
	/// ([`Tree::beside_into`]).
	fn beside_into(&self, ahead: &Ahead<Record>, position: u64, into: &mut Vec<Digest>) {
		let place = u128::from(position);
		self.tree.beside_into(place, ahead.way(place), into);
	}

	/// Every output, with its position: in the order of their
	/// positions. All of them are read, from what is under too.
	pub fn records(&self) -> Vec<(u64, Record)> {
		self.range(0, u64::MAX)
	}

	/// Each output whose position is `from` or after and before
	/// `until`, with its position: in the order of their positions.
	/// No more is read from what is under than those.
	pub fn range(&self, from: u64, until: u64) -> Vec<(u64, Record)> {
		let mut all = BTreeMap::new();
		if let Some(under) = &self.under {
			under.records(from, until, &mut |position, record| {
				all.insert(position, record);
			});
		}
		for (position, (record, _)) in self.records.range(from..until) {
			match record {
				Some(record) => {
					all.insert(*position, *record);
				}
				None => {
					all.remove(position);
				}
			}
		}
		all.into_iter().collect()
	}

	/// The commitments to names that a block of the height `height`
	/// may sweep, being past the time that they could be revealed in:
	/// by their positions, the lowest first, and no more than `most`.
	pub fn expired(&self, height: u32, most: usize) -> Vec<u64> {
		let past = |made: u32| {
			let since = height.checked_sub(made);
			since.is_some_and(|since| since > REVEAL_UNTIL)
		};
		// As it is now: one that is under may be taken out since.
		let there = |position: u64| {
			let record = self.record(position);
			record.is_some_and(|record| record.amount == 0 && past(record.made))
		};
		let mut found = BTreeSet::new();
		// The heights go as the positions do: after one that is not
		// past its time, none is.
		if let Some(under) = &self.under {
			under.commitments(&mut |position, made| {
				if past(made) && there(position) {
					found.insert(position);
				}
				past(made) && found.len() < most
			});
		}
		for (position, (record, _)) in self.records.iter() {
			if record.is_some_and(|record| record.amount == 0 && past(record.made)) {
				found.insert(*position);
			}
		}
		found.into_iter().take(most).collect()
	}

	/// The hash of the tree's part at the level `level` and the place
	/// `at`: none, for one that is empty.
	pub fn node(&self, level: usize, at: u64) -> Option<Digest> {
		self.tree.kept_at(level, u128::from(at))
	}

	/// Every hash of the tree that is in mind and not of an empty part,
	/// with its level and its place: all of the tree's, of outputs that
	/// are all in mind.
	#[cfg(test)]
	pub fn nodes(&self) -> Vec<((usize, u64), Digest)> {
		let at = |((level, place), hash): ((usize, u128), Digest)| ((level, place as u64), hash);
		self.tree.parts().map(at).collect()
	}

	/// The outputs as they were kept: the next position, each output
	/// with its position ([`Outputs::records`]), and the tree's hashes
	/// ([`Outputs::nodes`]). Nothing is hashed again: that the hashes
	/// are those of the outputs is for whoever kept them to know, and
	/// the root is there to be held to what a header says.
	pub fn kept(
		next: u64,
		records: impl IntoIterator<Item = (u64, Record)>,
		nodes: impl IntoIterator<Item = ((usize, u64), Digest)>,
	) -> Self {
		let wide = |((level, at), hash): ((usize, u64), Digest)| ((level, u128::from(at)), hash);
		let mut outputs = Self::new();
		outputs.tree = Tree::of_parts(HEIGHT, Domain::Outputs, nodes.into_iter().map(wide));
		outputs.next = next;
		let record = |(position, record): (u64, Record)| (position, (Some(record), 0));
		outputs.records = Arc::new(records.into_iter().map(record).collect());
		outputs
	}

	/// The outputs as bytes, for a node that begins from them and
	/// applies no block before: the next position (8), how many there
	/// are (8), and each in the order of its position: the position
	/// (8), what it is paid to (32), its bytes (20), its amount (8) and
	/// the height that it was made at (4). Numbers are the lowest byte
	/// first.
	pub fn to_bytes(&self) -> Vec<u8> {
		let records = self.records();
		let mut bytes = Vec::with_capacity(16 + RECORD * records.len());
		bytes.extend(self.next.to_le_bytes());
		bytes.extend((records.len() as u64).to_le_bytes());
		for (position, record) in &records {
			bytes.extend(position.to_le_bytes());
			bytes.extend(record.commitment);
			bytes.extend(record.memo);
			bytes.extend(record.amount.to_le_bytes());
			bytes.extend(record.made.to_le_bytes());
		}
		bytes
	}

	/// The outputs that `bytes` are: none, if they are not outputs as
	/// they are written, each at a position after the one before and
	/// before the next that is to be taken. The tree is made again
	/// from them, and so is its root: which is for whoever takes them
	/// to hold to what a header states.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let number = |at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
		let (next, count) = (number(0)?, number(8)?);
		if next > CAPACITY || bytes.len() as u64 != 16 + count.checked_mul(RECORD as u64)? {
			return None;
		}
		let mut outputs = Self::new();
		outputs.next = next;
		let mut last = None;
		for record in bytes[16..].chunks_exact(RECORD) {
			let position = u64::from_le_bytes(record[..8].try_into().ok()?);
			if last.is_some_and(|last| position <= last) || position >= next {
				return None;
			}
			last = Some(position);
			let record = Record {
				commitment: record[8..40].try_into().ok()?,
				memo: record[40..60].try_into().ok()?,
				amount: u64::from_le_bytes(record[60..68].try_into().ok()?),
				made: u32::from_le_bytes(record[68..72].try_into().ok()?),
			};
			outputs.tree.put(u128::from(position), record.leaf());
			outputs.set(position, Some(record));
		}
		Some(outputs)
	}

	/// Takes back a block that was applied: the outputs that it spent,
	/// `taken`, are there again, each at its position, and those that
	/// it made are not, so that the next position is `next` as it was
	/// before the block.
	pub fn undo(&mut self, taken: &[(u64, Record)], next: u64) {
		// The ways up from each, read ahead.
		let made = next..self.next.max(next);
		let put = |(position, record): &(u64, Record)| (*position, Some(*record));
		let undone: Vec<(u64, Option<Record>)> = (made.map(|position| (position, None)))
			.chain(taken.iter().map(put))
			.collect();
		let positions: Vec<u64> = undone.iter().map(|(position, _)| *position).collect();
		let mut reader = self.reader(&positions, true);
		let mut ahead = Ahead::none();
		for (at, (position, record)) in undone.into_iter().enumerate() {
			if at % AHEAD == 0 {
				ahead = reader.next_run();
			}
			let leaf = record.map_or(EMPTY, |record| record.leaf());
			let place = u128::from(position);
			self.tree.put_with(place, leaf, ahead.way(place));
			self.set(position, record);
		}
		self.next = next;
	}

	/// The hashes beside the way up from `position`.
	pub fn beside(&self, position: u64) -> Vec<Digest> {
		self.tree.beside(u128::from(position))
	}

	/// Applies the block of `transactions` at the height `height`,
	/// which is given `given` to begin with: all of it, or if any step
	/// is refused, nothing. What it makes is to be what it spends and
	/// is given: whatever the transactions leave is some transaction's
	/// to take, and none of it is left. `signed` is the root of what is known to
	/// be signed, which is carried and not looked at: every input's
	/// signature is checked as it is.
	pub fn apply(
		&mut self,
		height: u32,
		given: u64,
		signed: Digest,
		transactions: &[Transaction],
	) -> Result<Applied, Refused> {
		// A block of payments: one that has an operation on names is
		// for whoever has the names to apply.
		let named = |transaction: &Transaction| !transaction.operations.is_empty();
		if transactions.iter().any(named) {
			return Err(Refused::Unnamed);
		}
		self.apply_with(&mut Names::new(), height, given, signed, transactions)
	}

	/// The same, of a block that may have operations on names
	/// ([`crate::name`]), which are done to `names`: each where it
	/// lies in the block. A block that is refused leaves the names as
	/// they were too.
	pub fn apply_with(
		&mut self,
		names: &mut Names,
		height: u32,
		given: u64,
		signed: Digest,
		transactions: &[Transaction],
	) -> Result<Applied, Refused> {
		let how = How {
			signed: false,
			trees: true,
		};
		self.apply_as(names, height, given, signed, transactions, how)
	}

	/// The same, of transactions whose signatures whoever gives them
	/// has checked already ([`Transaction::signed`]): they are not
	/// checked again. That is the long part of applying a block,
	/// and wants nothing of the outputs: so it can be done before
	/// they are taken.
	pub fn apply_signed(
		&mut self,
		names: &mut Names,
		height: u32,
		given: u64,
		signed: Digest,
		transactions: &[Transaction],
	) -> Result<Applied, Refused> {
		let how = How {
			signed: true,
			trees: true,
		};
		self.apply_as(names, height, given, signed, transactions, how)
	}

	/// Applies the block whose body is `body` at the height `height`:
	/// all of it, or if any of it cannot be, nothing. Each position
	/// that it spends is to have an output, which is taken out, and
	/// each output that it makes is put at the next position: one of
	/// no amount as a commitment to a name. Each record that it puts
	/// is put among the names. That is all: whether its transactions
	/// were signed and held to the rules is for its proof to say, as
	/// is whether what it puts and takes is what they would. What it
	/// did is given, to take it back by.
	pub fn apply_body(
		&mut self,
		names: &mut Names,
		height: u32,
		body: &crate::body::Body,
	) -> Result<Done, Refused> {
		let mut after = self.clone();
		// The outputs that it spends, and the ways up from them and from
		// where each that it makes is put, are read ahead from under, a
		// run at a time, while the run before is gone through.
		let spends = body.spent.len();
		let made = (0..body.made.len() as u64).map(|at| self.next.saturating_add(at));
		let positions: Vec<u64> = body.spent.iter().copied().chain(made).collect();
		let mut reader = self.reader(&positions, true);
		let mut ahead = Ahead::none();
		let mut taken = Vec::with_capacity(spends);
		// (The hashes beside each place, in the same room for all.)
		let mut beside = Vec::new();
		for (at, position) in positions.into_iter().enumerate() {
			if at % AHEAD == 0 {
				ahead = reader.next_run();
			}
			let Some(output) = at.checked_sub(spends).map(|at| &body.made[at]) else {
				let record = after.record_in(&ahead, position);
				let record = record.ok_or(Refused::NotThere)?;
				after.beside_into(&ahead, position, &mut beside);
				after.tree.put_beside(u128::from(position), EMPTY, &beside);
				after.set(position, None);
				taken.push((position, record));
				continue;
			};
			debug_assert_eq!(position, after.next);
			if position >= CAPACITY {
				return Err(Refused::Full);
			}
			let record = Record {
				commitment: crate::body::Body::commitment(output),
				memo: output.memo,
				amount: output.amount,
				made: height,
			};
			after.beside_into(&ahead, position, &mut beside);
			after
				.tree
				.put_beside(u128::from(position), record.leaf(), &beside);
			after.set(position, Some(record));
			after.next = position + 1;
		}
		let mut registry = names.clone();
		let records: Vec<name::Record> = body.named.iter().map(|(_, record)| *record).collect();
		let was = registry.put_all(&records);
		*self = after;
		*names = registry;
		Ok((taken, was))
	}

	/// Whether the block of `transactions` at the height `height`,
	/// which is given `given` to begin with, would be applied: with
	/// what refuses it, if it would not. Nothing is changed, and the
	/// tree of the outputs is not gone through: which is most of what
	/// applying a block costs, and is of no use to whoever wants to
	/// know only whether the transactions hold, as a pool does. An
	/// output is in the tree if it is among the outputs, and so what
	/// is found here is what applying finds. With `signed` set, the
	/// signatures are taken for checked.
	pub fn tried(
		&self,
		names: &Names,
		height: u32,
		given: u64,
		transactions: &[Transaction],
		signed: bool,
	) -> Result<(), Refused> {
		let how = How {
			signed,
			trees: false,
		};
		// (On copies that share all that is in mind, and put to a scratch
		// of their own: what is in mind is not copied, however much it is,
		// for one that is tried.)
		let (mut outputs, mut names) = (self.clone(), names.clone());
		outputs.scratch = Some(BTreeMap::new());
		names.try_only();
		let applied = outputs.apply_as(&mut names, height, given, [0; 32], transactions, how);
		applied.map(|_| ())
	}

	/// One step of the tree, and of what is kept of it: the leaf
	/// `leaf` taken out at `position`, or put in there, as `what`
	/// says. Nothing, where the tree is not gone through.
	fn stepped(
		&mut self,
		kept: Kept,
		(what, position): (u32, u64),
		leaf: &Digest,
		(how, ahead): (How, &Ahead<Record>),
	) -> Result<Kept, Refused> {
		if !how.trees {
			return Ok(kept);
		}
		// The hashes beside the way are looked for once, for the
		// step and for the tree.
		let beside = self.beside_in(ahead, position);
		let kept = kept.step(what, position, leaf, &beside)?;
		let put = match what {
			TAKEN => EMPTY,
			_ => *leaf,
		};
		self.tree.put_beside(u128::from(position), put, &beside);
		Ok(kept)
	}

	fn apply_as(
		&mut self,
		names: &mut Names,
		height: u32,
		given: u64,
		signed: Digest,
		transactions: &[Transaction],
		how: How,
	) -> Result<Applied, Refused> {
		let mut registry = names.clone();
		let mut named = names::Kept::begin(registry.root());
		let mut after = self.clone();
		let mut logic = Registers::begin(height, self.next, given, signed)?;
		let mut kept = Kept::begin(self.root());
		// What the transactions ask of the outputs and the names is read
		// ahead from under, some transactions at a time, while those
		// before them are gone through.
		let mut runs: Vec<(usize, Vec<u64>, Vec<u128>)> = Vec::new();
		let mut next = self.next;
		for (at, transaction) in transactions.iter().enumerate() {
			let full = |run: &(usize, Vec<u64>, Vec<u128>)| run.1.len() + run.2.len() >= AHEAD;
			if runs.last().is_none_or(full) {
				runs.push((at, Vec::new(), Vec::new()));
			}
			let run = runs.last_mut().expect("a run");
			next = asks(transaction, next, &mut run.1, &mut run.2);
		}
		let starts: Vec<usize> = runs.iter().map(|run| run.0).collect();
		let (positions, places) = runs.into_iter().map(|run| (run.1, run.2)).unzip();
		let mut reader = self.reader_of(positions, how.trees);
		let mut naming = registry.reader_of(places);
		let (mut ahead, mut named_ahead) = (Ahead::none(), Ahead::none());
		let mut starts = starts.into_iter().peekable();
		for (at, transaction) in transactions.iter().enumerate() {
			if starts.next_if_eq(&at).is_some() {
				(ahead, named_ahead) = (reader.next_run(), naming.next_run());
			}
			let ahead = (how, &ahead);
			let policies = transaction.policies.len();
			let counts = [
				(transaction.inputs.len() + policies) as u32,
				policies as u32,
				transaction.outputs.len() as u32,
				transaction.operations.len() as u32,
				transaction.covered,
			];
			logic = logic.head(counts, transaction.id(), &transaction.cover())?;
			for input in &transaction.inputs {
				// The output that it names: one that is there, and is
				// of that key and that amount. (Of that amount by its
				// record too: a commitment to a name is whatever bytes
				// its maker will, and its output has no amount.)
				let found = after.record_in(ahead.1, input.position);
				let of = |record: &Record| {
					record.commitment == input.commitment() && record.amount == input.amount
				};
				let record = found.filter(of);
				let record = record.ok_or(Refused::NotThere)?;
				let key = input.key.hash();
				let (next, leaf) = logic.input(
					&key,
					input.amount,
					&record.memo,
					record.made,
					input.position,
				)?;
				kept = after.stepped(kept, (TAKEN, input.position), &leaf, ahead)?;
				after.set(input.position, None);
				logic = next;
			}
			for spend in &transaction.policies {
				// The output that it names: one that is there, and is
				// paid to the policy whose leaf it shows.
				let position = spend.position;
				let found = after.record_in(ahead.1, position);
				let of = |record: &Record| {
					record.commitment == spend.commitment() && record.amount == spend.amount
				};
				let record = found.filter(of);
				let record = record.ok_or(Refused::NotThere)?;
				let (next, leaf) = logic.spend(spend, &record.memo, record.made)?;
				kept = after.stepped(kept, (TAKEN, position), &leaf, ahead)?;
				after.set(position, None);
				logic = next;
			}
			for (at, output) in transaction.outputs.iter().enumerate() {
				let position = logic.next;
				// One that is covered is held to the hash that the
				// head said, with the hash of those after it.
				let (next, leaf) = match logic.covered {
					0 => logic.output(output)?,
					covered => {
						let rest = &transaction.outputs[at + 1..at + covered as usize];
						logic.held(output, &policy::cover(rest))?
					}
				};
				kept = after.stepped(kept, (PUT, position), &leaf, ahead)?;
				let record = Record {
					commitment: output.commitment(),
					memo: output.memo,
					amount: output.amount,
					made: height,
				};
				after.set(position, Some(record));
				after.next = position + 1;
				logic = next;
			}
			for operation in &transaction.operations {
				// What takes an output out, or puts one in: as an
				// input does, and an output.
				let taken = |after: &mut Self, kept: Kept, position: u64, leaf: &Digest| {
					let kept = after.stepped(kept, (TAKEN, position), leaf, ahead)?;
					after.set(position, None);
					Ok::<Kept, Refused>(kept)
				};
				match operation {
					Op::Commit { commit, memo } => {
						let position = logic.next;
						let (next, leaf) = logic.commit(commit, memo)?;
						kept = after.stepped(kept, (PUT, position), &leaf, ahead)?;
						let record = Record {
							commitment: *commit,
							memo: *memo,
							amount: 0,
							made: height,
						};
						after.set(position, Some(record));
						after.next = position + 1;
						logic = next;
					}
					Op::Reveal {
						record,
						salt,
						position,
					} => {
						// The commitment's output: one of no amount,
						// of this salt and this record.
						let commit = record.commit(salt);
						let found = after.record_in(ahead.1, *position);
						let of = |found: &Record| found.commitment == commit && found.amount == 0;
						let found = found.filter(of).ok_or(Refused::NoCommitment)?;
						registry.revealed_in(&named_ahead, record)?;
						let (next, leaf) =
							logic.reveal(record, salt, &found.memo, found.made, *position)?;
						kept = taken(&mut after, kept, *position, &leaf)?;
						// (The tree of the names, not where they are only
						// tried: [`Names::try_only`].)
						if !registry.tried_only() {
							let place = record.name.place();
							let beside = registry.beside_in(&named_ahead, place);
							named = named.step(place, &EMPTY, &record.hash(), &beside)?;
						}
						registry.put_in(&named_ahead, *record);
						logic = next;
					}
					Op::Update {
						record, was, key, ..
					} => {
						let old = registry.updated_in(&named_ahead, record)?;
						// By the key that owns the name: which signed that the
						// record that the name has becomes this one, and not
						// that another did, at another time.
						if key.hash() != old.owner || *was != old.hash() {
							return Err(Refused::NotOwner);
						}
						logic = logic.update(record, &old)?;
						if !registry.tried_only() {
							let place = record.name.place();
							let beside = registry.beside_in(&named_ahead, place);
							named = named.step(place, &old.hash(), &record.hash(), &beside)?;
						}
						registry.put_in(&named_ahead, *record);
					}
					Op::Sweep { position } => {
						// An output of no amount is a commitment's,
						// and no other's.
						let found = after.record_in(ahead.1, *position);
						let found = found.filter(|found| found.amount == 0);
						let found = found.ok_or(Refused::NotThere)?;
						let (next, leaf) =
							logic.sweep(&found.commitment, &found.memo, found.made, *position)?;
						kept = taken(&mut after, kept, *position, &leaf)?;
						logic = next;
					}
				}
			}
			// Its signatures, last: they are the most of what it costs to
			// see that a transaction holds, and one that spends what is
			// not there, or does what it may not, is refused before any
			// is looked at.
			if !how.signed && !transaction.signed() {
				return Err(Refused::Unsigned);
			}
		}
		if !logic.whole() {
			return Err(Refused::NotWhole);
		}
		if logic.made != logic.spent {
			return Err(Refused::Amounts);
		}
		debug_assert!(!how.trees || (kept.root == after.root() && kept.tree == logic.tree));
		debug_assert!(registry.tried_only() || named.root == registry.root());
		debug_assert!(registry.tried_only() || named.done == logic.names);
		*self = after;
		*names = registry;
		Ok(Applied { logic, kept, named })
	}
}

/// What `transaction` asks of the outputs, when the next position is
/// `next`: the positions that it spends and puts at, in the order that
/// it comes to them, put after `positions`; and the places of the names
/// that it puts a record at, after `places`. The next position after it
/// is given.
fn asks(
	transaction: &Transaction,
	next: u64,
	positions: &mut Vec<u64>,
	places: &mut Vec<u128>,
) -> u64 {
	positions.extend(transaction.inputs.iter().map(|input| input.position));
	positions.extend(transaction.policies.iter().map(|spend| spend.position));
	let mut next = next;
	let mut put = |positions: &mut Vec<u64>| {
		positions.push(next);
		next = next.saturating_add(1);
	};
	transaction.outputs.iter().for_each(|_| put(positions));
	for operation in &transaction.operations {
		match operation {
			Op::Commit { .. } => put(positions),
			Op::Reveal {
				record, position, ..
			} => {
				positions.push(*position);
				places.push(record.name.place());
			}
			Op::Update { record, .. } => places.push(record.name.place()),
			Op::Sweep { position } => positions.push(*position),
		}
	}
	next
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::hash::{Domain, hash_in};
	use crate::logic::{PUT, Refused, TAKEN, to_tree};
	use crate::name::{self, Name, Op};
	use crate::names::Names;
	use crate::outputs::Under;
	use crate::outputs::{HEIGHT, Kept, Outputs, Record, WORDS};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::signature::Secret;
	use crate::tree::{EMPTY, Tree};
	use std::collections::BTreeMap;
	use std::sync::Arc;
	use std::sync::OnceLock;

	/// A key for the tests, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	/// An output of `amount` that is paid to the tests' key.
	fn paid(amount: u64) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [amount as u8; 20],
		}
	}

	/// A transaction that spends the outputs of the tests' key at
	/// `spent`, each a position and an amount, and makes `outputs`:
	/// signed by the leaves from `leaf` on.
	fn spending(spent: &[(u64, u64)], outputs: Vec<Output>, leaf: u32) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|(position, amount)| (commitment(&public.hash(), *amount), *position))
			.collect();
		let id = Transaction::id_of(&named, &outputs);
		let input = |(at, (position, amount)): (usize, &(u64, u64))| Input {
			key: public,
			amount: *amount,
			position: *position,
			signature: key().sign(leaf + at as u32, &id),
		};
		Transaction {
			inputs: spent.iter().enumerate().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	#[test]
	fn outputs_kept() {
		// What is kept is in its words and its hash: and a step makes
		// the root anew, and takes what it did into the hash.
		let kept = Kept::begin([3; 32]);
		assert_eq!(kept.words().len(), WORDS);
		for other in [
			Kept { number: 1, ..kept },
			Kept {
				root: [4; 32],
				..kept
			},
			Kept {
				tree: [1; 32],
				..kept
			},
		] {
			assert_ne!(other.words(), kept.words());
			assert_ne!(other.hash(), kept.hash());
		}
		let bytes: Vec<u8> = kept
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		assert_eq!(kept.hash(), hash_in(Domain::Thread, &[&bytes]));

		let mut tree = Tree::new(HEIGHT, Domain::Outputs);
		let kept = Kept::begin(tree.root());
		let beside = tree.beside(5);
		let put = kept.step(PUT, 5, &[9; 32], &beside).unwrap();
		tree.put(5, [9; 32]);
		assert_eq!((put.number, put.root), (1, tree.root()));
		assert_eq!(put.tree, to_tree(&[0; 32], PUT, 5, &[9; 32]));
		// Where a leaf is, none is put: and what is not there is not
		// taken out, nor at another place, nor by a way that is not
		// the tree's.
		assert_eq!(put.step(PUT, 5, &[8; 32], &beside), Err(Refused::NotThere));
		assert_eq!(
			put.step(TAKEN, 5, &[8; 32], &beside),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 4, &[9; 32], &beside),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 5, &[9; 32], &beside[1..]),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 5 + (1 << 41), &[9; 32], &beside),
			Err(Refused::NotThere)
		);
		let taken = put.step(TAKEN, 5, &[9; 32], &beside).unwrap();
		assert_eq!((taken.number, taken.root), (2, kept.root));
		assert_eq!(taken.tree, to_tree(&put.tree, TAKEN, 5, &[9; 32]));
	}

	#[test]
	fn outputs_blocks() {
		// Three blocks: outputs made from what the first is given, then
		// spent, then what those made spent in their turn.
		let mut outputs = Outputs::default();
		assert_eq!(
			(outputs.next(), outputs.root()),
			(0, Tree::new(HEIGHT, Domain::Outputs).root())
		);
		let signed = [0; 32];
		// With no input, what is made is what the block is given.
		let reward = spending(&[], vec![paid(600), paid(400)], 0);
		let first = outputs
			.apply(1, 1000, signed, std::slice::from_ref(&reward))
			.unwrap();
		assert_eq!((first.logic.spent, first.logic.made), (1000, 1000));
		assert_eq!((outputs.next(), first.logic.next), (2, 2));
		assert_eq!(first.kept.root, outputs.root());
		assert_eq!(first.kept.tree, first.logic.tree);
		assert_eq!((first.kept.number, first.logic.number), (2, 3));
		let record = Record {
			commitment: paid(600).commitment(),
			memo: [600u64 as u8; 20],
			amount: 600,
			made: 1,
		};
		assert_eq!(outputs.record(0), Some(record));
		assert_eq!(outputs.root(), {
			let mut tree = Tree::new(HEIGHT, Domain::Outputs);
			tree.put(0, record.leaf());
			tree.put(1, paid(400).leaf(1));
			tree.root()
		});
		// Both spent, in two transactions: one pays a fee.
		let block = [
			spending(&[(0, 600)], vec![paid(350), paid(200)], 0),
			spending(&[(1, 400)], vec![paid(450)], 1),
		];
		let second = outputs.apply(2, 0, signed, &block).unwrap();
		assert_eq!((second.logic.spent, second.logic.made), (1000, 1000));
		assert_eq!(outputs.next(), 5);
		assert!(outputs.record(0).is_none() && outputs.record(1).is_none());
		assert_eq!(
			outputs.record(4).map(|record| (record.amount, record.made)),
			Some((450, 2))
		);
		// The places that were spent are empty again: the tree is of
		// the three that are left.
		let mut tree = Tree::new(HEIGHT, Domain::Outputs);
		for (position, amount) in [(2u128, 350), (3, 200), (4, 450)] {
			tree.put(position, paid(amount).leaf(2));
		}
		assert_eq!(outputs.root(), tree.root());
		assert_eq!(tree.leaf(0), EMPTY);
		let third = outputs
			.apply(
				3,
				0,
				signed,
				&[spending(
					&[(2, 350), (4, 450)],
					vec![paid(700), paid(100)],
					2,
				)],
			)
			.unwrap();
		assert_eq!((third.logic.spent, third.logic.made), (800, 800));
		assert_eq!(outputs.next(), 7);
	}

	#[test]
	fn outputs_refuses() {
		// What a block may not do: and one that is refused leaves the
		// outputs as they were.
		let mut outputs = Outputs::new();
		let signed = [0; 32];
		outputs
			.apply(
				1,
				1000,
				signed,
				&[spending(&[], vec![paid(600), paid(400)], 0)],
			)
			.unwrap();
		let before = (outputs.root(), outputs.next());
		let mut refused = |height: u32, block: &[Transaction]| {
			let refused = outputs.apply(height, 0, signed, block).unwrap_err();
			assert_eq!((outputs.root(), outputs.next()), before);
			// And it is found to be refused, for the same, without
			// the tree's being gone through: as a pool finds it.
			let tried = outputs.tried(&Names::default(), height, 0, block, false);
			assert_eq!(tried, Err(refused));
			assert_eq!((outputs.root(), outputs.next()), before);
			refused
		};
		// An output spent twice, in one transaction or in two.
		assert_eq!(
			refused(2, &[spending(&[(0, 600), (0, 600)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		let twice = [
			spending(&[(0, 600)], vec![paid(1)], 0),
			spending(&[(0, 600)], vec![paid(2)], 1),
		];
		assert_eq!(refused(2, &twice), Refused::NotThere);
		// One that is not there; one of another amount than was made.
		assert_eq!(
			refused(2, &[spending(&[(7, 600)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		assert_eq!(
			refused(2, &[spending(&[(0, 601)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		// One that this block makes: it is there by then, and is too
		// new to spend.
		let own = [
			spending(&[(0, 600)], vec![paid(500)], 0),
			spending(&[(2, 500)], vec![paid(1)], 1),
		];
		assert_eq!(refused(2, &own), Refused::TooNew);
		// One made in the block of this very height: which cannot be,
		// and is refused all the same.
		assert_eq!(
			refused(1, &[spending(&[(0, 600)], vec![paid(1)], 0)]),
			Refused::TooNew
		);
		// A transaction that was changed after it was signed.
		let mut changed = spending(&[(0, 600)], vec![paid(1)], 0);
		changed.outputs[0].amount = 599;
		assert_eq!(refused(2, &[changed]), Refused::Unsigned);
		// An output of no amount.
		assert_eq!(
			refused(2, &[spending(&[(0, 600)], vec![paid(0)], 0)]),
			Refused::NoAmount
		);
		// A block that makes less than it spends, or more.
		for amount in [599, 601] {
			assert_eq!(
				refused(2, &[spending(&[(0, 600)], vec![paid(amount)], 0)]),
				Refused::Amounts
			);
		}
		// With its signatures taken for checked, the one that was
		// changed is not refused for them: but for what it comes to.
		let mut changed = spending(&[(0, 600)], vec![paid(600)], 0);
		changed.outputs[0].amount = 599;
		let names = Names::default();
		let tried = |block: &[Transaction], signed| outputs.tried(&names, 2, 0, block, signed);
		assert_eq!(tried(&[changed.clone()], false), Err(Refused::Unsigned));
		assert_eq!(tried(&[changed], true), Err(Refused::Amounts));
		// And after all that, the output is spent as it should be:
		// which trying finds, and leaves it there.
		let spent = [spending(&[(0, 600)], vec![paid(600)], 0)];
		assert_eq!(tried(&spent, false), Ok(()));
		assert_eq!((outputs.root(), outputs.next()), before);
		assert!(
			outputs
				.apply(2, 0, signed, &[spending(&[(0, 600)], vec![paid(600)], 0)])
				.is_ok()
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn outputs_tried_no_longer_for_what_is_in_mind() {
		// Whether a transaction holds is asked of every one that a pool
		// has, each time a block comes: and by the miner, whose block
		// could not be made, with the chain held all the while. So it
		// is to take no longer for the outputs in mind that the
		// transaction has nothing to do with, as those of the block
		// that just came are: else going through the pool takes the
		// pool times the block, and all who want the chain wait for it.
		// Here one payment of one input is tried where few outputs are
		// in mind, and where a hundred thousand are: fewer than a full
		// block may leave there, of what it spent and made.
		use std::time::{Duration, Instant};
		let names = Names::default();
		let made = |count: usize| {
			let mut outputs = Outputs::new();
			let reward = spending(&[], vec![paid(600); count], 0);
			let given = 600 * count as u64;
			outputs.apply(1, given, [0; 32], &[reward]).unwrap();
			outputs
		};
		let (few, many) = (made(8), made(100_000));
		let block = [spending(&[(0, 600)], vec![paid(600)], 0)];
		// The best of some rounds, each of some tries: what else the
		// machine does is not counted against either.
		let took = |outputs: &Outputs| {
			let round = || {
				let began = Instant::now();
				for _ in 0..16 {
					assert_eq!(outputs.tried(&names, 2, 0, &block, true), Ok(()));
				}
				began.elapsed()
			};
			(0..5).map(|_| round()).min().unwrap_or(Duration::MAX)
		};
		let (with_few, with_many) = (took(&few), took(&many));
		// (Many times as long is let pass: what is looked up among more
		// is found a little later. Not hundreds of times.)
		assert!(
			with_many < with_few * 20,
			"trying one payment of one input took {:?} with 8 outputs in mind and {:?} with 100,000: \
			 all that is in mind is copied for each transaction that is tried",
			with_few / 16,
			with_many / 16
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn outputs_tried_no_longer_for_the_names_in_mind() {
		// A reveal or an update of a name is tried as a payment is, for
		// every one that a pool has, each time a block comes: and the
		// names are copied for it as the outputs are, and the hashes of
		// their tree with them, which are a hundred and more for each
		// name in mind. So it is to take no longer for the names in mind
		// that it has nothing to do with, as those that the last block
		// put are: else one who has some thousands of names, and updates
		// them block after block, has every node go through what its
		// pool holds of names at the pool times the block, and a miner
		// with the chain held. Were the outputs alone no longer copied,
		// this would be as it is. Here one update of one name is tried
		// where few names are in mind, and where four thousand are:
		// fewer than half of what one block may update.
		use std::time::{Duration, Instant};
		let owner = key().public();
		let alice = name::Record {
			name: Name::new("alice").unwrap(),
			owner: owner.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let named = |count: usize| {
			let mut names = Names::new();
			names.put(alice);
			for at in 0..count {
				let name = Name::new(&format!("n{}", at)).unwrap();
				names.put(name::Record { name, ..alice });
			}
			names
		};
		let (few, many) = (named(8), named(4000));
		// Few outputs are in mind, in both: it is not for them.
		let mut outputs = Outputs::new();
		let reward = spending(&[], vec![paid(600)], 0);
		outputs.apply(1, 600, [0; 32], &[reward]).unwrap();
		// Alice is handed to another key, by her own.
		let next = Secret::new(&[7; 32], 2);
		let later = name::Record {
			owner: next.public().hash(),
			..alice
		}
		.with_serial(1);
		let update = Op::Update {
			record: later,
			was: alice.hash(),
			key: owner,
			signature: key().sign(1, &later.to_sign(&alice.hash())),
		};
		let block = [naming(7, vec![update])];
		// The best of some rounds, each of some tries: what else the
		// machine does is not counted against either.
		let took = |names: &Names| {
			let round = || {
				let began = Instant::now();
				for _ in 0..8 {
					assert_eq!(outputs.tried(names, 2, 7, &block, true), Ok(()));
				}
				began.elapsed()
			};
			(0..5).map(|_| round()).min().unwrap_or(Duration::MAX)
		};
		let (with_few, with_many) = (took(&few), took(&many));
		// (Many times as long is let pass: what is looked up among more
		// is found a little later. Not hundreds of times.)
		assert!(
			with_many < with_few * 20,
			"trying one update of one name took {:?} with 8 other names in mind and {:?} with 4,000: \
			 all the names in mind, and the hashes of their tree, are copied for each transaction \
			 that is tried",
			with_few / 8,
			with_many / 8
		);
	}

	#[test]
	fn outputs_bytes() {
		// The outputs are read back as they were written: their root,
		// their next position, and each of them. With none, and with
		// some of which some are spent.
		let none = Outputs::new();
		assert_eq!(none.to_bytes(), [0; 16]);
		assert_eq!(
			Outputs::from_bytes(&[0; 16]).map(|outputs| outputs.root()),
			Some(none.root())
		);
		let mut outputs = Outputs::new();
		let made = spending(&[], (1..=5).map(|amount| paid(100 * amount)).collect(), 0);
		outputs.apply(1, 1500, [0; 32], &[made]).unwrap();
		let spent = spending(&[(1, 200), (3, 400)], vec![paid(600)], 0);
		outputs.apply(2, 0, [0; 32], &[spent]).unwrap();
		let bytes = outputs.to_bytes();
		assert_eq!(bytes.len(), 16 + 72 * 4);
		assert_eq!(
			bytes[..16],
			[6, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]
		);
		let read = Outputs::from_bytes(&bytes).unwrap();
		assert_eq!((read.root(), read.next()), (outputs.root(), 6));
		for position in 0..6 {
			assert_eq!(read.record(position), outputs.record(position));
		}
		assert!(read.record(1).is_none() && read.record(5).is_some());
		// And they go on as the others do.
		let onward = spending(&[(0, 100)], vec![paid(100)], 1);
		let (mut one, mut other) = (outputs.clone(), read);
		one.apply(3, 0, [0; 32], std::slice::from_ref(&onward))
			.unwrap();
		other.apply(3, 0, [0; 32], &[onward]).unwrap();
		assert_eq!(one.root(), other.root());
		// What is no outputs: cut short or with more, a count that is
		// not how many there are, positions out of their order or not
		// before the next, a next position past the last that there
		// is.
		assert!(Outputs::from_bytes(&bytes[..bytes.len() - 1]).is_none());
		assert!(Outputs::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
		assert!(Outputs::from_bytes(&bytes[..15]).is_none());
		let with = |at: usize, byte: u8| {
			let mut other = bytes.clone();
			other[at] = byte;
			Outputs::from_bytes(&other).map(|outputs| outputs.root())
		};
		assert!(with(8, 3).is_none() && with(8, 5).is_none());
		assert!(with(16, 2).is_none());
		assert!(with(16 + 72, 0).is_none());
		assert!(with(0, 5).is_none());
		assert!(with(6, 1).is_none());
		// Another output is other outputs, of another root.
		assert_ne!(with(16 + 30, 0xff), Some(outputs.root()));
		assert!(with(16 + 30, 0xff).is_some());
	}

	#[test]
	fn outputs_of_parts() {
		// The outputs are kept as their records and the tree's
		// hashes, and are the same outputs made of them again, with
		// nothing hashed.
		let mut outputs = Outputs::new();
		let made = spending(&[], (1..=5).map(|amount| paid(100 * amount)).collect(), 0);
		outputs.apply(1, 1500, [0; 32], &[made]).unwrap();
		let spent = spending(&[(1, 200), (3, 400)], vec![paid(600)], 0);
		outputs.apply(2, 0, [0; 32], &[spent]).unwrap();
		assert_eq!(outputs.records().len(), 4);
		assert_eq!(outputs.node(HEIGHT, 0), Some(outputs.root()));
		assert_eq!(
			outputs.node(0, 0),
			outputs.record(0).map(|record| record.leaf())
		);
		assert_eq!((outputs.node(0, 1), outputs.node(0, 9)), (None, None));
		let again = Outputs::kept(outputs.next(), outputs.records(), outputs.nodes());
		assert_eq!((again.root(), again.next()), (outputs.root(), 6));
		for position in 0..7 {
			assert_eq!(again.record(position), outputs.record(position));
			assert_eq!(again.beside(position), outputs.beside(position));
		}
		// And they go on as the others do.
		let onward = spending(&[(0, 100)], vec![paid(100)], 1);
		let (mut one, mut other) = (outputs.clone(), again);
		one.apply(3, 0, [0; 32], std::slice::from_ref(&onward))
			.unwrap();
		other.apply(3, 0, [0; 32], &[onward]).unwrap();
		assert_eq!(one.root(), other.root());
		assert_eq!(one.nodes(), other.nodes());
		// A record is 64 bytes, and is read as it was written.
		let record = outputs.record(5).unwrap();
		let bytes = record.to_bytes();
		assert_eq!(Record::from_bytes(&bytes), Some(record));
		assert_eq!(bytes[52..60], 600u64.to_le_bytes());
		assert_eq!(bytes[60..], 2u32.to_le_bytes());
		assert_eq!(Record::from_bytes(&bytes[..63]), None);
	}

	/// Outputs as something that is not in mind has them.
	struct Beneath {
		records: BTreeMap<u64, Record>,
		nodes: BTreeMap<(usize, u64), Digest>,
	}

	impl Beneath {
		fn of(outputs: &Outputs) -> Arc<Self> {
			Arc::new(Self {
				records: outputs.records().into_iter().collect(),
				nodes: outputs.nodes().into_iter().collect(),
			})
		}
	}

	impl Under for Beneath {
		fn record(&self, position: u64) -> Option<Record> {
			self.records.get(&position).copied()
		}

		fn node(&self, level: usize, place: u64) -> Option<Digest> {
			self.nodes.get(&(level, place)).copied()
		}

		fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
			self.records
				.range(from..until)
				.for_each(|(position, record)| visit(*position, *record));
		}

		fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
			let commitments = self.records.iter().filter(|(_, record)| record.amount == 0);
			for (position, record) in commitments {
				if !visit(*position, record.made) {
					break;
				}
			}
		}
	}

	#[test]
	fn outputs_over() {
		// Outputs over others that are not in mind are the same
		// outputs as those that are all in mind: with only what a
		// block did since in mind, and what it spent kept as spent.
		let mut whole = Outputs::new();
		let made = spending(&[], (1..=5).map(|amount| paid(100 * amount)).collect(), 0);
		whole.apply(1, 1500, [0; 32], &[made]).unwrap();
		let mut over = Outputs::over(whole.next(), Beneath::of(&whole));
		let same = |over: &Outputs, whole: &Outputs| {
			assert_eq!((over.root(), over.next()), (whole.root(), whole.next()));
			for position in 0..whole.next() + 2 {
				assert_eq!(over.record(position), whole.record(position));
				assert_eq!(over.beside(position), whole.beside(position));
			}
			assert_eq!(over.records(), whole.records());
			// And some of them: a run of positions, wherever it is.
			for (from, until) in [(0, 3), (2, 6), (5, 100), (4, 4)] {
				assert_eq!(over.range(from, until), whole.range(from, until));
				let within = |(position, _): &(u64, Record)| (from..until).contains(position);
				assert!(over.range(from, until).iter().all(within));
			}
			assert_eq!(over.to_bytes(), whole.to_bytes());
		};
		same(&over, &whole);
		assert_eq!(over.in_mind(), 0);
		// A block that spends and makes, at the first time: and one
		// more, at the second.
		let spent = spending(&[(1, 200), (3, 400)], vec![paid(600)], 0);
		let onward = spending(&[(0, 100)], vec![paid(100)], 1);
		let mut firsts = Vec::new();
		for outputs in [&mut over, &mut whole] {
			outputs.stamp(1);
			outputs
				.apply(2, 0, [0; 32], std::slice::from_ref(&spent))
				.unwrap();
			firsts.push(outputs.clone());
			outputs.stamp(2);
			outputs
				.apply(3, 0, [0; 32], std::slice::from_ref(&onward))
				.unwrap();
		}
		same(&over, &whole);
		same(&firsts[0], &firsts[1]);
		// What is in mind is what the two blocks did, and no more: of
		// which what was spent is kept as spent.
		assert!(over.in_mind() > 0 && over.in_mind() < 5 + 5 * 42);
		assert_eq!((over.record(1), over.record(0)), (None, None));
		// A copy is of what is in mind, and is the same outputs.
		same(&over.clone(), &whole);
		// A block that is refused leaves them as they were.
		let again = spending(&[(1, 200)], vec![paid(200)], 2);
		assert!(over.apply(4, 0, [0; 32], &[again]).is_err());
		same(&over, &whole);
		// Taken back: the outputs are as they were after the first
		// block, with what was spent there again.
		let mut back = over.clone();
		let taken = [(0, whole_record(&firsts[1], 0))];
		back.undo(&taken, firsts[1].next());
		same(&back, &firsts[1]);
		// Set over what has the first block's doing: that is let go,
		// and the second's is still in mind.
		let mind = over.in_mind();
		over.rebase(Beneath::of(&firsts[1]), 1);
		same(&over, &whole);
		assert!(over.in_mind() < mind && over.in_mind() > 0);
		// And over what has all of it: nothing is in mind.
		over.rebase(Beneath::of(&whole), 2);
		same(&over, &whole);
		assert_eq!(over.in_mind(), 0);
		// Outputs that are all in mind, and mark what is spent, are
		// set over others the same way: as those are that a node
		// begins from, before they are kept.
		let mut begun = Outputs::from_bytes(&firsts[1].to_bytes()).unwrap().marked();
		begun.restamp(7);
		let kept = Beneath::of(&begun);
		begun.stamp(8);
		begun.apply(3, 0, [0; 32], &[onward]).unwrap();
		same(&begun, &whole);
		begun.rebase(kept, 7);
		same(&begun, &whole);
		assert!(begun.in_mind() > 0 && begun.in_mind() < 3 * 42);
	}

	fn whole_record(outputs: &Outputs, position: u64) -> Record {
		outputs.record(position).unwrap()
	}

	/// A transaction that makes one output of `given`, and has the
	/// operations `operations` on names.
	fn naming(given: u64, operations: Vec<Op>) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(given)],
			operations,
			..Transaction::default()
		}
	}

	#[test]
	fn outputs_policies() {
		// Outputs under policies, and the blocks that spend them: keys
		// of which some sign, a payment that is claimed with a secret
		// or taken back after a time, a covenant, and a channel.
		let secrets = [1u8, 2, 3].map(|seed| Secret::new(&[seed; 32], 2));
		let hashes: Vec<Digest> = secrets.iter().map(|key| key.public().hash()).collect();
		let signer = |at: usize, leaf: u32, of: &Digest| {
			Some((secrets[at].public(), secrets[at].sign(leaf, of)))
		};
		let one = |at: usize| Condition::Signed {
			by: 1,
			keys: vec![hashes[at]],
		};
		let (opens, channel) = ([9; 32], [7; 32]);
		let multi = Policy(vec![
			vec![Condition::Signed {
				by: 2,
				keys: hashes.clone(),
			}],
			vec![Condition::After(5), one(0)],
		]);
		let swap = Policy(vec![
			vec![Condition::Lock(policy::lock(&opens)), one(1)],
			vec![Condition::Older(3), one(0)],
		]);
		let to = paid(900);
		let covenant = Policy(vec![vec![Condition::Outputs(policy::cover(&[to]))]]);
		let update = Policy(vec![vec![
			Condition::Rebind {
				by: 2,
				keys: hashes[..2].to_vec(),
				channel,
			},
			Condition::State(0),
		]]);
		// The first block makes one of each, and two of the channel's:
		// each as any output is, paid to the root of its policy.
		let under = |policy: &Policy| Output {
			key: policy.root(),
			amount: 1000,
			memo: [1; 20],
		};
		let made = Transaction {
			outputs: vec![
				under(&multi),
				under(&swap),
				under(&covenant),
				under(&update),
				under(&update),
			],
			..Transaction::default()
		};
		let mut outputs = Outputs::new();
		outputs.apply(1, 5000, [0; 32], &[made]).unwrap();
		assert_eq!(
			outputs.record(0).map(|record| record.commitment),
			Some(commitment(&multi.root(), 1000))
		);
		// A block of the height `height`, of the one transaction: the
		// outputs after it, if it holds.
		let tried = |height: u32, transaction: &Transaction| {
			let mut after = outputs.clone();
			let block = std::slice::from_ref(transaction);
			let applied = after.apply(height, 0, [0; 32], block);
			applied.map(|applied| {
				assert!(applied.logic.whole());
				assert_eq!(applied.logic.tree, applied.kept.tree);
				after
			})
		};
		// A transaction that spends by `spend` and makes `made`, of
		// which the first `covered` are covered: with what `shown`
		// gives for its id and the hash of its covered outputs.
		type Showing<'a> = &'a dyn Fn(&Digest, &Digest) -> Vec<Shown>;
		let spending = |spend: Spend, made: Vec<Output>, covered: u32, shown: Showing| {
			let mut transaction = Transaction {
				outputs: made,
				policies: vec![spend],
				covered,
				..Transaction::default()
			};
			let (id, cover) = (transaction.id(), transaction.cover());
			transaction.policies[0].shown = shown(&id, &cover);
			transaction
		};
		let spend = |policy: &Policy, index: u32, position: u64| {
			Spend::of(policy, index, 1000, position).unwrap()
		};
		let refused = |height: u32, transaction: &Transaction| tried(height, transaction).err();

		// Two keys of three: the output is spent, and what the
		// transaction makes is there.
		let two = |id: &Digest, _: &Digest| {
			vec![Shown::Signers(vec![
				signer(0, 0, id),
				None,
				signer(2, 0, id),
			])]
		};
		let good = spending(spend(&multi, 0, 0), vec![paid(1000)], 0, &two);
		let after = tried(2, &good).unwrap();
		assert_eq!(after.record(0), None);
		assert_eq!(after.record(5).map(|record| record.amount), Some(1000));
		// One key is too few: and a signature of something else is
		// none.
		let few =
			|id: &Digest, _: &Digest| vec![Shown::Signers(vec![signer(0, 0, id), None, None])];
		let short = spending(spend(&multi, 0, 0), vec![paid(1000)], 0, &few);
		assert_eq!(refused(2, &short), Some(Refused::Signers));
		let forged = |_: &Digest, _: &Digest| {
			vec![Shown::Signers(vec![
				signer(0, 0, &[5; 32]),
				None,
				signer(2, 0, &[5; 32]),
			])]
		};
		let unsigned = spending(spend(&multi, 0, 0), vec![paid(1000)], 0, &forged);
		assert_eq!(refused(2, &unsigned), Some(Refused::Unsigned));
		// The other way: one key, from the fifth block on.
		let alone =
			|id: &Digest, _: &Digest| vec![Shown::Nothing, Shown::Signers(vec![signer(0, 1, id)])];
		let later = spending(spend(&multi, 1, 0), vec![paid(1000)], 0, &alone);
		assert_eq!(refused(4, &later), Some(Refused::Locked));
		assert!(tried(5, &later).is_ok());
		// An output that is not under that policy, as it is named:
		// another amount, or another output.
		let mut other = spend(&multi, 0, 0);
		other.amount = 999;
		let other = spending(other, vec![paid(999)], 0, &two);
		assert_eq!(refused(2, &other), Some(Refused::NotThere));
		let other = spending(spend(&multi, 0, 1), vec![paid(1000)], 0, &two);
		assert_eq!(refused(2, &other), Some(Refused::NotThere));

		// A payment that is claimed by showing what opens its lock:
		// or taken back by its payer, once it is three blocks old.
		let claim = |opens: Digest| {
			move |id: &Digest, _: &Digest| {
				let secret = Secret::new(&[2; 32], 2);
				let signed = Some((secret.public(), secret.sign(0, id)));
				vec![Shown::Opened(opens), Shown::Signers(vec![signed])]
			}
		};
		let claimed = spending(spend(&swap, 0, 1), vec![paid(1000)], 0, &claim(opens));
		assert!(tried(2, &claimed).is_ok());
		let closed = spending(spend(&swap, 0, 1), vec![paid(1000)], 0, &claim([8; 32]));
		assert_eq!(refused(2, &closed), Some(Refused::Closed));
		let back = spending(spend(&swap, 1, 1), vec![paid(1000)], 0, &alone);
		assert_eq!(refused(3, &back), Some(Refused::Locked));
		assert!(tried(4, &back).is_ok());

		// A covenant: the output is spent into the outputs that it
		// names, first of the transaction's, and into no others.
		let nothing = |_: &Digest, _: &Digest| vec![Shown::Nothing];
		let held = spending(spend(&covenant, 0, 2), vec![to, paid(100)], 1, &nothing);
		assert!(tried(2, &held).is_ok());
		let marked = Output {
			memo: [3; 20],
			..to
		};
		for (made, covered) in [
			(vec![to, paid(100)], 2),
			(vec![to, paid(100)], 0),
			(vec![paid(100), to], 1),
			(vec![marked, paid(100)], 1),
		] {
			let other = spending(spend(&covenant, 0, 2), made, covered, &nothing);
			assert_eq!(refused(2, &other), Some(Refused::Covenant));
		}

		// A channel: its two keys sign the state of the number one,
		// which pays out to an output that only a later state spends.
		// They sign no transaction: what they signed spends either
		// output of the channel.
		let next = Policy(vec![vec![
			Condition::Rebind {
				by: 2,
				keys: hashes[..2].to_vec(),
				channel,
			},
			Condition::State(1),
		]]);
		let state = |state: u32| {
			move |_: &Digest, cover: &Digest| {
				let message = policy::rebind(&[7; 32], cover, state);
				let signed = |seed: u8| {
					let secret = Secret::new(&[seed; 32], 2);
					Some((secret.public(), secret.sign(state, &message)))
				};
				vec![Shown::Signers(vec![signed(1), signed(2)]), Shown::Nothing]
			}
		};
		let of_state = |number: u32, position: u64| Spend {
			state: number,
			..spend(&update, 0, position)
		};
		let first = spending(of_state(1, 3), vec![under(&next)], 1, &state(1));
		assert!(tried(2, &first).is_ok());
		let mut second = spending(of_state(1, 4), vec![under(&next)], 1, &nothing);
		second.policies[0].shown = first.policies[0].shown.clone();
		assert_ne!(second.id(), first.id());
		assert!(tried(2, &second).is_ok());
		// Not into other outputs than they signed: nor as a state
		// that is not above the output's, though they signed that.
		let mut elsewhere = spending(of_state(1, 3), vec![paid(1000)], 1, &nothing);
		elsewhere.policies[0].shown = first.policies[0].shown.clone();
		assert_eq!(refused(2, &elsewhere), Some(Refused::Unsigned));
		let stale = spending(of_state(0, 3), vec![under(&next)], 1, &state(0));
		assert_eq!(refused(2, &stale), Some(Refused::State));
		// Nor into outputs that are not covered: a channel's keys
		// sign outputs.
		let bare = spending(of_state(1, 3), vec![under(&next)], 0, &state(1));
		assert_eq!(refused(2, &bare), Some(Refused::Covenant));
		// And the output that the state made is spent by the next
		// state, and not by that one again.
		let after = tried(2, &first).unwrap();
		let again = Spend {
			state: 1,
			..Spend::of(&next, 0, 1000, 5).unwrap()
		};
		let again = spending(again, vec![under(&next)], 1, &state(1));
		let mut block = after.clone();
		let applied = block.apply(3, 0, [0; 32], std::slice::from_ref(&again));
		assert_eq!(applied.err(), Some(Refused::State));
		let newer = Spend {
			state: 2,
			..Spend::of(&next, 0, 1000, 5).unwrap()
		};
		let newer = spending(newer, vec![paid(1000)], 1, &state(2));
		assert!(after.clone().apply(3, 0, [0; 32], &[newer]).is_ok());
	}

	#[test]
	fn outputs_expired() {
		// The commitments to names that are past the time that they
		// could be revealed in are found, to be swept: whether the
		// outputs are in mind or under.
		let commit = |salt: u8| Op::Commit {
			commit: [salt; 32],
			memo: [salt; 20],
		};
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		// Three commitments, made at the heights 1, 2 and 5: each the
		// second output of its block.
		for (height, salt) in [(1, 1), (2, 2), (5, 3)] {
			let block = [naming(1000, vec![commit(salt)])];
			outputs
				.apply_with(&mut names, height, 1000, [0; 32], &block)
				.unwrap();
		}
		let under = Outputs::over(outputs.next(), Beneath::of(&outputs));
		for outputs in [&outputs, &under] {
			// The last block that may reveal one is 288 after it: the
			// block after that may sweep it.
			assert_eq!(outputs.expired(289, 16), [0u64; 0]);
			assert_eq!(outputs.expired(290, 16), [1]);
			assert_eq!(outputs.expired(291, 16), [1, 3]);
			assert_eq!(outputs.expired(293, 16), [1, 3]);
			assert_eq!(outputs.expired(294, 16), [1, 3, 5]);
			assert_eq!(outputs.expired(294, 2), [1, 3]);
			assert_eq!(outputs.expired(294, 0), [0u64; 0]);
			assert_eq!(outputs.expired(0, 16), [0u64; 0]);
		}
		// One that a block sweeps is found no more, though what is
		// under has it still: and a block that sweeps one before its
		// time is refused.
		let sweep = |position: u64| vec![Op::Sweep { position }];
		let mut over = under.clone();
		let early = [naming(7, sweep(5))];
		let refused = over
			.clone()
			.apply_with(&mut names.clone(), 291, 7, [0; 32], &early);
		assert_eq!(refused.err(), Some(Refused::Window));
		let block = [naming(7, sweep(1))];
		over.apply_with(&mut names, 291, 7, [0; 32], &block)
			.unwrap();
		assert_eq!(over.expired(294, 16), [3, 5]);
		assert_eq!(over.expired(294, 1), [3]);
		assert_eq!(under.expired(294, 16), [1, 3, 5]);
		// One that is made since, and is in mind only, is found when
		// its time is past.
		let block = [naming(7, vec![commit(4)])];
		over.apply_with(&mut names, 292, 7, [0; 32], &block)
			.unwrap();
		let made = over.next() - 1;
		assert_eq!(over.expired(292 + 288, 16), [3, 5]);
		assert_eq!(over.expired(292 + 289, 16), [3, 5, made]);
		// An output that has an amount is no commitment, however long
		// ago it was made.
		assert!(over.record(0).is_some_and(|record| record.amount > 0));
	}

	#[test]
	fn outputs_fuzz() {
		// An output as it is kept and sent, and all the outputs as they
		// are written, and a great many things that are nearly each:
		// nothing that is read brings the node to a stop, and what is
		// read is written as the bytes that it was read from.
		let record = Record {
			commitment: [7; 32],
			memo: [8; 20],
			amount: 9,
			made: 3,
		};
		let samples = [record.to_bytes().to_vec()];
		crate::testing::fuzz_decoder("Record::from_bytes", &samples, 20_000, |bytes| {
			let record = Record::from_bytes(bytes)?;
			let _ = record.leaf();
			Some(Some(record.to_bytes().to_vec()))
		});
		let samples = [Outputs::new().to_bytes()];
		crate::testing::fuzz_decoder("Outputs::from_bytes", &samples, 4_000, |bytes| {
			let outputs = Outputs::from_bytes(bytes)?;
			let _ = (outputs.root(), outputs.next());
			Some(Some(outputs.to_bytes()))
		});
	}

	#[test]
	fn outputs_named() {
		// A name, taken: committed to in one block, revealed in
		// another, and handed to another owner by its key.
		let owner = key().public();
		let alice = name::Record {
			name: Name::new("alice").unwrap(),
			owner: owner.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let (salt, memo) = ([8; 32], [6; 20]);
		let commit = alice.commit(&salt);
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		let block = [naming(1000, vec![Op::Commit { commit, memo }])];
		// A block with an operation is for whoever has the names.
		assert_eq!(
			outputs.clone().apply(1, 1000, [0; 32], &block).err(),
			Some(Refused::Unnamed)
		);
		let applied = outputs
			.apply_with(&mut names, 1, 1000, [0; 32], &block)
			.unwrap();
		// The commitment is an output of no amount, after the
		// transaction's own: and nothing is done to the names.
		assert_eq!(outputs.next(), 2);
		let made = Record {
			commitment: commit,
			memo,
			amount: 0,
			made: 1,
		};
		assert_eq!(outputs.record(1), Some(made));
		assert_eq!((applied.logic.commits, applied.named.number), (1, 0));
		assert!(names.in_mind() == 0 && applied.named.root == names.root());
		// A block has one commit: and a name is not revealed in the
		// block of its commitment.
		let twice = vec![Op::Commit { commit, memo }, Op::Commit { commit, memo }];
		let refused = |outputs: &Outputs, names: &Names, height: u32, operations: Vec<Op>| {
			let (mut outputs, mut names) = (outputs.clone(), names.clone());
			let (was, named) = (outputs.root(), names.root());
			let block = [naming(7, operations)];
			let refused = outputs.apply_with(&mut names, height, 7, [0; 32], &block);
			// And a block that is refused leaves all as it was.
			let same = (outputs.root(), names.root()) == (was, named);
			assert!(same || refused.is_ok());
			refused.err()
		};
		assert_eq!(refused(&outputs, &names, 2, twice), Some(Refused::Commits));
		let reveal = |position: u64, salt: [u8; 32]| Op::Reveal {
			record: alice,
			salt,
			position,
		};
		let both = vec![Op::Commit { commit, memo }, reveal(3, salt)];
		assert_eq!(refused(&outputs, &names, 2, both), Some(Refused::Window));

		// The reveal: the commitment's output is taken out, and the
		// name is registered. Not with another salt, nor from an
		// output that is not that commitment's, nor too late.
		let none = Some(Refused::NoCommitment);
		assert_eq!(refused(&outputs, &names, 7, vec![reveal(1, [9; 32])]), none);
		assert_eq!(refused(&outputs, &names, 7, vec![reveal(0, salt)]), none);
		assert_eq!(refused(&outputs, &names, 7, vec![reveal(5, salt)]), none);
		let late = refused(&outputs, &names, 290, vec![reveal(1, salt)]);
		assert_eq!(late, Some(Refused::Window));
		// Nor too soon: not in the blocks next after the commitment's.
		for soon in [2, 6] {
			let soon = refused(&outputs, &names, soon, vec![reveal(1, salt)]);
			assert_eq!(soon, Some(Refused::Window));
		}
		let block = [naming(7, vec![reveal(1, salt)])];
		let applied = outputs
			.apply_with(&mut names, 7, 7, [0; 32], &block)
			.unwrap();
		assert_eq!(outputs.record(1), None);
		assert_eq!(names.record(&alice.name), Some(alice));
		assert_eq!((applied.logic.reveals, applied.named.number), (1, 1));
		assert_eq!(applied.named.root, names.root());
		assert_eq!(applied.logic.names, applied.named.done);
		assert_eq!(applied.logic.tree, applied.kept.tree);
		// The name is taken: another commitment to it is revealed to
		// nothing.
		let other = name::Record {
			owner: [9; 32],
			..alice
		};
		let again = Op::Commit {
			commit: other.commit(&salt),
			memo,
		};
		let block = [naming(7, vec![again])];
		outputs
			.apply_with(&mut names, 8, 7, [0; 32], &block)
			.unwrap();
		let position = outputs.next() - 1;
		let taken = Op::Reveal {
			record: other,
			salt,
			position,
		};
		assert_eq!(
			refused(&outputs, &names, 14, vec![taken]),
			Some(Refused::Taken)
		);

		// The update: by the key that owns the name, to another owner.
		let next = Secret::new(&[7; 32], 2);
		let later = name::Record {
			owner: next.public().hash(),
			value: [5; 32],
			..alice
		}
		.with_serial(1);
		let update_of =
			|record: name::Record, by: &Secret, of: &name::Record, was: Digest| Op::Update {
				record,
				was,
				key: by.public(),
				signature: by.sign(1, &of.to_sign(&was)),
			};
		let update = |record: name::Record, by: &Secret, of: &name::Record| {
			update_of(record, by, of, alice.hash())
		};
		let tried = |op: Op| refused(&outputs, &names, 9, vec![op]);
		assert_eq!(tried(update(later, &next, &later)), Some(Refused::NotOwner));
		assert_eq!(tried(update(later, key(), &alice)), Some(Refused::Unsigned));
		assert_eq!(
			tried(update(alice, key(), &alice)),
			Some(Refused::SameOwner)
		);
		let bob = name::Record {
			name: Name::new("bob").unwrap(),
			..later
		};
		assert_eq!(
			tried(update(bob, key(), &bob)),
			Some(Refused::NotRegistered)
		);
		let block = [naming(7, vec![update(later, key(), &later)])];
		let applied = outputs
			.apply_with(&mut names, 9, 7, [0; 32], &block)
			.unwrap();
		assert_eq!(names.record(&alice.name), Some(later));
		assert_eq!((names.minded().0.len(), applied.named.number), (1, 1));
		assert_eq!(applied.named.root, names.root());
		// The key that owned it owns it no longer: the next does.
		let returned = alice.with_serial(2);
		let back = update(returned, key(), &returned);
		let tried = |op: Op| refused(&outputs, &names, 10, vec![op]);
		assert_eq!(tried(back), Some(Refused::NotOwner));
		assert_eq!(
			tried(update(returned, &next, &returned)),
			Some(Refused::NotOwner)
		);
		// (Nor does what it signed of the record that the name had
		// before do: it is of the one that the name has now.) And not of
		// the number that the record has, nor of the same.
		let handed = update_of(returned, &next, &returned, later.hash());
		assert_eq!(tried(handed.clone()), None);
		let alike = update_of(alice, &next, &alice, later.hash());
		assert_eq!(tried(alike), Some(Refused::Serial));
		// Handed back, as it was but for its number: what the first key
		// signed to hand it on is nothing to it now, and it stays.
		let (mut back_names, mut back_outputs) = (names.clone(), outputs.clone());
		let block = [naming(8, vec![handed])];
		(back_outputs.apply_with(&mut back_names, 10, 8, [0; 32], &block)).unwrap();
		assert_eq!(back_names.record(&alice.name), Some(returned));
		let replayed = update(later, key(), &later);
		let replay = refused(&back_outputs, &back_names, 11, vec![replayed]);
		assert_eq!(replay, Some(Refused::Serial));

		// The sweep: of the commitment that was not revealed, when it
		// is past its time and not before. And of no output that is
		// paid to anyone.
		let sweep = |position: u64| vec![Op::Sweep { position }];
		let early = refused(&outputs, &names, 8 + 288, sweep(position));
		assert_eq!(early, Some(Refused::Window));
		assert_eq!(
			refused(&outputs, &names, 297, sweep(0)),
			Some(Refused::NotThere)
		);
		assert_eq!(
			refused(&outputs, &names, 297, sweep(1)),
			Some(Refused::NotThere)
		);
		let block = [naming(7, sweep(position))];
		let before = outputs.next();
		outputs
			.apply_with(&mut names, 8 + 289, 7, [0; 32], &block)
			.unwrap();
		assert_eq!(outputs.record(position), None);
		assert_eq!(outputs.next(), before + 1);
	}

	#[test]
	fn outputs_tried_refuses_commitment_as_amount() {
		// A commitment to a name is any bytes that its maker will: and
		// so those of a payment to a key, of an amount. Its output is
		// one of no amount all the same, and an input that names it as
		// one of that amount spends what is not there.
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		let commit = commitment(&key().public().hash(), 500);
		let memo = [6; 20];
		let block = [naming(1000, vec![Op::Commit { commit, memo }])];
		outputs
			.apply_with(&mut names, 1, 1000, [0; 32], &block)
			.unwrap();
		assert_eq!(whole_record(&outputs, 1).amount, 0);
		// No block has it: the leaf that it would take out is not in
		// the tree.
		let block = [spending(&[(1, 500)], vec![paid(500)], 0)];
		let (mut applied_to, mut named) = (outputs.clone(), names.clone());
		let applied = applied_to.apply_with(&mut named, 2, 0, [0; 32], &block);
		assert_eq!(applied.err(), Some(Refused::NotThere));
		// And what is tried without the tree, as a pool tries it, is
		// to find the same: or the pool holds, and gives its miner,
		// what no block can have.
		let tried = outputs.tried(&names, 2, 0, &block, false);
		assert!(
			tried.is_err(),
			"an input of 500 that spends a commitment's output of no amount was found to hold"
		);
	}

	#[test]
	fn outputs_tried_refuses_commitment_as_amount_under_a_policy() {
		// What is so of an input of a key is so of one under a policy:
		// a commitment to a name may as well be the bytes of a payment
		// to a policy's root, of an amount, and its output is one of no
		// amount all the same. Here the policy is one that anyone spends
		// by, from the first block on: so whoever does this signs
		// nothing, and has no key at all.
		let open = Policy(vec![vec![Condition::After(0)]]);
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		let commit = commitment(&open.root(), 500);
		let memo = [6; 20];
		let block = [naming(1000, vec![Op::Commit { commit, memo }])];
		outputs
			.apply_with(&mut names, 1, 1000, [0; 32], &block)
			.unwrap();
		assert_eq!(whole_record(&outputs, 1).amount, 0);
		let mut spend = Spend::of(&open, 0, 500, 1).unwrap();
		spend.shown = vec![Shown::Nothing];
		let spent = Transaction {
			outputs: vec![paid(500)],
			policies: vec![spend],
			..Transaction::default()
		};
		// No block has it: the leaf that it would take out is not in
		// the tree.
		let block = [spent];
		let (mut applied_to, mut named) = (outputs.clone(), names.clone());
		let applied = applied_to.apply_with(&mut named, 2, 0, [0; 32], &block);
		assert_eq!(applied.err(), Some(Refused::NotThere));
		// And what is tried without the tree is to find the same, of
		// this kind of input as of the other.
		let tried = outputs.tried(&names, 2, 0, &block, false);
		assert!(
			tried.is_err(),
			"an input under a policy, of 500, that spends a commitment's output of no amount was \
			 found to hold"
		);
	}
}
