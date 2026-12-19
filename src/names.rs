//! The names that are registered: a tree of them, and the record of
//! each, as they are outside any proof.
//!
//! # The tree
//!
//! 128 levels ([`crate::name::HEIGHT`]), with a name at the place that
//! the first bits of its hash say ([`crate::name::Name::place`]):
//! nothing where no name is, and where one is, the hash of its record.
//! Two names whose hashes begin with the same 128 bits have one place,
//! and the second is not to be had: which is no more likely than that
//! two keys are one.
//!
//! The root of this tree, with the root of the outputs', is the state
//! that a header names ([`crate::chain::state_of`]).
//!
//! # What is done to it
//!
//! A reveal puts a record where none was, and an update puts one in
//! another's place ([`crate::name`]). As with the tree of outputs
//! ([`crate::outputs`]), whoever keeps the tree keeps a count of what
//! was done, the root, and a hash that takes in each thing done
//! ([`Kept`]): the logic of a block takes the same things into a hash
//! of its own as it asks for them ([`crate::logic`]), and the two are
//! to be one.
//!
//! # In mind, or over a store
//!
//! As the outputs are ([`crate::outputs`]): the names may be all in
//! mind, as the tests have them, or **over** names that a store has
//! ([`Under`]). Then only the records that are other than what is
//! under are kept here, each with when it was put, and a record that
//! is not here is read from under, as the hashes of the tree are. A
//! name that is taken out again, when a block is taken back, is kept
//! as nothing, since what is under may have it still.

use crate::hash::{Digest, Domain, hash_in};
use crate::logic::Refused;
use crate::name::{HEIGHT, Name, Op, Record};
use crate::tree::{self, Ahead, EMPTY, Nodes, ReadMany, Reader, Reads, Tree};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// The hash of all that is done to the tree of names, with one thing
/// more taken in: at `place`, the leaf `new` put where `old` was.
pub fn to_names(so_far: &Digest, place: u128, old: &Digest, new: &Digest) -> Digest {
	let place = place.to_le_bytes();
	hash_in(Domain::Named, &[so_far, &place, &[0; 16], old, new])
}

/// What whoever keeps the tree of names has of it, between one thing
/// done and the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
	/// How many things have been done.
	pub number: u32,
	/// The root of the tree.
	pub root: Digest,
	/// The hash of all that has been done to it.
	pub done: Digest,
}

/// How many words what is kept is.
pub const WORDS: usize = 17;

impl Kept {
	/// What a block begins from, when the tree has the root `root`.
	pub fn begin(root: Digest) -> Self {
		Self {
			number: 0,
			root,
			done: [0; 32],
		}
	}

	/// What is kept as words: the number, the root, and the hash.
	pub fn words(&self) -> [u32; WORDS] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let hashes = self.root.chunks_exact(4).chain(self.done.chunks_exact(4));
		let words: Vec<u32> = std::iter::once(self.number)
			.chain(hashes.map(word))
			.collect();
		words.try_into().expect("so many words")
	}

	/// One thing done: at `place`, the leaf `new` put where `old` was,
	/// when `beside` are the hashes beside the way up from there. It
	/// is refused if the tree has not `old` there.
	pub fn step(
		&self,
		place: u128,
		old: &Digest,
		new: &Digest,
		beside: &[Digest],
	) -> Result<Self, Refused> {
		if beside.len() != HEIGHT || tree::climb(Domain::Names, old, place, beside) != self.root {
			return Err(Refused::NotThere);
		}
		Ok(Self {
			number: self.number + 1,
			root: tree::climb(Domain::Names, new, place, beside),
			done: to_names(&self.done, place, old, new),
		})
	}
}

/// Names that are not in mind: as a store has them.
pub trait Under: Send + Sync {
	/// The record at `place`, if a name is registered there.
	fn record(&self, place: u128) -> Option<Record>;
	/// The hash of the part of the tree at `place` of the level
	/// `level`: none, for one that is empty.
	fn node(&self, level: usize, place: u128) -> Option<Digest>;
	/// Gives `visit` every record whose place is `from` or after and
	/// no later than `last`, with its place, in the order of the
	/// places.
	fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, Record));
	/// The hashes beside the way up from `place`, the lowest first, if
	/// they can be had at once ([`Nodes::beside`]).
	fn beside(&self, _place: u128) -> Option<Vec<Digest>> {
		None
	}
	/// The record at each of `places`, which ascend, as
	/// [`Under::record`] has it (and so as in the tree); and if `ways`,
	/// the hashes beside the way up from each ([`Under::beside`]): all
	/// at once, as a store reads many far sooner than one after
	/// another. None, if they cannot be had so.
	fn read_ahead(&self, _places: &[u128], _ways: bool) -> Option<Reads<Record>> {
		None
	}
}

/// How many places of names are read ahead at a time ([`Reader`]): the
/// way up from each is four kilobytes. (Where the build is not
/// optimised, fewer, as of the outputs.)
const AHEAD: usize = if cfg!(debug_assertions) { 16 } else { 1024 };

/// The tree of the names that are under, for the tree that is over
/// it.
struct Beneath(Arc<dyn Under>);

impl Nodes for Beneath {
	fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.0.node(level, place)
	}

	fn beside(&self, place: u128) -> Option<Vec<Digest>> {
		self.0.beside(place)
	}
}

/// The names that are registered.
#[derive(Clone)]
pub struct Names {
	tree: Tree,
	/// Each record that is in mind, or that there is none at its
	/// place, with when it was put.
	/// (Shared with the copies, until one of them is put to: as the
	/// tree's hashes are.)
	records: Arc<BTreeMap<u128, (Option<Record>, u64)>>,
	/// What the names are over, if they are not all in mind.
	under: Option<Arc<dyn Under>>,
	/// Whether a place that has no name is kept in mind as having
	/// none.
	marks: bool,
	stamp: u64,
	/// What a trial put, where the names are only tried
	/// ([`crate::outputs::Outputs::tried`]): read before all else, and put
	/// to in the stead of what is in mind, and of the tree, neither of
	/// which is then copied.
	scratch: Option<BTreeMap<u128, Option<Record>>>,
}

impl Default for Names {
	fn default() -> Self {
		Self::new()
	}
}

impl Names {
	/// No names yet.
	pub fn new() -> Self {
		Self {
			tree: Tree::new(HEIGHT, Domain::Names),
			records: Arc::default(),
			under: None,
			marks: false,
			stamp: 0,
			scratch: None,
		}
	}

	/// The names that `under` has: with none of them in mind.
	pub fn over(under: Arc<dyn Under>) -> Self {
		let beneath = Arc::new(Beneath(Arc::clone(&under)));
		Self {
			tree: Tree::over(HEIGHT, Domain::Names, beneath),
			records: Arc::default(),
			under: Some(under),
			marks: true,
			stamp: 0,
			scratch: None,
		}
	}

	/// Has a name that is taken out be kept in mind as none, from
	/// now, and a part of the tree that becomes empty as empty: for
	/// names that are to be set over others later.
	pub fn marked(mut self) -> Self {
		self.marks = true;
		self.tree.mark();
		self
	}

	/// Has what is put from now be put at the time `stamp`: a number
	/// that whoever has the names gives them.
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

	/// Sets the names over `under`, which has all that was put in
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

	/// How many records and hashes of the tree are in mind: places
	/// that are kept as having none, or as empty, among them.
	pub fn in_mind(&self) -> usize {
		self.records.len() + self.tree.in_mind()
	}

	/// Every record that is in mind, with its place, or that there is
	/// none there: and every hash of the tree that is, with its level
	/// and its place, or that the part is empty. All of the names, if
	/// they are all in mind.
	#[allow(clippy::type_complexity)]
	pub fn minded(
		&self,
	) -> (
		Vec<(u128, Option<Record>)>,
		Vec<((usize, u128), Option<Digest>)>,
	) {
		let record = |(place, (record, _)): (&u128, &(Option<Record>, u64))| (*place, *record);
		let records = self.records.iter().map(record).collect();
		(records, self.tree.minded().collect())
	}

	/// The root of the tree.
	pub fn root(&self) -> Digest {
		self.tree.root()
	}

	/// The record at `place`, if a name is registered there.
	pub fn at(&self, place: u128) -> Option<Record> {
		self.at_in(&Ahead::none(), place)
	}

	/// The same, where `ahead` is what was read ahead from under: what
	/// is in mind is what is other than that.
	pub fn at_in(&self, ahead: &Ahead<Record>, place: u128) -> Option<Record> {
		if let Some(put) = self.scratch.as_ref().and_then(|put| put.get(&place)) {
			return *put;
		}
		let read = || ahead.get(place);
		match (self.records.get(&place), read()) {
			(Some((record, _)), _) => *record,
			(None, Some(read)) => read.filter(|(_, live)| *live).map(|(record, _)| record),
			(None, None) => self.under.as_ref()?.record(place),
		}
	}

	/// What reads ahead from under the records at the places of `runs`,
	/// and the ways up from them, a run at a time, in their order:
	/// nothing is, where the names are all in mind.
	pub fn reader_of(&self, runs: Vec<Vec<u128>>) -> Reader<Record> {
		let read = self.under.clone().map(|under| -> ReadMany<Record> {
			Arc::new(move |places: &[u128]| under.read_ahead(places, true))
		});
		Reader::new(read, runs)
	}

	/// The same, of `places`, a run of [`AHEAD`] of them at a time.
	fn reader(&self, places: &[u128]) -> Reader<Record> {
		self.reader_of(places.chunks(AHEAD).map(<[u128]>::to_vec).collect())
	}

	/// Gives `visit` every record whose place is `from` or after and
	/// no later than `last`, with its place, in the order of the
	/// places. No more is read from what is under than those, and
	/// none of them is held here.
	pub fn each(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, Record)) {
		// What is in mind goes before what is under, or in its stead,
		// as the places come.
		let mut minded = self.records.range(from..=last).peekable();
		if let Some(under) = &self.under {
			under.records(from, last, &mut |place, record| {
				while let Some((at, (ours, _))) = minded.next_if(|(at, _)| **at < place) {
					if let Some(ours) = ours {
						visit(*at, *ours);
					}
				}
				match minded.next_if(|(at, _)| **at == place) {
					Some((_, (Some(ours), _))) => visit(place, *ours),
					Some((_, (None, _))) => {}
					None => visit(place, record),
				}
			});
		}
		for (at, (ours, _)) in minded {
			if let Some(ours) = ours {
				visit(*at, *ours);
			}
		}
	}

	/// Those records, with their places.
	pub fn range(&self, from: u128, last: u128) -> Vec<(u128, Record)> {
		let mut all = Vec::new();
		self.each(from, last, &mut |place, record| all.push((place, record)));
		all
	}

	/// What `name` is registered as, if it is.
	pub fn record(&self, name: &Name) -> Option<Record> {
		self.at(name.place()).filter(|record| record.name == *name)
	}

	/// The leaf at `place`: nothing, where no name is.
	pub fn leaf(&self, place: u128) -> Digest {
		self.at(place).map_or(EMPTY, |record| record.hash())
	}

	/// The hash of the tree's part at the level `level` and the place
	/// `place`: none, for one that is empty.
	pub fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.tree.kept_at(level, place)
	}

	/// The hashes beside the way up from `place`, the lowest first.
	pub fn beside(&self, place: u128) -> Vec<Digest> {
		self.tree.beside(place)
	}

	/// The same, where `ahead` is what was read ahead from under.
	pub fn beside_in(&self, ahead: &Ahead<Record>, place: u128) -> Vec<Digest> {
		self.tree.beside_with(place, ahead.way(place))
	}

	/// Whether `record` may be registered by a reveal: there is
	/// nothing at its name's place.
	pub fn revealed(&self, record: &Record) -> Result<(), Refused> {
		self.revealed_in(&Ahead::none(), record)
	}

	/// The same, where `ahead` is what was read ahead from under.
	pub fn revealed_in(&self, ahead: &Ahead<Record>, record: &Record) -> Result<(), Refused> {
		if record.serial() != 0 {
			return Err(Refused::Serial);
		}
		match self.at_in(ahead, record.name.place()) {
			Some(_) => Err(Refused::Taken),
			None => Ok(()),
		}
	}

	/// Whether `record` may take the place of what its name is
	/// registered as, by an update: and the record that is there. The
	/// name is registered, and the record names another owner than
	/// the one that it has. That the owner's key signed is not looked
	/// at here.
	pub fn updated(&self, record: &Record) -> Result<Record, Refused> {
		self.updated_in(&Ahead::none(), record)
	}

	/// The same, where `ahead` is what was read ahead from under.
	pub fn updated_in(&self, ahead: &Ahead<Record>, record: &Record) -> Result<Record, Refused> {
		let old = self.at_in(ahead, record.name.place());
		let old = old.ok_or(Refused::NotRegistered)?;
		if old.name != record.name {
			return Err(Refused::Taken);
		}
		if old.owner == record.owner {
			return Err(Refused::SameOwner);
		}
		if old.serial().checked_add(1) != Some(record.serial()) {
			return Err(Refused::Serial);
		}
		Ok(old)
	}

	/// Has `record` be at `place`, or nothing: with the tree's leaf
	/// there as that says.
	fn set(&mut self, place: u128, record: Option<Record>) {
		self.set_in(&Ahead::none(), place, record);
	}

	/// The same, where `ahead` is what was read ahead from under.
	fn set_in(&mut self, ahead: &Ahead<Record>, place: u128, record: Option<Record>) {
		if let Some(put) = self.scratch.as_mut() {
			put.insert(place, record);
			return;
		}
		let leaf = record.map_or(EMPTY, |record| record.hash());
		self.tree.put_with(place, leaf, ahead.way(place));
		match record.is_none() && !self.marks {
			true => {
				Arc::make_mut(&mut self.records).remove(&place);
			}
			false => drop(Arc::make_mut(&mut self.records).insert(place, (record, self.stamp))),
		}
	}

	/// Has these names be only tried from now: what is put goes to a
	/// scratch of their own, and their tree is not gone through
	/// ([`Names::scratch`]).
	pub fn try_only(&mut self) {
		self.scratch = Some(BTreeMap::new());
	}

	/// Whether these names are only tried ([`Names::try_only`]).
	pub fn tried_only(&self) -> bool {
		self.scratch.is_some()
	}

	/// Puts `record` at its name's place, whatever was there.
	pub fn put(&mut self, record: Record) {
		self.set(record.name.place(), Some(record));
	}

	/// The same, where `ahead` is what was read ahead from under.
	pub fn put_in(&mut self, ahead: &Ahead<Record>, record: Record) {
		self.set_in(ahead, record.name.place(), Some(record));
	}

	/// Puts each of `records` at its name's place, in their order: and
	/// gives what was at each place before any of them, to take them
	/// back by ([`Names::was`]). What is under at the places, and the
	/// ways up from them, are read ahead, a run at a time.
	pub fn put_all(&mut self, records: &[Record]) -> Vec<(u128, Option<Record>)> {
		let places: Vec<u128> = records.iter().map(|record| record.name.place()).collect();
		let mut reader = self.reader(&places);
		let (mut ahead, mut seen, mut was) = (Ahead::none(), HashSet::new(), Vec::new());
		for (at, (place, record)) in places.into_iter().zip(records).enumerate() {
			if at % AHEAD == 0 {
				ahead = reader.next_run();
			}
			if seen.insert(place) {
				was.push((place, self.at_in(&ahead, place)));
			}
			self.set_in(&ahead, place, Some(*record));
		}
		was
	}

	/// What is at each of `places`: to take back by ([`Names::undo`]),
	/// what puts records there. Each place is given once, with what it
	/// has before any of them.
	pub fn was(&self, places: impl IntoIterator<Item = u128>) -> Vec<(u128, Option<Record>)> {
		let mut seen = HashSet::new();
		let places = places.into_iter().filter(|place| seen.insert(*place));
		places.map(|place| (place, self.at(place))).collect()
	}

	/// What is at each place that the operations `operations` put a
	/// record at: to take them back by ([`Names::undo`]). Each place
	/// is given once, with what it has before any of them.
	pub fn before<'a>(
		&self,
		operations: impl IntoIterator<Item = &'a Op>,
	) -> Vec<(u128, Option<Record>)> {
		let mut before: Vec<(u128, Option<Record>)> = Vec::new();
		for operation in operations {
			let (Op::Reveal { record, .. } | Op::Update { record, .. }) = operation else {
				continue;
			};
			let place = record.name.place();
			if before.iter().all(|(had, _)| *had != place) {
				before.push((place, self.at(place)));
			}
		}
		before
	}

	/// Takes back what a block did: each of the places of `before` has
	/// again what it had ([`Names::before`]).
	pub fn undo(&mut self, before: &[(u128, Option<Record>)]) {
		// The ways up from them, read ahead.
		let places: Vec<u128> = before.iter().map(|(place, _)| *place).collect();
		let mut reader = self.reader(&places);
		let mut ahead = Ahead::none();
		for (at, (place, record)) in before.iter().enumerate() {
			if at % AHEAD == 0 {
				ahead = reader.next_run();
			}
			self.set_in(&ahead, *place, *record);
		}
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::hash::{Domain, hash_in};
	use crate::logic::Refused;
	use crate::name::{HEIGHT, Name, Op, Record};
	use crate::names::{Names, Under, WORDS, to_names};
	use crate::tree::{self, EMPTY, Tree};
	use std::sync::Arc;

	fn record(name: &str, owner: u8) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn names_tree() {
		// The names are a tree of their records' hashes, each at its
		// name's place: and a record is found by its name.
		let mut names = Names::new();
		assert_eq!(names.in_mind(), 0);
		assert_eq!(names.root(), Tree::new(HEIGHT, Domain::Names).root());
		let (alice, bob) = (record("alice", 1), record("bob", 2));
		let (at_alice, at_bob) = (alice.name.place(), bob.name.place());
		let beside = names.beside(at_alice);
		assert_eq!(beside.len(), 128);
		assert_eq!(
			tree::climb(Domain::Names, &EMPTY, at_alice, &beside),
			names.root()
		);
		assert_eq!((names.leaf(at_alice), names.at(at_alice)), (EMPTY, None));
		names.put(alice);
		assert_eq!(
			tree::climb(Domain::Names, &alice.hash(), at_alice, &beside),
			names.root()
		);
		names.put(bob);
		assert_eq!(names.minded().0.len(), 2);
		for (record, place) in [(alice, at_alice), (bob, at_bob)] {
			let beside = names.beside(place);
			assert_eq!(
				tree::climb(Domain::Names, &record.hash(), place, &beside),
				names.root()
			);
			assert_eq!(names.leaf(place), record.hash());
			assert_eq!(names.record(&record.name), Some(record));
		}
		assert_eq!(names.record(&Name::new("carol").unwrap()), None);
		// Another record in a name's place is another root: and the
		// first again, the first root again.
		let root = names.root();
		names.put(record("alice", 5));
		assert_ne!(names.root(), root);
		assert_eq!(names.minded().0.len(), 2);
		names.put(alice);
		assert_eq!(names.root(), root);
	}

	/// Names that are not in mind, for the tests: as a store would
	/// have them.
	struct Kept(Names);

	impl Under for Kept {
		fn record(&self, place: u128) -> Option<Record> {
			self.0.at(place)
		}

		fn node(&self, level: usize, place: u128) -> Option<Digest> {
			self.0.node(level, place)
		}

		fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, Record)) {
			self.0.each(from, last, visit);
		}
	}

	#[test]
	fn names_over() {
		// Names over others that are not in mind are the same names
		// as those that are all in mind: with only what was put since
		// in mind, and what was taken back kept as nothing.
		let (alice, bob, carol) = (record("alice", 1), record("bob", 2), record("carol", 3));
		let mut whole = Names::new();
		whole.put(alice);
		whole.put(bob);
		let mut over = Names::over(Arc::new(Kept(whole.clone())));
		let same = |over: &Names, whole: &Names| {
			assert_eq!(over.root(), whole.root());
			for record in [alice, bob, carol] {
				let place = record.name.place();
				assert_eq!(over.at(place), whole.at(place));
				assert_eq!(over.record(&record.name), whole.record(&record.name));
				assert_eq!(over.beside(place), whole.beside(place));
				assert_eq!(over.leaf(place), whole.leaf(place));
				assert_eq!(over.node(0, place), whole.node(0, place));
			}
			assert_eq!(over.node(128, 0), whole.node(128, 0));
			// In the order of their places, all and some: whichever
			// of them are in mind.
			let all = whole.range(0, u128::MAX);
			assert!(all.is_sorted_by_key(|(place, _)| *place));
			assert!(
				all.iter()
					.all(|(place, record)| record.name.place() == *place)
			);
			assert_eq!(over.range(0, u128::MAX), all);
			for (at, (place, _)) in all.iter().enumerate() {
				assert_eq!(over.range(*place, *place), all[at..at + 1]);
				assert_eq!(over.range(*place, u128::MAX), all[at..]);
				assert_eq!(over.range(0, *place), all[..at + 1]);
				assert_eq!(over.range(0, place - 1), all[..at]);
			}
		};
		same(&over, &whole);
		assert_eq!(over.in_mind(), 0);
		assert_eq!(over.range(0, u128::MAX).len(), 2);
		// A block that reveals one name and updates another: what it
		// did is in mind, and no more.
		let later = record("alice", 9).with_serial(1);
		let operations = [
			Op::Reveal {
				record: carol,
				salt: [0; 32],
				position: 0,
			},
			Op::Update {
				record: later,
				was: [0; 32],
				key: crate::signature::Secret::new(&[1; 32], 1).public(),
				signature: crate::signature::Secret::new(&[1; 32], 1).sign(0, &[0; 32]),
			},
			Op::Sweep { position: 1 },
		];
		let before = over.before(&operations);
		assert_eq!(
			before,
			[
				(carol.name.place(), None),
				(alice.name.place(), Some(alice))
			]
		);
		for names in [&mut over, &mut whole] {
			names.stamp(5);
			names.put(carol);
			names.put(later);
		}
		same(&over, &whole);
		assert_eq!(over.range(0, u128::MAX).len(), 3);
		assert_eq!(over.minded().0.len(), 2);
		assert!(over.in_mind() > 2 * 100 && over.in_mind() <= 2 + 2 * 129);
		assert_eq!(over.updated(&alice.with_serial(2)), Ok(later));
		assert_eq!(over.revealed(&carol), Err(Refused::Taken));
		// Taken back, they are as they were: and the name that was
		// revealed is kept as none, where what is under may have it.
		let (was, root) = (over.clone(), over.root());
		over.undo(&before);
		whole.undo(&before);
		same(&over, &whole);
		assert_eq!(over.record(&carol.name), None);
		assert_eq!(over.record(&alice.name), Some(alice));
		assert_eq!(over.range(0, u128::MAX).len(), 2);
		assert_eq!(over.minded().0.len(), 2);
		assert_eq!(whole.minded().0.len(), 2);
		// Set over names that have what was put up to then, it lets
		// go of that: and is the same.
		let mut over = was;
		assert_eq!(over.root(), root);
		whole.put(carol);
		whole.put(later);
		over.rebase(Arc::new(Kept(whole.clone())), 4);
		assert!(over.in_mind() > 0);
		over.rebase(Arc::new(Kept(whole.clone())), 5);
		assert_eq!(over.in_mind(), 0);
		same(&over, &whole);
		// A place that a block touches twice is given once, as it was
		// before the block.
		let twice = [operations[0].clone(), operations[0].clone()];
		assert_eq!(Names::new().before(&twice), [(carol.name.place(), None)]);
		// And names that are marked keep what is taken out as none.
		let mut marked = Names::new().marked();
		marked.restamp(3);
		marked.put(alice);
		marked.undo(&[(alice.name.place(), None)]);
		assert_eq!(marked.minded().0, [(alice.name.place(), None)]);
		assert_eq!(marked.root(), Names::new().root());
	}

	#[test]
	fn names_rules() {
		// What may be revealed, and what updated.
		let mut names = Names::new();
		let alice = record("alice", 1);
		assert_eq!(names.revealed(&alice), Ok(()));
		assert_eq!(names.updated(&alice), Err(Refused::NotRegistered));
		names.put(alice);
		assert_eq!(names.revealed(&alice), Err(Refused::Taken));
		assert_eq!(names.revealed(&record("alice", 2)), Err(Refused::Taken));
		assert_eq!(names.updated(&alice), Err(Refused::SameOwner));
		assert_eq!(names.updated(&record("alice", 2).with_serial(1)), Ok(alice));
		// Nor to a record of any number but the next.
		for serial in [0, 2, u32::MAX] {
			let other = record("alice", 2).with_serial(serial);
			assert_eq!(names.updated(&other), Err(Refused::Serial));
		}
		assert_eq!(
			names.revealed(&record("bob", 1).with_serial(1)),
			Err(Refused::Serial)
		);
		assert_eq!(names.revealed(&record("bob", 1)), Ok(()));
		assert_eq!(
			names.updated(&record("bob", 2)),
			Err(Refused::NotRegistered)
		);
	}

	#[test]
	fn names_kept() {
		// What is kept of the tree, a thing done at a time: the root
		// that the change leaves, and the hash of all that was done.
		let mut names = Names::new();
		let (alice, later) = (record("alice", 1), record("alice", 2).with_serial(1));
		let place = alice.name.place();
		let began = super::Kept::begin(names.root());
		assert_eq!((began.number, began.done), (0, [0; 32]));
		let beside = names.beside(place);
		let first = began.step(place, &EMPTY, &alice.hash(), &beside).unwrap();
		names.put(alice);
		assert_eq!((first.number, first.root), (1, names.root()));
		assert_eq!(first.done, to_names(&[0; 32], place, &EMPTY, &alice.hash()));
		let beside = names.beside(place);
		let second = first
			.step(place, &alice.hash(), &later.hash(), &beside)
			.unwrap();
		names.put(later);
		assert_eq!((second.number, second.root), (2, names.root()));
		assert_eq!(
			second.done,
			to_names(&first.done, place, &alice.hash(), &later.hash())
		);
		// Not from a leaf that is not there, nor by a way that is not
		// the tree's, or is short.
		let beside = names.beside(place);
		let refused = Err(Refused::NotThere);
		assert_eq!(second.step(place, &EMPTY, &alice.hash(), &beside), refused);
		assert_eq!(
			second.step(place ^ 1, &later.hash(), &alice.hash(), &beside),
			refused
		);
		assert_eq!(
			second.step(place, &later.hash(), &alice.hash(), &beside[..127]),
			refused
		);
		// The hash is of the place and of both leaves: in two blocks.
		let bytes = [
			&[7u8; 32][..],
			&5u128.to_le_bytes(),
			&[0; 16],
			&[1; 32],
			&[2; 32],
		]
		.concat();
		assert_eq!(bytes.len(), 128);
		let done = to_names(&[7; 32], 5, &[1; 32], &[2; 32]);
		assert_eq!(done, hash_in(Domain::Named, &[&bytes]));
		assert_ne!(done, to_names(&[7; 32], 6, &[1; 32], &[2; 32]));
		assert_ne!(done, to_names(&[7; 32], 5, &[2; 32], &[1; 32]));
		// As words: the number, the root and the hash.
		let words = second.words();
		assert_eq!((words.len(), words[0]), (WORDS, 2));
		let root = u32::from_le_bytes(second.root[..4].try_into().unwrap());
		let done = u32::from_le_bytes(second.done[28..].try_into().unwrap());
		assert_eq!((words[1], words[16]), (root, done));
	}
}
