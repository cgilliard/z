//! The state, in a file of its own: the outputs and the names, each a
//! trie that is its own tree of hashes ([`crate::pagetrie`]); the window
//! of what undoes each of the last blocks ([`crate::pagewindow`]); the
//! index of the outputs that are commitments to names; and the block
//! that they are the state after. All of it is under one root record of
//! a [`PageFile`], so that a block is applied whole or not at all.
//!
//! ```text
//! root record := kind (1) | height (4) | tip (32) | tries | window (6) | sweep (8)
//!                | begun (4)
//! tries       := outputs (56) | next (8) | live (8) | names (56) | named (8)
//!                | commitments (56)
//! ```
//!
//! A trie's root is a child as a node has it ([`Child::write`]), filled
//! out with nothing to its longest. `next` is the position the next
//! output takes, `live` how many outputs are unspent, `named` how many
//! names there are. `window` is the page that lists the records of the
//! window, `sweep` the position the sweep of the outputs goes on from,
//! and `begun` the height of the block that the state was received as of
//! ([`crate::pagereceive`]): none, of one that was begun from nothing. A
//! file whose state is being taken from other nodes has a root
//! record of another kind ([`crate::pagereceive`]).
//!
//! # A block
//!
//! A block is applied in one transaction ([`State::apply`]): the outputs
//! that it spends die, and stay in the trie as dead records; those that
//! it makes are put after every other, as a run; its names are put and
//! taken away; what undoes it goes into the window; and the root record
//! names it as the tip. Undoing the tip ([`State::undo`]) brings back
//! what it spent, takes away what it made, and puts back what the names
//! had.
//!
//! A record that died is wanted until the block that spent it has left
//! the window: no block that can be undone, and no state as of a block
//! of the window, wants it after that. So as a block leaves the window,
//! what it spent expires, in the pass that applies the block that
//! pushes it out ([`pagetrie::Edits::expire`]); and a sweep that goes a
//! little way round the trie with each block lets go of what has
//! expired, a page at a time, once it is an eighth of the page
//! ([`pagetrie::SHED`]). Each record is let go after its own time, and
//! not only when all that died in its page has left the window.
//!
//! # Readers
//!
//! A [`Snapshot`] is the state after one block, held: what is read
//! through it is that state, however many blocks are applied or undone
//! meanwhile. It is what the outputs and the names of the chain are read
//! from where they are not in mind ([`outputs::Under`],
//! [`names::Under`]).
//!
//! The state as of an earlier block of the window ([`Past`]) is had from
//! the state now and the window, without anything being undone: an
//! output made since is past the position that was next then, an output
//! spent since is still in the trie, dead, and the window keeps the root
//! of every piece of the outputs that a block changed, as it was, and
//! what the names had where it changed them. So a node can hand another
//! the state as of a block some way under its tip, piece by piece, as
//! proof sync does ([`crate::sync`]).

use crate::backend::Backend;
use crate::chain::state_of;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain};
use crate::name;
use crate::names;
use crate::outputs::{self, Record};
use crate::pagefile::{Extent, Held, PageFile, Root, Txn};
use crate::pagereceive::Receiving;
use crate::pagetrie::{
	self, CHILD_BYTES, Child, Edits, NameTree, Options, OutputTree, Tree, root_hash,
};
use crate::pagewindow::{Undo, Window, get_extent, put_extent};
use crate::sparse::{self, Empty};
use crate::sync::{self, Parts};
use crate::tree::{EMPTY, Reads};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

/// The level of the pieces that the outputs are handed over in: 1,024
/// positions each.
pub const PIECE: u32 = sync::PIECE as u32;
/// What the root record of a state begins with.
pub(crate) const STATE: u8 = 1;
/// What the root record of a state being received begins with.
pub(crate) const RECEIVING: u8 = 2;
/// How many records the sweep goes past with a block, at the least; and
/// how many more for each output the block spends, so that dead records
/// are let go faster than blocks make them.
pub const SWEEP_LEAST: usize = 2048;
pub const SWEEP_RATE: usize = 16;
/// How many hashes of the trees a snapshot keeps in mind, once read,
/// at the most: when there are so many, it lets them all go.
const PARTS_KEPT: usize = 1 << 15;

/// The error of what is read that is not what was written.
fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// The error of a change asked for that does not follow from the state:
/// a fault of whoever asked.
fn fault() -> Error {
	Code::Fault.into()
}

/// Stops the thread that could not read the state: a reader through
/// [`outputs::Under`] has no way to be told, and a node does not go on
/// with a state that it cannot read.
fn unread(err: &Error) -> ! {
	panic!("the state could not be read: {err}")
}

/// The index of the outputs that are commitments to names: by position,
/// the height that each was made at. It is no tree of anything: its
/// hashes are made, as the trie makes them, and are of no use.
pub struct CommitTree;

impl Tree for CommitTree {
	const HEIGHT: u32 = outputs::HEIGHT as u32;
	const DOMAIN: Domain = Domain::Outputs;
	type Key = u64;
	type Record = u32;

	fn record_len(_: &u32) -> usize {
		4
	}

	fn write_record(r: &u32, out: &mut Vec<u8>) {
		out.extend_from_slice(&r.to_le_bytes());
	}

	fn read_record(b: &[u8]) -> Result<(u32, &[u8]), Error> {
		let (four, rest) = b.split_at_checked(4).ok_or_else(corrupt)?;
		Ok((u32::from_le_bytes(four.try_into().unwrap()), rest))
	}

	fn leaf(_: u128, _: &u32) -> Digest {
		EMPTY
	}
}

/// The roots of the three tries, and what is counted of them: what a
/// root record holds of them, whether of a state or of one being
/// received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tries {
	pub outputs: Child,
	/// The position the next output takes.
	pub next: u64,
	/// How many outputs are unspent.
	pub live: u64,
	pub names: Child,
	/// How many names there are.
	pub named: u64,
	pub commits: Child,
}

/// Writes a trie's root, filled out to its longest.
fn put_child(out: &mut Vec<u8>, child: &Child) {
	let at = out.len();
	child.write(out);
	out.resize(at + CHILD_BYTES, 0);
}

/// Reads a trie's root as [`put_child`] wrote it.
fn get_child(b: &[u8]) -> Result<Child, Error> {
	let b = b.get(..CHILD_BYTES).ok_or_else(corrupt)?;
	let (child, rest) = Child::read(b)?;
	match rest.iter().all(|x| *x == 0) {
		true => Ok(child),
		false => Err(corrupt()),
	}
}

fn u64_at(b: &[u8]) -> u64 {
	u64::from_le_bytes(b[..8].try_into().unwrap())
}

impl Tries {
	pub const EMPTY: Self = Self {
		outputs: Child::Empty,
		next: 0,
		live: 0,
		names: Child::Empty,
		named: 0,
		commits: Child::Empty,
	};
	pub const BYTES: usize = 3 * CHILD_BYTES + 24;

	pub fn put(&self, out: &mut Vec<u8>) {
		put_child(out, &self.outputs);
		out.extend_from_slice(&self.next.to_le_bytes());
		out.extend_from_slice(&self.live.to_le_bytes());
		put_child(out, &self.names);
		out.extend_from_slice(&self.named.to_le_bytes());
		put_child(out, &self.commits);
	}

	pub fn get(b: &[u8]) -> Result<Self, Error> {
		if b.len() < Self::BYTES {
			return Err(corrupt());
		}
		let c = CHILD_BYTES;
		let tries = Self {
			outputs: get_child(b)?,
			next: u64_at(&b[c..]),
			live: u64_at(&b[c + 8..]),
			names: get_child(&b[c + 16..])?,
			named: u64_at(&b[2 * c + 16..]),
			commits: get_child(&b[2 * c + 24..])?,
		};
		if tries.next > 1 << outputs::HEIGHT || tries.live > tries.next {
			return Err(corrupt());
		}
		Ok(tries)
	}

	/// The root of the outputs' tree.
	pub fn outputs_root(&self) -> Digest {
		root_hash::<OutputTree>(&self.outputs)
	}

	/// The root of the names' tree.
	pub fn names_root(&self) -> Digest {
		root_hash::<NameTree>(&self.names)
	}

	/// Marks every page of the three in `file`'s map of free space.
	pub fn mark<B: Backend>(&self, file: &PageFile<B>) -> Result<(), Error> {
		pagetrie::mark::<OutputTree, B>(file, self.outputs)?;
		pagetrie::mark::<NameTree, B>(file, self.names)?;
		pagetrie::mark::<CommitTree, B>(file, self.commits)
	}
}

/// What the root record of a state says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Meta {
	/// The height and id of the block that the state is after.
	height: u32,
	tip: Digest,
	tries: Tries,
	/// The page that lists the window's records, if there are any.
	window: Option<Extent>,
	/// The position the sweep goes on from.
	sweep: u64,
	/// The height of the block that the state was received as of.
	begun: u32,
}

impl Meta {
	const BYTES: usize = 37 + Tries::BYTES + 18;

	fn encode(&self) -> Vec<u8> {
		let mut out = Vec::with_capacity(Self::BYTES);
		out.push(STATE);
		out.extend_from_slice(&self.height.to_le_bytes());
		out.extend_from_slice(&self.tip);
		self.tries.put(&mut out);
		put_extent(&mut out, self.window);
		out.extend_from_slice(&self.sweep.to_le_bytes());
		out.extend_from_slice(&self.begun.to_le_bytes());
		debug_assert_eq!(out.len(), Self::BYTES);
		out
	}

	/// What the root record `root` says, if it is a state's.
	fn decode(root: &Root) -> Result<Self, Error> {
		let b = root.payload();
		match b.first() {
			Some(&STATE) if b.len() == Self::BYTES => {}
			Some(&STATE) => return Err(corrupt()),
			_ => return Err(Code::StoreVersion.into()),
		}
		let tries = Tries::get(&b[37..])?;
		let at = 37 + Tries::BYTES;
		Ok(Self {
			height: u32::from_le_bytes(b[1..5].try_into().unwrap()),
			tip: b[5..37].try_into().unwrap(),
			tries,
			window: get_extent(&b[at..])?,
			sweep: u64_at(&b[at + 6..]),
			begun: u32::from_le_bytes(b[at + 14..at + 18].try_into().unwrap()),
		})
	}
}

/// A block's changes to the state, as the chain finds them when it
/// applies the block: what it spent, what it made, and the names it put
/// and took away.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
	/// The block's height and id, and the id of the block before it,
	/// which is to be the tip.
	pub height: u32,
	pub id: Digest,
	pub before: Digest,
	/// The positions of the outputs that it spent, ascending: each is
	/// of an output unspent before it.
	pub spent: &'a [u64],
	/// The outputs that it made, each with its position: from the next
	/// position on, one after another.
	pub made: &'a [(u64, Record)],
	/// Each place of the names that it changed, ascending, and what is
	/// there after it: a record, or none where it took one away.
	pub named: &'a [(u128, Option<name::Record>)],
}

/// What a state file was found to hold ([`open`]).
pub enum Opened<B: Backend + 'static> {
	/// A state.
	State(State<B>),
	/// A state that was being taken from other nodes: the roots of its
	/// pieces are to be given again ([`Receiving::want`]).
	Receiving(Receiving<B>),
	/// Nothing yet: the file as it was made, for a state to be made in
	/// ([`State::make`], [`Receiving::make`]).
	Empty(Box<PageFile<B>>),
}

/// Opens the state file of `backend`, or makes it if there is none,
/// with a window of `keep` blocks.
pub fn open<B: Backend + 'static>(backend: B, keep: usize) -> Result<Opened<B>, Error> {
	let file = PageFile::open_or_create(backend)?;
	let root = file.root();
	match root.payload().first() {
		None => {
			// Nothing that a root record reaches: what is in the file is
			// free.
			if !file.is_sealed() {
				file.seal();
			}
			Ok(Opened::Empty(Box::new(file)))
		}
		Some(&RECEIVING) => Ok(Opened::Receiving(Receiving::opened(file)?)),
		Some(_) => {
			let meta = Meta::decode(&root)?;
			Ok(Opened::State(State::with(Arc::new(file), meta, keep)?))
		}
	}
}

/// The state and its window, as the last commit left them.
struct Current {
	meta: Meta,
	window: Window,
}

/// The state, in a file of pages.
pub struct State<B: Backend + 'static> {
	file: Arc<PageFile<B>>,
	current: Mutex<Current>,
	/// Held by whoever changes the state, from before what it begins
	/// from is read until what it made is what the next begins from.
	writing: Mutex<()>,
	/// How many blocks the window keeps.
	keep: usize,
	/// The thread that makes the map of free space of a file opened,
	/// until it has been waited for.
	marking: Mutex<Option<JoinHandle<Result<(), Error>>>>,
}

impl<B: Backend + 'static> Drop for State<B> {
	/// Closing a state stops the making of its map, and waits for the
	/// thread to be gone: nothing touches the file after.
	fn drop(&mut self) {
		self.file.stop_marking();
		let _ = self.wait_ready();
	}
}

/// Marks every page that the state of `meta` reaches, and seals the map.
/// A file whose pages contradict each other takes no more transactions.
fn mark_all<B: Backend>(file: &PageFile<B>, meta: &Meta) -> Result<(), Error> {
	let marked = meta
		.tries
		.mark(file)
		.and_then(|()| Window::read(file, meta.window)?.mark(file));
	match marked {
		Ok(()) => {
			file.seal();
			Ok(())
		}
		Err(err) => {
			// Stopped, as the state is being closed, is not damage.
			if err.code() != Code::Io(io::ErrorKind::Interrupted) {
				file.poison();
			}
			Err(err)
		}
	}
}

impl<B: Backend + 'static> State<B> {
	/// Makes a state in `backend`, which holds nothing: with no output
	/// and no name, after the block at `height` whose id is `tip`.
	pub fn create(backend: B, keep: usize, height: u32, tip: Digest) -> Result<Self, Error> {
		Self::make(PageFile::create(backend)?, keep, height, tip)
	}

	/// The same, in a file that holds nothing ([`Opened::Empty`]).
	pub fn make(file: PageFile<B>, keep: usize, height: u32, tip: Digest) -> Result<Self, Error> {
		if !file.root().payload().is_empty() {
			return Err(Code::Io(io::ErrorKind::AlreadyExists).into());
		}
		let meta = Meta {
			height,
			tip,
			tries: Tries::EMPTY,
			window: None,
			sweep: 0,
			begun: 0,
		};
		file.begin()?.commit(&meta.encode())?;
		Self::with(Arc::new(file), meta, keep)
	}

	/// The state of `file`, whose root record says `meta`. If its map of
	/// free space is not whole, it is made on a thread of its own: until
	/// it is, new pages go past the end of the file.
	fn with(file: Arc<PageFile<B>>, meta: Meta, keep: usize) -> Result<Self, Error> {
		assert!(
			keep <= crate::pagewindow::MOST,
			"a window of at most {} blocks",
			crate::pagewindow::MOST
		);
		let window = Window::read(&*file, meta.window)?;
		let marking = match file.is_sealed() {
			true => None,
			false => {
				let (file, meta) = (Arc::clone(&file), meta.clone());
				let thread = std::thread::Builder::new().name("state-map".into());
				Some(thread.spawn(move || mark_all(&file, &meta))?)
			}
		};
		Ok(Self {
			file,
			current: Mutex::new(Current { meta, window }),
			writing: Mutex::new(()),
			keep,
			marking: Mutex::new(marking),
		})
	}

	/// Waits until the map of free space is whole. An error if the file
	/// was found damaged on the way: it then takes no more blocks.
	pub fn wait_ready(&self) -> Result<(), Error> {
		let thread = self
			.marking
			.lock()
			.unwrap_or_else(|dead| dead.into_inner())
			.take();
		match thread.map(|t| t.join()) {
			None | Some(Ok(Ok(()))) => Ok(()),
			Some(Ok(Err(err))) => Err(err),
			Some(Err(_)) => Err(fault()),
		}
	}

	fn current(&self) -> MutexGuard<'_, Current> {
		self.current.lock().unwrap_or_else(|dead| dead.into_inner())
	}

	fn writing(&self) -> MutexGuard<'_, ()> {
		self.writing.lock().unwrap_or_else(|dead| dead.into_inner())
	}

	/// The file the state is in.
	pub fn file(&self) -> &Arc<PageFile<B>> {
		&self.file
	}

	/// How many blocks the window keeps.
	pub fn keep(&self) -> usize {
		self.keep
	}

	/// The height and id of the block the state is after.
	pub fn tip(&self) -> (u32, Digest) {
		let c = self.current();
		(c.meta.height, c.meta.tip)
	}

	/// The height of the block that the state was received as of: none,
	/// of one that was begun from nothing.
	pub fn begun(&self) -> u32 {
		self.current().meta.begun
	}

	/// The position the next output takes.
	pub fn next(&self) -> u64 {
		self.current().meta.tries.next
	}

	/// The roots of the outputs' tree and of the names'.
	pub fn roots(&self) -> (Digest, Digest) {
		let tries = self.current().meta.tries;
		(tries.outputs_root(), tries.names_root())
	}

	/// The state's root: what a block's header says the state is after
	/// it ([`state_of`]).
	pub fn root(&self) -> Digest {
		let (outputs, names) = self.roots();
		state_of(&outputs, &names)
	}

	/// The height of the oldest block that can be undone, if any can.
	pub fn oldest(&self) -> Option<u32> {
		self.current().window.oldest()
	}

	/// What undoes the block at `height`, if the window has it.
	pub fn undo_record(&self, height: u32) -> Result<Option<Undo>, Error> {
		let window = self.current().window.clone();
		let held = self.file.hold();
		window.get(&held, height)
	}

	/// The state as it is now, held ([`Snapshot`]).
	pub fn snapshot(&self) -> Snapshot<B> {
		// The root record held is the last committed one, which is what
		// is current: both change under the writer, together.
		let held = self.file.hold();
		let meta = Meta::decode(held.root()).unwrap_or_else(|err| unread(&err));
		Snapshot {
			held,
			meta,
			parts: Mutex::new(HashMap::new()),
		}
	}

	/// The state as of the block at `height`: any from the one before the
	/// oldest that can be undone to the tip. None for any other.
	pub fn past(&self, height: u32) -> Result<Option<Past<B>>, Error> {
		Arc::new(self.snapshot()).past(height)
	}

	/// Applies the block of `change` to the state, which is after the
	/// block before it, and returns the state's root after it. Refused,
	/// with the state as it was, with [`Code::Fault`]: a block that is
	/// not the next, or spends what is not unspent, or makes outputs
	/// elsewhere than at the next positions.
	pub fn apply(&self, change: &Change<'_>) -> Result<Digest, Error> {
		let _writing = self.writing();
		let (meta, mut window) = {
			let c = self.current();
			(c.meta.clone(), c.window.clone())
		};
		let tries = meta.tries;
		let follows =
			change.height.checked_sub(1) == Some(meta.height) && change.before == meta.tip;
		let made_in_place = change
			.made
			.iter()
			.enumerate()
			.all(|(i, (p, _))| tries.next.checked_add(i as u64) == Some(*p));
		let next = tries.next + change.made.len() as u64;
		let spent_before = change.spent.last().is_none_or(|p| *p < tries.next);
		let names_placed = change
			.named
			.iter()
			.all(|(place, r)| r.is_none_or(|r| r.name.place() == *place));
		if !follows
			|| !made_in_place
			|| next > 1 << outputs::HEIGHT
			|| !spent_before
			|| !names_placed
			|| !ascend(change.spent.iter().map(|p| u128::from(*p)))
			|| !ascend(change.named.iter().map(|n| n.0))
		{
			return Err(fault());
		}
		let txn = self.file.begin()?;
		// What the names had where the block changes them, and what it
		// does to them.
		let mut named = Vec::with_capacity(change.named.len());
		let (mut removes, mut puts) = (Vec::new(), Vec::new());
		for (place, after) in change.named {
			let before = pagetrie::get::<NameTree>(&txn, tries.names, *place)?.map(|(r, _)| r);
			named.push((*place, before));
			match (before, after) {
				(Some(b), Some(a)) if b == *a => {}
				(_, Some(a)) => puts.push((*place, *a, before.is_some())),
				(Some(_), None) => removes.push(*place),
				(None, None) => {}
			}
		}
		let commits = commits_among(&txn, tries.commits, change.spent)?;
		let made: Vec<Record> = change.made.iter().map(|(_, r)| *r).collect();
		let options = Options {
			keep: Some(PIECE),
			..Options::default()
		};
		let expire = self.expiring(&txn, &window, change)?;
		let edits = Edits {
			run: &made,
			run_from: u128::from(tries.next),
			dead: change.spent,
			expire: &expire,
			..Edits::none()
		};
		let outputs = pagetrie::update_with::<OutputTree, B>(&txn, tries.outputs, edits, options)?;
		let edits = Edits {
			removes: &removes,
			puts: &puts,
			..Edits::none()
		};
		let names = pagetrie::update::<NameTree, B>(&txn, tries.names, edits)?;
		// The index: the commitments spent leave it, and those made come
		// in.
		let gone: Vec<u64> = commits.iter().map(|c| c.0).collect();
		let come: Vec<(u64, u32, bool)> = change
			.made
			.iter()
			.filter(|(_, r)| r.amount == 0)
			.map(|(p, r)| (*p, r.made, false))
			.collect();
		let edits = Edits {
			removes: &gone,
			puts: &come,
			..Edits::none()
		};
		let index = pagetrie::update::<CommitTree, B>(&txn, tries.commits, edits)?;
		let undo = Undo {
			height: change.height,
			id: change.id,
			before: meta.tip,
			first: tries.next,
			outputs_before: tries.outputs_root(),
			names_before: tries.names_root(),
			spent: change.spent.to_vec(),
			commits,
			named,
			pieces: outputs
				.before
				.iter()
				.map(|(p, h)| (*p as u64, *h))
				.collect(),
		};
		window.push(&txn, &undo, self.keep)?;
		// What has expired is let go, a little at a time.
		let budget = SWEEP_LEAST.max(SWEEP_RATE * change.spent.len());
		let from = u128::from(meta.sweep);
		let (swept, reached) = pagetrie::sweep::<OutputTree, B>(&txn, outputs.root, from, budget)?;
		let counted = |n: u64, by: i64| n.checked_add_signed(by).ok_or_else(corrupt);
		let after = Meta {
			height: change.height,
			tip: change.id,
			tries: Tries {
				outputs: swept,
				next,
				live: counted(tries.live, outputs.count)?,
				names: names.root,
				named: counted(tries.named, names.count)?,
				commits: index.root,
			},
			window: window.list(),
			sweep: reached.map_or(0, |r| r as u64),
			begun: meta.begun,
		};
		txn.commit(&after.encode())?;
		let root = state_of(&after.tries.outputs_root(), &after.tries.names_root());
		*self.current() = Current {
			meta: after,
			window,
		};
		Ok(root)
	}

	/// What expires as the block of `change` is applied: what was spent by
	/// the blocks that the window lets go of with it, which can no longer
	/// be undone; and, where the window keeps none, what it spends itself.
	/// In order.
	fn expiring(
		&self,
		txn: &Txn<'_, B>,
		window: &Window,
		change: &Change<'_>,
	) -> Result<Vec<u64>, Error> {
		let gone = (window.len() + usize::from(self.keep > 0)).saturating_sub(self.keep);
		let mut expire = Vec::new();
		if let Some(oldest) = window.oldest() {
			for height in oldest..oldest + gone as u32 {
				let undo = window.get(txn, height)?.ok_or_else(corrupt)?;
				expire.extend(undo.spent);
			}
		}
		if self.keep == 0 {
			expire.extend(change.spent);
		}
		// (Each block's in order, and no position spent twice.)
		expire.sort_unstable();
		Ok(expire)
	}

	/// Undoes the tip: the state is again the one after the block before
	/// it, whose height and id are returned. [`Code::Fault`] if the
	/// window is empty: no block can be undone.
	pub fn undo(&self) -> Result<(u32, Digest), Error> {
		let _writing = self.writing();
		let (meta, mut window) = {
			let c = self.current();
			(c.meta.clone(), c.window.clone())
		};
		let tries = meta.tries;
		let txn = self.file.begin()?;
		let undo = window.pop(&txn)?.ok_or_else(fault)?;
		if undo.height != meta.height || undo.id != meta.tip || undo.first > tries.next {
			return Err(corrupt());
		}
		// What it made is taken away, and what it spent lives again. (A
		// cut at the end that cuts nothing is not made: it would write
		// the trie's last pages anew for nothing.)
		let truncate = (undo.first < tries.next).then_some(u128::from(undo.first));
		let edits = Edits {
			back: &undo.spent,
			truncate,
			..Edits::none()
		};
		let height = undo.height.checked_sub(1).ok_or_else(corrupt)?;
		let outputs = pagetrie::update::<OutputTree, B>(&txn, tries.outputs, edits)?;
		let (mut removes, mut puts) = (Vec::new(), Vec::new());
		for (place, before) in &undo.named {
			let now = pagetrie::get::<NameTree>(&txn, tries.names, *place)?.map(|(r, _)| r);
			match (now, before) {
				(Some(n), Some(b)) if n == *b => {}
				(_, Some(b)) => puts.push((*place, *b, now.is_some())),
				(Some(_), None) => removes.push(*place),
				(None, None) => {}
			}
		}
		let edits = Edits {
			removes: &removes,
			puts: &puts,
			..Edits::none()
		};
		let names = pagetrie::update::<NameTree, B>(&txn, tries.names, edits)?;
		let made = pagetrie::next_key::<CommitTree>(&txn, tries.commits, u128::from(undo.first))?;
		let back: Vec<(u64, u32, bool)> =
			undo.commits.iter().map(|(p, h)| (*p, *h, false)).collect();
		let edits = Edits {
			puts: &back,
			truncate: made.map(|_| u128::from(undo.first)),
			..Edits::none()
		};
		let index = pagetrie::update::<CommitTree, B>(&txn, tries.commits, edits)?;
		let counted = |n: u64, by: i64| n.checked_add_signed(by).ok_or_else(corrupt);
		let after = Meta {
			height,
			tip: undo.before,
			tries: Tries {
				outputs: outputs.root,
				next: undo.first,
				live: counted(tries.live, outputs.count)?,
				names: names.root,
				named: counted(tries.named, names.count)?,
				commits: index.root,
			},
			window: window.list(),
			sweep: meta.sweep,
			begun: meta.begun,
		};
		// The roots are what they were before the block: else the record
		// was not of this state.
		if after.tries.outputs_root() != undo.outputs_before
			|| after.tries.names_root() != undo.names_before
		{
			return Err(corrupt());
		}
		txn.commit(&after.encode())?;
		*self.current() = Current {
			meta: after,
			window,
		};
		Ok((height, undo.before))
	}

	/// The state received whole in `file` as of the block at `height`
	/// whose id is `tip`, whose tries are `tries`: written as a state,
	/// with nothing to undo.
	pub(crate) fn received(
		file: Arc<PageFile<B>>,
		keep: usize,
		height: u32,
		tip: Digest,
		tries: Tries,
	) -> Result<Self, Error> {
		let meta = Meta {
			height,
			tip,
			tries,
			window: None,
			sweep: 0,
			begun: height,
		};
		file.begin()?.commit(&meta.encode())?;
		Self::with(file, meta, keep)
	}

	/// Takes the state apart, to receive another in its file: the file,
	/// what the root record says of the tries, and the window. The map of
	/// free space is whole.
	pub(crate) fn dissolve(self) -> Result<(Arc<PageFile<B>>, Tries, Window), Error> {
		self.wait_ready()?;
		let (tries, window) = {
			let c = self.current();
			(c.meta.tries, c.window.clone())
		};
		Ok((Arc::clone(&self.file), tries, window))
	}
}

/// Whether `keys` ascend, each once.
fn ascend(mut keys: impl Iterator<Item = u128>) -> bool {
	let mut last = None;
	keys.all(|k| last.replace(k).is_none_or(|l: u128| l < k))
}

/// Those of `spent` (ascending) that the index of commitments `index`
/// has, with the height each was made at. The index is read only where
/// the positions spent lie, and is small: commitments are revealed or
/// swept in a day or two.
fn commits_among(
	pages: &impl crate::pagefile::ReadPages,
	index: Child,
	spent: &[u64],
) -> Result<Vec<(u64, u32)>, Error> {
	let (Some(first), Some(last)) = (spent.first(), spent.last()) else {
		return Ok(Vec::new());
	};
	if index == Child::Empty {
		return Ok(Vec::new());
	}
	let mut found = Vec::new();
	let (from, last) = (u128::from(*first), u128::from(*last));
	pagetrie::range::<CommitTree>(pages, index, from, last, &mut |key, made, _| {
		if spent.binary_search(&(key as u64)).is_ok() {
			found.push((key as u64, *made));
		}
	})?;
	Ok(found)
}

/// The state after one block, held: what is read through it is that
/// state, however many blocks are applied or undone meanwhile. While it
/// is held, the pages of that state are not used again, so it is not to
/// be held longer than it is wanted.
pub struct Snapshot<B: Backend + 'static> {
	held: Held<B>,
	meta: Meta,
	/// The hashes of the trees that were read, or found to be of empty
	/// parts: by the tree (the names' or not), the level and the place.
	/// What a snapshot holds never changes, and the same hashes are
	/// asked for over and over: those near the top by every way up.
	parts: Mutex<HashMap<(bool, u8, u128), Option<Digest>>>,
}

impl<B: Backend + 'static> Snapshot<B> {
	/// The height and id of the block the state is after.
	pub fn tip(&self) -> (u32, Digest) {
		(self.meta.height, self.meta.tip)
	}

	/// The position the next output takes.
	pub fn next(&self) -> u64 {
		self.meta.tries.next
	}

	/// How many outputs are unspent, and how many names there are.
	pub fn counts(&self) -> (u64, u64) {
		(self.meta.tries.live, self.meta.tries.named)
	}

	/// The roots of the outputs' tree and of the names'.
	pub fn roots(&self) -> (Digest, Digest) {
		(self.meta.tries.outputs_root(), self.meta.tries.names_root())
	}

	/// The state's root.
	pub fn root(&self) -> Digest {
		let (outputs, names) = self.roots();
		state_of(&outputs, &names)
	}

	/// Writes the file of the state, as of this snapshot, to the file at
	/// `to`, which is made: so that the state is opened from there as it
	/// is here ([`Held::copy_to`]).
	#[cfg(test)]
	pub fn copy_file(&self, to: &std::path::Path) -> Result<(), Error> {
		let _ = std::fs::remove_file(to);
		self.held.copy_to(&crate::backend::FileBackend::open(to)?)
	}

	/// The record kept at `position`, and whether it is unspent: none
	/// if none is kept (there never was one, or it was spent before the
	/// window and has been let go).
	pub fn output(&self, position: u64) -> Result<Option<(Record, bool)>, Error> {
		if position >> outputs::HEIGHT != 0 {
			return Ok(None);
		}
		pagetrie::get::<OutputTree>(&self.held, self.meta.tries.outputs, u128::from(position))
	}

	/// The record of the name at `place`, if one is there.
	pub fn name(&self, place: u128) -> Result<Option<name::Record>, Error> {
		let got = pagetrie::get::<NameTree>(&self.held, self.meta.tries.names, place)?;
		Ok(got.map(|(r, _)| r))
	}

	/// The way up from `position` in the outputs' tree: its leaf, and the
	/// hashes beside the way, the lowest first.
	pub fn outputs_path(&self, position: u64) -> Result<(Digest, Vec<Digest>), Error> {
		pagetrie::path::<OutputTree>(&self.held, self.meta.tries.outputs, u128::from(position))
	}

	/// The same in the names' tree, from `place`.
	pub fn names_path(&self, place: u128) -> Result<(Digest, Vec<Digest>), Error> {
		pagetrie::path::<NameTree>(&self.held, self.meta.tries.names, place)
	}

	/// What is kept at each of `positions`, which ascend, and whether it
	/// is unspent; and if `beside`, the hashes beside the way up from each:
	/// as [`Snapshot::output`] and [`Snapshot::outputs_path`] give them one
	/// at a time, but in one walk down ([`pagetrie::ways`]).
	pub fn outputs_ways(&self, positions: &[u64], beside: bool) -> Result<Reads<Record>, Error> {
		// A position past the tree has nothing: and is asked for no way
		// up, which a tree has for none but its own places.
		let within = positions.partition_point(|p| p >> outputs::HEIGHT == 0);
		let keys: Vec<u128> = positions[..within].iter().map(|p| u128::from(*p)).collect();
		let root = self.meta.tries.outputs;
		let found = pagetrie::ways::<OutputTree>(&self.held, root, &keys, beside)?;
		Ok(found.and_none(positions.len() - within))
	}

	/// The same in the names' tree, at `places`.
	pub fn names_ways(&self, places: &[u128], beside: bool) -> Result<Reads<name::Record>, Error> {
		pagetrie::ways::<NameTree>(&self.held, self.meta.tries.names, places, beside)
	}

	/// The hash of a part of one of the trees, as [`outputs::Under`] and
	/// [`names::Under`] have it: none for an empty one, or one that the
	/// tree has not. From mind, if it was read before.
	fn part<T: Tree>(&self, names: bool, root: Child, level: usize, place: u128) -> Option<Digest> {
		let within = level <= T::HEIGHT as usize
			&& place.checked_shr(T::HEIGHT - level as u32).unwrap_or(0) == 0;
		if !within {
			return None;
		}
		let key = (names, level as u8, place);
		let kept = || self.parts.lock().unwrap_or_else(|dead| dead.into_inner());
		if let Some(hash) = kept().get(&key) {
			return *hash;
		}
		let hash = pagetrie::part::<T>(&self.held, root, level as u32, place)
			.unwrap_or_else(|err| unread(&err));
		let hash = Some(hash).filter(|h| h != T::empty().at(level as u32));
		let mut parts = kept();
		if parts.len() >= PARTS_KEPT {
			parts.clear();
		}
		parts.insert(key, hash);
		hash
	}

	/// The state as of the block at `height`: from the one before the
	/// oldest that the window can undo to this one. None for any other.
	///
	/// Making it reads the record of every block since, and the root of
	/// every piece there is: so it is to be made once, and asked for many
	/// pieces.
	pub fn past(self: &Arc<Self>, height: u32) -> Result<Option<Past<B>>, Error> {
		let meta = &self.meta;
		let window = Window::read(&self.held, meta.window)?;
		let oldest = window.oldest().unwrap_or(meta.height + 1);
		if height > meta.height || height + 1 < oldest {
			return Ok(None);
		}
		let mut roots: BTreeMap<u64, Digest> = BTreeMap::new();
		pagetrie::parts_at::<OutputTree>(&self.held, meta.tries.outputs, PIECE, &mut |p, h| {
			roots.insert(p as u64, h);
		})?;
		let (mut id, mut next) = (meta.tip, meta.tries.next);
		let (mut outputs_root, mut names_root) =
			(meta.tries.outputs_root(), meta.tries.names_root());
		let mut spent: Vec<u64> = Vec::new();
		let mut named: BTreeMap<u128, Option<name::Record>> = BTreeMap::new();
		// Newest first, so that what the oldest had is what is left.
		for h in (height + 1..=meta.height).rev() {
			let undo = window.get(&self.held, h)?.ok_or_else(corrupt)?;
			for (piece, before) in &undo.pieces {
				match before {
					Some(root) => roots.insert(*piece, *root),
					None => roots.remove(piece),
				};
			}
			for (place, before) in &undo.named {
				named.insert(*place, *before);
			}
			spent.extend(&undo.spent);
			(id, next) = (undo.before, undo.first);
			(outputs_root, names_root) = (undo.outputs_before, undo.names_before);
		}
		// What was made since and spent since was never of that state.
		spent.retain(|p| *p < next);
		spent.sort_unstable();
		spent.dedup();
		let empty = *Empty::of(Domain::Outputs).at(PIECE);
		let pieces = next.div_ceil(1 << PIECE);
		let roots = (0..pieces)
			.map(|p| roots.get(&p).copied().unwrap_or(empty))
			.collect();
		Ok(Some(Past {
			height,
			id,
			next,
			outputs_root,
			names_root,
			roots,
			spent,
			named,
			parts: Mutex::new(None),
			snapshot: Arc::clone(self),
		}))
	}
}

impl<B: Backend + 'static> outputs::Under for Snapshot<B> {
	fn record(&self, position: u64) -> Option<Record> {
		let got = self.output(position).unwrap_or_else(|err| unread(&err));
		got.filter(|(_, live)| *live).map(|(r, _)| r)
	}

	fn node(&self, level: usize, place: u64) -> Option<Digest> {
		let root = self.meta.tries.outputs;
		self.part::<OutputTree>(false, root, level, u128::from(place))
	}

	fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
		if until <= from {
			return;
		}
		let root = self.meta.tries.outputs;
		let (from, last) = (u128::from(from), u128::from(until - 1));
		pagetrie::range::<OutputTree>(&self.held, root, from, last, &mut |key, record, live| {
			if live {
				visit(key as u64, *record);
			}
		})
		.unwrap_or_else(|err| unread(&err));
	}

	fn spent(&self, position: u64) -> Option<Record> {
		let got = self.output(position).unwrap_or_else(|err| unread(&err));
		got.filter(|(_, live)| !*live).map(|(r, _)| r)
	}

	/// The way up from `position`, read in one walk down the trie: and
	/// not a walk for each level, as the hashes one by one would be.
	fn beside(&self, position: u64) -> Option<Vec<Digest>> {
		if position >> outputs::HEIGHT != 0 {
			return None;
		}
		let path = self.outputs_path(position);
		Some(path.unwrap_or_else(|err| unread(&err)).1)
	}

	/// All in one walk down ([`Snapshot::outputs_ways`]).
	fn read_ahead(&self, positions: &[u64], ways: bool) -> Option<Reads<Record>> {
		let found = self.outputs_ways(positions, ways);
		Some(found.unwrap_or_else(|err| unread(&err)))
	}

	fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
		let index = self.meta.tries.commits;
		let mut each = |key: u128, made: &u32, _| visit(key as u64, *made);
		pagetrie::range_while::<CommitTree>(&self.held, index, 0, u128::MAX, &mut each)
			.unwrap_or_else(|err| unread(&err));
	}
}

impl<B: Backend + 'static> names::Under for Snapshot<B> {
	fn record(&self, place: u128) -> Option<name::Record> {
		self.name(place).unwrap_or_else(|err| unread(&err))
	}

	fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.part::<NameTree>(true, self.meta.tries.names, level, place)
	}

	fn beside(&self, place: u128) -> Option<Vec<Digest>> {
		let path = self.names_path(place);
		Some(path.unwrap_or_else(|err| unread(&err)).1)
	}

	/// All in one walk down ([`Snapshot::names_ways`]): each record as
	/// [`Snapshot::name`] has it, whether it is live or not.
	fn read_ahead(&self, places: &[u128], ways: bool) -> Option<Reads<name::Record>> {
		let found = self
			.names_ways(places, ways)
			.unwrap_or_else(|err| unread(&err));
		Some(found.told(|_| true))
	}

	fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, name::Record)) {
		let root = self.meta.tries.names;
		pagetrie::range::<NameTree>(&self.held, root, from, last, &mut |key, record, live| {
			if live {
				visit(key, *record);
			}
		})
		.unwrap_or_else(|err| unread(&err));
	}
}

/// The state as of an earlier block of the window ([`Snapshot::past`]),
/// to be handed to another node piece by piece, as proof sync has it
/// ([`crate::sync`]): the roots of the pieces of the outputs and the
/// parts of the names' tree ([`sync::roots_bytes`]), each piece of the
/// outputs ([`sync::piece_bytes`]), and the names of each part
/// ([`sync::named_bytes`]). It holds the state it is made from.
pub struct Past<B: Backend + 'static> {
	snapshot: Arc<Snapshot<B>>,
	height: u32,
	id: Digest,
	/// The position that was next after the block.
	next: u64,
	outputs_root: Digest,
	names_root: Digest,
	/// The root of each piece of the outputs up to `next`: of an empty
	/// part where nothing in it was unspent.
	roots: Vec<Digest>,
	/// The outputs of then that were spent since, ascending.
	spent: Vec<u64>,
	/// The names that were changed since, each as it was then.
	named: BTreeMap<u128, Option<name::Record>>,
	/// The parts the names are given by, once made.
	parts: Mutex<Option<Arc<Parts>>>,
}

impl<B: Backend + 'static> Past<B> {
	/// The height and id of the block it is the state after.
	pub fn tip(&self) -> (u32, Digest) {
		(self.height, self.id)
	}

	/// The position that was next after the block.
	pub fn next(&self) -> u64 {
		self.next
	}

	/// The roots of the outputs' tree and of the names', as they were.
	pub fn roots(&self) -> (Digest, Digest) {
		(self.outputs_root, self.names_root)
	}

	/// The state's root, as the block's header says it.
	pub fn root(&self) -> Digest {
		state_of(&self.outputs_root, &self.names_root)
	}

	/// The root of each piece of the outputs, from the first to the one
	/// that the next position is in: what the roots that proof sync
	/// sends begin with.
	pub fn piece_roots(&self) -> &[Digest] {
		&self.roots
	}

	/// The unspent outputs of the piece `piece`, with their positions,
	/// as they were: those unspent now and those spent since, less those
	/// made since. None if there is no such piece.
	pub fn piece(&self, piece: u32) -> Result<Option<Vec<(u64, Record)>>, Error> {
		if u64::from(piece) >= self.roots.len() as u64 {
			return Ok(None);
		}
		let from = u64::from(piece) << PIECE;
		let until = (from + (1 << PIECE)).min(self.next);
		let mut out = Vec::new();
		let root = self.snapshot.meta.tries.outputs;
		let (first, last) = (u128::from(from), u128::from(until - 1));
		pagetrie::range::<OutputTree>(
			&self.snapshot.held,
			root,
			first,
			last,
			&mut |key, r, live| {
				let key = key as u64;
				if live || self.spent.binary_search(&key).is_ok() {
					out.push((key, *r));
				}
			},
		)?;
		Ok(Some(out))
	}

	/// The names whose places are from `first` to `last`, as they were,
	/// with their places, in their order.
	fn names_between(&self, first: u128, last: u128) -> Result<Vec<(u128, name::Record)>, Error> {
		let mut now = Vec::new();
		let root = self.snapshot.meta.tries.names;
		pagetrie::range::<NameTree>(&self.snapshot.held, root, first, last, &mut |key, r, _| {
			now.push((key, *r))
		})?;
		let then = self.named.range(first..=last);
		let mut all: BTreeMap<u128, name::Record> = now.into_iter().collect();
		for (place, was) in then {
			match was {
				Some(record) => all.insert(*place, *record),
				None => all.remove(place),
			};
		}
		Ok(all.into_iter().collect())
	}

	/// The parts of the names' tree that the names are given by, as proof
	/// sync cuts it ([`sync::cut`]), each with its hash. All the names
	/// are gone through to make them, once.
	pub fn name_parts(&self) -> Result<Arc<Parts>, Error> {
		if let Some(parts) = &*self.parts.lock().unwrap_or_else(|dead| dead.into_inner()) {
			return Ok(Arc::clone(parts));
		}
		let mut places = Vec::new();
		let root = self.snapshot.meta.tries.names;
		pagetrie::for_each::<NameTree>(&self.snapshot.held, root, &mut |key, _, _| {
			places.push(key)
		})?;
		let mut all: std::collections::BTreeSet<u128> = places.into_iter().collect();
		for (place, was) in &self.named {
			match was {
				Some(_) => all.insert(*place),
				None => all.remove(place),
			};
		}
		let places: Vec<u128> = all.into_iter().collect();
		let empty = Empty::of(Domain::Names);
		let mut parts = Vec::new();
		for part in sync::cut(&places) {
			let (first, last) = sync::span(part);
			// A part in which no name changed since is as it is now.
			let hash = match self.named.range(first..=last).next() {
				None => self
					.snapshot
					.part::<NameTree>(true, root, usize::from(part.0), part.1)
					.unwrap_or(*empty.at(u32::from(part.0))),
				Some(_) => {
					let names = self.names_between(first, last)?;
					let mut leaves: Vec<(u128, Digest)> =
						names.iter().map(|(p, r)| (*p, r.hash())).collect();
					sparse::root(empty, 0, u32::from(part.0), &mut leaves)
				}
			};
			parts.push((part, hash));
		}
		let parts = Arc::new(parts);
		*self.parts.lock().unwrap_or_else(|dead| dead.into_inner()) = Some(Arc::clone(&parts));
		Ok(parts)
	}

	/// The names of the part `index` of those the names are given by
	/// ([`Past::name_parts`]), as they were: none if there is no such
	/// part.
	pub fn names_piece(&self, index: u32) -> Result<Option<Vec<(u128, name::Record)>>, Error> {
		let parts = self.name_parts()?;
		let Some((part, _)) = parts.get(index as usize) else {
			return Ok(None);
		};
		let (first, last) = sync::span(*part);
		self.names_between(first, last).map(Some)
	}
}

#[cfg(test)]
pub(crate) mod test {
	use crate::body::Body;
	use crate::error::Code;
	use crate::hash::Digest;
	use crate::logic::Refused;
	use crate::name::{self, Name, Op};
	use crate::names::{self, Names};
	use crate::outputs::{self, Outputs, Record, Under};
	use crate::pagefile::HEADER_UNITS;
	use crate::pagestate::{Change, Opened, PIECE, Snapshot, State, open};
	use crate::pagetest::{Lost, MemBackend, Rng};
	use crate::pagetrie::{self, OutputTree};
	use crate::payment::{Input, Output, Transaction};
	use crate::signature::Secret;
	use crate::sync;
	use crate::tree::Tree;
	use std::sync::Arc;

	pub(crate) fn digest(rng: &mut Rng) -> Digest {
		let mut d = [0u8; 32];
		for eight in d.chunks_exact_mut(8) {
			eight.copy_from_slice(&rng.next_u64().to_le_bytes());
		}
		d
	}

	/// What a block did, as the chain finds it ([`Change`]).
	#[derive(Clone, Debug)]
	pub(crate) struct Block {
		pub height: u32,
		pub id: Digest,
		pub before: Digest,
		pub spent: Vec<u64>,
		pub made: Vec<(u64, Record)>,
		pub named: Vec<(u128, Option<name::Record>)>,
	}

	impl Block {
		pub(crate) fn change(&self) -> Change<'_> {
			Change {
				height: self.height,
				id: self.id,
				before: self.before,
				spent: &self.spent,
				made: &self.made,
				named: &self.named,
			}
		}
	}

	/// What undoes a block of the model, as the chain keeps it: the tip
	/// before it, the outputs it spent, the next position before it, and
	/// what the names had.
	type Undone = (
		Digest,
		Vec<(u64, Record)>,
		u64,
		Vec<(u128, Option<name::Record>)>,
	);

	/// The state as the chain has it in mind: the outputs and the names
	/// of [`crate::outputs`] and [`crate::names`], whose trees are those
	/// of [`crate::tree`], and what undoes each block.
	#[derive(Clone)]
	pub(crate) struct Model {
		pub outputs: Outputs,
		pub names: Names,
		pub height: u32,
		pub tip: Digest,
		undo: Vec<Undone>,
	}

	impl Model {
		pub(crate) fn new() -> Self {
			Self {
				outputs: Outputs::new(),
				names: Names::new(),
				height: 0,
				tip: [0; 32],
				undo: Vec::new(),
			}
		}

		pub(crate) fn roots(&self) -> (Digest, Digest) {
			(self.outputs.root(), self.names.root())
		}

		/// A block of no pattern after the tip, of about `spends` spends,
		/// `makes` new outputs and `naming` names put: applied to the
		/// model as the chain applies one ([`Outputs::apply_body`]), and
		/// what it did.
		pub(crate) fn block(
			&mut self,
			rng: &mut Rng,
			spends: usize,
			makes: usize,
			naming: usize,
		) -> Block {
			let mut live: Vec<u64> = self.outputs.records().iter().map(|r| r.0).collect();
			let spends = spends.min(live.len());
			for i in 0..spends {
				let j = i + (rng.next_u64() as usize) % (live.len() - i);
				live.swap(i, j);
			}
			self.block_of(rng, live[..spends].to_vec(), makes, naming)
		}

		/// A block after the tip that spends the outputs at `spent`, which
		/// are unspent, and is otherwise as [`Model::block`] makes one.
		pub(crate) fn block_of(
			&mut self,
			rng: &mut Rng,
			mut spent: Vec<u64>,
			makes: usize,
			naming: usize,
		) -> Block {
			spent.sort_unstable();
			let made: Vec<Output> = (0..makes)
				.map(|i| Output {
					key: digest(rng),
					amount: match rng.next_u64() % 4 {
						0 => 0,
						n => n * 1000 + i as u64,
					},
					memo: [i as u8; 20],
				})
				.collect();
			let held = self.names.range(0, u128::MAX);
			let mut named = Vec::new();
			let mut gone = Vec::new();
			for _ in 0..naming {
				let n = rng.next_u64();
				let name = match (n % 3, held.is_empty()) {
					(0, false) => held[(n as usize >> 8) % held.len()].1.name,
					_ => Name::new(&format!("n{:x}", n >> 20)).unwrap(),
				};
				named.push(name::Record {
					name,
					owner: digest(rng),
					value: digest(rng),
					memo: crate::name::unnumbered(digest(rng)),
				});
			}
			// Now and then a name taken away, as undoing a block does.
			if !held.is_empty() && rng.next_u64().is_multiple_of(4) {
				let place = held[rng.next_u64() as usize % held.len()].0;
				if named.iter().all(|r| r.name.place() != place) {
					gone.push(place);
				}
			}
			let mut places: Vec<u128> = named.iter().map(|r| r.name.place()).collect();
			places.extend(&gone);
			places.sort_unstable();
			places.dedup();
			let before = self.names.was(places.iter().copied());
			let taken: Vec<(u64, Record)> = spent
				.iter()
				.map(|p| (*p, self.outputs.record(*p).unwrap()))
				.collect();
			let next = self.outputs.next();
			let body = Body {
				spent: spent.clone(),
				made,
				named: named.iter().map(|r| (0, *r)).collect(),
			};
			let height = self.height + 1;
			self.outputs
				.apply_body(&mut self.names, height, &body)
				.unwrap();
			let none: Vec<(u128, Option<name::Record>)> = gone.iter().map(|p| (*p, None)).collect();
			self.names.undo(&none);
			let block = Block {
				height,
				id: digest(rng),
				before: self.tip,
				spent,
				made: (next..self.outputs.next())
					.map(|p| (p, self.outputs.record(p).unwrap()))
					.collect(),
				named: places.iter().map(|p| (*p, self.names.at(*p))).collect(),
			};
			self.undo.push((self.tip, taken, next, before));
			(self.height, self.tip) = (height, block.id);
			block
		}

		/// Undoes the tip, as the chain does.
		pub(crate) fn undo(&mut self) {
			let (tip, taken, next, before) = self.undo.pop().unwrap();
			self.outputs.undo(&taken, next);
			self.names.undo(&before);
			(self.height, self.tip) = (self.height - 1, tip);
		}
	}

	/// The state is the model's: its tip, its roots, its next position.
	pub(crate) fn same(state: &State<MemBackend>, model: &Model) {
		assert_eq!(state.tip(), (model.height, model.tip));
		assert_eq!(state.roots(), model.roots(), "at {}", model.height);
		assert_eq!(state.next(), model.outputs.next());
	}

	/// What a snapshot answers, as the outputs and the names of the chain
	/// read it, is what the model has.
	pub(crate) fn reads_as(snapshot: Arc<Snapshot<MemBackend>>, model: &Model, rng: &mut Rng) {
		let (outputs, names) = (&model.outputs, &model.names);
		assert_eq!(snapshot.roots(), model.roots());
		let next = outputs.next();
		let mut ats: Vec<u64> = (0..8).map(|_| rng.next_u64() % (next + 5)).collect();
		ats.extend([0, next, next.saturating_sub(1), 1 << 40]);
		for at in &ats {
			assert_eq!(Under::record(&*snapshot, *at), outputs.record(*at), "{at}");
			for level in [0, 1, 7, 10, 13, 40, 41] {
				let place = at >> level;
				assert_eq!(
					Under::node(&*snapshot, level, place),
					outputs.node(level, place),
					"{at} at {level}"
				);
			}
		}
		assert_eq!(Under::node(&*snapshot, 42, 0), None);
		assert_eq!(Under::node(&*snapshot, 3, 1 << 38), None);
		let (from, until) = (next / 3, next / 3 + next / 2 + 1);
		let mut got = Vec::new();
		Under::records(&*snapshot, from, until, &mut |p, r| got.push((p, r)));
		assert_eq!(got, outputs.range(from, until));
		let mut commits = Vec::new();
		Under::commitments(&*snapshot, &mut |p, made| {
			commits.push((p, made));
			true
		});
		let want: Vec<(u64, u32)> = outputs
			.records()
			.iter()
			.filter(|(_, r)| r.amount == 0)
			.map(|(p, r)| (*p, r.made))
			.collect();
		assert_eq!(commits, want);
		// It stops when it is told to.
		let mut two = 0;
		Under::commitments(&*snapshot, &mut |_, _| {
			two += 1;
			two < 2
		});
		assert_eq!(two, want.len().min(2));
		// Read as the chain reads it, over what is not in mind.
		let over = Outputs::over(next, snapshot.clone());
		assert_eq!(over.root(), outputs.root());
		assert_eq!(over.records(), outputs.records());
		for at in ats.iter().filter(|at| **at < 1 << outputs::HEIGHT) {
			assert_eq!(over.beside(*at), outputs.beside(*at));
			assert_eq!(snapshot.outputs_path(*at).unwrap().1, outputs.beside(*at));
			assert_eq!(Under::beside(&*snapshot, *at), Some(outputs.beside(*at)));
		}
		let over = Names::over(snapshot.clone());
		assert_eq!(over.root(), names.root());
		assert_eq!(over.range(0, u128::MAX), names.range(0, u128::MAX));
		for (place, record) in names.range(0, u128::MAX).iter().take(5) {
			assert_eq!(names::Under::record(&*snapshot, *place), Some(*record));
			assert_eq!(snapshot.names_path(*place).unwrap().1, names.beside(*place));
			let beside = names::Under::beside(&*snapshot, *place);
			assert_eq!(beside, Some(names.beside(*place)));
			for level in [0usize, 9, 64, 127, 128] {
				let at = place.checked_shr(level as u32).unwrap_or(0);
				assert_eq!(
					names::Under::node(&*snapshot, level, at),
					names.node(level, at)
				);
			}
		}
		assert_eq!(names::Under::record(&*snapshot, 12345), names.at(12345));
	}

	/// A state of `keep` blocks' window, with the model, after a first
	/// block of `first` outputs.
	pub(crate) fn begun(keep: usize, first: usize, rng: &mut Rng) -> (State<MemBackend>, Model) {
		let mut model = Model::new();
		let state = State::create(MemBackend::new(), keep, 0, [0; 32]).unwrap();
		same(&state, &model);
		let block = model.block(rng, 0, first, 6);
		state.apply(&block.change()).unwrap();
		same(&state, &model);
		(state, model)
	}

	/// Blocks applied and undone at random, up to the window: the state
	/// is the model's after each, and reads as it.
	#[test]
	fn pagestate_apply_and_undo_follow_the_model() {
		let mut rng = Rng::new(0x5a7e);
		let keep = 5;
		let (state, mut model) = begun(keep, 500, &mut rng);
		let mut applied = 1;
		for round in 0..20 {
			let back = state.oldest().is_some_and(|o| o <= model.height)
				&& rng.next_u64().is_multiple_of(3);
			if back {
				let (height, tip) = state.undo().unwrap();
				model.undo();
				assert_eq!((height, tip), (model.height, model.tip));
				applied -= 1;
			} else {
				let spends = rng.next_u64() as usize % 60;
				let makes = rng.next_u64() as usize % 50;
				let naming = rng.next_u64() as usize % 4;
				let block = model.block(&mut rng, spends, makes, naming);
				let root = state.apply(&block.change()).unwrap();
				assert_eq!(
					root,
					crate::chain::state_of(&model.roots().0, &model.roots().1)
				);
				applied += 1;
			}
			same(&state, &model);
			let window = state.oldest().map_or(0, |o| model.height + 1 - o);
			assert_eq!(
				window,
				applied.min(keep as u32).min(window.max(1)).min(window)
			);
			assert!(window <= keep as u32);
			if round == 10 {
				reads_as(Arc::new(state.snapshot()), &model, &mut rng);
			}
		}
		// Undone as far as the window goes, and no further.
		while state.oldest().is_some_and(|o| o <= model.height) {
			state.undo().unwrap();
			model.undo();
			same(&state, &model);
		}
		assert_eq!(state.undo().err().map(|e| e.code()), Some(Code::Fault));
		reads_as(Arc::new(state.snapshot()), &model, &mut rng);
	}

	/// What does not follow from the state is refused, and the state is
	/// as it was.
	#[test]
	fn pagestate_refuses_what_does_not_follow() {
		let mut rng = Rng::new(0x5a7f);
		let (state, model) = begun(3, 100, &mut rng);
		let mut ahead = model.clone();
		let good = ahead.block(&mut rng, 5, 5, 1);
		let seq = state.file().root().seq;
		let refused = |block: &Block| state.apply(&block.change()).err().map(|e| e.code());
		let mut bad = good.clone();
		bad.height += 1;
		assert_eq!(refused(&bad), Some(Code::Fault), "not the next height");
		let mut bad = good.clone();
		bad.before = [7; 32];
		assert_eq!(refused(&bad), Some(Code::Fault), "not after the tip");
		let mut bad = good.clone();
		bad.made[0].0 += 1;
		assert_eq!(refused(&bad), Some(Code::Fault), "not at the next position");
		let mut bad = good.clone();
		bad.spent.push(model.outputs.next() + 3);
		assert_eq!(refused(&bad), Some(Code::Fault), "spends what is not yet");
		let mut bad = good.clone();
		bad.spent.reverse();
		assert_eq!(refused(&bad), Some(Code::Fault), "spends out of order");
		// Spends what is spent already: found in the pass, and the
		// transaction dropped.
		let first = model.clone().block(&mut rng, 1, 0, 0);
		state.apply(&first.change()).unwrap();
		let mut twice = model.clone();
		let mut again = twice.block(&mut rng, 0, 0, 0);
		again.spent = first.spent.clone();
		let used = state.file().space().0;
		assert_eq!(refused(&again), Some(Code::Fault), "spent twice");
		assert_eq!(state.file().space().0, used, "what it wrote is given back");
		assert_eq!(state.file().root().seq, seq + 1);
		state.undo().unwrap();
		same(&state, &model);
	}

	/// A snapshot taken before blocks are applied and undone reads the
	/// state that it was taken of, whole.
	#[test]
	fn pagestate_snapshot_holds_its_state() {
		let mut rng = Rng::new(0x5a80);
		let (state, mut model) = begun(4, 500, &mut rng);
		let then = model.clone();
		let snapshot = Arc::new(state.snapshot());
		assert_eq!(snapshot.tip(), (then.height, then.tip));
		for _ in 0..3 {
			let block = model.block(&mut rng, 40, 30, 2);
			state.apply(&block.change()).unwrap();
		}
		state.undo().unwrap();
		model.undo();
		same(&state, &model);
		assert_ne!(state.roots(), then.roots());
		reads_as(snapshot.clone(), &then, &mut rng);
		assert_eq!(snapshot.counts().0, then.outputs.records().len() as u64);
		reads_as(Arc::new(state.snapshot()), &model, &mut rng);
		// Once let go, its pages are used again.
		let used = state.file().space().0;
		drop(snapshot);
		assert!(state.file().space().0 < used);
	}

	/// The state as of each block of the window is what the model was
	/// then, piece by piece, as proof sync has it.
	#[test]
	fn pagestate_past_is_the_state_then() {
		let mut rng = Rng::new(0x5a81);
		let (state, mut model) = begun(4, 1100, &mut rng);
		let mut then = vec![model.clone()];
		for round in 0..6 {
			let block = model.block(&mut rng, 20 + round * 10, 100, 3);
			state.apply(&block.change()).unwrap();
			then.push(model.clone());
		}
		let (tip, oldest) = (model.height, state.oldest().unwrap());
		assert_eq!(oldest, tip - 3);
		assert!(state.past(oldest - 2).unwrap().is_none());
		assert!(state.past(tip + 1).unwrap().is_none());
		for height in oldest - 1..=tip {
			let was = &then[(height - 1) as usize];
			assert_eq!(was.height, height);
			let past = state.past(height).unwrap().unwrap();
			past_is(&past, was);
		}
	}

	/// The state as of a block, as proof sync sends it, is the model's.
	pub(crate) fn past_is(past: &super::Past<MemBackend>, was: &Model) {
		let (outputs, names) = (&was.outputs, &was.names);
		assert_eq!(past.tip(), (was.height, was.tip));
		assert_eq!(past.next(), outputs.next());
		assert_eq!(past.roots(), was.roots());
		let pieces = outputs.next().div_ceil(1 << PIECE);
		let empty = Tree::new(PIECE as usize, crate::hash::Domain::Outputs).root();
		let want: Vec<Digest> = (0..pieces)
			.map(|p| outputs.node(PIECE as usize, p).unwrap_or(empty))
			.collect();
		assert_eq!(past.piece_roots(), &want[..]);
		assert_eq!(sync::top_root(&want), outputs.root());
		for piece in 0..pieces as u32 {
			let first = u64::from(piece) << PIECE;
			let records = past.piece(piece).unwrap().unwrap();
			assert_eq!(
				records,
				outputs.range(first, first + (1 << PIECE)),
				"piece {piece}"
			);
			// As proof sync makes a piece's root, of one of them.
			if piece == 1 {
				assert_eq!(sync::piece_root(&records), want[piece as usize]);
			}
		}
		assert_eq!(past.piece(pieces as u32).unwrap(), None);
		let mut places = Vec::new();
		names.each(0, u128::MAX, &mut |place, _| places.push(place));
		let cut = sync::cut(&places);
		let parts = past.name_parts().unwrap();
		let hashed: Vec<_> = cut
			.iter()
			.map(|part| (*part, names.node(usize::from(part.0), part.1).unwrap()))
			.collect();
		assert_eq!(*parts, hashed);
		assert_eq!(sync::named_root(&parts), names.root());
		for (at, (part, hash)) in parts.iter().enumerate() {
			let (first, last) = sync::span(*part);
			let named = past.names_piece(at as u32).unwrap().unwrap();
			assert_eq!(named, names.range(first, last));
			assert_eq!(sync::part_root(*part, &named), *hash);
		}
		assert_eq!(past.names_piece(parts.len() as u32).unwrap(), None);
	}

	/// What the trie of the outputs of `state` is: how many units its
	/// pages take, and how many records it holds, live, and expired.
	fn trie_of(state: &State<MemBackend>) -> (u64, u64, u64, u64) {
		use crate::pagetrie::{Child, below, load_node};
		fn under(
			pages: &impl crate::pagefile::ReadPages,
			child: Child,
			height: u32,
			counts: &mut (u64, u64, u64, u64),
		) {
			if let Some(page) = child.page() {
				counts.0 += page.units as u64;
			}
			match child {
				Child::Node { page, .. } => {
					for c in load_node(pages, page, height).unwrap() {
						under(pages, c, below(height), counts);
					}
				}
				Child::Leaf {
					records,
					live,
					expired,
					..
				} => {
					counts.1 += records as u64;
					counts.2 += live.count_ones() as u64;
					counts.3 += expired.count_ones() as u64;
				}
				Child::Empty => {}
			}
		}
		let snapshot = state.snapshot();
		let mut counts = (0, 0, 0, 0);
		let root = snapshot.meta.tries.outputs;
		under(&snapshot.held, root, outputs::HEIGHT as u32, &mut counts);
		counts
	}

	/// Outputs spent and made for a long time, as many as each other: at
	/// random, or (`survivors`) each block's all but two of them some
	/// blocks after. The outputs then take little more room than a state
	/// of as many made at once, and the file little more than they do:
	/// what is dead and kept is what the window may want back, and an
	/// eighth more at the most of what has expired; and the gaps between
	/// pages are few, as they are filled again by pages that fit them.
	/// (In a file as small as this, the pages that the last block freed,
	/// which are not yet to be used again, are much of the gaps: in a
	/// larger one they are less.)
	#[test]
	fn pagestate_churn_stays_small() {
		let keep = 100;
		for survivors in [false, true] {
			let mut rng = Rng::new(0xc4u64 + survivors as u64);
			let (state, mut model) = begun(keep, 4000, &mut rng);
			let mut spent: Vec<usize> = Vec::new();
			for height in 2..2000u64 {
				let block = match survivors {
					false => model.block(&mut rng, 6, 6, 0),
					true => {
						// Those of the block made fifty before, but two.
						let made = |b: u64| (b - 1) * 30 + 4000 - 30;
						let gone: Vec<u64> = match height > 52 {
							true => (made(height - 50) + 2..made(height - 49)).collect(),
							false => Vec::new(),
						};
						let gone = gone
							.into_iter()
							.filter(|p| model.outputs.record(*p).is_some());
						model.block_of(&mut rng, gone.collect(), 30, 0)
					}
				};
				spent.push(block.spent.len());
				state.apply(&block.change()).unwrap();
			}
			let (units, records, live, expired) = trie_of(&state);
			assert_eq!(live, model.outputs.records().len() as u64);
			// What is dead and has not expired is what the window spent.
			let window: usize = spent.iter().rev().take(keep).sum();
			assert_eq!(records - live - expired, window as u64);
			let mut fresh_rng = Rng::new(0x7e5);
			let (fresh, _) = begun(keep, live as usize, &mut fresh_rng);
			let (fresh_units, ..) = trie_of(&fresh);
			let (used, end) = state.file().space();
			println!(
				"churn {survivors}: {live} live, {} dead in the window, {expired} expired; \
				 the trie {units} units, as many made at once {fresh_units}; \
				 the file {end} units, {used} of them used",
				window
			);
			// What has expired and is kept is an eighth more at the most,
			// and the gaps a fifth of the file.
			assert!(expired * 7 <= live + window as u64, "{expired} expired");
			assert!((end - used) * 5 <= end, "{} of {end} in gaps", end - used);
			// The live and those the window wants, in no more room than a
			// state of as many made anew, and a third.
			let wanted = |units: u64| units * (live + window as u64) / live;
			assert!(units * 3 <= wanted(fresh_units) * 4, "{units} units");
		}
	}

	/// Dead records are let go once the block that spent them has left
	/// the window, and not before; and nothing that the trees hash is
	/// changed by it.
	#[test]
	fn pagestate_sweep_lets_go_of_the_dead() {
		let mut rng = Rng::new(0x5a82);
		let keep = 2;
		let (state, mut model) = begun(keep, 400, &mut rng);
		let block = model.block(&mut rng, 380, 0, 0);
		state.apply(&block.change()).unwrap();
		let dead = |state: &State<MemBackend>| {
			let snapshot = state.snapshot();
			let mut dead = 0;
			pagetrie::for_each::<OutputTree>(
				&snapshot.held,
				snapshot.meta.tries.outputs,
				&mut |_, _, live| dead += !live as usize,
			)
			.unwrap();
			dead
		};
		assert_eq!(dead(&state), 380);
		// While the block can be undone, or the state before it handed
		// over, its dead are kept.
		let block = model.block(&mut rng, 0, 3, 0);
		state.apply(&block.change()).unwrap();
		same(&state, &model);
		assert_eq!(dead(&state), 380);
		assert!(state.past(1).unwrap().is_some());
		// Then not.
		let used = state.file().space().0;
		let block = model.block(&mut rng, 0, 3, 0);
		state.apply(&block.change()).unwrap();
		same(&state, &model);
		assert!(dead(&state) < 380 / 4, "{} dead left", dead(&state));
		assert!(state.file().space().0 < used);
		reads_as(Arc::new(state.snapshot()), &model, &mut rng);
		// And with nothing to undo, nothing dead is kept at all.
		let (state, mut model) = begun(0, 300, &mut rng);
		let block = model.block(&mut rng, 300, 2, 0);
		state.apply(&block.change()).unwrap();
		same(&state, &model);
		assert_eq!(dead(&state), 0);
		assert_eq!(state.undo().err().map(|e| e.code()), Some(Code::Fault));
	}

	/// Opened again, the state is as it was, its map made on a thread of
	/// its own is the one it had, and it goes on.
	#[test]
	fn pagestate_opened_again() {
		let mut rng = Rng::new(0x5a83);
		let (state, mut model) = begun(3, 400, &mut rng);
		for _ in 0..5 {
			let block = model.block(&mut rng, 50, 40, 2);
			state.apply(&block.change()).unwrap();
		}
		let image = state.file().backend().image(Lost::All);
		drop(state);
		let opened = |image: Vec<u8>| {
			let Opened::State(state) = open(MemBackend::from_image(image), 3).unwrap() else {
				panic!("a state");
			};
			state
		};
		let state = opened(image);
		same(&state, &model);
		// A block before the map is whole: its pages go past the end;
		// and once it is, the map is the one that an opening makes.
		let block = model.block(&mut rng, 10, 10, 1);
		state.apply(&block.change()).unwrap();
		state.wait_ready().unwrap();
		state.undo().unwrap();
		model.undo();
		same(&state, &model);
		let fresh = opened(state.file().backend().image(Lost::All));
		fresh.wait_ready().unwrap();
		assert_eq!(state.file().space().0, fresh.file().space().0);
		drop(fresh);
		// (The block applied and undone took the oldest of the window's
		// place.)
		for _ in 0..2 {
			state.undo().unwrap();
			model.undo();
			same(&state, &model);
		}
		assert!(state.undo().is_err());
		// An empty file is one to make a state in; a state, one not to.
		let Opened::Empty(file) = open(MemBackend::new(), 3).unwrap() else {
			panic!("nothing");
		};
		let made = State::make(*file, 3, 7, [7; 32]).unwrap();
		assert_eq!(made.tip(), (7, [7; 32]));
		assert_eq!(made.file().space().0, HEADER_UNITS);
	}

	/// Power lost at any write of a block applied, or undone: what is
	/// opened after is the state before, or after, and goes on.
	#[test]
	fn pagestate_crash_anywhere() {
		let mut rng = Rng::new(0x5a84);
		let (state, mut model) = begun(3, 150, &mut rng);
		for _ in 0..2 {
			let block = model.block(&mut rng, 10, 10, 2);
			state.apply(&block.change()).unwrap();
		}
		let base = state.file().backend().image(Lost::All);
		drop(state);
		let before = model.clone();
		let block = model.block(&mut rng, 12, 12, 2);
		let after = model.clone();
		let next = model.block(&mut rng, 5, 5, 1);
		let opened = |image: Vec<u8>| {
			let Opened::State(state) = open(MemBackend::from_image(image), 3).unwrap() else {
				panic!("a state");
			};
			state.wait_ready().unwrap();
			state
		};
		// Undone: from the state after the block.
		let state = opened(base.clone());
		state.apply(&block.change()).unwrap();
		let applied = state.file().backend().image(Lost::All);
		drop(state);
		let apply = |s: &State<MemBackend>| s.apply(&block.change()).is_ok();
		let undo = |s: &State<MemBackend>| s.undo().is_ok();
		let apply: &dyn Fn(&State<MemBackend>) -> bool = &apply;
		let undo: &dyn Fn(&State<MemBackend>) -> bool = &undo;
		for (image, op, (from, to)) in [
			(&base, apply, (&before, &after)),
			(&applied, undo, (&after, &before)),
		] {
			let state = opened(image.clone());
			let ops = state.file().backend().ops();
			assert!(op(&state));
			let ops = state.file().backend().ops() - ops;
			drop(state);
			let mut seen = [0; 2];
			for crash in 1..=ops {
				let state = opened(image.clone());
				state.file().backend().crash_at(crash);
				assert!(!op(&state), "crash at {crash} of {ops}");
				for lost in [Lost::All, Lost::None, Lost::Some(crash)] {
					let again = opened(state.file().backend().image(lost));
					let was = match again.tip() == (to.height, to.tip) {
						true => to,
						false => from,
					};
					seen[(was.height == to.height) as usize] += 1;
					same(&again, was);
					// It goes on: to the state after the block, and on.
					if was.height == before.height {
						again.apply(&block.change()).unwrap();
					}
					same(&again, &after);
					again.apply(&next.change()).unwrap();
					same(&again, &model);
				}
			}
			assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
		}
	}

	/// Outputs and names over a snapshot, each read from it as it is
	/// wanted: as they were before what a block wants was read ahead,
	/// which this leaves undone ([`Under::read_ahead`]).
	struct OneByOne(Arc<Snapshot<MemBackend>>);

	impl Under for OneByOne {
		fn record(&self, position: u64) -> Option<Record> {
			Under::record(&*self.0, position)
		}

		fn node(&self, level: usize, place: u64) -> Option<Digest> {
			Under::node(&*self.0, level, place)
		}

		fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
			Under::records(&*self.0, from, until, visit)
		}

		fn beside(&self, position: u64) -> Option<Vec<Digest>> {
			Under::beside(&*self.0, position)
		}

		fn spent(&self, position: u64) -> Option<Record> {
			Under::spent(&*self.0, position)
		}

		fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
			Under::commitments(&*self.0, visit)
		}
	}

	impl names::Under for OneByOne {
		fn record(&self, place: u128) -> Option<name::Record> {
			names::Under::record(&*self.0, place)
		}

		fn node(&self, level: usize, place: u128) -> Option<Digest> {
			names::Under::node(&*self.0, level, place)
		}

		fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, name::Record)) {
			names::Under::records(&*self.0, from, last, visit)
		}

		fn beside(&self, place: u128) -> Option<Vec<Digest>> {
			names::Under::beside(&*self.0, place)
		}
	}

	/// The outputs and the names three ways: all in mind, as the model
	/// has them; over `snapshot`, which reads ahead what a block wants;
	/// and over it, read one by one.
	fn three_ways(model: &Model, snapshot: &Arc<Snapshot<MemBackend>>) -> [(Outputs, Names); 3] {
		let next = model.outputs.next();
		let one = Arc::new(OneByOne(snapshot.clone()));
		[
			(model.outputs.clone(), model.names.clone()),
			(
				Outputs::over(next, snapshot.clone()),
				Names::over(snapshot.clone()),
			),
			(Outputs::over(next, one.clone()), Names::over(one)),
		]
	}

	/// The two are the same outputs and names: their roots, their
	/// records, and the ways up from `positions` and from `places`.
	fn alike(one: &(Outputs, Names), other: &(Outputs, Names), positions: &[u64], places: &[u128]) {
		let roots = |(outputs, names): &(Outputs, Names)| (outputs.root(), names.root());
		assert_eq!(roots(one), roots(other));
		assert_eq!(one.0.next(), other.0.next());
		assert_eq!(one.0.records(), other.0.records());
		assert_eq!(one.1.range(0, u128::MAX), other.1.range(0, u128::MAX));
		for position in positions.iter().filter(|p| **p < 1 << outputs::HEIGHT) {
			assert_eq!(
				one.0.beside(*position),
				other.0.beside(*position),
				"{position}"
			);
		}
		for place in places {
			assert_eq!(one.1.at(*place), other.1.at(*place));
			assert_eq!(one.1.beside(*place), other.1.beside(*place));
		}
	}

	/// Applies `body` to the model and to the state as the chain does,
	/// as the block after the tip.
	fn applied(state: &State<MemBackend>, model: &mut Model, body: &Body, rng: &mut Rng) {
		let next = model.outputs.next();
		let mut places: Vec<u128> = body.named.iter().map(|(_, r)| r.name.place()).collect();
		places.sort_unstable();
		places.dedup();
		let height = model.height + 1;
		model
			.outputs
			.apply_body(&mut model.names, height, body)
			.unwrap();
		let mut spent = body.spent.clone();
		spent.sort_unstable();
		let block = Block {
			height,
			id: digest(rng),
			before: model.tip,
			spent,
			made: (next..model.outputs.next())
				.map(|p| (p, model.outputs.record(p).unwrap()))
				.collect(),
			named: places.iter().map(|p| (*p, model.names.at(*p))).collect(),
		};
		state.apply(&block.change()).unwrap();
		(model.height, model.tip) = (height, block.id);
		same(state, model);
	}

	/// A block applied to outputs and names over a state, with what it
	/// wants of the state read ahead, comes to just what it comes to with
	/// each read one by one, and with all of them in mind: the same roots,
	/// records and ways up, and the same refusals. So with a block of a
	/// body that is read in more than one run, and with one of
	/// transactions that spend and name; with blocks that are refused,
	/// and with blocks taken back, as a chain does that goes over to
	/// another.
	#[test]
	fn pagestate_read_ahead_is_as_read_one_by_one() {
		let mut rng = Rng::new(0x5a90);
		let (state, mut model) = begun(4, 600, &mut rng);
		// Outputs of a key that the tests can spend, and a name that it
		// owns.
		let key = Secret::new(&[8; 32], 2);
		let public = key.public();
		let owner = public.hash();
		let paid = |amount: u64| Output {
			key: owner,
			amount,
			memo: [3; 20],
		};
		let owned = name::Record {
			name: Name::new("ahead").unwrap(),
			owner,
			value: [1; 32],
			memo: crate::name::unnumbered([2; 32]),
		};
		let first = model.outputs.next();
		let body = Body {
			spent: Vec::new(),
			made: (0..100).map(|_| paid(1_000)).collect(),
			named: vec![(0, owned)],
		};
		applied(&state, &mut model, &body, &mut rng);
		let block = model.block(&mut rng, 30, 20, 3);
		state.apply(&block.change()).unwrap();
		let snapshot = Arc::new(state.snapshot());
		let ways = three_ways(&model, &snapshot);
		let next = model.outputs.next();
		let held: Vec<(u128, name::Record)> = model.names.range(0, u128::MAX);

		// A body that spends 500 of the outputs, in no order, and makes
		// 100: in several runs of what is read ahead. Names put anew, and over
		// others, and at one place twice.
		let mut live: Vec<u64> = model.outputs.records().iter().map(|r| r.0).collect();
		for at in 0..live.len() {
			let other = at + rng.next_u64() as usize % (live.len() - at);
			live.swap(at, other);
		}
		let spent = live[..500].to_vec();
		let record = |rng: &mut Rng, name: Name| name::Record {
			name,
			owner: digest(rng),
			value: digest(rng),
			memo: crate::name::unnumbered(digest(rng)),
		};
		let mut named: Vec<name::Record> = (0..30)
			.map(|at| record(&mut rng, Name::new(&format!("new{at}")).unwrap()))
			.collect();
		named.extend(held.iter().take(4).map(|(_, r)| record(&mut rng, r.name)));
		named.push(record(&mut rng, named[2].name));
		let body = Body {
			spent: spent.clone(),
			made: (0..100).map(|at| paid(at + 1)).collect(),
			named: named.iter().map(|r| (0, *r)).collect(),
		};
		let mut positions: Vec<u64> = spent.iter().step_by(37).copied().collect();
		positions.extend([0, 1, next - 1, next, next + 50, next + 99, next + 100]);
		let mut places: Vec<u128> = named.iter().map(|r| r.name.place()).collect();
		places.extend([7, u128::MAX]);
		let mut after = ways.clone();
		let (mut done, mut reads) = (Vec::new(), Vec::new());
		for (outputs, names) in after.iter_mut() {
			let was = state.file().backend().reads();
			done.push(outputs.apply_body(names, model.height + 1, &body).unwrap());
			reads.push(state.file().backend().reads() - was);
		}
		assert!(done.iter().all(|one| *one == done[0]));
		assert_eq!(done[0].0.len(), 500);
		assert_eq!(done[0].1.len(), 34);
		// What is read ahead is read once: far fewer pages.
		assert!(reads[0] == 0 && reads[1] * 4 < reads[2], "{reads:?}");
		alike(&after[0], &after[1], &positions, &places);
		alike(&after[0], &after[2], &positions, &places);
		assert_ne!(after[0].0.root(), ways[0].0.root());

		// Refused alike, and all left as it was: an output spent twice,
		// the second time in another run; and one that the block makes.
		let mut twice = body.clone();
		twice.spent.insert(450, spent[3]);
		let mut own = body.clone();
		own.spent.push(next);
		for refused in [twice, own] {
			for (outputs, names) in ways.clone().iter_mut() {
				let was = (outputs.root(), names.root());
				let applied = outputs.apply_body(names, model.height + 1, &refused);
				assert_eq!(applied.err(), Some(Refused::NotThere));
				assert_eq!((outputs.root(), names.root()), was);
			}
		}

		// Taken back, by what it did: each is as it was.
		for (way, (taken, was)) in after.iter_mut().zip(&done) {
			way.0.undo(taken, next);
			way.1.undo(was);
		}
		alike(&after[0], &ways[0], &positions, &places);
		alike(&after[1], &ways[0], &positions, &places);
		alike(&after[2], &ways[0], &positions, &places);

		// And so over the state after it, which keeps what it spent: as a
		// chain takes it back that goes over to another, and then goes on
		// with another block.
		let before = model.clone();
		applied(&state, &mut model, &body, &mut rng);
		let snapshot = Arc::new(state.snapshot());
		let mut back = three_ways(&model, &snapshot);
		let kept: Vec<Option<Record>> = spent.iter().map(|p| back[1].0.taken(*p)).collect();
		assert_eq!(back[1].0.taken_all(&spent), kept);
		assert_eq!(back[2].0.taken_all(&spent), kept);
		let taken: Vec<(u64, Record)> = (spent.iter().copied())
			.zip(kept.iter().map(|r| r.unwrap()))
			.collect();
		assert_eq!(taken, done[0].0);
		for way in back.iter_mut() {
			way.0.undo(&taken, next);
			way.1.undo(&done[0].1);
		}
		let ways = three_ways(&before, &Arc::new(state.snapshot()));
		alike(&back[0], &ways[0], &positions, &places);
		alike(&back[1], &ways[0], &positions, &places);
		alike(&back[2], &ways[0], &positions, &places);

		// A block of transactions: one spends the outputs of the key
		// that are left, but one, and another hands the name that the key
		// owns to another.
		let mine: Vec<u64> = (first..first + 100)
			.filter(|p| before.outputs.record(*p).is_some())
			.collect();
		let (last, mine) = mine.split_last().unwrap();
		let all = 1_000 * mine.len() as u64;
		// (Their signatures are taken for checked, and are not looked
		// at: one is made, for all.)
		let signature = key.sign(0, &[4; 32]);
		let input = |position: u64, amount: u64| Input {
			key: public,
			amount,
			position,
			signature: signature.clone(),
		};
		let spends = Transaction {
			inputs: mine.iter().map(|p| input(*p, 1_000)).collect(),
			outputs: vec![paid(all - 9_000), paid(9_000)],
			..Transaction::default()
		};
		let handed = name::Record {
			owner: [9; 32],
			..owned
		}
		.with_serial(1);
		let hands = Transaction {
			inputs: vec![input(*last, 1_000)],
			outputs: vec![paid(1_000)],
			operations: vec![Op::Update {
				record: handed,
				was: owned.hash(),
				key: public,
				signature: signature.clone(),
			}],
			..Transaction::default()
		};
		let block = [spends.clone(), hands];
		let mut after = back.clone();
		let height = model.height + 1;
		let done: Vec<_> = (after.iter_mut())
			.map(|(outputs, names)| outputs.apply_signed(names, height, 0, [0; 32], &block))
			.collect();
		assert!(done[0].is_ok(), "{:?}", done[0]);
		assert!(done.iter().all(|one| *one == done[0]));
		let mut positions: Vec<u64> = (first..first + 100).collect();
		positions.extend([next, next + 2, next + 3]);
		let places = [owned.name.place(), 7];
		alike(&after[0], &after[1], &positions, &places);
		alike(&after[0], &after[2], &positions, &places);
		assert_eq!(after[1].1.at(owned.name.place()), Some(handed));
		// One that spends what a transaction before it in the block made
		// is refused alike.
		let again = Transaction {
			inputs: vec![input(next, all - 9_000)],
			outputs: vec![paid(all - 9_000)],
			..Transaction::default()
		};
		for (outputs, names) in back.iter_mut() {
			let block = [spends.clone(), again.clone()];
			let applied = outputs.apply_signed(names, height, 0, [0; 32], &block);
			assert_eq!(applied.err(), Some(Refused::TooNew));
		}
	}
}
