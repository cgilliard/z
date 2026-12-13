//! What a node keeps of its state, from block to block, beside its store
//! ([`crate::store`]): the state after the last block of the chain that
//! it keeps to ([`crate::pagestate`]), in a file of its own; and what has
//! come of a state that the node is to begin from, in another
//! ([`crate::pagereceive`]).
//!
//! The thread that writes the store does here what is asked of the state
//! ([`Keep`]), after the store's commit of the same: so that the store has
//! every header that the state is after before the state is after it, and
//! a node that stopped between the two has the blocks to apply again.
//!
//! # The files
//!
//! In the node's directory, beside the store: `state`, and `coming` while
//! a state comes. When all of a state has come, it is made a state in its
//! own file; and when the chain begins from it, that file is made the
//! state's, in the stead of the one that was, by one renaming. A state
//! that had come whole and was not begun from when the node stopped is let
//! go when it starts; one that was still coming is gone on with, if what
//! is asked for next is of a block whose pieces are the same.

use crate::backend::{Backend, FileBackend, sync_dir};
use crate::chain::Change;
use crate::error::{Code, Error};
use crate::hash::Digest;
use crate::name;
use crate::outputs::Record;
use crate::pagereceive::{Receiving, Target};
use crate::pagestate::{self, Opened, PIECE, Snapshot, State};
#[cfg(test)]
use crate::pagetest::MemBackend;
use crate::sync::{self, Keep, Part};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The file the state is in, in the node's directory.
pub const STATE_FILE: &str = "state";
/// The file a state that is coming is in, while it comes.
pub const COMING_FILE: &str = "coming";
/// How many pieces of a state that is made at once are put at a time.
const AT_ONCE: usize = 256;

/// Where the files of the state are: what the file of a state that is
/// to come is made of, and how it is made the state's.
pub trait Files<B>: Send {
	/// An empty file for a state that is to come, in the stead of any
	/// that there was.
	fn fresh(&self) -> Result<B, Error>;
	/// Has the file of the state that came be the state's file, in the
	/// stead of the one that was: for good, when this returns.
	fn adopt(&self) -> Result<(), Error>;
	/// Lets go of the file of a state that was to come.
	fn clear(&self) -> Result<(), Error>;
}

/// The files of a node's directory.
pub struct Dir(PathBuf);

impl Dir {
	pub fn new(dir: &Path) -> Self {
		Self(dir.to_path_buf())
	}

	fn state(&self) -> PathBuf {
		self.0.join(STATE_FILE)
	}

	fn coming(&self) -> PathBuf {
		self.0.join(COMING_FILE)
	}
}

/// Takes away the file `path`, if it is there.
fn remove(path: &Path) -> Result<(), Error> {
	match fs::remove_file(path) {
		Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
		_ => Ok(()),
	}
}

impl Files<FileBackend> for Dir {
	fn fresh(&self) -> Result<FileBackend, Error> {
		remove(&self.coming())?;
		let file = FileBackend::open(&self.coming())?;
		sync_dir(&self.0)?;
		Ok(file)
	}

	fn adopt(&self) -> Result<(), Error> {
		fs::rename(self.coming(), self.state())?;
		Ok(sync_dir(&self.0)?)
	}

	fn clear(&self) -> Result<(), Error> {
		remove(&self.coming())?;
		Ok(sync_dir(&self.0)?)
	}
}

/// Files in mind, for the tests: what is made fresh is new, and what is
/// adopted is the state's as it is.
#[cfg(test)]
pub(crate) struct InMind;

#[cfg(test)]
impl Files<MemBackend> for InMind {
	fn fresh(&self) -> Result<MemBackend, Error> {
		Ok(MemBackend::new())
	}

	fn adopt(&self) -> Result<(), Error> {
		Ok(())
	}

	fn clear(&self) -> Result<(), Error> {
		Ok(())
	}
}

/// What has come of a state that the node is to begin from.
enum Coming<B: Backend + 'static> {
	/// Some of it, or none yet.
	Part(Receiving<B>),
	/// All of it: a state, as of the block that it was asked for as of,
	/// with nothing to undo; and that state, held.
	Whole(State<B>, Arc<Snapshot<B>>),
}

/// The state that a node keeps, and what has come of one that it is to
/// begin from.
pub struct Kept<B: Backend + 'static> {
	state: State<B>,
	coming: Option<Coming<B>>,
	files: Box<dyn Files<B>>,
	/// How many of the asks of a state that comes ([`Keep::Want`],
	/// [`Keep::Piece`], [`Keep::Names`] and [`Keep::Unstage`]) have been
	/// done, since this was made.
	done: u64,
}

/// What is kept in the directory `dir`, beside the store, which is to be
/// open already: so that the directory is this process's alone. A state
/// that is not there is made, with nothing in it, as of the first header
/// of the chain, whose id is `first`. The window of the state keeps
/// `keep` blocks.
pub fn open(dir: &Path, first: Digest, keep: usize) -> Result<Kept<FileBackend>, Error> {
	let files = Dir::new(dir);
	let state = match pagestate::open(FileBackend::open(&files.state())?, keep)? {
		Opened::State(state) => state,
		Opened::Empty(file) => {
			let state = State::make(*file, keep, 0, first)?;
			// The file was not there, or was just made: its name is kept
			// in the directory, which is synced for it, as the store's
			// is. Else a state that the store has gone on from may be
			// gone after a crash.
			sync_dir(dir)?;
			state
		}
		// The state's file holds a state, and never one that comes.
		Opened::Receiving(_) => return Err(Code::StoreCorrupt.into()),
	};
	let coming = match files.coming().exists() {
		false => None,
		true => match pagestate::open(FileBackend::open(&files.coming())?, keep)? {
			Opened::Receiving(receiving) => Some(Coming::Part(receiving)),
			Opened::State(_) | Opened::Empty(_) => None,
		},
	};
	// A state that came whole was not begun from: and an empty file is
	// of nothing.
	if coming.is_none() {
		files.clear()?;
	}
	Ok(Kept {
		state,
		coming,
		files: Box::new(files),
		done: 0,
	})
}

impl<B: Backend + 'static> Kept<B> {
	/// What keeps `state`, with nothing coming, whose files are `files`.
	pub fn new(state: State<B>, files: Box<dyn Files<B>>) -> Self {
		Self {
			state,
			coming: None,
			files,
			done: 0,
		}
	}

	/// The state.
	pub fn state(&self) -> &State<B> {
		&self.state
	}

	/// The state as it is now, held.
	pub fn snapshot(&self) -> Arc<Snapshot<B>> {
		Arc::new(self.state.snapshot())
	}

	/// A state that has come whole, held, if one has, as it is begun
	/// from ([`sync::Coming`]); and how many of the asks of a state that
	/// comes have been done.
	pub fn coming(&self) -> (Option<sync::Coming>, u64) {
		let whole = match &self.coming {
			Some(Coming::Whole(_, snapshot)) => {
				let id = snapshot.tip().1;
				let coming: sync::Coming = (id, snapshot.clone(), snapshot.clone());
				Some(coming)
			}
			_ => None,
		};
		(whole, self.done)
	}

	/// Does what `keeps` ask of the state, in their order: what else they
	/// ask is the store's. The pieces that come one after another are
	/// put together, in one step. Once all of a state that comes has
	/// come, it is made a state.
	pub fn keep(&mut self, keeps: Vec<Keep>) -> Result<(), Error> {
		let mut pieces = BTreeMap::new();
		let mut named = BTreeMap::new();
		for keep in keeps {
			match keep {
				Keep::Piece(piece, records) => {
					pieces.insert(piece, records);
					self.done += 1;
				}
				Keep::Names(part, records) => {
					named.insert(part, records);
					self.done += 1;
				}
				Keep::Want(target, roots, parts) => {
					self.put(&mut pieces, &mut named)?;
					self.want(target, &roots, &parts)?;
					self.done += 1;
				}
				Keep::Unstage => {
					self.put(&mut pieces, &mut named)?;
					if self.coming.take().is_some() {
						self.files.clear()?;
					}
					self.done += 1;
				}
				Keep::State(change) => {
					self.put(&mut pieces, &mut named)?;
					self.change(&change)?;
				}
				_ => {}
			}
		}
		self.put(&mut pieces, &mut named)?;
		if let Some(Coming::Part(receiving)) = &self.coming
			&& receiving.is_whole()
		{
			let Some(Coming::Part(receiving)) = self.coming.take() else {
				unreachable!("a state that is coming, as above");
			};
			let state = receiving.finish(self.state.keep())?;
			let snapshot = Arc::new(state.snapshot());
			self.coming = Some(Coming::Whole(state, snapshot));
		}
		Ok(())
	}

	/// What is wanted of a state that comes from now on
	/// ([`Receiving::want`]): in the file that there is, or in a new one.
	fn want(&mut self, target: Target, roots: &[Digest], parts: &sync::Parts) -> Result<(), Error> {
		if let Some(Coming::Part(receiving)) = &mut self.coming {
			return receiving.want(target, roots, parts);
		}
		self.coming = None;
		let receiving = Receiving::create(self.files.fresh()?, target, roots, parts)?;
		self.coming = Some(Coming::Part(receiving));
		Ok(())
	}

	/// Puts the pieces of the outputs and of the names that wait, if a
	/// state is coming that wants them.
	fn put(
		&mut self,
		pieces: &mut BTreeMap<u32, Vec<(u64, Record)>>,
		named: &mut BTreeMap<u32, Vec<(u128, name::Record)>>,
	) -> Result<(), Error> {
		let (pieces, named) = (std::mem::take(pieces), std::mem::take(named));
		let Some(Coming::Part(receiving)) = &mut self.coming else {
			return Ok(());
		};
		if !receiving.roots_known() {
			return Ok(());
		}
		let pieces: Vec<(u32, &[(u64, Record)])> =
			pieces.iter().map(|(at, r)| (*at, &r[..])).collect();
		if !pieces.is_empty() {
			receiving.put_pieces(&pieces)?;
		}
		let named: Vec<(u32, &[(u128, name::Record)])> =
			named.iter().map(|(at, r)| (*at, &r[..])).collect();
		if !named.is_empty() {
			receiving.put_names(&named)?;
		}
		Ok(())
	}

	/// Does to the state what the chain did ([`Change`]): applies a block,
	/// or undoes one, or has the state be the one that the chain began
	/// from. Whatever it comes to is to be the state after the block that
	/// the change came to: else the state is not the chain's, and it is
	/// not gone on with.
	fn change(&mut self, change: &Change) -> Result<(), Error> {
		match (change.anew, change.staged, &change.undo) {
			// The state that came is the state from now.
			(true, true, _) => self.adopt(change)?,
			// All of the state is in the change: it is made in the file of
			// one that comes, as if it had come.
			(true, false, _) => {
				let (target, roots, parts, pieces, named) = whole(change);
				self.coming = None;
				let file = self.files.fresh()?;
				let wanted = (&roots[..], &parts[..]);
				let keep = self.state.keep();
				let state = receive(file, target, wanted, &pieces, &named, keep)?;
				let snapshot = Arc::new(state.snapshot());
				self.coming = Some(Coming::Whole(state, snapshot));
				self.adopt(change)?;
			}
			(false, _, Some((taken, next, _))) => {
				let mut spent: Vec<u64> = taken.iter().map(|(position, _)| *position).collect();
				spent.sort_unstable();
				let made: Vec<(u64, Record)> = change
					.records
					.iter()
					.filter(|(position, _)| *position >= *next)
					.filter_map(|(position, record)| Some((*position, (*record)?)))
					.collect();
				let mut named = change.named.clone();
				named.sort_by_key(|(place, _)| *place);
				named.dedup_by_key(|(place, _)| *place);
				self.state.apply(&pagestate::Change {
					height: change.height,
					id: change.to,
					before: change.from,
					spent: &spent,
					made: &made,
					named: &named,
				})?;
			}
			(false, _, None) => {
				self.state.undo()?;
			}
		}
		let after = (self.state.tip(), self.state.next());
		match after == ((change.height, change.to), change.next) {
			true => Ok(()),
			false => Err(Code::StoreCorrupt.into()),
		}
	}

	/// Has the state that came whole be the state, as the chain began from
	/// it with `change`.
	fn adopt(&mut self, change: &Change) -> Result<(), Error> {
		let Some(Coming::Whole(state, snapshot)) = self.coming.take() else {
			return Err(Code::Fault.into());
		};
		if state.tip() != (change.height, change.to) {
			self.coming = Some(Coming::Whole(state, snapshot));
			return Err(Code::Fault.into());
		}
		self.files.adopt()?;
		self.state = state;
		Ok(())
	}
}

/// Pieces of the outputs, each with its number; and of the names, each
/// with the number of its part.
type Pieces = Vec<(u32, Vec<(u64, Record)>)>;
type Named = Vec<(u32, Vec<(u128, name::Record)>)>;

/// The state that `change` has all of, as it would come from another
/// node: the block that it is as of, the roots of its pieces and the
/// parts of its names' tree, and the pieces of both.
fn whole(change: &Change) -> (Target, Vec<Digest>, sync::Parts, Pieces, Named) {
	let mut pieces: BTreeMap<u32, Vec<(u64, Record)>> = BTreeMap::new();
	for (position, record) in &change.records {
		if let Some(record) = record {
			let piece = pieces.entry((position >> PIECE) as u32).or_default();
			piece.push((*position, *record));
		}
	}
	pieces
		.values_mut()
		.for_each(|records| records.sort_by_key(|r| r.0));
	let roots: Vec<Digest> = (0..change.next.div_ceil(1 << PIECE))
		.map(|piece| sync::piece_root(pieces.get(&(piece as u32)).map_or(&[], |r| &r[..])))
		.collect();
	let mut names: Vec<(u128, name::Record)> = (change.named.iter())
		.filter_map(|(place, record)| Some((*place, (*record)?)))
		.collect();
	names.sort_by_key(|(place, _)| *place);
	names.dedup_by_key(|(place, _)| *place);
	let places: Vec<u128> = names.iter().map(|(place, _)| *place).collect();
	let (mut parts, mut named) = (Vec::new(), Vec::new());
	for (at, part) in sync::cut(&places).into_iter().enumerate() {
		let (first, last) = sync::span(part);
		let under: Vec<(u128, name::Record)> = (names.iter())
			.filter(|(place, _)| (first..=last).contains(place))
			.copied()
			.collect();
		parts.push((part, sync::part_root(part, &under)));
		named.push((at as u32, under));
	}
	let target = Target {
		height: change.height,
		id: change.to,
		next: change.next,
		outputs: sync::top_root(&roots),
		names: sync::named_root(&parts),
	};
	(target, roots, parts, pieces.into_iter().collect(), named)
}

/// Makes the state as of `target` in `file`, which holds nothing, as it
/// would come from another node: of the pieces whose roots are `wanted.0`
/// and of the parts of the names' tree `wanted.1`, which are `pieces` and
/// `named`. Its window is of `keep` blocks.
fn receive<B: Backend + 'static>(
	file: B,
	target: Target,
	wanted: (&[Digest], &[(Part, Digest)]),
	pieces: &Pieces,
	named: &Named,
	keep: usize,
) -> Result<State<B>, Error> {
	let mut receiving = Receiving::create(file, target, wanted.0, wanted.1)?;
	for some in pieces.chunks(AT_ONCE) {
		let some: Vec<(u32, &[(u64, Record)])> = some.iter().map(|(at, r)| (*at, &r[..])).collect();
		receiving.put_pieces(&some)?;
	}
	for some in named.chunks(AT_ONCE) {
		let some: Vec<(u32, &[(u128, name::Record)])> =
			some.iter().map(|(at, r)| (*at, &r[..])).collect();
		receiving.put_names(&some)?;
	}
	receiving.finish(keep)
}
