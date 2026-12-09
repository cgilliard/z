//! A state taken from other nodes, piece by piece, into a state file
//! ([`crate::pagestate`]).
//!
//! A node that joins takes the state as of one block from the nodes
//! there are, as proof sync has it ([`crate::sync`]). What it knows
//! beforehand is the block ([`Target`]): its height and id, the position
//! that was next after it, and the roots of the outputs' tree and of the
//! names' that its header says. It is then handed the roots of the
//! pieces of the outputs, 1,024 positions each, and the parts of the
//! names' tree that the names are given by, each with its hash: which
//! are held to the two roots before any is taken ([`Receiving::want`]).
//! Then each piece, which is held to its own root, and the names of each
//! part, held to its hash. So the pieces may come from any nodes, in any
//! order, and one that is not what it should be is refused by itself,
//! with nothing changed.
//!
//! # Stopped and gone on with
//!
//! Each batch of pieces is durable when it is put: the file's root
//! record says that a state is being received, and as of which block,
//! and holds the tries as far as they have come.
//!
//! ```text
//! root record := kind (1) | height (4) | block (32) | next (8)
//!                | outputs' root (32) | names' root (32) | tries
//! ```
//!
//! Opened again ([`crate::pagestate::open`]), the roots of the pieces
//! are asked for again, as proof sync asks for them anew: what is still
//! wanted is then what the tries do not hold, piece by piece, which is
//! known from the tries alone. Nothing more is stored to know it.
//!
//! # Another block
//!
//! If the taking outlasts the window of the nodes that serve it, it is
//! gone on with for a later block ([`Receiving::want`] with another
//! target): the pieces whose roots are the same are kept, those of no
//! piece then are let go, and the others are put in place of what there
//! was when they come.
//!
//! When all of it has come, [`Receiving::finish`] makes it a state at
//! that block, with no block to undo.

use crate::backend::Backend;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain};
use crate::name;
use crate::outputs::{self, Record};
use crate::pagefile::{PageFile, Root};
use crate::pagestate::{CommitTree, PIECE, RECEIVING, State, Tries};
use crate::pagetrie::{self, Edits, NameTree, OutputTree};
use crate::par;
use crate::sparse::{self, Empty};
use crate::sync::{self, Part, Parts};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

/// The error of what is read that is not what was written.
fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// The error of what was handed over that is not what it should be: a
/// piece that is not its root's, or roots that are not the block's.
pub fn refused() -> Error {
	Code::Io(io::ErrorKind::InvalidData).into()
}

/// The block that a state is received as of, and what its header says
/// of the state after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
	pub height: u32,
	/// The block's id.
	pub id: Digest,
	/// The position that was next after it.
	pub next: u64,
	/// The roots of the outputs' tree and of the names'.
	pub outputs: Digest,
	pub names: Digest,
}

/// How many bytes of a root record are before the tries.
const HEAD: usize = 1 + 4 + 32 + 8 + 32 + 32;

impl Target {
	fn encode(&self, tries: &Tries) -> Vec<u8> {
		let mut out = Vec::with_capacity(HEAD + Tries::BYTES);
		out.push(RECEIVING);
		out.extend_from_slice(&self.height.to_le_bytes());
		out.extend_from_slice(&self.id);
		out.extend_from_slice(&self.next.to_le_bytes());
		out.extend_from_slice(&self.outputs);
		out.extend_from_slice(&self.names);
		tries.put(&mut out);
		out
	}

	fn decode(root: &Root) -> Result<(Self, Tries), Error> {
		let b = root.payload();
		if b.len() != HEAD + Tries::BYTES || b[0] != RECEIVING {
			return Err(corrupt());
		}
		let digest = |at: usize| -> Digest { b[at..at + 32].try_into().unwrap() };
		let target = Self {
			height: u32::from_le_bytes(b[1..5].try_into().unwrap()),
			id: digest(5),
			next: u64::from_le_bytes(b[37..45].try_into().unwrap()),
			outputs: digest(45),
			names: digest(77),
		};
		let tries = Tries::get(&b[HEAD..])?;
		if tries.next != target.next {
			return Err(corrupt());
		}
		Ok((target, tries))
	}
}

/// Whether `roots`, the root of each piece of the outputs, and `parts`,
/// the parts of the names' tree with their hashes, are those of the
/// state that `target` says: as many roots as there are pieces up to
/// the next position, parts that lie in the tree one after another and
/// are none of them empty, and the two trees' roots made of them.
pub fn check_roots(target: &Target, roots: &[Digest], parts: &[(Part, Digest)]) -> bool {
	let pieces = target.next.div_ceil(1 << PIECE);
	if target.next > 1 << outputs::HEIGHT || roots.len() as u64 != pieces {
		return false;
	}
	let empty = Empty::of(Domain::Outputs);
	let mut lowest: Vec<(u128, Digest)> = roots
		.iter()
		.enumerate()
		.filter(|(_, root)| *root != empty.at(PIECE))
		.map(|(piece, root)| (piece as u128, *root))
		.collect();
	if sparse::root(empty, PIECE, outputs::HEIGHT as u32, &mut lowest) != target.outputs {
		return false;
	}
	let none = Empty::of(Domain::Names);
	let mut after: Option<u128> = None;
	for ((level, place), hash) in parts {
		let within = match usize::from(*level) {
			0 => true,
			name::HEIGHT => *place == 0,
			level => level < name::HEIGHT && place >> (name::HEIGHT - level) == 0,
		};
		let (first, last) = sync::span((*level, *place));
		if !within
			|| after.is_some_and(|after| first <= after)
			|| hash == none.at(u32::from(*level))
		{
			return false;
		}
		after = Some(last);
	}
	sync::named_root(parts) == target.names
}

/// Whether `records` are the unspent outputs of the piece `piece`, with
/// their positions, when its root is `root` and the next position is
/// `next`: each in the piece and before `next`, ascending, and their
/// part of the tree's root `root`.
pub fn check_piece(root: &Digest, next: u64, piece: u32, records: &[(u64, Record)]) -> bool {
	let mut last = None;
	let placed = records.iter().all(|(p, _)| {
		let after = last.replace(*p).is_none_or(|l| l < *p);
		after && *p < next && p >> PIECE == u64::from(piece)
	});
	if !placed || records.is_empty() {
		return false;
	}
	let mut leaves: Vec<(u128, Digest)> = records
		.iter()
		.map(|(p, r)| (u128::from(*p), r.leaf()))
		.collect();
	sparse::root(Empty::of(Domain::Outputs), 0, PIECE, &mut leaves) == *root
}

/// Whether `records` are the names under the part `part` of the names'
/// tree, with their places, when its hash is `hash`: each at its name's
/// place, under the part, ascending, and their part of the tree's hash
/// `hash`.
pub fn check_names(part: Part, hash: &Digest, records: &[(u128, name::Record)]) -> bool {
	let (first, last) = sync::span(part);
	let mut after = None;
	let placed = records.iter().all(|(p, r)| {
		let ascend = after.replace(*p).is_none_or(|a| a < *p);
		ascend && *p == r.name.place() && (first..=last).contains(p)
	});
	if !placed || records.is_empty() || usize::from(part.0) > name::HEIGHT {
		return false;
	}
	let mut leaves: Vec<(u128, Digest)> = records.iter().map(|(p, r)| (*p, r.hash())).collect();
	sparse::root(Empty::of(Domain::Names), 0, u32::from(part.0), &mut leaves) == *hash
}

/// What is wanted of the state, once it is known.
struct Wanted {
	/// The root of each piece of the outputs, and the parts of the names'
	/// tree with their hashes.
	roots: Vec<Digest>,
	parts: Parts,
	/// The pieces held, each with its root.
	have: BTreeMap<u32, Digest>,
	/// The pieces, and the parts of the names, that are still to come.
	missing: BTreeSet<u32>,
	names_missing: BTreeSet<u32>,
}

/// A state being received: see the module.
pub struct Receiving<B: Backend + 'static> {
	file: Arc<PageFile<B>>,
	target: Target,
	/// The tries as far as they have come.
	tries: Tries,
	/// What is wanted, once the roots are known: they are not kept in the
	/// file, and are to be given again when it is opened.
	wanted: Option<Wanted>,
}

impl<B: Backend + 'static> Receiving<B> {
	/// Begins to receive the state as of `target` into `backend`, which
	/// holds nothing, with the roots of its pieces and the parts of its
	/// names: refused ([`refused`]), with nothing written, if they are
	/// not the target's ([`check_roots`]).
	pub fn create(
		backend: B,
		target: Target,
		roots: &[Digest],
		parts: &[(Part, Digest)],
	) -> Result<Self, Error> {
		if !check_roots(&target, roots, parts) {
			return Err(refused());
		}
		Self::make(PageFile::create(backend)?, target, roots, parts)
	}

	/// The same, in a file that holds nothing
	/// ([`crate::pagestate::Opened::Empty`]).
	pub fn make(
		file: PageFile<B>,
		target: Target,
		roots: &[Digest],
		parts: &[(Part, Digest)],
	) -> Result<Self, Error> {
		if !file.root().payload().is_empty() {
			return Err(Code::Io(io::ErrorKind::AlreadyExists).into());
		}
		// The block is the file's from here on, before any piece of it.
		let none = Tries {
			next: target.next,
			..Tries::EMPTY
		};
		file.begin()?.commit(&target.encode(&none))?;
		Self::begun(Arc::new(file), none, target, roots, parts)
	}

	/// Receives the state as of `target` in the stead of `state`, which
	/// is given up: its outputs, its names and its window are let go in
	/// the same step as the receiving begins, which reads every node of
	/// their tries.
	pub fn replace(
		state: State<B>,
		target: Target,
		roots: &[Digest],
		parts: &[(Part, Digest)],
	) -> Result<Self, Error> {
		if !check_roots(&target, roots, parts) {
			return Err(refused());
		}
		let (file, tries, mut window) = state.dissolve()?;
		let txn = file.begin()?;
		pagetrie::free::<OutputTree, B>(&txn, tries.outputs)?;
		pagetrie::free::<NameTree, B>(&txn, tries.names)?;
		pagetrie::free::<CommitTree, B>(&txn, tries.commits)?;
		window.clear(&txn)?;
		let none = Tries {
			next: target.next,
			..Tries::EMPTY
		};
		txn.commit(&target.encode(&none))?;
		Self::begun(file, none, target, roots, parts)
	}

	/// A receiving as of `target` in `file`, whose root record says that
	/// one is under way with the tries `tries`: with the roots wanted
	/// given ([`Receiving::want`]).
	fn begun(
		file: Arc<PageFile<B>>,
		tries: Tries,
		target: Target,
		roots: &[Digest],
		parts: &[(Part, Digest)],
	) -> Result<Self, Error> {
		let mut this = Self {
			file,
			target,
			tries,
			wanted: None,
		};
		this.want(target, roots, parts)?;
		Ok(this)
	}

	/// The receiving in `file`, whose root record says one is under way:
	/// as it was left, with the roots of its pieces to be given again
	/// ([`Receiving::want`]). Its map of free space is made here.
	pub(crate) fn opened(file: PageFile<B>) -> Result<Self, Error> {
		let (target, tries) = Target::decode(&file.root())?;
		if !file.is_sealed() {
			if let Err(err) = tries.mark(&file) {
				file.poison();
				return Err(err);
			}
			file.seal();
		}
		Ok(Self {
			file: Arc::new(file),
			target,
			tries,
			wanted: None,
		})
	}

	/// The block the state is received as of.
	pub fn target(&self) -> &Target {
		&self.target
	}

	/// Whether the roots of the pieces are known: they are not, of a
	/// receiving opened again, until they are given ([`Receiving::want`]).
	/// Until then nothing can be put.
	pub fn roots_known(&self) -> bool {
		self.wanted.is_some()
	}

	/// The pieces of the outputs still to come, ascending.
	pub fn missing(&self) -> Vec<u32> {
		let wanted = self.wanted.iter();
		wanted.flat_map(|w| w.missing.iter().copied()).collect()
	}

	/// The parts of the names still to come, by their number among the
	/// parts, ascending.
	pub fn missing_names(&self) -> Vec<u32> {
		let wanted = self.wanted.iter();
		wanted
			.flat_map(|w| w.names_missing.iter().copied())
			.collect()
	}

	/// The roots wanted of the pieces, and the parts of the names, if
	/// they are known.
	pub fn wanted(&self) -> Option<(&[Digest], &Parts)> {
		self.wanted.as_ref().map(|w| (&w.roots[..], &w.parts))
	}

	/// The tries' roots so far: of the outputs, and of the names.
	pub fn roots(&self) -> (Digest, Digest) {
		(self.tries.outputs_root(), self.tries.names_root())
	}

	/// What is wanted from now on: the state as of `target`, whose pieces
	/// have the roots `roots` and whose names are given by `parts`. It may
	/// be the target there was, as when a receiving is gone on with after
	/// the file is opened again, or another. Refused ([`refused`]) with
	/// nothing changed if they are not the target's ([`check_roots`]).
	///
	/// What is held that no piece or part of it has is let go now; a
	/// piece held whose root is another is put in the stead of when it
	/// comes. What is still wanted is known from what is held.
	pub fn want(
		&mut self,
		target: Target,
		roots: &[Digest],
		parts: &[(Part, Digest)],
	) -> Result<(), Error> {
		if !check_roots(&target, roots, parts) {
			return Err(refused());
		}
		let empty = *Empty::of(Domain::Outputs).at(PIECE);
		let tries = self.tries;
		// The pieces held, and of those, which are of no piece wanted.
		let mut have: BTreeMap<u32, Digest> = BTreeMap::new();
		pagetrie::parts_at::<OutputTree>(&*self.file, tries.outputs, PIECE, &mut |p, h| {
			have.insert(p as u32, h);
		})?;
		let unwanted = |piece: u32| roots.get(piece as usize).is_none_or(|r| *r == empty);
		let (mut removes, mut index) = (Vec::new(), Vec::new());
		for piece in have.keys().copied().filter(|p| unwanted(*p)) {
			let (first, last) = piece_span(piece);
			pagetrie::range::<OutputTree>(
				&*self.file,
				tries.outputs,
				first,
				last,
				&mut |k, _, _| removes.push(k as u64),
			)?;
			pagetrie::range::<CommitTree>(
				&*self.file,
				tries.commits,
				first,
				last,
				&mut |k, _, _| index.push(k as u64),
			)?;
		}
		have.retain(|p, _| !unwanted(*p));
		// The names held that are under no part wanted.
		let mut names = Vec::new();
		pagetrie::for_each::<NameTree>(&*self.file, tries.names, &mut |place, _, _| {
			if !under_any(parts, place) {
				names.push(place);
			}
		})?;
		if target != self.target || !removes.is_empty() || !names.is_empty() {
			let txn = self.file.begin()?;
			let outputs = pagetrie::update::<OutputTree, B>(
				&txn,
				tries.outputs,
				0,
				Edits {
					removes: &removes,
					..Edits::none()
				},
			)?;
			let names = pagetrie::update::<NameTree, B>(
				&txn,
				tries.names,
				0,
				Edits {
					removes: &names,
					..Edits::none()
				},
			)?;
			let commits = pagetrie::update::<CommitTree, B>(
				&txn,
				tries.commits,
				0,
				Edits {
					removes: &index,
					..Edits::none()
				},
			)?;
			let tries = Tries {
				outputs: outputs.root,
				next: target.next,
				live: counted(tries.live, outputs.count)?,
				names: names.root,
				named: counted(tries.named, names.count)?,
				commits: commits.root,
			};
			txn.commit(&target.encode(&tries))?;
			(self.target, self.tries) = (target, tries);
		}
		let missing = (0..roots.len() as u32)
			.filter(|p| roots[*p as usize] != empty && have.get(p) != Some(&roots[*p as usize]))
			.collect();
		let mut names_missing = BTreeSet::new();
		for (at, ((level, place), hash)) in parts.iter().enumerate() {
			let held = pagetrie::part::<NameTree>(
				&*self.file,
				self.tries.names,
				u32::from(*level),
				*place,
			)?;
			if held != *hash {
				names_missing.insert(at as u32);
			}
		}
		self.wanted = Some(Wanted {
			roots: roots.to_vec(),
			parts: parts.to_vec(),
			have,
			missing,
			names_missing,
		});
		Ok(())
	}

	/// Puts pieces of the outputs: each its number and its unspent
	/// outputs as of the block, with their positions, ascending
	/// ([`crate::pagestate::Past::piece`]); the pieces ascending by
	/// number. They are held to their roots on as many threads as there
	/// are, and put in one step, durable when this returns: or if any is
	/// not its root's, none is, and it is [`refused`]. A piece held as it
	/// is wanted already is passed over.
	pub fn put_pieces(&mut self, pieces: &[(u32, &[(u64, Record)])]) -> Result<(), Error> {
		let wanted = self.wanted.as_ref().ok_or_else(fault)?;
		let next = self.target.next;
		if !pieces.windows(2).all(|w| w[0].0 < w[1].0) {
			return Err(refused());
		}
		let held = |piece: u32, records: &[(u64, Record)]| {
			let root = wanted.roots.get(piece as usize);
			root.is_some_and(|root| check_piece(root, next, piece, records))
		};
		let checked = par::ranges(pieces.len(), 1, |range| {
			range.into_iter().all(|i| held(pieces[i].0, pieces[i].1))
		});
		if !checked.into_iter().all(|ok| ok) {
			return Err(refused());
		}
		let todo: Vec<&(u32, &[(u64, Record)])> = pieces
			.iter()
			.filter(|(p, _)| wanted.have.get(p) != Some(&wanted.roots[*p as usize]))
			.collect();
		if todo.is_empty() {
			return Ok(());
		}
		let tries = self.tries;
		let (mut removes, mut puts) = (Vec::new(), Vec::new());
		let (mut gone, mut come) = (Vec::new(), Vec::new());
		for (piece, records) in &todo {
			let (first, last) = piece_span(*piece);
			// What is held of a piece put again, as of another block: the
			// same output at the same place stays.
			let mut was = Vec::new();
			if wanted.have.contains_key(piece) {
				pagetrie::range::<OutputTree>(
					&*self.file,
					tries.outputs,
					first,
					last,
					&mut |k, r, _| was.push((k as u64, *r)),
				)?;
				pagetrie::range::<CommitTree>(
					&*self.file,
					tries.commits,
					first,
					last,
					&mut |k, _, _| gone.push(k as u64),
				)?;
			}
			let same = |a: &[(u64, Record)], (p, r): &(u64, Record)| {
				a.binary_search_by_key(p, |x| x.0)
					.is_ok_and(|i| a[i].1 == *r)
			};
			removes.extend(was.iter().filter(|w| !same(records, w)).map(|w| w.0));
			puts.extend(
				records
					.iter()
					.filter(|r| !same(&was, r))
					.map(|(p, r)| (*p, *r, false)),
			);
			come.extend(
				records
					.iter()
					.filter(|(_, r)| r.amount == 0)
					.map(|(p, r)| (*p, r.made, false)),
			);
		}
		let txn = self.file.begin()?;
		let edits = Edits {
			removes: &removes,
			puts: &puts,
			..Edits::none()
		};
		let outputs = pagetrie::update::<OutputTree, B>(&txn, tries.outputs, 0, edits)?;
		let edits = Edits {
			removes: &gone,
			puts: &come,
			..Edits::none()
		};
		let commits = pagetrie::update::<CommitTree, B>(&txn, tries.commits, 0, edits)?;
		let after = Tries {
			outputs: outputs.root,
			live: counted(tries.live, outputs.count)?,
			commits: commits.root,
			..tries
		};
		txn.commit(&self.target.encode(&after))?;
		self.tries = after;
		let wanted = self.wanted.as_mut().expect("wanted, as above");
		for (piece, _) in todo {
			wanted.have.insert(*piece, wanted.roots[*piece as usize]);
			wanted.missing.remove(piece);
		}
		Ok(())
	}

	/// Puts the names of parts of the names' tree: each the part's number
	/// among those wanted, and its names as of the block, with their
	/// places, ascending ([`crate::pagestate::Past::names_piece`]); the
	/// parts ascending by number. As [`Receiving::put_pieces`].
	pub fn put_names(&mut self, named: &[(u32, &[(u128, name::Record)])]) -> Result<(), Error> {
		let wanted = self.wanted.as_ref().ok_or_else(fault)?;
		if !named.windows(2).all(|w| w[0].0 < w[1].0) {
			return Err(refused());
		}
		let fits = |(at, records): &(u32, &[(u128, name::Record)])| {
			let part = wanted.parts.get(*at as usize);
			part.is_some_and(|(part, hash)| check_names(*part, hash, records))
		};
		if !named.iter().all(fits) {
			return Err(refused());
		}
		let todo: Vec<&(u32, &[(u128, name::Record)])> = named
			.iter()
			.filter(|(at, _)| wanted.names_missing.contains(at))
			.collect();
		if todo.is_empty() {
			return Ok(());
		}
		let tries = self.tries;
		let (mut removes, mut puts) = (Vec::new(), Vec::new());
		for (at, records) in &todo {
			let (first, last) = sync::span(wanted.parts[*at as usize].0);
			let mut was = Vec::new();
			pagetrie::range::<NameTree>(&*self.file, tries.names, first, last, &mut |k, r, _| {
				was.push((k, *r))
			})?;
			let same = |a: &[(u128, name::Record)], (p, r): &(u128, name::Record)| {
				a.binary_search_by_key(p, |x| x.0)
					.is_ok_and(|i| a[i].1 == *r)
			};
			removes.extend(was.iter().filter(|w| !same(records, w)).map(|w| w.0));
			puts.extend(
				records
					.iter()
					.filter(|r| !same(&was, r))
					.map(|(p, r)| (*p, *r, false)),
			);
		}
		let txn = self.file.begin()?;
		let edits = Edits {
			removes: &removes,
			puts: &puts,
			..Edits::none()
		};
		let names = pagetrie::update::<NameTree, B>(&txn, tries.names, 0, edits)?;
		let after = Tries {
			names: names.root,
			named: counted(tries.named, names.count)?,
			..tries
		};
		txn.commit(&self.target.encode(&after))?;
		self.tries = after;
		let wanted = self.wanted.as_mut().expect("wanted, as above");
		for (at, _) in todo {
			wanted.names_missing.remove(at);
		}
		Ok(())
	}

	/// Whether all of the state has come.
	pub fn is_whole(&self) -> bool {
		let wanted = self.wanted.as_ref();
		wanted.is_some_and(|w| w.missing.is_empty() && w.names_missing.is_empty())
	}

	/// The state, whole: the file is a state from here on, as of the
	/// target, with no block to undo and a window of `keep` blocks. A
	/// fault if it is not whole ([`Receiving::is_whole`]); and if the
	/// tries are not of the target's roots, which every piece was held
	/// to, the file has lost what was put in it. Either way, the file is
	/// as it was, to be opened again.
	pub fn finish(self, keep: usize) -> Result<State<B>, Error> {
		if !self.is_whole() {
			return Err(fault());
		}
		if self.roots() != (self.target.outputs, self.target.names) {
			return Err(corrupt());
		}
		let tries = Tries {
			next: self.target.next,
			..self.tries
		};
		State::received(self.file, keep, self.target.height, self.target.id, tries)
	}
}

/// The error of what is asked for out of turn: a fault of whoever asks.
fn fault() -> Error {
	Code::Fault.into()
}

fn counted(n: u64, by: i64) -> Result<u64, Error> {
	n.checked_add_signed(by).ok_or_else(corrupt)
}

/// The first position of the piece `piece`, and its last.
fn piece_span(piece: u32) -> (u128, u128) {
	let first = u128::from(piece) << PIECE;
	(first, first + (1 << PIECE) - 1)
}

/// Whether `place` is under one of `parts`, which lie one after another.
fn under_any(parts: &[(Part, Digest)], place: u128) -> bool {
	let at = parts.partition_point(|(part, _)| sync::span(*part).0 <= place);
	at > 0 && sync::span(parts[at - 1].0).1 >= place
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::hash::Digest;
	use crate::name::{self, Name};
	use crate::names;
	use crate::outputs::{Record, Under};
	use crate::pagereceive::{Receiving, Target, check_piece};
	use crate::pagestate::test::{Block, digest};
	use crate::pagestate::{Opened, Past, State, open};
	use crate::pagetest::{Lost, MemBackend, Rng};
	use crate::sync::Parts;
	use std::collections::BTreeSet;

	/// A state to take another from, with what is unspent and what names
	/// there are kept beside it: blocks of no pattern are made by these,
	/// with no tree in mind.
	struct Source {
		state: State<MemBackend>,
		live: Vec<u64>,
		places: Vec<u128>,
	}

	impl Source {
		fn new(keep: usize) -> Self {
			Self {
				state: State::create(MemBackend::new(), keep, 0, [0; 32]).unwrap(),
				live: Vec::new(),
				places: Vec::new(),
			}
		}

		/// A block of `spends` spends, `makes` new outputs and `naming`
		/// names put, applied.
		fn grow(&mut self, rng: &mut Rng, spends: usize, makes: usize, naming: usize) -> Block {
			let (height, before) = self.state.tip();
			let height = height + 1;
			let mut spent = Vec::new();
			for _ in 0..spends.min(self.live.len()) {
				let at = rng.next_u64() as usize % self.live.len();
				spent.push(self.live.swap_remove(at));
			}
			spent.sort_unstable();
			let next = self.state.next();
			let made: Vec<(u64, Record)> = (0..makes as u64)
				.map(|i| {
					let n = rng.next_u64();
					let record = Record {
						commitment: digest(rng),
						memo: [n as u8; 20],
						amount: if n.is_multiple_of(5) { 0 } else { n % 9000 + 1 },
						made: height,
					};
					(next + i, record)
				})
				.collect();
			self.live.extend(made.iter().map(|m| m.0));
			let mut named: Vec<(u128, Option<name::Record>)> = Vec::new();
			for _ in 0..naming {
				let n = rng.next_u64();
				let name = Name::new(&format!("s{:x}", n >> 24)).unwrap();
				let record = name::Record {
					name,
					owner: digest(rng),
					value: digest(rng),
					memo: digest(rng),
				};
				named.push((name.place(), Some(record)));
			}
			named.sort_by_key(|n| n.0);
			named.dedup_by_key(|n| n.0);
			self.places.extend(named.iter().map(|n| n.0));
			self.places.sort_unstable();
			self.places.dedup();
			let block = Block {
				height,
				id: digest(rng),
				before,
				spent,
				made,
				named,
			};
			self.state.apply(&block.change()).unwrap();
			block
		}
	}

	/// What a node would be handed of `past`: the target, the roots of
	/// the pieces, the parts of the names; and each piece, and the names
	/// of each part.
	struct Handed {
		target: Target,
		roots: Vec<Digest>,
		parts: Parts,
		pieces: Vec<(u32, Vec<(u64, Record)>)>,
		named: Vec<(u32, Vec<(u128, name::Record)>)>,
	}

	fn handed(past: &Past<MemBackend>) -> Handed {
		let (outputs, names) = past.roots();
		let (height, id) = past.tip();
		let roots = past.piece_roots().to_vec();
		let parts = (*past.name_parts().unwrap()).clone();
		let pieces = (0..roots.len() as u32)
			.map(|p| (p, past.piece(p).unwrap().unwrap()))
			.filter(|(_, records)| !records.is_empty())
			.collect();
		let named = (0..parts.len() as u32)
			.map(|at| (at, past.names_piece(at).unwrap().unwrap()))
			.collect();
		Handed {
			target: Target {
				height,
				id,
				next: past.next(),
				outputs,
				names,
			},
			roots,
			parts,
			pieces,
			named,
		}
	}

	/// What a state holds, all of it: the outputs unspent, the names,
	/// and the commitments.
	type Contents = (
		Vec<(u64, Record)>,
		Vec<(u128, name::Record)>,
		Vec<(u64, u32)>,
	);

	fn contents(state: &State<MemBackend>) -> Contents {
		let snapshot = state.snapshot();
		let mut outputs = Vec::new();
		Under::records(&snapshot, 0, u64::MAX, &mut |p, r| outputs.push((p, r)));
		let mut names = Vec::new();
		names::Under::records(&snapshot, 0, u128::MAX, &mut |p, r| names.push((p, r)));
		let mut commits = Vec::new();
		Under::commitments(&snapshot, &mut |p, made| {
			commits.push((p, made));
			true
		});
		(outputs, names, commits)
	}

	/// What the received state is to hold: what `handed` says.
	fn holds(state: &State<MemBackend>, handed: &Handed) {
		let t = &handed.target;
		assert_eq!(state.tip(), (t.height, t.id));
		assert_eq!(state.roots(), (t.outputs, t.names));
		assert_eq!(state.next(), t.next);
		let (outputs, names, commits) = contents(state);
		let all: Vec<(u64, Record)> = handed.pieces.iter().flat_map(|p| p.1.clone()).collect();
		assert_eq!(outputs, all);
		let named: Vec<(u128, name::Record)> =
			handed.named.iter().flat_map(|p| p.1.clone()).collect();
		assert_eq!(names, named);
		let want: Vec<(u64, u32)> = all
			.iter()
			.filter(|(_, r)| r.amount == 0)
			.map(|(p, r)| (*p, r.made))
			.collect();
		assert_eq!(commits, want);
	}

	/// Puts pieces and names of `handed` that are missing, in an order of
	/// no pattern, a few at a time, `most` of them at the most.
	fn put_some(recv: &mut Receiving<MemBackend>, handed: &Handed, rng: &mut Rng, most: usize) {
		let mut missing = recv.missing();
		let mut put = 0;
		while !missing.is_empty() && put < most {
			let take = (1 + rng.next_u64() as usize % 4)
				.min(missing.len())
				.min(most - put);
			let mut batch: Vec<u32> = (0..take)
				.map(|_| missing.swap_remove(rng.next_u64() as usize % missing.len()))
				.collect();
			batch.sort_unstable();
			let pieces: Vec<(u32, &[(u64, Record)])> = batch
				.iter()
				.map(|p| {
					let at = handed.pieces.iter().position(|h| h.0 == *p).unwrap();
					(*p, &handed.pieces[at].1[..])
				})
				.collect();
			recv.put_pieces(&pieces).unwrap();
			put += take;
		}
		let mut names = recv.missing_names();
		while !names.is_empty() && put < most {
			let at = names.swap_remove(rng.next_u64() as usize % names.len());
			recv.put_names(&[(at, &handed.named[at as usize].1[..])])
				.unwrap();
			put += 1;
		}
	}

	fn reopened(recv: &Receiving<MemBackend>, lost: Lost) -> Receiving<MemBackend> {
		match open(MemBackend::from_image(recv.file.backend().image(lost)), 4).unwrap() {
			Opened::Receiving(recv) => recv,
			_ => panic!("a receiving"),
		}
	}

	/// A source of a few blocks, and what it hands over as of `back`
	/// blocks under its tip.
	fn source(rng: &mut Rng, back: u32, spends: usize) -> (Source, Handed) {
		let mut source = Source::new(4);
		source.grow(rng, 0, 2100, 16);
		for _ in 0..3 {
			source.grow(rng, spends, 60, 3);
		}
		let height = source.state.tip().0 - back;
		let handed = handed(&source.state.past(height).unwrap().unwrap());
		(source, handed)
	}

	/// A state taken in pieces of no order, with the file opened again
	/// midway, is the state handed over; and a piece that is not its
	/// root's is refused, with nothing changed.
	#[test]
	fn pagereceive_takes_a_state_in_pieces() {
		let mut rng = Rng::new(0x7ec0);
		let (mut source, handed) = source(&mut rng, 2, 40);
		let (target, roots, parts) = (handed.target, &handed.roots, &handed.parts);
		assert!(handed.pieces.len() >= 3 && !handed.named.is_empty());
		// Roots that are not the target's are refused, and nothing is
		// written.
		let mut wrong = target;
		wrong.outputs[0] ^= 1;
		let refused = Receiving::create(MemBackend::new(), wrong, roots, parts);
		assert_eq!(
			refused.err().map(|e| e.code()),
			Some(super::refused().code())
		);
		let mut fewer = roots.clone();
		fewer.pop();
		assert!(Receiving::create(MemBackend::new(), target, &fewer, parts).is_err());
		let mut recv = Receiving::create(MemBackend::new(), target, roots, parts).unwrap();
		let all = recv.missing();
		assert_eq!(all.len(), handed.pieces.len());
		assert_eq!(recv.missing_names().len(), parts.len());
		put_some(&mut recv, &handed, &mut rng, 1);
		// A piece that is not its root's: alone, or with one that is.
		let seq = recv.file.root().seq;
		let missing = recv.missing();
		let (good, bad) = (missing[0], missing[1]);
		let piece = |p: u32| &handed.pieces.iter().find(|h| h.0 == p).unwrap().1;
		let mut tampered = piece(bad).clone();
		tampered[0].1.amount += 1;
		let lost = recv.put_pieces(&[(good, piece(good)), (bad, &tampered)]);
		assert_eq!(lost.err().map(|e| e.code()), Some(super::refused().code()));
		let mut short = piece(bad).clone();
		short.pop();
		assert!(recv.put_pieces(&[(bad, &short)]).is_err());
		assert!(
			recv.put_pieces(&[(bad, piece(good))]).is_err(),
			"another piece's"
		);
		assert!(
			recv.put_pieces(&[(good, piece(good)), (good, piece(good))])
				.is_err()
		);
		let mut names = handed.named[0].1.clone();
		names[0].1.value[0] ^= 1;
		assert!(recv.put_names(&[(0, &names)]).is_err());
		assert_eq!(
			(recv.file.root().seq, recv.missing()),
			(seq, missing.clone())
		);
		assert!(!check_piece(
			&roots[bad as usize],
			target.next,
			bad,
			&tampered
		));
		// Opened again midway: what is wanted is known once the roots are
		// given again, and is what was missing.
		put_some(&mut recv, &handed, &mut rng, 2);
		let missing = (recv.missing(), recv.missing_names());
		let mut recv = reopened(&recv, Lost::All);
		assert!(!recv.roots_known() && recv.missing().is_empty());
		let early = recv.put_pieces(&[(good, piece(good))]);
		assert_eq!(early.err().map(|e| e.code()), Some(Code::Fault));
		recv.want(target, roots, parts).unwrap();
		assert_eq!((recv.missing(), recv.missing_names()), missing);
		assert!(!recv.is_whole());
		put_some(&mut recv, &handed, &mut rng, usize::MAX);
		assert!(recv.is_whole());
		// Pieces put again are passed over.
		recv.put_pieces(&[(good, piece(good))]).unwrap();
		let state = recv.finish(4).unwrap();
		holds(&state, &handed);
		state.wait_ready().unwrap();
		// It goes on as any state does: blocks applied and undone.
		let mut after = Source {
			state,
			live: handed
				.pieces
				.iter()
				.flat_map(|p| p.1.iter().map(|r| r.0))
				.collect(),
			places: Vec::new(),
		};
		let before = after.state.roots();
		after.grow(&mut rng, 20, 20, 2);
		assert_eq!(after.state.undo().unwrap(), (target.height, target.id));
		assert_eq!(after.state.roots(), before);
		assert!(after.state.undo().is_err(), "nothing before it");
		// Opened again, a state.
		let image = after.state.file().backend().image(Lost::All);
		let Opened::State(again) = open(MemBackend::from_image(image), 4).unwrap() else {
			panic!("a state");
		};
		holds(&again, &handed);
		source.grow(&mut rng, 5, 5, 1);
	}

	/// A receiving gone on with for a later block keeps the pieces that
	/// are the same, and the state it comes to is that block's.
	#[test]
	fn pagereceive_goes_on_for_another_block() {
		let mut rng = Rng::new(0x7ec1);
		let (source, early) = source(&mut rng, 2, 1);
		let late = handed(&source.state.past(source.state.tip().0).unwrap().unwrap());
		let t = &early.target;
		let mut recv =
			Receiving::create(MemBackend::new(), *t, &early.roots, &early.parts).unwrap();
		put_some(&mut recv, &early, &mut rng, usize::MAX);
		assert!(recv.is_whole());
		let t = &late.target;
		recv.want(*t, &late.roots, &late.parts).unwrap();
		let kept = early
			.pieces
			.iter()
			.filter(|(p, _)| late.roots.get(*p as usize) == early.roots.get(*p as usize))
			.count();
		assert!(kept > 0 && recv.missing().len() == late.pieces.len() - kept);
		put_some(&mut recv, &late, &mut rng, usize::MAX);
		let state = recv.finish(4).unwrap();
		holds(&state, &late);
		assert_eq!(state.root(), source.state.root());
		// And a state given up, for another to be received in its stead.
		let used = state.file().space().0;
		let mut recv = Receiving::replace(state, early.target, &early.roots, &early.parts).unwrap();
		assert!(recv.file.space().0 < used);
		put_some(&mut recv, &early, &mut rng, usize::MAX);
		let state = recv.finish(2).unwrap();
		holds(&state, &early);
		let image = state.file().backend().image(Lost::All);
		let Opened::State(again) = open(MemBackend::from_image(image), 2).unwrap() else {
			panic!("a state");
		};
		again.wait_ready().unwrap();
		assert_eq!(again.file().space(), state.file().space());
	}

	/// How fast a state of a million outputs is taken in pieces on a real
	/// file, and a block of thirty thousand spends and as many outputs
	/// applied to it and undone. In release:
	///
	/// ```text
	/// PAGESTATE_DIR=... cargo test --release --lib pagereceive_measure -- --ignored --nocapture
	/// ```
	#[test]
	#[ignore = "a measure, on a real file, to be run in release"]
	fn pagereceive_measure() {
		use crate::backend::FileBackend;
		use crate::hash::Domain;
		use crate::pagestate::PIECE;
		use crate::sparse::{self, Empty};
		use crate::testing::{Removed, scratch};
		use std::time::Instant;
		let dir = std::env::var_os("PAGESTATE_DIR")
			.map(|d| std::path::PathBuf::from(d).join("pagereceive_measure"))
			.unwrap_or_else(|| scratch("pagereceive_measure"));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let _removed = Removed(dir.clone());
		let n = 1_000_000u64;
		let mut rng = Rng::new(0x3ea5);
		let records: Vec<(u64, Record)> = (0..n)
			.map(|p| {
				let record = Record {
					commitment: digest(&mut rng),
					memo: [p as u8; 20],
					amount: if p % 50 == 0 { 0 } else { 1 + p % 9000 },
					made: 1 + (p / 100_000) as u32,
				};
				(p, record)
			})
			.collect();
		let pieces: Vec<(u32, &[(u64, Record)])> = records
			.chunks(1 << PIECE)
			.enumerate()
			.map(|(i, chunk)| (i as u32, chunk))
			.collect();
		let empty = Empty::of(Domain::Outputs);
		let roots: Vec<Digest> = pieces
			.iter()
			.map(|(_, chunk)| {
				let mut leaves: Vec<(u128, Digest)> = chunk
					.iter()
					.map(|(p, r)| (u128::from(*p), r.leaf()))
					.collect();
				sparse::root(empty, 0, PIECE, &mut leaves)
			})
			.collect();
		let mut lowest: Vec<(u128, Digest)> = roots
			.iter()
			.enumerate()
			.map(|(i, r)| (i as u128, *r))
			.collect();
		let target = Target {
			height: 10,
			id: [10; 32],
			next: n,
			outputs: sparse::root(empty, PIECE, 41, &mut lowest),
			names: *Empty::of(Domain::Names).at(128),
		};
		let backend = FileBackend::open(&dir.join("state")).unwrap();
		let began = Instant::now();
		let mut recv = Receiving::create(backend, target, &roots, &[]).unwrap();
		for batch in pieces.chunks(64) {
			recv.put_pieces(batch).unwrap();
		}
		let took = began.elapsed();
		let state = recv.finish(crate::chain::UNDO).unwrap();
		eprintln!(
			"received {n} outputs in {took:?}: {:.0} outputs/s; {} bytes",
			n as f64 / took.as_secs_f64(),
			state.file().space().1 * crate::pagefile::UNIT as u64
		);
		let mut live: Vec<u64> = (0..n).collect();
		let mut spent = Vec::new();
		for _ in 0..30_000 {
			let at = rng.next_u64() as usize % live.len();
			spent.push(live.swap_remove(at));
		}
		spent.sort_unstable();
		let made: Vec<(u64, Record)> = (0..30_000u64)
			.map(|i| {
				let record = Record {
					commitment: digest(&mut rng),
					memo: [i as u8; 20],
					amount: 1 + i,
					made: 11,
				};
				(n + i, record)
			})
			.collect();
		let block = Block {
			height: 11,
			id: [11; 32],
			before: [10; 32],
			spent,
			made,
			named: Vec::new(),
		};
		let began = Instant::now();
		state.apply(&block.change()).unwrap();
		let applied = began.elapsed();
		let began = Instant::now();
		state.undo().unwrap();
		let undone = began.elapsed();
		eprintln!(
			"a block of 30000 spends and 30000 outputs applied in {applied:?}, undone in {undone:?}"
		);
		assert_eq!(state.roots().0, target.outputs);
	}

	/// Power lost at any write of a batch of pieces put: what is opened
	/// after has it all or none of it, and is gone on with to the end.
	#[test]
	fn pagereceive_crash_anywhere() {
		let mut rng = Rng::new(0x7ec2);
		let (_, handed) = source(&mut rng, 0, 20);
		let t = handed.target;
		let mut recv =
			Receiving::create(MemBackend::new(), t, &handed.roots, &handed.parts).unwrap();
		put_some(&mut recv, &handed, &mut rng, 1);
		let base = recv.file.backend().image(Lost::All);
		let missing: BTreeSet<u32> = recv.missing().into_iter().collect();
		let batch: Vec<u32> = missing.iter().take(2).copied().collect();
		let pieces: Vec<(u32, &[(u64, Record)])> = batch
			.iter()
			.map(|p| (*p, &handed.pieces.iter().find(|h| h.0 == *p).unwrap().1[..]))
			.collect();
		let opened = |image: Vec<u8>| {
			let Opened::Receiving(mut recv) = open(MemBackend::from_image(image), 4).unwrap()
			else {
				panic!("a receiving");
			};
			recv.want(t, &handed.roots, &handed.parts).unwrap();
			recv
		};
		let mut recv = opened(base.clone());
		let ops = recv.file.backend().ops();
		recv.put_pieces(&pieces).unwrap();
		let ops = recv.file.backend().ops() - ops;
		let mut seen = [0; 2];
		for crash in 1..=ops {
			let mut recv = opened(base.clone());
			recv.file.backend().crash_at(crash);
			assert!(recv.put_pieces(&pieces).is_err());
			for (k, lost) in [Lost::All, Lost::None, Lost::Some(crash)]
				.into_iter()
				.enumerate()
			{
				let mut again = opened(recv.file.backend().image(lost));
				let now: BTreeSet<u32> = again.missing().into_iter().collect();
				let took = now.len() < missing.len();
				seen[took as usize] += 1;
				match took {
					true => assert_eq!(now, &missing - &batch.iter().copied().collect()),
					false => assert_eq!(now, missing),
				}
				if k == 1 || crash == ops {
					put_some(&mut again, &handed, &mut rng, usize::MAX);
					holds(&again.finish(4).unwrap(), &handed);
				}
			}
		}
		assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");
	}
}
