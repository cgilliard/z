//! The cells of the store that are free, which are listed in the store
//! itself and not in memory: however many runs of cells are free, the
//! node keeps no more of the lists in mind than a little of each.
//!
//! A run of cells that is free is in the list of the runs of its length,
//! and every run of a list is of the one length. There is a list for
//! each length up to 32 cells, as most of what is kept is of such lengths
//! and is taken and given up over and over. A longer run is made up to
//! one of four lengths in each doubling: 40, 48, 56 and 64 cells, then
//! 80, 96, 112 and 128, and so on, so that it takes up to a quarter more
//! than it needs, and an eighth more on the whole. In return, a run that
//! is given up is the very thing for the next of its length: no run is
//! ever cut up, and so none is left in pieces too short to be of use.
//! Runs that touch are not made one, and the file is not made shorter
//! when the cells at its end are free.
//!
//! A list is a chain of blocks, each of 16 cells: a block has some of
//! the runs and the cell of the next block. The first block of each list
//! is in the head block, which the meta has the cell of, with how many
//! cells are free in all.
//!
//! ```text
//!   the head block               a block of a list
//!   0  kind (3)        1         0  kind (4)       1
//!   1  (zeros)         7         1  list           1
//!   8  free cells      8         2  runs           2
//!  16  cells of lists  8         4  (zeros)        4
//!  24  first block     8 each    8  next block     8
//!      checksum       32        16  the runs       8 each: first cell
//!                                   checksum      32
//! ```
//!
//! The blocks are never written over while a commit has them: a
//! transaction that takes from a list, or adds to one, writes the first
//! of its blocks anew, in cells that are free, with the rest of the chain
//! after it as it was, and the block that it takes the place of is given
//! up with whatever else the transaction gives up. So the lists of the
//! commit in force are whole whatever becomes of the transaction, as the
//! rest of the store is. What is in a cell that is free does not matter:
//! nothing of the lists is kept in the free cells themselves, which may
//! be written over before the commit that takes them is made.

use crate::blake3;
use crate::error::Error;
use crate::store::{CELL_LEN, FIRST_CELL, corrupt, read_cells};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;

/// How many cells a block of the lists is: the head block, and each
/// block of a list.
pub(crate) const BLOCK_CELLS: u64 = 16;
const BLOCK_LEN: usize = BLOCK_CELLS as usize * CELL_LEN;

/// The lengths that have each a list of their own: 1 to this many cells.
const EXACT: usize = 32;
/// How many lengths there are in each doubling above that.
const STEPS: usize = 4;
/// How many doublings there are lists for: as many as the head block has
/// room for the lists of.
const DOUBLINGS: usize = 22;
/// How many lists there are.
const LISTS: usize = EXACT + STEPS * DOUBLINGS;
/// The longest run that there is: 8 gibibytes, in cells of 64 bytes.
pub(crate) const MOST_CELLS: u64 = 1 << (5 + DOUBLINGS);

const HEAD_KIND: u8 = 3;
const CHUNK_KIND: u8 = 4;
/// Where the cells of the first blocks begin in the head block.
const HEADS_AT: usize = 24;
/// Where the runs begin in a block of a list.
const RUNS_AT: usize = 16;
/// How many runs a block of a list has room for.
const ROOM: usize = (BLOCK_LEN - RUNS_AT - blake3::OUT_LEN) / 8;
/// The key of the checksum of a block.
const CHECKSUM_KEY: &[u8; blake3::KEY_LEN] = b"tabminer store free checksum key";

/// A run of cells: the first of them, and how many.
pub(crate) type Run = (u64, u64);

/// How many cells each run of the list `list` is.
fn cells_of(list: usize) -> u64 {
	match list.checked_sub(EXACT) {
		None => list as u64 + 1,
		Some(above) => (5 + (above % STEPS) as u64) << (above / STEPS + 3),
	}
}

/// Which list a run for `cells` cells is in: that of the least length
/// that is as many. `cells` is no more than the longest run.
fn list_of(cells: u64) -> usize {
	if cells <= EXACT as u64 {
		return cells as usize - 1;
	}
	// The doubling that it is in, which begins after `1 << power`, and
	// which of the lengths of that doubling it comes up to.
	let power = (cells - 1).ilog2() as usize;
	let step = (cells - (1 << power)).div_ceil(1 << (power - 2)) as usize;
	EXACT + (power - 5) * STEPS + step - 1
}

/// How many cells the run is that is taken for `cells` cells: none if
/// that is more than the longest run.
pub(crate) fn rounded(cells: u64) -> Option<u64> {
	match cells <= MOST_CELLS {
		true => Some(cells_of(list_of(cells))),
		false => None,
	}
}

/// The block of the list `list` that has `runs`, and after which the
/// block at `next` comes.
fn encode_chunk(list: usize, runs: &[Run], next: u64) -> Vec<u8> {
	let mut bytes = Vec::with_capacity(BLOCK_LEN);
	bytes.extend_from_slice(&[CHUNK_KIND, list as u8]);
	bytes.extend_from_slice(&(runs.len() as u16).to_be_bytes());
	bytes.extend_from_slice(&[0; 4]);
	bytes.extend_from_slice(&next.to_be_bytes());
	for &(cell, _) in runs {
		bytes.extend_from_slice(&cell.to_be_bytes());
	}
	let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes);
	bytes.extend_from_slice(&checksum);
	bytes.resize(BLOCK_LEN, 0);
	bytes
}

/// The runs of the block of the list `list` that is at `cell`, and the
/// cell of the block after it. `end` is the cell after the last of the
/// store.
fn read_chunk(file: &File, end: u64, list: usize, cell: u64) -> Result<(Vec<Run>, u64), Error> {
	let mut bytes = vec![0; BLOCK_LEN];
	read_cells(file, end, cell, &mut bytes)?;
	let count = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
	if bytes[0] != CHUNK_KIND || bytes[1] as usize != list || count > ROOM {
		return Err(corrupt());
	}
	let runs_end = RUNS_AT + count * 8;
	let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..runs_end]);
	if bytes[runs_end..runs_end + blake3::OUT_LEN] != checksum {
		return Err(corrupt());
	}
	let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
	let next = u64_at(8);
	let mut runs = Vec::with_capacity(count);
	let cells = cells_of(list);
	for at in (RUNS_AT..runs_end).step_by(8) {
		let first = u64_at(at);
		// What a commit wrote is a run of cells of the store.
		let within = first >= FIRST_CELL && first.checked_add(cells).is_some_and(|to| to <= end);
		if !within {
			return Err(corrupt());
		}
		runs.push((first, cells));
	}
	Ok((runs, next))
}

/// What is known of one list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct List {
	/// The runs that are had in mind, and may be taken.
	loaded: Vec<Run>,
	/// The blocks that the store has those runs in, with the runs of
	/// this list that are kept for snapshots: the first blocks of the
	/// chain.
	blocks: Vec<u64>,
	/// The block of the chain after those, of which no more is known
	/// until it is read: 0 with none.
	next: u64,
}

impl List {
	/// The first block of the list, as the head block has it.
	fn first(&self) -> u64 {
		self.blocks.first().copied().unwrap_or(self.next)
	}
}

/// The lists as of one commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lists {
	/// The cell of the head block: 0 with nothing free.
	pub head: u64,
	lists: Vec<List>,
	/// How many cells are free.
	pub free_cells: u64,
	/// How many cells the blocks of the lists are, with the head block.
	pub list_cells: u64,
}

impl Lists {
	/// The lists of a store with nothing free.
	fn none() -> Lists {
		Lists {
			head: 0,
			lists: vec![List::default(); LISTS],
			free_cells: 0,
			list_cells: 0,
		}
	}

	/// The lists that the head block at `head` has, in a store that ends
	/// at the cell `end`. No more than the head block is read.
	pub fn open(file: &File, head: u64, end: u64) -> Result<Lists, Error> {
		let mut lists = Lists::none();
		if head == 0 {
			return Ok(lists);
		}
		let mut bytes = vec![0; BLOCK_LEN];
		read_cells(file, end, head, &mut bytes)?;
		let heads_end = HEADS_AT + 8 * LISTS;
		let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..heads_end]);
		if bytes[0] != HEAD_KIND || bytes[heads_end..heads_end + blake3::OUT_LEN] != checksum {
			return Err(corrupt());
		}
		let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
		lists.head = head;
		lists.free_cells = u64_at(8);
		lists.list_cells = u64_at(16);
		for (n, list) in lists.lists.iter_mut().enumerate() {
			list.next = u64_at(HEADS_AT + 8 * n);
		}
		Ok(lists)
	}

	/// The head block of these lists.
	fn encode(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(BLOCK_LEN);
		bytes.extend_from_slice(&[HEAD_KIND, 0, 0, 0, 0, 0, 0, 0]);
		bytes.extend_from_slice(&self.free_cells.to_be_bytes());
		bytes.extend_from_slice(&self.list_cells.to_be_bytes());
		for list in &self.lists {
			bytes.extend_from_slice(&list.first().to_be_bytes());
		}
		let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes);
		bytes.extend_from_slice(&checksum);
		bytes.resize(BLOCK_LEN, 0);
		bytes
	}

	/// How many runs are had in mind, of all the lists.
	#[cfg(test)]
	pub fn in_mind(&self) -> usize {
		self.lists.iter().map(|list| list.loaded.len()).sum()
	}

	/// Makes the run of `cells` cells that begins at `cell` one that may
	/// be taken: it was kept for a snapshot, which is no more. The store
	/// has it in its list already.
	pub fn release(&mut self, cell: u64, cells: u64) {
		self.lists[list_of(cells)].loaded.push((cell, cells));
	}

	/// Every run that is free, and the cell of every block of the lists,
	/// as the store has them: all the chains are read, to their ends,
	/// which is to have all of the lists in mind at once. It is for the
	/// checking of a store, and is not done as the node runs.
	pub fn walk(file: &File, head: u64, end: u64) -> Result<(Vec<Run>, Vec<u64>), Error> {
		let (mut runs, mut blocks) = (Vec::new(), Vec::new());
		let lists = Lists::open(file, head, end)?;
		if head != 0 {
			blocks.push(head);
		}
		for (n, list) in lists.lists.iter().enumerate() {
			let mut next = list.next;
			while next != 0 {
				// A chain that comes round to itself has no end.
				if blocks.len() as u64 > end {
					return Err(corrupt());
				}
				blocks.push(next);
				let (more, after) = read_chunk(file, end, n, next)?;
				runs.extend(more);
				next = after;
			}
		}
		Ok((runs, blocks))
	}
}

/// What a transaction has done to the lists, which is put in the store
/// when it commits and is nothing if it does not.
#[derive(Default)]
pub(crate) struct Changes {
	/// The lists that the transaction has had to do with, as it has
	/// them: each begins as the store has it.
	lists: BTreeMap<usize, List>,
	/// Those of them that are no longer as the store has them.
	changed: BTreeSet<usize>,
	/// The runs given up that the commit in force still uses, which are
	/// free only once the transaction is committed.
	freed: Vec<Run>,
	/// The first cells of those runs: none is given up twice.
	freed_at: BTreeSet<u64>,
	/// How many cells were taken from the lists, and how many put in
	/// them that may be taken again at once.
	taken: u64,
	given: u64,
}

/// What a transaction that commits is to write for the lists, and what
/// the lists are when it has.
pub(crate) struct Flushed {
	/// The blocks to write: the cell of each, and what is in it.
	pub writes: Vec<(u64, Vec<u8>)>,
	/// The lists as they are once the commit is made.
	pub lists: Lists,
	/// The runs that are free once the commit is made but may not be
	/// taken while there is a snapshot from before it.
	pub held: Vec<Run>,
}

impl Changes {
	/// The list `n`, as the transaction has it.
	fn list(&mut self, of: &Lists, n: usize) -> &mut List {
		self.lists.entry(n).or_insert_with(|| of.lists[n].clone())
	}

	/// Reads the next block of the list `n`, if there is one that has
	/// not been read, and has its runs in mind. Returns the cell of the
	/// block that was read. A block that the list has had already, or
	/// that the transaction has given up, is not one that a commit put
	/// after the others: the chain comes round to itself, and would have
	/// no end, or would have its runs taken twice.
	fn load(&mut self, of: &Lists, file: &File, end: u64, n: usize) -> Result<Option<u64>, Error> {
		let list = self.list(of, n);
		if list.next == 0 {
			return Ok(None);
		}
		let block = list.next;
		if list.blocks.contains(&block) || self.freed_at.contains(&block) {
			return Err(corrupt());
		}
		let (runs, next) = read_chunk(file, end, n, block)?;
		let list = self.list(of, n);
		list.loaded.extend(runs);
		list.blocks.push(block);
		list.next = next;
		Ok(Some(block))
	}

	/// Takes a run of `cells` cells from the lists `of`, if there is one
	/// to be had, and returns the first cell of it. `cells` is the
	/// length of a list, as every run that is taken is. `end` is the
	/// cell after the last that the commit in force has.
	pub fn take(
		&mut self,
		of: &Lists,
		file: &File,
		end: u64,
		cells: u64,
	) -> Result<Option<u64>, Error> {
		let n = list_of(cells);
		// A block may have no runs, with runs in the block after it.
		while self.list(of, n).loaded.is_empty() && self.load(of, file, end, n)?.is_some() {}
		match self.list(of, n).loaded.pop() {
			Some((cell, cells)) => {
				self.changed.insert(n);
				self.taken += cells;
				Ok(Some(cell))
			}
			None => Ok(None),
		}
	}

	/// Puts in its list the run of `cells` cells that begins at `cell`,
	/// which no commit uses: it may be taken again at once.
	pub fn give(&mut self, of: &Lists, cell: u64, cells: u64) {
		let n = list_of(cells);
		self.list(of, n).loaded.push((cell, cells));
		self.changed.insert(n);
		self.given += cells;
	}

	/// Gives up the run of `cells` cells that begins at `cell`, which the
	/// commit in force uses: it is free once the transaction is
	/// committed, and not before.
	pub fn free(&mut self, cell: u64, cells: u64) {
		assert!(cells > 0, "a run of no cells");
		assert!(self.freed_at.insert(cell), "cells freed that are free");
		self.freed.push((cell, cells));
	}

	/// The runs given up that the commit in force still uses.
	pub fn freed(&self) -> &[Run] {
		&self.freed
	}

	/// Whether the transaction has done nothing to the lists.
	pub fn is_empty(&self) -> bool {
		self.changed.is_empty() && self.freed.is_empty()
	}

	/// A block of cells for the lists themselves: taken from the list
	/// that blocks are in, which is where the blocks that were given up
	/// before now are, and from the end of the store, which is `end`, if
	/// that list has none.
	fn block(
		&mut self,
		of: &Lists,
		file: &File,
		committed: u64,
		end: &mut u64,
	) -> Result<u64, Error> {
		let n = list_of(BLOCK_CELLS);
		loop {
			if let Some((cell, _)) = self.list(of, n).loaded.pop() {
				self.taken += BLOCK_CELLS;
				return Ok(cell);
			}
			// The block that is read is itself given up: the list is
			// written anew.
			match self.load(of, file, committed, n)? {
				Some(_) => self.give_up_blocks(of, n),
				None => {
					let cell = *end;
					*end += BLOCK_CELLS;
					return Ok(cell);
				}
			}
		}
	}

	/// Gives up the blocks that the store has the first of the list `n`
	/// in, which is to be written anew.
	fn give_up_blocks(&mut self, of: &Lists, n: usize) {
		for block in std::mem::take(&mut self.list(of, n).blocks) {
			self.free(block, BLOCK_CELLS);
		}
	}

	/// Works out what is to be written for the transaction to commit, and
	/// what the lists are when it has. `held` are the runs that are free
	/// and kept for snapshots, each with the number of the commit that
	/// gave it up before it. `committed` is the cell after the last that
	/// the commit in force has, and `end` the cell after the last that
	/// the transaction has, which is moved on if the blocks of the lists
	/// are put after it. With `alone` there is nothing that reads the
	/// store but the thread that writes it, and what the transaction
	/// gave up may be taken as soon as it is committed.
	pub fn flush(
		mut self,
		of: &Lists,
		held: &[(u64, u64, u64)],
		file: &File,
		committed: u64,
		end: &mut u64,
		alone: bool,
	) -> Result<Flushed, Error> {
		let blocks = list_of(BLOCK_CELLS);
		// The lists that are written anew: those that the transaction
		// changed, those that what it gave up goes in, and the list
		// that blocks are in, as blocks are given up in doing it.
		let mut anew = self.changed.clone();
		anew.extend(self.freed.iter().map(|&(_, cells)| list_of(cells)));
		anew.insert(blocks);
		let was = (self.freed.len(), of.head != 0);
		if of.head != 0 {
			self.free(of.head, BLOCK_CELLS);
		}
		for &n in &anew {
			// The first block of a list is read before the list is
			// added to, so that what is added goes in with what the
			// block has, and a list is not many blocks with a few runs
			// in each.
			if self.list(of, n).blocks.is_empty() {
				self.load(of, file, committed, n)?;
			}
			self.give_up_blocks(of, n);
		}
		// With nothing free, there are no lists.
		let nothing = self.freed.is_empty()
			&& self.lists.values().all(|list| list.loaded.is_empty())
			&& of.lists.iter().all(|list| list.first() == 0)
			&& held.is_empty();
		if nothing {
			return Ok(Flushed {
				writes: Vec::new(),
				lists: Lists::none(),
				held: Vec::new(),
			});
		}
		debug_assert!(was.1 || was.0 > 0 || !self.changed.is_empty());

		// The runs of the list `n` that are not to be taken yet.
		let kept = |changes: &Changes, n: usize| -> Vec<Run> {
			let held = held.iter().map(|&(_, cell, cells)| (cell, cells));
			let freed = changes.freed.iter().copied();
			held.chain(freed)
				.filter(|&(_, cells)| list_of(cells) == n)
				.collect()
		};
		// How many blocks the list `n` is to be written in.
		let needs = |changes: &mut Changes, n: usize| -> usize {
			let runs = changes.list(of, n).loaded.len() + kept(changes, n).len();
			runs.div_ceil(ROOM)
		};
		// The cells for the blocks: of the head block, of each list but
		// the one that blocks are in, and then of that one, which has
		// fewer runs with each block that is taken from it.
		let head = self.block(of, file, committed, end)?;
		let mut cells: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
		for &n in anew.iter().filter(|&&n| n != blocks) {
			for _ in 0..needs(&mut self, n) {
				let block = self.block(of, file, committed, end)?;
				cells.entry(n).or_default().push(block);
			}
		}
		let mut own = Vec::new();
		while own.len() < needs(&mut self, blocks) {
			own.push(self.block(of, file, committed, end)?);
		}
		cells.insert(blocks, own);

		let mut lists = of.clone();
		let mut writes = Vec::new();
		let mut written = 0;
		for &n in &anew {
			let list = self.list(of, n).clone();
			let kept = kept(&self, n);
			let cells = cells.remove(&n).unwrap_or_default();
			written += cells.len() as u64;
			// With nothing that reads the store but this thread, what was
			// kept back may be taken with the rest.
			let (mut loaded, kept) = match alone {
				true => (
					list.loaded.iter().chain(&kept).copied().collect(),
					Vec::new(),
				),
				false => (list.loaded, kept),
			};
			// How many runs each block has. The first block has what does
			// not fill a block, and the rest are full: it is the first
			// that is added to, and taken from, when the list is next
			// changed. The list that blocks are in may have a block more
			// than its runs fill, as each block that is taken for it is a
			// run the fewer in it: the first block then has few runs, or
			// none.
			let mut left = loaded.len() + kept.len();
			let first = left.saturating_sub(ROOM * cells.len().saturating_sub(1));
			let mut lens = Vec::with_capacity(cells.len());
			for i in 0..cells.len() {
				let len = if i == 0 { first } else { ROOM.min(left) };
				lens.push(len);
				left -= len;
			}
			assert_eq!(left, 0, "runs that are in no block");
			// No more of the list is had in mind than its first block,
			// and the blocks after it that it takes to have all the runs
			// that are kept back: the blocks those are in are known, so
			// that they are written with the list when it is next
			// written, and are taken when they may be. The runs that may
			// be taken and are not in those blocks are in the blocks
			// after them, and are not had in mind until those are read.
			let mut known = cells.len().min(1);
			let mut within = lens.first().copied().unwrap_or(0);
			while within < kept.len() {
				within += lens[known];
				known += 1;
			}
			let rest = loaded.split_off(within - kept.len());
			let runs: Vec<Run> = loaded.iter().chain(&kept).chain(&rest).copied().collect();
			let mut at = 0;
			for (i, &cell) in cells.iter().enumerate() {
				let next = cells.get(i + 1).copied().unwrap_or(list.next);
				writes.push((cell, encode_chunk(n, &runs[at..at + lens[i]], next)));
				at += lens[i];
			}
			lists.lists[n] = List {
				loaded,
				next: cells.get(known).copied().unwrap_or(list.next),
				blocks: cells[..known].to_vec(),
			};
		}
		let given_up: u64 = self.freed.iter().map(|&(_, cells)| cells).sum();
		let old = self.freed.len() - was.0;
		lists.head = head;
		// The counts are as the head block had them, which may not be
		// what a commit wrote: they are not taken on trust.
		let free_cells = of.free_cells.checked_add(self.given + given_up);
		let free_cells = free_cells.and_then(|cells| cells.checked_sub(self.taken));
		lists.free_cells = free_cells.ok_or_else(corrupt)?;
		let list_cells = of.list_cells.checked_sub(old as u64 * BLOCK_CELLS);
		let list_cells =
			list_cells.and_then(|cells| cells.checked_add((written + 1) * BLOCK_CELLS));
		lists.list_cells = list_cells.ok_or_else(corrupt)?;
		writes.push((head, lists.encode()));
		Ok(Flushed {
			writes,
			lists,
			held: if alone { Vec::new() } else { self.freed },
		})
	}
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::free::{
		BLOCK_CELLS, BLOCK_LEN, Changes, EXACT, HEADS_AT, LISTS, Lists, MOST_CELLS, ROOM, cells_of,
		encode_chunk, list_of, rounded,
	};
	use crate::platform::FileExt;
	use crate::store::{CELL_LEN, FIRST_CELL};
	use std::fs::{self, File};
	use std::path::PathBuf;

	/// A file of `blocks`, each the block of a list at its cell, with
	/// zeros between them; and the cell after the last of it.
	fn file_of(test: &str, blocks: &[(u64, Vec<u8>)]) -> (PathBuf, File, u64) {
		let dir = crate::testing::scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let file = File::options()
			.read(true)
			.write(true)
			.create_new(true)
			.open(dir.join("cells"))
			.unwrap();
		let end = FIRST_CELL + 8 * BLOCK_CELLS;
		file.set_len(end * CELL_LEN as u64).unwrap();
		for (cell, bytes) in blocks {
			file.write_all_at(bytes, cell * CELL_LEN as u64).unwrap();
		}
		(dir, file, end)
	}

	#[test]
	fn free_list_of() {
		// A list for each length up to 32 cells.
		for cells in 1..=32u64 {
			assert_eq!(list_of(cells), cells as usize - 1);
			assert_eq!(cells_of(cells as usize - 1), cells);
			assert_eq!(rounded(cells), Some(cells));
		}
		// And above that, four in each doubling.
		let lens: Vec<u64> = (EXACT..EXACT + 9).map(cells_of).collect();
		assert_eq!(lens, [40, 48, 56, 64, 80, 96, 112, 128, 160]);
		assert_eq!((list_of(33), list_of(40), list_of(41)), (32, 32, 33));
		assert_eq!((list_of(64), list_of(65), list_of(80)), (35, 36, 36));
		assert_eq!(cells_of(LISTS - 1), MOST_CELLS);
		assert_eq!(list_of(MOST_CELLS), LISTS - 1);
		assert_eq!(rounded(MOST_CELLS), Some(MOST_CELLS));
		assert_eq!(rounded(MOST_CELLS + 1), None);

		// Each list is of a length greater than the one before it, and
		// a run is in the list of the least length that is as many
		// cells as it is: no more than a quarter more.
		for list in 1..LISTS {
			let (cells, before) = (cells_of(list), cells_of(list - 1));
			assert!(cells > before);
			assert_eq!(list_of(cells), list);
			assert_eq!(list_of(before + 1), list);
			assert!(cells <= (before + 1) + (before + 1) / 4, "{}", cells);
		}
	}

	#[test]
	fn free_block_room() {
		assert_eq!(ROOM, 122);
		// A block that is full is a block and no more.
		let runs = vec![(200, 96); ROOM];
		let bytes = encode_chunk(37, &runs, 7);
		assert_eq!(bytes.len(), BLOCK_LEN);
		assert_eq!(bytes[..4], [4, 37, 0, 122]);
		assert_eq!(bytes[8..16], 7u64.to_be_bytes());
		assert_eq!(bytes[16..24], 200u64.to_be_bytes());
		// The head block has room for the first block of every list.
		const { assert!(HEADS_AT + 8 * LISTS + 32 <= BLOCK_LEN) };
	}

	/// A chain of blocks that comes round to itself is found to, and is
	/// not followed for ever, nor are its runs taken twice.
	#[test]
	fn free_chain_comes_round() {
		let (a, b) = (FIRST_CELL, FIRST_CELL + BLOCK_CELLS);
		let run = FIRST_CELL + 4 * BLOCK_CELLS;
		let corrupt = Some(Code::StoreCorrupt);

		// Two blocks with no runs, each after the other.
		let blocks = [(a, encode_chunk(0, &[], b)), (b, encode_chunk(0, &[], a))];
		let (dir, file, end) = file_of("free_chain_comes_round", &blocks);
		let mut lists = Lists::none();
		lists.lists[0].next = a;
		let mut changes = Changes::default();
		let taken = changes.take(&lists, &file, end, 1);
		assert_eq!(taken.err().map(|err| err.code()), corrupt);

		// A block with a run, which is after itself: the run is taken
		// once.
		file.write_all_at(&encode_chunk(0, &[(run, 1)], a), a * CELL_LEN as u64)
			.unwrap();
		let mut changes = Changes::default();
		assert_eq!(changes.take(&lists, &file, end, 1).unwrap(), Some(run));
		let taken = changes.take(&lists, &file, end, 1);
		assert_eq!(taken.err().map(|err| err.code()), corrupt);

		// The same of the list that blocks are in, which is read when
		// the lists are written, and its blocks given up as they are.
		let of_blocks = list_of(BLOCK_CELLS);
		file.write_all_at(&encode_chunk(of_blocks, &[], a), a * CELL_LEN as u64)
			.unwrap();
		let mut lists = Lists::none();
		lists.lists[of_blocks].next = a;
		lists.list_cells = BLOCK_CELLS;
		let mut changes = Changes::default();
		changes.free(run, 1);
		let mut after = end;
		let flushed = changes.flush(&lists, &[], &file, end, &mut after, false);
		assert_eq!(flushed.err().map(|err| err.code()), corrupt);
		let _ = fs::remove_dir_all(&dir);
	}

	/// Counts in the head block that are not what a commit wrote are
	/// found to be so, when the lists are written anew.
	#[test]
	fn free_counts_are_checked() {
		let a = FIRST_CELL;
		let run = FIRST_CELL + 4 * BLOCK_CELLS;
		let blocks = [(a, encode_chunk(0, &[(run, 1)], 0))];
		let (dir, file, end) = file_of("free_counts_are_checked", &blocks);
		let flush = |free_cells: u64, list_cells: u64| {
			let mut lists = Lists::none();
			lists.lists[0].next = a;
			lists.free_cells = free_cells;
			lists.list_cells = list_cells;
			let mut changes = Changes::default();
			assert_eq!(changes.take(&lists, &file, end, 1).unwrap(), Some(run));
			let mut after = end;
			let flushed = changes.flush(&lists, &[], &file, end, &mut after, false);
			flushed.map(|flushed| (flushed.lists.free_cells, flushed.lists.list_cells))
		};
		// As a commit has them: the run is taken, the block that it was
		// in is free, and the lists are the head block and the block
		// that has that one.
		let sound = flush(1, BLOCK_CELLS).unwrap();
		assert_eq!(sound, (BLOCK_CELLS, 2 * BLOCK_CELLS));
		let corrupt = Some(Code::StoreCorrupt);
		// Fewer cells of blocks than the block that is given up.
		let short = flush(1, BLOCK_CELLS - 1);
		assert_eq!(short.err().map(|err| err.code()), corrupt);
		// More cells free than can be counted with those given up.
		let long = flush(u64::MAX, BLOCK_CELLS);
		assert_eq!(long.err().map(|err| err.code()), corrupt);
		let _ = fs::remove_dir_all(&dir);
	}
}
