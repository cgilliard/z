//! The store: one file that holds all that the node keeps, changed in
//! transactions that are wholly done or not done at all.
//!
//! The file is a header and then cells of 64 bytes, numbered from the start
//! of the file. Whatever is kept takes a run of cells. The header has room
//! for two metas, and a meta tells where everything is: how many cells are
//! in use, and where the root of the trie and the list of free cells are.
//!
//! A transaction writes only to cells that the meta in force does not use.
//! To commit, those cells are synced to the disk, and then a new meta is
//! written over the older of the two and synced in its turn. Until that
//! last write is whole the meta in force is the one from before, with all
//! it points to untouched, so a crash at any moment leaves the store as the
//! last commit made it. The two metas are 4 KiB apart, so that a write of
//! one that is cut short cannot harm the other.
//!
//! What is kept is in tables, each with a name, and each a trie of keys
//! and values (see `trie`) with a hash of its own. The roots of the tables
//! are themselves in a trie, by their names, and the root of that one is in
//! the meta. A transaction may change any number of tables, and they are
//! changed together or not at all.
//!
//! Cells that are given up are used again. The runs of cells that are free
//! are listed in a block of cells of their own, written anew by each commit
//! that changes them, and the meta has where it is. A run that the commit
//! in force still uses is not free until the next commit is: only then is
//! there no meta that could be fallen back to and need it. Free cells at
//! the end of the file are given back to the disk.

use crate::blake3;
use crate::error::Error;
use crate::trie::{self, MAX_KEY_LEN, Root, Verified};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// The length of a cell, in bytes.
pub const CELL_LEN: usize = 64;
/// The first cell after the header. Cell 0 is never one that holds
/// anything, and so stands for "none".
pub const FIRST_CELL: u64 = HEADER_LEN / CELL_LEN as u64;

/// What a meta begins with.
const MAGIC: [u8; 8] = *b"tabstore";
/// The version of the layout of the file.
const VERSION: u32 = 1;
const META_LEN: usize = 128;
/// How far apart the two metas are: at least a sector of any disk.
const META_SPACING: u64 = 4096;
const HEADER_LEN: u64 = 2 * META_SPACING;
/// The key of the checksum of a meta.
const CHECKSUM_KEY: &[u8; blake3::KEY_LEN] = b"tabminer store meta checksum key";
/// Where the checksum is in a meta: after all that it is of.
const CHECKSUM_AT: usize = META_LEN - blake3::OUT_LEN;

/// The state of the store as of one commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
	/// The number of the commit: one more with each.
	pub txn: u64,
	/// How many cells of the file are in use, the header among them. A new
	/// run of cells begins here.
	pub cells: u64,
	/// The first cell of the root of the trie, or 0 with nothing kept.
	pub root: u64,
	/// The hash of the root of the trie.
	pub root_hash: [u8; blake3::OUT_LEN],
	/// The first cell of the list of free cells, or 0 with none free.
	pub free: u64,
}

/// What is found where a meta should be.
enum Slot {
	Valid(Meta),
	/// A meta that is whole, but of a version this program does not know.
	Version(u32),
	Bad,
}

impl Meta {
	/// The meta of a store that has just been made.
	fn new() -> Self {
		Self {
			txn: 0,
			cells: FIRST_CELL,
			root: 0,
			root_hash: [0; blake3::OUT_LEN],
			free: 0,
		}
	}

	/// The meta as it is in the file. All numbers have their greatest byte
	/// first.
	///
	/// ```text
	///   0  magic       8
	///   8  version     4
	///  12  cell length 4
	///  16  txn         8
	///  24  cells       8
	///  32  root        8
	///  40  root hash  32
	///  72  free        8
	///  80  (zeros)    16
	///  96  checksum   32
	/// ```
	fn encode(&self) -> [u8; META_LEN] {
		let mut bytes = [0; META_LEN];
		bytes[0..8].copy_from_slice(&MAGIC);
		bytes[8..12].copy_from_slice(&VERSION.to_be_bytes());
		bytes[12..16].copy_from_slice(&(CELL_LEN as u32).to_be_bytes());
		bytes[16..24].copy_from_slice(&self.txn.to_be_bytes());
		bytes[24..32].copy_from_slice(&self.cells.to_be_bytes());
		bytes[32..40].copy_from_slice(&self.root.to_be_bytes());
		bytes[40..72].copy_from_slice(&self.root_hash);
		bytes[72..80].copy_from_slice(&self.free.to_be_bytes());
		let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..CHECKSUM_AT]);
		bytes[CHECKSUM_AT..].copy_from_slice(&checksum);
		bytes
	}

	fn decode(bytes: &[u8; META_LEN]) -> Slot {
		let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
		let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
		let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..CHECKSUM_AT]);
		if bytes[CHECKSUM_AT..] != checksum || bytes[0..8] != MAGIC {
			return Slot::Bad;
		}
		// The checksum holds, so the rest is as it was written: what is
		// not understood is another version, and not damage.
		if u32_at(8) != VERSION {
			return Slot::Version(u32_at(8));
		}
		if u32_at(12) != CELL_LEN as u32 {
			return Slot::Bad;
		}
		let mut root_hash = [0; blake3::OUT_LEN];
		root_hash.copy_from_slice(&bytes[40..72]);
		Slot::Valid(Self {
			txn: u64_at(16),
			cells: u64_at(24),
			root: u64_at(32),
			root_hash,
			free: u64_at(72),
		})
	}

	/// Where in the file the meta of commit `txn` goes: each commit takes
	/// the place of the one before the last.
	fn offset(txn: u64) -> u64 {
		(txn % 2) * META_SPACING
	}
}

/// How many cells hold `len` bytes.
pub fn cells_for(len: usize) -> u64 {
	len.div_ceil(CELL_LEN) as u64
}

/// What the block that lists the free cells begins with.
const FREE_KIND: u8 = 3;
const FREE_HEAD_LEN: usize = 16;
/// The length of a run in the list: its first cell, and how many.
const FREE_RUN_LEN: usize = 16;
/// The key of the checksum of the list of free cells.
const FREE_CHECKSUM_KEY: &[u8; blake3::KEY_LEN] = b"tabminer store free checksum key";

/// The length of the block that lists `runs` runs of free cells.
fn free_block_len(runs: usize) -> usize {
	FREE_HEAD_LEN + FREE_RUN_LEN * runs + blake3::OUT_LEN
}

/// The cells that are free: runs of them, no two of which touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Free {
	/// How long the run is that begins at each cell.
	by_start: BTreeMap<u64, u64>,
	/// The same runs, as length and first cell: the least run that is
	/// long enough is found here.
	by_len: BTreeSet<(u64, u64)>,
	/// How many cells are free in all.
	cells: u64,
}

impl Free {
	/// How many runs there are.
	fn len(&self) -> usize {
		self.by_start.len()
	}

	fn is_empty(&self) -> bool {
		self.by_start.is_empty()
	}

	/// The run that is last in the file.
	fn last(&self) -> Option<(u64, u64)> {
		self.by_start
			.last_key_value()
			.map(|(&cell, &cells)| (cell, cells))
	}

	fn add(&mut self, cell: u64, cells: u64) {
		self.by_start.insert(cell, cells);
		self.by_len.insert((cells, cell));
		self.cells += cells;
	}

	/// Takes out the run that begins at `cell`.
	fn remove(&mut self, cell: u64) {
		if let Some(cells) = self.by_start.remove(&cell) {
			self.by_len.remove(&(cells, cell));
			self.cells -= cells;
		}
	}

	/// Takes out every run that begins at `cell` or after it, and returns
	/// them, the last in the file first.
	fn remove_from(&mut self, cell: u64) -> Vec<(u64, u64)> {
		let mut runs = Vec::new();
		while let Some(run) = self.last().filter(|&(last, _)| last >= cell) {
			self.remove(run.0);
			runs.push(run);
		}
		runs
	}

	/// Takes the `cells` cells that begin at `cell`, which are free, out
	/// of the run they are in.
	fn carve(&mut self, cell: u64, cells: u64) {
		let run = self.by_start.range(..=cell).next_back();
		let Some((&start, &len)) = run else {
			panic!("cells taken that are not free");
		};
		assert!(cell + cells <= start + len, "cells taken that are not free");
		self.remove(start);
		if start < cell {
			self.add(start, cell - start);
		}
		if cell + cells < start + len {
			self.add(cell + cells, start + len - cell - cells);
		}
	}

	/// Makes the run of `cells` cells that begins at `cell` free, as one
	/// run with any that it touches.
	fn insert(&mut self, mut cell: u64, mut cells: u64) {
		if cells == 0 {
			return;
		}
		let before = self.by_start.range(..cell).next_back();
		if let Some((&start, &len)) = before {
			assert!(start + len <= cell, "cells freed that are free");
			if start + len == cell {
				self.remove(start);
				cell = start;
				cells += len;
			}
		}
		let after = self.by_start.range(cell..).next();
		if let Some((&start, &len)) = after {
			assert!(cell + cells <= start, "cells freed that are free");
			if cell + cells == start {
				self.remove(start);
				cells += len;
			}
		}
		self.add(cell, cells);
	}

	/// Takes `cells` cells from the least run that has as many, and
	/// returns the first of them.
	fn take(&mut self, cells: u64) -> Option<u64> {
		let &(len, cell) = self.by_len.range((cells, 0)..).next()?;
		self.remove(cell);
		if len > cells {
			self.add(cell + cells, len - cells);
		}
		Some(cell)
	}

	/// The block that lists these runs, which is `block_cells` cells long.
	///
	/// ```text
	///   0  kind (3)       1
	///   1  (zeros)        3
	///   4  runs           4
	///   8  block cells    4
	///  12  (zeros)        4
	///  16  the runs      16 each: first cell 8, cells 8
	///      checksum      32
	/// ```
	fn encode(&self, block_cells: u64) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(block_cells as usize * CELL_LEN);
		bytes.extend_from_slice(&[FREE_KIND, 0, 0, 0]);
		bytes.extend_from_slice(&(self.len() as u32).to_be_bytes());
		bytes.extend_from_slice(&(block_cells as u32).to_be_bytes());
		bytes.extend_from_slice(&[0; 4]);
		for (cell, cells) in &self.by_start {
			bytes.extend_from_slice(&cell.to_be_bytes());
			bytes.extend_from_slice(&cells.to_be_bytes());
		}
		let checksum = blake3::keyed_hash(FREE_CHECKSUM_KEY, &bytes);
		bytes.extend_from_slice(&checksum);
		bytes.resize(block_cells as usize * CELL_LEN, 0);
		bytes
	}

	/// The free cells that `meta` has the list of, and how many cells the
	/// block of the list is.
	fn load(file: &File, path: &Path, meta: &Meta) -> Result<(Free, u64), Error> {
		let mut free = Free::default();
		if meta.free == 0 {
			return Ok((free, 0));
		}
		let corrupt = || Error::StoreCorrupt(path.into());
		let mut bytes = vec![0; CELL_LEN];
		read_cells(file, path, meta.cells, meta.free, &mut bytes)?;
		let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
		let (runs, block_cells) = (u32_at(4) as usize, u32_at(8) as u64);
		let len = free_block_len(runs);
		let fits = block_cells >= cells_for(len) && meta.free + block_cells <= meta.cells;
		if bytes[0] != FREE_KIND || !fits {
			return Err(corrupt());
		}
		bytes.resize(len, 0);
		read_cells(file, path, meta.cells, meta.free, &mut bytes)?;
		let (list, checksum) = bytes.split_at(len - blake3::OUT_LEN);
		if blake3::keyed_hash(FREE_CHECKSUM_KEY, list) != checksum {
			return Err(corrupt());
		}
		// The runs are in the order of their cells, apart from each other
		// and from the block, and within the cells of the file.
		let mut floor = FIRST_CELL;
		for run in list[FREE_HEAD_LEN..].chunks_exact(FREE_RUN_LEN) {
			let cell = u64::from_be_bytes(run[..8].try_into().unwrap());
			let cells = u64::from_be_bytes(run[8..].try_into().unwrap());
			let end = cell.checked_add(cells).ok_or_else(corrupt)?;
			let apart = end <= meta.free || cell >= meta.free + block_cells;
			if cells == 0 || cell < floor || end > meta.cells || !apart {
				return Err(corrupt());
			}
			free.add(cell, cells);
			floor = end + 1;
		}
		Ok((free, block_cells))
	}
}

/// Fills `buf` from the cells of `file` that begin at `cell`, all of which
/// must be after the header and before the cell `end`.
fn read_cells(file: &File, path: &Path, end: u64, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
	// What points outside the cells in use was not written by a commit.
	if cell < FIRST_CELL || cell.saturating_add(cells_for(buf.len())) > end {
		return Err(Error::StoreCorrupt(path.into()));
	}
	file.read_exact_at(buf, cell * CELL_LEN as u64)?;
	Ok(())
}

/// What the cells after the header are used for.
#[derive(Debug, PartialEq, Eq)]
pub struct Usage {
	/// How many cells there are after the header.
	pub cells: u64,
	/// How many of them are free.
	pub free: u64,
	/// How many of them hold the list of those that are free.
	pub free_list: u64,
}

/// The length of the root of a table, as the value of its name: the cell
/// and the hash.
const TABLE_ROOT_LEN: usize = 8 + blake3::OUT_LEN;

fn encode_root(root: &Root) -> [u8; TABLE_ROOT_LEN] {
	let mut bytes = [0; TABLE_ROOT_LEN];
	bytes[..8].copy_from_slice(&root.cell.to_be_bytes());
	bytes[8..].copy_from_slice(&root.hash);
	bytes
}

/// The root of a table from the value of its name. A table with nothing
/// in it has no name, and so no root of no cell.
fn decode_root(bytes: &[u8]) -> Option<Root> {
	if bytes.len() != TABLE_ROOT_LEN || bytes[..8] == [0; 8] {
		return None;
	}
	let mut hash = [0; blake3::OUT_LEN];
	hash.copy_from_slice(&bytes[8..]);
	Some(Root {
		cell: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
		hash,
	})
}

/// The root of the table `name` in the trie of tables at `tables`.
fn table_root<C: Cells>(cells: &C, tables: &Root, name: &[u8]) -> Result<Root, Error> {
	match trie::get(cells, tables, name)? {
		None => Ok(Root::EMPTY),
		Some(bytes) => decode_root(&bytes).ok_or_else(|| cells.corrupt()),
	}
}

/// A table, to be read: as of the last commit if it is had from the
/// store, and as a transaction has it if from the transaction.
pub struct Table<'a, C: Cells> {
	cells: &'a C,
	root: Root,
}

impl<C: Cells> Table<'_, C> {
	/// The root of the trie of the table. Its hash is the hash of all the
	/// keys of the table and their values, and of nothing else: not of
	/// where they are kept, nor of how the table came to have them.
	pub fn root(&self) -> Root {
		self.root.clone()
	}

	/// Whether the table has no keys.
	pub fn is_empty(&self) -> bool {
		self.root.is_empty()
	}

	/// The value of `key`.
	pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
		trie::get(self.cells, &self.root, key)
	}

	/// The length of the value of `key`, in bytes.
	pub fn value_len(&self, key: &[u8]) -> Result<Option<u64>, Error> {
		trie::value_len(self.cells, &self.root, key)
	}

	/// Fills `buf` from the value of `key`, from the byte `offset` of the
	/// value on, for as far as the value goes. Returns how many bytes
	/// that is, if the key is there. No more of a long value is read
	/// than is asked for.
	pub fn read(&self, key: &[u8], offset: u64, buf: &mut [u8]) -> Result<Option<usize>, Error> {
		trie::read(self.cells, &self.root, key, offset, buf)
	}

	/// Gives to `visit` each key that is not before `start`, with its
	/// value, in the order of the keys, until there are no more or `visit`
	/// returns false.
	pub fn scan(
		&self,
		start: &[u8],
		visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
	) -> Result<(), Error> {
		trie::scan(self.cells, &self.root, start, visit)
	}

	/// Reads the whole table and checks every hash in it.
	pub fn verify(&self) -> Result<Verified, Error> {
		trie::verify(self.cells, &self.root)
	}
}

/// What cells can be read from: the store as of its last commit, or a
/// transaction, which has its own cells as well.
pub trait Cells {
	/// Fills `buf` from the cells that begin at `cell`.
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error>;
	/// The cell after the last that can be read.
	fn end(&self) -> u64;
	/// The error for cells that do not hold what they should.
	fn corrupt(&self) -> Error;
}

impl Cells for Store {
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		Store::read(self, cell, buf)
	}

	fn end(&self) -> u64 {
		self.meta.cells
	}

	fn corrupt(&self) -> Error {
		Error::StoreCorrupt(self.path.clone())
	}
}

impl Cells for Txn<'_> {
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		Txn::read(self, cell, buf)
	}

	fn end(&self) -> u64 {
		self.meta.cells
	}

	fn corrupt(&self) -> Error {
		Error::StoreCorrupt(self.store.path.clone())
	}
}

/// The store, open. It has the file to itself: no other may open it until
/// this one is dropped.
pub struct Store {
	file: File,
	path: PathBuf,
	/// The meta in force: that of the last commit.
	meta: Meta,
	/// The cells that are free as of the last commit.
	free: Free,
	/// How many cells the block that lists them is.
	free_list: u64,
}

impl Store {
	/// Opens the store in the file at `path`, which is made if it is not
	/// there.
	pub fn open(path: &Path) -> Result<Self, Error> {
		let open = || OpenOptions::new().read(true).write(true).open(path);
		let file = match open() {
			Err(err) if err.kind() == ErrorKind::NotFound => {
				Self::create(path)?;
				open()?
			}
			file => file?,
		};
		match file.try_lock() {
			Ok(()) => {}
			Err(fs::TryLockError::WouldBlock) => return Err(Error::StoreLocked(path.into())),
			Err(fs::TryLockError::Error(err)) => return Err(err.into()),
		}
		let meta = Self::recover(&file, path)?;
		let (free, free_list) = Free::load(&file, path, &meta)?;
		Ok(Self {
			file,
			path: path.into(),
			meta,
			free,
			free_list,
		})
	}

	/// Makes an empty store at `path`. It is made under another name and
	/// then given this one, so that a file at `path` is always a whole
	/// store.
	fn create(path: &Path) -> Result<(), Error> {
		let mut name = path.file_name().unwrap_or_default().to_os_string();
		name.push(".new");
		let new = path.with_file_name(name);
		let mut header = vec![0; HEADER_LEN as usize];
		header[..META_LEN].copy_from_slice(&Meta::new().encode());
		let file = File::create(&new)?;
		file.write_all_at(&header, 0)?;
		file.sync_all()?;
		fs::rename(&new, path)?;
		// The name is kept in the directory, which is synced for it.
		let dir = match path.parent() {
			Some(dir) if !dir.as_os_str().is_empty() => dir,
			_ => Path::new("."),
		};
		File::open(dir)?.sync_all()?;
		Ok(())
	}

	/// The meta in force in `file`: of the two, the later one that is whole
	/// and has all its cells in the file.
	fn recover(file: &File, path: &Path) -> Result<Meta, Error> {
		let len = file.metadata()?.len();
		let mut found: Option<Meta> = None;
		let mut version = None;
		for slot in 0..2 {
			let offset = Meta::offset(slot);
			if len < offset + META_LEN as u64 {
				continue;
			}
			let mut bytes = [0; META_LEN];
			file.read_exact_at(&mut bytes, offset)?;
			match Meta::decode(&bytes) {
				Slot::Valid(meta) => {
					// A file cut short of what a meta speaks of is not the
					// file that meta was written for.
					let whole = meta.cells >= FIRST_CELL
						&& meta
							.cells
							.checked_mul(CELL_LEN as u64)
							.is_some_and(|end| end <= len);
					if whole && found.as_ref().is_none_or(|other| meta.txn > other.txn) {
						found = Some(meta);
					}
				}
				Slot::Version(other) => version = Some(other),
				Slot::Bad => {}
			}
		}
		match (found, version) {
			(Some(meta), _) => Ok(meta),
			(None, Some(version)) => Err(Error::StoreVersion(path.into(), version)),
			(None, None) => Err(Error::StoreCorrupt(path.into())),
		}
	}

	/// The meta in force: that of the last commit.
	pub fn meta(&self) -> &Meta {
		&self.meta
	}

	/// Fills `buf` from the cells that begin at `cell`, as of the last
	/// commit.
	pub fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		self.read_within(self.meta.cells, cell, buf)
	}

	/// Fills `buf` from the cells that begin at `cell`, all of which must
	/// be after the header and before the cell `end`.
	fn read_within(&self, end: u64, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		read_cells(&self.file, &self.path, end, cell, buf)
	}

	/// What the cells after the header are used for, as of the last
	/// commit. Those that are not free and not the list of the free are
	/// the trie.
	pub fn usage(&self) -> Usage {
		Usage {
			cells: self.meta.cells - FIRST_CELL,
			free: self.free.cells,
			free_list: self.free_list,
		}
	}

	/// The root of the trie of the tables, as of the last commit.
	fn tables(&self) -> Root {
		Root {
			cell: self.meta.root,
			hash: self.meta.root_hash,
		}
	}

	/// The table `name`, as of the last commit. A table that has never
	/// had a key is a table with none.
	pub fn table(&self, name: &str) -> Result<Table<'_, Self>, Error> {
		let root = table_root(self, &self.tables(), name.as_bytes())?;
		Ok(Table { cells: self, root })
	}

	/// The names of the tables that have keys, in their order.
	pub fn table_names(&self) -> Result<Vec<String>, Error> {
		let mut names = Vec::new();
		trie::scan(self, &self.tables(), b"", &mut |name, _| {
			names.push(String::from_utf8_lossy(name).into_owned());
			true
		})?;
		Ok(names)
	}

	/// Reads the whole store and checks every hash in it: the trie of the
	/// tables, and each table. Returns the keys of all the tables, and
	/// the cells of all the tries.
	pub fn verify(&self) -> Result<Verified, Error> {
		let tables = self.tables();
		let mut verified = trie::verify(self, &tables)?;
		verified.keys = 0;
		let mut roots = Vec::new();
		trie::scan(self, &tables, b"", &mut |_, value| {
			roots.push(decode_root(value));
			true
		})?;
		for root in roots {
			let root = root.ok_or_else(|| self.corrupt())?;
			let table = trie::verify(self, &root)?;
			verified.keys += table.keys;
			verified.cells += table.cells;
		}
		Ok(verified)
	}

	/// Begins a transaction. There is one at a time, and the store is not
	/// changed by it until it is committed: one that is dropped leaves no
	/// trace.
	pub fn begin(&mut self) -> Txn<'_> {
		let meta = self.meta.clone();
		let free = self.free.clone();
		Txn {
			store: self,
			meta,
			free,
			owned: BTreeMap::new(),
			freed: Vec::new(),
			tables: BTreeMap::new(),
		}
	}
}

/// A transaction: the changes that the next commit will make.
pub struct Txn<'a> {
	store: &'a mut Store,
	/// The meta that the commit will put in force.
	meta: Meta,
	/// The cells that are free for this transaction to take.
	free: Free,
	/// The runs of cells this transaction has taken, and may write to:
	/// how long the run is that begins at each cell.
	owned: BTreeMap<u64, u64>,
	/// The runs of cells given up that the commit in force still uses,
	/// which are free only once this transaction is committed: the first
	/// cell of each, and how many.
	freed: Vec<(u64, u64)>,
	/// The roots of the tables this transaction has changed, by their
	/// names, which are put in the trie of the tables when it commits.
	tables: BTreeMap<Vec<u8>, Root>,
}

impl Txn<'_> {
	/// The meta as this transaction has it so far.
	pub fn meta(&self) -> &Meta {
		&self.meta
	}

	/// A run of `cells` cells for this transaction to write to, by the
	/// number of the first: from those that are free if there is a run of
	/// them long enough, and at the end of the file if not. What is in
	/// them is not defined until it is written.
	pub fn alloc(&mut self, cells: u64) -> u64 {
		assert!(cells > 0, "a run of no cells");
		let cell = self.free.take(cells).unwrap_or_else(|| {
			let cell = self.meta.cells;
			self.meta.cells += cells;
			cell
		});
		self.owned.insert(cell, cells);
		cell
	}

	/// Writes `data` to the cells that begin at `cell`, which must be of
	/// those this transaction made: the cells of a commit are never
	/// written over.
	pub fn write(&mut self, cell: u64, data: &[u8]) -> Result<(), Error> {
		let run = self.owned.range(..=cell).next_back();
		assert!(
			run.is_some_and(|(&start, &len)| cell + cells_for(data.len()) <= start + len),
			"write to cells that are not of this transaction"
		);
		self.store.file.write_all_at(data, cell * CELL_LEN as u64)?;
		Ok(())
	}

	/// Fills `buf` from the cells that begin at `cell`, as this
	/// transaction has them.
	pub fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		self.store.read_within(self.meta.cells, cell, buf)
	}

	/// Gives up the run of `cells` cells that begins at `cell`, which is
	/// the whole of a run that was taken: what was in them has been
	/// written anew elsewhere, or is no more.
	pub fn free(&mut self, cell: u64, cells: u64) {
		// What this transaction took, no commit has: it is free at once.
		// What the commit in force has must be left as it is until this
		// transaction is committed in its turn.
		if self.owned.get(&cell) == Some(&cells) {
			self.owned.remove(&cell);
			self.free.insert(cell, cells);
		} else {
			self.freed.push((cell, cells));
		}
	}

	/// The runs of cells given up in this transaction that the commit in
	/// force still uses: the first cell of each, and how many.
	pub fn freed(&self) -> &[(u64, u64)] {
		&self.freed
	}

	/// Sets the root of the trie: its first cell and its hash.
	pub fn set_root(&mut self, cell: u64, hash: [u8; blake3::OUT_LEN]) {
		self.meta.root = cell;
		self.meta.root_hash = hash;
	}

	/// The root of the trie of the tables, without what this transaction
	/// has changed and not yet put there.
	fn tables(&self) -> Root {
		Root {
			cell: self.meta.root,
			hash: self.meta.root_hash,
		}
	}

	/// The root of the table `name`, as this transaction has it.
	fn table_root(&self, name: &str) -> Result<Root, Error> {
		match self.tables.get(name.as_bytes()) {
			Some(root) => Ok(root.clone()),
			None => table_root(self, &self.tables(), name.as_bytes()),
		}
	}

	/// The table `name`, as this transaction has it.
	pub fn table(&self, name: &str) -> Result<Table<'_, Self>, Error> {
		let root = self.table_root(name)?;
		Ok(Table { cells: self, root })
	}

	/// Sets the value of `key` in the table `name`.
	pub fn put(&mut self, name: &str, key: &[u8], value: &[u8]) -> Result<(), Error> {
		if name.len() > MAX_KEY_LEN {
			return Err(Error::StoreKeyLen(name.len()));
		}
		let root = self.table_root(name)?;
		let root = trie::put(self, &root, key, value)?;
		self.tables.insert(name.as_bytes().to_vec(), root);
		Ok(())
	}

	/// Takes `key` and its value out of the table `name`. Returns whether
	/// it was there.
	pub fn delete(&mut self, name: &str, key: &[u8]) -> Result<bool, Error> {
		let root = self.table_root(name)?;
		let (root, found) = trie::delete(self, &root, key)?;
		if found {
			self.tables.insert(name.as_bytes().to_vec(), root);
		}
		Ok(found)
	}

	/// Puts the roots of the tables this transaction has changed in the
	/// trie of the tables. A table with no keys left has no place there.
	fn flush(&mut self) -> Result<(), Error> {
		let mut tables = self.tables();
		for (name, root) in std::mem::take(&mut self.tables) {
			tables = if root.is_empty() {
				trie::delete(self, &tables, &name)?.0
			} else {
				trie::put(self, &tables, &name, &encode_root(&root))?
			};
		}
		self.set_root(tables.cell, tables.hash);
		Ok(())
	}

	/// Puts the changes of this transaction in force, all of them or, if
	/// this fails or the node stops before it is done, none.
	pub fn commit(self) -> Result<(), Error> {
		self.finish(true)
	}

	/// Commits, or with `write_meta` false does all of a commit up to the
	/// writing of the meta and no more: what a node does that stops at
	/// that moment.
	fn finish(mut self, write_meta: bool) -> Result<(), Error> {
		self.flush()?;
		let Txn {
			store,
			mut meta,
			mut free,
			mut freed,
			..
		} = self;
		meta.txn = store.meta.txn + 1;
		let mut free_list = store.free_list;
		if !freed.is_empty() || free != store.free {
			// The list is written anew, and the block of the old one is
			// given up with the rest.
			if store.meta.free != 0 {
				freed.push((store.meta.free, store.free_list));
			}
			// What this transaction may still take, and all that is free
			// once it is committed: that, and what it gave up.
			let mut spare = free;
			free = spare.clone();
			for (cell, cells) in freed {
				free.insert(cell, cells);
			}
			// Free cells at the end of the file are no longer of it. They
			// are one run, as runs that touch are one.
			let end = meta.cells;
			let tail = free.last().filter(|&(cell, cells)| cell + cells == end);
			let mut spare_tail = Vec::new();
			if let Some((cell, _)) = tail {
				free.remove(cell);
				spare_tail = spare.remove_from(cell);
				meta.cells = cell;
			}
			if free.is_empty() {
				meta.free = 0;
				free_list = 0;
			} else {
				// The block of the list is not put in what was given up,
				// which the commit in force still uses. Taken from within
				// a run, it may leave that run as two.
				let cells = cells_for(free_block_len(free.len() + 1));
				let in_tail = spare_tail.iter().rev().find(|&&(_, len)| len >= cells);
				let block = if let Some(block) = spare.take(cells) {
					free.carve(block, cells);
					block
				} else if let (Some(&(block, _)), Some((start, _))) = (in_tail, tail) {
					// There is room for it only in what is free at the
					// end: the file ends after the block, and what is
					// before the block stays free.
					free.insert(start, block - start);
					meta.cells = block + cells;
					block
				} else {
					// There is no room for it but after the end of the
					// file, and so what is free at the end stays.
					if let Some((cell, cells)) = tail {
						free.insert(cell, cells);
					}
					meta.cells = end + cells;
					end
				};
				let offset = block * CELL_LEN as u64;
				store.file.write_all_at(&free.encode(cells), offset)?;
				meta.free = block;
				free_list = cells;
			}
		}
		// The file holds every cell the meta speaks of, written or not.
		let len = meta.cells * CELL_LEN as u64;
		if store.file.metadata()?.len() < len {
			store.file.set_len(len)?;
		}
		// The cells first, and only once they are on the disk the meta
		// that points to them.
		store.file.sync_data()?;
		if !write_meta {
			return Ok(());
		}
		store
			.file
			.write_all_at(&meta.encode(), Meta::offset(meta.txn))?;
		store.file.sync_data()?;
		store.meta = meta;
		store.free = free;
		store.free_list = free_list;
		// The commit is made. What is after its last cell goes back to
		// the disk, and if it cannot, it is only room that is not used.
		if store.file.metadata()?.len() > len {
			let _ = store.file.set_len(len);
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::error::Error;
	use crate::store::{
		CELL_LEN, CHECKSUM_AT, CHECKSUM_KEY, FIRST_CELL, HEADER_LEN, META_LEN, META_SPACING, Meta,
		Store, cells_for,
	};
	use crate::store::{Free, Usage};
	use std::fs::{self, OpenOptions};
	use std::os::unix::fs::FileExt;
	use std::path::PathBuf;

	/// An empty directory for the test of this name, and the path of a
	/// store in it.
	fn fresh(test: &str) -> (PathBuf, PathBuf) {
		let dir = std::env::temp_dir().join(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("store");
		(dir, path)
	}

	/// Commits `data` in new cells and makes them the root.
	fn put(store: &mut Store, data: &[u8]) -> u64 {
		let mut txn = store.begin();
		let cell = txn.alloc(cells_for(data.len()));
		txn.write(cell, data).unwrap();
		txn.set_root(cell, blake3::hash(data));
		txn.commit().unwrap();
		cell
	}

	/// What the root of `store` holds, where it is `len` bytes.
	fn root(store: &Store, len: usize) -> Vec<u8> {
		let mut buf = vec![0; len];
		store.read(store.meta().root, &mut buf).unwrap();
		assert_eq!(blake3::hash(&buf), store.meta().root_hash);
		buf
	}

	/// Writes `bytes` into the file at `path`, as nothing but the tests do.
	fn damage(path: &PathBuf, offset: u64, bytes: &[u8]) {
		let file = OpenOptions::new().write(true).open(path).unwrap();
		file.write_all_at(bytes, offset).unwrap();
	}

	#[test]
	fn store_create() {
		let (dir, path) = fresh("store_create");
		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &Meta::new());
		assert_eq!(store.meta().txn, 0);
		assert_eq!(store.meta().cells, FIRST_CELL);
		assert_eq!(store.meta().root, 0);
		// No more of the disk is taken than the header.
		assert_eq!(fs::metadata(&path).unwrap().len(), HEADER_LEN);
		assert!(!dir.join("store.new").exists());
		drop(store);

		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &Meta::new());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_meta_encoding() {
		let meta = Meta {
			txn: 0x0102030405060708,
			cells: 1000,
			root: 777,
			root_hash: blake3::hash(b"root"),
			free: 555,
		};
		let bytes = meta.encode();
		assert_eq!(&bytes[0..8], b"tabstore");
		assert_eq!(bytes[8..12], [0, 0, 0, 1]);
		assert_eq!(bytes[12..16], [0, 0, 0, 64]);
		assert_eq!(bytes[16..24], [1, 2, 3, 4, 5, 6, 7, 8]);
		assert_eq!(bytes[80..96], [0; 16]);
		match Meta::decode(&bytes) {
			super::Slot::Valid(decoded) => assert_eq!(decoded, meta),
			_ => panic!("the meta did not decode"),
		}
		// Any one byte changed is seen.
		for at in 0..META_LEN {
			let mut bytes = bytes;
			bytes[at] ^= 1;
			assert!(
				matches!(Meta::decode(&bytes), super::Slot::Bad),
				"byte {}",
				at
			);
		}
	}

	#[test]
	fn store_commit() {
		let (dir, path) = fresh("store_commit");
		let mut store = Store::open(&path).unwrap();
		let one = put(&mut store, b"one");
		assert_eq!(one, FIRST_CELL);
		assert_eq!(store.meta().txn, 1);
		assert_eq!(store.meta().cells, FIRST_CELL + 1);
		assert_eq!(root(&store, 3), b"one");

		// More than one cell.
		let long = vec![7; 3 * CELL_LEN + 1];
		let two = put(&mut store, &long);
		assert_eq!(two, FIRST_CELL + 1);
		assert_eq!(store.meta().txn, 2);
		assert_eq!(store.meta().cells, FIRST_CELL + 5);
		assert_eq!(root(&store, long.len()), long);
		// The file is whole cells, with those that are only partly written.
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			(FIRST_CELL + 5) * CELL_LEN as u64
		);
		drop(store);

		// And it is all there when the store is opened again.
		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta().txn, 2);
		assert_eq!(store.meta().root, two);
		assert_eq!(root(&store, long.len()), long);
		// What an earlier commit wrote is not touched by a later one.
		let mut buf = [0; 3];
		store.read(one, &mut buf).unwrap();
		assert_eq!(&buf, b"one");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_abort() {
		let (dir, path) = fresh("store_abort");
		let mut store = Store::open(&path).unwrap();
		put(&mut store, b"kept");
		let before = store.meta().clone();

		// A transaction that is dropped, as one is when the node stops
		// after its cells are written and before its meta is.
		let mut txn = store.begin();
		let cell = txn.alloc(2);
		txn.write(cell, &[9; 2 * CELL_LEN]).unwrap();
		txn.set_root(cell, [9; 32]);
		assert_eq!(txn.meta().root, cell);
		// The transaction reads what it wrote.
		let mut buf = [0; 2 * CELL_LEN];
		txn.read(cell, &mut buf).unwrap();
		assert_eq!(buf, [9; 2 * CELL_LEN]);
		drop(txn);

		// Nothing is changed, here or in the file.
		assert_eq!(store.meta(), &before);
		assert_eq!(root(&store, 4), b"kept");
		// And what it wrote cannot be read: it is no part of the store.
		assert!(matches!(
			store.read(cell, &mut buf),
			Err(Error::StoreCorrupt(_))
		));
		drop(store);
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &before);
		assert_eq!(root(&store, 4), b"kept");

		// The next transaction has the same cells, and writes over what
		// was left in them.
		let next = put(&mut store, b"next");
		assert_eq!(next, cell);
		assert_eq!(store.meta().txn, before.txn + 1);
		assert_eq!(root(&store, 4), b"next");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_metas_alternate() {
		let (dir, path) = fresh("store_metas_alternate");
		let mut store = Store::open(&path).unwrap();
		for txn in 1..=5u64 {
			put(&mut store, &txn.to_be_bytes());
			// The meta of this commit is in one place, and that of the
			// commit before it still in the other.
			let bytes = fs::read(&path).unwrap();
			let txn_at = |offset: u64| {
				let at = offset as usize + 16;
				u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
			};
			assert_eq!(txn_at(Meta::offset(txn)), txn);
			assert_eq!(txn_at(Meta::offset(txn - 1)), txn - 1);
		}
		assert_eq!(Meta::offset(4), 0);
		assert_eq!(Meta::offset(5), META_SPACING);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_torn_meta() {
		let (dir, path) = fresh("store_torn_meta");
		let mut store = Store::open(&path).unwrap();
		put(&mut store, b"first");
		let first = store.meta().clone();
		put(&mut store, b"second");
		let second = store.meta().clone();
		drop(store);

		// The write of the last meta was cut short: half of it is new,
		// and half is what was there before.
		let mut old = Meta::new().encode();
		old[..CELL_LEN].copy_from_slice(&second.encode()[..CELL_LEN]);
		damage(&path, Meta::offset(2), &old);

		// The commit before it is in force, with all that it wrote.
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &first);
		assert_eq!(root(&store, 5), b"first");

		// And the store goes on from there: the next commit takes the
		// place of the meta that was cut short.
		put(&mut store, b"again");
		assert_eq!(store.meta().txn, 2);
		drop(store);
		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta().txn, 2);
		assert_eq!(root(&store, 5), b"again");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_corrupt_meta() {
		let (dir, path) = fresh("store_corrupt_meta");
		let mut store = Store::open(&path).unwrap();
		put(&mut store, b"first");
		put(&mut store, b"second");
		put(&mut store, b"third");
		drop(store);

		// One bit of the later meta is wrong: the earlier is in force.
		let bytes = fs::read(&path).unwrap();
		let at = Meta::offset(3) + 30;
		damage(&path, at, &[bytes[at as usize] ^ 0x10]);
		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta().txn, 2);
		assert_eq!(root(&store, 6), b"second");
		drop(store);

		// With the other wrong too, there is no store to open.
		let at = Meta::offset(2) + CHECKSUM_AT as u64;
		damage(&path, at, &[bytes[at as usize] ^ 0x01]);
		assert!(matches!(Store::open(&path), Err(Error::StoreCorrupt(p)) if p == path));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_truncated() {
		let (dir, path) = fresh("store_truncated");
		let mut store = Store::open(&path).unwrap();
		put(&mut store, b"first");
		let first = store.meta().clone();
		put(&mut store, &[5; 100 * CELL_LEN]);
		drop(store);

		// The file has lost the cells of the last commit: its meta is
		// whole, but is not in force.
		let file = OpenOptions::new().write(true).open(&path).unwrap();
		file.set_len(first.cells * CELL_LEN as u64).unwrap();
		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &first);
		assert_eq!(root(&store, 5), b"first");
		drop(store);

		// Cut short of the cells of both, of the second meta, and of the
		// first: there is no store to open.
		for len in [HEADER_LEN, META_SPACING + 100, META_SPACING, 100, 0] {
			file.set_len(len).unwrap();
			assert!(
				matches!(Store::open(&path), Err(Error::StoreCorrupt(_))),
				"cut to {}",
				len
			);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_not_a_store() {
		let (dir, path) = fresh("store_not_a_store");
		fs::write(&path, vec![b'x'; 3 * HEADER_LEN as usize]).unwrap();
		assert!(matches!(Store::open(&path), Err(Error::StoreCorrupt(_))));
		// It is left as it was.
		assert_eq!(
			fs::read(&path).unwrap(),
			vec![b'x'; 3 * HEADER_LEN as usize]
		);

		// Nor is one made where it cannot be.
		let missing = dir.join("missing").join("store");
		assert!(matches!(Store::open(&missing), Err(Error::NotFound)));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_version() {
		let (dir, path) = fresh("store_version");
		drop(Store::open(&path).unwrap());

		// A whole meta, of a version that is not known.
		let mut bytes = Meta::new().encode();
		bytes[8..12].copy_from_slice(&2u32.to_be_bytes());
		let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..CHECKSUM_AT]);
		bytes[CHECKSUM_AT..].copy_from_slice(&checksum);
		damage(&path, 0, &bytes);
		assert!(matches!(
			Store::open(&path),
			Err(Error::StoreVersion(p, 2)) if p == path
		));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_locked() {
		let (dir, path) = fresh("store_locked");
		let store = Store::open(&path).unwrap();
		assert!(matches!(Store::open(&path), Err(Error::StoreLocked(p)) if p == path));
		drop(store);
		assert!(Store::open(&path).is_ok());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_read_range() {
		let (dir, path) = fresh("store_read_range");
		let mut store = Store::open(&path).unwrap();
		let cell = put(&mut store, &[1; CELL_LEN]);
		let mut buf = [0; CELL_LEN];
		assert!(store.read(cell, &mut buf).is_ok());
		// The header, and what is after the last cell, are not cells to
		// be read.
		assert!(matches!(
			store.read(0, &mut buf),
			Err(Error::StoreCorrupt(_))
		));
		assert!(matches!(
			store.read(FIRST_CELL - 1, &mut buf),
			Err(Error::StoreCorrupt(_))
		));
		assert!(matches!(
			store.read(cell + 1, &mut buf),
			Err(Error::StoreCorrupt(_))
		));
		assert!(matches!(
			store.read(u64::MAX, &mut buf),
			Err(Error::StoreCorrupt(_))
		));
		let mut long = [0; CELL_LEN + 1];
		assert!(matches!(
			store.read(cell, &mut long),
			Err(Error::StoreCorrupt(_))
		));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[should_panic(expected = "not of this transaction")]
	fn store_write_committed() {
		let (_dir, path) = fresh("store_write_committed");
		let mut store = Store::open(&path).unwrap();
		let cell = put(&mut store, b"kept");
		// The cells of a commit are not written over.
		let mut txn = store.begin();
		let _ = txn.write(cell, b"lost");
	}

	/// The table of the tests.
	const T: &str = "test";

	/// A key that is as good as random, the same for the same `n`.
	fn key(n: u64) -> Vec<u8> {
		blake3::hash(&n.to_be_bytes()).to_vec()
	}

	/// Checks the trie of `store`, and that every cell after the header is
	/// in the trie, or free, or of the list of the free. Returns how many
	/// keys there are.
	fn accounted(store: &Store) -> u64 {
		let verified = store.verify().unwrap();
		let usage = store.usage();
		assert_eq!(
			verified.cells + usage.free + usage.free_list,
			usage.cells,
			"{:?}",
			usage
		);
		assert_eq!(usage.cells, store.meta().cells - FIRST_CELL);
		verified.keys
	}

	/// All the keys of `store` with their values.
	fn all(store: &Store) -> Vec<(Vec<u8>, Vec<u8>)> {
		let mut found = Vec::new();
		store
			.table(T)
			.unwrap()
			.scan(b"", &mut |key, value| {
				found.push((key.to_vec(), value.to_vec()));
				true
			})
			.unwrap();
		found
	}

	#[test]
	fn store_free_runs() {
		let mut free = Free::default();
		assert_eq!(free.take(1), None);
		free.insert(200, 10);
		free.insert(300, 4);
		free.insert(100, 50);
		assert_eq!((free.len(), free.cells), (3, 64));
		assert_eq!(free.last(), Some((300, 4)));

		// The least run that is long enough, from its start.
		assert_eq!(free.take(4), Some(300));
		assert_eq!(free.take(5), Some(200));
		assert_eq!(free.take(5), Some(205));
		assert_eq!(free.take(20), Some(100));
		assert_eq!(free.take(31), None);
		assert_eq!(free.take(30), Some(120));
		assert!(free.is_empty());
		assert_eq!(free.cells, 0);

		// Runs that touch become one, on either side and on both.
		free.insert(100, 10);
		free.insert(110, 10);
		assert_eq!((free.len(), free.last()), (1, Some((100, 20))));
		free.insert(90, 10);
		assert_eq!((free.len(), free.last()), (1, Some((90, 30))));
		free.insert(130, 10);
		assert_eq!(free.len(), 2);
		free.insert(120, 10);
		assert_eq!((free.len(), free.last()), (1, Some((90, 50))));
		assert_eq!(free.cells, 50);
		// Cells taken from within a run leave what is on each side.
		free.carve(100, 10);
		assert_eq!((free.len(), free.cells), (2, 40));
		free.carve(90, 10);
		assert_eq!((free.len(), free.last()), (1, Some((110, 30))));
		free.carve(130, 10);
		assert_eq!((free.len(), free.last()), (1, Some((110, 20))));
		free.insert(200, 5);
		free.insert(300, 5);
		assert_eq!(free.remove_from(200), [(300, 5), (200, 5)]);
		assert_eq!((free.len(), free.last()), (1, Some((110, 20))));
		assert_eq!(free.take(20), Some(110));
	}

	#[test]
	#[should_panic(expected = "cells freed that are free")]
	fn store_free_twice() {
		let mut free = Free::default();
		free.insert(100, 10);
		free.insert(105, 10);
	}

	#[test]
	fn store_free_reuse() {
		// The same keys given new values over and over: the cells of the
		// old values are used for the new, and the file does not grow.
		let (dir, path) = fresh("store_free_reuse");
		let mut store = Store::open(&path).unwrap();
		let mut sizes = Vec::new();
		for round in 0..20u64 {
			let mut txn = store.begin();
			for n in 0..100 {
				txn.put(T, &key(n), &[round as u8; 40]).unwrap();
			}
			txn.commit().unwrap();
			// The whole store is checked every so often, and at the end.
			if round % 10 == 9 {
				assert_eq!(accounted(&store), 100);
			}
			sizes.push(fs::metadata(&path).unwrap().len());
		}
		assert_eq!(
			store.table(T).unwrap().get(&key(7)).unwrap(),
			Some(vec![19; 40])
		);
		// After the first few rounds it is as large as it will be.
		let most = *sizes.iter().max().unwrap();
		assert!(sizes[6..].iter().max() <= sizes[..6].iter().max());
		// And that is some three times what the keys take: what is kept,
		// what the commit before kept, and the list of what is free.
		let kept = store.verify().unwrap().cells * CELL_LEN as u64;
		assert!(most < 4 * kept, "{} for {}", most, kept);
		drop(store);

		// The free cells are the same when the store is opened again.
		let mut store = Store::open(&path).unwrap();
		assert_eq!(accounted(&store), 100);
		assert!(store.usage().free > 0);
		let cells = store.meta().cells;
		let mut txn = store.begin();
		assert!(txn.alloc(1) < cells);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_own() {
		// What a transaction takes and gives up is free at once: a key
		// that is put many times in one takes no more than if put once.
		let (dir, path) = fresh("store_free_own");
		let mut store = Store::open(&path).unwrap();
		let mut txn = store.begin();
		for n in 0..1000u64 {
			txn.put(T, b"key", &n.to_be_bytes()).unwrap();
			txn.put(T, b"other", &n.to_be_bytes()).unwrap();
		}
		assert_eq!(txn.freed(), []);
		txn.commit().unwrap();
		assert_eq!(accounted(&store), 2);
		// Two leaves of a cell each, a branch of two, and a cell for the
		// root of the table.
		assert_eq!(
			store.usage(),
			Usage {
				cells: 5,
				free: 0,
				free_list: 0
			}
		);
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			HEADER_LEN + 5 * CELL_LEN as u64
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_abort() {
		let (dir, path) = fresh("store_free_abort");
		let mut store = Store::open(&path).unwrap();
		for round in 0..3u8 {
			let mut txn = store.begin();
			for n in 0..50 {
				txn.put(T, &key(n), &[round; 10]).unwrap();
			}
			txn.commit().unwrap();
		}
		let (meta, usage, kept) = (store.meta().clone(), store.usage(), all(&store));
		assert!(usage.free > 0);

		// A transaction that takes free cells, gives others up, and is
		// dropped: the cells are as free as they were, and no more.
		let mut txn = store.begin();
		for n in 0..50 {
			txn.put(T, &key(n), b"dropped").unwrap();
		}
		txn.delete(T, &key(3)).unwrap();
		assert!(!txn.freed().is_empty());
		drop(txn);
		assert_eq!(store.meta(), &meta);
		assert_eq!(store.usage(), usage);
		assert_eq!(all(&store), kept);
		assert_eq!(accounted(&store), 50);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_crash() {
		// A commit uses again the cells that the commit before it gave
		// up. If the node stops when all of it is written but its meta,
		// the commit before it is in force, and is whole: nothing that it
		// has was written over.
		let (dir, path) = fresh("store_free_crash");
		let mut store = Store::open(&path).unwrap();
		let mut grown = Vec::new();
		for round in 0..2u8 {
			let mut txn = store.begin();
			for n in 0..200 {
				txn.put(T, &key(n), &[round; 30]).unwrap();
			}
			txn.commit().unwrap();
			grown.push(store.meta().cells);
		}
		let (meta, usage, kept) = (store.meta().clone(), store.usage(), all(&store));
		assert_eq!(kept.len(), 200);

		let mut txn = store.begin();
		for n in 0..200 {
			txn.put(T, &key(n), &[2; 30]).unwrap();
		}
		for n in 0..50 {
			txn.delete(T, &key(n)).unwrap();
		}
		// It does use them: the file grows far less than it did before.
		assert!(txn.meta().cells - grown[1] < (grown[1] - grown[0]) / 2);
		txn.finish(false).unwrap();
		drop(store);

		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &meta);
		assert_eq!(store.usage(), usage);
		assert_eq!(all(&store), kept);
		assert_eq!(accounted(&store), 200);

		// And the store goes on from there.
		let mut txn = store.begin();
		for n in 0..200 {
			txn.put(T, &key(n), &[3; 30]).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(store.meta().txn, meta.txn + 1);
		assert_eq!(accounted(&store), 200);
		assert_eq!(
			store.table(T).unwrap().get(&key(0)).unwrap(),
			Some(vec![3; 30])
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_trim() {
		// Free cells at the end of the file go back to the disk.
		let (dir, path) = fresh("store_free_trim");
		let mut store = Store::open(&path).unwrap();
		let mut txn = store.begin();
		txn.put(T, b"small", b"kept").unwrap();
		txn.commit().unwrap();
		let small = fs::metadata(&path).unwrap().len();

		let mut txn = store.begin();
		txn.put(T, b"large", &vec![1; 1000 * CELL_LEN]).unwrap();
		txn.commit().unwrap();
		assert_eq!(accounted(&store), 2);
		assert!(fs::metadata(&path).unwrap().len() > small + 1000 * CELL_LEN as u64);

		let mut txn = store.begin();
		assert!(txn.delete(T, b"large").unwrap());
		txn.commit().unwrap();
		assert_eq!(accounted(&store), 1);
		assert!(fs::metadata(&path).unwrap().len() < small + 10 * CELL_LEN as u64);
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			store.meta().cells * CELL_LEN as u64
		);

		// With nothing kept there is nothing but the header.
		let mut txn = store.begin();
		assert!(txn.delete(T, b"small").unwrap());
		txn.commit().unwrap();
		assert_eq!(
			store.usage(),
			Usage {
				cells: 0,
				free: 0,
				free_list: 0
			}
		);
		assert_eq!(store.meta().free, 0);
		assert_eq!(fs::metadata(&path).unwrap().len(), HEADER_LEN);
		drop(store);
		let store = Store::open(&path).unwrap();
		assert_eq!(accounted(&store), 0);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_unchanged() {
		// A commit that takes no cells and gives none up leaves the list
		// of the free where it is.
		let (dir, path) = fresh("store_free_unchanged");
		let mut store = Store::open(&path).unwrap();
		for round in 0..3u8 {
			let mut txn = store.begin();
			for n in 0..50 {
				txn.put(T, &key(n), &[round; 10]).unwrap();
			}
			txn.commit().unwrap();
		}
		let (meta, usage) = (store.meta().clone(), store.usage());
		assert_ne!(meta.free, 0);
		store.begin().commit().unwrap();
		assert_eq!(store.meta().txn, meta.txn + 1);
		assert_eq!(store.meta().free, meta.free);
		assert_eq!(store.meta().cells, meta.cells);
		assert_eq!(store.usage(), usage);
		assert_eq!(accounted(&store), 50);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_corrupt() {
		let (dir, path) = fresh("store_free_corrupt");
		let mut store = Store::open(&path).unwrap();
		for round in 0..3u8 {
			let mut txn = store.begin();
			for n in 0..50 {
				txn.put(T, &key(n), &[round; 10]).unwrap();
			}
			txn.commit().unwrap();
		}
		let block = store.meta().free * CELL_LEN as u64;
		let runs = store.free.len();
		assert!(runs > 0);
		drop(store);

		// One bit wrong anywhere in the list of free cells is found when
		// the store is opened.
		let bytes = fs::read(&path).unwrap();
		for at in 0..super::free_block_len(runs) as u64 {
			let byte = bytes[(block + at) as usize];
			damage(&path, block + at, &[byte ^ 0x20]);
			assert!(
				matches!(Store::open(&path), Err(Error::StoreCorrupt(_))),
				"byte {}",
				at
			);
			damage(&path, block + at, &[byte]);
		}
		assert_eq!(accounted(&Store::open(&path).unwrap()), 50);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_tables() {
		let (dir, path) = fresh("store_tables");
		let mut store = Store::open(&path).unwrap();
		assert!(store.table("peers").unwrap().is_empty());
		assert_eq!(store.table_names().unwrap(), Vec::<String>::new());

		// The same key in two tables is two keys.
		let mut txn = store.begin();
		txn.put("peers", b"key", b"a peer").unwrap();
		txn.put("blocks", b"key", b"a block").unwrap();
		txn.put("blocks", b"other", b"another").unwrap();
		// The transaction has them before it commits, and the store does
		// not.
		assert_eq!(
			txn.table("peers").unwrap().get(b"key").unwrap(),
			Some(b"a peer".to_vec())
		);
		assert_eq!(
			txn.table("blocks").unwrap().get(b"key").unwrap(),
			Some(b"a block".to_vec())
		);
		assert!(txn.table("none").unwrap().is_empty());
		txn.commit().unwrap();
		assert_eq!(store.table_names().unwrap(), ["blocks", "peers"]);
		let peers = store.table("peers").unwrap();
		let blocks = store.table("blocks").unwrap();
		assert_eq!(peers.get(b"key").unwrap(), Some(b"a peer".to_vec()));
		assert_eq!(peers.get(b"other").unwrap(), None);
		assert_eq!(blocks.get(b"key").unwrap(), Some(b"a block".to_vec()));
		assert_eq!(blocks.get(b"other").unwrap(), Some(b"another".to_vec()));
		assert_eq!(peers.verify().unwrap().keys, 1);
		assert_eq!(blocks.verify().unwrap().keys, 2);
		assert_eq!(accounted(&store), 3);

		// A change to one table is no change to the hash of another.
		let (peers, blocks) = (peers.root(), blocks.root());
		let mut txn = store.begin();
		txn.put("peers", b"more", b"peers").unwrap();
		txn.commit().unwrap();
		assert_ne!(store.table("peers").unwrap().root().hash, peers.hash);
		assert_eq!(store.table("blocks").unwrap().root(), blocks);
		drop(store);

		// And they are there when the store is opened again.
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.table_names().unwrap(), ["blocks", "peers"]);
		assert_eq!(store.table("blocks").unwrap().root(), blocks);
		assert_eq!(accounted(&store), 4);

		// A table whose keys are all deleted is a table no more.
		let mut txn = store.begin();
		assert!(txn.delete("peers", b"key").unwrap());
		assert!(txn.delete("peers", b"more").unwrap());
		assert!(!txn.delete("peers", b"more").unwrap());
		assert!(!txn.delete("none", b"key").unwrap());
		assert!(txn.table("peers").unwrap().is_empty());
		txn.commit().unwrap();
		assert_eq!(store.table_names().unwrap(), ["blocks"]);
		assert!(store.table("peers").unwrap().is_empty());
		assert_eq!(store.table("peers").unwrap().get(b"key").unwrap(), None);
		assert_eq!(accounted(&store), 2);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_tables_together() {
		// What a transaction does to many tables is done to all of them
		// or to none.
		let (dir, path) = fresh("store_tables_together");
		let mut store = Store::open(&path).unwrap();
		let mut txn = store.begin();
		txn.put("blocks", b"1", b"first block").unwrap();
		txn.put("heights", b"1", b"1").unwrap();
		txn.commit().unwrap();
		let (meta, usage) = (store.meta().clone(), store.usage());

		// Dropped.
		let mut txn = store.begin();
		txn.put("blocks", b"2", b"second block").unwrap();
		txn.put("heights", b"2", b"2").unwrap();
		txn.delete("heights", b"1").unwrap();
		txn.put("peers", b"peer", b"here").unwrap();
		drop(txn);
		assert_eq!(store.meta(), &meta);
		assert_eq!(store.table_names().unwrap(), ["blocks", "heights"]);

		// Stopped when all was written but the meta.
		let mut txn = store.begin();
		txn.put("blocks", b"2", b"second block").unwrap();
		txn.put("heights", b"2", b"2").unwrap();
		txn.delete("heights", b"1").unwrap();
		txn.put("peers", b"peer", b"here").unwrap();
		txn.finish(false).unwrap();
		drop(store);
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &meta);
		assert_eq!(store.usage(), usage);
		assert_eq!(store.table_names().unwrap(), ["blocks", "heights"]);
		assert_eq!(store.table("blocks").unwrap().get(b"2").unwrap(), None);
		assert_eq!(
			store.table("heights").unwrap().get(b"1").unwrap(),
			Some(b"1".to_vec())
		);
		assert_eq!(accounted(&store), 2);

		// Committed.
		let mut txn = store.begin();
		txn.put("blocks", b"2", b"second block").unwrap();
		txn.put("heights", b"2", b"2").unwrap();
		txn.delete("heights", b"1").unwrap();
		txn.put("peers", b"peer", b"here").unwrap();
		txn.commit().unwrap();
		assert_eq!(store.table_names().unwrap(), ["blocks", "heights", "peers"]);
		assert_eq!(
			store.table("blocks").unwrap().get(b"2").unwrap(),
			Some(b"second block".to_vec())
		);
		assert_eq!(store.table("heights").unwrap().get(b"1").unwrap(), None);
		assert_eq!(accounted(&store), 4);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_table_hash() {
		// The hash of a table is of its keys and values alone: the same
		// in another store, under another name, with other tables beside
		// it, and put in another order.
		let (dir, path) = fresh("store_table_hash");
		let mut store = Store::open(&path).unwrap();
		let mut txn = store.begin();
		for n in 0..100 {
			txn.put("one", &key(n), &n.to_be_bytes()).unwrap();
		}
		txn.commit().unwrap();

		let (other_dir, other_path) = fresh("store_table_hash_other");
		let mut other = Store::open(&other_path).unwrap();
		let mut txn = other.begin();
		txn.put("beside", b"key", &[9; 5000]).unwrap();
		for n in (0..100).rev() {
			txn.put("two", &key(n), b"at first another value").unwrap();
			txn.put("beside", &key(n), b"value").unwrap();
		}
		txn.commit().unwrap();
		let mut txn = other.begin();
		for n in (0..100).rev() {
			txn.put("two", &key(n), &n.to_be_bytes()).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(
			other.table("two").unwrap().root().hash,
			store.table("one").unwrap().root().hash
		);
		assert_ne!(
			other.table("beside").unwrap().root().hash,
			store.table("one").unwrap().root().hash
		);
		assert_eq!(accounted(&other), 201);
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other_dir);
	}
}
