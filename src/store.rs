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
//! are listed in the store itself, in lists by their length (see `free`),
//! and the meta has where the lists begin. A run that the commit in force
//! still uses is not free until the next commit is: only then is there no
//! meta that could be fallen back to and need it.
//!
//! One thread writes. Any number may read, each from a snapshot: the store
//! as one commit left it, which no later commit changes, since a commit
//! writes over nothing that the one before it has. So a read waits for no
//! write, and a write for no read. What a commit gives up is only kept
//! from being used again for as long as there is a snapshot from before
//! that commit, which may still have it.

use crate::backend;
use crate::blake3;
use crate::error::{Code, Error};
use crate::free::{self, BLOCK_CELLS, Changes, Lists};
use crate::platform::{self, FileExt};
use crate::trie::{self, MAX_KEY_LEN, Root, Verified};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// The length of a cell, in bytes.
pub const CELL_LEN: usize = 64;
/// The first cell after the header. Cell 0 is never one that holds
/// anything, and so stands for "none".
pub const FIRST_CELL: u64 = HEADER_LEN / CELL_LEN as u64;

/// What a meta begins with.
const MAGIC: [u8; 8] = *b"tabstore";
/// The version of the layout of the file: a store of another is not
/// read ([`Code::StoreVersion`]).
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
	/// The first cell of the head block of the lists of free cells, or 0
	/// with none free.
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

/// How many cells the run is that is taken for what needs `cells` cells:
/// as many, or a few more, as a long run is made up to one of a set of
/// lengths (see `free`).
pub fn run_cells(cells: u64) -> u64 {
	free::rounded(cells).unwrap_or(cells)
}

/// The error for a file that is not a store, or is one that is damaged
/// past use: for what was read from it and cannot be what a commit wrote.
pub(crate) fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// Fills `buf` from the cells of `file` that begin at `cell`, all of which
/// must be after the header and before the cell `end`.
pub(crate) fn read_cells(file: &File, end: u64, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
	// What points outside the cells in use was not written by a commit.
	if cell < FIRST_CELL || cell.saturating_add(cells_for(buf.len())) > end {
		return Err(corrupt());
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
	/// How many of them hold the lists of those that are free.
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
		Some(bytes) => decode_root(&bytes).ok_or_else(corrupt),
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
}

impl Cells for Store {
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		Store::read(self, cell, buf)
	}

	fn end(&self) -> u64 {
		self.meta.cells
	}
}

impl Cells for Txn<'_> {
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		Txn::read(self, cell, buf)
	}

	fn end(&self) -> u64 {
		self.meta.cells
	}
}

/// The store, open. It has the file to itself: no other may open it until
/// this one is dropped.
pub struct Store {
	/// The file, and what those that read the store share with it.
	shared: Arc<Shared>,
	/// The meta in force: that of the last commit.
	meta: Meta,
	/// The lists of the cells that are free as of the last commit: as
	/// much of them as is had in mind.
	lists: Lists,
	/// The runs of cells that are free as of the last commit, and may
	/// not be taken yet, as a snapshot from before the commit that gave
	/// them up may still have them: the number of that commit, the first
	/// cell of the run, and how many.
	held: Vec<(u64, u64, u64)>,
	/// Whether a commit is to wait for the disk to have what it wrote.
	/// It always is, but in a test of a great many commits, which is of
	/// what is written and not of whether the disk has it, and would
	/// take most of its time waiting.
	#[cfg(test)]
	unsynced: bool,
}

/// What the store and those that read it have between them.
struct Shared {
	file: File,
	published: Mutex<Published>,
}

/// What those that read the store are told of it, and what it is told of
/// them.
struct Published {
	/// The meta in force: that of the last commit.
	meta: Meta,
	/// How many snapshots there are of each commit that has any, by the
	/// number of the commit.
	snapshots: BTreeMap<u64, usize>,
}

impl Shared {
	fn published(&self) -> std::sync::MutexGuard<'_, Published> {
		// What a thread died with the lock of is as it was left.
		self.published
			.lock()
			.unwrap_or_else(PoisonError::into_inner)
	}
}

/// A way to read the store from another thread than the one that writes
/// it. It is cheap to copy, and each thread may have its own. The file of
/// the store is open, and no other may open it, until the store and every
/// reader and snapshot of it are dropped.
#[derive(Clone)]
pub struct Reader {
	shared: Arc<Shared>,
}

impl Reader {
	/// The store as the last commit left it, to be read for as long as
	/// the snapshot is kept, whatever is committed meanwhile. It is not
	/// to be kept longer than it is read: what later commits give up is
	/// not used again while it is, and the file grows, by what each
	/// gives up and no more ([`crate::free`]).
	pub fn snapshot(&self) -> Snapshot {
		let mut published = self.shared.published();
		let meta = published.meta.clone();
		*published.snapshots.entry(meta.txn).or_insert(0) += 1;
		Snapshot {
			shared: Arc::clone(&self.shared),
			meta,
		}
	}
}

/// The store as one commit left it.
pub struct Snapshot {
	shared: Arc<Shared>,
	meta: Meta,
}

impl Drop for Snapshot {
	fn drop(&mut self) {
		let mut published = self.shared.published();
		if let Some(count) = published.snapshots.get_mut(&self.meta.txn) {
			*count -= 1;
			if *count == 0 {
				published.snapshots.remove(&self.meta.txn);
			}
		}
	}
}

impl Cells for Snapshot {
	fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		let shared = &self.shared;
		read_cells(&shared.file, self.meta.cells, cell, buf)
	}

	fn end(&self) -> u64 {
		self.meta.cells
	}
}

impl Snapshot {
	/// Writes the file of the store to `to`, all of it as it is now,
	/// read by the file as the store has it open. A store has its
	/// file to itself, and where the system holds every other to that
	/// (Windows), no other can so much as read it: so a test that
	/// looks at what a node's store has, while the node runs, has it
	/// copied by this.
	#[cfg(test)]
	pub fn copy_file(&self, to: &Path) -> Result<(), Error> {
		let file = &self.shared.file;
		let mut bytes = vec![0u8; file.metadata()?.len() as usize];
		file.read_exact_at(&mut bytes, 0)?;
		fs::write(to, bytes)?;
		Ok(())
	}

	/// The meta of the commit that this is a snapshot of.
	pub fn meta(&self) -> &Meta {
		&self.meta
	}

	/// The table `name`, as of that commit.
	pub fn table(&self, name: &str) -> Result<Table<'_, Self>, Error> {
		let root = table_root(self, &tables_of(&self.meta), name.as_bytes())?;
		Ok(Table { cells: self, root })
	}

	/// The names of the tables that have keys, in their order.
	pub fn table_names(&self) -> Result<Vec<String>, Error> {
		table_names(self, &tables_of(&self.meta))
	}

	/// Reads the whole of the snapshot and checks every hash in it.
	pub fn verify(&self) -> Result<Verified, Error> {
		verify_all(self, &tables_of(&self.meta))
	}
}

/// The root of the trie of the tables, as `meta` has it.
fn tables_of(meta: &Meta) -> Root {
	Root {
		cell: meta.root,
		hash: meta.root_hash,
	}
}

/// The names of the tables in the trie of tables at `tables`.
fn table_names<C: Cells>(cells: &C, tables: &Root) -> Result<Vec<String>, Error> {
	let mut names = Vec::new();
	trie::scan(cells, tables, b"", &mut |name, _| {
		names.push(String::from_utf8_lossy(name).into_owned());
		true
	})?;
	Ok(names)
}

/// Reads the trie of tables at `tables` and each table in it, and checks
/// every hash. Returns the keys of all the tables, and the cells of all
/// the tries.
fn verify_all<C: Cells>(cells: &C, tables: &Root) -> Result<Verified, Error> {
	let mut verified = trie::verify(cells, tables)?;
	verified.keys = 0;
	let mut roots = Vec::new();
	trie::scan(cells, tables, b"", &mut |_, value| {
		roots.push(decode_root(value));
		true
	})?;
	for root in roots {
		let root = root.ok_or_else(corrupt)?;
		let table = trie::verify(cells, &root)?;
		verified.keys += table.keys;
		verified.cells += table.cells;
	}
	Ok(verified)
}

impl Store {
	/// Opens the store in the file at `path`, which is made if it is not
	/// there, for its owner alone to read and write
	/// ([`backend::open_private`]).
	pub fn open(path: &Path) -> Result<Self, Error> {
		let file = backend::open_private(path)?;
		// The file is this one's alone before anything is done with it:
		// of two that open it at once, one makes the store, if it is to
		// be made, and the other is told that it is in use.
		match file.try_lock() {
			Ok(()) => {}
			Err(fs::TryLockError::WouldBlock) => return Err(Code::StoreLocked.into()),
			Err(fs::TryLockError::Error(err)) => return Err(err.into()),
		}
		if Self::blank(&file)? {
			Self::create(&file, path)?;
		}
		let meta = Self::recover(&file)?;
		let lists = Lists::open(&file, meta.free, meta.cells)?;
		let published = Published {
			meta: meta.clone(),
			snapshots: BTreeMap::new(),
		};
		let shared = Shared {
			file,
			published: Mutex::new(published),
		};
		Ok(Self {
			shared: Arc::new(shared),
			meta,
			lists,
			held: Vec::new(),
			#[cfg(test)]
			unsynced: false,
		})
	}

	/// Whether there is nothing in `file`: it is empty, or is no longer
	/// than the header of a store and is all zeros. Such a file was just
	/// made, or was being made into a store when the node stopped, and has
	/// nothing kept in it. A file with anything else in it is a store or
	/// is damaged, and is never made anew.
	fn blank(file: &File) -> Result<bool, Error> {
		let len = file.metadata()?.len();
		if len > HEADER_LEN {
			return Ok(false);
		}
		let mut bytes = vec![0; len as usize];
		file.read_exact_at(&mut bytes, 0)?;
		Ok(bytes.iter().all(|&byte| byte == 0))
	}

	/// Makes the store in `file`, which is at `path` and has nothing in
	/// it: a header of zeros first, and then the first meta, each kept
	/// on the disk before the next thing is done. A node that stops
	/// part way leaves a file that still has nothing in it.
	fn create(file: &File, path: &Path) -> Result<(), Error> {
		file.set_len(HEADER_LEN)?;
		file.sync_all()?;
		file.write_all_at(&Meta::new().encode(), 0)?;
		file.sync_all()?;
		// The name is kept in the directory, which is synced for it.
		let dir = match path.parent() {
			Some(dir) if !dir.as_os_str().is_empty() => dir,
			_ => Path::new("."),
		};
		platform::sync_dir(dir)?;
		Ok(())
	}

	/// The meta in force in `file`: the later of the two that are whole.
	/// A file that has not all the cells that meta speaks of has lost
	/// them since the commit was made, and is damaged: the meta before
	/// it is not fallen back to, as that would be to lose a commit and
	/// say nothing of it.
	fn recover(file: &File) -> Result<Meta, Error> {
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
					if found.as_ref().is_none_or(|other| meta.txn > other.txn) {
						found = Some(meta);
					}
				}
				Slot::Version(other) => version = Some(other),
				Slot::Bad => {}
			}
		}
		let meta = match (found, version) {
			(Some(meta), _) => meta,
			(None, Some(_)) => return Err(Code::StoreVersion.into()),
			(None, None) => return Err(corrupt()),
		};
		let end = meta.cells.checked_mul(CELL_LEN as u64);
		if meta.cells < FIRST_CELL || end.is_none_or(|end| end > len) {
			return Err(corrupt());
		}
		Ok(meta)
	}

	/// The meta in force: that of the last commit.
	pub fn meta(&self) -> &Meta {
		&self.meta
	}

	/// Has the disk keep what was written to the file of the store, and
	/// waits until it has.
	fn sync(&self) -> Result<(), Error> {
		#[cfg(test)]
		if self.unsynced {
			return Ok(());
		}
		self.shared.file.sync_data()?;
		Ok(())
	}

	/// The file of the store, for a test to look at or to damage while
	/// the store is open. It is not opened again for that: there are
	/// systems where a file that is locked is not to be read or written
	/// but by the one that locked it.
	#[cfg(test)]
	pub(crate) fn file(&self) -> &File {
		&self.shared.file
	}

	/// Fills `buf` from the cells that begin at `cell`, as of the last
	/// commit.
	pub fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		self.read_within(self.meta.cells, cell, buf)
	}

	/// Fills `buf` from the cells that begin at `cell`, all of which must
	/// be after the header and before the cell `end`.
	fn read_within(&self, end: u64, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		read_cells(&self.shared.file, end, cell, buf)
	}

	/// What the cells after the header are used for, as of the last
	/// commit. Those that are not free and not the list of the free are
	/// the trie.
	pub fn usage(&self) -> Usage {
		Usage {
			cells: self.meta.cells - FIRST_CELL,
			// Those that are kept for a snapshot are free none the less.
			free: self.lists.free_cells,
			free_list: self.lists.list_cells,
		}
	}

	/// A way to read the store from other threads while this one writes
	/// it.
	pub fn reader(&self) -> Reader {
		Reader {
			shared: Arc::clone(&self.shared),
		}
	}

	/// Whether nothing reads the store but the thread that has it: there
	/// is no reader of it, and so no snapshot, nor can there come to be
	/// one while a transaction has the store.
	fn alone(&self) -> bool {
		Arc::strong_count(&self.shared) == 1
	}

	/// Makes free to be taken the cells that were kept for snapshots
	/// that are no more. What a commit gave up is had only by snapshots
	/// from before it: when the oldest there is is of that commit or a
	/// later one, so is every one there will be.
	fn release(&mut self) {
		if self.held.is_empty() {
			return;
		}
		let oldest = match self.alone() {
			true => None,
			false => self.shared.published().snapshots.keys().next().copied(),
		};
		let mut held = Vec::new();
		for (txn, cell, cells) in std::mem::take(&mut self.held) {
			match oldest {
				Some(oldest) if oldest < txn => held.push((txn, cell, cells)),
				_ => self.lists.release(cell, cells),
			}
		}
		self.held = held;
	}

	/// The root of the trie of the tables, as of the last commit.
	fn tables(&self) -> Root {
		tables_of(&self.meta)
	}

	/// The table `name`, as of the last commit. A table that has never
	/// had a key is a table with none.
	pub fn table(&self, name: &str) -> Result<Table<'_, Self>, Error> {
		let root = table_root(self, &self.tables(), name.as_bytes())?;
		Ok(Table { cells: self, root })
	}

	/// The names of the tables that have keys, in their order.
	pub fn table_names(&self) -> Result<Vec<String>, Error> {
		table_names(self, &self.tables())
	}

	/// Reads the whole store and checks every hash in it: the trie of the
	/// tables, and each table. Returns the keys of all the tables, and
	/// the cells of all the tries. The lists of the free cells are read
	/// to their ends too: every cell of the store is in a trie, or is
	/// free, or is of the lists, and none is free twice.
	pub fn verify(&self) -> Result<Verified, Error> {
		let verified = verify_all(self, &self.tables())?;
		let (file, end) = (&self.shared.file, self.meta.cells);
		let (mut runs, blocks) = Lists::walk(file, self.meta.free, end)?;
		let free: u64 = runs.iter().map(|&(_, cells)| cells).sum();
		let lists = blocks.len() as u64 * BLOCK_CELLS;
		runs.extend(blocks.into_iter().map(|block| (block, BLOCK_CELLS)));
		runs.sort();
		let apart = runs
			.windows(2)
			.all(|pair| pair[0].0 + pair[0].1 <= pair[1].0);
		let counted = (free, lists) == (self.lists.free_cells, self.lists.list_cells);
		if !apart || !counted || verified.cells + free + lists != end - FIRST_CELL {
			return Err(corrupt());
		}
		Ok(verified)
	}

	/// Begins a transaction. There is one at a time, and the store is not
	/// changed by it until it is committed: one that is dropped leaves no
	/// trace.
	pub fn begin(&mut self) -> Txn<'_> {
		self.release();
		let meta = self.meta.clone();
		Txn {
			store: self,
			meta,
			changes: Changes::default(),
			owned: BTreeMap::new(),
			tables: BTreeMap::new(),
		}
	}
}

/// A transaction: the changes that the next commit will make. One in
/// which anything fails is to be dropped, and not gone on with: what it
/// was doing when it failed may be half done.
pub struct Txn<'a> {
	store: &'a mut Store,
	/// The meta that the commit will put in force.
	meta: Meta,
	/// What this transaction has done to the lists of the free cells.
	changes: Changes,
	/// The runs of cells this transaction has taken, and may write to:
	/// how long the run is that begins at each cell.
	owned: BTreeMap<u64, u64>,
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
	/// them to be had, and at the end of the file if not. What is in
	/// them is not defined until it is written. The run may be a few
	/// cells longer than was asked for.
	pub fn alloc(&mut self, cells: u64) -> Result<u64, Error> {
		assert!(cells > 0, "a run of no cells");
		let cells = free::rounded(cells).ok_or(Code::StoreValueLen)?;
		let store = &*self.store;
		let (file, end) = (&store.shared.file, store.meta.cells);
		let cell = match self.changes.take(&store.lists, file, end, cells)? {
			Some(cell) => cell,
			None => {
				let cell = self.meta.cells;
				self.meta.cells += cells;
				cell
			}
		};
		self.owned.insert(cell, cells);
		Ok(cell)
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
		let file = &self.store.shared.file;
		file.write_all_at(data, cell * CELL_LEN as u64)?;
		Ok(())
	}

	/// Fills `buf` from the cells that begin at `cell`, as this
	/// transaction has them.
	pub fn read(&self, cell: u64, buf: &mut [u8]) -> Result<(), Error> {
		self.store.read_within(self.meta.cells, cell, buf)
	}

	/// Gives up the run that begins at `cell` and was taken for `cells`
	/// cells: what was in them has been written anew elsewhere, or is no
	/// more.
	pub fn free(&mut self, cell: u64, cells: u64) {
		let cells = run_cells(cells);
		// What this transaction took, no commit has: it is free at once.
		// What the commit in force has must be left as it is until this
		// transaction is committed in its turn.
		if self.owned.get(&cell) == Some(&cells) {
			self.owned.remove(&cell);
			// And if it is the last of the store, the store ends before
			// it again, as it did before the run was taken.
			if cell + cells == self.meta.cells && cell >= self.store.meta.cells {
				self.meta.cells = cell;
			} else {
				self.changes.give(&self.store.lists, cell, cells);
			}
		} else {
			self.changes.free(cell, cells);
		}
	}

	/// The runs of cells given up in this transaction that the commit in
	/// force still uses: the first cell of each, and how many.
	pub fn freed(&self) -> &[(u64, u64)] {
		self.changes.freed()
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
			return Err(Code::StoreKeyLen.into());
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
	///
	/// A commit that fails is not in force as far as the store knows,
	/// and the store may be used again, with one exception. If what
	/// fails is the very last step, the keeping of the new meta on the
	/// disk, it is not known whether the disk has the new meta or not,
	/// and the store is not to be used again by this node: it is to
	/// stop, and when it starts again the store is as the disk has it,
	/// with the commit or without, and whole either way. Such a failure
	/// comes only of a disk that is failing.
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
			changes,
			..
		} = self;
		meta.txn = store.meta.txn + 1;
		// With nothing that reads the store but this thread, what this
		// transaction gave up is free to be taken as soon as it is
		// committed. With a reader, there may be a snapshot of the commit
		// in force, or come to be one before this is committed, which has
		// those cells: they are free, and are kept from being taken until
		// it is known that there is none.
		// And while runs are kept still from before, it is as if there
		// were a reader: they are let go when the next transaction begins.
		let alone = store.alone() && store.held.is_empty();
		let file = &store.shared.file;
		let mut after = None;
		if !changes.is_empty() {
			// The lists are written where the transaction changed them,
			// in cells that are free or that are after the end.
			let committed = store.meta.cells;
			let flushed = changes.flush(
				&store.lists,
				&store.held,
				file,
				committed,
				&mut meta.cells,
				alone,
			)?;
			for (cell, block) in &flushed.writes {
				file.write_all_at(block, cell * CELL_LEN as u64)?;
			}
			meta.free = flushed.lists.head;
			after = Some(flushed);
		}
		// The file holds every cell the meta speaks of, written or not.
		let len = meta.cells * CELL_LEN as u64;
		if file.metadata()?.len() < len {
			file.set_len(len)?;
		}
		// The cells first, and only once they are on the disk the meta
		// that points to them.
		store.sync()?;
		if !write_meta {
			return Ok(());
		}
		file.write_all_at(&meta.encode(), Meta::offset(meta.txn))?;
		store.sync()?;
		// The commit is made, and those that read the store are told.
		store.shared.published().meta = meta.clone();
		if let Some(flushed) = after {
			store.lists = flushed.lists;
			let held = flushed.held.into_iter();
			store
				.held
				.extend(held.map(|(cell, cells)| (meta.txn, cell, cells)));
		}
		store.meta = meta;
		// What is after its last cell, which a transaction that was
		// dropped may have left there, goes back to the disk, and if it
		// cannot, it is only room that is not used.
		let file = &store.shared.file;
		if file.metadata()?.len() > len {
			let _ = file.set_len(len);
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::error::Code;
	use crate::free::Lists;
	use crate::platform::FileExt;
	use crate::store::{
		CELL_LEN, CHECKSUM_AT, CHECKSUM_KEY, FIRST_CELL, HEADER_LEN, META_LEN, META_SPACING, Meta,
		Store, cells_for,
	};
	use crate::store::{Cells, Reader, Snapshot, Table};
	use std::collections::BTreeMap;
	use std::fs::{self, OpenOptions};
	use std::path::PathBuf;
	use std::sync::Arc;
	use std::sync::atomic::{AtomicBool, Ordering};

	/// An empty directory for the test of this name, and the path of a
	/// store in it.
	fn fresh(test: &str) -> (PathBuf, PathBuf) {
		let dir = crate::testing::scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("store");
		(dir, path)
	}

	/// Commits `data` in new cells and makes them the root.
	fn put(store: &mut Store, data: &[u8]) -> u64 {
		let mut txn = store.begin();
		let cell = txn.alloc(cells_for(data.len())).unwrap();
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
		// And no other file is made.
		assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
		// What is made is its owner's alone to read and write.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = fs::metadata(&path).unwrap().permissions().mode();
			assert_eq!(mode & 0o777, 0o600);
		}
		drop(store);

		let store = Store::open(&path).unwrap();
		assert_eq!(store.meta(), &Meta::new());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_create_blank() {
		// A file with nothing in it is made a store: one that is empty,
		// or is zeros and no longer than the header, as a file is that
		// was being made a store when the node stopped.
		let (dir, path) = fresh("store_create_blank");
		for len in [
			0,
			1,
			META_LEN as u64,
			META_SPACING,
			HEADER_LEN - 1,
			HEADER_LEN,
		] {
			fs::write(&path, vec![0; len as usize]).unwrap();
			let mut store = Store::open(&path).unwrap();
			assert_eq!(store.meta(), &Meta::new(), "{} zeros", len);
			assert_eq!(fs::metadata(&path).unwrap().len(), HEADER_LEN);
			// And is a store like any other.
			put(&mut store, b"kept");
			drop(store);
			let store = Store::open(&path).unwrap();
			assert_eq!(root(&store, 4), b"kept");
		}

		// A file with anything else in it is not: it is a store, or it
		// is not one, and is left as it is. One byte that is not zero,
		// in a file no longer than the header.
		for at in [0, 127, 128, META_SPACING as usize, HEADER_LEN as usize - 1] {
			let mut bytes = vec![0; HEADER_LEN as usize];
			bytes[at] = 1;
			fs::write(&path, &bytes).unwrap();
			assert!(
				matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt),
				"a byte at {}",
				at
			);
			assert_eq!(fs::read(&path).unwrap(), bytes);
		}
		// And zeros that go on past the header: there are cells, and no
		// meta that tells of them.
		let bytes = vec![0; HEADER_LEN as usize + 1];
		fs::write(&path, &bytes).unwrap();
		assert!(matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt));
		assert_eq!(fs::read(&path).unwrap(), bytes);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_create_at_once() {
		// Of many that open a store that is not there at the same time,
		// one makes it and has it, and the others are told it is in use.
		let (dir, path) = fresh("store_create_at_once");
		let begin = std::sync::Arc::new(std::sync::Barrier::new(8));
		let opened: Vec<_> = (0..8)
			.map(|_| {
				let (begin, path) = (std::sync::Arc::clone(&begin), path.clone());
				std::thread::spawn(move || {
					begin.wait();
					Store::open(&path)
				})
			})
			.collect();
		let opened: Vec<_> = opened.into_iter().map(|t| t.join().unwrap()).collect();
		let stores: Vec<&Store> = opened.iter().filter_map(|r| r.as_ref().ok()).collect();
		assert_eq!(stores.len(), 1);
		assert_eq!(stores[0].meta(), &Meta::new());
		for other in opened.iter().filter_map(|r| r.as_ref().err()) {
			assert_eq!(other.code(), Code::StoreLocked);
		}
		assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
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
		let cell = txn.alloc(2).unwrap();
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
			Err(ref err) if err.code() == Code::StoreCorrupt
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
			let mut bytes = vec![0; store.file().metadata().unwrap().len() as usize];
			store.file().read_exact_at(&mut bytes, 0).unwrap();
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
		assert!(matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt));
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

		// The file has lost the cells of the last commit, which was made
		// and is in force: the store is damaged, and is not opened as it
		// was a commit before, with the commit gone and nothing said.
		let file = OpenOptions::new().write(true).open(&path).unwrap();
		let whole = fs::metadata(&path).unwrap().len();
		for len in [first.cells * CELL_LEN as u64, whole - 1] {
			file.set_len(len).unwrap();
			assert!(
				matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt),
				"cut to {}",
				len
			);
		}
		// With all of them there again, it is the store that it was,
		// though what was lost is not what it had.
		file.set_len(whole).unwrap();
		assert_eq!(Store::open(&path).unwrap().meta().txn, first.txn + 1);

		// Cut short of the cells of both, of the second meta, and of the
		// first: there is no store to open, and none is made in its
		// place, as there is still something of a store in the file.
		for len in [HEADER_LEN, META_SPACING + 100, META_SPACING, 100, 1] {
			file.set_len(len).unwrap();
			assert!(
				matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt),
				"cut to {}",
				len
			);
			assert_eq!(fs::metadata(&path).unwrap().len(), len);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_not_a_store() {
		let (dir, path) = fresh("store_not_a_store");
		fs::write(&path, vec![b'x'; 3 * HEADER_LEN as usize]).unwrap();
		assert!(matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt));
		// It is left as it was.
		assert_eq!(
			fs::read(&path).unwrap(),
			vec![b'x'; 3 * HEADER_LEN as usize]
		);

		// Nor is one made where it cannot be.
		let missing = dir.join("missing").join("store");
		assert!(matches!(Store::open(&missing), Err(ref err) if err.code() == Code::NotFound));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_version() {
		let (dir, path) = fresh("store_version");
		drop(Store::open(&path).unwrap());

		// A whole meta, of a version that is not known: any other than
		// this one.
		for version in [2u32, 0, u32::MAX] {
			let mut bytes = Meta::new().encode();
			bytes[8..12].copy_from_slice(&version.to_be_bytes());
			let checksum = blake3::keyed_hash(CHECKSUM_KEY, &bytes[..CHECKSUM_AT]);
			bytes[CHECKSUM_AT..].copy_from_slice(&checksum);
			damage(&path, 0, &bytes);
			assert!(matches!(
				Store::open(&path),
				Err(ref err) if err.code() == Code::StoreVersion
			));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_locked() {
		let (dir, path) = fresh("store_locked");
		let store = Store::open(&path).unwrap();
		assert!(matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreLocked));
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
			Err(ref err) if err.code() == Code::StoreCorrupt
		));
		assert!(matches!(
			store.read(FIRST_CELL - 1, &mut buf),
			Err(ref err) if err.code() == Code::StoreCorrupt
		));
		assert!(matches!(
			store.read(cell + 1, &mut buf),
			Err(ref err) if err.code() == Code::StoreCorrupt
		));
		assert!(matches!(
			store.read(u64::MAX, &mut buf),
			Err(ref err) if err.code() == Code::StoreCorrupt
		));
		let mut long = [0; CELL_LEN + 1];
		assert!(matches!(
			store.read(cell, &mut long),
			Err(ref err) if err.code() == Code::StoreCorrupt
		));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	#[should_panic(expected = "not of this transaction")]
	fn store_write_committed() {
		let (dir, path) = fresh("store_write_committed");
		let _removed = crate::testing::Removed(dir);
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
	#[should_panic(expected = "cells freed that are free")]
	fn store_free_twice() {
		let (dir, path) = fresh("store_free_twice");
		let _removed = crate::testing::Removed(dir);
		let mut store = Store::open(&path).unwrap();
		let cell = put(&mut store, b"kept");
		let mut txn = store.begin();
		txn.free(cell, 1);
		txn.free(cell, 1);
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
		assert!(
			sizes[6..].iter().max() <= sizes[..6].iter().max(),
			"{:?}",
			sizes
		);
		// And that is some three times what the keys take: what is kept,
		// what the commit before kept, and the lists of what is free.
		let kept = store.verify().unwrap().cells * CELL_LEN as u64;
		assert!(most < 4 * kept, "{} for {}", most, kept);
		let usage = store.usage();
		drop(store);

		// The free cells are the same when the store is opened again,
		// and are taken as they were.
		let mut store = Store::open(&path).unwrap();
		assert_eq!(accounted(&store), 100);
		assert_eq!(store.usage(), usage);
		assert!(usage.free > 0);
		let cells = store.meta().cells;
		let mut txn = store.begin();
		for n in 0..100 {
			txn.put(T, &key(n), &[20; 40]).unwrap();
		}
		assert!(
			txn.meta().cells < cells + 20,
			"{} from {}",
			txn.meta().cells,
			cells
		);
		txn.commit().unwrap();
		assert_eq!(accounted(&store), 100);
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
		// root of the table: and little more than that is taken, though
		// each was written a thousand times.
		let usage = store.usage();
		assert_eq!(usage.cells - usage.free - usage.free_list, 5);
		assert!(usage.cells < 100, "{:?}", usage);
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			HEADER_LEN + usage.cells * CELL_LEN as u64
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
	fn store_free_long() {
		// A long run that is given up is used again for another of its
		// length, and for none that is shorter: a run is never cut up.
		// The file is not made shorter when it is given up, and grows no
		// more for what is put where it was.
		let (dir, path) = fresh("store_free_long");
		let mut store = Store::open(&path).unwrap();
		let put = |store: &mut Store, key: &[u8], value: &[u8]| {
			let mut txn = store.begin();
			txn.put(T, key, value).unwrap();
			txn.commit().unwrap();
			store.meta().cells
		};
		let delete = |store: &mut Store, key: &[u8]| {
			let mut txn = store.begin();
			assert!(txn.delete(T, key).unwrap());
			txn.commit().unwrap();
			store.meta().cells
		};
		put(&mut store, b"small", b"kept");
		let large = put(&mut store, b"large", &vec![1; 1000 * CELL_LEN]);
		assert_eq!(accounted(&store), 2);
		let after = delete(&mut store, b"large");
		assert!(after >= large);
		// A run for a thousand cells is one of 1,024.
		assert!(store.usage().free >= 1024);
		assert_eq!(accounted(&store), 1);

		// A shorter one is put elsewhere.
		let short = put(&mut store, b"short", &vec![3; 150 * CELL_LEN]);
		assert!(short >= after + 150, "{} after {}", short, after);
		// And one of the same length, or of a little less, which is made
		// up to the same, where the first was: over and over.
		for round in 0..5u8 {
			let len = (1000 - 20 * round as usize) * CELL_LEN;
			let again = put(&mut store, b"large", &vec![round; len]);
			assert!(again < short + 100, "{} after {}", again, short);
			delete(&mut store, b"large");
		}
		assert_eq!(accounted(&store), 2);
		drop(store);
		let store = Store::open(&path).unwrap();
		assert_eq!(accounted(&store), 2);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_free_in_mind() {
		// However many runs are free, little of the lists is had in mind,
		// with a reader of the store as without one: what is given up
		// while there is a reader is kept back, and the list it is in is
		// not for that had in mind whole, and written whole, from then on.
		for with_reader in [false, true] {
			let (dir, path) = fresh("store_free_in_mind");
			let mut store = Store::open(&path).unwrap();
			let reader = with_reader.then(|| store.reader());
			let mut txn = store.begin();
			for key in 0..1500u32 {
				txn.put(T, &key.to_be_bytes(), &[7; 200]).unwrap();
			}
			txn.commit().unwrap();
			let full = store.meta().cells;
			let mut most = 0;
			for round in 0..30u32 {
				let mut txn = store.begin();
				for key in round * 50..(round + 1) * 50 {
					assert!(txn.delete(T, &key.to_be_bytes()).unwrap());
				}
				txn.commit().unwrap();
				most = most.max(store.lists.in_mind());
			}
			// More than 1,500 runs are free, of the values alone.
			assert!(store.usage().free > 1500 * 4);
			assert!(most < 600, "{} with reader {}", most, with_reader);
			assert_eq!(accounted(&store), 0);

			// What is not had in mind is read when it is wanted: the
			// values are put where the first ones were.
			let mut txn = store.begin();
			for key in 0..1500u32 {
				txn.put(T, &key.to_be_bytes(), &[8; 200]).unwrap();
			}
			txn.commit().unwrap();
			let again = store.meta().cells;
			assert!(again < full + full / 4, "{} after {}", again, full);
			assert_eq!(accounted(&store), 1500);
			drop(reader);
			let _ = fs::remove_dir_all(&dir);
		}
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
		let end = store.meta().cells;
		let head = store.meta().free;
		let (runs, blocks) = Lists::walk(store.file(), head, end).unwrap();
		assert!(!runs.is_empty());
		assert!(blocks.len() > 1);
		drop(store);

		// One bit wrong in the head block of the lists is found when the
		// store is opened: in any of it that means anything.
		let bytes = fs::read(&path).unwrap();
		let meant = 24 + 8 * 91 + 32;
		for at in (0..meant).map(|at| head * CELL_LEN as u64 + at) {
			let byte = bytes[at as usize];
			damage(&path, at, &[byte ^ 0x20]);
			assert!(
				matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreCorrupt),
				"byte {}",
				at
			);
			damage(&path, at, &[byte]);
		}
		// And in a block of a list, when the store is checked, and when
		// the list is next taken from or added to: the block is not read
		// until then, so a transaction that has nothing to do with the
		// list goes through.
		let mut found = 0;
		for &block in &blocks[1..] {
			let block = block * CELL_LEN as u64;
			let runs = u16::from_be_bytes([bytes[block as usize + 2], bytes[block as usize + 3]]);
			assert!(runs > 0);
			for at in (0..16 + 8 * runs as u64 + 32)
				.step_by(7)
				.map(|at| block + at)
			{
				let byte = bytes[at as usize];
				damage(&path, at, &[byte ^ 0x20]);
				let mut store = Store::open(&path).unwrap();
				assert!(
					matches!(store.verify(), Err(ref err) if err.code() == Code::StoreCorrupt),
					"byte {}",
					at
				);
				let mut txn = store.begin();
				let mut puts = (0..50).map(|n| txn.put(T, &key(n), &[9; 10]));
				// All of a commit but the meta, so that the store is as
				// it was for the next byte.
				let failed = match puts.find_map(Result::err) {
					Some(err) => Some(err),
					None => txn.finish(false).err(),
				};
				if let Some(err) = failed {
					assert_eq!(err.code(), Code::StoreCorrupt, "byte {}", at);
					found += 1;
				}
				drop(store);
				damage(&path, at, &[byte]);
			}
		}
		assert!(found > 0);
		assert_eq!(accounted(&Store::open(&path).unwrap()), 50);
		let _ = fs::remove_dir_all(&dir);
	}

	/// The keys of the table `name` of what is read from, with their
	/// values.
	fn table_of<C: Cells>(table: &Table<'_, C>) -> Vec<(Vec<u8>, Vec<u8>)> {
		let mut found = Vec::new();
		table
			.scan(b"", &mut |key, value| {
				found.push((key.to_vec(), value.to_vec()));
				true
			})
			.unwrap();
		found
	}

	#[test]
	fn store_random() {
		// A great many transactions of all kinds, as chance has them,
		// with the store held against a map that is kept beside it:
		// values short and long, put and taken out, in two tables;
		// transactions committed, dropped, and stopped when all of them
		// is written but the meta, with the store opened again after;
		// and snapshots kept for a while, each of which is to go on
		// having what the store had when it was made.
		type Model = BTreeMap<(&'static str, Vec<u8>), Vec<u8>>;
		const TABLES: [&str; 2] = ["one", "two"];
		let (dir, path) = fresh("store_random");
		let mut chance = [7u8; 32];
		let mut random = move |below: u64| {
			chance = blake3::hash(&chance);
			u64::from_be_bytes(chance[..8].try_into().unwrap()) % below
		};
		let same = |store: &Store, model: &Model| {
			for name in TABLES {
				let kept: Vec<(Vec<u8>, Vec<u8>)> = model
					.iter()
					.filter(|((table, _), _)| *table == name)
					.map(|((_, key), value)| (key.clone(), value.clone()))
					.collect();
				assert_eq!(table_of(&store.table(name).unwrap()), kept, "{}", name);
			}
		};

		let mut store = Store::open(&path).unwrap();
		store.unsynced = true;
		let mut reader = Some(store.reader());
		let mut model = Model::new();
		let mut snapshots: Vec<(Snapshot, Model)> = Vec::new();
		let (mut commits, mut drops, mut stops) = (0, 0, 0);
		let mut most = 0;
		for round in 0..300u32 {
			// What the transaction changes: the value that each key it
			// has to do with is to have, or none.
			let mut next: BTreeMap<(&'static str, Vec<u8>), Option<Vec<u8>>> = BTreeMap::new();
			let mut txn = store.begin();
			for _ in 0..1 + random(12) {
				let name = TABLES[random(2) as usize];
				let key = random(250).to_be_bytes()[6..].to_vec();
				if random(10) < 6 {
					let len = match random(40) {
						0 => 20_000 + random(30_000),
						1..=7 => 1100 + random(4000),
						8..=9 => 100 + random(700),
						_ => random(40),
					};
					let value = vec![round as u8; len as usize];
					txn.put(name, &key, &value).unwrap();
					next.insert((name, key), Some(value));
				} else {
					let was = txn.delete(name, &key).unwrap();
					let key = (name, key);
					let had = match next.get(&key) {
						Some(value) => value.is_some(),
						None => model.contains_key(&key),
					};
					assert_eq!(was, had);
					next.insert(key, None);
				}
			}
			match random(10) {
				0 => {
					drop(txn);
					drops += 1;
				}
				1 => {
					// The node stops: nothing is left of what read the
					// store, and it is opened anew.
					txn.finish(false).unwrap();
					for (snapshot, had) in snapshots.drain(..) {
						assert_eq!(snapshot.verify().unwrap().keys, had.len() as u64);
					}
					reader = None;
					drop(store);
					store = Store::open(&path).unwrap();
					store.unsynced = true;
					stops += 1;
				}
				_ => {
					txn.commit().unwrap();
					for (key, value) in next {
						match value {
							Some(value) => model.insert(key, value),
							None => model.remove(&key),
						};
					}
					commits += 1;
				}
			}
			// Snapshots come and go: some of the time there is none, and
			// no reader, and what is given up is taken again at once.
			match random(12) {
				0 if snapshots.len() < 3 => {
					let reader = reader.get_or_insert_with(|| store.reader());
					snapshots.push((reader.snapshot(), model.clone()));
				}
				1 | 2 if !snapshots.is_empty() => {
					let (snapshot, had) = snapshots.remove(0);
					for name in TABLES {
						let kept: Vec<(Vec<u8>, Vec<u8>)> = had
							.iter()
							.filter(|((table, _), _)| *table == name)
							.map(|((_, key), value)| (key.clone(), value.clone()))
							.collect();
						assert_eq!(table_of(&snapshot.table(name).unwrap()), kept);
					}
				}
				3 if snapshots.is_empty() => reader = None,
				_ => {}
			}
			if round % 50 == 49 {
				same(&store, &model);
				assert_eq!(accounted(&store), model.len() as u64, "round {}", round);
			}
			// The most cells that what is kept has taken.
			let usage = store.usage();
			most = most.max(usage.cells - usage.free - usage.free_list);
		}
		assert!(commits > 200 && drops > 20 && stops > 20);
		// What is given up is used again: the store is not many times
		// what was ever kept in it. It is some times that, as a run is
		// used again only for another of its length, and the values here
		// are of all lengths.
		let cells = store.usage().cells;
		assert!(cells < 4 * most, "{} for {}", cells, most);
		drop(snapshots);
		drop(reader);
		drop(store);
		let store = Store::open(&path).unwrap();
		same(&store, &model);
		assert_eq!(accounted(&store), model.len() as u64);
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

	/// Checks the trie that `snapshot` is of, and that each of the keys
	/// numbered up to `keys` has the value `value` in it.
	fn snapshot_has(snapshot: &Snapshot, keys: u64, value: &[u8]) {
		assert_eq!(snapshot.verify().unwrap().keys, keys);
		let table = snapshot.table(T).unwrap();
		for n in 0..keys {
			assert_eq!(
				table.get(&key(n)).unwrap().as_deref(),
				Some(value),
				"key {}",
				n
			);
		}
	}

	#[test]
	fn store_snapshot() {
		let (dir, path) = fresh("store_snapshot");
		let mut store = Store::open(&path).unwrap();
		let reader = store.reader();
		// Of a store with nothing in it.
		let empty = reader.snapshot();
		assert_eq!(empty.meta().txn, 0);
		assert!(empty.table(T).unwrap().is_empty());
		assert_eq!(empty.table_names().unwrap(), Vec::<String>::new());

		let mut txn = store.begin();
		for n in 0..50 {
			txn.put(T, &key(n), b"first").unwrap();
		}
		// What is not committed is in no snapshot.
		assert!(reader.snapshot().table(T).unwrap().is_empty());
		txn.commit().unwrap();
		let first = reader.snapshot();
		assert_eq!(first.meta(), store.meta());
		assert_eq!(first.table_names().unwrap(), [T]);
		snapshot_has(&first, 50, b"first");

		// What is committed after a snapshot is taken is not in it: it is
		// of the one commit, for as long as it is kept.
		let mut txn = store.begin();
		for n in 0..50 {
			txn.put(T, &key(n), b"second").unwrap();
		}
		txn.put("other", b"key", b"value").unwrap();
		txn.commit().unwrap();
		let second = reader.snapshot();
		let mut txn = store.begin();
		for n in 0..25 {
			assert!(txn.delete(T, &key(n)).unwrap());
		}
		txn.commit().unwrap();
		snapshot_has(&first, 50, b"first");
		assert_eq!(second.verify().unwrap().keys, 51);
		assert_eq!(
			second.table(T).unwrap().get(&key(3)).unwrap(),
			Some(b"second".to_vec())
		);
		assert_eq!(second.table_names().unwrap(), ["other", T]);
		assert!(empty.table(T).unwrap().is_empty());
		// One that is taken now has what is there now.
		let third = reader.snapshot();
		assert_eq!(third.table(T).unwrap().get(&key(3)).unwrap(), None);
		assert_eq!(
			third.table(T).unwrap().get(&key(30)).unwrap(),
			Some(b"second".to_vec())
		);
		assert_eq!(accounted(&store), 26);

		// It is read from another thread as well, with the store gone on
		// meanwhile.
		let reader = reader.clone();
		let thread = std::thread::spawn(move || {
			snapshot_has(&first, 50, b"first");
			reader.snapshot().meta().txn
		});
		assert_eq!(thread.join().unwrap(), 3);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_snapshot_keeps_cells() {
		// The same keys given new values over and over, with a snapshot
		// kept from before: nothing that the snapshot has is written
		// over, and so the file grows. When the snapshot is dropped, the
		// cells are used again, and it grows no more.
		let (dir, path) = fresh("store_snapshot_keeps_cells");
		let mut store = Store::open(&path).unwrap();
		let reader = store.reader();
		let round = |store: &mut Store, value: u8| {
			let mut txn = store.begin();
			for n in 0..100 {
				txn.put(T, &key(n), &[value; 40]).unwrap();
			}
			txn.commit().unwrap();
			fs::metadata(&path).unwrap().len()
		};
		let one = round(&mut store, 1);
		let kept = reader.snapshot();
		let mut sizes = vec![one];
		for value in 2..12 {
			sizes.push(round(&mut store, value));
			snapshot_has(&kept, 100, &[1; 40]);
			assert_eq!(accounted(&store), 100);
		}
		// Each round took new cells for all that it wrote.
		assert!(
			sizes.windows(2).all(|pair| pair[1] > pair[0]),
			"{:?}",
			sizes
		);
		assert!(sizes[10] > 5 * one, "{:?}", sizes);
		// A later snapshot does not keep what the first one did.
		let later = reader.snapshot();
		drop(kept);
		let grown = sizes[10];
		let mut after = Vec::new();
		for value in 12..22 {
			after.push(round(&mut store, value));
			snapshot_has(&later, 100, &[11; 40]);
			assert_eq!(accounted(&store), 100);
		}
		// What the first kept is used again, and goes a long way: a
		// round takes new cells for no more than the blocks of the lists
		// that it writes, which the later snapshot keeps back in their
		// turn, where it took new cells for all that it wrote.
		let each = sizes[10] - sizes[9];
		assert!(
			(after[0] - grown) * 3 <= each * 2,
			"{:?} after {}",
			after,
			grown
		);
		assert!(
			after
				.windows(2)
				.all(|pair| (pair[1] - pair[0]) * 3 <= each * 2),
			"{:?} after {:?}",
			after,
			sizes
		);
		drop(later);
		for value in 22..30 {
			round(&mut store, value);
		}
		assert_eq!(accounted(&store), 100);
		// With no snapshot, the file grows no more: what the snapshots
		// kept is all used again. It is not made shorter.
		let most = *after.iter().max().unwrap();
		assert!(fs::metadata(&path).unwrap().len() <= most);
		drop(store);
		drop(reader);

		// And it is whole when it is opened again.
		let store = Store::open(&path).unwrap();
		assert_eq!(accounted(&store), 100);
		assert_eq!(
			store.table(T).unwrap().get(&key(7)).unwrap(),
			Some(vec![29; 40])
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_snapshot_kept_long() {
		// A snapshot kept through very many commits, each of which
		// changes little: as a node's chain reads the store by the
		// commit of its last block, while the peers are written minute
		// after minute. What each commit gives up is kept back, and is
		// in blocks of its own, of which a commit writes none anew: so
		// each commit takes as many new cells as the one before, and no
		// more for all that is kept back by then. (Were what is kept
		// back written anew with each commit, as it once was, each
		// would take more than the last, without end.)
		let (dir, path) = fresh("store_snapshot_kept_long");
		let mut store = Store::open(&path).unwrap();
		store.unsynced = true;
		let reader = store.reader();
		let mut txn = store.begin();
		for n in 0..200 {
			txn.put(T, &key(n), &[1; 40]).unwrap();
		}
		txn.commit().unwrap();
		let kept = reader.snapshot();
		let put = |store: &mut Store, n: u32| {
			let mut txn = store.begin();
			txn.put(T, &key(u64::from(n % 7)), &n.to_be_bytes().repeat(10))
				.unwrap();
			txn.commit().unwrap();
			store.meta().cells
		};
		let cells: Vec<u64> = (0..3000).map(|n| put(&mut store, n)).collect();
		let grew = |from: usize, to: usize| cells[to] - cells[from];
		// As many in the last thousand as in the thousand before, to
		// within a little: and few in each.
		assert!(
			grew(1999, 2999) <= grew(999, 1999) + 64,
			"{} then {}",
			grew(999, 1999),
			grew(1999, 2999)
		);
		assert!(grew(999, 2999) / 2000 <= 8 * super::BLOCK_CELLS);
		snapshot_has(&kept, 200, &[1; 40]);
		assert_eq!(accounted(&store), 200);
		let held = store.held.len();
		assert!(held > 3000);
		// When the snapshot is dropped, all of it is let go of, at the
		// next commit: and the store grows no more, taking what was kept
		// back for a long while after.
		drop(kept);
		let after = put(&mut store, 5000);
		// (What is kept back then is the blocks that it was in, for the
		// one commit: there is a reader still.)
		assert!(store.held.len() < held / 16, "{}", store.held.len());
		assert_eq!(accounted(&store), 200);
		let later: Vec<u64> = (5001..5500).map(|n| put(&mut store, n)).collect();
		assert!(later.iter().all(|cells| *cells <= after + 64), "{}", after);
		assert_eq!(accounted(&store), 200);
		// And it is whole when it is opened again: as it is if it is
		// stopped with much kept back, which is all free then.
		let kept = reader.snapshot();
		for n in 6000..6300 {
			put(&mut store, n);
		}
		let usage = store.usage();
		drop((kept, store, reader));
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.usage(), usage);
		assert_eq!(accounted(&store), 200);
		let reopened = store.meta().cells;
		let later: Vec<u64> = (7000..7300).map(|n| put(&mut store, n)).collect();
		assert!(later.iter().all(|cells| *cells <= reopened + 64));
		assert_eq!(accounted(&store), 200);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_snapshot_crash() {
		// A store that stops with cells kept for a snapshot has them as
		// free when it is opened again, there being no snapshot then.
		let (dir, path) = fresh("store_snapshot_crash");
		let mut store = Store::open(&path).unwrap();
		let reader = store.reader();
		let round = |store: &mut Store, value: u8, commit: bool| {
			let mut txn = store.begin();
			for n in 0..100 {
				txn.put(T, &key(n), &[value; 40]).unwrap();
			}
			txn.finish(commit).unwrap();
		};
		round(&mut store, 1, true);
		let kept = reader.snapshot();
		round(&mut store, 2, true);
		round(&mut store, 3, true);
		assert!(!store.held.is_empty());
		let usage = store.usage();
		// Stopped when all of the next was written but its meta.
		round(&mut store, 4, false);
		snapshot_has(&kept, 100, &[1; 40]);
		drop(kept);
		drop(store);
		// The file is open, and no other may open it, for as long as
		// there is a reader of it.
		assert!(matches!(Store::open(&path), Err(ref err) if err.code() == Code::StoreLocked));
		drop(reader);

		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.meta().txn, 3);
		assert_eq!(store.usage(), usage);
		assert!(store.held.is_empty());
		assert_eq!(accounted(&store), 100);
		assert_eq!(
			store.table(T).unwrap().get(&key(7)).unwrap(),
			Some(vec![3; 40])
		);
		round(&mut store, 5, true);
		assert_eq!(accounted(&store), 100);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_snapshot_long() {
		// What a snapshot has is not used again while it is kept, however
		// long a run it is, and is when it is dropped.
		let (dir, path) = fresh("store_snapshot_long");
		let mut store = Store::open(&path).unwrap();
		let reader = store.reader();
		let put = |store: &mut Store, key: &[u8], value: &[u8]| {
			let mut txn = store.begin();
			txn.put(T, key, value).unwrap();
			txn.commit().unwrap();
			store.meta().cells
		};
		put(&mut store, b"small", b"1");
		let large = put(&mut store, b"large", &vec![1; 1000 * CELL_LEN]);
		let kept = reader.snapshot();
		let mut txn = store.begin();
		assert!(txn.delete(T, b"large").unwrap());
		txn.commit().unwrap();
		// The snapshot has the value still, and what is put now is put
		// elsewhere.
		let other = put(&mut store, b"other", &vec![2; 1000 * CELL_LEN]);
		assert!(other > large + 1000, "{} after {}", other, large);
		assert_eq!(
			kept.table(T).unwrap().get(b"large").unwrap(),
			Some(vec![1; 1000 * CELL_LEN])
		);
		assert_eq!(kept.verify().unwrap().keys, 2);
		assert_eq!(accounted(&store), 2);
		drop(kept);
		// With the snapshot gone, it is put where the first value was.
		let third = put(&mut store, b"third", &vec![3; 1000 * CELL_LEN]);
		assert!(third < other + 100, "{} after {}", third, other);
		assert_eq!(accounted(&store), 3);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_snapshot_threads() {
		// One thread writes, commit after commit, and others read. In
		// each commit every key has the one value: a snapshot that had
		// two values in it would be of no one commit.
		let (dir, path) = fresh("store_snapshot_threads");
		let mut store = Store::open(&path).unwrap();
		let mut txn = store.begin();
		for n in 0..30 {
			txn.put(T, &key(n), &[0; 20]).unwrap();
		}
		txn.commit().unwrap();
		let done = Arc::new(AtomicBool::new(false));
		let (ready, readied) = std::sync::mpsc::channel();
		let readers: Vec<_> = (0..3)
			.map(|_| {
				let (reader, done) = (store.reader(), Arc::clone(&done));
				let ready = ready.clone();
				std::thread::spawn(move || {
					let mut seen = Vec::new();
					// Once at the least, and then until it is told to
					// stop: it is not for the test to say how soon a
					// thread comes to run.
					loop {
						let snapshot = reader.snapshot();
						let table = snapshot.table(T).unwrap();
						let mut values = Vec::new();
						table
							.scan(b"", &mut |_, value| {
								values.push(value.to_vec());
								true
							})
							.unwrap();
						assert_eq!(values.len(), 30);
						assert!(values.iter().all(|value| *value == values[0]));
						assert_eq!(values[0], [snapshot.meta().txn as u8 - 1; 20]);
						seen.push(snapshot.meta().txn);
						// After the first, the thread that writes is told
						// that this one reads.
						if seen.len() == 1 {
							ready.send(()).unwrap();
						}
						if done.load(Ordering::Relaxed) {
							break;
						}
					}
					seen
				})
			})
			.collect();
		// Nothing is written until all of them read.
		for _ in 0..3 {
			readied.recv().unwrap();
		}
		for round in 1..150u8 {
			let mut txn = store.begin();
			for n in 0..30 {
				txn.put(T, &key(n), &[round; 20]).unwrap();
			}
			txn.commit().unwrap();
		}
		done.store(true, Ordering::Relaxed);
		for reader in readers {
			let seen = reader.join().unwrap();
			// Each read many snapshots, of commits that came one after
			// another.
			assert!(!seen.is_empty());
			assert!(seen.windows(2).all(|pair| pair[0] <= pair[1]));
		}
		// With the readers gone, all that was kept for them is free.
		drop(store.begin());
		assert!(store.held.is_empty());
		assert_eq!(accounted(&store), 30);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn store_reader_sent() {
		// A reader, and a snapshot, may go to another thread.
		fn sent<T: Send + Sync>() {}
		sent::<Reader>();
		sent::<Snapshot>();
	}
}
