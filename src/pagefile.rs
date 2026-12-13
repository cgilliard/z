//! A file of pages that are written once and never changed, under a root
//! record that says which of them are the state.
//!
//! # Layout
//!
//! The file is counted in units of [`UNIT`] bytes. The first
//! [`HEADER_UNITS`] of them hold two slots for the root record; the rest
//! is pages, each an [`Extent`] of whole units. All numbers have their
//! least byte first.
//!
//! ```text
//! page := checksum (4) | length (4) | payload | zeros to the unit
//! root := magic (8) | sequence (8) | length (4) | payload | zeros | checksum (4)
//! ```
//!
//! A page's checksum is of where it lies as well as of what it holds, so
//! a page read from the wrong place is refused as a damaged one is. A
//! root record is one unit, which a disk writes whole or not at all, and
//! the two slots are in different blocks of 4 KiB, so that a write of one
//! that is cut short cannot harm the other.
//!
//! # A transaction
//!
//! There is one at a time ([`PageFile::begin`]). It writes new pages into
//! free space, and names the pages that it replaces ([`Txn::free`]),
//! which are left as they are. To commit, the pages are made durable;
//! then the root record with the next sequence number is written to the
//! slot that the last one is not in, and that is made durable. The record
//! is the commit: before it is whole, the file holds the old state and
//! some pages that nothing reaches; after, it holds the new.
//!
//! A transaction that is dropped without a commit gives back what it
//! took, and the file is as it was.
//!
//! # Opening
//!
//! The root record is the valid one with the higher sequence number. The
//! map of free space is not stored: whoever knows what the pages mean
//! walks them from the root as it was at the opening, marks each one
//! ([`PageFile::mark`]), and then seals the map ([`PageFile::seal`]). The
//! pages of a transaction that never committed are reached by nothing,
//! and so are free.
//!
//! A large file has millions of pages to walk, and transactions do not
//! wait for that. Until the map is sealed a new page goes past the end of
//! the file as it was opened, where nothing can be, and no page is given
//! back: what transactions free in the meantime waits, and is given back
//! at the sealing, when every page of the root at the opening has been
//! marked and the map is whole.
//!
//! No page that the root reaches lies past the end of the file as it was
//! opened: one that is said to is refused when it is marked, before the
//! map is made long enough to hold it.
//!
//! # The root before
//!
//! The slot that the last root record is not in holds the one before it,
//! until the next commit writes over it. If the last record is found
//! damaged at an opening, that one is the root: so its pages are kept as
//! they are for as long as it is there. The pages that a commit frees
//! are given back only once the commit after it is durable; and a file
//! that was opened gives out no space that is free until its first
//! commit is, since what the root before the opening reaches is not
//! known.
//!
//! # Readers
//!
//! A [`Pin`] is a root record held: the pages that it reaches are not
//! used again while it is held, however many transactions commit in the
//! meantime. A page that a transaction frees goes back to the map once
//! the commit after its own is durable and no pin is older than its own.
//!
//! # Errors
//!
//! What is read that is not what was written, or a file whose pages
//! contradict each other, is [`Code::StoreCorrupt`]. A commit that failed
//! while its root record was written leaves the file refusing every
//! transaction after with [`Code::StoreFailed`], since whether it took is
//! not known. Errors of the system come as they are.

use crate::backend::{Backend, ReadReq, WriteReq};
use crate::crc32c::crc32c;
use crate::error::{Code, Error};
use crate::freemap::FreeMap;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// How many bytes are in a unit of the file: what a disk writes whole.
pub const UNIT: usize = 512;
/// How many units at the start of the file are kept for the root
/// record's two slots.
pub const HEADER_UNITS: u64 = 16;
/// Where the two slots are: in different blocks of 4 KiB of the disk.
const SLOTS: [u64; 2] = [0, 4096];
/// What a root record begins with.
const MAGIC: [u8; 8] = *b"tabstate";
/// How many bytes of a root record are before its payload, and after.
const ROOT_HEAD: usize = 20;
const ROOT_TAIL: usize = 4;
/// The most that a root record's payload can be.
pub const ROOT_MAX: usize = UNIT - ROOT_HEAD - ROOT_TAIL;
/// How many bytes of a page are before its payload.
const PAGE_HEAD: usize = 8;
/// The longest page, in units: 64 KiB.
pub const MAX_UNITS: u32 = 128;
/// A transaction's pages are written out whenever this many bytes of
/// them wait.
const WRITE_BUFFER: usize = 1 << 20;

/// The error of whatever is read that is not what was written.
fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// Where a page lies: `units` units from the unit `start`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Extent {
	pub start: u64,
	pub units: u32,
}

impl Extent {
	/// How many units a page of `payload` bytes takes.
	pub const fn units_for(payload: usize) -> u32 {
		(payload + PAGE_HEAD).div_ceil(UNIT) as u32
	}

	/// The most payload that a page of `units` units holds.
	pub const fn capacity(units: u32) -> usize {
		units as usize * UNIT - PAGE_HEAD
	}

	/// How many bytes of the file this page takes: what a buffer to read
	/// it into must hold.
	pub const fn bytes(&self) -> usize {
		self.units as usize * UNIT
	}

	const fn offset(&self) -> u64 {
		self.start * UNIT as u64
	}

	/// The checksum of a page here of `payload`: of where it is, as well
	/// as of what it holds.
	fn checksum(&self, payload: &[u8]) -> u32 {
		let len = (payload.len() as u32).to_le_bytes();
		crc32c(&[&self.start.to_le_bytes(), &len, payload])
	}

	/// Writes the page of `payload` into `out`, which is this extent's
	/// bytes.
	fn encode(&self, payload: &[u8], out: &mut [u8]) {
		debug_assert!(out.len() == self.bytes() && payload.len() <= Self::capacity(self.units));
		out[..4].copy_from_slice(&self.checksum(payload).to_le_bytes());
		out[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
		out[PAGE_HEAD..PAGE_HEAD + payload.len()].copy_from_slice(payload);
		out[PAGE_HEAD + payload.len()..].fill(0);
	}

	/// The payload of the page that was read into `raw` from this extent,
	/// if it is the page that was written here.
	pub fn payload<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], Error> {
		if raw.len() < self.bytes() || self.units == 0 {
			return Err(corrupt());
		}
		let sum = u32::from_le_bytes(raw[..4].try_into().unwrap());
		let len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
		if len > Self::capacity(self.units) {
			return Err(corrupt());
		}
		let payload = &raw[PAGE_HEAD..PAGE_HEAD + len];
		if self.checksum(payload) != sum {
			return Err(corrupt());
		}
		Ok(payload)
	}
}

/// A root record: the sequence number of the commit that wrote it, and
/// what that commit said the state is.
#[derive(Clone, Copy)]
pub struct Root {
	pub seq: u64,
	len: u16,
	bytes: [u8; ROOT_MAX],
}

impl Root {
	/// The record of `seq` with `payload`, which is at most [`ROOT_MAX`]
	/// bytes: a longer one is a fault in the program, and stops it.
	fn new(seq: u64, payload: &[u8]) -> Self {
		assert!(
			payload.len() <= ROOT_MAX,
			"a root record's payload is at most {ROOT_MAX} bytes"
		);
		let mut bytes = [0u8; ROOT_MAX];
		bytes[..payload.len()].copy_from_slice(payload);
		Self {
			seq,
			len: payload.len() as u16,
			bytes,
		}
	}

	/// What the commit said the state is.
	pub fn payload(&self) -> &[u8] {
		&self.bytes[..self.len as usize]
	}

	fn encode(&self) -> [u8; UNIT] {
		let mut out = [0u8; UNIT];
		let len = self.len as usize;
		out[..8].copy_from_slice(&MAGIC);
		out[8..16].copy_from_slice(&self.seq.to_le_bytes());
		out[16..20].copy_from_slice(&(len as u32).to_le_bytes());
		out[ROOT_HEAD..ROOT_HEAD + len].copy_from_slice(self.payload());
		let sum = crc32c(&[&out[..ROOT_HEAD + len]]);
		out[UNIT - ROOT_TAIL..].copy_from_slice(&sum.to_le_bytes());
		out
	}

	/// The record in `raw`, if there is a whole one: what is not, from a
	/// write cut short or bits that rotted, is none.
	fn decode(raw: &[u8; UNIT]) -> Option<Self> {
		if raw[..8] != MAGIC {
			return None;
		}
		let seq = u64::from_le_bytes(raw[8..16].try_into().unwrap());
		let len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
		if len > ROOT_MAX
			|| raw[ROOT_HEAD + len..UNIT - ROOT_TAIL]
				.iter()
				.any(|b| *b != 0)
		{
			return None;
		}
		let sum = u32::from_le_bytes(raw[UNIT - ROOT_TAIL..].try_into().unwrap());
		let whole = crc32c(&[&raw[..ROOT_HEAD + len]]) == sum;
		whole.then(|| Self::new(seq, &raw[ROOT_HEAD..ROOT_HEAD + len]))
	}

	/// Where a record of the sequence number `seq` is written: the slots
	/// are taken in turn.
	const fn slot(seq: u64) -> u64 {
		SLOTS[(seq % 2) as usize]
	}
}

impl std::fmt::Debug for Root {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "Root {{ seq: {}, {} bytes }}", self.seq, self.len)
	}
}

/// Anything that pages are read through: the file, a pin, a
/// transaction.
pub trait ReadPages {
	/// Reads the page at `e` into `buf`, which is at least
	/// [`Extent::bytes`] long, and returns its payload.
	fn read_page<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error>;

	/// Reads many pages, each into its buffer, which is at least
	/// [`Extent::bytes`] long: each is then to be opened with
	/// [`Extent::payload`]. One after another, unless what reads them
	/// can do better ([`PageFile::read_many`]).
	fn read_pages(&self, pages: &mut [(Extent, &mut [u8])]) -> Result<(), Error> {
		for (e, buf) in pages.iter_mut() {
			self.read_page(*e, buf)?;
		}
		Ok(())
	}
}

impl<B: Backend> ReadPages for PageFile<B> {
	fn read_page<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.read(e, buf)
	}

	fn read_pages(&self, pages: &mut [(Extent, &mut [u8])]) -> Result<(), Error> {
		self.read_many(pages)
	}
}

impl<B: Backend> ReadPages for Pin<'_, B> {
	fn read_page<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.read(e, buf)
	}

	fn read_pages(&self, pages: &mut [(Extent, &mut [u8])]) -> Result<(), Error> {
		self.file.read_many(pages)
	}
}

impl<B: Backend> ReadPages for Txn<'_, B> {
	fn read_page<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.read(e, buf)
	}
}

/// What a page file knows of itself, behind its lock.
struct State {
	/// The last committed root record.
	root: Root,
	map: FreeMap,
	/// Whether the map is whole: every page that is reached, marked.
	sealed: bool,
	/// Until it is, the unit that the next new page takes: past the end
	/// of the file as it was opened.
	append: u64,
	/// One past the last unit of the file as it was opened: no page that
	/// the root at the opening reaches lies past it.
	limit: u64,
	/// Whether space that is free may be given out: not in a file that
	/// was opened until its first commit is durable, as the root before
	/// the one at the opening may reach what the map has as free.
	reuse: bool,
	/// The pages freed by the commit of each sequence number, oldest
	/// first, that a pin may still reach, or the root before the last.
	pending: VecDeque<(u64, Vec<Extent>)>,
	/// How many pins hold each sequence number.
	pins: BTreeMap<u64, usize>,
	/// Whether a commit failed where what the file holds can no longer
	/// be known.
	poisoned: bool,
}

impl State {
	/// Gives back the pages that no pin can reach any more, nor the root
	/// before the last: those freed by a commit that is no later than
	/// the oldest pin's root, and is before the last commit.
	fn release(&mut self) {
		// Not before the map is whole: a page freed may not be marked
		// yet, and would be marked after.
		if !self.sealed {
			return;
		}
		// What the last commit freed, the root before it reaches: and
		// that root is the one a file is opened at whose last root
		// record is found damaged.
		let before = self.root.seq.saturating_sub(1);
		let pinned = self.pins.keys().next().copied().unwrap_or(u64::MAX);
		let oldest = pinned.min(before);
		while let Some((seq, _)) = self.pending.front()
			&& *seq <= oldest
		{
			let (_, freed) = self.pending.pop_front().unwrap();
			for e in freed {
				self.map.release(e.start, e.units as u64);
			}
		}
	}

	/// How many units are kept for the root before the last and for
	/// nothing else: what the last commit freed, where the map is whole
	/// and no pin is older than that commit.
	fn kept_back(&self) -> u64 {
		let pinned = self.pins.keys().next().copied().unwrap_or(u64::MAX);
		if !self.sealed || pinned < self.root.seq {
			return 0;
		}
		let last = self.pending.iter().filter(|(seq, _)| *seq == self.root.seq);
		last.flat_map(|(_, freed)| freed)
			.map(|e| e.units as u64)
			.sum()
	}
}

/// A file of pages under a root record.
pub struct PageFile<B: Backend> {
	backend: B,
	state: Mutex<State>,
	/// Held by the one transaction there is.
	writer: Mutex<()>,
	/// Set to stop a making of the map that is under way.
	stop: AtomicBool,
}

impl<B: Backend> PageFile<B> {
	/// Makes an empty file of `backend`, which must hold nothing: a root
	/// record of the sequence number 0 with no payload, made durable.
	pub fn create(backend: B) -> Result<Self, Error> {
		if !backend.is_empty()? {
			return Err(Code::Io(io::ErrorKind::AlreadyExists).into());
		}
		Self::make(backend)
	}

	/// Writes the start of a file into `backend`: the header, all zeros,
	/// and the first root record in it, made durable.
	fn make(backend: B) -> Result<Self, Error> {
		let root = Root::new(0, &[]);
		// Both slots' blocks are there from the start, so that to read
		// the other slot is never to read past the end.
		backend.write_at(0, &vec![0u8; HEADER_UNITS as usize * UNIT])?;
		backend.write_at(Root::slot(0), &root.encode())?;
		backend.sync()?;
		Ok(Self::with(backend, root, true, HEADER_UNITS))
	}

	/// Opens the file of `backend` at its last committed root. Its map of
	/// free space is empty: every page that the root reaches is to be
	/// marked ([`PageFile::mark`]), and the map sealed
	/// ([`PageFile::seal`]), before space is given out again.
	pub fn open(backend: B) -> Result<Self, Error> {
		let mut best: Option<Root> = None;
		for at in SLOTS {
			let mut raw = [0u8; UNIT];
			// A slot that cannot be read is not a slot with nothing in
			// it: it may hold the last root, and the one before it be of
			// pages written over since. Only a file that ends before the
			// slot has none there.
			match backend.read_at(at, &mut raw) {
				Ok(()) => {}
				Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => continue,
				Err(err) => return Err(err.into()),
			}
			if let Some(root) = Root::decode(&raw)
				&& Root::slot(root.seq) == at
				&& best.is_none_or(|b| root.seq > b.seq)
			{
				best = Some(root);
			}
		}
		let root = best.ok_or_else(corrupt)?;
		let end = backend.len()?.div_ceil(UNIT as u64);
		Ok(Self::with(backend, root, false, end))
	}

	/// Opens the file of `backend`, or makes it if there is none: if there
	/// is nothing at all, or only the start of one whose making was cut
	/// short before its first root record was durable, when no page can
	/// have been written.
	pub fn open_or_create(backend: B) -> Result<Self, Error> {
		let len = backend.len()?;
		if len == 0 {
			return Self::create(backend);
		}
		// Asked before `open` takes the backend: a file with pages and no
		// valid root record is damaged, and is not a beginning.
		let mut valid = false;
		for at in SLOTS {
			let mut raw = [0u8; UNIT];
			valid |= backend.read_at(at, &mut raw).is_ok()
				&& Root::decode(&raw).is_some_and(|r| Root::slot(r.seq) == at);
		}
		if valid || len > HEADER_UNITS * UNIT as u64 {
			return Self::open(backend);
		}
		Self::make(backend)
	}

	fn with(backend: B, root: Root, sealed: bool, end: u64) -> Self {
		let state = State {
			root,
			map: FreeMap::new(HEADER_UNITS),
			sealed,
			append: end.max(HEADER_UNITS),
			limit: end,
			reuse: sealed,
			pending: VecDeque::new(),
			pins: BTreeMap::new(),
			poisoned: false,
		};
		Self {
			backend,
			state: Mutex::new(state),
			writer: Mutex::new(()),
			stop: AtomicBool::new(false),
		}
	}

	/// The state, taken even from a thread that died with it: nothing is
	/// done with it held that leaves it half changed.
	fn state(&self) -> MutexGuard<'_, State> {
		self.state.lock().unwrap_or_else(|dead| dead.into_inner())
	}

	/// The file the pages are in.
	pub fn backend(&self) -> &B {
		&self.backend
	}

	/// The last committed root record.
	pub fn root(&self) -> Root {
		self.state().root
	}

	/// How many units of the file are in use, and one past the last of
	/// them. Those that are kept only for the root before the last,
	/// which nothing reads while the file is open, are not counted as in
	/// use, though no page is written to them.
	pub fn space(&self) -> (u64, u64) {
		let s = self.state();
		(s.map.used() - s.kept_back(), s.map.end())
	}

	/// Marks a page that the root reaches, while the map is being made.
	/// It is [`Code::StoreCorrupt`] if it runs into the header or into a
	/// page marked already, or past the end of the file as it was opened:
	/// the file's pages contradict each other, or are not all there.
	pub fn mark(&self, e: Extent) -> Result<(), Error> {
		if self.stop.load(Ordering::Relaxed) {
			return Err(Code::Io(io::ErrorKind::Interrupted).into());
		}
		let mut s = self.state();
		assert!(!s.sealed, "the map is sealed");
		// Looked at before the map is made as long as the page is far.
		let end = e.start.checked_add(e.units as u64);
		let within = e.units > 0 && e.units <= MAX_UNITS && end.is_some_and(|end| end <= s.limit);
		if !within || !s.map.mark(e.start, e.units as u64) {
			return Err(corrupt());
		}
		Ok(())
	}

	/// Says that every page the root at the opening reaches is marked:
	/// the rest of the file is free, and what transactions have freed
	/// since is given back. (A file just made is sealed already.)
	pub fn seal(&self) {
		let mut s = self.state();
		s.sealed = true;
		s.release();
	}

	/// Whether the map of free space is whole.
	pub fn is_sealed(&self) -> bool {
		self.state().sealed
	}

	/// Has any marking under way fail, as [`io::ErrorKind::Interrupted`]:
	/// for closing a file whose map is still being made.
	pub fn stop_marking(&self) {
		self.stop.store(true, Ordering::Relaxed);
	}

	/// Refuses every transaction after this: for when what marks the
	/// pages finds the file damaged.
	pub fn poison(&self) {
		self.state().poisoned = true;
	}

	/// Takes `units` units for a new page: from the map once it is
	/// whole and space that is free may be given out, and until then
	/// past the end. Nothing is past the end: it is
	/// [`Code::StoreCorrupt`] if the map has something there.
	fn alloc(&self, units: u32) -> Result<u64, Error> {
		let mut s = self.state();
		if s.sealed && s.reuse {
			return Ok(s.map.alloc(units));
		}
		let start = s.append;
		if !s.map.mark(start, units as u64) {
			return Err(corrupt());
		}
		s.append += units as u64;
		Ok(start)
	}

	/// Reads the page at `e` into `buf`, which is at least
	/// [`Extent::bytes`] long, and returns its payload; or
	/// [`Code::StoreCorrupt`] if what is there is not the page that was
	/// written.
	pub fn read<'a>(&self, e: Extent, buf: &'a mut [u8]) -> Result<&'a [u8], Error> {
		let buf = buf.get_mut(..e.bytes()).ok_or_else(corrupt)?;
		self.backend.read_at(e.offset(), buf)?;
		e.payload(buf)
	}

	/// Reads many pages at once, each into its buffer, which is at least
	/// [`Extent::bytes`] long. Each is then to be checked and opened with
	/// [`Extent::payload`].
	pub fn read_many(&self, pages: &mut [(Extent, &mut [u8])]) -> Result<(), Error> {
		let mut reads = Vec::with_capacity(pages.len());
		for (e, buf) in pages.iter_mut() {
			let buf = buf.get_mut(..e.bytes()).ok_or_else(corrupt)?;
			reads.push(ReadReq {
				offset: e.offset(),
				buf,
			});
		}
		Ok(self.backend.read_many(&mut reads)?)
	}

	/// Holds the present root: its pages can be read until the pin is
	/// dropped.
	pub fn pin(&self) -> Pin<'_, B> {
		let mut s = self.state();
		let root = s.root;
		*s.pins.entry(root.seq).or_insert(0) += 1;
		Pin { file: self, root }
	}

	/// Begins a transaction, once the one before it has ended. It need
	/// not wait for the map of free space. It is [`Code::StoreFailed`] if
	/// a commit has failed, or the file was found damaged: then it is to
	/// be opened again.
	pub fn begin(&self) -> Result<Txn<'_, B>, Error> {
		let guard = self.writer.lock().unwrap_or_else(|dead| dead.into_inner());
		if self.state().poisoned {
			return Err(Code::StoreFailed.into());
		}
		Ok(Txn {
			file: self,
			_guard: guard,
			inner: Mutex::new(Pending::default()),
			committed: false,
		})
	}
}

/// A root record held, and with it every page that it reaches.
pub struct Pin<'a, B: Backend> {
	file: &'a PageFile<B>,
	root: Root,
}

impl<B: Backend> Pin<'_, B> {
	/// The root record that is held.
	pub fn root(&self) -> &Root {
		&self.root
	}

	/// As [`PageFile::read`], of a page that this pin's root reaches.
	pub fn read<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.file.read(e, buf)
	}
}

impl<B: Backend> Drop for Pin<'_, B> {
	fn drop(&mut self) {
		self.file.unpin(self.root.seq);
	}
}

impl<B: Backend> PageFile<B> {
	/// Holds the present root, as [`PageFile::pin`] does, for whoever
	/// shares the file: what holds it need not be dropped before any
	/// one of them is.
	pub fn hold(self: &Arc<Self>) -> Held<B> {
		let pin = self.pin();
		let root = pin.root;
		std::mem::forget(pin);
		Held {
			file: Arc::clone(self),
			root,
		}
	}

	/// Lets go of a pin of the root of the sequence number `seq`.
	fn unpin(&self, seq: u64) {
		let mut s = self.state();
		let count = s.pins.get_mut(&seq).expect("a pin is counted");
		*count -= 1;
		if *count == 0 {
			s.pins.remove(&seq);
			s.release();
		}
	}
}

/// A root record held, as by a [`Pin`], with the file shared.
pub struct Held<B: Backend> {
	file: Arc<PageFile<B>>,
	root: Root,
}

impl<B: Backend> Held<B> {
	/// The root record that is held.
	pub fn root(&self) -> &Root {
		&self.root
	}

	/// The file it is a root of.
	pub fn file(&self) -> &Arc<PageFile<B>> {
		&self.file
	}

	/// As [`PageFile::read`], of a page that this root reaches.
	pub fn read<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.file.read(e, buf)
	}
}

#[cfg(test)]
impl<B: Backend> Held<B> {
	/// Writes to `to`, which holds nothing, the file as of the root that
	/// is held: every byte of it, and the held root as the one root
	/// record. The pages that the root reaches are not written while it
	/// is held, so what is read of them is whole, whatever else is being
	/// written meanwhile; what else is copied is reached by nothing.
	pub fn copy_to(&self, to: &impl Backend) -> Result<(), Error> {
		const AT_ONCE: u64 = 1 << 20;
		let len = self.file.backend.len()?;
		let mut buf = vec![0u8; AT_ONCE as usize];
		let mut at = 0;
		while at < len {
			let n = (len - at).min(AT_ONCE) as usize;
			self.file.backend.read_at(at, &mut buf[..n])?;
			to.write_at(at, &buf[..n])?;
			at += n as u64;
		}
		for slot in SLOTS {
			to.write_at(slot, &[0u8; UNIT])?;
		}
		to.write_at(Root::slot(self.root.seq), &self.root.encode())?;
		Ok(to.sync()?)
	}
}

impl<B: Backend> Drop for Held<B> {
	fn drop(&mut self) {
		self.file.unpin(self.root.seq);
	}
}

impl<B: Backend> ReadPages for Held<B> {
	fn read_page<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		self.read(e, buf)
	}

	fn read_pages(&self, pages: &mut [(Extent, &mut [u8])]) -> Result<(), Error> {
		self.file.read_many(pages)
	}
}

/// A transaction: the one writer, until it commits or is dropped.
///
/// Its pages may be written from several threads at once, as when a
/// pass over the state is split among them: what it holds is behind a
/// lock, which is taken for no longer than it takes to place a page.
pub struct Txn<'a, B: Backend> {
	file: &'a PageFile<B>,
	_guard: MutexGuard<'a, ()>,
	inner: Mutex<Pending>,
	committed: bool,
}

/// Pages encoded and not yet in the file, with where each lies.
#[derive(Default)]
struct Batch {
	/// The pages, end to end.
	buffer: Vec<u8>,
	/// Where each of them goes, in the order they lie in the buffer.
	queued: Vec<Extent>,
	/// Where each is in the buffer, by its first unit.
	index: HashMap<u64, usize>,
}

impl Batch {
	fn page(&self, e: Extent) -> Option<&[u8]> {
		self.index
			.get(&e.start)
			.map(|at| &self.buffer[*at..*at + e.bytes()])
	}
}

/// What a transaction holds until it commits.
#[derive(Default)]
struct Pending {
	/// The pages being gathered.
	open: Batch,
	/// Batches on their way to the file, each written by the thread that
	/// filled it, with the lock let go: their pages are read from here
	/// until they are there.
	leaving: Vec<Arc<Batch>>,
	/// Every page this transaction has taken.
	allocated: Vec<Extent>,
	/// Every page it replaces.
	freed: Vec<Extent>,
	/// How many bytes of pages have reached the file.
	written: u64,
}

impl<B: Backend> Txn<'_, B> {
	fn inner(&self) -> MutexGuard<'_, Pending> {
		self.inner.lock().unwrap_or_else(|dead| dead.into_inner())
	}

	/// Writes a new page of `payload`, and returns where it is. A payload
	/// longer than a page of [`MAX_UNITS`] holds is a fault in the
	/// program, and stops it.
	pub fn write(&self, payload: &[u8]) -> Result<Extent, Error> {
		let units = Extent::units_for(payload.len());
		assert!(
			units <= MAX_UNITS,
			"a page of {} bytes is too long",
			payload.len()
		);
		let e = Extent {
			start: self.file.alloc(units)?,
			units,
		};
		// Encoded with no lock held: the lock is for placing it.
		let mut page = [0u8; 4096];
		let mut long = Vec::new();
		let bytes: &mut [u8] = if e.bytes() <= page.len() {
			&mut page[..e.bytes()]
		} else {
			long.resize(e.bytes(), 0);
			&mut long
		};
		e.encode(payload, bytes);
		let full = {
			let mut p = self.inner();
			p.allocated.push(e);
			let at = p.open.buffer.len();
			p.open.buffer.extend_from_slice(bytes);
			p.open.index.insert(e.start, at);
			p.open.queued.push(e);
			if p.open.buffer.len() >= WRITE_BUFFER {
				let batch = Arc::new(std::mem::take(&mut p.open));
				p.leaving.push(batch.clone());
				Some(batch)
			} else {
				None
			}
		};
		if let Some(batch) = full {
			self.flush(&batch)?;
		}
		Ok(e)
	}

	/// Names a page of the state before this transaction that the state
	/// after it does not reach. It is not touched, and is not used again
	/// until the commit after this one is durable and no pin reaches it.
	pub fn free(&self, e: Extent) {
		debug_assert!(
			{
				let s = self.file.state();
				!s.sealed || s.map.is_used(e.start, e.units as u64)
			},
			"freed a page that is not in use"
		);
		self.inner().freed.push(e);
	}

	/// As [`PageFile::read`]; but a page that this transaction wrote is
	/// read as it was written, whether it has reached the file or not.
	pub fn read<'b>(&self, e: Extent, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
		{
			let p = self.inner();
			let waiting = p
				.open
				.page(e)
				.or_else(|| p.leaving.iter().find_map(|b| b.page(e)));
			if let Some(page) = waiting {
				let buf = buf.get_mut(..e.bytes()).ok_or_else(corrupt)?;
				buf.copy_from_slice(page);
				return e.payload(buf);
			}
		}
		self.file.read(e, buf)
	}

	/// How many bytes of pages have been written so far, those that are
	/// still waiting among them.
	pub fn written(&self) -> u64 {
		let p = self.inner();
		let leaving: usize = p.leaving.iter().map(|b| b.buffer.len()).sum();
		p.written + (p.open.buffer.len() + leaving) as u64
	}

	/// Hands a batch's pages to the backend, with no lock held: pages
	/// that lie one after another in the file go as one write.
	fn flush(&self, batch: &Arc<Batch>) -> Result<(), Error> {
		// In the file's order, whatever order the threads took them in.
		let mut at = 0;
		let mut pages: Vec<(Extent, usize)> = batch
			.queued
			.iter()
			.map(|e| {
				at += e.bytes();
				(*e, at - e.bytes())
			})
			.collect();
		pages.sort_unstable_by_key(|p| p.0.start);
		let mut runs: Vec<Vec<u8>> = Vec::new();
		let mut writes: Vec<(u64, usize)> = Vec::new();
		let mut direct: Vec<WriteReq<'_>> = Vec::new();
		let mut i = 0;
		while i < pages.len() {
			// A run of pages, one after another in the file.
			let mut j = i + 1;
			while j < pages.len()
				&& pages[j].0.offset() == pages[j - 1].0.offset() + pages[j - 1].0.bytes() as u64
			{
				j += 1;
			}
			let in_buffer =
				(i + 1..j).all(|k| pages[k].1 == pages[k - 1].1 + pages[k - 1].0.bytes());
			if in_buffer {
				let end = pages[j - 1].1 + pages[j - 1].0.bytes();
				direct.push(WriteReq {
					offset: pages[i].0.offset(),
					data: &batch.buffer[pages[i].1..end],
				});
			} else {
				// Neighbours in the file that are not neighbours in the
				// buffer are brought together.
				let mut run = Vec::new();
				for (e, at) in &pages[i..j] {
					run.extend_from_slice(&batch.buffer[*at..*at + e.bytes()]);
				}
				writes.push((pages[i].0.offset(), runs.len()));
				runs.push(run);
			}
			i = j;
		}
		direct.extend(writes.iter().map(|(offset, k)| WriteReq {
			offset: *offset,
			data: &runs[*k],
		}));
		self.file.backend.write_many(&direct)?;
		let mut p = self.inner();
		p.written += batch.buffer.len() as u64;
		p.leaving.retain(|b| !Arc::ptr_eq(b, batch));
		Ok(())
	}

	/// Commits: the pages are made durable, and then the root record of
	/// `payload` is. Returns the record's sequence number. A payload
	/// longer than [`ROOT_MAX`] is a fault in the program, and stops it.
	///
	/// On an error before the record is written, the transaction is
	/// dropped and the file is as it was. On an error while the record is
	/// written or made durable, whether it took is not known: the file
	/// refuses every transaction after, with [`Code::StoreFailed`], until
	/// it is opened again.
	pub fn commit(mut self, payload: &[u8]) -> Result<u64, Error> {
		let last = {
			let mut p = self.inner();
			// A batch that was not written, its error passed over by
			// whoever made it: what is committed would reach pages that
			// are not in the file. That is a fault of the caller.
			if !p.leaving.is_empty() {
				return Err(Code::Fault.into());
			}
			let batch = Arc::new(std::mem::take(&mut p.open));
			p.leaving.push(batch.clone());
			batch
		};
		self.flush(&last)?;
		self.file.backend.sync()?;
		let root = Root::new(self.file.root().seq + 1, payload);
		let backend = &self.file.backend;
		let recorded = backend
			.write_at(Root::slot(root.seq), &root.encode())
			.and_then(|()| backend.sync());
		let freed = std::mem::take(&mut self.inner().freed);
		let mut s = self.file.state();
		self.committed = true;
		if let Err(err) = recorded {
			s.poisoned = true;
			return Err(err.into());
		}
		s.root = root;
		// The root before the one at the opening is written over now.
		s.reuse = true;
		s.pending.push_back((root.seq, freed));
		s.release();
		Ok(root.seq)
	}
}

impl<B: Backend> Drop for Txn<'_, B> {
	/// Without a commit, what was taken is given back: nothing reaches it.
	fn drop(&mut self) {
		if !self.committed {
			let allocated = std::mem::take(&mut self.inner().allocated);
			let mut s = self.file.state();
			for e in allocated {
				s.map.release(e.start, e.units as u64);
			}
		}
	}
}

#[cfg(test)]
mod test {
	use crate::backend::{Backend, DirLock, FileBackend};
	use crate::error::{Code, Error};
	use crate::pagefile::{
		Extent, HEADER_UNITS, MAX_UNITS, PageFile, ROOT_MAX, Root, SLOTS, UNIT, WRITE_BUFFER,
		corrupt,
	};
	use crate::pagetest::{Lost, MemBackend, Rng};
	use crate::testing::{Removed, scratch};
	use std::io;

	fn page_of(file: &PageFile<MemBackend>, e: Extent) -> Result<Vec<u8>, Error> {
		let mut buf = vec![0u8; e.bytes()];
		file.read(e, &mut buf).map(|p| p.to_vec())
	}

	#[test]
	fn pagefile_sizes() {
		assert_eq!(ROOT_MAX, 488);
		let units = (
			Extent::units_for(0),
			Extent::units_for(504),
			Extent::units_for(505),
		);
		assert_eq!(units, (1, 1, 2));
		assert_eq!((Extent::capacity(1), Extent::capacity(8)), (504, 4088));
		assert_eq!(Extent::units_for(Extent::capacity(MAX_UNITS)), MAX_UNITS);
	}

	#[test]
	fn pagefile_commits_read_back() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		assert_eq!((file.root().seq, file.root().payload().len()), (0, 0));
		assert_eq!(file.space(), (HEADER_UNITS, HEADER_UNITS));
		// Only an empty backend can be made a file of.
		let made = PageFile::create(MemBackend::from_image(vec![0; 9]));
		let exists = Code::Io(io::ErrorKind::AlreadyExists);
		assert_eq!(made.err().map(|err| err.code()), Some(exists));

		let txn = file.begin().unwrap();
		let a = txn.write(b"alpha").unwrap();
		let b = txn.write(&[7u8; 3000]).unwrap();
		let empty = txn.write(&[]).unwrap();
		assert_eq!((a.units, b.units, empty.units), (1, 6, 1));
		// Its own pages are read back before they reach the file.
		let mut buf = [0u8; 4096];
		assert_eq!(txn.read(a, &mut buf).unwrap(), b"alpha");
		assert_eq!(txn.read(b, &mut buf).unwrap(), &[7u8; 3000][..]);
		assert_eq!(txn.commit(b"root one").unwrap(), 1);
		assert_eq!(file.root().payload(), b"root one");
		assert_eq!(page_of(&file, a).unwrap(), b"alpha");
		assert_eq!(page_of(&file, empty).unwrap(), b"");
		assert_eq!(file.space(), (HEADER_UNITS + 8, HEADER_UNITS + 8));

		// Opened again: the same root, and the pages once marked.
		let again =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		assert_eq!(
			(again.root().seq, again.root().payload()),
			(1, &b"root one"[..])
		);
		for e in [a, b, empty] {
			again.mark(e).unwrap();
		}
		let over = Extent {
			start: b.start + 5,
			units: 2,
		};
		assert_eq!(
			again.mark(over).err().map(|err| err.code()),
			Some(Code::StoreCorrupt)
		);
		assert!(
			again.mark(Extent { start: 3, units: 1 }).is_err(),
			"in the header"
		);
		assert!(
			again
				.mark(Extent {
					start: 900,
					units: 0
				})
				.is_err(),
			"of nothing"
		);
		let long = Extent {
			start: 900,
			units: MAX_UNITS + 1,
		};
		assert!(again.mark(long).is_err(), "too long");
		again.seal();
		assert_eq!(page_of(&again, b).unwrap(), vec![7u8; 3000]);
		let txn = again.begin().unwrap();
		assert_eq!(txn.write(b"next").unwrap().start, HEADER_UNITS + 8);
		assert_eq!(txn.commit(b"").unwrap(), 2);
	}

	/// A page is refused if it is not what was written at that place.
	#[test]
	fn pagefile_damaged_and_misplaced_pages() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let txn = file.begin().unwrap();
		let a = txn.write(&[1u8; 600]).unwrap();
		let b = txn.write(&[1u8; 600]).unwrap();
		txn.commit(b"").unwrap();
		let image = file.backend().image(Lost::None);
		let bad = |e: Extent, change: &dyn Fn(&mut Vec<u8>)| {
			let mut img = image.clone();
			change(&mut img);
			let f = PageFile::open(MemBackend::from_image(img)).unwrap();
			page_of(&f, e).err().map(|err| err.code())
		};
		let at = a.start as usize * UNIT;
		assert_eq!(bad(a, &|_| {}), None);
		// Any bit of the page's bytes: checksum, length or payload.
		for bit in [0usize, 31, 32, 63, 64, 8 * 300 + 3, 8 * 607 + 7] {
			let flipped = bad(a, &|img| img[at + bit / 8] ^= 1 << (bit % 8));
			assert_eq!(flipped, Some(Code::StoreCorrupt), "bit {bit}");
		}
		// The padding after the payload is no part of the page.
		assert_eq!(bad(a, &|img| img[at + 700] ^= 1), None);
		// The same bytes at another place: b's page copied over a's.
		let (from, to) = (b.start as usize * UNIT, a.start as usize * UNIT);
		let moved = bad(a, &|img| img.copy_within(from..from + a.bytes(), to));
		assert_eq!(moved, Some(Code::StoreCorrupt));
		// Read as longer or shorter than it is, or into too short a
		// buffer, or from past the end.
		let f = PageFile::open(MemBackend::from_image(image.clone())).unwrap();
		assert!(
			page_of(
				&f,
				Extent {
					start: a.start,
					units: 1
				}
			)
			.is_err()
		);
		assert!(f.read(a, &mut [0u8; 600]).is_err());
		assert!(
			page_of(
				&f,
				Extent {
					start: a.start + 1,
					units: 1
				}
			)
			.is_err()
		);
		let far = page_of(
			&f,
			Extent {
				start: 1 << 40,
				units: 1,
			},
		);
		assert_eq!(
			far.unwrap_err().code(),
			Code::Io(io::ErrorKind::UnexpectedEof)
		);
	}

	/// The root is the valid record with the higher sequence number: a
	/// newer one that is torn or damaged falls back to the one before.
	#[test]
	fn pagefile_root_is_the_last_good_record() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		for k in 1..=3u8 {
			assert_eq!(file.begin().unwrap().commit(&[k; 5]).unwrap(), k as u64);
		}
		let image = file.backend().image(Lost::None);
		let root_of = |img: Vec<u8>| {
			PageFile::open(MemBackend::from_image(img))
				.map(|f| (f.root().seq, f.root().payload().to_vec()))
		};
		assert_eq!(root_of(image.clone()).unwrap(), (3, vec![3; 5]));
		// The records 3 and 2 are in the slots 1 and 0. With any byte of
		// the newer changed, the older is the root.
		for at in [0usize, 7, 8, 16, 20, 24, 300, 508, 511] {
			let mut img = image.clone();
			img[SLOTS[1] as usize + at] ^= 0x40;
			assert_eq!(root_of(img).unwrap(), (2, vec![2; 5]), "byte {at}");
		}
		// Both damaged: there is no state to open, and none is made in
		// its place while the file is long enough to have held pages.
		let mut img = image.clone();
		img[SLOTS[0] as usize + 9] ^= 1;
		img[SLOTS[1] as usize + 9] ^= 1;
		assert_eq!(root_of(img.clone()).unwrap_err().code(), Code::StoreCorrupt);
		img.resize(HEADER_UNITS as usize * UNIT + 1, 0);
		assert!(PageFile::open_or_create(MemBackend::from_image(img)).is_err());
		// A file that is there is opened, and not made again.
		let opened = PageFile::open_or_create(MemBackend::from_image(image.clone())).unwrap();
		assert_eq!(opened.root().seq, 3);
		// A record copied into the other slot is not that slot's.
		let mut img = image.clone();
		img.copy_within(SLOTS[1] as usize..SLOTS[1] as usize + UNIT, 0);
		assert_eq!(root_of(img).unwrap(), (3, vec![3; 5]));
		let mut img = image.clone();
		img.copy_within(0..UNIT, SLOTS[1] as usize);
		assert_eq!(root_of(img).unwrap(), (2, vec![2; 5]));
		// A payload as long as a record holds, and no longer.
		assert!(file.begin().unwrap().commit(&[9; ROOT_MAX]).is_ok());
		let longest = root_of(file.backend().image(Lost::None)).unwrap();
		assert_eq!(longest, (4, vec![9; ROOT_MAX]));
	}

	#[test]
	#[should_panic(expected = "at most 488 bytes")]
	fn pagefile_root_payload_too_long() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let _ = file.begin().unwrap().commit(&[0; ROOT_MAX + 1]);
	}

	/// A transaction that is dropped gives back what it took; one that
	/// commits keeps the pages it replaced until the commit after its
	/// own, and then gives them back.
	#[test]
	fn pagefile_space_comes_back() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let txn = file.begin().unwrap();
		let old: Vec<Extent> = (0..10).map(|i| txn.write(&[i; 1000]).unwrap()).collect();
		txn.commit(b"one").unwrap();
		let used = file.space().0;
		assert_eq!(used, HEADER_UNITS + 20);

		// Dropped: as if it had not been.
		let txn = file.begin().unwrap();
		for i in 0..50 {
			txn.write(&[i; 2000]).unwrap();
		}
		txn.free(old[3]);
		assert!(file.space().0 > used);
		drop(txn);
		assert_eq!(file.space(), (used, used));
		assert_eq!(page_of(&file, old[3]).unwrap(), vec![3; 1000]);

		// Committed: the replaced pages are not written over before the
		// commit (the new ones lie elsewhere), nor before the one after
		// it, while the root before reaches them; and are free then.
		let txn = file.begin().unwrap();
		for e in &old[..5] {
			txn.free(*e);
		}
		let new: Vec<Extent> = (0..5)
			.map(|i| txn.write(&[100 + i; 1000]).unwrap())
			.collect();
		let apart = |n: &Extent, o: &Extent| n.start >= o.start + 2 || o.start >= n.start + 2;
		assert!(new.iter().all(|n| old.iter().all(|o| apart(n, o))));
		txn.commit(b"two").unwrap();
		assert_eq!(file.space().0, used);
		assert_eq!(file.state().map.used(), used + 10, "kept, and not in use");
		let txn = file.begin().unwrap();
		let elsewhere = txn.write(&[0; 4000]).unwrap();
		assert!(elsewhere.start >= old[9].start + 2);
		txn.commit(b"three").unwrap();
		assert_eq!(file.space().0, used + 8);
		// The transaction after that writes where they were.
		let txn = file.begin().unwrap();
		let reused = txn.write(&[0; 4000]).unwrap();
		assert_eq!(reused.start, old[0].start);
		txn.commit(b"four").unwrap();
	}

	/// A pin goes on reading the state that it began with while
	/// transactions replace it; its pages are used again only once it is
	/// dropped.
	#[test]
	fn pagefile_pin_keeps_its_pages() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let txn = file.begin().unwrap();
		let first: Vec<Extent> = (0..8).map(|i| txn.write(&[i; 900]).unwrap()).collect();
		txn.commit(b"first").unwrap();
		let pin = file.pin();
		let early = file.pin();
		assert_eq!(pin.root().payload(), b"first");
		// Ten transactions, each of which replaces everything.
		let mut live = first.clone();
		for round in 1..=10u8 {
			let txn = file.begin().unwrap();
			for e in live.drain(..) {
				txn.free(e);
			}
			live = (0..8)
				.map(|i| txn.write(&[round * 10 + i; 900]).unwrap())
				.collect();
			txn.commit(&[round]).unwrap();
			if round == 4 {
				drop(file.pin());
			}
		}
		let mut buf = [0u8; 1024];
		for (i, e) in first.iter().enumerate() {
			let read = pin.read(*e, &mut buf).unwrap();
			assert_eq!(read, &[i as u8; 900][..], "the pinned state is whole");
		}
		// Everything since the pin is held yet: eleven states' pages.
		assert_eq!(file.space().0, HEADER_UNITS + 11 * 16);
		drop(pin);
		assert_eq!(
			file.space().0,
			HEADER_UNITS + 11 * 16,
			"another pin of the same root holds them"
		);
		drop(early);
		assert_eq!(file.space().0, HEADER_UNITS + 16);
		// A pin of the present state holds nothing back.
		let now = file.pin();
		let txn = file.begin().unwrap();
		txn.write(b"x").unwrap();
		txn.commit(b"").unwrap();
		assert_eq!(now.root().payload(), &[10u8][..]);
		assert_eq!(file.space().0, HEADER_UNITS + 16 + 1);
	}

	/// More pages than the write buffer holds: the early ones are read
	/// back from the file, the late ones from the buffer, and all of them
	/// after.
	#[test]
	fn pagefile_large_transaction() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut rng = Rng::new(0xb16);
		let txn = file.begin().unwrap();
		let mut pages = Vec::new();
		for i in 0..450u32 {
			let len = 1000 + rng.next_u64() as usize % 3000;
			let data: Vec<u8> = (0..len).map(|k| (i as usize * 31 + k) as u8).collect();
			pages.push((txn.write(&data).unwrap(), data));
		}
		assert!(txn.written() > WRITE_BUFFER as u64);
		// Pages taken one after another are written as one: the making
		// of the file took two writes and a sync, and these one write,
		// for the buffer that filled.
		let ops = file.backend().ops();
		assert_eq!(ops, 3 + 1, "writes and syncs");
		// Some of the early ones and some of the late, as the transaction
		// reads them; and after the commit, all of them from the file.
		let mut buf = [0u8; 4096];
		for (e, data) in pages.iter().step_by(7) {
			assert_eq!(txn.read(*e, &mut buf).unwrap(), &data[..]);
		}
		txn.commit(b"big").unwrap();
		let mut reads: Vec<(Extent, Vec<u8>)> = pages
			.iter()
			.map(|(e, _)| (*e, vec![0u8; e.bytes()]))
			.collect();
		let mut batch: Vec<(Extent, &mut [u8])> =
			reads.iter_mut().map(|(e, b)| (*e, &mut b[..])).collect();
		file.read_many(&mut batch).unwrap();
		for ((e, raw), (_, data)) in reads.iter().zip(&pages) {
			assert_eq!(e.payload(raw).unwrap(), &data[..]);
		}
	}

	/// A commit whose root record could not be made durable leaves the
	/// file refusing transactions: what it holds is no longer known here.
	#[test]
	fn pagefile_failed_commit_ends_its_use() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		// The transaction's page, the sync of the pages, the root record.
		file.backend().crash_at(3);
		let txn = file.begin().unwrap();
		txn.write(b"page").unwrap();
		assert!(txn.commit(b"lost").is_err());
		assert_eq!(
			file.begin().err().map(|err| err.code()),
			Some(Code::StoreFailed)
		);
		assert_eq!(file.root().seq, 0);
		// To fail before the root record is only to drop the transaction.
		let file = PageFile::create(MemBackend::new()).unwrap();
		file.backend().crash_at(2);
		let txn = file.begin().unwrap();
		txn.write(b"page").unwrap();
		assert!(txn.commit(b"lost").is_err());
		assert_eq!(file.space().0, HEADER_UNITS);
		// And what marks the pages can have the file refuse them too.
		file.poison();
		assert_eq!(
			file.begin().err().map(|err| err.code()),
			Some(Code::StoreFailed)
		);
	}

	/// A making of the map can be stopped, as for a file being closed.
	#[test]
	fn pagefile_marking_stopped() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let txn = file.begin().unwrap();
		let a = txn.write(b"a").unwrap();
		txn.commit(b"").unwrap();
		let again =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		again.stop_marking();
		let stopped = again.mark(a).err().map(|err| err.code());
		assert_eq!(stopped, Some(Code::Io(io::ErrorKind::Interrupted)));
	}

	/// A page that is said to lie past the end of the file is refused
	/// when it is marked, and the map is not made long enough to hold it.
	#[test]
	fn pagefile_mark_past_the_end() {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let txn = file.begin().unwrap();
		let a = txn.write(&[5u8; 700]).unwrap();
		txn.commit(b"").unwrap();
		let again =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		let end = a.start + a.units as u64;
		let past = [
			(end, 1),
			(end - 1, 2),
			((1 << 40) - 200, 1),
			(u64::MAX - 1, 1),
			(u64::MAX, 2),
		];
		for (start, units) in past {
			let marked = again.mark(Extent { start, units });
			assert_eq!(
				marked.err().map(|err| err.code()),
				Some(Code::StoreCorrupt),
				"{units} from {start}"
			);
		}
		assert!(again.state().map.memory() < 1024);
		assert_eq!(again.space(), (HEADER_UNITS, HEADER_UNITS));
		// The page that is there is marked as it was before.
		again.mark(a).unwrap();
		again.seal();
		assert_eq!(again.space(), (end, end));
	}

	// A small state on the pages, to lose power under.

	/// The state: keys with versions, the value of each key a page, and a
	/// page that lists them; the root record says where the list is.
	#[derive(Clone, Debug, PartialEq, Eq, Default)]
	struct Toy {
		/// Each key, its version and the page of its value, by key.
		entries: Vec<(u32, u64, Extent)>,
		list: Option<Extent>,
	}

	/// A key's value at a version: its length and bytes follow from both.
	fn value(key: u32, version: u64) -> Vec<u8> {
		let mut rng = Rng::new(((key as u64) << 32 | version) ^ 0x7a1e);
		let len = rng.next_u64() as usize % 3000;
		let mut out = Vec::with_capacity(len + 8);
		while out.len() < len {
			out.extend_from_slice(&rng.next_u64().to_le_bytes());
		}
		out.truncate(len);
		out
	}

	fn extent_bytes(e: Extent) -> [u8; 12] {
		let mut out = [0u8; 12];
		out[..8].copy_from_slice(&e.start.to_le_bytes());
		out[8..].copy_from_slice(&e.units.to_le_bytes());
		out
	}

	fn extent_from(b: &[u8]) -> Extent {
		Extent {
			start: u64::from_le_bytes(b[..8].try_into().unwrap()),
			units: u32::from_le_bytes(b[8..12].try_into().unwrap()),
		}
	}

	impl Toy {
		/// What the keys and versions are: the state, less where it lies.
		fn contents(&self) -> Vec<(u32, u64)> {
			self.entries.iter().map(|(k, v, _)| (*k, *v)).collect()
		}

		/// Reads the state that the root reaches, checking every value,
		/// and marking every page if `mark`.
		fn load<B: Backend>(file: &PageFile<B>, mark: bool) -> Result<Self, Error> {
			let root = file.root();
			if root.payload().is_empty() {
				return Ok(Self::default());
			}
			let list = extent_from(root.payload());
			let mut buf = vec![0u8; MAX_UNITS as usize * UNIT];
			let mut toy = Self {
				entries: Vec::new(),
				list: Some(list),
			};
			for rec in file.read(list, &mut buf)?.chunks_exact(24) {
				let key = u32::from_le_bytes(rec[..4].try_into().unwrap());
				let version = u64::from_le_bytes(rec[4..12].try_into().unwrap());
				toy.entries.push((key, version, extent_from(&rec[12..])));
			}
			if mark {
				file.mark(list)?;
			}
			for (key, version, e) in &toy.entries {
				if mark {
					file.mark(*e)?;
				}
				if file.read(*e, &mut buf)? != &value(*key, *version)[..] {
					return Err(corrupt());
				}
			}
			Ok(toy)
		}

		/// One transaction: some keys set to `version`, perhaps one taken
		/// away, and the list written anew.
		fn step<B: Backend>(
			&mut self,
			file: &PageFile<B>,
			rng: &mut Rng,
			version: u64,
		) -> Result<u64, Error> {
			let mut next = self.clone();
			let txn = file.begin()?;
			for _ in 0..1 + rng.next_u64() % 6 {
				let key = (rng.next_u64() % 40) as u32;
				let e = txn.write(&value(key, version))?;
				match next.entries.binary_search_by_key(&key, |(k, _, _)| *k) {
					Ok(i) => {
						txn.free(next.entries[i].2);
						next.entries[i] = (key, version, e);
					}
					Err(i) => next.entries.insert(i, (key, version, e)),
				}
			}
			if rng.next_u64().is_multiple_of(4) && !next.entries.is_empty() {
				let at = rng.next_u64() as usize % next.entries.len();
				let (_, _, e) = next.entries.remove(at);
				txn.free(e);
			}
			let mut list = Vec::new();
			for (key, version, e) in &next.entries {
				list.extend_from_slice(&key.to_le_bytes());
				list.extend_from_slice(&version.to_le_bytes());
				list.extend_from_slice(&extent_bytes(*e));
			}
			if let Some(old) = next.list {
				txn.free(old);
			}
			let at = txn.write(&list)?;
			next.list = Some(at);
			let seq = txn.commit(&extent_bytes(at))?;
			*self = next;
			Ok(seq)
		}
	}

	/// The states after each of the commits of a workload of `steps`
	/// transactions, and how many writes and syncs the whole of it makes.
	fn workload(steps: u64) -> (Vec<Vec<(u32, u64)>>, u64) {
		let file = PageFile::create(MemBackend::new()).unwrap();
		let (mut toy, mut rng) = (Toy::default(), Rng::new(0xc7a5));
		let mut states = vec![toy.contents()];
		for v in 1..=steps {
			assert_eq!(toy.step(&file, &mut rng, v).unwrap(), v);
			states.push(toy.contents());
			assert_eq!(Toy::load(&file, false).unwrap(), toy);
		}
		// Space is used again: the file is not the sum of all that was
		// written.
		let (used, end) = file.space();
		assert!(end < 2 * used, "{used} of {end} units in use");
		(states, file.backend().ops())
	}

	/// Power is lost at every write and every sync of a workload of
	/// `steps` transactions, and for each, the writes not synced are
	/// lost, kept, or lost and kept sector by sector. What is opened after
	/// is always the state of a commit, whole: the last one that returned,
	/// or the one that was being made durable. And it can be gone on from.
	///
	/// Of the losses sector by sector, `torn` are tried at each crash, by
	/// as many seeds. Returns how many times the commit under way was
	/// lost, and how many times it was kept.
	fn crash_anywhere(steps: u64, torn: usize) -> [u32; 2] {
		let (states, ops) = workload(steps);
		assert!(ops > 4 * steps, "{ops}");
		let mut outcomes = [0u32; 2];
		for crash_at in 1..=ops {
			let backend = MemBackend::new();
			backend.crash_at(crash_at);
			let mut committed = 0;
			let file = match PageFile::create(backend) {
				Ok(file) => {
					let (mut toy, mut rng) = (Toy::default(), Rng::new(0xc7a5));
					for v in 1..=steps {
						match toy.step(&file, &mut rng, v) {
							Ok(seq) => committed = seq,
							Err(_) => break,
						}
					}
					assert!(file.backend().crashed(), "crash {crash_at} of {ops}");
					Some(file)
				}
				Err(_) => None,
			};
			// Power lost while the file was being made: whatever is left
			// is made into an empty file, and never taken for a damaged
			// one.
			let Some(file) = file else {
				assert!(crash_at <= 3);
				let backend = MemBackend::new();
				backend.crash_at(crash_at);
				assert!(PageFile::open_or_create(backend).is_err());
				for lost in [Lost::All, Lost::None, Lost::Some(crash_at)] {
					let backend = MemBackend::new();
					backend.crash_at(crash_at);
					let _ = backend.write_at(0, &vec![0u8; HEADER_UNITS as usize * UNIT]);
					let _ = backend.write_at(Root::slot(0), &Root::new(0, &[]).encode());
					let _ = backend.sync();
					let image = MemBackend::from_image(backend.image(lost));
					let made = PageFile::open_or_create(image).unwrap();
					assert_eq!((made.root().seq, made.space().0), (0, HEADER_UNITS));
					// Nothing to mark: no page is reached.
					made.seal();
					made.begin().unwrap().commit(b"begun").unwrap();
				}
				continue;
			};
			let losses = [
				Lost::All,
				Lost::None,
				Lost::Some(crash_at),
				Lost::Some(crash_at + 1000),
				Lost::Some(!crash_at),
			];
			for lost in &losses[..2 + torn] {
				let what = format!("crash at {crash_at} of {ops}, {lost:?}");
				let image = MemBackend::from_image(file.backend().image(*lost));
				let reopened = PageFile::open(image).expect(&what);
				let seq = reopened.root().seq;
				assert!(
					seq == committed || seq == committed + 1,
					"{what}: at {seq} after {committed} commits"
				);
				outcomes[(seq - committed) as usize] += 1;
				let mut toy = Toy::load(&reopened, true).expect(&what);
				assert_eq!(toy.contents(), states[seq as usize], "{what}");
				reopened.seal();
				// Gone on from there: three more transactions, the state
				// read back whole after each, and after another opening.
				let mut rng = Rng::new(crash_at);
				for v in 0..3 {
					toy.step(&reopened, &mut rng, 1000 + v).expect(&what);
					assert_eq!(Toy::load(&reopened, false).expect(&what), toy, "{what}");
				}
				let image = MemBackend::from_image(reopened.backend().image(Lost::All));
				let third = PageFile::open(image).unwrap();
				assert_eq!(Toy::load(&third, true).expect(&what), toy, "{what}");
			}
		}
		assert_eq!(states.len() as u64, steps + 1);
		outcomes
	}

	/// Power lost anywhere in a few transactions: enough for the last to
	/// write into space that the one before it freed. Both happen: a
	/// commit under way is sometimes lost, and sometimes kept.
	#[test]
	fn pagefile_crash_anywhere() {
		let outcomes = crash_anywhere(3, 1);
		assert!(outcomes[0] > 20 && outcomes[1] > 5, "{outcomes:?}");
	}

	/// Power lost anywhere in many transactions, as the state grows and
	/// its space is used again.
	#[test]
	#[ignore = "slow: power lost at each write and sync of sixty transactions"]
	fn pagefile_crash_anywhere_long() {
		let outcomes = crash_anywhere(60, 3);
		assert!(outcomes[0] > 300 && outcomes[1] > 60, "{outcomes:?}");
	}

	/// The last root record is found damaged at an opening, after a
	/// transaction that did not commit had written its pages: the root
	/// before it is the root, and its state is whole. The pages that the
	/// last commit freed were not given to that transaction; nor, in a
	/// file opened between the two, was any space that was free.
	#[test]
	fn pagefile_root_before_is_whole() {
		// Pages of one unit, more than the write buffer holds: so that
		// they are in the file, and in every gap of it that may be taken.
		let unfinished = |file: &PageFile<MemBackend>| {
			let txn = file.begin().unwrap();
			while txn.written() < 2 * WRITE_BUFFER as u64 {
				txn.write(&[0xee; 100]).unwrap();
			}
			assert!(file.backend().ops() > 0);
		};
		for opened_between in [false, true] {
			let mut file = PageFile::create(MemBackend::new()).unwrap();
			let (mut toy, mut rng) = (Toy::default(), Rng::new(0xbef0));
			let mut states = vec![toy.contents()];
			for v in 1..=30 {
				toy.step(&file, &mut rng, v).unwrap();
				states.push(toy.contents());
			}
			assert_ne!(states[29], states[30]);
			if opened_between {
				let image = MemBackend::from_image(file.backend().image(Lost::All));
				file = PageFile::open(image).unwrap();
				assert_eq!(Toy::load(&file, true).unwrap(), toy);
				file.seal();
			}
			unfinished(&file);
			let mut image = file.backend().image(Lost::None);
			image[Root::slot(30) as usize + 30] ^= 1;
			let before = PageFile::open(MemBackend::from_image(image)).unwrap();
			assert_eq!(before.root().seq, 29);
			let mut toy = Toy::load(&before, true).unwrap();
			assert_eq!(toy.contents(), states[29]);
			// And it is gone on from, as any state is.
			before.seal();
			toy.step(&before, &mut rng, 31).unwrap();
			assert_eq!(Toy::load(&before, false).unwrap(), toy);
		}
	}

	/// Transactions before the map is sealed: their pages lie past the
	/// end of the file as it was opened, one that is dropped gives its
	/// pages back, and once the pages of the root at the opening are
	/// marked and the map sealed, it is the map that a fresh opening
	/// makes.
	#[test]
	fn pagefile_transactions_do_not_wait_for_the_map() {
		let first = PageFile::create(MemBackend::new()).unwrap();
		let (mut toy, mut rng) = (Toy::default(), Rng::new(0xea71));
		for v in 1..=12 {
			toy.step(&first, &mut rng, v).unwrap();
		}
		let image = first.backend().image(Lost::All);
		let end = image.len() as u64 / UNIT as u64;

		let file = PageFile::open(MemBackend::from_image(image)).unwrap();
		let opened = Toy::load(&file, false).unwrap();
		assert!(!file.is_sealed());
		for v in 13..=20 {
			toy.step(&file, &mut rng, v).unwrap();
			assert!(toy.list.unwrap().start >= end, "a new page past the end");
			assert!(toy.entries.iter().all(|e| e.1 < 13 || e.2.start >= end));
		}
		// One dropped: nothing of it stays.
		let used = file.space().0;
		let txn = file.begin().unwrap();
		txn.write(&[1; 3000]).unwrap();
		drop(txn);
		assert_eq!(file.space().0, used);
		assert_eq!(Toy::load(&file, false).unwrap(), toy);

		// The pages of the state as it was opened, marked; then sealed.
		file.mark(opened.list.unwrap()).unwrap();
		opened.entries.iter().for_each(|e| file.mark(e.2).unwrap());
		file.seal();
		let fresh =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		assert_eq!(Toy::load(&fresh, true).unwrap(), toy);
		fresh.seal();
		assert_eq!(file.space().0, fresh.space().0);
		// Sealed, the space freed in the meantime is used: the file's end
		// stays where it was.
		let end = file.space().1;
		for v in 21..=40 {
			toy.step(&file, &mut rng, v).unwrap();
		}
		let after = file.space().1;
		assert!(
			after <= end + 16,
			"{end} units at the sealing, {after} after"
		);
		assert_eq!(Toy::load(&file, false).unwrap(), toy);
	}

	/// The same on a real file: transactions, a second opening refused
	/// while the first holds the directory, and the state there again
	/// after closing.
	#[test]
	fn pagefile_on_a_real_file() {
		let dir = scratch("pagefile_on_a_real_file");
		let _ = std::fs::remove_dir_all(&dir);
		let _removed = Removed(dir.clone());
		let lock = DirLock::acquire(&dir).unwrap();
		let path = dir.join("state");
		let file = PageFile::create(FileBackend::open(&path).unwrap()).unwrap();
		let (mut toy, mut rng) = (Toy::default(), Rng::new(0xf11e));
		for v in 1..=25 {
			toy.step(&file, &mut rng, v).unwrap();
		}
		let other = DirLock::acquire(&dir).err().map(|err| err.code());
		assert_eq!(other, Some(Code::StoreLocked));
		drop(file);
		let file = PageFile::open(FileBackend::open(&path).unwrap()).unwrap();
		assert_eq!(file.root().seq, 25);
		assert_eq!(Toy::load(&file, true).unwrap(), toy);
		file.seal();
		toy.step(&file, &mut rng, 26).unwrap();
		assert_eq!(Toy::load(&file, false).unwrap(), toy);
		let len = std::fs::metadata(&path).unwrap().len();
		assert_eq!(len, file.space().1 * UNIT as u64);
		drop((file, lock));
	}
}
