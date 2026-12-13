//! The window of the state ([`crate::pagestate`]): for each of the last
//! blocks, what undoes it, kept as pages of the state's file.
//!
//! A block spends outputs, makes outputs, and puts or takes away names.
//! The trie of the outputs keeps a spent output's record, dead
//! ([`crate::pagetrie`]), so all that must be kept to undo a block's
//! outputs is which positions it spent and where its own began: a few
//! bytes a spend. A name is not spent but replaced, so for the names a
//! block's record holds what each place that it changed had before it.
//! And which of the outputs that it spent were commitments to names,
//! with the height each was made at, that the index of them is to have
//! again.
//!
//! A record holds besides what takes the state's pieces back to the
//! block before ([`crate::sync::PIECE`]): the root of every piece of the
//! outputs that the block changed, as it was, and the roots of the two
//! trees as they were. With those and the positions spent, the state as
//! of any block of the window is had, piece by piece, without anything
//! being undone ([`crate::pagestate::Past`]).
//!
//! The records are pages like any others, written in the block's
//! transaction and reached from the root record through one page that
//! lists them. A record too long for one page is cut into pages, and
//! its first page lists them: so the pages of a record are found by one
//! read, and what is long is not read but when it is wanted.
//!
//! ```text
//! first page := 0 | record, if it fits; else 1 | page (6) ...
//! record     := height (4) | block (32) | block before (32) | first new (8)
//!               | outputs' root before (32) | names' root before (32)
//!               | spent (4) | distance (varint) ...
//!               | commitments (4) | (position (8) | made (4)) ...
//!               | names (4) | (place (16) | had (1) | record (128)?) ...
//!               | pieces (4) | (distance (varint) | had (1) | root (32)?) ...
//! list page  := blocks (2) | (height (4) | first page (6)) ...
//! ```
//!
//! A page is six bytes where it is named: five of where it is and one of
//! how long, as the trie's are. A distance is from the position before,
//! the first from nothing.

use crate::backend::Backend;
use crate::error::{Code, Error};
use crate::hash::Digest;
use crate::name;
use crate::pagefile::{Extent, MAX_UNITS, PageFile, ReadPages, Txn, UNIT};
use std::collections::VecDeque;

/// The most bytes a page holds.
const CHUNK: usize = Extent::capacity(MAX_UNITS);
/// The most blocks a window holds: what one page lists.
pub const MOST: usize = (CHUNK - 2) / 10;
/// What a record's first page begins with: the record, whole.
const WHOLE: u8 = 0;
/// The same: the pages it is cut into.
const LISTED: u8 = 1;

/// The error of what is read that is not what was written.
fn corrupt() -> Error {
	Code::StoreCorrupt.into()
}

/// Writes where a page is, as six bytes: none is a page of no units.
pub fn put_extent(out: &mut Vec<u8>, e: Option<Extent>) {
	let e = e.unwrap_or(Extent { start: 0, units: 0 });
	assert!(
		e.start < 1 << 40 && e.units < 256,
		"a page past what six bytes can say of one"
	);
	out.extend_from_slice(&e.start.to_le_bytes()[..5]);
	out.push(e.units as u8);
}

/// Reads where a page is from six bytes: none if it is of no units.
pub fn get_extent(b: &[u8]) -> Result<Option<Extent>, Error> {
	let b = b.get(..6).ok_or_else(corrupt)?;
	let mut start = [0u8; 8];
	start[..5].copy_from_slice(&b[..5]);
	let e = Extent {
		start: u64::from_le_bytes(start),
		units: b[5] as u32,
	};
	match e.units {
		0 if e.start == 0 => Ok(None),
		1..=MAX_UNITS => Ok(Some(e)),
		_ => Err(corrupt()),
	}
}

fn put_varint(out: &mut Vec<u8>, mut x: u64) {
	while x >= 0x80 {
		out.push(x as u8 | 0x80);
		x >>= 7;
	}
	out.push(x as u8);
}

/// Bytes read from the front, each read refused if there are too few.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
	fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
		let (taken, rest) = self.0.split_at_checked(n).ok_or_else(corrupt)?;
		self.0 = rest;
		Ok(taken)
	}

	fn u8(&mut self) -> Result<u8, Error> {
		Ok(self.take(1)?[0])
	}

	fn u32(&mut self) -> Result<u32, Error> {
		Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
	}

	fn u64(&mut self) -> Result<u64, Error> {
		Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
	}

	fn digest(&mut self) -> Result<Digest, Error> {
		Ok(self.take(32)?.try_into().unwrap())
	}

	fn varint(&mut self) -> Result<u64, Error> {
		let (mut x, mut shift) = (0u64, 0);
		loop {
			let byte = self.u8()?;
			// The tenth byte holds the last bit of sixty-four.
			if shift == 63 && byte > 1 {
				return Err(corrupt());
			}
			x |= u64::from(byte & 0x7f) << shift;
			if byte < 0x80 {
				return Ok(x);
			}
			shift += 7;
			if shift > 63 {
				return Err(corrupt());
			}
		}
	}

	/// How many of something follow, each at least `least` bytes: more
	/// than the bytes left could hold is refused before anything is
	/// made room for.
	fn count(&mut self, least: usize) -> Result<usize, Error> {
		let n = self.u32()? as usize;
		match n
			.checked_mul(least)
			.is_some_and(|need| need <= self.0.len())
		{
			true => Ok(n),
			false => Err(corrupt()),
		}
	}

	/// Room for `n` of something that follow, and for no more of them
	/// than would take as many bytes in memory as are left to read. One
	/// of them may be many times as large in memory as in the record, so
	/// a count that the bytes left could hold is not yet one to make
	/// room by: what does follow is made room for as it is read.
	fn room<T>(&self, n: usize) -> Vec<T> {
		Vec::with_capacity(n.min(self.0.len() / size_of::<T>().max(1)))
	}

	/// Positions as distances, each from the one before: ascending.
	fn positions(&mut self) -> Result<Vec<u64>, Error> {
		let n = self.count(1)?;
		let mut out = self.room(n);
		let mut at = 0u64;
		for i in 0..n {
			let distance = self.varint()?;
			if i > 0 && distance == 0 {
				return Err(corrupt());
			}
			at = at.checked_add(distance).ok_or_else(corrupt)?;
			out.push(at);
		}
		Ok(out)
	}
}

/// What undoes a block: what the state had before it, where the block
/// changed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undo {
	pub height: u32,
	/// The block's id, and the id of the block before it: the tip once
	/// this one is undone.
	pub id: Digest,
	pub before: Digest,
	/// The position its first new output took: the next before it.
	pub first: u64,
	/// The roots of the outputs' tree and of the names' before it.
	pub outputs_before: Digest,
	pub names_before: Digest,
	/// The positions it spent, ascending.
	pub spent: Vec<u64>,
	/// Those of them that were commitments to names, with the height
	/// each was made at.
	pub commits: Vec<(u64, u32)>,
	/// Each place of the names that it changed, ascending, and what was
	/// there before it.
	pub named: Vec<(u128, Option<name::Record>)>,
	/// The root of each piece of the outputs that it changed, as it was
	/// before it (none where the piece was empty), ascending by piece.
	pub pieces: Vec<(u64, Option<Digest>)>,
}

impl Undo {
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut out = Vec::with_capacity(
			180 + 3 * self.spent.len() + 12 * self.commits.len() + 40 * self.pieces.len(),
		);
		out.extend_from_slice(&self.height.to_le_bytes());
		out.extend_from_slice(&self.id);
		out.extend_from_slice(&self.before);
		out.extend_from_slice(&self.first.to_le_bytes());
		out.extend_from_slice(&self.outputs_before);
		out.extend_from_slice(&self.names_before);
		let positions = |out: &mut Vec<u8>, all: &mut dyn Iterator<Item = u64>| {
			let mut at = 0;
			for position in all {
				put_varint(out, position - at);
				at = position;
			}
		};
		out.extend_from_slice(&(self.spent.len() as u32).to_le_bytes());
		positions(&mut out, &mut self.spent.iter().copied());
		out.extend_from_slice(&(self.commits.len() as u32).to_le_bytes());
		for (position, made) in &self.commits {
			out.extend_from_slice(&position.to_le_bytes());
			out.extend_from_slice(&made.to_le_bytes());
		}
		out.extend_from_slice(&(self.named.len() as u32).to_le_bytes());
		for (place, record) in &self.named {
			out.extend_from_slice(&place.to_le_bytes());
			out.push(record.is_some() as u8);
			if let Some(record) = record {
				out.extend_from_slice(&record.to_bytes());
			}
		}
		out.extend_from_slice(&(self.pieces.len() as u32).to_le_bytes());
		let mut at = 0;
		for (piece, root) in &self.pieces {
			put_varint(&mut out, piece - at);
			at = *piece;
			out.push(root.is_some() as u8);
			if let Some(root) = root {
				out.extend_from_slice(root);
			}
		}
		out
	}

	pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
		let mut r = Reader(b);
		let (height, id, before) = (r.u32()?, r.digest()?, r.digest()?);
		let first = r.u64()?;
		let (outputs_before, names_before) = (r.digest()?, r.digest()?);
		let spent = r.positions()?;
		let n = r.count(12)?;
		let mut commits = r.room(n);
		for _ in 0..n {
			commits.push((r.u64()?, r.u32()?));
		}
		let n = r.count(17)?;
		let mut named: Vec<(u128, Option<name::Record>)> = r.room(n);
		for _ in 0..n {
			let place = u128::from_le_bytes(r.take(16)?.try_into().unwrap());
			let record = match r.u8()? {
				0 => None,
				1 => Some(
					name::Record::from_bytes(r.take(name::Record::BYTES)?).ok_or_else(corrupt)?,
				),
				_ => return Err(corrupt()),
			};
			if named.last().is_some_and(|last| last.0 >= place) {
				return Err(corrupt());
			}
			named.push((place, record));
		}
		let n = r.count(2)?;
		let mut pieces = r.room(n);
		let mut at = 0u64;
		for i in 0..n {
			let distance = r.varint()?;
			if i > 0 && distance == 0 {
				return Err(corrupt());
			}
			at = at.checked_add(distance).ok_or_else(corrupt)?;
			let root = match r.u8()? {
				0 => None,
				1 => Some(r.digest()?),
				_ => return Err(corrupt()),
			};
			pieces.push((at, root));
		}
		let ascend = commits.windows(2).all(|w| w[0].0 < w[1].0);
		if !r.0.is_empty() || !ascend {
			return Err(corrupt());
		}
		Ok(Self {
			height,
			id,
			before,
			first,
			outputs_before,
			names_before,
			spent,
			commits,
			named,
			pieces,
		})
	}

	/// Writes the record as pages of `txn`, and returns its first.
	pub fn write<B: Backend>(&self, txn: &Txn<'_, B>) -> Result<Extent, Error> {
		let bytes = self.to_bytes();
		let mut first = Vec::with_capacity(1 + bytes.len().min(CHUNK));
		if bytes.len() < CHUNK {
			first.push(WHOLE);
			first.extend_from_slice(&bytes);
		} else {
			first.push(LISTED);
			assert!(
				bytes.len().div_ceil(CHUNK) <= (CHUNK - 1) / 6,
				"a block's record is not hundreds of megabytes"
			);
			for chunk in bytes.chunks(CHUNK) {
				put_extent(&mut first, Some(txn.write(chunk)?));
			}
		}
		txn.write(&first)
	}

	/// The record whose first page is `first`, and all of its pages.
	pub fn read(pages: &impl ReadPages, first: Extent) -> Result<(Self, Vec<Extent>), Error> {
		let mut bytes = Vec::new();
		let places = places(pages, first, Some(&mut bytes))?;
		Ok((Self::from_bytes(&bytes)?, places))
	}
}

/// The pages of the record whose first page is `first`, that one first;
/// and the record's bytes put in `bytes`, if it is given. Without it,
/// only the first page is read.
fn places(
	pages: &impl ReadPages,
	first: Extent,
	bytes: Option<&mut Vec<u8>>,
) -> Result<Vec<Extent>, Error> {
	let mut buf = vec![0u8; MAX_UNITS as usize * UNIT];
	let payload = pages.read_page(first, &mut buf)?;
	match payload.split_first() {
		Some((&WHOLE, record)) => {
			if let Some(bytes) = bytes {
				bytes.extend_from_slice(record);
			}
			Ok(vec![first])
		}
		Some((&LISTED, list)) if !list.is_empty() && list.len() % 6 == 0 => {
			let mut places = vec![first];
			for six in list.chunks_exact(6) {
				places.push(get_extent(six)?.ok_or_else(corrupt)?);
			}
			if let Some(bytes) = bytes {
				for place in &places[1..] {
					bytes.extend_from_slice(pages.read_page(*place, &mut buf)?);
				}
			}
			Ok(places)
		}
		_ => Err(corrupt()),
	}
}

/// The records of the last blocks, oldest first: where each one's first
/// page is, by the block's height; and the page that lists them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Window {
	blocks: VecDeque<(u32, Extent)>,
	list: Option<Extent>,
}

impl Window {
	/// The window whose list is the page `list`, if there is one.
	pub fn read(pages: &impl ReadPages, list: Option<Extent>) -> Result<Self, Error> {
		let Some(list) = list else {
			return Ok(Self::default());
		};
		let mut buf = vec![0u8; MAX_UNITS as usize * UNIT];
		let mut r = Reader(pages.read_page(list, &mut buf)?);
		let count = u16::from_le_bytes(r.take(2)?.try_into().unwrap()) as usize;
		if count == 0 || r.0.len() != 10 * count {
			return Err(corrupt());
		}
		let mut blocks: VecDeque<(u32, Extent)> = VecDeque::with_capacity(count);
		for _ in 0..count {
			let height = r.u32()?;
			let first = get_extent(r.take(6)?)?.ok_or_else(corrupt)?;
			// Heights follow one another.
			if blocks
				.back()
				.is_some_and(|b| b.0.checked_add(1) != Some(height))
			{
				return Err(corrupt());
			}
			blocks.push_back((height, first));
		}
		Ok(Self {
			blocks,
			list: Some(list),
		})
	}

	/// The page that lists the records: what the root record holds.
	pub fn list(&self) -> Option<Extent> {
		self.list
	}

	/// How many blocks it holds.
	pub fn len(&self) -> usize {
		self.blocks.len()
	}

	pub fn is_empty(&self) -> bool {
		self.blocks.is_empty()
	}

	/// The height of the oldest block that can be undone, if any can.
	pub fn oldest(&self) -> Option<u32> {
		self.blocks.front().map(|b| b.0)
	}

	/// Marks every page of the window in `file`'s map of free space: the
	/// list, and the first page of each record, which is read.
	pub fn mark<B: Backend>(&self, file: &PageFile<B>) -> Result<(), Error> {
		if let Some(list) = self.list {
			file.mark(list)?;
		}
		for (_, first) in &self.blocks {
			for e in places(file, *first, None)? {
				file.mark(e)?;
			}
		}
		Ok(())
	}

	/// Writes the list anew, freeing the one before.
	fn write_list<B: Backend>(&mut self, txn: &Txn<'_, B>) -> Result<(), Error> {
		if let Some(old) = self.list.take() {
			txn.free(old);
		}
		if self.blocks.is_empty() {
			return Ok(());
		}
		let mut page = Vec::with_capacity(2 + 10 * self.blocks.len());
		page.extend_from_slice(&(self.blocks.len() as u16).to_le_bytes());
		for (height, first) in &self.blocks {
			page.extend_from_slice(&height.to_le_bytes());
			put_extent(&mut page, Some(*first));
		}
		self.list = Some(txn.write(&page)?);
		Ok(())
	}

	/// Frees the pages of the record whose first page is `first`.
	fn free<B: Backend>(txn: &Txn<'_, B>, first: Extent) -> Result<(), Error> {
		places(txn, first, None)?
			.into_iter()
			.for_each(|e| txn.free(e));
		Ok(())
	}

	/// Adds the newest block's record, and lets go of those of blocks
	/// more than `keep` back.
	pub fn push<B: Backend>(
		&mut self,
		txn: &Txn<'_, B>,
		undo: &Undo,
		keep: usize,
	) -> Result<(), Error> {
		assert!(keep <= MOST, "a window holds at most {MOST} blocks");
		if self
			.blocks
			.back()
			.is_some_and(|b| b.0.checked_add(1) != Some(undo.height))
		{
			return Err(Code::Fault.into());
		}
		if keep > 0 {
			let first = undo.write(txn)?;
			self.blocks.push_back((undo.height, first));
		}
		while self.blocks.len() > keep {
			let (_, first) = self.blocks.pop_front().unwrap();
			Self::free(txn, first)?;
		}
		self.write_list(txn)
	}

	/// Takes the newest block's record out, to undo the block with:
	/// none, if the window is empty.
	pub fn pop<B: Backend>(&mut self, txn: &Txn<'_, B>) -> Result<Option<Undo>, Error> {
		let Some((height, first)) = self.blocks.pop_back() else {
			return Ok(None);
		};
		let (undo, pages) = Undo::read(txn, first)?;
		if undo.height != height {
			return Err(corrupt());
		}
		pages.into_iter().for_each(|e| txn.free(e));
		self.write_list(txn)?;
		Ok(Some(undo))
	}

	/// Lets go of every record: no block can be undone.
	pub fn clear<B: Backend>(&mut self, txn: &Txn<'_, B>) -> Result<(), Error> {
		while let Some((_, first)) = self.blocks.pop_front() {
			Self::free(txn, first)?;
		}
		self.write_list(txn)
	}

	/// The record of the block at `height`, if the window has it.
	pub fn get(&self, pages: &impl ReadPages, height: u32) -> Result<Option<Undo>, Error> {
		let Some(oldest) = self.oldest() else {
			return Ok(None);
		};
		let at = height.checked_sub(oldest).map(|i| i as usize);
		let Some((_, first)) = at.and_then(|i| self.blocks.get(i)) else {
			return Ok(None);
		};
		let undo = Undo::read(pages, *first)?.0;
		match undo.height == height {
			true => Ok(Some(undo)),
			false => Err(corrupt()),
		}
	}
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::hash::Digest;
	use crate::name::{Name, Record};
	use crate::pagefile::{HEADER_UNITS, PageFile};
	use crate::pagetest::{Lost, MemBackend, Rng};
	use crate::pagewindow::{MOST, Reader, Undo, Window, get_extent, put_extent};

	fn digest(rng: &mut Rng) -> Digest {
		let mut d = [0u8; 32];
		for eight in d.chunks_exact_mut(8) {
			eight.copy_from_slice(&rng.next_u64().to_le_bytes());
		}
		d
	}

	/// A record of `spends` spends, of no pattern.
	fn undo(rng: &mut Rng, height: u32, spends: usize) -> Undo {
		let mut spent: Vec<u64> = (0..spends).map(|_| rng.next_u64() % (1 << 41)).collect();
		spent.sort_unstable();
		spent.dedup();
		let commits = spent.iter().step_by(7).map(|p| (*p, height / 2)).collect();
		let mut named: Vec<(u128, Option<Record>)> = (0..spends % 5)
			.map(|i| {
				let record = Record {
					name: Name::new(&format!("name{}", rng.next_u64() % 1000)).unwrap(),
					owner: digest(rng),
					value: digest(rng),
					memo: digest(rng),
				};
				(record.name.place(), (i % 2 == 0).then_some(record))
			})
			.collect();
		named.sort_by_key(|n| n.0);
		named.dedup_by_key(|n| n.0);
		let mut pieces: Vec<u64> = spent.iter().map(|p| p >> 10).collect();
		pieces.dedup();
		Undo {
			height,
			id: digest(rng),
			before: digest(rng),
			first: rng.next_u64() % (1 << 41),
			outputs_before: digest(rng),
			names_before: digest(rng),
			commits,
			named,
			pieces: pieces
				.into_iter()
				.map(|p| (p, (p % 3 > 0).then(|| digest(rng))))
				.collect(),
			spent,
		}
	}

	#[test]
	fn pagewindow_records_are_written_and_read() {
		let mut rng = Rng::new(0x3d0);
		for spends in [0, 1, 2, 40, 3000, 8000] {
			let u = undo(&mut rng, 7, spends);
			let bytes = u.to_bytes();
			assert_eq!(Undo::from_bytes(&bytes).unwrap(), u);
			// Cut short anywhere, or with a byte more, it is no record.
			for cut in [0, 1, 79, bytes.len() / 2, bytes.len() - 1] {
				let short = Undo::from_bytes(&bytes[..cut]).err().map(|e| e.code());
				assert_eq!(short, Some(Code::StoreCorrupt), "{spends} cut at {cut}");
			}
			let mut long = bytes.clone();
			long.push(0);
			assert!(Undo::from_bytes(&long).is_err());
		}
		let mut out = Vec::new();
		put_extent(&mut out, None);
		assert_eq!(get_extent(&out).unwrap(), None);
		assert!(
			get_extent(&[1, 0, 0, 0, 0, 0]).is_err(),
			"a page of nothing"
		);
	}

	/// A record that says more follow than do is refused, and no more
	/// room is made for what is said to follow than the bytes left are.
	#[test]
	fn pagewindow_room_is_what_the_bytes_hold() {
		let mut rng = Rng::new(0x3d2);
		let bytes = undo(&mut rng, 7, 0).to_bytes();
		assert_eq!(bytes.len(), 140 + 4 * 4);
		// Each of the four counts in its turn, as many as the bytes after
		// it could hold at the least that one is, and nothing of them
		// there but zeros.
		for (at, least) in [(140, 1), (144, 12), (148, 17), (152, 2)] {
			let mut long = bytes[..at].to_vec();
			long.extend_from_slice(&(1u32 << 20).to_le_bytes());
			long.resize(long.len() + (least << 20) + 12, 0);
			let read = Undo::from_bytes(&long).err().map(|e| e.code());
			assert_eq!(read, Some(Code::StoreCorrupt), "the count at {at}");
		}
		// A piece is forty-eight bytes in mind, and may be two in the
		// record: room is made for those that ninety-six bytes are.
		let r = Reader(&[0u8; 96]);
		assert_eq!(size_of::<(u64, Option<Digest>)>(), 48);
		assert_eq!(r.room::<(u64, Option<Digest>)>(48).capacity(), 2);
		assert_eq!(r.room::<(u64, Option<Digest>)>(1).capacity(), 1);
		assert_eq!(r.room::<u64>(96).capacity(), 12);
	}

	/// Records pushed and popped, short and long: the window is read back
	/// from its list as it was, and frees what it lets go of.
	#[test]
	fn pagewindow_push_pop_and_reopen() {
		let mut rng = Rng::new(0x3d1);
		let file = PageFile::create(MemBackend::new()).unwrap();
		let mut window = Window::default();
		let mut kept: Vec<Undo> = Vec::new();
		for step in 1..=12u32 {
			let height = kept.last().map_or(1, |u| u.height + 1);
			let u = undo(&mut rng, height, if step % 4 == 0 { 5000 } else { 30 });
			let txn = file.begin().unwrap();
			window.push(&txn, &u, 5).unwrap();
			let mut root = Vec::new();
			put_extent(&mut root, window.list());
			txn.commit(&root).unwrap();
			kept.push(u);
			if step == 9 {
				// Two undone, as when the chain goes back.
				for _ in 0..2 {
					let txn = file.begin().unwrap();
					let popped = window.pop(&txn).unwrap().unwrap();
					assert_eq!(popped, kept.pop().unwrap());
					let mut root = Vec::new();
					put_extent(&mut root, window.list());
					txn.commit(&root).unwrap();
				}
			}
		}
		assert_eq!(window.len(), 5);
		let oldest = window.oldest().unwrap();
		assert_eq!(oldest, kept[kept.len() - 5].height);
		for u in &kept[kept.len() - 5..] {
			assert_eq!(window.get(&file, u.height).unwrap().as_ref(), Some(u));
		}
		assert_eq!(window.get(&file, oldest - 1).unwrap(), None);
		assert_eq!(window.get(&file, oldest + 5).unwrap(), None);
		// Opened again from the list alone: the same, and the pages the
		// map is made of are those in use.
		let again =
			PageFile::open(MemBackend::from_image(file.backend().image(Lost::All))).unwrap();
		let list = get_extent(again.root().payload()).unwrap();
		let read = Window::read(&again, list).unwrap();
		assert_eq!(read, window);
		read.mark(&again).unwrap();
		again.seal();
		assert_eq!(again.space().0, file.space().0);
		// A block that does not follow is refused.
		let txn = again.begin().unwrap();
		let gap = undo(&mut rng, oldest + 7, 3);
		let refused = read.clone().push(&txn, &gap, 5).err().map(|e| e.code());
		assert_eq!(refused, Some(Code::Fault));
		drop(txn);
		// Cleared: nothing is left in use.
		let mut read = read;
		let txn = again.begin().unwrap();
		read.clear(&txn).unwrap();
		assert_eq!(read.list(), None);
		txn.commit(&[]).unwrap();
		assert_eq!(again.space().0, HEADER_UNITS);
		const { assert!(MOST > 6000) };
	}
}
