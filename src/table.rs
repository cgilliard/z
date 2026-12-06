//! A miner's table: the items of the work ([`crate::work`]), each made
//! once and kept.
//!
//! Whoever checks a header's work makes each item that it reads, from
//! the cache and the text: some 32,000 reads of each for the one
//! header. A miner
//! tries nonce after nonce, and cannot. It makes every item once, and
//! then a try is a few compressions and some reads of the table: which
//! is the memory that the work is hard by, a gigabyte at first.
//!
//! # Making it
//!
//! An item is made from its number and from no other item, so they are
//! made on every thread at once, in runs: each run, as it is done, is
//! given to whoever keeps the table, to be written. An item is the
//! same in every epoch, and the table of a later epoch is that of the
//! one before with as many items again after it: so a table grows by
//! making those, and keeps what it has.
//!
//! # Keeping it
//!
//! The file is a mark, the number of steps that its items are of and
//! the size of the cache that they are made from, and then the items, each sixteen words with the lowest byte of each
//! first, in the order of their numbers. How many there are is how
//! long the file is: nothing says it. So the file grows by being
//! written at its end, and one that was being written when the node
//! stopped is a table of as many whole items as it has, which is gone
//! on with from there.
//!
//! Nothing in the file says that its items are right. Some are made
//! again when it is read, and held against it ([`Table::sound`]): and
//! a nonce that the table finds is one that whoever uses it makes sure
//! of without it, before it is believed.

use crate::hash::Digest;
use crate::header::Header;
use crate::par;
use crate::target::Target;
use crate::work::{self, Item, Params, Worked};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// How many bytes an item is, in the table and in its file.
pub const ITEM: usize = 64;
/// What a file of a table begins with: and how many bytes come before
/// its items, which are this, the number of steps, and the size of
/// the cache as a power of two.
const MARK: &[u8; 8] = b"tabpow 2";
pub const HEAD: usize = 16;
/// How many items are made at once, and then given to be kept.
pub const RUN: usize = 1 << 16;
/// How few items a thread is begun for.
const LEAST: usize = 1 << 6;

/// The items of the work, from the first: as many as have been made.
pub struct Table {
	steps: u32,
	log_cache: u32,
	items: Vec<u8>,
}

impl Table {
	/// A table of no items yet, each of which is to be an item as work
	/// of the kind `params` has it.
	pub fn new(params: &Params) -> Self {
		Self {
			steps: params.steps,
			log_cache: params.log_cache,
			items: Vec::new(),
		}
	}

	/// Whether its items are those of work of the kind `params`.
	fn of(&self, params: &Params) -> bool {
		(self.steps, self.log_cache) == (params.steps, params.log_cache)
	}

	/// How many items it has.
	pub fn len(&self) -> u64 {
		(self.items.len() / ITEM) as u64
	}

	pub fn is_empty(&self) -> bool {
		self.items.is_empty()
	}

	/// Whether it has `2^log_items` items, which is what work of a
	/// height that has so many reads among.
	pub fn holds(&self, log_items: u32) -> bool {
		self.len() >> log_items != 0
	}

	/// The item of the number `index`.
	pub fn item(&self, index: u32) -> Item {
		let at = index as usize * ITEM;
		let bytes = &self.items[at..at + ITEM];
		let word = |at: usize| {
			let four = &bytes[4 * at..4 * at + 4];
			u32::from_le_bytes([four[0], four[1], four[2], four[3]])
		};
		std::array::from_fn(word)
	}

	/// Makes the items that it has not, until it has `2^log_items`:
	/// on every thread, a run at a time. Each run is given to `made`
	/// as it is in a file, with how many items there are by then: and
	/// if `made` fails, no more are made.
	pub fn grow<E>(
		&mut self,
		log_items: u32,
		mut made: impl FnMut(&[u8], u64) -> Result<(), E>,
	) -> Result<(), E> {
		let most = (1usize << log_items) * ITEM;
		self.items
			.reserve_exact(most.saturating_sub(self.items.len()));
		let (steps, cache) = (self.steps, work::cache(self.log_cache));
		while self.items.len() < most {
			let from = self.items.len();
			let until = (from + RUN * ITEM).min(most);
			self.items.resize(until, 0);
			par::chunks(&mut self.items[from..], ITEM, LEAST * ITEM, |at, items| {
				let first = (from + at) / ITEM;
				for (index, bytes) in items.chunks_exact_mut(ITEM).enumerate() {
					let item = cache.item(steps, (first + index) as u32);
					for (four, word) in bytes.chunks_exact_mut(4).zip(item) {
						four.copy_from_slice(&word.to_le_bytes());
					}
				}
			});
			made(&self.items[from..], (until / ITEM) as u64)?;
		}
		Ok(())
	}

	/// Whether some of its items are as they are made: `count` of
	/// them, picked from `seed` over all of it, and as many again
	/// among the last that were made, which are those that a file may
	/// not have whole. All of them, if there are no more than that.
	pub fn sound(&self, count: u64, mut seed: u64) -> bool {
		let len = self.len();
		let cache = work::cache(self.log_cache);
		let made = |index: u64| cache.item(self.steps, index as u32);
		let right = |index: u64| self.item(index as u32) == made(index);
		if len <= 2 * count {
			return (0..len).all(right);
		}
		// Numbers that are as good as any, from one: SplitMix64.
		let mut next = move || {
			seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
			let mixed = (seed ^ (seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
			let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
			mixed ^ (mixed >> 31)
		};
		let last = len.min(RUN as u64);
		let any = (0..count).all(|_| right(next() % len));
		any && (0..count).all(|_| right(len - 1 - next() % last)) && right(len - 1)
	}

	/// The work of the header whose hash is `header`, at the height
	/// `height`, with the nonce `nonce`, as [`work::work`] does it:
	/// with each item read and none made. Nothing, if the table has
	/// not the items that work of that height reads among.
	pub fn work(
		&self,
		params: &Params,
		height: u32,
		header: &Digest,
		nonce: &Digest,
	) -> Option<Worked> {
		if !self.of(params) || !self.holds(params.log_items_at(height)) {
			return None;
		}
		let seed = work::seed(header, nonce);
		let mask = params.mask_at(height);
		let mix = work::mixing(params.reads, mask, &seed, |index| self.item(index));
		Some(work::ended(&mix, &seed))
	}

	/// Does the work of `header` with each of `tries` nonces from the
	/// number `from` on, as [`crate::chain::search`] does: until one
	/// meets `target`, which the header is then left with, and its
	/// mix. Whether one did is given: and nothing, if the table has
	/// not the items for it.
	pub fn search(
		&self,
		params: &Params,
		target: &Target,
		header: &mut Header,
		from: u64,
		tries: u64,
	) -> Option<bool> {
		let on = header.work();
		for number in from..from.saturating_add(tries) {
			let mut nonce = [0; 32];
			nonce[..8].copy_from_slice(&number.to_le_bytes());
			let worked = self.work(params, header.height, &on, &nonce)?;
			if target.met(&worked.result) {
				(header.nonce, header.mix) = (nonce, worked.mix);
				return Some(true);
			}
		}
		Some(false)
	}
}

/// What a file of a table of items of `steps` steps begins with, when
/// they are made from a cache of `2^log_cache` entries.
fn head(steps: u32, log_cache: u32) -> [u8; HEAD] {
	let mut head = [0; HEAD];
	head[..8].copy_from_slice(MARK);
	head[8..12].copy_from_slice(&steps.to_le_bytes());
	head[12..].copy_from_slice(&log_cache.to_le_bytes());
	head
}

/// The table that the file `path` has, of items as work of the kind
/// `params` has them: as many whole items as are there, and
/// `2^log_most` at the most.
/// Nothing, if there is no such file, or it is not a table of such
/// items. Whether the items are right is for [`Table::sound`] to say.
pub fn read(path: &Path, params: &Params, log_most: u32) -> io::Result<Option<Table>> {
	let mut file = match File::open(path) {
		Ok(file) => file,
		Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
		Err(err) => return Err(err),
	};
	let mut begins = [0; HEAD];
	match file.read_exact(&mut begins) {
		Ok(()) if begins == head(params.steps, params.log_cache) => {}
		Ok(()) => return Ok(None),
		Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
		Err(err) => return Err(err),
	}
	let have = file.metadata()?.len().saturating_sub(HEAD as u64) / ITEM as u64;
	let bytes = have.min(1 << log_most) * ITEM as u64;
	let mut items = Vec::new();
	items.reserve_exact(bytes as usize);
	file.take(bytes).read_to_end(&mut items)?;
	// A file that is shorter than it said, having been cut meanwhile.
	items.truncate(items.len() / ITEM * ITEM);
	let mut table = Table::new(params);
	table.items = items;
	Ok(Some(table))
}

/// Opens the file `path` to keep `table` in, as it grows: the file is
/// made if it is not there, is left with what `table` has and nothing
/// after, and is then to be written at its end
/// ([`Table::grow`]). With `anew`, it is written from the beginning:
/// as it is to be when what it had is not the table's.
pub fn keep(path: &Path, table: &Table, anew: bool) -> io::Result<File> {
	let mut file = OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.open(path)?;
	let whole = HEAD as u64 + table.items.len() as u64;
	if anew || file.metadata()?.len() < whole {
		file.set_len(0)?;
		file.write_all(&head(table.steps, table.log_cache))?;
		file.write_all(&table.items)?;
	}
	file.set_len(whole)?;
	file.seek(SeekFrom::End(0))?;
	Ok(file)
}

#[cfg(test)]
mod test {
	use crate::chain::search;
	use crate::header::Header;
	use crate::table::{HEAD, ITEM, RUN, Table, keep, read};
	use crate::target::Target;
	use crate::testing::scratch;
	use crate::work::{Params, item, work};
	use std::fs;
	use std::io::Write;
	use std::time::Instant;

	/// Work that is quick: few steps, few reads, a small table, which
	/// is twice the size after ten blocks and again after twenty.
	const SMALL: Params = Params {
		steps: 5,
		reads: 3,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	fn grown(log_items: u32) -> Table {
		let mut table = Table::new(&SMALL);
		table.grow(log_items, |_, _| Ok::<(), ()>(())).unwrap();
		table
	}

	#[test]
	fn table_grows() {
		// Each item of a table is the item as it is made from the
		// text: and a table that grows keeps what it has.
		let mut table = Table::new(&SMALL);
		assert!(table.is_empty() && !table.holds(0));
		let mut runs = Vec::new();
		let made = |run: &[u8], so_far: u64| {
			runs.push((run.to_vec(), so_far));
			Ok::<(), ()>(())
		};
		table.grow(6, made).unwrap();
		assert_eq!(table.len(), 64);
		assert!(table.holds(6) && table.holds(0) && !table.holds(7));
		for index in 0..64 {
			assert_eq!(table.item(index), item(&SMALL, index));
		}
		// One run, of all of them, as they are in a file: the words
		// of each with the lowest byte first.
		assert_eq!(runs.len(), 1);
		assert_eq!((runs[0].0.len(), runs[0].1), (64 * ITEM, 64));
		let third = item(&SMALL, 3);
		assert_eq!(runs[0].0[3 * ITEM..][..4], third[0].to_le_bytes());
		assert_eq!(runs[0].0[3 * ITEM + 60..][..4], third[15].to_le_bytes());
		// Twice the size: only the items that it had not are made.
		let mut runs = Vec::new();
		let made = |run: &[u8], so_far: u64| {
			runs.push((run.len(), so_far));
			Ok::<(), ()>(())
		};
		table.grow(7, made).unwrap();
		assert_eq!(runs, [(64 * ITEM, 128)]);
		assert_eq!(table.item(100), item(&SMALL, 100));
		assert_eq!(table.item(5), item(&SMALL, 5));
		// And none, when it has as many as are asked for.
		let none = |_: &[u8], _: u64| -> Result<(), ()> { panic!("nothing to make") };
		table.grow(7, none).unwrap();
		table.grow(3, none).unwrap();
		// A run is so many items: more are made in runs, each given
		// as it is done. If one cannot be kept, no more are made.
		let single = Params { steps: 1, ..SMALL };
		let mut large = Table::new(&single);
		let mut runs = Vec::new();
		let made = |run: &[u8], so_far: u64| {
			runs.push((run.len() / ITEM, so_far));
			Ok::<(), ()>(())
		};
		large.grow(17, made).unwrap();
		assert_eq!(runs, [(RUN, RUN as u64), (RUN, 2 * RUN as u64)]);
		assert_eq!(large.item(100_000), item(&single, 100_000));
		let mut failing = Table::new(&single);
		assert_eq!(failing.grow(18, |_, _| Err("full")), Err("full"));
		assert_eq!(failing.len(), RUN as u64);
	}

	#[test]
	fn table_works() {
		// Work done with the table is the work as it is checked, with
		// each item made: at any height that the table has the items
		// for, and at no other.
		let table = grown(7);
		let on = [7; 32];
		for (height, number) in [(0u32, 0u8), (9, 1), (10, 2), (19, 3), (3, 255)] {
			let nonce = [number; 32];
			let worked = table.work(&SMALL, height, &on, &nonce);
			assert_eq!(worked, Some(work(&SMALL, height, &on, &nonce)));
		}
		assert_eq!(table.work(&SMALL, 20, &on, &[0; 32]), None);
		assert_eq!(grown(6).work(&SMALL, 10, &on, &[0; 32]), None);
		// Nor with items of other steps than the work's.
		let other = Params { steps: 6, ..SMALL };
		assert_eq!(table.work(&other, 0, &on, &[0; 32]), None);

		// A search with the table finds the nonce that one without it
		// finds, and leaves the header the same.
		let header = Header {
			before: [1; 32],
			height: 12,
			time: 1_000_000,
			body: [2; 32],
			state: [3; 32],
			statement: [4; 32],
			aux: [5; 32],
			mix: [0; 32],
			nonce: [0; 32],
		};
		let target = Target::of_zeros(5);
		let (mut with, mut without) = (header, header);
		assert!(search(&SMALL, &target, &mut without, 0, 10_000));
		assert_eq!(
			table.search(&SMALL, &target, &mut with, 0, 10_000),
			Some(true)
		);
		assert_eq!(with, without);
		assert_ne!(with.nonce, [0; 32]);
		// From after it, another: and with too few tries, none.
		let found = u64::from_le_bytes(with.nonce[..8].try_into().unwrap());
		let mut after = header;
		assert_eq!(
			table.search(&SMALL, &target, &mut after, found + 1, 10_000),
			Some(true)
		);
		assert_ne!(after.nonce, with.nonce);
		let mut none = header;
		assert_eq!(
			table.search(&SMALL, &target, &mut none, 0, found),
			Some(false)
		);
		assert_eq!(none, header);
		// And nothing, of a height that the table has not the items
		// for.
		let mut high = Header {
			height: 20,
			..header
		};
		assert_eq!(table.search(&SMALL, &target, &mut high, 0, 10), None);
	}

	#[test]
	#[ignore = "slow: a table of a million of the chain's items, and work done with it"]
	fn table_main() {
		// Items as the chain has them, a sixteenth of its first
		// table: how long they take to make, that work done with them
		// is the work as it is checked, and how many tries a second
		// each way is.
		let params = Params {
			log_items: 20,
			log_most: 20,
			..Params::MAIN
		};
		let mut table = Table::new(&params);
		let began = Instant::now();
		table.grow(20, |_, _| Ok::<(), ()>(())).unwrap();
		let took = began.elapsed();
		let rate = table.len() as f64 / took.as_secs_f64();
		println!(
			"{} items made in {:.2?}: {:.0} a second",
			table.len(),
			took,
			rate
		);
		println!("  so 2^24 in {:.0} s", (1u64 << 24) as f64 / rate);
		assert!(table.sound(64, 1));
		let on = [7; 32];
		let nonce = |number: u64| {
			let mut nonce = [0; 32];
			nonce[..8].copy_from_slice(&number.to_le_bytes());
			nonce
		};
		let began = Instant::now();
		let without: Vec<_> = (0..8)
			.map(|number| work(&params, 0, &on, &nonce(number)))
			.collect();
		let slow = began.elapsed() / 8;
		let began = Instant::now();
		let tries = 100_000;
		let with: Vec<_> = (0..tries)
			.map(|number| table.work(&params, 0, &on, &nonce(number)).unwrap())
			.collect();
		let quick = began.elapsed() / tries as u32;
		assert_eq!(with[..8], without[..]);
		println!(
			"a try with the table: {:.2?}; with none: {:.2?}",
			quick, slow
		);
	}

	#[test]
	fn table_sound() {
		// A table whose items are as they are made is sound: and one
		// with an item that is not, is not. With no more items than
		// are looked at, each one is.
		let mut table = grown(6);
		assert!(table.sound(64, 1) && table.sound(32, 2));
		assert!(Table::new(&SMALL).sound(8, 0));
		for at in [0, 17 * ITEM + 5, 64 * ITEM - 1] {
			table.items[at] ^= 1;
			assert!(!table.sound(32, 3), "byte {}", at);
			table.items[at] ^= 1;
		}
		assert!(table.sound(32, 3));
		// Of more, some are looked at: the last always, and those
		// near it as much as all the others.
		let mut table = grown(10);
		assert!(table.sound(8, 4));
		let last = table.items.len() - 1;
		table.items[last] ^= 1;
		assert!(!table.sound(8, 4));
		table.items[last] ^= 1;
		// Items of other steps are not these.
		table.steps = 6;
		assert!(!table.sound(8, 4));
	}

	#[test]
	fn table_kept() {
		// A table is kept in a file as it grows, and read from it:
		// what the file has is the table.
		let dir = scratch("table_kept");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("pow.table");
		assert!(read(&path, &SMALL, 8).unwrap().is_none());
		let mut table = Table::new(&SMALL);
		let mut file = keep(&path, &table, false).unwrap();
		assert_eq!(
			fs::read(&path).unwrap(),
			[&b"tabpow 2"[..], &[5, 0, 0, 0, 6, 0, 0, 0]].concat()
		);
		table.grow(6, |run, _| file.write_all(run)).unwrap();
		drop(file);
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			(HEAD + 64 * ITEM) as u64
		);
		let had = read(&path, &SMALL, 8).unwrap().unwrap();
		assert_eq!((had.len(), &had.items), (64, &table.items));
		assert!(had.sound(64, 0));
		// It is gone on with from what the file has: and the file is
		// then the larger table.
		let mut had = had;
		let mut file = keep(&path, &had, false).unwrap();
		had.grow(7, |run, _| file.write_all(run)).unwrap();
		drop(file);
		let larger = read(&path, &SMALL, 8).unwrap().unwrap();
		assert_eq!((larger.len(), &larger.items), (128, &grown(7).items));
		// No more of it is read than is asked for.
		assert_eq!(read(&path, &SMALL, 6).unwrap().unwrap().len(), 64);
		assert_eq!(read(&path, &SMALL, 0).unwrap().unwrap().len(), 1);
		// A file that was being written when the node stopped has as
		// many whole items as it has: and is gone on with from there.
		let whole = fs::read(&path).unwrap();
		fs::write(&path, &whole[..HEAD + 70 * ITEM + 9]).unwrap();
		let mut cut = read(&path, &SMALL, 8).unwrap().unwrap();
		assert_eq!(cut.len(), 70);
		let mut file = keep(&path, &cut, false).unwrap();
		assert_eq!(
			fs::metadata(&path).unwrap().len(),
			(HEAD + 70 * ITEM) as u64
		);
		let mut runs = Vec::new();
		let made = |run: &[u8], so_far: u64| {
			runs.push((run.len() / ITEM, so_far));
			file.write_all(run)
		};
		cut.grow(7, made).unwrap();
		drop(file);
		assert_eq!(runs, [(58, 128)]);
		assert_eq!(fs::read(&path).unwrap(), whole);
		// What is no table of such items is none: a file of items of
		// other steps, one that is something else, one that is cut
		// short of where its items begin.
		let other = Params { steps: 6, ..SMALL };
		assert!(read(&path, &other, 8).unwrap().is_none());
		let other = Params {
			log_cache: 7,
			..SMALL
		};
		assert!(read(&path, &other, 8).unwrap().is_none());
		fs::write(&path, b"something else that is here").unwrap();
		assert!(read(&path, &SMALL, 8).unwrap().is_none());
		fs::write(&path, &whole[..HEAD - 1]).unwrap();
		assert!(read(&path, &SMALL, 8).unwrap().is_none());
		fs::write(&path, &whole[..HEAD]).unwrap();
		assert_eq!(read(&path, &SMALL, 8).unwrap().unwrap().len(), 0);
		// A file that is not the table's is written over: from the
		// beginning, when that is asked for, and when it is shorter
		// than the table.
		fs::write(
			&path,
			b"something else that is here, and longer than a small table",
		)
		.unwrap();
		drop(keep(&path, &grown(6), true).unwrap());
		assert_eq!(fs::read(&path).unwrap(), whole[..HEAD + 64 * ITEM]);
		fs::write(&path, b"short").unwrap();
		drop(keep(&path, &grown(6), false).unwrap());
		assert_eq!(fs::read(&path).unwrap(), whole[..HEAD + 64 * ITEM]);
		// Where there is no directory for it, it cannot be kept.
		assert!(keep(&dir.join("none").join("pow.table"), &table, false).is_err());
		let _ = fs::remove_dir_all(&dir);
	}
}
