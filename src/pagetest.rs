//! What the tests of the page file and the layers under it share: a file
//! held in memory that can lose power at any write, and numbers of no
//! pattern that are the same at each run.

use crate::backend::{self, Backend, ReadReq, WriteReq};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// Numbers of no pattern, the same ones each time for a seed: SplitMix64,
/// which is quick, and good enough for a test. (Not for anything that is
/// to be hard to guess: that is [`crate::random`].)
pub(crate) struct Rng(u64);

impl Rng {
	pub(crate) fn new(seed: u64) -> Self {
		Self(seed)
	}

	pub(crate) fn next_u64(&mut self) -> u64 {
		self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
		let mut z = self.0;
		z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
		z ^ (z >> 31)
	}
}

/// What a crash does to the writes that were not yet made durable.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Lost {
	/// None of them reached the disk.
	All,
	/// All of them did.
	None,
	/// Each sector of 512 bytes of each of them did or did not, by this
	/// seed: so writes are reordered, and those of several sectors torn.
	Some(u64),
}

struct Mem {
	/// What the disk holds for certain: all that was written up to the
	/// last sync.
	durable: Vec<u8>,
	/// What a read sees: every write so far.
	current: Vec<u8>,
	/// The writes since the last sync, in order.
	pending: Vec<(u64, Vec<u8>)>,
	/// How many writes and syncs there have been.
	ops: u64,
	/// How many reads there have been.
	reads: u64,
	/// The write or sync at which power is lost.
	crash_at: u64,
	crashed: bool,
}

/// A file in memory, as a system holds one: what is written is seen at
/// once, and is durable only after a sync. Power can be set to fail at
/// any write or sync, which then fails, as does every write and sync
/// after it; [`MemBackend::image`] is then what a disk might hold.
pub(crate) struct MemBackend {
	inner: Mutex<Mem>,
}

/// Writes `data` into `file` at `offset`, making `file` longer if it
/// must be.
fn apply(file: &mut Vec<u8>, offset: u64, data: &[u8]) {
	let end = offset as usize + data.len();
	if file.len() < end {
		file.resize(end, 0);
	}
	file[offset as usize..end].copy_from_slice(data);
}

/// The error of every write and sync once the power is lost.
fn power() -> io::Error {
	io::Error::other("power lost")
}

impl MemBackend {
	pub(crate) fn new() -> Self {
		Self::from_image(Vec::new())
	}

	/// A file that holds `image`, all of it durable.
	pub(crate) fn from_image(image: Vec<u8>) -> Self {
		let mem = Mem {
			durable: image.clone(),
			current: image,
			pending: Vec::new(),
			ops: 0,
			reads: 0,
			crash_at: u64::MAX,
			crashed: false,
		};
		Self {
			inner: Mutex::new(mem),
		}
	}

	fn mem(&self) -> MutexGuard<'_, Mem> {
		self.inner.lock().unwrap_or_else(|dead| dead.into_inner())
	}

	/// Has power fail at the `n`th write or sync from now: 1 is the next.
	pub(crate) fn crash_at(&self, n: u64) {
		let mut m = self.mem();
		m.crash_at = m.ops + n;
	}

	/// How many reads there have been.
	pub(crate) fn reads(&self) -> u64 {
		self.mem().reads
	}

	/// How many writes and syncs there have been.
	pub(crate) fn ops(&self) -> u64 {
		self.mem().ops
	}

	/// Whether the power has been lost.
	pub(crate) fn crashed(&self) -> bool {
		self.mem().crashed
	}

	/// What the disk holds if power is lost now: the writes since the
	/// last sync kept as `lost` says.
	pub(crate) fn image(&self, lost: Lost) -> Vec<u8> {
		let m = self.mem();
		let mut out = m.durable.clone();
		let mut rng = Rng::new(match lost {
			Lost::Some(seed) => seed,
			_ => 0,
		});
		for (offset, data) in &m.pending {
			for (k, sector) in data.chunks(512).enumerate() {
				let kept = match lost {
					Lost::All => false,
					Lost::None => true,
					Lost::Some(_) => rng.next_u64().is_multiple_of(2),
				};
				if kept {
					apply(&mut out, offset + 512 * k as u64, sector);
				}
			}
		}
		out
	}
}

impl Backend for MemBackend {
	fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
		let mut m = self.mem();
		m.reads += 1;
		let end = offset as usize + buf.len();
		let from = m
			.current
			.get(offset as usize..end)
			.ok_or(io::ErrorKind::UnexpectedEof)?;
		buf.copy_from_slice(from);
		Ok(())
	}

	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		let mut m = self.mem();
		if m.crashed {
			return Err(power());
		}
		m.ops += 1;
		apply(&mut m.current, offset, data);
		m.pending.push((offset, data.to_vec()));
		if m.ops == m.crash_at {
			// The write was on its way: any part of it may have landed.
			m.crashed = true;
			return Err(power());
		}
		Ok(())
	}

	fn sync(&self) -> io::Result<()> {
		let mut m = self.mem();
		if m.crashed {
			return Err(power());
		}
		m.ops += 1;
		if m.ops == m.crash_at {
			m.crashed = true;
			return Err(power());
		}
		let m = &mut *m;
		for (offset, data) in m.pending.drain(..) {
			apply(&mut m.durable, offset, &data);
		}
		Ok(())
	}

	fn len(&self) -> io::Result<u64> {
		Ok(self.mem().current.len() as u64)
	}
}

/// A file that is slow to read, as a disk of the cloud is whose pages
/// the system does not hold: each read waits so long before it is done,
/// and a batch of reads is spread over threads, as the file on disk
/// spreads one ([`backend::spread`]). So what reads the state's pages
/// one after another, or side by side, may be measured on a machine that
/// holds the whole file in mind and cannot be made to let go of it.
pub(crate) struct Slow<B: Backend> {
	inner: B,
	latency: Duration,
	reads: AtomicU64,
}

impl<B: Backend> Slow<B> {
	pub(crate) fn new(inner: B, latency: Duration) -> Self {
		Self {
			inner,
			latency,
			reads: AtomicU64::new(0),
		}
	}

	/// How many reads there have been.
	pub(crate) fn reads(&self) -> u64 {
		self.reads.load(Ordering::Relaxed)
	}
}

impl<B: Backend> Backend for Slow<B> {
	fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
		self.reads.fetch_add(1, Ordering::Relaxed);
		std::thread::sleep(self.latency);
		self.inner.read_at(offset, buf)
	}

	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		self.inner.write_at(offset, data)
	}

	fn sync(&self) -> io::Result<()> {
		self.inner.sync()
	}

	fn len(&self) -> io::Result<u64> {
		self.inner.len()
	}

	fn read_many(&self, reads: &mut [ReadReq<'_>]) -> io::Result<()> {
		backend::spread(reads, |offset, buf| self.read_at(offset, buf))
	}

	fn write_many(&self, writes: &[WriteReq<'_>]) -> io::Result<()> {
		self.inner.write_many(writes)
	}
}

#[cfg(test)]
mod test {
	use crate::backend::Backend;
	use crate::pagetest::{Lost, MemBackend, Rng};

	#[test]
	fn pagetest_rng_is_the_same_for_a_seed() {
		let draw = |seed| {
			let mut rng = Rng::new(seed);
			[rng.next_u64(), rng.next_u64(), rng.next_u64()]
		};
		assert_eq!(draw(7), draw(7));
		assert_ne!(draw(7), draw(8));
		// The first of SplitMix64 from a seed of 0, as it is published.
		assert_eq!(draw(0)[0], 0xe220_a839_7b1d_cdaf);
	}

	/// What is written is read at once, and is on the disk only once it
	/// is synced; after the power fails nothing more is written.
	#[test]
	fn pagetest_power_is_lost() {
		let m = MemBackend::from_image(vec![1; 10]);
		assert_eq!(m.len().unwrap(), 10);
		m.write_at(8, &[2; 4]).unwrap();
		let mut buf = [0u8; 12];
		m.read_at(0, &mut buf).unwrap();
		assert_eq!(buf, [1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2]);
		assert!(m.read_at(1, &mut buf).is_err(), "past the end");
		assert_eq!(m.reads(), 2);
		assert_eq!(m.image(Lost::All), vec![1; 10]);
		assert_eq!(m.image(Lost::None), buf.to_vec());
		m.sync().unwrap();
		assert_eq!(m.image(Lost::All), buf.to_vec());
		assert_eq!(m.ops(), 2);

		// Power fails at the second write from here: that write may land
		// in part, and nothing after it is taken.
		m.crash_at(2);
		m.write_at(0, &[3; 1024]).unwrap();
		assert!(m.write_at(2048, &[4; 1024]).is_err());
		assert!(m.crashed());
		assert!(m.write_at(0, &[5]).is_err() && m.sync().is_err());
		assert_eq!(m.image(Lost::All), buf.to_vec());
		let all = m.image(Lost::None);
		assert_eq!((all.len(), all[0], all[2048]), (3072, 3, 4));
		// Sector by sector, some kept and some not, by the seed.
		let mut seen = [[false; 2]; 2];
		for seed in 0..16 {
			let some = m.image(Lost::Some(seed));
			seen[0][(some.get(512) == Some(&3)) as usize] = true;
			seen[1][(some.get(2560) == Some(&4)) as usize] = true;
		}
		assert_eq!(seen, [[true, true], [true, true]]);
	}
}
