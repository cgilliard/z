//! A file, as a page file ([`crate::pagefile`]) sees one: bytes read and
//! written at offsets, and made durable when it asks.
//!
//! Reads and writes are asked for in batches, because that is how the
//! layers above work (what is to be done names all that it will touch
//! before it touches any of it), and because a batch is what a backend
//! can do well: the file here reads one on several threads at once, and
//! one that gave the system the whole of a batch could do better yet.
//!
//! Nothing here is mapped into memory. What is read is read into the
//! caller's buffers, and what the process holds of a file is what its
//! callers hold.
//!
//! The errors here are those of the system, as [`std::io`] has them,
//! since a backend is the system's file and no more: it is for the layer
//! above to say what an error means for what it keeps. The one thing
//! here that is more than the system's is the lock on a directory
//! ([`DirLock`]), whose errors are the node's own.

use crate::error::{Code, Error};
use crate::platform::{self, FileExt};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Has the system keep the names of the files in a directory, so that
/// one that was just made, or taken away, is so after a crash. It is
/// [`crate::platform::sync_dir`], which does nothing on Windows: there a
/// directory cannot be opened to be synced, and need not be.
pub use crate::platform::sync_dir;

/// Opens the file at `path` to be read and written, and makes it,
/// empty, if it is not there: for its owner alone to read and write, as
/// [`crate::platform::private`] makes one, since what a node keeps is
/// its own. A file that is there is left as whoever made it had it.
pub(crate) fn open_private(path: &Path) -> io::Result<File> {
	match platform::private(path) {
		Ok(_) => {}
		Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
		Err(err) => return Err(err),
	}
	OpenOptions::new().read(true).write(true).open(path)
}

/// One read of a batch: `buf.len()` bytes at `offset`.
pub struct ReadReq<'a> {
	pub offset: u64,
	pub buf: &'a mut [u8],
}

/// One write of a batch: `data` at `offset`.
pub struct WriteReq<'a> {
	pub offset: u64,
	pub data: &'a [u8],
}

/// A file that is read and written at offsets. A read past the end is
/// an error, of the kind [`io::ErrorKind::UnexpectedEof`]; a write past
/// the end makes the file longer. What is written is durable only once
/// [`Backend::sync`] has returned.
pub trait Backend: Send + Sync {
	/// Fills `buf` from what is at `offset`, all of which must be there.
	fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
	/// Writes all of `data` at `offset`.
	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()>;
	/// Makes everything written so far durable.
	fn sync(&self) -> io::Result<()>;
	/// How many bytes long the file is.
	fn len(&self) -> io::Result<u64>;

	/// Whether the file has nothing in it.
	fn is_empty(&self) -> io::Result<bool> {
		Ok(self.len()? == 0)
	}

	/// Does every read of `reads`, in any order.
	fn read_many(&self, reads: &mut [ReadReq<'_>]) -> io::Result<()> {
		reads
			.iter_mut()
			.try_for_each(|r| self.read_at(r.offset, r.buf))
	}

	/// Does every write of `writes`, in any order: they do not overlap.
	fn write_many(&self, writes: &[WriteReq<'_>]) -> io::Result<()> {
		writes
			.iter()
			.try_for_each(|w| self.write_at(w.offset, w.data))
	}
}

/// How many threads a batch of reads is spread over at the most. They
/// wait on the disk and not on a core, so there may be more of them than
/// there are cores.
const IO_THREADS: usize = 16;
/// A batch of fewer reads than this is read on the calling thread.
const MIN_BATCH: usize = 8;

/// A file on disk.
pub struct FileBackend {
	file: File,
}

impl FileBackend {
	/// Opens the file at `path` to be read and written, and makes it,
	/// empty, if it is not there, for its owner alone ([`open_private`]).
	pub fn open(path: &Path) -> io::Result<Self> {
		let file = open_private(path)?;
		Ok(Self { file })
	}
}

impl Backend for FileBackend {
	fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
		self.file.read_exact_at(buf, offset)
	}

	fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
		self.file.write_all_at(data, offset)
	}

	fn sync(&self) -> io::Result<()> {
		self.file.sync_data()
	}

	fn len(&self) -> io::Result<u64> {
		Ok(self.file.metadata()?.len())
	}

	/// A batch is split among threads, each of which reads its share: so
	/// the reads wait on the disk side by side, and not one after
	/// another.
	fn read_many(&self, reads: &mut [ReadReq<'_>]) -> io::Result<()> {
		spread(reads, |offset, buf| self.read_at(offset, buf))
	}
}

/// Does every read of `reads` by `read`, the batch split among threads
/// if it is large enough, each of which reads its share: as a backend
/// that reads one at a time does a batch, so that its reads wait side
/// by side.
pub(crate) fn spread(
	reads: &mut [ReadReq<'_>],
	read: impl Fn(u64, &mut [u8]) -> io::Result<()> + Sync,
) -> io::Result<()> {
	let threads = IO_THREADS.min(reads.len() / (MIN_BATCH / 2));
	if reads.len() < MIN_BATCH || threads < 2 {
		return reads.iter_mut().try_for_each(|r| read(r.offset, r.buf));
	}
	let per = reads.len().div_ceil(threads);
	let read = &read;
	std::thread::scope(|s| {
		let handles: Vec<_> = reads
			.chunks_mut(per)
			.map(|part| s.spawn(move || part.iter_mut().try_for_each(|r| read(r.offset, r.buf))))
			.collect();
		// A thread that stopped at a fault passes the fault on here, as
		// it would have had the read been done on this thread.
		handles.into_iter().try_for_each(|h| {
			h.join()
				.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
		})
	})
}

/// What makes one process, and one handle in it, the only one to have a
/// store's directory: held for as long as the store is open, and let go
/// when it is dropped, or when the process ends, however it ends.
pub struct DirLock {
	_file: File,
}

impl DirLock {
	/// Takes the directory at `dir`, which is made if it is not there. If
	/// another process has it, or another handle in this one, the error
	/// is [`Code::StoreLocked`].
	pub fn acquire(dir: &Path) -> Result<Self, Error> {
		fs::create_dir_all(dir)?;
		let file = OpenOptions::new()
			.read(true)
			.write(true)
			.create(true)
			.truncate(false)
			.open(dir.join("LOCK"))?;
		lock(&file)?;
		Ok(Self { _file: file })
	}
}

/// How long a lock that another has is waited for, before it is said to
/// be in use: a moment, in milliseconds.
const LOCK_WAIT: u64 = 500;

/// Has `file` be this process's alone, as long as it is open: if another
/// process has it, or another handle in this one, the error is
/// [`Code::StoreLocked`]. But not before a moment: a lock that is being let
/// go of may be held a little after, by a process that a thread of this one
/// is starting, which has the files of this one until it begins.
pub fn lock(file: &File) -> Result<(), Error> {
	let began = std::time::Instant::now();
	loop {
		match file.try_lock() {
			Ok(()) => return Ok(()),
			Err(fs::TryLockError::WouldBlock)
				if began.elapsed().as_millis() < u128::from(LOCK_WAIT) =>
			{
				std::thread::sleep(std::time::Duration::from_millis(10));
			}
			Err(fs::TryLockError::WouldBlock) => return Err(Code::StoreLocked.into()),
			Err(fs::TryLockError::Error(err)) => return Err(err.into()),
		}
	}
}

#[cfg(test)]
mod test {
	use crate::backend::{Backend, DirLock, FileBackend, ReadReq, WriteReq, sync_dir};
	use crate::error::Code;
	use crate::testing::{Removed, scratch};
	use std::fs;
	use std::io;
	use std::path::PathBuf;

	/// An empty directory for the test of this name, taken away when the
	/// guard is dropped.
	fn fresh(test: &str) -> (PathBuf, Removed) {
		let dir = scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		(dir.clone(), Removed(dir))
	}

	#[test]
	fn backend_file_read_as_written() {
		let (dir, _removed) = fresh("backend_file_read_as_written");
		let path = dir.join("f");
		let f = FileBackend::open(&path).unwrap();
		assert!(f.is_empty().unwrap());
		// It is its owner's alone, and is the same file when it is
		// opened again.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = fs::metadata(&path).unwrap().permissions().mode();
			assert_eq!(mode & 0o777, 0o600);
		}
		f.write_at(0, b"kept").unwrap();
		drop(f);
		let f = FileBackend::open(&path).unwrap();
		assert_eq!(f.len().unwrap(), 4);
		// Written out of order, and past the end.
		f.write_at(5000, b"later").unwrap();
		f.write_at(0, b"first").unwrap();
		let writes = [
			WriteReq {
				offset: 100,
				data: b"aa",
			},
			WriteReq {
				offset: 200,
				data: b"bbb",
			},
		];
		f.write_many(&writes).unwrap();
		f.sync().unwrap();
		assert_eq!(f.len().unwrap(), 5005);
		let mut buf = [0u8; 5];
		f.read_at(5000, &mut buf).unwrap();
		assert_eq!(&buf, b"later");
		f.read_at(0, &mut buf).unwrap();
		assert_eq!(&buf, b"first");
		// A hole reads as zeros; past the end is an error.
		f.read_at(1000, &mut buf).unwrap();
		assert_eq!(buf, [0; 5]);
		let err = f.read_at(5001, &mut buf).unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
		// Opened again, it is all there.
		drop(f);
		let f = FileBackend::open(&path).unwrap();
		assert_eq!(f.len().unwrap(), 5005);
		f.read_at(200, &mut buf[..3]).unwrap();
		assert_eq!(&buf[..3], b"bbb");
	}

	/// A batch of reads large enough to be spread over threads gives each
	/// read its own bytes; one read past the end fails the batch.
	#[test]
	fn backend_batch_on_threads() {
		let (dir, _removed) = fresh("backend_batch_on_threads");
		let f = FileBackend::open(&dir.join("f")).unwrap();
		let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
		f.write_at(0, &data).unwrap();
		let mut bufs = vec![[0u8; 97]; 500];
		let offset = |i: usize| (i * 389 % 1900) as u64 * 100;
		let mut reads: Vec<ReadReq<'_>> = bufs
			.iter_mut()
			.enumerate()
			.map(|(i, b)| ReadReq {
				offset: offset(i),
				buf: b,
			})
			.collect();
		f.read_many(&mut reads).unwrap();
		for (i, b) in bufs.iter().enumerate() {
			let at = offset(i) as usize;
			assert_eq!(b[..], data[at..at + 97], "{i}");
		}
		let mut reads: Vec<ReadReq<'_>> = bufs
			.iter_mut()
			.enumerate()
			.map(|(i, b)| ReadReq {
				offset: if i == 333 { 199_990 } else { offset(i) },
				buf: b,
			})
			.collect();
		let err = f.read_many(&mut reads).unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
	}

	#[test]
	fn backend_directory_has_one_holder() {
		let (dir, _removed) = fresh("backend_directory_has_one_holder");
		// One that is not there is made.
		let dir = dir.join("store");
		let held = DirLock::acquire(&dir).unwrap();
		let other = DirLock::acquire(&dir).err().map(|err| err.code());
		assert_eq!(other, Some(Code::StoreLocked));
		drop(held);
		let again = DirLock::acquire(&dir).unwrap();
		sync_dir(&dir).unwrap();
		drop(again);
	}
}
