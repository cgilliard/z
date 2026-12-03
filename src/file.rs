//! What is done with files that each system has its own way of.

use std::io;
use std::path::Path;

/// Reads and writes at a place in a file that is named with each call,
/// so that threads that share a file do not have to take turns at it.
#[cfg(unix)]
pub use std::os::unix::fs::FileExt;

/// Reads and writes at a place in a file that is named with each call,
/// so that threads that share a file do not have to take turns at it.
#[cfg(windows)]
pub trait FileExt {
	/// Fills `buf` from what is at `offset`, all of which must be there.
	fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
	/// Writes all of `buf` at `offset`.
	fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

#[cfg(windows)]
impl FileExt for std::fs::File {
	fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
		use std::os::windows::fs::FileExt;

		while !buf.is_empty() {
			match self.seek_read(buf, offset) {
				Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
				Ok(n) => {
					buf = &mut buf[n..];
					offset += n as u64;
				}
				Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
				Err(err) => return Err(err),
			}
		}
		Ok(())
	}

	fn write_all_at(&self, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
		use std::os::windows::fs::FileExt;

		while !buf.is_empty() {
			match self.seek_write(buf, offset) {
				Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
				Ok(n) => {
					buf = &buf[n..];
					offset += n as u64;
				}
				Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
				Err(err) => return Err(err),
			}
		}
		Ok(())
	}
}

/// Has the system keep the names of the files in the directory `dir`, so
/// that one that was just given its name has it after a crash.
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> io::Result<()> {
	std::fs::File::open(dir)?.sync_all()
}

/// Has the system keep the names of the files in the directory `dir`.
/// Here there is nothing to do: a directory is not to be opened as a
/// file is, and the system keeps the names itself.
#[cfg(windows)]
pub fn sync_dir(_dir: &Path) -> io::Result<()> {
	Ok(())
}

#[cfg(test)]
mod test {
	use crate::file::{self, FileExt};
	use std::fs::{self, OpenOptions};
	use std::io::ErrorKind;

	#[test]
	fn file_at() {
		let dir = std::env::temp_dir().join(format!("tabminer-file-at-{}", std::process::id()));
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("file");
		let file = OpenOptions::new()
			.read(true)
			.write(true)
			.create(true)
			.truncate(true)
			.open(&path)
			.unwrap();
		file.write_all_at(b"world", 6).unwrap();
		file.write_all_at(b"hello ", 0).unwrap();
		file.write_all_at(b"", 100).unwrap();
		let mut all = [0; 11];
		file.read_exact_at(&mut all, 0).unwrap();
		assert_eq!(&all, b"hello world");
		let mut part = [0; 3];
		file.read_exact_at(&mut part, 4).unwrap();
		assert_eq!(&part, b"o w");
		// What is not all there is not read.
		let err = file.read_exact_at(&mut all, 1).unwrap_err();
		assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
		file::sync_dir(&dir).unwrap();
		drop(file);
		fs::remove_dir_all(&dir).unwrap();
	}
}
