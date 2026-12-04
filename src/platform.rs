//! All that each system has its own way of. The rest of the node is the
//! same on every system, and asks here for what is not: so to have the
//! node run on another system is to add that system here, and nowhere
//! else.
//!
//! There are two systems: Unix, which Linux and macOS are, and Windows.
//! Each has one module below, `sys`, with the same things in it:
//!
//! - reading and writing at a place in a file ([`FileExt`]);
//! - [`sync_dir`], which has the names in a directory kept;
//! - [`seed`], the random bytes that the system gives;
//! - [`home_dir`], the home directory of the user;
//! - [`strip_prefix`], which takes the first character off an argument
//!   of the command line;
//! - [`cores`], how many cores the machine has.

use std::io;

pub use sys::{cores, home_dir, seed, strip_prefix, sync_dir};

#[cfg(not(any(unix, windows)))]
compile_error!("tabminer does not run on this system: platform.rs has nothing for it");

/// How many random bytes the system is asked for at a time.
pub const SEED_LEN: usize = 32;

/// Reads and writes at a place in a file that is named with each call,
/// so that threads that share a file do not have to take turns at it.
/// It is so only of a file that is read and written in no other way.
pub trait FileExt {
	/// Fills `buf` from what is at `offset`, all of which must be there.
	fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
	/// Writes all of `buf` at `offset`.
	fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

#[cfg(unix)]
mod sys {
	use crate::error::Error;
	use crate::platform::{FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::File;
	use std::io::{self, Read};
	use std::os::unix::ffi::OsStrExt;
	use std::os::unix::fs::FileExt as Positioned;
	use std::path::{Path, PathBuf};

	impl FileExt for File {
		fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
			Positioned::read_exact_at(self, buf, offset)
		}

		fn write_all_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
			Positioned::write_all_at(self, buf, offset)
		}
	}

	/// Has the system keep the names of the files in the directory
	/// `dir`, so that one that was just given its name has it after a
	/// crash.
	pub fn sync_dir(dir: &Path) -> io::Result<()> {
		File::open(dir)?.sync_all()
	}

	/// Random bytes from the system: what `/dev/urandom` gives.
	pub fn seed() -> Result<[u8; SEED_LEN], Error> {
		let mut seed = [0; SEED_LEN];
		File::open("/dev/urandom")?.read_exact(&mut seed)?;
		Ok(seed)
	}

	/// The home directory of the user, as the environment has it in
	/// `HOME`: none if it does not.
	pub fn home_dir() -> Option<PathBuf> {
		let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
		home.map(PathBuf::from)
	}

	/// What comes after `prefix`, which is an ASCII character, in `arg`,
	/// if `arg` begins with it.
	pub fn strip_prefix(arg: &OsStr, prefix: u8) -> Option<OsString> {
		let rest = arg.as_bytes().strip_prefix(&[prefix])?;
		Some(OsStr::from_bytes(rest).to_os_string())
	}

	/// The cores of this machine: two hardware threads of one core count
	/// once. `None` where the system does not tell, which is anywhere
	/// but Linux.
	pub fn cores() -> Option<usize> {
		// Each processor names the processors that share its core,
		// itself among them, so that there are as many different lists
		// as there are cores.
		let mut cores = std::collections::BTreeSet::new();
		for entry in std::fs::read_dir("/sys/devices/system/cpu").ok()? {
			let siblings = entry.ok()?.path().join("topology/thread_siblings_list");
			if let Ok(siblings) = std::fs::read_to_string(siblings) {
				cores.insert(siblings);
			}
		}
		match cores.len() {
			0 => None,
			n => Some(n),
		}
	}
}

#[cfg(windows)]
mod sys {
	use crate::error::{Code, Error};
	use crate::platform::{FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::File;
	use std::io;
	use std::os::windows::ffi::{OsStrExt, OsStringExt};
	use std::os::windows::fs::FileExt as Positioned;
	use std::path::{Path, PathBuf};

	// The system moves the place that the file itself is at with each
	// of these, which is why the file is to be read and written in no
	// other way: the place that is given with a call is the one used.
	impl FileExt for File {
		fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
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

	/// Has the system keep the names of the files in the directory
	/// `dir`. Here nothing is done: a directory is not to be opened as
	/// a file is. So a file that was just given its name may, after a
	/// crash, not have it. The one file that the node gives a name to
	/// is a store that it has just made and that has nothing in it,
	/// which is made again if it is not there.
	pub fn sync_dir(_dir: &Path) -> io::Result<()> {
		Ok(())
	}

	/// Random bytes from the system: what `BCryptGenRandom` gives, from
	/// the generator that the system prefers. This is the one place in
	/// the node where there is unsafe code: there is no way to ask the
	/// system for random bytes but to call it.
	#[allow(unsafe_code)]
	pub fn seed() -> Result<[u8; SEED_LEN], Error> {
		#[link(name = "bcrypt")]
		unsafe extern "system" {
			fn BCryptGenRandom(algorithm: *mut u8, buffer: *mut u8, len: u32, flags: u32) -> i32;
		}
		/// No algorithm is named: the one the system prefers is used.
		const USE_SYSTEM_PREFERRED_RNG: u32 = 2;

		let mut seed = [0u8; SEED_LEN];
		// SAFETY: the buffer is `seed`, which is there for the whole of
		// the call and is as long as the length that is given with it;
		// and no algorithm is to be given when the flag is the one that
		// is.
		let status = unsafe {
			BCryptGenRandom(
				std::ptr::null_mut(),
				seed.as_mut_ptr(),
				SEED_LEN as u32,
				USE_SYSTEM_PREFERRED_RNG,
			)
		};
		// What is not below zero is success. The status is not a number
		// that the rest of the system knows an error by: what is told
		// is that it failed.
		if status < 0 {
			return Err(Code::Io(io::ErrorKind::Other).into());
		}
		Ok(seed)
	}

	/// The home directory of the user, as the environment has it in
	/// `USERPROFILE`, or if not there in `HOME`: none if it has neither.
	pub fn home_dir() -> Option<PathBuf> {
		let home = |name| std::env::var_os(name).filter(|home| !home.is_empty());
		home("USERPROFILE")
			.or_else(|| home("HOME"))
			.map(PathBuf::from)
	}

	/// What comes after `prefix`, which is an ASCII character, in `arg`,
	/// if `arg` begins with it.
	pub fn strip_prefix(arg: &OsStr, prefix: u8) -> Option<OsString> {
		let wide: Vec<u16> = arg.encode_wide().collect();
		let rest = wide.strip_prefix(&[u16::from(prefix)])?;
		Some(OsString::from_wide(rest))
	}

	/// The cores of this machine: here the system is not asked, and so
	/// it is not known.
	pub fn cores() -> Option<usize> {
		None
	}
}

#[cfg(test)]
mod test {
	use crate::platform::{self, FileExt, SEED_LEN};
	use std::ffi::{OsStr, OsString};
	use std::fs::{self, OpenOptions};
	use std::io::ErrorKind;

	#[test]
	fn platform_file_at() {
		let dir = crate::testing::scratch("platform_file_at");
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
		platform::sync_dir(&dir).unwrap();
		drop(file);
		fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn platform_seed() {
		let a = platform::seed().unwrap();
		let b = platform::seed().unwrap();
		assert_eq!(a.len(), SEED_LEN);
		assert_ne!(a, b);
		assert_ne!(a, [0; SEED_LEN]);
	}

	#[test]
	fn platform_home_dir() {
		// It is what the environment says, where it says: the tests do
		// not set the environment, which other tests read as they run.
		let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
		if let Some(home) = std::env::var_os(name).filter(|home| !home.is_empty()) {
			assert_eq!(platform::home_dir(), Some(home.into()));
		}
	}

	#[test]
	fn platform_cores() {
		// Where the system tells, there is one at the least; and it
		// tells nowhere but on Linux.
		let cores = platform::cores();
		assert!(cores.is_none_or(|cores| cores >= 1));
		assert!(cores.is_none() || cfg!(target_os = "linux"));
	}

	#[test]
	fn platform_strip_prefix() {
		let strip = |arg: &str| platform::strip_prefix(OsStr::new(arg), b'@');
		assert_eq!(strip("@node.cfg"), Some(OsString::from("node.cfg")));
		assert_eq!(strip("@"), Some(OsString::new()));
		assert_eq!(strip("@@x"), Some(OsString::from("@x")));
		assert_eq!(strip("@dir/ö.cfg"), Some(OsString::from("dir/ö.cfg")));
		assert_eq!(strip(""), None);
		assert_eq!(strip("node.cfg"), None);
		assert_eq!(strip("x@"), None);
		assert_eq!(strip("--debug"), None);
	}
}
