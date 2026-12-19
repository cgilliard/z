//! The logs: files that lines are written to, each with the time before
//! it, and that are put aside when they are old or large.
//!
//! A log is put aside by being given another name, with the time in it,
//! and a new file takes its place: `main.log` is then
//! `main.R_2026_10_17_19_49_31_471.log`, the year first, so that the
//! files that were put aside are in the order of their times when they
//! are listed by name. That is looked to before each line is written,
//! and nowhere else: a log that nothing is written to is not put aside.
//! Nothing here takes the files that were put aside away.
//!
//! A log that threads share is locked for as long as a line is written,
//! so that each line is whole.
//!
//! A log is for none but its owner to read, as the wallet's file is: it
//! is made so, and one that is there is made so when it is opened.

use crate::error::{Code, Error};
use crate::time::{self, Moment};
use std::fs::{File, OpenOptions, rename};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

/// The mode that a log is made with, and kept at: for its owner alone to
/// read and write ([`Writer::check`]).
#[cfg(unix)]
const PRIVATE: u32 = 0o600;

/// What came of writing a line, `written` being what the log gave back:
/// nothing if the line was written and that is all; the kind of thing
/// that went wrong if it was written, but the log could not be put aside
/// first; and the error if it was not written.
pub fn not_rotated(written: Result<(), Error>) -> Result<Option<io::ErrorKind>, Error> {
	match written {
		Ok(()) => Ok(None),
		Err(err) => match err.code() {
			Code::LogNotRotated(kind) => Ok(Some(kind)),
			_ => Err(err),
		},
	}
}

/// The kind of thing that went wrong, of an error of reading or writing.
fn kind_of(err: &Error) -> io::ErrorKind {
	match err.code() {
		Code::NotFound => io::ErrorKind::NotFound,
		Code::PermissionDenied => io::ErrorKind::PermissionDenied,
		Code::Os(number) => io::Error::from_raw_os_error(number).kind(),
		Code::Io(kind) => kind,
		_ => io::ErrorKind::Other,
	}
}

#[derive(Default, Debug)]
pub struct Config {
	/// How long after the log was last put aside, or was begun, it is
	/// put aside, in milliseconds; or 0, and it is not for its age.
	pub max_age: u64,
	/// How large the log is when it is put aside, in bytes; or 0, and it
	/// is not for its size.
	pub max_size: u64,
	pub path: PathBuf,
	/// Whether the log is one that threads share: it is then locked for as
	/// long as a line is written, and `Logger::share` gives each thread a
	/// logger of its own to the one file. A log that one thread alone
	/// writes to has no need of it, and is not locked.
	pub sync: bool,
}

/// Writes `msg` to the standard error, as it is. A standard error that
/// cannot be written to is not told of: there is nowhere to tell it.
#[cfg(not(test))]
pub fn to_stderr(msg: &str) {
	let _ = std::io::stderr().write_all(msg.as_bytes());
}

/// Writes `msg` to the standard error, as it is: in the tests, by the way
/// that lets what a test writes be kept back unless the test fails.
#[cfg(test)]
pub fn to_stderr(msg: &str) {
	eprint!("{}", msg);
}

/// A log: a file that lines are written to, and that is rotated by its age
/// and its size.
pub struct Logger {
	writer: Handle,
}

/// How a logger holds what writes its file: as its own, or with the other
/// loggers that share it, behind a lock.
enum Handle {
	Own(Writer),
	Shared(Arc<Mutex<Writer>>),
}

impl Logger {
	pub fn new(config: Config) -> Self {
		let writer = match config.sync {
			true => Handle::Shared(Arc::new(Mutex::new(Writer::new(config)))),
			false => Handle::Own(Writer::new(config)),
		};
		Self { writer }
	}

	/// Another logger to the same file, for another thread. Only a log
	/// that was made with `sync` can be shared.
	pub fn share(&self) -> Result<Logger, Error> {
		match &self.writer {
			Handle::Shared(writer) => Ok(Logger {
				writer: Handle::Shared(Arc::clone(writer)),
			}),
			Handle::Own(_) => Err(Code::LogNotSync.into()),
		}
	}

	/// Opens the file of the log, which is made if it is not there, so
	/// that it is there before the first line is written to it.
	pub fn open(&mut self) -> Result<(), Error> {
		self.with(|writer| writer.check())
	}

	/// Writes `msg` to the log as a line, with the time before it.
	pub fn log(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log(msg, true, false))
	}

	/// The same, and to the standard error as well.
	pub fn log_all(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log(msg, true, true))
	}

	/// Writes `msg` to the log as a line, as it is.
	pub fn log_no_header(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log(msg, false, false))
	}

	/// The same, and to the standard error as well.
	pub fn log_all_no_header(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log(msg, false, true))
	}

	/// Does `write` with what writes the file, which is locked meanwhile
	/// where the log is shared: a line is written whole, and in the same
	/// order to the file and to the standard error.
	fn with<T>(&mut self, write: impl FnOnce(&mut Writer) -> T) -> T {
		match &mut self.writer {
			Handle::Own(writer) => write(writer),
			// A log that a thread died with the lock of is still a log.
			Handle::Shared(writer) => {
				write(&mut writer.lock().unwrap_or_else(PoisonError::into_inner))
			}
		}
	}
}

/// What writes the file of a log, and puts it aside.
struct Writer {
	config: Config,
	file: Option<File>,
	/// How large the file is: what it was when it was opened, and what
	/// has been written to it since.
	size: u64,
	/// When the log was last put aside: or when this was made, if it has
	/// not been.
	last_rotate: u64,
	/// Whether the log is never to be put aside: its name is a link, or
	/// leads to what is no file (a pipe or a device, as `/dev/stdout` and
	/// `/dev/null` are). Given another name, such a name is no longer
	/// where all else looks for it, and a file is made in its place.
	fixed: bool,
	/// Whether the file was last put aside and its name could not be
	/// changed: it is then counted from naught when it is opened again,
	/// as one that was put aside is, and not tried again with each line.
	unrenamed: bool,
}

impl Writer {
	fn new(config: Config) -> Self {
		Self {
			config,
			file: None,
			size: 0,
			last_rotate: time::now(),
			fixed: false,
			unrenamed: false,
		}
	}

	/// Writes `msg` as a line: with the time before it where `header` is
	/// set, and to the standard error as well where `stderr` is.
	fn log(&mut self, msg: &str, header: bool, stderr: bool) -> Result<(), Error> {
		let now = time::now();
		let mut line = String::with_capacity(msg.len() + 30);
		if header {
			line.push_str(&Moment::of(now).header());
			line.push(' ');
		}
		line.push_str(msg);
		line.push('\n');
		if stderr {
			to_stderr(&line);
		}
		self.write(&line, now)
	}

	/// Whether the log is to be put aside at the time `now`: it is too
	/// old, or too large, and has something in it. One that has nothing
	/// in it is as new as its first line.
	fn need_rotate(&mut self, now: u64) -> bool {
		let (max_age, max_size) = (self.config.max_age, self.config.max_size);
		// A clock that has gone back is not one to tell the age by.
		let last = self.last_rotate;
		let old = max_age > 0 && (now < last || now - last > max_age);
		let large = max_size > 0 && self.size > max_size;
		if self.size == 0 || self.fixed {
			if old {
				self.last_rotate = now;
			}
			return false;
		}
		old || large
	}

	/// The name that the file is given when it is put aside at the time
	/// `now`: its own, with the time before what its name ends with.
	/// `again` is how many names were tried before this, and found to be
	/// of files that are there.
	fn rotated_path(&self, now: u64, again: u32) -> PathBuf {
		let mut rotated = Moment::of(now).rotated();
		if again > 0 {
			rotated.push_str(&format!("_{}", again));
		}
		let path = &self.config.path;
		let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("log");
		let name = match path.extension().and_then(|e| e.to_str()) {
			Some(ext) => format!("{}.{}.{}", stem, rotated, ext),
			None => format!("{}.{}", stem, rotated),
		};
		path.with_file_name(name)
	}

	/// Puts the file aside, at the time `now`, under a name that no file
	/// has: one that was put aside in the same millisecond keeps its
	/// own. Whether it could be or not, the log is as one that was just
	/// put aside: it is not tried again until as long has gone by, or as
	/// much been written.
	fn rotate(&mut self, now: u64) -> Result<(), Error> {
		// The file is not open while it is given its new name.
		self.file = None;
		self.size = 0;
		self.last_rotate = now;
		let mut again = 0;
		let mut to = self.rotated_path(now, again);
		while to.exists() {
			again += 1;
			to = self.rotated_path(now, again);
		}
		self.unrenamed = true;
		rename(&self.config.path, &to)?;
		self.unrenamed = false;
		Ok(())
	}

	/// Writes `line` to the file, at the time `now`, which is put aside
	/// first if it is time. If it could not be put aside, the line is
	/// written all the same, and then that is told of, by an error that
	/// says so: see `not_rotated`.
	fn write(&mut self, line: &str, now: u64) -> Result<(), Error> {
		self.check()?;
		let mut rotated = Ok(());
		if self.need_rotate(now) {
			let failed = |err| Error::new(Code::LogNotRotated(kind_of(&err)));
			rotated = self.rotate(now).map_err(failed);
			self.check()?;
		}
		match &mut self.file {
			Some(file) => file.write_all(line.as_bytes())?,
			None => return Err(Code::NotFound.into()),
		}
		self.size += line.len() as u64;
		rotated
	}

	/// Opens the file if it is not open, making it if it is not there.
	///
	/// The file is for none but its owner to read and write, whatever the
	/// umask lets be: the main log tells of the wallet's payments, and
	/// the request log of the peers and what they sent. So it is made so,
	/// and one that is there already, as a node that ran before made it,
	/// is made so before anything is written to it. One that the node
	/// cannot make so, being another's, as where the logs are put in a
	/// place that others write to, is not written to at all: the error
	/// is given. What is no file, as a pipe or a device, is written to
	/// as it is, its mode as it was: and it is never put aside, nor is a
	/// log whose name is a link ([`Writer::fixed`]).
	fn check(&mut self) -> Result<(), Error> {
		if self.file.is_none() {
			let mut options = OpenOptions::new();
			options.create(true).append(true);
			#[cfg(unix)]
			{
				use std::os::unix::fs::OpenOptionsExt;
				options.mode(PRIVATE);
			}
			let file = options.open(&self.config.path)?;
			let link = std::fs::symlink_metadata(&self.config.path)?
				.file_type()
				.is_symlink();
			let metadata = file.metadata()?;
			self.fixed = link || !metadata.is_file();
			#[cfg(unix)]
			if metadata.is_file() {
				use std::os::unix::fs::PermissionsExt;
				// (Of the file that is open, and not of whatever has the
				// name by now: and so of one that is the node's own.)
				file.set_permissions(std::fs::Permissions::from_mode(PRIVATE))?;
			}
			self.size = match std::mem::take(&mut self.unrenamed) {
				true => 0,
				false => metadata.len(),
			};
			self.file = Some(file);
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::logger::{Config, Logger, Writer, kind_of, not_rotated};
	use crate::time::{self, Moment};
	use std::fs::OpenOptions;
	use std::io::{ErrorKind, Read};
	use std::path::PathBuf;
	use std::{fs, thread};

	#[test]
	fn log_sync() {
		let dir = crate::testing::scratch("log_sync");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("tmp.log");
		let c = Config {
			path: path.clone(),
			sync: true,
			..Default::default()
		};
		let mut l = Logger::new(c);
		l.log("first").unwrap();

		// Eight threads, each with a logger of its own to the one file,
		// write a hundred lines apiece.
		let threads: Vec<_> = (0..8)
			.map(|t| {
				let mut l = l.share().unwrap();
				thread::spawn(move || {
					for i in 0..100 {
						l.log(&format!("thread {} line {}", t, i)).unwrap();
					}
				})
			})
			.collect();
		for t in threads {
			t.join().unwrap();
		}
		l.log("last").unwrap();

		// Every line is there, whole, and those of a thread are in order.
		let s = fs::read_to_string(&path).unwrap();
		let lines: Vec<&str> = s.lines().map(|l| l.split_once("] ").unwrap().1).collect();
		assert_eq!(lines.len(), 802);
		assert_eq!(lines[0], "first");
		assert_eq!(lines[801], "last");
		for t in 0..8 {
			let prefix = format!("thread {} line ", t);
			let of_thread: Vec<&str> = lines
				.iter()
				.filter_map(|l| l.strip_prefix(prefix.as_str()))
				.collect();
			let expected: Vec<String> = (0..100).map(|i| i.to_string()).collect();
			assert_eq!(of_thread, expected);
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[cfg(unix)]
	#[test]
	fn log_made_private() {
		use std::os::unix::fs::PermissionsExt;
		// The main log tells of the wallet's payments, to whom and how
		// much: so the file is made as the wallet's own file is, for
		// none but its owner to read, whatever the umask lets be.
		let dir = crate::testing::scratch("log_made_private");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("tmp.log");
		let c = Config {
			path: path.clone(),
			..Default::default()
		};
		let mut l = Logger::new(c);
		l.log("Payment received: 3 to this wallet").unwrap();
		let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			mode & 0o077,
			0,
			"the log is made with mode {:o}, that others may read",
			mode
		);
	}

	#[cfg(unix)]
	#[test]
	fn log_already_there_made_private() {
		use std::os::unix::fs::PermissionsExt;
		// A log that a node made before, as the umask had it, is there
		// still when the node begins again, and goes on being written
		// to: so a log that is made private only when it is new leaves
		// the one that every node that ran before has, and all that is
		// written to it from here on, for others to read.
		let dir = crate::testing::scratch("log_already_there_made_private");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("main.log");
		fs::write(&path, "[before] Server starting up\n").unwrap();
		fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
		let c = Config {
			path: path.clone(),
			..Default::default()
		};
		let mut l = Logger::new(c);
		l.log("Payment received: 3 to this wallet").unwrap();
		let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			mode & 0o077,
			0,
			"the log that was there is written to with mode {:o}, that others may read",
			mode
		);
	}

	#[test]
	fn log_not_sync() {
		// A log is not shared unless it is made to be.
		let c = Config::default();
		assert!(!c.sync);
		let l = Logger::new(c);
		assert_eq!(
			l.share().err().map(|err| err.code()),
			Some(Code::LogNotSync)
		);
	}

	#[test]
	fn log_simple() {
		let dir = crate::testing::scratch("log_simple");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("tmp.log");
		let c = Config {
			path: path.clone(),
			..Default::default()
		};
		let mut l = Logger::new(c);
		l.log_all("abc").unwrap();
		let mut f = OpenOptions::new().read(true).open(path).unwrap();
		let mut s = String::new();
		let r = f.read_to_string(&mut s).unwrap();
		assert_eq!(r, 30);
		let (header, msg) = s.split_once("] ").expect("missing '] ' delimiter");
		assert_eq!(header.len(), 24); // header's len is fixed 24 bytes
		assert_eq!(msg, "abc\n"); // our messgage
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn log_rotate() {
		let dir = crate::testing::scratch("log_rotate");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let path = dir.join("tmp.log");
		let c = Config {
			path: path.clone(),
			max_size: 100,
			..Default::default()
		};
		let mut l = Logger::new(c);
		l.log_all("0123456789").unwrap();

		let entries: Vec<_> = fs::read_dir(&dir)
			.unwrap()
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();

		assert_eq!(entries.len(), 1);

		// each entry is 11 bytes + 26 byte header.
		l.log_all("0123456789").unwrap();
		l.log_all("0123456789").unwrap();
		l.log_all("0123456789").unwrap();

		let entries: Vec<_> = fs::read_dir(&dir)
			.unwrap()
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();

		let mut rot = 0;
		for ent in &entries {
			if ent.contains(".R_") {
				rot += 1;
			}
		}
		assert_eq!(rot, 1);
		assert_eq!(entries.len(), 2);
		let _ = fs::remove_dir_all(&dir);
	}

	/// The names of the files in `dir`, in order.
	fn names(dir: &std::path::Path) -> Vec<String> {
		let entries = fs::read_dir(dir).unwrap();
		let mut names: Vec<String> = entries
			.map(|e| e.unwrap().file_name().into_string().unwrap())
			.collect();
		names.sort();
		names
	}

	/// A directory for the test `name`, with nothing in it, and what
	/// writes the log `file` there.
	fn writer(name: &str, file: &str, max_age: u64, max_size: u64) -> (PathBuf, Writer) {
		let dir = crate::testing::scratch(name);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let writer = Writer::new(Config {
			path: dir.join(file),
			max_age,
			max_size,
			sync: false,
		});
		(dir, writer)
	}

	#[test]
	fn log_rotate_age() {
		// A log is put aside when it is older than is set, as each line
		// is written, and has the time in its name.
		let (dir, mut w) = writer("log_rotate_age", "tmp.log", 1000, 0);
		let start = w.last_rotate;
		assert!(start.abs_diff(time::now()) < 60_000);
		w.write("one\n", start + 10).unwrap();
		w.write("two\n", start + 1000).unwrap();
		assert_eq!(names(&dir), ["tmp.log"]);
		let at = start + 1001;
		w.write("three\n", at).unwrap();
		let aside = format!("tmp.{}.log", Moment::of(at).rotated());
		assert_eq!(names(&dir), [aside.clone(), String::from("tmp.log")]);
		assert_eq!(fs::read_to_string(dir.join(&aside)).unwrap(), "one\ntwo\n");
		assert_eq!(fs::read_to_string(dir.join("tmp.log")).unwrap(), "three\n");
		// Its age is from then.
		w.write("four\n", at + 1000).unwrap();
		assert_eq!(names(&dir).len(), 2);
		// A clock that has gone back is not one to tell the age by: the
		// log is put aside, and its age is from the new time.
		let back = start - 5000;
		w.write("five\n", back).unwrap();
		assert_eq!(names(&dir).len(), 3);
		w.write("six\n", back + 1000).unwrap();
		assert_eq!(names(&dir).len(), 3);
		assert_eq!(
			fs::read_to_string(dir.join("tmp.log")).unwrap(),
			"five\nsix\n"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn log_rotate_empty() {
		// A log with nothing in it is not put aside, however old: it is
		// as new as its first line. Nor does one that was never opened
		// fail for there being no file to put aside.
		let (dir, mut w) = writer("log_rotate_empty", "tmp.log", 1000, 0);
		let start = w.last_rotate;
		w.write("one\n", start + 5000).unwrap();
		assert_eq!(names(&dir), ["tmp.log"]);
		w.write("two\n", start + 6000).unwrap();
		assert_eq!(names(&dir), ["tmp.log"]);
		w.write("three\n", start + 6001).unwrap();
		assert_eq!(names(&dir).len(), 2);

		// The same of one that was opened and left.
		let (dir, mut w) = writer("log_rotate_empty", "tmp.log", 1000, 0);
		let start = w.last_rotate;
		w.check().unwrap();
		assert_eq!(names(&dir), ["tmp.log"]);
		w.write("one\n", start + 5000).unwrap();
		assert_eq!(names(&dir), ["tmp.log"]);

		// What a file has in it when it is opened counts to its size.
		drop(w);
		let mut w = Writer::new(Config {
			path: dir.join("tmp.log"),
			max_size: 3,
			..Default::default()
		});
		w.write("two\n", start).unwrap();
		assert_eq!(names(&dir).len(), 2);
		assert_eq!(fs::read_to_string(dir.join("tmp.log")).unwrap(), "two\n");
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn log_rotate_at_once() {
		// Logs that are put aside in the same millisecond each keep
		// their own names; and a log with a name that ends with nothing
		// has the time at the end of it.
		let (dir, mut w) = writer("log_rotate_at_once", "tmp", 0, 3);
		let now = 1_792_266_571_471;
		for n in 0..4 {
			w.write(&format!("line {}\n", n), now).unwrap();
		}
		assert_eq!(
			names(&dir),
			[
				"tmp",
				"tmp.R_2026_10_17_19_49_31_471",
				"tmp.R_2026_10_17_19_49_31_471_1",
				"tmp.R_2026_10_17_19_49_31_471_2",
			]
		);
		let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
		assert_eq!(read("tmp.R_2026_10_17_19_49_31_471"), "line 0\n");
		assert_eq!(read("tmp.R_2026_10_17_19_49_31_471_2"), "line 2\n");
		assert_eq!(read("tmp"), "line 3\n");
		let _ = fs::remove_dir_all(&dir);
	}

	#[cfg(target_os = "linux")]
	#[test]
	fn log_pipe_not_put_aside() {
		use std::os::fd::AsRawFd;
		use std::os::unix::fs::FileTypeExt;
		// A log may be given a name that is of no file: `/dev/stdout`,
		// as where the node is run in a container, which is a link to
		// the pipe that its output goes into; or `/dev/null`, for a log
		// that is not wanted. Such a thing is not a file, to be put
		// aside when enough is written to it: given another name, it is
		// no longer where all else looks for it, and a file is made in
		// its place, that what is written goes into from then on. Here
		// the name is a link to a pipe, as `/dev/stdout` is.
		let (dir, mut w) = writer("log_pipe_not_put_aside", "out", 0, 3);
		let (mut reader, pipe) = std::io::pipe().unwrap();
		let fd = format!("/proc/self/fd/{}", pipe.as_raw_fd());
		std::os::unix::fs::symlink(&fd, dir.join("out")).unwrap();
		// Lines enough for the log to be put aside twice, were it a
		// file. (A line that the log refuses, if it will not write to
		// such a thing at all, is not looked for in the pipe.)
		let mut written = String::new();
		for line in ["one\n", "two\n", "three\n"] {
			if not_rotated(w.write(line, 1000)).is_ok() {
				written.push_str(line);
			}
		}
		let there = names(&dir);
		let pipe_still = fs::metadata(dir.join("out")).map(|m| m.file_type().is_fifo());
		// What went into the pipe: all of it, the pipe being closed.
		drop(w);
		drop(pipe);
		let mut read = String::new();
		reader.read_to_string(&mut read).unwrap();
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			there,
			["out"],
			"the pipe was put aside under another name, as a file is"
		);
		assert!(
			pipe_still.unwrap_or(false),
			"the name of the log is no longer that of the pipe"
		);
		assert_eq!(
			read, written,
			"lines that the log said were written did not go into the pipe"
		);
	}

	#[cfg(target_os = "linux")]
	#[test]
	fn log_pipe_keeps_its_mode() {
		use std::os::fd::AsRawFd;
		use std::os::unix::fs::PermissionsExt;
		// A log is made for none but its owner to read, and one that is
		// there is made so as it is opened: which is for a file. What
		// the name leads to may be no file, and be for all to write to,
		// as `/dev/null` is, which a log that is not wanted is given the
		// name of: made its owner's alone, by a node that root runs, it
		// is there for no other on the machine. And that is done as the
		// log is opened, before a line is written, and with nothing put
		// aside: this log is never old enough or large enough to be.
		// (A pipe that all may write to is here in the place of the
		// device, which is not a test's to touch.)
		let (dir, mut w) = writer("log_pipe_keeps_its_mode", "null", 0, 0);
		let (reader, pipe) = std::io::pipe().unwrap();
		let fd = format!("/proc/self/fd/{}", pipe.as_raw_fd());
		fs::set_permissions(&fd, fs::Permissions::from_mode(0o666)).unwrap();
		std::os::unix::fs::symlink(&fd, dir.join("null")).unwrap();
		// (Written or refused: the pipe is to be as it was either way.)
		let _ = w.write("one\n", 1000);
		let mode = fs::metadata(&fd).unwrap().permissions().mode() & 0o777;
		drop(w);
		drop((reader, pipe));
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			mode, 0o666,
			"what is no file was given the mode {:o}, as a log that is a file is",
			mode
		);
	}

	#[cfg(unix)]
	#[test]
	fn log_link_not_put_aside() {
		// A log may be given a name that is a link to a file elsewhere:
		// as where the logs are kept on another disk than the node's
		// own, which is small; and as `/dev/stdout` is, where what the
		// node writes out is sent to a file. What is opened by the name
		// is then a file like any other, and nothing of it says that the
		// name is not its own: but it is the link that is given another
		// name when the log is put aside, and a file is made where the
		// link was, which all that is written from then on goes into,
		// and none of it where the link led. (The wallet's file, where
		// its name is a link, is made anew where the link leads, and the
		// link stays.)
		let (dir, mut w) = writer("log_link_not_put_aside", "main.log", 0, 3);
		let far = dir.join("far");
		fs::create_dir_all(&far).unwrap();
		fs::write(far.join("main.log"), "").unwrap();
		std::os::unix::fs::symlink(far.join("main.log"), dir.join("main.log")).unwrap();
		// Lines enough for the log to be put aside twice. (A line that
		// the log refuses, if it will not write by a link at all, is
		// not looked for.)
		let mut written = Vec::new();
		for (line, now) in [("one", 1000), ("two", 2000), ("three", 3000)] {
			if not_rotated(w.write(&format!("{}\n", line), now)).is_ok() {
				written.push(String::from(line));
			}
		}
		drop(w);
		let there = names(&dir);
		let link = fs::symlink_metadata(dir.join("main.log")).map(|m| m.file_type().is_symlink());
		// All that is where the link leads, in whatever files.
		let mut led = Vec::new();
		for name in names(&far) {
			let text = fs::read_to_string(far.join(name)).unwrap();
			led.extend(text.lines().map(String::from));
		}
		led.sort();
		written.sort();
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(
			there,
			["far", "main.log"],
			"the link was put aside under another name, as a file is, and a file made where it was"
		);
		assert!(
			link.unwrap_or(false),
			"the name of the log is no longer the link"
		);
		assert_eq!(
			led, written,
			"lines that the log said were written are not where the link leads"
		);
	}

	#[cfg(unix)]
	#[test]
	fn log_not_rotated_not_tried_with_each_line() {
		// A log that could not be put aside is as one that was: it is
		// not tried again until as long has gone by, or as much been
		// written. But where it is the name that could not be changed,
		// the file is there still, as large as it was: it is opened
		// again, found too large with the next line, and tried again,
		// and told of again, with that line and with each one after it.
		// So it is wherever the file is the node's to write and its
		// name is not the node's to change: a log in a directory that
		// is another's, a file that is bound by itself into a
		// container, and `/dev/stdout` where it is sent to a file and
		// the node is not root. And each line of the log of requests,
		// which are the peers' to bring about, is then a line of the
		// main log as well. (Here the name cannot be changed because,
		// with the time in it, it is longer than a name may be.)
		let name = format!("{}.log", "n".repeat(240));
		let (dir, mut w) = writer("log_not_rotated_not_tried_with_each_line", &name, 0, 100);
		fs::write(dir.join(&name), "x".repeat(200)).unwrap();
		// Ten lines, of fifty bytes in all: not as much as the log is
		// put aside for.
		let mut tried = 0;
		let mut lost = 0;
		for n in 0..10 {
			match not_rotated(w.write("line\n", 1000 + n)) {
				Ok(Some(_)) => tried += 1,
				Ok(None) => {}
				Err(_) => lost += 1,
			}
		}
		drop(w);
		let _ = fs::remove_dir_all(&dir);
		assert_eq!(lost, 0, "lines were not written");
		assert!(
			tried <= 1,
			"a log that could not be put aside was tried again with {} of 10 lines",
			tried
		);
	}

	#[test]
	fn log_kind_of() {
		// The kind of thing that went wrong, whichever way the error
		// has it.
		let kind = |code: Code| kind_of(&code.into());
		assert_eq!(kind(Code::NotFound), ErrorKind::NotFound);
		assert_eq!(kind(Code::PermissionDenied), ErrorKind::PermissionDenied);
		assert_eq!(kind(Code::Io(ErrorKind::TimedOut)), ErrorKind::TimedOut);
		let os = std::io::Error::from(ErrorKind::NotFound).raw_os_error();
		assert_eq!(os, None);
		let busy = std::io::Error::from_raw_os_error(1).kind();
		assert_eq!(kind(Code::Os(1)), busy);
		assert_eq!(kind(Code::Fault), ErrorKind::Other);
	}

	#[test]
	fn log_rotate_fails() {
		// When the log cannot be put aside, the line is written all the
		// same, and then that is told of: once, and not for each line
		// after.
		let (dir, mut w) = writer("log_rotate_fails", "tmp.log", 0, 3);
		w.write("one\n", 1000).unwrap();
		// The file is taken away, so that there is none to put aside.
		fs::rename(dir.join("tmp.log"), dir.join("away")).unwrap();
		let written = w.write("two\n", 2000);
		let code = written.as_ref().unwrap_err().code();
		assert_eq!(code, Code::LogNotRotated(ErrorKind::NotFound));
		// Which is known from a line that was not written.
		assert_eq!(not_rotated(written).unwrap(), Some(ErrorKind::NotFound));
		assert_eq!(not_rotated(Ok(())).unwrap(), None);
		let lost = not_rotated(Err(Code::PermissionDenied.into()));
		assert_eq!(lost.unwrap_err().code(), Code::PermissionDenied);
		assert_eq!(names(&dir), ["away", "tmp.log"]);
		assert_eq!(fs::read_to_string(dir.join("tmp.log")).unwrap(), "two\n");
		// The next time, there is a file to put aside, and it is.
		w.write("three\n", 2001).unwrap();
		let aside = "tmp.R_1970_01_01_00_00_02_001.log";
		assert_eq!(names(&dir), ["away", aside, "tmp.log"]);
		assert_eq!(fs::read_to_string(dir.join(aside)).unwrap(), "two\n");
		let _ = fs::remove_dir_all(&dir);
	}
}
