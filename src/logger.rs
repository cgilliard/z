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

use crate::error::{Code, Error};
use std::fs::{File, OpenOptions, rename};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// The time now, in milliseconds since the start of 1970: or nothing, if
/// the clock is before that.
fn now_millis() -> u64 {
	let since = SystemTime::now().duration_since(UNIX_EPOCH);
	since.map_or(0, |since| since.as_millis() as u64)
}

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

/// A moment as the calendar and the clock have it, by the time of
/// Greenwich.
pub struct Moment {
	pub year: u64,
	pub month: u64,
	pub day: u64,
	pub hour: u64,
	pub minute: u64,
	pub second: u64,
	pub milli: u64,
}

impl Moment {
	/// The moment `millis` milliseconds after the start of 1970.
	pub fn of(millis: u64) -> Moment {
		let (seconds, milli) = (millis / 1000, millis % 1000);
		let (days, of_day) = (seconds / 86_400, seconds % 86_400);
		// Days to a date, by the calendar's cycle of four hundred years
		// (146,097 days), counted from the first of March so that the
		// day a leap year adds is the last of its year.
		let z = days + 719_468;
		let (era, day_of_era) = (z / 146_097, z % 146_097);
		let year_of_era =
			(day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
		let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
		let march_month = (5 * day_of_year + 2) / 153;
		let day = day_of_year - (153 * march_month + 2) / 5 + 1;
		let month = if march_month < 10 {
			march_month + 3
		} else {
			march_month - 9
		};
		let year = year_of_era + era * 400 + (month <= 2) as u64;
		Moment {
			year,
			month,
			day,
			hour: of_day / 3600,
			minute: of_day % 3600 / 60,
			second: of_day % 60,
			milli,
		}
	}

	/// What goes before a line: `[2026-10-17 19:49:31:471]`.
	pub fn header(&self) -> String {
		format!(
			"[{:04}-{:02}-{:02} {:02}:{:02}:{:02}:{:03}]",
			self.year, self.month, self.day, self.hour, self.minute, self.second, self.milli
		)
	}

	/// What goes into the name of a file put aside at this moment:
	/// `R_2026_10_17_19_49_31_471`, from the year to the millisecond, so
	/// that the names are in the order of the moments.
	pub fn rotated(&self) -> String {
		format!(
			"R_{:04}_{:02}_{:02}_{:02}_{:02}_{:02}_{:03}",
			self.year, self.month, self.day, self.hour, self.minute, self.second, self.milli
		)
	}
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
	pub fn logger(config: Config) -> Self {
		let writer = match config.sync {
			true => Handle::Shared(Arc::new(Mutex::new(Writer::writer(config)))),
			false => Handle::Own(Writer::writer(config)),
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
}

impl Writer {
	fn writer(config: Config) -> Self {
		Self {
			config,
			file: None,
			size: 0,
			last_rotate: now_millis(),
		}
	}

	/// Writes `msg` as a line: with the time before it where `header` is
	/// set, and to the standard error as well where `stderr` is.
	fn log(&mut self, msg: &str, header: bool, stderr: bool) -> Result<(), Error> {
		let now = now_millis();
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
		if self.size == 0 {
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
		rename(&self.config.path, &to)?;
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
	fn check(&mut self) -> Result<(), Error> {
		if self.file.is_none() {
			let file = OpenOptions::new()
				.create(true)
				.append(true)
				.open(&self.config.path)?;
			self.size = file.metadata()?.len();
			self.file = Some(file);
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::logger::{Config, Logger, Moment, Writer, not_rotated, now_millis};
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
		let mut l = Logger::logger(c);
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

	#[test]
	fn log_not_sync() {
		// A log is not shared unless it is made to be.
		let c = Config::default();
		assert!(!c.sync);
		let l = Logger::logger(c);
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
		let mut l = Logger::logger(c);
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
		let mut l = Logger::logger(c);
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
			match ent.find(".R_") {
				Some(_) => rot += 1,
				None => {}
			};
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
		let writer = Writer::writer(Config {
			path: dir.join(file),
			max_age,
			max_size,
			sync: false,
		});
		(dir, writer)
	}

	#[test]
	fn log_moment() {
		let at = |millis: u64| {
			let m = Moment::of(millis);
			(m.year, m.month, m.day, m.hour, m.minute, m.second, m.milli)
		};
		const DAY: u64 = 86_400_000;
		assert_eq!(at(0), (1970, 1, 1, 0, 0, 0, 0));
		assert_eq!(at(DAY - 1), (1970, 1, 1, 23, 59, 59, 999));
		assert_eq!(at(DAY), (1970, 1, 2, 0, 0, 0, 0));
		assert_eq!(at(1_792_266_571_471), (2026, 10, 17, 19, 49, 31, 471));
		// The ends of months, and the day that a leap year adds: 2000
		// had one, as 2024 did, and 2100 has none.
		let date = |days: u64| {
			let m = Moment::of(days * DAY);
			(m.year, m.month, m.day)
		};
		assert_eq!(date(58), (1970, 2, 28));
		assert_eq!(date(59), (1970, 3, 1));
		assert_eq!(date(364), (1970, 12, 31));
		assert_eq!(date(365), (1971, 1, 1));
		assert_eq!(date(11_016), (2000, 2, 29));
		assert_eq!(date(11_017), (2000, 3, 1));
		assert_eq!(date(19_782), (2024, 2, 29));
		assert_eq!(date(19_783), (2024, 3, 1));
		assert_eq!(date(20_088), (2024, 12, 31));
		assert_eq!(date(47_540), (2100, 2, 28));
		assert_eq!(date(47_541), (2100, 3, 1));

		let m = Moment::of(1_792_266_571_471);
		assert_eq!(m.header(), "[2026-10-17 19:49:31:471]");
		assert_eq!(m.rotated(), "R_2026_10_17_19_49_31_471");
		// The names are in the order of the moments, from one year to
		// the next as within one.
		let before = Moment::of(1_798_761_599_999).rotated();
		let after = Moment::of(1_798_761_600_000).rotated();
		assert_eq!(before, "R_2026_12_31_23_59_59_999");
		assert_eq!(after, "R_2027_01_01_00_00_00_000");
		assert!(m.rotated() < before && before < after);
	}

	#[test]
	fn log_rotate_age() {
		// A log is put aside when it is older than is set, as each line
		// is written, and has the time in its name.
		let (dir, mut w) = writer("log_rotate_age", "tmp.log", 1000, 0);
		let start = w.last_rotate;
		assert!(start.abs_diff(now_millis()) < 60_000);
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
		let mut w = Writer::writer(Config {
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
