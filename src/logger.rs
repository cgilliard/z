use crate::error::{Code, Error};
use std::fs::{File, OpenOptions, rename};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use std::time::{SystemTime, UNIX_EPOCH};

fn now_millis() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.expect("System clock is before 1970")
		.as_millis()
		.try_into()
		.unwrap()
}

#[derive(Default, Debug)]
pub struct Config {
	pub max_age: u64,
	pub max_size: u64,
	pub path: PathBuf,
	/// Whether the log is one that threads share: it is then locked for as
	/// long as a line is written, and `Logger::share` gives each thread a
	/// logger of its own to the one file. A log that one thread alone
	/// writes to has no need of it, and is not locked.
	pub sync: bool,
}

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
	/// `_R_02_03_2026_10_00` (month, day, year, hour, minute).
	pub fn rotated(&self) -> String {
		format!(
			"R_{:02}_{:02}_{:04}_{:02}_{:02}_{:02}",
			self.month, self.day, self.year, self.hour, self.minute, self.second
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

	pub fn log(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log(msg))
	}

	pub fn log_all(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log_all(msg))
	}

	pub fn log_no_header(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log_no_header(msg))
	}

	pub fn log_all_no_header(&mut self, msg: &str) -> Result<(), Error> {
		self.with(|writer| writer.log_all_no_header(msg))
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

/// What writes the file of a log, and rotates it.
struct Writer {
	config: Config,
	file: Option<File>,
	last_rotate: u64,
}

impl Writer {
	fn writer(config: Config) -> Self {
		Self {
			config,
			file: None,
			last_rotate: now_millis(),
		}
	}

	fn log(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg, true);
		self.log_file(&s)?;
		Ok(())
	}

	fn log_all(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg, true);
		self.log_stderr(&s)?;
		self.log_file(&s)?;
		Ok(())
	}

	fn log_no_header(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg, false);
		self.log_file(&s)?;
		Ok(())
	}

	fn log_all_no_header(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg, false);
		self.log_stderr(&s)?;
		self.log_file(&s)?;
		Ok(())
	}

	fn need_rotate(&mut self, now: u64) -> bool {
		let cmax_size = self.config.max_size;
		let cmax_age = self.config.max_age;
		let lr = self.last_rotate;
		let size = match &self.file {
			Some(file) => match file.metadata() {
				Ok(f) => f.len(),
				Err(_) => 0,
			},
			None => 0,
		};
		let age_ex = cmax_age > 0 && (now < lr || now - lr > cmax_age);
		let size_ex = cmax_size > 0 && size > cmax_size;

		if age_ex || size_ex {
			self.last_rotate = now;
			true
		} else {
			false
		}
	}

	/*
	fn rotated_path(&self, now: u64) -> PathBuf {
		let mut os_path = self.config.path.clone().into_os_string();
		os_path.push(".");
				os_path.push(Moment::of(now).rotated());
		PathBuf::from(os_path)
	}
		*/

	fn rotated_path(&self, now: u64) -> PathBuf {
		let rotated = Moment::of(now).rotated();
		let stem = self
			.config
			.path
			.file_stem()
			.and_then(|s| s.to_str())
			.unwrap_or("log");

		let new_name = match self.config.path.extension().and_then(|e| e.to_str()) {
			Some(ext) => format!("{}.{}.{}", stem, rotated, ext),
			None => format!("{}.{}", stem, rotated),
		};

		self.config.path.with_file_name(new_name)
	}

	fn rotate(&mut self, now: u64) -> Result<(), Error> {
		if let Some(mut file) = self.file.take() {
			file.flush()?;
		}

		let rotated_path = self.rotated_path(now);
		rename(&self.config.path, &rotated_path)?;
		self.file = None;
		Ok(())
	}

	fn format_msg(&self, msg: &str, header: bool) -> String {
		let mut s = if header {
			let mut s = String::with_capacity(msg.len() + 30);
			let now = now_millis();
			s.push_str(&Moment::of(now).header());
			s.push(' ');
			s
		} else {
			String::with_capacity(msg.len() + 1)
		};

		s.push_str(msg);
		s.push('\n');
		s
	}

	fn log_file(&mut self, msg: &str) -> Result<(), Error> {
		let now = now_millis();
		if self.need_rotate(now) {
			self.rotate(now)?;
		}
		self.check()?;
		match &mut self.file {
			Some(file) => {
				file.write(msg.as_bytes())?;
			}
			None => return Err(Code::NotFound.into()),
		}
		Ok(())
	}

	fn log_stderr(&mut self, msg: &str) -> Result<(), Error> {
		to_stderr(msg);
		Ok(())
	}

	fn check(&mut self) -> Result<(), Error> {
		match self.file {
			Some(_) => {}
			None => {
				let file = OpenOptions::new()
					.create(true)
					.append(true)
					.open(&self.config.path)?;
				self.file = Some(file);
			}
		};
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::error::Code;
	use crate::logger::{Config, Logger};
	use std::fs::OpenOptions;
	use std::io::Read;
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
}
