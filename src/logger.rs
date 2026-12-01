use crate::error::Error;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use std::time::{SystemTime, UNIX_EPOCH};

fn now_millis() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.expect("System clock is before 1970")
		.as_millis().try_into().unwrap()
}

#[derive(Default, Debug)]
pub struct Config {
	pub max_age: u64,
	pub max_size: u64,
	path: PathBuf,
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
}

pub struct Logger {
	config: Config,
	file: Option<File>,
}

impl Logger {
	pub fn logger(config: Config) -> Self {
		Self { config, file: None }
	}

	pub fn log(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg);
		self.log_file(&s)?;
		Ok(())
	}

	pub fn log_all(&mut self, msg: &str) -> Result<(), Error> {
		let s = self.format_msg(msg);
		self.log_stderr(&s)?;
		self.log_file(&s)?;
		Ok(())
	}

	fn format_msg(&self, msg: &str) -> String {
		let now = now_millis();
		let mut s = String::with_capacity(1024);
		s.push_str(&Moment::of(now).header());
                s.push(' ');
		s.push_str(msg);
		s.push('\n');
		s
	}

	fn log_file(&mut self, msg: &str) -> Result<(), Error> {
		self.check()?;
		match &mut self.file {
			Some(file) => {
				file.write(msg.as_bytes())?;
			}
			None => return Err(Error::NotFound),
		}
		Ok(())
	}

	fn log_stderr(&mut self, msg: &str) -> Result<(), Error> {
		eprint!("{}", msg);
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
	use crate::logger::{Config, Logger};
	use std::fs::OpenOptions;
	use std::io::Read;
	use std::{env, fs};

	#[test]
	fn log_simple() {
		let dir = env::temp_dir().join("log_simple");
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
}
