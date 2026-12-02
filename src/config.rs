use crate::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NodeConfig {
	/// The directory the logs go in; `None` when the command line does not say.
	pub logs_path: Option<PathBuf>,
	/// Where each log is written; `None` when the command line does not say.
	pub main_log: Option<PathBuf>,
	pub stat_log: Option<PathBuf>,
	pub request_log: Option<PathBuf>,
	/// Milliseconds a log may be written to before it is rotated; 0 is never.
	pub main_log_max_age: u64,
	pub stat_log_max_age: u64,
	pub request_log_max_age: u64,
	/// Bytes a log may grow to before it is rotated; 0 is without limit.
	pub main_log_max_size: u64,
	pub stat_log_max_size: u64,
	pub request_log_max_size: u64,
	pub no_mine: bool,
}

/// The value that follows the flag `name`.
fn value(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<OsString, Error> {
	args.next().ok_or(Error::MissingValue(name))
}

/// The path that follows the flag `name`.
fn path(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<PathBuf, Error> {
	value(args, name).map(PathBuf::from)
}

/// The whole number that follows the flag `name`.
fn number(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<u64, Error> {
	let v = value(args, name)?;
	match v.to_str().and_then(|s| s.parse().ok()) {
		Some(n) => Ok(n),
		None => Err(Error::InvalidValue(name, v.to_string_lossy().into_owned())),
	}
}

impl NodeConfig {
	/// The configuration given on the command line of this process.
	pub fn from_env() -> Result<Self, Error> {
		Self::parse(std::env::args_os().skip(1))
	}

	/// The configuration given by `args`, which are the arguments alone,
	/// without the name of the program. What is not given keeps its default.
	pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, Error> {
		let mut config = Self::default();
		while let Some(arg) = args.next() {
			let a = &mut args;
			match arg.to_str() {
				Some("--logs-path") => config.logs_path = Some(path(a, "--logs-path")?),
				Some("--main-log") => config.main_log = Some(path(a, "--main-log")?),
				Some("--stat-log") => config.stat_log = Some(path(a, "--stat-log")?),
				Some("--request-log") => config.request_log = Some(path(a, "--request-log")?),
				Some("--main-log-max-age") => {
					config.main_log_max_age = number(a, "--main-log-max-age")?
				}
				Some("--stat-log-max-age") => {
					config.stat_log_max_age = number(a, "--stat-log-max-age")?
				}
				Some("--request-log-max-age") => {
					config.request_log_max_age = number(a, "--request-log-max-age")?
				}
				Some("--main-log-max-size") => {
					config.main_log_max_size = number(a, "--main-log-max-size")?
				}
				Some("--stat-log-max-size") => {
					config.stat_log_max_size = number(a, "--stat-log-max-size")?
				}
				Some("--request-log-max-size") => {
					config.request_log_max_size = number(a, "--request-log-max-size")?
				}
				Some("--no-mine") => config.no_mine = true,
				_ => return Err(Error::UnknownArg(arg.to_string_lossy().into_owned())),
			}
		}
		Ok(config)
	}
}

#[cfg(test)]
mod test {
	use crate::config::NodeConfig;
	use crate::error::Error;
	use std::ffi::OsString;
	use std::path::PathBuf;

	fn parse(args: &[&str]) -> Result<NodeConfig, Error> {
		NodeConfig::parse(args.iter().map(OsString::from))
	}

	#[test]
	fn config_defaults() {
		let c = parse(&[]).unwrap();
		assert_eq!(c, NodeConfig::default());
		assert_eq!(c.main_log, None);
		assert_eq!(c.stat_log, None);
		assert_eq!(c.request_log, None);
		assert!(!c.no_mine);
	}

	#[test]
	fn config_all() {
		let c = parse(&[
			"--main-log",
			"/tmp/m.log",
			"--no-mine",
			"--stat-log",
			"/tmp/s.log",
			"--request-log",
			"/tmp/r.log",
		])
		.unwrap();
		assert_eq!(c.main_log, Some(PathBuf::from("/tmp/m.log")));
		assert_eq!(c.stat_log, Some(PathBuf::from("/tmp/s.log")));
		assert_eq!(c.request_log, Some(PathBuf::from("/tmp/r.log")));
		assert!(c.no_mine);
	}

	#[test]
	fn config_partial() {
		let c = parse(&["--stat-log", "s.log"]).unwrap();
		assert_eq!(c.stat_log, Some(PathBuf::from("s.log")));
		assert_eq!(c.main_log, None);
		assert_eq!(c.request_log, None);
	}

	#[test]
	fn config_missing_value() {
		let r = parse(&["--main-log"]);
		assert!(matches!(r, Err(Error::MissingValue("--main-log"))));
	}

	#[test]
	fn config_logs_path() {
		let c = parse(&[]).unwrap();
		assert_eq!(c.logs_path, None);
		let c = parse(&["--logs-path", "/var/log/tabminer"]).unwrap();
		assert_eq!(c.logs_path, Some(PathBuf::from("/var/log/tabminer")));
		assert_eq!(c.main_log, None);
		let r = parse(&["--logs-path"]);
		assert!(matches!(r, Err(Error::MissingValue("--logs-path"))));
	}

	#[test]
	fn config_rotation() {
		let c = parse(&[
			"--main-log-max-age",
			"1",
			"--stat-log-max-age",
			"2",
			"--request-log-max-age",
			"3",
			"--main-log-max-size",
			"4",
			"--stat-log-max-size",
			"5",
			"--request-log-max-size",
			"6",
		])
		.unwrap();
		assert_eq!(c.main_log_max_age, 1);
		assert_eq!(c.stat_log_max_age, 2);
		assert_eq!(c.request_log_max_age, 3);
		assert_eq!(c.main_log_max_size, 4);
		assert_eq!(c.stat_log_max_size, 5);
		assert_eq!(c.request_log_max_size, 6);
	}

	#[test]
	fn config_rotation_defaults() {
		let c = parse(&[]).unwrap();
		assert_eq!(c.main_log_max_age, 0);
		assert_eq!(c.stat_log_max_age, 0);
		assert_eq!(c.request_log_max_age, 0);
		assert_eq!(c.main_log_max_size, 0);
		assert_eq!(c.stat_log_max_size, 0);
		assert_eq!(c.request_log_max_size, 0);
	}

	#[test]
	fn config_invalid_value() {
		let r = parse(&["--stat-log-max-size", "big"]);
		assert!(
			matches!(r, Err(Error::InvalidValue("--stat-log-max-size", v)) if v == "big")
		);
		let r = parse(&["--main-log-max-age", "-1"]);
		assert!(matches!(r, Err(Error::InvalidValue("--main-log-max-age", _))));
		let r = parse(&["--request-log-max-age"]);
		assert!(matches!(r, Err(Error::MissingValue("--request-log-max-age"))));
	}

	#[test]
	fn config_unknown_arg() {
		let r = parse(&["--bogus"]);
		assert!(matches!(r, Err(Error::UnknownArg(a)) if a == "--bogus"));
	}
}
