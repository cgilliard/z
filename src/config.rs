use crate::display;
use crate::error::Error;
use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

/// How long a log is written to before it is rotated, when the command
/// line does not say: an hour, in milliseconds.
pub const DEFAULT_LOG_MAX_AGE: u64 = 60 * 60 * 1000;
/// How large a log grows before it is rotated, when the command line does
/// not say: a mebibyte, in bytes.
pub const DEFAULT_LOG_MAX_SIZE: u64 = 1024 * 1024;
/// The UDP address the node listens on, when the command line does not
/// say: port 3737, at every IPv4 address of this machine.
pub const DEFAULT_LISTENER: SocketAddr =
	SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3737));

/// The cores of this machine: two hardware threads of one core count once.
/// `None` where the system does not tell, which is anywhere but Linux.
fn cores() -> Option<usize> {
	// Each processor names the processors that share its core, itself among
	// them, so that there are as many different lists as there are cores.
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

/// The threads the node listens with, when the command line does not say:
/// one to each core of this machine, and no more than the system lets the
/// process run at once.
pub fn default_threads() -> usize {
	let allowed = std::thread::available_parallelism().map_or(1, usize::from);
	match cores() {
		Some(cores) => cores.min(allowed),
		None => allowed,
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
	/// The UDP address the node listens on: which of the addresses of this
	/// machine, and the port.
	pub listener: SocketAddr,
	/// The threads that listen, all on the one socket; 1 at the least.
	pub threads: usize,
	pub no_mine: bool,
	/// Whether what the node does is logged as it does it: each datagram
	/// that is received, and the thread that takes it.
	pub debug: bool,
}

impl Default for NodeConfig {
	fn default() -> Self {
		Self {
			logs_path: None,
			main_log: None,
			stat_log: None,
			request_log: None,
			main_log_max_age: DEFAULT_LOG_MAX_AGE,
			stat_log_max_age: DEFAULT_LOG_MAX_AGE,
			request_log_max_age: DEFAULT_LOG_MAX_AGE,
			main_log_max_size: DEFAULT_LOG_MAX_SIZE,
			stat_log_max_size: DEFAULT_LOG_MAX_SIZE,
			request_log_max_size: DEFAULT_LOG_MAX_SIZE,
			listener: DEFAULT_LISTENER,
			threads: default_threads(),
			no_mine: false,
			debug: false,
		}
	}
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

/// The address and port that follow the flag `name`: `0.0.0.0:3737`, or
/// `[::1]:3737` where the address is an IPv6 one.
fn addr(
	args: &mut impl Iterator<Item = OsString>,
	name: &'static str,
) -> Result<SocketAddr, Error> {
	let v = value(args, name)?;
	match v.to_str().and_then(|s| s.parse().ok()) {
		Some(n) => Ok(n),
		None => Err(Error::InvalidValue(name, v.to_string_lossy().into_owned())),
	}
}

/// The count that follows the flag `name`: a whole number, 1 at the least.
fn count(args: &mut impl Iterator<Item = OsString>, name: &'static str) -> Result<usize, Error> {
	let v = value(args, name)?;
	match v.to_str().and_then(|s| s.parse().ok()) {
		Some(n) if n > 0 => Ok(n),
		_ => Err(Error::InvalidValue(name, v.to_string_lossy().into_owned())),
	}
}

impl NodeConfig {
	/// The configuration given on the command line of this process.
	pub fn from_env() -> Result<Self, Error> {
		Self::parse(std::env::args_os().skip(1))
	}

	/// The configuration given by `args`, which are the arguments alone,
	/// without the name of the program. What is not given keeps its default.
	/// Where `--help` or `--version` is met, there is no configuration, but
	/// `Error::Help` or `Error::Version`.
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
				Some("--listener") => config.listener = addr(a, "--listener")?,
				Some("--threads") => config.threads = count(a, "--threads")?,
				Some("--no-mine") => config.no_mine = true,
				Some("--debug") => config.debug = true,
				Some("--help" | "-h") => return Err(Error::Help),
				Some("--version" | "-v") => return Err(Error::Version),
				_ => return Err(Error::UnknownArg(arg.to_string_lossy().into_owned())),
			}
		}
		Ok(config)
	}

	/// Where the main log is written: where the command line says, or else
	/// `main.log` in `logs_path`, the directory of the logs.
	pub fn main_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.main_log, logs_path, "main.log")
	}

	/// Where the log of statistics is written; see `main_log_path`.
	pub fn stat_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.stat_log, logs_path, "stat.log")
	}

	/// Where the log of requests is written; see `main_log_path`.
	pub fn request_log_path(&self, logs_path: &Path) -> PathBuf {
		log_path(&self.request_log, logs_path, "request.log")
	}
}

/// The path `given` for a log, or else `name` in `logs_path`.
fn log_path(given: &Option<PathBuf>, logs_path: &Path, name: &str) -> PathBuf {
	match given {
		Some(path) => path.clone(),
		None => logs_path.join(name),
	}
}

/// The directory the logs go in when the command line names none:
/// `.tabminer` in the home directory of the user.
pub fn default_logs_path() -> Result<PathBuf, Error> {
	match std::env::var_os("HOME") {
		Some(home) if !home.is_empty() => Ok(PathBuf::from(home).join(".tabminer")),
		_ => Err(Error::NoHome),
	}
}

/// That `dir`, given by the flag `name`, is a directory that exists.
fn check_dir(name: &'static str, dir: &Path) -> Result<(), Error> {
	if dir.is_dir() {
		Ok(())
	} else {
		Err(Error::NoDirectory(name, dir.to_path_buf()))
	}
}

/// That the directory holding `log`, given by the flag `name`, exists.
/// The log itself need not: it is made when first written to.
fn check_log(name: &'static str, log: &Option<PathBuf>) -> Result<(), Error> {
	let Some(log) = log else {
		return Ok(());
	};
	match log.parent() {
		// A bare file name is in the current directory.
		Some(dir) if dir.as_os_str().is_empty() => check_dir(name, Path::new(".")),
		Some(dir) => check_dir(name, dir),
		// No parent: the path is empty or a root, and so names no file.
		None => Err(Error::NoDirectory(name, log.clone())),
	}
}

/// Whether `config` is one the node can run with.
pub fn check_config(config: &NodeConfig) -> Result<(), Error> {
	if let Some(dir) = &config.logs_path {
		check_dir("--logs-path", dir)?;
	}
	check_log("--main-log", &config.main_log)?;
	check_log("--stat-log", &config.stat_log)?;
	check_log("--request-log", &config.request_log)?;
	Ok(())
}

/// The help message: how the program is run, and each flag under the
/// heading of its section. A flag added to `NodeConfig::parse` is added
/// here as well.
pub fn help() -> String {
	let age = display::age(DEFAULT_LOG_MAX_AGE);
	let size = display::size(DEFAULT_LOG_MAX_SIZE);
	let listener = DEFAULT_LISTENER;
	let threads = default_threads();
	format!(
		"\
Usage: tabminer [OPTIONS]

Logging options:
  --logs-path <dir>               Directory for the logs; must exist [default: ~/.tabminer]
  --main-log <file>               Main log file [default: main.log in the logs directory]
  --main-log-max-age <ms>         Rotate it at this age; 0 for never [default: {age}]
  --main-log-max-size <bytes>     Rotate it at this size; 0 for never [default: {size}]
  --stat-log <file>               Statistics log file [default: stat.log in the logs directory]
  --stat-log-max-age <ms>         Rotate it at this age; 0 for never [default: {age}]
  --stat-log-max-size <bytes>     Rotate it at this size; 0 for never [default: {size}]
  --request-log <file>            Request log file [default: request.log in the logs directory]
  --request-log-max-age <ms>      Rotate it at this age; 0 for never [default: {age}]
  --request-log-max-size <bytes>  Rotate it at this size; 0 for never [default: {size}]

Networking options:
  --listener <addr:port>          UDP address to listen on [default: {listener}]
  --threads <n>                   Threads that listen [default: one per core, {threads} here]

General node configuration options:
  --no-mine                       Run the node without mining
  --debug                         Log each datagram received and the thread that takes it
  --help, -h                      Print this message and exit
  --version, -v                   Print the version and exit
"
	)
}

/// The version of the program, which is that of its package in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The line `--version` prints: the name of the program and its version.
pub fn version() -> String {
	format!("tabminer {}\n", VERSION)
}

#[cfg(test)]
mod test {
	use crate::config::{check_config, default_threads, help, version, NodeConfig, VERSION};
	use crate::error::Error;
	use std::ffi::OsString;
	use std::net::SocketAddr;
	use std::path::{Path, PathBuf};
	use std::{env, fs};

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
	fn config_log_paths() {
		// With no log given, each goes by its own name in the directory.
		let dir = Path::new("/opt/mylogs");
		let mut c = NodeConfig::default();
		assert_eq!(c.main_log_path(dir), PathBuf::from("/opt/mylogs/main.log"));
		assert_eq!(c.stat_log_path(dir), PathBuf::from("/opt/mylogs/stat.log"));
		assert_eq!(
			c.request_log_path(dir),
			PathBuf::from("/opt/mylogs/request.log")
		);

		// A log that is given goes where it is given, and the others stay.
		c.request_log = Some(PathBuf::from("/home/chris/logs/request.log"));
		assert_eq!(
			c.request_log_path(dir),
			PathBuf::from("/home/chris/logs/request.log")
		);
		assert_eq!(c.main_log_path(dir), PathBuf::from("/opt/mylogs/main.log"));
		assert_eq!(c.stat_log_path(dir), PathBuf::from("/opt/mylogs/stat.log"));
	}

	#[test]
	fn check_nothing_given() {
		assert!(check_config(&NodeConfig::default()).is_ok());
	}

	#[test]
	fn check_logs_path() {
		let dir = env::temp_dir().join("check_logs_path");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let mut c = NodeConfig::default();
		c.logs_path = Some(dir.clone());
		assert!(check_config(&c).is_ok());

		let missing = dir.join("missing");
		c.logs_path = Some(missing.clone());
		let r = check_config(&c);
		assert!(matches!(r, Err(Error::NoDirectory("--logs-path", p)) if p == missing));

		// A file is not a directory.
		let file = dir.join("file");
		fs::write(&file, "").unwrap();
		c.logs_path = Some(file);
		assert!(matches!(
			check_config(&c),
			Err(Error::NoDirectory("--logs-path", _))
		));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn check_logs() {
		let dir = env::temp_dir().join("check_logs");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		// The logs need not exist, only the directory they go in.
		let mut c = NodeConfig::default();
		c.main_log = Some(dir.join("main.log"));
		c.stat_log = Some(dir.join("stat.log"));
		c.request_log = Some(dir.join("request.log"));
		assert!(check_config(&c).is_ok());

		// A bare name is in the current directory.
		c.main_log = Some(PathBuf::from("main.log"));
		assert!(check_config(&c).is_ok());

		let missing = dir.join("missing");
		c.main_log = Some(missing.join("main.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Error::NoDirectory("--main-log", p)) if p == missing));
		c.main_log = None;

		c.stat_log = Some(missing.join("stat.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Error::NoDirectory("--stat-log", _))));
		c.stat_log = None;

		c.request_log = Some(missing.join("request.log"));
		let r = check_config(&c);
		assert!(matches!(r, Err(Error::NoDirectory("--request-log", _))));
		let _ = fs::remove_dir_all(&dir);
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
		// An hour and a mebibyte.
		let c = parse(&[]).unwrap();
		assert_eq!(c.main_log_max_age, 3_600_000);
		assert_eq!(c.stat_log_max_age, 3_600_000);
		assert_eq!(c.request_log_max_age, 3_600_000);
		assert_eq!(c.main_log_max_size, 1_048_576);
		assert_eq!(c.stat_log_max_size, 1_048_576);
		assert_eq!(c.request_log_max_size, 1_048_576);

		// A limit can still be taken off, and one given leaves the others.
		let c = parse(&["--main-log-max-age", "0", "--stat-log-max-size", "0"]).unwrap();
		assert_eq!(c.main_log_max_age, 0);
		assert_eq!(c.stat_log_max_size, 0);
		assert_eq!(c.main_log_max_size, 1_048_576);
		assert_eq!(c.stat_log_max_age, 3_600_000);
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
	fn config_listener() {
		let listener = |s: &str| s.parse::<SocketAddr>().unwrap();
		assert_eq!(parse(&[]).unwrap().listener, listener("0.0.0.0:3737"));
		let c = parse(&["--listener", "127.0.0.1:4000"]).unwrap();
		assert_eq!(c.listener, listener("127.0.0.1:4000"));
		assert!(c.listener.ip().is_loopback());
		assert_eq!(c.listener.port(), 4000);
		let c = parse(&["--listener", "[::1]:3737"]).unwrap();
		assert_eq!(c.listener, listener("[::1]:3737"));

		// It is an address and a port, and neither alone.
		let bad = [
			"3737",
			"127.0.0.1",
			"127.0.0.1:",
			":3737",
			"localhost:3737",
			"1.2.3.4:65536",
			"",
		];
		for bad in bad {
			let r = parse(&["--listener", bad]);
			assert!(matches!(r, Err(Error::InvalidValue("--listener", v)) if v == bad));
		}
		assert!(matches!(
			parse(&["--listener"]),
			Err(Error::MissingValue("--listener"))
		));
		// The flag it takes the place of is gone.
		assert!(matches!(parse(&["--port", "1"]), Err(Error::UnknownArg(_))));
	}

	#[test]
	fn config_threads() {
		// By default, one to each core, which is no more than one to each
		// processor the system counts.
		let processors = std::thread::available_parallelism().unwrap().get();
		let threads = default_threads();
		assert!(threads >= 1 && threads <= processors);
		assert_eq!(parse(&[]).unwrap().threads, threads);

		assert_eq!(parse(&["--threads", "1"]).unwrap().threads, 1);
		assert_eq!(parse(&["--threads", "64"]).unwrap().threads, 64);
		// There is no listening with no thread.
		for bad in ["0", "-1", "1.5", "many", ""] {
			let r = parse(&["--threads", bad]);
			assert!(matches!(r, Err(Error::InvalidValue("--threads", v)) if v == bad));
		}
		assert!(matches!(
			parse(&["--threads"]),
			Err(Error::MissingValue("--threads"))
		));
	}

	#[test]
	fn config_debug() {
		assert!(!parse(&[]).unwrap().debug);
		let c = parse(&["--debug"]).unwrap();
		assert!(c.debug);
		assert!(!c.no_mine);
	}

	#[test]
	fn config_help() {
		assert!(matches!(parse(&["--help"]), Err(Error::Help)));
		assert!(matches!(parse(&["--no-mine", "--help"]), Err(Error::Help)));
		// What comes before it is still read.
		assert!(matches!(parse(&["--bogus", "--help"]), Err(Error::UnknownArg(_))));
	}

	#[test]
	fn config_version() {
		assert!(matches!(parse(&["--version"]), Err(Error::Version)));
		assert!(matches!(parse(&["-v"]), Err(Error::Version)));
		assert!(matches!(parse(&["-h"]), Err(Error::Help)));
		assert!(matches!(parse(&["--no-mine", "-h"]), Err(Error::Help)));
		// No other short flag is known, nor the two in capitals.
		assert!(matches!(parse(&["-V"]), Err(Error::UnknownArg(_))));
		assert!(matches!(parse(&["-x"]), Err(Error::UnknownArg(_))));
		assert!(matches!(parse(&["--no-mine", "--version"]), Err(Error::Version)));
		// The first of the two that is met is the one that is answered.
		assert!(matches!(parse(&["--version", "--help"]), Err(Error::Version)));
		assert!(matches!(parse(&["--help", "--version"]), Err(Error::Help)));

		// The version is the one in `Cargo.toml`.
		let manifest = include_str!("../Cargo.toml");
		assert!(manifest.contains(&format!("\nversion = \"{}\"\n", VERSION)));
		assert_eq!(version(), format!("tabminer {}\n", VERSION));
	}

	#[test]
	fn help_message() {
		let s = help();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines[0], "Usage: tabminer [OPTIONS]");
		assert_eq!(lines[2], "Logging options:");
		assert_eq!(lines[14], "Networking options:");
		assert_eq!(lines[17], "");
		assert_eq!(lines[18], "General node configuration options:");
		assert!(lines[19].starts_with("  --no-mine "));
		assert_eq!(lines.len(), 23);
		assert_eq!(
			lines[16],
			format!(
				"  --threads <n>                   Threads that listen [default: one per core, {} here]",
				default_threads()
			)
		);
		assert_eq!(
			lines[15],
			"  --listener <addr:port>          UDP address to listen on [default: 0.0.0.0:3737]"
		);
		assert!(s.ends_with("Print the version and exit\n"));
		// The defaults are the ones the configuration has.
		assert!(lines[5].ends_with("[default: 1 hr]"));
		assert!(lines[6].ends_with("[default: 1 MiB]"));
		assert!(lines.iter().all(|line| line.len() <= 100));
	}

	#[test]
	fn help_flags_parse() {
		// Every flag the help message tells of is one the parser takes.
		let s = help();
		let flags: Vec<Vec<&str>> = s
			.lines()
			.filter(|line| line.starts_with("  --"))
			.map(|line| line.split_whitespace().take(2).collect())
			.collect();
		assert_eq!(flags.len(), 16);
		for flag in flags {
			// A long flag with a short one has a comma after it.
			let name = flag[0].trim_end_matches(',');
			let r = match flag[1] {
				"<addr:port>" => parse(&[name, "127.0.0.1:1"]),
				value if value.starts_with('<') => parse(&[name, "1"]),
				_ => parse(&[name]),
			};
			match name {
				"--help" => {
					assert!(matches!(r, Err(Error::Help)));
					assert_eq!(flag[1], "-h");
				}
				"--version" => {
					assert!(matches!(r, Err(Error::Version)));
					assert_eq!(flag[1], "-v");
				}
				name => assert!(r.is_ok(), "{} is not parsed", name),
			}
		}
	}

	#[test]
	fn config_unknown_arg() {
		let r = parse(&["--bogus"]);
		assert!(matches!(r, Err(Error::UnknownArg(a)) if a == "--bogus"));
	}
}
