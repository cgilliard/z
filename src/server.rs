use crate::config::NodeConfig;
use crate::display;
use crate::error::Error;
use crate::logger::{Config, Logger};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;

/// The line of dashes that sets the configuration apart in the main log.
const SPACER: &str = "----------------------------------------------------------------------------------------------------";

/// The node as a whole: what is started with a configuration and runs by it.
pub struct Server {
	config: NodeConfig,
	/// The directory a log goes in when the configuration gives it no path.
	logs_path: PathBuf,
	/// The main log, once the server is started. The threads of the server
	/// share it, each by a logger of its own.
	main_log: Option<Logger>,
}

impl Server {
	/// A server that runs by `config` and keeps in `logs_path` each log
	/// that `config` gives no path of its own.
	pub fn new(config: NodeConfig, logs_path: PathBuf) -> Self {
		Self {
			config,
			logs_path,
			main_log: None,
		}
	}

	/// Starts the node and runs it: opens the main log and the listener,
	/// and then waits on the listener for ever, with as many threads as
	/// the configuration says. It returns only on an error.
	pub fn start(&mut self) -> Result<(), Error> {
		let listener = self.open()?;
		let threads = self.config.threads;
		// The threads do not stop but on an error, and the first of them
		// that does stops the node.
		match self.listen(listener, threads)?.recv() {
			Ok(result) => result,
			Err(_) => Ok(()),
		}
	}

	/// Opens the main log, writes the configuration to it, and opens the
	/// listener: a UDP socket at the address and port of the configuration.
	fn open(&mut self) -> Result<UdpSocket, Error> {
		let mut main_log = Logger::logger(Config {
			path: self.config.main_log_path(&self.logs_path),
			max_age: self.config.main_log_max_age,
			max_size: self.config.main_log_max_size,
			// The threads of the server all write to it.
			sync: true,
		});
		main_log.log_all("Server is starting up...")?;
		main_log.log_all_no_header(SPACER)?;
		self.log_config(&mut main_log)?;
		main_log.log_all_no_header(SPACER)?;
		let addr = self.config.listener;
		let listener = UdpSocket::bind(addr).map_err(|err| Error::Listen(addr, err))?;
		main_log.log_all("Server is ready!")?;
		self.main_log = Some(main_log);
		Ok(listener)
	}

	/// Sets `threads` threads to wait on `listener`, all on the one socket:
	/// a datagram that comes in goes to one of them, whichever is waiting.
	/// What a thread stops with is sent to the receiver that is returned.
	fn listen(
		&self,
		listener: UdpSocket,
		threads: usize,
	) -> Result<Receiver<Result<(), Error>>, Error> {
		let listener = Arc::new(listener);
		let debug = self.config.debug;
		let (stopped, results) = mpsc::channel();
		for thread in 0..threads {
			let listener = Arc::clone(&listener);
			// Each thread has a logger of its own to the main log.
			let main_log = self.main_log.as_ref().map(Logger::share).transpose()?;
			let stopped = stopped.clone();
			thread::Builder::new()
				.name(format!("listener-{}", thread))
				.spawn(move || {
					let _ = stopped.send(receive(thread, &listener, main_log, debug));
				})?;
		}
		Ok(results)
	}

	/// Each setting by its name, as it is written to the log: a path as it
	/// is used, not as it was given, and every string between quotes, so
	/// that a space or a newline in it can be seen.
	fn settings(&self) -> Vec<(&'static str, String)> {
		let c = &self.config;
		let dir = &self.logs_path;
		let quoted = |path: &Path| format!("'{}'", path.display());
		// A limit of 0 is no limit: the log is not rotated on that account.
		let max_age = |millis: u64| match millis {
			0 => String::from("none"),
			millis => display::age(millis),
		};
		let max_size = |bytes: u64| match bytes {
			0 => String::from("none"),
			bytes => display::size(bytes),
		};
		vec![
			("logs_path", quoted(dir)),
			("main_log", quoted(&c.main_log_path(dir))),
			("main_log_max_age", max_age(c.main_log_max_age)),
			("main_log_max_size", max_size(c.main_log_max_size)),
			("stat_log", quoted(&c.stat_log_path(dir))),
			("stat_log_max_age", max_age(c.stat_log_max_age)),
			("stat_log_max_size", max_size(c.stat_log_max_size)),
			("request_log", quoted(&c.request_log_path(dir))),
			("request_log_max_age", max_age(c.request_log_max_age)),
			("request_log_max_size", max_size(c.request_log_max_size)),
			("listener", c.listener.to_string()),
			("threads", display::commas(c.threads as u64)),
			("no_mine", c.no_mine.to_string()),
			("debug", c.debug.to_string()),
		]
	}

	/// Writes the configuration to `log` and to the standard error, a
	/// setting to a line, with the values in one column.
	fn log_config(&self, log: &mut Logger) -> Result<(), Error> {
		let settings = self.settings();
		// The longest name and its colon set where the values begin.
		let width = settings
			.iter()
			.map(|(name, _)| name.len())
			.max()
			.unwrap_or(0)
			+ 1;
		for (name, value) in &settings {
			let name = format!("{}:", name);
			log.log_all(&format!("{:<width$} {}", name, value))?;
		}
		Ok(())
	}

	/// The configuration this server runs by.
	pub fn config(&self) -> &NodeConfig {
		&self.config
	}

	/// The directory a log goes in when the configuration gives it no path.
	pub fn logs_path(&self) -> &Path {
		&self.logs_path
	}
}

/// What the thread numbered `thread` does: waits on `listener` for ever,
/// and where `debug` is set, writes a line to `main_log` for each datagram
/// it takes. It returns only on an error.
// TODO: what is received is read and dropped.
fn receive(
	thread: usize,
	listener: &UdpSocket,
	mut main_log: Option<Logger>,
	debug: bool,
) -> Result<(), Error> {
	let mut datagram = [0u8; 65_535];
	loop {
		receive_one(thread, listener, &mut main_log, debug, &mut datagram)?;
	}
}

/// Waits on `listener` for one datagram, which is read into `datagram`,
/// and where `debug` is set, writes a line for it to `main_log`.
fn receive_one(
	thread: usize,
	listener: &UdpSocket,
	main_log: &mut Option<Logger>,
	debug: bool,
	datagram: &mut [u8],
) -> Result<(), Error> {
	let (len, from) = listener.recv_from(datagram)?;
	if let (true, Some(log)) = (debug, main_log) {
		let bytes = display::commas(len as u64);
		log.log_all(&format!("thread {}: {} bytes from {}", thread, bytes, from))?;
	}
	Ok(())
}

#[cfg(test)]
mod test {
	use crate::config::NodeConfig;
	use crate::error::Error;
	use crate::server::{Server, receive_one};
	use std::net::UdpSocket;
	use std::path::{Path, PathBuf};
	use std::thread::sleep;
	use std::time::{Duration, Instant};
	use std::{env, fs};

	/// The lines of the log at `path` that tell of a datagram, each from
	/// the number of its thread on.
	fn datagrams(path: &Path) -> Vec<String> {
		let s = fs::read_to_string(path).unwrap();
		s.lines()
			.filter_map(|line| line.split_once("] thread "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	#[test]
	fn server_new() {
		let mut config = NodeConfig::default();
		config.no_mine = true;
		let server = Server::new(config.clone(), PathBuf::from("/logs"));
		assert_eq!(server.config(), &config);
		assert_eq!(server.logs_path(), Path::new("/logs"));
		assert!(server.main_log.is_none());
	}

	#[test]
	fn server_start() {
		let dir = env::temp_dir().join("server_start");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		// With no log given, the main log is `main.log` in the directory.
		let mut config = NodeConfig::default();
		config.main_log_max_size = 1_000_000;
		config.request_log_max_age = 0;
		config.request_log_max_size = 0;
		config.no_mine = true;
		config.threads = 3;
		// Port 0 is any port that is free.
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, dir.clone());
		let listener = server.open().unwrap();
		let addr = listener.local_addr().unwrap();
		assert!(addr.ip().is_loopback());
		assert_ne!(addr.port(), 0);
		assert!(server.main_log.is_some());

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 18);
		assert!(lines[0].ends_with("] Server is starting up..."));
		assert!(lines[17].ends_with("] Server is ready!"));

		// The spacers have no header, and are a hundred dashes.
		assert_eq!(lines[1], "-".repeat(100));
		assert_eq!(lines[16], "-".repeat(100));

		// The values are in one column, set by the longest name, and the
		// strings are between quotes.
		let has = |text: String| lines.iter().any(|l| l.ends_with(&text));
		assert!(has(format!("] logs_path:            '{}'", dir.display())));
		assert!(has(format!(
			"] main_log:             '{}'",
			dir.join("main.log").display()
		)));
		assert!(has(format!(
			"] stat_log:             '{}'",
			dir.join("stat.log").display()
		)));
		assert!(has(format!(
			"] request_log:          '{}'",
			dir.join("request.log").display()
		)));
		assert!(has(String::from("] main_log_max_age:     1 hr")));
		assert!(has(String::from("] main_log_max_size:    976.56 KiB")));
		assert!(has(String::from("] request_log_max_age:  none")));
		assert!(has(String::from("] request_log_max_size: none")));
		assert!(has(String::from("] stat_log_max_age:     1 hr")));
		assert!(has(String::from("] stat_log_max_size:    1 MiB")));
		assert!(has(String::from("] no_mine:              true")));
		assert!(has(String::from("] debug:                false")));
		assert!(has(String::from("] threads:              3")));
		// After a header of 26 bytes and a name padded to 21, with a space.
		for line in &lines[2..16] {
			assert_eq!(line.as_bytes()[47], b' ');
			assert_ne!(line.as_bytes()[48], b' ');
		}

		// The other logs are not made yet.
		assert!(!dir.join("stat.log").exists());
		assert!(!dir.join("request.log").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_start_logs_given() {
		let dir = env::temp_dir().join("server_start_logs_given");
		let _ = fs::remove_dir_all(&dir);
		let logs = dir.join("logs");
		fs::create_dir_all(&logs).unwrap();

		// A log that is given goes where it is given; the others, in the
		// directory.
		let mut config = NodeConfig::default();
		config.main_log = Some(dir.join("mine.log"));
		config.request_log = Some(dir.join("elsewhere").join("request.log"));
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, logs.clone());
		server.open().unwrap();

		let s = fs::read_to_string(dir.join("mine.log")).unwrap();
		let has = |text: String| s.lines().any(|l| l.ends_with(&text));
		assert!(has(format!(" '{}'", logs.display())));
		assert!(has(format!(" '{}'", dir.join("mine.log").display())));
		assert!(has(format!(" '{}'", logs.join("stat.log").display())));
		assert!(has(format!(
			" '{}'",
			dir.join("elsewhere").join("request.log").display()
		)));
		assert!(!logs.join("main.log").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_listens() {
		let dir = env::temp_dir().join("server_listens");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let mut config = NodeConfig::default();
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config.clone(), dir.clone());
		let listener = server.open().unwrap();
		let addr = listener.local_addr().unwrap();

		// What is sent to the address reaches the listener.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.send_to(b"hello", addr).unwrap();
		let mut datagram = [0u8; 16];
		let (len, from) = listener.recv_from(&mut datagram).unwrap();
		assert_eq!(&datagram[..len], b"hello");
		assert_eq!(from, sender.local_addr().unwrap());

		// An address that is taken cannot be listened on again.
		config.listener = addr;
		let mut second = Server::new(config, dir.clone());
		let r = second.open();
		assert!(matches!(r, Err(Error::Listen(a, _)) if a == addr));
		assert!(second.main_log.is_none());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_debug() {
		let dir = env::temp_dir().join("server_debug");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let mut config = NodeConfig::default();
		config.listener = "127.0.0.1:0".parse().unwrap();
		config.debug = true;
		let mut server = Server::new(config, dir.clone());
		let listener = server.open().unwrap();
		let addr = listener.local_addr().unwrap();
		let _results = server.listen(listener, 4).unwrap();

		// Twenty datagrams, of 1 to 20 bytes.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		for len in 1..=20 {
			sender.send_to(&vec![0u8; len], addr).unwrap();
		}

		// Each is logged once, by one of the four threads.
		let log = dir.join("main.log");
		let deadline = Instant::now() + Duration::from_secs(5);
		while datagrams(&log).len() < 20 && Instant::now() < deadline {
			sleep(Duration::from_millis(10));
		}
		let lines = datagrams(&log);
		assert_eq!(lines.len(), 20);
		let mut sizes = Vec::new();
		for line in &lines {
			// `3: 17 bytes from 127.0.0.1:40000`
			let (thread, rest) = line.split_once(": ").unwrap();
			assert!(thread.parse::<usize>().unwrap() < 4);
			let (bytes, rest) = rest.split_once(" bytes from ").unwrap();
			sizes.push(bytes.parse::<usize>().unwrap());
			assert_eq!(rest, from.to_string());
		}
		sizes.sort();
		assert_eq!(sizes, (1..=20).collect::<Vec<_>>());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_no_debug() {
		let dir = env::temp_dir().join("server_no_debug");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();

		let mut config = NodeConfig::default();
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, dir.clone());
		let listener = server.open().unwrap();
		let addr = listener.local_addr().unwrap();
		// Were a datagram lost, the test would fail and not wait for ever.
		let timeout = Some(Duration::from_secs(5));
		listener.set_read_timeout(timeout).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let log = dir.join("main.log");
		let mut datagram = [0u8; 16];

		// No thread listens: the datagrams are taken here, one at a time,
		// so that each is known to be taken when the log is looked at.
		// Without `debug`, nothing is logged for them.
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			receive_one(7, &listener, &mut server.main_log, false, &mut datagram).unwrap();
			assert_eq!(&datagram[..5], b"hello");
		}
		assert!(datagrams(&log).is_empty());

		// With it, there is a line for each.
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			receive_one(7, &listener, &mut server.main_log, true, &mut datagram).unwrap();
		}
		let line = format!("7: 5 bytes from {}", sender.local_addr().unwrap());
		assert_eq!(datagrams(&log), vec![line; 5]);
		let _ = fs::remove_dir_all(&dir);
	}
}
