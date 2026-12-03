use crate::config::NodeConfig;
use crate::display;
use crate::error::Error;
use crate::logger::{Config, Logger};
use crate::message::{self, Id, Message};
use crate::peers::{self, Peer, Peers};
use crate::random;
use crate::store::Store;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

/// The line of dashes that sets the configuration apart in the main log.
const SPACER: &str = "----------------------------------------------------------------------------------------------------";

/// The name of the file of the store, in the directory of the data.
const STORE_FILE: &str = "store";

/// The node as a whole: what is started with a configuration and runs by it.
pub struct Server {
	config: NodeConfig,
	/// The directory a log goes in when the configuration gives it no path.
	logs_path: PathBuf,
	/// The directory that what the node keeps goes in.
	data_path: PathBuf,
	/// The main log, once the server is started. The threads of the server
	/// share it, each by a logger of its own.
	main_log: Option<Logger>,
}

/// What a server that is open has to run with.
struct Opened {
	/// The UDP socket that the node listens on and sends from.
	listener: UdpSocket,
	store: Store,
	peers: Peers,
	/// The addresses of the peers that the store has from the last time
	/// the node ran. They are not peers until they answer again.
	known: Vec<SocketAddr>,
}

/// What a server that runs gives back: where what a thread stopped with
/// is received, as they do not stop but on an error, and the peers.
type Running = (Receiver<Result<(), Error>>, Arc<Peers>);

/// What a thread that listens asks the thread that writes to put in the
/// store.
enum Update {
	/// A peer that has shown itself to be at its address.
	Peer(SocketAddr, Peer),
}

impl Server {
	/// A server that runs by `config`, keeps in `logs_path` each log that
	/// `config` gives no path of its own, and keeps its store in
	/// `data_path`.
	pub fn new(config: NodeConfig, logs_path: PathBuf, data_path: PathBuf) -> Self {
		Self {
			config,
			logs_path,
			data_path,
			main_log: None,
		}
	}

	/// Starts the node and runs it: opens the main log, the listener and
	/// the store, makes itself known to its peers, and then waits on the
	/// listener for ever, with as many threads as the configuration says.
	/// It returns only on an error.
	pub fn start(&mut self) -> Result<(), Error> {
		let opened = self.open()?;
		// The threads do not stop but on an error, and the first of them
		// that does stops the node.
		match self.run(opened)?.0.recv() {
			Ok(result) => result,
			Err(_) => Ok(()),
		}
	}

	/// Opens the main log, writes the configuration to it, and opens the
	/// listener, a UDP socket at the address and port of the
	/// configuration, and the store.
	fn open(&mut self) -> Result<Opened, Error> {
		let mut main_log = Logger::logger(Config {
			path: self.config.main_log_path(&self.logs_path),
			max_age: self.config.main_log_max_age,
			max_size: self.config.main_log_max_size,
			// The threads of the server all write to it.
			sync: true,
		});
		main_log.log_all("Server is starting up...")?;
		// The store first: the id of the node, which is in it, is written
		// with the configuration.
		let mut store = Store::open(&self.data_path.join(STORE_FILE))?;
		let id = peers::node_id(&mut store)?;
		main_log.log_all_no_header(SPACER)?;
		self.log_config(&mut main_log, &id)?;
		main_log.log_all_no_header(SPACER)?;
		let addr = self.config.listener;
		let listener = UdpSocket::bind(addr).map_err(|err| Error::Listen(addr, err))?;
		let known = peers::load(&store)?;
		let known = known.into_iter().map(|(addr, _)| addr).collect();
		// The cookies of this run are good for this run alone.
		let peers = Peers::new(id, random::bytes()?);
		main_log.log_all("Server is ready!")?;
		self.main_log = Some(main_log);
		Ok(Opened {
			listener,
			store,
			peers,
			known,
		})
	}

	/// Sets the threads of the server to work: one that writes to the
	/// store, and as many as the configuration says that wait on the
	/// listener, all on the one socket, so that a datagram that comes in
	/// goes to one of them, whichever is waiting. Then makes the node
	/// known to the peers of the configuration and to those of the store.
	fn run(&self, opened: Opened) -> Result<Running, Error> {
		let Opened {
			listener,
			store,
			peers,
			known,
		} = opened;
		let (listener, peers) = (Arc::new(listener), Arc::new(peers));
		let (stopped, results) = mpsc::channel();
		let (updates, queue) = mpsc::channel();
		// The store is the one thread's alone: the others send it what
		// is to be written, and do not wait for the disk.
		let writer_stopped = stopped.clone();
		thread::Builder::new()
			.name(String::from("writer"))
			.spawn(move || {
				let _ = writer_stopped.send(write(store, queue));
			})?;
		let link = |name: String| -> Result<Listener, Error> {
			Ok(Listener {
				name,
				socket: Arc::clone(&listener),
				peers: Arc::clone(&peers),
				updates: updates.clone(),
				// Each thread has a logger of its own to the main log.
				main_log: self.main_log.as_ref().map(Logger::share).transpose()?,
				debug: self.config.debug,
			})
		};
		for thread in 0..self.config.threads {
			let listener = link(format!("thread {}", thread))?;
			let stopped = stopped.clone();
			thread::Builder::new()
				.name(format!("listener-{}", thread))
				.spawn(move || {
					let _ = stopped.send(listener.receive());
				})?;
		}
		// The answers, when they come, are taken by the threads above.
		let mut main = link(String::from("main"))?;
		let mut greeted: Vec<SocketAddr> = Vec::new();
		for addr in self.config.peers.iter().chain(&known) {
			let addr = message::canonical(*addr);
			if !greeted.contains(&addr) {
				main.send(addr, &peers.hello(&addr, now()))?;
				greeted.push(addr);
			}
		}
		Ok((results, peers))
	}

	/// Each setting by its name, as it is written to the log: a path as it
	/// is used, not as it was given, and every string between quotes, so
	/// that a space or a newline in it can be seen.
	fn settings(&self, id: &Id) -> Vec<(&'static str, String)> {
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
		let peers: Vec<String> = c.peers.iter().map(SocketAddr::to_string).collect();
		let peers = match peers.len() {
			0 => String::from("none"),
			_ => peers.join(", "),
		};
		vec![
			// The first half of it, which is enough to tell nodes apart.
			("node_id", display::hex(&id[..16])),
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
			("peers", peers),
			("data_path", quoted(&self.data_path)),
			("no_mine", c.no_mine.to_string()),
			("debug", c.debug.to_string()),
		]
	}

	/// Writes the configuration to `log` and to the standard error, a
	/// setting to a line, with the values in one column.
	fn log_config(&self, log: &mut Logger, id: &Id) -> Result<(), Error> {
		let settings = self.settings(id);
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

	/// The directory that what the node keeps goes in.
	pub fn data_path(&self) -> &Path {
		&self.data_path
	}
}

/// The time now, in milliseconds since the start of 1970.
fn now() -> u64 {
	let since = SystemTime::now().duration_since(UNIX_EPOCH);
	since.map_or(0, |since| since.as_millis() as u64)
}

/// What the thread that writes does: puts in `store` what the other
/// threads send it, for as long as there are threads to send. All that
/// is waiting when it looks is written in one transaction. It returns
/// before that only on an error.
fn write(mut store: Store, updates: Receiver<Update>) -> Result<(), Error> {
	while let Ok(update) = updates.recv() {
		let mut txn = store.begin();
		let mut next = Some(update);
		while let Some(Update::Peer(addr, peer)) = next {
			peers::save(&mut txn, &addr, &peer)?;
			next = updates.try_recv().ok();
		}
		txn.commit()?;
	}
	Ok(())
}

/// What a thread has to take datagrams from the socket and to send them.
struct Listener {
	/// What the thread is called in the log.
	name: String,
	socket: Arc<UdpSocket>,
	peers: Arc<Peers>,
	/// Where what is to be put in the store is sent.
	updates: Sender<Update>,
	main_log: Option<Logger>,
	/// Whether each datagram that is received or sent is logged.
	debug: bool,
}

impl Listener {
	/// Waits on the socket for ever, and takes each datagram that comes.
	/// It returns only on an error.
	fn receive(mut self) -> Result<(), Error> {
		let mut datagram = [0u8; 65_535];
		loop {
			self.receive_one(&mut datagram)?;
		}
	}

	/// Waits on the socket for one datagram, which is read into
	/// `datagram`, and does what the message in it calls for.
	fn receive_one(&mut self, datagram: &mut [u8]) -> Result<(), Error> {
		let (len, from) = self.socket.recv_from(datagram)?;
		let from = message::canonical(from);
		let message = match Message::decode(&datagram[..len]) {
			Ok(message) => message,
			Err(why) => {
				let bytes = display::commas(len as u64);
				return self.log_debug(|| {
					format!("{} bytes from {}: not a message: {}", bytes, from, why)
				});
			}
		};
		self.log_debug(|| format!("{} from {}", message.name(), from))?;
		let outcome = self.peers.handle(from, message, now());
		if let Some(confirmed) = outcome.confirmed {
			if let (true, Some(log)) = (confirmed.new, &mut self.main_log) {
				let id = display::hex(&confirmed.peer.id[..8]);
				log.log_all(&format!("Peer {} connected: node {}", confirmed.addr, id))?;
			}
			// With no thread that writes, the node is stopping.
			let _ = self
				.updates
				.send(Update::Peer(confirmed.addr, confirmed.peer));
		}
		for (to, message) in &outcome.send {
			self.send(*to, message)?;
		}
		Ok(())
	}

	/// Sends `message` to the node at `to`. That it cannot be sent there
	/// is no error of this node: it is logged, where `debug` is set, and
	/// no more.
	fn send(&mut self, to: SocketAddr, message: &Message) -> Result<(), Error> {
		match self.socket.send_to(&message.encode(), to) {
			Ok(_) => self.log_debug(|| format!("{} to {}", message.name(), to)),
			Err(err) => {
				self.log_debug(|| format!("{} to {} not sent: {}", message.name(), to, err))
			}
		}
	}

	/// Where `debug` is set, writes the line that `text` makes to the
	/// main log, after the name of the thread.
	fn log_debug(&mut self, text: impl FnOnce() -> String) -> Result<(), Error> {
		if let (true, Some(log)) = (self.debug, &mut self.main_log) {
			log.log_all(&format!("{}: {}", self.name, text()))?;
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use crate::config::NodeConfig;
	use crate::display;
	use crate::error::Error;
	use crate::message::Message;
	use crate::peers::Peers;
	use crate::peers::{self, Peer};
	use crate::server::{Listener, Server, Update, write};
	use crate::store::Store;
	use std::net::{SocketAddr, UdpSocket};
	use std::path::{Path, PathBuf};
	use std::sync::Arc;
	use std::sync::mpsc;
	use std::thread::{self, sleep};
	use std::time::{Duration, Instant};
	use std::{env, fs};

	/// The lines of the log at `path` that a thread of the server wrote
	/// of a datagram, each from the number of its thread on.
	fn datagrams(path: &Path) -> Vec<String> {
		let s = fs::read_to_string(path).unwrap();
		s.lines()
			.filter_map(|line| line.split_once("] thread "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	/// An empty directory for the test of this name.
	fn fresh(test: &str) -> PathBuf {
		let dir = env::temp_dir().join(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	/// A configuration that listens on a port of this machine that is
	/// free.
	fn local() -> NodeConfig {
		let mut config = NodeConfig::default();
		config.listener = "127.0.0.1:0".parse().unwrap();
		config.threads = 2;
		config
	}

	/// Waits until `done` is true, and for no more than five seconds.
	fn wait(done: impl Fn() -> bool) -> bool {
		let deadline = Instant::now() + Duration::from_secs(5);
		while !done() && Instant::now() < deadline {
			sleep(Duration::from_millis(5));
		}
		done()
	}

	/// A server that runs, for the tests to ask.
	struct Running {
		stopped: mpsc::Receiver<Result<(), Error>>,
		peers: Arc<Peers>,
	}

	/// A node that runs with its logs and its store in `dir` and makes
	/// itself known to `seeds`: the server, what it runs with, and the
	/// address it listens on.
	fn node(dir: &Path, seeds: &[SocketAddr]) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		config.peers = seeds.to_vec();
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	#[test]
	fn server_new() {
		let mut config = NodeConfig::default();
		config.no_mine = true;
		let server = Server::new(
			config.clone(),
			PathBuf::from("/logs"),
			PathBuf::from("/data"),
		);
		assert_eq!(server.config(), &config);
		assert_eq!(server.logs_path(), Path::new("/logs"));
		assert_eq!(server.data_path(), Path::new("/data"));
		assert!(server.main_log.is_none());
	}

	#[test]
	fn server_start() {
		let dir = fresh("server_start");
		let data = dir.join("data");
		fs::create_dir_all(&data).unwrap();

		// With no log given, the main log is `main.log` in the directory.
		let mut config = NodeConfig::default();
		config.main_log_max_size = 1_000_000;
		config.request_log_max_age = 0;
		config.request_log_max_size = 0;
		config.no_mine = true;
		config.threads = 3;
		// Port 0 is any port that is free.
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, dir.clone(), data.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		assert!(addr.ip().is_loopback());
		assert_ne!(addr.port(), 0);
		assert!(server.main_log.is_some());
		// There are no peers from a time before.
		assert!(opened.known.is_empty());
		assert!(opened.peers.is_empty());

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 21);
		assert!(lines[0].ends_with("] Server is starting up..."));
		let id = display::hex(opened.peers.id());
		assert_eq!(id.len(), 64);
		// The first half of the id of the node is with the configuration.
		assert!(lines[2].ends_with(&format!("] node_id:              {}", &id[..32])));
		assert!(lines[20].ends_with("] Server is ready!"));

		// The spacers have no header, and are a hundred dashes.
		assert_eq!(lines[1], "-".repeat(100));
		assert_eq!(lines[19], "-".repeat(100));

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
		assert!(has(format!("] data_path:            '{}'", data.display())));
		assert!(has(String::from("] main_log_max_age:     1 hr")));
		assert!(has(String::from("] main_log_max_size:    976.56 KiB")));
		assert!(has(String::from("] request_log_max_age:  none")));
		assert!(has(String::from("] request_log_max_size: none")));
		assert!(has(String::from("] stat_log_max_age:     1 hr")));
		assert!(has(String::from("] stat_log_max_size:    1 MiB")));
		assert!(has(String::from("] no_mine:              true")));
		assert!(has(String::from("] debug:                false")));
		assert!(has(String::from("] threads:              3")));
		assert!(has(String::from("] peers:                none")));
		// After a header of 26 bytes and a name padded to 21, with a space.
		for line in &lines[2..19] {
			assert_eq!(line.as_bytes()[47], b' ');
			assert_ne!(line.as_bytes()[48], b' ');
		}

		// The store is made, and the other logs are not yet.
		assert!(data.join("store").exists());
		assert!(!dir.join("stat.log").exists());
		assert!(!dir.join("request.log").exists());

		// The node has the same id when it is started again.
		drop(opened);
		let mut config = local();
		config.peers = vec!["10.0.0.1:3737".parse().unwrap(), "[::1]:1".parse().unwrap()];
		let mut again = Server::new(config, dir.clone(), data.clone());
		let opened = again.open().unwrap();
		assert_eq!(display::hex(opened.peers.id()), id);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			s.lines()
				.any(|l| l.ends_with("] peers:                10.0.0.1:3737, [::1]:1"))
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_start_logs_given() {
		let dir = fresh("server_start_logs_given");
		let logs = dir.join("logs");
		fs::create_dir_all(&logs).unwrap();

		// A log that is given goes where it is given; the others, in the
		// directory.
		let mut config = local();
		config.main_log = Some(dir.join("mine.log"));
		config.request_log = Some(dir.join("elsewhere").join("request.log"));
		let mut server = Server::new(config, logs.clone(), dir.clone());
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
		let dir = fresh("server_listens");
		let mut config = local();
		let mut server = Server::new(config.clone(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();

		// What is sent to the address reaches the listener.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender.send_to(b"hello", addr).unwrap();
		let mut datagram = [0u8; 16];
		let (len, from) = opened.listener.recv_from(&mut datagram).unwrap();
		assert_eq!(&datagram[..len], b"hello");
		assert_eq!(from, sender.local_addr().unwrap());

		// An address that is taken cannot be listened on again.
		config.listener = addr;
		let other = fresh("server_listens_other");
		let mut second = Server::new(config, other.clone(), other.clone());
		let r = second.open();
		assert!(matches!(r, Err(Error::Listen(a, _)) if a == addr));
		assert!(second.main_log.is_none());

		// Nor can a store that is open be opened by another node.
		let mut third = Server::new(local(), other.clone(), dir.clone());
		assert!(matches!(third.open(), Err(Error::StoreLocked(_))));
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other);
	}

	#[test]
	fn server_debug() {
		let dir = fresh("server_debug");
		let mut config = local();
		config.threads = 4;
		config.debug = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let _running = server.run(opened).unwrap();

		// Twenty datagrams, of 1 to 20 bytes, none of them a message.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		for len in 1..=20 {
			sender.send_to(&vec![0u8; len], addr).unwrap();
		}

		// Each is logged once, by one of the four threads.
		let log = dir.join("main.log");
		assert!(wait(|| datagrams(&log).len() >= 20));
		let lines = datagrams(&log);
		assert_eq!(lines.len(), 20);
		let mut sizes = Vec::new();
		for line in &lines {
			// `3: 17 bytes from 127.0.0.1:40000: not a message: too short`
			let (thread, rest) = line.split_once(": ").unwrap();
			assert!(thread.parse::<usize>().unwrap() < 4);
			let (bytes, rest) = rest.split_once(" bytes from ").unwrap();
			let bytes = bytes.parse::<usize>().unwrap();
			let why = match bytes {
				1..=5 => "too short",
				_ => "not of this network",
			};
			assert_eq!(rest, format!("{}: not a message: {}", from, why));
			sizes.push(bytes);
		}
		sizes.sort();
		assert_eq!(sizes, (1..=20).collect::<Vec<_>>());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_no_debug() {
		let dir = fresh("server_no_debug");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		// Were a datagram lost, the test would fail and not wait for ever.
		let timeout = Some(Duration::from_secs(5));
		opened.listener.set_read_timeout(timeout).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let from = sender.local_addr().unwrap();
		let log = dir.join("main.log");
		let mut datagram = [0u8; 100];

		// No thread listens: the datagrams are taken here, one at a time,
		// so that each is known to be taken when the log is looked at.
		// Without `debug`, nothing is logged for them.
		let (updates, _queue) = mpsc::channel();
		let mut listener = Listener {
			name: String::from("thread 7"),
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take(),
			debug: false,
		};
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
			assert_eq!(&datagram[..5], b"hello");
			sender.send_to(&hello.encode(), addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		assert!(datagrams(&log).is_empty());

		// With it, there is a line for each, and for each that is sent
		// in answer.
		listener.debug = true;
		for _ in 0..5 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
			sender.send_to(&hello.encode(), addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		let lines = [
			format!("7: 5 bytes from {}: not a message: too short", from),
			format!("7: HELLO from {}", from),
			format!("7: HELLO_ACK to {}", from),
		];
		assert_eq!(datagrams(&log), [&lines[..]; 5].concat());

		// Each HELLO was answered, whether it was logged or not, with the
		// cookie it came with.
		sender.set_read_timeout(timeout).unwrap();
		for _ in 0..10 {
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			let ack = Message::decode(&datagram[..len]).unwrap();
			assert!(matches!(ack, Message::HelloAck { echo, .. } if echo == [8; 16]));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_peers() {
		// Three nodes. The second is told of the first, and the third of
		// the second: each comes to know the other two.
		let dir = fresh("server_peers");
		let (_a, a, a_addr) = node(&dir.join("a"), &[]);
		let (_b, b, b_addr) = node(&dir.join("b"), &[a_addr]);
		assert!(wait(|| a.peers.len() == 1 && b.peers.len() == 1));
		assert_eq!(a.peers.peers()[0].0, b_addr);
		assert_eq!(a.peers.peers()[0].1.id, *b.peers.id());
		assert_eq!(b.peers.peers()[0].0, a_addr);
		assert_eq!(b.peers.peers()[0].1.id, *a.peers.id());

		let (_c, c, c_addr) = node(&dir.join("c"), &[b_addr]);
		assert!(wait(|| a.peers.len() == 2
			&& b.peers.len() == 2
			&& c.peers.len() == 2));
		let known = |running: &Running| {
			let mut known: Vec<SocketAddr> = running
				.peers
				.peers()
				.into_iter()
				.map(|(addr, _)| addr)
				.collect();
			known.sort();
			known
		};
		let sorted = |mut addrs: Vec<SocketAddr>| {
			addrs.sort();
			addrs
		};
		assert_eq!(known(&a), sorted(vec![b_addr, c_addr]));
		assert_eq!(known(&b), sorted(vec![a_addr, c_addr]));
		assert_eq!(known(&c), sorted(vec![a_addr, b_addr]));

		// Each new peer is told of in the main log, debug or not.
		let line = format!(
			"] Peer {} connected: node {}",
			a_addr,
			display::hex(&a.peers.id()[..8])
		);
		let has = |name: &str| {
			let s = fs::read_to_string(dir.join(name).join("main.log")).unwrap();
			s.lines().any(|l| l.ends_with(&line))
		};
		assert!(wait(|| has("b") && has("c")));
		assert!(!has("a"));
		// No thread has stopped.
		assert!(a.stopped.try_recv().is_err());
		assert!(b.stopped.try_recv().is_err());
		assert!(c.stopped.try_recv().is_err());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_greets_known() {
		// A node makes itself known to the peers that its store has from
		// the last time it ran, with nothing said of them when it starts.
		let dir = fresh("server_greets_known");
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
		let peer_addr = peer.local_addr().unwrap();
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		let known = Peer {
			id: [5; 32],
			last_seen: 1,
		};
		peers::save(&mut txn, &peer_addr, &known).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		assert_eq!(opened.known, [peer_addr]);
		// It is not a peer until it answers.
		assert!(opened.peers.is_empty());
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		let running = Running { stopped, peers };
		let mut datagram = [0u8; 100];
		let (len, from) = peer.recv_from(&mut datagram).unwrap();
		assert_eq!(from, addr);
		let Message::Hello { id, cookie } = Message::decode(&datagram[..len]).unwrap() else {
			panic!("not a HELLO");
		};
		assert_eq!(id, *running.peers.id());

		// It answers, and is one.
		let ack = Message::HelloAck {
			id: [5; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		peer.send_to(&ack.encode(), addr).unwrap();
		let (len, _) = peer.recv_from(&mut datagram).unwrap();
		let get = Message::decode(&datagram[..len]).unwrap();
		assert!(matches!(get, Message::GetPeers { echo, .. } if echo == [0; 16]));
		assert!(wait(|| running.peers.len() == 1));
		assert_eq!(running.peers.peers()[0].0, peer_addr);
		assert_eq!(running.peers.peers()[0].1.id, [5; 32]);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_writes() {
		// What the threads that listen send to the thread that writes is
		// in the store when it is opened again.
		let dir = fresh("server_writes");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		let (updates, queue) = mpsc::channel();
		let writer = thread::spawn(move || write(store, queue));
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		for n in 0..100u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: n as u64,
			};
			updates.send(Update::Peer(addr(n), peer)).unwrap();
		}
		// The last that is sent of a peer is what is kept of it.
		let seen = Peer {
			id: [7; 32],
			last_seen: 1000,
		};
		updates.send(Update::Peer(addr(7), seen.clone())).unwrap();
		// With no thread left to send, it is done.
		drop(updates);
		writer.join().unwrap().unwrap();

		let store = Store::open(&path).unwrap();
		let stored = peers::load(&store).unwrap();
		assert_eq!(stored.len(), 100);
		assert_eq!(stored[7], (addr(7), seen));
		assert_eq!(stored[99].1.last_seen, 99);
		// A hundred peers, and the id of no node: this store was never
		// a server's.
		assert_eq!(store.verify().unwrap().keys, 100);
		let _ = fs::remove_dir_all(&dir);
	}
}
