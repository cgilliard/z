use crate::config::NodeConfig;
use crate::display;
use crate::error::{Code, Error};
use crate::logger::{self, Config, Logger};
use crate::message::{self, Id, Message};
use crate::peers::{self, Limits, Outcome, Peer, Peers};
use crate::random;
use crate::request::{self, Proved, Request, Requests};
use crate::stats::{self, Gauges, Stats};
use crate::store::Store;
use crate::time::{self, Moment};
use std::collections::BTreeMap;
use std::io::{self, ErrorKind, IsTerminal};
use std::net::{SocketAddr, UdpSocket};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// The fewest addresses that may wait to be put in the store, however
/// few peers the store is to have.
const MIN_PENDING: usize = 1024;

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
	main_log: Option<MainLog>,
}

/// The main log, as the server writes to it. What the node tells of
/// itself as it runs goes to the file of the log alone. What it writes as
/// it starts, and what it logs of each datagram where `debug` is set,
/// goes to the standard error as well.
///
/// A line that cannot be written to the file is no error of the node,
/// which goes on: it is told of on the standard error, once, and so is
/// the log being written again.
struct MainLog {
	log: Logger,
	path: PathBuf,
	/// Whether the last line could not be written, by any of the loggers
	/// that share the log.
	failing: Arc<AtomicBool>,
}

impl MainLog {
	fn new(config: Config) -> Self {
		Self {
			path: config.path.clone(),
			log: Logger::logger(config),
			failing: Arc::new(AtomicBool::new(false)),
		}
	}

	/// Another logger to the same file, for another thread.
	fn share(&self) -> Result<Self, Error> {
		Ok(Self {
			log: self.log.share()?,
			path: self.path.clone(),
			failing: Arc::clone(&self.failing),
		})
	}

	/// Writes `msg` to the log, with the time.
	fn log(&mut self, msg: &str) {
		let written = self.log.log(msg);
		self.told(written);
	}

	/// Writes `msg` to the log, as it is.
	fn log_no_header(&mut self, msg: &str) {
		let written = self.log.log_no_header(msg);
		self.told(written);
	}

	/// Writes `msg` to the log and to the standard error, as it is.
	fn log_all_no_header(&mut self, msg: &str) {
		let written = self.log.log_all_no_header(msg);
		self.told(written);
	}

	/// Writes `msg` to the log and to the standard error, with the time.
	fn log_all(&mut self, msg: &str) {
		let written = self.log.log_all(msg);
		self.told(written);
	}

	/// Tells in the log and on the standard error of `what` could not be
	/// done, and that `err` is why, and gives the error back. It is for
	/// what stops the node: the error says what kind of thing went wrong,
	/// and it is here, where it is handled, that it is known what with.
	fn failed(&mut self, what: &str, err: Error) -> Error {
		self.log_all(&format!("{}: {}", what, err));
		err
	}

	/// Tells on the standard error of a line that could not be written,
	/// if the one before it could, and of one that could, if the one
	/// before it could not.
	fn told(&self, written: Result<(), Error>) {
		let path = self.path.display();
		// A log that could not be put aside, the line being written all
		// the same, is told of as that, and is one that was written.
		let written = logger::not_rotated(written).map(|not_rotated| {
			if let Some(why) = not_rotated {
				let told = format!("tabminer: cannot rotate the main log '{}': {}", path, why);
				logger::to_stderr(&format!("{}\n", told));
			}
		});
		let told = match written {
			Err(err) if !self.failing.swap(true, Ordering::Relaxed) => {
				format!("tabminer: cannot write to the main log '{}': {}", path, err)
			}
			Ok(()) if self.failing.swap(false, Ordering::Relaxed) => {
				format!("tabminer: the main log '{}' is written again", path)
			}
			_ => return,
		};
		// And if that cannot be written either, there is no more to do.
		logger::to_stderr(&format!("{}\n", told));
	}
}

/// What a server that is open has to run with.
struct Opened {
	/// The UDP socket that the node listens on and sends from.
	listener: UdpSocket,
	store: Store,
	/// The peers: none yet, but the addresses that are to be tried, which
	/// are those the node is told of and those of the peers that the
	/// store has from the last time it ran.
	peers: Peers,
}

/// What a server that runs gives back: where what a thread stopped with
/// is received, as they do not stop but on an error, and the peers.
type Running = (Receiver<Result<(), Error>>, Arc<Peers>);

/// Starts a thread called `name` to do `work`. What the work ends with
/// is sent on `stopped`, as the node stops when a thread of it does. So
/// is it if the work does not end but comes to a stop at what should
/// never be, which is a fault in the program, or a store that is not as
/// the program left it: the node does not go on without the thread, as
/// if nothing were wrong. That is told of in `log` first.
fn start(
	name: &str,
	stopped: &Sender<Result<(), Error>>,
	mut log: MainLog,
	work: impl FnOnce() -> Result<(), Error> + Send + 'static,
) -> Result<(), Error> {
	let stopped = stopped.clone();
	let thread = String::from(name);
	thread::Builder::new().name(thread.clone()).spawn(move || {
		let ended = match panic::catch_unwind(AssertUnwindSafe(work)) {
			Ok(ended) => ended,
			Err(_) => {
				let err = Error::new(Code::Fault);
				let what = format!("The thread '{}' stopped", thread);
				Err(log.failed(&what, err))
			}
		};
		let _ = stopped.send(ended);
	})?;
	Ok(())
}

/// What a thread that listens asks the thread that writes to put in the
/// store.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Update {
	/// An address that was of a peer, and is to be taken out of the
	/// store.
	Forget(SocketAddr),
	/// A peer that has shown itself to be at its address.
	Peer(SocketAddr, Peer),
	/// The anchors of the node, to take the place of those in the store.
	Anchors(Vec<SocketAddr>),
}

/// What an update is of: of all that is asked for the same thing, only
/// the last waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
	Anchors,
	Addr(SocketAddr),
}

impl Update {
	/// What it is of: an address, or the anchors.
	fn of(&self) -> Of {
		match self {
			Update::Forget(addr) | Update::Peer(addr, _) => Of::Addr(*addr),
			Update::Anchors(_) => Of::Anchors,
		}
	}
}

/// What waits to be put in the store of the peers: for each address,
/// the last thing that was asked for it, which is all that there is to
/// put, as what is put for an address is all that the store has of it.
/// So however long the thread that writes is kept waiting by the disk,
/// no more waits than there are addresses, and of those no more than a
/// set number: what is asked for another address when as many wait is
/// not put in the store, and is counted. That is no great loss, as the
/// store has the peers only so that they are known of when the node
/// next starts.
///
/// This is for the peers alone. It would not do for what must be put in
/// the store in the order it came, or all together, or without fail.
struct Pending {
	waiting: Mutex<Waiting>,
	/// Told of when there is something to write, and when there is no
	/// longer anything that sends.
	wake: Condvar,
	/// The most addresses that wait at once.
	most: usize,
}

#[derive(Default)]
struct Waiting {
	by_addr: BTreeMap<Of, Update>,
	/// How many were not taken, there being no room, since that was last
	/// told of.
	dropped: u64,
	/// How many there are that send.
	senders: usize,
}

impl Pending {
	fn waiting(&self) -> MutexGuard<'_, Waiting> {
		// What a thread died with the lock of is as it was left.
		self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
	}
}

/// Where the threads that listen send what is to be put in the store.
/// Each has one of its own, made with `clone`. Nothing waits for the
/// disk here, nor for the thread that writes.
struct Updates(Arc<Pending>);

/// Where the thread that writes takes what is to be put in the store.
struct Queue(Arc<Pending>);

/// A way for what is to be put in the store to be sent to the thread
/// that writes, on which no more than `most` addresses wait.
fn updates(most: usize) -> (Updates, Queue) {
	let pending = Arc::new(Pending {
		waiting: Mutex::new(Waiting {
			senders: 1,
			..Waiting::default()
		}),
		wake: Condvar::new(),
		most,
	});
	(Updates(Arc::clone(&pending)), Queue(pending))
}

impl Updates {
	/// Asks for `update` to be put in the store. It takes the place of
	/// what waits for the same address, if anything does.
	fn send(&self, update: Update) {
		let mut waiting = self.0.waiting();
		let of = update.of();
		if waiting.by_addr.len() >= self.0.most && !waiting.by_addr.contains_key(&of) {
			waiting.dropped += 1;
		} else {
			waiting.by_addr.insert(of, update);
		}
		drop(waiting);
		self.0.wake.notify_one();
	}
}

impl Clone for Updates {
	fn clone(&self) -> Self {
		self.0.waiting().senders += 1;
		Updates(Arc::clone(&self.0))
	}
}

impl Drop for Updates {
	fn drop(&mut self) {
		self.0.waiting().senders -= 1;
		self.0.wake.notify_one();
	}
}

impl Queue {
	/// Waits until there is something to put in the store and it is no
	/// earlier than `from`, and takes all that waits then: what is asked
	/// for each address, and how many were not taken for want of room.
	/// When there is no longer anything that sends, it does not wait for
	/// the time: it takes what waits at once, and when nothing does,
	/// returns nothing.
	fn take(&self, from: Instant) -> Option<(Vec<Update>, u64)> {
		let mut waiting = self.0.waiting();
		loop {
			let any = !waiting.by_addr.is_empty() || waiting.dropped > 0;
			let left = from.saturating_duration_since(Instant::now());
			if any && (left.is_zero() || waiting.senders == 0) {
				let taken = std::mem::take(&mut waiting.by_addr);
				let dropped = std::mem::take(&mut waiting.dropped);
				return Some((taken.into_values().collect(), dropped));
			}
			if waiting.senders == 0 {
				return None;
			}
			// With something to write, until it is time; with nothing,
			// until there is something.
			waiting = match any {
				true => {
					let woken = self.0.wake.wait_timeout(waiting, left);
					woken.unwrap_or_else(PoisonError::into_inner).0
				}
				false => {
					let woken = self.0.wake.wait(waiting);
					woken.unwrap_or_else(PoisonError::into_inner)
				}
			};
		}
	}

	/// What waits now, in the order of the addresses, without waiting
	/// for more.
	#[cfg(test)]
	fn now(&self) -> Vec<Update> {
		let taken = std::mem::take(&mut self.0.waiting().by_addr);
		taken.into_values().collect()
	}
}

/// What is told when there was no room for `count` of what was to be
/// put in the store.
fn store_full_line(count: u64) -> String {
	let count = display::commas(count);
	format!("Store queue was full: {} peer updates not stored", count)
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
	/// It returns only on an error, which it has told of by then, in the
	/// main log and on the standard error: what could not be done, with
	/// what, and why. The error itself says only why.
	pub fn start(&mut self) -> Result<(), Error> {
		let opened = self.open()?;
		let running = match self.run(opened) {
			Ok(running) => running,
			Err(err) => return Err(self.failed("Cannot start the threads of the server", err)),
		};
		Err(self.stopped(running.0.recv()))
	}

	/// Tells in the main log, if it is open, and on the standard error
	/// that `what` could not be done, and that `err` is why, and gives
	/// the error back.
	fn failed(&mut self, what: &str, err: Error) -> Error {
		match &mut self.main_log {
			Some(log) => log.failed(what, err),
			None => err,
		}
	}

	/// What the node stops with, when `ended` is what came of waiting
	/// for a thread of it to stop. The threads do not stop but on an
	/// error, and the first of them that does stops the node. One that
	/// stops with none, or all of them being gone with nothing said, is
	/// a fault in the program: the node does not stop as if all were
	/// well.
	fn stopped(&mut self, ended: Result<Result<(), Error>, RecvError>) -> Error {
		match ended {
			Ok(Err(err)) => err,
			Ok(Ok(())) | Err(_) => {
				let what = "A thread of the server stopped";
				self.failed(what, Error::new(Code::Fault))
			}
		}
	}

	/// Opens the main log, writes the configuration to it, and opens the
	/// listener, a UDP socket at the address and port of the
	/// configuration, and the store.
	fn open(&mut self) -> Result<Opened, Error> {
		let main_log = Config {
			path: self.config.main_log_path(&self.logs_path),
			max_age: self.config.main_log_max_age,
			max_size: self.config.main_log_max_size,
			// The threads of the server all write to it.
			sync: true,
		};
		let mut main_log = MainLog::new(main_log);
		// What is written as the node starts is for whoever starts it to
		// see, and goes to the standard error too.
		// All the times in the logs are by this time, and it is said
		// here, once, which that is.
		let at = Moment::of(time::now()).date_time();
		main_log.log_all(&format!("Server starting up at {} UTC.", at));
		// The store first: the id of the node, which is in it, is written
		// with the configuration.
		let store_path = self.data_path.join(STORE_FILE);
		let of_store = |what: &str| format!("{} the store '{}'", what, store_path.display());
		let mut store = Store::open(&store_path)
			.map_err(|err| main_log.failed(&of_store("Cannot open"), err))?;
		let id = peers::node_id(&mut store)
			.map_err(|err| main_log.failed(&of_store("Cannot get the id of the node from"), err))?;
		// And the peers of the last time the node ran: how many there
		// are is written with it too.
		let known = peers::load(&store)
			.map_err(|err| main_log.failed(&of_store("Cannot read the peers from"), err))?;
		let anchors = peers::load_anchors(&store)
			.map_err(|err| main_log.failed(&of_store("Cannot read the anchors from"), err))?;
		let mut known: Vec<(SocketAddr, u64, bool)> = known
			.into_iter()
			.map(|(addr, peer)| (addr, peer.last_seen, peer.sought))
			.collect();
		// If there are more than the store is to have, as there may be
		// when that is set lower than it was, those that it is longest
		// since they were seen are taken out of it.
		let most = self.config.max_stored_peers;
		if known.len() > most {
			known.sort_by_key(|&(addr, seen, _)| (std::cmp::Reverse(seen), addr));
			let mut txn = store.begin();
			let mut forgotten = Ok(());
			for (addr, _, _) in known.drain(most..) {
				forgotten = forgotten.and_then(|()| peers::forget(&mut txn, &addr));
			}
			forgotten
				.and_then(|()| txn.commit())
				.map_err(|err| main_log.failed(&of_store("Cannot write to"), err))?;
		}
		main_log.log_all_no_header(SPACER);
		self.log_config(&mut main_log, &id, known.len());
		main_log.log_all_no_header(SPACER);
		// Datagrams that come faster than the threads take them wait in
		// a buffer that the system keeps for the socket, and when that
		// is full they are lost there, unseen by the node. Its size is
		// not set here: it is what the system gives a socket, which
		// whoever runs the node may make larger. On Linux that is
		// `net.core.rmem_default`, which is 212,992 bytes unless set.
		let addr = self.config.listener;
		let listener = UdpSocket::bind(addr).map_err(|err| {
			main_log.failed(&format!("Cannot listen on udp {}", addr), err.into())
		})?;
		// The cookies of this run are good for this run alone.
		let secret =
			random::bytes().map_err(|err| main_log.failed("Cannot get random bytes", err))?;
		let peers = Peers::new(id, secret)
			.forget_after(self.config.peer_max_age)
			.with_limits(Limits {
				live: self.config.max_live_peers,
				outbound: self.config.max_outbound_peers,
				stored: most,
				unconfirmed: self.config.max_unconfirmed_peers,
				per_host: self.config.max_peers_per_host,
				per_network: self.config.max_peers_per_network,
			});
		peers.know(&known);
		peers.anchor(&anchors);
		let seeds: Vec<SocketAddr> = self
			.config
			.peers
			.iter()
			.copied()
			.map(message::canonical)
			.collect();
		peers.seed(&seeds);
		self.main_log = Some(main_log);
		Ok(Opened {
			listener,
			store,
			peers,
		})
	}

	/// Sets the threads of the server to work: one that writes to the
	/// store, and as many as the configuration says that wait on the
	/// listener, all on the one socket, so that a datagram that comes in
	/// goes to one of them, whichever is waiting. Then makes the node
	/// known to the peers of the configuration and to those of the store.
	/// When they are all at work, the node is ready, and says so.
	fn run(&self, opened: Opened) -> Result<Running, Error> {
		// The main log is there once the server is open.
		let Some(main) = &self.main_log else {
			return Err(Code::Fault.into());
		};
		let Opened {
			listener,
			store,
			peers,
		} = opened;
		let (listener, peers) = (Arc::new(listener), Arc::new(peers));
		let (stopped, results) = mpsc::channel();
		// No more wait to be written than the store is to have of peers,
		// and as many again for those it is to have no longer.
		let (updates, queue) = updates(
			self.config
				.max_stored_peers
				.saturating_mul(2)
				.max(MIN_PENDING),
		);
		// The store is the one thread's alone: the others send it what
		// is to be written, and do not wait for the disk.
		let log = || main.share();
		let (mut main_log, mut full_log) = (log()?, log()?);
		let store_path = self.data_path.join(STORE_FILE);
		let every = Duration::from_millis(self.config.peer_store_interval);
		start("writer", &stopped, log()?, move || {
			// What stops it is told of here, where it is known what it
			// was that could not be written to.
			write(store, queue, every, |told| full_log.log(&told)).map_err(|err| {
				let what = format!("Cannot write to the store '{}'", store_path.display());
				main_log.failed(&what, err)
			})
		})?;
		// And so is the request log another's: the threads that listen
		// hand it each request when it is done with, and do not wait.
		let (requests, queue) = request::channel(self.config.request_log_queue);
		let requests = requests.verbose(self.config.verbose_request_log);
		let request_log = Logger::logger(Config {
			path: self.config.request_log_path(&self.logs_path),
			max_age: self.config.request_log_max_age,
			max_size: self.config.request_log_max_size,
			// The one thread writes to it.
			sync: false,
		});
		// What it cannot write, it tells of in the main log.
		let mut main_log = log()?;
		start("request-log", &stopped, log()?, move || {
			queue.write(request_log, |told| main_log.log(&told));
			Ok(())
		})?;
		// And the log of statistics a third's, which wakes to write a
		// line of what the others have counted.
		let counted = Arc::new(Stats::default());
		let stat_log = Logger::logger(Config {
			path: self.config.stat_log_path(&self.logs_path),
			max_age: self.config.stat_log_max_age,
			max_size: self.config.stat_log_max_size,
			sync: false,
		});
		let (stat_stats, stat_peers) = (Arc::clone(&counted), Arc::clone(&peers));
		let mut main_log = log()?;
		start("stat-log", &stopped, log()?, move || {
			let gauges = || Gauges {
				peers: stat_peers.known_len() as u64,
				peers_live: stat_peers.len() as u64,
			};
			stats::write(stat_log, &stat_stats, gauges, |told| main_log.log(&told));
			Ok(())
		})?;
		let link = |name: String, thread: usize| -> Result<Listener, Error> {
			Ok(Listener {
				name,
				thread,
				stats: Arc::clone(&counted),
				peer_max_age: self.config.peer_max_age,
				requests: requests.clone(),
				socket: Arc::clone(&listener),
				peers: Arc::clone(&peers),
				updates: updates.clone(),
				// Each thread has a logger of its own to the main log.
				main_log: log()?,
				debug: self.config.debug,
			})
		};
		for thread in 0..self.config.threads {
			let listener = link(format!("thread {}", thread), thread)?;
			let name = format!("listener-{}", thread);
			start(&name, &stopped, log()?, move || listener.receive())?;
		}
		// One more keeps the time: every second it does what is to be
		// done every so often, and first of all, now, makes the node
		// known to the peers it was told of and to those of the store.
		let keeper = link(String::from("tick"), self.config.threads)?;
		start("tick", &stopped, log()?, move || {
			keeper.keep_time();
			Ok(())
		})?;
		log()?.log_all("Server is ready!");
		Ok((results, peers))
	}

	/// Each setting by its name, as it is written to the log: a path as it
	/// is used, not as it was given, and every string between quotes, so
	/// that a space or a newline in it can be seen.
	fn settings(&self, id: &Id, known: usize) -> Vec<(&'static str, String)> {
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
			(
				"request_log_queue",
				display::commas(c.request_log_queue as u64),
			),
			("listener", c.listener.to_string()),
			("threads", display::commas(c.threads as u64)),
			("peers", peers),
			// Those that the store has from the last time the node ran.
			("known_peers", display::commas(known as u64)),
			("peer_max_age", max_age(c.peer_max_age)),
			("peer_store_interval", display::age(c.peer_store_interval)),
			("max_live_peers", display::commas(c.max_live_peers as u64)),
			(
				"max_outbound_peers",
				display::commas(c.max_outbound_peers as u64),
			),
			(
				"max_stored_peers",
				display::commas(c.max_stored_peers as u64),
			),
			(
				"max_unconfirmed_peers",
				display::commas(c.max_unconfirmed_peers as u64),
			),
			(
				"max_peers_per_host",
				display::commas(c.max_peers_per_host as u64),
			),
			(
				"max_peers_per_network",
				display::commas(c.max_peers_per_network as u64),
			),
			("data_path", quoted(&self.data_path)),
			("no_mine", c.no_mine.to_string()),
		]
	}

	/// What is told, after the configuration, of each option that is
	/// set and is for finding faults only. One that is not set is not
	/// told of.
	fn warnings(&self) -> Vec<String> {
		let set = [
			("--debug", self.config.debug),
			("--verbose-request-log", self.config.verbose_request_log),
		];
		let warning = |flag: &str| {
			format!(
				"{}: {} set. Must not be set in a production environment.",
				WARNING, flag
			)
		};
		let set = set.iter().filter(|(_, set)| *set);
		set.map(|(flag, _)| warning(flag)).collect()
	}

	/// Writes the configuration to `log` and to the standard error, a
	/// setting to a line, with the values in one column.
	fn log_config(&self, log: &mut MainLog, id: &Id, known: usize) {
		let settings = self.settings(id, known);
		// The longest name and its colon set where the values begin.
		let width = settings
			.iter()
			.map(|(name, _)| name.len())
			.max()
			.unwrap_or(0)
			+ 1;
		for (name, value) in &settings {
			let name = format!("{}:", name);
			log.log_all(&format!("{:<width$} {}", name, value));
		}
		// The warnings are as they are, with no time before them. The
		// log has them plain: only the standard error has the colour.
		let colour = coloured(
			std::env::var_os("NO_COLOR"),
			std::io::stderr().is_terminal(),
		);
		for warning in self.warnings() {
			log.log_no_header(&warning);
			logger::to_stderr(&format!("{}\n", painted(&warning, colour)));
		}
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

/// What a warning begins with.
const WARNING: &str = "WARNING";

/// Whether what is written to the standard error is to have colour:
/// not where the environment has `NO_COLOR`, which is `no_color`, set to
/// anything, and not where the standard error is not a terminal, as
/// when it goes to a file.
fn coloured(no_color: Option<std::ffi::OsString>, terminal: bool) -> bool {
	terminal && no_color.is_none_or(|set| set.is_empty())
}

/// The warning `warning` as the standard error has it: with what it
/// begins with in red, where `colour` is set.
fn painted(warning: &str, colour: bool) -> String {
	match warning.strip_prefix(WARNING) {
		Some(rest) if colour => format!("\x1b[31m{}\x1b[0m{}", WARNING, rest),
		_ => String::from(warning),
	}
}

/// What the thread that writes does: puts in `store` what the other
/// threads send it, for as long as there are threads to send. All that
/// is waiting when it looks is written in one transaction, and it does
/// not look again until `every` has gone by: what is to be written
/// meanwhile waits, and is written together. It returns before there are
/// no more threads to send only on an error. `tell` is told when there
/// was no room for something to wait, and for how many.
fn write(
	mut store: Store,
	updates: Queue,
	every: Duration,
	mut tell: impl FnMut(String),
) -> Result<(), Error> {
	let mut from = Instant::now();
	while let Some((waiting, dropped)) = updates.take(from) {
		if dropped > 0 {
			tell(store_full_line(dropped));
		}
		let mut txn = store.begin();
		for update in waiting {
			match update {
				Update::Peer(addr, peer) => peers::save(&mut txn, &addr, &peer)?,
				Update::Forget(addr) => peers::forget(&mut txn, &addr)?,
				Update::Anchors(anchors) => peers::save_anchors(&mut txn, &anchors)?,
			}
		}
		txn.commit()?;
		from = Instant::now() + every;
	}
	Ok(())
}

/// The datagram that came, when `received` is what the socket gave to a
/// thread that waited on it: how long it is, and where it is from. There
/// is none where the wait ended with nothing that is a fault of the
/// socket, and is to be begun again.
fn came(received: io::Result<(usize, SocketAddr)>) -> Result<Option<(usize, SocketAddr)>, Error> {
	match received {
		Ok(received) => Ok(Some(received)),
		// Some systems tell here of a datagram that was sent and found
		// nobody there to take it. It is no fault of the socket, which
		// goes on as before.
		Err(err) if err.kind() == ErrorKind::ConnectionReset => Ok(None),
		// And a wait that the system broke off, for something else that
		// it had to tell the process of, is begun again.
		Err(err) if err.kind() == ErrorKind::Interrupted => Ok(None),
		Err(err) => Err(err.into()),
	}
}

/// What a thread has to take datagrams from the socket and to send them.
struct Listener {
	/// What the thread is called in the main log.
	name: String,
	/// The number of the thread, as the request log has it.
	thread: usize,
	socket: Arc<UdpSocket>,
	peers: Arc<Peers>,
	/// Where what is to be put in the store is sent.
	updates: Updates,
	/// Where each request is handed to be logged when it is done with.
	requests: Requests,
	/// Where what the thread does is counted.
	stats: Arc<Stats>,
	main_log: MainLog,
	/// How long it is since a peer was seen when it is forgotten: what
	/// is told of one that is.
	peer_max_age: u64,
	/// Whether each datagram that is received or sent is logged in the
	/// main log, and so on the standard error.
	debug: bool,
}

impl Listener {
	/// Waits on the socket for ever, and takes each datagram that comes.
	/// It returns only on an error, which it tells of first: it is
	/// here that it is known what could not be done.
	fn receive(mut self) -> Result<(), Error> {
		let mut datagram = [0u8; 65_535];
		loop {
			if let Err(err) = self.receive_one(&mut datagram) {
				let what = format!("{}: cannot receive", self.name);
				return Err(self.main_log.failed(&what, err));
			}
		}
	}

	/// Waits on the socket for one datagram, which is read into
	/// `datagram`, does what the message in it calls for, and hands the
	/// request that it was to the request log.
	fn receive_one(&mut self, datagram: &mut [u8]) -> Result<(), Error> {
		let Some((len, from)) = came(self.socket.recv_from(datagram))? else {
			return Ok(());
		};
		self.stats.packet();
		let from = message::canonical(from);
		let mut request = Request::new(self.thread, from, len);
		self.take(&mut request, &datagram[..len]);
		request.done();
		// The bytes are copied only where the log is to have them, and
		// after the time that the request took is taken.
		if self.requests.is_verbose() {
			request.data = Some(datagram[..len].to_vec());
		}
		// Counted whether or not there is room for it to be logged.
		self.stats.request(request.elapsed);
		self.requests.log(request);
		Ok(())
	}

	/// Does what the datagram `bytes` calls for, and notes on `request`,
	/// which is the request for it, what it was and what was done.
	fn take(&mut self, request: &mut Request, bytes: &[u8]) {
		let from = request.from;
		let message = match Message::decode(bytes) {
			Ok(message) => message,
			Err(why) => {
				request.kind = Err(why);
				let bytes = display::commas(bytes.len() as u64);
				self.log_debug(|| format!("{} bytes from {}: not a message: {}", bytes, from, why));
				return;
			}
		};
		request.kind = Ok(message.name());
		self.log_debug(|| format!("{} from {}", message.name(), from));
		let outcome = self.peers.handle(from, message, time::now());
		self.act(request, outcome);
	}

	/// Does what `outcome` says is to be done about the message that
	/// `request` is the request for, and notes on it what was done.
	fn act(&mut self, request: &mut Request, outcome: Outcome) {
		if let Some(confirmed) = outcome.confirmed {
			request.proved = Some(if confirmed.new {
				Proved::New
			} else {
				Proved::Seen
			});
			if confirmed.new {
				let id = display::hex(&confirmed.peer.id[..8]);
				let told = format!("Peer {} connected: node {}", confirmed.addr, id);
				self.main_log.log(&told);
			}
			// It is put in the store when it is new, and now and then
			// after. With no thread that writes, the node is stopping.
			if outcome.save {
				self.updates
					.send(Update::Peer(confirmed.addr, confirmed.peer));
			}
		}
		// One that came before may have had to make room for it among
		// the peers.
		if let Some((addr, peer)) = &outcome.dropped {
			let id = display::hex(&peer.id[..8]);
			let told = format!("Peer {} disconnected to make room: node {}", addr, id);
			self.main_log.log(&told);
		}
		// And one that is in the store, and has not answered for longer
		// than any other, may have to make room for it there.
		if let Some(addr) = outcome.forget {
			let told = format!("Peer {} forgotten: the store is full", addr);
			self.main_log.log(&told);
			self.updates.send(Update::Forget(addr));
		}
		for (to, message) in &outcome.send {
			if let Some(bytes) = self.send(*to, message) {
				request.replied(message.name(), bytes);
			}
		}
	}

	/// Sends `message` to the node at `to`, and returns how many bytes
	/// were sent. That it cannot be sent there is no error of this node:
	/// it is logged, where `debug` is set, and nothing is returned.
	fn send(&mut self, to: SocketAddr, message: &Message) -> Option<usize> {
		match self.socket.send_to(&message.encode(), to) {
			Ok(bytes) => {
				self.log_debug(|| format!("{} to {}", message.name(), to));
				Some(bytes)
			}
			Err(err) => {
				self.stats.send_error();
				self.log_debug(|| format!("{} to {} not sent: {}", message.name(), to, err));
				None
			}
		}
	}

	/// What the thread that keeps the time does: every second, for ever,
	/// what is to be done every so often.
	fn keep_time(mut self) {
		let started = Instant::now();
		loop {
			self.tick(time::now());
			// The next second from when the node began: one that was
			// missed, the work having taken too long, is passed over.
			let seconds = started.elapsed().as_secs() + 1;
			let next = started + Duration::from_secs(seconds);
			thread::sleep(next.saturating_duration_since(Instant::now()));
		}
	}

	/// Does what is to be done every so often, at the time `now`. All of
	/// it is quick, and none of it waits for the disk: what is to be
	/// written is handed to the thread that writes.
	fn tick(&mut self, now: u64) {
		// The peers: those that are due are tried, those that are quiet
		// are asked whether they are there, and those that have not been
		// for too long are peers no more.
		let tick = self.peers.tick(now);
		for (to, message) in &tick.send {
			self.send(*to, message);
		}
		for (addr, peer) in &tick.dropped {
			let id = display::hex(&peer.id[..8]);
			let told = format!("Peer {} disconnected: node {}", addr, id);
			self.main_log.log(&told);
		}
		// The anchors, when they are others than they were, are put in
		// the store.
		if let Some(anchors) = tick.anchors {
			self.updates.send(Update::Anchors(anchors));
		}
		// And those that were peers and have not been seen for too long
		// are forgotten: they are taken out of the store.
		for addr in &tick.forgotten {
			let age = display::age(self.peer_max_age);
			let told = format!("Peer {} forgotten: not seen for {}", addr, age);
			self.main_log.log(&told);
			self.updates.send(Update::Forget(*addr));
		}
		// The generator of random bytes has more from the system mixed
		// in, when it is time. It is no worse off for the system having
		// nothing to give, but it is told of.
		if let Err(e) = random::refresh(now) {
			let told = format!("Could not refresh the random generator: {}", e);
			self.main_log.log(&told);
		}
		// What else is to be done every so often goes here.
	}

	/// Where `debug` is set, writes the line that `text` makes to the
	/// main log, after the name of the thread.
	fn log_debug(&mut self, text: impl FnOnce() -> String) {
		if self.debug {
			let told = format!("{}: {}", self.name, text());
			self.main_log.log_all(&told);
		}
	}
}

#[cfg(test)]
mod test {
	use crate::config::NodeConfig;
	use crate::display;
	use crate::error::{Code, Error};
	use crate::logger::Config;
	use crate::message::Message;
	use crate::peers::{self, Outcome, Peer, Peers};
	use crate::request::{self, Request};
	use crate::server::{
		Listener, MainLog, Server, Update, came, coloured, painted, start, store_full_line,
		updates, write,
	};
	use crate::stats::Stats;
	use crate::store::Store;
	use std::fs;
	use std::io::ErrorKind;
	use std::net::{SocketAddr, UdpSocket};
	use std::path::{Path, PathBuf};
	use std::sync::Arc;
	use std::sync::atomic::Ordering;
	use std::sync::mpsc;
	use std::thread::{self, sleep};
	use std::time::{Duration, Instant};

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
		let dir = crate::testing::scratch(test);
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
		// The nodes of a test are all at the one address.
		config.max_peers_per_host = 8;
		// What is to be put in the store is, without waiting.
		config.peer_store_interval = 0;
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
		assert_eq!(opened.peers.known_len(), 0);
		assert!(opened.peers.is_empty());

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 29);
		// With the time, which is that of the line, and that it is UTC.
		let (header, told) = lines[0].split_once("] ").unwrap();
		assert_eq!(
			told.len(),
			"Server starting up at 2026-12-03 21:11:36 UTC.".len()
		);
		assert!(told.starts_with("Server starting up at 20"), "{}", told);
		assert!(told.ends_with(" UTC."), "{}", told);
		assert_eq!(told[22..38], header[1..17]);
		let id = display::hex(opened.peers.id());
		assert_eq!(id.len(), 64);
		// The first half of the id of the node is with the configuration.
		assert!(lines[2].ends_with(&format!("] node_id:               {}", &id[..32])));
		// It is not ready until its threads are at work.
		assert!(!s.contains("Server is ready!"));

		// The spacers have no header, and are a hundred dashes.
		assert_eq!(lines[1], "-".repeat(100));
		assert_eq!(lines[28], "-".repeat(100));

		// The values are in one column, set by the longest name, and the
		// strings are between quotes.
		let has = |text: String| lines.iter().any(|l| l.ends_with(&text));
		// Every option that the help message tells of is told of here,
		// by the name of its flag: but the two that only ask for
		// something to be printed, the two for finding faults, which are
		// told of only when set, and `--peer`, of which there are many.
		let help = crate::config::help();
		let flags = help.lines().filter_map(|line| line.strip_prefix("  --"));
		let flags: Vec<&str> = flags.filter_map(|f| f.split_whitespace().next()).collect();
		assert!(flags.len() > 20);
		for flag in flags {
			let name = match flag.trim_end_matches(',') {
				"help" | "version" | "debug" | "verbose-request-log" => continue,
				"peer" => String::from("peers"),
				flag => flag.replace('-', "_"),
			};
			let row = format!("] {}:", name);
			assert!(
				lines.iter().any(|l| l.contains(&row)),
				"{} is not logged",
				flag
			);
		}
		assert!(has(format!("] logs_path:             '{}'", dir.display())));
		assert!(has(format!(
			"] main_log:              '{}'",
			dir.join("main.log").display()
		)));
		assert!(has(format!(
			"] stat_log:              '{}'",
			dir.join("stat.log").display()
		)));
		assert!(has(format!(
			"] request_log:           '{}'",
			dir.join("request.log").display()
		)));
		assert!(has(format!(
			"] data_path:             '{}'",
			data.display()
		)));
		assert!(has(String::from("] main_log_max_age:      1 hr")));
		assert!(has(String::from("] main_log_max_size:     976.56 KiB")));
		assert!(has(String::from("] request_log_max_age:   none")));
		assert!(has(String::from("] request_log_max_size:  none")));
		assert!(has(String::from("] request_log_queue:     8,192")));
		assert!(has(String::from("] stat_log_max_age:      1 hr")));
		assert!(has(String::from("] stat_log_max_size:     1 MiB")));
		assert!(has(String::from("] no_mine:               true")));
		// The options for finding faults are told of only when set.
		assert!(!s.contains("WARNING"));
		assert!(!s.contains("] debug:"));
		assert!(!s.contains("] verbose_request_log:"));
		assert!(has(String::from("] threads:               3")));
		assert!(has(String::from("] peers:                 none")));
		assert!(has(String::from("] known_peers:           0")));
		assert!(has(String::from("] peer_max_age:          24 hr")));
		assert!(has(String::from("] peer_store_interval:   1 min")));
		assert!(has(String::from("] max_live_peers:        256")));
		assert!(has(String::from("] max_stored_peers:      4,096")));
		assert!(has(String::from("] max_unconfirmed_peers: 1,024")));
		assert!(has(String::from("] max_peers_per_host:    2")));
		assert!(has(String::from("] max_peers_per_network: 8")));
		assert!(has(String::from("] max_outbound_peers:    16")));
		// After a header of 26 bytes and a name padded to 22, with a space.
		for line in &lines[2..28] {
			assert_eq!(line.as_bytes()[48], b' ');
			assert_ne!(line.as_bytes()[49], b' ');
		}

		// The store is made, and the other logs are not yet.
		assert!(data.join("store").exists());
		assert!(!dir.join("stat.log").exists());
		assert!(!dir.join("request.log").exists());

		// The node has the same id when it is started again.
		drop(opened);
		let mut config = local();
		config.peers = vec![
			"10.0.0.1:3737".parse().unwrap(),
			"10.0.0.2:1".parse().unwrap(),
		];
		let mut again = Server::new(config, dir.clone(), data.clone());
		let opened = again.open().unwrap();
		assert_eq!(display::hex(opened.peers.id()), id);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			s.lines()
				.any(|l| l.ends_with("] peers:                 10.0.0.1:3737, 10.0.0.2:1"))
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
		// The error says why, as the system has it, and the log and
		// the standard error what it was that could not be done.
		assert!(matches!(r, Err(ref err) if matches!(err.code(), Code::Os(_))));
		assert!(second.main_log.is_none());
		let s = fs::read_to_string(other.join("main.log")).unwrap();
		let told = format!("] Cannot listen on udp {}: ", addr);
		assert_eq!(s.lines().filter(|line| line.contains(&told)).count(), 1);

		// Nor can a store that is open be opened by another node.
		let mut third = Server::new(local(), other.clone(), dir.clone());
		assert!(matches!(third.open(), Err(ref err) if err.code() == Code::StoreLocked));
		let s = fs::read_to_string(other.join("main.log")).unwrap();
		let told = format!(
			"] Cannot open the store '{}': in use",
			dir.join("store").display()
		);
		assert!(s.lines().any(|line| line.ends_with(&told)), "{}", s);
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
		let (updates, _queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 7"),
			thread: 7,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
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
			sought: false,
		};
		peers::save(&mut txn, &peer_addr, &known).unwrap();
		txn.commit().unwrap();
		drop(store);

		// No thread of the server runs: what its threads do is done here,
		// a step at a time, so that nothing is waited for.
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		assert_eq!(opened.peers.known_len(), 1);
		// It is not a peer until it answers.
		assert!(opened.peers.is_empty());
		let (mut listener, queue) = by_hand(&mut server, opened);
		let addr = listener.socket.local_addr().unwrap();
		let mut datagram = [0u8; 100];

		// The first tick tries it.
		let now = crate::time::now();
		listener.tick(now);
		let (len, from) = peer.recv_from(&mut datagram).unwrap();
		assert_eq!(from, addr);
		let Message::Hello { id, cookie } = Message::decode(&datagram[..len]).unwrap() else {
			panic!("not a HELLO");
		};
		assert_eq!(id, *listener.peers.id());
		// And it is not tried again in the same second.
		listener.tick(now + 500);

		// It answers, and is a peer; and is put in the store anew.
		let ack = Message::HelloAck {
			id: [5; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		peer.send_to(&ack.encode(), addr).unwrap();
		listener.receive_one(&mut [0u8; 100]).unwrap();
		let (len, _) = peer.recv_from(&mut datagram).unwrap();
		let get = Message::decode(&datagram[..len]).unwrap();
		assert!(matches!(get, Message::GetPeers { echo, .. } if echo == [0; 16]));
		assert_eq!(listener.peers.len(), 1);
		assert_eq!(listener.peers.peers()[0].0, peer_addr);
		assert_eq!(listener.peers.peers()[0].1.id, [5; 32]);
		assert!(matches!(&queue.now()[..], [Update::Peer(addr, _)] if *addr == peer_addr));
		assert_eq!(queue.now(), []);
		let _ = fs::remove_dir_all(&dir);
	}

	/// What the threads of `server` do, to be done by a test a step at a
	/// time, with no thread of the server running: a listener on the
	/// socket of `opened`, and what it hands to be put in the store.
	fn by_hand(server: &mut Server, opened: super::Opened) -> (Listener, super::Queue) {
		// Were a datagram lost, the test would fail and not wait for ever.
		let timeout = Some(Duration::from_secs(5));
		opened.listener.set_read_timeout(timeout).unwrap();
		let (updates, queue) = updates(100);
		let (requests, _) = request::channel(100);
		let listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			debug: false,
		};
		(listener, queue)
	}

	#[test]
	fn server_writes() {
		// What the threads that listen send to the thread that writes is
		// in the store when it is opened again.
		let dir = fresh("server_writes");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		// With room for every address that is sent of: the thread that
		// writes may not have taken any of them when the last is sent.
		let (updates, queue) = updates(1000);
		let writer =
			thread::spawn(move || write(store, queue, Duration::ZERO, |told| panic!("{}", told)));
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		for n in 0..100u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: n as u64,
				sought: false,
			};
			updates.send(Update::Peer(addr(n), peer));
		}
		// The last that is sent of a peer is what is kept of it.
		let seen = Peer {
			id: [7; 32],
			last_seen: 1000,
			sought: false,
		};
		updates.send(Update::Peer(addr(7), seen.clone()));
		// One that is forgotten is taken out; and it is no matter if it
		// was never there.
		updates.send(Update::Forget(addr(50)));
		updates.send(Update::Forget(addr(500)));
		// And the anchors are those that were last sent.
		updates.send(Update::Anchors(vec![addr(1)]));
		updates.send(Update::Anchors(vec![addr(2), addr(3)]));
		// With no thread left to send, it is done.
		drop(updates);
		writer.join().unwrap().unwrap();

		let store = Store::open(&path).unwrap();
		let stored = peers::load(&store).unwrap();
		assert_eq!(stored.len(), 99);
		assert_eq!(stored[7], (addr(7), seen));
		assert!(stored.iter().all(|(stored, _)| *stored != addr(50)));
		assert_eq!(stored[98].1.last_seen, 99);
		assert_eq!(peers::load_anchors(&store).unwrap(), [addr(2), addr(3)]);
		// The peers and the anchors, and the id of no node: this store
		// was never a server's.
		assert_eq!(store.verify().unwrap().keys, 100);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_updates() {
		// What waits to be put in the store is the last thing asked for
		// each address, however many times it is asked: so no more wait
		// than there are addresses, and of those no more than are let.
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = |seen: u64| Peer {
			id: [1; 32],
			last_seen: seen,
			sought: false,
		};
		let (updates, queue) = updates(3);
		for seen in 0..1000 {
			updates.send(Update::Peer(addr(1), peer(seen)));
		}
		updates.send(Update::Peer(addr(2), peer(5)));
		updates.send(Update::Forget(addr(2)));
		updates.send(Update::Forget(addr(3)));
		updates.send(Update::Peer(addr(3), peer(7)));
		// With three that wait there is room for no other address, but
		// there is for those three.
		updates.send(Update::Peer(addr(4), peer(8)));
		updates.send(Update::Forget(addr(5)));
		updates.send(Update::Peer(addr(1), peer(1000)));
		let (waiting, dropped) = queue.take(Instant::now()).unwrap();
		assert_eq!(
			waiting,
			[
				Update::Peer(addr(1), peer(1000)),
				Update::Forget(addr(2)),
				Update::Peer(addr(3), peer(7))
			]
		);
		assert_eq!(dropped, 2);
		assert_eq!(
			store_full_line(1234),
			"Store queue was full: 1,234 peer updates not stored"
		);
		// When they are taken there is room again, and nothing is told
		// of twice.
		updates.send(Update::Peer(addr(4), peer(8)));
		assert_eq!(
			queue.take(Instant::now()).unwrap(),
			(vec![Update::Peer(addr(4), peer(8))], 0)
		);
		assert_eq!(queue.now(), []);

		// The thread that writes waits for what is sent, from any of
		// those that send, and for as long as there is one of them.
		let other = updates.clone();
		let taker = thread::spawn(move || {
			let mut taken = Vec::new();
			while let Some((waiting, _)) = queue.take(Instant::now()) {
				taken.extend(waiting);
			}
			taken
		});
		other.send(Update::Forget(addr(9)));
		drop(updates);
		drop(other);
		assert_eq!(taker.join().unwrap(), [Update::Forget(addr(9))]);
	}

	#[test]
	fn server_writes_every() {
		// What is to be put in the store is, at once, the first time;
		// and then not again until the time that is set has gone by,
		// what is sent meanwhile being written together. When there is
		// no longer anything that sends, what waits is written at once.
		let dir = fresh("server_writes_every");
		let path = dir.join("store");
		let store = Store::open(&path).unwrap();
		let (updates, queue) = updates(100);
		let every = Duration::from_secs(600);
		let writer = thread::spawn(move || write(store, queue, every, |told| panic!("{}", told)));
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = |n: u16| Peer {
			id: [n as u8; 32],
			last_seen: n as u64,
			sought: false,
		};
		let pending = Arc::clone(&updates.0);
		let waits = || pending.waiting().by_addr.len();
		updates.send(Update::Peer(addr(1), peer(1)));
		assert!(wait(|| waits() == 0));
		// The rest wait: ten minutes have not gone by.
		for n in 2..=5 {
			updates.send(Update::Peer(addr(n), peer(n)));
		}
		sleep(Duration::from_millis(50));
		assert_eq!(waits(), 4);
		let started = Instant::now();
		drop(updates);
		writer.join().unwrap().unwrap();
		assert!(started.elapsed() < Duration::from_secs(60));
		let store = Store::open(&path).unwrap();
		assert_eq!(peers::load(&store).unwrap().len(), 5);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_writes_full() {
		// That there was no room is told of by the thread that writes,
		// and what there was room for is written.
		let dir = fresh("server_writes_full");
		fs::create_dir_all(&dir).unwrap();
		let store = Store::open(&dir.join("store")).unwrap();
		let (updates, queue) = updates(2);
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		for n in 0..10u16 {
			let peer = Peer {
				id: [n as u8; 32],
				last_seen: n as u64,
				sought: false,
			};
			updates.send(Update::Peer(addr(n), peer));
		}
		drop(updates);
		let mut told = Vec::new();
		write(store, queue, Duration::ZERO, |line| told.push(line)).unwrap();
		assert_eq!(told, ["Store queue was full: 8 peer updates not stored"]);
		let store = Store::open(&dir.join("store")).unwrap();
		let stored = peers::load(&store).unwrap();
		assert_eq!(stored.len(), 2);
		assert_eq!((stored[0].0, stored[1].0), (addr(0), addr(1)));
		let _ = fs::remove_dir_all(&dir);
	}

	/// The lines of the request log in `dir`, each without its header.
	fn requests(dir: &Path) -> Vec<String> {
		let s = fs::read_to_string(dir.join("request.log")).unwrap_or_default();
		s.lines()
			.filter_map(|line| line.split_once("] "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	#[test]
	fn server_thread_stops() {
		// A thread that stops, however it does, is known of where the
		// node waits for one to: with what it ended with, or, if it came
		// to a stop at what should never be, with that it is a fault.
		let dir = fresh("server_thread_stops");
		fs::create_dir_all(&dir).unwrap();
		let log = || {
			MainLog::new(Config {
				path: dir.join("main.log"),
				max_age: 0,
				max_size: 0,
				sync: true,
			})
		};
		let (stopped, results) = mpsc::channel();
		let wait = || results.recv_timeout(Duration::from_secs(5)).unwrap();
		start("ends", &stopped, log(), || Ok(())).unwrap();
		assert!(wait().is_ok());
		start("fails", &stopped, log(), || Err(Code::StoreCorrupt.into())).unwrap();
		assert_eq!(wait().unwrap_err().code(), Code::StoreCorrupt);
		// Neither of those is told of here: what failed tells of itself.
		assert_eq!(
			fs::read_to_string(dir.join("main.log")).unwrap_or_default(),
			""
		);

		start("faulty", &stopped, log(), || panic!("as a test of it")).unwrap();
		assert_eq!(wait().unwrap_err().code(), Code::Fault);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(
			s.ends_with("] The thread 'faulty' stopped: a fault in the program\n"),
			"{}",
			s
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_warnings() {
		// Each option for finding faults that is set is told of at the
		// end of the configuration, and in the place of a setting.
		let dir = fresh("server_warnings");
		fs::create_dir_all(&dir).unwrap();
		let warning = |flag: &str| {
			format!(
				"WARNING: {} set. Must not be set in a production environment.",
				flag
			)
		};
		let mut config = local();
		let server = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(server.warnings(), Vec::<String>::new());
		config.debug = true;
		let server = Server::new(config.clone(), dir.clone(), dir.clone());
		assert_eq!(server.warnings(), [warning("--debug")]);
		config.verbose_request_log = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let both = [warning("--debug"), warning("--verbose-request-log")];
		assert_eq!(server.warnings(), both);

		let _opened = server.open().unwrap();
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		// After the last of the settings, and before the line of dashes.
		assert!(lines[27].contains("] no_mine: "), "{}", s);
		// As they are, with no time before them, and with no colour.
		assert_eq!(lines[28], both[0]);
		assert_eq!(lines[29], both[1]);
		assert!(!s.contains('\x1b'));

		// On the standard error the first word is red, unless colour
		// is not wanted or it is not a terminal.
		assert_eq!(
			painted(&both[0], true),
			"\x1b[31mWARNING\x1b[0m: --debug set. Must not be set in a production environment."
		);
		assert_eq!(painted(&both[0], false), both[0]);
		assert_eq!(painted("other", true), "other");
		assert!(coloured(None, true));
		assert!(coloured(Some("".into()), true));
		assert!(!coloured(Some("1".into()), true));
		assert!(!coloured(None, false));
		assert!(!coloured(Some("1".into()), false));
		assert_eq!(lines[30], "-".repeat(100));
		assert!(!s.contains("] debug:"));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_verbose_request_log() {
		// Where it is asked for, each line of the request log ends with
		// the bytes of the datagram, whether it is a message or not.
		let dir = fresh("server_verbose_request_log");
		fs::create_dir_all(&dir).unwrap();
		let mut config = local();
		config.verbose_request_log = true;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (_stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();

		sender.send_to(b"hello", addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 1));
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		sender.send_to(&hello.encode(), addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 2));
		let lines = requests(&dir);
		assert!(lines[0].ends_with(" data=68656c6c6f"), "{}", lines[0]);
		let data = format!(" data={}", display::hex(&hello.encode()));
		assert!(lines[1].ends_with(&data), "{}", lines[1]);
		assert!(
			lines[1].contains(" HELLO 70 -> HELLO_ACK 70 "),
			"{}",
			lines[1]
		);

		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let warning =
			"\nWARNING: --verbose-request-log set. Must not be set in a production environment.\n";
		assert!(s.contains(warning), "{}", s);
		assert!(!s.contains("--debug set"), "{}", s);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_request_log() {
		// Every datagram that comes in is a line of the request log,
		// whether it is a message or not, and with no `debug`.
		let dir = fresh("server_request_log");
		let (_server, running, addr) = node(&dir, &[]);
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender
			.set_read_timeout(Some(Duration::from_secs(5)))
			.unwrap();
		let from = sender.local_addr().unwrap();
		let mut datagram = [0u8; 100];

		sender.send_to(b"hello", addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 1));
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		sender.send_to(&hello.encode(), addr).unwrap();
		let (len, _) = sender.recv_from(&mut datagram).unwrap();
		let Message::HelloAck { cookie, .. } = Message::decode(&datagram[..len]).unwrap() else {
			panic!("not a HELLO_ACK");
		};
		assert!(wait(|| requests(&dir).len() == 2));
		let get = Message::GetPeers {
			id: [9; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		// One at a time: two threads listen, and the lines are in the
		// order that the requests were done with.
		sender.send_to(&get.encode(), addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 3));
		sender.send_to(&get.encode(), addr).unwrap();
		assert!(wait(|| requests(&dir).len() == 4));
		assert_eq!(running.peers.len(), 1);

		// `127.0.0.1:40000 HELLO 70 -> HELLO_ACK 70 12us thread=0`, but
		// for the time it took and the thread that took it.
		let lines: Vec<String> = requests(&dir)
			.iter()
			.map(|line| {
				let (before, after) = line.split_once("us thread=").unwrap();
				let (before, micros) = before.rsplit_once(' ').unwrap();
				assert!(micros.replace(',', "").parse::<u64>().is_ok(), "{}", line);
				let (thread, after) = after.split_at(1);
				assert!(thread.parse::<usize>().unwrap() < 2, "{}", line);
				format!("{}{}", before, after)
			})
			.collect();
		assert_eq!(
			lines,
			[
				format!("{} invalid(too short) 5 -> none", from),
				format!("{} HELLO 70 -> HELLO_ACK 70", from),
				format!("{} GET_PEERS 70 -> PEERS 23 peer=new", from),
				format!("{} GET_PEERS 70 -> PEERS 23 peer=seen", from),
			]
		);
		// None of it is in the main log.
		assert!(datagrams(&dir.join("main.log")).is_empty());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_main_log_fails() {
		// A main log that cannot be written does not stop the node, nor
		// keep it from starting.
		let dir = fresh("server_main_log_fails");
		let logs = dir.join("missing");
		let config = Config {
			path: logs.join("main.log"),
			max_age: 0,
			max_size: 0,
			sync: true,
		};
		let mut log = MainLog::new(config);
		let mut shared = log.share().unwrap();
		assert!(!log.failing.load(Ordering::Relaxed));
		log.log("lost");
		log.log_all_no_header("lost");
		// That it could not be written is known to all that share it.
		assert!(shared.failing.load(Ordering::Relaxed));
		shared.log("lost");
		assert!(!logs.exists());
		// Once it can be, it is.
		fs::create_dir_all(&logs).unwrap();
		shared.log("kept");
		assert!(!log.failing.load(Ordering::Relaxed));
		log.log_all_no_header("and this");
		let s = fs::read_to_string(logs.join("main.log")).unwrap();
		let lines: Vec<&str> = s.lines().collect();
		assert_eq!(lines.len(), 2);
		assert!(lines[0].ends_with("] kept"));
		assert_eq!(lines[1], "and this");

		// A server whose main log has no directory to be in starts, and
		// answers.
		let mut config = local();
		config.main_log = Some(dir.join("nowhere").join("main.log"));
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender
			.set_read_timeout(Some(Duration::from_secs(5)))
			.unwrap();
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		let mut datagram = [0u8; 100];
		for _ in 0..3 {
			sender.send_to(&hello.encode(), addr).unwrap();
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			assert_eq!(
				Message::decode(&datagram[..len]).unwrap().name(),
				"HELLO_ACK"
			);
		}
		assert!(stopped.try_recv().is_err());
		assert!(!dir.join("nowhere").exists());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_request_log_fails() {
		// A request log that cannot be written does not stop the node:
		// it is told of in the main log, once, and requests are answered.
		let dir = fresh("server_request_log_fails");
		let mut config = local();
		config.request_log = Some(dir.join("nowhere").join("request.log"));
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, _peers) = server.run(opened).unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender
			.set_read_timeout(Some(Duration::from_secs(5)))
			.unwrap();
		let hello = Message::Hello {
			id: [9; 32],
			cookie: [8; 16],
		};
		let mut datagram = [0u8; 100];
		for _ in 0..5 {
			sender.send_to(&hello.encode(), addr).unwrap();
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			assert_eq!(
				Message::decode(&datagram[..len]).unwrap().name(),
				"HELLO_ACK"
			);
		}
		let told = |text: &str| {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			s.lines().filter(|line| line.contains(text)).count()
		};
		assert!(wait(|| told("] Request log cannot be written: ") == 1));
		// The node said that it was ready when its threads were at work,
		// once, and after all that it wrote as it opened.
		assert_eq!(told("] Server is ready!"), 1);

		// When it can be written, that is told of too.
		fs::create_dir_all(dir.join("nowhere")).unwrap();
		// A log that could not be written is tried no more than once a
		// second, so requests are sent until one is logged. How many
		// were not logged is as it happened to be: the thread that
		// writes the log is not waited for.
		assert!(wait(|| {
			sender.send_to(&hello.encode(), addr).unwrap();
			told("] Request log is written again") == 1
		}));
		assert_eq!(told("] Request log cannot be written: "), 1);
		assert!(stopped.try_recv().is_err());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stat_log() {
		// A node that runs has a log of statistics, which begins with
		// the names of the columns and a line for what there is so far.
		let dir = fresh("server_stat_log");
		let (_server, _running, _addr) = node(&dir, &["127.0.0.1:9".parse().unwrap()]);
		let log = dir.join("stat.log");
		let lines = || -> Vec<String> {
			let s = fs::read_to_string(&log).unwrap_or_default();
			s.lines().map(String::from).collect()
		};
		assert!(wait(|| lines().len() == 3));
		let lines = lines();
		assert_eq!(
			lines[0],
			"Uptime: 0:00:00           Requests___Packets____AvgLatency(us)_Peers_PeersLive_SendErrors"
		);
		// Nothing has come in.
		assert!(lines[1].starts_with('['));
		let values: Vec<&str> = lines[1][26..].split_whitespace().collect();
		assert_eq!(values.len(), 6);
		assert_eq!(values[..3], ["0", "0", "-"]);
		// The one it was told of is known of, and has not answered; and
		// nothing has failed to be sent.
		assert_eq!(values[3..], ["1", "0", "0"]);
		assert_eq!(lines[2], "-".repeat(89));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_counts() {
		// Each datagram that is taken is counted, and how long it took.
		let dir = fresh("server_counts");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		opened
			.listener
			.set_read_timeout(Some(Duration::from_secs(5)))
			.unwrap();
		let (updates, _queue) = updates(100);
		// With room for one request to wait to be logged.
		let (requests, _requests_queue) = request::channel(1);
		let stats = Arc::new(Stats::default());
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::clone(&stats),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			debug: false,
		};
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		let mut datagram = [0u8; 100];
		for _ in 0..10 {
			sender.send_to(b"hello", addr).unwrap();
			listener.receive_one(&mut datagram).unwrap();
		}
		// All ten, though nine of them were not logged.
		let counts = stats.counts();
		assert_eq!((counts.packets, counts.requests), (10, 10));
		assert!(counts.latency < 5_000_000);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_tick() {
		// What the thread that keeps the time does each second, done
		// here at times of the test's own choosing: a peer that the node
		// is told of is tried, and when it has answered and then gone
		// quiet, is asked whether it is there, and at last given up.
		let dir = fresh("server_tick");
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let timeout = Some(Duration::from_secs(5));
		peer.set_read_timeout(timeout).unwrap();
		let peer_addr = peer.local_addr().unwrap();
		let mut config = local();
		config.peers = vec![peer_addr];
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		opened.listener.set_read_timeout(timeout).unwrap();
		let (updates, queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("tick"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			debug: false,
		};
		let mut datagram = [0u8; 100];
		let mut received = |peer: &UdpSocket| {
			let (len, _) = peer.recv_from(&mut datagram).unwrap();
			Message::decode(&datagram[..len]).unwrap()
		};

		// The first tick tries it, and it answers.
		let start = crate::time::now();
		listener.tick(start);
		let Message::Hello { cookie, .. } = received(&peer) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [5; 32],
			echo: cookie,
			cookie: [0; 16],
		};
		peer.send_to(&ack.encode(), listener.socket.local_addr().unwrap())
			.unwrap();
		let mut taken = [0u8; 100];
		listener.receive_one(&mut taken).unwrap();
		assert_eq!(received(&peer).name(), "GET_PEERS");
		assert_eq!(listener.peers.len(), 1);
		// A new peer is handed to the thread that writes.
		assert!(matches!(&queue.now()[..], [Update::Peer(addr, _)] if *addr == peer_addr));

		// Nothing more is sent until it has been quiet for a while. Then
		// it is sent PING three times, and answers none of them. How long
		// it has been quiet is counted from when its answer was taken,
		// which is a little after the tick that tried it.
		let start = listener.peers.peers()[0].1.last_seen;
		peer.set_nonblocking(true).unwrap();
		for second in 1..30 {
			listener.tick(start + second * 1000);
		}
		assert!(peer.recv_from(&mut taken).is_err());
		peer.set_nonblocking(false).unwrap();
		for second in [30, 50, 70] {
			listener.tick(start + second * 1000);
			assert_eq!(received(&peer).name(), "PING");
		}
		assert_eq!(listener.peers.len(), 1);
		listener.tick(start + 90_000);
		assert_eq!(listener.peers.len(), 0);
		// It is known of still, and is tried again.
		assert_eq!(listener.peers.known_len(), 1);
		listener.tick(start + 92_000);
		assert_eq!(received(&peer).name(), "HELLO");

		// Its coming and its going are in the main log.
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let told: Vec<&str> = s
			.lines()
			.filter_map(|line| line.split_once("] Peer "))
			.map(|(_, rest)| rest)
			.collect();
		assert_eq!(
			told,
			[
				format!("{} connected: node 0505050505050505", peer_addr),
				format!("{} disconnected: node 0505050505050505", peer_addr),
			]
		);
		// And nothing more was handed to be written.
		assert_eq!(queue.now(), []);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stops() {
		// What the node stops with when a thread of it has: the error of
		// the thread, which the thread has told of, or, if it stopped
		// with none, that it is a fault, which is told of here.
		let dir = fresh("server_stops");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		// Before the server is open there is no log to tell in.
		let err = server.failed("Nothing", Code::StoreCorrupt.into());
		assert_eq!(err.code(), Code::StoreCorrupt);
		assert!(!dir.join("main.log").exists());
		// Nor can it run: it is to be opened first.
		let other = dir.join("other");
		fs::create_dir_all(&other).unwrap();
		let opened = Server::new(local(), other.clone(), other).open().unwrap();
		assert_eq!(server.run(opened).err().unwrap().code(), Code::Fault);

		let _opened = server.open().unwrap();
		let told = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			let stopped = "] A thread of the server stopped: a fault in the program";
			s.lines().filter(|line| line.ends_with(stopped)).count()
		};
		let err = server.stopped(Ok(Err(Code::StoreCorrupt.into())));
		assert_eq!((err.code(), told()), (Code::StoreCorrupt, 0));
		let err = server.stopped(Ok(Ok(())));
		assert_eq!((err.code(), told()), (Code::Fault, 1));
		// All the threads are gone, and none said why.
		let (sender, results) = mpsc::channel();
		drop(sender);
		let err = server.stopped(results.recv());
		assert_eq!((err.code(), told()), (Code::Fault, 2));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_starts() {
		// A node that cannot be opened does not start, and says why.
		let dir = fresh("server_starts");
		let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
		let mut config = local();
		config.listener = taken.local_addr().unwrap();
		let mut server = Server::new(config, dir.clone(), dir.clone());
		assert!(server.start().is_err());
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let cannot = format!("] Cannot listen on udp {}: ", config_addr(&taken));
		assert!(s.contains(&cannot), "{}", s);
		assert!(!s.contains("Server is ready!"));

		// One that can be runs until a thread of it stops, which none
		// does here: it is left to run.
		let dir = fresh("server_starts_runs");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		thread::spawn(move || server.start());
		let ready = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap_or_default();
			s.contains("] Server is ready!")
		};
		assert!(wait(ready));
		let _ = fs::remove_dir_all(&dir);
	}

	/// The address of `socket`.
	fn config_addr(socket: &UdpSocket) -> SocketAddr {
		socket.local_addr().unwrap()
	}

	#[test]
	fn server_came() {
		// A wait on the socket that ends with no datagram, and with no
		// fault of the socket, is begun again. Any other error stops
		// the thread.
		let from: SocketAddr = "10.1.2.3:4".parse().unwrap();
		assert_eq!(came(Ok((5, from))).unwrap(), Some((5, from)));
		for kind in [ErrorKind::ConnectionReset, ErrorKind::Interrupted] {
			assert_eq!(came(Err(kind.into())).unwrap(), None);
		}
		let err = came(Err(ErrorKind::PermissionDenied.into())).unwrap_err();
		assert_eq!(err.code(), Code::PermissionDenied);
	}

	/// The lines of the main log in `dir` that tell of a peer, each from
	/// the address of the peer on.
	fn of_peers(dir: &Path) -> Vec<String> {
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		s.lines()
			.filter_map(|line| line.split_once("] Peer "))
			.map(|(_, rest)| String::from(rest))
			.collect()
	}

	#[test]
	fn server_acts() {
		// A peer that had to make room for the one that came, and an
		// address that had to make room for it in the store, are told
		// of, and the address is taken out of the store.
		let dir = fresh("server_acts");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, queue) = by_hand(&mut server, opened);
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let peer = Peer {
			id: [7; 32],
			last_seen: 1000,
			sought: false,
		};
		let outcome = Outcome {
			dropped: Some((addr(1), peer)),
			forget: Some(addr(2)),
			..Outcome::default()
		};
		let mut request = Request::new(0, addr(3), 70);
		listener.act(&mut request, outcome);
		assert_eq!(
			of_peers(&dir),
			[
				"10.0.0.1:1 disconnected to make room: node 0707070707070707",
				"10.0.0.1:2 forgotten: the store is full",
			]
		);
		assert_eq!(queue.now(), [Update::Forget(addr(2))]);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_forgets() {
		// An address that the store has, and that has not been seen for
		// too long, is forgotten: it is told of, and taken out of the
		// store.
		let dir = fresh("server_forgets");
		let addr: SocketAddr = "10.0.0.1:1".parse().unwrap();
		let now = crate::time::now();
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		let peer = Peer {
			id: [7; 32],
			last_seen: now,
			sought: false,
		};
		peers::save(&mut txn, &addr, &peer).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, queue) = by_hand(&mut server, opened);
		assert_eq!(listener.peers.known_len(), 1);
		listener.tick(now + 1000);
		assert_eq!(of_peers(&dir), Vec::<String>::new());
		// A hundred years on, when it has been tried as often as any is
		// and has not answered.
		let later = now + 100 * 365 * 86_400_000;
		for second in 0..3600 {
			listener.tick(later + second * 1000);
			if listener.peers.known_len() == 0 {
				break;
			}
		}
		assert_eq!(listener.peers.known_len(), 0);
		let told = of_peers(&dir);
		assert_eq!(told.len(), 1, "{:?}", told);
		assert!(told[0].starts_with("10.0.0.1:1 forgotten: not seen for "));
		assert!(queue.now().contains(&Update::Forget(addr)));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_send_fails() {
		// A message that cannot be sent is counted, and the node goes
		// on: a socket of IPv4 cannot send to an address of IPv6.
		let dir = fresh("server_send_fails");
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let (mut listener, _queue) = by_hand(&mut server, opened);
		listener.debug = true;
		let message = Message::HelloAck {
			id: [5; 32],
			echo: [1; 16],
			cookie: [2; 16],
		};
		let nowhere: SocketAddr = "[::1]:9".parse().unwrap();
		assert_eq!(listener.send(nowhere, &message), None);
		assert_eq!(listener.stats.counts().send_errors, 1);
		let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
		let sent = listener.send(peer.local_addr().unwrap(), &message);
		assert_eq!(sent, Some(message.encode().len()));
		assert_eq!(listener.stats.counts().send_errors, 1);
		// With `debug` set, each is in the main log.
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let not_sent = "] thread 0: HELLO_ACK to [::1]:9 not sent: ";
		assert_eq!(s.lines().filter(|l| l.contains(not_sent)).count(), 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_main_log_not_rotated() {
		// A main log that cannot be put aside is written all the same,
		// and is not one that cannot be written.
		let dir = fresh("server_main_log_not_rotated");
		let mut log = MainLog::new(Config {
			path: dir.join("main.log"),
			max_age: 0,
			max_size: 10,
			sync: true,
		});
		log.log("one");
		// The file is taken away, so that there is none to put aside.
		fs::rename(dir.join("main.log"), dir.join("away")).unwrap();
		log.log("two");
		assert!(!log.failing.load(Ordering::Relaxed));
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(s.ends_with("] two\n"), "{}", s);
		assert_eq!(s.lines().count(), 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_store_unusable() {
		// A store that cannot be opened keeps the node from starting,
		// and it is told what could not be opened, and why.
		let dir = fresh("server_store_unusable");
		fs::write(dir.join("store"), vec![7; 20_000]).unwrap();
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		let err = server.start().unwrap_err();
		assert_eq!(err.code(), Code::StoreCorrupt);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let cannot = format!(
			"] Cannot open the store '{}': ",
			dir.join("store").display()
		);
		assert!(s.lines().last().unwrap().contains(&cannot), "{}", s);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stat_log_fails() {
		// A log of statistics that cannot be written does not stop the
		// node: it is told of in the main log.
		let dir = fresh("server_stat_log_fails");
		let mut config = local();
		config.stat_log = Some(dir.join("missing").join("stat.log"));
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let told = || {
			let s = fs::read_to_string(dir.join("main.log")).unwrap();
			s.contains("] Stat log cannot be written: ")
		};
		assert!(wait(told));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_stored_peers_trimmed() {
		// A store with more peers than it is to have, as when that is
		// set lower than it was, is left with those seen last.
		let dir = fresh("server_stored_peers_trimmed");
		let addr = |n: u16| -> SocketAddr { format!("10.0.0.1:{}", n).parse().unwrap() };
		let mut store = Store::open(&dir.join("store")).unwrap();
		let mut txn = store.begin();
		for n in 1..=10u16 {
			let peer = Peer {
				id: [n as u8; 32],
				// The odd ones later than the even.
				last_seen: 1000 + (n as u64 % 2) * 100 + n as u64,
				sought: false,
			};
			peers::save(&mut txn, &addr(n), &peer).unwrap();
		}
		txn.commit().unwrap();
		drop(store);

		let mut config = local();
		config.max_stored_peers = 4;
		config.max_live_peers = 3;
		let mut server = Server::new(config, dir.clone(), dir.clone());
		let opened = server.open().unwrap();
		assert_eq!(opened.peers.known_len(), 4);
		let stored = peers::load(&opened.store).unwrap();
		let mut ports: Vec<u16> = stored.iter().map(|(addr, _)| addr.port()).collect();
		ports.sort();
		assert_eq!(ports, [3, 5, 7, 9]);
		let s = fs::read_to_string(dir.join("main.log")).unwrap();
		let has = |text: &str| s.lines().any(|l| l.ends_with(text));
		assert!(has("] known_peers:           4"));
		assert!(has("] max_live_peers:        3"));
		assert!(has("] max_stored_peers:      4"));
		let _ = fs::remove_dir_all(&dir);
	}
}
