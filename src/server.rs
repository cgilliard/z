use crate::body;
use crate::chain::{self, Chain, Network, Proofs};
use crate::chained::{Prover, Setup};
use crate::config::NodeConfig;
use crate::display;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::logger::{self, Config, Logger};
use crate::message::{self, Cookie, Id, Message};
use crate::outputs::Outputs;
use crate::payment::{MEMO, Output, Transaction};
use crate::peers::{self, Limits, Outcome, Peer, Peers};
use crate::pool::{self, Pool};
use crate::random;
use crate::request::{self, Proved, Request, Requests};
use crate::stats::{self, Gauges, Stats};
use crate::store::Store;
use crate::sync::{self, Keep, Sync};
use crate::table::{self, Table};
use crate::target::{Schedule, Target};
use crate::time::{self, Moment};
use crate::work::{self, Params};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::net::{SocketAddr, UdpSocket};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// The fewest addresses that may wait to be put in the store, however
/// few peers the store is to have.
const MIN_PENDING: usize = 1024;

/// The line of dashes that sets the configuration apart in the main log.
const SPACER: &str = "----------------------------------------------------------------------------------------------------";

/// The name of the file of the store, in the directory of the data.
const STORE_FILE: &str = "store";
/// The file, beside the store, that the names of the chain's programs
/// are kept in: and what it is called while it is being written.
const SETUP_FILE: &str = "setup";
const SETUP_BESIDE: &str = "new";

/// What the first header of the node's network holds for its miner's
/// bytes: there is one network yet, which is for trying the node out.
const NETWORK: [u8; 32] = *b"tabminer: a network for trying..";

/// How many nonces the miner tries before it looks whether the chain
/// has another last block, and how long it searches for one block
/// before it makes another, with a later time.
const TRIES_AT_ONCE: u64 = 4;
/// And with its table, which is hundreds of times as quick.
const TRIES_BY_TABLE: u64 = 1 << 10;
/// The work of the node's network: the chain's. Where this crate is
/// built for its own tests, which are not built to be quick, it is
/// work that is: the chain's cache alone is some millions of
/// compressions to make, and every node makes it to know its first
/// header.
const WORK: Params = match cfg!(test) {
	false => Params::MAIN,
	true => Params {
		steps: 2,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	},
};

/// How many items of a table that is read are made again, to see that
/// it is one ([`Table::sound`]).
const TABLE_LOOKS: u64 = 64;
/// How often it is told of how far a table that is being made has
/// come.
const TABLE_TOLD: Duration = Duration::from_secs(10);
const MINE_FOR: Duration = Duration::from_secs(30);

/// How many inputs the blocks that this node mines have at the most,
/// so that the proof of one is soon made, and how many bytes of a
/// block's body are left for the transaction that pays the miner. This
/// is the miner's own choice, and no rule of what a block may be.
const INPUTS_AT_ONCE: usize = 32;
const REWARD_ROOM: usize = 1024;

/// The directory, in that of the data, that transactions are put in to
/// be taken by the node, and what the name of a file of them ends
/// with ([`body::encode`]).
pub const SUBMIT_DIR: &str = "submit";
pub const SUBMIT_ENDING: &str = "tx";

/// The chain, and what the node does about the chain's messages: which
/// the threads of the node share, one at a time.
pub(crate) struct Chained {
	pub(crate) chain: Chain,
	pub(crate) sync: Sync,
	/// The transactions that are in no block yet.
	pub(crate) pool: Pool,
	/// Whether the miner is to go on.
	pub(crate) mining: bool,
}

/// The chain as the threads share it.
type Shared = Arc<Mutex<Chained>>;

/// Who makes and checks the proofs of the chain ([`Prover`]), made
/// when it is first wanted, which is as the node starts
/// ([`Proofs::ready`]): the names of its programs take some seconds to
/// make, which a node that is started does not wait for. They are
/// made once, and kept in a file beside the store ([`SETUP_FILE`]).
struct Later {
	work: Params,
	/// The file that the names are kept in: none, if they are not
	/// kept.
	kept: Option<PathBuf>,
	/// Where it is told of what was read, or made.
	log: Mutex<Option<MainLog>>,
	made: OnceLock<Prover>,
}

impl Later {
	fn new(work: Params, kept: Option<PathBuf>, log: Option<MainLog>) -> Self {
		Self {
			work,
			kept,
			log: Mutex::new(log),
			made: OnceLock::new(),
		}
	}

	fn prover(&self) -> &Prover {
		self.made.get_or_init(|| {
			let began = Instant::now();
			let of = setup_of(&self.work);
			let make = || Prover::new(&self.work).names();
			let (names, how) = names_kept(self.kept.as_deref(), of, make);
			let prover = Prover::kept(&self.work, &names);
			let prover = prover.unwrap_or_else(|| Prover::new(&self.work));
			let mut told = match &how {
				Kept::Read => String::from("Setup read: the names of the chain's programs"),
				_ => format!(
					"Setup made in {:.1} s: the names of the chain's programs",
					began.elapsed().as_secs_f64()
				),
			};
			let path = || {
				self.kept
					.as_deref()
					.map_or(String::new(), |path| path.display().to_string())
			};
			match &how {
				Kept::Read | Kept::Written => told += &format!(", kept in '{}'", path()),
				Kept::NotWritten(err) => told += &format!(", not kept in '{}': {}", path(), err),
				Kept::Nowhere => told += ", not kept",
			}
			let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
			if let Some(log) = log.as_mut() {
				log.log(&told);
			}
			prover
		})
	}
}

/// What became of the names of the chain's programs, as a node was
/// made ready ([`names_kept`]).
#[derive(Debug, PartialEq, Eq)]
enum Kept {
	/// They were read from the file.
	Read,
	/// They were made, and written to the file.
	Written,
	/// They were made, and could not be written: why.
	NotWritten(String),
	/// They were made, and there is nowhere to keep them, or nothing
	/// to keep them under.
	Nowhere,
}

/// What the names of the programs of a chain whose work is of the kind
/// `work` are kept under: the hash of this program itself, as it is
/// run, with what the work goes by. The names are made from the
/// circuits and from the code that compiles them, which are all in
/// the program: so names that another build kept are not used by this
/// one, whatever it was that changed, and those that this build kept
/// are its own. There is none if the program cannot be read: the
/// names are then made each time.
fn setup_of(work: &Params) -> Option<Digest> {
	let program = fs::read(env::current_exe().ok()?).ok()?;
	Some(setup_under(&program, work))
}

/// The same, of the program whose bytes are `program`.
fn setup_under(program: &[u8], work: &Params) -> Digest {
	let work = [
		work.steps,
		work.reads,
		work.log_items,
		work.log_most,
		work.epoch,
		work.log_cache,
	];
	let work: Vec<u8> = work.iter().flat_map(|word| word.to_le_bytes()).collect();
	let program = hash_in(Domain::Setup, &[program]);
	hash_in(Domain::Setup, &[&program, &work])
}

/// The names of a chain's programs: those that the file `path` has, if
/// they were kept under `of`; and otherwise those that `make` makes,
/// which are then written there, under `of`. The file is written
/// beside itself and then put in its place, so that it is never there
/// in part. What became of them is given with them.
fn names_kept(
	path: Option<&Path>,
	of: Option<Digest>,
	make: impl FnOnce() -> Vec<[Digest; 3]>,
) -> (Vec<[Digest; 3]>, Kept) {
	let (Some(path), Some(of)) = (path, of) else {
		return (make(), Kept::Nowhere);
	};
	let read = fs::read(path)
		.ok()
		.and_then(|bytes| Setup::from_bytes(&bytes));
	if let Some(setup) = read.filter(|setup| setup.of == of) {
		return (setup.names, Kept::Read);
	}
	let setup = Setup { of, names: make() };
	let beside = path.with_extension(SETUP_BESIDE);
	let written = fs::write(&beside, setup.to_bytes()).and_then(|()| fs::rename(&beside, path));
	match written {
		Ok(()) => (setup.names, Kept::Written),
		Err(err) => (setup.names, Kept::NotWritten(err.to_string())),
	}
}

impl Proofs for Later {
	fn make(
		&self,
		outputs: &Outputs,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		self.prover().make(outputs, before, body, was)
	}

	fn check(
		&self,
		outputs: &Outputs,
		before: &Header,
		header: &Header,
		body: &[Transaction],
		proof: &[u8],
	) -> bool {
		self.prover().check(outputs, before, header, body, proof)
	}

	fn ready(&self) {
		self.prover();
	}
}

/// The chain, with no other thread at it meanwhile. What a thread died
/// with the lock of is as it was left.
fn chained(shared: &Shared) -> MutexGuard<'_, Chained> {
	shared.lock().unwrap_or_else(PoisonError::into_inner)
}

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
	/// The network that the node is of, if it is another than the
	/// configuration says: a test's own. And who makes and checks the
	/// proofs of its blocks, likewise.
	network: Option<Network>,
	proofs: Option<Arc<dyn Proofs>>,
	/// The chain, once the server runs.
	chain: OnceLock<Shared>,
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
	/// The chain, as the store has it.
	chain: Chain,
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
	/// What is to be kept of the chain, in the order that it came: of
	/// which nothing is left out, and nothing waits for its time.
	kept: Vec<Keep>,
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

impl Updates {
	/// Asks for `keep` to be done to what the store has of the chain:
	/// after all that was asked before it, and without fail.
	fn keep(&self, keep: Keep) {
		self.0.waiting().kept.push(keep);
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
			// What is of the chain does not wait for the time.
			let chain = !waiting.kept.is_empty();
			let any = !waiting.by_addr.is_empty() || waiting.dropped > 0 || chain;
			let left = from.saturating_duration_since(Instant::now());
			if any && (left.is_zero() || waiting.senders == 0 || chain) {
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

	/// What waits to be kept of the chain, in the order that it came.
	fn kept(&self) -> Vec<Keep> {
		std::mem::take(&mut self.0.waiting().kept)
	}

	/// What waits now, in the order of the addresses, without waiting
	/// for more.
	#[cfg(test)]
	fn now(&self) -> Vec<Update> {
		let taken = std::mem::take(&mut self.0.waiting().by_addr);
		taken.into_values().collect()
	}
}

/// Whether the work of `header` is done, as it is checked with no
/// table: its mix is what the work comes to, and that meets `target`.
/// A miner makes sure by it of a nonce that its table found.
fn worked(work: &Params, target: &Target, header: &Header) -> bool {
	let sure = work::work(work, header.height, &header.work(), &header.nonce);
	sure.mix == header.mix && target.met(&sure.result)
}

/// What is told of the chain that the store has, as the node starts.
fn chain_line(loaded: &chain::Loaded) -> String {
	let count = |count: usize| display::commas(count as u64);
	let height = display::commas(u64::from(loaded.chain.height()));
	let (headers, bodies) = (count(loaded.headers), count(loaded.bodies));
	let mut told = format!(
		"Chain is at height {}: {} headers and {} blocks kept",
		height, headers, bodies
	);
	if loaded.chain.begun() > 0 {
		let base = display::commas(u64::from(loaded.chain.begun()));
		told += &format!(", begun from the proof of block {}", base);
	}
	if loaded.strays > 0 || !loaded.bad.is_empty() {
		let (strays, bad) = (count(loaded.strays), count(loaded.bad.len()));
		told += &format!(
			", {} not of this chain passed over, {} blocks that do not hold taken out",
			strays, bad
		);
	}
	told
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
			network: None,
			proofs: None,
			chain: OnceLock::new(),
		}
	}

	/// The network that the node is of: as the configuration says, with
	/// the chain's own work, a block every ten minutes, and a target
	/// that is never more than the first.
	fn network(&self) -> Network {
		let first = Target::of_zeros(self.config.work_zeros);
		self.network.unwrap_or(Network {
			began: self.config.began,
			named: NETWORK,
			schedule: Schedule::main(first, first),
			work: WORK,
		})
	}

	/// Who makes and checks the proofs of blocks: at the level that the
	/// chain is held to, unless the configuration says that blocks have
	/// none.
	fn proofs(&self, log: Option<MainLog>) -> Option<Arc<dyn Proofs>> {
		let kept = Some(self.data_path.join(SETUP_FILE));
		let made = || Arc::new(Later::new(self.network().work, kept, log)) as Arc<dyn Proofs>;
		let by_config = || (!self.config.no_proofs).then(made);
		self.proofs.clone().or_else(by_config)
	}

	/// The chain, once the server runs.
	#[cfg(test)]
	fn chain(&self) -> Option<Shared> {
		self.chain.get().cloned()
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
		// And the chain that the store has: what it has of it that
		// does not hold is taken out.
		let proofs = self.proofs(main_log.share().ok());
		let undo = self.config.max_undo_blocks;
		let loaded = chain::load(&store, self.network(), proofs, undo)
			.map_err(|err| main_log.failed(&of_store("Cannot read the chain from"), err))?;
		if !loaded.bad.is_empty() {
			let mut txn = store.begin();
			let mut forgotten = Ok(());
			for id in &loaded.bad {
				forgotten = forgotten.and_then(|()| chain::forget_body(&mut txn, id));
			}
			forgotten
				.and_then(|()| txn.commit())
				.map_err(|err| main_log.failed(&of_store("Cannot write to"), err))?;
		}
		main_log.log_all(&chain_line(&loaded));
		self.main_log = Some(main_log);
		Ok(Opened {
			listener,
			store,
			peers,
			chain: loaded.chain,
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
			chain,
		} = opened;
		let (listener, peers) = (Arc::new(listener), Arc::new(peers));
		// A node that is far behind the chain begins from its proof,
		// some blocks under the best header.
		let mut sync = Sync::new();
		let blocks = |count: usize| count.min(u32::MAX as usize) as u32;
		sync.point = blocks(self.config.sync_point);
		sync.behind = blocks(self.config.sync_behind);
		// What proofs are made and checked by is made ready beside, as
		// the node starts: so that the first block does not wait for
		// it.
		if let Some(proofs) = chain.proofs() {
			let ready = thread::Builder::new().name(String::from("setup"));
			ready.spawn(move || proofs.ready())?;
		}
		let chain = Arc::new(Mutex::new(Chained {
			chain,
			sync,
			pool: Pool::new(),
			mining: !self.config.no_mine,
		}));
		// The first to run is the one that is kept.
		let _ = self.chain.set(Arc::clone(&chain));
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
				chain: Some(Arc::clone(&chain)),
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
		// One takes the transactions that are put in a directory of
		// the node's for it: which is how one is given to the node by
		// whoever made it.
		let submitted = self.data_path.join(SUBMIT_DIR);
		let taker = link(String::from("submit"), self.config.threads + 2)?;
		start("submit", &stopped, log()?, move || {
			taker.take_submitted(&submitted);
			Ok(())
		})?;
		// And one mines, unless the node is not to: what it mines pays
		// the key that the configuration says, or with none, what
		// nobody has the key of, which is the node's own id.
		if !self.config.no_mine {
			let to = self.config.mine_to.unwrap_or(*peers.id());
			let table = self.config.pow_table_path(&self.data_path);
			let miner = link(String::from("miner"), self.config.threads + 1)?;
			start("miner", &stopped, log()?, move || {
				miner.mine(to, &table);
				Ok(())
			})?;
		}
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
			(
				"mine_to",
				c.mine_to
					.map_or(String::from("none"), |key| display::hex(&key)),
			),
			("pow_table", quoted(&c.pow_table_path(&self.data_path))),
			("began", display::commas(c.began)),
			("work_zeros", display::commas(u64::from(c.work_zeros))),
			("no_proofs", c.no_proofs.to_string()),
			("sync_point", display::commas(c.sync_point as u64)),
			("sync_behind", display::commas(c.sync_behind as u64)),
			("max_undo_blocks", display::commas(c.max_undo_blocks as u64)),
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
		// And what is to be kept of the chain, with it.
		for keep in updates.kept() {
			match keep {
				Keep::Header(header) => chain::save_header(&mut txn, &header)?,
				Keep::Body(id, bytes) => chain::save_encoded(&mut txn, &id, &bytes)?,
				Keep::Forget(id) => chain::forget_body(&mut txn, &id)?,
				Keep::Base(id, outputs) => chain::save_base(&mut txn, &id, &outputs)?,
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
	/// The chain: none, where a thread is made that has nothing to do
	/// with it.
	chain: Option<Shared>,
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
		let now = time::now();
		// A message of the chain is heard from a peer that echoes a
		// cookie, and from no other: and is the chain's to take.
		if let Some(echo) = message.chain_echo().copied() {
			let heard = self.peers.hears(&from, &echo, now);
			let Some(shared) = self.chain.clone().filter(|_| heard) else {
				self.log_debug(|| format!("{} from {} not heard", message.name(), from));
				return;
			};
			let reachable = self.peers.reachable();
			let outcome = {
				let mut guard = chained(&shared);
				let Chained {
					chain, sync, pool, ..
				} = &mut *guard;
				sync.handle(chain, pool, &reachable, from, message, now)
			};
			// A transaction that came of it, and is in the pool, is
			// told of.
			for id in &outcome.pooled {
				let told = format!("Transaction {} taken from {}", display::hex(&id[..8]), from);
				self.main_log.log(&told);
			}
			self.follow(Some(request), outcome, &reachable, now);
			return;
		}
		let outcome = self.peers.handle(from, message, now);
		self.act(request, outcome);
	}

	/// Does what `outcome` says is to be done about the chain: what is
	/// to be kept is handed to the thread that writes, what is to be
	/// sent is sent, and noted on `request` if it was sent on account
	/// of one, and if the chain that is kept to is another than it
	/// was, the peers are told of it. `reachable` are the peers that
	/// can be told.
	fn follow(
		&mut self,
		mut request: Option<&mut Request>,
		outcome: sync::Outcome,
		reachable: &[(SocketAddr, Cookie)],
		now: u64,
	) {
		for keep in outcome.keep {
			if let Keep::Base(id, _) = &keep {
				let told = format!(
					"Chain begun from the proof of block {}",
					display::hex(&id[..8])
				);
				self.main_log.log(&told);
			}
			self.updates.keep(keep);
		}
		for (to, message) in &outcome.send {
			let sent = self.send(*to, message);
			if let (Some(bytes), Some(request)) = (sent, request.as_deref_mut()) {
				request.replied(message.name(), bytes);
			}
		}
		if outcome.moved {
			self.moved(reachable, now);
		}
	}

	/// Tells `reachable` of the last block of the chain, which is
	/// another than it was, and tells of it in the main log.
	fn moved(&mut self, reachable: &[(SocketAddr, Cookie)], now: u64) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		let (send, height, id) = {
			let mut guard = chained(&shared);
			let Chained {
				chain, sync, pool, ..
			} = &mut *guard;
			// The pool is gone through again: what the chain's blocks
			// spend is spent.
			pool.settle(chain.outputs(), chain.height() + 1);
			(
				sync.announce(chain, reachable, now),
				chain.height(),
				chain.best(),
			)
		};
		for (to, message) in &send {
			self.send(*to, message);
		}
		let height = display::commas(u64::from(height));
		let told = format!(
			"Chain is at height {}: block {}",
			height,
			display::hex(&id[..8])
		);
		self.main_log.log(&told);
	}

	/// What the thread that takes transactions does, for ever: every
	/// second, each file of `dir` whose name ends as a transaction's
	/// does is read, taken out of the directory, and what it holds is
	/// taken into the pool if it would hold in the next block. What
	/// came of each is told of in the main log.
	fn take_submitted(mut self, dir: &Path) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		// That it cannot be made is seen when it cannot be read.
		let _ = std::fs::create_dir_all(dir);
		loop {
			thread::sleep(Duration::from_secs(1));
			let Ok(entries) = std::fs::read_dir(dir) else {
				continue;
			};
			for path in entries.flatten().map(|entry| entry.path()) {
				let named = path
					.extension()
					.is_some_and(|ending| ending == SUBMIT_ENDING);
				let small = path
					.metadata()
					.is_ok_and(|file| file.len() <= body::MOST as u64);
				if !named {
					continue;
				}
				let bytes = Some(())
					.filter(|()| small)
					.and_then(|()| std::fs::read(&path).ok());
				let _ = std::fs::remove_file(&path);
				let name = path
					.file_name()
					.unwrap_or_default()
					.to_string_lossy()
					.into_owned();
				let Some(transactions) = bytes.and_then(|bytes| body::decode(&bytes)) else {
					self.main_log
						.log(&format!("Submitted file '{}' holds no transactions", name));
					continue;
				};
				for transaction in transactions {
					let id = display::hex(&transaction.id()[..8]);
					let (spends, makes, leaves) = (
						transaction.inputs.len(),
						transaction.outputs.len(),
						transaction.fee(),
					);
					// One that is taken is told of to the peers.
					let reachable = self.peers.reachable();
					let (taken, send) = {
						let mut guard = chained(&shared);
						let Chained {
							chain, sync, pool, ..
						} = &mut *guard;
						let taken = pool.take(transaction, chain.outputs(), chain.height() + 1);
						let send = match &taken {
							Ok(id) => sync.have(&[*id], &reachable, None),
							Err(_) => Vec::new(),
						};
						(taken, send)
					};
					for (to, message) in &send {
						self.send(*to, message);
					}
					let told = match taken {
						Ok(_) => format!(
							"Transaction {} taken: spends {}, makes {}, leaves {}",
							id,
							spends,
							makes,
							display::commas(leaves)
						),
						Err(unwanted) => format!("Transaction {} not taken: {:?}", id, unwanted),
					};
					self.main_log.log(&told);
				}
			}
		}
	}

	/// The miner's table of the work, as the file `kept` has it: as
	/// many of its items as work that reads among `2^log_items` wants,
	/// if they are there. Some of them are made again, and held
	/// against it: a file whose items are not right, or that is no
	/// table, or cannot be read, is told of, and the table is one of
	/// no items, to be made. Whether the file is then to be written
	/// from its beginning is given with it.
	fn table_read(&mut self, kept: &Path, work: &Params, log_items: u32) -> (Table, bool) {
		let began = Instant::now();
		let named = kept.display();
		let table = match table::read(kept, work, log_items) {
			Ok(table) => table,
			Err(err) => {
				let told = format!("Cannot read the work table '{}': {}", named, err);
				self.main_log.log(&told);
				None
			}
		};
		match table {
			Some(table) if table.sound(TABLE_LOOKS, time::now()) => {
				if !table.is_empty() {
					let told = format!(
						"Work table read in {:.1} s: {} items, {}, from '{}'",
						began.elapsed().as_secs_f64(),
						display::commas(table.len()),
						display::size(table.len() * table::ITEM as u64),
						named
					);
					self.main_log.log(&told);
				}
				(table, false)
			}
			Some(_) => {
				let told = format!(
					"The work table '{}' is not as it is made: it is made again",
					named
				);
				self.main_log.log(&told);
				(Table::new(work), true)
			}
			None => (Table::new(work), true),
		}
	}

	/// Makes the items that `table` has not, until it has
	/// `2^log_items`: and keeps them in the file `kept` as they are
	/// made, which is written from its beginning if `anew`. How far it
	/// has come is told of as it goes, which is some minutes for a
	/// table of the chain's size. If the file cannot be written, that
	/// is told of, and the table is made all the same.
	fn table_grow(&mut self, table: &mut Table, kept: &Path, anew: bool, log_items: u32) {
		let (began, named) = (Instant::now(), kept.display());
		let (had, most) = (table.len(), 1u64 << log_items);
		let size = display::size(most * table::ITEM as u64);
		let mut told = format!(
			"Making the work table: {} items, {}",
			display::commas(most),
			size
		);
		if had > 0 {
			told += &format!(", of which {} are made", display::commas(had));
		}
		self.main_log
			.log(&format!("{}: no block is mined until it is made", told));
		let log = &mut self.main_log;
		let mut file = match table::keep(kept, table, anew) {
			Ok(file) => Some(file),
			Err(err) => {
				log.log(&format!(
					"Cannot keep the work table in '{}': {}",
					named, err
				));
				None
			}
		};
		let mut last = Instant::now();
		let made = |run: &[u8], so_far: u64| -> Result<(), ()> {
			if let Some(Err(err)) = file.as_mut().map(|file| file.write_all(run)) {
				log.log(&format!(
					"Cannot keep the work table in '{}': {}",
					named, err
				));
				file = None;
			}
			if last.elapsed() >= TABLE_TOLD && so_far < most {
				log.log(&format!("Work table: {}% made", 100 * so_far / most));
				last = Instant::now();
			}
			Ok(())
		};
		let _ = table.grow(log_items, made);
		// What was written is on the disk before it is said to be.
		let synced = file.as_ref().map(File::sync_all);
		let how = match synced {
			Some(Ok(())) => format!("kept in '{}'", named),
			Some(Err(err)) => format!("not kept in '{}': {}", named, err),
			None => String::from("not kept"),
		};
		let told = format!(
			"Work table made in {:.1} s: {} items, {}, {}",
			began.elapsed().as_secs_f64(),
			display::commas(table.len()),
			size,
			how
		);
		self.main_log.log(&told);
	}

	/// What the thread that mines does, for ever, while the node is to
	/// mine: makes a block after the last of the chain, which pays what
	/// a block is given to the key whose hash is `to`, and searches for
	/// a nonce that meets its target. It holds the chain only to make
	/// the block and to look whether the chain has moved on, and not
	/// while it searches. A block that it finds is taken as any other
	/// is, kept, and told of.
	///
	/// If blocks are to have proofs, the block's is made beside the
	/// search, by a thread of its own: it is of the block and not of
	/// its header, so it does not wait for the nonce. A nonce that is
	/// found first waits for it. One proof is made at a time: when the
	/// chain moves on, the proof that is being made is waited for all
	/// the same, and then thrown away.
	fn mine(mut self, to: [u8; 32], kept: &Path) {
		let Some(shared) = self.chain.clone() else {
			return;
		};
		// The table of the work, which a miner tries each nonce by:
		// read from its file, if it was kept, and made as far as it
		// is wanted before any block is mined. A table that is found
		// to be wrong is not used again, and the work is then done as
		// it is checked, each item made.
		let work = chained(&shared).chain.network().work;
		let next = |shared: &Shared| chained(shared).chain.height().saturating_add(1);
		let (mut table, mut anew) = self.table_read(kept, &work, work.log_items_at(next(&shared)));
		let mut wrong = false;
		let mut number = 0u64;
		loop {
			// A thread of the node does not end: while it is not to
			// mine, it waits.
			if !chained(&shared).mining {
				thread::sleep(Duration::from_millis(100));
				continue;
			}
			// More items first, if the next block is of an epoch that
			// the table has not the items for.
			let wanted = work.log_items_at(next(&shared));
			if !wrong && !table.holds(wanted) {
				self.table_grow(&mut table, kept, anew, wanted);
				anew = false;
				continue;
			}
			let made = {
				let guard = chained(&shared);
				let chain = &guard.chain;
				// The transactions of the pool, as far as a block of
				// this miner's has room: and one that pays out what a
				// block is given, with what those leave.
				let mut body = guard.pool.chosen(INPUTS_AT_ONCE, body::MOST - REWARD_ROOM);
				let given = chain::subsidy(chain.height() + 1) + pool::fees(&body);
				let reward = Transaction {
					inputs: Vec::new(),
					outputs: vec![Output {
						key: to,
						amount: given,
						memo: [0; MEMO],
					}],
				};
				let made: usize = body
					.iter()
					.map(|transaction| transaction.outputs.len())
					.sum();
				let pays = (given, chain.outputs().next() + made as u64);
				body.extend(Some(reward).filter(|_| given > 0));
				let block = chain.build(body, time::now() / 1000, [0; 32]).ok();
				let target = chain.target_after(&chain.best());
				// What the proof is made from, if there is to be one:
				// the outputs as they are, the header before, and the
				// proof that the block before has.
				let before = chain.header(&chain.best()).copied();
				let was = chain.proof(&chain.best()).map(<[u8]>::to_vec);
				let proofs = chain
					.proofs()
					.map(|proofs| (proofs, chain.outputs().clone(), was));
				let work = chain.network().work;
				block
					.zip(target)
					.zip(before)
					.map(|((block, target), before)| (block, target, work, before, proofs, pays))
			};
			let Some((mut block, target, work, before, proofs, pays)) = made else {
				// A block that cannot be made is one whose transactions
				// no longer hold together: the pool is gone through,
				// and another is made.
				let mut guard = chained(&shared);
				let Chained { chain, pool, .. } = &mut *guard;
				pool.settle(chain.outputs(), chain.height() + 1);
				drop(guard);
				thread::sleep(Duration::from_secs(1));
				continue;
			};
			let proving = proofs.map(|(proofs, outputs, was)| {
				let body = block.body.clone();
				thread::spawn(move || {
					let began = Instant::now();
					let proof = proofs.make(&outputs, &before, &body, was.as_deref());
					(proof, began.elapsed())
				})
			});
			// Until a nonce is found, or the chain has another last
			// block. A block that has been searched for a while is
			// given a later time, and searched for on.
			let mut since = Instant::now();
			let found = loop {
				// By the table, many nonces at once: and one that it
				// finds is made sure of without it. Without the
				// table, or for a block that it has not the items
				// for, each item is made.
				let by_table = Some(&table).filter(|_| !wrong);
				let header = &mut block.header;
				let tried = by_table
					.and_then(|table| table.search(&work, &target, header, number, TRIES_BY_TABLE));
				let (mut found, tries) = match tried {
					Some(found) => (found, TRIES_BY_TABLE),
					None => {
						let found = chain::search(&work, &target, header, number, TRIES_AT_ONCE);
						(found, TRIES_AT_ONCE)
					}
				};
				number = number.wrapping_add(tries);
				if found && tried.is_some() && !worked(&work, &target, header) {
					let told = format!(
						"The work table '{}' is wrong, and is used no more: take it away to have it made again",
						kept.display()
					);
					self.main_log.log(&told);
					(wrong, found) = (true, false);
				}
				let guard = chained(&shared);
				let on = guard.mining && guard.chain.best() == block.header.before;
				if found || !on {
					break found && on;
				}
				if since.elapsed() >= MINE_FOR {
					block.header.time = block.header.time.max(time::now() / 1000);
					since = Instant::now();
				}
			};
			// The proof is waited for, whatever came of the search.
			let proof = match proving {
				Some(proving) => proving.join().ok().map(|(proof, took)| (proof, Some(took))),
				None => Some((Some(Vec::new()), None)),
			};
			if !found {
				continue;
			}
			let Some((Some(proof), took)) = proof else {
				self.main_log
					.log("A block that was mined could not be proven");
				continue;
			};
			let now = time::now();
			let taken = {
				let chain = &mut chained(&shared).chain;
				let header = chain.take_header(&block.header, now / 1000);
				header.and_then(|id| {
					Ok((
						id,
						chain.take_block(&id, block.body.clone(), proof.clone())?,
					))
				})
			};
			match taken {
				Ok((id, moved)) => {
					self.updates.keep(Keep::Header(block.header));
					self.updates
						.keep(Keep::Body(id, body::pack(&block.body, &proof)));
					let height = display::commas(u64::from(block.header.height));
					let mut told = format!("Mined block {}: {}", height, display::hex(&id[..8]));
					let count = block.body.len().saturating_sub(1);
					if count > 0 {
						told += &format!(", {} transactions", display::commas(count as u64));
					}
					if pays.0 > 0 {
						let (amount, position) = (display::commas(pays.0), display::commas(pays.1));
						told += &format!(", pays {} at position {}", amount, position);
					}
					if let Some(took) = took {
						let size = display::size(proof.len() as u64);
						told += &format!(", proven in {:.1} s, {}", took.as_secs_f64(), size);
					}
					self.main_log.log(&told);
					if moved {
						self.moved(&self.peers.reachable(), now);
					}
				}
				Err(invalid) => {
					let told = format!("A block that was mined was not taken: {:?}", invalid);
					self.main_log.log(&told);
				}
			}
		}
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
		// The chain: the peers are told of it now and then, what was
		// asked of them and has not come is asked for again, and the
		// blocks that are wanted are asked for.
		if let Some(shared) = self.chain.clone() {
			let reachable = self.peers.reachable();
			let outcome = {
				let mut guard = chained(&shared);
				let Chained {
					chain, sync, pool, ..
				} = &mut *guard;
				sync.tick(chain, pool, &reachable, now)
			};
			self.follow(None, outcome, &reachable, now);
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
	use crate::body;
	use crate::chain::test::Stamped;
	use crate::chain::{self, Chain, Network};
	use crate::chained::Setup;
	use crate::config::NodeConfig;
	use crate::display;
	use crate::error::{Code, Error};
	use crate::logger::Config;
	use crate::message::Message;
	use crate::payment::{Input, MEMO, Output, Transaction, commitment};
	use crate::peers::{self, Outcome, Peer, Peers};
	use crate::pool::Pool;
	use crate::request::{self, Request};
	use crate::server::{
		Chained, Kept, Listener, MainLog, Server, Update, came, chained, coloured, names_kept,
		painted, setup_under, start, store_full_line, updates, worked, write,
	};
	use crate::signature::{PLAIN, Secret};
	use crate::stats::Stats;
	use crate::store::Store;
	use crate::sync::{Keep, Sync};
	use crate::table::{self, Table};
	use crate::target::{Schedule, Target};
	use crate::time;
	use crate::work::Params;
	use std::fs;
	use std::io::{ErrorKind, Write};
	use std::net::{SocketAddr, UdpSocket};
	use std::path::{Path, PathBuf};
	use std::sync::atomic::Ordering;
	use std::sync::mpsc;
	use std::sync::{Arc, Mutex};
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
		// The nodes of the tests do not mine, but those that say so,
		// and their blocks have no proofs, but where a test gives
		// them some.
		config.no_mine = true;
		config.no_proofs = true;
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
		assert_eq!(lines.len(), 38);
		// The chain that the store has is told of last: none yet.
		assert!(
			lines[37].ends_with("] Chain is at height 0: 0 headers and 0 blocks kept"),
			"{}",
			s
		);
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
		assert_eq!(lines[36], "-".repeat(100));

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
			chain: None,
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
			chain: None,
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
		let table = dir.join("pow.table");
		let table = format!("] pow_table:             '{}'", table.display());
		assert!(lines[29].ends_with(&table), "{}", s);
		assert!(lines[31].contains("] work_zeros: "), "{}", s);
		// As they are, with no time before them, and with no colour.
		assert!(lines[32].contains("] no_proofs: "), "{}", s);
		assert!(lines[33].ends_with("] sync_point:            144"), "{}", s);
		assert!(
			lines[34].ends_with("] sync_behind:           1,008"),
			"{}",
			s
		);
		assert!(
			lines[35].ends_with("] max_undo_blocks:       1,008"),
			"{}",
			s
		);
		assert_eq!(lines[36], both[0]);
		assert_eq!(lines[37], both[1]);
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
		assert_eq!(lines[38], "-".repeat(100));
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
			chain: None,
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
			chain: None,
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

	/// A network for the tests, which began at `began`: its work is
	/// quick, and each block is twice the work of the one before, so
	/// that a node that mines is soon slow to find another.
	fn network(began: u64) -> Network {
		let first = Target::of_zeros(4);
		Network {
			began,
			named: [7; 32],
			schedule: Schedule {
				spacing: 600,
				half_life: 600,
				first,
				most: first,
			},
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
				log_cache: 6,
			},
		}
	}

	/// A node of `network` that runs with its logs and its store in
	/// `dir`, makes itself known to `seeds`, and mines if `mine` is
	/// set.
	fn chain_node(
		dir: &Path,
		seeds: &[SocketAddr],
		network: Network,
		mine: bool,
	) -> (Server, Running, SocketAddr) {
		fs::create_dir_all(dir).unwrap();
		let mut config = local();
		config.peers = seeds.to_vec();
		config.no_mine = !mine;
		let mut server = Server::new(config, dir.to_path_buf(), dir.to_path_buf());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let addr = opened.listener.local_addr().unwrap();
		let (stopped, peers) = server.run(opened).unwrap();
		(server, Running { stopped, peers }, addr)
	}

	/// Waits until `done` is true, and for no more than half a minute:
	/// for what takes nodes some seconds to come to.
	fn wait_long(done: impl Fn() -> bool) -> bool {
		let deadline = Instant::now() + Duration::from_secs(30);
		while !done() && Instant::now() < deadline {
			sleep(Duration::from_millis(10));
		}
		done()
	}

	/// The height of the chain of `server`, and the id of its block at
	/// the height `height`.
	fn height(server: &Server) -> u32 {
		chained(&server.chain().unwrap()).chain.height()
	}

	fn block_at(server: &Server, height: u32) -> Option<[u8; 32]> {
		chained(&server.chain().unwrap()).chain.at(height)
	}

	#[test]
	fn server_chain() {
		// One node mines, and another that is told of it comes to its
		// chain: over their sockets, each with its threads.
		let dir = fresh("server_chain");
		let network = network(time::now() / 1000);
		let (miner, _mining, addr) = chain_node(&dir.join("miner"), &[], network, true);
		assert!(wait_long(|| height(&miner) >= 6));
		let (follower, following, _) = chain_node(&dir.join("follower"), &[addr], network, false);
		assert!(wait_long(|| following.peers.len() == 1));
		let same = |at: u32| {
			block_at(&follower, at).is_some() && block_at(&follower, at) == block_at(&miner, at)
		};
		assert!(wait_long(|| same(6)));
		// With the miner at rest, they keep to one chain, to its last
		// block.
		chained(&miner.chain().unwrap()).mining = false;
		assert!(wait_long(
			|| height(&follower) == height(&miner) && same(height(&miner))
		));
		// Each tells in its main log of what it did.
		let log = |name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap();
		let told = log("miner");
		assert!(told.contains("] Mined block 1: "), "{}", told);
		assert!(told.contains("] Chain is at height 6: block "), "{}", told);
		// The follower tells of each time that its chain is another:
		// which is not at every height, as blocks that wait for one
		// before them are applied with it.
		let last = format!("] Chain is at height {}: block ", height(&miner));
		assert!(wait_long(|| log("follower").contains(&last)));
		// And the follower did not mine: nor is its chain its own.
		assert!(!log("follower").contains("Mined block"));
		// The miner made its table of the work before its first
		// block, and kept it with its data: the follower, which does
		// not mine, has none.
		let kept = dir.join("miner").join("pow.table");
		let making = "] Making the work table: 64 items, 4 KiB: no block is mined until it is made";
		let made = format!("64 items, 4 KiB, kept in '{}'", kept.display());
		let at = |what: &str| {
			told.find(what)
				.unwrap_or_else(|| panic!("{}: {}", what, told))
		};
		assert!(at(making) < at("] Work table made in "));
		assert!(at(&made) < at("] Mined block 1: "));
		let items = (fs::metadata(&kept).unwrap().len() - table::HEAD as u64) / table::ITEM as u64;
		assert!(items >= 64);
		let read = table::read(&kept, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));
		assert!(!dir.join("follower").join("pow.table").exists());
		assert!(!log("follower").to_lowercase().contains("work table"));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_table() {
		// A miner reads its table of the work from the file that it
		// is told of, if it was kept there: and makes it again if what
		// is there is not the table.
		let dir = fresh("server_table");
		let network = network(time::now() / 1000);
		let node = |name: &str, file: &Path| {
			let dir = dir.join(name);
			let mut config = local();
			(config.no_mine, config.pow_table) = (false, Some(file.to_path_buf()));
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			let opened = server.open().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers })
		};
		let log = |name: &str| fs::read_to_string(dir.join(name).join("main.log")).unwrap();
		let tables = dir.join("tables");
		for name in ["kept", "wrong", "other", "cut"] {
			fs::create_dir_all(dir.join(name)).unwrap();
		}
		fs::create_dir_all(&tables).unwrap();
		// One that was kept: all of it.
		let whole = {
			let path = tables.join("whole");
			let mut made = Table::new(&network.work);
			let mut file = table::keep(&path, &made, false).unwrap();
			made.grow(6, |run, _| file.write_all(run)).unwrap();
			fs::read(&path).unwrap()
		};
		let kept = tables.join("kept.table");
		fs::write(&kept, &whole).unwrap();
		let (first, _first) = node("kept", &kept);
		assert!(wait_long(|| height(&first) >= 1));
		let told = log("kept");
		let read = format!("64 items, 4 KiB, from '{}'", kept.display());
		assert!(
			told.contains("] Work table read in ") && told.contains(&read),
			"{}",
			told
		);
		assert!(told.contains(&format!("] pow_table:             '{}'", kept.display())));
		let first_made = told.find("] Making the work table: ");
		assert!(
			first_made.is_none_or(|at| at > told.find("] Mined block 1: ").unwrap()),
			"{}",
			told
		);
		// It is where it was said to be, and not with the data.
		assert!(!dir.join("kept").join("pow.table").exists());
		chained(&first.chain().unwrap()).mining = false;

		// One with an item that is not as it is made: it is told of,
		// and the table is made again, and written over it.
		let wrong = tables.join("wrong.table");
		let mut bytes = whole.clone();
		bytes[table::HEAD + 9 * table::ITEM] ^= 1;
		fs::write(&wrong, &bytes).unwrap();
		let (second, _second) = node("wrong", &wrong);
		assert!(wait_long(|| height(&second) >= 1));
		chained(&second.chain().unwrap()).mining = false;
		let told = log("wrong");
		let again = format!(
			"] The work table '{}' is not as it is made: it is made again",
			wrong.display()
		);
		assert!(
			told.contains(&again) && !told.contains("] Work table read"),
			"{}",
			told
		);
		assert!(told.contains("] Work table made in "), "{}", told);
		let read = table::read(&wrong, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));

		// A file that is something else is written over, with nothing
		// said of what it was.
		let other = tables.join("other.table");
		fs::write(&other, vec![7; 10_000]).unwrap();
		let (third, _third) = node("other", &other);
		assert!(wait_long(|| height(&third) >= 1));
		chained(&third.chain().unwrap()).mining = false;
		let told = log("other");
		assert!(told.contains("] Work table made in ") && !told.contains("is not as it is made"));
		let read = table::read(&other, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));

		// And one that was being written when a node stopped is gone
		// on with from the items that it has.
		let cut = tables.join("cut.table");
		fs::write(&cut, &whole[..table::HEAD + 40 * table::ITEM + 3]).unwrap();
		let (fourth, _fourth) = node("cut", &cut);
		assert!(wait_long(|| height(&fourth) >= 1));
		chained(&fourth.chain().unwrap()).mining = false;
		let told = log("cut");
		let on =
			"] Making the work table: 64 items, 4 KiB, of which 40 are made: no block is mined";
		assert!(
			told.contains("40 items, 2.5 KiB, from '") && told.contains(on),
			"{}",
			told
		);
		let read = table::read(&cut, &network.work, 6).unwrap().unwrap();
		assert!(read.len() == 64 && read.sound(64, 0));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_worked() {
		// A miner makes sure of what its table finds, with no table:
		// that the header's mix is what its work comes to, and that it
		// meets the target.
		let network = network(1_000_000);
		let mut chain = Chain::new(network);
		let target = chain.target_after(&chain.best()).unwrap();
		let block = grown(&mut chain, 1_000_600);
		assert!(worked(&network.work, &target, &block.header));
		let mut other = block.header;
		other.mix[0] ^= 1;
		assert!(!worked(&network.work, &target, &other));
		let mut other = block.header;
		other.nonce[0] ^= 1;
		assert!(!worked(&network.work, &target, &other));
		assert!(!worked(
			&network.work,
			&Target::of_zeros(200),
			&block.header
		));
	}

	#[test]
	fn server_chain_proven() {
		// Nodes whose blocks are to have proofs: one mines, making each
		// block's proof beside its search, and another takes its blocks
		// with their proofs. A third, which finds no proof to be one,
		// takes the headers and none of the blocks.
		let dir = fresh("server_chain_proven");
		let network = network(time::now() / 1000);
		let node = |name: &str, seeds: &[SocketAddr], mine: bool, proofs: Arc<Stamped>| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(proofs);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let stamped = Stamped::new(true);
		let (miner, _mining, addr) = node("miner", &[], true, stamped.clone());
		assert!(wait_long(|| height(&miner) >= 4));
		let (follower, _following, _) = node("follower", &[addr], false, Stamped::new(true));
		let wary = Stamped::new(false);
		let (doubter, _doubting, _) = node("doubter", &[addr], false, wary.clone());
		let same = |at: u32| {
			block_at(&follower, at).is_some() && block_at(&follower, at) == block_at(&miner, at)
		};
		assert!(wait_long(|| same(4)));
		// The block that the follower has is the miner's, with its
		// proof.
		let fourth = block_at(&miner, 4).unwrap();
		let block = |server: &Server| chained(&server.chain().unwrap()).chain.block(&fourth);
		assert!(block(&miner).is_some() && block(&follower) == block(&miner));
		let (_, proof) = body::unpack(&block(&miner).unwrap()).unwrap();
		assert_eq!(proof.len(), 32);
		// Each block's proof was made with the proof of the block
		// before it: and the first with none.
		let made = stamped.made.lock().unwrap().clone();
		let with = |height: u32| {
			made.iter()
				.find(|(of, _)| *of == height)
				.map(|(_, was)| was.clone())
		};
		assert_eq!(with(1), Some(None));
		let first = block_at(&miner, 1).unwrap();
		let first = chained(&miner.chain().unwrap())
			.chain
			.proof(&first)
			.map(<[u8]>::to_vec);
		assert!(first.is_some());
		assert_eq!(with(2), Some(first));
		// The miner tells of the proof with the block.
		let told = fs::read_to_string(dir.join("miner").join("main.log")).unwrap();
		assert!(
			told.contains("] Mined block 1: ") && told.contains(", proven in "),
			"{}",
			told
		);
		// The doubter has the header, was sent the block, checked its
		// proof, and has no block.
		let known = || {
			chained(&doubter.chain().unwrap())
				.chain
				.header(&fourth)
				.is_some()
		};
		assert!(wait_long(
			|| known() && wary.checks.load(Ordering::Relaxed) > 0
		));
		assert_eq!(height(&doubter), 0);
		chained(&miner.chain().unwrap()).mining = false;
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_relays() {
		// A transaction that is given to a node that does not mine is
		// told of to its peer, which asks for it, takes it into its own
		// pool, and mines it: and the block comes back to the first
		// node, whose pool then has it no longer.
		let dir = fresh("server_chain_relays");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let node = |name: &str, seeds: &[SocketAddr], mine: bool| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			config.mine_to = Some(key.hash());
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true);
		let mining = miner.chain().unwrap();
		assert!(wait_long(|| height(&miner) >= 2));
		chained(&mining).mining = false;
		let (follower, _following, _) = node("follower", &[addr], false);
		let following = follower.chain().unwrap();
		assert!(wait_long(|| height(&follower) == height(&miner)));
		// The first block's reward, spent: given to the follower.
		let given = chain::subsidy(1);
		let outputs = vec![Output {
			key: [3; 32],
			amount: given,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
		};
		let submit = dir.join("follower").join(super::SUBMIT_DIR);
		assert!(wait_long(|| submit.is_dir()));
		fs::write(
			submit.join("a.tx"),
			body::encode(std::slice::from_ref(&spend)),
		)
		.unwrap();
		// It comes to the miner's pool.
		assert!(wait_long(|| chained(&mining).pool.get(&id).is_some()));
		let told = fs::read_to_string(dir.join("miner").join("main.log")).unwrap();
		let taken = format!(
			"] Transaction {} taken from 127.0.0.1:",
			display::hex(&id[..8])
		);
		assert!(
			wait_long(|| fs::read_to_string(dir.join("miner").join("main.log"))
				.unwrap()
				.contains(&taken)),
			"{}",
			told
		);
		// And is mined, and the follower has the block.
		let before = height(&miner);
		chained(&mining).mining = true;
		assert!(wait_long(|| height(&miner) > before));
		chained(&mining).mining = false;
		assert!(wait_long(|| height(&follower) == height(&miner)));
		let block = block_at(&follower, before + 1).unwrap();
		assert_eq!(chained(&following).chain.body(&block).unwrap()[0], spend);
		assert!(wait_long(|| chained(&following).pool.is_empty()));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_pays() {
		// A transaction that is put in the node's directory for them is
		// taken into the pool, and is in the next block that the node
		// mines: which pays out what the transaction leaves.
		let dir = fresh("server_chain_pays");
		let network = network(time::now() / 1000);
		let secret = Secret::new(&[5; 32], PLAIN);
		let key = secret.public();
		let mut config = local();
		config.no_mine = false;
		config.mine_to = Some(key.hash());
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let _running = server.run(opened).unwrap();
		let shared = server.chain().unwrap();
		assert!(wait_long(|| height(&server) >= 2));
		chained(&shared).mining = false;
		// What the first block paid the miner: spent, with a little
		// left for whoever mines it.
		let given = chain::subsidy(1);
		let record = chained(&shared).chain.outputs().record(0).copied().unwrap();
		assert_eq!((record.amount, record.made), (given, 1));
		let outputs = vec![Output {
			key: [3; 32],
			amount: given - 5,
			memo: [4; MEMO],
		}];
		let id = Transaction::id_of(&[(commitment(&key.hash(), given), 0)], &outputs);
		let spend = Transaction {
			inputs: vec![Input {
				key,
				amount: given,
				position: 0,
				signature: secret.sign(0, &id),
			}],
			outputs,
		};
		let submit = dir.join(super::SUBMIT_DIR);
		assert!(wait_long(|| submit.is_dir()));
		// With it, a file that is no transaction, one that the node is
		// not to read, and the same transaction again.
		fs::write(
			submit.join("a.tx"),
			body::encode(std::slice::from_ref(&spend)),
		)
		.unwrap();
		fs::write(submit.join("b.tx"), b"what").unwrap();
		fs::write(submit.join("c.txt"), b"left alone").unwrap();
		assert!(wait_long(|| chained(&shared).pool.len() == 1));
		fs::write(
			submit.join("d.tx"),
			body::encode(std::slice::from_ref(&spend)),
		)
		.unwrap();
		let log = || fs::read_to_string(dir.join("main.log")).unwrap();
		assert!(wait_long(|| log().contains("not taken: Known")));
		let told = log();
		let taken = format!(
			"] Transaction {} taken: spends 1, makes 1, leaves 5",
			display::hex(&id[..8])
		);
		assert!(told.contains(&taken), "{}", told);
		assert!(
			told.contains("] Submitted file 'b.tx' holds no transactions"),
			"{}",
			told
		);
		assert!(submit.join("c.txt").exists() && !submit.join("a.tx").exists());
		// The next block has it, and pays the miner what a block is
		// given and the five besides.
		let before = height(&server);
		chained(&shared).mining = true;
		assert!(wait_long(|| height(&server) > before));
		chained(&shared).mining = false;
		let guard = chained(&shared);
		let block = guard.chain.at(before + 1).unwrap();
		let body = guard.chain.body(&block).unwrap();
		assert_eq!((body.len(), &body[0]), (2, &spend));
		assert_eq!(body[1].outputs[0].amount, chain::subsidy(before + 1) + 5);
		assert!(guard.chain.outputs().record(0).is_none());
		drop(guard);
		// And the pool has it no longer, once the node has gone
		// through it.
		assert!(wait_long(|| chained(&shared).pool.is_empty()));
		let line = format!("] Mined block {}: ", before + 1);
		let told = log();
		let mined = told.lines().find(|told| told.contains(&line)).unwrap();
		assert!(
			mined.contains(", 1 transactions, pays 15,000,000,000,005 at position "),
			"{}",
			mined
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_setup_kept() {
		// The names of the chain's programs are made once, and kept
		// in a file under what they were made from: and read from it
		// after, with none of them made.
		let dir = fresh("server_setup_kept");
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("setup");
		let names = vec![[[1; 32], [2; 32], [3; 32]], [[4; 32], [5; 32], [6; 32]]];
		let made = std::cell::Cell::new(0);
		let make = || {
			made.set(made.get() + 1);
			names.clone()
		};
		let kept = |path: Option<&Path>, of: Option<[u8; 32]>| {
			let (read, how) = names_kept(path, of, make);
			assert_eq!(read, names);
			(how, made.get())
		};
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Written, 1));
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Read, 1));
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Read, 1));
		let setup = Setup::from_bytes(&fs::read(&path).unwrap()).unwrap();
		assert_eq!((setup.of, &setup.names), ([7; 32], &names));
		// Names that were kept under anything else are not used: they
		// are made again, and the file is of those.
		assert_eq!(kept(Some(&path), Some([8; 32])), (Kept::Written, 2));
		assert_eq!(kept(Some(&path), Some([8; 32])), (Kept::Read, 2));
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Written, 3));
		// Nor is a file that is not whole, or is not one.
		let mut bytes = fs::read(&path).unwrap();
		bytes[40] ^= 1;
		fs::write(&path, &bytes).unwrap();
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Written, 4));
		fs::write(&path, b"no setup").unwrap();
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Written, 5));
		assert_eq!(kept(Some(&path), Some([7; 32])), (Kept::Read, 5));
		// With nowhere to keep them, or nothing to keep them under,
		// they are made each time: and the file is as it was.
		let was = fs::read(&path).unwrap();
		assert_eq!(kept(None, Some([7; 32])), (Kept::Nowhere, 6));
		assert_eq!(kept(Some(&path), None), (Kept::Nowhere, 7));
		assert_eq!(fs::read(&path).unwrap(), was);
		// Where they cannot be written, they are made all the same.
		let nowhere = dir.join("none").join("setup");
		let (how, count) = kept(Some(&nowhere), Some([7; 32]));
		assert!(
			matches!(how, Kept::NotWritten(_)) && count == 8,
			"{:?}",
			how
		);
		// Nothing is left of the writing but the file.
		let left: Vec<_> = fs::read_dir(&dir).unwrap().collect();
		assert_eq!(left.len(), 1);
		// What they are kept under goes by the program, and by the
		// work.
		let work = network(0).work;
		let other = Params {
			steps: work.steps + 1,
			..work
		};
		let under = setup_under(b"a program", &work);
		assert_eq!(under, setup_under(b"a program", &work));
		assert_ne!(under, setup_under(b"another", &work));
		assert_ne!(under, setup_under(b"a program", &other));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_begun() {
		// A node that is started when the chain is far on begins from
		// the chain's proof: here two blocks under the best header,
		// when it is more than four behind. It asks for the headers,
		// that block and the outputs after it, checks the one proof,
		// and applies no block before. The two after, it applies: and
		// then follows as any node does.
		let dir = fresh("server_chain_begun");
		let network = network(time::now() / 1000);
		let node = |name: &str, seeds: &[SocketAddr], mine: bool, proofs: Arc<Stamped>| {
			let dir = dir.join(name);
			fs::create_dir_all(&dir).unwrap();
			let mut config = local();
			(config.peers, config.no_mine) = (seeds.to_vec(), !mine);
			(config.sync_point, config.sync_behind) = (2, 4);
			let mut server = Server::new(config, dir.clone(), dir);
			server.network = Some(network);
			server.proofs = Some(proofs);
			let opened = server.open().unwrap();
			let addr = opened.listener.local_addr().unwrap();
			let (stopped, peers) = server.run(opened).unwrap();
			(server, Running { stopped, peers }, addr)
		};
		let (miner, _mining, addr) = node("miner", &[], true, Stamped::new(true));
		assert!(wait_long(|| height(&miner) >= 6));
		// The miner waits, so that its last block is the same one
		// while the other begins.
		chained(&miner.chain().unwrap()).mining = false;
		let from = height(&miner);
		let checks = Stamped::new(true);
		let (follower, _following, _) = node("follower", &[addr], false, checks.clone());
		let base = |server: &Server| chained(&server.chain().unwrap()).chain.base();
		assert!(wait_long(|| height(&follower) == from));
		assert_eq!((base(&follower), base(&miner)), (from - 2, 0));
		assert_eq!(block_at(&follower, from), block_at(&miner, from));
		assert_eq!(block_at(&follower, 1), block_at(&miner, 1));
		assert_eq!(checks.checks.load(Ordering::Relaxed), 3);
		let root = |server: &Server| chained(&server.chain().unwrap()).chain.outputs().root();
		assert_eq!(root(&follower), root(&miner));
		// It has the block that it began from and those after, and
		// none before.
		let has = |at: u32| {
			let id = block_at(&follower, at).unwrap();
			chained(&follower.chain().unwrap())
				.chain
				.body(&id)
				.is_some()
		};
		assert!(has(from) && has(from - 1) && has(from - 2));
		assert!(!has(from - 3) && !has(1));
		// It tells of it: after its chain is there, so the line is
		// waited for.
		let told = || fs::read_to_string(dir.join("follower").join("main.log")).unwrap();
		let begun = || told().contains("] Chain begun from the proof of block ");
		assert!(wait_long(begun), "{}", told());
		// And it goes on with the miner.
		chained(&miner.chain().unwrap()).mining = true;
		assert!(wait_long(|| height(&follower) >= from + 2));
		chained(&miner.chain().unwrap()).mining = false;
		assert!(wait_long(|| height(&follower) == height(&miner)));
		let last = height(&miner);
		assert_eq!(block_at(&follower, last), block_at(&miner, last));
		assert_eq!((base(&follower), root(&follower)), (from - 2, root(&miner)));
		// What it began from is in its store: a node that starts with
		// that store is where this one is, with no proof checked
		// again. (A copy of the store is read, as this node has its
		// own open.)
		let copy = dir.join("copy");
		let read = || {
			fs::copy(dir.join("follower").join(crate::server::STORE_FILE), &copy).ok()?;
			let store = Store::open(&copy).ok()?;
			let loaded =
				chain::load(&store, network, Some(Stamped::new(true)), chain::UNDO).ok()?;
			Some((
				loaded.chain.height(),
				loaded.chain.base(),
				loaded.chain.best(),
			))
		};
		let ours = (last, from - 2, block_at(&miner, last).unwrap());
		assert!(wait_long(|| read() == Some(ours)), "{:?}", read());
		let _ = fs::remove_dir_all(&dir);
	}

	/// A block after the last of `chain`, which pays what it is given
	/// to a key of the tests, with its work done: taken into `chain`.
	fn grown(chain: &mut Chain, time: u64) -> chain::Block {
		let reward = Transaction {
			inputs: Vec::new(),
			outputs: vec![Output {
				key: [1; 32],
				amount: chain::subsidy(chain.height() + 1),
				memo: [0; MEMO],
			}],
		};
		let mut block = chain.build(vec![reward], time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1 << 20));
		let id = chain.take_header(&block.header, time).unwrap();
		assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
		block
	}

	#[test]
	fn server_chain_kept() {
		// What is to be kept of the chain is put in the store by the
		// thread that writes, in the order that it was asked, and at
		// once: and a node that starts with that store has the chain.
		let dir = fresh("server_chain_kept");
		let path = dir.join("store");
		let began = time::now() / 1000;
		let network = network(began);
		let mut chain = Chain::new(network);
		let blocks: Vec<chain::Block> = (0..3).map(|_| grown(&mut chain, began)).collect();
		let store = Store::open(&path).unwrap();
		let (updates, queue) = updates(100);
		// It does not wait for the time that the peers are written at.
		let writer = thread::spawn(move || {
			write(store, queue, Duration::from_secs(3600), |told| {
				panic!("{}", told)
			})
		});
		for block in &blocks {
			updates.keep(Keep::Header(block.header));
			updates.keep(Keep::Body(block.header.id(), body::pack(&block.body, &[])));
		}
		// The last block's transactions are kept, and then are not.
		updates.keep(Keep::Forget(blocks[2].header.id()));
		drop(updates);
		writer.join().unwrap().unwrap();
		// And with them, transactions that are not the second block's:
		// which are taken out when the node starts.
		let mut store = Store::open(&path).unwrap();
		let loaded = chain::load(&store, network, None, chain::UNDO).unwrap();
		assert_eq!(
			(loaded.headers, loaded.bodies, loaded.chain.height()),
			(3, 2, 2)
		);
		let mut txn = store.begin();
		let other = Transaction {
			inputs: Vec::new(),
			outputs: vec![Output {
				key: [2; 32],
				amount: chain::subsidy(2),
				memo: [0; MEMO],
			}],
		};
		chain::save_body(&mut txn, &blocks[1].header.id(), &[other]).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut config = local();
		config.listener = "127.0.0.1:0".parse().unwrap();
		let mut server = Server::new(config, dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		assert_eq!(opened.chain.height(), 1);
		assert_eq!(opened.chain.best(), blocks[0].header.id());
		let told = fs::read_to_string(dir.join("main.log")).unwrap();
		let line = "] Chain is at height 1: 3 headers and 1 blocks kept, 0 not of this chain passed over, 1 blocks that do not hold taken out";
		assert!(told.lines().last().unwrap().ends_with(line), "{}", told);
		// What did not hold is in the store no longer.
		let loaded = chain::load(&opened.store, network, None, chain::UNDO).unwrap();
		assert!(loaded.bad.is_empty());
		// A node of another network has none of it.
		drop(opened);
		let mut elsewhere = Server::new(local(), dir.clone(), dir.clone());
		let opened = elsewhere.open().unwrap();
		assert_eq!(opened.chain.height(), 0);
		let told = fs::read_to_string(dir.join("main.log")).unwrap();
		let line = "] Chain is at height 0: 0 headers and 0 blocks kept, 3 not of this chain passed over, 0 blocks that do not hold taken out";
		assert!(told.lines().last().unwrap().ends_with(line), "{}", told);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn server_chain_unheard() {
		// A message of the chain is heard from a peer that echoes a
		// cookie of this node, and from nobody else: and by a thread
		// that has the chain.
		let dir = fresh("server_chain_unheard");
		let began = time::now() / 1000;
		let network = network(began);
		let mut theirs = Chain::new(network);
		let block = grown(&mut theirs, began);
		let mut server = Server::new(local(), dir.clone(), dir.clone());
		server.network = Some(network);
		let opened = server.open().unwrap();
		let shared = Arc::new(Mutex::new(Chained {
			chain: opened.chain,
			sync: Sync::new(),
			pool: Pool::new(),
			mining: false,
		}));
		let (updates, queue) = updates(100);
		let (requests, _requests_queue) = request::channel(100);
		let mut listener = Listener {
			name: String::from("thread 0"),
			thread: 0,
			requests,
			stats: Arc::new(Stats::default()),
			peer_max_age: 0,
			socket: Arc::new(opened.listener),
			peers: Arc::new(opened.peers),
			updates,
			main_log: server.main_log.take().unwrap(),
			chain: Some(Arc::clone(&shared)),
			debug: false,
		};
		// What stands for a node: a socket of this machine.
		let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
		sender
			.set_read_timeout(Some(Duration::from_secs(5)))
			.unwrap();
		let from = sender.local_addr().unwrap();
		let received = || {
			let mut datagram = [0u8; 1500];
			let (len, _) = sender.recv_from(&mut datagram).unwrap();
			Message::decode(&datagram[..len]).unwrap()
		};
		let tip = |echo| {
			let tip = Message::Tip {
				echo,
				header: block.header,
			};
			tip.encode()
		};
		let known = || chained(&shared).chain.header(&block.header.id()).is_some();
		// From one that is no peer.
		let mut request = Request::new(0, from, 0);
		listener.take(&mut request, &tip([0; 16]));
		assert!(!known());
		assert_eq!(request.kind, Ok("TIP"));
		// From a peer, with an echo that is no cookie of this node.
		let Message::Hello { cookie, .. } = listener.peers.hello(&from, time::now()) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: [9; 32],
			echo: cookie,
			cookie: [5; 16],
		};
		listener.take(&mut Request::new(0, from, 0), &ack.encode());
		assert_eq!(listener.peers.len(), 1);
		// It asks the peer for its peers, with a cookie for it.
		let Message::GetPeers { cookie, echo, .. } = received() else {
			panic!("not a GET_PEERS");
		};
		assert_eq!(echo, [5; 16]);
		listener.take(&mut Request::new(0, from, 0), &tip([0; 16]));
		assert!(!known());
		// Nor does a thread that has not the chain hear it, whatever
		// the echo.
		let held = listener.chain.take();
		listener.take(&mut Request::new(0, from, 0), &tip(cookie));
		assert!(!known() && queue.kept().is_empty());
		listener.chain = held;
		// And with one that is: the header is taken, to be kept, and
		// its block is asked for, with the peer's own cookie.
		let mut request = Request::new(0, from, 0);
		listener.take(&mut request, &tip(cookie));
		assert!(known());
		assert_eq!(queue.kept(), [Keep::Header(block.header)]);
		let asked = received();
		let id = block.header.id();
		assert!(
			matches!(asked, Message::GetParts { echo: [5, ..], id: of, from: 0, .. } if of == id)
		);
		assert_eq!(request.sent[0].kind, Some("GET_PARTS"));
		let _ = fs::remove_dir_all(&dir);
	}
}
