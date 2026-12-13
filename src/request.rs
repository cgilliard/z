//! A request: a datagram that came in, from when it is taken off the
//! socket to when all that it called for is done, and the log of them.
//!
//! The thread that takes a datagram makes a `Request` for it and notes on
//! it what the datagram was and what was done about it. A part of what
//! the node is fetching (a block, a transaction, a piece of the state, a
//! consensus file: each many datagrams) is no request: it is the thing
//! that is the request, logged and counted as one when its last part
//! comes, with what it came to. The parts are counted as datagrams only
//! ([`crate::stats`]). When it is done
//! with, the request is handed to the one thread that writes the request
//! log, a line to a request, so that the threads that listen never wait
//! for the disk. They do not wait for that thread either: no more than a
//! set number of requests wait to be logged, and one that comes when as
//! many are waiting is not logged, but counted, and the count is logged.
//!
//! # What is logged
//!
//! Nothing, unless the node is asked for a log of requests
//! ([`crate::config::NodeConfig::logs_requests`]): it is for finding
//! faults, and grows for as long as the node runs. Where there is one:
//!
//! Not every datagram: only one that the node has reason to hear
//! ([`Request::heard`]), which is one from an address that has shown
//! itself to be there, by a cookie that the node sent it, or that the
//! node has itself tried. Anyone can send a datagram, from an address
//! that is its own or made up, and as many as it likes: were each a
//! line, whoever wished could fill the disk. Those are counted, and the
//! count is a line of the log, no more than once a minute. (A log that
//! is to have the bytes of each datagram has a line for each of them
//! too, which is what it is asked for: to see what comes that is no
//! message.)

use crate::display;
use crate::error::Error;
use crate::logger::{self, Logger};
use crate::message::Invalid;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// Whether the node that sent a request was made a peer by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proved {
	/// It was not a peer until this request.
	New,
	/// It was a peer already, and is seen again.
	Seen,
}

/// The messages of one kind that were sent on account of a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
	/// The kind: none, if none were sent.
	pub kind: Option<&'static str>,
	/// How many of them were sent, and how many bytes in all.
	pub count: usize,
	pub bytes: usize,
}

/// A thing that the node was fetching, which came whole by the part that
/// a request was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Whole {
	/// What it is: `BLOCK`, `TRANSACTION`, `STATE` or `FILE`.
	pub kind: &'static str,
	/// How many bytes it is in all, and how many parts it came in.
	pub bytes: usize,
	pub parts: usize,
}

/// One datagram that came in, and what was done about it.
#[derive(Clone, Debug)]
pub struct Request {
	/// The number of the thread that took it.
	pub thread: usize,
	/// Where it came from.
	pub from: SocketAddr,
	/// Its length, in bytes.
	pub len: usize,
	/// The kind of message it is, or why it is not one.
	pub kind: Result<&'static str, Invalid>,
	/// The messages sent on account of it, by their kinds, in the order
	/// that the first of each kind was sent. They are of two kinds at
	/// the most.
	pub sent: [Sent; 2],
	/// Whether it showed the node that sent it to be at its address.
	pub proved: Option<Proved>,
	/// Whether the node has reason to hear it: it is a message, and
	/// came with a cookie that the node sent to that address, or from an
	/// address that the node has itself tried. One that is not heard is
	/// counted, and has no line of the log.
	pub heard: bool,
	/// Whether it is a part of something that the node is fetching, and
	/// what came whole by it, if anything did.
	pub part: bool,
	pub whole: Option<Whole>,
	/// When it was taken off the socket.
	started: Instant,
	/// How long it was from then until it was done with.
	pub elapsed: Duration,
	/// The bytes of the datagram, where the log is to have them.
	pub data: Option<Vec<u8>>,
}

impl Request {
	/// A request for a datagram of `len` bytes that the thread numbered
	/// `thread` has just taken, from `from`. Until it is known to be a
	/// message, it is one that is too short to be.
	pub fn new(thread: usize, from: SocketAddr, len: usize) -> Self {
		Self {
			thread,
			from,
			len,
			kind: Err(Invalid::Short),
			sent: [Sent::default(); 2],
			proved: None,
			heard: false,
			part: false,
			whole: None,
			started: Instant::now(),
			elapsed: Duration::ZERO,
			data: None,
		}
	}

	/// Notes that a message of the kind `kind`, of `bytes` bytes, was
	/// sent on account of this request.
	pub fn replied(&mut self, kind: &'static str, bytes: usize) {
		// With those of its kind, or as the first of it: and if it is of
		// one kind more than there are places for, with the last.
		let place = self.sent.iter().position(|sent| match sent.kind {
			Some(sent) => sent == kind,
			None => true,
		});
		let sent = &mut self.sent[place.unwrap_or(self.sent.len() - 1)];
		sent.kind.get_or_insert(kind);
		sent.count += 1;
		sent.bytes += bytes;
	}

	/// Notes that all that this request called for is done.
	pub fn done(&mut self) {
		self.elapsed = self.started.elapsed();
	}

	/// Whether it is a request, to be counted and logged as one: which a
	/// part of what the node is fetching is not, but for the part by
	/// which the thing came whole.
	pub fn counts(&self) -> bool {
		!self.part || self.whole.is_some()
	}

	/// The line of the request log for this request: where it came from,
	/// what it was and its length, what was sent on account of it and the
	/// length of that, how long it took in microseconds, and the thread.
	///
	/// ```text
	/// 10.0.0.7:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0
	/// 10.0.0.7:3737 GET_PEERS 70 -> PEERS 59 20us thread=1 peer=new
	/// 10.0.0.7:3737 PEERS 77 -> HELLO x3 210 + PEERS 23 31us thread=0
	/// 10.0.0.7:3737 invalid(too short) 5 -> none 1us thread=3
	/// ```
	///
	/// Where something that the node was fetching came whole, the line is
	/// of it: its kind, its length and how many parts it came in, and the
	/// time that its last part took, the checking of it with it.
	///
	/// ```text
	/// 10.0.0.7:3737 BLOCK 437,492 (366 parts) -> none 41,207us thread=2
	/// ```
	///
	/// Where the request has the bytes of the datagram, they are the
	/// last thing on the line, in hexadecimal:
	///
	/// ```text
	/// 10.0.0.7:3737 invalid(too short) 5 -> none 1us thread=3 data=68656c6c6f
	/// ```
	pub fn line(&self) -> String {
		let kind = match (&self.whole, &self.kind) {
			(Some(whole), _) => {
				let parts = display::commas(whole.parts as u64);
				let bytes = display::commas(whole.bytes as u64);
				format!("{} {} ({} parts)", whole.kind, bytes, parts)
			}
			(None, Ok(kind)) => format!("{} {}", kind, display::commas(self.len as u64)),
			(None, Err(why)) => format!("invalid({}) {}", why, display::commas(self.len as u64)),
		};
		let sent = self.sent.iter().filter_map(|sent| {
			let bytes = display::commas(sent.bytes as u64);
			Some(match (sent.kind?, sent.count) {
				(kind, 1) => format!("{} {}", kind, bytes),
				(kind, count) => format!("{} x{} {}", kind, display::commas(count as u64), bytes),
			})
		});
		let sent: Vec<String> = sent.collect();
		let reply = match sent.is_empty() {
			true => String::from("none"),
			false => sent.join(" + "),
		};
		let proved = match self.proved {
			None => "",
			Some(Proved::New) => " peer=new",
			Some(Proved::Seen) => " peer=seen",
		};
		let data = match &self.data {
			None => String::new(),
			Some(data) => format!(" data={}", display::hex(data)),
		};
		format!(
			"{} {} -> {} {}us thread={}{}{}",
			self.from,
			kind,
			reply,
			display::commas(self.elapsed.as_micros() as u64),
			self.thread,
			proved,
			data
		)
	}
}

/// Where the threads that listen hand their requests to be logged. Each
/// thread has one of its own, made with `clone`.
#[derive(Clone)]
pub struct Requests {
	queue: SyncSender<Request>,
	/// How many requests were not logged, there being no room, since
	/// that was last written to the log.
	dropped: Arc<AtomicU64>,
	/// How many were not logged, being of datagrams that were not heard
	/// ([`Request::heard`]), since that was last written to the log.
	unheard: Arc<AtomicU64>,
	/// Whether the log is to have the bytes of each datagram.
	verbose: bool,
}

/// What the thread that writes the request log takes requests from.
pub struct Queue {
	queue: Receiver<Request>,
	dropped: Arc<AtomicU64>,
	unheard: Arc<AtomicU64>,
}

/// A way for requests to be logged, on which no more than `size` wait:
/// what they are handed to, and what they are taken from.
pub fn channel(size: usize) -> (Requests, Queue) {
	let (sender, receiver) = mpsc::sync_channel(size);
	let dropped = Arc::new(AtomicU64::new(0));
	let unheard = Arc::new(AtomicU64::new(0));
	let requests = Requests {
		queue: sender,
		dropped: Arc::clone(&dropped),
		unheard: Arc::clone(&unheard),
		verbose: false,
	};
	let queue = Queue {
		queue: receiver,
		dropped,
		unheard,
	};
	(requests, queue)
}

impl Requests {
	/// The same, with the log to have the bytes of each datagram, or not
	/// to: it does not unless it is said here that it is to.
	pub fn verbose(mut self, verbose: bool) -> Self {
		self.verbose = verbose;
		self
	}

	/// Whether the log is to have the bytes of each datagram: where it
	/// is, a request is to be given them before it is handed over.
	pub fn is_verbose(&self) -> bool {
		self.verbose
	}

	/// Hands `request` over to be logged, without waiting: if as many
	/// wait already as may, it is counted and not logged. Nor is one of
	/// a datagram that was not heard, which is counted by itself:
	/// unless the log is to have the bytes of each datagram, and so a
	/// line for each.
	pub fn log(&self, request: Request) {
		if !request.heard && !self.verbose {
			self.unheard.fetch_add(1, Ordering::Relaxed);
			return;
		}
		match self.queue.try_send(request) {
			Ok(()) => {}
			Err(TrySendError::Full(_)) => {
				self.dropped.fetch_add(1, Ordering::Relaxed);
			}
			// With no thread that writes the log, the node is stopping.
			Err(TrySendError::Disconnected(_)) => {}
		}
	}
}

impl Queue {
	/// What the thread that writes the request log does: writes a line to
	/// `log` for each request that is handed over, for as long as there
	/// are threads to hand them over, and a line for those that there
	/// was no room for, when there are any. And a line for the
	/// datagrams that were not heard, when there are any, no more than
	/// once in a while ([`UNHEARD_INTERVAL`]): it is written when a
	/// request is, and when the node stops.
	///
	/// `tell` is told of what goes wrong. That there was no room for
	/// requests, and for how many, it is told when that happens, and
	/// while it goes on happening, no more than once a second. A line
	/// that cannot be written does not stop the thread: `tell` is told
	/// when that begins, and why, and is told again when the log can be
	/// written once more, with how many requests were not logged. While
	/// it cannot be, it is tried no more than once a second.
	pub fn write(self, log: Logger, mut tell: impl FnMut(String)) {
		let mut writer = Writer {
			log,
			failing: false,
			tried: None,
			lost: 0,
			full: Full::default(),
			unheard: Unheard::default(),
		};
		writer.open(&mut tell);
		while let Ok(request) = self.queue.recv() {
			let dropped = self.dropped.swap(0, Ordering::Relaxed);
			let now = Instant::now();
			writer.write(&request, dropped, now, &mut tell);
			let unheard = self.unheard.swap(0, Ordering::Relaxed);
			writer.unheard(unheard, Some(now));
		}
		writer.unheard(self.unheard.swap(0, Ordering::Relaxed), None);
		let dropped = self.dropped.swap(0, Ordering::Relaxed);
		if dropped > 0 {
			let _ = writer.log.log(&not_logged(dropped));
		}
		// What has not been told of yet is told of now.
		if writer.full.count + dropped > 0 {
			tell(full_line(writer.full.count + dropped));
		}
		if writer.lost > 0 {
			let lost = not_logged(writer.lost);
			tell(format!("Request log could not be written: {}", lost));
		}
	}
}

/// The request log, and how the writing of it stands.
struct Writer {
	log: Logger,
	/// Whether the last line could not be written.
	failing: bool,
	/// When it was last tried to write a line that could not be.
	tried: Option<Instant>,
	/// How many requests have not been logged since a line could be.
	lost: u64,
	full: Full,
	unheard: Unheard,
}

/// The datagrams that were not heard and that the log has no line for
/// yet, and when it last had one.
#[derive(Default)]
struct Unheard {
	count: u64,
	told: Option<Instant>,
}

impl Writer {
	/// Makes the file of the log if it is not there, so that it is
	/// there from when the node starts and not from the first request.
	/// `tell` is told if it cannot be.
	fn open(&mut self, tell: &mut impl FnMut(String)) {
		if let Err(err) = self.log.open() {
			self.failing = true;
			tell(format!("Request log cannot be written: {}", err));
		}
	}

	/// Writes the line of `request`, taken at the time `now`, and if
	/// there was no room for `dropped` requests since the one before
	/// it, a line for them. `tell` is told of what goes wrong.
	fn write(
		&mut self,
		request: &Request,
		dropped: u64,
		now: Instant,
		tell: &mut impl FnMut(String),
	) {
		if let Some(count) = self.full.note(dropped, now) {
			tell(full_line(count));
		}
		// A log that cannot be written is tried now and then, and not
		// for each request: what comes between is not logged.
		let lately = |tried: Instant| now.saturating_duration_since(tried) < RETRY_INTERVAL;
		if self.failing && self.tried.is_some_and(lately) {
			self.lost += 1 + dropped;
			return;
		}
		let written = self.log.log(&request.line());
		let mut written = self.wrote(written, tell);
		match written {
			Err(_) => self.lost += 1 + dropped,
			Ok(()) if dropped > 0 => {
				written = self.log.log(&not_logged(dropped));
				written = self.wrote(written, tell);
				if written.is_err() {
					self.lost += dropped;
				}
			}
			Ok(()) => {}
		}
		self.tried = written.is_err().then_some(now);
		match written {
			Err(err) if !self.failing => {
				self.failing = true;
				tell(format!("Request log cannot be written: {}", err));
			}
			Err(_) => {}
			Ok(()) if self.failing => {
				self.failing = false;
				// None were lost if it was the making of the file that
				// went wrong, and this is the first there was to log.
				if self.lost == 0 {
					tell(String::from("Request log is written again"));
				} else {
					let lost = not_logged(self.lost);
					tell(format!("Request log is written again: {}", lost));
					let _ = self.log.log(&lost);
					self.lost = 0;
				}
			}
			Ok(()) => {}
		}
	}

	/// Notes that `count` more datagrams were not heard, and writes the
	/// line for all that have no line yet, if there are any: at the
	/// time `now`, unless one was written too lately, and with no time
	/// given, whenever one was. A line that cannot be written is tried
	/// again with the next.
	fn unheard(&mut self, count: u64, now: Option<Instant>) {
		let of = &mut self.unheard;
		of.count += count;
		let lately = |told: Instant| {
			now.is_some_and(|now| now.saturating_duration_since(told) < UNHEARD_INTERVAL)
		};
		if of.count == 0 || self.failing || of.told.is_some_and(lately) {
			return;
		}
		if self.log.log(&not_heard(of.count)).is_ok() {
			(of.count, of.told) = (0, now.or(of.told));
		}
	}

	/// Tells of a log that could not be put aside when a line was
	/// written, `written` being what came of writing it: the line was
	/// written all the same, and is one that was.
	fn wrote(
		&mut self,
		written: Result<(), Error>,
		tell: &mut impl FnMut(String),
	) -> Result<(), Error> {
		if let Some(why) = logger::not_rotated(written)? {
			tell(format!("Request log cannot be rotated: {}", why));
		}
		Ok(())
	}
}

/// How often, at the most, a log that cannot be written is tried.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// How often, at the most, the log has a line for the datagrams that
/// were not heard.
const UNHEARD_INTERVAL: Duration = Duration::from_secs(60);

/// How often, at the most, it is told that there was no room for
/// requests to wait to be logged.
const FULL_INTERVAL: Duration = Duration::from_secs(1);

/// The requests that there was no room for and that have not been told
/// of, and when those before them were.
#[derive(Default)]
struct Full {
	count: u64,
	told: Option<Instant>,
}

impl Full {
	/// Notes that at the time `now` there had been no room for `dropped`
	/// more requests. Returns how many are to be told of now, if any are:
	/// all that have not been, unless some were told of too lately.
	fn note(&mut self, dropped: u64, now: Instant) -> Option<u64> {
		self.count += dropped;
		let lately = self
			.told
			.is_some_and(|told| now.saturating_duration_since(told) < FULL_INTERVAL);
		if self.count == 0 || lately {
			return None;
		}
		self.told = Some(now);
		Some(std::mem::take(&mut self.count))
	}
}

/// What is told of `count` requests that there was no room for.
fn full_line(count: u64) -> String {
	format!("Request log queue was full: {}", not_logged(count))
}

/// The line that tells of `count` datagrams that were not heard.
fn not_heard(count: u64) -> String {
	match count {
		1 => String::from("1 datagram not heard, and not logged"),
		count => format!(
			"{} datagrams not heard, and not logged",
			display::commas(count)
		),
	}
}

/// The line that tells of `count` requests that were not logged.
fn not_logged(count: u64) -> String {
	match count {
		1 => String::from("1 request not logged"),
		count => format!("{} requests not logged", display::commas(count)),
	}
}

#[cfg(test)]
mod test {
	use crate::logger::{Config, Logger};
	use crate::message::Invalid;
	use crate::request::{Full, Proved, Request, Unheard, Whole, Writer, channel};
	use std::net::SocketAddr;
	use std::path::Path;
	use std::time::{Duration, Instant};
	use std::{fs, thread};

	/// What is told is put in `told`, a line to each.
	fn into(told: &mut Vec<String>) -> impl FnMut(String) + '_ {
		|line| told.push(line)
	}

	fn request(thread: usize) -> Request {
		let from: SocketAddr = "10.0.0.7:3737".parse().unwrap();
		let mut request = Request::new(thread, from, 70);
		request.kind = Ok("HELLO");
		request.heard = true;
		request
	}

	/// The lines of the log at `path`, each without its header.
	fn lines(path: &Path) -> Vec<String> {
		let s = fs::read_to_string(path).unwrap();
		s.lines()
			.map(|line| String::from(line.split_once("] ").unwrap().1))
			.collect()
	}

	fn logger(path: &Path) -> Logger {
		Logger::new(Config {
			path: path.to_path_buf(),
			max_age: 0,
			max_size: 0,
			sync: false,
		})
	}

	#[test]
	fn request_line() {
		let mut r = request(0);
		r.replied("HELLO_ACK", 70);
		r.elapsed = Duration::from_micros(12);
		assert_eq!(
			r.line(),
			"10.0.0.7:3737 HELLO 70 -> HELLO_ACK 70 12us thread=0"
		);

		let mut r = request(1);
		r.kind = Ok("GET_PEERS");
		r.replied("PEERS", 59);
		r.proved = Some(Proved::New);
		r.elapsed = Duration::from_micros(20);
		assert_eq!(
			r.line(),
			"10.0.0.7:3737 GET_PEERS 70 -> PEERS 59 20us thread=1 peer=new"
		);
		r.proved = Some(Proved::Seen);
		assert!(r.line().ends_with(" thread=1 peer=seen"));

		// Many sent on account of one.
		let mut r = request(0);
		r.kind = Ok("PEERS");
		r.len = 1175;
		for _ in 0..64 {
			r.replied("HELLO", 70);
		}
		r.elapsed = Duration::from_millis(1234);
		assert_eq!(
			r.line(),
			"10.0.0.7:3737 PEERS 1,175 -> HELLO x64 4,480 1,234,000us thread=0"
		);
		// Of two kinds: each with how many and how long, in the order
		// that the first of each was sent.
		r.replied("PEERS", 23);
		r.replied("HELLO", 70);
		assert_eq!(
			r.line(),
			"10.0.0.7:3737 PEERS 1,175 -> HELLO x65 4,550 + PEERS 23 1,234,000us thread=0"
		);
		// There are no more kinds than that: one more would be counted
		// with the last.
		r.replied("PING", 1);
		assert!(r.line().contains(" -> HELLO x65 4,550 + PEERS x2 24 "));

		// Nothing sent, and a datagram that is not a message.
		let r = request(2);
		assert_eq!(r.line(), "10.0.0.7:3737 HELLO 70 -> none 0us thread=2");
		let from: SocketAddr = "[2001:db8::7]:80".parse().unwrap();
		let mut r = Request::new(3, from, 5);
		assert_eq!(
			r.line(),
			"[2001:db8::7]:80 invalid(too short) 5 -> none 0us thread=3"
		);
		r.kind = Err(Invalid::Version(2));
		assert!(r.line().contains(" invalid(version 2 is not known) 5 "));
	}

	#[test]
	fn request_whole() {
		// A request that is not a part counts.
		let r = request(0);
		assert!(r.counts());
		// A part does not, unless something came whole by it: and the
		// line is then of that, with no word of the part.
		let mut r = request(1);
		r.kind = Ok("PART");
		r.len = 1196;
		r.part = true;
		assert!(!r.counts());
		r.whole = Some(Whole {
			kind: "BLOCK",
			bytes: 437_492,
			parts: 366,
		});
		r.replied("TIP", 258);
		r.elapsed = Duration::from_micros(41_207);
		assert!(r.counts());
		assert_eq!(
			r.line(),
			"10.0.0.7:3737 BLOCK 437,492 (366 parts) -> TIP 258 41,207us thread=1"
		);
	}

	#[test]
	fn request_elapsed() {
		let mut r = request(0);
		assert_eq!(r.elapsed, Duration::ZERO);
		thread::sleep(Duration::from_millis(2));
		r.done();
		assert!(r.elapsed >= Duration::from_millis(2));
		// (No more than a while: what runs the tests may be busy.)
		assert!(r.elapsed < Duration::from_secs(60));
	}

	#[test]
	fn request_logged() {
		let dir = crate::testing::scratch("request_logged");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("request.log");

		// From two threads, each by a handle of its own.
		let (requests, queue) = channel(100);
		let log = logger(&path);
		let writer = thread::spawn(move || queue.write(log, |told| panic!("{}", told)));
		let other = requests.clone();
		let sender = thread::spawn(move || {
			for _ in 0..20 {
				other.log(request(1));
			}
		});
		for _ in 0..20 {
			requests.log(request(0));
		}
		sender.join().unwrap();
		// With no thread left to hand requests over, it is done.
		drop(requests);
		writer.join().unwrap();

		let lines = lines(&path);
		assert_eq!(lines.len(), 40);
		for thread in 0..2 {
			let line = format!("10.0.0.7:3737 HELLO 70 -> none 0us thread={}", thread);
			assert_eq!(lines.iter().filter(|l| **l == line).count(), 20);
		}
		// Each line has the time it was written before it.
		let s = fs::read_to_string(&path).unwrap();
		assert!(s.lines().all(|line| line.starts_with('[')));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_dropped() {
		let dir = crate::testing::scratch("request_dropped");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("request.log");

		// No thread writes yet, and there is room for three: the fourth
		// and those after it are not kept, and nothing waits for room.
		let (requests, queue) = channel(3);
		for thread in 0..10 {
			requests.log(request(thread));
		}
		drop(requests);
		let mut told = Vec::new();
		queue.write(logger(&path), into(&mut told));
		// The first three, and how many there were no room for.
		let found = lines(&path);
		assert_eq!(found.len(), 4);
		assert!(found[0].ends_with(" thread=0"));
		assert_eq!(found[1], "7 requests not logged");
		assert!(found[2].ends_with(" thread=1"));
		assert!(found[3].ends_with(" thread=2"));
		// And it is told of, once.
		assert_eq!(told, ["Request log queue was full: 7 requests not logged"]);

		// One, and none.
		let path = dir.join("one.log");
		let (requests, queue) = channel(1);
		requests.log(request(0));
		requests.log(request(1));
		drop(requests);
		let mut told = Vec::new();
		queue.write(logger(&path), into(&mut told));
		assert_eq!(lines(&path)[1], "1 request not logged");
		assert_eq!(lines(&path).len(), 2);
		assert_eq!(told, ["Request log queue was full: 1 request not logged"]);

		let path = dir.join("none.log");
		let (requests, queue) = channel(5);
		requests.log(request(0));
		drop(requests);
		let mut told = Vec::new();
		queue.write(logger(&path), into(&mut told));
		assert_eq!(lines(&path).len(), 1);
		assert_eq!(told, Vec::<String>::new());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_unheard() {
		// A request of a datagram that was not heard has no line: it is
		// counted, and the count is a line when a request is next
		// logged.
		let dir = crate::testing::scratch("request_unheard");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("request.log");
		let unheard = || Request {
			heard: false,
			..request(5)
		};
		let (requests, queue) = channel(10);
		requests.log(request(0));
		for _ in 0..3 {
			requests.log(unheard());
		}
		requests.log(request(1));
		drop(requests);
		queue.write(logger(&path), |told| panic!("{}", told));
		let found = lines(&path);
		assert_eq!(found.len(), 3);
		assert!(found[0].ends_with(" thread=0"));
		assert_eq!(found[1], "3 datagrams not heard, and not logged");
		assert!(found[2].ends_with(" thread=1"));

		// With none logged after them, it is a line when the node stops.
		let path = dir.join("last.log");
		let (requests, queue) = channel(10);
		requests.log(unheard());
		drop(requests);
		queue.write(logger(&path), |told| panic!("{}", told));
		assert_eq!(lines(&path), ["1 datagram not heard, and not logged"]);

		// A log that is to have the bytes of each datagram has a line
		// for each.
		let path = dir.join("verbose.log");
		let (requests, queue) = channel(10);
		let requests = requests.verbose(true);
		requests.log(unheard());
		drop(requests);
		queue.write(logger(&path), |told| panic!("{}", told));
		assert_eq!(lines(&path).len(), 1);
		assert!(lines(&path)[0].ends_with(" thread=5"));

		// The line is written no more than once a minute, however many
		// come: those that come between wait for the next.
		let path = dir.join("often.log");
		let mut writer = Writer {
			log: logger(&path),
			failing: false,
			tried: None,
			lost: 0,
			full: Full::default(),
			unheard: Unheard::default(),
		};
		let now = Instant::now();
		writer.unheard(0, Some(now));
		writer.unheard(1, Some(now));
		writer.unheard(2, Some(now + Duration::from_secs(1)));
		writer.unheard(3, Some(now + Duration::from_secs(59)));
		assert_eq!(lines(&path), ["1 datagram not heard, and not logged"]);
		writer.unheard(0, Some(now + Duration::from_secs(60)));
		writer.unheard(7, None);
		assert_eq!(
			lines(&path)[1..],
			[
				"5 datagrams not heard, and not logged",
				"7 datagrams not heard, and not logged"
			]
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_verbose() {
		// With the bytes of the datagram, the line ends with them.
		let mut hello = request(0);
		assert_eq!(hello.line(), "10.0.0.7:3737 HELLO 70 -> none 0us thread=0");
		hello.data = Some(vec![0x00, 0x0f, 0xa5, 0xff]);
		assert_eq!(
			hello.line(),
			"10.0.0.7:3737 HELLO 70 -> none 0us thread=0 data=000fa5ff"
		);
		hello.proved = Some(Proved::New);
		hello.data = Some(Vec::new());
		assert_eq!(
			hello.line(),
			"10.0.0.7:3737 HELLO 70 -> none 0us thread=0 peer=new data="
		);
		// It is so only where it is said to be.
		let (requests, _queue) = channel(1);
		assert!(!requests.is_verbose());
		assert!(!requests.clone().verbose(false).is_verbose());
		let requests = requests.verbose(true);
		assert!(requests.is_verbose());
		assert!(requests.clone().is_verbose());
	}

	#[test]
	fn request_log_made() {
		// The log is there from the start, with no request yet to log.
		let dir = crate::testing::scratch("request_log_made");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("request.log");
		let (requests, queue) = channel(5);
		drop(requests);
		let mut told = Vec::new();
		queue.write(logger(&path), into(&mut told));
		assert_eq!(fs::read(&path).unwrap(), b"");
		assert_eq!(told, Vec::<String>::new());

		// One that cannot be made is told of, once, and is made when it
		// can be, by the first request there is to log.
		let path = dir.join("missing").join("request.log");
		let mut writer = Writer {
			log: logger(&path),
			failing: false,
			tried: None,
			lost: 0,
			full: Full::default(),
			unheard: Unheard::default(),
		};
		writer.open(&mut into(&mut told));
		assert_eq!(told.len(), 1);
		assert!(
			told[0].starts_with("Request log cannot be written: "),
			"{}",
			told[0]
		);
		fs::create_dir_all(dir.join("missing")).unwrap();
		let now = Instant::now();
		writer.write(&request(0), 0, now, &mut into(&mut told));
		assert_eq!(told.len(), 2);
		assert_eq!(told[1], "Request log is written again");
		assert_eq!(lines(&path).len(), 1);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_log_fails() {
		// A request log that cannot be written is told of, once, and the
		// requests go on being taken. When it can be written again, that
		// is told of too, with how many requests were not logged.
		let dir = crate::testing::scratch("request_log_fails");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		// The directory of the log is not there.
		let path = dir.join("missing").join("request.log");
		let mut writer = Writer {
			log: logger(&path),
			failing: false,
			tried: None,
			lost: 0,
			full: Full::default(),
			unheard: Unheard::default(),
		};
		let mut told = Vec::new();
		let now = Instant::now();
		for thread in 0..3 {
			writer.write(&request(thread), 0, now, &mut into(&mut told));
		}
		assert_eq!(told.len(), 1);
		assert!(
			told[0].starts_with("Request log cannot be written: "),
			"{}",
			told[0]
		);
		// With two more that there was no room for.
		writer.write(&request(3), 2, now, &mut into(&mut told));
		assert_eq!(told.len(), 2);
		assert_eq!(told[1], "Request log queue was full: 2 requests not logged");

		// Now it is: but it is tried no more than once a second, and
		// what comes before then is not logged.
		fs::create_dir_all(dir.join("missing")).unwrap();
		let soon = now + Duration::from_millis(999);
		writer.write(&request(9), 0, soon, &mut into(&mut told));
		assert_eq!(told.len(), 2);
		assert!(!path.exists());
		let now = now + Duration::from_secs(1);
		writer.write(&request(4), 0, now, &mut into(&mut told));
		assert_eq!(told.len(), 3);
		assert_eq!(
			told[2],
			"Request log is written again: 7 requests not logged"
		);
		writer.write(&request(5), 0, now, &mut into(&mut told));
		// Nothing more was told.
		assert_eq!(told.len(), 3);

		let found = lines(&path);
		assert_eq!(found.len(), 3);
		assert!(found[0].ends_with(" thread=4"));
		assert_eq!(found[1], "7 requests not logged");
		assert!(found[2].ends_with(" thread=5"));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_log_not_rotated() {
		// A log that cannot be put aside is told of as that: the line
		// is written all the same, and is not one that was lost.
		let dir = crate::testing::scratch("request_log_not_rotated");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("request.log");
		let log = Logger::new(Config {
			path: path.clone(),
			max_age: 0,
			max_size: 10,
			sync: false,
		});
		let mut writer = Writer {
			log,
			failing: false,
			tried: None,
			lost: 0,
			full: Full::default(),
			unheard: Unheard::default(),
		};
		let mut told = Vec::new();
		let now = Instant::now();
		writer.write(&request(0), 0, now, &mut into(&mut told));
		// The file is taken away, so that there is none to put aside.
		fs::rename(&path, dir.join("away")).unwrap();
		writer.write(&request(1), 0, now, &mut into(&mut told));
		assert_eq!(told.len(), 1);
		assert!(
			told[0].starts_with("Request log cannot be rotated: "),
			"{}",
			told[0]
		);
		assert_eq!((writer.failing, writer.lost), (false, 0));
		writer.write(&request(2), 0, now, &mut into(&mut told));
		assert_eq!(told.len(), 1);
		let found = lines(&path);
		assert_eq!(found.len(), 1);
		assert!(found[0].ends_with(" thread=2"));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_log_lost() {
		// When the node stops with a log that could not be written, how
		// many requests were not logged is told of then.
		let dir = crate::testing::scratch("request_log_lost");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let (requests, queue) = channel(10);
		for thread in 0..4 {
			requests.log(request(thread));
		}
		drop(requests);
		let mut told = Vec::new();
		let path = dir.join("missing").join("request.log");
		queue.write(logger(&path), into(&mut told));
		assert_eq!(told.len(), 2);
		assert!(told[0].starts_with("Request log cannot be written: "));
		assert_eq!(
			told[1],
			"Request log could not be written: 4 requests not logged"
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn request_full_told() {
		// That there was no room is told of at once, and then, while
		// there goes on being none, no more than once a second.
		let start = Instant::now();
		let at = |millis: u64| start + Duration::from_millis(millis);
		let mut full = Full::default();
		assert_eq!(full.note(0, at(0)), None);
		assert_eq!(full.note(3, at(10)), Some(3));
		assert_eq!(full.note(5, at(20)), None);
		assert_eq!(full.note(0, at(500)), None);
		assert_eq!(full.note(2, at(1009)), None);
		// A second after the last time, all that came since.
		assert_eq!(full.note(1, at(1010)), Some(8));
		assert_eq!(full.note(0, at(5000)), None);
		// Long after, at once again.
		assert_eq!(full.note(4, at(9000)), Some(4));
		assert_eq!(full.note(4, at(9001)), None);
		// What waits is told of when a second has gone by, with no more
		// to add to it.
		assert_eq!(full.note(0, at(10_000)), Some(4));
	}
}
