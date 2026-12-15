//! What the node serves of what peers ask for, at a pace.
//!
//! A peer asks for parts of a block, of a transaction, of a piece of the
//! state, or of anything else that is more than a datagram, and the node
//! sends them. They are not sent as they are asked for: each asking is a
//! job, which waits here in a line for each host, and its parts go out a
//! few at a time, at no more than so many a second in all
//! ([`Serve::next`]), a part of each host's first job in turn. So one
//! peer that asks for much has the node send no faster, and takes no more
//! of what it sends than its turn, however much it asks.
//!
//! What waits is held to so many jobs in all, so many of one host, and so
//! many parts of one host. What is asked for past that is not sent: it
//! is not answered at all, and whoever asked asks again, as for a part
//! that was lost. Where as many jobs wait in all as may, a host with
//! fewer than another still has one, and the other's last is let go of:
//! so that a few hosts that ask for much do not keep the rest out.
//!
//! Nothing here sends anything, nor has a clock: what is to be sent is
//! given ([`Serve::offer`]), and taken at a time, in microseconds, when
//! it is due.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Bound;

/// How many parts are sent a second, unless the node is told otherwise.
pub const DEFAULT_RATE: usize = 8192;
/// How many jobs wait to be served at the most, in all and of one host,
/// unless the node is told otherwise.
pub const DEFAULT_QUEUE: usize = 256;
pub const DEFAULT_QUEUE_EACH: usize = 32;
/// How many parts of one host's jobs wait at the most.
pub const PARTS_EACH: usize = 4096;
/// How many parts may go out at once, after a while that none did.
const BURST: u64 = 32;

/// What a host is: its address, of no port; or, of the machine itself,
/// where every node is at one address, the address and its port.
pub(crate) fn host(addr: &SocketAddr) -> SocketAddr {
	match addr.ip().is_loopback() {
		true => *addr,
		false => SocketAddr::new(addr.ip(), 0),
	}
}

/// What one asking is answered with: to where, under which tag, and
/// the parts, as bytes, that wait.
struct Job {
	to: SocketAddr,
	tag: u64,
	parts: VecDeque<Vec<u8>>,
}

/// The jobs of a host, the first first, and how many parts they have.
#[derive(Default)]
struct Line {
	jobs: VecDeque<Job>,
	parts: usize,
}

/// The parts that wait to be sent.
pub struct Serve {
	/// How long a part takes, in microseconds; how many jobs may wait, in
	/// all and of one host.
	cost: u64,
	most: usize,
	each: usize,
	/// The lines, a host each.
	lines: BTreeMap<SocketAddr, Line>,
	jobs: usize,
	waiting: usize,
	/// The host whose turn it last was.
	turn: Option<SocketAddr>,
	/// When the next part is due, in microseconds.
	due: u64,
	/// How many parts were not taken, there being no room.
	refused: u64,
}

impl Serve {
	/// Parts to be sent at `rate` a second, of `most` jobs waiting at the
	/// most, `each` of one host.
	pub fn new(rate: usize, most: usize, each: usize) -> Self {
		Self {
			cost: (1_000_000 / rate.max(1) as u64).max(1),
			most,
			each: each.min(most),
			lines: BTreeMap::new(),
			jobs: 0,
			waiting: 0,
			turn: None,
			due: 0,
			refused: 0,
		}
	}

	/// Has `bytes`, a part answering the asking of the tag `tag`, wait to
	/// be sent to `to`, if there is room for it: whether there was. A
	/// part of the job that is last in its host's line goes with it; any
	/// other begins a job.
	pub fn offer(&mut self, to: SocketAddr, tag: u64, bytes: Vec<u8>) -> bool {
		let host = host(&to);
		let (same, jobs, room) = self.room(&to, tag);
		let room = room && (same || self.jobs < self.most || self.make_room(&host, jobs));
		if !room {
			self.refused += 1;
			return false;
		}
		let line = self.lines.entry(host).or_default();
		if !same {
			line.jobs.push_back(Job {
				to,
				tag,
				parts: VecDeque::new(),
			});
			self.jobs += 1;
		}
		let job = line.jobs.back_mut().expect("a job");
		job.parts.push_back(bytes);
		line.parts += 1;
		self.waiting += 1;
		true
	}

	/// Whether a part to `to` of the tag `tag` would go with the last job
	/// of its host; how many jobs the host has; and whether the host has
	/// room for it, as far as its own line goes.
	fn room(&self, to: &SocketAddr, tag: u64) -> (bool, usize, bool) {
		let line = self.lines.get(&host(to));
		let parts = line.map_or(0, |line| line.parts);
		let last = line.and_then(|line| line.jobs.back());
		let same = last.is_some_and(|job| (job.to, job.tag) == (*to, tag));
		let jobs = line.map_or(0, |line| line.jobs.len());
		let room = parts < PARTS_EACH && (same || jobs < self.each);
		(same, jobs, room)
	}

	/// Whether a part to `to` of the tag `tag` would be taken now
	/// ([`Serve::offer`]): so that what would not be sent is not made.
	pub fn takes(&self, to: &SocketAddr, tag: u64) -> bool {
		let (same, jobs, room) = self.room(to, tag);
		let host = host(to);
		let most =
			|(other, line): (&SocketAddr, &Line)| *other != host && line.jobs.len() > jobs + 1;
		room && (same || self.jobs < self.most || self.lines.iter().any(most))
	}

	/// Room for a job of `host`, which has `jobs` waiting, where as many
	/// wait in all as may: the last job of the host with the most is let
	/// go of, where that host has more than one more than this. Whether
	/// there is room now. So hosts that keep the line full do not keep
	/// out one that asks for little, and each comes to have its share.
	fn make_room(&mut self, host: &SocketAddr, jobs: usize) -> bool {
		let most = self.lines.iter().filter(|(other, _)| *other != host);
		let most = most.max_by_key(|(_, line)| line.jobs.len());
		let Some((&other, line)) = most else {
			return false;
		};
		if line.jobs.len() <= jobs + 1 {
			return false;
		}
		let line = self.lines.get_mut(&other).expect("a line that was found");
		let gone = line.jobs.pop_back().expect("a line has a job");
		line.parts -= gone.parts.len();
		self.jobs -= 1;
		self.waiting -= gone.parts.len();
		self.refused += gone.parts.len() as u64;
		true
	}

	/// What is next to be sent, at `now` (in microseconds), if anything
	/// is and its time has come: of the host whose turn is next. A part
	/// goes out each so often, and after a while that none did, no more
	/// than a few at once.
	pub fn next(&mut self, now: u64) -> Option<(SocketAddr, Vec<u8>)> {
		if self.waiting == 0 {
			return None;
		}
		self.due = self.due.max(now.saturating_sub((BURST - 1) * self.cost));
		if self.due > now {
			return None;
		}
		let after = match self.turn {
			Some(turn) => (Bound::Excluded(turn), Bound::Unbounded),
			None => (Bound::Unbounded, Bound::Unbounded),
		};
		let host = (self.lines.range(after).next())
			.or_else(|| self.lines.iter().next())
			.map(|(host, _)| *host)?;
		let line = self.lines.get_mut(&host).expect("a line that was found");
		let job = line.jobs.front_mut().expect("a line has a job");
		let (to, part) = (job.to, job.parts.pop_front().expect("a job has a part"));
		if job.parts.is_empty() {
			line.jobs.pop_front();
			self.jobs -= 1;
		}
		line.parts -= 1;
		if line.jobs.is_empty() {
			self.lines.remove(&host);
		}
		self.turn = Some(host);
		self.waiting -= 1;
		self.due += self.cost;
		Some((to, part))
	}

	/// How long, from `now`, until the next part is due: none, if none
	/// waits.
	pub fn wait(&self, now: u64) -> Option<u64> {
		(self.waiting > 0).then(|| self.due.saturating_sub(now))
	}

	/// How many parts wait, in how many jobs; and how many were not
	/// taken.
	pub fn waiting(&self) -> (usize, usize) {
		(self.waiting, self.jobs)
	}

	pub fn refused(&self) -> u64 {
		self.refused
	}
}

#[cfg(test)]
mod test {
	use crate::serve::{BURST, PARTS_EACH, Serve};
	use std::net::SocketAddr;

	fn at(host: u8, port: u16) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], port))
	}

	#[test]
	fn serve_paced() {
		// At a thousand a second: a part each millisecond, and after a
		// while of none, a few at once.
		let mut serve = Serve::new(1000, 100, 100);
		for n in 0..50u8 {
			assert!(serve.offer(at(1, 1), 7, vec![n]));
		}
		assert_eq!(serve.waiting(), (50, 1));
		let mut now = 1_000_000;
		let mut at_once = 0;
		while serve.next(now).is_some() {
			at_once += 1;
		}
		assert_eq!(at_once, BURST as usize);
		assert_eq!(serve.wait(now), Some(1000));
		assert!(serve.next(now + 999).is_none());
		now += 1000;
		assert_eq!(serve.next(now).map(|sent| sent.1), Some(vec![32]));
		assert!(serve.next(now).is_none());
		assert_eq!(serve.waiting(), (50 - 33, 1));
	}

	#[test]
	fn serve_in_turn() {
		// Each host has its turn, a part of its first job, and each job
		// its parts in the order they were given: two ports of one host
		// are one host.
		let mut serve = Serve::new(1_000_000, 100, 100);
		for n in 0..3u8 {
			serve.offer(at(1, 1), 1, vec![10 + n]);
			serve.offer(at(2, 1), 1, vec![30 + n]);
		}
		for n in 0..3u8 {
			serve.offer(at(1, 2), 2, vec![20 + n]);
		}
		assert_eq!(serve.waiting(), (9, 3));
		let sent: Vec<u8> = (0..9)
			.filter_map(|_| serve.next(1_000_000))
			.map(|sent| sent.1[0])
			.collect();
		assert_eq!(sent, [10, 30, 11, 31, 12, 32, 20, 21, 22]);
		assert_eq!(serve.wait(1_000_000), None);
		assert_eq!(serve.waiting(), (0, 0));
	}

	#[test]
	fn serve_full() {
		// No more jobs wait than there is room for: in all, and of a
		// host. A part of a job that waits goes with it.
		let mut serve = Serve::new(1000, 3, 2);
		assert!(serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(1, 1), 2, vec![1]));
		assert!(!serve.offer(at(1, 2), 3, vec![1]));
		assert!(serve.offer(at(1, 1), 2, vec![1]));
		assert!(serve.offer(at(2, 1), 1, vec![2]));
		assert_eq!((serve.waiting(), serve.refused()), ((5, 3), 1));
		// A host that has no job waiting has one, where another has more
		// than one: that one's last is let go of, and its parts are not
		// sent.
		assert!(serve.takes(&at(3, 1), 1));
		assert!(serve.offer(at(3, 1), 1, vec![3]));
		assert_eq!((serve.waiting(), serve.refused()), ((4, 3), 3));
		// And none where each has as many as the host that asks, or one
		// more.
		assert!(!serve.takes(&at(4, 1), 1));
		assert!(!serve.offer(at(4, 1), 1, vec![4]));
		assert!(!serve.offer(at(3, 1), 2, vec![3]));
		assert_eq!(serve.waiting(), (4, 3));
		// And room again once a job is done.
		serve.next(1_000_000);
		serve.next(1_000_000);
		serve.next(1_000_000);
		assert_eq!(serve.waiting(), (1, 1));
		assert!(serve.offer(at(4, 1), 1, vec![4]));
		// No more parts of a host than so many.
		let mut serve = Serve::new(1000, 10, 10);
		for _ in 0..PARTS_EACH {
			assert!(serve.offer(at(1, 1), 1, vec![1]));
		}
		assert!(!serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(2, 1), 1, vec![1]));
	}
}
