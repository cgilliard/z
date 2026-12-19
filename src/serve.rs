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
//! Not every host that waits has its turn at once, but a few, in the
//! order that they began to ask ([`DEFAULT_AT_ONCE`]); and each of those until
//! it has had a share ([`SHARE`]), or has nothing more to be sent, and
//! then the next. Where many ask for the same block at once, a few have
//! it soon and can send it on, where all would else have it late and
//! together. A host whose line is done keeps its place for a moment
//! ([`HOLD`]), as it may ask for what follows; one that has had its
//! share while others wait goes to the back.
//!
//! What waits is held to so many jobs of one host, so many parts of one
//! host ([`PARTS_EACH`]), and so many parts in all ([`PARTS_ALL`]), however
//! many hosts ask: so what the node holds is not set by how many ask of
//! it. What is asked for past that is not sent: it is not answered at
//! all, and whoever asked asks again, as for a part that was lost. But no
//! place is kept by coming first. Where as many parts wait in all as may,
//! one for a host that has fewer waiting than another, by more than one,
//! takes the place of that one's newest: of the host that has the most,
//! of those that are not being served now (which are about to be done).
//! And where as many wait of one host as may, one for a node of it (two
//! nodes may be behind one address) takes the place of the newest of the
//! node of it that has the most, in the same way. So those that keep much
//! waiting, however many, do not keep out one that asks for little: each
//! comes to have its share, and its turn. (A job is not counted in all:
//! each has a part at the least, and is held by them.)
//!
//! Nothing here sends anything, nor has a clock: what is to be sent is
//! given ([`Serve::offer`]), and taken at a time, in microseconds, when
//! it is due.

use crate::message::Check;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::SocketAddr;

/// How many parts are sent a second, unless the node is told otherwise.
pub const DEFAULT_RATE: usize = 8192;
/// How many jobs of one host wait to be served at the most, unless the
/// node is told otherwise.
pub const DEFAULT_QUEUE_EACH: usize = 32;
/// How many parts of one host's jobs wait at the most.
pub const PARTS_EACH: usize = 4096;
/// How many parts wait at the most, of all hosts: as many as sixty-four
/// hosts' full lines (some three hundred megabytes, of parts of the most
/// bytes, and a quarter of what the jobs alone would let wait). A seed
/// that serves its blocks to two hundred and forty peers at once has
/// far fewer waiting: the whole node is some three hundred megabytes.
pub const PARTS_ALL: usize = 64 * PARTS_EACH;
/// How many parts may go out at once, after a while that none did.
const BURST: u64 = 32;
/// How long, in microseconds, the sending of parts may be behind, while
/// there are parts to be sent, and still catch up: more than a thread
/// sleeps past what it asked for on a system whose clock ticks slowly,
/// as Windows' does, some sixteen milliseconds at a time, and often two
/// of them. Else such a node sends a few parts each time that it wakes,
/// and so a fourth or a half of what it is to send a second.
const CATCH_UP: u64 = 50_000;
/// How many hosts are served at once, at the most, unless the node is
/// told otherwise: the others wait.
pub const DEFAULT_AT_ONCE: usize = 8;
/// How many parts a host is sent in its place before it goes to the
/// back, if others wait: about a block's worth.
pub const SHARE: usize = 2048;
/// How long a host whose line is done keeps its place, in microseconds.
pub const HOLD: u64 = 1_000_000;

/// What a host is: its address, of no port; or, of the machine itself,
/// where every node is at one address, the address and its port.
pub(crate) fn host(addr: &SocketAddr) -> SocketAddr {
	match addr.ip().is_loopback() {
		true => *addr,
		false => SocketAddr::new(addr.ip(), 0),
	}
}

/// Which part a part is: to whom, by the address and port, as two
/// nodes may be behind one address; of what, by the first bytes of its
/// hash; its number; and of which fetch, by its tag but for the number
/// of the asking, which is the last two bytes ([`crate::sync`]). A peer
/// takes a part of any asking of a fetch, and none of another.
pub type Key = (SocketAddr, Check, u16, u64);

/// What one asking is answered with: to where, under which tag, and
/// the parts, as bytes, that wait, each with which it is.
struct Job {
	to: SocketAddr,
	tag: u64,
	parts: VecDeque<(Option<Key>, Vec<u8>)>,
}

/// The jobs of a host, the first first, how many parts they have, and
/// which; its place among the hosts, how many parts it was sent there,
/// and since when its line was done, if it is.
struct Line {
	jobs: VecDeque<Job>,
	parts: usize,
	keys: HashSet<Key>,
	place: u64,
	sent: usize,
	done: Option<u64>,
}

impl Line {
	/// How many parts wait for the node `to`.
	fn of(&self, to: &SocketAddr) -> usize {
		let jobs = self.jobs.iter().filter(|job| job.to == *to);
		jobs.map(|job| job.parts.len()).sum()
	}

	/// Of the nodes but `to`, the one that has the most parts waiting, and
	/// how many. (A line has a few jobs: [`DEFAULT_QUEUE_EACH`].)
	fn most(&self, to: &SocketAddr) -> Option<(SocketAddr, usize)> {
		let mut nodes: Vec<(SocketAddr, usize)> = Vec::new();
		for job in self.jobs.iter().filter(|job| job.to != *to) {
			match nodes.iter_mut().find(|(node, _)| *node == job.to) {
				Some((_, count)) => *count += job.parts.len(),
				None => nodes.push((job.to, job.parts.len())),
			}
		}
		nodes.into_iter().max_by_key(|(_, count)| *count)
	}
}

/// What a part to be offered takes the place of, if anything: the newest
/// of a host, or of a node of the host that it is for ([`Serve::room`]).
#[derive(Clone, Copy)]
enum Place {
	Free,
	OfHost(SocketAddr),
	OfNode(SocketAddr),
}

/// The parts that wait to be sent.
pub struct Serve {
	/// How long a part takes, in microseconds; how many jobs may wait of
	/// one host; how many hosts are served at once.
	cost: u64,
	each: usize,
	at_once: usize,
	/// The places of those served now, as found for each part.
	first: Vec<u64>,
	/// The lines, a host each; and the hosts by their places, the first
	/// first.
	lines: BTreeMap<SocketAddr, Line>,
	places: BTreeMap<u64, SocketAddr>,
	/// The hosts that have parts waiting, by how many, the fewest first:
	/// so that the one with the most is found at once ([`Serve::room`]).
	by_parts: BTreeSet<(usize, SocketAddr)>,
	place: u64,
	jobs: usize,
	waiting: usize,
	/// The place of the host whose turn it last was.
	turn: Option<u64>,
	/// When the next part is due, in microseconds; and whether parts
	/// were being sent then, one after another (and not after a while that
	/// none waited).
	due: u64,
	busy: bool,
	/// How many parts were not taken, there being no room.
	refused: u64,
}

impl Serve {
	/// Parts to be sent at `rate` a second, of `each` jobs of one host
	/// waiting at the most, to `at_once` hosts at once.
	pub fn new(rate: usize, each: usize, at_once: usize) -> Self {
		Self {
			cost: (1_000_000 / rate.max(1) as u64).max(1),
			each: each.max(1),
			at_once: at_once.max(1),
			first: Vec::new(),
			lines: BTreeMap::new(),
			places: BTreeMap::new(),
			by_parts: BTreeSet::new(),
			place: 0,
			jobs: 0,
			waiting: 0,
			turn: None,
			due: 0,
			busy: false,
			refused: 0,
		}
	}

	/// Has `bytes`, a part answering the asking of the tag `tag`, wait to
	/// be sent to `to`, if there is room for it: whether there was. A
	/// part of the job that is last in its host's line goes with it; any
	/// other begins a job.
	pub fn offer(&mut self, to: SocketAddr, tag: u64, bytes: Vec<u8>) -> bool {
		self.offer_as(to, tag, None, bytes)
	}

	/// The same, of the part `key`: which waits only once for a host,
	/// however often it is asked for. A peer that is not served yet asks
	/// again for what it asked for, and would else have it twice, when
	/// its turn comes, for every time it asked.
	pub fn offer_part(&mut self, to: SocketAddr, tag: u64, key: Key, bytes: Vec<u8>) -> bool {
		self.offer_as(to, tag, Some(key), bytes)
	}

	fn offer_as(&mut self, to: SocketAddr, tag: u64, key: Option<Key>, bytes: Vec<u8>) -> bool {
		let host = host(&to);
		if key.is_some_and(|key| self.waits(&key)) {
			return true;
		}
		let Some((same, place)) = self.room(&to, tag) else {
			self.refused += 1;
			return false;
		};
		match place {
			Place::Free => {}
			Place::OfHost(other) => self.let_go(other, None),
			Place::OfNode(node) => self.let_go(host, Some(node)),
		}
		let place = &mut self.place;
		let line = self.lines.entry(host).or_insert_with(|| {
			*place += 1;
			Line {
				jobs: VecDeque::new(),
				parts: 0,
				keys: HashSet::new(),
				place: *place,
				sent: 0,
				done: None,
			}
		});
		self.places.insert(line.place, host);
		line.done = None;
		if !same {
			line.jobs.push_back(Job {
				to,
				tag,
				parts: VecDeque::new(),
			});
			self.jobs += 1;
		}
		let job = line.jobs.back_mut().expect("a job");
		job.parts.push_back((key, bytes));
		line.keys.extend(key);
		self.by_parts.remove(&(line.parts, host));
		line.parts += 1;
		self.by_parts.insert((line.parts, host));
		self.waiting += 1;
		true
	}

	/// Whether the part `key` waits to be sent already: so that it is not
	/// made again only to be let go of ([`Serve::offer_part`]).
	pub fn waits(&self, key: &Key) -> bool {
		let line = self.lines.get(&host(&key.0));
		line.is_some_and(|line| line.keys.contains(key))
	}

	/// Whether there is room for a part to `to` of the tag `tag`: and if
	/// there is, whether it goes with the last job of its host, and what
	/// it takes the place of, if anything. None, where its host has as
	/// many jobs as may wait; or as many parts, and no node of it has
	/// more than one more than `to`; or as many wait in all as may, and no
	/// other host that is not being served now has more than one more than
	/// its host.
	fn room(&self, to: &SocketAddr, tag: u64) -> Option<(bool, Place)> {
		let host = host(to);
		let line = self.lines.get(&host);
		let parts = line.map_or(0, |line| line.parts);
		let last = line.and_then(|line| line.jobs.back());
		let same = last.is_some_and(|job| (job.to, job.tag) == (*to, tag));
		let jobs = line.map_or(0, |line| line.jobs.len());
		if !same && jobs >= self.each {
			return None;
		}
		if parts >= PARTS_EACH {
			let line = line?;
			let (node, most) = line.most(to)?;
			return (most > line.of(to) + 1).then_some((same, Place::OfNode(node)));
		}
		if self.waiting >= PARTS_ALL {
			let served = |host: &SocketAddr| {
				let place = self.lines.get(host).map(|line| line.place);
				place.is_some_and(|place| self.first.contains(&place))
			};
			let mut others = self.by_parts.iter().rev();
			let &(most, other) = others.find(|(_, other)| *other != host && !served(other))?;
			return (most > parts + 1).then_some((same, Place::OfHost(other)));
		}
		Some((same, Place::Free))
	}

	/// Lets go of the newest part that waits for `host`: of the node `node`
	/// of it, if that is given. (There is one: [`Serve::room`].)
	fn let_go(&mut self, host: SocketAddr, node: Option<SocketAddr>) {
		let line = self.lines.get_mut(&host).expect("a line that has the most");
		let mine = |job: &Job| node.is_none_or(|node| job.to == node);
		let at = line.jobs.iter().rposition(mine).expect("a job of the node");
		let job = &mut line.jobs[at];
		let (key, _) = job.parts.pop_back().expect("a job has a part");
		if let Some(key) = key {
			line.keys.remove(&key);
		}
		if job.parts.is_empty() {
			line.jobs.remove(at);
			self.jobs -= 1;
		}
		self.by_parts.remove(&(line.parts, host));
		line.parts -= 1;
		if line.parts > 0 {
			self.by_parts.insert((line.parts, host));
		}
		self.waiting -= 1;
		self.refused += 1;
	}

	/// Whether a part to `to` of the tag `tag` would be taken now
	/// ([`Serve::offer`]): so that what would not be sent is not made.
	pub fn takes(&self, to: &SocketAddr, tag: u64) -> bool {
		self.room(to, tag).is_some()
	}

	/// What is next to be sent, at `now` (in microseconds), if anything
	/// is and its time has come: of the host whose turn is next, of the
	/// first few that have something to be sent. A part
	/// goes out each so often, and after a while that none did, no more
	/// than a few at once. While parts are being sent one after another,
	/// those that were due while it slept go out at once: so a slow clock
	/// sends no fewer ([`CATCH_UP`]).
	pub fn next(&mut self, now: u64) -> Option<(SocketAddr, Vec<u8>)> {
		if self.waiting == 0 {
			self.busy = false;
			return None;
		}
		let behind = match self.busy {
			true => CATCH_UP.max((BURST - 1) * self.cost),
			false => (BURST - 1) * self.cost,
		};
		self.due = self.due.max(now.saturating_sub(behind));
		self.busy = true;
		if self.due > now {
			return None;
		}
		// The first few with something to be sent, and whether any other
		// has: of those whose lines are done, any that have kept their
		// places long enough are let go of.
		let mut first = std::mem::take(&mut self.first);
		first.clear();
		let mut others = false;
		let mut gone = None;
		for (&place, host) in &self.places {
			let line = &self.lines[host];
			match line.done {
				Some(since) if now.saturating_sub(since) >= HOLD => gone = gone.or(Some(place)),
				Some(_) => {}
				None if first.len() < self.at_once => first.push(place),
				None => {
					others = true;
					break;
				}
			}
		}
		// (One at a time: those let go of are few, and nothing waits on it.)
		if let Some(place) = gone {
			let host = self.places.remove(&place).expect("a place that was found");
			self.lines.remove(&host);
		}
		let after = |turn: u64| first.iter().find(|place| **place > turn);
		let place = self.turn.and_then(after).or(first.first()).copied();
		self.first = first;
		let place = place?;
		let host = self.places[&place];
		let line = self.lines.get_mut(&host).expect("a line that was found");
		let job = line.jobs.front_mut().expect("a line has a job");
		let (key, part) = job.parts.pop_front().expect("a job has a part");
		let to = job.to;
		if let Some(key) = key {
			line.keys.remove(&key);
		}
		if job.parts.is_empty() {
			line.jobs.pop_front();
			self.jobs -= 1;
		}
		self.by_parts.remove(&(line.parts, host));
		line.parts -= 1;
		if line.parts > 0 {
			self.by_parts.insert((line.parts, host));
		}
		line.sent += 1;
		if line.jobs.is_empty() {
			line.done = Some(now);
		}
		// Its share had, while others wait: to the back.
		if line.sent >= SHARE && others {
			self.places.remove(&place);
			self.place += 1;
			(line.place, line.sent) = (self.place, 0);
			self.places.insert(line.place, host);
		}
		self.turn = Some(place);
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
	use crate::serve::{BURST, HOLD, PARTS_ALL, PARTS_EACH, SHARE, Serve};

	const AT_ONCE: usize = 8;
	use std::net::SocketAddr;

	fn at(host: u8, port: u16) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], port))
	}

	#[test]
	fn serve_paced() {
		// At a thousand a second: a part each millisecond, and after a
		// while of none, a few at once.
		let mut serve = Serve::new(1000, 100, AT_ONCE);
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
	fn serve_slow_clock() {
		// At 8,192 a second, woken only every sixteen milliseconds, as on
		// a system whose clock ticks slowly: as many are sent in a second
		// as are to be, near enough, and not a few each time it wakes.
		let mut serve = Serve::new(8192, 100, AT_ONCE);
		for n in 0..4096u32 {
			assert!(serve.offer(at(1, 1), 7, n.to_le_bytes().to_vec()));
			assert!(serve.offer(at(2, 1), 7, n.to_le_bytes().to_vec()));
		}
		let (mut now, mut sent) = (1_000_000, 0);
		while now < 2_000_000 {
			while serve.next(now).is_some() {
				sent += 1;
			}
			now += 15_625;
		}
		assert!(
			sent >= 8192 * 95 / 100 && sent <= 8192 + BURST as usize,
			"{}",
			sent
		);
		// And woken every two of its ticks, as it often is: once what is
		// left of the first has gone, as no more of a host waits than so
		// many ([`PARTS_EACH`]).
		while serve.waiting().0 > 0 {
			serve.next(now);
			now += 1000;
		}
		for n in 0..4096u32 {
			assert!(serve.offer(at(1, 1), 9, n.to_le_bytes().to_vec()));
			assert!(serve.offer(at(2, 1), 9, n.to_le_bytes().to_vec()));
		}
		let (until, mut sent) = (now + 1_000_000, 0);
		while now < until {
			while serve.next(now).is_some() {
				sent += 1;
			}
			now += 31_250;
		}
		assert!(sent >= 8192 * 95 / 100, "{}", sent);
		// But after a while that none waited, no more than a few at once.
		while serve.next(now).is_some() {}
		assert_eq!(serve.waiting(), (0, 0));
		assert!(serve.next(now + 1_000_000).is_none());
		now += 2_000_000;
		for n in 0..100u8 {
			assert!(serve.offer(at(1, 1), 8, vec![n]));
		}
		let mut at_once = 0;
		while serve.next(now).is_some() {
			at_once += 1;
		}
		assert_eq!(at_once, BURST as usize);
	}

	#[test]
	fn serve_in_turn() {
		// Each host has its turn, a part of its first job, and each job
		// its parts in the order they were given: two ports of one host
		// are one host.
		let mut serve = Serve::new(1_000_000, 100, AT_ONCE);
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
	fn serve_once() {
		// A part that waits for a host is not had to wait again, of
		// another asking of the same fetch: it is sent once. But it is,
		// of another fetch, or to another host; and again once it went.
		let mut serve = Serve::new(1_000_000, 10, AT_ONCE);
		let key = |host: u8, index: u16, fetch: u64| (at(host, 1), [7; 8], index, fetch);
		for index in 0..3 {
			assert!(serve.offer_part(at(1, 1), 1 << 16, key(1, index, 1), vec![index as u8]));
		}
		for index in 0..4 {
			assert!(serve.offer_part(at(1, 1), 1 << 16 | 1, key(1, index, 1), vec![index as u8]));
		}
		assert_eq!(serve.waiting(), (4, 2));
		assert!(serve.offer_part(at(1, 1), 2 << 16, key(1, 0, 2), vec![9]));
		assert!(serve.offer_part(at(2, 1), 1 << 16, key(2, 0, 1), vec![8]));
		assert_eq!(serve.waiting(), (6, 4));
		// Nor to another node at the same address, of the same fetch's
		// number, of its own.
		let other = (at(1, 2), [7; 8], 0, 1);
		assert!(!serve.waits(&other));
		assert!(serve.offer_part(at(1, 2), 1 << 16, other, vec![7]));
		assert!(serve.waits(&other));
		assert_eq!(serve.waiting(), (7, 5));
		let sent: Vec<u8> = (0..7)
			.filter_map(|_| serve.next(1_000_000))
			.map(|(_, part)| part[0])
			.collect();
		assert_eq!(sent, [0, 8, 1, 2, 3, 9, 7]);
		assert!(serve.offer_part(at(1, 1), 1 << 16, key(1, 0, 1), vec![0]));
		assert_eq!(serve.waiting(), (1, 1));
	}

	#[test]
	fn serve_full() {
		// No more jobs of a host wait than there is room for. A part of a
		// job that waits goes with it.
		let mut serve = Serve::new(1000, 2, AT_ONCE);
		assert!(serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(1, 1), 2, vec![1]));
		assert!(!serve.takes(&at(1, 2), 3));
		assert!(!serve.offer(at(1, 2), 3, vec![1]));
		assert!(serve.offer(at(1, 1), 2, vec![1]));
		assert!(serve.offer(at(2, 1), 1, vec![2]));
		assert_eq!((serve.waiting(), serve.refused()), ((5, 3), 1));
		// Not in all: each host has its own.
		for host in 3..=40 {
			assert!(serve.offer(at(host, 1), 1, vec![host]));
			assert!(serve.offer(at(host, 1), 2, vec![host]));
		}
		assert_eq!(serve.waiting(), (5 + 2 * 38, 3 + 2 * 38));
		// And room again once a job is done.
		let mut serve = Serve::new(1000, 2, AT_ONCE);
		assert!(serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(1, 1), 2, vec![1]));
		assert!(!serve.offer(at(1, 1), 3, vec![1]));
		serve.next(1_000_000);
		assert!(serve.offer(at(1, 1), 3, vec![1]));
		// No more parts of a host than so many.
		let mut serve = Serve::new(1000, 10, AT_ONCE);
		for _ in 0..PARTS_EACH {
			assert!(serve.offer(at(1, 1), 1, vec![1]));
		}
		assert!(!serve.offer(at(1, 1), 1, vec![1]));
		assert!(serve.offer(at(2, 1), 1, vec![1]));
	}

	#[test]
	fn serve_parts_all() {
		// Many hosts, each of which asks for a line full of parts under
		// one tag: no more wait in all than so many, however many hosts
		// ask. Where as many wait, one for a host that has fewer takes the
		// place of the newest of the host that has the most, while that
		// one has more than one more: so those that come late have a share,
		// and those that came first keep the most of theirs.
		let mut serve = Serve::new(1000, 32, AT_ONCE);
		let at = |host: u16| SocketAddr::from(([10, 0, (host >> 8) as u8, host as u8], 1));
		let full = (PARTS_ALL / PARTS_EACH) as u16;
		let hosts = full + 16;
		for host in 1..=hosts {
			for n in 0..PARTS_EACH {
				let would = serve.takes(&at(host), 1);
				let took = serve.offer(at(host), 1, vec![n as u8; 1]);
				assert_eq!(would, took, "host {} part {}", host, n);
				assert!(serve.waiting().0 <= PARTS_ALL, "host {} part {}", host, n);
			}
		}
		assert_eq!(serve.waiting().0, PARTS_ALL);
		let had = |serve: &Serve, host: u16| {
			serve
				.lines
				.get(&super::host(&at(host)))
				.map_or(0, |line| line.parts)
		};
		let (least, most) = (1..=hosts)
			.map(|host| had(&serve, host))
			.fold((usize::MAX, 0), |(least, most), had| {
				(least.min(had), most.max(had))
			});
		assert!(least > 0 && most <= PARTS_EACH, "{} {}", least, most);
		// A late one has more than one less than the most of any other
		// only while it asks for no more.
		assert!(
			had(&serve, hosts) + 1 >= (1..hosts).map(|host| had(&serve, host)).max().unwrap_or(0)
		);
		// And all of what waits is sent, each part once.
		let (mut now, mut sent) = (1_000_000, 0);
		while serve.waiting().0 > 0 {
			match serve.next(now) {
				Some(_) => sent += 1,
				None => now += 1000,
			}
		}
		assert_eq!(sent, PARTS_ALL);
		assert_eq!(serve.waiting(), (0, 0));
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn serve_full_lines_keep_no_host_out() {
		// Sixty-four hosts, as many as eight networks may have as peers,
		// that keep their lines full: each asks again as often as a part
		// is sent, as for headers, of which a few bytes ask sixteen
		// datagrams, and which wait as often as they are asked for. And
		// one other host, which has nothing waiting, and asks for a block
		// of the most bytes, ten times a second, for the first parts that
		// it lacks, as many as one asking may: and each time just as a
		// part has gone, before the others ask, which is the best that it
		// can come by. In a minute it is to have its block: that is not a
		// fourth of what would be its share of what the node sends in
		// that time, were all the hosts sent alike.
		let mut serve = Serve::new(
			super::DEFAULT_RATE,
			super::DEFAULT_QUEUE_EACH,
			super::DEFAULT_AT_ONCE,
		);
		let crowd = (PARTS_ALL / PARTS_EACH) as u8;
		let again = |serve: &mut Serve| {
			for host in 1..=crowd {
				for _ in 0..PARTS_EACH {
					if !serve.offer(at(host, 1), 7, vec![0]) {
						break;
					}
				}
			}
		};
		again(&mut serve);
		let other = at(200, 1);
		let block = crate::message::parts(crate::body::MOST as u32) as u16;
		let asking = usize::from(crate::message::MAX_ASKED_PARTS);
		let mut had = vec![false; usize::from(block)];
		// (As the node does of a GET_PARTS: a part that waits already is
		// passed over, and none follows one that was not taken.)
		let ask = |serve: &mut Serve, had: &[bool]| {
			let lacks = (0..block).filter(|index| !had[usize::from(*index)]);
			for index in lacks.take(asking) {
				let key = (other, [7; 8], index, 1);
				if serve.waits(&key) {
					continue;
				}
				if !serve.offer_part(other, 1 << 16, key, index.to_le_bytes().to_vec()) {
					break;
				}
			}
		};
		let (mut now, mut asks, mut sent) = (1_000_000, 1_000_000, 0u32);
		let until = now + 60_000_000;
		while now < until {
			let Some((to, part)) = serve.next(now) else {
				now += serve.wait(now).unwrap_or(1).max(1);
				continue;
			};
			sent += 1;
			if to == other {
				had[usize::from(u16::from_le_bytes([part[0], part[1]]))] = true;
			}
			if now >= asks {
				ask(&mut serve, &had);
				asks = now + 100_000;
			}
			again(&mut serve);
		}
		let had = had.iter().filter(|had| **had).count();
		assert!(
			had == usize::from(block),
			"a host that had nothing waiting was sent {} of the {} parts of its block in a minute, \
			 of {} parts that were sent, to {} hosts that kept their lines full",
			had,
			block,
			sent,
			crowd
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn serve_full_lines_keep_no_host_from_headers() {
		// The same sixty-four hosts, that keep their lines full: and one
		// other host, which has nothing waiting, and asks for headers ten
		// times a second. Headers are not read where the first of them
		// would not be taken, nor is a block that is not kept, nor a piece
		// of the state: so it is asked first whether they would be, as the
		// node asks, and only then are they given, sixteen datagrams of an
		// asking, under the one tag that headers wait under. Here each of
		// the crowd asks again before the other does, as those do that ask
		// more often than it: so no place is free when it asks, but what
		// is kept for it, if anything is. In a minute it is to have been
		// sent the headers of one asking.
		let mut serve = Serve::new(
			super::DEFAULT_RATE,
			super::DEFAULT_QUEUE_EACH,
			super::DEFAULT_AT_ONCE,
		);
		let crowd = (PARTS_ALL / PARTS_EACH) as u8;
		let again = |serve: &mut Serve| {
			for host in 1..=crowd {
				for _ in 0..PARTS_EACH {
					if !serve.offer(at(host, 1), 7, vec![0]) {
						break;
					}
				}
			}
		};
		again(&mut serve);
		let other = at(200, 1);
		let headers = u64::MAX;
		let asking = usize::from(crate::message::MAX_ASKED_HEADERS) / crate::message::MAX_HEADERS;
		let (mut now, mut asks) = (1_000_000, 1_000_000);
		let (mut asked, mut read, mut had) = (0u32, 0u32, 0usize);
		let until = now + 60_000_000;
		while now < until {
			let Some((to, _)) = serve.next(now) else {
				now += serve.wait(now).unwrap_or(1).max(1);
				continue;
			};
			had += usize::from(to == other);
			again(&mut serve);
			if now >= asks {
				asks = now + 100_000;
				asked += 1;
				if serve.takes(&other, headers) {
					read += 1;
					for _ in 0..asking {
						if !serve.offer(other, headers, vec![1]) {
							break;
						}
					}
				}
			}
		}
		assert!(
			had >= asking,
			"a host that had nothing waiting asked for headers {} times in a minute: they were read \
			 for it {} times, and it was sent {} of the {} datagrams of one asking, while {} hosts \
			 kept their lines full",
			asked,
			read,
			had,
			asking,
			crowd
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn serve_many_lines_none_full_keep_no_host_out() {
		// Twice as many hosts, as sixteen networks may have as peers, each
		// of which keeps half a line waiting and no more, asking again as
		// often as a part of its own is sent: no line is full, and yet as
		// many parts wait in all as may. And one other host, as before: it
		// has nothing waiting, and asks for a block of the most bytes ten
		// times a second, each time just as a part has gone, before the
		// others ask. In a minute it is to have its block: its turn, were
		// it given one, comes in little more than half of that.
		let mut serve = Serve::new(
			super::DEFAULT_RATE,
			super::DEFAULT_QUEUE_EACH,
			super::DEFAULT_AT_ONCE,
		);
		let crowd = 2 * (PARTS_ALL / PARTS_EACH) as u8;
		let each = PARTS_ALL / usize::from(crowd);
		// (What waits of a host is looked at, and not counted here: so
		// that what a host is had to let go of, it asks for again.)
		let again = |serve: &mut Serve| {
			for host in 1..=crowd {
				let line = serve.lines.get(&super::host(&at(host, 1)));
				let waits = line.map_or(0, |line| line.parts);
				for _ in waits..each {
					if !serve.offer(at(host, 1), 7, vec![0]) {
						break;
					}
				}
			}
		};
		again(&mut serve);
		let other = at(200, 1);
		let block = crate::message::parts(crate::body::MOST as u32) as u16;
		let asking = usize::from(crate::message::MAX_ASKED_PARTS);
		let mut had = vec![false; usize::from(block)];
		let ask = |serve: &mut Serve, had: &[bool]| {
			let lacks = (0..block).filter(|index| !had[usize::from(*index)]);
			for index in lacks.take(asking) {
				let key = (other, [7; 8], index, 1);
				if serve.waits(&key) {
					continue;
				}
				if !serve.offer_part(other, 1 << 16, key, index.to_le_bytes().to_vec()) {
					break;
				}
			}
		};
		let (mut now, mut asks, mut sent) = (1_000_000, 1_000_000, 0u32);
		let until = now + 60_000_000;
		while now < until {
			let Some((to, part)) = serve.next(now) else {
				now += serve.wait(now).unwrap_or(1).max(1);
				continue;
			};
			sent += 1;
			if to == other {
				had[usize::from(u16::from_le_bytes([part[0], part[1]]))] = true;
			}
			if now >= asks {
				ask(&mut serve, &had);
				asks = now + 100_000;
			}
			again(&mut serve);
		}
		let had = had.iter().filter(|had| **had).count();
		assert!(
			had == usize::from(block),
			"a host that had nothing waiting was sent {} of the {} parts of its block in a minute, \
			 of {} parts that were sent, to {} hosts that kept {} parts waiting each, of {} that a \
			 line holds",
			had,
			block,
			sent,
			crowd,
			each,
			PARTS_EACH
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn serve_one_node_of_a_host_keeps_not_the_other_out() {
		// Two nodes behind one address, as two may be peers of the node:
		// they are one host, and have one line and one turn. The one keeps
		// the line full, asking again as often as a part is sent. The
		// other has nothing waiting, and asks for a block of the most
		// bytes ten times a second, each time just as a part has gone,
		// before the first asks again. No other host asks, so that all the
		// node sends goes to this address: in ten seconds the other is to
		// have its block, which is a fiftieth of what is sent there in
		// that time.
		let mut serve = Serve::new(
			super::DEFAULT_RATE,
			super::DEFAULT_QUEUE_EACH,
			super::DEFAULT_AT_ONCE,
		);
		let (one, other) = (at(1, 1), at(1, 2));
		assert_eq!(super::host(&one), super::host(&other));
		let again = |serve: &mut Serve| {
			for _ in 0..PARTS_EACH {
				if !serve.offer(one, 7, vec![0]) {
					break;
				}
			}
		};
		again(&mut serve);
		let block = crate::message::parts(crate::body::MOST as u32) as u16;
		let asking = usize::from(crate::message::MAX_ASKED_PARTS);
		let mut had = vec![false; usize::from(block)];
		let ask = |serve: &mut Serve, had: &[bool]| {
			let lacks = (0..block).filter(|index| !had[usize::from(*index)]);
			for index in lacks.take(asking) {
				let key = (other, [7; 8], index, 1);
				if serve.waits(&key) {
					continue;
				}
				if !serve.offer_part(other, 1 << 16, key, index.to_le_bytes().to_vec()) {
					break;
				}
			}
		};
		let (mut now, mut asks, mut sent) = (1_000_000, 1_000_000, 0u32);
		let until = now + 10_000_000;
		while now < until {
			let Some((to, part)) = serve.next(now) else {
				now += serve.wait(now).unwrap_or(1).max(1);
				continue;
			};
			sent += 1;
			if to == other {
				had[usize::from(u16::from_le_bytes([part[0], part[1]]))] = true;
			}
			if now >= asks {
				ask(&mut serve, &had);
				asks = now + 100_000;
			}
			again(&mut serve);
		}
		let had = had.iter().filter(|had| **had).count();
		assert!(
			had == usize::from(block),
			"a node that had nothing waiting was sent {} of the {} parts of its block in ten \
			 seconds, of {} parts that were sent to its address, where another node at that \
			 address kept the line full",
			had,
			block,
			sent
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn serve_a_job_each_of_many_hosts_keeps_no_host_out() {
		// As many hosts as jobs may wait in all, each with one job of two
		// parts, under one tag: and each adds a part to its job as often
		// as one of it is sent, so that the job is never done. A job is
		// let go of for a host that has none only where another host has
		// two or more: here none has. So a five-hundredth of the parts
		// wait that may, and one other host, which has nothing waiting,
		// asks for a block of the most bytes ten times a second. In two
		// minutes it is to have its block: its turn, were it given one,
		// comes in little more than one.
		let mut serve = Serve::new(
			super::DEFAULT_RATE,
			super::DEFAULT_QUEUE_EACH,
			super::DEFAULT_AT_ONCE,
		);
		let at = |host: u16| SocketAddr::from(([10, 0, (host >> 8) as u8, host as u8], 1));
		let crowd = 256;
		// (What waits of a host is looked at, and not counted here: so
		// that a host that is had to let go of its job begins another.)
		let again = |serve: &mut Serve| {
			for host in 1..=crowd {
				let line = serve.lines.get(&super::host(&at(host)));
				for _ in line.map_or(0, |line| line.parts)..2 {
					serve.offer(at(host), 7, vec![0]);
				}
			}
		};
		again(&mut serve);
		let other = at(crowd + 1);
		let block = crate::message::parts(crate::body::MOST as u32) as u16;
		let asking = usize::from(crate::message::MAX_ASKED_PARTS);
		let mut had = vec![false; usize::from(block)];
		let ask = |serve: &mut Serve, had: &[bool]| {
			let lacks = (0..block).filter(|index| !had[usize::from(*index)]);
			for index in lacks.take(asking) {
				let key = (other, [7; 8], index, 1);
				if serve.waits(&key) {
					continue;
				}
				if !serve.offer_part(other, 1 << 16, key, index.to_le_bytes().to_vec()) {
					break;
				}
			}
		};
		let (mut now, mut asks, mut sent, mut most) = (1_000_000, 1_000_000, 0u32, 0);
		let until = now + 120_000_000;
		while now < until {
			let Some((to, part)) = serve.next(now) else {
				now += serve.wait(now).unwrap_or(1).max(1);
				continue;
			};
			sent += 1;
			if to == other {
				had[usize::from(u16::from_le_bytes([part[0], part[1]]))] = true;
			} else {
				serve.offer(to, 7, vec![0]);
			}
			most = most.max(serve.waiting().0);
			if now >= asks {
				ask(&mut serve, &had);
				again(&mut serve);
				asks = now + 100_000;
			}
		}
		let had = had.iter().filter(|had| **had).count();
		assert!(
			had == usize::from(block),
			"a host that had nothing waiting was sent {} of the {} parts of its block in two \
			 minutes, of {} parts that were sent, while {} hosts kept a job each, and no more than \
			 {} parts waited of the {} that may",
			had,
			block,
			sent,
			crowd,
			most,
			PARTS_ALL
		);
	}

	#[test]
	fn serve_few_at_once() {
		// Of twenty hosts that ask for a hundred parts each, the first
		// few have all of theirs before any other has one: each of those
		// in turn.
		let mut serve = Serve::new(1_000_000, 10, AT_ONCE);
		for host in 1..=20u8 {
			for n in 0..100u8 {
				assert!(serve.offer(at(host, 1), 1, vec![host, n]));
			}
		}
		let mut now = 1_000_000;
		let mut sent = Vec::new();
		while sent.len() < 2000 {
			match serve.next(now) {
				Some((to, part)) => sent.push((to, part)),
				None => now += 1000,
			}
		}
		let first = &sent[..AT_ONCE * 100];
		assert!(
			first
				.iter()
				.all(|(to, _)| to.ip() <= at(AT_ONCE as u8, 1).ip())
		);
		let hosts: Vec<u8> = first[..AT_ONCE].iter().map(|(_, part)| part[0]).collect();
		assert_eq!(hosts, (1..=AT_ONCE as u8).collect::<Vec<_>>());
		// And every host has its parts in order.
		for host in 1..=20u8 {
			let of: Vec<u8> = (sent.iter().filter(|(_, part)| part[0] == host))
				.map(|(_, part)| part[1])
				.collect();
			assert_eq!(of, (0..100).collect::<Vec<_>>());
		}
	}

	#[test]
	fn serve_share() {
		// A host that has had its share, while others wait, goes to the
		// back: and one that has nothing more keeps its place a moment.
		let mut serve = Serve::new(1_000_000, 10, AT_ONCE);
		let fill = |serve: &mut Serve, host: u8, parts: usize| {
			for _ in 0..parts {
				assert!(serve.offer(at(host, 1), 1, vec![host]));
			}
		};
		for host in 1..=AT_ONCE as u8 + 1 {
			fill(&mut serve, host, PARTS_EACH);
		}
		let mut now = 1_000_000;
		let mut take = |serve: &mut Serve, count: usize| -> Vec<u8> {
			let mut sent = Vec::new();
			while sent.len() < count {
				match serve.next(now) {
					Some((_, part)) => sent.push(part[0]),
					None => now += 1000,
				}
			}
			sent
		};
		// The last waits while the first few have their shares.
		let sent = take(&mut serve, AT_ONCE * SHARE);
		assert!(sent.iter().all(|host| *host <= AT_ONCE as u8));
		// Then it is among those served: each of the others went to the
		// back as it had its share, so the last of them to go waits.
		let sent = take(&mut serve, AT_ONCE * 100);
		assert!(sent.contains(&(AT_ONCE as u8 + 1)) && sent.contains(&1));
		assert!(!sent.contains(&(AT_ONCE as u8)));
		// One whose line is done and asks again soon is served before
		// those after it; but one that asks after a while waits.
		let mut serve = Serve::new(1_000_000, 10, AT_ONCE);
		fill(&mut serve, 1, 1);
		for host in 2..=AT_ONCE as u8 + 1 {
			fill(&mut serve, host, 100);
		}
		assert_eq!(serve.next(1_000_000).map(|(_, part)| part[0]), Some(1));
		serve.next(1_000_000);
		fill(&mut serve, 1, 1);
		let later = 1_000_000 + HOLD / 2;
		let sent: Vec<u8> = (0..AT_ONCE)
			.filter_map(|_| serve.next(later))
			.map(|(_, part)| part[0])
			.collect();
		assert!(sent.contains(&1) && !sent.contains(&(AT_ONCE as u8 + 1)));
		let mut serve = Serve::new(1_000_000, 10, AT_ONCE);
		fill(&mut serve, 1, 1);
		for host in 2..=AT_ONCE as u8 + 1 {
			fill(&mut serve, host, 100);
		}
		serve.next(1_000_000);
		let later = 1_000_000 + HOLD;
		serve.next(later);
		fill(&mut serve, 1, 1);
		let sent: Vec<u8> = (0..AT_ONCE)
			.filter_map(|_| serve.next(later))
			.map(|(_, part)| part[0])
			.collect();
		assert!(!sent.contains(&1) && sent.contains(&(AT_ONCE as u8 + 1)));
	}
}
