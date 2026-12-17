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
//! What waits is held to so many jobs in all, so many of one host, and so
//! many parts of one host. What is asked for past that is not sent: it
//! is not answered at all, and whoever asked asks again, as for a part
//! that was lost. Where as many jobs wait in all as may, a host with
//! fewer than another still has one, and the other's last is let go of:
//! so that a few hosts that ask for much do not keep the rest out. And
//! no more parts wait in all than so many ([`PARTS_ALL`]), however many
//! hosts ask: where as many wait, a host with fewer than another still
//! has its part, and the one with the most lets go of the last of its
//! own. So what the node holds is not set by how many hosts ask of it.
//!
//! Nothing here sends anything, nor has a clock: what is to be sent is
//! given ([`Serve::offer`]), and taken at a time, in microseconds, when
//! it is due.

use crate::message::Check;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;

/// How many parts are sent a second, unless the node is told otherwise.
pub const DEFAULT_RATE: usize = 8192;
/// How many jobs wait to be served at the most, in all and of one host,
/// unless the node is told otherwise.
pub const DEFAULT_QUEUE: usize = 256;
pub const DEFAULT_QUEUE_EACH: usize = 32;
/// How many parts of one host's jobs wait at the most.
pub const PARTS_EACH: usize = 4096;
/// How many parts wait at the most, of all hosts: as many as sixteen
/// hosts' full lines, twice those that are served at once by default,
/// and some eight seconds of what is sent at the default rate. (Some
/// eighty megabytes, of parts of the most bytes.)
pub const PARTS_ALL: usize = 16 * PARTS_EACH;
/// How many parts, at the most, the host with the most that wait has let
/// go of at a time, where as many wait in all as may ([`PARTS_ALL`]): so
/// that it is not looked for again for each part that another is given.
const LET_GO: usize = 256;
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

/// The parts that wait to be sent.
pub struct Serve {
	/// How long a part takes, in microseconds; how many jobs may wait, in
	/// all and of one host; how many hosts are served at once.
	cost: u64,
	most: usize,
	each: usize,
	at_once: usize,
	/// The places of those served now, as found for each part.
	first: Vec<u64>,
	/// The lines, a host each; and the hosts by their places, the first
	/// first.
	lines: BTreeMap<SocketAddr, Line>,
	places: BTreeMap<u64, SocketAddr>,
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
	/// Parts to be sent at `rate` a second, of `most` jobs waiting at the
	/// most, `each` of one host, to `at_once` hosts at once.
	pub fn new(rate: usize, (most, each): (usize, usize), at_once: usize) -> Self {
		Self {
			cost: (1_000_000 / rate.max(1) as u64).max(1),
			most,
			each: each.min(most),
			at_once: at_once.max(1),
			first: Vec::new(),
			lines: BTreeMap::new(),
			places: BTreeMap::new(),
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
		let (same, jobs, room) = self.room(&to, tag);
		let room = room && (same || self.jobs < self.most || self.make_room(&host, jobs));
		// (A job that was let go of for this one let go of its parts too.)
		let room = room && (self.waiting < PARTS_ALL || self.make_part_room(&host));
		if !room {
			self.refused += 1;
			return false;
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
		line.parts += 1;
		self.waiting += 1;
		true
	}

	/// Whether the part `key` waits to be sent already: so that it is not
	/// made again only to be let go of ([`Serve::offer_part`]).
	pub fn waits(&self, key: &Key) -> bool {
		let line = self.lines.get(&host(&key.0));
		line.is_some_and(|line| line.keys.contains(key))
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
		let jobs_room = same || self.jobs < self.most || self.lines.iter().any(most);
		room && jobs_room && (self.waiting < PARTS_ALL || self.most_parts(&host).is_some())
	}

	/// Of the hosts but `host` and but those served now ([`Serve::served`]),
	/// the one with the most parts waiting, where it has more than one more
	/// than `host` has: and how many more. Those served now are not made to
	/// let go of what they are being sent, else the few that are served at
	/// once, which hold the most, are those that let go, and are no sooner
	/// done than the rest. (They hold half of what may wait in all, at the
	/// most: so where it is full, others hold the rest.)
	fn most_parts(&self, host: &SocketAddr) -> Option<(SocketAddr, usize)> {
		let own = self.lines.get(host).map_or(0, |line| line.parts);
		let served = self.served();
		let most = (self.lines.iter())
			.filter(|(other, line)| *other != host && !served.contains(&line.place));
		let (other, line) = most.max_by_key(|(_, line)| line.parts)?;
		(line.parts > own + 1).then_some((*other, line.parts - own))
	}

	/// The places of the hosts served now: the first so many ([`Serve::next`])
	/// whose lines are not done.
	fn served(&self) -> Vec<u64> {
		(self.places.iter())
			.filter(|(_, host)| self.lines[*host].done.is_none())
			.map(|(place, _)| *place)
			.take(self.at_once)
			.collect()
	}

	/// Room for a part of `host`, where as many parts wait in all as may
	/// ([`PARTS_ALL`]): the host with the most lets go of the last of its
	/// parts, where it has more than one more than this, of as many as
	/// half of what it has more, and no more than so many ([`LET_GO`]).
	/// Whether there is room now. So hosts that each ask for a line full
	/// do not, however many, have the node hold more than so much; and
	/// whoever holds the most is refused first, and each comes to have a
	/// like share. What is let go of is not sent, and is asked for again,
	/// as what was lost. (The host keeps more than this has, and so its
	/// first job.)
	fn make_part_room(&mut self, host: &SocketAddr) -> bool {
		let Some((other, more)) = self.most_parts(host) else {
			return false;
		};
		let line = self.lines.get_mut(&other).expect("a line that was found");
		let mut gone = (more / 2).clamp(1, LET_GO);
		while gone > 0 {
			let job = line.jobs.back_mut().expect("a line keeps a part");
			let (key, _) = job.parts.pop_back().expect("a job has a part");
			if let Some(key) = key {
				line.keys.remove(&key);
			}
			if job.parts.is_empty() {
				line.jobs.pop_back();
				self.jobs -= 1;
			}
			line.parts -= 1;
			self.waiting -= 1;
			self.refused += 1;
			gone -= 1;
		}
		true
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
		for (key, _) in &gone.parts {
			if let Some(key) = key {
				line.keys.remove(key);
			}
		}
		line.parts -= gone.parts.len();
		self.jobs -= 1;
		self.waiting -= gone.parts.len();
		self.refused += gone.parts.len() as u64;
		true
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
		line.parts -= 1;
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
	use crate::serve::{BURST, HOLD, LET_GO, PARTS_ALL, PARTS_EACH, SHARE, Serve};

	const AT_ONCE: usize = 8;
	use std::net::SocketAddr;

	fn at(host: u8, port: u16) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], port))
	}

	#[test]
	fn serve_paced() {
		// At a thousand a second: a part each millisecond, and after a
		// while of none, a few at once.
		let mut serve = Serve::new(1000, (100, 100), AT_ONCE);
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
		let mut serve = Serve::new(8192, (100, 100), AT_ONCE);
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
		let mut serve = Serve::new(1_000_000, (100, 100), AT_ONCE);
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
		let mut serve = Serve::new(1_000_000, (100, 10), AT_ONCE);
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
		// No more jobs wait than there is room for: in all, and of a
		// host. A part of a job that waits goes with it.
		let mut serve = Serve::new(1000, (3, 2), AT_ONCE);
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
		let mut serve = Serve::new(1000, (10, 10), AT_ONCE);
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
		// ask. And where as many wait, a host with fewer still has its
		// parts, and the one with the most is refused first: but those
		// served now let go of nothing, and are done as soon as they
		// would have been.
		let mut serve = Serve::new(1000, (256, 32), AT_ONCE);
		let at = |host: u16| SocketAddr::from(([10, 0, (host >> 8) as u8, host as u8], 1));
		let hosts = 64u16;
		for host in 1..=hosts {
			for n in 0..PARTS_EACH {
				serve.offer(at(host), 1, vec![n as u8; 1]);
				assert!(serve.waiting().0 <= PARTS_ALL, "host {} part {}", host, n);
			}
		}
		assert_eq!(serve.waiting().0, PARTS_ALL);
		for host in 1..=AT_ONCE as u16 {
			let line = &serve.lines[&super::host(&at(host))];
			assert_eq!(line.parts, PARTS_EACH, "host {} served first let go", host);
		}
		// The last, which asked when all was full, has a like share.
		let share = PARTS_ALL / hosts as usize;
		let last = serve.lines[&super::host(&at(hosts))].parts;
		assert!(last + 2 * LET_GO >= share, "{} of {}", last, share);
		// One that has none has room, and takes it of the one with the
		// most: who is refused, having the most.
		let new = at(hosts + 1);
		assert!(serve.takes(&new, 1));
		assert!(serve.offer(new, 1, vec![0]));
		while serve.waiting().0 < PARTS_ALL {
			assert!(serve.offer(new, 1, vec![0]));
		}
		let most = serve.lines.iter().max_by_key(|(_, line)| line.parts);
		let most = *most.unwrap().0;
		assert!(!serve.takes(&most, 1));
		assert!(!serve.offer(most, 1, vec![0]));
		// And all of what waits is sent, each part once.
		let mut sent = 0;
		let mut now = 1_000_000;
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
	fn serve_few_at_once() {
		// Of twenty hosts that ask for a hundred parts each, the first
		// few have all of theirs before any other has one: each of those
		// in turn.
		let mut serve = Serve::new(1_000_000, (100, 10), AT_ONCE);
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
		let mut serve = Serve::new(1_000_000, (100, 10), AT_ONCE);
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
		let mut serve = Serve::new(1_000_000, (100, 10), AT_ONCE);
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
		let mut serve = Serve::new(1_000_000, (100, 10), AT_ONCE);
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
