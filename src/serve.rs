//! What the node serves of what peers ask for, at a pace.
//!
//! A peer asks for parts of a block, of a transaction, of a piece of the
//! state, or of anything else that is more than a datagram, and the node
//! sends them. They are not sent as they are asked for: they wait here,
//! a line for each host, and go out a few at a time, at no more than so
//! many a second in all ([`Serve::next`]), a part of each host's line in
//! turn. So one peer that asks for much has the node send no faster, and
//! takes no more of what it sends than its turn, however much it asks.
//!
//! What waits is held to so many parts in all, and so many of one host.
//! What is asked for past that is not sent: it is not answered at all,
//! and whoever asked asks again, as for a part that was lost.
//!
//! Nothing here sends anything, nor has a clock: what is to be sent is
//! given at a time ([`Serve::offer`]), and taken at a time, in
//! microseconds, when it is due.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Bound;

/// How many parts are sent a second, unless the node is told otherwise.
pub const DEFAULT_RATE: usize = 8192;
/// How many parts wait to be sent at the most, in all and of one host,
/// unless the node is told otherwise.
pub const DEFAULT_QUEUE: usize = 16_384;
pub const DEFAULT_QUEUE_EACH: usize = 4096;
/// How many parts may go out at once, after a while that none did.
const BURST: u64 = 32;

/// What a host is: its address, of no port; or, of the machine itself,
/// where every node is at one address, the address and its port.
fn host(addr: &SocketAddr) -> SocketAddr {
	match addr.ip().is_loopback() {
		true => *addr,
		false => SocketAddr::new(addr.ip(), 0),
	}
}

/// The parts that wait to be sent.
pub struct Serve {
	/// How long a part takes, in microseconds; and how many parts may
	/// wait, in all and of one host.
	cost: u64,
	most: usize,
	each: usize,
	/// The lines, a host each: what is to be sent, to where, as bytes.
	lines: BTreeMap<SocketAddr, VecDeque<(SocketAddr, Vec<u8>)>>,
	waiting: usize,
	/// The host whose turn it last was.
	turn: Option<SocketAddr>,
	/// When the next part is due, in microseconds.
	due: u64,
	/// How many parts were not taken, there being no room.
	refused: u64,
}

impl Serve {
	/// Parts to be sent at `rate` a second, `most` of them waiting at
	/// the most, `each` of one host.
	pub fn new(rate: usize, most: usize, each: usize) -> Self {
		Self {
			cost: (1_000_000 / rate.max(1) as u64).max(1),
			most,
			each: each.min(most),
			lines: BTreeMap::new(),
			waiting: 0,
			turn: None,
			due: 0,
			refused: 0,
		}
	}

	/// Has `bytes` wait to be sent to `to`, if there is room for it:
	/// whether there was.
	pub fn offer(&mut self, to: SocketAddr, bytes: Vec<u8>) -> bool {
		let host = host(&to);
		let line = self.lines.get(&host).map_or(0, VecDeque::len);
		if self.waiting >= self.most || line >= self.each {
			self.refused += 1;
			return false;
		}
		self.lines.entry(host).or_default().push_back((to, bytes));
		self.waiting += 1;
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
		let sent = line.pop_front();
		if line.is_empty() {
			self.lines.remove(&host);
		}
		self.turn = Some(host);
		self.waiting -= 1;
		self.due += self.cost;
		sent
	}

	/// How long, from `now`, until the next part is due: none, if none
	/// waits.
	pub fn wait(&self, now: u64) -> Option<u64> {
		(self.waiting > 0).then(|| self.due.saturating_sub(now))
	}

	/// How many parts wait, and how many were not taken.
	pub fn waiting(&self) -> usize {
		self.waiting
	}

	pub fn refused(&self) -> u64 {
		self.refused
	}
}

#[cfg(test)]
mod test {
	use crate::serve::{BURST, Serve};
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
			assert!(serve.offer(at(1, 1), vec![n]));
		}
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
		assert_eq!(serve.waiting(), 50 - 33);
	}

	#[test]
	fn serve_in_turn() {
		// Each host has its turn, and each its parts in the order they
		// were asked for: two ports of one host are one host.
		let mut serve = Serve::new(1_000_000, 100, 100);
		for n in 0..3u8 {
			serve.offer(at(1, 1), vec![10 + n]);
			serve.offer(at(1, 2), vec![20 + n]);
			serve.offer(at(2, 1), vec![30 + n]);
		}
		let sent: Vec<u8> = (0..9)
			.filter_map(|_| serve.next(1_000_000))
			.map(|sent| sent.1[0])
			.collect();
		assert_eq!(sent, [10, 30, 20, 31, 11, 32, 21, 12, 22]);
		assert_eq!(serve.wait(1_000_000), None);
	}

	#[test]
	fn serve_full() {
		// No more waits than there is room for: in all, and of a host.
		let mut serve = Serve::new(1000, 5, 3);
		for _ in 0..3 {
			assert!(serve.offer(at(1, 1), vec![1]));
		}
		assert!(!serve.offer(at(1, 2), vec![1]));
		assert!(serve.offer(at(2, 1), vec![2]));
		assert!(serve.offer(at(3, 1), vec![3]));
		assert!(!serve.offer(at(4, 1), vec![4]));
		assert_eq!((serve.waiting(), serve.refused()), (5, 2));
		// And room again once some are sent.
		serve.next(1_000_000);
		assert!(serve.offer(at(4, 1), vec![4]));
	}
}
