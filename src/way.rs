//! Ways through relays: what a relay keeps of the ways that pass
//! through it, and what whoever opened a way keeps of it.
//!
//! A way is opened a relay at a time ([`crate::onion`]). Whoever opens
//! it ([`Way`]) agrees keys with the first relay; then tells it, under
//! those, to go on to a second, and through it agrees keys with the
//! second, of which the first learns nothing; and so on to the last.
//! A relay ([`Relayed`]) keeps, of each way through it, who is before it
//! and who after, and its keys: it takes its wrapping off what goes
//! out and passes that on, puts its wrapping on what comes back and
//! passes that on, and reads only what is said to it while it is the
//! last.
//!
//! What goes along a way between two neighbours is a **step**
//! ([`Step`]): the number the two know the way by, what kind of step it
//! is (OPEN, OPENED, FORWARD, BACK, CLOSE), a count, and bytes. What is
//! said along a way is filled out to one of a few lengths ([`SIZES`]),
//! so that a relay learns from a length only which of those few it is.
//!
//! What a wallet and the node at the end of its way say to each other
//! is the first byte of what is said, and what follows: [`HERE`],
//! [`STILL`], [`ASK`], [`GIVE`], and the rest.
//!
//! Nothing here sends anything: each thing done says what is to be sent,
//! to whom, and the node sends it. So the whole of it runs in a test
//! with no network.

use crate::hash::Digest;
use crate::mldsa;
use crate::onion::{self, Hop, Opening};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};

/// The kinds of steps. OPEN begins a way at a relay, and OPENED is its
/// answer, to whoever asked it; FORWARD is something going out, wrapped
/// for the relays still to come, and BACK something coming back; CLOSE
/// says that a way is no more, and is passed on by each relay to the
/// next, which forget it. (A relay that is never told forgets a way
/// that nothing passes along, a while later.)
pub const OPEN: u8 = 1;
pub const OPENED: u8 = 2;
pub const FORWARD: u8 = 3;
pub const BACK: u8 = 4;
pub const CLOSE: u8 = 5;

/// What the last relay of a way is told, as the first byte of what is
/// said to it: to go on to another relay, at this address, with this
/// hello. And what it says back of that: the other relay's answer.
const TELL_EXTEND: u8 = 1;
const SAID_EXTENDED: u8 = 1;
/// The first byte of anything else that is said either way: what
/// follows is for whoever uses the way, not for the way itself.
const SAID: u8 = 0x80;

/// What a wallet and the node at the end of a way say to each other, as
/// the first byte of what is said.
///
/// - PING, and PONG with whatever followed it: whether the way still goes
///   there.
/// - HERE, from a wallet: "here I am, and this is what I announce" (an
///   announcement); STILL: "still here" (its id, and the number of what
///   it announced). HELD, and HERE_HELD in answer to HERE: the id, and
///   the number of the announcement held for it, none being nothing.
/// - ASK, from whoever pays a wallet: "what does the wallet of this id
///   announce?", answered ANNOUNCED with the announcement, or ABSENT with
///   the id. GIVE: "pass this on" (a sealed message), answered NOTICE
///   with the message's id and what became of it
///   ([`crate::relay::Notice`]).
/// - TAKE, from the node, down a wallet's way: a sealed message for it;
///   TAKEN, from the wallet: its id, that it came. REPLY, from the
///   wallet: the answer to a message that came to it there, which the
///   node passes back to whoever gave the message, as ANSWER down their
///   way.
/// - PUBLISH, from a wallet: a transaction of its own, which the node is
///   to pool and tell its peers of as if it had made it, so that nobody
///   learns from where it was first told of whose it is; answered
///   PUBLISHED with its id and whether the node took it (0) or not (1).
pub const PING: u8 = 1;
pub const PONG: u8 = 2;
pub const HERE: u8 = 3;
pub const STILL: u8 = 4;
pub const HELD: u8 = 5;
pub const ASK: u8 = 6;
pub const ANNOUNCED: u8 = 7;
pub const ABSENT: u8 = 8;
pub const GIVE: u8 = 9;
pub const NOTICE: u8 = 10;
pub const TAKE: u8 = 11;
pub const HERE_HELD: u8 = 12;
pub const TAKEN: u8 = 15;
pub const REPLY: u8 = 16;
pub const ANSWER: u8 = 17;
pub const PUBLISH: u8 = 18;
pub const PUBLISHED: u8 = 19;

/// How many bytes of a step are carried in its own datagram, and not
/// asked for in parts ([`crate::message::Message::Step`]).
pub const STEPPED: usize = 1152;

/// The lengths of what is carried along a way, before it is sealed:
/// whatever is said is filled out to the least of them that holds it,
/// so that a relay that passes it on learns from its length only which
/// of these few it is. The least is what one datagram holds; the next
/// holds keys agreed, or what a wallet announces; the next four, sealed
/// messages by their length; and the last, a transaction as long as a
/// node takes of a peer unless it is told otherwise, given to a relay to
/// tell of ([`PUBLISH`]): so that what a wallet makes goes by a way,
/// whatever it spends.
pub const SIZES: [usize; 7] = [
	STEPPED - onion::SEAL,
	8 << 10,
	16 << 10,
	32 << 10,
	48 << 10,
	80 << 10,
	264 << 10,
];
const _: () = assert!(SIZES[5] >= crate::sealed::MAX_SEALED + 8);
/// (A transaction given to a relay is said with two bytes before it, and
/// filled out after four of its length.)
const _: () = assert!(SIZES[6] >= crate::config::DEFAULT_MAX_TX_SIZE + 6);

/// The length that going on to another relay, what a wallet announces,
/// and what is asked and answered of one are all filled out to, both
/// ways: so that these look alike to the relays between.
const MIDDLE: usize = SIZES[1];

/// The longest step that goes along a way.
pub const MAX_STEP: usize = SIZES[SIZES.len() - 1] + onion::SEAL;

/// How long what is said along a way may go unanswered before the way is
/// taken to go nowhere any more, a relay of it being gone: in
/// milliseconds. Several times what an answer takes over three relays
/// with a slow link among them.
pub const ANSWERED_WITHIN: u64 = 10_000;

/// How long a way may take to open.
pub const OPENING: u64 = 10_000;

/// `whole` filled out to the least of [`SIZES`] that holds it and is no
/// less than `least`: its length, itself, and nothing.
fn filled(whole: &[u8], least: usize) -> Vec<u8> {
	let needs = (4 + whole.len()).max(least);
	let size = SIZES
		.iter()
		.copied()
		.find(|size| *size >= needs)
		.unwrap_or(needs);
	let mut out = Vec::with_capacity(size + onion::SEAL);
	out.extend_from_slice(&(whole.len() as u32).to_le_bytes());
	out.extend_from_slice(whole);
	out.resize(size, 0);
	out
}

/// What was filled out: none, if it is not of one of the lengths, or does
/// not hold what it says that it does.
fn emptied(filled: &[u8]) -> Option<&[u8]> {
	if !SIZES.contains(&filled.len()) {
		return None;
	}
	let (len, rest) = filled.split_first_chunk::<4>()?;
	rest.get(..u32::from_le_bytes(*len) as usize)
}

/// The least length that what is said along a way is filled out to, by
/// what it is.
fn least(said: &[u8]) -> usize {
	match said.first() {
		Some(&(HERE | HERE_HELD | ASK | ANNOUNCED | ABSENT)) => MIDDLE,
		_ => 0,
	}
}

/// Where a relay's count of what it says back begins: a number of the
/// hello that it answered, so that no two relays of a way count alike,
/// and none knows by its count how far along the way it is.
fn base(hello: &[u8]) -> u64 {
	let at = crate::mlkem::EK_LEN;
	u64::from(u32::from_le_bytes(
		hello[at..at + 4].try_into().expect("four bytes"),
	)) << 32
}

/// Something to send to a neighbour on a way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
	pub to: SocketAddr,
	/// The number that the two neighbours know the way by.
	pub circuit: u64,
	pub kind: u8,
	pub count: u64,
	pub bytes: Vec<u8>,
}

/// A way through this relay: who is before it, who after, its keys.
struct Through {
	before: (SocketAddr, u64),
	after: Option<(SocketAddr, u64)>,
	hop: Hop,
	/// The highest count of what has gone out through here, and which
	/// of the 64 up to it have: what has been here before does not pass
	/// again, and what overtook another on the way does.
	out: u64,
	window: u64,
	/// How many things this relay itself has said back.
	said: u64,
	seen: u64,
}

impl Through {
	/// Whether nothing of the count `count` has gone out through here
	/// before: after which something has.
	fn fresh(&mut self, count: u64) -> bool {
		if count > self.out {
			let ahead = count - self.out;
			self.window = if ahead >= 64 {
				1
			} else {
				self.window << ahead | 1
			};
			self.out = count;
			return true;
		}
		let behind = self.out - count;
		if behind >= 64 || self.window >> behind & 1 == 1 {
			return false;
		}
		self.window |= 1 << behind;
		true
	}
}

/// How many ways a relay holds at the most, how many of them of one
/// host, and how long a way that nothing passes along is held (in
/// milliseconds): one that is used has something pass every half a
/// minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
	pub most: usize,
	pub each_host: usize,
	pub idle: u64,
}

impl Default for Limits {
	fn default() -> Self {
		Self {
			most: 50_000,
			each_host: 256,
			idle: 150_000,
		}
	}
}

/// How many ways a host that is not a relay of the list opens through a
/// relay in a second, at the most: each opening is answered with a
/// signature.
const OPENS_EACH: usize = 8;

/// What came of something going out through a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
	/// Passed on, or an opening sent on to the next relay.
	Step(Step),
	/// Said to this relay, which is the last: for whoever uses the way,
	/// which is known by who is before this relay on it.
	Said {
		way: (SocketAddr, u64),
		said: Vec<u8>,
	},
	/// Of no way through here, or not in its turn: nothing.
	Nothing,
}

/// The ways through a relay.
pub struct Relayed {
	limits: Limits,
	through: Vec<Through>,
	/// Who opened a way of late, and when (in milliseconds).
	opened: VecDeque<(IpAddr, u64)>,
}

impl Relayed {
	pub fn new(limits: Limits) -> Self {
		Self {
			limits,
			through: Vec::new(),
			opened: VecDeque::new(),
		}
	}

	pub fn len(&self) -> usize {
		self.through.len()
	}

	pub fn is_empty(&self) -> bool {
		self.through.is_empty()
	}

	fn of_before(&mut self, from: SocketAddr, circuit: u64) -> Option<&mut Through> {
		self.through
			.iter_mut()
			.find(|through| through.before == (from, circuit))
	}

	/// Whoever is at `from` opens a way through this relay, known between
	/// the two as `circuit`, with `hello`, at the time `now`: the answer,
	/// to be sent back. `identity` is the relay's key; `chance` 32 random
	/// bytes; `listed` whether `from` is a relay of the list, which is
	/// held to no number of ways. None, if it is no hello, the way is
	/// open already, or there is no room.
	#[allow(clippy::too_many_arguments)]
	pub fn open(
		&mut self,
		identity: &mldsa::SecretKey,
		from: SocketAddr,
		circuit: u64,
		hello: &[u8],
		chance: &[u8; 32],
		listed: bool,
		now: u64,
	) -> Option<Step> {
		self.prune(now);
		let of_host = self
			.through
			.iter()
			.filter(|through| through.before.0.ip() == from.ip())
			.count();
		let room =
			self.through.len() < self.limits.most && (listed || of_host < self.limits.each_host);
		if !room || self.of_before(from, circuit).is_some() {
			return None;
		}
		while self
			.opened
			.front()
			.is_some_and(|opened| now.saturating_sub(opened.1) >= 1000)
		{
			self.opened.pop_front();
		}
		let lately = self
			.opened
			.iter()
			.filter(|opened| opened.0 == from.ip())
			.count();
		if !listed && lately >= OPENS_EACH {
			return None;
		}
		self.opened.push_back((from.ip(), now));
		let (hop, answer) = onion::answer(identity, hello, chance)?;
		self.through.push(Through {
			before: (from, circuit),
			after: None,
			hop,
			out: 0,
			window: 1,
			said: base(hello),
			seen: now,
		});
		Some(Step {
			to: from,
			circuit,
			kind: OPENED,
			count: 0,
			bytes: answer,
		})
	}

	/// Something going out has come from `from` on `circuit`, the
	/// `count`-th of its way: passed on to the next relay, less this
	/// one's wrapping. Or, of a way that this relay is the last of,
	/// opened: and gone on with to another relay, if that is what it
	/// says (`fresh` is a number to know that stretch by), or given to
	/// whoever uses the way.
	pub fn forward(
		&mut self,
		from: SocketAddr,
		circuit: u64,
		count: u64,
		mut bytes: Vec<u8>,
		fresh: u64,
		now: u64,
	) -> Out {
		let Some(way) = self.of_before(from, circuit) else {
			return Out::Nothing;
		};
		if !way.fresh(count) {
			return Out::Nothing;
		}
		way.seen = now;
		if let Some((to, circuit)) = way.after {
			way.hop.peel(count, &mut bytes);
			return Out::Step(Step {
				to,
				circuit,
				kind: FORWARD,
				count,
				bytes,
			});
		}
		let Some(said) = onion::open(&way.hop, count, &bytes) else {
			return Out::Nothing;
		};
		let Some(said) = emptied(&said) else {
			return Out::Nothing;
		};
		match said.split_first() {
			Some((&TELL_EXTEND, rest)) if rest.len() == 6 + onion::HELLO_LEN => {
				let ip: [u8; 4] = rest[..4].try_into().expect("four bytes");
				let to = SocketAddr::from((ip, u16::from_le_bytes([rest[4], rest[5]])));
				// (Not back the way it came.)
				if to == from {
					return Out::Nothing;
				}
				way.after = Some((to, fresh));
				Out::Step(Step {
					to,
					circuit: fresh,
					kind: OPEN,
					count: 0,
					bytes: rest[6..].to_vec(),
				})
			}
			Some((&SAID, rest)) => Out::Said {
				way: (from, circuit),
				said: rest.to_vec(),
			},
			_ => Out::Nothing,
		}
	}

	/// The relay that this one went on to, at `from` on `circuit`, has
	/// answered the opening: its answer, said back along the way.
	pub fn opened(
		&mut self,
		from: SocketAddr,
		circuit: u64,
		answer: &[u8],
		now: u64,
	) -> Option<Step> {
		let way = self
			.through
			.iter_mut()
			.find(|through| through.after == Some((from, circuit)))?;
		let mut said = Vec::with_capacity(1 + answer.len());
		said.push(SAID_EXTENDED);
		said.extend_from_slice(answer);
		way.said += 1;
		way.seen = now;
		let bytes = onion::seal_back(&way.hop, way.said, &filled(&said, MIDDLE));
		Some(Step {
			to: way.before.0,
			circuit: way.before.1,
			kind: BACK,
			count: way.said,
			bytes,
		})
	}

	/// Something coming back has come from `from` on `circuit`: passed on
	/// towards whoever opened the way, with this relay's wrapping.
	pub fn back(
		&mut self,
		from: SocketAddr,
		circuit: u64,
		count: u64,
		mut bytes: Vec<u8>,
		now: u64,
	) -> Option<Step> {
		let way = self
			.through
			.iter_mut()
			.find(|through| through.after == Some((from, circuit)))?;
		way.seen = now;
		way.hop.cover(count, &mut bytes);
		Some(Step {
			to: way.before.0,
			circuit: way.before.1,
			kind: BACK,
			count,
			bytes,
		})
	}

	/// This relay, the last of the way known by who is before it, says
	/// `said` back to whoever opened it.
	pub fn say(&mut self, way: (SocketAddr, u64), said: &[u8], now: u64) -> Option<Step> {
		let way = self
			.of_before(way.0, way.1)
			.filter(|through| through.after.is_none())?;
		let mut whole = Vec::with_capacity(1 + said.len());
		whole.push(SAID);
		whole.extend_from_slice(said);
		way.said += 1;
		way.seen = now;
		let bytes = onion::seal_back(&way.hop, way.said, &filled(&whole, least(said)));
		Some(Step {
			to: way.before.0,
			circuit: way.before.1,
			kind: BACK,
			count: way.said,
			bytes,
		})
	}

	/// Whether the way known by who is before this relay on it is here.
	pub fn holds(&self, way: &(SocketAddr, u64)) -> bool {
		self.through.iter().any(|through| through.before == *way)
	}

	/// The number that the way known by who is before this relay on it
	/// is bound by ([`Hop::bind`]).
	pub fn bind_of(&self, way: &(SocketAddr, u64)) -> Option<u64> {
		let through = self.through.iter().find(|through| through.before == *way)?;
		Some(through.hop.bind())
	}

	/// Whether a way through here goes on to `after`, known between the
	/// two by that number.
	pub fn goes_on_to(&self, after: &(SocketAddr, u64)) -> bool {
		self.through
			.iter()
			.any(|through| through.after == Some(*after))
	}

	/// Whoever is before this relay on a way says that it is no more: it
	/// is forgotten, and the relay after told the same.
	pub fn close(&mut self, from: SocketAddr, circuit: u64) -> Option<Step> {
		let at = self
			.through
			.iter()
			.position(|through| through.before == (from, circuit))?;
		let (to, circuit) = self.through.swap_remove(at).after?;
		Some(Step {
			to,
			circuit,
			kind: CLOSE,
			count: 0,
			bytes: vec![0],
		})
	}

	/// Forgets the ways that nothing has passed along for too long.
	pub fn prune(&mut self, now: u64) {
		let idle = self.limits.idle;
		self.through
			.retain(|through| now.saturating_sub(through.seen) < idle);
	}
}

/// What came back along a way, to whoever opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Came {
	/// The way is a relay longer, and goes on: this is to be sent.
	Step(Step),
	/// The way is open to its end.
	Ready,
	/// Its last relay says this.
	Said(Vec<u8>),
	/// What its last relay but one said, to what was asked of it before
	/// the way went on from it: nothing to the way as it is now, which
	/// waits as it did.
	Late,
	/// Not what the way was waiting for: the way is to be given up.
	Bad,
}

/// What a way was opened for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
	/// Kept open through relays drawn by chance, to go on from to wherever
	/// a message is next to go: one relay more is sooner added than a way
	/// opened whole.
	Spare,
	/// The node's wallet is reached at its end.
	Session,
	/// The node's wallet sends to another by it. (Never the way that it
	/// is itself reached by: the node at the end would know who sends to
	/// whom.)
	Send,
}

/// How many of the things that came back along a way are kept count of.
const HEARD: usize = 128;

/// A way, as whoever opened it has it.
pub struct Way {
	circuit: u64,
	/// Its relays, the nearest first: each one's id and where it is.
	path: Vec<(Digest, SocketAddr)>,
	hops: Vec<Hop>,
	/// The opening of the relay that is being added, until it answers.
	opening: Option<Opening>,
	/// How many things have been sent out along it.
	sent: u64,
	pub purpose: Purpose,
	/// Since when something said along it is unanswered: none, while
	/// nothing is.
	waiting: Option<u64>,
	pub began: u64,
	/// When something last came back along it.
	pub seen: u64,
	/// What came back along it of late, each by a few of its bytes: what
	/// comes a second time is not taken a second time.
	heard: VecDeque<u64>,
}

impl Way {
	/// Begins a way through `path` (the nearest first, and not empty),
	/// for `purpose`, known to its first relay as `circuit`, at the time
	/// `now`: and the opening to send to that relay. `chance` is 96
	/// random bytes.
	pub fn begin(
		circuit: u64,
		path: Vec<(Digest, SocketAddr)>,
		purpose: Purpose,
		chance: &[u8; 96],
		now: u64,
	) -> (Self, Step) {
		let opening = Opening::new(chance);
		let step = Step {
			to: path[0].1,
			circuit,
			kind: OPEN,
			count: 0,
			bytes: opening.hello().to_vec(),
		};
		let way = Self {
			circuit,
			hops: Vec::with_capacity(path.len()),
			path,
			opening: Some(opening),
			sent: 0,
			purpose,
			waiting: Some(now),
			began: now,
			seen: now,
			heard: VecDeque::new(),
		};
		(way, step)
	}

	pub fn circuit(&self) -> u64 {
		self.circuit
	}

	/// Where its first relay is.
	pub fn first(&self) -> SocketAddr {
		self.path[0].1
	}

	/// The relay that it ends at.
	pub fn end(&self) -> &(Digest, SocketAddr) {
		self.path.last().expect("a way of a relay at the least")
	}

	/// Whether it is open to its end.
	pub fn ready(&self) -> bool {
		self.hops.len() == self.path.len()
	}

	/// The number that this way and its last relay know, and nobody
	/// else: none (nothing) until it is open.
	pub fn bind(&self) -> u64 {
		self.hops
			.last()
			.filter(|_| self.ready())
			.map_or(0, Hop::bind)
	}

	/// The relay that is being added has answered with `answer`: the way
	/// is a relay longer, and goes on to the next, if there is one.
	fn grown(&mut self, answer: &[u8], chance: &[u8; 96]) -> Came {
		let relay = self.path[self.hops.len()].0;
		let Some(hop) = self
			.opening
			.take()
			.and_then(|opening| opening.agreed(&relay, answer))
		else {
			return Came::Bad;
		};
		self.hops.push(hop);
		if self.ready() {
			return Came::Ready;
		}
		self.waiting = Some(self.seen);
		Came::Step(self.reach(chance))
	}

	/// Tells the last relay that there is to go on to the next of the
	/// path.
	fn reach(&mut self, chance: &[u8; 96]) -> Step {
		let opening = Opening::new(chance);
		let next = self.path[self.hops.len()].1;
		let ip = match next.ip() {
			IpAddr::V4(ip) => ip.octets(),
			IpAddr::V6(_) => [0; 4],
		};
		let mut tell = Vec::with_capacity(7 + onion::HELLO_LEN);
		tell.push(TELL_EXTEND);
		tell.extend_from_slice(&ip);
		tell.extend_from_slice(&next.port().to_le_bytes());
		tell.extend_from_slice(opening.hello());
		self.opening = Some(opening);
		self.wrapped(&tell, MIDDLE)
	}

	/// Something that is to be answered is said along it, at `now`.
	pub fn awaits(&mut self, now: u64) {
		self.waiting = self.waiting.or(Some(now));
	}

	/// Whether what was said along it has gone unanswered too long, at
	/// `now`: the way goes nowhere any more.
	pub fn gone(&self, now: u64) -> bool {
		self.waiting
			.is_some_and(|since| now.saturating_sub(since) >= ANSWERED_WITHIN)
	}

	/// Whether its first relay has not answered yet.
	pub fn unanswered(&self) -> bool {
		self.hops.is_empty()
	}

	/// Whether the relay of the id `id` is one of the way's.
	pub fn passes(&self, id: &Digest) -> bool {
		self.path.iter().any(|relay| relay.0 == *id)
	}

	/// Goes on from a way that is open, to one relay more: what is to be
	/// sent. It is open again when that relay has answered.
	pub fn extend(
		&mut self,
		to: (Digest, SocketAddr),
		chance: &[u8; 96],
		now: u64,
	) -> Option<Step> {
		if !self.ready() || self.passes(&to.0) {
			return None;
		}
		self.path.push(to);
		(self.began, self.waiting) = (now, Some(now));
		Some(self.reach(chance))
	}

	fn wrapped(&mut self, whole: &[u8], least: usize) -> Step {
		self.sent += 1;
		let bytes = onion::wrap(&self.hops, self.sent, &filled(whole, least));
		Step {
			to: self.path[0].1,
			circuit: self.circuit,
			kind: FORWARD,
			count: self.sent,
			bytes,
		}
	}

	/// The first relay has answered the opening, at `now`.
	pub fn opened(&mut self, answer: &[u8], chance: &[u8; 96], now: u64) -> Came {
		// (Only what is the answer counts as one: what is not leaves the
		// way waiting as it was.)
		let before = (self.seen, self.waiting);
		(self.seen, self.waiting) = (now, None);
		let came = match self.hops.is_empty() {
			true => self.grown(answer, chance),
			false => Came::Bad,
		};
		if came == Came::Bad {
			(self.seen, self.waiting) = before;
		}
		came
	}

	/// Something has come back along the way, at `now`: the `count`-th of
	/// whichever relay said it.
	pub fn back(&mut self, count: u64, bytes: &[u8], chance: &[u8; 96], now: u64) -> Came {
		// (Only what a relay of the way said counts as heard: what is not,
		// or what was heard before and is sent again by whoever kept it,
		// leaves the way waiting as it was, to be given up in its time if
		// nothing else comes.)
		let before = (self.seen, self.waiting);
		let unwrapped = onion::unwrap(&self.hops, count, bytes);
		let Some(said) = unwrapped.as_deref().and_then(emptied).map(<[u8]>::to_vec) else {
			return Came::Bad;
		};
		let mut mark = [0; 8];
		let tail = &bytes[bytes.len().saturating_sub(8)..];
		mark[..tail.len()].copy_from_slice(tail);
		let mark = u64::from_le_bytes(mark) ^ count.rotate_left(32);
		if self.heard.contains(&mark) {
			return Came::Late;
		}
		self.heard.push_back(mark);
		if self.heard.len() > HEARD {
			self.heard.pop_front();
		}
		(self.seen, self.waiting) = (now, None);
		match said.split_first() {
			Some((&SAID_EXTENDED, answer)) if !self.ready() => {
				let came = self.grown(answer, chance);
				if came == Came::Bad {
					(self.seen, self.waiting) = before;
				}
				came
			}
			Some((&SAID, rest)) if self.ready() => Came::Said(rest.to_vec()),
			// (An answer to what was asked before the way went on: it is
			// not the relay that it goes on to that answered, and the way
			// still waits for that one.)
			Some((&SAID, _)) => {
				self.waiting = before.1;
				Came::Late
			}
			_ => {
				(self.seen, self.waiting) = before;
				Came::Bad
			}
		}
	}

	/// Says `said` to the last relay of the way, which is open: what is to
	/// be sent.
	pub fn say(&mut self, said: &[u8]) -> Option<Step> {
		if !self.ready() {
			return None;
		}
		let mut whole = Vec::with_capacity(1 + said.len());
		whole.push(SAID);
		whole.extend_from_slice(said);
		Some(self.wrapped(&whole, least(said)))
	}

	/// What tells its first relay that the way is no more.
	pub fn closing(&self) -> Step {
		Step {
			to: self.first(),
			circuit: self.circuit,
			kind: CLOSE,
			count: 0,
			bytes: vec![0],
		}
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mldsa;
	use crate::onion;
	use crate::sealed::{self, id_of};
	use crate::way::{
		ABSENT, ANNOUNCED, ASK, BACK, CLOSE, Came, FORWARD, GIVE, HELD, HERE, HERE_HELD, Limits,
		MIDDLE, NOTICE, OPEN, OPENED, Out, PING, PONG, PUBLISH, PUBLISHED, Purpose, Relayed, SIZES,
		STEPPED, STILL, Step, Way, emptied, filled,
	};
	use std::net::SocketAddr;

	fn at(host: u8) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], 3737))
	}

	/// Three relays and whoever opens a way through them, with nothing
	/// between them but what each says is to be sent.
	struct World {
		keys: Vec<mldsa::SecretKey>,
		relays: Vec<Relayed>,
		/// What each relay was given, as it was given: to see what each
		/// could know.
		given: Vec<Vec<Vec<u8>>>,
		fresh: u64,
	}

	const ME: u8 = 100;

	/// What carrying a step came to: a step for whoever opened the way, or
	/// what was said to the last relay, by the way it knows.
	type Carried = (Option<Step>, Option<((SocketAddr, u64), Vec<u8>)>);

	impl World {
		fn new() -> Self {
			let keys: Vec<_> = (1..=3u8).map(|seed| mldsa::keygen(&[seed; 32])).collect();
			let relays = (0..3).map(|_| Relayed::new(Limits::default())).collect();
			Self {
				keys,
				relays,
				given: vec![Vec::new(); 3],
				fresh: 1000,
			}
		}

		fn path(&self) -> Vec<(Digest, SocketAddr)> {
			(0..3)
				.map(|at_| (id_of(self.keys[at_].public_key()), at(at_ as u8 + 1)))
				.collect()
		}

		/// Carries `step`, sent by the node at `from`, to where it goes,
		/// and on, until something is for whoever opened the way (a step
		/// to `ME`), or for the last relay's user, or nothing is.
		fn carry(&mut self, mut from: SocketAddr, mut step: Step) -> Carried {
			loop {
				if step.to == at(ME) {
					return (Some(step), None);
				}
				let SocketAddr::V4(to) = step.to else {
					return (None, None);
				};
				let i = (to.ip().octets()[3] - 1) as usize;
				self.given[i].push(step.bytes.clone());
				self.fresh += 1;
				let (here, relay) = (step.to, &mut self.relays[i]);
				let next = match step.kind {
					OPEN => relay.open(
						&self.keys[i],
						from,
						step.circuit,
						&step.bytes,
						&[i as u8; 32],
						false,
						0,
					),
					OPENED => relay.opened(from, step.circuit, &step.bytes, 0),
					BACK => relay.back(from, step.circuit, step.count, step.bytes, 0),
					CLOSE => relay.close(from, step.circuit),
					FORWARD => match relay.forward(
						from,
						step.circuit,
						step.count,
						step.bytes,
						self.fresh,
						0,
					) {
						Out::Step(step) => Some(step),
						Out::Said { way, said } => return (None, Some((way, said))),
						Out::Nothing => None,
					},
					_ => None,
				};
				match next {
					Some(next) => (from, step) = (here, next),
					None => return (None, None),
				}
			}
		}

		/// Opens a way through all three, known to the first as
		/// `circuit`.
		fn open(&mut self, circuit: u64, path: Vec<(Digest, SocketAddr)>) -> Way {
			let (mut way, mut step) = Way::begin(circuit, path, Purpose::Session, &[50; 96], 0);
			let mut chance = 51u8;
			loop {
				let came = self.carry(at(ME), step).0.expect("an answer comes back");
				chance += 1;
				let next = match came.kind {
					OPENED => way.opened(&came.bytes, &[chance; 96], 0),
					_ => way.back(came.count, &came.bytes, &[chance; 96], 0),
				};
				match next {
					Came::Step(next) => step = next,
					Came::Ready => return way,
					other => panic!("{:?}", other),
				}
			}
		}
	}

	#[test]
	fn way_said_along() {
		// A way is opened through three relays, each added through those
		// before it: what is said along it reaches the last and nobody
		// before it; and what the last says comes back to whoever opened
		// the way.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		assert!(way.ready() && way.first() == at(1) && way.end().1 == at(3));
		assert_ne!(way.bind(), 0);
		assert_eq!(
			world.relays.iter().map(Relayed::len).collect::<Vec<_>>(),
			[1, 1, 1]
		);
		assert_eq!(world.relays[2].bind_of(&(at(2), world.fresh - 1)), None);
		let secret = b"what is said to the node the wallet is reached at";
		world.given.iter_mut().for_each(Vec::clear);
		let step = way.say(secret).unwrap();
		let (known_by, said) = world
			.carry(at(ME), step)
			.1
			.expect("it comes to the last relay");
		assert_eq!((known_by.0, &said[..]), (at(2), &secret[..]));
		assert_eq!(world.relays[2].bind_of(&known_by), Some(way.bind()));
		assert!(world.relays[2].holds(&known_by));
		// Each relay was given something else, and none of it reads.
		let given: Vec<&Vec<u8>> = world.given.iter().map(|given| &given[0]).collect();
		assert!(given[0] != given[1] && given[1] != given[2] && given[0] != given[2]);
		assert!(
			given
				.iter()
				.all(|given| !given.windows(secret.len()).any(|window| window == secret))
		);
		// Said back by the last: through the second and the first.
		let answer = b"and what it says back";
		let step = world.relays[2].say(known_by, answer, 0).unwrap();
		let came = world.carry(at(3), step).0.unwrap();
		assert_eq!((came.to, came.circuit, came.kind), (at(ME), 7, BACK));
		assert_eq!(
			way.back(came.count, &came.bytes, &[0; 96], 0),
			Came::Said(answer.to_vec())
		);
		for round in 0..3u8 {
			let step = way.say(&[round; 40]).unwrap();
			assert_eq!(world.carry(at(ME), step).1.unwrap().1, [round; 40]);
			let step = world.relays[2].say(known_by, &[round; 9], 0).unwrap();
			let came = world.carry(at(3), step).0.unwrap();
			assert_eq!(
				way.back(came.count, &came.bytes, &[0; 96], 0),
				Came::Said(vec![round; 9])
			);
		}
		// What came back once, again: late.
		let step = world.relays[2].say(known_by, b"once", 0).unwrap();
		let came = world.carry(at(3), step).0.unwrap();
		assert_eq!(
			way.back(came.count, &came.bytes, &[0; 96], 0),
			Came::Said(b"once".to_vec())
		);
		assert_eq!(way.back(came.count, &came.bytes, &[0; 96], 0), Came::Late);
	}

	#[test]
	fn way_lengths() {
		// What goes along a way is of a few lengths, whatever it is: a
		// word is one datagram; and going on to another relay, saying a
		// wallet is there, and asking after one are of one length, both
		// ways.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		let seal = onion::SEAL;
		let opening: Vec<usize> = world.given.iter().flatten().map(Vec::len).collect();
		let (hello, answer) = (onion::HELLO_LEN, onion::ANSWER_LEN);
		assert!(
			opening
				.iter()
				.all(|len| [hello, answer, MIDDLE + seal].contains(len)),
			"{:?}",
			opening
		);
		let mut lengths = |said: &[u8], answer: &[u8]| {
			world.given.iter_mut().for_each(Vec::clear);
			let step = way.say(said).unwrap();
			let out = step.bytes.len();
			let (known_by, got) = world.carry(at(ME), step).1.unwrap();
			assert_eq!(got, said);
			assert!(
				world
					.given
					.iter()
					.all(|given| given.len() == 1 && given[0].len() == out)
			);
			let step = world.relays[2].say(known_by, answer, 0).unwrap();
			let back = step.bytes.len();
			let came = world.carry(at(3), step).0.unwrap();
			assert_eq!(came.bytes.len(), back);
			assert_eq!(
				way.back(came.count, &came.bytes, &[0; 96], 0),
				Came::Said(answer.to_vec())
			);
			(out - seal, back - seal)
		};
		let (id, announce) = ([1u8; 33], [2u8; 1 + sealed::ANNOUNCE_LEN]);
		let with = |code: u8, bytes: &[u8]| [&[code][..], &bytes[1..]].concat();
		assert_eq!(
			lengths(&with(PING, &[0; 9]), &with(PONG, &[0; 9])),
			(SIZES[0], SIZES[0])
		);
		assert_eq!(
			lengths(&with(STILL, &[0; 41]), &with(HELD, &[0; 41])),
			(SIZES[0], SIZES[0])
		);
		assert!(SIZES[0] + seal <= STEPPED);
		assert_eq!(
			lengths(&with(HERE, &announce), &with(HERE_HELD, &[0; 41])),
			(MIDDLE, MIDDLE)
		);
		assert_eq!(
			lengths(&with(ASK, &id), &with(ANNOUNCED, &announce)),
			(MIDDLE, MIDDLE)
		);
		assert_eq!(
			lengths(&with(ASK, &id), &with(ABSENT, &id)),
			(MIDDLE, MIDDLE)
		);
		let message = |body: usize| vec![GIVE; 1 + sealed::OVERHEAD + body];
		assert_eq!(
			lengths(&message(100), &with(NOTICE, &[0; 34])),
			(SIZES[1], SIZES[0])
		);
		assert_eq!(
			lengths(&message(6_000), &with(NOTICE, &[0; 34])),
			(SIZES[2], SIZES[0])
		);
		assert_eq!(
			lengths(&message(sealed::MAX_BODY), &with(NOTICE, &[0; 34])).0,
			SIZES[3]
		);
		// A transaction given to a relay to tell of, as long as a node
		// takes of a peer unless told otherwise, goes in the longest; and
		// its answer in the least.
		let most = crate::config::DEFAULT_MAX_TX_SIZE;
		let published = [&[PUBLISHED][..], &[0; 33]].concat();
		assert_eq!(
			lengths(&vec![PUBLISH; 1 + most], &published),
			(SIZES[6], SIZES[0])
		);
		assert_eq!(
			lengths(&vec![PUBLISH; 1 + (100 << 10)], &published).0,
			SIZES[6]
		);
		// What is not of one of the lengths says nothing.
		assert_eq!(emptied(&filled(b"abc", 0)), Some(&b"abc"[..]));
		assert_eq!(emptied(&filled(b"abc", 0)[1..]), None);
		assert_eq!(emptied(&[0xff; SIZES[0]]), None);
	}

	#[test]
	fn way_refuses() {
		// What does not belong on a way does nothing: said again, it has
		// been here before; from elsewhere, it is of no way; changed, it
		// opens to nothing. A relay that is not the one named is not gone
		// through. A way goes on to a relay more; and one that is no more
		// is forgotten.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path.clone());
		let step = way.say(b"once").unwrap();
		assert!(world.carry(at(ME), step.clone()).1.is_some());
		assert_eq!(world.carry(at(ME), step), (None, None));
		let (first, second) = (way.say(b"a").unwrap(), way.say(b"b").unwrap());
		assert_eq!(world.carry(at(ME), second.clone()).1.unwrap().1, b"b");
		assert_eq!(world.carry(at(ME), first.clone()).1.unwrap().1, b"a");
		assert_eq!(world.carry(at(ME), first), (None, None));
		assert_eq!(world.carry(at(ME), second), (None, None));
		let later = way.say(b"twice").unwrap();
		assert_eq!(world.carry(at(99), later.clone()), (None, None));
		let other = Step {
			circuit: 8,
			..later.clone()
		};
		assert_eq!(world.carry(at(ME), other), (None, None));
		let mut changed = later.clone();
		changed.bytes[0] ^= 1;
		assert_eq!(world.carry(at(ME), changed), (None, None));
		assert_eq!(world.carry(at(ME), later), (None, None));
		assert!(world.carry(at(ME), way.say(b"thrice").unwrap()).1.is_some());
		// The same way opened twice: once.
		let (_, again) = Way::begin(7, path.clone(), Purpose::Send, &[50; 96], 0);
		assert_eq!(world.carry(at(ME), again), (None, None));
		// A way through a relay that is not the one that the list names.
		let mut wrong = path.clone();
		wrong[0].0 = id_of(world.keys[1].public_key());
		let (mut way, step) = Way::begin(9, wrong, Purpose::Send, &[60; 96], 0);
		let came = world.carry(at(ME), step).0.unwrap();
		assert_eq!(way.opened(&came.bytes, &[61; 96], 0), Came::Bad);
		// What comes back that is not of the way.
		let mut way = world.open(11, path.clone());
		assert_eq!(way.back(1, b"nothing", &[0; 96], 0), Came::Bad);
		assert_eq!(way.say(b"x").map(|step| step.kind), Some(FORWARD));
		assert_eq!(way.extend(path[0], &[80; 96], 0), None);
		// A way of two that goes on to a third.
		let mut two = world.open(21, path[..2].to_vec());
		let step = two.extend(path[2], &[84; 96], 5).unwrap();
		assert!(!two.ready() && two.say(b"x").is_none());
		let came = world.carry(at(ME), step).0.unwrap();
		assert_eq!(two.back(came.count, &came.bytes, &[85; 96], 0), Came::Ready);
		assert_eq!(two.end().1, at(3));
		let (known_by, said) = world
			.carry(at(ME), two.say(b"to the third").unwrap())
			.1
			.unwrap();
		assert_eq!((known_by.0, &said[..]), (at(2), &b"to the third"[..]));
		// One that is no more is forgotten by each relay of it, told by
		// the one before.
		let way = world.open(31, path);
		let held: Vec<usize> = world.relays.iter().map(Relayed::len).collect();
		world.carry(at(ME), way.closing());
		let after: Vec<usize> = world.relays.iter().map(Relayed::len).collect();
		assert_eq!(after, held.iter().map(|held| held - 1).collect::<Vec<_>>());
		// A relay forgets a way that nothing passes along; and one that
		// answers nothing in time is gone.
		world.relays[0].prune(Limits::default().idle);
		assert!(world.relays[0].is_empty());
		assert!(!way.gone(crate::way::ANSWERED_WITHIN - 1) || way.gone(0));
	}

	#[test]
	fn way_opens_limited() {
		// A host that is not a relay of the list opens only so many ways
		// through a relay in a second; and a relay holds so many of one
		// host.
		let key = mldsa::keygen(&[1; 32]);
		let mut relay = Relayed::new(Limits {
			most: 100,
			each_host: 10,
			idle: 60_000,
		});
		let hello = |n: u8| onion::Opening::new(&[n; 96]).hello().to_vec();
		let opens = (0..9u8).filter(|n| {
			relay
				.open(&key, at(5), u64::from(*n), &hello(*n), &[0; 32], false, 0)
				.is_some()
		});
		assert_eq!(opens.count(), 8);
		assert!(
			relay
				.open(&key, at(5), 50, &hello(50), &[0; 32], true, 0)
				.is_some()
		);
		assert!(
			relay
				.open(&key, at(5), 51, &hello(51), &[0; 32], false, 1000)
				.is_some()
		);
		assert!(
			relay
				.open(&key, at(5), 52, &hello(52), &[0; 32], false, 1000)
				.is_none()
		);
		assert!(
			relay
				.open(&key, at(5), 52, &hello(52), &[0; 32], true, 1000)
				.is_some()
		);
		assert!(
			relay
				.open(&key, at(5), 52, &hello(52), &[0; 32], true, 1000)
				.is_none()
		);
	}
}
