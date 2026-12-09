//! What a node does in onion mode: it carries the steps of ways between
//! its neighbours, keeps the ways that its wallet is reached by and sends
//! by, and, if it relays, answers what is said to it at the end of a way.
//!
//! # Carrying
//!
//! A step ([`crate::way::Step`]) that is short goes to the neighbour in
//! a datagram of its own (STEP); a longer one is told of (CARRY), and
//! the neighbour asks for it by its hash, as it asks for anything that is
//! more than a datagram, and has it in parts. What is told of is kept
//! until it is asked for, and told of again now and then until it is
//! ([`TELL_AGAIN`], [`KEPT`]).
//!
//! # The wallet's ways
//!
//! While a consensus file of onion mode is in force, the nodes that a
//! wallet is reached at are relays of it, and the wallet goes to them by
//! ways ([`crate::way`]): to each node it is reached at by a way of its
//! own, through two other relays drawn by chance, the first a peer; and
//! to each node that a wallet it pays is reached at, by another. What
//! the wallet online says ([`crate::online::Out`]) is said along those
//! ways as what is said along a way is ([`crate::way::HERE`] and the
//! rest), and what the node at the end says back is the wallet's
//! ([`Routed::from_point`]): so the wallet online is as it is in init
//! mode, and knows nothing of ways.
//!
//! # At the end of a way
//!
//! A node that relays answers what is said to it at the end of a way
//! ([`Routed::at_point`]): a wallet is there (HERE, STILL), is asked
//! after (ASK), is given a message (GIVE), took one (TAKEN), or answers
//! one (REPLY). It is the relay's ([`crate::relay`]) to do, with the end
//! of the way as where the wallet is, or who gave the message.
//!
//! Nothing here sends anything: each thing done says what is to be sent,
//! to whom, and the node sends it.

use crate::blake3;
use crate::hash::Digest;
use crate::mldsa;
use crate::online::{self, Event, Online};
use crate::relay::{Act, Notice, Relay, Values};
use crate::sealed;
use crate::subname;
use crate::sync::Object;
use crate::way::{self, Came, Limits, Purpose, Relayed, Step, Way};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

/// How often a neighbour that has not asked for what it was told of is
/// told again, and how long what is told of is kept for it: in
/// milliseconds.
pub const TELL_AGAIN: u64 = 400;
pub const KEPT: u64 = 30_000;

/// How long a way that the wallet sends by is kept with nothing coming
/// back along it; and how long one that it is reached by, with nothing
/// coming back though it says it is there every so often.
const SEND_IDLE: u64 = 120_000;
const SESSION_IDLE: u64 = 3 * online::SAY_EVERY;

/// How long a relay that did not answer is not gone by, while there are
/// others.
const SUSPECT_FOR: u64 = 60_000;

/// How many things are told of to neighbours, and are being asked for of
/// them, at the most: and how many bytes of what is told of are kept, at
/// the most, so that what is kept is bounded by its bytes and not by the
/// longest thing that may go along a way.
const LEAVING: usize = 4096;
const COMING: usize = 4096;
const LEAVING_BYTES: usize = 64 << 20;

/// How long what is to be said along a way that is not open yet waits
/// for it.
const WAITS: u64 = 30_000;

/// A relay of the consensus file in force: its id, and where it is.
pub type Listed = (Digest, SocketAddr);

/// Which relay of onion mode, if any, is at an address.
pub type Onion<'a> = &'a dyn Fn(&SocketAddr) -> Option<Listed>;

/// How a step goes to the neighbour that it is for: whole, in a datagram
/// of its own (STEP); or told of, by its hash and length, to be asked for
/// (CARRY).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
	Whole(Step),
	Told {
		to: SocketAddr,
		circuit: u64,
		kind: u8,
		count: u64,
		hash: Digest,
		length: u32,
	},
}

/// What came of something that came along a way, or was said along one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Moved {
	/// A step, to be sent to a neighbour.
	Send(Sent),
	/// Said at the end of a way through this node, which is known by who
	/// is before this node on it: for the relay.
	Point((SocketAddr, u64), Vec<u8>),
	/// Said by the node at the end of a way that this node opened: for its
	/// wallet.
	Wallet(Purpose, SocketAddr, Vec<u8>),
}

/// Something told of to a neighbour, until it is asked for.
struct Leaving {
	step: Step,
	bytes: Arc<Vec<u8>>,
	told: u64,
	asked: bool,
	since: u64,
}

/// Something that a neighbour told of, being asked for.
#[derive(Clone, Copy)]
struct Coming {
	from: SocketAddr,
	circuit: u64,
	kind: u8,
	count: u64,
	at: u64,
}

/// What a node needs, to do what comes along a way: the key that it
/// signs with as a relay, if it relays; whether a node is a relay of the
/// list; and random bytes.
pub struct Ctx<'a> {
	pub identity: Option<&'a mldsa::SecretKey>,
	pub listed: &'a dyn Fn(&SocketAddr) -> bool,
	pub chance: &'a mut dyn FnMut() -> Option<[u8; 32]>,
}

impl Ctx<'_> {
	fn chance96(&mut self) -> Option<[u8; 96]> {
		let mut out = [0; 96];
		for part in out.chunks_mut(32) {
			part.copy_from_slice(&(self.chance)()?);
		}
		Some(out)
	}
}

/// What the ways of the node are to be: the relays of the files in force,
/// the nodes that its wallet is reached at, the peers that it has, and
/// its wallet's id, if it relays too (which is no relay of its own ways).
pub struct Plan<'a> {
	pub relays: &'a [Listed],
	pub sessions: &'a [Listed],
	pub peers: &'a [SocketAddr],
	pub own: Option<Digest>,
}

/// What a node keeps of ways.
pub struct Routed {
	relayed: Relayed,
	ways: Vec<Way>,
	leaving: HashMap<Digest, Leaving>,
	/// The bytes of what is told of and kept ([`LEAVING_BYTES`]).
	leaving_bytes: usize,
	coming: HashMap<Digest, Coming>,
	/// What is to be said along a way that is not open yet: for what, to
	/// which node, and since when.
	waiting: Vec<(Purpose, Listed, Vec<u8>, u64)>,
	/// The relays that did not answer of late, until when.
	suspect: HashMap<SocketAddr, u64>,
	/// What the wallet is to be given as if it asked for it: what came
	/// along a way whole, by its hash or id; and the ids of the messages
	/// that came down its way, that it is to say came.
	stash: HashMap<Digest, Vec<u8>>,
	taken: HashSet<Digest>,
	/// The number of the next way, or stretch of one.
	next: u64,
}

/// What is said: the first byte `code`, and then `parts`.
fn made(code: u8, parts: &[&[u8]]) -> Vec<u8> {
	let mut bytes = vec![code];
	parts.iter().for_each(|part| bytes.extend_from_slice(part));
	bytes
}

/// The id and the number that `rest` is, of HELD, STILL and the like.
fn id_seq(rest: &[u8]) -> Option<(Digest, u64)> {
	if rest.len() != 40 {
		return None;
	}
	let id = rest[..32].try_into().ok()?;
	Some((id, u64::from_le_bytes(rest[32..].try_into().ok()?)))
}

impl Routed {
	/// With ways numbered from `start`, which is to be at random.
	pub fn new(start: u64) -> Self {
		Self {
			relayed: Relayed::new(Limits::default()),
			ways: Vec::new(),
			leaving: HashMap::new(),
			leaving_bytes: 0,
			coming: HashMap::new(),
			waiting: Vec::new(),
			suspect: HashMap::new(),
			stash: HashMap::new(),
			taken: HashSet::new(),
			next: start,
		}
	}

	/// How many ways pass through this node, and how many it opened.
	pub fn counts(&self) -> (usize, usize) {
		(self.relayed.len(), self.ways.len())
	}

	/// Whether a way through this node ends here, known by who is before
	/// it on it.
	pub fn holds(&self, way: &(SocketAddr, u64)) -> bool {
		self.relayed.holds(way)
	}

	/// The nodes that ways of this node's wallet end at, and whether each
	/// is open: of what purpose.
	pub fn ends(&self, purpose: Purpose) -> Vec<(SocketAddr, bool)> {
		let of = |way: &&Way| way.purpose == purpose;
		self.ways
			.iter()
			.filter(of)
			.map(|way| (way.end().1, way.ready()))
			.collect()
	}

	fn number(&mut self) -> u64 {
		self.next = self.next.wrapping_add(1);
		self.next
	}

	/// How `step` goes to its neighbour, at `now`: whole, if it is short
	/// and of a way that the two know already; or told of, and kept to be
	/// asked for. (What opens a way, and its answer, are asked for: so that
	/// whoever asks is where it says it is.)
	pub fn carry(&mut self, step: Step, now: u64) -> Option<Sent> {
		let whole = matches!(step.kind, way::FORWARD | way::BACK | way::CLOSE);
		if whole && step.bytes.len() <= way::STEPPED {
			return Some(Sent::Whole(step));
		}
		let over = self.leaving_bytes + step.bytes.len() > LEAVING_BYTES;
		if self.leaving.len() >= LEAVING || over {
			return None;
		}
		let hash = blake3::hash(&step.bytes);
		let sent = Sent::Told {
			to: step.to,
			circuit: step.circuit,
			kind: step.kind,
			count: step.count,
			hash,
			length: step.bytes.len() as u32,
		};
		let bytes = Arc::new(step.bytes.clone());
		let leaving = Leaving {
			step,
			bytes,
			told: now,
			asked: false,
			since: now,
		};
		self.leaving_bytes += leaving.bytes.len();
		if let Some(was) = self.leaving.insert(hash, leaving) {
			self.leaving_bytes -= was.bytes.len();
		}
		Some(sent)
	}

	/// What was told of to `from`, which asks for it by `hash`.
	pub fn object(&mut self, from: &SocketAddr, hash: &Digest) -> Option<Arc<Vec<u8>>> {
		let leaving = self
			.leaving
			.get_mut(hash)
			.filter(|leaving| leaving.step.to == *from)?;
		leaving.asked = true;
		Some(Arc::clone(&leaving.bytes))
	}

	/// The neighbour at `from` tells of a step of `length` bytes, of the
	/// hash `hash`, at `now`: whether it is to be asked for.
	pub fn told(
		&mut self,
		from: SocketAddr,
		(circuit, kind, count): (u64, u8, u64),
		(hash, length): (Digest, u32),
		now: u64,
	) -> bool {
		let most = match kind {
			way::OPEN => crate::onion::HELLO_LEN,
			way::OPENED => crate::onion::ANSWER_LEN,
			_ => way::MAX_STEP,
		};
		let fits = length as usize <= most && length > 0;
		if !fits || self.coming.contains_key(&hash) || self.coming.len() >= COMING {
			return false;
		}
		let coming = Coming {
			from,
			circuit,
			kind,
			count,
			at: now,
		};
		self.coming.insert(hash, coming);
		true
	}

	/// The step that `from` told of by `hash` has come whole, `bytes`:
	/// what it was, if it was told of, by that neighbour.
	pub fn fetched(
		&mut self,
		from: SocketAddr,
		hash: &Digest,
		bytes: &[u8],
	) -> Option<(u64, u8, u64)> {
		let coming = self.coming.get(hash).filter(|coming| coming.from == from)?;
		let step = (coming.circuit, coming.kind, coming.count);
		self.coming.remove(hash);
		(blake3::hash(bytes) == *hash).then_some(step)
	}

	/// A step has come from the neighbour at `from`, at `now`: what comes
	/// of it.
	#[allow(clippy::too_many_arguments)]
	pub fn step(
		&mut self,
		ctx: &mut Ctx,
		from: SocketAddr,
		(circuit, kind, count): (u64, u8, u64),
		bytes: Vec<u8>,
		now: u64,
	) -> Vec<Moved> {
		let mut moved = Vec::new();
		let own = |ways: &[Way]| {
			ways.iter()
				.position(|way| way.first() == from && way.circuit() == circuit)
		};
		match kind {
			way::OPEN => {
				let chance: Option<[u8; 32]> = (ctx.chance)();
				let listed = (ctx.listed)(&from);
				if let (Some(identity), Some(chance)) = (ctx.identity, chance) {
					let opened = self
						.relayed
						.open(identity, from, circuit, &bytes, &chance, listed, now);
					moved.extend(
						opened
							.and_then(|step| self.carry(step, now))
							.map(Moved::Send),
					);
				}
			}
			way::OPENED => match own(&self.ways) {
				Some(at) => {
					let Some(chance) = ctx.chance96() else {
						return moved;
					};
					let came = self.ways[at].opened(&bytes, &chance, now);
					moved.extend(self.came(at, came, now));
				}
				None => {
					let step = self.relayed.opened(from, circuit, &bytes, now);
					moved.extend(step.and_then(|step| self.carry(step, now)).map(Moved::Send));
				}
			},
			way::FORWARD => {
				let fresh = self.number();
				match self
					.relayed
					.forward(from, circuit, count, bytes, fresh, now)
				{
					way::Out::Step(step) => moved.extend(self.carry(step, now).map(Moved::Send)),
					way::Out::Said { way, said } => moved.push(Moved::Point(way, said)),
					way::Out::Nothing => {}
				}
			}
			way::BACK => match own(&self.ways) {
				Some(at) => {
					let Some(chance) = ctx.chance96() else {
						return moved;
					};
					let came = self.ways[at].back(count, &bytes, &chance, now);
					moved.extend(self.came(at, came, now));
				}
				None => {
					let step = self.relayed.back(from, circuit, count, bytes, now);
					moved.extend(step.and_then(|step| self.carry(step, now)).map(Moved::Send));
				}
			},
			way::CLOSE => {
				let step = self.relayed.close(from, circuit);
				moved.extend(step.and_then(|step| self.carry(step, now)).map(Moved::Send));
			}
			_ => {}
		}
		moved
	}

	/// What came back along the way at `at` of this node's ways.
	fn came(&mut self, at: usize, came: Came, now: u64) -> Vec<Moved> {
		match came {
			Came::Step(step) => self.carry(step, now).map(Moved::Send).into_iter().collect(),
			// Open: what waited for it is said along it.
			Came::Ready => {
				let (purpose, end) = (self.ways[at].purpose, self.ways[at].end().1);
				let (ready, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting)
					.into_iter()
					.partition(|waits| waits.0 == purpose && waits.1.1 == end);
				self.waiting = waiting;
				let mut moved = Vec::new();
				// A way that the wallet is reached by, open: the wallet
				// says that it is there, along it, and not along the one
				// before.
				if purpose == Purpose::Session {
					moved.push(Moved::Wallet(purpose, end, Vec::new()));
				}
				for (_, _, said, _) in ready {
					let way = &mut self.ways[at];
					way.awaits(now);
					let step = way.say(&said);
					moved.extend(step.and_then(|step| self.carry(step, now)).map(Moved::Send));
				}
				moved
			}
			Came::Said(said) => {
				let way = &self.ways[at];
				vec![Moved::Wallet(way.purpose, way.end().1, said)]
			}
			Came::Late => Vec::new(),
			// Not of the way: it is given up.
			Came::Bad => {
				let way = self.ways.remove(at);
				self.carry(way.closing(), now)
					.map(Moved::Send)
					.into_iter()
					.collect()
			}
		}
	}

	/// Says `said` along the way that this node's wallet has for `purpose`
	/// to the node `point`, at `now`: or, if none is open, once one is
	/// ([`Routed::keep`]).
	pub fn say(&mut self, purpose: Purpose, point: Listed, said: Vec<u8>, now: u64) -> Vec<Moved> {
		let of = |way: &&mut Way| way.purpose == purpose && way.end().1 == point.1 && way.ready();
		let Some(way) = self.ways.iter_mut().find(of) else {
			self.waiting
				.retain(|waits| !(waits.0 == purpose && waits.1 == point && waits.2 == said));
			self.waiting.push((purpose, point, said, now));
			return Vec::new();
		};
		way.awaits(now);
		let step = way.say(&said);
		step.and_then(|step| self.carry(step, now))
			.map(Moved::Send)
			.into_iter()
			.collect()
	}

	/// The number of the way that this node's wallet is reached at `point`
	/// by, if it is open.
	fn bind(&self, point: &SocketAddr) -> Option<u64> {
		let of =
			|way: &&Way| way.purpose == Purpose::Session && way.end().1 == *point && way.ready();
		self.ways.iter().find(of).map(Way::bind)
	}

	/// Looks to this node's ways at `now`, as `plan` says they are to be:
	/// gives up those that go nowhere, or are for nothing any more; opens
	/// those that are wanted; tells again of what a neighbour has not
	/// asked for; and forgets what is old.
	pub fn keep(&mut self, plan: &Plan, ctx: &mut Ctx, now: u64) -> Vec<Moved> {
		let mut moved = Vec::new();
		self.relayed.prune(now);
		self.suspect.retain(|_, until| *until > now);
		self.waiting
			.retain(|waits| now.saturating_sub(waits.3) < WAITS);
		self.coming
			.retain(|_, coming| now.saturating_sub(coming.at) < KEPT);
		self.leaving
			.retain(|_, leaving| now.saturating_sub(leaving.since) < KEPT);
		self.leaving_bytes = (self.leaving.values())
			.map(|leaving| leaving.bytes.len())
			.sum();
		// Ways that go nowhere, or are for nothing.
		let sessions: Vec<SocketAddr> = plan.sessions.iter().map(|point| point.1).collect();
		let wanted: Vec<(Purpose, SocketAddr)> = self
			.waiting
			.iter()
			.map(|waits| (waits.0, waits.1.1))
			.collect();
		let mut kept = Vec::new();
		for way in std::mem::take(&mut self.ways) {
			let gone =
				way.gone(now) || (!way.ready() && now.saturating_sub(way.began) >= way::OPENING);
			let idle = now.saturating_sub(way.seen);
			let useless = match way.purpose {
				Purpose::Session => !sessions.contains(&way.end().1) || idle >= SESSION_IDLE,
				Purpose::Send => {
					idle >= SEND_IDLE && !wanted.contains(&(Purpose::Send, way.end().1))
				}
				Purpose::Spare => true,
			};
			match gone || useless {
				true => {
					if gone && way.unanswered() {
						self.suspect.insert(way.first(), now + SUSPECT_FOR);
					}
					moved.extend(self.carry(way.closing(), now).map(Moved::Send));
				}
				false => kept.push(way),
			}
		}
		self.ways = kept;
		// Ways that are wanted: to each node the wallet is reached at, and
		// to each that something waits to be said to.
		let mut ends: Vec<(Purpose, Listed)> = plan
			.sessions
			.iter()
			.map(|point| (Purpose::Session, *point))
			.collect();
		for (purpose, point, _, _) in &self.waiting {
			if !ends.contains(&(*purpose, *point)) {
				ends.push((*purpose, *point));
			}
		}
		for (purpose, point) in ends {
			let there = |way: &Way| way.purpose == purpose && way.end().1 == point.1;
			if self.ways.iter().any(there) {
				continue;
			}
			moved.extend(self.begin(plan, ctx, purpose, point, now));
		}
		// What a neighbour was told of and has not asked for.
		for leaving in self.leaving.values_mut() {
			if !leaving.asked && now.saturating_sub(leaving.told) >= TELL_AGAIN {
				leaving.told = now;
				let step = &leaving.step;
				let told = Sent::Told {
					to: step.to,
					circuit: step.circuit,
					kind: step.kind,
					count: step.count,
					hash: blake3::hash(&leaving.bytes),
					length: leaving.bytes.len() as u32,
				};
				moved.push(Moved::Send(told));
			}
		}
		moved
	}

	/// Begins a way for `purpose` to `point`, through two other relays of
	/// the plan's drawn by chance (or as many as there are), the first a
	/// peer: none of them this node's own, nor one that lately did not
	/// answer, while there are others.
	fn begin(
		&mut self,
		plan: &Plan,
		ctx: &mut Ctx,
		purpose: Purpose,
		point: Listed,
		now: u64,
	) -> Vec<Moved> {
		let Some(chance) = ctx.chance96() else {
			return Vec::new();
		};
		let others = |relay: &&Listed| relay.0 != point.0 && Some(relay.0) != plan.own;
		let mut others: Vec<Listed> = plan.relays.iter().filter(others).copied().collect();
		if others
			.iter()
			.any(|relay| !self.suspect.contains_key(&relay.1))
		{
			others.retain(|relay| !self.suspect.contains_key(&relay.1));
		}
		let draw = |at: usize, of: usize| {
			let bytes = chance[64 + 8 * at..72 + 8 * at].try_into();
			let drawn = u64::from_le_bytes(bytes.expect("eight bytes")) as usize;
			drawn % of
		};
		let mut path = Vec::with_capacity(3);
		// The first: a peer, which can be told.
		let mut peers: Vec<Listed> = others
			.iter()
			.filter(|relay| plan.peers.contains(&relay.1))
			.copied()
			.collect();
		if !peers.is_empty() {
			let first = peers.swap_remove(draw(0, peers.len()));
			others.retain(|relay| relay.0 != first.0);
			path.push(first);
			if !others.is_empty() {
				path.push(others.swap_remove(draw(1, others.len())));
			}
		}
		path.push(point);
		// (A way of the node alone is to a peer, or not at all.)
		if !plan.peers.contains(&path[0].1) {
			return Vec::new();
		}
		let circuit = self.number();
		let (way, step) = Way::begin(circuit, path, purpose, &chance, now);
		self.ways.push(way);
		self.carry(step, now).map(Moved::Send).into_iter().collect()
	}

	/// What the wallet online says, `outs`, as it is said: to a node that
	/// is a relay of onion mode (`onion` says which), along a way; and to
	/// any other, as it is (given back). What comes of it for the wallet
	/// is given too.
	pub fn wallet(
		&mut self,
		online: &mut Online,
		outs: Vec<online::Out>,
		(onion, values): (Onion, Values),
		ctx: &mut Ctx,
		now: u64,
	) -> (Vec<online::Out>, Vec<Moved>, Vec<Event>) {
		let (mut direct, mut moved, mut events) = (Vec::new(), Vec::new(), Vec::new());
		let mut queue: Vec<online::Out> = outs;
		while let Some(out) = queue.pop() {
			let to = match &out {
				online::Out::Session(to, ..)
				| online::Out::GetAnnounce(to, ..)
				| online::Out::Offer(to, ..)
				| online::Out::Notice(to, ..)
				| online::Out::Fetch(to, ..) => *to,
			};
			let Some(point) = onion(&to) else {
				direct.push(out);
				continue;
			};
			match out {
				online::Out::Session(_, id, seq, _, _) => {
					let Some(bind) = self.bind(&to) else {
						continue;
					};
					let held = online.point(&to, &id).is_some_and(|at| at.held == seq);
					let said = match held {
						true => made(way::STILL, &[&id, &seq.to_le_bytes()]),
						false => made(way::HERE, &[&online.bound_for(bind, &id)]),
					};
					moved.extend(self.say(Purpose::Session, point, said, now));
				}
				online::Out::GetAnnounce(_, id) => {
					moved.extend(self.say(Purpose::Send, point, made(way::ASK, &[&id]), now))
				}
				online::Out::Offer(_, _, id, _) => {
					let Some(bytes) = online.object(&id) else {
						continue;
					};
					let (purpose, code) = match sealed::sealed_answers(&bytes) {
						Some(_) => (Purpose::Session, way::REPLY),
						None => (Purpose::Send, way::GIVE),
					};
					moved.extend(self.say(purpose, point, made(code, &[&bytes]), now));
				}
				online::Out::Notice(_, id, notice) => {
					if notice == Notice::Taken && self.taken.remove(&id) {
						moved.extend(self.say(
							Purpose::Session,
							point,
							made(way::TAKEN, &[&id]),
							now,
						));
					}
				}
				// What came along a way whole is had: as if it had been asked
				// for.
				online::Out::Fetch(_, object, hash) => {
					let Some(bytes) = self.stash.remove(&hash) else {
						continue;
					};
					let (outs, more) = match object {
						Object::Announce => {
							online.announcement(to, (&hash, &bytes), values, now, &mut ctx.chance)
						}
						Object::Sealed => online.sealed(to, &hash, &bytes, now),
						_ => (Vec::new(), Vec::new()),
					};
					queue.extend(outs);
					events.extend(more);
				}
			}
		}
		(direct, moved, events)
	}

	/// The node `point`, at the end of a way of this node's for `purpose`,
	/// says `said`: what it is for the wallet online, and what comes of
	/// it.
	#[allow(clippy::too_many_arguments)]
	pub fn from_point(
		&mut self,
		online: &mut Online,
		(purpose, point, said): (Purpose, SocketAddr, &[u8]),
		(onion, values): (Onion, Values),
		ctx: &mut Ctx,
		now: u64,
	) -> (Vec<online::Out>, Vec<Moved>, Vec<Event>) {
		let Some((&code, rest)) = said.split_first() else {
			// (Nothing: the way is open.)
			online.unreached(&point);
			return (Vec::new(), Vec::new(), Vec::new());
		};
		let (outs, events): (Vec<online::Out>, Vec<Event>) = match (purpose, code) {
			(Purpose::Session, way::HELD | way::HERE_HELD) => match id_seq(rest) {
				Some((id, seq)) => (
					Vec::new(),
					online.state(point, &id, seq).into_iter().collect(),
				),
				None => return (Vec::new(), Vec::new(), Vec::new()),
			},
			// A message for the wallet: had as if it was offered and asked
			// for, and said to have come.
			(Purpose::Session, way::TAKE) => {
				let (Some(to), id) = (sealed::sealed_to(rest), sealed::sealed_id(rest)) else {
					return (Vec::new(), Vec::new(), Vec::new());
				};
				self.stash.insert(id, rest.to_vec());
				self.taken.insert(id);
				(
					online
						.offered(point, &to, &id, rest.len() as u32)
						.into_iter()
						.collect(),
					Vec::new(),
				)
			}
			// (What is announced for a wallet, or for a name under a name
			// with the certificate after it.)
			(Purpose::Send, way::ANNOUNCED) => {
				let Some((at, _, _)) = subname::reached(rest, now / 1000, values) else {
					return (Vec::new(), Vec::new(), Vec::new());
				};
				let hash = sealed::announce_hash(rest);
				self.stash.insert(hash, rest.to_vec());
				online.announced_is(point, &at, &hash, now)
			}
			(Purpose::Send, way::ABSENT) => match rest.try_into() {
				Ok(id) => online.announced_is(point, &id, &[0; 32], now),
				Err(_) => return (Vec::new(), Vec::new(), Vec::new()),
			},
			// What became of a transaction that the wallet gave to be told
			// of ([`way::PUBLISH`]).
			(Purpose::Send, way::PUBLISHED) if rest.len() == 33 => {
				let id: Digest = rest[..32].try_into().expect("32 bytes");
				(Vec::new(), vec![Event::Published(id, rest[32] == 0)])
			}
			(_, way::NOTICE) if rest.len() == 33 => {
				let id: Digest = rest[..32].try_into().expect("32 bytes");
				match Notice::of(rest[32]) {
					Some(notice) => online.noticed(point, &id, notice, now),
					None => (Vec::new(), Vec::new()),
				}
			}
			// The answer to a message that the wallet sent, back along the
			// way that it was sent by.
			(Purpose::Send, way::ANSWER) => {
				let (Some(whom), id) = (sealed::sealed_answers(rest), sealed::sealed_id(rest))
				else {
					return (Vec::new(), Vec::new(), Vec::new());
				};
				self.stash.insert(id, rest.to_vec());
				(
					online
						.offered(point, &whom, &id, rest.len() as u32)
						.into_iter()
						.collect(),
					Vec::new(),
				)
			}
			_ => (Vec::new(), Vec::new()),
		};
		let (direct, moved, more) = self.wallet(online, outs, (onion, values), ctx, now);
		(direct, moved, events.into_iter().chain(more).collect())
	}

	/// What is said to this node at the end of the way `way` through it,
	/// at `now`: done by `relay`. What is said back along ways, and what
	/// else the relay is to do.
	pub fn at_point(
		&mut self,
		relay: &mut Relay,
		way: (SocketAddr, u64),
		said: &[u8],
		values: Values,
		now: u64,
	) -> (Vec<Moved>, Vec<Act>) {
		let Some((&code, rest)) = said.split_first() else {
			return (Vec::new(), Vec::new());
		};
		let mut acts = Vec::new();
		match code {
			way::PING => acts.push(Act::Say(way, made(way::PONG, &[rest]))),
			way::HERE => {
				let bind = self.relayed.bind_of(&way);
				acts.extend(
					relay
						.here(way, bind, rest, values, now)
						.map(|back| Act::Say(way, back)),
				);
			}
			way::STILL => {
				if let Some((id, seq)) = id_seq(rest) {
					acts.push(Act::Say(way, relay.still(way, &id, seq, now)));
				}
			}
			way::ASK => {
				if let Ok(id) = rest.try_into() {
					acts.push(Act::Say(way, relay.ask(&id)));
				}
			}
			way::GIVE | way::REPLY => acts.extend(relay.give(way, rest.to_vec(), now)),
			way::TAKEN => {
				if let Ok(id) = rest.try_into() {
					acts.extend(relay.came_down(way, &id));
				}
			}
			way::PUBLISH => acts.push(Act::Publish(way, rest.to_vec())),
			_ => {}
		}
		self.down(acts, now)
	}

	/// Of what a relay is to do, `acts`: what is said down ways, as steps;
	/// and the rest, as it is.
	pub fn down(&mut self, acts: Vec<Act>, now: u64) -> (Vec<Moved>, Vec<Act>) {
		let (mut moved, mut rest) = (Vec::new(), Vec::new());
		for act in acts {
			match act {
				Act::Say(way, said) => {
					let step = self.relayed.say(way, &said, now);
					moved.extend(step.and_then(|step| self.carry(step, now)).map(Moved::Send));
				}
				act => rest.push(act),
			}
		}
		(moved, rest)
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mldsa;
	use crate::name::Name;
	use crate::online::{Event, Online};
	use crate::relay::{Act, Relay};
	use crate::routed::{Ctx, Listed, Moved, Plan, Routed, Sent};
	use crate::sealed::id_of;
	use crate::slate::Slate;
	use crate::subname;
	use crate::way::{self, Purpose, Step};
	use std::collections::HashMap;
	use std::net::SocketAddr;

	/// No name stands for anything.
	fn none(_: &Name) -> Option<Digest> {
		None
	}

	/// When the tests begin, in milliseconds.
	const T: u64 = 1_000_000;

	fn at(host: u8) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], 3737))
	}

	/// Random bytes that are the same in each run: a count, hashed.
	fn chance() -> impl FnMut() -> Option<[u8; 32]> {
		let mut count = 0u64;
		move || {
			count += 1;
			Some(crate::blake3::hash(&count.to_le_bytes()))
		}
	}

	/// A node of the network of the tests: its wallet, its ways, and, of a
	/// relay, what it holds.
	struct Node {
		key: mldsa::SecretKey,
		online: Online,
		routed: Routed,
		relay: Option<Relay>,
	}

	/// Nodes 1 to 5 are relays, each a peer of every other; 10 and 20 are
	/// wallets that are no relays, peers of every relay.
	struct Net {
		nodes: HashMap<SocketAddr, Node>,
		relays: Vec<Listed>,
		events: Vec<(SocketAddr, Event)>,
		/// The steps that went from one node to another: to see what each
		/// was given.
		given: Vec<(SocketAddr, SocketAddr, Step)>,
		/// What names stand for, on the chain of the tests.
		named: Vec<(Name, Digest)>,
	}

	impl Net {
		fn new() -> Self {
			let mut nodes = HashMap::new();
			let mut relays = Vec::new();
			for host in [1u8, 2, 3, 4, 5, 10, 20] {
				let key = mldsa::keygen(&[host; 32]);
				let online = Online::new(key.clone(), T, &mut chance()).unwrap();
				let relay = (host < 10).then(|| Relay::new(100));
				if host < 10 {
					relays.push((id_of(key.public_key()), at(host)));
				}
				let routed = Routed::new(u64::from(host) << 32);
				nodes.insert(
					at(host),
					Node {
						key,
						online,
						routed,
						relay,
					},
				);
			}
			relays.sort();
			Self {
				nodes,
				relays,
				events: Vec::new(),
				given: Vec::new(),
				named: Vec::new(),
			}
		}

		/// Has what `moved` says at the node `here` done, and all that comes
		/// of it, until nothing more does.
		fn run(&mut self, here: SocketAddr, moved: Vec<Moved>, now: u64) {
			let mut queue: Vec<(SocketAddr, Moved)> =
				moved.into_iter().map(|moved| (here, moved)).collect();
			let relays = self.relays.clone();
			let named = self.named.clone();
			let values = |name: &Name| {
				named
					.iter()
					.find(|(of, _)| of == name)
					.map(|(_, value)| *value)
			};
			let mut chance = chance();
			while let Some((here, moved)) = queue.pop() {
				let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
				let onion =
					|addr: &SocketAddr| relays.iter().find(|relay| relay.1 == *addr).copied();
				match moved {
					Moved::Send(sent) => {
						// The neighbour has it: whole, or asked for by its hash.
						let (to, step) = match sent {
							Sent::Whole(step) => (step.to, step),
							Sent::Told {
								to,
								circuit,
								kind,
								count,
								hash,
								length,
							} => {
								let node = self.nodes.get_mut(&to).unwrap();
								assert!(node.routed.told(
									here,
									(circuit, kind, count),
									(hash, length),
									now
								));
								let bytes = self
									.nodes
									.get_mut(&here)
									.unwrap()
									.routed
									.object(&to, &hash)
									.unwrap();
								let node = self.nodes.get_mut(&to).unwrap();
								let (circuit, kind, count) =
									node.routed.fetched(here, &hash, &bytes).unwrap();
								let step = Step {
									to,
									circuit,
									kind,
									count,
									bytes: bytes.to_vec(),
								};
								(to, step)
							}
						};
						self.given.push((here, to, step.clone()));
						let node = self.nodes.get_mut(&to).unwrap();
						let mut ctx = Ctx {
							identity: node.relay.as_ref().map(|_| &node.key),
							listed: &listed,
							chance: &mut chance,
						};
						let more = node.routed.step(
							&mut ctx,
							here,
							(step.circuit, step.kind, step.count),
							step.bytes,
							now,
						);
						queue.extend(more.into_iter().map(|moved| (to, moved)));
					}
					Moved::Point(way, said) => {
						let node = self.nodes.get_mut(&here).unwrap();
						let (more, acts) = node.routed.at_point(
							node.relay.as_mut().unwrap(),
							way,
							&said,
							&values,
							now,
						);
						assert!(acts.is_empty(), "{:?}", acts);
						queue.extend(more.into_iter().map(|moved| (here, moved)));
					}
					Moved::Wallet(purpose, point, said) => {
						let node = self.nodes.get_mut(&here).unwrap();
						let mut ctx = Ctx {
							identity: None,
							listed: &listed,
							chance: &mut chance,
						};
						let (direct, more, events) = node.routed.from_point(
							&mut node.online,
							(purpose, point, &said),
							(&onion, &values),
							&mut ctx,
							now,
						);
						assert!(direct.is_empty());
						queue.extend(more.into_iter().map(|moved| (here, moved)));
						self.events
							.extend(events.into_iter().map(|event| (here, event)));
					}
				}
			}
		}

		/// The node `here` looks to its ways and its wallet, at `now`, with
		/// its wallet reached at `points`.
		fn tick(&mut self, here: SocketAddr, points: &[Listed], now: u64) {
			let relays = self.relays.clone();
			let named = self.named.clone();
			let values = |name: &Name| {
				named
					.iter()
					.find(|(of, _)| of == name)
					.map(|(_, value)| *value)
			};
			let peers: Vec<SocketAddr> = relays
				.iter()
				.map(|relay| relay.1)
				.filter(|peer| *peer != here)
				.collect();
			let mut random = chance();
			let node = self.nodes.get_mut(&here).unwrap();
			let own = node.relay.as_ref().map(|_| id_of(node.key.public_key()));
			let plan = Plan {
				relays: &relays,
				sessions: points,
				peers: &peers,
				own,
			};
			let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
			let onion = |addr: &SocketAddr| relays.iter().find(|relay| relay.1 == *addr).copied();
			let mut ctx = Ctx {
				identity: None,
				listed: &listed,
				chance: &mut random,
			};
			let mut moved = node.routed.keep(&plan, &mut ctx, now);
			let ids: Vec<Digest> = [node.online.id()]
				.into_iter()
				.chain(node.online.names().copied())
				.collect();
			let nodes: Vec<_> = (points.iter())
				.flat_map(|point| ids.iter().map(|id| (point.1, *id)))
				.collect();
			let (outs, events) = node.online.tick(&nodes, now, &mut chance());
			let (direct, more, more_events) =
				node.routed
					.wallet(&mut node.online, outs, (&onion, &values), &mut ctx, now);
			assert!(direct.is_empty());
			moved.extend(more);
			self.events.extend(
				events
					.into_iter()
					.chain(more_events)
					.map(|event| (here, event)),
			);
			self.run(here, moved, now);
		}
	}

	#[test]
	fn routed_leaving_bytes() {
		// What is told of to neighbours and kept for them is bounded by
		// its bytes: steps of the longest a way carries are kept until
		// they come to the bound, and then no more, until what is kept
		// is old and let go.
		let mut routed = Routed::new(1 << 32);
		let step = |count: u64| Step {
			to: at(2),
			circuit: 7,
			kind: way::FORWARD,
			count,
			bytes: vec![count as u8; way::MAX_STEP],
		};
		let fits = super::LEAVING_BYTES / way::MAX_STEP;
		for count in 0..fits as u64 {
			assert!(routed.carry(step(count), T).is_some(), "{}", count);
		}
		assert!(routed.carry(step(fits as u64), T).is_none());
		assert_eq!(routed.leaving_bytes, fits * way::MAX_STEP);
		// (One that is short goes whole, and is kept by nobody.)
		let short = Step {
			bytes: vec![0; way::STEPPED],
			..step(0)
		};
		assert!(matches!(routed.carry(short, T), Some(Sent::Whole(_))));
		// Old, they are let go: and there is room again.
		let plan = Plan {
			relays: &[],
			sessions: &[],
			peers: &[],
			own: None,
		};
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			identity: None,
			listed: &listed,
			chance: &mut random,
		};
		routed.keep(&plan, &mut ctx, T + super::KEPT);
		assert_eq!(routed.leaving_bytes, 0);
		assert!(routed.carry(step(fits as u64), T + super::KEPT).is_some());
	}

	#[test]
	fn routed_publish() {
		// A transaction given at the end of a way is the node's to tell
		// of, and what became of it comes back to the wallet that gave it.
		let mut routed = Routed::new(1 << 32);
		let mut relay = Relay::new(10);
		let way = (at(2), 7);
		let given = [&[way::PUBLISH][..], b"a transaction"].concat();
		let (moved, acts) = routed.at_point(&mut relay, way, &given, &none, T);
		assert!(moved.is_empty());
		assert_eq!(acts, [Act::Publish(way, b"a transaction".to_vec())]);
		let key = mldsa::keygen(&[3; 32]);
		let mut online = Online::new(key, T, &mut chance()).unwrap();
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			identity: None,
			listed: &listed,
			chance: &mut random,
		};
		let onion = |_: &SocketAddr| None;
		let said = [&[way::PUBLISHED][..], &[5; 32], &[0]].concat();
		let point = (Purpose::Send, at(1), &said[..]);
		let (_, _, events) = routed.from_point(&mut online, point, (&onion, &none), &mut ctx, T);
		assert_eq!(events, [Event::Published([5; 32], true)]);
		let said = [&[way::PUBLISHED][..], &[5; 32], &[1]].concat();
		let point = (Purpose::Send, at(1), &said[..]);
		let (_, _, events) = routed.from_point(&mut online, point, (&onion, &none), &mut ctx, T);
		assert_eq!(events, [Event::Published([5; 32], false)]);
		// Not from a way that the wallet sends by: nothing.
		let point = (Purpose::Session, at(1), &said[..]);
		let (_, _, events) = routed.from_point(&mut online, point, (&onion, &none), &mut ctx, T);
		assert!(events.is_empty());
	}

	#[test]
	fn routed_reached() {
		// A wallet is reached at a relay by a way through two others: the
		// relay holds its session, at the end of that way; and nobody
		// between knows whose it is.
		let mut net = Net::new();
		let point = net.relays[0];
		let wallet = at(10);
		let id = net.nodes[&wallet].online.id();
		// The way is opened, at the first look; the wallet says it is
		// there, at the next.
		net.tick(wallet, &[point], T + 1000);
		assert_eq!(
			net.nodes[&wallet].routed.ends(Purpose::Session),
			[(point.1, true)]
		);
		// (The wallet's node gives nothing to the node it is reached at.)
		assert!(
			!net.given
				.iter()
				.any(|given| given.0 == wallet && given.1 == point.1)
		);
		net.tick(wallet, &[point], T + 2000);
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		let session = relay.session(&id).expect("held at the end of the way");
		assert!(matches!(session.at, crate::relay::Where::Way(..)));
		assert_eq!(
			net.nodes[&wallet].online.point(&point.1, &id).unwrap().held,
			net.nodes[&wallet].online.seq()
		);
		// The way is of three relays: the first, a peer; the last, the
		// node the wallet is reached at. No relay but the first was given
		// anything by the wallet.
		let from_wallet: Vec<SocketAddr> = net
			.given
			.iter()
			.filter(|given| given.0 == wallet)
			.map(|given| given.1)
			.collect();
		assert!(!from_wallet.is_empty());
		assert!(
			from_wallet
				.iter()
				.all(|to| *to == from_wallet[0] && *to != point.1)
		);
		let ways: usize = net.nodes.values().map(|node| node.routed.counts().0).sum();
		assert_eq!(ways, 3);
		// Still there, later: said again, held still.
		net.tick(wallet, &[point], T + 2000 + crate::online::SAY_EVERY);
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		assert_eq!(
			relay.session(&id).map(|session| session.seen),
			Some(T + 2000 + crate::online::SAY_EVERY)
		);
	}

	#[test]
	fn routed_paid() {
		// A wallet pays another by ways: it asks after the other at the
		// relay the other is reached at, gives it the slate sealed, and has
		// its answer back along the way it sent by; the other has the
		// slate down its own way, and answers along it.
		let mut net = Net::new();
		let (payer, paid) = (at(10), at(20));
		let point = net.relays[2];
		net.tick(paid, &[point], T + 1000);
		net.tick(paid, &[point], T + 2000);
		let to = net.nodes[&paid].online.id();
		let slate = Slate::begun([7; 16], (5, 1), [2; 32], b"", b"");
		net.nodes
			.get_mut(&payer)
			.unwrap()
			.online
			.pay((to, false), slate.clone(), vec![point.1], T + 3000)
			.unwrap();
		// (The way that it sends by is opened at the next look, and what
		// waits is said along it once it is open.)
		net.tick(payer, &[], T + 3000);
		net.tick(payer, &[], T + 3100);
		// The paid wallet was asked: it answers, down its way.
		let asked = net.events.iter().find_map(|(at_, event)| match event {
			Event::Asked(asked) if *at_ == paid => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("the slate came to the paid wallet");
		assert_eq!(asked.slate, slate);
		assert_eq!(asked.by, point.1);
		let passed = net
			.events
			.iter()
			.any(|(at_, event)| *at_ == payer && matches!(event, Event::Passed(..)));
		assert!(passed, "{:?}", net.events);
		let receipt = crate::proofs::Receipt {
			key: vec![0; crate::mldsa::PK_LEN],
			signature: vec![0; crate::mldsa::SIG_LEN],
		};
		let answer = Slate {
			to: Some([9; 32]),
			receipt: Some(receipt),
			..slate.clone()
		};
		let node = net.nodes.get_mut(&paid).unwrap();
		let out = node
			.online
			.answer(&asked, &answer, T + 4000, &mut chance())
			.unwrap();
		let relays = net.relays.clone();
		let onion = |addr: &SocketAddr| relays.iter().find(|relay| relay.1 == *addr).copied();
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut chance = chance();
		let mut ctx = Ctx {
			identity: None,
			listed: &listed,
			chance: &mut chance,
		};
		let (direct, moved, _) = node.routed.wallet(
			&mut node.online,
			vec![out],
			(&onion, &none),
			&mut ctx,
			T + 4000,
		);
		assert!(direct.is_empty());
		net.run(paid, moved, T + 4000);
		let answered = net.events.iter().find_map(|(at_, event)| match event {
			Event::Answered(slate, id) if *at_ == payer => Some((slate.clone(), *id)),
			_ => None,
		});
		assert_eq!(answered, Some((answer, to)));
		// Nothing of the payment went to the paid wallet's node, nor came
		// from it, but by its own way.
		let first_of_paid: Vec<SocketAddr> = net
			.given
			.iter()
			.filter(|given| given.0 == paid)
			.map(|given| given.1)
			.collect();
		assert!(
			!net.given
				.iter()
				.any(|given| given.0 == payer && given.1 == paid)
		);
		assert!(!first_of_paid.is_empty());
	}

	#[test]
	fn routed_named() {
		// A wallet reached by a name under a name, by ways: it says that it
		// is there for the name along its way to the relay, with the
		// certificate after its announcement; and a wallet that pays the
		// name asks for it there, and has the slate to it down its way,
		// sealed for the name, and its answer back.
		let mut net = Net::new();
		let (payer, paid) = (at(10), at(20));
		let point = net.relays[2];
		let owner = mldsa::keygen(&[30; 32]);
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		net.named.push((shop, id_of(owner.public_key())));
		let to = net.nodes[&paid].online.id();
		let named = subname::point(&label, &shop);
		let expires = T / 1000 + subname::HOLDS;
		let cert = subname::certify(&owner, (&label, &shop), &to, (1, expires));
		net.nodes.get_mut(&paid).unwrap().online.hold(named, cert);
		net.tick(paid, &[point], T + 1000);
		net.tick(paid, &[point], T + 2000);
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		let session = relay.session(&named).expect("held for the name");
		assert!(matches!(session.at, crate::relay::Where::Way(..)));
		assert!(relay.session(&to).is_some());
		let slate = Slate::begun([8; 16], (5, 1), [2; 32], b"", b"");
		net.nodes
			.get_mut(&payer)
			.unwrap()
			.online
			.pay((named, true), slate.clone(), vec![point.1], T + 3000)
			.unwrap();
		net.tick(payer, &[], T + 3000);
		net.tick(payer, &[], T + 3100);
		let asked = net.events.iter().find_map(|(at_, event)| match event {
			Event::Asked(asked) if *at_ == paid => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("the slate came to the wallet of the name");
		assert_eq!(asked.slate, slate);
		let passed = (net.events.iter())
			.any(|(at_, event)| *at_ == payer && *event == Event::Passed(slate.clone(), to));
		assert!(passed, "{:?}", net.events);
	}

	#[test]
	fn routed_bound() {
		// What a wallet announces along a way is bound to that way: said
		// along another, it is not taken; and a relay that is not the one
		// named is not gone through.
		let mut net = Net::new();
		let point = net.relays[1];
		let wallet = at(10);
		let id = net.nodes[&wallet].online.id();
		net.tick(wallet, &[point], T + 1000);
		net.tick(wallet, &[point], T + 2000);
		// Another opens a way to the same relay and says the wallet's
		// announcement, as the relay holds it, along it.
		let held = net.nodes[&point.1]
			.relay
			.as_ref()
			.unwrap()
			.session(&id)
			.unwrap()
			.announce
			.clone();
		let other = at(20);
		let relays = net.relays.clone();
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut chance = chance();
		let node = net.nodes.get_mut(&other).unwrap();
		let mut ctx = Ctx {
			identity: None,
			listed: &listed,
			chance: &mut chance,
		};
		let moved = node.routed.say(
			Purpose::Session,
			point,
			[&[way::HERE][..], &held].concat(),
			3000,
		);
		assert!(moved.is_empty());
		let peers: Vec<SocketAddr> = relays.iter().map(|relay| relay.1).collect();
		let plan = Plan {
			relays: &relays,
			sessions: &[],
			peers: &peers,
			own: None,
		};
		let moved = node.routed.keep(&plan, &mut ctx, T + 3000);
		net.run(other, moved, T + 3000);
		// Said, once the way is open: and not taken. The session is where
		// it was.
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		let session = relay.session(&id).unwrap();
		let wallets_way = net.nodes[&wallet].routed.ends(Purpose::Session);
		assert_eq!(wallets_way, [(point.1, true)]);
		assert_eq!(session.seq, net.nodes[&wallet].online.seq());
		assert!(
			net.nodes[&other]
				.routed
				.ends(Purpose::Session)
				.iter()
				.all(|end| end.1)
		);
		let held_at = session.at;
		net.tick(wallet, &[point], T + 2000 + crate::online::SAY_EVERY);
		assert_eq!(
			net.nodes[&point.1]
				.relay
				.as_ref()
				.unwrap()
				.session(&id)
				.unwrap()
				.at,
			held_at
		);
	}
}
