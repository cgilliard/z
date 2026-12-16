//! What a node that stands between wallets keeps: a **relay**, as a
//! node is when it is told to be (`--relay`).
//!
//! # Sessions
//!
//! A wallet that is to be reached says so to the nodes it is reached
//! at ([`crate::sealed::reached_points`]), now and then, for as long as
//! it is to be: "I am the wallet of this id, and what I last announced
//! has this number, and this hash" (SESSION). A relay that has not got
//! that announcement asks for it, of the node that said so, checks it,
//! and from then on knows where that wallet is: what is offered for it
//! is passed on there, and whoever asks is given its announcement. A
//! wallet that stops saying so is forgotten.
//!
//! A session moves to another address only by an announcement of a
//! higher number: so whoever has a wallet's announcement, which anyone
//! may ask for, cannot say it again from elsewhere and have what is
//! for the wallet come to them. (They could not open it: but they
//! could keep it from the wallet.)
//!
//! A relay holds only so many sessions, and only so many of one host:
//! ids cost nothing to make, and room for them is not given away to
//! whoever asks for most.
//!
//! # Passing on
//!
//! A sealed message ([`crate::sealed`]) is offered to the relay
//! (OFFER), which asks for it of whoever offered it, if it can pass it
//! on: to the wallet it is for, which holds a session here, or, for an
//! answer, back to whoever offered the message it answers. The relay
//! then offers it there, and keeps it until it is taken or a while has
//! gone by. Whoever offered a message is told what became of it
//! (NOTICE): passed on, or not, and why.
//!
//! Any datagram of this may be lost on the way: so each offer is made
//! again, every so often ([`RESEND`]), until it is said what became of
//! it. The relay offers on again what it passed on to an address and was
//! not told was taken; and an offer made to it again by whoever made it
//! is gone on with where it stopped: the message asked for again, if it
//! has not come, or whoever offered it told again that it was passed
//! on, if it was.
//!
//! # Room
//!
//! What a relay keeps of others is bounded, in all and for each of them:
//! the sessions of one host, or at the end of one way; the announcements
//! asked for of one host; the messages kept of one giver, and for one
//! wallet; and the messages of one giver that an answer may go back to.
//! So whoever asks for most has a share of the room, and not all of it.

use crate::hash::Digest;
use crate::name::Name;
use crate::online::{LASTS, RESEND};
use crate::sealed::{self, ANSWER_OVERHEAD, MAX_SEALED, OVERHEAD};
use crate::subname;
use crate::sync::Object;
use crate::way;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// How long, in milliseconds, a wallet may say nothing before it is
/// forgotten: some times as long as it says it is there every so
/// often ([`crate::online::SAY_EVERY`]).
pub const IDLE: u64 = 100_000;
/// How long a sealed message that is passed on is kept, to be taken;
/// and how long whoever offered a message is remembered, for its
/// answer to go back to.
pub const KEPT: u64 = 120_000;
pub const ROUTED: u64 = 600_000;
/// How many sealed messages are kept, being passed on, at the most.
pub const MOST_HELD: usize = 4096;
/// How many of them are kept of one giver, and how many for one wallet
/// (or in answer to one message), at the most: a share of the whole, so
/// that one who gives messages that are never taken, or has them given,
/// does not take the room of everybody else.
pub const EACH_GIVER: usize = 64;
pub const EACH_FOR: usize = 64;
/// How many messages that were passed on are remembered, for their
/// answers to go back, at the most; and how many of one giver. They are
/// remembered long after they are taken ([`ROUTED`]), so the number of
/// them is bounded of itself: past it, the oldest is forgotten.
pub const MOST_ROUTES: usize = 16_384;
pub const ROUTES_EACH: usize = 256;
/// How many announcements are being asked for at the most, and how many
/// of one host: a node that says a wallet is there is asked for what it
/// announced, and what is asked for is kept until it comes or a while
/// has gone by ([`KEPT`]), which costs the node that said so a datagram.
pub const MOST_ASKED: usize = 4096;
/// How long an announcement that was asked for of one node may be in
/// coming, in milliseconds, before it is asked for of another that said
/// it had it: longer than the asking itself is gone on with
/// ([`crate::sync::OVER_MOST`]). So a node that says it has an
/// announcement, and does not give it, keeps it from the relay for so
/// long and no longer, while another has it.
pub const ASK_LATE: u64 = crate::sync::OVER_MOST + 5_000;
pub const ASKED_EACH: usize = 32;
/// How many sessions are held of one host at the most.
pub const EACH_HOST: usize = 16;
/// How many sessions are held at the end of one way at the most: those
/// of a wallet and of its names under names
/// ([`subname::DEFAULT_MAX_NAMES`]), some times over. A way is held to
/// this as a host is to its number, since ids cost nothing to make.
pub const EACH_WAY: usize = 1 + 3 * subname::DEFAULT_MAX_NAMES;
/// How far ahead of the time it is read, in seconds, what a wallet
/// announces may hold, at the most: twice as long as a wallet has it
/// hold ([`LASTS`]), for clocks that differ. A wallet announces anew
/// long before that ([`crate::online::RENEW`]), so one that holds longer
/// is not held here.
pub const MOST_LASTS: u64 = 2 * LASTS / 1000;
/// How much a relay holds at the most, of each thing that it holds for
/// others: which a node sets ([`crate::config`]), and which are what
/// the constants here say unless it does.
///
/// Each has a number for all, and a share of it for one that asks: a
/// host, a way, a giver. A way is all that a relay knows whoever is at
/// the end of it by, and ways cost little: so the shares do not keep
/// one that has many ways from having many shares. What they do is
/// keep any one of them small. And where the whole is taken, there is
/// room all the same for one that has less than the one that has the
/// most, of which the oldest is let go ([`Relay::room`],
/// [`Relay::room_held`]): so a relay that is full goes on serving
/// those that have little, and whoever took the most loses first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
	/// Sessions: in all, of one host, and at the end of one way.
	pub sessions: usize,
	pub sessions_each_host: usize,
	pub sessions_each_way: usize,
	/// Sealed messages kept: in all, of one giver, and for one wallet
	/// or in answer to one message.
	pub held: usize,
	pub held_each_giver: usize,
	pub held_each_for: usize,
	/// Messages remembered for their answers to go back: in all, and of
	/// one giver.
	pub routes: usize,
	pub routes_each: usize,
	/// Announcements being asked for: in all, and of one host.
	pub asked: usize,
	pub asked_each: usize,
}

impl Default for Limits {
	fn default() -> Self {
		Self {
			sessions: DEFAULT_MOST,
			sessions_each_host: EACH_HOST,
			sessions_each_way: EACH_WAY,
			held: MOST_HELD,
			held_each_giver: EACH_GIVER,
			held_each_for: EACH_FOR,
			routes: MOST_ROUTES,
			routes_each: ROUTES_EACH,
			asked: MOST_ASKED,
			asked_each: ASKED_EACH,
		}
	}
}

/// The most sessions, by default.
pub const DEFAULT_MOST: usize = 10_000;

/// What a relay says of a message offered to it: passed on to whom it
/// is for; not, for that one is not here; or not, for the relay has no
/// room or will not. And what whoever it was passed on to says of it:
/// taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
	Passed,
	Offline,
	Refused,
	Taken,
}

impl Notice {
	pub fn code(self) -> u8 {
		match self {
			Self::Passed => 1,
			Self::Offline => 2,
			Self::Refused => 3,
			Self::Taken => 4,
		}
	}

	pub fn of(code: u8) -> Option<Self> {
		match code {
			1 => Some(Self::Passed),
			2 => Some(Self::Offline),
			3 => Some(Self::Refused),
			4 => Some(Self::Taken),
			_ => None,
		}
	}

	pub fn name(self) -> &'static str {
		match self {
			Self::Passed => "passed on",
			Self::Offline => "not passed on: the wallet is not reached there",
			Self::Refused => "not passed on: refused",
			Self::Taken => "taken",
		}
	}
}

/// Where a wallet is, or who gave a message: a node at an address, as
/// before relays are in force; or the end of a way through this node,
/// known by who is before it on the way and the number that the two
/// know it by ([`crate::way`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Where {
	Addr(SocketAddr),
	Way(SocketAddr, u64),
}

impl Where {
	/// The host that it is of, or that the way comes from.
	fn host(&self) -> IpAddr {
		match self {
			Where::Addr(addr) | Where::Way(addr, _) => addr.ip(),
		}
	}

	/// Who it is counted as, of those that give messages: a way as
	/// itself, and a node at an address as its host, whatever its port,
	/// since ports cost nothing.
	fn giver(&self) -> Where {
		match *self {
			Where::Addr(addr) => Where::Addr(SocketAddr::new(addr.ip(), 0)),
			way => way,
		}
	}
}

/// One fewer of `of` is counted in `counts`: and none is not counted.
fn less<K: Hash + Eq>(counts: &mut HashMap<K, usize>, of: &K) {
	if let Some(count) = counts.get_mut(of) {
		*count = count.saturating_sub(1);
		if *count == 0 {
			counts.remove(of);
		}
	}
}

/// A wallet that a session is held for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
	/// Where it says it is.
	pub at: Where,
	pub seq: u64,
	/// What it announced, as it said it, and its hash.
	pub announce: Arc<Vec<u8>>,
	pub hash: Digest,
	/// When it last said it was there.
	pub seen: u64,
	/// Of the session of a name under a name ([`crate::subname`]): the
	/// number of its certificate, and the time that it holds until (in
	/// seconds). A later certificate takes the place of an earlier, of
	/// whatever wallet, and one that runs out is let go.
	pub cert: Option<(u64, u64)>,
	/// And the name that it is under, and the id of the key that signed
	/// it, which the name is to stand for: it is let go when the name no
	/// longer does ([`Relay::unbound`]).
	pub signer: Option<(Name, Digest)>,
}

impl Session {
	/// What one announcement is held to another by: the number of its
	/// certificate, if it has one, and then its own.
	fn order(&self) -> (u64, u64) {
		(self.cert.map_or(0, |cert| cert.0), self.seq)
	}
}

/// What the name that a name under a name is of stands for, on the chain:
/// the id of the wallet that gives names under it, if it is registered.
pub type Values<'a> = &'a dyn Fn(&Name) -> Option<Digest>;

/// An announcement that is being asked for, of the node that said so.
#[derive(Clone, Copy, Debug)]
struct Asked {
	id: Digest,
	from: SocketAddr,
	seq: u64,
	at: u64,
	/// Another node that said so since, if one did: of which it is
	/// asked for when it has been too long in coming of the first
	/// ([`ASK_LATE`]).
	also: Option<SocketAddr>,
}

/// A sealed message that was offered or given, and is being asked for
/// or is kept to be taken.
#[derive(Clone, Debug)]
struct Held {
	/// Who gave it, and whom it is for: a wallet's id, or the id of the
	/// message it answers.
	from: Where,
	to: Digest,
	len: u32,
	/// It, once it has come; and to whom it was passed on.
	bytes: Option<Arc<Vec<u8>>>,
	passed: Option<Where>,
	/// When it was offered or given, and when it was last offered on.
	at: u64,
	offered: u64,
}

impl Held {
	/// Who it is held for, as one that takes room: whoever gave it,
	/// while it is coming of them; and once it is passed on, whom it was
	/// passed on to, until they say that they took it. So one that does
	/// not take what it is given is who holds it, and not whoever gave
	/// it.
	fn holder(&self) -> Where {
		self.passed.unwrap_or(self.from).giver()
	}
}

/// What is to be done: something to be asked for of a node (an
/// announcement by its hash, or a sealed message by its id), something
/// to be said to one, or something to be said down a way that ends at
/// this node ([`crate::way`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
	Fetch(SocketAddr, Object, Digest),
	Offer(SocketAddr, Digest, Digest, u32),
	Notice(SocketAddr, Digest, Notice),
	Say((SocketAddr, u64), Vec<u8>),
	/// A transaction that came at the end of a way, to be pooled and told
	/// of as the node's own ([`crate::way::PUBLISH`]): the node answers
	/// down the way.
	Publish((SocketAddr, u64), Vec<u8>),
}

/// What is said, the first byte `code` and then `parts`.
fn made(code: u8, parts: &[&[u8]]) -> Vec<u8> {
	let mut bytes = vec![code];
	parts.iter().for_each(|part| bytes.extend_from_slice(part));
	bytes
}

/// What tells whoever is at `to` what became of the message `id`.
fn notice(to: Where, id: &Digest, notice: Notice) -> Act {
	match to {
		Where::Addr(addr) => Act::Notice(addr, *id, notice),
		Where::Way(before, circuit) => Act::Say(
			(before, circuit),
			made(way::NOTICE, &[id, &[notice.code()]]),
		),
	}
}

/// What came of an announcement that came whole ([`Relay::announced`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
	/// Held, for the wallet whose it is.
	Held,
	/// Not held: not asked for of that peer, older than one held, run
	/// out, or of a name that stands for another key now; as may be so of
	/// what an honest peer sends.
	Ignored,
	/// Not held, as what no honest peer sends: not the wallet's that the
	/// peer said, or not of the number or way said, or not signed by the
	/// keys in it ([`subname::forged`]).
	Forged,
}

/// What a relay holds.
#[derive(Debug)]
pub struct Relay {
	limits: Limits,
	/// How many sessions and messages were let go to make room for
	/// another.
	evicted: u64,
	sessions: HashMap<Digest, Session>,
	asked: HashMap<Digest, Asked>,
	/// How many announcements are being asked for of each host.
	asking: HashMap<IpAddr, usize>,
	held: HashMap<Digest, Held>,
	/// How many messages are kept of each giver ([`Where::giver`]), and
	/// for each wallet or message that they are for.
	gave: HashMap<Where, usize>,
	held_for: HashMap<Digest, usize>,
	/// And how many are held for each ([`Held::holder`]).
	holding: HashMap<Where, usize>,
	/// Whom each message that was passed on came of, by its id: for its
	/// answer to go back to.
	routes: HashMap<Digest, (Where, u64)>,
	/// The ids of those messages, of each giver: the oldest first.
	routed: HashMap<Where, VecDeque<Digest>>,
}

impl Relay {
	/// A relay that holds no more than `most` sessions, and of all else
	/// what a relay does unless it is set.
	pub fn new(most: usize) -> Self {
		Self::with(Limits {
			sessions: most,
			..Limits::default()
		})
	}

	/// A relay that holds no more than `limits` say.
	pub fn with(limits: Limits) -> Self {
		Self {
			limits,
			evicted: 0,
			sessions: HashMap::new(),
			asked: HashMap::new(),
			asking: HashMap::new(),
			held: HashMap::new(),
			gave: HashMap::new(),
			held_for: HashMap::new(),
			holding: HashMap::new(),
			routes: HashMap::new(),
			routed: HashMap::new(),
		}
	}

	/// How many sessions are held.
	pub fn sessions(&self) -> usize {
		self.sessions.len()
	}

	/// How many sealed messages are kept.
	pub fn held(&self) -> usize {
		self.held.len()
	}

	/// How many sessions and messages were let go to make room for
	/// another, since the relay began.
	pub fn evicted(&self) -> u64 {
		self.evicted
	}

	/// The session of the wallet `id`, if one is held.
	pub fn session(&self, id: &Digest) -> Option<&Session> {
		self.sessions.get(id)
	}

	/// How many sessions are held of the host `at`.
	fn of_host(&self, at: &IpAddr) -> usize {
		let same = |session: &&Session| session.at.host() == *at;
		self.sessions.values().filter(same).count()
	}

	/// How many sessions are held at `at`.
	fn of_way(&self, at: &Where) -> usize {
		let same = |session: &&Session| session.at == *at;
		self.sessions.values().filter(same).count()
	}

	/// Whether as many sessions are held as may be of the host that `at`
	/// is of, or at the end of the way that `at` is. (Of a way, the host
	/// is the relay before this one, through which the ways of everybody
	/// come: so it is the way that is held to a number, and not the
	/// host.)
	fn crowded(&self, at: &Where) -> bool {
		match at {
			Where::Addr(_) => self.of_host(&at.host()) >= self.limits.sessions_each_host,
			Where::Way(..) => self.of_way(at) >= self.limits.sessions_each_way,
		}
	}

	/// Whether there is room for a session of a wallet that has none,
	/// at `at`: none, if there are as many of its host or its way as
	/// may be. With as many sessions held in all as may be, there is
	/// room if another host or way has more than this one would then
	/// have: the session of the one that has the most that it is
	/// longest since it was seen is what is to be let go for it, and is
	/// given.
	///
	/// (Of the names under names that a wallet is reached by along its
	/// way, beside its own id, as many as a wallet is reached by
	/// ([`subname::DEFAULT_MAX_NAMES`]) are counted as no more of the
	/// way's, and are not let go for another: they are the wallet's, which
	/// has one way, and a wallet that is reached by names would else be
	/// the first to lose them. More than that, or those at the end of a
	/// way that holds no session but of names, are counted as any other,
	/// and are let go first: else one that has a name, and gives names
	/// under it as many as it likes, holds all the room there is.)
	fn room(&self, at: &Where) -> Option<Option<Digest>> {
		if self.crowded(at) {
			return None;
		}
		if self.sessions.len() < self.limits.sessions {
			return Some(None);
		}
		// Of each holder: how many sessions of its own, and how many of
		// names; and of each kind, the one that it is longest since it was
		// seen.
		#[derive(Default)]
		struct Holder {
			own: usize,
			named: usize,
			oldest_own: Option<(u64, Digest)>,
			oldest_named: Option<(u64, Digest)>,
		}
		let older = |oldest: &mut Option<(u64, Digest)>, of: (u64, Digest)| {
			if oldest.is_none_or(|oldest| of < oldest) {
				*oldest = Some(of);
			}
		};
		let mut holders: HashMap<Where, Holder> = HashMap::new();
		for (id, session) in &self.sessions {
			let holder = holders.entry(session.at.giver()).or_default();
			let named = matches!(session.at, Where::Way(..)) && session.cert.is_some();
			match named {
				true => {
					holder.named += 1;
					older(&mut holder.oldest_named, (session.seen, *id));
				}
				false => {
					holder.own += 1;
					older(&mut holder.oldest_own, (session.seen, *id));
				}
			}
		}
		// How many of a holder are counted, and which of them is let go
		// first: of names, those past what a wallet has, where it has its
		// own session.
		let counted = |holder: &Holder| {
			let free = match holder.own {
				0 => 0,
				_ => holder.named.min(subname::DEFAULT_MAX_NAMES),
			};
			let first = match holder.named > free {
				true => holder.oldest_named,
				false => holder.oldest_own,
			};
			(holder.own + holder.named - free, first)
		};
		let own = holders
			.get(&at.giver())
			.map_or(0, |holder| counted(holder).0);
		let most = holders
			.values()
			.filter_map(|holder| match counted(holder) {
				(count, Some(first)) => Some((count, first)),
				_ => None,
			})
			.max_by_key(|(count, first)| (*count, std::cmp::Reverse(*first)))?;
		(most.0 > own + 1).then_some(Some(most.1.1))
	}

	/// Whether there is room to keep a message given by `from` for
	/// `to`, that is to be held for `holder` ([`Held::holder`]): none, if
	/// there are as many of that giver, or for that wallet or message, as
	/// may be. With as many kept in all as may be, there is room if
	/// another holder has more than this one would then have: the oldest
	/// message of the one that has the most is what is to be let go for
	/// it, and is given.
	///
	/// (A message that was passed on is held for whom it was passed on
	/// to: so one that was given, and is waiting to be said to be taken,
	/// is let go before another only where its wallet has more of them
	/// waiting than others have, as a wallet that takes what it is given
	/// does not. Whoever gives messages to wallets that never take them
	/// holds no room of others' by it.)
	fn room_held(&self, from: &Where, to: &Digest, holder: &Where) -> Option<Option<Digest>> {
		let of = |count: Option<&usize>| count.copied().unwrap_or(0);
		if of(self.gave.get(&from.giver())) >= self.limits.held_each_giver
			|| of(self.held_for.get(to)) >= self.limits.held_each_for
		{
			return None;
		}
		if self.held.len() < self.limits.held {
			return Some(None);
		}
		let own = of(self.holding.get(&holder.giver()));
		let (most, count) = self.holding.iter().max_by_key(|(holder, count)| {
			let order = match holder {
				Where::Addr(addr) => (0, *addr, 0),
				Where::Way(addr, circuit) => (1, *addr, *circuit),
			};
			(**count, order)
		})?;
		if *count <= own + 1 {
			return None;
		}
		let of_most = (self.held.iter()).filter(|(_, held)| held.holder() == *most);
		let oldest = of_most.min_by_key(|(id, held)| (held.at, **id))?;
		Some(Some(*oldest.0))
	}

	/// Keeps the message `id`, for which there is room
	/// ([`Relay::room_held`]): with `gone` let go for it first, if one
	/// is to be. (Nothing is said to whoever gave that one: it is as if
	/// it had not come, and whoever sent it sends it again, or gives it
	/// up, as when a datagram is lost.)
	fn keep_for(&mut self, gone: Option<Digest>, id: Digest, held: Held) {
		if let Some(gone) = gone {
			self.let_go(&gone);
			self.unroute(&gone);
			self.evicted += 1;
		}
		self.keep(id, held);
	}

	/// Keeps the message `id`: counted to whoever gave it, and to whom it
	/// is for.
	fn keep(&mut self, id: Digest, held: Held) {
		*self.gave.entry(held.from.giver()).or_default() += 1;
		*self.held_for.entry(held.to).or_default() += 1;
		*self.holding.entry(held.holder()).or_default() += 1;
		self.held.insert(id, held);
	}

	/// Keeps the message `id` no more, if it is kept: what was kept.
	fn let_go(&mut self, id: &Digest) -> Option<Held> {
		let held = self.held.remove(id)?;
		less(&mut self.gave, &held.from.giver());
		less(&mut self.held_for, &held.to);
		less(&mut self.holding, &held.holder());
		Some(held)
	}

	/// Remembers that the message `id` came of `from`, at `now`, for its
	/// answer to go back there: and forgets the oldest of that giver, and
	/// the oldest of all, where there are as many as may be.
	fn route(&mut self, id: Digest, from: Where, now: u64) {
		self.unroute(&id);
		self.routes.insert(id, (from, now));
		let ids = self.routed.entry(from.giver()).or_default();
		ids.push_back(id);
		if ids.len() > self.limits.routes_each
			&& let Some(oldest) = ids.pop_front()
		{
			self.routes.remove(&oldest);
		}
		if self.routes.len() > self.limits.routes {
			// (The oldest of all is the oldest of some giver.)
			let first = |ids: &VecDeque<Digest>| ids.front().copied();
			let when = |id: &Digest| self.routes.get(id).map_or(0, |route| route.1);
			let oldest = self.routed.values().filter_map(first).min_by_key(when);
			if let Some(oldest) = oldest {
				self.unroute(&oldest);
			}
		}
	}

	/// Forgets whom the message `id` came of, if it is remembered.
	fn unroute(&mut self, id: &Digest) {
		let Some((from, _)) = self.routes.remove(id) else {
			return;
		};
		let giver = from.giver();
		if let Some(ids) = self.routed.get_mut(&giver) {
			ids.retain(|held| held != id);
			if ids.is_empty() {
				self.routed.remove(&giver);
			}
		}
	}

	/// The node at `from` says that the wallet `id` is there, and that
	/// what it last announced has the number `seq` and the hash `hash`,
	/// at the time `now`. What is said back is the number of the
	/// announcement held for it, none being nothing: and the
	/// announcement is asked for if it is a later one.
	pub fn said(
		&mut self,
		from: SocketAddr,
		(id, seq, hash): (Digest, u64, Digest),
		now: u64,
	) -> (u64, Option<Act>) {
		let at = Where::Addr(from);
		let held = self.sessions.get_mut(&id);
		let held_seq = held.as_ref().map_or(0, |session| session.seq);
		// (Of a name under a name, another announcement is asked for
		// whatever its number: it may be of a later certificate, of
		// another wallet. Which is held is for when it comes.)
		if let Some(session) = held
			&& session.seq >= seq
			&& (session.cert.is_none() || session.hash == hash)
		{
			// Seen again where it is: and from elsewhere, nothing.
			if session.at == at && session.seq == seq {
				session.seen = now;
			}
			return (session.seq, None);
		}
		// A later announcement: asked for, if there is room for it.
		if held_seq == 0 && self.room(&at).is_none() {
			return (0, None);
		}
		// One that is asked for already is not asked for of another, which
		// is the one to ask if it does not come ([`ASK_LATE`]). Of the node
		// that it is asked of, it is asked for again: the asking may have
		// been refused, as when as many things are being asked for as may
		// be ([`crate::sync::Sync::fetch_object`]), and a thing that is
		// being asked for is not asked for twice.
		if let Some(asked) = self.asked.get_mut(&hash) {
			if asked.from == from {
				return (held_seq, Some(Act::Fetch(from, Object::Announce, hash)));
			}
			if asked.also.is_none() {
				asked.also = Some(from);
			}
			return (held_seq, None);
		}
		// (And room to ask: so many are asked for in all, and of one
		// host. What is not asked for now is when it is said again.)
		let host = from.ip();
		let of_host = self.asking.get(&host).copied().unwrap_or(0);
		if self.asked.len() >= self.limits.asked || of_host >= self.limits.asked_each {
			return (held_seq, None);
		}
		let asked = Asked {
			id,
			from,
			seq,
			at: now,
			also: None,
		};
		self.asked.insert(hash, asked);
		*self.asking.entry(host).or_default() += 1;
		(held_seq, Some(Act::Fetch(from, Object::Announce, hash)))
	}

	/// The announcement `bytes` came of `from`, whose hash is `hash`, at
	/// the time `now` (in milliseconds): it is held, if it was asked for
	/// of that node and is the wallet's, of that number, said from an
	/// address, and holds, no longer than one may ([`MOST_LASTS`]). Or,
	/// with a certificate after it, of the name under a name that was
	/// asked for, if the certificate holds and is signed by the key that
	/// the name stands for (`values`).
	pub fn announced(
		&mut self,
		from: SocketAddr,
		hash: &Digest,
		bytes: Vec<u8>,
		values: Values,
		now: u64,
	) -> Heard {
		let Some(asked) = self.asked.get(hash).copied() else {
			return Heard::Ignored;
		};
		if asked.from != from {
			return Heard::Ignored;
		}
		self.asked.remove(hash);
		less(&mut self.asking, &from.ip());
		let Some((id, read, cert)) = subname::reached(&bytes, now / 1000, values) else {
			return match subname::forged(&bytes) {
				true => Heard::Forged,
				false => Heard::Ignored,
			};
		};
		// Not what the peer said it was: of another wallet, number or way.
		if id != asked.id || read.seq() != asked.seq || read.bind() != 0 {
			return Heard::Forged;
		}
		// Said to hold longer than one may: as a wallet whose clock is far
		// ahead says, and not held.
		if read.expires() > now / 1000 + MOST_LASTS {
			return Heard::Ignored;
		}
		let signer = cert.as_ref().map(|cert| (cert.name, cert.by));
		let cert = cert.map(|cert| (cert.seq, cert.expires));
		let order = (cert.map_or(0, |cert| cert.0), asked.seq);
		// Not of a lower number than one held since it was asked for.
		if self
			.sessions
			.get(&asked.id)
			.is_some_and(|held| held.order() >= order)
		{
			return Heard::Ignored;
		}
		// And with room for it, if the wallet has no session: for which
		// another's may be let go ([`Relay::room`]).
		let at = Where::Addr(from);
		if !self.sessions.contains_key(&asked.id) {
			match self.room(&at) {
				Some(gone) => {
					if let Some(gone) = gone {
						self.sessions.remove(&gone);
						self.evicted += 1;
					}
				}
				None => return Heard::Ignored,
			}
		}
		let session = Session {
			at,
			seq: asked.seq,
			announce: Arc::new(bytes),
			hash: *hash,
			seen: now,
			cert,
			signer,
		};
		self.sessions.insert(asked.id, session);
		Heard::Held
	}

	/// The wallet at the end of the way `way`, whose number is `bind`,
	/// says that it is there, and what it announces, `bytes`, at the time
	/// `now`: held, if it is the wallet's, said along this way, holds,
	/// no longer than one may ([`MOST_LASTS`]), and is of a number higher
	/// than what is held, and there is room: in all, and at the end of
	/// this way ([`EACH_WAY`]).
	/// What is said back: the wallet's id, and the number of what is
	/// held for it, if the announcement is one.
	pub fn here(
		&mut self,
		way: (SocketAddr, u64),
		bind: Option<u64>,
		bytes: &[u8],
		values: Values,
		now: u64,
	) -> Option<Vec<u8>> {
		let at = Where::Way(way.0, way.1);
		let (id, read, cert) = subname::reached(bytes, now / 1000, values)?;
		let signer = cert.as_ref().map(|cert| (cert.name, cert.by));
		let cert = cert.map(|cert| (cert.seq, cert.expires));
		let bound = bind.is_some_and(|bind| bind == read.bind());
		// (Of the same number, said along another way: the wallet's own,
		// as nobody else has what is bound to it. Its way was made anew.)
		let held = self.sessions.get(&id);
		let order = (cert.map_or(0, |cert| cert.0), read.seq());
		let later = held.is_none_or(|held| held.order() <= order);
		// (One that is held elsewhere takes no more room in all, and takes
		// room here.)
		let (room, gone) = match held {
			Some(held) => (held.at == at || !self.crowded(&at), None),
			None => match self.room(&at) {
				Some(gone) => (true, gone),
				None => (false, None),
			},
		};
		let lasts = read.expires() <= now / 1000 + MOST_LASTS;
		if bound && later && room && lasts {
			let session = Session {
				at,
				seq: read.seq(),
				announce: Arc::new(bytes.to_vec()),
				hash: sealed::announce_hash(bytes),
				seen: now,
				cert,
				signer,
			};
			if let Some(gone) = gone {
				self.sessions.remove(&gone);
				self.evicted += 1;
			}
			self.sessions.insert(id, session);
		}
		// (Said again, as when the answer to the first was lost: what is
		// held is said again.)
		let held = self.sessions.get(&id).map_or(0, |held| held.seq);
		Some(made(way::HERE_HELD, &[&id, &held.to_le_bytes()]))
	}

	/// The wallet `id`, at the end of the way `way`, says that it is
	/// still there, with what it announced of the number `seq`, at `now`:
	/// what is said back, the number of what is held for it.
	pub fn still(&mut self, way: (SocketAddr, u64), id: &Digest, seq: u64, now: u64) -> Vec<u8> {
		let at = Where::Way(way.0, way.1);
		let held = match self.sessions.get_mut(id) {
			Some(session) if session.at == at && session.seq == seq => {
				session.seen = now;
				seq
			}
			Some(session) => session.seq,
			None => 0,
		};
		made(way::HELD, &[id, &held.to_le_bytes()])
	}

	/// What is said back to whoever asks along a way what the wallet `id`
	/// announced: the announcement, or its id, where none is held.
	pub fn ask(&self, id: &Digest) -> Vec<u8> {
		match self.sessions.get(id) {
			Some(session) => made(way::ANNOUNCED, &[&session.announce]),
			None => made(way::ABSENT, &[id]),
		}
	}

	/// The announcement held for the wallet `id`: its hash and length.
	pub fn announcement(&self, id: &Digest) -> Option<(Digest, u32)> {
		let session = self.sessions.get(id)?;
		Some((session.hash, session.announce.len() as u32))
	}

	/// What this relay gives of what is asked for by `id`: an
	/// announcement it holds, by its hash, or a sealed message that it
	/// is passing on, by its id.
	pub fn object(&self, id: &Digest) -> Option<Arc<Vec<u8>>> {
		if let Some(held) = self.held.get(id) {
			return held.bytes.clone();
		}
		let session = self.sessions.values().find(|session| session.hash == *id);
		session.map(|session| Arc::clone(&session.announce))
	}

	/// The node at `from` offers the sealed message `id`, of `len`
	/// bytes, for `to`: a wallet that holds a session here, or the
	/// message it answers, which was passed on here. It is asked for,
	/// if it can be passed on; and if not, whoever offered it is told.
	/// Offered again by the same node, it is gone on with where it
	/// stopped: asked for again, if it has not come; nothing, if it is
	/// being passed on; and whoever offered it is told again that it was
	/// passed on, if it was.
	pub fn offered(
		&mut self,
		from: SocketAddr,
		(to, id, len): (Digest, Digest, u32),
		now: u64,
	) -> Option<Act> {
		if let Some(held) = self.held.get(&id) {
			if held.from != Where::Addr(from) {
				return Some(Act::Notice(from, id, Notice::Refused));
			}
			let coming = held.bytes.is_none() && held.passed.is_none();
			return coming.then_some(Act::Fetch(from, Object::Sealed, id));
		}
		if self
			.routes
			.get(&id)
			.is_some_and(|route| route.0 == Where::Addr(from))
		{
			return Some(Act::Notice(from, id, Notice::Passed));
		}
		let reached = self.sessions.contains_key(&to) || self.routes.contains_key(&to);
		if !reached {
			return Some(Act::Notice(from, id, Notice::Offline));
		}
		// (Of no length that a sealed message is of.)
		let wrong = len as usize > MAX_SEALED || (len as usize) < OVERHEAD;
		let from_at = Where::Addr(from);
		let room = self.room_held(&from_at, &to, &from_at);
		let Some(gone) = room.filter(|_| !wrong) else {
			return Some(Act::Notice(from, id, Notice::Refused));
		};
		let held = Held {
			from: Where::Addr(from),
			to,
			len,
			bytes: None,
			passed: None,
			at: now,
			offered: now,
		};
		self.keep_for(gone, id, held);
		Some(Act::Fetch(from, Object::Sealed, id))
	}

	/// The sealed message `bytes`, of the id `id`, came of `from`: it
	/// is offered on, to whom it is for, if it was asked for of that
	/// node and is for whom it was said to be.
	pub fn came(&mut self, from: SocketAddr, id: &Digest, bytes: Vec<u8>, now: u64) -> Vec<Act> {
		let Some(held) = self
			.held
			.get(id)
			.filter(|held| held.from == Where::Addr(from))
		else {
			return Vec::new();
		};
		let (to, len) = (held.to, held.len);
		self.let_go(id);
		if bytes.len() != len as usize {
			return vec![Act::Notice(from, *id, Notice::Refused)];
		}
		self.pass(Where::Addr(from), (to, id, bytes), now)
	}

	/// The message `bytes`, of the id `id`, given by `from` for `to` (a
	/// wallet's id, or the id of the message that it answers), is passed
	/// on: to the wallet, where it is, or back to whoever gave the message
	/// that it answers, by the way they gave it. Whoever gave it is told,
	/// if it is not: as when there is no room to keep it, in all, of that
	/// giver, or for whom it is for.
	fn pass(
		&mut self,
		from: Where,
		(to, id, bytes): (Digest, &Digest, Vec<u8>),
		now: u64,
	) -> Vec<Act> {
		let sent_to = sealed::sealed_to(&bytes);
		let answers = sealed::sealed_answers(&bytes);
		let whom = match (sent_to, answers) {
			(Some(wallet), None) if wallet == to => {
				self.sessions.get(&to).map(|session| session.at)
			}
			(None, Some(message)) if message == to => self.routes.get(&to).map(|route| route.0),
			_ => None,
		};
		let Some(whom) = whom else {
			let why = match self.sessions.contains_key(&to) || self.routes.contains_key(&to) {
				true => Notice::Refused,
				false => Notice::Offline,
			};
			return vec![notice(from, id, why)];
		};
		let Some(gone) = self.room_held(&from, &to, &whom) else {
			return vec![notice(from, id, Notice::Refused)];
		};
		// A message for a wallet is remembered of whom it came: an answer
		// to it goes back there.
		if sent_to.is_some() {
			self.route(*id, from, now);
		}
		let len = bytes.len() as u32;
		match whom {
			// Down a way, an answer is passed on there and then: and the
			// way does not say that it came.
			Where::Way(before, circuit) if answers.is_some() => {
				let way = (before, circuit);
				vec![
					Act::Say(way, made(way::ANSWER, &[&bytes])),
					notice(from, id, Notice::Passed),
				]
			}
			// A message for a wallet down its way: whoever gave it is told
			// when the wallet says that it came (TAKEN).
			Where::Way(before, circuit) => {
				let held = Held {
					from,
					to,
					len,
					bytes: None,
					passed: Some(whom),
					at: now,
					offered: now,
				};
				self.keep_for(gone, *id, held);
				vec![Act::Say((before, circuit), made(way::TAKE, &[&bytes]))]
			}
			// To an address: offered there, to be asked for.
			Where::Addr(addr) => {
				let held = Held {
					from,
					to,
					len,
					bytes: Some(Arc::new(bytes)),
					passed: Some(whom),
					at: now,
					offered: now,
				};
				self.keep_for(gone, *id, held);
				vec![Act::Offer(addr, to, *id, len)]
			}
		}
	}

	/// Whoever is at the end of the way `way` gives a sealed message,
	/// `bytes`, at `now`: passed on to the wallet that it is for, or back
	/// to whoever gave the message that it answers. Not one that is
	/// shorter or longer than a sealed message is, or its answer.
	pub fn give(&mut self, way: (SocketAddr, u64), bytes: Vec<u8>, now: u64) -> Vec<Act> {
		let from = Where::Way(way.0, way.1);
		let id = sealed::sealed_id(&bytes);
		let to = sealed::sealed_to(&bytes).or(sealed::sealed_answers(&bytes));
		let least = match sealed::sealed_answers(&bytes) {
			Some(_) => ANSWER_OVERHEAD,
			None => OVERHEAD,
		};
		let Some(to) = to.filter(|_| (least..=MAX_SEALED).contains(&bytes.len())) else {
			return vec![notice(from, &id, Notice::Refused)];
		};
		if self.held.contains_key(&id) {
			return vec![notice(from, &id, Notice::Refused)];
		}
		self.pass(from, (to, &id, bytes), now)
	}

	/// The node at `from` says what became of the message `id` that it
	/// was offered: and if it took it, whoever offered it is told that
	/// it was passed on.
	pub fn noticed(&mut self, from: SocketAddr, id: &Digest, notice_of: Notice) -> Option<Act> {
		self.taken(Where::Addr(from), id, notice_of)
	}

	/// The wallet at the end of the way `way` says that the message `id`
	/// came: whoever gave it is told that it was passed on.
	pub fn came_down(&mut self, way: (SocketAddr, u64), id: &Digest) -> Option<Act> {
		self.taken(Where::Way(way.0, way.1), id, Notice::Taken)
	}

	fn taken(&mut self, by: Where, id: &Digest, said: Notice) -> Option<Act> {
		let held = self.held.get(id)?;
		if held.passed != Some(by) || said != Notice::Taken {
			return None;
		}
		let held = self.let_go(id)?;
		Some(notice(held.from, id, Notice::Passed))
	}

	/// Forgets, at the time `now`, the wallets that have said nothing for
	/// a while, what was asked for and has not come, the messages that
	/// were not taken, and whom messages long passed on came of. Whoever
	/// gave a message that was not taken is told; and what was passed on
	/// to an address and is not yet said to be taken is offered there
	/// again, if it is time ([`RESEND`]).
	/// Lets go of the sessions of names under names whose name no longer
	/// stands for the key that signed their certificates, by `values`, as
	/// the chain is: so that a name's new owner is not kept from giving
	/// names under it by what the old one gave, until that runs out. How
	/// many were let go.
	pub fn unbound(&mut self, values: Values) -> usize {
		let was = self.sessions.len();
		let stands = |session: &Session| {
			(session.signer.as_ref()).is_none_or(|(name, by)| values(name) == Some(*by))
		};
		self.sessions.retain(|_, session| stands(session));
		was - self.sessions.len()
	}

	pub fn tick(&mut self, now: u64) -> Vec<Act> {
		// (A name under a name whose certificate ran out is let go.)
		let holds = |session: &Session| session.cert.is_none_or(|cert| cert.1 > now / 1000);
		self.sessions
			.retain(|_, session| now.saturating_sub(session.seen) < IDLE && holds(session));
		self.asked
			.retain(|_, asked| now.saturating_sub(asked.at) < KEPT);
		// What has been too long in coming of the node that it was
		// asked of is asked for of another that said it had it.
		let mut told = Vec::new();
		for (hash, asked) in &mut self.asked {
			let late = now.saturating_sub(asked.at) >= ASK_LATE;
			if let Some(other) = asked.also.take_if(|_| late) {
				(asked.from, asked.at) = (other, now);
				told.push(Act::Fetch(other, Object::Announce, *hash));
			}
		}
		self.asking.clear();
		for asked in self.asked.values() {
			*self.asking.entry(asked.from.ip()).or_default() += 1;
		}
		self.routes
			.retain(|_, route| now.saturating_sub(route.1) < ROUTED);
		let gone: Vec<Digest> = self
			.held
			.iter()
			.filter(|(_, held)| now.saturating_sub(held.at) >= KEPT)
			.map(|(id, _)| *id)
			.collect();
		for id in gone {
			let held = self.let_go(&id).expect("a message that was found");
			// (No answer comes to one that was not taken.)
			self.routes.remove(&id);
			told.push(notice(held.from, &id, Notice::Offline));
		}
		let routes = &self.routes;
		self.routed.retain(|_, ids| {
			ids.retain(|id| routes.contains_key(id));
			!ids.is_empty()
		});
		for (id, held) in &mut self.held {
			let again = now.saturating_sub(held.offered) >= RESEND;
			if let (Some(_), Some(Where::Addr(addr)), true) = (&held.bytes, held.passed, again) {
				held.offered = now;
				told.push(Act::Offer(addr, held.to, *id, held.len));
			}
		}
		told
	}

	/// Forgets what was of the ways for which `gone` says so: sessions
	/// at their ends, and what is held for them.
	pub fn ways_gone(&mut self, gone: impl Fn(&(SocketAddr, u64)) -> bool) {
		let of =
			|at: &Where| matches!(at, Where::Way(before, circuit) if gone(&(*before, *circuit)));
		self.sessions.retain(|_, session| !of(&session.at));
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mlkem;
	use crate::name::Name;
	use crate::relay::Values;
	use crate::relay::{ASKED_EACH, EACH_FOR, EACH_GIVER, EACH_WAY, MOST_ASKED, MOST_LASTS};
	use crate::relay::{Act, EACH_HOST, Heard, IDLE, KEPT, Notice, Relay, Where};
	use crate::sealed::{self, KIND_SLATE};
	use crate::slhdsa;
	use crate::subname;
	use crate::sync::Object;
	use crate::way;
	use std::net::SocketAddr;

	fn addr(host: u8, port: u16) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], port))
	}

	/// A wallet: its key that signs, its key to seal to, and its id.
	fn wallet(seed: u8) -> (slhdsa::SecretKey, mlkem::SecretKey, Digest) {
		let identity = slhdsa::keygen(&[seed; 32]);
		let id = sealed::id_of(identity.public_key());
		(identity, mlkem::keygen(&[seed; 64]), id)
	}

	fn announced(w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest), seq: u64) -> Vec<u8> {
		let kyber = w.1.public_key().try_into().unwrap();
		sealed::announce(&w.0, kyber, (seq, 10_000), 0)
	}

	/// Has the relay hold a session for `w`, at `at`, of `seq`.
	fn hold(
		relay: &mut Relay,
		w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		at: SocketAddr,
		seq: u64,
	) {
		let bytes = announced(w, seq);
		let hash = sealed::announce_hash(&bytes);
		let (_, asked) = relay.said(at, (w.2, seq, hash), 1000);
		assert_eq!(asked, Some(Act::Fetch(at, Object::Announce, hash)));
		assert_eq!(relay.announced(at, &hash, bytes, &none, 1000), Heard::Held);
	}

	/// No name stands for anything.
	fn none(_: &Name) -> Option<Digest> {
		None
	}

	#[test]
	fn relay_sessions() {
		let mut relay = Relay::new(3);
		let alice = wallet(1);
		let (at, elsewhere) = (addr(1, 1), addr(2, 1));
		let bytes = announced(&alice, 5);
		let hash = sealed::announce_hash(&bytes);
		// A wallet says it is there: its announcement is asked for, and
		// held once it comes, and is what is said back after.
		assert_eq!(
			relay.said(at, (alice.2, 5, hash), 1000),
			(0, Some(Act::Fetch(at, Object::Announce, hash)))
		);
		// Not of another node than was asked.
		assert_eq!(
			relay.announced(elsewhere, &hash, bytes.clone(), &none, 1000),
			Heard::Ignored
		);
		assert_eq!(
			relay.announced(at, &hash, bytes.clone(), &none, 1000),
			Heard::Held
		);
		assert_eq!(relay.said(at, (alice.2, 5, hash), 2000), (5, None));
		assert_eq!(
			relay.announcement(&alice.2),
			Some((hash, bytes.len() as u32))
		);
		assert_eq!(relay.object(&hash).as_deref(), Some(&bytes));
		// Said again from elsewhere, of the same number, it stays: and
		// of a higher, it moves.
		assert_eq!(relay.said(elsewhere, (alice.2, 5, hash), 2000), (5, None));
		assert_eq!(relay.session(&alice.2).unwrap().at, Where::Addr(at));
		let later = announced(&alice, 6);
		let later_hash = sealed::announce_hash(&later);
		let (_, asked) = relay.said(elsewhere, (alice.2, 6, later_hash), 2000);
		assert_eq!(
			asked,
			Some(Act::Fetch(elsewhere, Object::Announce, later_hash))
		);
		assert_eq!(
			relay.announced(elsewhere, &later_hash, later, &none, 2000),
			Heard::Held
		);
		assert_eq!(relay.session(&alice.2).unwrap().at, Where::Addr(elsewhere));
		// One that is not the wallet's that was said, or not of the
		// number said, or past its time, is not held.
		let bob = wallet(2);
		let bobs = announced(&bob, 1);
		let bobs_hash = sealed::announce_hash(&bobs);
		// The first two are what no honest peer sends; the last may be.
		relay.said(at, (alice.2, 7, bobs_hash), 3000);
		let heard = relay.announced(at, &bobs_hash, bobs.clone(), &none, 3000);
		assert_eq!(heard, Heard::Forged);
		relay.said(at, (bob.2, 2, bobs_hash), 3000);
		let heard = relay.announced(at, &bobs_hash, bobs.clone(), &none, 3000);
		assert_eq!(heard, Heard::Forged);
		relay.said(at, (bob.2, 1, bobs_hash), 3000);
		let heard = relay.announced(at, &bobs_hash, bobs.clone(), &none, 10_000_000);
		assert_eq!(heard, Heard::Ignored);
		// Nor one whose signature is not of what it says.
		let mut wrong = bobs.clone();
		wrong[slhdsa::PK_LEN + 3] ^= 1;
		let wrong_hash = sealed::announce_hash(&wrong);
		relay.said(at, (bob.2, 1, wrong_hash), 3000);
		let heard = relay.announced(at, &wrong_hash, wrong, &none, 3000);
		assert_eq!(heard, Heard::Forged);
		// And a wallet that says nothing is forgotten.
		relay.tick(2000 + IDLE - 1);
		assert_eq!(relay.sessions(), 1);
		relay.tick(2000 + IDLE);
		assert_eq!(relay.sessions(), 0);
	}

	#[test]
	fn relay_named() {
		// A name under a name: held as the announcement of its point, with
		// the certificate after it. A later certificate takes the place of
		// an earlier one, of another wallet, though that one's
		// announcement is of a higher number; an earlier one, or one of a
		// name that stands for another key, does not. And one that runs
		// out is let go.
		let mut relay = Relay::new(10);
		let (bob, dave, carol) = (wallet(2), wallet(4), wallet(3));
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&label, &shop);
		let cert = |holder: &Digest, seq: u64, expires: u64| {
			subname::certify(&carol.0, (&label, &shop), holder, (seq, expires))
		};
		let (bob_at, dave_at) = (addr(2, 1), addr(4, 1));
		let present = |relay: &mut Relay,
		               w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		               at: SocketAddr,
		               (seq, cert): (u64, Vec<u8>),
		               values: Values,
		               now: u64| {
			let bytes = [announced(w, seq), cert].concat();
			let hash = sealed::announce_hash(&bytes);
			let (_, asked) = relay.said(at, (point, seq, hash), now);
			asked.is_some() && relay.announced(at, &hash, bytes, values, now) == Heard::Held
		};
		assert!(present(
			&mut relay,
			&bob,
			bob_at,
			(9, cert(&bob.2, 2, 5)),
			&values,
			1000
		));
		assert_eq!(
			relay.session(&point).map(|held| held.cert),
			Some(Some((2, 5)))
		);
		// Not of a name that stands for nobody, or of an earlier certificate.
		let mut other = Relay::new(10);
		assert!(!present(
			&mut other,
			&bob,
			bob_at,
			(9, cert(&bob.2, 2, 5)),
			&none,
			1000
		));
		assert!(!present(
			&mut relay,
			&dave,
			dave_at,
			(20, cert(&dave.2, 1, 5)),
			&values,
			1000
		));
		// A later one, of Dave's, though his announcement is of a lower
		// number than Bob's.
		assert!(present(
			&mut relay,
			&dave,
			dave_at,
			(3, cert(&dave.2, 3, 6)),
			&values,
			1000
		));
		assert_eq!(relay.session(&point).map(|held| held.seq), Some(3));
		// Held while the name stands for Carol's key; let go once it
		// stands for another's, whose certificate is then held.
		assert_eq!(relay.unbound(&values), 0);
		assert!(relay.session(&point).is_some());
		let now_bobs = |name: &Name| (*name == shop).then_some(bob.2);
		assert_eq!(relay.unbound(&now_bobs), 1);
		assert!(relay.session(&point).is_none());
		// Run out: let go.
		assert!(present(
			&mut relay,
			&dave,
			dave_at,
			(3, cert(&dave.2, 3, 6)),
			&values,
			1000
		));
		relay.tick(5_999);
		assert!(relay.session(&point).is_some());
		relay.tick(6_000);
		assert!(relay.session(&point).is_none());
	}

	#[test]
	fn relay_room() {
		// No more sessions than the relay holds, nor of one host.
		let mut relay = Relay::new(2);
		hold(&mut relay, &wallet(1), addr(1, 1), 1);
		hold(&mut relay, &wallet(2), addr(2, 1), 1);
		let carol = wallet(3);
		let hash = sealed::announce_hash(&announced(&carol, 1));
		assert_eq!(relay.said(addr(3, 1), (carol.2, 1, hash), 1000), (0, None));
		let mut relay = Relay::new(1000);
		for at in 0..EACH_HOST as u16 {
			let w = wallet(10 + at as u8);
			hold(&mut relay, &w, addr(1, at), 1);
		}
		assert_eq!(relay.said(addr(1, 99), (carol.2, 1, hash), 1000), (0, None));
		assert_eq!(relay.said(addr(2, 99), (carol.2, 1, hash), 1000).0, 0);
	}

	#[test]
	fn relay_passed() {
		// A message for a wallet that holds a session is asked for of
		// whoever offers it, offered to the wallet, and whoever offered
		// it told when it is taken: and its answer goes back to them.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at, carol_at) = (addr(1, 1), addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		let bobs = announced(&bob, 1);
		let said = sealed::Announced::read(&bobs, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let sent = sealed::seal(&said, reply.public_key(), KIND_SLATE, b"slate", &[1; 32]).unwrap();
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		// Not of one who offers it for a wallet that is not here.
		let nobody = [9; 32];
		assert_eq!(
			relay.offered(alice_at, (nobody, id, len), 1000),
			Some(Act::Notice(alice_at, id, Notice::Offline))
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len), 1000),
			Some(Act::Fetch(alice_at, Object::Sealed, id))
		);
		// Of whom it was asked, and none other.
		assert!(relay.came(carol_at, &id, sent.clone(), 1000).is_empty());
		assert_eq!(
			relay.came(alice_at, &id, sent.clone(), 1000),
			[Act::Offer(bob_at, bob.2, id, len)]
		);
		assert_eq!(relay.object(&id).as_deref(), Some(&sent));
		// Taken by Bob, and none other: Alice is told.
		assert_eq!(relay.noticed(carol_at, &id, Notice::Taken), None);
		assert_eq!(
			relay.noticed(bob_at, &id, Notice::Taken),
			Some(Act::Notice(alice_at, id, Notice::Passed))
		);
		assert_eq!(relay.held(), 0);
		// Bob's answer goes back to Alice.
		let opened = sealed::open(&bob.1, &bob.2, &sent).unwrap();
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"answer", &[2; 32])
				.unwrap();
		let (answer_id, answer_len) = (sealed::sealed_id(&answer), answer.len() as u32);
		assert_eq!(
			relay.offered(bob_at, (id, answer_id, answer_len), 2000),
			Some(Act::Fetch(bob_at, Object::Sealed, answer_id))
		);
		let passed = relay.came(bob_at, &answer_id, answer, 2000);
		assert_eq!(passed, [Act::Offer(alice_at, id, answer_id, answer_len)]);
	}

	#[test]
	fn relay_refused() {
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at) = (addr(1, 1), addr(2, 1));
		hold(&mut relay, &bob, bob_at, 1);
		let bobs = announced(&bob, 1);
		let said = sealed::Announced::read(&bobs, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let sent = sealed::seal(&said, reply.public_key(), KIND_SLATE, b"slate", &[1; 32]).unwrap();
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		// Too long, or of no length, is refused.
		let long = sealed::MAX_SEALED as u32 + 1;
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, long), 1000),
			Some(Act::Notice(alice_at, id, Notice::Refused))
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, 0), 1000),
			Some(Act::Notice(alice_at, id, Notice::Refused))
		);
		// One that is for another than it was said to be, or of
		// another length, is refused when it comes.
		let carol = wallet(3);
		hold(&mut relay, &carol, addr(3, 1), 1);
		assert_eq!(
			relay.offered(alice_at, (carol.2, id, len), 1000),
			Some(Act::Fetch(alice_at, Object::Sealed, id))
		);
		assert_eq!(
			relay.came(alice_at, &id, sent.clone(), 1000),
			[Act::Notice(alice_at, id, Notice::Refused)]
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len + 1), 1000),
			Some(Act::Fetch(alice_at, Object::Sealed, id))
		);
		assert_eq!(
			relay.came(alice_at, &id, sent.clone(), 1000),
			[Act::Notice(alice_at, id, Notice::Refused)]
		);
		// One that is not taken is let go, and whoever offered it told.
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len), 1000),
			Some(Act::Fetch(alice_at, Object::Sealed, id))
		);
		assert_eq!(relay.came(alice_at, &id, sent, 1000).len(), 1);
		// (Offered to Bob again, meanwhile.)
		assert_eq!(
			relay.tick(1000 + KEPT - 1),
			[Act::Offer(bob_at, bob.2, id, len)]
		);
		assert_eq!(
			relay.tick(1000 + KEPT),
			[Act::Notice(alice_at, id, Notice::Offline)]
		);
		assert_eq!(relay.held(), 0);
	}

	/// A sealed message for `w`, as one that pays it sends.
	fn sent_to(w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest)) -> Vec<u8> {
		let bytes = announced(w, 1);
		let said = sealed::Announced::read(&bytes, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		sealed::seal(&said, reply.public_key(), KIND_SLATE, b"slate", &[1; 32]).unwrap()
	}

	/// Another message for whom `sent` is for: its last bytes are `count`.
	fn nth(sent: &[u8], count: u32) -> Vec<u8> {
		let mut bytes = sent.to_vec();
		let end = bytes.len() - 4;
		bytes[end..].copy_from_slice(&count.to_le_bytes());
		bytes
	}

	/// What whoever gave `bytes` along `way` is told, when it is refused.
	fn refused(way: (SocketAddr, u64), bytes: &[u8]) -> Vec<Act> {
		let id = sealed::sealed_id(bytes);
		let said = [&[way::NOTICE][..], &id, &[Notice::Refused.code()]].concat();
		vec![Act::Say(way, said)]
	}

	#[test]
	fn relay_holds_each() {
		// No more messages are kept of one giver, nor for one wallet, than
		// a share of the whole: one that gives messages that are not taken
		// is refused, and another is not; and so of a wallet that takes
		// none of what is given for it.
		let mut relay = Relay::new(10);
		let (bob, carol) = (wallet(2), wallet(3));
		let (bob_at, carol_at) = (addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let (for_bob, for_carol) = (sent_to(&bob), sent_to(&carol));
		let ways = [(addr(9, 1), 7), (addr(9, 1), 8), (addr(9, 1), 9)];
		let passed = |acts: &[Act]| matches!(acts, [Act::Offer(..)]);
		// Of one giver: half for Bob, half for Carol.
		for count in 0..EACH_GIVER as u32 {
			let of = [&for_bob, &for_carol][count as usize % 2];
			let acts = relay.give(ways[0], nth(of, count), 1000);
			assert!(passed(&acts), "{}", count);
		}
		let more = nth(&for_bob, 1000);
		assert_eq!(
			relay.give(ways[0], more.clone(), 1000),
			refused(ways[0], &more)
		);
		assert_eq!(relay.held(), EACH_GIVER);
		// Another giver is not refused: until as many are kept for Bob as
		// may be, and then is, and whoever else gives one for him; but not
		// one for Carol.
		for count in 0..(EACH_FOR - EACH_GIVER / 2) as u32 {
			let acts = relay.give(ways[1], nth(&for_bob, 2000 + count), 1000);
			assert!(passed(&acts), "{}", count);
		}
		for way in [ways[1], ways[2]] {
			assert_eq!(relay.give(way, more.clone(), 1000), refused(way, &more));
		}
		let offered = relay.offered(addr(4, 1), (bob.2, [8; 32], more.len() as u32), 1000);
		assert_eq!(
			offered,
			Some(Act::Notice(addr(4, 1), [8; 32], Notice::Refused))
		);
		assert!(passed(&relay.give(ways[2], nth(&for_carol, 3000), 1000)));
		// One of Bob's taken: room for one more for him.
		let id = sealed::sealed_id(&nth(&for_bob, 0));
		assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
		assert!(passed(&relay.give(ways[2], more.clone(), 1000)));
		// A node at an address is held to its share as its host is,
		// whatever its port.
		let mut relay = Relay::new(10);
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let len = for_bob.len() as u32;
		for count in 0..EACH_GIVER as u32 {
			let (from, to) = (addr(1, count as u16), [bob.2, carol.2][count as usize % 2]);
			let id = sealed::sealed_id(&count.to_le_bytes());
			assert_eq!(
				relay.offered(from, (to, id, len), 1000),
				Some(Act::Fetch(from, Object::Sealed, id))
			);
		}
		assert_eq!(
			relay.offered(addr(1, 999), (bob.2, [8; 32], len), 1000),
			Some(Act::Notice(addr(1, 999), [8; 32], Notice::Refused))
		);
		assert_eq!(
			relay.offered(addr(4, 1), (bob.2, [8; 32], len), 1000),
			Some(Act::Fetch(addr(4, 1), Object::Sealed, [8; 32]))
		);
		// What is not taken is let go: and nothing is counted of it.
		relay.tick(1000 + KEPT);
		assert_eq!(relay.held(), 0);
		assert!(relay.gave.is_empty() && relay.held_for.is_empty());
	}

	#[test]
	fn relay_room_passed() {
		// A message that was passed on is held for whom it was passed on to:
		// so one who gives messages to its own wallets, which never say that
		// they took them, does not keep a relay that is full from keeping
		// those of others; and a wallet that takes what it is given does
		// not lose what was passed on to it.
		let mut relay = Relay::with(super::Limits {
			held: 6,
			..super::Limits::default()
		});
		let (bob, carol) = (wallet(2), wallet(3));
		let (bob_at, carol_at) = (addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let (for_bob, for_carol) = (sent_to(&bob), sent_to(&carol));
		let (honest, attacker) = ((addr(8, 1), 1), (addr(9, 1), 2));
		let passed = |acts: &[Act]| matches!(acts, [Act::Offer(..)]);
		let bobs = nth(&for_bob, 1);
		assert!(passed(&relay.give(honest, bobs.clone(), 1000)));
		for count in 0..5 {
			let acts = relay.give(attacker, nth(&for_carol, count), 1001 + u64::from(count));
			assert!(passed(&acts), "{}", count);
		}
		assert_eq!(relay.held(), 6);
		// Others are made room for, of Carol's, the oldest first: until
		// none has more than one.
		let len = for_bob.len() as u32;
		for host in 4..8u8 {
			let (from, id) = (addr(host, 1), [host; 32]);
			let offered = relay.offered(from, (bob.2, id, len), 2000);
			assert_eq!(offered, Some(Act::Fetch(from, Object::Sealed, id)));
			let gone = sealed::sealed_id(&nth(&for_carol, u32::from(host) - 4));
			assert!(!relay.held.contains_key(&gone), "{}", host);
		}
		let offered = relay.offered(addr(20, 1), (bob.2, [20; 32], len), 2000);
		assert!(matches!(offered, Some(Act::Notice(_, _, Notice::Refused))));
		// Bob's was not let go, nor is whom it came of forgotten.
		let id = sealed::sealed_id(&bobs);
		assert!(relay.held.contains_key(&id) && relay.routes.contains_key(&id));
		assert_eq!(relay.holding.values().sum::<usize>(), relay.held());
		relay.tick(2000 + KEPT);
		assert!(relay.holding.is_empty());
	}

	#[test]
	fn relay_short() {
		// What is given along a way and is shorter than a sealed message
		// is, or than an answer is, is refused: though it begins as one.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		let (way, back) = ((addr(9, 1), 7), (addr(9, 1), 8));
		for len in [33, sealed::OVERHEAD - 1] {
			let short = sent[..len].to_vec();
			assert_eq!(relay.give(way, short.clone(), 1000), refused(way, &short));
		}
		assert_eq!(relay.held(), 0);
		let least = sent[..sealed::OVERHEAD].to_vec();
		assert!(matches!(relay.give(way, least, 1000)[..], [Act::Offer(..)]));
		let id = sealed::sealed_id(&sent);
		let passed = relay.give(way, sent.clone(), 1000);
		assert_eq!(passed, [Act::Offer(bob_at, bob.2, id, sent.len() as u32)]);
		// Nor is one offered that is said to be as short.
		let short = sealed::OVERHEAD as u32 - 1;
		assert_eq!(
			relay.offered(addr(1, 1), (bob.2, [8; 32], short), 1000),
			Some(Act::Notice(addr(1, 1), [8; 32], Notice::Refused))
		);
		// An answer: not shorter than one is.
		let opened = sealed::open(&bob.1, &bob.2, &sent).unwrap();
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"", &[2; 32]).unwrap();
		assert_eq!(answer.len(), sealed::ANSWER_OVERHEAD);
		let short = answer[..answer.len() - 1].to_vec();
		assert_eq!(relay.give(back, short.clone(), 2000), refused(back, &short));
		let passed = relay.give(back, answer.clone(), 2000);
		let said = [&[way::ANSWER][..], &answer].concat();
		assert_eq!(passed.first(), Some(&Act::Say(way, said)));
	}

	#[test]
	fn relay_routes_each() {
		// Whom a message came of is remembered for no more messages of one
		// giver than a share of the whole, nor for more than so many in
		// all: past which the oldest is forgotten, of that giver, or of
		// all.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		// Given, and taken at once: so that nothing is kept but whom it
		// came of.
		let given = |relay: &mut Relay, way: (SocketAddr, u64), count: u32| {
			let bytes = nth(&sent, count);
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give(way, bytes, 1000 + u64::from(count));
			assert!(matches!(acts[..], [Act::Offer(..)]), "{}", count);
			assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
			id
		};
		// Whether an answer to the message `id` would be asked for.
		let answered = |relay: &mut Relay, id: &Digest, count: u16| {
			let (from, answer) = (addr(5, count), sealed::sealed_id(&count.to_le_bytes()));
			let len = sealed::ANSWER_OVERHEAD as u32;
			relay.offered(from, (*id, answer, len), 5000)
				!= Some(Act::Notice(from, answer, Notice::Offline))
		};
		let other = given(&mut relay, (addr(8, 1), 1), 0);
		let way = (addr(9, 1), 0);
		let each = super::ROUTES_EACH as u32;
		let ids: Vec<Digest> = (1..=each)
			.map(|count| given(&mut relay, way, count))
			.collect();
		assert!(answered(&mut relay, &ids[0], 1));
		// One more of that giver: its oldest is forgotten, and not that of
		// another, though it is older.
		given(&mut relay, way, each + 1);
		assert_eq!(relay.routes.len(), super::ROUTES_EACH + 1);
		assert!(!answered(&mut relay, &ids[0], 2));
		assert!(answered(&mut relay, &ids[1], 3));
		assert!(answered(&mut relay, &other, 4));
		// Of many givers, as many as are remembered in all: and with one
		// more, the oldest of all is forgotten.
		let mut count = each + 1;
		let mut circuit = 1;
		while relay.routes.len() < super::MOST_ROUTES {
			count += 1;
			circuit += u64::from(count.is_multiple_of(each));
			given(&mut relay, (addr(9, 1), circuit), count);
		}
		assert!(relay.routes.contains_key(&other));
		given(&mut relay, (addr(9, 1), circuit + 1), count + 1);
		assert_eq!(relay.routes.len(), super::MOST_ROUTES);
		assert!(!relay.routes.contains_key(&other));
		assert!(relay.routes.contains_key(&ids[1]));
		// Long after, all are forgotten.
		relay.tick(1000 + u64::from(count) + super::ROUTED + 1);
		assert!(relay.routes.is_empty() && relay.routed.is_empty());
	}

	#[test]
	fn relay_ways_room() {
		// No more sessions are held at the end of one way than a wallet
		// and its names are, some times over: and at the end of another
		// way, one more is.
		let mut relay = Relay::new(1000);
		let (way, another) = ((addr(9, 1), 7), (addr(9, 1), 8));
		let here = |relay: &mut Relay, seed: u8, way: (SocketAddr, u64), seq: u64| {
			let w = wallet(seed);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (seq, 10_000), 5);
			relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
			relay.session(&w.2).map(|held| (held.at, held.seq))
		};
		for seed in 0..EACH_WAY as u8 {
			let held = here(&mut relay, 10 + seed, way, 1);
			assert_eq!(held, Some((Where::Way(way.0, way.1), 1)), "{}", seed);
		}
		assert_eq!(here(&mut relay, 100, way, 1), None);
		assert_eq!(relay.sessions(), EACH_WAY);
		let at = Where::Way(another.0, another.1);
		assert_eq!(here(&mut relay, 100, another, 1), Some((at, 1)));
		// Nor does one that is held elsewhere come to the way that is
		// full: but one that is held there announces anew.
		assert_eq!(here(&mut relay, 100, way, 2), Some((at, 1)));
		let held = here(&mut relay, 10, way, 2);
		assert_eq!(held, Some((Where::Way(way.0, way.1), 2)));
	}

	#[test]
	fn relay_lasts() {
		// What a wallet announces is not held if it is said to hold longer
		// than one may: from an address, or along a way.
		let mut relay = Relay::new(10);
		let alice = wallet(1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let (at, way) = (addr(1, 1), (addr(9, 1), 7));
		let most = 1 + MOST_LASTS;
		let long = sealed::announce(&alice.0, kyber, (1, most + 1), 0);
		let hash = sealed::announce_hash(&long);
		assert!(relay.said(at, (alice.2, 1, hash), 1000).1.is_some());
		assert_eq!(
			relay.announced(at, &hash, long, &none, 1000),
			Heard::Ignored
		);
		let long = sealed::announce(&alice.0, kyber, (1, most + 1), 5);
		relay.here(way, Some(5), &long, &none, 1000).unwrap();
		assert_eq!(relay.sessions(), 0);
		// One that holds as long as one may is held.
		let holds = sealed::announce(&alice.0, kyber, (1, most), 0);
		let hash = sealed::announce_hash(&holds);
		assert!(relay.said(at, (alice.2, 1, hash), 1000).1.is_some());
		assert_eq!(relay.announced(at, &hash, holds, &none, 1000), Heard::Held);
		let holds = sealed::announce(&alice.0, kyber, (2, most), 5);
		relay.here(way, Some(5), &holds, &none, 1000).unwrap();
		assert_eq!(relay.session(&alice.2).map(|held| held.seq), Some(2));
	}

	#[test]
	fn relay_asked_each() {
		// No more announcements are asked for of one host than a share of
		// the whole, whatever its ports, nor more than so many in all:
		// until those that did not come are forgotten.
		let mut relay = Relay::new(10);
		let digest = |count: u32, of: u8| {
			let mut digest = [of; 32];
			digest[..4].copy_from_slice(&count.to_le_bytes());
			digest
		};
		let said = |relay: &mut Relay, from: SocketAddr, count: u32| {
			let (id, hash) = (digest(count, 1), digest(count, 2));
			relay.said(from, (id, 1, hash), 1000).1.is_some()
		};
		for count in 0..ASKED_EACH as u32 {
			assert!(said(&mut relay, addr(1, count as u16), count), "{}", count);
		}
		assert!(!said(&mut relay, addr(1, 999), 999));
		assert!(said(&mut relay, addr(2, 1), 999));
		// One that comes, though it is no announcement, is asked for no
		// more: and there is room for another.
		let heard = relay.announced(addr(1, 0), &digest(0, 2), Vec::new(), &none, 1000);
		assert_eq!(heard, Heard::Forged);
		assert!(said(&mut relay, addr(1, 999), 1000));
		// Of many hosts, as many as are asked for in all.
		let mut count = 1000;
		while relay.asked.len() < MOST_ASKED {
			count += 1;
			let host = 3 + (count - 1000) / ASKED_EACH as u32;
			assert!(said(&mut relay, addr(host as u8, 1), count), "{}", count);
		}
		assert!(!said(&mut relay, addr(250, 1), 1));
		relay.tick(1000 + KEPT);
		assert!(relay.asked.is_empty() && relay.asking.is_empty());
		assert!(said(&mut relay, addr(1, 999), 1));

		// What two nodes say they have is asked for of the first: and
		// of the other when it has been too long in coming, so that a
		// node that says it has an announcement and never gives it does
		// not keep it from the relay.
		let mut relay = Relay::new(10);
		let (first, other) = (addr(1, 1), addr(2, 1));
		assert!(said(&mut relay, first, 5));
		assert!(!said(&mut relay, other, 5));
		// (Said again by the first, it is asked for of it again: as it is,
		// if the asking was refused. [`crate::sync::Sync::fetch_object`]
		// does not ask twice for what it is asking for.)
		assert!(said(&mut relay, first, 5));
		assert_eq!(relay.asked.len(), 1);
		assert_eq!(relay.asking.get(&first.ip()), Some(&1));
		assert!(relay.tick(1000 + super::ASK_LATE - 1).is_empty());
		let late = 1000 + super::ASK_LATE;
		let acts = relay.tick(late);
		assert!(matches!(
			acts[..],
			[super::Act::Fetch(of, crate::sync::Object::Announce, hash)]
				if of == other && hash == digest(5, 2)
		));
		assert!(relay.tick(late + super::ASK_LATE).is_empty());
		let heard = relay.announced(first, &digest(5, 2), Vec::new(), &none, late);
		assert_eq!(heard, Heard::Ignored);
		let heard = relay.announced(other, &digest(5, 2), Vec::new(), &none, late);
		assert_eq!(heard, Heard::Forged);
	}

	#[test]
	fn relay_room_made() {
		// A relay that keeps as many messages as it may has room all
		// the same for a giver that has fewer than the giver that has the
		// most: whose oldest is let go for it. And so of sessions.
		let limits = super::Limits {
			held: 6,
			..super::Limits::default()
		};
		let mut relay = Relay::with(limits);
		let session = |host: u8, seen: u64| super::Session {
			at: Where::Addr(addr(host, 1)),
			seq: 1,
			announce: Default::default(),
			hash: [0; 32],
			seen,
			cert: None,
			signer: None,
		};
		// (They are for a wallet that is there.)
		relay.sessions.insert([9; 32], session(9, 0));
		let digest = |count: u32, of: u8| {
			let mut digest = [of; 32];
			digest[..4].copy_from_slice(&count.to_le_bytes());
			digest
		};
		let len = crate::sealed::OVERHEAD as u32;
		let offered = |relay: &mut Relay, host: u8, count: u32, now: u64| {
			let of = ([9; 32], digest(count, 1), len);
			let offered = relay.offered(addr(host, 1), of, now);
			matches!(offered, Some(Act::Fetch(..)))
		};
		for count in 0..4 {
			assert!(offered(&mut relay, 1, count, 100 + u64::from(count)));
		}
		assert!(offered(&mut relay, 2, 10, 200) && offered(&mut relay, 2, 11, 201));
		assert_eq!(relay.held(), 6);
		// A third giver: the oldest of the giver with four is let go.
		assert!(offered(&mut relay, 3, 20, 300));
		assert_eq!(relay.held(), 6);
		assert!(!relay.held.contains_key(&digest(0, 1)));
		assert!(relay.held.contains_key(&digest(1, 1)));
		assert_eq!(relay.gave.values().sum::<usize>(), 6);
		// The giver with two is not made room for by the one with
		// three, nor is that one by itself.
		assert!(!offered(&mut relay, 2, 12, 301));
		assert!(!offered(&mut relay, 1, 4, 302));
		assert!(offered(&mut relay, 3, 21, 303));
		assert!(!relay.held.contains_key(&digest(1, 1)));
		// With all at two, a giver that has none has room: and one that
		// has two has none.
		assert!(offered(&mut relay, 4, 30, 304));
		assert_eq!(relay.held(), 6);
		assert_eq!(relay.gave.values().sum::<usize>(), 6);
		assert_eq!(relay.gave.values().max(), Some(&2));
		let two = *relay.gave.iter().find(|(_, count)| **count == 2).unwrap().0;
		let Where::Addr(two) = two else {
			panic!("a way");
		};
		let of = ([9; 32], digest(99, 1), len);
		let refused = relay.offered(SocketAddr::new(two.ip(), 1), of, 305);
		assert!(matches!(refused, Some(Act::Notice(_, _, Notice::Refused))));

		// Sessions: of two hosts, one with two and one with one, when
		// three are held in all. A third host has room, and the session
		// of the host with two that it is longest since it was seen is
		// let go: a host that has as many as any has none.
		let mut relay = Relay::with(super::Limits {
			sessions: 3,
			..super::Limits::default()
		});
		relay.sessions.insert([1; 32], session(1, 50));
		relay.sessions.insert([2; 32], session(1, 40));
		relay.sessions.insert([3; 32], session(2, 10));
		assert_eq!(relay.room(&Where::Addr(addr(3, 1))), Some(Some([2; 32])));
		assert_eq!(relay.room(&Where::Addr(addr(2, 1))), None);
		assert_eq!(relay.room(&Where::Addr(addr(1, 1))), None);
		relay.sessions.remove(&[2; 32]);
		assert_eq!(relay.room(&Where::Addr(addr(3, 1))), Some(None));
		// A wallet reached along its way by names under names, beside its
		// own id, does not lose them for another way that has none: but a
		// host with more than one does lose one.
		let mut relay = Relay::with(super::Limits {
			sessions: 4,
			..super::Limits::default()
		});
		let way = Where::Way(addr(5, 1), 7);
		let on_way = |cert: Option<(u64, u64)>| super::Session {
			at: way,
			cert,
			..session(5, 10)
		};
		relay.sessions.insert([1; 32], on_way(None));
		for n in 2..=4u8 {
			relay.sessions.insert([n; 32], on_way(Some((1, u64::MAX))));
		}
		assert_eq!(relay.room(&Where::Way(addr(6, 1), 8)), None);
		relay.sessions.remove(&[4; 32]);
		relay.sessions.insert([5; 32], session(1, 50));
		relay.sessions.insert([6; 32], session(1, 40));
		relay.limits.sessions = 5;
		assert_eq!(relay.room(&Where::Way(addr(6, 1), 8)), Some(Some([6; 32])));
	}

	#[test]
	fn relay_room_names() {
		// Of the names under names at the end of a way, no more are let be
		// than a wallet is reached by, and only beside a wallet's own
		// session: past that they are counted, and let go first. So one
		// that gives names under its name as many as it likes, each at the
		// end of a way of its own, does not hold all the room there is.
		let named = |way: Where, seen: u64| super::Session {
			at: way,
			seq: 1,
			announce: Default::default(),
			hash: [0; 32],
			seen,
			cert: Some((1, u64::MAX)),
			signer: None,
		};
		let own = |way: Where, seen: u64| super::Session {
			cert: None,
			..named(way, seen)
		};
		let id = |n: u8| [n; 32];
		let (way, other) = (Where::Way(addr(5, 1), 7), Where::Way(addr(6, 1), 8));
		// A way with names and none of its own: the name of it that it is
		// longest since it was seen is let go for another way.
		let mut relay = Relay::new(4);
		for n in 1..=4u8 {
			relay.sessions.insert(id(n), named(way, 10 + u64::from(n)));
		}
		assert_eq!(relay.room(&other), Some(Some(id(1))));
		// A way with its own and more names than a wallet has: a name is let
		// go, and not its own, though that is the oldest.
		let names = subname::DEFAULT_MAX_NAMES as u8;
		let mut relay = Relay::new(names as usize + 3);
		relay.sessions.insert(id(100), own(way, 1));
		for n in 1..=names + 2 {
			relay.sessions.insert(id(n), named(way, 10 + u64::from(n)));
		}
		assert_eq!(relay.room(&other), Some(Some(id(1))));
		// And with as many names as a wallet has, none.
		relay.sessions.remove(&id(1));
		relay.sessions.remove(&id(2));
		relay.limits.sessions = names as usize + 1;
		assert_eq!(relay.room(&other), None);
	}
}
