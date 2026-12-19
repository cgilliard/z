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
//! could keep it from the wallet.) Along a way, an announcement bound
//! to the way, which only the wallet makes, moves it of the same number
//! too: once it has been quiet where it was ([`QUIET`]), or the way it
//! was at is gone.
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
//! wallet; and the messages for one wallet that an answer may go back
//! to. So whoever asks for most has a share of the room, and not all of
//! it. Where a wallet's share of what is kept is full, room is made of it
//! all the same, of what has waited longest of whoever has most there:
//! else whoever knows its id fills it with what it never takes, and it
//! is paid by nobody. And a message for a wallet that was passed on is not
//! passed on again of another: its answer would else go to them.
//!
//! # Answers
//!
//! Whom a message for a wallet came of is remembered a while ([`ROUTED`]),
//! for its answer to go back there: a route. Routes are kept in a share
//! for each wallet that they are for, so that what is given for one
//! wallet, by however many, competes only with what is given for it
//! ([`Relay::room_routed`]). A route whose way is gone is kept all the
//! same, with nowhere to go back to: given again down another way, by
//! whoever gave it, who says so by what only they know ([`Claim`]), it
//! goes back there; and given again by any other, it is refused.

use crate::hash::Digest;
use crate::name::Name;
use crate::online::{LASTS, RESEND, SAY_EVERY};
use crate::sealed::{self, ANSWER_OVERHEAD, MAX_SEALED, OVERHEAD};
use crate::shares::Shares;
use crate::subname;
use crate::sync::Object;
use crate::way;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// How long, in milliseconds, a wallet may say nothing before it is
/// forgotten: some times as long as it says it is there every so
/// often ([`crate::online::SAY_EVERY`]).
pub const IDLE: u64 = 100_000;
/// How long a wallet that is held at one place must have said nothing
/// there, in milliseconds, before the same announcement, said from
/// elsewhere, is held there instead: longer than a wallet waits to say
/// that it is there yet ([`crate::online::SAY_EVERY`]). So a wallet whose
/// way was made anew is held at the end of the new one once the old is
/// quiet, or gone ([`Relay::ways_gone`]); and of two nodes that run the
/// same wallet, each saying so in turn, one keeps it, and the other is
/// told that it is held elsewhere ([`held_for`]), and not each in turn.
pub const QUIET: u64 = SAY_EVERY + SAY_EVERY / 2;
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
/// answers to go back, at the most; and how many for one wallet, its
/// share. They are remembered long after they are taken ([`ROUTED`]), so
/// the number of them is bounded of itself: past a wallet's share, one
/// of its own is forgotten; and past the whole, one of the wallet that
/// has the most, where it has more than this one's would then have
/// ([`Relay::room_routed`]). There are no fewer in all than so many for
/// each session that a relay holds ([`ROUTES_EACH_SESSION`]), whatever it
/// is set to: so that a wallet that has none is never without room for
/// one.
pub const MOST_ROUTES: usize = 32_768;
pub const ROUTES_EACH: usize = 1024;
pub const ROUTES_EACH_SESSION: usize = 2;
/// How many places the answer to one message goes back to, at the most:
/// whoever gave it, and the ways that they gave it again down, as a way
/// made anew ([`Claim`]). The latest are kept. (The answer is sealed to
/// whoever gave the message: sent down each, it says nothing to any
/// other.)
pub const BACK: usize = 3;
/// How long a message for a wallet that was passed on is taken to be on
/// its way to it, in milliseconds, from when it was given: its route is
/// not let go for room meanwhile ([`Relay::let_go_of`]). As long as a way
/// may go unanswered before it is given up ([`way::ANSWERED_WITHIN`]).
pub const IN_FLIGHT: u64 = way::ANSWERED_WITHIN;
/// How long whoever gave a message waits on its answer, at the most, in
/// milliseconds from when it was given: as long as it may be kept before
/// it is taken, and as long again after ([`crate::online`]). A route that
/// waits longer is let go before others.
pub const ANSWERED_BY: u64 = 2 * KEPT;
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
	/// Messages remembered for their answers to go back: in all, and for
	/// one wallet. (In all, no fewer than [`ROUTES_EACH_SESSION`] for each
	/// session: [`Limits::fitted`].)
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

impl Limits {
	/// These, with no fewer routes in all than so many for each session
	/// ([`ROUTES_EACH_SESSION`]), and no more for one wallet than in all.
	///
	/// (Where all are full, room is made for a route of a wallet that has
	/// none of the wallet that has more than one more, or of the wallets
	/// that hold no session here, counted as one ([`Relay::room_routed`]).
	/// With as many as that, one of them always has: else a wallet that is
	/// paid would be refused, the sessions being set higher than the
	/// routes.)
	pub fn fitted(self) -> Self {
		let least = self.sessions.saturating_mul(ROUTES_EACH_SESSION);
		let routes = self.routes.max(least);
		Self {
			routes,
			routes_each: self.routes_each.min(routes),
			..self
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Where {
	Addr(SocketAddr),
	Way(SocketAddr, u64),
}

impl Where {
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
	/// Where the wallet, of the same announcement's number, said that it
	/// is here, and was not held there, since it had said so here within a
	/// while ([`QUIET`]): and when it was first so turned away there, and
	/// when it was last heard there since. Said here since it was first
	/// turned away, it is there twice, as of two nodes ([`held_for`]). It
	/// holds while the other is heard, and is let go once the other has
	/// been quiet a while: so that a wallet whose way was made anew long
	/// after is not taken for another node of it.
	pub contested: Option<(Where, u64, u64)>,
}

impl Session {
	/// What one announcement is held to another by: the number of its
	/// certificate, if it has one, and then its own.
	fn order(&self) -> (u64, u64) {
		(self.cert.map_or(0, |cert| cert.0), self.seq)
	}

	/// Where it was turned away of late, at `now`, and since when: none, if
	/// nowhere, or that has been quiet a while ([`QUIET`]).
	fn contested(&self, now: u64) -> Option<(Where, u64)> {
		let (at, since, last) = self.contested?;
		(now.saturating_sub(last) < QUIET).then_some((at, since))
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

/// What whoever gives a message down a way says with it, that only they
/// know: of a secret of their own and the message ([`crate::routed`]).
/// Given again down another way, as when theirs was made anew, it is
/// known by this to be theirs, and its answer goes back there too; and
/// whoever else has its bytes, and gives it, has not this.
pub type Claim = Digest;

/// Whom a message for a wallet that was passed on came of, for its answer
/// to go back to.
#[derive(Clone, Copy, Debug)]
struct Route {
	/// Who gave it first, and when; and the wallet that it is for.
	from: Where,
	at: u64,
	to: Digest,
	/// Whether whoever gave it was told that it was passed on, the wallet
	/// having said that it took it. Until then, one that is kept no more
	/// (as one let go for room, or of a wallet that moved) is
	/// passed on again when whoever gave it gives it again
	/// ([`Relay::pass`]): it may never have come.
	told: bool,
	/// Where the wallet was that it was last passed on to: while the
	/// wallet is there yet, and it is not told, of late, it is on its way
	/// ([`IN_FLIGHT`]).
	sent: Where,
	/// Whether the wallet that it is for answered it, from where it is
	/// held: whoever gave it waits on it no more, and its route is the
	/// first to be let go ([`Route::rank`]).
	answered: bool,
	/// What whoever gave it claimed it by, if they did ([`Claim`]).
	claim: Option<Claim>,
	/// Where its answer goes back to: whoever gave it, and where they gave
	/// it again from, the latest last; of those that are there yet. None,
	/// once all are gone ([`Relay::ways_gone`]): it is kept all the same,
	/// to be given again.
	back: [Option<Where>; BACK],
}

impl Route {
	/// Whether its answer goes back to `at`.
	fn goes_back(&self, at: &Where) -> bool {
		self.back.contains(&Some(*at))
	}

	/// Where it was last given from, of the places that are there yet.
	fn latest(&self) -> Option<Where> {
		self.back.iter().rev().find_map(|at| *at)
	}

	/// Its answer goes back to `at` too, as the latest: the earliest of
	/// the others is let go for it, where there are as many as may be.
	fn back_to(&mut self, at: Where) {
		if self.goes_back(&at) {
			return;
		}
		let mut back: Vec<Where> = self.back.iter().filter_map(|at| *at).collect();
		if back.len() >= BACK {
			back.remove(0);
		}
		back.push(at);
		self.back = [None; BACK];
		for (slot, at) in self.back.iter_mut().zip(back) {
			*slot = Some(at);
		}
	}

	/// Its answer goes back to `at` no more.
	fn not_back(&mut self, at: &Where) {
		let back: Vec<Where> = (self.back.iter().filter_map(|was| *was))
			.filter(|was| was != at)
			.collect();
		self.back = [None; BACK];
		for (slot, at) in self.back.iter_mut().zip(back) {
			*slot = Some(at);
		}
	}

	/// Where it is in the order that routes of one wallet are let go in
	/// ([`Relay::let_go_of`]): those that were answered first; then those
	/// whose giver was never told that it was passed on; then those that
	/// wait on their answers.
	fn rank(&self) -> usize {
		match (self.answered, self.told) {
			(true, _) => 0,
			(false, false) => 1,
			(false, true) => 2,
		}
	}
}

/// The routes for one wallet, its share of them all ([`Relay::room_routed`]).
#[derive(Debug, Default)]
struct Share {
	/// How many, and whether the wallet holds a session here.
	count: usize,
	held: bool,
	/// Of each rank ([`Route::rank`]): each giver's routes, the oldest
	/// first; which giver's is let go first, of the giver that has the
	/// most, and of givers that have as many, the one whose oldest is
	/// oldest; and all of them, the oldest first.
	of: [HashMap<Where, BTreeSet<(u64, Digest)>>; 3],
	first: [BTreeSet<(Reverse<usize>, u64, Where)>; 3],
	aged: [BTreeSet<(u64, Digest)>; 3],
}

impl Share {
	/// Which giver of the rank `rank` goes first, as it is ordered.
	fn order(&self, rank: usize, giver: &Where) -> Option<(Reverse<usize>, u64, Where)> {
		let ids = self.of[rank].get(giver)?;
		let oldest = ids.first()?.0;
		Some((Reverse(ids.len()), oldest, *giver))
	}

	/// Counts the route `id`, of `giver`, given at `at`, of the rank
	/// `rank`: in (`add`), or out.
	fn count(&mut self, rank: usize, giver: Where, (at, id): (u64, Digest), add: bool) {
		if let Some(was) = self.order(rank, &giver) {
			self.first[rank].remove(&was);
		}
		let ids = self.of[rank].entry(giver).or_default();
		let changed = match add {
			true => ids.insert((at, id)),
			false => ids.remove(&(at, id)),
		};
		if ids.is_empty() {
			self.of[rank].remove(&giver);
		}
		if changed {
			self.count = match add {
				true => self.count + 1,
				false => self.count.saturating_sub(1),
			};
			match add {
				true => self.aged[rank].insert((at, id)),
				false => self.aged[rank].remove(&(at, id)),
			};
		}
		if let Some(is) = self.order(rank, &giver) {
			self.first[rank].insert(is);
		}
	}

	/// The oldest route of all, of whatever rank.
	fn oldest(&self) -> Option<Digest> {
		let firsts = self.aged.iter().filter_map(BTreeSet::first);
		firsts.min().map(|(_, id)| *id)
	}

	/// Of the rank `rank`, the oldest route of the giver that has the most.
	fn most(&self, rank: usize) -> Option<Digest> {
		let (_, _, giver) = self.first[rank].first()?;
		Some(self.of[rank].get(giver)?.first()?.1)
	}

	/// The same of those whose giver was not told, where it is for one
	/// more of `giver`'s, which is not told yet either: its own oldest,
	/// where it would then have more of those than any other has.
	fn most_for(&self, giver: &Where) -> Option<Digest> {
		let most = self.first[1].first().map_or(0, |(count, ..)| count.0);
		let own = self.of[1].get(giver).filter(|own| own.len() >= most);
		match own.and_then(BTreeSet::first) {
			Some((_, id)) => Some(*id),
			None => self.most(1),
		}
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

/// What is said back to a wallet at the end of the way `at`, that says
/// it is there with what it announced of the number `seq`, of the
/// session `held` for its id: the number of what is held, where it is
/// held at the end of this way, or is of a later number than the wallet
/// said (as another node's that has the same wallet); and none, where
/// it is held at the end of another way and is no later.
///
/// (A wallet that was told the number of what is held for it elsewhere
/// would take itself to be reached along this way, and say no more than
/// that it is still there: which keeps nothing at the end of another way.
/// The session would be let go when its own way was quiet long enough,
/// and the wallet, told so only then, would be out of reach meanwhile.)
///
/// But where the wallet is there twice, at `now`, of the same number: as
/// of two nodes that run it, the one where it is held having said so
/// since `at` was first turned away, and lately ([`QUIET`]), and `at`
/// having been heard since, lately too ([`Session::contested`]). Then the
/// other is told the number, and after it that it is held elsewhere
/// (a byte, 1): it is reached all the same, by the other, and is told
/// that it is there twice; and says no more than that it is still there,
/// which costs nothing to check, until the other is quiet.
fn held_for(held: Option<&Session>, at: &Where, seq: u64, now: u64) -> (u64, &'static [u8]) {
	let twice = |held: &Session| {
		held.seq == seq
			&& (held.contested(now)).is_some_and(|(by, since)| by == *at && held.seen > since)
			&& now.saturating_sub(held.seen) < QUIET
	};
	match held {
		Some(held) if held.at == *at || held.seq > seq => (held.seq, &[]),
		Some(held) if twice(held) => (held.seq, &[1]),
		_ => (0, &[]),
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
	/// The sessions, of whom each is held for ([`Where::giver`]), each
	/// ranked by what is let go first ([`Hold`]): so that how many a host or
	/// a way has, which has the most, and which of them goes first, are
	/// found without going through them all ([`crate::shares`]). And by the
	/// hash of what each announced.
	holds: Shares<Where, Digest, Hold>,
	by_hash: HashMap<Digest, Digest>,
	/// Until when what each announced holds (in seconds), the first to run
	/// out first: a session is let go once it has ([`Relay::tick`]).
	until: HashMap<Digest, u64>,
	running_out: BTreeSet<(u64, Digest)>,
	/// Where this relay is in the list of relays that wallets are reached
	/// at, and of how many, as of the height of the chain: so that a session
	/// of a wallet that is not reached here is let go first ([`Hold`]).
	place: Option<(usize, usize, u32)>,
	asked: HashMap<Digest, Asked>,
	/// The announcements being asked for, by their hashes, of each host,
	/// the oldest first ([`crate::shares`]).
	asking: Shares<IpAddr, Digest, u64>,
	held: HashMap<Digest, Held>,
	/// How many messages are kept of each giver ([`Where::giver`]), and
	/// for each wallet or message that they are for.
	gave: HashMap<Where, usize>,
	held_for: HashMap<Digest, usize>,
	/// And of each that they are held for ([`Held::holder`]), the first to
	/// go first ([`Keep`]); and of each that they are for, which.
	keeps: Shares<Where, Digest, Keep>,
	kept_for: HashMap<Digest, BTreeSet<Digest>>,
	/// Whom each message that was passed on came of, by its id: for its
	/// answer to go back to.
	routes: HashMap<Digest, Route>,
	/// Those routes, in a share for each wallet that they are for.
	shares: HashMap<Digest, Share>,
	/// The wallets that routes are for, by how many: of those that hold
	/// a session here, and of those that do not; and how many are for
	/// these in all ([`Relay::room_routed`]).
	most_held: BTreeSet<(usize, Digest)>,
	most_gone: BTreeSet<(usize, Digest)>,
	gone_routes: usize,
	/// Of each way that an answer goes back down, the messages that it
	/// answers: once the way is gone, their answers go back down it no
	/// more ([`Relay::ways_gone`]). (Some of them may be of routes that
	/// go there no more, until the next [`Relay::tick`].)
	back_down: HashMap<(SocketAddr, u64), Vec<Digest>>,
	/// Of each name under a name whose session was held: the highest
	/// number of a certificate that was held for it, of the key that
	/// signed it, until no certificate of a lower number can hold
	/// ([`Order`]). It outlasts the session, however that is let go.
	orders: HashMap<Digest, Order>,
	/// The same, of each name, the first to run out first.
	named: Shares<Name, Digest, u64>,
}

/// The highest certificate that was held for a name under a name: of the
/// name and the key that signed it, its number, and until when (in
/// seconds) one of a lower number may yet hold, which is no later than
/// the longest that a certificate holds ([`subname::MOST_HOLDS`]) after
/// this one was first held. A certificate ends when a later one is
/// given: so one of a lower number, of the same key, is not held for the
/// name again until then, whether or not a session is held for it now.
#[derive(Clone, Copy, Debug)]
struct Order {
	name: Name,
	by: Digest,
	seq: u64,
	until: u64,
}

/// What a session is let go by, where room is made of its holder, the
/// least first: whether its wallet is reached here (one that is not goes
/// first: [`Relay::placed`]); whether it is of a name under a name, which
/// goes first of a holder that has more of them than a wallet has
/// ([`weigh_holds`]); and since when its announcement's number has been
/// held here. Not when it was last heard: saying so again costs nothing,
/// and a new number costs a signature, which a wallet makes each time it
/// renews.
type Hold = (bool, bool, u64);

/// What a kept message is let go by, where room is made of whom it is held
/// for: whether it was passed on (one that is coming yet goes first, where
/// it was offered long enough ago that it is not coming: [`RESEND`]), and
/// when it was given ([`Relay::first_kept`]).
type Keep = (bool, u64);

/// What a holder of sessions weighs, of their ranks ([`Hold`]): its own,
/// and of names under names, those past as many as a wallet is reached by
/// ([`subname::DEFAULT_MAX_NAMES`]), where it has its own: and which of
/// them goes first. Those names are the wallet's, which has one way, and
/// are counted as no more of the way's: more than that, or those at the
/// end of a way that holds no session but of names, are counted as any
/// other, and go first: else one that has a name, and gives names under
/// it as many as it likes, would hold all the room there is.
fn weigh_holds(entries: &BTreeSet<(Hold, Digest)>) -> (usize, Option<(Hold, Digest)>) {
	let named = |entry: &&(Hold, Digest)| !entry.0.1;
	let names = entries.iter().filter(named).count();
	let own = entries.len() - names;
	let free = match own {
		0 => 0,
		_ => names.min(subname::DEFAULT_MAX_NAMES),
	};
	let first = match names > free {
		true => entries.iter().find(named),
		false => entries.iter().find(|entry| entry.0.1),
	};
	(own + names - free, first.copied())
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

	/// A relay that holds no more than `limits` say: of routes, no fewer
	/// than it needs for the sessions it holds ([`Limits::fitted`]).
	pub fn with(limits: Limits) -> Self {
		Self {
			limits: limits.fitted(),
			evicted: 0,
			sessions: HashMap::new(),
			holds: Shares::weighed(weigh_holds),
			by_hash: HashMap::new(),
			until: HashMap::new(),
			running_out: BTreeSet::new(),
			place: None,
			asked: HashMap::new(),
			asking: Shares::new(),
			held: HashMap::new(),
			gave: HashMap::new(),
			held_for: HashMap::new(),
			keeps: Shares::new(),
			kept_for: HashMap::new(),
			routes: HashMap::new(),
			shares: HashMap::new(),
			most_held: BTreeSet::new(),
			most_gone: BTreeSet::new(),
			gone_routes: 0,
			back_down: HashMap::new(),
			orders: HashMap::new(),
			named: Shares::new(),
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

	/// Whether as many sessions are held as may be of the host that `at`
	/// is of, or at the end of the way that `at` is. (Of a way, the host
	/// is the relay before this one, through which the ways of everybody
	/// come: so it is the way that is held to a number, and not the
	/// host. Nor is a host held to the number of the ways through it.)
	fn crowded(&self, at: &Where) -> bool {
		let most = match at {
			Where::Addr(_) => self.limits.sessions_each_host,
			Where::Way(..) => self.limits.sessions_each_way,
		};
		self.holds.count(&at.giver()) >= most
	}

	/// Whether there is room for a session of a wallet that has none,
	/// at `at`: none, if there are as many of its host or its way as
	/// may be. With as many sessions held in all as may be, there is
	/// room if no holder would then have more than the one that has the
	/// most: whose first to go is let go for it ([`Hold`]), and is given.
	/// So none keeps its place by coming first: a wallet that comes to a
	/// relay full of others, as at the change of the points that wallets
	/// are reached at, has one, of those that are reached here least or
	/// were renewed longest ago ([`crate::shares`]).
	fn room(&self, at: &Where) -> Option<Option<Digest>> {
		if self.crowded(at) {
			return None;
		}
		if self.sessions.len() < self.limits.sessions {
			return Some(None);
		}
		// (What the holder would weigh with one more of its own.)
		let holder = at.giver();
		let mut entries: BTreeSet<(Hold, Digest)> = self.holds.of(&holder).copied().collect();
		entries.insert(((true, true, u64::MAX), [0xff; 32]));
		let (would, _) = weigh_holds(&entries);
		self.holds.room(would).map(Some)
	}

	/// Whether the wallet `id` is reached at this relay, as far as it is
	/// known where this relay is ([`Relay::placed`]).
	fn reached(&self, id: &Digest) -> bool {
		self.place
			.is_none_or(|(at, of, height)| sealed::reached_points(id, height, of).contains(&at))
	}

	/// This relay is the `at`th of `of` that wallets are reached at, as of
	/// the chain's height `height`; or it is not known to be any. The
	/// sessions are ranked anew where that is other than it was
	/// ([`Hold`]): once an epoch, and not for each that comes.
	pub fn placed(&mut self, place: Option<(usize, usize, u32)>) {
		let epochs = |place: Option<(usize, usize, u32)>| {
			place.map(|(at, of, height)| (at, of, sealed::reached_epochs(height)))
		};
		let was = std::mem::replace(&mut self.place, place);
		if epochs(was) == epochs(place) {
			return;
		}
		let ids: Vec<Digest> = self.sessions.keys().copied().collect();
		for id in ids {
			if let Some((holder, (_, named, since))) = self.holds.get(&id).copied() {
				let reached = self.reached(&id);
				self.holds.insert(holder, id, (reached, named, since));
			}
		}
	}

	/// Holds `session` for the wallet `id`, at `now`, what it announced
	/// holding until `until` (in seconds): in the place of what was held for
	/// it, if anything was. Since when its number has been held is kept,
	/// where it is the same number ([`Hold`]).
	fn hold(&mut self, id: Digest, session: Session, until: u64, now: u64) {
		let since = match self.sessions.get(&id) {
			Some(was) if was.seq == session.seq => self.holds.get(&id).map_or(now, |held| held.1.2),
			_ => now,
		};
		if let Some(was) = self.sessions.get(&id) {
			self.by_hash.remove(&was.hash);
		}
		let named = matches!(session.at, Where::Way(..)) && session.cert.is_some();
		let rank = (self.reached(&id), !named, since);
		self.holds.insert(session.at.giver(), id, rank);
		self.by_hash.insert(session.hash, id);
		if let Some(was) = self.until.insert(id, until) {
			self.running_out.remove(&(was, id));
		}
		self.running_out.insert((until, id));
		self.sessions.insert(id, session);
		self.held_now(&id, true);
	}

	/// Holds the session of the wallet `id` no more: what was held.
	fn unhold(&mut self, id: &Digest) -> Option<Session> {
		let session = self.sessions.remove(id)?;
		self.holds.remove(id);
		if let Some(until) = self.until.remove(id) {
			self.running_out.remove(&(until, *id));
		}
		if self.by_hash.get(&session.hash) == Some(id) {
			self.by_hash.remove(&session.hash);
		}
		self.held_now(id, false);
		Some(session)
	}

	/// Holds `session` for the wallet `id`, as since when it was last heard,
	/// as the tests put sessions that they make.
	#[cfg(test)]
	fn put(&mut self, id: Digest, session: Session) {
		let seen = session.seen;
		self.hold(id, session, u64::MAX, seen);
	}

	/// Holds no more the sessions that `gone` says so of.
	fn unhold_all(&mut self, gone: impl Fn(&Session) -> bool) {
		let ids: Vec<Digest> = (self.sessions.iter())
			.filter(|(_, session)| gone(session))
			.map(|(id, _)| *id)
			.collect();
		for id in ids {
			self.unhold(&id);
		}
	}

	/// Whether there is room to keep a message given by `from` for
	/// `to`, that is to be held for `holder` ([`Held::holder`]), at `now`:
	/// none, if there are as many of that giver as may be. With as many
	/// for that wallet or message as may be, there is room all the same,
	/// of them ([`Relay::room_for`]). With as many kept in all as may be,
	/// there is room if another holder has more than this one would then
	/// have: the oldest message of the one that has the most is what is to
	/// be let go for it, and is given.
	///
	/// (A message that was passed on is held for whom it was passed on
	/// to: so one that was given, and is waiting to be said to be taken,
	/// is let go before another only where its wallet has more of them
	/// waiting than others have, as a wallet that takes what it is given
	/// does not. Whoever gives messages to wallets that never take them
	/// holds no room of others' by it.)
	fn room_held(
		&self,
		from: &Where,
		to: &Digest,
		holder: &Where,
		now: u64,
	) -> Option<Option<Digest>> {
		let of = |count: Option<&usize>| count.copied().unwrap_or(0);
		if of(self.gave.get(&from.giver())) >= self.limits.held_each_giver {
			return None;
		}
		if of(self.held_for.get(to)) >= self.limits.held_each_for {
			return self.room_for(from, to, now).map(Some);
		}
		if self.held.len() < self.limits.held {
			return Some(None);
		}
		let would = self.keeps.count(&holder.giver()) + 1;
		let (most, weight, _) = self.keeps.heaviest()?;
		if would > weight {
			return None;
		}
		self.first_kept(&most, now).map(Some)
	}

	/// Which message held for `holder` goes first, at `now`: one offered
	/// that has not come though it was asked for a while since ([`RESEND`]);
	/// then one passed on longer ago than it takes to come ([`IN_FLIGHT`]);
	/// and else the oldest. (A holder has as many coming as a giver may
	/// give at once, at the most: [`Limits::held_each_giver`].)
	fn first_kept(&self, holder: &Where, now: u64) -> Option<Digest> {
		let mut kept = self.keeps.of(holder);
		let coming = kept.next().filter(|((passed, _), _)| !passed);
		let passed = self.keeps.of(holder).find(|((passed, _), _)| *passed);
		let stale = |(at, since): (u64, u64)| now.saturating_sub(at) >= since;
		if let Some((_, id)) = coming.filter(|((_, at), _)| stale((*at, RESEND))) {
			return Some(*id);
		}
		if let Some((_, id)) = passed.filter(|((_, at), _)| stale((*at, IN_FLIGHT))) {
			return Some(*id);
		}
		let oldest = coming
			.into_iter()
			.chain(passed)
			.min_by_key(|((_, at), id)| (*at, *id));
		oldest.map(|(_, id)| *id)
	}

	/// Which message, of those kept for `to` where they are as many as
	/// may be, is to be let go for one that `from` gives at `now`: the
	/// oldest of the giver that has the most of them, this one's counted
	/// with them; and of those that have as many, the one whose oldest is
	/// the oldest.
	///
	/// (Not none: what is for a wallet, or in answer to a message, may be
	/// given by anyone that knows its id, of as many ways as they like,
	/// one each, and need never be taken, as what cannot be opened is
	/// not. Were a share that is full closed to all, whoever fills it
	/// keeps the wallet from being paid, and the payer from its answer.
	/// So it is what has waited longest that goes, of whoever has most:
	/// what is for a wallet that is there is taken as soon as it comes,
	/// and whoever would have a true message let go for theirs must give
	/// as many as are kept for one, in less time than that.)
	///
	/// Of a giver, what was offered and never sent, though it was asked
	/// for a while since ([`RESEND`]), goes before all else: it is not
	/// coming, and is not with the wallet. What was passed on of late, and
	/// is on its way to the wallet ([`IN_FLIGHT`]), goes last of all, with
	/// what was offered of late and is coming yet, by their age: so that a
	/// true message, being fetched, is not let go for another that was
	/// passed on before it. And not never, or whoever gives as many as are kept for the wallet, in that
	/// while, keeps it from being paid. And of givers that have as many,
	/// one whose first goes sooner goes first. (What was passed on and is
	/// let go keeps its route all the same ([`Relay::keep_for`]), which is
	/// not let go while it is on its way, whatever is kept of it
	/// ([`Relay::let_go_of`]).)
	fn room_for(&self, from: &Where, to: &Digest, now: u64) -> Option<Digest> {
		let giver = from.giver();
		// (Of a share, which is but so many: each giver, how many of it
		// they have, and their first to go, whether it is coming yet or
		// passed on, and how old. This one's is the newest of all. What is
		// kept for it is looked through, and nothing else.)
		type First = Option<(u8, u64, Digest)>;
		let mut givers: Vec<(Where, usize, First)> = vec![(giver, 1, None)];
		let kept = self.kept_for.get(to).into_iter().flatten();
		let kept = kept.filter_map(|id| Some((id, self.held.get(id)?)));
		for (id, held) in kept {
			let since = now.saturating_sub(held.at);
			// (What was never sent first; and last, what was passed on of
			// late, and is on its way to the wallet, with what is coming
			// yet, by their age.)
			let rank = match held.passed {
				None if since >= RESEND => 0,
				Some(_) if since >= IN_FLIGHT => 1,
				_ => 2,
			};
			let (of, at) = (held.from.giver(), (rank, held.at, *id));
			match givers.iter_mut().find(|(was, ..)| *was == of) {
				Some((_, count, first)) => {
					*count += 1;
					*first = Some(first.map_or(at, |first| first.min(at)));
				}
				None => givers.push((of, 1, Some(at))),
			}
		}
		// (None being newer than any, and not stale.)
		let first = |first: &First| (first.is_none(), *first);
		let most = (givers.iter()).max_by_key(|(_, count, of)| (*count, Reverse(first(of))))?;
		most.2.map(|(_, _, id)| id)
	}

	/// Keeps the message `id`, for which there is room
	/// ([`Relay::room_held`]): with `gone` let go for it first, if one
	/// is to be. (Nothing is said to whoever gave that one: it is as if
	/// it had not come, and whoever sent it sends it again, or gives it
	/// up, as when a datagram is lost. Whom it came of is not forgotten:
	/// it may have been passed on, and be taken, and answered, all the
	/// same; and given again, it is passed on again ([`Route::told`]).)
	fn keep_for(&mut self, gone: Option<Digest>, id: Digest, held: Held) {
		if let Some(gone) = gone {
			self.let_go(&gone);
			self.evicted += 1;
		}
		self.keep(id, held);
	}

	/// Keeps the message `id`: counted to whoever gave it, and to whom it
	/// is for.
	///
	/// (To whoever gave it while it is coming of them: once it is passed
	/// on, it is held for whom it was passed on to, and takes nothing more of
	/// the giver's share. Else one that never takes what it is given, at an
	/// address, would fill the share of whoever gives to it.)
	fn keep(&mut self, id: Digest, held: Held) {
		if held.passed.is_none() {
			*self.gave.entry(held.from.giver()).or_default() += 1;
		}
		*self.held_for.entry(held.to).or_default() += 1;
		let keep = (held.passed.is_some(), held.at);
		self.keeps.insert(held.holder().giver(), id, keep);
		self.kept_for.entry(held.to).or_default().insert(id);
		self.held.insert(id, held);
	}

	/// Keeps the message `id` no more, if it is kept: what was kept.
	fn let_go(&mut self, id: &Digest) -> Option<Held> {
		let held = self.held.remove(id)?;
		if held.passed.is_none() {
			less(&mut self.gave, &held.from.giver());
		}
		less(&mut self.held_for, &held.to);
		self.keeps.remove(id);
		if let Some(ids) = self.kept_for.get_mut(&held.to) {
			ids.remove(id);
			if ids.is_empty() {
				self.kept_for.remove(&held.to);
			}
		}
		Some(held)
	}

	/// Whether there is room to remember whom a message for the wallet
	/// `to` came of, where it is of `from`: and which route is to be
	/// forgotten for it, if one is. Where as many are remembered for that
	/// wallet as may be, one of its own share ([`Relay::let_go_of`]); and if
	/// none of them may be let go, none, and the message is refused. With
	/// as many in all as may be: one of the wallet that has the most, if
	/// it has more than this one's would then have, those of wallets that
	/// hold no session here being counted as of one; and if none has, one
	/// of this wallet's own, if it has one.
	///
	/// (So what is given for one wallet, by however many, of however many
	/// ways, competes only with what is given for it, and never has
	/// another's forgotten: but where all is full, which the routes of no
	/// one wallet fill ([`ROUTES_EACH`]). And a wallet that has none is not
	/// refused, as there are more routes in all than one more than it has
	/// for each session that is held ([`Limits::fitted`]). Ids cost
	/// nothing, and wallets that hold no session answer late, if at all:
	/// so theirs are counted as of one.)
	fn room_routed(&self, from: &Where, to: &Digest, now: u64) -> Option<Option<Digest>> {
		let own = self.shares.get(to).map_or(0, |share| share.count);
		let giver = from.giver();
		if own >= self.limits.routes_each {
			return self.let_go_of(to, Some(&giver), now).map(Some);
		}
		if self.routes.len() < self.limits.routes {
			return Some(None);
		}
		let held = self.most_held.last().map_or(0, |most| most.0);
		if self.gone_routes > own + 1 && self.gone_routes >= held {
			let (_, wallet) = self.most_gone.last()?;
			return self.let_go_of(wallet, None, now).map(Some);
		}
		if held > own + 1 {
			let (_, wallet) = self.most_held.last()?;
			// (A wallet that has none is not refused, though all of that
			// one's are on their way: the oldest of them goes. There are more
			// routes than one for each session: [`Limits::fitted`].)
			let gone = self.let_go_of(wallet, None, now);
			let oldest = || {
				(own == 0)
					.then(|| self.shares.get(wallet)?.oldest())
					.flatten()
			};
			return gone.or_else(oldest).map(Some);
		}
		self.let_go_of(to, Some(&giver), now).map(Some)
	}

	/// Which route of the wallet `wallet`'s share is to be let go, at
	/// `now`, for one more, of `giver` if it is for this wallet: none, if
	/// none may be.
	///
	/// First one that was answered, of the giver that has most of them.
	/// Then one that waits on its answer longer than whoever gave it waits
	/// ([`ANSWERED_BY`]), the oldest. Then one whose giver was not told
	/// yet, of the giver that has the most of them (this one's counted with
	/// them), or else the oldest: but not one whose message was passed on
	/// of late ([`IN_FLIGHT`]), the wallet being where it was passed on to
	/// yet, which it is about to say it took, and to answer: whether its
	/// message is kept here yet or not. Then one that waits on its answer,
	/// of the giver that has the most, and else the oldest.
	///
	/// (So many as give one message each, down ways of their own, to a
	/// wallet that takes them, let go of no true message's route while
	/// it is on its way to the wallet: its answer would come back to
	/// nothing, and given again, it is taken already. To have none let go
	/// but those on their way, and so one more refused, they must give as
	/// many as the share holds in that while. What waits on its answer
	/// longer is held to the share: whoever gives the wallet as many as
	/// its share holds, which it takes, in less time than an answer is
	/// waited on ([`ANSWERED_BY`]), has the oldest of those let go. A
	/// wallet answers what it takes at once, or refuses it, and none waits
	/// on its owner: so what is let go so has had its answer.)
	fn let_go_of(&self, wallet: &Digest, giver: Option<&Where>, now: u64) -> Option<Digest> {
		let share = self.shares.get(wallet)?;
		if let Some(id) = share.most(0) {
			return Some(id);
		}
		if let Some((at, id)) = share.aged[2].first()
			&& now.saturating_sub(*at) >= ANSWERED_BY
		{
			return Some(*id);
		}
		// (Of the route alone: and not of whether its message is kept, as
		// it may be let go for room, whoever would have the route let go
		// first giving as many for the wallet as are kept for it.)
		let on_its_way = |id: &Digest| {
			let route = self.routes.get(id);
			let late =
				route.filter(|route| !route.told && now.saturating_sub(route.at) < IN_FLIGHT);
			let at = |route: &Route| self.sessions.get(&route.to).map(|session| session.at);
			late.is_some_and(|route| at(route) == Some(route.sent))
		};
		let untold = match giver {
			Some(giver) => share.most_for(giver),
			None => share.most(1),
		};
		if let Some(id) = untold.filter(|id| !on_its_way(id)) {
			return Some(id);
		}
		// (Of the oldest alone: the others are younger, and so on their way
		// if it is, of the one wallet: and a share is not gone through for
		// each that is refused.)
		let oldest = share.aged[1].first().filter(|(_, id)| !on_its_way(id));
		if let Some((_, id)) = oldest {
			return Some(*id);
		}
		share.most(2)
	}

	/// The route `id` is counted in, or out of (`add`), the share of the
	/// wallet that it is for, as it is now.
	fn shared(&mut self, id: Digest, route: &Route, add: bool) {
		let held = self.sessions.contains_key(&route.to);
		let share = (self.shares.entry(route.to)).or_insert_with(|| Share {
			held,
			..Share::default()
		});
		let was = share.count;
		share.count(route.rank(), route.from.giver(), (route.at, id), add);
		let (is, held) = (share.count, share.held);
		if is == 0 {
			self.shares.remove(&route.to);
		}
		self.ranked(&route.to, held, (was, is));
	}

	/// The share of the wallet `wallet` is of `was` routes no more, and of
	/// `is`: counted so of those that hold a session (`held`), or not.
	fn ranked(&mut self, wallet: &Digest, held: bool, (was, is): (usize, usize)) {
		let most = match held {
			true => &mut self.most_held,
			false => &mut self.most_gone,
		};
		if was > 0 {
			most.remove(&(was, *wallet));
		}
		if is > 0 {
			most.insert((is, *wallet));
		}
		if !held {
			self.gone_routes = (self.gone_routes + is).saturating_sub(was);
		}
	}

	/// The wallet `wallet` holds a session here now (`held`), or no more:
	/// its routes are counted so.
	fn held_now(&mut self, wallet: &Digest, held: bool) {
		let Some(share) = self
			.shares
			.get_mut(wallet)
			.filter(|share| share.held != held)
		else {
			return;
		};
		share.held = held;
		let count = share.count;
		self.ranked(wallet, !held, (count, 0));
		self.ranked(wallet, held, (0, count));
	}

	/// Remembers that the message `id`, for the wallet `to`, came of
	/// `from`, at `now`, claimed by `claim`, for its answer to go back
	/// there: with `gone` forgotten for it first, if one is to be
	/// ([`Relay::room_routed`]).
	fn route(
		&mut self,
		gone: Option<Digest>,
		(id, to): (Digest, Digest),
		(from, claim): (Where, Option<Claim>),
		now: u64,
	) {
		if let Some(gone) = gone {
			self.unroute(&gone);
		}
		let mut back = [None; BACK];
		back[0] = Some(from);
		let route = Route {
			from,
			at: now,
			to,
			told: false,
			sent: from,
			answered: false,
			claim,
			back,
		};
		self.routes.insert(id, route);
		self.shared(id, &route, true);
		self.backed(id, from);
	}

	/// The answer to the message `id` goes back down `at`, if it is a way:
	/// which is remembered of the way.
	fn backed(&mut self, id: Digest, at: Where) {
		if let Where::Way(before, circuit) = at {
			self.back_down
				.entry((before, circuit))
				.or_default()
				.push(id);
		}
	}

	/// Forgets whom the message `id` came of, if it is remembered.
	fn unroute(&mut self, id: &Digest) {
		if let Some(route) = self.routes.remove(id) {
			self.shared(*id, &route, false);
		}
	}

	/// Whoever gave the message `id` was told that it was passed on: its
	/// route is let go after those whose givers were not.
	fn told(&mut self, id: &Digest) {
		self.reranked(id, |route| route.told = true);
	}

	/// The route of the message `id` is as `change` makes it, and is
	/// counted so in its share.
	fn reranked(&mut self, id: &Digest, change: impl FnOnce(&mut Route)) {
		let Some(was) = self.routes.get(id).copied() else {
			return;
		};
		let mut route = was;
		change(&mut route);
		if route.rank() == was.rank() {
			self.routes.insert(*id, route);
			return;
		}
		self.shared(*id, &was, false);
		self.routes.insert(*id, route);
		self.shared(*id, &route, true);
	}

	/// Whether a certificate of the number `cert`, signed by `signer`,
	/// for the name under a name whose point is `id`, was ended by a later
	/// one of the same key that was held for it, at `now` (in
	/// milliseconds): whether or not a session is held for it now
	/// ([`Order`]).
	fn ended(
		&self,
		id: &Digest,
		signer: Option<&(Name, Digest)>,
		cert: Option<(u64, u64)>,
		now: u64,
	) -> bool {
		let (Some((_, by)), Some((seq, _))) = (signer, cert) else {
			return false;
		};
		self.orders
			.get(id)
			.is_some_and(|order| order.by == *by && order.seq > seq && order.until > now / 1000)
	}

	/// The session of the name under a name `id` is held, of a
	/// certificate of the number `cert`, signed by `signer`, at `now`:
	/// which is its order from then on, if it is the highest of that key
	/// ([`Order`]). Where as many are kept as there are sessions, room is
	/// made of the name that has the most of them, if it has more than
	/// this one's would then have, and its that is first to run out is
	/// let go; and if none has, of this one's; and if it has none, this
	/// is not kept. (Whoever has a name may give as many names under it
	/// as they like: so one name's are not to have another's let go.)
	fn ordered(
		&mut self,
		id: Digest,
		signer: Option<(Name, Digest)>,
		cert: Option<(u64, u64)>,
		now: u64,
	) {
		let (Some((name, by)), Some((seq, _))) = (signer, cert) else {
			return;
		};
		let until = now / 1000 + subname::MOST_HOLDS;
		if let Some(order) = self.orders.get_mut(&id) {
			if order.by != by || order.seq < seq {
				*order = Order {
					name,
					by,
					seq,
					until,
				};
				self.named.insert(name, id, until);
			}
			return;
		}
		if self.orders.len() >= self.limits.sessions {
			let Some(gone) = self.unordered(&name) else {
				return;
			};
			self.orders.remove(&gone);
			self.named.remove(&gone);
		}
		self.named.insert(name, id, until);
		self.orders.insert(
			id,
			Order {
				name,
				by,
				seq,
				until,
			},
		);
	}

	/// Which order is to be let go for one of the name `name`, where as
	/// many are kept as may be ([`Relay::ordered`]): the first to run out of
	/// the name that has the most, where this one's would then have no more;
	/// and else this one's own first to run out, if it has one.
	fn unordered(&self, name: &Name) -> Option<Digest> {
		let own = self.named.count(name);
		self.named
			.room(own + 1)
			.or_else(|| self.named.of(name).next().map(|(_, id)| *id))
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
		// (And room to ask: so many are asked for of one host, and in all.
		// Where as many are asked for in all as may be, one more is asked for
		// of a host that would then have no more than the host that has the
		// most, whose oldest is asked for no more: so no host keeps its place
		// by coming first. What is not asked for now is when it is said
		// again.)
		let host = from.ip();
		let of_host = self.asking.count(&host);
		if of_host >= self.limits.asked_each {
			return (held_seq, None);
		}
		if self.asked.len() >= self.limits.asked {
			let Some(gone) = self.asking.room(of_host + 1) else {
				return (held_seq, None);
			};
			self.asked.remove(&gone);
			self.asking.remove(&gone);
		}
		let asked = Asked {
			id,
			from,
			seq,
			at: now,
			also: None,
		};
		self.asked.insert(hash, asked);
		self.asking.insert(host, hash, now);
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
		self.asking.remove(hash);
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
		// Not of a lower number than one held since it was asked for; nor
		// of a certificate ended by a later one that was held, though its
		// session is let go.
		if self
			.sessions
			.get(&asked.id)
			.is_some_and(|held| held.order() >= order)
			|| self.ended(&asked.id, signer.as_ref(), cert, now)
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
						self.unhold(&gone);
						self.evicted += 1;
					}
				}
				None => return Heard::Ignored,
			}
		}
		let until = read.expires();
		let session = Session {
			at,
			seq: asked.seq,
			announce: Arc::new(bytes),
			hash: *hash,
			seen: now,
			cert,
			signer,
			contested: None,
		};
		self.hold(asked.id, session, until, now);
		self.ordered(asked.id, signer, cert, now);
		Heard::Held
	}

	/// The wallet at the end of the way `way`, whose number is `bind`,
	/// says that it is there, and what it announces, `bytes`, at the time
	/// `now`: held, if it is the wallet's, said along this way, holds,
	/// no longer than one may ([`MOST_LASTS`]), and is of a number higher
	/// than what is held (or as high, where what is held is at the end of
	/// another way, or address, that has been quiet a while: [`QUIET`]),
	/// and there is room: in all, and at the end of this way
	/// ([`EACH_WAY`]).
	/// What is said back: the wallet's id, and the number of what is
	/// held for it, if the announcement is one ([`held_for`]).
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
		// as nobody else has what is bound to it. Its way was made anew:
		// or it is of another node that runs the same wallet. So it is
		// held there once it is quiet where it is held ([`QUIET`]), and
		// not before.)
		let held = self.sessions.get(&id);
		let order = (cert.map_or(0, |cert| cert.0), read.seq());
		let elsewhere = held.is_some_and(|held| {
			held.at != at && held.order() == order && now.saturating_sub(held.seen) < QUIET
		});
		let later = held.is_none_or(|held| held.order() <= order)
			&& !elsewhere
			&& !self.ended(&id, signer.as_ref(), cert, now);
		let contested = (held.filter(|held| held.at == at && held.order() == order))
			.and_then(|held| held.contested);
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
				contested,
			};
			if let Some(gone) = gone {
				self.unhold(&gone);
				self.evicted += 1;
			}
			self.hold(id, session, read.expires(), now);
			self.ordered(id, signer, cert, now);
		}
		// (Turned away, being held elsewhere and not quiet there: where,
		// since when, and that it was heard there now. Of another place, or
		// after a while quiet, it is turned away anew.)
		if bound
			&& lasts
			&& elsewhere
			&& let Some(held) = self.sessions.get_mut(&id)
		{
			let since = match held.contested(now) {
				Some((by, since)) if by == at => since,
				_ => now,
			};
			held.contested = Some((at, since, now));
		}
		// (Said again, as when the answer to the first was lost: what is
		// held is said again.)
		let (held, twice) = held_for(self.sessions.get(&id), &at, read.seq(), now);
		Some(made(way::HERE_HELD, &[&id, &held.to_le_bytes(), twice]))
	}

	/// The wallet `id`, at the end of the way `way`, says that it is
	/// still there, with what it announced of the number `seq`, at `now`:
	/// what is said back, the number of what is held for it
	/// ([`held_for`]).
	pub fn still(&mut self, way: (SocketAddr, u64), id: &Digest, seq: u64, now: u64) -> Vec<u8> {
		let at = Where::Way(way.0, way.1);
		if let Some(session) = self.sessions.get_mut(id) {
			if session.at == at && session.seq == seq {
				session.seen = now;
			}
			// (Where it was turned away, and is heard yet.)
			if let Some((by, since)) = session.contested(now)
				&& by == at
			{
				session.contested = Some((by, since, now));
			}
		}
		let (held, twice) = held_for(self.sessions.get(id), &at, seq, now);
		made(way::HELD, &[id, &held.to_le_bytes(), twice])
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
		let session = self
			.by_hash
			.get(id)
			.and_then(|wallet| self.sessions.get(wallet));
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
		// One that was passed on: whoever offered it is told so again, and
		// another is refused it ([`Relay::pass`]). (Of one that is kept no
		// more and was not said to be taken, whoever offered it has it
		// asked for again, and passed on again.)
		if let Some(route) = self.routes.get(&id) {
			let said = match route.goes_back(&Where::Addr(from)) {
				true if !route.told => None,
				true => Some(Notice::Passed),
				false => Some(Notice::Refused),
			};
			if let Some(said) = said {
				return Some(Act::Notice(from, id, said));
			}
		}
		let reached = self.sessions.contains_key(&to) || self.routes.contains_key(&to);
		if !reached {
			return Some(Act::Notice(from, id, Notice::Offline));
		}
		// (Of no length that a sealed message is of.)
		let wrong = len as usize > MAX_SEALED || (len as usize) < OVERHEAD;
		let from_at = Where::Addr(from);
		let room = self.room_held(&from_at, &to, &from_at, now);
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
		self.pass((Where::Addr(from), None), (to, id, bytes), now)
	}

	/// The message `bytes`, of the id `id`, given by `from` for `to` (a
	/// wallet's id, or the id of the message that it answers), claimed by
	/// `claim` if it is ([`Claim`]), is passed on: to the wallet, where it
	/// is, or back to whoever gave the message that it answers, by the way
	/// they gave it. Whoever gave it is told, if it is not: as when there
	/// is no room to keep it, in all, of that giver, or for whom it is for.
	fn pass(
		&mut self,
		(from, claim): (Where, Option<Claim>),
		(to, id, bytes): (Digest, &Digest, Vec<u8>),
		now: u64,
	) -> Vec<Act> {
		let sent_to = sealed::sealed_to(&bytes);
		let answers = sealed::sealed_answers(&bytes);
		if let (None, Some(message)) = (sent_to, answers)
			&& message == to
		{
			return self.answer(from, (to, id, bytes), now);
		}
		let whom = match sent_to {
			Some(wallet) if wallet == to && answers.is_none() => {
				self.sessions.get(&to).map(|session| session.at)
			}
			_ => None,
		};
		let Some(whom) = whom else {
			let why = match self.sessions.contains_key(&to) || self.routes.contains_key(&to) {
				true => Notice::Refused,
				false => Notice::Offline,
			};
			return vec![notice(from, id, why)];
		};
		// A message for a wallet that was passed on already is not passed
		// on again, of whoever gives it: whom it came of first is whom its
		// answer goes back to. (Whoever has its bytes, as anyone may who
		// saw it go by, would else have the answer come to them, and not
		// to whoever is waiting on it.) Whoever gave it is told again that
		// it was passed on. Given by them again down another way, as one
		// made anew, which they say by what only they know ([`Claim`]), its
		// answer goes back down that one too: whether the way that it came
		// by is gone or not ([`Relay::ways_gone`]). Given by any other, it
		// is refused, and is not passed on to the wallet again.
		//
		// Of one that is kept no more, and was not said to be taken (as
		// one let go for room, or of a wallet that moved), whoever
		// gave it has it passed on again: it may never have come. Its
		// route is as it was.
		let again = match self.routes.get(id) {
			Some(route) => {
				let claimed = claim.is_some() && route.claim == claim;
				if !route.goes_back(&from) && !claimed {
					return vec![notice(from, id, Notice::Refused)];
				}
				let told = route.told;
				self.back_to(id, from);
				if told {
					return vec![notice(from, id, Notice::Passed)];
				}
				true
			}
			None => false,
		};
		// A message for a wallet is remembered of whom it came, if there
		// is room: an answer to it goes back there.
		let routed = match again {
			false => match self.room_routed(&from, &to, now) {
				Some(gone) => Some(gone),
				None => return vec![notice(from, id, Notice::Refused)],
			},
			true => None,
		};
		let Some(gone) = self.room_held(&from, &to, &whom, now) else {
			return vec![notice(from, id, Notice::Refused)];
		};
		if let Some(routed) = routed {
			self.route(routed, (*id, to), (from, claim), now);
		}
		if let Some(route) = self.routes.get_mut(id) {
			route.sent = whom;
		}
		let len = bytes.len() as u32;
		let (bytes, said) = match whom {
			// A message for a wallet down its way: whoever gave it is told
			// when the wallet says that it came (TAKEN).
			Where::Way(before, circuit) => (
				None,
				Act::Say((before, circuit), made(way::TAKE, &[&bytes])),
			),
			// To an address: offered there, to be asked for.
			Where::Addr(addr) => (Some(Arc::new(bytes)), Act::Offer(addr, to, *id, len)),
		};
		let held = Held {
			from,
			to,
			len,
			bytes,
			passed: Some(whom),
			at: now,
			offered: now,
		};
		self.keep_for(gone, *id, held);
		vec![said]
	}

	/// The answer `bytes`, of the id `id`, to the message `to`, given by
	/// `from`, is passed back to whoever gave that message: down each way
	/// that it goes back down, there and then, as the way does not say
	/// that it came; or to the address that it came of, offered there.
	/// Whoever gave it is told, if it is not: as where every way that it
	/// would go back down is gone.
	fn answer(
		&mut self,
		from: Where,
		(to, id, bytes): (Digest, &Digest, Vec<u8>),
		now: u64,
	) -> Vec<Act> {
		let Some(route) = self.routes.get(&to) else {
			return vec![notice(from, id, Notice::Offline)];
		};
		let back = route.back;
		let Some(first) = back.iter().find_map(|at| *at) else {
			return vec![notice(from, id, Notice::Refused)];
		};
		// (Room is asked for only where it is kept: an answer that goes
		// back down ways keeps nothing here.)
		let gone = match first {
			Where::Addr(_) => match self.room_held(&from, &to, &first, now) {
				Some(gone) => gone,
				None => return vec![notice(from, id, Notice::Refused)],
			},
			Where::Way(..) => None,
		};
		// (Answered by the wallet, from where it is held: and not by
		// whoever else knows the message's id, which would have its route
		// let go first so.)
		let by = self.routes.get(&to).map(|route| route.to);
		let wallet = by
			.and_then(|by| self.sessions.get(&by))
			.map(|session| session.at);
		if wallet == Some(from) {
			self.reranked(&to, |route| route.answered = true);
		}
		let len = bytes.len() as u32;
		if let Where::Addr(addr) = first {
			let held = Held {
				from,
				to,
				len,
				bytes: Some(Arc::new(bytes)),
				passed: Some(first),
				at: now,
				offered: now,
			};
			self.keep_for(gone, *id, held);
			return vec![Act::Offer(addr, to, *id, len)];
		}
		let said = made(way::ANSWER, &[&bytes]);
		let mut acts: Vec<Act> = (back.iter().flatten())
			.filter_map(|at| match *at {
				Where::Way(before, circuit) => Some(Act::Say((before, circuit), said.clone())),
				Where::Addr(_) => None,
			})
			.collect();
		acts.push(notice(from, id, Notice::Passed));
		acts
	}

	/// The answer to the message `id` goes back to `at` too, as where it
	/// was given again from ([`Route::back_to`]).
	fn back_to(&mut self, id: &Digest, at: Where) {
		let Some(route) = self.routes.get_mut(id) else {
			return;
		};
		if route.goes_back(&at) {
			return;
		}
		route.back_to(at);
		self.backed(*id, at);
	}

	/// Whoever is at the end of the way `way` gives a sealed message,
	/// `bytes`, at `now`: passed on to the wallet that it is for, or back
	/// to whoever gave the message that it answers. Not one that is
	/// shorter or longer than a sealed message is, or its answer.
	///
	/// Given again by whoever gave it, while it is kept, as whoever pays
	/// gives it again when nothing is heard of it for a while: where the
	/// wallet that it is for is now at the end of another way than it was
	/// passed down, as when the wallet took a new way, it is passed on
	/// anew, down that one; else it is on its way, and nothing more is
	/// said of it than will be when the wallet says that it came. Given
	/// again by anyone else, it is refused.
	///
	/// (Of what is given with nothing that claims it: as an answer, which
	/// nothing goes back to. A message given so is known again only down
	/// the way that it was given by: [`Relay::give_claimed`].)
	pub fn give(&mut self, way: (SocketAddr, u64), bytes: Vec<u8>, now: u64) -> Vec<Act> {
		self.give_claimed(way, bytes, None, now)
	}

	/// The same, of a message given with what claims it, `claim`: given
	/// again with the same claim, down whatever way, it is known as given
	/// by the same giver, and its answer goes back down that way too
	/// ([`Claim`]).
	pub fn give_claimed(
		&mut self,
		way: (SocketAddr, u64),
		bytes: Vec<u8>,
		claim: Option<Claim>,
		now: u64,
	) -> Vec<Act> {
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
		if let Some(held) = self.held.get(&id) {
			let route = self.routes.get(&id);
			let claimed = claim.is_some() && route.is_some_and(|route| route.claim == claim);
			if held.from != from && !claimed {
				return vec![notice(from, &id, Notice::Refused)];
			}
			// (Of one passed down a way, whose bytes are not kept.)
			let now_at = self.sessions.get(&held.to).map(|session| session.at);
			let (moved, kept) = (held.passed != now_at, held.bytes.is_some());
			// (Given by them again down another way: its answer goes back
			// down that one too, and they are told down it.)
			self.back_to(&id, from);
			if kept || now_at.is_none() || !moved {
				return Vec::new();
			}
			// (Its route is kept: it is passed on again, as one that was
			// not said to be taken.)
			self.let_go(&id);
		}
		self.pass((from, claim), (to, &id, bytes), now)
	}

	/// The node at `from` says what became of the message `id` that it
	/// was offered: and if it took it, whoever offered it is told that
	/// it was passed on; or if it would not, that it was refused.
	pub fn noticed(&mut self, from: SocketAddr, id: &Digest, notice_of: Notice) -> Option<Act> {
		self.taken(Where::Addr(from), id, notice_of)
	}

	/// The wallet at the end of the way `way` says that the message `id`
	/// came, and whether it took it (`said`): whoever gave it is told.
	pub fn came_down(&mut self, way: (SocketAddr, u64), id: &Digest, said: Notice) -> Option<Act> {
		self.taken(Where::Way(way.0, way.1), id, said)
	}

	/// Whom the message `id` was passed on to, `by`, says that it took it,
	/// or would not, as what it cannot open or does not take: either way
	/// it is kept no more, and whoever gave it is told, where it was last
	/// given from ([`Route::latest`]). (Of one that is not taken, no answer
	/// comes, and whom it came of is forgotten.)
	///
	/// Of one that is kept no more, as one let go for room after it was
	/// passed on ([`Relay::keep_for`]), it is the same, if its route is
	/// remembered, whoever gave it was not told yet, and `by` is where
	/// the wallet that it is for is held: so that whoever gave it is told
	/// all the same, as the wallet's answer goes back to them.
	fn taken(&mut self, by: Where, id: &Digest, said: Notice) -> Option<Act> {
		let told = match said {
			Notice::Taken => Notice::Passed,
			Notice::Refused => Notice::Refused,
			Notice::Passed | Notice::Offline => return None,
		};
		let from = match self.held.get(id) {
			Some(held) if held.passed != Some(by) => return None,
			Some(_) => self.let_go(id)?.from,
			None => {
				let route = self.routes.get(id)?;
				let at = self.sessions.get(&route.to).map(|session| session.at);
				if route.told || at != Some(by) {
					return None;
				}
				route.from
			}
		};
		let to = (self.routes.get(id).and_then(Route::latest)).unwrap_or(from);
		match told {
			Notice::Refused => self.unroute(id),
			_ => self.told(id),
		}
		Some(notice(to, id, told))
	}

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
		self.unhold_all(|session| !stands(session));
		// (And the order of what it gave: a new owner's numbers begin
		// anew.)
		let named = &mut self.named;
		self.orders.retain(|id, order| {
			let kept = values(&order.name) == Some(order.by);
			if !kept {
				named.remove(id);
			}
			kept
		});
		was - self.sessions.len()
	}

	/// Forgets, at the time `now`, the wallets that have said nothing for
	/// a while, what was asked for and has not come, the messages that
	/// were not taken, and whom messages long passed on came of. Whoever
	/// gave a message that was not taken is told; and what was passed on
	/// to an address and is not yet said to be taken is offered there
	/// again, if it is time ([`RESEND`]).
	pub fn tick(&mut self, now: u64) -> Vec<Act> {
		// (A name under a name whose certificate ran out is let go.)
		let holds = |session: &Session| session.cert.is_none_or(|cert| cert.1 > now / 1000);
		self.unhold_all(|session| now.saturating_sub(session.seen) >= IDLE || !holds(session));
		// (And one whose announcement ran out, however often it is said to
		// be there yet: it can be paid no more, and one signature would else
		// hold a place for good. The first to run out first.)
		while let Some(&(until, id)) = self.running_out.first() {
			if until > now / 1000 {
				break;
			}
			self.running_out.remove(&(until, id));
			self.unhold(&id);
		}
		// (Where it was turned away, once that has been quiet a while.)
		for session in self.sessions.values_mut() {
			if session.contested(now).is_none() {
				session.contested = None;
			}
		}
		let named = &mut self.named;
		self.orders.retain(|id, order| {
			let kept = order.until > now / 1000;
			if !kept {
				named.remove(id);
			}
			kept
		});
		let asking = &mut self.asking;
		self.asked.retain(|hash, asked| {
			let kept = now.saturating_sub(asked.at) < KEPT;
			if !kept {
				asking.remove(hash);
			}
			kept
		});
		// What has been too long in coming of the node that it was
		// asked of is asked for of another that said it had it.
		let mut told = Vec::new();
		for (hash, asked) in &mut self.asked {
			let late = now.saturating_sub(asked.at) >= ASK_LATE;
			if let Some(other) = asked.also.take_if(|_| late) {
				(asked.from, asked.at) = (other, now);
				self.asking.insert(other.ip(), *hash, now);
				told.push(Act::Fetch(other, Object::Announce, *hash));
			}
		}
		let old: Vec<Digest> = (self.routes.iter())
			.filter(|(_, route)| now.saturating_sub(route.at) >= ROUTED)
			.map(|(id, _)| *id)
			.collect();
		for id in old {
			self.unroute(&id);
		}
		let gone: Vec<Digest> = self
			.held
			.iter()
			.filter(|(_, held)| now.saturating_sub(held.at) >= KEPT)
			.map(|(id, _)| *id)
			.collect();
		for id in gone {
			let held = self.let_go(&id).expect("a message that was found");
			// (No answer comes to one that was not taken. Whoever gave it is
			// told where they last gave it from.)
			let to = (self.routes.get(&id).and_then(Route::latest)).unwrap_or(held.from);
			self.unroute(&id);
			told.push(notice(to, &id, Notice::Offline));
		}
		// (Of each way, the messages whose answers go back down it yet.)
		let routes = &self.routes;
		self.back_down.retain(|(before, circuit), ids| {
			let way = Where::Way(*before, *circuit);
			ids.retain(|id| routes.get(id).is_some_and(|route| route.goes_back(&way)));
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
	/// at their ends; and the messages given down them that are kept.
	/// Whom a message came of, by a way that is gone, is remembered all
	/// the same, until its time is out ([`ROUTED`]): its answer goes back
	/// there no more, and given again by whoever gave it, down another
	/// way, it goes back down that one ([`Claim`]). Given by another, it
	/// is refused all the same: else whoever has its bytes, once the way
	/// of whoever gave it was gone, would give it first, and have its
	/// answer.
	///
	/// (What was passed down a way of a wallet's that is gone is kept as
	/// it was: given again by whoever gave it, it goes where the wallet
	/// is then ([`Relay::give`]), and else they wait on it.)
	pub fn ways_gone(&mut self, gone: impl Fn(&(SocketAddr, u64)) -> bool) {
		let of =
			|at: &Where| matches!(at, Where::Way(before, circuit) if gone(&(*before, *circuit)));
		self.unhold_all(|session| of(&session.at));
		// (Of each way, and not of each route.)
		let ways: Vec<(SocketAddr, u64)> = (self.back_down.keys())
			.filter(|way| gone(way))
			.copied()
			.collect();
		for way in ways {
			let at = Where::Way(way.0, way.1);
			for id in self.back_down.remove(&way).unwrap_or_default() {
				if let Some(route) = self.routes.get_mut(&id) {
					route.not_back(&at);
				}
			}
		}
		let held: Vec<Digest> = (self.held.iter())
			.filter(|(_, held)| of(&held.from))
			.map(|(id, _)| *id)
			.collect();
		for id in held {
			self.let_go(&id);
		}
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mlkem;
	use crate::name::Name;
	use crate::online::RESEND;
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
	fn relay_named_earlier_not_held_once_later_idle() {
		// Bob was given pay@shop of the number 5, and Dave after him of
		// the number 6, which takes its place. Dave says nothing for a
		// while and his session is let go: Bob's, though it has not run
		// out, is ended by Dave's, and is not to be held for the point
		// again while Dave's holds.
		let mut relay = Relay::new(10);
		let (bob, dave, carol) = (wallet(2), wallet(4), wallet(3));
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&label, &shop);
		let week = 1 + subname::HOLDS;
		let cert = |holder: &Digest, seq: u64| {
			subname::certify(&carol.0, (&label, &shop), holder, (seq, week))
		};
		let said = |w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest), seq: u64| {
			let kyber = w.1.public_key().try_into().unwrap();
			sealed::announce(&w.0, kyber, (1, 10_000), 5)
				.into_iter()
				.chain(cert(&w.2, seq))
				.collect::<Vec<u8>>()
		};
		let (bob_way, dave_way) = ((addr(2, 1), 7), (addr(4, 1), 8));
		let daves = said(&dave, 6);
		relay
			.here(dave_way, Some(5), &daves, &values, 1000)
			.unwrap();
		assert_eq!(relay.ask(&point), super::made(way::ANNOUNCED, &[&daves]));
		// Bob's, while Dave's is held, is not.
		relay
			.here(bob_way, Some(5), &said(&bob, 5), &values, 2000)
			.unwrap();
		assert_eq!(relay.ask(&point), super::made(way::ANNOUNCED, &[&daves]));
		// Dave is quiet, and let go.
		relay.tick(1000 + IDLE);
		assert!(relay.session(&point).is_none());
		// Bob's, of the earlier number, comes again: it is not to be what
		// whoever pays pay@shop is given.
		let bobs = said(&bob, 5);
		relay
			.here(bob_way, Some(5), &bobs, &values, 2000 + IDLE)
			.unwrap();
		assert!(
			relay.ask(&point) != super::made(way::ANNOUNCED, &[&bobs]),
			"the earlier certificate, ended by a later one, is held again"
		);
	}

	/// What `w` says of pay@shop, along a way bound to `bind` (none being
	/// 0, as from a node): its announcement, and after it the certificate
	/// that Carol gave it of the number `seq`, holding until `expires`.
	fn pay_at_shop(
		carol: &(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		bind: u64,
		(seq, expires): (u64, u64),
	) -> Vec<u8> {
		let (label, shop) = (Name::new("pay").unwrap(), Name::new("shop").unwrap());
		let kyber = w.1.public_key().try_into().unwrap();
		let cert = subname::certify(&carol.0, (&label, &shop), &w.2, (seq, expires));
		[sealed::announce(&w.0, kyber, (1, 10_000), bind), cert].concat()
	}

	#[test]
	fn relay_named_earlier_not_held_once_later_way_gone() {
		// As when Dave's session is let go for being quiet: here it is
		// let go for his way being gone, as when he takes another. Bob's
		// certificate of the number 5 was ended by Dave's of 6, and is
		// not to be held for the point in the while before Dave says he
		// is there along his new way.
		let mut relay = Relay::new(10);
		let (bob, dave, carol) = (wallet(2), wallet(4), wallet(3));
		let shop = Name::new("shop").unwrap();
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&Name::new("pay").unwrap(), &shop);
		let week = 1 + subname::HOLDS;
		let (bob_way, dave_way) = ((addr(2, 1), 7), (addr(4, 1), 8));
		let daves = pay_at_shop(&carol, &dave, 5, (6, week));
		relay
			.here(dave_way, Some(5), &daves, &values, 1000)
			.unwrap();
		assert_eq!(relay.ask(&point), super::made(way::ANNOUNCED, &[&daves]));
		relay.ways_gone(|way| *way == dave_way);
		assert!(relay.session(&point).is_none());
		let bobs = pay_at_shop(&carol, &bob, 5, (5, week));
		relay.here(bob_way, Some(5), &bobs, &values, 2000).unwrap();
		assert!(
			relay.ask(&point) != super::made(way::ANNOUNCED, &[&bobs]),
			"the earlier certificate is held again once the later one's way is gone"
		);
	}

	#[test]
	fn relay_named_earlier_not_held_from_node_once_later_idle() {
		// Dave holds pay@shop of the number 6 along his way, and is let
		// go for being quiet. Bob's, of the number 5, comes not along a
		// way but from a node that says the point is there, and is asked
		// for: it is ended by Dave's all the same, and is not to be held.
		let mut relay = Relay::new(10);
		let (bob, dave, carol) = (wallet(2), wallet(4), wallet(3));
		let shop = Name::new("shop").unwrap();
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&Name::new("pay").unwrap(), &shop);
		let week = 1 + subname::HOLDS;
		let daves = pay_at_shop(&carol, &dave, 5, (6, week));
		relay
			.here((addr(4, 1), 8), Some(5), &daves, &values, 1000)
			.unwrap();
		relay.tick(1000 + IDLE);
		assert!(relay.session(&point).is_none());
		let bobs = pay_at_shop(&carol, &bob, 0, (5, week));
		let hash = sealed::announce_hash(&bobs);
		let at = addr(2, 1);
		let (_, asked) = relay.said(at, (point, 1, hash), 2000 + IDLE);
		assert_eq!(asked, Some(Act::Fetch(at, Object::Announce, hash)));
		let heard = relay.announced(at, &hash, bobs.clone(), &values, 2000 + IDLE);
		assert!(
			heard != Heard::Held && relay.session(&point).is_none(),
			"the earlier certificate, come from a node, is held again: {heard:?}"
		);
	}

	#[test]
	fn relay_named_earlier_not_held_once_later_runs_out() {
		// Carol gives pay@shop to Bob of the number 5, for a week, and
		// then to Dave of the number 6, for less. Dave's runs out first,
		// and is let go, though he is not quiet. Bob's was ended when
		// Dave's was given: it does not come to hold again for Dave's
		// running out, and is not to be held for the point. (So it is not
		// enough to keep the later number only until its own certificate
		// runs out.)
		let mut relay = Relay::new(10);
		let (bob, dave, carol) = (wallet(2), wallet(4), wallet(3));
		let shop = Name::new("shop").unwrap();
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&Name::new("pay").unwrap(), &shop);
		let week = 1 + subname::HOLDS;
		let daves = pay_at_shop(&carol, &dave, 5, (6, 50));
		relay
			.here((addr(4, 1), 8), Some(5), &daves, &values, 1000)
			.unwrap();
		assert_eq!(relay.ask(&point), super::made(way::ANNOUNCED, &[&daves]));
		relay.tick(50_000);
		assert!(relay.session(&point).is_none());
		let bobs = pay_at_shop(&carol, &bob, 5, (5, week));
		relay
			.here((addr(2, 1), 7), Some(5), &bobs, &values, 51_000)
			.unwrap();
		assert!(
			relay.ask(&point) != super::made(way::ANNOUNCED, &[&bobs]),
			"the earlier certificate is held again once the later one has run out"
		);
	}

	#[test]
	fn relay_named_order_of_new_owner_and_bounded() {
		// What is kept of the order of certificates is of the key that
		// signed them: once the name stands for another key, whose numbers
		// begin anew, that key's are held, of whatever number. And no more
		// orders are kept than sessions may be: those of one name that has
		// many are let go first.
		let mut relay = Relay::new(10);
		let (bob, dave, carol, erin) = (wallet(2), wallet(4), wallet(3), wallet(5));
		let shop = Name::new("shop").unwrap();
		let carols = |name: &Name| (*name == shop).then_some(carol.2);
		let erins = |name: &Name| (*name == shop).then_some(erin.2);
		let point = subname::point(&Name::new("pay").unwrap(), &shop);
		let week = 1 + subname::HOLDS;
		let daves = pay_at_shop(&carol, &dave, 5, (6, week));
		relay
			.here((addr(4, 1), 8), Some(5), &daves, &carols, 1000)
			.unwrap();
		relay.ways_gone(|_| true);
		assert_eq!(relay.unbound(&erins), 0);
		assert!(relay.orders.is_empty());
		let bobs = pay_at_shop(&erin, &bob, 5, (1, week));
		relay
			.here((addr(2, 1), 7), Some(5), &bobs, &erins, 2000)
			.unwrap();
		assert_eq!(relay.ask(&point), super::made(way::ANNOUNCED, &[&bobs]));
		// Of another key that the name does not stand for, nothing is kept
		// in its place.
		assert_eq!(relay.orders.get(&point).map(|order| order.by), Some(erin.2));
		// Many names under one name, each at the end of a way of its own:
		// no more orders than sessions; and room for another name's.
		let mut relay = Relay::new(4);
		let label = |n: u8| Name::new(&format!("l{n}")).unwrap();
		for n in 0..6u8 {
			let cert = subname::certify(&carol.0, (&label(n), &shop), &dave.2, (1, week));
			let kyber = dave.1.public_key().try_into().unwrap();
			let bytes = [sealed::announce(&dave.0, kyber, (1, 10_000), 5), cert].concat();
			relay
				.here((addr(4, 1), u64::from(n)), Some(5), &bytes, &carols, 1000)
				.unwrap();
			relay.ways_gone(|_| true);
			assert!(relay.orders.len() <= 4, "{}", n);
		}
		let other = Name::new("other").unwrap();
		let both = |name: &Name| match *name == shop || *name == other {
			true => Some(carol.2),
			false => None,
		};
		let cert = subname::certify(&carol.0, (&label(0), &other), &dave.2, (1, week));
		let kyber = dave.1.public_key().try_into().unwrap();
		let bytes = [sealed::announce(&dave.0, kyber, (1, 10_000), 5), cert].concat();
		relay
			.here((addr(4, 1), 99), Some(5), &bytes, &both, 1000)
			.unwrap();
		let points = subname::point(&label(0), &other);
		assert!(relay.orders.contains_key(&points) && relay.orders.len() == 4);
	}

	#[test]
	fn relay_refused_by_wallet() {
		// A wallet that will not take what was passed on to it, as what it
		// cannot open, says so: it is kept no more, whoever gave it is
		// told that it was refused, and no answer is waited on for it.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at) = (addr(1, 1), addr(2, 1));
		hold(&mut relay, &bob, bob_at, 1);
		let sent = nth(&sent_to(&bob), 77);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		relay.offered(alice_at, (bob.2, id, len), 1000);
		assert_eq!(
			relay.came(alice_at, &id, sent, 1000),
			[Act::Offer(bob_at, bob.2, id, len)]
		);
		// (Not of another than it was passed on to.)
		assert_eq!(relay.noticed(alice_at, &id, Notice::Refused), None);
		assert_eq!(
			relay.noticed(bob_at, &id, Notice::Refused),
			Some(Act::Notice(alice_at, id, Notice::Refused))
		);
		assert_eq!(relay.held(), 0);
		assert!(!relay.routes.contains_key(&id));
		// And down a way, likewise.
		let mut relay = Relay::new(10);
		let way = (addr(2, 1), 7);
		let kyber = bob.1.public_key().try_into().unwrap();
		let bytes = sealed::announce(&bob.0, kyber, (1, 10_000), 5);
		relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
		let sent = sent_to(&bob);
		let id = sealed::sealed_id(&sent);
		assert!(matches!(
			relay.give((addr(1, 1), 3), sent, 1000)[..],
			[Act::Say(..)]
		));
		let refused = relay.came_down(way, &id, Notice::Refused);
		assert!(matches!(refused, Some(Act::Say(..))));
		assert_eq!(relay.held(), 0);
	}

	#[test]
	fn relay_given_again_down_a_way_goes_where_the_wallet_is() {
		// Alice gives a message for Bob down her way, and it is passed down
		// Bob's: which Bob gave up before it came, and took another. Alice,
		// hearing nothing, gives it again: it goes down Bob's new way. Given
		// again while it is on its way there, nothing more is done of it;
		// and given by Mallory, it is refused.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let kyber = bob.1.public_key().try_into().unwrap();
		let (old, new) = ((addr(2, 1), 7), (addr(3, 1), 8));
		let (alice, mallory) = ((addr(1, 1), 3), (addr(9, 1), 4));
		let bytes = sealed::announce(&bob.0, kyber, (1, 10_000), 5);
		relay.here(old, Some(5), &bytes, &none, 1000).unwrap();
		let sent = sent_to(&bob);
		let id = sealed::sealed_id(&sent);
		let down = |acts: &[Act]| match acts {
			[Act::Say(way, said)] if said[0] == way::TAKE => Some(*way),
			_ => None,
		};
		assert_eq!(down(&relay.give(alice, sent.clone(), 1000)), Some(old));
		relay.ways_gone(|way| *way == old);
		relay.here(new, Some(5), &bytes, &none, 2000).unwrap();
		assert_eq!(down(&relay.give(alice, sent.clone(), 3000)), Some(new));
		assert_eq!(relay.give(alice, sent.clone(), 4000), []);
		assert_eq!(
			relay.give(mallory, sent.clone(), 4000),
			[super::notice(
				Where::Way(mallory.0, mallory.1),
				&id,
				Notice::Refused
			)]
		);
		assert_eq!(relay.held(), 1);
		// Bob says that it came: Alice is told.
		assert_eq!(
			relay.came_down(new, &id, Notice::Taken),
			Some(super::notice(
				Where::Way(alice.0, alice.1),
				&id,
				Notice::Passed
			))
		);
	}

	#[test]
	fn relay_room() {
		// No more sessions than the relay holds, nor of one host: but none
		// keeps its place by coming first. Of a relay full of hosts of one
		// each, another host's wallet is asked for, and takes the place of
		// the session whose number was held longest ([`crate::shares`]).
		let mut relay = Relay::new(2);
		hold(&mut relay, &wallet(1), addr(1, 1), 1);
		hold(&mut relay, &wallet(2), addr(2, 1), 1);
		let carol = wallet(3);
		let bytes = announced(&carol, 1);
		let hash = sealed::announce_hash(&bytes);
		let asked = relay.said(addr(3, 1), (carol.2, 1, hash), 1000);
		assert_eq!(
			asked,
			(0, Some(Act::Fetch(addr(3, 1), Object::Announce, hash)))
		);
		let heard = relay.announced(addr(3, 1), &hash, bytes, &none, 1000);
		assert_eq!(
			(heard, relay.sessions(), relay.evicted()),
			(Heard::Held, 2, 1)
		);
		assert!(relay.session(&carol.2).is_some());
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
	fn relay_replayed_message_keeps_its_answer_route() {
		// A message that was passed on and taken, offered again by
		// another that has its bytes, takes not its answer from whoever
		// first gave it: Bob's answer goes back to Alice, and not to
		// Carol, who offered it again.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at, carol_at) = (addr(1, 1), addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		let bobs = announced(&bob, 1);
		let said = sealed::Announced::read(&bobs, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let sent = sealed::seal(&said, reply.public_key(), KIND_SLATE, b"slate", &[1; 32]).unwrap();
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		relay.offered(alice_at, (bob.2, id, len), 1000);
		relay.came(alice_at, &id, sent.clone(), 1000);
		assert_eq!(
			relay.noticed(bob_at, &id, Notice::Taken),
			Some(Act::Notice(alice_at, id, Notice::Passed))
		);
		// Carol, who saw it go by, offers it again.
		relay.offered(carol_at, (bob.2, id, len), 1500);
		relay.came(carol_at, &id, sent.clone(), 1500);
		// Bob answers.
		let opened = sealed::open(&bob.1, &bob.2, &sent).unwrap();
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"answer", &[2; 32])
				.unwrap();
		let (answer_id, answer_len) = (sealed::sealed_id(&answer), answer.len() as u32);
		relay.offered(bob_at, (id, answer_id, answer_len), 2000);
		let passed = relay.came(bob_at, &answer_id, answer, 2000);
		assert_eq!(
			passed,
			[Act::Offer(alice_at, id, answer_id, answer_len)],
			"the answer went to whoever offered the message again, not to Alice"
		);
	}

	#[test]
	fn relay_message_given_again_down_a_way_keeps_its_answer_route() {
		// So also of one given again down a way, and not offered: Mallory,
		// who saw it go by, gives it down a way she opened, after Bob took
		// it of Alice. Bob's answer goes back to Alice, and not down
		// Mallory's way.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at, mallory) = (addr(1, 1), addr(2, 1), (addr(9, 1), 7));
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		relay.offered(alice_at, (bob.2, id, len), 1000);
		relay.came(alice_at, &id, sent.clone(), 1000);
		assert_eq!(
			relay.noticed(bob_at, &id, Notice::Taken),
			Some(Act::Notice(alice_at, id, Notice::Passed))
		);
		// Given again down Mallory's way.
		relay.give(mallory, sent.clone(), 1500);
		// Bob answers.
		let opened = sealed::open(&bob.1, &bob.2, &sent).unwrap();
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"answer", &[2; 32])
				.unwrap();
		let (answer_id, answer_len) = (sealed::sealed_id(&answer), answer.len() as u32);
		relay.offered(bob_at, (id, answer_id, answer_len), 2000);
		let passed = relay.came(bob_at, &answer_id, answer, 2000);
		assert_eq!(
			passed,
			[Act::Offer(alice_at, id, answer_id, answer_len)],
			"the answer went down the way of whoever gave the message again, not to Alice"
		);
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
		// is refused, and another is not. Of a wallet that takes none of
		// what is given for it, room is made of what is kept for it: so
		// that whoever gives it what it does not take does not keep others
		// from giving it what it does.
		let mut relay = Relay::new(10);
		let (bob, carol) = (wallet(2), wallet(3));
		let (bob_at, carol_at) = (addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let (for_bob, for_carol) = (sent_to(&bob), sent_to(&carol));
		let ways = [(addr(9, 1), 7), (addr(9, 1), 8), (addr(9, 1), 9)];
		let passed = |acts: &[Act]| matches!(acts, [Act::Offer(..)]);
		// Of one giver: half for Bob, half for Carol. What is passed on is
		// held for whom it was passed on to, and is of the giver's share no
		// more: so the giver is held to what is kept for each wallet, and
		// not to its own share, by what it gave that was passed on.
		for count in 0..EACH_GIVER as u32 {
			let of = [&for_bob, &for_carol][count as usize % 2];
			let acts = relay.give(ways[0], nth(of, count), 1000);
			assert!(passed(&acts), "{}", count);
		}
		let more = nth(&for_bob, 1000);
		assert_eq!(relay.held(), EACH_GIVER);
		let first = Where::Way(ways[0].0, ways[0].1);
		assert_eq!(relay.gave.get(&first), None);
		// Another giver is not refused, until as many are kept for Bob as
		// may be: and then room is made for it of them, the oldest of the
		// giver that has the most, this one's counted with them. One that
		// gives more has its own let go first.
		for count in 0..(EACH_FOR - EACH_GIVER / 2) as u32 {
			let acts = relay.give(
				ways[1],
				nth(&for_bob, 2000 + count),
				1001 + u64::from(count),
			);
			assert!(passed(&acts), "{}", count);
		}
		assert_eq!(relay.held_for.get(&bob.2), Some(&EACH_FOR));
		let id = |count: u32| sealed::sealed_id(&nth(&for_bob, count));
		assert!(passed(&relay.give(ways[1], more.clone(), 2000)));
		assert!(!relay.held.contains_key(&id(2000)) && relay.held.contains_key(&id(0)));
		// One that has none kept, where those that have are as many: the
		// oldest of them is let go, whoever's.
		let of_first = |relay: &Relay| {
			relay
				.held
				.values()
				.filter(|held| held.from == first)
				.count()
		};
		assert_eq!(of_first(&relay), EACH_GIVER);
		assert!(passed(&relay.give(ways[2], nth(&for_bob, 4000), 2000)));
		assert_eq!(of_first(&relay), EACH_GIVER - 1);
		let offered = relay.offered(addr(4, 1), (bob.2, [8; 32], more.len() as u32), 2000);
		assert_eq!(
			offered,
			Some(Act::Fetch(addr(4, 1), Object::Sealed, [8; 32]))
		);
		assert_eq!(relay.held_for.get(&bob.2), Some(&EACH_FOR));
		assert!(passed(&relay.give(ways[2], nth(&for_carol, 3000), 2000)));
		// One of Bob's taken: room for one more for him, and none let go.
		assert!(relay.noticed(bob_at, &id(2031), Notice::Taken).is_some());
		let before = relay.evicted();
		assert!(passed(&relay.give(ways[2], nth(&for_bob, 4001), 2000)));
		assert_eq!(relay.evicted(), before);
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
	fn relay_junk_of_one_giver_keeps_wallet_from_being_paid() {
		// Whoever knows a wallet's id gives, of one host, as many messages
		// for it as may be kept for one wallet: such as it cannot open, and
		// so never says it took. Then one who would pay it, of another
		// host, gives a true message for it: which ought to be passed on,
		// and not refused for the room that the junk of the other holds.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let for_bob = sent_to(&bob);
		let (attacker, payer) = ((addr(9, 1), 7), (addr(8, 1), 1));
		let passed = |acts: &[Act]| matches!(acts, [Act::Offer(..)]);
		// (Its last bytes changed, a message is not opened by Bob's key.)
		for count in 0..EACH_FOR as u32 {
			let junk = nth(&for_bob, 5000 + count);
			let key = &bob.1;
			assert!(sealed::open(key, &bob.2, &junk).is_none(), "{}", count);
			assert!(passed(&relay.give(attacker, junk, 1000)), "{}", count);
		}
		// The payer's ought to be offered on to Bob: else it is refused,
		// and so is every other, until the junk runs out of its time; and
		// then it is given anew.
		let acts = relay.give(payer, for_bob.clone(), 1000);
		assert!(
			passed(&acts),
			"a true payment refused for junk of one giver: {:?}",
			acts
		);
	}

	#[test]
	fn relay_offers_never_sent_keep_wallet_from_being_paid() {
		// Whoever knows a wallet's id offers, of one host, as many messages
		// for it as may be kept for one wallet: and never sends one of them
		// when it is asked. Nothing comes to the wallet, so it has nothing
		// to say it took, or could not open; yet each is counted to it
		// while it is coming. One who would pay it, of another host, ought
		// not to be refused for that.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		hold(&mut relay, &bob, addr(2, 1), 1);
		let len = sent_to(&bob).len() as u32;
		for count in 0..EACH_FOR as u16 {
			let (from, id) = (addr(9, count), sealed::sealed_id(&count.to_le_bytes()));
			assert_eq!(
				relay.offered(from, (bob.2, id, len), 1000),
				Some(Act::Fetch(from, Object::Sealed, id))
			);
		}
		let payer = addr(8, 1);
		let offered = relay.offered(payer, (bob.2, [8; 32], len), 1000);
		assert_eq!(
			offered,
			Some(Act::Fetch(payer, Object::Sealed, [8; 32])),
			"a true payment refused for offers that were never sent"
		);
	}

	#[test]
	fn relay_junk_of_many_ways_keeps_wallet_from_being_paid() {
		// As many messages for a wallet as may be kept for it, that it
		// cannot open: but each given along a way of its own, as ways cost
		// little. No giver has more than one of them, so to let go of the
		// one whose giver has the most is to let go of none: and one who
		// would pay it ought still to be passed on.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		hold(&mut relay, &bob, addr(2, 1), 1);
		let for_bob = sent_to(&bob);
		let passed = |acts: &[Act]| matches!(acts, [Act::Offer(..)]);
		for count in 0..EACH_FOR as u32 {
			let junk = nth(&for_bob, 5000 + count);
			let way = (addr(9, 1), u64::from(count));
			assert!(passed(&relay.give(way, junk, 1000)), "{}", count);
		}
		let acts = relay.give((addr(8, 1), 1), for_bob.clone(), 1000);
		assert!(
			passed(&acts),
			"a true payment refused for junk of many ways, one each: {:?}",
			acts
		);
	}

	#[test]
	fn relay_junk_answers_keep_answer_from_payer() {
		// The other way: what is kept for the message that an answer
		// answers is held to the same share as what is kept for a wallet.
		// Whoever knows the id of a message that was passed on gives as
		// many answers to it as may be kept, forged, which the payer never
		// says it took: and the true answer of the wallet paid ought not to
		// be refused for them.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (alice_at, bob_at) = (addr(1, 1), addr(2, 1));
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len), 1000),
			Some(Act::Fetch(alice_at, Object::Sealed, id))
		);
		assert_eq!(
			relay.came(alice_at, &id, sent, 1000),
			[Act::Offer(bob_at, bob.2, id, len)]
		);
		assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
		// Forged answers, of another host: each passed back to Alice.
		let attacker = addr(9, 1);
		let answer_len = sealed::ANSWER_OVERHEAD as u32;
		for count in 0..EACH_FOR as u32 {
			let mut junk = [&[1u8][..], &id].concat();
			junk.resize(sealed::ANSWER_OVERHEAD - 4, 0);
			junk.extend_from_slice(&count.to_le_bytes());
			assert_eq!(sealed::sealed_answers(&junk), Some(id));
			let junk_id = sealed::sealed_id(&junk);
			assert_eq!(
				relay.offered(attacker, (id, junk_id, answer_len), 1000),
				Some(Act::Fetch(attacker, Object::Sealed, junk_id))
			);
			let acts = relay.came(attacker, &junk_id, junk, 1000);
			assert!(
				matches!(acts[..], [Act::Offer(at, ..)] if at == alice_at),
				"{}",
				count
			);
		}
		// Bob's true answer.
		let offered = relay.offered(bob_at, (id, [7; 32], answer_len), 1000);
		assert_eq!(
			offered,
			Some(Act::Fetch(bob_at, Object::Sealed, [7; 32])),
			"the true answer refused for forged answers to the same message"
		);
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
		// Others are made room for, of Carol's, the oldest first: and once
		// none has more than one, of whoever's goes first, by turns: what is
		// coming yet, before what was passed on.
		let len = for_bob.len() as u32;
		for host in 4..8u8 {
			let (from, id) = (addr(host, 1), [host; 32]);
			let offered = relay.offered(from, (bob.2, id, len), 2000);
			assert_eq!(offered, Some(Act::Fetch(from, Object::Sealed, id)));
			let gone = sealed::sealed_id(&nth(&for_carol, u32::from(host) - 4));
			assert!(!relay.held.contains_key(&gone), "{}", host);
		}
		let offered = relay.offered(addr(20, 1), (bob.2, [20; 32], len), 2000);
		assert_eq!(
			offered,
			Some(Act::Fetch(addr(20, 1), Object::Sealed, [20; 32]))
		);
		assert!(!relay.held.contains_key(&[4; 32]));
		assert_eq!(relay.held(), 6);
		// Bob's was not let go, nor is whom it came of forgotten.
		let id = sealed::sealed_id(&bobs);
		assert!(relay.held.contains_key(&id) && relay.routes.contains_key(&id));
		assert_eq!(relay.keeps.len(), relay.held());
		relay.tick(2000 + KEPT);
		assert!(relay.keeps.is_empty());
	}

	#[test]
	fn relay_full_of_one_message_each_for_many_wallets_keeps_another_from_being_paid() {
		// One that has many ways, as ways cost little, holds a wallet at
		// the end of each, and gives each of them one message, which none
		// of them says that it took: as many as the relay keeps in all.
		// Each is held for another wallet, so none holds more than one.
		// Then one who would pay Bob, who has nothing waiting here, gives
		// a true message for him: which ought to be passed down his way,
		// and not refused for the room that the others hold, for as long
		// as they are given anew.
		let mut relay = Relay::with(super::Limits {
			held: 4,
			..super::Limits::default()
		});
		let here = |relay: &mut Relay, seed: u8, way: (SocketAddr, u64)| {
			let w = wallet(seed);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
			assert_eq!(
				relay.session(&w.2).map(|s| s.at),
				Some(Where::Way(way.0, way.1))
			);
			w
		};
		let down = |acts: &[Act]| match acts {
			[Act::Say(way, said)] if said[0] == way::TAKE => Some(*way),
			_ => None,
		};
		// (Mallory's wallets, and what is given for each, down a way of
		// its own.)
		for n in 0..4u8 {
			let (at, giver) = ((addr(9, 1), u64::from(n)), (addr(9, 2), u64::from(n)));
			let mallorys = here(&mut relay, 11 + n, at);
			let acts = relay.give(giver, sent_to(&mallorys), 1000 + u64::from(n));
			assert_eq!(down(&acts), Some(at), "{}", n);
		}
		assert_eq!(relay.held(), 4);
		assert_eq!(relay.keeps.heaviest().map(|(_, weight, _)| weight), Some(1));
		// Bob, and Alice who pays him: long after those were passed on,
		// and before they are kept no more.
		let (bob_way, alice) = ((addr(2, 1), 7), (addr(1, 1), 3));
		let bob = here(&mut relay, 2, bob_way);
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!(now < 1000 + KEPT);
		let acts = relay.give(alice, sent_to(&bob), now);
		assert_eq!(
			down(&acts),
			Some(bob_way),
			"a true payment refused for messages held one each for wallets that never take them: {:?}",
			acts
		);
	}

	/// Has the relay hold the wallet of the seed `seed` at the end of the
	/// way `way`, as one that says along it that it is here: the wallet.
	fn here_down(
		relay: &mut Relay,
		seed: u8,
		way: (SocketAddr, u64),
	) -> (slhdsa::SecretKey, mlkem::SecretKey, Digest) {
		let w = wallet(seed);
		let kyber = w.1.public_key().try_into().unwrap();
		let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
		relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
		assert_eq!(
			relay.session(&w.2).map(|held| held.at),
			Some(Where::Way(way.0, way.1))
		);
		w
	}

	/// The way that `acts` pass a message down, to be taken: where that
	/// is all that they do.
	fn passed_down(acts: &[Act]) -> Option<(SocketAddr, u64)> {
		match acts {
			[Act::Say(way, said)] if said[0] == way::TAKE => Some(*way),
			_ => None,
		}
	}

	/// A sealed message for `w`, as another that pays it sends: sealed
	/// by the chance `chance`, so that each is another message.
	fn sent_by(w: &(slhdsa::SecretKey, mlkem::SecretKey, Digest), chance: u8) -> Vec<u8> {
		let bytes = announced(w, 1);
		let said = sealed::Announced::read(&bytes, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		sealed::seal(
			&said,
			reply.public_key(),
			KIND_SLATE,
			b"slate",
			&[chance; 32],
		)
		.unwrap()
	}

	#[test]
	fn relay_full_of_messages_for_wallets_whose_ways_are_gone_keeps_another_from_being_paid() {
		// The same, of one that holds but one wallet at a time. Mallory
		// holds a wallet at the end of a way, has it given a message, which
		// it does not say that it took, and lets the way go: and then
		// another wallet, at the end of another way. What was passed down a
		// way that is gone is kept all the same, and held for that way: so
		// the relay is as full of messages held one apiece, by one that
		// never holds more than one session, nor more than a way or two.
		// To hold the sessions or the ways of one party to a number, or to
		// keep as many messages as sessions are held, does not keep it from
		// that. Bob, who was held all the while and has nothing waiting,
		// ought to be paid.
		let mut relay = Relay::with(super::Limits {
			sessions: 2,
			held: 4,
			..super::Limits::default()
		});
		let (bob_way, alice) = ((addr(2, 1), 7), (addr(1, 1), 3));
		let bob = here_down(&mut relay, 2, bob_way);
		for n in 0..relay.limits.held as u8 {
			let (at, giver) = ((addr(9, 1), u64::from(n)), (addr(9, 2), u64::from(n)));
			let mallorys = here_down(&mut relay, 11 + n, at);
			let acts = relay.give(giver, sent_to(&mallorys), 1000 + u64::from(n));
			assert_eq!(passed_down(&acts), Some(at), "{}", n);
			// (Its way is gone, and its session with it: no more than
			// Bob's is held.)
			relay.ways_gone(|way| *way == at);
			assert_eq!(relay.sessions(), 1, "{}", n);
		}
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!(now < 1000 + KEPT);
		let acts = relay.give(alice, sent_to(&bob), now);
		assert_eq!(
			passed_down(&acts),
			Some(bob_way),
			"a true payment refused for messages held one each for wallets that are gone, \
			 of one that held but one session at a time: {:?}",
			acts
		);
	}

	#[test]
	fn relay_full_of_one_message_each_keeps_no_answer_from_going_back_down_a_way() {
		// The other way. Bob took what Alice gave for him, while there was
		// room for it: and then the relay is full, of Mallory's, one for
		// each of her wallets, as before. Bob's answer goes back down
		// Alice's way there and then, and nothing is kept of it: yet room
		// is asked for it as for what is kept, and there is none, so Bob
		// is told that it was refused, and Alice waits on an answer that
		// does not come. A wallet that is paid along ways only is so kept
		// from answering, by what is held for others.
		let mut relay = Relay::with(super::Limits {
			held: 4,
			..super::Limits::default()
		});
		let (bob_way, alice) = ((addr(2, 1), 7), (addr(1, 1), 3));
		let bob = here_down(&mut relay, 2, bob_way);
		let junk = |relay: &mut Relay, n: u8, now: u64| {
			let (at, giver) = ((addr(9, 1), u64::from(n)), (addr(9, 2), u64::from(n)));
			let mallorys = here_down(relay, 11 + n, at);
			let acts = relay.give(giver, sent_to(&mallorys), now);
			assert_eq!(passed_down(&acts), Some(at), "{}", n);
		};
		for n in 0..3u8 {
			junk(&mut relay, n, 1000 + u64::from(n));
		}
		// (Long after: Alice's is the fourth, and Bob says that he took
		// it. Mallory gives one more, for the room that it leaves.)
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!(now + 1000 < 1000 + KEPT);
		let sent = sent_to(&bob);
		let id = sealed::sealed_id(&sent);
		let acts = relay.give(alice, sent.clone(), now);
		assert_eq!(passed_down(&acts), Some(bob_way));
		assert!(relay.came_down(bob_way, &id, Notice::Taken).is_some());
		junk(&mut relay, 3, now + 100);
		// Bob answers at once.
		let acts = answered(&mut relay, &bob, &sent, bob_way, now + 500);
		assert!(
			answer_to(&acts, alice),
			"an answer that goes back down a way, of which nothing is kept, refused for \
			 want of room in what is kept: {:?}",
			acts
		);
	}

	#[test]
	fn relay_full_of_offers_never_sent_one_of_each_host_keeps_another_from_being_paid() {
		// As many hosts as the relay keeps messages offer one each, for a
		// wallet that is held, and none sends its own when it is asked for.
		// Each is held for whoever offered it, while it is coming: one
		// apiece, as before, and none of them was passed on. So to let go
		// of the oldest that was passed on and not said to be taken, where
		// all is full and none holds more than one, is to let go of none
		// of these. Long after they were asked for (RESEND), and before
		// they are kept no more, one who would pay Bob gives a true
		// message for him: which ought to be passed down his way.
		let mut relay = Relay::with(super::Limits {
			sessions: 4,
			held: 4,
			..super::Limits::default()
		});
		let (bob_way, alice) = ((addr(2, 1), 7), (addr(1, 1), 3));
		let bob = here_down(&mut relay, 2, bob_way);
		let mallorys = here_down(&mut relay, 11, (addr(9, 1), 1));
		let len = sent_to(&mallorys).len() as u32;
		for n in 0..relay.limits.held as u8 {
			let (from, id) = (addr(20 + n, 1), [100 + n; 32]);
			assert_eq!(
				relay.offered(from, (mallorys.2, id, len), 1000),
				Some(Act::Fetch(from, Object::Sealed, id)),
				"{}",
				n
			);
		}
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!((1000 + RESEND..1000 + KEPT).contains(&now));
		let acts = relay.give(alice, sent_to(&bob), now);
		assert_eq!(
			passed_down(&acts),
			Some(bob_way),
			"a true payment refused for offers that were never sent, held one each for \
			 the hosts that made them: {:?}",
			acts
		);
	}

	#[test]
	fn relay_full_of_two_messages_each_keeps_wallet_that_awaits_one_from_being_paid_again() {
		// Not only a wallet that has nothing waiting. Mallory's wallets
		// are given two messages each, long since, and say of none that
		// they took it. Bob is given one by Alice, which is on its way to
		// him: and the relay is full. Carol, who would pay him too, gives
		// hers a moment after. Bob would then have two, as many as each of
		// Mallory's and no more: so no room is made, and Carol is refused,
		// though Bob takes what he is given as soon as it comes, and what
		// is held for the others has waited twenty seconds for nothing.
		// So a wallet that is paid by two at once is kept from it by half
		// as many ways as keep out one that is paid by one: and one paid
		// by many, by fewer yet.
		let mut relay = Relay::with(super::Limits {
			held: 5,
			..super::Limits::default()
		});
		for n in 0..2u8 {
			let at = (addr(9, 1), u64::from(n));
			let mallorys = here_down(&mut relay, 11 + n, at);
			for count in 0..2u8 {
				let giver = (addr(9, 2), u64::from(2 * n + count));
				let acts = relay.give(giver, sent_by(&mallorys, count), 1000);
				assert_eq!(passed_down(&acts), Some(at), "{} {}", n, count);
			}
		}
		let (bob_way, alice, carol) = ((addr(2, 1), 7), (addr(1, 1), 3), (addr(3, 1), 4));
		let bob = here_down(&mut relay, 2, bob_way);
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!(now < 1000 + KEPT);
		let acts = relay.give(alice, sent_by(&bob, 1), now);
		assert_eq!(passed_down(&acts), Some(bob_way));
		let acts = relay.give(carol, sent_by(&bob, 2), now + 100);
		assert_eq!(
			passed_down(&acts),
			Some(bob_way),
			"a second payment refused, the first being on its way, for messages held two \
			 each for wallets that never take them: {:?}",
			acts
		);
	}

	#[test]
	fn relay_answers_that_one_payer_never_takes_keep_wallet_from_answering_no_other() {
		// A share of the same store, kept the same way: what is kept of
		// one giver. An answer that goes back to an address is kept until
		// whoever it is for says that it took it, and is counted to the
		// wallet that gave it all the while. Mallory, a node at an address,
		// offers Bob as many messages as are kept of one giver, each of
		// which he takes and answers, as he answers whoever pays him: and
		// she takes none of the answers. Then Alice pays Bob along a way,
		// and his answer to her, of which nothing is kept, is refused as
		// of a giver whose share is full; and so is every answer of his,
		// for as long as Mallory's are kept, and she has them given anew.
		// Bob chose not whom he was paid by: what one payer will not take
		// ought not to keep his answers from the others.
		let mut relay = Relay::with(super::Limits {
			held_each_giver: 4,
			..super::Limits::default()
		});
		let (bob_way, alice, mallory_at) = ((addr(2, 1), 7), (addr(1, 1), 3), addr(9, 1));
		let bob = here_down(&mut relay, 2, bob_way);
		for n in 0..relay.limits.held_each_giver as u8 {
			let sent = sent_by(&bob, 10 + n);
			let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
			let now = 1000 + u64::from(n);
			assert_eq!(
				relay.offered(mallory_at, (bob.2, id, len), now),
				Some(Act::Fetch(mallory_at, Object::Sealed, id))
			);
			let acts = relay.came(mallory_at, &id, sent.clone(), now);
			assert_eq!(passed_down(&acts), Some(bob_way), "{}", n);
			assert_eq!(
				relay.came_down(bob_way, &id, Notice::Taken),
				Some(Act::Notice(mallory_at, id, Notice::Passed))
			);
			// (His answer is offered to her: and she never asks for it.)
			let acts = answered(&mut relay, &bob, &sent, bob_way, now);
			assert!(
				matches!(acts[..], [Act::Offer(at, ..)] if at == mallory_at),
				"{}",
				n
			);
		}
		let now = 1000 + 2 * super::IN_FLIGHT;
		assert!(now < 1000 + KEPT);
		let sent = sent_by(&bob, 1);
		let id = sealed::sealed_id(&sent);
		let acts = relay.give(alice, sent.clone(), now);
		assert_eq!(passed_down(&acts), Some(bob_way));
		assert!(relay.came_down(bob_way, &id, Notice::Taken).is_some());
		let acts = answered(&mut relay, &bob, &sent, bob_way, now + 500);
		assert!(
			answer_to(&acts, alice),
			"a wallet's answer to one payer refused for its answers that another never \
			 took: {:?}",
			acts
		);
	}

	#[test]
	fn relay_asking_for_what_never_comes_of_a_few_hosts_asks_all_the_same_of_one_that_has_none() {
		// And of what is asked for: the announcements of wallets said to
		// be at an address. As many are asked for in all as so many hosts
		// may have asked of them, a share each: and where that many are
		// being asked for, no room is made at all, of whoever has the
		// most or of any. A few hosts say that wallets are there, as many
		// as their shares, and never send what they announced: each is
		// kept a long while (KEPT), and said anew. Alice's node, of which
		// nothing is asked, then says that she is there: long after those
		// ought to have come (ASK_LATE). Her announcement ought to be
		// asked for, and she held; else no wallet at an address is held
		// here, or held of a later announcement, for as long as those few
		// go on.
		let mut relay = Relay::with(super::Limits {
			asked: 4,
			asked_each: 2,
			..super::Limits::default()
		});
		for n in 0..4u8 {
			let from = addr(20 + n / 2, 1);
			let (id, hash) = ([100 + n; 32], [200 + n; 32]);
			let (_, asked) = relay.said(from, (id, 1, hash), 1000);
			assert_eq!(
				asked,
				Some(Act::Fetch(from, Object::Announce, hash)),
				"{}",
				n
			);
		}
		let (alice, at) = (wallet(1), addr(1, 1));
		let bytes = announced(&alice, 1);
		let hash = sealed::announce_hash(&bytes);
		let now = 1000 + 2 * super::ASK_LATE;
		assert!(now < 1000 + KEPT);
		// (Nothing came meanwhile.)
		relay.tick(now);
		let (_, asked) = relay.said(at, (alice.2, 1, hash), now);
		assert_eq!(
			asked,
			Some(Act::Fetch(at, Object::Announce, hash)),
			"a wallet's announcement not asked for, for those that two hosts said they had \
			 and never sent"
		);
		assert_eq!(relay.announced(at, &hash, bytes, &none, now), Heard::Held);
		assert!(relay.session(&alice.2).is_some());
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
		// Whom a message came of is remembered for no more messages for one
		// wallet than its share: past which one of that wallet's own is
		// forgotten, and not another wallet's, though it is older. Of the
		// wallet's own, those whose giver was not told go first; then of
		// the giver that has the most, the oldest.
		let mut relay = Relay::new(10);
		let (bob, carol) = (wallet(2), wallet(3));
		let (bob_at, carol_at) = (addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let (for_bob, for_carol) = (sent_to(&bob), sent_to(&carol));
		// Given at `at`, and taken at once (if `taken`): so that nothing is
		// kept but whom it came of.
		let given = |relay: &mut Relay, way: (SocketAddr, u64), bytes: Vec<u8>, at: u64| {
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give(way, bytes, at);
			let Some(Act::Offer(by, ..)) = acts.first().cloned() else {
				panic!("{:?}", acts);
			};
			(id, by)
		};
		let taken = |relay: &mut Relay, (id, by): (Digest, SocketAddr)| {
			assert!(relay.noticed(by, &id, Notice::Taken).is_some());
			id
		};
		let carols = given(&mut relay, (addr(8, 1), 1), for_carol.clone(), 1000);
		let carols = taken(&mut relay, carols);
		let each = super::ROUTES_EACH as u32;
		let way = (addr(9, 1), 0);
		let ids: Vec<Digest> = (0..each)
			.map(|count| {
				let at = 1001 + u64::from(count);
				let id = given(&mut relay, way, nth(&for_bob, count), at);
				taken(&mut relay, id)
			})
			.collect();
		assert_eq!(relay.routes.len(), super::ROUTES_EACH + 1);
		// One more for Bob, of another giver: of Bob's, the oldest of the
		// giver that has the most goes, and not Carol's, though it is older.
		let other = given(&mut relay, (addr(7, 1), 2), nth(&for_bob, 9999), 5000);
		let other = taken(&mut relay, other);
		assert_eq!(relay.routes.len(), super::ROUTES_EACH + 1);
		assert!(relay.routes.contains_key(&carols) && relay.routes.contains_key(&other));
		assert!(!relay.routes.contains_key(&ids[0]));
		assert!(relay.routes.contains_key(&ids[1]));
		// One more, that Bob does not say he took: the same.
		let (again, _) = given(&mut relay, (addr(7, 1), 2), nth(&for_bob, 9998), 5001);
		assert!(relay.routes.contains_key(&again));
		assert!(!relay.routes.contains_key(&ids[1]));
		// One more, of another, once that is no longer on its way: the one
		// whose giver was not told goes first, though it is the newest.
		let late = 5001 + super::IN_FLIGHT;
		let last = given(&mut relay, (addr(6, 1), 3), nth(&for_bob, 9997), late);
		taken(&mut relay, last);
		assert!(!relay.routes.contains_key(&again));
		assert!(relay.routes.contains_key(&ids[2]) && relay.routes.contains_key(&other));
		assert_eq!(relay.routes.len(), super::ROUTES_EACH + 1);
		// Long after, all are forgotten.
		relay.tick(late + super::ROUTED);
		assert!(relay.routes.is_empty() && relay.shares.is_empty());
		assert!(relay.most_held.is_empty() && relay.back_down.is_empty());
	}

	/// A relay that remembers four routes in all, and four for one wallet;
	/// and so holds two sessions ([`super::Limits::fitted`]).
	fn four_routes() -> Relay {
		Relay::with(super::Limits {
			sessions: 2,
			routes: 4,
			routes_each: 4,
			..super::Limits::default()
		})
	}

	#[test]
	fn relay_routes_full_spares_who_has_least() {
		// Where as many routes are remembered as may be, the one let go is
		// of the wallet that has the most: so that one who gives many, down
		// many ways, to a wallet of their own, does not have the routes of
		// everybody else forgotten, and Alice's answer goes back to her all
		// the same. (Of that wallet's, the giver that has the most loses
		// first.)
		let mut relay = four_routes();
		let (bob, mallory) = (wallet(2), wallet(9));
		let (bob_at, mallory_at) = (addr(2, 1), addr(9, 9));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &mallory, mallory_at, 1);
		let given = |relay: &mut Relay, way: (SocketAddr, u64), sent: &[u8], count: u32| {
			let bytes = nth(sent, count);
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give(way, bytes, 1000 + u64::from(count));
			assert!(matches!(acts[..], [Act::Offer(..)]), "{}", count);
			let by = match relay.held.get(&id).and_then(|held| held.passed) {
				Some(Where::Addr(by)) => by,
				other => panic!("{:?}", other),
			};
			assert!(relay.noticed(by, &id, Notice::Taken).is_some());
			id
		};
		// Alice gives one, the first of all.
		let alices = given(&mut relay, (addr(1, 1), 0), &sent_to(&bob), 0);
		// Mallory gives two down each of two ways, to her own wallet: five
		// in all, one more than are remembered.
		let mut count = 1;
		let mut mallorys = Vec::new();
		for circuit in 1..=2 {
			for _ in 0..2 {
				let way = (addr(9, 1), circuit);
				mallorys.push(given(&mut relay, way, &sent_to(&mallory), count));
				count += 1;
			}
		}
		assert_eq!(relay.routes.len(), 4);
		assert!(!relay.routes.contains_key(&mallorys[0]));
		let (from, answer) = (addr(5, 1), sealed::sealed_id(b"answer"));
		let len = sealed::ANSWER_OVERHEAD as u32;
		assert_ne!(
			relay.offered(from, (alices, answer, len), 5000),
			Some(Act::Notice(from, answer, Notice::Offline)),
			"Alice's route was let go for Mallory's, though Mallory had the most"
		);
	}

	#[test]
	fn relay_routes_full_spares_one_of_many_ways_of_one() {
		// Mallory gives but one message down each of many ways, to a wallet
		// of her own: so that no giver has more routes than Alice has, and
		// the one that has the most is any of them. Where as many routes are
		// remembered as may be, one more of a way that would then have as
		// many as Alice is no reason to forget hers, whichever of those that
		// have one is taken to be the most, or the oldest: no room is made
		// for it of another wallet that has no more. And no more routes are
		// remembered than may be.
		let mut relay = four_routes();
		let (bob, mallory) = (wallet(2), wallet(9));
		let (bob_at, mallory_at) = (addr(2, 1), addr(9, 9));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &mallory, mallory_at, 1);
		let given = |relay: &mut Relay, way: (SocketAddr, u64), sent: &[u8], count: u32| {
			let bytes = nth(sent, count);
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give(way, bytes, 1000 + u64::from(count));
			if let [Act::Offer(by, ..)] = acts[..] {
				relay.noticed(by, &id, Notice::Taken);
			}
			id
		};
		// Alice gives one, the first of all, down a way that is of a later
		// address than Mallory's.
		let alices = given(&mut relay, (addr(200, 1), 0), &sent_to(&bob), 0);
		// Mallory gives one down each of three ways: as many as are
		// remembered. Then one down a fourth.
		for circuit in 1..=3 {
			given(
				&mut relay,
				(addr(9, 1), circuit),
				&sent_to(&mallory),
				circuit as u32,
			);
		}
		assert_eq!(relay.routes.len(), 4);
		given(&mut relay, (addr(9, 1), 4), &sent_to(&mallory), 4);
		let (from, answer) = (addr(5, 1), sealed::sealed_id(b"answer"));
		let len = sealed::ANSWER_OVERHEAD as u32;
		assert_ne!(
			relay.offered(from, (alices, answer, len), 5000),
			Some(Act::Notice(from, answer, Notice::Offline)),
			"Alice's route was let go for one more of Mallory's ways, though none had more than she"
		);
		assert!(relay.routes.len() <= 4, "{}", relay.routes.len());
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
	fn relay_full_of_ways_that_hold_one_each_serves_a_wallet_that_has_none() {
		// Ways cost little, and ids nothing: so a crowd holds one session
		// of a made-up wallet at the end of each of as many ways as the
		// relay holds sessions, all through one relay before this one, and
		// says that each is there yet, for as long as it likes. No way has
		// more than one: and a wallet that has none, which comes along a
		// way through another relay, is to be held all the same, as one
		// that has little is. Else whoever fills the relay so keeps every
		// wallet that is not yet held there from being reached at it.
		let mut relay = Relay::new(3);
		let here = |relay: &mut Relay, seed: u8, way: (SocketAddr, u64), now: u64| {
			let w = wallet(seed);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			relay.here(way, Some(5), &bytes, &none, now).unwrap();
			w.2
		};
		let crowd: Vec<(Digest, (SocketAddr, u64))> = (1..=3u8)
			.map(|n| {
				let way = (addr(9, 1), u64::from(n));
				(here(&mut relay, 10 + n, way, 1000), way)
			})
			.collect();
		assert_eq!(relay.sessions(), 3);
		// (The crowd says that it is there yet: none of its is forgotten.)
		for (id, way) in &crowd {
			relay.still(*way, id, 1, 60_000);
		}
		relay.tick(60_000);
		assert_eq!(relay.sessions(), 3);
		let alice = here(&mut relay, 1, (addr(8, 1), 1), 61_000);
		assert!(
			relay.session(&alice).is_some(),
			"a wallet that has no session is refused by a relay full of ways that hold one each"
		);
		// (Nor are more held for it than the relay holds.)
		assert!(relay.sessions() <= 3);
	}

	#[test]
	fn relay_full_of_ways_that_hold_one_each_serves_a_wallet_said_from_an_address() {
		// The same crowd, one session at the end of each of as many ways as
		// the relay holds sessions. A wallet that has none is said to be
		// there by a node at an address, and not along a way: as wallets
		// are while no relays are named, and while a change from that
		// lasts. Room is looked for in the same manner for both: so its
		// announcement is to be asked for, and held when it comes, as one
		// that has little is served.
		let mut relay = Relay::new(3);
		for n in 1..=3u8 {
			let w = wallet(10 + n);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			let way = (addr(9, 1), u64::from(n));
			relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
		}
		assert_eq!(relay.sessions(), 3);
		let (alice, at) = (wallet(1), addr(1, 1));
		let bytes = announced(&alice, 1);
		let hash = sealed::announce_hash(&bytes);
		let (_, asked) = relay.said(at, (alice.2, 1, hash), 2000);
		let heard = relay.announced(at, &hash, bytes, &none, 2000);
		assert!(
			asked.is_some() && heard == Heard::Held && relay.session(&alice.2).is_some(),
			"a wallet said from an address is refused by a relay full of ways that hold one each: asked {:?}, {:?}",
			asked,
			heard
		);
		assert!(relay.sessions() <= 3);
	}

	#[test]
	fn relay_full_of_ways_through_every_relay_before_it_serves_a_wallet_through_one_of_them() {
		// The crowd again, one session at the end of each way: but its ways
		// come through every relay that is before this one, as many through
		// each, which costs it no more than to come through one. A wallet
		// that has none comes through one of them, as it must. So the relay
		// before it has as many as any other has, of the crowd's: and were
		// sessions counted by the relay that they come through, and not by
		// the way, the wallet would be served no better than it is. It is to
		// be held all the same.
		let mut relay = Relay::new(3);
		let here = |relay: &mut Relay, seed: u8, way: (SocketAddr, u64), now: u64| {
			let w = wallet(seed);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			relay.here(way, Some(5), &bytes, &none, now).unwrap();
			w.2
		};
		let crowd: Vec<(Digest, (SocketAddr, u64))> = (1..=3u8)
			.map(|n| {
				let way = (addr(6 + n, 1), 1);
				(here(&mut relay, 10 + n, way, 1000), way)
			})
			.collect();
		assert_eq!(relay.sessions(), 3);
		for (id, way) in &crowd {
			relay.still(*way, id, 1, 60_000);
		}
		relay.tick(60_000);
		assert_eq!(relay.sessions(), 3);
		// (Through the relay that one of the crowd's comes through.)
		let alice = here(&mut relay, 1, (addr(8, 1), 2), 61_000);
		assert!(
			relay.session(&alice).is_some(),
			"a wallet that has no session is refused, the crowd's ways coming through the relay that its own does"
		);
		assert!(relay.sessions() <= 3);
	}

	#[test]
	fn relay_full_holds_the_name_of_a_wallet_that_it_holds_where_others_have_more() {
		// A relay holds as many sessions as it may: two at the end of each
		// of two ways, of whoever has them, and Alice's own at the end of
		// hers. Alice is reached by pay@shop as well, and says so along her
		// way: as when the name was given her after she was held, or its
		// session was let go and she says it anew. A name beside a wallet's
		// own session is counted as no more of its way's ([`Relay::room`]):
		// so her way would then have one, where each of the others has
		// two, and there is to be room for it, of theirs. Else whoever fills
		// a relay with two at the end of each way, or one, keeps every
		// wallet that is held there from being reached by its names.
		let mut relay = Relay::new(5);
		let (alice, carol) = (wallet(1), wallet(3));
		let shop = Name::new("shop").unwrap();
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let point = subname::point(&Name::new("pay").unwrap(), &shop);
		for n in 0..4u8 {
			let w = wallet(10 + n);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			let way = (addr(9, 1), u64::from(n / 2));
			relay.here(way, Some(5), &bytes, &values, 1000).unwrap();
		}
		let way = (addr(8, 1), 1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let own = sealed::announce(&alice.0, kyber, (1, 10_000), 5);
		relay.here(way, Some(5), &own, &values, 2000).unwrap();
		assert!(relay.session(&alice.2).is_some());
		assert_eq!(relay.sessions(), 5);
		let named = pay_at_shop(&carol, &alice, 5, (1, 1 + subname::HOLDS));
		relay.here(way, Some(5), &named, &values, 3000).unwrap();
		assert!(
			relay.session(&point).is_some(),
			"the name of a wallet that is held is refused by a relay that is full, though every other way has more than hers would"
		);
		// (And not in the place of her own, which was heard latest of all.)
		assert!(relay.session(&alice.2).is_some());
		assert!(relay.sessions() <= 5);
	}

	#[test]
	fn relay_session_is_not_held_past_the_time_that_what_it_announced_holds_until() {
		// What a wallet announces holds until a time that it says, and is
		// not held if that is past when it comes. A wallet announces anew
		// long before ([`crate::online::RENEW`]): so one that goes on saying
		// that it is there yet, with what ran out, is no wallet that can be
		// paid, and what is given for it to whoever asks is of no use to
		// them. It is to be let go then: else one signature holds a place
		// here for good, for as long as a few bytes are said every so
		// often; along a way, or from an address.
		let mut relay = Relay::new(10);
		let (alice, bob) = (wallet(1), wallet(2));
		let (way, at) = ((addr(9, 1), 7), addr(2, 1));
		let until = 150;
		let kyber = alice.1.public_key().try_into().unwrap();
		let alices = sealed::announce(&alice.0, kyber, (1, until), 5);
		relay.here(way, Some(5), &alices, &none, 1000).unwrap();
		let kyber = bob.1.public_key().try_into().unwrap();
		let bobs = sealed::announce(&bob.0, kyber, (1, until), 0);
		let hash = sealed::announce_hash(&bobs);
		assert!(relay.said(at, (bob.2, 1, hash), 1000).1.is_some());
		assert_eq!(relay.announced(at, &hash, bobs, &none, 1000), Heard::Held);
		assert_eq!(relay.sessions(), 2);
		// (Each says that it is there yet, as often as a wallet does.)
		let mut now = 1000;
		while now < (until + 60) * 1000 {
			now += crate::online::SAY_EVERY;
			relay.still(way, &alice.2, 1, now);
			relay.said(at, (bob.2, 1, hash), now);
			relay.tick(now);
		}
		let kept: Vec<&str> = [(alice.2, "along a way"), (bob.2, "from an address")]
			.into_iter()
			.filter(|(id, _)| relay.session(id).is_some())
			.map(|(_, how)| how)
			.collect();
		assert!(
			kept.is_empty(),
			"a session is held {} s after what was announced for it ran out, being said to be there yet: {:?}",
			now / 1000 - until,
			kept
		);
	}

	#[test]
	fn relay_wallet_at_the_address_of_a_relay_is_held_though_ways_come_through_it() {
		// As many sessions as are held of one host, each at the end of a
		// way that comes through one relay before this one: they are of
		// whoever is at the ends of those ways, which is anybody, and not of
		// that relay. The wallet of the node that the relay is, said from
		// its own address, as wallets are while no relays are named, is not
		// one of them: a way is held to its own number, and not to its
		// host's ([`Relay::crowded`]). So it is to be asked for, and held.
		// Else whoever holds so many sessions along ways through a node
		// keeps its wallet from being reached here.
		let mut relay = Relay::new(1000);
		let before = addr(1, 1);
		for n in 0..EACH_HOST as u8 {
			let w = wallet(10 + n);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			let way = (before, u64::from(n));
			relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
		}
		assert_eq!(relay.sessions(), EACH_HOST);
		let own = wallet(1);
		let bytes = announced(&own, 1);
		let hash = sealed::announce_hash(&bytes);
		let (_, asked) = relay.said(before, (own.2, 1, hash), 2000);
		let heard = relay.announced(before, &hash, bytes, &none, 2000);
		assert!(
			asked.is_some() && heard == Heard::Held && relay.session(&own.2).is_some(),
			"a wallet at the address of a relay is refused for the sessions at the ends of ways that come through it: asked {:?}, {:?}",
			asked,
			heard
		);
	}

	#[test]
	fn relay_held_said_of_its_own_way() {
		// What a wallet is told is held for it, along a way, is what is
		// held at the end of that way: none, where it is held at the end
		// of another, so that the wallet says that it is here again, and
		// does not go on saying only that it is still there, which keeps
		// nothing. Of a later number than it said, held anywhere, it is
		// told all the same: another node has the wallet.
		let mut relay = Relay::new(10);
		let alice = wallet(1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let (way, other) = ((addr(9, 1), 7), (addr(9, 1), 8));
		let seq_of = |said: &[u8]| u64::from_le_bytes(said[33..41].try_into().unwrap());
		let first = sealed::announce(&alice.0, kyber, (1, 10_000), 5);
		let said = relay.here(way, Some(5), &first, &none, 1000).unwrap();
		assert_eq!((said[0], seq_of(&said)), (way::HERE_HELD, 1));
		// Along another way, of another number that it is bound to: not
		// held there, and told so.
		let said = relay.here(other, Some(6), &first, &none, 2000).unwrap();
		assert_eq!(seq_of(&said), 0);
		assert_eq!(
			relay.session(&alice.2).map(|held| held.at),
			Some(Where::Way(way.0, way.1))
		);
		let said = relay.still(other, &alice.2, 1, 3000);
		assert_eq!((said[0], seq_of(&said)), (way::HELD, 0));
		assert_eq!(relay.session(&alice.2).map(|held| held.seen), Some(1000));
		// Along its own, held, and kept.
		assert_eq!(seq_of(&relay.still(way, &alice.2, 1, 4000)), 1);
		assert_eq!(relay.session(&alice.2).map(|held| held.seen), Some(4000));
		// A later one, held at the end of the first way: told along the
		// other.
		let later = sealed::announce(&alice.0, kyber, (2, 10_000), 5);
		relay.here(way, Some(5), &later, &none, 5000).unwrap();
		assert_eq!(seq_of(&relay.still(other, &alice.2, 1, 6000)), 2);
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
		assert_eq!(relay.asking.count(&first.ip()), 1);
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
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn relay_wallet_is_no_forger_for_the_number_another_said_of_its_announcement() {
		// What Bob announced is had by Mallory, as by anyone that asks a
		// relay for it. At a relay that holds nothing of Bob, as one begun
		// anew, Mallory says that Bob is there, by the hash of what he
		// announced and a number that it is not of, and gives nothing. Bob
		// says that he is there, by the number that it is of, as seldom as a
		// wallet does: he is asked for it when it has been too long in
		// coming of Mallory, gives it, and is to be held, and taken for
		// nothing else. (He is not held: what he gives is held to the number
		// that Mallory said, who said so first, and he is taken for a
		// forger, as a node is struck for, and banned for when it is so
		// often; and Mallory has said so again before he next does.)
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (bob_at, mallory_at) = (addr(2, 1), addr(3, 1));
		let bytes = announced(&bob, 5);
		let hash = sealed::announce_hash(&bytes);
		let (mut gave, mut forger) = (0, 0);
		for second in 0..300u64 {
			let now = 1000 + second * 1000;
			let mut acts = relay.tick(now);
			acts.extend(relay.said(mallory_at, (bob.2, 6, hash), now).1);
			if second % (crate::online::SAY_EVERY / 1000) == 1 {
				acts.extend(relay.said(bob_at, (bob.2, 5, hash), now).1);
			}
			// (Mallory gives nothing; and Bob what he is asked for.)
			for act in acts {
				if act == Act::Fetch(bob_at, Object::Announce, hash) {
					gave += 1;
					let heard = relay.announced(bob_at, &hash, bytes.clone(), &none, now);
					forger += usize::from(heard == Heard::Forged);
				}
			}
		}
		let held = relay.session(&bob.2).map(|held| held.at);
		assert!(
			forger == 0 && held == Some(Where::Addr(bob_at)),
			"Bob said that he was there for five minutes, and gave what he announced each of \
			 the {} times that he was asked for it: he was taken for a forger {} times, for the \
			 number that {} said of it first, and is held at {:?}",
			gave,
			forger,
			mallory_at,
			held
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn relay_announcement_that_two_say_and_give_not_is_asked_of_the_wallet() {
		// Mallory says that Bob is there from two addresses, by the number
		// and the hash of what he announced, at a relay that holds nothing
		// of Bob, and gives it from neither. Bob says so too, as seldom as
		// a wallet does: and it is to be asked for of him, who has it,
		// when it has been too long in coming of another, and held. (It is
		// never asked for of him: it is asked for of whoever said so first,
		// and then of one other that said so since, which is Mallory's other
		// address each time, and never Bob.)
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let (bob_at, mallory_at) = (addr(2, 1), [addr(3, 1), addr(4, 1)]);
		let bytes = announced(&bob, 5);
		let hash = sealed::announce_hash(&bytes);
		let (mut of_bob, mut of_mallory) = (0, 0);
		for second in 0..300u64 {
			let now = 1000 + second * 1000;
			let mut acts = relay.tick(now);
			for at in mallory_at {
				acts.extend(relay.said(at, (bob.2, 5, hash), now).1);
			}
			if second % (crate::online::SAY_EVERY / 1000) == 1 {
				acts.extend(relay.said(bob_at, (bob.2, 5, hash), now).1);
			}
			for act in acts {
				match act {
					Act::Fetch(of, Object::Announce, _) if of == bob_at => {
						of_bob += 1;
						relay.announced(bob_at, &hash, bytes.clone(), &none, now);
					}
					_ => of_mallory += 1,
				}
			}
		}
		let held = relay.session(&bob.2).map(|held| held.at);
		assert_eq!(
			held,
			Some(Where::Addr(bob_at)),
			"Bob said that he was there for five minutes, and is not held: what he announced \
			 was asked for {} times of the two that never give it, and {} times of him",
			of_mallory,
			of_bob
		);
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
			contested: None,
		};
		// (They are for a wallet that is there.)
		relay.put([9; 32], session(9, 0));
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
		// The giver with two has room too, that would then have as many as
		// the one with three: whose oldest is let go. And so by turns, none
		// keeping its place by coming first.
		assert!(offered(&mut relay, 2, 12, 301));
		assert!(!relay.held.contains_key(&digest(1, 1)));
		assert!(offered(&mut relay, 1, 4, 302));
		assert!(!relay.held.contains_key(&digest(10, 1)));
		assert_eq!(relay.held(), 6);
		assert_eq!(relay.gave.values().sum::<usize>(), 6);
		// But not one that would then have more than any other: of itself.
		assert_eq!(relay.gave.get(&Where::Addr(addr(1, 0))), Some(&3));
		assert!(!offered(&mut relay, 1, 5, 303));
		assert_eq!(relay.held(), 6);

		// Sessions: of two hosts, one with two and one with one, when
		// three are held in all. A third host has room, and the session
		// of the host with two whose number was held longest is let go: and
		// so has the second, that would then have as many: but not the
		// first, that would then have more than any.
		let mut relay = Relay::with(super::Limits {
			sessions: 3,
			..super::Limits::default()
		});
		relay.put([1; 32], session(1, 50));
		relay.put([2; 32], session(1, 40));
		relay.put([3; 32], session(2, 10));
		assert_eq!(relay.room(&Where::Addr(addr(3, 1))), Some(Some([2; 32])));
		assert_eq!(relay.room(&Where::Addr(addr(2, 1))), Some(Some([2; 32])));
		assert_eq!(relay.room(&Where::Addr(addr(1, 1))), None);
		relay.unhold(&[2; 32]);
		assert_eq!(relay.room(&Where::Addr(addr(3, 1))), Some(None));
		// A wallet reached along its way by names under names, beside its
		// own id, is counted as one: so it takes turns with another way, as
		// one: but a host with more than one loses one first.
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
		relay.put([1; 32], on_way(None));
		for n in 2..=4u8 {
			relay.put([n; 32], on_way(Some((1, u64::MAX))));
		}
		assert_eq!(relay.room(&Where::Way(addr(6, 1), 8)), Some(Some([1; 32])));
		relay.unhold(&[4; 32]);
		relay.put([5; 32], session(1, 50));
		relay.put([6; 32], session(1, 40));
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
			contested: None,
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
			relay.put(id(n), named(way, 10 + u64::from(n)));
		}
		assert_eq!(relay.room(&other), Some(Some(id(1))));
		// A way with its own and more names than a wallet has: a name is let
		// go, and not its own, though that is the oldest.
		let names = subname::DEFAULT_MAX_NAMES as u8;
		let mut relay = Relay::new(names as usize + 3);
		relay.put(id(100), own(way, 1));
		for n in 1..=names + 2 {
			relay.put(id(n), named(way, 10 + u64::from(n)));
		}
		assert_eq!(relay.room(&other), Some(Some(id(1))));
		// And with as many names as a wallet has, it counts as one: and
		// takes turns with another way, as one, its own first.
		relay.unhold(&id(1));
		relay.unhold(&id(2));
		relay.limits.sessions = names as usize + 1;
		assert_eq!(relay.room(&other), Some(Some(id(100))));
	}

	#[test]
	fn relay_full_takes_sessions_said_of_wallets_not_held_quickly() {
		// A relay that holds as many sessions as it may, at the ends of
		// the ways of three hosts, as many at each as may be: which costs
		// whoever holds them an announcement signed for each, once. A peer
		// of a fourth host then says that wallets are there, of which none
		// is held: two thousand of them, which is what comes in a second at
		// less than two hundred thousand bytes, each being a datagram of 94
		// bytes. Each is taken with the chain held ([`crate::server`]): so
		// what they take is what every other thread of the node waits, for
		// blocks and all else. It is to be no more for the sessions being
		// many: here, not a tenth of the second that they come in, at the
		// best of three times.
		let mut relay = Relay::new(super::DEFAULT_MOST);
		let digest = |count: u32, of: u8| {
			let mut digest = [of; 32];
			digest[..4].copy_from_slice(&count.to_le_bytes());
			digest
		};
		for count in 0..super::DEFAULT_MOST as u32 {
			let way = u64::from(count) / EACH_WAY as u64;
			let host = 1 + (way % 3) as u8;
			let session = super::Session {
				at: Where::Way(addr(host, 1), way),
				seq: 1,
				announce: Default::default(),
				hash: digest(count, 2),
				seen: 1000,
				cert: None,
				signer: None,
				contested: None,
			};
			relay.put(digest(count, 1), session);
		}
		assert_eq!(relay.sessions(), super::DEFAULT_MOST);
		let (from, each) = (addr(9, 1), 2000u32);
		let mut best = std::time::Duration::MAX;
		for round in 0..3u32 {
			let began = std::time::Instant::now();
			for count in 0..each {
				let count = round * each + count;
				let (id, hash) = (digest(count, 3), digest(count, 4));
				let (held, _) = relay.said(from, (id, 1, hash), 2000);
				assert_eq!(held, 0);
			}
			best = best.min(began.elapsed());
		}
		// (None of them is held, and none that was held is let go.)
		assert_eq!(
			(relay.sessions(), relay.evicted()),
			(super::DEFAULT_MOST, 0)
		);
		assert!(
			best < std::time::Duration::from_millis(100),
			"{} sessions said of wallets not held, by one peer, held a relay of {} sessions for {:?}",
			each,
			relay.sessions(),
			best
		);
	}

	/// The `count`th of the ids, or hashes, of the kind `of`: made up.
	fn made_up(count: u32, of: u8) -> Digest {
		let mut digest = [of; 32];
		digest[..4].copy_from_slice(&count.to_le_bytes());
		digest
	}

	/// A relay that holds as many sessions as it may, as it is unless it is
	/// set, at the ends of the ways of three hosts, as many at each as may
	/// be: as in `relay_full_takes_sessions_said_of_wallets_not_held_quickly`.
	/// (They are put there, and not said: so many take too long to sign.)
	fn full_of_ways() -> Relay {
		let mut relay = Relay::new(super::DEFAULT_MOST);
		for count in 0..super::DEFAULT_MOST as u32 {
			let way = u64::from(count) / EACH_WAY as u64;
			let host = 1 + (way % 3) as u8;
			let session = super::Session {
				at: Where::Way(addr(host, 1), way),
				seq: 1,
				announce: Default::default(),
				hash: made_up(count, 2),
				seen: 1000,
				cert: None,
				signer: None,
				contested: None,
			};
			relay.put(made_up(count, 1), session);
		}
		assert_eq!(relay.sessions(), super::DEFAULT_MOST);
		relay
	}

	/// The least that `round` took, of three times.
	fn best_of_three(mut round: impl FnMut(u32)) -> std::time::Duration {
		let mut best = std::time::Duration::MAX;
		for count in 0..3 {
			let began = std::time::Instant::now();
			round(count);
			best = best.min(began.elapsed());
		}
		best
	}

	/// The least that `few` took, and the least that `many` took, of five
	/// times each, taken in turn: so that what else the machine does bears
	/// on both alike.
	fn best_of_each(
		mut few: impl FnMut(u32),
		mut many: impl FnMut(u32),
	) -> (std::time::Duration, std::time::Duration) {
		let timed = |round: &mut dyn FnMut(u32), count: u32| {
			let began = std::time::Instant::now();
			round(count);
			began.elapsed()
		};
		let mut best = (std::time::Duration::MAX, std::time::Duration::MAX);
		for count in 0..5 {
			best.0 = best.0.min(timed(&mut few, count));
			best.1 = best.1.min(timed(&mut many, count));
		}
		best
	}

	#[test]
	fn relay_full_takes_one_session_said_again_and_again_quickly() {
		// The same, of a peer that says one wallet is there, which is not
		// held, by the one hash, again and again. Its announcement is asked
		// for of it the first time, and is being asked for from then on: so
		// the peer has one thing asked of it and no more, however often it
		// says so, and is never held to how many are asked of one host
		// ([`ASKED_EACH`]). Were that looked at before room is looked for,
		// and nothing else done, room would be looked for each time all the
		// same: at the cost to the peer of the same datagram, sent again.
		// It is to be no more for the sessions being many: here, not a
		// tenth of the second that two thousand of them come in, at the
		// best of three times.
		let mut relay = full_of_ways();
		let (from, each) = (addr(9, 1), 2000u32);
		let (id, hash) = (made_up(1, 3), made_up(1, 4));
		let best = best_of_three(|_| {
			for _ in 0..each {
				let (held, _) = relay.said(from, (id, 1, hash), 2000);
				assert_eq!(held, 0);
			}
		});
		// (No more than the one is asked for: and none that was held is let
		// go.)
		assert!(relay.asked.len() <= 1);
		assert_eq!(
			(relay.sessions(), relay.evicted()),
			(super::DEFAULT_MOST, 0)
		);
		assert!(
			best < std::time::Duration::from_millis(100),
			"one session said {} times of a wallet not held, by one peer, held a relay of {} sessions for {:?}",
			each,
			relay.sessions(),
			best
		);
	}

	#[test]
	fn relay_full_takes_sessions_said_by_what_ran_out_and_is_given_quickly() {
		// And of a peer that gives what it is asked for. It says that a
		// wallet is there, by the hash of an announcement that ran out:
		// anybody's, that it once saw, so it signs nothing. That is asked
		// for, and the peer sends it. What ran out is not held, and is no
		// forgery either, for which the peer would be struck: it is asked
		// for no more, and the peer says the next wallet, by the same hash.
		// So nothing is being asked of the peer when it says so, whatever
		// is looked at before room is looked for: and room is looked for
		// each time. It costs the peer the announcement, sent each time,
		// and the relay is to take it in no more time for the sessions
		// being many: here, not four times what a relay that holds none
		// takes, at the best of five times each.
		let w = wallet(1);
		let kyber = w.1.public_key().try_into().unwrap();
		// (It held until the first second, and is said in the third.)
		let bytes = sealed::announce(&w.0, kyber, (1, 1), 0);
		let hash = sealed::announce_hash(&bytes);
		let (from, each) = (addr(9, 1), 200u32);
		let said = |relay: &mut Relay, round: u32| {
			for count in 0..each {
				let id = made_up(round * each + count, 3);
				let (held, _) = relay.said(from, (id, 1, hash), 2000);
				assert_eq!(held, 0);
				let heard = relay.announced(from, &hash, bytes.clone(), &none, 2000);
				assert_eq!(heard, Heard::Ignored);
			}
		};
		let (mut empty, mut full) = (Relay::new(super::DEFAULT_MOST), full_of_ways());
		let (few, many) = best_of_each(
			|round| said(&mut empty, round),
			|round| said(&mut full, round),
		);
		// (Nothing is being asked for after: and none that was held is let
		// go.)
		assert!(full.asked.is_empty());
		assert_eq!((full.sessions(), full.evicted()), (super::DEFAULT_MOST, 0));
		assert!(
			many < few * 4,
			"{} sessions said by an announcement that ran out, and given, held a relay of {} sessions for {:?}: and one of none for {:?}",
			each,
			full.sessions(),
			many,
			few
		);
	}

	#[test]
	fn relay_full_takes_what_is_said_at_the_end_of_a_way_and_not_held_quickly() {
		// The same along a way, where nothing is asked for, and nothing is
		// counted of a host. Whoever is at the end of a way says that a
		// wallet is there, with what it announced: which is not of this
		// way, and so is never held. Any wallet's announcement does, that
		// holds yet, as a relay gives it to whoever asks: nothing is
		// signed. Its signature is checked the first time and known after
		// ([`slhdsa::verify`]): so said again, what it costs the relay is
		// to know it again, and to look for room, which is looked for
		// before it is seen that there is nothing to hold. A way passes
		// some five of them a second, and a host has hundreds of ways
		// ([`way::DEFAULT_RATE`], [`way::DEFAULT_EACH_HOST`]): and each is
		// taken with the chain held, as what a peer says is. It is to take
		// no more time for the sessions being many: here, not four times
		// what a relay that holds none takes, at the best of five times
		// each.
		let alice = wallet(1);
		let bytes = announced(&alice, 1);
		let (way, each) = ((addr(9, 1), 7), 200u32);
		let said = |relay: &mut Relay| {
			for _ in 0..each {
				// (The number of this way is another than it was said along.)
				let back = relay.here(way, Some(5), &bytes, &none, 2000);
				assert!(back.is_some());
			}
			assert!(relay.session(&alice.2).is_none());
		};
		let (mut empty, mut full) = (Relay::new(super::DEFAULT_MOST), full_of_ways());
		let (few, many) = best_of_each(|_| said(&mut empty), |_| said(&mut full));
		assert_eq!((full.sessions(), full.evicted()), (super::DEFAULT_MOST, 0));
		assert!(
			many < few * 4,
			"an announcement said {} times at the end of a way, and not held, held a relay of {} sessions for {:?}: and one of none for {:?}",
			each,
			full.sessions(),
			many,
			few
		);
	}

	#[test]
	fn relay_full_is_asked_for_what_it_has_not_quickly() {
		// What a peer asks for the parts of, by an id that nothing is known
		// by, is looked for among the announcements that the relay holds,
		// by their hashes ([`Relay::object`]): with the chain held, and
		// with nothing counted against the peer, since nothing was read
		// for it ([`crate::server`]). Twenty thousand of them are what
		// comes in a second at some two million bytes. It is to be no
		// more for the sessions being many: here, not a tenth of the
		// second that they come in, at the best of three times.
		let relay = full_of_ways();
		let each = 20_000u32;
		let best = best_of_three(|round| {
			for count in 0..each {
				let id = made_up(round * each + count, 7);
				assert!(relay.object(&id).is_none());
			}
		});
		assert!(
			best < std::time::Duration::from_millis(100),
			"{} things asked for that are not held, held a relay of {} sessions for {:?}",
			each,
			relay.sessions(),
			best
		);
	}

	#[test]
	fn relay_full_of_orders_takes_names_said_in_turn_quickly() {
		// The orders of names under names are kept as the sessions are: as
		// many as the relay holds sessions, each outlasting its session
		// ([`super::Order`]). Where as many are kept as may be, a name under
		// a name that is held anew, and has no order, has all of them looked
		// through for the one that is to be let go ([`Relay::unordered`]):
		// with the chain held. Whoever has a name gives as many names under
		// it as they like. So Carol fills the orders with those of her
		// name, once: and then two of them are said in turn, down a way.
		// Each has the other's order let go for its own, that being the
		// first to run out: and so has none when it is said next. Nothing
		// is signed again, and each signature is known after the first
		// time. It is to take no more time for the orders being many: here,
		// of a relay set to hold a hundred thousand sessions, not four
		// times what one that holds few takes, at the best of five times
		// each.
		let (bob, carol) = (wallet(2), wallet(3));
		let shop = Name::new("shop").unwrap();
		let values = |name: &Name| (*name == shop).then_some(carol.2);
		let way = (addr(9, 1), 7);
		let said: Vec<(Digest, Vec<u8>)> = (["pay", "till"].iter())
			.map(|label| {
				let label = Name::new(label).unwrap();
				let cert = subname::certify(&carol.0, (&label, &shop), &bob.2, (1, 9_000));
				let bytes = [announced(&bob, 1), cert].concat();
				(subname::point(&label, &shop), bytes)
			})
			.collect();
		// (A relay that holds no more than `most`, with the orders of
		// Carol's name: all that it may keep but one, which run out later
		// than any that is kept after.)
		let ordered = |most: usize| {
			let mut relay = Relay::new(most);
			for count in 0..most as u32 - 1 {
				let order = super::Order {
					name: shop,
					by: carol.2,
					seq: 1,
					until: u64::MAX,
				};
				relay.orders.insert(made_up(count, 20), order);
				relay.named.insert(shop, made_up(count, 20), u64::MAX);
			}
			relay
		};
		let each = 100u32;
		let in_turn = |relay: &mut Relay| {
			for count in 0..each {
				let (point, bytes) = &said[count as usize % 2];
				let back = relay.here(way, Some(0), bytes, &values, 1_000_000);
				assert!(back.is_some() && relay.session(point).is_some());
			}
		};
		let (mut small, mut large) = (ordered(EACH_WAY), ordered(100_000));
		let (few, many) = best_of_each(|_| in_turn(&mut small), |_| in_turn(&mut large));
		assert!(
			many < few * 4,
			"two names under a name said {} times in turn held a relay of {} orders for {:?}: and one of {} for {:?}",
			each,
			large.orders.len(),
			many,
			small.orders.len(),
			few
		);
	}

	#[test]
	fn relay_share_of_routes_on_their_way_refuses_more_quickly() {
		// Bob's share of routes is full of messages that are on their way
		// to him: given of late, each down a way of its own, and not yet
		// said to be taken. One more is refused, as it is to be
		// ([`Relay::let_go_of`]): but for each that is refused, the whole
		// share is looked through for one that is not on its way, with the
		// chain held. So whoever gives as many for a wallet of their own as
		// its share holds, every so often ([`super::IN_FLIGHT`]), has every
		// message given for it besides cost the relay that: theirs, or
		// another's. It is to take no more time for the share being large:
		// here, not four times what it takes of a share of sixteen, at the
		// best of five times each.
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		let for_bob = sent_to(&bob);
		let filled = |routes_each: usize| {
			let mut relay = Relay::with(super::Limits {
				routes_each,
				..super::Limits::default()
			});
			hold(&mut relay, &bob, bob_at, 1);
			for circuit in 0..routes_each as u32 {
				let way = (addr(9, 1), u64::from(circuit));
				let acts = relay.give(way, nth(&for_bob, circuit), 1000);
				assert!(matches!(acts[..], [Act::Offer(..)]), "{}", circuit);
			}
			relay
		};
		let each = 1000u32;
		let more = |relay: &mut Relay, round: u32| {
			for count in 0..each {
				let count = 1_000_000 + round * each + count;
				let way = (addr(8, 1), u64::from(count));
				relay.give(way, nth(&for_bob, count), 2000);
			}
		};
		let (mut small, mut large) = (filled(16), filled(super::ROUTES_EACH));
		let (few, many) = best_of_each(
			|round| more(&mut small, round),
			|round| more(&mut large, round),
		);
		// (No more are remembered than were: each was refused.)
		assert_eq!(
			(small.routes.len(), large.routes.len()),
			(16, super::ROUTES_EACH)
		);
		assert!(
			many < few * 4,
			"{} messages given for a wallet whose {} routes are on their way held a relay for {:?}: and one of {} routes for {:?}",
			each,
			large.routes.len(),
			many,
			small.routes.len(),
			few
		);
	}

	/// Bob's answer to the message `sent`, given back down the way `back`:
	/// what is done of it.
	fn answered(
		relay: &mut Relay,
		bob: &(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		sent: &[u8],
		back: (SocketAddr, u64),
		now: u64,
	) -> Vec<Act> {
		let opened = sealed::open(&bob.1, &bob.2, sent).unwrap();
		let id = sealed::sealed_id(sent);
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"answer", &[2; 32])
				.unwrap();
		relay.give(back, answer, now)
	}

	/// Whether `acts` say an answer down the way `to`.
	fn answer_to(acts: &[Act], to: (SocketAddr, u64)) -> bool {
		let down =
			|act: &Act| matches!(act, Act::Say(way, said) if *way == to && said[0] == way::ANSWER);
		acts.iter().any(down)
	}

	#[test]
	fn relay_routes_of_ways_gone_are_forgotten() {
		// Mallory gives one message down each of many ways, to a wallet of
		// her own that takes it at once: one route each, so that none has
		// more than whoever gives next, and as many as may be remembered.
		// Then her ways are gone. An answer could go down none of them: but
		// whom her messages came of is kept all the same, with nowhere to
		// go back to, as another's would be whose way was made anew. Alice,
		// who pays Bob, is not refused for want of room: the wallet that
		// has the most has one let go for her.
		let mut relay = four_routes();
		let (bob, mallory) = (wallet(2), wallet(9));
		let (bob_at, mallory_at) = (addr(2, 1), addr(9, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &mallory, mallory_at, 1);
		let to_mallory = sent_to(&mallory);
		let ways: Vec<(SocketAddr, u64)> = (1..=4).map(|circuit| (addr(8, 1), circuit)).collect();
		let mut ids = Vec::new();
		for (count, way) in ways.iter().enumerate() {
			let bytes = nth(&to_mallory, count as u32);
			let acts = relay.give(*way, bytes.clone(), 1000 + count as u64);
			assert!(matches!(acts[..], [Act::Offer(..)]), "{}", count);
			let id = sealed::sealed_id(&bytes);
			assert!(relay.noticed(mallory_at, &id, Notice::Taken).is_some());
			ids.push(id);
		}
		assert_eq!(relay.routes.len(), 4);
		relay.ways_gone(|way| ways.contains(way));
		assert!(ids.iter().all(|id| relay.routes[id].latest().is_none()));
		assert!(relay.back_down.is_empty());
		let alice = (addr(1, 1), 7);
		let acts = relay.give(alice, sent_to(&bob), 2000);
		assert!(
			matches!(acts[..], [Act::Offer(..)]),
			"Alice was refused, the routes of ways that are gone being kept: {:?}",
			acts
		);
		assert_eq!(relay.routes.len(), 4);
		assert!(!relay.routes.contains_key(&ids[0]));
		assert_eq!((relay.shares.len(), relay.most_held.len()), (2, 2));
	}

	#[test]
	fn relay_routes_full_of_one_wallet_spares_whoever_pays_another() {
		// The same, with Mallory's ways kept open: no giver has more routes
		// than Alice would, but they are all for one wallet. Room is made
		// of that wallet's, the oldest first, and Alice is not refused.
		let mut relay = four_routes();
		let (bob, mallory) = (wallet(2), wallet(9));
		let (bob_at, mallory_at) = (addr(2, 1), addr(9, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &mallory, mallory_at, 1);
		let to_mallory = sent_to(&mallory);
		let mut ids = Vec::new();
		for circuit in 1..=4u64 {
			let bytes = nth(&to_mallory, circuit as u32);
			relay.give((addr(8, 1), circuit), bytes.clone(), 1000 + circuit);
			let id = sealed::sealed_id(&bytes);
			assert!(relay.noticed(mallory_at, &id, Notice::Taken).is_some());
			ids.push(id);
		}
		let alice = (addr(1, 1), 7);
		let alices = sent_to(&bob);
		let acts = relay.give(alice, alices.clone(), 2000);
		assert!(
			matches!(acts[..], [Act::Offer(..)]),
			"Alice was refused, the routes of one wallet filling all: {:?}",
			acts
		);
		assert!(!relay.routes.contains_key(&ids[0]));
		assert!(ids[1..].iter().all(|id| relay.routes.contains_key(id)));
		assert_eq!(relay.routes.len(), 4);
		// One more for Mallory, down a way of her own: there is no room for
		// it of Alice's, which is for a wallet that has fewer; but of her
		// own wallet's, which has the most.
		let (way, bytes) = ((addr(8, 1), 99), nth(&to_mallory, 99));
		assert!(matches!(relay.give(way, bytes, 3000)[..], [Act::Offer(..)]));
		assert!(relay.routes.contains_key(&sealed::sealed_id(&alices)));
		assert!(!relay.routes.contains_key(&ids[1]));
		assert_eq!(relay.routes.len(), 4);
	}

	#[test]
	fn relay_routes_full_of_wallets_gone_spares_whoever_pays_another() {
		// The same, with Mallory's messages each for a wallet of its own,
		// which is gone since: ids cost nothing, so those of wallets that
		// hold no session are counted as of one, and room is made of them.
		let mut relay = four_routes();
		let bob = wallet(2);
		for seed in 10..14u8 {
			let (mallory, mallory_at) = (wallet(seed), addr(seed, 1));
			hold(&mut relay, &mallory, mallory_at, 1);
			let bytes = sent_to(&mallory);
			let way = (addr(8, 1), u64::from(seed));
			let acts = relay.give(way, bytes.clone(), 1000);
			assert!(matches!(acts[..], [Act::Offer(..)]), "{}", seed);
			let id = sealed::sealed_id(&bytes);
			assert!(relay.noticed(mallory_at, &id, Notice::Taken).is_some());
			// (Her wallet says nothing more, and is let go.)
			relay.tick(1000 + IDLE);
		}
		assert_eq!((relay.sessions(), relay.routes.len()), (0, 4));
		assert_eq!((relay.gone_routes, relay.most_held.len()), (4, 0));
		hold(&mut relay, &bob, addr(2, 1), 1);
		let alice = (addr(1, 1), 7);
		let acts = relay.give(alice, sent_to(&bob), 2000 + IDLE);
		assert!(
			matches!(acts[..], [Act::Offer(..)]),
			"Alice was refused, the routes of wallets that are gone filling all: {:?}",
			acts
		);
		assert_eq!(relay.routes.len(), 4);
		assert_eq!((relay.gone_routes, relay.most_held.len()), (3, 1));
	}

	#[test]
	fn relay_payer_whose_way_is_gone_gives_again_down_another() {
		// Alice gives a message for Bob down a way, which is gone before
		// she is told what became of it: she gives it again down a new one,
		// with what claims it as hers. It is not refused as another's would
		// be, and Bob's answer goes down the new way. So whether Bob took it
		// before or not: if he did, she is told so at once.
		let claim = Some([5; 32]);
		for taken in [false, true] {
			let mut relay = Relay::new(10);
			let bob = wallet(2);
			let bob_at = addr(2, 1);
			hold(&mut relay, &bob, bob_at, 1);
			let sent = sent_to(&bob);
			let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
			let (first, again) = ((addr(1, 1), 7), (addr(3, 1), 8));
			let to = |way: (SocketAddr, u64)| {
				super::notice(Where::Way(way.0, way.1), &id, Notice::Passed)
			};
			let acts = relay.give_claimed(first, sent.clone(), claim, 1000);
			assert_eq!(acts, [Act::Offer(bob_at, bob.2, id, len)]);
			if taken {
				assert_eq!(relay.noticed(bob_at, &id, Notice::Taken), Some(to(first)));
			}
			relay.ways_gone(|way| *way == first);
			let acts = relay.give_claimed(again, sent.clone(), claim, 3000);
			match taken {
				true => assert_eq!(acts, [to(again)], "not told down the new way"),
				false => {
					assert_eq!(
						acts,
						[Act::Offer(bob_at, bob.2, id, len)],
						"not given again down a new way, the first being gone"
					);
					// Bob says that he took it: Alice is told, down the new
					// way.
					assert_eq!(relay.noticed(bob_at, &id, Notice::Taken), Some(to(again)));
				}
			}
			let acts = answered(&mut relay, &bob, &sent, (addr(2, 2), 9), 4000);
			assert!(answer_to(&acts, again), "{:?}", acts);
			// And another, while the new way is there, is refused it: with
			// nothing that claims it, or with what does not.
			let other = (addr(4, 1), 10);
			assert_eq!(relay.give(other, sent.clone(), 5000), refused(other, &sent));
			let claimed = relay.give_claimed(other, sent.clone(), Some([6; 32]), 5000);
			assert_eq!(claimed, refused(other, &sent));
		}
	}

	/// A relay that keeps two messages for one wallet, with Bob held at it:
	/// and Alice's message for Bob given down her way, and let go for
	/// room, of two that Mallory gives him, each down a way of its own.
	/// Bob, the message, and Alice's way.
	#[allow(clippy::type_complexity)]
	fn alices_let_go(
		relay: &mut Relay,
	) -> (
		(slhdsa::SecretKey, mlkem::SecretKey, Digest),
		Vec<u8>,
		(SocketAddr, u64),
	) {
		*relay = Relay::with(super::Limits {
			held_each_for: 2,
			..super::Limits::default()
		});
		let bob = wallet(2);
		hold(relay, &bob, addr(2, 1), 1);
		let sent = sent_to(&bob);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		let alice = (addr(1, 1), 7);
		let acts = relay.give(alice, sent.clone(), 1000);
		assert_eq!(acts, [Act::Offer(addr(2, 1), bob.2, id, len)]);
		for count in 1..=2u32 {
			let way = (addr(9, 1), u64::from(count));
			let acts = relay.give(way, nth(&sent, count), 1000 + u64::from(count));
			assert!(matches!(acts[..], [Act::Offer(..)]), "{}", count);
		}
		assert!(!relay.held.contains_key(&id), "Alice's was not let go");
		(bob, sent, alice)
	}

	#[test]
	fn relay_message_let_go_for_room_keeps_its_route() {
		// Alice's message for Bob is passed on to him, and then let go for
		// room: and Bob takes it, having had it before. Alice is told so,
		// and his answer goes back to her.
		let mut relay = Relay::new(10);
		let (bob, sent, alice) = alices_let_go(&mut relay);
		let id = sealed::sealed_id(&sent);
		let acts = answered(&mut relay, &bob, &sent, (addr(2, 2), 9), 2000);
		assert!(
			answer_to(&acts, alice),
			"Bob's answer did not go back to Alice: {:?}",
			acts
		);
		assert_eq!(
			relay.noticed(addr(2, 1), &id, Notice::Taken),
			Some(super::notice(
				Where::Way(alice.0, alice.1),
				&id,
				Notice::Passed
			)),
			"Alice was not told that Bob took it"
		);
		// Said again to be taken, it is not told again.
		assert_eq!(relay.noticed(addr(2, 1), &id, Notice::Taken), None);
		// Nor by any but where Bob is.
		let (_, sent, _) = alices_let_go(&mut relay);
		assert_eq!(relay.noticed(addr(2, 2), &id, Notice::Taken), None);
		assert_eq!(
			relay.came_down((addr(9, 1), 1), &sealed::sealed_id(&sent), Notice::Taken),
			None
		);
	}

	#[test]
	fn relay_message_let_go_for_room_is_passed_on_again() {
		// The same, where Bob never had it: Alice gives it again, and it is
		// passed on to him again, and not said to have been. Of another, it
		// is refused.
		let mut relay = Relay::new(10);
		let (bob, sent, alice) = alices_let_go(&mut relay);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		let other = (addr(4, 1), 10);
		assert_eq!(relay.give(other, sent.clone(), 3000), refused(other, &sent));
		assert_eq!(
			relay.give(alice, sent.clone(), 3000),
			[Act::Offer(addr(2, 1), bob.2, id, len)]
		);
	}

	#[test]
	fn relay_room_for_lets_go_what_was_never_passed_on_first() {
		// Of what is kept for Bob, where his share is full, what was never
		// passed on to him, and was asked for a while since and has not
		// come, goes before what was, though it is newer: Alice's message is
		// with Bob already, and the offer that was never sent is not.
		let mut relay = Relay::with(super::Limits {
			held_each_for: 2,
			..super::Limits::default()
		});
		let bob = wallet(2);
		hold(&mut relay, &bob, addr(2, 1), 1);
		let sent = sent_to(&bob);
		let (id, len) = (sealed::sealed_id(&sent), sent.len() as u32);
		relay.give((addr(1, 1), 7), sent.clone(), 1000);
		let offered = relay.offered(addr(9, 1), (bob.2, [8; 32], len), 1001);
		assert_eq!(
			offered,
			Some(Act::Fetch(addr(9, 1), Object::Sealed, [8; 32]))
		);
		let acts = relay.give((addr(9, 2), 1), nth(&sent, 1), 1001 + RESEND);
		assert!(matches!(acts[..], [Act::Offer(..)]));
		assert!(
			relay.held.contains_key(&id),
			"Alice's was let go, though it was passed on"
		);
		assert!(!relay.held.contains_key(&[8; 32]));
	}

	#[test]
	fn relay_room_for_lets_go_what_is_coming_by_its_age() {
		// But what was offered of late, and is being asked for, is coming
		// yet: Carol's true message for Bob, offered at an address and not
		// come yet, is not let go before an older one that was passed on,
		// as Mallory's, for one more that Mallory gives.
		let mut relay = Relay::with(super::Limits {
			held_each_for: 2,
			..super::Limits::default()
		});
		let bob = wallet(2);
		hold(&mut relay, &bob, addr(2, 1), 1);
		let sent = sent_to(&bob);
		let len = sent.len() as u32;
		let mallorys = sealed::sealed_id(&nth(&sent, 1));
		relay.give((addr(9, 2), 1), nth(&sent, 1), 1000);
		let carol = addr(3, 1);
		let offered = relay.offered(carol, (bob.2, [8; 32], len), 1001);
		assert_eq!(offered, Some(Act::Fetch(carol, Object::Sealed, [8; 32])));
		let acts = relay.give((addr(9, 2), 2), nth(&sent, 2), 1002);
		assert!(matches!(acts[..], [Act::Offer(..)]));
		assert!(
			relay.held.contains_key(&[8; 32]),
			"Carol's was let go while it was coming, for one passed on before it"
		);
		assert!(!relay.held.contains_key(&mallorys));
	}

	#[test]
	fn relay_wallet_of_two_nodes_is_held_at_one() {
		// Two nodes run Alice's wallet, each with its own way to the relay,
		// and say so of the same number in turn. It is held at the end of
		// the first, and not the other's in turn, each time that it says
		// so: and once both are seen to be there, the other is told that
		// it is held elsewhere (and says no more than that it is still
		// there). When the first is quiet, the other is held.
		let mut relay = Relay::new(10);
		let alice = wallet(1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let (first, other) = ((addr(9, 1), 7), (addr(8, 1), 8));
		let seq_of = |said: &[u8]| u64::from_le_bytes(said[33..41].try_into().unwrap());
		let at = |relay: &Relay| relay.session(&alice.2).map(|held| held.at);
		let ones = sealed::announce(&alice.0, kyber, (1, 10_000), 5);
		let others = sealed::announce(&alice.0, kyber, (1, 10_000), 6);
		relay.here(first, Some(5), &ones, &none, 1000).unwrap();
		let said = relay.here(other, Some(6), &others, &none, 2000).unwrap();
		assert_eq!(
			at(&relay),
			Some(Where::Way(first.0, first.1)),
			"the session went to the other node's way"
		);
		assert_eq!((seq_of(&said), said.len()), (0, 41));
		// The first says that it is still there: so both are.
		assert_eq!(seq_of(&relay.still(first, &alice.2, 1, 3000)), 1);
		let said = relay.still(other, &alice.2, 1, 4000);
		assert_eq!(
			(said[0], seq_of(&said), &said[41..]),
			(way::HELD, 1, &[1][..])
		);
		let said = relay.here(other, Some(6), &others, &none, 4000).unwrap();
		assert_eq!((seq_of(&said), &said[41..]), (1, &[1][..]));
		assert_eq!(at(&relay), Some(Where::Way(first.0, first.1)));
		// The first is quiet: the other is told nothing is held for it,
		// says that it is here, and is held.
		let quiet = 3000 + super::QUIET;
		let said = relay.still(other, &alice.2, 1, quiet);
		assert_eq!((seq_of(&said), said.len()), (0, 41));
		let said = relay.here(other, Some(6), &others, &none, quiet).unwrap();
		assert_eq!((seq_of(&said), said.len()), (1, 41));
		assert_eq!(at(&relay), Some(Where::Way(other.0, other.1)));
	}

	#[test]
	fn relay_wallet_of_a_way_made_anew_is_held_there_once_the_old_is_quiet() {
		// A wallet whose way was made anew says so along the new one: it
		// is held there at once, where the old way is gone, or quiet.
		let alice = wallet(1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let (old, new) = ((addr(9, 1), 7), (addr(8, 1), 8));
		let olds = sealed::announce(&alice.0, kyber, (1, 10_000), 5);
		let news = sealed::announce(&alice.0, kyber, (1, 10_000), 6);
		for gone in [true, false] {
			let mut relay = Relay::new(10);
			relay.here(old, Some(5), &olds, &none, 1000).unwrap();
			let now = match gone {
				true => {
					relay.ways_gone(|way| *way == old);
					2000
				}
				false => 1000 + super::QUIET,
			};
			relay.here(new, Some(6), &news, &none, now).unwrap();
			let at = relay.session(&alice.2).map(|held| held.at);
			assert_eq!(at, Some(Where::Way(new.0, new.1)), "{}", gone);
		}
	}

	#[test]
	fn relay_route_of_a_way_gone_is_not_taken_by_whoever_gives_first() {
		// Alice gives a message for Bob down her way, and Bob takes it. Her
		// way is gone. Mallory, who has its bytes, gives it down her own way
		// before Alice gives it again: it is refused, and not passed on to
		// Bob again; and Bob's answer does not go down Mallory's way.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		let id = sealed::sealed_id(&sent);
		let (alice, mallory) = ((addr(1, 1), 7), (addr(9, 1), 4));
		assert!(matches!(
			relay.give(alice, sent.clone(), 1000)[..],
			[Act::Offer(..)]
		));
		assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
		relay.ways_gone(|way| *way == alice);
		assert_eq!(
			relay.give(mallory, sent.clone(), 2000),
			refused(mallory, &sent),
			"the route of a way that is gone was taken by whoever gave it next"
		);
		let acts = answered(&mut relay, &bob, &sent, (addr(2, 2), 9), 3000);
		assert!(!answer_to(&acts, mallory), "{:?}", acts);
	}

	#[test]
	fn relay_payer_whose_way_is_gone_has_the_answer_though_another_gives_first() {
		// The same, where Alice gives it with what claims it as hers: once
		// her way is gone, Mallory gives it first, with what she would
		// claim it by, and is refused. Alice gives it again down a new way,
		// with her claim, and is told that it was passed on; and Bob's
		// answer goes down her new way, and not down Mallory's.
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let sent = sent_to(&bob);
		let id = sealed::sealed_id(&sent);
		let (alice, again, mallory) = ((addr(1, 1), 7), (addr(3, 1), 8), (addr(9, 1), 4));
		let (claim, hers) = (Some([5; 32]), Some([6; 32]));
		let acts = relay.give_claimed(alice, sent.clone(), claim, 1000);
		assert!(matches!(acts[..], [Act::Offer(..)]));
		assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
		relay.ways_gone(|way| *way == alice);
		for claim in [None, hers] {
			let acts = relay.give_claimed(mallory, sent.clone(), claim, 2000);
			assert_eq!(acts, refused(mallory, &sent));
		}
		let acts = relay.give_claimed(again, sent.clone(), claim, 2500);
		let passed = super::notice(Where::Way(again.0, again.1), &id, Notice::Passed);
		assert_eq!(acts, [passed]);
		let acts = answered(&mut relay, &bob, &sent, (addr(2, 2), 9), 3000);
		assert!(answer_to(&acts, again), "{:?}", acts);
		assert!(!answer_to(&acts, mallory), "{:?}", acts);
	}

	#[test]
	fn relay_routes_for_one_wallet_spare_others_and_its_new_payers() {
		// Many ways each give one message to Bob, which he takes: every
		// giver has one route, and Bob has the most. They fill Bob's share,
		// and no more: Alice's route for Carol is not let go for them, and
		// Eve, who pays Bob after, is not refused.
		let mut relay = Relay::with(super::Limits {
			sessions: 3,
			routes: 8,
			routes_each: 4,
			..super::Limits::default()
		});
		let (bob, carol) = (wallet(2), wallet(3));
		let (bob_at, carol_at) = (addr(2, 1), addr(3, 1));
		hold(&mut relay, &bob, bob_at, 1);
		hold(&mut relay, &carol, carol_at, 1);
		let given = |relay: &mut Relay, way: (SocketAddr, u64), bytes: Vec<u8>, at: u64| {
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give(way, bytes, at);
			if let [Act::Offer(by, ..)] = acts[..] {
				assert!(relay.noticed(by, &id, Notice::Taken).is_some());
			}
			(id, acts)
		};
		let (carols, _) = given(&mut relay, (addr(1, 1), 1), sent_to(&carol), 1000);
		for circuit in 1..=8u64 {
			let bytes = nth(&sent_to(&bob), circuit as u32);
			given(&mut relay, (addr(9, 1), circuit), bytes, 1000 + circuit);
		}
		assert!(relay.routes.len() <= 8, "{}", relay.routes.len());
		let (_, acts) = given(&mut relay, (addr(5, 1), 1), nth(&sent_to(&bob), 99), 2000);
		assert!(
			matches!(acts[..], [Act::Offer(..)]),
			"one who pays Bob was refused, the routes of others for him filling all: {:?}",
			acts
		);
		assert!(relay.routes.contains_key(&carols));
		assert!(relay.routes.len() <= 8, "{}", relay.routes.len());
	}

	#[test]
	fn relay_routes_hold_for_as_many_sessions_as_are_held() {
		// More sessions are held than routes were set to be remembered: and
		// each of as many wallets as there are routes has one, for which
		// no room is made of another. One more wallet, which is held here,
		// is paid all the same: there are no fewer routes than so many for
		// each session.
		let mut relay = Relay::with(super::Limits {
			sessions: 8,
			routes: 4,
			routes_each: 4,
			..super::Limits::default()
		});
		for seed in 10..15u8 {
			let (w, at) = (wallet(seed), addr(seed, 1));
			hold(&mut relay, &w, at, 1);
			let bytes = sent_to(&w);
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give((addr(1, 1), u64::from(seed)), bytes, 1000);
			assert!(
				matches!(acts[..], [Act::Offer(..)]),
				"a wallet that has no route was refused one: {:?}",
				acts
			);
			assert!(relay.noticed(at, &id, Notice::Taken).is_some());
		}
		assert!(relay.limits.routes >= 2 * relay.limits.sessions);
		let fitted = super::Limits {
			sessions: crate::config::MAX_COUNT,
			..super::Limits::default()
		}
		.fitted();
		assert_eq!(fitted.routes, 2 * crate::config::MAX_COUNT);
	}

	#[test]
	fn relay_routes_full_of_messages_on_their_way_spare_one_for_a_wallet_that_has_none() {
		// As many routes as are remembered in all, each of a message for
		// one of Mallory's wallets, which are held here: as many for each as
		// its share is, all given within the while that a message is taken
		// to be on its way ([`super::IN_FLIGHT`]), and none of them said to
		// be taken. So none of them may be let go: and they are given anew
		// as often. Bob is held here too, and has no route: there are no
		// fewer routes than so many for each session, that a wallet which
		// has none be never without room for one ([`super::Limits::fitted`]).
		// Alice, who pays him, is to be passed on, and not refused for what
		// the wallets that have the most are waiting on.
		let mut relay = Relay::with(super::Limits {
			sessions: 3,
			routes: 6,
			routes_each: 3,
			..super::Limits::default()
		});
		let here = |relay: &mut Relay, seed: u8, way: (SocketAddr, u64)| {
			let w = wallet(seed);
			let kyber = w.1.public_key().try_into().unwrap();
			let bytes = sealed::announce(&w.0, kyber, (1, 10_000), 5);
			relay.here(way, Some(5), &bytes, &none, 1000).unwrap();
			assert!(relay.session(&w.2).is_some());
			w
		};
		let down = |acts: &[Act]| match acts {
			[Act::Say(way, said)] if said[0] == way::TAKE => Some(*way),
			_ => None,
		};
		for n in 0..2u64 {
			let at = (addr(9, 1), n);
			let for_hers = sent_to(&here(&mut relay, 11 + n as u8, at));
			for count in 0..3u32 {
				let giver = (addr(9, 2), 10 * n + u64::from(count));
				let acts = relay.give(giver, nth(&for_hers, count), 1000 + u64::from(count));
				assert_eq!(down(&acts), Some(at), "{} {}", n, count);
			}
		}
		assert_eq!(relay.routes.len(), relay.limits.routes);
		let (bob_way, alice) = ((addr(2, 1), 7), (addr(1, 1), 3));
		let bob = here(&mut relay, 2, bob_way);
		let now = 2000;
		assert!(now < 1000 + super::IN_FLIGHT);
		let acts = relay.give(alice, sent_to(&bob), now);
		assert_eq!(
			down(&acts),
			Some(bob_way),
			"a true payment to a wallet that has no route is refused, the routes being full of messages on their way to others: {:?}",
			acts
		);
		assert!(relay.routes.len() <= relay.limits.routes);
	}

	#[test]
	fn relay_wallet_whose_way_is_made_anew_long_after_another_node_is_not_told_twice() {
		// Another node of Alice's wallet said once, long ago, that it was
		// there, and was turned away: and said nothing after. Alice's way is
		// made anew, and she says so along the new one while the old is not
		// quiet yet: she is turned away as well, but is not told that the
		// wallet runs twice, as of a contest long past.
		let mut relay = Relay::new(10);
		let alice = wallet(1);
		let kyber = alice.1.public_key().try_into().unwrap();
		let (first, other, new) = ((addr(9, 1), 7), (addr(8, 1), 8), (addr(7, 1), 9));
		let ones = sealed::announce(&alice.0, kyber, (1, 10_000), 5);
		let others = sealed::announce(&alice.0, kyber, (1, 10_000), 6);
		let news = sealed::announce(&alice.0, kyber, (1, 10_000), 7);
		relay.here(first, Some(5), &ones, &none, 1000).unwrap();
		relay.here(other, Some(6), &others, &none, 2000).unwrap();
		let mut now = 3000;
		while now < 3000 + 4 * super::QUIET {
			relay.still(first, &alice.2, 1, now);
			now += crate::online::SAY_EVERY;
		}
		let said = relay.here(new, Some(7), &news, &none, now).unwrap();
		assert_eq!(
			said.len(),
			41,
			"told that it runs twice, of another node quiet long since"
		);
		let said = relay.still(new, &alice.2, 1, now + 1000);
		assert_eq!(said.len(), 41);
		// While the other is heard, and is turned away, it is as it was.
		let said = relay
			.here(other, Some(6), &others, &none, now + 2000)
			.unwrap();
		assert_eq!(said.len(), 41);
		relay.still(first, &alice.2, 1, now + 3000);
		let said = relay.still(other, &alice.2, 1, now + 4000);
		assert_eq!(&said[41..], &[1][..]);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn relay_wallet_along_a_way_is_not_kept_out_by_what_it_said_from_an_address() {
		// Bob said that he was there from his address, while wallets were
		// reached at the seeds, and what he announced for that is had by
		// whoever asked a seed for it: Mallory. Relays are in force now,
		// and Bob is reached along a way, by the same number (he makes a
		// key every half hour, and not for this) announced as bound to the
		// way, which only he makes. At a relay that holds nothing of Bob,
		// his way not being open yet, or made anew, Mallory says the first
		// again from her address, and goes on saying so. Bob says along his
		// way that he is here, every so often, for three minutes: and is to
		// be held at the end of it, or told that his number is not held.
		// (Neither: he is held at Mallory's address, which is never quiet,
		// and is told that his number is held, as of another node of his
		// own wallet: so he says no more than that he is still there, and
		// what is for him goes to her.)
		let mut relay = Relay::new(10);
		let bob = wallet(2);
		let kyber = bob.1.public_key().try_into().unwrap();
		let (mallory_at, way) = (addr(3, 1), (addr(9, 1), 7));
		let seq_of = |said: &[u8]| u64::from_le_bytes(said[33..41].try_into().unwrap());
		hold(&mut relay, &bob, mallory_at, 5);
		let (hash, _) = relay.announcement(&bob.2).unwrap();
		let bound = sealed::announce(&bob.0, kyber, (5, 10_000), 77);
		let (mut told, mut twice) = (0, false);
		for round in 1..=6 {
			let now = 1000 + round * crate::online::SAY_EVERY;
			relay.tick(now);
			relay.said(mallory_at, (bob.2, 5, hash), now);
			// (As a wallet does: that it is still there, where it was told
			// that its number is held, and else that it is here.)
			let said = match told == 5 {
				true => relay.still(way, &bob.2, 5, now + 1),
				false => relay.here(way, Some(77), &bound, &none, now + 1).unwrap(),
			};
			(told, twice) = (seq_of(&said), said.len() > 41);
		}
		let held = relay.session(&bob.2).map(|held| held.at);
		assert!(
			held == Some(Where::Way(way.0, way.1)) || told != 5,
			"Bob said along his way that he was here, by what only he makes, for three \
			 minutes: he is held at {:?}, by what anyone may say again, and is told that his \
			 number is held (and that he is there twice: {})",
			held,
			twice
		);
	}

	#[test]
	fn relay_route_of_a_message_on_its_way_is_not_let_go_for_a_crowd() {
		// Bob's share of routes is full of messages that he took, each
		// given down a way of Mallory's. Henry pays Bob: his message is
		// passed on, and Bob has not said yet that he took it. Mallory gives
		// more, each down a way of its own: they have hers let go, and not
		// Henry's. Bob takes Henry's, and his answer goes back to Henry.
		let mut relay = Relay::with(super::Limits {
			routes_each: 4,
			..super::Limits::default()
		});
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let for_bob = sent_to(&bob);
		let mallory = |relay: &mut Relay, circuit: u64, now: u64| {
			let bytes = nth(&for_bob, circuit as u32);
			let id = sealed::sealed_id(&bytes);
			let acts = relay.give((addr(9, 1), circuit), bytes, now);
			if matches!(acts[..], [Act::Offer(..)]) {
				assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
			}
			acts
		};
		for circuit in 1..=3 {
			mallory(&mut relay, circuit, 1000 + circuit);
		}
		let henry = (addr(1, 1), 7);
		let id = sealed::sealed_id(&for_bob);
		let acts = relay.give(henry, for_bob.clone(), 2000);
		assert!(matches!(acts[..], [Act::Offer(..)]));
		for circuit in 10..13 {
			let acts = mallory(&mut relay, circuit, 2001 + circuit);
			assert!(matches!(acts[..], [Act::Offer(..)]), "{:?}", acts);
			assert!(
				relay.routes.contains_key(&id),
				"the route of Henry's message, on its way, was let go for a crowd"
			);
		}
		let told = super::notice(Where::Way(henry.0, henry.1), &id, Notice::Passed);
		assert_eq!(relay.noticed(bob_at, &id, Notice::Taken), Some(told));
		let acts = answered(&mut relay, &bob, &for_bob, (addr(2, 2), 9), 3000);
		assert!(answer_to(&acts, henry), "{:?}", acts);
		// Where all that is kept for Bob is on its way, one more is refused;
		// and once it has been a while, it is not.
		let mut relay = Relay::with(super::Limits {
			routes_each: 2,
			..super::Limits::default()
		});
		hold(&mut relay, &bob, bob_at, 1);
		for circuit in 1..=2 {
			let acts = relay.give((addr(1, 1), circuit), nth(&for_bob, circuit as u32), 1000);
			assert!(matches!(acts[..], [Act::Offer(..)]));
		}
		let (way, bytes) = ((addr(9, 1), 9), nth(&for_bob, 9));
		assert_eq!(relay.give(way, bytes.clone(), 2000), refused(way, &bytes));
		let acts = relay.give(way, bytes, 1000 + super::IN_FLIGHT);
		assert!(matches!(acts[..], [Act::Offer(..)]), "{:?}", acts);
	}

	#[test]
	fn relay_route_answered_is_let_go_first() {
		// Ivy's message for Bob, and then Henry's, are taken; and Bob answers
		// Henry's. Where Bob's share is full, Henry's route is let go for
		// another, which waits on nothing more, and not Ivy's, though hers
		// is older.
		let mut relay = Relay::with(super::Limits {
			routes_each: 2,
			..super::Limits::default()
		});
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let bobs = announced(&bob, 1);
		let said = sealed::Announced::read(&bobs, 1).unwrap();
		let reply = mlkem::keygen(&[7; 64]);
		let sealed_with = |seed: u8| {
			sealed::seal(&said, reply.public_key(), KIND_SLATE, b"slate", &[seed; 32]).unwrap()
		};
		let (ivys, henrys) = (sealed_with(3), sealed_with(4));
		for (way, sent, now) in [
			((addr(3, 1), 1), &ivys, 1000),
			((addr(4, 1), 2), &henrys, 1001),
		] {
			let id = sealed::sealed_id(sent);
			assert!(matches!(
				relay.give(way, sent.clone(), now)[..],
				[Act::Offer(..)]
			));
			assert!(relay.noticed(bob_at, &id, Notice::Taken).is_some());
		}
		let id = sealed::sealed_id(&henrys);
		let opened = sealed::open(&bob.1, &bob.2, &henrys).unwrap();
		let answer =
			sealed::seal_answer(&bob.0, &opened.reply, &id, KIND_SLATE, b"answer", &[2; 32])
				.unwrap();
		let (answer_id, len) = (sealed::sealed_id(&answer), answer.len() as u32);
		relay.offered(bob_at, (id, answer_id, len), 1500);
		let acts = relay.came(bob_at, &answer_id, answer, 1500);
		assert!(answer_to(&acts, (addr(4, 1), 2)), "{:?}", acts);
		let other = (addr(9, 1), 9);
		let acts = relay.give(other, nth(&sent_to(&bob), 9), 2000);
		assert!(matches!(acts[..], [Act::Offer(..)]), "{:?}", acts);
		assert!(
			!relay.routes.contains_key(&id),
			"Henry's, answered, was kept"
		);
		assert!(relay.routes.contains_key(&sealed::sealed_id(&ivys)));
	}

	#[test]
	fn relay_route_on_its_way_is_kept_though_its_message_is_let_go() {
		// Henry pays Bob, who is at an address. Mallory gives Bob as many
		// messages as are kept for him, at once: Henry's, being the oldest,
		// is let go for room, before Bob says that he took it. Then she gives
		// more, which Bob takes, until his share of routes is full: Henry's
		// route is not let go for them, being on its way yet, though what
		// was kept of it is not kept. Bob takes Henry's, and his answer goes
		// back to Henry.
		let mut relay = Relay::with(super::Limits {
			held_each_for: 4,
			routes_each: 8,
			..super::Limits::default()
		});
		let bob = wallet(2);
		let bob_at = addr(2, 1);
		hold(&mut relay, &bob, bob_at, 1);
		let for_bob = sent_to(&bob);
		let henry = (addr(1, 1), 7);
		let id = sealed::sealed_id(&for_bob);
		assert!(matches!(
			relay.give(henry, for_bob.clone(), 2000)[..],
			[Act::Offer(..)]
		));
		for circuit in 1..=8u64 {
			let bytes = nth(&for_bob, circuit as u32);
			let mallorys = sealed::sealed_id(&bytes);
			let acts = relay.give((addr(9, 1), circuit), bytes, 2000 + circuit);
			assert!(matches!(acts[..], [Act::Offer(..)]), "{:?}", acts);
			if circuit > 4 {
				assert!(relay.noticed(bob_at, &mallorys, Notice::Taken).is_some());
			}
		}
		assert!(!relay.held.contains_key(&id), "Henry's was not let go");
		assert!(
			relay.routes.contains_key(&id),
			"the route of Henry's message, on its way, was let go"
		);
		let told = super::notice(Where::Way(henry.0, henry.1), &id, Notice::Passed);
		assert_eq!(relay.noticed(bob_at, &id, Notice::Taken), Some(told));
		let acts = answered(&mut relay, &bob, &for_bob, (addr(2, 2), 9), 3000);
		assert!(answer_to(&acts, henry), "{:?}", acts);
	}
}
