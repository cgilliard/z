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

use crate::hash::Digest;
use crate::name::Name;
use crate::online::RESEND;
use crate::sealed::{self, MAX_SEALED};
use crate::subname;
use crate::sync::Object;
use crate::way;
use std::collections::HashMap;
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
/// How many sessions are held of one host at the most.
pub const EACH_HOST: usize = 16;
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
	most: usize,
	sessions: HashMap<Digest, Session>,
	asked: HashMap<Digest, Asked>,
	held: HashMap<Digest, Held>,
	/// Whom each message that was passed on came of, by its id: for its
	/// answer to go back to.
	routes: HashMap<Digest, (Where, u64)>,
}

impl Relay {
	/// A relay that holds no more than `most` sessions.
	pub fn new(most: usize) -> Self {
		Self {
			most,
			sessions: HashMap::new(),
			asked: HashMap::new(),
			held: HashMap::new(),
			routes: HashMap::new(),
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

	/// The session of the wallet `id`, if one is held.
	pub fn session(&self, id: &Digest) -> Option<&Session> {
		self.sessions.get(id)
	}

	/// How many sessions are held of the host `at`.
	fn of_host(&self, at: &IpAddr) -> usize {
		let same = |session: &&Session| session.at.host() == *at;
		self.sessions.values().filter(same).count()
	}

	/// Whether there is no room for a session of a wallet that has none,
	/// at `at`: so many in all, and so many of one host. (Of a way, the
	/// host is the relay before this one, through which the ways of
	/// everybody come: held to the number in all alone.)
	fn full(&self, at: &Where) -> bool {
		let of_host = matches!(at, Where::Addr(_)) && self.of_host(&at.host()) >= EACH_HOST;
		self.sessions.len() >= self.most || of_host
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
		if held_seq == 0 && self.full(&at) {
			return (0, None);
		}
		if self
			.asked
			.get(&hash)
			.is_some_and(|asked| asked.from == from)
		{
			return (held_seq, None);
		}
		let asked = Asked {
			id,
			from,
			seq,
			at: now,
		};
		self.asked.insert(hash, asked);
		(held_seq, Some(Act::Fetch(from, Object::Announce, hash)))
	}

	/// The announcement `bytes` came of `from`, whose hash is `hash`, at
	/// the time `now` (in milliseconds): it is held, if it was asked for
	/// of that node and is the wallet's, of that number, said from an
	/// address, and holds. Or, with a certificate after it, of the name
	/// under a name that was asked for, if the certificate holds and is
	/// signed by the key that the name stands for (`values`).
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
		let session = Session {
			at: Where::Addr(from),
			seq: asked.seq,
			announce: Arc::new(bytes),
			hash: *hash,
			seen: now,
			cert,
		};
		self.sessions.insert(asked.id, session);
		Heard::Held
	}

	/// The wallet at the end of the way `way`, whose number is `bind`,
	/// says that it is there, and what it announces, `bytes`, at the time
	/// `now`: held, if it is the wallet's, said along this way, holds,
	/// and is of a number higher than what is held, and there is room.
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
		let cert = cert.map(|cert| (cert.seq, cert.expires));
		let bound = bind.is_some_and(|bind| bind == read.bind());
		// (Of the same number, said along another way: the wallet's own,
		// as nobody else has what is bound to it. Its way was made anew.)
		let held = self.sessions.get(&id);
		let order = (cert.map_or(0, |cert| cert.0), read.seq());
		let later = held.is_none_or(|held| held.order() <= order);
		let room = held.is_some() || !self.full(&at);
		if bound && later && room {
			let session = Session {
				at,
				seq: read.seq(),
				announce: Arc::new(bytes.to_vec()),
				hash: sealed::announce_hash(bytes),
				seen: now,
				cert,
			};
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
		let long = len as usize > MAX_SEALED || len == 0;
		if long || self.held.len() >= MOST_HELD {
			return Some(Act::Notice(from, id, Notice::Refused));
		}
		let held = Held {
			from: Where::Addr(from),
			to,
			len,
			bytes: None,
			passed: None,
			at: now,
			offered: now,
		};
		self.held.insert(id, held);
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
		if bytes.len() != len as usize {
			self.held.remove(id);
			return vec![Act::Notice(from, *id, Notice::Refused)];
		}
		self.held.remove(id);
		self.pass(Where::Addr(from), (to, id, bytes), now)
	}

	/// The message `bytes`, of the id `id`, given by `from` for `to` (a
	/// wallet's id, or the id of the message that it answers), is passed
	/// on: to the wallet, where it is, or back to whoever gave the message
	/// that it answers, by the way they gave it. Whoever gave it is told,
	/// if it is not.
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
		if self.held.len() >= MOST_HELD {
			return vec![notice(from, id, Notice::Refused)];
		}
		// A message for a wallet is remembered of whom it came: an answer
		// to it goes back there.
		if sent_to.is_some() {
			self.routes.insert(*id, (from, now));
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
				self.held.insert(*id, held);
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
				self.held.insert(*id, held);
				vec![Act::Offer(addr, to, *id, len)]
			}
		}
	}

	/// Whoever is at the end of the way `way` gives a sealed message,
	/// `bytes`, at `now`: passed on to the wallet that it is for, or back
	/// to whoever gave the message that it answers.
	pub fn give(&mut self, way: (SocketAddr, u64), bytes: Vec<u8>, now: u64) -> Vec<Act> {
		let from = Where::Way(way.0, way.1);
		let id = sealed::sealed_id(&bytes);
		let to = sealed::sealed_to(&bytes).or(sealed::sealed_answers(&bytes));
		let Some(to) = to.filter(|_| bytes.len() <= MAX_SEALED) else {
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
		let held = self.held.remove(id)?;
		Some(notice(held.from, id, Notice::Passed))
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
		self.sessions
			.retain(|_, session| now.saturating_sub(session.seen) < IDLE && holds(session));
		self.asked
			.retain(|_, asked| now.saturating_sub(asked.at) < KEPT);
		self.routes
			.retain(|_, route| now.saturating_sub(route.1) < ROUTED);
		let gone: Vec<Digest> = self
			.held
			.iter()
			.filter(|(_, held)| now.saturating_sub(held.at) >= KEPT)
			.map(|(id, _)| *id)
			.collect();
		let mut told = Vec::new();
		for id in gone {
			let held = self.held.remove(&id).expect("a message that was found");
			// (No answer comes to one that was not taken.)
			self.routes.remove(&id);
			told.push(notice(held.from, &id, Notice::Offline));
		}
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
	use crate::relay::{Act, EACH_HOST, Heard, IDLE, KEPT, Notice, Relay, Where};
	use crate::sealed::{self, KIND_SLATE};
	use crate::slhdsa;
	use crate::subname;
	use crate::sync::Object;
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
		// Run out: let go.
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
}
