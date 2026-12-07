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

use crate::hash::Digest;
use crate::sealed::{self, Announced, MAX_SEALED};
use crate::sync::Object;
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

/// A wallet that a session is held for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
	/// Where it says it is from.
	pub at: SocketAddr,
	pub seq: u64,
	/// What it announced, as it said it, and its hash.
	pub announce: Arc<Vec<u8>>,
	pub hash: Digest,
	/// When it last said it was there.
	pub seen: u64,
}

/// An announcement that is being asked for, of the node that said so.
#[derive(Clone, Copy, Debug)]
struct Asked {
	id: Digest,
	from: SocketAddr,
	seq: u64,
	at: u64,
}

/// A sealed message that was offered, and is being asked for or is
/// kept to be taken.
#[derive(Clone, Debug)]
struct Held {
	/// Who offered it, and whom it is for: a wallet's id, or the id of
	/// the message it answers.
	from: SocketAddr,
	to: Digest,
	len: u32,
	/// It, once it has come; and to whom it was passed on.
	bytes: Option<Arc<Vec<u8>>>,
	passed: Option<SocketAddr>,
	at: u64,
}

/// What is to be done: something to be asked for of a node (an
/// announcement by its hash, or a sealed message by its id), or
/// something to be said to one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
	Fetch(SocketAddr, Object, Digest),
	Offer(SocketAddr, Digest, Digest, u32),
	Notice(SocketAddr, Digest, Notice),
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
	routes: HashMap<Digest, (SocketAddr, u64)>,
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

	/// How many sessions are held of the host of `at`.
	fn of_host(&self, at: &IpAddr) -> usize {
		let same = |session: &&Session| session.at.ip() == *at;
		self.sessions.values().filter(same).count()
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
		let held = self.sessions.get_mut(&id);
		let held_seq = held.as_ref().map_or(0, |session| session.seq);
		if let Some(session) = held
			&& session.seq >= seq
		{
			// Seen again where it is: and from elsewhere, nothing.
			if session.at == from && session.seq == seq {
				session.seen = now;
			}
			return (session.seq, None);
		}
		// A later announcement: asked for, if there is room for it.
		let new = held_seq == 0;
		let full = self.sessions.len() >= self.most || self.of_host(&from.ip()) >= EACH_HOST;
		if new && full {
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

	/// The announcement `bytes` came of `from`, whose hash is `hash`,
	/// at the time `now` (in milliseconds): it is held, if it was asked
	/// for of that node and is the wallet's, of that number, and holds.
	pub fn announced(&mut self, from: SocketAddr, hash: &Digest, bytes: Vec<u8>, now: u64) -> bool {
		let Some(asked) = self.asked.get(hash).copied() else {
			return false;
		};
		if asked.from != from {
			return false;
		}
		self.asked.remove(hash);
		let Some(read) = Announced::read(&bytes, now / 1000) else {
			return false;
		};
		if read.id() != asked.id || read.seq() != asked.seq {
			return false;
		}
		// Not of a lower number than one held since it was asked for.
		if self
			.sessions
			.get(&asked.id)
			.is_some_and(|held| held.seq >= asked.seq)
		{
			return false;
		}
		let session = Session {
			at: from,
			seq: asked.seq,
			announce: Arc::new(bytes),
			hash: *hash,
			seen: now,
		};
		self.sessions.insert(asked.id, session);
		true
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
	pub fn offered(
		&mut self,
		from: SocketAddr,
		(to, id, len): (Digest, Digest, u32),
		now: u64,
	) -> Act {
		let reached = self.sessions.contains_key(&to) || self.routes.contains_key(&to);
		if !reached {
			return Act::Notice(from, id, Notice::Offline);
		}
		if self.held.contains_key(&id) {
			return Act::Notice(from, id, Notice::Refused);
		}
		let long = len as usize > MAX_SEALED || len == 0;
		if long || self.held.len() >= MOST_HELD {
			return Act::Notice(from, id, Notice::Refused);
		}
		let held = Held {
			from,
			to,
			len,
			bytes: None,
			passed: None,
			at: now,
		};
		self.held.insert(id, held);
		Act::Fetch(from, Object::Sealed, id)
	}

	/// The sealed message `bytes`, of the id `id`, came of `from`: it
	/// is offered on, to whom it is for, if it was asked for of that
	/// node and is for whom it was said to be.
	pub fn came(&mut self, from: SocketAddr, id: &Digest, bytes: Vec<u8>, now: u64) -> Vec<Act> {
		let Some(held) = self.held.get(id).filter(|held| held.from == from) else {
			return Vec::new();
		};
		let (to, len) = (held.to, held.len);
		let sent_to = sealed::sealed_to(&bytes);
		let answers = sealed::sealed_answers(&bytes);
		let whom = match (sent_to, answers) {
			(Some(wallet), None) if wallet == to => {
				self.sessions.get(&to).map(|session| session.at)
			}
			(None, Some(message)) if message == to => self.routes.get(&to).map(|route| route.0),
			_ => None,
		};
		let fits = bytes.len() == len as usize;
		let Some(whom) = whom.filter(|_| fits) else {
			self.held.remove(id);
			return vec![Act::Notice(from, *id, Notice::Refused)];
		};
		// A message for a wallet is remembered of whom it came: an
		// answer to it goes back there.
		if sent_to.is_some() {
			self.routes.insert(*id, (from, now));
		}
		let held = self.held.get_mut(id).expect("a message that was found");
		held.bytes = Some(Arc::new(bytes));
		held.passed = Some(whom);
		held.at = now;
		vec![Act::Offer(whom, to, *id, len)]
	}

	/// The node at `from` says what became of the message `id` that it
	/// was offered: and if it took it, whoever offered it is told that
	/// it was passed on.
	pub fn noticed(&mut self, from: SocketAddr, id: &Digest, notice: Notice) -> Option<Act> {
		let held = self.held.get(id)?;
		if held.passed != Some(from) || notice != Notice::Taken {
			return None;
		}
		let held = self.held.remove(id)?;
		Some(Act::Notice(held.from, *id, Notice::Passed))
	}

	/// Forgets, at the time `now`, the wallets that have said nothing
	/// for a while, what was asked for and has not come, the messages
	/// that were not taken, and whom messages long passed on came of.
	/// Whoever offered a message that was not taken is told.
	pub fn tick(&mut self, now: u64) -> Vec<Act> {
		self.sessions
			.retain(|_, session| now.saturating_sub(session.seen) < IDLE);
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
			told.push(Act::Notice(held.from, id, Notice::Offline));
		}
		told
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mldsa;
	use crate::mlkem;
	use crate::relay::{Act, EACH_HOST, IDLE, KEPT, Notice, Relay};
	use crate::sealed::{self, KIND_SLATE};
	use crate::sync::Object;
	use std::net::SocketAddr;

	fn addr(host: u8, port: u16) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], port))
	}

	/// A wallet: its key that signs, its key to seal to, and its id.
	fn wallet(seed: u8) -> (mldsa::SecretKey, mlkem::SecretKey, Digest) {
		let identity = mldsa::keygen(&[seed; 32]);
		let id = sealed::id_of(identity.public_key());
		(identity, mlkem::keygen(&[seed; 64]), id)
	}

	fn announced(w: &(mldsa::SecretKey, mlkem::SecretKey, Digest), seq: u64) -> Vec<u8> {
		let kyber = w.1.public_key().try_into().unwrap();
		sealed::announce(&w.0, kyber, seq, 10_000)
	}

	/// Has the relay hold a session for `w`, at `at`, of `seq`.
	fn hold(
		relay: &mut Relay,
		w: &(mldsa::SecretKey, mlkem::SecretKey, Digest),
		at: SocketAddr,
		seq: u64,
	) {
		let bytes = announced(w, seq);
		let hash = sealed::announce_hash(&bytes);
		let (_, asked) = relay.said(at, (w.2, seq, hash), 1000);
		assert_eq!(asked, Some(Act::Fetch(at, Object::Announce, hash)));
		assert!(relay.announced(at, &hash, bytes, 1000));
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
		assert!(!relay.announced(elsewhere, &hash, bytes.clone(), 1000));
		assert!(relay.announced(at, &hash, bytes.clone(), 1000));
		assert_eq!(relay.said(at, (alice.2, 5, hash), 2000), (5, None));
		assert_eq!(
			relay.announcement(&alice.2),
			Some((hash, bytes.len() as u32))
		);
		assert_eq!(relay.object(&hash).as_deref(), Some(&bytes));
		// Said again from elsewhere, of the same number, it stays: and
		// of a higher, it moves.
		assert_eq!(relay.said(elsewhere, (alice.2, 5, hash), 2000), (5, None));
		assert_eq!(relay.session(&alice.2).unwrap().at, at);
		let later = announced(&alice, 6);
		let later_hash = sealed::announce_hash(&later);
		let (_, asked) = relay.said(elsewhere, (alice.2, 6, later_hash), 2000);
		assert_eq!(
			asked,
			Some(Act::Fetch(elsewhere, Object::Announce, later_hash))
		);
		assert!(relay.announced(elsewhere, &later_hash, later, 2000));
		assert_eq!(relay.session(&alice.2).unwrap().at, elsewhere);
		// One that is not the wallet's that was said, or not of the
		// number said, or past its time, is not held.
		let bob = wallet(2);
		let bobs = announced(&bob, 1);
		let bobs_hash = sealed::announce_hash(&bobs);
		relay.said(at, (alice.2, 7, bobs_hash), 3000);
		assert!(!relay.announced(at, &bobs_hash, bobs.clone(), 3000));
		relay.said(at, (bob.2, 2, bobs_hash), 3000);
		assert!(!relay.announced(at, &bobs_hash, bobs.clone(), 3000));
		relay.said(at, (bob.2, 1, bobs_hash), 3000);
		assert!(!relay.announced(at, &bobs_hash, bobs.clone(), 10_000_000));
		// And a wallet that says nothing is forgotten.
		relay.tick(2000 + IDLE - 1);
		assert_eq!(relay.sessions(), 1);
		relay.tick(2000 + IDLE);
		assert_eq!(relay.sessions(), 0);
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
			Act::Notice(alice_at, id, Notice::Offline)
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len), 1000),
			Act::Fetch(alice_at, Object::Sealed, id)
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
			Act::Fetch(bob_at, Object::Sealed, answer_id)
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
			Act::Notice(alice_at, id, Notice::Refused)
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, 0), 1000),
			Act::Notice(alice_at, id, Notice::Refused)
		);
		// One that is for another than it was said to be, or of
		// another length, is refused when it comes.
		let carol = wallet(3);
		hold(&mut relay, &carol, addr(3, 1), 1);
		assert_eq!(
			relay.offered(alice_at, (carol.2, id, len), 1000),
			Act::Fetch(alice_at, Object::Sealed, id)
		);
		assert_eq!(
			relay.came(alice_at, &id, sent.clone(), 1000),
			[Act::Notice(alice_at, id, Notice::Refused)]
		);
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len + 1), 1000),
			Act::Fetch(alice_at, Object::Sealed, id)
		);
		assert_eq!(
			relay.came(alice_at, &id, sent.clone(), 1000),
			[Act::Notice(alice_at, id, Notice::Refused)]
		);
		// One that is not taken is let go, and whoever offered it told.
		assert_eq!(
			relay.offered(alice_at, (bob.2, id, len), 1000),
			Act::Fetch(alice_at, Object::Sealed, id)
		);
		assert_eq!(relay.came(alice_at, &id, sent, 1000).len(), 1);
		assert!(relay.tick(1000 + KEPT - 1).is_empty());
		assert_eq!(
			relay.tick(1000 + KEPT),
			[Act::Notice(alice_at, id, Notice::Offline)]
		);
		assert_eq!(relay.held(), 0);
	}
}
